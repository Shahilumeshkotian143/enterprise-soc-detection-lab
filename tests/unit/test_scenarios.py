"""Attack scenario cards (soclab.scenarios): definition checks, status logic, rendering, and
that the repository's generated cards match the definitions and the recorded live results.

The checks of a definition use a small synthetic definition; the last tests load the
repository's own scenarios, case files and results as they are.
"""
from __future__ import annotations

import copy
import re
from pathlib import Path

import pytest

from soclab import scenarios
from soclab.attack import AttackReference
from soclab.common import SocLabError, read_text

DIGEST = "a" * 64
SECTIONS = ("Objective", "Prerequisites", "Exact steps", "Expected behaviour", "Telemetry",
            "Detection", "Alert", "Validation", "Evidence", "Cleanup", "Troubleshooting",
            "Atomic Red Team")


@pytest.fixture(scope="module")
def reference(request):
    root = Path(request.config.rootpath)
    return AttackReference.load(root / "detections" / "mappings" / "attack-reference.json")


@pytest.fixture
def scripts(tmp_path):
    (tmp_path / "atk-099-test.sh").write_text("#!/bin/bash\n", encoding="utf-8")
    return tmp_path


def definition(**changes):
    data = {
        "id": "ATK-099", "name": "Test scenario", "host": "corp-lnx01",
        "platforms": ["linux"], "attack": ["T1059.004"],
        "objective": "Run a harmless shell script.", "expected_behaviour": "One alert.",
        "prerequisites": ["The lab is running."], "telemetry": ["auditd EXECVE records"],
        "script": "atk-099-test.sh",
        "troubleshooting": [{"problem": "No alert.", "fix": "Check the agent."}],
        "atomic": [{
            "technique": "T1059.004", "test": 5, "name": "Some test",
            "guid": "01234567-89ab-cdef-0123-456789abcdef", "executor": "sh",
            "platform": "linux", "comparison": "Similar.",
        }],
    }
    data.update(changes)
    return {key: value for key, value in data.items() if value is not None}


def check(data, scripts, reference, name="ATK-099-test.yml"):
    return scenarios.check_scenario(data, scripts / name, reference, scripts)


def test_a_valid_definition_passes(scripts, reference):
    scenario = check(definition(), scripts, reference)
    assert scenario.id == "ATK-099"
    assert scenario.stem == "ATK-099-test"


@pytest.mark.parametrize("name", ["ATK-99-test.yml", "atk-099-test.yml", "ATK-099_test.yml",
                                  "ATK-099-Test.yml", "ATK-099-test.yaml"])
def test_file_name_must_follow_the_pattern(scripts, reference, name):
    with pytest.raises(SocLabError, match="file name"):
        check(definition(), scripts, reference, name)


def test_id_must_match_the_file_name(scripts, reference):
    with pytest.raises(SocLabError, match="does not match the file name"):
        check(definition(id="ATK-098"), scripts, reference)


def test_definition_must_be_a_mapping(scripts, reference):
    with pytest.raises(SocLabError, match="not a mapping"):
        check(["ATK-099"], scripts, reference)


@pytest.mark.parametrize("field", scenarios.TEXT_FIELDS)
@pytest.mark.parametrize("value", [None, "", "   ", 3, ["text"]])
def test_text_fields_are_required(scripts, reference, field, value):
    data = definition()
    data.pop(field) if value is None else data.__setitem__(field, value)
    with pytest.raises(SocLabError, match=f"{field} must be non-empty text"):
        check(data, scripts, reference)


@pytest.mark.parametrize("field", scenarios.LIST_FIELDS)
@pytest.mark.parametrize("value", [None, [], "text", [""], ["ok", 4]])
def test_list_fields_are_required(scripts, reference, field, value):
    data = definition()
    data.pop(field) if value is None else data.__setitem__(field, value)
    with pytest.raises(SocLabError, match=f"{field} must be a non-empty list"):
        check(data, scripts, reference)


@pytest.mark.parametrize("value", [None, [], "linux", ["linux", "macos"]])
def test_platforms_must_be_known(scripts, reference, value):
    with pytest.raises(SocLabError, match="platforms"):
        check(definition(platforms=value) if value is not None else
              {k: v for k, v in definition().items() if k != "platforms"}, scripts, reference)


def test_attack_must_list_a_technique(scripts, reference):
    with pytest.raises(SocLabError, match="at least one technique"):
        check(definition(attack=[]), scripts, reference)


def test_unknown_technique_is_refused(scripts, reference):
    with pytest.raises(SocLabError, match="T9999 is unknown technique ID"):
        check(definition(attack=["T9999"]), scripts, reference)


def test_revoked_technique_is_refused(scripts, reference):
    # T1070.001 (Clear Windows Event Logs) is revoked in the ATT&CK version the lab uses.
    with pytest.raises(SocLabError, match="T1070.001 is revoked, replaced by T1685.005"):
        check(definition(attack=["T1070.001"]), scripts, reference)


def test_script_must_exist(scripts, reference):
    with pytest.raises(SocLabError, match="script 'atk-000-missing.sh' is not a file"):
        check(definition(script="atk-000-missing.sh"), scripts, reference)


def test_script_is_optional(scripts, reference):
    data = definition()
    del data["script"]
    assert check(data, scripts, reference).data.get("script") is None


@pytest.mark.parametrize("value", [[], "text", [{"problem": "x"}], [{"problem": "x", "fix": ""}],
                                   [{"problem": "x", "fix": "y", "extra": "z"}]])
def test_troubleshooting_needs_problem_fix_pairs(scripts, reference, value):
    with pytest.raises(SocLabError, match="troubleshooting"):
        check(definition(troubleshooting=value), scripts, reference)


@pytest.mark.parametrize("field", ["cleanup_note", "atomic_note"])
def test_optional_notes_must_be_text_when_given(scripts, reference, field):
    with pytest.raises(SocLabError, match=f"{field} must be non-empty text"):
        check(definition(**{field: " "}), scripts, reference)


def test_no_atomic_tests_needs_a_note(scripts, reference):
    with pytest.raises(SocLabError, match="atomic_note must say why"):
        check(definition(atomic=[]), scripts, reference)
    assert check(definition(atomic=[], atomic_note="No suitable test."), scripts, reference)


def test_atomic_must_be_a_list(scripts, reference):
    with pytest.raises(SocLabError, match="atomic must be a list"):
        check(definition(atomic={"technique": "T1059.004"}), scripts, reference)


def atomic(**changes):
    test = copy.deepcopy(definition()["atomic"][0])
    test.update(changes)
    return definition(atomic=[test])


@pytest.mark.parametrize("data, message", [
    (atomic(guid="01234567-89AB-CDEF-0123-456789ABCDEF"), "not a lower-case GUID"),
    (atomic(guid="not-a-guid"), "not a lower-case GUID"),
    (atomic(executor="cmd"), "executor must be one of"),
    (atomic(platform="macos"), "platform must be one of"),
    (atomic(test=0), "positive whole number"),
    (atomic(test="5"), "positive whole number"),
    (atomic(test=True), "positive whole number"),
    (atomic(technique="T1070.001"), "atomic technique T1070.001 is revoked"),
    (atomic(name=""), "atomic name must be non-empty text"),
    (atomic(comparison=" "), "atomic comparison must be non-empty text"),
])
def test_atomic_entries_are_checked(scripts, reference, data, message):
    with pytest.raises(SocLabError, match=message):
        check(data, scripts, reference)


def test_atomic_entry_needs_exactly_the_fields(scripts, reference):
    data = atomic(extra="x")
    with pytest.raises(SocLabError, match="needs exactly"):
        check(data, scripts, reference)
    data = definition()
    del data["atomic"][0]["guid"]
    with pytest.raises(SocLabError, match="needs exactly"):
        check(data, scripts, reference)


# Status of a case and a scenario

def case(expect=({"rule": 100110, "detection": "DET-005"},)):
    return scenarios.Case({"id": "LIVE-T01", "run": [{"vm": "corp-lnx01", "command": "true"}],
                           "expect": list(expect)}, "linux.yml")


def run(passed=True, expected=None, digest=DIGEST, error=None):
    return scenarios.Run({"id": "LIVE-T01", "passed": passed, "error": error,
                          "expected": {"100110": "DET-005"} if expected is None else expected},
                         {"rules_sha256": digest}, "linux-live.json")


@pytest.mark.parametrize("recorded, status", [
    (None, "NOT RUN"),
    (run(), "PASSED"),
    (run(passed=False), "FAILED"),
    (run(error="ssh failed"), "FAILED"),
    (run(digest="b" * 64), "OUT OF DATE"),
    (run(expected={"100111": "DET-005"}), "OUT OF DATE"),
    (run(expected={}), "OUT OF DATE"),
])
def test_case_status(recorded, status):
    assert scenarios.case_status(case(), recorded, DIGEST) == status


def test_recorded_rule_ids_compare_as_text():
    assert scenarios.case_status(case(), run(expected={100110: "DET-005"}), DIGEST) == "PASSED"


@pytest.mark.parametrize("statuses, status", [
    ([], "NOT TESTED"),
    (["NOT RUN", "NOT RUN"], "NOT TESTED"),
    (["PASSED", "FAILED"], "FAILED"),
    (["OUT OF DATE", "FAILED"], "FAILED"),
    (["PASSED", "OUT OF DATE"], "OUT OF DATE"),
    (["PASSED", "PASSED"], "VALIDATED"),
    (["PASSED", "NOT RUN"], "PARTIALLY VALIDATED"),
])
def test_scenario_status(statuses, status):
    assert scenarios.scenario_status(statuses) == status


# Rendering

def test_fence_is_longer_than_any_backticks_inside():
    assert scenarios.fence("plain") == ["```text", "plain", "```"]
    assert scenarios.fence("a ``` b", "sh")[0] == "````sh"
    lines = scenarios.fence("x ````` y")
    assert lines[0] == "``````text" and lines[-1] == "``````"


def test_sleep_step():
    assert scenarios.step_lines({"sleep": 20}) == ["- Wait 20 seconds."]


def test_script_step_quotes_arguments_and_shows_captured_values():
    lines = scenarios.step_lines({"vm": "corp-lnx01", "script": "atk-001-ssh-bruteforce.sh",
                                  "args": ["prepare", "{key}", "two words"]})
    assert lines[0] == "- On `corp-lnx01`:"
    assert "```sh" in lines[2]
    assert ("  sudo bash soclab-sim/atk-001-ssh-bruteforce.sh prepare <key> 'two words' --yes"
            in lines)


def test_capture_step_says_what_is_kept():
    lines = scenarios.step_lines({"vm": "soc-siem01", "script": "atk-001-ssh-bruteforce.sh",
                                  "args": ["keygen"], "capture": "key"})
    assert lines[0] == ("- On `soc-siem01` (its last line of output is kept as `<key>` "
                        "for a later step):")


def test_windows_command_step_is_shown_as_typed():
    command = 'powershell.exe -NoProfile -Command "Get-Date"'
    lines = scenarios.step_lines({"vm": "corp-ws01", "command": command})
    assert lines[0] == "- On `corp-ws01`:"
    assert lines[2] == "  ```text"
    assert lines[3] == "  " + command


def test_phase_without_steps_is_left_out():
    assert scenarios.phase_lines("Cleanup", []) == []


def test_long_table_cells_are_shortened():
    text = scenarios.cell("word " * 100)
    assert len(text) <= scenarios.CELL_LIMIT and text.endswith("...")
    assert scenarios.cell("") == " "


# The repository's own scenarios

@pytest.fixture(scope="module")
def outputs(request):
    return scenarios.build(Path(request.config.rootpath))


def test_generated_files_are_up_to_date(outputs):
    stale = [path.name for path, text in outputs.items()
             if not path.is_file() or read_text(path) != text]
    assert stale == [], "run: python -m soclab scenarios"


def test_no_cards_left_from_removed_scenarios(root, outputs):
    assert scenarios.stale_files(root / "attack-simulation", outputs) == []


def test_every_scenario_is_validated(root):
    assert scenarios.problems(root) == []


def test_at_least_fifteen_scenarios(root, reference):
    found = scenarios.load_scenarios(root / "attack-simulation" / "test-scenarios", reference)
    assert len(found) >= 15


def test_every_live_case_names_a_defined_scenario(root, reference):
    defined = {s.id for s in scenarios.load_scenarios(root / "attack-simulation" / "test-scenarios",
                                                      reference)}
    cases = scenarios.load_cases(root / "tests" / "detection-validation" / "cases")
    for item in cases:
        if not item.data.get("benign"):
            assert item.data.get("scenario") in defined, item.id


def test_every_scenario_script_has_a_definition(root, reference):
    folder = root / "attack-simulation" / "test-scenarios"
    named = {s.data.get("script") for s in scenarios.load_scenarios(folder, reference)}
    for path in folder.glob("atk-[0-9]*.sh"):
        assert path.name in named, path.name


def test_every_card_has_the_required_sections(outputs):
    cards = [text for path, text in outputs.items() if path.parent.name == "test-scenarios"]
    assert cards
    for text in cards:
        headings = re.findall(r"^## (.+)$", text, flags=re.MULTILINE)
        assert tuple(headings) == SECTIONS


def test_cards_say_the_activity_is_simulated_and_mark_atomic_runs(outputs):
    for path, text in outputs.items():
        if path.parent.name != "test-scenarios":
            continue
        assert "simulat" in text.lower(), path.name
        atomic = text.split("## Atomic Red Team", 1)[1]
        # Each Atomic test is marked run ("yes") or not; a card either states none was run
        # (NOT RUN) or links the executed-tests report for the ones that were.
        assert "NOT RUN" in atomic or "executed on the Windows test VM" in atomic, path.name


def test_cards_mark_the_executed_atomic_tests(root, reference):
    """When a run report exists, the cards mark run tests "yes" and point to the report."""
    report = root / "reports" / "validation-results" / "atomic-red-team.json"
    if not report.is_file():
        pytest.skip("no Atomic Red Team run has been recorded")
    runs = scenarios.load_atomic_runs(root)
    ran = {guid for guid, row in runs.items() if guid != "__run_at__"}
    if not ran:
        pytest.skip("the recorded Atomic run executed nothing")
    context = scenarios.context_for(root, reference)
    built = scenarios.build(root)
    # A scenario whose mapped GUID was executed shows "yes" and links the executed report.
    for scenario in scenarios.load_scenarios(root / "attack-simulation" / "test-scenarios", reference):
        card = built[root / "attack-simulation" / "test-scenarios" / f"{scenario.stem}.md"]
        for test in scenario.data.get("atomic", []):
            if test["guid"] in ran:
                assert f"`{test['guid']}` | {test['executor']} | yes " in card, scenario.id
                assert "reports/validation-results/atomic-red-team.md" in card, scenario.id
