"""The parts of run_atomic.py that need no lab: entries, decisions, scripts, parsing, report."""
import json

import pytest

import run_atomic as ra


def test_the_decision_table_matches_the_mapped_windows_tests():
    entries = ra.load_entries()
    assert len(entries) == 41
    ra.check_decisions(entries)  # raises if the table and the mapped Windows GUIDs differ
    run = [e for e in entries if ra.decide(e)["do"] == ra.RUN]
    skip = [e for e in entries if ra.decide(e)["do"] == ra.SKIP]
    assert len(run) == 11 and len(skip) == 30
    assert all(e["platform"] == "windows" for e in run)


def test_linux_entries_are_skipped_with_the_platform_reason():
    linux = next(e for e in ra.load_entries() if e["platform"] == "linux")
    decision = ra.decide(linux)
    assert decision["do"] == ra.SKIP and "Linux" in decision["reason"]


def test_every_run_test_has_a_cleanup_check():
    for entry in ra.load_entries():
        decision = ra.decide(entry)
        if decision["do"] == ra.RUN:
            assert decision["verify"].strip(), entry["guid"]


def test_a_missing_or_extra_decision_is_caught():
    entries = ra.load_entries()
    saved = dict(ra.DECISIONS)
    try:
        ra.DECISIONS.pop(next(iter(saved)))
        with pytest.raises(ra.ValidationError, match="missing a decision"):
            ra.check_decisions(entries)
        ra.DECISIONS.clear()
        ra.DECISIONS.update(saved)
        ra.DECISIONS["00000000-0000-0000-0000-000000000000"] = {"do": ra.SKIP, "reason": "x"}
        with pytest.raises(ra.ValidationError, match="unknown"):
            ra.check_decisions(entries)
    finally:
        ra.DECISIONS.clear()
        ra.DECISIONS.update(saved)


def test_scripts_check_the_marker_and_name_the_test():
    assert f"if (-not (Test-Path '{ra.MARKER}')) {{ exit 3 }}" in ra.framework_script()
    download = ra.download_script("T1136.001")
    assert "Test-Path" in download and "T1136.001/T1136.001.yaml" in download
    assert ra.COMMIT in download
    entry = next(e for e in ra.load_entries() if e["guid"] == "aab580c7-cc30-4a7c-b5a9-46a29066b022")
    script = ra.test_script(entry, ra.DECISIONS[entry["guid"]]["verify"])
    assert "Invoke-AtomicTest 'T1033' -TestGuids 'aab580c7-cc30-4a7c-b5a9-46a29066b022'" in script
    assert "-CheckPrereqs" in script and "-Cleanup" in script
    assert f"if (-not (Test-Path '{ra.MARKER}')) {{ exit 3 }}" in script


def test_marked_json_reads_the_last_result_line():
    output = "noise\nSOCLAB-JSON {\"a\": 1}\nmore noise\nSOCLAB-JSON {\"a\": 2}\ntail"
    assert ra.marked_json(output) == {"a": 2}
    with pytest.raises(ra.ValidationError, match="no SOCLAB-JSON"):
        ra.marked_json("nothing here")


def sample_report():
    return {
        "environment": {"framework": "2.3.0", "powershell_yaml": "0.4.12",
                        "platform": "Windows PowerShell 5.1", "commit": "a0e3f9bc69fe",
                        "run_at_utc": "2026-12-23T15:51:36Z", "command": "python x.py"},
        "results": [
            {"scenario": "ATK-015", "technique": "T1136.001", "test": 5,
             "name": "Create a new user in PowerShell", "guid": "bc8be0ac-475c-4fbf-9b1d-9fffd77afbde",
             "executor": "powershell", "platform": "windows", "status": "RAN", "cleaned_up": True,
             "prereq": "Prereqs met", "run_output": "created user", "cleanup_output": "removed user"},
            {"scenario": "ATK-021", "technique": "T1482", "test": 2,
             "name": "Discover domain trusts with nltest | pipe", "guid": "2e22641d-0498-48d2-b9ff-c71e496ccdbe",
             "executor": "command_prompt", "platform": "windows", "status": "NOT RUN",
             "reason": "Needs a domain"},
            {"scenario": "ATK-001", "technique": "T1110.001", "test": 5, "name": "SUDO Brute Force",
             "guid": "ba1bf0b6-f32b-4db0-b7cc-d78cacc76700", "executor": "bash", "platform": "linux",
             "status": "NOT RUN", "reason": ra.LINUX_REASON}],
    }


def test_summarise_counts_runs_cleanups_and_not_run():
    counts = ra.summarise(sample_report())
    assert counts == {"total": 3, "ran": 1, "cleaned_up": 1, "not_run": 2, "errors": 0}


def test_markdown_lists_run_tests_not_run_tests_and_escapes_names():
    text = ra.to_markdown(sample_report(), "python x.py", "2026-12-23T15:51:36Z")
    assert "## Tests run" in text and "## Tests NOT RUN" in text
    assert "Invoke-AtomicRedTeam 2.3.0" in text and "`a0e3f9bc69fe`" in text
    assert "T1136.001 | #5 | Create a new user in PowerShell | `bc8be0ac" in text
    assert "yes" in text.split("## Tests run")[1].split("## Output")[0]
    # The not-run table escapes a pipe in the test name so it cannot break the table.
    assert "Discover domain trusts with nltest \\| pipe" in text
    assert "Needs a domain" in text


def test_the_recorded_command_shows_no_local_paths(tmp_path):
    args = ra.argparse.Namespace(
        state_dir=tmp_path / "state",
        results=ra.REPO / "reports" / "validation-results" / "atomic-red-team.json",
        markdown=tmp_path / "x.md")
    assert ra.command_line(args) == (
        "python attack-simulation/atomic-red-team/run_atomic.py --state-dir <labctl state dir> "
        "--results reports/validation-results/atomic-red-team.json "
        "--markdown <path outside the repository>")


def test_run_timeout_and_push_paths_are_strings():
    # REMOTE_PS is a Windows path used with -File; REMOTE_DIR is the push target.
    assert ra.REMOTE_PS.endswith("soclab_atomic.ps1")
    assert ra.REMOTE_DIR.startswith("C:/soclab")
