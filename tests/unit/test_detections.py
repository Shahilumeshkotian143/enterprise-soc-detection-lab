"""How detection status is derived from rules and recorded results."""
import json

import pytest

from soclab import detections as model
from soclab.common import SocLabError

RULE = '<rule id="{id}" level="{level}"><description>DET-{det}: test</description></rule>'


def rule(identifier, level=10):
    return model.Rule(id=identifier, level=level, description="", techniques=(), file="x.xml", xml="")


def test_(method, kind, passed, fired=()):
    return model.Test("DET-900", "case", method, kind, "", executed=passed is not None,
                      passed=passed, fired=fired)


test_.__test__ = False  # a helper, not a test


def detection(rules, tests):
    return model.Detection({"id": "DET-900", "rules": ["1", "2"]}, rules=rules, tests=tests)


BOTH = [rule("1"), rule("2")]
PROVEN = test_("live", "positive", True, ("1", "2"))
CLEAN = test_("live", "benign", True)


@pytest.mark.parametrize("rules, tests, status", [
    ([rule("1")], [], "PLANNED"),                                   # one rule missing
    (BOTH, [], "NOT TESTED"),
    (BOTH, [test_("replay", "negative", True)], "NOT TESTED"),      # no positive result
    (BOTH, [test_("replay", "positive", True, ("1", "2")), CLEAN], "PARTIALLY VALIDATED"),
    (BOTH, [test_("live", "positive", True, ("1",)), CLEAN], "PARTIALLY VALIDATED"),
    (BOTH, [PROVEN], "PARTIALLY VALIDATED"),                        # no false-positive test
    (BOTH, [PROVEN, CLEAN], "VALIDATED"),
    (BOTH, [PROVEN, test_("replay", "negative", False)], "FAILED"),
])
def test_status(rules, tests, status):
    assert detection(rules, tests).status == status


@pytest.mark.parametrize("level, severity", [(5, "low"), (7, "medium"), (11, "high"), (13, "critical")])
def test_severity_follows_the_highest_rule_level(level, severity):
    assert detection([rule("1", 3), rule("2", level)], []).severity == severity


def test_a_duplicate_rule_id_is_an_error(tmp_path):
    for name in ("a.xml", "b.xml"):
        (tmp_path / name).write_text(f'<group name="x,">{RULE.format(id=1, level=3, det="001")}</group>',
                                     encoding="utf-8")
    with pytest.raises(SocLabError, match="defined twice"):
        model.load_rules(tmp_path)


def mini_repository(root, benign_fired):
    """Two Linux detections with one rule each, and one benign live run."""
    rules = root / "detections" / "wazuh"
    rules.mkdir(parents=True)
    (rules / "1-soclab.xml").write_text(
        '<group name="x,">' + RULE.format(id=1, level=3, det="901") + RULE.format(id=2, level=3, det="902")
        + "</group>", encoding="utf-8")
    metadata = root / "detections" / "metadata"
    metadata.mkdir()
    common = {key: "text" for key in model.REQUIRED}
    entries = [{**common, "id": f"DET-90{n}", "category": "Execution", "platforms": ["linux"],
                "rules": [str(n)], "attack": [{"technique": "T1033", "tactic": "discovery"}]}
               for n in (1, 2)]
    (metadata / "linux.yml").write_text(json.dumps({"detections": entries}), encoding="utf-8")
    cases = root / "tests" / "detection-validation" / "cases"
    cases.mkdir(parents=True)
    (cases / "linux.yml").write_text(json.dumps({"cases": [
        {"id": "LIVE-L90", "benign": True},
        {"id": "LIVE-L01", "expect": [{"detection": "DET-901", "rule": 1}]},
        {"id": "LIVE-L02", "expect": [{"detection": "DET-902", "rule": 2}]},
    ]}), encoding="utf-8")
    results = root / "reports" / "validation-results"
    results.mkdir(parents=True)
    (results / "linux-live.json").write_text(json.dumps({
        "environment": {"run_at_utc": "2026-12-21T00:00:00Z", "rules_sha256": "0" * 64},
        "results": [
            {"id": "LIVE-L90", "passed": not benign_fired, "fired": benign_fired},
            {"id": "LIVE-L01", "passed": True, "fired": {"1": 1}},
            {"id": "LIVE-L02", "passed": True, "fired": {"2": 1}},
        ],
    }), encoding="utf-8")
    return root


def test_a_false_positive_fails_only_the_detection_that_raised_it(tmp_path):
    loaded = {d.id: d for d in model.load_detections(mini_repository(tmp_path, {"1": 2, "5715": 1}))}
    assert loaded["DET-901"].status == "FAILED"
    assert loaded["DET-902"].status == "VALIDATED"


def test_a_quiet_benign_run_validates_both(tmp_path):
    loaded = model.load_detections(mini_repository(tmp_path, {"5715": 1}))
    assert [d.status for d in loaded] == ["VALIDATED", "VALIDATED"]


def test_a_windows_benign_run_judges_only_windows_detections(tmp_path):
    root = mini_repository(tmp_path, {"5715": 1})
    metadata = root / "detections" / "metadata"
    common = {key: "text" for key in model.REQUIRED}
    (metadata / "windows.yml").write_text(json.dumps({"detections": [
        {**common, "id": "DET-903", "category": "Execution", "platforms": ["windows"], "rules": ["3"],
         "attack": [{"technique": "T1033", "tactic": "discovery"}]}]}), encoding="utf-8")
    rules = root / "detections" / "wazuh"
    (rules / "2-soclab.xml").write_text('<group name="y,">' + RULE.format(id=3, level=3, det="903")
                                        + "</group>", encoding="utf-8")
    cases = root / "tests" / "detection-validation" / "cases"
    (cases / "windows.yml").write_text(json.dumps({"cases": [
        {"id": "LIVE-W90", "benign": True},
        {"id": "LIVE-W01", "expect": [{"detection": "DET-903", "rule": 3}]},
    ]}), encoding="utf-8")
    (root / "reports" / "validation-results" / "windows-live.json").write_text(json.dumps({
        "environment": {"run_at_utc": "2026-12-22T00:00:00Z", "rules_sha256": "0" * 64},
        "results": [{"id": "LIVE-W90", "passed": False, "fired": {"3": 2}},
                    {"id": "LIVE-W01", "passed": True, "fired": {"3": 1}}],
    }), encoding="utf-8")
    loaded = {d.id: d for d in model.load_detections(root)}
    assert loaded["DET-903"].status == "FAILED"  # its rule fired during the benign run
    assert sorted(t.case for t in loaded["DET-903"].tests) == ["LIVE-W01", "LIVE-W90"]
    # The Windows benign run is not a false-positive test of the Linux detections.
    assert all(t.case.startswith("LIVE-L") for t in loaded["DET-901"].tests)
    assert loaded["DET-901"].status == "VALIDATED"


def test_results_from_other_rules_are_flagged(tmp_path):
    root = mini_repository(tmp_path, {})
    (loaded, _) = model.load_detections(root)
    assert not model.results_are_current(loaded, model.rules_digest(root / "detections" / "wazuh"))
    assert model.results_are_current(loaded, "0" * 64)


def test_the_digest_matches_the_one_the_test_tools_record(tmp_path):
    (tmp_path / "b-soclab.xml").write_bytes(b"two")
    (tmp_path / "a-soclab.xml").write_bytes(b"one")
    (tmp_path / "other.xml").write_bytes(b"ignored")
    import hashlib

    expected = hashlib.sha256(b"a-soclab.xml\0one" + b"b-soclab.xml\0two").hexdigest()
    assert model.rules_digest(tmp_path) == expected
