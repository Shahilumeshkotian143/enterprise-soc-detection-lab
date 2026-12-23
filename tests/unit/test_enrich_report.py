"""Alert enrichment and the security report."""
import json

import pytest

from soclab import enrich, report
from soclab.__main__ import main
from soclab.attack import AttackReference
from soclab.common import iter_json_lines
from soclab.inventory import load_assets


@pytest.fixture
def alerts(fixtures):
    return list(iter_json_lines(fixtures / "alerts.jsonl"))


@pytest.fixture
def assets(root):
    return load_assets(root / "architecture" / "assets.yml")


@pytest.mark.parametrize("level, criticality, expected", [
    (10, 5, "P1"), (12, 3, "P2"), (8, 3, "P3"), (3, 3, "P4"),
])
def test_priority(level, criticality, expected):
    assert enrich.priority(level, criticality) == expected


def test_enrich_adds_asset_and_current_techniques(alerts, assets):
    reference = AttackReference.load()
    result = {a["id"]: enrich.enrich(a, assets, reference, set())["soclab"] for a in alerts}
    assert result["1.2"]["asset"]["name"] == "corp-lnx01"
    assert result["1.3"]["asset"]["name"] == "corp-lnx01"  # sensor alert: found by address
    assert result["1.3"]["detection"] == "DET-049"
    assert [t["id"] for t in result["1.4"]["techniques"]] == ["T1059.001"]  # T1086 is revoked


def test_enrich_scores_a_correlation_against_the_machine_it_names(assets):
    # DET-056 is raised on the manager (agent soc-siem01, criticality 5) but is about the
    # endpoint named in data.asset; scoring it against the manager would make it P1.
    reference = AttackReference.load()
    correlation = {
        "agent": {"id": "000", "name": "soc-siem01"},
        "rule": {"id": "101100", "level": 14, "description": "DET-056: corp-lnx01: test"},
        "data": {"asset": "corp-lnx01", "soclab_correlation": "endpoint_network"},
    }
    context = enrich.enrich(correlation, assets, reference, set())["soclab"]
    assert context["asset"]["name"] == "corp-lnx01"
    assert context["priority"] == "P2"  # 14 x 3 = 42
    unlisted = {**correlation, "data": {**correlation["data"], "asset": "lab-unlisted"}}
    context = enrich.enrich(unlisted, assets, reference, set())["soclab"]
    assert context["asset"] is None
    assert context["priority"] == "P2"  # unknown machine: criticality 3, not the manager's 5


@pytest.mark.parametrize("value, indicator", [
    ("10.10.20.20", "10.10.20.20"),
    ("10.10.20.20:4444", "10.10.20.20"),
    ("http://update.soclab-c2.test:8080/gate", "soclab-c2.test"),
    ("soclab-c2.test:443", "soclab-c2.test"),
    ("Query: UPDATE.SOCLAB-C2.TEST.", "soclab-c2.test"),
])
def test_indicator_matching(value, indicator):
    assert enrich.matches({"data": {"field": value}}, {indicator}) == [indicator]


def test_indicator_matching_needs_a_whole_value():
    assert enrich.matches({"data": {"field": "110.10.20.20 notsoclab-c2.test"}},
                          {"10.10.20.20", "soclab-c2.test"}) == []


def test_enrich_command_reads_an_indicator_list(fixtures, tmp_path):
    indicators = tmp_path / "iocs.txt"
    indicators.write_text("soclab-c2.test  # test domain\n", encoding="utf-8")
    output = tmp_path / "enriched.jsonl"
    assert main(["enrich", str(fixtures / "alerts.jsonl"), "--indicators", str(indicators),
                 "-o", str(output)]) == 0
    rows = {r["id"]: r for r in map(json.loads, output.read_text(encoding="utf-8").splitlines())}
    assert rows["1.3"]["soclab"]["indicator_matches"] == ["soclab-c2.test"]


def test_report_attributes_network_alerts_to_the_machine_not_the_sensor(alerts, assets):
    summary = report.summarise(alerts, assets)
    assert summary["total"] == 4
    assert set(summary["detections"]) == {"DET-001", "DET-041", "DET-049"}
    assert summary["detections"]["DET-049"]["hosts"] == {"corp-lnx01"}
    assert "soc-siem01" not in summary["hosts"]
    assert summary["addresses"]["10.10.20.20"] == 1


def test_report_since_and_correlations(assets):
    correlation = {
        "timestamp": "2026-12-21T10:00:00.000+0000", "agent": {"id": "000", "name": "soc-siem01"},
        "rule": {"id": "101100", "level": 14, "description": "DET-056: corp-lnx01: see http://evil.test"},
        "data": {"asset": "corp-lnx01", "soclab_correlation": "endpoint_network"},
    }
    old = {**correlation, "timestamp": "2026-12-20T10:00:00.000+0000"}
    summary = report.summarise([old, correlation], assets, since="2026-12-21")
    assert summary["total"] == 1
    assert [c[1:3] for c in summary["correlations"]] == [("DET-056", "corp-lnx01")]
    text = report.render(summary)
    assert "DET-056" in text and "://" not in text


def test_report_command(fixtures, tmp_path):
    output = tmp_path / "report.md"
    assert main(["report", str(fixtures / "alerts.jsonl"), "-o", str(output)]) == 0
    assert "## Hosts, most urgent first" in output.read_text(encoding="utf-8")
    assert main(["report", str(fixtures / "alerts.jsonl"), "--since", "yesterday"]) == 1
