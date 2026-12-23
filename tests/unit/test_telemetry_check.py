"""The parts of the Milestone 1 telemetry check that need no lab."""
import json

import telemetry_check as tc

# Real output of "agent_control -l" on soc-siem01 (Wazuh 4.14.11), plus a Windows agent line
# in the same format.
AGENT_LIST = """
Wazuh agent_control. List of available agents:
   ID: 000, Name: soc-siem01 (server), IP: 127.0.0.1, Active/Local
   ID: 001, Name: corp-lnx01, IP: any, Active
   ID: 002, Name: corp-ws01, IP: any, Never connected

List of agentless devices:
"""

AGENT_INFO = """
Wazuh agent_control. Agent information:
   Agent ID:   002
   Agent Name: corp-ws01
   IP address: any
   Status:     Active

   Operating system:    Microsoft Windows 11 Enterprise Evaluation 10.0.26300.9457
   Client version:      Wazuh v4.14.11
"""


def aggregation(buckets):
    return {"aggregations": {"channels": {"buckets": buckets}}}


def test_the_agent_list_is_parsed():
    agents = tc.parse_agent_list(AGENT_LIST)
    assert agents["soc-siem01"] == {"id": "000", "ip": "127.0.0.1", "status": "Active/Local"}
    assert agents["corp-lnx01"]["status"] == "Active"
    assert agents["corp-ws01"] == {"id": "002", "ip": "any", "status": "Never connected"}


def test_agent_details_are_parsed_and_the_header_is_dropped():
    info = tc.parse_agent_info(AGENT_INFO)
    assert info["Agent Name"] == "corp-ws01" and info["Status"] == "Active"
    assert info["Client version"] == "Wazuh v4.14.11"
    assert not any(key.startswith("Wazuh agent_control") for key in info)


def test_queries_are_restricted_to_the_agent_and_the_window():
    query = tc.channel_query("corp-ws01", 90)
    assert {"term": {"agent.name": "corp-ws01"}} in query["query"]["bool"]["filter"]
    assert {"range": {"timestamp": {"gte": "now-90m"}}} in query["query"]["bool"]["filter"]
    sample = tc.sample_query("corp-ws01", 90, "Security")
    assert {"term": {"data.win.system.channel": "Security"}} in sample["query"]["bool"]["filter"]
    detections = tc.detection_query("corp-ws01", 90)
    assert {"prefix": {"rule.description": "DET-"}} in detections["query"]["bool"]["filter"]
    json.dumps([query, sample, detections])  # all of them are plain JSON


def test_channel_counts_come_from_the_aggregation():
    result = aggregation([
        {"key": "Security", "doc_count": 40,
         "event_ids": {"buckets": [{"key": "4624", "doc_count": 30}, {"key": "4672", "doc_count": 10}]}},
        {"key": "Microsoft-Windows-Sysmon/Operational", "doc_count": 7, "event_ids": {"buckets": []}},
    ])
    counts = tc.channel_counts(result)
    assert counts["Security"] == {"events": 40, "event_ids": {"4624": 30, "4672": 10}}
    assert counts["Microsoft-Windows-Sysmon/Operational"]["events"] == 7
    assert tc.channel_counts({}) == {}


def test_every_check_must_pass():
    agent = {"id": "002", "ip": "any", "status": "Active"}
    counts = {"Security": {"events": 40, "event_ids": {}},
              "Microsoft-Windows-Sysmon/Operational": {"events": 7, "event_ids": {}}}
    channels = list(tc.DEFAULT_CHANNELS)
    assert all(c["passed"] for c in tc.evaluate(agent, counts, channels, {"100303": 1}))
    # Each missing piece fails its own check, and only that one.
    no_sysmon = tc.evaluate(agent, {"Security": counts["Security"]}, channels, {"100303": 1})
    assert [c["passed"] for c in no_sysmon] == [True, False, True, True]
    no_detection = tc.evaluate(agent, counts, channels, {})
    assert [c["passed"] for c in no_detection] == [True, True, True, False]
    disconnected = tc.evaluate({**agent, "status": "Disconnected"}, counts, channels, {"100303": 1})
    assert [c["passed"] for c in disconnected] == [False, True, True, True]
    assert not tc.evaluate(None, counts, channels, {"100303": 1})[0]["passed"]


def test_the_markdown_report_shows_the_verdict_and_the_evidence():
    report = {
        "environment": {"run_at_utc": "2026-12-22T01:00:00Z", "wazuh_version": "v4.14.11",
                        "window_minutes": 120, "method": "read-only queries"},
        "agent": {"name": "corp-ws01", "id": "002", "status": "Active", "details": {}},
        "required_channels": ["Microsoft-Windows-Sysmon/Operational", "Security"],
        "checks": [{"check": "agent registered and Active", "passed": True, "detail": "ID 002, Active"},
                   {"check": "events from Security in the archives index", "passed": False, "detail": "0 events"}],
        "passed": False,
        "channels": {"Microsoft-Windows-Sysmon/Operational": {"events": 7, "event_ids": {"1": 5, "3": 2}}},
        "samples": {"Microsoft-Windows-Sysmon/Operational": {"data": {"win": {"system": {"eventID": "1"}}}}},
        "detections": {},
        "latest_detections": [],
    }
    text = tc.to_markdown(report)
    assert "Command" not in text  # reports written before the command was recorded
    assert "**FAIL** (1 of 2 checks passed)" in text
    assert "| Microsoft-Windows-Sysmon/Operational | 7 | 1 (5), 3 (2) |" in text
    assert "### Security\n\nNo event in the window." in text
    assert '"eventID": "1"' in text


def test_the_report_records_the_command_and_the_rules_without_local_paths(tmp_path):
    args = tc.argparse.Namespace(agent="corp-ws01", minutes=120, channel=None, manager="soc-siem01",
                                 state_dir=tmp_path / "state",
                                 results=tc.REPO / "reports" / "validation-results" / "m.json",
                                 markdown=tmp_path / "m.md")
    command = tc.command_line(args)
    assert command == ("python tests/detection-validation/telemetry_check.py --agent corp-ws01 --minutes 120 "
                       "--state-dir <labctl state dir> --results reports/validation-results/m.json "
                       "--markdown <path outside the repository>")
    assert str(tmp_path) not in command
    report = {
        "environment": {"run_at_utc": "2026-12-22T01:00:00Z", "wazuh_version": "v4.14.11", "command": command,
                        "rules_sha256": "ab" * 32, "window_minutes": 120, "method": "read-only queries"},
        "agent": {"name": "corp-ws01", "details": {}}, "required_channels": [], "checks": [], "passed": True,
        "channels": {}, "samples": {}, "detections": {}, "latest_detections": [],
    }
    text = tc.to_markdown(report)
    assert f"- Command: `{command}`" in text
    assert "ab" * 32 in text
