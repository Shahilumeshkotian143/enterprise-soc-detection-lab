"""DET-056: joining endpoint and network alerts for one machine."""
import json

import pytest

from soclab import correlate
from soclab.__main__ import main

ASSETS = [
    {"name": "corp-lnx01", "addresses": ["10.10.20.20"], "criticality": 3},
    {"name": "corp-ws01", "addresses": ["10.10.20.101"], "criticality": 2},
    {"name": "soc-siem01", "addresses": ["10.10.20.5"], "criticality": 5},
]


def stamp(seconds):
    return f"2026-12-21T09:{seconds // 60:02d}:{seconds % 60:02d}.000+0000"


def endpoint(seconds, agent="corp-lnx01", agent_id="001", rule="100820", text="DET-041: command"):
    return {"timestamp": stamp(seconds), "id": f"e{seconds}",
            "rule": {"id": rule, "description": text},
            "agent": {"id": agent_id, "name": agent}, "data": {}}


def sensor(seconds, src="10.10.20.20", dst="10.10.20.5", groups=(correlate.NETWORK_GROUP,)):
    return {"timestamp": stamp(seconds), "id": f"n{seconds}",
            "rule": {"id": "100905", "description": "DET-049: signature", "groups": list(groups)},
            "agent": {"id": "000", "name": "soc-siem01"},
            "data": {"event_type": "alert", "src_ip": src, "dest_ip": dst, "community_id": "1:x="}}


def events(alerts, window=600, reported=None):
    found = [c for c in (correlate.classify(a, ASSETS) for a in alerts) if c]
    return correlate.correlate(found, found, {} if reported is None else reported, window)


def test_one_pair_for_the_same_machine():
    (event,) = events([endpoint(0), sensor(90)])
    assert event["soclab_correlation"] == "endpoint_network"
    assert (event["asset"], event["seconds_apart"]) == ("corp-lnx01", 90)
    assert (event["endpoint_detection"], event["network_detection"]) == ("DET-041", "DET-049")
    assert event["community_id"] == "1:x="


def test_a_reply_from_a_server_is_matched_on_the_destination():
    (event,) = events([endpoint(0), sensor(5, src="203.0.113.9", dst="10.10.20.20")])
    assert event["asset"] == "corp-lnx01"


@pytest.mark.parametrize("alerts", [
    [endpoint(0), sensor(700)],                                  # outside the window
    [endpoint(0, agent="corp-ws01"), sensor(5)],                 # different machines
    [endpoint(0), sensor(5, groups=("soclab",))],                # not a network indicator
    [endpoint(0, agent="soc-siem01", agent_id="000"), sensor(5, src="10.10.20.5")],  # the manager
    [endpoint(0, text="DET-056: already a correlation"), sensor(5)],
    [endpoint(0, text="sshd: authentication success."), sensor(5)],
])
def test_alerts_that_must_not_pair(alerts):
    assert events(alerts) == []


def test_the_same_pair_is_reported_once_per_window():
    reported = {}
    assert len(events([endpoint(0), sensor(10), sensor(20), endpoint(30)], reported=reported)) == 1
    assert events([endpoint(40), sensor(50)], reported=reported) == []


def test_only_complete_new_lines_are_read(tmp_path):
    path = tmp_path / "alerts.json"
    path.write_bytes(b'{"id": "1"}\n{"id": "2"')
    state = {}
    assert [a["id"] for a in correlate.read_new(path, state)] == ["1"]
    with path.open("ab") as handle:
        handle.write(b'}\n')
    assert [a["id"] for a in correlate.read_new(path, state)] == ["2"]
    assert correlate.read_new(path, state) == []
    path.write_bytes(b'{"id": "3"}\n')  # rotated: shorter than the stored position
    assert [a["id"] for a in correlate.read_new(path, state)] == ["3"]


def test_command_line_is_incremental(tmp_path):
    alerts = tmp_path / "alerts.json"
    assets = tmp_path / "assets.yml"
    assets.write_text(json.dumps({"assets": ASSETS}), encoding="utf-8")
    state, output = tmp_path / "state.json", tmp_path / "out.json"
    arguments = ["correlate", "--alerts", str(alerts), "--assets", str(assets),
                 "--state", str(state), "--output", str(output)]

    alerts.write_text(json.dumps(endpoint(0)) + "\n", encoding="utf-8")
    assert main(arguments) == 0
    assert output.read_text(encoding="utf-8") == ""

    with alerts.open("a", encoding="utf-8") as handle:  # the network half arrives later
        handle.write(json.dumps(sensor(60)) + "\n")
    assert main(arguments) == 0
    assert main(arguments) == 0  # nothing new the second time
    lines = output.read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["asset"] for line in lines] == ["corp-lnx01"]


def test_the_window_must_be_positive(tmp_path):
    alerts = tmp_path / "alerts.json"
    alerts.write_text("", encoding="utf-8")
    assert main(["correlate", "--alerts", str(alerts), "--window", "0"]) == 1
