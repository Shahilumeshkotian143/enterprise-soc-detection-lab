from soclab.common import iter_json_lines
from soclab.normalise import normalise


def events(fixtures):
    return {alert["id"]: normalise(alert) for alert in iter_json_lines(fixtures / "alerts.jsonl")}


def test_one_schema_for_linux_network_and_windows(fixtures):
    result = events(fixtures)

    login = result["1.1"]
    assert (login["category"], login["user"]) == ("authentication", "labadmin")
    assert login["src"] == {"ip": "203.0.113.50", "port": 51518}

    command = result["1.2"]
    assert (command["source"], command["category"]) == ("auditd", "process")
    assert command["process"]["command_line"] == "id"

    sensor = result["1.3"]
    assert (sensor["source"], sensor["category"]) == ("suricata", "network")
    assert sensor["dst"] == {"ip": "10.10.20.5", "port": 8080}

    powershell = result["1.4"]
    assert (powershell["source"], powershell["action"]) == ("sysmon", "event_1")
    # Wazuh stores Windows strings with doubled backslashes; the schema has the real path.
    assert powershell["process"]["parent"] == r"C:\Windows\explorer.exe"
    assert powershell["user"] == "SOCLAB\\jsmith"


def test_loopback_and_mapped_addresses_are_cleaned():
    mapped = {"data": {"win": {"system": {"eventID": "4624"},
                               "eventdata": {"ipAddress": "::ffff:10.10.20.101"}}}}
    assert normalise(mapped)["src"] == {"ip": "10.10.20.101"}
    local = {"data": {"srcip": "127.0.0.1"}}
    assert "src" not in normalise(local)


def test_audit_arguments_keep_their_order():
    execve = {f"a{n}": str(n) for n in range(12)}
    result = normalise({"data": {"audit": {"execve": execve}}})
    assert result["process"]["command_line"] == "0 1 2 3 4 5 6 7 8 9 10 11"


def test_unexpected_types_do_not_crash():
    assert normalise({"data": "a string", "rule": {"groups": None}})["category"] == "other"
    assert normalise({"data": {"win": {"eventdata": "text", "system": "text"}}})["category"] == "other"
