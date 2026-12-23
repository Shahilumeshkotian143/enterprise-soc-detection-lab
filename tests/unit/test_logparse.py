import json

import pytest

from soclab import logparse
from soclab.__main__ import main
from soclab.common import SocLabError


def test_syslog_messages_are_split_into_fields(fixtures):
    rows = list(logparse.parse((fixtures / "auth.log").read_text(encoding="utf-8")))
    assert [r["event"] for r in rows] == [
        "ssh_login_failed", "ssh_login_failed", "ssh_login_success", "sudo_command",
        "user_created", "group_member_added", "log",
    ]
    assert rows[0]["fields"]["user"] == "admin"  # "invalid user" is not part of the name
    assert rows[0]["fields"]["src_ip"] == "203.0.113.50"
    assert rows[3]["fields"]["command"] == "/usr/bin/id"
    assert rows[5]["fields"]["group"] == "sudo"
    assert rows[6]["host"] == "corp-lnx01"  # the older RFC 3164 form
    assert rows[6]["fields"]["pid"] == 1400


def test_windows_xml_with_several_events_and_no_single_root(fixtures):
    rows = list(logparse.parse((fixtures / "windows-events.xml").read_text(encoding="utf-8")))
    assert [r["event"] for r in rows] == ["windows_4625", "windows_1"]
    assert rows[0]["host"] == "corp-ws01.soclab.test"
    assert rows[0]["fields"]["IpAddress"] == "203.0.113.50"
    assert rows[1]["fields"]["CommandLine"] == "whoami /all"
    assert rows[1]["source"] == "Microsoft-Windows-Sysmon"


def test_xml_with_a_document_type_is_refused():
    hostile = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><Event></Event>'
    with pytest.raises(SocLabError):
        list(logparse.parse(hostile, "winxml"))


def test_json_lines_are_labelled_by_their_source():
    text = "\n".join([
        json.dumps({"rule": {"id": "1"}, "agent": {"name": "corp-lnx01"}}),
        json.dumps({"event_type": "alert"}),
        json.dumps({"zeek_log": "conn", "ts": 1}),
        "not json",
        "[1, 2]",
    ])
    rows = list(logparse.parse(text, "json"))
    assert [r["source"] for r in rows] == ["wazuh", "suricata", "zeek"]


def test_json_with_unexpected_types_does_not_crash():
    (row,) = logparse.parse('{"rule": 1, "agent": "not-an-object"}', "json")
    assert row["host"] == ""


def test_filters():
    record = {"event": "ssh_login_failed", "fields": {"user": "admin"}}
    assert logparse.matches(record, [logparse.parse_filter("user=admin")])
    assert not logparse.matches(record, [logparse.parse_filter("event=log")])
    with pytest.raises(Exception):
        logparse.parse_filter("no-equals-sign")


def test_command_line_summary(fixtures, tmp_path):
    output = tmp_path / "summary.json"
    assert main(["parse", str(fixtures / "auth.log"), "--summary", "-o", str(output)]) == 0
    assert json.loads(output.read_text(encoding="utf-8"))["sshd/ssh_login_failed"] == 2
