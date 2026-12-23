"""Build synthetic telemetry in the wire format the Wazuh manager receives.

Why synthetic: the rules can be exercised on the real analysis engine without a
Windows endpoint and without performing any attack. What this does NOT test is
whether an endpoint generates and forwards these events - see
documentation/validation-methodology.md.

Windows events are sent exactly as the Windows agent sends them (Wazuh 4.14
src/logcollector/read_win_event_channel.c): a JSON object holding the rendered event
XML, on the analysisd queue with message type 'f' and location 'EventChannel'.
Linux and network telemetry is sent as the lines logcollector would read (type '1'
with the file path as location).
"""
from __future__ import annotations

import datetime as dt
import json
from typing import Any, Mapping
from xml.sax.saxutils import escape

# channel key -> (channel, provider, provider GUID)
CHANNELS: dict[str, tuple[str, str, str]] = {
    "security": ("Security", "Microsoft-Windows-Security-Auditing",
                 "{54849625-5478-4994-a5ba-3e3b0328c30d}"),
    "eventlog": ("Security", "Microsoft-Windows-Eventlog",
                 "{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}"),
    "sysmon": ("Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon",
               "{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"),
    "system": ("System", "Service Control Manager",
               "{555908d1-a6d7-4695-8e1e-26931d2012f4}"),
    "powershell": ("Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-PowerShell",
                   "{a0c1853b-5c40-4b15-8766-3cf1c58f985a}"),
    "defender": ("Microsoft-Windows-Windows Defender/Operational",
                 "Microsoft-Windows-Windows Defender",
                 "{11cd958a-c507-4ef3-b3f2-5fd9dfbd2c78}"),
}

# Sysmon records the name compiled into each program (OriginalFileName). Built-in Wazuh
# rules match on it, so synthetic process events carry it like real ones do. Without it
# a lab rule can pass here and still be shadowed by a built-in rule on a real endpoint.
ORIGINAL_FILE_NAMES: dict[str, str] = {
    "7z.exe": "7z.exe", "auditpol.exe": "AUDITPOL.EXE", "bitsadmin.exe": "bitsadmin.exe",
    "certutil.exe": "CertUtil.exe", "cmd.exe": "Cmd.Exe", "cscript.exe": "cscript.exe",
    "hostname.exe": "hostname.exe", "ipconfig.exe": "ipconfig.exe", "mshta.exe": "MSHTA.EXE",
    "net.exe": "net.exe", "net1.exe": "net1.exe", "netsh.exe": "netsh.exe",
    "netstat.exe": "netstat.exe", "nltest.exe": "nltestrk.exe", "powershell.exe": "PowerShell.EXE",
    "pwsh.exe": "pwsh.dll", "quser.exe": "quser.exe", "reg.exe": "reg.exe",
    "regsvr32.exe": "REGSVR32.EXE", "rundll32.exe": "RUNDLL32.EXE", "schtasks.exe": "schtasks.exe",
    "systeminfo.exe": "sysinfo.exe", "tasklist.exe": "tasklist.exe", "wevtutil.exe": "wevtutil.exe",
    "whoami.exe": "whoami.exe", "wscript.exe": "wscript.exe",
}

AUDIT_SUCCESS = "0x8020000000000000"
AUDIT_FAILURE = "0x8010000000000000"
# Security event IDs that Windows records as audit failures.
FAILURE_EVENTS = {4625, 4771}


def _severity(channel_key: str, event_id: int) -> tuple[int, str]:
    """(Level, Keywords) as Windows would render them."""
    if channel_key == "security":
        return 0, AUDIT_FAILURE if event_id in FAILURE_EVENTS else AUDIT_SUCCESS
    if channel_key == "eventlog":
        return 4, "0x4020000000000000"
    if channel_key == "system":
        return 4, "0x8080000000000000"
    if channel_key == "powershell":
        return 5, "0x0"
    return 4, "0x8000000000000000"


def _attribute(name: str) -> str:
    """Quote an XML attribute value with SINGLE quotes, as the Windows event log does.

    This matters: the manager parses the JSON-escaped form of the event, so a
    double-quoted attribute arrives as Name=\\"x\\" and the whole event is rejected
    with "Could not read XML string".
    """
    value = str(name)
    # Some real names contain spaces ("Threat Name"), so only reject what would break XML.
    if not value or any(char in value for char in "'\"<>&\\"):
        raise ValueError(f"not a valid event field name: {value!r}")
    return f"'{value}'"


def windows_xml(
    channel_key: str,
    event_id: int,
    computer: str,
    data: Mapping[str, Any],
    record_id: int,
    when: dt.datetime,
) -> str:
    """Render one event the way the Windows event log API renders it."""
    if channel_key not in CHANNELS:
        raise ValueError(f"unknown channel {channel_key!r}; use one of {sorted(CHANNELS)}")
    channel, provider, guid = CHANNELS[channel_key]
    level, keywords = _severity(channel_key, event_id)
    if channel_key == "sysmon" and event_id == 1 and "OriginalFileName" not in data:
        program = str(data.get("Image", "")).rsplit("\\", 1)[-1].lower()
        if program in ORIGINAL_FILE_NAMES:
            data = {**data, "OriginalFileName": ORIGINAL_FILE_NAMES[program]}
    system = (
        f"<System><Provider Name='{provider}' Guid='{guid}'/><EventID>{event_id}</EventID>"
        f"<Version>0</Version><Level>{level}</Level><Task>0</Task><Opcode>0</Opcode>"
        f"<Keywords>{keywords}</Keywords>"
        f"<TimeCreated SystemTime='{when.strftime('%Y-%m-%dT%H:%M:%S.%f0Z')}'/>"
        f"<EventRecordID>{record_id}</EventRecordID><Correlation/>"
        "<Execution ProcessID='4' ThreadID='8'/>"
        f"<Channel>{channel}</Channel><Computer>{escape(computer)}</Computer><Security/></System>"
    )
    if channel_key == "eventlog":
        # 1102 carries UserData, not EventData.
        fields = "".join(f"<{k}>{escape(str(v))}</{k}>" for k, v in data.items())
        body = (
            "<UserData><LogFileCleared "
            "xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'>"
            f"{fields}</LogFileCleared></UserData>"
        )
    else:
        fields = "".join(
            f"<Data Name={_attribute(k)}>{escape(str(v))}</Data>" for k, v in data.items()
        )
        body = f"<EventData>{fields}</EventData>"
    return f"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>{system}{body}</Event>"


def windows_message(xml: str, message: str = "synthetic test event") -> bytes:
    """Queue datagram for a Windows event (message type 'f', location EventChannel)."""
    payload = json.dumps({"Message": message, "Event": xml})
    return b"f:EventChannel:" + payload.encode("utf-8")


def line_message(location: str, line: str) -> bytes:
    """Queue datagram for one line read from a log file (message type '1')."""
    if "\n" in line:
        raise ValueError("a log line cannot contain a newline")
    # analysisd splits "type:location:message" on ':', so escape colons in the location.
    escaped = location.replace(":", "|:")
    return f"1:{escaped}:{line}".encode("utf-8")


def syslog_line(host: str, program: str, pid: int, text: str, when: dt.datetime) -> str:
    stamp = f"{when.strftime('%b')} {when.day:2d} {when.strftime('%H:%M:%S')}"
    return f"{stamp} {host} {program}[{pid}]: {text}"
