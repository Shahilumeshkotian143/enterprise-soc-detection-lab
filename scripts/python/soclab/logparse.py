"""Parse common log formats into one record shape.

Formats (auto-detected per line or file):
  syslog   RFC 3164 ("Dec 21 10:00:00 host sshd[1]: ...") and the ISO 8601 form
           Ubuntu 24.04 writes. SSH and sudo messages are broken into fields.
  json     one JSON object per line: Wazuh alerts.json, Suricata eve.json, Zeek JSON
  winxml   Windows event XML, for example: wevtutil qe Security /f:xml /c:50

Each record: {"timestamp", "host", "source", "event", "fields": {...}, "raw"}

Usage:
    soclab parse /var/log/auth.log -o auth.jsonl
    soclab parse alerts.json --format json --filter event=alert
"""
from __future__ import annotations

import argparse
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Iterable, Iterator

from .common import SocLabError, input_file, read_text, to_json, write_text

FORMATS = ("auto", "syslog", "json", "winxml")

SYSLOG = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\S+|[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<program>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<message>.*)$"
)

# (event name, pattern) pairs for messages worth splitting into fields.
MESSAGE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ssh_login_failed", re.compile(
        r"^Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) from (?P<src_ip>\S+) port (?P<src_port>\d+)")),
    ("ssh_invalid_user", re.compile(r"^Invalid user (?P<user>\S*) from (?P<src_ip>\S+)(?: port (?P<src_port>\d+))?")),
    ("ssh_login_success", re.compile(
        r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<src_ip>\S+) port (?P<src_port>\d+)")),
    ("sudo_not_in_sudoers", re.compile(r"^\s*(?P<user>\S+) : user NOT in sudoers ;.*?COMMAND=(?P<command>.+)$")),
    ("sudo_command", re.compile(
        r"^\s*(?P<user>\S+) : .*?USER=(?P<target_user>\S+) ;.*?COMMAND=(?P<command>.+)$")),
    ("user_created", re.compile(r"^new user: name=(?P<user>[^,]+), UID=(?P<uid>\d+)")),
    ("group_member_added", re.compile(r"^add '(?P<user>[^']+)' to group '(?P<group>[^']+)'")),
)


def parse_syslog_line(line: str) -> dict[str, Any] | None:
    match = SYSLOG.match(line.rstrip("\r\n"))
    if not match:
        return None
    parts = match.groupdict()
    message = parts["message"]
    record: dict[str, Any] = {
        "timestamp": parts["timestamp"],
        "host": parts["host"],
        "source": parts["program"],
        "event": "log",
        "fields": {"message": message},
        "raw": line.rstrip("\r\n"),
    }
    if parts["pid"]:
        record["fields"]["pid"] = int(parts["pid"])
    for event, pattern in MESSAGE_PATTERNS:
        found = pattern.search(message)
        if found:
            record["event"] = event
            record["fields"].update({k: v for k, v in found.groupdict().items() if v is not None})
            break
    return record


def parse_json_line(line: str) -> dict[str, Any] | None:
    try:
        value = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(value, dict):
        return None
    if "rule" in value and "agent" in value:  # Wazuh alert or archive entry
        event, source = "alert", "wazuh"
        agent = value["agent"]
        host = agent.get("name", "") if isinstance(agent, dict) else ""
    elif "event_type" in value:  # Suricata EVE
        event, source = str(value.get("event_type")), "suricata"
        host = value.get("host", "")
    elif "zeek_log" in value or "uid" in value and "ts" in value:  # Zeek
        event, source = str(value.get("zeek_log", "zeek")), "zeek"
        host = value.get("peer", "")
    else:
        event, source, host = "json", "json", value.get("host", "")
    return {
        "timestamp": value.get("timestamp") or value.get("ts") or value.get("@timestamp", ""),
        "host": host if isinstance(host, str) else json.dumps(host),
        "source": source,
        "event": event,
        "fields": value,
        "raw": line.strip(),
    }


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_windows_xml(text: str) -> Iterator[dict[str, Any]]:
    """Parse one or more <Event> elements (wevtutil XML output has no single root)."""
    upper = text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        raise SocLabError("Windows event XML must not contain DOCTYPE or ENTITY declarations")
    for chunk in re.findall(r"<Event[\s>].*?</Event>", text, re.S):
        try:
            root = ET.fromstring(chunk)
        except ET.ParseError:
            continue
        system: dict[str, Any] = {}
        data: dict[str, Any] = {}
        for section in root:
            name = _local_name(section.tag)
            if name == "System":
                for item in section:
                    key = _local_name(item.tag)
                    if key == "Provider":
                        system["Provider"] = item.get("Name", "")
                    elif key == "TimeCreated":
                        system["TimeCreated"] = item.get("SystemTime", "")
                    elif item.text:
                        system[key] = item.text
            elif name in ("EventData", "UserData"):
                for item in section.iter():
                    if item is section:
                        continue
                    key = item.get("Name") or _local_name(item.tag)
                    if item.text and item.text.strip():
                        data[key] = item.text
        event_id = system.get("EventID", "")
        yield {
            "timestamp": system.get("TimeCreated", ""),
            "host": system.get("Computer", ""),
            "source": system.get("Provider", "windows"),
            "event": f"windows_{event_id}",
            "fields": {**data, "EventID": event_id, "Channel": system.get("Channel", "")},
            "raw": chunk,
        }


def detect_format(text: str) -> str:
    head = text.lstrip()[:2000]
    if head.startswith("<?xml") or head.startswith("<Event"):
        return "winxml"
    if head.startswith("{"):
        return "json"
    return "syslog"


def parse(text: str, fmt: str = "auto") -> Iterator[dict[str, Any]]:
    if fmt == "auto":
        fmt = detect_format(text)
    if fmt == "winxml":
        yield from parse_windows_xml(text)
        return
    parser = parse_json_line if fmt == "json" else parse_syslog_line
    for line in text.splitlines():
        if line.strip():
            record = parser(line)
            if record:
                yield record


def matches(record: dict[str, Any], filters: Iterable[tuple[str, str]]) -> bool:
    for key, wanted in filters:
        actual = record.get(key, record["fields"].get(key))
        if str(actual) != wanted:
            return False
    return True


def parse_filter(value: str) -> tuple[str, str]:
    key, separator, wanted = value.partition("=")
    if not separator or not key:
        raise argparse.ArgumentTypeError("filters look like name=value")
    return key, wanted


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("files", nargs="+", type=input_file, help="log files ('-' for stdin)")
    parser.add_argument("--format", choices=FORMATS, default="auto")
    parser.add_argument("--filter", action="append", type=parse_filter, default=[], metavar="NAME=VALUE")
    parser.add_argument("--keep-raw", action="store_true", help="include the original line")
    parser.add_argument("--summary", action="store_true", help="print counts per event instead of records")
    parser.add_argument("-o", "--output", type=Path)


def run(args: argparse.Namespace) -> int:
    records = []
    for path in args.files:
        records.extend(r for r in parse(read_text(path), args.format) if matches(r, args.filter))
    if not args.keep_raw:
        for record in records:
            record.pop("raw", None)
    if args.summary:
        counts: dict[str, int] = {}
        for record in records:
            key = f"{record['source']}/{record['event']}"
            counts[key] = counts.get(key, 0) + 1
        write_text(to_json(dict(sorted(counts.items(), key=lambda item: -item[1]))), args.output)
        return 0
    write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in records), args.output)
    return 0
