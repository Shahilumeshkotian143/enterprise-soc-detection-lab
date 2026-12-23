"""Convert Wazuh alerts from any source into one common event schema.

Windows, Linux, Zeek, Suricata and file-integrity events name the same things
differently (ipAddress, srcip, src_ip ...). One schema makes searching, enrichment and
correlation possible. Only fields that have a value are written:

  timestamp, source, category, action, host, user,
  src{ip,port}, dst{ip,port}, process{name,command_line,parent,id},
  file{path,sha256}, dns{query}, rule{id,level,description,techniques,groups}

Usage:
    soclab normalise alerts.json -o events.jsonl
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

from .common import input_file, iter_json_lines, write_text


def clean_windows(value: Any) -> Any:
    """Wazuh stores Windows event strings JSON-escaped: undo the doubled backslashes."""
    if isinstance(value, str):
        return value.replace("\\\\", "\\").replace('\\"', '"')
    return value


def _get(data: dict[str, Any], path: str) -> Any:
    current: Any = data
    for part in path.split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(part)
    return current


def _first(data: dict[str, Any], *paths: str) -> Any:
    for path in paths:
        value = _get(data, path)
        if value not in (None, "", "-"):
            return value
    return None


def _prune(value: Any) -> Any:
    if isinstance(value, dict):
        cleaned = {k: _prune(v) for k, v in value.items()}
        return {k: v for k, v in cleaned.items() if v not in (None, "", [], {})}
    return value


def _port(value: Any) -> int | None:
    return int(value) if str(value).isdigit() else None


def _mapping(value: Any) -> dict[str, Any]:
    """Telemetry is not trustworthy: anything that should be an object may be something else."""
    return value if isinstance(value, dict) else {}


def _category(alert: dict[str, Any], data: dict[str, Any], win_event: str) -> str:
    groups = set(_get(alert, "rule.groups") or [])
    zeek = data.get("zeek_log")
    if zeek == "dns" or win_event == "22" or data.get("event_type") == "dns":
        return "dns"
    if zeek in ("conn", "http", "ssl", "ssh") or data.get("event_type") or win_event == "3":
        return "network"
    if "syscheck" in alert or win_event in ("11", "15"):
        return "file"
    if win_event in ("12", "13", "14"):
        return "registry"
    if win_event in ("4720", "4722", "4726", "4728", "4732", "4756") or groups & {"adduser", "account_changed"}:
        return "account"
    if win_event in ("4624", "4625", "4634", "4672", "4769") or groups & {
        "authentication_success", "authentication_failed", "authentication_failures", "sshd", "sudo"
    }:
        return "authentication"
    if win_event == "1" or _get(data, "audit.exe") or _get(data, "win.eventdata.commandLine"):
        return "process"
    return "other"


def _audit_command(audit: dict[str, Any]) -> str | None:
    execve = audit.get("execve")
    if not isinstance(execve, dict):
        return audit.get("command")
    arguments = []
    for key in sorted((k for k in execve if re.fullmatch(r"a\d+", k)), key=lambda k: int(k[1:])):
        arguments.append(str(execve[key]))
    return " ".join(arguments) or None


def normalise(alert: dict[str, Any]) -> dict[str, Any]:
    """Convert one Wazuh alert (or archived event) to the common schema."""
    data = _mapping(alert.get("data"))
    win_data = {k: clean_windows(v) for k, v in _mapping(_get(data, "win.eventdata")).items()}
    win_system = _mapping(_get(data, "win.system"))
    win_event = str(win_system.get("eventID", ""))
    audit = _mapping(data.get("audit"))
    syscheck = _mapping(alert.get("syscheck"))

    if win_system:
        source = "sysmon" if "Sysmon" in str(win_system.get("providerName", "")) else "windows"
    elif data.get("zeek_log"):
        source = "zeek"
    elif data.get("event_type"):
        source = "suricata"
    elif syscheck:
        source = "fim"
    elif audit:
        source = "auditd"
    else:
        source = str(_get(alert, "decoder.name") or "wazuh")

    host = win_system.get("computer") or _get(alert, "agent.name")
    action = (
        f"event_{win_event}" if win_event
        else data.get("zeek_log") or data.get("event_type") or syscheck.get("event") or audit.get("type")
    )
    event = {
        "timestamp": alert.get("timestamp"),
        "source": source,
        "category": _category(alert, data, win_event),
        "action": action,
        "host": host,
        "agent": _get(alert, "agent.name"),
        "user": win_data.get("user") or win_data.get("targetUserName") or win_data.get("subjectUserName")
        or _first(data, "dstuser", "srcuser") or audit.get("auid") or _get(syscheck, "uname_after"),
        "src": {
            "ip": win_data.get("ipAddress") or win_data.get("sourceIp") or _first(data, "src_ip", "srcip"),
            "port": _port(win_data.get("sourcePort") or _first(data, "src_port", "srcport")),
        },
        "dst": {
            "ip": win_data.get("destinationIp") or _first(data, "dest_ip", "dstip"),
            "port": _port(win_data.get("destinationPort") or _first(data, "dest_port", "dstport")),
        },
        "process": {
            "name": win_data.get("image") or win_data.get("newProcessName") or audit.get("exe"),
            "command_line": win_data.get("commandLine") or win_data.get("scriptBlockText") or _audit_command(audit),
            "parent": win_data.get("parentImage"),
            "id": win_data.get("processGuid") or win_data.get("processId") or audit.get("pid"),
        },
        "file": {
            "path": win_data.get("targetFilename") or syscheck.get("path") or _get(audit, "file.name"),
            "sha256": syscheck.get("sha256_after"),
        },
        "dns": {"query": win_data.get("queryName") or data.get("query") or _get(data, "dns.rrname")},
        "rule": {
            "id": _get(alert, "rule.id"),
            "level": _get(alert, "rule.level"),
            "description": _get(alert, "rule.description"),
            "techniques": _get(alert, "rule.mitre.id"),
            "groups": _get(alert, "rule.groups"),
        },
    }
    if event["src"]["ip"] in ("-", "::1", "127.0.0.1"):
        event["src"]["ip"] = None
    if isinstance(event["src"]["ip"], str) and event["src"]["ip"].startswith("::ffff:"):
        event["src"]["ip"] = event["src"]["ip"][7:]
    return _prune(event)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("files", nargs="+", type=input_file, help="Wazuh alerts.json files")
    parser.add_argument("-o", "--output", type=Path)


def run(args: argparse.Namespace) -> int:
    lines = []
    for path in args.files:
        lines.extend(json.dumps(normalise(alert), ensure_ascii=False) for alert in iter_json_lines(path))
    write_text("\n".join(lines), args.output)
    return 0
