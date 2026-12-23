"""Summarise Wazuh alerts as a security report (Markdown).

Usage:
    soclab report alerts.json -o reports/local/today.md
    soclab report alerts.json --since 2026-12-21T12:00:00

The report answers the first triage questions: what fired, how serious, on which
machines, which correlations exist, and from which addresses. Field values come from
monitored systems and may be attacker-controlled, so they are escaped.
"""
from __future__ import annotations

import argparse
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

from .common import SocLabError, input_file, iter_json_lines, md_escape, write_text
from .enrich import DETECTION, asset_of, is_sensor_alert, priority
from .inventory import find_asset, load_assets
from .normalise import clean_windows

CORRELATIONS = {"DET-018", "DET-028", "DET-038", "DET-054", "DET-055", "DET-056"}
ADDRESS_FIELDS = (("data", "srcip"), ("data", "src_ip"), ("data", "win", "eventdata", "ipAddress"))


def _get(value: Any, *path: str) -> Any:
    for key in path:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def host_of(alert: dict[str, Any], assets: list[dict[str, Any]]) -> str:
    """The machine to list an alert under: never the sensor that merely saw the traffic."""
    data = alert.get("data") or {}
    if data.get("asset"):  # correlation events name the machine themselves
        return str(data["asset"])
    asset = asset_of(alert, assets)
    if asset:
        return str(asset["name"])
    if is_sensor_alert(alert):
        return str(data.get("src_ip") or "unknown")
    return str(_get(alert, "agent", "name") or "unknown")


def summarise(alerts: Iterable[dict[str, Any]], assets: list[dict[str, Any]],
              since: str = "") -> dict[str, Any]:
    detections: dict[str, dict[str, Any]] = {}
    hosts: dict[str, dict[str, Any]] = defaultdict(lambda: {"alerts": 0, "level": 0})
    addresses: Counter[str] = Counter()
    correlations = []
    total = 0
    first, last = "", ""
    for alert in alerts:
        when = str(alert.get("timestamp", ""))
        if since and when < since:
            continue
        total += 1
        first = min(first or when, when)
        last = max(last, when)
        rule = alert.get("rule") or {}
        description = str(rule.get("description", ""))
        if "win" in (alert.get("data") or {}):
            # Windows values reach the rule description JSON-escaped (C:\\Windows).
            description = clean_windows(description)
        match = DETECTION.match(description)
        if not match:
            continue
        name = match.group(1)
        level = int(rule.get("level", 0) or 0)
        host = host_of(alert, assets)
        entry = detections.setdefault(
            name, {"count": 0, "level": 0, "first": when, "last": when, "hosts": set(), "example": ""})
        entry["count"] += 1
        entry["level"] = max(entry["level"], level)
        entry["first"] = min(entry["first"], when)
        entry["last"] = max(entry["last"], when)
        entry["hosts"].add(host)
        entry["example"] = description
        hosts[host]["alerts"] += 1
        hosts[host]["level"] = max(hosts[host]["level"], level)
        for path in ADDRESS_FIELDS:
            address = _get(alert, *path)
            if address and address not in ("-", "127.0.0.1", "::1"):
                addresses[str(address)] += 1
                break
        if name in CORRELATIONS:
            correlations.append((when, name, host, description))
    for host, info in hosts.items():
        asset = find_asset(assets, host)
        info["criticality"] = int(asset["criticality"]) if asset else None
        info["priority"] = priority(info["level"], info["criticality"] or 3)
    return {"total": total, "first": first, "last": last, "detections": detections,
            "hosts": dict(hosts), "addresses": addresses, "correlations": sorted(correlations)}


def render(summary: dict[str, Any]) -> str:
    lines = [
        "# Security alert report", "",
        f"- Period: {summary['first'] or '-'} to {summary['last'] or '-'}",
        f"- Alerts read: {summary['total']}",
        f"- Lab detections raised: {sum(d['count'] for d in summary['detections'].values())} "
        f"({len(summary['detections'])} different detections)",
        "", "## Hosts, most urgent first", "",
        "| Host | Priority | Highest level | Criticality | Lab alerts |", "|---|---|---|---|---|",
    ]
    for host, info in sorted(summary["hosts"].items(), key=lambda i: (i[1]["priority"], -i[1]["level"])):
        lines.append(f"| {md_escape(host)} | {info['priority']} | {info['level']} | "
                     f"{info['criticality'] or 'not in inventory'} | {info['alerts']} |")
    lines += ["", "## Correlations", ""]
    if summary["correlations"]:
        lines += ["| Time | Detection | Host | Description |", "|---|---|---|---|"]
        lines += [f"| {md_escape(w)} | {d} | {md_escape(h)} | {md_escape(text)} |"
                  for w, d, h, text in summary["correlations"]]
    else:
        lines.append("None.")
    lines += ["", "## Detections", "",
              "| Detection | Count | Highest level | Hosts | First seen | Last seen |",
              "|---|---|---|---|---|---|"]
    for name, info in sorted(summary["detections"].items(), key=lambda i: (-i[1]["level"], i[0])):
        lines.append(
            f"| {name} | {info['count']} | {info['level']} | "
            f"{md_escape(', '.join(sorted(info['hosts'])))} | {md_escape(info['first'])} | "
            f"{md_escape(info['last'])} |")
    lines += ["", "## Source addresses in lab detections", ""]
    if summary["addresses"]:
        lines += ["| Address | Alerts |", "|---|---|"]
        lines += [f"| {md_escape(a)} | {n} |" for a, n in summary["addresses"].most_common(10)]
    else:
        lines.append("None.")
    lines += ["", "Priority: highest rule level x asset criticality (P1 highest). This report "
              "does not decide whether an alert is a true positive - follow the playbooks."]
    return "\n".join(lines) + "\n"


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("alerts", type=input_file, nargs="+", help="Wazuh alerts.json file(s)")
    parser.add_argument("--assets", type=input_file, help="asset file (default: architecture/assets.yml)")
    parser.add_argument("--since", default="", help="ignore alerts before this time (ISO 8601 prefix)")
    parser.add_argument("-o", "--output", type=Path, help="output file (default: stdout)")


def run(args: argparse.Namespace) -> int:
    if args.since and not re.match(r"^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}(:\d{2})?)?$", args.since):
        raise SocLabError("--since must look like 2026-12-21 or 2026-12-21T12:00:00")
    assets = load_assets(args.assets)
    alerts = (alert for path in args.alerts for alert in iter_json_lines(path))
    write_text(render(summarise(alerts, assets, args.since)), args.output)
    return 0
