"""Add asset, ATT&CK and indicator context to Wazuh alerts, and a triage priority.

Usage:
    soclab enrich alerts.json > enriched.jsonl
    soclab enrich alerts.json --indicators iocs.txt -o enriched.jsonl

Each output line is the original alert with a "soclab" object added. Everything is looked
up in local files: the asset inventory, the ATT&CK reference and, optionally, your own
indicator list (one IP address, domain or hash per line; "#" starts a comment).

Priority combines how severe the rule is with how important the machine is:
score = rule level x asset criticality (1-5). P1 >= 50, P2 >= 30, P3 >= 15, else P4.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

from .attack import AttackReference
from .common import input_file, iter_json_lines, read_text, write_text
from .inventory import find_asset, load_assets

DETECTION = re.compile(r"^(DET-\d{3}):")
UNKNOWN_CRITICALITY = 3  # an unlisted machine is treated as medium, not ignored
TOKEN = re.compile(r"[A-Za-z0-9_.:-]+")


def priority(level: int, criticality: int) -> str:
    score = level * criticality
    if score >= 50:
        return "P1"
    if score >= 30:
        return "P2"
    if score >= 15:
        return "P3"
    return "P4"


def load_indicators(path: Path | None) -> set[str]:
    if path is None:
        return set()
    values = set()
    for line in read_text(path).splitlines():
        value = line.split("#", 1)[0].strip().lower()
        if value:
            values.add(value)
    return values


def _strings(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [s for item in value.values() for s in _strings(item)]
    if isinstance(value, list):
        return [s for item in value for s in _strings(item)]
    return [str(value)]


def matches(alert: dict[str, Any], indicators: set[str]) -> list[str]:
    """Indicators that appear as a whole token (or domain suffix) in the event data."""
    if not indicators:
        return []
    found = set()
    for text in _strings([alert.get("data", {}), alert.get("syscheck", {})]):
        for token in TOKEN.findall(text.lower()):
            token = token.strip(".:-")
            if token.count(":") == 1:  # "address:port" or "name:port"; IPv6 has more colons
                token = token.split(":")[0]
            if token in indicators:
                found.add(token)
                continue
            labels = token.split(".")
            for index in range(1, len(labels) - 1):
                suffix = ".".join(labels[index:])
                if suffix in indicators:  # sub-domain of a listed domain
                    found.add(suffix)
    return sorted(found)


def is_sensor_alert(alert: dict[str, Any]) -> bool:
    data = alert.get("data") or {}
    return "zeek_log" in data or "event_type" in data


def asset_of(alert: dict[str, Any], assets: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The machine an alert is about.

    Correlation events are raised on the manager but name the machine themselves
    (data.asset); an unlisted name gives None, never the manager. Sensor alerts also come
    from the manager's own host, so there the addresses identify the machine.
    """
    named = (alert.get("data") or {}).get("asset")
    if named:
        return find_asset(assets, str(named))
    if is_sensor_alert(alert):
        data = alert["data"]
        return find_asset(assets, None, data.get("src_ip")) or find_asset(assets, None, data.get("dest_ip"))
    agent = alert.get("agent") or {}
    return find_asset(assets, agent.get("name"), agent.get("ip"))


def enrich(alert: dict[str, Any], assets: list[dict[str, Any]], reference: AttackReference,
           indicators: set[str]) -> dict[str, Any]:
    rule = alert.get("rule") or {}
    asset = asset_of(alert, assets)
    criticality = int(asset.get("criticality", UNKNOWN_CRITICALITY)) if asset else UNKNOWN_CRITICALITY
    level = int(rule.get("level", 0) or 0)
    detection = DETECTION.match(str(rule.get("description", "")))
    techniques = []
    for technique_id in (rule.get("mitre") or {}).get("id", []):
        technique = reference.technique(technique_id)
        if technique is None or not technique.current:
            continue  # legacy IDs are listed alongside current ones in the lab rules
        techniques.append({
            "id": technique_id,
            "name": reference.full_name(technique_id),
            "tactics": [reference.tactic_name(t) for t in technique.tactics],
        })
    context = {
        "detection": detection.group(1) if detection else None,
        "asset": {key: asset.get(key) for key in ("name", "role", "owner", "criticality")}
        if asset else None,
        "priority": priority(level, criticality),
        "techniques": techniques,
        "indicator_matches": matches(alert, indicators),
    }
    return {**alert, "soclab": context}


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("alerts", type=input_file, help="Wazuh alerts.json (JSON lines)")
    parser.add_argument("--assets", type=input_file, help="asset file (default: architecture/assets.yml)")
    parser.add_argument("--indicators", type=input_file, help="indicator list, one per line")
    parser.add_argument("-o", "--output", type=Path, help="output file (default: stdout)")


def run(args: argparse.Namespace) -> int:
    assets = load_assets(args.assets)
    reference = AttackReference.load()
    indicators = load_indicators(args.indicators)
    lines = [
        json.dumps(enrich(alert, assets, reference, indicators), ensure_ascii=False)
        for alert in iter_json_lines(args.alerts)
    ]
    write_text("\n".join(lines), args.output)
    return 0
