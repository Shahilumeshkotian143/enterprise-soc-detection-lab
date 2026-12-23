"""Build an asset inventory from the asset file and, optionally, from alerts.

Comparing the two answers two basic SOC questions: which expected machines send
nothing (a visibility gap), and which machines send data but are not on the list.

Usage:
    soclab inventory                                  # the documented assets
    soclab inventory --alerts alerts.json --format csv
"""
from __future__ import annotations

import argparse
import csv
import io
from pathlib import Path
from typing import Any, Iterable

from .common import SocLabError, input_file, iter_json_lines, load_yaml, md_escape, repo_root, to_json, write_text

FIELDS = ("name", "role", "os", "addresses", "criticality", "owner", "documented", "alerts", "last_seen")


def load_assets(path: Path | None = None) -> list[dict[str, Any]]:
    path = path or repo_root() / "architecture" / "assets.yml"
    document = load_yaml(path)
    assets = document.get("assets") if isinstance(document, dict) else None
    if not isinstance(assets, list):
        raise SocLabError(f"{path}: expected a top-level 'assets' list")
    seen: set[str] = set()
    for asset in assets:
        if not isinstance(asset, dict) or not asset.get("name"):
            raise SocLabError(f"{path}: every asset needs a name")
        name = str(asset["name"]).lower()
        if name in seen:
            raise SocLabError(f"{path}: duplicate asset {name}")
        seen.add(name)
        asset.setdefault("addresses", [])
        if not 1 <= int(asset.get("criticality", 1)) <= 5:
            raise SocLabError(f"{path}: {name}: criticality must be 1 to 5")
    return assets


def find_asset(assets: list[dict[str, Any]], host: str | None, address: str | None = None) -> dict[str, Any] | None:
    """Match on host name (with or without domain) first, then on IP address."""
    if host:
        short = host.split(".")[0].lower()
        for asset in assets:
            if str(asset["name"]).lower() == short:
                return asset
    if address:
        for asset in assets:
            if address in asset["addresses"]:
                return asset
    return None


def build(assets: list[dict[str, Any]], alerts: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = {
        str(a["name"]).lower(): {**a, "documented": "yes", "alerts": 0, "last_seen": ""} for a in assets
    }
    for alert in alerts:
        name = str((alert.get("agent") or {}).get("name", "")).split(".")[0].lower()
        if not name:
            continue
        row = rows.setdefault(
            name,
            {"name": name, "role": "", "os": "", "addresses": [], "criticality": "", "owner": "",
             "documented": "NO", "alerts": 0, "last_seen": ""},
        )
        row["alerts"] += 1
        row["last_seen"] = max(row["last_seen"], str(alert.get("timestamp", "")))
    return [{key: row.get(key, "") for key in FIELDS} for row in rows.values()]


def to_table(rows: list[dict[str, Any]], fmt: str) -> str:
    flat = [{**r, "addresses": " ".join(r["addresses"])} for r in rows]
    if fmt == "csv":
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(flat)
        return buffer.getvalue()
    header = "| " + " | ".join(FIELDS) + " |"
    lines = [header, "|" + "---|" * len(FIELDS)]
    lines += ["| " + " | ".join(md_escape(r[f]) for f in FIELDS) + " |" for r in flat]
    return "\n".join(lines)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--assets", type=input_file, help="asset file (default: architecture/assets.yml)")
    parser.add_argument("--alerts", type=input_file, action="append", default=[], help="Wazuh alerts.json")
    parser.add_argument("--format", choices=("markdown", "csv", "json"), default="markdown")
    parser.add_argument("-o", "--output", type=Path)


def run(args: argparse.Namespace) -> int:
    assets = load_assets(args.assets)
    alerts = [alert for path in args.alerts for alert in iter_json_lines(path)]
    rows = build(assets, alerts)
    write_text(to_json(rows) if args.format == "json" else to_table(rows, args.format), args.output)
    return 0
