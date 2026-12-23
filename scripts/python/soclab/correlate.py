"""Join endpoint detections with network indicators for the same machine (DET-056).

Wazuh can only correlate events that share a field name and value. An endpoint alert
names a host; a sensor alert names IP addresses. This tool maps both to the asset
inventory and writes one JSON line per pair, which Wazuh reads back (rule 101100).

Usage:
    soclab correlate --alerts alerts.json
        one-off analysis: print every pair in the file
    soclab correlate --alerts /var/ossec/logs/alerts/alerts.json \\
            --state /var/lib/soclab/correlator.json \\
            --output /var/log/soclab/correlations.json
        incremental: only new alerts are read; run it from a timer on the manager

It reads and writes local files only.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import logging
import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable

from .common import SocLabError, input_file, load_json
from .inventory import find_asset, load_assets

LOG = logging.getLogger("soclab.correlate")

DETECTION = re.compile(r"^(DET-\d{3}):")
NETWORK_GROUP = "soclab_network_indicator"
DEFAULT_WINDOW = 600


@dataclass(frozen=True)
class Candidate:
    kind: str  # "endpoint" or "network"
    asset: str
    when: float  # seconds since the epoch
    rule: str
    detection: str
    description: str
    alert_id: str
    src_ip: str = ""
    dest_ip: str = ""
    community_id: str = ""


def parse_time(value: str) -> float | None:
    """Wazuh writes 2026-12-21T12:27:00.676+0000."""
    try:
        return dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
    except (TypeError, ValueError):
        return None


def iso(seconds: float) -> str:
    return dt.datetime.fromtimestamp(seconds, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def classify(alert: dict[str, Any], assets: list[dict[str, Any]]) -> Candidate | None:
    """Turn an alert into a correlation candidate, or None if it cannot take part."""
    rule = alert.get("rule") or {}
    match = DETECTION.match(str(rule.get("description", "")))
    when = parse_time(alert.get("timestamp", ""))
    if not match or when is None or match.group(1) == "DET-056":
        return None
    data = alert.get("data") or {}
    from_sensor = "zeek_log" in data or "event_type" in data
    common = {
        "when": when, "rule": str(rule.get("id", "")), "detection": match.group(1),
        "description": str(rule.get("description", ""))[:300], "alert_id": str(alert.get("id", "")),
    }
    if from_sensor:
        if NETWORK_GROUP not in (rule.get("groups") or []):
            return None
        source, destination = str(data.get("src_ip", "")), str(data.get("dest_ip", ""))
        # Either end can be the lab machine: a signature may match a server's reply.
        asset = find_asset(assets, None, source) or find_asset(assets, None, destination)
        if asset is None:
            return None
        return Candidate("network", str(asset["name"]), src_ip=source, dest_ip=destination,
                         community_id=str(data.get("community_id", "")), **common)
    agent = alert.get("agent") or {}
    if agent.get("id") == "000":  # the manager itself is not an endpoint under attack
        return None
    asset = find_asset(assets, agent.get("name"), agent.get("ip"))
    name = str(asset["name"]) if asset else str(agent.get("name", ""))
    return Candidate("endpoint", name, **common) if name else None


def correlate(candidates: Iterable[Candidate], new: Iterable[Candidate],
              reported: dict[str, float], window: int) -> list[dict[str, Any]]:
    """Pair each new candidate with candidates of the other kind for the same asset.

    "reported" remembers pairs already written, so one asset, endpoint rule and network
    rule raise at most one correlation per window. It is updated in place.
    """
    pool = list(candidates)
    events = []
    for item in sorted(new, key=lambda c: c.when):
        for other in pool:
            if other.kind == item.kind or other.asset.lower() != item.asset.lower():
                continue
            gap = abs(item.when - other.when)
            if gap > window:
                continue
            endpoint, network = (item, other) if item.kind == "endpoint" else (other, item)
            key = f"{endpoint.asset.lower()}|{endpoint.rule}|{network.rule}"
            latest = max(endpoint.when, network.when)
            if key in reported and abs(latest - reported[key]) <= window:
                continue
            reported[key] = latest
            events.append({
                "soclab_correlation": "endpoint_network",
                "asset": endpoint.asset,
                "window_seconds": window,
                "seconds_apart": int(gap),
                "endpoint_detection": endpoint.detection,
                "endpoint_rule": endpoint.rule,
                "endpoint_description": endpoint.description,
                "endpoint_alert_id": endpoint.alert_id,
                "endpoint_time": iso(endpoint.when),
                "network_detection": network.detection,
                "network_rule": network.rule,
                "network_description": network.description,
                "network_alert_id": network.alert_id,
                "network_time": iso(network.when),
                "network_src_ip": network.src_ip,
                "network_dest_ip": network.dest_ip,
                "community_id": network.community_id,
            })
    return events


def read_new(path: Path, state: dict[str, Any]) -> list[dict[str, Any]]:
    """Alerts appended since the last run. Updates the file position in "state"."""
    try:
        status = path.stat()
        offset = int(state.get("offset", 0))
        # A new file (daily rotation) or a truncated one is read from the start.
        if state.get("inode") != status.st_ino or status.st_size < offset:
            offset = 0
        with path.open("rb") as handle:
            handle.seek(offset)
            raw = handle.read()
    except OSError as exc:
        raise SocLabError(f"cannot read {path}: {exc}") from exc
    complete = raw.rfind(b"\n") + 1  # a line still being written is read next time
    state["inode"] = status.st_ino
    state["offset"] = offset + complete
    alerts = []
    for line in raw[:complete].splitlines():
        try:
            value = json.loads(line)
        except (UnicodeDecodeError, json.JSONDecodeError):
            LOG.warning("skipped a line that is not JSON")
            continue
        if isinstance(value, dict):
            alerts.append(value)
    return alerts


def run_once(alerts_path: Path, assets: list[dict[str, Any]], state: dict[str, Any],
             window: int) -> list[dict[str, Any]]:
    """One incremental pass; "state" is updated in place."""
    new = [c for c in (classify(a, assets) for a in read_new(alerts_path, state)) if c]
    kept = [Candidate(**c) for c in state.get("candidates", [])]
    pool = kept + new
    reported = dict(state.get("reported", {}))
    events = correlate(pool, new, reported, window)
    newest = max((c.when for c in pool), default=0.0)
    state["candidates"] = [asdict(c) for c in pool if newest - c.when <= window]
    state["reported"] = {k: v for k, v in reported.items() if newest - v <= window}
    return events


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--alerts", type=input_file, required=True, help="Wazuh alerts.json")
    parser.add_argument("--assets", type=input_file, help="asset file (default: architecture/assets.yml)")
    parser.add_argument("--window", type=int, default=DEFAULT_WINDOW,
                        help=f"seconds between the two alerts (default {DEFAULT_WINDOW})")
    parser.add_argument("--state", type=Path, help="remember position and pairs between runs")
    parser.add_argument("--output", type=Path, help="append JSON lines here (default: stdout)")


def run(args: argparse.Namespace) -> int:
    if args.window <= 0:
        raise SocLabError("--window must be a positive number of seconds")
    assets = load_assets(args.assets)
    state: dict[str, Any] = {}
    if args.state and args.state.is_file():
        state = load_json(args.state)
    events = run_once(args.alerts, assets, state, args.window)
    lines = "".join(json.dumps(event, separators=(",", ":")) + "\n" for event in events)
    try:
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            with args.output.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(lines)
        else:
            print(lines, end="")
        if args.state:
            # Saved after the events, so a failed write is retried rather than lost.
            args.state.parent.mkdir(parents=True, exist_ok=True)
            temporary = args.state.with_suffix(".tmp")
            temporary.write_text(json.dumps(state), encoding="utf-8")
            os.replace(temporary, args.state)
    except OSError as exc:
        raise SocLabError(f"cannot write results: {exc}") from exc
    LOG.info("%d correlation(s)", len(events))
    return 0
