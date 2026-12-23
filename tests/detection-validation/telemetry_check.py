#!/usr/bin/env python3
"""Check that the SIEM receives an endpoint's telemetry (the Milestone 1 evidence).

Reads only. Run it on the machine that manages the lab VMs, once the endpoint has run for
a while, and after the live Windows cases for the detection check:

    python tests/detection-validation/telemetry_check.py --agent corp-ws01 \\
        --state-dir <labctl state dir> --minutes 120 \\
        --results reports/validation-results/milestone1-telemetry.json \\
        --markdown reports/validation-results/milestone1-telemetry.md

It asks the Wazuh manager and indexer on soc-siem01:
  1. connectivity: is the agent registered and Active (agent_control)?
  2. ingestion and visibility: does the archives index (every event the manager received,
     alert or not) hold events from the agent in each required event channel within the
     time window? It counts them per channel and Event ID and keeps the newest event of each
     required channel as an example.
  3. detection: did at least one lab detection (an alert whose rule description starts
     with "DET-") fire for the agent within the window?

Milestone 1 needs all three, with the channels Microsoft-Windows-Sysmon/Operational and
Security (the defaults). Check 3 only shows that such an alert exists; that it came from a
real action is shown by live_validate.py with cases/windows-live.yml.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import logging
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from live_validate import REPO, RULES_DIGEST_COMMAND, Lab, ValidationError

LOG = logging.getLogger("telemetry_check")

SEARCH_SCRIPT = REPO / "scripts" / "bash" / "indexer-search.sh"
REMOTE_FOLDER = "/tmp/soclab"
ARCHIVES_INDEX = "wazuh-archives-4.x-*"
ALERTS_INDEX = "wazuh-alerts-4.x-*"
DEFAULT_CHANNELS = ("Microsoft-Windows-Sysmon/Operational", "Security")
SAMPLE_FIELDS = ["timestamp", "agent.name", "agent.id", "location", "rule.id", "rule.level",
                 "rule.description", "data.win.system"]
AGENT_NAME = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
AGENT_LINE = re.compile(r"ID:\s*(\d+),\s*Name:\s*(\S+?)(?:\s+\(server\))?,\s*IP:\s*([^,]+),\s*(\S.*)$")


# ----------------------------------------------------------------- parsing (no lab needed)

def parse_agent_list(text: str) -> dict[str, dict[str, str]]:
    """The output of 'agent_control -l' as {name: {id, ip, status}}."""
    agents = {}
    for line in text.splitlines():
        match = AGENT_LINE.search(line)
        if match:
            agent_id, name, ip, status = match.groups()
            agents[name] = {"id": agent_id, "ip": ip.strip(), "status": status.strip()}
    return agents


def parse_agent_info(text: str) -> dict[str, str]:
    """The 'Key: value' lines of 'agent_control -i <id>'."""
    info = {}
    for line in text.splitlines():
        key, separator, value = line.strip().partition(":")
        if separator and key and value.strip():
            info[key.strip()] = value.strip()
    return info


def window_filter(agent: str, minutes: int) -> list[dict[str, Any]]:
    return [{"term": {"agent.name": agent}}, {"range": {"timestamp": {"gte": f"now-{minutes}m"}}}]


def channel_query(agent: str, minutes: int) -> dict[str, Any]:
    """Events per Windows event channel, and per Event ID within each channel."""
    return {
        "size": 0,
        "query": {"bool": {"filter": window_filter(agent, minutes)}},
        "aggs": {"channels": {
            "terms": {"field": "data.win.system.channel", "size": 50},
            "aggs": {"event_ids": {"terms": {"field": "data.win.system.eventID", "size": 25}}},
        }},
    }


def sample_query(agent: str, minutes: int, channel: str) -> dict[str, Any]:
    """The newest event of one channel."""
    return {
        "size": 1,
        "sort": [{"timestamp": {"order": "desc"}}],
        "_source": SAMPLE_FIELDS,
        "query": {"bool": {"filter": [*window_filter(agent, minutes),
                                      {"term": {"data.win.system.channel": channel}}]}},
    }


def detection_query(agent: str, minutes: int) -> dict[str, Any]:
    """Lab detections for the agent: alerts per rule, and the newest five."""
    return {
        "size": 5,
        "sort": [{"timestamp": {"order": "desc"}}],
        "_source": ["timestamp", "rule.id", "rule.level", "rule.description", "agent.name"],
        "query": {"bool": {"filter": [*window_filter(agent, minutes),
                                      {"prefix": {"rule.description": "DET-"}}]}},
        "aggs": {"rules": {"terms": {"field": "rule.id", "size": 100}}},
    }


def channel_counts(result: dict[str, Any]) -> dict[str, dict[str, Any]]:
    buckets = result.get("aggregations", {}).get("channels", {}).get("buckets", [])
    return {
        bucket["key"]: {
            "events": bucket["doc_count"],
            "event_ids": {e["key"]: e["doc_count"] for e in bucket.get("event_ids", {}).get("buckets", [])},
        }
        for bucket in buckets
    }


def rule_counts(result: dict[str, Any]) -> dict[str, int]:
    buckets = result.get("aggregations", {}).get("rules", {}).get("buckets", [])
    return {bucket["key"]: bucket["doc_count"] for bucket in buckets}


def evaluate(agent: dict[str, str] | None, counts: dict[str, dict[str, Any]], channels: list[str],
             detections: dict[str, int]) -> list[dict[str, Any]]:
    status = agent.get("status", "not registered") if agent else "not registered"
    checks = [{
        "check": "agent registered and Active",
        "passed": status.startswith("Active"),
        "detail": f"ID {agent['id']}, {status}" if agent else status,
    }]
    for channel in channels:
        events = counts.get(channel, {}).get("events", 0)
        checks.append({"check": f"events from {channel} in the archives index", "passed": events > 0,
                       "detail": f"{events} events"})
    alerts = sum(detections.values())
    checks.append({
        "check": "at least one lab detection (DET-) alert for the agent",
        "passed": alerts > 0,
        "detail": f"{alerts} alerts from {len(detections)} rules" if alerts else "none",
    })
    return checks


def shown_path(path: Path | None) -> str | None:
    """A path as the report shows it: relative to the repository, never a local folder."""
    if path is None:
        return None
    try:
        return path.resolve().relative_to(REPO).as_posix()
    except ValueError:
        return "<path outside the repository>"


def command_line(args: argparse.Namespace) -> str:
    """The command that produced a report, without machine-specific paths."""
    parts = ["python", "tests/detection-validation/telemetry_check.py", "--agent", args.agent,
             "--minutes", str(args.minutes)]
    for channel in args.channel or []:
        parts += ["--channel", f"'{channel}'" if " " in channel else channel]
    if args.manager != "soc-siem01":
        parts += ["--manager", args.manager]
    if args.state_dir:
        parts += ["--state-dir", "<labctl state dir>"]
    for option, path in (("--results", args.results), ("--markdown", args.markdown)):
        if path:
            parts += [option, shown_path(path)]
    return " ".join(parts)


def to_markdown(report: dict[str, Any]) -> str:
    env, checks = report["environment"], report["checks"]
    passed = sum(check["passed"] for check in checks)
    lines = [
        f"# Telemetry check: {report['agent']['name']}",
        "",
        f"- Run (UTC): {env['run_at_utc']}",
        *([f"- Command: `{env['command']}`"] if env.get("command") else []),
        f"- Wazuh: {env['wazuh_version']}",
        *([f"- Lab rules deployed (SHA-256 of the soclab rule files): `{env['rules_sha256']}`"]
          if env.get("rules_sha256") else []),
        f"- Window: the last {env['window_minutes']} minutes before the run",
        f"- Method: {env['method']}",
        f"- Result: **{'PASS' if report['passed'] else 'FAIL'}** ({passed} of {len(checks)} checks passed)",
        "",
        "| Check | Result | Detail |",
        "|---|---|---|",
        *(f"| {c['check']} | {'PASS' if c['passed'] else 'FAIL'} | {c['detail']} |" for c in checks),
        "",
        "## Events per channel (archives index)",
        "",
        "| Channel | Events | Most frequent Event IDs (events) |",
        "|---|---|---|",
    ]
    for channel, data in sorted(report["channels"].items(), key=lambda item: -item[1]["events"]):
        top = ", ".join(f"{eid} ({n})" for eid, n in list(data["event_ids"].items())[:8])
        lines.append(f"| {channel} | {data['events']} | {top} |")
    if not report["channels"]:
        lines.append("| (none) | 0 | |")
    lines += ["", "## Lab detections for the agent (alerts index)", "",
              "| Rule | Alerts |", "|---|---|"]
    lines += [f"| {rule} | {count} |" for rule, count in sorted(report["detections"].items())] or ["| (none) | 0 |"]
    if report["latest_detections"]:
        lines += ["", "Newest lab detection alerts:", ""]
        lines += [f"- {a.get('timestamp')} rule {a.get('rule', {}).get('id')}: {a.get('rule', {}).get('description')}"
                  for a in report["latest_detections"]]
    lines += ["", "## Newest event of each required channel", ""]
    for channel in report["required_channels"]:
        sample = report["samples"].get(channel)
        lines += [f"### {channel}", ""]
        lines += ["```json", json.dumps(sample, indent=2), "```", ""] if sample else ["No event in the window.", ""]
    return "\n".join(lines).rstrip() + "\n"


# ----------------------------------------------------------------- talking to the lab

def push_search_script(lab: Lab) -> None:
    """Copy the repository's search helper to the manager, so both are the same version."""
    lab.ssh(lab.manager, f"mkdir -p {REMOTE_FOLDER}")
    result = subprocess.run(
        [*lab.base, "push", lab.manager, str(SEARCH_SCRIPT), f"{REMOTE_FOLDER}/"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120, check=False,
    )
    if result.returncode != 0:
        raise ValidationError(f"could not copy {SEARCH_SCRIPT.name}: {result.stderr.strip()}")


def search(lab: Lab, index: str, query: dict[str, Any]) -> dict[str, Any]:
    command = f"sudo bash {REMOTE_FOLDER}/{SEARCH_SCRIPT.name} --index '{index}' -"
    result = subprocess.run(
        [*lab.base, "ssh", lab.manager, "--", command], input=json.dumps(query),
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120, check=False,
    )
    if result.returncode != 0:
        raise ValidationError(f"search of {index} failed ({result.returncode}): "
                              f"{(result.stderr or result.stdout).strip()[-400:]}")
    return json.loads(result.stdout)


def collect(lab: Lab, agent: str, minutes: int, channels: list[str]) -> dict[str, Any]:
    push_search_script(lab)
    info = lab.ssh(lab.manager, "sudo /var/ossec/bin/wazuh-control info")
    version = re.search(r'WAZUH_VERSION="([^"]+)"', info)
    digest = lab.ssh(lab.manager, RULES_DIGEST_COMMAND).split()[0]
    entry = parse_agent_list(lab.ssh(lab.manager, "sudo /var/ossec/bin/agent_control -l")).get(agent)
    details = parse_agent_info(lab.ssh(lab.manager, f"sudo /var/ossec/bin/agent_control -i {entry['id']}")) if entry else {}
    counts = channel_counts(search(lab, ARCHIVES_INDEX, channel_query(agent, minutes)))
    samples = {}
    for channel in channels:
        hits = search(lab, ARCHIVES_INDEX, sample_query(agent, minutes, channel))["hits"]["hits"]
        if hits:
            samples[channel] = hits[0]["_source"]
    found = search(lab, ALERTS_INDEX, detection_query(agent, minutes))
    detections = rule_counts(found)
    checks = evaluate(entry, counts, channels, detections)
    return {
        "environment": {
            "run_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "wazuh_version": version.group(1) if version else "unknown",
            "rules_sha256": digest,
            "window_minutes": minutes,
            "method": "read-only queries: agent_control on the manager; the archives and alerts "
                      "indices through scripts/bash/indexer-search.sh",
        },
        "agent": {"name": agent, **(entry or {}), "details": details},
        "required_channels": channels,
        "checks": checks,
        "passed": all(check["passed"] for check in checks),
        "channels": counts,
        "samples": samples,
        "detections": detections,
        "latest_detections": [hit["_source"] for hit in found["hits"]["hits"]],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--agent", default="corp-ws01", help="agent name as the manager knows it")
    parser.add_argument("--channel", action="append",
                        help=f"required event channel, repeatable (default: {', '.join(DEFAULT_CHANNELS)})")
    parser.add_argument("--minutes", type=int, default=120, help="time window, counted back from now")
    parser.add_argument("--state-dir", type=Path, help="labctl state directory")
    parser.add_argument("--manager", default="soc-siem01", help="VM running the Wazuh manager")
    parser.add_argument("--results", type=Path, help="write JSON results here")
    parser.add_argument("--markdown", type=Path, help="write a Markdown summary here")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    if not AGENT_NAME.match(args.agent) or not 1 <= args.minutes <= 43200:
        LOG.error("invalid --agent or --minutes")
        return 2
    channels = args.channel or list(DEFAULT_CHANNELS)

    try:
        report = collect(Lab(args.state_dir, args.manager), args.agent, args.minutes, channels)
    except (ValidationError, subprocess.TimeoutExpired, json.JSONDecodeError, KeyError) as exc:
        LOG.error("cannot collect the evidence: %s", exc)
        return 2
    report["environment"]["command"] = command_line(args)
    for check in report["checks"]:
        LOG.info("%s  %s: %s", "PASS" if check["passed"] else "FAIL", check["check"], check["detail"])
    if args.results:
        args.results.parent.mkdir(parents=True, exist_ok=True)
        args.results.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8", newline="\n")
    if args.markdown:
        args.markdown.parent.mkdir(parents=True, exist_ok=True)
        args.markdown.write_text(to_markdown(report), encoding="utf-8", newline="\n")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
