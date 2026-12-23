#!/usr/bin/env python3
"""Replay detection test cases through a live Wazuh manager and record what fired.

Each case sends one or more synthetic events to the analysisd queue and then reads the
new lines of alerts.json. A positive case passes when every expected rule fired; a
negative (benign) case passes when none of the rejected rules fired.

Usage (on the Wazuh manager, as root):
    python3 replay.py cases/*.yml --results results.json --markdown results.md
    python3 replay.py cases/windows.yml --only DET-005

Requires: Python 3.10+, PyYAML. Run only on a laboratory manager: the events are fake
and will appear in its alerts and archives (tagged with hosts named "h-<case>").
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import logging
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Iterable

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eventlib  # noqa: E402  (local module next to this script)

LOG = logging.getLogger("replay")

QUEUE_SOCKET = "/var/ossec/queue/sockets/queue"
ALERTS_FILE = Path("/var/ossec/logs/alerts/alerts.json")
RULES_DIR = Path("/var/ossec/etc/rules")


class CaseError(ValueError):
    """A test case file is malformed."""


def load_cases(paths: Iterable[Path]) -> list[dict[str, Any]]:
    """Load and validate case files."""
    cases: list[dict[str, Any]] = []
    seen: set[str] = set()
    for path in paths:
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(document, dict) or not isinstance(document.get("cases"), list):
            raise CaseError(f"{path}: expected a top-level 'cases' list")
        for case in document["cases"]:
            for key in ("id", "detection", "events"):
                if key not in case:
                    raise CaseError(f"{path}: case is missing '{key}': {case.get('id', case)}")
            if case["id"] in seen:
                raise CaseError(f"duplicate case id {case['id']}")
            if not case.get("expect") and not case.get("reject"):
                raise CaseError(f"case {case['id']} needs 'expect' or 'reject'")
            seen.add(case["id"])
            case.setdefault("computer", document.get("computer"))
            case["source_file"] = path.name
            cases.append(case)
    return cases


def case_tokens(case_id: str, index: int) -> dict[str, str]:
    """Values unique to one case so correlation rules cannot mix cases up."""
    slug = case_id.lower().replace("-", "")
    return {
        "host": f"h-{slug}",
        "computer": f"h-{slug}.corp.soclab.internal",
        "user": f"u-{slug}",
        "ip": f"10.66.{index // 250}.{index % 250 + 1}",
        "guid": "{" + str(uuid.uuid4()) + "}",
    }


def substitute(value: Any, tokens: dict[str, str]) -> Any:
    """Replace {{name}} tokens in strings, recursively."""
    if isinstance(value, str):
        for name, replacement in tokens.items():
            value = value.replace("{{" + name + "}}", replacement)
        return value
    if isinstance(value, dict):
        return {k: substitute(v, tokens) for k, v in value.items()}
    if isinstance(value, list):
        return [substitute(v, tokens) for v in value]
    return value


def build_datagrams(case: dict[str, Any], tokens: dict[str, str], record_base: int) -> list[bytes]:
    """Expand a case's events (including 'repeat') into queue datagrams."""
    datagrams: list[bytes] = []
    now = dt.datetime.now(dt.timezone.utc)
    record = record_base
    for event in case["events"]:
        for iteration in range(int(event.get("repeat", 1))):
            local = dict(tokens, i=str(iteration), n=f"{iteration + 1:02d}")
            record += 1
            kind = event.get("type", "windows")
            if kind == "windows":
                computer = substitute(event.get("computer") or case.get("computer") or "{{computer}}", local)
                xml = eventlib.windows_xml(
                    event["channel"], int(event["id"]), computer,
                    substitute(event.get("data", {}), local), record, now,
                )
                datagrams.append(eventlib.windows_message(xml))
            elif kind == "syslog":
                line = eventlib.syslog_line(
                    local["host"], event["program"], int(event.get("pid", 4000)) + iteration,
                    substitute(event["message"], local), now,
                )
                datagrams.append(eventlib.line_message(event.get("location", "/var/log/auth.log"), line))
            elif kind == "line":
                datagrams.append(
                    eventlib.line_message(event["location"], substitute(event["line"], local))
                )
            elif kind == "json":
                body = substitute(event["body"], local)
                datagrams.append(
                    eventlib.line_message(event["location"], json.dumps(body, separators=(",", ":")))
                )
            else:
                raise CaseError(f"{case['id']}: unknown event type {kind!r}")
    return datagrams


def read_new_alerts(offset: int) -> list[dict[str, Any]]:
    alerts = []
    with ALERTS_FILE.open("rb") as handle:
        handle.seek(offset)
        for raw in handle.read().splitlines():
            try:
                alerts.append(json.loads(raw.decode("utf-8", "replace")))
            except json.JSONDecodeError:
                continue  # a line still being written
    return alerts


def belongs_to(alert: dict[str, Any], tokens: dict[str, str]) -> bool:
    text = json.dumps(alert)
    return any(tokens[key] in text for key in ("host", "user", "ip"))


def run_case(case: dict[str, Any], index: int, sock: socket.socket, timeout: float) -> dict[str, Any]:
    tokens = case_tokens(case["id"], index)
    datagrams = build_datagrams(case, tokens, record_base=index * 1000)
    offset = ALERTS_FILE.stat().st_size
    delay = float(case.get("delay", 0.25))
    for datagram in datagrams:
        sock.send(datagram)
        time.sleep(delay)

    expect = [str(r) for r in case.get("expect", [])]
    reject = [str(r) for r in case.get("reject", [])]
    deadline = time.monotonic() + (timeout if expect else min(timeout, 4.0))
    mine: list[dict[str, Any]] = []
    while time.monotonic() < deadline:
        time.sleep(0.5)
        mine = [a for a in read_new_alerts(offset) if belongs_to(a, tokens)]
        if expect and set(expect) <= {a["rule"]["id"] for a in mine}:
            time.sleep(0.5)  # catch anything else the same events raise
            mine = [a for a in read_new_alerts(offset) if belongs_to(a, tokens)]
            break

    fired: dict[str, int] = {}
    for alert in mine:
        fired[alert["rule"]["id"]] = fired.get(alert["rule"]["id"], 0) + 1
    missing = [r for r in expect if r not in fired]
    unwanted = [r for r in reject if r in fired]
    sample = next((a for a in mine if a["rule"]["id"] in expect), None)
    return {
        "id": case["id"],
        "detection": case["detection"],
        "kind": "positive" if expect else "negative",
        "description": case.get("description", ""),
        "source_file": case["source_file"],
        "events_sent": len(datagrams),
        "expected": expect,
        "rejected": reject,
        "fired": fired,
        "missing": missing,
        "unwanted": unwanted,
        "passed": not missing and not unwanted,
        "sample_alert": sample,
    }


def environment() -> dict[str, str]:
    info = subprocess.run(["/var/ossec/bin/wazuh-control", "info"], capture_output=True, text=True, check=False)
    version = next(
        (line.split("=", 1)[1].strip('"') for line in info.stdout.splitlines() if line.startswith("WAZUH_VERSION")),
        "unknown",
    )
    digest = hashlib.sha256()
    for path in sorted(RULES_DIR.glob("*soclab*.xml")):
        digest.update(path.name.encode() + b"\0" + path.read_bytes())
    return {
        "wazuh_version": version,
        "rules_sha256": digest.hexdigest(),
        "run_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "method": "synthetic events injected into the analysisd queue on a live manager",
    }


def to_markdown(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        "# Detection replay results",
        "",
        f"- Run (UTC): {report['environment']['run_at_utc']}",
        f"- Wazuh: {report['environment']['wazuh_version']}",
        f"- Rules SHA-256: `{report['environment']['rules_sha256']}`",
        f"- Method: {report['environment']['method']}",
        f"- Cases: {summary['cases']} - passed {summary['passed']}, failed {summary['failed']}",
        "",
        "| Case | Detection | Kind | Expected / rejected | Fired (count) | Result |",
        "|---|---|---|---|---|---|",
    ]
    for result in report["results"]:
        wanted = ", ".join(result["expected"]) if result["expected"] else "not " + ", ".join(result["rejected"])
        fired = ", ".join(f"{rule} ({count})" for rule, count in sorted(result["fired"].items())) or "-"
        verdict = "PASS" if result["passed"] else "FAIL"
        lines.append(
            f"| {result['id']} | {result['detection']} | {result['kind']} | {wanted} | {fired} | {verdict} |"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("cases", nargs="+", type=Path, help="case files (YAML)")
    parser.add_argument("--only", action="append", help="detection or case id (repeatable)")
    parser.add_argument("--timeout", type=float, default=10.0, help="seconds to wait per case")
    parser.add_argument("--results", type=Path, help="write JSON results here")
    parser.add_argument("--markdown", type=Path, help="write a Markdown summary here")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO, format="%(message)s")

    try:
        cases = load_cases(args.cases)
    except (OSError, CaseError, yaml.YAMLError) as exc:
        LOG.error("cannot load cases: %s", exc)
        return 2
    indexed = list(enumerate(cases, start=1))
    if args.only:
        indexed = [(i, c) for i, c in indexed if c["id"] in args.only or c["detection"] in args.only]
    if not indexed:
        LOG.error("no cases selected")
        return 2
    if not ALERTS_FILE.exists():
        LOG.error("%s not found: run this on the Wazuh manager", ALERTS_FILE)
        return 2

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        sock.connect(QUEUE_SOCKET)
    except OSError as exc:
        LOG.error("cannot open %s (run as root): %s", QUEUE_SOCKET, exc)
        return 2

    results = []
    with sock:
        for index, case in indexed:
            result = run_case(case, index, sock, args.timeout)
            results.append(result)
            LOG.info(
                "%-4s %-14s fired=%s%s",
                "PASS" if result["passed"] else "FAIL",
                result["id"],
                sorted(result["fired"]),
                f" missing={result['missing']}" if result["missing"] else "",
            )
    passed = sum(r["passed"] for r in results)
    report = {
        "environment": environment(),
        "summary": {"cases": len(results), "passed": passed, "failed": len(results) - passed},
        "results": results,
    }
    LOG.info("%d/%d cases passed", passed, len(results))
    if args.results:
        args.results.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    if args.markdown:
        args.markdown.write_text(to_markdown(report), encoding="utf-8")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
