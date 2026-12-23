#!/usr/bin/env python3
"""Run attack scenarios on the lab VMs and check that the expected alerts appear.

replay.py proves rule logic with synthetic events. This script proves the whole path:
a real action on a lab machine -> telemetry -> agent or sensor -> manager -> alert.

Run it on the machine that manages the lab VMs (see infrastructure/virtualbox):

    python tests/detection-validation/live_validate.py \\
        tests/detection-validation/cases/linux.yml \\
        --results reports/validation-results/linux-live.json \\
        --markdown reports/validation-results/linux-live.md \\
        --samples reports/sample-alerts

Every case has optional "setup" steps, "run" steps (measured) and "cleanup" steps
(always executed). A case marked "benign: true" passes only if no lab detection
(a rule whose description starts with "DET-") fires while it runs.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import logging
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import yaml

LOG = logging.getLogger("live_validate")

REPO = Path(__file__).resolve().parents[2]
LABCTL = REPO / "infrastructure" / "virtualbox" / "labctl.py"
SCENARIOS = REPO / "attack-simulation" / "test-scenarios"
# Relative to the lab user's home folder. Never stage the scripts in /tmp: running a
# script from a world-writable folder is exactly what DET-040 detects, so every case
# would raise it and the DET-040 case would pass even if the simulation did nothing.
REMOTE_SCRIPTS = "soclab-sim"
ALERTS = "/var/ossec/logs/alerts/alerts.json"
RULES_DIGEST_COMMAND = (
    "sudo bash -c 'cd /var/ossec/etc/rules && for f in $(ls *soclab*.xml | LC_ALL=C sort); do "
    "printf \"%s\\0\" \"$f\"; cat \"$f\"; done | sha256sum'"
)


class ValidationError(RuntimeError):
    """A step could not be executed, or a case file is malformed."""


class Lab:
    """Run commands on the lab VMs through labctl."""

    def __init__(self, state_dir: Path | None, manager: str) -> None:
        self.base = [sys.executable, str(LABCTL)]
        if state_dir:
            self.base += ["--state-dir", str(state_dir)]
        self.manager = manager
        self.prepared: set[str] = set()

    def _run(self, arguments: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [*self.base, *arguments], capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=timeout, check=False,
        )

    def ssh(self, vm: str, command: str, timeout: float = 180.0) -> str:
        result = self._run(["ssh", vm, "--", command], timeout)
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip()[-600:]
            raise ValidationError(f"{vm}: command failed ({result.returncode}): {command}\n{detail}")
        return result.stdout

    def prepare(self, vm: str) -> None:
        """Copy the scenario scripts to a VM once per run."""
        if vm in self.prepared:
            return
        self.ssh(vm, f"sudo rm -rf {REMOTE_SCRIPTS}")
        result = self._run(["push", vm, str(SCENARIOS), REMOTE_SCRIPTS], timeout=180.0)
        if result.returncode != 0:
            raise ValidationError(f"{vm}: could not copy the scenarios: {result.stderr.strip()}")
        self.prepared.add(vm)

    def alerts_offset(self) -> int:
        return int(self.ssh(self.manager, f"sudo stat -c %s {ALERTS}").strip())

    def alerts_since(self, offset: int) -> list[dict[str, Any]]:
        output = self.ssh(self.manager, f"sudo tail -c +{offset + 1} {ALERTS}")
        alerts = []
        for line in output.splitlines():
            try:
                alerts.append(json.loads(line))
            except json.JSONDecodeError:
                continue  # a line that is still being written
        return alerts

    def environment(self) -> dict[str, str]:
        info = self.ssh(self.manager, "sudo /var/ossec/bin/wazuh-control info")
        match = re.search(r'WAZUH_VERSION="([^"]+)"', info)
        digest = self.ssh(self.manager, RULES_DIGEST_COMMAND).split()[0]
        return {
            "wazuh_version": match.group(1) if match else "unknown",
            "rules_sha256": digest,
            "run_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "method": "real actions on lab VMs, alerts read from the manager",
        }


def load_cases(path: Path) -> list[dict[str, Any]]:
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or not isinstance(document.get("cases"), list):
        raise ValidationError(f"{path}: expected a top-level 'cases' list")
    defaults = document.get("defaults", {})
    cases = []
    for raw in document["cases"]:
        case = {**defaults, **raw}
        for key in ("id", "scenario", "run"):
            if key not in case:
                raise ValidationError(f"{path}: case is missing '{key}': {case.get('id', raw)}")
        if not case.get("benign") and not case.get("expect"):
            raise ValidationError(f"{case['id']}: needs 'expect' or 'benign: true'")
        if not case.get("agent") and not case.get("host_ip"):
            raise ValidationError(f"{case['id']}: needs 'agent' or 'host_ip' to attribute alerts")
        cases.append(case)
    return cases


def run_step(lab: Lab, step: dict[str, Any], variables: dict[str, str]) -> None:
    if "sleep" in step:
        time.sleep(float(step["sleep"]))
        return
    vm = step["vm"]
    if "command" in step:
        lab.ssh(vm, step["command"])
        return
    lab.prepare(vm)
    arguments = []
    for argument in step.get("args", []):
        for name, value in variables.items():
            argument = str(argument).replace("{" + name + "}", value)
        arguments.append(shlex.quote(str(argument)))
    command = " ".join(["sudo bash", f"{REMOTE_SCRIPTS}/{step['script']}", *arguments, "--yes"])
    output = lab.ssh(vm, command)
    if "capture" in step:
        lines = [line for line in output.splitlines() if line.strip()]
        if not lines:
            raise ValidationError(f"{step['script']}: nothing to capture")
        variables[step["capture"]] = lines[-1]


def belongs(alert: dict[str, Any], case: dict[str, Any]) -> bool:
    """Is this alert about the machine under test?

    Endpoint alerts carry the agent name. Sensor alerts come from the manager's own host,
    so they are matched on the address: either end, because a signature on a server's
    reply reports the lab host as the destination. Correlation alerts name the asset.
    """
    if case.get("agent") and alert.get("agent", {}).get("name") == case["agent"]:
        return True
    data = alert.get("data", {})
    if case.get("agent") and data.get("asset") == case["agent"]:
        return True
    address = case.get("host_ip")
    return bool(address) and address in (
        data.get("src_ip"), data.get("srcip"), data.get("dest_ip"), data.get("dstip"))


def utc_ms(moment: dt.datetime | None) -> str | None:
    """A UTC time with milliseconds, or None for a moment the case never reached."""
    if moment is None:
        return None
    return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def run_case(lab: Lab, case: dict[str, Any], settle: float) -> dict[str, Any]:
    expected = {str(item["rule"]): item["detection"] for item in case.get("expect", [])}
    variables: dict[str, str] = {}
    error = ""
    mine: list[dict[str, Any]] = []
    started = dt.datetime.now(dt.timezone.utc)
    # The span in which this case's own events happen: from the moment alerts start to be
    # counted to the end of the case, before its cleanup. sigma_validate.py searches events
    # in this span, so the setup and the previous case's cleanup stay out of it.
    measured: dt.datetime | None = None
    ended: dt.datetime | None = None
    try:
        for step in case.get("setup", []):
            run_step(lab, step, variables)
        # Let alerts from the setup, and from the previous case's cleanup, reach the
        # manager before measuring. Without this they are counted against this case.
        time.sleep(settle)
        measured = dt.datetime.now(dt.timezone.utc)
        offset = lab.alerts_offset()
        for step in case["run"]:
            run_step(lab, step, variables)
        deadline = time.monotonic() + float(case.get("timeout", 60))
        while True:
            time.sleep(5)
            mine = [a for a in lab.alerts_since(offset) if belongs(a, case)]
            fired_ids = {a["rule"]["id"] for a in mine}
            if expected and set(expected) <= fired_ids:
                break
            if time.monotonic() >= deadline:
                break
        time.sleep(settle)
        mine = [a for a in lab.alerts_since(offset) if belongs(a, case)]
        ended = dt.datetime.now(dt.timezone.utc)
    except (ValidationError, subprocess.TimeoutExpired) as exc:
        error = str(exc)
        LOG.error("%s: %s", case["id"], error)
    finally:
        for step in case.get("cleanup", []):
            try:
                run_step(lab, step, variables)
            except (ValidationError, subprocess.TimeoutExpired) as exc:
                LOG.error("%s cleanup failed: %s", case["id"], exc)
                error = error or f"cleanup failed: {exc}"

    fired: dict[str, int] = {}
    descriptions: dict[str, str] = {}
    for alert in mine:
        rule = alert["rule"]
        fired[rule["id"]] = fired.get(rule["id"], 0) + 1
        descriptions[rule["id"]] = rule.get("description", "")
    detections_fired = sorted(r for r, text in descriptions.items() if text.startswith("DET-"))
    missing = sorted(rule for rule in expected if rule not in fired)
    unexpected = [r for r in detections_fired if r not in expected]
    if case.get("benign"):
        passed = not error and not detections_fired
    else:
        passed = not error and not missing
    samples = {}
    for rule in [*expected, *unexpected]:
        sample = next((a for a in mine if a["rule"]["id"] == rule), None)
        if sample:
            samples[rule] = sample
    return {
        "id": case["id"],
        "scenario": case["scenario"],
        "description": case.get("description", ""),
        "kind": "benign" if case.get("benign") else "attack",
        "started_utc": started.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "measured_utc": utc_ms(measured),
        "ended_utc": utc_ms(ended),
        "expected": expected,
        "fired": fired,
        "missing": missing,
        "other_detections": unexpected,
        "descriptions": {r: descriptions[r] for r in detections_fired},
        "error": error,
        "passed": passed,
        "samples": samples,
    }


def to_markdown(report: dict[str, Any]) -> str:
    env = report["environment"]
    summary = report["summary"]
    lines = [
        "# Live validation results",
        "",
        f"- Run (UTC): {env['run_at_utc']}",
        f"- Wazuh: {env['wazuh_version']}",
        f"- Rules SHA-256: `{env['rules_sha256']}`",
        f"- Method: {env['method']}",
        f"- Cases: {summary['cases']} - passed {summary['passed']}, failed {summary['failed']}",
        "",
        "| Case | Scenario | Kind | Expected detections (rule: alerts) | Other detections | Result |",
        "|---|---|---|---|---|---|",
    ]
    for result in report["results"]:
        expected = "<br>".join(
            f"{detection} ({rule}: {result['fired'].get(rule, 0)})"
            for rule, detection in result["expected"].items()
        ) or "none allowed"
        other = ", ".join(result["other_detections"]) or "-"
        verdict = "PASS" if result["passed"] else "FAIL"
        lines.append(
            f"| {result['id']} | {result['scenario']} | {result['kind']} | {expected} | {other} | {verdict} |"
        )
    return "\n".join(lines) + "\n"


def write_samples(results: list[dict[str, Any]], folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    for result in results:
        for rule, detection in result["expected"].items():
            if rule in result["samples"]:
                target = folder / f"{detection}-{rule}.json"
                target.write_text(
                    json.dumps(result["samples"][rule], indent=2) + "\n", encoding="utf-8", newline="\n"
                )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("cases", type=Path, help="case file (YAML)")
    parser.add_argument("--state-dir", type=Path, help="labctl state directory")
    parser.add_argument("--manager", default="soc-siem01", help="VM running the Wazuh manager")
    parser.add_argument("--only", action="append", help="case or scenario id (repeatable)")
    parser.add_argument("--settle", type=float, default=8.0, help="seconds to let alerts arrive")
    parser.add_argument("--results", type=Path, help="write JSON results here")
    parser.add_argument("--markdown", type=Path, help="write a Markdown summary here")
    parser.add_argument("--samples", type=Path, help="write one sample alert per detection here")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")

    try:
        cases = load_cases(args.cases)
    except (OSError, ValidationError, yaml.YAMLError) as exc:
        LOG.error("cannot load cases: %s", exc)
        return 2
    if args.only:
        cases = [c for c in cases if c["id"] in args.only or c["scenario"] in args.only]
    if not cases:
        LOG.error("no cases selected")
        return 2

    lab = Lab(args.state_dir, args.manager)
    try:
        environment = lab.environment()
    except (ValidationError, subprocess.TimeoutExpired, IndexError) as exc:
        LOG.error("cannot reach the manager: %s", exc)
        return 2

    results = []
    for case in cases:
        result = run_case(lab, case, args.settle)
        results.append(result)
        LOG.info(
            "%s %-10s %s missing=%s other=%s",
            "PASS" if result["passed"] else "FAIL", result["id"], result["scenario"],
            result["missing"], result["other_detections"],
        )
    passed = sum(r["passed"] for r in results)
    report = {
        "environment": environment,
        "summary": {"cases": len(results), "passed": passed, "failed": len(results) - passed},
        "results": results,
    }
    LOG.info("%d/%d cases passed", passed, len(results))
    if args.results:
        args.results.parent.mkdir(parents=True, exist_ok=True)
        args.results.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8", newline="\n")
    if args.markdown:
        args.markdown.parent.mkdir(parents=True, exist_ok=True)
        args.markdown.write_text(to_markdown(report), encoding="utf-8", newline="\n")
    if args.samples:
        write_samples(results, args.samples)
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
