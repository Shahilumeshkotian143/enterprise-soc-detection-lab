#!/usr/bin/env python3
"""Run the lab's Sigma rules, converted to OpenSearch queries, against recorded test events.

`soclab sigma` turns detections/sigma/*.yml into OpenSearch queries. A converted query is
only worth something if it finds what the native Wazuh rule found and nothing the Wazuh
rule rightly ignored. This script checks that on the events of the recorded validation
runs, which the archives index (every event the manager received) still holds:

  Windows rules  the synthetic events of the Windows replay run (windows-replay.json).
                 Each case's events carry the computer name h-<case>..., and the run's time
                 window (first alert minus a minute to the end of the run plus a minute)
                 keeps earlier runs out.
  Linux rules    the real auditd and file integrity events of the Linux live run
                 (linux-live.json), agent corp-lnx01, one time window per case: from the
                 moment live_validate started counting the case's alerts to the end of the
                 case, before its cleanup (older result files: the case's start to the next
                 case's start).
  Zeek rules     the real Zeek events of the network live run (network-live.json), with the
                 same per-case windows.

For each Sigma rule and case:
  applies   at least one event of the case belongs to the rule's log source;
  matched   the number of the case's events the rule's condition matches.
A positive case of a detection (replay "expect"; a live attack case that expected it)
passes when one of the detection's applicable Sigma rules matched. A negative case (replay
"reject"; a live benign case, for every detection with a rule for that data) passes when
none of the detection's rules matched. A case no rule of the detection applies to is "not
applicable". Matches in live attack cases that expected other detections are listed as
information, not judged.

Read-only: one search per Sigma rule, through scripts/bash/indexer-search.sh on the manager.

    python tests/detection-validation/sigma_validate.py --state-dir <labctl state dir> \\
        --results reports/validation-results/sigma-validation.json \\
        --markdown reports/validation-results/sigma-validation.md
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import logging
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from live_validate import REPO, Lab, ValidationError
from replay import load_cases
from telemetry_check import ARCHIVES_INDEX, push_search_script, search

sys.path.insert(0, str(REPO / "scripts" / "python"))
from soclab import __version__ as SOCLAB_VERSION  # noqa: E402  (the toolkit lives in scripts/python)
from soclab import sigma_backend  # noqa: E402
from soclab.common import SocLabError  # noqa: E402
from soclab.detections import load_detections  # noqa: E402

LOG = logging.getLogger("sigma_validate")

SIGMA_DIR = REPO / "detections" / "sigma"
RESULTS_DIR = REPO / "reports" / "validation-results"
SIGMA_FILE = re.compile(r"^det-(\d{3})[a-z]?-.+\.yml$")
LAST_LIVE_CASE_SECONDS = 300
MARGIN = dt.timedelta(seconds=60)


# ----------------------------------------------------------------- inputs (no lab needed)

def parse_time(text: str) -> dt.datetime:
    """Wazuh alert times (2026-12-21T12:26:34.308+0000) and our own (2026-12-21T12:31:26Z)."""
    text = text.strip().replace("Z", "+00:00")
    text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text)
    return dt.datetime.fromisoformat(text).astimezone(dt.timezone.utc)


def iso(moment: dt.datetime) -> str:
    return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def load_rules(folder: Path) -> list[dict[str, Any]]:
    """Every Sigma rule with its detection, product and compiled query parts."""
    rules = []
    for path in sorted(folder.glob("*.yml")):
        found = SIGMA_FILE.match(path.name)
        if not found:
            raise SocLabError(f"{path.name}: not named det-<number>[letter]-<name>.yml")
        rule = sigma_backend.load_rule(path)
        filters, condition = sigma_backend.compile_rule(rule)
        rules.append({
            "file": path.name,
            "detection": f"DET-{found.group(1)}",
            "product": rule["logsource"].get("product", ""),
            "filters": filters,
            "condition": condition,
        })
    return rules


def computer_filter(case_id: str) -> dict[str, Any]:
    """The replay names every computer of a case h-<slug>.<domain> or h-<slug>-<name>.<domain>
    (replay.case_tokens); the "." or "-" stops DET-038-P from also taking DET-038-P2."""
    slug = case_id.lower().replace("-", "")
    return {"bool": {"should": [
        {"wildcard": {"data.win.system.computer": {"value": f"h-{slug}.*"}}},
        {"wildcard": {"data.win.system.computer": {"value": f"h-{slug}-*"}}},
    ], "minimum_should_match": 1}}


def replay_cases(case_file: Path, results: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, str]]:
    """Windows replay cases with the time window of the recorded run."""
    # Negative cases record "sample_alert": null.
    alert_times = [parse_time(r["sample_alert"]["timestamp"]) for r in results["results"]
                   if (r.get("sample_alert") or {}).get("timestamp")]
    end = parse_time(results["environment"]["run_at_utc"])
    if not alert_times:
        raise SocLabError("the replay results hold no alert times, so the run's window is unknown")
    since, until = min(alert_times) - MARGIN, end + MARGIN
    window = {"range": {"timestamp": {"gte": iso(since), "lte": iso(until)}}}
    fired = {r["id"]: sorted(r.get("fired") or {}) for r in results["results"]}
    cases = []
    for case in load_cases([case_file]):
        cases.append({
            "id": case["id"],
            "set": "windows-replay",
            "product": "windows",
            "filter": {"bool": {"filter": [window, computer_filter(case["id"])]}},
            "positive": [case["detection"]] if case.get("expect") else [],
            "negative": [case["detection"]] if case.get("reject") else [],
            "fired": fired.get(case["id"], []),
        })
    return cases, {"since": iso(since), "until": iso(until),
                   "case_window": "the case's own computer names within the run's window"}


def live_cases(results: dict[str, Any], set_name: str, product: str, agent: str | None,
               detections_with_rules: set[str]) -> tuple[list[dict[str, Any]], dict[str, str]]:
    """Live cases, each over the span in which live_validate counted its alerts.

    live_validate.py records when it started counting (after the case's setup and a pause
    that lets the previous case's cleanup reach the manager) and when the case ended (before
    its own cleanup). Result files written before it recorded those moments only have the
    start time, so their cases run from their start to the next case's start; that span can
    take in the previous case's cleanup, which once made a rule look as if it matched.
    """
    entries = sorted(results["results"], key=lambda r: r["started_utc"])
    starts = [parse_time(r["started_utc"]) for r in entries]
    cases = []
    begins, ends, measured = [], [], 0
    for index, entry in enumerate(entries):
        if entry.get("measured_utc") and entry.get("ended_utc"):
            begin, end = parse_time(entry["measured_utc"]), parse_time(entry["ended_utc"])
            measured += 1
        else:
            begin = starts[index]
            end = starts[index + 1] if index + 1 < len(entries) else begin + dt.timedelta(seconds=LAST_LIVE_CASE_SECONDS)
        begins.append(begin)
        ends.append(end)
        clauses = [{"range": {"timestamp": {"gte": iso(begin), "lt": iso(end)}}}]
        if agent:
            clauses.append({"term": {"agent.name": agent}})
        expected = sorted(set(entry.get("expected", {}).values()))
        benign = entry.get("kind") == "benign"
        cases.append({
            "id": entry["id"],
            "set": set_name,
            "product": product,
            "filter": {"bool": {"filter": clauses}},
            "positive": [] if benign else expected,
            "negative": sorted(detections_with_rules) if benign else [],
            "fired": sorted(entry.get("fired") or {}),
        })
    if measured == len(entries):
        method = "from the start of measuring to the end of the case"
    elif measured == 0:
        method = "from the case's start to the next case's start (older result file)"
    else:
        method = f"measured span for {measured} of {len(entries)} cases, the rest start to next start"
    return cases, {"since": iso(min(begins)), "until": iso(max(ends)), "case_window": method}


def rule_query(rule: dict[str, Any], cases: list[dict[str, Any]], span: dict[str, str]) -> dict[str, Any]:
    """One search: per case, the events in the rule's log source and those it matches."""
    window = {"range": {"timestamp": {"gte": span["since"], "lte": span["until"]}}}
    return {
        "size": 0,
        "query": {"bool": {"filter": [window, *rule["filters"]]}},
        "aggs": {"cases": {
            "filters": {"filters": {case["id"]: case["filter"] for case in cases}},
            "aggs": {"matched": {"filter": rule["condition"]}},
        }},
    }


def case_counts(result: dict[str, Any]) -> dict[str, dict[str, int]]:
    buckets = result["aggregations"]["cases"]["buckets"]
    return {case: {"events": bucket["doc_count"], "matched": bucket["matched"]["doc_count"]}
            for case, bucket in buckets.items()}


def judge(rules: list[dict[str, Any]], cases: list[dict[str, Any]],
          counts: dict[str, dict[str, dict[str, int]]],
          native: dict[str, set[str]] | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Verdicts per (case, detection), and unjudged matches in other cases. native maps a
    detection to its Wazuh rule IDs; an unjudged match then says whether one of them fired
    in that case. "No" needs a look: the Sigma rule may be broader than the native rule, or
    the native rule was masked (Wazuh reports one rule per event: a child rule or a
    higher-level rule on the same event replaces it)."""
    verdicts, extra = [], []
    for case in cases:
        candidates = [r for r in rules if r["product"] == case["product"]]
        for kind, detections in (("positive", case["positive"]), ("negative", case["negative"])):
            for detection in detections:
                own = [r for r in candidates if r["detection"] == detection]
                if not own:
                    continue  # no Sigma rule for this detection and data
                details = [{"rule": r["file"], **counts[r["file"]][case["id"]]} for r in own]
                applicable = [d for d in details if d["events"] > 0]
                matched = [d for d in applicable if d["matched"] > 0]
                if not applicable:
                    verdict = "not applicable"
                elif kind == "positive":
                    verdict = "PASS" if matched else "FAIL"
                else:
                    verdict = "FAIL" if matched else "PASS"
                verdicts.append({"case": case["id"], "set": case["set"], "detection": detection,
                                 "kind": kind, "verdict": verdict, "rules": details})
        judged = set(case["positive"]) | set(case["negative"])
        for rule in candidates:
            numbers = counts[rule["file"]][case["id"]]
            if rule["detection"] not in judged and numbers["matched"] > 0:
                native_fired = None
                if native is not None:
                    native_fired = bool(native.get(rule["detection"], set()) & set(case.get("fired", [])))
                extra.append({"case": case["id"], "set": case["set"], "rule": rule["file"],
                              "detection": rule["detection"], **numbers, "native_rule_fired": native_fired})
    return verdicts, extra


def summarise(rules: list[dict[str, Any]], verdicts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Per Sigma rule, its own results on the cases of its detection where its log source
    had events. (A detection's verdict can pass through a sibling rule, so it is not used.)"""
    rows = []
    for rule in rules:
        own = [(v["kind"], d) for v in verdicts for d in v["rules"]
               if d["rule"] == rule["file"] and d["events"] > 0]
        positive = [d for kind, d in own if kind == "positive"]
        negative = [d for kind, d in own if kind == "negative"]
        rows.append({
            "rule": rule["file"],
            "detection": rule["detection"],
            "product": rule["product"],
            "positive_cases": len(positive),
            "positive_matched": sum(1 for d in positive if d["matched"] > 0),
            "negative_cases": len(negative),
            "negative_matched": sum(1 for d in negative if d["matched"] > 0),
        })
    return rows


def sigma_digest(folder: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(folder.glob("*.yml")):
        digest.update(path.name.encode() + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()


def md(text: Any) -> str:
    return str(text).replace("|", "\\|")


def to_markdown_other_matches(report: dict[str, Any]) -> list[str]:
    """The report section on Sigma matches in cases judged for other detections."""
    lines = ["", "## Matches in cases of other detections (information, not judged)", "",
             "\"Native rule fired\" says whether one of that detection's own Wazuh rules fired in the "
             "case. \"no\" needs a look: the Sigma rule may be broader than the native rule, or the "
             "native rule was masked, because Wazuh reports one rule per event (a child rule or a "
             "higher-level rule on the same event replaces it).", ""]
    if not report["other_matches"]:
        return lines + ["None."]
    lines += ["| Case | Rule | Events in log source | Matched | Native rule fired |", "|---|---|---|---|---|"]
    for item in report["other_matches"]:
        flag = {True: "yes", False: "no", None: "unknown"}[item.get("native_rule_fired")]
        lines.append(f"| {item['case']} | {item['rule']} | {item['events']} | {item['matched']} | {flag} |")
    return lines


def to_markdown(report: dict[str, Any]) -> str:
    env, summary = report["environment"], report["summary"]
    lines = [
        "# Sigma rule validation against recorded test events", "",
        f"Run {env['run_at_utc']} with soclab {env['soclab_version']}; Sigma files sha256 "
        f"`{env['sigma_sha256'][:16]}...`. Method: {env['method']}", "",
        f"**{summary['verdicts_passed']} of {summary['verdicts_judged']} case verdicts passed**, "
        f"{summary['verdicts_failed']} failed, {summary['not_applicable']} not applicable. "
        f"Sigma rules judged: {summary['rules_judged']} of {summary['rules']}; "
        f"rules with a failed verdict: {summary['rules_with_failures']}.", "",
        "Windows rules were checked against synthetic events (logic only, like the Windows "
        "replay itself); Linux and Zeek rules against real activity.", "",
        "## Data used", "",
        "| Set | Source | Window (UTC) | Each case's events |", "|---|---|---|---|",
    ]
    for name, data in report["data"].items():
        lines.append(f"| {name} | {md(data['source'])} | {data['since']} to {data['until']} | "
                     f"{md(data.get('case_window', 'not recorded'))} |")
    lines += ["", "## Per Sigma rule", "",
              "Counted where the rule's log source had events in the case. A positive case the "
              "rule did not match can still pass through a sibling rule of the same detection; a "
              "negative case it matched is always a failed verdict.", "",
              "| Rule | Detection | Product | Positive cases | Matched | Negative cases | Matched (false positives) |",
              "|---|---|---|---|---|---|---|"]
    for row in report["rules"]:
        lines.append(f"| {row['rule']} | {row['detection']} | {row['product']} | {row['positive_cases']} | "
                     f"{row['positive_matched']} | {row['negative_cases']} | {row['negative_matched']} |")
    failed = [v for v in report["verdicts"] if v["verdict"] == "FAIL"]
    lines += ["", "## Failed verdicts", ""]
    if not failed:
        lines.append("None.")
    else:
        lines += ["| Case | Detection | Kind | Rules (events in log source / matched) |", "|---|---|---|---|"]
        for v in failed:
            rules = "; ".join(f"{d['rule']} {d['events']}/{d['matched']}" for d in v["rules"])
            lines.append(f"| {v['case']} | {v['detection']} | {v['kind']} | {md(rules)} |")
    lines += to_markdown_other_matches(report)
    lines += ["", "## Every verdict", "", "| Case | Set | Detection | Kind | Verdict | Rules (events / matched) |",
              "|---|---|---|---|---|---|"]
    for v in report["verdicts"]:
        rules = "; ".join(f"{d['rule']} {d['events']}/{d['matched']}" for d in v["rules"])
        lines.append(f"| {v['case']} | {v['set']} | {v['detection']} | {v['kind']} | {v['verdict']} | {md(rules)} |")
    return "\n".join(lines) + "\n"


# ----------------------------------------------------------------- talking to the lab

def collect(lab: Lab, rules: list[dict[str, Any]],
            case_sets: dict[str, tuple[list[dict[str, Any]], dict[str, str]]]) -> dict[str, dict[str, dict[str, int]]]:
    """case_sets: product -> (cases, overall time span)."""
    push_search_script(lab)
    counts: dict[str, dict[str, dict[str, int]]] = {}
    for rule in rules:
        if rule["product"] not in case_sets:
            continue
        cases, span = case_sets[rule["product"]]
        counts[rule["file"]] = case_counts(search(lab, ARCHIVES_INDEX, rule_query(rule, cases, span)))
        LOG.info("%-45s %d case(s) with events, %d with matches", rule["file"],
                 sum(1 for c in counts[rule["file"]].values() if c["events"]),
                 sum(1 for c in counts[rule["file"]].values() if c["matched"]))
    return counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--state-dir", type=Path, help="labctl state directory")
    parser.add_argument("--manager", default="soc-siem01", help="VM running the Wazuh manager and indexer")
    parser.add_argument("--sigma", type=Path, default=SIGMA_DIR, help="folder of Sigma rules")
    parser.add_argument("--replay-cases", type=Path, default=REPO / "tests" / "detection-validation" / "cases" / "windows.yml")
    parser.add_argument("--replay-results", type=Path, default=RESULTS_DIR / "windows-replay.json")
    parser.add_argument("--linux-results", type=Path, default=RESULTS_DIR / "linux-live.json")
    parser.add_argument("--network-results", type=Path, default=RESULTS_DIR / "network-live.json")
    parser.add_argument("--results", type=Path, help="write JSON results here")
    parser.add_argument("--markdown", type=Path, help="write a Markdown summary here")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")

    try:
        rules = load_rules(args.sigma)
        with_rules = {product: {r["detection"] for r in rules if r["product"] == product} for product in ("linux", "zeek")}
        windows, windows_span = replay_cases(args.replay_cases, json.loads(args.replay_results.read_text(encoding="utf-8")))
        linux, linux_span = live_cases(json.loads(args.linux_results.read_text(encoding="utf-8")),
                                       "linux-live", "linux", "corp-lnx01", with_rules["linux"])
        network, network_span = live_cases(json.loads(args.network_results.read_text(encoding="utf-8")),
                                           "network-live", "zeek", None, with_rules["zeek"])
        counts = collect(Lab(args.state_dir, args.manager), rules, {
            "windows": (windows, windows_span), "linux": (linux, linux_span), "zeek": (network, network_span)})
    except (SocLabError, ValidationError, subprocess.TimeoutExpired, ValueError, KeyError, OSError) as exc:
        # ValueError covers malformed JSON and replay's CaseError (a malformed case file).
        LOG.error("cannot validate the Sigma rules: %s", exc)
        return 2

    judged_rules = [r for r in rules if r["file"] in counts]
    native = {d.id: {str(rule_id) for rule_id in d.data["rules"]} for d in load_detections(REPO)}
    verdicts, extra = judge(judged_rules, windows + linux + network, counts, native)
    rows = summarise(judged_rules, verdicts)
    judged = [v for v in verdicts if v["verdict"] != "not applicable"]
    report = {
        "environment": {
            "run_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "soclab_version": SOCLAB_VERSION,
            "sigma_sha256": sigma_digest(args.sigma),
            "method": "each converted Sigma query (soclab sigma) searched the archives index on the "
                      "manager, restricted to the events of each recorded test case",
        },
        "data": {
            "windows-replay": {"source": f"{args.replay_results.name} (synthetic events)", **windows_span},
            "linux-live": {"source": f"{args.linux_results.name} (real auditd and file integrity events, corp-lnx01)", **linux_span},
            "network-live": {"source": f"{args.network_results.name} (real Zeek events)", **network_span},
        },
        "summary": {
            "rules": len(rules),
            "rules_judged": sum(1 for row in rows if row["positive_cases"] or row["negative_cases"]),
            "rules_with_failures": sum(1 for row in rows if row["negative_matched"] or any(
                v["verdict"] == "FAIL" and v["kind"] == "positive" and any(d["rule"] == row["rule"] for d in v["rules"])
                for v in verdicts)),
            "verdicts_judged": len(judged),
            "verdicts_passed": sum(1 for v in judged if v["verdict"] == "PASS"),
            "verdicts_failed": sum(1 for v in judged if v["verdict"] == "FAIL"),
            "not_applicable": len(verdicts) - len(judged),
        },
        "rules": rows,
        "verdicts": verdicts,
        "other_matches": extra,
    }
    summary = report["summary"]
    LOG.info("%d of %d verdicts passed, %d failed, %d not applicable; rules judged %d of %d",
             summary["verdicts_passed"], summary["verdicts_judged"], summary["verdicts_failed"],
             summary["not_applicable"], summary["rules_judged"], summary["rules"])
    if args.results:
        args.results.parent.mkdir(parents=True, exist_ok=True)
        args.results.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8", newline="\n")
    if args.markdown:
        args.markdown.parent.mkdir(parents=True, exist_ok=True)
        args.markdown.write_text(to_markdown(report), encoding="utf-8", newline="\n")
    return 0 if summary["verdicts_failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
