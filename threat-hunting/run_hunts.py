#!/usr/bin/env python3
"""Run the threat hunts against the lab SIEM and record what each search returned.

Reads only: every hunt is one search of the Wazuh indexer, sent through
scripts/bash/indexer-search.sh on the manager (soc-siem01) over labctl's SSH connection.
Run it on the machine that manages the lab VMs:

    python threat-hunting/run_hunts.py --state-dir <labctl state dir>
    python threat-hunting/run_hunts.py --state-dir <dir> --hunt HUNT-001 --hunt HUNT-015
    python threat-hunting/run_hunts.py --since 2026-12-21T00:00:00Z --until 2026-12-22T00:00:00Z ...

It stores the trimmed responses in threat-hunting/reports/hunt-results.json (results of
hunts that were not run this time are kept) and then rebuilds the generated files with
`soclab hunts`: the exact searches in threat-hunting/queries/ and the reports. Findings are
not written by this script: an analyst reads the new results, updates the `findings` and
`outcome` text in the hunt's definition, sets `reviewed_run` to the run's `run_at_utc`, then
runs `python -m soclab hunts` again. Until then the report marks the findings as stale.

A search counts as failed when the indexer reports failed shards or a timeout, even though
it still answers HTTP 200: the events on those shards would be missing from the counts.

Exit status: 0 if every selected search ran, 1 if one failed (its error is recorded), 2 if
the lab could not be reached.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import logging
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tests" / "detection-validation"))
sys.path.insert(0, str(REPO / "scripts" / "python"))

from live_validate import Lab, ValidationError  # noqa: E402
from telemetry_check import push_search_script, search  # noqa: E402
from soclab import __version__  # noqa: E402
from soclab import hunts as hunt_module  # noqa: E402
from soclab.common import SocLabError, load_json, to_json, write_text  # noqa: E402

LOG = logging.getLogger("run_hunts")
RESULTS = REPO / "threat-hunting" / "reports" / "hunt-results.json"
DEFAULT_SINCE = "2026-12-21T00:00:00Z"   # before the first lab event


def utc(text: str) -> str:
    """Accept an ISO 8601 time with Z or an offset; return it in UTC with a Z."""
    try:
        moment = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"not an ISO 8601 time: {text}") from exc
    if moment.tzinfo is None:
        raise argparse.ArgumentTypeError(f"give a time zone (for example Z): {text}")
    return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def now_utc() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--state-dir", type=Path, help="labctl state directory (SSH key, known hosts)")
    parser.add_argument("--manager", default="soc-siem01", help="the Wazuh manager VM (default: soc-siem01)")
    parser.add_argument("--hunt", action="append", default=[], metavar="HUNT-NNN",
                        help="run only this hunt (repeat for more); default: all")
    parser.add_argument("--since", type=utc, default=DEFAULT_SINCE, help=f"window start (default {DEFAULT_SINCE})")
    parser.add_argument("--until", type=utc, help="window end (default: now)")
    parser.add_argument("--results", type=Path, default=RESULTS, help="results file (default: %(default)s)")
    parser.add_argument("--no-render", action="store_true", help="only update the results file")
    parser.add_argument("-v", "--verbose", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(levelname)s %(name)s: %(message)s")
    try:
        hunts = hunt_module.load_hunts(REPO / "threat-hunting" / "hypotheses")
        unknown = set(args.hunt) - {h.id for h in hunts}
        if unknown:
            print(f"error: unknown hunt(s): {', '.join(sorted(unknown))}", file=sys.stderr)
            return 2
        selected = [h for h in hunts if not args.hunt or h.id in args.hunt]
        previous = load_json(args.results)["hunts"] if args.results.is_file() else {}
    except SocLabError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    until = args.until or now_utc()
    lab = Lab(args.state_dir, args.manager)
    try:
        push_search_script(lab)
    except (ValidationError, subprocess.TimeoutExpired, OSError) as exc:
        print(f"error: cannot prepare the search helper on {args.manager}: {exc}", file=sys.stderr)
        return 2

    failed = 0
    for hunt in selected:
        body = hunt_module.build_body(hunt, args.since, until)
        entry = {
            "run_at_utc": now_utc(), "since": args.since, "until": until,
            "index": hunt.data["index"], "query_sha256": hunt_module.query_digest(hunt),
            "soclab_version": __version__,
        }
        try:
            entry.update(hunt_module.trim_response(search(lab, hunt.data["index"], body)))
            problem = hunt_module.search_problem(entry)
            if problem:
                # HTTP 200 with failed shards: the counts would silently miss events.
                raise ValidationError(problem)
            total = entry["total"]
            print(f"{hunt.id}: {total.get('value', 0)}{'+' if total.get('relation') == 'gte' else ''} "
                  f"event(s) matched, {entry['took_ms']} ms")
        except (ValidationError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
            failed += 1
            entry["error"] = str(exc)[-600:]
            print(f"{hunt.id}: FAILED: {entry['error']}", file=sys.stderr)
        previous[hunt.id] = entry

    ordered = {key: previous[key] for key in sorted(previous)}
    try:
        write_text(to_json({"description": "Responses of the threat hunt searches (trimmed); "
                            "written by threat-hunting/run_hunts.py", "hunts": ordered}), args.results)
        if not args.no_render:
            outputs = hunt_module.build(REPO)
            for path, text in outputs.items():
                write_text(text, path)
            print(f"wrote {len(outputs)} generated files under threat-hunting/")
    except SocLabError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
