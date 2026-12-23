#!/usr/bin/env python3
"""Run the playbooks' investigation searches against the lab SIEM and record the results.

Each playbook names its searches in playbooks/queries/PB-NNN-<name>.json. A search is
OpenSearch query DSL for the Wazuh indexer without a time window. This script adds the
window, fills in the parameters (for example the computer under investigation), sends each
search through scripts/bash/indexer-search.sh on the manager over labctl's SSH connection,
and writes:

- a results file (default playbooks/query-results.json): the trimmed responses;
- a Markdown summary (default playbooks/query-results.md): one table per playbook.

It only reads from the SIEM. Run it on the machine that manages the lab VMs:

    python playbooks/run_queries.py --list
    python playbooks/run_queries.py --state-dir .labstate
    python playbooks/run_queries.py --state-dir .labstate --playbook PB-002 \\
        --param srcip=10.10.20.5 --since 2026-12-22T05:00:00Z --until 2026-12-22T07:00:00Z \\
        --results case-0001.json --markdown case-0001.md

During an investigation, write to your own case files as in the last example, so the
repository's results keep describing the documented test run. After changing only a title
or a purpose, `--render-only` rewrites the summary from the saved results without searching.

Exit status: 0 if every selected search ran, 1 if one failed (its error is recorded), 2 if
the query files or the arguments are invalid or the lab cannot be reached.
"""
from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import json
import logging
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tests" / "detection-validation"))
sys.path.insert(0, str(REPO / "scripts" / "python"))

from soclab import __version__  # noqa: E402
from soclab.common import SocLabError, load_json, md_escape, to_json, write_text  # noqa: E402
from soclab.hunts import search_problem, trim_response  # noqa: E402

LOG = logging.getLogger("run_queries")
QUERY_FOLDER = REPO / "playbooks" / "queries"
RESULTS = REPO / "playbooks" / "query-results.json"
MARKDOWN = REPO / "playbooks" / "query-results.md"
DEFAULT_SINCE = "2026-12-21T00:00:00Z"   # before the first lab event
INDICES = ("wazuh-alerts-4.x-*", "wazuh-archives-4.x-*")
FILE_NAME = re.compile(r"^(PB-\d{3})-[a-z0-9]+(?:-[a-z0-9]+)*\.json$")
QUERY_ID = re.compile(r"^(PB-\d{3})-Q\d+$")
PARAM_NAME = re.compile(r"^[a-z][a-z0-9_]*$")
PLACEHOLDER = re.compile(r"\{\{([a-z][a-z0-9_]*)\}\}")
SEARCH_KEYS = {"query", "aggs", "size", "sort", "_source", "track_total_hits"}
MAX_SIZE = 20          # events returned per search; aggregations do the counting
HITS_KEPT = 5          # events kept in the results file
BUCKETS_SHOWN = 5      # buckets shown per search in the Markdown summary
CELL_LIMIT = 120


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


# ------------------------------------------------------------------ query files

def placeholders(value: Any) -> set[str]:
    """Names of every {{parameter}} used anywhere in a search."""
    if isinstance(value, dict):
        return {name for item in value.values() for name in placeholders(item)}
    if isinstance(value, list):
        return {name for item in value for name in placeholders(item)}
    if isinstance(value, str):
        return set(PLACEHOLDER.findall(value))
    return set()


def check_file(data: Any, path: Path) -> dict[str, Any]:
    """Validate one query file and return it; raise SocLabError naming the problem."""
    match = FILE_NAME.match(path.name)
    if not match:
        raise SocLabError(f"{path.name}: file name must look like PB-001-short-name.json")
    if not isinstance(data, dict):
        raise SocLabError(f"{path.name}: must hold a JSON object")
    playbook = match.group(1)
    if data.get("playbook") != playbook:
        raise SocLabError(f"{path.name}: 'playbook' must be {playbook}")
    parameters = data.get("parameters", {})
    if not isinstance(parameters, dict):
        raise SocLabError(f"{path.name}: 'parameters' must be an object")
    for name, spec in parameters.items():
        if not PARAM_NAME.match(name):
            raise SocLabError(f"{path.name}: invalid parameter name {name!r}")
        if not isinstance(spec, dict) or not isinstance(spec.get("default"), str) or not spec.get("description"):
            raise SocLabError(f"{path.name}: parameter {name!r} needs a text 'default' and a 'description'")
    queries = data.get("queries")
    if not isinstance(queries, list) or not queries:
        raise SocLabError(f"{path.name}: 'queries' must be a non-empty list")
    for query in queries:
        if not isinstance(query, dict):
            raise SocLabError(f"{path.name}: every query must be an object")
        qid = query.get("id", "")
        id_match = QUERY_ID.match(str(qid))
        if not id_match or id_match.group(1) != playbook:
            raise SocLabError(f"{path.name}: query id {qid!r} must look like {playbook}-Q1")
        for key in ("title", "purpose"):
            if not isinstance(query.get(key), str) or not query[key].strip():
                raise SocLabError(f"{qid}: '{key}' is missing")
        if query.get("index") not in INDICES:
            raise SocLabError(f"{qid}: 'index' must be one of {', '.join(INDICES)}")
        search = query.get("search")
        if not isinstance(search, dict) or "query" not in search:
            raise SocLabError(f"{qid}: 'search' must be an object with a 'query'")
        unknown = set(search) - SEARCH_KEYS
        if unknown:
            raise SocLabError(f"{qid}: unsupported search keys: {', '.join(sorted(unknown))}")
        size = search.get("size", 0)
        if not isinstance(size, int) or not 0 <= size <= MAX_SIZE:
            raise SocLabError(f"{qid}: 'size' must be a whole number from 0 to {MAX_SIZE}")
        undeclared = placeholders(search) - set(parameters)
        if undeclared:
            raise SocLabError(f"{qid}: parameters used but not declared: {', '.join(sorted(undeclared))}")
    return data


def load_query_files(folder: Path = QUERY_FOLDER) -> list[dict[str, Any]]:
    """Every query file in the folder, validated, in playbook order; query ids are unique."""
    files: list[dict[str, Any]] = []
    seen: dict[str, str] = {}
    playbooks: dict[str, str] = {}
    for path in sorted(folder.glob("*.json")):
        data = check_file(load_json(path), path)
        if data["playbook"] in playbooks:
            raise SocLabError(f"{path.name}: {data['playbook']} already has {playbooks[data['playbook']]}")
        playbooks[data["playbook"]] = path.name
        for query in data["queries"]:
            if query["id"] in seen:
                raise SocLabError(f"{query['id']} appears in both {seen[query['id']]} and {path.name}")
            seen[query["id"]] = path.name
        data["file"] = path.name
        files.append(data)
    if not files:
        raise SocLabError(f"no query files in {folder}")
    return files


def substitute(value: Any, params: dict[str, str]) -> Any:
    """Copy of a search with every {{name}} replaced by its value."""
    if isinstance(value, dict):
        return {key: substitute(item, params) for key, item in value.items()}
    if isinstance(value, list):
        return [substitute(item, params) for item in value]
    if isinstance(value, str):
        return PLACEHOLDER.sub(lambda m: params[m.group(1)], value)
    return value


def query_digest(query: dict[str, Any]) -> str:
    """Identifies a search (index and DSL, parameters unfilled); changes when either changes."""
    canonical = json.dumps({"index": query["index"], "search": query["search"]},
                           sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_body(search: dict[str, Any], since: str, until: str) -> dict[str, Any]:
    """The search as it is sent: inside a time window on the indexed `timestamp`."""
    query = copy.deepcopy(search)
    window = {"range": {"timestamp": {"gte": since, "lte": until}}}
    inner = query.pop("query")
    body: dict[str, Any] = {"size": query.pop("size", 0)}
    if "track_total_hits" in query:
        body["track_total_hits"] = query.pop("track_total_hits")
    body["query"] = {"bool": {"filter": [window, inner]}}
    body.update(query)
    return body


def parameter_values(data: dict[str, Any], given: dict[str, str]) -> dict[str, str]:
    """Defaults of a playbook's parameters, overridden by the ones given on the command line."""
    values = {name: spec["default"] for name, spec in data.get("parameters", {}).items()}
    values.update({name: value for name, value in given.items() if name in values})
    return values


def parse_params(pairs: list[str]) -> dict[str, str]:
    params: dict[str, str] = {}
    for pair in pairs:
        name, sep, value = pair.partition("=")
        if not sep or not PARAM_NAME.match(name) or not value:
            raise SocLabError(f"--param needs name=value, got {pair!r}")
        if any(ch in value for ch in "\"\\\n\r"):
            raise SocLabError(f"--param {name}: quotes, backslashes and line breaks are not allowed")
        params[name] = value
    return params


# ------------------------------------------------------------------ rendering

def cell(value: Any) -> str:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    text = " ".join(text.split())
    if len(text) > CELL_LIMIT:
        text = text[: CELL_LIMIT - 3] + "..."
    return md_escape(text)


def summarise(entry: dict[str, Any], order: list[str] | None = None) -> str:
    """The first aggregation's top buckets (or value), or the newest event, in one cell.

    `order` is the aggregation names as the search defines them: the indexer returns them
    in an order of its own, and the first one defined is the one meant to be shown."""
    aggs = entry.get("aggregations") or {}
    names = [name for name in (order or []) if name in aggs] + [name for name in aggs if name not in (order or [])]
    for name in names:
        result = aggs[name]
        if not isinstance(result, dict):
            continue
        if "buckets" in result:
            buckets = result["buckets"]
            if isinstance(buckets, dict):
                buckets = [{"key": key, **value} for key, value in buckets.items()]
            if not buckets:
                return f"{cell(name)}: none"
            shown = [f"{cell(b.get('key_as_string', b.get('key')))} ({b.get('doc_count', 0)})"
                     for b in buckets[:BUCKETS_SHOWN]]
            more = f", +{len(buckets) - BUCKETS_SHOWN} more" if len(buckets) > BUCKETS_SHOWN else ""
            return f"{cell(name)}: " + ", ".join(shown) + more
        if "value" in result:
            return f"{cell(name)}: {cell(result.get('value_as_string', result['value']))}"
        if "doc_count" in result:
            return f"{cell(name)}: {result['doc_count']}"
    hits = entry.get("hits") or []
    return f"newest: {cell(hits[0])}" if hits else "no events"


def matched(entry: dict[str, Any]) -> str:
    total = entry.get("total") or {}
    return f"{total.get('value', 0)}{'+' if total.get('relation') == 'gte' else ''}"


def link(target: Path, markdown: Path) -> str:
    """A relative link from the summary file to a file or folder of the repository."""
    try:
        return Path(os.path.relpath(target, markdown.resolve().parent)).as_posix()
    except ValueError:  # on another drive (Windows): no relative link exists
        try:
            return target.resolve().relative_to(REPO).as_posix()
        except ValueError:
            return target.name


def render(files: list[dict[str, Any]], results: dict[str, Any],
           markdown: Path = MARKDOWN, results_file: Path = RESULTS) -> str:
    # The summary can be written anywhere (a case file, for example), so the links to the
    # searches and to the full responses are worked out from where it is written.
    queries_link = link(QUERY_FOLDER, markdown) + "/"
    results_link = link(results_file.resolve(), markdown)
    lines = [
        "# Playbook query results",
        "",
        "<!-- Generated by playbooks/run_queries.py. Do not edit by hand. -->",
        "",
        "Each playbook's investigation searches, as last run against the lab SIEM. \"Matched\" is",
        "the number of alerts or events in the time window that matched the search, not a number",
        f"of incidents. The searches themselves are in [`queries/`]({queries_link}); the full responses",
        f"(aggregations and a few events) are in [`{results_file.name}`]({results_link}).",
        "",
        "The lab's indices hold two kinds of data. Real events come from the lab VMs (agents",
        "`corp-ws01`, `corp-lnx01` and the sensor on `soc-siem01`). **Synthetic** Windows events come",
        "from the detection replay, which injects them on the manager: their alerts carry the agent",
        "name `soc-siem01`, computer names such as `h-<case>`, accounts such as `u-<case>` (for",
        "example `u-det027p`) and addresses in 10.66.0.0/16. Everything in the lab is a simulation;",
        "none of it is a real compromise.",
        "",
        "Windows paths and account names appear with doubled backslashes (`C:\\\\Windows`) because",
        "that is how the Wazuh agent stores them. The searches therefore match Windows values with",
        "wildcards that contain no backslash, such as `*powershell.exe`.",
        "",
    ]
    for data in files:
        lines += [f"## {data['playbook']}", "",
                  "| Query | Question it answers | Index | Run (UTC) | Window (UTC) | Parameters | Matched | Main result |",
                  "|---|---|---|---|---|---|---|---|"]
        for query in data["queries"]:
            entry = results.get(query["id"])
            index = "alerts" if query["index"].startswith("wazuh-alerts") else "archives"
            if entry is None:
                lines.append(f"| {query['id']} | {cell(query['title'])} | {index} | not run | | | | |")
                continue
            params = ", ".join(f"{k}={v}" for k, v in sorted((entry.get("parameters") or {}).items())) or "none"
            window = f"{entry.get('since', '?')} to {entry.get('until', '?')}"
            if entry.get("error"):
                result, count = f"FAILED: {cell(entry['error'])}", "-"
            else:
                result, count = summarise(entry, list(query["search"].get("aggs", {}))), matched(entry)
            if entry.get("query_sha256") != query_digest(query):
                result = "**search changed since this run: run it again** " + result
            lines.append(f"| {query['id']} | {cell(query['title'])} | {index} | {entry.get('run_at_utc', '?')} | "
                         f"{window} | {cell(params)} | {count} | {result} |")
        lines.append("")
    return "\n".join(lines)


# ------------------------------------------------------------------ main

def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--state-dir", type=Path, help="labctl state directory (SSH key, known hosts)")
    parser.add_argument("--manager", default="soc-siem01", help="the Wazuh manager VM (default: soc-siem01)")
    parser.add_argument("--playbook", action="append", default=[], metavar="PB-NNN",
                        help="run only this playbook's searches (repeat for more); default: all")
    parser.add_argument("--param", action="append", default=[], metavar="NAME=VALUE",
                        help="set a search parameter, for example host=corp-ws01 (repeat for more)")
    parser.add_argument("--since", type=utc, default=DEFAULT_SINCE, help=f"window start (default {DEFAULT_SINCE})")
    parser.add_argument("--until", type=utc, help="window end (default: now)")
    parser.add_argument("--results", type=Path, default=RESULTS, help="results file (default: %(default)s)")
    parser.add_argument("--markdown", type=Path, default=MARKDOWN, help="summary file (default: %(default)s)")
    parser.add_argument("--list", action="store_true", help="print the searches and their parameters; do not run")
    parser.add_argument("--render-only", action="store_true",
                        help="rewrite the Markdown summary from the existing results file; do not search")
    parser.add_argument("-v", "--verbose", action="store_true")
    return parser.parse_args(argv)


def print_list(files: list[dict[str, Any]]) -> None:
    for data in files:
        params = ", ".join(f"{name}={spec['default']}" for name, spec in data.get("parameters", {}).items())
        print(f"{data['playbook']} ({data['file']}) parameters: {params or 'none'}")
        for query in data["queries"]:
            print(f"  {query['id']}  {query['index']}  {query['title']}")


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(levelname)s %(name)s: %(message)s")
    try:
        files = load_query_files()
        given = parse_params(args.param)
        known = {name for data in files for name in data.get("parameters", {})}
        unknown_params = set(given) - known
        if unknown_params:
            raise SocLabError(f"unknown parameter(s): {', '.join(sorted(unknown_params))}")
        unknown = set(args.playbook) - {data["playbook"] for data in files}
        if unknown:
            raise SocLabError(f"unknown playbook(s): {', '.join(sorted(unknown))}")
        if args.list:
            print_list(files)
            return 0
        selected = [data for data in files if not args.playbook or data["playbook"] in args.playbook]
        previous = load_json(args.results)["queries"] if args.results.is_file() else {}
        # Keep only searches that still exist, so the results never describe a removed search.
        current = {query["id"] for data in files for query in data["queries"]}
        if args.render_only:
            if not args.results.is_file():
                raise SocLabError(f"no results file to render: {args.results}")
            write_text(render(files, {key: previous[key] for key in sorted(previous) if key in current},
                              args.markdown, args.results), args.markdown)
            print(f"wrote {args.markdown}")
            return 0
    except SocLabError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    from live_validate import Lab, ValidationError  # noqa: E402  (needs only the standard library)
    from telemetry_check import push_search_script, search  # noqa: E402

    until = args.until or now_utc()
    if until <= args.since:
        print("error: --until must be later than --since", file=sys.stderr)
        return 2
    lab = Lab(args.state_dir, args.manager)
    try:
        push_search_script(lab)
    except (ValidationError, subprocess.TimeoutExpired, OSError) as exc:
        print(f"error: cannot prepare the search helper on {args.manager}: {exc}", file=sys.stderr)
        return 2

    failed = 0
    for data in selected:
        params = parameter_values(data, given)
        for query in data["queries"]:
            body = build_body(substitute(query["search"], params), args.since, until)
            entry: dict[str, Any] = {
                "run_at_utc": now_utc(), "since": args.since, "until": until, "index": query["index"],
                "parameters": {name: params[name] for name in sorted(placeholders(query["search"]))},
                "query_sha256": query_digest(query), "soclab_version": __version__,
            }
            try:
                trimmed = trim_response(search(lab, query["index"], body))
                problem = search_problem(trimmed)
                if problem:
                    raise ValidationError(problem)
                trimmed["hits"] = trimmed["hits"][:HITS_KEPT]
                entry.update(trimmed)
                print(f"{query['id']}: {matched(entry)} matched, {entry['took_ms']} ms")
            except (ValidationError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
                failed += 1
                entry["error"] = str(exc)[-600:]
                print(f"{query['id']}: FAILED: {entry['error']}", file=sys.stderr)
            previous[query["id"]] = entry

    ordered = {key: previous[key] for key in sorted(previous) if key in current}
    try:
        write_text(to_json({"description": "Responses of the playbooks' investigation searches "
                            "(trimmed); written by playbooks/run_queries.py", "queries": ordered}), args.results)
        write_text(render(files, ordered, args.markdown, args.results), args.markdown)
    except SocLabError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"wrote {args.results} and {args.markdown}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
