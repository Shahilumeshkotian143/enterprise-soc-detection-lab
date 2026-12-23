"""Incident response playbooks: the search runner and the playbook documents.

The runner (playbooks/run_queries.py) is tested with small synthetic query files and
synthetic indexer responses; no lab is needed. The document tests read the repository's
own playbooks and check every statement that another file can confirm: the detections,
their rules, statuses and ATT&CK techniques against the detection matrix; the severity
tables against the rule levels, the asset list and soclab's priority formula; the searches
against the query files and the recorded results; and every relative link.
"""
from __future__ import annotations

import argparse
import copy
import csv
import importlib.util
import json
import re
from pathlib import Path

import pytest

from soclab.common import SocLabError
from soclab.detections import Detection, load_rules
from soclab.enrich import UNKNOWN_CRITICALITY, priority
from soclab.inventory import load_assets

ROOT = Path(__file__).resolve().parents[2]
PLAYBOOKS = ROOT / "playbooks"
SECTIONS = [
    "1. Alert description", "2. Business impact", "3. Triage", "4. Severity", "5. Checklist",
    "6. Evidence", "7. Log sources", "8. Queries", "9. Decision points", "10. False positives",
    "11. Escalation", "12. Containment", "13. Eradication", "14. Recovery",
    "15. Closure criteria", "16. Documentation template",
]
HEADER_FIELDS = ["Playbook", "Detections", "ATT&CK", "Platforms", "Searches", "Status",
                 "Lab activity in the results"]
NUMBER_WORDS = {1: "one", 2: "two", 3: "three", 4: "four", 5: "five", 6: "six", 7: "seven",
                8: "eight", 9: "nine", 10: "ten"}
DETECTION_ENTRY = re.compile(r"(DET-\d{3}) \((rules? [0-9, and]+); ([A-Z ]+)\)")
LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
NAME = Path("PB-001-test-search.json")


def load_runner():
    """playbooks/ is not a package, so the runner is loaded from its file."""
    spec = importlib.util.spec_from_file_location("run_queries", PLAYBOOKS / "run_queries.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rq = load_runner()


# ------------------------------------------------------------------ runner: query files

def query_file(**changes):
    data = {
        "playbook": "PB-001",
        "parameters": {"host": {"default": "corp-ws01", "description": "computer under investigation"}},
        "queries": [{
            "id": "PB-001-Q1", "title": "Events per computer", "purpose": "Counts events per computer.",
            "index": "wazuh-archives-4.x-*",
            "search": {"size": 2, "query": {"term": {"agent.name": "{{host}}"}},
                       "aggs": {"computers": {"terms": {"field": "agent.name", "size": 5}}}},
        }],
    }
    data.update(changes)
    return data


def change_query(**changes):
    data = query_file()
    data["queries"][0].update(changes)
    return data


def change_search(**changes):
    data = query_file()
    data["queries"][0]["search"].update(changes)
    return data


def write_json(folder, name, data):
    (folder / name).write_text(json.dumps(data), encoding="utf-8")


def test_a_valid_query_file_is_accepted():
    data = query_file()
    assert rq.check_file(data, NAME) is data


@pytest.mark.parametrize("name", ["pb-001-test.json", "PB-001_test.json", "PB-1-test.json",
                                  "PB-001-Test.json", "PB-001-test.yml"])
def test_query_file_names_must_follow_the_pattern(name):
    with pytest.raises(SocLabError, match="file name must look like"):
        rq.check_file(query_file(), Path(name))


@pytest.mark.parametrize("data, message", [
    ([], "must hold a JSON object"),
    (query_file(playbook="PB-002"), "'playbook' must be PB-001"),
    (query_file(parameters=[]), "'parameters' must be an object"),
    (query_file(parameters={"Host": {"default": "x", "description": "y"}}), "invalid parameter name"),
    (query_file(parameters={"host": {"default": 5, "description": "y"}}), "needs a text 'default'"),
    (query_file(parameters={"host": {"default": "x"}}), "and a 'description'"),
    (query_file(queries=[]), "'queries' must be a non-empty list"),
    (query_file(queries=["PB-001-Q1"]), "every query must be an object"),
    (change_query(id="PB-002-Q1"), "must look like PB-001-Q1"),
    (change_query(id="PB-001-1"), "must look like PB-001-Q1"),
    (change_query(title=" "), "'title' is missing"),
    (change_query(purpose=None), "'purpose' is missing"),
    (change_query(index="wazuh-*"), "'index' must be one of"),
    (change_query(search={"size": 0}), "must be an object with a 'query'"),
    (change_search(script_fields={}), "unsupported search keys: script_fields"),
    (change_search(size=21), "'size' must be a whole number from 0 to 20"),
    (change_search(size=-1), "'size' must be a whole number"),
    (change_search(size="5"), "'size' must be a whole number"),
    (change_search(query={"term": {"agent.name": "{{computer}}"}}), "not declared: computer"),
])
def test_invalid_query_files_are_refused(data, message):
    with pytest.raises(SocLabError, match=re.escape(message)):
        rq.check_file(data, NAME)


def test_query_files_load_in_playbook_order(tmp_path):
    second = query_file(playbook="PB-002")
    second["queries"][0]["id"] = "PB-002-Q1"
    write_json(tmp_path, "PB-002-second.json", second)
    write_json(tmp_path, "PB-001-first.json", query_file())
    files = rq.load_query_files(tmp_path)
    assert [data["playbook"] for data in files] == ["PB-001", "PB-002"]
    assert [data["file"] for data in files] == ["PB-001-first.json", "PB-002-second.json"]


def test_a_playbook_may_have_only_one_query_file(tmp_path):
    write_json(tmp_path, "PB-001-first.json", query_file())
    write_json(tmp_path, "PB-001-again.json", query_file())
    with pytest.raises(SocLabError, match="already has"):
        rq.load_query_files(tmp_path)


def test_query_ids_must_be_unique(tmp_path):
    data = query_file()
    data["queries"].append(copy.deepcopy(data["queries"][0]))
    write_json(tmp_path, "PB-001-first.json", data)
    with pytest.raises(SocLabError, match="appears in both"):
        rq.load_query_files(tmp_path)


def test_an_empty_query_folder_is_refused(tmp_path):
    with pytest.raises(SocLabError, match="no query files"):
        rq.load_query_files(tmp_path)


def test_the_repository_query_files_are_valid_and_numbered_without_gaps():
    files = rq.load_query_files()
    assert len(files) >= 12
    for data in files:
        ids = [query["id"] for query in data["queries"]]
        assert ids == [f"{data['playbook']}-Q{n}" for n in range(1, len(ids) + 1)]


# ------------------------------------------------------------------ runner: searches

def test_placeholders_and_substitute_reach_every_nested_string():
    search = {
        "query": {"bool": {"filter": [{"term": {"agent.name": "{{host}}"}},
                                      {"wildcard": {"user": {"value": "*{{user}}*"}}}]}},
        "size": 3, "note": "{host} and {{Host}} are not placeholders",
    }
    original = copy.deepcopy(search)
    assert rq.placeholders(search) == {"host", "user"}
    filled = rq.substitute(search, {"host": "corp-ws01", "user": "socadmin"})
    assert filled["query"]["bool"]["filter"] == [{"term": {"agent.name": "corp-ws01"}},
                                                 {"wildcard": {"user": {"value": "*socadmin*"}}}]
    assert filled["size"] == 3 and filled["note"] == original["note"]
    assert search == original


def test_build_body_puts_the_search_inside_the_time_window():
    search = {"size": 2, "track_total_hits": True, "sort": [{"timestamp": "desc"}],
              "_source": ["timestamp"], "query": {"term": {"rule.id": "100110"}},
              "aggs": {"agents": {"terms": {"field": "agent.name"}}}}
    original = copy.deepcopy(search)
    body = rq.build_body(search, "2026-12-21T00:00:00Z", "2026-12-22T00:00:00Z")
    assert body["query"] == {"bool": {"filter": [
        {"range": {"timestamp": {"gte": "2026-12-21T00:00:00Z", "lte": "2026-12-22T00:00:00Z"}}},
        {"term": {"rule.id": "100110"}},
    ]}}
    assert body["size"] == 2 and body["track_total_hits"] is True
    assert (body["sort"], body["_source"], body["aggs"]) == (original["sort"], original["_source"], original["aggs"])
    assert search == original


def test_build_body_returns_no_events_unless_asked():
    body = rq.build_body({"query": {"match_all": {}}}, "2026-12-21T00:00:00Z", "2026-12-22T00:00:00Z")
    assert body["size"] == 0 and "track_total_hits" not in body


def test_parse_params_accepts_name_value_pairs():
    assert rq.parse_params(["host=corp-ws01", "srcip=10.10.20.5", "pattern=a=b"]) == {
        "host": "corp-ws01", "srcip": "10.10.20.5", "pattern": "a=b"}


@pytest.mark.parametrize("pair", ["host", "host=", "=corp-ws01", "Host=x", 'host=a"b',
                                  "host=a\\b", "host=a\nb", "host=a\rb"])
def test_parse_params_refuses_bad_pairs(pair):
    with pytest.raises(SocLabError):
        rq.parse_params([pair])


def test_parameter_values_use_the_defaults_unless_given():
    data = query_file()
    assert rq.parameter_values(data, {}) == {"host": "corp-ws01"}
    assert rq.parameter_values(data, {"host": "corp-lnx01", "srcip": "10.10.20.5"}) == {"host": "corp-lnx01"}


def test_utc_converts_offsets_and_refuses_times_without_a_zone():
    assert rq.utc("2026-12-22T12:07:00+05:30") == "2026-12-22T06:37:00Z"
    assert rq.utc("2026-12-22T06:37:00Z") == "2026-12-22T06:37:00Z"
    for bad in ("2026-12-22T06:37:00", "yesterday"):
        with pytest.raises(argparse.ArgumentTypeError):
            rq.utc(bad)


def test_query_digest_follows_the_search_not_the_wording():
    query = query_file()["queries"][0]
    reworded = {"title": "Other", "purpose": "Other", "index": query["index"],
                "search": dict(reversed(list(query["search"].items())))}
    assert rq.query_digest(query) == rq.query_digest(reworded)
    assert rq.query_digest(query) != rq.query_digest({**query, "index": "wazuh-alerts-4.x-*"})
    changed = copy.deepcopy(query)
    changed["search"]["size"] = 3
    assert rq.query_digest(query) != rq.query_digest(changed)


# ------------------------------------------------------------------ runner: summary

def entry_for(query, **changes):
    entry = {
        "run_at_utc": "2026-12-22T06:37:31Z", "since": "2026-12-21T00:00:00Z",
        "until": "2026-12-22T06:37:00Z", "index": query["index"],
        "parameters": {name: "corp-ws01" for name in rq.placeholders(query["search"])},
        "query_sha256": rq.query_digest(query), "soclab_version": "test", "took_ms": 5,
        "timed_out": False, "shards": {"total": 1, "successful": 1, "skipped": 0, "failed": 0},
        "shard_failures": [], "total": {"value": 7, "relation": "eq"}, "hits": [], "aggregations": {},
    }
    entry.update(changes)
    return entry


def rows_of(text):
    return {line.split(" | ")[0][2:]: line for line in text.splitlines() if line.startswith("| PB-")}


def test_render_shows_the_first_aggregation_the_search_defines():
    data = query_file(file=NAME.name)
    query = data["queries"][0]
    query["search"]["aggs"] = {"computers": {"terms": {"field": "agent.name"}},
                               "first_seen": {"min": {"field": "timestamp"}}}
    entry = entry_for(query, aggregations={   # the indexer returns its own order
        "first_seen": {"value": 1.0, "value_as_string": "2026-12-21T12:00:00.000Z"},
        "computers": {"buckets": [{"key": f"host{n}", "doc_count": 10 - n} for n in range(7)]},
    })
    row = rows_of(rq.render([data], {"PB-001-Q1": entry}))["PB-001-Q1"]
    assert "computers: host0 (10), host1 (9), host2 (8), host3 (7), host4 (6), +2 more" in row
    assert "| 7 |" in row and "| host=corp-ws01 |" in row and "| archives |" in row


def test_render_marks_missing_failed_and_outdated_results():
    data = query_file(file=NAME.name)
    for number in (2, 3):
        extra = copy.deepcopy(data["queries"][0])
        extra["id"] = f"PB-001-Q{number}"
        data["queries"].append(extra)
    results = {
        "PB-001-Q2": entry_for(data["queries"][1], error="HTTP 400 from the indexer"),
        "PB-001-Q3": entry_for(data["queries"][2], query_sha256="0" * 64),
    }
    rows = rows_of(rq.render([data], results))
    assert "| not run |" in rows["PB-001-Q1"]
    assert "FAILED: HTTP 400 from the indexer" in rows["PB-001-Q2"] and "| - |" in rows["PB-001-Q2"]
    assert "**search changed since this run: run it again**" in rows["PB-001-Q3"]


def test_render_escapes_telemetry_in_table_cells():
    data = query_file(file=NAME.name)
    query = data["queries"][0]
    entry = entry_for(query, aggregations={"computers": {"buckets": [
        {"key": "a|b [x](http://evil.test) <img>", "doc_count": 1}]}})
    row = rows_of(rq.render([data], {"PB-001-Q1": entry}))["PB-001-Q1"]
    assert "a\\|b \\[x\\](http\\[:\\]//evil.test) \\<img\\>" in row
    assert len(re.findall(r"(?<!\\)\|", row)) == 9   # eight cells, nothing injected


def test_matched_marks_a_lower_bound():
    assert rq.matched({"total": {"value": 10000, "relation": "gte"}}) == "10000+"
    assert rq.matched({"total": {"value": 3, "relation": "eq"}}) == "3"
    assert rq.matched({}) == "0"


def test_summarise_handles_every_kind_of_result():
    assert rq.summarise({"aggregations": {"last_seen": {"value": 1.0, "value_as_string": "2026-12-22T05:00:00Z"}}}) \
        == "last\\_seen: 2026-12-22T05:00:00Z"
    assert rq.summarise({"aggregations": {"sudo": {"doc_count": 12, "commands": {"buckets": []}}}}) == "sudo: 12"
    assert rq.summarise({"aggregations": {"kinds": {"buckets": {"alerts": {"doc_count": 3}}}}}) == "kinds: alerts (3)"
    assert rq.summarise({"aggregations": {"agents": {"buckets": []}}}) == "agents: none"
    assert rq.summarise({"hits": [{"agent": {"name": "corp-ws01"}}]}).startswith("newest: ")
    assert rq.summarise({}) == "no events"


# ------------------------------------------------------------------ runner: command line (no lab)

def test_list_needs_no_lab(capsys):
    assert rq.main(["--list"]) == 0
    out = capsys.readouterr().out
    for data in rq.load_query_files():
        assert f"{data['playbook']} ({data['file']})" in out


@pytest.mark.parametrize("argv, message", [
    (["--param", "nosuch=1", "--list"], "unknown parameter(s): nosuch"),
    (["--playbook", "PB-999", "--list"], "unknown playbook(s): PB-999"),
    (["--param", 'host=a"b', "--list"], "quotes, backslashes and line breaks"),
    (["--since", "2026-12-22T00:00:00Z", "--until", "2026-12-21T00:00:00Z"], "--until must be later"),
])
def test_bad_arguments_stop_before_the_lab_is_contacted(argv, message, capsys):
    assert rq.main(argv) == 2
    assert message in capsys.readouterr().err


def test_render_only_rewrites_the_summary_and_drops_removed_searches(tmp_path):
    query = rq.load_query_files()[0]["queries"][0]
    results = tmp_path / "results.json"
    results.write_text(json.dumps({"description": "test", "queries": {
        query["id"]: entry_for(query),
        "PB-999-Q1": entry_for({"index": "wazuh-alerts-4.x-*", "search": {"query": {"match_all": {}}}}),
    }}), encoding="utf-8")
    before = results.read_bytes()
    summary = tmp_path / "summary.md"
    assert rq.main(["--render-only", "--results", str(results), "--markdown", str(summary)]) == 0
    text = summary.read_text(encoding="utf-8")
    assert "PB-999" not in text
    assert "2026-12-22T06:37:31Z" in rows_of(text)[query["id"]]
    assert results.read_bytes() == before


def test_render_only_needs_a_results_file(tmp_path, capsys):
    summary = tmp_path / "summary.md"
    assert rq.main(["--render-only", "--results", str(tmp_path / "missing.json"), "--markdown", str(summary)]) == 2
    assert "no results file to render" in capsys.readouterr().err
    assert not summary.exists()


def test_the_recorded_summary_matches_the_recorded_results():
    recorded = json.loads((PLAYBOOKS / "query-results.json").read_text(encoding="utf-8"))["queries"]
    expected = rq.render(rq.load_query_files(), recorded)
    expected += "" if expected.endswith("\n") else "\n"   # as write_text saves it
    assert (PLAYBOOKS / "query-results.md").read_text(encoding="utf-8") == expected


# ------------------------------------------------------------------ the playbooks

def outside_code(text):
    """The text without fenced blocks and inline code, where links and headings do not count."""
    text = re.sub(r"^```.*?^```[ \t]*$", "", text, flags=re.S | re.M)
    return re.sub(r"`[^`\n]*`", "", text)


def github_anchors(text):
    """The anchors GitHub gives the headings of a Markdown file."""
    anchors, seen = set(), {}
    for line in outside_code(text).splitlines():
        match = re.match(r"^#{1,6}\s+(.+?)\s*#*\s*$", line)
        if not match:
            continue
        slug = re.sub(r"[^\w\- ]", "", match.group(1).lower()).replace(" ", "-")
        count = seen.get(slug, 0)
        seen[slug] = count + 1
        anchors.add(slug if count == 0 else f"{slug}-{count}")
    return anchors


class Playbook:
    def __init__(self, path: Path):
        self.path = path
        self.text = path.read_text(encoding="utf-8")
        self.id = path.name[:6]
        lines = self.text.splitlines()
        self.title = lines[0]
        self.header: dict[str, str] = {}
        for line in lines[1:]:
            if line.startswith("## "):
                break
            match = re.match(r"^\| (.+?) \| (.+) \|$", line)
            if match and match.group(1) != "Field":
                self.header[match.group(1)] = match.group(2)
        self.headings = [line[3:] for line in outside_code(self.text).splitlines() if line.startswith("## ")]
        self.sections: dict[str, str] = {}
        current = None
        for line in lines:
            if line.startswith("## ") and line[3:] in SECTIONS:
                current = line[3:]
                self.sections[current] = ""
            elif current:
                self.sections[current] += line + "\n"

    def flat(self, section: str) -> str:
        """A section's text on one line, so wrapped sentences can be matched."""
        return " ".join(self.sections[section].split())

    def detections(self) -> list[tuple[str, str, str]]:
        return DETECTION_ENTRY.findall(self.header["Detections"])


PLAYBOOK_FILES = sorted(PLAYBOOKS.glob("*/PB-*.md"), key=lambda path: path.name)
IDS = [path.name[:6] for path in PLAYBOOK_FILES]


@pytest.fixture(scope="module")
def matrix():
    with open(ROOT / "detections" / "detection-matrix.csv", encoding="utf-8", newline="") as handle:
        return {row["id"]: row for row in csv.DictReader(handle)}


@pytest.fixture(scope="module")
def technique_names():
    data = json.loads((ROOT / "reports" / "coverage-reports" / "attack-coverage.json").read_text(encoding="utf-8"))
    return {entry["technique"]: entry["name"] for entry in data["techniques"]}


@pytest.fixture(scope="module")
def rules():
    return load_rules(ROOT / "detections" / "wazuh")


@pytest.fixture(scope="module")
def query_files():
    return {data["playbook"]: data for data in rq.load_query_files()}


@pytest.fixture(scope="module")
def recorded():
    return json.loads((PLAYBOOKS / "query-results.json").read_text(encoding="utf-8"))["queries"]


def rules_text(rule_ids: list[str]) -> str:
    if len(rule_ids) == 1:
        return f"rule {rule_ids[0]}"
    return "rules " + ", ".join(rule_ids[:-1]) + " and " + rule_ids[-1]


def test_there_are_at_least_twelve_playbooks_numbered_without_gaps():
    assert len(IDS) >= 12
    assert IDS == [f"PB-{n:03d}" for n in range(1, len(IDS) + 1)]


def test_every_playbook_has_one_query_file_with_the_same_name(query_files):
    assert {path.stem for path in PLAYBOOK_FILES} == {Path(data["file"]).stem for data in query_files.values()}


def test_the_readme_lists_every_playbook():
    readme = (PLAYBOOKS / "README.md").read_text(encoding="utf-8")
    targets = set(LINK.findall(outside_code(readme)))
    for path in PLAYBOOK_FILES:
        assert path.relative_to(PLAYBOOKS).as_posix() in targets, f"{path.name} is not linked from the README"


@pytest.mark.parametrize("path", PLAYBOOK_FILES, ids=IDS)
def test_structure(path):
    book = Playbook(path)
    assert book.title == f"# {book.header['Playbook']}" and book.header["Playbook"].startswith(f"{book.id} ")
    assert list(book.header) == HEADER_FIELDS
    assert book.headings == SECTIONS
    assert "Common process: [`incident-handling.md`](../incident-response/incident-handling.md)." in book.text
    assert "![" not in book.text   # text only: no images


@pytest.mark.parametrize("path", PLAYBOOK_FILES, ids=IDS)
def test_detections_rules_and_statuses_match_the_matrix(path, matrix):
    book = Playbook(path)
    entries = book.detections()
    assert entries, "no detections listed"
    assert ", ".join(f"{det} ({rule_part}; {status})" for det, rule_part, status in entries) == book.header["Detections"]
    for det, rule_part, status in entries:
        row = matrix[det]
        assert rule_part == rules_text(row["wazuh_rules"].split(";")), det
        assert status == row["status"], det


@pytest.mark.parametrize("path", PLAYBOOK_FILES, ids=IDS)
def test_attack_techniques_are_those_of_the_detections(path, matrix, technique_names):
    book = Playbook(path)
    expected: list[str] = []
    for det, _, _ in book.detections():
        for technique in matrix[det]["attack_techniques"].split(";"):
            if technique and technique not in expected:
                expected.append(technique)
    assert book.header["ATT&CK"] == "; ".join(f"{t} {technique_names[t]}" for t in expected)


@pytest.mark.parametrize("path", PLAYBOOK_FILES, ids=IDS)
def test_platforms_are_those_of_the_detections(path, matrix):
    book = Playbook(path)
    named = {part.strip().lower() for part in re.sub(r"\([^)]*\)", "", book.header["Platforms"]).split(",")}
    expected = {platform for det, _, _ in book.detections() for platform in matrix[det]["platforms"].split(";")}
    assert named == expected


@pytest.mark.parametrize("path", PLAYBOOK_FILES, ids=IDS)
def test_severity_table_follows_the_rule_levels_and_the_priority_formula(path, matrix, rules):
    book = Playbook(path)
    assets = load_assets()
    levels = sorted({int(asset["criticality"]) for asset in assets} | {UNKNOWN_CRITICALITY})
    columns = []
    for level in levels:
        names = sorted(str(asset["name"]) for asset in assets if int(asset["criticality"]) == level)
        names += ["unlisted machines"] if level == UNKNOWN_CRITICALITY else []
        columns.append(f"Criticality {level} ({', '.join(names)})")
    table = [line for line in book.sections["4. Severity"].splitlines() if line.startswith("| ")]
    assert book.sections["4. Severity"].strip().startswith("Generated from the rule levels in")
    assert table[0] == "| " + " | ".join(["Rule", "Detection", "Platform", "Level", "Severity", *columns]) + " |"
    owner = {rule: row["id"] for row in matrix.values() for rule in row["wazuh_rules"].split(";")}
    listed = [rule for det, _, _ in book.detections() for rule in matrix[det]["wazuh_rules"].split(";")]
    shown = []
    for line in table[1:]:
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        rule_id, det, platform, level, severity, *priorities = cells
        shown.append(rule_id)
        rule = rules[rule_id]
        assert det == owner[rule_id], rule_id
        assert level == str(rule.level), rule_id
        assert severity == Detection({"id": det, "rules": [rule_id]}, [rule]).severity, rule_id
        assert priorities == [f"{priority(rule.level, c)} ({rule.level * c})" for c in levels], rule_id
        platforms = set(matrix[det]["platforms"].split(";"))
        if platform == "Endpoint and network":
            assert "network" in platforms and platforms & {"windows", "linux"}, rule_id
        else:
            assert platform.lower() in platforms, rule_id
    assert len(shown) == len(set(shown)) and set(shown) == set(listed)


@pytest.mark.parametrize("path", PLAYBOOK_FILES, ids=IDS)
def test_searches_match_the_query_file_and_the_recorded_run(path, query_files, recorded):
    book = Playbook(path)
    data = query_files[book.id]
    queries = data["queries"]
    stem = Path(data["file"]).stem
    assert stem == path.stem
    assert book.header["Searches"] == (f"[`{stem}.json`](../queries/{stem}.json), last run in "
                                       f"[`query-results.md`](../query-results.md#{book.id.lower()})")
    entries = [recorded[query["id"]] for query in queries]
    for query, entry in zip(queries, entries):
        assert not entry.get("error") and not entry.get("shard_failures"), query["id"]
        assert entry["query_sha256"] == rq.query_digest(query), f"{query['id']} changed since its run"
        defaults = {name: spec["default"] for name, spec in data.get("parameters", {}).items()}
        assert entry["parameters"] == {name: defaults[name] for name in rq.placeholders(query["search"])}
    runs = {entry["run_at_utc"][:16] for entry in entries}
    windows = {(entry["since"], entry["until"]) for entry in entries}
    assert len(runs) == 1 and len(windows) == 1, "the searches of one playbook ran together"
    day, minute = runs.pop().split("T")
    since, until = windows.pop()
    word = NUMBER_WORDS[len(queries)]
    assert book.header["Status"] == (f"PARTIALLY VALIDATED: the {word} searches are TESTED (run against the lab SIEM "
                                     f"on {day}, {minute} UTC); the response steps are NOT TESTED")
    assert book.flat("8. Queries").startswith(
        f"All {word} searches ran on {day} ({minute} UTC) over {since[:16].replace('T', ' ')} to "
        f"{until[:16].replace('T', ' ')} UTC")
    for name, value in defaults.items():
        assert f"`{name}={value}`" in book.flat("8. Queries"), f"section 8 does not say {name}={value}"
    bullets = re.findall(r"^- \*\*(PB-\d{3}-Q\d+)\*\* \((alerts|archives)\): .+? Result:",
                         book.sections["8. Queries"], flags=re.M | re.S)
    assert bullets == [(query["id"], "alerts" if query["index"].startswith("wazuh-alerts") else "archives")
                       for query in queries]


@pytest.mark.parametrize("path", PLAYBOOK_FILES, ids=IDS)
def test_the_case_search_sets_every_parameter(path, query_files):
    book = Playbook(path)
    match = re.search(r"`python playbooks/run_queries\.py --state-dir <dir> --playbook (PB-\d{3})((?: --param "
                      r"[a-z][a-z0-9_]*=<[^>]+>)*) --since <start> --until <end> --results case-(PB-\d{3})\.json "
                      r"--markdown case-(PB-\d{3})\.md`", book.flat("6. Evidence"))
    assert match, "section 6 lacks the case search command"
    assert match.group(1) == match.group(3) == match.group(4) == book.id
    assert re.findall(r"--param ([a-z][a-z0-9_]*)=", match.group(2)) == list(query_files[book.id].get("parameters", {}))


@pytest.mark.parametrize("path", PLAYBOOK_FILES, ids=IDS)
def test_response_steps_are_labelled_and_evidence_comes_first(path):
    book = Playbook(path)
    containment = book.flat("12. Containment")
    assert containment.startswith("Preserve evidence first (section 6)")
    assert "NOT TESTED" in containment
    template = re.search(r"```text\n(.*?)```", book.sections["16. Documentation template"], flags=re.S)
    assert template, "section 16 needs a text template"
    fields = [line.split(":")[0] for line in template.group(1).splitlines() if ":" in line]
    for field in ("Classification", "Priority", "Evidence", "Actions", "Closure"):
        assert field in fields
    assert "simulation | benign true positive | false positive | true positive" in template.group(1)


DOCUMENTS = PLAYBOOK_FILES + sorted((PLAYBOOKS / "incident-response").glob("*.md")) + [PLAYBOOKS / "README.md"]


@pytest.mark.parametrize("path", DOCUMENTS, ids=[path.name for path in DOCUMENTS])
def test_relative_links_resolve(path):
    text = path.read_text(encoding="utf-8")
    for target in LINK.findall(outside_code(text)):
        if re.match(r"^[a-z]+:", target):
            continue   # an external address
        file_part, _, anchor = target.partition("#")
        resolved = (path.parent / file_part).resolve() if file_part else path
        assert resolved.exists(), f"{target}: no such file"
        assert ROOT in resolved.parents or resolved == ROOT, f"{target}: outside the repository"
        if anchor and resolved.suffix == ".md":
            assert anchor in github_anchors(resolved.read_text(encoding="utf-8")), f"{target}: no such heading"


def test_the_summary_links_work_wherever_it_is_written():
    default = rq.render([], {})
    assert "[`queries/`](queries/)" in default
    assert "[`query-results.json`](query-results.json)" in default
    elsewhere = rq.render([], {}, rq.REPO / "reports" / "validation-results" / "searches.md",
                          rq.REPO / "reports" / "validation-results" / "searches.json")
    assert "[`queries/`](../../playbooks/queries/)" in elsewhere
    assert "[`searches.json`](searches.json)" in elsewhere
