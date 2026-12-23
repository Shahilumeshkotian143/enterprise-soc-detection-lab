"""Threat hunts (soclab.hunts): definitions, searches, result checks and reports.

The repository's own hunts are loaded as they are; everything else uses a small synthetic
hunt and synthetic indexer responses.
"""
from __future__ import annotations

import argparse
import copy
import json
import shutil

import pytest
import yaml

from soclab import hunts
from soclab.attack import AttackReference
from soclab.common import SocLabError
from soclab.detections import load_detections

RUN_AT = "2026-12-22T02:25:32Z"
WINDOW = ("2026-12-21T00:00:00Z", "2026-12-22T02:00:00Z")


@pytest.fixture(scope="module")
def reference():
    return AttackReference.load()


def definition(**changes):
    data = {
        "id": "HUNT-001", "name": "Test hunt", "platform": "linux",
        "hypothesis": "Someone guesses SSH passwords.", "objective": "List sources.",
        "attack": [{"technique": "T1110.001", "tactic": "credential-access"}],
        "telemetry": ["sshd messages"], "index": "wazuh-archives-4.x-*",
        "query": {
            "query": {"term": {"decoder.name": "sshd"}},
            "aggs": {"sources": {
                "terms": {"field": "data.srcip", "size": 5},
                "aggs": {"example": {"top_hits": {"size": 1, "sort": [{"timestamp": "asc"}], "_source": ["full_log"]}}},
            }},
        },
        "explanation": "Counts sshd events per source.", "expected_findings": "Few sources.",
        "investigation": ["Check the source."], "false_positives": ["Administrators."],
        "recommended_rule": "None.", "related_detections": ["DET-039"],
        "findings": "Not reviewed yet.", "outcome": "Not reviewed yet.",
    }
    data.update(changes)
    return data


def make_hunt(tmp_path, reference, **changes):
    path = tmp_path / "threat-hunting" / "hypotheses" / "HUNT-001-test-hunt.yml"
    return hunts.check_hunt(definition(**changes), path, reference)


def entry_for(hunt, **changes):
    entry = {
        "run_at_utc": RUN_AT, "since": WINDOW[0], "until": WINDOW[1], "index": hunt.data["index"],
        "query_sha256": hunts.query_digest(hunt), "soclab_version": "test", "took_ms": 5, "timed_out": False,
        "shards": {"total": 6, "successful": 6, "skipped": 0, "failed": 0}, "shard_failures": [],
        "total": {"value": 5, "relation": "eq"}, "hits": [], "aggregations": {},
    }
    entry.update(changes)
    return entry


def response(**changes):
    body = {
        "took": 7, "timed_out": False, "_shards": {"total": 6, "successful": 6, "skipped": 0, "failed": 0},
        "hits": {"total": {"value": 3, "relation": "eq"}, "hits": [{"_source": {"full_log": "x"}}]},
        "aggregations": {},
    }
    body.update(changes)
    return body


# ------------------------------------------------------------ the repository's hunts

def test_the_repository_has_at_least_fifteen_valid_hunts_on_every_platform(root, reference):
    loaded = hunts.load_hunts(root / "threat-hunting" / "hypotheses", reference)
    assert len(loaded) >= 15
    assert len({hunt.id for hunt in loaded}) == len(loaded)
    assert {hunt.data["platform"] for hunt in loaded} == {"windows", "linux", "network"}


def test_related_detections_of_every_hunt_exist(root, reference):
    known = {detection.id for detection in load_detections(root)}
    for hunt in hunts.load_hunts(root / "threat-hunting" / "hypotheses", reference):
        assert set(hunt.data["related_detections"]) <= known, hunt.id


def test_every_hunt_was_run_with_its_current_search_and_its_findings_reviewed(root):
    assert hunts.problems(root) == []


# ------------------------------------------------------------ definitions

@pytest.mark.parametrize("changes, message", [
    ({"attack": [{"technique": "T1070.001", "tactic": "defense-evasion"}]}, "revoked"),
    ({"attack": [{"technique": "T1110.001", "tactic": "discovery"}]}, "not in tactic"),
    ({"related_detections": ["DET-39"]}, "DET-NNN"),
    ({"platform": "macos"}, "platform"),
    ({"query": {"query": {"match_all": {}}}}, "returns nothing"),
    ({"query": {"size": 5, "sort": [{"timestamp": "desc"}], "query": {"match_all": {}}}}, "show must name"),
    ({"query": {"size": 5, "query": {"match_all": {}}}, "show": {"Time": "timestamp"}}, "needs a sort"),
    ({"query": {"aggs": {"example": {"top_hits": {"size": 1}}}}}, "needs a sort"),
    ({"query": {"aggs": {"x": {"histogram": {"field": "a", "interval": 5}}}}}, "must use one of"),
    ({"findings": "Two sources found."}, "reviewed_run must name"),
    ({"findings": "Two sources found.", "reviewed_run": "yesterday"}, "reviewed_run must be"),
])
def test_definitions_that_would_mislead_are_rejected(tmp_path, reference, changes, message):
    with pytest.raises(SocLabError, match=message):
        make_hunt(tmp_path, reference, **changes)


def test_an_unquoted_reviewed_run_in_yaml_means_the_same_run(tmp_path, reference):
    value = yaml.safe_load(f"reviewed_run: {RUN_AT}")["reviewed_run"]  # YAML reads a date and time
    hunt = make_hunt(tmp_path, reference, findings="Two sources found.", reviewed_run=value)
    assert hunt.data["reviewed_run"] == RUN_AT


# ------------------------------------------------------------ searches

def test_the_search_wraps_the_hunts_own_query_in_the_time_window(tmp_path, reference):
    query = {"size": 2, "sort": [{"timestamp": "asc"}], "track_total_hits": True, "_source": ["full_log"],
             "query": {"term": {"decoder.name": "sshd"}}}
    hunt = make_hunt(tmp_path, reference, query=query, show={"Line": "full_log"})
    before = copy.deepcopy(hunt.data)
    body = hunts.build_body(hunt, *WINDOW)
    assert body["size"] == 2 and body["track_total_hits"] is True and body["sort"] == [{"timestamp": "asc"}]
    assert body["query"] == {"bool": {"filter": [
        {"range": {"timestamp": {"gte": WINDOW[0], "lte": WINDOW[1]}}}, {"term": {"decoder.name": "sshd"}}]}}
    assert hunt.data == before


def test_the_digest_follows_the_search_not_the_wording(tmp_path, reference):
    hunt = make_hunt(tmp_path, reference)
    assert hunts.query_digest(hunt) == hunts.query_digest(make_hunt(tmp_path, reference, explanation="Other words."))
    assert hunts.query_digest(hunt) != hunts.query_digest(make_hunt(tmp_path, reference, index="wazuh-alerts-4.x-*"))


def test_failed_shards_or_a_timeout_make_a_result_untrustworthy_even_with_http_200():
    complete = hunts.trim_response(response())
    assert hunts.search_problem(complete) is None
    assert complete["hits"] == [{"full_log": "x"}]
    partial = hunts.trim_response(response(_shards={
        "total": 6, "successful": 3, "skipped": 0, "failed": 3,
        "failures": [{"shard": 0, "index": "wazuh-archives-4.x-2026.12.21",
                      "reason": {"type": "null_pointer_exception", "reason": "this.scorer is null"}}]}))
    problem = hunts.search_problem(partial)
    assert "3 of 6 shards failed" in problem and "null_pointer_exception" in problem
    assert "no shard summary" in hunts.search_problem(hunts.trim_response({"hits": {}}))
    assert "timed out" in hunts.search_problem(hunts.trim_response(response(timed_out=True)))


def test_shards_that_did_not_answer_make_a_result_untrustworthy():
    # As seen right after the indexer restarted: no failure reported, half the shards silent.
    starting = hunts.trim_response(response(_shards={"total": 6, "successful": 3, "skipped": 0, "failed": 0}))
    assert "only 3 of 6 shards answered" in hunts.search_problem(starting)
    # Shards skipped because they cannot hold matches (outside the time range) are fine.
    skipped = hunts.trim_response(response(_shards={"total": 6, "successful": 2, "skipped": 4, "failed": 0}))
    assert hunts.search_problem(skipped) is None


# ------------------------------------------------------------ reports

QUERY = {
    "query": {"term": {"decoder.name": "sshd"}},
    "aggs": {
        "event_ids": {"terms": {"field": "data.id", "size": 5}},
        "protocols": {"filters": {"filters": {"llmnr_udp_5355": {"term": {"p": "5355"}},
                                              "mdns_udp_5353": {"term": {"p": "5353"}}}}},
        "logins": {
            "multi_terms": {"terms": [{"field": "data.srcip"}, {"field": "data.dstuser"}], "size": 5},
            "aggs": {
                "servers": {"cardinality": {"field": "agent.name"}},
                "days": {"date_histogram": {"field": "timestamp", "calendar_interval": "day", "min_doc_count": 1}},
                "example": {"top_hits": {"size": 1, "sort": [{"timestamp": "asc"}], "_source": ["full_log"]}},
            },
        },
        "refusals": {"filter": {"term": {"x": "y"}}, "aggs": {"accounts": {"terms": {"field": "data.srcuser"}}}},
        "first_seen": {"min": {"field": "timestamp"}},
    },
}
AGGREGATIONS = {
    "event_ids": {"buckets": [{"key": "4625", "doc_count": 3}], "sum_other_doc_count": 2},
    "protocols": {"buckets": {"llmnr_udp_5355": {"doc_count": 1}, "mdns_udp_5353": {"doc_count": 4}}},
    "logins": {"buckets": [{
        "key": ["10.10.20.5", "soclab-victim"], "doc_count": 2, "servers": {"value": 1},
        "days": {"buckets": [{"key_as_string": "2026-12-21T00:00:00.000Z", "doc_count": 2}]},
        "example": {"hits": {"hits": [{"_source": {"full_log": "Accepted publickey for soclab-victim"}}]}},
    }]},
    "refusals": {"doc_count": 0, "accounts": {"buckets": []}},
    "first_seen": {"value": 1.8e12, "value_as_string": "2026-12-21T12:36:28.036Z"},
}


def test_a_report_shows_every_kind_of_result_and_the_reviewed_findings(tmp_path, reference):
    hunt = make_hunt(tmp_path, reference, query=QUERY, findings="Two key logins from the test host.",
                     reviewed_run=RUN_AT)
    report = hunts.render_report(hunt, entry_for(hunt, aggregations=AGGREGATIONS), reference,
                                 {"DET-039": "linux/DET-039.md"})
    assert "| Status | EXECUTED |" in report
    assert f"| Findings | REVIEWED for the run of {RUN_AT} |" in report
    assert "[DET-039](../../detections/linux/DET-039.md)" in report
    assert "### Event IDs" in report and "2 more event(s) fall in buckets not shown." in report
    assert "| LLMNR UDP 5355 | 1 |" in report and "| mDNS UDP 5353 | 4 |" in report
    assert "| data.srcip | data.dstuser | Events | Servers | Days | Example |" in report
    assert ("| 10.10.20.5 | soclab-victim | 2 | 1 | 1 interval(s) with events, 2026-12-21T00:00:00.000Z to "
            "2026-12-21T00:00:00.000Z | Accepted publickey for soclab-victim |") in report
    assert "### Refusals" in report and "0 event(s) matched this filter." in report
    assert "- **First seen** (min of `timestamp`): 2026-12-21T12:36:28.036Z" in report
    assert "Two key logins from the test host." in report


def test_cells_cannot_inject_markdown_or_links(tmp_path, reference):
    hunt = make_hunt(tmp_path, reference, query=QUERY)
    hostile = copy.deepcopy(AGGREGATIONS)
    hostile["event_ids"]["buckets"][0]["key"] = "a|b [x](http://evil.example) <script>"
    report = hunts.render_report(hunt, entry_for(hunt, aggregations=hostile), reference, {})
    assert r"a\|b \[x\](http\[:\]//evil.example) \<script\>" in report


def test_run_status_says_whether_the_result_belongs_to_the_current_search(tmp_path, reference):
    hunt = make_hunt(tmp_path, reference)
    assert hunts.run_status(hunt, None) == "NOT RUN"
    assert hunts.run_status(hunt, entry_for(hunt)) == "EXECUTED"
    assert hunts.run_status(hunt, entry_for(hunt, query_sha256="0" * 64)).startswith("OUT OF DATE")
    assert hunts.run_status(hunt, entry_for(hunt, error="3 of 6 shards failed")) == "FAILED"
    assert "This hunt has not been run yet (NOT TESTED)." in hunts.render_report(hunt, None, reference, {})


def test_findings_written_for_another_run_are_flagged_as_stale(tmp_path, reference):
    entry = entry_for(make_hunt(tmp_path, reference))
    hunt = make_hunt(tmp_path, reference, findings="Two sources found.", reviewed_run="2026-12-21T10:00:00Z")
    assert hunts.review_status(hunt, entry).startswith("STALE")
    assert "These findings were written for the run of 2026-12-21T10:00:00Z" in \
        hunts.render_report(hunt, entry, reference, {})
    assert hunts.review_status(make_hunt(tmp_path, reference), entry) == "NOT REVIEWED"


# ------------------------------------------------------------ the generator

def test_writing_the_reports_keeps_the_results_file_and_removes_only_stale_hunt_files(tmp_path, root, reference):
    repo = tmp_path / "repo"
    hypotheses, reports, queries = (repo / "threat-hunting" / sub for sub in ("hypotheses", "reports", "queries"))
    for folder in (hypotheses, reports, queries, repo / "detections" / "mappings"):
        folder.mkdir(parents=True)
    shutil.copy(root / "detections" / "mappings" / "attack-reference.json", repo / "detections" / "mappings")
    data = definition(findings="Two sources found.", reviewed_run=RUN_AT)
    path = hypotheses / "HUNT-001-test-hunt.yml"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    entry = entry_for(hunts.check_hunt(copy.deepcopy(data), path, reference))
    (reports / "hunt-results.json").write_text(json.dumps({"hunts": {"HUNT-001": entry}}), encoding="utf-8")
    leftovers = (reports / "HUNT-002-removed-hunt.md", queries / "HUNT-002-removed-hunt.json")
    for leftover in (*leftovers, reports / "notes.md"):
        leftover.write_text("x", encoding="utf-8")

    assert hunts.run(argparse.Namespace(root=repo, check=False)) == 0
    # On Windows glob("HUNT-*") ignores case and once matched (and deleted) hunt-results.json.
    assert (reports / "hunt-results.json").is_file()
    assert (reports / "notes.md").is_file()
    assert not any(leftover.exists() for leftover in leftovers)
    assert (reports / "HUNT-001-test-hunt.md").is_file() and (queries / "HUNT-001-test-hunt.json").is_file()
    assert hunts.run(argparse.Namespace(root=repo, check=True)) == 0
