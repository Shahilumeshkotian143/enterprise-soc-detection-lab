"""sigma_validate.py: case windows, the per-rule search and the verdicts (no lab needed)."""
import datetime as dt

import sigma_validate as sv


def test_both_time_formats_are_read_as_utc():
    assert sv.parse_time("2026-12-21T12:26:34.308+0000") == dt.datetime(2026, 12, 21, 12, 26, 34, 308000, tzinfo=dt.timezone.utc)
    assert sv.parse_time("2026-12-21T12:31:26Z") == dt.datetime(2026, 12, 21, 12, 31, 26, tzinfo=dt.timezone.utc)
    assert sv.iso(sv.parse_time("2026-12-21T12:31:26Z")) == "2026-12-21T12:31:26.000Z"


def test_the_computer_filter_does_not_take_a_case_whose_name_continues():
    patterns = [c["wildcard"]["data.win.system.computer"]["value"] for c in sv.computer_filter("DET-038-P")["bool"]["should"]]
    assert patterns == ["h-det038p.*", "h-det038p-*"]   # h-det038p2.corp... matches neither


def test_replay_cases_get_the_run_window_and_their_expectation(tmp_path):
    case_file = tmp_path / "cases.yml"
    case_file.write_text(
        "cases:\n"
        "  - {id: DET-005-P, detection: DET-005, events: [], expect: ['100110']}\n"
        "  - {id: DET-005-N, detection: DET-005, events: [], reject: ['100110']}\n",
        encoding="utf-8")
    results = {"environment": {"run_at_utc": "2026-12-21T12:31:26Z"},
               "results": [{"id": "DET-005-P", "fired": {"100110": 1, "92052": 2},
                            "sample_alert": {"timestamp": "2026-12-21T12:26:34.308+0000"}},
                           {"id": "DET-005-N", "fired": {}, "sample_alert": None}]}
    cases, span = sv.replay_cases(case_file, results)
    assert span == {"since": "2026-12-21T12:25:34.308Z", "until": "2026-12-21T12:32:26.000Z",
                    "case_window": "the case's own computer names within the run's window"}
    assert [(c["id"], c["positive"], c["negative"], c["fired"]) for c in cases] == [
        ("DET-005-P", ["DET-005"], [], ["100110", "92052"]), ("DET-005-N", [], ["DET-005"], [])]
    window = cases[0]["filter"]["bool"]["filter"][0]
    assert window == {"range": {"timestamp": {"gte": span["since"], "lte": span["until"]}}}


def test_a_live_case_without_a_measured_span_lasts_until_the_next_one_starts():
    # Result files written before live_validate recorded measured_utc and ended_utc.
    results = {"results": [
        {"id": "LIVE-L01", "kind": "attack", "started_utc": "2026-12-21T12:45:42Z", "expected": {"100801": "DET-039", "101003": "DET-028"},
         "fired": {"100801": 1, "5501": 3}},
        {"id": "LIVE-L90", "kind": "benign", "started_utc": "2026-12-21T12:41:51Z", "expected": {}},
    ]}
    cases, span = sv.live_cases(results, "linux-live", "linux", "corp-lnx01", {"DET-040", "DET-045"})
    first, second = cases
    assert first["id"] == "LIVE-L90" and first["negative"] == ["DET-040", "DET-045"] and first["positive"] == []
    assert first["fired"] == [] and second["fired"] == ["100801", "5501"]
    assert first["filter"]["bool"]["filter"] == [
        {"range": {"timestamp": {"gte": "2026-12-21T12:41:51.000Z", "lt": "2026-12-21T12:45:42.000Z"}}},
        {"term": {"agent.name": "corp-lnx01"}}]
    assert second["positive"] == ["DET-028", "DET-039"] and second["negative"] == []
    assert second["filter"]["bool"]["filter"][0]["range"]["timestamp"]["lt"] == "2026-12-21T12:50:42.000Z"
    assert span == {"since": "2026-12-21T12:41:51.000Z", "until": "2026-12-21T12:50:42.000Z",
                    "case_window": "from the case's start to the next case's start (older result file)"}


def test_a_live_case_with_a_measured_span_leaves_out_setup_and_the_previous_cleanup():
    # LIVE-L05's cleanup reached the manager after LIVE-L06 had started; only the span in
    # which live_validate counted alerts belongs to the case.
    results = {"results": [
        {"id": "LIVE-L05", "kind": "attack", "started_utc": "2026-12-22T05:35:30Z",
         "measured_utc": "2026-12-22T05:35:41.250Z", "ended_utc": "2026-12-22T05:35:52.100Z",
         "expected": {"100840": "DET-043"}},
        {"id": "LIVE-L06", "kind": "attack", "started_utc": "2026-12-22T05:35:55Z",
         "measured_utc": "2026-12-22T05:36:01.500Z", "ended_utc": "2026-12-22T05:36:20.040Z",
         "expected": {"100841": "DET-043"}},
    ]}
    cases, span = sv.live_cases(results, "linux-live", "linux", "corp-lnx01", set())
    assert [c["filter"]["bool"]["filter"][0] for c in cases] == [
        {"range": {"timestamp": {"gte": "2026-12-22T05:35:41.250Z", "lt": "2026-12-22T05:35:52.100Z"}}},
        {"range": {"timestamp": {"gte": "2026-12-22T05:36:01.500Z", "lt": "2026-12-22T05:36:20.040Z"}}}]
    assert span == {"since": "2026-12-22T05:35:41.250Z", "until": "2026-12-22T05:36:20.040Z",
                    "case_window": "from the start of measuring to the end of the case"}


def test_one_search_per_rule_counts_events_and_matches_per_case():
    rule = {"file": "det-005-x.yml", "filters": [{"term": {"a": 1}}], "condition": {"term": {"b": 2}}}
    cases = [{"id": "C1", "filter": {"term": {"c": 1}}}, {"id": "C2", "filter": {"term": {"c": 2}}}]
    query = sv.rule_query(rule, cases, {"since": "S", "until": "U"})
    assert query["size"] == 0
    assert query["query"]["bool"]["filter"] == [{"range": {"timestamp": {"gte": "S", "lte": "U"}}}, {"term": {"a": 1}}]
    assert query["aggs"]["cases"]["filters"]["filters"] == {"C1": {"term": {"c": 1}}, "C2": {"term": {"c": 2}}}
    assert query["aggs"]["cases"]["aggs"]["matched"] == {"filter": {"term": {"b": 2}}}
    result = {"aggregations": {"cases": {"buckets": {"C1": {"doc_count": 3, "matched": {"doc_count": 1}},
                                                     "C2": {"doc_count": 0, "matched": {"doc_count": 0}}}}}}
    assert sv.case_counts(result) == {"C1": {"events": 3, "matched": 1}, "C2": {"events": 0, "matched": 0}}


def test_verdicts_use_any_applicable_rule_of_the_detection():
    rules = [
        {"file": "det-021a-x.yml", "detection": "DET-021", "product": "windows"},
        {"file": "det-021b-y.yml", "detection": "DET-021", "product": "windows"},
        {"file": "det-005-z.yml", "detection": "DET-005", "product": "windows"},
    ]
    cases = [
        {"id": "P", "set": "s", "product": "windows", "positive": ["DET-021"], "negative": []},
        {"id": "N", "set": "s", "product": "windows", "positive": [], "negative": ["DET-021"]},
        {"id": "Q", "set": "s", "product": "windows", "positive": ["DET-021"], "negative": []},
        {"id": "O", "set": "s", "product": "windows", "positive": ["DET-099"], "negative": []},
    ]
    counts = {
        "det-021a-x.yml": {"P": {"events": 0, "matched": 0}, "N": {"events": 2, "matched": 1},
                           "Q": {"events": 0, "matched": 0}, "O": {"events": 0, "matched": 0}},
        "det-021b-y.yml": {"P": {"events": 1, "matched": 1}, "N": {"events": 0, "matched": 0},
                           "Q": {"events": 0, "matched": 0}, "O": {"events": 0, "matched": 0}},
        "det-005-z.yml": {"P": {"events": 1, "matched": 1}, "N": {"events": 0, "matched": 0},
                          "Q": {"events": 0, "matched": 0}, "O": {"events": 0, "matched": 0}},
    }
    verdicts, extra = sv.judge(rules, cases, counts)
    by_case = {v["case"]: v["verdict"] for v in verdicts}
    assert by_case == {"P": "PASS", "N": "FAIL", "Q": "not applicable"}   # O: DET-099 has no Sigma rule
    assert extra == [{"case": "P", "set": "s", "rule": "det-005-z.yml", "detection": "DET-005", "events": 1, "matched": 1,
                      "native_rule_fired": None}]   # None: no detection-to-rule map was given
    rows = {row["rule"]: row for row in sv.summarise(rules, verdicts)}
    assert rows["det-021a-x.yml"] == {"rule": "det-021a-x.yml", "detection": "DET-021", "product": "windows",
                                      "positive_cases": 0, "positive_matched": 0, "negative_cases": 1, "negative_matched": 1}
    assert rows["det-021b-y.yml"]["positive_cases"] == 1 and rows["det-021b-y.yml"]["positive_matched"] == 1


def test_a_match_in_another_detections_case_says_whether_that_detections_own_rule_fired():
    rules = [{"file": "det-009b-x.yml", "detection": "DET-009", "product": "windows"},
             {"file": "det-005-z.yml", "detection": "DET-005", "product": "windows"}]
    cases = [
        # Sigma det-009b matches, but none of DET-009's Wazuh rules fired: the rules disagree.
        {"id": "DET-026-P", "set": "s", "product": "windows", "positive": ["DET-026"], "negative": [],
         "fired": ["100502"]},
        # Sigma det-005 matches and DET-005's Wazuh rule 100110 fired too: they agree.
        {"id": "DET-054-P", "set": "s", "product": "windows", "positive": ["DET-054"], "negative": [],
         "fired": ["100110", "100902"]},
        # No "fired" list at all (an older results file): treated as nothing fired.
        {"id": "DET-055-P", "set": "s", "product": "windows", "positive": ["DET-055"], "negative": []},
    ]
    hit = {"events": 1, "matched": 1}
    counts = {"det-009b-x.yml": {"DET-026-P": hit, "DET-054-P": {"events": 0, "matched": 0}, "DET-055-P": {"events": 0, "matched": 0}},
              "det-005-z.yml": {"DET-026-P": {"events": 0, "matched": 0}, "DET-054-P": hit, "DET-055-P": hit}}
    native = {"DET-009": {"100115", "100116"}, "DET-005": {"100110"}}
    verdicts, extra = sv.judge(rules, cases, counts, native)
    assert verdicts == []   # none of these cases is judged for DET-009 or DET-005
    assert [(e["case"], e["rule"], e["native_rule_fired"]) for e in extra] == [
        ("DET-026-P", "det-009b-x.yml", False), ("DET-054-P", "det-005-z.yml", True), ("DET-055-P", "det-005-z.yml", False)]
    report = {"other_matches": extra}
    lines = [line for line in sv.to_markdown_other_matches(report) if line.startswith("| DET-")]
    assert lines == ["| DET-026-P | det-009b-x.yml | 1 | 1 | no |", "| DET-054-P | det-005-z.yml | 1 | 1 | yes |",
                     "| DET-055-P | det-005-z.yml | 1 | 1 | no |"]


def test_the_repository_rules_load_with_their_detection(root):
    rules = sv.load_rules(root / "detections" / "sigma")
    assert len(rules) >= 40
    assert all(r["detection"].startswith("DET-") and r["filters"] and r["condition"] for r in rules)
    assert {r["product"] for r in rules} == {"windows", "linux", "zeek"}
