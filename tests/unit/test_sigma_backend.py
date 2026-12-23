"""The Sigma -> OpenSearch converter (soclab sigma): field names, value encoding, modifiers,
conditions, log sources, and what it refuses to translate."""
import argparse
import json

import pytest
import yaml

from soclab import sigma_backend as sb
from soclab.common import SocLabError

EV = "data.win.eventdata."
RULE = {
    "title": "t",
    "id": "00000000-0000-4000-8000-000000000000",
    "logsource": {"product": "windows", "category": "process_creation"},
    "detection": {"selection": {"Image|endswith": "\\cmd.exe"}, "condition": "selection"},
}


def test_field_names_follow_the_wazuh_index():
    assert sb.field_name("windows", "Image") == EV + "image"
    assert sb.field_name("windows", "CommandLine") == EV + "commandLine"
    assert sb.field_name("windows", "EventID") == "data.win.system.eventID"
    assert sb.field_name("linux", "a1") == "data.audit.execve.a1"
    assert sb.field_name("linux", "exe") == "data.audit.exe"
    assert sb.field_name("zeek", "query") == "data.query"
    for product, field in (("windows", "Image|x"), ("windows", "1abc"), ("linux", "syscall")):
        with pytest.raises(SocLabError):
            sb.field_name(product, field)


def test_windows_values_are_encoded_the_way_wazuh_stores_them():
    # Backslashes doubled and quotes escaped (JSON); XML entities stay as Windows wrote them.
    assert sb.stored_form('C:\\a "b" <c> & d') == 'C:\\\\a \\"b\\" &lt;c&gt; &amp; d'


def test_an_exact_value_becomes_a_case_insensitive_term():
    query = sb.match_value(EV + "image", "C:\\Windows\\System32\\cmd.exe", set())
    assert query == {"term": {EV + "image": {"value": "C:\\\\Windows\\\\System32\\\\cmd.exe", "case_insensitive": True}}}
    assert sb.match_value(EV + "image", "x", {"cased"})["term"][EV + "image"]["case_insensitive"] is False


def test_endswith_escapes_the_stored_backslashes_again_for_the_wildcard_syntax():
    # One backslash in Sigma, two in the index, four in the wildcard pattern.
    query = sb.match_value(EV + "image", "\\cmd.exe", {"endswith"})
    assert query == {"wildcard": {EV + "image": {"value": "*\\\\\\\\cmd.exe", "case_insensitive": True}}}


def test_fields_outside_the_windows_event_data_are_not_encoded():
    assert sb.match_value("data.query", "evil", {"contains"}) == {
        "wildcard": {"data.query": {"value": "*evil*", "case_insensitive": True}}}
    assert sb.match_value("data.query", "a\\b", {"startswith"}) == {
        "wildcard": {"data.query": {"value": "a\\\\b*", "case_insensitive": True}}}
    assert sb.match_value("data.query", "a\\b", set()) == {
        "term": {"data.query": {"value": "a\\b", "case_insensitive": True}}}


def test_sigma_escapes_stand_for_literal_characters():
    # "\*" in Sigma is an asterisk, not a wildcard.
    assert sb.match_value("data.query", "a\\*b", set()) == {
        "term": {"data.query": {"value": "a*b", "case_insensitive": True}}}
    assert sb.match_value("data.query", "a\\*b", {"contains"}) == {
        "wildcard": {"data.query": {"value": "*a\\*b*", "case_insensitive": True}}}


def test_null_means_the_field_is_absent():
    assert sb.match_value(EV + "parentImage", None, set()) == {
        "bool": {"must_not": [{"exists": {"field": EV + "parentImage"}}]}}
    with pytest.raises(SocLabError):
        sb.match_value(EV + "parentImage", None, {"contains"})


def test_windash_tries_every_dash_the_specification_lists():
    assert sb.windash_variants("-enc x") == ["-enc x", "/enc x", "\u2013enc x", "\u2014enc x", "\u2015enc x"]
    assert len(sb.windash_variants("-a -b")) == 25
    assert sb.windash_variants("no switch") == ["no switch"]
    with pytest.raises(SocLabError):
        sb.windash_variants("-a -b -c -d")
    query = sb.match_value(EV + "commandLine", " -enc ", {"contains", "windash"})
    assert len(query["bool"]["should"]) == 5


def test_a_list_matches_any_value_unless_all_is_given():
    one = sb.selection("windows", {"Image|endswith": ["\\a.exe", "\\b.exe"]})
    assert list(one["bool"]) == ["should", "minimum_should_match"] and len(one["bool"]["should"]) == 2
    both = sb.selection("windows", {"CommandLine|contains|all": ["x", "y"]})
    assert list(both["bool"]) == ["filter"] and len(both["bool"]["filter"]) == 2


@pytest.mark.parametrize("definition, message", [
    (["mimikatz"], "keyword lists"),
    ({"CommandLine|re": "a.*b"}, "unsupported modifier"),
    ({"DestinationIp|cidr": "10.0.0.0/8"}, "unsupported modifier"),
    ({"Count|gte": 5}, "unsupported modifier"),
    ({"Image": []}, "empty list"),
    ({"Image": {"a": 1}}, "unsupported value"),
])
def test_what_the_converter_cannot_translate_is_refused(definition, message):
    with pytest.raises(SocLabError, match=message):
        sb.selection("windows", definition)


def test_not_binds_tighter_than_and_and_and_tighter_than_or():
    a, b, c = ({"term": {name: {"value": "1"}}} for name in "abc")
    selections = {"a": a, "b": b, "c": c}
    assert sb._Condition("a or b and not c", selections).parse() == {
        "bool": {"should": [a, {"bool": {"filter": [b, {"bool": {"must_not": [c]}}]}}], "minimum_should_match": 1}}
    assert sb._Condition("(a or b) and not c", selections).parse() == {
        "bool": {"filter": [{"bool": {"should": [a, b], "minimum_should_match": 1}}, {"bool": {"must_not": [c]}}]}}


def test_one_of_and_all_of_pick_selections_by_pattern():
    selections = {"selection_a": {"term": {"a": {}}}, "selection_b": {"term": {"b": {}}}, "filter": {"term": {"f": {}}}}
    assert sb._Condition("1 of selection_* and not filter", selections).parse() == {
        "bool": {"filter": [
            {"bool": {"should": [selections["selection_a"], selections["selection_b"]], "minimum_should_match": 1}},
            {"bool": {"must_not": [selections["filter"]]}},
        ]}}
    assert sb._Condition("all of them", selections).parse() == {"bool": {"filter": list(selections.values())}}


@pytest.mark.parametrize("condition", ["a and", "a or (b", "x", "1 of nothing_*", "a | b"])
def test_bad_conditions_are_refused(condition):
    with pytest.raises(SocLabError):
        sb._Condition(condition, {"a": {"m": 1}, "b": {"m": 2}}).parse()


@pytest.mark.parametrize("logsource, expected", [
    ({"product": "windows", "category": "process_creation"},
     [{"term": {"data.win.system.providerName": "Microsoft-Windows-Sysmon"}}, {"terms": {"data.win.system.eventID": ["1"]}}]),
    ({"product": "windows", "category": "ps_script"},
     [{"term": {"data.win.system.channel": "Microsoft-Windows-PowerShell/Operational"}}, {"term": {"data.win.system.eventID": "4104"}}]),
    ({"product": "windows", "service": "security"}, [{"term": {"data.win.system.channel": "Security"}}]),
    ({"product": "linux", "service": "auditd"}, [{"term": {"decoder.name": "auditd"}}]),
    ({"product": "linux", "category": "file_event"},
     [{"term": {"location": "syscheck"}}, {"terms": {"syscheck.event": ["added", "modified"]}}]),
    ({"product": "zeek", "service": "dns"}, [{"term": {"data.zeek_log": "dns"}}]),
])
def test_log_sources_become_index_filters(logsource, expected):
    assert sb.logsource_filters(logsource) == expected


def test_a_linux_file_event_searches_file_integrity_monitoring_by_path():
    rule = {**RULE, "logsource": {"product": "linux", "category": "file_event"},
            "detection": {"selection": {"TargetFilename|endswith": "/.ssh/authorized_keys"}, "condition": "selection"}}
    filters, condition = sb.compile_rule(rule)
    assert filters == [{"term": {"location": "syscheck"}}, {"terms": {"syscheck.event": ["added", "modified"]}}]
    # A Linux path is stored as written: nothing to escape but the wildcard syntax itself.
    assert condition == {"wildcard": {"syscheck.path": {"value": "*/.ssh/authorized_keys", "case_insensitive": True}}}
    # Only TargetFilename is mapped; auditd field names do not apply to these events.
    with pytest.raises(SocLabError, match="unsupported file event field"):
        sb.compile_rule({**rule, "detection": {"selection": {"exe": "/usr/bin/x"}, "condition": "selection"}})


def test_a_rule_becomes_a_newest_first_search_over_its_log_source():
    query = sb.convert(RULE)
    assert query["size"] == 100 and query["sort"] == [{"timestamp": {"order": "desc"}}]
    assert query["query"]["bool"]["filter"] == [
        {"term": {"data.win.system.providerName": "Microsoft-Windows-Sysmon"}},
        {"terms": {"data.win.system.eventID": ["1"]}},
        {"wildcard": {EV + "image": {"value": "*\\\\\\\\cmd.exe", "case_insensitive": True}}},
    ]


@pytest.mark.parametrize("change, message", [
    ({"logsource": {"product": "suricata"}}, "unsupported log source"),
    ({"detection": {"selection": {"Image": "x"}}}, "no condition"),
    ({"detection": {"selection": {"Image": "x"}, "condition": "selection", "timeframe": "5m"}}, "correlation"),
    ({"title": ""}, "missing title"),
])
def test_rules_the_converter_cannot_handle_are_refused(change, message):
    with pytest.raises(SocLabError, match=message):
        sb.convert({**RULE, **change})


def test_every_sigma_rule_in_the_repository_converts(root):
    files = sorted((root / "detections" / "sigma").glob("*.yml"))
    assert len(files) >= 40
    for path in files:
        json.dumps(sb.convert(sb.load_rule(path)))


def test_nothing_is_written_when_one_rule_fails(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "a-good.yml").write_text(yaml.safe_dump(RULE), encoding="utf-8")
    bad = {**RULE, "detection": {"selection": {"CommandLine|re": "x"}, "condition": "selection"}}
    (rules / "b-bad.yml").write_text(yaml.safe_dump(bad), encoding="utf-8")
    out = tmp_path / "out"
    args = argparse.Namespace(paths=[rules], format="json", index=sb.EVENT_INDEX, output_dir=out)
    with pytest.raises(SocLabError, match="b-bad.yml"):
        sb.run(args)
    assert not out.exists() or not any(out.iterdir())


def test_devtools_output_can_be_pasted_into_dashboards():
    text = sb.render(RULE, {"size": 1}, "devtools", "wazuh-archives-4.x-*")
    lines = text.splitlines()
    assert lines[:2] == ["# t", "GET wazuh-archives-4.x-*/_search"]
    assert json.loads("\n".join(lines[2:])) == {"size": 1}
