"""Convert Sigma rules into OpenSearch queries for the Wazuh index.

Sigma is the vendor-neutral way to write a detection. Each SIEM needs it translated into
its own query language, field names and quirks. The quirk that matters here: Wazuh stores
Windows event strings escaped (each backslash twice, each quote with a backslash), so a
query written without this never matches a path.

This converter supports the part of Sigma the lab uses and refuses anything else, because
a query that silently means something different is worse than no query.

Supported: selections as field maps or lists of maps; the modifiers contains, startswith,
endswith, all, windash and cased; the wildcards * and ?; null; conditions with and, or,
not, parentheses, "1 of x*", "all of x*" and "them".
Log sources: Windows (the Sysmon categories, ps_script, and the services security, system,
sysmon, powershell and windefend), Linux auditd, Linux file_event and Zeek (conn, dns,
http, ssl, ssh). A Linux file_event is read from Wazuh file integrity monitoring, which
reports files created and changed in the folders the agent watches; only TargetFilename is
mapped (to syscheck.path).
Not supported: keyword lists, regular expressions, cidr, numeric comparisons,
aggregations and correlation rules.

Usage:
    soclab sigma detections/sigma/det-001-user-folder-execution.yml
    soclab sigma detections/sigma --format devtools      # paste into Dashboards Dev Tools
    soclab sigma detections/sigma --output-dir detections/queries
"""
from __future__ import annotations

import argparse
import itertools
import json
import re
from pathlib import Path
from typing import Any

from .common import SocLabError, load_yaml, write_text

EVENT_INDEX = "wazuh-archives-4.x-*"  # every event, not only those that raised an alert
SYSMON = "Microsoft-Windows-Sysmon"

# Sigma log source category -> Sysmon event IDs.
SYSMON_CATEGORIES = {
    "process_creation": ["1"],
    "network_connection": ["3"],
    "sysmon_status": ["4", "16"],
    "process_access": ["10"],
    "file_event": ["11"],
    "registry_event": ["12", "13", "14"],
    "registry_set": ["13"],
    "create_stream_hash": ["15"],
    "wmi_event": ["19", "20", "21"],
    "dns_query": ["22"],
}
WINDOWS_CHANNELS = {
    "security": "Security",
    "system": "System",
    "sysmon": "Microsoft-Windows-Sysmon/Operational",
    "powershell": "Microsoft-Windows-PowerShell/Operational",
    "windefend": "Microsoft-Windows-Windows Defender/Operational",
}
WINDOWS_SYSTEM_FIELDS = {
    "EventID": "data.win.system.eventID",
    "Channel": "data.win.system.channel",
    "Provider_Name": "data.win.system.providerName",
    "Computer": "data.win.system.computer",
}
AUDIT_FIELDS = {
    "type": "data.audit.type", "exe": "data.audit.exe", "comm": "data.audit.command",
    "key": "data.audit.key", "cwd": "data.audit.cwd", "tty": "data.audit.tty",
    "uid": "data.audit.uid", "auid": "data.audit.auid", "name": "data.audit.file.name",
}
# Linux file events come from Wazuh file integrity monitoring (syscheck).
FILE_EVENT_FIELDS = {"TargetFilename": "syscheck.path"}
LINUX_FILE_EVENT = "linux-file"  # field set used for product linux, category file_event
ZEEK_SERVICES = ("conn", "dns", "http", "ssl", "ssh")
MODIFIERS = {"contains", "startswith", "endswith", "all", "windash", "cased"}
DASHES = ("-", "/", "\u2013", "\u2014", "\u2015")  # as the Sigma specification lists them
EVTDATA = "data.win.eventdata."
FIELD_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_.]*$")
CONDITION_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")


def all_of(clauses: list[dict[str, Any]]) -> dict[str, Any]:
    return clauses[0] if len(clauses) == 1 else {"bool": {"filter": clauses}}


def any_of(clauses: list[dict[str, Any]]) -> dict[str, Any]:
    return clauses[0] if len(clauses) == 1 else {"bool": {"should": clauses, "minimum_should_match": 1}}


def none_of(clause: dict[str, Any]) -> dict[str, Any]:
    return {"bool": {"must_not": [clause]}}


def logsource_filters(logsource: dict[str, Any]) -> list[dict[str, Any]]:
    """What the log source means in the Wazuh index."""
    product, category, service = (logsource.get(key) for key in ("product", "category", "service"))
    if product == "windows":
        if category in SYSMON_CATEGORIES:
            return [{"term": {"data.win.system.providerName": SYSMON}},
                    {"terms": {"data.win.system.eventID": SYSMON_CATEGORIES[category]}}]
        if category == "ps_script":
            return [{"term": {"data.win.system.channel": WINDOWS_CHANNELS["powershell"]}},
                    {"term": {"data.win.system.eventID": "4104"}}]
        if not category and service in WINDOWS_CHANNELS:
            return [{"term": {"data.win.system.channel": WINDOWS_CHANNELS[service]}}]
    elif product == "linux" and service == "auditd":
        return [{"term": {"decoder.name": "auditd"}}]
    elif product == "linux" and category == "file_event":
        # File integrity monitoring reports "added", "modified" and "deleted"; Sigma's
        # file_event is about files written, so deletions are left out.
        return [{"term": {"location": "syscheck"}}, {"terms": {"syscheck.event": ["added", "modified"]}}]
    elif product == "zeek" and service in ZEEK_SERVICES:
        return [{"term": {"data.zeek_log": service}}]
    raise SocLabError(f"unsupported log source: {logsource}")


def field_name(product: str, field: str) -> str:
    if not FIELD_NAME.match(field):
        raise SocLabError(f"unsupported field name {field!r}")
    if product == "windows":
        # Wazuh keeps the event's Data names with a lower-case first letter.
        return WINDOWS_SYSTEM_FIELDS.get(field) or EVTDATA + field[0].lower() + field[1:]
    if product == LINUX_FILE_EVENT:
        if field in FILE_EVENT_FIELDS:
            return FILE_EVENT_FIELDS[field]
        raise SocLabError(f"unsupported file event field {field!r}")
    if product == "linux":
        if re.fullmatch(r"a\d+", field):
            return f"data.audit.execve.{field}"
        if field in AUDIT_FIELDS:
            return AUDIT_FIELDS[field]
        raise SocLabError(f"unsupported auditd field {field!r}")
    return f"data.{field}"


def stored_form(text: str) -> str:
    """A Windows value as Wazuh stores it: XML entities kept, then JSON escaping."""
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return text.replace("\\", "\\\\").replace('"', '\\"')


def split_wildcards(value: str) -> list[tuple[bool, str]]:
    r"""(is_wildcard, text) parts. In Sigma, "\*", "\?" and "\\" stand for the character."""
    parts: list[tuple[bool, str]] = []
    index = 0
    while index < len(value):
        character = value[index]
        if character == "\\" and index + 1 < len(value) and value[index + 1] in "*?\\":
            parts.append((False, value[index + 1]))
            index += 2
            continue
        parts.append((character in "*?", character))
        index += 1
    return parts


def windash_variants(value: str) -> list[str]:
    """Every way of writing the dash or slash that starts a command-line switch."""
    positions = [m.start() for m in re.finditer(r"(?:(?<=\s)|^)[-/]", value)]
    if not positions:
        return [value]
    if len(positions) > 3:
        raise SocLabError(f"too many switches for windash in {value!r}")
    variants = []
    for dashes in itertools.product(DASHES, repeat=len(positions)):
        characters = list(value)
        for position, dash in zip(positions, dashes):
            characters[position] = dash
        variants.append("".join(characters))
    return variants


def match_value(field: str, value: Any, modifiers: set[str]) -> dict[str, Any]:
    if value is None:
        if modifiers:
            raise SocLabError(f"{field}: null cannot have modifiers")
        return none_of({"exists": {"field": field}})
    if isinstance(value, (bool, dict, list)):
        raise SocLabError(f"{field}: unsupported value {value!r}")
    text = str(value)
    if "windash" in modifiers:
        return any_of([match_value(field, variant, modifiers - {"windash"}) for variant in windash_variants(text)])
    parts = split_wildcards(text)
    if modifiers & {"contains", "endswith"}:
        parts.insert(0, (True, "*"))
    if modifiers & {"contains", "startswith"}:
        parts.append((True, "*"))
    encode = stored_form if field.startswith(EVTDATA) else (lambda t: t)
    options: dict[str, Any] = {"case_insensitive": "cased" not in modifiers}
    if not any(wild for wild, _ in parts):
        return {"term": {field: {"value": encode("".join(t for _, t in parts)), **options}}}
    pattern = "".join(
        t if wild else encode(t).replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")
        for wild, t in parts
    )
    return {"wildcard": {field: {"value": pattern, **options}}}


def selection(product: str, definition: Any) -> dict[str, Any]:
    if isinstance(definition, list):
        if not definition or not all(isinstance(item, dict) for item in definition):
            raise SocLabError("keyword lists are not supported: name the field to search")
        return any_of([selection(product, item) for item in definition])
    if not isinstance(definition, dict) or not definition:
        raise SocLabError(f"a selection must map fields to values, not {definition!r}")
    clauses = []
    for key, value in definition.items():
        field, *modifiers = str(key).split("|")
        unknown = set(modifiers) - MODIFIERS
        if unknown:
            raise SocLabError(f"unsupported modifier(s) {sorted(unknown)} on {field}")
        target = field_name(product, field)
        values = value if isinstance(value, list) else [value]
        if not values:
            raise SocLabError(f"{field}: empty list")
        matches = [match_value(target, item, set(modifiers) - {"all"}) for item in values]
        clauses.append(all_of(matches) if "all" in modifiers else any_of(matches))
    return all_of(clauses)


class _Condition:
    """A small recursive-descent parser: not binds tighter than and, and than or."""

    def __init__(self, text: str, selections: dict[str, dict[str, Any]]) -> None:
        self.selections = selections
        self.tokens: list[str] = []
        position = 0
        text = text.strip()
        while position < len(text):
            found = CONDITION_TOKEN.match(text, position)
            if not found:
                raise SocLabError(f"unsupported condition: {text!r}")
            self.tokens.append(found.group(1))
            position = found.end()
        self.index = 0

    def peek(self) -> str:
        return self.tokens[self.index] if self.index < len(self.tokens) else ""

    def take(self) -> str:
        token = self.peek()
        self.index += 1
        return token

    def parse(self) -> dict[str, Any]:
        result = self.either()
        if self.peek():
            raise SocLabError(f"unexpected {self.peek()!r} in condition")
        return result

    def either(self) -> dict[str, Any]:
        clauses = [self.both()]
        while self.peek() == "or":
            self.take()
            clauses.append(self.both())
        return any_of(clauses)

    def both(self) -> dict[str, Any]:
        clauses = [self.single()]
        while self.peek() == "and":
            self.take()
            clauses.append(self.single())
        return all_of(clauses)

    def single(self) -> dict[str, Any]:
        token = self.take()
        if token == "not":
            return none_of(self.single())
        if token == "(":
            inner = self.either()
            if self.take() != ")":
                raise SocLabError("missing ')' in condition")
            return inner
        if token in ("1", "any", "all") and self.peek() == "of":
            self.take()
            pattern = self.take()
            if pattern == "them":
                names = [n for n in self.selections if not n.startswith("_")]
            else:
                expression = re.compile(re.escape(pattern).replace(r"\*", ".*"))
                names = [n for n in self.selections if expression.fullmatch(n)]
            if not names:
                raise SocLabError(f"nothing matches {pattern!r}")
            clauses = [self.selections[n] for n in names]
            return all_of(clauses) if token == "all" else any_of(clauses)
        if token not in self.selections:
            raise SocLabError(f"unknown selection {token!r}")
        return self.selections[token]


def convert(rule: dict[str, Any]) -> dict[str, Any]:
    """One Sigma rule as an OpenSearch search body."""
    filters, condition = compile_rule(rule)
    return {
        "size": 100,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"bool": {"filter": [*filters, condition]}},
    }


def compile_rule(rule: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """A Sigma rule's log source filters and its detection condition, as query clauses.
    Kept apart so a caller can tell "not this kind of event" from "did not match"."""
    missing = [key for key in ("title", "id", "logsource", "detection") if not rule.get(key)]
    if missing:
        raise SocLabError(f"missing {', '.join(missing)}")
    logsource = rule["logsource"]
    detection = dict(rule["detection"])
    condition = detection.pop("condition", None)
    if not condition:
        raise SocLabError("detection has no condition")
    if "timeframe" in detection:
        raise SocLabError("timeframes need a correlation rule, which is not supported")
    product = logsource.get("product", "")
    filters = logsource_filters(logsource)
    # The field names depend on the kind of event, not only on the product.
    fields = LINUX_FILE_EVENT if product == "linux" and logsource.get("category") == "file_event" else product
    selections = {name: selection(fields, definition) for name, definition in detection.items()}
    conditions = condition if isinstance(condition, list) else [condition]
    compiled = any_of([_Condition(str(text), selections).parse() for text in conditions])
    return filters, compiled


def load_rule(path: Path) -> dict[str, Any]:
    document = load_yaml(path)
    if not isinstance(document, dict) or "detection" not in document:
        raise SocLabError(f"{path}: not a Sigma detection rule")
    return document


def rule_files(paths: list[Path]) -> list[Path]:
    files: list[Path] = []
    for path in paths:
        if path.is_dir():
            files += sorted(path.glob("*.yml"))
        elif path.is_file():
            files.append(path)
        else:
            raise SocLabError(f"no such file or folder: {path}")
    if not files:
        raise SocLabError("no Sigma rule files found")
    return files


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("paths", nargs="+", type=Path, help="Sigma rule files or folders")
    parser.add_argument("--format", choices=("json", "devtools"), default="json")
    parser.add_argument("--index", default=EVENT_INDEX, help="index pattern for --format devtools")
    parser.add_argument("--output-dir", type=Path, help="write one file per rule")


def render(rule: dict[str, Any], query: dict[str, Any], form: str, index: str) -> str:
    body = json.dumps(query, indent=2, ensure_ascii=False)
    if form == "devtools":
        return f"# {rule['title']}\nGET {index}/_search\n{body}\n"
    return body + "\n"


def run(args: argparse.Namespace) -> int:
    suffix = ".json" if args.format == "json" else ".txt"
    outputs = []
    for path in rule_files(args.paths):
        rule = load_rule(path)
        try:
            query = convert(rule)
        except SocLabError as exc:
            raise SocLabError(f"{path}: {exc}") from exc
        outputs.append((path, render(rule, query, args.format, args.index)))
    for path, text in outputs:  # written only once every rule has converted
        if args.output_dir:
            write_text(text, args.output_dir / (path.stem + suffix))
        else:
            write_text(text, None)
    return 0
