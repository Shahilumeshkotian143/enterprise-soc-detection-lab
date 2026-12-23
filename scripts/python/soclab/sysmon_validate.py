"""Check a Sysmon configuration against the schema before deploying it.

Catches the mistakes that make Sysmon reject a file or, worse, silently record less
than intended: unknown event types or field names, unknown operators, a missing
onmatch, or two filters of the same kind fighting over one event type.

Usage:  soclab sysmon-validate infrastructure/sysmon/sysmonconfig-soclab.xml
"""
from __future__ import annotations

import argparse
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from .common import SocLabError, input_file, load_json, read_text, repo_root


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("config", type=input_file, help="Sysmon configuration XML")
    parser.add_argument("--schema", type=Path, help="schema summary JSON (default: the one in the repository)")


def parse_xml(text: str) -> ET.Element:
    # A Sysmon configuration never needs a DTD; refusing it avoids entity expansion.
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        raise SocLabError("the configuration must not contain DOCTYPE or ENTITY declarations")
    try:
        return ET.fromstring(text)
    except ET.ParseError as exc:
        raise SocLabError(f"not well-formed XML: {exc}") from exc


def validate(root: ET.Element, schema: dict[str, Any]) -> list[str]:
    """Return a list of problems; an empty list means the configuration is valid."""
    problems: list[str] = []
    events = schema["events"]
    conditions = set(schema["conditions"])
    if root.tag != "Sysmon":
        return [f"root element is <{root.tag}>, expected <Sysmon>"]
    version = root.get("schemaversion", "")
    if version != schema["schema_version"]:
        problems.append(f"schemaversion is '{version}', this check knows {schema['schema_version']}")
    filtering = root.find("EventFiltering")
    if filtering is None:
        return problems + ["<EventFiltering> is missing"]

    seen: set[tuple[str, str]] = set()
    for child in filtering:
        filters = list(child) if child.tag == "RuleGroup" else [child]
        if child.tag == "RuleGroup" and child.get("groupRelation", "or") not in ("or", "and"):
            problems.append(f"RuleGroup '{child.get('name')}': groupRelation must be 'or' or 'and'")
        for event in filters:
            if event.tag not in events:
                problems.append(f"unknown event type <{event.tag}>")
                continue
            onmatch = event.get("onmatch", "")
            if onmatch not in ("include", "exclude"):
                problems.append(f"<{event.tag}>: onmatch must be 'include' or 'exclude'")
                continue
            if (event.tag, onmatch) in seen:
                problems.append(f"<{event.tag} onmatch='{onmatch}'> appears twice")
            seen.add((event.tag, onmatch))
            problems.extend(_check_conditions(event, events[event.tag]["fields"], conditions, event.tag))
    return problems


def _check_conditions(
    parent: ET.Element, fields: list[str], conditions: set[str], context: str
) -> list[str]:
    problems: list[str] = []
    for item in parent:
        if item.tag == "Rule":
            if item.get("groupRelation", "or") not in ("or", "and"):
                problems.append(f"<{context}>: a Rule has an invalid groupRelation")
            problems.extend(_check_conditions(item, fields, conditions, context))
            continue
        if item.tag not in fields:
            problems.append(f"<{context}>: unknown field <{item.tag}>")
        condition = item.get("condition", "is")
        if condition not in conditions:
            problems.append(f"<{context}>/<{item.tag}>: unknown condition '{condition}'")
        if not (item.text or "").strip():
            problems.append(f"<{context}>/<{item.tag}>: empty value matches nothing")
    return problems


def run(args: argparse.Namespace) -> int:
    schema_path = args.schema or repo_root() / "infrastructure" / "sysmon" / "schema-4.91-summary.json"
    schema = load_json(schema_path)
    problems = validate(parse_xml(read_text(args.config)), schema)
    if problems:
        for problem in problems:
            print(f"FAIL {problem}")
        return 1
    print(f"OK {args.config} is valid for schema {schema['schema_version']}")
    return 0
