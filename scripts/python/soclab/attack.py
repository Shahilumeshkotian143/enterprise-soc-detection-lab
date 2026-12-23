"""Look up MITRE ATT&CK techniques in the compact reference built from the official data.

Usage:
    soclab attack T1059.001 T1685          # name, tactics and status of each ID
    soclab attack --check mapping.txt      # exit 1 if any ID is unknown, revoked or deprecated

(c) The MITRE Corporation. This work is reproduced and distributed with the permission
of The MITRE Corporation.
"""
from __future__ import annotations

import argparse
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .common import SocLabError, input_file, load_json, read_text, repo_root, to_json

TECHNIQUE_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactics: tuple[str, ...]
    revoked: bool = False
    revoked_by: str | None = None
    deprecated: bool = False

    @property
    def current(self) -> bool:
        return not (self.revoked or self.deprecated)


class AttackReference:
    """Tactics and techniques of one ATT&CK version."""

    def __init__(self, data: dict[str, Any]) -> None:
        try:
            self.version: str = data["version"]
            self.tactics: list[dict[str, str]] = data["tactics"]
            self._techniques: dict[str, Any] = data["techniques"]
        except (KeyError, TypeError) as exc:
            raise SocLabError(f"not an ATT&CK reference file: missing {exc}") from exc

    @classmethod
    def load(cls, path: Path | None = None) -> "AttackReference":
        return cls(load_json(path or repo_root() / "detections" / "mappings" / "attack-reference.json"))

    def technique(self, technique_id: str) -> Technique | None:
        entry = self._techniques.get(technique_id)
        if entry is None:
            return None
        return Technique(
            id=technique_id,
            name=entry["name"],
            tactics=tuple(entry.get("tactics", [])),
            revoked=entry.get("revoked", False),
            revoked_by=entry.get("revoked_by"),
            deprecated=entry.get("deprecated", False),
        )

    def full_name(self, technique_id: str) -> str:
        """'Parent: Sub-technique' for sub-techniques, the plain name otherwise."""
        technique = self.technique(technique_id)
        if technique is None:
            return technique_id
        if "." in technique_id:
            parent = self.technique(technique_id.split(".")[0])
            if parent:
                return f"{parent.name}: {technique.name}"
        return technique.name

    def tactic_name(self, shortname: str) -> str:
        for tactic in self.tactics:
            if tactic["shortname"] == shortname:
                return tactic["name"]
        return shortname

    def tactic_id(self, shortname: str) -> str:
        for tactic in self.tactics:
            if tactic["shortname"] == shortname:
                return tactic["id"]
        return ""

    def problems(self, technique_id: str) -> str | None:
        """Why an ID should not be used in a new mapping, or None if it is fine."""
        technique = self.technique(technique_id)
        if technique is None:
            return "unknown technique ID"
        if technique.revoked:
            return f"revoked, replaced by {technique.revoked_by}"
        if technique.deprecated:
            return "deprecated"
        return None


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("ids", nargs="*", help="technique IDs, for example T1059.001")
    parser.add_argument("--check", type=input_file, help="check every technique ID found in this file")
    parser.add_argument("--reference", type=Path, help="reference JSON (default: the repository copy)")
    parser.add_argument("--json", action="store_true", help="JSON output")


def run(args: argparse.Namespace) -> int:
    reference = AttackReference.load(args.reference)
    ids = list(args.ids)
    if args.check:
        ids += sorted(set(TECHNIQUE_ID.findall(read_text(args.check))))
    if not ids:
        raise SocLabError("give at least one technique ID, or --check FILE")

    rows = []
    for technique_id in ids:
        technique = reference.technique(technique_id.upper())
        issue = reference.problems(technique_id.upper())
        rows.append(
            {
                "id": technique_id.upper(),
                "name": reference.full_name(technique_id.upper()) if technique else "",
                "tactics": [reference.tactic_name(t) for t in technique.tactics] if technique else [],
                "problem": issue,
            }
        )
    if args.json:
        print(to_json({"attack_version": reference.version, "techniques": rows}))
    else:
        for row in rows:
            status = f"  [{row['problem']}]" if row["problem"] else ""
            print(f"{row['id']:<10} {row['name']} ({', '.join(row['tactics']) or '-'}){status}")
    return 1 if args.check and any(row["problem"] for row in rows) else 0
