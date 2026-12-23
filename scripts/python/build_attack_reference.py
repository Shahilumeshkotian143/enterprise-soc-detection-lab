#!/usr/bin/env python3
"""Build the compact MITRE ATT&CK reference used to validate detection mappings.

The full Enterprise ATT&CK STIX bundle is ~55 MB. This keeps only what validation
needs: technique ID, name, tactics, and whether it has been revoked or deprecated.

Usage:
    python build_attack_reference.py enterprise-attack.json -o ../../detections/mappings/attack-reference.json

Source data:
    https://github.com/mitre-attack/attack-stix-data (enterprise-attack/enterprise-attack.json)

(c) The MITRE Corporation. This work is reproduced and distributed with the permission
of The MITRE Corporation. See https://attack.mitre.org/resources/legal-and-branding/terms-of-use/
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Any

LOG = logging.getLogger("build_attack_reference")


def _external_id(obj: dict[str, Any]) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def build_reference(bundle: dict[str, Any]) -> dict[str, Any]:
    """Reduce a STIX bundle to tactics and techniques."""
    objects = bundle.get("objects")
    if not isinstance(objects, list):
        raise ValueError("not a STIX bundle: no 'objects' list")
    by_id = {o["id"]: o for o in objects}

    version = next(
        (o.get("x_mitre_version") for o in objects if o.get("type") == "x-mitre-collection"), None
    )
    matrix = next((o for o in objects if o.get("type") == "x-mitre-matrix"), None)
    if not version or not matrix:
        raise ValueError("bundle has no ATT&CK collection or matrix object")

    tactics = []
    for ref in matrix["tactic_refs"]:
        tactic = by_id[ref]
        tactics.append(
            {"id": _external_id(tactic), "name": tactic["name"], "shortname": tactic["x_mitre_shortname"]}
        )

    revoked_by = {
        o["source_ref"]: o["target_ref"]
        for o in objects
        if o.get("type") == "relationship" and o.get("relationship_type") == "revoked-by"
    }

    techniques: dict[str, Any] = {}
    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue
        external = _external_id(obj)
        if not external:
            continue
        entry: dict[str, Any] = {
            "name": obj["name"],
            "tactics": [
                p["phase_name"]
                for p in obj.get("kill_chain_phases", [])
                if p.get("kill_chain_name") == "mitre-attack"
            ],
        }
        if obj.get("revoked"):
            entry["revoked"] = True
            target = revoked_by.get(obj["id"])
            if target:
                entry["revoked_by"] = _external_id(by_id[target])
        if obj.get("x_mitre_deprecated"):
            entry["deprecated"] = True
        techniques[external] = entry

    return {
        "source": "MITRE ATT&CK Enterprise (mitre-attack/attack-stix-data)",
        "attribution": "(c) The MITRE Corporation. Reproduced and distributed with the permission of The MITRE Corporation.",
        "version": version,
        "tactics": tactics,
        "techniques": dict(sorted(techniques.items())),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("stix", type=Path, help="enterprise-attack.json")
    parser.add_argument("-o", "--output", type=Path, required=True)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        bundle = json.loads(args.stix.read_text(encoding="utf-8"))
        reference = build_reference(bundle)
    except (OSError, ValueError, KeyError) as exc:
        LOG.error("cannot build reference: %s", exc)
        return 2
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(reference, indent=1) + "\n", encoding="utf-8", newline="\n")
    LOG.info(
        "ATT&CK %s: %d tactics, %d techniques -> %s",
        reference["version"], len(reference["tactics"]), len(reference["techniques"]), args.output,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
