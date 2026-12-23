"""Asset inventory, Sysmon configuration check and ATT&CK lookup."""
import json

import pytest

from soclab import inventory, sysmon_validate
from soclab.__main__ import main
from soclab.attack import AttackReference
from soclab.common import SocLabError, load_json, read_text


def test_the_repository_asset_file_is_valid(root):
    assets = inventory.load_assets(root / "architecture" / "assets.yml")
    assert {"soc-siem01", "corp-dc01", "corp-lnx01", "corp-ws01"} <= {a["name"] for a in assets}


@pytest.mark.parametrize("document, message", [
    ("assets: nope", "top-level"),
    ("assets: [{role: x}]", "needs a name"),
    ("assets: [{name: a}, {name: A}]", "duplicate"),
    ("assets: [{name: a, criticality: 9}]", "1 to 5"),
])
def test_bad_asset_files_are_rejected(tmp_path, document, message):
    path = tmp_path / "assets.yml"
    path.write_text(document, encoding="utf-8")
    with pytest.raises(SocLabError, match=message):
        inventory.load_assets(path)


def test_inventory_shows_silent_and_unknown_machines():
    assets = [{"name": "corp-lnx01", "addresses": ["10.10.20.20"]}, {"name": "corp-ws01", "addresses": []}]
    alerts = [
        {"agent": {"name": "corp-lnx01.soclab.test"}, "timestamp": "2026-12-21T09:00:00"},
        {"agent": {"name": "rogue"}, "timestamp": "2026-12-21T09:05:00"},
        {"agent": None},
    ]
    rows = {row["name"]: row for row in inventory.build(assets, alerts)}
    assert rows["corp-lnx01"]["alerts"] == 1
    assert rows["corp-ws01"]["alerts"] == 0  # expected but silent
    assert rows["rogue"]["documented"] == "NO"  # sending but not listed


def test_find_asset_by_name_then_address():
    assets = [{"name": "corp-lnx01", "addresses": ["10.10.20.20"]}]
    assert inventory.find_asset(assets, "CORP-LNX01.soclab.test") is assets[0]
    assert inventory.find_asset(assets, None, "10.10.20.20") is assets[0]
    assert inventory.find_asset(assets, "other", "10.0.0.1") is None


def test_the_repository_sysmon_configuration_is_valid(root):
    folder = root / "infrastructure" / "sysmon"
    schema = load_json(folder / "schema-4.91-summary.json")
    tree = sysmon_validate.parse_xml(read_text(folder / "sysmonconfig-soclab.xml"))
    assert sysmon_validate.validate(tree, schema) == []


def test_sysmon_mistakes_are_reported(root):
    schema = load_json(root / "infrastructure" / "sysmon" / "schema-4.91-summary.json")
    broken = sysmon_validate.parse_xml(
        f'<Sysmon schemaversion="{schema["schema_version"]}"><EventFiltering>'
        '<ProcessCreate onmatch="include"><NoSuchField condition="is">x</NoSuchField></ProcessCreate>'
        '<NoSuchEvent onmatch="include"/>'
        '<NetworkConnect onmatch="maybe"/>'
        "</EventFiltering></Sysmon>"
    )
    problems = " / ".join(sysmon_validate.validate(broken, schema))
    assert "NoSuchField" in problems and "NoSuchEvent" in problems and "onmatch" in problems
    with pytest.raises(SocLabError, match="DOCTYPE"):
        sysmon_validate.parse_xml('<!DOCTYPE Sysmon [<!ENTITY a "b">]><Sysmon/>')


def test_attack_reference_lookups():
    reference = AttackReference.load()
    assert reference.full_name("T1059.001") == "Command and Scripting Interpreter: PowerShell"
    assert reference.problems("T1059.001") is None
    assert reference.problems("T1086") == "revoked, replaced by T1059.001"
    assert reference.problems("T1064") == "deprecated"
    assert reference.problems("T9999") == "unknown technique ID"


def test_attack_check_fails_on_an_outdated_id(tmp_path, capsys):
    mapping = tmp_path / "mapping.txt"
    mapping.write_text("uses T1059.001 and T1086", encoding="utf-8")
    assert main(["attack", "--check", str(mapping), "--json"]) == 1
    rows = json.loads(capsys.readouterr().out)["techniques"]
    assert {row["id"]: bool(row["problem"]) for row in rows} == {"T1059.001": False, "T1086": True}
