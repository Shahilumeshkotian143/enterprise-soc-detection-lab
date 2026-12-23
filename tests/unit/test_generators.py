"""The catalogue, coverage and validation generators, run against the real repository."""
import csv
import io
import json
import types

from soclab import catalog, coverage, validation
from soclab.detections import load_detections, rules_digest

CORRELATIONS = {"DET-018", "DET-028", "DET-038", "DET-054", "DET-055", "DET-056"}


def test_at_least_thirty_detections_are_implemented(root):
    detections = load_detections(root)
    implemented = {d.id for d in detections if d.implemented}
    assert len(implemented) >= 30
    assert CORRELATIONS <= implemented


def test_catalog_has_a_page_per_detection(root):
    outputs = catalog.build(root)
    pages = [path for path in outputs if path.name.startswith("DET-")]
    assert len(pages) == len(load_detections(root))
    matrix = next(text for path, text in outputs.items() if path.name == "detection-matrix.csv")
    assert len(list(csv.DictReader(io.StringIO(matrix)))) == len(pages)


def test_lettered_sigma_files_belong_to_their_detection(tmp_path):
    (tmp_path / "sigma").mkdir()
    for name in ("det-008a-certutil.yml", "det-008b-bitsadmin.yml", "det-005-encoded.yml",
                 "det-0081-other.yml", "det-008a-notes.txt"):
        (tmp_path / "sigma" / name).write_text("title: x\n", encoding="utf-8")
    det008, det005 = types.SimpleNamespace(id="DET-008"), types.SimpleNamespace(id="DET-005")
    assert [p.name for p in catalog.sigma_files(det008, tmp_path)] == ["det-008a-certutil.yml", "det-008b-bitsadmin.yml"]
    assert [p.name for p in catalog.sigma_files(det005, tmp_path)] == ["det-005-encoded.yml"]


def test_every_sigma_file_is_shown_on_exactly_one_detection_page(root):
    # Pages once missed det-008a-... style files and claimed "No Sigma rule has been written".
    detections_dir = root / "detections"
    owners = {}
    for detection in load_detections(root):
        for path in catalog.sigma_files(detection, detections_dir):
            owners.setdefault(path.name, []).append(detection.id)
    every_file = {path.name for path in (detections_dir / "sigma").glob("*.yml")}
    assert set(owners) == every_file
    assert all(len(ids) == 1 for ids in owners.values())


def test_a_detection_has_either_a_sigma_file_or_a_note_saying_why_not(root):
    # The page must not fall back to a bare "No Sigma rule has been written" without a reason,
    # and a note must not be left behind once a Sigma file exists.
    detections_dir = root / "detections"
    for detection in load_detections(root):
        has_file = bool(catalog.sigma_files(detection, detections_dir))
        note = detection.data.get("sigma_note")
        assert has_file != bool(note), detection.id
        if note:
            assert note.startswith("No Sigma rule."), detection.id


def test_navigator_layer_has_the_fields_the_format_requires(root):
    outputs = coverage.build(root)
    layer = json.loads(next(t for p, t in outputs.items() if p.name == "attack-navigator-layer.json"))
    assert layer["domain"] == "enterprise-attack" and layer["name"]
    assert layer["versions"]["layer"] == "4.5"
    assert all(entry["techniqueID"].startswith("T") for entry in layer["techniques"])


def test_validation_records_never_claim_more_than_the_results_show(root):
    detections = {d.id: d for d in load_detections(root)}
    digest = rules_digest(root / "detections" / "wazuh")
    records = [validation.record(d, root, digest) for d in detections.values()]
    assert len(records) == len(detections)
    for record in records:
        if record["final_status"] == "VALIDATED":
            assert "real action" in record["execution_status"]
            assert record["evidence"] != "none"
        if record["final_status"] == "NOT TESTED":
            assert record["alert_status"] != "expected alert raised"
        if record["execution_status"] == "not executed":
            assert record["final_status"] in ("NOT TESTED", "PLANNED")


def test_committed_generated_files_are_current():
    """Fails when metadata, rules or results changed without regenerating."""
    from soclab.__main__ import main

    assert main(["catalog", "--check"]) == 0
    assert main(["coverage", "--check"]) == 0
    assert main(["validation", "--check"]) == 0
    assert main(["hunts", "--check"]) == 0
