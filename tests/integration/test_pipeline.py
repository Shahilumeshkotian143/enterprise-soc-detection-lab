"""Integration tests: the soclab commands run as separate processes, chained the way an
analyst would chain them, on the test fixtures and on the real alerts the lab recorded
(reports/sample-alerts/, one alert per detection and rule from the live test runs).

Unlike the unit tests, nothing is imported or faked: each step is `python -m soclab ...`
and the next step reads the file the previous one wrote.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SAMPLES = ROOT / "reports" / "sample-alerts"
FIXTURES = ROOT / "tests" / "fixtures"


def soclab(*args: str | Path, code: int = 0) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ, PYTHONPATH=str(ROOT / "scripts" / "python"), PYTHONDONTWRITEBYTECODE="1")
    result = subprocess.run([sys.executable, "-m", "soclab", *map(str, args)], cwd=ROOT, env=env,
                            capture_output=True, text=True, encoding="utf-8", timeout=120)
    assert result.returncode == code, result.stderr
    return result


def read_lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


@pytest.fixture(scope="module")
def recorded(tmp_path_factory) -> Path:
    """The recorded lab alerts as one JSON-lines file, as alerts.json holds them."""
    files = sorted(SAMPLES.glob("DET-*.json"))
    assert files, "no recorded sample alerts"
    path = tmp_path_factory.mktemp("recorded") / "alerts.jsonl"
    path.write_text("".join(json.dumps(json.loads(f.read_text(encoding="utf-8"))) + "\n"
                            for f in files), encoding="utf-8")
    return path


def detections_in_samples() -> set[str]:
    return {re.match(r"(DET-\d{3})-", f.name).group(1) for f in SAMPLES.glob("DET-*.json")}


def test_parse_ssh_log(tmp_path):
    out = tmp_path / "auth.jsonl"
    soclab("parse", FIXTURES / "auth.log", "-o", out)
    records = read_lines(out)
    assert records and {r["host"] for r in records} == {"corp-lnx01"}
    failed = [r for r in records if r["event"] == "ssh_login_failed"]
    assert failed and all(r["fields"]["src_ip"] for r in failed)


def test_normalise_recorded_alerts(recorded, tmp_path):
    out = tmp_path / "events.jsonl"
    soclab("normalise", recorded, "-o", out)
    events = read_lines(out)
    assert len(events) == len(read_lines(recorded))
    assert {e.get("host") for e in events} <= {"corp-lnx01", "corp-ws01", "soc-siem01"}
    assert all(e["rule"]["description"].startswith("DET-") for e in events)


def test_enrich_then_report_on_recorded_alerts(recorded, tmp_path):
    enriched = tmp_path / "enriched.jsonl"
    soclab("enrich", recorded, "-o", enriched)
    alerts = read_lines(enriched)
    assert all(a["soclab"]["detection"] for a in alerts)
    assert {a["soclab"]["asset"]["name"] for a in alerts if a["soclab"].get("asset")} >= {"corp-lnx01", "corp-ws01"}

    report = tmp_path / "report.md"
    soclab("report", enriched, "-o", report)
    text = report.read_text(encoding="utf-8")
    assert f"- Alerts read: {len(alerts)}" in text
    for detection in detections_in_samples():
        assert f"| {detection} |" in text, detection
    # Windows paths are shown once escaped for Markdown (renders as C:\Windows), not doubled.
    assert "C:\\\\Windows" in text and "C:\\\\\\\\Windows" not in text


def test_iocs_then_hash_against_a_known_list(tmp_path):
    out = tmp_path / "iocs.json"
    soclab("iocs", FIXTURES / "iocs.txt", "--format", "json", "-o", out)
    found = {(i["type"], i["value"]) for i in json.loads(out.read_text(encoding="utf-8"))}
    assert ("ip", "203.0.113.50") in found

    sample = tmp_path / "files" / "sample.txt"
    sample.parent.mkdir()
    sample.write_text("harmless lab test file\n", encoding="utf-8")
    known = tmp_path / "known.txt"
    known.write_text(hashlib.sha256(sample.read_bytes()).hexdigest() + "\n", encoding="utf-8")
    result = tmp_path / "hashes.json"
    other = sample.parent / "other.txt"
    other.write_text("another file\n", encoding="utf-8")
    # Exit code 3 means at least one file matched the list.
    soclab("hash", "-r", sample.parent, "--known", known, "--format", "json", "-o", result, code=3)
    rows = {Path(r["path"]).name: r for r in json.loads(result.read_text(encoding="utf-8"))}
    assert rows["sample.txt"]["known"] == "listed"
    assert rows["other.txt"].get("known") != "listed"
    known.write_text("0" * 64 + "\n", encoding="utf-8")
    soclab("hash", "-r", sample.parent, "--known", known, "--format", "json", "-o", result)
