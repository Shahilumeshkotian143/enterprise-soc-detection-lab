"""Load the detection metadata, Wazuh rules, test cases and recorded test results.

This is the shared model behind "soclab catalog", "soclab coverage" and
"soclab validation". The rule files are the source of truth for what is implemented and
the result files for what was tested; the metadata only holds what a person has to write.
"""
from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from .common import SocLabError, load_json, load_yaml, read_text

CATEGORIES = (
    "Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defence Evasion",
    "Credential Access", "Discovery", "Lateral Movement", "Command and Control", "Exfiltration",
)
PLATFORMS = ("windows", "linux", "network")
REQUIRED = (
    "id", "name", "category", "platforms", "rules", "attack", "description", "objective",
    "telemetry", "data_source", "logic", "sequence", "investigation", "false_positives",
    "tuning", "response",
)
# Result files written by the test tools, relative to reports/validation-results.
RESULT_FILES = {
    "replay": ("windows-replay.json",),
    "live": ("linux-live.json", "network-live.json", "windows-live.json"),
}
# The first six characters of a live case ID name the platform its benign cases cover.
LIVE_PLATFORM = {"LIVE-L": "linux", "LIVE-N": "network", "LIVE-W": "windows"}
RULE_BLOCK = re.compile(r'[ \t]*<rule id="(\d+)".*?</rule>', re.DOTALL)
DETECTION_ID = re.compile(r"^DET-\d{3}$")


@dataclass(frozen=True)
class Rule:
    id: str
    level: int
    description: str
    techniques: tuple[str, ...]
    file: str
    xml: str
    parents: tuple[str, ...] = ()
    history: str = ""  # the rule or group counted by a threshold or correlation
    frequency: int | None = None
    timeframe: int | None = None
    ignore: int | None = None


@dataclass
class Test:
    """One executed (or defined but not yet executed) test of one detection."""

    detection: str
    case: str
    method: str  # "replay" (synthetic event) or "live" (real action)
    kind: str  # "positive", "negative" or "benign"
    description: str
    rules: tuple[str, ...] = ()
    executed: bool = False
    passed: bool | None = None
    fired: tuple[str, ...] = ()
    run_at: str = ""
    rules_sha256: str = ""
    scenario: str = ""  # attack scenario run by a live case
    error: str = ""  # the test could not be completed


@dataclass
class Detection:
    data: dict[str, Any]
    rules: list[Rule] = field(default_factory=list)
    tests: list[Test] = field(default_factory=list)

    @property
    def id(self) -> str:
        return self.data["id"]

    @property
    def severity(self) -> str:
        """Derived from the highest Wazuh level, so it cannot drift from the rules."""
        if not self.rules:
            return "not set"
        level = max(rule.level for rule in self.rules)
        if level >= 13:
            return "critical"
        if level >= 11:
            return "high"
        if level >= 7:
            return "medium"
        return "low"

    @property
    def implemented(self) -> bool:
        return bool(self.rules) and len(self.rules) == len(self.data["rules"])

    def rules_proven(self, method: str) -> set[str]:
        """Rules of this detection that fired in a passing test of the given method."""
        wanted = set(self.data["rules"])
        return {
            rule
            for test in self.tests
            if test.method == method and test.passed and test.kind == "positive"
            for rule in test.fired
            if rule in wanted
        }

    @property
    def status(self) -> str:
        """IMPLEMENTED detections are graded by what the recorded results show.

        VALIDATED needs every rule to have fired on a real action and a false-positive
        test to have passed. Synthetic events prove rule logic only, so they can reach
        PARTIALLY VALIDATED at most.
        """
        if not self.implemented:
            return "PLANNED"
        executed = [test for test in self.tests if test.executed]
        if any(test.passed is False for test in executed):
            return "FAILED"
        if not any(test.passed and test.kind == "positive" for test in executed):
            return "NOT TESTED"
        clean = any(test.passed and test.kind in ("negative", "benign") for test in executed)
        if clean and self.rules_proven("live") == set(self.data["rules"]):
            return "VALIDATED"
        return "PARTIALLY VALIDATED"

    @property
    def techniques(self) -> list[str]:
        return [entry["technique"] for entry in self.data["attack"]]


def load_rules(folder: Path) -> dict[str, Rule]:
    """Parse every Wazuh rule file. A file may have several top-level elements."""
    rules: dict[str, Rule] = {}
    files = sorted(folder.glob("*.xml"))
    if not files:
        raise SocLabError(f"no rule files in {folder}")
    for path in files:
        text = read_text(path)
        try:
            root = ET.fromstring(f"<soclab>{text}</soclab>")
        except ET.ParseError as exc:
            raise SocLabError(f"{path} is not well-formed: {exc}") from exc
        blocks = {match.group(1): match.group(0) for match in RULE_BLOCK.finditer(text)}
        for element in root.iter("rule"):
            rule_id = element.get("id", "")
            if rule_id in rules:
                raise SocLabError(f"rule {rule_id} is defined twice ({path.name})")
            history = element.findtext("if_matched_sid") or element.findtext("if_matched_group") or ""
            rules[rule_id] = Rule(
                id=rule_id,
                level=int(element.get("level", "0")),
                description=(element.findtext("description") or "").strip(),
                techniques=tuple(node.text.strip() for node in element.findall("mitre/id") if node.text),
                file=path.name,
                xml=blocks.get(rule_id, ""),
                parents=tuple(
                    part.strip() for part in (element.findtext("if_sid") or "").split(",") if part.strip()
                ),
                history=history.strip(),
                frequency=_optional_int(element.get("frequency")),
                timeframe=_optional_int(element.get("timeframe")),
                ignore=_optional_int(element.get("ignore")),
            )
    return rules


def _optional_int(value: str | None) -> int | None:
    return int(value) if value else None


def load_metadata(folder: Path) -> list[dict[str, Any]]:
    """Read and check every metadata file; return detections sorted by ID."""
    files = sorted(folder.glob("*.yml"))
    if not files:
        raise SocLabError(f"no metadata files in {folder}")
    entries: dict[str, dict[str, Any]] = {}
    for path in files:
        document = load_yaml(path)
        if not isinstance(document, dict) or not isinstance(document.get("detections"), list):
            raise SocLabError(f"{path}: expected a top-level 'detections' list")
        for entry in document["detections"]:
            missing = [key for key in REQUIRED if not entry.get(key)]
            identifier = entry.get("id", "?")
            if missing:
                raise SocLabError(f"{path}: {identifier} is missing {', '.join(missing)}")
            if not DETECTION_ID.match(identifier):
                raise SocLabError(f"{path}: bad detection ID {identifier!r}")
            if identifier in entries:
                raise SocLabError(f"{path}: {identifier} is defined twice")
            if entry["category"] not in CATEGORIES:
                raise SocLabError(f"{path}: {identifier} has unknown category {entry['category']!r}")
            unknown = set(entry["platforms"]) - set(PLATFORMS)
            if unknown:
                raise SocLabError(f"{path}: {identifier} has unknown platform(s) {sorted(unknown)}")
            entries[identifier] = entry
    return [entries[key] for key in sorted(entries)]


def load_tests(cases_folder: Path, results_folder: Path) -> list[Test]:
    """Combine the case files (what should be tested) with results (what was run)."""
    tests: dict[tuple[str, str], Test] = {}
    for path in sorted(cases_folder.glob("*.yml")):
        document = load_yaml(path)
        for case in document.get("cases", []):
            method = "replay" if "events" in case else "live"
            if method == "replay":
                kind = "positive" if case.get("expect") else "negative"
                rules = tuple(str(r) for r in (case.get("expect") or case.get("reject") or []))
                key = (case["detection"], case["id"])
                tests[key] = Test(case["detection"], case["id"], method, kind,
                                  case.get("description", ""), rules)
            elif case.get("benign"):
                tests[("*", case["id"])] = Test("*", case["id"], method, "benign",
                                                case.get("description", ""),
                                                scenario=case.get("scenario", ""))
            else:
                per_detection: dict[str, list[str]] = {}
                for item in case.get("expect", []):
                    per_detection.setdefault(item["detection"], []).append(str(item["rule"]))
                for detection, rules_list in per_detection.items():
                    tests[(detection, case["id"])] = Test(
                        detection, case["id"], method, "positive",
                        case.get("description", ""), tuple(rules_list),
                        scenario=case.get("scenario", ""))
    for names in RESULT_FILES.values():
        for name in names:
            path = results_folder / name
            if path.is_file():
                _apply_results(tests, load_json(path), path)
    return list(tests.values())


def _apply_results(tests: dict[tuple[str, str], Test], report: Any, path: Path) -> None:
    try:
        environment = report["environment"]
        results = report["results"]
    except (KeyError, TypeError) as exc:
        raise SocLabError(f"{path} is not a result file: missing {exc}") from exc
    for result in results:
        for (detection, case), test in tests.items():
            if case != result["id"]:
                continue
            fired = tuple(sorted(result.get("fired", {})))
            test.executed = True
            test.fired = fired
            test.run_at = environment.get("run_at_utc", "")
            test.rules_sha256 = environment.get("rules_sha256", "")
            test.error = result.get("error", "")
            if test.method == "live" and test.kind == "positive":
                # One live case can cover several detections: judge each by its own rules.
                test.passed = bool(test.rules) and set(test.rules) <= set(fired) and not result.get("error")
            else:
                test.passed = bool(result.get("passed"))


def load_detections(root: Path) -> list[Detection]:
    """Everything known about every detection in a repository checkout."""
    rules = load_rules(root / "detections" / "wazuh")
    tests = load_tests(root / "tests" / "detection-validation" / "cases",
                       root / "reports" / "validation-results")
    detections = []
    for entry in load_metadata(root / "detections" / "metadata"):
        detection = Detection(entry)
        detection.rules = [rules[rule] for rule in entry["rules"] if rule in rules]
        # A benign case is a false-positive test of every detection on that platform.
        for test in tests:
            if test.detection == entry["id"]:
                detection.tests.append(test)
            elif test.detection == "*" and _covers(test.case, entry["platforms"]):
                detection.tests.append(_judge_benign(test, entry["rules"]))
        detections.append(detection)
    return detections


def _covers(case_id: str, platforms: list[str]) -> bool:
    """LIVE-L* cases exercise Linux, LIVE-N* the network sensor, LIVE-W* Windows."""
    return any(case_id.startswith(key) and value in platforms for key, value in LIVE_PLATFORM.items())


def _judge_benign(test: Test, rules: list[str]) -> Test:
    """A benign run is a false positive only for the detections whose rules fired."""
    if not test.executed:
        return test
    return replace(test, passed=not test.error and not set(test.fired) & {str(rule) for rule in rules})


def rules_digest(folder: Path) -> str:
    """The digest the test tools record: names and contents of the lab rule files."""
    digest = hashlib.sha256()
    for path in sorted(folder.glob("*soclab*.xml"), key=lambda p: p.name):
        digest.update(path.name.encode() + b"\0" + path.read_bytes())
    return digest.hexdigest()


def results_are_current(detection: Detection, digest: str) -> bool:
    """True if every executed test of the detection ran against the rules as they are now."""
    return all(test.rules_sha256 == digest for test in detection.tests if test.executed)
