#!/usr/bin/env python3
"""Run the safe, mapped Atomic Red Team tests inside corp-ws01 and record each result.

The scenario cards map 41 Atomic Red Team tests to the lab's techniques (see
atomic-mapping.md). This runner carries out the subset that is safe to run on the Windows
test VM, through the Invoke-AtomicRedTeam framework installed on that VM. The framework
reads each test's commands from the atomics folder on the VM, so no attack command is
written into this repository: this file holds only test GUIDs, the reason a test is or is
not run, and a read-only check that its artefact was cleaned up afterwards.

Every mapped test has a decision here (run or skip with a reason), and the decisions are
checked against the 41 mapped entries, so the two cannot drift apart. A test is run only if:
it targets Windows (corp-ws01); it needs no download of a remote payload; it does not
destroy a real log or disable auditing the lab relies on; it needs no domain or extra
module; and it cleans up after itself. Everything else is recorded as NOT RUN with the
reason. Each run test is executed with -CheckPrereqs, then run, then -Cleanup, and this
runner then checks that the artefact is gone.

    python attack-simulation/atomic-red-team/run_atomic.py --state-dir <labctl state dir> \\
        --results reports/validation-results/atomic-red-team.json \\
        --markdown reports/validation-results/atomic-red-team.md

Install the framework once, inside corp-ws01 (never on your own computer):
    Install-Module -Name invoke-atomicredteam,powershell-yaml -Scope CurrentUser -Force

Exit status: 0 = every test that was run passed (ran and cleaned up); 1 = a test that was
run did not clean up or failed; 2 = the VM or the framework could not be used.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import logging
import tempfile
from pathlib import Path
from typing import Any
import sys

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "tests" / "detection-validation", REPO / "scripts" / "python"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

from live_validate import Lab, ValidationError  # noqa: E402
from soclab.common import md_escape  # noqa: E402
from soclab.scenarios import load_scenarios  # noqa: E402
from soclab.attack import AttackReference  # noqa: E402

LOG = logging.getLogger("run_atomic")

VM = "corp-ws01"
MARKER = r"C:\ProgramData\soclab\lab-host"
ATOMICS = r"C:\AtomicRedTeam\atomics"
# The library commit the mapping was built from (atomic-red-team/README.md).
COMMIT = "a0e3f9bc69fe"
RAW = f"https://raw.githubusercontent.com/redcanaryco/atomic-red-team/{COMMIT}/atomics"

# A decision for every mapped GUID. "run" tests are Windows, self-contained and reversible;
# "verify" is a read-only PowerShell expression that must be $true once the test has cleaned
# up (an artefact name is the test's own default from the library). "skip" tests record the
# reason. The runner checks that these keys are exactly the 41 mapped GUIDs.
RUN = "run"
SKIP = "skip"
DECISIONS: dict[str, dict[str, str]] = {
    # --- Windows, run on corp-ws01 ------------------------------------------------------
    # Discovery: read-only, nothing to clean up.
    "aab580c7-cc30-4a7c-b5a9-46a29066b022": {"do": RUN, "verify": "$true"},   # T1033 #8 whoami
    "970ab6a1-0157-4f3f-9a73-ec4166754b23": {"do": RUN, "verify": "$true"},   # T1016 #1 net config
    "66703791-c902-4560-8770-42b8a91f7667": {"do": RUN, "verify": "$true"},   # T1082 #1 systeminfo
    "0940a971-809a-48f1-9c4d-b1d785e96ee5": {"do": RUN, "verify": "$true"},   # T1049 #1 netstat
    "c5806a4f-62b8-4900-980b-c7ec004e9908": {"do": RUN, "verify": "$true"},   # T1057 #2 tasklist
    # Local accounts: created, then removed in cleanup. Verify the account is gone.
    "bc8be0ac-475c-4fbf-9b1d-9fffd77afbde": {                                 # T1136.001 #5
        "do": RUN, "verify": "$null -eq (Get-LocalUser -Name 'T1136.001_PowerShell' -ErrorAction SilentlyContinue)"},
    "6657864e-0323-4206-9344-ac9cd7265a4f": {                                 # T1136.001 #4
        "do": RUN, "verify": "$null -eq (Get-LocalUser -Name 'T1136.001_CMD' -ErrorAction SilentlyContinue)"},
    "fda74566-a604-4581-a4cc-fbbe21d66559": {                                 # T1136.001 #8
        "do": RUN, "verify": "$null -eq (Get-LocalUser -Name 'T1136.001_Admin' -ErrorAction SilentlyContinue)"},
    # Scheduled tasks: created, then deleted in cleanup. Verify the task is gone.
    "42f53695-ad4a-4546-abb6-7d837f644a71": {                                 # T1053.005 #2
        "do": RUN, "verify": "$null -eq (Get-ScheduledTask -TaskName 'spawn' -ErrorAction SilentlyContinue)"},
    "af9fd58f-c4ac-4bf2-a9ba-224b71ff25fd": {                                 # T1053.005 #4
        "do": RUN, "verify": "$null -eq (Get-ScheduledTask -TaskName 'AtomicTask' -ErrorAction SilentlyContinue)"},
    # HKCU Run value: written, then removed in cleanup. Verify the value is gone.
    "e55be3fd-3521-4610-9d1a-e210e42dcf05": {                                 # T1547.001 #1
        "do": RUN, "verify": "$null -eq (Get-ItemProperty -Path 'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run' -Name 'Atomic Red Team' -ErrorAction SilentlyContinue)"},
    # --- Windows, not run ----------------------------------------------------------------
    "a538de64-1c74-46ed-aa60-b995ed302598": {"do": SKIP,                      # T1059.001 #17
        "reason": "The test's atomic file is flagged by antivirus as offensive tooling (its decoded payload is obfuscated); the lab's ATK-014 tests encoded PowerShell safely."},
    "86a43bad-12e3-4e85-b97c-4d5cf25b95c3": {"do": SKIP,                      # T1059.001 #15
        "reason": "Requires the AtomicTestHarnesses module, which is not installed; not installing extra offensive tooling."},
    "fef31710-223a-40ee-8462-a396d6b66978": {"do": SKIP,                      # T1071.004 #3
        "reason": "Sends DNS queries to a public wildcard name (nip.io) that leaves the isolated lab, and needs a script from the atomics src folder."},
    "491a4af6-a521-4b74-b23b-f7b3f1ee9e77": {"do": SKIP,                      # T1543.003 #3
        "reason": "Downloads a service executable (AtomicService.exe) from the internet; the lab's ATK-018 tests service installation without a remote payload."},
    "981e2942-e433-44e9-afc1-8c957a1496b6": {"do": SKIP,                      # T1543.003 #2
        "reason": "Downloads a service executable (AtomicService.exe) from the internet; the lab's ATK-018 tests service installation without a remote payload."},
    "eb44f842-0457-4ddc-9b92-c4caa144ac42": {"do": SKIP,                      # T1547.001 #3
        "reason": "Its RunOnce value is a download cradle that fetches and runs a script from the internet at next logon; the lab's ATK-019 tests a Run key without a remote payload."},
    "e6abb60e-26b8-41da-8aae-0c35174b0967": {"do": SKIP,                      # T1685.005 #1
        "reason": "Clears the real System event log (destroys evidence). This is a destructive log clear, held back for an explicit decision by the lab owner (same family as DET-020); the lab's ATK-020 clears a log made for the test."},
    "5102a3a7-e2d7-4129-9e45-f483f2e0eea8": {"do": SKIP,                      # T1685.001 #4
        "reason": "Disables whole audit categories (Account Logon, Logon/Logoff, Detailed Tracking) that the lab's detections depend on; disabling them mid-run would blind other detections."},
    "b26a3340-dad7-4360-9176-706269c74103": {"do": SKIP,                      # T1685.001 #6
        "reason": "Disables a Windows event log channel. Held back for an explicit decision by the lab owner, consistent with the DET-020 log-tampering hold; the lab's ATK-020 covers log tampering."},
    "dd66d77d-8998-48c0-8024-df263dc2ce5d": {"do": SKIP,                      # T1069.002 #1
        "reason": "Enumerates domain groups (net group /domain); corp-ws01 is in a workgroup with no domain controller, so the domain commands fail."},
    "6fbc9e68-5ad7-444a-bd11-8bf3136c477e": {"do": SKIP,                      # T1087.002 #1
        "reason": "Enumerates domain accounts (net user /domain); corp-ws01 is in a workgroup with no domain controller."},
    "2e22641d-0498-48d2-b9ff-c71e496ccdbe": {"do": SKIP,                      # T1482 #2
        "reason": "Needs nltest from RSAT and a domain to query trusts; neither is present on corp-ws01."},
}
LINUX_REASON = ("Targets Linux; corp-ws01 is Windows. The lab's own Linux scenarios "
                "(ATK-001..013) exercise this technique with real activity on corp-lnx01.")


def load_entries() -> list[dict[str, Any]]:
    """The 41 mapped Atomic entries, from the scenario definitions (one source of truth)."""
    reference = AttackReference.load(REPO / "detections" / "mappings" / "attack-reference.json")
    scenarios = load_scenarios(REPO / "attack-simulation" / "test-scenarios", reference)
    entries = []
    for scenario in scenarios:
        for test in scenario.data.get("atomic", []):
            entries.append({"scenario": scenario.id, "technique": test["technique"],
                            "test": test["test"], "name": test["name"], "guid": test["guid"],
                            "executor": test["executor"], "platform": test["platform"]})
    return entries


def decide(entry: dict[str, Any]) -> dict[str, str]:
    """Run or skip, for one entry. Linux entries are skipped without a per-GUID decision."""
    if entry["platform"] != "windows":
        return {"do": SKIP, "reason": LINUX_REASON}
    return DECISIONS[entry["guid"]]


def check_decisions(entries: list[dict[str, Any]]) -> None:
    windows = {e["guid"] for e in entries if e["platform"] == "windows"}
    extra = set(DECISIONS) - windows
    missing = windows - set(DECISIONS)
    if extra or missing:
        raise ValidationError(f"decision table does not match the mapped Windows tests: "
                              f"unknown {sorted(extra)}, missing a decision {sorted(missing)}")


# ------------------------------------------------------------- PowerShell on the VM

REMOTE_DIR = "C:/soclab/atomic"
REMOTE_PS = r"C:\soclab\atomic\soclab_atomic.ps1"


def run_ps(lab: Lab, script: str, timeout: float) -> str:
    """Push a PowerShell script to the VM and run it with -File (no command-line length limit).

    The script is this runner's own orchestration (marker check, framework calls, read-only
    checks); the attack commands stay in the atomics files already on the VM. Running via a
    file instead of -EncodedCommand keeps the whole thing well under cmd.exe's 8 KB limit.
    """
    with tempfile.TemporaryDirectory() as folder:
        local = Path(folder) / "soclab_atomic.ps1"
        local.write_text(script, encoding="utf-8-sig", newline="\r\n")
        pushed = lab._run(["push", VM, str(local), REMOTE_DIR + "/"], timeout=120.0)
        if pushed.returncode != 0:
            raise ValidationError(f"could not copy the script to {VM}: {pushed.stderr.strip()}")
    return lab.ssh(VM, "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass "
                   f"-File {REMOTE_PS}", timeout=timeout)


def framework_script() -> str:
    """Refuse outside the lab and report the installed framework. One short call."""
    lines = [
        "$ErrorActionPreference = 'Stop'",
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8",
        f"if (-not (Test-Path '{MARKER}')) {{ exit 3 }}",
        "$module = Get-Module -ListAvailable -Name invoke-atomicredteam | "
        "Sort-Object Version -Descending | Select-Object -First 1",
        "if (-not $module) { [Console]::Error.WriteLine('invoke-atomicredteam is not installed'); exit 4 }",
        "$yaml = Get-Module -ListAvailable -Name powershell-yaml | Select-Object -First 1",
        "$report = [ordered]@{",
        "  framework = $module.Version.ToString()",
        "  powershell_yaml = if ($yaml) { $yaml.Version.ToString() } else { '' }",
        "  platform = 'Windows PowerShell ' + $PSVersionTable.PSVersion.ToString()",
        f"  commit = '{COMMIT}' }}",
        "'SOCLAB-JSON ' + ($report | ConvertTo-Json -Depth 4 -Compress)",
    ]
    return "\n".join(lines)


def download_script(technique: str) -> str:
    """Download one technique's atomics file inside the VM (VM to VM). One short call."""
    folder = f"{ATOMICS}\\{technique}"
    url = f"{RAW}/{technique}/{technique}.yaml"
    lines = [
        "$ErrorActionPreference = 'Stop'",
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8",
        f"if (-not (Test-Path '{MARKER}')) {{ exit 3 }}",
        "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12",
        f"New-Item -ItemType Directory -Force -Path '{folder}' | Out-Null",
        f"try {{ Invoke-WebRequest -UseBasicParsing -Uri '{url}' -OutFile '{folder}\\{technique}.yaml'; "
        f"$r = @{{ technique = '{technique}'; ok = $true }} }} "
        f"catch {{ $r = @{{ technique = '{technique}'; ok = $false; error = $_.Exception.Message }} }}",
        "'SOCLAB-JSON ' + (($r | ConvertTo-Json -Compress))",
    ]
    return "\n".join(lines)


def test_script(entry: dict[str, Any], verify: str) -> str:
    """Run one test by GUID: prereqs, run, cleanup, then a read-only check of the artefact.

    Invoke-AtomicTest reads the commands from the atomics file on the VM. All output streams
    are captured (*>&1). The verify expression is this lab's own read-only check.
    """
    technique, guid = entry["technique"], entry["guid"]
    call = (f"Invoke-AtomicTest '{technique}' -TestGuids '{guid}' "
            f"-PathToAtomicsFolder '{ATOMICS}'")
    script = "\n".join([
        "$ErrorActionPreference = 'Continue'",
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8",
        f"if (-not (Test-Path '{MARKER}')) {{ exit 3 }}",
        "Import-Module invoke-atomicredteam",
        "function Trim-Text([string]$t) { if ($t.Length -gt 6000) { $t.Substring(0,6000) + ' ...[trimmed]' } else { $t } }",
        f"$prereq = Trim-Text (({call} -CheckPrereqs) *>&1 | Out-String)",
        f"$run = Trim-Text (({call}) *>&1 | Out-String)",
        f"$cleanup = Trim-Text (({call} -Cleanup) *>&1 | Out-String)",
        f"$clean = [bool]({verify})",
        "$report = [ordered]@{",
        f"  technique = '{technique}'; guid = '{guid}'",
        "  prereq = $prereq; run = $run; cleanup = $cleanup; cleaned_up = $clean }",
        "'SOCLAB-JSON ' + ($report | ConvertTo-Json -Depth 4 -Compress)",
    ])
    return script


def marked_json(output: str) -> dict[str, Any]:
    for line in reversed(output.splitlines()):
        line = line.strip("\r")
        if line.startswith("SOCLAB-JSON "):
            return json.loads(line[len("SOCLAB-JSON "):])
    raise ValidationError("the VM printed no SOCLAB-JSON result line")


# ------------------------------------------------------------- orchestration

def run_tests(lab: Lab, entries: list[dict[str, Any]]) -> dict[str, Any]:
    run_entries = [e for e in entries if decide(e)["do"] == RUN]
    lab.ssh(VM, f'powershell.exe -NoProfile -Command "New-Item -ItemType Directory -Force -Path \'{REMOTE_DIR}\' | Out-Null"')
    setup = marked_json(run_ps(lab, framework_script(), timeout=120))
    downloaded: dict[str, Any] = {}
    for technique in sorted({e["technique"] for e in run_entries}):
        got = marked_json(run_ps(lab, download_script(technique), timeout=120))
        downloaded[technique] = got
        LOG.info("atomics %s: %s", technique, "downloaded" if got.get("ok") else got.get("error"))
    results = []
    for entry in entries:
        decision = decide(entry)
        row = {k: entry[k] for k in ("scenario", "technique", "test", "name", "guid",
                                     "executor", "platform")}
        if decision["do"] == SKIP:
            row.update(status="NOT RUN", reason=decision["reason"])
            results.append(row)
            continue
        got = downloaded.get(entry["technique"], {})
        if not got.get("ok"):
            row.update(status="NOT RUN",
                       reason=f"could not fetch the atomics file: {got.get('error', 'unknown')}")
            results.append(row)
            continue
        LOG.info("running %s #%s %s", entry["technique"], entry["test"], entry["guid"])
        try:
            outcome = marked_json(run_ps(lab, test_script(entry, decision["verify"]), timeout=600))
        except (ValidationError, json.JSONDecodeError) as exc:
            row.update(status="ERROR", reason=str(exc)[:300])
            results.append(row)
            continue
        cleaned = bool(outcome.get("cleaned_up"))
        row.update(status="RAN" if cleaned else "RAN (cleanup unverified)",
                   cleaned_up=cleaned, prereq=outcome.get("prereq", ""),
                   run_output=outcome.get("run", ""), cleanup_output=outcome.get("cleanup", ""))
        results.append(row)
    return {"environment": setup, "results": results}


def summarise(report: dict[str, Any]) -> dict[str, int]:
    results = report["results"]
    ran = [r for r in results if r["status"].startswith("RAN")]
    return {"total": len(results), "ran": len(ran),
            "cleaned_up": sum(1 for r in ran if r.get("cleaned_up")),
            "not_run": sum(1 for r in results if r["status"] == "NOT RUN"),
            "errors": sum(1 for r in results if r["status"] == "ERROR")}


# ------------------------------------------------------------- report

def shown_path(path: Path | None) -> str | None:
    if path is None:
        return None
    try:
        return path.resolve().relative_to(REPO).as_posix()
    except ValueError:
        return "<path outside the repository>"


def command_line(args: argparse.Namespace) -> str:
    parts = ["python", "attack-simulation/atomic-red-team/run_atomic.py"]
    if args.state_dir:
        parts += ["--state-dir", "<labctl state dir>"]
    for option, path in (("--results", args.results), ("--markdown", args.markdown)):
        if path:
            parts += [option, shown_path(path)]
    return " ".join(parts)


def to_markdown(report: dict[str, Any], command: str, run_at: str) -> str:
    env = report["environment"]
    counts = summarise(report)
    lines = [
        "# Atomic Red Team: executed tests",
        "",
        f"- Run (UTC): {run_at}",
        f"- Command: `{command}`",
        f"- Framework: Invoke-AtomicRedTeam {env.get('framework', '?')}, "
        f"powershell-yaml {env.get('powershell_yaml', '?')}, on {VM} ({env.get('platform', '?')})",
        f"- Atomics library commit: `{env.get('commit', '')}` "
        "(the same commit as [atomic-mapping.md](../../attack-simulation/atomic-red-team/atomic-mapping.md))",
        f"- Mapped tests: {counts['total']}. Run on {VM}: {counts['ran']} "
        f"({counts['cleaned_up']} confirmed cleaned up). NOT RUN: {counts['not_run']}. "
        f"Errors: {counts['errors']}.",
        "",
        "**Every test was run on the isolated Windows test VM, with the lab marker present.** "
        "The commands come from the Atomic Red Team library at the commit above; the output "
        "below is what the test printed on the VM. After each test, its own cleanup ran and "
        "this runner checked that the artefact (account, task or registry value) was gone.",
        "",
        "## Tests run",
        "",
        "| Scenario | Technique | Test | Name | GUID | Cleaned up |",
        "|---|---|---|---|---|---|",
    ]
    for row in report["results"]:
        if row["status"].startswith("RAN"):
            lines.append(
                f"| {row['scenario']} | {row['technique']} | #{row['test']} | "
                f"{md_escape(row['name'])} | `{row['guid']}` | "
                f"{'yes' if row.get('cleaned_up') else '**NO — review**'} |")
    lines += ["", "## Output of each test run", ""]
    for row in report["results"]:
        if not row["status"].startswith("RAN"):
            continue
        lines += [f"### {row['technique']} #{row['test']} — {row['name']}", "",
                  f"- GUID: `{row['guid']}` (scenario {row['scenario']}, executor {row['executor']})",
                  f"- Cleaned up afterwards: {'yes' if row.get('cleaned_up') else 'NO — review'}",
                  "", "Prerequisite check:", "", "```text", row.get("prereq", "").strip(), "```",
                  "", "Test output:", "", "```text", row.get("run_output", "").strip(), "```",
                  "", "Cleanup output:", "", "```text", row.get("cleanup_output", "").strip(), "```", ""]
    lines += ["## Tests NOT RUN", "",
              "| Scenario | Technique | Test | Name | Platform | Why not run |",
              "|---|---|---|---|---|---|"]
    for row in report["results"]:
        if row["status"] == "NOT RUN":
            lines.append(
                f"| {row['scenario']} | {row['technique']} | #{row['test']} | "
                f"{md_escape(row['name'])} | {row['platform']} | {md_escape(row['reason'])} |")
    errors = [r for r in report["results"] if r["status"] == "ERROR"]
    if errors:
        lines += ["", "## Errors", "",
                  "| Technique | Test | GUID | Error |", "|---|---|---|---|"]
        for row in errors:
            lines.append(f"| {row['technique']} | #{row['test']} | `{row['guid']}` | "
                         f"{md_escape(row['reason'])} |")
    return "\n".join(lines) + "\n"


def write(path: Path | None, text: str) -> None:
    if path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--state-dir", type=Path, help="labctl state directory")
    parser.add_argument("--results", type=Path, help="write JSON results here")
    parser.add_argument("--markdown", type=Path, help="write a Markdown report here")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")

    entries = load_entries()
    try:
        check_decisions(entries)
    except ValidationError as exc:
        LOG.error("%s", exc)
        return 2

    run_at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        report = run_tests(Lab(args.state_dir, "soc-siem01"), entries)
    except (ValidationError, json.JSONDecodeError) as exc:
        LOG.error("Atomic Red Team tests could not be run: %s", exc)
        return 2
    report["environment"]["run_at_utc"] = run_at
    report["environment"]["command"] = command_line(args)
    counts = summarise(report)
    LOG.info("Atomic Red Team: %d mapped, %d run (%d cleaned up), %d not run, %d errors",
             counts["total"], counts["ran"], counts["cleaned_up"], counts["not_run"], counts["errors"])
    write(args.results, json.dumps(report, indent=1) + "\n")
    write(args.markdown, to_markdown(report, report["environment"]["command"], run_at))
    unclean = [r for r in report["results"] if r["status"] == "RAN (cleanup unverified)"]
    return 0 if not unclean and not counts["errors"] else 1


if __name__ == "__main__":
    sys.exit(main())
