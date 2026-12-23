#!/usr/bin/env python3
"""Run PSScriptAnalyzer and ShellCheck on the repository's scripts, inside the lab VMs.

Neither analyser has to be installed on the computer that manages the lab: PSScriptAnalyzer
runs on the Windows test VM (corp-ws01) and ShellCheck on the SIEM VM (soc-siem01). The
scripts are copied to the VM, analysed there, and the findings come back as JSON. Each copy
is compared with the repository file by SHA-256, so a report always describes the files as
they are in the repository.

    python tests/static-analysis/run_static_analysis.py psscriptanalyzer --state-dir <dir> \\
        --results reports/validation-results/psscriptanalyzer.json \\
        --markdown reports/validation-results/psscriptanalyzer.md
    python tests/static-analysis/run_static_analysis.py shellcheck --state-dir <dir> \\
        --results reports/validation-results/shellcheck.json \\
        --markdown reports/validation-results/shellcheck.md

    # No lab needed: do the recorded results still describe the current files?
    python tests/static-analysis/run_static_analysis.py shellcheck --check \\
        --results reports/validation-results/shellcheck.json

Exit status: 0 = no finding at error level (PSScriptAnalyzer ParseError or Error, ShellCheck
error); 1 = at least one such finding, or with --check, the results no longer match the files;
2 = the lab or the analyser could not be used.

Install the analysers once, inside the VMs (tests/README.md explains why there):
  corp-ws01:  Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Scope CurrentUser -Force
              Install-Module -Name PSScriptAnalyzer -RequiredVersion 1.25.0 -Scope CurrentUser -Force
  soc-siem01: sudo apt-get install --no-install-recommends shellcheck
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import logging
import os
import shlex
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "tests" / "detection-validation", REPO / "scripts" / "python"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

from live_validate import Lab, ValidationError  # noqa: E402
from soclab.common import md_escape  # noqa: E402

LOG = logging.getLogger("static_analysis")

# Folders that are never published (see .gitignore) or are not the project's own scripts.
EXCLUDED_DIRS = {".git", ".claude", ".labstate", "__pycache__", ".venv", "venv",
                 "node_modules", ".pytest_cache"}
MARKER = "SOCLAB-"
WINDOWS_MARKER = r"C:\ProgramData\soclab\lab-host"
LINUX_MARKER = "/etc/soclab-lab-host"


@dataclass(frozen=True)
class Tool:
    key: str
    title: str
    vm: str
    suffixes: tuple[str, ...]
    shebang: bool              # also take extension-less files that start with a shell shebang
    remote_root: str
    windows: bool
    levels: tuple[str, ...]    # most severe first
    error_levels: frozenset[str]


TOOLS = {
    "psscriptanalyzer": Tool(
        key="psscriptanalyzer", title="PSScriptAnalyzer", vm="corp-ws01",
        suffixes=(".ps1", ".psm1", ".psd1"), shebang=False, remote_root="C:/soclab/static",
        windows=True, levels=("ParseError", "Error", "Warning", "Information"),
        error_levels=frozenset({"ParseError", "Error"})),
    "shellcheck": Tool(
        key="shellcheck", title="ShellCheck", vm="soc-siem01",
        suffixes=(".sh",), shebang=True, remote_root="/tmp/soclab-static",
        windows=False, levels=("error", "warning", "info", "style"),
        error_levels=frozenset({"error"})),
}


class AnalysisError(RuntimeError):
    """The analyser could not run, or its output could not be trusted."""


# ------------------------------------------------------------- files (no lab needed)

def is_shell_script(path: Path) -> bool:
    """An extension-less file whose first line names sh or bash as its interpreter."""
    try:
        with path.open("rb") as handle:
            first = handle.readline(200)
    except OSError:
        return False
    if not first.startswith(b"#!"):
        return False
    words = first[2:].decode("ascii", errors="replace").replace("/", " ").split()
    return any(word in ("sh", "bash") for word in words)


def find_files(root: Path, tool: Tool) -> list[str]:
    """The repository's scripts for one analyser, as sorted POSIX paths relative to root."""
    found = []
    for folder, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDED_DIRS)
        for name in names:
            path = Path(folder) / name
            if path.suffix.lower() in tool.suffixes or (
                    tool.shebang and not path.suffix and is_shell_script(path)):
                found.append(path.relative_to(root).as_posix())
    return sorted(found)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def local_hashes(root: Path, files: list[str]) -> dict[str, str]:
    return {name: sha256(root / name) for name in files}


def remote_dirs(tool: Tool, files: list[str]) -> list[str]:
    """Every folder the copies need on the VM, keeping the repository layout."""
    parents = sorted({str(PurePosixPath(name).parent) for name in files})
    return [tool.remote_root if parent == "." else f"{tool.remote_root}/{parent}"
            for parent in parents]


def powershell(script: str) -> str:
    """A powershell.exe call that survives cmd.exe (the SSH shell on Windows) unchanged.

    -ExecutionPolicy Bypass applies to this process only: the VM's own policy is left as it
    is (on corp-ws01 it is Restricted, under which PSScriptAnalyzer cannot load).
    """
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return ("powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass "
            f"-EncodedCommand {encoded}")


# ------------------------------------------------------------- remote commands

def prepare_command(tool: Tool, files: list[str]) -> str:
    """Refuse outside the lab, then give the copies a clean folder tree."""
    folders = remote_dirs(tool, files)
    if tool.windows:
        paths = ", ".join("'" + folder.replace("/", "\\") + "'" for folder in folders)
        root = tool.remote_root.replace("/", "\\")
        return powershell(
            f"if (-not (Test-Path '{WINDOWS_MARKER}')) {{ exit 3 }}\n"
            f"Remove-Item -LiteralPath '{root}' -Recurse -Force -ErrorAction SilentlyContinue\n"
            f"New-Item -ItemType Directory -Force -Path {paths} | Out-Null\n")
    quoted = " ".join(shlex.quote(folder) for folder in folders)
    return (f"test -f {LINUX_MARKER} || exit 3; rm -rf {shlex.quote(tool.remote_root)} && "
            f"mkdir -p {quoted}")


PSSCRIPTANALYZER_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
if (-not (Test-Path '__MARKER__')) { exit 3 }
$module = Get-Module -ListAvailable -Name PSScriptAnalyzer | Sort-Object Version -Descending | Select-Object -First 1
if (-not $module) { [Console]::Error.WriteLine('PSScriptAnalyzer is not installed'); exit 4 }
Import-Module $module.Path
$root = (Resolve-Path -LiteralPath '__ROOT__').Path
$files = New-Object System.Collections.ArrayList
$findings = New-Object System.Collections.ArrayList
foreach ($file in Get-ChildItem -LiteralPath $root -Recurse -File | Sort-Object FullName) {
    $relative = $file.FullName.Substring($root.Length + 1).Replace('\', '/')
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $file.FullName).Hash.ToLowerInvariant()
    [void]$files.Add([ordered]@{ path = $relative; sha256 = $hash })
    foreach ($record in @(Invoke-ScriptAnalyzer -Path $file.FullName)) {
        [void]$findings.Add([ordered]@{
            file = $relative; rule = $record.RuleName; level = $record.Severity.ToString()
            line = $record.Line; column = $record.Column; message = $record.Message })
    }
}
$report = [ordered]@{
    version = $module.Version.ToString()
    platform = 'Windows PowerShell ' + $PSVersionTable.PSVersion.ToString()
    files = $files; findings = $findings }
'SOCLAB-JSON ' + ($report | ConvertTo-Json -Depth 4 -Compress)
"""


def psscriptanalyzer_command(tool: Tool) -> str:
    script = (PSSCRIPTANALYZER_SCRIPT.replace("__MARKER__", WINDOWS_MARKER)
              .replace("__ROOT__", tool.remote_root.replace("/", "\\")))
    return powershell(script)


def shellcheck_command(tool: Tool, files: list[str]) -> str:
    quoted = " ".join(shlex.quote(name) for name in files)
    # -x follows "source" lines and -P SCRIPTDIR looks for the sourced file beside the
    # script, as the scenario scripts load lib.sh. The exit status is printed, not
    # returned, because ShellCheck exits 1 whenever it reports anything.
    return "; ".join([
        f"test -f {LINUX_MARKER} || exit 3",
        f"cd {shlex.quote(tool.remote_root)} || exit 4",
        "command -v shellcheck >/dev/null || { echo 'shellcheck is not installed' >&2; exit 4; }",
        "printf 'SOCLAB-VERSION %s\\n' \"$(shellcheck --version | sed -n 's/^version: //p')\"",
        "printf 'SOCLAB-PLATFORM %s\\n' \"$(. /etc/os-release && echo \"$PRETTY_NAME\")\"",
        f"printf 'SOCLAB-JSON '; shellcheck -f json1 -x -P SCRIPTDIR -- {quoted}; "
        "printf '\\nSOCLAB-EXIT %s\\n' \"$?\"",
        f"sha256sum -- {quoted} | sed 's/^/SOCLAB-SHA /'",
    ])


# ------------------------------------------------------------- parsing (no lab needed)

def marked_lines(output: str) -> dict[str, list[str]]:
    """Lines that start with 'SOCLAB-<NAME> ', grouped by name; other output is ignored."""
    found: dict[str, list[str]] = {}
    for line in output.splitlines():
        line = line.strip("\r")
        if line.startswith(MARKER) and " " in line:
            name, value = line[len(MARKER):].split(" ", 1)
            found.setdefault(name, []).append(value)
    return found


def parse_psscriptanalyzer(output: str) -> dict[str, Any]:
    lines = marked_lines(output).get("JSON")
    if not lines:
        raise AnalysisError("PSScriptAnalyzer printed no result")
    try:
        data = json.loads(lines[-1])
    except json.JSONDecodeError as exc:
        raise AnalysisError(f"PSScriptAnalyzer result is not JSON: {exc}") from exc
    findings = [{
        "file": item["file"], "line": item.get("line"), "column": item.get("column"),
        "level": item["level"], "rule": item["rule"], "message": item.get("message", ""),
    } for item in data.get("findings") or []]
    return {"version": data["version"], "platform": data.get("platform", ""),
            "hashes": {item["path"]: item["sha256"] for item in data.get("files") or []},
            "findings": findings}


def parse_shellcheck(output: str) -> dict[str, Any]:
    lines = marked_lines(output)
    for name in ("VERSION", "JSON", "EXIT"):
        if not lines.get(name):
            raise AnalysisError(f"ShellCheck output has no {name} line")
    status = int(lines["EXIT"][-1])
    if status not in (0, 1):  # 2 and above: files not processed or bad options
        raise AnalysisError(f"ShellCheck failed with exit status {status}")
    try:
        data = json.loads(lines["JSON"][-1])
    except json.JSONDecodeError as exc:
        raise AnalysisError(f"ShellCheck result is not JSON: {exc}") from exc
    findings, seen = [], set()
    for item in data.get("comments", []):
        name = item["file"].removeprefix("./")
        key = (name, item["line"], item["column"], item["code"])
        if key in seen:  # a sourced file can be reported again through each script
            continue
        seen.add(key)
        findings.append({
            "file": name, "line": item["line"],
            "column": item["column"], "level": item["level"], "rule": f"SC{item['code']}",
            "message": item["message"],
        })
    hashes = {}
    for line in lines.get("SHA", []):
        digest, name = line.split(None, 1)
        hashes[name.strip().removeprefix("./")] = digest
    return {"version": lines["VERSION"][-1].strip(),
            "platform": (lines.get("PLATFORM") or [""])[-1].strip(),
            "hashes": hashes, "findings": findings}


def build_report(tool: Tool, local: dict[str, str], remote: dict[str, Any],
                 command: str, run_at: str) -> dict[str, Any]:
    """Join the analyser's output with the repository files; refuse a mismatched copy."""
    missing = sorted(set(local) - set(remote["hashes"]))
    extra = sorted(set(remote["hashes"]) - set(local))
    changed = sorted(name for name in set(local) & set(remote["hashes"])
                     if local[name] != remote["hashes"][name])
    if missing or extra or changed:
        raise AnalysisError(f"the copies on {tool.vm} differ from the repository: "
                            f"missing {missing}, unexpected {extra}, changed {changed}")
    unknown = sorted({f["level"] for f in remote["findings"]} - set(tool.levels))
    if unknown:
        raise AnalysisError(f"unknown finding levels: {unknown}")
    findings = sorted(remote["findings"], key=lambda f: (
        f["file"], f["line"] or 0, f["column"] or 0, f["rule"]))
    files = []
    for name, digest in sorted(local.items()):
        counts = {level: 0 for level in tool.levels}
        for finding in findings:
            if finding["file"] == name:
                counts[finding["level"]] += 1
        files.append({"path": name, "sha256": digest, "counts": counts})
    totals = {level: sum(f["counts"][level] for f in files) for level in tool.levels}
    errors = sum(totals[level] for level in tool.error_levels)
    return {
        "tool": tool.title, "version": remote["version"], "platform": remote["platform"],
        "vm": tool.vm, "run_at_utc": run_at, "command": command,
        "levels": list(tool.levels), "error_levels": sorted(tool.error_levels),
        "files": files, "totals": totals, "error_count": errors, "passed": errors == 0,
        "findings": findings,
    }


def check_results(report: dict[str, Any], current: dict[str, str]) -> list[str]:
    """Differences between the files a report describes and the files in the repository."""
    recorded = {item["path"]: item["sha256"] for item in report["files"]}
    problems = [f"new file, not analysed: {name}" for name in sorted(set(current) - set(recorded))]
    problems += [f"file no longer exists: {name}" for name in sorted(set(recorded) - set(current))]
    problems += [f"changed since the run: {name}" for name in sorted(set(current) & set(recorded))
                 if current[name] != recorded[name]]
    return problems


# ------------------------------------------------------------- report

LEVEL_NOTES = {
    "psscriptanalyzer": (
        "PSScriptAnalyzer levels, most severe first: ParseError (the file does not parse), "
        "Error, Warning, Information. The default rule set was used: no settings file, so "
        "the rules that stay off until a settings file enables them (for example the "
        "formatting and compatibility rules) did not run, and no rule was switched off. Only "
        "ParseError and Error count as a failure; Warning and Information are advice, each "
        "one listed below."),
    "shellcheck": (
        "ShellCheck levels, most severe first: error, warning, info, style. ShellCheck's "
        "default checks were used: no .shellcheckrc, so the optional checks "
        "(`shellcheck --list-optional`) did not run, and every level down to style was "
        "reported. Only error counts as a failure; warning, info and style are advice, each "
        "one listed below."),
}


def to_markdown(tool: Tool, report: dict[str, Any]) -> str:
    totals = ", ".join(f"{report['totals'][level]} {level}" for level in report["levels"])
    verdict = ("**Result: PASS** (no finding at error level)" if report["passed"] else
               f"**Result: FAIL** ({report['error_count']} finding(s) at error level)")
    lines = [
        f"# {report['tool']} results",
        "",
        f"- Run (UTC): {report['run_at_utc']}",
        f"- Command: `{report['command']}`",
        f"- Analyser: {report['tool']} {report['version']}, on {report['vm']} "
        f"({report['platform']})",
        f"- Files: {len(report['files'])}. Each copy on the VM had the same SHA-256 as the "
        "repository file.",
        f"- Findings: {totals}",
        f"- {verdict}",
        "",
        LEVEL_NOTES[tool.key],
        "",
        "## Files",
        "",
        "| File | SHA-256 (first 12) | " + " | ".join(report["levels"]) + " |",
        "|---|---|" + "---|" * len(report["levels"]),
    ]
    for item in report["files"]:
        counts = " | ".join(str(item["counts"][level]) for level in report["levels"])
        lines.append(f"| `{item['path']}` | `{item['sha256'][:12]}` | {counts} |")
    lines += ["", "## Findings", ""]
    if not report["findings"]:
        lines.append("None.")
    else:
        lines += ["| File | Line:column | Level | Rule | Message |", "|---|---|---|---|---|"]
        for f in report["findings"]:
            place = "" if f["line"] is None else f"{f['line']}:{f['column'] or ''}".rstrip(":")
            lines.append(f"| `{f['file']}` | {place} | {f['level']} | {md_escape(f['rule'])} | "
                         f"{md_escape(f['message'])} |")
    return "\n".join(lines) + "\n"


def shown_path(path: Path | None) -> str | None:
    """A path as a report shows it: relative to the repository, never a local folder."""
    if path is None:
        return None
    try:
        return path.resolve().relative_to(REPO).as_posix()
    except ValueError:
        return "<path outside the repository>"


def command_line(args: argparse.Namespace) -> str:
    parts = ["python", "tests/static-analysis/run_static_analysis.py", args.tool]
    if args.state_dir:
        parts += ["--state-dir", "<labctl state dir>"]
    for option, path in (("--results", args.results), ("--markdown", args.markdown)):
        if path:
            parts += [option, shown_path(path)]
    return " ".join(parts)


# ------------------------------------------------------------- lab run

def push(lab: Lab, tool: Tool, files: list[str]) -> None:
    by_folder: dict[str, list[str]] = {}
    for name in files:
        by_folder.setdefault(str(PurePosixPath(name).parent), []).append(name)
    for folder, names in sorted(by_folder.items()):
        target = tool.remote_root if folder == "." else f"{tool.remote_root}/{folder}"
        result = lab._run(["push", tool.vm, *[str(REPO / name) for name in names], target + "/"],
                          timeout=180.0)
        if result.returncode != 0:
            raise AnalysisError(f"could not copy {folder} to {tool.vm}: {result.stderr.strip()}")


def analyse(lab: Lab, tool: Tool, files: list[str]) -> dict[str, Any]:
    lab.ssh(tool.vm, prepare_command(tool, files))
    push(lab, tool, files)
    if tool.windows:
        return parse_psscriptanalyzer(lab.ssh(tool.vm, psscriptanalyzer_command(tool), timeout=900))
    return parse_shellcheck(lab.ssh(tool.vm, shellcheck_command(tool, files), timeout=600))


def write(path: Path | None, text: str) -> None:
    if path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("tool", choices=sorted(TOOLS))
    parser.add_argument("--state-dir", type=Path, help="labctl state directory")
    parser.add_argument("--results", type=Path, help="write (or with --check, read) JSON results")
    parser.add_argument("--markdown", type=Path, help="write a Markdown report here")
    parser.add_argument("--check", action="store_true",
                        help="no lab: compare the recorded results with the current files")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    tool = TOOLS[args.tool]
    files = find_files(REPO, tool)
    if not files:
        LOG.error("no files to analyse")
        return 2
    current = local_hashes(REPO, files)

    if args.check:
        if not args.results:
            LOG.error("--check needs --results")
            return 2
        try:
            report = json.loads(args.results.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            LOG.error("cannot read %s: %s", args.results, exc)
            return 2
        problems = check_results(report, current)
        for problem in problems:
            LOG.error("%s", problem)
        LOG.info("%s: %d files, %s", tool.title, len(files),
                 "results match the files" if not problems else f"{len(problems)} difference(s)")
        return 1 if problems else 0

    run_at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        remote = analyse(Lab(args.state_dir, "soc-siem01"), tool, files)
        report = build_report(tool, current, remote, command_line(args), run_at)
    except (ValidationError, AnalysisError, subprocess.TimeoutExpired, KeyError, ValueError) as exc:
        LOG.error("%s could not be run: %s", tool.title, exc)
        return 2
    LOG.info("%s %s on %s: %d files; %s; %s", tool.title, report["version"], tool.vm,
             len(files), ", ".join(f"{n} {level}" for level, n in report["totals"].items()),
             "PASS" if report["passed"] else f"FAIL ({report['error_count']} at error level)")
    write(args.results, json.dumps(report, indent=1) + "\n")
    write(args.markdown, to_markdown(tool, report))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
