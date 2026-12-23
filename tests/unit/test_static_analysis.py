"""The parts of run_static_analysis.py that need no lab: files, commands, parsing, reports."""
import base64
import json

import pytest

import run_static_analysis as sa

PSA = sa.TOOLS["psscriptanalyzer"]
SHELLCHECK = sa.TOOLS["shellcheck"]


def decode(command: str) -> str:
    """The script inside a powershell.exe -EncodedCommand call."""
    return base64.b64decode(command.rsplit(" ", 1)[1]).decode("utf-16-le")


def test_scripts_are_found_and_unpublished_folders_skipped(tmp_path):
    for name in ("a/one.ps1", "a/two.psm1", "b/three.psd1", "four.sh", "c/run",
                 ".claude/hooks/x.ps1", "a/__pycache__/y.ps1", ".labstate/z.sh", "notes.txt"):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/usr/bin/env bash\necho hi\n" if name == "c/run" else "x\n",
                        encoding="utf-8")
    assert sa.find_files(tmp_path, PSA) == ["a/one.ps1", "a/two.psm1", "b/three.psd1"]
    assert sa.find_files(tmp_path, SHELLCHECK) == ["c/run", "four.sh"]


@pytest.mark.parametrize("first_line, expected", [
    (b"#!/usr/bin/env bash\n", True),
    (b"#!/bin/sh\n", True),
    (b"#!/bin/bash -eu\n", True),
    (b"#!/usr/bin/env python3\n", False),
    (b"#!/usr/bin/perl\n", False),
    (b"echo no shebang\n", False),
    (b"\x00\x01binary", False),
])
def test_a_shell_shebang_is_recognised(tmp_path, first_line, expected):
    path = tmp_path / "tool"
    path.write_bytes(first_line + b"rest\n")
    assert sa.is_shell_script(path) is expected


def test_the_repository_scripts_are_found(root):
    powershell = sa.find_files(root, PSA)
    shell = sa.find_files(root, SHELLCHECK)
    assert "scripts/powershell/Install-Sysmon.ps1" in powershell
    assert "scripts/powershell/LabBaseline.psm1" in powershell
    assert "infrastructure/windows/Install-WazuhAgent.ps1" in powershell
    assert "attack-simulation/test-scenarios/lib.sh" in shell
    assert "scripts/bash/indexer-search.sh" in shell
    assert not [name for name in powershell + shell if name.startswith(".claude/")]


def test_copies_keep_the_repository_layout():
    files = ["scripts/powershell/a.ps1", "scripts/powershell/b.ps1", "infrastructure/windows/c.ps1"]
    assert sa.remote_dirs(PSA, files) == [
        "C:/soclab/static/infrastructure/windows", "C:/soclab/static/scripts/powershell"]
    assert sa.remote_dirs(SHELLCHECK, ["top.sh", "x/y.sh"]) == [
        "/tmp/soclab-static", "/tmp/soclab-static/x"]


def test_powershell_calls_are_encoded_and_bypass_the_policy_of_this_process_only():
    command = sa.powershell("Write-Output 'a \"quoted\" | piped & value'")
    assert command.startswith("powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass "
                              "-EncodedCommand ")
    assert decode(command) == "Write-Output 'a \"quoted\" | piped & value'"
    # Base64 has no character that cmd.exe (the SSH shell on Windows) would interpret.
    assert set(command.rsplit(" ", 1)[1]) <= set(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")


def test_both_analysers_refuse_to_run_outside_the_lab():
    files = ["scripts/powershell/a.ps1"]
    windows = decode(sa.prepare_command(PSA, files))
    assert windows.startswith("if (-not (Test-Path 'C:\\ProgramData\\soclab\\lab-host')) { exit 3 }")
    assert "C:\\soclab\\static\\scripts\\powershell" in windows
    assert "exit 3" in decode(sa.psscriptanalyzer_command(PSA))
    linux = sa.prepare_command(SHELLCHECK, ["x/y.sh"])
    assert linux.startswith("test -f /etc/soclab-lab-host || exit 3;")
    assert sa.shellcheck_command(SHELLCHECK, ["x/y.sh"]).startswith(
        "test -f /etc/soclab-lab-host || exit 3;")


def test_file_names_are_quoted_for_the_remote_shell():
    command = sa.shellcheck_command(SHELLCHECK, ["odd name.sh", "x/$(reboot).sh"])
    assert "'odd name.sh'" in command and "'x/$(reboot).sh'" in command


PSA_OUTPUT = "\n".join([
    "#< CLIXML",
    "WARNING: something the analyser printed",
    "SOCLAB-JSON " + json.dumps({
        "version": "1.25.0", "platform": "Windows PowerShell 5.1.26100.10248",
        "files": [{"path": "scripts/powershell/a.ps1", "sha256": "aa"},
                  {"path": "scripts/powershell/b.ps1", "sha256": "bb"}],
        "findings": [{"file": "scripts/powershell/a.ps1", "rule": "PSUseSingularNouns",
                      "level": "Warning", "line": 3, "column": 10, "message": "plural | noun"}],
    }),
])


def test_psscriptanalyzer_output_is_read_from_its_marked_line():
    parsed = sa.parse_psscriptanalyzer(PSA_OUTPUT)
    assert parsed["version"] == "1.25.0"
    assert parsed["hashes"] == {"scripts/powershell/a.ps1": "aa", "scripts/powershell/b.ps1": "bb"}
    assert parsed["findings"] == [{
        "file": "scripts/powershell/a.ps1", "line": 3, "column": 10, "level": "Warning",
        "rule": "PSUseSingularNouns", "message": "plural | noun"}]


@pytest.mark.parametrize("output", ["", "no marked line at all", "SOCLAB-JSON {not json"])
def test_psscriptanalyzer_output_without_a_result_is_an_error(output):
    with pytest.raises(sa.AnalysisError):
        sa.parse_psscriptanalyzer(output)


def shellcheck_output(comments, status=1):
    return "\n".join([
        "SOCLAB-VERSION 0.9.0",
        "SOCLAB-PLATFORM Ubuntu 24.04.5 LTS",
        "SOCLAB-JSON " + json.dumps({"comments": comments}),
        f"SOCLAB-EXIT {status}",
        "SOCLAB-SHA 11  a.sh",
        "SOCLAB-SHA 22  lib/b.sh",
    ])


def comment(file, line, column, code, level="info"):
    return {"file": file, "line": line, "endLine": line, "column": column, "endColumn": column + 1,
            "level": level, "code": code, "message": f"message {code}", "fix": None}


def test_shellcheck_output_is_parsed_and_repeated_reports_dropped():
    parsed = sa.parse_shellcheck(shellcheck_output([
        comment("a.sh", 18, 17, 2016), comment("a.sh", 18, 53, 2016),
        comment("./lib/b.sh", 5, 1, 2086, "warning"), comment("lib/b.sh", 5, 1, 2086, "warning")]))
    assert parsed["version"] == "0.9.0" and parsed["platform"] == "Ubuntu 24.04.5 LTS"
    assert parsed["hashes"] == {"a.sh": "11", "lib/b.sh": "22"}
    assert [(f["file"], f["line"], f["column"], f["rule"]) for f in parsed["findings"]] == [
        ("a.sh", 18, 17, "SC2016"), ("a.sh", 18, 53, "SC2016"), ("lib/b.sh", 5, 1, "SC2086")]


@pytest.mark.parametrize("status", [2, 3, 4])
def test_a_shellcheck_failure_is_not_read_as_a_clean_result(status):
    with pytest.raises(sa.AnalysisError, match=f"exit status {status}"):
        sa.parse_shellcheck(shellcheck_output([], status))


def test_shellcheck_output_with_a_missing_part_is_an_error():
    with pytest.raises(sa.AnalysisError, match="EXIT"):
        sa.parse_shellcheck("SOCLAB-VERSION 0.9.0\nSOCLAB-JSON {\"comments\": []}\n")


def remote(findings, hashes=None):
    return {"version": "0.9.0", "platform": "Ubuntu", "findings": findings,
            "hashes": hashes or {"a.sh": "11", "b.sh": "22"}}


def finding(file, level, rule="SC1000", line=1):
    return {"file": file, "line": line, "column": 1, "level": level, "rule": rule, "message": "m"}


def test_only_error_level_findings_fail_a_report():
    local = {"a.sh": "11", "b.sh": "22"}
    advice = sa.build_report(SHELLCHECK, local, remote([
        finding("a.sh", "warning"), finding("a.sh", "info"), finding("b.sh", "style")]), "cmd", "t")
    assert advice["passed"] and advice["error_count"] == 0
    assert advice["totals"] == {"error": 0, "warning": 1, "info": 1, "style": 1}
    assert advice["files"][0] == {"path": "a.sh", "sha256": "11",
                                  "counts": {"error": 0, "warning": 1, "info": 1, "style": 0}}
    failed = sa.build_report(SHELLCHECK, local, remote([finding("b.sh", "error")]), "cmd", "t")
    assert not failed["passed"] and failed["error_count"] == 1
    parse = sa.build_report(PSA, {"a.ps1": "1"}, {
        "version": "1.25.0", "platform": "p", "hashes": {"a.ps1": "1"},
        "findings": [finding("a.ps1", "ParseError")]}, "cmd", "t")
    assert not parse["passed"] and parse["error_count"] == 1


@pytest.mark.parametrize("hashes, problem", [
    ({"a.sh": "11"}, "missing"),
    ({"a.sh": "11", "b.sh": "22", "c.sh": "33"}, "unexpected"),
    ({"a.sh": "11", "b.sh": "99"}, "changed"),
])
def test_a_report_is_refused_when_the_copies_differ_from_the_repository(hashes, problem):
    with pytest.raises(sa.AnalysisError, match=problem):
        sa.build_report(SHELLCHECK, {"a.sh": "11", "b.sh": "22"}, remote([], hashes), "cmd", "t")


def test_an_unknown_level_is_refused():
    with pytest.raises(sa.AnalysisError, match="unknown finding levels"):
        sa.build_report(SHELLCHECK, {"a.sh": "11", "b.sh": "22"},
                        remote([finding("a.sh", "fatal")]), "cmd", "t")


def test_the_markdown_report_escapes_messages_and_states_the_verdict():
    report = sa.build_report(SHELLCHECK, {"a.sh": "11" * 32, "b.sh": "22" * 32}, remote(
        [{**finding("a.sh", "info", "SC2016", 18), "message": "use `x` | [link](http://evil)"}],
        {"a.sh": "11" * 32, "b.sh": "22" * 32}), "python tests/x.py", "2026-12-23T15:36:07Z")
    text = sa.to_markdown(SHELLCHECK, report)
    assert "**Result: PASS**" in text and "- Command: `python tests/x.py`" in text
    assert "| `a.sh` | 18:1 | info | SC2016 | use \\`x\\` \\| \\[link\\](http\\[:\\]//evil) |" in text
    assert "| `b.sh` | `222222222222` | 0 | 0 | 0 | 0 |" in text
    failed = sa.build_report(SHELLCHECK, {"a.sh": "11", "b.sh": "22"},
                             remote([finding("a.sh", "error")]), "c", "t")
    assert "**Result: FAIL** (1 finding(s) at error level)" in sa.to_markdown(SHELLCHECK, failed)
    clean = sa.build_report(SHELLCHECK, {"a.sh": "11", "b.sh": "22"}, remote([]), "c", "t")
    assert "## Findings\n\nNone." in sa.to_markdown(SHELLCHECK, clean)


def test_check_lists_new_removed_and_changed_files():
    report = {"files": [{"path": "a.sh", "sha256": "1"}, {"path": "b.sh", "sha256": "2"},
                        {"path": "gone.sh", "sha256": "3"}]}
    assert sa.check_results(report, {"a.sh": "1", "b.sh": "2", "gone.sh": "3"}) == []
    assert sa.check_results(report, {"a.sh": "1", "b.sh": "9", "new.sh": "4"}) == [
        "new file, not analysed: new.sh", "file no longer exists: gone.sh",
        "changed since the run: b.sh"]


def test_the_recorded_command_shows_no_local_paths(tmp_path):
    args = sa.argparse.Namespace(
        tool="shellcheck", state_dir=tmp_path / "state",
        results=sa.REPO / "reports" / "validation-results" / "shellcheck.json",
        markdown=tmp_path / "elsewhere.md")
    assert sa.command_line(args) == (
        "python tests/static-analysis/run_static_analysis.py shellcheck --state-dir "
        "<labctl state dir> --results reports/validation-results/shellcheck.json "
        "--markdown <path outside the repository>")


def test_check_mode_needs_no_lab(tmp_path):
    files = sa.find_files(sa.REPO, SHELLCHECK)
    hashes = sa.local_hashes(sa.REPO, files)
    results = tmp_path / "shellcheck.json"
    results.write_text(json.dumps(
        {"files": [{"path": name, "sha256": digest} for name, digest in hashes.items()]}),
        encoding="utf-8")
    assert sa.main(["shellcheck", "--check", "--results", str(results)]) == 0
    stale = {name: ("0" * 64 if name == files[0] else digest) for name, digest in hashes.items()}
    results.write_text(json.dumps(
        {"files": [{"path": name, "sha256": digest} for name, digest in stale.items()]}),
        encoding="utf-8")
    assert sa.main(["shellcheck", "--check", "--results", str(results)]) == 1
    assert sa.main(["shellcheck", "--check"]) == 2
