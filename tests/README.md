# Tests

Three kinds of test: unit and integration tests of the code, which run anywhere, and
detection tests, which need the lab VMs and record the evidence behind every detection's
status.

| Folder | What it tests | Needs |
|---|---|---|
| [unit/](unit/) | Each `soclab` module, `labctl.py`, the generators, playbooks, hunts and scenario cards; also that every generated file in the repository is up to date | Python only |
| [integration/](integration/) | The `soclab` commands run as separate processes and chained (parse, normalise, enrich, report, iocs, hash), on the fixtures and on the real alerts in `reports/sample-alerts/` | Python only |
| [fixtures/](fixtures/) | Small synthetic inputs: an SSH log, Wazuh alerts, Windows event XML, indicator text. Documentation addresses (RFC 5737) and lab host names only | - |
| [detection-validation/](detection-validation/) | The detections themselves, on the lab's Wazuh manager | the lab VMs |
| [static-analysis/](static-analysis/) | Every PowerShell file with PSScriptAnalyzer (run on `corp-ws01`) and every shell script with ShellCheck (run on `soc-siem01`) | the lab VMs |

## Unit and integration tests

From the repository root, with the packages in `requirements-dev.txt`:

```sh
pip install -r requirements-dev.txt
python -m pytest            # runs tests/unit and tests/integration (see pyproject.toml)
```

On 2026-12-23 the suite ran on Windows 11 with Python 3.14: 551 passed, 1 skipped. The
skipped test is skipped on Windows (renaming a log file that is still open, which only
works on Linux); it has not yet been run on Linux.

## Static analysis of the scripts

`static-analysis/run_static_analysis.py` runs PSScriptAnalyzer inside `corp-ws01` and
ShellCheck inside `soc-siem01` over every script in the repository. It refuses to run unless
the lab marker is present, copies each file to the VM keeping its folder layout, checks that
every copy has the same SHA-256 as the repository file, and writes a JSON and a Markdown
result. It exits 1 if any finding is at error level, and `--check` compares a recorded result
with the current files without touching the lab.

```sh
python tests/static-analysis/run_static_analysis.py shellcheck --state-dir <labctl state directory> \
    --results reports/validation-results/shellcheck.json \
    --markdown reports/validation-results/shellcheck.md
python tests/static-analysis/run_static_analysis.py shellcheck --check \
    --results reports/validation-results/shellcheck.json
```

Results of 2026-12-23: PSScriptAnalyzer 1.25.0, 13 files, 0 errors, 3 warnings and 66
information notes ([`psscriptanalyzer.md`](../reports/validation-results/psscriptanalyzer.md));
ShellCheck 0.9.0, 23 files, 0 errors, 0 warnings and 4 information notes
([`shellcheck.md`](../reports/validation-results/shellcheck.md)). No script needed changing;
the findings below error level are advice, and each result file lists them.

## Detection tests

| Tool | What it does | Cases | Results |
|---|---|---|---|
| `replay.py` | Runs on the manager. Sends synthetic events into the analysis engine and checks which rules fire. Proves rule logic without performing an attack | `cases/windows.yml` (106 cases) | `reports/validation-results/windows-replay.md` |
| `live_validate.py` | Runs on the computer that manages the VMs. Performs each attack scenario on a lab VM over SSH and waits for the expected alerts: proves the whole path from a real action to an alert | `cases/linux.yml` (11), `cases/network.yml` (6), `cases/windows-live.yml` (11) | `linux-live.md`, `network-live.md`, `windows-live.md` |
| `sigma_validate.py` | Searches the events recorded by those runs with every Sigma rule (converted by `soclab sigma`) and checks that each matches what its Wazuh rule matched | the recorded runs | `sigma-validation.md` |
| `telemetry_check.py` | Read-only. Checks that an endpoint is connected and that its events and alerts reach the SIEM (the Milestone 1 check) | - | `milestone1-telemetry.md` |

`eventlib.py` builds the synthetic events in the exact format the Wazuh agent sends.

The case files hold positive cases (the rule must fire) and benign cases (the rule must stay
quiet on normal activity). Each result file records the Wazuh version and a SHA-256
digest of the rule files, so results made with older rules are flagged as such.
How the results become a status is described in [../detections/README.md](../detections/README.md)
and [../documentation/validation-methodology.md](../documentation/validation-methodology.md).

Examples (the full options are in each script's `--help`):

```sh
# on the Wazuh manager, as root
python3 replay.py cases/windows.yml --results windows-replay.json --markdown windows-replay.md

# on the computer that manages the VMs
python tests/detection-validation/live_validate.py tests/detection-validation/cases/windows-live.yml \
    --state-dir <labctl state directory> \
    --results reports/validation-results/windows-live.json \
    --markdown reports/validation-results/windows-live.md --samples reports/sample-alerts
```

The replayed events are fake but they do enter the manager's alerts and archives, tagged
with host names `h-<case>`. Run the detection tests only against a lab manager.
