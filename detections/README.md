# Detections

The lab's detection content: Wazuh rules that run on the manager, Sigma versions of many of
them, and a page per detection that says what it looks for, how it was tested and what to do
when it fires.

A **detection** (`DET-NNN`) is one idea, for example "a local account was added to the
Administrators group". It is implemented by one or more **Wazuh rules** (six-digit IDs from
100101 to 101100). The detection, not the rule, carries the status.

## What is here

| Path | What it is | Written by |
|---|---|---|
| [wazuh/](wazuh/) | The Wazuh rule files (`100-...xml` to `190-...xml`, one per area) and two CDB lists in `wazuh/lists/` (`soclab-bad-hashes`, `soclab-admin-workstations`) | hand |
| [metadata/](metadata/) | One YAML file per area describing each detection: name, rules, ATT&CK techniques, telemetry, logic, investigation, false positives, tuning, response | hand |
| [sigma/](sigma/) | 49 Sigma rules for 37 of the detections. A detection without Sigma has a `sigma_note` in its metadata saying why (usually a threshold or a correlation Sigma cannot express here) | hand |
| [mappings/](mappings/) | `attack-reference.json` (the ATT&CK v20 technique list every mapping is checked against) and `coverage-gaps.yml` (known telemetry and detection gaps) | reference: downloaded; gaps: hand |
| [windows/](windows/), [linux/](linux/), [network/](network/) | One page per detection | generated |
| [detection-catalog.md](detection-catalog.md) | All detections with severity, techniques and status | generated |
| [detection-matrix.csv](detection-matrix.csv) | The same as a spreadsheet | generated |

The generated files come from `metadata/`, the rule files and the recorded test results.
Do not edit them by hand; run (from the repository root):

```sh
PYTHONPATH=scripts/python python -m soclab catalog            # write the pages and catalogue
PYTHONPATH=scripts/python python -m soclab catalog --check    # exit 1 if they are out of date
```

`soclab coverage` builds the ATT&CK coverage report and Navigator layer in
`reports/coverage-reports/`, and `soclab validation` builds the per-detection validation
records in `reports/validation-results/`.

## Numbers (2026-12-22)

56 detections (41 filed under Windows, 8 under Linux, 7 under network; a few, such as
DET-017, DET-018 and DET-028, cover both Windows and Linux),
implemented by 84 custom Wazuh rules. The current status count is at the top of
[detection-catalog.md](detection-catalog.md).

## How a status is decided

The status is computed from recorded test results, never written by hand:

- **VALIDATED**: every rule of the detection fired in a passing live test on a lab VM (a
  real action, such as creating an account on corp-ws01), and a benign test on that
  platform passed (the rule stayed quiet on normal activity).
- **PARTIALLY VALIDATED**: tested, but not every rule fired on a real action; some rules
  were checked only with synthetic (replayed) events on the live manager. For example,
  rules that need a domain controller can only be replayed, because the lab has none.
- **NOT TESTED**: implemented, no recorded test.
- **FAILED**: a recorded test failed.

The tests behind the statuses:

| Test | What it does | Results |
|---|---|---|
| Windows replay | Sends synthetic Windows events to the manager's analysis engine and checks which rules fire (`tests/detection-validation/cases/windows.yml`) | `reports/validation-results/windows-replay.md` |
| Live tests | Run each attack scenario on the lab VMs over SSH and wait for the expected alerts (`linux.yml`, `network.yml`, `windows-live.yml`) | `linux-live.md`, `network-live.md`, `windows-live.md` |
| Sigma validation | Searches the recorded test events with each Sigma rule converted to an indexer query, to check it matches what the Wazuh rule matched | `sigma-validation.md` |

Each result file records the Wazuh version and a SHA-256 digest of the rule files. If the
rules change, the validation records flag every result made with the old rules ("rule
files changed after a run") and the scenario cards show OUT OF DATE: run the tests again.

## Deploying the rules

`infrastructure/wazuh/deploy-detections.sh` copies `wazuh/` to the manager, checks the
rules with `wazuh-analysisd -t`, and puts the previous files back if anything fails:

```sh
sudo ./infrastructure/wazuh/deploy-detections.sh            # install or update
sudo ./infrastructure/wazuh/deploy-detections.sh --remove   # remove the lab's rules
```

`--remove` is NOT TESTED.

## Adding a detection

1. Add the rule to the right file in `wazuh/`, using the next free ID in that file's range.
2. Add the detection to the matching file in `metadata/` (copy an existing entry; the header of
   `metadata/windows-execution.yml` says which fields are written by hand and which are
   derived).
3. Add a Sigma rule in `sigma/`, or a `sigma_note` explaining why there is none.
4. Add test cases: a replay case in `windows.yml` and, where possible, a live case.
5. Deploy, run the tests, then regenerate with `soclab catalog`, `coverage` and
   `validation`. The new detection stays NOT TESTED until a test result is recorded.
