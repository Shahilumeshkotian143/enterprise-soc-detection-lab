# Validation methodology

How the lab decides whether a detection works, and what each kind of test does and does
not prove. The status rules are applied by code (`scripts/python/soclab/detections.py`),
not by hand, and every result is kept in `reports/validation-results/`.

## 1. Words used here

- **Positive test:** the behaviour the detection looks for happens; the rule must fire.
- **Benign (negative) test:** something normal and similar happens; the rule must stay
  quiet. This is how false positives are tested.
- **Synthetic event:** an event built by a script in the exact format the Wazuh agent
  sends, and fed into the manager. Nothing happened on any endpoint.
- **Live test:** a real action on a lab VM (for example creating an account on
  corp-ws01), with the alert arriving through the normal path: endpoint, telemetry, agent
  or sensor, manager, alert.
- **Measured window:** the part of a live test during which alerts are counted. Setup
  steps run before it, cleanup steps after it.

## 2. The four kinds of test

| Test | Tool | Proves | Does not prove |
|---|---|---|---|
| Windows replay | `tests/detection-validation/replay.py` on the manager | The rule logic: given this event, these rules fire (and in benign cases, do not) on the real Wazuh analysis engine | That an endpoint produces the event, or that it reaches the manager |
| Live test | `tests/detection-validation/live_validate.py` on the host | The whole path for one real action, with the real agent, sensor and manager | That the rule catches variations of the action the test does not perform |
| Sigma validation | `tests/detection-validation/sigma_validate.py` | That each Sigma rule, converted to an indexer query, matches what the Wazuh rule matched on the recorded test events | That the Sigma rule works in another SIEM |
| Telemetry check | `tests/detection-validation/telemetry_check.py` | That an endpoint is connected and its events and alerts arrive (Milestone 1) | Anything about individual detections |

Why synthetic events at all: some behaviour cannot be performed safely or at all in the
lab (for example Kerberos events need a domain controller the lab does not have, and
some techniques would need real malware). Replay tests the rule logic for those, and the
detection's status shows that it was only tested that way.

## 3. How a live test runs

For each case in `tests/detection-validation/cases/{linux,network,windows-live}.yml`:

1. The validator reads the SHA-256 digest of the rule files deployed on the manager, so
   the result is tied to the exact rules that ran.
2. **Setup** steps run (for example creating an account that the test will then add to a
   group), followed by a pause so their alerts are not counted.
3. The **measured window** starts. The **run** steps execute over SSH on the VM named in
   each step. On Linux the scenario scripts are copied to `~/soclab-sim` first, not to
   `/tmp`, because running scripts from `/tmp` is itself detected (DET-040) and would make
   every case raise it.
4. The validator waits for alerts to arrive (a settle time, longer for Zeek records,
   which are only written when a connection ends) and reads the new lines of the
   manager's `alerts.json`.
5. **Cleanup** steps always run, also after a failure.
6. A positive case passes when every expected rule fired. A benign case passes only if no
   lab detection (a rule whose description starts with `DET-`) fired. Other lab detections
   that fired are recorded as "other detections".

The result file records each case's start, measured window and end times, the alerts
expected, every rule that fired with counts, the alert texts, and one sample alert per
expected rule (saved to `reports/sample-alerts/` with `--samples`).

Known limitation: alerts raised by the cleanup steps fall outside the measured window and
are not examined. This hid a defect in rule 100301 until an investigation found it
(`reports/investigation-reports/IR-2026-001-atk017-local-admin.md`).

## 4. From results to a status

A detection is implemented by one or more Wazuh rules. Its status is computed from all
recorded results:

| Status | Rule |
|---|---|
| FAILED | Any recorded test of the detection failed |
| NOT TESTED | No positive test passed |
| VALIDATED | Every one of its rules fired in a passing **live** positive test, and a benign test passed. A live benign case (LIVE-L90, LIVE-N90, LIVE-W90: normal activity on that platform) counts for every detection on its platform |
| PARTIALLY VALIDATED | Tested, but not every rule fired on a real action (for example some rules only in replay) |
| PLANNED | Not implemented |

Synthetic events can therefore never make a detection VALIDATED on their own. In a live
case each detection is judged by its own rules only: an alert from another detection does
not count for it.

One Wazuh behaviour matters here: **Wazuh raises one alert per event, for the deepest
matching rule.** If a correlation rule is a child of a detection's rule, the event is
alerted as the correlation and the parent rule's alert does not appear. Live cases are
written with that in mind (LIVE-W04 expects the correlation 101001, LIVE-W09 expects
100301 on its own).

## 5. Keeping results honest

- **Rule digest.** Every result records the digest of the rule files and the Wazuh
  version. When the rules change, the validation records flag every result made with the
  old rules ("rule files changed after a run") and the scenario cards show OUT OF DATE.
  The tests must then be run again. A unit test fails while any generated file is stale.
- **Expectations are versioned too.** A scenario card compares the alerts a case expects
  now with the alerts it expected when it ran; a changed expectation makes the result
  OUT OF DATE.
- **Clean state.** Every scenario cleans up after itself, and the Windows clean-up script
  `Clear-LabTest.ps1` removes anything left behind. Before an evidence run the VM is
  checked for leftovers.
- **Incomplete searches are errors.** Searches whose response shows failed shards, shards
  that did not answer, or a timeout are recorded as failed, never as "0 matched".
- **Nothing is edited by hand.** The result files are written by the tools; the
  catalogue, coverage report, validation records and scenario cards are generated from
  them.

## 6. Where the evidence is

| Evidence | File |
|---|---|
| Per-test results | `reports/validation-results/{windows-replay,linux-live,network-live,windows-live,sigma-validation,milestone1-telemetry}.{json,md}` |
| Per-detection records | `reports/validation-results/validation-records.{md,csv,json}` |
| Real alerts | `reports/sample-alerts/DET-NNN-<rule>.json` |
| Per-scenario view | `attack-simulation/validation/scenario-results.md` and the scenario cards |
| Status of every detection | `detections/detection-catalog.md` |

## 7. What validation here does not cover

- Detection of variations an attacker would use to evade a rule, beyond the cases written.
- Performance under real enterprise event volumes (the lab has three machines).
- A domain environment (no domain controller yet).
- The response steps in the playbooks (the searches were run; the response actions were
  NOT TESTED).
- Most of the Atomic Red Team tests listed for each scenario: 11 of the 41 mapped tests
  were run on `corp-ws01` on 2026-12-23 (and cleaned up), and the other 30 are NOT RUN. A run
  shows the technique can be carried out, not that a lab rule alerts.
