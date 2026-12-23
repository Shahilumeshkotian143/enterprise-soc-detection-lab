# Learning roadmap

A suggested route through the lab for students of security operations. Each stage builds
on the previous one, names the files to read and gives exercises with a way to check your
answer. No stage needs anything outside the isolated lab.

## Stage 1: logs and telemetry

**Goal:** know what a security event looks like on Windows, Linux and the network.

- Read [data-flow.md](../architecture/data-flow.md) and [glossary.md](glossary.md).
- Open three sample alerts in `reports/sample-alerts/`: a Windows one (`DET-017-100303.json`),
  a Linux one (`DET-040-100810.json`) and a network one (`DET-049-100905.json`). Find the
  machine, the time of the original event and the account or address involved.
- Exercise: in `DET-017-100303.json`, which logon session created the account, and was the
  new account enabled? (Check: `subjectLogonId` and the account control lines in the
  message; compare with section 3 of the investigation report IR-2026-001.)

## Stage 2: detection engineering

**Goal:** read and write a SIEM rule, and understand why rules produce false positives.

- Read [detections/README.md](../detections/README.md), then one detection end to end:
  its page (`detections/windows/DET-016.md`), its rule in `detections/wazuh/`, its Sigma
  rule and its `tuning_history` in `detections/metadata/`.
- Read three tuning stories: DET-011 (every scheduled task matched), DET-019 (the lab's
  own admin logons), DET-016 (a removal reported as an addition). What did each test
  reveal that reading the rule did not?
- Exercise: write a replay case for a member being removed from Domain Admins (event 4729)
  that DET-016 must not alert on. (Check: compare with case DET-016-N2 in
  `tests/detection-validation/cases/windows.yml`.)

## Stage 3: ATT&CK

**Goal:** map behaviour to techniques and judge coverage honestly.

- Read `reports/coverage-reports/attack-coverage.md` and load
  `attack-navigator-layer.json` into the ATT&CK Navigator.
- Exercise: pick three techniques listed as gaps in `detections/mappings/coverage-gaps.yml`.
  For each, what telemetry would a detection need, and does the lab collect it?

## Stage 4: attack simulation and validation

**Goal:** prove a detection works, and know what the proof does not cover.

- Read [validation-methodology.md](validation-methodology.md) and two scenario cards
  (ATK-001 on Linux and ATK-017 on Windows).
- Run one scenario yourself through the validator ([user-guide.md](user-guide.md) section 3)
  and compare your alerts with the card.
- Exercise: why does a passing replay test not make a detection VALIDATED? Why did the
  live test of ATK-017 not reveal the DET-016 defect? (Check: validation-methodology
  sections 2 and 3.)

## Stage 5: investigation and response

**Goal:** work an alert from triage to closure.

- Read [incident-handling.md](../playbooks/incident-response/incident-handling.md) and
  playbook PB-004.
- Read the worked example IR-2026-001, then run PB-004's searches yourself for its time
  window.
- Exercise: run ATK-015 or ATK-019, then write your own report with the template. Decide
  the priority and justify any change from the computed one.

## Stage 6: threat hunting

**Goal:** look for what no rule caught.

- Read [threat-hunting/README.md](../threat-hunting/README.md) and two hunts (one Windows,
  one network).
- Exercise: the recorded Windows hunts mix `corp-ws01`'s real events with the replay's
  synthetic ones. Run ATK-015 (a local account), re-run HUNT-004, find the new account in the
  result, and use the notes in the report to separate real events from synthetic ones.

## Stage 7: automation

**Goal:** read and extend the lab's Python and PowerShell tools.

- Read [scripts/README.md](../scripts/README.md) and one module with its tests (for
  example `scripts/python/soclab/enrich.py` and `tests/unit/test_enrich_report.py`).
- Exercise: the priority score lets a level-14 correlation alert on a workstation stay P3.
  Change `soclab enrich` so that correlation alerts are never below P2, add a unit test, and
  run the suite.

## Going further

- Build the planned domain controller and test the domain-only detections live.
- Write an index retention policy and test it on a throwaway index first.
- Run selected Atomic Red Team tests from the mapping in a fresh lab and record which
  detections fire (they are NOT TESTED here).
