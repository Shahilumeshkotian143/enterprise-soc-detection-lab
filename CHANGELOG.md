# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and version numbers follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Nothing yet.

## [1.0.0] - not yet published

The first complete version of the lab. Every status below comes from a recorded test run in
`reports/validation-results/`; see [`detections/detection-catalog.md`](detections/detection-catalog.md)
for the status of each detection.

### Added

- **Lab build** for VirtualBox: `infrastructure/virtualbox/labctl.py` (download the Ubuntu
  image, create, start, stop, status, SSH, copy files to and destroy the lab VMs) and `lab-profiles.yaml`. Profile B was built and run
  without its domain controller: `soc-siem01` (Wazuh 4.14.11 all-in-one, Suricata, Zeek),
  `corp-lnx01` (Ubuntu with the Wazuh agent and auditd) and `corp-ws01` (Windows 11 with
  Sysmon 15.31 and the Wazuh agent).
- **Installation scripts** for the Wazuh manager, the Linux and Windows agents, Suricata,
  Zeek, the lab's forwarder and correlator services, the Linux audit rules and the Sysmon
  configuration (`infrastructure/`).
- **56 detections** (41 Windows, 8 Linux, 7 network) as 84 custom Wazuh rules in
  `detections/wazuh/`, with metadata, ATT&CK mappings, a detection page each, and 49 Sigma
  rules for 37 of them (`detections/sigma/`).
- **Validation tooling** (`tests/detection-validation/`): a Windows event replay run on the
  live manager, live tests that drive real actions on the VMs, Sigma query validation and a
  telemetry check.
- **21 attack scenarios** (`attack-simulation/`): 13 shell scripts for Linux and the network,
  8 Windows scenarios run as live cases, a card for each, and a mapping to Atomic Red Team
  tests. A runner (`attack-simulation/atomic-red-team/run_atomic.py`) executed 11 of the 41
  mapped tests on `corp-ws01` on 2026-12-23, each cleaned up and checked; the other 30 are
  NOT RUN.
- **19 threat hunts** with hypotheses, queries and reports from one execution
  (`threat-hunting/`).
- **12 incident response playbooks**, a common incident handling process and a report
  template (`playbooks/`), with 50 tested searches. The response steps (containment,
  eradication, recovery) are written as checklists marked NOT TESTED, each playbook ending
  with a tabletop walkthrough (a paper exercise; no command is run).
- **Static analysis** (`tests/static-analysis/run_static_analysis.py`): PSScriptAnalyzer
  (on `corp-ws01`) and ShellCheck (on `soc-siem01`) over every script, with the results in
  `reports/validation-results/`. Neither found an error.
- **Python toolkit** `soclab` (`scripts/python/soclab/`): log parsing, hashing, indicator
  extraction, normalisation, enrichment, ATT&CK coverage, catalogue and report generation,
  correlation of endpoint and network alerts, and Sigma conversion.
- **PowerShell scripts** for the Windows endpoint (`scripts/powershell/`): logging set-up,
  health, posture and telemetry checks, test preparation and clean-up, event export.
- **Reports**: ATT&CK coverage and a Navigator layer, validation records, sample alerts and
  one investigation report (IR-2026-001, a simulation). The Milestone 1 telemetry report
  records the exact command that produced it and the digest of the deployed rules.
- **Documentation** (`architecture/`, `documentation/`) and project files (licence,
  contributing guide, security policy, editor settings).

### Fixed (found while the lab was tested)

- Rule 100301 (DET-016, member added to a privileged group) also fired when a member was
  *removed* (Event ID 4733), because Wazuh's built-in parent rules match both additions and
  removals. The rule now requires Event ID 4728, 4732 or 4756, and a replay case checks that a
  removal raises no DET-016 alert. Found by the investigation in IR-2026-001.
- The hunt and playbook search tools reported "0 matched" when only some index shards
  answered, for example just after the SIEM restarted. A partial answer is now reported as an
  incomplete result instead.
- The Sigma validation window for live cases was too wide and let events from a neighbouring
  case count; it now uses each case's measured window.
- The playbook search summary (`playbooks/run_queries.py`) had fixed links that broke when
  the summary was written outside `playbooks/`; the links now follow the file's location.

### Known limitations

- No domain controller: domain-only events (Kerberos, directory changes) are tested with
  synthetic events only.
- Profile B was built without its domain controller. Profile A (which needs the domain
  controller) and profile C are PLANNED, not built.
- Docker is not implemented.
- 30 of the 41 mapped Atomic Red Team tests are NOT RUN.
- The response steps of the playbooks are NOT TESTED; the playbook searches are tested.
- See the main [README](README.md#limitations) for the full list.
