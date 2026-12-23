# Incident response playbooks

A **playbook** is a written procedure that an analyst follows when a particular kind of alert
arrives: how to judge it quickly (triage), what evidence to keep, which searches to run, when
to escalate, and how to contain the attack, remove it and recover. This folder holds twelve
playbooks for the lab's detections, the common process they share, a report template, and
the investigation searches behind every playbook, with the results of their last run.

## Status

| Part | Status | Evidence |
|---|---|---|
| Investigation searches (50, in [`queries/`](queries/)) | TESTED | All 50 ran against the lab SIEM on 2026-12-22 between 06:37:12 and 06:37:33 UTC, over the window 2026-12-21 00:00 to 2026-12-22 06:37 UTC. Every search completed without a failed shard. Results: [`query-results.md`](query-results.md) and [`query-results.json`](query-results.json); each playbook's section 8 describes this run. All 50 ran again on 2026-12-22 between 14:37:18 and 14:37:38 UTC and completed: [`playbook-searches.md`](../reports/validation-results/playbook-searches.md). |
| Search runner ([`run_queries.py`](run_queries.py)) | TESTED | The run above, and the unit tests in [`tests/unit/test_playbooks.py`](../tests/unit/test_playbooks.py), which need no lab. |
| Playbook documents | Checked by unit tests | The same test file compares each playbook's detections, rules, statuses, ATT&CK techniques, severity table, searches, recorded results and links with the files they come from. |
| Response steps (containment, eradication, recovery) | NOT TESTED | Written from the lab's scripts and standard Windows and Linux commands; no response was rehearsed in the lab. Where a step uses a lab script, the playbook says whether that script was TESTED on a lab VM. |

Each playbook is therefore **PARTIALLY VALIDATED**: its searches are tested, its response
steps are not. The status of each detection a playbook covers comes from the
[detection matrix](../detections/detection-matrix.csv).

The results describe the lab's own data: the simulated attacks of the attack scenarios and
the live validation cases, the synthetic events of the detection replay, and the lab's own
administration. **None of it is a real compromise.** The playbooks say which is which.

## What is here

```text
playbooks/
├── README.md               this file
├── incident-response/      the common process and the incident report template
├── authentication/         PB-002, PB-003
├── endpoint/               PB-001, PB-005, PB-009, PB-011
├── privilege-escalation/   PB-004, PB-012
├── network/                PB-006, PB-007, PB-008, PB-010
├── queries/                the investigation searches, one JSON file per playbook
├── run_queries.py          runs the searches against the lab SIEM
├── query-results.json      the last recorded run (trimmed responses)
└── query-results.md        its summary, one table per playbook
```

Start with [`incident-response/incident-handling.md`](incident-response/incident-handling.md):
it explains the terms, the phases of incident handling, how to tell a lab simulation from a
real compromise, severity and priority, roles, and the order in which to collect evidence.
Write each case up with
[`incident-response/incident-report-template.md`](incident-response/incident-report-template.md).

## The playbooks

| Playbook | Detections | Searches | Parameters |
|---|---|---|---|
| [PB-001 Suspicious PowerShell](endpoint/PB-001-suspicious-powershell.md) | DET-005, DET-006, DET-054 | 4 | `host` |
| [PB-002 Brute Force and Password Spraying](authentication/PB-002-brute-force.md) | DET-004, DET-027, DET-039, DET-028 | 4 | `srcip` |
| [PB-003 Account Compromise](authentication/PB-003-account-compromise.md) | DET-028, DET-037, DET-038, DET-019, DET-029 | 4 | `user` |
| [PB-004 Privilege Escalation](privilege-escalation/PB-004-privilege-escalation.md) | DET-016, DET-018, DET-019, DET-042, DET-046 | 4 | `account` |
| [PB-005 Scheduled Task and Persistence](endpoint/PB-005-scheduled-task-persistence.md) | DET-011, DET-055, DET-012, DET-013, DET-014, DET-015, DET-043 | 4 | `host` |
| [PB-006 Lateral Movement](network/PB-006-lateral-movement.md) | DET-033, DET-034, DET-035, DET-036, DET-037, DET-038, DET-032 | 4 | `srcip` |
| [PB-007 Suspicious DNS](network/PB-007-suspicious-dns.md) | DET-047, DET-048 | 4 | `domain` |
| [PB-008 Command and Control](network/PB-008-command-and-control.md) | DET-049, DET-050, DET-056, DET-054, DET-002, DET-008 | 5 | `remote_ip` |
| [PB-009 Endpoint Malware](endpoint/PB-009-endpoint-malware.md) | DET-044, DET-056, DET-001, DET-040, DET-003, DET-007, DET-009, DET-010, DET-025, DET-026 | 4 | `sha256`, `host` |
| [PB-010 Data Exfiltration](network/PB-010-data-exfiltration.md) | DET-051, DET-052, DET-053 | 4 | `srcip` |
| [PB-011 Log and Defence Tampering](endpoint/PB-011-log-tampering.md) | DET-020, DET-021, DET-022, DET-023, DET-024, DET-045 | 5 | none (every search is lab-wide) |
| [PB-012 Suspicious Administrative Activity](privilege-escalation/PB-012-administrative-activity.md) | DET-017, DET-018, DET-030, DET-031, DET-041, DET-014 | 4 | `actor`, `actor_uid` |

A parameter names what is under investigation, for example the computer (`host`) or the
source address (`srcip`). Its default is a value that occurs in the lab data, so the
recorded run returns real results.

## How a playbook is organised

Each playbook starts with a table: its detections with their rules and statuses, the
ATT&CK techniques those detections cover, the platforms, the search file, the playbook's
status and the lab activity that appears in its results. Sixteen sections follow, always in
this order:

| Section | What it holds |
|---|---|
| 1. Alert description | what each detection looks for, and on which events |
| 2. Business impact | why the alert matters to the organisation |
| 3. Triage | the first questions, to decide quickly whether the alert needs work |
| 4. Severity | each rule's severity, and its priority on each kind of machine |
| 5. Checklist | the steps to tick off during a case |
| 6. Evidence | what to preserve first, and how; the command that runs the searches for a case |
| 7. Log sources | the logs the playbook needs, and whether the lab collects them |
| 8. Queries | each search, and what it found in the recorded run |
| 9. Decision points | questions with the next step for each answer |
| 10. False positives | harmless causes, including those seen in the lab data |
| 11. Escalation | when to hand the case to the next tier or the incident manager |
| 12. Containment | how to stop the damage spreading, always after the evidence is preserved |
| 13. Eradication | how to remove what the attacker left behind |
| 14. Recovery | how to return to normal service and watch for a return |
| 15. Closure criteria | what must be true before the case is closed |
| 16. Documentation template | the fields to fill in for the case record |

## Severity and priority

**Severity** follows the Wazuh rule level, as in the detection catalogue: 13 or more is
critical, 11 or 12 high, 7 to 10 medium, lower is low. **Priority** also weighs the machine:
the rule level is multiplied by the machine's criticality from
[`architecture/assets.yml`](../architecture/assets.yml) (a machine that is not listed counts
as 3). A score of 50 or more is P1, 30 or more P2, 15 or more P3, and anything lower P4. This
is the formula that `soclab enrich` applies to alerts. The response targets for each priority
are in [`incident-handling.md`](incident-response/incident-handling.md); they were set for
this lab and have not been measured.

## Running the searches

`run_queries.py` only reads from the SIEM. It sends each search through
[`scripts/bash/indexer-search.sh`](../scripts/bash/indexer-search.sh) on `soc-siem01`, over the
SSH connection of the lab tool `labctl`. Run it from the repository root on the computer that
manages the lab VMs, with the lab running. `--state-dir` is labctl's state folder, which holds
the lab's SSH key: keep that folder out of the repository.

```text
# list the searches and their parameters (no lab needed)
python playbooks/run_queries.py --list

# a case: one playbook, your own values and time window, your own output files
python playbooks/run_queries.py --state-dir <labctl state folder> --playbook PB-002 \
    --param srcip=10.10.20.5 --since 2026-12-22T05:00:00Z --until 2026-12-22T07:00:00Z \
    --results case-0001.json --markdown case-0001.md

# all searches, rewriting query-results.json and query-results.md
python playbooks/run_queries.py --state-dir <labctl state folder>

# rewrite query-results.md from the saved results without searching (after a wording change)
python playbooks/run_queries.py --render-only
```

- The runner adds the time window itself, as a filter on the event's `timestamp`. The
  default window starts at 2026-12-21T00:00:00Z, before the first lab event, and ends now.
  Times need a time zone, for example `Z` for UTC.
- A parameter value may not contain quotes, backslashes or line breaks.
- During an investigation, write to your own case files with `--results` and `--markdown`,
  as in the second example, so that the repository's results keep describing the
  documented run.
- Exit status: 0 when every selected search ran, 1 when a search failed (its error is
  recorded), 2 when the query files or the arguments are invalid or the lab cannot be
  reached.
- The Wazuh agent stores Windows paths with doubled backslashes (`C:\\Windows`), so the
  searches match Windows values with wildcards that contain no backslash, such as
  `*powershell.exe`.

## Adding or changing a search

The runner refuses a query file that breaks these rules:

- The file is named `PB-NNN-short-name.json`, with the same name as its playbook.
- It holds `playbook` (`PB-NNN`), `parameters` and a non-empty list of `queries`. Each
  parameter needs a text `default` and a `description`.
- Each query has an `id` (`PB-NNN-Q1`, `PB-NNN-Q2` and so on), a `title`, a `purpose`, an
  `index` (`wazuh-alerts-4.x-*` or `wazuh-archives-4.x-*`) and a `search`. The search may use
  only `query`, `aggs`, `size` (0 to 20), `sort`, `_source` and `track_total_hits`. It has no
  time filter, because the runner adds one.
- Every `{{name}}` in a search is a declared parameter.

After a change, run that playbook's searches again. Until then, `query-results.md` marks the
search "search changed since this run" and the unit tests fail.

## Tests

```text
python -m pytest tests/unit/test_playbooks.py
```

These tests need no lab. They check the runner (file checks, parameters, the time window,
the summary and its escaping of telemetry, the command line), and they check every playbook
against the files its statements come from:

- the 16 sections in order, and the header table;
- each detection's rules and status against the detection matrix;
- the ATT&CK techniques and platforms against those of the listed detections;
- each severity table against the rule levels, the asset list and the priority formula;
- the searches against the query file, and the recorded results against the current
  searches (a search changed since its run fails the test);
- the case search command, the evidence-first rule in containment, the report template;
- every relative link and heading anchor in this folder's documents.

## Limitations

- The searches were tested in a small lab, in one recorded run. The counts in the playbooks
  describe the lab's data only; they are not detection rates and say nothing about other
  networks.
- The response steps (sections 12 to 14) are written as tick-box checklists, each marked
  NOT TESTED (see the status above), and section 14 ends with a `### Tabletop walkthrough`:
  a paper exercise that reads the response against a worked example, with no command run.
- This repository configures no automated response (no Wazuh active response and no SOAR,
  security orchestration, automation and response, tool), so every response step is done by
  hand.
- The lab as built has three machines: `soc-siem01`, `corp-lnx01` and `corp-ws01`.
  `corp-dc01` and `corp-adm01` are planned machines in the asset list (see
  [`architecture/deployment-architecture.md`](../architecture/deployment-architecture.md)),
  so the playbooks' domain controller parts rest on the replay's synthetic events only.
- Zeek and Suricata see only the lab network. The VMs reach DNS and the internet through
  VirtualBox's NAT adapter, which the sensors do not see; PB-007 explains the effect on DNS.
