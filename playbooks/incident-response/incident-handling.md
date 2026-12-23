# Incident handling in the lab

This is the common process behind the twelve playbooks in this folder's parent. A playbook
says what to look at for one kind of alert; this document says how every investigation is
run: how to decide whether activity is a lab simulation, how urgent it is, who is told, how
evidence is kept and when a case is closed.

**Status.** The investigation searches of every playbook have been run against the lab SIEM
(see [`../query-results.md`](../query-results.md)). The response process described here
(escalation, containment, eradication, recovery) is **NOT TESTED**: no incident has been
worked end to end in the lab. Steps that reuse a command the lab has already run (a
scenario's clean-up, a tested PowerShell script) say so.

## 1. Terms

| Term | Meaning here |
|---|---|
| Event | One log record: a Windows event, a Linux log line, a Zeek or Suricata record. Wazuh keeps every event it receives in the `wazuh-archives-4.x-*` indices. |
| Alert | An event that matched a Wazuh rule at or above the alert level; kept in `wazuh-alerts-4.x-*`. The lab's own rules are DET-001 to DET-056 in [`../../detections/`](../../detections/). |
| Incident | Activity that harms, or could harm, the confidentiality, integrity or availability of a system or its data. One incident usually raises many alerts. |
| Triage | The first, quick look that decides whether an alert needs an investigation, and how urgently. |
| True positive | The alert describes what really happened, and it is malicious (or, in the lab, a simulation of something malicious). |
| False positive | The rule matched activity that is not what it looks for, for example a Windows task that runs no program. |
| Benign true positive | The rule matched exactly what it looks for, but the activity was authorised, for example an administrator creating an account. |
| Containment | Stopping the harm from spreading while keeping the evidence: isolating a machine, disabling an account, blocking an address. |
| Eradication | Removing what the attacker left: accounts, tasks, keys, files, services. |
| Recovery | Returning the systems to normal operation and checking that they stay clean. |
| Indicator (IOC) | A value that identifies malicious activity: an address, a domain, a file hash. |
| Chain of custody | The record of who collected each piece of evidence, when, from where, and every hand it passed through, so that its integrity can be shown later. |

## 2. The process

The phases follow the incident response life cycle in NIST Special Publication 800-61
Revision 2: preparation; detection and analysis; containment, eradication and recovery;
post-incident activity. In the lab:

1. **Preparation.** The detections, the searches in [`../queries/`](../queries/), the
   lab's scripts and this document. Know where the evidence is before it is needed.
2. **Detection and analysis.** An alert arrives. Run the playbook's triage, decide whether it
   is a simulation (section 3), set the priority (section 4), and run the playbook's
   searches with the case's own parameters and time window.
3. **Containment, eradication and recovery.** Preserve evidence first (section 6), then act,
   in the order the playbook gives.
4. **Post-incident activity.** Write the report
   ([`incident-report-template.md`](incident-report-template.md)), feed what was learnt back
   into the detections (a `tuning_history` entry in the detection's metadata, as was done
   for DET-011, DET-019 and DET-055), and close the case (section 8).

**Preserve evidence before destructive remediation.** Deleting an account, a task or a
file, restarting a service or rebuilding a machine destroys the traces that explain what
happened. Every playbook therefore collects evidence before its containment and eradication
steps, and asks for confirmation before anything that cannot be undone.

## 3. Simulation or real compromise?

Everything in this lab is a simulation, and no step of any playbook should be run against
a machine outside it. The question still matters, because a responder must never assume
that activity is a test without checking. Work through these in order:

1. **Synthetic replay events.** The detection replay injects Windows events on the manager,
   so their alerts carry the agent name `soc-siem01`. The manager runs Ubuntu and has no
   Windows event log, so *a Windows event (fields `data.win.*`) from agent `soc-siem01` is
   always synthetic*. They also use computer names such as `h-det016p3.corp.soclab.internal`,
   accounts such as `u-det027p` and addresses in 10.66.0.0/16.
2. **Live scenarios.** The scenario scripts in
   [`../../attack-simulation/test-scenarios/`](../../attack-simulation/test-scenarios/) run
   only on a machine that carries the lab marker (`/etc/soclab-lab-host` on Linux,
   `C:\ProgramData\soclab\lab-host` on Windows). They leave recognisable names: accounts
   and files beginning with `soclab-` (for example `soclab-persist`, `soclab-victim`,
   `/tmp/soclab-atk003/`, `/etc/cron.d/soclab-atk005`, the Windows task `\soclab-w03`), the
   simulated outside server 203.0.113.50 (an address reserved for documentation by
   RFC 5737), names under `.test` (a top-level domain reserved for testing by RFC 2606) and
   the harmless EICAR antivirus test file.
3. **Recorded run times.** Each live test case records when it ran (`measured_utc` and
   `ended_utc` in [`../../reports/validation-results/`](../../reports/validation-results/)).
   Activity of the right kind inside a recorded run window is the simulation.
4. **Anything else is treated as real** until it is explained: stop, preserve evidence,
   raise the priority (section 4) and escalate (section 5). A name that merely looks like a
   lab name is not proof; an attacker can choose any name.

## 4. Severity and priority

*Severity* describes the rule: Wazuh rule level 13 or more is critical, 11 to 12 high, 7 to
10 medium, below 7 low (the same mapping as the detection catalogue).

*Priority* describes the case. `soclab enrich` scores every alert as rule level multiplied by
the criticality of the machine it is about (1 to 5, from
[`../../architecture/assets.yml`](../../architecture/assets.yml); a machine that is not listed
counts as 3):

| Score | Priority | Start working on it (target set for this lab, not measured) |
|---|---|---|
| 50 or more | P1 | at once; tell the incident manager |
| 30 to 49 | P2 | within 1 hour |
| 15 to 29 | P3 | within 1 working day |
| below 15 | P4 | at the next weekly review |

The machine is the agent that reported the alert. For network sensor alerts it is the lab
machine whose address appears in the alert (source first, then destination), not the sensor
that saw the traffic. For correlation alerts (DET-056) it is the machine the alert names in
`data.asset`, not the manager that raised it.

The score is a starting point, not a verdict. The highest level of any lab rule is 14, so on
a workstation (criticality 2) no single alert scores above 28: everything there starts as P3
or P4. **Raise the priority by hand** (at least to P2, usually to P1) when the investigation
shows any of these:

- the activity cannot be traced to a simulation (section 3);
- an administrator or service account is involved;
- more than one machine is affected;
- logging, auditing or security tools were tampered with;
- data left the network, or credentials may have been exposed;
- a domain controller or the SIEM itself is involved;
- the activity continues after containment.

## 5. Escalation and roles

In a real security operations centre these are different people; in the lab one person
plays every role, and the case record should still show which role made each decision.

| Role | Does | Is brought in |
|---|---|---|
| Tier 1 analyst | triage, first searches, case record | for every alert |
| Tier 2 analyst (incident handler) | full investigation, containment decisions within the playbook | P1 and P2 at once; P3 when triage cannot close it |
| Incident manager | coordination, approval of disruptive steps (isolating a server, disabling an administrator), communication | every P1; any containment that stops a business service |
| System owner | confirms whether activity was authorised, agrees maintenance windows | the `owner` in `assets.yml` (security operations, infrastructure, application team, employee) |
| Legal and data protection | duties to report, personal data | whenever personal data may have left the organisation |

Escalate rather than wait: a wrong escalation costs minutes, a missed one can cost the
organisation.

## 6. Evidence

Collect the most volatile evidence first. RFC 3227 (Guidelines for Evidence Collection and
Archiving) orders it from memory and running processes, through temporary files and disk,
to remote logs and archives. In the lab:

| Order | Evidence | How in this lab | Status |
|---|---|---|---|
| 1 | Running processes, network connections, logged-on users | Windows: `Get-CimInstance Win32_Process`, `Get-NetTCPConnection`, `quser`. Linux: `ps -ef --forest`, `ss -tnp`, `who`. Redirect the output to a file and hash it. | NOT TESTED |
| 2 | The whole machine, memory included | A live VirtualBox snapshot keeps memory and disk as they were: `VBoxManage snapshot <vm> take ir-<case> --live` | NOT TESTED |
| 3 | The machine's own logs | Windows: [`Export-LabEvents.ps1`](../../scripts/powershell/Export-LabEvents.ps1) copies the event logs of the last hours with a SHA-256 for each file (tested on corp-ws01). Linux: `journalctl --since "<UTC time>" -o export > case.journal`, `ausearch --start <date> <time> --raw > case.audit`, then `sha256sum`. | Windows script TESTED; Linux commands NOT TESTED |
| 4 | The SIEM's copy of events and alerts | `playbooks/run_queries.py --playbook PB-NNN --param ... --since ... --until ... --results case.json --markdown case.md` (read-only searches, run during every documented run) | TESTED |

Rules for every item:

- Record the time in UTC, the machine, the command and who ran it.
- Hash every file with SHA-256 when it is created and again when it is used.
- Store evidence outside the affected machine (the lab host, not the VM), read-only once
  written, and never inside the repository: it may contain real paths, names or secrets.
- Work on copies, never on the original.
- The SIEM keeps everything it has indexed: no retention policy deletes indices yet
  (PLANNED, see [`../../architecture/deployment-architecture.md`](../../architecture/deployment-architecture.md)),
  so alerts and archives survive until someone removes them. Do not restart, clean or
  rebuild `soc-siem01` during a case.

## 7. Documentation

Open a case record as soon as an alert is accepted for investigation, and keep a timeline in
UTC: when the activity happened, when it was detected, when each decision and action was
taken. Each playbook ends with a short template of what to record for that kind of alert;
the full report uses [`incident-report-template.md`](incident-report-template.md).

## 8. Closing a case

A case is closed only when all of these hold, in addition to the playbook's own criteria:

- the classification is recorded (simulation or real; true positive, benign true positive
  or false positive) with the evidence behind it;
- the scope is known: every affected machine, account and address, and the searches that
  show nothing else was touched;
- for real activity, containment, eradication and recovery are complete and the follow-up
  searches stay clean for an agreed period;
- evidence is stored with its hashes and chain of custody;
- detection improvements (tuning, new rules, new searches) are recorded or planned;
- the report is written and the system owner has agreed to the closure.
