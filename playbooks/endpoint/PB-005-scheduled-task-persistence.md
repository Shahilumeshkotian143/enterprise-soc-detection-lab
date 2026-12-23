# PB-005 Scheduled Task and Persistence

| Field | Value |
|---|---|
| Playbook | PB-005 Scheduled Task and Persistence |
| Detections | DET-011 (rules 100201 and 100202; VALIDATED), DET-055 (rule 101006; VALIDATED), DET-012 (rule 100203; VALIDATED), DET-013 (rule 100204; PARTIALLY VALIDATED), DET-014 (rule 100205; VALIDATED), DET-015 (rule 100206; PARTIALLY VALIDATED), DET-043 (rules 100840 and 100841; VALIDATED) |
| ATT&CK | T1053.005 Scheduled Task/Job: Scheduled Task; T1547.001 Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder; T1543.003 Create or Modify System Process: Windows Service; T1546.003 Event Triggered Execution: Windows Management Instrumentation Event Subscription; T1053.003 Scheduled Task/Job: Cron; T1543.002 Create or Modify System Process: Systemd Service; T1098.004 Account Manipulation: SSH Authorized Keys |
| Platforms | Windows, Linux |
| Searches | [`PB-005-scheduled-task-persistence.json`](../queries/PB-005-scheduled-task-persistence.json), last run in [`query-results.md`](../query-results.md#pb-005) |
| Status | PARTIALLY VALIDATED: the four searches are TESTED (run against the lab SIEM on 2026-12-22, 06:37 UTC); the response steps are NOT TESTED |
| Lab activity in the results | LIVE-W03 (task `soclab-w03` that runs PowerShell, created, started once and deleted on corp-ws01), ATK-005 (a cron file and a systemd unit that only call `/bin/true`; the unit is never enabled), ATK-006 (a key added to root's `authorized_keys`; its private half is deleted at once), ATK-001 (`soclab-victim`'s key), and the replay cases of DET-011 to DET-015 and DET-055 |

Common process: [`incident-handling.md`](../incident-response/incident-handling.md).

## 1. Alert description

*Persistence* is how an attacker makes sure their code runs again after a reboot, a logoff
or a password change: a scheduled task, a service, an autorun registry value, a file in a
Startup folder, a WMI subscription, a cron job, a systemd unit or an extra SSH key.

- **DET-011** (rules 100201, 100202): a scheduled task that runs a shell, script host,
  `rundll32`, `regsvr32`, a program in a user-writable folder or an http(s) URL. Rule 100201
  reads the Command and Arguments of the task definition in Security 4698; rule 100202 reads
  `schtasks /create` command lines (Sysmon Event ID 1).
- **DET-055** (rule 101006): within 15 minutes of a DET-011 alert on the same computer, the
  Task Scheduler service (`svchost.exe -s Schedule`) starts a shell, a script host or a
  program in AppData, Temp or Public: the new task ran. The link is the computer only,
  because the process event does not name the task.
- **DET-012** (rule 100203): a Run, RunOnce, RunServices or Policies\Explorer\Run registry
  value pointing to the same kinds of program (Sysmon Event ID 13).
- **DET-013** (rule 100204): an executable, shortcut or script created in a Startup folder
  (Sysmon Event ID 11).
- **DET-014** (rule 100205): a new service (System 7045) whose program path contains
  PowerShell, `cmd /c` or `/k`, `%COMSPEC%`, a user-writable folder, `mshta`, `rundll32`,
  `regsvr32` or an `-enc` argument.
- **DET-015** (rule 100206): any WMI event filter, consumer or binding created (Sysmon Event
  IDs 19, 20, 21): code that runs when a chosen event happens.
- **DET-043** (rules 100840, 100841): on Linux, a write under `/etc/cron.d`, `/etc/crontab`,
  `/var/spool/cron/crontabs` or `/etc/systemd/system` (auditd), or a change to any
  `.ssh/authorized_keys` file (file integrity monitoring).

## 2. Business impact

Persistence turns a one-off intrusion into lasting access. As long as one mechanism
survives, the attacker returns after every clean-up, password reset or reboot, so the cost
of missing one is the whole incident again. Tasks and services usually run as SYSTEM or
root, with full control of the machine.

## 3. Triage

1. Read what will run: the task's command and arguments (`taskContentNew` in 4698), the
   service's `imagePath` (7045), the registry value, the file, the cron line or unit, or the
   key. Note the account it runs as and who created it (`subjectUserName`, or `auid` on
   Linux).
2. Check whether it already ran: DET-055 and PB-005-Q3 (what the Task Scheduler started).
3. Judge the program: a script interpreter, a program in a user folder, a URL or an encoded
   argument is suspicious; a signed program in `Program Files` from a known vendor usually
   is not. Get its SHA-256 and look for it elsewhere (PB-009-Q2).
4. Look for the other mechanisms on the same computer: attackers rarely use only one
   (PB-005-Q1 by computer; on lab VMs `Clear-LabTest.ps1 -WhatIf`, section 6).
5. Decide whether it is a simulation ([section 3 of incident-handling.md](../incident-response/incident-handling.md#3-simulation-or-real-compromise)):
   names starting with `soclab-`, lab markers in the command, recorded run times.

## 4. Severity

Generated from the rule levels in [`detections/wazuh/`](../../detections/wazuh/) and the
priority formula of `soclab enrich` (rule level x asset criticality):

| Rule | Detection | Platform | Level | Severity | Criticality 2 (corp-ws01) | Criticality 3 (corp-lnx01, unlisted machines) | Criticality 4 (corp-adm01) | Criticality 5 (corp-dc01, soc-siem01) |
|---|---|---|---|---|---|---|---|---|
| 100201 | DET-011 | Windows | 10 | medium | P3 (20) | P2 (30) | P2 (40) | P1 (50) |
| 100202 | DET-011 | Windows | 12 | high | P3 (24) | P2 (36) | P2 (48) | P1 (60) |
| 101006 | DET-055 | Windows | 13 | critical | P3 (26) | P2 (39) | P1 (52) | P1 (65) |
| 100203 | DET-012 | Windows | 12 | high | P3 (24) | P2 (36) | P2 (48) | P1 (60) |
| 100204 | DET-013 | Windows | 12 | high | P3 (24) | P2 (36) | P2 (48) | P1 (60) |
| 100205 | DET-014 | Windows | 12 | high | P3 (24) | P2 (36) | P2 (48) | P1 (60) |
| 100206 | DET-015 | Windows | 12 | high | P3 (24) | P2 (36) | P2 (48) | P1 (60) |
| 100840 | DET-043 | Linux | 10 | medium | P3 (20) | P2 (30) | P2 (40) | P1 (50) |
| 100841 | DET-043 | Linux | 12 | high | P3 (24) | P2 (36) | P2 (48) | P1 (60) |

Raise to P2 on a workstation when the mechanism already ran (DET-055, Q3), and to P1 when it
runs as SYSTEM or root and nobody can explain it, or when it appears on several computers.

## 5. Checklist

- [ ] What will run, as which account, created by whom and when (UTC)
- [ ] Whether it already ran (DET-055, PB-005-Q3)
- [ ] SHA-256 of the program or script, and where else it exists (PB-009-Q2)
- [ ] PB-005-Q1 to Q4 run for the computer and the case window
- [ ] Every other persistence mechanism on the computer listed
- [ ] Same mechanism searched on other computers (Q4 covers every Linux server)
- [ ] How the creator got access (PB-003, PB-004)
- [ ] Simulation check done and recorded
- [ ] Definition, program and logs preserved before anything is deleted

## 6. Evidence

1. The alerts as JSON, and the case searches:
   `python playbooks/run_queries.py --state-dir <dir> --playbook PB-005 --param host=<agent> --since <start> --until <end> --results case-PB-005.json --markdown case-PB-005.md`.
2. Windows, before deleting anything (NOT TESTED): the task definition
   `Export-ScheduledTask -TaskName <name> -TaskPath <path> > task-<case>.xml`; a service
   `sc.exe qc <name>`; a registry value `reg export <key> run-<case>.reg`; WMI subscriptions
   `Get-CimInstance -Namespace root/subscription -ClassName __EventFilter` (and
   `CommandLineEventConsumer`, `__FilterToConsumerBinding`); the program itself with
   `Get-FileHash -Algorithm SHA256`, copied to the evidence folder.
3. On lab VMs, every object added since the baseline:
   `.\Clear-LabTest.ps1 -WhatIf` (TESTED on corp-ws01: it compares local users,
   Administrators members, tasks, services, Run and RunOnce values, Startup files, WMI
   subscriptions and firewall rules with the baseline of `Initialize-LabTest.ps1`, changes
   nothing with `-WhatIf`, and marks new objects without the `soclab-` prefix "REVIEW").
4. Windows logs: `.\Export-LabEvents.ps1 -Hours 24 -Zip` (TESTED; its default channels
   include TaskScheduler/Operational, Sysmon, Security and System).
5. Linux (NOT TESTED): copies of the cron file, unit or `authorized_keys` with `sha256sum`,
   `systemctl cat <unit>`, `crontab -l -u <user>`, and the audit records
   `sudo ausearch -k soclab_cron --raw` and `sudo ausearch -k soclab_systemd --raw`.

## 7. Log sources

| Source | Event | What it gives | In the lab |
|---|---|---|---|
| Security | 4698, 4702, 4699 | task created, updated, deleted, with the definition and the account | Other Object Access Events, turned on by `Set-LabLogging.ps1` |
| Sysmon/Operational | Event ID 1 | `schtasks` command lines; what the Task Scheduler started | every process except three noisy ones |
| Sysmon/Operational | Event IDs 11, 13, 19-21 | Startup files, autorun values, WMI subscriptions | [`sysmonconfig-soclab.xml`](../../infrastructure/sysmon/sysmonconfig-soclab.xml): Startup folders and task files, Run and other autorun keys, every WMI event |
| System | 7045 | service installed, with its program path | written by Windows without any audit setting |
| Linux auditd | keys `soclab_cron`, `soclab_systemd` | who wrote to cron and systemd folders, with which program | [`50-soclab.rules`](../../infrastructure/linux/audit/50-soclab.rules) |
| Wazuh file integrity monitoring | syscheck | files added, changed or deleted, with hashes | real time for `/root/.ssh`, every `authorized_keys` under `/home`, `/etc/cron.d` and `/etc/systemd/system` ([Linux agent group](../../infrastructure/wazuh/agent-groups/linux/agent.conf)) |

## 8. Queries

All four searches ran on 2026-12-22 (06:37 UTC) over 2026-12-21 00:00 to 2026-12-22 06:37 UTC
with `host=corp-ws01` (Q2 and Q3; Q1 and Q4 cover every computer); the full results are in
[`query-results.md`](../query-results.md#pb-005).

- **PB-005-Q1** (alerts): persistence detections by computer and mechanism. Result: 99
  alerts (100201: 26, 100840: 20, 100841: 16, 101006: 9, 100203: 8, 100202: 6, and fewer for
  the rest) from soc-siem01 46 (replay), corp-lnx01 36 and corp-ws01 17. Linux files:
  `/etc/cron.d/soclab-atk005` 12 and `/etc/systemd/system/soclab-atk005.service` 8. On
  corp-ws01: 11 DET-011 alerts at 04:42 UTC for Windows' own `\SoftLanding\` tasks, 3 DET-055
  alerts at 04:46-04:47 that followed them, and LIVE-W03 at 05:19 (DET-011 twice and DET-055
  once); see section 10.
- **PB-005-Q2** (archives): tasks created, changed or deleted on the computer. Result: 28
  events by `socadmin` (18) and the computer account `CORP-WS01$` (10); 18 outside the
  Microsoft folder. Newest first: `\soclab-w03` created and deleted by `socadmin` (last at
  05:19:50 UTC), then the `\SoftLanding\` tasks of 04:42.
- **PB-005-Q3** (archives): programs the Task Scheduler started. Result: 47:
  `taskhostw.exe` 29 (`socadmin` 18, `SYSTEM` 11), `appidcertstorecheck.exe` 3,
  `MicrosoftEdgeUpdate.exe` 2, `cmd.exe` 2, `OneDriveLauncher.exe` 1 (in `socadmin`'s
  AppData) and others. Three were script interpreters: Windows' hotpatch monitor
  `cmd.exe /d /c C:\WINDOWS\system32\hpatchmonTask.cmd` (2) and LIVE-W03's
  `powershell.exe ... Write-Output soclab-w03` (1).
- **PB-005-Q4** (archives): Linux persistence changes on every server. Result: 88, all on
  corp-lnx01. File integrity monitoring: `/home/soclab-victim/.ssh/authorized_keys` 12
  (added, modified, deleted 4 times each: ATK-001), `/etc/cron.d/soclab-atk005` 8 (added and
  deleted 4 times each), the unit file 8 and `/root/.ssh/authorized_keys` 8 (ATK-006).
  auditd: the cron file written by `bash`, `chmod` and `rm` (4 each) and the unit by `bash`
  and `rm` (4 each): create, protect, remove.

## 9. Decision points

| Question | If yes | If no |
|---|---|---|
| Is the object a recorded lab test (`soclab-` name, marker check in the command, run time)? | Simulation: record the evidence, close (section 15) | Continue as real |
| Does it run a known vendor's signed program from `Program Files`, installed with the product? | Probably benign: confirm with the system owner | Continue |
| Did it already run (DET-055, Q3)? | The payload is active: PB-009 for what it ran, contain the computer | Remove it before it runs |
| Does it run as SYSTEM or root? | Full control: P1 | Continue |
| Is the same mechanism on other computers? | Scope widens: every computer is in the case | Single computer |
| Can the creator's access be explained? | Continue | Find how they got in: PB-003, PB-004 |

## 10. False positives

- **Windows' own tasks.** At 04:42 UTC on 2026-12-22 one logon on corp-ws01 raised 11
  DET-011 alerts for Windows' `\SoftLanding\` tasks, which run no program: rule 100201
  matched the Microsoft namespace URL that every task definition contains. The rule now reads
  only the Command and Arguments elements (tuning at 05:16 to 05:27 UTC, recorded in the
  detection's `tuning_history`, replay cases DET-011-N2 and DET-011-P3); since then only
  LIVE-W03 has raised it on corp-ws01.
- **Correlation armed by a false positive.** Those 11 alerts armed DET-055, which then
  matched Windows' hotpatch monitor (`hpatchmonTask.cmd`, twice) and `OneDriveLauncher.exe`
  from AppData. The hotpatch monitor's exact command line is now excluded; OneDrive stays in
  because its folder is user-writable (regression test DET-055-N2).
- **Software that installs persistence**: updaters, backup and monitoring agents (tasks,
  services, Run values, WMI subscriptions), chat and sync programs that start from AppData,
  installers that add Startup shortcuts, packages that add cron files or units.
- **Key rotation**: legitimate changes to `authorized_keys` (DET-043), recognisable by a
  change record and a known key comment.

## 11. Escalation

- Tier 1 to Tier 2: anything that runs as SYSTEM or root; anything that already ran; any
  WMI subscription; any unexplained `authorized_keys` change on a server.
- Tier 2 to the incident manager: persistence on several computers; on a server or
  administration workstation; or created by an account that was not expected to.
- Tell the system owner before removing services or tasks their software may need.

## 12. Containment

Preserve evidence first (section 6). Then work down this checklist. **Every step is NOT
TESTED in the lab**: written from the lab's scripts and standard commands, not rehearsed as
a response. Record the time and who approved each (section 16).

- [ ] **Stop it running again without deleting it yet**:
  `Disable-ScheduledTask -TaskName <name>`; `Stop-Service <name>` and
  `Set-Service <name> -StartupType Disabled`; `sudo systemctl disable --now <unit>`; comment
  out the cron line.
- [ ] **Stop what it started**, if still running (PB-009 section 12).
- [ ] **Remove an unexplained key** from `authorized_keys` (after copying the file): it gives
  access without any password.
- [ ] **If it already ran a payload, isolate the computer**:
  `VBoxManage controlvm <vm> setlinkstate2 off` (lab network).

## 13. Eradication

**NOT TESTED** (as section 12). Work down the checklist once the evidence is stored:

- [ ] **Delete the mechanism and its program**:
  `Unregister-ScheduledTask -TaskName <name> -Confirm:$false`; `sc.exe delete <name>`;
  `Remove-ItemProperty -Path <run key> -Name <value>`; `Remove-CimInstance` for the WMI
  filter, consumer and binding; the cron file or unit file, then
  `sudo systemctl daemon-reload`.
- [ ] **Look for the same mechanism on every computer** (Q4 already covers every Linux
  server; on Windows run Q2 for each).
- [ ] **For lab tests**: LIVE-W03 deletes its own task;
  `sudo ./atk-005-scheduled-persistence.sh cleanup --yes` (removes the cron and unit files,
  reloads systemd) and `sudo ./atk-006-authorized-keys.sh cleanup --yes` (removes the key
  line by its marker); `Clear-LabTest.ps1` removes `soclab-` objects that were not in the
  baseline. All were used in the lab runs.

## 14. Recovery

**NOT TESTED** (as section 12). Work down the checklist, then walk the case through the
tabletop below before closing:

- [ ] **Compare the computer with its baseline again** (`Clear-LabTest.ps1 -WhatIf` on lab
  VMs): no new object may remain unexplained.
- [ ] **Watch for persistence that returns**: re-run PB-005-Q1 to Q3 with `--since` set to the
  end of eradication, and again after the next reboot: persistence that comes back was not
  the only one.

### Tabletop walkthrough (NOT TESTED)

A paper exercise: the team reads the response aloud against a worked example and confirms
each step is possible and in the right order. **No command is run.** Suggested scenario,
based on the lab's LIVE-W03 run:

1. **Trigger.** A DET-011 alert (rules 100201, 100202) fires on `corp-ws01` for a scheduled
   task that runs a script host from a user-writable folder, and within 15 minutes a DET-055
   alert (rule 101006) correlates it on the same computer.
2. **Triage (section 3).** Read the task's command and arguments (Q1, Q2) and who created it.
   Check the simulation markers (section 10): the lab's LIVE-W03 creates and deletes its own
   `\soclab-w03` task; decide whether this is that run or a real task.
3. **Severity (section 4).** Persistence on a criticality-3 endpoint; raise the priority if
   the task runs a downloader or points outside.
4. **Containment (section 12).** Disable the task without deleting it, stop anything it
   started, and isolate the computer if a payload already ran.
5. **Eradication (section 13).** Delete the task and its program once preserved, and run Q2
   on the other Windows hosts and Q4 on the Linux hosts to find the same mechanism elsewhere.
6. **Recovery (section 14).** Re-baseline with `Clear-LabTest.ps1 -WhatIf`; re-run Q1-Q3 after
   the next reboot to be sure nothing returns.
7. **Closure (section 15).** Record the mechanism, the classification and the evidence in the
   template (section 16).

Decision points to rehearse: disabling before deleting, so the mechanism is preserved; how
far to hunt for the same persistence on other hosts; telling a LIVE lab task from a real one.

## 15. Closure criteria

- Every new task, service, autorun value, Startup file, WMI subscription, cron file, unit
  and key in the window is explained or removed.
- What the mechanism ran is investigated (PB-009) and the creator's access explained.
- Nothing came back after a reboot.
- Evidence stored with hashes; report written.

## 16. Documentation template

```text
Case:                      PB-005 / <case number>
Alert(s):                  <rule, DET, time UTC, alert id>
Computer:                  <agent name>
Mechanism:                 <task / service / Run value / Startup file / WMI / cron / unit / key>
What it runs:              <command, arguments, account it runs as>
Program SHA-256:           <hash, where else found>
Created by / when:         <account, time UTC>
Already ran:               <yes (time, process) / no>
Other mechanisms found:    <list>
Simulation check:          <LIVE or ATK case and run time / replay case / none found>
Classification:            simulation | benign true positive | false positive | true positive
Priority:                  <computed> -> <final, reason>
Evidence:                  <file, SHA-256, stored at>
Actions:                   <time UTC, action, by, approved by>
Closure:                   <criteria met, date, by>
```
