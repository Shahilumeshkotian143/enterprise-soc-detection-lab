# PB-011 Log and Defence Tampering

| Field | Value |
|---|---|
| Playbook | PB-011 Log and Defence Tampering |
| Detections | DET-020 (rule 100401; PARTIALLY VALIDATED), DET-021 (rules 100402 and 100403; VALIDATED), DET-022 (rules 100404, 100405 and 100406; PARTIALLY VALIDATED), DET-023 (rule 100407; PARTIALLY VALIDATED), DET-024 (rules 100408 and 100409; PARTIALLY VALIDATED), DET-045 (rules 100860, 100861 and 100862; VALIDATED) |
| ATT&CK | T1685.005 Disable or Modify Tools: Clear Windows Event Logs; T1685.001 Disable or Modify Tools: Disable or Modify Windows Event Log; T1685 Disable or Modify Tools; T1686.003 Disable or Modify System Firewall: Windows Host Firewall; T1685.004 Disable or Modify Tools: Disable or Modify Linux Audit System Log; T1685.006 Disable or Modify Tools: Clear Linux or Mac System Logs |
| Platforms | Windows, Linux |
| Searches | [`PB-011-log-tampering.json`](../queries/PB-011-log-tampering.json), last run in [`query-results.md`](../query-results.md#pb-011) |
| Status | PARTIALLY VALIDATED: the five searches are TESTED (run against the lab SIEM on 2026-12-22, 06:37 UTC); the response steps are NOT TESTED |
| Lab activity in the results | ATK-008 (on corp-lnx01: stops rsyslog, truncates a test log, removes the audit rules; its cleanup restores them), the lab's evidence export on corp-ws01, the VMs' saved states, and the replay cases of DET-020 to DET-024 |

Common process: [`incident-handling.md`](../incident-response/incident-handling.md).

## 1. Alert description

Attackers blind the defenders before, during or after an attack: they clear logs, change
what is audited, stop monitoring tools, or switch off the antivirus and the firewall.
(ATT&CK 20 files these techniques under the tactic *Defense Impairment*.) Any of these is
serious even when nothing else is visible, because it may be *why* nothing else is visible.

- **DET-020** (rule 100401): the Security log was cleared (Event ID 1102, written by Windows
  whatever the audit settings).
- **DET-021** (rules 100402, 100403): the audit policy changed (4719), or `auditpol` or
  `wevtutil` used to clear, remove or disable logging (`/clear`, `/remove`, `cl`,
  `clear-log`, `sl ... /e:false`, `/success:disable`, `/failure:disable`).
- **DET-022** (rules 100404 to 100406): Microsoft Defender weakened: real-time protection
  disabled (5001), an exclusion added for a path, process or extension (5007), or a
  `Set-MpPreference` / `Add-MpPreference` command line that does either.
- **DET-023** (rule 100407): the Windows Firewall switched off (`netsh advfirewall set ...
  state off`, `netsh firewall set opmode disable`, `Set-NetFirewallProfile -Enabled False`).
- **DET-024** (rules 100408, 100409): Sysmon stopped (Event ID 4 with state Stopped) or
  reconfigured (Event ID 16).
- **DET-045** (rules 100860 to 100862): on Linux, `auditctl` removing rules or disabling
  auditing (`-D`, `-d`, `-W`, `-e 0`); `systemctl` stopping, disabling, masking or killing
  auditd, rsyslog, journald or the Wazuh agent; or `rm`, `truncate` or `shred` of a file
  under `/var/log`.

PB-011-Q4 and Q5 also look for agents that went quiet, which tampering can cause.

## 2. Business impact

Every other playbook depends on the logs. Tampering means the organisation may not be able
to say what happened, which turns a contained incident into an unknown one: the worst case
must then be assumed (for example, for data protection reporting). Weakened antivirus or
firewall settings also leave the computer open to the next stage of the attack.

## 3. Triage

1. Read the alert: what was changed (log, policy, tool), on which computer, by which account
   and program, at what time (UTC).
2. Check for a change record: planned maintenance, a Sysmon upgrade, a Group Policy refresh.
3. Find what the logs still show (PB-011-Q2, Q3): events from just before the change are
   usually already in the SIEM, because the agent forwards events as they are written. This
   is why a central SIEM matters.
4. Look for silence (PB-011-Q4, Q5): an agent that stopped or an hour with no events from a
   computer that normally reports.
5. Ask what the attacker wanted to hide: search the computer's other alerts in the hour before
   the tampering (every other playbook's Q1).
6. Decide whether it is a simulation ([section 3 of incident-handling.md](../incident-response/incident-handling.md#3-simulation-or-real-compromise)):
   ATK-008's test log is `/var/log/soclab-atk008.log`; the replay's computers are `h-<case>`.

## 4. Severity

Generated from the rule levels in [`detections/wazuh/`](../../detections/wazuh/) and the
priority formula of `soclab enrich` (rule level x asset criticality):

| Rule | Detection | Platform | Level | Severity | Criticality 2 (corp-ws01) | Criticality 3 (corp-lnx01, unlisted machines) | Criticality 4 (corp-adm01) | Criticality 5 (corp-dc01, soc-siem01) |
|---|---|---|---|---|---|---|---|---|
| 100401 | DET-020 | Windows | 14 | critical | P3 (28) | P2 (42) | P1 (56) | P1 (70) |
| 100402 | DET-021 | Windows | 12 | high | P3 (24) | P2 (36) | P2 (48) | P1 (60) |
| 100403 | DET-021 | Windows | 12 | high | P3 (24) | P2 (36) | P2 (48) | P1 (60) |
| 100404 | DET-022 | Windows | 12 | high | P3 (24) | P2 (36) | P2 (48) | P1 (60) |
| 100405 | DET-022 | Windows | 12 | high | P3 (24) | P2 (36) | P2 (48) | P1 (60) |
| 100406 | DET-022 | Windows | 12 | high | P3 (24) | P2 (36) | P2 (48) | P1 (60) |
| 100407 | DET-023 | Windows | 12 | high | P3 (24) | P2 (36) | P2 (48) | P1 (60) |
| 100408 | DET-024 | Windows | 12 | high | P3 (24) | P2 (36) | P2 (48) | P1 (60) |
| 100409 | DET-024 | Windows | 10 | medium | P3 (20) | P2 (30) | P2 (40) | P1 (50) |
| 100860 | DET-045 | Linux | 13 | critical | P3 (26) | P2 (39) | P1 (52) | P1 (65) |
| 100861 | DET-045 | Linux | 13 | critical | P3 (26) | P2 (39) | P1 (52) | P1 (65) |
| 100862 | DET-045 | Linux | 13 | critical | P3 (26) | P2 (39) | P1 (52) | P1 (65) |

Unexplained tampering is at least P2 on any computer, and P1 on the SIEM, a domain controller
or a server, or when other alerts from the same computer precede it.

## 5. Checklist

- [ ] What was changed, on which computer, by which account and program, time (UTC)
- [ ] Change record checked
- [ ] PB-011-Q1 to Q5 run for the case window
- [ ] Events from before the change found in the SIEM
- [ ] Gaps in the computer's events listed (Q5) and explained
- [ ] Other alerts from the computer in the hour before reviewed
- [ ] Logging, auditing and protection restored and checked
- [ ] Simulation check done and recorded
- [ ] Priority set, escalated if needed

## 6. Evidence

The SIEM already holds what was forwarded before the tampering; collect it first, because
the computer's own copies may be gone.

1. The alerts as JSON, and the case searches:
   `python playbooks/run_queries.py --state-dir <dir> --playbook PB-011 --since <start> --until <end> --results case-PB-011.json --markdown case-PB-011.md`.
2. What the computer still holds: on Windows `.\Export-LabEvents.ps1 -Hours 24 -Zip` (TESTED
   on corp-ws01; a channel that is missing or disabled is recorded in the manifest with the
   reason); on Linux (NOT TESTED) `sudo auditctl -l` (the rules loaded now),
   `sudo auditctl -s` (whether auditing is enabled), `systemctl status auditd rsyslog
   wazuh-agent`, and copies of `/var/log/` files with `sha256sum`.
3. The configuration as it is now, before restoring it (NOT TESTED): `auditpol /backup
   /file:<file>.csv`; `Get-MpPreference`; `Get-NetFirewallProfile`; `Sysmon64.exe -c` (prints
   the configuration in use).
4. Never restore first and look afterwards: restoring overwrites the evidence of what was
   changed.

## 7. Log sources

| Source | Event | What it gives | In the lab |
|---|---|---|---|
| Security | 1102, 1100, 4719 | log cleared, event logging stopped, audit policy changed | 1102 always; 4719 through Audit Policy Change, turned on by `Set-LabLogging.ps1` |
| System | 104 | another log cleared | always written |
| Sysmon/Operational | Event IDs 4, 16, 1 | Sysmon state and configuration; `auditpol`, `wevtutil`, `netsh`, `Set-MpPreference` command lines | lab configuration |
| Defender/Operational | 5001, 5007 | real-time protection off, settings and exclusions changed | always written by Defender |
| Linux auditd | key `soclab_exec`; keys `soclab_audit_config`, `soclab_agent_config` | commands of login users; writes to `/etc/audit/` and `/var/ossec/etc/`, and audit rules added or removed (`CONFIG_CHANGE`) | [`50-soclab.rules`](../../infrastructure/linux/audit/50-soclab.rules) |
| Wazuh manager | rules 504, 505, 506 | agent disconnected, removed, stopped | built-in Wazuh rules |
| Wazuh archives | every event | events per agent per hour (gaps) | the archives keep every event |

## 8. Queries

All five searches ran on 2026-12-22 (06:37 UTC) over 2026-12-21 00:00 to 2026-12-22 06:37 UTC.
They take no parameter: tampering on one computer is a reason to check all of them. The full
results are in [`query-results.md`](../query-results.md#pb-011).

- **PB-011-Q1** (alerts): tampering detections by computer. Result: 63 alerts. On corp-lnx01,
  16 from ATK-008: `auditctl` 4, `systemctl` 4, `truncate` 4 and `rm` 4 (rule 100862 8 for the
  last two). The 47 Windows alerts were the replay's, on nine `h-det020p` to `h-det024p2`
  computers.
- **PB-011-Q2** (archives): Windows log, audit, Sysmon and Defender changes. Result: 66. All
  synthetic except 12 Sysmon Event ID 1 records on corp-ws01: `wevtutil epl` exporting 12
  channels into `C:\ProgramData\soclab\evidence\CORP-WS01-20261222T051156Z`, the test of
  `Export-LabEvents.ps1`. Exporting is reading, and DET-021 rightly ignored it. The 1102
  records were 6 but DET-020 alerts only 4: the two earliest (2026-12-21 11:55 and 12:06 UTC)
  were recorded under Wazuh's built-in rule 63103 instead; every 1102 since 12:18 UTC that day
  raised DET-020. This is why the archives are searched as well as the alerts.
- **PB-011-Q3** (archives): Linux commands that touch auditing, logging or the agent. Result:
  50 on corp-lnx01: `systemctl` 14 (`stop` 4 and `start` 4 of rsyslog by ATK-008 and its
  cleanup, `is-active` checks 6), `auditctl` 8 (`-D` 4, `-l` 4: the cleanup counts the
  reloaded rules), `journalctl` 4 (reading), `rm` 4, `truncate` 4; and 16 `CONFIG_CHANGE`
  records under the two configuration keys: 8 `remove_rule` (one per watched key per
  `auditctl -D`) and 8 `add_rule` (the cleanup's `augenrules --load`).
- **PB-011-Q4** (alerts): agents that stopped, disconnected or were removed. Result: 3:
  corp-lnx01 disconnected (rule 504) at 01:05:54 and 06:31:22 UTC on 2026-12-22, and corp-ws01
  stopped (rule 506) at 04:42:36 UTC, a minute before its agent was recorded as active
  (04:43:28 UTC) during the VM's setup.
- **PB-011-Q5** (archives): events per agent per hour. Result: 57,178: soc-siem01 30,186,
  corp-lnx01 20,693, corp-ws01 6,299 (its first events are in the 04:00 UTC hour on
  2026-12-22, when its Wazuh agent was installed; the agent connected at 04:42:16).
  corp-lnx01 sent 1 event between 01:00 and 02:00 and none from 02:00 to 05:00 UTC: the VM was
  in saved state, as the lab's rules require when it is not needed, which the 504 alert at
  01:05:54 confirms. A gap like this on a real server would need the same explanation.

## 9. Decision points

| Question | If yes | If no |
|---|---|---|
| Is the change a recorded lab test or a planned change (ATK-008, ATK-020 = LIVE-W07 and LIVE-W10, replay, change record)? | Record the evidence and the reference; close (section 15) | Continue as real |
| Is logging still off or reduced now? | Restore it at once after the evidence is taken (section 13) | Continue |
| Were there other alerts from the computer before the tampering? | The tampering hides an attack: work that case too, P1 | Continue |
| Is there a gap in the computer's events (Q5) with no explanation? | Assume activity in the gap: look at network data (Zeek) for that time | Continue |
| Was the change made by an account that should not make it? | PB-003 and PB-004 for the account | Continue |
| Was the SIEM or an agent configuration touched (`soclab_agent_config`)? | P1: the monitoring itself is compromised | Continue |

## 10. False positives

- **Planned changes**: Group Policy refreshes and hardening (4719), Sysmon upgrades and
  configuration changes (DET-024), exclusions for databases, build tools or other security
  products (DET-022), firewall troubleshooting (DET-023), log maintenance during builds
  (DET-020), manual log clean-up by administrators (DET-045).
- **Clean-ups that look like attacks**: ATK-008's own cleanup deletes its test log under
  `/var/log`, so 4 of the 8 alerts of rule 100862 came from restoring the lab, not from
  tampering. DET-045 cannot tell the difference; the account, the time and the change record
  can.
- **Restarts**: restarting rsyslog or the agent does not match DET-045 (stop does).
- **Saved or shut-down lab VMs** raise rule 504 and leave gaps in Q5.

## 11. Escalation

- Tier 1 to Tier 2: every DET-020, DET-024 and DET-045 that is not a recorded test; any
  agent silence that cannot be explained.
- Tier 2 to the incident manager: tampering with other alerts before it; tampering on the
  SIEM, a server or a domain controller; logs that cannot be recovered (the reporting decision
  may have to assume the worst case).

## 12. Containment

Preserve evidence first (section 6). Then work down this checklist. **Every step is NOT
TESTED in the lab**: written from the lab's scripts and standard commands, not rehearsed as
a response. Record the time and who approved each (section 16).

- [ ] **Isolate the computer** if other alerts precede the tampering:
  `VBoxManage controlvm <vm> setlinkstate2 off`. Keep its NAT adapter only if the agent must
  keep reporting through it; in this lab the agent uses the lab network, so isolation also
  stops forwarding.
- [ ] **Disable the account** that made the change (PB-003 section 12).
- [ ] **Protect the SIEM**: check that its own logging and the agent configuration
  (`/var/ossec/etc/`) are unchanged.

## 13. Eradication

**NOT TESTED** (as section 12). Restore each setting, then check that it works:

- [ ] **Windows audit policy**: `auditpol /restore /file:<backup>.csv` (the backup that
  `Set-LabLogging.ps1` saves before changing anything), or run `Set-LabLogging.ps1` again
  (TESTED on corp-ws01; it reads every setting back and fails if one did not take effect).
- [ ] **Defender**: remove the exclusion (`Remove-MpPreference -ExclusionPath <path>`) and
  turn real-time protection back on (`Set-MpPreference -DisableRealtimeMonitoring $false`).
- [ ] **Firewall**: `Set-NetFirewallProfile -Enabled True`.
- [ ] **Sysmon**: `Sysmon64.exe -c sysmonconfig-soclab.xml` (configuration), or start the
  `Sysmon64` service.
- [ ] **Linux**: `sudo augenrules --load` (audit rules), `sudo systemctl start rsyslog` (or
  the stopped service), then `sudo auditctl -l | wc -l` to confirm the rules are back. These
  are the commands of ATK-008's cleanup: `sudo ./atk-008-logging-tamper.sh cleanup --yes`,
  used in the lab runs.

## 14. Recovery

**NOT TESTED** (as section 12). Work down the checklist, then walk the case through the
tabletop below before closing:

- [ ] **Confirm that events flow again**: on Windows `Test-LabTelemetry.ps1 -GenerateTestEvent`
  (TESTED on corp-ws01); for every computer, re-run PB-011-Q5 with `--since` set to the
  restoration time and check each agent's hourly count.
- [ ] **Keep watching** the computer for the activity the tampering may have hidden.

### Tabletop walkthrough (NOT TESTED)

A paper exercise: the team reads the response aloud against a worked example and confirms
each step is possible and in the right order. **No command is run.** Suggested scenario,
based on the lab's ATK-008 run (the Linux logging tamper; the Windows Security-log clear,
DET-020, is deliberately left unrun):

1. **Trigger.** A DET-021 alert (rules 100402, 100403) fires on `corp-lnx01`: audit rules
   were removed. A DET-020 alert (rule 100401) would be the Windows equivalent: the Security
   log cleared (Event ID 1102).
2. **Triage (section 3).** Confirm what changed and who changed it (Q1-Q4), and look for the
   activity it may hide in the window before it. Check the simulation markers (section 10):
   ATK-008 removes the audit rules and stops rsyslog on corp-lnx01; decide whether this is
   that run or real.
3. **Severity (section 4).** Defence tampering is serious even alone, because it may be *why*
   nothing else is visible; raise the priority and widen the search around the gap.
4. **Containment (section 12).** Isolate the host if other alerts precede the tampering,
   disable the account that made the change, and confirm the SIEM's own logging is intact.
5. **Eradication (section 13).** Restore each setting from the checklist and verify it took
   effect (re-run `Set-LabLogging.ps1`, `auditctl -l`).
6. **Recovery (section 14).** Confirm events flow again (Q5 hourly counts, `Test-LabTelemetry.ps1`)
   and keep watching for what the gap may have hidden.
7. **Closure (section 15).** Record what was changed, what the gap might cover, the
   classification and the evidence in the template (section 16).

Decision points to rehearse: treating a logging gap as a lead, not just a cleanup; whether to
isolate when forwarding and isolation share the one adapter; why the real Windows Security-log
clear (DET-020) is held for an explicit decision rather than run.

## 15. Closure criteria

- Every change is explained (test, planned change, attacker) and reversed where needed.
- Logging, auditing, Sysmon, Defender and the firewall are back and checked.
- Gaps in the record are listed in the report with what is known about them.
- If tampering hid other activity, that activity has its own case.
- Evidence stored with hashes; report written.

## 16. Documentation template

```text
Case:                      PB-011 / <case number>
Alert(s):                  <rule, DET, time UTC, alert id>
Computer:                  <name>
What was changed:          <log cleared / audit policy / Defender / firewall / Sysmon / auditd / logging service>
By whom / with what:       <account, program, command line>
Change record:             <reference, or none>
Events before the change:  <what the SIEM holds, from when>
Gaps:                      <agent, from-to UTC, explanation> (Q4, Q5)
Restored and checked:      <setting, command, check, time UTC>
Simulation check:          <ATK-008 run time / replay case / none found>
Classification:            simulation | benign true positive | false positive | true positive
Priority:                  <computed> -> <final, reason>
Evidence:                  <file, SHA-256, stored at>
Actions:                   <time UTC, action, by, approved by>
Closure:                   <criteria met, date, by>
```
