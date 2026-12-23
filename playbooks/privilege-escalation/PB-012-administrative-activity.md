# PB-012 Suspicious Administrative Activity

| Field | Value |
|---|---|
| Playbook | PB-012 Suspicious Administrative Activity |
| Detections | DET-017 (rules 100302, 100303 and 100831; PARTIALLY VALIDATED), DET-018 (rules 101001 and 101007; VALIDATED), DET-030 (rule 100601; VALIDATED), DET-031 (rule 100603; VALIDATED), DET-041 (rule 100821; VALIDATED), DET-014 (rule 100205; VALIDATED) |
| ATT&CK | T1136.002 Create Account: Domain Account; T1136.001 Create Account: Local Account; T1098.007 Account Manipulation: Additional Local or Domain Groups; T1087.002 Account Discovery: Domain Account; T1069.002 Permission Groups Discovery: Domain Groups; T1482 Domain Trust Discovery; T1082 System Information Discovery; T1033 System Owner/User Discovery; T1016 System Network Configuration Discovery; T1049 System Network Connections Discovery; T1543.003 Create or Modify System Process: Windows Service |
| Platforms | Windows, Linux |
| Searches | [`PB-012-administrative-activity.json`](../queries/PB-012-administrative-activity.json), last run in [`query-results.md`](../query-results.md#pb-012) |
| Status | PARTIALLY VALIDATED: the four searches are TESTED (run against the lab SIEM on 2026-12-22, 06:37 UTC); the response steps are NOT TESTED |
| Lab activity in the results | LIVE-W01 (local account `soclab-w01` created without a password and deleted on corp-ws01), the Clear-LabTest tests (`soclab-ct01`), the accounts of ATK-001, ATK-002 and ATK-009, ATK-004 (ten discovery commands on corp-lnx01), the `suricata` service account made by a package install, labctl's own work as `socadmin`, and the replay cases of DET-014, DET-017, DET-018, DET-030 and DET-031 |

Common process: [`incident-handling.md`](../incident-response/incident-handling.md).

## 1. Alert description

Administrators create accounts, change groups, install services and run inventory commands
every day. So do attackers who have taken an administrator account, and their actions look
the same. This playbook reviews *what an administrative account did* and checks every action
against a reason.

- **DET-017** (rules 100302, 100303, 100831): an account was created: Security 4720 on a
  domain controller (100302; the lab recognises one by its name: `dc`, optionally followed
  by digits, at the start of the name or after a hyphen, as in `corp-dc01`) or on any other
  Windows computer (100303, a local account), or a Linux `new user` message (100831).
- **DET-018** (rules 101001, 101007): an account created and then made privileged within 15
  minutes: on Windows a member added to a privileged group (DET-016) in the same
  administrator logon session that created an account (101001); on Linux the new account
  added to the `sudo` group (101007). See [PB-004](PB-004-privilege-escalation.md).
- **DET-030** (rule 100601): Active Directory reconnaissance: `net group`, `net user` or
  `net accounts` with `/domain`; `nltest` with `/dclist`, `/domain_trusts`,
  `/trusted_domains` or `/dsgetdc`; `dsquery`; seven Active Directory cmdlets (`Get-ADUser`,
  `Get-ADGroup`, `Get-ADGroupMember`, `Get-ADComputer`, `Get-ADTrust`, `Get-ADDomain`,
  `Get-ADForest`); AdFind, SharpHound or `Invoke-BloodHound`.
- **DET-031** (rule 100603): five discovery commands (`whoami`, `ipconfig`, `systeminfo`,
  `tasklist`, `netstat`, `quser`, `query`, `arp`, `route`, `nbtstat`, `net`, `net1`,
  `hostname`, `wmic`) by the same user within 180 seconds. Silent for 120 seconds after
  firing.
- **DET-041** (rule 100821): on Linux, six discovery commands (`whoami`, `id`, `uname`,
  `hostname`, `hostnamectl`, `ifconfig`, `ip`, `netstat`, `ss`, `ps`, `w`, `who`, `last`,
  `lsof`, `getent`) with the same login user ID within 60 seconds. Commands run as root from
  `/` without a terminal, which is how Ubuntu's login banner scripts run them, are not
  counted (rule 100822); an attacker's root script that runs the same way is not counted
  either (a known gap). Silent for 120 seconds after firing.
- **DET-014** (rule 100205): a new service with a suspicious program path (see
  [PB-005](../endpoint/PB-005-scheduled-task-persistence.md)).

## 2. Business impact

An administrator account that is misused can create back doors, weaken defences and reach
every system it manages, while its actions look routine and are easily waved through. The
review also protects the administrators: an action that matches a change record is
documented as legitimate.

## 3. Triage

1. Identify the actor: the account (`subjectUserName` on Windows; on Linux the login user ID
   `auid`, because account changes made through sudo are recorded as root), its owner, and
   whether the activity came from their usual computer and hours.
2. List the actor's changes in order (PB-012-Q2 on Windows, PB-012-Q3 on Linux) and match each
   one to a ticket or change record.
3. Look at discovery (PB-012-Q4): a burst of inventory commands by an account that rarely runs
   them, especially Active Directory queries (DET-030), is how attackers learn the
   environment.
4. Ask the owner, by phone or in person, about anything without a record.
5. Decide whether it is a simulation ([section 3 of incident-handling.md](../incident-response/incident-handling.md#3-simulation-or-real-compromise)):
   `soclab-` accounts, labctl's `socadmin` sessions, the replay's `adm-` and `u-det` names.

## 4. Severity

Generated from the rule levels in [`detections/wazuh/`](../../detections/wazuh/) and the
priority formula of `soclab enrich` (rule level x asset criticality):

| Rule | Detection | Platform | Level | Severity | Criticality 2 (corp-ws01) | Criticality 3 (corp-lnx01, unlisted machines) | Criticality 4 (corp-adm01) | Criticality 5 (corp-dc01, soc-siem01) |
|---|---|---|---|---|---|---|---|---|
| 100302 | DET-017 | Windows | 8 | medium | P3 (16) | P3 (24) | P2 (32) | P2 (40) |
| 100303 | DET-017 | Windows | 8 | medium | P3 (16) | P3 (24) | P2 (32) | P2 (40) |
| 100831 | DET-017 | Linux | 8 | medium | P3 (16) | P3 (24) | P2 (32) | P2 (40) |
| 101001 | DET-018 | Windows | 14 | critical | P3 (28) | P2 (42) | P1 (56) | P1 (70) |
| 101007 | DET-018 | Linux | 14 | critical | P3 (28) | P2 (42) | P1 (56) | P1 (70) |
| 100601 | DET-030 | Windows | 8 | medium | P3 (16) | P3 (24) | P2 (32) | P2 (40) |
| 100603 | DET-031 | Windows | 10 | medium | P3 (20) | P2 (30) | P2 (40) | P1 (50) |
| 100821 | DET-041 | Linux | 8 | medium | P3 (16) | P3 (24) | P2 (32) | P2 (40) |
| 100205 | DET-014 | Windows | 12 | high | P3 (24) | P2 (36) | P2 (48) | P1 (60) |

Most of these start low on purpose: administration is normal. Raise to P2 when an action has
no change record and the owner cannot explain it, and to P1 when a privileged account was
created (DET-018) or Active Directory was mapped from an unusual computer.

## 5. Checklist

- [ ] Actor identified: account, owner, usual computers and hours
- [ ] PB-012-Q1 to Q4 run for the actor and the case window
- [ ] Every account and group change listed in order and matched to a change record
- [ ] Every sudo command or administrative command reviewed for the window
- [ ] Discovery activity reviewed (who, where, how much)
- [ ] Owner asked about anything without a record
- [ ] Simulation check done and recorded
- [ ] Priority set, escalated if needed
- [ ] Evidence preserved before accounts are changed

## 6. Evidence

1. The alerts as JSON, and the case searches:
   `python playbooks/run_queries.py --state-dir <dir> --playbook PB-012 --param actor=<name> --param actor_uid=<id> --since <start> --until <end> --results case-PB-012.json --markdown case-PB-012.md`
   (find the Linux user ID with `id -u <name>`).
2. The accounts as they are now: `.\Get-LabAccountAudit.ps1 -ExpectedAdministrators
   Administrator, socadmin` on Windows (TESTED on corp-ws01); `getent passwd`,
   `getent group sudo` and `sudo lastlog` on Linux (NOT TESTED).
3. The actor's command history on Linux: the audit records
   `sudo ausearch -ua <uid> --start <date> <time> --raw` and the sudo log lines in the
   journal (`sudo journalctl _COMM=sudo --since "<start>"`) (NOT TESTED).
4. Windows logs: `.\Export-LabEvents.ps1 -Hours 24 -Zip` (TESTED on corp-ws01).

## 7. Log sources

| Source | Event | What it gives | In the lab |
|---|---|---|---|
| Security | 4720, 4722-4726, 4738 | account created, enabled, password changed or reset, disabled, deleted, changed, with the actor | User Account Management, turned on by `Set-LabLogging.ps1` |
| Security | 4728, 4729, 4732, 4733, 4756, 4757 | group membership changes, with the actor | Security Group Management, `Set-LabLogging.ps1` |
| Sysmon/Operational | Event ID 1 | discovery and administration commands | every process except three noisy ones |
| System | 7045 | services installed | always written |
| Linux journal | useradd, usermod, gpasswd, groupadd, userdel, sudo | account changes (without the actor) and sudo commands (with the actor) | collected by the Wazuh agent |
| Linux auditd | key `soclab_exec` | every command of login users, with `auid` | [`50-soclab.rules`](../../infrastructure/linux/audit/50-soclab.rules) |

## 8. Queries

All four searches ran on 2026-12-22 (06:37 UTC) over 2026-12-21 00:00 to 2026-12-22 06:37 UTC
with `actor=socadmin` and `actor_uid=1000` (Q2 to Q4; Q1 covers every actor); the full
results are in [`query-results.md`](../query-results.md#pb-012).

- **PB-012-Q1** (alerts): administrative-activity detections by actor and computer. Result:
  77 alerts (100302: 17, 100831: 13, 100601: 10, 100303: 9, 100821: 6, 101001: 6, 101007: 6,
  100205: 5, 100603: 5). Real ones (29): on corp-ws01, 4 DET-017 for accounts created by
  `socadmin` (`soclab-w01` 3 times by LIVE-W01, `soclab-ct01` once by the Clear-LabTest
  test); on corp-lnx01, 12 DET-017 for `soclab-victim`, `soclab-persist` and
  `soclab-nosudo` (4 each, from ATK-001, ATK-002 and ATK-009), 6 DET-018 for
  `soclab-persist` and 6 DET-041; on soc-siem01, 1 DET-017 for `suricata`. The other 48,
  also on soc-siem01, are the replay's synthetic events (actor `adm-jane` in 28 of them).
- **PB-012-Q2** (archives): Windows account and group changes by the actor. Result: 23, all
  on corp-ws01 between 04:47:12 and 05:22:56 UTC: created 4 (`soclab-w01` 3, `soclab-ct01`
  1), deleted 4 (the same), changed 4, enabled 3, and 4 additions and 4 removals in the local
  group `None` that every new local account joins. Each matches a lab test.
- **PB-012-Q3** (archives): Linux account administration and the actor's sudo commands.
  Result: 1,343. Sudo by `socadmin`: 1,251 (soc-siem01 1,114, corp-lnx01 137). The 15
  commonest command lines (743 of the 1,251) are all the lab's own automation:
  `indexer-search.sh` searches of the archives and the alerts (the commonest single command
  line 446 times), the validation's `stat -c %s` and `tail -c +<offset>` reads of
  `/var/ossec/logs/alerts/alerts.json`, and the rules digest (`sha256sum` of the deployed
  `*soclab*.xml` files, 10). Account records: 92 (`userdel` 44, which the decoder
  `open-userdel` stores without an account name; `useradd` 25; `usermod` 14; `groupadd` 6;
  `gpasswd` 3); the named accounts are the test accounts `soclab-victim`, `soclab-persist`
  and `soclab-nosudo` (4 `useradd` records each) and `suricata` (1).
- **PB-012-Q4** (archives): discovery commands by the actor. Result: 909: 908 on corp-lnx01
  (`uname` 448, `id` 334, `ip` 51, `who` 37, `ps` 9, `hostname` 8, `ss` 5, `getent`, `last`,
  `w` and `whoami` 4 each) and 1 `whoami.exe` on corp-ws01. Of the 896 runs of `uname`, `id`,
  `ip`, `who`, `ps`, `hostname`, `whoami` and `ss`, 777 were made as root in `/` without a
  terminal: the pattern of Ubuntu's login banner scripts, which run at every SSH login.
  labctl, which the validation also uses, opens a new SSH login for every command it sends.
  Rule 100822 keeps that pattern out of DET-041.

## 9. Decision points

| Question | If yes | If no |
|---|---|---|
| Is the activity a recorded lab test or labctl's own work (`soclab-` names, `indexer-search.sh`, run times)? | Record the evidence, close (section 15) | Continue |
| Does every change match a change record or ticket? | Benign: record the references; close | Continue with the unmatched changes |
| Does the owner confirm the unmatched changes? | Benign but undocumented: record it and tell the change process owner | Treat the account as compromised: PB-003 |
| Was a privileged account created or given rights (DET-018, PB-004)? | P1: PB-004 | Continue |
| Was Active Directory or the network mapped (DET-030, DET-031, DET-041) from an unusual computer? | Likely reconnaissance: PB-006 for that computer | Continue |
| Were services or tasks installed (DET-014)? | PB-005 | Continue |

## 10. False positives

- **Onboarding and installers**: new staff accounts, service accounts created by software
  installs. On soc-siem01 the `suricata` account was created at 2026-12-21 12:53:24 UTC (user
  ID 111, home `/var/lib/suricata`, shell `/usr/sbin/nologin`) by the Suricata package
  install, and raised DET-017.
- **Automation run as an administrator**: in the lab, `socadmin`'s 1,251 sudo commands are
  labctl, the hunts, the validation and these playbook searches.
- **Login banner scripts**: an ordinary SSH login to Ubuntu runs `id`, `uname` and `who`;
  it raised DET-041 until rule 100822 excluded that pattern (recorded in the detection's
  `tuning_history`, benign case LIVE-L90). Of the six DET-041 alerts in the window, two
  (2026-12-21 12:27 and 12:29 UTC) came before the first ATK-004 run and their cause was not
  recorded; the others came with ATK-004's validation runs (recorded case windows include
  2026-12-21 12:47:05 and 2026-12-22 05:59:40 UTC).
- **Help desk scripts, logon scripts, inventory agents and troubleshooting** (DET-030,
  DET-031).

## 11. Escalation

- Tier 1 to Tier 2: any change without a record that the owner does not confirm; any
  DET-018; any DET-030 outside the administrators' computers.
- Tier 2 to the incident manager: a misused administrator account; changes on a domain
  controller or the SIEM; several unexplained actions.
- Tell the change process owner about every undocumented but legitimate change.

## 12. Containment

Preserve evidence first (section 6). Then work down this checklist. **Every step is NOT
TESTED in the lab**: written from the lab's scripts and standard commands, not rehearsed as
a response. Record the time and who approved each (section 16).

- [ ] **Disable the accounts that should not exist** (PB-003 section 12).
- [ ] **If the actor's account is misused**: disable it and end its sessions (PB-003 section
  12), and remove its group memberships (PB-004 section 12).
- [ ] **Stop services and tasks it installed** (PB-005 section 12).

## 13. Eradication

**NOT TESTED** (as section 12). Work down the checklist once the evidence is stored:

- [ ] **Delete unauthorised accounts** and reverse unauthorised group changes.
- [ ] **Reset the actor's password** and any password it set for other accounts.
- [ ] **For lab tests**: LIVE-W01 deletes `soclab-w01` itself; `Clear-LabTest.ps1` removes
  `soclab-` accounts that were not in the baseline; the ATK-001, ATK-002 and ATK-009 cleanups
  delete their accounts (all used in the lab runs). ATK-004 changes nothing.

## 14. Recovery

**NOT TESTED** (as section 12). Work down the checklist, then walk the case through the
tabletop below before closing:

- [ ] **Compare the accounts and privileged groups** with the expected state
  (`Get-LabAccountAudit.ps1` on Windows, `getent` on Linux).
- [ ] **Watch the actor**: re-run PB-012-Q2 to Q4 for the actor with `--since` set to the end
  of containment.

### Tabletop walkthrough (NOT TESTED)

A paper exercise: the team reads the response aloud against a worked example and confirms
each step is possible and in the right order. **No command is run.** Suggested scenario,
based on the lab's LIVE-W01 run:

1. **Trigger.** A DET-017 alert (rule 100303) fires on `corp-ws01`: a local account was
   created. The context is a burst of administrative actions on the account's host (Q1-Q4).
2. **Triage (section 3).** Check the action against a reason: a change ticket, a known
   project, the account's normal duties. Check the simulation markers (section 10): the lab's
   LIVE-W01 creates and deletes `soclab-w01`; decide whether this is that run, ordinary
   administration, or an attacker on an admin account.
3. **Severity (section 4).** Administration and attack look the same here; raise the priority
   only when a reason cannot be found, and treat the acting account as possibly compromised
   (PB-003).
4. **Containment (section 12).** Disable any account that should not exist, and if the actor's
   account is misused disable it, end its sessions and strip its group memberships.
5. **Eradication (section 13).** Delete the unauthorised accounts, reverse the group changes,
   reset the actor's password and any it set.
6. **Recovery (section 14).** Audit the accounts and privileged groups against the expected
   state; re-run Q2-Q4 for the actor from the end of containment.
7. **Closure (section 15).** Record the actions, the reason found or not found, the
   classification and the evidence in the template (section 16).

Decision points to rehearse: the line between normal administration and misuse; when a missing
reason is enough to act; when to treat the administrator account itself as compromised and
widen to PB-003 or PB-004.

## 15. Closure criteria

- Every action of the actor in the window is matched to a record, confirmed by the owner, or
  reversed.
- No unexpected account or group member remains.
- Undocumented changes are reported to the change process owner.
- Evidence stored with hashes; report written.

## 16. Documentation template

```text
Case:                      PB-012 / <case number>
Alert(s):                  <rule, DET, time UTC, alert id>
Actor:                     <account, Linux user ID, owner>
Actions in window:         <time UTC, computer, action, target, change record or none>
Discovery activity:        <commands, computer, count, time>
Owner's answer:            <confirmed / denied, how asked, when>
Simulation check:          <LIVE or ATK case / labctl / replay case / none found>
Classification:            simulation | benign true positive | false positive | true positive
Priority:                  <computed> -> <final, reason>
Evidence:                  <file, SHA-256, stored at>
Actions:                   <time UTC, action, by, approved by>
Closure:                   <criteria met, date, by>
```
