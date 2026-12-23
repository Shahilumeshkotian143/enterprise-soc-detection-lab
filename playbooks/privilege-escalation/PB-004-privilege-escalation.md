# PB-004 Privilege Escalation

| Field | Value |
|---|---|
| Playbook | PB-004 Privilege Escalation |
| Detections | DET-016 (rule 100301; VALIDATED), DET-018 (rules 101001 and 101007; VALIDATED), DET-019 (rule 100304; PARTIALLY VALIDATED), DET-042 (rule 100830; VALIDATED), DET-046 (rule 100870; VALIDATED) |
| ATT&CK | T1098.007 Account Manipulation: Additional Local or Domain Groups; T1136.002 Create Account: Domain Account; T1136.001 Create Account: Local Account; T1078.002 Valid Accounts: Domain Accounts; T1548.003 Abuse Elevation Control Mechanism: Sudo and Sudo Caching |
| Platforms | Windows, Linux |
| Searches | [`PB-004-privilege-escalation.json`](../queries/PB-004-privilege-escalation.json), last run in [`query-results.md`](../query-results.md#pb-004) |
| Status | PARTIALLY VALIDATED: the four searches are TESTED (run against the lab SIEM on 2026-12-22, 06:37 UTC); the response steps are NOT TESTED |
| Lab activity in the results | ATK-002 (`soclab-persist` created and added to `sudo`; in "existing" mode the dormant account `games` is added to `sudo`), ATK-009 (`soclab-nosudo` refused by sudo), LIVE-W01 and the Clear-LabTest tests on corp-ws01, and the replay cases of DET-016, DET-018 and DET-019 |

Common process: [`incident-handling.md`](../incident-response/incident-handling.md).

## 1. Alert description

*Privilege escalation* is gaining more rights than an account was given. The quickest way is
to put an account into a group that already has them: Administrators or Domain Admins on
Windows, `sudo` on Ubuntu (members may run any command as root).

- **DET-016** (rule 100301): a member was added (Security 4728, 4732 or 4756) to Domain
  Admins, Enterprise Admins, Schema Admins, Administrators, Account Operators, Backup
  Operators, Server Operators, DnsAdmins or Group Policy Creator Owners.
- **DET-018** (rules 101001, 101007): a new account made privileged soon after it was
  created, a classic back door. Windows: a privileged group change (DET-016) within 15
  minutes of an account creation (DET-017) in the same logon session; the rule does not check
  that the member added is the new account. Linux: the account just created (same name) is
  added to `sudo` within 15 minutes.
- **DET-019** (rule 100304): Security 4672 giving `SeDebugPrivilege`, `SeTcbPrivilege`,
  `SeLoadDriverPrivilege` or `SeTakeOwnershipPrivilege` to an account that is not a known
  administrator, service identity or computer account (see
  [PB-003](../authentication/PB-003-account-compromise.md) for the list).
- **DET-042** (rule 100830): a user added to the `sudo` group (`usermod` or `gpasswd`
  messages, Wazuh rules 2947 and 2961).
- **DET-046** (rule 100870): sudo refused for an account that is not allowed to use it
  (`user NOT in sudoers`, Wazuh rule 5405): someone tried and failed.

## 2. Business impact

An administrator account can read and change everything on the machine, turn off logging
and security tools (PB-011), and plant ways back in (PB-005). Domain Admins can do that on
every Windows machine of the domain. A back-door administrator account is often how
attackers keep control after the first problem is fixed, so missing one means the incident
starts again.

## 3. Triage

1. Read the alert: which account gained which group or privilege, on which computer, made by
   whom (`subjectUserName` on Windows; on Linux the group change does not name who made it,
   so look for the sudo command at the same time, PB-012-Q3).
2. Check the change against a ticket or change record, and ask the person who made it.
3. Follow the account's whole life on Linux with PB-004-Q3 (created, given sudo, used it,
   removed), oldest first; on Windows with PB-004-Q2 (every addition and removal).
4. A removal soon after an addition is either an attacker cleaning up or a change being
   reverted: both need an explanation.
5. For DET-046: was the refused account expected to try sudo? Repeated refusals for one
   account are someone testing what they can do.
6. Decide whether it is a simulation ([section 3 of incident-handling.md](../incident-response/incident-handling.md#3-simulation-or-real-compromise)):
   `soclab-persist`, `games` added to sudo on corp-lnx01 during an ATK-002 run,
   `soclab-nosudo`, and the replay's `adm-jane`, `adm-omar` and `u-det...` names.

## 4. Severity

Generated from the rule levels in [`detections/wazuh/`](../../detections/wazuh/) and the
priority formula of `soclab enrich` (rule level x asset criticality):

| Rule | Detection | Platform | Level | Severity | Criticality 2 (corp-ws01) | Criticality 3 (corp-lnx01, unlisted machines) | Criticality 4 (corp-adm01) | Criticality 5 (corp-dc01, soc-siem01) |
|---|---|---|---|---|---|---|---|---|
| 100301 | DET-016 | Windows | 12 | high | P3 (24) | P2 (36) | P2 (48) | P1 (60) |
| 101001 | DET-018 | Windows | 14 | critical | P3 (28) | P2 (42) | P1 (56) | P1 (70) |
| 101007 | DET-018 | Linux | 14 | critical | P3 (28) | P2 (42) | P1 (56) | P1 (70) |
| 100304 | DET-019 | Windows | 10 | medium | P3 (20) | P2 (30) | P2 (40) | P1 (50) |
| 100830 | DET-042 | Linux | 12 | high | P3 (24) | P2 (36) | P2 (48) | P1 (60) |
| 100870 | DET-046 | Linux | 12 | high | P3 (24) | P2 (36) | P2 (48) | P1 (60) |

Any change to Domain Admins or Enterprise Admins is P1 whatever the computer that logged it,
until a change record explains it. An unexplained DET-018 is P1.

## 5. Checklist

- [ ] Alert read: account, group or privilege, computer, who made the change, time (UTC)
- [ ] Change record or ticket checked; the person who made the change asked
- [ ] PB-004-Q1 to Q4 run for the account and the case window
- [ ] Account's history listed (created, added, used, removed)
- [ ] What the account did with the new rights (PB-012-Q3 sudo commands, PB-003-Q3)
- [ ] Other members added to privileged groups in the same window (Q2)
- [ ] Simulation check done and recorded
- [ ] Priority set, escalated if needed
- [ ] Evidence preserved before removing anyone from a group

## 6. Evidence

1. The alerts as JSON, and the case searches:
   `python playbooks/run_queries.py --state-dir <dir> --playbook PB-004 --param account=<name> --since <start> --until <end> --results case-PB-004.json --markdown case-PB-004.md`.
2. The group as it is now, before any change (NOT TESTED): on Windows
   `Get-LocalGroupMember -Group Administrators` (or `Get-ADGroupMember "Domain Admins"`); and
   `.\Get-LabAccountAudit.ps1 -ExpectedAdministrators Administrator, socadmin` (TESTED on
   corp-ws01: lists every local account and the members of five privileged groups and warns
   about unexpected administrators). On Linux `getent group sudo`, `sudo -l -U <name>`, and
   copies of `/etc/sudoers` and `/etc/sudoers.d/` with `sha256sum`.
3. Windows logs: `.\Export-LabEvents.ps1 -Hours 24 -Zip` (TESTED on corp-ws01).
4. Linux audit records of writes to the sudo rules and the account files (NOT TESTED):
   `sudo ausearch -k soclab_sudoers --raw > audit-sudoers-<case>.raw` and
   `sudo ausearch -k soclab_identity --raw > audit-identity-<case>.raw`.

## 7. Log sources

| Source | Event | What it gives | In the lab |
|---|---|---|---|
| Security | 4728, 4732, 4756 / 4729, 4733, 4757 | member added to / removed from a global, local or universal group, and who did it | Security Group Management, turned on by `Set-LabLogging.ps1` (additions); removals are written with it |
| Security | 4720 (account created) | new accounts, for DET-018 | User Account Management, `Set-LabLogging.ps1` |
| Security | 4672 (Special Logon) | sensitive privileges at logon | Special Logon, `Set-LabLogging.ps1` |
| Linux journal | useradd, usermod, gpasswd, userdel, sudo | account and group changes, sudo use and refusals | collected by the Wazuh agent |
| Linux auditd | keys `soclab_identity`, `soclab_sudoers` | writes to `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`, `/etc/sudoers` and `/etc/sudoers.d/` | [`50-soclab.rules`](../../infrastructure/linux/audit/50-soclab.rules) |

## 8. Queries

All four searches ran on 2026-12-22 (06:37 UTC) over 2026-12-21 00:00 to 2026-12-22 06:37 UTC
with `account=soclab-persist` (Q3; Q1, Q2 and Q4 cover every account); the full results are
in [`query-results.md`](../query-results.md#pb-004).

- **PB-004-Q1** (alerts): privilege-escalation detections by account, group and computer.
  Result: 68 alerts (100304: 25, 100301: 19, 100830: 8, 101001: 6, 101007: 6, 100870: 4).
  Linux, all on corp-lnx01: `soclab-persist` added to `sudo` 8 times, `games` 6 times, and
  `soclab-nosudo` refused 4 times (the alerts name `root`, the account it tried to become).
  Windows (replay): Domain Admins 21 (changed by `adm-jane` 15 and `adm-omar` 6),
  Administrators 4.
- **PB-004-Q2** (archives): every Windows group membership change. Result: 38, from
  2026-12-21 12:04:03 to 2026-12-22 05:22:56 UTC: Domain Admins 21 additions (replay); the
  local group `None` 8 on corp-ws01 by `socadmin`, 4 additions and 4 removals (every new local
  account on a computer outside a domain joins `None`: these are the test accounts of
  LIVE-W01 and the Clear-LabTest tests being created and deleted); `Staff Printers` 5 and
  Administrators 4 (replay).
- **PB-004-Q3** (archives): the account's life on Linux, oldest first. Result: 36 records on
  corp-lnx01, from 2026-12-21 12:36:54 to 2026-12-22 05:59:17 UTC: `useradd` 8 (the group and
  the user, `UID=1001`), `usermod` 8 (all adding it to `sudo`), `userdel` 20 (several lines per
  deletion); no sudo use and no refusal. ATK-002 creates the account without a password, so
  it was never used.
- **PB-004-Q4** (archives): accounts given sensitive privileges at logon (4672). Result: 206:
  `socadmin` 120 (118 on corp-ws01, 2 replay), `SYSTEM` 17 (corp-ws01), the replay's
  `adm-u-det019n` 5 and `u-det019p` 5, and 11 accounts named `sshd_<number>` with 1 to 3
  records each, only on corp-ws01 and only while labctl was connected over SSH (they belong
  to the Windows OpenSSH server).

## 9. Decision points

| Question | If yes | If no |
|---|---|---|
| Is the change a recorded lab test (ATK-002, ATK-009, ATK-015 = LIVE-W01, ATK-017 = LIVE-W04 and LIVE-W09, replay names, run time)? | Simulation: record the evidence, close (section 15) | Continue as real |
| Does a change record or the person who made it explain the change? | Benign: record the reference; close | Treat as unauthorised |
| Was the account created shortly before (DET-018)? | Likely back door: P1, contain (section 12) | Continue |
| Did the account use its new rights (sudo commands, 4672 logons, processes)? | Follow each action: PB-005, PB-011, PB-012 | Contain before it does |
| Was the change made by an account that should not make such changes? | That account is compromised too: PB-003 for it | Continue |
| Were other accounts added to privileged groups in the same window (Q2)? | Every one is in the case | Single change |

## 10. False positives

- **Planned administration and provisioning**: new administrators, temporary rights for a
  task. The change matches a ticket and the person who made it confirms it.
- **Windows' own groups**: on a computer outside a domain every new local account joins the
  group `None`; DET-016 does not alert on it, but PB-004-Q2 lists it.
- **Administrators' logons**: 4672 for `socadmin`, `SYSTEM` and the `sshd_<number>` accounts
  on corp-ws01 are normal. `socadmin`'s logons raised DET-019 until the rule was tuned at
  05:16 to 05:27 UTC on 2026-12-22 (see PB-003 section 10).
- **Duplicate alerts**: `usermod` writes two lines for one change (group and shadow group),
  so one ATK-002 run can raise DET-018 twice, or DET-018 and DET-042 together. Each of the 4
  runs in the window raised DET-018 at least once.

## 11. Escalation

- Tier 1 to Tier 2: any change to a domain-wide administrative group; any DET-018; any change
  without a change record.
- Tier 2 to the incident manager: an unauthorised administrator; a change made by an account
  that should not make it; any use of the new rights.
- Tell the system owner before removing members from groups that run their services.

## 12. Containment

Preserve evidence first (section 6), including the group membership as it is now. Then work
down this checklist. **Every step is NOT TESTED in the lab**: written from the lab's scripts
and standard commands, not rehearsed as a response. Record the time and who approved each
(section 16).

- [ ] **Remove the unauthorised membership**:
  `Remove-LocalGroupMember -Group Administrators -Member <name>` (local),
  `Remove-ADGroupMember -Identity "Domain Admins" -Members <name>` (domain), or
  `sudo gpasswd --delete <name> sudo` on Linux.
- [ ] **Disable the account if it should not exist** (PB-003 section 12), and end its
  sessions: group changes apply at the next logon, so an open session keeps the old rights.
- [ ] **Contain the account that made the change** if it is not explained (PB-003).

## 13. Eradication

**NOT TESTED** (as section 12). Work down the checklist once the evidence is stored:

- [ ] **Delete back-door accounts** (`userdel --remove <name>`, `Remove-LocalUser -Name <name>`).
- [ ] **Undo what was done with the rights**: sudo rules in `/etc/sudoers.d/`, services and
  tasks (PB-005), logging changes (PB-011), other accounts (PB-012).
- [ ] **Reset the passwords** of the administrator accounts used on the machine during the
  window.
- [ ] **For lab tests**: `sudo ./atk-002-local-admin.sh cleanup --yes` (removes `games` from
  `sudo` and deletes `soclab-persist`) and `sudo ./atk-009-sudo-refused.sh cleanup --yes`
  (deletes `soclab-nosudo`); on Windows `Clear-LabTest.ps1` removes `soclab-` accounts and
  memberships that were not in the baseline. All three were used in the lab runs.

## 14. Recovery

**NOT TESTED** (as section 12). Work down the checklist, then walk the case through the
tabletop below before closing:

- [ ] **Compare the privileged groups with the expected members**: `Get-LabAccountAudit.ps1
  -ExpectedAdministrators ...` on Windows, `getent group sudo` on Linux.
- [ ] **Watch for a repeat**: re-run PB-004-Q1 and Q2 with `--since` set to the end of
  containment, for the same account or the same actor again.

### Tabletop walkthrough (NOT TESTED)

A paper exercise: the team reads the response aloud against a worked example and confirms
each step is possible and in the right order. **No command is run.** Suggested scenario,
based on the lab's ATK-002 run:

1. **Trigger.** A DET-042 alert (rule 100830) fires on `corp-lnx01`: the account `games` was
   added to the `sudo` group. Minutes earlier a DET-018 alert (rules 101001, 101007) flagged
   a freshly created account made privileged.
2. **Triage (section 3).** Confirm who made the change and when (Q1, Q2), and whether the new
   rights were used. Check the simulation markers (section 10): the lab's own ATK-002 adds
   `games` to `sudo` and creates `soclab-persist`; decide whether this is that run or real.
3. **Severity (section 4).** A back-door administrator on a server; raise the priority and
   treat the account that made the change as possibly compromised (PB-003).
4. **Containment (section 12).** Remove the membership, disable the back-door account and end
   its sessions so the old rights do not persist in an open session.
5. **Eradication (section 13).** Delete the account, undo any sudoers rule, tasks or logging
   changes it made, reset the administrator passwords used in the window.
6. **Recovery (section 14).** Audit the privileged groups against the expected members;
   re-run Q1, Q2 from the end of containment.
7. **Closure (section 15).** Record the classification, the membership restored and the
   evidence in the template (section 16).

Decision points to rehearse: whether the change was authorised administration or an attack;
why an open session must be ended after a group change; when to treat the acting account as
compromised and widen to PB-003.

## 15. Closure criteria

- Every change in the window is explained (change record, lab test) or reversed.
- No unexpected member in any privileged group (audit output stored).
- Every use of the gained rights is investigated.
- Evidence stored with hashes; report written.

## 16. Documentation template

```text
Case:                      PB-004 / <case number>
Alert(s):                  <rule, DET, time UTC, alert id>
Account:                   <name, created when, by whom>
Group or privilege gained: <group / privilege, computer, time UTC>
Changed by:                <subject account or sudo command at the time>
Change record:             <reference, or none>
Use of new rights:         <sudo commands, logons, processes>
Simulation check:          <ATK case and run time / replay case / none found>
Classification:            simulation | benign true positive | false positive | true positive
Priority:                  <computed> -> <final, reason>
Evidence:                  <file, SHA-256, stored at>
Actions:                   <time UTC, action, by, approved by>
Closure:                   <criteria met, date, by>
```
