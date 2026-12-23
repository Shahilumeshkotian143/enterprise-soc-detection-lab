# PB-003 Account Compromise

| Field | Value |
|---|---|
| Playbook | PB-003 Account Compromise |
| Detections | DET-028 (rules 101002 and 101003; PARTIALLY VALIDATED), DET-037 (rule 100708; PARTIALLY VALIDATED), DET-038 (rule 101004; PARTIALLY VALIDATED), DET-019 (rule 100304; PARTIALLY VALIDATED), DET-029 (rule 100506; PARTIALLY VALIDATED) |
| ATT&CK | T1110.001 Brute Force: Password Guessing; T1078 Valid Accounts; T1021.001 Remote Services: Remote Desktop Protocol; T1021 Remote Services; T1078.002 Valid Accounts: Domain Accounts; T1558.003 Steal or Forge Kerberos Tickets: Kerberoasting |
| Platforms | Windows, Linux |
| Searches | [`PB-003-account-compromise.json`](../queries/PB-003-account-compromise.json), last run in [`query-results.md`](../query-results.md#pb-003) |
| Status | PARTIALLY VALIDATED: the four searches are TESTED (run against the lab SIEM on 2026-12-22, 06:37 UTC); the response steps are NOT TESTED |
| Lab activity in the results | ATK-001 (the account `soclab-victim`: created, logged into with a key from soc-siem01, deleted), the replay cases of DET-019, DET-028, DET-029, DET-037 and DET-038, and the real logons of the lab management account `socadmin` on corp-ws01 |

Common process: [`incident-handling.md`](../incident-response/incident-handling.md).

## 1. Alert description

An account is compromised when someone other than its owner can use it, with a guessed,
stolen or cracked password, a stolen key or a stolen session. The attacker then looks like a
normal user, so the signs are in *how* the account is used.

- **DET-028** (rules 101002, 101003): a successful logon right after a burst of failures
  (see [PB-002](PB-002-brute-force.md)).
- **DET-037** (rule 100708): a Remote Desktop logon (Security 4624, logon type 10) from an
  address that is not on the list of administration workstations
  (`etc/lists/soclab-admin-workstations` on the manager).
- **DET-038** (rule 101004): three remote logons (types 3 and 10) by the same account within
  5 minutes, where the earlier ones were on a different computer from the newest one.
- **DET-019** (rule 100304): Security 4672 granting `SeDebugPrivilege`, `SeTcbPrivilege`,
  `SeLoadDriverPrivilege` or `SeTakeOwnershipPrivilege` to an account that is not an
  `adm-` account, `socadmin`, `Administrator`, a built-in service identity or a computer
  account.
- **DET-029** (rule 100506): *Kerberoasting*. Any domain user can ask for a Kerberos service
  ticket, which is encrypted with a key derived from the service account's password; an
  attacker asks for tickets with the weak RC4 encryption (type `0x17`) and cracks them
  offline. The rule fires on a successful 4769 with type `0x17` for a service that is
  neither a computer account nor `krbtgt`. 4769 is written only on domain controllers.

The lab has no domain controller, so DET-029, DET-037 and DET-038 have only been tested
with synthetic events.

## 2. Business impact

The attacker acts with the account's rights and the trust others place in it: files, mail,
applications, and requests to colleagues that look genuine. A privileged or service account
can mean control of many systems (PB-004, PB-006). If the account can read personal data, the
case may be a personal data breach that the organisation must report to the data protection
regulator within 72 hours of becoming aware of it (GDPR Article 33): involve the data
protection role early ([incident-handling.md, section 5](../incident-response/incident-handling.md#5-escalation-and-roles)).

## 3. Triage

1. Identify the account: person, administrator, service or computer account; its owner
   (`owner` in `assets.yml` for lab systems); the computers and hours it normally uses.
2. List every logon by the account (PB-003-Q2): source addresses, computers, logon types,
   first and last. Look for a new source, a logon type the account does not normally use, a
   logon at an unusual hour, or several computers within minutes (DET-038).
3. Read the logon type of each Windows logon: 2 at the console, 3 over the network (file
   shares, PsExec, WMI), 4 a scheduled task, 5 a service, 7 an unlock, 9 `runas /netonly`,
   10 Remote Desktop, 11 cached credentials. A service account with type 10 is wrong.
4. Ask the owner whether the logons were theirs, by phone or in person: not by mail to a
   mailbox that may be compromised.
5. See what the account did (PB-003-Q3) and every other alert that names it (PB-003-Q4).
6. Decide whether it is a simulation ([section 3 of incident-handling.md](../incident-response/incident-handling.md#3-simulation-or-real-compromise)):
   lab accounts start with `soclab-` (live tests) or `u-det` (replay).

## 4. Severity

Generated from the rule levels in [`detections/wazuh/`](../../detections/wazuh/) and the
priority formula of `soclab enrich` (rule level x asset criticality):

| Rule | Detection | Platform | Level | Severity | Criticality 2 (corp-ws01) | Criticality 3 (corp-lnx01, unlisted machines) | Criticality 4 (corp-adm01) | Criticality 5 (corp-dc01, soc-siem01) |
|---|---|---|---|---|---|---|---|---|
| 101002 | DET-028 | Windows | 13 | critical | P3 (26) | P2 (39) | P1 (52) | P1 (65) |
| 101003 | DET-028 | Linux | 13 | critical | P3 (26) | P2 (39) | P1 (52) | P1 (65) |
| 100708 | DET-037 | Windows | 10 | medium | P3 (20) | P2 (30) | P2 (40) | P1 (50) |
| 101004 | DET-038 | Windows | 12 | high | P3 (24) | P2 (36) | P2 (48) | P1 (60) |
| 100304 | DET-019 | Windows | 10 | medium | P3 (20) | P2 (30) | P2 (40) | P1 (50) |
| 100506 | DET-029 | Windows | 10 | medium | P3 (20) | P2 (30) | P2 (40) | P1 (50) |

The priority follows the computer, not the account. Raise the case to P1 when the account is
privileged or a service account, when the owner denies the logons, or when the account was
used on several computers.

## 5. Checklist

- [ ] Account identified: type, owner, normal computers and hours
- [ ] PB-003-Q1 to Q4 run for the account and the case window
- [ ] Every logon listed with source, computer, logon type and time (UTC)
- [ ] Owner asked, by phone or in person, and the answer recorded
- [ ] Actions of the account reviewed (sudo, processes, other alerts)
- [ ] Simulation check done and recorded
- [ ] Data the account can reach identified; data protection role told if personal data
- [ ] Priority set, escalated if needed
- [ ] Evidence preserved before disabling or resetting anything

## 6. Evidence

1. The alerts as JSON, and the case searches:
   `python playbooks/run_queries.py --state-dir <dir> --playbook PB-003 --param user=<name> --since <start> --until <end> --results case-PB-003.json --markdown case-PB-003.md`.
2. Each Windows computer the account used: `.\Export-LabEvents.ps1 -Hours 24 -Zip` (TESTED on
   corp-ws01), and the open sessions, `quser` (NOT TESTED).
3. Each Linux server the account used (NOT TESTED in the lab): `last -F <name>`,
   `loginctl list-sessions`, the account's audit records
   `sudo ausearch -ua <uid> --start <date> <time> --raw > audit-<case>.raw` (the date in the
   server's locale format), and a
   copy of `~<name>/.ssh/authorized_keys`, each with `sha256sum`.
4. The account's state before anything changes: `net user <name>` or
   `Get-LocalUser -Name <name> | Format-List *` on Windows; `id <name>` and
   `sudo chage -l <name>` on Linux.

## 7. Log sources

| Source | Event | What it gives | In the lab |
|---|---|---|---|
| Security | 4624, 4625, 4648 (Logon subcategory) | logons, failures, logons with explicit credentials, logon type, source address | turned on by `Set-LabLogging.ps1` |
| Security | 4672 (Special Logon) | sensitive privileges given to a new logon | turned on by `Set-LabLogging.ps1` |
| Security | 4769 (Kerberos Service Ticket Operations) | service tickets and their encryption type | domain controllers only; no domain controller in the lab |
| Sysmon/Operational | Event ID 1 | processes the account started | every process except three noisy ones (lab configuration) |
| Linux journal | sshd, PAM and sudo messages | logons, sessions, sudo use and refusals | collected by the Wazuh agent |
| Linux auditd | key `soclab_exec` | every program started by a login user (`auid` 1000 or above), also through sudo | [`50-soclab.rules`](../../infrastructure/linux/audit/50-soclab.rules) |

## 8. Queries

All four searches ran on 2026-12-22 (06:37 UTC) over 2026-12-21 00:00 to 2026-12-22 06:37 UTC
with `user=soclab-victim` (Q2 to Q4; Q1 covers every account); the full results are in
[`query-results.md`](../query-results.md#pb-003).

- **PB-003-Q1** (alerts): account-misuse detections by account and computer. Result: 62
  alerts (100304: 25, 101004: 13, 100708: 8, 101002: 8, 100506: 4, 101003: 4). On Linux,
  `soclab-victim` on corp-lnx01 (4, DET-028). The Windows accounts are the replay's
  (`u-det038p2` 7, `u-det038p` 6, `u-det028p` 4, `u-det028p2` 4,
  `u-det029p@CORP.SOCLAB.INTERNAL` 4, `u-det037p` 4). The DET-019 subjects were `socadmin`
  (20, real, see section 10) and `u-det019p` (5, replay).
- **PB-003-Q2** (archives): every logon by the account. Result: 4, all SSH logins with a
  public key from 10.10.20.5 on corp-lnx01, from 2026-12-21 12:36:38 to 2026-12-22
  05:58:39 UTC; no Windows logons.
- **PB-003-Q3** (archives): what the account did. Result: 0. No sudo commands and no Windows
  processes: ATK-001's login runs only the command `true`.
- **PB-003-Q4** (alerts): every alert that names the account. Result: 25, all on corp-lnx01:
  PAM session opened 8 and closed 5, DET-017 (Linux account created) 4, DET-028 4, account
  deleted 4. This is the account's whole life in ATK-001: created by `prepare`, logged into by
  `run`, deleted by `cleanup`.

## 9. Decision points

| Question | If yes | If no |
|---|---|---|
| Are the account and its logons a recorded lab test (`soclab-` or `u-det` names, run time)? | Simulation: record the evidence, close (section 15) | Continue as real |
| Does the owner confirm every logon? | Benign: record who confirmed and how; close | Treat as compromised |
| Is the account privileged or a service account? | P1; contain at once (section 12); run PB-004 | Continue |
| Did the account do anything after the suspicious logon (Q3, Q4)? | Follow each action: PB-005 (persistence), PB-006 (movement), PB-010 (data) | Contain before it does |
| Was the account used on several computers (DET-038, Q2)? | Scope widens: every computer it reached is in the case (PB-006) | Single computer |
| DET-029: was the service account's password strong and recently changed? | Lower risk, but still change it | Assume it is cracked: change it now |

## 10. False positives

- **The lab management account.** `socadmin` raised all 20 real DET-019 alerts, on corp-ws01
  between 04:40 and 04:53 UTC on 2026-12-22: every SSH logon of labctl's account received
  sensitive privileges, as administrators' logons do. The rule was changed at 05:16 to
  05:27 UTC to exclude `socadmin` by exact name (recorded in the detection's
  `tuning_history`; replay case DET-019-N2 is the regression test); none fired after that.
  The accepted risk is written down: misuse of `socadmin` itself is no longer flagged.
- **DET-037**: a new administration workstation not yet on the list; users allowed to use
  Remote Desktop to their own PCs.
- **DET-038**: administrators working across servers; management and scanning accounts.
- **DET-029**: old applications or appliances that only support RC4.
- **DET-028**: a user who finally remembered the password.

## 11. Escalation

- Tier 1 to Tier 2: any case where the owner does not confirm the logons; any privileged or
  service account; any DET-029.
- Tier 2 to the incident manager: a confirmed compromise; personal or confidential data
  reachable by the account (the data protection role decides on reporting); several
  computers involved.
- Tell the account owner's manager before disabling a person's account during working hours.

## 12. Containment

Preserve evidence first (section 6). Then work down this checklist. **Every step is NOT
TESTED in the lab**: written from the lab's scripts and standard commands, not rehearsed as
a response. Record the time and who approved each (section 16).

- [ ] **Disable the account**: `Disable-LocalUser -Name <name>` (local Windows account),
  `Disable-ADAccount -Identity <name>` (domain account, ActiveDirectory module), or
  `sudo usermod --lock --expiredate 1 <name>` on Linux (locks the password and expires the
  account, which also stops key logins).
- [ ] **End its sessions**: `quser` and `logoff <session id>` on Windows;
  `sudo loginctl terminate-user <name>` on Linux.
- [ ] **Block the source addresses** of the suspicious logons (PB-002 section 12).
- [ ] **For DET-029**: the exposed secret is the *service* account's password: change it at
  once (section 13), even before the investigation ends.

## 13. Eradication

**NOT TESTED** (as section 12). Work down the checklist once the evidence is stored:

- [ ] **Reset the password** and remove anything the attacker added to keep access: SSH keys
  in `authorized_keys`, scheduled tasks, services and cron jobs (PB-005), group memberships
  (PB-004), mail forwarding rules where mail exists.
- [ ] **Kerberoasting**: give the service account a long random password, or move the service
  to a group Managed Service Account, whose password Windows generates and changes itself;
  turn off RC4 for the account where the service supports AES.
- [ ] **For lab tests**: `sudo ./atk-001-ssh-bruteforce.sh cleanup --yes` removes
  `soclab-victim` (used in the lab runs; it produced the "account deleted" alerts in
  PB-003-Q4).

## 14. Recovery

**NOT TESTED** (as section 12). Work down the checklist, then walk the case through the
tabletop below before closing:

- [ ] **Re-enable the account** only after the reset, with the owner present to set the new
  password.
- [ ] **Watch for the attacker's way back**: re-run PB-003-Q2 for the account at the end of
  each day until the case is closed: a logon from the old source means the attacker still
  has a way in.

### Tabletop walkthrough (NOT TESTED)

A paper exercise: the team reads the response aloud against a worked example and confirms
each step is possible and in the right order. **No command is run.** Suggested scenario:

1. **Trigger.** A DET-037 alert (rule 100708) fires for a Remote Desktop logon (type 10) to
   `corp-ws01` from an address not on the administration-workstation list, on an account that
   normally only signs in at the console.
2. **Triage (section 3).** Confirm the logon and look for the burst of failures before it
   (DET-028, PB-002) and for other use of the account (Q2). Check the simulation markers
   (section 10): is this a live scenario or the real owner from a new address?
3. **Severity (section 4).** A confirmed compromise of a real account on a criticality-3
   endpoint; raise the priority and consider whether the account is privileged (pivot to
   PB-004).
4. **Containment (section 12).** Disable the account, end its sessions, block the source.
5. **Eradication (section 13).** Reset the password; hunt for persistence the attacker left
   (keys, tasks, group changes, forwarding rules).
6. **Recovery (section 14).** Re-enable with the owner present; re-run Q2 daily for a return
   from the old source.
7. **Closure (section 15).** Record how the account was used, the classification and the
   evidence in the template (section 16).

Decision points to rehearse: telling the real owner from an attacker when both use valid
credentials; when a service-account exposure (DET-029) forces an immediate password change
ahead of the investigation; when to widen to PB-004 or PB-009.

## 15. Closure criteria

- Every logon of the account in the case window is explained: by the owner, by a lab test,
  or as the attacker's.
- For a compromise: password reset, sessions ended, everything the attacker added removed,
  no logon from the attacker's sources since.
- The data protection decision is recorded (report or no report, and why).
- Evidence stored with hashes; report written.

## 16. Documentation template

```text
Case:                      PB-003 / <case number>
Alert(s):                  <rule, DET, time UTC, alert id>
Account:                   <name, type (person, admin, service), owner>
Logons in window:          <source, computer, logon type, time UTC> (Q2)
Owner's answer:            <confirmed / denied, how asked, when>
Actions by the account:    <sudo, processes, other alerts> (Q3, Q4)
Data reachable:            <systems, personal data yes/no>
Simulation check:          <ATK case and run time / replay case / none found>
Classification:            simulation | benign true positive | false positive | true positive
Priority:                  <computed> -> <final, reason>
Evidence:                  <file, SHA-256, stored at>
Actions:                   <time UTC, action, by, approved by>
Data protection decision:  <reported / not reported, by, reason>
Closure:                   <criteria met, date, by>
```
