# PB-002 Brute Force and Password Spraying

| Field | Value |
|---|---|
| Playbook | PB-002 Brute Force and Password Spraying |
| Detections | DET-004 (rule 100505; PARTIALLY VALIDATED), DET-027 (rule 100504; PARTIALLY VALIDATED), DET-039 (rule 100801; VALIDATED), DET-028 (rules 101002 and 101003; PARTIALLY VALIDATED) |
| ATT&CK | T1110.003 Brute Force: Password Spraying; T1110.001 Brute Force: Password Guessing; T1078 Valid Accounts |
| Platforms | Windows, Linux |
| Searches | [`PB-002-brute-force.json`](../queries/PB-002-brute-force.json), last run in [`query-results.md`](../query-results.md#pb-002) |
| Status | PARTIALLY VALIDATED: the four searches are TESTED (run against the lab SIEM on 2026-12-22, 06:37 UTC); the response steps are NOT TESTED |
| Lab activity in the results | ATK-001 (eight SSH attempts with accounts that do not exist, from soc-siem01 against corp-lnx01, then one key-based login as `soclab-victim`) and the replay cases of DET-004, DET-027 and DET-028 |

Common process: [`incident-handling.md`](../incident-response/incident-handling.md).

## 1. Alert description

*Password guessing* (brute force) tries many passwords against one account. *Password
spraying* tries one or two common passwords against many accounts, so that no single account
reaches the lockout threshold. Both appear as bursts of failed logons from one source.

- **DET-027** (rule 100504): eight failed logons (Security Event ID 4625) for the same account
  within 120 seconds.
- **DET-004** (rule 100505): six failed logons from one IP address within 120 seconds, where
  the earlier failures used a different account from the newest one: the spraying pattern.
  It is silent for 60 seconds after firing, for every source.
- **DET-039** (rule 100801): six SSH authentication failures (Wazuh rules 5710, invalid user,
  and 5716, failed password) from one source address within 120 seconds.
- **DET-028** (rule 101002 on Windows, 101003 on Linux): a successful logon after the
  failures. Windows: a 4624 for an account that raised DET-027 within the previous 5
  minutes. Linux: an SSH login from an address that raised DET-039 within 5 minutes. This is
  the alert that matters most, because a guess may have worked. A success after fewer
  failures than the thresholds above is not detected.

## 2. Business impact

Failed guesses on their own cost little: noise, and users locked out if the lockout policy is
strict (for them, a denial of service). A success (DET-028) means someone else holds a working
password. Everything the account can reach is exposed, and the account becomes the starting
point for account misuse (PB-003), privilege escalation (PB-004) and lateral movement
(PB-006). On a server exposed to the internet guessing never stops; inside the network it
means a machine is already compromised or someone inside is testing passwords.

## 3. Triage

1. Read the alert: source address (`data.srcip` for SSH, `data.win.eventdata.ipAddress` for
   Windows), target computer (`agent.name`), the accounts tried and the time (UTC).
2. Check for DET-028 from the same source or for the same account. Without it, nothing is
   known to have succeeded yet; with it, go to step 6 at once.
3. Read why the attempts failed. SSH writes `Invalid user <name>` for accounts that do not
   exist and `Failed password for <name>` for accounts that do. On Windows, the 4625 field
   `subStatus` gives the reason, for example `0xc000006a` (wrong password), `0xc0000064`
   (no such account), `0xc0000234` (account locked out) and `0xc0000072` (account disabled).
   Guesses at real account names mean the attacker already knows who works here.
4. Decide whether it is a simulation ([section 3 of incident-handling.md](../incident-response/incident-handling.md#3-simulation-or-real-compromise)):
   ATK-001 uses the account names `soclab-guess1` to `soclab-guess8` and `soclab-victim`;
   the replay uses addresses in 10.66.0.0/16 and accounts `u-det...`.
5. Find what else the source did (PB-002-Q4): one address that also scanned or reached other
   servers widens the case.
6. If a logon succeeded: run [PB-003](PB-003-account-compromise.md) for the account and
   raise the priority (section 4).

## 4. Severity

Generated from the rule levels in [`detections/wazuh/`](../../detections/wazuh/) and the
priority formula of `soclab enrich` (rule level x asset criticality):

| Rule | Detection | Platform | Level | Severity | Criticality 2 (corp-ws01) | Criticality 3 (corp-lnx01, unlisted machines) | Criticality 4 (corp-adm01) | Criticality 5 (corp-dc01, soc-siem01) |
|---|---|---|---|---|---|---|---|---|
| 100504 | DET-027 | Windows | 10 | medium | P3 (20) | P2 (30) | P2 (40) | P1 (50) |
| 100505 | DET-004 | Windows | 12 | high | P3 (24) | P2 (36) | P2 (48) | P1 (60) |
| 100801 | DET-039 | Linux | 10 | medium | P3 (20) | P2 (30) | P2 (40) | P1 (50) |
| 101002 | DET-028 | Windows | 13 | critical | P3 (26) | P2 (39) | P1 (52) | P1 (65) |
| 101003 | DET-028 | Linux | 13 | critical | P3 (26) | P2 (39) | P1 (52) | P1 (65) |

Raise a DET-028 case to P1 when the account is an administrator or a service account, when
the source is inside the network, or when the account was used after the login (PB-003-Q3).
Lower nothing until the source is known.

## 5. Checklist

- [ ] Alert read: source address, target computers, accounts, time (UTC)
- [ ] DET-028 checked for the same source and accounts
- [ ] Failure reasons read (`Invalid user` / `Failed password`, `subStatus`)
- [ ] Simulation check done and recorded
- [ ] PB-002-Q1 to Q4 run for the source and the case window
- [ ] Other servers reached by the source listed (Q4)
- [ ] For every successful logon: PB-003 started for the account
- [ ] Source address owner identified (internal machine, VPN, partner, internet)
- [ ] Priority set, escalated if needed
- [ ] Evidence preserved before blocking or resetting anything

## 6. Evidence

1. The alerts as JSON, and the case searches:
   `python playbooks/run_queries.py --state-dir <dir> --playbook PB-002 --param srcip=<address> --since <start> --until <end> --results case-PB-002.json --markdown case-PB-002.md`
   (TESTED in the lab with `srcip=10.10.20.20`, and refusing bad values).
2. Linux target: the SSH log of the window,
   `sudo journalctl -u ssh --since "<start>" --until "<end>" -o export > ssh-<case>.export`,
   and the login records `last -F` and `sudo lastb -F` (NOT TESTED in the lab), each with
   `sha256sum`.
3. Windows target: `.\Export-LabEvents.ps1 -Hours 24 -Zip` (TESTED on corp-ws01; the
   Security log holds 4625, 4624 and 4740).
4. The source machine, if it is ours: its process list and connections at the time, before
   it is isolated (see PB-006).

## 7. Log sources

| Source | Event | What it gives | In the lab |
|---|---|---|---|
| Security | 4625 (logon failed) | account, source address, `subStatus` reason, logon type | `Set-LabLogging.ps1` turns on the Logon subcategory (success and failure) and Account Lockout |
| Security | 4624 (logon succeeded) | account, source address, logon type, logon ID | same (Logon, success) |
| Security | 4740 (account locked out) | which account was locked, on which computer | User Account Management, turned on by `Set-LabLogging.ps1`; written where the account lives (the domain controller for domain accounts) |
| Linux journal | sshd messages | `Invalid user`, `Failed password`, `Accepted password` or `Accepted publickey`, source address and port | collected by the Wazuh agent from the journal |
| Zeek conn | connection log | everything else the source connected to | sensor on soc-siem01 |

## 8. Queries

All four searches ran on 2026-12-22 (06:37 UTC) over 2026-12-21 00:00 to 2026-12-22 06:37 UTC
with `srcip=10.10.20.5` (Q2 and Q4; Q1 and Q3 cover every source); the full results are in
[`query-results.md`](../query-results.md#pb-002).

- **PB-002-Q1** (alerts): which sources guessed, against which computers and accounts, and
  whether a guess succeeded. Result: 34 alerts (100504: 13, 101002: 8, 100505: 5, 100801: 4,
  101003: 4). On Linux one source, 10.10.20.5, against corp-lnx01: DET-039 named
  `soclab-guess6` (the sixth failure, where the threshold is reached) and DET-028 named
  `soclab-victim`. On Windows, ten synthetic sources in 10.66.0.0/16 from the replay.
- **PB-002-Q2** (archives): every SSH attempt from the source. Result: 40 records on
  corp-lnx01, from 2026-12-21 12:36:28 to 2026-12-22 05:58:39 UTC: 32 failures and 4 accepted
  logins, all as `soclab-victim` (public key). Nine names were tried, `soclab-guess1` to
  `soclab-guess8` and `soclab-victim`, 4 times each: consistent with four runs of ATK-001.
- **PB-002-Q3** (archives): Windows logon failures, successes and lockouts. Result: 511
  records: 230 failures, all with `subStatus` `0xc000006a` (wrong password) and all from the
  replay's addresses (for example 10.66.0.68: 34 failures for `u-det027p` and `u-det004n`);
  281 successes; 0 lockouts.
- **PB-002-Q4** (archives): everything else the source connected to (Zeek). Result: 19
  records: 18 completed connections (state `SF`) to 10.10.20.20 port 22, the SSH attempts
  themselves (nine per run: eight failures and the login), and 1 ICMP message to
  10.10.20.101 (state `OTH`; Zeek puts ICMP type and code in the port fields). The source
  reached no other server. Zeek saw only the two runs of 2026-12-22: the first Zeek record in
  the archives is from 2026-12-21 12:56:01 UTC, after the first runs.

## 9. Decision points

| Question | If yes | If no |
|---|---|---|
| Is the source and its activity a recorded lab test (ATK-001 names, replay addresses, run time)? | Simulation: record the evidence, close (section 15) | Continue as real |
| Did any logon succeed (DET-028, Q2 accepted, Q3 successes for a guessed account)? | Account compromise: PB-003 for each account, P1 if privileged | Continue |
| Were the guessed names real accounts? | The attacker knows the organisation: tell the identity team, check for spraying elsewhere | Opportunistic guessing |
| Is the source inside the network? | A machine of ours is compromised or misused: investigate the source (PB-006, PB-009) | Block at the edge (section 12) |
| Did the source reach other servers (Q4)? | Scope widens: run Q2 and Q3 for each one | Single target |
| Were accounts locked out (4740)? | Users affected: tell the service desk before unlocking | Continue |

## 10. False positives

- **People and programs with an old password**: a service, scheduled task or mapped drive
  still using a changed password (DET-027), automation with an outdated SSH key (DET-039), a
  user who has forgotten a password. The account is real, the source is a known machine and
  the failures repeat at a steady rate.
- **Shared sources**: a terminal server or VPN concentrator, where many users mistype
  passwords from one address, can look like spraying (DET-004).
- **Scanners and monitoring** that test logins with stale credentials.
- **In the lab**, every real failure in the window came from ATK-001 (`soclab-guess1` to
  `soclab-guess8`); the Windows failures were the replay's synthetic events.

## 11. Escalation

- Tier 1 to Tier 2: any DET-028; any source inside the network; guesses at real account
  names; more than one target.
- Tier 2 to the incident manager: a successful logon with a privileged account; activity
  after the login (PB-003-Q3); several targets reached.
- Tell the owner of the target (`owner` in `assets.yml`) before blocking an address their
  users or partners may need, and the service desk before unlocking or resetting accounts.

## 12. Containment

Preserve evidence first (section 6). Then work down this checklist. **Every step is NOT
TESTED in the lab**: written from the lab's scripts and standard commands, not rehearsed as
a response. Record the time and who approved each (section 16).

- [ ] **Block the source where it enters**: at the edge firewall for an outside address; on
  a Windows target
  `New-NetFirewallRule -DisplayName "IR-<case> block <address>" -Direction Inbound -RemoteAddress <address> -Action Block`;
  on a Linux target with ufw active (`sudo ufw status`), `sudo ufw insert 1 deny from <address>`.
- [ ] **Disable each account with a successful logon** and end its sessions:
  `Disable-LocalUser -Name <name>` on Windows (then `quser` and `logoff <session id>`), or
  `sudo usermod --lock --expiredate 1 <name>` on Linux (which also stops key logins), then
  `loginctl terminate-user <name>`.
- [ ] **If the source is one of our machines, contain it too** (PB-006 section 12). In the
  lab the source was soc-siem01, which ATK-001 uses as the attacking machine; isolating the
  SIEM stops all monitoring, so it is only done for real.

## 13. Eradication

**NOT TESTED** (as section 12). Work down the checklist once the evidence is stored:

- [ ] **Reset the password** of every account that logged in after failures, and of every
  account that shares that password elsewhere.
- [ ] **Remove anything the session added**: SSH keys (`~/.ssh/authorized_keys`, PB-005-Q4),
  cron jobs and services (PB-005), accounts and group changes (PB-004, PB-012).
- [ ] **Reduce the attack surface**: key-only SSH (`PasswordAuthentication no` in
  `sshd_config`), no remote logon for accounts that do not need it, an account lockout policy
  on Windows.
- [ ] **For lab tests**: `sudo ./atk-001-ssh-bruteforce.sh cleanup --yes` on the target
  (removes `soclab-victim`) and on the attacking machine (removes the simulation key); used
  in the lab runs.

## 14. Recovery

**NOT TESTED** (as section 12). Work down the checklist, then walk the case through the
tabletop below before closing:

- [ ] **Re-enable accounts** only after the password is reset and the owner has confirmed it.
- [ ] **Lift temporary blocks** once the source is explained or cleaned; keep edge blocks for
  outside addresses.
- [ ] **Watch the source and accounts**: re-run PB-002-Q1 to Q3 with `--since` set to the end
  of containment.

### Tabletop walkthrough (NOT TESTED)

A paper exercise: the team reads the response aloud against a worked example and confirms
each step is possible and in the right order. **No command is run.** Suggested scenario,
based on the lab's ATK-001 run:

1. **Trigger.** A DET-027 alert (rule 100504) fires for eight failed logons against one
   account, followed by a DET-028 alert (rules 101002, 101003): a success right after the
   failures, on `corp-lnx01` from `10.10.20.5`.
2. **Triage (section 3).** Confirm the burst and the success (Q1-Q3). Check the simulation
   markers (section 10): the lab's only failure-then-success is ATK-001, whose source is
   soc-siem01 (the attacking machine). Decide whether this is that simulation or a real
   attempt.
3. **Severity (section 4).** A single Linux server; a confirmed success on a real account
   raises the priority. Agree the number from the table.
4. **Containment (section 12).** Block the source, disable the account that succeeded and end
   its sessions. Note the special case: the lab source is the SIEM itself, which is never
   isolated except for real.
5. **Eradication (section 13).** Reset the account and any sharing its password; remove any
   SSH key or cron job added during the session (PB-005-Q4).
6. **Recovery (section 14).** Re-enable the account with the owner present, lift temporary
   blocks, re-run Q1-Q3 from the end of containment.
7. **Closure (section 15).** Record the classification (simulation ATK-001 / real), the
   accounts reset and the evidence in the template (section 16).

Decision points to rehearse: when a source that is one of our own machines may be isolated;
whether a success is the attacker or the real owner logging in afterwards; the lockout and
key-only policy that would stop a repeat.

## 15. Closure criteria

- Every source is identified and classified (simulation, benign, real).
- For every account: no successful logon after failures, or PB-003 completed for it.
- Blocks, disabled accounts and resets are recorded with times and approvals.
- No new DET-004, DET-027, DET-039 or DET-028 alert from the source since containment.
- Evidence stored with hashes; report written.

## 16. Documentation template

```text
Case:                      PB-002 / <case number>
Alert(s):                  <rule, DET, time UTC, alert id>
Source address(es):        <address, owner, internal or external>
Targets:                   <computer, service (SSH, RDP, SMB)>
Accounts tried:            <names, count, real or not>
Failure reasons:           <Invalid user / Failed password / subStatus codes>
Successful logons:         <account, time UTC, method (password, key)>
Other activity by source:  <Q4 destinations and ports>
Simulation check:          <ATK-001 run time / replay case / none found>
Classification:            simulation | benign true positive | false positive | true positive
Priority:                  <computed> -> <final, reason>
Evidence:                  <file, SHA-256, stored at>
Actions:                   <time UTC, action, by, approved by>
Closure:                   <criteria met, date, by>
```
