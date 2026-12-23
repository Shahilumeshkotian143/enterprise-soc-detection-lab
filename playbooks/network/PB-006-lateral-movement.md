# PB-006 Lateral Movement

| Field | Value |
|---|---|
| Playbook | PB-006 Lateral Movement |
| Detections | DET-033 (rule 100701; PARTIALLY VALIDATED), DET-034 (rule 100702; PARTIALLY VALIDATED), DET-035 (rule 100703; PARTIALLY VALIDATED), DET-036 (rule 100704; PARTIALLY VALIDATED), DET-037 (rule 100708; PARTIALLY VALIDATED), DET-038 (rule 101004; PARTIALLY VALIDATED), DET-032 (rule 100911; VALIDATED) |
| ATT&CK | T1021.002 Remote Services: SMB/Windows Admin Shares; T1569.002 System Services: Service Execution; T1021.006 Remote Services: Windows Remote Management; T1047 Windows Management Instrumentation; T1021.001 Remote Services: Remote Desktop Protocol; T1021 Remote Services; T1078.002 Valid Accounts: Domain Accounts; T1046 Network Service Discovery |
| Platforms | Windows, Network |
| Searches | [`PB-006-lateral-movement.json`](../queries/PB-006-lateral-movement.json), last run in [`query-results.md`](../query-results.md#pb-006) |
| Status | PARTIALLY VALIDATED: the four searches are TESTED (run against the lab SIEM on 2026-12-22, 06:37 UTC); the response steps are NOT TESTED |
| Lab activity in the results | ATK-010 (corp-lnx01 probes 40 closed ports of the simulated outside server 203.0.113.50), ATK-001's SSH connections from soc-siem01 to corp-lnx01, labctl's own SSH sessions to corp-ws01, and the replay cases of DET-033 to DET-038 |

Common process: [`incident-handling.md`](../incident-response/incident-handling.md).

## 1. Alert description

*Lateral movement* is an attacker using one compromised computer to reach others, usually
with stolen credentials and the same remote administration tools that administrators use.
Most of these detections therefore look at *where a command arrived* on the target.

- **DET-033** (rule 100701): the administrative share `ADMIN$` or `C$` was accessed
  (Security 5140) by an account that is not a computer account: the first step of copying a
  program to another computer.
- **DET-034** (rule 100702): a new service (System 7045) whose program is `PSEXESVC`, lies in
  `ADMIN$`, or uses a network path to `127.0.0.1` or to another computer's `ADMIN$` or `C$`:
  how PsExec and similar tools run a program remotely.
- **DET-035** (rule 100703): any process whose parent is `wsmprovhost.exe`, the host of
  PowerShell Remoting (WinRM) sessions.
- **DET-036** (rule 100704): the WMI provider host (`wmiprvse.exe`) started a shell, a script
  host, `rundll32` or `regsvr32`: remote command execution through WMI.
- **DET-037** (rule 100708): a Remote Desktop logon from an address that is not an
  administration workstation (see PB-003).
- **DET-038** (rule 101004): one account logging on remotely to several computers within 5
  minutes (see PB-003).
- **DET-032** (rule 100911): a port scan seen by Zeek: twenty failed or half-open connections
  (states `S0`, `REJ`, `RSTOS0`, `SH`) from one source within 60 seconds, where earlier
  attempts went to a different port from the newest one. Silent for 60 seconds after firing.
  Scanning is how an attacker finds the next target.

## 2. Business impact

Each computer reached gives the attacker new credentials and data, and the chance to reach
the systems that matter most (domain controllers, file servers, backups). The longer
movement goes on, the larger and costlier the clean-up: one compromised workstation is a
rebuild; a compromised domain can mean rebuilding the identity infrastructure.

## 3. Triage

1. Read the alert from the target's side: which computer received what (share access,
   service, remote shell, logon), from which source address, as which account.
2. Find the source computer and the account: is the account an administrator who normally
   works from that source, at that time? (PB-006-Q2: remote logons; logon type 3 is network
   access such as shares, PsExec and WMI, type 10 is Remote Desktop.)
3. List every computer the source reached (PB-006-Q3, Zeek) and every computer the account
   reached (PB-006-Q2, `accounts_by_computers_reached`).
4. On each target, look for what arrived (PB-006-Q4): administrative share access, new
   services, shells started by `wsmprovhost.exe` or `wmiprvse.exe`.
5. Work backwards to the first computer: how was *it* compromised (PB-001, PB-003, PB-009)?
6. Decide whether it is a simulation ([section 3 of incident-handling.md](../incident-response/incident-handling.md#3-simulation-or-real-compromise)):
   the replay's computers are `h-<case>` with addresses in 10.66.0.0/16; ATK-010 probes only
   the simulated server 203.0.113.50.

## 4. Severity

Generated from the rule levels in [`detections/wazuh/`](../../detections/wazuh/) and the
priority formula of `soclab enrich` (rule level x asset criticality):

| Rule | Detection | Platform | Level | Severity | Criticality 2 (corp-ws01) | Criticality 3 (corp-lnx01, unlisted machines) | Criticality 4 (corp-adm01) | Criticality 5 (corp-dc01, soc-siem01) |
|---|---|---|---|---|---|---|---|---|
| 100701 | DET-033 | Windows | 10 | medium | P3 (20) | P2 (30) | P2 (40) | P1 (50) |
| 100702 | DET-034 | Windows | 13 | critical | P3 (26) | P2 (39) | P1 (52) | P1 (65) |
| 100703 | DET-035 | Windows | 10 | medium | P3 (20) | P2 (30) | P2 (40) | P1 (50) |
| 100704 | DET-036 | Windows | 12 | high | P3 (24) | P2 (36) | P2 (48) | P1 (60) |
| 100708 | DET-037 | Windows | 10 | medium | P3 (20) | P2 (30) | P2 (40) | P1 (50) |
| 101004 | DET-038 | Windows | 12 | high | P3 (24) | P2 (36) | P2 (48) | P1 (60) |
| 100911 | DET-032 | Network | 10 | medium | P3 (20) | P2 (30) | P2 (40) | P1 (50) |

DET-032 alerts come from the sensor on soc-siem01, but `soclab enrich` scores them against
the scanning computer's address, so a scan from corp-lnx01 is P2 (30). Treat any confirmed
movement towards a domain controller or the SIEM as P1.

## 5. Checklist

- [ ] Target, source, account, mechanism (share, service, WinRM, WMI, RDP, scan), time (UTC)
- [ ] Account's normal use checked (owner, admin workstation, change record)
- [ ] PB-006-Q1 to Q4 run for the source and the case window
- [ ] Every computer reached by the source and by the account listed
- [ ] What arrived on each target listed (Q4)
- [ ] First compromised computer found, and how
- [ ] Simulation check done and recorded
- [ ] Priority set, escalated if needed
- [ ] Evidence preserved on source and targets before isolation

## 6. Evidence

1. The alerts as JSON, and the case searches:
   `python playbooks/run_queries.py --state-dir <dir> --playbook PB-006 --param srcip=<address> --since <start> --until <end> --results case-PB-006.json --markdown case-PB-006.md`.
2. On each Windows target and the source, before isolation (NOT TESTED): open sessions
   `Get-SmbSession` and `quser`; connections `Get-NetTCPConnection -State Established`; new
   services `sc.exe qc <name>` and the service program with `Get-FileHash -Algorithm SHA256`;
   then `.\Export-LabEvents.ps1 -Hours 24 -Zip` (TESTED on corp-ws01; includes Security,
   System, Sysmon and WMI-Activity).
3. A live VM snapshot of the source if memory may matter:
   `VBoxManage snapshot <vm> take ir-<case> --live` (NOT TESTED).
4. Zeek connection records of the source for the whole case window (PB-006-Q3 output).

## 7. Log sources

| Source | Event | What it gives | In the lab |
|---|---|---|---|
| Security | 5140 | share accessed, account, source address | File Share, turned on by `Set-LabLogging.ps1` |
| Security | 4624 (types 3, 10) | remote logons, account, source address | Logon, `Set-LabLogging.ps1` |
| Security | 4697 | service installed (second source) | Security System Extension, `Set-LabLogging.ps1` |
| System | 7045 | service installed, program path | written by Windows without any audit setting |
| Sysmon/Operational | Event ID 1 | processes and their parents (`wsmprovhost.exe`, `wmiprvse.exe`) | every process except three noisy ones |
| Zeek conn | connection log | who connected to whom, on which port, with which result (`conn_state`) | sensor on soc-siem01, lab network |

## 8. Queries

All four searches ran on 2026-12-22 (06:37 UTC) over 2026-12-21 00:00 to 2026-12-22 06:37 UTC
with `srcip=10.10.20.5` (Q3; Q1, Q2 and Q4 cover every source); the full results are in
[`query-results.md`](../query-results.md#pb-006).

- **PB-006-Q1** (alerts): lateral-movement detections by source, account and target. Result:
  43 alerts (101004: 13, 100708: 8, 100701: 5, 100702: 5, 100703: 5, 100704: 4, and DET-032
  3). The only scanner was 10.10.20.20, corp-lnx01 running ATK-010. Every Windows source,
  target and account was the replay's (for example `u-det038p2` 7, `u-det038p` 6).
- **PB-006-Q2** (archives): remote logons on Windows. Result: 205. With a source address,
  only replay logons (for example 10.66.0.92 to `h-det038n` as `u-det038n`, 10 times, type 3).
  118 network logons had no source address: all `socadmin` on corp-ws01 through logon process
  `sshd`, labctl's own SSH sessions to the Windows VM. By computers reached, `u-det038p` (20
  logons, 4 computers) and `u-det038p2` (16, 4) lead: the DET-038 replay cases.
- **PB-006-Q3** (archives): internal computers the source connected to (Zeek). Result: 19:
  18 completed SSH connections to 10.10.20.20, 9 at 05:3x and 9 at 05:5x UTC (two ATK-001
  runs), and 1 ICMP message to 10.10.20.101 at 04:43:02 UTC. All 18 were on administration
  ports (SSH), which is the expected path from the SIEM in this lab and would need an
  explanation anywhere else.
- **PB-006-Q4** (archives): traces of remote execution on Windows targets. Result: 45, all
  synthetic (agent soc-siem01): 20 new services (`PSEXESVC`, `VendorAgent`, `WinUsb`,
  `updsvc`, 5 each), 15 remote shells (`WmiPrvSE.exe` starting `cmd.exe` 5 and `mofcomp.exe` 5,
  `wsmprovhost.exe` starting `HOSTNAME.EXE` 5) and 10 administrative share accesses (`ADMIN$`
  by `u-det033p`, `C$` by the computer account `CORP-WS01$`). No real service was installed
  on corp-ws01 in the window.

## 9. Decision points

| Question | If yes | If no |
|---|---|---|
| Is the activity a recorded lab test (replay names, ATK-010, labctl's SSH, run time)? | Simulation: record the evidence, close (section 15) | Continue as real |
| Is the account an administrator working from an administration workstation, with a change record? | Benign: record the reference; close | Continue |
| Did anything run on the target (new service, remote shell, process)? | Code execution: PB-009 on the target; contain source and target | Access only: still contain the account |
| Did the source or the account reach more than one computer? | Scope widens: P1, every computer is in the case | Single target |
| Is a domain controller, file server, backup server or the SIEM among the targets? | P1, incident manager at once | Continue |
| Can the first compromised computer be found? | Investigate it (PB-001, PB-003, PB-009) | Keep the scope open; search earlier windows |

## 10. False positives

- **Administrators and their tools**: PsExec (DET-034), PowerShell Remoting (DET-035),
  management software that uses WMI (DET-036), software deployment and backup tools that use
  `ADMIN$` and `C$` (DET-033), administrators working across servers (DET-038).
- **The lab's own management traffic**: 118 network logons on corp-ws01 without a source
  address are labctl's SSH sessions (`socadmin`, logon process `sshd`); soc-siem01 connecting
  to corp-lnx01 over SSH is the attacking side of ATK-001.
- **Scanners**: vulnerability scanners and monitoring systems trigger DET-032. A service that
  is down and retried on one port does not, because of the different-port condition.
- **Computer accounts** accessing `C$` (`CORP-WS01$` in the replay's negative case) are
  excluded from DET-033.

## 11. Escalation

- Tier 1 to Tier 2: any code execution on a target; any account on more than one computer;
  any movement from a workstation to a server.
- Tier 2 to the incident manager: more than one computer compromised; any privileged account
  involved; any domain controller, backup server or the SIEM reached.
- Tell the owners of the affected systems before isolating servers.

## 12. Containment

Preserve evidence first (section 6). Then work down this checklist. **Every step is NOT
TESTED in the lab**: written from the lab's scripts and standard commands, not rehearsed as
a response. Record the time and who approved each (section 16).

- [ ] **Isolate the source computer** from the lab network:
  `VBoxManage controlvm <vm> setlinkstate2 off`.
- [ ] **Disable the account used** (PB-003 section 12) and close its sessions on every
  target: `Close-SmbSession -ClientUserName <DOMAIN\name> -Force`, `logoff <session id>`.
- [ ] **Block remote administration ports** (445, 5985, 5986, 3389) between workstations with
  the host firewall, for example
  `New-NetFirewallRule -DisplayName "IR-<case> block SMB from <address>" -Direction Inbound -Protocol TCP -LocalPort 445 -RemoteAddress <address> -Action Block`.
- [ ] **Stop and disable services installed remotely** (PB-005 section 12).

## 13. Eradication

**NOT TESTED** (as section 12). Work down the checklist once the evidence is stored:

- [ ] **On every target**: remove services, tasks and files that arrived (PB-005 section 13),
  and look for persistence the attacker added.
- [ ] **Reset the passwords** of every account used for the movement, and of every account
  that logged on to a compromised computer (their credentials may have been taken from
  memory, PB-009, DET-025).
- [ ] **Rebuild computers where code ran with SYSTEM rights** rather than cleaning them.

## 14. Recovery

**NOT TESTED** (as section 12). Work down the checklist, then walk the case through the
tabletop below before closing:

- [ ] **Reconnect computers one at a time** (`setlinkstate2 on`), after eradication, and watch
  them: re-run PB-006-Q2 and Q3 with `--since` set to the reconnection time.
- [ ] **Restrict remote administration** to administration workstations (the list behind
  DET-037) so that the next attempt stands out.

### Tabletop walkthrough (NOT TESTED)

A paper exercise: the team reads the response aloud against a worked example and confirms
each step is possible and in the right order. **No command is run.** The lab has only one
Windows host, so lateral movement is represented by the synthetic replay (section 10);
rehearse against this hypothetical two-host case:

1. **Trigger.** A DET-033 alert (rule 100701) fires: `ADMIN$` on a second workstation was
   accessed by a user account, followed by a DET-034 alert (rule 100702) for a new
   `PSEXESVC` service on that target.
2. **Triage (section 3).** Confirm the share access and the service (Q1-Q3), the source
   address and the account. Check the simulation markers (section 10): synthetic events carry
   the `h-<case>` host names and `u-<case>` accounts: rule those out before treating it as
   real.
3. **Severity (section 4).** Movement between endpoints with a service running as SYSTEM;
   raise the priority and treat both the source and the target as compromised.
4. **Containment (section 12).** Isolate the source, close the account's SMB sessions on the
   target, block 445/5985/3389 between the workstations, stop the remote service.
5. **Eradication (section 13).** Remove the service and anything it dropped on the target,
   reset every account used, rebuild any host where code ran as SYSTEM.
6. **Recovery (section 14).** Reconnect one host at a time, re-run Q2, Q3 from the
   reconnection time, restrict remote administration to the admin-workstation list.
7. **Closure (section 15).** Record the path taken, the hosts touched, the classification and
   the evidence in the template (section 16).

Decision points to rehearse: how to tell stolen-credential movement from ordinary
administration; when memory credential theft (PB-009) forces a wider password reset; which
hosts must be rebuilt rather than cleaned.

## 15. Closure criteria

- Every computer reached is listed, investigated and cleaned or rebuilt.
- The first compromised computer and the way in are known.
- Every account used is reset; no new remote logon by them from unexpected sources.
- Evidence stored with hashes; report written.

## 16. Documentation template

```text
Case:                      PB-006 / <case number>
Alert(s):                  <rule, DET, time UTC, alert id>
Source computer / address: <name, address>
Account(s):                <name, privileged yes/no>
Targets:                   <computer, mechanism (share, service, WinRM, WMI, RDP), time UTC>
What arrived:              <services, processes, files> (Q4)
First compromised host:    <name, how, when>
Simulation check:          <ATK case / replay case / labctl / none found>
Classification:            simulation | benign true positive | false positive | true positive
Priority:                  <computed> -> <final, reason>
Evidence:                  <file, SHA-256, stored at>
Actions:                   <time UTC, action, by, approved by>
Closure:                   <criteria met, date, by>
```
