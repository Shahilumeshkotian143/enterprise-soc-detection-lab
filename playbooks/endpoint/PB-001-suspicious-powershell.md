# PB-001 Suspicious PowerShell

| Field | Value |
|---|---|
| Playbook | PB-001 Suspicious PowerShell |
| Detections | DET-005 (rule 100110; VALIDATED), DET-006 (rule 100111; PARTIALLY VALIDATED), DET-054 (rule 101005; PARTIALLY VALIDATED) |
| ATT&CK | T1059.001 Command and Scripting Interpreter: PowerShell; T1027.010 Obfuscated Files or Information: Command Obfuscation; T1105 Ingress Tool Transfer; T1071.001 Application Layer Protocol: Web Protocols |
| Platforms | Windows |
| Searches | [`PB-001-suspicious-powershell.json`](../queries/PB-001-suspicious-powershell.json), last run in [`query-results.md`](../query-results.md#pb-001) |
| Status | PARTIALLY VALIDATED: the four searches are TESTED (run against the lab SIEM on 2026-12-22, 06:37 UTC); the response steps are NOT TESTED |
| Lab activity in the results | LIVE-W02 (an encoded command on corp-ws01), the lab's own management commands, and the replay cases of DET-005, DET-006 and DET-054 |

Common process: [`incident-handling.md`](../incident-response/incident-handling.md).

## 1. Alert description

PowerShell is the scripting shell built into Windows. Attackers like it because it is
already installed, trusted and able to do almost anything: download a file, run it from
memory, read credentials, move to other machines.

- **DET-005** (rule 100110): `powershell.exe` or `pwsh.exe` started with an encoded command:
  `-EncodedCommand` or any of its abbreviations (`-e`, `-ec`, `-enc` ...), written with `-`
  or `/`, followed by at least 16 Base64 characters. The command line then shows only
  Base64 text, which hides what runs from anyone reading process lists. Source: Sysmon
  Event ID 1.
- **DET-006** (rule 100111): a PowerShell script block that downloads content and runs it,
  for example `IEX` (Invoke-Expression) together with `DownloadString`, `Invoke-WebRequest`
  or `Net.WebClient`, or `DownloadFile` followed by `Start-Process`. Source: PowerShell
  Event ID 4104 (script block logging), which records the code after decoding, so it also
  sees what an encoded command contained.
- **DET-054** (rule 101005): a network connection (Sysmon Event ID 3) made by the same
  process (the same Sysmon process GUID) that raised DET-005, DET-006 or DET-022 within the
  previous 5 minutes. Script block events carry no process GUID, so in practice it joins
  the process-creation detections.

## 2. Business impact

PowerShell runs with the rights of the account that started it. On a workstation that means
the user's files, the user's mail and the credentials cached in the session; on an
administrator's machine it can mean the whole domain. Download-and-run (DET-006) brings code
from outside onto the machine, often the first stage of ransomware or of a remote-control
tool. A confirmed case is at least a compromised machine and, until shown otherwise, a
compromised account.

## 3. Triage

1. Read the alert: computer (`agent.name` and `data.win.system.computer`), account
   (`data.win.eventdata.user`), parent program (`parentImage`, `parentCommandLine`) and the
   command line.
2. Decode an encoded command before judging it. It is Base64 of UTF-16LE text:
   in PowerShell `[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('<text>'))`,
   in Python `base64.b64decode('<text>').decode('utf-16-le')`. Decode on the analyst's
   machine; never run the decoded text.
3. Decide whether it is a simulation ([section 3 of incident-handling.md](../incident-response/incident-handling.md#3-simulation-or-real-compromise)).
   LIVE-W02's decoded command starts with a check for the lab marker and prints
   `SOC lab LIVE-W02: encoded command test`.
4. Judge the parent: `cmd.exe` or `sshd.exe` started by a known management tool is
   different from Word, Excel, Outlook, a browser, `wscript.exe` or `mshta.exe` starting
   PowerShell.
5. Look for what PowerShell actually ran (Event ID 4104, search PB-001-Q3) and whether it
   connected anywhere (search PB-001-Q4, DET-054).
6. Set the priority (section 4 below) and open the case record.

## 4. Severity

Generated from the rule levels in [`detections/wazuh/`](../../detections/wazuh/) and the
priority formula of `soclab enrich` (rule level x asset criticality):

| Rule | Detection | Platform | Level | Severity | Criticality 2 (corp-ws01) | Criticality 3 (corp-lnx01, unlisted machines) | Criticality 4 (corp-adm01) | Criticality 5 (corp-dc01, soc-siem01) |
|---|---|---|---|---|---|---|---|---|
| 100110 | DET-005 | Windows | 12 | high | P3 (24) | P2 (36) | P2 (48) | P1 (60) |
| 100111 | DET-006 | Windows | 13 | critical | P3 (26) | P2 (39) | P1 (52) | P1 (65) |
| 101005 | DET-054 | Windows | 14 | critical | P3 (28) | P2 (42) | P1 (56) | P1 (70) |

On the lab workstation every PowerShell alert starts as P3. Raise it to at least P2 when the
decoded command downloads or runs code, when PowerShell connected outside the lab network,
or when the account is an administrator (incident-handling.md, section 4).

## 5. Checklist

- [ ] Alert read: computer, account, parent, command line, time (UTC)
- [ ] Encoded command decoded and recorded in the case
- [ ] Simulation check done and recorded
- [ ] PB-001-Q1 to Q4 run for the computer and the case window
- [ ] Script blocks (4104) of the same minutes read
- [ ] Network connections by PowerShell checked (DET-054, Sysmon 3, Zeek)
- [ ] Files written by the process checked (Sysmon Event ID 11)
- [ ] Same command line or parent searched on other computers
- [ ] Priority set, escalated if needed
- [ ] Evidence preserved before any containment
- [ ] Containment, eradication and recovery done and recorded (real cases)

## 6. Evidence

Collect in this order, recording time, command and hash (incident-handling.md, section 6):

1. The alert as JSON, and the search results for the case:
   `python playbooks/run_queries.py --state-dir <dir> --playbook PB-001 --param host=<agent> --since <start> --until <end> --results case-PB-001.json --markdown case-PB-001.md`.
2. If the process is still running: its process tree and connections
   (`Get-CimInstance Win32_Process -Filter "ProcessId=<pid>"`, `Get-NetTCPConnection -OwningProcess <pid>`),
   and a live snapshot of the VM (`VBoxManage snapshot <vm> take ir-<case> --live`). NOT TESTED.
3. The event logs: `.\Export-LabEvents.ps1 -Hours 24 -Zip` from `scripts/powershell/`
   (tested on corp-ws01). Its default channels include Security, Sysmon and
   PowerShell/Operational; it writes a `manifest.json` with the event count, time range and
   SHA-256 of every file, and with `-Zip` prints the archive's SHA-256. It only reads the
   logs.
4. Any file the decoded command downloaded or wrote: path, `Get-FileHash -Algorithm SHA256`,
   and a copy in the evidence folder, never opened on the analyst's machine.

## 7. Log sources

| Source | Event | What it gives | In the lab |
|---|---|---|---|
| Sysmon/Operational | Event ID 1 (process created) | command line, parent, account, SHA-256, process GUID | Sysmon 15.31 with [`sysmonconfig-soclab.xml`](../../infrastructure/sysmon/sysmonconfig-soclab.xml): every process except three noisy ones |
| Sysmon/Operational | Event ID 3 (network connection) | destination address and port per process | recorded for `powershell.exe`, `pwsh.exe` and other programs attackers use, programs in user-writable folders and some remote-access ports |
| Sysmon/Operational | Event ID 11 (file created) | files the process wrote | only startup folders, task files, and program or script files under `\Users\`, `\Windows\Temp\` or `\ProgramData\` |
| PowerShell/Operational | Event ID 4104 (script block) | the code PowerShell ran, after decoding | turned on by `Set-LabLogging.ps1` |
| Security | Event ID 4688 (process created) | a second record of the command line | the Process Creation subcategory and its command lines are turned on by `Set-LabLogging.ps1` |
| Zeek conn and http | connection and HTTP logs | what the machine sent and received | sensor on soc-siem01 |

## 8. Queries

All four searches ran on 2026-12-22 (06:37 UTC) over 2026-12-21 00:00 to 2026-12-22 06:37 UTC
with `host=corp-ws01` (Q2 to Q4; Q1 covers every computer); the full results are in
[`query-results.md`](../query-results.md#pb-001). For a case, run them with the case's
values and window (section 6).

- **PB-001-Q1** (alerts): which computers and accounts raised the three detections.
  Result: 48 alerts. 29 on `soc-siem01` are the replay's synthetic events (accounts such as
  `SOCLAB\u-det054p`); 19 on `corp-ws01`, all DET-005, all by `CORP-WS01\socadmin`.
  Decoding them showed 3 from LIVE-W02 and 16 from the lab's management tool `labctl`, which
  sends every PowerShell command to the Windows VM as `-EncodedCommand` over SSH (see
  `infrastructure/virtualbox/labctl.py`).
- **PB-001-Q2** (archives): every PowerShell start on the computer, by parent and account.
  Result: 47 starts. Accounts: `CORP-WS01\socadmin` 46, `NT AUTHORITY\SYSTEM` 1. Parents:
  `cmd.exe` 46 (the shell of the SSH session), `svchost.exe` 1. 19 had an encoded command.
- **PB-001-Q3** (archives): script block logging. Result: 2,562 blocks; 2,208 at level 3
  (Warning) and 354 at level 5 (Verbose); 2,507 came from the command line or generated code
  rather than a file. In a sample of 400 Warning blocks the most common (83) was PowerShell's
  own generated wrapper code for CIM-based modules (variables named `$__cmdletization_...`):
  Warning level alone does not make a block malicious.
- **PB-001-Q4** (archives): network connections made by PowerShell. Result: 4, all to the
  manager 10.10.20.5 on TCP 1514 and 1515 at 05:09-05:10 UTC, while the lab's PowerShell
  scripts were being tested; `Get-LabHealth.ps1` checks exactly those two ports.

## 9. Decision points

| Question | If yes | If no |
|---|---|---|
| Does the decoded command match a lab test or a known management tool, at a recorded time? | Benign or simulation: record the evidence, close (section 15) | Continue as real |
| Was the parent an Office program, a browser, a script host or an unknown program? | Likely initial access: raise to P2 or P1, run PB-009 as well | Continue |
| Did the code download or run anything (4104, DET-006)? | Find the file and the source address; run PB-008 for the address | Continue |
| Did PowerShell connect outside the lab network (Q4, Zeek)? | Treat as command and control: PB-008, contain the computer | Continue |
| Does the same command line or parent appear on other computers? | Scope widens: one case, several machines, P1 | Single machine |
| Is the account an administrator? | Run PB-004 and PB-012 for the account; P1 | Continue |

## 10. False positives

- **Management tools that send encoded commands.** In the lab, 16 of the 19 real DET-005
  alerts were `labctl` working over SSH (parent `cmd.exe`, account `socadmin`). Software
  deployment and configuration tools do the same. Do not exclude a whole tool by name; if
  tuning is needed, exclude the exact parent chain and account, and record it in the
  detection's `tuning_history` in [`detections/metadata/`](../../detections/metadata/).
- **Warning-level script blocks.** PowerShell marks its own generated module code as
  Warning; judge the text of the block, not its level.
- **Administrators' scripts** that download from an internal repository (DET-006). Confirm
  the address and the change record with the system owner.

## 11. Escalation

- Tier 1 to Tier 2: any case not closed as benign or simulation within triage; at once if
  the decoded command downloads, runs code, connects outside, or the account is an
  administrator.
- Tier 2 to the incident manager: P1; more than one computer; any sign of credential theft
  (PB-009) or command and control (PB-008); before isolating a machine someone works on.
- Inform the system owner (the `owner` of the computer in `assets.yml`) before containment
  that interrupts the user.

## 12. Containment

Preserve evidence first (section 6). Then work down this checklist, in order of how much it
disrupts the person at the machine. **Every step here is NOT TESTED in the lab**: written
from the lab's scripts and standard Windows commands, not rehearsed as a response. Tick each
box and record the time and who approved it in the template (section 16).

- [ ] **Stop the process** if it still runs and is confirmed malicious, after its tree and
  connections are recorded (Q3, Q4): `Stop-Process -Id <pid> -Force`.
- [ ] **Block the remote address** on the computer:
  `New-NetFirewallRule -DisplayName "IR-<case> block" -Direction Outbound -RemoteAddress <address> -Action Block`.
- [ ] **Disable any account involved**: `Disable-LocalUser -Name <account>` (local
  accounts), then end its sessions (`quser`, then `logoff <session id>`).
- [ ] **Isolate the VM** from the lab network: `VBoxManage controlvm <vm> setlinkstate2 off`
  (adapter 2 is the lab network). Adapter 1 is VirtualBox NAT, the VM's route to the host and
  beyond, which also carries labctl's SSH: turn it off too with `setlinkstate1 off` if the
  machine may reach outside, accepting that labctl then loses its connection.

## 13. Eradication

**NOT TESTED** (as section 12). Work down the checklist once the evidence is stored:

- [ ] **Remove what the decoded command installed**: files (after hashing and copying them),
  scheduled tasks and services (PB-005), new accounts (PB-012).
- [ ] **Reset the password** of every account used on the machine since the first malicious
  event; treat cached credentials as stolen if the code touched LSASS (PB-009, DET-025).
- [ ] **For lab simulations only**, run `Clear-LabTest.ps1` (the script itself is TESTED on
  corp-ws01; its use as a response step is not): it removes objects named `soclab-...` that
  were not in the baseline taken by `Initialize-LabTest.ps1` and lists anything else new for
  review. Run `-WhatIf` first.

## 14. Recovery

**NOT TESTED** (as section 12). Work down the checklist, then walk the case through the
tabletop below before closing:

- [ ] **Reconnect the machine** (`setlinkstate2 on`) only after eradication, and watch it:
  re-run PB-001-Q1 to Q4 for the computer with `--since` set to the reconnection time.
- [ ] **Confirm logging still works**: `Test-LabTelemetry.ps1 -GenerateTestEvent` (the script
  is TESTED on corp-ws01) checks that the events these detections need are written, that the
  agent is connected and set up to send them, and that 4688 still carries the command line;
  whether they arrived in the SIEM is checked on the manager side by
  `tests/detection-validation/telemetry_check.py`.
- [ ] **If anything is in doubt, rebuild the VM** from the repository rather than cleaning
  it: `python infrastructure/virtualbox/labctl.py destroy <vm>`, then `create <vm>` with the
  options in [`labctl.py`](../../infrastructure/virtualbox/labctl.py) (the Windows VM needs
  `--iso` and `--accept-eula`). Destroying deletes the disks: only after the evidence is
  stored.

### Tabletop walkthrough (NOT TESTED)

A paper exercise: the team reads the response aloud against a worked example and confirms
each step is possible and in the right order. **No command is run.** Suggested scenario,
drawn from the kind of activity the lab produces:

1. **Trigger.** A DET-005 alert (rule 100110) fires on `corp-ws01` for `powershell.exe`
   started with `-EncodedCommand`, parent `cmd.exe`.
2. **Triage (section 3).** Decode the command and read the 4104 script blocks around it
   (Q2); it resolves to a one-line downloader. Check the simulation markers (section 10): is
   this LIVE-W02 or a recorded Atomic test? Assume no LIVE case and no lab marker: treat it
   as a real true positive.
3. **Severity (section 4).** corp-ws01 is criticality 3; an administrator account plus an
   outside download raises the priority. Agree the number from the table.
4. **Containment (section 12).** Record the process tree and connections (Q3, Q4), then tick
   the checklist with the system owner informed first (section 11): stop the process, block
   the address, disable the account if it is not the responder's own way in, isolate
   adapter 2.
5. **Eradication (section 13).** Remove the downloaded file (hash and keep a copy first),
   reset the account, and check for a scheduled task or Run key left behind (PB-005, PB-007).
6. **Recovery (section 14).** Reconnect, re-run Q1-Q4 from the reconnection time, confirm
   telemetry with `Test-LabTelemetry.ps1`. If the code reached LSASS, pivot to PB-009.
7. **Closure (section 15).** Record the decoded command, the classification, the evidence
   hashes and the actions in the template (section 16).

Decision points to rehearse: who authorises isolating a machine in use (section 11); when to
escalate to the incident manager (more than one computer, any sign of credential theft or
command and control); how to separate a simulation from a real compromise before containing.

## 15. Closure criteria

- The decoded command is recorded and explained.
- Classification recorded: simulation (with the LIVE case and run time), benign (with the
  tool and the owner's confirmation) or real.
- For real cases: no new PowerShell alert or outside connection from the computer since
  containment; every account used is reset; the source of the code is found.
- Evidence stored with hashes; report written; tuning recorded if a benign pattern was
  found.

## 16. Documentation template

```text
Case:                      PB-001 / <case number>
Alert(s):                  <rule, DET, time UTC, alert id>
Computer / account:        <agent name> / <DOMAIN\account>
Parent process:            <parentImage> <parentCommandLine>
Decoded command:           <text, or "not encoded">
Script blocks reviewed:    <count, time range, notable content>
Network connections:       <destination:port, time> (Q4, Zeek)
Simulation check:          <LIVE case and run window / lab markers / none found>
Classification:            simulation | benign true positive | false positive | true positive
Priority:                  <computed> -> <final, reason>
Evidence:                  <file, SHA-256, stored at>
Actions:                   <time UTC, action, by, approved by>
Closure:                   <criteria met, date, by>
```
