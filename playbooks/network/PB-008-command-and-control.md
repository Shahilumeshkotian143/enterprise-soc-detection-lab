# PB-008 Command and Control

| Field | Value |
|---|---|
| Playbook | PB-008 Command and Control |
| Detections | DET-049 (rule 100905; VALIDATED), DET-050 (rules 100906 and 100907; PARTIALLY VALIDATED), DET-056 (rule 101100; VALIDATED), DET-054 (rule 101005; PARTIALLY VALIDATED), DET-002 (rule 100102; PARTIALLY VALIDATED), DET-008 (rules 100113 and 100114; PARTIALLY VALIDATED) |
| ATT&CK | T1071.001 Application Layer Protocol: Web Protocols; T1571 Non-Standard Port; T1059.001 Command and Scripting Interpreter: PowerShell; T1105 Ingress Tool Transfer; T1140 Deobfuscate/Decode Files or Information; T1197 BITS Jobs |
| Platforms | Network (Zeek, Suricata), Windows, Linux |
| Searches | [`PB-008-command-and-control.json`](../queries/PB-008-command-and-control.json), last run in [`query-results.md`](../query-results.md#pb-008) |
| Status | PARTIALLY VALIDATED: the five searches are TESTED (run against the lab SIEM on 2026-12-22, 06:37 UTC); the response steps are NOT TESTED |
| Lab activity in the results | ATK-013 (a marker sent to TCP 4444 and one HTTP request with the user agent `soclab-beacon`; nothing is executed or received), ATK-007 (EICAR downloaded over HTTP), ATK-010 (port probes), ATK-011 (indicator lookup), ATK-012 (upload) and the benign case BENIGN-WEB, all from corp-lnx01 to the simulated server 203.0.113.50; the replay cases of DET-002, DET-008, DET-050 and DET-054 |

Common process: [`incident-handling.md`](../incident-response/incident-handling.md).

## 1. Alert description

*Command and control* (C2) is the channel through which an attacker's program on a
compromised computer receives instructions and sends results. Programs usually *beacon*:
they contact the server at intervals, often over HTTP so that the traffic looks ordinary,
sometimes on unusual ports, and they download further tools.

- **DET-049** (rule 100905): a Suricata alert whose signature ID is in the lab's range
  1000000-1000099 (marker URI, beacon user agent, EICAR in a response, port 4444, indicator
  domain). In a real environment the same pattern uses a threat-intelligence rule set.
- **DET-050** (rule 100906 on Zeek, 100907 on Windows Sysmon Event ID 3): a connection with
  data exchanged (or reset after it) to a port typical of attack tools: 1337, 4444, 5555,
  6666, 9001 or 31337.
- **DET-056** (rule 101100): the lab correlator (`soclab correlate`) found an endpoint
  detection and a network detection for the same machine within 600 seconds (10 minutes) of
  each other, in either order: two independent sensors pointing at one computer. It raises
  at most one alert per machine, endpoint rule and network rule per window; related alerts
  are not grouped into one yet.
- **DET-054** (rule 101005): PowerShell that raised a detection then made a network
  connection (see [PB-001](../endpoint/PB-001-suspicious-powershell.md)).
- **DET-002** (rule 100102): a file of an executable, script, installer, disk-image or
  shortcut type saved with the internet-zone mark (`Zone.Identifier`, `ZoneId=3`; Sysmon
  Event ID 15).
- **DET-008** (rules 100113, 100114): `certutil` used to download or decode
  (`-urlcache`, `-decode`, `-decodehex`, `-encode`, `-verifyctl`), or `bitsadmin` used to
  transfer (`/transfer`, `/addfile`, `/SetNotifyCmdLine`): built-in Windows tools abused to
  fetch the next stage.

## 2. Business impact

A working C2 channel means the attacker controls the computer remotely, now and later: they
can run anything the infected account can, move to other computers (PB-006) and take data
out (PB-010). Every hour the channel stays open increases what can be lost; cutting it is
usually the first containment step.

## 3. Triage

1. Identify the local computer and the remote address: from the alert (`data.src_ip` and
   `data.dest_ip` for network alerts; `data.asset` for DET-056) or PB-008-Q1.
2. Look at the traffic over time (PB-008-Q2, `per_hour`): connections spread evenly over many
   hours suggest automated beaconing; a single burst suggests one action.
3. Read the content: signatures (Q3) and HTTP requests (Q4). A fixed path requested again and
   again is a check-in; an unusual user agent names or hides the program; POST requests send
   data out.
4. Find the program: on Windows with Sysmon Event ID 3 (PB-008-Q5); on Linux the lab records
   no network connections per process, so look on the server (section 6).
5. Check the remote address: who owns it, whether other computers talk to it (Q2 `sources`),
   and whether it resolves from a suspicious domain (PB-007).
6. Decide whether it is a simulation ([section 3 of incident-handling.md](../incident-response/incident-handling.md#3-simulation-or-real-compromise)):
   203.0.113.50 is a documentation address (RFC 5737) used only by the lab's simulated
   server; signature names start with `SOCLAB TEST`.

## 4. Severity

Generated from the rule levels in [`detections/wazuh/`](../../detections/wazuh/) and the
priority formula of `soclab enrich` (rule level x asset criticality):

| Rule | Detection | Platform | Level | Severity | Criticality 2 (corp-ws01) | Criticality 3 (corp-lnx01, unlisted machines) | Criticality 4 (corp-adm01) | Criticality 5 (corp-dc01, soc-siem01) |
|---|---|---|---|---|---|---|---|---|
| 100905 | DET-049 | Network | 12 | high | P3 (24) | P2 (36) | P2 (48) | P1 (60) |
| 100906 | DET-050 | Network | 9 | medium | P3 (18) | P3 (27) | P2 (36) | P2 (45) |
| 100907 | DET-050 | Windows | 9 | medium | P3 (18) | P3 (27) | P2 (36) | P2 (45) |
| 101100 | DET-056 | Endpoint and network | 14 | critical | P3 (28) | P2 (42) | P1 (56) | P1 (70) |
| 101005 | DET-054 | Windows | 14 | critical | P3 (28) | P2 (42) | P1 (56) | P1 (70) |
| 100102 | DET-002 | Windows | 7 | medium | P4 (14) | P3 (21) | P3 (28) | P2 (35) |
| 100113 | DET-008 | Windows | 12 | high | P3 (24) | P2 (36) | P2 (48) | P1 (60) |
| 100114 | DET-008 | Windows | 12 | high | P3 (24) | P2 (36) | P2 (48) | P1 (60) |

DET-056 is scored against the machine it names (`data.asset`), not the SIEM that raised it.
Raise to P1 when the channel is confirmed (regular check-ins, commands or data in the
traffic) or when several computers talk to the same server.

## 5. Checklist

- [ ] Local computer, remote address, port, protocol, time (UTC)
- [ ] PB-008-Q1 to Q5 run for the remote address and the case window
- [ ] Traffic pattern read: interval, volume in and out, connection states
- [ ] Content read: signatures, HTTP paths, user agents, methods
- [ ] Program behind the traffic identified and hashed
- [ ] Other computers talking to the address listed
- [ ] Remote address and domain checked (owner, PB-007)
- [ ] Simulation check done and recorded
- [ ] Priority set, escalated if needed
- [ ] Evidence preserved before blocking (a blocked channel cannot be watched)

## 6. Evidence

1. The alerts as JSON, and the case searches:
   `python playbooks/run_queries.py --state-dir <dir> --playbook PB-008 --param remote_ip=<address> --since <start> --until <end> --results case-PB-008.json --markdown case-PB-008.md`.
2. Windows (NOT TESTED): connections `Get-NetTCPConnection -RemoteAddress <address>` (gives
   the owning process ID), the process `Get-CimInstance Win32_Process -Filter
   "ProcessId=<pid>"`, its file with `Get-FileHash -Algorithm SHA256`; BITS jobs
   `Get-BitsTransfer -AllUsers`; then `.\Export-LabEvents.ps1 -Hours 24 -Zip` (TESTED on
   corp-ws01; includes Sysmon and Bits-Client/Operational).
3. Linux (NOT TESTED): `sudo ss -tupn` (connections with their process), the program's file
   with `sha256sum`, and `sudo ausearch -k soclab_exec --start <date> <time> --raw` for what
   the login users started.
4. A live VM snapshot before the program is stopped, if memory may matter:
   `VBoxManage snapshot <vm> take ir-<case> --live` (NOT TESTED).

## 7. Log sources

| Source | Event | What it gives | In the lab |
|---|---|---|---|
| Zeek conn | connection log | addresses, ports, bytes each way, duration, `conn_state` | sensor on soc-siem01, lab network only |
| Zeek http | HTTP log | method, host, path, user agent, status, body sizes | same |
| Suricata | EVE alerts | signature matches on content | lab rules in the 1000000-1000099 range |
| Sysmon/Operational | Event IDs 3, 15, 1 | program behind a connection; downloaded files with their zone; `certutil` and `bitsadmin` command lines | lab configuration (Event ID 3 only for listed programs, folders and ports) |
| `soclab correlate` | correlation events | endpoint and network detections on one machine within 600 s | runs on soc-siem01, writes `/var/log/soclab/correlations.json` |

## 8. Queries

All five searches ran on 2026-12-22 (06:37 UTC) over 2026-12-21 00:00 to 2026-12-22 06:37 UTC
with `remote_ip=203.0.113.50` (Q2 to Q5; Q1 covers every address); the full results are in
[`query-results.md`](../query-results.md#pb-008).

- **PB-008-Q1** (alerts): C2 detections by local computer and remote address. Result: 100
  alerts: DET-056 58 (all for corp-lnx01), DET-049 15 (5 signatures, 3 each: indicator DNS
  query, EICAR in an HTTP response, marker URI, user agent `soclab-beacon`, port 4444), and
  the replay's DET-002, DET-008 (two rules), DET-050 (Windows) and DET-054 on `h-<case>`
  computers. Network alerts: 10.10.20.20 to 203.0.113.50, except the EICAR response, which
  flows the other way.
- **PB-008-Q2** (archives): every connection with the address, hour by hour. Result: 149, from
  2026-12-21 12:56:37 to 2026-12-22 06:09:45 UTC. 10.10.20.20 opened 144 and sent 36,001,459
  bytes (ports 80: 13, 53: 8, 4444: 3, and 8001 to 8040 from ATK-010's probes); 203.0.113.50
  opened 5 (ICMP replies, 678 bytes). States: `REJ` 120 (40 refused probes in each of 3
  runs), `SF` 16, `S0` 8, `OTH` 5. Per hour: 3, 50, 48 and 48 in four hours: bursts at
  test runs, not a beacon spread over the day.
- **PB-008-Q3** (archives): Suricata signatures for the address. Result: 15, from 2026-12-21
  13:13:06 to 2026-12-22 06:09:39 UTC, the 5 signatures above 3 times each.
- **PB-008-Q4** (archives): HTTP requests to the address. Result: 12, all from 10.10.20.20,
  3 runs each of: `GET /eicar.txt` (200, `curl/8.5.0`: ATK-007), `GET /index.html` (200,
  `curl/8.5.0`: the benign case BENIGN-WEB, which must not alert), `GET /soclab-test/checkin`
  (user agent `soclab-beacon`: ATK-013) and `POST /upload` (ATK-012).
- **PB-008-Q5** (archives): Windows programs that connected to the address. Result: 20, all
  synthetic: `powershell.exe` 10 (port 80, `u-det054p` and `u-det054n`), `firefox.exe` 5
  (port 443, the DET-050 negative case) and `C:\Users\u-det050p\AppData\Local\Temp\a.exe` 5.

## 9. Decision points

| Question | If yes | If no |
|---|---|---|
| Is the traffic a recorded lab test (203.0.113.50, `SOCLAB TEST` signatures, run times)? | Simulation: record the evidence, close (section 15) | Continue as real |
| Is the remote address a known service the program is meant to use (vendor, update, partner)? | Benign: record the owner and how it was confirmed | Continue |
| Regular check-ins (same path or size at a steady interval)? | Active C2: P1, contain (section 12) | Continue |
| Did data go out (POST, large `orig_bytes`)? | PB-010 for the volume and content | Continue |
| Was something downloaded and run (DET-002, DET-008, new processes)? | PB-009 for the file; PB-005 for persistence | Continue |
| Do other computers talk to the same address or domain? | Scope widens: every computer is in the case | Single computer |

## 10. False positives

- **DET-056 pairs unrelated alerts on a busy machine.** All 58 lab correlations named
  corp-lnx01, where the Linux and network tests ran one after another. The endpoint halves
  were DET-045 (12), DET-040 (8), DET-043 (8), DET-044 (6) and others; the network halves
  DET-049 (31) and DET-048 (27). Only DET-044 with DET-049 (3) can describe one event
  (ATK-007's EICAR file seen on disk and on the wire); the rest joined different scenarios,
  for example ATK-003's program in `/tmp` (DET-040) with ATK-011's indicator lookup (DET-048)
  557 seconds later. The correlation says "this computer raised both kinds of alert within
  10 minutes", not "these alerts are one event"; the analyst decides.
- **Legitimate software on attack-tool ports** (DET-050): some development servers and
  databases.
- **Downloads by administrators and users** (DET-002); certificate administration with
  `certutil -encode` or `-decode` and old deployment scripts with `bitsadmin` (DET-008).
- **In the lab**: `GET /index.html` is the benign case BENIGN-WEB and raised nothing, as
  intended; every DET-049 match is a deliberate test, because the signatures match lab
  markers only.

## 11. Escalation

- Tier 1 to Tier 2: any confirmed connection to a known C2 address or domain; any DET-056
  whose two halves belong to one event; any download and execution.
- Tier 2 to the incident manager: active C2 (regular check-ins); several computers; data
  sent out; a server or administration workstation involved.
- Tell the network team before blocking addresses at the edge.

## 12. Containment

Preserve evidence first (section 6). Then work down this checklist. **Every step is NOT
TESTED in the lab**: written from the lab's scripts and standard commands, not rehearsed as
a response. Record the time and who approved each (section 16).

- [ ] **Block the remote address** at the edge firewall, and on the computer:
  `New-NetFirewallRule -DisplayName "IR-<case> block C2" -Direction Outbound -RemoteAddress <address> -Action Block`
  (Windows), or `sudo ufw insert 1 deny out to <address>` where ufw is active (Linux).
- [ ] **Block the domain at the resolver** (PB-007 section 12).
- [ ] **Isolate the computer** from the lab network:
  `VBoxManage controlvm <vm> setlinkstate2 off`.
- [ ] **Stop the program** after its evidence is captured (PB-009 section 12).

## 13. Eradication

**NOT TESTED** (as section 12). Work down the checklist once the evidence is stored:

- [ ] **Remove the program**, what it downloaded and its persistence (PB-005, PB-009).
- [ ] **Search every computer** for the same file hash (PB-009-Q2), the same user agent and
  the same paths (Q4 with other addresses).
- [ ] **Reset the credentials** used on the computer while the channel was open.
- [ ] **For lab tests**: `sudo ./atk-013-beacon.sh cleanup --yes`, and the cleanups of
  ATK-007, ATK-010, ATK-011 and ATK-012, remove the route to the simulated server and the
  files (used in the lab runs); `sudo ./atk-net-server.sh stop` stops the simulated server on
  the SIEM.

## 14. Recovery

**NOT TESTED** (as section 12). Work down the checklist, then walk the case through the
tabletop below before closing:

- [ ] **Keep the address and domain blocks**; add them to the indicator lists.
- [ ] **Watch for a missed channel**: reconnect the computer after eradication and re-run
  PB-008-Q2 with `--since` set to the reconnection time: any new connection to the address
  means something was missed.

### Tabletop walkthrough (NOT TESTED)

A paper exercise: the team reads the response aloud against a worked example and confirms
each step is possible and in the right order. **No command is run.** Suggested scenario,
based on the lab's ATK-013 run:

1. **Trigger.** A DET-049 alert (rule 100905) fires on a Suricata signature in the lab range,
   and a DET-050 alert (rules 100906, 100907) on a connection with a beacon pattern to
   `203.0.113.50`; DET-056 (rule 101100) may correlate it with an endpoint detection on the
   same host.
2. **Triage (section 3).** Confirm the destination, port and interval (Q1-Q3), and the
   program that opened the connection (DET-050 on Sysmon EID 3). Check the simulation markers
   (section 10): the lab's sim server is 203.0.113.50 on the SIEM, driven by ATK-013; decide
   whether this is that run or real.
3. **Severity (section 4).** An active C2 channel; raise the priority and treat the host as
   compromised (credentials, persistence).
4. **Containment (section 12).** Block the address at the edge and on the host, sinkhole the
   domain, isolate the computer, stop the program.
5. **Eradication (section 13).** Remove the program, its downloads and persistence; search
   other hosts for the same hash and user agent; reset the credentials used while the channel
   was open.
6. **Recovery (section 14).** Keep the blocks, add the indicators, reconnect and re-run Q2
   from the reconnection time to catch a second channel.
7. **Closure (section 15).** Record the channel, the indicators, the classification and the
   evidence in the template (section 16).

Decision points to rehearse: separating a beacon from ordinary polling traffic; when a C2
case implies malware (PB-009) and exfiltration (PB-010); how long to keep indicator blocks.

## 15. Closure criteria

- The program behind the channel is found and removed, or the traffic is proved benign.
- No connection to the address or domain from any computer since containment.
- Data loss assessed (PB-010) and downloaded tools removed (PB-009).
- Evidence stored with hashes; report written.

## 16. Documentation template

```text
Case:                      PB-008 / <case number>
Alert(s):                  <rule, DET, time UTC, alert id>
Local computer(s):         <name, address>
Remote address / domain:   <address, port, owner, domain>
Traffic pattern:           <connections per hour, interval, bytes out / in, states>
Content:                   <signatures, HTTP method and path, user agent>
Program:                   <path, SHA-256, account>
Other computers:           <list>
Simulation check:          <ATK case and run time / replay case / none found>
Classification:            simulation | benign true positive | false positive | true positive
Priority:                  <computed> -> <final, reason>
Evidence:                  <file, SHA-256, stored at>
Actions:                   <time UTC, action, by, approved by>
Closure:                   <criteria met, date, by>
```
