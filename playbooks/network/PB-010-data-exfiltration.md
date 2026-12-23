# PB-010 Data Exfiltration

| Field | Value |
|---|---|
| Playbook | PB-010 Data Exfiltration |
| Detections | DET-051 (rule 100920; VALIDATED), DET-052 (rule 100921; VALIDATED), DET-053 (rule 100922; PARTIALLY VALIDATED) |
| ATT&CK | T1048 Exfiltration Over Alternative Protocol; T1048.003 Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol; T1560.001 Archive Collected Data: Archive via Utility |
| Platforms | Network (Zeek), Windows |
| Searches | [`PB-010-data-exfiltration.json`](../queries/PB-010-data-exfiltration.json), last run in [`query-results.md`](../query-results.md#pb-010) |
| Status | PARTIALLY VALIDATED: the four searches are TESTED (run against the lab SIEM on 2026-12-22, 06:37 UTC); the response steps are NOT TESTED |
| Lab activity in the results | ATK-012 (12 MB of random bytes, no real data, uploaded from corp-lnx01 to the simulated server 203.0.113.50 with an HTTP POST), the other network scenarios' smaller connections, and the replay cases of DET-053 |

Common process: [`incident-handling.md`](../incident-response/incident-handling.md).

## 1. Alert description

*Exfiltration* is data leaving the organisation without permission. Attackers usually
gather and compress the data first, often into an encrypted archive so that its content
cannot be inspected, then send it out over a protocol the network allows.

- **DET-051** (rule 100920): a connection that sent at least 10,000,000 bytes (Zeek
  `orig_bytes`) to an address outside the private (RFC 1918) and loopback ranges. Zeek
  writes the record when the connection ends, so the alert comes after the transfer.
- **DET-052** (rule 100921): an HTTP POST or PUT with a request body of at least 1,000,000
  bytes to an address outside the private ranges. Only unencrypted HTTP is visible; HTTPS
  uploads appear only as large connections (DET-051).
- **DET-053** (rule 100922): 7-Zip or RAR adding files to an archive with a password switch
  (`-p` or `-hp`): data being packed so that it cannot be read on the way out (Sysmon
  Event ID 1).

## 2. Business impact

Data that has left cannot be recalled. Depending on what it was, the consequences are legal
(a personal data breach the organisation may have to report to the regulator within 72
hours, GDPR Article 33), contractual (customer or partner data), commercial (plans, source
code) or extortion (stolen data published unless a ransom is paid). The first questions are
always *what* left, *how much*, and *where to*.

## 3. Triage

1. Read the alert: source computer, destination address and port, bytes sent, time (UTC).
2. Measure the transfer (PB-010-Q2): bytes sent and received per outside address. Sending
   far more than receiving is the shape of an upload; compare the total with the data the
   computer holds.
3. Read HTTP uploads (PB-010-Q3): destination, path, largest body, user agent (which often
   names the program: `curl`, a browser, PowerShell).
4. Look for the preparation (PB-010-Q4): archivers and transfer tools run shortly before, by
   which account, on which files.
5. Identify the destination: a known cloud service or partner, or an unknown address?
   Check whether other computers sent data there.
6. Decide whether it is a simulation ([section 3 of incident-handling.md](../incident-response/incident-handling.md#3-simulation-or-real-compromise)):
   203.0.113.50 is the lab's simulated server (RFC 5737 documentation address); ATK-012
   uploads random bytes from `/tmp/soclab-atk012/random.bin`.

## 4. Severity

Generated from the rule levels in [`detections/wazuh/`](../../detections/wazuh/) and the
priority formula of `soclab enrich` (rule level x asset criticality):

| Rule | Detection | Platform | Level | Severity | Criticality 2 (corp-ws01) | Criticality 3 (corp-lnx01, unlisted machines) | Criticality 4 (corp-adm01) | Criticality 5 (corp-dc01, soc-siem01) |
|---|---|---|---|---|---|---|---|---|
| 100920 | DET-051 | Network | 10 | medium | P3 (20) | P2 (30) | P2 (40) | P1 (50) |
| 100921 | DET-052 | Network | 10 | medium | P3 (20) | P2 (30) | P2 (40) | P1 (50) |
| 100922 | DET-053 | Windows | 8 | medium | P3 (16) | P3 (24) | P2 (32) | P2 (40) |

Priority depends more on the data than on the computer: raise to P1 as soon as personal,
customer or confidential data may be involved, whatever the computed value.

## 5. Checklist

- [ ] Source, destination, port, protocol, bytes sent and received, time (UTC)
- [ ] PB-010-Q1 to Q4 run for the source and the case window
- [ ] Program and account behind the transfer identified
- [ ] Preparation found (archives, staging folders, tools)
- [ ] What data was sent, or could have been (files, size, classification)
- [ ] Destination identified (owner, other computers sending there)
- [ ] Data protection role told if personal data may be involved
- [ ] Simulation check done and recorded
- [ ] Priority set, escalated if needed
- [ ] Evidence preserved before blocking (archives, staging folders, logs)

## 6. Evidence

1. The alerts as JSON, and the case searches:
   `python playbooks/run_queries.py --state-dir <dir> --playbook PB-010 --param srcip=<address> --since <start> --until <end> --results case-PB-010.json --markdown case-PB-010.md`.
2. On the source computer (NOT TESTED): the archive or staging folder (path, size, SHA-256,
   a copy), the program that sent it (`sudo ss -tupn` on Linux,
   `Get-NetTCPConnection -RemoteAddress <address>` on Windows), and the shell history of the
   account if it was a person.
3. Logs: `.\Export-LabEvents.ps1 -Hours 24 -Zip` on Windows (TESTED on corp-ws01);
   `sudo ausearch -k soclab_exec --start <date> <time> --raw` on Linux (NOT TESTED).
4. A password in an archiver's command line (`-p<password>`) is evidence: it lets the
   investigators open recovered archives. Record it in the case, not in tickets or chat.

## 7. Log sources

| Source | Event | What it gives | In the lab |
|---|---|---|---|
| Zeek conn | connection log | bytes each way (`orig_bytes`, `resp_bytes`), duration, state | sensor on soc-siem01, lab network only |
| Zeek http | HTTP log | method, path, host, user agent, request and response body sizes | same; unencrypted HTTP only |
| Sysmon/Operational | Event ID 1 | archivers and transfer tools with their command lines | every process except three noisy ones |
| Linux auditd | key `soclab_exec` | tools started by login users (`curl`, `tar`, `gpg`, `base64` ...) | [`50-soclab.rules`](../../infrastructure/linux/audit/50-soclab.rules) |

## 8. Queries

All four searches ran on 2026-12-22 (06:37 UTC) over 2026-12-21 00:00 to 2026-12-22 06:37 UTC
with `srcip=10.10.20.20` (Q2 and Q3; Q1 and Q4 cover every computer); the full results are in
[`query-results.md`](../query-results.md#pb-010).

- **PB-010-Q1** (alerts): exfiltration detections by source and destination. Result: 11:
  DET-051 3 and DET-052 3, all 10.10.20.20 to 203.0.113.50 (three runs of ATK-012), and
  DET-053 5 (replay: `7z.exe` on `h-det053p`).
- **PB-010-Q2** (archives): bytes sent to each outside address. Result: 144 connections,
  36,001,459 bytes sent in all. To 203.0.113.50 port 80: 13 connections, 36,001,417 bytes sent
  and 1,889 received, longest 1.056 seconds: an upload. The rest were tiny: port 4444 (3
  connections, 42 bytes, ATK-013), DNS (8, no data) and ATK-010's probes.
- **PB-010-Q3** (archives): HTTP uploads. Result: 3 POST requests to
  `203.0.113.50/upload`, each 12,000,000 bytes (36,000,000 in all), user agent `curl/8.5.0`,
  the first at 2026-12-21 13:14:36 UTC.
- **PB-010-Q4** (archives): programs that pack, encrypt or send data, on every computer.
  Result: 30. On corp-lnx01, `curl` 13 (the network scenarios and the benign web case use it)
  and `base64` 7 (ATK-009 and ATK-011 use it to make random values). Windows (replay):
  `7z.exe` 10, five times adding a folder to an archive with a password (`7z.exe a -p...`,
  the DET-053 positive case, with a made-up password) and five times extracting one (the
  negative case).

## 9. Decision points

| Question | If yes | If no |
|---|---|---|
| Is the transfer a recorded lab test (203.0.113.50, ATK-012 run time, replay names)? | Simulation: record the evidence, close (section 15) | Continue as real |
| Is the destination a sanctioned service (backup, cloud sync, partner), used by the expected program and account? | Benign: record how it was confirmed | Continue |
| Can the data sent be identified (staged files, archive, size match)? | Assess its sensitivity; data protection role decides on reporting | Assume the most sensitive data the account could reach |
| Is the transfer still running, or repeating? | Contain at once (section 12) | Continue the investigation |
| Did other computers send data to the same destination? | Scope widens: every computer is in the case | Single computer |
| Was the account or computer compromised first (PB-003, PB-008, PB-009)? | Handle the compromise in the same case | Consider an insider: involve HR and legal per policy |

## 10. False positives

- **Backups and cloud synchronisation** (DET-051), and **legitimate uploads** to web
  applications (DET-052): known destination, known program, regular schedule.
- **Encrypted backups** made by users or scripts (DET-053).
- **In the lab**, every large transfer was ATK-012's random test data, and the archives were
  the replay's synthetic events.

## 11. Escalation

- Tier 1 to Tier 2: any unexplained transfer above the thresholds; any password-protected
  archive outside a known backup job.
- Tier 2 to the incident manager: confirmed data loss; personal, customer or confidential
  data possibly involved (the data protection role and legal decide on reporting); an
  insider suspected (HR and legal).

## 12. Containment

Preserve evidence first (section 6). Then work down this checklist. **Every step is NOT
TESTED in the lab**: written from the lab's scripts and standard commands, not rehearsed as
a response. Record the time and who approved each (section 16).

- [ ] **Block the destination** at the edge firewall and on the computer (PB-008 section 12).
- [ ] **Isolate the computer** if the transfer continues:
  `VBoxManage controlvm <vm> setlinkstate2 off`.
- [ ] **Disable the account** that made the transfer until it is explained (PB-003 section 12).
- [ ] **Ask the destination's provider**, through legal, to preserve or remove the data where
  that is possible (cloud storage, file-sharing services).

## 13. Eradication

**NOT TESTED** (as section 12). Work down the checklist once the evidence is stored:

- [ ] **Remove staging folders and archives** after they are preserved as evidence.
- [ ] **Remove the tools and access** the attacker used (PB-005, PB-008, PB-009).
- [ ] **For lab tests**: `sudo ./atk-012-data-upload.sh cleanup --yes` removes the 12 MB file
  and the route to the simulated server (used in the lab runs).

## 14. Recovery

**NOT TESTED** (as section 12). Work down the checklist, then walk the case through the
tabletop below before closing:

- [ ] **Keep the destination blocked**; add it to the indicator lists.
- [ ] **Watch the source**: re-run PB-010-Q2 and Q3 with `--since` set to the end of
  containment.
- [ ] **Lab improvement to consider**: Zeek sees only the lab network and unencrypted HTTP;
  volume per destination (Q2) is the only control that also covers HTTPS.

### Tabletop walkthrough (NOT TESTED)

A paper exercise: the team reads the response aloud against a worked example and confirms
each step is possible and in the right order. **No command is run.** Suggested scenario,
based on the lab's ATK-012 run:

1. **Trigger.** A DET-051 alert (rule 100920) fires for a connection that sent more than
   10 MB to an address outside the private ranges, or a DET-052 alert (rule 100921) for a
   large HTTP POST, from `10.10.20.20` to `203.0.113.50`.
2. **Triage (section 3).** Confirm the volume, destination and direction (Q1-Q3), and what was
   sent (an archive, DET-053). Check the simulation markers (section 10): ATK-012 uploads a
   12 MB file to the sim server at 203.0.113.50; decide whether this is that run or real.
3. **Severity (section 4).** Possible data loss; raise the priority and record what data the
   source holds (it may be a reportable loss).
4. **Containment (section 12).** Block the destination at the edge and on the host, isolate
   the computer if it is still sending, disable the account, ask the provider to preserve the
   data through legal.
5. **Eradication (section 13).** Remove the staging folders and archives once preserved, and
   the tools and access the attacker used.
6. **Recovery (section 14).** Keep the block, add the indicator, re-run Q2, Q3 from the end of
   containment.
7. **Closure (section 15).** Record what left, the classification and the evidence in the
   template (section 16); note that HTTPS content is not visible, only volume.

Decision points to rehearse: when a large transfer is a backup or a real loss; the legal and
reporting step for data that has already left; the known limit that only volume, not content,
is visible over HTTPS.

## 15. Closure criteria

- What left, how much, when and where to is known, or the most likely worst case is
  recorded with the reason.
- The reporting decision is recorded (data protection role, legal).
- The transfer path is closed and the compromise behind it handled.
- Evidence stored with hashes; report written.

## 16. Documentation template

```text
Case:                      PB-010 / <case number>
Alert(s):                  <rule, DET, time UTC, alert id>
Source computer / account: <name, address, account>
Destination:               <address, port, owner, service>
Volume:                    <bytes sent / received, connections, first and last UTC>
Method:                    <HTTP POST / other protocol / program, user agent>
Preparation:               <archives, staging folders, tools, times>
Data involved:             <files, classification, personal data yes/no>
Simulation check:          <ATK-012 run time / replay case / none found>
Classification:            simulation | benign true positive | false positive | true positive
Priority:                  <computed> -> <final, reason>
Reporting decision:        <reported / not reported, by, reason>
Evidence:                  <file, SHA-256, stored at>
Actions:                   <time UTC, action, by, approved by>
Closure:                   <criteria met, date, by>
```
