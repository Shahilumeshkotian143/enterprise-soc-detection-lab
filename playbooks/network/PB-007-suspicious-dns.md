# PB-007 Suspicious DNS

| Field | Value |
|---|---|
| Playbook | PB-007 Suspicious DNS |
| Detections | DET-047 (rules 100901 and 100902; PARTIALLY VALIDATED), DET-048 (rules 100903 and 100904; PARTIALLY VALIDATED) |
| ATT&CK | T1071.004 Application Layer Protocol: DNS; T1572 Protocol Tunneling |
| Platforms | Network (Zeek), Windows (Sysmon) |
| Searches | [`PB-007-suspicious-dns.json`](../queries/PB-007-suspicious-dns.json), last run in [`query-results.md`](../query-results.md#pb-007) |
| Status | PARTIALLY VALIDATED: the four searches are TESTED (run against the lab SIEM on 2026-12-22, 06:37 UTC); the response steps are NOT TESTED |
| Lab activity in the results | ATK-011 (from corp-lnx01, one query for `beacon.soclab-c2.test` and one 48-character name under `tunnel.soclab.test` per run, sent to the simulated server 203.0.113.50, which does not answer DNS) and the replay cases of DET-047 and DET-048 |

Common process: [`incident-handling.md`](../incident-response/incident-handling.md).

## 1. Alert description

DNS turns names into addresses. Almost every network allows it, so attackers use it in two
ways: to find their command server (a lookup of a known bad domain) and to carry data inside
the names themselves (*DNS tunnelling*: `<encoded data>.attacker-domain` sent to the
attacker's name server, with the answers carrying data back).

- **DET-047** (rule 100901 on Zeek, 100902 on Windows Sysmon Event ID 22): a query containing
  a label of 40 or more letters, digits, `-` or `_`. Ordinary names rarely have labels that
  long; encoded data does.
- **DET-048** (rule 100903 on Zeek, 100904 on Windows): a query for `soclab-c2.test` or any
  name below it, the lab's indicator domain. In a real environment the same rule would use a
  threat-intelligence list of known bad domains.

**Limitation of this lab:** Zeek watches only the lab network (`soclab-lan`). The VMs'
everyday DNS goes out through the VirtualBox NAT adapter, which no sensor watches, so the
network rules see only queries sent across the lab network on purpose, as ATK-011 does
(finding of HUNT-015). On Windows, Sysmon Event ID 22 records every query, whichever adapter
it uses.

## 2. Business impact

A lookup of a command domain means a program on the computer is trying to reach its
controller: the computer is probably compromised. Tunnelling means data may already be
leaving through a channel that most firewalls allow, a little at a time, and that most
data-loss controls do not inspect.

## 3. Triage

1. Read the alert: queried name, source address (`data.src_ip`) or computer, and on Windows
   the program that asked (`data.win.eventdata.image`, Sysmon 22).
2. Find the program: on Windows from the alert or PB-007-Q3; on Linux the network sensor
   cannot see it, so look on the server for programs with open network sockets at that time
   (section 6) and for what started around then (PB-009-Q3).
3. Measure the shape (PB-007-Q2): how many different names under the domain (many: tunnelling),
   the same name at regular intervals (beaconing), the record types (TXT and NULL carry more
   data than A), and whether answers came back (no answer means nothing was received).
4. Check whether it is only this domain (PB-007-Q4: every domain by number of different
   names, every long label).
5. Decide whether it is a simulation ([section 3 of incident-handling.md](../incident-response/incident-handling.md#3-simulation-or-real-compromise)):
   `.test` is reserved and never resolves on the internet (RFC 2606); 203.0.113.50 is a
   documentation address (RFC 5737) used by the lab's simulated server.

## 4. Severity

Generated from the rule levels in [`detections/wazuh/`](../../detections/wazuh/) and the
priority formula of `soclab enrich` (rule level x asset criticality):

| Rule | Detection | Platform | Level | Severity | Criticality 2 (corp-ws01) | Criticality 3 (corp-lnx01, unlisted machines) | Criticality 4 (corp-adm01) | Criticality 5 (corp-dc01, soc-siem01) |
|---|---|---|---|---|---|---|---|---|
| 100901 | DET-047 | Network | 10 | medium | P3 (20) | P2 (30) | P2 (40) | P1 (50) |
| 100902 | DET-047 | Windows | 10 | medium | P3 (20) | P2 (30) | P2 (40) | P1 (50) |
| 100903 | DET-048 | Network | 12 | high | P3 (24) | P2 (36) | P2 (48) | P1 (60) |
| 100904 | DET-048 | Windows | 12 | high | P3 (24) | P2 (36) | P2 (48) | P1 (60) |

Network alerts are scored against the asking computer's address. Raise to P1 when answers
came back for a tunnelling domain (data may have moved), or when the same domain is queried
from several computers.

## 5. Checklist

- [ ] Name, source computer, program, time (UTC)
- [ ] PB-007-Q1 to Q4 run for the domain and the case window
- [ ] Shape measured: different names, interval, record types, answers
- [ ] Other domains with the same shape checked (Q4)
- [ ] Other computers querying the domain listed
- [ ] Program behind the queries identified and hashed
- [ ] Simulation check done and recorded
- [ ] Priority set, escalated if needed
- [ ] Evidence preserved before blocking or isolating

## 6. Evidence

1. The alerts as JSON, and the case searches:
   `python playbooks/run_queries.py --state-dir <dir> --playbook PB-007 --param domain=<domain> --since <start> --until <end> --results case-PB-007.json --markdown case-PB-007.md`
   (`domain` covers the domain and every name below it).
2. Windows (NOT TESTED): the DNS cache `Get-DnsClientCache`, the program's path and
   `Get-FileHash -Algorithm SHA256`, then `.\Export-LabEvents.ps1 -Hours 24 -Zip` (TESTED on
   corp-ws01; includes Sysmon with Event ID 22).
3. Linux (NOT TESTED): programs with network sockets `sudo ss -tupn`, the program's file with
   `sha256sum`, and the audit records of programs started in the window
   (`sudo ausearch -k soclab_exec --start <date> <time> --raw`).
4. The Zeek records themselves stay in the SIEM archives; export them with the case
   searches above rather than from the sensor's files.

## 7. Log sources

| Source | Event | What it gives | In the lab |
|---|---|---|---|
| Zeek dns | DNS log | query, type, source, resolver, response code and answers | sensor on soc-siem01; lab network only |
| Sysmon/Operational | Event ID 22 | query, result, and the program and account that asked | every query (the lab configuration excludes nothing) |
| Zeek conn | connection log | traffic to the resolver and to any address the name resolved to | sensor on soc-siem01 |

## 8. Queries

All four searches ran on 2026-12-22 (06:37 UTC) over 2026-12-21 00:00 to 2026-12-22 06:37 UTC
with `domain=soclab.test` (Q2 and Q3; Q1 and Q4 cover every domain); the full results are in
[`query-results.md`](../query-results.md#pb-007).

- **PB-007-Q1** (alerts): DNS detections by name, source and computer. Result: 16 alerts.
  Network (Zeek): 10.10.20.20 asked for `beacon.soclab-c2.test` 3 times (DET-048) and for 3
  different 48-character names under `tunnel.soclab.test` (DET-047): three runs of ATK-011.
  Windows (replay): `h-det048p` looked up `beacon.soclab-c2.test` and `h-det047p` a long
  name under `data.soclab.test`, 5 times each.
- **PB-007-Q2** (archives): every network query for the domain. Result: 4, all type A, all
  from 10.10.20.20 to 203.0.113.50, 4 different names, no response, from 2026-12-21
  13:05:34 to 2026-12-22 06:08:45 UTC: the three tunnel names and `secondtry.soclab.test`
  (2026-12-21 13:05:34 UTC; it is under the lab's test domain, but no scenario script sends
  this name).
- **PB-007-Q3** (archives): which Windows program looked the domain up. Result: 5, all
  synthetic: `nslookup.exe` run by `SOCLAB\u-det047p` on `h-det047p`.
- **PB-007-Q4** (archives): every domain by number of different names, and every long
  label. Result: 7 queries in all: `soclab.test` 4 different names (4 queries),
  `soclab-c2.test` 1 name (3 queries); the only long labels are the 3 tunnel names. No other
  domain appeared, because of the limitation in section 1.

## 9. Decision points

| Question | If yes | If no |
|---|---|---|
| Is the query a recorded lab test (`.test` names, ATK-011 run time, replay computer)? | Simulation: record the evidence, close (section 15) | Continue as real |
| Is the domain a known product's (content delivery, security or telemetry service)? | Benign: record the vendor and how it was confirmed | Continue |
| Did answers come back (Q2 response codes)? | Data may have moved in both directions: P1, PB-010 | The channel did not work yet: contain before it does |
| Many different names under one domain, or the same name at regular intervals? | Tunnelling or beaconing: PB-008 for the resolver and any resolved address | Single lookups: find the program |
| Do several computers query the domain? | Scope widens: every computer is in the case | Single computer |
| Is the program unknown, in a user folder or unsigned? | PB-009 for the program | Check the vendor and the change record |

## 10. False positives

- **Long labels from legitimate services**: content delivery networks, security and
  telemetry products encode identifiers in names (DET-047). They come from known programs and
  resolve to the vendor's addresses.
- **Analysts** looking up indicators during an investigation (DET-048): check who asked and
  from which computer before treating it as an infection.
- **In the lab**, every query the network rules saw was planted by ATK-011 (or the single
  `secondtry.soclab.test` query); the Windows alerts were the replay's synthetic events.

## 11. Escalation

- Tier 1 to Tier 2: any DET-048; any DET-047 that is not explained by a known product.
- Tier 2 to the incident manager: answers received on a tunnelling domain; several computers;
  data that may have left (PB-010).
- Tell the network team before blocking domains or changing resolver rules.

## 12. Containment

Preserve evidence first (section 6). Then work down this checklist. **Every step is NOT
TESTED in the lab**: written from the lab's scripts and standard commands, not rehearsed as
a response. Record the time and who approved each (section 16).

- [ ] **Block the domain at the organisation's resolver** (a *sinkhole*: the resolver answers
  with an address the organisation controls, so infected computers reveal themselves when
  they connect).
- [ ] **Allow DNS only through the organisation's resolvers**: block outbound UDP and TCP 53
  to anywhere else, so a program cannot ask the attacker's name server directly. ATK-011
  sends its queries straight to 203.0.113.50, which such a rule would stop.
- [ ] **Isolate the computer**: `VBoxManage controlvm <vm> setlinkstate2 off`.
- [ ] **Stop the program** (PB-009 section 12).

## 13. Eradication

**NOT TESTED** (as section 12). Work down the checklist once the evidence is stored:

- [ ] **Remove the program behind the queries** and its persistence (PB-005, PB-009).
- [ ] **Search every computer for the same program** (PB-009-Q2) and every resolver log for
  the same domain.
- [ ] **For lab tests**: `sudo ./atk-011-suspicious-dns.sh cleanup --yes` removes the route to
  the simulated server (used in the lab runs).

## 14. Recovery

**NOT TESTED** (as section 12). Work down the checklist, then walk the case through the
tabletop below before closing:

- [ ] **Keep the domain block in place**; add the domain to the indicator list behind
  DET-048.
- [ ] **Reconnect the computer** after eradication and re-run PB-007-Q2 and Q4 with `--since`
  set to the reconnection time.
- [ ] **Lab improvement** (recommended by HUNT-015, not done): send the VMs' DNS through a
  resolver on the lab network so that Zeek sees ordinary DNS as well.

### Tabletop walkthrough (NOT TESTED)

A paper exercise: the team reads the response aloud against a worked example and confirms
each step is possible and in the right order. **No command is run.** Suggested scenario,
based on the lab's ATK-011 run:

1. **Trigger.** A DET-047 alert (rule 100901 on Zeek, 100902 on Sysmon) fires for a query
   with a 40-plus-character label, or a DET-048 alert (rules 100903, 100904) for a query to
   `soclab-c2.test`, from `corp-lnx01`.
2. **Triage (section 3).** Read the queried names (Q1, Q3): a long encoded label points to
   tunnelling, an indicator domain to a known bad server. Check the simulation markers
   (section 10): ATK-011 sends to `soclab.test`/`soclab-c2.test` and straight to
   203.0.113.50; decide whether this is that run or real.
3. **Severity (section 4).** Possible command-and-control or data over DNS; raise the
   priority and consider PB-008 and PB-010 in parallel.
4. **Containment (section 12).** Sinkhole the domain at the resolver, force DNS through the
   resolver only, isolate the computer, stop the program.
5. **Eradication (section 13).** Remove the program and its persistence; search other hosts
   for the same program (PB-009-Q2) and the resolver logs for the same domain.
6. **Recovery (section 14).** Keep the block, add the domain to the DET-048 indicator list,
   reconnect and re-run Q2, Q4 from the reconnection time.
7. **Closure (section 15).** Record the names queried, the classification and the evidence in
   the template (section 16).

Decision points to rehearse: tunnelling versus an ordinary long name; when DNS activity means
a wider C2 or exfiltration case; the known limit that Zeek sees only the lab segment, so NAT
DNS is invisible.

## 15. Closure criteria

- Every queried name in the case is explained (product, lab test, or attacker).
- The program behind the queries is found and removed, or proved benign.
- No new query for the domain from any computer since containment.
- If answers came back, the data question is closed (PB-010).
- Evidence stored with hashes; report written.

## 16. Documentation template

```text
Case:                      PB-007 / <case number>
Alert(s):                  <rule, DET, time UTC, alert id>
Domain and names:          <domain, number of different names, longest label>
Source computer:           <name, address>
Program and account:       <image, user> (Sysmon 22, or found on the server)
Resolver and answers:      <resolver address, response codes, answers>
Pattern:                   <tunnelling / beaconing interval / single lookup>
Other computers:           <list>
Simulation check:          <ATK-011 run time / replay case / none found>
Classification:            simulation | benign true positive | false positive | true positive
Priority:                  <computed> -> <final, reason>
Evidence:                  <file, SHA-256, stored at>
Actions:                   <time UTC, action, by, approved by>
Closure:                   <criteria met, date, by>
```
