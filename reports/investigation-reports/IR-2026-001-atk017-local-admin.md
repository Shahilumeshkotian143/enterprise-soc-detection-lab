# IR-2026-001: New local account added to Administrators on corp-ws01

**SIMULATION.** This report investigates alerts raised by the lab's own attack scenario
ATK-017, run by the live validator on the isolated lab VM `corp-ws01`. Nothing here is a
real compromise. It is written with the lab's incident report template
([incident-report-template.md](../../playbooks/incident-response/incident-report-template.md))
to show the investigation process on real lab data. The template asks for reports to be
kept outside the repository because real ones hold real names; this one holds only lab
names, the lab's disposable test accounts and the machine SID of a throwaway VM.

All times are UTC. The evidence files are in this folder and in `reports/`.

## 1. Case

| Field | Value |
|---|---|
| Case number | IR-2026-001 |
| Title | New local account `soclab-w04` created and added to Administrators on corp-ws01 |
| Playbook(s) used | PB-004 (privilege escalation), with PB-012 (administrative activity) in mind |
| Opened (UTC) / by | 2026-12-22T08:52:00Z / lab analyst (report written by the build assistant) |
| Current status | closed |
| Priority | P3 as scored by `soclab enrich` (level 14 x criticality 2 = 28, threshold for P2 is 30). Raised by hand to **P2**: a new account in Administrators is a persistence foothold, and the correlation alert has level 14, the highest level any lab rule uses |
| Classification | simulation; true positive (the activity happened and was correctly detected) |

## 2. Summary

At 07:48:07Z the lab administrator account `socadmin` created a local account
`soclab-w04` on corp-ws01 and added it to the local Administrators group in the same logon
session. The SIEM raised DET-017 (account created) and DET-018 (account created and then a
privileged group changed in the same session, level 14) about one second later. A second
test at 07:48:32Z added an existing account `soclab-w09` to Administrators from a new
session and raised DET-016. Both were runs of the lab scenario ATK-017 (live cases
LIVE-W04 and LIVE-W09); both accounts were deleted by the test cleanup within seconds.
**The investigation found a detection defect:** rule 100301 also alerted, with the text
"Member added", when the cleanup *removed* the accounts from Administrators. The rule was
fixed (section 11).

## 3. Detection

| Time (UTC) | Rule | Detection | Machine | Key fields (account, address, path) |
|---|---|---|---|---|
| 2026-12-22T07:48:08.138Z | 100303 (level 8) | DET-017 Local account created | corp-ws01 | Event 4720, record 25329; new account `soclab-w04` (SID ...-1009) by `socadmin`, logon ID 0xd6db3a |
| 2026-12-22T07:48:08.186Z | 101001 (level 14) | DET-018 Account created then privileged group changed in the same session | corp-ws01 | Event 4732, record 25332; member SID ...-1009 added to Administrators (S-1-5-32-544) by `socadmin`, same logon ID 0xd6db3a |
| 2026-12-22T07:48:33.243Z | 100301 (level 12) | DET-016 Member added to privileged group | corp-ws01 | Event 4732, record 25415; member SID ...-1010 (`soclab-w09`) added to Administrators by `socadmin`, logon ID 0xd7a627 |

Each alert arrived about one second after its Windows event (event time 07:48:07.195Z,
alert 07:48:08.138Z). The 4732 event of 07:48:07Z raised only 101001, not 100301: Wazuh
raises one alert per event, for the deepest matching rule, and 101001 is a child of 100301.

## 4. Simulation or real

Simulation, established from the lab's own records:

- The live validator's result file
  [windows-live.json](../validation-results/windows-live.json) records LIVE-W04 (scenario
  ATK-017) from 07:47:57Z, measured 07:48:05.947Z to 07:48:21.356Z, and LIVE-W09 from
  07:48:22Z, measured 07:48:31.106Z to 07:48:46.093Z. All three alerts fall inside those
  windows and are the alerts each case expected.
- The account names start with `soclab-`, the prefix every lab scenario uses, and the
  command that created them first checks the lab marker `C:\ProgramData\soclab\lab-host`.
- The acting account `socadmin` is the lab management account; each of its SSH commands is
  a new logon session, which is why LIVE-W09 has a different logon ID from LIVE-W04.

## 5. Timeline

| Time (UTC) | Source (log, search, person) | What happened or what was done | By (role) |
|---|---|---|---|
| 2026-12-22T07:47:57Z | windows-live.json | LIVE-W04 starts (ATK-017, account created and added in one session) | live validator |
| 2026-12-22T07:48:07.195Z | Security 4720, record 25329 | `soclab-w04` created by `socadmin` (logon 0xD6DB3A). The event shows the account **disabled** and "Password Not Required" enabled (it was created with `New-LocalUser -NoPassword`) | lab test |
| 2026-12-22T07:48:07.223Z | Security 4732, record 25332 | SID ...-1009 added to Administrators, same logon | lab test |
| 2026-12-22T07:48:08.138Z | alerts index | 100303 / DET-017 | Wazuh |
| 2026-12-22T07:48:08.186Z | alerts index | 101001 / DET-018 | Wazuh |
| after 07:48:21Z | alerts index (PB-004 follow-up) | LIVE-W04 cleanup deletes `soclab-w04`; Windows logs the membership removal (4733, logon 0xd73182) and rule 100301 raises "Member added to privileged group" for it (**false label**) | lab cleanup |
| 2026-12-22T07:48:22Z | windows-live.json | LIVE-W09 starts; its setup creates `soclab-w09` in another session | live validator |
| 2026-12-22T07:48:32.328Z | Security 4732, record 25415 | SID ...-1010 (`soclab-w09`) added to Administrators by `socadmin` (logon 0xD7A627) | lab test |
| 2026-12-22T07:48:33.243Z | alerts index | 100301 / DET-016 | Wazuh |
| after 07:48:46Z | alerts index (PB-004 follow-up) | LIVE-W09 cleanup deletes `soclab-w09`; 4733 (logon 0xd7fbd7) again raises 100301 with the "added" text | lab cleanup |
| 2026-12-22T08:21:44Z | check on corp-ws01 | No `soclab` accounts left; Administrators = Administrator, socadmin | analyst |
| 2026-12-22T08:52:01Z | PB-004 searches | First run returned incomplete results (3 of 6 shards answering after the SIEM restart; section 7) | analyst |
| 2026-12-22T08:53:59Z | PB-004 searches | Re-run with all shards answering: 4 alerts, 10 group changes | analyst |
| 2026-12-22T08:55:23Z | detections/wazuh | Rule 100301 fixed to require a member-added event | detection engineer |

## 6. Scope

| Kind | Affected | How established (search id, command) |
|---|---|---|
| Machines | corp-ws01 only | PB-004-Q1 and Q2: every group change and alert in the window is on corp-ws01 |
| Accounts | `soclab-w04` (SID ...-1009), `soclab-w09` (...-1010), both deleted; acting account `socadmin`. A third test account, ...-1008 (`soclab-w01`, created 07:47:21Z by the ATK-015 test LIVE-W01), appears only in group `None` changes; it was never privileged | PB-004-Q2 members by SID; 4720 event |
| Addresses and domains | none (local activity over the lab's management SSH) | - |
| Files, tasks, services, keys | none created by this scenario | ATK-017 steps; clean-state check 08:21:44Z |
| Data | none accessed | - |

The group `None` changes (3 added, 3 removed) are expected: `None` is the default primary
group (RID 513) that every new local account on a workgroup computer joins and leaves.

## 7. Investigation searches

Window 2026-12-22T07:47:00Z to 07:50:00Z, run with `playbooks/run_queries.py --playbook
PB-004 --param account=soclab-w04`. Results:
[IR-2026-001-pb004-searches.json](IR-2026-001-pb004-searches.json), SHA-256
`8241c3e92522bcce38757cf1c150bbfa91b6513379fcf2cdcf9f26b0ed4c2ae4`.

| Search | Parameters | Window (UTC) | Result file and SHA-256 | Finding |
|---|---|---|---|---|
| PB-004-Q1 privilege-escalation detections | - | as above | as above | 4 alerts, all Administrators on corp-ws01 by socadmin: 101001 x1, 100301 x3. Expected 100301 x1, which led to the defect |
| PB-004-Q2 Windows group membership changes | - | as above | as above | Administrators: added ...-1009, ...-1010; removed ...-1009, ...-1010. None: 3 added, 3 removed |
| PB-004-Q3 the account's life on Linux | account=soclab-w04 | as above | as above | 0 records, as expected for a Windows-only account |
| PB-004-Q4 accounts given sensitive privileges at logon | - | as above | as above | `socadmin` 28 times on corp-ws01 (one per SSH command) and OpenSSH's per-session virtual accounts (`sshd_NNNN`) |
| Follow-up: alerts for 100301 and 101001 with their event IDs | rule.id, eventID | as above | not saved (run by hand) | Two of the three 100301 alerts came from event **4733** (member removed) |

**The first run (08:52:01Z) must not be used.** It came minutes after the SIEM VM was
restarted, when 3 of the 6 index shards were still starting. The indexer answered without
an error and PB-004-Q2 reported "0 matched" for data it never searched. The search tools
now treat a response where not every shard answered as incomplete (section 11).

## 8. Evidence and chain of custody

| Item | Collected (UTC) / by | From (machine, path, command) | SHA-256 | Stored at | Transfers (when, to whom) |
|---|---|---|---|---|---|
| Alert 100303 (4720) | 2026-12-22T07:48Z / live validator | soc-siem01 alerts.json via `live_validate.py --samples` | 533bbd84f1cdaecc58db2ed1bc85ef7e587843149dc8d5ae3b9753986860aa7c | `reports/sample-alerts/DET-017-100303.json` | none |
| Alert 101001 (4732) | 2026-12-22T07:48Z / live validator | as above | 579dc289ecdd31e42809ea2b3e862ebd74a5b59555d77885f2995909f7cb7882 | `reports/sample-alerts/DET-018-101001.json` | none |
| Alert 100301 (4732) | 2026-12-22T07:48Z / live validator | as above | 5bbfe94b86dfc215f0be7548b4c92969bbf509ef39d559bd6d88673f9d0272dd | `reports/sample-alerts/DET-016-100301.json` | none |
| Live run results | 2026-12-22T07:51Z / live validator | `live_validate.py` | 0fa5c10786a9dba5c9e20f28e0abd94d17afb1c4ad7f8305a7bf78ad6ae789fe | `reports/validation-results/windows-live.json` (version of the 07:45Z run) | none |
| PB-004 search results | 2026-12-22T08:54Z / analyst | `run_queries.py` | 8241c3e92522bcce38757cf1c150bbfa91b6513379fcf2cdcf9f26b0ed4c2ae4 | this folder | none |

The hashes are of the files as they were when this report was written. The live results
and sample alerts are regenerated whenever the tests are run again, so later versions of
those files will have different hashes.

## 9. Actions

| Phase | Time (UTC) | Action | Approved by | Result | Reversible? |
|---|---|---|---|---|---|
| Containment | - | Not needed: simulation, accounts already deleted by the test cleanup | - | - | - |
| Eradication | 2026-12-22T07:48:21Z and 07:48:46Z | Test cleanup `Remove-LocalUser` for both accounts | (automatic, part of the test) | accounts gone; confirmed 08:21:44Z | n/a |
| Recovery | - | none needed | - | - | - |

For real activity PB-004 would apply: disable the new account, remove it from
Administrators, reset the acting account's password and review that session's activity.

## 10. Root cause and impact

**Shown by the evidence:** the activity was the lab scenario ATK-017 run by the live
validator as `socadmin`; it created two disabled test accounts without passwords, added
them to Administrators and deleted them seconds later. No other machine, account or data
was involved. Impact on confidentiality, integrity and availability: none.

**Inferred:** had this been real, an attacker holding an administrator session could have
used the same two commands to create a hidden administrator. The account being disabled
would have limited its immediate use, but an attacker can enable it later (event 4722).

## 11. Lessons learnt and improvements

| Improvement | Kind (detection, search, logging, hardening, process) | Owner | Due | Done |
|---|---|---|---|---|
| Rule 100301 alerted "Member added" on member-removed events (4733), because its parent rules 60154, 60159 and others match both additions and removals. Now requires event 4728, 4732 or 4756, as the Sigma rule already did; replay case DET-016-N2 is the regression test | detection | detection engineer | 2026-12-22 | yes: rule fixed 08:55:23Z; re-validated on the new rules (digest 146dd9bf6779): Windows replay 107/107 including DET-016-N2, Windows live 11/11, Linux live 11/11, network live 6/6, Sigma 96/96 (09:01-09:27Z) |
| Live cases only count alerts inside the measured window, so alerts raised by a cleanup step are never examined. Consider checking the cleanup window for unexpected alerts | process | detection engineer | - | no (PLANNED) |
| Search results where not every shard answered are now reported as incomplete instead of "0 matched" (`soclab.hunts.search_problem`, used by the hunts and playbook searches) | search | detection engineer | 2026-12-22 | yes (08:53:38Z) |
| A level-14 alert on a workstation scores P3; consider a minimum priority for correlation alerts | process | SOC lead | - | no (PLANNED) |
| Removing a member from a privileged group has no lab detection now. Only Wazuh's built-in rule 60154 ("Administrators Group Changed") alerts on it, with no DET ID (replay case DET-016-N2 fired 60154). A removal can be an attacker cleaning up; PB-004-Q2 shows removals | detection | detection engineer | - | no (PLANNED) |

## 12. Closure

| Criterion | Met? | Evidence |
|---|---|---|
| Classification recorded with evidence | yes | section 4 |
| Scope known, follow-up searches clean | yes | section 7 (re-run with all shards) |
| Containment, eradication and recovery complete (real activity) | not applicable (simulation) | clean-state check 08:21:44Z |
| Evidence stored with hashes and custody | yes | section 8 |
| Improvements recorded | yes | section 11 |
| System owner agrees | not applicable (lab) | - |

Closed (UTC) / by: 2026-12-22 / lab analyst
