# Incident report template

Copy this file for each case and fill it in; keep the copy with the case's evidence,
**outside the repository** (a report can contain real names, paths and addresses). Write
every time in UTC as `YYYY-MM-DDTHH:MM:SSZ`. Delete the guidance in italics when you fill a
section in. The process behind each section is in
[`incident-handling.md`](incident-handling.md).

---

## 1. Case

| Field | Value |
|---|---|
| Case number | |
| Title | *one line: what happened, where* |
| Playbook(s) used | *for example PB-002, then PB-003* |
| Opened (UTC) / by | |
| Current status | open / contained / eradicated / recovered / closed |
| Priority | *P1-P4 as scored by `soclab enrich`, and the final priority with the reason if it was raised by hand* |
| Classification | simulation / real; true positive / benign true positive / false positive |

## 2. Summary

*Three to five sentences for a reader who will read nothing else: what happened, how it was
found, what was affected, what was done, whether it is over.*

## 3. Detection

| Time (UTC) | Rule | Detection | Machine | Key fields (account, address, path) |
|---|---|---|---|---|
| | | | | |

*How the case started (alert, hunt, report from a person) and how long the activity ran
before it was detected.*

## 4. Simulation or real

*The evidence for the classification: the lab markers found, the live test run and its
`measured_utc` to `ended_utc` window, or why the activity could not be traced to a
simulation (section 3 of incident-handling.md).*

## 5. Timeline

| Time (UTC) | Source (log, search, person) | What happened or what was done | By (role) |
|---|---|---|---|
| | | | |

## 6. Scope

| Kind | Affected | How established (search id, command) |
|---|---|---|
| Machines | | |
| Accounts | | |
| Addresses and domains | | |
| Files, tasks, services, keys | | |
| Data | | |

## 7. Investigation searches

| Search | Parameters | Window (UTC) | Result file and SHA-256 | Finding |
|---|---|---|---|---|
| | | | | |

## 8. Evidence and chain of custody

| Item | Collected (UTC) / by | From (machine, path, command) | SHA-256 | Stored at | Transfers (when, to whom) |
|---|---|---|---|---|---|
| | | | | | |

## 9. Actions

| Phase | Time (UTC) | Action | Approved by | Result | Reversible? |
|---|---|---|---|---|---|
| Containment | | | | | |
| Eradication | | | | | |
| Recovery | | | | | |

## 10. Root cause and impact

*How the attacker (or the simulation) got in or what made the activity possible, what it
reached, and the effect on confidentiality, integrity and availability. Separate what the
evidence shows from what is inferred.*

## 11. Lessons learnt and improvements

| Improvement | Kind (detection, search, logging, hardening, process) | Owner | Due | Done |
|---|---|---|---|---|
| | | | | |

## 12. Closure

| Criterion | Met? | Evidence |
|---|---|---|
| Classification recorded with evidence | | |
| Scope known, follow-up searches clean | | |
| Containment, eradication and recovery complete (real activity) | | |
| Evidence stored with hashes and custody | | |
| Improvements recorded | | |
| System owner agrees | | |

Closed (UTC) / by:
