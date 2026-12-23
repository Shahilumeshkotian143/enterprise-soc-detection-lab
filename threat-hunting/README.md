# Threat hunting

Nineteen hypothesis-driven hunts against the lab's Wazuh archives. Every hunt is a written
hypothesis, a search in OpenSearch query DSL that was **executed** against the lab SIEM, the
recorded result, and findings written by a person after reading that result.

| Path | What it is |
|---|---|
| [hypotheses/](hypotheses/) | The hunt definitions (the source): hypothesis, ATT&CK mapping, telemetry, search, how to read it, findings and outcome. |
| [queries/](queries/) | The exact search body that was sent for each hunt, time window included (generated). |
| [reports/](reports/) | One report per hunt with the result tables and findings, [hunt-summary.md](reports/hunt-summary.md), and `hunt-results.json` (the trimmed indexer responses). |
| [run_hunts.py](run_hunts.py) | Runs the searches on the SIEM and records the responses. |

Start with [reports/hunt-summary.md](reports/hunt-summary.md): one line per hunt with its
status, the number of matching events and the outcome.

## What is covered

| Topic | Hunts |
|---|---|
| PowerShell abuse | HUNT-001 |
| Authentication failures | HUNT-002 (Windows), HUNT-010 (Linux SSH) |
| Remote logons | HUNT-003 (Windows network and RDP), HUNT-011 (SSH) |
| Privileged use and administrator activity | HUNT-004 (accounts, groups, special privileges), HUNT-012 (sudo) |
| Process chains | HUNT-005, HUNT-013 (execution from temporary folders) |
| Service creation | HUNT-006 |
| Persistence | HUNT-007 (Windows), HUNT-014 (Linux) |
| Defence impairment | HUNT-008 (log clearing, auditing, Defender, firewall, Sysmon) |
| Discovery | HUNT-009 |
| Outbound DNS | HUNT-015 (tunnelling, generated names), HUNT-016 (LLMNR, NBT-NS, mDNS) |
| Endpoint-to-endpoint traffic | HUNT-017 |
| Command and control, exfiltration | HUNT-018 (beaconing), HUNT-019 (large uploads) |

Each hunt maps to ATT&CK v20.1 techniques; the loader rejects unknown, revoked or deprecated
techniques and tactics that do not belong to the technique.

## Method

1. **Hypothesis:** what an attacker would do and what trace it would leave, in one paragraph.
2. **Telemetry:** which events would hold that trace (Sysmon, Windows Security, auditd, file
   integrity monitoring, sshd and sudo logs, Zeek).
3. **Search:** a query plus aggregations that turn thousands of events into a short list to
   read: counts per source, rarest pairs, ranked hosts, examples.
4. **Run:** `run_hunts.py` sends the search with a fixed time window and stores the response,
   the window and a SHA-256 digest of the search.
5. **Review:** an analyst reads the result and writes `findings` and `outcome` in the
   definition, with `reviewed_run` set to the run they describe.
6. **Recommended rule:** whether an existing detection covers the pattern or a new one is
   needed.

The reports are generated, so they cannot drift from the evidence. A report says
`OUT OF DATE` when its search changed after the run and `STALE` when the findings were written
for an earlier run, and `python -m soclab hunts --check` (also run by the test suite) fails
in both cases.

## The data and its limits

Read every finding with these in mind; each report repeats what applies to it.

- **Windows hunts (HUNT-001 to HUNT-009) now run on both real and synthetic events.**
  corp-ws01's real Sysmon and Windows Security events — including the Atomic Red Team tests
  recorded on 2026-12-23 — are in the data, alongside the 644 synthetic Windows events that
  the detection replay tests injected through the Wazuh manager under test host names such as
  `h-det005p`. Each report separates the two: it says which matches are the real endpoint,
  the lab's own automation or the recorded tests, and which are synthetic replay. The
  findings below were reviewed against the 2026-12-23 run (`reviewed_run` in each hypothesis;
  `python -m soclab hunts --check` confirms each review still matches its run).
- **Linux and network hunts (HUNT-010 to HUNT-019) ran on real lab activity:** the lab's own
  administration plus the simulated attacks of the live tests (scenarios ATK-001 to
  ATK-013, all harmless and inside the isolated lab network). Findings say which is which.
- **Zeek sees only the lab segment.** The VMs' normal DNS and internet traffic leave through
  the VirtualBox NAT adapter, which no sensor watches, so the network hunts see test traffic
  and link-local chatter, not everyday behaviour.
- **The hunter shows up in the data.** labctl's SSH logins from `10.0.2.2` (VirtualBox NAT)
  and the `sudo bash indexer-search.sh` commands that run these searches are part of what
  HUNT-010 to HUNT-012 count.
- **One fixed window:** 2026-12-21 00:00 to 2026-12-23 16:00 UTC, so anyone re-running a
  query file while the data is kept gets the same numbers.

## Notes for writing searches against Wazuh archives

These came out of building and reviewing the hunts; several were found because a result
looked wrong.

- **A complete answer is not guaranteed by HTTP 200.** OpenSearch returns partial results
  when some shards fail. A `top_hits` example without a `sort` (ranked by relevance score,
  which a filter-only search does not compute) inside a `multi_terms` bucket made three of
  six shards fail with a `null_pointer_exception`, and two hunts reported 0 events instead of
  147 and 26; a third silently lost about half its events (it kept 227 of 478). The runner now records `_shards` and
  treats any failed shard or time-out as a failed hunt, and every `top_hits` must be sorted.
- **Decoded values are strings.** Fields are mapped as keywords, so sums need a script
  (`Long.parseLong`) and IP ranges are written as prefixes or a regular expression instead of
  CIDR blocks.
- **Windows paths are stored with doubled backslashes** (`C:\\Windows\\System32\\...`), so
  the searches avoid backslashes. File names need a boundary: `*sc.exe` also matched
  `csc.exe` (the C# compiler) in the test data, so HUNT-009 uses a regular expression that
  needs a non-alphanumeric character before the name.
- **`full_log` is analysed text:** match it with `match_phrase`, not wildcards.
- **The computer name inside an event is only data.** One event named its computer
  `corp-ws01` long before that VM existed: it was a hand-written decoder test sent through
  the manager. `agent.name`, `agent.id` and `location` say where an event really came from.

## Running the hunts

Requirements: the lab VMs running (`soc-siem01` at least) and labctl's state folder with the
lab's SSH key. The searches only read; nothing is changed on the SIEM.

```bash
# All hunts, default window from 2026-12-21T00:00:00Z until now
python threat-hunting/run_hunts.py --state-dir <labctl state folder>

# Some hunts, a fixed window
python threat-hunting/run_hunts.py --state-dir <dir> --hunt HUNT-016 --hunt HUNT-017 \
    --since 2026-12-21T00:00:00Z --until 2026-12-22T02:00:00Z
```

The script writes `reports/hunt-results.json` (keeping the results of hunts it did not run)
and regenerates the query files and reports. Exit status: 0 all searches complete, 1 a
search failed or was incomplete (the error is recorded and the report says FAILED), 2 the
lab or the definitions could not be used.

Then read each new report, update `findings`, `outcome` and `reviewed_run` in the
definition, and regenerate:

```bash
pip install -e .                  # once, provides the soclab command
soclab hunts                      # or: PYTHONPATH=scripts/python python -m soclab hunts
soclab hunts --check              # 0 only if everything is current, executed and reviewed
```

To run one search by hand on the SIEM with the repository's helper:

```bash
export MSYS_NO_PATHCONV=1         # Git Bash on Windows only: keeps /tmp/... unchanged
python infrastructure/virtualbox/labctl.py --state-dir <dir> ssh soc-siem01 -- mkdir -p /tmp/soclab
python infrastructure/virtualbox/labctl.py --state-dir <dir> push soc-siem01 \
    scripts/bash/indexer-search.sh threat-hunting/queries/HUNT-016-llmnr-nbtns-mdns-name-resolution.json /tmp/soclab/
python infrastructure/virtualbox/labctl.py --state-dir <dir> ssh soc-siem01 -- \
    sudo bash /tmp/soclab/indexer-search.sh --index "'wazuh-archives-4.x-*'" \
    /tmp/soclab/HUNT-016-llmnr-nbtns-mdns-name-resolution.json
```

The index pattern is quoted twice because ssh passes the command line to the shell on the
SIEM: the outer quotes are for your shell, the inner ones for the remote one. Without
`--index` the helper searches the alerts (`wazuh-alerts-4.x-*`).

## Adding a hunt

Copy a definition in `hypotheses/` to `HUNT-NNN-short-name.yml` and change it. The loader
checks the file name and ID, the text fields, the platform, the index pattern, the related
detections (`DET-NNN`), the ATT&CK mapping, the query keys and aggregation types (terms,
multi_terms, date_histogram, filters, filter, cardinality, min, max, sum, avg, value_count,
top_hits), a `sort` on `top_hits` and on any search that returns events, and `show` (the
columns to print) when it does. Leave `findings` and `outcome` as `Not reviewed yet.` until
the hunt has run and someone has read the result.
