# Atomic Red Team mapping

[Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) is an open library of
small tests, each tied to one MITRE ATT&CK technique. [atomic-mapping.md](atomic-mapping.md)
lists, for each lab scenario, the Atomic tests that exercise the same techniques and how
each one differs from what the lab does. It is generated from the scenario definitions by
`python -m soclab scenarios`, so edit the `atomic:` entries in
`../test-scenarios/ATK-NNN-*.yml`, not the mapping itself.

## Status: PARTIALLY TESTED (11 of 41 run)

**11 of the 41 mapped tests were executed on the Windows test VM (corp-ws01) on
2026-12-23**, each with the lab marker present and its cleanup verified; the remaining 30
were **NOT RUN**. The output of each executed test is in
[../../reports/validation-results/atomic-red-team.md](../../reports/validation-results/atomic-red-team.md),
and the "Run in lab" column of [atomic-mapping.md](atomic-mapping.md) says which. They were
run with the Invoke-AtomicRedTeam framework (see the runner,
[`run_atomic.py`](run_atomic.py)), which reads each test's commands from the atomics folder
on the VM.

The lab's detections are validated by the lab's own scenarios (see
[../validation/scenario-results.md](../validation/scenario-results.md)), not by these runs:
running an Atomic test exercises the technique, but the mapping is a reference, not proof
that a lab rule alerts. Some would not. For example, the ATK-019 card notes that an Atomic
Run-key test whose value is an executable path outside the folders rule 100203 watches
would not match that rule.

### Which 11 were run, and why the other 30 were not

A mapped test was run only if it targets Windows (corp-ws01), needs no download of a remote
payload, destroys no real log and disables no auditing the lab relies on, needs no domain
or extra module, and cleans up after itself. The 11 that qualified: five discovery tests
(whoami, the network-configuration group, systeminfo, the network-connections group,
tasklist) and six self-contained, reversible tests (three local-account creations, two
scheduled tasks, one HKCU Run value). The 30 not run, by reason:

- **18 Linux tests** — corp-ws01 is Windows. The lab's own Linux scenarios (ATK-001..013)
  exercise those techniques with real activity on corp-lnx01.
- **Download a remote payload or cradle** (would pull an executable or a script from the
  internet): T1543.003 #3 and #2 (a service binary), T1547.001 #3 (a RunOnce download
  cradle).
- **Flagged or needs extra tooling**: T1059.001 #17 (its atomic file is flagged by
  antivirus as offensive tooling), #15 (needs the AtomicTestHarnesses module).
- **Leaves the lab**: T1071.004 #3 (sends DNS queries to a public wildcard name).
- **Need a domain or RSAT**: T1069.002 #1, T1087.002 #1, T1482 #2 (corp-ws01 is in a
  workgroup with no domain controller).
- **Log tampering, held for a decision**: T1685.005 #1 (clears the real System log),
  T1685.001 #4 (disables audit categories the lab relies on) and #6 (disables a log
  channel). These are held for the same reason as the DET-020 Security-log clear.

Why the lab still leads with its own scenarios:

- Each lab scenario is small, cleans up after itself and refuses to run outside a marked
  lab host (see [../README.md](../README.md)).
- Each one is executed and checked by the same validator, against named alerts, with the
  result recorded.
- Many Atomic tests download payloads or change more of the system than a scenario needs.

## Where the entries come from

- Library version: commit `a0e3f9bc69fe` (2026-11-06) of
  `redcanaryco/atomic-red-team`.
- Every entry's technique, test number, test name, GUID and executor was checked against
  the library's Windows and Linux CSV indexes at that commit (41 entries, 0 mismatches,
  2026-12-22). The comparisons were written after reading each test's YAML file at the
  same commit.
- Techniques are written in ATT&CK v20 terms, and each mapped technique ID is checked
  against the lab's ATT&CK reference (`detections/mappings/attack-reference.json`).
- A scenario without a suitable test has a note instead (for example, the library had no
  test for T1098.007 at that commit).

## Running the safe set again, or one test yourself

The 11 safe tests are run by [`run_atomic.py`](run_atomic.py) on corp-ws01 (install the
framework once inside the VM, as below):

```sh
python attack-simulation/atomic-red-team/run_atomic.py --state-dir <labctl state dir> \
    --results reports/validation-results/atomic-red-team.json \
    --markdown reports/validation-results/atomic-red-team.md
```

To run one test by hand: only on a disposable, isolated lab VM, never on your own computer
or a shared network. Read the test first: some tests change security settings, download
files or are hard to undo. The commands below are from the
[Invoke-AtomicRedTeam wiki](https://github.com/redcanaryco/invoke-atomicredteam/wiki)
(read 2026-12-22).

```powershell
# Install the execution framework (PowerShell 5 or later; PowerShell 7 on Linux)
Install-Module -Name invoke-atomicredteam,powershell-yaml -Scope CurrentUser

# The tests themselves live in an "atomics" folder (default C:\AtomicRedTeam\atomics);
# see the wiki's installation page for how to download it.

# Look before you run: commands, inputs, prerequisites and cleanup of one test, by GUID
Invoke-AtomicTest T1059.001 -TestGuids a538de64-1c74-46ed-aa60-b995ed302598 -ShowDetails
Invoke-AtomicTest T1059.001 -TestGuids a538de64-1c74-46ed-aa60-b995ed302598 -CheckPrereqs

# Run it, then clean up
Invoke-AtomicTest T1059.001 -TestGuids a538de64-1c74-46ed-aa60-b995ed302598
Invoke-AtomicTest T1059.001 -TestGuids a538de64-1c74-46ed-aa60-b995ed302598 -Cleanup
```

Add `-PathToAtomicsFolder <folder>` if the atomics folder is somewhere else. The test
used above is ATK-014's first entry (encoded PowerShell), which `run_atomic.py` does **not**
run (its file is flagged by antivirus). After running a test, search the SIEM for the
alerts the matching scenario card expects, and record what fired; `run_atomic.py` records
each test's own output and whether its artefact was cleaned up, not whether a lab rule
alerted.
