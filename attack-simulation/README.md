# Attack simulation

This folder holds the lab's attack scenarios: small, safe stand-ins for real attacker
behaviour, written to check that the lab's detections fire. Each scenario was run on the
lab VMs and its alerts were recorded. **All activity here is simulated.** None of it is a
real compromise, and none of it should ever run outside an isolated lab.

| Folder | What is in it |
|---|---|
| [test-scenarios/](test-scenarios/) | One definition (`ATK-NNN-*.yml`) and one generated card (`ATK-NNN-*.md`) per scenario, plus the Linux and network scripts (`atk-*.sh`) and their helpers |
| [validation/](validation/) | [scenario-results.md](validation/scenario-results.md): one line per scenario with its status, cases and latest run |
| [atomic-red-team/](atomic-red-team/) | [atomic-mapping.md](atomic-red-team/atomic-mapping.md): related Atomic Red Team tests, the runner (`run_atomic.py`) for the 11 that were run, and a [README](atomic-red-team/README.md) giving the reason each test was run or not |

## Safety model

Every scenario follows the same rules:

- **It runs only on a marked lab machine.** On Linux each script refuses to run unless
  `/etc/soclab-lab-host` exists; the lab's cloud-init template
  (`infrastructure/virtualbox/cloud-init/user-data.tmpl.yaml`) creates that file on the lab
  VMs. On Windows each command first checks for `C:\ProgramData\soclab\lab-host`, written by
  `infrastructure/windows/Set-LabNetwork.ps1`, and stops with exit code 3 if it is missing.
  Never create a marker on a computer you care about.
- **It needs deliberate action.** The Linux scripts need `sudo`; those that change the
  system (accounts, sudo rules, cron and systemd, SSH keys, logging) ask for confirmation
  first, and `--yes` skips the question (the validator uses it).
- **It cleans up.** Everything a scenario creates is named `soclab-...` and is removed by its
  cleanup step. On Windows, `scripts/powershell/Clear-LabTest.ps1` also removes `soclab-`
  objects left behind. Event log entries the tests wrote stay, because they are the
  evidence. ATK-020's audit-policy change is switched back by the case itself.
- **It does nothing harmful.** No exploit, no real credential theft, no malware. The
  "known-bad file" (ATK-007) is the EICAR antivirus test file, a harmless 68-byte text
  file, whose hash is on the lab's own block list. The "internet server" of the network scenarios is `sim_server.py` on the
  SIEM VM at 203.0.113.50, an address from a documentation range (RFC 5737) that is never
  routed on the internet; `atk-net-server.sh` starts and stops it.
- **One test is deliberately left out.** Clearing the Windows Security log (DET-020) would
  destroy evidence, so it was not run (see the ATK-020 card).

## Scenarios

There are 21 scenarios: ATK-001 to ATK-013 run on the Linux endpoint `corp-lnx01` and the
SIEM/sensor `soc-siem01`, and ATK-014 to ATK-021 run on the Windows endpoint `corp-ws01`.
[validation/scenario-results.md](validation/scenario-results.md) lists them all with their
ATT&CK techniques, cases, detections and status.

Each card in `test-scenarios/` gives the scenario's objective, ATT&CK techniques,
prerequisites, host, the exact commands that were run, the expected behaviour and
telemetry, the detection and the recorded alert text, the validation result, the evidence
files, cleanup, troubleshooting and related Atomic Red Team tests.

## How the cards are made

The cards are generated, so they cannot drift from what was actually run:

- The **definition** (`ATK-NNN-*.yml`) holds the text written by hand: objective,
  prerequisites, expected behaviour, telemetry, troubleshooting and the Atomic Red Team
  comparison.
- The **steps** come from the live case files in `tests/detection-validation/cases/`
  (`linux.yml`, `network.yml`, `windows-live.yml`), which the validator executes.
- The **results and alert texts** come from the recorded runs in
  `reports/validation-results/` (`linux-live.json`, `network-live.json`,
  `windows-live.json`).

A scenario is **VALIDATED** only when every one of its cases raised all of its expected
alerts on the current rules. If a case's expectations or the rules change after a run, the
scenario shows **OUT OF DATE** until it is run again.

Regenerate or check the cards from the repository root (Python 3.10 or later, with the
packages in `requirements.txt`):

```sh
PYTHONPATH=scripts/python python -m soclab scenarios          # write the cards
PYTHONPATH=scripts/python python -m soclab scenarios --check  # exit 1 if out of date or not VALIDATED
```

## Running a scenario

Scenarios are run through the validator, which also checks the alerts. Run it from the
repository root on the computer that manages the lab VMs:

```sh
python tests/detection-validation/live_validate.py tests/detection-validation/cases/linux.yml \
    --state-dir <labctl state directory> --only ATK-003
```

- `--only` takes a scenario ID or a case ID and can be repeated; without it, every case in
  the file runs.
- Nothing is written unless you add `--results <file.json>` (and optionally
  `--markdown <file.md>` and `--samples <folder>`).
- For Linux cases the validator first copies `test-scenarios/` to `~/soclab-sim` on the VM.
- The network scenarios (`network.yml`) need the simulated server: start it first on
  `soc-siem01` with `sudo ./atk-net-server.sh start` (the case file's header lists its
  prerequisites), and stop it afterwards with `sudo ./atk-net-server.sh stop`.

The scenarios that use `corp-lnx01` need it running. If it is in saved state, resume it
first:

```sh
python infrastructure/virtualbox/labctl.py --state-dir <labctl state directory> start corp-lnx01
```

A Linux script can also be run by hand on a lab VM, for example
`sudo bash atk-003-tmp-execution.sh run`, then `... cleanup`. Each script prints its
actions with `--help`. Running by hand does not record any evidence.

## Atomic Red Team

The lab runs its own scenarios rather than Atomic Red Team tests, so that each one is
small, reversible and checked against a known alert. Related Atomic Red Team tests are
listed for each scenario, with how they differ. Of the 41 mapped tests, **11 were run on
the Windows test VM (`corp-ws01`) on 2026-12-23**, each with the lab marker present and its
clean-up checked ([results](../reports/validation-results/atomic-red-team.md)); the other
**30 are NOT RUN**, each with its reason. See
[atomic-red-team/README.md](atomic-red-team/README.md).
