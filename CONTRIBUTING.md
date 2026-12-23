# Contributing

Thank you for helping. This is a learning and research lab, so contributions are judged
first on honesty: a detection, test or document is only as good as the evidence behind it.

## Ground rules

1. **Evidence before status.** Never mark a detection VALIDATED, or a test passed, without
   having run it. Statuses are computed from recorded results by `soclab catalog`; do not
   edit generated files by hand.
2. **Lab only.** Attack simulations must be safe, reversible, refuse to run without the lab
   marker, and clean up after themselves. No exploits, no real credential theft, no malware.
   The EICAR test file is the only "malicious" file allowed.
3. **No secrets or personal data.** No passwords, keys, tokens, real names, real addresses
   or production logs. Use documentation address ranges (RFC 5737: 192.0.2.0/24,
   198.51.100.0/24, 203.0.113.0/24) and the lab's host names. Raw event exports (`.evtx`,
   `.pcap`) stay out of the repository.
4. **Text only.** Diagrams are Mermaid source. No images, videos or binary files.
5. **Say what was not tested.** Anything you could not run is marked NOT TESTED; anything not
   built is PLANNED.

## Setting up

```sh
python -m venv .venv
.venv/Scripts/pip install -r requirements-dev.txt     # Linux/macOS: .venv/bin/pip
.venv/Scripts/python -m pytest
```

The unit and integration tests need no lab. To test detections you need the lab VMs
([documentation/installation.md](documentation/installation.md)).

## Adding or changing a detection

Follow [detections/README.md](detections/README.md) ("Adding a detection") and
[documentation/maintenance.md](documentation/maintenance.md) ("Changing a detection"). In
short: rule, metadata (with a `tuning_history` entry for changes), Sigma rule or
`sigma_note`, replay cases (positive and benign), a live case where possible, deploy, run
the tests, regenerate, and include the new result files in your change.

Map techniques with current ATT&CK IDs only: `soclab catalog` (and therefore the unit
tests) stops on an unknown, revoked or deprecated ID, or a technique filed under the wrong
tactic. `soclab attack` looks IDs up while you write.

## Adding a scenario, hunt or playbook

- Scenario: a definition `attack-simulation/test-scenarios/ATK-NNN-<name>.yml`, a live case
  that runs it, then `soclab scenarios` ([attack-simulation/README.md](attack-simulation/README.md)).
- Hunt: a definition in `threat-hunting/hypotheses/`, run it, then `soclab hunts`
  ([threat-hunting/README.md](threat-hunting/README.md)).
- Playbook: see [playbooks/README.md](playbooks/README.md) ("Adding or changing a search").

## Before you open a pull request

- [ ] `python -m pytest` passes.
- [ ] `soclab catalog --check`, `coverage --check`, `validation --check`, `hunts --check` and
      `scenarios --check` exit 0 (run with `PYTHONPATH=scripts/python python -m soclab ...`).
- [ ] Shell scripts pass `bash -n`; new scenario scripts source `lib.sh` and end with `main "$@"`, which checks the lab marker and root before any action.
- [ ] No secrets, personal data or binary files (`git diff --stat` and a read of every file).
- [ ] Documentation updated where behaviour changed, with NOT TESTED where applicable.
- [ ] An entry in [CHANGELOG.md](CHANGELOG.md).

## Style

British English in prose. Explain a technical term the first time it appears. Keep
sentences short and state facts with their evidence (a file, a time, a result). Code
follows the existing style (see `.editorconfig`).
