# User guide

How to use the lab once it is built ([installation.md](installation.md)): start it, run
an attack scenario, see the alert, investigate it with a playbook, hunt, and shut down.
Commands run on the host from the repository root; `labctl` stands for
`python infrastructure/virtualbox/labctl.py --state-dir .labstate`.

## 1. Start the lab

```sh
labctl start soc-siem01                  # always first: the SIEM
labctl start corp-lnx01 corp-ws01        # the endpoints you need
labctl status
```

Wait a minute after soc-siem01 starts before searching: the indexer needs time to bring
its data online. After resuming a Linux VM from saved state, correct its clock:
`labctl ssh corp-lnx01 -- 'sudo systemctl restart systemd-timesyncd'`.

**Check:** `labctl ssh soc-siem01 -- 'sudo /var/ossec/bin/agent_control -l'` shows the
endpoints as Active.

## 2. Open the dashboard

Start the SSH tunnel from [network-architecture.md](../architecture/network-architecture.md)
section 7.3, open `https://127.0.0.1:8443`, accept the warning for the lab's own
certificate, and log on with the dashboard password from the Wazuh installer (kept on
soc-siem01, never in the repository). In the dashboard, the alerts of the lab's rules
have descriptions starting with `DET-`.

## 3. Run an attack scenario

Pick a scenario from [attack-simulation/validation/scenario-results.md](../attack-simulation/validation/scenario-results.md)
and read its card first: it lists the exact commands, the expected alerts and the clean-up.
Then run it through the validator, which also checks the alerts:

```sh
python tests/detection-validation/live_validate.py tests/detection-validation/cases/windows-live.yml \
    --state-dir .labstate --only ATK-017
```

The validator prints PASS or FAIL per case, the alerts that were missing and any other lab
detections that fired. It writes nothing unless you add `--results`.

## 4. Look at the alert

In the dashboard (or with `scripts/bash/indexer-search.sh` on soc-siem01), find the alert
by its description, for example `DET-018`. Read:

- `rule.description`, `rule.level`, `rule.mitre.id`: what fired, how severe, which ATT&CK
  technique;
- `agent.name`: which machine;
- the event fields (`data.win.eventdata.*` on Windows, `data.audit.*` on Linux): who did
  what, from which logon session, to which object;
- `full_log`: the original event.

The detection's page in `detections/<platform>/DET-NNN.md` explains what it means, how to
investigate it, common false positives and the response.

## 5. Investigate with a playbook

The table "The playbooks" in [../playbooks/README.md](../playbooks/README.md) shows which
playbook covers which detections. The playbook gives the triage questions, the searches to run, and the containment, eradication
and recovery steps. Run its searches for the alert's time window:

```sh
python playbooks/run_queries.py --state-dir .labstate --playbook PB-004 \
    --param account=soclab-w04 --since 2026-12-22T07:47:00Z --until 2026-12-22T07:50:00Z \
    --results /tmp/pb004.json --markdown /tmp/pb004.md
```

Without `--results` and `--markdown` the runner overwrites the repository's recorded
results in `playbooks/`; give your own files for an investigation. A search whose shards
did not all answer is reported as FAILED rather than as "0 matched"; run it again.

Write the case up with
[../playbooks/incident-response/incident-report-template.md](../playbooks/incident-response/incident-report-template.md).
[../reports/investigation-reports/IR-2026-001-atk017-local-admin.md](../reports/investigation-reports/IR-2026-001-atk017-local-admin.md)
is a worked example on real lab alerts. Decide first whether the activity was a lab
simulation: the playbooks' common process
([incident-handling.md](../playbooks/incident-response/incident-handling.md)) says how.

## 6. Hunt

The hunts in [../threat-hunting/](../threat-hunting/README.md) look for activity that no
rule alerted on. Each has a hypothesis, a search and a way to read the result:

```sh
python threat-hunting/run_hunts.py --state-dir .labstate --hunt HUNT-012 --results /tmp/hunts.json
```

## 7. Generate a report

```sh
PYTHONPATH=scripts/python python -m soclab enrich alerts.jsonl -o enriched.jsonl
PYTHONPATH=scripts/python python -m soclab report enriched.jsonl -o report.md
```

`alerts.jsonl` is one Wazuh alert per line (for example a copy of
`/var/ossec/logs/alerts/alerts.json` from soc-siem01). The report lists hosts by priority,
correlations, detections, and the busiest addresses.

## 8. Clean up and shut down

Scenario runs clean up after themselves. On corp-ws01, `Clear-LabTest.ps1` removes
anything a test left behind (it compares with the baseline from `Initialize-LabTest.ps1`).

```sh
VBoxManage controlvm corp-lnx01 savestate      # keep it for later (fast resume)
labctl stop corp-ws01
labctl stop soc-siem01                         # last, so it receives the endpoints' final events
```
