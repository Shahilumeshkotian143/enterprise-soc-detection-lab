# Scripts

Tools for running and checking the lab. Scripts that build the lab VMs or install SIEM
components are in `infrastructure/`; the attack scenario scripts are in
`attack-simulation/test-scenarios/`.

## Python: the `soclab` toolkit

`python/soclab/` is a small Python package (Python 3.10 or later; packages in
`requirements.txt`). It runs on the computer that holds the repository and needs no lab VM
unless a command says so. Run it from the repository root:

```sh
pip install -r requirements.txt
PYTHONPATH=scripts/python python -m soclab --help
PYTHONPATH=scripts/python python -m soclab <command> --help
```

| Command | What it does |
|---|---|
| `parse` | Parse log files into one record shape: syslog (SSH and sudo messages split into fields), JSON lines (Wazuh alerts, Suricata EVE, Zeek JSON) and Windows event XML |
| `normalise` | Convert alerts and logs to one common event schema |
| `enrich` | Add asset, ATT&CK and indicator context to alerts, and a priority from severity and asset criticality |
| `report` | Summarise alerts as a security report |
| `hash` | Hash files and compare them with a list of known hashes |
| `iocs` | Extract indicators (IP addresses, domains, URLs, hashes) from text |
| `attack` | Look up and check ATT&CK technique IDs against `detections/mappings/attack-reference.json` |
| `inventory` | Build an asset inventory from `architecture/assets.yml` |
| `correlate` | Join endpoint and network alerts from the same host (DET-056); runs as a service on the SIEM VM |
| `forward` | Follow log files that come and go and append them to one file (used on the SIEM VM) |
| `sigma` | Convert the Sigma rules to indexer (OpenSearch) queries |
| `sysmon-validate` | Check a Sysmon configuration against the Sysmon schema before deploying it |
| `catalog` | Generate the detection pages, catalogue and matrix in `detections/` |
| `coverage` | Generate the ATT&CK coverage report and Navigator layer |
| `validation` | Generate the per-detection validation records |
| `hunts` | Build the threat hunt reports from the hunt definitions and results |
| `scenarios` | Build the attack scenario cards from the definitions and live results |

The generators (`catalog`, `coverage`, `validation`, `hunts`, `scenarios`) accept `--check`,
which writes nothing and exits 1 if a generated file is out of date.

Each module has unit tests in `tests/unit/`. The toolkit reads local files only; it calls
no external service.

`python/build_attack_reference.py` builds `detections/mappings/attack-reference.json` from
MITRE's Enterprise ATT&CK STIX bundle, keeping only technique IDs, names, tactics and
revoked or deprecated flags:

```sh
python scripts/python/build_attack_reference.py enterprise-attack.json -o detections/mappings/attack-reference.json
```

## PowerShell: Windows lab endpoint

Run these on the Windows lab VM (`corp-ws01`) in an elevated PowerShell (Windows PowerShell
5.1). Each script has full help: `Get-Help .\<script>.ps1 -Full`. All of them were run on
corp-ws01 on 2026-12-22 (TESTED); the bugs found then were fixed.

| Script | What it does | Changes the machine? |
|---|---|---|
| `Set-LabTime.ps1` | Sets the time zone to UTC and keeps the clock synchronised | yes |
| `Set-LabLogging.ps1` | Turns on the audit policy and PowerShell logging the detections need | yes |
| `Install-Sysmon.ps1` | Installs or updates Sysmon with `infrastructure/sysmon/sysmonconfig-soclab.xml` and checks it logs | yes |
| `Get-LabHealth.ps1` | Health check: lab services, Wazuh agent, disk, memory, logs, time, pending restart, path to the manager | no |
| `Test-LabTelemetry.ps1` | Checks that the events the detections need are written and that the agent sends them | no |
| `Test-LabPosture.ps1` | Security posture check: protections on or off, and the logging the detections rely on | no |
| `Get-LabAccountAudit.ps1` | Audits local accounts and privileged group members and flags common weaknesses | no |
| `Initialize-LabTest.ps1` | Checks the prerequisites for a simulation and records a baseline | writes the baseline only |
| `Clear-LabTest.ps1` | Removes `soclab-` objects created after the baseline (users, group memberships, tasks, services, Run keys, Startup files, WMI subscriptions, firewall rules) | yes |
| `Export-LabEvents.ps1` | Copies recent event logs to an evidence folder with a SHA-256 per file | writes the evidence folder only |
| `LabBaseline.psm1` | Shared functions for the scripts above | - |

`Initialize-LabTest.ps1` and `Clear-LabTest.ps1` refuse to run without the lab marker
`C:\ProgramData\soclab\lab-host` (written by `infrastructure/windows/Set-LabNetwork.ps1`).
The set-up scripts (`Set-LabTime`, `Set-LabLogging`, `Install-Sysmon`) do not check it: run
them only on a lab VM.
Two more Windows scripts are in `infrastructure/windows/`: `Set-LabNetwork.ps1` (static lab
address and the marker) and `Install-WazuhAgent.ps1`.

## Bash

`bash/indexer-search.sh` runs a search against the Wazuh indexer on the SIEM VM and prints
the JSON result. The threat hunts and playbook searches use it.

```sh
sudo ./indexer-search.sh query.json                                   # alerts index
sudo ./indexer-search.sh --index 'wazuh-archives-4.x-*' - < query.json  # every event
```

The indexer password is taken from `SOCLAB_INDEXER_PASSWORD`, else from the installer's
archive on the SIEM VM, else typed at a prompt. It is passed to `curl` through a pipe, so it
never appears in the process list. The server certificate is checked against the lab's own
certificate authority. See `.env.example` for the variables.
