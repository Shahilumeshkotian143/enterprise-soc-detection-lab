# Enterprise SOC Detection Lab

A small security operations centre (SOC) that runs on one computer: a SIEM, a network
sensor, a Linux server and a Windows workstation in VirtualBox. Every detection was tested
in the lab, and the evidence is in this repository. 23 of the 56 detections were validated
against live attacks; the rest were tested with replayed events.

> **Everything in this lab is a simulation.** All attack activity runs only inside the
> isolated lab VMs. No real malware, ransomware or credential theft is used. See
> [Security](#security) and the [Disclaimer](#disclaimer).

## Contents

1. [Overview](#overview)
2. [Purpose](#purpose)
3. [Learning objectives](#learning-objectives)
4. [Architecture](#architecture)
5. [Technology stack](#technology-stack)
6. [Minimum requirements](#minimum-requirements)
7. [Recommended requirements](#recommended-requirements)
8. [Software](#software)
9. [Repository structure](#repository-structure)
10. [Deployment profiles](#deployment-profiles)
11. [Installation](#installation)
12. [Configuration](#configuration)
13. [Log collection](#log-collection)
14. [Detection engineering](#detection-engineering)
15. [Rule catalogue](#rule-catalogue)
16. [MITRE ATT&CK mapping](#mitre-attck-mapping)
17. [Attack simulation](#attack-simulation)
18. [Threat hunting](#threat-hunting)
19. [Incident response playbooks](#incident-response-playbooks)
20. [Python toolkit](#python-toolkit)
21. [PowerShell scripts](#powershell-scripts)
22. [Testing method](#testing-method)
23. [Validation results](#validation-results)
24. [Security](#security)
25. [Limitations](#limitations)
26. [Troubleshooting](#troubleshooting)
27. [Future work](#future-work)
28. [How this project was built](#how-this-project-was-built)
29. [Licence](#licence)
30. [Disclaimer](#disclaimer)

## Overview

The lab has three virtual machines (VMs) on one isolated network, `soclab-lan`
(10.10.20.0/24):

| VM | Role | Address |
|---|---|---|
| `soc-siem01` | Wazuh SIEM (manager, indexer, dashboard), Suricata and Zeek network sensor, the lab's forwarder and correlator | 10.10.20.5 |
| `corp-lnx01` | Ubuntu server with the Wazuh agent and auditd | 10.10.20.20 |
| `corp-ws01` | Windows 11 workstation with Sysmon and the Wazuh agent | 10.10.20.101 |

These three VMs are **deployment profile B, built without its domain controller**
(`corp-dc01`, PLANNED): no Active Directory domain exists in the lab, and `corp-ws01` is
in a workgroup. Detections for events that only a domain controller writes were tested
with synthetic events only ([Deployment profiles](#deployment-profiles)).

On top of this sit 56 detections, 21 attack scenarios that trigger them, 19 threat hunts,
12 incident response playbooks, a Python toolkit and PowerShell scripts. Each detection
has a status that the tooling works out from the recorded test results. Nobody types it in
by hand (see [Validation results](#validation-results)).

Some terms used throughout:

- **SIEM (security information and event management)**: a system that collects logs from
  many machines, checks them against rules and raises alerts. Here it is
  [Wazuh](https://wazuh.com/).
- **Detection**: one thing the lab looks for, such as "encoded PowerShell command". A
  detection is made of one or more Wazuh rules and can have a Sigma rule.
- **Sigma**: a vendor-neutral format for writing detection rules, which can be converted to
  the query language of many SIEMs.
- **MITRE ATT&CK**: a public catalogue of attacker techniques. Each has an ID such as
  T1059.001 (PowerShell).

## Purpose

The lab is a learning and portfolio project for detection engineering. It shows the whole
cycle, done in practice and with evidence:

1. collect the right telemetry;
2. write a detection;
3. run a safe simulation of the attack;
4. prove that the detection fires, and that it stays quiet on normal activity;
5. investigate the alert with a playbook.

It is not a production SOC, and its rules are not tuned for a real network
([Limitations](#limitations)).

## Learning objectives

After working through the lab, a learner should be able to:

- build a SIEM and agents from scripts, and explain how an event travels from an endpoint
  to an alert ([`architecture/data-flow.md`](architecture/data-flow.md));
- choose the Windows, Sysmon, Linux and network telemetry that a detection needs;
- write Wazuh rules and Sigma rules, and map them to ATT&CK techniques with reasons;
- test a detection with both a positive case (the attack) and a negative case (similar but
  harmless activity), and record the evidence;
- run threat hunts from a written hypothesis;
- follow a playbook to triage, investigate and write up an incident;
- automate SOC tasks in Python and PowerShell, with unit tests.

[`documentation/learning-roadmap.md`](documentation/learning-roadmap.md) suggests an order
for working through the lab.

## Architecture

```mermaid
flowchart LR
  WS["corp-ws01<br/>Windows 11, Sysmon, Wazuh agent"] -- "events, TCP 1514" --> SIEM
  LNX["corp-lnx01<br/>Ubuntu, auditd, Wazuh agent"] -- "events, TCP 1514" --> SIEM
  SIEM["soc-siem01<br/>Wazuh manager, indexer, dashboard<br/>Suricata, Zeek"]
  LNX -. "lab traffic seen by the sensor" .- SIEM
  WS -. "lab traffic seen by the sensor" .- SIEM
  ANALYST["Analyst on the host<br/>dashboard, searches, tests"] -- "SSH port forward<br/>(dashboard through an SSH tunnel)" --> SIEM
```

The VMs share one internal network with no gateway. Each VM also has a NAT adapter, which
gives it internet access during the build and lets the host reach it over SSH through a
forwarded port. The network sensor listens on the SIEM's lab interface (`lan0`). Attack
traffic "to the internet" goes to a simulated server on the SIEM that answers as
203.0.113.50, an address reserved for documentation, so no lab attack traffic leaves the
lab.

More detail:

- [`architecture/README.md`](architecture/README.md): the overview and the status of each part.
- [`architecture/network-architecture.md`](architecture/network-architecture.md): addresses,
  adapters and traffic flows.
- [`architecture/deployment-architecture.md`](architecture/deployment-architecture.md): VM
  sizes, profiles and host resources.
- [`architecture/data-flow.md`](architecture/data-flow.md): how an event becomes an alert.
- [`architecture/infrastructure-dependencies.md`](architecture/infrastructure-dependencies.md):
  what depends on what.
- [`architecture/network-topology.mmd`](architecture/network-topology.mmd): the network
  diagram as Mermaid source.

## Technology stack

| Layer | Component | Version used | Status |
|---|---|---|---|
| Hypervisor | Oracle VirtualBox | 7.1.4 | VALIDATED (the whole lab ran on it) |
| SIEM | Wazuh all-in-one: manager, indexer (OpenSearch based), dashboard, Filebeat | 4.14.11 | VALIDATED |
| Network IDS | Suricata | 8.0.9 | VALIDATED |
| Network monitoring | Zeek | 9.0.2 | VALIDATED |
| Windows telemetry | Sysmon, with the lab's configuration | 15.31 (schema 4.91) | VALIDATED |
| Linux telemetry | auditd with 16 lab rules, journald, Wazuh file integrity monitoring | Ubuntu 24.04 packages | VALIDATED |
| Detection format | Wazuh rule XML; Sigma | Sigma specification 2.1.0, pySigma 2.5.0 | VALIDATED (Sigma checked against recorded events) |
| Automation | Python toolkit `soclab`; PowerShell scripts; Bash | Python 3.14.4 tested (3.10 or later required); Windows PowerShell 5.1 | VALIDATED (unit and integration tests) |
| Threat intelligence | MITRE ATT&CK (Enterprise) | 20.1 | IMPLEMENTED (every mapping checked against the ATT&CK data) |

Not used and not claimed: Splunk, Elastic Security, a SOAR product, Docker, cloud services.
No external API is called by default.

## Minimum requirements

These are for **profile B as built** (the three VMs above), worked out from the VM sizes by
the rule in [`deployment-architecture.md`](architecture/deployment-architecture.md) section
4.4:

| Resource | Minimum |
|---|---|
| Processor | 64-bit with hardware virtualisation (VT-x or AMD-V); 6 threads |
| Memory | 18 GiB |
| Free disk | 145 GiB (SSD recommended) |
| Host operating system | Windows 11 (tested). Linux and macOS hosts are NOT TESTED |

Only one host was actually used: 16 threads, 31.4 GiB of memory, Windows 11. All other
figures are **NOT TESTED** estimates. Keeping `corp-lnx01` in saved state when a step does
not need it saves 2 GiB.

## Recommended requirements

| Resource | Recommended for profile B as built |
|---|---|
| Processor | 10 threads |
| Memory | 22 GiB |
| Free disk | 175 GiB on an SSD |

The figures for the other profiles are in
[`deployment-architecture.md`](architecture/deployment-architecture.md) section 4.4.

## Software

On the host:

- Oracle VirtualBox 7.1 (tested 7.1.4);
- Python 3.10 or later, with the packages in [`requirements.txt`](requirements.txt)
  (development and tests: [`requirements-dev.txt`](requirements-dev.txt));
- Git with Git Bash on Windows, and an OpenSSH client;
- a Windows 11 Enterprise ISO that you obtain yourself (the lab used the 90-day evaluation,
  build 10.0.26300.9457). It is not included and must not be committed.

Inside the VMs, the installation scripts download Wazuh, Suricata, Zeek and Sysmon from
their official sources (package repositories or the vendor's download site). The Ubuntu
24.04 cloud image is downloaded by `labctl image` and checked against its published
SHA-256.

## Repository structure

```text
.
├── architecture/        Architecture documents and Mermaid diagrams
├── attack-simulation/   21 attack scenarios: scripts, cards, Atomic Red Team mapping and runner
├── detections/          56 detections: Wazuh rules, Sigma rules, metadata, pages, catalogue
├── documentation/       Installation, configuration, user guide, troubleshooting, glossary, ...
├── infrastructure/      labctl (VirtualBox), Wazuh, Suricata, Zeek, Sysmon, Linux and Windows set-up
├── playbooks/           12 incident response playbooks, process, template and tested searches
├── reports/             Coverage, validation results, sample alerts, investigation report
├── scripts/             Python toolkit (soclab), PowerShell scripts, Bash helper
├── tests/               Unit and integration tests, detection validation, static analysis, fixtures
├── threat-hunting/      19 hunts: hypotheses, queries, reports from the latest run
├── CHANGELOG.md  CONTRIBUTING.md  LICENSE  SECURITY.md
├── .editorconfig  .gitattributes  .gitignore  .env.example
└── pyproject.toml  requirements.txt  requirements-dev.txt
```

Every folder has a README that explains what is in it.

## Deployment profiles

A profile is a set of machines. `labctl` builds one VM at a time, so you build the
machines of the profile you want.

| Profile | Machines | Status |
|---|---|---|
| A: minimum | `soc-siem01`, `corp-dc01` (domain controller) | **PLANNED, not built as a profile**: `soc-siem01` exists (it is part of profile B), `corp-dc01` does not |
| B: standard | A plus `corp-lnx01` and `corp-ws01` | IMPLEMENTED and VALIDATED **without** `corp-dc01`. Every result in this repository comes from this set |
| C: expanded | B plus a firewall, a separate sensor, analyst and administrator workstations, a simulated internet host | **PLANNED, not built** |

Profile B was built without a domain controller, because no Windows Server installation
image was available. Docker is not implemented either: the lab runs in VirtualBox virtual
machines only. Details: [`deployment-architecture.md`](architecture/deployment-architecture.md)
section 4 (profiles) and section 6.3 (containers).

## Installation

The full guide, with a check after each step, is
[`documentation/installation.md`](documentation/installation.md). In short (Git Bash, from
the repository root; on Windows set `export MSYS_NO_PATHCONV=1` first):

```sh
python -m venv .venv
.venv/Scripts/pip install -r requirements.txt
alias labctl='.venv/Scripts/python infrastructure/virtualbox/labctl.py'

# Linux VMs
labctl image --dest .labstate
labctl create soc-siem01 --image .labstate/noble-server-cloudimg-amd64.ova --wait
labctl create corp-lnx01 --image .labstate/noble-server-cloudimg-amd64.ova --wait

# SIEM and sensor (copy the repository folders to /tmp/soclab first: see installation.md)
labctl ssh soc-siem01 -- 'cd /tmp/soclab/infrastructure/wazuh && sudo ./install-wazuh-aio.sh'
labctl ssh soc-siem01 -- 'cd /tmp/soclab/infrastructure/wazuh && sudo ./configure-manager.sh && sudo ./deploy-detections.sh'
labctl ssh soc-siem01 -- 'cd /tmp/soclab/infrastructure/suricata && sudo ./install-suricata.sh --interface lan0'
labctl ssh soc-siem01 -- 'cd /tmp/soclab/infrastructure/zeek && sudo ./install-zeek.sh --interface lan0'
labctl ssh soc-siem01 -- 'cd /tmp/soclab/infrastructure/wazuh && sudo ./install-sensor-services.sh && sudo ./configure-manager.sh --with-sensor'

# Endpoints
labctl push corp-lnx01 infrastructure/linux /tmp/
labctl ssh corp-lnx01 -- 'cd /tmp/linux && sudo ./install-agent.sh --manager 10.10.20.5 --group linux'
labctl create corp-ws01 --iso <path to your Windows 11 ISO> --accept-eula --wait
# then Sysmon, the agent and the audit policy on corp-ws01: installation.md section 6
```

The Windows build hit several problems, which were fixed and written into `labctl`. A completely fresh Windows build with the final code is **NOT TESTED**
([`documentation/troubleshooting.md`](documentation/troubleshooting.md)).

## Configuration

[`documentation/configuration.md`](documentation/configuration.md) lists every setting and
the file it lives in. The main ones:

- VM names, sizes and addresses: `infrastructure/virtualbox/lab-profiles.yaml`.
- Assets and their criticality (used for alert priority): `architecture/assets.yml`.
- Wazuh agent groups: `infrastructure/wazuh/agent-groups/{linux,windows}/agent.conf`.
- Wazuh lists used by the rules (for example the administrator workstations):
  `detections/wazuh/lists/`.
- Sysmon: `infrastructure/sysmon/sysmonconfig-soclab.xml`. Linux audit rules:
  `infrastructure/linux/audit/50-soclab.rules`.
- Example environment file with no real values: [`.env.example`](.env.example).

`labctl` generates the lab passwords and SSH key and keeps them in `.labstate/`, which git
ignores. No password, key or token is stored in the repository.

## Log collection

| Source | Machine | What is collected |
|---|---|---|
| Windows event logs | `corp-ws01` | Security, System, Application (agent default); Sysmon, PowerShell, Windows Defender and Windows Firewall channels |
| Windows audit policy | `corp-ws01` | Set by `scripts/powershell/Set-LabLogging.ps1`, including command lines in process creation events and PowerShell script block logging |
| journald | `corp-lnx01` | sshd, sudo and account tool messages |
| auditd | `corp-lnx01` | 16 lab rules: commands in login sessions, changes to accounts, SSH keys, cron, services and logging |
| File integrity monitoring | `corp-lnx01` | Real-time changes under `/root/.ssh`, `authorized_keys`, `/etc/cron.d`, `/etc/systemd/system`, `/tmp`, `/var/tmp`, `/dev/shm` |
| Suricata | `soc-siem01` | Alerts and protocol events (`eve.json`) from the lab network |
| Zeek | `soc-siem01` | Connection, DNS, HTTP, TLS, SSH and notice logs, forwarded to the manager as JSON |
| Lab correlator | `soc-siem01` | Correlated endpoint and network alerts, every 30 seconds |

The manager archives every event (not only alerts), so hunts and validation can search raw
events. [`architecture/data-flow.md`](architecture/data-flow.md) describes the whole path,
and lists what is **not** collected.

## Detection engineering

Each detection is defined in four places, and `soclab catalog --check` fails if they
disagree:

1. **Wazuh rules** in `detections/wazuh/*.xml` (custom rule IDs 100101 to 101100);
2. **metadata** in `detections/metadata/*.yml`: name, severity, ATT&CK techniques,
   telemetry, false positives, tuning history;
3. **test cases** in `tests/detection-validation/cases/*.yml`: at least one positive and
   one negative case;
4. **a Sigma rule** in `detections/sigma/` where the logic can be expressed in Sigma
   (49 Sigma files for 37 detections; the other detections say why they have none).

The status of each detection is **derived** from the latest recorded results:

| Status | Meaning in this lab |
|---|---|
| VALIDATED | Every rule of the detection fired on a real action in a passing live test, and a benign live test passed |
| PARTIALLY VALIDATED | Tested, but not every rule fired on a real action: some rules were checked only with synthetic (replayed) events on the live manager |
| NOT TESTED | No passing test recorded |
| FAILED | A recorded test failed |

The validation records also show whether the rule files changed after a run. Details of
the method: [`documentation/validation-methodology.md`](documentation/validation-methodology.md)
and [`detections/README.md`](detections/README.md).

## Rule catalogue

The full catalogue, with a page for each detection, is
[`detections/detection-catalog.md`](detections/detection-catalog.md). The machine-readable
form is [`detections/detection-matrix.csv`](detections/detection-matrix.csv). This table
was generated from the matrix:

<!-- rule-catalogue:start -->
| ID | Detection | Platform | ATT&CK | Status |
|---|---|---|---|---|
| DET-001 | Program launched from a user download or temporary folder | windows | T1204.002 | PARTIALLY VALIDATED |
| DET-002 | Executable content downloaded from the internet | windows | T1105 | PARTIALLY VALIDATED |
| DET-003 | Office application started a script interpreter | windows | T1566.001, T1204.002 | PARTIALLY VALIDATED |
| DET-004 | Password spraying from one source | windows | T1110.003 | PARTIALLY VALIDATED |
| DET-005 | PowerShell started with an encoded command | windows | T1059.001, T1027.010 | VALIDATED |
| DET-006 | PowerShell downloads and executes remote content | windows | T1059.001, T1105 | PARTIALLY VALIDATED |
| DET-007 | Script host running a script from a user-writable or remote location | windows | T1059.005, T1218.005 | PARTIALLY VALIDATED |
| DET-008 | certutil or bitsadmin used to fetch or decode a file | windows | T1105, T1140, T1197 | PARTIALLY VALIDATED |
| DET-009 | regsvr32 or rundll32 running untrusted code | windows | T1218.010, T1218.011 | PARTIALLY VALIDATED |
| DET-010 | Web server process started a shell or discovery tool | windows | T1505.003, T1059.003 | PARTIALLY VALIDATED |
| DET-011 | Scheduled task that runs a script or user-writable program | windows | T1053.005 | VALIDATED |
| DET-012 | Autorun registry value pointing to a script or user-writable program | windows | T1547.001 | VALIDATED |
| DET-013 | File placed in a Startup folder | windows | T1547.001 | PARTIALLY VALIDATED |
| DET-014 | New service with a suspicious program path | windows | T1543.003 | VALIDATED |
| DET-015 | WMI event subscription created | windows | T1546.003 | PARTIALLY VALIDATED |
| DET-016 | Member added to a privileged group | windows | T1098.007 | VALIDATED |
| DET-017 | Account created | windows;linux | T1136.002, T1136.001 | PARTIALLY VALIDATED |
| DET-018 | New account added to a privileged group | windows;linux | T1136.002, T1136.001, T1098.007 | VALIDATED |
| DET-019 | Sensitive privileges granted to a non-administrator account | windows | T1078.002 | PARTIALLY VALIDATED |
| DET-020 | Windows Security event log cleared | windows | T1685.005 | PARTIALLY VALIDATED |
| DET-021 | Audit policy or event log configuration tampering | windows | T1685.001 | VALIDATED |
| DET-022 | Microsoft Defender protection weakened | windows | T1685 | PARTIALLY VALIDATED |
| DET-023 | Windows Firewall being disabled | windows | T1686.003 | PARTIALLY VALIDATED |
| DET-024 | Sysmon stopped or reconfigured | windows | T1685 | PARTIALLY VALIDATED |
| DET-025 | Process opened LSASS memory | windows | T1003.001 | PARTIALLY VALIDATED |
| DET-026 | Command line extracting stored credentials | windows | T1003.001, T1003.002, T1003.003 | PARTIALLY VALIDATED |
| DET-027 | Repeated failed logons for one account | windows | T1110.001 | PARTIALLY VALIDATED |
| DET-028 | Successful logon after repeated failures | windows;linux | T1110.001, T1078 | PARTIALLY VALIDATED |
| DET-029 | Kerberoasting - service ticket requested with RC4 | windows | T1558.003 | PARTIALLY VALIDATED |
| DET-030 | Active Directory reconnaissance command | windows | T1087.002, T1069.002, T1482 | VALIDATED |
| DET-031 | Burst of host discovery commands | windows | T1082, T1033, T1016 | VALIDATED |
| DET-032 | Port scan | network | T1046 | VALIDATED |
| DET-033 | Administrative share accessed | windows | T1021.002 | PARTIALLY VALIDATED |
| DET-034 | Service installed for remote execution | windows | T1569.002, T1021.002 | PARTIALLY VALIDATED |
| DET-035 | Process started through PowerShell Remoting | windows | T1021.006 | PARTIALLY VALIDATED |
| DET-036 | WMI provider host started a shell | windows | T1047 | PARTIALLY VALIDATED |
| DET-037 | RDP logon from a non-administration workstation | windows | T1021.001 | PARTIALLY VALIDATED |
| DET-038 | One account logging on to several computers | windows | T1021, T1078.002 | PARTIALLY VALIDATED |
| DET-039 | SSH brute force | linux | T1110.001 | VALIDATED |
| DET-040 | Execution from a world-writable directory | linux | T1059.004 | VALIDATED |
| DET-041 | Burst of discovery commands | linux | T1082, T1033, T1049 | VALIDATED |
| DET-042 | User added to the sudo group | linux | T1098.007 | VALIDATED |
| DET-043 | Persistence through cron, systemd or SSH keys | linux | T1053.003, T1543.002, T1098.004 | VALIDATED |
| DET-044 | File with a known-bad hash written | linux | T1105 | VALIDATED |
| DET-045 | Linux logging or auditing tampered with | linux | T1685.004, T1685, T1685.006 | VALIDATED |
| DET-046 | Sudo refused for an account without sudo rights | linux | T1548.003 | VALIDATED |
| DET-047 | Very long DNS label (possible tunnelling) | network;windows | T1071.004, T1572 | PARTIALLY VALIDATED |
| DET-048 | DNS query for a known indicator domain | network;windows | T1071.004 | PARTIALLY VALIDATED |
| DET-049 | Laboratory network signature matched | network | T1071.001 | VALIDATED |
| DET-050 | Connection on a port used by attack tools | network;windows | T1571 | PARTIALLY VALIDATED |
| DET-051 | Large outbound transfer | network | T1048 | VALIDATED |
| DET-052 | Large HTTP upload | network | T1048.003 | VALIDATED |
| DET-053 | Password-protected archive created | windows | T1560.001 | PARTIALLY VALIDATED |
| DET-054 | Suspicious PowerShell then network connection | windows | T1059.001, T1071.001 | PARTIALLY VALIDATED |
| DET-055 | New scheduled task ran a suspicious process | windows | T1053.005 | VALIDATED |
| DET-056 | Endpoint alert with a network indicator from the same host | windows;linux;network | T1071.001 | VALIDATED |

Totals: PARTIALLY VALIDATED 33, VALIDATED 23 (of 56).
<!-- rule-catalogue:end -->

## MITRE ATT&CK mapping

Every technique ID in the metadata is checked against ATT&CK 20.1 by `soclab attack` and
`soclab catalog`. A revoked or unknown ID is rejected; for example, T1070.001 was revoked
in version 20 and replaced by T1685.005.

- Coverage by tactic and technique: [`reports/coverage-reports/attack-coverage.md`](reports/coverage-reports/attack-coverage.md).
- An ATT&CK Navigator layer to load into the Navigator:
  [`reports/coverage-reports/attack-navigator-layer.json`](reports/coverage-reports/attack-navigator-layer.json).
- Known gaps, by technique and telemetry: [`detections/mappings/coverage-gaps.yml`](detections/mappings/coverage-gaps.yml).

A mapping means the detection is meant to find that technique. It does not mean the lab
covers every way of carrying out the technique.

## Attack simulation

[`attack-simulation/`](attack-simulation/README.md) holds 21 scenarios (ATK-001 to
ATK-021). Each has a card that gives its purpose, ATT&CK techniques, steps, the detections
it should trigger, clean-up, and its latest result:

- 13 Bash scripts for Linux and the network (`attack-simulation/test-scenarios/atk-*.sh`).
  Every script refuses to run unless the lab marker file `/etc/soclab-lab-host` exists,
  and the scripts that change the system ask for confirmation.
- 8 Windows scenarios (ATK-014 to ATK-021), run as live cases on `corp-ws01`.
- A mapping of the scenarios to Atomic Red Team tests
  ([`attack-simulation/atomic-red-team/atomic-mapping.md`](attack-simulation/atomic-red-team/atomic-mapping.md)).
  The mapping was checked against the Atomic Red Team index. Of its 41 tests, **11 were
  run** on `corp-ws01` on 2026-12-23, each with the lab marker present and its clean-up
  checked ([`atomic-red-team.md`](reports/validation-results/atomic-red-team.md)); the other
  **30 are NOT RUN**, each with its reason.

Safety: the "malware" is the harmless EICAR test file. Brute force targets lab accounts
made for the test. Network attacks go to the simulated server only. Every scenario cleans
up after itself.

## Threat hunting

[`threat-hunting/`](threat-hunting/README.md) has 19 hunts (HUNT-001 to HUNT-019). Each
has a hypothesis, the data it needs, the queries, and how to read the results. The hunts
were executed on the lab's data, and the reports record what was found. The latest run was
on 2026-12-23 at 16:00 UTC. The Windows hunts (HUNT-001 to HUNT-009) now cover real events
from `corp-ws01` as well as the replay's synthetic events, and each report says which is
which. The written findings were reviewed against that run, and `python -m soclab hunts
--check` fails if a finding is older than the run it describes.

## Incident response playbooks

[`playbooks/`](playbooks/README.md) has 12 playbooks (PB-001 to PB-012). They cover
suspicious PowerShell, brute force, account compromise, privilege escalation, scheduled
task persistence, lateral movement, suspicious DNS, command and control, endpoint
malware, data exfiltration, log tampering and administrative activity. There is also a
common incident handling process and a report template.

The 50 investigation searches in the playbooks are **TESTED**: each one ran against the
lab's data and completed (see [Validation results](#validation-results) for the latest
run). The response steps (containment, eradication, recovery) are **NOT TESTED**: no one
has carried them out, in the lab or anywhere else. One
investigation was written up as an example:
[`reports/investigation-reports/IR-2026-001-atk017-local-admin.md`](reports/investigation-reports/IR-2026-001-atk017-local-admin.md).
It found a real bug in a detection, which was then fixed.

## Python toolkit

`soclab` (in `scripts/python/soclab/`) is run as `python -m soclab <command>`, with
`PYTHONPATH=scripts/python`. It uses only the standard library and PyYAML.

| Command | What it does |
|---|---|
| `parse` | parse syslog, JSON lines and Windows event XML into records |
| `hash` | hash files and compare them with a list of known hashes |
| `iocs` | extract indicators (IP addresses, domains, URLs, hashes) from text |
| `normalise` | convert alerts and logs to one common event schema |
| `enrich` | add asset, ATT&CK and indicator context to alerts |
| `report` | summarise alerts as a security report |
| `attack` | look up and check ATT&CK technique IDs |
| `inventory` | build an asset inventory |
| `coverage` | ATT&CK coverage matrix and Navigator layer |
| `catalog` | generate the detection catalogue and pages |
| `validation` | build the validation record of each detection |
| `correlate` | join endpoint and network alerts (DET-056) |
| `forward` | follow log files that come and go, and append them to one file |
| `sigma` | convert Sigma rules to indexer queries |
| `sysmon-validate` | check a Sysmon configuration file |
| `hunts` | build the threat hunt reports |
| `scenarios` | build the attack scenario cards |

The generators have a `--check` mode, which fails if a generated file in the repository is
out of date. Details: [`scripts/README.md`](scripts/README.md).

## PowerShell scripts

In `scripts/powershell/`, for the Windows endpoint (Windows PowerShell 5.1). All of them
were run on `corp-ws01`:

| Script | Purpose |
|---|---|
| `Set-LabLogging.ps1` | turn on the audit policy, command-line logging and PowerShell logging the detections need |
| `Install-Sysmon.ps1` | install or update Sysmon with the lab configuration |
| `Set-LabTime.ps1` | set the time zone and time synchronisation |
| `Get-LabHealth.ps1` | check the agent, Sysmon and logging |
| `Test-LabPosture.ps1` | check security settings against the lab baseline |
| `Test-LabTelemetry.ps1` | check that the expected event channels are being written |
| `Get-LabAccountAudit.ps1` | list local accounts and privileged group members |
| `Export-LabEvents.ps1` | export events for an investigation |
| `Initialize-LabTest.ps1`, `Clear-LabTest.ps1` | prepare for and clean up after a test; both refuse to run without the lab marker |
| `LabBaseline.psm1` | shared functions |

`infrastructure/windows/` holds the agent installer and network set-up scripts.

## Testing method

Four kinds of test, all run in this lab:

1. **Unit and integration tests** (`pytest`, `tests/unit`, `tests/integration`) for the
   Python toolkit, `labctl`, the validation tools and the consistency of the detection
   files.
2. **Windows replay** (`tests/detection-validation/replay.py`): synthetic Windows events
   are sent through the real Wazuh manager, and the alerts are compared with the expected
   rules. This tests rule logic, including events that only a domain controller writes.
3. **Live tests** (`live_validate.py`): real actions on the VMs (the attack scenarios and
   benign administrator activity), then a search for the alerts in a measured time window.
   An attack case passes when every expected rule fired; other lab detections that fire
   are recorded with the result. A benign case passes only if no lab detection fired, and
   a step that fails (for example a scenario script that exits with an error) fails the
   case.
4. **Sigma validation** (`sigma_validate.py`): each Sigma rule, converted to a query, is run
   against the events recorded by the replay and live cases, and must match the positive
   cases and none of the negative ones.

Every run records the SHA-256 digest of the deployed rules, so a result can be tied to the
exact rules it tested. The method and its limits:
[`documentation/validation-methodology.md`](documentation/validation-methodology.md).

## Validation results

<!-- validation-results:start -->
The latest full re-test ran on 2026-12-22 between 14:06 and 14:42 UTC, with the same rules
deployed throughout (SHA-256 `146dd9bf6779...`, the rules in this repository). The replay,
live and Milestone 1 reports record their run time and that digest; the Sigma report records
a digest of the Sigma files, and the hunt and playbook search files a digest of each search.

| Test | Run (UTC) | Cases | Passed | Failed | Result file |
|---|---|---|---|---|---|
| Windows replay (synthetic events on the live manager) | 14:06-14:12 | 107 | 107 | 0 | [`windows-replay.md`](reports/validation-results/windows-replay.md) |
| Windows live (real actions on `corp-ws01`) | 14:12-14:18 | 11 | 11 | 0 | [`windows-live.md`](reports/validation-results/windows-live.md) |
| Linux live (real actions on `corp-lnx01`) | 14:19-14:27 | 11 | 11 | 0 | [`linux-live.md`](reports/validation-results/linux-live.md) |
| Network live (real traffic seen by Suricata and Zeek) | 14:27-14:35 | 6 | 6 | 0 | [`network-live.md`](reports/validation-results/network-live.md) |
| Sigma validation (49 Sigma rules on the recorded events; 1 verdict not applicable) | 14:35-14:36 | 96 verdicts | 96 | 0 | [`sigma-validation.md`](reports/validation-results/sigma-validation.md) |
| Milestone 1 telemetry (agent Active, Sysmon and Security events in the archives, a lab alert) | 14:36 | 4 checks | 4 | 0 | [`milestone1-telemetry.md`](reports/validation-results/milestone1-telemetry.md) (includes the command) |
| Hunt queries (all 19 hunts, searches completed on every shard) | 14:37 | 19 | 19 | 0 | [`hunt-queries.json`](reports/validation-results/hunt-queries.json) |
| Playbook investigation searches (all 50, completed on every shard) | 14:37 | 50 | 50 | 0 | [`playbook-searches.md`](reports/validation-results/playbook-searches.md) |
| `pytest` (unit and integration tests), **earlier run** | 2026-12-22 14:41 | 510 | 509 | 0 | 1 skipped: a log rotation test that needs Linux. Replaced by the current run in the table below |

Detection status, derived from these results: **23 VALIDATED, 33 PARTIALLY VALIDATED,
0 NOT TESTED, 0 FAILED** (of 56). All 21 attack scenarios ran in the live tests and passed
([`scenario-results.md`](attack-simulation/validation/scenario-results.md)). For the hunts
and playbook searches, "passed" means the search ran and completed. The written findings in
the hunt reports describe the later run of 2026-12-23 (table below); the playbooks' findings
describe their own recorded run of 2026-12-22 at 06:37 UTC. Not run: 30 of the 41 mapped
Atomic Red Team tests (the other 11 are in the table below), and clearing the Windows
Security log for DET-020 (tested with synthetic events only).

Later runs, on 2026-12-23, after the full re-test above. The `pytest` row here is the
current run and replaces the earlier one in the first table:

| Test | Run (UTC) | Result | Result file |
|---|---|---|---|
| PSScriptAnalyzer 1.25.0 on `corp-ws01` (13 PowerShell files) | 15:36 | 0 errors, 3 warnings, 66 information notes | [`psscriptanalyzer.md`](reports/validation-results/psscriptanalyzer.md) |
| ShellCheck 0.9.0 on `soc-siem01` (23 shell scripts) | 15:36 | 0 errors, 0 warnings, 4 information notes | [`shellcheck.md`](reports/validation-results/shellcheck.md) |
| Atomic Red Team on `corp-ws01` (11 of the 41 mapped tests) | 15:51-15:54 | 11 run, 11 cleaned up, 0 errors; 30 NOT RUN | [`atomic-red-team.md`](reports/validation-results/atomic-red-team.md) |
| Hunts (all 19, searches completed on every shard) | 16:00-16:01 | 19 of 19 ran; findings reviewed against this run | [`hunt-summary.md`](threat-hunting/reports/hunt-summary.md) |
| `pytest` (unit and integration tests), **current run** | 2026-12-23 | 551 passed, 0 failed, 1 skipped (a log rotation test that needs Linux) | - |
<!-- validation-results:end -->

The raw results, one JSON and one Markdown file per run, are in
[`reports/validation-results/`](reports/validation-results/). Example alerts from the live
runs are in [`reports/sample-alerts/`](reports/sample-alerts/). These are results from one
lab on one host. They are not a measure of detection accuracy in a real network.

## Security

- Run the lab only on systems you own or are authorised to use. Keep the lab network
  isolated: it has no gateway, and attack traffic goes to a simulated server.
- Never run the attack scenarios on a real machine. The scripts check for the lab marker,
  but that check is a safety net, not a guarantee.
- No secrets are stored in the repository. `labctl` generates passwords and keys into
  `.labstate/`, which git ignores; keep that folder private.
- Exported events and packet captures can contain personal data. `.gitignore` keeps packet
  captures (`*.pcap`, `*.pcapng`), exported Windows event logs (`*.evtx`), log files
  (`*.log`) and VM images and disks out of git; review anything before you publish it.
- The Windows VM uses a 90-day evaluation licence. The ISO is not part of the repository.

How to report a security problem: [`SECURITY.md`](SECURITY.md).

## Limitations

- **No domain controller.** Profile B was built without one: no Active Directory domain
  exists, and domain-only events (for example Kerberos service tickets, directory changes)
  are tested with synthetic events only.
- **One small lab.** One Windows endpoint, one Linux server, a few users and almost no
  normal background activity. The rules are not tuned for a real network, and their false
  positive rates are unknown.
- **Synthetic events** test rule logic, not whether real Windows writes those events in
  the same form in every case.
- **Not built:** profile A (it needs the domain controller `corp-dc01`) and profile C are
  PLANNED, not built. **Docker is not implemented**: the lab runs in VirtualBox virtual
  machines only.
- **Atomic Red Team:** 41 tests are mapped to the lab's scenarios, and 11 of them were run
  (on `corp-ws01`, on 2026-12-23). The other 30 are **NOT RUN**: 18 are Linux tests (the
  runner targeted the Windows VM only; the lab's own Linux scenarios cover those techniques)
  and 12 are Windows tests that were skipped because they download remote code, send queries
  outside the isolated lab, are flagged by the antivirus or need extra offensive tooling,
  need a domain, or would clear or disable real logging.
- **Playbooks:** the 50 investigation searches are **TESTED** (each ran against the lab's
  data). The response steps (containment, eradication, recovery) are **NOT TESTED**: they
  are written as checklists, and each playbook's tabletop walkthrough is a paper exercise
  with no command run.
- A completely fresh Windows build with the final `labctl` code is NOT TESTED, and
  neither are Linux or macOS hosts.
- Telemetry gaps (no email, proxy, cloud or memory telemetry; TLS is not decrypted) and
  uncovered techniques are listed in
  [`detections/mappings/coverage-gaps.yml`](detections/mappings/coverage-gaps.yml).
- The live tests count alerts only inside the measured window, so alerts raised by a
  test's clean-up are not examined. IR-2026-001 shows why this matters.

## Troubleshooting

[`documentation/troubleshooting.md`](documentation/troubleshooting.md) covers the problems
met while building and testing the lab, with their causes and fixes. For example: Windows
Setup quitting early, SSH blocked by the Windows firewall profile, clock drift, disk
growth on the SIEM, and index shards that are not yet ready after a restart. Day-to-day
care is in [`documentation/maintenance.md`](documentation/maintenance.md), and backups in
[`documentation/backup-and-recovery.md`](documentation/backup-and-recovery.md).

## Future work

- Build the domain controller and re-test the domain detections on real events.
- Build profile C (firewall, separate sensor, segmented networks).
- Run the remaining 30 mapped Atomic Red Team tests (the 18 Linux ones on `corp-lnx01`) and
  compare all 41 with the lab's own scenarios.
- Add normal background activity, to measure false positives over days rather than single
  tests.
- Exercise the playbook response steps in a table-top or live exercise.
- Examine the alerts raised during test clean-up as well.
- An index retention policy for the SIEM (written up in the maintenance guide, not applied).

## How this project was built

This project was built with AI coding assistance. Claude Code, Anthropic's AI coding
assistant, wrote much of the code and documentation in this repository: the detection
rules and their tests, the Python and PowerShell tools, the scenario cards, playbooks,
hunts and reports. It also executed many of the commands in the lab, working from the
author's instructions.

The human author designed the lab scope (the machines, the deployment profiles, the attack
scenarios and what counts as validated), set the rules the assistant worked under (an
isolated lab, nothing destructive, no claim without evidence), reviewed the work, and
directed and approved the validation runs.

All validation results come from recorded test runs. The output of each run is stored in
[`reports/validation-results/`](reports/validation-results/), and the tooling works out the
status of every detection from those records; nobody types it in. Anything that was not run
is labelled NOT TESTED or NOT RUN. Because an AI assistant drafted much of the text, check
any claim against the recorded results and the tests before you rely on it.

## Licence

MIT. See [`LICENSE`](LICENSE). Third-party software installed by the scripts (Wazuh,
Suricata, Zeek, Sysmon, Windows) keeps its own licence, and is downloaded from its
official source, not shipped here.

## Disclaimer

This project is for education and for defensive security research in an isolated lab.
Every attack in it is a controlled simulation of a technique, built to be harmless (for
example the EICAR test file, not malware). Nothing in the repository is a real compromise
or real attack data. The detections were tested only in this lab, and are not a guarantee
of protection anywhere else. Use the material only on systems you own or are authorised
to test. The authors accept no liability for misuse.
