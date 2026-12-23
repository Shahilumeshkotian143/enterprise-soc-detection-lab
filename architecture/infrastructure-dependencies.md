# Infrastructure dependencies

What the lab depends on, the versions it was built and tested with (2026-12-21 and
2026-12-22), and what breaks if a dependency is missing or changes. Versions are the ones
actually installed; other versions are NOT TESTED.

## 1. Host and virtualisation

| Component | Version tested | Used for | Notes |
|---|---|---|---|
| Host operating system | Windows 11 Home (build 26300) | Runs VirtualBox and the lab tools | Other hosts: [deployment-architecture.md](deployment-architecture.md) section 5 (NOT TESTED) |
| Oracle VirtualBox | 7.1.4 r165100, with the Guest Additions of the same release | All lab VMs; `labctl.py` drives `VBoxManage` | Other hypervisors: NOT TESTED; `labctl` supports VirtualBox only |
| Python (host) | 3.14.4 (`pyproject.toml` requires 3.10 or later) | `labctl.py`, the `soclab` toolkit, the test tools | Packages: `requirements.txt` (PyYAML 6.0.5, pycdlib 1.23.0); tests: `requirements-dev.txt` (+ pytest 9.2.0, sigma-cli 4.2.0) |
| Git Bash or another POSIX shell | - | The commands in the documentation | On Git Bash set `MSYS_NO_PATHCONV=1` before passing `/tmp/...` paths |

## 2. Guest operating systems

| Machine | Image | Notes |
|---|---|---|
| soc-siem01, corp-lnx01 | Ubuntu Server 24.04 LTS cloud image, build 20261215 (SHA-256 `e2e1e8fbd643499f3825a75a7626071cfe935c94ee2c695ca9949ec28a71cf12`) | Downloaded by `labctl.py image`, configured by cloud-init (`infrastructure/virtualbox/cloud-init/`) |
| corp-ws01 | Windows 11 Enterprise Evaluation, 10.0.26300.9457, from an ISO the user supplies | Installed unattended by `labctl.py create corp-ws01 --iso ...`; the evaluation licence expires (see Microsoft's evaluation terms) |
| corp-dc01 | Windows Server (PLANNED) | Not built; the domain-only detections are tested with synthetic events |

## 3. Security software

| Component | Version | Installed by | Depends on |
|---|---|---|---|
| Wazuh manager, indexer, dashboard (all-in-one) | 4.14.11 | `infrastructure/wazuh/install-wazuh-aio.sh` (Wazuh's installation assistant) | 4 vCPU and 8 GiB recommended by Wazuh for up to 25 agents; internet access during install |
| Wazuh agent (Linux) | 4.14.11 | `infrastructure/linux/install-agent.sh` | auditd present before the agent is installed (so the agent reads `audit.log`) |
| Wazuh agent (Windows) | 4.14.11 | `infrastructure/windows/Install-WazuhAgent.ps1` | the manager reachable on TCP 1514 and 1515 |
| Sysmon | 15.31 (schema 4.91) | `scripts/powershell/Install-Sysmon.ps1` | Sysinternals download; config `infrastructure/sysmon/sysmonconfig-soclab.xml` |
| Suricata | 8.0.9 (`ppa:oisf/suricata-stable`) | `infrastructure/suricata/install-suricata.sh` | promiscuous lab adapter `lan0` |
| Zeek | 9.0.2 (`zeek-9.0` from the openSUSE security:zeek repository for Ubuntu 24.04) | `infrastructure/zeek/install-zeek.sh` | the same adapter |
| auditd | Ubuntu 24.04 package | `infrastructure/linux/install-agent.sh` with `infrastructure/linux/audit/50-soclab.rules` | - |

## 4. Reference data

| Data | Version | Where | Refreshed by |
|---|---|---|---|
| MITRE ATT&CK Enterprise | 20.1 | `detections/mappings/attack-reference.json` | `scripts/python/build_attack_reference.py` from MITRE's STIX bundle |
| Sigma specification | 2.1.0 | `detections/sigma/` | hand |
| Atomic Red Team | commit `a0e3f9bc69fe` (2026-11-06) | `attack-simulation/atomic-red-team/atomic-mapping.md` | hand, checked against the library's indexes |

## 5. Dependencies between the parts

| If this is missing or stopped | Then |
|---|---|
| soc-siem01 | No alerts, searches or live tests at all |
| The Wazuh indexer | Alerts are still raised and written to `alerts.json`, but cannot be searched; hunts and playbook searches fail. Right after a restart some index shards may not answer yet; the search tools then report the result as incomplete |
| Filebeat | Same as the indexer: alerts exist on disk but do not reach the indices |
| Suricata or Zeek | The network detections (DET-032 and DET-047 to DET-052) and the correlation DET-056 cannot fire |
| `soclab-forwarder` | Zeek records stop reaching the manager (Suricata is unaffected) |
| `soclab-correlator.timer` | DET-056 stops; everything else works |
| `soclab-sim-server` | The network scenarios have no server to talk to; it is started by hand for those tests |
| Sysmon on corp-ws01 | Most Windows process, network, file and registry detections stop; Security-log detections still work |
| The audit policy (`Set-LabLogging.ps1`) | Account, group, task, service and policy-change detections stop |
| auditd on corp-lnx01 | The Linux execution, persistence and tampering detections stop; SSH and sudo detections (journald) still work |
| Internet access | Needed only to build the lab (packages, images, Sysmon); the lab runs without it |
| Time synchronisation | Correlation windows and timelines become unreliable; after resuming a saved Linux VM restart `systemd-timesyncd` |

## 6. Changing a version

Rules and decoders depend on field names produced by the exact Wazuh, Sysmon, Suricata
and Zeek versions above. After upgrading any of them: redeploy the rules, run the Windows
replay and all live tests again, and regenerate the catalogue. The results record the
Wazuh version and a digest of the rule files: after a rule change, the validation records
say "rule files changed after a run" and the scenario cards show OUT OF DATE until the
tests are run again.
