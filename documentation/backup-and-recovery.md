# Backup and recovery

**Backup and restore of the lab VMs: NOT IMPLEMENTED.** The lab is designed so that it
does not need them: the VMs are disposable, everything needed to rebuild them is in this
repository, and every result that counts as evidence is copied into the repository. This
page says what is protected, what is not, and how to recover.

## 1. What lives where

| Data | Location | Protected by | If lost |
|---|---|---|---|
| Rules, configuration, scripts, documentation | this repository | git (once you commit and push it) | restore from git |
| Evidence: test results, sample alerts, hunt and playbook results, reports | this repository (`reports/`, `threat-hunting/`, `playbooks/`) | git | restore from git; or re-run the tests to produce new evidence |
| Lab state: SSH key, known hosts, Windows administrator password | `.labstate/` on the host (ignored by git) | nothing | a new key and password are created when the VMs are rebuilt |
| Alerts, archives and indices | soc-siem01 (`/var/ossec/logs`, `/var/lib/wazuh-indexer`) | nothing | lost; the tests can produce new ones |
| Windows evidence exports | `C:\ProgramData\soclab\evidence` on corp-ws01 | nothing | lost unless copied out |

**Copy out anything you want to keep before destroying a VM.** For an investigation, keep
the evidence with its SHA-256 (see the incident report template); `Export-LabEvents.ps1`
does this for Windows event logs.

## 2. Recovering from common failures

| Situation | Recovery |
|---|---|
| The host restarted or crashed | Start soc-siem01 first and wait about a minute for the indexer; resume corp-lnx01 from saved state; start corp-ws01. On 2026-12-22 a host restart powered soc-siem01 off hard: it recovered by itself (file system journal replayed, every service active); the simulated server had to be started again and `/tmp/soclab` pushed again |
| Searches return nothing or "incomplete" after a start | The indexer is still bringing its shards online: wait, then search again |
| A VM does not boot | Look at it first (screenshot, VM state; see [troubleshooting.md](troubleshooting.md)). If it cannot be repaired: `labctl destroy <vm>`, then rebuild it ([installation.md](installation.md)) |
| A rule deployment broke the manager | `deploy-detections.sh` restores the previous rule files itself when the check fails |
| A test left objects behind on corp-ws01 | `Clear-LabTest.ps1` removes `soclab-` objects created after the baseline |
| `.labstate/` was deleted | The VMs can no longer be reached by `labctl` over SSH: rebuild them |

## 3. Restore points (NOT TESTED)

VirtualBox snapshots (`VBoxManage snapshot <vm> take <name>`) and appliance exports
(`VBoxManage export`) could serve as restore points before risky changes. They were not
used or tested in this lab, and a snapshot of soc-siem01 grows with its 50 GiB disk.

## 4. Before publishing the repository

The repository must never contain the lab's secrets (`.labstate/`, the Wazuh password
archive, the Windows password). `.gitignore` excludes `.labstate/` and `.env`; check
`git status` before every commit.
