# Configuration

Every configuration file in the lab: what it controls, who reads it, and what is safe to
change. Each file also explains itself in its header comments; read those before editing.

## 1. Lab definition (host side)

| File | Controls | Read by | Safe to change |
|---|---|---|---|
| `infrastructure/virtualbox/lab-profiles.yaml` | Each VM: role, vCPUs, memory, disk size, lab address, MAC addresses, SSH port, promiscuous mode, cloud-init template; the internal network name and the admin user name | `labctl.py` | CPU, memory and disk to fit your host (Windows 11 needs at least 4096 MB and 64 GB). Changing addresses means changing `architecture/assets.yml` and the case files too |
| `infrastructure/virtualbox/cloud-init/user-data.tmpl.yaml` | First boot of the Linux VMs: host name, `socadmin` with the lab SSH key, static lab address matched by MAC, time zone, the lab marker | `labctl.py create` | Packages and settings; keep the marker and the MAC matching. Placeholders are written `$name`; a literal `$` must be `$$` |
| `architecture/assets.yml` | Host names, addresses, roles, owners and criticality (1 to 5) | `soclab inventory`, `enrich`, `report`, `correlate` | Criticality and owners; add assets here when adding VMs |
| `.env.example` | Optional environment variables for the indexer search script and the scenarios (indexer URL and credentials, simulated server and sensor addresses, interface names) | copied to `.env` by you; no script loads it automatically | Copy to `.env` (ignored by git) and fill in. Never commit real values |
| `pyproject.toml` | The `soclab` package metadata and the pytest settings (test folders, import paths) | pip, pytest | Rarely needed |

## 2. SIEM (soc-siem01)

| File | Controls | Read by | Notes |
|---|---|---|---|
| `/var/ossec/etc/ossec.conf` (changed by `infrastructure/wazuh/configure-manager.sh`) | Archiving of every event (`logall_json`), the agent groups, and with `--with-sensor` the inputs `eve.json`, `zeek.json` and `correlations.json` | Wazuh manager | Re-running the script replaces only its own marked block. Keep one `<ruleset>` block: a second one silently disables stock rules |
| `detections/wazuh/*.xml` | The lab's rules (IDs 100101 to 101100) | Wazuh manager, after `deploy-detections.sh` | See [detections/README.md](../detections/README.md) before changing a rule: every change needs the tests re-run |
| `detections/wazuh/lists/soclab-bad-hashes` | SHA-256 hashes treated as known-bad files (DET-044) | Wazuh (CDB list) | Add `sha256:description` lines; redeploy. The lab's entry is the hash of the harmless EICAR antivirus test file |
| `detections/wazuh/lists/soclab-admin-workstations` | Addresses of the administrators' workstations (`address:description`); a remote desktop logon from any other address is flagged | Wazuh (CDB list) | Add your admin workstations' addresses; redeploy |
| `infrastructure/wazuh/agent-groups/linux/agent.conf` | Real-time file integrity monitoring on corp-lnx01 (SSH keys, cron, systemd units, temporary folders) | pushed by the manager to the `linux` group | Do not add `auth.log`: journald is already read |
| `infrastructure/wazuh/agent-groups/windows/agent.conf` | The extra Windows channels collected: Sysmon, PowerShell, Defender, Firewall | pushed to the `windows` group | Add channels here, not on the endpoint |
| `infrastructure/suricata/soclab.rules` | The lab's Suricata signatures (SIDs 1000001 to 1000099), each matching only a lab-specific marker | Suricata | `install-suricata.sh --with-et-open` adds the public ET Open rule set (not used in the lab's tests) |
| `infrastructure/zeek/soclab.zeek` | JSON logs with ISO 8601 times, community IDs, service discovery, checksum handling | Zeek | - |
| `infrastructure/zeek/networks.cfg` | Which networks Zeek treats as local (10.10.0.0/16). 203.0.113.0/24 is deliberately not local: it stands in for the internet | Zeek | - |
| `infrastructure/zeek/node.cfg.template` | Zeek's single-node set-up and capture interface | `install-zeek.sh` | The interface is filled in from `--interface` |

## 3. Endpoints

| File | Controls | Notes |
|---|---|---|
| `infrastructure/sysmon/sysmonconfig-soclab.xml` | Which Sysmon events corp-ws01 records and which noise is filtered | Check changes with `soclab sysmon-validate` before deploying; install with `Install-Sysmon.ps1` |
| Windows audit policy (set by `scripts/powershell/Set-LabLogging.ps1`) | 14 audit subcategories, PowerShell script block logging, and process command lines in event 4688 | `-WhatIf` shows the changes without making them |
| Windows time (set by `scripts/powershell/Set-LabTime.ps1`) | UTC time zone, Windows Time as the only clock source | - |
| `infrastructure/linux/audit/50-soclab.rules` | auditd rules: commands of login sessions, and watches on account files, sudoers, sshd, cron, systemd, audit and agent configuration (keys `soclab_*`) | Installed by `install-agent.sh`; the keys are what the Linux rules match |

## 4. Secrets

The lab creates secrets but keeps none in the repository:

| Secret | Where it lives |
|---|---|
| The lab's SSH key | `.labstate/id_ed25519` on the host (ignored by git) |
| corp-ws01's administrator password | `.labstate/` on the host, generated by `labctl` |
| Wazuh indexer, dashboard and API passwords | `/root/soclab/wazuh-install-files.tar` on soc-siem01, generated by the Wazuh installer |

`indexer-search.sh` reads the indexer password from `SOCLAB_INDEXER_PASSWORD`, the
installer's archive or a prompt, and passes it to `curl` through a pipe so it never shows
in the process list. If you need the dashboard password, read it from the archive on the
VM; do not copy it into the repository.
