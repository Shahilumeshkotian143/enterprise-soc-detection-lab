# Infrastructure

Everything that builds and configures the lab machines: the VM tool, the SIEM and sensor
installers, the endpoint agents and their logging configuration. The step-by-step build
is in [../documentation/installation.md](../documentation/installation.md); the design is
in [../architecture/](../architecture/).

| Folder | What it does | Runs on |
|---|---|---|
| [virtualbox/](virtualbox/) | `labctl.py` creates, starts, stops and deletes the lab VMs and runs commands on them over SSH. `lab-profiles.yaml` defines the VMs (CPU, memory, disk, adapters, addresses); `cloud-init/` configures the Linux VMs at first boot | the host |
| [wazuh/](wazuh/) | Installs Wazuh 4.14.11 all-in-one, configures the manager, deploys the lab's rules, and installs the sensor helper services; `agent-groups/` holds the configuration pushed to the Linux and Windows agents | soc-siem01 |
| [suricata/](suricata/) | Installs Suricata 8.0 on the lab adapter, with the lab's own rules (`soclab.rules`) | soc-siem01 |
| [zeek/](zeek/) | Installs Zeek 9.0 on the lab adapter, with JSON logs and community IDs (`soclab.zeek`) | soc-siem01 |
| [linux/](linux/) | Installs and enrols the Wazuh agent and auditd, with the lab's audit rules (`audit/50-soclab.rules`) | corp-lnx01 |
| [windows/](windows/) | `Set-LabNetwork.ps1` (static lab address and the lab marker) and `Install-WazuhAgent.ps1` | corp-ws01 |
| [sysmon/](sysmon/) | The lab's Sysmon configuration and a summary of the Sysmon schema it is checked against | corp-ws01 |

The other Windows set-up scripts (time, audit policy, Sysmon install, health checks) are in
`scripts/powershell/`; see [../scripts/README.md](../scripts/README.md).

## labctl

```sh
python infrastructure/virtualbox/labctl.py --help
python infrastructure/virtualbox/labctl.py [--state-dir DIR] <command> ...
```

| Command | What it does |
|---|---|
| `image` | Download the Ubuntu cloud image and verify its SHA-256 |
| `create <vm>` | Create a VM from `lab-profiles.yaml` and boot it (Linux from the cloud image, Windows from an ISO you supply with `--iso`) |
| `start [vm ...]` / `stop [vm ...]` | Start VMs, or shut them down (endpoints before the SIEM) |
| `status` | VM state, role, lab address and SSH port |
| `ssh <vm> -- <command>` | Run a command on a VM as the lab administrator |
| `push <vm> <path> <dest>` | Copy files to a VM |
| `destroy <vm> --yes` | Delete a VM and its disks |

The state directory (default `.labstate` in the repository root, ignored by git) holds the
lab's SSH key, known hosts and generated passwords. It must never be committed or shared.
`status` shows a VM in VirtualBox's saved state as "stopped" (known limitation).

## Scripts on soc-siem01

Run from a copy of the repository on the VM (the lab pushes it to `/tmp/soclab`):

```sh
cd infrastructure/wazuh
sudo ./install-wazuh-aio.sh                    # Wazuh manager, indexer and dashboard
sudo ./configure-manager.sh                    # archives on, agent groups
sudo ./deploy-detections.sh                    # the lab's rules and lists (rolls back on error)
# the network sensor (soc-siem01 is also the sensor):
(cd ../suricata && sudo ./install-suricata.sh --interface lan0)
(cd ../zeek && sudo ./install-zeek.sh --interface lan0)
sudo ./install-sensor-services.sh              # soclab-forwarder and the correlator timer
sudo ./configure-manager.sh --with-sensor      # adds the Suricata, Zeek and correlator log inputs
```

`--with-sensor` stops with an error if Suricata's `eve.json` does not exist yet, so it
comes after the sensor installs.

`configure-manager.sh` is safe to run repeatedly. `--remove` of
`deploy-detections.sh` and `install-sensor-services.sh` is NOT TESTED.

`wazuh/mitre-db-ids.json` lists the 750 ATT&CK technique IDs that the MITRE database of
Wazuh manager 4.14.11 can name (read from `/var/ossec/var/db/mitre.db`). That database is
older than ATT&CK v20, so a rule mapped to a newer ID still works but its alerts show the
ID without a name; the lab's rules therefore list the current ID first and the older ID
second where the two differ. The file is a reference for writing rules; no script reads it.

## Not included

- **Containers:** a Docker deployment is NOT IMPLEMENTED; Wazuh's own Docker deployment is
  described in [../architecture/deployment-architecture.md](../architecture/deployment-architecture.md)
  section 6.3.
- **Domain controller:** `corp-dc01` is PLANNED (it needs a Windows Server installation
  image).
- **Index retention policies:** PLANNED.
