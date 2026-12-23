# Deployment architecture

This document describes the lab's machines: their sizes, which machines belong to each of the
three deployment profiles, and what a host computer needs to run them. It also covers how
the lab is built, started, stopped and monitored, and how its disk use grows. Facts that
were built and measured are kept apart from designs that were never built.

Status words, as everywhere in this project:

- **IMPLEMENTED**: built and in use.
- **TESTED** or **VALIDATED**: checked, with the evidence named next to it.
- **NOT TESTED**: built, written or designed, but never checked.
- **NOT IMPLEMENTED**: not built.
- **PLANNED**: designed only; nothing has been built.

Every measurement was taken on the running lab on 2026-12-22 (times in UTC) on the one host
computer the lab has been built on. The figures describe this lab, not every computer. The
network (addresses, traffic, firewall) is described in
[`network-architecture.md`](network-architecture.md). The VM definitions that `labctl`
reads are in [`lab-profiles.yaml`](../infrastructure/virtualbox/lab-profiles.yaml), and the
asset list is [`assets.yml`](assets.yml).

## 1. Summary

| Item | Status | Evidence |
|---|---|---|
| Profile B without its domain controller: `soc-siem01`, `corp-lnx01`, `corp-ws01` | IMPLEMENTED, VALIDATED | Every run in `reports/validation-results/` |
| Domain controller `corp-dc01` (part of every profile) | PLANNED | No Windows Server installation image was available |
| Profile C: firewall, separate sensor, analyst and administrator workstations, simulated internet host | PLANNED | [`network-architecture.md`](network-architecture.md) section 9 |
| Host: Windows 11, VirtualBox 7.1.4, standard user account | TESTED | Section 5 |
| Host: Linux, or macOS on Intel | NOT TESTED | Section 5.2 |
| Containers (Docker Compose) | NOT IMPLEMENTED | Section 6.3 |
| Physical endpoints | NOT TESTED | Section 6.4 |
| `labctl start` and `labctl stop` | VALIDATED on corp-ws01, NOT TESTED on the Linux VMs | Section 11 |
| Saved state (pause and resume a VM) | TESTED on corp-lnx01 | Section 11 |
| Log rotation for Suricata, Zeek and the lab's own logs | IMPLEMENTED | Section 10.3 |
| Retention (automatic deletion of old data) in the indexer | PLANNED | No policy exists (checked 06:02 UTC), section 10.3 |
| Backup and restore of the SIEM's data | NOT IMPLEMENTED | The lab is rebuilt from this repository instead, section 9 |

## 2. Terms used here

- **Host**: the physical computer that runs the lab.
- **Virtual machine (VM)** or **guest**: a computer simulated by software on the host. Each
  VM runs its own operating system.
- **Hypervisor**: the software that runs VMs. This lab uses Oracle VirtualBox, a "type 2"
  hypervisor: an ordinary program that runs on the host's own operating system.
- **vCPU**: a virtual processor given to a VM. The hypervisor runs it on one of the host's
  logical processors (threads).
- **Allocated and used memory**: a VM is given (allocated) a fixed amount of memory, and its
  operating system may use less of it. Both figures are given below.
- **Dynamic disk image (VDI)**: VirtualBox's disk file. A dynamic VDI starts small and grows
  as the guest writes, up to its maximum size. It does not shrink when the guest deletes
  files.
- **TRIM** (also called discard): a message from the guest's operating system to its disk
  saying "these blocks are free". Without it, the host cannot know which parts of a disk
  image are no longer used.
- **Saved state**: VirtualBox writes a running VM's memory to a file and stops the VM.
  Resuming continues from that point, like a laptop waking from hibernation.
- **Headless**: a VM that runs without a window on the host's screen.
- **All-in-one**: the Wazuh server (manager), indexer and dashboard installed together on
  one machine.
- **Agent**: a program on an endpoint that sends its logs to the SIEM. The Wazuh agent
  enrols with the manager over TCP 1515 and sends events over TCP 1514.
- **Indexer**: the Wazuh indexer, the search engine (based on OpenSearch) that stores
  alerts and events and answers searches. It runs in a Java virtual machine (JVM). The
  **heap** is the memory the JVM may use for its data.
- **Index**: one unit of stored data in the indexer. Wazuh makes one per day, for example
  `wazuh-alerts-4.x-2026.12.22`.
- **Archive**: Wazuh's copy of every event it receives, whether or not a rule matched it.
  The lab turns it on because threat hunting and Sigma validation search it.
- **Rotation**: closing a log file, starting a new one and keeping a set number of old ones.
- **Retention**: how long data is kept before it is deleted.
- **ISM (Index State Management)**: the indexer's feature that can delete or change indices
  automatically as they age.
- **RSS (resident set size)**: the memory a process holds in RAM. Memory shared between
  processes is counted in each of them, so a sum of RSS values slightly overstates the
  total.

## 3. The machines

### 3.1 As built

| VM | Role | Operating system | Main software | vCPU | Memory | Disk (maximum) |
|---|---|---|---|---|---|---|
| `soc-siem01` | SIEM and network sensor | Ubuntu 24.04.5 LTS (the official cloud image; kernel 6.8) | Wazuh 4.14.11 all-in-one (manager, indexer, dashboard, Filebeat); Suricata 8.0.9; Zeek 9.0.2; the lab's forwarder, correlator and simulated internet server | 4 | 8 GiB | 50 GiB |
| `corp-lnx01` | Linux server endpoint | Ubuntu 24.04 LTS (the same image) | Wazuh agent 4.14.11; auditd with the lab's 16 rules ([`50-soclab.rules`](../infrastructure/linux/audit/50-soclab.rules)) | 2 | 2 GiB | 20 GiB |
| `corp-ws01` | Windows workstation endpoint | Windows 11 Enterprise Evaluation (build 26300) | Sysmon 15.31 with [`sysmonconfig-soclab.xml`](../infrastructure/sysmon/sysmonconfig-soclab.xml); Wazuh agent 4.14.11; the lab's audit policy | 2 | 4 GiB | 64 GiB |

Notes:

- The sizes come from `lab-profiles.yaml`; change them there. `labctl` passes `disk_gb` to
  VirtualBox in MiB (`disk_gb * 1024`), so the disk sizes are GiB.
- 4 GiB of memory and 64 GiB of disk are Microsoft's minimums for Windows 11, and `labctl`
  refuses less for a Windows VM.
- The Windows edition is Microsoft's 90-day evaluation. You download the ISO yourself and
  accept its licence terms (`labctl create ... --accept-eula`). This project never
  downloads, stores or publishes Windows media.
- `soc-siem01` has the size of the smallest row of Wazuh's own hardware table: 4 vCPU,
  8 GiB and 50 GB for 1 to 25 agents and 90 days of indexed alerts, with server, indexer
  and dashboard on one host. Source: Wazuh documentation 4.14, Quickstart, "Hardware"
  (<https://documentation.wazuh.com/4.14/quickstart.html>, read 2026-12-22). This lab's
  SIEM does more than that table assumes. It also runs the network sensor, and it keeps the
  archive of every event, not only alerts. Section 10 shows what that costs.

### 3.2 Planned

| VM | Role | Operating system | vCPU | Memory | Disk | Profiles |
|---|---|---|---|---|---|---|
| `corp-dc01` | Active Directory domain controller, DNS and DHCP | Windows Server 2025 | 2 | 4 GiB | 64 GiB | A, B, C |
| `corp-fw01` | Firewall between the segments | OPNsense | 2 | 4 GiB | 40 GiB | C |
| `soc-sensor01` | Suricata and Zeek, moved off the SIEM | Ubuntu 24.04 LTS | 2 | 4 GiB | 40 GiB | C |
| `soc-ana01` | Analyst and detection-engineering workstation | not chosen | 2 | 4 GiB | 40 GiB | C |
| `corp-adm01` | Administrator workstation | Windows 11 Enterprise | 2 | 4 GiB | 64 GiB | C |
| `sim-inet01` | Simulated internet (answers as 203.0.113.50) | Ubuntu 24.04 LTS | 1 | 1 GiB | 10 GiB | C |

All of these are **PLANNED**. Their sizes are planning figures, not measurements. Check each
product's own published requirements before building one.

## 4. Deployment profiles

A profile is a set of machines. `labctl` has no profile switch: you build the VMs of the
profile you want one at a time (`labctl create <name>`). The `profiles` lists in
`lab-profiles.yaml` and `assets.yml` record which machine belongs to which profile; `labctl`
does not read them.

```mermaid
flowchart LR
  subgraph PA["Profile A: minimum"]
    SIEM["soc-siem01<br/>SIEM and sensor<br/>IMPLEMENTED"]
    DC["corp-dc01<br/>domain controller<br/>PLANNED"]
  end
  subgraph PB["Profile B adds: standard"]
    LNX["corp-lnx01<br/>Linux server<br/>IMPLEMENTED"]
    WS["corp-ws01<br/>Windows 11 workstation<br/>IMPLEMENTED"]
  end
  subgraph PC["Profile C adds: expanded, PLANNED"]
    FW["corp-fw01<br/>firewall"]
    SENS["soc-sensor01<br/>network sensor"]
    ANA["soc-ana01<br/>analyst workstation"]
    ADM["corp-adm01<br/>administrator workstation"]
    INET["sim-inet01<br/>simulated internet"]
  end
  PA --> PB --> PC
```

### 4.1 Profile A: minimum

- **Purpose**: learn the SIEM and Active Directory logging with as little hardware as
  possible.
- **Machines**: `soc-siem01` (IMPLEMENTED) and `corp-dc01` (PLANNED).
- **What works today**: only `soc-siem01`. The manager analyses its own logs, and the sensor
  sees traffic to the SIEM. With no endpoint, most detections can only be replayed with
  synthetic events (the Windows replay needs nothing else, section 4.5).

### 4.2 Profile B: standard

- **Purpose**: endpoint and network detection engineering with one Linux server and one
  Windows workstation.
- **Machines**: profile A plus `corp-lnx01` and `corp-ws01`.
- **Status**: IMPLEMENTED and VALIDATED without `corp-dc01`. Every result in
  `reports/validation-results/` comes from this set of three VMs.
- **Limitation**: with no domain, events that only a domain controller writes (for example
  Kerberos service tickets, Event ID 4769) were tested with synthetic events only, and
  their detections say so.

### 4.3 Profile C: expanded (PLANNED)

- **Purpose**: network segments with a firewall between them, a separate network sensor,
  an administrator workstation and a host that plays the internet.
- **Machines**: profile B plus `corp-fw01`, `soc-sensor01`, `soc-ana01`, `corp-adm01` and
  `sim-inet01`. The addresses and firewall policy are in
  [`network-architecture.md`](network-architecture.md) section 9.
- **Not written yet**: a VM definition file with the new internal networks (the firewall
  needs five adapters and the sensor four) and an asset file with the new addresses.

### 4.4 Host resources per profile

The figures follow one rule:

- **Memory**: the memory of every VM that runs at the same time, plus memory for the host
  itself: at least 4 GiB (Microsoft's minimum for Windows 11), better 8 GiB, so that a
  browser and an editor also fit.
- **Processors**: at least the vCPUs of the largest VM plus 2 threads for the host; better,
  the vCPUs of all running VMs plus 2, so that no VM waits for another.
- **Disk**: the maximum size of every disk image, plus the installation images, plus a
  reserve of 20%. A dynamic disk can reach its maximum, and the SIEM's nearly did
  (section 10.2). An SSD is recommended; a hard disk was not tried.

| Profile | VMs together (vCPU / memory / disk maximum) | Host minimum (threads / memory / free disk) | Host recommended |
|---|---|---|---|
| A | 6 / 12 GiB / 114 GiB | 6 / 16 GiB / 125 GiB | 8 / 20 GiB / 150 GiB |
| B as built (no `corp-dc01`) | 8 / 14 GiB / 134 GiB | 6 / 18 GiB / 145 GiB | 10 / 22 GiB / 175 GiB |
| B | 10 / 18 GiB / 198 GiB | 6 / 22 GiB / 215 GiB | 12 / 26 GiB / 260 GiB |
| C | 19 / 35 GiB / 392 GiB | 6 / 39 GiB / 410 GiB | 21 / 43 GiB / 495 GiB |

Only one configuration was actually run: profile B as built, on a host with 16 threads and
31.4 GiB of memory (section 5.1). Every other figure in this table comes from the rule above
and is **NOT TESTED**. The installation images in the disk figures are the ones measured
here: the Windows 11 ISO (7.66 GiB) and the Ubuntu cloud image (0.54 GiB). For profiles A,
B and C, add the size of your Windows Server ISO.

### 4.5 Running fewer machines at once

Not every task needs every VM. While this lab was built, `corp-lnx01` was kept in saved
state whenever a step did not need it (section 11).

| Task | VMs that must run | Memory of those VMs |
|---|---|---|
| Windows replay (synthetic events injected into the manager) | `soc-siem01` | 8 GiB |
| Threat hunts, Sigma validation (they search the indexer) | `soc-siem01` | 8 GiB |
| Linux live validation | `soc-siem01`, `corp-lnx01` | 10 GiB |
| Network live validation (the test traffic comes from `corp-lnx01`) | `soc-siem01`, `corp-lnx01` | 10 GiB |
| Windows live validation | `soc-siem01`, `corp-ws01` | 12 GiB |

## 5. The host computer

### 5.1 The tested host

| Item | Value |
|---|---|
| Operating system | Windows 11 (build 26300), used from a standard account without administrator rights. Installing VirtualBox itself needs administrator rights once. |
| Processor | x86-64 with 16 logical processors and hardware virtualisation enabled. The VM logs show VirtualBox using AMD-V with nested paging directly, not through the Windows hypervisor. |
| Memory | 31.4 GiB. With all three VMs running, 8.6 GiB was free at 06:03 UTC, with the host's usual desktop programs open. |
| Hypervisor | VirtualBox 7.1.4 |
| Tools | Python 3.14.4 with [`requirements-dev.txt`](../requirements-dev.txt); the OpenSSH client (`ssh`, `scp`, `ssh-keygen`), which `labctl` calls |

### 5.2 Host operating systems and hypervisors

| Host | Status | Notes |
|---|---|---|
| Windows 11 with VirtualBox 7.1.4 | TESTED | Everything in this repository |
| Linux with VirtualBox 7.x | NOT TESTED | `labctl` looks for `VBoxManage` on the `PATH` and in `/usr/local/bin`. The scripts that run inside the VMs do not depend on the host. |
| macOS on an Intel processor, VirtualBox 7.x | NOT TESTED | `labctl` also looks in `/Applications/VirtualBox.app/Contents/MacOS` |
| macOS on Apple silicon | NOT SUPPORTED as built | Every image used here (the Ubuntu cloud image for amd64, the Windows 11 x64 ISO) is built for x86-64. Running them there would need an x86 emulator or Arm builds of every image; neither was tried. |
| Other hypervisors (Hyper-V, VMware Workstation, KVM, Proxmox) | NOT TESTED | `labctl` drives only VirtualBox. The VMs would have to be built by hand, with the same addresses, interface names (`lan0` on the SIEM) and adapter settings (`network-architecture.md` section 3). |
| Windows with the Windows hypervisor turned on (for example for WSL 2 or Hyper-V) | NOT TESTED | VirtualBox then runs through the Windows Hypervisor Platform; the tested host did not use that mode. |

### 5.3 No graphics card needed

Everything runs on the processor. The Linux VMs have no desktop, and `corp-ws01` uses
VirtualBox's basic virtual graphics adapter (VBoxSVGA, 128 MB). No part of the lab uses a
graphics card, GPU passthrough or machine learning.

## 6. Building the lab

### 6.1 Build order used for this lab

The commands below run on the host from the repository root (Git Bash on Windows). Each
script's header gives its full usage, what it changes and how to verify it.

1. **Host**: install VirtualBox, Python 3.10 or newer and the OpenSSH client, then
   `pip install -r requirements.txt` (section 5.1).
2. **Ubuntu image**: `python infrastructure/virtualbox/labctl.py image --dest .labstate`
   downloads the cloud image and checks its SHA-256 checksum.
3. **Linux VMs**: `labctl create soc-siem01 --image <ova> --wait`, then the same for
   `corp-lnx01`. cloud-init sets the host name, user, SSH key and the two network adapters.
4. **SIEM** (after `labctl push` of the repository to the VM; run as root):
   `infrastructure/wazuh/install-wazuh-aio.sh` (checks the installer's SHA-256),
   `configure-manager.sh`, `deploy-detections.sh`, then the sensor:
   `infrastructure/suricata/install-suricata.sh --interface lan0`,
   `infrastructure/zeek/install-zeek.sh --interface lan0`,
   `infrastructure/wazuh/install-sensor-services.sh`, `configure-manager.sh --with-sensor`,
   and the simulated internet server
   (`attack-simulation/test-scenarios/atk-net-server.sh start`).
5. **Linux endpoint**: `sudo ./install-agent.sh --manager 10.10.20.5 --group linux` from
   `infrastructure/linux` on `corp-lnx01`.
6. **Windows endpoint**: `labctl create corp-ws01 --iso <your ISO> --accept-eula --wait`
   (unattended Windows installation, about an hour), push `scripts/powershell` and
   `infrastructure/windows` with `labctl push`, then run as administrator, in this order:
   `Set-LabTime.ps1`, `Set-LabNetwork.ps1`, `Install-Sysmon.ps1`, `Set-LabLogging.ps1`,
   `Install-WazuhAgent.ps1 -Manager 10.10.20.5`.

Status: every script in steps 4 to 6 ran successfully on this lab. Two parts are NOT TESTED
as a whole: a fresh `corp-ws01` build with all of `labctl`'s later fixes (section 13), and
the `--remove` options of `deploy-detections.sh` and `install-sensor-services.sh`.

### 6.2 Other ways to install the SIEM

- **Distributed Wazuh**: the indexer, server and dashboard on separate machines. Wazuh
  recommends this for larger environments (same Quickstart page). NOT TESTED here.
- **Wazuh 5.0**: not used. It was released days before this lab was built and has a new
  engine and rule format; the reasons are recorded in the technology decisions.

### 6.3 Containers

**NOT IMPLEMENTED.** The lab ships no Docker Compose file, and Docker was not available on
the test host. The lab models an enterprise network: the agents and Sysmon belong on
endpoint operating systems, and the sensor needs a network adapter that sees the lab's
traffic. VMs model that directly. Wazuh publishes its own Docker deployment
(<https://documentation.wazuh.com/4.14/deployment-options/docker/index.html>); it was not
used or tested here. The lab's Python toolkit needs no container, only Python 3.10 or newer
and PyYAML.

### 6.4 Physical endpoints

**NOT TESTED.** Only VMs were used. An agent, Sysmon and the lab's audit and logging
settings change the machine they are installed on. Put them only on machines that you own,
that hold no personal or production data, and that are connected to an isolated lab
network. The scenario scripts refuse to run without a lab marker: `/etc/soclab-lab-host`
on Linux and `C:\ProgramData\soclab\lab-host` on Windows. Never create that marker on a
computer you use for anything else.

### 6.5 Optional parts

| Part | If it is left out |
|---|---|
| Network sensor (Suricata, Zeek and the lab's forwarder) | DET-032, DET-047 to DET-052 and DET-056 cannot fire. DET-047, DET-048 and DET-050 keep their Sysmon rules. |
| Archive (`configure-manager.sh --no-archives`) | Alerts still work, but threat hunts and Sigma validation have no events to search. |
| `corp-lnx01` | Linux detections can no longer be tested with real activity, and the network live cases lose the machine that sends their traffic. |
| `corp-ws01` | Windows detections can only be replayed with synthetic events (PARTIALLY VALIDATED at best). |

## 7. Measured resource use

### 7.1 soc-siem01

Memory by process, 2026-12-22 06:01 UTC, between test runs:

| Process | Belongs to | RSS |
|---|---|---|
| `java` | wazuh-indexer (heap fixed at 1,024 MiB: `-Xms1024m -Xmx1024m` in `/etc/wazuh-indexer/jvm.options`) | 1,662.5 MiB |
| `python3` (`wazuh_apid.py`, 5 processes) | Wazuh server API | 375.5 MiB together |
| `zeek` | Zeek | 238.6 MiB |
| `node` | wazuh-dashboard | 222.3 MiB |
| `filebeat` | Filebeat (ships alerts and archive to the indexer) | 83.8 MiB |
| `wazuh-modulesd` | Manager modules, including vulnerability detection | 81.5 MiB |
| `wazuh-analysisd` | Rule engine | 63.0 MiB |
| `Suricata-Main` | Suricata | 57.0 MiB |
| `wazuh-db` | Manager database | 25.4 MiB |
| `python3` (`sim_server.py`) | The lab's simulated internet server | 20.6 MiB |
| `wazuh-remoted` | Agent connections | 19.7 MiB |
| `python3` (`soclab forward`) | The lab's Zeek forwarder | 14.9 MiB |

Whole VM at 06:01: 2,967 MiB used of 7,941 MiB, 4,973 MiB available, no swap. Load average
0.04 to 0.08 on 4 vCPUs. The figures at 05:44 were the same within 10 MiB. CPU load while a
validation runs was not measured.

### 7.2 Endpoints

| VM | Memory used | Disk used | When (UTC) |
|---|---|---|---|
| `corp-lnx01` | 388 of 1,967 MiB | 2.0 of 19 GB | 05:46 |
| `corp-ws01` | 1.86 of 3.98 GiB | 37.8 of 62.5 GB (drive C:) | 05:55 to 05:58 |

### 7.3 Disk use

On `soc-siem01` (file system 48G, 24G used, 49%, at 06:01):

| Path | Size | What it is |
|---|---|---|
| `/var/ossec/queue/vd` | 15G (`feed` 15G, the rest 89M) | Vulnerability detection content, which the manager downloads and updates every 60 minutes |
| `/usr` | 3.9G | Installed programs |
| `/var/ossec/queue/indexer` | 767M | A Wazuh manager queue (not examined further) |
| `/var/ossec/framework` | 630M | Wazuh's Python framework |
| `/var/lib/wazuh-indexer` | 284M | The indexer's data: every index |
| `/var/ossec/logs/archives` | 156M | The archive as raw JSON files |
| `/var/log/suricata` | 55M | Suricata's EVE JSON and its logs |
| `/var/ossec/logs/alerts` | 25M | Alerts as raw JSON files |
| `/opt/zeek/logs` | 636K | Zeek's logs |
| `/var/log/soclab` | 496K | Forwarder and correlator output |

On the host (06:03):

| File | Size |
|---|---|
| `soc-siem01.vdi` | 47.18 GiB (maximum 50 GiB) |
| `corp-ws01.vdi` | 46.26 GiB (maximum 64 GiB) |
| `corp-lnx01.vdi` | 2.64 GiB (maximum 20 GiB) |
| Windows 11 Enterprise Evaluation ISO | 7.66 GiB |
| Ubuntu 24.04 cloud image (`noble-server-cloudimg-amd64.ova`) | 0.54 GiB |

## 8. Services that can be switched off

None of these was switched off during testing, so every "switch off" below is
**NOT TESTED**.

| Service or setting | Measured cost | If it is switched off |
|---|---|---|
| `wazuh-dashboard` | 222 MiB | The web interface is gone. The lab's own tools do not use it: live validation reads the manager's alert file and the hunts search the indexer directly. |
| `suricata`, `zeek`, `soclab-forwarder` | 311 MiB together | The network detections stop (section 6.5). |
| `soclab-correlator.timer` | Runs every 30 seconds | DET-056 (endpoint and network activity on the same host) stops. |
| `soclab-sim-server` | 21 MiB | The simulated internet stops answering; only the network live cases need it. |
| Vulnerability detection (`<vulnerability-detection><enabled>no</enabled>` in `/var/ossec/etc/ossec.conf`; the allowed values are `yes` and `no`) | 15G of disk and an update every 60 minutes | No lab detection uses it. Whether Wazuh then removes the downloaded feed was not checked: do not delete the folder by hand without testing. |
| PowerShell script block logging (Event ID 4104) on Windows | The largest single source of archive volume (section 10.1) | DET-006 loses its data source and DET-054 its PowerShell half. Keep it on. |
| Wazuh agent, Sysmon, auditd | Not measured separately | The endpoint stops reporting: never switch these off in a lab whose purpose is detection. |

## 9. Data persistence, backup and restore

| Data | Where it lives | Survives stop, start and saved state | Survives `labctl destroy` |
|---|---|---|---|
| VM disks | VirtualBox VM folder (`--basefolder`) on the host | yes | no: deleted |
| Lab state: SSH key, `known_hosts`, cloud-init seed images, the Windows administrator password file | `--state-dir`, by default `.labstate/` in the repository (ignored by git) | yes | the VM's seed image and password file are deleted, the rest is kept |
| Alerts and archive files | `/var/ossec/logs/alerts`, `/var/ossec/logs/archives` on `soc-siem01` | yes | no |
| Indexed alerts and events | `/var/lib/wazuh-indexer` on `soc-siem01` | yes | no |
| Windows evidence exports | `C:\ProgramData\soclab\evidence` on `corp-ws01` (`Export-LabEvents.ps1`) | yes | no |
| Rules, decoders, configuration and scripts | this repository | the source | the source |
| Evidence: validation results, sample alerts, hunt results | this repository (`reports/`, `threat-hunting/`) | the source | the source |

`labctl destroy` asks you to type the VM's name before it deletes anything (or takes
`--yes`). It also removes the files that VirtualBox's unattended installation leaves in the
VM folder, one of which holds the Windows password in plain text.

**Backup and restore: NOT IMPLEMENTED.** The design treats the VMs as disposable. Everything
needed to rebuild them is in this repository, and every result that counts as evidence is
copied into it. The SIEM's own data (alerts, archive, indices) is not backed up. VirtualBox
snapshots and exports could serve as restore points; they were not used or tested here.

## 10. Storage growth and retention

### 10.1 Measured growth

| Measurement | Value |
|---|---|
| Archive file on the manager, 2026-12-21 (from 11:31 UTC), compressed | 1.9 MB (`ossec-archive-21.json.gz`) |
| Archive file, 2026-12-22 until 06:01, uncompressed | 160.8 MB |
| Archive per hour on 2026-12-22 | 00h 1.1 MB, 01h 2.0 MB, 02h 1.6 MB, 03h 0.4 MB, 04h 8.0 MB (Windows agent installed at 04:43), **05h 133.9 MB** (to 05:44, Windows tests) |
| Indexed archive (06:02) | 2026-12-21: 23,357 events, 16.4 MB; 2026-12-22: 28,664 events, 75.7 MB |
| Indexed alerts (06:02) | 2026-12-21: 3,856 alerts, 5.8 MB; 2026-12-22: 7,154 alerts, 11.4 MB |
| Vulnerability detection index | 2,553 documents, 5.0 MB |

Why the hour 05:00 is so large: 130.9 MB of the day's archive came from `corp-ws01`, and
113.9 MB of that were 2,422 PowerShell script block events (Event ID 4104). 103.5 MB (1,867
events) were not scripts that anyone ran. They were proxy code that PowerShell generates
whenever a module built on CIM (for example the firewall and scheduled-task cmdlets) loads,
and script block logging records that code again in every new PowerShell process. The
lab's own scripts made 0.2 MB of it. No lab alert came from these events; they cost storage
only. A manager rule cannot shrink the archive, because the archive keeps every event
whatever the rules say. Windows' event filters cannot match on script text either.

### 10.2 Why the SIEM's disk image is almost full

The guest file system holds 24G, but `soc-siem01.vdi` has grown to 47.18 GiB of its 50 GiB
maximum. A dynamic disk image never shrinks by itself (section 2). The root file system is
mounted with `discard`, but `/sys/block/sda/queue/discard_max_bytes` is 0: the disk sits on
VirtualBox's LsiLogic SCSI controller, which passes no TRIM. Freed blocks are never reported,
and the image keeps every block that was ever written. Which writes made it grow was not
measured; the 15G vulnerability feed is the largest single item on the disk.

`soc-siem01` was created before `labctl` started moving cloud-image disks to a SATA
controller (section 13, problem 1). VirtualBox can also pass TRIM to a VDI when the disk is
attached with `--discard on`, and `VBoxManage modifymedium disk <file> --compact` can
shrink an image. `labctl` uses neither, and neither was tested here.

### 10.3 Retention as configured

| Data | Rotation and retention | Status |
|---|---|---|
| Zeek logs | Kept 7 days (`LogExpireInterval = 7 day`, set by `install-zeek.sh`) | IMPLEMENTED |
| Suricata logs | Rotated daily, 7 kept, compressed (`/etc/logrotate.d/suricata-soclab`, `copytruncate`) | IMPLEMENTED |
| The lab's `/var/log/soclab` | Rotated daily, 7 kept (`/etc/logrotate.d/soclab`, `copytruncate`) | IMPLEMENTED |
| Wazuh's alert and archive files | Compressed by Wazuh at the end of each day (seen: `ossec-archive-21.json.gz`); nothing deletes them | IMPLEMENTED (rotation only) |
| Indexer indices | No ISM policy (0 policies on 2026-12-22 at 06:02 UTC), so indices are kept until someone deletes them | PLANNED |
| Windows event logs on `corp-ws01` | `Set-LabLogging.ps1` raises the maximum size of Security to 256 MB and of PowerShell/Operational to 64 MB (it never lowers a size); the agent sends events to the SIEM as they are written | IMPLEMENTED |

`copytruncate` empties a log file in place instead of renaming it, so the Wazuh manager
keeps reading the same file without missing its first lines (a renamed file would be read
from its end).

### 10.4 Planning advice

- Plan for the vulnerability feed (15G) on top of the operating system (about 4G) before
  any data is stored.
- An hour of active Windows testing produced 134 MB of raw archive here, almost all of it
  PowerShell script block logging. Quiet hours produced 0.4 to 2 MB.
- Watch `df -h /` on the SIEM and the size of the VDI on the host (section 12). The VDI
  can reach its maximum long before the file system inside looks full.
- Add an ISM retention policy before the lab runs for weeks (PLANNED). Until then, old
  indices have to be deleted by hand.

## 11. Start-up, shut-down and saved state

- **Order**: start `soc-siem01` first, then the endpoints, so that the agents find their
  manager. Shut the endpoints down first and the SIEM last. What happens to endpoint events
  while the SIEM is down was not tested.
- **Start and stop**: `labctl start <vm>` boots a VM headless. `labctl stop <vm>` presses
  the virtual power button (ACPI), waits up to `--timeout` seconds (120 by default) and
  never powers off without `--force`. VALIDATED on `corp-ws01` (stop at 04:35:58, powered
  off 04:36:01.7, clean shutdown in the System log; start 04:36:17, SSH 04:36:38); NOT
  TESTED on the Linux VMs.
- **Saved state**: `VBoxManage controlvm corp-lnx01 savestate`, and to resume,
  `VBoxManage startvm corp-lnx01 --type headless`. TESTED on `corp-lnx01` several times on
  2026-12-22 (for example saved 05:46:40 to 05:46:46, resumed 05:53:55, SSH at 05:54:12).
  After a resume:
  - the guest clock is behind until time synchronisation catches up, so restart it:
    `sudo systemctl restart systemd-timesyncd`;
  - Wazuh has raised "agent disconnected" alerts (rule 504) for the time the VM was saved.
    They are expected and are not an incident.
- **`labctl status` shows a saved VM as "stopped"**: it only knows running and not running.
  `VBoxManage showvminfo <vm> --machinereadable` shows `VMState="saved"`.
- **Windows power button**: Windows set it to Sleep, which a VM without sleep states
  ignores, so `labctl stop` did nothing until the button was set to Shut down. `labctl`'s
  first-logon script now sets it (section 13, problem 5).
- **soc-siem01's disk controller**: still LsiLogic (section 10.2). Moving it to SATA needs a
  shutdown and is PLANNED; the SIEM has not been rebooted since it was built.

## 12. Monitoring resources and health

Every command below was used while building and testing this lab.

| What | Command | Where |
|---|---|---|
| VM states | `python infrastructure/virtualbox/labctl.py status`; `VBoxManage showvminfo <vm> --machinereadable` (`VMState`) | host |
| VM disk image sizes | the size of each `.vdi` file in the VM folder | host |
| Memory, load, disk | `free -m`, `uptime`, `df -h /` | Linux VMs |
| Largest processes | `ps -eo rss,comm --sort=-rss \| head` | Linux VMs |
| Disk use by area | `sudo du -sh /var/ossec/queue/vd /var/ossec/logs/archives /var/lib/wazuh-indexer` | `soc-siem01` |
| Wazuh services | `sudo /var/ossec/bin/wazuh-control status`; `systemctl is-active wazuh-indexer wazuh-dashboard filebeat suricata soclab-forwarder` | `soc-siem01` |
| Agents | `sudo /var/ossec/bin/agent_control -l` | `soc-siem01` |
| Telemetry arriving from an endpoint | `tests/detection-validation/telemetry_check.py --agent corp-ws01 --minutes 15` (Milestone 1 evidence) | host |
| Windows health and telemetry | `Get-LabHealth.ps1`, `Test-LabTelemetry.ps1` (both TESTED) | `corp-ws01` |
| A stuck VM | `VBoxManage debugvm <vm> info cpuload`, `info clocks`, `statistics --pattern '/Public/Storage/*'`, and a screenshot (`controlvm <vm> screenshotpng`) | host |

Wazuh also writes its own statistics into the indices `wazuh-monitoring-*` and
`wazuh-statistics-*`, which the dashboard shows.

## 13. Troubleshooting: problems met while building this lab

| # | Symptom | Cause found | Fix | Where the fix is |
|---|---|---|---|---|
| 1 | A Linux VM imported from the cloud image crashed while booting | The image's LsiLogic SCSI disk controller | `labctl create` moves the disk to a SATA (IntelAhci) controller | `labctl.py` (`soc-siem01` predates it) |
| 2 | The first Windows build: no SSH, no `C:\soclab-bootstrap.log` | VirtualBox's post-install script wraps the first-logon command in `echo "..."`, and `cmd.exe` misread its quotes and pipes, so nothing ran | The command is passed as `powershell.exe -EncodedCommand <base64>`, which `cmd.exe` cannot misread | `labctl.py` (a fresh build with it is NOT TESTED) |
| 3 | The second Windows build: "No bootable option or device was found" 20 s after power-on; the host at 70% memory | Not memory: Windows Setup had wiped and partitioned the disk and then quit. Most likely the Enter key presses meant for "Press any key to boot from CD or DVD" pressed Setup's Cancel button. | `labctl` presses Tab instead for 60 s, then checks that Setup is writing the system disk and resets the VM (up to 3 times) if it is not | `labctl.py` (`_start_windows_setup`) |
| 4 | SSH to Windows never connected, although `sshd` was listening | The OpenSSH firewall rule allowed only the Private profile, and Windows put both lab adapters in the Public profile | The rule is set to every profile | `labctl.py` first-logon script |
| 5 | `labctl stop` (ACPI) was ignored by Windows | The power button was set to Sleep, and the VM has no sleep state | The power button is set to Shut down (`powercfg`) | `labctl.py` first-logon script |
| 6 | The Windows clock ran 23 to 28 s slow, and at one boot 5.5 hours ahead | VirtualBox's virtual clock fell behind during heavy disk writes and the Guest Additions kept pulling Windows back to that lagging time; the virtual hardware clock ran in the host's local time | NTP (Windows Time) owns the clock; `GetHostTimeDisabled` = 1 and `--rtc-use-utc on` | `labctl.py`, `Set-LabTime.ps1` |
| 7 | The first lines of new Zeek logs never reached Wazuh | Wazuh reads a file that appears after it started from the file's end | The lab's forwarder copies Zeek's logs into one file that exists from the start | `install-sensor-services.sh` |
| 8 | A resumed Linux VM's events carry a late clock; "agent disconnected" alerts | Saved state stops the guest clock | Restart `systemd-timesyncd` after a resume; the alerts are expected | Section 11 |
| 9 | The archive grew by 134 MB in one hour | PowerShell script block logging of generated proxy code | Plan storage for it; retention is PLANNED | Section 10 |
| 10 | The SIEM's disk image is nearly at its maximum while the guest uses half its disk | No TRIM through the LsiLogic controller | Move the disk to SATA (PLANNED) | Section 10.2 |

For a VM that seems stuck, look before you change anything. Take a screenshot, read the VM
state and the guest's CPU load and clocks (section 12), and check whether its disk is still
being written. In problem 3, that showed within minutes that the VM was idle at a boot
error, not hung and not short of memory.

## 14. Open items

- Build `corp-dc01` (needs a Windows Server installation image): PLANNED.
- Profile C: PLANNED, including its VM definition and asset files.
- An ISM retention policy for the indexer: PLANNED.
- Move `soc-siem01`'s disk to SATA (needs a shutdown): PLANNED.
- A fresh `corp-ws01` build with all of `labctl`'s fixes: NOT TESTED.
- `labctl start` and `stop` on the Linux VMs, and Linux or macOS hosts: NOT TESTED.
- Containers: NOT IMPLEMENTED.
