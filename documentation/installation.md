# Installation

How to build the lab from this repository. These are the steps that built the lab on
2026-12-21 and 2026-12-22; where a step was not tested as written, it says so.

**Build it only on a computer you control, with the VMs on VirtualBox's isolated internal
network. The attack scenarios must never run outside the lab.**

## 1. What you need

| Item | Requirement |
|---|---|
| Host operating system | Tested: Windows 11 (64-bit). Linux and macOS hosts with VirtualBox are NOT TESTED |
| Privileges | A normal user account that can run VirtualBox. Administrator rights only to install VirtualBox, Python and Git |
| Processor | Hardware virtualisation (VT-x or AMD-V) on; at least 6 threads (8 recommended for all three VMs) |
| Memory | 18 GiB for all three VMs at once plus the host; tested on 31.4 GiB (see [deployment-architecture.md](../architecture/deployment-architecture.md) section 4.4) |
| Disk | About 145 GiB free; an SSD is recommended |
| Software | Oracle VirtualBox 7.1 (tested 7.1.4), Python 3.10 or later, Git (Git Bash on Windows), an OpenSSH client |
| Internet | Needed while building (packages, images, Sysmon); not needed to run the lab |
| Windows image | A Windows 11 Enterprise ISO you obtain yourself (the lab used the 90-day evaluation, 10.0.26300.9457) |

Run every host command below from the repository root in Git Bash (on Windows, set
`export MSYS_NO_PATHCONV=1` first so Git Bash leaves `/tmp/...` paths alone).

## 2. Host set-up

```sh
git clone <repository URL> enterprise-soc-detection-lab
cd enterprise-soc-detection-lab
python -m venv .venv
.venv/Scripts/pip install -r requirements.txt       # Linux/macOS: .venv/bin/pip
alias labctl='.venv/Scripts/python infrastructure/virtualbox/labctl.py'
```

`labctl` keeps its SSH key, known hosts and generated passwords in `.labstate/` (ignored by
git). Keep that folder private.

**Verify:** `labctl status` runs and lists the three lab VMs (`soc-siem01`, `corp-lnx01`,
`corp-ws01`) from `infrastructure/virtualbox/lab-profiles.yaml`.

## 3. The Linux VMs

```sh
labctl image --dest .labstate                   # downloads the Ubuntu 24.04 cloud image, checks its SHA-256
labctl create soc-siem01 --image .labstate/noble-server-cloudimg-amd64.ova --wait
labctl create corp-lnx01 --image .labstate/noble-server-cloudimg-amd64.ova --wait
```

cloud-init gives each VM its host name, the `socadmin` user with the lab SSH key, its
static lab address and the lab marker `/etc/soclab-lab-host`.

**Verify:** `labctl ssh soc-siem01 -- hostname` prints `soc-siem01`; `labctl status` shows
both VMs running with SSH ports 2205 and 2220.

## 4. The SIEM and network sensor (soc-siem01)

Copy the repository to the VM and run the installers as root:

```sh
labctl ssh soc-siem01 -- 'mkdir -p /tmp/soclab'
for d in infrastructure detections scripts architecture attack-simulation tests; do labctl push soc-siem01 $d /tmp/soclab/; done
labctl ssh soc-siem01 -- 'cd /tmp/soclab/infrastructure/wazuh && sudo ./install-wazuh-aio.sh'
labctl ssh soc-siem01 -- 'cd /tmp/soclab/infrastructure/wazuh && sudo ./configure-manager.sh && sudo ./deploy-detections.sh'
labctl ssh soc-siem01 -- 'cd /tmp/soclab/infrastructure/suricata && sudo ./install-suricata.sh --interface lan0'
labctl ssh soc-siem01 -- 'cd /tmp/soclab/infrastructure/zeek && sudo ./install-zeek.sh --interface lan0'
labctl ssh soc-siem01 -- 'cd /tmp/soclab/infrastructure/wazuh && sudo ./install-sensor-services.sh && sudo ./configure-manager.sh --with-sensor'
```

- `install-wazuh-aio.sh` downloads Wazuh's installation assistant for 4.14.11, checks its
  checksum and installs the manager, indexer and dashboard.
  The generated passwords stay on the VM in `/root/soclab/wazuh-install-files.tar`.
- `configure-manager.sh` turns on event archiving and creates the agent groups;
  `--with-sensor` adds the Suricata, Zeek and correlator log inputs, so it must come after
  the sensor installs.
- `deploy-detections.sh` checks the lab's rules with `wazuh-analysisd -t` and restores the
  previous files if anything fails.
- `/tmp` is cleared when the VM restarts; push the files again before re-running a step.

**Verify:**

```sh
labctl ssh soc-siem01 -- 'sudo /var/ossec/bin/wazuh-control status'      # every Wazuh daemon "is running"
labctl ssh soc-siem01 -- 'systemctl is-active wazuh-indexer wazuh-dashboard suricata zeek soclab-forwarder soclab-correlator.timer'
```

To open the dashboard from the host, use the SSH tunnel in
[network-architecture.md](../architecture/network-architecture.md) section 7.3.

## 5. The Linux endpoint (corp-lnx01)

```sh
labctl push corp-lnx01 infrastructure/linux /tmp/
labctl ssh corp-lnx01 -- 'cd /tmp/linux && sudo ./install-agent.sh --manager 10.10.20.5 --group linux'
```

**Verify:** `labctl ssh soc-siem01 -- 'sudo /var/ossec/bin/agent_control -l'` lists
`corp-lnx01` as Active.

## 6. The Windows endpoint (corp-ws01)

```sh
labctl create corp-ws01 --iso <path to your Windows 11 ISO> --accept-eula --wait
```

This runs VirtualBox's unattended installation and a bootstrap that enables OpenSSH. It
took about an hour on the test host. The build of this lab needed manual fixes that were
then written into `labctl` (see [troubleshooting.md](troubleshooting.md)); **a fresh build
with all those fixes is NOT TESTED**.

Then copy the scripts and run them in an elevated PowerShell on the VM, in this order:

```sh
labctl ssh corp-ws01 -- 'if not exist C:\soclab mkdir C:\soclab'
labctl push corp-ws01 scripts/powershell C:/soclab/
labctl push corp-ws01 infrastructure/windows C:/soclab/
labctl push corp-ws01 infrastructure/sysmon C:/soclab/
```

```powershell
cd C:\soclab\powershell
.\Set-LabTime.ps1
..\windows\Set-LabNetwork.ps1 -MacAddress 08-00-27-10-01-01 -IPAddress 10.10.20.101
.\Install-Sysmon.ps1 -ConfigPath C:\soclab\sysmon\sysmonconfig-soclab.xml
.\Set-LabLogging.ps1
..\windows\Install-WazuhAgent.ps1 -Manager 10.10.20.5
```

To run one from the host: `labctl ssh corp-ws01 -- 'powershell.exe -NoProfile
-ExecutionPolicy Bypass -File C:\soclab\powershell\Set-LabTime.ps1'`.

**Verify:**

```powershell
.\Get-LabHealth.ps1 -ManagerAddress 10.10.20.5
.\Test-LabTelemetry.ps1 -GenerateTestEvent
```

and on the host, `agent_control -l` on soc-siem01 lists `corp-ws01` as Active. The
Milestone 1 check (`tests/detection-validation/telemetry_check.py`, see
[../tests/README.md](../tests/README.md)) confirms that its events reach the indexer.

## 7. Check the whole lab

```sh
.venv/Scripts/pip install -r requirements-dev.txt
.venv/Scripts/python -m pytest                                    # unit and integration tests
.venv/Scripts/python tests/detection-validation/live_validate.py \
    tests/detection-validation/cases/windows-live.yml --state-dir .labstate --only LIVE-W90
```

The last command runs the Windows benign check: it should report PASS with no lab
detection fired. For the network scenarios, start the simulated server first:
`labctl ssh soc-siem01 -- 'sudo bash /tmp/soclab/attack-simulation/test-scenarios/atk-net-server.sh start'`.

## 8. Common problems

| Problem | Fix |
|---|---|
| `labctl create` for Windows waits for SSH for a long time | Take a screenshot of the VM (`VBoxManage controlvm corp-ws01 screenshotpng shot.png`) to see where Setup is; see [troubleshooting.md](troubleshooting.md) |
| An agent shows "Disconnected" | Check the endpoint's lab address and that TCP 1514 to 10.10.20.5 is open; on a resumed Linux VM restart `systemd-timesyncd` and the agent |
| `configure-manager.sh --with-sensor` stops with "no /var/log/suricata/eve.json" | Install Suricata first |
| `deploy-detections.sh` reports a rule error and rolls back | Read the `wazuh-analysisd -t` output it prints; fix the rule file and deploy again |
| Searches return nothing right after soc-siem01 starts | The indexer is still starting; wait a minute. The lab's search tools report this as incomplete rather than empty |
| Not enough memory | Keep corp-lnx01 in saved state when it is not needed (`VBoxManage controlvm corp-lnx01 savestate`) |

More in [troubleshooting.md](troubleshooting.md).
