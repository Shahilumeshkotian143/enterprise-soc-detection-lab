# Network architecture

This document describes the lab network: how the virtual machines (VMs) are connected, the
addresses and names they use, which traffic flows where, and where the security boundaries
are. It separates what was built and checked from what is only designed.

Status words, as everywhere in this project:

- **IMPLEMENTED**: built and in use.
- **TESTED** or **VALIDATED**: checked, with the evidence named next to it.
- **NOT TESTED**: built or written, but never checked.
- **PLANNED**: designed only; nothing has been built.

Sections 1 to 8 describe the network as built (deployment profiles A and B). Every fact in
them was checked on the running lab on 2026-12-22 (all times UTC). Section 9 describes the
segmented network of profile C, which is **PLANNED**: none of it has been built or tested.
The machines, their sizes and the profiles themselves are described in
[`deployment-architecture.md`](deployment-architecture.md); the asset list used by the
lab's tools is [`assets.yml`](assets.yml).

## 1. Summary

| Item | Status | Evidence |
|---|---|---|
| One isolated lab network, `soclab-lan`, 10.10.20.0/24, that all lab VMs share | IMPLEMENTED | Every run in `reports/validation-results/` used it |
| A second adapter per VM for management (SSH from the host) and internet access | IMPLEMENTED, TESTED | All lab tooling (`labctl ssh`, `labctl push`) works over it |
| Agent telemetry from corp-lnx01 and corp-ws01 to the SIEM (TCP 1514 and 1515) | VALIDATED | Agents 001 and 002 Active; Milestone 1 (`reports/validation-results/milestone1-telemetry.md`) |
| Network sensor (Suricata and Zeek) on the lab network | VALIDATED for traffic to the SIEM's own addresses | `reports/validation-results/network-live.md` |
| Sensor view of traffic between two other VMs | NOT TESTED | Section 8 |
| Simulated internet, 203.0.113.0/24 | IMPLEMENTED, TESTED | Live cases LIVE-N01 to LIVE-N05 and LIVE-N90 |
| Dashboard access from the host through an SSH tunnel | TESTED | Section 7.3 |
| DNS and DHCP servers on the lab network | NOT IMPLEMENTED | Static addresses and hosts files are used instead (section 6) |
| Domain controller `corp-dc01` and administrator workstation `corp-adm01` | PLANNED | Listed in `assets.yml`, not built: no Windows Server installation image was available |
| Host firewall on `soc-siem01` | NOT IMPLEMENTED | `ufw` inactive, no nftables rules (section 8) |
| Segments and a firewall between them (profile C) | PLANNED | Section 9 |

## 2. Terms used here

- **Network adapter**: a virtual network card. Each lab VM has two.
- **NAT (network address translation)**: in VirtualBox's NAT mode a VM sits on its own
  private network behind the host. It can open connections to the internet, which appear
  to come from the host, but nothing outside can open a connection to it. Each VM has its
  own NAT engine, so two VMs cannot reach each other through their NAT adapters.
- **Port forward**: a rule that sends connections to a port on the host into a VM. The lab
  binds its forwards to `127.0.0.1` (the host's loopback address), so only programs on the
  host itself can use them.
- **Internal network**: a VirtualBox network that connects VMs to each other and to nothing
  else. The host is not on it, and it has no route to any other network.
- **Segment**: one separate network. Enterprises often build segments as **VLANs** (virtual
  LANs: one physical switch carries several networks that cannot see each other's
  traffic). In VirtualBox, each segment is one internal network.
- **Promiscuous mode**: an adapter in this mode accepts every frame on its network, not only
  frames addressed to it. A network sensor needs this to watch other machines' traffic.
- **Network sensor**: a program that watches traffic. Suricata is an intrusion detection
  system (IDS): it compares traffic with signatures and writes alerts. Zeek writes a record
  of every connection, DNS query, HTTP request, TLS handshake and SSH session.
- **Agent**: the Wazuh agent on an endpoint. It reads local logs and sends them to the Wazuh
  manager on the SIEM.
- **Private and documentation address ranges**: 10.0.0.0/8 is private address space (RFC
  1918), which is never routed on the internet. 203.0.113.0/24 (TEST-NET-3) is reserved for
  documentation by RFC 5737, so no real host uses it.

## 3. Topology as built (profiles A and B)

```mermaid
flowchart LR
  subgraph HOST["Host PC running VirtualBox"]
    TOOLS["labctl and the test tools"]
    FWD["SSH port forwards on 127.0.0.1<br/>2205, 2220, 22101"]
  end
  NET(("Internet"))
  subgraph LAN["Internal network soclab-lan, 10.10.20.0/24<br/>no DHCP, no DNS, no gateway"]
    SIEM["soc-siem01, 10.10.20.5<br/>Wazuh manager, indexer, dashboard<br/>Suricata and Zeek on lan0<br/>simulated server 203.0.113.50"]
    LNX["corp-lnx01, 10.10.20.20<br/>Wazuh agent, auditd"]
    WS["corp-ws01, 10.10.20.101<br/>Sysmon, Wazuh agent"]
  end
  TOOLS --> FWD
  FWD -- "NAT adapter, TCP 22" --> SIEM
  FWD -- "NAT adapter, TCP 22" --> LNX
  FWD -- "NAT adapter, TCP 22" --> WS
  LNX -- "agent, TCP 1514 and 1515" --> SIEM
  WS -- "agent, TCP 1514 and 1515" --> SIEM
  SIEM -. "own NAT" .-> NET
  LNX -. "own NAT" .-> NET
  WS -. "own NAT" .-> NET
```

Every VM has two adapters. `labctl` (`infrastructure/virtualbox/labctl.py`) creates them
from `infrastructure/virtualbox/lab-profiles.yaml`:

| | Adapter 1: NAT | Adapter 2: internal network `soclab-lan` |
|---|---|---|
| Name inside the VM | `mgmt0` on Linux; "Ethernet 2" on corp-ws01 in this build | `lan0` on Linux; "Ethernet" on corp-ws01 in this build |
| Address | 10.0.2.15/24 from VirtualBox's built-in DHCP server (gateway 10.0.2.2, DNS 10.0.2.3) | Static, see section 4 |
| Used for | SSH from the host (management), package and Windows updates, time synchronisation | Everything between lab machines: agent telemetry, simulated attacks, the sensor |
| Who can reach it | Only the host, through a port forward on 127.0.0.1 | Only the other lab VMs |
| Seen by the network sensor | No | Yes |

The MAC addresses are fixed in `lab-profiles.yaml`. VirtualBox adapters start with
`08:00:27`. The lab uses `08:00:27:00:…` for the NAT adapter and `08:00:27:10:…` for the lab
adapter, and the last two bytes repeat the host part of the IP address in decimal digits:
`08:00:27:10:00:05` belongs to 10.10.20.5 and `08:00:27:10:01:01` to 10.10.20.101. Fixed
addresses let cloud-init (Linux) and `Set-LabNetwork.ps1` (Windows) find the right adapter
without depending on adapter names, which differ between builds. They also make packet
captures easier to read.

The sensor adapter (`lan0` on soc-siem01) is in promiscuous mode (`allow-all` in
VirtualBox); the endpoints' lab adapters are not (`deny`).

## 4. Addresses

### 4.1 Lab network, profiles A and B

| Address | Host | Role | Status |
|---|---|---|---|
| 10.10.20.5 | soc-siem01 | SIEM (Wazuh 4.14.11 all-in-one) and network sensor | IMPLEMENTED |
| 10.10.20.10 | corp-dc01 | Active Directory domain controller, DNS and DHCP | PLANNED |
| 10.10.20.20 | corp-lnx01 | Linux application server (Ubuntu 24.04) | IMPLEMENTED |
| 10.10.20.30 | corp-adm01 | Administrator workstation (profile C only) | PLANNED |
| 10.10.20.101 | corp-ws01 | Employee workstation (Windows 11 Enterprise evaluation) | IMPLEMENTED |

The address ranges follow one convention, so an address alone says what kind of machine
it is:

| Range | Used for |
|---|---|
| .1 to .9 | Security systems |
| .10 to .19 | Directory and infrastructure servers |
| .20 to .29 | Application servers |
| .30 to .39 | Administrator workstations |
| .100 to .199 | Employee workstations |

### 4.2 Management addresses and port forwards

| Host | NAT adapter address | Port forward on the host |
|---|---|---|
| soc-siem01 | 10.0.2.15 | 127.0.0.1:2205 to TCP 22 |
| corp-lnx01 | 10.0.2.15 | 127.0.0.1:2220 to TCP 22 |
| corp-ws01 | 10.0.2.15 | 127.0.0.1:22101 to TCP 22 |

All three VMs have the same NAT address. This is not a conflict, because each NAT network
is private to its VM.

### 4.3 Simulated internet

The network scenarios need an "external" server, but real external hosts must never
receive attack traffic. The lab therefore uses 203.0.113.0/24 (TEST-NET-3):

- `attack-simulation/test-scenarios/atk-net-server.sh start` adds 203.0.113.50/32 to
  soc-siem01's `lan0` and starts `sim_server.py` (HTTP on TCP 80, plain TCP on 4444). DNS
  queries sent to it get no answer; the query itself is what the sensor needs to record.
- An endpoint can reach 203.0.113.0/24 only while a scenario runs. The scenario adds the
  route `203.0.113.0/24 via 10.10.20.5` and removes it afterwards (`add_sim_route` and
  `del_sim_route` in `attack-simulation/test-scenarios/lib.sh`).

Because 203.0.113.50 is an address of soc-siem01 itself, the sensor sees this traffic as
traffic addressed to its own host. Section 8 explains why that matters.

### 4.4 IPv6

`lan0` carries only link-local IPv6 addresses (`fe80::/64`). The NAT adapters also receive an
`fd00::/64` address from VirtualBox (seen on soc-siem01). No lab traffic uses IPv6, and every
detection and hunt in this project was tested over IPv4 only.

## 5. Names

### 5.1 Host names

Host names have the form `<zone>-<role><nn>`:

- **zone**: `soc` for the security team's systems, `corp` for the simulated company.
- **role**: `siem`, `dc` (domain controller), `lnx` (Linux server), `adm` (administrator
  workstation), `ws` (employee workstation).
- **nn**: a two-digit number.

Names use lower-case letters, digits and hyphens only. They are at most 15 characters long,
because a Windows computer name (its NetBIOS name) is limited to 15 characters.

The planned Active Directory domain is `corp.soclab.internal`; ICANN reserved the `.internal`
top-level domain for private use in 2024. Simulated external names use the `.test` domain,
which RFC 2606 reserves for testing: `soclab.test` (for example `tunnel.soclab.test` in
scenario ATK-011) and the indicator domain `soclab-c2.test`. None of these names resolves
on the internet.

### 5.2 Account names

The detections rely on a naming rule for privileged accounts, so the rule is part of the
architecture:

- **Administrator accounts start with `adm-`** (for example `adm-jsmith`). Ordinary user
  accounts never do. This makes privileged activity easy to spot in logs, and it lets
  DET-019 (Wazuh rule 100304, in `detections/wazuh/120-soclab-windows-accounts.xml`) treat
  sensitive privileges on any other account as suspicious.
- **One exception: `socadmin`**, the lab management account that `labctl` creates on every VM
  (`admin_user` in `lab-profiles.yaml`). The lab tooling logs on with it over SSH and runs
  the tests. It is an administrator but does not follow the `adm-` rule. Every SSH logon of
  this account raised two DET-019 alerts (20 in 10 minutes in live testing), so DET-019
  excludes it by exact name. The accepted risk is that misuse of `socadmin` itself is not
  flagged by DET-019, so the account is kept for lab management only and logs on with a key:
  - On the Linux VMs it has no usable password (`lock_passwd: true` in
    `infrastructure/virtualbox/cloud-init/user-data.tmpl.yaml`), and SSH password logons are
    off (`ssh_pwauth: false`).
  - On corp-ws01 it has a random 24-character password that is stored outside the
    repository. Section 8 lists the remaining gap.
- **Built-in and service accounts** that hold sensitive privileges by design are also
  excluded from DET-019: `Administrator`, `SYSTEM`, `LOCAL SERVICE`, `NETWORK SERVICE`,
  `DWM-<n>`, `UMFD-<n>` and computer accounts (ending in `$`).
- **Simulation accounts start with `soclab-`**, for example `soclab-victim`,
  `soclab-persist` and `soclab-guess<n>` (Linux scenarios ATK-001 and ATK-002), or
  `soclab-w01` (Windows live case LIVE-W01). The scenarios remove them afterwards, and
  `scripts/powershell/Clear-LabTest.ps1` finds anything left over.

A naming rule is only a strong signal if it is enforced, for example by the process that
creates accounts. Where it is not enforced, a rule like DET-019 produces false positives
that have to be tuned out by name, as happened with `socadmin`.

## 6. DNS, DHCP and time

**DHCP.** The lab network has no DHCP server. Linux VMs get their `lan0` address from the
cloud-init network configuration that `labctl` writes, which matches the adapter by its MAC
address. Windows VMs get theirs from `infrastructure/windows/Set-LabNetwork.ps1`, which also
finds the adapter by MAC address and sets no gateway and no DNS server on it. Only the NAT
adapters use DHCP, from VirtualBox.

**DNS.** The lab network has no DNS server either:

- Linux VMs resolve lab names from `/etc/hosts`. Cloud-init appends entries for
  `soc-siem01`, `corp-dc01` (planned) and `corp-lnx01`.
- corp-ws01 has no hosts entries; the lab tooling and the agent use IP addresses.
- Internet names are resolved through the NAT adapter's DNS proxy (10.0.2.3).

The NAT path has a consequence for detection: DNS queries that a VM sends through its NAT
adapter never cross the lab network, so Zeek and Suricata cannot see them. On Windows,
Sysmon Event ID 22 (DNS query) records them on the endpoint instead. That is why the
DNS-indicator detection exists in two forms: `det-048a` on the endpoint (Sysmon) and
`det-048b` on the sensor (Zeek), in `detections/sigma/`. The network scenarios send their
DNS queries directly to 203.0.113.50 over the lab network, so the sensor sees those.

**Time.** All VMs use the UTC time zone, so events from different machines line up when
they are correlated:

- The Ubuntu VMs synchronise with `systemd-timesyncd` over the NAT adapter.
- corp-ws01 synchronises with the Windows Time service (`time.windows.com`). Its virtual
  hardware clock runs in UTC, and the Guest Additions' time synchronisation is switched off
  (`GetHostTimeDisabled`), so only one service sets the clock.

After a VM is resumed from a saved state, restart `systemd-timesyncd`
(`sudo systemctl restart systemd-timesyncd`) and check that `timedatectl` reports
`NTPSynchronized=yes`.

## 7. Traffic

### 7.1 Traffic classes

| Class | Meaning |
|---|---|
| Management | The lab tooling controlling the VMs: SSH logons, file copies, test runs |
| Telemetry | Endpoint logs travelling from the agents to the Wazuh manager |
| SIEM (internal) | Data moving between the SIEM's own parts on soc-siem01 |
| Monitoring | Passive capture of lab traffic by the network sensor |
| Administration | People using the dashboard, the Wazuh API or SSH to run the SIEM |
| Simulation | Traffic made by the attack scenarios |
| Egress | VMs fetching updates and time from the internet |

### 7.2 Communication matrix (as built)

| # | Class | From | To | Protocol and port | Purpose | Status and evidence |
|---|---|---|---|---|---|---|
| 1 | Management | Host (labctl, test tools) | Each VM's TCP 22 through the forwards in section 4.2 | SSH, key logon | Run commands, copy files, run tests | TESTED: every run in `reports/validation-results/` |
| 2 | Telemetry | corp-lnx01, corp-ws01 | soc-siem01 10.10.20.5 | TCP 1514 | Agent events (Wazuh's encrypted agent protocol) | VALIDATED: agents Active, Milestone 1 |
| 3 | Telemetry | corp-lnx01, corp-ws01 | soc-siem01 10.10.20.5 | TCP 1515 | Enrolment: an agent registers once and receives its key | TESTED: `install-agent.sh`, `Install-WazuhAgent.ps1` |
| 4 | SIEM | Filebeat on soc-siem01 | Indexer, 127.0.0.1:9200 | HTTPS | Alerts and archived events into the indexer | TESTED: the hunts and validation queries search these indices |
| 5 | SIEM | Dashboard on soc-siem01 | Indexer, 127.0.0.1:9200 | HTTPS | The web console reads the indexer | TESTED: dashboard answers (section 7.3) |
| 6 | Monitoring | Suricata and Zeek on soc-siem01 `lan0` | none (passive) | Everything seen on `lan0` | IDS alerts and connection, DNS, HTTP, TLS and SSH records | VALIDATED: `network-live.md` |
| 7 | SIEM | `soclab-forwarder` | File `/var/log/soclab/zeek.json` | Local file | Copies Zeek's logs into one file that the manager reads | VALIDATED: Zeek-based rules fired in `network-live.md` |
| 8 | SIEM | `soclab-correlator`, every 30 seconds | File `/var/log/soclab/correlations.json` | Local file | Joins endpoint alerts with network indicators (DET-056) | VALIDATED: LIVE-N01 |
| 9 | Simulation | corp-lnx01 | 203.0.113.50 on soc-siem01 | TCP 80, 4444 and 8001 to 8040; UDP 53 | Scenarios ATK-007 and ATK-010 to ATK-013 | VALIDATED: `network-live.md` |
| 10 | Simulation | soc-siem01 | corp-lnx01 | TCP 22 | Failed and then successful SSH logons (ATK-001) | VALIDATED: LIVE-L01 in `linux-live.md` |
| 11 | Simulation | Host (live cases), over row 1 | corp-ws01 | SSH | Commands that create Windows events (LIVE-W cases) | VALIDATED: `windows-live.md` |
| 12 | Egress | Each VM | Internet, through its own NAT adapter | HTTP, HTTPS, NTP | Packages, Windows Update, time | TESTED: installations completed and clocks synchronised |
| 13 | Administration | Host browser, through an SSH tunnel over row 1 | soc-siem01 TCP 443 | HTTPS | Wazuh dashboard | TESTED: section 7.3 |

The data path from an endpoint to the analyst:

```mermaid
flowchart LR
  subgraph EP["Endpoint"]
    LOGS["Windows event channels or Linux logs"]
    AG["Wazuh agent"]
  end
  subgraph SIEM["soc-siem01"]
    REM["wazuh-remoted, TCP 1514"]
    ANA["wazuh-analysisd<br/>decoders and rules"]
    OUT["alerts.json and archives.json"]
    FB["Filebeat"]
    IDX["Wazuh indexer<br/>127.0.0.1:9200"]
    DASH["Wazuh dashboard, TCP 443"]
    SUR["Suricata on lan0<br/>eve.json"]
    ZEEK["Zeek on lan0"]
    FWDR["soclab-forwarder<br/>zeek.json"]
    COR["soclab-correlator<br/>correlations.json"]
  end
  LOGS --> AG
  AG -- "TCP 1514, encrypted" --> REM
  REM --> ANA
  SUR --> ANA
  ZEEK --> FWDR
  FWDR --> ANA
  ANA --> OUT
  OUT --> FB
  FB --> IDX
  IDX --> DASH
  OUT --> COR
  COR --> ANA
```

The manager reads `eve.json`, `zeek.json` and `correlations.json` as local JSON log files
(configured by `infrastructure/wazuh/configure-manager.sh --with-sensor`). The Windows agent
collects the Application, Security and System channels (from its own configuration) plus
Sysmon, PowerShell Operational, Microsoft Defender and Windows Firewall (from the `windows`
agent group, `infrastructure/wazuh/agent-groups/windows/agent.conf`).

### 7.3 Opening the dashboard from the host

No port forward exists for the dashboard, so reach it through an SSH tunnel over the
management forward. Run this on the host from the repository root. `<state-dir>` is the
labctl state folder that holds the lab key: `.labstate` in the repository root unless
labctl was given `--state-dir`.

```bash
ssh -i <state-dir>/id_ed25519 -o IdentitiesOnly=yes \
    -o UserKnownHostsFile=<state-dir>/known_hosts \
    -p 2205 -N -L 127.0.0.1:8443:127.0.0.1:443 socadmin@127.0.0.1
```

Then open `https://127.0.0.1:8443` in a browser on the host. The dashboard's certificate
was issued by the Wazuh installer's own certificate authority, which the browser does not
know, so it shows a warning.
Log on with the dashboard password that the Wazuh installer generated; it is kept outside
the repository. Stop the tunnel with Ctrl+C.

Tested on 2026-12-22 05:39:54 to 05:40:00 UTC: through the tunnel, `https://127.0.0.1:8443/`
answered HTTP 302 (redirect to `/app/login`), and the login page answered HTTP 200. The test
did not log on.

### 7.4 Listening services on soc-siem01

Checked on 2026-12-22 with `sudo ss -ltnup`:

| Port | Program | Listens on | Purpose |
|---|---|---|---|
| TCP 22 | sshd | All addresses | Management |
| TCP 443 | Wazuh dashboard | All addresses | Web console |
| TCP 1514 | wazuh-remoted | All addresses | Agent events |
| TCP 1515 | wazuh-authd | All addresses | Agent enrolment |
| TCP 55000 | Wazuh API | All addresses (IPv4 and IPv6) | Management API |
| TCP 9200 and 9300 | Wazuh indexer | 127.0.0.1 only | Search API and node-to-node transport |
| TCP 80 and 4444 | `sim_server.py` | 203.0.113.50 only | Simulated internet server |
| TCP 27762 | Zeek | All addresses | Opened by Zeek under zeekctl; no lab tool connects to it |
| TCP 27759 to 27761, 9991 | Zeek | 127.0.0.1 only | Opened by Zeek under zeekctl; no lab tool connects to them |
| TCP and UDP 53 | systemd-resolved | 127.0.0.53 and 127.0.0.54 | Local DNS stub resolver |

## 8. Security boundaries and known gaps

### 8.1 Boundaries

1. **Host and home network to the lab:** no inbound path. The only way in is SSH through
   port forwards bound to the host's loopback address, so other computers on the user's
   network cannot reach the VMs.
2. **Lab to the internet:** outbound connections are open through each VM's NAT adapter,
   because the VMs need updates and time. Simulation safety therefore does not come from the
   network. It comes from the scenarios themselves:
   - They target only lab addresses and 203.0.113.0/24.
   - They refuse to run on a machine without the lab marker file (`/etc/soclab-lab-host`
     on Linux, `C:\ProgramData\soclab\lab-host` on Windows).
   - They use harmless stand-ins, such as the EICAR test file instead of malware.

   **Never run real malware in this lab: the NAT adapter would give it the internet.**
3. **Inside the lab network:** there is no filtering between VMs apart from Windows Firewall
   on corp-ws01. Any lab VM can reach the dashboard (443), the Wazuh API (55000) and SSH on
   the other VMs. In a production network these would be reachable from an administration
   segment only (section 9).

What the sensor cannot see:

- Traffic on the NAT adapters (updates, the endpoints' own DNS lookups, anything sent
  straight to the internet).
- The content of encrypted traffic. For TLS, Zeek records metadata such as the server name
  and certificate, not the payload.
- Traffic between two other VMs: NOT TESTED. Every validated network case sent traffic to
  an address of soc-siem01 itself, which the sensor would see even without promiscuous mode.

The lab therefore never claims full network visibility.

### 8.2 Firewall state as built

| Host | State (checked 2026-12-22) |
|---|---|
| soc-siem01 | No host firewall: `ufw status` reports inactive and `nft list ruleset` is empty |
| corp-ws01 | Windows Firewall on for the Domain, Private and Public profiles; in effect, inbound connections are blocked unless a rule allows them, and outbound connections are allowed. Both adapters are in the Public profile. The OpenSSH rule allows TCP 22 in every profile, so SSH answers on the lab network as well as through the NAT forward |

### 8.3 Known gaps

| Gap | Risk | Planned fix | Status |
|---|---|---|---|
| No host firewall on soc-siem01 | Any lab VM can reach the dashboard, the API and SSH | `ufw`: allow TCP 1514 and 1515 from 10.10.20.0/24, TCP 22 on `mgmt0` only, TCP 443 and 55000 from an administration address only | PLANNED, NOT TESTED |
| corp-ws01's SSH server accepts password logons (OpenSSH 9.5p2 for Windows; `PasswordAuthentication` is left at its default, yes, in `C:\ProgramData\ssh\sshd_config`) | A guessed or stolen password works from any lab VM | `PasswordAuthentication no`, set by labctl's first-logon script, so that only the lab key works, as on the Linux VMs | PLANNED, NOT TESTED |
| corp-ws01's SSH rule applies to every address | SSH is reachable from the lab network, not only through the management forward | Limit the rule's remote address to the NAT gateway (10.0.2.2), where the forward arrives | PLANNED, NOT TESTED |
| Sensor view of traffic between two other VMs never tested | Lateral movement between endpoints might be invisible | A live case: a connection from corp-ws01 to corp-lnx01, then look for it in Zeek's connection records | PLANNED |
| No lab DNS server | No resolver logs; the endpoints' DNS lookups bypass the sensor | corp-dc01 with DNS query logging (profiles A and C) | PLANNED |
| No domain controller | Kerberos and other domain detections are checked with synthetic events only | corp-dc01, which needs a Windows Server installation image | PLANNED |

## 9. Profile C: segmented network (PLANNED)

**Nothing in this section has been built or tested.** It is the target design for the
expanded profile, and it follows the same address and naming rules as sections 4 and 5.

### 9.1 Segments

| Segment | VirtualBox internal network | Subnet | Members |
|---|---|---|---|
| SEC: security | `soclab-sec` | 10.10.10.0/24 | soc-siem01 .10 (SIEM), soc-sensor01 .11 (network sensor), soc-ana01 .20 (analyst and detection-engineering workstation) |
| SRV: servers | `soclab-srv` | 10.10.20.0/24 | corp-dc01 .10, corp-lnx01 .20 |
| WKS: workstations | `soclab-wks` | 10.10.30.0/24 | corp-adm01 .10; corp-ws01 and other employee workstations .100 to .199 (DHCP) |
| SIM: simulated outside world | `soclab-sim` | 10.10.40.0/24, plus 203.0.113.0/24 routed to it | sim-inet01 .10, which also answers as 203.0.113.50 |

The firewall, `corp-fw01`, has address .1 in every segment and is each segment's default
gateway. The design names OPNsense for it; OPNsense has not been installed or tested here.
The new zone `sim` marks systems that stand in for the outside world. corp-dc01 and
corp-lnx01 keep their profile B addresses. soc-siem01, corp-adm01 and corp-ws01 move to new
segments, so every agent's manager address changes to 10.10.10.10. `assets.yml` holds the
profile B addresses, so profile C needs its own asset file.

```mermaid
flowchart TB
  NET(("Internet<br/>through the firewall's NAT adapter only"))
  FW["corp-fw01<br/>.1 in every segment<br/>default deny between segments"]
  subgraph SEC["SEC 10.10.10.0/24"]
    SIEMC["soc-siem01 .10"]
    SENS["soc-sensor01 .11"]
    ANAC["soc-ana01 .20"]
  end
  subgraph SRV["SRV 10.10.20.0/24"]
    DC["corp-dc01 .10"]
    LNXC["corp-lnx01 .20"]
  end
  subgraph WKS["WKS 10.10.30.0/24"]
    ADM["corp-adm01 .10"]
    WSC["corp-ws01 .100 to .199"]
  end
  subgraph SIM["SIM 10.10.40.0/24 and 203.0.113.0/24"]
    INET["sim-inet01 .10<br/>203.0.113.50"]
  end
  FW --- NET
  FW --- SIEMC
  FW --- DC
  FW --- ADM
  FW --- INET
  LNXC -. "captured" .-> SENS
  WSC -. "captured" .-> SENS
  INET -. "captured" .-> SENS
```

The sensor gets one address in SEC for management and one capture adapter (promiscuous, no
IP address) on each of SRV, WKS and SIM. The sensor then sees traffic inside those
segments, such as lateral movement, and all traffic to the simulated internet. The firewall
needs five adapters (four segments and one NAT adapter) and the sensor four.
VirtualBox 7.1.4 allows up to 8 adapters per VM with the PIIX3 chipset and 36 with ICH9
(`VBoxManage list systemproperties`).

### 9.2 Firewall policy

The firewall is stateful: replies to an allowed connection pass automatically. Everything
not listed is denied and logged.

| # | From | To | Service | Purpose |
|---|---|---|---|---|
| F1 | SRV, WKS | soc-siem01 10.10.10.10 | TCP 1514, 1515 | Agent telemetry and enrolment |
| F2 | corp-adm01 | SRV, WKS | TCP 22 (SSH), 3389 (RDP), 5985 and 5986 (WinRM) | Administration comes only from the administrator workstation |
| F3 | SRV, WKS | corp-dc01 | TCP and UDP 53, 88, 389 and 464; TCP 135, 445 and 3268; TCP 49152 to 65535 (RPC); UDP 123 | Active Directory clients: DNS, Kerberos, LDAP (UDP 389 is how clients locate a DC), password changes, RPC, SMB, global catalogue, time |
| F4 | WKS | corp-dc01 | DHCP, relayed by the firewall | Address leases for workstations |
| F5 | SRV, WKS | SIM (10.10.40.0/24 and 203.0.113.0/24) | Any, logged | The simulated internet for the scenarios |
| F6 | All segments | Internet | TCP 80 and 443; UDP 123 | Updates and time |
| F7 | SIM | SEC, SRV, WKS | Nothing | The simulated outside world never opens connections inward |
| F8 | Any | Any | Nothing (deny and log) | Default |

Traffic inside one segment does not pass the firewall. Within SEC, for example from
soc-ana01 to the dashboard, a host firewall on soc-siem01 has to do the filtering (section
8.3). Microsoft's "Service overview and network port requirements for Windows" lists the
full set of ports that Active Directory uses.

### 9.3 DNS, DHCP and time in profile C

- corp-dc01 runs DNS for `corp.soclab.internal` and forwards other names to the firewall's
  resolver. Query logging on the DC gives DNS telemetry that does not depend on the sensor.
- corp-dc01 serves DHCP for WKS (.100 to .199) through a DHCP relay on the firewall. Servers
  and SEC keep static addresses.
- corp-dc01 is the domain's time source; it takes its own time from the internet through
  the firewall.

### 9.4 Open design question: management access

In profiles A and B, labctl reaches each VM through that VM's own NAT adapter. In profile C,
a NAT adapter on every VM would give each one an internet path around the firewall. The
preferred design keeps a NAT adapter only on the firewall and forwards the same host ports
(2205, 2220, 22101 and so on) through it to each VM. This needs changes to labctl and is
**NOT IMPLEMENTED**.
