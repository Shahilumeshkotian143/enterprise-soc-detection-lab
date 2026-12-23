# Architecture

How the lab is built: its machines, network, data flow and dependencies. Every statement
describes the lab as built unless it is marked PLANNED.

| Document | What it covers |
|---|---|
| [deployment-architecture.md](deployment-architecture.md) | The machines, the three deployment profiles (A minimum, B standard, C expanded and PLANNED), host requirements, build order, measured resource use, storage growth, start-up and shut-down, troubleshooting |
| [network-architecture.md](network-architecture.md) | Topology, addresses, names, DNS and time, the traffic matrix, security boundaries and known gaps, the planned segmented network |
| [data-flow.md](data-flow.md) | How an event on a lab machine becomes a searchable alert: sources, transport, analysis, storage |
| [infrastructure-dependencies.md](infrastructure-dependencies.md) | Software versions tested, and what stops working when a part is missing |
| [network-topology.mmd](network-topology.mmd) | The as-built topology as a Mermaid diagram (the same as in network-architecture.md) |
| [assets.yml](assets.yml) | The asset inventory: host names, addresses, roles, criticality and owners. The single source for these values; the `soclab` toolkit reads it |

## The lab in one paragraph

Three VirtualBox VMs on one host share an isolated internal network, 10.10.20.0/24:
`soc-siem01` (Ubuntu, Wazuh 4.14.11 all-in-one plus the Suricata and Zeek network sensor),
`corp-lnx01` (Ubuntu endpoint with the Wazuh agent and auditd) and `corp-ws01` (Windows 11
endpoint with Sysmon and the Wazuh agent). Each VM also has a NAT adapter, reachable only
from the host through SSH port forwards, for management and updates. A domain controller
`corp-dc01` and a segmented network (profile C) are PLANNED.

```mermaid
flowchart LR
  WS["corp-ws01<br/>Windows 11, Sysmon, Wazuh agent"] -- "events, TCP 1514" --> SIEM
  LNX["corp-lnx01<br/>Ubuntu, auditd, Wazuh agent"] -- "events, TCP 1514" --> SIEM
  SIEM["soc-siem01<br/>Wazuh manager, indexer, dashboard<br/>Suricata, Zeek"]
  LNX -. "lab traffic seen by the sensor" .- SIEM
  WS -. "lab traffic seen by the sensor" .- SIEM
  ANALYST["Analyst on the host<br/>dashboard, searches, tests"] -- "SSH port forward<br/>(dashboard through an SSH tunnel)" --> SIEM
```

Diagrams are Mermaid source in the Markdown files; GitHub renders them. There are no image
files in this repository.
