# Data flow

How an event on a lab machine becomes an alert an analyst can search. Everything here is
as built and configured by the scripts named; the network layout is in
[network-architecture.md](network-architecture.md) and the machines in
[deployment-architecture.md](deployment-architecture.md).

## 1. Overview

```mermaid
flowchart LR
  subgraph WS["corp-ws01 (Windows 11)"]
    WEV["Event logs: Security, System, Application,<br/>Sysmon, PowerShell, Defender, Firewall"]
    WAG["Wazuh agent"]
    WEV --> WAG
  end
  subgraph LNX["corp-lnx01 (Ubuntu)"]
    LEV["journald (sshd, sudo, account tools)<br/>auditd audit.log<br/>file integrity monitoring"]
    LAG["Wazuh agent"]
    LEV --> LAG
  end
  subgraph SIEM["soc-siem01"]
    SUR["Suricata on lan0<br/>eve.json"]
    ZEEK["Zeek on lan0<br/>conn, dns, http, ssl, ssh, notice"]
    FWD["soclab-forwarder<br/>zeek.json"]
    MGR["Wazuh manager<br/>decoders and rules"]
    COR["soclab correlator<br/>every 30 s"]
    AJ["alerts.json"]
    AR["archives.json<br/>(every event)"]
    FB["Filebeat"]
    IDX["Wazuh indexer<br/>wazuh-alerts-4.x-*<br/>wazuh-archives-4.x-*"]
    DASH["Wazuh dashboard"]
    ZEEK --> FWD --> MGR
    SUR --> MGR
    MGR --> AJ
    MGR --> AR
    AJ --> COR -- "correlations.json" --> MGR
    AJ --> FB
    AR --> FB
    FB --> IDX --> DASH
  end
  WAG -- "TCP 1514" --> MGR
  LAG -- "TCP 1514" --> MGR
  LAN(("lab network traffic")) -. "promiscuous capture" .-> SUR
  LAN -. "promiscuous capture" .-> ZEEK
```

## 2. Sources

| Source | Machine | What is collected | Configured by |
|---|---|---|---|
| Windows event logs | corp-ws01 | Security, System and Application (agent default); Sysmon/Operational, PowerShell/Operational, Windows Defender/Operational and Windows Firewall | `infrastructure/wazuh/agent-groups/windows/agent.conf` |
| Sysmon | corp-ws01 | Process creation, network connections, file and registry changes, DNS queries and more, as selected by the lab configuration | `infrastructure/sysmon/sysmonconfig-soclab.xml`, `scripts/powershell/Install-Sysmon.ps1` |
| Windows audit policy | corp-ws01 | The audit subcategories and PowerShell logging the detections need | `scripts/powershell/Set-LabLogging.ps1` |
| journald | corp-lnx01 | sshd, sudo and account tool messages (read by the 4.14 agent by default) | agent default |
| auditd | corp-lnx01 | Commands run by login sessions, and changes to watched files: account databases, sudoers, sshd, cron, systemd units, the audit and Wazuh agent configuration | `infrastructure/linux/audit/50-soclab.rules` |
| File integrity monitoring | corp-lnx01 | Real-time changes in `/root/.ssh`, `authorized_keys` under `/home`, `/etc/cron.d`, `/etc/systemd/system`, `/tmp`, `/var/tmp`, `/dev/shm` | `infrastructure/wazuh/agent-groups/linux/agent.conf` |
| Suricata | soc-siem01 (sensor) | Alerts and protocol records from traffic on `lan0`, with a community ID per flow | `infrastructure/suricata/install-suricata.sh`, `soclab.rules` |
| Zeek | soc-siem01 (sensor) | One JSON log per protocol (conn, dns, http, ssl, ssh, notice), with a community ID | `infrastructure/zeek/soclab.zeek`, `install-zeek.sh` |

## 3. Transport

- **Agents to manager:** the Wazuh agents send events to the manager on TCP 1514 over the
  lab network; they enrolled on TCP 1515. The agents belong to the groups `windows` and
  `linux`, whose configuration the manager pushes to them.
- **Sensor to manager:** Suricata writes `/var/log/suricata/eve.json`, which the manager
  reads directly. Zeek rotates its logs, so the `soclab-forwarder` service
  (`python3 -m soclab forward`) follows them and appends every record to
  `/var/log/soclab/zeek.json`, which the manager reads. Both are `localfile` inputs with
  `log_format` `json`, added by `infrastructure/wazuh/configure-manager.sh --with-sensor`.
- **Correlator to manager:** the `soclab-correlator.timer` runs
  `python3 -m soclab correlate` every 30 seconds. It reads new alerts from `alerts.json`,
  pairs an endpoint detection with a network indicator from the same host within 600
  seconds, and writes `/var/log/soclab/correlations.json`, which the manager reads; rule
  101100 (DET-056) turns each record into an alert.

## 4. Analysis

The manager decodes each event (for example `windows_eventchannel`, `sshd`, `auditd`,
`json`) and runs it through Wazuh's built-in rules and the lab's rules in
`detections/wazuh/`. Each event produces at most one alert, for the deepest rule that
matches; the lab's rules are children of the built-in ones. Correlation rules (frequency
and "after" rules) remember earlier matches for a set time, for example six SSH failures
from one address within 120 seconds.

The manager writes:

- `/var/ossec/logs/alerts/alerts.json`: every alert;
- `/var/ossec/logs/archives/archives.json`: every event, alert or not. The lab turns this
  on (`logall_json`) because threat hunting needs events that raised no alert.

## 5. Storage and search

Filebeat on soc-siem01 ships both files to the Wazuh indexer (OpenSearch), into daily
indices `wazuh-alerts-4.x-YYYY.MM.DD` and `wazuh-archives-4.x-YYYY.MM.DD`. Analysts search
them in the Wazuh dashboard or, as the lab's tools do, through
`scripts/bash/indexer-search.sh` on the SIEM VM. The playbook searches
(`playbooks/queries/`) and hunts (`threat-hunting/queries/`) are such searches.

How long data is kept, and how fast it grows, is in sections 9 and 10 of
[deployment-architecture.md](deployment-architecture.md). Index retention policies are
not configured yet (PLANNED).

## 6. Times and time zones

Every machine runs on UTC with time synchronisation (`Set-LabTime.ps1` on Windows,
systemd-timesyncd on Linux). Alerts carry the manager's receive time (`timestamp`); the
original event time is in the event itself (for example `data.win.system.systemTime`).
In the live tests the gap between the two was about one second.

## 7. What is not collected

The known telemetry gaps (no domain controller, no email or proxy logs, no cloud data,
no TLS decryption, service processes on Linux not audited, and others) are listed in
`detections/mappings/coverage-gaps.yml` and in
`reports/coverage-reports/attack-coverage.md`.
