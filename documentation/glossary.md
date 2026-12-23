# Glossary

Terms used in this repository, explained for readers new to security operations.

| Term | Meaning |
|---|---|
| **Agent** | A small program on an endpoint that collects logs and sends them to the SIEM. Here: the Wazuh agent on corp-lnx01 and corp-ws01 |
| **Alert** | A record the SIEM writes when an event matches a rule. Not every alert is an incident |
| **Archives** | In Wazuh, the copy of every event received, whether it raised an alert or not (`archives.json`, index `wazuh-archives-4.x-*`). Threat hunting needs it |
| **ATT&CK** | MITRE's public knowledge base of attacker behaviour, organised as tactics (the goal, such as Persistence) and techniques (the method, such as T1136.001 Create Account: Local Account). The lab uses ATT&CK v20 |
| **Atomic Red Team** | An open library of small tests, each exercising one ATT&CK technique. Mapped to the lab's scenarios; 11 of the 41 mapped tests were run on `corp-ws01`, and the other 30 are NOT RUN |
| **auditd** | The Linux audit daemon; records system calls such as program execution and file changes according to audit rules |
| **Benign test** | A test where normal, similar activity happens and the detection must stay quiet; it measures false positives |
| **CDB list** | A Wazuh lookup list (key, value) used by rules, for example the lab's list of known-bad file hashes |
| **Community ID** | A hash of a network flow's addresses, ports and protocol, computed the same way by Suricata and Zeek, so their records of one connection can be joined |
| **Correlation** | Joining several events into one finding, for example "an account was created and then added to Administrators in the same session" |
| **Decoder** | The part of Wazuh that turns a raw log line into named fields |
| **Detection** | In this lab, one idea for spotting attacker behaviour (`DET-NNN`), implemented by one or more Wazuh rules and often a Sigma rule |
| **Endpoint** | A computer users or services run on, as opposed to network equipment: here corp-lnx01 and corp-ws01 |
| **Event ID** | The number Windows gives each kind of event, for example 4720 (a user account was created) or Sysmon event 1 (process creation) |
| **False positive** | An alert for activity that is not malicious |
| **False negative** | Malicious activity that raised no alert |
| **File integrity monitoring (FIM)** | Watching files and folders for changes and recording hashes; Wazuh's "syscheck" |
| **Hunt** | A search for attacker activity that no rule alerted on, starting from a hypothesis |
| **Indexer** | The search database that stores alerts and events; here the Wazuh indexer, based on OpenSearch |
| **Indicator of compromise (IOC)** | An observable value associated with an attack: an address, domain, URL or file hash |
| **Lab marker** | The file `/etc/soclab-lab-host` (Linux) or `C:\ProgramData\soclab\lab-host` (Windows); the attack scenarios refuse to run without it |
| **Live test** | A test that performs a real action on a lab VM and checks that the expected alert arrives through the normal path |
| **Logon ID** | A number Windows gives each logon session; events with the same logon ID come from the same session |
| **Measured window** | The time during a live test in which alerts are counted |
| **NAT adapter** | A VirtualBox network adapter that lets a VM reach the internet through the host, but not be reached from outside except through port forwards |
| **Playbook** | Step-by-step instructions for handling one kind of alert: triage, investigation, containment, eradication, recovery |
| **Priority (P1 to P4)** | The lab's urgency score for an alert: rule level times asset criticality |
| **Replay** | The lab's method of feeding synthetic events into the real Wazuh manager to test rule logic |
| **Rule level** | Wazuh's severity of a rule, 0 to 15. The lab's alerting rules use levels up to 14; level 0 rules exclude known benign activity without alerting |
| **SID** | Security identifier: the number Windows uses for an account or group. `S-1-5-32-544` is the local Administrators group |
| **Sigma** | A vendor-neutral format for writing detection rules, which can be converted for many SIEMs |
| **SIEM** | Security information and event management: the system that collects, stores, searches and alerts on security logs. Here: Wazuh |
| **SOC** | Security operations centre: the team (and tools) that monitors for and responds to attacks |
| **Suricata** | A network intrusion detection system that alerts on traffic matching signatures and records protocol details |
| **Sysmon** | A free Microsoft Sysinternals tool that writes detailed Windows events about processes, network connections, files and registry changes |
| **Synthetic event** | An event built by a script rather than produced by real activity |
| **Telemetry** | The logs and events a system produces that can be used for detection |
| **True positive** | An alert for activity that really is what the rule describes. In the lab, a simulation that is correctly detected is a true positive |
| **TTP** | Tactics, techniques and procedures: how an attacker operates |
| **VALIDATED / PARTIALLY VALIDATED / NOT TESTED** | The lab's detection statuses; see [validation-methodology.md](validation-methodology.md) |
| **Wazuh** | The open-source SIEM and endpoint security platform the lab uses (manager, indexer, dashboard and agents) |
| **Zeek** | A network analyser that writes one log per protocol (connections, DNS, HTTP, TLS and more) without blocking anything |
