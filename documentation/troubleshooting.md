# Troubleshooting

Problems met while building and running this lab, what caused them and how they were
fixed. The VM build problems are described in more detail in
[deployment-architecture.md](../architecture/deployment-architecture.md) section 13.

**First rule: look before you change anything.** For a VM that seems stuck, take a
screenshot (`VBoxManage controlvm <vm> screenshotpng shot.png`), read its state
(`VBoxManage showvminfo <vm> --machinereadable | grep VMState`), and check whether its disk
is still being written. More than once that showed within minutes that the cause was not
the obvious one.

## 1. Building the VMs

| Symptom | Cause | Fix |
|---|---|---|
| A Linux VM from the cloud image crashes while booting | The image's LsiLogic SCSI disk controller | `labctl create` moves the disk to a SATA controller (soc-siem01 was created before this fix and still uses LsiLogic) |
| Windows build: no SSH and no `C:\soclab-bootstrap.log` | The first-logon command was misread by `cmd.exe` | `labctl` passes it as an encoded PowerShell command |
| Windows build: "No bootable option or device was found" soon after power-on | Windows Setup partitioned the disk and then quit; the key presses meant for "Press any key to boot from CD" most likely pressed Setup's Cancel button | `labctl` presses Tab instead, checks that Setup is writing the disk, and resets the VM if not |
| SSH to Windows never connects although `sshd` runs | The OpenSSH firewall rule allowed only the Private profile; the lab adapters are Public | The rule covers every profile |
| `labctl stop` does not shut Windows down | The power button was set to Sleep | Set to Shut down by `labctl`'s first-logon script |
| The Windows clock drifts by tens of seconds, or jumps by hours | The Guest Additions pulled Windows to VirtualBox's lagging clock; the hardware clock ran in local time | `Set-LabTime.ps1` lets Windows Time (NTP) own the clock; `labctl` sets the hardware clock to UTC |

## 2. Telemetry and alerts

| Symptom | Cause | Fix |
|---|---|---|
| An agent shows "Disconnected" | The VM is stopped or saved, its lab address is wrong, or TCP 1514 to 10.10.20.5 is blocked | Start or resume the VM; check `Get-LabHealth.ps1` (Windows) or `ip addr` and `wazuh-control status` (Linux) |
| "Agent disconnected" alerts for corp-lnx01 | The VM is in saved state | Expected while it is saved |
| Events from a resumed Linux VM have an old time | Saved state stops the guest clock | `sudo systemctl restart systemd-timesyncd` after resuming |
| The first lines of a new Zeek log never reach Wazuh | Wazuh reads a file that appeared after it started from the end | The `soclab-forwarder` service copies Zeek logs into a file that always exists; never add Zeek's own logs as Wazuh inputs |
| Linux authentication events arrive twice | `auth.log` added as an input although the agent already reads journald | Do not add `auth.log` |
| Windows file-share events 5145 and 5156 never arrive | The Windows agent's default filter drops them | DET-033 uses event 5140 instead |
| A Windows rule matches in testing but not on real events | Windows values are stored JSON-escaped: backslashes doubled, quotes as `\"`, XML entities not decoded, and event data field names start with a lower-case letter | Write patterns for the stored form (for example `\\+` for a path separator); check a real sample alert |
| An expected alert is missing but a different one fired for the same event | Wazuh raises one alert per event, for the deepest matching rule | Expect the child rule, or test the parent with an event the child does not match |
| A lab rule silently stops working after a change to `ossec.conf` | A second `<ruleset>` block replaces the stock list entries (warning 7616) | Keep one `<ruleset>` block |
| A frequency rule never fires | `frequency` fires on the Nth matching event; `ignore` applies per rule, not per user or address | Read the rule's `frequency`, `timeframe` and `ignore`; send enough events |

## 3. Searching

| Symptom | Cause | Fix |
|---|---|---|
| A search returns nothing right after soc-siem01 starts | Some index shards are still starting; the indexer answers without an error | Wait a minute. The lab's search tools report such a response as incomplete ("only N of M shards answered") |
| A Windows value is not found | The stored value has doubled backslashes; term and wildcard queries are case-sensitive | Use `case_insensitive: true` and wildcards without backslashes, for example `*powershell.exe` |
| Events that raised no alert are missing | They are only in the archives index | Search `wazuh-archives-4.x-*`, not `wazuh-alerts-4.x-*` |

## 4. Tests

| Symptom | Cause | Fix |
|---|---|---|
| Every Linux live case raises DET-040 | Scenario scripts were staged in `/tmp` | The validator copies them to `~/soclab-sim` |
| A benign case passes although its activity failed | The case ignored the exit status | Benign steps keep their exit status, so a failed activity fails the case |
| Discovery alerts at every Linux login (before the fix) | Ubuntu's login banner scripts run `id`, `uname` and `who` | Rule 100822 excludes them from DET-041 (benign case LIVE-L90 is the regression test); they still appear in raw events |
| The replay leaves root-owned `__pycache__` folders | Python writes bytecode as root | Run it with `sudo PYTHONDONTWRITEBYTECODE=1` |
| Git Bash turns `/tmp/...` into a Windows path | Git Bash path conversion | `export MSYS_NO_PATHCONV=1` |
| A unit test says generated files are out of date | A definition, rule or result changed and the generated files were not rebuilt | Run `soclab catalog`, `coverage`, `validation`, `hunts` and `scenarios` |

## 5. The host

| Symptom | Cause | Fix |
|---|---|---|
| All VMs are off after the host restarted | VirtualBox VMs stop with the host | Start soc-siem01 first and wait until the indexer answers; resume corp-lnx01 from saved state; start corp-ws01 only when needed. soc-siem01 recovered cleanly from a hard power-off on 2026-12-22 (file system journal replayed, all services active) |
| The host runs out of memory | Three VMs need about 14 GiB together | Keep corp-lnx01 in saved state when not needed |
