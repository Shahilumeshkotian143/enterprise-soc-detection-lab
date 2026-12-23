# Sigma rule validation against recorded test events

Run 2026-12-22T14:36:21Z with soclab 1.0.0; Sigma files sha256 `c762bdafba37a3cd...`. Method: each converted Sigma query (soclab sigma) searched the archives index on the manager, restricted to the events of each recorded test case

**96 of 96 case verdicts passed**, 0 failed, 1 not applicable. Sigma rules judged: 49 of 49; rules with a failed verdict: 0.

Windows rules were checked against synthetic events (logic only, like the Windows replay itself); Linux and Zeek rules against real activity.

## Data used

| Set | Source | Window (UTC) | Each case's events |
|---|---|---|---|
| windows-replay | windows-replay.json (synthetic events) | 2026-12-22T14:05:50.987Z to 2026-12-22T14:13:08.000Z | the case's own computer names within the run's window |
| linux-live | linux-live.json (real auditd and file integrity events, corp-lnx01) | 2026-12-22T14:22:09.898Z to 2026-12-22T14:27:50.885Z | from the start of measuring to the end of the case |
| network-live | network-live.json (real Zeek events) | 2026-12-22T14:30:05.285Z to 2026-12-22T14:35:15.791Z | from the start of measuring to the end of the case |

## Per Sigma rule

Counted where the rule's log source had events in the case. A positive case the rule did not match can still pass through a sibling rule of the same detection; a negative case it matched is always a failed verdict.

| Rule | Detection | Product | Positive cases | Matched | Negative cases | Matched (false positives) |
|---|---|---|---|---|---|---|
| det-001-user-folder-execution.yml | DET-001 | windows | 1 | 1 | 1 | 0 |
| det-002-internet-download-motw.yml | DET-002 | windows | 1 | 1 | 1 | 0 |
| det-003-office-child-process.yml | DET-003 | windows | 1 | 1 | 1 | 0 |
| det-005-encoded-powershell.yml | DET-005 | windows | 2 | 2 | 1 | 0 |
| det-006-powershell-download-cradle.yml | DET-006 | windows | 1 | 1 | 1 | 0 |
| det-007-script-host-user-path.yml | DET-007 | windows | 1 | 1 | 1 | 0 |
| det-008a-certutil-download-decode.yml | DET-008 | windows | 2 | 1 | 1 | 0 |
| det-008b-bitsadmin-transfer.yml | DET-008 | windows | 2 | 1 | 1 | 0 |
| det-009a-regsvr32-remote-script.yml | DET-009 | windows | 2 | 1 | 1 | 0 |
| det-009b-rundll32-user-path.yml | DET-009 | windows | 2 | 1 | 1 | 0 |
| det-010-web-server-child.yml | DET-010 | windows | 1 | 1 | 1 | 0 |
| det-011a-scheduled-task-suspicious.yml | DET-011 | windows | 2 | 2 | 2 | 0 |
| det-011b-schtasks-create.yml | DET-011 | windows | 1 | 1 | 0 | 0 |
| det-012-run-key-persistence.yml | DET-012 | windows | 2 | 2 | 1 | 0 |
| det-013-startup-folder-file.yml | DET-013 | windows | 1 | 1 | 1 | 0 |
| det-014-service-suspicious-path.yml | DET-014 | windows | 1 | 1 | 1 | 0 |
| det-015-wmi-subscription.yml | DET-015 | windows | 1 | 1 | 1 | 0 |
| det-016-privileged-group-member.yml | DET-016 | windows | 3 | 3 | 2 | 0 |
| det-017-account-created.yml | DET-017 | windows | 2 | 2 | 1 | 0 |
| det-019-privileges-non-admin.yml | DET-019 | windows | 1 | 1 | 2 | 0 |
| det-020-security-log-cleared.yml | DET-020 | windows | 1 | 1 | 1 | 0 |
| det-021a-audit-policy-changed.yml | DET-021 | windows | 1 | 1 | 0 | 0 |
| det-021b-audit-tamper-command.yml | DET-021 | windows | 1 | 1 | 1 | 0 |
| det-022a-defender-disabled.yml | DET-022 | windows | 2 | 1 | 1 | 0 |
| det-022b-defender-exclusion.yml | DET-022 | windows | 2 | 1 | 1 | 0 |
| det-022c-mppreference-command.yml | DET-022 | windows | 1 | 1 | 0 | 0 |
| det-023-firewall-disabled.yml | DET-023 | windows | 1 | 1 | 1 | 0 |
| det-024a-sysmon-stopped.yml | DET-024 | windows | 2 | 1 | 1 | 0 |
| det-024b-sysmon-config-changed.yml | DET-024 | windows | 2 | 1 | 1 | 0 |
| det-025-lsass-access.yml | DET-025 | windows | 1 | 1 | 1 | 0 |
| det-026-credential-dump-command.yml | DET-026 | windows | 2 | 2 | 1 | 0 |
| det-029-kerberoast-rc4.yml | DET-029 | windows | 1 | 1 | 1 | 0 |
| det-030-ad-recon-command.yml | DET-030 | windows | 2 | 2 | 1 | 0 |
| det-033-admin-share-access.yml | DET-033 | windows | 1 | 1 | 1 | 0 |
| det-034-psexec-service.yml | DET-034 | windows | 1 | 1 | 1 | 0 |
| det-035-winrm-child.yml | DET-035 | windows | 1 | 1 | 1 | 0 |
| det-036-wmi-child.yml | DET-036 | windows | 1 | 1 | 1 | 0 |
| det-037-rdp-non-admin-workstation.yml | DET-037 | windows | 2 | 2 | 1 | 0 |
| det-040-world-writable-execution.yml | DET-040 | linux | 1 | 1 | 1 | 0 |
| det-043a-persistence-file-change.yml | DET-043 | linux | 2 | 1 | 1 | 0 |
| det-043b-ssh-authorized-keys.yml | DET-043 | linux | 2 | 1 | 1 | 0 |
| det-045a-auditctl-disable.yml | DET-045 | linux | 1 | 1 | 1 | 0 |
| det-045b-logging-service-stopped.yml | DET-045 | linux | 1 | 1 | 1 | 0 |
| det-045c-log-deleted.yml | DET-045 | linux | 1 | 1 | 1 | 0 |
| det-048a-dns-indicator-windows.yml | DET-048 | windows | 1 | 1 | 0 | 0 |
| det-048b-dns-indicator-zeek.yml | DET-048 | zeek | 1 | 1 | 0 | 0 |
| det-050a-attack-tool-port-windows.yml | DET-050 | windows | 1 | 1 | 1 | 0 |
| det-050b-attack-tool-port-zeek.yml | DET-050 | zeek | 1 | 1 | 1 | 0 |
| det-053-password-protected-archive.yml | DET-053 | windows | 1 | 1 | 1 | 0 |

## Failed verdicts

None.

## Matches in cases of other detections (information, not judged)

"Native rule fired" says whether one of that detection's own Wazuh rules fired in the case. "no" needs a look: the Sigma rule may be broader than the native rule, or the native rule was masked, because Wazuh reports one rule per event (a child rule or a higher-level rule on the same event replaces it).

| Case | Rule | Events in log source | Matched | Native rule fired |
|---|---|---|---|---|
| DET-018-P | det-016-privileged-group-member.yml | 2 | 1 | no |
| DET-018-P | det-017-account-created.yml | 2 | 1 | yes |
| DET-018-N | det-016-privileged-group-member.yml | 2 | 1 | yes |
| DET-018-N | det-017-account-created.yml | 2 | 1 | yes |
| DET-054-P | det-005-encoded-powershell.yml | 1 | 1 | yes |
| DET-054-N | det-005-encoded-powershell.yml | 1 | 1 | yes |
| DET-055-P | det-011a-scheduled-task-suspicious.yml | 1 | 1 | yes |
| DET-055-N2 | det-011a-scheduled-task-suspicious.yml | 1 | 1 | yes |

## Every verdict

| Case | Set | Detection | Kind | Verdict | Rules (events / matched) |
|---|---|---|---|---|---|
| DET-001-P | windows-replay | DET-001 | positive | PASS | det-001-user-folder-execution.yml 1/1 |
| DET-001-N | windows-replay | DET-001 | negative | PASS | det-001-user-folder-execution.yml 1/0 |
| DET-002-P | windows-replay | DET-002 | positive | PASS | det-002-internet-download-motw.yml 1/1 |
| DET-002-N | windows-replay | DET-002 | negative | PASS | det-002-internet-download-motw.yml 1/0 |
| DET-003-P | windows-replay | DET-003 | positive | PASS | det-003-office-child-process.yml 1/1 |
| DET-003-N | windows-replay | DET-003 | negative | PASS | det-003-office-child-process.yml 1/0 |
| DET-005-P | windows-replay | DET-005 | positive | PASS | det-005-encoded-powershell.yml 1/1 |
| DET-005-N | windows-replay | DET-005 | negative | PASS | det-005-encoded-powershell.yml 1/0 |
| DET-005-P2 | windows-replay | DET-005 | positive | PASS | det-005-encoded-powershell.yml 1/1 |
| DET-006-P | windows-replay | DET-006 | positive | PASS | det-006-powershell-download-cradle.yml 1/1 |
| DET-006-N | windows-replay | DET-006 | negative | PASS | det-006-powershell-download-cradle.yml 1/0 |
| DET-007-P | windows-replay | DET-007 | positive | PASS | det-007-script-host-user-path.yml 1/1 |
| DET-007-N | windows-replay | DET-007 | negative | PASS | det-007-script-host-user-path.yml 1/0 |
| DET-008-P | windows-replay | DET-008 | positive | PASS | det-008a-certutil-download-decode.yml 1/1; det-008b-bitsadmin-transfer.yml 1/0 |
| DET-008-P2 | windows-replay | DET-008 | positive | PASS | det-008a-certutil-download-decode.yml 1/0; det-008b-bitsadmin-transfer.yml 1/1 |
| DET-008-N | windows-replay | DET-008 | negative | PASS | det-008a-certutil-download-decode.yml 1/0; det-008b-bitsadmin-transfer.yml 1/0 |
| DET-009-P | windows-replay | DET-009 | positive | PASS | det-009a-regsvr32-remote-script.yml 1/1; det-009b-rundll32-user-path.yml 1/0 |
| DET-009-P2 | windows-replay | DET-009 | positive | PASS | det-009a-regsvr32-remote-script.yml 1/0; det-009b-rundll32-user-path.yml 1/1 |
| DET-009-N | windows-replay | DET-009 | negative | PASS | det-009a-regsvr32-remote-script.yml 2/0; det-009b-rundll32-user-path.yml 2/0 |
| DET-010-P | windows-replay | DET-010 | positive | PASS | det-010-web-server-child.yml 1/1 |
| DET-010-N | windows-replay | DET-010 | negative | PASS | det-010-web-server-child.yml 1/0 |
| DET-011-P | windows-replay | DET-011 | positive | PASS | det-011a-scheduled-task-suspicious.yml 1/1; det-011b-schtasks-create.yml 0/0 |
| DET-011-P3 | windows-replay | DET-011 | positive | PASS | det-011a-scheduled-task-suspicious.yml 1/1; det-011b-schtasks-create.yml 0/0 |
| DET-011-P2 | windows-replay | DET-011 | positive | PASS | det-011a-scheduled-task-suspicious.yml 0/0; det-011b-schtasks-create.yml 1/1 |
| DET-011-N | windows-replay | DET-011 | negative | PASS | det-011a-scheduled-task-suspicious.yml 1/0; det-011b-schtasks-create.yml 0/0 |
| DET-011-N2 | windows-replay | DET-011 | negative | PASS | det-011a-scheduled-task-suspicious.yml 1/0; det-011b-schtasks-create.yml 0/0 |
| DET-012-P | windows-replay | DET-012 | positive | PASS | det-012-run-key-persistence.yml 1/1 |
| DET-012-N | windows-replay | DET-012 | negative | PASS | det-012-run-key-persistence.yml 1/0 |
| DET-012-P2 | windows-replay | DET-012 | positive | PASS | det-012-run-key-persistence.yml 1/1 |
| DET-013-P | windows-replay | DET-013 | positive | PASS | det-013-startup-folder-file.yml 1/1 |
| DET-013-N | windows-replay | DET-013 | negative | PASS | det-013-startup-folder-file.yml 1/0 |
| DET-014-P | windows-replay | DET-014 | positive | PASS | det-014-service-suspicious-path.yml 1/1 |
| DET-014-N | windows-replay | DET-014 | negative | PASS | det-014-service-suspicious-path.yml 1/0 |
| DET-015-P | windows-replay | DET-015 | positive | PASS | det-015-wmi-subscription.yml 1/1 |
| DET-015-N | windows-replay | DET-015 | negative | PASS | det-015-wmi-subscription.yml 1/0 |
| DET-016-P | windows-replay | DET-016 | positive | PASS | det-016-privileged-group-member.yml 1/1 |
| DET-016-P2 | windows-replay | DET-016 | positive | PASS | det-016-privileged-group-member.yml 1/1 |
| DET-016-P3 | windows-replay | DET-016 | positive | PASS | det-016-privileged-group-member.yml 1/1 |
| DET-016-N | windows-replay | DET-016 | negative | PASS | det-016-privileged-group-member.yml 1/0 |
| DET-016-N2 | windows-replay | DET-016 | negative | PASS | det-016-privileged-group-member.yml 1/0 |
| DET-017-P | windows-replay | DET-017 | positive | PASS | det-017-account-created.yml 1/1 |
| DET-017-P2 | windows-replay | DET-017 | positive | PASS | det-017-account-created.yml 1/1 |
| DET-017-N | windows-replay | DET-017 | negative | PASS | det-017-account-created.yml 1/0 |
| DET-019-P | windows-replay | DET-019 | positive | PASS | det-019-privileges-non-admin.yml 1/1 |
| DET-019-N | windows-replay | DET-019 | negative | PASS | det-019-privileges-non-admin.yml 1/0 |
| DET-019-N2 | windows-replay | DET-019 | negative | PASS | det-019-privileges-non-admin.yml 1/0 |
| DET-020-P | windows-replay | DET-020 | positive | PASS | det-020-security-log-cleared.yml 1/1 |
| DET-020-N | windows-replay | DET-020 | negative | PASS | det-020-security-log-cleared.yml 1/0 |
| DET-021-P | windows-replay | DET-021 | positive | PASS | det-021a-audit-policy-changed.yml 1/1; det-021b-audit-tamper-command.yml 0/0 |
| DET-021-P2 | windows-replay | DET-021 | positive | PASS | det-021a-audit-policy-changed.yml 0/0; det-021b-audit-tamper-command.yml 1/1 |
| DET-021-N | windows-replay | DET-021 | negative | PASS | det-021a-audit-policy-changed.yml 0/0; det-021b-audit-tamper-command.yml 1/0 |
| DET-022-P | windows-replay | DET-022 | positive | PASS | det-022a-defender-disabled.yml 1/1; det-022b-defender-exclusion.yml 1/0; det-022c-mppreference-command.yml 0/0 |
| DET-022-P2 | windows-replay | DET-022 | positive | PASS | det-022a-defender-disabled.yml 1/0; det-022b-defender-exclusion.yml 1/1; det-022c-mppreference-command.yml 0/0 |
| DET-022-P3 | windows-replay | DET-022 | positive | PASS | det-022a-defender-disabled.yml 0/0; det-022b-defender-exclusion.yml 0/0; det-022c-mppreference-command.yml 1/1 |
| DET-022-N | windows-replay | DET-022 | negative | PASS | det-022a-defender-disabled.yml 1/0; det-022b-defender-exclusion.yml 1/0; det-022c-mppreference-command.yml 0/0 |
| DET-023-P | windows-replay | DET-023 | positive | PASS | det-023-firewall-disabled.yml 1/1 |
| DET-023-N | windows-replay | DET-023 | negative | PASS | det-023-firewall-disabled.yml 1/0 |
| DET-024-P | windows-replay | DET-024 | positive | PASS | det-024a-sysmon-stopped.yml 1/1; det-024b-sysmon-config-changed.yml 1/0 |
| DET-024-P2 | windows-replay | DET-024 | positive | PASS | det-024a-sysmon-stopped.yml 1/0; det-024b-sysmon-config-changed.yml 1/1 |
| DET-024-N | windows-replay | DET-024 | negative | PASS | det-024a-sysmon-stopped.yml 1/0; det-024b-sysmon-config-changed.yml 1/0 |
| DET-025-P | windows-replay | DET-025 | positive | PASS | det-025-lsass-access.yml 1/1 |
| DET-025-N | windows-replay | DET-025 | negative | PASS | det-025-lsass-access.yml 1/0 |
| DET-026-P | windows-replay | DET-026 | positive | PASS | det-026-credential-dump-command.yml 1/1 |
| DET-026-P2 | windows-replay | DET-026 | positive | PASS | det-026-credential-dump-command.yml 1/1 |
| DET-026-N | windows-replay | DET-026 | negative | PASS | det-026-credential-dump-command.yml 1/0 |
| DET-029-P | windows-replay | DET-029 | positive | PASS | det-029-kerberoast-rc4.yml 1/1 |
| DET-029-N | windows-replay | DET-029 | negative | PASS | det-029-kerberoast-rc4.yml 1/0 |
| DET-030-P | windows-replay | DET-030 | positive | PASS | det-030-ad-recon-command.yml 1/1 |
| DET-030-P2 | windows-replay | DET-030 | positive | PASS | det-030-ad-recon-command.yml 1/1 |
| DET-030-N | windows-replay | DET-030 | negative | PASS | det-030-ad-recon-command.yml 1/0 |
| DET-033-P | windows-replay | DET-033 | positive | PASS | det-033-admin-share-access.yml 1/1 |
| DET-033-N | windows-replay | DET-033 | negative | PASS | det-033-admin-share-access.yml 2/0 |
| DET-034-P | windows-replay | DET-034 | positive | PASS | det-034-psexec-service.yml 1/1 |
| DET-034-N | windows-replay | DET-034 | negative | PASS | det-034-psexec-service.yml 1/0 |
| DET-035-P | windows-replay | DET-035 | positive | PASS | det-035-winrm-child.yml 1/1 |
| DET-035-N | windows-replay | DET-035 | negative | PASS | det-035-winrm-child.yml 1/0 |
| DET-036-P | windows-replay | DET-036 | positive | PASS | det-036-wmi-child.yml 1/1 |
| DET-036-N | windows-replay | DET-036 | negative | PASS | det-036-wmi-child.yml 1/0 |
| DET-037-P | windows-replay | DET-037 | positive | PASS | det-037-rdp-non-admin-workstation.yml 1/1 |
| DET-037-P2 | windows-replay | DET-037 | positive | PASS | det-037-rdp-non-admin-workstation.yml 1/1 |
| DET-037-N | windows-replay | DET-037 | negative | PASS | det-037-rdp-non-admin-workstation.yml 1/0 |
| DET-048-P | windows-replay | DET-048 | positive | PASS | det-048a-dns-indicator-windows.yml 1/1 |
| DET-050-P | windows-replay | DET-050 | positive | PASS | det-050a-attack-tool-port-windows.yml 1/1 |
| DET-050-N | windows-replay | DET-050 | negative | PASS | det-050a-attack-tool-port-windows.yml 1/0 |
| DET-053-P | windows-replay | DET-053 | positive | PASS | det-053-password-protected-archive.yml 1/1 |
| DET-053-N | windows-replay | DET-053 | negative | PASS | det-053-password-protected-archive.yml 1/0 |
| LIVE-L90 | linux-live | DET-040 | negative | PASS | det-040-world-writable-execution.yml 433/0 |
| LIVE-L90 | linux-live | DET-043 | negative | PASS | det-043a-persistence-file-change.yml 433/0; det-043b-ssh-authorized-keys.yml 23/0 |
| LIVE-L90 | linux-live | DET-045 | negative | PASS | det-045a-auditctl-disable.yml 433/0; det-045b-logging-service-stopped.yml 433/0; det-045c-log-deleted.yml 433/0 |
| LIVE-L03 | linux-live | DET-040 | positive | PASS | det-040-world-writable-execution.yml 94/2 |
| LIVE-L05 | linux-live | DET-043 | positive | PASS | det-043a-persistence-file-change.yml 78/3; det-043b-ssh-authorized-keys.yml 2/0 |
| LIVE-L06 | linux-live | DET-043 | positive | PASS | det-043a-persistence-file-change.yml 88/0; det-043b-ssh-authorized-keys.yml 3/1 |
| LIVE-L08 | linux-live | DET-045 | positive | PASS | det-045a-auditctl-disable.yml 97/1; det-045b-logging-service-stopped.yml 97/1; det-045c-log-deleted.yml 97/1 |
| LIVE-N90 | network-live | DET-048 | negative | not applicable | det-048b-dns-indicator-zeek.yml 0/0 |
| LIVE-N90 | network-live | DET-050 | negative | PASS | det-050b-attack-tool-port-zeek.yml 1/0 |
| LIVE-N03 | network-live | DET-048 | positive | PASS | det-048b-dns-indicator-zeek.yml 2/1 |
| LIVE-N05 | network-live | DET-050 | positive | PASS | det-050b-attack-tool-port-zeek.yml 2/1 |
