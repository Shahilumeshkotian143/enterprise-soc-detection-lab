# ShellCheck results

- Run (UTC): 2026-12-23T15:36:07Z
- Command: `python tests/static-analysis/run_static_analysis.py shellcheck --state-dir <labctl state dir> --results reports/validation-results/shellcheck.json --markdown reports/validation-results/shellcheck.md`
- Analyser: ShellCheck 0.9.0, on soc-siem01 (Ubuntu 24.04.5 LTS)
- Files: 23. Each copy on the VM had the same SHA-256 as the repository file.
- Findings: 0 error, 0 warning, 4 info, 0 style
- **Result: PASS** (no finding at error level)

ShellCheck levels, most severe first: error, warning, info, style. ShellCheck's default checks were used: no .shellcheckrc, so the optional checks (`shellcheck --list-optional`) did not run, and every level down to style was reported. Only error counts as a failure; warning, info and style are advice, each one listed below.

## Files

| File | SHA-256 (first 12) | error | warning | info | style |
|---|---|---|---|---|---|
| `attack-simulation/test-scenarios/atk-001-ssh-bruteforce.sh` | `20620ce0b774` | 0 | 0 | 0 | 0 |
| `attack-simulation/test-scenarios/atk-002-local-admin.sh` | `c0ee56c235c3` | 0 | 0 | 0 | 0 |
| `attack-simulation/test-scenarios/atk-003-tmp-execution.sh` | `1dccc67f610d` | 0 | 0 | 0 | 0 |
| `attack-simulation/test-scenarios/atk-004-discovery.sh` | `70e2fc3ea4c3` | 0 | 0 | 0 | 0 |
| `attack-simulation/test-scenarios/atk-005-scheduled-persistence.sh` | `c623ee15be00` | 0 | 0 | 0 | 0 |
| `attack-simulation/test-scenarios/atk-006-authorized-keys.sh` | `85be8f26877b` | 0 | 0 | 0 | 0 |
| `attack-simulation/test-scenarios/atk-007-known-bad-file.sh` | `c8c95d40840e` | 0 | 0 | 2 | 0 |
| `attack-simulation/test-scenarios/atk-008-logging-tamper.sh` | `ed709c070954` | 0 | 0 | 0 | 0 |
| `attack-simulation/test-scenarios/atk-009-sudo-refused.sh` | `1a14bf3857ec` | 0 | 0 | 0 | 0 |
| `attack-simulation/test-scenarios/atk-010-port-scan.sh` | `1b76fa827bd6` | 0 | 0 | 0 | 0 |
| `attack-simulation/test-scenarios/atk-011-suspicious-dns.sh` | `a9b4b80f6073` | 0 | 0 | 0 | 0 |
| `attack-simulation/test-scenarios/atk-012-data-upload.sh` | `70a041a1d025` | 0 | 0 | 0 | 0 |
| `attack-simulation/test-scenarios/atk-013-beacon.sh` | `34632ed272d7` | 0 | 0 | 0 | 0 |
| `attack-simulation/test-scenarios/atk-net-server.sh` | `ac285c423090` | 0 | 0 | 0 | 0 |
| `attack-simulation/test-scenarios/lib.sh` | `6ba279bf519d` | 0 | 0 | 0 | 0 |
| `infrastructure/linux/install-agent.sh` | `2a228d49a3c7` | 0 | 0 | 0 | 0 |
| `infrastructure/suricata/install-suricata.sh` | `a8e914b1fc88` | 0 | 0 | 0 | 0 |
| `infrastructure/wazuh/configure-manager.sh` | `c0bc780d7c49` | 0 | 0 | 0 | 0 |
| `infrastructure/wazuh/deploy-detections.sh` | `d91dd857696b` | 0 | 0 | 2 | 0 |
| `infrastructure/wazuh/install-sensor-services.sh` | `cc0dc33ff993` | 0 | 0 | 0 | 0 |
| `infrastructure/wazuh/install-wazuh-aio.sh` | `5c297d4b7e7c` | 0 | 0 | 0 | 0 |
| `infrastructure/zeek/install-zeek.sh` | `2cb65a0409b6` | 0 | 0 | 0 | 0 |
| `scripts/bash/indexer-search.sh` | `b86308494bfe` | 0 | 0 | 0 | 0 |

## Findings

| File | Line:column | Level | Rule | Message |
|---|---|---|---|---|
| `attack-simulation/test-scenarios/atk-007-known-bad-file.sh` | 18:17 | info | SC2016 | Expressions don't expand in single quotes, use double quotes for that. |
| `attack-simulation/test-scenarios/atk-007-known-bad-file.sh` | 18:53 | info | SC2016 | Expressions don't expand in single quotes, use double quotes for that. |
| `infrastructure/wazuh/deploy-detections.sh` | 63:17 | info | SC2012 | Use find instead of ls to better handle non-alphanumeric filenames. |
| `infrastructure/wazuh/deploy-detections.sh` | 63:69 | info | SC2012 | Use find instead of ls to better handle non-alphanumeric filenames. |
