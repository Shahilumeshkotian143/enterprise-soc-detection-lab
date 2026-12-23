# Live validation results

- Run (UTC): 2026-12-22T14:12:29Z
- Wazuh: v4.14.11
- Rules SHA-256: `146dd9bf6779a1e3fa82cfe9fb017b4d2030f831032c0b3d1d7198b5322f687b`
- Method: real actions on lab VMs, alerts read from the manager
- Cases: 11 - passed 11, failed 0

| Case | Scenario | Kind | Expected detections (rule: alerts) | Other detections | Result |
|---|---|---|---|---|---|
| LIVE-W90 | BENIGN-ADMIN-WIN | benign | none allowed | - | PASS |
| LIVE-W01 | ATK-015 | attack | DET-017 (100303: 1) | - | PASS |
| LIVE-W02 | ATK-014 | attack | DET-005 (100110: 1) | - | PASS |
| LIVE-W04 | ATK-017 | attack | DET-017 (100303: 1)<br>DET-018 (101001: 1) | - | PASS |
| LIVE-W09 | ATK-017 | attack | DET-016 (100301: 1) | - | PASS |
| LIVE-W05 | ATK-018 | attack | DET-014 (100205: 1) | - | PASS |
| LIVE-W06 | ATK-019 | attack | DET-012 (100203: 1) | - | PASS |
| LIVE-W07 | ATK-020 | attack | DET-021 (100403: 1) | - | PASS |
| LIVE-W10 | ATK-020 | attack | DET-021 (100402: 2)<br>DET-021 (100403: 1) | - | PASS |
| LIVE-W08 | ATK-021 | attack | DET-031 (100603: 1)<br>DET-030 (100601: 5) | - | PASS |
| LIVE-W03 | ATK-016 | attack | DET-011 (100202: 1)<br>DET-011 (100201: 1)<br>DET-055 (101006: 1) | - | PASS |
