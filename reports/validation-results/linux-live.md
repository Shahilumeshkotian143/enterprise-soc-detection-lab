# Live validation results

- Run (UTC): 2026-12-22T14:19:56Z
- Wazuh: v4.14.11
- Rules SHA-256: `146dd9bf6779a1e3fa82cfe9fb017b4d2030f831032c0b3d1d7198b5322f687b`
- Method: real actions on lab VMs, alerts read from the manager
- Cases: 11 - passed 11, failed 0

| Case | Scenario | Kind | Expected detections (rule: alerts) | Other detections | Result |
|---|---|---|---|---|---|
| LIVE-L90 | BENIGN-ADMIN | benign | none allowed | - | PASS |
| LIVE-L01 | ATK-001 | attack | DET-039 (100801: 1)<br>DET-028 (101003: 1) | - | PASS |
| LIVE-L02 | ATK-002 | attack | DET-017 (100831: 1)<br>DET-018 (101007: 2) | - | PASS |
| LIVE-L03 | ATK-003 | attack | DET-040 (100810: 1)<br>DET-040 (100811: 1) | - | PASS |
| LIVE-L04 | ATK-004 | attack | DET-041 (100821: 1) | - | PASS |
| LIVE-L05 | ATK-005 | attack | DET-043 (100840: 3) | - | PASS |
| LIVE-L06 | ATK-006 | attack | DET-043 (100841: 1) | - | PASS |
| LIVE-L07 | ATK-007 | attack | DET-044 (100850: 1) | - | PASS |
| LIVE-L08 | ATK-008 | attack | DET-045 (100860: 1)<br>DET-045 (100861: 1)<br>DET-045 (100862: 1) | - | PASS |
| LIVE-L09 | ATK-009 | attack | DET-046 (100870: 1) | 100831 | PASS |
| LIVE-L10 | ATK-002 | attack | DET-042 (100830: 2) | - | PASS |
