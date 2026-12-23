# Live validation results

- Run (UTC): 2026-12-22T14:27:52Z
- Wazuh: v4.14.11
- Rules SHA-256: `146dd9bf6779a1e3fa82cfe9fb017b4d2030f831032c0b3d1d7198b5322f687b`
- Method: real actions on lab VMs, alerts read from the manager
- Cases: 6 - passed 6, failed 0

| Case | Scenario | Kind | Expected detections (rule: alerts) | Other detections | Result |
|---|---|---|---|---|---|
| LIVE-N90 | BENIGN-WEB | benign | none allowed | - | PASS |
| LIVE-N01 | ATK-007 | attack | DET-049 (100905: 1)<br>DET-044 (100850: 1)<br>DET-056 (101100: 15) | - | PASS |
| LIVE-N02 | ATK-010 | attack | DET-032 (100911: 1) | - | PASS |
| LIVE-N03 | ATK-011 | attack | DET-047 (100901: 1)<br>DET-048 (100903: 1)<br>DET-049 (100905: 1) | 101100 | PASS |
| LIVE-N04 | ATK-012 | attack | DET-051 (100920: 1)<br>DET-052 (100921: 1) | - | PASS |
| LIVE-N05 | ATK-013 | attack | DET-049 (100905: 3)<br>DET-050 (100906: 1) | - | PASS |
