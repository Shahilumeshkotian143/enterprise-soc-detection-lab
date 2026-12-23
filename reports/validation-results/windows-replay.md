# Detection replay results

- Run (UTC): 2026-12-22T14:12:08Z
- Wazuh: v4.14.11
- Rules SHA-256: `146dd9bf6779a1e3fa82cfe9fb017b4d2030f831032c0b3d1d7198b5322f687b`
- Method: synthetic events injected into the analysisd queue on a live manager
- Cases: 107 - passed 107, failed 0

| Case | Detection | Kind | Expected / rejected | Fired (count) | Result |
|---|---|---|---|---|---|
| DET-001-P | DET-001 | positive | 100101 | 100101 (1) | PASS |
| DET-001-N | DET-001 | negative | not 100101 | - | PASS |
| DET-002-P | DET-002 | positive | 100102 | 100102 (1) | PASS |
| DET-002-N | DET-002 | negative | not 100102 | - | PASS |
| DET-003-P | DET-003 | positive | 100103 | 100103 (1) | PASS |
| DET-003-N | DET-003 | negative | not 100103 | - | PASS |
| DET-005-P | DET-005 | positive | 100110 | 100110 (1) | PASS |
| DET-005-N | DET-005 | negative | not 100110 | - | PASS |
| DET-005-P2 | DET-005 | positive | 100110 | 100110 (1) | PASS |
| DET-006-P | DET-006 | positive | 100111 | 100111 (1) | PASS |
| DET-006-N | DET-006 | negative | not 100111 | - | PASS |
| DET-007-P | DET-007 | positive | 100112 | 100112 (1) | PASS |
| DET-007-N | DET-007 | negative | not 100112 | - | PASS |
| DET-008-P | DET-008 | positive | 100113 | 100113 (1) | PASS |
| DET-008-P2 | DET-008 | positive | 100114 | 100114 (1) | PASS |
| DET-008-N | DET-008 | negative | not 100113, 100114 | - | PASS |
| DET-009-P | DET-009 | positive | 100115 | 100115 (1) | PASS |
| DET-009-P2 | DET-009 | positive | 100116 | 100116 (1) | PASS |
| DET-009-N | DET-009 | negative | not 100115, 100116 | - | PASS |
| DET-010-P | DET-010 | positive | 100117 | 100117 (1) | PASS |
| DET-010-N | DET-010 | negative | not 100117 | - | PASS |
| DET-011-P | DET-011 | positive | 100201 | 100201 (1) | PASS |
| DET-011-P3 | DET-011 | positive | 100201 | 100201 (1) | PASS |
| DET-011-P2 | DET-011 | positive | 100202 | 100202 (1) | PASS |
| DET-011-N | DET-011 | negative | not 100201 | 60228 (1) | PASS |
| DET-011-N2 | DET-011 | negative | not 100201 | 60228 (1) | PASS |
| DET-012-P | DET-012 | positive | 100203 | 100203 (1) | PASS |
| DET-012-N | DET-012 | negative | not 100203 | - | PASS |
| DET-012-P2 | DET-012 | positive | 100203 | 100203 (1) | PASS |
| DET-013-P | DET-013 | positive | 100204 | 100204 (1) | PASS |
| DET-013-N | DET-013 | negative | not 100204 | - | PASS |
| DET-014-P | DET-014 | positive | 100205 | 100205 (1) | PASS |
| DET-014-N | DET-014 | negative | not 100205, 100702 | 61138 (1) | PASS |
| DET-015-P | DET-015 | positive | 100206 | 100206 (1) | PASS |
| DET-015-N | DET-015 | negative | not 100206 | - | PASS |
| DET-016-P | DET-016 | positive | 100301 | 100301 (1) | PASS |
| DET-016-P2 | DET-016 | positive | 100301 | 100301 (1) | PASS |
| DET-016-P3 | DET-016 | positive | 100301 | 100301 (1) | PASS |
| DET-016-N | DET-016 | negative | not 100301 | 60141 (1) | PASS |
| DET-016-N2 | DET-016 | negative | not 100301 | 60154 (1) | PASS |
| DET-017-P | DET-017 | positive | 100302 | 100302 (1) | PASS |
| DET-017-P2 | DET-017 | positive | 100303 | 100303 (1) | PASS |
| DET-017-N | DET-017 | negative | not 100302, 100303 | 60109 (1) | PASS |
| DET-018-P | DET-018 | positive | 101001 | 100302 (1), 101001 (1) | PASS |
| DET-018-N | DET-018 | negative | not 101001 | 100301 (1), 100302 (1) | PASS |
| DET-019-P | DET-019 | positive | 100304 | 100304 (1) | PASS |
| DET-019-N | DET-019 | negative | not 100304 | - | PASS |
| DET-019-N2 | DET-019 | negative | not 100304 | - | PASS |
| DET-020-P | DET-020 | positive | 100401 | 100401 (1) | PASS |
| DET-020-N | DET-020 | negative | not 100401 | - | PASS |
| DET-021-P | DET-021 | positive | 100402 | 100402 (1) | PASS |
| DET-021-P2 | DET-021 | positive | 100403 | 100403 (1) | PASS |
| DET-021-N | DET-021 | negative | not 100402, 100403 | - | PASS |
| DET-022-P | DET-022 | positive | 100404 | 100404 (1) | PASS |
| DET-022-P2 | DET-022 | positive | 100405 | 100405 (1) | PASS |
| DET-022-P3 | DET-022 | positive | 100406 | 100406 (1) | PASS |
| DET-022-N | DET-022 | negative | not 100404, 100405, 100406 | 62154 (1) | PASS |
| DET-023-P | DET-023 | positive | 100407 | 100407 (1) | PASS |
| DET-023-N | DET-023 | negative | not 100407 | - | PASS |
| DET-024-P | DET-024 | positive | 100408 | 100408 (1) | PASS |
| DET-024-P2 | DET-024 | positive | 100409 | 100409 (1) | PASS |
| DET-024-N | DET-024 | negative | not 100408 | - | PASS |
| DET-025-P | DET-025 | positive | 100501 | 100501 (1) | PASS |
| DET-025-N | DET-025 | negative | not 100501 | - | PASS |
| DET-026-P | DET-026 | positive | 100502 | 100502 (1) | PASS |
| DET-026-P2 | DET-026 | positive | 100502 | 100502 (1) | PASS |
| DET-026-N | DET-026 | negative | not 100502 | - | PASS |
| DET-027-P | DET-027 | positive | 100504 | 100503 (9), 100504 (1) | PASS |
| DET-027-N | DET-027 | negative | not 100504, 100505 | 100503 (3) | PASS |
| DET-004-P | DET-004 | positive | 100505 | 100503 (7), 100505 (1) | PASS |
| DET-004-N | DET-004 | negative | not 100505 | 100503 (7) | PASS |
| DET-028-P | DET-028 | positive | 101002 | 100503 (9), 100504 (1), 101002 (1) | PASS |
| DET-028-N | DET-028 | negative | not 101002 | 100705 (1) | PASS |
| DET-028-P2 | DET-028 | positive | 101002 | 100503 (9), 100504 (1), 101002 (1) | PASS |
| DET-029-P | DET-029 | positive | 100506 | 100506 (1) | PASS |
| DET-029-N | DET-029 | negative | not 100506 | - | PASS |
| DET-030-P | DET-030 | positive | 100601 | 100601 (1) | PASS |
| DET-030-P2 | DET-030 | positive | 100601 | 100601 (1) | PASS |
| DET-030-N | DET-030 | negative | not 100601 | 92037 (1) | PASS |
| DET-031-P | DET-031 | positive | 100603 | 100602 (5), 100603 (1) | PASS |
| DET-031-N | DET-031 | negative | not 100603 | 100602 (2) | PASS |
| DET-033-P | DET-033 | positive | 100701 | 100701 (1) | PASS |
| DET-033-N | DET-033 | negative | not 100701 | 67017 (2) | PASS |
| DET-034-P | DET-034 | positive | 100702 | 100702 (1) | PASS |
| DET-034-N | DET-034 | negative | not 100702, 100205 | 61138 (1) | PASS |
| DET-035-P | DET-035 | positive | 100703 | 100703 (1) | PASS |
| DET-035-N | DET-035 | negative | not 100703 | 100602 (1) | PASS |
| DET-036-P | DET-036 | positive | 100704 | 100704 (1) | PASS |
| DET-036-N | DET-036 | negative | not 100704 | - | PASS |
| DET-037-P | DET-037 | positive | 100708 | 100708 (1) | PASS |
| DET-037-P2 | DET-037 | positive | 100708 | 100708 (1) | PASS |
| DET-037-N | DET-037 | negative | not 100708 | 100707 (1) | PASS |
| DET-038-P2 | DET-038 | positive | 101004 | 100706 (2), 101004 (2) | PASS |
| DET-038-P | DET-038 | positive | 101004 | 100705 (2), 101004 (2) | PASS |
| DET-038-N | DET-038 | negative | not 101004 | 100705 (5) | PASS |
| DET-047-P | DET-047 | positive | 100902 | 100902 (1) | PASS |
| DET-047-N | DET-047 | negative | not 100902, 100904 | - | PASS |
| DET-048-P | DET-048 | positive | 100904 | 100904 (1) | PASS |
| DET-050-P | DET-050 | positive | 100907 | 100907 (1) | PASS |
| DET-050-N | DET-050 | negative | not 100907 | - | PASS |
| DET-053-P | DET-053 | positive | 100922 | 100922 (1) | PASS |
| DET-053-N | DET-053 | negative | not 100922 | - | PASS |
| DET-054-P | DET-054 | positive | 100110, 101005 | 100110 (1), 101005 (1) | PASS |
| DET-054-N | DET-054 | negative | not 101005 | 100110 (1) | PASS |
| DET-055-P | DET-055 | positive | 100201, 101006 | 100201 (1), 101006 (1) | PASS |
| DET-055-N | DET-055 | negative | not 101006 | - | PASS |
| DET-055-N2 | DET-055 | negative | not 101006 | 100201 (1), 92052 (1) | PASS |
