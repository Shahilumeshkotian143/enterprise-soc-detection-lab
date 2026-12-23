# Telemetry check: corp-ws01

- Run (UTC): 2026-12-22T14:36:42Z
- Command: `python tests/detection-validation/telemetry_check.py --agent corp-ws01 --minutes 120 --state-dir <labctl state dir> --results reports/validation-results/milestone1-telemetry.json --markdown reports/validation-results/milestone1-telemetry.md`
- Wazuh: v4.14.11
- Lab rules deployed (SHA-256 of the soclab rule files): `146dd9bf6779a1e3fa82cfe9fb017b4d2030f831032c0b3d1d7198b5322f687b`
- Window: the last 120 minutes before the run
- Method: read-only queries: agent_control on the manager; the archives and alerts indices through scripts/bash/indexer-search.sh
- Result: **PASS** (4 of 4 checks passed)

| Check | Result | Detail |
|---|---|---|
| agent registered and Active | PASS | ID 002, Active |
| events from Microsoft-Windows-Sysmon/Operational in the archives index | PASS | 1696 events |
| events from Security in the archives index | PASS | 910 events |
| at least one lab detection (DET-) alert for the agent | PASS | 21 alerts from 13 rules |

## Events per channel (archives index)

| Channel | Events | Most frequent Event IDs (events) |
|---|---|---|
| Microsoft-Windows-Sysmon/Operational | 1696 | 11 (542), 29 (529), 1 (315), 10 (159), 22 (78), 13 (40), 12 (18), 3 (15) |
| Security | 910 | 4688 (315), 4624 (85), 4672 (85), 4634 (69), 4648 (69), 4798 (68), 4662 (49), 4776 (46) |
| Microsoft-Windows-PowerShell/Operational | 175 | 4104 (109), 40961 (22), 40962 (22), 53504 (22) |
| Microsoft-Windows-Windows Defender/Operational | 81 | 5007 (73), 1150 (2), 1151 (2), 2000 (2), 1152 (1), 5004 (1) |
| Application | 28 | 15 (8), 16384 (8), 16394 (8), 1003 (1), 1037 (1), 16388 (1), 8230 (1) |
| System | 14 | 7045 (3), 104 (2), 19 (2), 43 (2), 44 (2), 1 (1), 6 (1), 7040 (1) |
| Microsoft-Windows-Windows Firewall With Advanced Security/Firewall | 7 | 2052 (3), 2097 (3), 2099 (1) |

## Lab detections for the agent (alerts index)

| Rule | Alerts |
|---|---|
| 100110 | 1 |
| 100201 | 1 |
| 100202 | 1 |
| 100203 | 1 |
| 100205 | 1 |
| 100301 | 1 |
| 100303 | 3 |
| 100402 | 2 |
| 100403 | 2 |
| 100601 | 5 |
| 100603 | 1 |
| 101001 | 1 |
| 101006 | 1 |

Newest lab detection alerts:

- 2026-12-22T14:18:05.408+0000 rule 101006: DET-055: Newly created scheduled task ran C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe
- 2026-12-22T14:17:59.946+0000 rule 100201: DET-011: Scheduled task created that runs a script or user-writable program: \\soclab-w03
- 2026-12-22T14:17:59.581+0000 rule 100202: DET-011: schtasks.exe creating a task that runs a script or user-writable program
- 2026-12-22T14:17:36.135+0000 rule 100601: DET-030: Active Directory reconnaissance command: \"C:\\WINDOWS\\system32\\nltest.exe\" /domain_trusts
- 2026-12-22T14:17:36.118+0000 rule 100601: DET-030: Active Directory reconnaissance command: C:\\WINDOWS\\system32\\net1 group \"Domain Admins\" /domain

## Newest event of each required channel

### Microsoft-Windows-Sysmon/Operational

```json
{
  "agent": {
    "name": "corp-ws01",
    "id": "002"
  },
  "data": {
    "win": {
      "system": {
        "eventID": "13",
        "keywords": "0x8000000000000000",
        "providerGuid": "{5770385f-c22a-43e0-bf4c-06f5698ffbd9}",
        "level": "4",
        "channel": "Microsoft-Windows-Sysmon/Operational",
        "opcode": "0",
        "message": "\"Registry value set:\r\nRuleName: registry\r\nEventType: SetValue\r\nUtcTime: 2026-12-22 14:36:08.973\r\nProcessGuid: {64341179-3b63-6b2a-1c00-000000000700}\r\nProcessId: 1384\r\nImage: C:\\WINDOWS\\system32\\svchost.exe\r\nTargetObject: HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree\\Microsoft\\Windows\\SoftwareProtectionPlatform\\SvcRestartTask\\Index\r\nDetails: DWORD (0x00000003)\r\nUser: NT AUTHORITY\\SYSTEM\"",
        "version": "2",
        "systemTime": "2026-12-22T14:36:08.9740821Z",
        "eventRecordID": "4848",
        "threadID": "3736",
        "computer": "corp-ws01",
        "task": "13",
        "processID": "3080",
        "severityValue": "INFORMATION",
        "providerName": "Microsoft-Windows-Sysmon"
      }
    }
  },
  "location": "EventChannel",
  "timestamp": "2026-12-22T14:36:09.988+0000"
}
```

### Security

```json
{
  "agent": {
    "name": "corp-ws01",
    "id": "002"
  },
  "data": {
    "win": {
      "system": {
        "eventID": "4702",
        "keywords": "0x8020000000000000",
        "providerGuid": "{54849625-5478-4994-a5ba-3e3b0328c30d}",
        "level": "0",
        "channel": "Security",
        "opcode": "0",
        "message": "\"A scheduled task was updated.\r\n\r\nSubject:\r\n\tSecurity ID:\t\tS-1-5-20\r\n\tAccount Name:\t\tCORP-WS01$\r\n\tAccount Domain:\t\tWORKGROUP\r\n\tLogon ID:\t\t0x3E4\r\n\r\nTask Information:\r\n\tTask Name: \t\t\\Microsoft\\Windows\\SoftwareProtectionPlatform\\SvcRestartTask\r\n\tTask New Content: \t\t<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<Task version=\"1.6\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n  <RegistrationInfo>\r\n    <Source>$(@%systemroot%\\system32\\sppc.dll,-200)</Source>\r\n    <Author>$(@%systemroot%\\system32\\sppc.dll,-200)</Author>\r\n    <Version>1.0</Version>\r\n    <Description>$(@%systemroot%\\system32\\sppc.dll,-201)</Description>\r\n    <URI>\\Microsoft\\Windows\\SoftwareProtectionPlatform\\SvcRestartTask</URI>\r\n    <SecurityDescriptor>D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;S-1-5-80-123231216-2592883651-3715271367-3753151631-4175906628)(A;;FR;;;S-1-5-87-2912274048-3994893941-1669128114-1310430903-1263774323)</SecurityDescriptor>\r\n  </RegistrationInfo>\r\n  <Triggers>\r\n    <CalendarTrigger>\r\n      <StartBoundary>2027-02-20T00:47:08Z</StartBoundary>\r\n      <Enabled>true</Enabled>\r\n      <ScheduleByDay>\r\n        <DaysInterval>1</DaysInterval>\r\n      </ScheduleByDay>\r\n    </CalendarTrigger>\r\n  </Triggers>\r\n  <Principals>\r\n    <Principal id=\"NetworkService\">\r\n      <UserId>S-1-5-20</UserId>\r\n      <RunLevel>LeastPrivilege</RunLevel>\r\n    </Principal>\r\n  </Principals>\r\n  <Settings>\r\n    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n    <DisallowStartIfOnBatteries>true</DisallowStartIfOnBatteries>\r\n    <StopIfGoingOnBatteries>true</StopIfGoingOnBatteries>\r\n    <AllowHardTerminate>false</AllowHardTerminate>\r\n    <StartWhenAvailable>true</StartWhenAvailable>\r\n    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n    <IdleSettings>\r\n      <StopOnIdleEnd>true</StopOnIdleEnd>\r\n      <RestartOnIdle>false</RestartOnIdle>\r\n    </IdleSettings>\r\n    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n    <Enabled>true</Enabled>\r\n    <Hidden>true</Hidden>\r\n    <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n    <DisallowStartOnRemoteAppSession>false</DisallowStartOnRemoteAppSession>\r\n    <UseUnifiedSchedulingEngine>true</UseUnifiedSchedulingEngine>\r\n    <WakeToRun>false</WakeToRun>\r\n    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n    <Priority>7</Priority>\r\n    <RestartOnFailure>\r\n      <Interval>PT1M</Interval>\r\n      <Count>3</Count>\r\n    </RestartOnFailure>\r\n  </Settings>\r\n  <Actions Context=\"NetworkService\">\r\n    <ComHandler>\r\n      <ClassId>{B1AEBB5D-EAD9-4476-B375-9C3ED9F32AFC}</ClassId>\r\n      <Data><![CDATA[timer]]></Data>\r\n    </ComHandler>\r\n  </Actions>\r\n</Task>\r\n\r\nOther Information:\r\n\tProcessCreationTime: \t\t1970324836975526\r\n\tClientProcessId: \t\t\t4436\r\n\tParentProcessId: \t\t\t836\r\n\tFQDN: \t\t0\r\n\t\"",
        "version": "1",
        "systemTime": "2026-12-22T14:36:08.9814054Z",
        "eventRecordID": "28381",
        "threadID": "1544",
        "computer": "corp-ws01",
        "task": "12804",
        "processID": "844",
        "severityValue": "AUDIT_SUCCESS",
        "providerName": "Microsoft-Windows-Security-Auditing"
      }
    }
  },
  "location": "EventChannel",
  "timestamp": "2026-12-22T14:36:09.989+0000"
}
```
