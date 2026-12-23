# PSScriptAnalyzer results

- Run (UTC): 2026-12-23T15:36:12Z
- Command: `python tests/static-analysis/run_static_analysis.py psscriptanalyzer --state-dir <labctl state dir> --results reports/validation-results/psscriptanalyzer.json --markdown reports/validation-results/psscriptanalyzer.md`
- Analyser: PSScriptAnalyzer 1.25.0, on corp-ws01 (Windows PowerShell 5.1.26100.10248)
- Files: 13. Each copy on the VM had the same SHA-256 as the repository file.
- Findings: 0 ParseError, 0 Error, 3 Warning, 66 Information
- **Result: PASS** (no finding at error level)

PSScriptAnalyzer levels, most severe first: ParseError (the file does not parse), Error, Warning, Information. The default rule set was used: no settings file, so the rules that stay off until a settings file enables them (for example the formatting and compatibility rules) did not run, and no rule was switched off. Only ParseError and Error count as a failure; Warning and Information are advice, each one listed below.

## Files

| File | SHA-256 (first 12) | ParseError | Error | Warning | Information |
|---|---|---|---|---|---|
| `infrastructure/windows/Install-WazuhAgent.ps1` | `df6880b7cdcf` | 0 | 0 | 0 | 0 |
| `infrastructure/windows/Set-LabNetwork.ps1` | `4d31b1e92239` | 0 | 0 | 0 | 0 |
| `scripts/powershell/Clear-LabTest.ps1` | `e971b81d8dfd` | 0 | 0 | 2 | 0 |
| `scripts/powershell/Export-LabEvents.ps1` | `8609aeae0d64` | 0 | 0 | 0 | 0 |
| `scripts/powershell/Get-LabAccountAudit.ps1` | `db21275ebf98` | 0 | 0 | 0 | 10 |
| `scripts/powershell/Get-LabHealth.ps1` | `c2e9376b3e32` | 0 | 0 | 0 | 17 |
| `scripts/powershell/Initialize-LabTest.ps1` | `0d3609bee366` | 0 | 0 | 0 | 0 |
| `scripts/powershell/Install-Sysmon.ps1` | `7ab9b52ccffc` | 0 | 0 | 0 | 0 |
| `scripts/powershell/LabBaseline.psm1` | `0218a6d13151` | 0 | 0 | 1 | 3 |
| `scripts/powershell/Set-LabLogging.ps1` | `d2458c5a76d6` | 0 | 0 | 0 | 0 |
| `scripts/powershell/Set-LabTime.ps1` | `74c44fe77d65` | 0 | 0 | 0 | 0 |
| `scripts/powershell/Test-LabPosture.ps1` | `dc27fc17dc1a` | 0 | 0 | 0 | 22 |
| `scripts/powershell/Test-LabTelemetry.ps1` | `9c968a12c46e` | 0 | 0 | 0 | 14 |

## Findings

| File | Line:column | Level | Rule | Message |
|---|---|---|---|---|
| `scripts/powershell/Clear-LabTest.ps1` | 82:10 | Warning | PSUseSingularNouns | The cmdlet 'Get-BaselineKeys' uses a plural noun. A singular noun should be used instead. |
| `scripts/powershell/Clear-LabTest.ps1` | 87:10 | Warning | PSUseShouldProcessForStateChangingFunctions | Function 'Remove-LabObject' has verb that could change system state. Therefore, the function has to support 'ShouldProcess'. |
| `scripts/powershell/Get-LabAccountAudit.ps1` | 97:9 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Finding' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Get-LabAccountAudit.ps1` | 100:36 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Finding' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Get-LabAccountAudit.ps1` | 101:36 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Finding' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Get-LabAccountAudit.ps1` | 102:52 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Finding' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Get-LabAccountAudit.ps1` | 105:44 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Finding' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Get-LabAccountAudit.ps1` | 106:32 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Finding' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Get-LabAccountAudit.ps1` | 108:13 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Finding' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Get-LabAccountAudit.ps1` | 110:48 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Finding' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Get-LabAccountAudit.ps1` | 120:13 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Finding' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Get-LabAccountAudit.ps1` | 126:17 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Finding' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Get-LabHealth.ps1` | 87:26 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Get-LabHealth.ps1` | 88:46 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Get-LabHealth.ps1` | 89:12 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Get-LabHealth.ps1` | 99:5 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Get-LabHealth.ps1` | 102:5 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Get-LabHealth.ps1` | 107:34 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Get-LabHealth.ps1` | 108:12 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Get-LabHealth.ps1` | 115:1 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Get-LabHealth.ps1` | 119:1 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Get-LabHealth.ps1` | 120:1 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Get-LabHealth.ps1` | 125:13 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Get-LabHealth.ps1` | 134:9 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Get-LabHealth.ps1` | 139:5 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Get-LabHealth.ps1` | 144:1 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Get-LabHealth.ps1` | 154:1 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Get-LabHealth.ps1` | 161:1 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Get-LabHealth.ps1` | 166:5 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/LabBaseline.psm1` | 19:10 | Information | PSProvideCommentHelp | The cmdlet 'Get-LabAdministratorsMember' does not have a help comment. |
| `scripts/powershell/LabBaseline.psm1` | 32:10 | Information | PSProvideCommentHelp | The cmdlet 'Get-LabObject' does not have a help comment. |
| `scripts/powershell/LabBaseline.psm1` | 72:10 | Information | PSProvideCommentHelp | The cmdlet 'New-LabBaseline' does not have a help comment. |
| `scripts/powershell/LabBaseline.psm1` | 72:10 | Warning | PSUseShouldProcessForStateChangingFunctions | Function 'New-LabBaseline' has verb that could change system state. Therefore, the function has to support 'ShouldProcess'. |
| `scripts/powershell/Test-LabPosture.ps1` | 58:9 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabPosture.ps1` | 61:5 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabPosture.ps1` | 62:5 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabPosture.ps1` | 65:5 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabPosture.ps1` | 70:5 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabPosture.ps1` | 72:5 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabPosture.ps1` | 77:1 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabPosture.ps1` | 78:1 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabPosture.ps1` | 83:5 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabPosture.ps1` | 87:5 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabPosture.ps1` | 92:1 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabPosture.ps1` | 94:1 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabPosture.ps1` | 98:1 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabPosture.ps1` | 100:1 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabPosture.ps1` | 108:1 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabPosture.ps1` | 112:1 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabPosture.ps1` | 114:1 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabPosture.ps1` | 117:1 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabPosture.ps1` | 121:1 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabPosture.ps1` | 123:1 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabPosture.ps1` | 129:5 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabPosture.ps1` | 132:5 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabTelemetry.ps1` | 81:9 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabTelemetry.ps1` | 85:9 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabTelemetry.ps1` | 92:9 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabTelemetry.ps1` | 97:5 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabTelemetry.ps1` | 118:13 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabTelemetry.ps1` | 121:13 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabTelemetry.ps1` | 128:22 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabTelemetry.ps1` | 129:42 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabTelemetry.ps1` | 130:8 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabTelemetry.ps1` | 141:45 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabTelemetry.ps1` | 142:12 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabTelemetry.ps1` | 145:5 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabTelemetry.ps1` | 156:9 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
| `scripts/powershell/Test-LabTelemetry.ps1` | 160:9 | Information | PSAvoidUsingPositionalParameters | Cmdlet 'Add-Result' has positional parameter. Please use named parameters instead of positional parameters when calling a command. |
