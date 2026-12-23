#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Turns on the Windows audit policy and PowerShell logging that the lab's Windows detections need.

.DESCRIPTION
    Windows writes only some security events by default. This script:
      1. enables the audit subcategories below (it only ever turns auditing on, never off);
      2. makes subcategory settings take precedence over the older category settings;
      3. adds the command line to process-creation events (Event ID 4688);
      4. turns on PowerShell script block logging (Event ID 4104 in
         Microsoft-Windows-PowerShell/Operational);
      5. enlarges the Security and PowerShell logs so events are not overwritten within hours;
      6. reads every setting back and fails if one did not take effect.

    Subcategory                         Success Failure  Events it adds
    ----------------------------------  ------- -------  -------------------------------
    Logon                               yes     yes      4624, 4625, 4648
    Special Logon                       yes     -        4672
    Account Lockout                     -       yes      4625 for a locked-out account
    Credential Validation               yes     yes      4776
    Kerberos Authentication Service     yes     yes      4768, 4771 (domain controllers)
    Kerberos Service Ticket Operations  yes     yes      4769 (domain controllers)
    User Account Management             yes     yes      4720, 4722, 4724, 4726, 4738, 4740
    Security Group Management           yes     -        4728, 4732, 4756
    Process Creation                    yes     -        4688
    Security System Extension           yes     -        4697
    Other Object Access Events          yes     yes      4698-4702 (scheduled tasks)
    File Share                          yes     yes      5140
    Audit Policy Change                 yes     yes      4719
    MPSSVC Rule-Level Policy Change     yes     -        4946-4950 (firewall rules)

    The Windows detections name these events as required telemetry
    (detections/metadata/windows-*.yml). Windows writes 1102 (log cleared), 7045 (service
    installed) and the Defender events without any audit setting; Sysmon is installed by
    Install-Sysmon.ps1.

    Subcategories are set by GUID, because their names are translated on non-English
    Windows. Each GUID is first looked up in "auditpol /list /subcategory:* /v" and the
    script stops if one is missing. The previous audit policy is saved first.

    Run it before Install-WazuhAgent.ps1: changing the audit policy writes Event ID 4719,
    which the lab rules for audit policy tampering (DET-021) alert on once an agent sends it.

.PARAMETER SecurityLogMB
    Minimum maximum size of the Security log, in MB (Windows' default is 20 MB).

.PARAMETER PowerShellLogMB
    Minimum maximum size of Microsoft-Windows-PowerShell/Operational, in MB.

.EXAMPLE
    .\Set-LabLogging.ps1

.EXAMPLE
    .\Set-LabLogging.ps1 -WhatIf     # show what would change, change nothing

.NOTES
    Requires an elevated session. Changes: the local audit policy, three registry values and
    two log sizes. In a domain, Group Policy can replace the local audit policy at its next
    refresh. Undo: auditpol /restore /file:<the saved CSV named in the output>, then delete
    the registry values named in the output.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateRange(20, 4096)][int]$SecurityLogMB = 256,
    [ValidateRange(15, 4096)][int]$PowerShellLogMB = 64
)
$ErrorActionPreference = 'Stop'

# Subcategory GUIDs are the same on every Windows version and language.
$auditSettings = @(
    @{ Guid = '0CCE9215-69AE-11D9-BED3-505054503030'; Name = 'Logon';                              Success = $true;  Failure = $true;  Events = '4624 4625 4648' }
    @{ Guid = '0CCE921B-69AE-11D9-BED3-505054503030'; Name = 'Special Logon';                      Success = $true;  Failure = $false; Events = '4672' }
    @{ Guid = '0CCE9217-69AE-11D9-BED3-505054503030'; Name = 'Account Lockout';                    Success = $false; Failure = $true;  Events = '4625 (locked account)' }
    @{ Guid = '0CCE923F-69AE-11D9-BED3-505054503030'; Name = 'Credential Validation';              Success = $true;  Failure = $true;  Events = '4776' }
    @{ Guid = '0CCE9242-69AE-11D9-BED3-505054503030'; Name = 'Kerberos Authentication Service';    Success = $true;  Failure = $true;  Events = '4768 4771 (DC)' }
    @{ Guid = '0CCE9240-69AE-11D9-BED3-505054503030'; Name = 'Kerberos Service Ticket Operations'; Success = $true;  Failure = $true;  Events = '4769 (DC)' }
    @{ Guid = '0CCE9235-69AE-11D9-BED3-505054503030'; Name = 'User Account Management';            Success = $true;  Failure = $true;  Events = '4720 4722 4724 4726 4738 4740' }
    @{ Guid = '0CCE9237-69AE-11D9-BED3-505054503030'; Name = 'Security Group Management';          Success = $true;  Failure = $false; Events = '4728 4732 4756' }
    @{ Guid = '0CCE922B-69AE-11D9-BED3-505054503030'; Name = 'Process Creation';                   Success = $true;  Failure = $false; Events = '4688' }
    @{ Guid = '0CCE9211-69AE-11D9-BED3-505054503030'; Name = 'Security System Extension';          Success = $true;  Failure = $false; Events = '4697' }
    @{ Guid = '0CCE9227-69AE-11D9-BED3-505054503030'; Name = 'Other Object Access Events';         Success = $true;  Failure = $true;  Events = '4698-4702' }
    @{ Guid = '0CCE9224-69AE-11D9-BED3-505054503030'; Name = 'File Share';                         Success = $true;  Failure = $true;  Events = '5140' }
    @{ Guid = '0CCE922F-69AE-11D9-BED3-505054503030'; Name = 'Audit Policy Change';                Success = $true;  Failure = $true;  Events = '4719' }
    @{ Guid = '0CCE9232-69AE-11D9-BED3-505054503030'; Name = 'MPSSVC Rule-Level Policy Change';    Success = $true;  Failure = $false; Events = '4946-4950' }
)
$registrySettings = @(
    @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'SCENoApplyLegacyAuditPolicy'
       Purpose = 'subcategory settings take precedence over category settings' }
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; Name = 'ProcessCreationIncludeCmdLine_Enabled'
       Purpose = 'command line in process-creation events (4688)' }
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; Name = 'EnableScriptBlockLogging'
       Purpose = 'PowerShell script block logging (4104)' }
)
$logSizes = @(
    @{ Name = 'Security'; Bytes = [int64]$SecurityLogMB * 1MB }
    @{ Name = 'Microsoft-Windows-PowerShell/Operational'; Bytes = [int64]$PowerShellLogMB * 1MB }
)

# 1. Check every GUID against this machine's list (names appear in the local language).
$listed = @{}
foreach ($line in (auditpol.exe /list /subcategory:* /v)) {
    if ($line -match '^\s+(?<name>\S.*?)\s+\{(?<guid>[0-9A-Fa-f-]{36})\}\s*$') {
        $listed[$Matches['guid'].ToUpperInvariant()] = $Matches['name']
    }
}
if ($LASTEXITCODE -ne 0 -or $listed.Count -eq 0) { throw "auditpol /list failed (exit code $LASTEXITCODE)." }
$missing = @($auditSettings | Where-Object { -not $listed.ContainsKey($_.Guid) })
if ($missing.Count -gt 0) {
    throw "Audit subcategories not found on this machine: $(($missing | ForEach-Object { "$($_.Name) {$($_.Guid)}" }) -join ', ')"
}

# 2. Save the current audit policy (restore with: auditpol /restore /file:<file>).
$stateDir = Join-Path $env:ProgramData 'soclab'
$backup = Join-Path $stateDir ('auditpol-before-{0:yyyyMMddTHHmmssZ}.csv' -f (Get-Date).ToUniversalTime())
if ($PSCmdlet.ShouldProcess($backup, 'Save the current audit policy')) {
    New-Item -ItemType Directory -Force -Path $stateDir | Out-Null
    auditpol.exe /backup "/file:$backup" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol /backup failed (exit code $LASTEXITCODE)." }
    Write-Output "Saved the previous audit policy to $backup"
}

# 3. Enable each subcategory. Only "enable" is passed, so nothing already on is turned off.
foreach ($setting in $auditSettings) {
    $arguments = @("/subcategory:{$($setting.Guid)}")
    if ($setting.Success) { $arguments += '/success:enable' }
    if ($setting.Failure) { $arguments += '/failure:enable' }
    if ($PSCmdlet.ShouldProcess("$($listed[$setting.Guid]) {$($setting.Guid)}", "auditpol /set $($arguments[1..($arguments.Count - 1)] -join ' ')")) {
        auditpol.exe /set @arguments | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "auditpol /set failed for $($setting.Name) (exit code $LASTEXITCODE)." }
    }
}

# 4. Registry values (DWORD 1).
foreach ($setting in $registrySettings) {
    if ($PSCmdlet.ShouldProcess("$($setting.Path)\$($setting.Name)", "Set to 1 ($($setting.Purpose))")) {
        if (-not (Test-Path $setting.Path)) { New-Item -Path $setting.Path -Force | Out-Null }
        New-ItemProperty -Path $setting.Path -Name $setting.Name -PropertyType DWord -Value 1 -Force | Out-Null
    }
}

# 5. Log sizes: only ever increased.
foreach ($log in $logSizes) {
    $current = (Get-WinEvent -ListLog $log.Name).MaximumSizeInBytes
    if ($current -lt $log.Bytes -and $PSCmdlet.ShouldProcess($log.Name, "Maximum size $($log.Bytes / 1MB) MB (now $($current / 1MB) MB)")) {
        wevtutil.exe sl $log.Name "/ms:$($log.Bytes)"
        if ($LASTEXITCODE -ne 0) { throw "wevtutil sl failed for $($log.Name) (exit code $LASTEXITCODE)." }
    }
}

# 6. Verification: read everything back.
if ($WhatIfPreference) { return }
$failed = $false
$check = Join-Path $env:TEMP 'soclab-auditpol-check.csv'
auditpol.exe /backup "/file:$check" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "auditpol /backup failed (exit code $LASTEXITCODE)." }
# "Setting Value": 0 no auditing, 1 success, 2 failure, 3 both (a number in every language).
$actual = @{}
foreach ($row in (Import-Csv -Path $check)) {
    if ($row.'Subcategory GUID') { $actual[$row.'Subcategory GUID'.Trim('{}').ToUpperInvariant()] = [int]$row.'Setting Value' }
}
Remove-Item -Path $check
foreach ($setting in $auditSettings) {
    $required = [int]$setting.Success + 2 * [int]$setting.Failure
    $ok = ([int]$actual[$setting.Guid] -band $required) -eq $required
    if (-not $ok) { $failed = $true }
    Write-Output ('{0,-4} audit  {1,-36} events {2}' -f $(if ($ok) { 'OK' } else { 'FAIL' }), $listed[$setting.Guid], $setting.Events)
}
foreach ($setting in $registrySettings) {
    $value = (Get-ItemProperty -Path $setting.Path -Name $setting.Name -ErrorAction SilentlyContinue).($setting.Name)
    $ok = $value -eq 1
    if (-not $ok) { $failed = $true }
    Write-Output ('{0,-4} reg    {1}\{2} = {3}' -f $(if ($ok) { 'OK' } else { 'FAIL' }), $setting.Path, $setting.Name, $value)
}
foreach ($log in $logSizes) {
    $size = (Get-WinEvent -ListLog $log.Name).MaximumSizeInBytes
    $ok = $size -ge $log.Bytes
    if (-not $ok) { $failed = $true }
    # Brackets needed: "," binds tighter than -f, and -f tighter than "/".
    Write-Output ('{0,-4} log    {1} maximum size {2} MB' -f $(if ($ok) { 'OK' } else { 'FAIL' }), $log.Name, ($size / 1MB))
}
if ($failed) { throw 'Some settings did not take effect (FAIL above).' }
