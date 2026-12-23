#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Checks on a Windows lab endpoint that the events the detections need are written and that the Wazuh agent is set up to send them.

.DESCRIPTION
    An event reaches a detection only if three things work: Windows or Sysmon writes it, the
    Wazuh agent reads its channel, and the agent is connected to the manager. This script
    checks those three things on the endpoint itself. Whether the events then arrived in the
    SIEM is checked on the manager side by tests/detection-validation/telemetry_check.py.

      1. Each channel exists and is enabled.
      2. Each channel has events from the last -Minutes minutes. Security and Sysmon are
         required (FAIL without events); the other channels only give a warning, because a
         quiet machine may simply have written nothing there.
      3. With -GenerateTestEvent: a harmless cmd.exe runs with a unique marker in its
         command line, and the script waits up to 60 seconds for the matching Sysmon Event
         ID 1 and Security Event ID 4688. The 4688 event only carries the command line when
         Set-LabLogging.ps1 has turned that on, so this also tests that setting.
      4. The Wazuh agent service runs and its state file says "connected".
      5. Each channel is named in the agent's configuration: ossec.conf, or the agent.conf
         that the manager pushes to the agent's group (infrastructure/wazuh/agent-groups).

    It changes nothing, apart from the test process and the events that process causes.

.PARAMETER Minutes
    How far back to count events.

.PARAMETER GenerateTestEvent
    Run the harmless test process and look for its two events.

.PARAMETER JsonPath
    Also write the results to this JSON file (UTF-8 without a byte order mark).

.PARAMETER AgentDirectory
    The Wazuh agent's installation folder.

.EXAMPLE
    .\Test-LabTelemetry.ps1 -GenerateTestEvent

.EXAMPLE
    .\Test-LabTelemetry.ps1 -Minutes 15 -JsonPath C:\ProgramData\soclab\telemetry.json

.NOTES
    Requires an elevated session: only administrators can read the Security log.
    Exit code 1 if any check fails (FAIL), otherwise 0.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 10080)][int]$Minutes = 60,
    [switch]$GenerateTestEvent,
    [string]$JsonPath,
    [string]$AgentDirectory = (Join-Path ${env:ProgramFiles(x86)} 'ossec-agent')
)
$ErrorActionPreference = 'Stop'

$channels = @(
    [pscustomobject]@{ Name = 'Security'; Required = $true }
    [pscustomobject]@{ Name = 'Microsoft-Windows-Sysmon/Operational'; Required = $true }
    [pscustomobject]@{ Name = 'Microsoft-Windows-PowerShell/Operational'; Required = $false }
    [pscustomobject]@{ Name = 'System'; Required = $false }
    [pscustomobject]@{ Name = 'Microsoft-Windows-Windows Defender/Operational'; Required = $false }
    [pscustomobject]@{ Name = 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'; Required = $false }
)

$results = New-Object System.Collections.Generic.List[object]
function Add-Result([string]$Status, [string]$Check, [string]$Detail) {
    $results.Add([pscustomobject]@{ status = $Status; check = $Check; detail = $Detail })
    Write-Output ('{0,-4} {1,-48} {2}' -f $Status, $Check, $Detail)
}

# 1 and 2. Channels and recent events.
$since = (Get-Date).AddMinutes(-$Minutes)
foreach ($channel in $channels) {
    $missingStatus = if ($channel.Required) { 'FAIL' } else { 'WARN' }
    try {
        $log = Get-WinEvent -ListLog $channel.Name
    }
    catch {
        Add-Result $missingStatus "channel $($channel.Name)" 'does not exist on this machine'
        continue
    }
    if (-not $log.IsEnabled) {
        Add-Result $missingStatus "channel $($channel.Name)" 'exists but is disabled'
        continue
    }
    # No events at all is reported by Get-WinEvent as an error; the channel exists, so
    # nothing else can go wrong here.
    $events = @(Get-WinEvent -FilterHashtable @{ LogName = $channel.Name; StartTime = $since } -ErrorAction SilentlyContinue)
    if ($events.Count -eq 0) {
        Add-Result $missingStatus "events $($channel.Name)" "none in the last $Minutes minutes"
        continue
    }
    $byId = ($events | Group-Object -Property Id | Sort-Object -Property Count -Descending |
        Select-Object -First 8 | ForEach-Object { "$($_.Name)x$($_.Count)" }) -join ' '
    Add-Result 'OK' "events $($channel.Name)" "$($events.Count) in the last $Minutes minutes (Event ID x count: $byId)"
}

# 3. A test event that can be told apart from everything else.
if ($GenerateTestEvent) {
    $marker = 'soclab-telemetry-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
    $start = (Get-Date).AddSeconds(-2)
    & "$env:SystemRoot\System32\cmd.exe" /c "echo $marker" | Out-Null
    $wanted = @(
        @{ Check = 'test process in Sysmon (Event ID 1)'; Filter = @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $start } }
        @{ Check = 'test process in Security (Event ID 4688)'; Filter = @{ LogName = 'Security'; Id = 4688; StartTime = $start } }
    )
    foreach ($item in $wanted) {
        $found = $null
        $deadline = (Get-Date).AddSeconds(60)
        while (-not $found -and (Get-Date) -lt $deadline) {
            $found = Get-WinEvent -FilterHashtable $item.Filter -ErrorAction SilentlyContinue |
                Where-Object { $_.Message -like "*$marker*" } | Select-Object -First 1
            if (-not $found) { Start-Sleep -Seconds 2 }
        }
        if ($found) {
            Add-Result 'OK' $item.Check ("written at {0:yyyy-MM-dd'T'HH:mm:ss'Z'} with marker {1}" -f $found.TimeCreated.ToUniversalTime(), $marker)
        }
        else {
            Add-Result 'FAIL' $item.Check "no event with marker $marker within 60 seconds"
        }
    }
}

# 4. The agent service and its connection state.
$service = Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue
if (-not $service) { Add-Result 'FAIL' 'Wazuh agent service' 'WazuhSvc is not installed (see Install-WazuhAgent.ps1)' }
elseif ($service.Status -ne 'Running') { Add-Result 'FAIL' 'Wazuh agent service' "WazuhSvc is $($service.Status)" }
else { Add-Result 'OK' 'Wazuh agent service' 'WazuhSvc is running' }

# The agent rewrites this file every few seconds as key='value' lines; only "status" is
# relied on (pending, connected or disconnected). The other lines are shown as they are.
$stateFile = Join-Path $AgentDirectory 'wazuh-agent.state'
if (Test-Path -Path $stateFile) {
    $state = [ordered]@{}
    foreach ($line in (Get-Content -Path $stateFile)) {
        if ($line -match "^(?<key>[A-Za-z_]+)='(?<value>[^']*)'") { $state[$Matches['key']] = $Matches['value'] }
    }
    $detail = ($state.Keys | ForEach-Object { "$_=$($state[$_])" }) -join ', '
    if ($state['status'] -eq 'connected') { Add-Result 'OK' 'Wazuh agent connection' $detail }
    else { Add-Result 'FAIL' 'Wazuh agent connection' $detail }
}
else {
    Add-Result 'FAIL' 'Wazuh agent connection' "no state file at $stateFile"
}

# 5. Is each channel collected? The agent's own file plus the group configuration it received.
$configText = ''
foreach ($file in (Join-Path $AgentDirectory 'ossec.conf'), (Join-Path $AgentDirectory 'shared\agent.conf')) {
    if (Test-Path -Path $file) { $configText += [System.IO.File]::ReadAllText($file) }
}
foreach ($channel in $channels) {
    $pattern = '<location>\s*' + [regex]::Escape($channel.Name) + '\s*</location>'
    if ($configText -match $pattern) {
        Add-Result 'OK' "collected $($channel.Name)" 'named in the agent configuration'
    }
    else {
        $status = if ($channel.Required) { 'FAIL' } else { 'WARN' }
        Add-Result $status "collected $($channel.Name)" 'not named in ossec.conf or shared\agent.conf'
    }
}

if ($JsonPath) {
    $report = [ordered]@{
        computer   = $env:COMPUTERNAME
        checked_at = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
        minutes    = $Minutes
        tool       = 'scripts/powershell/Test-LabTelemetry.ps1'
        results    = $results
    }
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($JsonPath)
    [System.IO.File]::WriteAllText($full, ($report | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding($false)))
    Write-Output "Wrote $full"
}
if (@($results | Where-Object { $_.status -eq 'FAIL' }).Count -gt 0) { exit 1 }
