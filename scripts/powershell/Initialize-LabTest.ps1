#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Prepares a Windows lab VM for an attack simulation: checks the prerequisites and records a baseline that Clear-LabTest.ps1 compares against.

.DESCRIPTION
    Run it before a test session.

      1. It refuses to continue without the lab marker C:\ProgramData\soclab\lab-host
         (written by infrastructure/windows/Set-LabNetwork.ps1), so it cannot be used on a
         real computer by mistake.
      2. It checks that Sysmon and the Wazuh agent run and that the agent is connected. A
         simulation without them produces no alert and proves nothing.
      3. It creates the working folder C:\ProgramData\soclab\sim, writable only by
         Administrators and SYSTEM.
      4. It records a baseline of the objects simulations typically add (local users,
         Administrators members, scheduled tasks, services, Run and RunOnce values, Startup
         folder files, WMI event subscriptions, firewall rules) in
         C:\ProgramData\soclab\baseline.json. An existing baseline is first renamed to
         baseline-<UTC time>.json.

    Lab test objects are named with the prefix "soclab-" (for example the account
    soclab-w01 in tests/detection-validation/cases/windows-live.yml). Clear-LabTest.ps1
    removes only objects that have this prefix AND are not in the baseline.

.PARAMETER SkipAgentCheck
    Continue even if Sysmon or the agent is not ready (for preparing a VM before the agent
    is installed). The check results are still shown.

.EXAMPLE
    .\Initialize-LabTest.ps1

.NOTES
    Requires an elevated session. Changes: creates the working folder and the baseline file
    only. Uses LabBaseline.psm1 from the same folder.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$SkipAgentCheck
)
$ErrorActionPreference = 'Stop'
Import-Module -Name (Join-Path $PSScriptRoot 'LabBaseline.psm1') -Force

$labDir = Join-Path $env:ProgramData 'soclab'
$marker = Join-Path $labDir 'lab-host'
if (-not (Test-Path -Path $marker)) {
    throw "No lab marker at $marker. This script only runs on SOC lab VMs (Set-LabNetwork.ps1 writes the marker)."
}
Write-Output "Lab marker: $((Get-Content -Path $marker -TotalCount 1))"

# Prerequisites.
$problems = @()
$sysmon = Get-Service -Name 'Sysmon64', 'Sysmon' -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $sysmon -or $sysmon.Status -ne 'Running') { $problems += 'Sysmon is not running' }
$agent = Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue
if (-not $agent -or $agent.Status -ne 'Running') { $problems += 'the Wazuh agent (WazuhSvc) is not running' }
$stateFile = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent\wazuh-agent.state'
if (-not (Test-Path -Path $stateFile) -or -not (Select-String -Path $stateFile -Pattern "^status='connected'" -Quiet)) {
    $problems += 'the Wazuh agent is not connected to the manager'
}
foreach ($problem in $problems) { Write-Output "NOT READY: $problem" }
if ($problems -and -not $SkipAgentCheck) {
    throw 'Prerequisites missing (see NOT READY above). Fix them, or use -SkipAgentCheck to prepare anyway.'
}
if (-not $problems) { Write-Output 'Ready: Sysmon runs, the Wazuh agent runs and is connected.' }

# Working folder for simulation files: Administrators and SYSTEM only.
$simDir = Join-Path $labDir 'sim'
if (-not (Test-Path -Path $simDir) -and $PSCmdlet.ShouldProcess($simDir, 'Create the simulation working folder')) {
    New-Item -ItemType Directory -Path $simDir | Out-Null
    & icacls.exe $simDir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed on $simDir (exit code $LASTEXITCODE)." }
    Write-Output "Created $simDir"
}

# Baseline.
$baselinePath = Join-Path $labDir 'baseline.json'
if ($PSCmdlet.ShouldProcess($baselinePath, 'Record the baseline')) {
    $baseline = New-LabBaseline
    if (Test-Path -Path $baselinePath) {
        $previous = Join-Path $labDir ('baseline-{0}.json' -f (Get-Item -Path $baselinePath).LastWriteTimeUtc.ToString("yyyyMMdd'T'HHmmss'Z'"))
        Move-Item -Path $baselinePath -Destination $previous -Force
        Write-Output "Previous baseline kept as $previous"
    }
    [System.IO.File]::WriteAllText($baselinePath, ($baseline | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding($false)))
    $counts = ($baseline.objects.Keys | ForEach-Object { "$($baseline.objects[$_].Count) $_" }) -join ', '
    Write-Output "Baseline $baselinePath at $($baseline.taken_at_utc): $counts"
}
