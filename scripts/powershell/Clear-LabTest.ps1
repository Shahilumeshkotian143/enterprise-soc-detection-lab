#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Removes what lab attack simulations left behind on a Windows lab VM, by comparing the machine with the baseline from Initialize-LabTest.ps1.

.DESCRIPTION
    An object is removed only if BOTH are true:
      - its name starts with the lab prefix (default "soclab-"), and
      - it was not there when the baseline was taken.
    Anything else that is new since the baseline is listed as "REVIEW" and left alone: it
    may be a real change made by a person or by Windows, and deleting it could break the
    machine or destroy evidence. Objects that existed before the baseline are never
    touched, whatever their name.

    Kinds handled: Administrators membership, local users, scheduled tasks, services, Run
    and RunOnce values, Startup folder files, WMI event subscriptions (with the bindings
    that point to them) and firewall rules. The working folder C:\ProgramData\soclab\sim
    is emptied unless -KeepWorkFolder is given.

    Every removal asks for confirmation (ConfirmImpact High). Use -WhatIf to see the plan
    first, and -Force (or -Confirm:$false from a PowerShell prompt) to run it unattended,
    for example over SSH, where a prompt cannot be answered.

.PARAMETER Prefix
    The name prefix of lab test objects.

.PARAMETER BaselinePath
    The baseline written by Initialize-LabTest.ps1.

.PARAMETER KeepWorkFolder
    Do not empty C:\ProgramData\soclab\sim.

.PARAMETER Force
    Remove without asking. Use it with "powershell.exe -File", which passes "-Confirm:$false"
    on as the text "$false" and so fails before doing anything. -WhatIf still wins.

.EXAMPLE
    .\Clear-LabTest.ps1 -WhatIf

.EXAMPLE
    .\Clear-LabTest.ps1 -Confirm:$false

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\soclab\Clear-LabTest.ps1 -Force
    Unattended, for example as the command of an SSH session.

.NOTES
    Requires an elevated session and the lab marker C:\ProgramData\soclab\lab-host.
    Uses LabBaseline.psm1 from the same folder. Exit code 1 if a removal failed.
    Preserve evidence first (Export-LabEvents.ps1) if the test results still matter.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_.-]{2,}$')][string]$Prefix = 'soclab-',
    [string]$BaselinePath = (Join-Path $env:ProgramData 'soclab\baseline.json'),
    [switch]$KeepWorkFolder,
    [switch]$Force
)
$ErrorActionPreference = 'Stop'
# -Force: no confirmation prompts, unless -Confirm is also given. ShouldProcess still
# honours -WhatIf.
if ($Force -and -not $PSBoundParameters.ContainsKey('Confirm')) { $ConfirmPreference = 'None' }
# Load CimCmdlets with WhatIf off: loaded automatically during a -WhatIf run, its alias
# set-up inherits WhatIf and prints a dozen "What if: ... Set Alias" lines.
$whatIf = $WhatIfPreference
$WhatIfPreference = $false
Import-Module -Name CimCmdlets
$WhatIfPreference = $whatIf
Import-Module -Name (Join-Path $PSScriptRoot 'LabBaseline.psm1') -Force

$labDir = Join-Path $env:ProgramData 'soclab'
if (-not (Test-Path -Path (Join-Path $labDir 'lab-host'))) {
    throw "No lab marker in $labDir. This script only runs on SOC lab VMs."
}
if (-not (Test-Path -Path $BaselinePath)) {
    throw "No baseline at $BaselinePath. Run Initialize-LabTest.ps1 before the test, so there is something to compare with."
}
$baseline = Get-Content -Raw -Path $BaselinePath | ConvertFrom-Json
Write-Output "Baseline taken $($baseline.taken_at_utc) by $($baseline.taken_by)"

function Get-BaselineKeys([string]$Kind) {
    $property = $baseline.objects.PSObject.Properties[$Kind]
    if ($property) { return @($property.Value) } else { return @() }
}

function Remove-LabObject($Object) {
    $source = $Object.Source
    switch ($Object.Kind) {
        'administrator' { Remove-LocalGroupMember -SID 'S-1-5-32-544' -Member $source.Sid -Confirm:$false }
        'user' { Remove-LocalUser -Name $source.Name -Confirm:$false }
        'scheduled task' { Unregister-ScheduledTask -TaskPath $source.TaskPath -TaskName $source.TaskName -Confirm:$false }
        'service' {
            Stop-Service -Name $source.Name -Force -ErrorAction SilentlyContinue
            & sc.exe delete $source.Name | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "sc.exe delete $($source.Name) failed (exit code $LASTEXITCODE)" }
        }
        'run value' { Remove-ItemProperty -Path $source.Path -Name $source.Name -Confirm:$false }
        'startup file' { Remove-Item -LiteralPath $source.FullName -Force -Confirm:$false }
        'WMI filter' {
            Get-CimInstance -Namespace 'root/subscription' -ClassName __FilterToConsumerBinding |
                Where-Object { $_.Filter.Name -eq $source.Name } | Remove-CimInstance -Confirm:$false
            $source | Remove-CimInstance -Confirm:$false
        }
        'WMI consumer' {
            Get-CimInstance -Namespace 'root/subscription' -ClassName __FilterToConsumerBinding |
                Where-Object { $_.Consumer.Name -eq $source.Name } | Remove-CimInstance -Confirm:$false
            $source | Remove-CimInstance -Confirm:$false
        }
        'firewall rule' { Remove-NetFirewallRule -Name $source.Name -Confirm:$false }
        default { throw "no removal defined for $($Object.Kind)" }
    }
}

# Administrators membership first: removing a user also ends its memberships.
$order = @('administrator', 'user', 'scheduled task', 'service', 'run value', 'startup file', 'WMI filter', 'WMI consumer', 'firewall rule')
$current = @(Get-LabObject)
$removed = 0; $review = 0; $failed = 0
foreach ($kind in $order) {
    $known = Get-BaselineKeys $kind
    foreach ($object in @($current | Where-Object { $_.Kind -eq $kind -and $known -notcontains $_.Key })) {
        if (-not ([string]$object.Name).StartsWith($Prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            Write-Output "REVIEW  $kind '$($object.Name)' ($($object.Key)) is new since the baseline but has no '$Prefix' prefix: left alone"
            $review++
            continue
        }
        if ($PSCmdlet.ShouldProcess("$kind '$($object.Name)'", 'Remove')) {
            try {
                Remove-LabObject $object
                Write-Output "REMOVED $kind '$($object.Name)'"
                $removed++
            }
            catch {
                Write-Output "FAILED  $kind '$($object.Name)': $($_.Exception.Message)"
                $failed++
            }
        }
    }
}

$simDir = Join-Path $labDir 'sim'
if (-not $KeepWorkFolder -and (Test-Path -Path $simDir)) {
    foreach ($item in @(Get-ChildItem -LiteralPath $simDir -Force)) {
        if ($PSCmdlet.ShouldProcess($item.FullName, 'Delete from the simulation working folder')) {
            try {
                Remove-Item -LiteralPath $item.FullName -Recurse -Force -Confirm:$false
                Write-Output "REMOVED $($item.FullName)"
                $removed++
            }
            catch {
                Write-Output "FAILED  $($item.FullName): $($_.Exception.Message)"
                $failed++
            }
        }
    }
}

Write-Output "Removed $removed, left for review $review, failed $failed."
if ($failed -gt 0) { exit 1 }
