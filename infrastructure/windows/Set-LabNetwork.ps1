#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Gives a Windows lab VM its static address on the isolated lab network and marks it as a lab host.

.DESCRIPTION
    The lab network (VirtualBox internal network "soclab-lan") has no DHCP server, so each
    Windows VM needs a fixed address. The adapter is found by its MAC address, which
    lab-profiles.yaml fixes, so the script does not depend on adapter names. No gateway and
    no DNS server are set on this adapter: internet access stays on the NAT adapter.

    The script also writes the lab marker file C:\ProgramData\soclab\lab-host. The attack
    simulation scripts refuse to run on a machine without it, so they cannot be run by
    mistake on a real computer.

    Safe to run more than once: an address that is already correct is left alone.

.PARAMETER MacAddress
    MAC address of the lab adapter, for example 08-00-27-10-01-01 (any separator).

.PARAMETER IPAddress
    The static IPv4 address, for example 10.10.20.101.

.PARAMETER PrefixLength
    Network prefix length (24 for 10.10.20.0/24).

.PARAMETER ManagerAddress
    The Wazuh manager to test afterwards (TCP 1514 events, 1515 enrolment).

.EXAMPLE
    .\Set-LabNetwork.ps1 -MacAddress 08-00-27-10-01-01 -IPAddress 10.10.20.101

.NOTES
    Requires: an elevated PowerShell 5.1 session. Changes: one adapter's IPv4 address and the
    marker file. Undo: Remove-NetIPAddress -IPAddress <address>; delete the marker folder.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)][ValidatePattern('^([0-9A-Fa-f]{2}[-:]?){5}[0-9A-Fa-f]{2}$')][string]$MacAddress,
    [Parameter(Mandatory = $true)][ValidateScript({ [System.Net.IPAddress]::TryParse($_, [ref]$null) })][string]$IPAddress,
    [ValidateRange(8, 30)][int]$PrefixLength = 24,
    [string]$ManagerAddress = '10.10.20.5'
)
$ErrorActionPreference = 'Stop'

$wanted = ($MacAddress -replace '[-:]', '').ToUpperInvariant()
$adapter = Get-NetAdapter -Physical | Where-Object { ($_.MacAddress -replace '-', '') -eq $wanted }
if (-not $adapter) {
    throw "No network adapter has MAC address $MacAddress. Check the VM's second adapter in VirtualBox."
}
Write-Verbose "Lab adapter: $($adapter.Name) ($($adapter.InterfaceDescription))"

$current = Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
if ($current | Where-Object { $_.IPAddress -eq $IPAddress -and $_.PrefixLength -eq $PrefixLength }) {
    Write-Output "Address $IPAddress/$PrefixLength is already set on $($adapter.Name)."
}
elseif ($PSCmdlet.ShouldProcess($adapter.Name, "Set static address $IPAddress/$PrefixLength")) {
    # DHCP must be off before a static address can be added; old addresses are replaced.
    Set-NetIPInterface -InterfaceIndex $adapter.ifIndex -Dhcp Disabled
    $current | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
    New-NetIPAddress -InterfaceIndex $adapter.ifIndex -IPAddress $IPAddress -PrefixLength $PrefixLength | Out-Null
    # Windows first checks that no other machine uses the address (duplicate address
    # detection); the address is usable once its state is "Preferred".
    $deadline = (Get-Date).AddSeconds(30)
    do {
        Start-Sleep -Seconds 1
        $state = (Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -IPAddress $IPAddress -ErrorAction SilentlyContinue).AddressState
        if ($state -eq 'Duplicate') { throw "Another machine on the lab network already uses $IPAddress." }
    } until ($state -eq 'Preferred' -or (Get-Date) -gt $deadline)
    if ($state -ne 'Preferred') { throw "Address $IPAddress is still '$state' after 30 s." }
    Write-Output "Set $IPAddress/$PrefixLength on $($adapter.Name)."
}

$markerDir = Join-Path $env:ProgramData 'soclab'
$marker = Join-Path $markerDir 'lab-host'
if (-not (Test-Path $marker) -and $PSCmdlet.ShouldProcess($marker, 'Create lab marker')) {
    New-Item -ItemType Directory -Force -Path $markerDir | Out-Null
    Set-Content -Path $marker -Encoding Ascii -Value "SOC detection lab host $env:COMPUTERNAME. Attack simulations may run here."
    Write-Output "Created lab marker $marker."
}

# Verification: the manager's agent ports must be reachable over the lab network. With
# -WhatIf nothing was changed, so a test would only report the old address.
if ($WhatIfPreference) { return }
$failed = $false
foreach ($port in 1514, 1515) {
    $ok = Test-NetConnection -ComputerName $ManagerAddress -Port $port -InformationLevel Quiet -WarningAction SilentlyContinue
    Write-Output ("Manager {0} TCP {1}: {2}" -f $ManagerAddress, $port, $(if ($ok) { 'reachable' } else { 'NOT reachable' }))
    if (-not $ok) { $failed = $true }
}
if ($failed) { exit 1 }
