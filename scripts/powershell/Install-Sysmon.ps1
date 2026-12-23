#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs or updates Sysmon with the lab configuration, then verifies that it is logging.

.DESCRIPTION
    Sysmon (System Monitor, Microsoft Sysinternals) is a driver and service that records
    process creation, network connections, registry changes, DNS queries and more in the
    event log channel Microsoft-Windows-Sysmon/Operational. The Wazuh agent forwards that
    channel to the SIEM.

    Steps: download Sysmon.zip from Microsoft (or use the zip you supply), check that
    Sysmon64.exe carries a valid Microsoft signature, install it with the configuration
    (or, if Sysmon is already installed, load the new configuration), then verify the
    service and that new events are arriving.

    Running Sysmon with -accepteula accepts the Sysinternals licence terms
    (https://learn.microsoft.com/en-us/sysinternals/license-terms) on this machine.

.PARAMETER ConfigPath
    The Sysmon XML configuration (infrastructure/sysmon/sysmonconfig-soclab.xml).

.PARAMETER ZipPath
    Use this Sysmon.zip instead of downloading it.

.PARAMETER Uninstall
    Remove Sysmon (asks for confirmation; this stops the telemetry the detections need).

.EXAMPLE
    .\Install-Sysmon.ps1 -ConfigPath C:\soclab\sysmon\sysmonconfig-soclab.xml

.NOTES
    Requires an elevated session. Sysmon installs as service "Sysmon64" and driver "SysmonDrv".
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Install')][string]$ConfigPath,
    [Parameter(ParameterSetName = 'Install')][string]$ZipPath,
    [Parameter(Mandatory = $true, ParameterSetName = 'Uninstall')][switch]$Uninstall
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # the progress bar makes downloads and Expand-Archive very slow in PowerShell 5.1
$channel = 'Microsoft-Windows-Sysmon/Operational'
$installed = Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue

if ($Uninstall) {
    if (-not $installed) { Write-Output 'Sysmon is not installed.'; return }
    if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Uninstall Sysmon (endpoint telemetry stops)', 'Confirm')) {
        & (Join-Path $env:windir 'Sysmon64.exe') -u
        if ($LASTEXITCODE -ne 0) { throw "Sysmon64 -u failed with exit code $LASTEXITCODE" }
        Write-Output 'Sysmon removed.'
    }
    return
}

$ConfigPath = (Resolve-Path $ConfigPath).Path
[xml]$config = Get-Content -Raw -Path $ConfigPath   # fails early on malformed XML
Write-Output "Configuration: $ConfigPath (schema $($config.Sysmon.schemaversion))"

$work = Join-Path $env:TEMP 'soclab-sysmon'
New-Item -ItemType Directory -Force -Path $work | Out-Null
if (-not $ZipPath) {
    $ZipPath = Join-Path $work 'Sysmon.zip'
    Write-Output 'Downloading https://download.sysinternals.com/files/Sysmon.zip'
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $ZipPath -UseBasicParsing
}
Expand-Archive -Path $ZipPath -DestinationPath $work -Force
$exe = Join-Path $work 'Sysmon64.exe'
$signature = Get-AuthenticodeSignature -FilePath $exe
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
    throw "Sysmon64.exe is not validly signed by Microsoft ($($signature.Status)); refusing to run it."
}
$version = (Get-Item $exe).VersionInfo.FileVersion
Write-Output "Sysmon64.exe $version, signature valid ($($signature.SignerCertificate.Subject))"

if ($installed) {
    if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Load new Sysmon configuration')) {
        # -c updates the configuration of the running Sysmon; the binary is not replaced.
        & (Join-Path $env:windir 'Sysmon64.exe') -c $ConfigPath
        if ($LASTEXITCODE -ne 0) { throw "Sysmon64 -c failed with exit code $LASTEXITCODE" }
    }
}
elseif ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Install Sysmon $version")) {
    & $exe -accepteula -i $ConfigPath
    if ($LASTEXITCODE -ne 0) { throw "Sysmon64 -i failed with exit code $LASTEXITCODE" }
}

if (-not $WhatIfPreference) {
    $service = Get-Service -Name Sysmon64
    if ($service.Status -ne 'Running') { throw "The Sysmon64 service is $($service.Status)." }
    # Verification: start a process, then look for its process-creation event (Event ID 1).
    $since = (Get-Date).AddSeconds(-2)
    Start-Process -FilePath "$env:windir\System32\whoami.exe" -WindowStyle Hidden -Wait
    Start-Sleep -Seconds 3
    $testEvent = Get-WinEvent -FilterHashtable @{ LogName = $channel; Id = 1; StartTime = $since } -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -match 'whoami\.exe' } | Select-Object -First 1
    if (-not $testEvent) { throw "No Sysmon process-creation event was recorded in $channel." }
    Write-Output "Sysmon service: Running. Test event recorded at $($testEvent.TimeCreated.ToString('u'))."
}
