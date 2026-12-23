#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Sets the lab time zone (UTC) and makes the Windows Time service keep the clock synchronised.

.DESCRIPTION
    Events can only be correlated in the SIEM when every lab system agrees on the time. A
    virtual machine's clock falls behind when the host is too busy to run it on time
    (VirtualBox then logs "Giving up catch-up attempt" in the VM log), and a Windows computer
    outside a domain synchronises only about once a week by default. This script:
      1. sets the time zone to UTC, the lab's convention;
      2. makes the Windows Time service an NTP client of -NtpServer that polls every
         -PollSeconds (peer flags 0x9: client mode with the special poll interval);
      3. sets the service to start automatically and restarts it;
      4. requests an immediate synchronisation (w32tm /resync /rediscover);
      5. reads back the time zone and the time source, measures the offset to the first
         NTP server with w32tm /stripchart, and fails if it is larger than -MaxOffsetSeconds.

    On a computer outside a domain, Windows Time sets the clock directly when it is more than
    one second out (registry value MaxAllowedPhaseOffset), so one synchronisation corrects a
    lag of several seconds at once. Changing the clock can write Event ID 4616 ("The system
    time was changed") to the Security log, so run this before Install-WazuhAgent.ps1.

.PARAMETER NtpServer
    One or more NTP server names. Default: time.windows.com, reached through the VM's NAT
    adapter (the lab network has no internet access).

.PARAMETER PollSeconds
    Seconds between synchronisations (SpecialPollInterval). Default 900.

.PARAMETER MaxOffsetSeconds
    Largest acceptable offset from the NTP server after synchronising. Default 1.

.EXAMPLE
    .\Set-LabTime.ps1

.EXAMPLE
    .\Set-LabTime.ps1 -NtpServer pool.ntp.org -WhatIf     # show what would change

.NOTES
    Requires an elevated session. Changes: the time zone, the Windows Time configuration
    (w32tm /config), the registry value
    HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\NtpClient\SpecialPollInterval,
    and the service start type. Undo: w32tm /config /syncfromflags:domhier /update (domain)
    or /manualpeerlist:time.windows.com,0x9 /syncfromflags:manual /update (Windows default).

    VirtualBox: the Guest Additions also set the clock, to the host's time minus the VM's
    timer lag, and so undo this script within a minute whenever the VM has fallen behind.
    labctl.py turns that off when it creates a Windows VM; for a VM built another way run
    VBoxManage setextradata <vm> "VBoxInternal/Devices/VMMDev/0/Config/GetHostTimeDisabled" 1
    on the host and start the VM again (the setting is read at power-on).
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateNotNullOrEmpty()][string[]]$NtpServer = @('time.windows.com'),
    [ValidateRange(64, 86400)][int]$PollSeconds = 900,
    [ValidateRange(0.1, 60)][double]$MaxOffsetSeconds = 1
)
$ErrorActionPreference = 'Stop'

foreach ($server in $NtpServer) {
    if ($server -notmatch '^[A-Za-z0-9.-]+$') { throw "Not a host name: $server" }
}
$peerList = ($NtpServer | ForEach-Object { "$_,0x9" }) -join ' '
$clientKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\NtpClient'

function Invoke-W32tm {
    param([string[]]$Arguments)
    # w32tm reports errors as text and through its exit code. In Windows PowerShell 5.1,
    # 2>&1 on a program that writes to stderr is a terminating error under 'Stop'.
    $ErrorActionPreference = 'Continue'
    $output = @(& w32tm.exe @Arguments 2>&1 | ForEach-Object { "$_" })
    [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = $output }
}

# 1. Time zone.
$zone = (Get-TimeZone).Id
if ($zone -ne 'UTC' -and $PSCmdlet.ShouldProcess("time zone $zone", 'Set to UTC')) {
    Set-TimeZone -Id 'UTC'
}

# 2-4. NTP client, service start type, restart, immediate synchronisation.
if ($PSCmdlet.ShouldProcess('Windows Time service', "NTP client of '$peerList', poll every $PollSeconds s, start automatically, restart, resynchronise")) {
    Set-Service -Name W32Time -StartupType Automatic
    Start-Service -Name W32Time       # w32tm /config /update needs the running service
    $result = Invoke-W32tm @('/config', "/manualpeerlist:$peerList", '/syncfromflags:manual', '/update')
    if ($result.ExitCode -ne 0) { throw "w32tm /config failed: $($result.Output -join ' ')" }
    New-ItemProperty -Path $clientKey -Name SpecialPollInterval -PropertyType DWord -Value $PollSeconds -Force | Out-Null
    Restart-Service -Name W32Time
    # The restarted service synchronises by itself once it reaches a server. w32tm /resync is
    # only a request: it can exit with 0 and still say "The computer did not resync because
    # no time data was available" (seen on Windows 11 build 26300). So its answer is printed, and the
    # offset measured in step 5 decides.
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        Start-Sleep -Seconds 5
        $result = Invoke-W32tm @('/resync', '/rediscover')
        if ($result.ExitCode -eq 0 -and -not ($result.Output -match 'did not resync')) { break }
    }
    Write-Output "w32tm /resync (attempt $([math]::Min($attempt, 3))): $(($result.Output | Where-Object { $_ }) -join ' ')"
}

# 5. Verification: read everything back.
if ($WhatIfPreference) { return }
$failed = $false
function Write-Check {
    param([bool]$Ok, [string]$Text)
    if (-not $Ok) { $script:failed = $true }
    Write-Output ('{0,-4} {1}' -f $(if ($Ok) { 'OK' } else { 'FAIL' }), $Text)
}

$zone = (Get-TimeZone).Id
Write-Check ($zone -eq 'UTC') "time zone $zone"

$service = Get-Service -Name W32Time
Write-Check ($service.Status -eq 'Running' -and $service.StartType -eq 'Automatic') "W32Time $($service.Status), start $($service.StartType)"

$interval = (Get-ItemProperty -Path $clientKey -Name SpecialPollInterval).SpecialPollInterval
Write-Check ($interval -eq $PollSeconds) "SpecialPollInterval $interval s"

$status = (Invoke-W32tm @('/query', '/status')).Output
$sourceLine = $status | Where-Object { $_ -match '^Source:' } | Select-Object -First 1
$lastSync = $status | Where-Object { $_ -match '^Last Successful Sync Time:' } | Select-Object -First 1
# The labels are English; on another Windows language only the offset below is checked.
$sourceOk = -not ($sourceLine -match 'Local CMOS Clock|Free-running System Clock')
Write-Check $sourceOk $(if ($sourceLine) { "$sourceLine; $lastSync" } else { 'time source: not in English, see w32tm /query /status' })

# Offset lines of /dataonly look like "02:45:01, +00.0040712s" (the decimal separator follows
# the Windows language).
$chart = Invoke-W32tm @('/stripchart', "/computer:$($NtpServer[0])", '/samples:3', '/dataonly')
$offsets = @(foreach ($line in $chart.Output) {
    if ($line -match ',\s*(?<offset>[+-]\d+[.,]\d+)s\s*$') {
        [double]::Parse(($Matches['offset'] -replace ',', '.'), [Globalization.CultureInfo]::InvariantCulture)
    }
})
if ($offsets.Count -eq 0) {
    Write-Check $false "no offset measured to $($NtpServer[0]): $($chart.Output -join ' ')"
} else {
    $worst = ($offsets | ForEach-Object { [math]::Abs($_) } | Measure-Object -Maximum).Maximum
    Write-Check ($worst -le $MaxOffsetSeconds) ("offset to {0}: largest of {1} samples {2:N3} s (limit {3} s)" -f $NtpServer[0], $offsets.Count, $worst, $MaxOffsetSeconds)
}
if ($failed) { throw 'Some settings did not take effect (FAIL above).' }
