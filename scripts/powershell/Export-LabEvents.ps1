#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Copies the Windows event logs of the last hours into an evidence folder, with a SHA-256 for every file, before anything on the machine is changed.

.DESCRIPTION
    The playbooks say: preserve evidence before containment or clean-up, because clean-up
    destroys it. This script exports each channel with wevtutil to an .evtx file, the
    native format, which keeps every field and opens in Event Viewer on any Windows machine.
    Only events from the last -Hours hours are exported.

    It then writes manifest.json: the machine, who collected the logs and when, the time
    window, and for every file the channel, the number of events, the first and last event
    time and the SHA-256. With -Zip it also packs the folder into one archive and prints
    the archive's SHA-256, so the copy that leaves the machine can be checked later.

    The logs are only read, never cleared or changed. The evidence folder is restricted to
    Administrators and SYSTEM, because security logs contain user names, command lines and
    addresses. A channel that does not exist or is disabled is recorded in the manifest
    with the reason, not silently skipped.

.PARAMETER Hours
    Export events from this many hours back to now.

.PARAMETER Channel
    The channels to export. The default covers the lab's detections plus the logs an
    investigation usually needs (scheduled tasks, RDP sessions, WMI, BITS).

.PARAMETER OutputDirectory
    A folder that does not exist yet. Default: C:\ProgramData\soclab\evidence\<computer>-<UTC time>.

.PARAMETER Zip
    Also create <OutputDirectory>.zip.

.EXAMPLE
    .\Export-LabEvents.ps1 -Hours 24 -Zip

.EXAMPLE
    .\Export-LabEvents.ps1 -Hours 2 -Channel Security, Microsoft-Windows-Sysmon/Operational

.NOTES
    Requires an elevated session (the Security log). The export can be as large as the logs
    themselves: check the free disk space first (Get-LabHealth.ps1 shows it). Changes:
    creates the output folder (and the archive) only.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 8760)][int]$Hours = 24,
    [ValidateNotNullOrEmpty()][string[]]$Channel = @(
        'Security', 'System', 'Application', 'Windows PowerShell',
        'Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-Sysmon/Operational',
        'Microsoft-Windows-Windows Defender/Operational', 'Microsoft-Windows-TaskScheduler/Operational',
        'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',
        'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall',
        'Microsoft-Windows-WMI-Activity/Operational', 'Microsoft-Windows-Bits-Client/Operational'
    ),
    [string]$OutputDirectory,
    [switch]$Zip
)
$ErrorActionPreference = 'Stop'

function Measure-EvtxFile([string]$Path) {
    # EventLogReader does not render messages, so counting is fast even for large files.
    $query = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($Path, [System.Diagnostics.Eventing.Reader.PathType]::FilePath)
    $reader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($query)
    $count = 0; $first = $null; $last = $null
    try {
        while ($null -ne ($record = $reader.ReadEvent())) {
            $count++
            $time = $record.TimeCreated
            if ($null -ne $time) {
                if ($null -eq $first -or $time -lt $first) { $first = $time }
                if ($null -eq $last -or $time -gt $last) { $last = $time }
            }
            $record.Dispose()
        }
    }
    finally { $reader.Dispose() }
    [pscustomobject]@{ Count = $count; First = $first; Last = $last }
}

function Format-Utc($Time) {
    if ($null -eq $Time) { return $null }
    return $Time.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
}

$now = Get-Date
if (-not $OutputDirectory) {
    $OutputDirectory = Join-Path $env:ProgramData ('soclab\evidence\{0}-{1}' -f $env:COMPUTERNAME, $now.ToUniversalTime().ToString("yyyyMMdd'T'HHmmss'Z'"))
}
$OutputDirectory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
if (Test-Path -Path $OutputDirectory) { throw "$OutputDirectory already exists: choose a new folder, so earlier evidence is never overwritten." }

New-Item -ItemType Directory -Path $OutputDirectory | Out-Null
# Administrators and SYSTEM only (by SID, so it works in every language).
& icacls.exe $OutputDirectory /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed on $OutputDirectory (exit code $LASTEXITCODE)." }

# Event Viewer's own filter syntax for "the last N milliseconds".
$milliseconds = [int64]$Hours * 3600 * 1000
$query = "*[System[TimeCreated[timediff(@SystemTime) <= $milliseconds]]]"
$files = New-Object System.Collections.Generic.List[object]
foreach ($name in $Channel) {
    $entry = [ordered]@{ channel = $name; file = $null; events = 0; first_event_utc = $null; last_event_utc = $null; sha256 = $null; note = $null }
    try { $log = Get-WinEvent -ListLog $name }
    catch { $log = $null }
    if (-not $log) {
        $entry.note = 'channel does not exist on this machine'
    }
    else {
        $fileName = ($name -replace '[\\/:*?"<>| ]', '_') + '.evtx'
        $path = Join-Path $OutputDirectory $fileName
        & wevtutil.exe epl $name $path "/q:$query"
        if ($LASTEXITCODE -ne 0) { throw "wevtutil epl failed for $name (exit code $LASTEXITCODE)." }
        $measure = Measure-EvtxFile -Path $path
        $entry.file = $fileName
        $entry.events = $measure.Count
        $entry.first_event_utc = Format-Utc $measure.First
        $entry.last_event_utc = Format-Utc $measure.Last
        $entry.sha256 = (Get-FileHash -Path $path -Algorithm SHA256).Hash.ToLowerInvariant()
        if (-not $log.IsEnabled) { $entry.note = 'channel is disabled, so it holds only older events or none' }
    }
    $files.Add((New-Object -TypeName PSObject -Property $entry))
    Write-Output ('{0,8} events  {1}{2}' -f $entry.events, $name, $(if ($entry.note) { "  ($($entry.note))" } else { '' }))
}

$manifest = [ordered]@{
    computer         = $env:COMPUTERNAME
    collected_by     = "$env:USERDOMAIN\$env:USERNAME"
    collected_at_utc = Format-Utc $now
    window_hours     = $Hours
    window_start_utc = Format-Utc $now.AddHours(-$Hours)
    query            = $query
    tool             = 'scripts/powershell/Export-LabEvents.ps1'
    files            = $files
}
$manifestPath = Join-Path $OutputDirectory 'manifest.json'
[System.IO.File]::WriteAllText($manifestPath, ($manifest | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding($false)))
Write-Output "Evidence folder: $OutputDirectory"
Write-Output ("manifest.json SHA-256: {0}" -f (Get-FileHash -Path $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant())

if ($Zip) {
    $archive = "$OutputDirectory.zip"
    Compress-Archive -Path (Join-Path $OutputDirectory '*') -DestinationPath $archive
    # The archive sits outside the restricted folder, so it gets the same restriction.
    & icacls.exe $archive /inheritance:r /grant:r '*S-1-5-32-544:F' '*S-1-5-18:F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed on $archive (exit code $LASTEXITCODE)." }
    Write-Output ("Archive: {0}  SHA-256: {1}" -f $archive, (Get-FileHash -Path $archive -Algorithm SHA256).Hash.ToLowerInvariant())
}
