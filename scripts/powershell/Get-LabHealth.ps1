#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Health check of a Windows lab endpoint: lab services, the Wazuh agent, disk, memory, event logs, time, pending restarts and the path to the manager.

.DESCRIPTION
    A detection lab fails quietly: a stopped agent or a full log produces no alert, which
    looks exactly like "nothing happened". Run this before a test session and whenever
    results look odd.

      Services    WazuhSvc and Sysmon must run (FAIL); EventLog must run (FAIL); sshd (lab
                  management) and WinDefend give a warning when stopped.
      Agent       the state file says "connected"; the last 200 lines of ossec.log are
                  searched for ERROR and CRITICAL lines (warning; the newest is shown).
      Disk        free space on the system drive: WARN below 10 GB, FAIL below 2 GB.
      Memory      available physical memory: WARN below 500 MB.
      Event logs  Security, Sysmon and PowerShell: size, maximum, how full, retention
                  mode and how far back the oldest event goes. A full log that holds less
                  than 24 hours loses evidence before anyone looks (WARN). An oldest record
                  dated in the future was written while the clock was wrong, for example
                  during Windows Setup, so the log's times cannot all be trusted (WARN).
      Time        time zone (the lab uses UTC, so endpoint and SIEM times line up) and the
                  time source from w32tm (information only). The lab's Windows VM keeps
                  time with Windows Time (see Set-LabTime.ps1); whether VBoxService runs is
                  shown because the Guest Additions can also set the clock.
      Restart     whether Windows is waiting for a restart (information).
      Manager     TCP 1514 (events) and 1515 (enrolment) on the manager can be reached.

    Read-only.

.PARAMETER ManagerAddress
    The Wazuh manager.

.PARAMETER AgentDirectory
    The Wazuh agent's installation folder.

.PARAMETER JsonPath
    Also write the results to this JSON file (UTF-8 without a byte order mark).

.EXAMPLE
    .\Get-LabHealth.ps1

.EXAMPLE
    .\Get-LabHealth.ps1 -ManagerAddress 10.10.20.5 -JsonPath C:\ProgramData\soclab\health.json

.NOTES
    Requires an elevated session (Security log, agent folder). Exit code 1 if any check
    fails (FAIL), otherwise 0.
#>
[CmdletBinding()]
param(
    [string]$ManagerAddress = '10.10.20.5',
    [string]$AgentDirectory = (Join-Path ${env:ProgramFiles(x86)} 'ossec-agent'),
    [string]$JsonPath
)
$ErrorActionPreference = 'Stop'

$results = New-Object System.Collections.Generic.List[object]
function Add-Result([string]$Status, [string]$Check, [string]$Detail) {
    $results.Add([pscustomobject]@{ status = $Status; check = $Check; detail = $Detail })
    Write-Output ('{0,-4} {1,-36} {2}' -f $Status, $Check, $Detail)
}

function Test-TcpPort([string]$HostName, [int]$Port, [int]$TimeoutMs = 3000) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $attempt = $client.BeginConnect($HostName, $Port, $null, $null)
        if (-not $attempt.AsyncWaitHandle.WaitOne($TimeoutMs)) { return $false }
        $client.EndConnect($attempt)
        return $true
    }
    catch { return $false }
    finally { $client.Close() }
}

# Services. Sysmon's service is Sysmon64 when installed with Sysmon64.exe, else Sysmon.
$services = @(
    @{ Names = @('WazuhSvc'); Label = 'Wazuh agent (WazuhSvc)'; Missing = 'FAIL' }
    @{ Names = @('Sysmon64', 'Sysmon'); Label = 'Sysmon'; Missing = 'FAIL' }
    @{ Names = @('EventLog'); Label = 'Windows Event Log'; Missing = 'FAIL' }
    @{ Names = @('sshd'); Label = 'OpenSSH server (lab management)'; Missing = 'WARN' }
    @{ Names = @('WinDefend'); Label = 'Microsoft Defender Antivirus'; Missing = 'WARN' }
)
foreach ($entry in $services) {
    $service = Get-Service -Name $entry.Names -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $service) { Add-Result $entry.Missing "service $($entry.Label)" 'not installed' }
    elseif ($service.Status -ne 'Running') { Add-Result $entry.Missing "service $($entry.Label)" "$($service.Name) is $($service.Status)" }
    else { Add-Result 'OK' "service $($entry.Label)" "$($service.Name) is running ($($service.StartType))" }
}

# Agent connection (the file holds key='value' lines; only "status" is relied on).
$stateFile = Join-Path $AgentDirectory 'wazuh-agent.state'
if (Test-Path -Path $stateFile) {
    $status = (Select-String -Path $stateFile -Pattern "^status='(?<value>[^']*)'" | Select-Object -First 1)
    $value = if ($status) { $status.Matches[0].Groups['value'].Value } else { '(no status line)' }
    $age = [int]((Get-Date) - (Get-Item -Path $stateFile).LastWriteTime).TotalSeconds
    $result = if ($value -eq 'connected') { 'OK' } else { 'FAIL' }
    Add-Result $result 'agent connection' "status '$value' (state file written $age s ago)"
}
else {
    Add-Result 'FAIL' 'agent connection' "no state file at $stateFile"
}
$agentLog = Join-Path $AgentDirectory 'ossec.log'
if (Test-Path -Path $agentLog) {
    $problems = @(Get-Content -Path $agentLog -Tail 200 | Select-String -Pattern '\b(ERROR|CRITICAL):')
    if ($problems.Count -eq 0) { Add-Result 'OK' 'agent log' 'no ERROR or CRITICAL in the last 200 lines' }
    else { Add-Result 'WARN' 'agent log' "$($problems.Count) ERROR/CRITICAL line(s) in the last 200; newest: $($problems[-1].Line.Trim())" }
}

# Disk and memory.
$systemDrive = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'"
$freeGB = [math]::Round($systemDrive.FreeSpace / 1GB, 1)
$diskStatus = if ($freeGB -lt 2) { 'FAIL' } elseif ($freeGB -lt 10) { 'WARN' } else { 'OK' }
Add-Result $diskStatus "disk $env:SystemDrive" ("{0} GB free of {1} GB" -f $freeGB, [math]::Round($systemDrive.Size / 1GB, 1))
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$freeMB = [math]::Round($os.FreePhysicalMemory / 1KB)   # FreePhysicalMemory is in KB
$memoryStatus = if ($freeMB -lt 500) { 'WARN' } else { 'OK' }
Add-Result $memoryStatus 'memory' ("{0} MB available of {1} MB" -f $freeMB, [math]::Round($os.TotalVisibleMemorySize / 1KB))
Add-Result 'INFO' 'last start' ("{0:yyyy-MM-dd'T'HH:mm:ss'Z'}" -f $os.LastBootUpTime.ToUniversalTime())

# Event logs: capacity and how much history they hold.
foreach ($name in 'Security', 'Microsoft-Windows-Sysmon/Operational', 'Microsoft-Windows-PowerShell/Operational') {
    try { $log = Get-WinEvent -ListLog $name }
    catch { Add-Result 'WARN' "log $name" 'does not exist'; continue }
    $percent = if ($log.MaximumSizeInBytes) { [math]::Round(100 * $log.FileSize / $log.MaximumSizeInBytes) } else { 0 }
    $oldest = Get-WinEvent -LogName $name -MaxEvents 1 -Oldest -ErrorAction SilentlyContinue
    $now = Get-Date
    $size = "{0} MB of {1} MB ({2}%), {3}, {4} records" -f [math]::Round($log.FileSize / 1MB, 1),
        [math]::Round($log.MaximumSizeInBytes / 1MB), $percent, $log.LogMode, $log.RecordCount
    if ($oldest -and $oldest.TimeCreated -gt $now) {
        # Seen on corp-ws01: records from Windows Setup, written before the clock was right.
        $when = $oldest.TimeCreated.ToUniversalTime().ToString('u')
        Add-Result 'WARN' "log $name" "$size, oldest record dated $when, in the future (written while the clock was wrong)"
        continue
    }
    $hours = if ($oldest) { [math]::Round(($now - $oldest.TimeCreated).TotalHours, 1) } else { 0 }
    $status = if ($percent -ge 90 -and $log.LogMode -eq 'Circular' -and $hours -lt 24) { 'WARN' } else { 'OK' }
    Add-Result $status "log $name" "$size, oldest $hours h ago"
}

# Time.
$zone = (Get-TimeZone).Id
Add-Result $(if ($zone -eq 'UTC') { 'OK' } else { 'WARN' }) 'time zone' "$zone (the lab uses UTC)"
# In Windows PowerShell 5.1, 2>&1 on a program that writes to stderr is a terminating error
# under 'Stop', so the call runs under 'Continue' and its lines are kept as text.
$ErrorActionPreference = 'Continue'
$w32tm = @(& w32tm.exe /query /status 2>&1 | ForEach-Object { "$_" })
$ErrorActionPreference = 'Stop'
$source = ($w32tm | Select-String -Pattern '^Source:' | Select-Object -First 1)
$sourceText = if ($source) { $source.Line.Trim() } else { "w32tm: $($w32tm | Select-Object -First 1)" }
$guestAdditions = Get-Service -Name 'VBoxService' -ErrorAction SilentlyContinue
$vboxText = if ($guestAdditions) { "VBoxService $($guestAdditions.Status)" } else { 'no VBoxService' }
Add-Result 'INFO' 'time source' "$sourceText; $vboxText"

# Pending restart: the usual three places Windows records it.
$pending = @()
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending += 'component servicing' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pending += 'Windows Update' }
if ((Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue)) { $pending += 'file rename operations' }
Add-Result 'INFO' 'restart pending' $(if ($pending) { 'yes: ' + ($pending -join ', ') } else { 'no' })

# The manager over the lab network.
foreach ($port in 1514, 1515) {
    $reachable = Test-TcpPort -HostName $ManagerAddress -Port $port
    Add-Result $(if ($reachable) { 'OK' } else { 'FAIL' }) "manager $ManagerAddress TCP $port" $(if ($reachable) { 'reachable' } else { 'not reachable within 3 s' })
}

if ($JsonPath) {
    $report = [ordered]@{
        computer   = $env:COMPUTERNAME
        checked_at = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
        tool       = 'scripts/powershell/Get-LabHealth.ps1'
        results    = $results
    }
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($JsonPath)
    [System.IO.File]::WriteAllText($full, ($report | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding($false)))
    Write-Output "Wrote $full"
}
if (@($results | Where-Object { $_.status -eq 'FAIL' }).Count -gt 0) { exit 1 }
