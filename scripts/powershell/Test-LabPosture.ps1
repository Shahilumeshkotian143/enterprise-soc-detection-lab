#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Read-only security posture check of a Windows endpoint: protections that are on or off, and the logging the lab's detections rely on.

.DESCRIPTION
    Detections are the second line: the first is a machine that is hard to attack. Each
    check reports PASS, WARN, FAIL or INFO with the value found and one line on why it
    matters. Nothing is changed; fixing a finding is a deliberate, separate step.

      Microsoft Defender   service, antivirus and real-time protection on (FAIL if off);
                           signatures older than 7 days (WARN); tamper protection (INFO)
      Firewall             every profile enabled (FAIL if off); inbound default not Allow
      SMB                  SMBv1 server off (FAIL if on); signing required (WARN if not)
      Remote Desktop       if enabled, Network Level Authentication required (WARN if not)
      UAC                  User Account Control on (FAIL if off)
      LSA protection       LSASS runs as a protected process (WARN if not)
      WDigest              no plain-text credentials in memory (FAIL if enabled)
      LLMNR                multicast name resolution off by policy (WARN if not)
      PowerShell 2.0       the old engine is absent or disabled (WARN if enabled: it runs
                           without script block logging)
      Logging              script block logging, command line in 4688, Sysmon running
      Secure Boot, TPM     (INFO; often unavailable in VMs)
      Updates              newest installed update (WARN if older than 45 days)

.PARAMETER JsonPath
    Also write the results to this JSON file (UTF-8 without a byte order mark).

.EXAMPLE
    .\Test-LabPosture.ps1

.NOTES
    Requires an elevated session. Exit code 1 if any check fails (FAIL), otherwise 0.
    The lab VMs are deliberately ordinary: findings are expected and are a teaching aid,
    not a hardening baseline for production.
#>
[CmdletBinding()]
param(
    [string]$JsonPath
)
$ErrorActionPreference = 'Stop'

$results = New-Object System.Collections.Generic.List[object]
function Add-Result([string]$Status, [string]$Check, $Value, [string]$Why) {
    $results.Add([pscustomobject]@{ status = $Status; check = $Check; value = "$Value"; why = $Why })
    Write-Output ('{0,-4} {1,-34} {2,-28} {3}' -f $Status, $Check, "$Value", $Why)
}
function Get-RegistryValue([string]$Path, [string]$Name) {
    $item = Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue
    if ($item) { return $item.$Name } else { return $null }
}

# Microsoft Defender.
try {
    $mp = Get-MpComputerStatus
    foreach ($property in 'AMServiceEnabled', 'AntivirusEnabled', 'RealTimeProtectionEnabled') {
        Add-Result $(if ($mp.$property) { 'PASS' } else { 'FAIL' }) "Defender $property" $mp.$property 'malware protection must be running'
    }
    $age = $mp.AntivirusSignatureAge
    Add-Result $(if ($age -le 7) { 'PASS' } else { 'WARN' }) 'Defender signature age (days)' $age 'old signatures miss new malware'
    Add-Result 'INFO' 'Defender IsTamperProtected' $mp.IsTamperProtected 'tamper protection stops attackers from turning Defender off'
}
catch {
    Add-Result 'FAIL' 'Defender status' 'unavailable' "Get-MpComputerStatus failed: $($_.Exception.Message)"
}

# Firewall.
foreach ($fwProfile in Get-NetFirewallProfile) {
    Add-Result $(if ($fwProfile.Enabled) { 'PASS' } else { 'FAIL' }) "firewall $($fwProfile.Name) enabled" $fwProfile.Enabled 'the host firewall limits who can connect'
    $inbound = $fwProfile.DefaultInboundAction
    Add-Result $(if ("$inbound" -eq 'Allow') { 'WARN' } else { 'PASS' }) "firewall $($fwProfile.Name) inbound default" $inbound 'NotConfigured means Block'
}

# SMB server.
$smb = Get-SmbServerConfiguration
Add-Result $(if ($smb.EnableSMB1Protocol) { 'FAIL' } else { 'PASS' }) 'SMBv1 server' $smb.EnableSMB1Protocol 'SMBv1 is obsolete and was used by worms such as WannaCry'
Add-Result $(if ($smb.RequireSecuritySignature) { 'PASS' } else { 'WARN' }) 'SMB server signing required' $smb.RequireSecuritySignature 'signing stops SMB relay and tampering'

# Remote Desktop.
$rdpOff = Get-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
if ($rdpOff -eq 1) {
    Add-Result 'INFO' 'Remote Desktop' 'disabled' 'nothing to check'
}
else {
    $nla = Get-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
    Add-Result $(if ($nla -eq 1) { 'PASS' } else { 'WARN' }) 'Remote Desktop NLA required' $nla 'NLA authenticates before a session is created'
}

# UAC, LSA protection, WDigest, LLMNR.
$lua = Get-RegistryValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
Add-Result $(if ($lua -eq 0) { 'FAIL' } else { 'PASS' }) 'UAC (EnableLUA)' $lua 'without UAC every admin process runs with full rights'
$ppl = Get-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
Add-Result $(if ($ppl -in 1, 2) { 'PASS' } else { 'WARN' }) 'LSA protection (RunAsPPL)' $ppl 'protects LSASS memory from credential dumping (DET-025)'
# An absent value is shown as "not set": WDigest then uses the safe default (off), while
# LLMNR stays on unless a policy turns it off.
$wdigest = Get-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
Add-Result $(if ($wdigest -eq 1) { 'FAIL' } else { 'PASS' }) 'WDigest UseLogonCredential' $(if ($null -eq $wdigest) { 'not set (off)' } else { $wdigest }) '1 keeps plain-text passwords in memory'
$llmnr = Get-RegistryValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
Add-Result $(if ($llmnr -eq 0) { 'PASS' } else { 'WARN' }) 'LLMNR disabled by policy' $(if ($null -eq $llmnr) { 'not set (on)' } else { $llmnr }) 'LLMNR answers can be spoofed to capture hashes'

# PowerShell 2.0 engine (removed from recent Windows 11 builds).
try {
    $ps2 = Get-WindowsOptionalFeature -Online -FeatureName 'MicrosoftWindowsPowerShellV2Root' -ErrorAction Stop
    $state = if ($ps2) { "$($ps2.State)" } else { 'absent' }
}
catch { $state = 'absent' }
Add-Result $(if ($state -eq 'Enabled') { 'WARN' } else { 'PASS' }) 'PowerShell 2.0 engine' $state 'version 2 runs without script block logging'

# Logging the detections rely on.
$sbl = Get-RegistryValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
Add-Result $(if ($sbl -eq 1) { 'PASS' } else { 'WARN' }) 'script block logging (4104)' $sbl 'PowerShell detections read 4104 (Set-LabLogging.ps1)'
$cmdLine = Get-RegistryValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled'
Add-Result $(if ($cmdLine -eq 1) { 'PASS' } else { 'WARN' }) 'command line in 4688' $cmdLine 'process detections need the command line (Set-LabLogging.ps1)'
$sysmon = Get-Service -Name 'Sysmon64', 'Sysmon' -ErrorAction SilentlyContinue | Select-Object -First 1
$sysmonState = if ($sysmon) { "$($sysmon.Name) $($sysmon.Status)" } else { 'not installed' }
Add-Result $(if ($sysmon -and $sysmon.Status -eq 'Running') { 'PASS' } else { 'FAIL' }) 'Sysmon' $sysmonState 'most endpoint detections read Sysmon events'

# Secure Boot and TPM (information: VMs often lack them).
try { $secureBoot = Confirm-SecureBootUEFI } catch { $secureBoot = "not available ($($_.Exception.Message))" }
Add-Result 'INFO' 'Secure Boot' $secureBoot 'blocks unsigned boot loaders'
try { $tpm = Get-Tpm; $tpmState = "present=$($tpm.TpmPresent) ready=$($tpm.TpmReady)" } catch { $tpmState = 'not available' }
Add-Result 'INFO' 'TPM' $tpmState 'stores keys for BitLocker and Windows Hello'

# Updates.
$newest = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object -Property InstalledOn -Descending | Select-Object -First 1
if ($newest) {
    $days = [int]((Get-Date) - $newest.InstalledOn).TotalDays
    Add-Result $(if ($days -le 45) { 'PASS' } else { 'WARN' }) 'newest update (days old)' "$days ($($newest.HotFixID))" 'unpatched systems are the most common way in'
}
else {
    Add-Result 'WARN' 'newest update' 'none with a date' 'Get-HotFix lists no installed update with a date'
}

if ($JsonPath) {
    $report = [ordered]@{
        computer   = $env:COMPUTERNAME
        checked_at = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
        tool       = 'scripts/powershell/Test-LabPosture.ps1'
        results    = $results
    }
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($JsonPath)
    [System.IO.File]::WriteAllText($full, ($report | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding($false)))
    Write-Output "Wrote $full"
}
if (@($results | Where-Object { $_.status -eq 'FAIL' }).Count -gt 0) { exit 1 }
