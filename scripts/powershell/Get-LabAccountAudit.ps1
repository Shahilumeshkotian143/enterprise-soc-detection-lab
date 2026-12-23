#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Audits the local accounts of a Windows machine and the members of its privileged groups, and flags the usual weaknesses.

.DESCRIPTION
    Attackers who reach a machine look for accounts they can use or add. This audit lists
    every local account and the members of five privileged groups, then reports:

      FAIL  the Guest account (RID 501) is enabled
      WARN  the built-in Administrator (RID 500) is enabled (well-known name and RID, the
            first account password attacks try)
      WARN  DefaultAccount (RID 503) or WDAGUtilityAccount (RID 504) is enabled (both are
            disabled on a normal installation)
      WARN  an enabled account does not require a password (it may have an empty one)
      WARN  an enabled account has not logged on for more than -DormantDays days
      WARN  an account or group member carries the lab test prefix "soclab-" (left over
            from a test: Clear-LabTest.ps1 removes it)
      WARN  a member of Administrators is not in -ExpectedAdministrators (when given)
      INFO  an enabled account whose password never expires, or that never logged on

    Privileged groups, by well-known SID (names differ by language): Administrators
    (S-1-5-32-544), Remote Desktop Users (S-1-5-32-555), Remote Management Users
    (S-1-5-32-580), Backup Operators (S-1-5-32-551), Event Log Readers (S-1-5-32-573).

    Read-only. Local accounts only; domain accounts are audited on a domain controller.

.PARAMETER ExpectedAdministrators
    Account names that are meant to be in Administrators (for example Administrator,
    socadmin). Without it, members are listed but not judged.

.PARAMETER DormantDays
    An enabled account without a logon for longer than this is reported.

.PARAMETER JsonPath
    Also write the accounts, the group members and the findings to this JSON file.

.EXAMPLE
    .\Get-LabAccountAudit.ps1 -ExpectedAdministrators Administrator, socadmin

.NOTES
    Requires an elevated session. Exit code 1 if a FAIL finding exists, otherwise 0.
#>
[CmdletBinding()]
param(
    [string[]]$ExpectedAdministrators,
    [ValidateRange(1, 3650)][int]$DormantDays = 90,
    [string]$JsonPath
)
$ErrorActionPreference = 'Stop'
$prefix = 'soclab-'

$groups = @(
    @{ Sid = 'S-1-5-32-544'; Why = 'full control of the machine' }
    @{ Sid = 'S-1-5-32-555'; Why = 'may log on over Remote Desktop' }
    @{ Sid = 'S-1-5-32-580'; Why = 'may use remote management (WinRM)' }
    @{ Sid = 'S-1-5-32-551'; Why = 'may read any file through backup rights' }
    @{ Sid = 'S-1-5-32-573'; Why = 'may read the event logs' }
)

$findings = New-Object System.Collections.Generic.List[object]
function Add-Finding([string]$Status, [string]$Subject, [string]$Detail) {
    $findings.Add([pscustomobject]@{ status = $Status; subject = $Subject; detail = $Detail })
}

function Get-GroupMemberList([string]$Sid) {
    # ADSI rather than Get-LocalGroupMember, which fails when a member's SID no longer resolves.
    $group = Get-LocalGroup -SID $Sid -ErrorAction SilentlyContinue
    if (-not $group) { return $null }
    $adsi = [ADSI]"WinNT://$env:COMPUTERNAME/$($group.Name),group"
    $members = foreach ($member in @($adsi.psbase.Invoke('Members'))) {
        $type = $member.GetType()
        $bytes = $type.InvokeMember('objectSid', 'GetProperty', $null, $member, $null)
        $memberSid = (New-Object System.Security.Principal.SecurityIdentifier($bytes, 0)).Value
        $path = $type.InvokeMember('ADsPath', 'GetProperty', $null, $member, $null)
        [pscustomobject]@{ name = $type.InvokeMember('Name', 'GetProperty', $null, $member, $null); sid = $memberSid; path = $path }
    }
    [pscustomobject]@{ group = $group.Name; sid = $Sid; members = @($members) }
}

$now = Get-Date
$accounts = foreach ($user in Get-LocalUser) {
    $rid = [int]($user.SID.Value -split '-')[-1]
    $lastLogon = $user.LastLogon
    $entry = [pscustomobject]@{
        name                   = $user.Name
        enabled                = $user.Enabled
        rid                    = $rid
        last_logon_utc         = if ($lastLogon) { $lastLogon.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") } else { $null }
        password_last_set_utc  = if ($user.PasswordLastSet) { $user.PasswordLastSet.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") } else { $null }
        password_required      = $user.PasswordRequired
        password_never_expires = ($null -eq $user.PasswordExpires)
        description            = $user.Description
    }
    if ($user.Name.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        Add-Finding 'WARN' $user.Name "lab test account left behind (Clear-LabTest.ps1 removes it)"
    }
    switch ($rid) {
        501 { if ($user.Enabled) { Add-Finding 'FAIL' $user.Name 'the Guest account is enabled' } }
        500 { if ($user.Enabled) { Add-Finding 'WARN' $user.Name 'the built-in Administrator (RID 500) is enabled' } }
        { $_ -in 503, 504 } { if ($user.Enabled) { Add-Finding 'WARN' $user.Name "built-in account RID $rid is enabled (disabled on a normal installation)" } }
    }
    if ($user.Enabled) {
        if (-not $user.PasswordRequired) { Add-Finding 'WARN' $user.Name 'enabled account that does not require a password' }
        if (-not $lastLogon) { Add-Finding 'INFO' $user.Name 'enabled account that has never logged on' }
        elseif (($now - $lastLogon).TotalDays -gt $DormantDays) {
            Add-Finding 'WARN' $user.Name ("enabled account without a logon for {0} days" -f [int]($now - $lastLogon).TotalDays)
        }
        if ($null -eq $user.PasswordExpires) { Add-Finding 'INFO' $user.Name 'password never expires' }
    }
    $entry
}

$memberships = foreach ($group in $groups) {
    $list = Get-GroupMemberList -Sid $group.Sid
    if (-not $list) { continue }
    foreach ($member in $list.members) {
        if ($member.name -and $member.name.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            Add-Finding 'WARN' "$($list.group)\$($member.name)" 'lab test account in a privileged group'
        }
    }
    if ($group.Sid -eq 'S-1-5-32-544' -and $ExpectedAdministrators) {
        foreach ($member in $list.members) {
            if ($ExpectedAdministrators -notcontains $member.name) {
                Add-Finding 'WARN' "$($list.group)\$($member.name)" "member of Administrators that is not in -ExpectedAdministrators ($($member.path))"
            }
        }
    }
    $list | Add-Member -NotePropertyName why -NotePropertyValue $group.Why -PassThru
}

Write-Output 'Local accounts'
$accounts | Format-Table -AutoSize -Property name, enabled, rid, last_logon_utc, password_required, password_never_expires | Out-String -Width 200 | Write-Output
Write-Output 'Privileged groups'
foreach ($list in $memberships) {
    $names = if ($list.members.Count) { ($list.members | ForEach-Object { $_.name }) -join ', ' } else { '(empty)' }
    Write-Output ('  {0} ({1}; {2}): {3}' -f $list.group, $list.sid, $list.why, $names)
}
Write-Output 'Findings'
if ($findings.Count -eq 0) { Write-Output '  none' }
foreach ($finding in $findings) { Write-Output ('  {0,-4} {1}: {2}' -f $finding.status, $finding.subject, $finding.detail) }

if ($JsonPath) {
    $report = [ordered]@{
        computer   = $env:COMPUTERNAME
        audited_at = $now.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
        tool       = 'scripts/powershell/Get-LabAccountAudit.ps1'
        accounts   = @($accounts)
        groups     = @($memberships)
        findings   = $findings
    }
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($JsonPath)
    [System.IO.File]::WriteAllText($full, ($report | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding($false)))
    Write-Output "Wrote $full"
}
if (@($findings | Where-Object { $_.status -eq 'FAIL' }).Count -gt 0) { exit 1 }
