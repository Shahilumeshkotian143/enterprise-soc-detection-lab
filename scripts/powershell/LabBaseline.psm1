<#
    Shared by Initialize-LabTest.ps1 and Clear-LabTest.ps1.

    Lists the objects that attack simulations typically add to a Windows machine: local
    users, members of the local Administrators group, scheduled tasks, services, Run and
    RunOnce values, Startup folder files, WMI event subscriptions and firewall rules. Each
    object is reduced to one key string, so a baseline can be saved as JSON and compared
    with the machine later.
#>
$script:RunKeys = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
)
$script:AdministratorsSid = 'S-1-5-32-544'

function Get-LabAdministratorsMember {
    <# Members of the local Administrators group as Name and SID. Uses ADSI because
       Get-LocalGroupMember fails on a group that holds a SID which no longer resolves. #>
    $group = Get-LocalGroup -SID $script:AdministratorsSid
    $adsi = [ADSI]"WinNT://$env:COMPUTERNAME/$($group.Name),group"
    foreach ($member in @($adsi.psbase.Invoke('Members'))) {
        $type = $member.GetType()
        $name = $type.InvokeMember('Name', 'GetProperty', $null, $member, $null)
        $bytes = $type.InvokeMember('objectSid', 'GetProperty', $null, $member, $null)
        [pscustomobject]@{ Name = $name; Sid = (New-Object System.Security.Principal.SecurityIdentifier($bytes, 0)).Value }
    }
}

function Get-LabObject {
    <# Every object of the kinds above, as objects with Kind, Key (what the baseline stores),
       Name (what the lab prefix is matched against) and Source (what removal needs). #>
    foreach ($user in Get-LocalUser) {
        [pscustomobject]@{ Kind = 'user'; Key = $user.Name; Name = $user.Name; Source = $user }
    }
    foreach ($member in Get-LabAdministratorsMember) {
        [pscustomobject]@{ Kind = 'administrator'; Key = $member.Sid; Name = $member.Name; Source = $member }
    }
    foreach ($task in Get-ScheduledTask) {
        [pscustomobject]@{ Kind = 'scheduled task'; Key = $task.TaskPath + $task.TaskName; Name = $task.TaskName; Source = $task }
    }
    foreach ($service in Get-CimInstance -ClassName Win32_Service) {
        [pscustomobject]@{ Kind = 'service'; Key = $service.Name; Name = $service.Name; Source = $service }
    }
    foreach ($key in $script:RunKeys) {
        $item = Get-Item -Path $key -ErrorAction SilentlyContinue
        if (-not $item) { continue }
        foreach ($valueName in $item.GetValueNames()) {
            if (-not $valueName) { continue }   # the unnamed default value
            [pscustomobject]@{ Kind = 'run value'; Key = "$key\$valueName"; Name = $valueName; Source = [pscustomobject]@{ Path = $key; Name = $valueName } }
        }
    }
    foreach ($folder in [Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup')) {
        if (-not $folder -or -not (Test-Path -Path $folder)) { continue }
        foreach ($file in Get-ChildItem -Path $folder -Force -File) {
            [pscustomobject]@{ Kind = 'startup file'; Key = $file.FullName; Name = $file.Name; Source = $file }
        }
    }
    foreach ($class in '__EventFilter', '__EventConsumer') {
        foreach ($instance in @(Get-CimInstance -Namespace 'root/subscription' -ClassName $class -ErrorAction SilentlyContinue)) {
            $kind = if ($class -eq '__EventFilter') { 'WMI filter' } else { 'WMI consumer' }
            [pscustomobject]@{ Kind = $kind; Key = "$($instance.CimClass.CimClassName):$($instance.Name)"; Name = $instance.Name; Source = $instance }
        }
    }
    foreach ($rule in Get-NetFirewallRule) {
        [pscustomobject]@{ Kind = 'firewall rule'; Key = $rule.Name; Name = $rule.DisplayName; Source = $rule }
    }
}

function New-LabBaseline {
    <# The baseline as an ordered dictionary: one list of keys per kind. #>
    $baseline = [ordered]@{
        taken_at_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
        computer     = $env:COMPUTERNAME
        taken_by     = "$env:USERDOMAIN\$env:USERNAME"
        objects      = [ordered]@{}
    }
    foreach ($group in (Get-LabObject | Group-Object -Property Kind)) {
        $baseline.objects[$group.Name] = @($group.Group | ForEach-Object { $_.Key })
    }
    return $baseline
}

Export-ModuleMember -Function Get-LabAdministratorsMember, Get-LabObject, New-LabBaseline
