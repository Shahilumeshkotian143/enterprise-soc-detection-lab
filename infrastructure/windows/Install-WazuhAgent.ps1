#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs the Wazuh agent on a Windows lab endpoint and connects it to the lab manager.

.DESCRIPTION
    Downloads the official agent MSI from packages.wazuh.com (or uses one you supply),
    checks its Authenticode signature, installs it silently with the manager address and
    agent group, starts the WazuhSvc service and waits until the agent's state file reports
    a connection. The agent then receives the "windows" group configuration from the manager
    (Sysmon, PowerShell, Defender and Firewall channels; see
    infrastructure/wazuh/agent-groups/windows/agent.conf).

    Install Sysmon (Install-Sysmon.ps1) and run Set-LabLogging.ps1 first: the agent
    subscribes to each event channel when it starts and does not retry a channel that did
    not exist then (Wazuh 4.14.11 source, src/logcollector/read_win_event_channel.c).

    Running it again on a machine that already has this version only checks the service.

.PARAMETER Manager
    Address of the Wazuh manager on the lab network.

.PARAMETER Group
    Agent group to join. The group must exist (configure-manager.sh creates "windows").

.PARAMETER Version
    Agent version. Keep it equal to the manager's version (4.14.11 in this lab).

.PARAMETER MsiPath
    Use this MSI instead of downloading (for a machine without internet access).

.EXAMPLE
    .\Install-WazuhAgent.ps1 -Manager 10.10.20.5

.NOTES
    Requires an elevated session. Installs to "C:\Program Files (x86)\ossec-agent".
    Undo: Settings > Apps > Wazuh Agent > Uninstall (or msiexec /x with the same MSI).
    Docs: https://documentation.wazuh.com/4.14/installation-guide/wazuh-agent/wazuh-agent-package-windows.html
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$Manager = '10.10.20.5',
    [ValidatePattern('^[A-Za-z0-9_.-]+$')][string]$Group = 'windows',
    [ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version = '4.14.11',
    [string]$MsiPath,
    [int]$TimeoutSeconds = 120
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # the progress bar makes Invoke-WebRequest very slow in PowerShell 5.1
$installDir = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent'
$agentLog = Join-Path $installDir 'ossec.log'
# The agent rewrites this file every few seconds; its status line is 'pending',
# 'connected' or 'disconnected' (Wazuh 4.14.11 source, src/client-agent/state.c).
$stateFile = Join-Path $installDir 'wazuh-agent.state'

function Get-InstalledAgentVersion {
    $keys = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    $entry = Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -eq 'Wazuh Agent' } | Select-Object -First 1
    if ($entry) { return $entry.DisplayVersion }
}

$installed = Get-InstalledAgentVersion
if ($installed -and $installed.StartsWith($Version)) {
    Write-Output "Wazuh agent $installed is already installed."
}
else {
    if (-not $MsiPath) {
        $url = "https://packages.wazuh.com/4.x/windows/wazuh-agent-$Version-1.msi"
        $MsiPath = Join-Path $env:TEMP "wazuh-agent-$Version-1.msi"
        Write-Output "Downloading $url"
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $url -OutFile $MsiPath -UseBasicParsing
    }
    if (-not (Test-Path $MsiPath)) { throw "MSI not found: $MsiPath" }

    # A valid signature shows the file is the publisher's and unchanged since signing.
    $signature = Get-AuthenticodeSignature -FilePath $MsiPath
    if ($signature.Status -ne 'Valid') {
        throw "The MSI signature is not valid ($($signature.Status)): refusing to install $MsiPath"
    }
    $hash = (Get-FileHash -Algorithm SHA256 -Path $MsiPath).Hash
    Write-Output "MSI signed by: $($signature.SignerCertificate.Subject)"
    Write-Output "MSI SHA-256:   $hash"

    if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Install Wazuh agent $Version (manager $Manager, group $Group)")) {
        $msiLog = Join-Path $env:TEMP 'wazuh-agent-install.log'
        $arguments = @('/i', "`"$MsiPath`"", '/qn', '/l*v', "`"$msiLog`"",
                       "WAZUH_MANAGER=$Manager", "WAZUH_REGISTRATION_SERVER=$Manager",
                       "WAZUH_AGENT_GROUP=$Group", "WAZUH_AGENT_NAME=$($env:COMPUTERNAME.ToLowerInvariant())")
        $process = Start-Process -FilePath msiexec.exe -ArgumentList $arguments -Wait -PassThru
        if ($process.ExitCode -notin 0, 3010) {
            throw "msiexec failed with exit code $($process.ExitCode); see $msiLog"
        }
        Write-Output "Installed (msiexec exit code $($process.ExitCode))."
    }
}

if (-not $WhatIfPreference) {
    $service = Get-Service -Name WazuhSvc -ErrorAction Stop
    if ($service.Status -ne 'Running') { Start-Service -Name WazuhSvc }

    # Verification: wait until the agent's state file reports a connection to the manager.
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        Start-Sleep -Seconds 5
        $connected = Select-String -Path $stateFile -Pattern "^status='connected'" -ErrorAction SilentlyContinue
    } until ($connected -or (Get-Date) -gt $deadline)
    if (-not $connected) {
        Get-Content $stateFile -ErrorAction SilentlyContinue
        Get-Content $agentLog -Tail 20 -ErrorAction SilentlyContinue
        throw "The agent did not report a connection within $TimeoutSeconds s (state file: $stateFile, log: $agentLog)."
    }
    Write-Output "Agent service: $((Get-Service WazuhSvc).Status); $stateFile reports status='connected'."
}
