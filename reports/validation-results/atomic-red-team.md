# Atomic Red Team: executed tests

- Run (UTC): 2026-12-23T15:51:36Z
- Command: `python attack-simulation/atomic-red-team/run_atomic.py --state-dir <labctl state dir> --results reports/validation-results/atomic-red-team.json --markdown reports/validation-results/atomic-red-team.md`
- Framework: Invoke-AtomicRedTeam 2.3.0, powershell-yaml 0.4.12, on corp-ws01 (Windows PowerShell 5.1.26100.10248)
- Atomics library commit: `a0e3f9bc69fe` (the same commit as [atomic-mapping.md](../../attack-simulation/atomic-red-team/atomic-mapping.md))
- Mapped tests: 41. Run on corp-ws01: 11 (11 confirmed cleaned up). NOT RUN: 30. Errors: 0.

**Every test was run on the isolated Windows test VM, with the lab marker present.** The commands come from the Atomic Red Team library at the commit above; the output below is what the test printed on the VM. After each test, its own cleanup ran and this runner checked that the artefact (account, task or registry value) was gone.

## Tests run

| Scenario | Technique | Test | Name | GUID | Cleaned up |
|---|---|---|---|---|---|
| ATK-015 | T1136.001 | #5 | Create a new user in PowerShell | `bc8be0ac-475c-4fbf-9b1d-9fffd77afbde` | yes |
| ATK-015 | T1136.001 | #4 | Create a new user in a command prompt | `6657864e-0323-4206-9344-ac9cd7265a4f` | yes |
| ATK-016 | T1053.005 | #2 | Scheduled task Local | `42f53695-ad4a-4546-abb6-7d837f644a71` | yes |
| ATK-016 | T1053.005 | #4 | Powershell Cmdlet Scheduled Task | `af9fd58f-c4ac-4bf2-a9ba-224b71ff25fd` | yes |
| ATK-017 | T1136.001 | #8 | Create a new Windows admin user | `fda74566-a604-4581-a4cc-fbbe21d66559` | yes |
| ATK-019 | T1547.001 | #1 | Reg Key Run | `e55be3fd-3521-4610-9d1a-e210e42dcf05` | yes |
| ATK-021 | T1033 | #8 | User Discovery - whoami | `aab580c7-cc30-4a7c-b5a9-46a29066b022` | yes |
| ATK-021 | T1016 | #1 | System Network Configuration Discovery on Windows | `970ab6a1-0157-4f3f-9a73-ec4166754b23` | yes |
| ATK-021 | T1082 | #1 | System Information Discovery | `66703791-c902-4560-8770-42b8a91f7667` | yes |
| ATK-021 | T1049 | #1 | System Network Connections Discovery | `0940a971-809a-48f1-9c4d-b1d785e96ee5` | yes |
| ATK-021 | T1057 | #2 | Process Discovery - tasklist | `c5806a4f-62b8-4900-980b-c7ec004e9908` | yes |

## Output of each test run

### T1136.001 #5 — Create a new user in PowerShell

- GUID: `bc8be0ac-475c-4fbf-9b1d-9fffd77afbde` (scenario ATK-015, executor powershell)
- Cleaned up afterwards: yes

Prerequisite check:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

CheckPrereq's for: 
T1136.001-5 Create a new user in PowerShell

Prerequisites met: 
T1136.001-5 Create a new user in PowerShell
```

Test output:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

Executing test: 
T1136.001-5 Create a new user in PowerShell

Name                 Enabled Description
----                 ------- -----------
T1136.001_PowerShell True
Exit code: 0
Done executing test: 
T1136.001-5 Create a new user in PowerShell
```

Cleanup output:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

Executing cleanup for test: 
T1136.001-5 Create a new user in PowerShell

Done executing cleanup for test: 
T1136.001-5 Create a new user in PowerShell
```

### T1136.001 #4 — Create a new user in a command prompt

- GUID: `6657864e-0323-4206-9344-ac9cd7265a4f` (scenario ATK-015, executor command_prompt)
- Cleaned up afterwards: yes

Prerequisite check:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

CheckPrereq's for: 
T1136.001-4 Create a new user in a command prompt

Prerequisites met: 
T1136.001-4 Create a new user in a command prompt
```

Test output:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

Executing test: 
T1136.001-4 Create a new user in a command prompt

The command completed successfully.
Exit code: 0
Done executing test: 
T1136.001-4 Create a new user in a command prompt
```

Cleanup output:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

Executing cleanup for test: 
T1136.001-4 Create a new user in a command prompt

Done executing cleanup for test: 
T1136.001-4 Create a new user in a command prompt
```

### T1053.005 #2 — Scheduled task Local

- GUID: `42f53695-ad4a-4546-abb6-7d837f644a71` (scenario ATK-016, executor command_prompt)
- Cleaned up afterwards: yes

Prerequisite check:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

CheckPrereq's for: 
T1053.005-2 Scheduled task Local

Prerequisites met: 
T1053.005-2 Scheduled task Local
```

Test output:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

Executing test: 
T1053.005-2 Scheduled task Local

SUCCESS: The scheduled task "spawn" has successfully been created.
Exit code: 0
Done executing test: 
T1053.005-2 Scheduled task Local
```

Cleanup output:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

Executing cleanup for test: 
T1053.005-2 Scheduled task Local

Done executing cleanup for test: 
T1053.005-2 Scheduled task Local
```

### T1053.005 #4 — Powershell Cmdlet Scheduled Task

- GUID: `af9fd58f-c4ac-4bf2-a9ba-224b71ff25fd` (scenario ATK-016, executor powershell)
- Cleaned up afterwards: yes

Prerequisite check:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

CheckPrereq's for: 
T1053.005-4 Powershell Cmdlet Scheduled Task

Prerequisites met: 
T1053.005-4 Powershell Cmdlet Scheduled Task
```

Test output:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

Executing test: 
T1053.005-4 Powershell Cmdlet Scheduled Task

TaskPath                                       TaskName                          State     
--------                                       --------                          -----     
\                                              AtomicTask                        Ready
Exit code: 0
Done executing test: 
T1053.005-4 Powershell Cmdlet Scheduled Task
```

Cleanup output:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

Executing cleanup for test: 
T1053.005-4 Powershell Cmdlet Scheduled Task

Done executing cleanup for test: 
T1053.005-4 Powershell Cmdlet Scheduled Task
```

### T1136.001 #8 — Create a new Windows admin user

- GUID: `fda74566-a604-4581-a4cc-fbbe21d66559` (scenario ATK-017, executor command_prompt)
- Cleaned up afterwards: yes

Prerequisite check:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

CheckPrereq's for: 
T1136.001-8 Create a new Windows admin user

Prerequisites met: 
T1136.001-8 Create a new Windows admin user
```

Test output:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

Executing test: 
T1136.001-8 Create a new Windows admin user

The command completed successfully.
The command completed successfully.
Exit code: 0
Done executing test: 
T1136.001-8 Create a new Windows admin user
```

Cleanup output:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

Executing cleanup for test: 
T1136.001-8 Create a new Windows admin user

Done executing cleanup for test: 
T1136.001-8 Create a new Windows admin user
```

### T1547.001 #1 — Reg Key Run

- GUID: `e55be3fd-3521-4610-9d1a-e210e42dcf05` (scenario ATK-019, executor command_prompt)
- Cleaned up afterwards: yes

Prerequisite check:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

CheckPrereq's for: 
T1547.001-1 Reg Key Run

Prerequisites met: 
T1547.001-1 Reg Key Run
```

Test output:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

Executing test: 
T1547.001-1 Reg Key Run

The operation completed successfully.
Exit code: 0
Done executing test: 
T1547.001-1 Reg Key Run
```

Cleanup output:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

Executing cleanup for test: 
T1547.001-1 Reg Key Run

Done executing cleanup for test: 
T1547.001-1 Reg Key Run
```

### T1033 #8 — User Discovery - whoami

- GUID: `aab580c7-cc30-4a7c-b5a9-46a29066b022` (scenario ATK-021, executor command_prompt)
- Cleaned up afterwards: yes

Prerequisite check:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

CheckPrereq's for: 
T1033-8 User Discovery - whoami

Prerequisites met: 
T1033-8 User Discovery - whoami
```

Test output:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

Executing test: 
T1033-8 User Discovery - whoami

USER INFORMATION
----------------
User Name          SID                                          
================== =============================================
corp-ws01\socadmin S-1-5-21-3823632469-644568284-2299270811-1000
GROUP INFORMATION
-----------------
Group Name                                                    Type             SID          Attributes                 
                                    
============================================================= ================ ============ 
===============================================================
Everyone                                                      Well-known group S-1-1-0      Mandatory group, Enabled 
by default, Enabled group             
NT AUTHORITY\Local account and member of Administrators group Well-known group S-1-5-114    Mandatory group, Enabled 
by default, Enabled group             
BUILTIN\Administrators                                        Alias            S-1-5-32-544 Mandatory group, Enabled 
by default, Enabled group, Group owner
BUILTIN\Users                                                 Alias            S-1-5-32-545 Mandatory group, Enabled 
by default, Enabled group             
NT AUTHORITY\NETWORK                                          Well-known group S-1-5-2      Mandatory group, Enabled 
by default, Enabled group             
NT AUTHORITY\Authenticated Users                              Well-known group S-1-5-11     Mandatory group, Enabled 
by default, Enabled group             
NT AUTHORITY\This Organization                                Well-known group S-1-5-15     Mandatory group, Enabled 
by default, Enabled group             
NT AUTHORITY\Local account                                    Well-known group S-1-5-113    Mandatory group, Enabled 
by default, Enabled group             
NT AUTHORITY\NTLM Authentication                              Well-known group S-1-5-64-10  Mandatory group, Enabled 
by default, Enabled group             
Mandatory Label\High Mandatory Level                          Label            S-1-16-12288                            
                                    
PRIVILEGES INFORMATION
----------------------
Privilege Name                            Description                                                        State  
========================================= ================================================================== =======
SeIncreaseQuotaPrivilege                  Adjust memory quotas for a process                                 Enabled
SeSecurityPrivilege                       Manage auditing and security log                                   Enabled
SeTakeOwnershipPrivilege                  Take ownership of files or other objects                           Enabled
SeLoadDriverPrivilege                     Load and unload device drivers                                     Enabled
SeSystemProfilePrivilege                  Profile system performance                                         Enabled
SeSystemtimePrivilege                     Change the system time                                             Enabled
SeProfileSingleProcessPrivilege           Profile single process                                             Enabled
SeIncreaseBasePriorityPrivilege           Increase scheduling priority                                       Enabled
SeCreatePagefilePrivilege                 Create a pagefile                                                  Enabled
SeBackupPrivilege                         Back up files and directories                                      Enabled
SeRestorePrivilege                        Restore files and directories                                      Enabled
SeShutdownPrivilege                       Shut down the system                                               Enabled
SeDebugPrivilege                          Debug programs                                                     Enabled
SeSystemEnvironmentPrivilege              Modify firmware environment values                                 Enabled
SeChangeNotifyPrivilege                   Bypass traverse checking                                           Enabled
SeRemoteShutdownPrivilege                 Force shutdown from a remote system                                Enabled
SeUndockPrivilege                         Remove computer from docking station                               Enabled
SeManageVolumePrivilege                   Perform volume maintenance tasks                                   Enabled
SeImpersonatePrivilege                    Impersonate a client after authentication                          Enabled
SeCreateGlobalPrivilege                   Create global objects                                              Enabled
SeIncreaseWorkingSetPrivilege             Increase a process working set                                     Enabled
SeTimeZonePrivilege                       Change the time zone                                               Enabled
SeCreateSymbolicLinkPrivilege             Create symbolic links                                              Enabled
SeDelegateSessionUserImpersonatePrivilege Obtain an impersonation token for another user in the same session Enabled
Exit code: 0
Done executing test: 
T1033-8 User Discovery - whoami
```

Cleanup output:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

Executing cleanup for test: 
T1033-8 User Discovery - whoami

Done executing cleanup for test: 
T1033-8 User Discovery - whoami
```

### T1016 #1 — System Network Configuration Discovery on Windows

- GUID: `970ab6a1-0157-4f3f-9a73-ec4166754b23` (scenario ATK-021, executor command_prompt)
- Cleaned up afterwards: yes

Prerequisite check:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

CheckPrereq's for: 
T1016-1 System Network Configuration Discovery on Windows

Prerequisites met: 
T1016-1 System Network Configuration Discovery on Windows
```

Test output:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

Executing test: 
T1016-1 System Network Configuration Discovery on Windows

Windows IP Configuration
   Host Name . . . . . . . . . . . . : corp-ws01
   Primary Dns Suffix  . . . . . . . : 
   Node Type . . . . . . . . . . . . : Hybrid
   IP Routing Enabled. . . . . . . . : No
   WINS Proxy Enabled. . . . . . . . : No
Ethernet adapter Ethernet:
   Connection-specific DNS Suffix  . : 
   Description . . . . . . . . . . . : Intel(R) PRO/1000 MT Desktop Adapter
   Physical Address. . . . . . . . . : 08-00-27-10-01-01
   DHCP Enabled. . . . . . . . . . . : No
   Autoconfiguration Enabled . . . . : Yes
   Link-local IPv6 Address . . . . . : fe80::7317:7712:f4e0:67a4%3(Preferred) 
   IPv4 Address. . . . . . . . . . . : 10.10.20.101(Preferred) 
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 
   NetBIOS over Tcpip. . . . . . . . : Enabled
Ethernet adapter Ethernet 2:
   Connection-specific DNS Suffix  . : 
   Description . . . . . . . . . . . : Intel(R) PRO/1000 MT Desktop Adapter #2
   Physical Address. . . . . . . . . : 08-00-27-00-01-01
   DHCP Enabled. . . . . . . . . . . : Yes
   Autoconfiguration Enabled . . . . : Yes
   IPv6 Address. . . . . . . . . . . : fd00::d257:d0b1:1d73:d026(Preferred) 
   Temporary IPv6 Address. . . . . . : fd00::9dc2:82e2:83a3:d619(Preferred) 
   Link-local IPv6 Address . . . . . : fe80::8341:295e:f942:9e8%5(Preferred) 
   IPv4 Address. . . . . . . . . . . : 10.0.2.15(Preferred) 
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Lease Obtained. . . . . . . . . . : Tuesday, December 22, 2026 8:57:08 AM
   Lease Expires . . . . . . . . . . : Thursday, December 24, 2026 4:24:12 AM
   Default Gateway . . . . . . . . . : fe80::2%5
                                       10.0.2.2
   DHCP Server . . . . . . . . . . . : 10.0.2.2
   DHCPv6 IAID . . . . . . . . . . . : 168296487
   DHCPv6 Client DUID. . . . . . . . : 00-01-00-01-32-BC-3E-11-08-00-27-10-01-01
   DNS Servers . . . . . . . . . . . : 10.0.2.3
   NetBIOS over Tcpip. . . . . . . . : Enabled
Admin State    State          Type             Interface Name
-------------------------------------------------------------------------
Enabled        Connected      Dedicated        Ethernet 2
Enabled        Connected      Dedicated        Ethernet
Interface: 10.10.20.101 --- 0x3
  Internet Address      Physical Address      Type
  10.10.20.5            08-00-27-10-00-05     dynamic   
  10.10.20.255          ff-ff-ff-ff-ff-ff     static    
  224.0.0.22            01-00-5e-00-00-16     static    
  224.0.0.251           01-00-5e-00-00-fb     static    
  224.0.0.252           01-00-5e-00-00-fc     static    
  239.255.255.250       01-00-5e-7f-ff-fa     static    
Interface: 10.0.2.15 --- 0x5
  Internet Address      Physical Address      Type
  10.0.2.2              52-55-0a-00-02-02     dynamic   
  10.0.2.3              52-55-0a-00-02-03     dynamic   
  10.0.2.255            ff-ff-ff-ff-ff-ff     static    
  224.0.0.22            01-00-5e-00-00-16     static    
  224.0.0.251           01-00-5e-00-00-fb     static    
  224.0.0.252           01-00-5e-00-00-fc     static    
  239.255.255.250       01-00-5e-7f-ff-fa     static    
  255.255.255.255       ff-ff-ff-ff-ff-ff     static    
    
Ethernet 2:
Node IpAddress: [10.0.2.15] Scope Id: []
                NetBIOS Local Name Table
       Name               Type         Status
    ---------------------------------------------
    CORP-WS01      <00>  UNIQUE      Registered 
    WORKGROUP      <00>  GROUP       Registered 
    CORP-WS01      <20>  UNIQUE      Registered 
    
Ethernet:
Node IpAddress: [10.10.20.101] Scope Id: []
                NetBIOS Local Name Table
       Name               Type         Status
    ---------------------------------------------
    CORP-WS01      <00>  UNIQUE      Registered 
    WORKGROUP      <00>  GROUP       Registered 
    CORP-WS01      <20>  UNIQUE      Registered 
The following running services can be controlled:
   Server
   Workstation
The command completed successfully.
Exit code: 0
Done executing test: 
T1016-1 System Network Configuration Discovery on Windows
```

Cleanup output:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

Executing cleanup for test: 
T1016-1 System Network Configuration Discovery on Windows

Done executing cleanup for test: 
T1016-1 System Network Configuration Discovery on Windows
```

### T1082 #1 — System Information Discovery

- GUID: `66703791-c902-4560-8770-42b8a91f7667` (scenario ATK-021, executor command_prompt)
- Cleaned up afterwards: yes

Prerequisite check:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

CheckPrereq's for: 
T1082-1 System Information Discovery

Prerequisites met: 
T1082-1 System Information Discovery
```

Test output:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

Executing test: 
T1082-1 System Information Discovery

Host Name:                     CORP-WS01
OS Name:                       Microsoft Windows 11 Enterprise Evaluation
OS Version:                    10.0.26300 N/A Build 26300
OS Manufacturer:               Microsoft Corporation
OS Configuration:              Standalone Workstation
OS Build Type:                 Multiprocessor Free
Registered Owner:              N/A
Registered Organization:       N/A
Product ID:                    00329-20000-00001-AA084
Original Install Date:         12/22/2026, 2:15:52 PM
System Boot Time:              12/22/2026, 4:23:57 PM
System Manufacturer:           innotek GmbH
System Model:                  VirtualBox
System Type:                   x64-based PC
Processor(s):                  1 Processor(s) Installed.
                               [01]: AMD64 Family 25 Model 80 Stepping 0 AuthenticAMD ~3194 Mhz
BIOS Version:                  innotek GmbH VirtualBox, 12/1/2006
Windows Directory:             C:\WINDOWS
System Directory:              C:\WINDOWS\system32
Boot Device:                   \Device\HarddiskVolume2
System Locale:                 en-us;English (United States)
Input Locale:                  en-us;English (United States)
Time Zone:                     (UTC) Coordinated Universal Time
Total Physical Memory:         4,078 MB
Available Physical Memory:     1,789 MB
Virtual Memory: Max Size:      5,486 MB
Virtual Memory: Available:     3,467 MB
Virtual Memory: In Use:        2,019 MB
Page File Location(s):         C:\pagefile.sys
Domain:                        WORKGROUP
Logon Server:                  \\CORP-WS01
Hotfix(s):                     4 Hotfix(s) Installed.
                               [01]: KB5137299
                               [02]: KB5121794
                               [03]: KB5143579
                               [04]: KB5135565
Network Card(s):               2 NIC(s) Installed.
                               [01]: Intel(R) PRO/1000 MT Desktop Adapter
                                     Connection Name: Ethernet
                                     DHCP Enabled:    No
                                     IP address(es)
                                     [01]: 10.10.20.101
                                     [02]: fe80::7317:7712:f4e0:67a4
                               [02]: Intel(R) PRO/1000 MT Desktop Adapter
                                     Connection Name: Ethernet 2
                                     DHCP Enabled:    Yes
                                     DHCP Server:     10.0.2.2
                                     IP address(es)
                                     [01]: 10.0.2.15
                                     [02]: fe80::8341:295e:f942:9e8
                                     [03]: fd00::9dc2:82e2:83a3:d619
                                     [04]: fd00::d257:d0b1:1d73:d026
Virtualization-based security: Status: Not enabled
                               App Control for Business policy: Enforced
                               App Control for Business user mode policy: Audit
                               Security Features Enabled:
Hyper-V Requirements:          A hypervisor has been detected. Features required for Hyper-V will not be displayed.
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Disk\Enum
    0    REG_SZ    SCSI\Disk&Ven_VBOX&Prod_HARDDISK\4&2617aeae&0&000000
    Count    REG_DWORD    0x1
    NextInstance    REG_DWORD    0x1
Exit code: 0
Done executing test: 
T1082-1 System Information Discovery
```

Cleanup output:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

Executing cleanup for test: 
T1082-1 System Information Discovery

Done executing cleanup for test: 
T1082-1 System Information Discovery
```

### T1049 #1 — System Network Connections Discovery

- GUID: `0940a971-809a-48f1-9c4d-b1d785e96ee5` (scenario ATK-021, executor command_prompt)
- Cleaned up afterwards: yes

Prerequisite check:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

CheckPrereq's for: 
T1049-1 System Network Connections Discovery

Prerequisites met: 
T1049-1 System Network Connections Discovery
```

Test output:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

Executing test: 
T1049-1 System Network Connections Discovery

Active Connections
  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:22             0.0.0.0:0              LISTENING       2080
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       420
  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4
  TCP    0.0.0.0:5040           0.0.0.0:0              LISTENING       4444
  TCP    0.0.0.0:7680           0.0.0.0:0              LISTENING       7672
  TCP    0.0.0.0:49664          0.0.0.0:0              LISTENING       844
  TCP    0.0.0.0:49665          0.0.0.0:0              LISTENING       704
  TCP    0.0.0.0:49666          0.0.0.0:0              LISTENING       1384
  TCP    0.0.0.0:49667          0.0.0.0:0              LISTENING       2000
  TCP    0.0.0.0:49668          0.0.0.0:0              LISTENING       2728
  TCP    0.0.0.0:49670          0.0.0.0:0              LISTENING       836
  TCP    10.0.2.15:22           10.0.2.2:44407         ESTABLISHED     2080
  TCP    10.0.2.15:139          0.0.0.0:0              LISTENING       4
  TCP    10.0.2.15:52275        4.213.25.241:443       ESTABLISHED     3164
  TCP    10.0.2.15:58571        4.150.223.108:443      TIME_WAIT       0
  TCP    10.0.2.15:58572        57.155.141.122:443     ESTABLISHED     3456
  TCP    10.0.2.15:58576        57.155.141.122:443     ESTABLISHED     3456
  TCP    10.10.20.101:139       0.0.0.0:0              LISTENING       4
  TCP    10.10.20.101:64486     10.10.20.5:1514        ESTABLISHED     2604
  TCP    [::]:22                [::]:0                 LISTENING       2080
  TCP    [::]:135               [::]:0                 LISTENING       420
  TCP    [::]:445               [::]:0                 LISTENING       4
  TCP    [::]:7680              [::]:0                 LISTENING       7672
  TCP    [::]:49664             [::]:0                 LISTENING       844
  TCP    [::]:49665             [::]:0                 LISTENING       704
  TCP    [::]:49666             [::]:0                 LISTENING       1384
  TCP    [::]:49667             [::]:0                 LISTENING       2000
  TCP    [::]:49668             [::]:0                 LISTENING       2728
  TCP    [::]:49670             [::]:0                 LISTENING       836
  TCP    [::1]:42050            [::]:0                 LISTENING       4424
  UDP    0.0.0.0:123            *:*                                    2508
  UDP    0.0.0.0:5050           *:*                                    4444
  UDP    0.0.0.0:5353           *:*                                    1960
  UDP    0.0.0.0:5355           *:*                                    1960
  UDP    0.0.0.0:51707          *:*                                    1960
  UDP    0.0.0.0:53646          *:*                                    1960
  UDP    0.0.0.0:58718          *:*                                    1960
  UDP    10.0.2.15:137          *:*                                    4
  UDP    10.0.2.15:138          *:*                                    4
  UDP    10.0.2.15:1900         *:*                                    7876
  UDP    10.0.2.15:54351        *:*                                    7876
  UDP    10.10.20.101:137       *:*                                    4
  UDP    10.10.20.101:138       *:*                                    4
  UDP    10.10.20.101:1900      *:*                                    7876
  UDP    10.10.20.101:54350     *:*                                    7876
  UDP    127.0.0.1:1900         *:*                                    7876
  UDP    127.0.0.1:54352        *:*                                    7876
  UDP    127.0.0.1:63894        127.0.0.1:63894                        2964
  UDP    [::]:123               *:*                                    2508
  UDP    [::]:5353              *:*                                    1960
  UDP    [::]:5355              *:*                                    1960
  UDP    [::]:51707             *:*                                    1960
  UDP    [::]:53646             *:*                                    1960
  UDP    [::]:58718             *:*                                    1960
  UDP    [::1]:1900             *:*                                    7876
  UDP    [::1]:54349            *:*                                    7876
  UDP    [fe80::7317:7712:f4e0:67a4%3]:1900  *:*                                    7876
  UDP    [fe80::7317:7712:f4e0:67a4%3]:54347  *:*                                    7876
  UDP    [fe80::8341:295e:f942:9e8%5]:1900  *:*                                    7876
  UDP    [fe80::8341:295e:f942:9e8%5]:54348  *:*                                    7876
New connections will be remembered.
There are no entries in the list.
There are no entries in the list.
Exit code: 0
Done executing test: 
T1049-1 System Network Connections Discovery
```

Cleanup output:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

Executing cleanup for test: 
T1049-1 System Network Connections Discovery

Done executing cleanup for test: 
T1049-1 System Network Connections Discovery
```

### T1057 #2 — Process Discovery - tasklist

- GUID: `c5806a4f-62b8-4900-980b-c7ec004e9908` (scenario ATK-021, executor command_prompt)
- Cleaned up afterwards: yes

Prerequisite check:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

CheckPrereq's for: 
T1057-2 Process Discovery - tasklist

Prerequisites met: 
T1057-2 Process Discovery - tasklist
```

Test output:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

Executing test: 
T1057-2 Process Discovery - tasklist

Image Name                     PID Session Name        Session#    Mem Usage
========================= ======== ================ =========== ============
System Idle Process              0 Services                   0          8 K
System                           4 Services                   0        156 K
Registry                       104 Services                   0     60,080 K
smss.exe                       436 Services                   0      1,604 K
csrss.exe                      632 Services                   0      7,776 K
wininit.exe                    704 Services                   0     10,596 K
csrss.exe                      712 Console                    1      7,844 K
winlogon.exe                   768 Console                    1     17,696 K
services.exe                   836 Services                   0     12,612 K
lsass.exe                      844 Services                   0     32,876 K
fontdrvhost.exe                952 Console                    1      5,852 K
fontdrvhost.exe                956 Services                   0      5,464 K
svchost.exe                    976 Services                   0     43,492 K
svchost.exe                    420 Services                   0     18,176 K
svchost.exe                    924 Services                   0     12,540 K
dwm.exe                       1052 Console                    1     67,772 K
svchost.exe                   1140 Services                   0     26,256 K
svchost.exe                   1208 Services                   0      8,384 K
svchost.exe                   1216 Services                   0      7,528 K
svchost.exe                   1248 Services                   0     14,092 K
svchost.exe                   1332 Services                   0     16,460 K
svchost.exe                   1372 Services                   0     10,424 K
svchost.exe                   1384 Services                   0     17,780 K
svchost.exe                   1484 Services                   0     15,192 K
svchost.exe                   1508 Services                   0      9,808 K
svchost.exe                   1572 Services                   0     11,152 K
svchost.exe                   1652 Services                   0     13,836 K
svchost.exe                   1688 Services                   0     20,428 K
VBoxService.exe               1916 Services                   0     10,668 K
svchost.exe                   1960 Services                   0     12,084 K
svchost.exe                   2000 Services                   0     22,612 K
svchost.exe                   1612 Services                   0     11,092 K
svchost.exe                   1648 Services                   0     62,876 K
svchost.exe                   1756 Services                   0      8,368 K
svchost.exe                   2168 Services                   0     11,792 K
Memory Compression            2180 Services                   0     19,292 K
svchost.exe                   2228 Services                   0     10,584 K
svchost.exe                   2248 Services                   0     10,288 K
svchost.exe                   2320 Services                   0     14,448 K
svchost.exe                   2400 Services                   0     11,832 K
svchost.exe                   2436 Services                   0     11,044 K
svchost.exe                   2444 Services                   0      8,704 K
svchost.exe                   2524 Services                   0     10,504 K
svchost.exe                   2580 Services                   0     13,676 K
svchost.exe                   2608 Services                   0     17,600 K
spoolsv.exe                   2728 Services                   0     21,572 K
svchost.exe                   2760 Services                   0     25,732 K
svchost.exe                   2788 Services                   0     10,956 K
svchost.exe                   2904 Services                   0     24,300 K
svchost.exe                   2924 Services                   0     55,780 K
svchost.exe                   2944 Services                   0     37,204 K
svchost.exe                   2964 Services                   0     15,904 K
svchost.exe                   3048 Services                   0     12,640 K
sshd.exe                      2080 Services                   0      9,984 K
svchost.exe                   2396 Services                   0      7,712 K
svchost.exe                   2508 Services                   0     11,188 K
wazuh-agent.exe               2604 Services                   0     42,100 K
Sysmon64.exe                  3080 Services                   0     23,968 K
svchost.exe                   3120 Services                   0     24,532 K
wlms.exe                      3132 Services                   0      4,924 K
svchost.exe                   3164 Services                   0     32,020 K
svchost.exe                   3864 Services                   0     11,332 K
svchost.exe                   3932 Services                   0     13,748 K
AggregatorHost.exe            3940 Services                   0     13,600 K
svchost.exe                   3956 Services                   0     17,124 K
svchost.exe                   3976 Services                   0     21,572 K
svchost.exe                   4200 Services                   0     12,076 K
sihost.exe                    4604 Console                    1     49,852 K
svchost.exe                   4624 Console                    1     22,912 K
svchost.exe                   4680 Console                    1     11,128 K
svchost.exe                   4724 Console                    1     44,308 K
svchost.exe                   4792 Services                   0     21,172 K
unsecapp.exe                  4888 Services                   0      9,452 K
taskhostw.exe                 4948 Console ...[trimmed]
```

Cleanup output:

```text
PathToAtomicsFolder = C:\AtomicRedTeam\atomics

Executing cleanup for test: 
T1057-2 Process Discovery - tasklist

Done executing cleanup for test: 
T1057-2 Process Discovery - tasklist
```

## Tests NOT RUN

| Scenario | Technique | Test | Name | Platform | Why not run |
|---|---|---|---|---|---|
| ATK-001 | T1110.001 | #5 | SUDO Brute Force - Debian | linux | Targets Linux; corp-ws01 is Windows. The lab's own Linux scenarios (ATK-001..013) exercise this technique with real activity on corp-lnx01. |
| ATK-002 | T1136.001 | #1 | Create a user account on a Linux system | linux | Targets Linux; corp-ws01 is Windows. The lab's own Linux scenarios (ATK-001..013) exercise this technique with real activity on corp-lnx01. |
| ATK-003 | T1059.004 | #5 | New script file in the tmp directory | linux | Targets Linux; corp-ws01 is Windows. The lab's own Linux scenarios (ATK-001..013) exercise this technique with real activity on corp-lnx01. |
| ATK-004 | T1082 | #3 | List OS Information | linux | Targets Linux; corp-ws01 is Windows. The lab's own Linux scenarios (ATK-001..013) exercise this technique with real activity on corp-lnx01. |
| ATK-004 | T1033 | #2 | System Owner/User Discovery | linux | Targets Linux; corp-ws01 is Windows. The lab's own Linux scenarios (ATK-001..013) exercise this technique with real activity on corp-lnx01. |
| ATK-004 | T1049 | #4 | System Network Connections Discovery via ss or lsof (Linux/MacOS) | linux | Targets Linux; corp-ws01 is Windows. The lab's own Linux scenarios (ATK-001..013) exercise this technique with real activity on corp-lnx01. |
| ATK-005 | T1053.003 | #3 | Cron - Add script to /etc/cron.d folder | linux | Targets Linux; corp-ws01 is Windows. The lab's own Linux scenarios (ATK-001..013) exercise this technique with real activity on corp-lnx01. |
| ATK-005 | T1543.002 | #1 | Create Systemd Service | linux | Targets Linux; corp-ws01 is Windows. The lab's own Linux scenarios (ATK-001..013) exercise this technique with real activity on corp-lnx01. |
| ATK-006 | T1098.004 | #1 | Modify SSH Authorized Keys | linux | Targets Linux; corp-ws01 is Windows. The lab's own Linux scenarios (ATK-001..013) exercise this technique with real activity on corp-lnx01. |
| ATK-007 | T1105 | #27 | Linux Download File and Run | linux | Targets Linux; corp-ws01 is Windows. The lab's own Linux scenarios (ATK-001..013) exercise this technique with real activity on corp-lnx01. |
| ATK-008 | T1685 | #4 | Disable syslog | linux | Targets Linux; corp-ws01 is Windows. The lab's own Linux scenarios (ATK-001..013) exercise this technique with real activity on corp-lnx01. |
| ATK-008 | T1685.004 | #1 | Delete all auditd rules using auditctl | linux | Targets Linux; corp-ws01 is Windows. The lab's own Linux scenarios (ATK-001..013) exercise this technique with real activity on corp-lnx01. |
| ATK-008 | T1685.006 | #20 | Overwrite Linux Log | linux | Targets Linux; corp-ws01 is Windows. The lab's own Linux scenarios (ATK-001..013) exercise this technique with real activity on corp-lnx01. |
| ATK-009 | T1548.003 | #1 | Sudo usage | linux | Targets Linux; corp-ws01 is Windows. The lab's own Linux scenarios (ATK-001..013) exercise this technique with real activity on corp-lnx01. |
| ATK-010 | T1046 | #1 | Port Scan | linux | Targets Linux; corp-ws01 is Windows. The lab's own Linux scenarios (ATK-001..013) exercise this technique with real activity on corp-lnx01. |
| ATK-011 | T1071.004 | #3 | DNS Long Domain Query | windows | Sends DNS queries to a public wildcard name (nip.io) that leaves the isolated lab, and needs a script from the atomics src folder. |
| ATK-012 | T1048.003 | #1 | Exfiltration Over Alternative Protocol - HTTP | linux | Targets Linux; corp-ws01 is Windows. The lab's own Linux scenarios (ATK-001..013) exercise this technique with real activity on corp-lnx01. |
| ATK-013 | T1571 | #2 | Testing usage of uncommonly used port | linux | Targets Linux; corp-ws01 is Windows. The lab's own Linux scenarios (ATK-001..013) exercise this technique with real activity on corp-lnx01. |
| ATK-013 | T1071.001 | #3 | Malicious User Agents - Nix | linux | Targets Linux; corp-ws01 is Windows. The lab's own Linux scenarios (ATK-001..013) exercise this technique with real activity on corp-lnx01. |
| ATK-014 | T1059.001 | #17 | PowerShell Command Execution | windows | The test's atomic file is flagged by antivirus as offensive tooling (its decoded payload is obfuscated); the lab's ATK-014 tests encoded PowerShell safely. |
| ATK-014 | T1059.001 | #15 | ATHPowerShellCommandLineParameter -EncodedCommand parameter variations | windows | Requires the AtomicTestHarnesses module, which is not installed; not installing extra offensive tooling. |
| ATK-018 | T1543.003 | #3 | Service Installation PowerShell | windows | Downloads a service executable (AtomicService.exe) from the internet; the lab's ATK-018 tests service installation without a remote payload. |
| ATK-018 | T1543.003 | #2 | Service Installation CMD | windows | Downloads a service executable (AtomicService.exe) from the internet; the lab's ATK-018 tests service installation without a remote payload. |
| ATK-019 | T1547.001 | #3 | PowerShell Registry RunOnce | windows | Its RunOnce value is a download cradle that fetches and runs a script from the internet at next logon; the lab's ATK-019 tests a Run key without a remote payload. |
| ATK-020 | T1685.005 | #1 | Clear Logs | windows | Clears the real System event log (destroys evidence). This is the destructive log clear the user asked to be consulted about first (same family as DET-020); the lab's ATK-020 clears a log made for the test. |
| ATK-020 | T1685.001 | #4 | Impair Windows Audit Log Policy | windows | Disables whole audit categories (Account Logon, Logon/Logoff, Detailed Tracking) that the lab's detections depend on; disabling them mid-run would blind other detections. |
| ATK-020 | T1685.001 | #6 | Disable Event Logging with wevtutil | windows | Disables a Windows event log channel. Held for the user's decision, consistent with the DET-020 log-tampering hold; the lab's ATK-020 covers log tampering. |
| ATK-021 | T1069.002 | #1 | Basic Permission Groups Discovery Windows (Domain) | windows | Enumerates domain groups (net group /domain); corp-ws01 is in a workgroup with no domain controller, so the domain commands fail. |
| ATK-021 | T1087.002 | #1 | Enumerate all accounts (Domain) | windows | Enumerates domain accounts (net user /domain); corp-ws01 is in a workgroup with no domain controller. |
| ATK-021 | T1482 | #2 | Windows - Discover domain trusts with nltest | windows | Needs nltest from RSAT and a domain to query trusts; neither is present on corp-ws01. |
