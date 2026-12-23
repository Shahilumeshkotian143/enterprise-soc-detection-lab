# Security policy

## What this repository is

An isolated laboratory for learning detection engineering and security operations. It
contains attack **simulations** that create test accounts, scheduled tasks, services, registry
values and network traffic on lab machines. They are designed to be safe and reversible, and
they refuse to run unless a lab marker file exists. **Never run them on a computer or network
you do not own or are not authorised to test**, and never create the lab marker on a
production machine.

The lab's own installation is not hardened for exposure to an untrusted network. Keep the
VMs on VirtualBox's internal network with management only through the host's port
forwards on 127.0.0.1, as built ([architecture/network-architecture.md](architecture/network-architecture.md)
section 8).

## Reporting a vulnerability

If you find a security problem in this repository, for example a script that could harm a
machine outside the lab, a secret that was committed by mistake, or a simulation that does
more than it says, please report it privately to the repository owner rather than in a
public issue. On GitHub, use the repository's private vulnerability reporting ("Report a
vulnerability" on the Security tab) if the owner has enabled it.

Please include the file, what happens, and how to reproduce it in a lab. There is no bug
bounty. Problems in Wazuh, Sysmon, Suricata, Zeek or VirtualBox themselves belong with
those projects.

## Secrets

The repository must contain no passwords, keys, tokens or personal data. The lab generates
its secrets at build time and keeps them outside git: `.labstate/` on the host (SSH key,
Windows administrator password) and `/root/soclab/wazuh-install-files.tar` on the SIEM VM
(Wazuh passwords). If you find a secret in the history, report it as above; the owner should
rotate it and rewrite the history.

## Supported versions

Only the latest version on the default branch is maintained. The lab was tested with the
component versions listed in [architecture/infrastructure-dependencies.md](architecture/infrastructure-dependencies.md).
