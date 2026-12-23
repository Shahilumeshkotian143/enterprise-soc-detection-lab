# Maintenance

Routine care for a lab that runs for more than a few days. Measured values and the
reasons behind them are in [deployment-architecture.md](../architecture/deployment-architecture.md)
sections 10 to 12.

## 1. Regular checks

| How often | Check | Command (host, repository root; `labctl` as in the user guide) |
|---|---|---|
| Each session | VMs running, agents Active | `labctl status`; `labctl ssh soc-siem01 -- 'sudo /var/ossec/bin/agent_control -l'` |
| Each session | Wazuh daemons and sensor services | `labctl ssh soc-siem01 -- 'sudo /var/ossec/bin/wazuh-control status; systemctl is-active wazuh-indexer suricata zeek soclab-forwarder soclab-correlator.timer'` |
| Weekly | SIEM disk inside the VM | `labctl ssh soc-siem01 -- 'df -h /'` |
| Weekly | SIEM disk image on the host | the size of `soc-siem01.vdi` (it grows but never shrinks; it was 47.19 GiB of its 50 GiB maximum on 2026-12-22 while the file system inside was half empty) |
| Weekly | Windows endpoint health | `Get-LabHealth.ps1` on corp-ws01 |
| After any change | Tests | `python -m pytest`; the generators with `--check` |

## 2. Updates

- **Operating systems.** Ubuntu applies security updates automatically by default; Windows
  Update runs on corp-ws01 and may restart it during a test (the live tests then fail with
  an SSH error; run them again).
- **Wazuh, Sysmon, Suricata, Zeek.** The rules depend on the field names of the exact
  versions in [infrastructure-dependencies.md](../architecture/infrastructure-dependencies.md).
  `install-wazuh-aio.sh` refuses a newer Wazuh unless given `--allow-newer`. After any
  upgrade: redeploy the rules, run the Windows replay and all live tests, and regenerate.
- **ATT&CK.** When MITRE publishes a new version, rebuild
  `detections/mappings/attack-reference.json` with `scripts/python/build_attack_reference.py`;
  `soclab coverage --check` and the unit tests then report revoked or deprecated mappings.
- **Python packages.** Pinned in `requirements*.txt`; update deliberately and run the tests.

## 3. Changing a detection

1. Edit the rule in `detections/wazuh/` and its metadata in `detections/metadata/`
   (add a `tuning_history` entry saying what changed and why).
2. Add or adjust a replay case, including a benign case for the false positive you fixed.
3. Deploy with `deploy-detections.sh` (it rolls back on a syntax error).
4. Run the Windows replay and every live test file, then the Sigma validation if a Sigma
   rule changed.
5. Regenerate: `soclab catalog`, `coverage`, `validation`, `scenarios`; run the tests.

Until step 4 is done, the validation records flag the detection's results as made with
older rules.

## 4. Storage and retention

- Zeek, Suricata and the lab's own logs rotate automatically (7 days).
- Wazuh compresses its alert and archive files daily but never deletes them.
- The indexer keeps every daily index until deleted; a retention policy (ISM) is PLANNED.
  Until then, delete old indices by hand when space runs low, after copying any evidence
  you need into the repository.
- PowerShell script block logging is the largest source of archive data (about 134 MB in
  one hour of Windows testing).

## 5. Disposable by design

The VMs hold no data that is not either in this repository or reproducible from it. When a
VM is badly broken, rebuilding it (`labctl destroy <vm>`, then the installation steps) is
usually faster than repairing it. See [backup-and-recovery.md](backup-and-recovery.md).
