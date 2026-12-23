#!/usr/bin/env bash
# ATK-008  Logging and auditing tampered with  (T1685, T1685.004, T1685.006)
#
# Host: Linux endpoint.   Usage: sudo ./atk-008-logging-tamper.sh run|cleanup [--yes]
# Stops rsyslog, truncates a test log file and removes the audit rules. "cleanup"
# restores all three. The endpoint is less visible until cleanup runs.
SCENARIO=ATK-008
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

TEST_LOG=/var/log/soclab-atk008.log

do_run() {
  confirm "Temporarily stop rsyslog and clear the audit rules on $(hostname)?"
  if systemctl is-active --quiet rsyslog; then
    systemctl stop rsyslog
    touch /run/soclab-atk008.rsyslog-was-active
  fi
  echo "soclab test line" >"$TEST_LOG"
  truncate -s 0 "$TEST_LOG"
  # Last, because afterwards nothing is audited until cleanup reloads the rules.
  auditctl -D >/dev/null
  log "rsyslog stopped, test log truncated, audit rules removed"
}

do_cleanup() {
  augenrules --load >/dev/null 2>&1 || die "could not reload the audit rules"
  if [[ -f /run/soclab-atk008.rsyslog-was-active ]]; then
    systemctl start rsyslog
    rm -f /run/soclab-atk008.rsyslog-was-active
  fi
  rm -f "$TEST_LOG"
  log "restored: $(auditctl -l | wc -l) audit rules loaded, rsyslog $(systemctl is-active rsyslog || true)"
}

main "$@"
