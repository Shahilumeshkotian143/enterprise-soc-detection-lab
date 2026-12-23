#!/usr/bin/env bash
# ATK-005  Persistence through cron and a systemd unit  (T1053.003, T1543.002)
#
# Host: Linux endpoint.   Usage: sudo ./atk-005-scheduled-persistence.sh run|cleanup [--yes]
# Both entries only call /bin/true and the service is never enabled or started.
SCENARIO=ATK-005
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

CRON_FILE=/etc/cron.d/soclab-atk005
UNIT_FILE=/etc/systemd/system/soclab-atk005.service

do_run() {
  confirm "Add a harmless cron entry and service definition?"
  printf '# SOC lab ATK-005\n0 3 * * * root /bin/true\n' >"$CRON_FILE"
  chmod 0644 "$CRON_FILE"
  printf '[Unit]\nDescription=SOC lab ATK-005\n\n[Service]\nType=oneshot\nExecStart=/bin/true\n' >"$UNIT_FILE"
  log "wrote $CRON_FILE and $UNIT_FILE"
}

do_cleanup() {
  rm -f "$CRON_FILE" "$UNIT_FILE"
  systemctl daemon-reload
  log "removed the cron entry and the unit file"
}

main "$@"
