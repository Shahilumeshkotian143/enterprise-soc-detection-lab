#!/usr/bin/env bash
# ATK-004  Burst of host and network discovery commands  (T1082, T1033, T1049)
#
# Host: Linux endpoint.   Usage: sudo ./atk-004-discovery.sh run|cleanup
# These commands only read information. Run from a login session.
SCENARIO=ATK-004
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

do_run() {
  for command in "whoami" "id" "uname -a" "hostname" "ip addr" "ss -tun" "ps aux" \
    "w" "last -n 3" "getent passwd"; do
    # shellcheck disable=SC2086  # intentional word splitting of fixed commands
    $command >/dev/null 2>&1 || true
  done
  log "ran ten discovery commands"
}

do_cleanup() { log "nothing to clean up: all commands were read-only"; }

main "$@"
