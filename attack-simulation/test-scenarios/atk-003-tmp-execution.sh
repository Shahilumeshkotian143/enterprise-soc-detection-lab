#!/usr/bin/env bash
# ATK-003  Program and script executed from world-writable folders  (T1059.004)
#
# Host: Linux endpoint.   Usage: sudo ./atk-003-tmp-execution.sh run|cleanup [--yes]
# Run it from a login session (SSH or console) so the activity has a login user ID.
SCENARIO=ATK-003
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

WORK=/tmp/soclab-atk003
SCRIPT=/dev/shm/soclab-atk003.sh

do_run() {
  install -d -m 0755 "$WORK"
  cp /usr/bin/id "$WORK/soclab-updater" # a harmless copy of "id" under another name
  "$WORK/soclab-updater" >/dev/null
  printf '#!/bin/sh\necho soclab test script\n' >"$SCRIPT"
  bash "$SCRIPT" >/dev/null
  log "ran a binary from /tmp and a script from /dev/shm"
}

do_cleanup() {
  rm -rf "$WORK" "$SCRIPT"
  log "removed test files"
}

main "$@"
