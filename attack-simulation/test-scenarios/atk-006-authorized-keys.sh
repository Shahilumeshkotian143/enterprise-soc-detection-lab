#!/usr/bin/env bash
# ATK-006  SSH key added to root's authorized_keys  (T1098.004)
#
# Host: Linux endpoint.   Usage: sudo ./atk-006-authorized-keys.sh run|cleanup [--yes]
# The private half of the key is deleted immediately, so nobody can use it.
SCENARIO=ATK-006
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

KEYS=/root/.ssh/authorized_keys
MARKER=soclab-atk006

do_run() {
  confirm "Append an unusable test key to $KEYS?"
  local work
  work="$(mktemp -d)"
  ssh-keygen -q -t ed25519 -N '' -C "$MARKER" -f "$work/key"
  install -d -m 0700 /root/.ssh
  cat "$work/key.pub" >>"$KEYS"
  chmod 0600 "$KEYS"
  rm -rf "$work"
  log "appended the test key (private key destroyed)"
}

do_cleanup() {
  if [[ -f $KEYS ]]; then
    sed -i "/ $MARKER\$/d" "$KEYS"
    log "removed the test key"
  fi
}

main "$@"
