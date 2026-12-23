#!/usr/bin/env bash
# ATK-009  An account without sudo rights tries to use sudo  (T1548.003)
#
# Host: Linux endpoint.   Usage: sudo ./atk-009-sudo-refused.sh run|cleanup [--yes]
SCENARIO=ATK-009
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

ACCOUNT=soclab-nosudo

do_run() {
  confirm "Create the unprivileged account '$ACCOUNT' and attempt sudo with it?"
  id "$ACCOUNT" &>/dev/null || useradd --create-home --comment "SOC lab ATK-009" "$ACCOUNT"
  # A random one-time password, used once below and discarded with the account.
  local password
  password="$(head -c 24 /dev/urandom | base64 | tr -d '/+=')"
  printf '%s:%s\n' "$ACCOUNT" "$password" | chpasswd
  printf '%s\n' "$password" | runuser -u "$ACCOUNT" -- sudo -S -k /usr/bin/true >/dev/null 2>&1 &&
    die "sudo unexpectedly succeeded: check the sudoers configuration"
  log "sudo was refused, as intended"
}

do_cleanup() {
  if id "$ACCOUNT" &>/dev/null; then
    userdel --remove "$ACCOUNT" && log "removed $ACCOUNT"
  fi
}

main "$@"
