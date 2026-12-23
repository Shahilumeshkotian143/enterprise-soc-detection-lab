#!/usr/bin/env bash
# ATK-002  Local account given sudo rights  (T1136.001, T1098.007)
#
# Host: Linux endpoint.   Usage: sudo ./atk-002-local-admin.sh run|existing|cleanup [--yes]
#   run       create an account and add it to sudo (a new back-door administrator)
#   existing  add the dormant system account "games" to sudo (a quieter back door)
SCENARIO=ATK-002
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

ACCOUNT=soclab-persist
DORMANT=games                      # a stock account: no password and no login shell
MARKER=/run/soclab-atk002.existing # remembers that "existing" made the change

do_run() {
  confirm "Create the account '$ACCOUNT' and give it sudo rights?"
  id "$ACCOUNT" &>/dev/null && die "$ACCOUNT already exists; run cleanup first"
  useradd --create-home --comment "SOC lab ATK-002" "$ACCOUNT"
  # The account has no password, so it cannot be used to log in.
  usermod --append --groups sudo "$ACCOUNT"
  log "created $ACCOUNT and added it to sudo"
}

do_existing() {
  confirm "Give the system account '$DORMANT' sudo rights until cleanup?"
  id -nG "$DORMANT" | grep -qw sudo && die "$DORMANT already has sudo rights: not touching it"
  touch "$MARKER"
  usermod --append --groups sudo "$DORMANT"
  log "added $DORMANT to sudo"
}

do_cleanup() {
  if [[ -f $MARKER ]]; then
    gpasswd --delete "$DORMANT" sudo >/dev/null && log "removed $DORMANT from sudo"
    rm -f "$MARKER"
  fi
  if id "$ACCOUNT" &>/dev/null; then
    userdel --remove "$ACCOUNT" && log "removed $ACCOUNT"
  fi
}

main "$@"
