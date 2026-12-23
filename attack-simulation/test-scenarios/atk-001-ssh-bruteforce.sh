#!/usr/bin/env bash
# ATK-001  SSH brute force followed by a successful login  (T1110.001, T1078)
#
# Two machines are involved:
#   attacker (any lab Linux host, default: the SIEM VM)
#   target   (the Linux endpoint running the Wazuh agent)
#
#   attacker:  sudo ./atk-001-ssh-bruteforce.sh keygen            # prints a public key
#   target:    sudo ./atk-001-ssh-bruteforce.sh prepare "<key>"   # test account with that key
#   attacker:  sudo ./atk-001-ssh-bruteforce.sh run               # 8 failures, then 1 success
#   target:    sudo ./atk-001-ssh-bruteforce.sh cleanup --yes
#   attacker:  sudo ./atk-001-ssh-bruteforce.sh cleanup --yes
#
# Environment: TARGET (default 10.10.20.20)
SCENARIO=ATK-001
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

TARGET="${TARGET:-10.10.20.20}"
VICTIM=soclab-victim
WORK=/root/soclab-atk001
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no
  -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

do_keygen() {
  install -d -m 0700 "$WORK"
  [[ -f $WORK/key ]] || ssh-keygen -q -t ed25519 -N '' -C soclab-atk001 -f "$WORK/key"
  cat "$WORK/key.pub"
}

do_prepare() {
  local public_key="${1:-}"
  [[ $public_key == ssh-ed25519\ * ]] || die "pass the public key printed by 'keygen'"
  confirm "Create the test account '$VICTIM' that accepts the simulation key?"
  id "$VICTIM" &>/dev/null || useradd --create-home --shell /bin/bash --comment "SOC lab ATK-001" "$VICTIM"
  install -d -m 0700 -o "$VICTIM" -g "$VICTIM" "/home/$VICTIM/.ssh"
  printf '%s\n' "$public_key" >"/home/$VICTIM/.ssh/authorized_keys"
  chown "$VICTIM:$VICTIM" "/home/$VICTIM/.ssh/authorized_keys"
  chmod 0600 "/home/$VICTIM/.ssh/authorized_keys"
  log "prepared $VICTIM"
}

do_run() {
  [[ -f $WORK/key ]] || die "run 'keygen' first"
  log "8 login attempts with accounts that do not exist on $TARGET"
  for attempt in $(seq 1 8); do
    # No key and no password are offered, so each attempt fails harmlessly.
    ssh "${SSH_OPTS[@]}" -o PubkeyAuthentication=no "soclab-guess$attempt@$TARGET" true 2>/dev/null || true
    sleep 1
  done
  log "one successful login as $VICTIM from the same address"
  ssh "${SSH_OPTS[@]}" -i "$WORK/key" -o IdentitiesOnly=yes "$VICTIM@$TARGET" true ||
    die "the successful login failed: was 'prepare' run on the target?"
  log "done"
}

do_cleanup() {
  if id "$VICTIM" &>/dev/null; then
    userdel --remove "$VICTIM" && log "removed account $VICTIM"
  fi
  if [[ -d $WORK ]]; then
    rm -rf "$WORK" && log "removed the simulation key"
  fi
}

main "$@"
