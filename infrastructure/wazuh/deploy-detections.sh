#!/usr/bin/env bash
# Install the lab's Wazuh rules and CDB list on the manager, or remove them.
#
# The new files are validated with "wazuh-analysisd -t" and by checking that the
# manager still loads every list; on any problem the previous files are restored.
#
# Usage:   sudo ./deploy-detections.sh [--source DIR] [--remove]
# Default source: ../../detections/wazuh relative to this script.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE="$SCRIPT_DIR/../../detections/wazuh"
OSSEC=/var/ossec
RULES=$OSSEC/etc/rules
LISTS=$OSSEC/etc/lists
REMOVE=0

log() { printf '%s [deploy-detections] %s\n' "$(date -u +%H:%M:%SZ)" "$*"; }
die() { log "ERROR: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --source) SOURCE="${2:-}"; shift 2 ;;
    --remove) REMOVE=1; shift ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ $EUID -eq 0 ]] || die "run with sudo"
[[ -x $OSSEC/bin/wazuh-analysisd ]] || die "Wazuh manager is not installed"
if (( ! REMOVE )); then
  compgen -G "$SOURCE/*soclab*.xml" >/dev/null || die "no rule files in $SOURCE"
fi

backup="$(mktemp -d /var/tmp/soclab-rules.XXXXXX)"
trap 'rm -rf "$backup"' EXIT
cp -p "$RULES"/*soclab*.xml "$backup"/ 2>/dev/null || true
# Source lists only: analysisd regenerates the compiled .cdb files itself.
find "$LISTS" -maxdepth 1 -name 'soclab-*' ! -name '*.cdb' -exec cp -p {} "$backup"/ \;

restore() {
  rm -f "$RULES"/*soclab*.xml
  cp -p "$backup"/*.xml "$RULES"/ 2>/dev/null || true
  find "$backup" -maxdepth 1 -name 'soclab-*' -exec cp -p {} "$LISTS"/ \;
  systemctl restart wazuh-manager
}

rm -f "$RULES"/*soclab*.xml
if (( REMOVE )); then
  # The lists stay registered in ossec.conf, so empty them instead of deleting them.
  find "$LISTS" -maxdepth 1 -name 'soclab-*' ! -name '*.cdb' -exec truncate -s 0 {} \;
  log "lab rules removed"
else
  for file in "$SOURCE"/*soclab*.xml; do
    install -o wazuh -g wazuh -m 0660 "$file" "$RULES/"
  done
  for file in "$SOURCE"/lists/soclab-*; do
    grep -q "<list>etc/lists/${file##*/}</list>" "$OSSEC/etc/ossec.conf" ||
      { restore; die "list ${file##*/} is not registered in ossec.conf: run configure-manager.sh first"; }
    install -o wazuh -g wazuh -m 0660 "$file" "$LISTS/${file##*/}"
  done
  log "copied $(ls "$SOURCE"/*soclab*.xml | wc -l) rule files and $(ls "$SOURCE"/lists/soclab-* | wc -l) lists"
fi

# Syntax check. Rule errors stop here with the running manager untouched.
if ! output="$("$OSSEC/bin/wazuh-analysisd" -t 2>&1)"; then
  printf '%s\n' "$output" | grep -E "ERROR|CRITICAL" >&2 || printf '%s\n' "$output" >&2
  restore
  die "rules rejected by wazuh-analysisd; previous rules restored"
fi
# Unknown technique IDs are expected (older MITRE database); anything else is not.
printf '%s\n' "$output" | grep -E "WARNING" | grep -vE "Mitre Technique ID" || true

mark=$(wc -l <"$OSSEC/logs/ossec.log")
systemctl restart wazuh-manager
for _ in $(seq 1 30); do
  new="$(tail -n +"$((mark + 1))" "$OSSEC/logs/ossec.log")"
  grep -q "Total rules enabled" <<<"$new" && break
  sleep 2
done
grep -q "Total rules enabled" <<<"$new" || { restore; die "manager did not finish loading rules"; }
if grep -q "(7616)" <<<"$new"; then
  restore
  die "a CDB list failed to load, which silently disables rules; previous rules restored"
fi
log "$(grep -oE "Total rules enabled: '[0-9]+'" <<<"$new" | tail -1)"
log "deployment complete"
