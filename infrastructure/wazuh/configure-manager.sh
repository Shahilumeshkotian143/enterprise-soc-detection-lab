#!/usr/bin/env bash
# Configure an installed Wazuh manager for the SOC lab. Safe to run repeatedly.
#
#   - archives every event (threat hunting needs more than alerts) and ships it to the indexer
#   - creates the "windows" and "linux" agent groups with their centralised configuration
#   - registers the lab's CDB list
#   - with --with-sensor, reads Suricata and Zeek logs written on this same host, and
#     the correlator's output
#
# Usage:   sudo ./configure-manager.sh [--with-sensor] [--no-archives]
# Run from: infrastructure/wazuh
# Storage: archives grow much faster than alerts. No retention policy is set yet
#          (PLANNED): see architecture/deployment-architecture.md, section 10.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OSSEC=/var/ossec
CONF=$OSSEC/etc/ossec.conf
FILEBEAT_CONF=/etc/filebeat/filebeat.yml
ARCHIVES=1
SENSOR=0

log() { printf '%s [configure-manager] %s\n' "$(date -u +%H:%M:%SZ)" "$*"; }
die() { log "ERROR: $*" >&2; exit 1; }

for arg in "$@"; do
  case "$arg" in
    --with-sensor) SENSOR=1 ;;
    --no-archives) ARCHIVES=0 ;;
    -h|--help) sed -n '2,11p' "$0"; exit 0 ;;
    *) die "unknown argument: $arg" ;;
  esac
done

[[ $EUID -eq 0 ]] || die "run with sudo"
[[ -x $OSSEC/bin/wazuh-analysisd ]] || die "Wazuh manager is not installed"

backup="$CONF.soclab-backup-$(date -u +%Y%m%dT%H%M%SZ)"
cp -p "$CONF" "$backup"
log "backed up ossec.conf to $backup"

# 1. Event archive
if (( ARCHIVES )); then value=yes; else value=no; fi
sed -i "s|<logall_json>[a-z]*</logall_json>|<logall_json>$value</logall_json>|" "$CONF"
if [[ -f $FILEBEAT_CONF ]]; then
  if (( ARCHIVES )); then enabled=true; else enabled=false; fi
  sed -i "/archives:/{n;s/enabled: .*/enabled: $enabled/}" "$FILEBEAT_CONF"
fi

# 2a. CDB lists. They must go inside the existing <ruleset> block: a second <ruleset>
#     block REPLACES the stock list declarations and silently disables their rules.
LAB_LISTS=(soclab-bad-hashes soclab-admin-workstations)
sed -i '/<!-- BEGIN soclab -->/,/<!-- END soclab -->/d' "$CONF"
sed -i '\|<list>etc/lists/soclab-|d' "$CONF"
for list in "${LAB_LISTS[@]}"; do
  sed -i "0,\|</ruleset>| s|^\([[:space:]]*\)</ruleset>|\1  <list>etc/lists/$list</list>\n\1</ruleset>|" "$CONF"
  grep -q "<list>etc/lists/$list</list>" "$CONF" || die "could not register the CDB list $list"
done

# 2b. Local sensor logs, in a clearly marked block that re-runs replace.
#
# Wazuh reads a file from its end if the file appears after the manager started, so every
# file listed here must already exist. Zeek's own logs come and go: the forwarder
# (install-sensor-services.sh) copies them into zeek.json.
if (( SENSOR )); then
  install -d -m 0750 -o wazuh -g wazuh /var/log/soclab
  for file in zeek.json correlations.json; do
    [[ -f /var/log/soclab/$file ]] || install -m 0640 -o wazuh -g wazuh /dev/null "/var/log/soclab/$file"
  done
  [[ -f /var/log/suricata/eve.json ]] || die "no /var/log/suricata/eve.json: install Suricata first"
  {
    echo '<!-- BEGIN soclab -->'
    echo '<ossec_config>'
    for log_path in /var/log/suricata/eve.json \
                    /var/log/soclab/zeek.json \
                    /var/log/soclab/correlations.json; do
      printf '  <localfile>\n    <log_format>json</log_format>\n    <location>%s</location>\n  </localfile>\n' "$log_path"
    done
    echo '</ossec_config>'
    echo '<!-- END soclab -->'
  } >>"$CONF"
fi

# The list files must exist before the manager validates the configuration;
# deploy-detections.sh fills them.
for list in "${LAB_LISTS[@]}"; do
  if [[ ! -f $OSSEC/etc/lists/$list ]]; then
    install -o wazuh -g wazuh -m 0660 /dev/null "$OSSEC/etc/lists/$list"
  fi
done

# 3. Agent groups
for group in windows linux; do
  if [[ ! -d $OSSEC/etc/shared/$group ]]; then
    "$OSSEC/bin/agent_groups" -a -g "$group" -q >/dev/null
  fi
  install -o wazuh -g wazuh -m 0660 "$SCRIPT_DIR/agent-groups/$group/agent.conf" \
    "$OSSEC/etc/shared/$group/agent.conf"
  "$OSSEC/bin/verify-agent-conf" -f "$OSSEC/etc/shared/$group/agent.conf" >/dev/null ||
    die "invalid agent.conf for group $group"
done

# 4. Validate, then restart. Restore the previous configuration if validation fails.
if ! "$OSSEC/bin/wazuh-analysisd" -t; then
  cp -p "$backup" "$CONF"
  die "configuration rejected; previous ossec.conf restored"
fi
systemctl restart wazuh-manager
if [[ -f $FILEBEAT_CONF ]]; then systemctl restart filebeat; fi
log "done (archives=$ARCHIVES sensor=$SENSOR)"
