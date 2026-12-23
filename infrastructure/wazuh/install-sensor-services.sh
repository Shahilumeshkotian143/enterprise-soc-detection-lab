#!/usr/bin/env bash
# Install the two small services that run on the manager when it is also the sensor:
#
#   soclab-forwarder   follows Zeek's logs and appends them to /var/log/soclab/zeek.json,
#                      so that no line is lost when Zeek creates or rotates a log
#   soclab-correlator  every 30 seconds joins endpoint and network alerts (DET-056)
#
# Usage:    sudo ./install-sensor-services.sh [--remove]
# Run from: a copy of the repository (it needs scripts/python and architecture)
# Needs:    Wazuh manager, Zeek (install-zeek.sh), python3 and python3-yaml
# Changes:  /opt/soclab/lib (the toolkit), /etc/soclab/assets.yml, /var/lib/soclab,
#           /var/log/soclab, three systemd units and one logrotate file
# Verify:   systemctl status soclab-forwarder ; systemctl list-timers soclab-correlator.timer
#           sudo tail /var/log/soclab/zeek.json /var/log/soclab/correlations.json
#
# Wazuh reads both files because configure-manager.sh --with-sensor lists them.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
LIB=/opt/soclab/lib
ASSETS=/etc/soclab/assets.yml
STATE_DIR=/var/lib/soclab
LOG_DIR=/var/log/soclab
ZEEK_LOGS=/opt/zeek/logs/current
UNITS=/etc/systemd/system

log() { printf '%s [install-sensor-services] %s\n' "$(date -u +%H:%M:%SZ)" "$*"; }
die() { log "ERROR: $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run with sudo"

case "${1:-}" in
  --remove)
    systemctl disable --now soclab-correlator.timer soclab-forwarder.service 2>/dev/null || true
    rm -f "$UNITS"/soclab-correlator.{service,timer} "$UNITS/soclab-forwarder.service" /etc/logrotate.d/soclab
    rm -rf "$LIB" "$ASSETS" "$STATE_DIR"
    systemctl daemon-reload
    log "removed (the files in $LOG_DIR are kept)"
    exit 0 ;;
  "") ;;
  *) die "unknown argument: $1" ;;
esac

[[ -d $ROOT/scripts/python/soclab && -f $ROOT/architecture/assets.yml ]] ||
  die "run this from a copy of the repository"
python3 -c 'import yaml' 2>/dev/null || die "python3-yaml is missing: apt-get install python3-yaml"
[[ -d /var/ossec/logs/alerts ]] || die "Wazuh manager is not installed"
getent group zeek >/dev/null || die "no zeek group: run infrastructure/zeek/install-zeek.sh first"

log "installing the toolkit to $LIB"
install -d -m 0755 "$LIB/soclab" "$(dirname "$ASSETS")"
install -m 0644 "$ROOT"/scripts/python/soclab/*.py "$LIB/soclab/"
install -m 0644 "$ROOT/architecture/assets.yml" "$ASSETS"
# Both services run as "wazuh", not root: it can read alerts.json, and the forwarder is
# also given the "zeek" group to read Zeek's logs.
install -d -m 0750 -o wazuh -g wazuh "$STATE_DIR" "$LOG_DIR"
for file in zeek.json correlations.json; do
  [[ -f $LOG_DIR/$file ]] || install -m 0640 -o wazuh -g wazuh /dev/null "$LOG_DIR/$file"
  chown wazuh:wazuh "$LOG_DIR/$file"
done

hardening="User=wazuh
Group=wazuh
Environment=PYTHONPATH=$LIB PYTHONDONTWRITEBYTECODE=1
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateNetwork=true
NoNewPrivileges=true
ReadWritePaths=$STATE_DIR $LOG_DIR"

cat >"$UNITS/soclab-forwarder.service" <<UNIT
[Unit]
Description=SOC lab: forward Zeek logs into one file for the Wazuh manager
After=zeek.service

[Service]
$hardening
SupplementaryGroups=zeek
ExecStart=/usr/bin/python3 -m soclab forward --output $LOG_DIR/zeek.json --state $STATE_DIR/forwarder.json $ZEEK_LOGS/conn.log $ZEEK_LOGS/dns.log $ZEEK_LOGS/http.log $ZEEK_LOGS/ssl.log $ZEEK_LOGS/ssh.log $ZEEK_LOGS/notice.log
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT

cat >"$UNITS/soclab-correlator.service" <<UNIT
[Unit]
Description=SOC lab correlator (endpoint detections with network indicators)

[Service]
Type=oneshot
$hardening
ExecStart=/usr/bin/python3 -m soclab correlate --alerts /var/ossec/logs/alerts/alerts.json --assets $ASSETS --state $STATE_DIR/correlator.json --output $LOG_DIR/correlations.json
UNIT

cat >"$UNITS/soclab-correlator.timer" <<UNIT
[Unit]
Description=Run the SOC lab correlator every 30 seconds

[Timer]
OnBootSec=60
OnUnitActiveSec=30
AccuracySec=1

[Install]
WantedBy=timers.target
UNIT

# copytruncate empties the file in place. A renamed file would be seen as missing and
# then read from its end, which is the loss the forwarder exists to prevent.
cat >/etc/logrotate.d/soclab <<ROTATE
$LOG_DIR/zeek.json $LOG_DIR/correlations.json {
    su wazuh wazuh
    daily
    rotate 7
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
}
ROTATE

systemctl daemon-reload
systemctl enable --quiet soclab-forwarder.service soclab-correlator.timer
systemctl restart soclab-forwarder.service
systemctl start soclab-correlator.timer
systemctl start soclab-correlator.service || die "correlator failed: journalctl -u soclab-correlator"
sleep 2
systemctl is-active --quiet soclab-forwarder || die "forwarder failed: journalctl -u soclab-forwarder"
log "running: forwarder, and the correlator every 30 seconds"
