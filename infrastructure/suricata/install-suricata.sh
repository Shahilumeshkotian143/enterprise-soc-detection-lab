#!/usr/bin/env bash
# Install Suricata 8.0 on Ubuntu 24.04 and watch one network interface.
#
# Usage:    sudo ./install-suricata.sh --interface lan0 [--home-net 10.10.0.0/16] [--with-et-open]
# Run from: infrastructure/suricata
# Needs:    Ubuntu 24.04, root, internet access to ppa.launchpadcontent.net
#           (and rules.emergingthreats.net with --with-et-open)
# Changes:  adds ppa:oisf/suricata-stable, installs suricata, copies soclab.rules to
#           /etc/suricata/soclab.rules, adds a systemd drop-in and a logrotate file.
#           The packaged suricata.yaml is left unedited: the lab settings are passed
#           on the command line by the drop-in, so package upgrades stay clean.
# Verify:   systemctl status suricata ; sudo tail -f /var/log/suricata/eve.json
#
# Suricata is used here as an intrusion detection system (IDS): it reads a copy of the
# traffic and raises alerts. It does not block anything.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG=/etc/suricata/suricata.yaml
LAB_RULES=/etc/suricata/soclab.rules
MANAGED_RULES=/var/lib/suricata/rules/suricata.rules
DROP_IN=/etc/systemd/system/suricata.service.d/soclab.conf
IFACE=""
HOME_NET="10.10.0.0/16"
ET_OPEN=0

log() { printf '%s [install-suricata] %s\n' "$(date -u +%H:%M:%SZ)" "$*"; }
die() { log "ERROR: $*" >&2; exit 1; }

while (( $# )); do
  case "$1" in
    --interface) IFACE="${2:-}"; shift 2 ;;
    --home-net) HOME_NET="${2:-}"; shift 2 ;;
    --with-et-open) ET_OPEN=1; shift ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ $EUID -eq 0 ]] || die "run with sudo"
[[ -n $IFACE ]] || die "--interface is required (see: ip -br link)"
[[ $IFACE =~ ^[A-Za-z0-9._-]+$ ]] || die "invalid interface name"
ip link show "$IFACE" >/dev/null 2>&1 || die "interface $IFACE does not exist"
cidr='([0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}'
[[ $HOME_NET =~ ^$cidr(,$cidr)*$ ]] || die "--home-net takes IPv4 networks such as 10.10.0.0/16"
# shellcheck disable=SC1091
. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 24.04 ]] || die "written for Ubuntu 24.04, found $PRETTY_NAME"

export DEBIAN_FRONTEND=noninteractive
log "adding the OISF stable repository"
apt-get update -qq
apt-get install -y -qq software-properties-common ethtool >/dev/null
add-apt-repository -y ppa:oisf/suricata-stable >/dev/null
apt-get update -qq

log "installing suricata"
apt-get install -y -qq suricata >/dev/null
command -v suricata >/dev/null || die "suricata was not installed"

log "installing the lab signatures"
install -m 0640 -o root -g suricata "$SCRIPT_DIR/soclab.rules" "$LAB_RULES"
if (( ET_OPEN )); then
  log "downloading the Emerging Threats Open rules"
  suricata-update >/dev/null || die "suricata-update failed"
elif [[ ! -f $MANAGED_RULES ]]; then
  # suricata.yaml expects this file; an empty one avoids a warning at every start.
  install -d -m 0755 "$(dirname "$MANAGED_RULES")"
  install -m 0644 /dev/null "$MANAGED_RULES"
fi

# suricata.yaml stores lists, so "--set" needs their positions. Ask Suricata for them
# instead of assuming: the order can change between releases.
dump="$(suricata --dump-config -c "$CONFIG")"
eve="$(sed -n 's/^outputs\.\([0-9]*\) = eve-log$/\1/p' <<<"$dump" | head -n 1)"
[[ -n $eve ]] || die "no eve-log output found in $CONFIG"
stats="$(sed -n "s/^outputs\.$eve\.eve-log\.types\.\([0-9]*\) = stats$/\1/p" <<<"$dump" | head -n 1)"

options=(--af-packet="$IFACE" -c "$CONFIG" -s "$LAB_RULES" -k none
  --set "vars.address-groups.HOME_NET=[$HOME_NET]"
  # The same flow hash Zeek computes, to pivot from an alert to its connection record.
  --set "outputs.$eve.eve-log.community-id=true")
# Counters every few seconds would fill the SIEM archive; stats.log still records them.
[[ -z $stats ]] || options+=(--set "outputs.$eve.eve-log.types.$stats.stats.enabled=no")

log "testing the configuration"
suricata -T "${options[@]}" >/dev/null || die "Suricata rejected the configuration"

log "writing the systemd drop-in"
install -d -m 0755 "$(dirname "$DROP_IN")"
cat >"$DROP_IN" <<UNIT
[Service]
# Receive all frames, and stop the NIC merging packets before Suricata sees them.
ExecStartPre=/usr/sbin/ip link set $IFACE promisc on
ExecStartPre=-/usr/sbin/ethtool -K $IFACE gro off lro off
# The empty line removes the packaged command before replacing it.
ExecStart=
ExecStart=/usr/bin/suricata ${options[*]} --pidfile /run/suricata.pid --user suricata --group suricata
UNIT

# The package ships no rotation, so eve.json would grow until the disk is full.
# copytruncate empties the files in place (Suricata appends to them). Renaming eve.json
# would make the Wazuh manager see it as missing and then skip the new file's first lines.
cat >/etc/logrotate.d/suricata-soclab <<'ROTATE'
/var/log/suricata/*.log /var/log/suricata/*.json {
    su suricata suricata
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
systemctl enable --quiet suricata
systemctl restart suricata
sleep 5
systemctl is-active --quiet suricata || die "suricata is not running: journalctl -u suricata"
log "installed: $(suricata -V)"
log "rules: $(grep -h 'signatures processed' /var/log/suricata/suricata.log | tail -n 1 | sed 's/.*: //')"
log "alerts appear in /var/log/suricata/eve.json"
