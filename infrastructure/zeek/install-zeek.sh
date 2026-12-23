#!/usr/bin/env bash
# Install Zeek 9.0 LTS on Ubuntu 24.04 and monitor one network interface.
#
# Usage:    sudo ./install-zeek.sh --interface lan0
# Run from: infrastructure/zeek
# Needs:    Ubuntu 24.04, root, internet access to download.opensuse.org
# Changes:  adds the Zeek apt repository, installs zeek-9.0, writes /opt/zeek/etc,
#           creates zeek.service and /etc/cron.d/zeekctl
# Verify:   sudo /opt/zeek/bin/zeekctl status ; ls /opt/zeek/logs/current/
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ZEEK_PACKAGE="zeek-9.0"
PREFIX=/opt/zeek
REPO="https://download.opensuse.org/repositories/security:/zeek/xUbuntu_24.04"
IFACE=""

log() { printf '%s [install-zeek] %s\n' "$(date -u +%H:%M:%SZ)" "$*"; }
die() { log "ERROR: $*" >&2; exit 1; }

while (( $# )); do
  case "$1" in
    --interface) IFACE="${2:-}"; shift 2 ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ $EUID -eq 0 ]] || die "run with sudo"
[[ -n $IFACE ]] || die "--interface is required (see: ip -br link)"
[[ $IFACE =~ ^[A-Za-z0-9._-]+$ ]] || die "invalid interface name"
ip link show "$IFACE" >/dev/null 2>&1 || die "interface $IFACE does not exist"
# shellcheck disable=SC1091
. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 24.04 ]] || die "written for Ubuntu 24.04, found $PRETTY_NAME"

export DEBIAN_FRONTEND=noninteractive
log "adding the Zeek repository"
apt-get update -qq
apt-get install -y -qq curl gpg ethtool >/dev/null
curl -fsSL "$REPO/Release.key" | gpg --dearmor --yes -o /usr/share/keyrings/zeek.gpg
echo "deb [signed-by=/usr/share/keyrings/zeek.gpg] $REPO/ /" >/etc/apt/sources.list.d/zeek.list
apt-get update -qq

log "installing $ZEEK_PACKAGE"
# --no-install-recommends avoids pulling in a mail server for ZeekControl reports.
apt-get install -y -qq --no-install-recommends "$ZEEK_PACKAGE" >/dev/null
[[ -x $PREFIX/bin/zeek ]] || die "zeek not found under $PREFIX"

log "writing configuration"
install -m 0644 "$SCRIPT_DIR/soclab.zeek" "$PREFIX/share/zeek/site/soclab.zeek"
grep -qxF '@load ./soclab' "$PREFIX/share/zeek/site/local.zeek" ||
  printf '\n# SOC lab settings\n@load ./soclab\n' >>"$PREFIX/share/zeek/site/local.zeek"
sed "s/__INTERFACE__/$IFACE/" "$SCRIPT_DIR/node.cfg.template" >"$PREFIX/etc/node.cfg"
install -m 0644 "$SCRIPT_DIR/networks.cfg" "$PREFIX/etc/networks.cfg"
# Retention: delete rotated logs after seven days.
sed -i 's/^LogExpireInterval *=.*/LogExpireInterval = 7 day/' "$PREFIX/etc/zeekctl.cfg"

cat >/etc/systemd/system/zeek.service <<UNIT
[Unit]
Description=Zeek network analyser (SOC lab)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
# Receive all frames, and stop the NIC merging packets before Zeek sees them.
ExecStartPre=/usr/sbin/ip link set $IFACE promisc on
ExecStartPre=-/usr/sbin/ethtool -K $IFACE gro off lro off
ExecStart=$PREFIX/bin/zeekctl deploy
ExecStop=$PREFIX/bin/zeekctl stop

[Install]
WantedBy=multi-user.target
UNIT
# ZeekControl needs this every few minutes to rotate logs and restart after a crash.
echo "*/5 * * * * root $PREFIX/bin/zeekctl cron >/dev/null 2>&1" >/etc/cron.d/zeekctl

"$PREFIX/bin/zeekctl" check || die "Zeek rejected the configuration"
systemctl daemon-reload
systemctl enable --quiet zeek
systemctl restart zeek
"$PREFIX/bin/zeekctl" status
log "installed: $("$PREFIX/bin/zeek" --version)"
log "logs appear in $PREFIX/logs/current/ once traffic is seen on $IFACE"
