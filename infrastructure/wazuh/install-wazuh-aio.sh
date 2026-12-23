#!/usr/bin/env bash
# Install the Wazuh all-in-one deployment (manager, indexer, dashboard) on Ubuntu 24.04.
#
# Usage:     sudo ./install-wazuh-aio.sh [--allow-newer]
# Requires:  root, internet access, 4 vCPU / 8 GB RAM / 50 GB disk recommended by Wazuh
#            for up to 25 agents.
# Result:    Wazuh 4.14.x running under systemd. Generated passwords are stored in
#            /root/soclab/wazuh-install-files.tar (readable by root only).
# Reference: https://documentation.wazuh.com/4.14/quickstart.html
set -euo pipefail

EXPECTED_VERSION="4.14.11"
INSTALLER_URL="https://packages.wazuh.com/4.14/wazuh-install.sh"
WORK_DIR="/root/soclab"
ALLOW_NEWER=0

log()  { printf '%s [install-wazuh] %s\n' "$(date -u +%H:%M:%SZ)" "$*"; }
die()  { log "ERROR: $*" >&2; exit 1; }

case "${1:-}" in
  "") ;;
  --allow-newer) ALLOW_NEWER=1 ;;
  -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
  *) die "unknown argument: $1 (see --help)" ;;
esac

[[ $EUID -eq 0 ]] || die "run with sudo"
. /etc/os-release
[[ "${ID:-}" == "ubuntu" ]] || die "this script supports Ubuntu; found ${PRETTY_NAME:-unknown}"

if systemctl is-active --quiet wazuh-manager 2>/dev/null; then
  log "wazuh-manager is already installed and running; nothing to do"
  /var/ossec/bin/wazuh-control info
  exit 0
fi

mem_mb=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
(( mem_mb >= 3500 )) || die "only ${mem_mb} MB RAM; the indexer needs at least 4 GB"
(( mem_mb >= 7500 )) || log "WARNING: ${mem_mb} MB RAM is below the 8 GB Wazuh recommends"

install -d -m 0700 "$WORK_DIR"
cd "$WORK_DIR"
log "downloading installer from $INSTALLER_URL"
curl -sSfL -o wazuh-install.sh "$INSTALLER_URL"
log "installer sha256: $(sha256sum wazuh-install.sh | cut -d' ' -f1)"

# The installer installs the release it was built for. Refuse a surprise upgrade.
offered=$(grep -m1 -oE '^\s*(readonly\s+)?wazuh_version="[0-9.]+"' wazuh-install.sh | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' || true)
[[ -n "$offered" ]] || die "could not read the version from the installer"
if [[ "$offered" != "$EXPECTED_VERSION" ]]; then
  (( ALLOW_NEWER )) || die "installer provides $offered, this lab was tested with $EXPECTED_VERSION (use --allow-newer to continue)"
  log "WARNING: installing untested version $offered"
fi

log "installing Wazuh $offered (this takes several minutes)"
bash ./wazuh-install.sh -a

chmod 600 "$WORK_DIR"/wazuh-install-files.tar
# Stop unattended upgrades from moving the lab to a release it has not been tested with.
if [[ -f /etc/apt/sources.list.d/wazuh.list ]]; then
  sed -i 's/^deb /#deb /' /etc/apt/sources.list.d/wazuh.list
  apt-get update -qq
fi

log "installation finished"
/var/ossec/bin/wazuh-control info
log "show the dashboard password with:"
log "  sudo tar -O -xf $WORK_DIR/wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt"
