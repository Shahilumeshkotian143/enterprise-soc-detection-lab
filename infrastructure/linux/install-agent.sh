#!/usr/bin/env bash
# Install and enrol the Wazuh agent on an Ubuntu/Debian endpoint and enable auditd.
#
# Usage:    sudo ./install-agent.sh --manager 10.10.20.5 [--group linux] [--no-start]
# Requires: root, internet access, and TCP 1514/1515 reachable on the manager.
#           The agent group must already exist on the manager
#           (infrastructure/wazuh/configure-manager.sh creates "linux" and "windows").
# Run from: the infrastructure/linux folder (it installs audit/50-soclab.rules).
set -euo pipefail

AGENT_VERSION="4.14.11-1"
MANAGER=""
GROUP="linux"
START=1
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

log() { printf '%s [install-agent] %s\n' "$(date -u +%H:%M:%SZ)" "$*"; }
die() { log "ERROR: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --manager) MANAGER="${2:-}"; shift 2 ;;
    --group) GROUP="${2:-}"; shift 2 ;;
    --no-start) START=0; shift ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ $EUID -eq 0 ]] || die "run with sudo"
[[ -n "$MANAGER" ]] || die "--manager <address> is required"
[[ "$MANAGER" =~ ^[A-Za-z0-9._-]+$ ]] || die "invalid manager address: $MANAGER"
[[ "$GROUP" =~ ^[A-Za-z0-9_-]+$ ]] || die "invalid group name: $GROUP"
[[ -f "$SCRIPT_DIR/audit/50-soclab.rules" ]] || die "audit/50-soclab.rules not found next to this script"

export DEBIAN_FRONTEND=noninteractive
log "installing prerequisites and auditd"
apt-get update -qq
apt-get install -y -qq curl gnupg auditd >/dev/null

if [[ ! -f /usr/share/keyrings/wazuh.gpg ]]; then
  curl -sSf https://packages.wazuh.com/key/GPG-KEY-WAZUH |
    gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
  chmod 644 /usr/share/keyrings/wazuh.gpg
fi
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
  >/etc/apt/sources.list.d/wazuh.list
apt-get update -qq

log "installing wazuh-agent $AGENT_VERSION (manager $MANAGER, group $GROUP)"
WAZUH_MANAGER="$MANAGER" WAZUH_AGENT_GROUP="$GROUP" \
  apt-get install -y -qq "wazuh-agent=$AGENT_VERSION" >/dev/null
# The agent must never be newer than the manager.
apt-mark hold wazuh-agent >/dev/null
sed -i 's/^deb /#deb /' /etc/apt/sources.list.d/wazuh.list

log "installing audit rules"
install -m 0640 "$SCRIPT_DIR/audit/50-soclab.rules" /etc/audit/rules.d/50-soclab.rules
augenrules --load >/dev/null
systemctl enable --now auditd >/dev/null 2>&1

# The agent adds audit.log to its configuration only if auditd was already present when
# it was installed. Make sure it is there either way (never twice: that duplicates events).
if ! grep -q '<location>/var/log/audit/audit.log</location>' /var/ossec/etc/ossec.conf; then
  printf '<ossec_config>\n  <localfile>\n    <log_format>audit</log_format>\n    <location>/var/log/audit/audit.log</location>\n  </localfile>\n</ossec_config>\n' \
    >>/var/ossec/etc/ossec.conf
  log "added audit.log to the agent configuration"
fi

if (( START )); then
  systemctl daemon-reload
  systemctl enable --now wazuh-agent >/dev/null 2>&1
  for _ in $(seq 1 30); do
    if grep -q "status='connected'" /var/ossec/var/run/wazuh-agentd.state 2>/dev/null; then
      log "agent connected to $MANAGER"
      exit 0
    fi
    sleep 2
  done
  die "agent did not connect within 60s; check /var/ossec/logs/ossec.log"
fi
log "installed; start with: systemctl enable --now wazuh-agent"
