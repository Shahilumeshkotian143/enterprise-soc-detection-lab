# Shared helpers for the SOC lab attack simulations. Source this file; do not run it.
#
# Safety model:
#   * A scenario refuses to run unless /etc/soclab-lab-host exists. Create that file
#     only on a disposable, isolated lab machine: sudo touch /etc/soclab-lab-host
#   * Everything a scenario creates is prefixed "soclab-" and removed by "cleanup".
#   * Nothing here exploits a vulnerability, steals a credential or runs malware.
# shellcheck shell=bash
set -euo pipefail

# Stand-in for an internet server (RFC 5737 documentation range, never routable).
SIM_SERVER_IP="${SIM_SERVER_IP:-203.0.113.50}"
SIM_NETWORK="203.0.113.0/24"
# The lab sensor/SIEM, which also hosts the simulated server.
SENSOR_IP="${SENSOR_IP:-10.10.20.5}"

log() { printf '%s [%s] %s\n' "$(date -u +%H:%M:%SZ)" "${SCENARIO:-simulation}" "$*"; }
die() { log "ERROR: $*" >&2; exit 1; }

require_lab_host() {
  [[ -f /etc/soclab-lab-host ]] ||
    die "refusing to run: /etc/soclab-lab-host is missing (see attack-simulation/README.md)"
}

require_root() { [[ $EUID -eq 0 ]] || die "run with sudo"; }

confirm() {
  [[ ${ASSUME_YES:-0} == 1 ]] && return 0
  local reply=""
  read -r -p "$1 [y/N] " reply
  [[ $reply == [yY] ]] || die "aborted"
}

# Route traffic for the simulated internet through the sensor host (network scenarios).
add_sim_route() { ip route replace "$SIM_NETWORK" via "$SENSOR_IP"; }
del_sim_route() { ip route del "$SIM_NETWORK" via "$SENSOR_IP" 2>/dev/null || true; }

# main <action> [--yes] [args...]: every scenario script ends with: main "$@"
main() {
  local action="${1:-}"
  [[ $# -gt 0 ]] && shift
  ASSUME_YES=0
  local args=()
  while (( $# )); do
    case "$1" in
      --yes) ASSUME_YES=1 ;;
      *) args+=("$1") ;;
    esac
    shift
  done
  if [[ $action == "" || $action == -h || $action == --help ]]; then
    sed -n '2,/^[^#]/{/^#/s/^# \{0,1\}//p}' "$0"
    return 0
  fi
  declare -F "do_$action" >/dev/null || die "unknown action '$action' (try --help)"
  require_lab_host
  require_root
  "do_$action" "${args[@]}"
}
