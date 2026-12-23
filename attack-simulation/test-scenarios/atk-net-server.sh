#!/usr/bin/env bash
# Start or stop the simulated internet server used by the network scenarios.
#
# Host: the sensor (SIEM) VM.   Usage: sudo ./atk-net-server.sh start|stop|status
# Adds 203.0.113.50 to the capture interface and runs sim_server.py as a temporary
# systemd unit. Environment: LAB_IFACE (default lan0).
SCENARIO=SIM-SERVER
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

LAB_IFACE="${LAB_IFACE:-lan0}"
UNIT=soclab-sim-server
INSTALL_DIR=/opt/soclab/sim

do_start() {
  ip link show "$LAB_IFACE" >/dev/null 2>&1 || die "no interface $LAB_IFACE (set LAB_IFACE)"
  ip addr replace "$SIM_SERVER_IP/32" dev "$LAB_IFACE"
  install -d -m 0755 "$INSTALL_DIR"
  install -m 0644 "$(dirname "$0")/sim_server.py" "$INSTALL_DIR/sim_server.py"
  systemctl stop "$UNIT" 2>/dev/null || true
  systemctl reset-failed "$UNIT" 2>/dev/null || true
  systemd-run --quiet --unit="$UNIT" --collect /usr/bin/python3 "$INSTALL_DIR/sim_server.py" --bind "$SIM_SERVER_IP"
  sleep 1
  systemctl is-active --quiet "$UNIT" || die "server did not start: journalctl -u $UNIT"
  log "listening on $SIM_SERVER_IP (HTTP 80, TCP 4444)"
}

do_stop() {
  systemctl stop "$UNIT" 2>/dev/null || true
  ip addr del "$SIM_SERVER_IP/32" dev "$LAB_IFACE" 2>/dev/null || true
  rm -rf "$INSTALL_DIR"
  log "stopped and removed $SIM_SERVER_IP"
}

do_status() { systemctl is-active "$UNIT" || true; }

main "$@"
