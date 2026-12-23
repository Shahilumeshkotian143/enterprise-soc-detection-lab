#!/usr/bin/env bash
# ATK-010  TCP port scan of a host  (T1046)
#
# Host: Linux endpoint.   Usage: sudo ./atk-010-port-scan.sh run|cleanup
# Prerequisite: the simulated server (atk-net-server.sh start) on the sensor VM.
# Tries 40 closed ports on the simulated server only.
SCENARIO=ATK-010
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

do_run() {
  add_sim_route
  for port in $(seq 8001 8040); do
    timeout 1 bash -c "exec 3<>/dev/tcp/$SIM_SERVER_IP/$port" 2>/dev/null || true
  done
  log "probed 40 ports on $SIM_SERVER_IP"
}

do_cleanup() { del_sim_route; log "removed the simulation route"; }

main "$@"
