#!/usr/bin/env bash
# ATK-013  Command-and-control style connections  (T1571, T1071.001)
#
# Host: Linux endpoint.   Usage: sudo ./atk-013-beacon.sh run|cleanup
# Prerequisite: the simulated server on the sensor VM. Sends a marker string to
# TCP 4444 and one HTTP request with the user agent "soclab-beacon". Nothing is
# executed and no commands are received.
SCENARIO=ATK-013
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

do_run() {
  add_sim_route
  timeout 5 bash -c "exec 3<>/dev/tcp/$SIM_SERVER_IP/4444; echo soclab-beacon >&3; head -n 1 <&3" >/dev/null ||
    die "could not connect to port 4444: is the simulated server running?"
  curl -sSf --max-time 10 -A soclab-beacon "http://$SIM_SERVER_IP/soclab-test/checkin" >/dev/null ||
    die "HTTP request failed"
  log "connected to port 4444 and sent one beacon request"
}

do_cleanup() { del_sim_route; log "removed the simulation route"; }

main "$@"
