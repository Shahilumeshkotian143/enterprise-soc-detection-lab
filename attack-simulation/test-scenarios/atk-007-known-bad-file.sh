#!/usr/bin/env bash
# ATK-007  A file with a known-bad hash arrives on a host  (T1105)
#
# Uses the EICAR test file: a harmless 68-byte text file that security products agree
# to treat as malware. Host: Linux endpoint.
# Usage: sudo ./atk-007-known-bad-file.sh run|download|cleanup
#   run       write the file locally (file integrity monitoring + hash list)
#   download  fetch it over HTTP from the simulated server (also seen by the sensor);
#             start that server first: see atk-net-server.sh
SCENARIO=ATK-007
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

WORK=/tmp/soclab-atk007

# Assembled at run time so this script is not itself flagged by antivirus software.
eicar() {
  printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR' '-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
}

do_run() {
  install -d -m 0755 "$WORK"
  sleep 2 # give file integrity monitoring time to start watching the new folder
  eicar >"$WORK/eicar.txt"
  log "wrote $WORK/eicar.txt"
}

do_download() {
  install -d -m 0755 "$WORK"
  add_sim_route
  sleep 2
  curl -sSf --max-time 10 -o "$WORK/downloaded.txt" "http://$SIM_SERVER_IP/eicar.txt" ||
    die "download failed: is the simulated server running?"
  log "downloaded the test file"
}

do_cleanup() {
  rm -rf "$WORK"
  del_sim_route
  log "removed test files"
}

main "$@"
