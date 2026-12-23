#!/usr/bin/env bash
# Run a search against the Wazuh indexer and print the JSON result.
#
# Usage:    sudo ./indexer-search.sh [--index PATTERN] QUERY.json
#           sudo ./indexer-search.sh --index 'wazuh-archives-4.x-*' - < query.json
# Run on:   the SIEM server
# Index:    wazuh-alerts-4.x-* (default) holds alerts; wazuh-archives-4.x-* holds every
#           event, which threat hunting needs.
# Password: from SOCLAB_INDEXER_PASSWORD, else from the installer's archive
#           /root/soclab/wazuh-install-files.tar, else typed at a prompt. It reaches curl
#           through a pipe, so it never appears in the process list.
# TLS:      the server certificate is checked against the lab's own certificate authority.
# Changes:  none; this only reads.
set -euo pipefail

INDEX='wazuh-alerts-4.x-*'
URL="${SOCLAB_INDEXER_URL:-https://127.0.0.1:9200}"
CA="${SOCLAB_INDEXER_CA:-/etc/wazuh-indexer/certs/root-ca.pem}"
USER_NAME="${SOCLAB_INDEXER_USER:-admin}"
ARCHIVE=/root/soclab/wazuh-install-files.tar
QUERY=""

die() { printf 'indexer-search: %s\n' "$*" >&2; exit 1; }

while (( $# )); do
  case "$1" in
    --index) INDEX="${2:-}"; shift 2 ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    -) QUERY=-; shift ;;
    -*) die "unknown argument: $1" ;;
    *) QUERY="$1"; shift ;;
  esac
done

[[ -n $QUERY ]] || die "give a query file, or - for standard input"
[[ $QUERY == - || -f $QUERY ]] || die "no such file: $QUERY"
[[ $INDEX =~ ^[A-Za-z0-9._*,-]+$ ]] || die "invalid index pattern"
[[ -r $CA ]] || die "cannot read $CA (run with sudo, or set SOCLAB_INDEXER_CA)"

password="${SOCLAB_INDEXER_PASSWORD:-}"
if [[ -z $password && -r $ARCHIVE ]]; then
  password="$(tar -O -xf "$ARCHIVE" wazuh-install-files/wazuh-passwords.txt |
    awk -v q="'" -v u="$USER_NAME" \
      '$1 == "indexer_username:" && $2 == q u q {getline; split($0, part, q); print part[2]; exit}')"
fi
if [[ -z $password ]]; then
  read -r -s -p "Password for $USER_NAME: " password </dev/tty
  printf '\n' >&2
fi
[[ -n $password ]] || die "no password"
escaped="${password//\\/\\\\}"
escaped="${escaped//\"/\\\"}"

curl --silent --show-error --globoff --fail-with-body --cacert "$CA" \
  --config <(printf 'user = "%s:%s"\n' "$USER_NAME" "$escaped") \
  --header 'Content-Type: application/json' \
  --data-binary @"$QUERY" \
  "$URL/$INDEX/_search?pretty"
