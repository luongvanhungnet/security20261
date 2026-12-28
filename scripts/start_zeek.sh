#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INTERFACE="${ZEEK_IFACE:-tailscale0}"
UI_PORT="${UI_PORT:-8585}"
LOG_DIR="${ZEEK_LOG_DIR:-$ROOT_DIR/runtime/zeek}"
ZEEK_BIN="${ZEEK_BIN:-/opt/zeek/bin/zeek}"

if [[ ! -x "$ZEEK_BIN" ]]; then
  ZEEK_BIN="$(command -v zeek)"
fi

BPF_FILTER="not port ${UI_PORT}"
if [[ -n "${CLIENT_IP:-}" && -n "${SERVER_IP:-}" ]]; then
  BPF_FILTER="host ${CLIENT_IP} and host ${SERVER_IP} and not port ${UI_PORT}"
elif [[ -n "${SSH_CONNECTION:-}" ]]; then
  read -r AUTO_CLIENT _ AUTO_SERVER _ <<< "$SSH_CONNECTION"
  if [[ -n "${AUTO_CLIENT:-}" && -n "${AUTO_SERVER:-}" ]]; then
    if ip -o addr show dev "$INTERFACE" 2>/dev/null | grep -Fq " ${AUTO_SERVER}/"; then
      BPF_FILTER="host ${AUTO_CLIENT} and host ${AUTO_SERVER} and not port ${UI_PORT}"
    fi
  fi
fi

mkdir -p "$LOG_DIR"
cd "$LOG_DIR"

echo "Zeek interface : $INTERFACE"
echo "Excluded port  : $UI_PORT (HTML dashboard)"
echo "BPF filter     : $BPF_FILTER"
echo "Log directory  : $LOG_DIR"

exec sudo "$ZEEK_BIN" -i "$INTERFACE" -f "$BPF_FILTER" "$ROOT_DIR/zeek/json-logs.zeek"
