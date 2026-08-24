#!/usr/bin/env bash
# Stop the project-local Regtest node (idempotent; harmless if already stopped).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DATA="$ROOT/.local/regtest/data"
BINDIR="$("$ROOT/infra/install/inquisition.sh" --print-bindir 2>/dev/null || true)"
BITCOINCLI="${BINDIR:+$BINDIR/bitcoin-cli}"

if [ -n "$BITCOINCLI" ] && "$BITCOINCLI" -datadir="$DATA" -regtest stop >/dev/null 2>&1; then
  echo "regtest: stop requested; waiting for node to exit"
  for i in $(seq 1 60); do
    if ! "$BITCOINCLI" -datadir="$DATA" -regtest getblockchaininfo >/dev/null 2>&1; then
      echo "regtest: node stopped"
      exit 0
    fi
    sleep 1
  done
  echo "regtest: warning: node did not exit within 60s (pid $(cat "$DATA/bitcoind.pid" 2>/dev/null || echo unknown))"
  exit 1
fi

echo "regtest: node not running; nothing to do"
