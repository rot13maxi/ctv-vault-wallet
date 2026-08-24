#!/usr/bin/env bash
# Start the project-local Bitcoin Inquisition Regtest node (idempotent).
# Waits for RPC readiness and fails with useful diagnostics on timeout or a
# wrong binary/network. Never touches the default Bitcoin datadir.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DATA="$ROOT/.local/regtest/data"
CONF_SRC="$ROOT/infra/regtest/bitcoin.conf"

# Ensure the pinned binary is installed (fast when cache already present).
BINDIR="$("$ROOT/infra/install/inquisition.sh" --print-bindir)"
BITCOIND="$BINDIR/bitcoind"
BITCOINCLI="$BINDIR/bitcoin-cli"

mkdir -p "$DATA"

# Install the deterministic configuration into the project-local datadir.
if [ ! -f "$DATA/bitcoin.conf" ]; then
  cp "$CONF_SRC" "$DATA/bitcoin.conf"
fi

# Idempotency: if our node is already running and answering, do nothing.
if "$BITCOINCLI" -datadir="$DATA" -regtest getblockchaininfo >/dev/null 2>&1; then
  chain="$("$BITCOINCLI" -datadir="$DATA" -regtest getblockchaininfo 2>/dev/null | python3 -c 'import sys,json;print(json.load(sys.stdin)["chain"])' 2>/dev/null || true)"
  if [ "$chain" = "regtest" ]; then
    echo "regtest: node already running (chain=regtest); nothing to do"
    exit 0
  fi
fi

# If a process is already bound to our RPC port but not answering as expected,
# fail loudly instead of silently starting a second node.
if python3 - "$DATA" <<'PY' 2>/dev/null; then
import socket, sys
s = socket.socket()
try:
    s.connect(("127.0.0.1", 19543))
    print("port-in-use", flush=True)
finally:
    s.close()
PY
  echo "error: 127.0.0.1:19543 is already bound but the node is not answering" >&2
  echo "  Refusing to start a second node. Investigate what holds the port." >&2
  exit 1
fi

# Isolate the version probe with -nosettings and the project-local datadir so
# it never touches (or recreates) the user's default Bitcoin settings.json.
ver="$("$BITCOIND" -nosettings -datadir="$DATA" -version | head -1)"
echo "regtest: starting Bitcoin Inquisition ($ver)"
"$BITCOIND" -regtest -datadir="$DATA" -daemon -pid="$DATA/bitcoind.pid"

# Wait for RPC readiness.
ok=""
for i in $(seq 1 90); do
  if "$BITCOINCLI" -datadir="$DATA" -regtest getblockchaininfo >/dev/null 2>&1; then
    ok=1
    break
  fi
  sleep 1
done

if [ -z "$ok" ]; then
  echo "error: node did not become RPC-ready within 90s" >&2
  echo "  --- tail of debug.log ---" >&2
  tail -n 40 "$DATA/regtest/debug.log" 2>/dev/null || true
  echo "  --- end ---" >&2
  exit 1
fi

chain="$("$BITCOINCLI" -datadir="$DATA" -regtest getblockchaininfo | python3 -c 'import sys,json;print(json.load(sys.stdin)["chain"])')"
if [ "$chain" != "regtest" ]; then
  echo "error: expected chain=regtest but got '$chain'" >&2
  exit 1
fi

echo "regtest: node ready (chain=$chain, data dir $DATA)"
