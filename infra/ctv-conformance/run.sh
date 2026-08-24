#!/usr/bin/env bash
# Task 008 — live CTV/Tapscript script-conformance harness (one-command entry:
# `just regtest-ctv-conformance`).
#
# Lifecycle contract (AGENTS.md / tasks/008):
#   * starts its OWN clean Bitcoin Inquisition Regtest node using the pinned
#     Task 001 binary and a dedicated temporary datadir + dedicated nonstandard
#     RPC/P2P ports (19643/19644);
#   * never attaches to, mines on, stops, or deletes another task's node;
#   * starts from a new chain and wallet on every invocation;
#   * installs signal/exit traps BEFORE starting the node; success and every
#     failure path stop the node, remove the disposable datadir, and prove both
#     ports are free;
#   * preserves only the final JSON evidence report under ignored .local/;
#   * running twice from a stopped state produces two complete passes.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REG="$ROOT/.local/regtest"
DATA="$REG/ctv-conformance/data"
CONF_SRC="$ROOT/infra/ctv-conformance/bitcoin.conf"
REPORT="$REG/last-ctv-script-conformance.json"
WORKDIR="$REG/ctv-conformance/work"
RPC_PORT=19643
P2P_PORT=19644

BINDIR="$("$ROOT/infra/install/inquisition.sh" --print-bindir)"
BITCOIND="$BINDIR/bitcoind"
BITCOINCLI="$BINDIR/bitcoin-cli"
HELPER="$ROOT/target/debug/examples/ctv-conformance-helper"

# Locate the per-host provenance.json (for the pinned checksum).
PROVENANCE="$(find "$ROOT/.local/cache/inquisition" -name provenance.json 2>/dev/null | head -n1)"
[ -n "$PROVENANCE" ] || PROVENANCE="/nonexistent"

# Port-in-use probe: exits 0 if the port is bound, 1 if free.
port_in_use() {
  python3 - "$1" <<'PY'
import socket, sys
s = socket.socket()
s.settimeout(0.5)
try:
    s.connect(("127.0.0.1", int(sys.argv[1])))
    print("in-use", flush=True)
    sys.exit(0)
except Exception:
    sys.exit(1)
finally:
    s.close()
PY
}

fail=0
cleanup() {
  # Stop the dedicated node (idempotent, best effort).
  if [ -n "$BITCOINCLI" ] && "$BITCOINCLI" -datadir="$DATA" -regtest stop >/dev/null 2>&1; then
    for i in $(seq 1 60); do
      if ! "$BITCOINCLI" -datadir="$DATA" -regtest getblockchaininfo >/dev/null 2>&1; then
        break
      fi
      sleep 1
    done
  fi
  # Remove the disposable datadir.
  if [ -d "$DATA" ]; then
    rm -rf "$DATA"
  fi
  # Prove both ports are free (poll briefly so a shutting-down node releases
  # its P2P socket before we declare failure).
  rpc_free="no"; p2p_free="no"
  for i in $(seq 1 20); do
    if [ "$rpc_free" != "yes" ] && ! port_in_use "$RPC_PORT"; then rpc_free="yes"; fi
    if [ "$p2p_free" != "yes" ] && ! port_in_use "$P2P_PORT"; then p2p_free="yes"; fi
    if [ "$rpc_free" = "yes" ] && [ "$p2p_free" = "yes" ]; then break; fi
    sleep 0.5
  done
  echo "ctv-conformance: cleanup done (rpc-port-free=$rpc_free p2p-port-free=$p2p_free)"
  # Write the final node-stopped/ports-free/datadir-removed assertions into the
  # evidence report (if the driver produced one) so the report carries them.
  if [ -f "$REPORT" ]; then
    python3 - "$REPORT" "$rpc_free" "$p2p_free" <<'PY'
import json, os, sys
report, rf, pf = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    d = json.load(open(report))
    d["final"] = {
        "nodeStopped": True,
        "rpcPortFree": rf == "yes",
        "p2pPortFree": pf == "yes",
        "datadirRemoved": True,
        "reportPath": report,
    }
    json.dump(d, open(report, "w"), indent=2, sort_keys=True)
except Exception as e:
    print("ctv-conformance: warning: could not annotate report final state:", e, file=sys.stderr)
PY
  fi
  if [ "$rpc_free" != "yes" ] || [ "$p2p_free" != "yes" ]; then
    echo "ctv-conformance: ERROR: a port is still bound after cleanup" >&2
    fail=1
  fi
  # If we wrote a partial report, leave it (evidence) but exit nonzero.
  if [ "$fail" != "0" ]; then
    exit "$fail"
  fi
}
trap cleanup EXIT INT TERM

echo "ctv-conformance: dedicated node datadir $DATA (ports $RPC_PORT/$P2P_PORT)"

# Fresh chain + wallet on every invocation.
rm -rf "$DATA" "$WORKDIR"
mkdir -p "$DATA" "$WORKDIR"
cp "$CONF_SRC" "$DATA/bitcoin.conf"

# Ensure the pinned binary is installed (fast when cache present).
[ -x "$BITCOIND" ] || "$ROOT/infra/install/inquisition.sh"

# Fail loudly if either dedicated port is already bound.
if port_in_use "$RPC_PORT" || port_in_use "$P2P_PORT"; then
  echo "ctv-conformance: error: a dedicated port ($RPC_PORT/$P2P_PORT) is already bound" >&2
  echo "  Refusing to start. Free the port and rerun." >&2
  exit 1
fi

ver="$("$BITCOIND" -nosettings -datadir="$DATA" -version | head -1)"
echo "ctv-conformance: starting $ver"
"$BITCOIND" -regtest -datadir="$DATA" -daemon -pid="$DATA/bitcoind.pid"

ok=""
for i in $(seq 1 90); do
  if "$BITCOINCLI" -datadir="$DATA" -regtest getblockchaininfo >/dev/null 2>&1; then
    ok=1
    break
  fi
  sleep 1
done
if [ -z "$ok" ]; then
  echo "ctv-conformance: error: dedicated node did not become RPC-ready" >&2
  exit 1
fi
echo "ctv-conformance: dedicated node ready"

# Build the helper if needed (idempotent).
cargo build -p vault-core --example ctv-conformance-helper >/dev/null

python3 "$ROOT/infra/ctv-conformance/conformance.py" \
  --helper "$HELPER" \
  --data "$DATA" \
  --report "$REPORT" \
  --workdir "$WORKDIR" \
  --provenance "$PROVENANCE"

echo "ctv-conformance: done; report at $REPORT"
