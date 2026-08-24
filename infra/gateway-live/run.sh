#!/usr/bin/env bash
# Task 013 — node-gateway live Regtest harness (one-command entry:
# `just regtest-gateway-live`).
#
# Lifecycle contract (AGENTS.md / tasks/013-node-gateway.md, modeled directly
# on infra/graph-live/run.sh and reusing its proven pattern):
#   * starts its OWN clean Bitcoin Inquisition Regtest node using the pinned
#     Task 001 binary and a dedicated temporary datadir + dedicated nonstandard
#     RPC/P2P ports (19663/19664), and the gateway on HTTP port 19665;
#   * PREFLIGHTS all three dedicated ports READ-ONLY (before deleting or
#     writing any report/datadir/work state): if a dedicated port is already
#     bound, it exits nonzero WITHOUT touching the report, datadir, or workdir,
#     and never issues a stop to a foreign node (zero RPC stop);
#   * tracks the owned node PID it started AND the owned gateway PID; teardown
#     escalates per process: gateway TERM -> wait <= 5 s -> KILL; node RPC stop
#     -> wait -> TERM -> KILL. Only owned PIDs are ever signalled.
#   * runs the driver as a MANAGED BACKGROUND PROCESS (tracked PID), so on
#     INT/TERM it can kill+wait the driver, unconditionally delete the report
#     and its .tmp sibling, and exit 130/143;
#   * assigns each invocation a unique RUN TOKEN; a report is preserved on
#     success ONLY if the driver returned 0 AND the report carries the current
#     run token;
#   * starts from a new chain and wallet on every invocation;
#   * installs signal/exit traps BEFORE starting anything; every success and
#     failure path stops both owned processes, removes the disposable datadir,
#     deletes the report and its .tmp sibling unless the run verifiably passed,
#     and PROVES all three ports are free (exiting nonzero if any is bound);
#   * preserves only the final JSON evidence report under ignored .local/;
#   * running twice from a stopped state produces two complete passes.
#
# Test hooks (documented, default off; used only by the portable lifecycle
# tests in test_lifecycle.sh):
#   GATEWAY_LIVE_DRIVER=<path>   run <path> as the driver instead of
#                                `python3 infra/gateway-live/gateway_live.py`.
#   GATEWAY_LIVE_SKIP_NODE=1     skip binary resolution, node startup, RPC-wait
#                                and cargo build; run the driver immediately.
#   GATEWAY_LIVE_RUN_TOKEN=<tok> override the per-invocation run token.
#   GATEWAY_LIVE_KILL_MODE=term|kill   force the gateway teardown path (used by
#                                the teardown regressions).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REG="$ROOT/.local/regtest"
DATA="$REG/gateway-live/data"
CONF_SRC="$ROOT/infra/gateway-live/bitcoin.conf"
REPORT="$REG/last-gateway-live.json"
WORKDIR="$REG/gateway-live/work"
RPC_PORT=19663
P2P_PORT=19664
HTTP_PORT=19665
GATEWAY_BIN="$ROOT/target/debug/node-gateway"

# Tool paths are pre-initialized to empty so the cleanup trap below is safe to
# run in the early window (before the pinned binary is resolved/installed).
BITCOIND=""
BITCOINCLI=""
PROVENANCE="/nonexistent"

# ---- Ownership / run-token tracking (empty/zero until actually owned) ----
# NODE_STARTED/GATEWAY_STARTED =1 only after THIS run started the process.
# NODE_PID / GATEWAY_PID are the PIDs THIS run owns.
# REPORT_OWNED =1 only after this run took over the report slot.
# DRIVER_PID the managed background driver PID.
# PRESERVE_REPORT =1 only on verified success (driver==0 + current run token).
NODE_STARTED=0
NODE_PID=""
GATEWAY_STARTED=0
GATEWAY_PID=""
REPORT_OWNED=0
DRIVER_PID=""
PRESERVE_REPORT=0

# Unique per-invocation run token. Overridable (for deterministic tests) via
# GATEWAY_LIVE_RUN_TOKEN; defaults to pid+seconds.
RUN_TOKEN="${GATEWAY_LIVE_RUN_TOKEN:-$$-$(date -u +%s)}"

port_in_use() {
  python3 - "$1" <<'PY'
import socket, sys
s = socket.socket()
s.settimeout(0.5)
try:
    s.connect(("127.0.0.1", int(sys.argv[1])))
    sys.exit(0)
except Exception:
    sys.exit(1)
finally:
    s.close()
PY
}

fail=0

# Kill+wait the managed background driver (if any), TERM then KILL as fallback.
stop_driver() {
  if [ -n "$DRIVER_PID" ] && kill -0 "$DRIVER_PID" 2>/dev/null; then
    kill -TERM "$DRIVER_PID" 2>/dev/null || true
    for ((i=1; i<=20; i++)); do
      kill -0 "$DRIVER_PID" 2>/dev/null || break
      sleep 0.1
    done
    kill -KILL "$DRIVER_PID" 2>/dev/null || true
  fi
  wait "$DRIVER_PID" 2>/dev/null || true
}

# Stop the OWNED gateway process: TERM -> wait <= 5 s -> KILL. A foreign
# listener is never signalled. Returns nonzero if it cannot be confirmed gone.
stop_owned_gateway() {
  if [ "$GATEWAY_STARTED" != "1" ] || [ -z "$GATEWAY_PID" ]; then
    return 0
  fi
  local mode="${GATEWAY_LIVE_KILL_MODE:-term}"
  if [ "$mode" = "term" ]; then
    kill -TERM "$GATEWAY_PID" 2>/dev/null || true
    for ((i=1; i<=50; i++)); do
      if ! kill -0 "$GATEWAY_PID" 2>/dev/null; then
        return 0
      fi
      sleep 0.1
    done
    echo "gateway-live: warning: owned gateway pid $GATEWAY_PID did not exit on TERM within 5s; escalating to KILL" >&2
  fi
  kill -KILL "$GATEWAY_PID" 2>/dev/null || true
  for ((i=1; i<=20; i++)); do
    if ! kill -0 "$GATEWAY_PID" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  echo "gateway-live: ERROR: owned gateway pid $GATEWAY_PID still alive after TERM/KILL" >&2
  return 1
}

# Stop the node ONLY if this run started it (owned PID). Preferred path is a
# clean RPC `stop`; on failure escalate to a bounded TERM then KILL.
stop_owned_node() {
  if [ "$NODE_STARTED" != "1" ] || [ -z "$NODE_PID" ]; then
    return 0
  fi
  local rpc_ok=no
  if [ -n "${GATEWAY_LIVE_STOP_RPC_STUB:-}" ]; then
    "$GATEWAY_LIVE_STOP_RPC_STUB" "$NODE_PID" >/dev/null 2>&1 && rpc_ok=yes
  elif [ -n "$BITCOINCLI" ] && "$BITCOINCLI" -datadir="$DATA" -regtest stop >/dev/null 2>&1; then
    rpc_ok=yes
  fi
  if [ "$rpc_ok" = "yes" ]; then
    for ((i=1; i<=60; i++)); do
      if ! kill -0 "$NODE_PID" 2>/dev/null; then
        return 0
      fi
      sleep 1
    done
  fi
  echo "gateway-live: warning: RPC stop failed for owned node pid $NODE_PID; escalating to TERM/KILL" >&2
  kill -TERM "$NODE_PID" 2>/dev/null || true
  for ((i=1; i<=20; i++)); do
    if ! kill -0 "$NODE_PID" 2>/dev/null; then
      return 0
    fi
    sleep 0.5
  done
  kill -KILL "$NODE_PID" 2>/dev/null || true
  for ((i=1; i<=20; i++)); do
    if ! kill -0 "$NODE_PID" 2>/dev/null; then
      return 0
    fi
    sleep 0.5
  done
  echo "gateway-live: ERROR: owned node pid $NODE_PID still alive after TERM/KILL" >&2
  return 1
}

cleanup() {
  if [ "$REPORT_OWNED" != "1" ]; then
    return 0
  fi
  stop_driver
  stop_owned_gateway || fail=1
  stop_owned_node || fail=1
  rm -rf "$DATA" "$WORKDIR"
  if [ "$PRESERVE_REPORT" != "1" ]; then
    rm -f "$REPORT" "$REPORT.tmp"
  fi
  rpc_free="no"; p2p_free="no"; http_free="no"
  for ((i=1; i<=20; i++)); do
    if [ "$rpc_free" != "yes" ] && ! port_in_use "$RPC_PORT"; then rpc_free="yes"; fi
    if [ "$p2p_free" != "yes" ] && ! port_in_use "$P2P_PORT"; then p2p_free="yes"; fi
    if [ "$http_free" != "yes" ] && ! port_in_use "$HTTP_PORT"; then http_free="yes"; fi
    if [ "$rpc_free" = "yes" ] && [ "$p2p_free" = "yes" ] && [ "$http_free" = "yes" ]; then break; fi
    sleep 0.5
  done
  echo "gateway-live: cleanup done (rpc-port-free=$rpc_free p2p-port-free=$p2p_free http-port-free=$http_free)"
  if [ "$rpc_free" != "yes" ] || [ "$p2p_free" != "yes" ] || [ "$http_free" != "yes" ]; then
    echo "gateway-live: ERROR: a port is still bound after cleanup" >&2
    fail=1
  fi
  return "$fail"
}

on_exit() {
  local status="$?" cleanup_status=0
  trap - EXIT INT TERM
  cleanup || cleanup_status="$?"
  if [ "$status" -eq 0 ]; then
    exit "$cleanup_status"
  fi
  exit "$status"
}

on_signal() {
  local signal="$1" code cleanup_status=0
  case "$signal" in
    INT) code=130 ;;
    TERM) code=143 ;;
    *) code=1 ;;
  esac
  trap - EXIT INT TERM
  cleanup || cleanup_status="$?"
  if [ "$cleanup_status" -ne 0 ]; then
    echo "gateway-live: ERROR: signal-triggered cleanup could not confirm a clean teardown (leaked node/port); exiting nonzero" >&2
    exit 1
  fi
  exit "$code"
}
trap on_exit EXIT
trap 'on_signal INT' INT
trap 'on_signal TERM' TERM

# ---- READ-ONLY PREFLIGHT (before deleting/writing REPORT/DATA/WORK) ----
if port_in_use "$RPC_PORT" || port_in_use "$P2P_PORT" || port_in_use "$HTTP_PORT"; then
  echo "gateway-live: error: a dedicated port ($RPC_PORT/$P2P_PORT/$HTTP_PORT) is already bound; refusing to disturb it (read-only abort)" >&2
  exit 1
fi

echo "gateway-live: dedicated node datadir $DATA (ports $RPC_PORT/$P2P_PORT), gateway HTTP $HTTP_PORT"

# ---- Early integrity (BEFORE any installer/download or node setup) ----
REPORT_OWNED=1
mkdir -p "$REG"
rm -f "$REPORT" "$REPORT.tmp"
printf '{"status":"running","pid":%s,"runToken":"%s","startedAt":"%s","task":"013-node-gateway"}\n' \
  "$$" "$RUN_TOKEN" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$REPORT"

rm -rf "$DATA" "$WORKDIR"
mkdir -p "$DATA" "$WORKDIR"
cp "$CONF_SRC" "$DATA/bitcoin.conf"

if [ "${GATEWAY_LIVE_SKIP_NODE:-}" != "1" ]; then
  BINDIR="$("$ROOT/infra/install/inquisition.sh" --print-bindir)"
  BITCOIND="$BINDIR/bitcoind"
  BITCOINCLI="$BINDIR/bitcoin-cli"
  [ -x "$BITCOIND" ] || "$ROOT/infra/install/inquisition.sh"

  PROVENANCE="$(find "$ROOT/.local/cache/inquisition" -name provenance.json 2>/dev/null | head -n1)"
  [ -n "$PROVENANCE" ] || PROVENANCE="/nonexistent"

  ver="$("$BITCOIND" -nosettings -datadir="$DATA" -version | head -1)"
  echo "gateway-live: starting $ver"
  "$BITCOIND" -regtest -datadir="$DATA" -daemon -pid="$DATA/bitcoind.pid"

  if [ -f "$DATA/bitcoind.pid" ]; then
    NODE_PID="$(cat "$DATA/bitcoind.pid")"
  fi
  NODE_STARTED=1

  ok=""
  for ((i=1; i<=90; i++)); do
    if "$BITCOINCLI" -datadir="$DATA" -regtest getblockchaininfo >/dev/null 2>&1; then
      ok=1
      break
    fi
    sleep 1
  done
  if [ -z "$ok" ]; then
    echo "gateway-live: error: dedicated node did not become RPC-ready" >&2
    exit 1
  fi
  echo "gateway-live: dedicated node ready"

  cargo build -p node-gateway >/dev/null
  if [ ! -x "$GATEWAY_BIN" ]; then
    echo "gateway-live: error: gateway binary missing at $GATEWAY_BIN" >&2
    exit 1
  fi

  # Start the gateway as an OWNED background process on HTTP port 19665,
  # pointed at the dedicated node via the deterministic RPC user/password.
  VAULT_NETWORK=regtest VAULT_BIND=127.0.0.1 VAULT_PORT="$HTTP_PORT" \
  GATEWAY_RPC_URL="http://127.0.0.1:$RPC_PORT/" \
  GATEWAY_RPC_USER=ctvgw GATEWAY_RPC_PASSWORD=ctvgw-regtest-19663 \
  GATEWAY_RPC_TIMEOUT_MS=10000 \
  GATEWAY_POLL_INTERVAL_MS=500 \
  "$GATEWAY_BIN" >"$WORKDIR/gateway.log" 2>&1 &
  GATEWAY_PID=$!
  GATEWAY_STARTED=1

  gok=""
  for ((i=1; i<=40; i++)); do
    if ! kill -0 "$GATEWAY_PID" 2>/dev/null; then
      echo "gateway-live: error: gateway exited early; see $WORKDIR/gateway.log" >&2
      exit 1
    fi
    if python3 - "$HTTP_PORT" <<'PY' >/dev/null 2>&1; then
import socket, sys
s = socket.socket(); s.settimeout(0.5)
try:
    s.connect(("127.0.0.1", int(sys.argv[1]))); sys.exit(0)
except Exception:
    sys.exit(1)
finally:
    s.close()
PY
      gok=1
      break
    fi
    sleep 0.25
  done
  if [ -z "$gok" ]; then
    echo "gateway-live: error: gateway did not bind HTTP port $HTTP_PORT" >&2
    exit 1
  fi
  if ! kill -0 "$GATEWAY_PID" 2>/dev/null; then
    echo "gateway-live: error: gateway died right after binding; see $WORKDIR/gateway.log" >&2
    exit 1
  fi
  echo "gateway-live: gateway ready on $HTTP_PORT (pid $GATEWAY_PID)"
fi

# ---- Managed background driver ----
if [ -n "${GATEWAY_LIVE_DRIVER:-}" ]; then
  driver_cmd=( "$GATEWAY_LIVE_DRIVER" )
else
  driver_cmd=( python3 "$ROOT/infra/gateway-live/gateway_live.py" )
fi
"${driver_cmd[@]}" \
  --node-data "$DATA" \
  --gateway-port "$HTTP_PORT" \
  --gateway-pid "$GATEWAY_PID" \
  --report "$REPORT" \
  --workdir "$WORKDIR" \
  --provenance "$PROVENANCE" \
  --run-token "$RUN_TOKEN" &
DRIVER_PID=$!

if wait "$DRIVER_PID"; then
  TOKEN_OK=""
  if [ -f "$REPORT" ]; then
    set +e
    python3 - "$REPORT" "$RUN_TOKEN" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    sys.exit(0 if d.get("runToken") == sys.argv[2] else 1)
except Exception:
    sys.exit(1)
PY
    rc=$?
    set -e
    if [ "$rc" -eq 0 ]; then
      TOKEN_OK=1
    fi
  fi
  if [ "$TOKEN_OK" = "1" ]; then
    PRESERVE_REPORT=1
    echo "gateway-live: done; report at $REPORT"
  else
    echo "gateway-live: error: driver returned 0 but no report carries the current run token" >&2
    exit 1
  fi
else
  echo "gateway-live: error: driver failed" >&2
  exit 1
fi
