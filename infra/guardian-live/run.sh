#!/usr/bin/env bash
# Task 014 — guardian live Regtest harness (one-command entry:
# `just regtest-guardian-live`).
#
# Lifecycle contract (AGENTS.md / tasks/014-guardian.md, modeled directly on
# infra/gateway-live/run.sh and reusing its proven pattern, now orchestrating
# THREE owned processes instead of two):
#   * starts its OWN clean Bitcoin Inquisition Regtest node using the pinned
#     Task 001 binary and a dedicated temporary datadir + dedicated nonstandard
#     RPC/P2P ports (19673/19674), the node-gateway on HTTP port 19675 pointed
#     at it, and the guardian on HTTP port 19676 pointed at the gateway;
#   * PREFLIGHTS all four dedicated ports READ-ONLY (before deleting or
#     writing any report/datadir/work state): if a dedicated port is already
#     bound, it exits nonzero WITHOUT touching the report, datadir, or workdir,
#     and never issues a stop to a foreign node (zero RPC stop);
#   * tracks the owned node PID, the owned gateway PID, AND the owned guardian
#     PID; teardown escalates per process: guardian TERM -> wait <= 5 s -> KILL;
#     gateway TERM -> wait <= 5 s -> KILL; node RPC stop -> wait -> TERM -> KILL.
#     Only owned PIDs are ever signalled. Teardown order is GUARDIAN first,
#     then GATEWAY, then NODE — a client before its server before its chain.
#   * runs the driver as a MANAGED BACKGROUND PROCESS (tracked PID), so on
#     INT/TERM it can kill+wait the driver, unconditionally delete the report
#     and its .tmp sibling, and exit 130/143;
#   * assigns each invocation a unique RUN TOKEN; a report is preserved on
#     success ONLY if the driver returned 0 AND the report carries the current
#     run token;
#   * starts from a new chain and wallet on every invocation;
#   * writes the guardian key file itself, into the disposable workdir, with
#     mode 0600, from the FROZEN, publicly known Regtest-only test secret
#     (`00...03`, the same scalar the graph-live-helper's guardian signer uses,
#     so the manifest's guardian key always matches the guardian's own key);
#   * installs signal/exit traps BEFORE starting anything; every success and
#     failure path stops all three owned processes, removes the disposable
#     datadir, deletes the report and its .tmp sibling unless the run verifiably
#     passed, and PROVES all four ports are free (exiting nonzero if any is
#     bound);
#   * preserves only the final JSON evidence report under ignored .local/;
#   * running twice from a stopped state produces two complete passes.
#
# Test hooks (documented, default off; used only by the portable lifecycle
# tests in test_lifecycle.sh):
#   GUARDIAN_LIVE_DRIVER=<path>   run <path> as the driver instead of
#                                `python3 infra/guardian-live/guardian_live.py`.
#   GUARDIAN_LIVE_SKIP_NODE=1     skip binary resolution, node startup, RPC-wait
#                                and cargo build; run the driver immediately.
#   GUARDIAN_LIVE_RUN_TOKEN=<tok> override the per-invocation run token.
#   GUARDIAN_LIVE_KILL_MODE=term|kill   force the guardian teardown path (used
#                                by the teardown regressions).
#   GUARDIAN_LIVE_PRESERVE_WORKDIR=1 keep the disposable workdir/datadir on
#                                failure (debug: inspect guardian/gateway logs
#                                after a failed run).
#   GUARDIAN_LIVE_STOP_RPC_STUB=<path>  in place of `bitcoin-cli ... stop`.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REG="$ROOT/.local/regtest"
DATA="$REG/guardian-live/data"
CONF_SRC="$ROOT/infra/guardian-live/bitcoin.conf"
REPORT="$REG/last-guardian-live.json"
WORKDIR="$REG/guardian-live/work"
RPC_PORT=19673
P2P_PORT=19674
GATEWAY_HTTP_PORT=19675
GUARDIAN_HTTP_PORT=19676
GATEWAY_BIN="$ROOT/target/debug/node-gateway"
GUARDIAN_BIN="$ROOT/target/debug/guardian"
HELPER_BIN="$ROOT/target/debug/examples/graph-live-helper"
URGENT_HELPER_BIN="$ROOT/target/debug/examples/guardian-live-helper"
KEY_FILE="$WORKDIR/guardian-key.txt"
FEE_KEY_FILE="$WORKDIR/fee-key.txt"
# The feerate spike (Task 022): the driver restarts the node with this
# -blockmintxfee so the panic's fixed fallback fee alone cannot confirm, and
# restarts the gateway with this fallback feerate so the guardian's fresh
# GET /v1/fees plans a CPFP package that clears it.
CPFP_BLOCK_MINT_FEE_BTC="0.0002"   # 20 sat/vB: above the 18.66 sat/vB panic
CPFP_FALLBACK_SAT_PER_VBYTE=25       # the spiked feerate the gateway reports

# Tool paths are pre-initialized to empty so the cleanup trap below is safe to
# run in the early window (before the pinned binary is resolved/installed).
BITCOIND=""
BITCOINCLI=""
PROVENANCE="/nonexistent"

# ---- Ownership / run-token tracking (empty/zero until actually owned) ----
# NODE_STARTED/GATEWAY_STARTED/GUARDIAN_STARTED =1 only after THIS run started
# the process. NODE_PID / GATEWAY_PID / GUARDIAN_PID are the PIDs THIS run owns.
# REPORT_OWNED =1 only after this run took over the report slot.
# DRIVER_PID the managed background driver PID.
# PRESERVE_REPORT =1 only on verified success (driver==0 + current run token).
NODE_STARTED=0
NODE_PID=""
GATEWAY_STARTED=0
GATEWAY_PID=""
GUARDIAN_STARTED=0
GUARDIAN_PID=""
REPORT_OWNED=0
DRIVER_PID=""
PRESERVE_REPORT=0

# Unique per-invocation run token. Overridable (for deterministic tests) via
# GUARDIAN_LIVE_RUN_TOKEN; defaults to pid+seconds.
RUN_TOKEN="${GUARDIAN_LIVE_RUN_TOKEN:-$$-$(date -u +%s)}"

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

# Stop the OWNED guardian process: TERM -> wait <= 5 s -> KILL. A foreign
# listener is never signalled. Returns nonzero if it cannot be confirmed gone.
stop_owned_guardian() {
  if [ "$GUARDIAN_STARTED" != "1" ] || [ -z "$GUARDIAN_PID" ]; then
    return 0
  fi
  local mode="${GUARDIAN_LIVE_KILL_MODE:-term}"
  if [ "$mode" = "term" ]; then
    kill -TERM "$GUARDIAN_PID" 2>/dev/null || true
    for ((i=1; i<=50; i++)); do
      if ! kill -0 "$GUARDIAN_PID" 2>/dev/null; then
        return 0
      fi
      sleep 0.1
    done
    echo "guardian-live: warning: owned guardian pid $GUARDIAN_PID did not exit on TERM within 5s; escalating to KILL" >&2
  fi
  kill -KILL "$GUARDIAN_PID" 2>/dev/null || true
  for ((i=1; i<=20; i++)); do
    if ! kill -0 "$GUARDIAN_PID" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  echo "guardian-live: ERROR: owned guardian pid $GUARDIAN_PID still alive after TERM/KILL" >&2
  return 1
}

# Stop the OWNED gateway process: TERM -> wait <= 5 s -> KILL.
stop_owned_gateway() {
  if [ "$GATEWAY_STARTED" != "1" ] || [ -z "$GATEWAY_PID" ]; then
    return 0
  fi
  kill -TERM "$GATEWAY_PID" 2>/dev/null || true
  for ((i=1; i<=50; i++)); do
    if ! kill -0 "$GATEWAY_PID" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  echo "guardian-live: warning: owned gateway pid $GATEWAY_PID did not exit on TERM within 5s; escalating to KILL" >&2
  kill -KILL "$GATEWAY_PID" 2>/dev/null || true
  for ((i=1; i<=20; i++)); do
    if ! kill -0 "$GATEWAY_PID" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  echo "guardian-live: ERROR: owned gateway pid $GATEWAY_PID still alive after TERM/KILL" >&2
  return 1
}

# Stop the node ONLY if this run started it (owned PID). Preferred path is a
# clean RPC `stop`; on failure escalate to a bounded TERM then KILL.
stop_owned_node() {
  if [ "$NODE_STARTED" != "1" ] || [ -z "$NODE_PID" ]; then
    return 0
  fi
  # Task 022: the driver may restart the node mid-run (the feerate spike's
  # -blockmintxfee); if the pid file now names a different live process, stop
  # THAT node instead of the stale startup pid. The normal path is unaffected
  # (the pid file names the original process).
  if [ -f "$DATA/bitcoind.pid" ]; then
    local file_pid
    file_pid="$(cat "$DATA/bitcoind.pid" 2>/dev/null || true)"
    if [ -n "$file_pid" ] && [ "$file_pid" != "$NODE_PID" ] && kill -0 "$file_pid" 2>/dev/null; then
      NODE_PID="$file_pid"
    fi
  fi
  local rpc_ok=no
  if [ -n "${GUARDIAN_LIVE_STOP_RPC_STUB:-}" ]; then
    "$GUARDIAN_LIVE_STOP_RPC_STUB" "$NODE_PID" >/dev/null 2>&1 && rpc_ok=yes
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
  echo "guardian-live: warning: RPC stop failed for owned node pid $NODE_PID; escalating to TERM/KILL" >&2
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
  echo "guardian-live: ERROR: owned node pid $NODE_PID still alive after TERM/KILL" >&2
  return 1
}

cleanup() {
  if [ "$REPORT_OWNED" != "1" ]; then
    return 0
  fi
  stop_driver
  stop_owned_guardian || fail=1
  stop_owned_gateway || fail=1
  stop_owned_node || fail=1
  if [ "${GUARDIAN_LIVE_PRESERVE_WORKDIR:-}" != "1" ]; then
    rm -rf "$DATA" "$WORKDIR"
  fi
  if [ "$PRESERVE_REPORT" != "1" ]; then
    rm -f "$REPORT" "$REPORT.tmp"
  fi
  rpc_free="no"; p2p_free="no"; gw_free="no"; gd_free="no"
  for ((i=1; i<=20; i++)); do
    if [ "$rpc_free" != "yes" ] && ! port_in_use "$RPC_PORT"; then rpc_free="yes"; fi
    if [ "$p2p_free" != "yes" ] && ! port_in_use "$P2P_PORT"; then p2p_free="yes"; fi
    if [ "$gw_free" != "yes" ] && ! port_in_use "$GATEWAY_HTTP_PORT"; then gw_free="yes"; fi
    if [ "$gd_free" != "yes" ] && ! port_in_use "$GUARDIAN_HTTP_PORT"; then gd_free="yes"; fi
    if [ "$rpc_free" = "yes" ] && [ "$p2p_free" = "yes" ] && [ "$gw_free" = "yes" ] && [ "$gd_free" = "yes" ]; then break; fi
    sleep 0.5
  done
  echo "guardian-live: cleanup done (rpc-port-free=$rpc_free p2p-port-free=$p2p_free gateway-port-free=$gw_free guardian-port-free=$gd_free)"
  if [ "$rpc_free" != "yes" ] || [ "$p2p_free" != "yes" ] || [ "$gw_free" != "yes" ] || [ "$gd_free" != "yes" ]; then
    echo "guardian-live: ERROR: a port is still bound after cleanup" >&2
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
    echo "guardian-live: ERROR: signal-triggered cleanup could not confirm a clean teardown (leaked node/port); exiting nonzero" >&2
    exit 1
  fi
  exit "$code"
}
trap on_exit EXIT
trap 'on_signal INT' INT
trap 'on_signal TERM' TERM

# ---- READ-ONLY PREFLIGHT (before deleting/writing REPORT/DATA/WORK) ----
if port_in_use "$RPC_PORT" || port_in_use "$P2P_PORT" || port_in_use "$GATEWAY_HTTP_PORT" || port_in_use "$GUARDIAN_HTTP_PORT"; then
  echo "guardian-live: error: a dedicated port ($RPC_PORT/$P2P_PORT/$GATEWAY_HTTP_PORT/$GUARDIAN_HTTP_PORT) is already bound; refusing to disturb it (read-only abort)" >&2
  exit 1
fi

echo "guardian-live: dedicated node datadir $DATA (ports $RPC_PORT/$P2P_PORT), gateway HTTP $GATEWAY_HTTP_PORT, guardian HTTP $GUARDIAN_HTTP_PORT"

# ---- Early integrity (BEFORE any installer/download or node setup) ----
REPORT_OWNED=1
mkdir -p "$REG"
rm -f "$REPORT" "$REPORT.tmp"
printf '{"status":"running","pid":%s,"runToken":"%s","startedAt":"%s","task":"014-guardian"}\n' \
  "$$" "$RUN_TOKEN" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$REPORT"

rm -rf "$DATA" "$WORKDIR"
mkdir -p "$DATA" "$WORKDIR"
cp "$CONF_SRC" "$DATA/bitcoin.conf"

# Write the guardian key file (FROZEN, publicly known Regtest-only test secret:
# the same scalar the graph-live-helper's guardian signer uses, so the
# manifest's guardian cancel key always matches the guardian's own key). The
# secret is `00...03` (last byte 3). Label testNetworkOnly in the report.
printf '%s\n' "0000000000000000000000000000000000000000000000000000000000000003" > "$KEY_FILE"
chmod 0600 "$KEY_FILE"

# Write the guardian fee-reserve key file (Task 022): a SEPARATE, structurally
# isolated secret from the cancel-authority key above (00...03). The reserve
# key is `00...04` (last byte 4), a distinct frozen Regtest-only test scalar;
# it never signs a panic, only the CPFP child. The guardian refuses to start
# if the fee key equals the cancel key, and the pure_gates machine check
# confines both secrets to identity.rs.
printf '%s\n' "0000000000000000000000000000000000000000000000000000000000000004" > "$FEE_KEY_FILE"
chmod 0600 "$FEE_KEY_FILE"

if [ "${GUARDIAN_LIVE_SKIP_NODE:-}" != "1" ]; then
  BINDIR="$("$ROOT/infra/install/inquisition.sh" --print-bindir)"
  BITCOIND="$BINDIR/bitcoind"
  BITCOINCLI="$BINDIR/bitcoin-cli"
  [ -x "$BITCOIND" ] || "$ROOT/infra/install/inquisition.sh"

  PROVENANCE="$(find "$ROOT/.local/cache/inquisition" -name provenance.json 2>/dev/null | head -n1)"
  [ -n "$PROVENANCE" ] || PROVENANCE="/nonexistent"

  ver="$("$BITCOIND" -nosettings -datadir="$DATA" -version | head -1)"
  echo "guardian-live: starting $ver"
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
    echo "guardian-live: error: dedicated node did not become RPC-ready" >&2
    exit 1
  fi
  echo "guardian-live: dedicated node ready"

  cargo build -p node-gateway -p guardian >/dev/null
  cargo build -p vault-core --example graph-live-helper >/dev/null
  cargo build -p guardian --example guardian-live-helper >/dev/null
  if [ ! -x "$GATEWAY_BIN" ] || [ ! -x "$GUARDIAN_BIN" ] || [ ! -x "$HELPER_BIN" ] || [ ! -x "$URGENT_HELPER_BIN" ]; then
    echo "guardian-live: error: a required binary is missing (node-gateway/guardian/graph-live-helper/guardian-live-helper)" >&2
    exit 1
  fi

  # Start the gateway as an OWNED background process on HTTP port 19675,
  # pointed at the dedicated node via the deterministic RPC user/password.
  VAULT_NETWORK=regtest VAULT_BIND=127.0.0.1 VAULT_PORT="$GATEWAY_HTTP_PORT" \
  GATEWAY_RPC_URL="http://127.0.0.1:$RPC_PORT/" \
  GATEWAY_RPC_USER=ctvgw GATEWAY_RPC_PASSWORD=ctvgw-regtest-19673 \
  GATEWAY_RPC_TIMEOUT_MS=10000 \
  GATEWAY_POLL_INTERVAL_MS=500 \
  "$GATEWAY_BIN" >"$WORKDIR/gateway.log" 2>&1 &
  GATEWAY_PID=$!
  GATEWAY_STARTED=1

  gok=""
  for ((i=1; i<=40; i++)); do
    if ! kill -0 "$GATEWAY_PID" 2>/dev/null; then
      echo "guardian-live: error: gateway exited early; see $WORKDIR/gateway.log" >&2
      exit 1
    fi
    if port_in_use "$GATEWAY_HTTP_PORT"; then
      gok=1
      break
    fi
    sleep 0.25
  done
  if [ -z "$gok" ]; then
    echo "guardian-live: error: gateway did not bind HTTP port $GATEWAY_HTTP_PORT" >&2
    exit 1
  fi
  if ! kill -0 "$GATEWAY_PID" 2>/dev/null; then
    echo "guardian-live: error: gateway died right after binding; see $WORKDIR/gateway.log" >&2
    exit 1
  fi
  echo "guardian-live: gateway ready on $GATEWAY_HTTP_PORT (pid $GATEWAY_PID)"

  # Start the guardian as an OWNED background process on HTTP port 19676,
  # pointed at the gateway. It writes two files into the disposable workdir:
  # its audit log and (Task 021) its append-only state log.
  VAULT_NETWORK=regtest VAULT_BIND=127.0.0.1 VAULT_PORT="$GUARDIAN_HTTP_PORT" \
  GUARDIAN_GATEWAY_URL="http://127.0.0.1:$GATEWAY_HTTP_PORT/" \
  GUARDIAN_GATEWAY_TIMEOUT_MS=10000 \
  GUARDIAN_KEY_FILE="$KEY_FILE" \
  GUARDIAN_FEE_KEY_FILE="$FEE_KEY_FILE" \
  GUARDIAN_FEE_RESERVE_WARN_SAT=50000 \
  GUARDIAN_AUDIT_LOG="$WORKDIR/guardian-audit.jsonl" \
  GUARDIAN_STATE_LOG="$WORKDIR/guardian-state.jsonl" \
  GUARDIAN_RECONNECT_BASE_MS=500 \
  GUARDIAN_RECONNECT_MAX_MS=8000 \
  GUARDIAN_RECONCILE_TIMEOUT_MS=30000 \
  GUARDIAN_SHUTDOWN_TIMEOUT_MS=3000 \
  "$GUARDIAN_BIN" >"$WORKDIR/guardian.log" 2>&1 &
  GUARDIAN_PID=$!
  GUARDIAN_STARTED=1

  gdok=""
  for ((i=1; i<=40; i++)); do
    if ! kill -0 "$GUARDIAN_PID" 2>/dev/null; then
      echo "guardian-live: error: guardian exited early; see $WORKDIR/guardian.log" >&2
      exit 1
    fi
    if port_in_use "$GUARDIAN_HTTP_PORT"; then
      gdok=1
      break
    fi
    sleep 0.25
  done
  if [ -z "$gdok" ]; then
    echo "guardian-live: error: guardian did not bind HTTP port $GUARDIAN_HTTP_PORT" >&2
    exit 1
  fi
  if ! kill -0 "$GUARDIAN_PID" 2>/dev/null; then
    echo "guardian-live: error: guardian died right after binding; see $WORKDIR/guardian.log" >&2
    exit 1
  fi
  echo "guardian-live: guardian ready on $GUARDIAN_HTTP_PORT (pid $GUARDIAN_PID)"
fi

# ---- Managed background driver ----
if [ -n "${GUARDIAN_LIVE_DRIVER:-}" ]; then
  driver_cmd=( "$GUARDIAN_LIVE_DRIVER" )
else
  driver_cmd=( python3 "$ROOT/infra/guardian-live/guardian_live.py" )
fi
"${driver_cmd[@]}" \
  --node-data "$DATA" \
  --gateway-port "$GATEWAY_HTTP_PORT" \
  --gateway-pid "$GATEWAY_PID" \
  --guardian-port "$GUARDIAN_HTTP_PORT" \
  --guardian-pid "$GUARDIAN_PID" \
  --helper "$HELPER_BIN" \
  --urgent-helper "$URGENT_HELPER_BIN" \
  --key-file "$KEY_FILE" \
  --fee-key-file "$FEE_KEY_FILE" \
  --node-bin "$BITCOIND" \
  --node-cli "$BITCOINCLI" \
  --node-pid-file "$DATA/bitcoind.pid" \
  --cpfp-block-min-fee-btc "$CPFP_BLOCK_MINT_FEE_BTC" \
  --cpfp-fallback-sat-per-vbyte "$CPFP_FALLBACK_SAT_PER_VBYTE" \
  --cpfp-fee-reserve-warn-sat 50000 \
  --audit-log "$WORKDIR/guardian-audit.jsonl" \
  --state-log "$WORKDIR/guardian-state.jsonl" \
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
    echo "guardian-live: done; report at $REPORT"
  else
    echo "guardian-live: error: driver returned 0 but no report carries the current run token" >&2
    exit 1
  fi
else
  echo "guardian-live: error: driver failed" >&2
  exit 1
fi
