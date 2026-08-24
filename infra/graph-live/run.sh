#!/usr/bin/env bash
# Task 009 — graph-specific live Regtest harness (one-command entry:
# `just regtest-graph-live`).
#
# Lifecycle contract (AGENTS.md / tasks/009):
#   * starts its OWN clean Bitcoin Inquisition Regtest node using the pinned
#     Task 001 binary and a dedicated temporary datadir + dedicated nonstandard
#     RPC/P2P ports (19653/19654);
#   * PREFLIGHTS the dedicated ports READ-ONLY (before deleting or writing any
#     report/datadir/work state): if a dedicated port is already bound, it exits
#     nonzero WITHOUT touching the report, datadir, or workdir, and never issues
#     a stop to a foreign node (zero RPC stop);
#   * tracks the owned node PID it started and only stops/deletes that owned
#     node/datadir — never another task's node;
#   * runs the driver as a MANAGED BACKGROUND PROCESS (tracked PID), so on
#     INT/TERM it can kill+wait the driver, unconditionally delete the report
#     and its .tmp sibling, and exit 130/143;
#   * assigns each invocation a unique RUN TOKEN; a report is preserved on
#     success ONLY if the driver returned 0 AND the report carries the current
#     run token;
#   * starts from a new chain and wallet on every invocation;
#   * installs signal/exit traps BEFORE starting the node; success and every
#     failure path stop the owned node (RPC stop, with a bounded TERM then
#     KILL fallback if the RPC stop fails or the node stays alive), remove the
#     disposable datadir, and prove both ports are free;
#   * preserves only the final JSON evidence report under ignored .local/;
#   * running twice from a stopped state produces two complete passes.
#
# Test hooks (documented, default off; used only by portable lifecycle tests):
#   GRAPH_LIVE_DRIVER=<path>   run <path> as the driver instead of
#                              `python3 infra/graph-live/graph_live.py`. The
#                              driver receives the same argument list, including
#                              --run-token, so tests can substitute a
#                              deterministic fake driver.
#   GRAPH_LIVE_SKIP_NODE=1     skip binary resolution, node startup, RPC-wait
#                              and cargo build; run the driver immediately. Lets
#                              lifecycle tests exercise report/driver/signal
#                              handling without a real node or pinned binary.
#   GRAPH_LIVE_STOP_RPC_STUB=<path>
#                              replace the owned-node stop RPC with `<path>
#                              <pid>` (default: real bitcoin-cli stop). Lets
#                              lifecycle tests deterministically simulate a
#                              failed stop RPC (stub exits nonzero, leaving the
#                              node alive) so the TERM/KILL fallback in
#                              stop_owned_node is exercised with a real node.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REG="$ROOT/.local/regtest"
DATA="$REG/graph-live/data"
CONF_SRC="$ROOT/infra/graph-live/bitcoin.conf"
REPORT="$REG/last-graph-live.json"
WORKDIR="$REG/graph-live/work"
RPC_PORT=19653
P2P_PORT=19654

# Tool paths are pre-initialized to empty so the cleanup trap below is safe to
# run in the early window (before the pinned binary is resolved/installed). The
# pinned Task 001 binary is resolved AFTER traps + stale-report invalidation are
# in place, so a SIGTERM/failure during any installer/download never retains or
# relabels an old PASS.
BITCOIND=""
BITCOINCLI=""
HELPER="$ROOT/target/debug/examples/graph-live-helper"
PROVENANCE="/nonexistent"

# ---- Ownership / run-token tracking (empty/zero until actually owned) ----
#
# These flags make cleanup strict about ownership:
#   NODE_STARTED  =1 only after THIS run started (and therefore owns) the node.
#   NODE_PID      the PID of the bitcoind THIS run started (from its pid file).
#   REPORT_OWNED  =1 only after this run took over the report slot (preflight
#                  passed). On a preflight port collision nothing is owned and
#                  cleanup must not touch the report/datadir/workdir at all.
#   DRIVER_PID    the managed background driver PID (killed+waited on signals).
#   PRESERVE_REPORT =1 only on verified success (driver==0 + current run token).
NODE_STARTED=0
NODE_PID=""
REPORT_OWNED=0
DRIVER_PID=""
PRESERVE_REPORT=0

# Unique per-invocation run token. Overridable (for deterministic tests) via
# GRAPH_LIVE_RUN_TOKEN; defaults to pid+seconds. Only a report carrying THIS
# token is ever preserved.
RUN_TOKEN="${GRAPH_LIVE_RUN_TOKEN:-$$-$(date -u +%s)}"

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

# Stop the node ONLY if this run started it (owned PID). A foreign
# node/listener is never stopped or disturbed.
#
# Preferred path is a clean RPC `stop`. If that fails (e.g. the node is still
# in startup/verification and is not RPC-ready yet) OR the process is still
# alive after the RPC wait, escalate to a bounded TERM then KILL so an owned
# node can never be leaked by a failed RPC stop. Returns nonzero only if the
# process cannot be confirmed gone after all three stops.
stop_owned_node() {
  if [ "$NODE_STARTED" != "1" ] || [ -z "$NODE_PID" ]; then
    return 0
  fi
  local rpc_ok=no
  # Test hook (GRAPH_LIVE_STOP_RPC_STUB) replaces the RPC stop so lifecycle
  # tests can deterministically force the fallback path with a real node.
  if [ -n "${GRAPH_LIVE_STOP_RPC_STUB:-}" ]; then
    "$GRAPH_LIVE_STOP_RPC_STUB" "$NODE_PID" >/dev/null 2>&1 && rpc_ok=yes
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
  # RPC stop failed or the node is still alive after the RPC wait: escalate.
  if [ "$rpc_ok" = "yes" ]; then
    echo "graph-live: warning: owned node pid $NODE_PID still alive after RPC stop; escalating to TERM/KILL" >&2
  else
    echo "graph-live: warning: RPC stop failed for owned node pid $NODE_PID; escalating to TERM/KILL" >&2
  fi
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
  echo "graph-live: ERROR: owned node pid $NODE_PID still alive after TERM/KILL" >&2
  return 1
}

cleanup() {
  # Read-only preflight collision: this run owns nothing (no report slot, no
  # datadir, no node, no driver), so there is nothing to clean and nothing is
  # touched.
  if [ "$REPORT_OWNED" != "1" ]; then
    return 0
  fi
  # 1. Managed background driver: kill + wait (no-op on success where it has
  #    already returned).
  stop_driver
  # 2. Stop the node ONLY if we own it. If it cannot be confirmed gone, record
  #    the failure so cleanup reports a non-clean teardown (leaked node).
  stop_owned_node || fail=1
  # 3. Remove the disposable datadir/workdir that this run created.
  rm -rf "$DATA" "$WORKDIR"
  # 4. Report handling: a report is retained ONLY on verified success
  #    (PRESERVE_REPORT=1). On every failure/signal path the report and its
  #    .tmp sibling are removed unconditionally.
  if [ "$PRESERVE_REPORT" != "1" ]; then
    rm -f "$REPORT" "$REPORT.tmp"
  fi
  # 5. Prove the dedicated ports are free (only meaningful if we owned a node).
  rpc_free="no"; p2p_free="no"
  for ((i=1; i<=20; i++)); do
    if [ "$rpc_free" != "yes" ] && ! port_in_use "$RPC_PORT"; then rpc_free="yes"; fi
    if [ "$p2p_free" != "yes" ] && ! port_in_use "$P2P_PORT"; then p2p_free="yes"; fi
    if [ "$rpc_free" = "yes" ] && [ "$p2p_free" = "yes" ]; then break; fi
    sleep 0.5
  done
  echo "graph-live: cleanup done (rpc-port-free=$rpc_free p2p-port-free=$p2p_free)"
  if [ "$rpc_free" != "yes" ] || [ "$p2p_free" != "yes" ]; then
    echo "graph-live: ERROR: a port is still bound after cleanup" >&2
    fail=1
  fi
  return "$fail"
}

# EXIT cleanup preserves the command's original nonzero status, but turns a
# cleanup failure into a failure when the main body otherwise succeeded.
on_exit() {
  local status="$?" cleanup_status=0
  trap - EXIT INT TERM
  cleanup || cleanup_status="$?"
  if [ "$status" -eq 0 ]; then
    exit "$cleanup_status"
  fi
  exit "$status"
}

# Bash resumes after a signal trap returns. A direct SIGINT/SIGTERM must never
# resume installer/node/driver work after removing the report: kill+wait the
# managed driver, unconditionally delete the report + .tmp, and explicitly
# terminate with the conventional signal status (130/143) -- but only when
# cleanup confirms a clean teardown. If cleanup reports it could not confirm
# the owned node/ports were released (a leak), that must be surfaced loudly and
# exit nonzero rather than hiding behind the plain signal code.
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
    echo "graph-live: ERROR: signal-triggered cleanup could not confirm a clean teardown (leaked node/port); exiting nonzero" >&2
    exit 1
  fi
  exit "$code"
}
trap on_exit EXIT
trap 'on_signal INT' INT
trap 'on_signal TERM' TERM

# ---- READ-ONLY PREFLIGHT (before deleting/writing REPORT/DATA/WORK) ----
#
# A dedicated port collision is handled entirely read-only: refuse to run,
# leave the report/datadir/workdir and any foreign listener untouched, and
# never issue an RPC stop. This must precede every deletion/marker write below.
if port_in_use "$RPC_PORT" || port_in_use "$P2P_PORT"; then
  echo "graph-live: error: a dedicated port ($RPC_PORT/$P2P_PORT) is already bound; refusing to disturb it (read-only abort)" >&2
  exit 1
fi

echo "graph-live: dedicated node datadir $DATA (ports $RPC_PORT/$P2P_PORT)"

# ---- Early integrity (BEFORE any installer/download or node setup) ----
#
# From here on this run owns the report slot (REPORT_OWNED=1): create this
# harness's own report parent (.local/regtest), remove any previous run's
# report, and occupy the report slot with a unique per-run NON-PASS "running"
# marker carrying this run's token immediately, so a terminated/failed run
# (including one SIGTERM'd during the installer/download window) can never
# retain or relabel an old PASS. The full report is published atomically
# (tmp + rename) by the driver only on current success and only with the
# current run token; this slot is never a PASS itself.
REPORT_OWNED=1
mkdir -p "$REG"
rm -f "$REPORT" "$REPORT.tmp"
printf '{"status":"running","pid":%s,"runToken":"%s","startedAt":"%s","task":"009-transaction-graph"}\n' \
  "$$" "$RUN_TOKEN" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$REPORT"

rm -rf "$DATA" "$WORKDIR"
mkdir -p "$DATA" "$WORKDIR"
cp "$CONF_SRC" "$DATA/bitcoin.conf"

if [ "${GRAPH_LIVE_SKIP_NODE:-}" != "1" ]; then
  # Resolve (and, if absent, download+verify) the pinned Task 001 binary. This
  # step may download/install and may be SIGTERM'd; the trap + stale-report
  # invalidation above are already in place, and BITCOIND/BITCOINCLI start empty
  # so cleanup is safe if the resolution itself is interrupted.
  BINDIR="$("$ROOT/infra/install/inquisition.sh" --print-bindir)"
  BITCOIND="$BINDIR/bitcoind"
  BITCOINCLI="$BINDIR/bitcoin-cli"
  [ -x "$BITCOIND" ] || "$ROOT/infra/install/inquisition.sh"

  PROVENANCE="$(find "$ROOT/.local/cache/inquisition" -name provenance.json 2>/dev/null | head -n1)"
  [ -n "$PROVENANCE" ] || PROVENANCE="/nonexistent"

  ver="$("$BITCOIND" -nosettings -datadir="$DATA" -version | head -1)"
  echo "graph-live: starting $ver"
  "$BITCOIND" -regtest -datadir="$DATA" -daemon -pid="$DATA/bitcoind.pid"

  # Track the node PID THIS run started (ownership). Only this PID is ever
  # stopped/waited on, and the datadir is only removed because we own it.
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
    echo "graph-live: error: dedicated node did not become RPC-ready" >&2
    exit 1
  fi
  echo "graph-live: dedicated node ready"

  cargo build -p vault-core --example graph-live-helper >/dev/null
fi

# ---- Managed background driver ----
#
# The driver is started as a tracked background process so a signal can kill
# and wait it before cleanup. It receives the current run token and is the only
# actor allowed to publish a PASS report (with that token) into the report slot.
if [ -n "${GRAPH_LIVE_DRIVER:-}" ]; then
  driver_cmd=( "$GRAPH_LIVE_DRIVER" )
else
  driver_cmd=( python3 "$ROOT/infra/graph-live/graph_live.py" )
fi
"${driver_cmd[@]}" \
  --helper "$HELPER" \
  --data "$DATA" \
  --report "$REPORT" \
  --workdir "$WORKDIR" \
  --provenance "$PROVENANCE" \
  --run-token "$RUN_TOKEN" &
DRIVER_PID=$!

# Wait for the driver and preserve the report ONLY if it returned 0 AND the
# report carries the current run token.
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
    echo "graph-live: done; report at $REPORT"
  else
    echo "graph-live: error: driver returned 0 but no report carries the current run token" >&2
    exit 1
  fi
else
  echo "graph-live: error: driver failed" >&2
  exit 1
fi
