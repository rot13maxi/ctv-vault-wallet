#!/usr/bin/env bash
# Task 009 — graph-live lifecycle regression tests (portable).
#
# Exercises the graph-live run.sh lifecycle without a real Inquisition node by
# using the documented env test hooks (GRAPH_LIVE_SKIP_NODE / GRAPH_LIVE_DRIVER)
# and a deterministic fake driver. Proves:
#
#   T1. FOREIGN LISTENER + SENTRIES UNCHANGED / ZERO RPC STOP:
#       When a dedicated RPC/P2P port is already bound by a foreign listener,
#       run.sh must abort READ-ONLY during preflight: it must not delete or
#       overwrite the report, datadir, or workdir sentries, must not write a
#       running marker, must not stop or disturb the foreign listener (zero RPC
#       stop), and must exit nonzero.
#
#   T2. LATE-PUBLICATION TERM (deterministic fake driver):
#       A fake driver publishes a PASS report carrying the CURRENT run token but
#       then stays alive (so run.sh is still managing it and it has NOT returned
#       0). A direct SIGTERM to run.sh must kill+wait the driver and
#       UNCONDITIONALLY delete the report AND its .tmp sibling, then exit 143 —
#       the published valid-token report must NOT be preserved.
#
#   T3. EARLY TERM:
#       A direct SIGTERM to run.sh before the driver publishes must kill+wait
#       the driver, delete report+.tmp, and exit 143.
#
#   T4. REAL-NODE TERM WITH FAILED STOP RPC -> TERM/KILL FALLBACK:
#       run.sh starts a real Inquisition node, then a stop-RPC stub
#       (GRAPH_LIVE_STOP_RPC_STUB) makes `bitcoin-cli stop` fail. A direct
#       SIGTERM must escalate to the bounded TERM then KILL fallback in
#       stop_owned_node, kill the still-alive node, confirm both ports free
#       (clean teardown), and still exit 143.
#
#   T5. REAL-NODE TERM WITH FAILED STOP RPC + LEAKED PORT -> LOUD NONZERO:
#       As T4, but the stop stub also spawns a background rebinder that re-binds
#       the RPC port once the node dies, so cleanup cannot confirm a clean
#       teardown. on_signal must NOT silently hide that behind the plain 130/143
#       code: it must log a loud leak warning and exit nonzero.
#
# Uses only stock Bash 3.2/POSIX userland (`kill`/`grep`/`seq`/`python3`); it
# intentionally does not require Linux `setsid`. T1-T3 run in skip-node mode and
# do not need the pinned binary. T4/T5 exercise the REAL node path, so they
# need the pinned Task 001 binary (run.sh auto-installs it on first use).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REG="$ROOT/.local/regtest"
DATA="$REG/graph-live/data"
WORKDIR="$REG/graph-live/work"
REPORT="$REG/last-graph-live.json"
LOG="$REG/graph-live-lifecycle-test.log"
RPC_PORT=19653
P2P_PORT=19654
FAKE_DRIVER="$ROOT/infra/graph-live/fake_driver.py"
RUN_SH="$ROOT/infra/graph-live/run.sh"

echo "graph-live-lifecycle: fresh state at $REG"
# Remove ONLY this harness's own graph-live-owned state. Never rm -rf the shared
# `.local/regtest` root, so other tasks' state/evidence under it is preserved.
rm -rf "$REG/graph-live"
rm -f "$REPORT" "$REPORT.tmp" "$REPORT.started" "$REPORT.published" "$LOG"
mkdir -p "$(dirname "$REPORT")"

port_free() {
  python3 - "$1" <<'PY'
import socket, sys
s = socket.socket()
s.settimeout(0.5)
try:
    s.connect(("127.0.0.1", int(sys.argv[1])))
    sys.exit(1)
except Exception:
    sys.exit(0)
finally:
    s.close()
PY
}

fail=0
# Run a background child (run.sh) with portable direct-PID signal semantics and
# clean up the child if this test script is interrupted.
RUNPID=""
child_done=0
stop_child() {
  if [ -n "$RUNPID" ] && [ "$child_done" != "1" ] && kill -0 "$RUNPID" 2>/dev/null; then
    kill -TERM "$RUNPID" 2>/dev/null || true
    wait "$RUNPID" 2>/dev/null || true
  fi
}
on_test_signal() {
  local signal="$1" code
  case "$signal" in INT) code=130 ;; TERM) code=143 ;; *) code=1 ;; esac
  trap - EXIT INT TERM
  stop_child
  exit "$code"
}
trap stop_child EXIT
trap 'on_test_signal INT' INT
trap 'on_test_signal TERM' TERM

# ---------------------------------------------------------------------------
# T1: foreign listener + sentries unchanged / zero RPC stop.
# ---------------------------------------------------------------------------
run_t1() {
  local port="$1" label="$2"
  echo "=== T1: foreign listener on port $port -> read-only abort ($label) ==="
  # Fresh graph-live-owned sentries: an old PASS report, a datadir sentinel,
  # and a workdir sentinel.
  printf '{"schemaVersion":1,"task":"009-transaction-graph","summary":{"accepted":99,"rejected":99},"final":{"reportWritten":true}}\n' > "$REPORT"
  mkdir -p "$DATA" "$WORKDIR"
  printf 'sentry-data\n' > "$DATA/sentry.txt"
  printf 'sentry-work\n' > "$WORKDIR/sentry.txt"
  local data_before work_before
  data_before="$(cat "$DATA/sentry.txt")"
  work_before="$(cat "$WORKDIR/sentry.txt")"

  # Bind a foreign listener (the "foreign node") on the port.
  python3 - "$port" <<'PY' &
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1])))
s.listen(1)
time.sleep(120)
PY
  local foreign_pid=$!
  local ok=0
  for _ in $(seq 1 40); do
    if ! port_free "$port"; then ok=1; break; fi
    sleep 0.1
  done
  if [ "$ok" != "1" ]; then
    echo "T1: FAIL could not bind foreign listener on port $port"
    kill -KILL "$foreign_pid" 2>/dev/null || true
    return 1
  fi

  set +e
  GRAPH_LIVE_RUN_TOKEN="t1-$label" "$RUN_SH" >"$LOG" 2>&1
  local rc=$?
  set -e
  echo "T1: run.sh exited $rc (expect nonzero)"
  if [ "$rc" -eq 0 ]; then
    echo "T1: FAIL run.sh exited 0 despite foreign listener"
    kill -KILL "$foreign_pid" 2>/dev/null || true
    return 1
  fi

  # Report must be UNCHANGED (still the old PASS; no running marker written).
  if ! grep -q '"summary"' "$REPORT" 2>/dev/null; then
    echo "T1: FAIL report was modified/deleted by the read-only abort"
    kill -KILL "$foreign_pid" 2>/dev/null || true
    return 1
  fi
  if grep -q '"status":"running"' "$REPORT" 2>/dev/null; then
    echo "T1: FAIL a running marker was written despite the collision"
    kill -KILL "$foreign_pid" 2>/dev/null || true
    return 1
  fi
  # Datadir + workdir sentries unchanged.
  if [ "$(cat "$DATA/sentry.txt")" != "$data_before" ] || [ "$(cat "$WORKDIR/sentry.txt")" != "$work_before" ]; then
    echo "T1: FAIL a datadir/workdir sentry was modified by the read-only abort"
    kill -KILL "$foreign_pid" 2>/dev/null || true
    return 1
  fi
  # Foreign listener untouched (zero RPC stop / not disturbed / not killed).
  if ! kill -0 "$foreign_pid" 2>/dev/null; then
    echo "T1: FAIL foreign listener was killed or stopped (zero-RPC-stop violated)"
    return 1
  fi
  kill -TERM "$foreign_pid" 2>/dev/null || true
  wait "$foreign_pid" 2>/dev/null || true
  echo "T1: OK foreign listener + sentries unchanged, zero RPC stop, exit $rc ($label)"
  return 0
}

# ---------------------------------------------------------------------------
# T2: deterministic fake-driver LATE-PUBLICATION TERM.
# ---------------------------------------------------------------------------
run_t2() {
  echo "=== T2: fake-driver late-publication TERM ==="
  rm -rf "$REG/graph-live"
  rm -f "$REPORT" "$REPORT.tmp" "$REPORT.started" "$REPORT.published"
  mkdir -p "$(dirname "$REPORT")"
  local token="late-pub-$RANDOM"

  GRAPH_LIVE_RUN_TOKEN="$token" \
  GRAPH_LIVE_SKIP_NODE=1 \
  GRAPH_LIVE_DRIVER="$FAKE_DRIVER" \
  FAKE_DRIVER_PUBLISH_DELAY=1 \
  FAKE_DRIVER_STAY_ALIVE=1 \
    "$RUN_SH" >"$LOG" 2>&1 &
  RUNPID=$!
  echo "T2: run.sh pid $RUNPID"

  # Wait for the driver to publish a PASS report carrying the current token
  # (late publication happens while run.sh is still managing the driver).
  local published=0
  for _ in $(seq 1 60); do
    if [ -f "$REPORT.published" ] && grep -q "\"runToken\": \"$token\"" "$REPORT" 2>/dev/null; then
      published=1
      break
    fi
    if ! kill -0 "$RUNPID" 2>/dev/null; then
      echo "T2: FAIL run.sh exited before the fake driver published"
      cat "$LOG"
      return 1
    fi
    sleep 0.5
  done
  if [ "$published" != "1" ]; then
    echo "T2: FAIL fake driver never published a valid-token PASS report"
    cat "$LOG"
    return 1
  fi
  echo "T2: OK driver published a PASS report with the current run token"

  # Direct-PID SIGTERM: run.sh must kill+wait the driver, delete report+.tmp,
  # and exit 143 — the published report must NOT be preserved.
  kill -TERM "$RUNPID" 2>/dev/null || true
  local rc=0
  for _ in $(seq 1 90); do
    if ! kill -0 "$RUNPID" 2>/dev/null; then break; fi
    sleep 0.2
  done
  if kill -0 "$RUNPID" 2>/dev/null; then
    echo "T2: FAIL run.sh did not exit after SIGTERM"
    kill -KILL "$RUNPID" 2>/dev/null || true
    return 1
  fi
  if wait "$RUNPID"; then rc=0; else rc=$?; fi
  child_done=1
  if [ "$rc" -ne 143 ]; then
    echo "T2: FAIL run.sh exit $rc after late-publication TERM (expected 143)"
    return 1
  fi
  # Report AND tmp must be gone, even though the driver had published a valid
  # token PASS report (the driver never returned 0).
  if [ -e "$REPORT" ] || [ -e "$REPORT.tmp" ]; then
    echo "T2: FAIL a report/.tmp was preserved after TERM despite driver != 0"
    ls -la "$REPORT"* 2>/dev/null || true
    return 1
  fi
  echo "T2: OK late-publication TERM -> exit 143, report+.tmp deleted"
  return 0
}

# ---------------------------------------------------------------------------
# T3: early TERM (driver has not published).
# ---------------------------------------------------------------------------
run_t3() {
  echo "=== T3: fake-driver early TERM ==="
  rm -rf "$REG/graph-live"
  rm -f "$REPORT" "$REPORT.tmp" "$REPORT.started" "$REPORT.published"
  mkdir -p "$(dirname "$REPORT")"
  local token="early-$RANDOM"

  GRAPH_LIVE_RUN_TOKEN="$token" \
  GRAPH_LIVE_SKIP_NODE=1 \
  GRAPH_LIVE_DRIVER="$FAKE_DRIVER" \
  FAKE_DRIVER_PUBLISH_DELAY=60 \
  FAKE_DRIVER_STAY_ALIVE=1 \
    "$RUN_SH" >"$LOG" 2>&1 &
  RUNPID=$!
  echo "T3: run.sh pid $RUNPID"

  # Wait for the managed driver to start (it has NOT published yet).
  local started=0
  for _ in $(seq 1 60); do
    if [ -f "$REPORT.started" ]; then
      started=1
      break
    fi
    if ! kill -0 "$RUNPID" 2>/dev/null; then
      echo "T3: FAIL run.sh exited before the driver started"
      cat "$LOG"
      return 1
    fi
    sleep 0.5
  done
  if [ "$started" != "1" ]; then
    echo "T3: FAIL driver never started"
    cat "$LOG"
    return 1
  fi
  echo "T3: OK driver started but has not published"

  kill -TERM "$RUNPID" 2>/dev/null || true
  local rc=0
  for _ in $(seq 1 90); do
    if ! kill -0 "$RUNPID" 2>/dev/null; then break; fi
    sleep 0.2
  done
  if kill -0 "$RUNPID" 2>/dev/null; then
    echo "T3: FAIL run.sh did not exit after SIGTERM"
    kill -KILL "$RUNPID" 2>/dev/null || true
    return 1
  fi
  if wait "$RUNPID"; then rc=0; else rc=$?; fi
  child_done=1
  if [ "$rc" -ne 143 ]; then
    echo "T3: FAIL run.sh exit $rc after early TERM (expected 143)"
    return 1
  fi
  if [ -e "$REPORT" ] || [ -e "$REPORT.tmp" ]; then
    echo "T3: FAIL report/.tmp was preserved after early TERM"
    ls -la "$REPORT"* 2>/dev/null || true
    return 1
  fi
  echo "T3: OK early TERM -> exit 143, report+.tmp deleted"
  return 0
}

# ---------------------------------------------------------------------------
# T4: real-node TERM with a FAILED stop RPC -> TERM/KILL fallback kills node.
# ---------------------------------------------------------------------------
run_t4() {
  echo "=== T4: real-node TERM with failed stop RPC (fallback must kill node) ==="
  rm -rf "$REG/graph-live"
  rm -f "$REPORT" "$REPORT.tmp" "$REPORT.started" "$REPORT.published"
  mkdir -p "$(dirname "$REPORT")"
  local token="t4-$RANDOM"

  # Deterministic stop-RPC stub: always fails (like bitcoin-cli against a node
  # that is not RPC-ready), leaving the real node alive so stop_owned_node's
  # bounded TERM/KILL fallback must kill it.
  local stub="$REG/graph-live/stop_rpc_stub.sh"
  mkdir -p "$(dirname "$stub")"
  cat > "$stub" <<'STUB'
#!/usr/bin/env bash
echo "stop-rpc-stub: simulated stop-RPC failure for owned node pid ${1:-unknown}" >&2
exit 1
STUB
  chmod +x "$stub"

  GRAPH_LIVE_RUN_TOKEN="$token" \
  GRAPH_LIVE_DRIVER="$FAKE_DRIVER" \
  GRAPH_LIVE_STOP_RPC_STUB="$stub" \
  FAKE_DRIVER_PUBLISH_DELAY=60 \
  FAKE_DRIVER_STAY_ALIVE=1 \
    "$RUN_SH" >"$LOG" 2>&1 &
  RUNPID=$!
  echo "T4: run.sh pid $RUNPID"

  # Wait for the fake driver to start. run.sh starts the driver only AFTER the
  # real node is up + RPC-ready and the helper is built, so NODE_STARTED=1 /
  # NODE_PID are set and the signal lands with a live owned node.
  local started=0 node_pid=""
  for _ in $(seq 1 240); do
    if [ -f "$REPORT.started" ]; then
      started=1
      break
    fi
    if ! kill -0 "$RUNPID" 2>/dev/null; then
      echo "T4: FAIL run.sh exited before the driver started"
      cat "$LOG"
      return 1
    fi
    sleep 0.5
  done
  if [ "$started" != "1" ]; then
    echo "T4: FAIL driver never started"
    cat "$LOG"
    return 1
  fi
  if [ ! -f "$DATA/bitcoind.pid" ]; then
    echo "T4: FAIL real node pid file missing at $DATA/bitcoind.pid"
    return 1
  fi
  node_pid="$(cat "$DATA/bitcoind.pid")"
  if [ -z "$node_pid" ] || ! kill -0 "$node_pid" 2>/dev/null; then
    echo "T4: FAIL owned node pid '$node_pid' is not alive before the signal"
    return 1
  fi
  echo "T4: OK owned real node pid $node_pid is alive; sending TERM"

  kill -TERM "$RUNPID" 2>/dev/null || true
  local rc=0
  for _ in $(seq 1 90); do
    if ! kill -0 "$RUNPID" 2>/dev/null; then break; fi
    sleep 0.2
  done
  if kill -0 "$RUNPID" 2>/dev/null; then
    echo "T4: FAIL run.sh did not exit after SIGTERM"
    kill -KILL "$RUNPID" 2>/dev/null || true
    return 1
  fi
  if wait "$RUNPID"; then rc=0; else rc=$?; fi
  child_done=1
  if [ "$rc" -ne 143 ]; then
    echo "T4: FAIL run.sh exit $rc after TERM (expected 143: clean signal stop)"
    cat "$LOG"
    return 1
  fi

  # The fallback must have killed the still-alive node and freed both ports.
  if kill -0 "$node_pid" 2>/dev/null; then
    echo "T4: FAIL owned node pid $node_pid still alive after cleanup (fallback did not kill it)"
    return 1
  fi
  echo "T4: OK owned node pid $node_pid killed by the TERM/KILL fallback"
  if ! port_free "$RPC_PORT" || ! port_free "$P2P_PORT"; then
    echo "T4: FAIL a dedicated port is still bound after a clean fallback teardown"
    return 1
  fi
  echo "T4: OK both dedicated ports free after fallback teardown"

  # The log must prove the fallback path actually ran and cleanup was clean.
  if ! grep -q "RPC stop failed for owned node pid $node_pid; escalating to TERM/KILL" "$LOG"; then
    echo "T4: FAIL log does not show the RPC-stop-failure escalation"
    grep "graph-live:" "$LOG" || true
    return 1
  fi
  if ! grep -q "cleanup done (rpc-port-free=yes p2p-port-free=yes)" "$LOG"; then
    echo "T4: FAIL log does not show a clean (ports-free) teardown"
    grep "graph-live:" "$LOG" || true
    return 1
  fi
  echo "T4: OK log shows RPC-stop-failure escalation + clean ports-free teardown"
  return 0
}

# ---------------------------------------------------------------------------
# T5: real-node TERM with a failed stop RPC + a LEAKED RPC port -> loud
#     nonzero exit (cleanup failure must not hide behind the plain signal code).
# ---------------------------------------------------------------------------
run_t5() {
  echo "=== T5: real-node TERM with failed stop RPC + leaked port -> loud nonzero exit ==="
  rm -rf "$REG/graph-live"
  rm -f "$REPORT" "$REPORT.tmp" "$REPORT.started" "$REPORT.published"
  mkdir -p "$(dirname "$REPORT")"
  local token="t5-$RANDOM"

  # The committed stop stub always fails; with REBIND_PORT set it ALSO spawns a
  # background rebinder that re-binds the RPC port once the node dies, so
  # cleanup cannot confirm both ports free -> cleanup reports a leak.
  local stub="$ROOT/infra/graph-live/stop_rpc_stub.sh"
  local rebind_pidfile="$REG/graph-live/rebinder.pid"
  rm -f "$rebind_pidfile"

  GRAPH_LIVE_RUN_TOKEN="$token" \
  GRAPH_LIVE_DRIVER="$FAKE_DRIVER" \
  GRAPH_LIVE_STOP_RPC_STUB="$stub" \
  GRAPH_LIVE_STOP_RPC_STUB_REBIND_PORT="$RPC_PORT" \
  GRAPH_LIVE_STOP_RPC_STUB_REBIND_PIDFILE="$rebind_pidfile" \
  FAKE_DRIVER_PUBLISH_DELAY=60 \
  FAKE_DRIVER_STAY_ALIVE=1 \
    "$RUN_SH" >"$LOG" 2>&1 &
  RUNPID=$!
  echo "T5: run.sh pid $RUNPID"

  local started=0 node_pid=""
  for _ in $(seq 1 240); do
    if [ -f "$REPORT.started" ]; then
      started=1
      break
    fi
    if ! kill -0 "$RUNPID" 2>/dev/null; then
      echo "T5: FAIL run.sh exited before the driver started"
      cat "$LOG"
      return 1
    fi
    sleep 0.5
  done
  if [ "$started" != "1" ]; then
    echo "T5: FAIL driver never started"
    cat "$LOG"
    return 1
  fi
  node_pid="$(cat "$DATA/bitcoind.pid")"
  if [ -z "$node_pid" ] || ! kill -0 "$node_pid" 2>/dev/null; then
    echo "T5: FAIL owned node pid '$node_pid' is not alive before the signal"
    return 1
  fi
  echo "T5: OK owned real node pid $node_pid alive; sending TERM"

  kill -TERM "$RUNPID" 2>/dev/null || true
  local rc=0
  for _ in $(seq 1 120); do
    if ! kill -0 "$RUNPID" 2>/dev/null; then break; fi
    sleep 0.2
  done
  if kill -0 "$RUNPID" 2>/dev/null; then
    echo "T5: FAIL run.sh did not exit after SIGTERM"
    kill -KILL "$RUNPID" 2>/dev/null || true
    return 1
  fi
  if wait "$RUNPID"; then rc=0; else rc=$?; fi
  child_done=1
  if [ "$rc" -eq 0 ] || [ "$rc" -eq 130 ] || [ "$rc" -eq 143 ]; then
    echo "T5: FAIL run.sh exit $rc (expected nonzero, NOT the plain signal code, because cleanup detected a leak)"
    cat "$LOG"
    return 1
  fi
  echo "T5: OK run.sh exited $rc (leak surfaced instead of the plain signal code)"

  # The fallback still killed the node itself; the LEAK is the rebinder's port.
  if kill -0 "$node_pid" 2>/dev/null; then
    echo "T5: FAIL owned node pid $node_pid still alive after cleanup"
    return 1
  fi
  if ! grep -q "ERROR: signal-triggered cleanup could not confirm a clean teardown (leaked node/port); exiting nonzero" "$LOG"; then
    echo "T5: FAIL log does not show the loud leak warning"
    grep "graph-live: ERROR" "$LOG" || true
    return 1
  fi
  if ! grep -q "ERROR: a port is still bound after cleanup" "$LOG"; then
    echo "T5: FAIL log does not show the port-still-bound error"
    grep "graph-live: ERROR" "$LOG" || true
    return 1
  fi
  echo "T5: OK log shows the loud leak warning (leak surfaced, nonzero exit)"

  # Reap the rebinder so this test leaves both dedicated ports free.
  local rebind_pid=""
  if [ -f "$rebind_pidfile" ]; then
    rebind_pid="$(cat "$rebind_pidfile")"
  fi
  if [ -n "$rebind_pid" ] && kill -0 "$rebind_pid" 2>/dev/null; then
    kill -TERM "$rebind_pid" 2>/dev/null || true
    for _ in $(seq 1 30); do
      kill -0 "$rebind_pid" 2>/dev/null || break
      sleep 0.1
    done
    kill -KILL "$rebind_pid" 2>/dev/null || true
  fi
  rm -f "$rebind_pidfile"
  local ok=1
  for _ in $(seq 1 40); do
    if port_free "$RPC_PORT" && port_free "$P2P_PORT"; then ok=0; break; fi
    sleep 0.25
  done
  if [ "$ok" = "1" ]; then
    echo "T5: FAIL a port is still bound after reaping the rebinder"
    return 1
  fi
  echo "T5: OK both ports free after reaping the rebinder"
  return 0
}

run_t1 "$RPC_PORT" "rpc" || fail=1
run_t1 "$P2P_PORT" "p2p" || fail=1
run_t2 || fail=1
run_t3 || fail=1
run_t4 || fail=1
run_t5 || fail=1

if [ "$fail" = "1" ]; then
  echo "GRAPH-LIVE LIFECYCLE TEST FAIL"
  exit 1
fi
echo "GRAPH-LIVE LIFECYCLE TEST PASS"
