#!/usr/bin/env bash
# Task 013 — gateway-live lifecycle regression tests (portable).
#
# Exercises the gateway-live run.sh lifecycle without (or with) a real
# Inquisition node using the documented env test hooks (GATEWAY_LIVE_SKIP_NODE /
# GATEWAY_LIVE_DRIVER / GATEWAY_LIVE_KILL_MODE / GATEWAY_LIVE_STOP_RPC_STUB)
# and a deterministic fake driver. Proves:
#
#   T1. FOREIGN LISTENER + SENTRIES UNCHANGED / ZERO RPC STOP:
#       When a dedicated RPC/P2P/HTTP port is already bound by a foreign
#       listener, run.sh must abort READ-ONLY during preflight: it must not
#       delete or overwrite the report, datadir, or workdir sentries, must not
#       write a running marker, must not stop or disturb the foreign listener
#       (zero RPC stop), and must exit nonzero.
#
#   T2. EARLY TERM (driver has not published):
#       A direct SIGTERM to run.sh before the driver publishes must kill+wait
#       the driver, delete report+.tmp, and exit 143.
#
#   T3. SIGNAL AFTER A VALID-TOKEN PUBLICATION:
#       A fake driver publishes a PASS report carrying the CURRENT run token
#       but stays alive (so run.sh is still managing it and it has NOT returned
#       0). A direct SIGTERM must kill+wait the driver and UNCONDITIONALLY
#       delete the report AND its .tmp sibling, then exit 143 — the published
#       valid-token report must NOT be preserved.
#
#   T4. GATEWAY REFUSES TO DIE GRACEFULLY:
#       With GATEWAY_LIVE_KILL_MODE=kill (the graceful TERM path skipped), the
#       harness escalates TERM -> KILL for the owned gateway, confirms the
#       gateway process is gone and its HTTP port free, and still exits 143.
#
#   T5. LEAKED PORT SURFACES LOUDLY:
#       A stop stub re-binds the gateway HTTP port after teardown; cleanup
#       cannot confirm a clean teardown and must exit nonzero with a loud
#       message rather than hiding behind the plain 130/143 code.
#
# Uses only stock Bash 3.2/POSIX userland (`kill`/`grep`/`seq`/`python3`);
# it intentionally does not require Linux `setsid`. T1-T3 run in skip-node
# mode and do not need the pinned binary. T4/T5 exercise the REAL node path, so
# they need the pinned Task 001 binary (run.sh auto-installs it on first use).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REG="$ROOT/.local/regtest"
DATA="$REG/gateway-live/data"
WORKDIR="$REG/gateway-live/work"
REPORT="$REG/last-gateway-live.json"
LOG="$REG/gateway-live-lifecycle-test.log"
RPC_PORT=19663
P2P_PORT=19664
HTTP_PORT=19665
FAKE_DRIVER="$ROOT/infra/gateway-live/fake_driver.py"
RUN_SH="$ROOT/infra/gateway-live/run.sh"

echo "gateway-live-lifecycle: fresh state at $REG"
rm -rf "$REG/gateway-live"
rm -f "$REPORT" "$REPORT.tmp" "$REPORT.started" "$REPORT.published" "$REPORT.gatewaypid" "$LOG"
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
  printf '{"schemaVersion":1,"task":"013-node-gateway","summary":{"endpointsExercised":14},"final":{"reportWritten":true}}\n' > "$REPORT"
  mkdir -p "$DATA" "$WORKDIR"
  printf 'sentry-data\n' > "$DATA/sentry.txt"
  printf 'sentry-work\n' > "$WORKDIR/sentry.txt"
  local data_before work_before
  data_before="$(cat "$DATA/sentry.txt")"
  work_before="$(cat "$WORKDIR/sentry.txt")"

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
  GATEWAY_LIVE_RUN_TOKEN="t1-$label" "$RUN_SH" >"$LOG" 2>&1
  local rc=$?
  set -e
  echo "T1: run.sh exited $rc (expect nonzero)"
  if [ "$rc" -eq 0 ]; then
    echo "T1: FAIL run.sh exited 0 despite foreign listener"
    kill -KILL "$foreign_pid" 2>/dev/null || true
    return 1
  fi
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
  if [ "$(cat "$DATA/sentry.txt")" != "$data_before" ] || [ "$(cat "$WORKDIR/sentry.txt")" != "$work_before" ]; then
    echo "T1: FAIL a datadir/workdir sentry was modified by the read-only abort"
    kill -KILL "$foreign_pid" 2>/dev/null || true
    return 1
  fi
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
# T2: early TERM (driver has not published).
# ---------------------------------------------------------------------------
run_t2() {
  echo "=== T2: fake-driver early TERM ==="
  rm -rf "$REG/gateway-live"
  rm -f "$REPORT" "$REPORT.tmp" "$REPORT.started" "$REPORT.published" "$REPORT.gatewaypid"
  mkdir -p "$(dirname "$REPORT")"
  local token="early-$RANDOM"

  GATEWAY_LIVE_RUN_TOKEN="$token" \
  GATEWAY_LIVE_SKIP_NODE=1 \
  GATEWAY_LIVE_DRIVER="$FAKE_DRIVER" \
  FAKE_DRIVER_PUBLISH_DELAY=60 \
  FAKE_DRIVER_STAY_ALIVE=1 \
    "$RUN_SH" >"$LOG" 2>&1 &
  RUNPID=$!
  echo "T2: run.sh pid $RUNPID"

  local started=0
  for _ in $(seq 1 60); do
    if [ -f "$REPORT.started" ]; then started=1; break; fi
    if ! kill -0 "$RUNPID" 2>/dev/null; then
      echo "T2: FAIL run.sh exited before the driver started"
      cat "$LOG"
      return 1
    fi
    sleep 0.5
  done
  if [ "$started" != "1" ]; then
    echo "T2: FAIL driver never started"
    cat "$LOG"
    return 1
  fi
  echo "T2: OK driver started but has not published"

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
    echo "T2: FAIL run.sh exit $rc after early TERM (expected 143)"
    return 1
  fi
  if [ -e "$REPORT" ] || [ -e "$REPORT.tmp" ]; then
    echo "T2: FAIL report/.tmp was preserved after early TERM"
    ls -la "$REPORT"* 2>/dev/null || true
    return 1
  fi
  echo "T2: OK early TERM -> exit 143, report+.tmp deleted"
  return 0
}

# ---------------------------------------------------------------------------
# T3: signal after a valid-token publication.
# ---------------------------------------------------------------------------
run_t3() {
  echo "=== T3: fake-driver late-publication TERM ==="
  rm -rf "$REG/gateway-live"
  rm -f "$REPORT" "$REPORT.tmp" "$REPORT.started" "$REPORT.published" "$REPORT.gatewaypid"
  mkdir -p "$(dirname "$REPORT")"
  local token="late-pub-$RANDOM"

  GATEWAY_LIVE_RUN_TOKEN="$token" \
  GATEWAY_LIVE_SKIP_NODE=1 \
  GATEWAY_LIVE_DRIVER="$FAKE_DRIVER" \
  FAKE_DRIVER_PUBLISH_DELAY=1 \
  FAKE_DRIVER_STAY_ALIVE=1 \
    "$RUN_SH" >"$LOG" 2>&1 &
  RUNPID=$!
  echo "T3: run.sh pid $RUNPID"

  local published=0
  for _ in $(seq 1 60); do
    if [ -f "$REPORT.published" ] && grep -q "\"runToken\": \"$token\"" "$REPORT" 2>/dev/null; then
      published=1
      break
    fi
    if ! kill -0 "$RUNPID" 2>/dev/null; then
      echo "T3: FAIL run.sh exited before the fake driver published"
      cat "$LOG"
      return 1
    fi
    sleep 0.5
  done
  if [ "$published" != "1" ]; then
    echo "T3: FAIL fake driver never published a valid-token PASS report"
    cat "$LOG"
    return 1
  fi
  echo "T3: OK driver published a PASS report with the current run token"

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
    echo "T3: FAIL run.sh exit $rc after late-publication TERM (expected 143)"
    return 1
  fi
  if [ -e "$REPORT" ] || [ -e "$REPORT.tmp" ]; then
    echo "T3: FAIL a report/.tmp was preserved after TERM despite driver != 0"
    ls -la "$REPORT"* 2>/dev/null || true
    return 1
  fi
  echo "T3: OK late-publication TERM -> exit 143, report+.tmp deleted"
  return 0
}

# ---------------------------------------------------------------------------
# T4: real-node TERM with the graceful gateway path skipped -> TERM/KILL.
# ---------------------------------------------------------------------------
run_t4() {
  echo "=== T4: real-node TERM, gateway graceful path skipped (KILL_MODE=kill) ==="
  rm -rf "$REG/gateway-live"
  rm -f "$REPORT" "$REPORT.tmp" "$REPORT.started" "$REPORT.published" "$REPORT.gatewaypid"
  mkdir -p "$(dirname "$REPORT")"
  local token="t4-$RANDOM"

  GATEWAY_LIVE_RUN_TOKEN="$token" \
  GATEWAY_LIVE_DRIVER="$FAKE_DRIVER" \
  GATEWAY_LIVE_KILL_MODE=kill \
  FAKE_DRIVER_PUBLISH_DELAY=60 \
  FAKE_DRIVER_STAY_ALIVE=1 \
    "$RUN_SH" >"$LOG" 2>&1 &
  RUNPID=$!
  echo "T4: run.sh pid $RUNPID"

  local started=0 gateway_pid=""
  for _ in $(seq 1 240); do
    if [ -f "$REPORT.gatewaypid" ]; then
      started=1
      gateway_pid="$(cat "$REPORT.gatewaypid")"
      break
    fi
    if ! kill -0 "$RUNPID" 2>/dev/null; then
      echo "T4: FAIL run.sh exited before the gateway started"
      cat "$LOG"
      return 1
    fi
    sleep 0.5
  done
  if [ "$started" != "1" ]; then
    echo "T4: FAIL gateway never started"
    cat "$LOG"
    return 1
  fi
  if [ -z "$gateway_pid" ] || ! kill -0 "$gateway_pid" 2>/dev/null; then
    echo "T4: FAIL owned gateway pid '$gateway_pid' is not alive before the signal"
    return 1
  fi
  echo "T4: OK owned real gateway pid $gateway_pid is alive; sending TERM"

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

  if kill -0 "$gateway_pid" 2>/dev/null; then
    echo "T4: FAIL owned gateway pid $gateway_pid still alive after teardown"
    return 1
  fi
  echo "T4: OK owned gateway pid $gateway_pid is gone"
  if ! port_free "$HTTP_PORT"; then
    echo "T4: FAIL the gateway HTTP port is still bound after teardown"
    return 1
  fi
  echo "T4: OK the gateway HTTP port is free after teardown"
  return 0
}

# ---------------------------------------------------------------------------
# T5: real-node TERM with a leaked gateway HTTP port -> loud nonzero exit.
# ---------------------------------------------------------------------------
run_t5() {
  echo "=== T5: real-node TERM with a leaked gateway HTTP port -> loud nonzero exit ==="
  rm -rf "$REG/gateway-live"
  rm -f "$REPORT" "$REPORT.tmp" "$REPORT.started" "$REPORT.published" "$REPORT.gatewaypid"
  mkdir -p "$(dirname "$REPORT")"
  local token="t5-$RANDOM"

  local stub="$ROOT/infra/gateway-live/stop_rpc_stub.sh"
  local rebind_pidfile="$REG/gateway-live/rebinder.pid"
  rm -f "$rebind_pidfile"

  GATEWAY_LIVE_RUN_TOKEN="$token" \
  GATEWAY_LIVE_DRIVER="$FAKE_DRIVER" \
  GATEWAY_LIVE_STOP_RPC_STUB="$stub" \
  GATEWAY_LIVE_STOP_RPC_STUB_REBIND_PORT="$HTTP_PORT" \
  GATEWAY_LIVE_STOP_RPC_STUB_REBIND_PIDFILE="$rebind_pidfile" \
  FAKE_DRIVER_PUBLISH_DELAY=60 \
  FAKE_DRIVER_STAY_ALIVE=1 \
    "$RUN_SH" >"$LOG" 2>&1 &
  RUNPID=$!
  echo "T5: run.sh pid $RUNPID"

  local started=0
  for _ in $(seq 1 240); do
    if [ -f "$REPORT.started" ]; then started=1; break; fi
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
  echo "T5: OK driver started (real node + gateway up); sending TERM"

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

  if ! grep -q "ERROR: signal-triggered cleanup could not confirm a clean teardown (leaked node/port); exiting nonzero" "$LOG"; then
    echo "T5: FAIL log does not show the loud leak warning"
    grep "gateway-live: ERROR" "$LOG" || true
    return 1
  fi
  if ! grep -q "ERROR: a port is still bound after cleanup" "$LOG"; then
    echo "T5: FAIL log does not show the port-still-bound error"
    grep "gateway-live: ERROR" "$LOG" || true
    return 1
  fi
  echo "T5: OK log shows the loud leak warning (leak surfaced, nonzero exit)"

  # Reap the rebinder so this test leaves the ports free.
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
    if port_free "$RPC_PORT" && port_free "$P2P_PORT" && port_free "$HTTP_PORT"; then ok=0; break; fi
    sleep 0.25
  done
  if [ "$ok" = "1" ]; then
    echo "T5: FAIL a port is still bound after reaping the rebinder"
    return 1
  fi
  echo "T5: OK all three ports free after reaping the rebinder"
  return 0
}

run_t1 "$RPC_PORT" "rpc" || fail=1
run_t1 "$P2P_PORT" "p2p" || fail=1
run_t1 "$HTTP_PORT" "http" || fail=1
run_t2 || fail=1
run_t3 || fail=1
run_t4 || fail=1
run_t5 || fail=1

if [ "$fail" = "1" ]; then
  echo "GATEWAY-LIVE LIFECYCLE TEST FAIL"
  exit 1
fi
echo "GATEWAY-LIVE LIFECYCLE TEST PASS"
