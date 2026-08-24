#!/usr/bin/env bash
# Task 014 — guardian-live lifecycle regression tests (portable).
#
# Exercises the guardian-live run.sh lifecycle with a real Inquisition node
# using the documented env test hooks (GUARDIAN_LIVE_SKIP_NODE /
# GUARDIAN_LIVE_DRIVER / GUARDIAN_LIVE_KILL_MODE / GUARDIAN_LIVE_STOP_RPC_STUB)
# and a deterministic fake driver. Proves:
#
#   T1. FOREIGN LISTENER + SENTRIES UNCHANGED / ZERO RPC STOP:
#       When any of the four dedicated ports is already bound by a foreign
#       listener, run.sh must abort READ-ONLY during preflight: it must not
#       delete or overwrite the report, datadir, or workdir sentries, must not
#       write a running marker, must not stop or disturb the foreign listener
#       (zero RPC stop), and must exit nonzero.
#
#   T2. EARLY TERM (driver has not published):
#       A direct SIGTERM to run.sh before the driver publishes must kill+wait
#       all three owned processes (guardian, gateway, node), delete report+.tmp,
#       and exit 143.
#
#   T3. SIGNAL AFTER A VALID-TOKEN PUBLICATION:
#       A fake driver publishes a PASS report carrying the CURRENT run token
#       but stays alive (so run.sh is still managing it and it has NOT returned
#       0). A direct SIGTERM must kill+wait the driver, UNCONDITIONALLY delete
#       the report AND its .tmp sibling, and exit 143 — the published
#       valid-token report must NOT be preserved.
#
#   T4. GUARDIAN REFUSES TO DIE GRACEFULLY:
#       With GUARDIAN_LIVE_KILL_MODE=kill (the graceful TERM path skipped), the
#       harness escalates TERM -> KILL for the owned guardian, confirms the
#       guardian process is gone and its HTTP port free, and still exits 143.
#
#   T5. LEAKED PORT SURFACES LOUDLY:
#       A stop stub re-binds the guardian port after teardown; cleanup cannot
#       confirm a clean teardown and must exit nonzero with a loud message
#       rather than hiding behind the plain 130/143 code.
#
#   T6. TEARDOWN ORDER:
#       With all three processes running, a TERM stops the guardian before the
#       gateway and the gateway before the node (proven by the test's own
#       wall-clock observation of each owned PID's disappearance), and all four
#       ports end free.
#
# Uses only stock Bash 3.2/POSIX userland (`kill`/`grep`/`seq`/`python3`);
# it intentionally does not require Linux `setsid`. T1 runs in the read-only
# abort window and needs no pinned binary; T2-T6 exercise the REAL node path,
# so they need the pinned Task 001 binary (run.sh auto-installs it on first
# use and builds the service binaries).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REG="$ROOT/.local/regtest"
DATA="$REG/guardian-live/data"
WORKDIR="$REG/guardian-live/work"
REPORT="$REG/last-guardian-live.json"
LOG="$REG/guardian-live-lifecycle-test.log"
RPC_PORT=19673
P2P_PORT=19674
GATEWAY_PORT=19675
GUARDIAN_PORT=19676
FAKE_DRIVER="$ROOT/infra/guardian-live/fake_driver.py"
RUN_SH="$ROOT/infra/guardian-live/run.sh"

echo "guardian-live-lifecycle: fresh state at $REG"
rm -rf "$REG/guardian-live"
rm -f "$REPORT" "$REPORT.tmp" "$REPORT.started" "$REPORT.published" \
      "$REPORT.gatewaypid" "$REPORT.guardianpid" "$LOG"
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
  printf '{"schemaVersion":1,"task":"014-guardian","summary":{"vaultsRegistered":2},"final":{"reportWritten":true}}\n' > "$REPORT"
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
  GUARDIAN_LIVE_RUN_TOKEN="t1-$label" "$RUN_SH" >"$LOG" 2>&1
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
# T2: early TERM (driver has not published); all three owned processes killed.
# ---------------------------------------------------------------------------
run_t2() {
  echo "=== T2: fake-driver early TERM, all three owned processes killed ==="
  rm -rf "$REG/guardian-live"
  rm -f "$REPORT" "$REPORT.tmp" "$REPORT.started" "$REPORT.published" \
        "$REPORT.gatewaypid" "$REPORT.guardianpid"
  mkdir -p "$(dirname "$REPORT")"
  local token="early-$RANDOM"

  GUARDIAN_LIVE_RUN_TOKEN="$token" \
  GUARDIAN_LIVE_DRIVER="$FAKE_DRIVER" \
  FAKE_DRIVER_PUBLISH_DELAY=60 \
  FAKE_DRIVER_STAY_ALIVE=1 \
    "$RUN_SH" >"$LOG" 2>&1 &
  RUNPID=$!
  echo "T2: run.sh pid $RUNPID"

  local started=0 guardian_pid="" gateway_pid="" node_pid=""
  for _ in $(seq 1 240); do
    if [ -f "$REPORT.started" ] && [ -f "$REPORT.guardianpid" ]; then
      started=1
      guardian_pid="$(cat "$REPORT.guardianpid")"
      gateway_pid="$(cat "$REPORT.gatewaypid")"
      if [ -f "$DATA/bitcoind.pid" ]; then
        node_pid="$(cat "$DATA/bitcoind.pid")"
      fi
      break
    fi
    if ! kill -0 "$RUNPID" 2>/dev/null; then
      echo "T2: FAIL run.sh exited before the driver started"
      cat "$LOG"
      return 1
    fi
    sleep 0.5
  done
  if [ "$started" != "1" ]; then
    echo "T2: FAIL driver/processes never started"
    cat "$LOG"
    return 1
  fi
  if [ -z "$guardian_pid" ] || [ -z "$gateway_pid" ] || [ -z "$node_pid" ]; then
    echo "T2: FAIL missing owned pid (guardian=$guardian_pid gateway=$gateway_pid node=$node_pid)"
    return 1
  fi
  for p in "$guardian_pid" "$gateway_pid" "$node_pid"; do
    if ! kill -0 "$p" 2>/dev/null; then
      echo "T2: FAIL owned pid $p is not alive before the signal"
      return 1
    fi
  done
  echo "T2: OK all three owned processes alive (guardian=$guardian_pid gateway=$gateway_pid node=$node_pid)"

  kill -TERM "$RUNPID" 2>/dev/null || true
  local rc=0
  for _ in $(seq 1 120); do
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
  local ok=1
  for _ in $(seq 1 60); do
    local all_gone=1
    for p in "$guardian_pid" "$gateway_pid" "$node_pid"; do
      if kill -0 "$p" 2>/dev/null; then all_gone=0; break; fi
    done
    if [ "$all_gone" = "1" ]; then ok=0; break; fi
    sleep 0.2
  done
  if [ "$ok" = "1" ]; then
    echo "T2: FAIL not all three owned processes were killed and waited"
    return 1
  fi
  local pf=1
  for _ in $(seq 1 60); do
    if port_free "$RPC_PORT" && port_free "$P2P_PORT" && port_free "$GATEWAY_PORT" && port_free "$GUARDIAN_PORT"; then pf=0; break; fi
    sleep 0.2
  done
  if [ "$pf" = "1" ]; then
    echo "T2: FAIL a dedicated port is still bound after early TERM"
    return 1
  fi
  echo "T2: OK early TERM -> exit 143, all three owned processes killed+waited, report+.tmp deleted, 4 ports free"
  return 0
}

# ---------------------------------------------------------------------------
# T3: signal after a valid-token publication.
# ---------------------------------------------------------------------------
run_t3() {
  echo "=== T3: fake-driver late-publication TERM ==="
  rm -rf "$REG/guardian-live"
  rm -f "$REPORT" "$REPORT.tmp" "$REPORT.started" "$REPORT.published" \
        "$REPORT.gatewaypid" "$REPORT.guardianpid"
  mkdir -p "$(dirname "$REPORT")"
  local token="late-pub-$RANDOM"

  GUARDIAN_LIVE_RUN_TOKEN="$token" \
  GUARDIAN_LIVE_DRIVER="$FAKE_DRIVER" \
  FAKE_DRIVER_PUBLISH_DELAY=1 \
  FAKE_DRIVER_STAY_ALIVE=1 \
    "$RUN_SH" >"$LOG" 2>&1 &
  RUNPID=$!
  echo "T3: run.sh pid $RUNPID"

  local published=0
  for _ in $(seq 1 240); do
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
  for _ in $(seq 1 120); do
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
  local pf=1
  for _ in $(seq 1 60); do
    if port_free "$RPC_PORT" && port_free "$P2P_PORT" && port_free "$GATEWAY_PORT" && port_free "$GUARDIAN_PORT"; then pf=0; break; fi
    sleep 0.2
  done
  if [ "$pf" = "1" ]; then
    echo "T3: FAIL a dedicated port is still bound after late-publication TERM"
    return 1
  fi
  echo "T3: OK late-publication TERM -> exit 143, report+.tmp deleted, 4 ports free"
  return 0
}

# ---------------------------------------------------------------------------
# T4: real-node TERM with the guardian graceful path skipped -> TERM/KILL.
# ---------------------------------------------------------------------------
run_t4() {
  echo "=== T4: real-node TERM, guardian graceful path skipped (KILL_MODE=kill) ==="
  rm -rf "$REG/guardian-live"
  rm -f "$REPORT" "$REPORT.tmp" "$REPORT.started" "$REPORT.published" \
        "$REPORT.gatewaypid" "$REPORT.guardianpid"
  mkdir -p "$(dirname "$REPORT")"
  local token="t4-$RANDOM"

  GUARDIAN_LIVE_RUN_TOKEN="$token" \
  GUARDIAN_LIVE_DRIVER="$FAKE_DRIVER" \
  GUARDIAN_LIVE_KILL_MODE=kill \
  FAKE_DRIVER_PUBLISH_DELAY=60 \
  FAKE_DRIVER_STAY_ALIVE=1 \
    "$RUN_SH" >"$LOG" 2>&1 &
  RUNPID=$!
  echo "T4: run.sh pid $RUNPID"

  local started=0 guardian_pid=""
  for _ in $(seq 1 240); do
    if [ -f "$REPORT.guardianpid" ]; then
      started=1
      guardian_pid="$(cat "$REPORT.guardianpid")"
      break
    fi
    if ! kill -0 "$RUNPID" 2>/dev/null; then
      echo "T4: FAIL run.sh exited before the guardian started"
      cat "$LOG"
      return 1
    fi
    sleep 0.5
  done
  if [ "$started" != "1" ]; then
    echo "T4: FAIL guardian never started"
    cat "$LOG"
    return 1
  fi
  if [ -z "$guardian_pid" ] || ! kill -0 "$guardian_pid" 2>/dev/null; then
    echo "T4: FAIL owned guardian pid '$guardian_pid' is not alive before the signal"
    return 1
  fi
  echo "T4: OK owned real guardian pid $guardian_pid is alive; sending TERM"

  kill -TERM "$RUNPID" 2>/dev/null || true
  local rc=0
  for _ in $(seq 1 120); do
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

  if kill -0 "$guardian_pid" 2>/dev/null; then
    echo "T4: FAIL owned guardian pid $guardian_pid still alive after teardown"
    return 1
  fi
  echo "T4: OK owned guardian pid $guardian_pid is gone"
  if ! port_free "$GUARDIAN_PORT"; then
    echo "T4: FAIL the guardian HTTP port is still bound after teardown"
    return 1
  fi
  echo "T4: OK the guardian HTTP port is free after teardown"
  return 0
}

# ---------------------------------------------------------------------------
# T5: real-node TERM with a leaked guardian port -> loud nonzero exit.
# ---------------------------------------------------------------------------
run_t5() {
  echo "=== T5: real-node TERM with a leaked guardian port -> loud nonzero exit ==="
  rm -rf "$REG/guardian-live"
  rm -f "$REPORT" "$REPORT.tmp" "$REPORT.started" "$REPORT.published" \
        "$REPORT.gatewaypid" "$REPORT.guardianpid"
  mkdir -p "$(dirname "$REPORT")"
  local token="t5-$RANDOM"

  local stub="$ROOT/infra/guardian-live/stop_rpc_stub.sh"
  local rebind_pidfile="$REG/guardian-live/rebinder.pid"
  rm -f "$rebind_pidfile"

  GUARDIAN_LIVE_RUN_TOKEN="$token" \
  GUARDIAN_LIVE_DRIVER="$FAKE_DRIVER" \
  GUARDIAN_LIVE_STOP_RPC_STUB="$stub" \
  GUARDIAN_LIVE_STOP_RPC_STUB_REBIND_PORT="$GUARDIAN_PORT" \
  GUARDIAN_LIVE_STOP_RPC_STUB_REBIND_PIDFILE="$rebind_pidfile" \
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
  echo "T5: OK driver started (real node + gateway + guardian up); sending TERM"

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
    grep "guardian-live: ERROR" "$LOG" || true
    return 1
  fi
  if ! grep -q "ERROR: a port is still bound after cleanup" "$LOG"; then
    echo "T5: FAIL log does not show the port-still-bound error"
    grep "guardian-live: ERROR" "$LOG" || true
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
  for _ in $(seq 1 60); do
    if port_free "$RPC_PORT" && port_free "$P2P_PORT" && port_free "$GATEWAY_PORT" && port_free "$GUARDIAN_PORT"; then ok=0; break; fi
    sleep 0.25
  done
  if [ "$ok" = "1" ]; then
    echo "T5: FAIL a port is still bound after reaping the rebinder"
    return 1
  fi
  echo "T5: OK all four ports free after reaping the rebinder"
  return 0
}

# ---------------------------------------------------------------------------
# T6: teardown order (guardian before gateway before node).
# ---------------------------------------------------------------------------
run_t6() {
  echo "=== T6: real-node TERM, teardown order guardian -> gateway -> node ==="
  rm -rf "$REG/guardian-live"
  rm -f "$REPORT" "$REPORT.tmp" "$REPORT.started" "$REPORT.published" \
        "$REPORT.gatewaypid" "$REPORT.guardianpid"
  mkdir -p "$(dirname "$REPORT")"
  local token="t6-$RANDOM"

  GUARDIAN_LIVE_RUN_TOKEN="$token" \
  GUARDIAN_LIVE_DRIVER="$FAKE_DRIVER" \
  FAKE_DRIVER_PUBLISH_DELAY=60 \
  FAKE_DRIVER_STAY_ALIVE=1 \
    "$RUN_SH" >"$LOG" 2>&1 &
  RUNPID=$!
  echo "T6: run.sh pid $RUNPID"

  local started=0 guardian_pid="" gateway_pid="" node_pid=""
  for _ in $(seq 1 240); do
    if [ -f "$REPORT.guardianpid" ] && [ -f "$DATA/bitcoind.pid" ]; then
      started=1
      guardian_pid="$(cat "$REPORT.guardianpid")"
      gateway_pid="$(cat "$REPORT.gatewaypid")"
      node_pid="$(cat "$DATA/bitcoind.pid")"
      break
    fi
    if ! kill -0 "$RUNPID" 2>/dev/null; then
      echo "T6: FAIL run.sh exited before all processes started"
      cat "$LOG"
      return 1
    fi
    sleep 0.5
  done
  if [ "$started" != "1" ]; then
    echo "T6: FAIL all three processes never started"
    cat "$LOG"
    return 1
  fi
  for p in "$guardian_pid" "$gateway_pid" "$node_pid"; do
    if [ -z "$p" ] || ! kill -0 "$p" 2>/dev/null; then
      echo "T6: FAIL owned pid '$p' is not alive before the signal"
      return 1
    fi
  done
  echo "T6: OK all three owned processes alive (guardian=$guardian_pid gateway=$gateway_pid node=$node_pid)"

  # Observe the disappearance order in wall-clock time.
  kill -TERM "$RUNPID" 2>/dev/null || true
  local t_guardian="" t_gateway="" t_node=""
  local deadline=$((SECONDS + 60))
  while [ "$SECONDS" -lt "$deadline" ]; do
    now_ms_epoch=$(python3 -c 'import time; print(int(time.time()*1000))')
    if [ -z "$t_guardian" ] && ! kill -0 "$guardian_pid" 2>/dev/null; then t_guardian="$now_ms_epoch"; fi
    if [ -z "$t_gateway" ] && ! kill -0 "$gateway_pid" 2>/dev/null; then t_gateway="$now_ms_epoch"; fi
    if [ -z "$t_node" ] && ! kill -0 "$node_pid" 2>/dev/null; then t_node="$now_ms_epoch"; fi
    if [ -n "$t_guardian" ] && [ -n "$t_gateway" ] && [ -n "$t_node" ]; then break; fi
    sleep 0.05
  done
  if [ -z "$t_guardian" ] || [ -z "$t_gateway" ] || [ -z "$t_node" ]; then
    echo "T6: FAIL could not observe all three processes exiting (guardian=$t_guardian gateway=$t_gateway node=$t_node)"
    return 1
  fi
  echo "T6: observed exits guardian@$t_guardian gateway@$t_gateway node@$t_node"
  if [ "$t_guardian" -gt "$t_gateway" ] || [ "$t_gateway" -gt "$t_node" ]; then
    echo "T6: FAIL teardown order violated (expected guardian <= gateway <= node)"
    return 1
  fi
  if [ "$t_guardian" -eq "$t_node" ]; then
    echo "T6: FAIL guardian and node exited in the same millisecond (order not observable)"
    return 1
  fi

  # The guardian's service_stopping audit record must be on disk.
  if ! grep -q '"action":"service_stopping"' "$WORKDIR/guardian-audit.jsonl" 2>/dev/null; then
    echo "T6: FAIL guardian service_stopping audit record missing"
    return 1
  fi

  local rc=0
  for _ in $(seq 1 120); do
    if ! kill -0 "$RUNPID" 2>/dev/null; then break; fi
    sleep 0.2
  done
  if kill -0 "$RUNPID" 2>/dev/null; then
    echo "T6: FAIL run.sh did not exit after SIGTERM"
    kill -KILL "$RUNPID" 2>/dev/null || true
    return 1
  fi
  if wait "$RUNPID"; then rc=0; else rc=$?; fi
  child_done=1
  if [ "$rc" -ne 143 ]; then
    echo "T6: FAIL run.sh exit $rc after TERM (expected 143)"
    return 1
  fi
  local pf=1
  for _ in $(seq 1 60); do
    if port_free "$RPC_PORT" && port_free "$P2P_PORT" && port_free "$GATEWAY_PORT" && port_free "$GUARDIAN_PORT"; then pf=0; break; fi
    sleep 0.2
  done
  if [ "$pf" = "1" ]; then
    echo "T6: FAIL a dedicated port is still bound after teardown"
    return 1
  fi
  echo "T6: OK teardown order guardian -> gateway -> node proven, service_stopping on disk, 4 ports free"
  return 0
}

run_t1 "$RPC_PORT" "rpc" || fail=1
run_t1 "$P2P_PORT" "p2p" || fail=1
run_t1 "$GATEWAY_PORT" "gateway" || fail=1
run_t1 "$GUARDIAN_PORT" "guardian" || fail=1
run_t2 || fail=1
run_t3 || fail=1
run_t4 || fail=1
run_t5 || fail=1
run_t6 || fail=1

if [ "$fail" = "1" ]; then
  echo "GUARDIAN-LIVE LIFECYCLE TEST FAIL"
  exit 1
fi
echo "GUARDIAN-LIVE LIFECYCLE TEST PASS"
