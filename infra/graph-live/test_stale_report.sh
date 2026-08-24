#!/usr/bin/env bash
# Task 009 — graph-live stale-report prevention test (SIGTERM).
#
# Proves the graph-live lifecycle never retains or relabels an OLD PASS report
# when a run is terminated (SIGTERM) before it succeeds:
#
#   1. A fake "previous PASS" report already exists at the report path.
#   2. `run.sh` starts and immediately removes it, occupying the report slot
#      with a unique per-run NON-PASS "running" marker.
#   3. The whole run.sh process group is SIGTERM'd before any success.
#   4. Assertions: no PASS report is retained or relabeled (the old PASS is
#      gone), the disposable datadir is removed, and both dedicated ports are
#      free (cleanup ran).
#
# Requires the pinned Task 001 Inquisition binary (installed by
# `just inquisition-install`). Uses only stock Bash 3.2/POSIX userland
# (`kill`/`grep`/`python3`); it intentionally does not require Linux `setsid`.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REG="$ROOT/.local/regtest"
DATA="$REG/graph-live/data"
REPORT="$REG/last-graph-live.json"
LOG="$REG/stale-report-test.log"

echo "stale-report: fresh state at $REG"
# Remove ONLY this harness's own graph-live-owned state (data/work dirs, the
# graph report, and this test's own log). Never `rm -rf` the shared
# `.local/regtest` root, so other tasks' state/evidence under it is preserved.
rm -rf "$REG/graph-live"
rm -f "$REPORT" "$LOG"
mkdir -p "$(dirname "$REPORT")"

# A fake previous PASS report, indistinguishable from a real completed run.
python3 - "$REPORT" <<'PY'
import json, sys
d = {"schemaVersion": 1, "task": "009-transaction-graph",
     "summary": {"accepted": 99, "rejected": 99},
     "final": {"reportWritten": True}}
json.dump(d, open(sys.argv[1], "w"), indent=2, sort_keys=True)
print("stale-report: wrote fake old PASS at", sys.argv[1])
PY
OLD_SUMMARY="$(grep -c '"summary"' "$REPORT")"

# Launch the child directly (no Linux-only `setsid`). The run script owns its
# node cleanup; this test owns child cleanup if it is interrupted before its
# direct-PID signal assertion completes, so it cannot orphan a harness/node.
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
"$ROOT/infra/graph-live/run.sh" >"$LOG" 2>&1 &
RUNPID=$!
echo "stale-report: run.sh pid $RUNPID (direct PID; portable)"

# Wait until the per-run NON-PASS running marker replaces the old PASS.
seen_marker=0
for _ in $(seq 1 120); do
  if [ -f "$REPORT" ] && grep -q '"status":"running"' "$REPORT" 2>/dev/null; then
    seen_marker=1
    break
  fi
  if ! kill -0 "$RUNPID" 2>/dev/null; then
    echo "stale-report: FAIL run.sh exited before the running marker appeared"
    cat "$LOG"
    exit 1
  fi
  sleep 1
done
if [ "$seen_marker" != "1" ]; then
  echo "stale-report: FAIL running marker never appeared (old PASS not removed at start)"
  cat "$LOG"
  exit 1
fi

# The start-of-run removal must already have removed the old PASS.
if grep -q '"summary"' "$REPORT" 2>/dev/null; then
  echo "stale-report: FAIL old PASS still present after start (not removed)"
  exit 1
fi
echo "stale-report: OK old PASS removed at start; running marker present"

# Direct-PID SIGTERM is the semantics this regression protects: `run.sh` must
# clean up and EXIT rather than resume after its TERM trap returns.
kill -TERM "$RUNPID" 2>/dev/null || true

# Wait for run.sh (and its cleanup trap) to finish.
for _ in $(seq 1 90); do
  if ! kill -0 "$RUNPID" 2>/dev/null; then
    break
  fi
  sleep 1
done
if kill -0 "$RUNPID" 2>/dev/null; then
  echo "stale-report: FAIL run.sh did not exit after SIGTERM"
  kill -KILL "$RUNPID" 2>/dev/null || true
  exit 1
fi
# A direct signal must terminate the script, not merely run cleanup and resume.
# POSIX shells conventionally report SIGTERM as 128 + 15 = 143.
child_status=0
if wait "$RUNPID"; then
  child_status=0
else
  child_status="$?"
fi
if [ "$child_status" -ne 143 ]; then
  echo "stale-report: FAIL run.sh exit was $child_status after direct SIGTERM (expected 143)"
  exit 1
fi
child_done=1
echo "stale-report: OK direct SIGTERM terminated run.sh with exit 143"

# Assertion 1: no PASS report retained or relabeled after SIGTERM.
if [ -f "$REPORT" ] && grep -q '"summary"' "$REPORT" 2>/dev/null; then
  echo "stale-report: FAIL a PASS report was retained/relabeled after SIGTERM"
  cat "$REPORT"
  exit 1
fi
echo "stale-report: OK no PASS report retained/relabeled after SIGTERM"

# Assertion 2: the disposable datadir was removed by cleanup.
if [ -d "$DATA" ]; then
  echo "stale-report: FAIL datadir still present after cleanup: $DATA"
  exit 1
fi
echo "stale-report: OK disposable datadir removed"

# Assertion 3: both dedicated ports are free (cleanup stopped the node).
python3 - <<'PY'
import socket, sys
for port in (19653, 19654):
    s = socket.socket()
    s.settimeout(0.5)
    try:
        s.connect(("127.0.0.1", port))
        print("stale-report: FAIL port", port, "still bound after cleanup")
        sys.exit(1)
    except Exception:
        pass
    finally:
        s.close()
print("stale-report: OK dedicated ports 19653/19654 free")
PY

echo "STALE-REPORT SIGTERM TEST PASS"
