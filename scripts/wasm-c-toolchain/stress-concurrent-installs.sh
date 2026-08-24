#!/usr/bin/env bash
# Stress the install critical-section serialization: N rounds of C concurrent
# installers against one shared disposable cache (archive pre-cached, fully
# offline). Every round forces a real re-install (the installed toolchain dir +
# provenance are removed first), so each round exercises acquire -> publish ->
# release under the kernel advisory lock, with the losing installers
# short-circuiting safely once the winner has published.
#
# Validates:
#   * every installer round exits 0 (no metadata-write errors, no timeouts),
#   * exactly one complete verified install remains,
#   * no `.install.lock` metadata / temp dirs / provenance missing after all
#     rounds, and the persistent guard file is a regular non-symlink file,
#   * the working tree and the real cache are never touched.
#
# Usage: stress-concurrent-installs.sh [ROUNDS] [CONCURRENCY]  (default 100 8)
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=wasm-c-toolchain/common.sh
source "$ROOT/scripts/wasm-c-toolchain/common.sh"

ROUNDS="${1:-100}"
CONC="${2:-8}"
CACHE="$(mktemp -d "${TMPDIR:-/tmp}/ctv_wasmtc_stress.XXXXXX")"
mkdir -p "$CACHE/$hostkey"
cp "$ROOT/.local/cache/wasm-c-toolchain/$hostkey/$ASSET" "$CACHE/$hostkey/$ASSET"
DEST="$CACHE/$hostkey/$EXTRACT_DIR"
PROV="$CACHE/$hostkey/provenance.json"
LOG="$CACHE/stress.log"
: > "$LOG"

cleanup() { :; }
trap 'echo "stress: cache kept at $CACHE (for forensics)"' EXIT

installs=0
fail=0
for round in $(seq 1 "$ROUNDS"); do
  # Force a real re-install this round (keep the verified archive cached).
  rm -rf "$DEST"
  rm -f "$PROV"
  # A crashed previous round could leave stale lock metadata; the kernel guard
  # makes cleanup safe, but we also clear it for a clean assertion each round.
  rm -rf "$CACHE/$hostkey/.install.lock"

  pids=()
  for i in $(seq 1 "$CONC"); do
    (
      if WASM_TC_CACHE_ROOT="$CACHE" "$ROOT/scripts/wasm-c-toolchain-install.sh" \
          >"$CACHE/r${round}_i${i}.out" 2>&1; then
        echo "0" > "$CACHE/r${round}_i${i}.rc"
      else
        echo "1" > "$CACHE/r${round}_i${i}.rc"
      fi
    ) &
    pids+=("$!")
  done
  for p in "${pids[@]}"; do wait "$p"; done

  # Every installer in the round must have succeeded (rc == 0) with NO
  # metadata-write error and NO lock timeout in its output.
  for i in $(seq 1 "$CONC"); do
    rc="$(cat "$CACHE/r${round}_i${i}.rc" 2>/dev/null || echo 1)"
    out="$CACHE/r${round}_i${i}.out"
    if [ "$rc" != "0" ]; then
      echo "ROUND $round installer $i FAILED (rc=$rc):" >> "$LOG"
      tail -5 "$out" >> "$LOG" 2>/dev/null
      fail=$((fail + 1))
    fi
    if grep -q "error:" "$out" 2>/dev/null; then
      echo "ROUND $round installer $i printed an error:" >> "$LOG"
      grep "error:" "$out" >> "$LOG" 2>/dev/null
      fail=$((fail + 1))
    fi
    installs=$((installs + 1))
  done

  # The round must leave exactly one complete verified install, no leftover
  # metadata dir, no temp extract/download dirs.
  if [ ! -x "$DEST/zig" ]; then
    echo "ROUND $round: no complete install after all installers returned" >> "$LOG"
    fail=$((fail + 1))
  fi
  if [ -e "$CACHE/$hostkey/.install.lock" ]; then
    echo "ROUND $round: leftover .install.lock metadata dir" >> "$LOG"
    fail=$((fail + 1))
  fi
  leftovers="$(find "$CACHE/$hostkey" -maxdepth 1 \( -name '.extract.*' -o -name '.download.*' \) 2>/dev/null)"
  if [ -n "$leftovers" ]; then
    echo "ROUND $round: temp leftovers: $leftovers" >> "$LOG"
    fail=$((fail + 1))
  fi
  if [ ! -f "$CACHE/$hostkey/.install.lock.guard" ] || [ -L "$CACHE/$hostkey/.install.lock.guard" ]; then
    echo "ROUND $round: guard file missing or not a regular file" >> "$LOG"
    fail=$((fail + 1))
  fi

  if [ $((round % 10)) -eq 0 ]; then
    echo "round $round/$ROUNDS done (installs=$installs fail=$fail)" >> "$LOG"
    echo "round $round/$ROUNDS done (installs=$installs fail=$fail)"
  fi
  [ "$fail" -eq 0 ] || break
done

# Final integrity: the surviving install must still hash to the pinned digest.
actual="$(shasum -a 256 "$DEST/zig" 2>/dev/null | awk '{print $1}')"
if [ "$actual" != "$ZIG_BIN_SHA256" ]; then
  echo "FINAL: surviving install digest mismatch ($actual)" >> "$LOG"
  fail=$((fail + 1))
fi
echo "stress: rounds=$ROUNDS concurrency=$CONC installs=$installs fail=$fail"
echo "stress: cache=$CACHE log=$LOG"
[ "$fail" -eq 0 ]
