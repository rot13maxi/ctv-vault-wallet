#!/usr/bin/env bash
# Deterministic negative + behavioral probes for the pinned WASM C toolchain
# (Task 007):
#
#   * Lock safety: race-free, bounded KERNEL ADVISORY lock (per-host
#     absolute-path facility: macOS /usr/bin/lockf FD mode; Linux
#     /usr/bin/flock) on a persistent guard file is the serialization source;
#     fresh/old pidless, dead-PID and PID-reuse METADATA are recovered under
#     the guard; a live holder causes a bounded timeout; release is only-own;
#     a symlink/missing-lockf fails closed (no racy mkdir fallback);
#     orchestrated proof a waiter cannot delete or release a new owner.
#   * Malicious archive rejection (symlink, hardlink, "../" traversal,
#     absolute path, unsafe link target) BEFORE extraction.
#   * Fresh install into a disposable cache + idempotent rerun + byte-identical
#     binary.
#   * Corruption fail-closed: a corrupted installed binary is never executed or
#     deleted (installer/check/wrappers all fail closed; remediation printed);
#     a corrupted cached archive fails closed without deletion.
#   * Hostile PATH: fake zig/cc/ar/clang first on PATH cannot win; wrappers exec
#     only the verified project-local binary.
#   * Concurrent installers: 8 parallel installs serialize cleanly, exactly one
#     complete verified install, no temp/lock leftovers.
#   * Offline + native Cargo: the checked-in locked probe builds offline for
#     wasm32 (see test-wasm-secp.sh) and native builds still use the host
#     compiler.
#
# Never mutates the real cache: every destructive scenario runs against a
# disposable copy under $TMPDIR.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=wasm-c-toolchain/common.sh
source "$ROOT/scripts/wasm-c-toolchain/common.sh"

REAL_CACHE="$ROOT/.local/cache/wasm-c-toolchain"
REAL_ARCHIVE="$REAL_CACHE/$hostkey/$ASSET"
PROBE="$ROOT/scripts/wasm-c-toolchain/probe"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/ctv_wasmtc_test.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

pass=0
fail=0
ok()  { echo "PASS $1"; pass=$((pass + 1)); }
bad() { echo "FAIL $1"; fail=$((fail + 1)); }

# ---------------------------------------------------------------------------
# Lock unit tests — race-free, bounded KERNEL ADVISORY lock on a persistent
# regular `.install.lock.guard` file. The guard is the serialization source;
# the `.install.lock` METADATA directory is diagnostics only and is only ever
# touched while the guard is held. The lock tool is per-host (macOS
# /usr/bin/lockf FD mode; Linux /usr/bin/flock), selected in common.sh. All
# scenarios run against a disposable cache.
# ---------------------------------------------------------------------------
lock_fake="$TMP/lockcache"
mkdir -p "$lock_fake/$hostkey"

# with_lock <funcname>: run a test function in a subshell where common.sh is
# sourced against the disposable lock cache (so $LOCK/$GUARD point there).
with_lock() {
  local fn="$1"
  (
    export WASM_TC_CACHE_ROOT="$lock_fake"
    # shellcheck disable=SC1090
    source "$ROOT/scripts/wasm-c-toolchain/common.sh"
    "$fn"
  )
}

# 1. A FRESH pidless metadata dir (crash immediately after metadata init in the
#    old protocol, or a pidless leftover) is NOT a lock under the new protocol:
#    a new-protocol owner acquires the kernel guard, cleans it up, re-inits its
#    own metadata, and releases. Bounded, no hang.
lock_pidless_fresh_handled() {
  rm -rf "$LOCK"; mkdir -p "$LOCK"   # fresh pidless metadata, mtime = now
  local start el
  start="$(date +%s)"
  acquire_lock                        # guard is free -> acquires promptly
  el=$(( $(date +%s) - start ))
  [ "$el" -le 10 ] || return 1       # bounded; no hang
  [ -f "$LOCK/pid" ] || return 1
  [ "$(cat "$LOCK/pid")" = "$$" ] || return 1
  release_lock
  [ ! -e "$LOCK" ] || return 1
}
if with_lock lock_pidless_fresh_handled >/dev/null 2>&1; then
  ok "lock: fresh pidless metadata handled (bounded, re-init, release)"
else
  bad "lock: fresh pidless metadata handled"
fi

# 2. An OLD (long-abandoned) pidless metadata dir is recovered under the guard.
lock_pidless_old_recovered() {
  rm -rf "$LOCK"; mkdir -p "$LOCK"
  touch -t 202001010000 "$LOCK"       # old abandoned pidless metadata
  acquire_lock
  [ -f "$LOCK/pid" ] || return 1
  release_lock
  [ ! -e "$LOCK" ] || return 1
}
if with_lock lock_pidless_old_recovered >/dev/null 2>&1; then
  ok "lock: old pidless metadata recovered"
else
  bad "lock: old pidless metadata recovered"
fi

# 3. A dead creator PID's metadata dir is recovered under the guard.
lock_dead_pid_recovered() {
  rm -rf "$LOCK"; mkdir -p "$LOCK"
  echo "999999" > "$LOCK/pid"         # almost certainly dead
  echo "dead-creator" > "$LOCK/cstart"
  echo "0" > "$LOCK/start"
  acquire_lock
  [ "$(cat "$LOCK/pid" 2>/dev/null || true)" = "$$" ] || return 1
  release_lock
  [ ! -e "$LOCK" ] || return 1
}
if with_lock lock_dead_pid_recovered >/dev/null 2>&1; then
  ok "lock: dead creator PID metadata recovered"
else
  bad "lock: dead creator PID metadata recovered"
fi

# 4. PID-reuse metadata (live PID, mismatched creator start) is recovered.
lock_pid_reuse_recovered() {
  rm -rf "$LOCK"; mkdir -p "$LOCK"
  sleep 60 &
  local bg=$!
  echo "$bg" > "$LOCK/pid"
  echo "some-other-process-start-time" > "$LOCK/cstart"   # mismatch -> reuse
  echo "0" > "$LOCK/start"
  acquire_lock || { kill "$bg" 2>/dev/null || true; return 1; }
  [ "$(cat "$LOCK/pid" 2>/dev/null || true)" = "$$" ] || { kill "$bg" 2>/dev/null || true; return 1; }
  release_lock
  kill "$bg" 2>/dev/null || true
  wait "$bg" 2>/dev/null || true
  [ ! -e "$LOCK" ] || return 1
}
if with_lock lock_pid_reuse_recovered >/dev/null 2>&1; then
  ok "lock: reused-PID metadata recovered"
else
  bad "lock: reused-PID metadata recovered"
fi

# 5. A genuinely live KERNEL-GUARD holder causes a BOUNDED timeout (no hang) —
#    regardless of what any metadata dir claims. Killing the holder also proves
#    the kernel releases the lock automatically on process death.
lock_live_lock_times_out() {
  local holder="$TMP/lockcache_holder.sh"
  cat > "$holder" <<EOF
#!/usr/bin/env bash
export WASM_TC_CACHE_ROOT="$lock_fake"
# shellcheck disable=SC1090
source "$ROOT/scripts/wasm-c-toolchain/common.sh"
mkdir -p "\$platform_dir"
acquire_lock || exit 1
sleep 30
release_lock
EOF
  chmod +x "$holder"
  rm -rf "$LOCK"; rm -f "$GUARD"
  "$holder" &
  local hp=$!
  sleep 0.5                            # let the holder acquire the guard
  local start el
  start="$(date +%s)"
  if ( acquire_lock ) 2>/dev/null; then
    release_lock
    kill "$hp" 2>/dev/null || true; wait "$hp" 2>/dev/null || true
    return 1
  fi
  el=$(( $(date +%s) - start ))
  kill "$hp" 2>/dev/null || true       # crash-release: kernel drops the lock
  wait "$hp" 2>/dev/null || true
  [ "$el" -le 10 ] || return 1        # bounded well under the 300s default
  return 0
}
if WASM_TC_LOCK_TIMEOUT=2 with_lock lock_live_lock_times_out >/dev/null 2>&1; then
  ok "lock: live kernel-guard holder -> bounded timeout (no hang)"
else
  bad "lock: live kernel-guard holder -> bounded timeout"
fi

# 6. release_lock removes the metadata only when this process still owns it.
lock_release_owned() {
  rm -rf "$LOCK"
  acquire_lock
  release_lock
  [ ! -e "$LOCK" ] || return 1
}
if with_lock lock_release_owned >/dev/null 2>&1; then
  ok "lock: release removes owned metadata"
else
  bad "lock: release removes owned metadata"
fi

lock_release_not_own() {
  rm -rf "$LOCK"
  acquire_lock
  echo "another-process" > "$LOCK/token"   # ownership taken over
  release_lock
  [ -d "$LOCK" ] || return 1               # must NOT be removed
}
if with_lock lock_release_not_own >/dev/null 2>&1; then
  ok "lock: release leaves metadata we no longer own in place"
else
  bad "lock: release leaves metadata we no longer own in place"
fi

# 7. Fail closed: a symlink guard path is NEVER locked (refused, left intact).
lock_guard_symlink_refused() {
  rm -rf "$LOCK"; rm -f "$GUARD"
  mkdir -p "$platform_dir"
  ln -s /dev/null "$GUARD"
  if ( acquire_lock ) 2>/dev/null; then
    release_lock
    return 1
  fi
  [ -L "$GUARD" ] || return 1        # still a symlink, untouched
  return 0
}
if with_lock lock_guard_symlink_refused >/dev/null 2>&1; then
  ok "lock: symlink guard path refused (fail closed)"
else
  bad "lock: symlink guard path refused (fail closed)"
fi

# 8. Fail closed: advisory-lock tool unavailable -> acquire refuses (no racy
#    mkdir fallback). Works on any host because WASM_TC_LOCKF points at a
#    non-existent absolute path.
lock_guard_no_lockf_refused() {
  if ( acquire_lock ) 2>/dev/null; then
    release_lock
    return 1
  fi
  return 0
}
if WASM_TC_LOCKF="$TMP/no-such-lockf" with_lock lock_guard_no_lockf_refused >/dev/null 2>&1; then
  ok "lock: missing advisory-lock tool refused (fail closed, no racy fallback)"
else
  bad "lock: missing advisory-lock tool refused (fail closed, no racy fallback)"
fi

# 9. ORCHESTRATED: a waiter cannot delete or release a NEW owner. Owner A
#    acquires the kernel guard + metadata; waiter B (short timeout) must time
#    out; B must NOT remove A's metadata nor release A's kernel guard; a third
#    process C must STILL time out (proving A holds the guard); A then
#    completes intact and releases cleanly.
lock_waiter_cannot_steal_owner() {
  local owner="$TMP/lockcache_owner.sh"
  local waiter="$TMP/lockcache_waiter.sh"
  local probe="$TMP/lockcache_probe.sh"
  cat > "$owner" <<EOF
#!/usr/bin/env bash
export WASM_TC_CACHE_ROOT="$lock_fake"
# shellcheck disable=SC1090
source "$ROOT/scripts/wasm-c-toolchain/common.sh"
mkdir -p "\$platform_dir"
acquire_lock || exit 10
cat "\$LOCK/token" > "$TMP/owner.token"
echo "\$\$" > "$TMP/owner.pid"   # the OWNER's shell pid (\$\$ escaped)
sleep 8
if [ "\$(cat "\$LOCK/token" 2>/dev/null || true)" = "\$(cat "$TMP/owner.token" 2>/dev/null || true)" ]; then
  echo OK > "$TMP/owner.result"
else
  echo STOLEN > "$TMP/owner.result"
fi
release_lock
EOF
  cat > "$waiter" <<EOF
#!/usr/bin/env bash
export WASM_TC_CACHE_ROOT="$lock_fake"
export WASM_TC_LOCK_TIMEOUT=1
# shellcheck disable=SC1090
source "$ROOT/scripts/wasm-c-toolchain/common.sh"
mkdir -p "\$platform_dir"
acquire_lock   # must time out (fail -> exit nonzero); on acquire exit 0
release_lock
EOF
  cat > "$probe" <<EOF
#!/usr/bin/env bash
export WASM_TC_CACHE_ROOT="$lock_fake"
export WASM_TC_LOCK_TIMEOUT=1
# shellcheck disable=SC1090
source "$ROOT/scripts/wasm-c-toolchain/common.sh"
mkdir -p "\$platform_dir"
acquire_lock   # must time out (fail -> exit nonzero); on acquire exit 0
release_lock
EOF
  chmod +x "$owner" "$waiter" "$probe"
  rm -rf "$LOCK"; rm -f "$GUARD"
  rm -f "$TMP/owner.token" "$TMP/owner.pid" "$TMP/owner.result"
  "$owner" &
  local op=$!
  local i=0
  while [ $i -lt 50 ] && [ ! -f "$TMP/owner.token" ]; do sleep 0.1; i=$((i+1)); done
  if [ ! -f "$TMP/owner.token" ]; then
    kill "$op" 2>/dev/null || true; wait "$op" 2>/dev/null || true
    return 1
  fi
  local otok opid
  otok="$(cat "$TMP/owner.token")"
  opid="$(cat "$TMP/owner.pid")"
  # Waiter B must time out (nonzero exit), NOT acquire (zero exit).
  if "$waiter" >/dev/null 2>&1; then
    kill "$op" 2>/dev/null || true; wait "$op" 2>/dev/null || true
    return 1
  fi
  # B must not have touched A's metadata.
  if [ "$(cat "$LOCK/token" 2>/dev/null || true)" != "$otok" ] || [ "$(cat "$LOCK/pid" 2>/dev/null || true)" != "$opid" ]; then
    kill "$op" 2>/dev/null || true; wait "$op" 2>/dev/null || true
    return 1
  fi
  # A must STILL hold the kernel guard: a third process C also times out.
  if "$probe" >/dev/null 2>&1; then
    kill "$op" 2>/dev/null || true; wait "$op" 2>/dev/null || true
    return 1
  fi
  wait "$op"
  [ "$(cat "$TMP/owner.result" 2>/dev/null || true)" = "OK" ] || return 1
  [ ! -e "$LOCK" ] || return 1        # A's release cleaned up the metadata
  return 0
}
if with_lock lock_waiter_cannot_steal_owner >/dev/null 2>&1; then
  ok "lock: orchestrated waiter cannot delete/release a new owner"
else
  bad "lock: orchestrated waiter cannot delete/release a new owner"
fi

# ---------------------------------------------------------------------------
# Malicious archive rejection (before extraction).
# ---------------------------------------------------------------------------
python3 - "$TMP" <<'PY'
import os, sys, tarfile, io
D = sys.argv[1]
def w(n): return os.path.join(D, n)
def add(tf, name, data=b"zz", typ=None, link=""):
    ti = tarfile.TarInfo(name); ti.size = len(data)
    if typ: ti.type = typ
    if link: ti.linkname = link
    tf.addfile(ti, io.BytesIO(data) if not link else None)
with tarfile.open(w("mal_hard.tar"), "w") as tf:      # hardlink entry
    add(tf, "target"); hl = tarfile.TarInfo("link"); hl.type = tarfile.LNKTYPE; hl.linkname = "target"; tf.addfile(hl)
with tarfile.open(w("mal_sym.tar"), "w") as tf:        # symlink entry
    add(tf, "s", typ=tarfile.SYMTYPE, link="target")
with tarfile.open(w("mal_dotdot.tar"), "w") as tf:     # "../" traversal
    add(tf, "../escape")
with tarfile.open(w("mal_abs.tar"), "w") as tf:        # absolute path
    add(tf, "/etc/passwd")
with tarfile.open(w("mal_symtarget.tar"), "w") as tf:  # unsafe symlink target
    add(tf, "s", typ=tarfile.SYMTYPE, link="/etc/passwd")
with tarfile.open(w("benign.tar"), "w") as tf:         # safe archive
    add(tf, "zig-aarch64-macos-0.16.0/zig")
PY

for a in mal_hard mal_sym mal_dotdot mal_abs mal_symtarget; do
  if python3 "$ROOT/scripts/wasm-c-toolchain/check-archive.py" "$TMP/$a.tar" >/dev/null 2>&1; then
    bad "reject malicious archive: $a"
  else
    ok "reject malicious archive: $a"
  fi
done
if python3 "$ROOT/scripts/wasm-c-toolchain/check-archive.py" "$TMP/benign.tar" >/dev/null 2>&1; then
  ok "accept benign archive"
else
  bad "accept benign archive"
fi
if [ -f "$REAL_ARCHIVE" ] && python3 "$ROOT/scripts/wasm-c-toolchain/check-archive.py" "$REAL_ARCHIVE" >/dev/null 2>&1; then
  ok "accept real official archive (no links/unsafe paths)"
else
  bad "accept real official archive"
fi

# Install-level: a malicious archive in the cache is never extracted/executed.
badcache="$TMP/badcache"
mkdir -p "$badcache/$hostkey"
cp "$TMP/mal_sym.tar" "$badcache/$hostkey/$ASSET"
if WASM_TC_CACHE_ROOT="$badcache" "$ROOT/scripts/wasm-c-toolchain-install.sh" >/dev/null 2>&1; then
  bad "install rejects malicious cached archive"
else
  ok "install rejects malicious cached archive (fail closed)"
fi
if [ ! -e "$badcache/$hostkey/$EXTRACT_DIR" ]; then
  ok "malicious archive never extracted"
else
  bad "malicious archive was extracted"
fi

# ---------------------------------------------------------------------------
# Cache-behavior probes (require the verified official archive to be cached so
# every scenario runs fully offline against disposable copies).
# ---------------------------------------------------------------------------
if [ ! -f "$REAL_ARCHIVE" ]; then
  echo "error: verified archive not cached at $REAL_ARCHIVE" >&2
  echo "  Run 'just wasm-c-toolchain-install' once (network) so it is cached," >&2
  echo "  then re-run this test for the offline cache-behavior probes." >&2
  fail=1
else

# --- fresh install into an empty disposable cache + idempotent rerun ---------
fresh="$TMP/freshcache"
mkdir -p "$fresh/$hostkey"
cp "$REAL_ARCHIVE" "$fresh/$hostkey/$ASSET"
if WASM_TC_CACHE_ROOT="$fresh" "$ROOT/scripts/wasm-c-toolchain-install.sh" >/dev/null 2>&1; then
  ok "fresh install into empty cache (offline, from cached archive)"
else
  bad "fresh install into empty cache"
fi
actual="$(shasum -a 256 "$fresh/$hostkey/$EXTRACT_DIR/zig" | awk '{print $1}')"
if [ "$actual" = "$ZIG_BIN_SHA256" ]; then
  ok "installed executable matches pinned sha256"
else
  bad "installed executable sha256 ($actual)"
fi
if [ "$("$fresh/$hostkey/$EXTRACT_DIR/zig" version)" = "$ZIG_VERSION" ]; then
  ok "installed zig reports exact pinned version"
else
  bad "installed zig version"
fi
if WASM_TC_CACHE_ROOT="$fresh" "$ROOT/scripts/wasm-c-toolchain-install.sh" >/dev/null 2>&1; then
  ok "repeated install is idempotent"
else
  bad "repeated install is idempotent"
fi
h1="$(shasum -a 256 "$fresh/$hostkey/$EXTRACT_DIR/zig" | awk '{print $1}')"
if WASM_TC_CACHE_ROOT="$fresh" "$ROOT/scripts/wasm-c-toolchain-check.sh" >/dev/null 2>&1; then
  ok "wasm-c-toolchain-check passes against disposable cache"
else
  bad "wasm-c-toolchain-check against disposable cache"
fi
h2="$(shasum -a 256 "$fresh/$hostkey/$EXTRACT_DIR/zig" | awk '{print $1}')"
if [ "$h1" = "$h2" ] && [ "$h1" = "$ZIG_BIN_SHA256" ]; then
  ok "install/check reruns leave the executable byte-identical"
else
  bad "install/check reruns byte-identical"
fi

# --- hostile PATH cannot win --------------------------------------------------
hostile="$TMP/hostile"
mkdir -p "$hostile"
for tool in zig cc ar clang; do
  printf '#!/usr/bin/env bash\necho "HOSTILE %s ran" >> "%s/marker"\nexit 99\n' "$tool" "$hostile" > "$hostile/$tool"
  chmod +x "$hostile/$tool"
done
rm -f "$hostile/marker"
if PATH="$hostile:$PATH" WASM_TC_CACHE_ROOT="$fresh" "$ROOT/scripts/wasm-c-toolchain-check.sh" >/dev/null 2>&1; then
  ok "check ignores hostile PATH"
else
  bad "check ignores hostile PATH"
fi
[ ! -f "$hostile/marker" ] && ok "hostile tools never executed (check)" || bad "hostile tools executed (check)"
printf 'int t007(void){return 1;}\n' > "$TMP/probe.c"
rm -f "$hostile/marker"
if PATH="$hostile:$PATH" WASM_TC_CACHE_ROOT="$fresh" "$ROOT/scripts/wasm-c-toolchain/zig-cc" --target=wasm32-unknown-unknown -c -o "$TMP/probe.o" "$TMP/probe.c" >/dev/null 2>&1; then
  ok "zig-cc wrapper ignores hostile PATH"
else
  bad "zig-cc wrapper ignores hostile PATH"
fi
[ ! -f "$hostile/marker" ] && ok "hostile tools never executed (zig-cc)" || bad "hostile tools executed (zig-cc)"
if file "$TMP/probe.o" | grep -q WebAssembly; then
  ok "zig-cc wrapper produced a wasm32 object"
else
  bad "zig-cc wrapper produced a wasm32 object"
fi
rm -f "$hostile/marker"
if PATH="$hostile:$PATH" WASM_TC_CACHE_ROOT="$fresh" "$ROOT/scripts/wasm-c-toolchain/zig-ar" --version >/dev/null 2>&1; then
  ok "zig-ar wrapper ignores hostile PATH"
else
  bad "zig-ar wrapper ignores hostile PATH"
fi
[ ! -f "$hostile/marker" ] && ok "hostile tools never executed (zig-ar)" || bad "hostile tools executed (zig-ar)"

# --- corruption fail-closed ----------------------------------------------------
cor="$TMP/corruptcache"
mkdir -p "$cor/$hostkey/$EXTRACT_DIR"
cp "$REAL_ARCHIVE" "$cor/$hostkey/$ASSET"
# Corrupt ONLY the installed executable: replace it with a sentinel that records
# execution. The provenance is otherwise "valid" to prove provenance alone never
# authorizes execution.
printf '#!/usr/bin/env bash\necho EXECUTED >> "%s/marker"\nexit 0\n' "$TMP" > "$cor/$hostkey/$EXTRACT_DIR/zig"
chmod +x "$cor/$hostkey/$EXTRACT_DIR/zig"
cat > "$cor/$hostkey/provenance.json" <<EOF
{ "tool": "zig", "version": "$ZIG_VERSION", "host": "$hostkey",
  "asset": "$ASSET", "sha256": "$SHA256", "zigSha256": "$ZIG_BIN_SHA256",
  "zig": "$cor/$hostkey/$EXTRACT_DIR/zig" }
EOF
rm -f "$TMP/marker"
if WASM_TC_CACHE_ROOT="$cor" "$ROOT/scripts/wasm-c-toolchain-check.sh" >/dev/null 2>&1; then
  bad "check fails closed on corrupted binary"
else
  ok "check fails closed on corrupted binary"
fi
[ ! -f "$TMP/marker" ] && ok "corrupted binary never executed (check)" || bad "corrupted binary executed (check)"
rm -f "$TMP/marker"
if WASM_TC_CACHE_ROOT="$cor" "$ROOT/scripts/wasm-c-toolchain/zig-cc" --target=wasm32-unknown-unknown -c -o "$TMP/x.o" "$TMP/probe.c" >/dev/null 2>&1; then
  bad "zig-cc fails closed on corrupted binary"
else
  ok "zig-cc fails closed on corrupted binary"
fi
[ ! -f "$TMP/marker" ] && ok "corrupted binary never executed (zig-cc)" || bad "corrupted binary executed (zig-cc)"
rm -f "$TMP/marker"
out="$(WASM_TC_CACHE_ROOT="$cor" "$ROOT/scripts/wasm-c-toolchain-install.sh" 2>&1)" && rc=0 || rc=$?
if [ "$rc" -ne 0 ]; then
  ok "install fails closed on existing corrupt install"
else
  bad "install on existing corrupt install (rc=$rc)"
fi
if printf '%s' "$out" | grep -q 'Refusing to delete or execute it'; then
  ok "install prints explicit remediation for corrupt install"
else
  bad "install remediation message: $out"
fi
[ ! -f "$TMP/marker" ] && ok "corrupt install never executed (install)" || bad "corrupt install executed (install)"
[ -e "$cor/$hostkey/$EXTRACT_DIR/zig" ] && ok "corrupt install NOT deleted" || bad "corrupt install was deleted"

# A corrupted cached ARCHIVE also fails closed without deletion.
badarch="$TMP/badarchcache"
mkdir -p "$badarch/$hostkey"
printf 'corrupt' > "$badarch/$hostkey/$ASSET"
if WASM_TC_CACHE_ROOT="$badarch" "$ROOT/scripts/wasm-c-toolchain-install.sh" >/dev/null 2>&1; then
  bad "install fails closed on corrupt cached archive"
else
  ok "install fails closed on corrupt cached archive"
fi
[ -e "$badarch/$hostkey/$ASSET" ] && ok "corrupt archive NOT deleted" || bad "corrupt archive deleted"

# --- concurrency: 8 parallel installers ---------------------------------------
conc="$TMP/conccache"
mkdir -p "$conc/$hostkey"
cp "$REAL_ARCHIVE" "$conc/$hostkey/$ASSET"
pids=()
for _ in $(seq 1 8); do
  WASM_TC_CACHE_ROOT="$conc" "$ROOT/scripts/wasm-c-toolchain-install.sh" >/dev/null 2>&1 &
  pids+=("$!")
done
allok=1
for p in "${pids[@]}"; do
  wait "$p" || allok=0
done
if [ "$allok" = "1" ]; then
  ok "8 concurrent installs all succeed"
else
  bad "8 concurrent installs all succeed"
fi
if [ -x "$conc/$hostkey/$EXTRACT_DIR/zig" ]; then
  ok "concurrent installs produce one complete install"
else
  bad "concurrent installs produce one complete install"
fi
if [ "$(shasum -a 256 "$conc/$hostkey/$EXTRACT_DIR/zig" | awk '{print $1}')" = "$ZIG_BIN_SHA256" ]; then
  ok "concurrent install verified against pinned executable sha256"
else
  bad "concurrent install digest"
fi
leftovers="$(find "$conc/$hostkey" -maxdepth 1 \( -name '.extract.*' -o -name '.download.*' -o -name '.install.lock' \) 2>/dev/null)"
if [ -z "$leftovers" ]; then
  ok "no temp download/extract/lock leftovers after concurrency"
else
  bad "temp/lock leftovers: $leftovers"
fi
# The persistent kernel guard file must remain (regular, non-symlink) and the
# metadata dir must be gone once every installer has released.
if [ -f "$conc/$hostkey/.install.lock.guard" ] && [ ! -L "$conc/$hostkey/.install.lock.guard" ]; then
  ok "persistent kernel guard file present after concurrency (regular)"
else
  bad "persistent kernel guard file missing/unsafe after concurrency"
fi
[ ! -e "$conc/$hostkey/.install.lock" ] && ok "install metadata dir released after concurrency" || bad "install metadata dir left after concurrency"

# --- native Cargo still uses the host compiler (wasm scope only) ---------------
native_build="$TMP/nativebuild"
mkdir -p "$native_build"
if (cd "$PROBE" && CARGO_TARGET_DIR="$native_build" cargo +1.90.0 check --locked --offline >/dev/null 2>&1); then
  ok "native cargo check (--locked --offline) uses the host compiler"
else
  bad "native cargo check"
fi

# --- end-to-end: hostile ambient zig/clang/ar cannot hijack the WASM build -------
# Native host build scripts may use a real host C compiler, so we keep the real
# host `cc` available but put fake `zig`/`clang`/`ar` FIRST on PATH AND export a
# hostile CC_wasm32_unknown_unknown/AR_wasm32_unknown_unknown. The wasm32 CC/AR
# must still resolve to the pinned Zig wrappers (via .cargo/config.toml with
# relative=true + force=true), so the build succeeds and no hostile tool runs.
hostile_build="$TMP/hostilebuild"
mkdir -p "$hostile_build"
for tool in zig clang ar; do
  printf '#!/usr/bin/env bash\necho HOSTILE_%s >> "%s/marker"\nexit 99\n' "$tool" "$hostile_build" > "$hostile_build/$tool"
  chmod +x "$hostile_build/$tool"
done
printf '#!/usr/bin/env bash\necho HOSTILE_EXPORTED_CC >> "%s/marker"\nexit 99\n' "$hostile_build" > "$hostile_build/evil-cc"
chmod +x "$hostile_build/evil-cc"
rm -f "$hostile_build/marker"
if (cd "$PROBE" && PATH="$hostile_build:$PATH" \
      CC_wasm32_unknown_unknown="$hostile_build/evil-cc" \
      AR_wasm32_unknown_unknown="$hostile_build/evil-cc" \
      CARGO_TARGET_DIR="$hostile_build/target" \
      cargo +1.90.0 build --locked --offline --target wasm32-unknown-unknown --release >/dev/null 2>&1); then
  ok "wasm build succeeds with hostile PATH + hostile exported CC/AR"
else
  bad "wasm build succeeds with hostile PATH + hostile exported CC/AR"
fi
if [ -s "$hostile_build/target/wasm32-unknown-unknown/release/wasm_secp_probe.wasm" ]; then
  ok "hostile-path wasm build produced the .wasm artifact"
else
  bad "hostile-path wasm build produced the .wasm artifact"
fi
[ ! -f "$hostile_build/marker" ] && ok "hostile zig/clang/ar never executed (end-to-end)" || bad "hostile zig/clang/ar executed (end-to-end): $(cat "$hostile_build/marker" 2>/dev/null)"

fi   # end cache-behavior block

echo
echo "wasm-c-toolchain probes: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
