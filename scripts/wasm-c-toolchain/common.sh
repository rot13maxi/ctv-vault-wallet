#!/usr/bin/env bash
# Shared pin / layout / verification for the project-local WASM C toolchain
# (Zig). Sourced by the install, check, cc/ar wrapper, and test scripts.
#
# Every consumer resolves the repository root from this file's own location so
# it works from any cwd (cargo/cc-rs invoke the wrappers with the build-script's
# working directory, not the repo root).
#
# Security contract:
#   * The pinned executable's SHA-256 is verified by HASHING THE ACTUAL BYTES
#     before the compiler is ever executed. Provenance metadata alone never
#     authorizes execution; `require_verified_zig` always re-hashes the binary.
#   * Wrappers exec ONLY the verified project-local binary - never an ambient
#     `zig`, `cc`, `clang`, or `ar` from PATH.
#   * Anything without an equivalent verified pin fails closed.
set -euo pipefail

COMMON_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$COMMON_DIR/../.." && pwd)"

# ---------------------------------------------------------------------------
# Pinned stable Zig release (official ziglang.org download).
#
# Zig 0.16.0 is the current stable release (2026-04-13). Its `zig cc`/`zig ar`
# implement a clang-compatible driver and archiver that can emit
# wasm32-freestanding C objects, which is exactly what the `cc` crate needs for
# rust-bitcoin's bundled secp256k1 C library. Apple clang cannot target wasm32.
#
#   version                 : 0.16.0
#   Supported hosts:
#   aarch64-apple-darwin (Darwin-arm64)
#     url  : https://ziglang.org/download/0.16.0/zig-aarch64-macos-0.16.0.tar.xz
#     archive sha256 : b23d70deaa879b5c2d486ed3316f7eaa53e84acf6fc9cc747de152450d401489
#     extracted zig sha256 : e6cd688d25664983833aae272f501d4bceeae304875b8f1741209d15fd13a4ec
#   x86_64-linux (Linux-x86_64)
#     url  : https://ziglang.org/download/0.16.0/zig-x86_64-linux-0.16.0.tar.xz
#     archive sha256 : 70e49664a74374b48b51e6f3fdfbf437f6395d42509050588bd49abe52ba3d00
#     extracted zig sha256 : 2317bbb91798556d9d0f38aabdac23db83f0979b25f767259ae474546724087c
#
# The ARCHIVE digest is the official shasum published in
# ziglang.org/download/index.json. The EXECUTABLE digest is the SHA-256 of the
# `zig` executable file (Mach-O on Darwin, ELF on Linux) extracted from that
# exact official archive on the matching host; that executable is what we
# actually run, so it is what must be verified before execution (provenance
# alone is never enough).
# ---------------------------------------------------------------------------
ZIG_VERSION="0.16.0"
ZIG_BASE_URL="https://ziglang.org/download/${ZIG_VERSION}"

# Cache/datadir root (gitignored via `.local/`). Overridable for deterministic
# tests that exercise install/check/wrappers against a disposable cache.
CACHE_ROOT="${WASM_TC_CACHE_ROOT:-$ROOT/.local/cache/wasm-c-toolchain}"

# Host isolation: redirect Zig's global/local caches into the repository-local
# cache. The `just` prelude (scripts/just-env.sh) already sets these for every
# recipe, but the wasm-c-toolchain consumers (scripts/build-wasm.sh and the
# zig-cc/zig-ar wrappers, and the Task 007 scripts) are also documented as
# runnable directly. Setting the same repo-local defaults here means a DIRECT
# invocation can never write Zig's cache to the host's `~/.cache/zig` (or the
# host's per-project local cache) -- preserving "zero host writes" even outside
# the prelude. An existing override (e.g. the prelude's) is preserved.
export ZIG_GLOBAL_CACHE_DIR="${ZIG_GLOBAL_CACHE_DIR:-$ROOT/.local/toolchains/zig-global-cache}"
export ZIG_LOCAL_CACHE_DIR="${ZIG_LOCAL_CACHE_DIR:-$ROOT/.local/toolchains/zig-local-cache}"

os="$(uname -s)"
arch="$(uname -m)"
hostkey="${os}-${arch}"

# Map the current host to the official Zig host triple + artifact + the exact
# SHA-256 of the EXTRACTED EXECUTABLE. Only hosts with a verified executable
# pin are supported; anything else FAILS CLOSED rather than downloading the
# wrong archive or running an unverified compiler.
case "$hostkey" in
  Darwin-arm64)
    ZIG_HOST="aarch64-macos"
    ASSET="zig-aarch64-macos-${ZIG_VERSION}.tar.xz"
    SHA256="b23d70deaa879b5c2d486ed3316f7eaa53e84acf6fc9cc747de152450d401489"
    ZIG_BIN_SHA256="e6cd688d25664983833aae272f501d4bceeae304875b8f1741209d15fd13a4ec"
    ;;
  Linux-x86_64)
    ZIG_HOST="x86_64-linux"
    ASSET="zig-x86_64-linux-${ZIG_VERSION}.tar.xz"
    SHA256="70e49664a74374b48b51e6f3fdfbf437f6395d42509050588bd49abe52ba3d00"
    ZIG_BIN_SHA256="2317bbb91798556d9d0f38aabdac23db83f0979b25f767259ae474546724087c"
    ;;
  *)
    echo "error: unsupported host '${hostkey}' for the pinned WASM C toolchain." >&2
    echo "  Only Darwin-arm64 (aarch64-apple-darwin) and Linux-x86_64 (x86_64-linux)" >&2
    echo "  have verified executable pins." >&2
    echo "  (Zig 0.16.0 also publishes other host triples, but no equivalent" >&2
    echo "  verified executable digest is pinned here, so this host fails closed.)" >&2
    exit 2
    ;;
esac

# The official release tarball extracts to a top-level directory named after the
# host triple (e.g. `zig-aarch64-macos-0.16.0`).
EXTRACT_DIR="zig-${ZIG_HOST}-${ZIG_VERSION}"

platform_dir="$CACHE_ROOT/$hostkey"
ARCHIVE_PATH="$platform_dir/$ASSET"
ZIG_BIN="$platform_dir/$EXTRACT_DIR/zig"
PROVENANCE="$platform_dir/provenance.json"
URL="${ZIG_BASE_URL}/${ASSET}"

# The C target we ask zig cc to produce for the Rust `wasm32-unknown-unknown`
# triple. Zig spells this `wasm32-freestanding` (it rejects the LLVM spelling
# `wasm32-unknown-unknown`); the wrappers translate it.
WASM_TARGET="wasm32-freestanding"

# fail with a message and nonzero status.
fail() {
  echo "error: $*" >&2
  exit 1
}

# True iff the installed executable's ACTUAL BYTES hash to the pinned digest.
binary_ok() {
  [ -x "$ZIG_BIN" ] || return 1
  local actual
  actual="$(shasum -a 256 "$ZIG_BIN" 2>/dev/null | awk '{print $1}')"
  [ -n "$actual" ] && [ "$actual" = "$ZIG_BIN_SHA256" ]
}

# True iff the whole install (executable hash + provenance) is verified. Used
# to short-circuit a repeated install. HASHES THE ACTUAL EXECUTABLE, so a
# corrupted binary never counts as installed and is never executed.
installed_ok() {
  binary_ok \
    && [ -f "$PROVENANCE" ] \
    && grep -q "\"version\": \"${ZIG_VERSION}\"" "$PROVENANCE" \
    && grep -q "\"sha256\": \"${SHA256}\"" "$PROVENANCE"
}

# Require a verified project-local install. Fail closed: never execute an
# unverified or wrong compiler. The provenance/archive digests are recorded
# only after a full verification, but they NEVER authorize execution by
# themselves: we always re-hash the actual executable bytes before returning.
# Callers (check, cc/ar wrappers) run `zig version` / exec the compiler only
# AFTER this function has returned, so an unverified binary is never executed.
require_verified_zig() {
  if [ ! -f "$PROVENANCE" ]; then
    fail "project-local Zig ${ZIG_VERSION} is not installed (no provenance). Run 'just wasm-c-toolchain-install' first."
  fi
  if ! grep -q "\"version\": \"${ZIG_VERSION}\"" "$PROVENANCE" \
     || ! grep -q "\"sha256\": \"${SHA256}\"" "$PROVENANCE"; then
    fail "project-local Zig provenance does not match the pinned version/digest; refusing to run an unverified compiler (run 'just wasm-c-toolchain-install' to re-verify)."
  fi
  if ! binary_ok; then
    fail "project-local Zig executable at '$ZIG_BIN' failed SHA-256 verification (expected $ZIG_BIN_SHA256). Refusing to execute it. Run 'just wasm-c-toolchain-install' to repair (it fails closed and prints remediation steps)."
  fi
}

# Reject unsafe archive content BEFORE extraction: every symlink/hardlink entry,
# every unsafe lexical path, and every unsafe link target. The official pinned
# archive contains no links at all. Uses Python's tarfile so hardlink typeflags
# are read from the raw tar header (bsdtar's `-t` listing hides them).
reject_unsafe_archive() {
  local archive="$1"
  if ! python3 "$COMMON_DIR/check-archive.py" "$archive"; then
    fail "archive '$archive' failed the pre-extraction safety check (see above); refusing to extract it."
  fi
}

# ---------------------------------------------------------------------------
# Install lock — race-free, bounded KERNEL ADVISORY lock on a PERSISTENT
# regular guard file `.install.lock.guard` (absolute-path facility per host;
# there is NO racy mkdir fallback):
#
#     exec 9>"$GUARD"                 # open/create the guard file on fd 9
#     "$LOCKF" "${LOCK_ARGS[@]}" ...  # acquire the exclusive lock (bounded)
#     ... critical section ...         # fd 9 stays open for the WHOLE section
#     exec 9>&-                        # close fd 9 -> kernel drops the lock
#
# Kernel ownership is the serialization source and is released automatically if
# the holder crashes. The guard file is NEVER deleted (advisory locks are on
# the open file description / inode, not the file's existence).
#
# Per-host advisory-lock tool (absolute path, so a hostile PATH can never
# shadow it):
#   * Darwin-arm64  -> BSD lockf via /usr/bin/lockf in FD mode: `lockf -s -t N 9`
#     (bounded via -t seconds; lock held for as long as fd 9 stays open).
#   * Linux-x86_64  -> util-linux flock via /usr/bin/flock: `flock -x -w N 9`
#     (bounded via -w seconds; exclusive lock on the open file description).
# Both are kernel advisory locks, both are BOUNDED (never hang indefinitely),
# and both are auto-released by the kernel on process death.
#
# The legacy `.install.lock` METADATA DIRECTORY is retained ONLY for ownership
# diagnostics, old-cache compatibility, and release-only-own bookkeeping. It is
# NOT used for mutual exclusion, and it is NEVER removed except while holding
# the kernel guard (so stale cleanup and metadata initialization below are
# serialized). Waiting is BOUNDED: acquire_lock fails loudly instead of hanging.
#
# Fail closed: if the advisory-lock tool is unavailable, or the guard path is a
# symlink or non-regular file, acquire_lock refuses to proceed — it never falls
# back to the racy mkdir algorithm.
# ---------------------------------------------------------------------------
# Overridable knobs (used by the deterministic lock tests).
LOCK_TIMEOUT="${WASM_TC_LOCK_TIMEOUT:-300}"   # never wait longer than this

# OS-specific kernel advisory-lock tool + flags. WASM_TC_LOCKF overrides the
# tool path (absolute) for the deterministic fail-closed tests.
case "$hostkey" in
  Darwin-arm64)
    # macOS BSD lockf in FD mode: `lockf -s -t N 9`. The `-s -t`/FD-mode
    # invocation is the pre-existing, previously validated form; it is
    # preserved byte-for-byte so macOS behavior is unchanged.
    DEFAULT_LOCKF="/usr/bin/lockf"
    LOCK_ARGS=(-s -t)
    ;;
  Linux-x86_64)
    # util-linux flock on an open fd: `flock -x -w N 9` (exclusive, bounded).
    DEFAULT_LOCKF="/usr/bin/flock"
    LOCK_ARGS=(-x -w)
    ;;
esac
LOCKF="${WASM_TC_LOCKF:-$DEFAULT_LOCKF}"

GUARD="$platform_dir/.install.lock.guard"
GUARD_FD=9
LOCK="$platform_dir/.install.lock"
lock_held=0
LOCK_TOKEN=""

# Acquire the kernel guard with bounded waiting. Returns 0 when owned, or fails
# closed. After returning, fd $GUARD_FD is open and holds the exclusive kernel
# lock for the whole critical section; release_lock() closes it.
acquire_lock() {
  # Fail closed if the advisory-lock facility is unavailable. There is NO
  # fallback to the racy mkdir algorithm.
  if [ ! -x "$LOCKF" ]; then
    fail "kernel advisory-lock tool '$LOCKF' is unavailable; refusing to run the racy mkdir fallback. (Supported hosts: Darwin-arm64, Linux-x86_64.)"
  fi
  mkdir -p "$platform_dir"
  # Fail closed if the guard path is a symlink or non-regular file.
  if [ -L "$GUARD" ] || { [ -e "$GUARD" ] && [ ! -f "$GUARD" ]; }; then
    fail "install guard file '$GUARD' is a symlink or non-regular file; refusing to lock an unsafe path. Move it aside and re-run."
  fi
  # Open/create the guard on the fixed fd (literal 9, as in the lockf FD-mode
  # contract `exec 9>"$GUARD"`; bash 3.2 only parses literal fd numbers here)
  # and re-verify it is a regular, non-symlink file AFTER opening (so a path
  # swapped during open cannot lock an unsafe inode).
  if ! exec 9>"$GUARD"; then
    fail "cannot open install guard file '$GUARD' for locking."
  fi
  if [ -L "$GUARD" ] || [ ! -f "$GUARD" ]; then
    exec 9>&-
    fail "install guard file '$GUARD' is not a regular file after opening; refusing to lock an unsafe path."
  fi
  # Bounded kernel acquisition. On timeout the tool exits nonzero (lockf
  # EX_TEMPFAIL; flock returns 1), never hangs.
  if ! "$LOCKF" "${LOCK_ARGS[@]}" "$LOCK_TIMEOUT" "$GUARD_FD"; then
    exec 9>&-
    fail "timed out after ${LOCK_TIMEOUT}s waiting for the install lock (guard '$GUARD' is held by another installer). Refusing to proceed."
  fi
  lock_held=1
  # We now own the kernel guard: no other new-protocol owner can be inside the
  # critical section, so the stale cleanup and metadata initialization below are
  # serialized and safe. Remove any leftover/old-cache `.install.lock` metadata
  # directory (crashed holder, pidless, dead PID, PID reuse, or a legacy mkdir
  # lock) and re-init it with our ownership diagnostics.
  if [ -L "$LOCK" ]; then
    rm -f -- "$LOCK" 2>/dev/null || true
  else
    rm -rf -- "$LOCK" 2>/dev/null || true
  fi
  local start
  start="$(date +%s)"
  LOCK_TOKEN="$$-${start}-${RANDOM}"
  if ! mkdir "$LOCK" 2>/dev/null; then
    exec 9>&-
    lock_held=0
    fail "cannot create install metadata dir '$LOCK' even while holding the kernel guard."
  fi
  printf '%s\n' "$$" > "$LOCK/pid"
  printf '%s\n' "$LOCK_TOKEN" > "$LOCK/token"
  printf '%s\n' "$start" > "$LOCK/start"
  printf '%s\n' "$(ps -o lstart= -p $$ 2>/dev/null | sed 's/[[:space:]]*$//')" > "$LOCK/cstart"
}

# Release the lock: remove the metadata dir ONLY if this process still owns it
# (release-only-own), and only while still holding the kernel guard; then close
# fd $GUARD_FD, which makes the kernel drop the advisory lock. Never removes a
# metadata dir another process owns, and never removes metadata outside the
# held guard.
release_lock() {
  if [ "$lock_held" = "1" ]; then
    if [ -f "$LOCK/token" ] && [ "$(cat "$LOCK/token" 2>/dev/null || true)" = "$LOCK_TOKEN" ]; then
      if [ -L "$LOCK" ]; then
        rm -f -- "$LOCK" 2>/dev/null || true
      else
        rm -rf -- "$LOCK" 2>/dev/null || true
      fi
    else
      echo "warning: install metadata at '$LOCK' is no longer owned by this process; leaving it in place." >&2
    fi
    lock_held=0
  fi
  exec 9>&-
}
