#!/usr/bin/env bash
# Install / verify the pinned project-local WASM C toolchain (Zig) under the
# gitignored cache `.local/cache/wasm-c-toolchain/<host>/`.
#
# Contract:
#   * Downloads to a temporary file, verifies the official archive SHA-256
#     BEFORE any extraction, and publishes the archive atomically (rename).
#   * Rejects every symlink/hardlink archive entry plus unsafe lexical paths
#     and link targets BEFORE extraction (scripts/wasm-c-toolchain/check-archive.py;
#     the official pinned archive contains no links).
#   * Extracts into a unique temp dir, hashes the EXTRACTED EXECUTABLE (must
#     equal the pinned executable digest) BEFORE it is ever executed, verifies
#     `zig version`, then publishes the toolchain dir with an atomic rename
#     ONLY when the destination is ABSENT. Versioned installs are IMMUTABLE:
#     there is no delete-then-move window.
#   * A pre-existing destination that fails integrity FAILS CLOSED: it is
#     neither deleted nor executed, and explicit remediation is printed.
#   * The critical section is guarded by a race-free, bounded KERNEL ADVISORY
#     lock on a persistent regular guard file (`.install.lock.guard`) using the
#     per-host absolute-path facility: macOS /usr/bin/lockf (FD mode) or Linux
#     /usr/bin/flock. Kernel ownership serializes installers, survives crashes
#     (auto-released), and has bounded timeouts. The legacy `.install.lock`
#     METADATA directory is diagnostics/ownership only and is never removed
#     outside the held kernel guard.
#   * Idempotent: a fully verified install short-circuits.
#
# Usage:
#   wasm-c-toolchain-install.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=wasm-c-toolchain/common.sh
source "$ROOT/scripts/wasm-c-toolchain/common.sh"

DEST="$platform_dir/$EXTRACT_DIR"
tmp_archive=""
extract_tmp=""

# Single cleanup trap: remove temp download/extract dirs and release the lock
# only if this process still owns it. Runs on normal exit and on any error.
cleanup() {
  if [ -n "$tmp_archive" ] && [ -f "$tmp_archive" ]; then rm -f "$tmp_archive"; fi
  if [ -n "$extract_tmp" ] && [ -d "$extract_tmp" ]; then rm -rf "$extract_tmp"; fi
  release_lock
}
trap cleanup EXIT

# A pre-existing destination that does not fully verify FAILS CLOSED: never
# delete or execute it; tell the user exactly how to remediate.
# (`-e` misses a broken symlink, so also test `-L` to never overwrite anything.)
dest_present() { [ -e "$DEST" ] || [ -L "$DEST" ]; }
fail_closed_existing_dest() {
  echo "error: an existing install at '$DEST' fails verification." >&2
  echo "  Refusing to delete or execute it. To repair:" >&2
  echo "    1. Move the bad install aside (keep it for forensics):" >&2
  echo "         mv '$DEST' '${DEST}.corrupt.$(date +%s)'" >&2
  echo "    2. Re-run 'just wasm-c-toolchain-install' to install a verified copy." >&2
  exit 1
}

# A pre-existing archive that does not verify also FAILS CLOSED (never delete).
fail_closed_existing_archive() {
  echo "error: cached archive '$ARCHIVE_PATH' fails SHA-256 verification (expected $SHA256, got $1)." >&2
  echo "  Refusing to delete or use it. To repair:" >&2
  echo "    mv '$ARCHIVE_PATH' '${ARCHIVE_PATH}.corrupt.$(date +%s)'" >&2
  echo "  then re-run 'just wasm-c-toolchain-install'." >&2
  exit 1
}

# A verified install already present means we are done.
if installed_ok; then
  echo "wasm-c-toolchain: already installed at $ZIG_BIN (executable digest verified)"
  exit 0
fi
if dest_present; then
  fail_closed_existing_dest
fi

mkdir -p "$platform_dir"

# An existing corrupt cached archive fails closed (never delete).
if [ -e "$ARCHIVE_PATH" ]; then
  actual="$(shasum -a 256 "$ARCHIVE_PATH" 2>/dev/null | awk '{print $1}')"
  if [ "$actual" != "$SHA256" ]; then
    fail_closed_existing_archive "$actual"
  fi
fi

echo "wasm-c-toolchain: host=$hostkey zig=$ZIG_HOST asset=$ASSET"

# ---- Download (temp file -> SHA-256 -> atomic publish) ----------------------
# Downloading happens OUTSIDE the lock: each process downloads its own temp file
# in parallel; only publish+extract serialize under the lock.
downloaded=0
if [ ! -f "$ARCHIVE_PATH" ]; then
  tmp_archive="$(mktemp "$platform_dir/.download.XXXXXX")"
  echo "wasm-c-toolchain: downloading $URL"
  curl -fSL --retry 3 -o "$tmp_archive" "$URL"
  actual="$(shasum -a 256 "$tmp_archive" | awk '{print $1}')"
  if [ "$actual" != "$SHA256" ]; then
    fail "SHA-256 mismatch for $ASSET (expected $SHA256, got $actual). Removed the download; re-run to retry."
  fi
  downloaded=1
fi

acquire_lock

# Another installer may have finished while we were downloading; re-check.
if installed_ok; then
  echo "wasm-c-toolchain: already installed at $ZIG_BIN (executable digest verified)"
  exit 0
fi
if dest_present; then
  fail_closed_existing_dest
fi

# Publish the verified archive atomically (if we downloaded it); otherwise the
# cached archive was already verified above (under no concurrent publisher, the
# only writer holds this lock).
if [ "$downloaded" = "1" ]; then
  mv "$tmp_archive" "$ARCHIVE_PATH"
  tmp_archive=""
fi

# ---- Reject links / unsafe paths BEFORE extraction --------------------------
reject_unsafe_archive "$ARCHIVE_PATH"

# ---- Extract into a unique temp dir, verify, then publish atomically --------
extract_tmp="$(mktemp -d "$platform_dir/.extract.XXXXXX")"
# `tar -xf` (no -z) lets tar auto-detect the compression: the official archive
# is xz. GNU tar (Linux) forces gzip with -z and would fail on a .tar.xz;
# macOS bsdtar auto-detects either way. Auto-detection is portable to both.
tar -xf "$ARCHIVE_PATH" -C "$extract_tmp"

extracted_bin="$extract_tmp/$EXTRACT_DIR/zig"
if [ ! -x "$extracted_bin" ]; then
  fail "archive did not contain the expected zig binary at $EXTRACT_DIR/zig"
fi

# The extracted executable must hash to the pinned digest BEFORE it is ever
# executed (provenance/archive digest alone never authorizes execution).
actual_bin="$(shasum -a 256 "$extracted_bin" | awk '{print $1}')"
if [ "$actual_bin" != "$ZIG_BIN_SHA256" ]; then
  fail "extracted zig executable SHA-256 mismatch (expected $ZIG_BIN_SHA256, got $actual_bin). Refusing to publish or execute it."
fi

# Only now that the executable hash matches may we execute it to check the
# exact version.
ver="$("$extracted_bin" version)"
if [ "$ver" != "$ZIG_VERSION" ]; then
  fail "installed zig reports version '$ver', expected '$ZIG_VERSION'. Refusing to publish an unverified compiler."
fi

# Publish with an atomic rename ONLY when the destination is absent (immutable
# versioned install; no delete-then-move replacement gap). We hold the lock, so
# no other installer is publishing here.
if dest_present; then
  fail "destination '$DEST' appeared while installing; refusing to overwrite it."
fi
mv "$extract_tmp/$EXTRACT_DIR" "$DEST"
rm -rf "$extract_tmp"   # remove the now-empty container dir
extract_tmp=""

# ---- Write provenance (only after every verification above) -----------------
cat > "$PROVENANCE" <<EOF
{
  "tool": "zig",
  "version": "$ZIG_VERSION",
  "host": "$hostkey",
  "hostTarget": "$ZIG_HOST",
  "asset": "$ASSET",
  "url": "$URL",
  "sha256": "$SHA256",
  "zigSha256": "$ZIG_BIN_SHA256",
  "verifiedAt": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "zig": "$ZIG_BIN"
}
EOF

echo "wasm-c-toolchain: installed Zig $ZIG_VERSION at $ZIG_BIN"
echo "wasm-c-toolchain: archive sha256=$SHA256"
echo "wasm-c-toolchain: executable sha256=$ZIG_BIN_SHA256"
echo "wasm-c-toolchain: provenance written to $PROVENANCE"
