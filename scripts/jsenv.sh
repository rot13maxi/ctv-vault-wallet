#!/usr/bin/env bash
# Repository-local pinned JavaScript toolchain (Node.js + pnpm).
#
# Sourced by the Justfile shell prelude (and by check-node-pnpm.sh) so that the
# documented `just setup` / `just check` commands run against EXACTLY the
# pinned Node.js 24.15.0 and pnpm 11.2.1 installed only under the gitignored
# cache `.local/toolchains/**`, never against whatever ambient Node/pnpm merely
# happens to be on the host PATH.
#
# Pins (verified official downloads):
#   * Node.js 24.15.0
#       Linux-x86_64 : https://nodejs.org/dist/v24.15.0/node-v24.15.0-linux-x64.tar.xz
#                      sha256 472655581fb851559730c48763e0c9d3bc25975c59d518003fc0849d3e4ba0f6
#       Darwin-arm64 : https://nodejs.org/dist/v24.15.0/node-v24.15.0-darwin-arm64.tar.gz
#                      sha256 372331b969779ab5d15b949884fc6eaf88d5afe87bde8ba881d6400b9100ffc4
#     (archive digests are the official nodejs.org SHASUMS256.txt values)
#   * pnpm 11.2.1 (official standalone binary from the pnpm GitHub release)
#       Linux-x86_64 : https://github.com/pnpm/pnpm/releases/download/v11.2.1/pnpm-linux-x64.tar.gz
#                      sha256 f8c3f57c8b317c16f18a1c1c82e3413ee34f1cc1a20ca53e428093b65bd42d40
#       Darwin-arm64 : https://github.com/pnpm/pnpm/releases/download/v11.2.1/pnpm-darwin-arm64.tar.gz
#                      sha256 938066ba56e379d0555d2fe73c6499b970b0ce9e2b5736f250fa6f53c8b3162c
#     (archive digests computed at pin time from the official release assets;
#      the extracted binary is verified and its `pnpm --version` re-checked)
#
# Contract:
#   * Resolves the repository root from this file's own path; works from any cwd.
#   * Downloads to a temp file, verifies SHA-256 BEFORE extraction, and publishes
#     each install atomically (rename only when the destination is absent ->
#     immutable versioned installs; no delete-then-move window).
#   * The install critical section is serialized by a race-free, bounded KERNEL
#     ADVISORY lock on a persistent regular guard file (per-host absolute-path
#     facility: macOS /usr/bin/lockf or Linux /usr/bin/flock). No racy mkdir
#     fallback; kernel auto-release on crash; bounded timeout.
#   * Idempotent: a fully installed/verified toolchain short-circuits and just
#     re-checks the exact version of the installed binaries before use.
#   * Fails closed on unsupported hosts and never executes an unverified binary.
#   * Only touches `.local/toolchains/**` (gitignored). No host-global install,
#     upgrade, removal, or reconfiguration; no unpinned PATH tool is used.
#
# Usage: source scripts/jsenv.sh   (exports PATH with the pinned node/pnpm first)
set -euo pipefail

JSE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$JSE_DIR/.." && pwd)"

# Cache/datadir root (gitignored via `.local/`). Overridable for deterministic
# tests that exercise install/verify against a disposable cache.
CACHE_ROOT="${CTV_JS_CACHE_ROOT:-$ROOT/.local/toolchains}"

NODE_VERSION="24.15.0"
PNPM_VERSION="11.2.1"
NODE_BASE_URL="https://nodejs.org/dist/v${NODE_VERSION}"
PNPM_BASE_URL="https://github.com/pnpm/pnpm/releases/download/v${PNPM_VERSION}"

os="$(uname -s)"
arch="$(uname -m)"
hostkey="${os}-${arch}"

# Per-host pins: official asset, archive SHA-256, extraction dir name.
# Only hosts with verified pins are supported; anything else FAILS CLOSED.
case "$hostkey" in
  Linux-x86_64)
    NODE_PLATFORM="linux-x64"
    NODE_ASSET="node-v${NODE_VERSION}-linux-x64.tar.xz"
    NODE_SHA256="472655581fb851559730c48763e0c9d3bc25975c59d518003fc0849d3e4ba0f6"
    NODE_EXTRACT="node-v${NODE_VERSION}-linux-x64"
    PNPM_ASSET="pnpm-linux-x64.tar.gz"
    PNPM_SHA256="f8c3f57c8b317c16f18a1c1c82e3413ee34f1cc1a20ca53e428093b65bd42d40"
    PNPM_EXTRACT="pnpm-${PNPM_VERSION}-linux-x64"
    ;;
  Darwin-arm64)
    NODE_PLATFORM="darwin-arm64"
    NODE_ASSET="node-v${NODE_VERSION}-darwin-arm64.tar.gz"
    NODE_SHA256="372331b969779ab5d15b949884fc6eaf88d5afe87bde8ba881d6400b9100ffc4"
    NODE_EXTRACT="node-v${NODE_VERSION}-darwin-arm64"
    PNPM_ASSET="pnpm-darwin-arm64.tar.gz"
    PNPM_SHA256="938066ba56e379d0555d2fe73c6499b970b0ce9e2b5736f250fa6f53c8b3162c"
    PNPM_EXTRACT="pnpm-${PNPM_VERSION}-darwin-arm64"
    ;;
  *)
    echo "error: unsupported host '${hostkey}' for the pinned JS toolchain." >&2
    echo "  Only Linux-x86_64 and Darwin-arm64 have verified Node/pnpm pins." >&2
    echo "  Other hosts fail closed (no unpinned fallback)." >&2
    return 2 2>/dev/null || exit 2
    ;;
esac

NODE_URL="${NODE_BASE_URL}/${NODE_ASSET}"
PNPM_URL="${PNPM_BASE_URL}/${PNPM_ASSET}"
NODE_DIR="$CACHE_ROOT/node/$NODE_EXTRACT"
NODE_BIN="$NODE_DIR/bin"
NODE_EXE="$NODE_BIN/node"
PNPM_DIR="$CACHE_ROOT/pnpm/$PNPM_EXTRACT"
PNPM_EXE="$PNPM_DIR/pnpm"

fail() { echo "error: $*" >&2; return 1; }

# ---------------------------------------------------------------------------
# Race-free, bounded KERNEL ADVISORY lock on a persistent regular guard file
# (same contract as the WASM C toolchain installer; per-host facility).
# ---------------------------------------------------------------------------
LOCK_TIMEOUT="${CTV_JS_LOCK_TIMEOUT:-300}"
case "$hostkey" in
  Darwin-arm64) DEFAULT_LOCKF="/usr/bin/lockf"; LOCK_ARGS=(-s -t) ;;
  Linux-x86_64) DEFAULT_LOCKF="/usr/bin/flock"; LOCK_ARGS=(-x -w) ;;
esac
LOCKF="${CTV_JS_LOCKF:-$DEFAULT_LOCKF}"
GUARD="$CACHE_ROOT/.jsenv.lock.guard"
GUARD_FD=9

acquire_lock() {
  if [ ! -x "$LOCKF" ]; then
    fail "kernel advisory-lock tool '$LOCKF' is unavailable; refusing to proceed without a race-free install lock."
    return 1
  fi
  mkdir -p "$CACHE_ROOT"
  if [ -L "$GUARD" ] || { [ -e "$GUARD" ] && [ ! -f "$GUARD" ]; }; then
    fail "install guard file '$GUARD' is a symlink or non-regular file; refusing to lock an unsafe path."
    return 1
  fi
  if ! exec 9>"$GUARD"; then
    fail "cannot open install guard file '$GUARD' for locking."
    return 1
  fi
  if [ -L "$GUARD" ] || [ ! -f "$GUARD" ]; then
    exec 9>&-
    fail "install guard file '$GUARD' is not a regular file after opening; refusing to lock an unsafe path."
    return 1
  fi
  if ! "$LOCKF" "${LOCK_ARGS[@]}" "$LOCK_TIMEOUT" "$GUARD_FD"; then
    exec 9>&-
    fail "timed out after ${LOCK_TIMEOUT}s waiting for the JS toolchain install lock."
    return 1
  fi
  return 0
}

release_lock() {
  exec 9>&- 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# Installers
# ---------------------------------------------------------------------------
installed_node() {
  [ -x "$NODE_EXE" ] || return 1
  [ "$("$NODE_EXE" --version 2>/dev/null)" = "v$NODE_VERSION" ]
}

installed_pnpm() {
  [ -x "$PNPM_EXE" ] || return 1
  [ "$("$PNPM_EXE" --version 2>/dev/null)" = "$PNPM_VERSION" ]
}

install_node() {
  mkdir -p "$CACHE_ROOT/node"
  local tmp x actual ver
  tmp="$(mktemp "$CACHE_ROOT/node/.download.XXXXXX")"
  if ! curl -fSL --retry 3 -o "$tmp" "$NODE_URL"; then
    rm -f "$tmp"; fail "failed to download Node.js from $NODE_URL"; return 1
  fi
  actual="$(shasum -a 256 "$tmp" | awk '{print $1}')"
  if [ "$actual" != "$NODE_SHA256" ]; then
    rm -f "$tmp"
    fail "Node.js archive SHA-256 mismatch (expected $NODE_SHA256, got $actual). Removed the download; re-run to retry."
    return 1
  fi
  x="$(mktemp -d "$CACHE_ROOT/node/.extract.XXXXXX")"
  if ! tar -xf "$tmp" -C "$x"; then
    rm -rf "$x"; rm -f "$tmp"; fail "failed to extract the Node.js archive."; return 1
  fi
  if [ ! -x "$x/$NODE_EXTRACT/bin/node" ]; then
    rm -rf "$x"; rm -f "$tmp"; fail "Node.js archive did not contain the expected node binary."; return 1
  fi
  ver="$("$x/$NODE_EXTRACT/bin/node" --version)"
  if [ "$ver" != "v$NODE_VERSION" ]; then
    rm -rf "$x"; rm -f "$tmp"; fail "extracted node reports '$ver', expected 'v$NODE_VERSION'."; return 1
  fi
  if [ -e "$NODE_DIR" ] || [ -L "$NODE_DIR" ]; then
    rm -rf "$x"; rm -f "$tmp"; fail "Node.js destination '$NODE_DIR' appeared while installing; refusing to overwrite it."; return 1
  fi
  mv "$x/$NODE_EXTRACT" "$NODE_DIR"
  rm -rf "$x"
  rm -f "$tmp"
  return 0
}

install_pnpm() {
  mkdir -p "$CACHE_ROOT/pnpm"
  local tmp x actual ver
  tmp="$(mktemp "$CACHE_ROOT/pnpm/.download.XXXXXX")"
  if ! curl -fSL --retry 3 -o "$tmp" "$PNPM_URL"; then
    rm -f "$tmp"; fail "failed to download pnpm from $PNPM_URL"; return 1
  fi
  actual="$(shasum -a 256 "$tmp" | awk '{print $1}')"
  if [ "$actual" != "$PNPM_SHA256" ]; then
    rm -f "$tmp"
    fail "pnpm archive SHA-256 mismatch (expected $PNPM_SHA256, got $actual). Removed the download; re-run to retry."
    return 1
  fi
  x="$(mktemp -d "$CACHE_ROOT/pnpm/.extract.XXXXXX")"
  if ! tar -xf "$tmp" -C "$x"; then
    rm -rf "$x"; rm -f "$tmp"; fail "failed to extract the pnpm archive."; return 1
  fi
  if [ ! -x "$x/pnpm" ]; then
    rm -rf "$x"; rm -f "$tmp"; fail "pnpm archive did not contain the expected pnpm binary."; return 1
  fi
  ver="$("$x/pnpm" --version)"
  if [ "$ver" != "$PNPM_VERSION" ]; then
    rm -rf "$x"; rm -f "$tmp"; fail "extracted pnpm reports '$ver', expected '$PNPM_VERSION'."; return 1
  fi
  if [ -e "$PNPM_DIR" ] || [ -L "$PNPM_DIR" ]; then
    rm -rf "$x"; rm -f "$tmp"; fail "pnpm destination '$PNPM_DIR' appeared while installing; refusing to overwrite it."; return 1
  fi
  mv "$x" "$PNPM_DIR"
  rm -f "$tmp"
  return 0
}

# Ensure both pinned tools are installed and verified, then export PATH so the
# calling shell uses them. Scoped `set -euo pipefail` inside a subshell so it
# does not leak into the sourcing shell; only PATH is exported here.
ensure_jsenv() {
  (
    set -euo pipefail
    if installed_node && installed_pnpm; then
      exit 0
    fi
    acquire_lock
    installed_node || install_node
    installed_pnpm || install_pnpm
    release_lock
    if ! installed_node || ! installed_pnpm; then
      echo "error: failed to provision the pinned JS toolchain." >&2
      exit 1
    fi
  ) || { echo "error: failed to provision the pinned JS toolchain." >&2; return 1; }
  export PATH="$NODE_BIN:$PNPM_DIR:$PATH"
  export CTV_NODE="$NODE_EXE"
  export CTV_PNPM="$PNPM_EXE"
  return 0
}

ensure_jsenv
