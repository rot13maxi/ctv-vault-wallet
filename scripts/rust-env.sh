#!/usr/bin/env bash
# Repository-local pinned Rust toolchain (rustup/cargo/rustc 1.90.0) and
# wasm-bindgen CLI 0.2.127.
#
# Sourced by scripts/just-env.sh (the Justfile prelude) so that every documented
# `just setup` / `just check` recipe line runs against EXACTLY the project-local
# Rust toolchain installed ONLY under the gitignored cache
# `.local/toolchains/**`, never against whatever ambient rustup/cargo/rustc or
# wasm-bindgen merely happens to be on the host PATH.
#
# Host isolation contract:
#   * RUSTUP_HOME and CARGO_HOME are rooted under `.local/toolchains/**`
#     (gitignored), so rustup state, the installed toolchain, and the Cargo
#     registry/git/build-install caches all live INSIDE the worktree.
#   * rustup-init is downloaded from the official static.rust-lang.org archive
#     (exact version 1.29.0), verified by SHA-256 BEFORE execution, and run
#     with --no-modify-path (we never touch shell profiles / dotfiles).
#   * The exact pinned toolchain 1.90.0 (+ rustfmt, clippy,
#     wasm32-unknown-unknown) is installed via that rustup-init.
#   * wasm-bindgen CLI 0.2.127 is the official GitHub release prebuilt binary,
#     verified by SHA-256 before extraction and before execution, installed
#     only under `.local/toolchains/**` (never `cargo install` into a global
#     CARGO_HOME, never the host).
#   * Install critical sections are serialized by a race-free, bounded KERNEL
#     ADVISORY lock on a persistent regular guard file (macOS /usr/bin/lockf or
#     Linux /usr/bin/flock). No racy mkdir fallback; bounded; auto-released.
#   * Idempotent: a fully installed/verified toolchain short-circuits and just
#     re-checks exact versions before use.
#   * Fails closed on unsupported hosts and never executes an unverified
#     binary.
#
# This script sets environment (RUSTUP_HOME, CARGO_HOME, PATH) on source and
# exposes ensure_rust_env() to provision the toolchain; it does NOT auto-install
# on source (so lightweight recipes such as `just --list` stay cheap). `just
# setup` provisions via scripts/install-rust.sh, which calls ensure_rust_env().
set -euo pipefail

RUSTE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$RUSTE_DIR/.." && pwd)"

# Cache/datadir root (gitignored via `.local/`). Overridable for deterministic
# tests that exercise install/verify against a disposable cache.
CACHE_ROOT="${CTV_RUST_CACHE_ROOT:-$ROOT/.local/toolchains}"

# --- Pins -------------------------------------------------------------------
RUSTUP_VERSION="1.29.0"
RUST_TOOLCHAIN="1.90.0"
RUST_COMPONENTS=(rustfmt clippy)
RUST_TARGETS=(wasm32-unknown-unknown)
WASM_BINDGEN_VERSION="0.2.127"
RUSTUP_BASE_URL="https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}"
WASM_BINDGEN_BASE_URL="https://github.com/wasm-bindgen/wasm-bindgen/releases/download/${WASM_BINDGEN_VERSION}"

os="$(uname -s)"
arch="$(uname -m)"
hostkey="${os}-${arch}"

# Per-host pins: official rustup-init asset + SHA-256; official wasm-bindgen
# prebuilt asset + SHA-256. Only hosts with verified pins are supported; any
# other host FAILS CLOSED (no unpinned fallback).
case "$hostkey" in
  Linux-x86_64)
    RUSTUP_TRIPLE="x86_64-unknown-linux-gnu"
    RUSTUP_SHA256="4acc9acc76d5079515b46346a485974457b5a79893cfb01112423c89aeb5aa10"
    WB_ASSET="wasm-bindgen-${WASM_BINDGEN_VERSION}-x86_64-unknown-linux-musl.tar.gz"
    WB_SHA256="61d4a7dc85acfa0d2354ccc0b8361928c7e52a746d17f28ebaa795ed3dc1614a"
    WB_EXTRACT="wasm-bindgen-${WASM_BINDGEN_VERSION}-x86_64-unknown-linux-musl"
    ;;
  Darwin-arm64)
    RUSTUP_TRIPLE="aarch64-apple-darwin"
    RUSTUP_SHA256="aeb4105778ca1bd3c6b0e75768f581c656633cd51368fa61289b6a71696ac7e1"
    WB_ASSET="wasm-bindgen-${WASM_BINDGEN_VERSION}-aarch64-apple-darwin.tar.gz"
    WB_SHA256="cd93e691eb5953ace5d8ffce52a20b024077a3dac3e2215b8224136b0efb7585"
    WB_EXTRACT="wasm-bindgen-${WASM_BINDGEN_VERSION}-aarch64-apple-darwin"
    ;;
  *)
    echo "error: unsupported host '${hostkey}' for the pinned Rust/wasm-bindgen toolchain." >&2
    echo "  Only Linux-x86_64 and Darwin-arm64 have verified pins." >&2
    echo "  Other hosts fail closed (no unpinned fallback)." >&2
    return 2 2>/dev/null || exit 2
    ;;
esac

RUSTUP_URL="${RUSTUP_BASE_URL}/${RUSTUP_TRIPLE}/rustup-init"
WB_URL="${WASM_BINDGEN_BASE_URL}/${WB_ASSET}"

# --- Layout (all under the gitignored local cache) ---------------------------
RUSTUP_INIT_DIR="$CACHE_ROOT/rustup-init/$hostkey"
RUSTUP_INIT="$RUSTUP_INIT_DIR/rustup-init"
RUSTUP_HOME="$CACHE_ROOT/rustup"
CARGO_HOME="$CACHE_ROOT/cargo"
CARGO_BIN="$CARGO_HOME/bin"
# Export immediately so EVERY subprocess (rustup-init, rustup, cargo) uses the
# project-local homes and never reads/writes the host's ~/.rustup or ~/.cargo.
export RUSTUP_HOME
export CARGO_HOME
WB_DIR="$CACHE_ROOT/wasm-bindgen/$WB_EXTRACT"
WB_EXE="$WB_DIR/wasm-bindgen"
GUARD="$CACHE_ROOT/.rustenv.lock.guard"

# Put the project-local cargo bin + wasm-bindgen FIRST on PATH on every source.
# If the toolchain is not yet provisioned these dirs do not exist, so the
# commands fail closed (never silently resolving to the host's cargo/rustup).
export PATH="$CARGO_BIN:$WB_DIR:$PATH"
export CTV_CARGO="$CARGO_BIN/cargo"
export CTV_RUSTUP="$CARGO_BIN/rustup"
export CTV_WASM_BINDGEN="$WB_EXE"
export CTV_RUSTUP_HOME="$RUSTUP_HOME"
export CTV_CARGO_HOME="$CARGO_HOME"

# Deterministic checked-in WASM: the generated `vault_wasm_bg.wasm` embeds the
# cargo-registry source paths of its dependency crates. With a worktree-local
# CARGO_HOME those paths differ per worktree, so without this the checked-in
# wasm would not be byte-identical across worktrees and `just check`'s
# generated-drift gate would falsely fail. Remapping the local registry path to
# a fixed token makes the wasm a deterministic, path-independent function of
# the pinned core + pinned toolchain. Harmless for native builds (it only
# affects embedded paths / file!() strings / debug info).
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--remap-path-prefix=${CARGO_HOME}=/__ctv_cargo__"

fail() { echo "error: $*" >&2; return 1; }

# ---------------------------------------------------------------------------
# Race-free, bounded KERNEL ADVISORY lock on a persistent regular guard file.
# ---------------------------------------------------------------------------
LOCK_TIMEOUT="${CTV_RUST_LOCK_TIMEOUT:-600}"
case "$hostkey" in
  Darwin-arm64) DEFAULT_LOCKF="/usr/bin/lockf"; LOCK_ARGS=(-s -t) ;;
  Linux-x86_64) DEFAULT_LOCKF="/usr/bin/flock"; LOCK_ARGS=(-x -w) ;;
esac
LOCKF="${CTV_RUST_LOCKF:-$DEFAULT_LOCKF}"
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
    fail "timed out after ${LOCK_TIMEOUT}s waiting for the Rust toolchain install lock."
    return 1
  fi
  return 0
}

release_lock() { exec 9>&- 2>/dev/null || true; }

# ---------------------------------------------------------------------------
# Installers
# ---------------------------------------------------------------------------
installed_rustup_init() {
  [ -x "$RUSTUP_INIT" ] || return 1
  local ver
  ver="$("$RUSTUP_INIT" --version 2>/dev/null | awk '{print $2}')"
  [ "$ver" = "$RUSTUP_VERSION" ]
}

install_rustup_init() {
  mkdir -p "$RUSTUP_INIT_DIR"
  local tmp actual
  tmp="$(mktemp "$RUSTUP_INIT_DIR/.download.XXXXXX")"
  if ! curl -fSL --retry 3 -o "$tmp" "$RUSTUP_URL"; then
    rm -f "$tmp"; fail "failed to download rustup-init from $RUSTUP_URL"; return 1
  fi
  actual="$(shasum -a 256 "$tmp" | awk '{print $1}')"
  if [ "$actual" != "$RUSTUP_SHA256" ]; then
    rm -f "$tmp"
    fail "rustup-init SHA-256 mismatch (expected $RUSTUP_SHA256, got $actual). Removed the download; re-run to retry."
    return 1
  fi
  chmod +x "$tmp"
  if [ -e "$RUSTUP_INIT" ] || [ -L "$RUSTUP_INIT" ]; then
    rm -f "$tmp"; fail "rustup-init destination '$RUSTUP_INIT' appeared while installing; refusing to overwrite it."; return 1
  fi
  mv "$tmp" "$RUSTUP_INIT"
  # Re-verify the installed binary before it is used.
  if ! installed_rustup_init; then
    fail "installed rustup-init does not report $RUSTUP_VERSION; refusing to use it."
    return 1
  fi
  return 0
}

# True iff the pinned toolchain (with components + wasm target) is installed.
toolchain_ok() {
  local t
  t="$RUSTUP_HOME/toolchains/${RUST_TOOLCHAIN}-${RUSTUP_TRIPLE}"
  [ -x "$t/bin/cargo" ] || return 1
  [ -x "$t/bin/rustc" ] || return 1
  [ -x "$t/bin/rustfmt" ] || return 1
  [ -x "$t/bin/clippy-driver" ] || return 1
  # Wasm std installed? (glob must be OUTSIDE quotes to expand.)
  [ -n "$(compgen -G "$t/lib/rustlib/wasm32-unknown-unknown/lib/libcore-*.rlib")" ] || return 1
}

install_toolchain() {
  # rustup-init installs the pinned toolchain into RUSTUP_HOME/CARGO_HOME (both
  # local). --no-modify-path: we never touch shell profiles. We install the
  # minimal profile first, then add the pinned components + wasm target via
  # rustup (each flag is its own command to avoid arg-parsing ambiguity).
  if ! "$RUSTUP_INIT" -y \
       --no-modify-path \
       --default-toolchain "$RUST_TOOLCHAIN" \
       --profile minimal \
       >/dev/null; then
    fail "rustup-init failed to install the pinned toolchain $RUST_TOOLCHAIN."
    return 1
  fi
  # Explicitly add the pinned components and the wasm target (idempotent).
  for c in "${RUST_COMPONENTS[@]}"; do
    "$CARGO_BIN/rustup" component add "$c" >/dev/null || true
  done
  for t in "${RUST_TARGETS[@]}"; do
    "$CARGO_BIN/rustup" target add "$t" >/dev/null || true
  done
  if ! toolchain_ok; then
    fail "pinned toolchain $RUST_TOOLCHAIN is not fully installed (components/target missing)."
    return 1
  fi
  # Disable any future rustup self-update churn and lock the toolchain.
  "$CARGO_BIN/rustup" set auto-self-update disable >/dev/null 2>&1 || true
  return 0
}

installed_wasm_bindgen() {
  [ -x "$WB_EXE" ] || return 1
  local ver
  ver="$("$WB_EXE" --version 2>/dev/null | awk '{print $2}')"
  [ "$ver" = "$WASM_BINDGEN_VERSION" ]
}

install_wasm_bindgen() {
  mkdir -p "$CACHE_ROOT/wasm-bindgen"
  local tmp x actual ver
  tmp="$(mktemp "$CACHE_ROOT/wasm-bindgen/.download.XXXXXX")"
  if ! curl -fSL --retry 3 -o "$tmp" "$WB_URL"; then
    rm -f "$tmp"; fail "failed to download wasm-bindgen from $WB_URL"; return 1
  fi
  actual="$(shasum -a 256 "$tmp" | awk '{print $1}')"
  if [ "$actual" != "$WB_SHA256" ]; then
    rm -f "$tmp"
    fail "wasm-bindgen archive SHA-256 mismatch (expected $WB_SHA256, got $actual). Removed the download; re-run to retry."
    return 1
  fi
  x="$(mktemp -d "$CACHE_ROOT/wasm-bindgen/.extract.XXXXXX")"
  if ! tar -xf "$tmp" -C "$x"; then
    rm -rf "$x"; rm -f "$tmp"; fail "failed to extract the wasm-bindgen archive."; return 1
  fi
  if [ ! -x "$x/$WB_EXTRACT/wasm-bindgen" ]; then
    rm -rf "$x"; rm -f "$tmp"; fail "wasm-bindgen archive did not contain the expected binary."; return 1
  fi
  ver="$("$x/$WB_EXTRACT/wasm-bindgen" --version 2>/dev/null | awk '{print $2}')"
  if [ "$ver" != "$WASM_BINDGEN_VERSION" ]; then
    rm -rf "$x"; rm -f "$tmp"; fail "extracted wasm-bindgen reports '$ver', expected '$WASM_BINDGEN_VERSION'."; return 1
  fi
  if [ -e "$WB_DIR" ] || [ -L "$WB_DIR" ]; then
    rm -rf "$x"; rm -f "$tmp"; fail "wasm-bindgen destination '$WB_DIR' appeared while installing; refusing to overwrite it."; return 1
  fi
  mv "$x/$WB_EXTRACT" "$WB_DIR"
  rm -rf "$x"; rm -f "$tmp"
  return 0
}

# Public: ensure the pinned wasm-bindgen prebuilt binary is installed locally
# (idempotent, verified, lock-serialized). Used by ensure-wasm-bindgen.sh.
ensure_wasm_bindgen() {
  (
    set -euo pipefail
    installed_wasm_bindgen && exit 0
    acquire_lock
    installed_wasm_bindgen || install_wasm_bindgen
    release_lock
    if ! installed_wasm_bindgen; then
      echo "error: failed to provision the pinned wasm-bindgen CLI." >&2
      exit 1
    fi
  ) || { echo "error: failed to provision the pinned wasm-bindgen CLI." >&2; return 1; }
  export PATH="$WB_DIR:$PATH"
  export CTV_WASM_BINDGEN="$WB_EXE"
  return 0
}

# Provision the pinned rustup/toolchain + wasm-bindgen under the local cache.
# Idempotent; serialized by the kernel advisory lock; fails closed.
ensure_rust_env() {
  (
    set -euo pipefail
    if installed_rustup_init && toolchain_ok && installed_wasm_bindgen; then
      exit 0
    fi
    acquire_lock
    installed_rustup_init || install_rustup_init
    if ! toolchain_ok; then install_toolchain; fi
    installed_wasm_bindgen || install_wasm_bindgen
    release_lock
    if ! installed_rustup_init || ! toolchain_ok || ! installed_wasm_bindgen; then
      echo "error: failed to provision the pinned Rust/wasm-bindgen toolchain." >&2
      exit 1
    fi
  ) || { echo "error: failed to provision the pinned Rust/wasm-bindgen toolchain." >&2; return 1; }
  export RUSTUP_HOME
  export CARGO_HOME
  export PATH="$CARGO_BIN:$WB_DIR:$PATH"
  export CTV_CARGO="$CARGO_BIN/cargo"
  export CTV_RUSTUP="$CARGO_BIN/rustup"
  export CTV_WASM_BINDGEN="$WB_EXE"
  return 0
}
