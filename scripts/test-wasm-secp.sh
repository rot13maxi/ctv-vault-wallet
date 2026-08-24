#!/usr/bin/env bash
# Prove the pinned WASM C toolchain by building the checked-in, LOCKED scratch
# probe crate (scripts/wasm-c-toolchain/probe) with the EXACT
# rust-bitcoin/secp256k1 versions and feature policy intended for `vault-core`,
# for `wasm32-unknown-unknown`.
#
# Offline contract (real, not promised):
#   * The probe's Cargo.lock is committed, and its dependencies are fetched
#     once into the cargo cache during `just setup` (`cargo fetch` happens as
#     part of the first probe build / `just setup`). Every subsequent probe and
#     build run uses `--locked --offline`.
#   * The probe builds in a CLEAN temporary CARGO_TARGET_DIR each time, so the
#     toolchain is always exercised from scratch against the cached
#     dependencies (and the repo tree is never dirtied).
#   * Cargo is invoked from the probe directory, so the repository-root
#     `.cargo/config.toml` applies (wasm32-target CC/AR -> pinned Zig wrappers).
#
# No-drift contract:
#   * The working tree must be CLEAN before and after the probe. Pre-existing
#     changes are never hidden: we refuse to run (or pass) over a dirty tree,
#     and we also compare the exact pre/post tracked diff.
#
# Runs `cargo check --target wasm32-unknown-unknown --locked --offline` and a
# release build, then asserts the produced `.wasm`.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=wasm-c-toolchain/common.sh
source "$ROOT/scripts/wasm-c-toolchain/common.sh"

# Pre-flight: the pinned toolchain must be installed and verified; the wrappers
# (wired via .cargo/config.toml) will re-verify the executable before each use.
require_verified_zig

TOOLCHAIN="1.90.0"          # must match the workspace pin (rust-toolchain.toml)
BITCOIN_VERSION="0.32.102"  # exact version pinned in the probe crate (Task 007)
TARGET="wasm32-unknown-unknown"
PROBE="$ROOT/scripts/wasm-c-toolchain/probe"

# -------- no-drift: require a clean baseline, never hide pre-existing changes --
cd "$ROOT"
before_status="$(git status --porcelain)"
if [ -n "$before_status" ]; then
  echo "error: the working tree is not clean before the wasm-secp probe; refusing to hide pre-existing changes:" >&2
  echo "$before_status" >&2
  exit 1
fi
before_diff="$(git diff)"

# -------- clean temporary build directory (probe artifacts never enter the repo) --
build_dir="$(mktemp -d "${TMPDIR:-/tmp}/wasm-secp-build.XXXXXX")"
trap 'rm -rf "$build_dir"' EXIT

echo "wasm-secp: probe crate at $PROBE (checked-in, locked)"
echo "wasm-secp: bitcoin=$BITCOIN_VERSION toolchain=$TOOLCHAIN target=$TARGET"
echo "wasm-secp: CC_wasm32_unknown_unknown=$(cargo +"$TOOLCHAIN" config get env.CC_wasm32_unknown_unknown 2>/dev/null || echo '(from .cargo/config.toml)')"
echo "wasm-secp: CARGO_TARGET_DIR=$build_dir (clean, temporary)"

cd "$PROBE"

echo "--- cargo check --target $TARGET --locked --offline ---"
CARGO_TARGET_DIR="$build_dir" cargo +"$TOOLCHAIN" check --locked --offline --target "$TARGET"

echo "--- cargo build --target $TARGET --release --locked --offline ---"
CARGO_TARGET_DIR="$build_dir" cargo +"$TOOLCHAIN" build --locked --offline --target "$TARGET" --release

wasm="$build_dir/$TARGET/release/wasm_secp_probe.wasm"
if [ ! -s "$wasm" ]; then
  echo "error: expected wasm artifact missing at $wasm" >&2
  exit 1
fi
echo "OK: produced $wasm"
file "$wasm"

# -------- no-drift: the probe must not have changed the repository -----------
cd "$ROOT"
after_status="$(git status --porcelain)"
if [ "$after_status" != "$before_status" ]; then
  echo "error: repository status changed during the wasm-secp probe" >&2
  diff <(printf '%s\n' "$before_status") <(printf '%s\n' "$after_status") >&2 || true
  exit 1
fi
after_diff="$(git diff)"
if [ "$after_diff" != "$before_diff" ]; then
  echo "error: tracked content changed during the wasm-secp probe" >&2
  diff <(printf '%s\n' "$before_diff") <(printf '%s\n' "$after_diff") >&2 || true
  exit 1
fi

echo "OK: test-wasm-secp passed (exact rust-bitcoin $BITCOIN_VERSION -> wasm32, offline, no repo drift)"
