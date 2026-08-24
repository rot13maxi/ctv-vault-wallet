#!/usr/bin/env bash
# Provision the pinned project-local Rust toolchain (rustup/cargo/rustc 1.90.0,
# rustfmt, clippy, wasm32-unknown-unknown) and the pinned wasm-bindgen CLI
# 0.2.127, all under the gitignored `.local/toolchains/**` cache. Idempotent.
#
# Invoked by `just install-rust` (part of `just setup`). Resolves the repo root
# from its own path; works from any cwd; hostile-PATH-resistant (uses only
# absolute paths + the sourced local env); fails closed on unsupported hosts or
# any digest/version mismatch. Never touches the host rustup/cargo.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=rust-env.sh
source "$ROOT/scripts/rust-env.sh"

echo "install-rust: provisioning pinned rustup ${RUSTUP_VERSION} / toolchain ${RUST_TOOLCHAIN} / wasm-bindgen ${WASM_BINDGEN_VERSION} under $CACHE_ROOT"
ensure_rust_env

echo "OK: cargo $("$CARGO_BIN/cargo" --version)"
echo "OK: rustup $("$CARGO_BIN/rustup" --version)"
echo "OK: wasm-bindgen $("$WB_EXE" --version)"
echo "OK: rustup home = $RUSTUP_HOME"
echo "OK: cargo home  = $CARGO_HOME"
