#!/usr/bin/env bash
# Ensure the wasm-bindgen CLI is EXACTLY the pinned version (0.2.127) installed
# ONLY under the project-local cache (`.local/toolchains/**`).
#
# Used by `just setup`: if the CLI is absent or the wrong version, installs the
# exact pinned official prebuilt binary (verified by SHA-256 before extraction
# and before execution) under `.local/toolchains/wasm-bindgen/**`. It never runs
# `cargo install` into a global CARGO_HOME and never touches the host. The build
# script (build-wasm.sh) instead REFUSES a mismatched CLI rather than silently
# using it.
#
# Idempotent; resolves the repo root from its own path; hostile-PATH-resistant
# (the prelude puts the local wasm-bindgen first); fails closed on mismatch.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=rust-env.sh
source "$ROOT/scripts/rust-env.sh"

fail() {
    echo "ERROR: $*" >&2
    exit 1
}

# Provision the pinned prebuilt CLI if absent/wrong (idempotent, verified).
ensure_wasm_bindgen

current="$("$WB_EXE" --version 2>/dev/null | awk '{print $2}' || true)"
if [ "$current" != "$WASM_BINDGEN_VERSION" ]; then
    fail "wasm-bindgen CLI is still '$current' after install; expected exactly '$WASM_BINDGEN_VERSION'."
fi
echo "OK: wasm-bindgen CLI $current (exact pinned version, local at $WB_EXE)"
