#!/usr/bin/env bash
# Build vault-wasm to wasm32-unknown-unknown and emit wasm-bindgen browser
# bindings (JS + TS declaration + .wasm) into apps/web/src/wasm/generated/.
#
# These generated artifacts are checked into the repo (so a fresh checkout can
# run the browser without a Rust toolchain) and `just check` verifies they are
# not stale (see check-generated-drift.sh). Deterministic and idempotent.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# shellcheck source=common-versions.sh
source "$ROOT/scripts/common-versions.sh"

# Repository-local Rust/wasm-bindgen env: puts the pinned local cargo + the
# pinned local wasm-bindgen CLI first on PATH and sets CARGO_HOME/RUSTUP_HOME/
# RUSTFLAGS (deterministic wasm). Hostile-PATH-resistant even when invoked
# directly (not only via `just`).
# shellcheck source=rust-env.sh
source "$ROOT/scripts/rust-env.sh"

# The pinned WASM C toolchain (Task 007): rust-bitcoin's bundled secp256k1 C
# library needs a wasm32 C compiler/archiver. `.cargo/config.toml` points the
# wasm32-target CC/AR env vars at the project-local Zig wrappers (absolute,
# force=true, so they work from any build-script cwd and no ambient compiler
# can win). We pre-flight the toolchain here for a clear early error; the
# wrappers themselves also verify the pinned executable before executing it.
# shellcheck source=wasm-c-toolchain/common.sh
source "$ROOT/scripts/wasm-c-toolchain/common.sh"
require_verified_zig

# Reproducibility contract: the wasm-bindgen CLI must be EXACTLY the pinned
# version. A mismatched CLI is REFUSED here (never silently used). Install the
# exact pinned CLI via `just setup` / scripts/ensure-wasm-bindgen.sh.
#
# The prelude exports CTV_WASM_BINDGEN = the project-local prebuilt CLI path;
# fall back to `wasm-bindgen` only for direct invocation (never for `just`).
WB="${CTV_WASM_BINDGEN:-wasm-bindgen}"
wb_ver="$("$WB" --version 2>/dev/null | awk '{print $2}' || true)"
if [ "$wb_ver" != "$WASM_BINDGEN_VERSION" ]; then
    echo "ERROR: wasm-bindgen CLI is '$wb_ver'; expected exactly '$WASM_BINDGEN_VERSION'." >&2
    echo "Run 'just setup' (or scripts/ensure-wasm-bindgen.sh) to install the exact pinned CLI." >&2
    exit 1
fi

OUT="apps/web/src/wasm/generated"
mkdir -p "$OUT"

cargo build -p vault-wasm --target wasm32-unknown-unknown --release

"$WB" \
  --target web \
  --out-dir "$OUT" \
  --typescript \
  "target/wasm32-unknown-unknown/release/vault_wasm.wasm"

echo "generated wasm-bindgen bindings in $OUT"
ls -1 "$OUT"
