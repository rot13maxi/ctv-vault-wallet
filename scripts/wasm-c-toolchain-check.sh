#!/usr/bin/env bash
# Check the pinned project-local WASM C toolchain (Zig): prove its exact
# identity/version and that it can compile a tiny C translation unit to a valid
# wasm32 object.
#
# This REFUSES Apple clang and any arbitrary ambient `zig` on PATH: it execs
# only the verified project-local binary (resolved from this repo), verifies
# the exact pinned version, and independently confirms the produced object is a
# WebAssembly binary. The executable's SHA-256 is re-verified (hashing the
# actual bytes) BEFORE `zig version` is ever run; a missing/corrupt cache fails
# closed without executing anything.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=wasm-c-toolchain/common.sh
source "$ROOT/scripts/wasm-c-toolchain/common.sh"

# Hashes the actual installed executable (among other checks) and refuses to
# proceed on any mismatch. Only after this returns may the binary be executed.
require_verified_zig

# 1. Exact compiler identity / version (safe now: the binary hash matched).
ver="$("$ZIG_BIN" version)"
if [ "$ver" != "$ZIG_VERSION" ]; then
  fail "installed zig reports '$ver', expected '$ZIG_VERSION'"
fi
echo "OK: pinned Zig $ver (exact pinned version $ZIG_VERSION)"
echo "    binary: $ZIG_BIN"
echo "    executable sha256: $ZIG_BIN_SHA256 (re-verified from actual bytes)"

# 2. Prove it is NOT the native clang: the pinned zig driver must expose clang
#    compatibility AND a wasm32 target (Apple clang reports "No available
#    targets are compatible with triple wasm32-unknown-unknown").
#    We exec the pinned binary, never `clang`/`zig` from PATH.
zig_bin_real="$(cd "$(dirname "$ZIG_BIN")" && pwd)/$(basename "$ZIG_BIN")"
echo "    resolved: $zig_bin_real"

# 3. Compile a tiny C TU to a wasm32 object and verify it is actually WASM.
probe_dir="$(mktemp -d "${TMPDIR:-/tmp}/wasm-c-toolchain-probe.XXXXXX")"
trap 'rm -rf "$probe_dir"' EXIT

cat > "$probe_dir/probe.c" <<'EOF'
/* Tiny C translation unit: proves the pinned compiler can emit a wasm32 object
 * for the C code the secp256k1 `cc` build produces. */
int ctv_vault_wasm_toolchain_probe(void) { return 7; }
EOF

"$ZIG_BIN" cc --target="$WASM_TARGET" -c -o "$probe_dir/probe.o" "$probe_dir/probe.c"
if [ ! -s "$probe_dir/probe.o" ]; then
  fail "compiler produced no object file"
fi
objtype="$(file "$probe_dir/probe.o")"
case "$objtype" in
  *"WebAssembly (wasm)"*|*"WebAssembly (WASM)"*) : ;;
  *)
    fail "compiled object is not a WebAssembly binary: $objtype"
    ;;
esac
echo "OK: compiled C unit -> wasm32 object ($WASM_TARGET)"
echo "    $objtype"
echo "OK: wasm-c-toolchain check passed"
