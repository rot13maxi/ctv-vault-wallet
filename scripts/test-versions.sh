#!/usr/bin/env bash
# Automated probes for the repository-local pinned-version + host-isolation
# contract (Task 002 bootstrap repair).
#
#   * A HOSTILE PATH (fake WRONG-version node/pnpm/wasm-bindgen/rustup/cargo/
#     rustc FIRST) can never override the repository-local pinned tools:
#     scripts/check-node-pnpm.sh and scripts/ensure-wasm-bindgen.sh still use
#     the pinned local binaries and pass.
#   * The repository-local tools report EXACTLY the pinned versions, and they
#     resolve to paths INSIDE the worktree's `.local/**` cache (never the host).
#   * A hostile fake `wasm-bindgen` on PATH cannot reach the checked-in WASM
#     generator: build-wasm.sh uses the local pinned CLI by path.
#
# The old "mismatched version on PATH is refused" scenario is now UNREACHABLE
# by design: the local tools are pinned + SHA-256-verified before use, and the
# prelude sanitizes PATH, so an ambient wrong-version tool simply cannot be
# picked up (fail closed = the local pinned tool always wins). These probes
# exercise exactly that guarantee. They never modify the real tools or the repo.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FAKE="$(mktemp -d "${TMPDIR:-/tmp}/ctv_vers_test.XXXXXX")"
trap 'rm -rf "$FAKE"' EXIT

pass=0
fail=0

ok()  { echo "PASS $1"; pass=$((pass + 1)); }
bad() { echo "FAIL $1: $2"; fail=$((fail + 1)); }

fake() { # name body
  printf '#!/usr/bin/env bash\n%s\n' "$2" > "$FAKE/$1"
  chmod +x "$FAKE/$1"
}

# Hostile fake tools that report WRONG versions (and would fail the build if
# they were ever used).
fake node 'echo "v22.0.0"'
fake pnpm 'echo "9.9.9"'
fake wasm-bindgen 'echo "wasm-bindgen 0.1.99"; exit 99'
fake cargo 'echo "fake cargo 9.9.9"; exit 99'
fake rustup 'echo "fake rustup 9.9.9"; exit 99'
fake rustc 'echo "fake rustc 9.9.9"; exit 99'

# ---------------------------------------------------------------------------
# 1. Hostile PATH first: the local pinned tools must win (scripts pass).
# ---------------------------------------------------------------------------
name="hostile PATH: check-node-pnpm uses local pinned node/pnpm"
if env PATH="$FAKE:$PATH" "$ROOT/scripts/check-node-pnpm.sh" >/dev/null 2>&1; then
  ok "$name"
else
  bad "$name" "expected success (repository-local pinned node/pnpm)"
fi

name="hostile PATH: ensure-wasm-bindgen uses local pinned CLI"
if env PATH="$FAKE:$PATH" "$ROOT/scripts/ensure-wasm-bindgen.sh" >/dev/null 2>&1; then
  ok "$name"
else
  bad "$name" "expected success (repository-local pinned wasm-bindgen)"
fi

name="hostile PATH: build-wasm uses local pinned CLI (fake wasm-bindgen cannot win)"
if env PATH="$FAKE:$PATH" "$ROOT/scripts/build-wasm.sh" >/dev/null 2>&1; then
  ok "$name"
else
  bad "$name" "expected success (repository-local pinned wasm-bindgen + cargo)"
fi

# ---------------------------------------------------------------------------
# 2. Exact pinned versions AND paths inside the worktree (host-isolation).
# ---------------------------------------------------------------------------
# Load the prelude env in a subshell to read the resolved local tool paths.
env_out="$(bash -c 'source "$1/scripts/just-env.sh"; printf "node=%s\npnpm=%s\nwasm=%s\ncargo=%s\nrustup=%s\nrusthome=%s\ncargohome=%s\n" \
  "$(command -v node)" "$(command -v pnpm)" "$(command -v wasm-bindgen)" \
  "$(command -v cargo)" "$(command -v rustup)" "$RUSTUP_HOME" "$CARGO_HOME"' bash "$ROOT" 2>/dev/null || true)"

get() { printf '%s\n' "$env_out" | sed -n "s/^$1=//p"; }

NODE_BIN="$(get node)"
PNPM_BIN="$(get pnpm)"
WASM_BIN="$(get wasm)"
CARGO_BIN="$(get cargo)"
RUSTUP_BIN="$(get rustup)"
RUSTUP_HOME="$(get rusthome)"
CARGO_HOME="$(get cargohome)"

# Every tool must resolve INSIDE the worktree cache.
for label in "node:$NODE_BIN" "pnpm:$PNPM_BIN" "wasm-bindgen:$WASM_BIN" \
             "cargo:$CARGO_BIN" "rustup:$RUSTUP_BIN"; do
  name="tool '$label' resolves inside .local/"
  case "$label" in
    *"$ROOT/.local/toolchains"*) ok "$name" ;;
    *) bad "$name" "resolved to '$label'" ;;
  esac
done

name="RUSTUP_HOME and CARGO_HOME are inside .local/"
case "$RUSTUP_HOME:$CARGO_HOME" in
  "$ROOT/.local/toolchains"*:*"$ROOT/.local/toolchains"*) ok "$name" ;;
  *) bad "$name" "RUSTUP_HOME=$RUSTUP_HOME CARGO_HOME=$CARGO_HOME" ;;
esac

# Exact pinned versions.
name="exact node version 24.15.0"
[ "$("$NODE_BIN" --version 2>/dev/null)" = "v24.15.0" ] && ok "$name" || bad "$name" "$("$NODE_BIN" --version 2>/dev/null)"
name="exact pnpm version 11.2.1"
[ "$("$PNPM_BIN" --version 2>/dev/null)" = "11.2.1" ] && ok "$name" || bad "$name" "$("$PNPM_BIN" --version 2>/dev/null)"
name="exact cargo version 1.90.0"
cargo_ver="$("$CARGO_BIN" --version 2>/dev/null | awk '{print $2}')"
[ "$cargo_ver" = "1.90.0" ] && ok "$name" || bad "$name" "$cargo_ver"
name="exact wasm-bindgen version 0.2.127"
wb_ver="$("$WASM_BIN" --version 2>/dev/null | awk '{print $2}')"
[ "$wb_ver" = "0.2.127" ] && ok "$name" || bad "$name" "$wb_ver"

echo
echo "version/isolation probes: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
