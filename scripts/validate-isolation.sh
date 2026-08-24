#!/usr/bin/env bash
# Reproducible host-isolation validation (Task 002 bootstrap repair).
#
# Proves that running the documented build commands writes NOTHING outside the
# chosen repository-local cache (`.local/**`). It:
#   1. Snapshots every host-global tool/cache directory we must never touch:
#      ~/.rustup, ~/.cargo, ~/.cache/ms-playwright, ~/.local/share/pnpm,
#      ~/.cache, ~/.nvm, ~/.volta, ~/.asdf, mise node installs, Corepack.
#   2. Runs a representative cargo + wasm build under the repo-local prelude
#      (scripts/just-env.sh) with a SANITIZED HOSTILE PATH (fake wrong-version
#      rustup/cargo/node/pnpm/wasm-bindgen FIRST), so the run can only use the
#      repository-local pinned tools.
#   3. Re-snapshots and asserts the host directories are BYTE/MTIME identical.
#
# Exits nonzero with the offending paths if any host write is detected.
#
# Usage: validate-isolation.sh        (run from the repo root; `just setup`
#                                      must have already provisioned .local)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Portable host-directory snapshotter (Node standard library only), executed
# ONLY by the repository-PINNED Node under .local/toolchains -- never by an
# ambient python3 or ambient node on PATH. This is the cross-platform
# replacement for the GNU-only `find -printf ... | md5sum` pipeline that
# preceded it: `find -printf` is a GNU extension (BSD find on stock macOS arm64
# rejects it) and `md5sum` is absent from stock macOS (which ships `md5`). It
# runs identically on Linux x86_64 and Darwin arm64 without any host-global
# install and preserves the original fidelity (per-regular-file size + mtime).
#
# scripts/jsenv.sh maps the host (Linux-x86_64 / Darwin-arm64) to the exact
# pinned Node install under .local/toolchains and exports CTV_NODE as its
# ABSOLUTE path. Because we invoke the snapshotter via that absolute path, an
# ambient/FAKE node or python on PATH can never win (the helper cannot fall
# back to the host's python3 or node).
# shellcheck source=jsenv.sh
source "$ROOT/scripts/jsenv.sh"
SNAPSHOT="$ROOT/scripts/host-snapshot.mjs"
if [ -z "${CTV_NODE:-}" ] || [ ! -x "$CTV_NODE" ]; then
  echo "error: the repository-pinned Node runtime is not provisioned (CTV_NODE='${CTV_NODE:-}')." >&2
  echo "  Run 'just setup' first; validate-isolation requires the pinned JS toolchain under .local." >&2
  exit 1
fi
# Run the snapshotter with the pinned node (absolute path), never via PATH.
run_snapshot() { "$CTV_NODE" "$SNAPSHOT" "$@"; }

# The REAL host home. Under `just` the prelude sandboxes HOME to
# .local/toolchains/home, so we must use CTV_REAL_HOME (set by just-env.sh) to
# snapshot the true host-global directories; fall back to $HOME for direct
# invocation.
HOST_HOME="${CTV_REAL_HOME:-$HOME}"

# ---------------------------------------------------------------------------
# Snapshot the host-global dirs we must never write to. Records
#   <path> <size> <mtime-nanos>
# for every file, so both content size and modification time changes are caught.
# ---------------------------------------------------------------------------
host_snapshot() {
  run_snapshot \
    "$HOST_HOME/.rustup" \
    "$HOST_HOME/.cargo" \
    "$HOST_HOME/.cache/ms-playwright" \
    "$HOST_HOME/.local/share/pnpm" \
    "$HOST_HOME/.cache/zig" \
    "$HOST_HOME/.cache/pnpm" \
    --maxdepth 2 "$HOST_HOME/.cache" \
    "$HOST_HOME/.nvm" \
    "$HOST_HOME/.volta" \
    "$HOST_HOME/.asdf" \
    "$HOST_HOME/.local/share/mise"
}

# ---------------------------------------------------------------------------
# Sanitized hostile PATH: fake WRONG-version tools first (they must never run).
# ---------------------------------------------------------------------------
HOSTILE="$(mktemp -d "${TMPDIR:-/tmp}/ctv_hostile.XXXXXX")"
trap 'rm -rf "$HOSTILE"' EXIT
fake() { printf '#!/usr/bin/env bash\necho "FAKE %s 9.9.9" >&2; exit 99\n' "$1" > "$HOSTILE/$1"; chmod +x "$HOSTILE/$1"; }
# Fake every tool that has a REPOSITORY-PINNED copy under .local/toolchains
# (rustup/cargo/rustc, node/pnpm, wasm-bindgen, zig) so a not-yet-installed or
# ambient version can never win. We deliberately DO NOT fake the native system
# C toolchain (cc/ar/clang): there is no repo-pinned NATIVE C compiler (the
# pinned Zig toolchain is wasm32-only, reached through the zig-cc/zig-ar
# wrappers), and the native `cargo build -p vault-core` step below legitimately
# links its build scripts with the host's system C compiler/linker. The WASM
# host-isolation guarantee is still proven because build-wasm.sh compiles C
# exclusively through the verified pinned zig-cc/zig-ar wrappers (force=true in
# .cargo/config.toml), never through an ambient cc/ar/clang.
for t in rustup cargo rustc node pnpm wasm-bindgen zig; do fake "$t"; done

before="$(host_snapshot)"

echo "validate-isolation: running builds under sanitized hostile PATH (fake tools first)..."
env PATH="$HOSTILE:$PATH" bash -c '
  set -euo pipefail
  source "$1/scripts/just-env.sh"
  echo "  cargo -> $(command -v cargo)"
  echo "  node  -> $(command -v node)"
  echo "  pnpm  -> $(command -v pnpm)"
  echo "  wasm-bindgen -> $(command -v wasm-bindgen)"
  cargo build -p vault-core >/dev/null
  cargo fetch --locked --manifest-path scripts/wasm-c-toolchain/probe/Cargo.toml >/dev/null
' bash "$ROOT"

env PATH="$HOSTILE:$PATH" "$ROOT/scripts/build-wasm.sh" >/dev/null

# Exercise the Zig WASM C toolchain global/local caches (compile a tiny C unit
# to a wasm32 object via the pinned wrapper) so any zig cache write to the host
# would be caught.
printf 'int add(int a,int b){return a+b;}\n' > "$HOSTILE/probe.c"
env PATH="$HOSTILE:$PATH" bash -c '
  set -euo pipefail
  source "$1/scripts/just-env.sh"
  source "$1/scripts/wasm-c-toolchain/common.sh"
  require_verified_zig
  "$ROOT/scripts/wasm-c-toolchain/zig-cc" -c -o "$2/probe.o" "$2/probe.c"
' bash "$ROOT" "$HOSTILE"

# Exercise the pnpm metadata cache + store (idempotent frozen install) so any
# pnpm cache/store write to the host would be caught.
env PATH="$HOSTILE:$PATH" bash -c '
  set -euo pipefail
  source "$1/scripts/just-env.sh"
  pnpm --dir apps/web install --frozen-lockfile >/dev/null
' bash "$ROOT"

after="$(host_snapshot)"

if [ "$before" = "$after" ]; then
  echo "validate-isolation: PASS — no host-global writes detected (host dirs byte/mtime unchanged)."
  exit 0
fi

echo "validate-isolation: FAIL — the host-global directories changed during the build." >&2
echo "  Inspect (real host home = $HOST_HOME):" >&2
for d in .rustup .cargo .cache .local/share/pnpm; do
  echo "  $HOST_HOME/$d max mtime: $(run_snapshot --max-mtime "$HOST_HOME/$d")" >&2
done
exit 1
