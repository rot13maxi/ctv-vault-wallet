#!/usr/bin/env bash
# Verify that the checked-in generated WASM/TypeScript artifacts in
# apps/web/src/wasm/generated/ are up to date with the current Rust sources.
# Fails with a clear message if a fresh build would change any tracked file.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

"$ROOT/scripts/build-wasm.sh" >/dev/null

if [ -n "$(git status --porcelain -- apps/web/src/wasm/generated)" ]; then
    echo "ERROR: generated WASM/TypeScript artifacts are stale." >&2
    echo "Run 'just build-wasm' (or 'just check') and commit the regenerated" >&2
    echo "files under apps/web/src/wasm/generated/." >&2
    git status --porcelain -- apps/web/src/wasm/generated >&2
    exit 1
fi

echo "OK: generated WASM/TypeScript artifacts are up to date"
