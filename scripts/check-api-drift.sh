#!/usr/bin/env bash
# Verify that the checked-in API artifacts (api/openapi-v1.json and the
# generated TypeScript client under apps/web/src/api/generated/) are up to date
# with the Rust DTO sources.
#
# Regeneration happens in an isolated temporary directory (never touching the
# working tree), then every checked artifact is byte-compared against the fresh
# output. Fails with a clear message if any artifact is stale.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Build (and cache) the generator once, then run it against the isolated dir.
API_GEN_OUT="$TMP/openapi-v1.json" cargo run -q -p api-types --bin api-gen >/dev/null
API_OPENAPI_PATH="$TMP/openapi-v1.json" API_TS_OUT_DIR="$TMP/ts" \
  node scripts/generate-ts-client.mjs >/dev/null

fail=0
if ! diff -q "$TMP/openapi-v1.json" api/openapi-v1.json >/dev/null 2>&1; then
    echo "ERROR: api/openapi-v1.json is stale (run 'just generate-api')." >&2
    fail=1
fi
for f in types.ts decoders.ts client.ts index.ts; do
    if ! diff -q "$TMP/ts/$f" "apps/web/src/api/generated/$f" >/dev/null 2>&1; then
        echo "ERROR: apps/web/src/api/generated/$f is stale (run 'just generate-api')." >&2
        fail=1
    fi
done

if [ "$fail" -ne 0 ]; then
    echo "ERROR: generated API artifacts are stale." >&2
    exit 1
fi

echo "OK: generated API artifacts are up to date"
