#!/usr/bin/env bash
# Automated negative probes for the dependency-direction policy
# (scripts/deps-policy.py). Feeds SYNTHETIC cargo-metadata documents — one per
# forbidden edge — and asserts the policy checker FAILS with a clear message for
# each, plus that the real, current workspace metadata PASSES.
#
# These probes never touch the real Cargo manifests: they build throwaway
# metadata JSON in a temp dir, so they are race-safe and safe to run anywhere.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHECKER="$ROOT/scripts/deps-policy.py"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/ctv_deps_test.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

pass=0
fail=0

# A valid baseline package graph (matches the real workspace).
base() {
  python3 - "$TMP/base.json" <<'PY'
import json, sys
meta = {"packages": [
    {"name": "vault-core",   "dependencies": []},
    {"name": "vault-wasm",   "dependencies": [
        {"name": "vault-core", "kind": None},
        {"name": "wasm-bindgen", "kind": None},
        {"name": "serde_json", "kind": None}]},
    {"name": "api-types",    "dependencies": [
        {"name": "serde", "kind": None},
        {"name": "serde_json", "kind": "dev"}]},
    {"name": "node-gateway", "dependencies": [
        {"name": "api-types", "kind": None},
        {"name": "axum", "kind": None},
        {"name": "tokio", "kind": None},
        {"name": "futures-core", "kind": None},
        {"name": "serde_json", "kind": None}]},
    {"name": "guardian",     "dependencies": [
        {"name": "api-types", "kind": None},
        {"name": "vault-core", "kind": None},
        {"name": "axum", "kind": None},
        {"name": "tokio", "kind": None},
        {"name": "futures-core", "kind": None},
        {"name": "serde_json", "kind": None}]},
]}
json.dump(meta, open(sys.argv[1], "w"))
PY
}

# probe <name> <python mutator> <expected-fragment-in-message>
probe() {
  local name="$1" mutator="$2" fragment="$3"
  base
  python3 - "$TMP/base.json" "$mutator" <<'PY'
import json, sys
meta = json.load(open(sys.argv[1]))
exec(sys.argv[2], {"meta": meta, "json": json, "sys": sys})
json.dump(meta, open(sys.argv[1], "w"))
PY
  local out
  out="$("$CHECKER" "$TMP/base.json" 2>&1)" && code=0 || code=$?
  if [ "$code" -ne 0 ] && printf '%s' "$out" | grep -qF "$fragment"; then
    echo "PASS $name (fails with '$fragment')"
    pass=$((pass + 1))
  else
    echo "FAIL $name: expected nonzero exit and message containing '$fragment'; got code=$code: $out"
    fail=$((fail + 1))
  fi
}

# 1. The valid baseline must pass.
base
if "$CHECKER" "$TMP/base.json" >/dev/null 2>&1; then
  echo "PASS baseline (valid graph accepted)"
  pass=$((pass + 1))
else
  echo "FAIL baseline: valid graph rejected"
  fail=$((fail + 1))
fi

# 2. Forbidden external dep in vault-core.
probe "vault-core-forbidden-external" \
  "meta['packages'][0]['dependencies'].append({'name': 'reqwest', 'kind': None})" \
  "vault-core: forbidden normal dependency 'reqwest'"

# 3. Wrong internal edge: node-gateway depends on vault-core.
probe "node-gateway-must-not-use-core" \
  "meta['packages'][3]['dependencies'].append({'name': 'vault-core', 'kind': None})" \
  "node-gateway: forbidden normal dependency 'vault-core'"

# 3b. Task 013 frozen negative probes: the amended node-gateway policy still
# rejects `node-gateway -> bitcoin` and `node-gateway -> reqwest`.
probe "node-gateway-must-not-use-bitcoin" \
  "meta['packages'][3]['dependencies'].append({'name': 'bitcoin', 'kind': None})" \
  "node-gateway: forbidden normal dependency 'bitcoin'"

probe "node-gateway-must-not-use-reqwest" \
  "meta['packages'][3]['dependencies'].append({'name': 'reqwest', 'kind': None})" \
  "node-gateway: forbidden normal dependency 'reqwest'"

# 4. Service edge: node-gateway depends on guardian.
probe "no-service-dependency" \
  "meta['packages'][3]['dependencies'].append({'name': 'guardian', 'kind': None})" \
  "node-gateway: MUST NOT depend on service crate 'guardian'"

# 4b. Task 014 frozen negative probes: the amended guardian policy still rejects
# `guardian -> bitcoin`, `guardian -> secp256k1`, `guardian -> reqwest`,
# `guardian -> rusqlite`, and `guardian -> node-gateway` (each is an independent
# failure of Task 014; `vault-core` re-exports `bitcoin` for exactly this
# purpose and the guardian may name Bitcoin types only through
# `vault_core::bitcoin`).
probe "guardian-must-not-use-bitcoin" \
  "meta['packages'][4]['dependencies'].append({'name': 'bitcoin', 'kind': None})" \
  "guardian: forbidden normal dependency 'bitcoin'"

probe "guardian-must-not-use-secp256k1" \
  "meta['packages'][4]['dependencies'].append({'name': 'secp256k1', 'kind': None})" \
  "guardian: forbidden normal dependency 'secp256k1'"

probe "guardian-must-not-use-reqwest" \
  "meta['packages'][4]['dependencies'].append({'name': 'reqwest', 'kind': None})" \
  "guardian: forbidden normal dependency 'reqwest'"

probe "guardian-must-not-use-rusqlite" \
  "meta['packages'][4]['dependencies'].append({'name': 'rusqlite', 'kind': None})" \
  "guardian: forbidden normal dependency 'rusqlite'"

probe "guardian-must-not-depend-on-node-gateway" \
  "meta['packages'][4]['dependencies'].append({'name': 'node-gateway', 'kind': None})" \
  "guardian: MUST NOT depend on service crate 'node-gateway'"

# 5. Wrong dev edge: api-types normal-deps on a service.
probe "api-types-forbidden-dev" \
  "meta['packages'][2]['dependencies'].append({'name': 'tokio', 'kind': 'dev'})" \
  "api-types: forbidden dev dependency 'tokio'"

echo
echo "dependency-policy probes: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
