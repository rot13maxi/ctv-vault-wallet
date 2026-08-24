#!/usr/bin/env bash
# Automated negative probes for the apps/web runtime-dependency policy
# (scripts/web-deps-policy.py). Feeds SYNTHETIC package.json documents and
# asserts the policy checker FAILS with a clear message for each violation,
# plus that the real, current apps/web/package.json PASSES.
#
# These probes never touch the real package.json: they build throwaway JSON
# in a temp dir, so they are race-safe and safe to run anywhere.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHECKER="$ROOT/scripts/web-deps-policy.py"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/ctv_web_deps_test.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

pass=0
fail=0

# A valid baseline package.json (matches the real frozen set).
base() {
  cat > "$TMP/base.json" <<'JSON'
{
  "dependencies": {
    "qrcode-generator": "2.0.4",
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "zod": "3.23.8"
  },
  "devDependencies": {
    "vitest": "^2.1.8",
    "typescript": "^5.7.2"
  }
}
JSON
}

# probe <name> <python mutator> <expected-fragment-in-message>
probe() {
  local name="$1" mutator="$2" fragment="$3"
  base
  python3 - "$TMP/base.json" "$mutator" <<'PY'
import json, sys
pkg = json.load(open(sys.argv[1]))
exec(sys.argv[2], {"pkg": pkg, "json": json, "sys": sys})
json.dump(pkg, open(sys.argv[1], "w"))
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
  echo "PASS baseline (frozen set accepted)"
  pass=$((pass + 1))
else
  echo "FAIL baseline: frozen set rejected"
  fail=$((fail + 1))
fi

# 2. The REAL, current apps/web/package.json must pass.
if "$CHECKER" "$ROOT/apps/web/package.json" >/dev/null 2>&1; then
  echo "PASS real apps/web/package.json (frozen set accepted)"
  pass=$((pass + 1))
else
  echo "FAIL real apps/web/package.json: rejected -- $("$CHECKER" "$ROOT/apps/web/package.json" 2>&1)"
  fail=$((fail + 1))
fi

# 3. Any new runtime dependency is a forbidden addition.
probe "forbidden-new-runtime-dependency" \
  "pkg['dependencies']['axios'] = '^1.0.0'" \
  "forbidden runtime dependency 'axios'"

# 4. Removing a frozen runtime dependency (e.g. someone hand-trims package.json).
probe "missing-frozen-runtime-dependency" \
  "del pkg['dependencies']['zod']" \
  "missing frozen runtime dependency 'zod'"

# 4b. Removing the Task 030 amendment specifically (distinct from the
#     original Task 018 frozen three, so a future accidental revert of just
#     this one entry is still caught).
probe "missing-qrcode-generator" \
  "del pkg['dependencies']['qrcode-generator']" \
  "missing frozen runtime dependency 'qrcode-generator'"

# 5. A devDependency promoted to a runtime dependency (the exact "convention,
#    not enforced" gap this check exists to close).
probe "devdep-promoted-to-runtime" \
  "pkg['dependencies']['vitest'] = pkg['devDependencies']['vitest']" \
  "forbidden runtime dependency 'vitest'"

# 6. A completely empty dependencies object (both missing entries reported).
probe "empty-dependencies" \
  "pkg['dependencies'] = {}" \
  "missing frozen runtime dependency 'react'"

# 7. No dependencies key at all.
probe "no-dependencies-key" \
  "del pkg['dependencies']" \
  "no top-level"

echo
echo "web-dependency-policy probes: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
