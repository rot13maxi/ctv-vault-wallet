#!/usr/bin/env bash
# Verify apps/web's RUNTIME dependency set is exactly the frozen three
# (react, react-dom, zod) -- HANDOFF.md's own repeated "no new runtime
# dependencies in apps/web" invariant, checked so far only by convention and
# review, never by a machine gate. This mirrors scripts/check-deps.sh's role
# for the Rust workspace, but for `apps/web/package.json`'s direct
# `dependencies` object specifically -- devDependencies (test/build tooling)
# are unrestricted and not checked here.
#
# The policy itself lives in scripts/web-deps-policy.py so automated negative
# probes (scripts/test-web-deps-policy.sh) exercise the same logic against a
# synthetic package.json, matching the Rust check's own test-vs-check split.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

python3 "$ROOT/scripts/web-deps-policy.py" "$ROOT/apps/web/package.json"
