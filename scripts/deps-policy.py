#!/usr/bin/env python3
"""Dependency-direction policy checker (DESIGN.md §7.1).

Reads a `cargo metadata --format-version 1` JSON document from the path given
as argv[1] and verifies every DIRECT dependency edge of each workspace package
against the explicit allowed-edge policy (per dependency kind: normal / build /
dev). Exits 0 on success, 1 with a per-edge message on any violation.

This is kept as a standalone module so it can be exercised both by
scripts/check-deps.sh (real `cargo metadata`) and by automated negative probes
in scripts/test-deps-policy.sh (synthetic metadata).
"""

import json
import sys


# Packages this Cargo workspace owns.
OWN = {'vault-core', 'vault-wasm', 'api-types', 'node-gateway', 'guardian'}
# Services are never consumed by any other package.
SERVICES = {'node-gateway', 'guardian'}

# Explicit allowed dependency-edge policy, per package and per kind.
#   'normal' = [dependencies]        (runtime/build graph for the crate)
#   'build'  = [build-dependencies]  (build.rs deps)
#   'dev'    = [dev-dependencies]    (tests/examples only; never shipped)
POLICY = {
    'vault-core': {
        'normal': {'bitcoin', 'secp256k1'},
        'build': set(),
        'dev': set(),
    },
    'vault-wasm': {
        'normal': {'vault-core', 'wasm-bindgen', 'serde_json'},
        'build': set(),
        'dev': set(),
    },
    'api-types': {
        'normal': {'serde', 'serde_json', 'schemars'},
        'build': set(),
        'dev': {'serde_json'},
    },
    'node-gateway': {
        # Task 013 frozen amendment: `futures-core` is unavoidable because
        # `axum::response::sse::Sse::new` requires `S: futures_util::stream::Stream`
        # (axum-0.8.9/src/response/sse.rs:37), the `futures_core::Stream` trait,
        # which neither `axum` nor `tokio` re-exports; and `serde_json` is
        # unavoidable because `api_types::ApiError::details` is a required
        # `BTreeMap<String, serde_json::Value>` and every node reply is JSON.
        # Both are already transitive deps in Cargo.lock; no new lockfile entry
        # may appear as a result of this task.
        'normal': {'api-types', 'axum', 'tokio', 'futures-core', 'serde_json'},
        'build': set(),
        'dev': set(),
    },
    'guardian': {
        # Task 014 frozen amendment: `futures-core` is unavoidable because
        # `axum::response::sse::Sse::new` requires `S: futures_util::stream::Stream`
        # (axum-0.8.9/src/response/sse.rs:37), the `futures_core::Stream` trait,
        # which neither `axum` nor `tokio` re-exports; and `serde_json` is
        # unavoidable because `api_types::RegisterVaultRequest::manifest` is a
        # required `serde_json::Value` field (crates/api-types/src/vault.rs:45)
        # and `api_types::ApiError::details` is a required
        # `BTreeMap<String, serde_json::Value>`. Both are already transitive deps
        # in Cargo.lock; no new lockfile entry may appear as a result of this task.
        'normal': {'api-types', 'vault-core', 'axum', 'tokio', 'futures-core', 'serde_json'},
        'build': set(),
        'dev': set(),
    },
}


def check_metadata(meta):
    """Return a list of human-readable policy violation messages (empty = OK)."""
    pkgs = {p['name']: p for p in meta['packages']}
    errors = []

    for name in OWN:
        pkg = pkgs.get(name)
        if pkg is None:
            errors.append(f"workspace package '{name}' is missing from cargo metadata")
            continue
        for dep in pkg['dependencies']:
            dep_name = dep['name']
            kind = dep.get('kind', 'normal') or 'normal'  # None => 'normal'
            allowed = POLICY[name].get(kind)
            if allowed is None:
                errors.append(
                    f"{name}: unexpected dependency kind '{kind}' for '{dep_name}'"
                )
                continue
            if dep_name in SERVICES:
                errors.append(
                    f"{name}: MUST NOT depend on service crate '{dep_name}' "
                    f"(services are never consumed by other packages)"
                )
            if dep_name not in allowed:
                errors.append(
                    f"{name}: forbidden {kind} dependency '{dep_name}' "
                    f"(allowed {kind}: {sorted(allowed)})"
                )
    return errors


def main():
    if len(sys.argv) != 2:
        print("usage: deps-policy.py <cargo-metadata.json>", file=sys.stderr)
        return 2
    with open(sys.argv[1]) as fh:
        meta = json.load(fh)

    errors = check_metadata(meta)
    if errors:
        print("DEPENDENCY DIRECTION VIOLATION(S):", file=sys.stderr)
        for e in errors:
            print("  - " + e, file=sys.stderr)
        print("See DESIGN.md §7.1 and docs/workspace-bootstrap.md for allowed edges.",
              file=sys.stderr)
        return 1

    print("OK: all workspace dependency edges match the explicit allowed policy")
    return 0


if __name__ == '__main__':
    sys.exit(main())
