#!/usr/bin/env python3
"""apps/web runtime-dependency policy checker.

Reads `apps/web/package.json` from the path given as argv[1] and verifies its
DIRECT `dependencies` object (the runtime graph shipped to the browser) is
EXACTLY the frozen set repeatedly stated across this project's task files and
HANDOFF.md: `qrcode-generator`, `react`, `react-dom`, `zod` -- no more, no
fewer (Task 018 originally froze `{react, react-dom, zod}`; Task 030
consciously and documentedly amended it to add `qrcode-generator` for vault
identity QR export -- see that task file's own "Frozen decision" section).
`devDependencies` (test/build tooling: Vitest, Playwright, TypeScript, Vite,
fake-indexeddb, ...) are unrestricted and not checked here; only what
actually ships to the browser is frozen.

Exits 0 on success, 1 with a clear message on any violation (missing pinned
runtime dependency, or any extra one).

Kept as a standalone module, mirroring scripts/deps-policy.py's own
check-vs-test split, so scripts/check-web-deps.sh (the real package.json) and
scripts/test-web-deps-policy.sh (synthetic package.json, automated negative
probes) exercise the same logic.
"""

import json
import sys


# The frozen runtime-dependency set (Task 015's own "zero new runtime
# dependencies" invariant, restated by every subsequent apps/web task, and
# consciously amended once by Task 030 to add `qrcode-generator`).
ALLOWED_RUNTIME_DEPS = {"qrcode-generator", "react", "react-dom", "zod"}


def check_package_json(pkg):
    """Return a list of human-readable policy violation messages (empty = OK)."""
    errors = []
    deps = pkg.get("dependencies")
    if deps is None:
        errors.append("package.json has no top-level \"dependencies\" object")
        return errors
    if not isinstance(deps, dict):
        errors.append("package.json's \"dependencies\" is not an object")
        return errors

    present = set(deps.keys())
    missing = ALLOWED_RUNTIME_DEPS - present
    extra = present - ALLOWED_RUNTIME_DEPS

    for name in sorted(missing):
        errors.append(f"missing frozen runtime dependency '{name}'")
    for name in sorted(extra):
        errors.append(
            f"forbidden runtime dependency '{name}' "
            f"(apps/web ships ONLY {sorted(ALLOWED_RUNTIME_DEPS)} to the "
            f"browser; a new runtime dependency needs a task file amending "
            f"this frozen policy, not a silent package.json edit)"
        )
    return errors


def main():
    if len(sys.argv) != 2:
        print("usage: web-deps-policy.py <path-to-package.json>", file=sys.stderr)
        return 2
    with open(sys.argv[1]) as fh:
        pkg = json.load(fh)

    errors = check_package_json(pkg)
    if errors:
        print("APPS/WEB RUNTIME-DEPENDENCY VIOLATION(S):", file=sys.stderr)
        for e in errors:
            print("  - " + e, file=sys.stderr)
        print(
            "See HANDOFF.md's repeated \"no new runtime dependencies in "
            "apps/web\" invariant (frozen since Task 015).",
            file=sys.stderr,
        )
        return 1

    print("OK: apps/web ships exactly the frozen runtime dependency set "
          f"{sorted(ALLOWED_RUNTIME_DEPS)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
