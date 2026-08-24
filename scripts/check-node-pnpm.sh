#!/usr/bin/env bash
# Verify that the active Node.js and pnpm are EXACTLY the pinned versions
# (Node 24.15.0, pnpm 11.2.1). This is called by `just setup` BEFORE any
# dependency installation, so a JS toolchain mismatch fails loudly and early.
#
# Host isolation: this sources scripts/jsenv.sh, which resolves the repo root
# from its own path and puts the repository-local PINNED Node.js 24.15.0 and
# pnpm 11.2.1 (verified downloads under `.local/toolchains/**`) first on PATH.
# The version checks below therefore always exercise the pinned tools, never an
# unpinned ambient Node/pnpm from the host. This script never installs Node
# itself into the host; the pinned toolchain is provisioned only under `.local/`.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=common-versions.sh
source "$ROOT/scripts/common-versions.sh"
# Put the pinned local Node/pnpm on PATH (idempotent; fails closed on mismatch).
# shellcheck source=jsenv.sh
source "$ROOT/scripts/jsenv.sh"

fail() {
    echo "ERROR: $*" >&2
    exit 1
}

# --- Node.js ---------------------------------------------------------------
node_raw="$(node --version 2>/dev/null || true)"
if [ -z "$node_raw" ]; then
    fail "Node.js is not installed or not on PATH (required: exactly $NODE_VERSION). Install Node $NODE_VERSION yourself; this script does not install Node."
fi
node_ver="${node_raw#v}" # strip leading 'v' -> "24.15.0"
if [ "$node_ver" != "$NODE_VERSION" ]; then
    fail "Node.js version mismatch: found '$node_ver', expected exactly '$NODE_VERSION'. Install Node $NODE_VERSION and retry."
fi

# --- pnpm ------------------------------------------------------------------
pnpm_ver="$(pnpm --version 2>/dev/null || true)"
if [ -z "$pnpm_ver" ]; then
    fail "pnpm is not installed or not on PATH (required: exactly $PNPM_VERSION). Install pnpm $PNPM_VERSION (e.g. via corepack) and retry."
fi
if [ "$pnpm_ver" != "$PNPM_VERSION" ]; then
    fail "pnpm version mismatch: found '$pnpm_ver', expected exactly '$PNPM_VERSION'. Activate pnpm $PNPM_VERSION and retry."
fi

echo "OK: node $node_ver, pnpm $pnpm_ver (exact pinned versions)"
