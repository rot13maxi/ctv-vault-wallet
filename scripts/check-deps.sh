#!/usr/bin/env bash
# Verify the workspace dependency direction (DESIGN.md §7.1) by inspecting the
# DIRECT edges in `cargo metadata`, including each edge's dependency KIND
# (normal / build / dev). This replaces any weaker "only workspace-internal"
# check: forbidden EXTERNAL dependencies and wrong INTERNAL edges are both
# caught with a clear, per-edge message.
#
# The policy itself and its error formatting live in scripts/deps-policy.py so
# automated negative probes (scripts/test-deps-policy.sh) exercise the same
# logic against synthetic metadata. See docs/workspace-bootstrap.md for the
# documented allowed-edge table.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Race-safe temporary metadata file with guaranteed cleanup on any exit path.
# NOTE: the XXXXXX must be the trailing component (macOS BSD mktemp does not
# support a filename suffix), so no extension is appended to the template.
meta_tmp="$(mktemp "${TMPDIR:-/tmp}/ctv_metadata.XXXXXX")"
trap 'rm -f "$meta_tmp"' EXIT

cargo metadata --format-version 1 --no-deps > "$meta_tmp"

# Run the policy checker as a normal child (NOT exec) so the EXIT trap above
# runs and removes the temp file even on failure; `set -e` propagates its code.
python3 "$ROOT/scripts/deps-policy.py" "$meta_tmp"
