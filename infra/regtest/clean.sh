#!/usr/bin/env bash
# Remove only project-local Regtest state: the node datadir, smoke evidence and
# any runtime files under .local/regtest. The verified binary cache under
# .local/cache is intentionally retained so revalidation is fast.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REG="$ROOT/.local/regtest"

"$ROOT/infra/regtest/stop.sh" || true

if [ -d "$REG" ]; then
  rm -rf "$REG"
  echo "regtest-clean: removed $REG"
else
  echo "regtest-clean: nothing to remove"
fi
