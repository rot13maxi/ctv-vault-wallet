#!/usr/bin/env bash
# Focused probes for the portable host-isolation snapshotter (Task 002 repair).
#
# validate-isolation.sh snapshots the real host-global directories with
# scripts/host-snapshot.mjs -- a Node standard-library helper executed ONLY by
# the repository-pinned Node under .local/toolchains (resolved via
# scripts/jsenv.sh -> CTV_NODE, an ABSOLUTE path) -- instead of the GNU-only
# `find -printf ... | md5sum` pipeline (and instead of an ambient python3, which
# is not repo-pinned and is not guaranteed on stock macOS arm64).
#
# These probes:
#   * EXERCISE the portable snapshot path on Linux against a disposable tree,
#     proving it is deterministic, that it detects both a file-size change and
#     an mtime change (the exact mutations the old GNU pipeline caught), that
#     absent directories are skipped, that the --maxdepth boundary and
#     --max-mtime diagnostic work, that tricky filenames (spaces/newlines/
#     unicode) are preserved, and that symlinks are neither counted nor
#     traversed.
#   * PROVE THE RUNTIME CONTRACT: the snapshotter resolves under the repository
#     pinned Node in .local/toolchains, and an AMBIENT FAKE python3 or FAKE node
#     placed first on PATH cannot win (the helper runs through the pinned
#     node's absolute path, so it can never fall back to the host's python3 or
#     node).
#   * STATICALLY GUARD against regression: fail if any owned bootstrap/Task007
#     script reintroduces a GNU-only construct that is unavailable on stock
#     macOS (`find -printf`, `md5sum`, GNU-only `stat -c`) or invokes the
#     snapshotter through an ambient python3/node on PATH. This is a portability
#     lint, not a claim that the scripts ran on macOS.
#
# Never modifies the real host home or the repository-local cache; every
# mutation happens in a disposable tree under $TMPDIR.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SNAPSHOT="$ROOT/scripts/host-snapshot.mjs"

# Resolve the repository-pinned Node (absolute path). jsenv.sh maps the host to
# the exact pinned Node install under .local/toolchains and exports CTV_NODE;
# it never depends on an ambient node/python for the snapshotter.
# shellcheck source=jsenv.sh
source "$ROOT/scripts/jsenv.sh"
if [ -z "${CTV_NODE:-}" ] || [ ! -x "$CTV_NODE" ]; then
  echo "FAIL: repository-pinned Node runtime not provisioned (CTV_NODE='${CTV_NODE:-}'); run 'just setup' first." >&2
  exit 1
fi
run_snapshot() { "$CTV_NODE" "$SNAPSHOT" "$@"; }

TMP="$(mktemp -d "${TMPDIR:-/tmp}/ctv_isolation_test.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

pass=0
fail=0
ok()  { echo "PASS $1"; pass=$((pass + 1)); }
bad() { echo "FAIL $1: $2"; fail=$((fail + 1)); }

# ---------------------------------------------------------------------------
# RUNTIME CONTRACT: the snapshotter must resolve under the repository-pinned
# Node (inside .local), and ambient fake python3/node on PATH must never win.
# ---------------------------------------------------------------------------
case "$CTV_NODE" in
  "$ROOT"/.local/*)
    ok "snapshot runtime resolves inside .local (CTV_NODE=$CTV_NODE)"
    ;;
  *)
    bad "snapshot runtime resolves inside .local" "CTV_NODE='$CTV_NODE' is not under $ROOT/.local"
    ;;
esac

pinned_ver="$("$CTV_NODE" --version)"
if [ "$pinned_ver" = "v24.15.0" ]; then
  ok "pinned snapshot runtime is exactly Node v24.15.0"
else
  bad "pinned snapshot runtime is exactly Node v24.15.0" "got '$pinned_ver'"
fi

# A disposable HOSTILE dir with FAKE wrong-version python3/node first on PATH.
HOSTILE="$TMP/hostile"
mkdir -p "$HOSTILE"
printf '#!/usr/bin/env bash\necho "FAKE python3 3.99.9" >&2; exit 99\n' > "$HOSTILE/python3"
printf '#!/usr/bin/env bash\necho "FAKE node v99.99.99" >&2; exit 99\n' > "$HOSTILE/node"
chmod +x "$HOSTILE/python3" "$HOSTILE/node"

mkdir -p "$TMP/tree/.cache" "$TMP/tree/.cache/sub" "$TMP/tree/deep/a/b/c"

# Baseline tree for the functional probes. The .cache entry is walked with
# maxdepth 2 (faithful to `find ROOT -maxdepth 2 -type f`: start dir is depth 0,
# so depth-1 and depth-2 files are included, depth-3 files are excluded).
printf 'hello\n' > "$TMP/tree/.cache/boundary.txt"          # depth 1 -> seen
printf 'deep\n' > "$TMP/tree/.cache/sub/ignored.txt"        # depth 2 -> seen
printf 'nested\n' > "$TMP/tree/deep/a/b/c/nested.txt"        # full walk -> seen

# Run the snapshot with the pinned node under a HOSTILE PATH (fake python3 and
# fake node first). It must still produce the SAME digest as the clean run,
# proving the helper is invoked only by the pinned node (absolute path) and can
# never fall back to ambient python3/node.
clean_sha="$(run_snapshot "$TMP/tree/.cache" --maxdepth 2 "$TMP/tree/.cache" "$TMP/tree/deep")"
hostile_sha="$(PATH="$HOSTILE:$PATH" run_snapshot "$TMP/tree/.cache" --maxdepth 2 "$TMP/tree/.cache" "$TMP/tree/deep")"
if [ -n "$clean_sha" ] && [ "$clean_sha" = "$hostile_sha" ]; then
  ok "hostile PATH: snapshotter runs via pinned node (fake python3/node cannot win)"
else
  bad "hostile PATH: snapshotter runs via pinned node" "clean='$clean_sha' hostile='$hostile_sha'"
fi

# The fake tools must never have been executed (their 'exit 99' would have made
# the digest empty / broken the run). The byte-identical digest already proves
# it; assert the digest is a real 64-char sha256 to be explicit.
if printf '%s' "$hostile_sha" | grep -qE '^[0-9a-f]{64}$'; then
  ok "hostile PATH: pinned-node digest is a valid sha256 (fake tools never ran)"
else
  bad "hostile PATH: pinned-node digest is a valid sha256" "got '$hostile_sha'"
fi

# ---------------------------------------------------------------------------
# 1. Deterministic: two snapshots of the same tree must be identical.
# ---------------------------------------------------------------------------
h1="$(run_snapshot "$TMP/tree/.cache" --maxdepth 2 "$TMP/tree/.cache" "$TMP/tree/deep")"
h2="$(run_snapshot "$TMP/tree/.cache" --maxdepth 2 "$TMP/tree/.cache" "$TMP/tree/deep")"
if [ "$h1" = "$h2" ] && [ -n "$h1" ]; then
  ok "portable snapshot is deterministic (identical digests)"
else
  bad "portable snapshot is deterministic" "got '$h1' vs '$h2'"
fi

# ---------------------------------------------------------------------------
# 2. --maxdepth N is honored (files below the boundary are ignored).
#    Faithful to `find ROOT -maxdepth 2 -type f` (GNU AND BSD agree): with the
#    start dir at depth 0, files at depth 1-2 are INCLUDED, files at depth >= 3
#    are NOT. In our 1-based depth, depth-2 files are included and depth-3 files
#    are excluded.
# ---------------------------------------------------------------------------
mkdir -p "$TMP/tree/.cache/level2"
printf 'x\n' > "$TMP/tree/.cache/level2/seen.txt"       # depth 2 -> included
h_bounded="$(run_snapshot --maxdepth 2 "$TMP/tree/.cache")"
mkdir -p "$TMP/tree/.cache/level2/deeper"
printf 'y\n' > "$TMP/tree/.cache/level2/deeper/hidden.txt"  # depth 3 -> excluded
h_bounded2="$(run_snapshot --maxdepth 2 "$TMP/tree/.cache")"
if [ "$h_bounded" = "$h_bounded2" ]; then
  ok "portable snapshot honors --maxdepth (files below the boundary ignored)"
else
  bad "portable snapshot honors --maxdepth" "depth boundary not enforced"
fi

# ---------------------------------------------------------------------------
# 3. A file-SIZE change is detected (digest changes).
# ---------------------------------------------------------------------------
before="$(run_snapshot "$TMP/tree/.cache" "$TMP/tree/deep")"
printf 'hello world, now longer\n' > "$TMP/tree/.cache/boundary.txt"
after="$(run_snapshot "$TMP/tree/.cache" "$TMP/tree/deep")"
if [ "$before" != "$after" ]; then
  ok "portable snapshot detects a file-size change"
else
  bad "portable snapshot detects a file-size change" "digest unchanged"
fi

# ---------------------------------------------------------------------------
# 4. An mtime change (same content) is detected.
# ---------------------------------------------------------------------------
printf 'stable\n' > "$TMP/tree/.cache/mtime.txt"
s1="$(run_snapshot "$TMP/tree/.cache")"
touch -t 202001010000 "$TMP/tree/.cache/mtime.txt"   # portable BSD+GNU touch
s2="$(run_snapshot "$TMP/tree/.cache")"
if [ "$s1" != "$s2" ]; then
  ok "portable snapshot detects an mtime change"
else
  bad "portable snapshot detects an mtime change" "digest unchanged"
fi

# ---------------------------------------------------------------------------
# 5. Absent directories are skipped (no error, stable digest).
# ---------------------------------------------------------------------------
a1="$(run_snapshot "$TMP/does-not-exist" "$TMP/tree/.cache")"
a2="$(run_snapshot "$TMP/does-not-exist" "$TMP/tree/.cache")"
if [ "$a1" = "$a2" ] && [ -n "$a1" ]; then
  ok "portable snapshot skips absent directories"
else
  bad "portable snapshot skips absent directories" "got '$a1'"
fi

# ---------------------------------------------------------------------------
# 6. Tricky filenames (spaces, newline, unicode, leading dot) are preserved:
#    deterministic, and a content change in a tricky-named file is detected.
# ---------------------------------------------------------------------------
mkdir -p "$TMP/tree/tricky"
printf 'a\n' > "$TMP/tree/tricky/with space.txt"
printf 'b\n' > "$TMP/tree/tricky/uni-é-漢.txt"
printf 'c\n' > "$TMP/tree/tricky/newline
name.txt"
printf 'd\n' > "$TMP/tree/tricky/.hidden"
t1="$(run_snapshot "$TMP/tree/tricky")"
t2="$(run_snapshot "$TMP/tree/tricky")"
printf 'changed content\n' > "$TMP/tree/tricky/with space.txt"
t3="$(run_snapshot "$TMP/tree/tricky")"
if [ "$t1" = "$t2" ] && [ "$t1" != "$t3" ] && [ -n "$t1" ]; then
  ok "portable snapshot preserves tricky filenames (spaces/newline/unicode/dot)"
else
  bad "portable snapshot preserves tricky filenames" "t1='$t1' t2='$t2' t3='$t3'"
fi

# ---------------------------------------------------------------------------
# 7. Symlinks are neither counted nor traversed (matches `find -type f` without
#    -L): creating a symlink must not change the digest.
# ---------------------------------------------------------------------------
mkdir -p "$TMP/tree/sym" "$TMP/tree/sym/realdir"
printf 'real\n' > "$TMP/tree/sym/real.txt"
ln -s real.txt "$TMP/tree/sym/link-to-file"
ln -s realdir "$TMP/tree/sym/link-to-dir"
ln -s /nonexistent "$TMP/tree/sym/dangling"
y1="$(run_snapshot "$TMP/tree/sym")"
# Removing all symlinks must leave the digest unchanged.
rm "$TMP/tree/sym/link-to-file" "$TMP/tree/sym/link-to-dir" "$TMP/tree/sym/dangling"
y2="$(run_snapshot "$TMP/tree/sym")"
if [ "$y1" = "$y2" ] && [ -n "$y1" ]; then
  ok "portable snapshot ignores symlinks (not counted, not traversed)"
else
  bad "portable snapshot ignores symlinks" "with='$y1' without='$y2'"
fi

# ---------------------------------------------------------------------------
# 8. --max-mtime diagnostic mode works (portable failure path).
# ---------------------------------------------------------------------------
mm="$(run_snapshot --max-mtime "$TMP/tree/.cache")"
if [ "$mm" != "0" ]; then
  ok "portable --max-mtime reports the directory max mtime"
else
  bad "portable --max-mtime reports the directory max mtime" "got '0'"
fi
mm_empty="$(run_snapshot --max-mtime "$TMP/does-not-exist")"
if [ "$mm_empty" = "0" ]; then
  ok "portable --max-mtime is 0 for an absent directory"
else
  bad "portable --max-mtime is 0 for an absent directory" "got '$mm_empty'"
fi

# ---------------------------------------------------------------------------
# 9. STATIC REGRESSION GUARD: no GNU-only construct in owned SHELL scripts and
#    no invocation of the snapshotter through an ambient python3/node on PATH.
#    The GNU-only constructs (`find -printf`, `md5sum`, GNU-only `stat -c`) are
#    unavailable on stock macOS arm64 and are exactly what the repair removed
#    from validate-isolation.sh. Invoking the snapshotter via a bare `python3`
#    or `node` from PATH would reintroduce the ambient-python/node dependency
#    this repair removes. We scan only the bash scripts (GNU/BSD divergence is
#    a shell concern; the Node snapshotter uses stdlib and cannot invoke these)
#    and skip comment/blank lines so legitimate prose that mentions them does
#    not trip the guard.
# ---------------------------------------------------------------------------
own_scripts=(
  "$ROOT/scripts/validate-isolation.sh"
  "$ROOT/scripts/just-env.sh"
  "$ROOT/scripts/jsenv.sh"
  "$ROOT/scripts/rust-env.sh"
  "$ROOT/scripts/install-rust.sh"
  "$ROOT/scripts/ensure-wasm-bindgen.sh"
  "$ROOT/scripts/check-node-pnpm.sh"
  "$ROOT/scripts/build-wasm.sh"
  "$ROOT/scripts/check-generated-drift.sh"
  "$ROOT/scripts/check-api-drift.sh"
  "$ROOT/scripts/check-deps.sh"
  "$ROOT/scripts/test-versions.sh"
  "$ROOT/scripts/test-deps-policy.sh"
  "$ROOT/scripts/wasm-c-toolchain-install.sh"
  "$ROOT/scripts/wasm-c-toolchain-check.sh"
  "$ROOT/scripts/wasm-c-toolchain/common.sh"
  "$ROOT/scripts/wasm-c-toolchain/zig-cc"
  "$ROOT/scripts/wasm-c-toolchain/zig-ar"
  "$ROOT/scripts/test-wasm-c-toolchain.sh"
  "$ROOT/scripts/test-wasm-secp.sh"
  "$ROOT/scripts/wasm-c-toolchain/stress-concurrent-installs.sh"
)

# GNU-only constructs that stock macOS cannot provide: `find -printf` (BSD find
# rejects the -printf primary) and `md5sum` (macOS ships `md5`, not `md5sum`)
# are the ones the repair removed. `stat -c` is GNU-only (BSD uses `stat -f`)
# and is guarded too so a future "simplification" does not reintroduce a
# GNU/BSD divergence. `host-snapshot.py` and any `python3 ... host-snapshot` /
# `node ... host-snapshot` invocation would reintroduce the removed ambient
# Python helper / ambient runtime, so they are guarded as well.
bad_patterns=(
  'find[^|]* -printf'
  '\bmd5sum\b'
  'stat -c'
  'host-snapshot\.py'
  'python3[[:space:]]+.*host-snapshot'
  'node[[:space:]]+.*host-snapshot'
)

leak=0
for f in "${own_scripts[@]}"; do
  [ -f "$f" ] || continue
  # Only inspect executable (non-comment, non-blank) lines.
  while IFS= read -r line; do
    trimmed="${line//[[:space:]]/}"
    [ -n "$trimmed" ] || continue
    case "$trimmed" in \#*) continue ;; esac
    for pat in "${bad_patterns[@]}"; do
      if printf '%s\n' "$line" | grep -nE "$pat" >/dev/null 2>&1; then
        echo "  $f contains forbidden pattern: $pat" >&2
        printf '    %s\n' "$line" >&2
        leak=1
      fi
    done
  done < "$f"
done
if [ "$leak" = "0" ]; then
  ok "static guard: no GNU-only find -printf / md5sum / stat -c and no ambient python3/node snapshot invocation"
else
  bad "static guard" "forbidden construct found in owned scripts (see above)"
fi

echo
echo "isolation-portable probes: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
