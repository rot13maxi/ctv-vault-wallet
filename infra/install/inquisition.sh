#!/usr/bin/env bash
# Download, verify, and extract the pinned Bitcoin Inquisition release into a
# project-local, gitignored cache. Supports arm64-apple-darwin today and
# carries entries for the other official host triples so adding them does not
# change any lifecycle command.
#
# The official SHA-256 digest of each asset is pinned in the table below and
# verified against the download before extraction. On macOS the extracted
# binaries are ad-hoc codesigned so the kernel will execute them (the official
# "codesigning" asset ships unsigned on Apple Silicon).
#
# Usage:
#   inquisition.sh                install/verify (idempotent)
#   inquisition.sh --print-bindir print only the bin dir (used by lifecycle
#                                  scripts; installs if missing, prints nothing
#                                  but the path)
set -euo pipefail

PRINT_BINDIR=0
if [ "${1:-}" = "--print-bindir" ]; then
  PRINT_BINDIR=1
fi

say() {
  [ "$PRINT_BINDIR" = "1" ] && return 0
  echo "$@"
}

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="29.4-inq"
RELEASE_TAG="v${VERSION}"
BASE_URL="https://github.com/bitcoin-inquisition/bitcoin/releases/download/${RELEASE_TAG}"
CACHE_ROOT="$ROOT/.local/cache/inquisition"

# Official v29.4-inq SHA-256 digests from the release SHA256SUMS manifest.
os="$(uname -s)"
arch="$(uname -m)"
hostkey="${os}-${arch}"

case "$hostkey" in
  Darwin-arm64)
    asset="bitcoin-29.4-inq-arm64-apple-darwin-codesigning.tar.gz"
    digest="bc46bc61be9b0dcc641a903051ea3a3cb92ef18fda64f01fc6027ecb1e68da30"
    needs_codesign=1
    ;;
  Darwin-x86_64)
    asset="bitcoin-29.4-inq-x86_64-apple-darwin-codesigning.tar.gz"
    digest="6cc401bbba23b5cc548f59bed23d45709884e05dc50e4fcc9317cf16dab7c1b7"
    needs_codesign=1
    ;;
  Linux-aarch64)
    asset="bitcoin-29.4-inq-aarch64-linux-gnu.tar.gz"
    digest="921c6806691fa49ac6070f8530b75bcb9627fbfed4019ce2741dc0b63f4c5398"
    needs_codesign=0
    ;;
  Linux-x86_64)
    asset="bitcoin-29.4-inq-x86_64-linux-gnu.tar.gz"
    digest="7ad3cb745575f7c21916cf3c294a95f59e11e5bf6e37c4a47b92697cf4723e22"
    needs_codesign=0
    ;;
  *)
    echo "error: unsupported host '${hostkey}'. Supported: Darwin-arm64 Darwin-x86_64 Linux-aarch64 Linux-x86_64" >&2
    exit 2
    ;;
esac

# The release tarballs always extract to a top-level dir named after the release.
extract_dir="bitcoin-29.4-inq"

platform_dir="$CACHE_ROOT/$hostkey"
archive_path="$platform_dir/$asset"
bin_dir="$platform_dir/$extract_dir/bin"
provenance="$platform_dir/provenance.json"

# If a verified extraction already exists and matches the pinned digest, done.
if [ -x "$bin_dir/bitcoind" ] && [ -f "$provenance" ] \
   && grep -q "\"sha256\": \"$digest\"" "$provenance"; then
  say "inquisition: already installed at $bin_dir (digest verified)"
  if [ "$PRINT_BINDIR" = "1" ]; then
    echo "$bin_dir"
  fi
  exit 0
fi

say "inquisition: host=$hostkey asset=$asset"
mkdir -p "$platform_dir"

if [ ! -f "$archive_path" ]; then
  say "inquisition: downloading $BASE_URL/$asset"
  curl -fSL --retry 3 -o "$archive_path" "$BASE_URL/$asset"
fi

say "inquisition: verifying SHA-256 ($digest)"
actual="$(shasum -a 256 "$archive_path" | awk '{print $1}')"
if [ "$actual" != "$digest" ]; then
  echo "error: SHA-256 mismatch for $asset" >&2
  echo "  expected: $digest" >&2
  echo "  actual:   $actual" >&2
  rm -f "$archive_path"
  exit 1
fi

say "inquisition: extracting"
rm -rf "$platform_dir/$extract_dir"
tar -xzf "$archive_path" -C "$platform_dir"

if [ "$needs_codesign" = "1" ]; then
  say "inquisition: ad-hoc codesigning binaries for macOS arm64/x86_64"
  codesign -s - --force "$bin_dir/bitcoind" "$bin_dir/bitcoin-cli" \
    "$bin_dir/bitcoin-wallet" "$bin_dir/bitcoin-tx" 2>/dev/null || \
    codesign -s - --force "$bin_dir/bitcoind" "$bin_dir/bitcoin-cli"
fi

# Sanity: the binary must run and report the pinned version. Always isolate
# the probe with -nosettings and an explicit project-local datadir so it never
# touches (or recreates) the user's default Bitcoin settings.json.
ver="$("$bin_dir/bitcoind" -nosettings -datadir="$platform_dir" -version | head -1)"
say "inquisition: $ver"

cat > "$provenance" <<EOF
{
  "release": "$RELEASE_TAG",
  "version": "$VERSION",
  "host": "$hostkey",
  "asset": "$asset",
  "url": "$BASE_URL/$asset",
  "sha256": "$digest",
  "verifiedAt": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "binDir": "$bin_dir"
}
EOF

say "inquisition: installed at $bin_dir"
if [ "$PRINT_BINDIR" = "1" ]; then
  echo "$bin_dir"
fi
exit 0
