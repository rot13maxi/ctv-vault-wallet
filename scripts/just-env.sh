#!/usr/bin/env bash
# Combined repository-local environment for the Justfile shell prelude.
#
# Sourced by every `just` recipe line (via the `set shell` prelude in the
# Justfile) so that the documented commands never depend on ambient tools that
# merely happen to be on the host PATH:
#
#   * Node.js 24.15.0 + pnpm 11.2.1   -> scripts/jsenv.sh (auto-provisions)
#   * rustup/cargo/rustc 1.90.0       -> scripts/rust-env.sh (env; `just
#                                        setup` provisions via install-rust)
#   * wasm-bindgen CLI 0.2.127        -> scripts/rust-env.sh
#   * Zig WASM C toolchain 0.16.0     -> scripts/wasm-c-toolchain/common.sh
#                                        (Task 007, unchanged)
#
# It also redirects every cache the toolchain touches INTO the worktree
# (`.local/toolchains/**`): the pnpm store/cache, Corepack cache, and Playwright
# browsers. And it SANITIZES PATH so ambient rust/cargo/node/pnpm dirs under
# $HOME can never be picked up: the local bins are prepended FIRST and known
# host-global tool dirs are removed, so a hostile/ambient PATH cannot win and a
# not-yet-provisioned tool fails closed instead of silently falling through to
# the host copy.
#
# Resolves the repository root from its own path; works from any cwd (the
# Justfile prelude sources it with an absolute path).
set -euo pipefail

JUSTE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$JUSTE_DIR/.." && pwd)"

# Remember the REAL host HOME before we sandbox it (used to sanitize PATH of
# host-global tool dirs below, before HOME is redirected, and exported for
# scripts that must snapshot/verify the real host home, e.g. validate-isolation).
REAL_HOME="${HOME:-/nonexistent}"
export CTV_REAL_HOME="$REAL_HOME"

# ---------------------------------------------------------------------------
# Sanitize PATH: drop known host-global tool dirs so a not-yet-installed local
# tool fails closed (never silently resolves to the ambient copy), and so a
# hostile PATH cannot smuggle in an unpinned rustup/cargo/node/pnpm/zig.
# ---------------------------------------------------------------------------
sanitize_path() {
  local safe=""
  local IFS=: p
  for p in ${PATH:-}; do
    case "$p" in
      "$REAL_HOME"/.cargo/bin|"$REAL_HOME"/.rustup|"$REAL_HOME"/.rustup/*|"$REAL_HOME"/.cargo) continue ;;
      "$REAL_HOME"/.local/share/pnpm|"$REAL_HOME"/.local/share/pnpm/*) continue ;;
      "$REAL_HOME"/.local/share/mise/*) continue ;;
      "$REAL_HOME"/.nvm/*|"$REAL_HOME"/.volta/*|"$REAL_HOME"/.asdf/*|"$REAL_HOME"/.fnm) continue ;;
      "$REAL_HOME"/.cache/ms-playwright/*) continue ;;
    esac
    safe="${safe:+$safe:}$p"
  done
  # Guarantee the standard system dirs are present so coreutils/python/curl/etc.
  # always resolve.
  for d in /usr/local/bin /usr/bin /bin /usr/sbin /sbin /opt/homebrew/bin; do
    case ":$safe:" in
      *":$d:"*) ;;
      *) [ -d "$d" ] && safe="${safe:+$safe:}$d" ;;
    esac
  done
  PATH="$safe"
}
sanitize_path

# ---------------------------------------------------------------------------
# Sandbox HOME: redirect every tool's "user home" into the gitignored local
# cache so ANY fallback cache (zig ~/.cache/zig, cargo ~/.cargo/.global-cache,
# pnpm ~/.cache/pnpm, node, playwright, ...) lands inside the worktree instead
# of the host $HOME. This is the comprehensive host-isolation guarantee on top
# of the tool-specific *_CACHE_DIR / *_HOME env vars below.
# ---------------------------------------------------------------------------
export CTV_SANDBOX_HOME="$ROOT/.local/toolchains/home"
mkdir -p "$CTV_SANDBOX_HOME"
export HOME="$CTV_SANDBOX_HOME"

# Node.js + pnpm (auto-provisions the pinned versions under .local/toolchains).
# shellcheck source=jsenv.sh
source "$ROOT/scripts/jsenv.sh"

# Rust toolchain env (sets RUSTUP_HOME/CARGO_HOME, prepends local bins; `just
# setup` provisions via scripts/install-rust.sh). Also puts local wasm-bindgen
# first on PATH.
# shellcheck source=rust-env.sh
source "$ROOT/scripts/rust-env.sh"

# ---------------------------------------------------------------------------
# Redirect all remaining caches into the worktree (gitignored .local/**).
# ---------------------------------------------------------------------------
# Playwright browsers: never ~/.cache/ms-playwright.
export PLAYWRIGHT_BROWSERS_PATH="$ROOT/.local/toolchains/playwright"
# pnpm store + metadata cache: never ~/.local/share/pnpm or ~/.cache/pnpm.
# (pnpm reads its own settings via `pnpm_config_*` env vars, not npm_config_*.)
export PNPM_HOME="$ROOT/.local/toolchains/pnpm-home"
export pnpm_config_store_dir="$ROOT/.local/toolchains/pnpm-store"
export pnpm_config_cache_dir="$ROOT/.local/toolchains/pnpm-cache"
# npm cache (for any npm-driven tooling that is actually used).
export npm_config_cache="$ROOT/.local/toolchains/npm-cache"
# Corepack (unused here — we ship standalone pnpm — but redirected defensively).
export COREPACK_HOME="$ROOT/.local/toolchains/corepack"
# Zig global/local caches: never ~/.cache/zig (zig ignores XDG_CACHE_HOME; it
# reads ZIG_GLOBAL_CACHE_DIR / ZIG_LOCAL_CACHE_DIR).
export ZIG_GLOBAL_CACHE_DIR="$ROOT/.local/toolchains/zig-global-cache"
export ZIG_LOCAL_CACHE_DIR="$ROOT/.local/toolchains/zig-local-cache"
# General XDG caches so no tool can drop state under the user's $HOME.
export XDG_CACHE_HOME="$ROOT/.local/toolchains/xdg-cache"
export XDG_DATA_HOME="$ROOT/.local/toolchains/xdg-data"
export XDG_STATE_HOME="$ROOT/.local/toolchains/xdg-state"
# Mark the environment as repo-local for scripts that want to assert it.
export CTV_REPO_LOCAL_ENV=1
