# Pinned WASM C toolchain (Task 007)

`vault-core` is (and will stay) dependency-free except for `rust-bitcoin` +
`secp256k1`. rust-bitcoin's bundled secp256k1 is a **C library** compiled by
Cargo's `cc` crate. Building it for the browser target requires a C compiler
that can emit `wasm32` objects. **Apple `/usr/bin/clang` cannot**: it fails with

```
error: unable to create target: 'No available targets are compatible with triple "wasm32-unknown-unknown"'
```

Omitting rust-bitcoin/`vault-core` modules from the WASM build is **not** an
acceptable workaround. This task provisions one reproducible, project-local
C compiler/archiver that targets `wasm32-unknown-unknown`, and proves the real
rust-bitcoin/secp C library compiles and links to WASM.

## The pin

| Field | Value |
| --- | --- |
| Compiler | **Zig** (stable release, `zig cc` / `zig ar`) |
| Version | **`0.16.0`** (2026-04-13, current stable) |
| Official URL (aarch64-apple-darwin) | `https://ziglang.org/download/0.16.0/zig-aarch64-macos-0.16.0.tar.xz` |
| Archive SHA-256 (aarch64-apple-darwin) | `b23d70deaa879b5c2d486ed3316f7eaa53e84acf6fc9cc747de152450d401489` |
| **Extracted executable SHA-256** (aarch64-apple-darwin) | `e6cd688d25664983833aae272f501d4bceeae304875b8f1741209d15fd13a4ec` |
| Official URL (x86_64-linux) | `https://ziglang.org/download/0.16.0/zig-x86_64-linux-0.16.0.tar.xz` |
| Archive SHA-256 (x86_64-linux) | `70e49664a74374b48b51e6f3fdfbf437f6395d42509050588bd49abe52ba3d00` |
| **Extracted executable SHA-256** (x86_64-linux) | `2317bbb91798556d9d0f38aabdac23db83f0979b25f767259ae474546724087c` |
| WASM C target | `wasm32-freestanding` (Zig spelling of the LLVM `wasm32-unknown-unknown` triple) |

The archive digest is the official shasum from
`https://ziglang.org/download/index.json`. The **executable** digest is the
SHA-256 of the `zig` Mach-O file extracted from that exact official archive on
`aarch64-apple-darwin`. Because that executable is what actually gets run, the
toolchain verifies its bytes **before every execution** — provenance/archive
metadata alone never authorizes execution.

> **Host support.** Both `aarch64-apple-darwin` (`Darwin-arm64`) and
> `x86_64-linux` (`Linux-x86_64`) are pinned, each with its own verified
> executable digest for the same Zig 0.16.0 release. Zig also publishes other
> host triples, but without an equivalent executable pin this project
> **fails closed** on them rather than downloading a wrong archive or running
> an unverified compiler (including `x86_64-macos`).

## Cache location & layout

Everything lives under the gitignored directory
`.local/cache/wasm-c-toolchain/<host>/` (never committed):

```
.local/cache/wasm-c-toolchain/
  Darwin-arm64/
    zig-aarch64-macos-0.16.0.tar.xz   # verified archive (kept for offline re-install)
    zig-aarch64-macos-0.16.0/zig      # the pinned executable (immutable)
    provenance.json                   # written only after all verifications pass
    .install.lock/                    # transient lock (pid + token + start metadata)
  Linux-x86_64/
    zig-x86_64-linux-0.16.0.tar.xz    # verified archive (kept for offline re-install)
    zig-x86_64-linux-0.16.0/zig       # the pinned executable (immutable)
    provenance.json                   # written only after all verifications pass
    .install.lock/                    # transient lock (pid + token + start metadata)
```

`<host>` is `$(uname -s)-$(uname -m)` (e.g. `Darwin-arm64` or `Linux-x86_64`),
so multiple host machines never share a directory.

**Install protocol (fail-closed, immutable).**
1. Download goes to a temporary file; its SHA-256 is verified **before** any
   extraction, then the archive is published atomically (rename).
2. Before extraction, `check-archive.py` rejects **every symlink/hardlink
   entry**, every unsafe lexical path (absolute or containing `..`), and every
   unsafe link target. The official pinned archive contains no links.
3. Extraction goes into a unique temp dir. The **extracted executable's SHA-256
   is verified (hashing the actual bytes) before it is ever executed**, then
   `zig version` must report the exact pinned version.
4. The toolchain directory is published with an **atomic rename only when the
   destination is absent** — versioned installs are immutable; there is no
   delete-then-move replacement gap.
5. A pre-existing destination that fails integrity **fails closed**: it is
   neither deleted nor executed, and the installer prints explicit remediation
   (move the bad dir aside, then re-run).
6. The critical section is guarded by a **race-free, bounded kernel advisory
   lock** on a persistent regular guard file (`.install.lock.guard`) using the
   per-host absolute-path facility — macOS `/usr/bin/lockf` (BSD lockf, FD
   mode) or Linux `/usr/bin/flock` (util-linux). Kernel ownership is the
   serialization source; a pidless crash right after `mkdir`, a dead creator
   PID, **PID reuse**, and abandoned long-held locks are all recovered safely,
   and waiting is **bounded** (never hangs indefinitely). A process releases a
   lock only if it still owns it.

## How Cargo is wired to the pinned compiler

`.cargo/config.toml` (checked in) is the single source of truth:

```toml
[env]
CC_wasm32_unknown_unknown = { value = "scripts/wasm-c-toolchain/zig-cc", relative = true, force = true }
AR_wasm32_unknown_unknown = { value = "scripts/wasm-c-toolchain/zig-ar", relative = true, force = true }
```

- **`relative = true`** makes Cargo resolve `scripts/...` against the directory
  that contains this `.cargo/` directory (the repository root) and turn it into
  an **absolute path at config-load time**. The env var therefore works inside
  **any** working directory Cargo runs a build script from — including external
  crates such as `secp256k1-sys`, which build from the cargo registry package
  root where a plain repo-relative path could never resolve.
- **`force = true`** makes these values authoritative: an ambient
  `CC_wasm32...`/`AR_wasm32...` exported by the user or a hostile PATH can never
  override the pinned wrappers for the WASM target.
- Native builds are untouched: these vars are scoped to `wasm32-unknown-unknown`
  only, so the host's native C compiler/archiver is used for native targets.

The wrappers themselves (`scripts/wasm-c-toolchain/zig-cc`, `zig-ar`) resolve
the repo root from their **own** path, so they work from any cwd, refuse to run
unless the project-local install is verified (hashing the actual executable
bytes), and exec **only** the pinned Zig binary — never an ambient `cc`,
`clang`, `ar`, or `zig` from `PATH`.

## Commands

| Command | Purpose |
| --- | --- |
| `just wasm-c-toolchain-install` | install/verify the pinned Zig (idempotent; fail-closed) |
| `just wasm-c-toolchain-check` | prove exact identity/version + compile a tiny C TU to a valid wasm32 object |
| `just test-wasm-secp` | build the checked-in LOCKED probe crate (exact `bitcoin 0.32.102`) for `wasm32-unknown-unknown` with `--locked --offline` in a clean temp build dir |
| `just test-wasm-c-toolchain` | deterministic probes: lock safety, malicious archives, corruption fail-closed, hostile PATH, concurrent installs, offline/native cargo |
| `just setup` | installs/checks the toolchain before `build-wasm` |
| `just check` | verifies the toolchain (`wasm-c-toolchain-check`), runs `test-wasm-secp` + `test-wasm-c-toolchain` |

`wasm-c-toolchain-check` re-hashes the pinned executable's bytes (before
running `zig version`), execs only the pinned binary path (never Apple clang or
an ambient `zig`), compares its `version` output to the exact pin, and
independently confirms (`file`) that the compiled object is a WebAssembly
binary.

## The locked offline probe crate

`scripts/wasm-c-toolchain/probe/` is a **checked-in, locked** scratch crate:

- `Cargo.toml` pins `bitcoin = "=0.32.102"` with `default-features = false` and
  `features = ["std", "secp-recovery"]` — the exact version + feature policy
  intended for `vault-core`, with no `rand`/`rand-std` (those pull `getrandom`,
  which has no `wasm32-unknown-unknown` backend).
- `Cargo.lock` is committed, so every probe build runs with
  `--locked --offline`.
- `src/lib.rs` forces the bundled secp256k1 C library to be compiled by the
  pinned Zig toolchain and linked into a wasm32 module (a deterministic ECDSA
  sign → recover → verify round trip).
- It is its own workspace (`[workspace]`), so the root workspace's
  `cargo test --workspace` / fmt / clippy never pick it up, while Cargo invoked
  from this directory still discovers the repository-root `.cargo/config.toml`.

`just test-wasm-secp` runs `cargo check --target wasm32-unknown-unknown` and a
release build with `--locked --offline` and a **clean temporary
`CARGO_TARGET_DIR`** each time, then asserts the produced `.wasm`.

## Offline behavior (real)

- `just setup` runs `just fetch-wasm-secp-deps`, which fetches the LOCKED
  probe-crate dependencies into the cargo cache (the one step that may use the
  network). After that, **every** probe/build run is fully offline:
  `wasm-c-toolchain-install` (from the cached verified archive),
  `wasm-c-toolchain-check`, the cc/ar wrappers, and `test-wasm-secp` /
  `test-wasm-c-toolchain` all use `--locked --offline` (or no network at all).
- `test-wasm-secp` refuses to run over a dirty working tree and verifies the
  tree is byte-identical before and after (no-drift; pre-existing changes are
  never hidden).

## Failure / corruption behavior

- A corrupt/partial archive or a corrupted installed executable is **never
  extracted or executed**: the archive digest, and then the executable's bytes,
  are re-verified before any use, and failures fail closed.
- If an existing installed toolchain directory fails integrity, the installer
  **fails closed without deleting or executing it** and prints explicit
  remediation (move it aside, re-run).
- The wrappers re-hash the executable and refuse to run if it does not match the
  pin, so even a hostile `zig`/`cc`/`ar` first on `PATH` cannot win.
- Concurrent worktrees each keep their own `.local` cache, and within one tree
  downloads/extraction use unique temp files + atomic renames + a bounded,
  stale-safe lock, so there is no shared partial state and no infinite wait.

## Deterministic test coverage

`scripts/test-wasm-c-toolchain.sh` runs (all against disposable caches, never
the real one):

- **Lock**: pidless stale-lock recovery (crash right after `mkdir`), fresh
  pidless lock not eagerly reclaimed, dead-PID recovery, **PID-reuse**
  recovery, bounded live-lock timeout (no hang), and release-only-own.
- **Malicious archives**: symlink, hardlink, `../` traversal, absolute path, and
  unsafe link-target archives are all rejected before extraction (installer and
  `check-archive.py`); the real official archive is accepted.
- **Corruption**: mutating only the installed binary makes installer/check/
  wrappers fail closed **without executing it** and without deleting it;
  reruns are byte-identical; a corrupt cached archive fails closed too.
- **Hostile PATH**: fake `zig`/`cc`/`ar`/`clang` first on `PATH` are never
  executed; wrappers use only the verified project-local binary.
- **Concurrency**: 8 parallel installers serialize, yielding one complete
  verified install and no temp/lock leftovers.
- **Offline/native cargo**: the locked probe builds offline for wasm32, and
  native builds still use the host compiler.

## Update procedure

To move to a newer stable Zig, update `ZIG_VERSION`, the per-host `ASSET` /
`SHA256` / `URL`, and — for each newly supported host — the extracted
executable digest `ZIG_BIN_SHA256` in `scripts/wasm-c-toolchain/common.sh`
(from the official `ziglang.org/download/index.json`, plus a hash of the actual
extracted binary), re-run `just wasm-c-toolchain-install`, and re-run
`just test-wasm-secp` + `just build-wasm` + `just test-wasm-c-toolchain` to
confirm the pinned rust-bitcoin/secp still compiles for wasm32.

## Why every full `vault-core` module stays in WASM

`vault-core` is the leaf consensus crate shared by the guardian, services, and
the browser. Compiling it to WASM is a hard architectural requirement
(DESIGN.md §17): Bitcoin, Taproot, fee, graph, and signing logic must be present
in `vault-wasm` for native/WASM parity (DESIGN.md §26.4). The C toolchain in
this task exists precisely so that rust-bitcoin's secp256k1 C library — a
required dependency of that logic — can be built for `wasm32-unknown-unknown`
instead of being gated out. No feature flags or hollowed-out modules are used to
make the WASM build pass; the toolchain makes the full, real dependency graph
compile to WASM.
