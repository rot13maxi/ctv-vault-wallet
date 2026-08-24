# Task 007 — Pinned WASM C toolchain for rust-bitcoin/secp256k1

## Objective

Provision one reproducible, project-local C compiler/archiver that can target
`wasm32-unknown-unknown` on both supported hosts — **Apple Silicon (Darwin
arm64)** and **Linux x86_64**. Prove that a crate using pinned `bitcoin
0.32.102` (and its bundled secp256k1 C library) compiles to WASM. This is a
cross-cutting prerequisite for Tasks 004–006 and all later browser/core work.

The native host compiler cannot target wasm32 (Apple `/usr/bin/clang`
rejects the `wasm32-unknown-unknown` triple). Omitting rust-bitcoin/core
modules from the WASM build is not an acceptable workaround.

## Required implementation

1. Select a stable Zig release whose official prebuilt compiler supports the
   supported hosts and `wasm32-freestanding` C output. Pin exact version,
   official HTTPS artifact URL, and SHA-256 for each supported host. Map at
   least Darwin arm64 **and** Linux x86_64 with exact per-host archive and
   extracted-executable digests; fail clearly (fail closed) on unsupported
   platforms rather than downloading the wrong archive.
2. Install/extract only under ignored `.local/cache/wasm-c-toolchain/**`.
   Downloads must use a temporary file, verify SHA-256 before extraction, reject
   path traversal, and publish atomically. Re-running is idempotent and
   re-verifies the installed binary/version.
3. Add project scripts/wrappers that make Cargo's `cc` crate invoke the pinned
   compiler as a wasm32 freestanding C compiler and the matching archiver. They
   must resolve the repository root from their own path and work from any cwd.
4. Configure Cargo through checked `.cargo/config.toml` or equally explicit
   project-local configuration using the target-specific
   `CC_wasm32_unknown_unknown` and `AR_wasm32_unknown_unknown` contract. Native
   builds must continue using the native compiler.
5. Add stable commands:

   - `just wasm-c-toolchain-install`
   - `just wasm-c-toolchain-check`
   - `just test-wasm-secp`

   `just setup` installs/checks it before `build-wasm`; `just check` verifies it.
6. `wasm-c-toolchain-check` proves exact compiler identity/version and compiles a
   tiny C translation unit to a valid wasm32 object. It must not accept Apple
   clang or an arbitrary ambient Zig.

## Locking (both hosts)

The install critical section must be serialized by a **race-free, bounded
kernel advisory lock** on a persistent regular guard file
(`.install.lock.guard`) using an **absolute-path facility per host** — macOS
`/usr/bin/lockf` (BSD lockf, FD mode) or Linux `/usr/bin/flock` (util-linux).
There must be **no racy mkdir fallback**. Kernel ownership is the
serialization source, is bounded (never hangs), and is auto-released on
process death. The legacy `.install.lock` metadata directory is diagnostics/
ownership only and is never removed outside the held kernel guard. Symlink/
nonregular guard paths and a missing advisory-lock tool must fail closed.
7. `test-wasm-secp` creates an isolated temporary Cargo crate outside the source
   tree using exact `bitcoin = 0.32.102` with the same feature policy intended
   for `vault-core`, then runs `cargo check --target wasm32-unknown-unknown` and
   a release build. The repository source and lockfiles must remain unchanged.
8. Document cache location, pin/checksum, supported hosts, offline behavior after
   first setup, update procedure, and why every full `vault-core` module remains
   present in WASM.

## Constraints

- Do not install Homebrew/system packages or mutate user compiler settings.
- Do not commit compiler archives/binaries or temporary probe crates.
- Do not change core/API behavior or introduce feature flags that omit Bitcoin,
  Taproot, fee, graph, or signing logic from `vault-wasm`.
- Preserve exact Task 001/002 tool pins and commands.
- A corrupt/partial cache must fail closed or be safely repaired after verified
  re-download; never execute an unverified compiler.
- Concurrent worktrees must not share unsafe partial download/extraction state.
- Both supported hosts (Darwin arm64, Linux x86_64) must be mapped and fail
  closed on every other host; locking must use the per-host kernel advisory
  facility (no racy mkdir fallback).

## Fresh-agent behavioral validation

A fresh Pi validator must use a clean detached worktree and:

1. Record that Apple clang lacks the wasm32 target, proving the original failure
   without modifying system state.
2. Run a genuinely fresh install into that worktree's empty `.local` cache and
   verify URL, artifact digest, installed version, executable path, and no
   tracked changes.
3. Run install/check twice and prove idempotence and byte-identical compiler.
4. Compile and inspect the tiny C object; independently verify it targets wasm32.
5. Run `just test-wasm-secp` and independently create a second scratch crate with
   exact rust-bitcoin/secp dependencies; build/check it for
   `wasm32-unknown-unknown`.
6. Build existing `vault-wasm`, run the real browser test, and run root
   `just check`.
7. Temporarily put fake `zig`, `cc`, and `ar` executables first on PATH and prove
   project wrappers still use only the verified project-local binary.
8. Corrupt a copied archive/cache in a disposable validation location and prove
   digest/version checks reject it without executing it.
9. Run at least eight concurrent toolchain checks/probe compiles and prove no
   temp-file collision or leaked partial install.
10. Run Task 001 Regtest smoke, stop all processes, prove ports free, and leave
    the worktree clean.

## Completion contract

- Loop until the real rust-bitcoin/secp WASM build succeeds on this host.
- Commit atomically with a subject beginning `build:`.
- Report exact Zig version, official URL/checksum, compiler identity, probe
  artifact evidence, commands, and limitations.
