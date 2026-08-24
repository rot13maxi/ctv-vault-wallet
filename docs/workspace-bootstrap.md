# Workspace bootstrap (Task 002)

This is the pinned, reproducible Rust + WASM + service + web workspace on which
all later packages build. It proves that every process can actually start and
that the Rust→WASM→browser boundary is real; it deliberately implements **no**
wallet, key, CTV graph, database, RPC proxy, or guardian signing logic.

## Prerequisites (pinned, all repository-local under `.local/**`)

| Tool | Version | Enforced by | Location |
| --- | --- | --- | --- |
| Rust / rustc / cargo | `1.90.0` | `rust-toolchain.toml`, `just install-rust` | `.local/toolchains/rustup`, `.local/toolchains/cargo` |
| rustup | `1.29.0` (official `rustup-init`, SHA-256 pinned) | `just install-rust` | `.local/toolchains/rustup-init` |
| rustfmt, clippy | with the toolchain | `rust-toolchain.toml`, `just install-rust` | `.local/toolchains/rustup` |
| `wasm32-unknown-unknown` target | with the toolchain | `rust-toolchain.toml`, `just install-rust` | `.local/toolchains/rustup` |
| WASM C toolchain (Zig `0.16.0`) | project-local | Task 007, `just wasm-c-toolchain-install` | `.local/cache/wasm-c-toolchain` |
| `wasm-bindgen` CLI | `0.2.127` (official prebuilt, SHA-256 pinned) | `just install-rust` / `ensure-wasm-bindgen` | `.local/toolchains/wasm-bindgen` |
| Node.js | `24.15.0` (official, SHA-256 pinned) | `just check-versions` | `.local/toolchains/node` |
| pnpm | `11.2.1` (official standalone, SHA-256 pinned) | `just check-versions` | `.local/toolchains/pnpm` |
| just | any recent | `Justfile` | host |
| Playwright Chromium | pinned by the lockfile | `just setup` (`playwright install chromium`) | `.local/toolchains/playwright` |

Every toolchain, cache, and dependency is installed ONLY under the gitignored
`.local/**` cache inside the worktree. Rust `RUSTUP_HOME`/`CARGO_HOME` are
rooted under `.local/toolchains/`, so the installed toolchain, the Cargo
registry/git/build-install caches, and `rustup` state all live inside the
worktree. pnpm's store/cache, Corepack's cache, and Playwright's browsers are
also redirected under `.local/toolchains/`. Nothing is ever installed into the
host (no `~/.cargo`, `~/.rustup`, `~/.local/share/pnpm`, `~/.cache/ms-playwright`,
`~/.nvm`, etc.), and no shell profile is modified (`--no-modify-path`).

The Rust toolchain is pinned in `rust-toolchain.toml`, so the local `rustup`
picks it up automatically. Run `just setup` once; it is idempotent and
installs/checks everything, then regenerates the WASM bindings.

## Host isolation (how `just` runs)

Every `just` recipe line runs through a small prelude (`scripts/just-env.sh`,
wired via `set shell` in the `Justfile`) that:

- sources `scripts/jsenv.sh` → puts the pinned local Node.js 24.15.0 + pnpm
  11.2.1 first on `PATH` (auto-provisions them under `.local/toolchains`);
- sources `scripts/rust-env.sh` → sets `RUSTUP_HOME`/`CARGO_HOME` under
  `.local/toolchains` and puts the pinned local `cargo`/`rustup`/`rustc` and the
  pinned local `wasm-bindgen` first on `PATH` (provisioned by `just setup` →
  `just install-rust`);
- SANITIZES `PATH`: known host-global tool dirs under `$HOME` (`.cargo/bin`,
  `.rustup`, `.local/share/pnpm`, `.nvm`, `.volta`, `.asdf`, mise node installs,
  etc.) are removed, so a hostile/ambient `PATH` can never win and a
  not-yet-provisioned tool fails closed instead of silently resolving to the
  host copy;
- redirects Playwright browsers, pnpm store/cache, Corepack, and XDG caches into
  `.local/toolchains/**`;
- SANDBOXES `HOME` to `.local/toolchains/home`, so any tool cache that falls
  back to the user's home (`~/.cache/zig`, `~/.cargo/.global-cache`,
  `~/.cache/pnpm`, `~/.cache/ms-playwright`, `~/.node`, ...) lands inside the
  worktree instead of the host `$HOME`. This is the comprehensive
  host-isolation guarantee on top of the tool-specific env vars
  (`ZIG_GLOBAL_CACHE_DIR`, `pnpm_config_*`, `PLAYWRIGHT_BROWSERS_PATH`, ...).
  It modifies only the per-recipe environment — never a shell profile.

`scripts/install-rust.sh` provisions the pinned Rust toolchain: it downloads the
official `rustup-init` `1.29.0` (exact SHA-256 verified before execution), runs
it with `RUSTUP_HOME`/`CARGO_HOME` under `.local` and `--no-modify-path`, adds
rustfmt/clippy/`wasm32-unknown-unknown`, and installs the pinned `wasm-bindgen`
`0.2.127` official prebuilt (SHA-256 verified). All install critical sections
are serialized by a race-free, bounded kernel advisory lock (`/usr/bin/flock` on
Linux, `/usr/bin/lockf` on macOS) on a persistent regular guard file — the same
contract as the Task 007 WASM C toolchain.

## Reproducibility contract

`just setup` and the build scripts enforce **exact** pinned tool versions and use
only repository-local tools rather than trusting whatever happens to be on
`PATH`:

- **Node.js / pnpm** — `just check-versions` (`scripts/check-node-pnpm.sh`)
  sources the prelude and verifies the active Node is exactly `24.15.0` and pnpm
exactly `11.2.1`, failing loudly **before** any dependency installation on a
mismatch. The pinned Node/pnpm are provisioned under `.local/toolchains` and put
first on `PATH`; a hostile/ambient Node/pnpm can never win.
- **wasm-bindgen CLI** — `just install-rust` / `just ensure-wasm-bindgen`
  installs the exact pinned official prebuilt CLI `wasm-bindgen@0.2.127`
  (SHA-256 verified) under `.local/toolchains` if it is absent or wrong. The build
script `scripts/build-wasm.sh` instead **refuses** to run if the local CLI is not
exactly `0.2.127`. `just check` therefore fails if the CLI is wrong, telling you
to run `just setup` first.
- **Rust toolchain** — pinned by `rust-toolchain.toml`; `just install-rust`
  installs the exact toolchain, components, and `wasm32-unknown-unknown` target
  under `.local/toolchains` (local `rustup`, local `RUSTUP_HOME`/`CARGO_HOME`).
- **Deterministic generated WASM** — the checked-in `vault_wasm_bg.wasm` embeds
  the cargo-registry source paths of its dependency crates. Because the local
  `CARGO_HOME` differs per worktree, the prelude sets
  `RUSTFLAGS="--remap-path-prefix=$CARGO_HOME=/__ctv_cargo__"`, so the generated
  wasm is a byte-identical, path-independent function of the pinned core +
  pinned toolchain in ANY worktree. This is what makes `just check`'s
  generated-drift gate reproducible in a fresh checkout.

## Workspace layout and package ownership

```
crates/vault-core        # dependency-free core (version/capabilities now)
crates/vault-wasm        # thin wasm-bindgen adapter over vault-core
crates/api-types         # shared versioned DTOs (health payload)
services/node-gateway    # Axum shell, /healthz, config parsing
services/guardian        # Axum shell, /healthz, config parsing
apps/web                 # React + TypeScript + Vite PWA shell
infra/                   # Task 001 Bitcoin Inquisition Regtest harness (unchanged)
scripts/                 # build-wasm.sh, check-generated-drift.sh
```

Dependency direction (DESIGN.md §7.1) is enforced by an **explicit allowed
dependency-edge policy** in `scripts/check-deps.sh`, which inspects every direct
Cargo edge (including its dependency kind: normal / build / dev) rather than
only workspace-internal edges. Forbidden external dependencies and wrong
internal edges both fail with a clear per-edge message.

```text
web ──> vault-wasm ──> vault-core
web ──> generated API client ──> api-types schema
node-gateway ──> api-types            (does NOT link vault-core)
guardian ──> api-types + vault-core
vault-core ──> bitcoin/secp256k1 only (leaf)
```

The allowed normal (`[dependencies]`) edges per package:

| Package | Allowed normal deps | Notes |
| --- | --- | --- |
| `vault-core` | `bitcoin`, `secp256k1` only | leaf; no web/async/db/fs/clock/rpc |
| `vault-wasm` | `vault-core`, `wasm-bindgen`, `serde_json` | thin adapter only |
| `api-types` | `serde` only (+ `serde_json` as a dev dep for tests) | pure DTO crate |
| `node-gateway` | `api-types`, `axum`, `tokio` only | **MUST NOT** depend on `vault-core` |
| `guardian` | `api-types`, `vault-core`, `axum`, `tokio` | may use the core |

No **build** dependencies are allowed for any package. No package may depend on
a service crate (`node-gateway`/`guardian`). `node-gateway` may *not* depend on
`vault-core` per DESIGN.md §7.1 (`node-gateway ──> api-types`), while `guardian`
may. Adding a dependency outside the table is a hard `just check-deps` failure.

## Ports and network

| Service | Default | Env overrides |
| --- | --- | --- |
| node-gateway | `127.0.0.1:3100` | `VAULT_BIND`, `VAULT_PORT`, `VAULT_NETWORK` |
| guardian | `127.0.0.1:3101` | `VAULT_BIND`, `VAULT_PORT`, `VAULT_NETWORK` |
| web dev server (Vite) | `127.0.0.1:5173` | via `just web-dev` |
| web preview (e2e) | `127.0.0.1:4173` | via `just e2e` |

`VAULT_NETWORK` accepts only `regtest` (default) or `signet`. Passing `mainnet`
(or any other value) makes the service exit nonzero **before** binding any port.

## Commands

| Command | Purpose |
| --- | --- |
| `just setup` | provision pinned Node/pnpm + Rust toolchain (rustup 1.29.0, cargo/rustc 1.90.0, wasm target) + wasm-bindgen 0.2.127 + Zig WASM C toolchain, install JS deps + Playwright browsers (all under `.local/**`), regenerate WASM bindings (idempotent) |
| `just install-rust` | install the pinned project-local Rust toolchain + wasm-bindgen CLI under `.local/toolchains` (idempotent) |
| `just check-versions` | verify active Node `24.15.0` and pnpm `11.2.1` exactly (fails before install; the pinned tools are provisioned under `.local`) |
| `just ensure-wasm-bindgen` | install the exact pinned wasm-bindgen CLI `0.2.127` under `.local/toolchains` if absent/wrong (idempotent) |
| `just build-wasm` | regenerate the checked-in wasm-bindgen bindings (`scripts/build-wasm.sh`); refuses a mismatched CLI |
| `just check` | pinned versions, fmt, clippy, dependency policy, **all** Rust workspace tests (incl. `vault-wasm`), WASM build, TS check, web tests, prod web build, generated-drift check |
| `just test-workspace` | `cargo test --workspace` — every Rust workspace test, including `vault-wasm` |
| `just test-core` | `vault-core` + `api-types` tests |
| `just test-services` | `node-gateway` + `guardian` config/health tests |
| `just test-web` | Vitest unit/component tests |
| `just build-web` | TypeScript check + Vite production build |
| `just web-dev` | run the Vite dev server |
| `just gateway-dev` | run `node-gateway` (dev build) |
| `just guardian-dev` | run `guardian` (dev build) |
| `just e2e` | real-browser Playwright test at 390×844 |
| `just check-deps` | verify the explicit allowed dependency-edge policy (DESIGN.md §7.1) |
| `just test-deps` | automated negative probes proving `check-deps` rejects forbidden edges |
| `just test-versions` | automated negative probes proving pinned-version checks refuse mismatches |
| `just validate-isolation` | host-isolation proof: run builds under a sanitized hostile PATH and assert NO host-global directory is written (before/after byte+mtime snapshot) |
| `just test-isolation` | focused probes for the portable host-isolation snapshotter (Node stdlib, run only by the repository-pinned Node under `.local`) + a static guard that owned scripts never reintroduce GNU-only `find -printf` / `md5sum` / `stat -c` or an ambient python3/node snapshot invocation |
| `just fmt-check`, `just lint`, `just typecheck-web`, `just check-generated-drift` | narrower gates used by `check` |

Task 001 commands (`inquisition-install`, `regtest-start`, `regtest-status`,
`regtest-smoke`, `regtest-stop`, `regtest-clean`, `test-smoke-pure`) are
preserved unchanged.

Task 007 commands (`wasm-c-toolchain-install`, `wasm-c-toolchain-check`,
`test-wasm-secp`) provision and verify the pinned project-local Zig WASM C
toolchain used to compile rust-bitcoin's bundled secp256k1 C library to WASM.
See [docs/wasm-c-toolchain.md](wasm-c-toolchain.md).

## Health contract

Both services expose `GET /healthz` returning versioned JSON from `api-types`
(the same `HealthResponse` DTO — the versioned health contract — so no DTO is
duplicated). The two services differ in how they fill the `core_version` and
`capabilities` fields, because they differ in what they embed:

`node-gateway` (Regtest):

```json
{
  "schema": "ctv-vault-health",
  "version": 1,
  "service": "node-gateway",
  "status": "ok",
  "network": "regtest",
  "core_version": "0.1.0",
  "capabilities": ["health", "workspace-bootstrap"],
  "time": "1786464723s"
}
```

`guardian` (Signet):

```json
{
  "schema": "ctv-vault-health",
  "version": 1,
  "service": "guardian",
  "status": "ok",
  "network": "signet",
  "core_version": "0.1.0",
  "capabilities": ["core-version", "wasm-bridge", "workspace-bootstrap"],
  "time": "1786464723s"
}
```

- **guardian** embeds `vault-core`, so its `core_version`/`capabilities` are the
  real values sourced from `vault-core` (one source of truth).
- **node-gateway** does **not** link `vault-core` (DESIGN.md §7.1: `node-gateway
  ──> api-types` only), so its `core_version` reports the gateway's own build
  version and its `capabilities` describe the gateway shell (health + bootstrap),
  not vault-core's. The JSON shape is identical because both use the shared
  `api_types::health` builder and `HealthResponse` — the contract is preserved
  without broadening the dependency graph.

## WASM boundary

`vault-wasm` exposes a real `wasm-bindgen` package. `just build-wasm` runs
`cargo build -p vault-wasm --target wasm32-unknown-unknown --release` and then
`wasm-bindgen --target web` into `apps/web/src/wasm/generated/`. The web app
imports those bindings and displays the shared core version/capabilities value
sourced from `vault-core` — this is a real Rust→WASM→browser round trip, not a
mock.

### Generated artifacts policy

The files under `apps/web/src/wasm/generated/` (the `.js`, `.d.ts`, and `.wasm`
binding) are **checked in** so a fresh checkout can build and run the browser
without a Rust toolchain. They are treated as build outputs that must stay in
sync with the Rust sources: `just check` runs `just build-wasm` and then
`scripts/check-generated-drift.sh`, which fails if regenerating would change any
tracked file. Keep them in sync by running `just build-wasm` and committing the
result whenever `vault-wasm`/`vault-core` change.

## Browser storage

The web shell persists the selected test network in `localStorage` under the key
`ctv-vault.network` and restores it on reload. Only `regtest`/`signet` are valid;
unknown values fall back safely to `regtest`. There is no mainnet value anywhere.

## Adding a new crate or web feature

- **New crate**: add it under `crates/` (library) or `services/` (binary) and list
  it in the root `Cargo.toml` `[workspace] members`, then add its allowed edges to
  the policy in `scripts/check-deps.sh` (and this table). Dependencies must point
  inward: never on another service or the web app. Per DESIGN.md §7.1,
  `node-gateway` may depend only on `api-types`/`axum`/`tokio` (not `vault-core`),
  while `guardian` may use `vault-core`. Run `cargo test`, `just fmt-check`,
  `just lint`, and `just check-deps`.
- **New service**: reuse `api-types` DTOs rather than redefining them; the shared
  health DTO comes from `api-types`. Only services that embed the core (like
  `guardian`) call `vault-core` for its version/capabilities; a service that must
  not link the core (like `node-gateway`) reports its own build version instead.
- **New web feature**: put it in `apps/web/src` and consume capabilities through
  `vault-wasm` (WASM) and generated API types, not by reimplementing Rust logic in
  TypeScript. Add a Vitest test under `src/**/*.test.*` and, when it touches the
  browser, a Playwright spec under `apps/web/e2e`.
- After any Rust change that alters the WASM surface, run `just build-wasm` and
  commit the regenerated bindings.

## Known limitations

- Services expose only `/healthz`; the RPC facade, watches, SSE, broadcast,
  faucet, and guardian signing are future tasks (DESIGN.md §26.5–26.6).
- `vault-core` exposes only version/capabilities; no wallet/CTV logic yet.
- The web app is a foundation shell, not the final visual design (DESIGN.md §21).
