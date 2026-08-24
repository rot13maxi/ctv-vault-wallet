# Task 002 — Pinned monorepo and executable application shell

## Objective

Create the reproducible Rust, WebAssembly, service, and web workspace on which all
later independently delegated packages will build. This task establishes build
contracts and proves that every process can actually start; it does not implement
Bitcoin wallet or vault behavior.

## Required implementation

1. Create a Cargo workspace containing compileable packages at the design paths:

   - `crates/vault-core`
   - `crates/vault-wasm`
   - `crates/api-types`
   - `services/node-gateway`
   - `services/guardian`

   Package dependencies must follow `DESIGN.md`: no network/async/web/database
   dependencies in `vault-core`; `vault-wasm` may depend on `vault-core`; services
   may depend on `api-types`, and guardian may also depend on `vault-core`.

2. Pin the Rust toolchain used by the current host (`1.90.0`) with rustfmt, clippy,
   and `wasm32-unknown-unknown`. Commit `Cargo.lock`.

3. Create a pnpm workspace pinned to pnpm `11.2.1` and Node `24.15.0`. Commit the
   lockfile. Scaffold `apps/web` using React, TypeScript, and Vite without adding a
   heavy component framework.

4. `vault-wasm` must produce a real wasm-bindgen-compatible WebAssembly package and
   expose a trivial version/capabilities call sourced from `vault-core`; the web app
   must import and display that value. This proves the Rust-to-browser boundary is
   real rather than a mocked placeholder.

5. The web shell must be usable at a 390×844 viewport and visibly show:

   - product name;
   - `Prototype — test networks only` warning;
   - a Regtest/Signet selector, defaulting to Regtest;
   - the selected network after clicking either control;
   - the shared core version/capabilities value from WASM; and
   - no mainnet option or hidden mainnet configuration.

   Persist the selected test network in browser storage and restore it on reload.
   This is a foundation screen, not the final visual design.

6. Implement minimal Axum processes for `node-gateway` and `guardian` with only:

   - configurable bind address/port;
   - `GET /healthz` returning versioned JSON from shared `api-types`;
   - selected network restricted to `regtest` or `signet`; and
   - graceful Ctrl-C shutdown.

   Defaults: node gateway `127.0.0.1:3100`, guardian `127.0.0.1:3101`, Regtest.
   Passing `mainnet` must fail startup with a clear nonzero error.

7. Extend—not replace—the existing root `Justfile` with stable commands:

   - `just setup`
   - `just check`
   - `just test-core`
   - `just test-services`
   - `just test-web`
   - `just build-wasm`
   - `just web-dev`
   - `just gateway-dev`
   - `just guardian-dev`

   Existing Task 001 commands must continue working.

8. `just setup` must install/check the pinned Rust target and JavaScript dependencies,
   build generated WASM artifacts through a documented script, and be idempotent.

9. `just check` must run formatting/lint checks, Rust workspace tests, WASM build,
   TypeScript checking, web unit tests, and a production web build. It must detect
   uncommitted generated-artifact drift if generated WASM/TypeScript files are checked
   in; alternatively document why artifacts are always generated and ignored.

10. Add Playwright browser validation that launches the built or dev web app at a
    390×844 viewport, clicks Signet then Regtest, reloads after each selection, and
    verifies the selection persisted, the WASM value rendered, the warning remained,
    and no Mainnet control/text exists. The command must exercise a real browser.

11. Document workspace prerequisites, package ownership, ports, commands, generated
    artifacts, and how a later task adds a new crate or web feature without bypassing
    the dependency direction.

## Constraints

- No wallet, key, CTV graph, database, RPC proxy, or guardian signing logic yet.
- No mainnet configuration.
- Do not weaken or rewrite the validated Task 001 harness.
- Do not commit `node_modules`, Cargo build output, downloaded browser binaries,
  generated local secrets, or `.local` runtime state.
- Avoid duplicate DTO definitions in services; health payloads come from `api-types`.
- Keep placeholder APIs deliberately small so later tasks do not inherit fake domain
  abstractions.

## Validation criteria

A fresh Pi validator must execute behavior rather than accept green tests:

1. Create a separate clean validation worktree at the candidate commit.
2. Run `just setup` twice and verify idempotence, pinned versions, installed WASM
   target, lockfiles, ignored build/runtime output, and no tracked-file drift.
3. Run `just check` and every narrower test command.
4. Run the compiled node gateway on port 3100 and guardian on 3101. Independently
   `curl` each `/healthz`, validate the JSON schema/version/service/network, send
   SIGINT, and prove each exits cleanly.
5. Start each service with `VAULT_NETWORK=signet` and verify Signet health. Start each
   with `VAULT_NETWORK=mainnet` and verify it exits nonzero without binding a port.
6. Start the web app and run the actual Playwright flow at 390×844. The validator must
   also manually inspect browser-visible text or a screenshot and confirm the WASM
   value is present, Signet/Regtest controls work across reloads, the prototype warning
   is visible, and Mainnet is absent.
7. Temporarily break one dependency-direction rule in the clean validation worktree
   or inspect Cargo metadata with a script to prove the architecture check would fail;
   restore the validation worktree afterward. Do not rely on a prose claim.
8. Run `just regtest-start`, `just regtest-status`, and `just regtest-stop` once to
   prove Task 001 commands were preserved. A full CTV smoke is not required for this
   task because Task 001 already owns it.
9. Confirm all servers/nodes are stopped, ports are free, tracked files are unchanged,
   and the candidate commit is clean.

Validation passes only if the services and real browser were exercised successfully.

## Completion contract

- Loop until the implementation and browser/service behaviors all work on this host.
- Commit all task changes atomically with a message beginning `build:`.
- Leave processes stopped and the implementation worktree clean.
- Report actual commands, health JSON, browser actions, commit hash, and limitations.
