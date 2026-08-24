# CTV Vault Wallet — root command surface
#
# Task 001 recipes (Bitcoin Inquisition Regtest harness) are below; Task 002
# recipes (pinned Rust/WASM/service/web workspace) are added alongside them.
# Existing Task 001 commands are preserved and keep working.
#
# Host isolation (Task 002 bootstrap repair): every recipe line runs through a
# small prelude (scripts/just-env.sh) that resolves the repo root from its own
# path and puts the repository-local pinned toolchains FIRST on PATH:
#   * Node.js 24.15.0 + pnpm 11.2.1 (scripts/jsenv.sh, auto-provisioned)
#   * rustup/cargo/rustc 1.90.0 + wasm-bindgen CLI 0.2.127 (scripts/rust-env.sh,
#     provisioned by `just setup`/install-rust)
# and redirects Playwright browsers + pnpm/Corepack caches into the gitignored
# `.local/toolchains/**`. RUSTUP_HOME/CARGO_HOME are rooted under `.local`.
# scripts/just-env.sh also SANITIZES PATH (drops known host-global rust/node
# dirs) so a hostile/ambient PATH can never win and a not-yet-installed tool
# fails closed instead of silently using the host copy. No recipe depends on an
# ambient rustup/cargo/node/pnpm/wasm-bindgen on PATH.
set shell := ["bash", "-c", "source \"$PWD/scripts/just-env.sh\" && $0 -c \"$@\"", "bash"]

default:
    @just --list

# ---------------------------------------------------------------------------
# Task 001 — Bitcoin Inquisition Regtest harness
# ---------------------------------------------------------------------------

# Install/verify/extract the pinned Bitcoin Inquisition binary (idempotent).
inquisition-install:
    ./infra/install/inquisition.sh

# Start the project-local Regtest node (idempotent, waits for RPC readiness).
regtest-start:
    ./infra/regtest/start.sh

# Machine-check the running node: identity, chain, height, CTV activation.
regtest-status:
    ./infra/regtest/status.sh

# Run the live CTV + P2A package smoke against the running node.
regtest-smoke:
    ./infra/regtest/start.sh
    python3 infra/smoke/smoke.py

# Stop the project-local node (idempotent, harmless if already stopped).
regtest-stop:
    ./infra/regtest/stop.sh

# Remove only project-local Regtest state; keep the verified binary cache.
regtest-clean:
    ./infra/regtest/clean.sh

# Persistent local demo: Regtest node, gateway, guardian, and Vite UI.
demo:
	./infra/demo/demo.sh start
demo-status:
	./infra/demo/demo.sh status
demo-logs service lines="80":
	./infra/demo/demo.sh logs {{service}} {{lines}}
demo-stop:
	./infra/demo/demo.sh stop
demo-reset:
	./infra/demo/demo.sh reset
demo-mine blocks="1":
	./infra/demo/demo.sh mine {{blocks}}
demo-faucet address sats="100000":
	./infra/demo/demo.sh faucet {{address}} {{sats}}

# Run the pure serialization/template-hash unit tests (no node required).
test-smoke-pure:
    cd infra/smoke && python3 -m unittest discover -s . -p 'test_*.py' -v

# ---------------------------------------------------------------------------
# Task 008 — live CTV/Tapscript script-conformance harness
# ---------------------------------------------------------------------------

# Build the helper and run the live CTV/Tapscript script-conformance harness
# against its own dedicated clean Inquisition Regtest node. Writes
# .local/regtest/last-ctv-script-conformance.json and exits nonzero on the
# first missing assertion.
regtest-ctv-conformance:
    cargo build -p vault-core --example ctv-conformance-helper
    ./infra/ctv-conformance/run.sh

# Task 009 — run the compiled two-stage transaction graph against its own
# dedicated clean Inquisition Regtest node. Writes
# .local/regtest/last-graph-live.json and exits nonzero on the first missing
# assertion.
regtest-graph-live:
    cargo build -p vault-core --example graph-live-helper
    ./infra/graph-live/run.sh

# Task 009 — prove the graph-live stale-report lifecycle: a SIGTERM'd run must
# never retain or relabel an old PASS report (removed at start, atomic
# publication only on current success). Requires the pinned Inquisition binary.
regtest-graph-live-stale:
    ./infra/graph-live/test_stale_report.sh

# Task 009 — graph-live lifecycle regression tests (portable, no node/binary
# required): read-only preflight on a foreign-listener port collision (sentries
# unchanged, zero RPC stop) and deterministic fake-driver late-publication/
# early SIGTERM handling (kill+wait driver, delete report+.tmp, exit 143).
regtest-graph-live-lifecycle:
    ./infra/graph-live/test_lifecycle.sh

# Task 013 — node-gateway live Regtest harness. Starts its own dedicated
# Inquisition node (RPC 19663 / P2P 19664) and the gateway on HTTP 19665, and
# drives all fourteen endpoints plus a real reorg, a cursor gap refused as 409,
# and the TERM/SIGKILL teardown proofs. Writes
# .local/regtest/last-gateway-live.json and exits nonzero on the first missing
# assertion.
regtest-gateway-live:
    cargo build -p node-gateway
    ./infra/gateway-live/run.sh

# Task 013 — gateway-live lifecycle regression tests (portable, no node
# required): foreign-listener read-only abort, early/late-publication TERM,
# gateway TERM/KILL escalation, and leaked-port loud-nonzero exits.
regtest-gateway-live-lifecycle:
    ./infra/gateway-live/test_lifecycle.sh

# Task 014 — guardian live Regtest harness. Starts its own dedicated
# Inquisition node (RPC 19673 / P2P 19674), the gateway on HTTP 19675, and the
# guardian on HTTP 19676, and drives all twelve live phases: boot/identity,
# vault construction through the real graph, registration while the funding tx
# is unconfirmed (14 watch targets, 12 not-yet-created), protection/withdrawal
# through the CSV boundary, the two independent guardian cancellations with
# zero phone participation (including the §13.3 urgent case and the idempotent
# re-cancel), a real reorg, a forced gateway restart with the full
# reconciliation, the gateway-down failure surfaces, and the TERM/SIGKILL
# teardown proofs. Task 021 adds a thirteenth restart-and-resume phase: with a
# third vault in an in-flight withdrawal, it SIGTERMs the guardian, confirms
# the non-empty state log, restarts against the same state/audit/key paths,
# confirms GET /v1/vaults reports identical receipts/registeredAt/status, and
# cancels the in-flight vault with the REPLAYED pre-signed panic (a real
# testmempoolaccept/broadcast/confirmation), with the still-healthy vault
# continuing to monitor with no re-registration. Writes
# .local/regtest/last-guardian-live.json and exits nonzero on the first missing
# assertion.
regtest-guardian-live:
    cargo build -p node-gateway -p guardian
    cargo build -p vault-core --example graph-live-helper
    cargo build -p guardian --example guardian-live-helper
    ./infra/guardian-live/run.sh

# Task 014 — guardian-live lifecycle regression tests (portable):
# foreign-listener read-only abort on any of the four dedicated ports,
# early/late-publication TERM with all three owned processes killed, guardian
# TERM/KILL escalation, leaked-port loud-nonzero exits, and the teardown order
# (guardian before gateway before node).
regtest-guardian-live-lifecycle:
    ./infra/guardian-live/test_lifecycle.sh

# Focused pure tests for the conformance helper (no node required): validate
# the deterministic graph schema/counts and independently re-derive BIP-119
# template hashes and witness structure from the helper's raw transactions.
test-ctv-conformance-pure:
    python3 -m unittest discover -s infra/ctv-conformance -p 'test_*.py' -v

# ---------------------------------------------------------------------------
# Task 009 — deterministic two-stage transaction-graph compiler
# ---------------------------------------------------------------------------

# Regenerate the checked-in golden two-stage graph fixture (idempotent, writes
# crates/vault-core/tests/fixtures/graph/two_stage_golden.json). Emitted through
# the single consolidated graph-presentation encoder
# (vault_core::graph_presentation::graph_to_json) shared by the manifest JSON
# and the vault-wasm binding.
regenerate-graph-golden:
    cargo run -q -p vault-core --example graph-golden > crates/vault-core/tests/fixtures/graph/two_stage_golden.json

# Regenerate the checked-in golden manifest fixture (idempotent, writes
# crates/vault-core/tests/fixtures/manifest/two_stage_manifest_golden.json). The
# fixture carries the full manifest JSON document (including the advisory graph
# section), the canonical `M`/`P`/`F` hex + lengths, the three identifiers, and
# the byte-offset table for `M`.
regenerate-manifest-golden:
    cargo run -q -p vault-core --example manifest-golden > crates/vault-core/tests/fixtures/manifest/two_stage_manifest_golden.json

# Focused pure manifest tests (unit + golden fixture + property/boundary, no
# node). Runs the native manifest unit tests, the manifest golden fixture test
# (which independently re-derives P/F/M + the offset table + all three tagged
# hashes), ALL relevant vault-wasm manifest tests, and the real
# generated-browser/WASM manifest test (golden + non-golden + rejection parity)
# via the checked-in wasm-bindgen artifacts.
test-manifest:
    cargo test -p vault-core --lib manifest
    cargo test -p vault-core --test manifest_golden
    cargo test -p vault-core --test manifest_tests
    cargo test -p vault-wasm manifest
    pnpm --dir apps/web exec vitest run src/wasm/manifestWasm.test.ts

# Focused pure graph tests (unit + golden fixture + property/boundary, no node).
# Runs the native graph unit tests, the golden fixture test (which independently
# re-derives every field via the vault-core tests/support oracle), ALL relevant
# vault-wasm graph tests (including the WASM dust-boundary test, whose name
# carries the `graph_` prefix so the `graph` filter matches it), and the real
# generated-browser/WASM graph test (dust boundary + golden + non-golden parity)
# via the checked-in wasm-bindgen artifacts.
test-graph:
    cargo test -p vault-core --lib graph
    cargo test -p vault-core --test graph_golden
    cargo test -p vault-wasm graph
    pnpm --dir apps/web exec vitest run src/wasm/graphWasm.test.ts

# ---------------------------------------------------------------------------
# Task 011 — seed derivation, BIP-39/BIP-32, Taproot signing, witness finalization
# ---------------------------------------------------------------------------

# Regenerate the checked-in signing golden fixture (idempotent, writes
# crates/vault-core/tests/fixtures/signing/two_stage_signing_golden.json). The
# fixture carries the frozen test mnemonic's derivation table, the nine golden
# signatures over the Task 009 golden graph, the seed-match manifest + report,
# and the P2A child plan + signed child.
regenerate-signing-golden:
    cargo run -q -p vault-core --example signing-golden > crates/vault-core/tests/fixtures/signing/two_stage_signing_golden.json

# Focused pure signing tests (unit + golden + vectors + rejection + no-panic,
# no node). Runs the native keys/signing unit tests, the signing golden test
# (which recomputes every field through the public APIs and proves the six
# signed txids equal the Task 009 golden txids), the official BIP-39 vector
# test, the keys/signing rejection + determinism + property tests, ALL relevant
# vault-wasm signing tests, and the real generated-browser/WASM signing test
# (golden + non-golden + rejection parity) via the checked-in wasm-bindgen
# artifacts.
test-signing:
    cargo test -p vault-core --lib keys
    cargo test -p vault-core --lib signing
    cargo test -p vault-core --test signing_golden
    cargo test -p vault-core --test bip39_vectors
    cargo test -p vault-core --test keys_tests
    cargo test -p vault-core --test signing_tests
    cargo test -p vault-wasm signing
    pnpm --dir apps/web exec vitest run src/wasm/signingWasm.test.ts

# ---------------------------------------------------------------------------
# Task 012 — observation model and the pure chain-event reducer
# ---------------------------------------------------------------------------

# Regenerate the checked-in observation golden fixture (idempotent, writes
# crates/vault-core/tests/fixtures/observation/two_stage_observation_golden.json).
# The fixture carries the full rescan plans (from height 0 and 100000), the
# frozen nine-scenario per-event timelines reaching all fourteen view states,
# the CSV boundary tables for both stages, and the ignore-reason catalogue.
# Emitted through the single observation JSON encoder
# (vault_core::observation::{chain_event_to_json, summary_to_json,
# rescan_plan_to_json}); there is no second emitter anywhere.
regenerate-observation-golden:
    cargo run -q -p vault-core --example observation-golden > crates/vault-core/tests/fixtures/observation/two_stage_observation_golden.json

# Focused pure observation tests (unit + golden fixture + property/no-panic,
# no node). Runs the native observation unit tests, the observation golden test
# (which re-derives every scenario, the CSV boundary, the rescan plans, and the
# ignored catalogue via the public APIs), ALL relevant vault-wasm observation
# tests, and the real generated-browser/WASM observation test (golden +
# non-golden + ignore/rejection parity) via the checked-in wasm-bindgen
# artifacts.
test-observation:
    cargo test -p vault-core --test observation_tests
    cargo test -p vault-core --test observation_golden
    cargo test -p vault-wasm observation
    pnpm --dir apps/web exec vitest run src/wasm/observationWasm.test.ts

# ---------------------------------------------------------------------------
# Task 006 — P2A exact-fee primitives + CPFP package planner
# ---------------------------------------------------------------------------

# Focused pure unit tests for the P2A/fee/package planner (no node required).
test-p2a:
    cargo test -p vault-core

# Run the ignored live Inquisition Regtest package flow (low child, higher-fee
# replacement, mine/confirm) against the project-local node.
regtest-live:
    just regtest-start
    cargo test -p vault-core --test regtest_live -- --ignored --nocapture

# ---------------------------------------------------------------------------
# Task 002 — Pinned Rust/WASM/service/web workspace
# ---------------------------------------------------------------------------

# Install/check the pinned Rust toolchain + WASM target, JS deps, Playwright
# browser, and (re)generate the checked-in WASM bindings. Idempotent.
#
# Reproducibility contract: verifies EXACT pinned Node/pnpm BEFORE installing
# any JS dependencies, installs the exact pinned local Rust toolchain
# (rustup/cargo/rustc 1.90.0, rustfmt, clippy, wasm32 target) and the exact
# pinned wasm-bindgen CLI 0.2.127, the pinned local Zig WASM C toolchain, JS
# deps, and Playwright browsers (into .local/toolchains/playwright), then
# (re)generates the checked-in WASM bindings. Everything lives under
# .local/**. Idempotent; a fresh checkout with the pinned tools is
# reproducible and never uses ambient rustup/cargo/node/pnpm/wasm-bindgen.
setup:
    just check-versions
    just install-rust
    just ensure-wasm-bindgen
    just wasm-c-toolchain-install
    just wasm-c-toolchain-check
    just fetch-wasm-secp-deps
    pnpm install --frozen-lockfile
    pnpm --dir apps/web exec playwright install chromium
    just build-wasm
    just generate-api

# Provision the pinned project-local Rust toolchain (rustup/cargo/rustc 1.90.0,
# rustfmt, clippy, wasm32-unknown-unknown) + wasm-bindgen CLI 0.2.127 under
# `.local/toolchains/**` (idempotent; official pinned artifacts, SHA-256
# verified, RUSTUP_HOME/CARGO_HOME local).
install-rust:
    ./scripts/install-rust.sh

# Verify the active Node.js and pnpm are EXACTLY the pinned versions (fails
# before any dependency installation; does not install Node itself).
check-versions:
    ./scripts/check-node-pnpm.sh

# Install the exact pinned wasm-bindgen CLI if absent/wrong (idempotent).
ensure-wasm-bindgen:
    ./scripts/ensure-wasm-bindgen.sh

# ---------------------------------------------------------------------------
# Task 007 — pinned WASM C toolchain (Zig for rust-bitcoin/secp256k1)
# ---------------------------------------------------------------------------

# Install/verify the pinned project-local Zig WASM C toolchain (idempotent).
wasm-c-toolchain-install:
    ./scripts/wasm-c-toolchain-install.sh

# Prove the pinned toolchain identity/version and that it emits wasm32 objects.
wasm-c-toolchain-check:
    ./scripts/wasm-c-toolchain-check.sh

# Build the checked-in LOCKED probe crate (exact rust-bitcoin 0.32.102/secp)
# for wasm32 with --locked --offline in a clean temp build dir. Real offline.
test-wasm-secp:
    ./scripts/test-wasm-secp.sh

# Fetch the LOCKED probe-crate dependencies into the cargo cache (network is
# allowed here; this is the one step that populates the offline cache). After
# `just setup`, every probe/build run uses --locked --offline. Idempotent.
fetch-wasm-secp-deps:
    cargo fetch --locked --manifest-path scripts/wasm-c-toolchain/probe/Cargo.toml

# Deterministic toolchain probes: lock safety (pidless/PID-reuse/timeout), malicious
# archive rejection, corruption fail-closed (never executes/deletes), hostile PATH,
# concurrent installs, offline + native cargo. Never touches the real cache.
test-wasm-c-toolchain:
    ./scripts/test-wasm-c-toolchain.sh

# Generate the checked-in wasm-bindgen bindings for vault-wasm (idempotent).
# Refuses a wasm-bindgen CLI that is not the exact pinned version.
build-wasm:
    ./scripts/build-wasm.sh

# Regenerate the checked-in OpenAPI document and TypeScript client from the
# Rust DTOs (idempotent, deterministic).
generate-api:
    cargo run -p api-types --bin api-gen
    node scripts/generate-ts-client.mjs

# Regenerate API artifacts in an isolated temp dir and byte-compare them with
# the checked-in artifacts (no working-tree disturbance).
check-api-drift:
    ./scripts/check-api-drift.sh

# Rust DTO serialization/schema tests plus TypeScript fixture, decoder, and
# client contract tests.
test-api:
    cargo test -p api-types
    pnpm --dir apps/web exec vitest run src/api

# Opt-in live check: build both services and verify /healthz through the
# generated client (skipped by default web tests; requires built binaries).
verify-health:
    cargo build -p node-gateway -p guardian
    RUN_LIVE=1 pnpm --dir apps/web exec vitest run src/api/__tests__/health.live.test.ts

# Full fast gate: pinned JS toolchain, formatting, lint, dependency policy,
# ALL Rust workspace tests (including vault-wasm), WASM build, TypeScript check,
# web unit tests, production web build, and generated-artifact drift checks.
check:
    just check-versions
    just fmt-check
    just lint
    just check-deps
    just test-deps
    just check-web-deps
    just test-web-deps
    just test-versions
    just test-workspace
    just wasm-c-toolchain-check
    just test-wasm-secp
    just test-wasm-c-toolchain
    just build-wasm
    just typecheck-web
    just test-web
    just test-api
    just build-web
    just check-generated-drift
    just check-api-drift
    just test-isolation

# Verify workspace dependency direction via Cargo metadata (explicit allowed
# dependency-edge policy per package and per kind; DESIGN.md §7.1).
check-deps:
    ./scripts/check-deps.sh

# Automated negative probes for the dependency-direction policy (synthetic
# metadata; never touches real manifests).
test-deps:
    ./scripts/test-deps-policy.sh

# Verify apps/web ships EXACTLY the frozen runtime dependency set (react,
# react-dom, zod) -- HANDOFF.md's repeated "no new runtime dependencies in
# apps/web" invariant, machine-enforced rather than convention-only.
check-web-deps:
    ./scripts/check-web-deps.sh

# Automated negative probes for the apps/web runtime-dependency policy
# (synthetic package.json; never touches the real manifest).
test-web-deps:
    ./scripts/test-web-deps-policy.sh

# Automated negative probes for the pinned-version reproducibility contract.
test-versions:
    ./scripts/test-versions.sh

# Reproducible host-isolation proof: runs builds under a sanitized hostile PATH
# and asserts NO host-global directory (~/.rustup, ~/.cargo, ~/.cache, pnpm,
# Playwright, nvm, ...) is written (before/after byte+mtime snapshot). Uses the
# portable Node snapshotter run ONLY by the repository-pinned Node (never an
# ambient python3/node) so it runs on both Linux and stock macOS.
validate-isolation:
    ./scripts/validate-isolation.sh

# Focused probes for the portable host-isolation snapshotter: exercise the
# Node-stdlib snapshot path on the current host (determinism, size/mtime
# detection, absent-dir skip, --maxdepth, tricky filenames, symlinks,
# --max-mtime), prove the runtime resolves under .local and ambient fake
# python/node cannot win, and statically guard the owned bootstrap/Task007
# scripts against reintroducing GNU-only find -printf / md5sum / stat -c or an
# ambient python3/node snapshot invocation (unavailable on stock macOS).
test-isolation:
    ./scripts/test-isolation-portable.sh

# cargo fmt across the workspace (check only).
fmt-check:
    cargo fmt --all -- --check

# clippy across the workspace, all targets, warnings denied.
lint:
    cargo clippy --workspace --all-targets -- -D warnings

# ALL Rust workspace tests (every member, including vault-wasm).
# This is what `just check` runs so no workspace test is skipped.
test-workspace:
    cargo test --workspace

# Pure core + shared DTO tests (vault-core, api-types).
test-core:
    cargo test -p vault-core -p api-types

# Service unit tests (node-gateway, guardian config + health).
test-services:
    cargo test -p node-gateway -p guardian

# TypeScript checking for the web app (also covers vite/playwright configs).
typecheck-web:
    pnpm --dir apps/web exec tsc --noEmit -p tsconfig.json
    pnpm --dir apps/web exec tsc --noEmit -p tsconfig.node.json

# Web unit/component tests (Vitest).
test-web:
    pnpm --dir apps/web test

# Production web build (TypeScript check + Vite build).
build-web:
    pnpm --dir apps/web build

# Verify checked-in generated WASM/TS artifacts are up to date with Rust sources.
check-generated-drift:
    ./scripts/check-generated-drift.sh

# Start the web dev server (Vite).
web-dev:
    pnpm --dir apps/web dev

# Task 015 — opt-in live smoke: both real service binaries, no bitcoind. Builds
# the gateway + guardian, builds the web app, then runs the dedicated live-smoke
# Playwright project (apps/web/playwright.live.config.ts + e2e-live/), which
# starts both services on ephemeral ports with a throwaway guardian key, points
# the preview proxy at them, and proves: two origins/identities, route
# disjointness against the real services, the real provider identity
# (recomputed service id), two real SSE streams with distinct stream ids, a
# real 409 from each service refused independently, and the real
# monitoring_not_established registration refusal rendering. Writes
# .local/web/last-web-live-smoke.json and exits nonzero if either service port
# survives teardown. NOT part of `just check` or `just e2e`.
web-live-smoke:
    cargo build -p node-gateway -p guardian
    pnpm --dir apps/web build
    node apps/web/e2e-live/live-smoke.mjs

# Task 016 — opt-in live protect vertical: the project's first browser-driven
# live-chain lifecycle. Builds the gateway + guardian, builds the web app, then
# runs infra/protect-live/run.sh, which starts a real Inquisition Regtest node
# (RPC 19683 / P2P 19684, dedicated datadir), the real node-gateway (19685), the
# real guardian in allocate mode (19686), and the Vite preview (19687) that
# proxies /__gateway and /__guardian at them, then drives a real Chromium
# through the dedicated protect-live Playwright project
# (apps/web/playwright.protect.config.ts + e2e-protect-live/): zero-to-Protected
# on the real chain (create, real faucet funding, promotion, mined ladder),
# real guardian registration with a verifiable real receipt, the real step-4
# lost/re-register proof (guardian restart -> 404 unknown_watch), reload
# durability recomputed through real WASM, and the accept-mode
# allocation_mode_disabled fallback to a wallet-derived safety destination.
# Writes .local/web/last-web-live-protect.json and exits nonzero unless every
# owned process is stopped and all five ports are proven free. NOT part of
# `just check` or `just e2e`.
web-live-protect:
    cargo build -p node-gateway -p guardian
    pnpm --dir apps/web build
    ./infra/protect-live/run.sh

# Task 017 — opt-in live withdraw/cancel vertical: the project's first
# browser-driven live Withdraw/Cancel lifecycle. Builds the gateway + guardian,
# builds the web app, then runs infra/withdraw-live/run.sh, which starts a real
# Inquisition Regtest node (RPC 19693 / P2P 19694, dedicated datadir), the real
# node-gateway (19695), the real guardian in allocate mode (19696), and the Vite
# preview (19697) that proxies /__gateway and /__guardian at them, then drives
# a real Chromium through the dedicated withdraw-live Playwright project
# (apps/web/playwright.withdraw.config.ts + e2e-withdraw-live/): bootstrap to
# Protected, the fee reserve (derive + watch + two confirmed sources), the
# liquidity gate, a real `begin` package, the CSV boundary exactly, both
# cooling advances, the §13.3 urgent phone cancellation with the escalation
# ladder replacing an unconfirmed advance, the guardian's independent
# cancellation on a second vault (distinct leaf/txid), the guardian's proven
# inability to do the urgent case, the two-device unattributed alarm, a live
# speed-up, and reload durability mid-withdrawal.
# Writes .local/web/last-web-live-withdraw.json and exits nonzero unless every
# owned process is stopped and all five ports are proven free. NOT part of
# `just check` or `just e2e`.
web-live-withdraw:
    cargo build -p node-gateway -p guardian
    pnpm --dir apps/web build
    ./infra/withdraw-live/run.sh

# Task 018 — opt-in live recovery-kit vertical: export, reset, import, restore,
# and behavioral equivalence on a real chain. Builds the gateway + guardian,
# builds the web app, then runs infra/recovery-live/run.sh, which starts a real
# Inquisition Regtest node (RPC 19703 / P2P 19704, dedicated datadir), the real
# node-gateway (19705), the real guardian in allocate mode (19706), and the Vite
# preview (19707) that proxies /__gateway and /__guardian at them, then drives
# a real Chromium through the dedicated recovery-live Playwright project
# (apps/web/playwright.recovery.config.ts + e2e-recovery-live/): a real varied
# wallet (protected A, in-flight withdrawal B, awaiting-funding draft C,
# protected D begun after the export), a password-protected export through the
# real browser save flow, a pre-reset oracle, a real UI reset, a full restore
# into a genuinely fresh browser context, behavioral equivalence (counters
# never decreased, attribution preserved for B and correctly alarmed for D,
# guardian self-healed), and a watch-only import in a third fresh context with
# a different seed (every vault watch-only, signing structurally refused, no
# guardian registration).
# Writes .local/web/last-web-live-recovery.json and exits nonzero unless every
# owned process is stopped and all five ports are proven free. NOT part of
# `just check` or `just e2e`.
web-live-recovery:
    cargo build -p node-gateway -p guardian
    pnpm --dir apps/web build
    ./infra/recovery-live/run.sh

# Run the node gateway dev process (default 127.0.0.1:3100, Regtest).
gateway-dev:
    cargo run -p node-gateway

# Run the guardian dev process (default 127.0.0.1:3101, Regtest). Ensures a
# gitignored dev cancel key under .local/guardian/dev-key (generated on first
# run, reused afterwards so the guardian's service_id stays stable across dev
# restarts), then runs with GUARDIAN_KEY_FILE set. /healthz answers even with
# no gateway running.
guardian-dev:
    mkdir -p .local/guardian
    test -s .local/guardian/dev-key || node -e "require('fs').writeFileSync('.local/guardian/dev-key',Buffer.concat([Buffer.from([0x42]),require('crypto').randomBytes(31)]).toString('hex')+'\n',{mode:0o600})"
    GUARDIAN_KEY_FILE=.local/guardian/dev-key cargo run -p guardian

# Real-browser Playwright e2e at 390x844 against the built web app. Runs
# every spec under apps/web/e2e (network.spec.ts + the shared real-browser
# wasm-parity.spec.ts for graph/manifest/signing/observation).
e2e:
    just build-wasm
    pnpm --dir apps/web exec playwright test

# Real-browser WASM parity evidence only: runs just the shared wasm-parity spec
# (graph, manifest, signing, observation) in real Chromium against the built
# web app, proving each module is byte-identical to the checked-in native
# golden fixtures through the shipped `?url` asset loading path.
e2e-wasm-parity:
    just build-wasm
    pnpm --dir apps/web exec playwright test e2e/wasm-parity.spec.ts

# ---------------------------------------------------------------------------
# Task 019 — vault-core ingress bucketization and the deposit sweep
# ---------------------------------------------------------------------------

# Focused pure bucketization tests (unit + property + table + WASM parity, no
# node). Runs the native bucket tests (six-step table, compiler-monotonicity
# binary-search precondition, min-viable vs linear scan, value conservation,
# determinism, sweep-fee-estimation eight-case table, two-phase placeholder
# independence, sweep shape, compile_deposit value conservation, per-bucket
# policy divergence, DepositCompileError coverage), ALL relevant vault-wasm
# bucket tests (golden + rejection + native parity via the same JSON fixtures),
# and a wasm32-unknown-unknown build of the two new bindings (proving they
# genuinely compile for WASM, not just natively).
test-bucket:
    cargo test -p vault-core --test bucket_tests
    cargo test -p vault-wasm bucket
    cargo build -p vault-wasm --target wasm32-unknown-unknown

# Run the ignored live ingress-sweep Regtest harness against its OWN dedicated
# clean Bitcoin Inquisition Regtest node (RPC 19713 / P2P 19714). Writes the
# live evidence to stdout and exits nonzero on the first missing assertion; the
# harness stops its own node, proves both ports free, and removes its datadir
# on every success and failure path. Requires the pinned Inquisition binary
# (`just inquisition-install`) and is NOT part of `just check`.
regtest-bucket-live:
    cargo test -p vault-core --test bucket_live -- --ignored --nocapture

# ---------------------------------------------------------------------------
# Task 020 — ingress detection, deposit UX, and sweep signing
# ---------------------------------------------------------------------------

# Focused pure tests for the new web/state surface: the deposit-session engine
# (key-allocation batch contract, session issuance, detection idempotence,
# multi-input aggregation, the below-minimum path, the zero-bucket rule,
# sign_deposit_sweep validation, broadcast pre-check refusal, per-bucket
# reconciliation reuse, session rollup, change-output tracking), the schema
# v3->v4 migration, and the port-level bucketization/signing contracts.
test-deposit:
    pnpm --dir apps/web exec vitest run src/state/deposits.test.ts src/db/db.test.ts src/db/v2migration.test.tsx src/wasm/depositWasm.test.ts

# Task 020 — opt-in live ingress-deposit vertical: a browser-driven live
# Receive-to-Savings lifecycle. Builds the gateway + guardian, builds the web
# app, then runs infra/deposit-live/run.sh, which starts a real Inquisition
# Regtest node (RPC 19723 / P2P 19724, dedicated datadir), the real
# node-gateway (19725), the real guardian in allocate mode (19726), and the
# Vite preview (19727) that proxies /__gateway and /__guardian at them, then
# drives a real Chromium through the dedicated deposit-live Playwright project
# (apps/web/playwright.deposit.config.ts + e2e-deposit-live/): session
# issuance, multi-payment aggregation swept in one transaction, the
# below-minimum-then-topped-up path, per-bucket protection cross-checked
# on-chain, an ordinary begin/advance/cancel through the existing Withdraw
# vertical on a bucketization-produced vault, and the IngressChange output.
# Writes .local/web/last-web-live-deposit.json and exits nonzero unless every
# owned process is stopped and all five ports are proven free. NOT part of
# `just check` or `just e2e`.
web-live-deposit:
    cargo build -p node-gateway -p guardian
    pnpm --dir apps/web build
    ./infra/deposit-live/run.sh

# Task 025 — opt-in live Spending send vertical: a browser-driven live
# Receive-to-Spending + Send lifecycle, its own dedicated harness (the same
# one-harness-per-vertical pattern as Protect/Withdraw/Recovery/Deposit).
# Builds the gateway + guardian, builds the web app, then runs
# infra/send-live/run.sh, which starts a real Inquisition Regtest node
# (RPC 19733 / P2P 19734, dedicated datadir), the real node-gateway (19735),
# the real guardian in allocate mode (19736), and the Vite preview (19737)
# that proxies /__gateway and /__guardian at them, then drives a real Chromium
# through the dedicated send-live Playwright project
# (apps/web/playwright.send.config.ts + e2e-send-live/): receive to Spending
# funded and confirmed (Home balance updates), a partial send to a real
# second-wallet-derived external address with review fee/change matching the
# plan and on-chain verification, a vault fully withdrawn to `released`
# feeding the Spending balance automatically, a send-max spanning multiple
# input sources with zero change, and an over-balance send refused
# client-side.
# Writes .local/web/last-web-live-send.json and exits nonzero unless every
# owned process is stopped and all five ports are proven free. NOT part of
# `just check` or `just e2e`.
web-live-send:
    cargo build -p node-gateway -p guardian
    pnpm --dir apps/web build
    ./infra/send-live/run.sh
