# Task 001 — Reproducible Bitcoin Inquisition Regtest harness

## Objective

Build the first executable project foundation: a locally pinned Bitcoin Inquisition
29.4 Regtest harness that proves BIP-119 CTV and BIP-433 P2A/package behavior with
real transactions accepted by the node.

This task must not scaffold the application, vault compiler, or UI. It owns only the
node lifecycle, deterministic smoke transaction construction, documentation, and the
stable root commands needed by later tasks.

## Required implementation

1. Add a root `Justfile` exposing at least:

   - `just inquisition-install`
   - `just regtest-start`
   - `just regtest-status`
   - `just regtest-smoke`
   - `just regtest-stop`
   - `just regtest-clean`

2. Pin Bitcoin Inquisition to `v29.4-inq`. Download a host-appropriate official
   release asset into a gitignored project-local cache and verify its published
   SHA-256 before extraction. Support the current `arm64-apple-darwin` host. Structure
   asset selection so Linux arm64/x86_64 and macOS x86_64 can be added or supported
   without changing lifecycle commands.

3. Use a project-local, gitignored Regtest datadir and explicit RPC/P2P ports that are
   unlikely to collide with a developer's normal Bitcoin node. Never use or modify the
default Bitcoin datadir or any binaries outside the repo root.

4. Start with deterministic Regtest-only configuration, RPC authentication, descriptor
   wallets, and CTV active. Startup must wait for RPC readiness and fail with useful
   diagnostics on timeout or a wrong binary/network.

5. `regtest-status` must machine-check and display:

   - Bitcoin Inquisition version/release identity;
   - `chain == regtest`;
   - current block height and RPC reachability; and
   - BIP-119/CTV activation or an equivalent executable CTV capability probe.

6. `regtest-smoke` must use the running node to exercise actual consensus and mempool
   behavior. It may use a Python standard-library helper, but no opaque precomputed raw
   transaction fixture. It must:

   - create/load a deterministic smoke wallet and mine spendable Regtest funds;
   - fund a SegWit output whose revealed witness script contains opcode byte `0xb3`
     and commits to a specific spend using the BIP-119 template hash;
   - prove a mutation of a CTV-committed field is rejected by `testmempoolaccept`;
   - broadcast the valid CTV spend as a version-3 transaction;
   - make that spend create a 240-satoshi P2A output with scriptPubKey `51024e73`;
   - construct a version-3 CPFP child that spends the P2A with empty scriptSig and no
     witness item for that input, adds confirmed wallet fee liquidity, and stays below
     1,000 vB;
   - exercise `testmempoolaccept` and `submitpackage` for the parent/child package;
   - assert both transactions enter the mempool, mine them, and assert both confirm;
   - write a structured evidence report under `.local/regtest/last-smoke.json` containing
     txids, raw transaction hex, CTV script/hash, mutation rejection, decoded P2A output,
     package results, and confirmation heights; and
   - print a concise human-readable PASS summary.

   If a small committed parent fee is required before package submission, that is
   acceptable. The test's purpose is to prove CTV, P2A spendability, version-3 policy,
   and package handling together, not to prove zero-satoshi ephemeral-dust policy.

7. Commands must be idempotent. Starting twice must not create duplicate nodes;
   stopping twice must be harmless; a smoke rerun must succeed without manually
   deleting state.

8. Add concise developer documentation for prerequisites, commands, pinned artifacts,
   directories/ports touched, evidence produced, and troubleshooting.

9. Add focused automated tests for pure transaction serialization/template hashing
   helpers. These tests support the real smoke run but do not replace it.

## Constraints

- Test networks only. Do not add mainnet configuration.
- Prefer POSIX shell plus Python 3 standard library for bootstrap/smoke portability.
- Do not depend on Docker Desktop for this task.
- Do not vendor release binaries or Regtest data.
- Do not weaken node policy or use `-acceptnonstdtxn` to make the smoke pass.
- Do not replace the CTV spend with `bitcoin-util evalscript`; the valid spend must be
  broadcast and mined on Regtest.
- Preserve `DESIGN.md` unless a factual correction is necessary and explained.

## Validation criteria

A fresh validation agent will run these behaviors rather than trusting the task's own
tests:

1. Confirm the worktree starts clean and inspect that cache/datadir paths are ignored.
2. Run `just regtest-clean`, then `just inquisition-install`; independently hash the
   downloaded archive or installed provenance and compare it with the official pinned
   digest.
3. Run `just regtest-start` twice. Confirm exactly one project node owns the configured
   RPC port and that the default Bitcoin datadir is untouched.
4. Run `just regtest-status`; independently query RPC to verify Regtest, version
   `29.4-inq`, and CTV availability.
5. Run the pure helper tests.
6. Run `just regtest-smoke` twice without cleaning. For each run, independently inspect
   `.local/regtest/last-smoke.json` and query the node to verify:

   - the funding output really commits to a witness script containing `b3`;
   - the mutated spend was rejected for script/template failure;
   - the valid parent is transaction version 3;
   - output index 1 is exactly 240 sat with script `51024e73`;
   - the CPFP spends that outpoint, is version 3, and has no P2A witness data;
   - `submitpackage` succeeded; and
   - both parent and child are confirmed in a mined block.

7. Stop twice, restart, rerun status, and verify persisted node state remains usable.
8. Run `just regtest-clean`, confirm only the project-local Regtest state/cache defined
   by the harness is removed, reinstall/start once more, and then stop cleanly.
9. Inspect scripts for hidden use of the system Bitcoin Core binary, default datadir,
   nonstandard-transaction bypasses, or hard-coded success output.

Validation passes only if all behavioral checks succeed. Green unit tests alone are
insufficient.

## Completion contract

- Loop on implementation and execution until every required command succeeds on the
  current host.
- Leave the node stopped but keep the downloaded verified cache so validation is fast.
- Leave the worktree clean by committing all task changes in one atomic commit with a
  message beginning `infra:`.
- In the final response, report commands actually run, the real CTV/P2A txids from the
  last successful smoke, and any remaining limitation. Do not merely summarize files.
