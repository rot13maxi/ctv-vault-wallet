# Task 009 — graph-specific live Regtest harness

A repeatable, application-independent harness that starts its **own clean
Bitcoin Inquisition Regtest node** and drives the **compiled** two-stage
transaction graph (from `vault_core::graph::compile_two_stage_graph`) through
real consensus validation. It proves the graph's begin/advance/cancel branches
and its materialized txids/outpoints/hashes against the live node, independent
of the wallet application.

One-command entry point:

```text
just regtest-graph-live
```

It exits nonzero on the first missing assertion and writes a complete versioned
report to `.local/regtest/last-graph-live.json`.

## Prerequisites

- The pinned Bitcoin Inquisition binary. `run.sh` resolves (and, if absent,
  downloads + checksum-verifies + installs) the pinned Task 001 binary itself,
  so a fresh `just regtest-graph-live` does **not** require `just
  inquisition-install` to have been run first.
- The pinned Rust toolchain and `python3` (standard library only) and `just`.

## What it owns

- `infra/graph-live/**` — lifecycle + orchestration (this directory).
- `crates/vault-core/examples/graph-live-helper.rs` — a test-only Rust helper
  that compiles the graph with the **public** `vault_core::graph` API and builds
  signed script-path spends using only the compiled leaves/control blocks/
  template hashes (plus the `secp256k1` crate for signatures). It never
  re-implements BIP-119, leaf templates, or Taproot construction.
- `just regtest-graph-live`.
- This README.

It deliberately does **not** implement keys/storage/RPC services/UI, and adds no
RPC/filesystem/async/JSON dependency to production `vault-core`.

## Isolation and lifecycle

1. Uses the pinned Task 001 Inquisition binary (self-provisioned if absent).
2. **Preflights the dedicated ports READ-ONLY first** — before deleting or
   writing any report/datadir/work state. If a dedicated port is already bound,
   it aborts nonzero WITHOUT touching the report/datadir/workdir and never
   issues a stop to a foreign node (zero RPC stop).
3. Assigns each invocation a unique **run token** and occupies the report slot
   with a per-run NON-PASS "running" marker carrying that token, and installs
   signal/exit traps, **before** any installer/download or node setup — so a
   SIGTERM/failure in the early window can never retain or relabel an old PASS.
4. Tracks the owned node PID it started and only stops/deletes that owned node
   and its disposable datadir; a foreign listener is never stopped or deleted.
5. Runs the driver as a **managed background process** (tracked PID): on
   INT/TERM it kills and waits the driver, unconditionally deletes the report
   and its `.tmp` sibling, and exits 130/143.
6. Uses a dedicated temporary datadir and dedicated nonstandard RPC/P2P ports
   **19653/19654** (isolated from Task 001's 19543/19544 and Task 008's
   19643/19644).
7. Starts from a new chain and wallet on every invocation.
8. Preserves the final JSON report **only on success**: the driver must return 0
   AND the report must carry the current run token.
9. Running `just regtest-graph-live` twice from a stopped state produces two
   complete passes without manual cleanup.

## Lifecycle tests

- `just regtest-graph-live-lifecycle` — portable regression tests that need no
  node/binary. They prove: (a) a foreign-listener port collision aborts
  read-only (report/datadir/workdir sentries unchanged, no running marker,
  zero RPC stop); (b) a deterministic fake-driver **late-publication** SIGTERM
  kills+waits the driver and deletes report+.tmp even though a valid-token PASS
  report had been published (the driver never returned 0); and (c) an **early**
  SIGTERM likewise deletes report+.tmp and exits 143.
- `just regtest-graph-live-stale` — the original stale-report SIGTERM test
  (requires the pinned binary).

The lifecycle tests drive `run.sh` through its documented env test hooks
(default off): `GRAPH_LIVE_SKIP_NODE=1` skips binary/node/cargo-build setup,
and `GRAPH_LIVE_DRIVER=<path>` substitutes a deterministic fake driver
(`infra/graph-live/fake_driver.py`) that receives the same argument list.

## What it proves

- The full `Protected -> Cooling1 -> Cooling2 -> Spending` path, with the exact
  CSV boundary respected at both advance stages (reject before delay, reject one
  block before maturity, accept at maturity).
- Phone and guardian cancellation from every state pay exactly the compiled
  Safety output (primary) plus the standard 240-sat P2A.
- Node-decoded raw transactions/txids/sequences/outputs/weights/vsizes/scripts/
  control blocks/CTV hashes match the compiled graph.
- A mutation of each dependency class (amount, output script, output order,
  sequence, state outpoint, leaf script, control block) is rejected for the
  expected consensus or policy reason.

## Task 010 live manifest tie-in

In addition to the Task 009 evidence above, the harness now builds the
[manifest](../tasks/010-manifest.md) for the graph it funds: after funding the
Protected script and compiling the graph with the real confirmed outpoint, the
helper emits the manifest's `policy_id`, `vault_id`, `manifest_hash`, and the
canonical binary hex, and the driver asserts that the scriptPubKey obtained by
**recompiling** the manifest equals the scriptPubKey of the output the node
actually funded (identity is chain-anchored — import never trusts a stored
script). These fields are recorded in the report JSON under `evidence.manifest`
and summarized under `summary.manifestIdentity`.

## Task 011 signing tie-in

The live policy is now **genuinely seed-derived**: the withdrawal and
phone-cancel keys come from the frozen test mnemonic at `m/86'/1'/0'/3/0` and
`m/86'/1'/0'/4/0`, and the manifest's key origins are the real origins (real
master fingerprint, real paths). The guardian key stays a non-wallet key.

1. **Honest signing goes through `vault_core::signing`.** Every un-mutated case
   is produced by `vault_core::signing::sign_transition`; only the deliberate
   mutation cases keep a local witness construction (a hardened signer refuses
   to emit a mutated witness). The existing per-case assertions (helper txid ==
   compiled transition txid, helper template hash == compiled leaf template
   hash, signed/unsigned weight cross-checks against `decoderawtransaction`)
   all remain.
2. **`evidence.seedMatch`** — the derived master fingerprint, both derived
   x-only keys, and the `manifest_seed_match` outcome against the manifest the
   harness builds for the graph it funds (DESIGN.md §15.4 step 6, proven
   against a chain-anchored manifest).
3. **Per-case signing fields** — tapleaf hash, sighash, signature, witness item
   lengths, predicted witness weight, and predicted signed weight/vsize, with
   an assertion that predicted equals node-decoded for every accepted case.
4. **`evidence.p2aChild`** — the node funds a Latch-derived BIP-86 P2TR fee
   source at `m/86'/1'/0'/5/0`; the harness plans a CPFP child for the
   node-confirmed begin transaction with `plan_p2a_child`, signs it **entirely
   inside `vault-core`** with `sign_p2a_child` (no
   `signrawtransactionwithwallet`), submits the package, and records the plan
   figures, the predicted and node-reported weight/vsize, and the accepted
   package result.
5. **`summary.signing`** — `casesSigned`, `witnessWeightsMatched`,
   `txidsInvariant`, `seedMatch`, `p2aChildAccepted`.

Live txid invariance is proven for every accepted case: the txid the node
reports for the *signed* broadcast transaction equals the txid the compiler
predicted for the *unsigned* template (the on-chain form of the central
invariant of this task).
