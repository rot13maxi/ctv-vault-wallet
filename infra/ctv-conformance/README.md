# Task 008 — live CTV/Tapscript script-conformance harness

A small, repeatable harness that starts its **own clean Bitcoin Inquisition
Regtest node** and proves the vault's CTV/Tapscript leaves independently of the
application stack. It executes the complete happy-withdrawal path, every
cancellation branch, and deliberately attempts invalid spends from every state.
Node acceptance, rejection, mining, and exact Script failure reasons are the
product of this task — a green unit test is not sufficient.

One-command entry point:

```text
just regtest-ctv-conformance
```

It exits nonzero on the first missing assertion and writes a complete versioned
report to `.local/regtest/last-ctv-script-conformance.json`.

## Prerequisites

- Task 001 pinned, checksum-verified Bitcoin Inquisition binary
  (`just inquisition-install`).
- The pinned Rust toolchain (any `just` recipe resolves it via
  `scripts/just-env.sh`).
- `python3` (standard library only) and `just`.

## What it owns

- `infra/ctv-conformance/**` — lifecycle + orchestration (this directory).
- `crates/vault-core/examples/ctv-conformance-helper.rs` — a narrowly scoped
  test-only Rust helper that consumes **only** the public `vault_core`
  BIP-119 (`bip119`), script-template (`scripts`), deterministic Taproot
  (`taproot`), and P2A/fee (`fees`) APIs. It never re-implements those
  algorithms. Signing uses the `secp256k1` crate over rust-bitcoin's BIP-341
  script-path sighash (leaf hash + prevouts only — no duplicated Taproot-tree
  construction).
- `just regtest-ctv-conformance` and `just test-ctv-conformance-pure`.
- This README.

It deliberately does **not** implement the production transaction-graph
compiler, wallet keys, storage, RPC service, guardian service, or UI. It adds
no RPC/filesystem/async/JSON/process dependency to production `vault-core`
(only `secp256k1`, an already-allowed dependency, is used by the helper).

## Isolation and lifecycle contract

1. Uses the Task 001 pinned, checksum-verified Inquisition binary.
2. Uses a dedicated temporary datadir (`.local/regtest/ctv-conformance/data`)
   and dedicated nonstandard RPC/P2P ports **19643/19644**. It never attaches
   to, mines on, stops, or deletes another task's node (Task 001 uses
   19543/19544).
3. Starts from a new chain and wallet on every invocation.
4. Installs signal/exit traps **before** starting the node. Success and every
   failure path stop the node, remove the disposable datadir, and prove both
   ports are free.
5. Preserves only the final JSON evidence report under ignored `.local/`.
6. Running `just regtest-ctv-conformance` twice from a stopped state produces
   two complete passes without manual cleanup.

## Canonical live graph

Fixed test-only phone/guardian/safety keys and a fixed two-stage policy
(`delayBlocks = 3`):

```text
Protected
  ├─ Begin (phone sig + CTV) ─▶ Cooling 1
  ├─ Phone cancel ────────────▶ fixed Safety destination
  └─ Guardian cancel ─────────▶ fixed Safety destination

Cooling 1
  ├─ Advance after CSV ───────▶ Cooling 2
  ├─ Phone cancel ────────────▶ fixed Safety destination
  └─ Guardian cancel ─────────▶ fixed Safety destination

Cooling 2
  ├─ Advance after CSV ───────▶ Spending
  ├─ Phone cancel ────────────▶ fixed Safety destination
  └─ Guardian cancel ─────────▶ fixed Safety destination
```

The harness proves, on the real node:

1. the full `Protected → Cooling1 → Cooling2 → Spending` path, respecting the
   exact CSV boundary at both stages (reject at 1 conf, reject at 2 conf,
   accept at the 3-conf boundary);
2. phone cancellation from Protected and every cooling stage;
3. guardian cancellation from Protected and every cooling stage; and
4. a valid CTV execution at **input index 1** in a two-input transaction
   (`index1-ok`).

Every accepted transaction is broadcast, mined, and independently queried back
from the node; evidence records its raw hex, txid, wtxid, block hash/height,
input index, leaf role, script hex, control block, template preimage and hash,
outputs, sequences, weight/vsize, and node result.

### Required negative-spend matrix

Each rejection uses a fresh confirmed state output and calls
`testmempoolaccept` (never a Python/Rust construction error), asserting
`allowed: false` and recording/classifying the exact node reject reason.

- **CTV commitments** (17 cases): mutate version, locktime, input count,
  sequence, executing input index, output count/order, next-state/spending/
  safety scriptPubKey, output amount (including P2A), and adding/removing/
  moving the P2A output. Each reaches Script and is rejected specifically by
  `OP_CHECKTEMPLATEVERIFY` (the signature still verifies — the committed
  template simply does not match).
- **Signature/Taproot commitment** (9 cases): missing/malformed/wrong-key
  Schnorr signatures, phone-vs-guardian key swaps, one-bit script and
  control-block mutations, a script/control-block pair from a different state
  tree, incorrect witness ordering, and a key-path spend attempt against the
  NUMS output (which has no key-path).
- **CSV boundaries** (per advance stage): reject before the delay, reject one
  block before maturity, accept at the exact BIP-68/BIP-112 boundary, reject
  with the sequence disable flag, reject with a time-based sequence type, and
  reject with a transaction version incompatible with CSV. Block height — not
  sleep/wall-clock — advances these cases.

### Summary

```text
CTV SCRIPT CONFORMANCE PASS: 10 accepted branches confirmed, 36 invalid spends rejected by expected rule
```

The 36 invalid spends = 17 CTV-commitment + 5 signature + 4 Taproot + 6
CSV-script + 4 CSV-policy boundary rejections. (Actual counts may differ from
the illustrative example in the task brief.)

## Commands

| Command | Purpose |
| --- | --- |
| `just regtest-ctv-conformance` | Build the helper, run the full live harness, write the evidence report. |
| `just test-ctv-conformance-pure` | Run the focused pure helper tests (no node): graph schema/counts, independent BIP-119 re-derivation, witness structure. |
| `python3 infra/ctv-conformance/conformance.py --help` | Driver options (normally invoked by `run.sh`). |
| `python3 -m unittest discover -s infra/ctv-conformance -p 'test_*.py' -v` | Run the focused tests directly. |

## Files

| Path | Purpose |
| --- | --- |
| `infra/ctv-conformance/run.sh` | Lifecycle: dedicated node, traps, cleanup, ports-free proof. |
| `infra/ctv-conformance/conformance.py` | RPC orchestration + evidence report. |
| `infra/ctv-conformance/bitcoin.conf` | Dedicated node configuration (ports 19643/19644). |
| `infra/ctv-conformance/test_conformance.py` | Focused pure tests (no node). |
| `crates/vault-core/examples/ctv-conformance-helper.rs` | Deterministic graph + signing helper (public APIs only). |

## Evidence report schema

`last-ctv-script-conformance.json` (version 1) contains:

- pinned Inquisition version / release / asset / SHA-256 (from the install
  provenance) and `chain == regtest`;
- isolated datadir/port lifecycle results (no credentials);
- public identities (phone/guardian x-only keys), amounts, delays, and the
  expected graph;
- one object per accepted and rejected case (raw hex, txid, wtxid, block
  hash/height, input index, leaf role, script, control block, template preimage
  + hash, outputs, sequences, weight/vsize, node result, expected vs observed
  classification);
- confirmed block evidence for every happy-path transaction;
- a summary count by leaf role and failure class; and
- final node-stopped/ports-free assertions (reported by `run.sh`).

## Troubleshooting

- **"a dedicated port (19643/19644) is already bound"**: another process owns a
  port. Free it and rerun; the harness refuses to start a second node.
- **A case reports an unexpected reject class**: the harness fails loudly
  rather than normalizing an unexpected reject reason into success. Inspect the
  evidence report and the node's exact `reject-reason`.
- **`regtest-ctv-conformance` leaves a node behind**: the EXIT trap stops the
  node, removes the datadir, and verifies both ports free. If you see a
  `bitcoind`, it was not started by this harness (check for a Task 001 node on
  19543/19544).

## Design constraints honored

- Test networks only; no mainnet configuration.
- Uses the pinned Task 001 binary; no host-global packages are installed.
- Node policy is not weakened; no `-acceptnonstdtxn`.
- No double-spend ambiguity: every case gets its own freshly funded, confirmed
  state output.
- The valid path is broadcast and mined (not replaced by `evalscript`).
