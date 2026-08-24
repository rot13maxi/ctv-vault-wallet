# Task 008 — Live CTV script conformance harness

## Objective

Build a small, repeatable harness that starts its own clean Bitcoin Inquisition
Regtest node and proves the wallet's CTV/Tapscript leaves independently of the
application stack. It must execute the complete happy withdrawal path, execute
every cancellation branch, and deliberately attempt invalid spends from every
state. A green unit test is not sufficient: node acceptance, rejection, mining,
and exact Script failure reasons are the product of this task.

The one-command entry point is:

```text
just regtest-ctv-conformance
```

It exits nonzero on the first missing assertion and writes a complete report to
`.local/regtest/last-ctv-script-conformance.json`.

## Prerequisites and ownership

- Requires accepted Tasks 001, 004, 005, and 007. Task 006 is not required:
  this harness tests CTV/Tapscript consensus behavior, not package economics.
- Owns `infra/ctv-conformance/**`, a narrowly scoped test-only Rust
  example/helper under `crates/vault-core/examples/`, its focused tests, the
  `just regtest-ctv-conformance` recipe, and its README documentation.
- The helper must consume the public BIP-119, script-template, and deterministic
  Taproot APIs. It must not copy a second "valid" implementation of those
  algorithms. Deliberate negative cases may mutate serialized fields or witness
  elements after construction.
- Do not implement the production transaction-graph compiler, wallet keys,
  storage, RPC service, guardian service, or UI.
- Do not add RPC, filesystem, async, JSON, or process dependencies to production
  `vault-core`. Test-only orchestration may use Python's standard library and a
  Rust example using the crate's already allowed Bitcoin/secp256k1 dependencies.
- Follow `AGENTS.md`: use repository-local tools or pinned Docker containers;
  never install or depend on host-global build packages.

## Isolation and lifecycle contract

1. Use the Task 001 pinned, checksum-verified Inquisition binary.
2. Use a dedicated temporary datadir and dynamically reserved or dedicated
   nonstandard RPC/P2P ports. Never attach to, mine on, stop, or delete another
   task's node.
3. Start from a new chain and wallet on every invocation.
4. Install signal/exit traps before starting the node. Success and every failure
   path stop the node, remove the disposable datadir, and prove both ports free.
5. Preserve only the final JSON evidence report under ignored `.local/` state.
6. Running the command twice from a stopped state produces two complete passes
   without manual cleanup.

## Canonical live graph

Use fixed test-only phone, guardian, and safety-destination keys and a fixed
two-stage policy. Amounts and fees are deterministic and high enough that relay
policy never obscures Script results. Every transition transaction is version 3
and includes the standard 240-satoshi P2A output at vout 1, but CPFP planning is
outside this harness.

The harness creates enough separately funded copies of each state to exercise
every branch without double-spend ambiguity:

```text
Protected
  ├─ Begin (phone signature + CTV) ─▶ Cooling 1
  ├─ Phone cancel ─────────────────▶ fixed Safety destination
  └─ Guardian cancel ──────────────▶ fixed Safety destination

Cooling 1
  ├─ Advance after CSV (phone signature + CTV) ─▶ Cooling 2
  ├─ Phone cancel ──────────────────────────────▶ fixed Safety destination
  └─ Guardian cancel ───────────────────────────▶ fixed Safety destination

Cooling 2
  ├─ Advance after CSV (phone signature + CTV) ─▶ Spending
  ├─ Phone cancel ──────────────────────────────▶ fixed Safety destination
  └─ Guardian cancel ───────────────────────────▶ fixed Safety destination
```

At minimum, prove these accepted flows on the real node:

1. the full `Protected → Cooling 1 → Cooling 2 → Spending` path, respecting the
   exact CSV boundary at both stages;
2. phone cancellation from Protected and every cooling stage;
3. guardian cancellation from Protected and every cooling stage; and
4. at least one valid CTV execution at input index 1 in a two-input transaction,
   so the executing-index commitment is exercised outside index zero.

Every accepted transaction is broadcast, mined, and independently queried back
from the node. Evidence records its raw hex, txid, wtxid, block hash/height,
input index, selected leaf role, script hex, control block, template preimage and
hash, outputs, sequence, weight/vsize, and node result.

## Required negative-spend matrix

Each rejection uses a fresh confirmed state output. Call `testmempoolaccept` and
assert `allowed: false`; do not treat a Python/Rust construction error as a node
rejection. Record the complete node reject reason and classify which Script or
policy rule failed.

### CTV commitments

From every distinct state/leaf shape, mutate at least one committed field. Across
the suite cover all of:

- transaction version and locktime;
- input count;
- every input sequence and executing input index;
- output count and order;
- next-state/spending/safety scriptPubKey;
- output amount, including the P2A value; and
- adding, removing, or moving the standard P2A output.

These must reach Script evaluation and be rejected specifically because the
committed template does not match `OP_CHECKTEMPLATEVERIFY`. A cancellation that
redirects even one satoshi away from the bucket's fixed safety destination is a
mandatory case.

### Signature and Taproot commitment

Prove node rejection for:

- missing, malformed, and wrong-key Schnorr signatures;
- a phone signature presented to a guardian-cancel leaf and vice versa;
- a one-bit script mutation;
- a one-bit control-block mutation;
- a script/control-block pair taken from a different state tree; and
- incorrect witness stack ordering.

The valid script-path witness order is shown explicitly in evidence and decoded
independently. No internal-key secret or key-path success case may exist for the
NUMS construction.

### CSV boundaries

For each advance stage, prove:

- rejection before the relative delay;
- rejection one block before maturity;
- acceptance at the exact BIP-68/BIP-112 boundary;
- rejection with the sequence disable flag;
- rejection with a time-based sequence type; and
- rejection when the transaction version is incompatible with CSV.

Block height—not sleep or wall-clock time—advances these cases.

## Evidence and failure semantics

The versioned JSON report contains:

- pinned Inquisition version and binary checksum;
- isolated datadir/port lifecycle results, without credentials;
- public identities, amounts, delays, and expected graph;
- one object per accepted and rejected case;
- exact node RPC result and expected/observed Script classification;
- confirmed block evidence for every happy-path transaction;
- a summary count by leaf role and failure class; and
- final node-stopped/ports-free assertions.

Human output ends with a concise line such as:

```text
CTV SCRIPT CONFORMANCE PASS: 7 accepted branches confirmed, 30 invalid spends rejected by expected rule
```

Do not normalize an unexpected reject reason into success. If policy prevents a
transaction from reaching Script evaluation, adjust the fixture so the intended
Script rule is actually exercised or fail with that distinction visible.

## Implementation criteria

1. Valid scripts, template hashes, Taproot trees, and control blocks come only
   from the accepted public core APIs.
2. Test-only private keys never appear in production APIs, manifests, or checked
   recovery fixtures and are loudly labeled Regtest-only.
3. Schnorr signatures use the correct BIP-341 script-path sighash, leaf hash,
   prevout amounts/scripts, and `SIGHASH_DEFAULT` witness encoding.
4. Node-decoded weight, vsize, outputs, sequences, scripts, and witness agree
   with the helper's model.
5. All valid branches confirm; all invalid raw transactions are absent from both
   mempool and chain.
6. Re-running after an injected mid-run failure leaves no node or port behind.
7. Existing Task 001 smoke, focused Tasks 004/005 tests, and root `just check`
   remain green.
8. The harness has no dependency on the web app, gateway, guardian service,
   database, or application reducer.

## Fresh-agent behavioral validation

Use a clean detached worktree at the candidate commit. The fresh validator must:

1. run root `just check` and the focused Tasks 004/005 suites;
2. run `just regtest-ctv-conformance` twice, from stopped/ports-free state;
3. inspect the evidence schema and independently recount every case;
4. query the node while the harness is running (through a validator hook or
   pause) and independently decode representative begin, advance, phone-cancel,
   and guardian-cancel transactions;
5. independently recompute representative BIP-119 hashes and Taproot
   commitments without trusting the harness's reported values;
6. add at least one temporary output mutation not already named by a built-in
   case and prove the node rejects it for CTV;
7. independently exercise both CSV exact-boundary stages and distinguish
   non-final/policy failures from actual Script failures;
8. substitute a wrong signature and swapped control block directly in raw
   witness data and prove node rejection;
9. terminate the harness once mid-run and prove its node stops, disposable
   datadir is removed, and ports are free; and
10. leave the detached validation worktree clean and remove all live processes.

## Completion contract

- Commit atomically with a message beginning `test:`.
- Report accepted/rejected counts, representative txids and reject reasons, CSV
  boundary heights, evidence path/schema, rerun/crash-cleanup results, and known
  limitations.
