# Task 009 — Deterministic two-stage transaction graph compiler

## Objective

Implement the first production transaction-graph compiler in `vault-core`. Given
a fully explicit version-zero two-stage policy and a known Protected funding
outpoint, it must compile the complete finite CTV graph from terminal outputs
backward, then materialize every descendant outpoint and txid forward. The same
input must produce byte-identical transactions and commitments in native Rust and
WASM.

This task freezes the hard-coded two-stage graph used by the first application
slice. General policy schemas, bucket selection, manifest serialization, private
key derivation, signing, services, persistence, and UI are later tasks.

## Prerequisites and ownership

- Requires accepted Tasks 004, 005, 006, and 008.
- Owns `crates/vault-core/src/graph.rs`, focused fixtures/property tests, narrow
  public exports and generated WASM/API wiring, and a graph-specific Regtest
  validation helper if required.
- May make wiring-only edits to `lib.rs`, Cargo manifests/lockfiles, `Justfile`,
  checked generated bindings, and README developer documentation.
- Must consume the accepted public BIP-119, script-template, deterministic
  Taproot, and P2A/fee APIs. It must not copy those algorithms.
- Do not implement private keys, signatures, seed derivation, generic coin
  selection, RPC/service code, the reducer, a manifest JSON format, or the web
  application.
- Production `vault-core` remains deterministic and pure: no clock, randomness,
  filesystem, async, RPC, float arithmetic, or host-specific behavior.
- Follow `AGENTS.md`: repository-local pinned tools or pinned containers only;
  never install or depend on host-global packages.

## Frozen graph and policy

Version zero has exactly these states and transitions:

```text
Protected
  ├─ begin ───────────────▶ Cooling1
  ├─ phone_cancel ────────▶ Safety
  └─ guardian_cancel ─────▶ Safety

Cooling1
  ├─ advance ─────────────▶ Cooling2
  ├─ phone_cancel ────────▶ Safety
  └─ guardian_cancel ─────▶ Safety

Cooling2
  ├─ advance ─────────────▶ Spending
  ├─ phone_cancel ────────▶ Safety
  └─ guardian_cancel ─────▶ Safety
```

There are five distinct transaction templates: begin, two advances, and one
panic transaction per state. Phone and guardian cancellation leaves at a state
commit to the same panic template and differ only by authority key/control block.

Every template is version 3, locktime zero, one input with empty scriptSig, and
two outputs. Output zero is the next-state, Spending, or Safety value. Output one
is the standard 240-satoshi P2A output at vout 1. Begin and panic use
`RBF_NO_LOCKTIME_SEQUENCE`; each advance uses its exact BIP-68 block delay.
Executing input index is zero.

## Public input contract

Expose an owned, serializable request equivalent to:

```rust
pub struct TwoStageGraphRequest {
    pub network: bitcoin::Network,
    pub protected_outpoint: bitcoin::OutPoint,
    pub protected_amount_sat: u64,
    pub spending_script_pubkey: bitcoin::ScriptBuf,
    pub safety_script_pubkey: bitcoin::ScriptBuf,
    pub withdrawal_key: bitcoin::key::XOnlyPublicKey,
    pub phone_cancel_key: bitcoin::key::XOnlyPublicKey,
    pub guardian_cancel_key: bitcoin::key::XOnlyPublicKey,
    pub cooling1_delay_blocks: u16,
    pub cooling2_delay_blocks: u16,
    pub begin_fallback_fee_sat: u64,
    pub cooling1_advance_fallback_fee_sat: u64,
    pub cooling2_advance_fallback_fee_sat: u64,
    pub protected_panic_fallback_fee_sat: u64,
    pub cooling1_panic_fallback_fee_sat: u64,
    pub cooling2_panic_fallback_fee_sat: u64,
}

pub fn compile_two_stage_graph(
    request: TwoStageGraphRequest,
) -> Result<CompiledTwoStageGraph, GraphCompileError>;
```

Equivalent naming and nesting is allowed when it improves type safety. Fee and
amount fields remain integer satoshis. Delays are block-based and must encode as
valid nonzero BIP-68/BIP-112 values without disable or time flags.

## Public output contract

`CompiledTwoStageGraph` must make every consensus-relevant artifact inspectable:

- normalized input policy and network;
- Protected, Cooling1, and Cooling2 state records containing amount,
  scriptPubKey, P2TR address, output key, merkle root, and canonical leaves;
- each leaf's stable role, authority ID when applicable, exact script, tapleaf
  hash, control block, CTV preimage/hash, and expected script-path witness weight;
- begin, Cooling1 advance, Cooling2 advance, and three panic transaction records;
- each transaction's unsigned consensus bytes, txid, input outpoint/sequence,
  outputs, input amount, fallback fee, weight, and vsize;
- the terminal Spending and Safety scriptPubKeys and amounts; and
- all materialized future state outpoints.

Stable state/transition identifiers are required and must not depend on enum
debug/display text. Addresses must be derived for the requested network and must
round-trip to the exact scriptPubKey. No private key or signature field exists.

The graph type must expose enough structured data for a later canonical manifest
encoder without reparsing raw transactions. Presentation JSON is not yet an
identity format and must not be hashed as a vault ID in this task.

## Reverse compilation and txid materialization

Compilation order is consensus-visible and must be tested:

1. Validate the terminal Spending/Safety scripts, keys, delays, amounts, and
   fallback fees before constructing partial output.
2. Build the Cooling2 advance template paying Spending plus P2A; hash it and
   build Cooling2 with advance and two cancel leaves.
3. Build the Cooling1 advance template paying Cooling2 plus P2A; hash it and
   build Cooling1 with advance and two cancel leaves.
4. Build the begin template paying Cooling1 plus P2A; hash it and build
   Protected with begin and two cancel leaves.
5. Build one panic template for each state paying only that state's calculated
   Safety amount plus P2A; both cancel leaves at that state use its hash.
6. Starting with `protected_outpoint`, set each transaction input outpoint,
   compute its witness-independent txid, and propagate vout 0 to the next state.

If reverse construction requires template placeholders before parent txids are
known, the compiler must prove that replacing only prevouts leaves BIP-119 hashes
unchanged and then materialize final transactions exactly once. Returned hashes
must be recomputed from the returned final transactions.

## Amount and accounting rules

For a transition from state amount `A`:

```text
next_amount = A - transition_fallback_fee - 240
panic_amount = A - panic_fallback_fee - 240
```

Every subtraction and conversion uses checked arithmetic. The compiler rejects:

- zero or dust primary outputs under Bitcoin Core's standard threshold for the
  exact returned script;
- an amount unable to fund both outputs and the declared fee;
- zero/excessive/flagged delays;
- empty, unspendable, or network-inconsistent terminal destinations;
- duplicate authority keys or a withdrawal key reused as a cancel key;
- invalid P2A position/value/script, non-v3 templates, wrong sequence, or any
  internal hash/tree/outpoint inconsistency; and
- arithmetic, allocation, serialization, or index overflow.

Spending and Safety scripts may differ in type, but the graph must not infer
private ownership. Network consistency is enforced for address-bearing inputs;
raw scripts without an address are rejected in version zero so later UI/service
layers cannot present an unverifiable destination.

## Determinism and golden fixtures

Check in a human-inspectable golden fixture for one fixed Regtest graph. It must
contain request fields, every state/leaf, raw unsigned transactions, preimages,
hashes, txids/outpoints, amounts/fees, weights/vsizes, scripts, control blocks,
and addresses. A regeneration command may exist, but normal tests compare
against checked bytes and fail on drift.

Required tests include:

1. two identical requests produce byte-identical graph encodings;
2. native and WASM APIs return identical golden data;
3. independently recomputed txids, BIP-119 hashes, tapleaf hashes, merkle roots,
   output keys, addresses, fees, weights, and vsizes match every returned field;
4. every final transaction input spends the returned predecessor outpoint;
5. both cancel leaves at one state share a CTV hash while their scripts/control
   blocks differ;
6. changing each request field either changes the expected downstream dependency
   cone or returns a typed validation error;
7. changing only a prevout changes descendant txids but not the relevant CTV
   template hash;
8. boundary/property tests cover checked amounts, delays, script sizes, compact
   sizes, and dust thresholds without panics; and
9. checked generated Rust/WASM/API artifacts are drift-clean.

## Live Regtest behavior

Add or extend an application-independent test path so the golden compiler output
is exercised on the pinned Bitcoin Inquisition Regtest node. Test-only fixed keys
may sign script-path spends, but production graph APIs remain keyless.

The live path must fund the compiled Protected script and prove:

- the full begin → Cooling1 → Cooling2 → Spending path confirms at both exact CSV
  boundaries;
- phone and guardian cancellation from every state pay the exact compiled Safety
  output;
- node-decoded raw transactions, txids, sequences, outputs, weights, scripts,
  control blocks, and CTV hashes match the compiled graph; and
- at least one mutation of each dependency class (amount, output script/order,
  sequence, state outpoint, leaf/control block) is rejected for the expected
  consensus or policy reason.

Task 008's harness may consume the graph compiler to avoid a parallel fixture,
provided its existing complete 10-accepted/36-rejected contract and independent
lifecycle remain intact. Do not weaken or delete its negative cases.

## Fresh-agent behavioral validation

Use a clean detached worktree at the candidate commit. The validator must:

1. run fresh setup/isolation, root `just check`, browser E2E, and generated-drift
   gates through repository-pinned tools;
2. load the golden request and independently recompute every state dependency,
   amount, raw transaction, txid/outpoint, BIP-119 hash, Taproot commitment,
   address, fee, weight, and vsize without trusting compiler-reported derived
   fields;
3. create at least 100 deterministic varied valid policies plus invalid boundary
   cases and prove determinism, dependency-cone behavior, checked failures, and
   absence of panics;
4. compare native and actual browser/WASM results for the golden graph and a
   non-golden policy;
5. run the graph-specific live flow and Task 008 conformance twice on fresh
   Inquisition Regtest nodes;
6. query/decode representative transactions while live, exercise both exact CSV
   boundaries, and inject novel raw mutations not present in authored tests;
7. run Task 001 smoke and Task 006 package replacement, then prove all nodes,
   ports, temporary datadirs, and listeners are gone; and
8. leave the detached worktree clean and report strict PASS or FAIL with exact
   evidence.

## Completion contract

- Commit atomically with a message beginning `core:`.
- Report the golden graph's exact state amounts, scripts, CTV hashes, txids,
  weights/vsizes, CSV boundary heights, accepted/rejected Regtest evidence,
  native/WASM comparison, property-case count, and known limitations.
- A green self-authored suite is not acceptance. Integration occurs only after a
  different fresh Pi/Forge session passes the behavioral criteria.
