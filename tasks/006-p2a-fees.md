# Task 006 — P2A, exact fee arithmetic, and CPFP package planning

## Objective

Implement pure `vault-core` primitives for standard 240-satoshi P2A outputs,
exact transaction/package fee arithmetic, deterministic construction of an
unsigned version-3 CPFP child, and parent/child topology validation. Prove the
planner through real Bitcoin Inquisition Regtest package relay and replacement.

Zero-satoshi ephemeral-dust anchors are explicitly out of scope.

## Prerequisite and ownership

- Base commit: accepted Task 002. Task 001 provides Inquisition Regtest.
- No sibling core task is required; live validation may use an independently
  wallet-signed v3 parent rather than CTV.
- Owns `crates/vault-core/src/fees.rs`,
  `crates/vault-core/src/package.rs`, focused tests/fixtures, and an explicitly
  ignored Regtest integration test/helper.
- May make wiring-only edits to `lib.rs`, Cargo manifests/lockfile, `Justfile`,
  and README.
- Do not implement CTV, Taproot trees, graph/key/policy/signing logic, general
  coin selection, or production RPC/network code.
- Production core uses checked integer arithmetic only—no float BTC/feerates,
  clock, filesystem, async, or RPC dependency.

## Frozen constants and fee interface

```rust
pub const P2A_SCRIPT_PUBKEY_BYTES: [u8; 4] = [0x51, 0x02, 0x4e, 0x73];
pub const STANDARD_P2A_VALUE_SAT: u64 = 240;
pub const STANDARD_P2A_VOUT: u32 = 1;
pub const TRUC_VERSION: i32 = 3;
pub const MAX_P2A_CHILD_VSIZE: u64 = 1_000;
pub const RBF_NO_LOCKTIME_SEQUENCE: u32 = 0xffff_fffd;

pub fn p2a_script_pubkey() -> bitcoin::ScriptBuf;
pub fn transaction_weight_wu(tx: &bitcoin::Transaction) -> Result<u64, FeeError>;
pub fn transaction_vsize(tx: &bitcoin::Transaction) -> Result<u64, FeeError>;
pub fn transaction_fee_sat(
    total_input_value_sat: u64,
    tx: &bitcoin::Transaction,
) -> Result<u64, FeeError>;

pub struct PackageFeeQuote {
    pub parent_vsize: u64,
    pub child_vsize: u64,
    pub package_vsize: u64,
    pub target_sat_per_vbyte: u64,
    pub required_package_fee_sat: u64,
    pub parent_fee_sat: u64,
    pub required_child_fee_sat: u64,
}

pub fn quote_parent_child_fee(
    parent_vsize: u64,
    child_vsize: u64,
    parent_fee_sat: u64,
    target_sat_per_vbyte: u64,
) -> Result<PackageFeeQuote, FeeError>;
```

The package formula is exactly:

```text
package_vsize = ceil(parent_weight/4) + ceil(child_weight/4)
required_package_fee = package_vsize * integer_target_sat_per_vbyte
required_child_fee = max(0, required_package_fee - parent_fee)
```

Each transaction is rounded independently before addition.

## Frozen planning interface

```rust
pub struct ConfirmedP2trFeeSource {
    pub outpoint: bitcoin::OutPoint,
    pub value_sat: u64,
    pub script_pubkey: bitcoin::ScriptBuf,
    pub confirmations: u32,
}

pub struct P2aChildPlanRequest {
    pub parent: bitcoin::Transaction,
    pub parent_input_value_sat: u64,
    pub fee_sources: Vec<ConfirmedP2trFeeSource>,
    pub change_script_pubkey: bitcoin::ScriptBuf,
    pub target_sat_per_vbyte: u64,
    pub minimum_package_sat_per_vbyte: u64,
    pub minimum_change_sat: u64,
}

pub struct P2aChildPlan {
    pub unsigned_child: bitcoin::Transaction,
    pub selected_fee_sources: Vec<bitcoin::OutPoint>,
    pub parent_fee_sat: u64,
    pub child_fee_sat: u64,
    pub change_sat: u64,
    pub expected_signed_child_weight_wu: u64,
    pub expected_signed_child_vsize: u64,
    pub package_vsize: u64,
    pub effective_target_sat_per_vbyte: u64,
}

pub fn plan_p2a_child(request: P2aChildPlanRequest)
    -> Result<P2aChildPlan, PackagePlanError>;

pub fn validate_parent_child_package(
    parent: &bitcoin::Transaction,
    signed_child: &bitcoin::Transaction,
) -> Result<(), PackagePlanError>;
```

Use typed errors that distinguish arithmetic overflow, outputs exceeding inputs,
zero target, wrong parent/child version, parent input count, missing/duplicate or
wrong-index/value/script P2A, empty/unconfirmed/non-P2TR/duplicate/conflicting fee
sources, insufficient liquidity, uneconomical change, child over 1,000 vB,
invalid package relationship, and nonempty P2A scriptSig/witness.

## Deterministic planning rules

1. Parent is version 3, has exactly one input, and exactly one standard P2A at
   vout 1 worth 240 sat with script `51024e73`.
2. Effective target is `max(target, minimum_package)` and is nonzero.
3. Consume fee-source candidates in caller order; record selected outpoints in
   that order.
4. Each source has at least one confirmation and a P2TR scriptPubKey.
5. Reject duplicate sources and collision with the parent's input.
6. Child is version 3, locktime zero, and input zero spends parent vout 1.
7. P2A input scriptSig and witness are empty. Following inputs spend selected
   confirmed sources. Every sequence is `0xfffffffd`.
8. Child has exactly one change output to the requested script.
9. Predict weight by inserting one 64-byte `SIGHASH_DEFAULT` witness item for
   each selected P2TR key-spend fee input while keeping the P2A witness empty.
10. Add sources until change is at least `minimum_change_sat`; never return an
    outputless child.
11. Account for every child input exactly:
    `child_input_total = 240 + sum(selected fee-source values)`,
    `change_sat = child_input_total - required_child_fee_sat`, and
    `child_fee_sat = child_input_total - sum(child outputs)`. The 240-sat anchor
    is spendable input value; it must not disappear from change arithmetic or be
    silently donated as extra fee.
12. Fail if no economical change remains or predicted signed vsize exceeds 1,000.
13. Package validation checks actual signed child version, relationship, input
    ordering, topology, empty P2A scriptSig/witness, and BIP-141 weight vsize for
    this planner's restricted P2TR key-spend shape. BIP-431's policy limit is
    sigop-adjusted vsize; without prevout metadata this pure function cannot
    enforce that generically, so Inquisition remains authoritative for TRUC
    policy and real fee-source signatures.

## Implementation criteria

1. P2A script is exactly `51024e73` and standard value/index are enforced.
2. Golden fixtures include Task 001's node-confirmed 418-WU/105-vB parent and
   602-WU/151-vB child. Use that child only as a weight/vsize fixture: Task 001's
   smoke donates the 240-sat anchor into fee, so it is not the planner's canonical
   fee/change arithmetic example.
3. Weight tests cover legacy, SegWit marker/flag, empty P2A witness stack, one
   64-byte P2TR witness, CompactSize boundaries, and non-multiple-of-four weight.
4. Prove package vsize is the sum of separately rounded vsizes.
5. Quote parent fee above/equal/below required package fee.
6. Planner covers one/multiple sources, insufficient liquidity, dust change,
   zero target, overflow, duplicates, unconfirmed/non-P2TR sources, wrong parent
   version/input count/anchor index/value/script, duplicate anchors, and >1,000 vB.
7. Identical requests produce byte-identical transactions/plans.
8. Modeled signed weight equals an actual 64-byte P2TR witness transaction.
9. Nonempty P2A scriptSig/witness is rejected.
10. Native/WASM builds and Task 001 smoke remain green.
11. An ignored real Regtest test/helper creates, signs, submits, replaces, and
    confirms a planner-built package without introducing RPC into production core.

## Fresh-agent behavioral validation

Use a clean detached worktree. The validator must:

1. Run focused tests and root `just check`.
2. Independently calculate stripped/full size, weight, and vsize for the golden
   parent/child; compare Rust, fixtures, and Inquisition decoding. Explicitly
   prove marker/flag is not counted as base bytes.
3. Independently calculate three package quotes, including a pair where combined
   weight rounding differs from sum-of-vsizes rounding.
4. Exercise failures for parent v2, anchor at vout 0, anchor 239/241 sat, wrong
   script, and duplicate anchors.
5. Exercise zero confirmations, P2WPKH source, duplicate/conflicting outpoints,
   insufficient value, and overflow-sized values.
6. Start fresh Inquisition Regtest and run the ignored live integration helper.
7. The live flow creates confirmed wallet-controlled P2TR fee UTXOs; constructs
   and wallet-signs a v3 one-input parent with normal vout 0 and P2A vout 1;
   plans a low-target child; signs only its fee-source input; proves P2A scriptSig
   and witness remain empty; compares predicted/node weight; calls
   `testmempoolaccept` and `submitpackage`; and proves both enter mempool.
8. Plan/sign a higher-fee child spending the same P2A and fee source, submit the
   replacement package, and prove the old child leaves mempool.
9. Mine and prove parent/new child confirm; verify child <=1,000 vB and node fee
   data meets the target.
10. Run Task 001 smoke, stop the node, prove ports free, and leave git clean.

## Completion contract

- Commit atomically with a message beginning `core:`.
- Report exact fixture weights, package quotes, live txids/replacement evidence,
  and limitations.
