# Task 005 — Deterministic CTV scripts and Taproot trees

## Objective

Implement byte-exact begin, advance, and cancel leaf templates plus deterministic
Taproot tree/control-block construction using a fixed NUMS internal key.

This package proves script/tree determinism only. Transaction graph compilation,
sighashes, signing, and live script execution belong to later tasks.

## Prerequisite and ownership

- Base commit: accepted Task 002. No sibling core task is required.
- CTV hashes enter this package as opaque `[u8; 32]` values.
- Owns `crates/vault-core/src/scripts.rs`,
  `crates/vault-core/src/taproot.rs`, script/tree tests, and fixtures under
  `crates/vault-core/tests/fixtures/taproot/**`.
- May make wiring-only edits to `lib.rs`, Cargo manifests/lockfile, `Justfile`,
  and README.
- Do not implement BIP-119 hashing, transactions, sighashes, signing, graph or
  policy compilation, RPC, or node integration.

## Frozen script interface

```rust
pub const OP_CHECKTEMPLATEVERIFY_BYTE: u8 = 0xb3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptTemplateError { ZeroRelativeDelay }

pub fn begin_withdrawal_leaf(
    withdrawal_key: bitcoin::key::XOnlyPublicKey,
    template_hash: [u8; 32],
) -> bitcoin::ScriptBuf;

pub fn advance_leaf(
    relative_delay_blocks: u16,
    withdrawal_key: bitcoin::key::XOnlyPublicKey,
    template_hash: [u8; 32],
) -> Result<bitcoin::ScriptBuf, ScriptTemplateError>;

pub fn cancel_leaf(
    cancel_key: bitcoin::key::XOnlyPublicKey,
    panic_template_hash: [u8; 32],
) -> bitcoin::ScriptBuf;
```

Exact templates:

```text
begin/cancel:
  <32-byte xonly key> OP_CHECKSIGVERIFY
  <32-byte template hash> 0xb3

advance:
  <minimal positive script integer delay>
  OP_CHECKSEQUENCEVERIFY OP_DROP
  <32-byte xonly key> OP_CHECKSIGVERIFY
  <32-byte template hash> 0xb3
```

Delay zero is rejected. The `u16` input prevents disable/type/reserved BIP-68
bits at this layer.

## Frozen Taproot interface

```rust
pub const NUMS_INTERNAL_KEY_BYTES: [u8; 32] =
    hex!("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0");
pub const MAX_TAPROOT_LEAVES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum TapLeafRole {
    Begin,
    Advance { stage_index: u16 },
    Cancel { authority_id: String },
}

pub struct TapLeafSpec { pub role: TapLeafRole, pub script: bitcoin::ScriptBuf }

pub struct TapLeafCommitment {
    pub role: TapLeafRole,
    pub script: bitcoin::ScriptBuf,
    pub tapleaf_hash: bitcoin::taproot::TapLeafHash,
    pub control_block: Vec<u8>,
}

pub struct DeterministicTaproot {
    pub internal_key: bitcoin::key::XOnlyPublicKey,
    pub output_key: bitcoin::key::TweakedPublicKey,
    pub merkle_root: bitcoin::taproot::TapNodeHash,
    pub script_pubkey: bitcoin::ScriptBuf,
    pub leaves: Vec<TapLeafCommitment>,
}

pub enum TaprootBuildError {
    NoLeaves,
    TooManyLeaves { count: usize, maximum: usize },
    EmptyAuthorityId,
    DuplicateRole,
    DuplicateScript,
    InvalidNumsKey,
    BuilderFailure,
    MissingControlBlock,
}

pub fn nums_internal_key()
    -> Result<bitcoin::key::XOnlyPublicKey, TaprootBuildError>;

pub fn build_deterministic_taproot(leaves: Vec<TapLeafSpec>)
    -> Result<DeterministicTaproot, TaprootBuildError>;
```

Derives may be added where useful, but field names/error distinctions are stable.

## Deterministic tree rules

1. Leaf version is tapscript `0xc0`.
2. Canonical role order is Begin, Advance by numeric stage index, then Cancel by
   UTF-8 bytewise authority ID.
3. Reject duplicate roles, duplicate script bytes, and empty authority IDs.
4. Recursively split the canonical list into `floor(n/2)` left leaves and the
   remainder right leaves until one leaf remains.
5. Feed the resulting explicit depths into `TaprootBuilder` in canonical
   depth-first order; never use probability/Huffman tie behavior.
6. Returned leaves remain in canonical role order.
7. Every control block verifies its script against the returned output key.
8. At least one leaf is required, so Merkle root is never optional.
9. No API may accept, derive, or return an internal private key.

## Implementation criteria

1. Golden script hex for begin/cancel and advance delays 1, 16, 17, 128, 255,
   256, and 65535.
2. Exact CTV opcode byte is `b3`, independent of rust-bitcoin display aliases.
3. Keys and hashes are direct 32-byte pushes.
4. Script numbers use minimal positive encoding, including sign-padding edges.
5. NUMS bytes match the documented BIP-341 point and parse successfully.
6. Golden one-, two-, three-, four-, five-, and 128-leaf trees include output
   key, scriptPubKey, Merkle root, leaf hashes, and control blocks.
7. All permutations of at least five inputs produce identical bytes.
8. rust-bitcoin's commitment verifier accepts every returned control block.
9. Independent one-bit script/control-block mutations fail verification.
10. Empty, duplicate, oversized, and empty-authority inputs return typed errors.
11. Native and `wasm32-unknown-unknown` builds pass.
12. Source/fixtures contain no secret corresponding to the NUMS key.

## Fresh-agent behavioral validation

Use a clean detached worktree at the candidate commit. The validator must:

1. Run focused script/tree tests and root `just check`.
2. Decode golden script bytes independently and check opcodes/push lengths rather
   than trusting assembly formatting.
3. Decode each boundary delay as a Script integer and prove minimal encoding.
4. Call the public builder with at least 25 shuffled permutations and byte-compare
   output key, Merkle root, scripts, and control blocks.
5. Feed every returned script/control-block pair into rust-bitcoin's independent
   commitment verifier.
6. Flip bits in scripts and control blocks and prove verification fails.
7. Build a scratch downstream Rust consumer using only the public API to create
   one Begin and two Cancel leaves.
8. Independently recompute representative tapleaf hashes/Merkle roots and inspect
   the NUMS point; search for a corresponding private-key claim/material.
9. Confirm native/WASM compilation, no live processes, and a clean worktree.

A live spend is intentionally deferred: requiring it here would force this
independent package to duplicate BIP-119 hashing or signing logic it does not own.

## Completion contract

- Commit atomically with a message beginning `core:`.
- Report golden vector hashes, permutation/control-block results, and limitations.
