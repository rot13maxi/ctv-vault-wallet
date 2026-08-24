# Task 004 — BIP-119 template hashing and consensus vectors

## Objective

Implement BIP-119 `DefaultCheckTemplateVerifyHash` once in `vault-core`, validate
it against pinned upstream vectors, and connect the Rust result to a transaction
actually accepted by Bitcoin Inquisition on Regtest.

## Prerequisite and ownership

- Base commit: accepted Task 002. Task 001 provides the Regtest harness.
- Owns `crates/vault-core/src/bip119.rs`,
  `crates/vault-core/tests/bip119_vectors.rs`,
  `crates/vault-core/tests/fixtures/bip119/**`, and
  `crates/vault-core/examples/ctv-hash.rs`.
- May make wiring-only changes to `vault-core/src/lib.rs`, Cargo manifests,
  lockfile, `Justfile`, and README.
- Do not implement scripts, Taproot trees, graph/policy/signing, fees, package
  planning, RPC, or WASM bindings.
- Production code stays deterministic and contains no filesystem, clock,
  network, async, or RPC dependency.

## Frozen public interface

```rust
pub const OP_CHECKTEMPLATEVERIFY_BYTE: u8 = 0xb3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CtvHashError {
    TooManyInputs { input_count: usize },
    TooManyOutputs { output_count: usize },
}

pub fn default_check_template_preimage(
    transaction: &bitcoin::Transaction,
    executing_input_index: u32,
) -> Result<Vec<u8>, CtvHashError>;

pub fn default_check_template_verify_hash(
    transaction: &bitcoin::Transaction,
    executing_input_index: u32,
) -> Result<[u8; 32], CtvHashError>;

pub fn default_check_template_verify_hash_hex(
    transaction: &bitcoin::Transaction,
    executing_input_index: u32,
) -> Result<String, CtvHashError>;
```

The hex function returns lowercase preimage-hash byte order, with no reversal.

Provide:

```text
cargo run -q -p vault-core --example ctv-hash -- <raw-tx-hex> <input-index>
```

It prints only the 64-character hash on stdout and exits nonzero with a useful
error for malformed hex/transaction or an input index outside the `u32` domain.

## Consensus algorithm

The preimage is exactly:

```text
i32_le(version)
u32_le(lock_time)
[sha256(concat(consensus_serialize(script_sig))), iff any scriptSig is nonempty]
u32_le(input_count)
sha256(concat(u32_le(sequence)))
u32_le(output_count)
sha256(concat(consensus_serialize(txout)))
u32_le(executing_input_index)
```

- Final hash is untagged SHA-256.
- Omit the scriptSig-hash field completely when all scriptSigs are empty.
- ScriptSigs include CompactSize length in their consensus serialization.
- Outputs use exact Bitcoin consensus serialization.
- Counts and input index are fixed-width little-endian `u32`, not CompactSize.
- Prevouts and witnesses are not committed.
- Preserve all signed version bits.
- Serialize the caller-supplied `u32` index without comparing it to the input
  count. Consensus execution supplies the current (therefore valid) input index,
  but the BIP's pure hash function and official vectors intentionally cover
  arbitrary `u32` values, including values larger than `vin.len()`.
- Never panic on caller input.
- Do not depend on an opcode display name.

## Vector and test requirements

1. Vendor every official BIP-119 `ctvhash.json` vector needed by this algorithm,
   recording source URL, exact upstream revision, license/provenance, and SHA-256.
2. Cover empty/nonempty scriptSig sets, one/multiple inputs and outputs,
   CompactSize boundary script lengths, negative/positive versions, nonzero
   locktime, and executing indices zero/nonzero.
3. Mutate version, locktime, scriptSig presence/content, input count, each
   sequence, output count, output amount/script, and executing input index.
4. Prove committed mutations change the hash.
5. Prove prevout-only and witness-only mutations do not change it.
6. Check exact preimage bytes as well as final hashes.
7. Official vector cases whose index exceeds input count still hash exactly to
   their published result.
8. CLI output agrees with public API and fixtures.
9. `vault-core` builds natively and for `wasm32-unknown-unknown`.
10. Existing Python harness tests remain unchanged and pass.

## Fresh-agent behavioral validation

Use a clean detached worktree at the candidate commit. The fresh validator must:

1. Run focused tests and root `just check`.
2. Inspect vector provenance, count, upstream revision, and checksum.
3. Write a temporary independent Python implementation from the BIP definition,
   not by porting the Rust source, and compare at least 25 deterministic generated
   transactions, including nonempty scriptSigs, multiple inputs at indices zero
   and one, and a CompactSize boundary.
4. Independently prove prevout/witness mutations preserve the result and that
   output amount/script, sequence, version, locktime, and input-index mutations
   alter it.
5. Run `just regtest-clean`, `just regtest-start`, and `just regtest-smoke`.
6. Read `.local/regtest/last-smoke.json`, feed its actual accepted parent raw hex
   to the Rust example, and prove the result equals its committed template hash.
7. Independently query Inquisition to prove the valid CTV parent/child confirmed
   and the altered output was rejected specifically by
   `OP_CHECKTEMPLATEVERIFY`.
8. Pass malformed hex and an integer outside the `u32` domain to the CLI and
   prove nonzero exits; pass an in-domain index larger than the transaction's
   input count and prove it returns the official pure-function hash.
9. Stop the node, prove ports free, and leave the worktree clean.

## Completion contract

- Commit atomically with a message beginning `core:`.
- Report vector revision/checksum, cross-language results, live Regtest txids,
  and limitations.
