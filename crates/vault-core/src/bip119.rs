//! BIP-119 `OP_CHECKTEMPLATEVERIFY` (`CTV`) default template hash.
//!
//! This module implements the `DefaultCheckTemplateVerifyHash` exactly as
//! specified by [BIP-119] (https://github.com/bitcoin/bips/blob/master/bip-0119.mediawiki).
//! It is deliberately deterministic and free of any filesystem, clock,
//! network, async, or RPC dependency so it compiles unchanged to
//! `wasm32-unknown-unknown` and is safe to share across every service.
//!
//! The template hash commits to the *spend*, not the *inputs*: prevouts and
//! witnesses are intentionally not committed, so the same template hash can
//! be satisfied by any input pointing at the funded output. Every field that
//! is committed (version, lock time, scriptSigs, input count, sequences,
//! output count, outputs, and the executing input index) is serialized in
//! fixed-width little-endian form as described by the BIP.
//!
//! ## Preimage
//!
//! ```text
//! i32_le(version)
//! u32_le(lock_time)
//! [sha256(concat(consensus_serialize(script_sig))), iff any scriptSig is nonempty]
//! u32_le(input_count)
//! sha256(concat(u32_le(sequence)))
//! u32_le(output_count)
//! sha256(concat(consensus_serialize(txout)))
//! u32_le(executing_input_index)
//! ```
//!
//! The final hash is the untagged SHA-256 of that preimage. The `scriptSig`
//! and `txout` "consensus serialization" forms include each element's
//! CompactSize length prefix (so `scriptSig` length changes and output
//! script lengths are committed too). Counts and the executing input index are
//! `u32` little-endian, never CompactSize.
//!
//! ## Executing input index
//!
//! The `u32` executing input index is serialized as supplied, **without**
//! comparing it to the number of inputs. Consensus execution supplies the
//! current (therefore valid) input index, but BIP-119's pure hash function is
//! defined for arbitrary `u32` values, and the official vectors deliberately
//! include `spend_index` values larger than the transaction's input count. The
//! frozen Task 004 interface therefore requires every in-domain `u32` index —
//! including indices greater than or equal to `vin.len()` — to hash exactly to
//! its official result. The function never panics on caller input.

use bitcoin::consensus::encode;
use bitcoin::hashes::hex::DisplayHex;
use bitcoin::hashes::sha256;
use bitcoin::hashes::Hash;

/// The `OP_CHECKTEMPLATEVERIFY` opcode byte, historically `OP_NOP4`.
///
/// This is the raw consensus byte; it must never depend on an opcode display
/// name from a library.
pub const OP_CHECKTEMPLATEVERIFY_BYTE: u8 = 0xb3;

/// Errors returned while computing the default check-template-verify hash.
///
/// The only failure modes are the (in practice unreachable) input/output count
/// overflows past the `u32` domain. Any caller-supplied `u32` executing index
/// is serialized as-is and never fails; count overflows are produced before
/// any hashing so the caller can be confident an over-large transaction never
/// panics and never silently wraps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CtvHashError {
    /// The transaction has more inputs than can be represented in a `u32`.
    /// (Impossible for any real, relayable Bitcoin transaction.)
    TooManyInputs {
        /// The number of inputs in the transaction.
        input_count: usize,
    },
    /// The transaction has more outputs than can be represented in a `u32`.
    /// (Impossible for any real, relayable Bitcoin transaction.)
    TooManyOutputs {
        /// The number of outputs in the transaction.
        output_count: usize,
    },
}

/// Return the BIP-119 default check-template-verify preimage for
/// `executing_input_index`.
///
/// The preimage bytes are returned verbatim (exactly the serialization
/// described by the BIP) so tests can check the preimage independently of the
/// final hash. The executing index is serialized as a little-endian `u32`
/// without any bounds check against the input count.
pub fn default_check_template_preimage(
    transaction: &bitcoin::Transaction,
    executing_input_index: u32,
) -> Result<Vec<u8>, CtvHashError> {
    let input_count = transaction.input.len();
    let output_count = transaction.output.len();

    // The count overflows are unreachable for any relayable transaction but
    // are part of the frozen error surface, so honour them rather than
    // silently wrapping.
    if input_count as u64 > u32::MAX as u64 {
        return Err(CtvHashError::TooManyInputs { input_count });
    }
    if output_count as u64 > u32::MAX as u64 {
        return Err(CtvHashError::TooManyOutputs { output_count });
    }

    let mut preimage = Vec::with_capacity(4 + 4 + 4 + 32 + 4 + 32 + 4 + 32 + 4);

    // i32_le(version) — preserve all signed version bits.
    preimage.extend_from_slice(&encode::serialize(&transaction.version));

    // u32_le(lock_time).
    preimage.extend_from_slice(&transaction.lock_time.to_consensus_u32().to_le_bytes());

    // The optional scriptSigs hash is present iff ANY scriptSig is nonempty.
    // Each scriptSig contributes its CompactSize length prefix + bytes.
    if transaction
        .input
        .iter()
        .any(|input| !input.script_sig.is_empty())
    {
        let mut script_sigs_ser = Vec::new();
        for input in &transaction.input {
            script_sigs_ser.extend_from_slice(&encode::serialize(&input.script_sig));
        }
        preimage.extend_from_slice(&sha256::Hash::hash(&script_sigs_ser).to_byte_array());
    }

    // u32_le(input_count).
    preimage.extend_from_slice(&(input_count as u32).to_le_bytes());

    // sha256(concat(u32_le(sequence) for each input)).
    {
        let mut sequences_ser = Vec::with_capacity(input_count * 4);
        for input in &transaction.input {
            sequences_ser.extend_from_slice(&input.sequence.to_consensus_u32().to_le_bytes());
        }
        preimage.extend_from_slice(&sha256::Hash::hash(&sequences_ser).to_byte_array());
    }

    // u32_le(output_count).
    preimage.extend_from_slice(&(output_count as u32).to_le_bytes());

    // sha256(concat(consensus_serialize(txout) for each output)).
    {
        let mut outputs_ser = Vec::new();
        for output in &transaction.output {
            outputs_ser.extend_from_slice(&encode::serialize(output));
        }
        preimage.extend_from_slice(&sha256::Hash::hash(&outputs_ser).to_byte_array());
    }

    // u32_le(executing_input_index) — serialized as supplied, no bounds check.
    preimage.extend_from_slice(&executing_input_index.to_le_bytes());

    Ok(preimage)
}

/// Return the BIP-119 default check-template-verify hash (untagged SHA-256 of
/// the preimage) as the raw 32 bytes in little-endian (preimage-hash) order.
pub fn default_check_template_verify_hash(
    transaction: &bitcoin::Transaction,
    executing_input_index: u32,
) -> Result<[u8; 32], CtvHashError> {
    let preimage = default_check_template_preimage(transaction, executing_input_index)?;
    Ok(sha256::Hash::hash(&preimage).to_byte_array())
}

/// Return the BIP-119 default check-template-verify hash as lowercase hex in
/// little-endian (preimage-hash) byte order, with no reversal.
pub fn default_check_template_verify_hash_hex(
    transaction: &bitcoin::Transaction,
    executing_input_index: u32,
) -> Result<String, CtvHashError> {
    let hash = default_check_template_verify_hash(transaction, executing_input_index)?;
    Ok((&hash[..]).to_lower_hex_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::script::ScriptBuf;
    use bitcoin::transaction::{Sequence, TxIn, TxOut, Version};
    use bitcoin::{Amount, OutPoint, Transaction, Txid};

    /// Build a small deterministic transaction for unit tests.
    fn sample_tx() -> Transaction {
        Transaction {
            version: Version(3),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence(0xffff_fffe),
                witness: bitcoin::Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            }],
        }
    }

    fn idx0(tx: &Transaction) -> Result<Vec<u8>, CtvHashError> {
        default_check_template_preimage(tx, 0)
    }

    #[test]
    fn opcode_byte_is_b3() {
        assert_eq!(OP_CHECKTEMPLATEVERIFY_BYTE, 0xb3);
    }

    #[test]
    fn empty_scriptsig_set_omits_scriptsig_field() {
        // With every scriptSig empty, the preimage must NOT contain the
        // scriptSigs hash. The preimage is exactly 4+4+4+32+4+32+4 = 84 bytes
        // (version, locktime, input count, seq hash, output count, out hash,
        // input index).
        let preimage = idx0(&sample_tx()).unwrap();
        assert_eq!(preimage.len(), 84);
    }

    #[test]
    fn nonempty_scriptsig_includes_scriptsig_field() {
        let mut tx = sample_tx();
        tx.input[0].script_sig = ScriptBuf::from_bytes(vec![0x51]);
        let preimage = idx0(&tx).unwrap();
        // Adds 32-byte scriptSigs hash.
        assert_eq!(preimage.len(), 84 + 32);
    }

    #[test]
    fn arbitrary_index_never_panics_and_hashes_exactly() {
        // The executing index is serialized as a u32 without comparing it to
        // vin.len(). Any in-domain index (including ones >= input count) must
        // hash to the deterministic result of that serialization.
        let tx = sample_tx();
        for index in [1u32, 2, 3, 100, 1_000_000, u32::MAX] {
            // No error: the pure function accepts every u32 index.
            let hash = default_check_template_verify_hash(&tx, index).unwrap();
            // The preimage tail is exactly the index little-endian.
            let preimage = default_check_template_preimage(&tx, index).unwrap();
            let tail: [u8; 4] = preimage[preimage.len() - 4..].try_into().unwrap();
            assert_eq!(u32::from_le_bytes(tail), index);
            assert_eq!(
                sha256::Hash::hash(&preimage).to_byte_array(),
                hash,
                "hash must be untagged SHA-256 of preimage for index {index}"
            );
        }
        // Distinct indices hash distinctly.
        assert_ne!(
            default_check_template_verify_hash(&tx, 0).unwrap(),
            default_check_template_verify_hash(&tx, 1).unwrap()
        );
        assert_ne!(
            default_check_template_verify_hash(&tx, 1).unwrap(),
            default_check_template_verify_hash(&tx, 2).unwrap()
        );
    }

    #[test]
    fn hash_is_untagged_sha256_of_preimage() {
        let tx = sample_tx();
        let preimage = default_check_template_preimage(&tx, 0).unwrap();
        let expected: [u8; 32] = sha256::Hash::hash(&preimage).to_byte_array();
        assert_eq!(
            default_check_template_verify_hash(&tx, 0).unwrap(),
            expected
        );
    }

    #[test]
    fn hex_is_lowercase_preimage_hash_order() {
        let tx = sample_tx();
        let hash = default_check_template_verify_hash(&tx, 0).unwrap();
        let hex = default_check_template_verify_hash_hex(&tx, 0).unwrap();
        assert_eq!(hex.len(), 64);
        // Lowercase and equal to the raw bytes rendered without reversal.
        let rendered: String = hash.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(hex, rendered);
        assert_eq!(hex, hex.to_lowercase());
    }

    #[test]
    fn mutated_committed_fields_change_the_hash() {
        let base = default_check_template_verify_hash(&sample_tx(), 0).unwrap();

        // version
        let mut tx = sample_tx();
        tx.version = Version(2);
        assert_ne!(base, default_check_template_verify_hash(&tx, 0).unwrap());

        // lock_time
        let mut tx = sample_tx();
        tx.lock_time = LockTime::from_consensus(123);
        assert_ne!(base, default_check_template_verify_hash(&tx, 0).unwrap());

        // input count
        let mut tx = sample_tx();
        tx.input.push(tx.input[0].clone());
        assert_ne!(base, default_check_template_verify_hash(&tx, 0).unwrap());

        // sequence
        let mut tx = sample_tx();
        tx.input[0].sequence = Sequence(0);
        assert_ne!(base, default_check_template_verify_hash(&tx, 0).unwrap());

        // output count
        let mut tx = sample_tx();
        tx.output.push(tx.output[0].clone());
        assert_ne!(base, default_check_template_verify_hash(&tx, 0).unwrap());

        // output amount
        let mut tx = sample_tx();
        tx.output[0].value = Amount::from_sat(2000);
        assert_ne!(base, default_check_template_verify_hash(&tx, 0).unwrap());

        // output script
        let mut tx = sample_tx();
        tx.output[0].script_pubkey = ScriptBuf::from_bytes(vec![0x52]);
        assert_ne!(base, default_check_template_verify_hash(&tx, 0).unwrap());

        // executing input index (two inputs, different index)
        let mut tx = sample_tx();
        tx.input.push(tx.input[0].clone());
        assert_ne!(
            default_check_template_verify_hash(&tx, 0).unwrap(),
            default_check_template_verify_hash(&tx, 1).unwrap()
        );
    }

    #[test]
    fn prevout_and_witness_mutations_do_not_change_hash() {
        let base = default_check_template_verify_hash(&sample_tx(), 0).unwrap();

        // prevout
        let mut tx = sample_tx();
        tx.input[0].previous_output = OutPoint {
            txid: Txid::from_byte_array([0x11; 32]),
            vout: 7,
        };
        assert_eq!(base, default_check_template_verify_hash(&tx, 0).unwrap());

        // witness
        let mut tx = sample_tx();
        tx.input[0].witness = bitcoin::Witness::from_slice(&[vec![1u8; 32]]);
        assert_eq!(base, default_check_template_verify_hash(&tx, 0).unwrap());
    }
}
