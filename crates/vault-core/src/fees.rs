//! Pure P2A (BIP-433) and exact transaction/package fee arithmetic.
//!
//! Everything in this module is deterministic and uses checked integer
//! arithmetic only — no floats, clock, filesystem, async, or RPC (DESIGN.md
//! §7.1 / §13.2). It is the foundation for the package planner in [`crate::package`].
//!
//! Consensus weight is the BIP-141 definition: the witness-stripped
//! serialization *without* the SegWit marker/flag counted four times, plus the
//! two-byte marker/flag and the serialized witness data counted once. Each
//! transaction's integer vsize is `ceil(weight_wu / 4)`, the value the node
//! reports; the package is priced against the *sum* of each transaction's
//! individually rounded integer vsize (not one rounding of the combined weight).

use bitcoin::ScriptBuf;
use bitcoin::Transaction;

/// BIP-433 Pay-to-Anchor scriptPubKey payload bytes: `OP_1 <0x4e73>` (hex
/// `51024e73`). The 0x4e73 is a 32-bit NUMS point whose discrete logarithm is
/// unknown, so P2A outputs are keyless and any party may attach a CPFP child.
pub const P2A_SCRIPT_PUBKEY_BYTES: [u8; 4] = [0x51, 0x02, 0x4e, 0x73];

/// Standard non-dust value (in satoshis) of a P2A anchor output.
pub const STANDARD_P2A_VALUE_SAT: u64 = 240;

/// Standard output index of the P2A anchor output within a vault parent.
pub const STANDARD_P2A_VOUT: u32 = 1;

/// Topology-Restricted to Unconfirmed Children (TRUC / BIP-431) transaction
/// version used by vault parents and their P2A CPFP children.
pub const TRUC_VERSION: i32 = 3;

/// Maximum allowed virtual size (vBytes) of a P2A CPFP child.
pub const MAX_P2A_CHILD_VSIZE: u64 = 1_000;

/// Sequence signaling replaceability with no relative locktime. `0xfffffffd`
/// opts into RBF (BIP-125) while carrying a clear relative-locktime flag so it
/// is never interpreted as an nLockTime-relative lock.
pub const RBF_NO_LOCKTIME_SEQUENCE: u32 = 0xffff_fffd;

/// A typed error for the pure fee/weight interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeeError {
    /// An integer overflow occurred during checked arithmetic.
    Overflow,
    /// The sum of the transaction's outputs exceeds the declared total input
    /// value, so the computed fee would be negative.
    OutputsExceedInputs,
    /// The target feerate is zero and no fee can be quoted.
    ZeroTarget,
}

impl core::fmt::Display for FeeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            FeeError::Overflow => write!(f, "integer overflow in fee arithmetic"),
            FeeError::OutputsExceedInputs => write!(f, "outputs exceed inputs"),
            FeeError::ZeroTarget => write!(f, "target feerate is zero"),
        }
    }
}

impl std::error::Error for FeeError {}

/// Build the standard BIP-433 P2A scriptPubKey (hex `51024e73`).
pub fn p2a_script_pubkey() -> ScriptBuf {
    ScriptBuf::from_bytes(P2A_SCRIPT_PUBKEY_BYTES.to_vec())
}

/// Return whether a scriptPubKey is the standard P2A anchor script.
pub fn is_p2a_script(script: &ScriptBuf) -> bool {
    script.as_bytes() == P2A_SCRIPT_PUBKEY_BYTES
}

/// Consensus weight (in weight units) of a transaction.
///
/// This is the exact BIP-141 definition: the witness-stripped serialization
/// without the SegWit marker/flag counted four times, plus the two-byte
/// marker/flag and the serialized witness data counted once. It is the same
/// value the node reports in `decoderawtransaction`/`getrawtransaction`.
pub fn transaction_weight_wu(tx: &Transaction) -> Result<u64, FeeError> {
    // `base_size` is the witness-stripped size WITHOUT the marker/flag (i.e.
    // the txid serialization length). `total_size` adds the marker/flag and
    // the serialized witness data. Consensus weight = base*4 + (total-base).
    let base = u64::try_from(tx.base_size()).map_err(|_| FeeError::Overflow)?;
    let total = u64::try_from(tx.total_size()).map_err(|_| FeeError::Overflow)?;
    let witness_bytes = total.checked_sub(base).ok_or(FeeError::Overflow)?;
    base.checked_mul(4)
        .and_then(|stripped| stripped.checked_add(witness_bytes))
        .ok_or(FeeError::Overflow)
}

/// Integer virtual size (vBytes) of a transaction: `ceil(weight_wu / 4)`.
///
/// This is the value the node reports for `vsize`, and it is rounded
/// independently per transaction before any package pricing.
pub fn transaction_vsize(tx: &Transaction) -> Result<u64, FeeError> {
    Ok(transaction_weight_wu(tx)?.div_ceil(4))
}

/// Total fee (in satoshis) of a transaction given the declared total value of
/// all its inputs: `total_input_value_sat - sum(output values)`, using checked
/// arithmetic. Errors if outputs exceed inputs or arithmetic overflows.
pub fn transaction_fee_sat(total_input_value_sat: u64, tx: &Transaction) -> Result<u64, FeeError> {
    let mut output_sum: u64 = 0;
    for out in &tx.output {
        output_sum = output_sum
            .checked_add(out.value.to_sat())
            .ok_or(FeeError::Overflow)?;
    }
    total_input_value_sat
        .checked_sub(output_sum)
        .ok_or(FeeError::OutputsExceedInputs)
}

/// A package fee quote for a single parent/child pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackageFeeQuote {
    /// Parent integer vsize (already individually rounded).
    pub parent_vsize: u64,
    /// Child integer vsize (already individually rounded).
    pub child_vsize: u64,
    /// Sum of the separately rounded parent and child vsizes.
    pub package_vsize: u64,
    /// Target feerate in sat/vB applied to the package vsize.
    pub target_sat_per_vbyte: u64,
    /// `package_vsize * target_sat_per_vbyte` (checked integer arithmetic).
    pub required_package_fee_sat: u64,
    /// Fee already paid by the parent (from its committed inputs).
    pub parent_fee_sat: u64,
    /// `max(0, required_package_fee_sat - parent_fee_sat)` — the fee the child
    /// must add so the parent+child package meets the target feerate.
    pub required_child_fee_sat: u64,
}

/// Quote the parent/child package fee from each transaction's already-rounded
/// integer vsize.
///
/// ```text
/// package_vsize        = parent_vsize + child_vsize
/// required_package_fee = package_vsize * target_sat_per_vbyte
/// required_child_fee   = max(0, required_package_fee - parent_fee)
/// ```
pub fn quote_parent_child_fee(
    parent_vsize: u64,
    child_vsize: u64,
    parent_fee_sat: u64,
    target_sat_per_vbyte: u64,
) -> Result<PackageFeeQuote, FeeError> {
    if target_sat_per_vbyte == 0 {
        return Err(FeeError::ZeroTarget);
    }
    let package_vsize = parent_vsize
        .checked_add(child_vsize)
        .ok_or(FeeError::Overflow)?;
    let required_package_fee_sat = package_vsize
        .checked_mul(target_sat_per_vbyte)
        .ok_or(FeeError::Overflow)?;
    let required_child_fee_sat = required_package_fee_sat.saturating_sub(parent_fee_sat);
    Ok(PackageFeeQuote {
        parent_vsize,
        child_vsize,
        package_vsize,
        target_sat_per_vbyte,
        required_package_fee_sat,
        parent_fee_sat,
        required_child_fee_sat,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::blockdata::transaction::Version;
    use bitcoin::consensus;
    use bitcoin::hex::FromHex;
    use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness};

    /// Golden parent raw hex — Task 001's node-confirmed 418-WU / 105-vB
    /// version-3 CTV parent. The witness-stripped size is 95 bytes and the
    /// witness (marker/flag + one 34-byte CTV script item) is 38 bytes:
    /// `95*4 + 38 = 418`, `ceil(418/4) = 105`.
    const GOLDEN_PARENT_HEX: &str = "03000000000101f95ea15312dae9ca3588c89430fee4f534ec5ffc095a152f0128c24c699bfbd90100000000feffffff02600b0300000000001600142a8463521d5a0f512a5218f44be0aea8fdd6d0b0f0000000000000000451024e7301222064769e37b22accc8e62e6496d7d92a803ffeabb7982b8651df101321de31afccb300000000";
    const GOLDEN_PARENT_TXID: &str =
        "883c1d34bc5ac6c3e131c7cbf4b21b4d5ef3ce8ad88bcd4799b13f971c799f34";

    /// Golden child raw hex — Task 001's node-confirmed 602-WU / 151-vB
    /// version-3 CPFP child spending the P2A with an empty witness plus one
    /// P2WPKH wallet fee input (two witness items: DER signature + pubkey).
    const GOLDEN_CHILD_HEX: &str = "03000000000102349f791c973fb19947cd8bd88acef35e4d1bb2f4cbc731e1c3c65abc341d3c880100000000feffffff84927367de13d745df124b6eb692387d0834d3dbb04d962c08e7542a99f8db990000000000feffffff01f0ed052a010000001600149f215b722941063c9fd68b9687aaf4b19b5f14d30002473044022060bd99b49368e0a5eab7408d320ba7f8ed27097024f1b5df43ea2ccbeaf2bde502204e2af55f397c282f8067d489ec587de2abd5430fb42df3aa4df8a7d289fdcb6a012103950f7c9a768556eb8de116c9b6f84c812097deb66525341206c65cff0fd37a2f00000000";
    const GOLDEN_CHILD_TXID: &str =
        "646a17811a41f57bbd43de542b04efe097edbd4990e089d2ccbdc46f98a85eed";

    fn hex_tx(hex: &str) -> Transaction {
        let bytes = Vec::<u8>::from_hex(hex).expect("valid hex fixture");
        consensus::deserialize(&bytes).expect("valid transaction fixture")
    }

    // Minimal independent CompactSize reader used to verify weight accounting
    // from raw bytes without relying on rust-bitcoin's size helpers.
    fn read_compact_size(bytes: &[u8], pos: &mut usize) -> u64 {
        let first = bytes[*pos];
        *pos += 1;
        match first {
            0..=0xfc => first as u64,
            0xfd => {
                let v = u16::from_le_bytes([bytes[*pos], bytes[*pos + 1]]);
                *pos += 2;
                v as u64
            }
            0xfe => {
                let v = u32::from_le_bytes([
                    bytes[*pos],
                    bytes[*pos + 1],
                    bytes[*pos + 2],
                    bytes[*pos + 3],
                ]);
                *pos += 4;
                v as u64
            }
            _ => {
                let v = u64::from_le_bytes(bytes[*pos..*pos + 8].try_into().unwrap());
                *pos += 8;
                v
            }
        }
    }

    /// Independently compute base size (excluding marker/flag + witness) and
    /// witness size from the raw serialized bytes, then derive weight.
    fn manual_weight_wu(bytes: &[u8]) -> u64 {
        let mut pos = 4usize; // skip the 4-byte version field
                              // Detect the SegWit marker/flag (0x00 0x01) right after the version.
        let segwit = bytes.get(pos) == Some(&0x00) && bytes.get(pos + 1) == Some(&0x01);
        if segwit {
            pos += 2;
        }
        let n_in = read_compact_size(bytes, &mut pos);
        for _ in 0..n_in {
            pos += 36; // prevout
            let n_ss = read_compact_size(bytes, &mut pos) as usize;
            pos += n_ss;
            pos += 4; // sequence
        }
        let n_out = read_compact_size(bytes, &mut pos);
        for _ in 0..n_out {
            pos += 8; // value
            let n_spk = read_compact_size(bytes, &mut pos) as usize;
            pos += n_spk;
        }
        // `pos` now points either at the witness stacks (segwit) or directly
        // at the 4-byte locktime (legacy).
        let (base, witness) = if segwit {
            // layout: version | marker/flag | inputs | outputs | witness_stacks | locktime
            // pos = version + marker/flag + inputs + outputs.
            let witness_stacks = bytes.len() - 4 - pos;
            let base = pos - 2 + 4; // drop marker/flag, add the trailing locktime
            (base, 2 + witness_stacks)
        } else {
            (pos + 4, 0)
        };
        (base as u64) * 4 + (witness as u64)
    }

    #[test]
    fn p2a_script_pubkey_is_51024e73() {
        let spk = p2a_script_pubkey();
        assert_eq!(spk.as_bytes(), &P2A_SCRIPT_PUBKEY_BYTES);
        assert_eq!(spk.as_bytes(), &[0x51, 0x02, 0x4e, 0x73], "OP_1 <0x4e73>");
        assert!(is_p2a_script(&spk));
        assert!(!is_p2a_script(&ScriptBuf::from_bytes(vec![
            0x51, 0x02, 0x4e, 0x74
        ])));
    }

    #[test]
    fn golden_parent_weight_and_vsize() {
        let tx = hex_tx(GOLDEN_PARENT_HEX);
        assert_eq!(transaction_weight_wu(&tx).unwrap(), 418);
        assert_eq!(transaction_vsize(&tx).unwrap(), 105);
        assert_eq!(tx.compute_txid().to_string(), GOLDEN_PARENT_TXID);
        // Cross-check against an independent raw-byte parser.
        let raw = consensus::serialize(&tx);
        assert_eq!(manual_weight_wu(&raw), 418);
        // rust-bitcoin's own consensus weight agrees.
        assert_eq!(tx.weight().to_wu(), 418);
    }

    #[test]
    fn golden_child_weight_and_vsize() {
        let tx = hex_tx(GOLDEN_CHILD_HEX);
        assert_eq!(transaction_weight_wu(&tx).unwrap(), 602);
        assert_eq!(transaction_vsize(&tx).unwrap(), 151);
        assert_eq!(tx.compute_txid().to_string(), GOLDEN_CHILD_TXID);
        let raw = consensus::serialize(&tx);
        assert_eq!(manual_weight_wu(&raw), 602);
        assert_eq!(tx.weight().to_wu(), 602);
    }

    /// A simple legacy (non-SegWit) transaction: no marker/flag, no witness.
    #[test]
    fn legacy_transaction_weight() {
        let tx = Transaction {
            version: Version(1),
            lock_time: LockTime::from_consensus(0),
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::from_bytes(vec![0x51]),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            }],
        };
        let wu = transaction_weight_wu(&tx).unwrap();
        // Legacy serialization: no marker/flag, no witness stack.
        assert_eq!(tx.total_size(), tx.base_size());
        let raw = consensus::serialize(&tx);
        assert_eq!(manual_weight_wu(&raw), wu);
        assert_eq!(wu, 4 * (tx.base_size() as u64));
    }

    /// The SegWit marker/flag is counted once (not as base bytes), and an
    /// empty P2A witness stack still costs one item-count byte once the
    /// transaction is SegWit because a sibling fee input carries a witness.
    /// A transaction whose ONLY input has an empty witness serializes as
    /// legacy (no marker/flag), so this uses the real signed-child shape: the
    /// P2A input keeps an empty stack while a P2TR fee input carries a
    /// 64-byte witness item.
    #[test]
    fn segwit_marker_flag_and_empty_p2a_witness() {
        let mut fee_witness = Witness::new();
        fee_witness.push([0u8; 64]);
        let tx = Transaction {
            version: Version(3),
            lock_time: LockTime::from_consensus(0),
            input: vec![
                TxIn {
                    previous_output: OutPoint::null(),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::from_consensus(RBF_NO_LOCKTIME_SEQUENCE),
                    witness: Witness::new(), // empty P2A witness stack
                },
                TxIn {
                    previous_output: OutPoint::null(),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::from_consensus(RBF_NO_LOCKTIME_SEQUENCE),
                    witness: fee_witness,
                },
            ],
            output: vec![TxOut {
                value: Amount::from_sat(STANDARD_P2A_VALUE_SAT),
                script_pubkey: p2a_script_pubkey(),
            }],
        };
        let wu = transaction_weight_wu(&tx).unwrap();
        let raw = consensus::serialize(&tx);
        assert_eq!(manual_weight_wu(&raw), wu);
        // Witness portion = marker(1) + flag(1) + P2A empty stack(1) +
        // fee stack (count 1 + len 1 + 64) = 69.
        assert_eq!(raw.len() - tx.base_size(), 69);
        // Sanity: a tx whose only input has an empty witness is not SegWit.
        let legacy = Transaction {
            version: Version(3),
            lock_time: LockTime::from_consensus(0),
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::from_consensus(RBF_NO_LOCKTIME_SEQUENCE),
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1000),
                script_pubkey: p2a_script_pubkey(),
            }],
        };
        let raw_legacy = consensus::serialize(&legacy);
        assert_eq!(raw_legacy.len(), legacy.base_size());
        assert_eq!(
            transaction_weight_wu(&legacy).unwrap(),
            4 * legacy.base_size() as u64
        );
    }

    /// A single 64-byte BIP341 SIGHASH_DEFAULT P2TR key-path witness item: the
    /// witness stack for that input is `count(1) + len(1) + 64`.
    #[test]
    fn single_64_byte_p2tr_witness() {
        let mut witness = Witness::new();
        witness.push([0u8; 64]);
        let tx = Transaction {
            version: Version(3),
            lock_time: LockTime::from_consensus(0),
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::from_consensus(RBF_NO_LOCKTIME_SEQUENCE),
                witness,
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51, 0x02, 0x4e, 0x73]),
            }],
        };
        let wu = transaction_weight_wu(&tx).unwrap();
        let raw = consensus::serialize(&tx);
        assert_eq!(manual_weight_wu(&raw), wu);
        // witness stacks = marker(1)+flag(1) + count(1) + len(1) + 64
        assert_eq!(raw.len() - tx.base_size(), 2 + 1 + 1 + 64);
    }

    /// CompactSize boundaries: witness item lengths crossing 253 (1->3 byte
    /// varint) and 65536 (3->5 byte varint) must be accounted correctly.
    #[test]
    fn compact_size_boundaries() {
        for len in [252usize, 253, 65535, 65536] {
            let mut witness = Witness::new();
            witness.push(vec![0u8; len]);
            let tx = Transaction {
                version: Version(1),
                lock_time: LockTime::from_consensus(0),
                input: vec![TxIn {
                    previous_output: OutPoint::null(),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness,
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(1000),
                    script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
                }],
            };
            let wu = transaction_weight_wu(&tx).unwrap();
            let raw = consensus::serialize(&tx);
            assert_eq!(manual_weight_wu(&raw), wu, "length {len}");
            assert_eq!(tx.weight().to_wu(), wu);
        }
    }

    /// A weight that is not a multiple of four rounds the vsize up.
    #[test]
    fn non_multiple_of_four_weight_rounds_up() {
        // The golden parent is 418 WU (418 % 4 == 2), vsize = ceil(418/4) = 105.
        let parent = hex_tx(GOLDEN_PARENT_HEX);
        assert_eq!(transaction_weight_wu(&parent).unwrap() % 4, 2);
        assert_eq!(transaction_vsize(&parent).unwrap(), 105);
        // 105*4 = 420 >= 418 and 104*4 = 416 < 418.
        assert_eq!(105 * 4, 420);
    }

    #[test]
    fn transaction_fee_sat_basic() {
        // Golden parent: input 200000 sat, outputs 199520 + 240 = 199760,
        // committed fallback fee = 240.
        let parent = hex_tx(GOLDEN_PARENT_HEX);
        let fee = transaction_fee_sat(200_000, &parent).unwrap();
        assert_eq!(fee, 240);
        assert_eq!(fee, STANDARD_P2A_VALUE_SAT);
    }

    #[test]
    fn transaction_fee_sat_outputs_exceed_inputs() {
        let tx = Transaction {
            version: Version(1),
            lock_time: LockTime::from_consensus(0),
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        assert_eq!(
            transaction_fee_sat(999, &tx),
            Err(FeeError::OutputsExceedInputs)
        );
    }

    #[test]
    fn transaction_fee_sat_overflow() {
        let tx = Transaction {
            version: Version(1),
            lock_time: LockTime::from_consensus(0),
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(u64::MAX),
                    script_pubkey: ScriptBuf::new(),
                },
                TxOut {
                    value: Amount::from_sat(1),
                    script_pubkey: ScriptBuf::new(),
                },
            ],
        };
        assert_eq!(transaction_fee_sat(u64::MAX, &tx), Err(FeeError::Overflow));
    }

    #[test]
    fn quote_package_fee() {
        // parent 105 vB, child 141 vB, parent fee 240, target 2 sat/vB.
        let q = quote_parent_child_fee(105, 141, 240, 2).unwrap();
        assert_eq!(q.package_vsize, 246);
        assert_eq!(q.required_package_fee_sat, 492);
        assert_eq!(q.required_child_fee_sat, 252);
    }

    #[test]
    fn quote_parent_fee_above_required_package_fee() {
        // Parent already pays more than the whole package requires.
        let q = quote_parent_child_fee(100, 100, 10_000, 1).unwrap();
        assert_eq!(q.required_package_fee_sat, 200);
        assert_eq!(q.required_child_fee_sat, 0); // clamped to zero
    }

    #[test]
    fn quote_parent_fee_equal_to_required_package_fee() {
        let q = quote_parent_child_fee(100, 100, 200, 1).unwrap();
        assert_eq!(q.required_package_fee_sat, 200);
        assert_eq!(q.required_child_fee_sat, 0);
    }

    #[test]
    fn quote_parent_fee_below_required_package_fee() {
        let q = quote_parent_child_fee(100, 100, 50, 1).unwrap();
        assert_eq!(q.required_package_fee_sat, 200);
        assert_eq!(q.required_child_fee_sat, 150);
    }

    #[test]
    fn quote_zero_target_rejected() {
        assert_eq!(
            quote_parent_child_fee(100, 100, 0, 0),
            Err(FeeError::ZeroTarget)
        );
    }

    #[test]
    fn quote_overflow_rejected() {
        assert_eq!(
            quote_parent_child_fee(u64::MAX, u64::MAX, 0, 1),
            Err(FeeError::Overflow)
        );
    }

    /// Package vsize is the sum of each transaction's *separately rounded*
    /// integer vsize, not a single rounding of the combined weight.
    #[test]
    fn package_vsize_is_sum_of_separately_rounded_vsizes() {
        // Parent 418 WU -> vsize 105; child 561 WU -> vsize ceil(561/4)=141.
        let parent = hex_tx(GOLDEN_PARENT_HEX);
        assert_eq!(transaction_vsize(&parent).unwrap(), 105);

        // Build a child with an empty P2A witness + one 64-byte P2TR witness
        // and a 22-byte P2WPKH change output (the smoke parent's shape), so it
        // weighs 561 WU -> 141 vB.
        let mut w = Witness::new();
        w.push([0u8; 64]);
        let child = Transaction {
            version: Version(3),
            lock_time: LockTime::from_consensus(0),
            input: vec![
                TxIn {
                    previous_output: OutPoint::null(),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::from_consensus(RBF_NO_LOCKTIME_SEQUENCE),
                    witness: Witness::new(),
                },
                TxIn {
                    previous_output: OutPoint::null(),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::from_consensus(RBF_NO_LOCKTIME_SEQUENCE),
                    witness: w,
                },
            ],
            output: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::from_bytes(vec![
                    0x00, 0x14, 0x2a, 0x84, 0x63, 0x52, 0x1d, 0x5a, 0x0f, 0x51, 0x2a, 0x52, 0x18,
                    0xf4, 0x4b, 0xe0, 0xae, 0xa8, 0xfd, 0xd6, 0xd0, 0xb0,
                ]),
            }],
        };
        let child_wu = transaction_weight_wu(&child).unwrap();
        assert_eq!(child_wu, 561);
        assert_eq!(transaction_vsize(&child).unwrap(), 141);

        let q = quote_parent_child_fee(105, 141, 0, 1).unwrap();
        // Separate rounding: 105 + 141 = 246.
        assert_eq!(q.package_vsize, 246);
        // Combined rounding of the two weights would give ceil(979/4)=245.
        let combined = (418u64 + 561u64).div_ceil(4);
        assert_eq!(combined, 245);
        assert_ne!(q.package_vsize, combined);
        assert_eq!(q.package_vsize, combined + 1);
    }

    #[test]
    fn p2a_script_bytes_constant_is_exact() {
        assert_eq!(P2A_SCRIPT_PUBKEY_BYTES, [0x51, 0x02, 0x4e, 0x73]);
        assert_eq!(p2a_script_pubkey().to_hex_string(), "51024e73");
    }
}
