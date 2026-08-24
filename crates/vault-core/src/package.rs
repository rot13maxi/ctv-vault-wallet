//! Deterministic construction of an unsigned version-3 CPFP child that spends
//! a 240-satoshi P2A anchor plus confirmed P2TR fee sources, and validation of
//! the resulting parent/child package topology (Task 006).
//!
//! Everything here is pure and uses checked integer arithmetic only — no
//! floats, clock, filesystem, async, or RPC (DESIGN.md §7.1 / §13.2). The
//! planner performs no signing: the returned [`P2aChildPlan::unsigned_child`]
//! carries empty scriptSigs and witnesses, and the caller (or the live Regtest
//! helper) signs only the fee-source inputs. The P2A input is keyless and
//! anyone-can-spend, so its scriptSig and witness stay empty forever.

use bitcoin::absolute::LockTime;
use bitcoin::blockdata::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
use std::collections::HashSet;
use std::fmt;

use crate::fees::{
    transaction_fee_sat, transaction_vsize, transaction_weight_wu, FeeError, MAX_P2A_CHILD_VSIZE,
    P2A_SCRIPT_PUBKEY_BYTES, RBF_NO_LOCKTIME_SEQUENCE, STANDARD_P2A_VALUE_SAT, STANDARD_P2A_VOUT,
    TRUC_VERSION,
};

/// A confirmed, wallet-controlled P2TR fee source that a CPFP child may spend
/// to fund the parent/child package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmedP2trFeeSource {
    /// The outpoint of the confirmed UTXO.
    pub outpoint: OutPoint,
    /// The UTXO value in satoshis.
    pub value_sat: u64,
    /// The UTXO's P2TR scriptPubKey (`OP_1 <32-byte x-only pubkey>`).
    pub script_pubkey: ScriptBuf,
    /// Number of confirmations; must be at least one.
    pub confirmations: u32,
}

/// Inputs for the deterministic P2A CPFP child planner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2aChildPlanRequest {
    /// The (already wallet-signed) version-3 parent transaction. The planner
    /// only inspects its topology and outputs; it never signs anything.
    pub parent: Transaction,
    /// Total value in satoshis of the parent's single input.
    pub parent_input_value_sat: u64,
    /// Candidate P2TR fee sources, consumed in caller order.
    pub fee_sources: Vec<ConfirmedP2trFeeSource>,
    /// The single change output's scriptPubKey.
    pub change_script_pubkey: ScriptBuf,
    /// Desired package feerate in sat/vB.
    pub target_sat_per_vbyte: u64,
    /// Lower bound on the effective package feerate; the effective target is
    /// `max(target, minimum_package)`.
    pub minimum_package_sat_per_vbyte: u64,
    /// Minimum economical value of the child's change output.
    pub minimum_change_sat: u64,
}

/// A deterministic plan for an unsigned version-3 CPFP child.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2aChildPlan {
    /// The unsigned child: version 3, locktime zero, input 0 spends the
    /// parent's P2A (vout 1), subsequent inputs spend the selected fee
    /// sources in caller order, one change output. All scriptSigs and
    /// witnesses are empty (unsigned).
    pub unsigned_child: Transaction,
    /// Outpoints of the fee sources selected (in caller order) to reach the
    /// economical-change threshold.
    pub selected_fee_sources: Vec<OutPoint>,
    /// Fee already committed by the parent (input value minus its outputs).
    pub parent_fee_sat: u64,
    /// Fee the child must add so the package meets the effective target.
    pub child_fee_sat: u64,
    /// Value of the child's single change output.
    pub change_sat: u64,
    /// Predicted consensus weight of the *signed* child (each selected P2TR
    /// fee input carries one 64-byte SIGHASH_DEFAULT witness item; the P2A
    /// input's witness stays empty).
    pub expected_signed_child_weight_wu: u64,
    /// `ceil(weight/4)` — the integer vsize the node will report for the
    /// signed child.
    pub expected_signed_child_vsize: u64,
    /// Sum of the parent's and child's individually rounded integer vsizes.
    pub package_vsize: u64,
    /// `max(target_sat_per_vbyte, minimum_package_sat_per_vbyte)`.
    pub effective_target_sat_per_vbyte: u64,
}

/// A typed error distinguishing every deterministic failure the planner and
/// package validator can encounter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackagePlanError {
    /// An integer overflow occurred during checked arithmetic.
    ArithmeticOverflow,
    /// The declared parent input value is less than the sum of its outputs.
    OutputsExceedInputs,
    /// The effective target feerate is zero.
    ZeroTarget,
    /// The parent transaction is not version 3 (TRUC).
    WrongParentVersion,
    /// The signed child is not version 3 (TRUC).
    WrongChildVersion,
    /// The parent does not have exactly one input.
    ParentInputCount,
    /// No output of the parent is a P2A script.
    MissingP2aOutput,
    /// More than one output of the parent is a P2A script.
    DuplicateP2aOutput,
    /// The parent's P2A output is not at vout 1.
    WrongP2aIndex,
    /// The parent's P2A output at vout 1 is not worth exactly 240 satoshis.
    WrongP2aValue,
    /// The parent's vout 1 looks like an anchor (240 sat) but is not the
    /// standard `51024e73` script.
    WrongP2aScript,
    /// No fee-source candidates were provided.
    EmptyFeeSources,
    /// A fee source has fewer than one confirmation.
    UnconfirmedFeeSource,
    /// A fee source is not a P2TR scriptPubKey.
    NonP2trFeeSource,
    /// A fee-source outpoint appears more than once in the candidate list.
    DuplicateFeeSource,
    /// A fee-source outpoint is the parent's own input.
    ConflictingFeeSource,
    /// The child's inputs cannot even cover the required child fee.
    InsufficientLiquidity,
    /// No caller-ordered source prefix leaves an economical change.
    UneconomicalChange,
    /// The predicted signed child exceeds 1,000 vBytes.
    ChildTooLarge,
    /// The child does not spend the parent's P2A output as input zero.
    InvalidPackageRelationship,
    /// The child's P2A input has a nonempty scriptSig.
    NonemptyP2aScriptSig,
    /// The child's P2A input has a nonempty witness.
    NonemptyP2aWitness,
    /// A child input does not use the RBF/no-locktime sequence `0xfffffffd`.
    WrongSequence,
    /// The child's locktime is not zero.
    NonZeroLockTime,
}

impl fmt::Display for PackagePlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            PackagePlanError::ArithmeticOverflow => "integer overflow in package arithmetic",
            PackagePlanError::OutputsExceedInputs => "parent outputs exceed declared input value",
            PackagePlanError::ZeroTarget => "effective target feerate is zero",
            PackagePlanError::WrongParentVersion => "parent is not a version-3 TRUC transaction",
            PackagePlanError::WrongChildVersion => "child is not a version-3 TRUC transaction",
            PackagePlanError::ParentInputCount => "parent must have exactly one input",
            PackagePlanError::MissingP2aOutput => "parent has no P2A output",
            PackagePlanError::DuplicateP2aOutput => "parent has more than one P2A output",
            PackagePlanError::WrongP2aIndex => "parent P2A output is not at vout 1",
            PackagePlanError::WrongP2aValue => "parent P2A output is not exactly 240 sat",
            PackagePlanError::WrongP2aScript => "parent vout 1 is 240 sat but not script 51024e73",
            PackagePlanError::EmptyFeeSources => "no fee sources provided",
            PackagePlanError::UnconfirmedFeeSource => "fee source has fewer than one confirmation",
            PackagePlanError::NonP2trFeeSource => "fee source is not a P2TR scriptPubKey",
            PackagePlanError::DuplicateFeeSource => "duplicate fee-source outpoint",
            PackagePlanError::ConflictingFeeSource => "fee source collides with the parent input",
            PackagePlanError::InsufficientLiquidity => {
                "child inputs cannot cover the required child fee"
            }
            PackagePlanError::UneconomicalChange => "no economical change remains",
            PackagePlanError::ChildTooLarge => "predicted signed child exceeds 1000 vB",
            PackagePlanError::InvalidPackageRelationship => {
                "child input 0 does not spend the parent's P2A output"
            }
            PackagePlanError::NonemptyP2aScriptSig => "P2A input has a nonempty scriptSig",
            PackagePlanError::NonemptyP2aWitness => "P2A input has a nonempty witness",
            PackagePlanError::WrongSequence => "child input sequence is not 0xfffffffd",
            PackagePlanError::NonZeroLockTime => "child locktime is not zero",
        };
        write!(f, "{msg}")
    }
}

impl std::error::Error for PackagePlanError {}

fn fee_to_package_error(e: FeeError) -> PackagePlanError {
    match e {
        FeeError::Overflow => PackagePlanError::ArithmeticOverflow,
        FeeError::OutputsExceedInputs => PackagePlanError::OutputsExceedInputs,
        FeeError::ZeroTarget => PackagePlanError::ZeroTarget,
    }
}

/// Validate that the parent has exactly one standard P2A output at vout 1
/// worth 240 sat with script `51024e73`, and return its outpoint.
///
/// Error precedence is deterministic:
/// - more than one P2A-script output → [`PackagePlanError::DuplicateP2aOutput`];
/// - a single P2A output not at vout 1 → [`PackagePlanError::WrongP2aIndex`];
/// - a single P2A output at vout 1 with a value other than 240 →
///   [`PackagePlanError::WrongP2aValue`];
/// - no P2A output, but vout 1 holds 240 sat with a different script →
///   [`PackagePlanError::WrongP2aScript`];
/// - otherwise → [`PackagePlanError::MissingP2aOutput`].
fn validate_p2a_output(parent: &Transaction) -> Result<OutPoint, PackagePlanError> {
    let mut p2a_indices: Vec<usize> = Vec::new();
    for (idx, out) in parent.output.iter().enumerate() {
        if out.script_pubkey.as_bytes() == P2A_SCRIPT_PUBKEY_BYTES {
            p2a_indices.push(idx);
        }
    }
    if p2a_indices.len() > 1 {
        return Err(PackagePlanError::DuplicateP2aOutput);
    }
    if let Some(idx) = p2a_indices.first() {
        let idx_u32 = u32::try_from(*idx).map_err(|_| PackagePlanError::WrongP2aIndex)?;
        if idx_u32 != STANDARD_P2A_VOUT {
            return Err(PackagePlanError::WrongP2aIndex);
        }
        if parent.output[*idx].value.to_sat() != STANDARD_P2A_VALUE_SAT {
            return Err(PackagePlanError::WrongP2aValue);
        }
        return Ok(OutPoint {
            txid: parent.compute_txid(),
            vout: STANDARD_P2A_VOUT,
        });
    }
    // No P2A-script output anywhere. If vout 1 still looks like an anchor
    // (240 sat) its script is simply wrong.
    let vout1_looks_like_anchor = parent
        .output
        .get(STANDARD_P2A_VOUT as usize)
        .map(|o| o.value.to_sat() == STANDARD_P2A_VALUE_SAT)
        .unwrap_or(false);
    if vout1_looks_like_anchor {
        return Err(PackagePlanError::WrongP2aScript);
    }
    Err(PackagePlanError::MissingP2aOutput)
}

/// Build a child transaction whose fee inputs carry one 64-byte
/// SIGHASH_DEFAULT P2TR witness item each and whose P2A input carries an empty
/// witness stack. This is the exact *signed* serialization shape, so its
/// consensus weight predicts what the node will report after signing.
fn predicted_child_weight(
    p2a_outpoint: &OutPoint,
    selected_fee_sources: &[OutPoint],
    change_script_pubkey: &ScriptBuf,
) -> Result<u64, PackagePlanError> {
    let mut inputs = Vec::with_capacity(selected_fee_sources.len() + 1);
    inputs.push(TxIn {
        previous_output: *p2a_outpoint,
        script_sig: ScriptBuf::new(),
        sequence: Sequence::from_consensus(RBF_NO_LOCKTIME_SEQUENCE),
        witness: Witness::new(), // empty P2A witness stack (1 item-count byte)
    });
    for outpoint in selected_fee_sources {
        let mut witness = Witness::new();
        witness.push([0u8; 64]); // BIP-341 key-path SIGHASH_DEFAULT signature
        inputs.push(TxIn {
            previous_output: *outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::from_consensus(RBF_NO_LOCKTIME_SEQUENCE),
            witness,
        });
    }
    // The change amount never affects weight (always an 8-byte value), but
    // the change SCRIPT length does, so it must match the real child exactly.
    let tx = Transaction {
        version: Version(TRUC_VERSION),
        lock_time: LockTime::from_consensus(0),
        input: inputs,
        output: vec![TxOut {
            value: Amount::from_sat(0),
            script_pubkey: change_script_pubkey.clone(),
        }],
    };
    transaction_weight_wu(&tx).map_err(fee_to_package_error)
}

/// Build the unsigned child (empty scriptSigs and witnesses) for the selected
/// source prefix and the computed change value.
fn build_unsigned_child(
    p2a_outpoint: &OutPoint,
    selected_fee_sources: &[OutPoint],
    change_script_pubkey: &ScriptBuf,
    change_sat: u64,
) -> Transaction {
    let mut inputs = Vec::with_capacity(selected_fee_sources.len() + 1);
    inputs.push(TxIn {
        previous_output: *p2a_outpoint,
        script_sig: ScriptBuf::new(),
        sequence: Sequence::from_consensus(RBF_NO_LOCKTIME_SEQUENCE),
        witness: Witness::new(),
    });
    for outpoint in selected_fee_sources {
        inputs.push(TxIn {
            previous_output: *outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::from_consensus(RBF_NO_LOCKTIME_SEQUENCE),
            witness: Witness::new(),
        });
    }
    Transaction {
        version: Version(TRUC_VERSION),
        lock_time: LockTime::from_consensus(0),
        input: inputs,
        output: vec![TxOut {
            value: Amount::from_sat(change_sat),
            script_pubkey: change_script_pubkey.clone(),
        }],
    }
}

/// Deterministically plan an unsigned version-3 CPFP child for the given
/// parent/P2A package (see module docs and the frozen rules in Task 006).
pub fn plan_p2a_child(request: P2aChildPlanRequest) -> Result<P2aChildPlan, PackagePlanError> {
    // 1. Parent topology: version 3, exactly one input, one standard P2A at
    //    vout 1 worth 240 sat with script `51024e73`.
    if request.parent.version.0 != TRUC_VERSION {
        return Err(PackagePlanError::WrongParentVersion);
    }
    if request.parent.input.len() != 1 {
        return Err(PackagePlanError::ParentInputCount);
    }
    let p2a_outpoint = validate_p2a_output(&request.parent)?;

    // 2. Effective target is `max(target, minimum_package)` and is nonzero.
    let effective_target = request
        .target_sat_per_vbyte
        .max(request.minimum_package_sat_per_vbyte);
    if effective_target == 0 {
        return Err(PackagePlanError::ZeroTarget);
    }

    let parent_fee_sat = transaction_fee_sat(request.parent_input_value_sat, &request.parent)
        .map_err(fee_to_package_error)?;
    let parent_vsize = transaction_vsize(&request.parent).map_err(fee_to_package_error)?;

    // 3/4/5. Candidates must be nonempty; each must be confirmed P2TR and free
    //    of duplicates and collisions with the parent's input. Validate every
    //    candidate up front so a structurally invalid list is always rejected,
    //    then consume candidates in caller order below.
    if request.fee_sources.is_empty() {
        return Err(PackagePlanError::EmptyFeeSources);
    }
    let parent_input_outpoint = request.parent.input[0].previous_output;
    let mut seen: HashSet<OutPoint> = HashSet::new();
    for src in &request.fee_sources {
        if !seen.insert(src.outpoint) {
            return Err(PackagePlanError::DuplicateFeeSource);
        }
        if src.outpoint == parent_input_outpoint {
            return Err(PackagePlanError::ConflictingFeeSource);
        }
        if src.confirmations < 1 {
            return Err(PackagePlanError::UnconfirmedFeeSource);
        }
        if !src.script_pubkey.is_p2tr() {
            return Err(PackagePlanError::NonP2trFeeSource);
        }
    }

    // 6..11. Consume candidates in caller order, recording selected outpoints
    //    in that order, predicting the signed weight (one 64-byte P2TR witness
    //    per selected fee input, empty P2A witness), and adding sources until
    //    the change output (240-sat anchor + source values minus child fee)
    //    reaches `minimum_change_sat`. Never return an outputless child.
    let mut total_source_value_sat: u64 = 0;
    let mut selected_fee_sources: Vec<OutPoint> = Vec::new();
    let mut plan: Option<P2aChildPlan> = None;
    let mut last_positive_change: Option<u64> = None;

    for src in &request.fee_sources {
        total_source_value_sat = total_source_value_sat
            .checked_add(src.value_sat)
            .ok_or(PackagePlanError::ArithmeticOverflow)?;
        selected_fee_sources.push(src.outpoint);

        let expected_signed_child_weight_wu = predicted_child_weight(
            &p2a_outpoint,
            &selected_fee_sources,
            &request.change_script_pubkey,
        )?;
        let expected_signed_child_vsize = expected_signed_child_weight_wu.div_ceil(4);
        let package_vsize = parent_vsize
            .checked_add(expected_signed_child_vsize)
            .ok_or(PackagePlanError::ArithmeticOverflow)?;
        let required_package_fee_sat = package_vsize
            .checked_mul(effective_target)
            .ok_or(PackagePlanError::ArithmeticOverflow)?;
        let child_fee_sat = required_package_fee_sat.saturating_sub(parent_fee_sat);

        // Change = P2A anchor value (240) + selected source values - child fee.
        // The 240-sat anchor is part of the child's input set and therefore
        // participates in the change arithmetic.
        let change_sat = match STANDARD_P2A_VALUE_SAT
            .checked_add(total_source_value_sat)
            .and_then(|total| total.checked_sub(child_fee_sat))
        {
            Some(change) => change,
            // Child fee exceeds the child's own inputs; keep adding sources.
            None => continue,
        };
        last_positive_change = Some(change_sat);

        if change_sat >= request.minimum_change_sat {
            let unsigned_child = build_unsigned_child(
                &p2a_outpoint,
                &selected_fee_sources,
                &request.change_script_pubkey,
                change_sat,
            );
            plan = Some(P2aChildPlan {
                unsigned_child,
                selected_fee_sources: selected_fee_sources.clone(),
                parent_fee_sat,
                child_fee_sat,
                change_sat,
                expected_signed_child_weight_wu,
                expected_signed_child_vsize,
                package_vsize,
                effective_target_sat_per_vbyte: effective_target,
            });
            break;
        }
    }

    let plan = match plan {
        Some(plan) => plan,
        None => {
            // Every prefix failed to reach the economical-change threshold.
            if last_positive_change.is_some() {
                return Err(PackagePlanError::UneconomicalChange);
            }
            return Err(PackagePlanError::InsufficientLiquidity);
        }
    };

    // 11. Hard consensus/policy bound on the predicted signed child vsize.
    if plan.expected_signed_child_vsize > MAX_P2A_CHILD_VSIZE {
        return Err(PackagePlanError::ChildTooLarge);
    }

    Ok(plan)
}

/// Validate the actual *signed* child against the parent: TRUC version,
/// topology, input ordering (input 0 spends the parent's P2A), empty P2A
/// scriptSig/witness, per-input RBF sequence, zero locktime, and the 1,000 vB
/// size bound.
///
/// Consensus—not this function—validates the real fee-source signatures.
pub fn validate_parent_child_package(
    parent: &Transaction,
    signed_child: &Transaction,
) -> Result<(), PackagePlanError> {
    if parent.version.0 != TRUC_VERSION {
        return Err(PackagePlanError::WrongParentVersion);
    }
    if parent.input.len() != 1 {
        return Err(PackagePlanError::ParentInputCount);
    }
    let p2a_outpoint = validate_p2a_output(parent)?;

    if signed_child.version.0 != TRUC_VERSION {
        return Err(PackagePlanError::WrongChildVersion);
    }
    if signed_child.lock_time != LockTime::from_consensus(0) {
        return Err(PackagePlanError::NonZeroLockTime);
    }
    if signed_child.input.is_empty() {
        return Err(PackagePlanError::InvalidPackageRelationship);
    }
    // Input ordering / relationship: input zero spends the parent's P2A.
    if signed_child.input[0].previous_output != p2a_outpoint {
        return Err(PackagePlanError::InvalidPackageRelationship);
    }
    if !signed_child.input[0].script_sig.is_empty() {
        return Err(PackagePlanError::NonemptyP2aScriptSig);
    }
    if !signed_child.input[0].witness.is_empty() {
        return Err(PackagePlanError::NonemptyP2aWitness);
    }
    for input in &signed_child.input {
        if input.sequence != Sequence::from_consensus(RBF_NO_LOCKTIME_SEQUENCE) {
            return Err(PackagePlanError::WrongSequence);
        }
    }
    let child_vsize = transaction_vsize(signed_child).map_err(fee_to_package_error)?;
    if child_vsize > MAX_P2A_CHILD_VSIZE {
        return Err(PackagePlanError::ChildTooLarge);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fees::p2a_script_pubkey;
    use bitcoin::consensus;
    use bitcoin::hashes::Hash;
    use bitcoin::hex::FromHex;
    use bitcoin::Txid;

    /// Golden parent raw hex — Task 001's node-confirmed 418-WU / 105-vB
    /// version-3 CTV parent (same fixture as the fees tests).
    const GOLDEN_PARENT_HEX: &str = "03000000000101f95ea15312dae9ca3588c89430fee4f534ec5ffc095a152f0128c24c699bfbd90100000000feffffff02600b0300000000001600142a8463521d5a0f512a5218f44be0aea8fdd6d0b0f0000000000000000451024e7301222064769e37b22accc8e62e6496d7d92a803ffeabb7982b8651df101321de31afccb300000000";

    fn hex_tx(hex: &str) -> Transaction {
        let bytes = Vec::<u8>::from_hex(hex).expect("valid hex fixture");
        consensus::deserialize(&bytes).expect("valid transaction fixture")
    }

    fn p2tr_script() -> ScriptBuf {
        let mut bytes = vec![0x51u8, 0x20];
        bytes.extend_from_slice(&[0x42u8; 32]);
        ScriptBuf::from_bytes(bytes)
    }

    fn p2wpkh_script() -> ScriptBuf {
        let mut bytes = vec![0x00u8, 0x14];
        bytes.extend_from_slice(&[0xab; 20]);
        ScriptBuf::from_bytes(bytes)
    }

    fn dummy_outpoint(tag: u8) -> OutPoint {
        OutPoint {
            txid: Txid::from_byte_array([tag; 32]),
            vout: 0,
        }
    }

    /// A realistic v3 parent: one input, a normal vout 0 (like the smoke
    /// parent's primary output) and the standard P2A at vout 1.
    fn sample_parent() -> Transaction {
        Transaction {
            version: Version(TRUC_VERSION),
            lock_time: LockTime::from_consensus(0),
            input: vec![TxIn {
                previous_output: dummy_outpoint(0x11),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::from_consensus(RBF_NO_LOCKTIME_SEQUENCE),
                witness: Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(199_520),
                    script_pubkey: p2wpkh_script(),
                },
                TxOut {
                    value: Amount::from_sat(STANDARD_P2A_VALUE_SAT),
                    script_pubkey: p2a_script_pubkey(),
                },
            ],
        }
    }

    fn source(tag: u8, value: u64, confirmations: u32) -> ConfirmedP2trFeeSource {
        ConfirmedP2trFeeSource {
            outpoint: dummy_outpoint(tag),
            value_sat: value,
            script_pubkey: p2tr_script(),
            confirmations,
        }
    }

    fn request(parent: Transaction) -> P2aChildPlanRequest {
        P2aChildPlanRequest {
            parent,
            parent_input_value_sat: 200_000,
            fee_sources: vec![source(0xAA, 10_000, 3), source(0xBB, 5_000, 1)],
            change_script_pubkey: p2wpkh_script(),
            target_sat_per_vbyte: 2,
            minimum_package_sat_per_vbyte: 1,
            minimum_change_sat: 12_000, // above the 1-source change (~10k), below the 2-source change
        }
    }

    /// Rebuild the exact signed serialization shape of an unsigned child: the
    /// P2A input keeps an empty witness stack, every fee input gets one
    /// 64-byte witness item. Used to prove the modeled weight.
    fn as_signed_weight_wu(child: &Transaction) -> u64 {
        let mut tx = child.clone();
        for (i, input) in tx.input.iter_mut().enumerate() {
            if i == 0 {
                input.witness = Witness::new();
            } else {
                let mut w = Witness::new();
                w.push([0u8; 64]);
                input.witness = w;
            }
        }
        transaction_weight_wu(&tx).unwrap()
    }

    #[test]
    fn plans_with_multiple_sources_in_caller_order() {
        let plan = plan_p2a_child(request(sample_parent())).unwrap();
        // Selected sources are recorded in caller order.
        assert_eq!(
            plan.selected_fee_sources,
            vec![dummy_outpoint(0xAA), dummy_outpoint(0xBB)]
        );
        // Parent fee = 200000 - 199520 - 240 = 240.
        assert_eq!(plan.parent_fee_sat, 240);
        // Child vsize is the separately-rounded ceiling of the predicted weight.
        assert_eq!(
            plan.expected_signed_child_vsize,
            plan.expected_signed_child_weight_wu.div_ceil(4)
        );
        // Change = 240 anchor + selected source values - child fee.
        let inputs = 240 + 10_000 + 5_000;
        assert_eq!(plan.change_sat, inputs - plan.child_fee_sat);
        // Effective target is max(2, 1) = 2.
        assert_eq!(plan.effective_target_sat_per_vbyte, 2);
        // One output, version 3, locktime 0, all sequences RBF.
        assert_eq!(plan.unsigned_child.output.len(), 1);
        assert_eq!(
            plan.unsigned_child.output[0].value.to_sat(),
            plan.change_sat
        );
        assert_eq!(plan.unsigned_child.output[0].script_pubkey, p2wpkh_script());
        assert_eq!(plan.unsigned_child.version.0, TRUC_VERSION);
        assert_eq!(plan.unsigned_child.lock_time, LockTime::from_consensus(0));
        assert_eq!(plan.unsigned_child.input.len(), 3);
        for input in &plan.unsigned_child.input {
            assert_eq!(
                input.sequence,
                Sequence::from_consensus(RBF_NO_LOCKTIME_SEQUENCE)
            );
            assert!(input.script_sig.is_empty());
            assert!(input.witness.is_empty());
        }
        // Input 0 spends the parent's P2A (vout 1).
        assert_eq!(
            plan.unsigned_child.input[0].previous_output.vout,
            STANDARD_P2A_VOUT
        );
        assert_eq!(
            plan.unsigned_child.input[0].previous_output.txid,
            request(sample_parent()).parent.compute_txid()
        );
        // Predicted weight matches the actual 64-byte-P2TR-witness shape.
        assert_eq!(
            as_signed_weight_wu(&plan.unsigned_child),
            plan.expected_signed_child_weight_wu
        );
    }

    #[test]
    fn plans_with_single_source() {
        let req = P2aChildPlanRequest {
            fee_sources: vec![source(0xAA, 10_000, 3)],
            minimum_change_sat: 0,
            ..request(sample_parent())
        };
        let plan = plan_p2a_child(req).unwrap();
        assert_eq!(plan.selected_fee_sources, vec![dummy_outpoint(0xAA)]);
        assert_eq!(plan.unsigned_child.input.len(), 2);
        // 240 anchor + 10000 source - child fee.
        assert_eq!(plan.change_sat, 240 + 10_000 - plan.child_fee_sat);
        assert!(plan.expected_signed_child_vsize <= MAX_P2A_CHILD_VSIZE);
    }

    #[test]
    fn identical_requests_produce_byte_identical_plans() {
        let a = plan_p2a_child(request(sample_parent())).unwrap();
        let b = plan_p2a_child(request(sample_parent())).unwrap();
        assert_eq!(
            consensus::serialize(&a.unsigned_child),
            consensus::serialize(&b.unsigned_child)
        );
        assert_eq!(a, b);
    }

    #[test]
    fn effective_target_is_max_of_target_and_minimum() {
        // minimum_package wins.
        let req = P2aChildPlanRequest {
            target_sat_per_vbyte: 1,
            minimum_package_sat_per_vbyte: 5,
            ..request(sample_parent())
        };
        let plan = plan_p2a_child(req).unwrap();
        assert_eq!(plan.effective_target_sat_per_vbyte, 5);
        assert_eq!(
            plan.package_vsize * 5 - plan.parent_fee_sat,
            plan.child_fee_sat
        );

        // target wins.
        let req = P2aChildPlanRequest {
            target_sat_per_vbyte: 7,
            minimum_package_sat_per_vbyte: 5,
            ..request(sample_parent())
        };
        let plan = plan_p2a_child(req).unwrap();
        assert_eq!(plan.effective_target_sat_per_vbyte, 7);
    }

    #[test]
    fn zero_target_rejected() {
        let req = P2aChildPlanRequest {
            target_sat_per_vbyte: 0,
            minimum_package_sat_per_vbyte: 0,
            ..request(sample_parent())
        };
        assert_eq!(plan_p2a_child(req), Err(PackagePlanError::ZeroTarget));
    }

    #[test]
    fn parent_v2_rejected() {
        let mut parent = sample_parent();
        parent.version = Version(2);
        assert_eq!(
            plan_p2a_child(request(parent)),
            Err(PackagePlanError::WrongParentVersion)
        );
    }

    #[test]
    fn parent_with_two_inputs_rejected() {
        let mut parent = sample_parent();
        parent.input.push(parent.input[0].clone());
        assert_eq!(
            plan_p2a_child(request(parent)),
            Err(PackagePlanError::ParentInputCount)
        );
    }

    #[test]
    fn anchor_at_vout_0_rejected() {
        let mut parent = sample_parent();
        // Swap the outputs so the P2A sits at vout 0 and the primary at vout 1.
        parent.output.swap(0, 1);
        assert_eq!(
            plan_p2a_child(request(parent)),
            Err(PackagePlanError::WrongP2aIndex)
        );
    }

    #[test]
    fn anchor_value_239_and_241_rejected() {
        for value in [239u64, 241] {
            let mut parent = sample_parent();
            parent.output[1].value = Amount::from_sat(value);
            assert_eq!(
                plan_p2a_child(request(parent)),
                Err(PackagePlanError::WrongP2aValue),
                "value {value}"
            );
        }
    }

    #[test]
    fn anchor_wrong_script_rejected() {
        let mut parent = sample_parent();
        // vout 1 still worth 240 sat but not script 51024e73.
        parent.output[1].script_pubkey = ScriptBuf::from_bytes(vec![0x51, 0x02, 0x4e, 0x74]);
        assert_eq!(
            plan_p2a_child(request(parent)),
            Err(PackagePlanError::WrongP2aScript)
        );
    }

    #[test]
    fn missing_anchor_rejected() {
        let mut parent = sample_parent();
        parent.output[1].script_pubkey = p2wpkh_script();
        parent.output[1].value = Amount::from_sat(1_000);
        assert_eq!(
            plan_p2a_child(request(parent)),
            Err(PackagePlanError::MissingP2aOutput)
        );
    }

    #[test]
    fn duplicate_anchors_rejected() {
        let mut parent = sample_parent();
        // A second P2A output at vout 2.
        parent.output.push(TxOut {
            value: Amount::from_sat(STANDARD_P2A_VALUE_SAT),
            script_pubkey: p2a_script_pubkey(),
        });
        assert_eq!(
            plan_p2a_child(request(parent)),
            Err(PackagePlanError::DuplicateP2aOutput)
        );
    }

    #[test]
    fn empty_fee_sources_rejected() {
        let req = P2aChildPlanRequest {
            fee_sources: Vec::new(),
            ..request(sample_parent())
        };
        assert_eq!(plan_p2a_child(req), Err(PackagePlanError::EmptyFeeSources));
    }

    #[test]
    fn unconfirmed_fee_source_rejected() {
        let req = P2aChildPlanRequest {
            fee_sources: vec![source(0xAA, 10_000, 0)],
            ..request(sample_parent())
        };
        assert_eq!(
            plan_p2a_child(req),
            Err(PackagePlanError::UnconfirmedFeeSource)
        );
    }

    #[test]
    fn non_p2tr_fee_source_rejected() {
        let src = ConfirmedP2trFeeSource {
            script_pubkey: p2wpkh_script(),
            ..source(0xAA, 10_000, 3)
        };
        let req = P2aChildPlanRequest {
            fee_sources: vec![src],
            ..request(sample_parent())
        };
        assert_eq!(plan_p2a_child(req), Err(PackagePlanError::NonP2trFeeSource));
    }

    #[test]
    fn duplicate_fee_source_rejected() {
        let req = P2aChildPlanRequest {
            fee_sources: vec![source(0xAA, 10_000, 3), source(0xAA, 10_000, 3)],
            ..request(sample_parent())
        };
        assert_eq!(
            plan_p2a_child(req),
            Err(PackagePlanError::DuplicateFeeSource)
        );
    }

    #[test]
    fn conflicting_fee_source_rejected() {
        let parent = sample_parent();
        let src = ConfirmedP2trFeeSource {
            outpoint: parent.input[0].previous_output,
            ..source(0xAA, 10_000, 3)
        };
        let req = P2aChildPlanRequest {
            fee_sources: vec![src],
            ..request(parent)
        };
        assert_eq!(
            plan_p2a_child(req),
            Err(PackagePlanError::ConflictingFeeSource)
        );
    }

    #[test]
    fn parent_outputs_exceed_inputs_rejected() {
        let req = P2aChildPlanRequest {
            parent_input_value_sat: 100_000, // less than 199520 + 240
            ..request(sample_parent())
        };
        assert_eq!(
            plan_p2a_child(req),
            Err(PackagePlanError::OutputsExceedInputs)
        );
    }

    #[test]
    fn insufficient_liquidity_rejected() {
        // A single tiny source and a huge target: the child fee exceeds the
        // child's own inputs (240 anchor + source), so change is negative.
        let req = P2aChildPlanRequest {
            fee_sources: vec![source(0xAA, 100, 3)],
            target_sat_per_vbyte: 100_000,
            minimum_package_sat_per_vbyte: 100_000,
            minimum_change_sat: 0,
            ..request(sample_parent())
        };
        assert_eq!(
            plan_p2a_child(req),
            Err(PackagePlanError::InsufficientLiquidity)
        );
    }

    #[test]
    fn uneconomical_change_rejected() {
        // Change is non-negative but below the requested minimum.
        let req = P2aChildPlanRequest {
            fee_sources: vec![source(0xAA, 1_000, 3)],
            target_sat_per_vbyte: 1,
            minimum_package_sat_per_vbyte: 1,
            minimum_change_sat: 50_000,
            ..request(sample_parent())
        };
        assert_eq!(
            plan_p2a_child(req),
            Err(PackagePlanError::UneconomicalChange)
        );
    }

    #[test]
    fn overflow_rejected() {
        // Sum of two u64::MAX sources overflows.
        let req = P2aChildPlanRequest {
            fee_sources: vec![source(0xAA, u64::MAX, 3), source(0xBB, u64::MAX, 3)],
            ..request(sample_parent())
        };
        assert_eq!(
            plan_p2a_child(req),
            Err(PackagePlanError::ArithmeticOverflow)
        );

        // A target so large that package_vsize * target overflows.
        let req = P2aChildPlanRequest {
            fee_sources: vec![source(0xAA, 10_000, 3)],
            target_sat_per_vbyte: u64::MAX,
            minimum_package_sat_per_vbyte: u64::MAX,
            minimum_change_sat: 0,
            ..request(sample_parent())
        };
        assert_eq!(
            plan_p2a_child(req),
            Err(PackagePlanError::ArithmeticOverflow)
        );
    }

    #[test]
    fn child_over_1000_vb_rejected() {
        // 20 sources of 10k sat at 1 sat/vB. The economical-change threshold
        // (160k) is only crossed once ~17 sources are selected, at which point
        // the predicted signed child exceeds 1,000 vB.
        let sources: Vec<_> = (0..20).map(|i| source(0x20 + i as u8, 10_000, 3)).collect();
        let req = P2aChildPlanRequest {
            fee_sources: sources,
            target_sat_per_vbyte: 1,
            minimum_package_sat_per_vbyte: 1,
            minimum_change_sat: 160_000,
            ..request(sample_parent())
        };
        let err = plan_p2a_child(req).unwrap_err();
        assert_eq!(err, PackagePlanError::ChildTooLarge);
    }

    #[test]
    fn predicted_weight_matches_actual_p2tr_witness_shape() {
        // The frozen rule: predict weight by inserting one 64-byte
        // SIGHASH_DEFAULT witness item per selected P2TR fee input while
        // keeping the P2A witness empty.
        let plan = plan_p2a_child(request(sample_parent())).unwrap();
        assert_eq!(
            as_signed_weight_wu(&plan.unsigned_child),
            plan.expected_signed_child_weight_wu
        );
        // And that predicted signed vsize stays within the planner's bound.
        assert!(plan.expected_signed_child_vsize <= MAX_P2A_CHILD_VSIZE);
    }

    #[test]
    fn package_vsize_is_separately_rounded_sum() {
        // Use the Task 001 golden parent (418 WU -> 105 vB) plus a one-source
        // child (561 WU -> 141 vB): the combined weight 979 WU rounds to 245
        // vB while the separately rounded sum is 105 + 141 = 246, proving the
        // package is priced against the sum of individually rounded vsizes.
        let parent = hex_tx(GOLDEN_PARENT_HEX);
        let req = P2aChildPlanRequest {
            parent: parent.clone(),
            parent_input_value_sat: 200_000,
            fee_sources: vec![source(0xAA, 10_000, 3)],
            change_script_pubkey: p2wpkh_script(),
            target_sat_per_vbyte: 1,
            minimum_package_sat_per_vbyte: 1,
            minimum_change_sat: 0,
        };
        let plan = plan_p2a_child(req).unwrap();
        assert_eq!(plan.expected_signed_child_vsize, 141);
        assert_eq!(plan.package_vsize, 105 + 141);
        let combined = (transaction_weight_wu(&parent).unwrap()
            + as_signed_weight_wu(&plan.unsigned_child))
        .div_ceil(4);
        assert_eq!(combined, 245);
        assert_eq!(plan.package_vsize, combined + 1);
    }

    #[test]
    fn validate_accepts_a_correct_signed_child() {
        let parent = sample_parent();
        let plan = plan_p2a_child(request(parent.clone())).unwrap();
        // Simulate a real signed child: P2A input stays empty, each fee input
        // gets a 64-byte witness item.
        let mut signed = plan.unsigned_child.clone();
        for (i, input) in signed.input.iter_mut().enumerate() {
            if i != 0 {
                let mut w = Witness::new();
                w.push([0u8; 64]);
                input.witness = w;
            }
        }
        assert!(validate_parent_child_package(&parent, &signed).is_ok());
    }

    #[test]
    fn validate_rejects_nonempty_p2a_scriptsig_and_witness() {
        let parent = sample_parent();
        let plan = plan_p2a_child(request(parent.clone())).unwrap();

        let mut bad_ss = plan.unsigned_child.clone();
        bad_ss.input[0].script_sig = ScriptBuf::from_bytes(vec![0x51]);
        assert_eq!(
            validate_parent_child_package(&parent, &bad_ss),
            Err(PackagePlanError::NonemptyP2aScriptSig)
        );

        let mut bad_wit = plan.unsigned_child.clone();
        let mut w = Witness::new();
        w.push([0x51]);
        bad_wit.input[0].witness = w;
        assert_eq!(
            validate_parent_child_package(&parent, &bad_wit),
            Err(PackagePlanError::NonemptyP2aWitness)
        );
    }

    #[test]
    fn validate_rejects_wrong_relationship_and_version() {
        let parent = sample_parent();
        let plan = plan_p2a_child(request(parent.clone())).unwrap();

        // Wrong input ordering: input 0 is not the parent's P2A.
        let mut bad_order = plan.unsigned_child.clone();
        bad_order.input.swap(0, 1);
        bad_order.input[0].witness = Witness::new();
        assert_eq!(
            validate_parent_child_package(&parent, &bad_order),
            Err(PackagePlanError::InvalidPackageRelationship)
        );

        // Wrong child version.
        let mut bad_ver = plan.unsigned_child.clone();
        bad_ver.version = Version(2);
        assert_eq!(
            validate_parent_child_package(&parent, &bad_ver),
            Err(PackagePlanError::WrongChildVersion)
        );

        // Wrong sequence.
        let mut bad_seq = plan.unsigned_child.clone();
        bad_seq.input[0].sequence = Sequence::MAX;
        assert_eq!(
            validate_parent_child_package(&parent, &bad_seq),
            Err(PackagePlanError::WrongSequence)
        );

        // Nonzero locktime.
        let mut bad_lock = plan.unsigned_child.clone();
        bad_lock.lock_time = LockTime::from_consensus(1);
        assert_eq!(
            validate_parent_child_package(&parent, &bad_lock),
            Err(PackagePlanError::NonZeroLockTime)
        );
    }

    /// Planner output against the Task 001 golden parent: the planner must
    /// accept the node-confirmed 418-WU / 105-vB parent and produce a child
    /// whose predicted signed weight is well-formed.
    #[test]
    fn plans_against_task001_golden_parent() {
        let parent = hex_tx(GOLDEN_PARENT_HEX);
        assert_eq!(transaction_vsize(&parent).unwrap(), 105);
        assert_eq!(transaction_weight_wu(&parent).unwrap(), 418);
        let req = P2aChildPlanRequest {
            parent,
            parent_input_value_sat: 200_000,
            fee_sources: vec![source(0xAA, 10_000, 3)],
            change_script_pubkey: p2wpkh_script(),
            target_sat_per_vbyte: 2,
            minimum_package_sat_per_vbyte: 1,
            minimum_change_sat: 0,
        };
        let plan = plan_p2a_child(req).unwrap();
        assert_eq!(plan.parent_fee_sat, 240);
        assert_eq!(plan.package_vsize, 105 + plan.expected_signed_child_vsize);
        assert_eq!(
            plan.child_fee_sat,
            plan.package_vsize * plan.effective_target_sat_per_vbyte - plan.parent_fee_sat
        );
    }
}
