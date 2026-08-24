//! Deterministic construction of an ordinary (non-CTV) multi-input,
//! one-or-two-output send transaction, and its key-path signing (Task 025 —
//! the Spending vertical's `plan_spend`/`sign_spend`).
//!
//! Everything here is pure and uses checked integer arithmetic only — no
//! floats, clock, filesystem, async, or RPC (DESIGN.md §7.1 / §13.2). The
//! planner performs no signing: the returned [`SpendPlan::unsigned_tx`] carries
//! empty scriptSigs and witnesses, and the caller (or the live Regtest helper)
//! signs every input. This module is deliberately **not** `sign_p2a_child`
//! reused as-is: that function is hardcoded to one fixed P2A-anchor input plus
//! N same-role fee inputs and exactly one change output, whereas a send needs N
//! possibly-mixed-role inputs (role 1 `IngressChange`, role 2 `Spending`, role
//! 6 `SpendingReceive`), a user-chosen destination, and zero or one change
//! output.
//!
//! # The frozen send transaction shape
//!
//! The send is an ordinary, non-CTV-committed transaction: version **2**,
//! locktime **0**, every input's sequence `RBF_NO_LOCKTIME_SEQUENCE`
//! (`0xffff_fffd`, RBF-signaling, no relative lock — the existing constant,
//! never a second constant for the same value), inputs in the selected
//! largest-first order, the destination output first, and the change output
//! second iff one exists. The change output (when present) pays the
//! `SpendingReceive` script supplied by the caller; a `SendMax` request
//! produces a single destination output and no change.
//!
//! # The frozen coin selection
//!
//! Candidates are selected **largest-first** (value descending, with a
//! deterministic outpoint tie-break), stopping once the requested amount plus
//! the fee for the current prefix is covered — the simplest correct algorithm,
//! not a sophisticated coin-selection strategy (matching Task 022's own
//! "simplest correct selection… this is not a general wallet" precedent). The
//! fee depends on the input count (each input adds a 64-byte key-path witness
//! item) and on whether a change output exists, so the planner walks prefixes
//! in ascending count, predicting the *signed* weight for each prefix via the
//! existing [`crate::fees::transaction_weight_wu`] over an exact template
//! (one 64-byte `SIGHASH_DEFAULT` witness item per input, the actual
//! destination script, and the change script iff a change output exists).
//!
//! # The frozen dust-change convention
//!
//! Frozen against the existing dust convention [`crate::bucket::compile_deposit`]
//! established for its own remainder handling (a nonzero sweep remainder is
//! emitted as an `IngressChange` output without a size check, because that
//! output is spendable wallet balance): a *send's* change is different — it is
//! a fresh `SpendingReceive` UTXO that would cost a fee to ever move, so a
//! change amount strictly below the caller-supplied dust threshold (the
//! project's `MINIMUM_CHANGE_SAT` = 330 sats) is **folded into the fee**, never
//! emitted as an unspendable dust output and never added to the destination
//! (the user requested an exact destination amount; silently inflating it would
//! violate their explicit instruction). The destination therefore always
//! receives exactly the requested amount, and the actual fee is
//! `sum(inputs) - amount` whenever no change output exists (which is always at
//! least the no-change fee, because the selection is only accepted once it
//! covers the with-change fee, which dominates it).
//!
//! # Signing convention (frozen)
//!
//! [`sign_spend`] uses the same key-path convention `sign_p2a_child` already
//! uses: `Prevouts::All` over every input's prevout (BIP-341 requires them
//! all), `SIGHASH_DEFAULT`, no merkle-root tweak (BIP-86 key-path-only), one
//! 64-byte signature per input, no aux randomness. It is generalized to N
//! inputs whose signers may be a mix of roles (per-vault role-2 indices,
//! per-session role-1 indices, and role-6 `SpendingReceive` indices). The
//! signer abstraction is [`crate::signing::TaprootSigner`], exactly as
//! `sign_p2a_child` uses, so both raw fixed test secrets (`RawKeySigner`) and
//! wallet-derived signers (`crate::keys::DerivedSigner`) can sign; each input's
//! derived BIP-86 script is verified against its actual prevout script BEFORE
//! any signature exists (the frozen key-mismatch rule).

use bitcoin::absolute::LockTime;
use bitcoin::blockdata::transaction::Version;
use bitcoin::hashes::Hash;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};

use crate::fees::{transaction_vsize, transaction_weight_wu, FeeError, RBF_NO_LOCKTIME_SEQUENCE};
use crate::signing::TaprootSigner;

/// The frozen default dust threshold for a send's change output (the project's
/// `MINIMUM_CHANGE_SAT` = 330 sats, comfortably above P2TR's standard dust).
pub const DEFAULT_DUST_THRESHOLD_SAT: u64 = 330;

/// What a send requests: an exact destination amount, or `SendMax` (consume
/// every candidate input, pay no change output, the destination receives
/// `sum(inputs) - fee`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendAmount {
    /// Send exactly this many satoshis to the destination.
    Exact(u64),
    /// Consume every candidate input; the destination receives the full
    /// remaining value after the fee; no change output.
    SendMax,
}

/// One candidate confirmed, wallet-controlled P2TR input UTXO that a send may
/// spend. Carries the `(account, role, index)` needed to derive its signer
/// (`role` is one of the Spending-balance roles 1/2/6; this module carries it
/// opaquely — the caller is responsible for supplying only Spending-owned
/// coordinates).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendInput {
    /// The confirmed outpoint of the UTXO.
    pub outpoint: OutPoint,
    /// The UTXO value in satoshis.
    pub value_sat: u64,
    /// The UTXO's P2TR scriptPubKey (`OP_1 <32-byte x-only pubkey>`).
    pub script_pubkey: ScriptBuf,
    /// The account coordinate of the signer.
    pub account: u32,
    /// The role coordinate of the signer (1, 2, or 6).
    pub role: u32,
    /// The index coordinate of the signer.
    pub index: u32,
}

/// Inputs for the deterministic spend planner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendPlanRequest {
    /// Candidate confirmed input UTXOs, in any caller order (the planner sorts
    /// largest-first).
    pub inputs: Vec<SpendInput>,
    /// The destination scriptPubKey (the user-chosen address, resolved by the
    /// `address_to_script_pubkey` binding on the web side).
    pub destination_script_pubkey: ScriptBuf,
    /// The amount to send (exact or `SendMax`).
    pub amount: SpendAmount,
    /// The `SpendingReceive` script the change output pays (unused when no
    /// change output exists).
    pub change_script_pubkey: ScriptBuf,
    /// Desired feerate in sat/vB (applied to the predicted signed vsize).
    pub target_sat_per_vbyte: u64,
    /// The change-dust threshold: a change amount strictly below this is folded
    /// into the fee rather than emitted as a dust output.
    pub dust_threshold_sat: u64,
}

/// A deterministic plan for an unsigned ordinary send transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendPlan {
    /// The unsigned send: version 2, locktime zero, inputs in largest-first
    /// selection order, the destination output first, and the change output
    /// second iff one exists. All scriptSigs and witnesses are empty
    /// (unsigned).
    pub unsigned_tx: Transaction,
    /// The selected inputs, in largest-first order (with their signer
    /// coordinates), a subset of the request's candidates.
    pub selected_inputs: Vec<SpendInput>,
    /// The exact destination amount in satoshis (the amount requested, or for
    /// `SendMax` the full remainder after the fee).
    pub destination_sat: u64,
    /// The change output's value (0 when `has_change_output` is false).
    pub change_sat: u64,
    /// Whether a change output exists (a change amount at or above the dust
    /// threshold).
    pub has_change_output: bool,
    /// The transaction's own fee: `sum(selected input values) - sum(outputs)`.
    /// When no change output exists this is `sum(inputs) - destination_sat`
    /// (the dust leftover is folded into the fee).
    pub fee_sat: u64,
    /// Predicted consensus weight of the *signed* send (each selected input
    /// carries one 64-byte `SIGHASH_DEFAULT` witness item).
    pub expected_signed_weight_wu: u64,
    /// `ceil(weight/4)` — the integer vsize the node will report for the
    /// signed send.
    pub expected_signed_vsize: u64,
    /// The effective target feerate (equals `target_sat_per_vbyte`; there is
    /// no minimum-package floor for an ordinary send).
    pub effective_target_sat_per_vbyte: u64,
}

/// A typed error distinguishing every deterministic failure the spend planner
/// can encounter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendPlanError {
    /// No candidate inputs were provided (a `SendMax` with zero candidates is
    /// also a typed rejection).
    EmptyInputs,
    /// A candidate input's outpoint appears more than once.
    DuplicateInput,
    /// A candidate input is not a P2TR scriptPubKey (every Spending-balance
    /// UTXO is P2TR).
    NonP2trInput,
    /// The target feerate is zero.
    ZeroTarget,
    /// The destination script is the same as one of the candidate inputs'
    /// own scripts (a pointless, confusing send-to-self-UTXO edge case,
    /// refused explicitly rather than silently allowing a no-op transaction).
    SameScriptDestination,
    /// The requested amount cannot be covered: even consuming every candidate
    /// input cannot pay the amount plus the fee for that input count.
    InsufficientFunds,
    /// An integer overflow occurred during checked arithmetic.
    ArithmeticOverflow,
    /// The weight/vsize/fee arithmetic failed.
    Fee(FeeError),
}

impl core::fmt::Display for SpendPlanError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msg = match self {
            SpendPlanError::EmptyInputs => "at least one input is required",
            SpendPlanError::DuplicateInput => "duplicate input outpoint",
            SpendPlanError::NonP2trInput => "input is not a P2TR scriptPubKey",
            SpendPlanError::ZeroTarget => "target feerate is zero",
            SpendPlanError::SameScriptDestination => {
                "destination script is the same as one of the inputs' own scripts"
            }
            SpendPlanError::InsufficientFunds => "insufficient funds to cover the amount plus fee",
            SpendPlanError::ArithmeticOverflow => "integer overflow in spend arithmetic",
            SpendPlanError::Fee(e) => return write!(f, "fee arithmetic failure: {e}"),
        };
        write!(f, "{msg}")
    }
}

impl std::error::Error for SpendPlanError {}

fn fee_to_spend_error(e: FeeError) -> SpendPlanError {
    match e {
        FeeError::Overflow => SpendPlanError::ArithmeticOverflow,
        FeeError::OutputsExceedInputs => SpendPlanError::InsufficientFunds,
        FeeError::ZeroTarget => SpendPlanError::ZeroTarget,
    }
}

/// Build the exact *signed* send serialization shape for a selected input
/// prefix and output shape, so its consensus weight predicts what the node
/// will report after signing: every input carries one 64-byte `SIGHASH_DEFAULT`
/// key-path witness item, outputs carry the actual destination/change scripts
/// (script length is what weight cares about).
fn predicted_spend_weight(
    outpoints: &[OutPoint],
    destination_script: &ScriptBuf,
    change_script: Option<&ScriptBuf>,
) -> Result<u64, SpendPlanError> {
    let mut witness = Witness::new();
    witness.push([0u8; 64]);
    let input: Vec<TxIn> = outpoints
        .iter()
        .map(|op| TxIn {
            previous_output: *op,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::from_consensus(RBF_NO_LOCKTIME_SEQUENCE),
            witness: witness.clone(),
        })
        .collect();
    let mut output = vec![TxOut {
        value: Amount::from_sat(0),
        script_pubkey: destination_script.clone(),
    }];
    if let Some(change) = change_script {
        output.push(TxOut {
            value: Amount::from_sat(0),
            script_pubkey: change.clone(),
        });
    }
    let tx = Transaction {
        version: Version(2),
        lock_time: LockTime::from_consensus(0),
        input,
        output,
    };
    transaction_weight_wu(&tx).map_err(fee_to_spend_error)
}

/// Build the unsigned send (empty scriptSigs and witnesses) for the selected
/// input prefix, destination value, and optional change output.
fn build_unsigned_tx(
    outpoints: &[OutPoint],
    destination_script: &ScriptBuf,
    destination_sat: u64,
    change_script: Option<&ScriptBuf>,
    change_sat: u64,
) -> Transaction {
    let input = outpoints
        .iter()
        .map(|op| TxIn {
            previous_output: *op,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::from_consensus(RBF_NO_LOCKTIME_SEQUENCE),
            witness: Witness::new(),
        })
        .collect();
    let mut output = vec![TxOut {
        value: Amount::from_sat(destination_sat),
        script_pubkey: destination_script.clone(),
    }];
    if let Some(change) = change_script {
        output.push(TxOut {
            value: Amount::from_sat(change_sat),
            script_pubkey: change.clone(),
        });
    }
    Transaction {
        version: Version(2),
        lock_time: LockTime::from_consensus(0),
        input,
        output,
    }
}

/// Deterministically plan an unsigned ordinary send transaction (see module
/// docs for the frozen shape, coin selection, and dust-change convention).
pub fn plan_spend(request: SpendPlanRequest) -> Result<SpendPlan, SpendPlanError> {
    // ---- Structural validation (refuses before any selection work). ----
    if request.inputs.is_empty() {
        return Err(SpendPlanError::EmptyInputs);
    }
    if request.target_sat_per_vbyte == 0 {
        return Err(SpendPlanError::ZeroTarget);
    }
    let mut seen: Vec<OutPoint> = Vec::with_capacity(request.inputs.len());
    for input in &request.inputs {
        if seen.contains(&input.outpoint) {
            return Err(SpendPlanError::DuplicateInput);
        }
        seen.push(input.outpoint);
        if !input.script_pubkey.is_p2tr() {
            return Err(SpendPlanError::NonP2trInput);
        }
        if request.destination_script_pubkey == input.script_pubkey {
            return Err(SpendPlanError::SameScriptDestination);
        }
    }

    // ---- Largest-first selection (value descending; a deterministic outpoint
    // tie-break keeps the selection stable). ----
    let mut sorted: Vec<&SpendInput> = request.inputs.iter().collect();
    sorted.sort_by(|a, b| {
        b.value_sat
            .cmp(&a.value_sat)
            .then_with(|| op_key(&a.outpoint).cmp(&op_key(&b.outpoint)))
    });

    match request.amount {
        SpendAmount::SendMax => {
            // Consume EVERY candidate input; one destination output, no change.
            let outpoints: Vec<OutPoint> = sorted.iter().map(|i| i.outpoint).collect();
            let total: u64 = sorted
                .iter()
                .try_fold(0u64, |acc, i| acc.checked_add(i.value_sat))
                .ok_or(SpendPlanError::ArithmeticOverflow)?;
            let expected_signed_weight_wu =
                predicted_spend_weight(&outpoints, &request.destination_script_pubkey, None)?;
            let expected_signed_vsize = expected_signed_weight_wu.div_ceil(4);
            let fee_sat = expected_signed_vsize
                .checked_mul(request.target_sat_per_vbyte)
                .ok_or(SpendPlanError::ArithmeticOverflow)?;
            if total < fee_sat {
                // The inputs cannot even pay the fee (the destination would
                // underflow).
                return Err(SpendPlanError::InsufficientFunds);
            }
            let destination_sat = total - fee_sat;
            let unsigned_tx = build_unsigned_tx(
                &outpoints,
                &request.destination_script_pubkey,
                destination_sat,
                None,
                0,
            );
            let selected_inputs: Vec<SpendInput> = sorted.into_iter().cloned().collect();
            Ok(SpendPlan {
                unsigned_tx,
                selected_inputs,
                destination_sat,
                change_sat: 0,
                has_change_output: false,
                fee_sat,
                expected_signed_weight_wu,
                expected_signed_vsize,
                effective_target_sat_per_vbyte: request.target_sat_per_vbyte,
            })
        }
        SpendAmount::Exact(amount) => {
            // Walk prefixes in ascending count (largest-first). For each prefix
            // that covers the amount plus the with-change fee, emit a plan with
            // a change output iff the change reaches the dust threshold,
            // otherwise fold the leftover into the fee (one destination output).
            let mut total: u64 = 0;
            for k in 1..=sorted.len() {
                total = total
                    .checked_add(sorted[k - 1].value_sat)
                    .ok_or(SpendPlanError::ArithmeticOverflow)?;
                let outpoints: Vec<OutPoint> = sorted[..k].iter().map(|i| i.outpoint).collect();
                let weight_with_change = predicted_spend_weight(
                    &outpoints,
                    &request.destination_script_pubkey,
                    Some(&request.change_script_pubkey),
                )?;
                let vsize_with_change = weight_with_change.div_ceil(4);
                let fee_with_change = vsize_with_change
                    .checked_mul(request.target_sat_per_vbyte)
                    .ok_or(SpendPlanError::ArithmeticOverflow)?;
                let covered = amount.checked_add(fee_with_change);
                match covered {
                    Some(c) if total >= c => {
                        let change = total - amount - fee_with_change;
                        if change >= request.dust_threshold_sat {
                            // With-change plan.
                            let unsigned_tx = build_unsigned_tx(
                                &outpoints,
                                &request.destination_script_pubkey,
                                amount,
                                Some(&request.change_script_pubkey),
                                change,
                            );
                            let selected_inputs: Vec<SpendInput> =
                                sorted[..k].iter().map(|i| (*i).clone()).collect();
                            return Ok(SpendPlan {
                                unsigned_tx,
                                selected_inputs,
                                destination_sat: amount,
                                change_sat: change,
                                has_change_output: true,
                                fee_sat: fee_with_change,
                                expected_signed_weight_wu: weight_with_change,
                                expected_signed_vsize: vsize_with_change,
                                effective_target_sat_per_vbyte: request.target_sat_per_vbyte,
                            });
                        }
                        // Dust (or zero) change: fold the leftover into the fee.
                        // No change output. `total >= amount + fee_with_change`
                        // guarantees `total >= amount + fee_no_change`, so the
                        // actual fee (`total - amount`) always covers the
                        // no-change shape.
                        let weight_no_change = predicted_spend_weight(
                            &outpoints,
                            &request.destination_script_pubkey,
                            None,
                        )?;
                        let vsize_no_change = weight_no_change.div_ceil(4);
                        let unsigned_tx = build_unsigned_tx(
                            &outpoints,
                            &request.destination_script_pubkey,
                            amount,
                            None,
                            0,
                        );
                        let selected_inputs: Vec<SpendInput> =
                            sorted[..k].iter().map(|i| (*i).clone()).collect();
                        return Ok(SpendPlan {
                            unsigned_tx,
                            selected_inputs,
                            destination_sat: amount,
                            change_sat: 0,
                            has_change_output: false,
                            fee_sat: total - amount,
                            expected_signed_weight_wu: weight_no_change,
                            expected_signed_vsize: vsize_no_change,
                            effective_target_sat_per_vbyte: request.target_sat_per_vbyte,
                        });
                    }
                    // amount + fee_with_change overflowed; the amount is absurd.
                    _ if covered.is_none() => return Err(SpendPlanError::InsufficientFunds),
                    _ => continue,
                }
            }
            Err(SpendPlanError::InsufficientFunds)
        }
    }
}

/// The deterministic outpoint tie-break key (stable string comparison).
fn op_key(op: &OutPoint) -> String {
    format!("{op}")
}

/// A fully signed ordinary send transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSpend {
    /// The signed send transaction (one 64-byte key-path witness item per
    /// input).
    pub signed_tx: Transaction,
    /// The signed send's consensus serialization (hex).
    pub signed_consensus_hex: String,
    /// The signed send's txid.
    pub txid: Txid,
    /// One signature per input, in input order.
    pub signatures: Vec<[u8; 64]>,
    /// The signed send's consensus weight.
    pub signed_weight_wu: u64,
    /// The signed send's integer vsize (through `vault_core::fees`).
    pub signed_vsize: u64,
}

/// A typed error from send signing. Every variant names the offending input
/// index or the precise failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpendSigningError {
    /// `signers.len() != plan.selected_inputs.len()`, or the unsigned
    /// transaction's input count does not match.
    ArityMismatch {
        /// The number of signers.
        signers: usize,
        /// The number of selected inputs.
        selected: usize,
        /// The unsigned transaction's input count.
        inputs: usize,
    },
    /// An input's prevout script is not the BIP-86 P2TR script of the
    /// corresponding signer key (rejected BEFORE any signature exists).
    InputScriptMismatch {
        /// The input index.
        input_index: usize,
        /// The expected (prevout) script.
        expected: ScriptBuf,
        /// The derived (signer) script.
        derived: ScriptBuf,
    },
    /// The key-path sighash computation failed.
    SighashFailure {
        /// The input index.
        input_index: usize,
    },
    /// A freshly produced signature failed verification against the tweaked
    /// output key.
    SignatureVerificationFailed {
        /// The input index.
        input_index: usize,
    },
    /// The signer rejected the request.
    Signer(crate::signing::SignerError),
    /// The signed weight disagrees with the planner's prediction.
    WeightMismatch {
        /// The predicted weight.
        expected: u64,
        /// The observed weight.
        actual: u64,
    },
    /// The signed vsize disagrees with the planner's prediction.
    VsizeMismatch {
        /// The predicted vsize.
        expected: u64,
        /// The observed vsize.
        actual: u64,
    },
    /// The weight/vsize computation failed.
    Fee(crate::fees::FeeError),
}

impl core::fmt::Display for SpendSigningError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SpendSigningError::ArityMismatch {
                signers,
                selected,
                inputs,
            } => write!(
                f,
                "arity mismatch: {signers} signers, {selected} selected inputs, {inputs} transaction inputs"
            ),
            SpendSigningError::InputScriptMismatch {
                input_index,
                expected,
                derived,
            } => write!(
                f,
                "input script mismatch at {input_index}: expected {} derived {}",
                hex(expected.as_bytes()),
                hex(derived.as_bytes())
            ),
            SpendSigningError::SighashFailure { input_index } => {
                write!(f, "key-path sighash failure at input {input_index}")
            }
            SpendSigningError::SignatureVerificationFailed { input_index } => {
                write!(f, "signature verification failed at input {input_index}")
            }
            SpendSigningError::Signer(e) => write!(f, "signer error: {e}"),
            SpendSigningError::WeightMismatch { expected, actual } => write!(
                f,
                "signed weight {actual} wu != planner prediction {expected} wu"
            ),
            SpendSigningError::VsizeMismatch { expected, actual } => write!(
                f,
                "signed vsize {actual} vB != planner prediction {expected} vB"
            ),
            SpendSigningError::Fee(e) => write!(f, "fee arithmetic failure: {e}"),
        }
    }
}

impl std::error::Error for SpendSigningError {}

/// Sign a [`SpendPlan`]'s inputs with a BIP-86 key-path `SIGHASH_DEFAULT`
/// signature each — the same convention `sign_p2a_child` uses for its fee
/// inputs, generalized to N possibly-mixed-role inputs. `signers` is
/// one-per-selected-input in `plan.selected_inputs` order; every prevout comes
/// from the plan and `Prevouts::All` is used, exactly as `sign_p2a_child`
/// requires.
pub fn sign_spend(
    plan: &SpendPlan,
    signers: &[&dyn TaprootSigner],
) -> Result<SignedSpend, SpendSigningError> {
    // 1. Arity.
    if signers.len() != plan.selected_inputs.len()
        || plan.unsigned_tx.input.len() != plan.selected_inputs.len()
    {
        return Err(SpendSigningError::ArityMismatch {
            signers: signers.len(),
            selected: plan.selected_inputs.len(),
            inputs: plan.unsigned_tx.input.len(),
        });
    }

    // 2. Full prevouts from the plan.
    let prevouts: Vec<bitcoin::TxOut> = plan
        .selected_inputs
        .iter()
        .map(|input| bitcoin::TxOut {
            value: Amount::from_sat(input.value_sat),
            script_pubkey: input.script_pubkey.clone(),
        })
        .collect();

    let mut tx = plan.unsigned_tx.clone();
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let mut signatures = Vec::with_capacity(signers.len());

    // 3/4/5. Sign each input.
    for (i, signer) in signers.iter().enumerate() {
        // 3. The signer's BIP-86 P2TR script must equal the prevout's script
        //    (rejected BEFORE any signature exists).
        let derived_script = ScriptBuf::new_p2tr(&secp, signer.x_only_public_key(), None);
        if derived_script != plan.selected_inputs[i].script_pubkey {
            return Err(SpendSigningError::InputScriptMismatch {
                input_index: i,
                expected: plan.selected_inputs[i].script_pubkey.clone(),
                derived: derived_script,
            });
        }

        // 4. Key-path sighash + sign with the BIP-86 tweak (None).
        use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
        let mut cache = SighashCache::new(&tx);
        let sighash = cache
            .taproot_key_spend_signature_hash(i, &Prevouts::All(&prevouts), TapSighashType::Default)
            .map_err(|_| SpendSigningError::SighashFailure { input_index: i })?;
        let sighash_bytes = sighash.to_byte_array();
        let signature = signer
            .sign_key_path(sighash_bytes, None)
            .map_err(SpendSigningError::Signer)?;

        // Verify against the tweaked output key before it escapes.
        use bitcoin::key::TapTweak;
        let tweaked_key = signer
            .x_only_public_key()
            .tap_tweak(&secp, None)
            .0
            .to_x_only_public_key();
        let message = bitcoin::secp256k1::Message::from_digest(sighash_bytes);
        let sig = bitcoin::secp256k1::schnorr::Signature::from_slice(&signature)
            .map_err(|_| SpendSigningError::SignatureVerificationFailed { input_index: i })?;
        secp.verify_schnorr(&sig, &message, &tweaked_key)
            .map_err(|_| SpendSigningError::SignatureVerificationFailed { input_index: i })?;

        signatures.push(signature);
        let mut witness = Witness::new();
        witness.push(signature);
        tx.input[i].witness = witness;
    }

    // 6. Post-conditions.
    let signed_weight_wu = transaction_weight_wu(&tx).map_err(SpendSigningError::Fee)?;
    if signed_weight_wu != plan.expected_signed_weight_wu {
        return Err(SpendSigningError::WeightMismatch {
            expected: plan.expected_signed_weight_wu,
            actual: signed_weight_wu,
        });
    }
    let signed_vsize = transaction_vsize(&tx).map_err(SpendSigningError::Fee)?;
    if signed_vsize != plan.expected_signed_vsize {
        return Err(SpendSigningError::VsizeMismatch {
            expected: plan.expected_signed_vsize,
            actual: signed_vsize,
        });
    }

    let txid = tx.compute_txid();
    let signed_consensus_hex = hex(&bitcoin::consensus::serialize(&tx));
    Ok(SignedSpend {
        signed_tx: tx,
        signed_consensus_hex,
        txid,
        signatures,
        signed_weight_wu,
        signed_vsize,
    })
}

/// Lowercase hex of a byte slice (public data only).
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
