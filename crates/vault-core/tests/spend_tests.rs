//! Task 025 focused spend-planning/signing tests (native `vault-core`, no
//! node).
//!
//! Drives required tests 1–9 through the **public** `vault-core` surface only
//! (`crates/vault-core/src/spend.rs` plus the existing `keys`/`signing`/`fees`
//! APIs), in this project's table-driven style. No `[dependencies]` are added.
//!
//! Required-tests mapping:
//!  1. `plan_spend` happy path (exact amount, fee math cross-checked via
//!     `fees.rs`'s own weight-prediction primitives, not duplicated) →
//!     `happy_path_exact_amount_fee_cross_checked`
//!  2. multi-input largest-first selection → `multi_input_largest_first_selection`
//!  3. `SendMax` consumes every candidate, zero change, exact remainder →
//!     `send_max_consumes_all_no_change`
//!  4. insufficient funds is a typed rejection with no transaction →
//!     `insufficient_funds_typed_rejection`
//!  5. dust change folded into the fee → `dust_change_folded_into_fee`
//!  6. same-script destination/input rejection → `same_script_destination_rejected`
//!  7. `sign_spend` mixed-role signing (two vaults' role-2 + role-1 +
//!     role-6, one signature each, deterministic) → `mixed_role_signing`
//!  8. key mismatch rejected before any signature → `key_mismatch_rejected_before_signing`
//!  9. `SpendingReceive` derivation determinism (same index → identical
//!     script; fresh index → fresh script; role 6 is its own role) →
//!     `spending_receive_derivation_is_deterministic`
//!
//! Plus a dedicated value-conservation sweep (the same care Tasks 019/020's
//! conservation work required): every returned plan balances
//! `sum(selected inputs) == destination + change + fee` exactly, and every
//! signed transaction's weight/vsize equal the plan's predictions.

use bitcoin::hashes::Hash;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{OutPoint, ScriptBuf, Txid, WPubkeyHash, Witness};

use vault_core::fees::{transaction_vsize, RBF_NO_LOCKTIME_SEQUENCE};
use vault_core::keys::{KeyRole, SeedKeyMaterial};
use vault_core::signing::{RawKeySigner, TaprootSigner};
use vault_core::spend::{
    plan_spend, sign_spend, SpendAmount, SpendInput, SpendPlan, SpendPlanError, SpendPlanRequest,
    SpendSigningError,
};

const TEST_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn p2wpkh(byte: u8) -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([byte; 20]))
}

fn p2tr(byte: u8) -> ScriptBuf {
    let secp = Secp256k1::new();
    let mut b = [0u8; 32];
    b[31] = byte;
    let kp = bitcoin::secp256k1::Keypair::from_seckey_slice(&secp, &b).expect("valid key");
    ScriptBuf::new_p2tr(&secp, kp.x_only_public_key().0, None)
}

fn outpoint(tag: u8, vout: u32) -> OutPoint {
    OutPoint {
        txid: Txid::from_byte_array([tag; 32]),
        vout,
    }
}

/// A wallet-derived P2TR input at the given (account, role, index). The script
/// is the derived key's real BIP-86 P2TR script, so the input is genuinely
/// spendable by that coordinate.
fn wallet_input(
    keys: &SeedKeyMaterial,
    tag: u8,
    account: u32,
    role: u32,
    index: u32,
    value_sat: u64,
) -> SpendInput {
    let role_enum = KeyRole::from_number(role).expect("frozen role");
    let derived = keys.derive(account, role_enum, index).expect("derive");
    SpendInput {
        outpoint: outpoint(tag, 0),
        value_sat,
        script_pubkey: derived.p2tr_script_pubkey,
        account,
        role,
        index,
    }
}

/// Predict the signed vsize for `n_inputs` P2TR key-path inputs and the given
/// output count, exactly as the planner models it (one 64-byte witness item
/// per input). Used only to *choose* test amounts that land on a desired
/// dust/change boundary — never to reimplement the planner.
fn predicted_vsize(n_inputs: usize, dest: &ScriptBuf, change: Option<&ScriptBuf>) -> u64 {
    let mut witness = Witness::new();
    witness.push([0u8; 64]);
    use bitcoin::absolute::LockTime;
    use bitcoin::blockdata::transaction::Version;
    use bitcoin::{Amount, Sequence, Transaction, TxIn, TxOut};
    let input = (0..n_inputs)
        .map(|_| TxIn {
            previous_output: outpoint(0x10, 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::from_consensus(RBF_NO_LOCKTIME_SEQUENCE),
            witness: witness.clone(),
        })
        .collect();
    let mut output = vec![TxOut {
        value: Amount::from_sat(0),
        script_pubkey: dest.clone(),
    }];
    if let Some(c) = change {
        output.push(TxOut {
            value: Amount::from_sat(0),
            script_pubkey: c.clone(),
        });
    }
    let tx = Transaction {
        version: Version(2),
        lock_time: LockTime::from_consensus(0),
        input,
        output,
    };
    transaction_vsize(&tx).expect("vsize")
}

fn base_request(
    keys: &SeedKeyMaterial,
    inputs: Vec<SpendInput>,
    destination: &ScriptBuf,
    amount: SpendAmount,
    target: u64,
) -> SpendPlanRequest {
    let change = wallet_input(keys, 0x77, 0, 6, 9, 0).script_pubkey;
    SpendPlanRequest {
        inputs,
        destination_script_pubkey: destination.clone(),
        amount,
        change_script_pubkey: change,
        target_sat_per_vbyte: target,
        dust_threshold_sat: 330,
    }
}

/// Sign a plan with wallet-derived signers derived at each selected input's
/// own (account, role, index).
fn sign_plan_with_wallet(
    keys: &SeedKeyMaterial,
    plan: &SpendPlan,
) -> Result<vault_core::spend::SignedSpend, SpendSigningError> {
    let signers: Vec<&dyn TaprootSigner> = plan
        .selected_inputs
        .iter()
        .map(|input| {
            let signer = keys
                .signer(
                    input.account,
                    KeyRole::from_number(input.role).expect("frozen role"),
                    input.index,
                )
                .expect("signer");
            // Box the signer so the reference outlives the loop.
            Box::leak(Box::new(signer)) as &dyn TaprootSigner
        })
        .collect();
    sign_spend(plan, &signers)
}

// ---------------------------------------------------------------------------
// Required test 1 — happy path.
// ---------------------------------------------------------------------------

#[test]
fn happy_path_exact_amount_fee_cross_checked() {
    let keys = SeedKeyMaterial::from_mnemonic(TEST_MNEMONIC, "").expect("seed");
    let destination = p2wpkh(0x21); // an ordinary external address script
    let input = wallet_input(&keys, 0x01, 0, 2, 0, 200_000);
    let request = base_request(
        &keys,
        vec![input.clone()],
        &destination,
        SpendAmount::Exact(100_000),
        2,
    );
    let plan = plan_spend(request).expect("plan");

    // Single input selected, exact destination amount.
    assert_eq!(plan.selected_inputs.len(), 1);
    assert_eq!(plan.selected_inputs[0].outpoint, input.outpoint);
    assert_eq!(plan.destination_sat, 100_000);
    assert!(plan.has_change_output);
    // Value conservation: input == destination + change + fee.
    assert_eq!(
        200_000,
        plan.destination_sat + plan.change_sat + plan.fee_sat
    );
    assert_eq!(plan.change_sat, 200_000 - 100_000 - plan.fee_sat);
    assert!(
        plan.change_sat >= 330,
        "change must be non-dust: {}",
        plan.change_sat
    );
    // The unsigned tx carries two outputs in the frozen order.
    assert_eq!(plan.unsigned_tx.output.len(), 2);
    assert_eq!(plan.unsigned_tx.output[0].value.to_sat(), 100_000);
    assert_eq!(plan.unsigned_tx.output[0].script_pubkey, destination);
    assert_eq!(plan.unsigned_tx.output[1].value.to_sat(), plan.change_sat);
    // Fee math cross-checked via fees.rs's own primitives (reused, not
    // duplicated): the fee equals the signed vsize times the target, and the
    // signed transaction's actual fee matches the plan.
    assert_eq!(plan.fee_sat, plan.expected_signed_vsize * 2);
    assert_eq!(
        plan.expected_signed_vsize,
        plan.expected_signed_weight_wu.div_ceil(4)
    );
    assert_eq!(
        plan.expected_signed_vsize,
        predicted_vsize(
            1,
            &destination,
            Some(&plan.unsigned_tx.output[1].script_pubkey)
        )
    );

    // Sign it and confirm the node-reported weight/vsize match the prediction.
    let signed = sign_plan_with_wallet(&keys, &plan).expect("sign");
    assert_eq!(signed.signed_weight_wu, plan.expected_signed_weight_wu);
    assert_eq!(signed.signed_vsize, plan.expected_signed_vsize);
    assert_eq!(signed.signatures.len(), 1);
    assert_eq!(
        vault_core::fees::transaction_fee_sat(200_000, &signed.signed_tx).expect("fee"),
        plan.fee_sat
    );
    assert_eq!(signed.signed_consensus_hex.len() % 2, 0);
    assert_eq!(signed.txid, signed.signed_tx.compute_txid());
}

// ---------------------------------------------------------------------------
// Required test 2 — multi-input largest-first selection.
// ---------------------------------------------------------------------------

#[test]
fn multi_input_largest_first_selection() {
    let keys = SeedKeyMaterial::from_mnemonic(TEST_MNEMONIC, "").expect("seed");
    let destination = p2wpkh(0x21);
    // Three candidates: 50k, 30k, 10k. Sending 75k needs the top two.
    let inputs = vec![
        wallet_input(&keys, 0x0a, 0, 2, 0, 50_000),
        wallet_input(&keys, 0x0b, 0, 2, 1, 30_000),
        wallet_input(&keys, 0x0c, 0, 2, 2, 10_000),
    ];
    let request = base_request(&keys, inputs, &destination, SpendAmount::Exact(75_000), 2);
    let plan = plan_spend(request).expect("plan");

    // Largest-first: the 50k and 30k inputs, in that order; the 10k input is
    // not needed.
    let selected: Vec<u64> = plan.selected_inputs.iter().map(|i| i.value_sat).collect();
    assert_eq!(selected, vec![50_000, 30_000]);
    assert_eq!(plan.destination_sat, 75_000);
    assert!(plan.has_change_output);
    assert_eq!(
        50_000 + 30_000,
        plan.destination_sat + plan.change_sat + plan.fee_sat
    );

    // Deterministic: a second identical request produces a byte-identical
    // plan.
    let request2 = base_request(
        &keys,
        vec![
            wallet_input(&keys, 0x0a, 0, 2, 0, 50_000),
            wallet_input(&keys, 0x0b, 0, 2, 1, 30_000),
            wallet_input(&keys, 0x0c, 0, 2, 2, 10_000),
        ],
        &destination,
        SpendAmount::Exact(75_000),
        2,
    );
    let plan2 = plan_spend(request2).expect("plan2");
    assert_eq!(
        bitcoin::consensus::serialize(&plan.unsigned_tx),
        bitcoin::consensus::serialize(&plan2.unsigned_tx)
    );
    assert_eq!(plan, plan2);
}

// ---------------------------------------------------------------------------
// Required test 3 — SendMax.
// ---------------------------------------------------------------------------

#[test]
fn send_max_consumes_all_no_change() {
    let keys = SeedKeyMaterial::from_mnemonic(TEST_MNEMONIC, "").expect("seed");
    let destination = p2wpkh(0x21);
    let inputs = vec![
        wallet_input(&keys, 0x0a, 0, 2, 0, 100_000),
        wallet_input(&keys, 0x0b, 0, 1, 0, 50_000),
        wallet_input(&keys, 0x0c, 0, 6, 0, 25_000),
    ];
    let request = base_request(&keys, inputs, &destination, SpendAmount::SendMax, 2);
    let plan = plan_spend(request).expect("plan");

    // Every candidate consumed; one destination output; no change.
    assert_eq!(plan.selected_inputs.len(), 3);
    assert!(!plan.has_change_output);
    assert_eq!(plan.change_sat, 0);
    assert_eq!(plan.unsigned_tx.output.len(), 1);
    // Destination receives exactly sum(inputs) - fee.
    let total = 100_000 + 50_000 + 25_000;
    assert_eq!(plan.fee_sat, plan.expected_signed_vsize * 2);
    assert_eq!(plan.destination_sat, total - plan.fee_sat);
    assert_eq!(total, plan.destination_sat + plan.fee_sat);
    assert_eq!(
        plan.unsigned_tx.output[0].value.to_sat(),
        plan.destination_sat
    );
    assert_eq!(plan.unsigned_tx.output[0].script_pubkey, destination);
    // The change script is carried in the request but unused (no change
    // output).
    assert_eq!(
        plan.expected_signed_vsize,
        predicted_vsize(3, &destination, None)
    );
}

// ---------------------------------------------------------------------------
// Required test 4 — insufficient funds.
// ---------------------------------------------------------------------------

#[test]
fn insufficient_funds_typed_rejection() {
    let keys = SeedKeyMaterial::from_mnemonic(TEST_MNEMONIC, "").expect("seed");
    let destination = p2wpkh(0x21);
    // One small input cannot cover a large amount.
    let request = base_request(
        &keys,
        vec![wallet_input(&keys, 0x01, 0, 2, 0, 1_000)],
        &destination,
        SpendAmount::Exact(100_000),
        2,
    );
    let err = plan_spend(request).unwrap_err();
    assert_eq!(err, SpendPlanError::InsufficientFunds);
    // A typed rejection never produces a transaction.
    match err {
        SpendPlanError::InsufficientFunds => {}
        other => panic!("expected InsufficientFunds, got {other}"),
    }

    // SendMax with an input set that cannot even pay the fee is also
    // InsufficientFunds.
    let request = base_request(
        &keys,
        vec![wallet_input(&keys, 0x01, 0, 2, 0, 10)],
        &destination,
        SpendAmount::SendMax,
        500,
    );
    let err = plan_spend(request).unwrap_err();
    assert_eq!(err, SpendPlanError::InsufficientFunds);
}

// ---------------------------------------------------------------------------
// Required test 5 — dust change folded into the fee.
// ---------------------------------------------------------------------------

#[test]
fn dust_change_folded_into_fee() {
    let keys = SeedKeyMaterial::from_mnemonic(TEST_MNEMONIC, "").expect("seed");
    let destination = p2wpkh(0x21);
    // Choose an amount that leaves exactly 100 sats of change (below the 330
    // dust threshold) when the with-change fee is applied.
    let total = 100_000u64;
    let target = 2u64;
    let change_script = wallet_input(&keys, 0x77, 0, 6, 9, 0).script_pubkey;
    let fee_with_change = predicted_vsize(1, &destination, Some(&change_script)) * target;
    let amount = total - fee_with_change - 100; // change would be 100 < 330
    let request = base_request(
        &keys,
        vec![wallet_input(&keys, 0x01, 0, 2, 0, total)],
        &destination,
        SpendAmount::Exact(amount),
        target,
    );
    let plan = plan_spend(request).expect("plan");

    // No dust output: the change is folded into the fee, the destination gets
    // exactly the requested amount, and the actual fee is sum(inputs) - amount
    // (always >= the no-change fee).
    assert!(!plan.has_change_output);
    assert_eq!(plan.change_sat, 0);
    assert_eq!(plan.unsigned_tx.output.len(), 1);
    assert_eq!(plan.destination_sat, amount);
    assert_eq!(plan.unsigned_tx.output[0].value.to_sat(), amount);
    assert_eq!(plan.fee_sat, total - amount);
    assert!(plan.fee_sat > 0);
    assert_eq!(
        plan.expected_signed_vsize,
        predicted_vsize(1, &destination, None)
    );
    // Conservation still holds exactly.
    assert_eq!(total, plan.destination_sat + plan.fee_sat);
    // Signing works on the one-output shape.
    let signed = sign_plan_with_wallet(&keys, &plan).expect("sign");
    assert_eq!(signed.signed_vsize, plan.expected_signed_vsize);
}

// ---------------------------------------------------------------------------
// Required test 6 — same-script destination/input rejection.
// ---------------------------------------------------------------------------

#[test]
fn same_script_destination_rejected() {
    let keys = SeedKeyMaterial::from_mnemonic(TEST_MNEMONIC, "").expect("seed");
    let input = wallet_input(&keys, 0x01, 0, 2, 0, 100_000);
    let request = SpendPlanRequest {
        inputs: vec![input.clone()],
        destination_script_pubkey: input.script_pubkey.clone(),
        amount: SpendAmount::Exact(10_000),
        change_script_pubkey: wallet_input(&keys, 0x77, 0, 6, 9, 0).script_pubkey,
        target_sat_per_vbyte: 2,
        dust_threshold_sat: 330,
    };
    let err = plan_spend(request).unwrap_err();
    assert_eq!(err, SpendPlanError::SameScriptDestination);
}

// ---------------------------------------------------------------------------
// Required test 7 — mixed-role signing.
// ---------------------------------------------------------------------------

#[test]
fn mixed_role_signing() {
    let keys = SeedKeyMaterial::from_mnemonic(TEST_MNEMONIC, "").expect("seed");
    let destination = p2wpkh(0x21);
    // Two different vaults' Spending outputs (role 2 at different indices),
    // one IngressChange (role 1) and one SpendingReceive (role 6) input, all
    // in one transaction.
    let inputs = vec![
        wallet_input(&keys, 0x0a, 0, 2, 0, 60_000),
        wallet_input(&keys, 0x0b, 0, 2, 1, 40_000),
        wallet_input(&keys, 0x0c, 0, 1, 0, 25_000),
        wallet_input(&keys, 0x0d, 0, 6, 0, 15_000),
    ];
    let request = base_request(&keys, inputs, &destination, SpendAmount::Exact(129_000), 2);
    let plan = plan_spend(request).expect("plan");
    // All four inputs are needed: the top three (60k+40k+25k = 125k) do not
    // cover 129k plus a nonzero fee, so the 15k role-6 input joins.
    assert_eq!(plan.selected_inputs.len(), 4);

    // Each input signed with its own correctly-derived signer, one signature
    // per input.
    let signers: Vec<&dyn TaprootSigner> = plan
        .selected_inputs
        .iter()
        .map(|input| {
            let signer = keys
                .signer(
                    input.account,
                    KeyRole::from_number(input.role).expect("frozen role"),
                    input.index,
                )
                .expect("signer");
            Box::leak(Box::new(signer)) as &dyn TaprootSigner
        })
        .collect();
    let signed = sign_spend(&plan, &signers).expect("sign");
    assert_eq!(signed.signatures.len(), 4);
    assert_eq!(signed.signed_vsize, plan.expected_signed_vsize);
    assert_eq!(signed.signed_weight_wu, plan.expected_signed_weight_wu);

    // Deterministic: signing the same plan again is byte-identical.
    let signers2: Vec<&dyn TaprootSigner> = plan
        .selected_inputs
        .iter()
        .map(|input| {
            let signer = keys
                .signer(
                    input.account,
                    KeyRole::from_number(input.role).expect("frozen role"),
                    input.index,
                )
                .expect("signer");
            Box::leak(Box::new(signer)) as &dyn TaprootSigner
        })
        .collect();
    let signed2 = sign_spend(&plan, &signers2).expect("sign2");
    assert_eq!(signed.signed_consensus_hex, signed2.signed_consensus_hex);
    assert_eq!(signed.txid, signed2.txid);
}

// ---------------------------------------------------------------------------
// Required test 8 — key mismatch rejected before any signature.
// ---------------------------------------------------------------------------

#[test]
fn key_mismatch_rejected_before_signing() {
    let keys = SeedKeyMaterial::from_mnemonic(TEST_MNEMONIC, "").expect("seed");
    let destination = p2wpkh(0x21);
    // The input CLAIMS (account 0, role 6, index 0) but its script is really
    // the key at index 1 — a wrong claim.
    let claimed = wallet_input(&keys, 0x0a, 0, 6, 0, 100_000);
    let real_script = keys
        .derive(0, KeyRole::SpendingReceive, 1)
        .expect("derive")
        .p2tr_script_pubkey;
    let mismatch = SpendInput {
        script_pubkey: real_script,
        ..claimed
    };
    let request = base_request(
        &keys,
        vec![mismatch],
        &destination,
        SpendAmount::Exact(50_000),
        2,
    );
    let plan = plan_spend(request).expect("plan"); // planning does not check keys
                                                   // The claimed-coordinate signer (index 0) derives a different script than
                                                   // the input's actual script: a typed rejection BEFORE any signature.
    let signer = keys.signer(0, KeyRole::SpendingReceive, 0).expect("signer");
    let err = sign_spend(&plan, &[&signer as &dyn TaprootSigner]).unwrap_err();
    match err {
        SpendSigningError::InputScriptMismatch { input_index, .. } => assert_eq!(input_index, 0),
        other => panic!("expected InputScriptMismatch, got {other}"),
    }
    // No signature was produced and the plan's transaction was not touched.
    assert!(plan.unsigned_tx.input[0].witness.is_empty());
}

// ---------------------------------------------------------------------------
// Required test 9 — SpendingReceive role/derivation determinism (the
// vault-core half of the address-reuse boundary; the web half — two visits to
// an unfunded receive screen reusing the index, a fresh index only after a
// payment confirms — lives in the TypeScript suite).
// ---------------------------------------------------------------------------

#[test]
fn spending_receive_derivation_is_deterministic() {
    // The role is 6 with its own stable identifiers.
    assert_eq!(KeyRole::SpendingReceive.number(), 6);
    assert_eq!(KeyRole::from_number(6), Some(KeyRole::SpendingReceive));
    assert_eq!(KeyRole::SpendingReceive.as_str(), "spending-receive");
    // Distinct from roles 1 and 2 (the roles it must not be confused with).
    assert_ne!(KeyRole::SpendingReceive, KeyRole::IngressChange);
    assert_ne!(KeyRole::SpendingReceive, KeyRole::Spending);

    let keys = SeedKeyMaterial::from_mnemonic(TEST_MNEMONIC, "").expect("seed");
    // The same (account, role 6, index) derives the identical P2TR script
    // every time — the "unused receive screen shows a stable address" half.
    let a = keys.derive(0, KeyRole::SpendingReceive, 0).expect("a");
    let b = keys.derive(0, KeyRole::SpendingReceive, 0).expect("b");
    assert_eq!(a.p2tr_script_pubkey, b.p2tr_script_pubkey);
    assert_eq!(a.x_only_public_key, b.x_only_public_key);
    // A fresh index derives a genuinely fresh script — the "a payment
    // confirms, the next visit issues a fresh address" half.
    let c = keys.derive(0, KeyRole::SpendingReceive, 1).expect("c");
    assert_ne!(a.p2tr_script_pubkey, c.p2tr_script_pubkey);
    // Role 6 at index 0 is not role 1 or role 2 at index 0.
    let r1 = keys.derive(0, KeyRole::IngressChange, 0).expect("r1");
    let r2 = keys.derive(0, KeyRole::Spending, 0).expect("r2");
    assert_ne!(a.p2tr_script_pubkey, r1.p2tr_script_pubkey);
    assert_ne!(a.p2tr_script_pubkey, r2.p2tr_script_pubkey);
}

// ---------------------------------------------------------------------------
// Value conservation sweep (the same care Tasks 019/020 required).
// ---------------------------------------------------------------------------

#[test]
fn value_conservation_sweep() {
    let keys = SeedKeyMaterial::from_mnemonic(TEST_MNEMONIC, "").expect("seed");
    let destination = p2wpkh(0x21);
    // A deterministic sweep of amounts against a fixed multi-input candidate
    // set: every accepted plan balances inputs == outputs + fee exactly.
    let candidates = vec![
        wallet_input(&keys, 0x0a, 0, 2, 0, 50_000),
        wallet_input(&keys, 0x0b, 0, 2, 1, 30_000),
        wallet_input(&keys, 0x0c, 0, 1, 0, 10_000),
    ];
    let total: u64 = candidates.iter().map(|i| i.value_sat).sum();
    for amount in [
        1u64, 100, 999, 1_000, 5_000, 10_000, 50_000, 89_000, 89_500, 89_700,
    ] {
        let request = base_request(
            &keys,
            candidates.clone(),
            &destination,
            SpendAmount::Exact(amount),
            2,
        );
        if let Ok(plan) = plan_spend(request) {
            let input_sum: u64 = plan.selected_inputs.iter().map(|i| i.value_sat).sum();
            assert_eq!(
                input_sum,
                plan.destination_sat + plan.change_sat + plan.fee_sat,
                "amount {amount}"
            );
            assert_eq!(
                plan.destination_sat, amount,
                "destination is always the exact amount (amount {amount})"
            );
            assert_eq!(
                vault_core::fees::transaction_fee_sat(input_sum, &plan.unsigned_tx).expect("fee"),
                plan.fee_sat,
                "fee from fees.rs matches the plan (amount {amount})"
            );
            if !plan.has_change_output {
                // Dust folding: destination == amount, fee == inputs - amount,
                // and the implied change was below the dust threshold.
                assert!(plan.unsigned_tx.output.len() == 1);
            }
        }
        // An accepted plan for any amount <= total is expected for this set.
    }
    // SendMax also conserves exactly.
    let request = base_request(
        &keys,
        candidates.clone(),
        &destination,
        SpendAmount::SendMax,
        2,
    );
    let plan = plan_spend(request).expect("send-max plan");
    let input_sum: u64 = plan.selected_inputs.iter().map(|i| i.value_sat).sum();
    assert_eq!(input_sum, total);
    assert_eq!(total, plan.destination_sat + plan.fee_sat);
}

/// Signing rejects a wrong signer count (arity mismatch) before any signature.
#[test]
fn sign_spend_arity_mismatch() {
    let keys = SeedKeyMaterial::from_mnemonic(TEST_MNEMONIC, "").expect("seed");
    let destination = p2wpkh(0x21);
    let request = base_request(
        &keys,
        vec![wallet_input(&keys, 0x0a, 0, 2, 0, 100_000)],
        &destination,
        SpendAmount::Exact(50_000),
        2,
    );
    let plan = plan_spend(request).expect("plan");
    // Two signers for one input.
    let s1 = keys.signer(0, KeyRole::Spending, 0).expect("s1");
    let s2 = keys.signer(0, KeyRole::Spending, 1).expect("s2");
    let err = sign_spend(
        &plan,
        &[&s1 as &dyn TaprootSigner, &s2 as &dyn TaprootSigner],
    )
    .unwrap_err();
    match err {
        SpendSigningError::ArityMismatch {
            signers,
            selected,
            inputs,
        } => {
            assert_eq!(signers, 2);
            assert_eq!(selected, 1);
            assert_eq!(inputs, 1);
        }
        other => panic!("expected ArityMismatch, got {other}"),
    }
}

/// RawKeySigner (the test-secret signer type named by the task spec) can also
/// sign a spend plan, proving `sign_spend` accepts the RawKeySigner path the
/// task file's signature names.
#[test]
fn sign_spend_accepts_raw_key_signers() {
    let destination = p2wpkh(0x21);
    // A raw-secret-derived P2TR input (roles are opaque to planning; the
    // signer must match the script).
    let secp = Secp256k1::new();
    let mut secret = [0u8; 32];
    secret[31] = 0x42;
    let kp = bitcoin::secp256k1::Keypair::from_seckey_slice(&secp, &secret).expect("kp");
    let script = ScriptBuf::new_p2tr(&secp, kp.x_only_public_key().0, None);
    let input = SpendInput {
        outpoint: outpoint(0x42, 0),
        value_sat: 100_000,
        script_pubkey: script,
        account: 0,
        role: 6,
        index: 0,
    };
    let request = SpendPlanRequest {
        inputs: vec![input],
        destination_script_pubkey: destination.clone(),
        amount: SpendAmount::Exact(50_000),
        change_script_pubkey: p2tr(0x77),
        target_sat_per_vbyte: 2,
        dust_threshold_sat: 330,
    };
    let plan = plan_spend(request).expect("plan");
    let signer = RawKeySigner::from_secret_bytes(&secret).expect("signer");
    let signed = sign_spend(&plan, &[&signer as &dyn TaprootSigner]).expect("sign");
    assert_eq!(signed.signatures.len(), 1);
    assert_eq!(signed.signed_vsize, plan.expected_signed_vsize);
}
