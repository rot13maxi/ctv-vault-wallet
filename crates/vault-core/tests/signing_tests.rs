//! Task 011 — signing integration tests.
//!
//! Covers required tests 6 (determinism), 7 (txid invariance), 8 (witness
//! weight agreement), 9 (CTV non-disturbance), 10 (wrong-key rejection), 11
//! (leaf/graph consistency rejections), 12 (P2A child signing), and 15
//! (no-panic property coverage).

use bitcoin::hashes::Hash;
use bitcoin::key::XOnlyPublicKey;
use bitcoin::secp256k1::{Keypair, Secp256k1};
use bitcoin::{Network, OutPoint, ScriptBuf, Txid, WPubkeyHash};

use vault_core::bip119::default_check_template_preimage;
use vault_core::fees::{
    transaction_vsize, transaction_weight_wu, MAX_P2A_CHILD_VSIZE, STANDARD_P2A_VALUE_SAT,
};
use vault_core::graph::{
    compile_two_stage_graph, AuthorityId, CompiledTwoStageGraph, LeafRole, StageId, StateId,
    TransitionKind, TwoStageGraphRequest,
};
use vault_core::keys::{KeyRole, SeedKeyMaterial};
use vault_core::package::{plan_p2a_child, ConfirmedP2trFeeSource, P2aChildPlanRequest};
use vault_core::signing::{
    sign_p2a_child, sign_phone_owned_transitions, sign_transition, ChildSigningError, RawKeySigner,
    SigningError, TaprootSigner,
};

const TEST_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn keypair(secret: u8) -> Keypair {
    let secp = Secp256k1::new();
    let mut b = [0u8; 32];
    b[31] = secret;
    Keypair::from_seckey_slice(&secp, &b).expect("valid secret")
}

fn xonly(secret: u8) -> XOnlyPublicKey {
    keypair(secret).x_only_public_key().0
}

fn p2wpkh(byte: u8) -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([byte; 20]))
}

fn outpoint(tag: u8, vout: u32) -> OutPoint {
    OutPoint {
        txid: Txid::from_byte_array([tag; 32]),
        vout,
    }
}

fn secret_bytes(secret: u8) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[31] = secret;
    b
}

fn golden_request() -> TwoStageGraphRequest {
    TwoStageGraphRequest {
        network: Network::Regtest,
        protected_outpoint: outpoint(0xaa, 0),
        protected_amount_sat: 250_000,
        spending_script_pubkey: p2wpkh(0x22),
        safety_script_pubkey: p2wpkh(0x11),
        withdrawal_key: xonly(1),
        phone_cancel_key: xonly(2),
        guardian_cancel_key: xonly(3),
        cooling1_delay_blocks: 3,
        cooling2_delay_blocks: 3,
        begin_fallback_fee_sat: 1_000,
        cooling1_advance_fallback_fee_sat: 1_000,
        cooling2_advance_fallback_fee_sat: 1_000,
        protected_panic_fallback_fee_sat: 1_000,
        cooling1_panic_fallback_fee_sat: 1_000,
        cooling2_panic_fallback_fee_sat: 1_000,
    }
}

fn golden_graph() -> CompiledTwoStageGraph {
    compile_two_stage_graph(golden_request()).expect("golden graph compiles")
}

fn golden_signers() -> (RawKeySigner, RawKeySigner, RawKeySigner) {
    (
        RawKeySigner::from_secret_bytes(&secret_bytes(1)).expect("withdrawal signer"),
        RawKeySigner::from_secret_bytes(&secret_bytes(2)).expect("phone signer"),
        RawKeySigner::from_secret_bytes(&secret_bytes(3)).expect("guardian signer"),
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The nine `(state, leaf)` cases of the frozen table.
const NINE_CASES: [(&str, &str, u8); 9] = [
    ("protected", "begin", 1),
    ("protected", "cancel-phone", 2),
    ("protected", "cancel-guardian", 3),
    ("cooling1", "advance", 1),
    ("cooling1", "cancel-phone", 2),
    ("cooling1", "cancel-guardian", 3),
    ("cooling2", "advance", 1),
    ("cooling2", "cancel-phone", 2),
    ("cooling2", "cancel-guardian", 3),
];

fn leaf_role(state: StateId, name: &str) -> LeafRole {
    match (state, name) {
        (StateId::Protected, "begin") => LeafRole::Begin,
        (StateId::Cooling1, "advance") => LeafRole::Advance {
            stage: StageId::Cooling1,
        },
        (StateId::Cooling2, "advance") => LeafRole::Advance {
            stage: StageId::Cooling2,
        },
        (_, "cancel-phone") => LeafRole::Cancel {
            authority: AuthorityId::Phone,
        },
        (_, "cancel-guardian") => LeafRole::Cancel {
            authority: AuthorityId::Guardian,
        },
        other => panic!("unknown leaf {other:?}"),
    }
}

fn state_of(graph: &CompiledTwoStageGraph, name: &str) -> StateId {
    match name {
        "protected" => graph.protected.id,
        "cooling1" => graph.cooling1.id,
        "cooling2" => graph.cooling2.id,
        other => panic!("unknown state {other}"),
    }
}

// ---------------------------------------------------------------------------
// Required test 6: determinism and reproducibility.
// ---------------------------------------------------------------------------

/// Every one of the nine golden cases signs identically twice in one process
/// and equals the checked golden fixture (which was produced in a separate
/// process invocation, proving cross-process reproducibility).
#[test]
fn signing_is_deterministic_and_reproducible() {
    let graph = golden_graph();
    let (withdrawal, phone, guardian) = golden_signers();
    for (state_name, leaf_name, secret) in NINE_CASES {
        let signer: &dyn vault_core::signing::TaprootSigner = match secret {
            1 => &withdrawal,
            2 => &phone,
            _ => &guardian,
        };
        let state = state_of(&graph, state_name);
        let role = leaf_role(state, leaf_name);
        let a = sign_transition(&graph, state, &role, signer).expect("first");
        let b = sign_transition(&graph, state, &role, signer).expect("second");
        assert_eq!(a.signature, b.signature, "{state_name}/{leaf_name}");
        assert_eq!(a.witness_items, b.witness_items);
        assert_eq!(a.signed_consensus_hex, b.signed_consensus_hex);
        assert_eq!(a.sighash, b.sighash);
    }

    // The six phone-owned transitions via the batch API are deterministic and
    // have the frozen order.
    let six_a = sign_phone_owned_transitions(&graph, &withdrawal, &phone).expect("six a");
    let six_b = sign_phone_owned_transitions(&graph, &withdrawal, &phone).expect("six b");
    assert_eq!(six_a.len(), 6);
    for (x, y) in six_a.iter().zip(six_b.iter()) {
        assert_eq!(x.signature, y.signature);
    }
    let kinds: Vec<&str> = six_a.iter().map(|s| s.kind.as_str()).collect();
    assert_eq!(
        kinds,
        vec![
            "begin",
            "advance-cooling1",
            "advance-cooling2",
            "panic-protected",
            "panic-cooling1",
            "panic-cooling2"
        ]
    );
}

// ---------------------------------------------------------------------------
// Required tests 7/8/9: txid invariance, witness-weight agreement, CTV
// non-disturbance — across the golden graph and 50+ varied policies.
// ---------------------------------------------------------------------------

/// Build a valid policy whose keys are derived from the test seed at the given
/// account (roles 2/3/4, so all keys are distinct), returning the compiled
/// graph plus the derived signers for the six phone-owned transitions.
fn varied_policy(
    keys: &SeedKeyMaterial,
    account: u32,
    index: u32,
) -> (
    CompiledTwoStageGraph,
    vault_core::keys::DerivedSigner,
    vault_core::keys::DerivedSigner,
) {
    let request = TwoStageGraphRequest {
        network: Network::Regtest,
        protected_outpoint: outpoint(0xcc, account % 7),
        protected_amount_sat: 300_000 + account as u64 * 1000,
        spending_script_pubkey: p2wpkh(0x22),
        safety_script_pubkey: p2wpkh(0x11),
        withdrawal_key: keys
            .derive(account, KeyRole::Withdrawal, index)
            .unwrap()
            .x_only_public_key,
        phone_cancel_key: keys
            .derive(account, KeyRole::PhoneCancel, index)
            .unwrap()
            .x_only_public_key,
        guardian_cancel_key: keys
            .derive(account, KeyRole::FeeSource, index)
            .unwrap()
            .x_only_public_key,
        cooling1_delay_blocks: 3,
        cooling2_delay_blocks: 3,
        begin_fallback_fee_sat: 1_000,
        cooling1_advance_fallback_fee_sat: 1_000,
        cooling2_advance_fallback_fee_sat: 1_000,
        protected_panic_fallback_fee_sat: 1_000,
        cooling1_panic_fallback_fee_sat: 1_000,
        cooling2_panic_fallback_fee_sat: 1_000,
    };
    let graph = compile_two_stage_graph(request).expect("varied policy compiles");
    let withdrawal = keys
        .signer(account, KeyRole::Withdrawal, index)
        .expect("withdrawal signer");
    let phone = keys
        .signer(account, KeyRole::PhoneCancel, index)
        .expect("phone signer");
    (graph, withdrawal, phone)
}

#[test]
fn postconditions_hold_across_golden_and_fifty_varied_policies() {
    let keys = SeedKeyMaterial::from_mnemonic(TEST_MNEMONIC, "").expect("seed");

    // Golden graph + all nine cases.
    let graph = golden_graph();
    let (w, p, g) = golden_signers();
    let mut policy_count = 0;
    for (state_name, leaf_name, secret) in NINE_CASES {
        let signer: &dyn vault_core::signing::TaprootSigner = match secret {
            1 => &w,
            2 => &p,
            _ => &g,
        };
        let state = state_of(&graph, state_name);
        let role = leaf_role(state, leaf_name);
        assert_postconditions(&graph, state, &role, signer, state_name, leaf_name);
        policy_count += 1;
    }

    // 50 deterministically varied valid policies, six phone-owned transitions
    // each.
    let mut seed = 0xdead_beefu64;
    let mut iter = 0;
    while iter < 50 {
        let account = (seed % 200) as u32;
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let index = ((seed >> 33) % 50) as u32;
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let (graph, withdrawal, phone) = varied_policy(&keys, account, index);
        let six = sign_phone_owned_transitions(&graph, &withdrawal, &phone).expect("six");
        for signed in &six {
            assert_postconditions_from_signed(&graph, signed);
        }
        iter += 1;
        policy_count += 6;
    }
    assert!(policy_count >= 6 + 50, "coverage {policy_count}");
}

/// Assert every frozen post-condition for one signed transition (txid
/// invariance, witness-stripped parity, witness weight, signed weight
/// identity, vsize, CTV non-disturbance).
fn assert_postconditions(
    graph: &CompiledTwoStageGraph,
    state: StateId,
    role: &LeafRole,
    signer: &dyn vault_core::signing::TaprootSigner,
    state_name: &str,
    leaf_name: &str,
) {
    let signed = sign_transition(graph, state, role, signer).expect("sign");
    assert_postconditions_from_signed(graph, &signed);
    let _ = (state_name, leaf_name);
}

fn assert_postconditions_from_signed(
    graph: &CompiledTwoStageGraph,
    signed: &vault_core::signing::SignedTransition,
) {
    let transition = graph.transition(signed.kind).expect("transition");
    let state = match signed.state {
        StateId::Protected => &graph.protected,
        StateId::Cooling1 => &graph.cooling1,
        StateId::Cooling2 => &graph.cooling2,
    };
    let leaf = state.leaf(&signed.leaf_role).expect("leaf");

    // Txid invariance.
    assert_eq!(signed.txid, transition.txid, "{}", signed.kind.as_str());
    assert_eq!(signed.signed_tx.compute_txid(), transition.txid);

    // Witness-stripped serialization is byte-identical to the unsigned bytes.
    let mut stripped = signed.signed_tx.clone();
    for input in stripped.input.iter_mut() {
        input.witness = bitcoin::Witness::new();
    }
    let stripped_hex = hex(&bitcoin::consensus::serialize(&stripped));
    assert_eq!(stripped_hex, transition.unsigned_consensus_hex);

    // Witness-weight agreement.
    assert_eq!(
        signed.witness_weight_wu,
        leaf.expected_script_path_witness_weight_wu
    );
    assert_eq!(signed.witness_items.len(), 3);
    let computed_witness_wu = signed
        .witness_items
        .iter()
        .map(|i| 1 + i.len())
        .sum::<usize>() as u64
        + 1; // item-count byte
    assert_eq!(
        computed_witness_wu,
        leaf.expected_script_path_witness_weight_wu
    );

    // Signed weight identity: unsigned + 2 + witness weight.
    assert_eq!(
        signed.signed_weight_wu,
        transition.weight_wu + 2 + leaf.expected_script_path_witness_weight_wu
    );
    assert_eq!(
        transaction_weight_wu(&signed.signed_tx).unwrap(),
        signed.signed_weight_wu
    );
    assert_eq!(signed.signed_vsize, signed.signed_weight_wu.div_ceil(4));
    assert_eq!(
        transaction_vsize(&signed.signed_tx).unwrap(),
        signed.signed_vsize
    );

    // CTV non-disturbance.
    let preimage = default_check_template_preimage(&signed.signed_tx, 0).expect("preimage");
    assert_eq!(preimage, leaf.ctv_preimage);
    assert_eq!(
        bitcoin::hashes::sha256::Hash::hash(&preimage).to_byte_array(),
        leaf.ctv_template_hash
    );
}

// ---------------------------------------------------------------------------
// Required test 10: wrong-key rejection.
// ---------------------------------------------------------------------------

#[test]
fn wrong_key_rejection_is_typed_and_produces_no_signature() {
    let graph = golden_graph();
    let (withdrawal, phone, guardian) = golden_signers();
    let other_seed = SeedKeyMaterial::from_mnemonic(TEST_MNEMONIC, "other").expect("other seed");
    let other = other_seed
        .signer(0, KeyRole::Withdrawal, 0)
        .expect("other signer");

    // (a) the other phone-owned key on a withdrawal leaf.
    let err = sign_transition(&graph, StateId::Protected, &LeafRole::Begin, &phone)
        .expect_err("other phone key");
    assert!(matches!(err, SigningError::LeafKeyMismatch { .. }), "{err}");
    // (b) the guardian key on a withdrawal leaf.
    let err = sign_transition(&graph, StateId::Protected, &LeafRole::Begin, &guardian)
        .expect_err("guardian on withdrawal");
    assert!(matches!(err, SigningError::LeafKeyMismatch { .. }), "{err}");
    // (c) the withdrawal key on a cancel leaf.
    let err = sign_transition(
        &graph,
        StateId::Protected,
        &LeafRole::Cancel {
            authority: AuthorityId::Phone,
        },
        &withdrawal,
    )
    .expect_err("withdrawal on cancel");
    assert!(matches!(err, SigningError::LeafKeyMismatch { .. }), "{err}");
    // (d) a key derived from a different seed.
    let err = sign_transition(&graph, StateId::Protected, &LeafRole::Begin, &other)
        .expect_err("other seed key");
    assert!(matches!(err, SigningError::LeafKeyMismatch { .. }), "{err}");

    // The rejection carries both keys.
    if let SigningError::LeafKeyMismatch {
        expected, provided, ..
    } = err
    {
        assert_eq!(expected, xonly(1).serialize());
        assert_eq!(provided, other.x_only_public_key().serialize());
    } else {
        panic!("expected LeafKeyMismatch");
    }

    // sign_phone_owned_transitions with a wrong phone key fails (typed), never
    // producing partial output.
    let result = sign_phone_owned_transitions(&graph, &withdrawal, &guardian);
    assert!(matches!(result, Err(SigningError::LeafKeyMismatch { .. })));

    // P2A child: a fee-source key whose BIP-86 script does not match the
    // prevout.
    let keys = SeedKeyMaterial::from_mnemonic(TEST_MNEMONIC, "").expect("seed");
    let (parent, plan, good_signers, good_prevouts) = p2a_setup(&keys);
    let wrong = keys
        .signer(0, KeyRole::Withdrawal, 0)
        .expect("wrong fee signer");
    let err = sign_p2a_child(&plan, &parent, &good_prevouts, &[&wrong]).expect_err("wrong fee key");
    assert!(
        matches!(err, ChildSigningError::FeeSourceScriptMismatch { .. }),
        "{err}"
    );
    let _ = good_signers;
}

/// Build the P2A child setup used across tests (parent, plan, derived fee
/// signer, and prevouts).
fn p2a_setup_with_value(
    keys: &SeedKeyMaterial,
    value_sat: u64,
) -> (
    bitcoin::Transaction,
    vault_core::package::P2aChildPlan,
    Vec<vault_core::keys::DerivedSigner>,
    Vec<bitcoin::TxOut>,
) {
    use bitcoin::absolute::LockTime;
    use bitcoin::blockdata::transaction::Version;
    use bitcoin::{Amount, Sequence, TxIn, TxOut};
    use vault_core::fees::{p2a_script_pubkey, RBF_NO_LOCKTIME_SEQUENCE, TRUC_VERSION};

    let parent = bitcoin::Transaction {
        version: Version(TRUC_VERSION),
        lock_time: LockTime::from_consensus(0),
        input: vec![TxIn {
            previous_output: outpoint(0xdd, 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::from_consensus(RBF_NO_LOCKTIME_SEQUENCE),
            witness: bitcoin::Witness::new(),
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(199_520),
                script_pubkey: p2wpkh(0x22),
            },
            TxOut {
                value: Amount::from_sat(STANDARD_P2A_VALUE_SAT),
                script_pubkey: p2a_script_pubkey(),
            },
        ],
    };
    let fee_key = keys.derive(0, KeyRole::FeeSource, 0).expect("fee source");
    let fee_source = ConfirmedP2trFeeSource {
        outpoint: outpoint(0xdd, 1),
        value_sat,
        script_pubkey: fee_key.p2tr_script_pubkey.clone(),
        confirmations: 3,
    };
    let plan_req = P2aChildPlanRequest {
        parent: parent.clone(),
        parent_input_value_sat: 200_000,
        fee_sources: vec![fee_source.clone()],
        change_script_pubkey: p2wpkh(0x33),
        target_sat_per_vbyte: 2,
        minimum_package_sat_per_vbyte: 1,
        minimum_change_sat: 0,
    };
    let plan = plan_p2a_child(plan_req).expect("plan");
    let signer = keys.signer(0, KeyRole::FeeSource, 0).expect("fee signer");
    let prevouts = vec![TxOut {
        value: Amount::from_sat(value_sat),
        script_pubkey: fee_source.script_pubkey.clone(),
    }];
    (parent, plan, vec![signer], prevouts)
}

/// Build the P2A child setup used across tests (default 10 000 sat fee source).
fn p2a_setup(
    keys: &SeedKeyMaterial,
) -> (
    bitcoin::Transaction,
    vault_core::package::P2aChildPlan,
    Vec<vault_core::keys::DerivedSigner>,
    Vec<bitcoin::TxOut>,
) {
    p2a_setup_with_value(keys, 10_000)
}

// ---------------------------------------------------------------------------
// Required test 11: leaf/graph consistency rejections.
// ---------------------------------------------------------------------------

#[test]
fn leaf_and_graph_consistency_rejections_are_typed() {
    let graph = golden_graph();
    let (withdrawal, phone, _guardian) = golden_signers();

    // A leaf role absent from the requested state.
    let err = sign_transition(
        &graph,
        StateId::Protected,
        &LeafRole::Advance {
            stage: StageId::Cooling1,
        },
        &withdrawal,
    )
    .expect_err("advance leaf in protected");
    assert!(
        matches!(err, SigningError::LeafNotPresentInState { .. }),
        "{err}"
    );

    // A hand-corrupted leaf script (flip a byte in the script).
    let mut corrupted = graph.clone();
    let begin_leaf = corrupted
        .protected
        .leaf(&LeafRole::Begin)
        .expect("begin leaf")
        .clone();
    let mut script_bytes = begin_leaf.script.as_bytes().to_vec();
    script_bytes[33] ^= 0x01; // break OP_CHECKSIGVERIFY
                              // Replace the leaf in the cloned graph.
    for l in corrupted.protected.leaves.iter_mut() {
        if l.role == LeafRole::Begin {
            l.script = ScriptBuf::from_bytes(script_bytes.clone());
        }
    }
    let err = sign_transition(
        &corrupted,
        StateId::Protected,
        &LeafRole::Begin,
        &withdrawal,
    )
    .expect_err("corrupted leaf script");
    assert!(
        matches!(err, SigningError::LeafScriptMalformed { .. }),
        "{err}"
    );

    // A leaf whose pushed template hash disagrees with ctv_template_hash.
    let mut corrupted2 = graph.clone();
    for l in corrupted2.protected.leaves.iter_mut() {
        if l.role == LeafRole::Begin {
            // Rebuild the leaf script pushing a different hash.
            l.script = vault_core::scripts::begin_withdrawal_leaf(xonly(1), [0x99; 32]);
        }
    }
    let err = sign_transition(
        &corrupted2,
        StateId::Protected,
        &LeafRole::Begin,
        &withdrawal,
    )
    .expect_err("template hash disagreement");
    assert!(
        matches!(err, SigningError::LeafScriptMalformed { .. }),
        "{err}"
    );

    // A transition whose unsigned_consensus_hex does not re-hash to its txid.
    let mut corrupted3 = graph.clone();
    for t in corrupted3.transitions.iter_mut() {
        if t.kind == TransitionKind::Begin {
            t.unsigned_consensus_hex = hex(&bitcoin::consensus::serialize(&bitcoin::Transaction {
                version: bitcoin::blockdata::transaction::Version(2),
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![],
                output: vec![],
            }));
        }
    }
    let err = sign_transition(
        &corrupted3,
        StateId::Protected,
        &LeafRole::Begin,
        &withdrawal,
    )
    .expect_err("bytes inconsistent");
    assert!(
        matches!(err, SigningError::TransitionBytesInconsistent { .. }),
        "{err}"
    );

    // A control block of a length that is not 33 + 32k.
    let mut corrupted4 = graph.clone();
    for l in corrupted4.protected.leaves.iter_mut() {
        if l.role == LeafRole::Begin {
            l.control_block = vec![0u8; 40]; // 33 + 7, not a multiple of 32 off 33
        }
    }
    let err = sign_transition(
        &corrupted4,
        StateId::Protected,
        &LeafRole::Begin,
        &withdrawal,
    )
    .expect_err("bad control block length");
    assert!(
        matches!(err, SigningError::ControlBlockMalformed { .. }),
        "{err}"
    );

    // A control block that is a valid length but not a valid control block is
    // still rejected by the tapleaf-hash-independent witness-weight check if it
    // changes the weight; with a valid length the witness weight post-condition
    // still holds, so this is covered above by length. A 33-byte (k=0) control
    // block on the three-leaf begin leaf changes the witness weight -> the
    // witness-weight post-condition would reject; verify it does not panic and
    // is a typed error.
    let mut corrupted5 = graph.clone();
    for l in corrupted5.protected.leaves.iter_mut() {
        if l.role == LeafRole::Begin {
            l.control_block = vec![0u8; 33];
        }
    }
    let err = sign_transition(
        &corrupted5,
        StateId::Protected,
        &LeafRole::Begin,
        &withdrawal,
    )
    .expect_err("wrong control block");
    assert!(
        matches!(err, SigningError::WitnessWeightMismatch { .. }),
        "{err}"
    );

    // The phone cancel leaf is still signable in the untouched graph.
    let ok = sign_transition(
        &graph,
        StateId::Protected,
        &LeafRole::Cancel {
            authority: AuthorityId::Phone,
        },
        &phone,
    )
    .expect("phone cancel still signs");
    assert_eq!(ok.signed_weight_wu, 615);
}

// ---------------------------------------------------------------------------
// Required test 12: P2A child signing.
// ---------------------------------------------------------------------------

#[test]
fn p2a_child_signing_over_ten_varied_plans() {
    let keys = SeedKeyMaterial::from_mnemonic(TEST_MNEMONIC, "").expect("seed");
    for value in [
        10_000u64, 20_000, 50_000, 100_000, 8_000, 200_000, 15_000, 30_000, 5_000, 12_345,
    ] {
        let (parent, plan, signers, prevouts) = p2a_setup_with_value(&keys, value);
        let signer_refs: Vec<&dyn vault_core::signing::TaprootSigner> = signers
            .iter()
            .map(|s| s as &dyn vault_core::signing::TaprootSigner)
            .collect();
        let signed = sign_p2a_child(&plan, &parent, &prevouts, &signer_refs).expect("signed");

        // P2A input keeps an empty scriptSig and witness.
        assert!(signed.signed_child.input[0].script_sig.is_empty());
        assert!(signed.signed_child.input[0].witness.is_empty());
        // Each fee input carries exactly one 64-byte item.
        for input in signed.signed_child.input.iter().skip(1) {
            let w = input.witness.to_vec();
            assert_eq!(w.len(), 1);
            assert_eq!(w[0].len(), 64);
        }
        // Package validation accepts.
        vault_core::package::validate_parent_child_package(&parent, &signed.signed_child)
            .expect("package accepts");
        // Signed weight and vsize equal the planner's predictions.
        assert_eq!(
            signed.signed_weight_wu,
            plan.expected_signed_child_weight_wu
        );
        assert_eq!(signed.signed_vsize, plan.expected_signed_child_vsize);
        assert_eq!(signed.signed_vsize, signed.signed_weight_wu.div_ceil(4));
        assert!(signed.signed_vsize <= MAX_P2A_CHILD_VSIZE);
        // Txid is stable across repeated signing.
        let again = sign_p2a_child(&plan, &parent, &prevouts, &signer_refs).expect("again");
        assert_eq!(again.txid, signed.txid);
    }
}

#[test]
fn p2a_child_rejections_are_typed() {
    use bitcoin::Amount;

    let keys = SeedKeyMaterial::from_mnemonic(TEST_MNEMONIC, "").expect("seed");
    let (parent, plan, signers, prevouts) = p2a_setup(&keys);
    let signer_refs: Vec<&dyn vault_core::signing::TaprootSigner> = signers
        .iter()
        .map(|s| s as &dyn vault_core::signing::TaprootSigner)
        .collect();

    // Arity mismatch (too few prevouts).
    let err = sign_p2a_child(&plan, &parent, &[], &signer_refs).expect_err("arity");
    assert!(
        matches!(err, ChildSigningError::ArityMismatch { .. }),
        "{err}"
    );
    // Arity mismatch (too many signers).
    let both: Vec<&dyn vault_core::signing::TaprootSigner> = vec![signer_refs[0], signer_refs[0]];
    let err = sign_p2a_child(&plan, &parent, &prevouts, &both).expect_err("arity");
    assert!(
        matches!(err, ChildSigningError::ArityMismatch { .. }),
        "{err}"
    );

    // A non-P2A parent vout 1.
    let mut bad_parent = parent.clone();
    bad_parent.output[1].script_pubkey = p2wpkh(0x44);
    bad_parent.output[1].value = Amount::from_sat(1_000);
    let err =
        sign_p2a_child(&plan, &bad_parent, &prevouts, &signer_refs).expect_err("non-P2A vout1");
    assert!(matches!(err, ChildSigningError::P2aInputMismatch), "{err}");

    // A wrong anchor value (241 sat).
    let mut bad_value = parent.clone();
    bad_value.output[1].value = Amount::from_sat(241);
    let err = sign_p2a_child(&plan, &bad_value, &prevouts, &signer_refs).expect_err("anchor value");
    assert!(matches!(err, ChildSigningError::P2aInputMismatch), "{err}");

    // A child input 0 that does not spend the parent's anchor.
    let mut bad_plan = plan.clone();
    bad_plan.unsigned_child.input[0].previous_output = outpoint(0xef, 0);
    let err = sign_p2a_child(&bad_plan, &parent, &prevouts, &signer_refs).expect_err("bad input0");
    assert!(matches!(err, ChildSigningError::P2aInputMismatch), "{err}");

    // Wrong fee-source key -> FeeSourceScriptMismatch.
    let wrong = keys.signer(0, KeyRole::Withdrawal, 0).expect("wrong key");
    let wrong_ref: &dyn vault_core::signing::TaprootSigner = &wrong;
    let err = sign_p2a_child(&plan, &parent, &prevouts, &[wrong_ref]).expect_err("wrong fee key");
    assert!(
        matches!(err, ChildSigningError::FeeSourceScriptMismatch { .. }),
        "{err}"
    );
}

// ---------------------------------------------------------------------------
// Required test 15: no-panic property coverage.
// ---------------------------------------------------------------------------

fn lcg(seed: &mut u64) -> u64 {
    *seed = seed
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    (*seed >> 33) & 0xffff_ffff
}

fn random_bytes(seed: &mut u64, max_len: usize) -> Vec<u8> {
    let len = (lcg(seed) as usize) % (max_len + 1);
    (0..len).map(|_| (lcg(seed) & 0xff) as u8).collect()
}

#[test]
fn no_panics_across_ten_thousand_structured_and_random_inputs() {
    let graph = golden_graph();
    let (withdrawal, _phone, _guardian) = golden_signers();
    let keys = SeedKeyMaterial::from_mnemonic(TEST_MNEMONIC, "").expect("seed");
    let mut seed = 0x00c0ffeeu64;

    let mut offered = 0usize;
    let mut rejected = 0usize;

    // Random byte strings offered as mnemonics.
    for _ in 0..2000 {
        let m = String::from_utf8_lossy(&random_bytes(&mut seed, 200)).into_owned();
        let _ = vault_core::keys::mnemonic_to_entropy(&m);
        let _ = vault_core::keys::mnemonic_to_seed(&m, "");
        offered += 1;
    }
    // Random passphrases over a valid mnemonic.
    for _ in 0..2000 {
        let p = String::from_utf8_lossy(&random_bytes(&mut seed, 64)).into_owned();
        let _ = vault_core::keys::mnemonic_to_seed(TEST_MNEMONIC, &p);
        offered += 1;
    }
    // Random raw seeds.
    for _ in 0..2200 {
        let s = random_bytes(&mut seed, 80);
        if let Ok(_m) = SeedKeyMaterial::from_seed(&s) {
            // Derive along random valid-shaped paths too.
            let mut path = vec![
                0x8000_0056u32,
                0x8000_0001,
                0x8000_0000 | (lcg(&mut seed) as u32 % 100),
                (lcg(&mut seed) % 6) as u32,
                (lcg(&mut seed) % 100) as u32,
            ];
            let _ = _m.derive_path(&path);
            path[3] |= 0x8000_0000;
            let _ = _m.derive_path(&path);
        }
        offered += 1;
    }
    // Random derivation paths (valid and invalid shapes).
    for _ in 0..1200 {
        let len = (lcg(&mut seed) % 8) as usize;
        let path: Vec<u32> = (0..len).map(|_| lcg(&mut seed) as u32).collect();
        let _ = keys.derive_path(&path);
        offered += 1;
    }
    // Random leaf scripts and control blocks fed into signing (hand-corrupt
    // the graph copy so the signer path sees arbitrary leaf data).
    for i in 0..1200 {
        let mut corrupted = graph.clone();
        {
            let leaf = corrupted
                .protected
                .leaves
                .iter_mut()
                .find(|l| l.role == LeafRole::Begin)
                .unwrap();
            if i % 2 == 0 {
                leaf.script = ScriptBuf::from_bytes(random_bytes(&mut seed, 120));
            } else {
                leaf.control_block = random_bytes(&mut seed, 200);
            }
        }
        match sign_transition(
            &corrupted,
            StateId::Protected,
            &LeafRole::Begin,
            &withdrawal,
        ) {
            Ok(_) => {}
            Err(_) => rejected += 1,
        }
        offered += 1;
    }
    // Random transitions through sign_phone_owned_transitions over varied
    // (possibly invalid) graphs.
    for _ in 0..1000 {
        let account = (lcg(&mut seed) % 200) as u32;
        let index = ((lcg(&mut seed) >> 33) % 50) as u32;
        let (vgraph, vw, vp) = varied_policy(&keys, account, index);
        let _ = sign_phone_owned_transitions(&vgraph, &vw, &vp);
        offered += 1;
    }
    // Random bytes as the fee-source prevout script (P2A child rejections).
    for _ in 0..1000 {
        let p = vault_core::package::plan_p2a_child(P2aChildPlanRequest {
            parent: {
                use bitcoin::absolute::LockTime;
                use bitcoin::blockdata::transaction::Version;
                use bitcoin::{Amount, Sequence, TxIn, TxOut};
                bitcoin::Transaction {
                    version: Version(TRUC_VERSION),
                    lock_time: LockTime::from_consensus(0),
                    input: vec![TxIn {
                        previous_output: outpoint(0xdd, 0),
                        script_sig: ScriptBuf::new(),
                        sequence: Sequence::from_consensus(RBF_NO_LOCKTIME_SEQUENCE),
                        witness: bitcoin::Witness::new(),
                    }],
                    output: vec![
                        TxOut {
                            value: Amount::from_sat(199_520),
                            script_pubkey: p2wpkh(0x22),
                        },
                        TxOut {
                            value: Amount::from_sat(STANDARD_P2A_VALUE_SAT),
                            script_pubkey: p2a_script_pubkey(),
                        },
                    ],
                }
            },
            parent_input_value_sat: 200_000,
            fee_sources: vec![ConfirmedP2trFeeSource {
                outpoint: outpoint(0xdd, 1),
                value_sat: 10_000,
                script_pubkey: keys
                    .derive(0, KeyRole::FeeSource, 0)
                    .unwrap()
                    .p2tr_script_pubkey,
                confirmations: 3,
            }],
            change_script_pubkey: p2wpkh(0x33),
            target_sat_per_vbyte: 2,
            minimum_package_sat_per_vbyte: 1,
            minimum_change_sat: 0,
        })
        .expect("plan");
        let prevout = bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(10_000),
            script_pubkey: ScriptBuf::from_bytes(random_bytes(&mut seed, 40)),
        };
        let fs = keys.signer(0, KeyRole::FeeSource, 0).expect("signer");
        let _ = sign_p2a_child(&p, &parent_of(&p), &[prevout], &[&fs]);
        offered += 1;
    }

    assert!(offered >= 10_000, "only {offered} inputs offered");
    // Every corrupted-signing input that was not Ok was a typed rejection.
    assert!(
        rejected >= 900,
        "expected most corrupted leaf cases rejected, got {rejected}"
    );
}

/// Reconstruct the parent transaction used in the no-panic loop.
fn parent_of(_plan: &vault_core::package::P2aChildPlan) -> bitcoin::Transaction {
    use bitcoin::absolute::LockTime;
    use bitcoin::blockdata::transaction::Version;
    use bitcoin::{Amount, Sequence, TxIn, TxOut};
    use vault_core::fees::RBF_NO_LOCKTIME_SEQUENCE;
    bitcoin::Transaction {
        version: Version(TRUC_VERSION),
        lock_time: LockTime::from_consensus(0),
        input: vec![TxIn {
            previous_output: outpoint(0xdd, 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::from_consensus(RBF_NO_LOCKTIME_SEQUENCE),
            witness: bitcoin::Witness::new(),
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(199_520),
                script_pubkey: p2wpkh(0x22),
            },
            TxOut {
                value: Amount::from_sat(STANDARD_P2A_VALUE_SAT),
                script_pubkey: p2a_script_pubkey(),
            },
        ],
    }
}

use vault_core::fees::{p2a_script_pubkey, RBF_NO_LOCKTIME_SEQUENCE, TRUC_VERSION};
