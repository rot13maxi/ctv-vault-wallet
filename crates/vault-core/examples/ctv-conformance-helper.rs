//! Task 008 — CTV/Tapscript conformance helper (test-only example).
//!
//! This is a narrowly scoped, test-only Rust example. It constructs the fixed
//! two-stage vault policy graph and signs every transition by consuming ONLY
//! the public `vault_core` APIs:
//!
//!   * `vault_core::bip119::default_check_template_verify_hash`   (BIP-119)
//!   * `vault_core::scripts::{begin,advance,cancel}_leaf`          (templates)
//!   * `vault_core::taproot::build_deterministic_taproot`          (Taproot)
//!   * `vault_core::fees::{p2a_script_pubkey, ...}`                (P2A / v3)
//!
//! It does NOT re-implement any of those algorithms; the valid template
//! hashes, leaf scripts, trees and control blocks all come from the public
//! core APIs. Signing is performed with the `secp256k1` crate (an already
//! allowed `vault-core` dependency) over rust-bitcoin's BIP-341 script-path
//! sighash, which needs only the leaf hash and prevouts — never a duplicated
//! Taproot-tree construction.
//!
//! The test-only phone/guardian secret keys are fixed Regtest-only constants
//! and are loudly labeled as such. They never appear in any production API,
//! manifest, or recovery fixture. The vault's Taproot internal key is the
//! NUMS key with no known discrete logarithm, so no key-path spend exists.
//!
//! Usage (driven by `infra/ctv-conformance/run.sh` / `conformance.py`):
//!
//! ```text
//! ctv-conformance-helper graph                     # emit deterministic graph spec JSON
//! ctv-conformance-helper build <req.json> <out.json>
//! ```

use std::collections::BTreeMap;
use std::process::ExitCode;
use std::str::FromStr;

use bitcoin::absolute::LockTime;
use bitcoin::blockdata::transaction::Version;
use bitcoin::consensus;
use bitcoin::hashes::Hash;
use bitcoin::key::{Keypair, Secp256k1, XOnlyPublicKey};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::TapLeafHash;
use bitcoin::{
    Address, Amount, KnownHrp, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
};

use vault_core::bip119::{default_check_template_preimage, default_check_template_verify_hash};
use vault_core::fees::{
    p2a_script_pubkey, STANDARD_P2A_VALUE_SAT, STANDARD_P2A_VOUT, TRUC_VERSION,
};
use vault_core::scripts::{advance_leaf, begin_withdrawal_leaf, cancel_leaf};
use vault_core::taproot::{build_deterministic_taproot, TapLeafRole, TapLeafSpec};

// ---------------------------------------------------------------------------
// Fixed test-only policy constants (Regtest-only; never in production).
// ---------------------------------------------------------------------------

/// Fixed relative-lock delay (blocks) for both advance stages.
const DELAY_BLOCKS: u16 = 3;
/// Fixed per-transition fee (sat) so every transition is relayable.
const FEE_SAT: u64 = 1_760;
/// Value (sat) of each deterministic state output.
const PROTECTED_SAT: u64 = 200_000;
const COOLING1_SAT: u64 = 198_000;
const COOLING2_SAT: u64 = 196_000;
const SPENDING_SAT: u64 = 194_000;
const INDEX1_SAT: u64 = 200_000;
const INDEX1_NEXT_SAT: u64 = 198_000;

/// Sequence signaling replaceability with no relative lock (BIP-125/431).
const RBF_SEQ: u32 = 0xffff_fffd;
/// Block-relative-lock sequence encoding `DELAY_BLOCKS` (BIP-68, type 0).
const ADVANCE_SEQ: u32 = DELAY_BLOCKS as u32;
/// Fully final sequence (used by the locktime-commitment demo state).
const FINAL_SEQ: u32 = 0xffff_ffff;

// ---------------------------------------------------------------------------
// Test-only keys (Regtest-only). Phone secret = 1, guardian secret = 2.
// ---------------------------------------------------------------------------

fn keypair_for(secret: u8) -> Keypair {
    let secp = Secp256k1::new();
    let mut bytes = [0u8; 32];
    bytes[31] = secret;
    Keypair::from_seckey_slice(&secp, &bytes).expect("fixed test secret key is valid")
}

fn phone_keypair() -> Keypair {
    keypair_for(1)
}
fn guardian_keypair() -> Keypair {
    keypair_for(2)
}

// ---------------------------------------------------------------------------
// Fixed destination scripts.
// ---------------------------------------------------------------------------

fn p2wpkh_fixed(byte: u8) -> ScriptBuf {
    // OP_0 <0x14 20-byte program>
    let mut v = vec![0x00u8, 0x14];
    v.extend_from_slice(&[byte; 20]);
    ScriptBuf::from_bytes(v)
}

fn safety_script() -> ScriptBuf {
    p2wpkh_fixed(0x11)
}
fn spending_script() -> ScriptBuf {
    p2wpkh_fixed(0x22)
}
fn index1_next_script() -> ScriptBuf {
    p2wpkh_fixed(0x33)
}

// ---------------------------------------------------------------------------
// Minimal deterministic graph state.
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct LeafInfo {
    role: String,
    script: ScriptBuf,
    control_block: Vec<u8>,
    tapleaf_hash: TapLeafHash,
    template_hash: [u8; 32],
    key_name: &'static str,
}

#[derive(Clone)]
struct StateInfo {
    address: String,
    script_pubkey: ScriptBuf,
    output_key: [u8; 32],
    merkle_root: [u8; 32],
    leaves: BTreeMap<String, LeafInfo>,
    value_sat: u64,
}

struct Graph {
    phone_xonly: [u8; 32],
    guardian_xonly: [u8; 32],
    safety_script: ScriptBuf,
    spending_script: ScriptBuf,
    index1_next_script: ScriptBuf,
    states: BTreeMap<String, StateInfo>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn role_str(role: &TapLeafRole) -> &'static str {
    match role {
        TapLeafRole::Begin => "Begin",
        TapLeafRole::Advance { .. } => "Advance",
        TapLeafRole::Cancel { .. } => "Cancel",
    }
}

fn single_input_tx(seq: u32, outputs: Vec<TxOut>) -> Transaction {
    Transaction {
        version: Version(TRUC_VERSION),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::from_consensus(seq),
            witness: Witness::new(),
        }],
        output: outputs,
    }
}

fn hash_tx(tx: &Transaction, index: u32) -> [u8; 32] {
    default_check_template_verify_hash(tx, index).expect("valid template hash")
}

fn build_state(leaves: Vec<(String, TapLeafRole, ScriptBuf, &'static str, [u8; 32])>) -> StateInfo {
    // The deterministic builder returns commitments in canonical role order
    // (Begin < Advance < Cancel by authority ID). Sort our leaf triples by
    // role so the input order aligns with `tree.leaves` index order, then map
    // each commitment to its role by index.
    let mut leaves = leaves;
    leaves.sort_by(|a, b| a.1.cmp(&b.1));
    let specs: Vec<TapLeafSpec> = leaves
        .iter()
        .map(|(_, role, script, _, _)| TapLeafSpec {
            role: role.clone(),
            script: script.clone(),
        })
        .collect();
    let tree = build_deterministic_taproot(specs).expect("state tree builds");
    let mut leaves_out = BTreeMap::new();
    for (idx, (id, _, _, key_name, template_hash)) in leaves.iter().enumerate() {
        let commitment = &tree.leaves[idx];
        leaves_out.insert(
            id.clone(),
            LeafInfo {
                role: role_str(&commitment.role).to_string(),
                script: commitment.script.clone(),
                control_block: commitment.control_block.clone(),
                tapleaf_hash: commitment.tapleaf_hash,
                template_hash: *template_hash,
                key_name,
            },
        );
    }
    StateInfo {
        address: Address::p2tr_tweaked(tree.output_key, KnownHrp::Regtest).to_string(),
        script_pubkey: tree.script_pubkey.clone(),
        output_key: tree.output_key.serialize(),
        merkle_root: tree.merkle_root.to_byte_array(),
        leaves: leaves_out,
        value_sat: 0,
    }
}

/// Build the deterministic graph bottom-up (Spending → C2 → C1 → Protected).
fn build_graph() -> Graph {
    let phone = phone_keypair();
    let guardian = guardian_keypair();
    let phone_xonly = phone.x_only_public_key().0.serialize();
    let guardian_xonly = guardian.x_only_public_key().0.serialize();
    let phone_pk = XOnlyPublicKey::from_slice(&phone_xonly).unwrap();
    let guardian_pk = XOnlyPublicKey::from_slice(&guardian_xonly).unwrap();

    let safety = safety_script();
    let spending = spending_script();
    let index1_next = index1_next_script();

    // ---- Cooling 2 (advance2 → Spending; phone/guardian cancel → Safety) --
    let c2_cancel_value = COOLING2_SAT - STANDARD_P2A_VALUE_SAT - FEE_SAT;
    let c2_cancel = single_input_tx(
        RBF_SEQ,
        vec![
            TxOut {
                value: Amount::from_sat(c2_cancel_value),
                script_pubkey: safety.clone(),
            },
            TxOut {
                value: Amount::from_sat(STANDARD_P2A_VALUE_SAT),
                script_pubkey: p2a_script_pubkey(),
            },
        ],
    );
    let c2_cancel_hash = hash_tx(&c2_cancel, 0);
    let advance2 = single_input_tx(
        ADVANCE_SEQ,
        vec![
            TxOut {
                value: Amount::from_sat(SPENDING_SAT),
                script_pubkey: spending.clone(),
            },
            TxOut {
                value: Amount::from_sat(STANDARD_P2A_VALUE_SAT),
                script_pubkey: p2a_script_pubkey(),
            },
        ],
    );
    let advance2_hash = hash_tx(&advance2, 0);
    let cooling2 = build_state(vec![
        (
            "advance2".into(),
            TapLeafRole::Advance { stage_index: 2 },
            advance_leaf(DELAY_BLOCKS, phone_pk, advance2_hash).unwrap(),
            "phone",
            advance2_hash,
        ),
        (
            "phone_cancel".into(),
            TapLeafRole::Cancel {
                authority_id: "phone".into(),
            },
            cancel_leaf(phone_pk, c2_cancel_hash),
            "phone",
            c2_cancel_hash,
        ),
        (
            "guardian_cancel".into(),
            TapLeafRole::Cancel {
                authority_id: "guardian".into(),
            },
            cancel_leaf(guardian_pk, c2_cancel_hash),
            "guardian",
            c2_cancel_hash,
        ),
    ]);

    // ---- Cooling 1 (advance1 → Cooling2; cancels → Safety) ---------------
    let c1_cancel_value = COOLING1_SAT - STANDARD_P2A_VALUE_SAT - FEE_SAT;
    let c1_cancel = single_input_tx(
        RBF_SEQ,
        vec![
            TxOut {
                value: Amount::from_sat(c1_cancel_value),
                script_pubkey: safety.clone(),
            },
            TxOut {
                value: Amount::from_sat(STANDARD_P2A_VALUE_SAT),
                script_pubkey: p2a_script_pubkey(),
            },
        ],
    );
    let c1_cancel_hash = hash_tx(&c1_cancel, 0);
    let advance1 = single_input_tx(
        ADVANCE_SEQ,
        vec![
            TxOut {
                value: Amount::from_sat(COOLING2_SAT),
                script_pubkey: cooling2.script_pubkey.clone(),
            },
            TxOut {
                value: Amount::from_sat(STANDARD_P2A_VALUE_SAT),
                script_pubkey: p2a_script_pubkey(),
            },
        ],
    );
    let advance1_hash = hash_tx(&advance1, 0);
    let cooling1 = build_state(vec![
        (
            "advance1".into(),
            TapLeafRole::Advance { stage_index: 1 },
            advance_leaf(DELAY_BLOCKS, phone_pk, advance1_hash).unwrap(),
            "phone",
            advance1_hash,
        ),
        (
            "phone_cancel".into(),
            TapLeafRole::Cancel {
                authority_id: "phone".into(),
            },
            cancel_leaf(phone_pk, c1_cancel_hash),
            "phone",
            c1_cancel_hash,
        ),
        (
            "guardian_cancel".into(),
            TapLeafRole::Cancel {
                authority_id: "guardian".into(),
            },
            cancel_leaf(guardian_pk, c1_cancel_hash),
            "guardian",
            c1_cancel_hash,
        ),
    ]);

    // ---- Protected (begin → Cooling1; cancels → Safety) -------------------
    let p_cancel_value = PROTECTED_SAT - STANDARD_P2A_VALUE_SAT - FEE_SAT;
    let p_cancel = single_input_tx(
        RBF_SEQ,
        vec![
            TxOut {
                value: Amount::from_sat(p_cancel_value),
                script_pubkey: safety.clone(),
            },
            TxOut {
                value: Amount::from_sat(STANDARD_P2A_VALUE_SAT),
                script_pubkey: p2a_script_pubkey(),
            },
        ],
    );
    let p_cancel_hash = hash_tx(&p_cancel, 0);
    let begin = single_input_tx(
        RBF_SEQ,
        vec![
            TxOut {
                value: Amount::from_sat(COOLING1_SAT),
                script_pubkey: cooling1.script_pubkey.clone(),
            },
            TxOut {
                value: Amount::from_sat(STANDARD_P2A_VALUE_SAT),
                script_pubkey: p2a_script_pubkey(),
            },
        ],
    );
    let begin_hash = hash_tx(&begin, 0);
    let protected = build_state(vec![
        (
            "begin".into(),
            TapLeafRole::Begin,
            begin_withdrawal_leaf(phone_pk, begin_hash),
            "phone",
            begin_hash,
        ),
        (
            "phone_cancel".into(),
            TapLeafRole::Cancel {
                authority_id: "phone".into(),
            },
            cancel_leaf(phone_pk, p_cancel_hash),
            "phone",
            p_cancel_hash,
        ),
        (
            "guardian_cancel".into(),
            TapLeafRole::Cancel {
                authority_id: "guardian".into(),
            },
            cancel_leaf(guardian_pk, p_cancel_hash),
            "guardian",
            p_cancel_hash,
        ),
    ]);

    // ---- Index-1 state (single leaf: begin committed at executing idx 1) --
    let index1_tx = Transaction {
        version: Version(TRUC_VERSION),
        lock_time: LockTime::ZERO,
        input: vec![
            TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::from_consensus(RBF_SEQ),
                witness: Witness::new(),
            },
            TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::from_consensus(RBF_SEQ),
                witness: Witness::new(),
            },
        ],
        output: vec![
            TxOut {
                value: Amount::from_sat(INDEX1_NEXT_SAT),
                script_pubkey: index1_next.clone(),
            },
            TxOut {
                value: Amount::from_sat(STANDARD_P2A_VALUE_SAT),
                script_pubkey: p2a_script_pubkey(),
            },
        ],
    };
    let index1_hash =
        default_check_template_verify_hash(&index1_tx, 1).expect("valid index-1 template hash");
    let index1_tree = build_deterministic_taproot(vec![TapLeafSpec {
        role: TapLeafRole::Begin,
        script: begin_withdrawal_leaf(phone_pk, index1_hash),
    }])
    .expect("index1 tree builds");
    let index1_commit = &index1_tree.leaves[0];
    let index1 = StateInfo {
        address: Address::p2tr_tweaked(index1_tree.output_key, KnownHrp::Regtest).to_string(),
        script_pubkey: index1_tree.script_pubkey.clone(),
        output_key: index1_tree.output_key.serialize(),
        merkle_root: index1_tree.merkle_root.to_byte_array(),
        leaves: BTreeMap::from([(
            "index1_begin".into(),
            LeafInfo {
                role: "Begin".into(),
                script: index1_commit.script.clone(),
                control_block: index1_commit.control_block.clone(),
                tapleaf_hash: index1_commit.tapleaf_hash,
                template_hash: index1_hash,
                key_name: "phone",
            },
        )]),
        value_sat: INDEX1_SAT,
    };

    let mut states = BTreeMap::new();
    let mut protected = protected;
    protected.value_sat = PROTECTED_SAT;
    let mut cooling1 = cooling1;
    cooling1.value_sat = COOLING1_SAT;
    let mut cooling2 = cooling2;
    cooling2.value_sat = COOLING2_SAT;
    states.insert("protected".into(), protected);
    states.insert("cooling1".into(), cooling1);
    states.insert("cooling2".into(), cooling2);
    states.insert("index1".into(), index1);

    Graph {
        phone_xonly,
        guardian_xonly,
        safety_script: safety,
        spending_script: spending,
        index1_next_script: index1_next,
        states,
    }
}

// ---------------------------------------------------------------------------
// Case specifications.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum KeyKind {
    Phone,
    Guardian,
}

#[derive(Clone)]
enum Mutation {
    Version(i32),
    LockTime(u32),
    Sequence {
        index: usize,
        seq: u32,
    },
    OutputAmount {
        index: usize,
        value: u64,
    },
    OutputScript {
        index: usize,
        script: ScriptBuf,
    },
    RemoveOutput(usize),
    AddOutput(TxOut),
    SwapOutputs(usize, usize),
    SigMissing,
    SigMalformed,
    SigWrongKey,
    ScriptBitFlip,
    ControlBlockBitFlip,
    CrossTree {
        script_state: String,
        ctrl_state: String,
    },
    WitnessReorder,
    KeyPathAttempt,
}

struct CaseSpec {
    id: &'static str,
    description: &'static str,
    /// Inputs in tx order: (state_kind, leaf_id, key_kind, sequence, wallet?).
    inputs: Vec<(&'static str, &'static str, KeyKind, u32, bool)>,
    outputs: Vec<(u64, ScriptBuf)>,
    executing_index: u32,
    mutation: Option<Mutation>,
    expected_accept: bool,
    reject_class: Option<&'static str>,
    template_hash: Option<[u8; 32]>,
}

struct BuiltCase {
    raw_hex: String,
    template_hash: Option<String>,
    preimage: Option<String>,
    leaf: Option<String>,
    input_index: Option<u32>,
    signed_inputs: Vec<bool>,
    description: String,
}

/// Produce the full case-spec list. Templates are looked up in the graph.
fn case_specs(graph: &Graph) -> Vec<CaseSpec> {
    let p2a = p2a_script_pubkey();
    let begin_out = || {
        vec![
            (COOLING1_SAT, graph.states["cooling1"].script_pubkey.clone()),
            (STANDARD_P2A_VALUE_SAT, p2a.clone()),
        ]
    };
    let adv1_out = || {
        vec![
            (COOLING2_SAT, graph.states["cooling2"].script_pubkey.clone()),
            (STANDARD_P2A_VALUE_SAT, p2a.clone()),
        ]
    };
    let adv2_out = || {
        vec![
            (SPENDING_SAT, graph.spending_script.clone()),
            (STANDARD_P2A_VALUE_SAT, p2a.clone()),
        ]
    };
    let cancel_out = |value: u64| {
        vec![
            (value, graph.safety_script.clone()),
            (STANDARD_P2A_VALUE_SAT, p2a.clone()),
        ]
    };
    let index1_out = || {
        vec![
            (INDEX1_NEXT_SAT, graph.index1_next_script.clone()),
            (STANDARD_P2A_VALUE_SAT, p2a.clone()),
        ]
    };

    let p_cancel_value = PROTECTED_SAT - STANDARD_P2A_VALUE_SAT - FEE_SAT;
    let c1_cancel_value = COOLING1_SAT - STANDARD_P2A_VALUE_SAT - FEE_SAT;
    let c2_cancel_value = COOLING2_SAT - STANDARD_P2A_VALUE_SAT - FEE_SAT;

    let mut specs: Vec<CaseSpec> = Vec::new();
    let th = |state: &str, leaf: &str| graph.states[state].leaves[leaf].template_hash;

    // ---- Positive cases ---------------------------------------------------
    specs.push(CaseSpec {
        id: "begin-ok",
        description: "Protected → Cooling1 via begin leaf (phone sig + CTV)",
        inputs: vec![("protected", "begin", KeyKind::Phone, RBF_SEQ, false)],
        outputs: begin_out(),
        executing_index: 0,
        mutation: None,
        expected_accept: true,
        reject_class: None,
        template_hash: Some(th("protected", "begin")),
    });
    specs.push(CaseSpec {
        id: "advance1-ok",
        description: "Cooling1 → Cooling2 via advance1 leaf after CSV delay",
        inputs: vec![("cooling1", "advance1", KeyKind::Phone, ADVANCE_SEQ, false)],
        outputs: adv1_out(),
        executing_index: 0,
        mutation: None,
        expected_accept: true,
        reject_class: None,
        template_hash: Some(th("cooling1", "advance1")),
    });
    specs.push(CaseSpec {
        id: "advance2-ok",
        description: "Cooling2 → Spending via advance2 leaf after CSV delay",
        inputs: vec![("cooling2", "advance2", KeyKind::Phone, ADVANCE_SEQ, false)],
        outputs: adv2_out(),
        executing_index: 0,
        mutation: None,
        expected_accept: true,
        reject_class: None,
        template_hash: Some(th("cooling2", "advance2")),
    });

    for (id, state, value, leaf, key) in [
        (
            "phone-cancel-p",
            "protected",
            p_cancel_value,
            "phone_cancel",
            KeyKind::Phone,
        ),
        (
            "phone-cancel-c1",
            "cooling1",
            c1_cancel_value,
            "phone_cancel",
            KeyKind::Phone,
        ),
        (
            "phone-cancel-c2",
            "cooling2",
            c2_cancel_value,
            "phone_cancel",
            KeyKind::Phone,
        ),
        (
            "guardian-cancel-p",
            "protected",
            p_cancel_value,
            "guardian_cancel",
            KeyKind::Guardian,
        ),
        (
            "guardian-cancel-c1",
            "cooling1",
            c1_cancel_value,
            "guardian_cancel",
            KeyKind::Guardian,
        ),
        (
            "guardian-cancel-c2",
            "cooling2",
            c2_cancel_value,
            "guardian_cancel",
            KeyKind::Guardian,
        ),
    ] {
        let keyname = match key {
            KeyKind::Phone => "phone",
            KeyKind::Guardian => "guardian",
        };
        let _ = keyname;
        specs.push(CaseSpec {
            id,
            description: "cancellation to the fixed Safety destination",
            inputs: vec![(state, leaf, key, RBF_SEQ, false)],
            outputs: cancel_out(value),
            executing_index: 0,
            mutation: None,
            expected_accept: true,
            reject_class: None,
            template_hash: Some(th(state, leaf)),
        });
    }

    specs.push(CaseSpec {
        id: "index1-ok",
        description: "Two-input tx with CTV executing at input index 1",
        inputs: vec![
            ("wallet", "", KeyKind::Phone, RBF_SEQ, true),
            ("index1", "index1_begin", KeyKind::Phone, RBF_SEQ, false),
        ],
        outputs: index1_out(),
        executing_index: 1,
        mutation: None,
        expected_accept: true,
        reject_class: None,
        template_hash: Some(graph.states["index1"].leaves["index1_begin"].template_hash),
    });

    // ---- Negative: CTV commitment mutations -------------------------------
    let mut reject = |id, desc, inputs, outputs, idx, mutation, class, th_opt| {
        specs.push(CaseSpec {
            id,
            description: desc,
            inputs,
            outputs,
            executing_index: idx,
            mutation,
            expected_accept: false,
            reject_class: Some(class),
            template_hash: th_opt,
        });
    };

    reject(
        "ctv-begin-version",
        "begin with mutated version 3→2 (CTV committed 3)",
        vec![("protected", "begin", KeyKind::Phone, RBF_SEQ, false)],
        begin_out(),
        0,
        Some(Mutation::Version(2)),
        "ctv",
        Some(th("protected", "begin")),
    );
    reject(
        "ctv-begin-seq",
        "begin with mutated input sequence (CTV committed RBF)",
        vec![("protected", "begin", KeyKind::Phone, 0xffff_fffe, false)],
        begin_out(),
        0,
        Some(Mutation::Sequence {
            index: 0,
            seq: 0xffff_fffe,
        }),
        "ctv",
        Some(th("protected", "begin")),
    );
    reject(
        "ctv-begin-amount",
        "begin with mutated Cooling1 output amount",
        vec![("protected", "begin", KeyKind::Phone, RBF_SEQ, false)],
        begin_out(),
        0,
        Some(Mutation::OutputAmount {
            index: 0,
            value: COOLING1_SAT + 1,
        }),
        "ctv",
        Some(th("protected", "begin")),
    );
    reject(
        "ctv-begin-nextscript",
        "begin with mutated next-state scriptPubKey",
        vec![("protected", "begin", KeyKind::Phone, RBF_SEQ, false)],
        begin_out(),
        0,
        Some(Mutation::OutputScript {
            index: 0,
            script: safety_script(),
        }),
        "ctv",
        Some(th("protected", "begin")),
    );
    reject(
        "ctv-begin-p2a-value",
        "begin with mutated P2A value 240→241",
        vec![("protected", "begin", KeyKind::Phone, RBF_SEQ, false)],
        begin_out(),
        0,
        Some(Mutation::OutputAmount {
            index: 1,
            value: STANDARD_P2A_VALUE_SAT + 1,
        }),
        "ctv",
        Some(th("protected", "begin")),
    );
    reject(
        "ctv-begin-remove-p2a",
        "begin with the standard P2A output removed",
        vec![("protected", "begin", KeyKind::Phone, RBF_SEQ, false)],
        begin_out(),
        0,
        Some(Mutation::RemoveOutput(1)),
        "ctv",
        Some(th("protected", "begin")),
    );
    reject(
        "ctv-begin-move-p2a",
        "begin with the P2A output moved to vout 0 (order swap)",
        vec![("protected", "begin", KeyKind::Phone, RBF_SEQ, false)],
        begin_out(),
        0,
        Some(Mutation::SwapOutputs(0, 1)),
        "ctv",
        Some(th("protected", "begin")),
    );
    reject(
        "ctv-begin-add-output",
        "begin with an extra output appended (output count 2→3)",
        vec![("protected", "begin", KeyKind::Phone, RBF_SEQ, false)],
        begin_out(),
        0,
        Some(Mutation::AddOutput(TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: spending_script(),
        })),
        "ctv",
        Some(th("protected", "begin")),
    );
    reject(
        "ctv-begin-inputcount",
        "begin with input count 1→2 (two protected inputs)",
        vec![
            ("protected", "begin", KeyKind::Phone, RBF_SEQ, false),
            ("protected", "begin", KeyKind::Phone, RBF_SEQ, false),
        ],
        begin_out(),
        0,
        None,
        "ctv",
        Some(th("protected", "begin")),
    );
    reject(
        "ctv-advance1-amount",
        "advance1 with mutated Cooling2 output amount",
        vec![("cooling1", "advance1", KeyKind::Phone, ADVANCE_SEQ, false)],
        adv1_out(),
        0,
        Some(Mutation::OutputAmount {
            index: 0,
            value: COOLING2_SAT + 1,
        }),
        "ctv",
        Some(th("cooling1", "advance1")),
    );
    reject(
        "ctv-advance2-script",
        "advance2 with mutated Spending scriptPubKey",
        vec![("cooling2", "advance2", KeyKind::Phone, ADVANCE_SEQ, false)],
        adv2_out(),
        0,
        Some(Mutation::OutputScript {
            index: 0,
            script: safety_script(),
        }),
        "ctv",
        Some(th("cooling2", "advance2")),
    );
    reject(
        "ctv-cancel-p-amount",
        "phone cancel redirecting 1 satoshi away from the fixed Safety destination",
        vec![("protected", "phone_cancel", KeyKind::Phone, RBF_SEQ, false)],
        cancel_out(p_cancel_value),
        0,
        Some(Mutation::OutputAmount {
            index: 0,
            value: p_cancel_value - 1,
        }),
        "ctv",
        Some(th("protected", "phone_cancel")),
    );
    reject(
        "ctv-cancel-p-script",
        "phone cancel with mutated Safety scriptPubKey",
        vec![("protected", "phone_cancel", KeyKind::Phone, RBF_SEQ, false)],
        cancel_out(p_cancel_value),
        0,
        Some(Mutation::OutputScript {
            index: 0,
            script: spending_script(),
        }),
        "ctv",
        Some(th("protected", "phone_cancel")),
    );
    reject(
        "ctv-cancel-c1-script",
        "guardian cancel from Cooling1 with mutated Safety scriptPubKey",
        vec![(
            "cooling1",
            "guardian_cancel",
            KeyKind::Guardian,
            RBF_SEQ,
            false,
        )],
        cancel_out(c1_cancel_value),
        0,
        Some(Mutation::OutputScript {
            index: 0,
            script: spending_script(),
        }),
        "ctv",
        Some(th("cooling1", "guardian_cancel")),
    );
    reject(
        "ctv-cancel-c2-amount",
        "phone cancel from Cooling2 redirecting 1 satoshi away from Safety",
        vec![("cooling2", "phone_cancel", KeyKind::Phone, RBF_SEQ, false)],
        cancel_out(c2_cancel_value),
        0,
        Some(Mutation::OutputAmount {
            index: 0,
            value: c2_cancel_value - 1,
        }),
        "ctv",
        Some(th("cooling2", "phone_cancel")),
    );
    reject(
        "ctv-begin-locktime",
        "begin with mutated locktime 5→6 (final-sequence demo state)",
        vec![("protected", "begin", KeyKind::Phone, FINAL_SEQ, false)],
        begin_out(),
        0,
        Some(Mutation::LockTime(6)),
        "ctv",
        Some(th("protected", "begin")),
    );
    reject(
        "ctv-index1-at-index0",
        "index1 leaf executed at input index 0 (committed index 1)",
        vec![
            ("index1", "index1_begin", KeyKind::Phone, RBF_SEQ, false),
            ("wallet", "", KeyKind::Phone, RBF_SEQ, true),
        ],
        index1_out(),
        0,
        None,
        "ctv",
        Some(graph.states["index1"].leaves["index1_begin"].template_hash),
    );

    // ---- Negative: signature / Taproot commitment -------------------------
    reject(
        "sig-missing",
        "missing Schnorr signature on a phone-cancel spend",
        vec![("protected", "phone_cancel", KeyKind::Phone, RBF_SEQ, false)],
        cancel_out(p_cancel_value),
        0,
        Some(Mutation::SigMissing),
        "signature",
        Some(th("protected", "phone_cancel")),
    );
    reject(
        "sig-malformed",
        "malformed (wrong-length) Schnorr signature",
        vec![("protected", "phone_cancel", KeyKind::Phone, RBF_SEQ, false)],
        cancel_out(p_cancel_value),
        0,
        Some(Mutation::SigMalformed),
        "signature",
        Some(th("protected", "phone_cancel")),
    );
    reject(
        "sig-wrong-key",
        "phone signature presented to a guardian-cancel leaf",
        vec![(
            "protected",
            "guardian_cancel",
            KeyKind::Guardian,
            RBF_SEQ,
            false,
        )],
        cancel_out(p_cancel_value),
        0,
        Some(Mutation::SigWrongKey),
        "signature",
        Some(th("protected", "guardian_cancel")),
    );
    reject(
        "sig-guardian-on-phone",
        "guardian signature presented to a phone-cancel leaf",
        vec![("protected", "phone_cancel", KeyKind::Phone, RBF_SEQ, false)],
        cancel_out(p_cancel_value),
        0,
        Some(Mutation::SigWrongKey),
        "signature",
        Some(th("protected", "phone_cancel")),
    );

    reject(
        "tap-script-bitflip",
        "one-bit mutation of the leaf script",
        vec![("protected", "phone_cancel", KeyKind::Phone, RBF_SEQ, false)],
        cancel_out(p_cancel_value),
        0,
        Some(Mutation::ScriptBitFlip),
        "taproot",
        Some(th("protected", "phone_cancel")),
    );
    reject(
        "tap-controlbitflip",
        "one-bit mutation of the control block",
        vec![("protected", "phone_cancel", KeyKind::Phone, RBF_SEQ, false)],
        cancel_out(p_cancel_value),
        0,
        Some(Mutation::ControlBlockBitFlip),
        "taproot",
        Some(th("protected", "phone_cancel")),
    );
    reject(
        "tap-cross-tree",
        "script/control-block pair taken from a different state tree",
        vec![("protected", "phone_cancel", KeyKind::Phone, RBF_SEQ, false)],
        cancel_out(p_cancel_value),
        0,
        Some(Mutation::CrossTree {
            script_state: "protected".into(),
            ctrl_state: "cooling1".into(),
        }),
        "taproot",
        Some(th("protected", "phone_cancel")),
    );
    reject(
        "tap-witness-reorder",
        "incorrect witness stack ordering",
        vec![("protected", "phone_cancel", KeyKind::Phone, RBF_SEQ, false)],
        cancel_out(p_cancel_value),
        0,
        Some(Mutation::WitnessReorder),
        "taproot",
        Some(th("protected", "phone_cancel")),
    );
    reject(
        "tap-keypath-attempt",
        "key-path spend attempt against the NUMS output (no key-path exists)",
        vec![("protected", "phone_cancel", KeyKind::Phone, RBF_SEQ, false)],
        cancel_out(p_cancel_value),
        0,
        Some(Mutation::KeyPathAttempt),
        "signature",
        Some(th("protected", "phone_cancel")),
    );

    // ---- Negative: CSV boundaries -----------------------------------------
    reject(
        "csv-advance1-disable",
        "advance1 with the BIP-68 disable flag set on the sequence",
        vec![("cooling1", "advance1", KeyKind::Phone, 0x8000_0003, false)],
        adv1_out(),
        0,
        Some(Mutation::Sequence {
            index: 0,
            seq: 0x8000_0003,
        }),
        "csv-script",
        Some(th("cooling1", "advance1")),
    );
    reject(
        "csv-advance1-time",
        "advance1 with a time-based BIP-68 sequence type",
        vec![("cooling1", "advance1", KeyKind::Phone, 0x0040_0000, false)],
        adv1_out(),
        0,
        Some(Mutation::Sequence {
            index: 0,
            seq: 0x0040_0000,
        }),
        "csv",
        Some(th("cooling1", "advance1")),
    );
    reject(
        "csv-advance1-version",
        "advance1 with a transaction version incompatible with CSV (v1)",
        vec![("cooling1", "advance1", KeyKind::Phone, ADVANCE_SEQ, false)],
        adv1_out(),
        0,
        Some(Mutation::Version(1)),
        "csv",
        Some(th("cooling1", "advance1")),
    );
    reject(
        "csv-advance2-disable",
        "advance2 with the BIP-68 disable flag set on the sequence",
        vec![("cooling2", "advance2", KeyKind::Phone, 0x8000_0003, false)],
        adv2_out(),
        0,
        Some(Mutation::Sequence {
            index: 0,
            seq: 0x8000_0003,
        }),
        "csv-script",
        Some(th("cooling2", "advance2")),
    );
    reject(
        "csv-advance2-time",
        "advance2 with a time-based BIP-68 sequence type",
        vec![("cooling2", "advance2", KeyKind::Phone, 0x0040_0000, false)],
        adv2_out(),
        0,
        Some(Mutation::Sequence {
            index: 0,
            seq: 0x0040_0000,
        }),
        "csv",
        Some(th("cooling2", "advance2")),
    );
    reject(
        "csv-advance2-version",
        "advance2 with a transaction version incompatible with CSV (v1)",
        vec![("cooling2", "advance2", KeyKind::Phone, ADVANCE_SEQ, false)],
        adv2_out(),
        0,
        Some(Mutation::Version(1)),
        "csv",
        Some(th("cooling2", "advance2")),
    );

    specs
}

/// A concrete input provided by the orchestrator at runtime.
#[derive(Clone)]
struct ActualInput {
    outpoint: OutPoint,
    amount: u64,
    script: ScriptBuf,
}

fn parse_outpoint(s: &str) -> OutPoint {
    let (txid, vout) = s.split_once(':').expect("outpoint 'txid:vout'");
    OutPoint {
        txid: bitcoin::Txid::from_str(txid).expect("valid txid"),
        vout: vout.parse().expect("valid vout"),
    }
}

/// Build and (where the leaf is a CTV tapscript leaf) sign a single case.
fn build_case(graph: &Graph, spec: &CaseSpec, actual: &[ActualInput]) -> BuiltCase {
    assert_eq!(
        spec.inputs.len(),
        actual.len(),
        "input count mismatch for {}",
        spec.id
    );

    let mut tx = Transaction {
        version: Version(TRUC_VERSION),
        lock_time: LockTime::ZERO,
        input: spec
            .inputs
            .iter()
            .zip(actual.iter())
            .map(|((_, _, _, seq, _), a)| TxIn {
                previous_output: a.outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::from_consensus(*seq),
                witness: Witness::new(),
            })
            .collect(),
        output: spec
            .outputs
            .iter()
            .map(|(v, s)| TxOut {
                value: Amount::from_sat(*v),
                script_pubkey: s.clone(),
            })
            .collect(),
    };

    // Apply mutations that change the transaction structure (not the witness).
    let mut witness_override: Option<Mutation> = None;
    if let Some(m) = &spec.mutation {
        match m {
            Mutation::Version(v) => tx.version = Version(*v),
            Mutation::LockTime(lt) => tx.lock_time = LockTime::from_consensus(*lt),
            Mutation::Sequence { index, seq } => {
                tx.input[*index].sequence = Sequence::from_consensus(*seq)
            }
            Mutation::OutputAmount { index, value } => {
                tx.output[*index].value = Amount::from_sat(*value)
            }
            Mutation::OutputScript { index, script } => {
                tx.output[*index].script_pubkey = script.clone()
            }
            Mutation::RemoveOutput(i) => {
                tx.output.remove(*i);
            }
            Mutation::AddOutput(o) => tx.output.push(o.clone()),
            Mutation::SwapOutputs(a, b) => tx.output.swap(*a, *b),
            Mutation::SigMissing
            | Mutation::SigMalformed
            | Mutation::SigWrongKey
            | Mutation::ScriptBitFlip
            | Mutation::ControlBlockBitFlip
            | Mutation::CrossTree { .. }
            | Mutation::WitnessReorder
            | Mutation::KeyPathAttempt => {
                witness_override = Some(m.clone());
            }
        }
    }

    let prevouts: Vec<TxOut> = actual
        .iter()
        .map(|a| TxOut {
            value: Amount::from_sat(a.amount),
            script_pubkey: a.script.clone(),
        })
        .collect();

    let mut signed_inputs = Vec::new();
    let mut primary_leaf: Option<String> = None;
    let mut primary_index: Option<u32> = None;
    for (i, (state, leaf, key, _, is_wallet)) in spec.inputs.iter().enumerate() {
        if *is_wallet {
            signed_inputs.push(false);
            continue;
        }
        let state_info = &graph.states[*state];
        let leaf_info = &state_info.leaves[*leaf];
        let sign_key = if matches!(witness_override, Some(Mutation::SigWrongKey)) {
            match key {
                KeyKind::Phone => guardian_keypair(),
                KeyKind::Guardian => phone_keypair(),
            }
        } else {
            match key {
                KeyKind::Phone => phone_keypair(),
                KeyKind::Guardian => guardian_keypair(),
            }
        };

        let mut script = leaf_info.script.clone();
        let mut control_block = leaf_info.control_block.clone();
        if matches!(witness_override, Some(Mutation::ScriptBitFlip)) {
            let mut b = script.as_bytes().to_vec();
            b[0] ^= 0x01;
            script = ScriptBuf::from_bytes(b);
        }
        if matches!(witness_override, Some(Mutation::ControlBlockBitFlip)) {
            control_block[0] ^= 0x01;
        }
        if let Some(Mutation::CrossTree {
            script_state,
            ctrl_state,
        }) = &witness_override
        {
            script = graph.states[script_state].leaves["phone_cancel"]
                .script
                .clone();
            control_block = graph.states[ctrl_state].leaves["phone_cancel"]
                .control_block
                .clone();
        }

        let leaf_hash = TapLeafHash::from_script(&script, bitcoin::taproot::LeafVersion::TapScript);

        let mut cache = SighashCache::new(&tx);
        let sighash = cache
            .taproot_script_spend_signature_hash(
                i,
                &Prevouts::All(&prevouts),
                leaf_hash,
                TapSighashType::Default,
            )
            .expect("valid sighash");
        let message = bitcoin::secp256k1::Message::from_digest(sighash.to_byte_array());
        let secp = Secp256k1::new();
        let sig = secp.sign_schnorr_no_aux_rand(&message, &sign_key);
        let mut sig_bytes = sig.serialize().to_vec();
        if matches!(witness_override, Some(Mutation::SigMalformed)) {
            sig_bytes.truncate(63);
        }

        let mut witness: Vec<Vec<u8>> = Vec::new();
        match &witness_override {
            Some(Mutation::SigMissing) => {
                witness.push(script.as_bytes().to_vec());
                witness.push(control_block.clone());
            }
            Some(Mutation::WitnessReorder) => {
                witness.push(control_block.clone());
                witness.push(script.as_bytes().to_vec());
                witness.push(sig_bytes.clone());
            }
            Some(Mutation::KeyPathAttempt) => {
                witness.push(sig_bytes.clone());
            }
            _ => {
                witness.push(sig_bytes.clone());
                witness.push(script.as_bytes().to_vec());
                witness.push(control_block.clone());
            }
        }
        tx.input[i].witness = Witness::from_slice(&witness);

        if primary_leaf.is_none() {
            primary_leaf = Some(format!("{state}/{leaf}"));
            primary_index = Some(i as u32);
        }
        signed_inputs.push(true);
    }

    BuiltCase {
        raw_hex: hex(&consensus::serialize(&tx)),
        template_hash: spec.template_hash.map(|h| hex(&h)),
        preimage: spec.template_hash.and_then(|_| {
            // Recompute the committed preimage over the ACTUAL (mutated)
            // transaction at the leaf's executing index. For accepted
            // cases this equals the committed template; for CTV-mutation
            // reject cases it is the preimage the node actually hashes.
            default_check_template_preimage(&tx, spec.executing_index)
                .map(|p| hex(&p))
                .ok()
        }),
        leaf: primary_leaf,
        input_index: primary_index,
        signed_inputs,
        description: spec.description.to_string(),
    }
}

// ---------------------------------------------------------------------------
// JSON emission (minimal, deterministic — no serde dependency).
// ---------------------------------------------------------------------------

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn emit_graph(graph: &Graph) -> String {
    let mut s = String::new();
    s.push_str("{\n");
    s.push_str(&format!(
        "  \"keys\": {{\"phone\": \"{}\", \"guardian\": \"{}\"}},\n",
        hex(&graph.phone_xonly),
        hex(&graph.guardian_xonly)
    ));
    s.push_str(&format!("  \"delayBlocks\": {},\n", DELAY_BLOCKS));
    s.push_str(&format!(
        "  \"amounts\": {{\"protected\": {}, \"cooling1\": {}, \"cooling2\": {}, \"spending\": {}, \"index1\": {}, \"index1Next\": {}}},\n",
        PROTECTED_SAT, COOLING1_SAT, COOLING2_SAT, SPENDING_SAT, INDEX1_SAT, INDEX1_NEXT_SAT
    ));
    s.push_str(&format!(
        "  \"safetyScript\": \"{}\",\n",
        hex(graph.safety_script.as_bytes())
    ));
    s.push_str(&format!(
        "  \"spendingScript\": \"{}\",\n",
        hex(graph.spending_script.as_bytes())
    ));
    s.push_str(&format!("  \"p2aValue\": {},\n", STANDARD_P2A_VALUE_SAT));
    s.push_str("  \"states\": {\n");
    for (si, (name, st)) in graph.states.iter().enumerate() {
        let comma = if si + 1 < graph.states.len() { "," } else { "" };
        s.push_str(&format!("    \"{name}\": {{\n"));
        s.push_str(&format!(
            "      \"address\": \"{}\", \"scriptPubKey\": \"{}\", \"outputKey\": \"{}\", \"merkleRoot\": \"{}\", \"valueSat\": {},\n",
            esc(&st.address),
            hex(st.script_pubkey.as_bytes()),
            hex(&st.output_key),
            hex(&st.merkle_root),
            st.value_sat
        ));
        s.push_str("      \"leaves\": {\n");
        for (li, (lid, leaf)) in st.leaves.iter().enumerate() {
            let lc = if li + 1 < st.leaves.len() { "," } else { "" };
            s.push_str(&format!(
                "        \"{lid}\": {{\"role\":\"{}\",\"script\":\"{}\",\"controlBlock\":\"{}\",\"tapleafHash\":\"{}\",\"templateHash\":\"{}\",\"key\":\"{}\"}}{lc}\n",
                leaf.role,
                hex(leaf.script.as_bytes()),
                hex(&leaf.control_block),
                hex(&leaf.tapleaf_hash.to_byte_array()),
                hex(&leaf.template_hash),
                leaf.key_name
            ));
        }
        s.push_str("      }\n");
        s.push_str(&format!("    }}{comma}\n"));
    }
    s.push_str("  },\n");
    s.push_str("  \"cases\": [\n");
    let specs = case_specs(graph);
    for (ci, spec) in specs.iter().enumerate() {
        let c = if ci + 1 < specs.len() { "," } else { "" };
        s.push_str(&format!(
            "    {{\"id\":\"{}\",\"expected\":\"{}\",\"rejectClass\":{},\"description\":\"{}\",\"executingIndex\":{},\"inputs\":[",
            spec.id,
            if spec.expected_accept { "accept" } else { "reject" },
            match spec.reject_class {
                Some(rc) => format!("\"{rc}\""),
                None => "null".into(),
            },
            esc(spec.description),
            spec.executing_index
        ));
        for (ii, (state, leaf, key, seq, wallet)) in spec.inputs.iter().enumerate() {
            let ic = if ii + 1 < spec.inputs.len() { "," } else { "" };
            let keyname = match key {
                KeyKind::Phone => "phone",
                KeyKind::Guardian => "guardian",
            };
            s.push_str(&format!(
                "{{\"state\":\"{state}\",\"leaf\":\"{leaf}\",\"key\":\"{keyname}\",\"sequence\":{seq},\"wallet\":{wallet}}}{ic}"
            ));
        }
        s.push_str("],\"outputs\":[");
        for (oi, (v, sp)) in spec.outputs.iter().enumerate() {
            let oc = if oi + 1 < spec.outputs.len() { "," } else { "" };
            s.push_str(&format!(
                "{{\"value\":{v},\"script\":\"{}\"}}{oc}",
                hex(sp.as_bytes())
            ));
        }
        s.push_str(&format!("]}}{c}\n"));
    }
    s.push_str("  ]\n");
    s.push_str("}\n");
    s
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: ctv-conformance-helper graph | build <req.json> <out.json>");
        return ExitCode::FAILURE;
    }
    let graph = build_graph();
    match args[1].as_str() {
        "graph" => {
            print!("{}", emit_graph(&graph));
            ExitCode::SUCCESS
        }
        "build" => {
            if args.len() != 4 {
                eprintln!("usage: ctv-conformance-helper build <req.json> <out.json>");
                return ExitCode::FAILURE;
            }
            let req = std::fs::read_to_string(&args[2]).expect("read request");
            let out = build_from_request(&graph, &req);
            std::fs::write(&args[3], out).expect("write output");
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("unknown subcommand '{other}'");
            ExitCode::FAILURE
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal JSON parser for the request file (std only).
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum J {
    Null,
    Num(String),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

impl J {
    fn get(&self, key: &str) -> Option<&J> {
        match self {
            J::Obj(f) => f.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            J::Str(s) => Some(s),
            _ => None,
        }
    }
    fn as_u64(&self) -> Option<u64> {
        match self {
            J::Num(n) => n.parse().ok(),
            _ => None,
        }
    }
    fn as_arr(&self) -> Option<&[J]> {
        match self {
            J::Arr(a) => Some(a),
            _ => None,
        }
    }
}

struct Jp<'a> {
    b: &'a [u8],
    p: usize,
}

fn parse_json(bytes: &[u8]) -> Result<J, String> {
    let mut p = Jp { b: bytes, p: 0 };
    let v = p.value()?;
    p.skip_ws();
    if p.p != p.b.len() {
        return Err("trailing bytes".into());
    }
    Ok(v)
}

impl<'a> Jp<'a> {
    fn skip_ws(&mut self) {
        while self.p < self.b.len() && (self.b[self.p] as char).is_whitespace() {
            self.p += 1;
        }
    }
    fn peek(&self) -> Option<u8> {
        self.b.get(self.p).copied()
    }
    fn value(&mut self) -> Result<J, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.obj(),
            Some(b'[') => self.arr(),
            Some(b'"') => Ok(J::Str(self.string()?)),
            Some(b't') => self.lit("true", J::Null),
            Some(b'f') => self.lit("false", J::Null),
            Some(b'n') => self.lit("null", J::Null),
            Some(b'-' | b'0'..=b'9') => self.num(),
            Some(_) => Err(format!("bad byte 0x{:02x}", self.peek().unwrap())),
            None => Err("unexpected end".into()),
        }
    }
    fn lit(&mut self, w: &str, v: J) -> Result<J, String> {
        if self.b.len() - self.p < w.len() || &self.b[self.p..self.p + w.len()] != w.as_bytes() {
            return Err("bad literal".into());
        }
        self.p += w.len();
        Ok(v)
    }
    fn num(&mut self) -> Result<J, String> {
        // Parse an unsigned JSON number: one or more digits with an optional
        // fractional part. Only non-negative integers are ever emitted in the
        // build request, so no sign/exponent handling is needed; keeping the
        // grammar explicit avoids the precedence confusion of mixing `&&`/`||`
        // in a single while condition.
        let start = self.p;
        while self.p < self.b.len() && (self.b[self.p] as char).is_ascii_digit() {
            self.p += 1;
        }
        if self.p < self.b.len() && self.b[self.p] == b'.' {
            self.p += 1;
            while self.p < self.b.len() && (self.b[self.p] as char).is_ascii_digit() {
                self.p += 1;
            }
        }
        Ok(J::Num(
            String::from_utf8_lossy(&self.b[start..self.p]).into_owned(),
        ))
    }
    fn string(&mut self) -> Result<String, String> {
        debug_assert_eq!(self.peek(), Some(b'"'));
        self.p += 1;
        let mut out = Vec::new();
        loop {
            let b = *self.b.get(self.p).ok_or("unterminated string")?;
            self.p += 1;
            match b {
                b'"' => break,
                b'\\' => {
                    let e = *self.b.get(self.p).ok_or("bad escape")?;
                    self.p += 1;
                    match e {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'/' => out.push(b'/'),
                        _ => return Err("unsupported escape".into()),
                    }
                }
                other => out.push(other),
            }
        }
        String::from_utf8(out).map_err(|_| "non-utf8".into())
    }
    fn arr(&mut self) -> Result<J, String> {
        debug_assert_eq!(self.peek(), Some(b'['));
        self.p += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            match self.peek() {
                Some(b']') => {
                    self.p += 1;
                    break;
                }
                Some(_) => items.push(self.value()?),
                None => return Err("unterminated array".into()),
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.p += 1,
                Some(b']') => {}
                _ => return Err("expected , or ]".into()),
            }
        }
        Ok(J::Arr(items))
    }
    fn obj(&mut self) -> Result<J, String> {
        debug_assert_eq!(self.peek(), Some(b'{'));
        self.p += 1;
        let mut fields = Vec::new();
        loop {
            self.skip_ws();
            match self.peek() {
                Some(b'}') => {
                    self.p += 1;
                    break;
                }
                Some(b'"') => {
                    let k = self.string()?;
                    self.skip_ws();
                    if self.peek() != Some(b':') {
                        return Err("expected :".into());
                    }
                    self.p += 1;
                    let v = self.value()?;
                    fields.push((k, v));
                }
                _ => return Err("expected key".into()),
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.p += 1,
                Some(b'}') => {}
                _ => return Err("expected , or }".into()),
            }
        }
        Ok(J::Obj(fields))
    }
}

/// `build` mode: read the orchestrator request (per case: actual input
/// outpoints/amounts/scripts) and emit signed raw transactions.
fn build_from_request(graph: &Graph, req_json: &str) -> String {
    let specs = case_specs(graph);
    let mut spec_map = BTreeMap::new();
    for s in &specs {
        spec_map.insert(s.id.to_string(), s);
    }

    let req = parse_json(req_json.as_bytes()).expect("valid request JSON");
    let cases = req.get("cases").expect("request has 'cases'");

    let mut out = String::from("{\n  \"cases\": {\n");
    let mut names: Vec<String> = Vec::new();
    if let J::Obj(fields) = cases {
        for (k, _) in fields {
            names.push(k.clone());
        }
    }
    for (i, id) in names.iter().enumerate() {
        let comma = if i + 1 < names.len() { "," } else { "" };
        let spec = spec_map.get(id).expect("unknown case id");
        let case = cases.get(id).expect("case entry");
        let inputs_json = case.get("inputs").and_then(J::as_arr).unwrap_or(&[]);
        let mut actual = Vec::new();
        for inp in inputs_json {
            actual.push(ActualInput {
                outpoint: parse_outpoint(inp.get("outpoint").and_then(J::as_str).unwrap()),
                amount: inp.get("amount").and_then(J::as_u64).unwrap(),
                script: ScriptBuf::from_hex(inp.get("script").and_then(J::as_str).unwrap())
                    .unwrap(),
            });
        }
        let built = build_case(graph, spec, &actual);
        out.push_str(&format!(
            "    \"{id}\": {{\"rawHex\":\"{}\",\"templateHash\":{},\"preimage\":{},\"leaf\":{},\"inputIndex\":{},\"signedInputs\":[{}],\"description\":\"{}\"}}{comma}\n",
            built.raw_hex,
            match &built.template_hash {
                Some(h) => format!("\"{h}\""),
                None => "null".into(),
            },
            match &built.preimage {
                Some(h) => format!("\"{h}\""),
                None => "null".into(),
            },
            match &built.leaf {
                Some(l) => format!("\"{}\"", esc(l)),
                None => "null".into(),
            },
            match built.input_index {
                Some(ix) => ix.to_string(),
                None => "null".into(),
            },
            built
                .signed_inputs
                .iter()
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(","),
            esc(&built.description)
        ));
    }
    out.push_str("  }\n}\n");
    out
}

/// Ensure `STANDARD_P2A_VOUT` is referenced (P2A lives at vout 1 by design).
#[allow(dead_code)]
const _P2A_VOUT_CHECK: u32 = STANDARD_P2A_VOUT;
