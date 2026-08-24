//! Task 011 — signing golden fixture emitter (test-only example).
//!
//! Emits the complete, human-inspectable signing golden fixture
//! (`crates/vault-core/tests/fixtures/signing/two_stage_signing_golden.json`)
//! with four sections:
//!
//! 1. `derivation` — a frozen **test-network-only** BIP-39 mnemonic and
//!    passphrase, the resulting 64-byte seed, the master fingerprint, and the
//!    derived keys for account 0, every role 0–5, at indices 0 and 7 (path,
//!    x-only key, BIP-86 P2TR scriptPubKey, Regtest address);
//! 2. `signing` — signatures over the **Task 009 golden graph**, whose policy
//!    keys are raw fixed test secrets, signed through `RawKeySigner`; all nine
//!    `(state, leaf)` cases from the frozen table, each recording tapleaf
//!    hash, sighash, 64-byte signature, the three witness items as hex,
//!    witness weight, signed raw transaction hex, txid, signed weight, and
//!    signed vsize;
//! 3. `seedMatch` — a second Regtest policy whose withdrawal and phone-cancel
//!    keys *are* derived from the mnemonic at roles 3 and 4, its manifest's
//!    `policy_id` / `vault_id` / `manifest_hash`, and the full
//!    `SeedMatchReport`;
//! 4. `p2aChild` — a fixed version-3 parent with a 240-satoshi anchor at vout
//!    1, one derived role-5 fee source, the resulting `P2aChildPlan` figures,
//!    the signed child hex, its signature, txid, weight, and vsize.
//!
//! `crates/vault-core/tests/signing_golden.rs` reads this fixture, recomputes
//! every value through the public APIs, and compares byte-for-byte, plus the
//! required cross-fixture assertions (section 2 txids equal the Task 009
//! golden transition txids; section 3 identifiers are reproduced by
//! `verify_manifest`).
//!
//! Usage:
//! ```text
//! cargo run -q -p vault-core --example signing-golden
//! ```

use bitcoin::hashes::Hash;
use bitcoin::key::XOnlyPublicKey;
use bitcoin::secp256k1::{Keypair, Secp256k1};
use bitcoin::{Network, OutPoint, ScriptBuf, Txid, WPubkeyHash};

use vault_core::graph::{compile_two_stage_graph, TwoStageGraphRequest};
use vault_core::keys::{
    entropy_to_mnemonic, manifest_seed_match, mnemonic_to_seed, KeyRole, SeedKeyMaterial,
    SlotOutcome,
};
use vault_core::manifest::{
    manifest_from_request, verify_manifest, KeyOrigin, ManifestKeyOrigins, ManifestMetadata,
};
use vault_core::package::{plan_p2a_child, ConfirmedP2trFeeSource, P2aChildPlanRequest};
use vault_core::signing::{sign_p2a_child, sign_transition, RawKeySigner};

// ---------------------------------------------------------------------------
// The frozen test mnemonic (test-network only; documented in the fixture and
// the README). This is the canonical BIP-39 test mnemonic (all-zero entropy),
// so every independent validator can re-derive it from the official vectors.
// ---------------------------------------------------------------------------

const TEST_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const TEST_PASSPHRASE: &str = "";

fn keypair(secret: u8) -> Keypair {
    let secp = Secp256k1::new();
    let mut b = [0u8; 32];
    b[31] = secret;
    Keypair::from_seckey_slice(&secp, &b).expect("valid fixed test secret")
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

/// The Task 009 golden graph request (identical to `graph-golden.rs`).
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

// ---------------------------------------------------------------------------
// JSON emission (stdlib only; no serde in vault-core).
// ---------------------------------------------------------------------------

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn q(s: &str) -> String {
    format!("\"{}\"", esc(s))
}

fn render_path(path: &[u32]) -> String {
    let mut s = String::from("m");
    for (i, el) in path.iter().enumerate() {
        s.push('/');
        if i == 2 {
            // account is hardened in place.
            s.push_str(&format!("{}'", el & 0x7fff_ffff));
        } else if i == 0 || i == 1 {
            s.push_str(&format!("{}'", el & 0x7fff_ffff));
        } else {
            s.push_str(&el.to_string());
        }
    }
    s
}

fn render_slot_outcome(outcome: &SlotOutcome) -> String {
    match outcome {
        SlotOutcome::NotRecorded => q("notRecorded"),
        SlotOutcome::ForeignWallet { master_fingerprint } => {
            format!("{{\"foreignWallet\": {}}}", q(&hex(master_fingerprint)))
        }
        SlotOutcome::Matched(slot) => format!(
            "{{\"matched\": {{\"path\": {}, \"xOnlyPublicKey\": {}}}}}",
            render_u32_vec(&slot.path),
            q(&hex(&slot.x_only_public_key.serialize()))
        ),
    }
}

fn render_u32_vec(v: &[u32]) -> String {
    let items: Vec<String> = v.iter().map(|x| x.to_string()).collect();
    format!("[{}]", items.join(", "))
}

fn render_xonly(v: &XOnlyPublicKey) -> String {
    q(&hex(&v.serialize()))
}

// ---------------------------------------------------------------------------
// Section 1: derivation.
// ---------------------------------------------------------------------------

fn derivation_json(keys: &SeedKeyMaterial) -> String {
    let mut s = String::new();
    let roles = [
        KeyRole::IngressExternal,
        KeyRole::IngressChange,
        KeyRole::Spending,
        KeyRole::Withdrawal,
        KeyRole::PhoneCancel,
        KeyRole::FeeSource,
    ];
    s.push_str("  \"testMnemonic\": {\n");
    s.push_str("    \"testNetworkOnly\": true,\n");
    s.push_str(&format!("    \"mnemonic\": {},\n", q(TEST_MNEMONIC)));
    s.push_str(&format!("    \"passphrase\": {},\n", q(TEST_PASSPHRASE)));
    s.push_str(&format!(
        "    \"seed\": {},\n",
        q(&hex(
            &mnemonic_to_seed(TEST_MNEMONIC, TEST_PASSPHRASE).expect("seed")
        ))
    ));
    s.push_str(&format!(
        "    \"masterFingerprint\": {}\n",
        q(&hex(&keys.master_fingerprint()))
    ));
    s.push_str("  },\n");
    s.push_str("  \"derivation\": {\n");
    s.push_str("    \"account\": 0,\n");
    s.push_str("    \"indices\": [0, 7],\n");
    s.push_str("    \"keys\": [\n");
    let mut first = true;
    for role in roles {
        for index in [0u32, 7] {
            let dk = keys.derive(0, role, index).expect("derive");
            let address = bitcoin::Address::from_script(&dk.p2tr_script_pubkey, Network::Regtest)
                .expect("derived P2TR script is addressable");
            let comma = if first { "" } else { "," };
            first = false;
            s.push_str(&format!(
                "      {comma}{{\"role\": {}, \"roleName\": {}, \"index\": {}, \"path\": {}, \"pathElements\": {}, \"xOnlyPublicKey\": {}, \"p2trScriptPubKey\": {}, \"address\": {}}}\n",
                role.number(),
                q(role.as_str()),
                index,
                q(&render_path(&dk.path)),
                render_u32_vec(&dk.path),
                render_xonly(&dk.x_only_public_key),
                q(&hex(dk.p2tr_script_pubkey.as_bytes())),
                q(&address.to_string())
            ));
        }
    }
    s.push_str("    ]\n");
    s.push_str("  }\n");
    s
}

// ---------------------------------------------------------------------------
// Section 2: signing the Task 009 golden graph with RawKeySigner.
// ---------------------------------------------------------------------------

fn secret_bytes(secret: u8) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[31] = secret;
    b
}

fn request_json(request: &TwoStageGraphRequest) -> String {
    format!(
        "{{\"network\": {}, \"protectedOutpoint\": {}, \"protectedAmountSat\": {}, \"spendingScriptPubKey\": {}, \"safetyScriptPubKey\": {}, \"withdrawalKey\": {}, \"phoneCancelKey\": {}, \"guardianCancelKey\": {}, \"cooling1DelayBlocks\": {}, \"cooling2DelayBlocks\": {}, \"beginFallbackFeeSat\": {}, \"cooling1AdvanceFallbackFeeSat\": {}, \"cooling2AdvanceFallbackFeeSat\": {}, \"protectedPanicFallbackFeeSat\": {}, \"cooling1PanicFallbackFeeSat\": {}, \"cooling2PanicFallbackFeeSat\": {}}}",
        q("regtest"),
        q(&format!("{}:{}", request.protected_outpoint.txid, request.protected_outpoint.vout)),
        request.protected_amount_sat,
        q(&hex(request.spending_script_pubkey.as_bytes())),
        q(&hex(request.safety_script_pubkey.as_bytes())),
        q(&hex(&request.withdrawal_key.serialize())),
        q(&hex(&request.phone_cancel_key.serialize())),
        q(&hex(&request.guardian_cancel_key.serialize())),
        request.cooling1_delay_blocks,
        request.cooling2_delay_blocks,
        request.begin_fallback_fee_sat,
        request.cooling1_advance_fallback_fee_sat,
        request.cooling2_advance_fallback_fee_sat,
        request.protected_panic_fallback_fee_sat,
        request.cooling1_panic_fallback_fee_sat,
        request.cooling2_panic_fallback_fee_sat,
    )
}

fn signing_json() -> String {
    use vault_core::graph::{AuthorityId, LeafRole, StageId, StateId};
    let request = golden_request();
    let graph = compile_two_stage_graph(request.clone()).expect("golden graph compiles");

    let withdrawal = RawKeySigner::from_secret_bytes(&secret_bytes(1)).expect("withdrawal signer");
    let phone = RawKeySigner::from_secret_bytes(&secret_bytes(2)).expect("phone signer");
    let guardian = RawKeySigner::from_secret_bytes(&secret_bytes(3)).expect("guardian signer");

    // The nine (state, leaf) cases in the frozen table.
    let cases: Vec<(
        &'static str,
        vault_core::graph::LeafRole,
        &dyn vault_core::signing::TaprootSigner,
    )> = vec![
        ("protected", LeafRole::Begin, &withdrawal),
        (
            "protected",
            LeafRole::Cancel {
                authority: AuthorityId::Phone,
            },
            &phone,
        ),
        (
            "protected",
            LeafRole::Cancel {
                authority: AuthorityId::Guardian,
            },
            &guardian,
        ),
        (
            "cooling1",
            LeafRole::Advance {
                stage: StageId::Cooling1,
            },
            &withdrawal,
        ),
        (
            "cooling1",
            LeafRole::Cancel {
                authority: AuthorityId::Phone,
            },
            &phone,
        ),
        (
            "cooling1",
            LeafRole::Cancel {
                authority: AuthorityId::Guardian,
            },
            &guardian,
        ),
        (
            "cooling2",
            LeafRole::Advance {
                stage: StageId::Cooling2,
            },
            &withdrawal,
        ),
        (
            "cooling2",
            LeafRole::Cancel {
                authority: AuthorityId::Phone,
            },
            &phone,
        ),
        (
            "cooling2",
            LeafRole::Cancel {
                authority: AuthorityId::Guardian,
            },
            &guardian,
        ),
    ];

    let mut s = String::new();
    s.push_str("  \"signing\": {\n");
    s.push_str(&format!("    \"request\": {},\n", request_json(&request)));
    s.push_str(&format!(
        "    \"secrets\": {{\"withdrawal\": {}, \"phoneCancel\": {}, \"guardian\": {}}},\n",
        q(&hex(&secret_bytes(1))),
        q(&hex(&secret_bytes(2))),
        q(&hex(&secret_bytes(3)))
    ));
    s.push_str("    \"cases\": [\n");
    let mut first = true;
    for (state_name, leaf_role, signer) in cases {
        let state = match state_name {
            "protected" => StateId::Protected,
            "cooling1" => StateId::Cooling1,
            "cooling2" => StateId::Cooling2,
            _ => unreachable!(),
        };
        let signed = sign_transition(&graph, state, &leaf_role, signer).expect("sign");
        let transition = graph.transition(signed.kind).expect("transition");
        let comma = if first { "" } else { "," };
        first = false;
        s.push_str(&format!(
            "      {comma}{{\"state\": {}, \"leaf\": {}, \"kind\": {}, \"tapleafHash\": {}, \"sighash\": {}, \"signature\": {}, \"witnessItems\": [{}, {}, {}], \"witnessWeightWu\": {}, \"unsignedWeightWu\": {}, \"unsignedVsize\": {}, \"signedRawHex\": {}, \"txid\": {}, \"signedWeightWu\": {}, \"signedVsize\": {}}}\n",
            q(state_name),
            q(leaf_role.as_str()),
            q(signed.kind.as_str()),
            q(&hex(&signed.tapleaf_hash)),
            q(&hex(&signed.sighash)),
            q(&hex(&signed.signature)),
            q(&hex(&signed.witness_items[0])),
            q(&hex(&signed.witness_items[1])),
            q(&hex(&signed.witness_items[2])),
            signed.witness_weight_wu,
            transition.weight_wu,
            transition.vsize,
            q(&signed.signed_consensus_hex),
            q(&signed.txid.to_string()),
            signed.signed_weight_wu,
            signed.signed_vsize,
        ));
    }
    s.push_str("    ]\n");
    s.push_str("  }\n");
    s
}

// ---------------------------------------------------------------------------
// Section 3: seed match.
// ---------------------------------------------------------------------------

fn seed_match_request(keys: &SeedKeyMaterial) -> TwoStageGraphRequest {
    TwoStageGraphRequest {
        network: Network::Regtest,
        protected_outpoint: outpoint(0xcc, 1),
        protected_amount_sat: 500_000,
        spending_script_pubkey: keys
            .derive(0, KeyRole::Spending, 0)
            .expect("spending dest")
            .p2tr_script_pubkey,
        safety_script_pubkey: p2wpkh(0x11),
        withdrawal_key: keys
            .derive(0, KeyRole::Withdrawal, 0)
            .expect("withdrawal")
            .x_only_public_key,
        phone_cancel_key: keys
            .derive(0, KeyRole::PhoneCancel, 0)
            .expect("phone")
            .x_only_public_key,
        guardian_cancel_key: xonly(9),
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

fn seed_match_json(keys: &SeedKeyMaterial) -> String {
    let request = seed_match_request(keys);
    let fp = keys.master_fingerprint();
    let h = |v: u32| v | 0x8000_0000;
    let origins = ManifestKeyOrigins {
        withdrawal: KeyOrigin {
            master_fingerprint: fp,
            path: vec![h(86), h(1), h(0), 3, 0],
        },
        phone_cancel: KeyOrigin {
            master_fingerprint: fp,
            path: vec![h(86), h(1), h(0), 4, 0],
        },
        spending_destination: Some(KeyOrigin {
            master_fingerprint: fp,
            path: vec![h(86), h(1), h(0), 2, 0],
        }),
        safety_destination: None,
    };
    let metadata = ManifestMetadata {
        created_at_unix_ms: 1_730_000_000_000,
        birthday_height: 0,
        label: Some("signing golden seed-match vault".to_string()),
    };
    let manifest =
        manifest_from_request(&request, origins.clone(), metadata).expect("manifest builds");
    let verified = verify_manifest(&manifest).expect("manifest verifies");
    let report = manifest_seed_match(&verified, keys).expect("seed match");

    let mut s = String::new();
    s.push_str("  \"seedMatch\": {\n");
    s.push_str(&format!("    \"request\": {},\n", request_json(&request)));
    s.push_str(&format!(
        "    \"origins\": {{\"withdrawal\": {{\"masterFingerprint\": {}, \"path\": {}}}, \"phoneCancel\": {{\"masterFingerprint\": {}, \"path\": {}}}, \"spendingDestination\": {{\"masterFingerprint\": {}, \"path\": {}}}, \"safetyDestination\": null}},\n",
        q(&hex(&fp)),
        render_u32_vec(&origins.withdrawal.path),
        q(&hex(&fp)),
        render_u32_vec(&origins.phone_cancel.path),
        q(&hex(&fp)),
        render_u32_vec(&origins.spending_destination.as_ref().unwrap().path),
    ));
    s.push_str(&format!(
        "    \"metadata\": {{\"createdAtUnixMs\": {}, \"birthdayHeight\": 0, \"label\": {}}},\n",
        1_730_000_000_000u64,
        q("signing golden seed-match vault")
    ));
    s.push_str(&format!(
        "    \"policyId\": {},\n",
        q(&hex(&manifest.policy_id()))
    ));
    s.push_str(&format!(
        "    \"vaultId\": {},\n",
        q(&hex(&manifest.vault_id()))
    ));
    s.push_str(&format!(
        "    \"manifestHash\": {},\n",
        q(&hex(&manifest.manifest_hash()))
    ));
    s.push_str("    \"report\": {\n");
    s.push_str(&format!(
        "      \"masterFingerprint\": {},\n",
        q(&hex(&report.master_fingerprint))
    ));
    s.push_str(&format!(
        "      \"withdrawal\": {{\"path\": {}, \"xOnlyPublicKey\": {}}},\n",
        render_u32_vec(&report.withdrawal.path),
        render_xonly(&report.withdrawal.x_only_public_key)
    ));
    s.push_str(&format!(
        "      \"phoneCancel\": {{\"path\": {}, \"xOnlyPublicKey\": {}}},\n",
        render_u32_vec(&report.phone_cancel.path),
        render_xonly(&report.phone_cancel.x_only_public_key)
    ));
    s.push_str(&format!(
        "      \"spendingDestination\": {},\n",
        render_slot_outcome(&report.spending_destination)
    ));
    s.push_str(&format!(
        "      \"safetyDestination\": {},\n",
        render_slot_outcome(&report.safety_destination)
    ));
    s.push_str(&format!(
        "      \"guardianKeyIsForeign\": {}\n",
        report.guardian_key_is_foreign
    ));
    s.push_str("    }\n");
    s.push_str("  }\n");
    s
}

// ---------------------------------------------------------------------------
// Section 4: P2A child.
// ---------------------------------------------------------------------------

fn p2a_child_json(keys: &SeedKeyMaterial) -> String {
    use bitcoin::absolute::LockTime;
    use bitcoin::blockdata::transaction::Version;
    use bitcoin::{Sequence, TxIn, TxOut};
    use vault_core::fees::{
        p2a_script_pubkey, RBF_NO_LOCKTIME_SEQUENCE, STANDARD_P2A_VALUE_SAT, TRUC_VERSION,
    };

    // A fixed version-3 parent with one input and a standard P2A anchor at
    // vout 1.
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
                value: bitcoin::Amount::from_sat(199_520),
                script_pubkey: p2wpkh(0x22),
            },
            TxOut {
                value: bitcoin::Amount::from_sat(STANDARD_P2A_VALUE_SAT),
                script_pubkey: p2a_script_pubkey(),
            },
        ],
    };

    let fee_key = keys.derive(0, KeyRole::FeeSource, 0).expect("fee source");
    let fee_source = ConfirmedP2trFeeSource {
        outpoint: outpoint(0xdd, 1),
        value_sat: 10_000,
        script_pubkey: fee_key.p2tr_script_pubkey.clone(),
        confirmations: 3,
    };
    let change_script = p2wpkh(0x33);

    let plan_req = P2aChildPlanRequest {
        parent: parent.clone(),
        parent_input_value_sat: 200_000,
        fee_sources: vec![fee_source.clone()],
        change_script_pubkey: change_script.clone(),
        target_sat_per_vbyte: 2,
        minimum_package_sat_per_vbyte: 1,
        minimum_change_sat: 0,
    };
    let plan = plan_p2a_child(plan_req).expect("plan builds");

    let fee_signer = keys.signer_for_path(&fee_key.path).expect("fee signer");
    let fee_prevout = bitcoin::TxOut {
        value: bitcoin::Amount::from_sat(fee_source.value_sat),
        script_pubkey: fee_source.script_pubkey.clone(),
    };
    let signed =
        sign_p2a_child(&plan, &parent, &[fee_prevout], &[&fee_signer]).expect("child signs");

    let mut s = String::new();
    s.push_str("  \"p2aChild\": {\n");
    s.push_str(&format!(
        "    \"parentHex\": {},\n",
        q(&hex(&bitcoin::consensus::serialize(&parent)))
    ));
    s.push_str("    \"parentInputValueSat\": 200000,\n");
    s.push_str(&format!(
        "    \"feeSource\": {{\"path\": {}, \"pathElements\": {}, \"xOnlyPublicKey\": {}, \"scriptPubKey\": {}, \"valueSat\": 10000, \"confirmations\": 3}},\n",
        q(&render_path(&fee_key.path)),
        render_u32_vec(&fee_key.path),
        render_xonly(&fee_key.x_only_public_key),
        q(&hex(fee_key.p2tr_script_pubkey.as_bytes())),
    ));
    s.push_str(&format!(
        "    \"changeScriptPubKey\": {},\n",
        q(&hex(change_script.as_bytes()))
    ));
    s.push_str("    \"targetSatPerVbyte\": 2,\n");
    s.push_str("    \"minimumPackageSatPerVbyte\": 1,\n");
    s.push_str("    \"minimumChangeSat\": 0,\n");
    s.push_str("    \"plan\": {\n");
    let sel: Vec<String> = plan
        .selected_fee_sources
        .iter()
        .map(|op| format!("\"{}:{}\"", op.txid, op.vout))
        .collect();
    s.push_str(&format!(
        "      \"selectedFeeSources\": [{}],\n",
        sel.join(", ")
    ));
    s.push_str(&format!(
        "      \"parentFeeSat\": {},\n",
        plan.parent_fee_sat
    ));
    s.push_str(&format!("      \"childFeeSat\": {},\n", plan.child_fee_sat));
    s.push_str(&format!("      \"changeSat\": {},\n", plan.change_sat));
    s.push_str(&format!(
        "      \"expectedSignedChildWeightWu\": {},\n",
        plan.expected_signed_child_weight_wu
    ));
    s.push_str(&format!(
        "      \"expectedSignedChildVsize\": {},\n",
        plan.expected_signed_child_vsize
    ));
    s.push_str(&format!(
        "      \"packageVsize\": {},\n",
        plan.package_vsize
    ));
    s.push_str(&format!(
        "      \"effectiveTargetSatPerVbyte\": {}\n",
        plan.effective_target_sat_per_vbyte
    ));
    s.push_str("    },\n");
    s.push_str(&format!(
        "    \"signedChildHex\": {},\n",
        q(&signed.signed_consensus_hex)
    ));
    s.push_str(&format!(
        "    \"signature\": {},\n",
        q(&hex(&signed.signatures[0]))
    ));
    s.push_str(&format!("    \"txid\": {},\n", q(&signed.txid.to_string())));
    s.push_str(&format!(
        "    \"signedWeightWu\": {},\n",
        signed.signed_weight_wu
    ));
    s.push_str(&format!("    \"signedVsize\": {}\n", signed.signed_vsize));
    s.push_str("  }\n");
    s
}

fn main() {
    let keys = SeedKeyMaterial::from_mnemonic(TEST_MNEMONIC, TEST_PASSPHRASE)
        .expect("frozen test mnemonic derives");
    let _ = entropy_to_mnemonic; // keep the re-export exercised in the fixture path

    let mut s = String::new();
    s.push_str("{\n");
    s.push_str("  \"schema\": \"ctv-vault-two-stage-signing\",\n");
    s.push_str("  \"version\": 1,\n");
    s.push_str(&derivation_json(&keys));
    s.push_str(",\n");
    s.push_str(&signing_json());
    s.push_str(",\n");
    s.push_str(&seed_match_json(&keys));
    s.push_str(",\n");
    s.push_str(&p2a_child_json(&keys));
    s.push_str("}\n");
    print!("{s}");
}
