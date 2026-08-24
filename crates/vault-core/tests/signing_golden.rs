//! Task 011 — golden signing test.
//!
//! Loads the checked-in signing golden fixture
//! (`fixtures/signing/two_stage_signing_golden.json`), recomputes **every**
//! value through the public `vault_core` APIs, and compares byte-for-byte:
//!
//! * `derivation` — the frozen test mnemonic's seed, master fingerprint, and
//!   the derived-key table (account 0, roles 0–5, indices 0 and 7);
//! * `signing` — all nine `(state, leaf)` cases over the Task 009 golden graph
//!   signed with `RawKeySigner`, each recording tapleaf hash, sighash,
//!   signature, the three witness items, witness weight, signed raw hex, txid,
//!   signed weight, and signed vsize;
//! * `seedMatch` — a seed-derived policy whose manifest identifiers are
//!   reproduced by `verify_manifest` and whose full `SeedMatchReport` is
//!   reproduced by `manifest_seed_match`;
//! * `p2aChild` — the fixed parent's `P2aChildPlan` figures and the signed
//!   child (hex, signature, txid, weight, vsize).
//!
//! Plus the required cross-fixture assertions: every txid in section 2 equals
//! the corresponding `transitions[kind].txid` in
//! `fixtures/graph/two_stage_golden.json`, and section 3's three identifiers
//! are reproduced by `verify_manifest` on a manifest built from the stated
//! policy.
//!
//! The fixture is regenerated with:
//! ```text
//! just regenerate-signing-golden
//! ```
//! which runs `crates/vault-core/examples/signing-golden`.

mod support;

use std::str::FromStr;

use bitcoin::hashes::Hash;
use bitcoin::key::XOnlyPublicKey;
use bitcoin::{Network, OutPoint, ScriptBuf, Txid, WPubkeyHash};

use support::mini_json::{parse_json, J};
use vault_core::graph::{
    compile_two_stage_graph, AuthorityId, LeafRole, StageId, StateId, TransitionKind,
    TwoStageGraphRequest,
};
use vault_core::keys::{
    manifest_seed_match, mnemonic_to_seed, KeyRole, SeedKeyMaterial, SlotOutcome,
};
use vault_core::manifest::{
    manifest_from_request, verify_manifest, KeyOrigin, ManifestKeyOrigins, ManifestMetadata,
};
use vault_core::package::{plan_p2a_child, ConfirmedP2trFeeSource, P2aChildPlanRequest};
use vault_core::signing::{sign_p2a_child, sign_transition, RawKeySigner};

const FIXTURE: &str = "tests/fixtures/signing/two_stage_signing_golden.json";
const GRAPH_FIXTURE: &str = "tests/fixtures/graph/two_stage_golden.json";

fn fixture_root() -> J {
    let text = std::fs::read_to_string(FIXTURE).expect("signing fixture exists");
    parse_json(text.as_bytes()).expect("fixture parses")
}

fn graph_fixture_root() -> J {
    let text = std::fs::read_to_string(GRAPH_FIXTURE).expect("graph fixture exists");
    parse_json(text.as_bytes()).expect("graph fixture parses")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn p2wpkh(byte: u8) -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([byte; 20]))
}

/// The frozen test mnemonic + passphrase (from the fixture).
fn test_mnemonic() -> (&'static str, &'static str) {
    (
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "",
    )
}

/// Parse the fixture's `request` object into a typed graph request.
fn parse_request(obj: &J) -> TwoStageGraphRequest {
    let u = |k: &str| obj.get(k).and_then(|v| v.as_u64()).expect("u64 field");
    let s = |k: &str| {
        obj.get(k)
            .and_then(|v| v.as_str())
            .expect("str field")
            .to_string()
    };
    let parse_op = |op: &str| {
        let (txid, vout) = op.split_once(':').expect("outpoint");
        OutPoint {
            txid: Txid::from_str(txid).expect("txid"),
            vout: vout.parse().expect("vout"),
        }
    };
    let xk = |k: &str| XOnlyPublicKey::from_slice(&hex_decode(&s(k))).expect("x-only key");
    let spk = |k: &str| ScriptBuf::from_bytes(hex_decode(&s(k)));
    TwoStageGraphRequest {
        network: if s("network") == "regtest" {
            Network::Regtest
        } else {
            Network::Signet
        },
        protected_outpoint: parse_op(&s("protectedOutpoint")),
        protected_amount_sat: u("protectedAmountSat"),
        spending_script_pubkey: spk("spendingScriptPubKey"),
        safety_script_pubkey: spk("safetyScriptPubKey"),
        withdrawal_key: xk("withdrawalKey"),
        phone_cancel_key: xk("phoneCancelKey"),
        guardian_cancel_key: xk("guardianCancelKey"),
        cooling1_delay_blocks: u("cooling1DelayBlocks") as u16,
        cooling2_delay_blocks: u("cooling2DelayBlocks") as u16,
        begin_fallback_fee_sat: u("beginFallbackFeeSat"),
        cooling1_advance_fallback_fee_sat: u("cooling1AdvanceFallbackFeeSat"),
        cooling2_advance_fallback_fee_sat: u("cooling2AdvanceFallbackFeeSat"),
        protected_panic_fallback_fee_sat: u("protectedPanicFallbackFeeSat"),
        cooling1_panic_fallback_fee_sat: u("cooling1PanicFallbackFeeSat"),
        cooling2_panic_fallback_fee_sat: u("cooling2PanicFallbackFeeSat"),
    }
}

fn secret_bytes(secret: u8) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[31] = secret;
    b
}

fn leaf_role(state: &str, leaf: &str) -> LeafRole {
    match (state, leaf) {
        ("protected", "begin") => LeafRole::Begin,
        ("cooling1", "advance-cooling1") => LeafRole::Advance {
            stage: StageId::Cooling1,
        },
        ("cooling2", "advance-cooling2") => LeafRole::Advance {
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

/// Section 1: the frozen test mnemonic's seed, fingerprint, and derivation
/// table are reproduced exactly.
#[test]
fn derivation_section_reproduces_exactly() {
    let root = fixture_root();
    let tm = root.get("testMnemonic").expect("testMnemonic");
    assert!(matches!(tm.get("testNetworkOnly"), Some(J::Bool(true))));
    let (mnemonic, passphrase) = test_mnemonic();
    assert_eq!(tm.get("mnemonic").unwrap().as_str().unwrap(), mnemonic);
    assert_eq!(tm.get("passphrase").unwrap().as_str().unwrap(), passphrase);

    let keys = SeedKeyMaterial::from_mnemonic(mnemonic, passphrase).expect("seed material");
    let seed = mnemonic_to_seed(mnemonic, passphrase).expect("seed");
    assert_eq!(hex(&seed), tm.get("seed").unwrap().as_str().unwrap());
    assert_eq!(
        hex(&keys.master_fingerprint()),
        tm.get("masterFingerprint").unwrap().as_str().unwrap()
    );

    // The derivation table: account 0, roles 0-5, indices 0 and 7.
    let derivation = root.get("derivation").expect("derivation");
    let keys_arr = derivation.get("keys").unwrap().as_arr().unwrap();
    assert_eq!(keys_arr.len(), 12, "6 roles x 2 indices");
    let mut count = 0;
    for role in [
        KeyRole::IngressExternal,
        KeyRole::IngressChange,
        KeyRole::Spending,
        KeyRole::Withdrawal,
        KeyRole::PhoneCancel,
        KeyRole::FeeSource,
    ] {
        for index in [0u32, 7] {
            let entry = &keys_arr[count];
            count += 1;
            assert_eq!(
                entry.get("role").unwrap().as_u64().unwrap(),
                role.number() as u64
            );
            assert_eq!(entry.get("index").unwrap().as_u64().unwrap(), index as u64);
            let dk = keys.derive(0, role, index).expect("derive");
            assert_eq!(
                entry.get("pathElements").unwrap().as_u64_array(),
                Some(dk.path.clone()),
                "path for role {} index {}",
                role.number(),
                index
            );
            assert_eq!(
                entry.get("xOnlyPublicKey").unwrap().as_str().unwrap(),
                hex(&dk.x_only_public_key.serialize())
            );
            assert_eq!(
                entry.get("p2trScriptPubKey").unwrap().as_str().unwrap(),
                hex(dk.p2tr_script_pubkey.as_bytes())
            );
            // The recorded address must round-trip to the derived script.
            let addr =
                bitcoin::Address::from_script(&dk.p2tr_script_pubkey, Network::Regtest).unwrap();
            assert_eq!(
                entry.get("address").unwrap().as_str().unwrap(),
                addr.to_string()
            );
        }
    }
}

/// Section 2: all nine signing cases reproduce byte-for-byte, and every txid
/// equals the corresponding Task 009 golden transition txid.
#[test]
fn signing_section_reproduces_and_matches_graph_golden() {
    let root = fixture_root();
    let signing = root.get("signing").expect("signing");
    let request = parse_request(signing.get("request").unwrap());
    let graph = compile_two_stage_graph(request).expect("golden graph compiles");

    let withdrawal = RawKeySigner::from_secret_bytes(&secret_bytes(1)).expect("signer");
    let phone = RawKeySigner::from_secret_bytes(&secret_bytes(2)).expect("signer");
    let guardian = RawKeySigner::from_secret_bytes(&secret_bytes(3)).expect("signer");

    // The frozen table of the nine (state, leaf) cases.
    let cases = [
        ("protected", "begin", TransitionKind::Begin),
        ("protected", "cancel-phone", TransitionKind::PanicProtected),
        (
            "protected",
            "cancel-guardian",
            TransitionKind::PanicProtected,
        ),
        (
            "cooling1",
            "advance-cooling1",
            TransitionKind::AdvanceCooling1,
        ),
        ("cooling1", "cancel-phone", TransitionKind::PanicCooling1),
        ("cooling1", "cancel-guardian", TransitionKind::PanicCooling1),
        (
            "cooling2",
            "advance-cooling2",
            TransitionKind::AdvanceCooling2,
        ),
        ("cooling2", "cancel-phone", TransitionKind::PanicCooling2),
        ("cooling2", "cancel-guardian", TransitionKind::PanicCooling2),
    ];

    // The Task 009 golden graph fixture's transition txids by kind.
    let gfx = graph_fixture_root();
    let gtxs = gfx.get("transitions").unwrap().as_arr().unwrap();
    let kind_txid: Vec<(&str, String)> = gtxs
        .iter()
        .map(|t| {
            (
                t.get("kind").unwrap().as_str().unwrap(),
                t.get("txid").unwrap().as_str().unwrap().to_string(),
            )
        })
        .collect();

    let fixture_cases = signing.get("cases").unwrap().as_arr().unwrap();
    assert_eq!(fixture_cases.len(), 9);

    for (i, &(state_name, leaf_name, kind)) in cases.iter().enumerate() {
        let signer: &dyn vault_core::signing::TaprootSigner = match leaf_name {
            "begin" | "advance-cooling1" | "advance-cooling2" => &withdrawal,
            "cancel-phone" => &phone,
            "cancel-guardian" => &guardian,
            _ => unreachable!(),
        };
        let signed = sign_transition(
            &graph,
            graph_state(&graph, state_name),
            &leaf_role(state_name, leaf_name),
            signer,
        )
        .expect("sign");

        let f = &fixture_cases[i];
        assert_eq!(f.get("state").unwrap().as_str().unwrap(), state_name);
        assert_eq!(f.get("leaf").unwrap().as_str().unwrap(), leaf_name);
        assert_eq!(f.get("kind").unwrap().as_str().unwrap(), kind.as_str());
        assert_eq!(
            hex(&signed.tapleaf_hash),
            f.get("tapleafHash").unwrap().as_str().unwrap()
        );
        assert_eq!(
            hex(&signed.sighash),
            f.get("sighash").unwrap().as_str().unwrap()
        );
        assert_eq!(
            hex(&signed.signature),
            f.get("signature").unwrap().as_str().unwrap()
        );
        let wi = f.get("witnessItems").unwrap().as_arr().unwrap();
        assert_eq!(signed.witness_items.len(), 3);
        for (j, item) in signed.witness_items.iter().enumerate() {
            assert_eq!(hex(item), wi[j].as_str().unwrap(), "witness item {j}");
        }
        assert_eq!(
            signed.witness_weight_wu,
            f.get("witnessWeightWu").unwrap().as_u64().unwrap()
        );
        assert_eq!(
            signed.signed_consensus_hex,
            f.get("signedRawHex").unwrap().as_str().unwrap()
        );
        assert_eq!(
            signed.txid.to_string(),
            f.get("txid").unwrap().as_str().unwrap()
        );
        assert_eq!(
            signed.signed_weight_wu,
            f.get("signedWeightWu").unwrap().as_u64().unwrap()
        );
        assert_eq!(
            signed.signed_vsize,
            f.get("signedVsize").unwrap().as_u64().unwrap()
        );

        // Cross-fixture: the signed txid equals the Task 009 golden transition
        // txid for this kind.
        let expected = kind_txid
            .iter()
            .find(|(k, _)| *k == kind.as_str())
            .map(|(_, t)| t.clone())
            .expect("kind in graph golden");
        assert_eq!(
            signed.txid.to_string(),
            expected,
            "txid for {}",
            kind.as_str()
        );
    }
}

fn graph_state(graph: &vault_core::graph::CompiledTwoStageGraph, name: &str) -> StateId {
    match name {
        "protected" => graph.protected.id,
        "cooling1" => graph.cooling1.id,
        "cooling2" => graph.cooling2.id,
        other => panic!("unknown state {other}"),
    }
}

/// Section 3: the seed-match policy's manifest identifiers are reproduced by
/// `verify_manifest`, and the full `SeedMatchReport` is reproduced by
/// `manifest_seed_match`.
#[test]
fn seed_match_section_reproduces_manifest_and_report() {
    let root = fixture_root();
    let sm = root.get("seedMatch").expect("seedMatch");
    let request = parse_request(sm.get("request").unwrap());

    let (mnemonic, passphrase) = test_mnemonic();
    let keys = SeedKeyMaterial::from_mnemonic(mnemonic, passphrase).expect("seed material");
    let fp = keys.master_fingerprint();

    // Rebuild the origins from the fixture.
    let origins_obj = sm.get("origins").unwrap();
    let origin = |slot: &J| KeyOrigin {
        master_fingerprint: hex_decode(slot.get("masterFingerprint").unwrap().as_str().unwrap())
            .try_into()
            .expect("4-byte fp"),
        path: slot
            .get("path")
            .unwrap()
            .as_u64_array()
            .expect("path array"),
    };
    let origins = ManifestKeyOrigins {
        withdrawal: origin(origins_obj.get("withdrawal").unwrap()),
        phone_cancel: origin(origins_obj.get("phoneCancel").unwrap()),
        spending_destination: Some(origin(origins_obj.get("spendingDestination").unwrap())),
        safety_destination: None,
    };
    let metadata = ManifestMetadata {
        created_at_unix_ms: sm
            .get("metadata")
            .unwrap()
            .get("createdAtUnixMs")
            .unwrap()
            .as_u64()
            .unwrap(),
        birthday_height: sm
            .get("metadata")
            .unwrap()
            .get("birthdayHeight")
            .unwrap()
            .as_u64()
            .unwrap() as u32,
        label: Some(
            sm.get("metadata")
                .unwrap()
                .get("label")
                .unwrap()
                .as_str()
                .unwrap()
                .to_string(),
        ),
    };

    let manifest = manifest_from_request(&request, origins, metadata).expect("manifest builds");
    let verified = verify_manifest(&manifest).expect("manifest verifies");
    assert_eq!(
        hex(&manifest.policy_id()),
        sm.get("policyId").unwrap().as_str().unwrap()
    );
    assert_eq!(
        hex(&manifest.vault_id()),
        sm.get("vaultId").unwrap().as_str().unwrap()
    );
    assert_eq!(
        hex(&manifest.manifest_hash()),
        sm.get("manifestHash").unwrap().as_str().unwrap()
    );
    assert_eq!(verified.policy_id, manifest.policy_id());
    assert_eq!(verified.vault_id, manifest.vault_id());
    assert_eq!(verified.manifest_hash, manifest.manifest_hash());

    let report = manifest_seed_match(&verified, &keys).expect("seed match is Ok");
    let fr = sm.get("report").unwrap();
    assert_eq!(
        hex(&report.master_fingerprint),
        fr.get("masterFingerprint").unwrap().as_str().unwrap()
    );
    assert_eq!(
        hex(&fp),
        fr.get("masterFingerprint").unwrap().as_str().unwrap()
    );
    assert_eq!(
        report.withdrawal.path,
        fr.get("withdrawal")
            .unwrap()
            .get("path")
            .unwrap()
            .as_u64_array()
            .unwrap()
    );
    assert_eq!(
        hex(&report.withdrawal.x_only_public_key.serialize()),
        fr.get("withdrawal")
            .unwrap()
            .get("xOnlyPublicKey")
            .unwrap()
            .as_str()
            .unwrap()
    );
    assert_eq!(
        report.phone_cancel.path,
        fr.get("phoneCancel")
            .unwrap()
            .get("path")
            .unwrap()
            .as_u64_array()
            .unwrap()
    );
    assert_eq!(
        hex(&report.phone_cancel.x_only_public_key.serialize()),
        fr.get("phoneCancel")
            .unwrap()
            .get("xOnlyPublicKey")
            .unwrap()
            .as_str()
            .unwrap()
    );
    // Spending destination is a wallet-matched slot.
    match &report.spending_destination {
        SlotOutcome::Matched(slot) => {
            let m = fr
                .get("spendingDestination")
                .unwrap()
                .get("matched")
                .unwrap();
            assert_eq!(slot.path, m.get("path").unwrap().as_u64_array().unwrap());
            assert_eq!(
                hex(&slot.x_only_public_key.serialize()),
                m.get("xOnlyPublicKey").unwrap().as_str().unwrap()
            );
        }
        other => panic!("expected matched spending destination, got {other:?}"),
    }
    assert!(matches!(
        report.safety_destination,
        SlotOutcome::NotRecorded
    ));
    assert!(report.guardian_key_is_foreign);
    assert_eq!(
        report.guardian_key_is_foreign,
        matches!(fr.get("guardianKeyIsForeign"), Some(J::Bool(true)))
    );
}

/// Section 4: the fixed parent's P2A child plan and signed child reproduce
/// exactly (plan figures, signature, txid, weight, vsize).
#[test]
fn p2a_child_section_reproduces_plan_and_signed_child() {
    use bitcoin::{Amount, TxOut};
    use vault_core::fees::{STANDARD_P2A_VALUE_SAT, TRUC_VERSION};

    let root = fixture_root();
    let pc = root.get("p2aChild").expect("p2aChild");
    let parent: bitcoin::Transaction = bitcoin::consensus::deserialize(&hex_decode(
        pc.get("parentHex").unwrap().as_str().unwrap(),
    ))
    .expect("parent decodes");
    assert_eq!(parent.version.0, TRUC_VERSION);
    assert_eq!(parent.output[1].value.to_sat(), STANDARD_P2A_VALUE_SAT);

    let (mnemonic, passphrase) = test_mnemonic();
    let keys = SeedKeyMaterial::from_mnemonic(mnemonic, passphrase).expect("seed material");
    let fee_key = keys.derive(0, KeyRole::FeeSource, 0).expect("fee source");
    assert_eq!(
        hex(fee_key.p2tr_script_pubkey.as_bytes()),
        pc.get("feeSource")
            .unwrap()
            .get("scriptPubKey")
            .unwrap()
            .as_str()
            .unwrap()
    );

    let fee_source = ConfirmedP2trFeeSource {
        outpoint: OutPoint {
            txid: Txid::from_byte_array([0xdd; 32]),
            vout: 1,
        },
        value_sat: 10_000,
        script_pubkey: fee_key.p2tr_script_pubkey.clone(),
        confirmations: 3,
    };
    let change_script = p2wpkh(0x33);
    let plan_req = P2aChildPlanRequest {
        parent: parent.clone(),
        parent_input_value_sat: 200_000,
        fee_sources: vec![fee_source.clone()],
        change_script_pubkey: change_script,
        target_sat_per_vbyte: 2,
        minimum_package_sat_per_vbyte: 1,
        minimum_change_sat: 0,
    };
    let plan = plan_p2a_child(plan_req).expect("plan builds");
    let fplan = pc.get("plan").unwrap();
    assert_eq!(
        plan.parent_fee_sat,
        fplan.get("parentFeeSat").unwrap().as_u64().unwrap()
    );
    assert_eq!(
        plan.child_fee_sat,
        fplan.get("childFeeSat").unwrap().as_u64().unwrap()
    );
    assert_eq!(
        plan.change_sat,
        fplan.get("changeSat").unwrap().as_u64().unwrap()
    );
    assert_eq!(
        plan.expected_signed_child_weight_wu,
        fplan
            .get("expectedSignedChildWeightWu")
            .unwrap()
            .as_u64()
            .unwrap()
    );
    assert_eq!(
        plan.expected_signed_child_vsize,
        fplan
            .get("expectedSignedChildVsize")
            .unwrap()
            .as_u64()
            .unwrap()
    );
    assert_eq!(
        plan.package_vsize,
        fplan.get("packageVsize").unwrap().as_u64().unwrap()
    );
    assert_eq!(
        plan.effective_target_sat_per_vbyte,
        fplan
            .get("effectiveTargetSatPerVbyte")
            .unwrap()
            .as_u64()
            .unwrap()
    );

    let fee_signer = keys.signer_for_path(&fee_key.path).expect("fee signer");
    let fee_prevout = TxOut {
        value: Amount::from_sat(fee_source.value_sat),
        script_pubkey: fee_source.script_pubkey.clone(),
    };
    let signed = sign_p2a_child(
        &plan,
        &parent,
        std::slice::from_ref(&fee_prevout),
        &[&fee_signer],
    )
    .expect("child signs");
    assert_eq!(
        signed.signed_consensus_hex,
        pc.get("signedChildHex").unwrap().as_str().unwrap()
    );
    assert_eq!(
        hex(&signed.signatures[0]),
        pc.get("signature").unwrap().as_str().unwrap()
    );
    assert_eq!(
        signed.txid.to_string(),
        pc.get("txid").unwrap().as_str().unwrap()
    );
    assert_eq!(
        signed.signed_weight_wu,
        pc.get("signedWeightWu").unwrap().as_u64().unwrap()
    );
    assert_eq!(
        signed.signed_vsize,
        pc.get("signedVsize").unwrap().as_u64().unwrap()
    );

    // Determinism: signing twice yields the same txid.
    let again = sign_p2a_child(
        &plan,
        &parent,
        std::slice::from_ref(&fee_prevout),
        &[&fee_signer],
    )
    .expect("again");
    assert_eq!(again.txid, signed.txid);
}

// ---------------------------------------------------------------------------
// mini_json helpers.
// ---------------------------------------------------------------------------

impl J {
    /// Parse a JSON array of u32 numbers into a Vec<u32> (path elements).
    fn as_u64_array(&self) -> Option<Vec<u32>> {
        let arr = self.as_arr()?;
        arr.iter().map(|v| v.as_u64().map(|n| n as u32)).collect()
    }
}
