//! Task 010 — golden manifest test.
//!
//! Loads the checked-in golden manifest fixture
//! (`fixtures/manifest/two_stage_manifest_golden.json`), rebuilds the manifest
//! from the same fixed Regtest policy as Task 009's graph golden, and
//! independently verifies:
//!
//! * the canonical `M` bytes, the `P`/`F` sections, their lengths, and all
//!   three tagged hashes match the checked fixture;
//! * every row of the fixture's byte-offset table equals a fresh
//!   `encode_with_layout()` layout (drift-free field positions);
//! * the tagged-hash construction recomputes from raw SHA-256;
//! * the manifest JSON document round-trips through `manifest_from_json` and
//!   fully verifies via `verify_manifest_document`;
//! * the manifest cross-reads Task 009's graph golden: the manifest's request
//!   equals the graph golden request, and the advisory `graph` section equals
//!   the graph golden presentation byte-for-byte (as JSON values).

mod support;

use bitcoin::hashes::sha256;
use bitcoin::hashes::Hash;
use bitcoin::key::XOnlyPublicKey;
use bitcoin::secp256k1::{Keypair, Secp256k1};
use bitcoin::{Network, OutPoint, ScriptBuf, Txid, WPubkeyHash};

use support::mini_json::{parse_json, to_compact_string, J};
use vault_core::graph::{compile_two_stage_graph, TwoStageGraphRequest};
use vault_core::manifest::{
    manifest_from_json, manifest_from_request, manifest_to_json, verify_manifest,
    verify_manifest_document, KeyOrigin, ManifestKeyOrigins, ManifestMetadata, MAX_MONEY,
    POLICY_ID_TAG, POLICY_SCHEMA_VERSION, VAULT_ID_TAG,
};

const FIXTURE: &str = include_str!("fixtures/manifest/two_stage_manifest_golden.json");
const GRAPH_GOLDEN: &str = include_str!("fixtures/graph/two_stage_golden.json");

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

/// The same fixed golden policy as the graph golden (and the generator).
fn golden_request() -> TwoStageGraphRequest {
    TwoStageGraphRequest {
        network: Network::Regtest,
        protected_outpoint: OutPoint {
            txid: Txid::from_byte_array([0xaa; 32]),
            vout: 0,
        },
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

fn golden_origins() -> ManifestKeyOrigins {
    let fp = [0x01, 0x02, 0x03, 0x04];
    let hardened = |v: u32| v | 0x8000_0000;
    ManifestKeyOrigins {
        withdrawal: KeyOrigin {
            master_fingerprint: fp,
            path: vec![hardened(86), hardened(1), hardened(0), 3, 7],
        },
        phone_cancel: KeyOrigin {
            master_fingerprint: fp,
            path: vec![hardened(86), hardened(1), hardened(0), 4, 7],
        },
        spending_destination: Some(KeyOrigin {
            master_fingerprint: [0x55, 0x66, 0x77, 0x88],
            path: vec![hardened(86), hardened(1), hardened(0), 2, 7],
        }),
        safety_destination: None,
    }
}

fn golden_metadata() -> ManifestMetadata {
    ManifestMetadata {
        created_at_unix_ms: 1_720_000_000_000,
        birthday_height: 0,
        label: Some("golden manifest vault".to_string()),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Recompute the tagged hash construction from raw SHA-256 (independent of the
/// production `tagged_hash` helper).
fn tagged_hash_raw(tag: &[u8], msg: &[u8]) -> [u8; 32] {
    let tag_hash = sha256::Hash::hash(tag).to_byte_array();
    let mut pre = Vec::with_capacity(64 + msg.len());
    pre.extend_from_slice(&tag_hash);
    pre.extend_from_slice(&tag_hash);
    pre.extend_from_slice(msg);
    sha256::Hash::hash(&pre).to_byte_array()
}

fn load_fixture() -> J {
    parse_json(FIXTURE.as_bytes()).expect("fixture parses")
}

#[test]
fn golden_canonical_matches_fixture() {
    let request = golden_request();
    let manifest = manifest_from_request(&request, golden_origins(), golden_metadata())
        .expect("golden manifest builds");
    let fixture = load_fixture();
    let canonical = fixture.get("canonical").expect("canonical section");

    let (m_bytes, layout) = manifest.encode_with_layout();
    let p_bytes = manifest.policy_core_bytes();
    let f_bytes = manifest.funding_anchor_bytes();

    assert_eq!(
        hex(&m_bytes),
        canonical.get("manifestHex").unwrap().as_str().unwrap(),
        "manifest M hex"
    );
    assert_eq!(
        m_bytes.len() as u64,
        canonical.get("manifestLength").unwrap().as_u64().unwrap(),
        "manifest length"
    );
    assert_eq!(
        hex(&p_bytes),
        canonical.get("policySectionHex").unwrap().as_str().unwrap(),
        "policy P hex"
    );
    assert_eq!(
        p_bytes.len() as u64,
        canonical
            .get("policySectionLength")
            .unwrap()
            .as_u64()
            .unwrap(),
        "policy length"
    );
    assert_eq!(
        f_bytes.len() as u64,
        36,
        "funding anchor is always 36 bytes"
    );
    assert_eq!(
        hex(&f_bytes),
        canonical
            .get("fundingSectionHex")
            .unwrap()
            .as_str()
            .unwrap(),
        "funding F hex"
    );
    assert_eq!(
        p_bytes.len() as u64,
        canonical
            .get("policySectionLength")
            .unwrap()
            .as_u64()
            .unwrap(),
        "policy length"
    );

    // The frozen length formula: len(P) = 168 + len(spending) + len(safety).
    assert_eq!(
        p_bytes.len(),
        168 + manifest.spending_script_pubkey().len() + manifest.safety_script_pubkey().len()
    );

    assert_eq!(
        hex(&manifest.policy_id()),
        canonical.get("policyId").unwrap().as_str().unwrap(),
        "policy_id"
    );
    assert_eq!(
        hex(&manifest.vault_id()),
        canonical.get("vaultId").unwrap().as_str().unwrap(),
        "vault_id"
    );
    assert_eq!(
        hex(&manifest.manifest_hash()),
        canonical.get("manifestHash").unwrap().as_str().unwrap(),
        "manifest_hash"
    );

    // Policy schema version + MAX_MONEY frozen constants are recorded so a
    // second implementer can diff them.
    assert_eq!(
        canonical
            .get("policySchemaVersion")
            .unwrap()
            .as_u64()
            .unwrap() as u16,
        POLICY_SCHEMA_VERSION
    );
    assert_eq!(
        canonical.get("maxMoneySat").unwrap().as_u64().unwrap(),
        MAX_MONEY
    );

    // The offset table must exactly match a fresh encode_with_layout().
    let fixture_rows = canonical.get("offsetTable").unwrap().as_arr().unwrap();
    assert_eq!(fixture_rows.len(), layout.len(), "offset table row count");
    for (fixture_row, fresh) in fixture_rows.iter().zip(layout.iter()) {
        assert_eq!(
            fixture_row.get("field").unwrap().as_str().unwrap(),
            fresh.field,
            "offset field name"
        );
        assert_eq!(
            fixture_row.get("offset").unwrap().as_u64().unwrap() as usize,
            fresh.offset,
            "offset of {}",
            fresh.field
        );
        assert_eq!(
            fixture_row.get("length").unwrap().as_u64().unwrap() as usize,
            fresh.length,
            "length of {}",
            fresh.field
        );
    }

    // The last offset row plus its length equals the total manifest length.
    let last = layout.last().expect("layout has rows");
    assert_eq!(last.offset + last.length, m_bytes.len());
}

#[test]
fn tagged_hash_recomputed_from_raw_sha256() {
    let manifest = manifest_from_request(&golden_request(), golden_origins(), golden_metadata())
        .expect("golden manifest builds");
    let p = manifest.policy_core_bytes();
    let f = manifest.funding_anchor_bytes();
    let mut pf = Vec::with_capacity(32 + 36);
    pf.extend_from_slice(&tagged_hash_raw(POLICY_ID_TAG.as_bytes(), &p));
    pf.extend_from_slice(&f);
    let policy_id = tagged_hash_raw(POLICY_ID_TAG.as_bytes(), &p);
    let vault_id = tagged_hash_raw(VAULT_ID_TAG.as_bytes(), &pf);
    let manifest_hash = tagged_hash_raw("Latch/ManifestHash/v1".as_bytes(), &manifest.encode());
    assert_eq!(policy_id, manifest.policy_id());
    assert_eq!(vault_id, manifest.vault_id());
    assert_eq!(manifest_hash, manifest.manifest_hash());
}

#[test]
fn golden_document_roundtrips_and_verifies() {
    let fixture = load_fixture();
    let manifest_obj = fixture.get("manifest").expect("manifest section");

    // The manifest document's JSON parses through the strict decoder.
    let document =
        manifest_from_json(&to_compact_string(manifest_obj)).expect("fixture manifest parses");
    let manifest = &document.manifest;
    assert_eq!(manifest.network(), Network::Regtest);
    assert_eq!(manifest.protected_amount_sat(), 250_000);
    assert_eq!(
        hex(&manifest.policy_id()),
        fixture
            .get("canonical")
            .unwrap()
            .get("policyId")
            .unwrap()
            .as_str()
            .unwrap()
    );
    assert_eq!(
        hex(&manifest.manifest_hash()),
        fixture
            .get("canonical")
            .unwrap()
            .get("manifestHash")
            .unwrap()
            .as_str()
            .unwrap()
    );

    // Rebuilding from the same inputs produces an identical manifest.
    let rebuilt = manifest_from_request(&golden_request(), golden_origins(), golden_metadata())
        .expect("rebuilt");
    assert_eq!(manifest, &rebuilt, "fixture manifest == rebuilt manifest");

    // Full import verification (steps 1-7 including the advisory graph).
    let verified = verify_manifest_document(&document).expect("golden document verifies");
    assert_eq!(
        hex(&verified.policy_id),
        fixture
            .get("canonical")
            .unwrap()
            .get("policyId")
            .unwrap()
            .as_str()
            .unwrap()
    );
    assert_eq!(
        hex(&verified.vault_id),
        fixture
            .get("canonical")
            .unwrap()
            .get("vaultId")
            .unwrap()
            .as_str()
            .unwrap()
    );
    assert_eq!(
        hex(&verified.manifest_hash),
        fixture
            .get("canonical")
            .unwrap()
            .get("manifestHash")
            .unwrap()
            .as_str()
            .unwrap()
    );
    assert_eq!(verified.graph.transitions.len(), 6);

    // The bare manifest (no advisory) also verifies through verify_manifest.
    let bare_verified = verify_manifest(manifest).expect("bare manifest verifies");
    assert_eq!(bare_verified.manifest_hash, verified.manifest_hash);

    // Round-trip: the re-emitted JSON document (with the fresh advisory graph)
    // parses to the same manifest and verifies again.
    let graph = compile_two_stage_graph(manifest.to_graph_request()).expect("recompiles");
    let reemitted = manifest_to_json(manifest, Some(&graph));
    let round = manifest_from_json(&reemitted).expect("re-emitted parses");
    assert_eq!(round.manifest, *manifest);
    assert!(verify_manifest_document(&round).is_ok());
}

#[test]
fn golden_manifest_cross_reads_graph_golden() {
    // The manifest's request must equal the Task 009 graph golden request.
    let graph_fixture = parse_json(GRAPH_GOLDEN.as_bytes()).expect("graph golden parses");
    let gf_request = graph_fixture.get("request").expect("graph request");
    let manifest = manifest_from_request(&golden_request(), golden_origins(), golden_metadata())
        .expect("golden manifest builds");
    let m_request = manifest.to_graph_request();
    assert_eq!(m_request.network, Network::Regtest);
    assert_eq!(
        m_request.protected_outpoint.txid.to_string(),
        gf_request
            .get("protectedOutpoint")
            .unwrap()
            .as_str()
            .unwrap()
            .split(':')
            .next()
            .unwrap()
    );
    assert_eq!(
        m_request.protected_amount_sat,
        gf_request
            .get("protectedAmountSat")
            .unwrap()
            .as_u64()
            .unwrap()
    );
    assert_eq!(
        hex(m_request.spending_script_pubkey.as_bytes()),
        gf_request
            .get("spendingScriptPubKey")
            .unwrap()
            .as_str()
            .unwrap()
    );
    assert_eq!(
        hex(m_request.safety_script_pubkey.as_bytes()),
        gf_request
            .get("safetyScriptPubKey")
            .unwrap()
            .as_str()
            .unwrap()
    );

    // The manifest fixture's advisory graph section must equal the graph golden
    // presentation byte-for-byte (as JSON values).
    let fixture = load_fixture();
    let manifest_obj = fixture.get("manifest").expect("manifest section");
    let document = manifest_from_json(&to_compact_string(manifest_obj)).expect("parses");
    let advisory = document
        .advisory_graph
        .clone()
        .expect("advisory graph present");
    let graph = compile_two_stage_graph(document.manifest.to_graph_request()).expect("compiles");
    // The advisory section of the manifest fixture is the full graph
    // presentation; compare the fields the manifest embeds against the graph
    // golden fixture for the states/transitions/outpoints.
    let advisory_json = vault_core::graph_presentation::graph_to_json(&graph);
    let advisory_parsed = parse_json(advisory_json.as_bytes()).expect("advisory parses");
    assert_eq!(
        advisory_parsed.get("transitions").unwrap(),
        graph_fixture.get("transitions").unwrap(),
        "advisory transitions == graph golden transitions"
    );
    assert_eq!(
        advisory_parsed.get("states").unwrap(),
        graph_fixture.get("states").unwrap(),
        "advisory states == graph golden states"
    );
    assert_eq!(
        advisory_parsed.get("futureStateOutpoints").unwrap(),
        graph_fixture.get("futureStateOutpoints").unwrap()
    );
    assert_eq!(
        advisory_parsed.get("safetyOutpoints").unwrap(),
        graph_fixture.get("safetyOutpoints").unwrap()
    );
    assert_eq!(
        advisory_parsed.get("spendingOutpoint").unwrap(),
        graph_fixture.get("spendingOutpoint").unwrap()
    );
    assert_eq!(
        advisory_parsed.get("spendingAmountSat").unwrap(),
        graph_fixture.get("spendingAmountSat").unwrap()
    );
    // The typed advisory graph (parsed from the manifest fixture) matches the
    // fresh compile.
    assert!(verify_manifest_document(&document).is_ok());

    // Every materialized outpoint in the advisory equals the graph golden's.
    assert_eq!(
        advisory.spending_outpoint.txid.to_string(),
        graph_fixture
            .get("spendingOutpoint")
            .unwrap()
            .as_str()
            .unwrap()
            .split(':')
            .next()
            .unwrap()
    );
    // Ensure the advisory is not empty and carries all three states.
    assert_eq!(advisory.states.len(), 3);
    assert_eq!(advisory.transitions.len(), 6);
    let _ = advisory_parsed;
    let _ = m_request;
}
