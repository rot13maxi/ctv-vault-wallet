//! Task 010 — golden manifest fixture emitter (test-only example).
//!
//! Builds one fixed, deterministic Regtest vault manifest from the SAME fixed
//! Regtest policy as Task 009's graph golden (`graph-golden.rs`), so the two
//! fixtures cross-read: the manifest's policy core, funding anchor, and advisory
//! `graph` section must agree with the checked-in two-stage graph fixture.
//!
//! It emits a complete, human-inspectable JSON fixture containing:
//!   * the full manifest JSON document (including the advisory graph section);
//!   * the canonical binary encoding `M` as lowercase hex, plus its length;
//!   * the `P` and `F` sections as separate lowercase hex, plus their lengths;
//!   * `policy_id`, `vault_id`, and `manifest_hash`; and
//!   * a byte-offset table giving the start offset and length of every field in
//!     `M`, so a second implementer can diff layout rather than guess at it.
//!
//! `crates/vault-core/tests/manifest_golden.rs` reads this fixture and
//! independently re-derives every field via the public `vault_core::manifest`
//! API. The `just` recipe `regenerate-manifest-golden` writes it to
//! `crates/vault-core/tests/fixtures/manifest/two_stage_manifest_golden.json`.
//!
//! Usage:
//! ```text
//! cargo run -q -p vault-core --example manifest-golden
//! ```

use bitcoin::hashes::Hash;
use bitcoin::key::XOnlyPublicKey;
use bitcoin::secp256k1::{Keypair, Secp256k1};
use bitcoin::{Network, OutPoint, ScriptBuf, Txid, WPubkeyHash};

use vault_core::graph::{compile_two_stage_graph, TwoStageGraphRequest};
use vault_core::manifest::{
    manifest_from_request, manifest_to_json, FieldOffset, KeyOrigin, ManifestKeyOrigins,
    ManifestMetadata, VaultManifest, MAX_MONEY, POLICY_SCHEMA_VERSION,
};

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

/// The same fixed Regtest policy as Task 009's graph golden (outpoint
/// `aa…aa:0`, 250_000 sats, 3-block delays, 1_000-sat fees, keys 1/2/3).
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

/// A fixed non-golden policy (different outpoint, amount, scripts, delays, and
/// fees) used as the native side of the cross-target parity test.
fn non_golden_request() -> TwoStageGraphRequest {
    TwoStageGraphRequest {
        network: Network::Regtest,
        protected_outpoint: OutPoint {
            txid: Txid::from_byte_array([0xbb; 32]),
            vout: 1,
        },
        protected_amount_sat: 500_000,
        spending_script_pubkey: p2wpkh(0x33),
        safety_script_pubkey: p2wpkh(0x44),
        withdrawal_key: xonly(1),
        phone_cancel_key: xonly(2),
        guardian_cancel_key: xonly(3),
        cooling1_delay_blocks: 10,
        cooling2_delay_blocks: 20,
        begin_fallback_fee_sat: 2_000,
        cooling1_advance_fallback_fee_sat: 3_000,
        cooling2_advance_fallback_fee_sat: 4_000,
        protected_panic_fallback_fee_sat: 2_500,
        cooling1_panic_fallback_fee_sat: 3_500,
        cooling2_panic_fallback_fee_sat: 4_500,
    }
}

/// The fixed golden origins (withdrawal + phone share one fingerprint; spending
/// destination is wallet-derived; safety destination is not wallet-derived).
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

/// The fixed golden metadata (caller-supplied creation inputs, never read from
/// a host clock).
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

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn q(s: &str) -> String {
    format!("\"{}\"", esc(s))
}

/// Emit the offset table as a JSON array of `{field, offset, length}` rows.
fn offset_table_json(layout: &[FieldOffset]) -> String {
    let mut s = String::new();
    s.push_str("    \"offsetTable\": [\n");
    for (i, row) in layout.iter().enumerate() {
        let comma = if i + 1 < layout.len() { "," } else { "" };
        s.push_str(&format!(
            "      {{\"field\": {}, \"offset\": {}, \"length\": {}}}{comma}\n",
            q(row.field),
            row.offset,
            row.length
        ));
    }
    s.push_str("    ]");
    s
}

fn main() {
    // With `--non-golden`, emit a fixed non-golden document (different policy,
    // same origins/metadata) used as the native side of the cross-target parity
    // test for a non-golden manifest. Otherwise emit the golden fixture.
    let non_golden = std::env::args().nth(1).as_deref() == Some("--non-golden");

    let request = if non_golden {
        non_golden_request()
    } else {
        golden_request()
    };
    let graph = compile_two_stage_graph(request.clone()).expect("graph compiles");
    let manifest: VaultManifest =
        manifest_from_request(&request, golden_origins(), golden_metadata())
            .expect("manifest builds");

    let manifest_json = manifest_to_json(&manifest, Some(&graph));
    let (m_bytes, layout) = manifest.encode_with_layout();
    let p_bytes = manifest.policy_core_bytes();
    let f_bytes = manifest.funding_anchor_bytes();

    let mut s = String::new();
    s.push_str("{\n");
    s.push_str("  \"manifest\": ");
    s.push_str(manifest_json.trim_end());
    s.push_str(",\n");
    s.push_str("  \"canonical\": {\n");
    s.push_str(&format!("    \"manifestHex\": {},\n", q(&hex(&m_bytes))));
    s.push_str(&format!("    \"manifestLength\": {},\n", m_bytes.len()));
    s.push_str(&format!(
        "    \"policySectionHex\": {},\n",
        q(&hex(&p_bytes))
    ));
    s.push_str(&format!(
        "    \"policySectionLength\": {},\n",
        p_bytes.len()
    ));
    s.push_str(&format!(
        "    \"fundingSectionHex\": {},\n",
        q(&hex(&f_bytes))
    ));
    s.push_str(&format!(
        "    \"fundingSectionLength\": {},\n",
        f_bytes.len()
    ));
    s.push_str(&format!(
        "    \"policySchemaVersion\": {},\n",
        POLICY_SCHEMA_VERSION
    ));
    s.push_str(&format!("    \"maxMoneySat\": {},\n", MAX_MONEY));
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
    s.push_str(&offset_table_json(&layout));
    s.push_str("\n  }\n");
    s.push_str("}\n");
    print!("{s}");
}
