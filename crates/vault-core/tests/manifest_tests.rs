//! Task 010 — manifest unit/integration tests (the focused `manifest` tests).
//!
//! Covers the required native tests: determinism, round-trips, the three
//! layering properties, field sensitivity, avalanche sanity, the tamper/
//! corruption rejection catalogue, import verification + advisory mutations,
//! byte-order regression, JSON strictness, builder agreement, and no-panic
//! property coverage.
//!
//! Note on "sixteen policy-core fields" (required test 5): the frozen section-1
//! `P` table has **fifteen** mutable policy-core fields (network, amount, two
//! scripts, three keys, two delays, six fees) plus the two constant
//! discriminants (`policy_schema_version`, `graph_kind`). Each of the fifteen
//! mutable fields is tested to change all three identifiers; mutating the two
//! discriminants is a typed rejection (covered here and in the tamper
//! catalogue). The funding outpoint is a separate anchor (`F`) and is covered
//! by the prevout-layering test. This is the closest faithful reading of the
//! task's "sixteen".

mod support;

use std::str::FromStr;

use bitcoin::hashes::sha256;
use bitcoin::hashes::Hash;
use bitcoin::key::XOnlyPublicKey;
use bitcoin::secp256k1::{Keypair, Secp256k1};
use bitcoin::{Network, OutPoint, ScriptBuf, Txid, WPubkeyHash};

use support::mini_json::{parse_json, to_compact_string, J};
use vault_core::graph::{compile_two_stage_graph, StateId, TransitionKind, TwoStageGraphRequest};
use vault_core::manifest::{
    manifest_from_graph, manifest_from_json, manifest_from_request, manifest_to_json,
    verify_manifest, verify_manifest_document, KeyOrigin, ManifestBuildError, ManifestDecodeError,
    ManifestJsonError, ManifestKeyOrigins, ManifestMetadata, ManifestVerifyError, VaultManifest,
    MANIFEST_HASH_TAG,
};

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

fn default_request() -> TwoStageGraphRequest {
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

fn origins() -> ManifestKeyOrigins {
    let fp = [0x01, 0x02, 0x03, 0x04];
    let h = |v: u32| v | 0x8000_0000;
    ManifestKeyOrigins {
        withdrawal: KeyOrigin {
            master_fingerprint: fp,
            path: vec![h(86), h(1), h(0), 3, 7],
        },
        phone_cancel: KeyOrigin {
            master_fingerprint: fp,
            path: vec![h(86), h(1), h(0), 4, 7],
        },
        spending_destination: Some(KeyOrigin {
            master_fingerprint: [0x55, 0x66, 0x77, 0x88],
            path: vec![h(86), h(1), h(0), 2, 7],
        }),
        safety_destination: None,
    }
}

fn metadata() -> ManifestMetadata {
    ManifestMetadata {
        created_at_unix_ms: 1_720_000_000_000,
        birthday_height: 0,
        label: Some("golden manifest vault".to_string()),
    }
}

fn golden() -> VaultManifest {
    manifest_from_request(&default_request(), origins(), metadata()).expect("golden builds")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn tagged_hash_raw(tag: &[u8], msg: &[u8]) -> [u8; 32] {
    let tag_hash = sha256::Hash::hash(tag).to_byte_array();
    let mut pre = Vec::with_capacity(64 + msg.len());
    pre.extend_from_slice(&tag_hash);
    pre.extend_from_slice(&tag_hash);
    pre.extend_from_slice(msg);
    sha256::Hash::hash(&pre).to_byte_array()
}

/// Deterministic LCG (same construction as the graph module's property tests).
fn lcg(seed: &mut u64) -> u64 {
    *seed = seed
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    (*seed >> 33) & 0xffff_ffff
}

/// Return a mutated copy of the golden manifest's canonical bytes in the byte
/// region occupied by `field` (located via the offset table).
fn mutated_field_bytes(field: &str, mutate: impl FnOnce(&mut [u8])) -> Vec<u8> {
    let m = golden();
    let (bytes, layout) = m.encode_with_layout();
    let region = layout
        .iter()
        .find(|f| f.field == field)
        .unwrap_or_else(|| panic!("field {field} in layout"));
    let mut out = bytes;
    let range = region.offset..region.offset + region.length;
    mutate(&mut out[range]);
    out
}

fn expect_decode<T>(
    result: Result<T, ManifestDecodeError>,
    pred: impl Fn(&ManifestDecodeError) -> bool,
) -> ManifestDecodeError {
    match result {
        Ok(_) => panic!("expected decode error"),
        Err(e) => {
            assert!(pred(&e), "unexpected decode error: {e}");
            e
        }
    }
}

/// Assert a decode result is an `InvalidOrigin` (directly or wrapped in
/// `Build`), accepting either entry point.
fn expect_origin_rejection(name: &str, result: Result<VaultManifest, ManifestDecodeError>) {
    match result {
        Ok(_) => panic!("{name}: expected rejection"),
        Err(e) => {
            let s = format!("{e}");
            assert!(
                s.contains("origin") || s.contains("fingerprint") || s.contains("path"),
                "{name}: decode error must name the origin, got {s}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Test 1 — determinism (repeated calls + separate-process golden bytes).
// ---------------------------------------------------------------------------

#[test]
fn determinism_repeated_calls_and_cross_process() {
    let a = golden();
    let b = golden();
    assert_eq!(a, b);
    assert_eq!(a.encode(), b.encode());
    assert_eq!(a.policy_id(), b.policy_id());
    assert_eq!(a.vault_id(), b.vault_id());
    assert_eq!(a.manifest_hash(), b.manifest_hash());
    // Cross-process: the checked-in golden fixture was produced by a separate
    // process run; its canonical bytes/ids must match.
    let fixture =
        parse_json(include_str!("fixtures/manifest/two_stage_manifest_golden.json").as_bytes())
            .expect("fixture parses");
    let canonical = fixture.get("canonical").unwrap();
    assert_eq!(
        hex(&a.encode()),
        canonical.get("manifestHex").unwrap().as_str().unwrap()
    );
    assert_eq!(
        hex(&a.policy_id()),
        canonical.get("policyId").unwrap().as_str().unwrap()
    );
    assert_eq!(
        hex(&a.vault_id()),
        canonical.get("vaultId").unwrap().as_str().unwrap()
    );
    assert_eq!(
        hex(&a.manifest_hash()),
        canonical.get("manifestHash").unwrap().as_str().unwrap()
    );
}

// ---------------------------------------------------------------------------
// Test 2 — round-trips for the golden manifest and ≥100 varied manifests.
// ---------------------------------------------------------------------------

#[test]
fn round_trip_golden_and_many_varied() {
    // Golden.
    let m = golden();
    let m_bytes = m.encode();
    assert_eq!(
        VaultManifest::decode(&m_bytes).unwrap(),
        m,
        "decode(encode(m)) == m"
    );
    assert_eq!(
        VaultManifest::decode(&m_bytes).unwrap().encode(),
        m_bytes,
        "encode(decode(b)) == b"
    );

    // ≥100 deterministically varied valid manifests.
    let mut seed = 0xDEAD_BEEFu64;
    let mut count = 0;
    let mut attempts = 0;
    while count < 100 && attempts < 2000 {
        attempts += 1;
        let mut r = default_request();
        r.protected_amount_sat = (lcg(&mut seed) % 4_000_000) + 50_000;
        r.protected_outpoint = outpoint(
            (lcg(&mut seed) & 0xff) as u8,
            (lcg(&mut seed) & 0xff) as u32,
        );
        r.cooling1_delay_blocks = (lcg(&mut seed) % 65535) as u16 + 1;
        r.cooling2_delay_blocks = (lcg(&mut seed) % 65535) as u16 + 1;
        let fee = lcg(&mut seed) % 50_000;
        r.begin_fallback_fee_sat = fee;
        r.cooling1_advance_fallback_fee_sat = fee + 1;
        r.cooling2_advance_fallback_fee_sat = fee + 2;
        r.protected_panic_fallback_fee_sat = fee + 3;
        r.cooling1_panic_fallback_fee_sat = fee + 4;
        r.cooling2_panic_fallback_fee_sat = fee + 5;
        r.spending_script_pubkey = p2wpkh((lcg(&mut seed) & 0xff) as u8);
        r.safety_script_pubkey = p2wpkh((lcg(&mut seed) & 0xff) as u8);
        r.withdrawal_key = xonly((lcg(&mut seed) & 0xfe) as u8 + 1);
        r.phone_cancel_key = xonly((lcg(&mut seed) & 0xfe) as u8 + 1);
        r.guardian_cancel_key = xonly((lcg(&mut seed) & 0xfe) as u8 + 1);
        let mut o = origins();
        o.withdrawal.path[4] = (lcg(&mut seed) % 10_000) as u32;
        o.phone_cancel.path[4] = (lcg(&mut seed) % 10_000) as u32;
        let mut md = metadata();
        md.created_at_unix_ms = lcg(&mut seed) % 2_000_000_000_000;
        md.birthday_height = (lcg(&mut seed) & 0xffff_ffff) as u32;
        md.label = if lcg(&mut seed) & 1 == 0 {
            None
        } else {
            Some(format!("label {}", lcg(&mut seed) % 1000))
        };
        let built = match manifest_from_request(&r, o, md) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let bytes = built.encode();
        let decoded = VaultManifest::decode(&bytes).unwrap();
        assert_eq!(
            decoded, built,
            "decode(encode(m)) == m (attempt {attempts})"
        );
        assert_eq!(
            decoded.encode(),
            bytes,
            "encode(decode(b)) == b (attempt {attempts})"
        );
        count += 1;
    }
    assert!(count >= 100, "only produced {count} varied valid manifests");
}

// ---------------------------------------------------------------------------
// Test 3 — prevout layering.
// ---------------------------------------------------------------------------

#[test]
fn prevout_layering() {
    let a = manifest_from_request(&default_request(), origins(), metadata()).unwrap();
    let mut req_b = default_request();
    req_b.protected_outpoint = outpoint(0xbb, 0);
    let b = manifest_from_request(&req_b, origins(), metadata()).unwrap();

    assert_eq!(
        a.policy_id(),
        b.policy_id(),
        "policy_id is prevout-independent"
    );
    assert_ne!(
        a.vault_id(),
        b.vault_id(),
        "vault_id commits to the outpoint"
    );
    assert_ne!(
        a.manifest_hash(),
        b.manifest_hash(),
        "manifest_hash commits to the outpoint"
    );

    let ga = compile_two_stage_graph(a.to_graph_request()).unwrap();
    let gb = compile_two_stage_graph(b.to_graph_request()).unwrap();
    for (sa, sb) in [
        (&ga.protected, &gb.protected),
        (&ga.cooling1, &gb.cooling1),
        (&ga.cooling2, &gb.cooling2),
    ] {
        assert_eq!(sa.script_pubkey, sb.script_pubkey);
        assert_eq!(sa.address, sb.address);
        assert_eq!(sa.output_key, sb.output_key);
        assert_eq!(sa.merkle_root, sb.merkle_root);
        assert_eq!(sa.amount_sat, sb.amount_sat);
        for (la, lb) in sa.leaves.iter().zip(sb.leaves.iter()) {
            assert_eq!(la.tapleaf_hash, lb.tapleaf_hash);
            assert_eq!(la.control_block, lb.control_block);
            assert_eq!(la.ctv_template_hash, lb.ctv_template_hash);
            assert_eq!(la.ctv_preimage, lb.ctv_preimage);
        }
    }
    for (ta, tb) in ga.transitions.iter().zip(gb.transitions.iter()) {
        assert_ne!(ta.txid, tb.txid, "{} txid must differ", ta.kind.as_str());
    }
    for id in [StateId::Cooling1, StateId::Cooling2] {
        assert_ne!(
            ga.future_state_outpoints[&id],
            gb.future_state_outpoints[&id]
        );
    }
    assert_ne!(ga.spending_outpoint, gb.spending_outpoint);
}

// ---------------------------------------------------------------------------
// Test 4 — metadata/origin layering.
// ---------------------------------------------------------------------------

#[test]
fn metadata_layering() {
    let base = manifest_from_request(&default_request(), origins(), metadata()).unwrap();
    let base_policy = base.policy_id();
    let base_vault = base.vault_id();

    let mut md = metadata();
    md.created_at_unix_ms += 1;
    let m1 = manifest_from_request(&default_request(), origins(), md).unwrap();
    assert_eq!(base_policy, m1.policy_id());
    assert_eq!(base_vault, m1.vault_id());
    assert_ne!(base.manifest_hash(), m1.manifest_hash());

    let mut md = metadata();
    md.birthday_height = 1_000_000;
    let m2 = manifest_from_request(&default_request(), origins(), md).unwrap();
    assert_eq!(base_policy, m2.policy_id());
    assert_eq!(base_vault, m2.vault_id());
    assert_ne!(base.manifest_hash(), m2.manifest_hash());

    let mut md = metadata();
    md.label = Some("different label".to_string());
    let m3 = manifest_from_request(&default_request(), origins(), md).unwrap();
    assert_eq!(base_policy, m3.policy_id());
    assert_eq!(base_vault, m3.vault_id());
    assert_ne!(base.manifest_hash(), m3.manifest_hash());

    let mut o = origins();
    o.withdrawal.path[4] = 99;
    let m4 = manifest_from_request(&default_request(), o, metadata()).unwrap();
    assert_eq!(base_policy, m4.policy_id());
    assert_eq!(base_vault, m4.vault_id());
    assert_ne!(base.manifest_hash(), m4.manifest_hash());
}

// ---------------------------------------------------------------------------
// Test 5 — field sensitivity: every mutable policy-core field changes all three
// identifiers; the frozen discriminants are typed rejections.
// ---------------------------------------------------------------------------

#[test]
fn field_sensitivity_all_three_identifiers() {
    let base = manifest_from_request(&default_request(), origins(), metadata()).unwrap();
    let assert_all_change = |name: &str, m: &VaultManifest| {
        assert_ne!(
            base.policy_id(),
            m.policy_id(),
            "{name}: policy_id must change"
        );
        assert_ne!(
            base.vault_id(),
            m.vault_id(),
            "{name}: vault_id must change"
        );
        assert_ne!(
            base.manifest_hash(),
            m.manifest_hash(),
            "{name}: manifest_hash must change"
        );
    };

    let mut r = default_request();
    r.network = Network::Signet;
    assert_all_change(
        "network",
        &manifest_from_request(&r, origins(), metadata()).unwrap(),
    );

    let mut r = default_request();
    r.protected_amount_sat = 300_000;
    assert_all_change(
        "amount",
        &manifest_from_request(&r, origins(), metadata()).unwrap(),
    );

    let mut r = default_request();
    r.spending_script_pubkey = p2wpkh(0x33);
    assert_all_change(
        "spending script",
        &manifest_from_request(&r, origins(), metadata()).unwrap(),
    );
    let mut r = default_request();
    r.safety_script_pubkey = p2wpkh(0x44);
    assert_all_change(
        "safety script",
        &manifest_from_request(&r, origins(), metadata()).unwrap(),
    );

    let mut r = default_request();
    r.withdrawal_key = xonly(9);
    assert_all_change(
        "withdrawal key",
        &manifest_from_request(&r, origins(), metadata()).unwrap(),
    );
    let mut r = default_request();
    r.phone_cancel_key = xonly(8);
    assert_all_change(
        "phone key",
        &manifest_from_request(&r, origins(), metadata()).unwrap(),
    );
    let mut r = default_request();
    r.guardian_cancel_key = xonly(7);
    assert_all_change(
        "guardian key",
        &manifest_from_request(&r, origins(), metadata()).unwrap(),
    );

    let mut r = default_request();
    r.cooling1_delay_blocks = 7;
    assert_all_change(
        "cooling1 delay",
        &manifest_from_request(&r, origins(), metadata()).unwrap(),
    );
    let mut r = default_request();
    r.cooling2_delay_blocks = 7;
    assert_all_change(
        "cooling2 delay",
        &manifest_from_request(&r, origins(), metadata()).unwrap(),
    );

    for (name, field) in [
        ("begin_fallback_fee_sat", "beginFallbackFeeSat"),
        (
            "cooling1_advance_fallback_fee_sat",
            "cooling1AdvanceFallbackFeeSat",
        ),
        (
            "cooling2_advance_fallback_fee_sat",
            "cooling2AdvanceFallbackFeeSat",
        ),
        (
            "protected_panic_fallback_fee_sat",
            "protectedPanicFallbackFeeSat",
        ),
        (
            "cooling1_panic_fallback_fee_sat",
            "cooling1PanicFallbackFeeSat",
        ),
        (
            "cooling2_panic_fallback_fee_sat",
            "cooling2PanicFallbackFeeSat",
        ),
    ] {
        let mut r = default_request();
        match field {
            "beginFallbackFeeSat" => r.begin_fallback_fee_sat = 5_000,
            "cooling1AdvanceFallbackFeeSat" => r.cooling1_advance_fallback_fee_sat = 5_000,
            "cooling2AdvanceFallbackFeeSat" => r.cooling2_advance_fallback_fee_sat = 5_000,
            "protectedPanicFallbackFeeSat" => r.protected_panic_fallback_fee_sat = 5_000,
            "cooling1PanicFallbackFeeSat" => r.cooling1_panic_fallback_fee_sat = 5_000,
            "cooling2PanicFallbackFeeSat" => r.cooling2_panic_fallback_fee_sat = 5_000,
            _ => unreachable!(),
        }
        assert_all_change(
            name,
            &manifest_from_request(&r, origins(), metadata()).unwrap(),
        );
    }

    // The frozen discriminants, when mutated, are typed rejections.
    let bytes = mutated_field_bytes("policy.policySchemaVersion", |b| {
        b.copy_from_slice(&2u16.to_le_bytes())
    });
    expect_decode(VaultManifest::decode(&bytes), |e| {
        matches!(
            e,
            ManifestDecodeError::UnsupportedPolicySchemaVersion { .. }
        )
    });
    let bytes = mutated_field_bytes("policy.graphKind", |b| b[0] = 2);
    expect_decode(VaultManifest::decode(&bytes), |e| {
        matches!(e, ManifestDecodeError::UnsupportedGraphKind { .. })
    });
    // Unsupported network at build is a typed rejection.
    let mut r = default_request();
    r.network = Network::Bitcoin;
    assert!(matches!(
        manifest_from_request(&r, origins(), metadata()),
        Err(ManifestBuildError::UnsupportedNetwork { .. })
    ));
}

// ---------------------------------------------------------------------------
// Test 6 — avalanche: flipping any single bit at every byte position of the
// golden M changes manifest_hash.
// ---------------------------------------------------------------------------

#[test]
fn avalanche_every_byte_position_changes_manifest_hash() {
    let m = golden();
    let bytes = m.encode();
    let original = tagged_hash_raw(MANIFEST_HASH_TAG.as_bytes(), &bytes);
    for i in 0..bytes.len() {
        for bit in [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80] {
            let mut mutated = bytes.clone();
            mutated[i] ^= bit;
            let h = tagged_hash_raw(MANIFEST_HASH_TAG.as_bytes(), &mutated);
            assert_ne!(
                h, original,
                "byte {i} bit {bit:#x} must change manifest_hash"
            );
        }
    }
    // Decodable mutations change the authoritative manifest_hash too.
    for i in [0, 1, 40, 100, 300, 430] {
        let mut mutated = bytes.clone();
        mutated[i] ^= 0x01;
        if let Ok(decoded) = VaultManifest::decode(&mutated) {
            assert_ne!(decoded.manifest_hash(), original);
        }
    }
}

// ---------------------------------------------------------------------------
// Test 7 — tamper and corruption rejection catalogue.
// ---------------------------------------------------------------------------

#[test]
fn tamper_rejection_catalogue() {
    let m = golden();

    // Altered declared policy_id -> decode preserves it, verify rejects.
    let tampered = mutated_field_bytes("declaredPolicyId", |b| b[0] ^= 0x01);
    let decoded = VaultManifest::decode(&tampered).expect("tampered declared policy_id decodes");
    assert!(matches!(
        verify_manifest(&decoded),
        Err(ManifestVerifyError::PolicyIdMismatch { .. })
    ));

    // Altered declared vault_id.
    let tampered = mutated_field_bytes("declaredVaultId", |b| b[0] ^= 0x01);
    let decoded = VaultManifest::decode(&tampered).expect("tampered declared vault_id decodes");
    assert!(matches!(
        verify_manifest(&decoded),
        Err(ManifestVerifyError::VaultIdMismatch { .. })
    ));

    // Wrong schema tag (the tag bytes follow the 4-byte length prefix).
    let tampered = mutated_field_bytes("schemaTag", |b| b[4] = b'X');
    expect_decode(VaultManifest::decode(&tampered), |e| {
        matches!(e, ManifestDecodeError::InvalidSchemaTag { .. })
    });

    // Wrong manifest version.
    let tampered = mutated_field_bytes("manifestVersion", |b| {
        b.copy_from_slice(&2u16.to_le_bytes())
    });
    expect_decode(VaultManifest::decode(&tampered), |e| {
        matches!(e, ManifestDecodeError::UnsupportedManifestVersion { .. })
    });

    // Wrong policy schema version.
    let tampered = mutated_field_bytes("policy.policySchemaVersion", |b| {
        b.copy_from_slice(&2u16.to_le_bytes())
    });
    expect_decode(VaultManifest::decode(&tampered), |e| {
        matches!(
            e,
            ManifestDecodeError::UnsupportedPolicySchemaVersion { .. }
        )
    });

    // Unknown graph_kind.
    let tampered = mutated_field_bytes("policy.graphKind", |b| b[0] = 2);
    expect_decode(VaultManifest::decode(&tampered), |e| {
        matches!(e, ManifestDecodeError::UnsupportedGraphKind { .. })
    });

    // Mainnet/testnet/testnet4 network bytes.
    for byte in [0u8, 1u8, 4u8] {
        let tampered = mutated_field_bytes("policy.network", |b| b[0] = byte);
        expect_decode(VaultManifest::decode(&tampered), |e| {
            matches!(e, ManifestDecodeError::UnsupportedNetwork { .. })
        });
    }

    // Illegal option byte (the option tag is the only bool-like discriminant in
    // the format; 0x02 is illegal).
    let tampered = mutated_field_bytes("origins.withdrawal.tag", |b| b[0] = 2);
    expect_decode(VaultManifest::decode(&tampered), |e| {
        matches!(e, ManifestDecodeError::InvalidOptionTag { .. })
    });
    let tampered = mutated_field_bytes("metadata.label.tag", |b| b[0] = 2);
    expect_decode(VaultManifest::decode(&tampered), |e| {
        matches!(e, ManifestDecodeError::InvalidOptionTag { .. })
    });

    // Truncated buffer at every section boundary (every layout offset).
    let (bytes, layout) = m.encode_with_layout();
    for row in &layout {
        let truncated = &bytes[..row.offset];
        expect_decode(VaultManifest::decode(truncated), |e| {
            matches!(e, ManifestDecodeError::Truncated { .. })
        });
    }
    // Empty buffer.
    expect_decode(VaultManifest::decode(&[]), |e| {
        matches!(e, ManifestDecodeError::Truncated { .. })
    });

    // One trailing byte.
    let mut trailing = bytes.clone();
    trailing.push(0x00);
    expect_decode(VaultManifest::decode(&trailing), |e| {
        matches!(e, ManifestDecodeError::TrailingBytes { .. })
    });

    // Oversize varbytes length (spending script length prefix > 1 MiB).
    let tampered = mutated_field_bytes("policy.spendingScriptPubKey", |b| {
        b[..4].copy_from_slice(&1_048_577u32.to_le_bytes())
    });
    expect_decode(VaultManifest::decode(&tampered), |e| {
        matches!(e, ManifestDecodeError::OversizeVarBytes { .. })
    });

    // Non-ASCII label.
    let tampered = mutated_field_bytes("metadata.label", |b| b[4] = 0xff);
    expect_decode(VaultManifest::decode(&tampered), |e| {
        matches!(e, ManifestDecodeError::NonAsciiBytes { .. })
    });

    // Over-long label (65 bytes): decoded, then rejected by the metadata
    // bounds; the builder rejects it too.
    let mut long = bytes.clone();
    let label_tag_offset = 429;
    long.truncate(label_tag_offset);
    long.push(1u8);
    long.extend_from_slice(&65u32.to_le_bytes());
    long.extend_from_slice(&b"x".repeat(65));
    expect_decode(VaultManifest::decode(&long), |e| {
        matches!(
            e,
            ManifestDecodeError::InvalidMetadata { .. } | ManifestDecodeError::Build { .. }
        )
    });
    let mut md = metadata();
    md.label = Some("x".repeat(65));
    assert!(matches!(
        manifest_from_request(&default_request(), origins(), md),
        Err(ManifestBuildError::InvalidMetadata { .. })
    ));

    // Invalid x-only key bytes.
    let tampered = mutated_field_bytes("policy.withdrawalKey", |b| b.fill(0xff));
    expect_decode(VaultManifest::decode(&tampered), |e| {
        matches!(e, ManifestDecodeError::InvalidXOnlyKey { .. })
    });

    // Null funding outpoint.
    let tampered = mutated_field_bytes("funding.protectedOutpointTxid", |b| b.fill(0x00));
    expect_decode(VaultManifest::decode(&tampered), |e| {
        matches!(e, ManifestDecodeError::NullProtectedOutpoint)
    });

    // Missing withdrawal or phone-cancel origin.
    let tampered = mutated_field_bytes("origins.withdrawal.tag", |b| b[0] = 0);
    expect_decode(VaultManifest::decode(&tampered), |e| {
        matches!(e, ManifestDecodeError::MissingRequiredOrigin { .. })
    });
    let tampered = mutated_field_bytes("origins.phoneCancel.tag", |b| b[0] = 0);
    expect_decode(VaultManifest::decode(&tampered), |e| {
        matches!(e, ManifestDecodeError::MissingRequiredOrigin { .. })
    });

    // Origin depth != 5.
    let tampered = mutated_field_bytes("origins.withdrawal", |b| b[4] = 4);
    expect_origin_rejection("depth != 5", VaultManifest::decode(&tampered));

    // Origin path semantic mutations. The origin body layout is
    // [fingerprint(4) | depth(1) | path(20)]; path[i] is a 4-byte LE element.
    //   path[0] (86'):    b[5..9]   high byte b[8]  = 0x80
    //   path[1] (1'):     b[9..13]  high byte b[12] = 0x80
    //   path[2] (account):b[13..17] high byte b[16] = 0x80
    //   path[3] (role):   b[17..21] high byte b[20] = 0x00, low b[17]
    //   path[4] (index):  b[21..25] high byte b[24] = 0x00
    let case_origin = |name: &str, mutate: fn(&mut [u8])| {
        let tampered = mutated_field_bytes("origins.withdrawal", mutate);
        expect_origin_rejection(name, VaultManifest::decode(&tampered));
    };
    case_origin("unhardened purpose", |b| b[8] &= 0x7f);
    case_origin("unhardened coin", |b| b[12] &= 0x7f);
    case_origin("unhardened account", |b| b[16] &= 0x7f);
    case_origin("hardened role", |b| b[20] |= 0x80);
    case_origin("hardened index", |b| b[24] |= 0x80);
    case_origin("wrong role for withdrawal", |b| b[17] = 9);
    case_origin("mismatched fingerprints", |b| b[0] ^= 0x01);

    // A guardian origin present: there is no binary slot; through JSON it is
    // an unknown-key rejection.
    let doc = manifest_to_json(&m, None);
    let mut j = parse_json(doc.as_bytes()).expect("parses");
    j.field_mut("origins").as_obj_mut().push((
        "guardian".to_string(),
        J::Obj(vec![
            ("masterFingerprint".to_string(), J::Str("01020304".into())),
            ("path".to_string(), J::Str("m/86'/1'/0'/5/7".into())),
        ]),
    ));
    let mutated = to_compact_string(&j);
    assert!(matches!(
        manifest_from_json(&mutated),
        Err(ManifestJsonError::UnknownKey { key }) if key == "guardian"
    ));

    // No partial acceptance: the valid golden manifest still fully verifies.
    assert!(verify_manifest(&m).is_ok());
}

// ---------------------------------------------------------------------------
// Test 8 — import verification + advisory graph single-byte mutations.
// ---------------------------------------------------------------------------

fn flip_hex_str(s: &mut J) {
    let J::Str(text) = s else {
        panic!("expected string")
    };
    let first = text.chars().next().expect("nonempty string");
    let replacement = if first == '0' { '1' } else { '0' };
    text.replace_range(0..first.len_utf8(), &replacement.to_string());
}

fn change_num(s: &mut J) {
    let J::Num(text) = s else {
        panic!("expected number")
    };
    let v: u64 = text.parse().unwrap();
    *text = (v.wrapping_add(1) % 1_000_000_000_000 + 1).to_string();
}

fn advisory_mutation_test(case: &str, expected_field: &str, mutate: impl FnOnce(&mut J)) {
    let m = golden();
    let graph = compile_two_stage_graph(m.to_graph_request()).expect("compiles");
    let doc_str = manifest_to_json(&m, Some(&graph));
    let mut j = parse_json(doc_str.as_bytes()).expect("parses");
    mutate(&mut j);
    let mutated = to_compact_string(&j);
    let parsed = manifest_from_json(&mutated).expect("mutated document still parses");
    match verify_manifest_document(&parsed) {
        Ok(_) => panic!("{case}: mutation must be quarantined"),
        Err(e) => {
            let msg = format!("{e}");
            assert!(
                matches!(e, ManifestVerifyError::AdvisoryGraphMismatch { .. }),
                "{case}: expected advisory mismatch, got {msg}"
            );
            assert!(
                msg.contains(expected_field),
                "{case}: error {msg:?} must name {expected_field:?}"
            );
        }
    }
}

#[test]
fn import_verification_and_advisory_mutations() {
    // The golden document (with advisory) verifies fully.
    let m = golden();
    let graph = compile_two_stage_graph(m.to_graph_request()).unwrap();
    let doc_str = manifest_to_json(&m, Some(&graph));
    let doc = manifest_from_json(&doc_str).expect("golden parses");
    let verified = verify_manifest_document(&doc).expect("golden verifies");
    assert_eq!(verified.graph.transitions.len(), 6);
    for kind in [
        TransitionKind::Begin,
        TransitionKind::AdvanceCooling1,
        TransitionKind::AdvanceCooling2,
        TransitionKind::PanicProtected,
        TransitionKind::PanicCooling1,
        TransitionKind::PanicCooling2,
    ] {
        assert_eq!(
            verified
                .graph
                .transitions
                .iter()
                .filter(|t| t.kind == kind)
                .count(),
            1,
            "kind {kind:?} present exactly once"
        );
    }
    // A manifest that omits the advisory graph still verifies.
    let bare_str = manifest_to_json(&m, None);
    let bare = manifest_from_json(&bare_str).expect("bare parses");
    assert!(bare.advisory_graph.is_none());
    assert!(verify_manifest_document(&bare).is_ok());

    // Single-byte mutations of every advisory field class are quarantined with
    // a field-naming error.
    fn state0(j: &mut J) -> &mut J {
        j.field_mut("graph").field_mut("states").idx_mut(0)
    }
    fn leaves0(j: &mut J) -> &mut J {
        j.field_mut("graph")
            .field_mut("states")
            .idx_mut(0)
            .field_mut("leaves")
            .idx_mut(0)
    }
    fn tx0(j: &mut J) -> &mut J {
        j.field_mut("graph").field_mut("transitions").idx_mut(0)
    }

    advisory_mutation_test("state scriptPubKey", "state.protected.scriptPubKey", |j| {
        flip_hex_str(state0(j).field_mut("scriptPubKey"));
    });
    advisory_mutation_test("state address", "state.protected.address", |j| {
        let J::Str(s) = state0(j).field_mut("address") else {
            unreachable!()
        };
        s.replace_range(0..1, "x");
    });
    advisory_mutation_test("state outputKey", "state.protected.outputKey", |j| {
        flip_hex_str(state0(j).field_mut("outputKey"));
    });
    advisory_mutation_test("state merkleRoot", "state.protected.merkleRoot", |j| {
        flip_hex_str(state0(j).field_mut("merkleRoot"));
    });
    advisory_mutation_test("state amount", "state.protected.amountSat", |j| {
        change_num(state0(j).field_mut("amountSat"));
    });
    advisory_mutation_test("leaf script", "state.protected.leaf.begin.script", |j| {
        flip_hex_str(leaves0(j).field_mut("script"));
    });
    advisory_mutation_test(
        "leaf tapleafHash",
        "state.protected.leaf.begin.tapleafHash",
        |j| {
            flip_hex_str(leaves0(j).field_mut("tapleafHash"));
        },
    );
    advisory_mutation_test(
        "leaf controlBlock",
        "state.protected.leaf.begin.controlBlock",
        |j| {
            flip_hex_str(leaves0(j).field_mut("controlBlock"));
        },
    );
    advisory_mutation_test(
        "leaf ctvPreimage",
        "state.protected.leaf.begin.ctvPreimage",
        |j| {
            flip_hex_str(leaves0(j).field_mut("ctvPreimage"));
        },
    );
    advisory_mutation_test(
        "leaf ctvTemplateHash",
        "state.protected.leaf.begin.ctvTemplateHash",
        |j| {
            flip_hex_str(leaves0(j).field_mut("ctvTemplateHash"));
        },
    );
    advisory_mutation_test("rawHex", "transition.begin.rawHex", |j| {
        flip_hex_str(tx0(j).field_mut("rawHex"));
    });
    advisory_mutation_test("txid", "transition.begin.txid", |j| {
        flip_hex_str(tx0(j).field_mut("txid"));
    });
    advisory_mutation_test("inputOutpoint", "transition.begin.inputOutpoint", |j| {
        flip_hex_str(tx0(j).field_mut("inputOutpoint"));
    });
    advisory_mutation_test("inputSequence", "transition.begin.inputSequence", |j| {
        change_num(tx0(j).field_mut("inputSequence"));
    });
    advisory_mutation_test("inputAmountSat", "transition.begin.inputAmountSat", |j| {
        change_num(tx0(j).field_mut("inputAmountSat"));
    });
    advisory_mutation_test("output value", "transition.begin.outputs", |j| {
        change_num(tx0(j).field_mut("outputs").idx_mut(0).field_mut("valueSat"));
    });
    advisory_mutation_test("output script", "transition.begin.outputs", |j| {
        flip_hex_str(
            tx0(j)
                .field_mut("outputs")
                .idx_mut(0)
                .field_mut("scriptPubKey"),
        );
    });
    advisory_mutation_test("fallbackFeeSat", "transition.begin.fallbackFeeSat", |j| {
        change_num(tx0(j).field_mut("fallbackFeeSat"));
    });
    advisory_mutation_test("weightWu", "transition.begin.weightWu", |j| {
        change_num(tx0(j).field_mut("weightWu"));
    });
    advisory_mutation_test("vsize", "transition.begin.vsize", |j| {
        change_num(tx0(j).field_mut("vsize"));
    });
    advisory_mutation_test("future outpoint", "futureStateOutpoints.protected", |j| {
        flip_hex_str(
            j.field_mut("graph")
                .field_mut("futureStateOutpoints")
                .field_mut("protected"),
        );
    });
    advisory_mutation_test("safety outpoint", "safetyOutpoints.cooling1", |j| {
        flip_hex_str(
            j.field_mut("graph")
                .field_mut("safetyOutpoints")
                .field_mut("cooling1"),
        );
    });
    advisory_mutation_test("spending outpoint", "spendingOutpoint", |j| {
        flip_hex_str(j.field_mut("graph").field_mut("spendingOutpoint"));
    });
    advisory_mutation_test("spendingAmountSat", "spendingAmountSat", |j| {
        change_num(j.field_mut("graph").field_mut("spendingAmountSat"));
    });
}

// ---------------------------------------------------------------------------
// Test 9 — byte-order regression (JSON display vs binary internal).
// ---------------------------------------------------------------------------

#[test]
fn byte_order_regression_json_display_vs_binary_internal() {
    // Use a non-golden manifest whose protected outpoint is asymmetric so the
    // reversal is a strong check.
    let mut req = default_request();
    req.protected_outpoint = OutPoint {
        txid: Txid::from_str("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
            .expect("txid"),
        vout: 7,
    };
    let m = manifest_from_request(&req, origins(), metadata()).unwrap();
    let json_str = manifest_to_json(&m, None);
    let mut j = parse_json(json_str.as_bytes()).expect("parses");
    let J::Str(json_op) = j.field_mut("funding").field_mut("protectedOutpoint") else {
        unreachable!()
    };
    let json_op = json_op.clone();
    let (json_txid, json_vout) = json_op.split_once(':').unwrap();
    let binary = m.protected_outpoint().txid.to_byte_array();
    let mut reversed = binary;
    reversed.reverse();
    assert_eq!(
        hex(&reversed),
        json_txid,
        "JSON txid is the byte-reverse of the internal-order binary txid"
    );
    assert_eq!(json_vout, "7");
    assert_ne!(
        hex(&binary),
        json_txid,
        "asymmetric txid must actually reverse"
    );

    // The JSON protectedOutpoint matches the raw consensus prevout of the begin
    // transaction (displayed).
    let graph = compile_two_stage_graph(m.to_graph_request()).unwrap();
    let begin = graph
        .transitions
        .iter()
        .find(|t| t.kind == TransitionKind::Begin)
        .unwrap();
    assert_eq!(
        format!(
            "{}:{}",
            begin.input_outpoint.txid, begin.input_outpoint.vout
        ),
        json_op,
        "JSON protectedOutpoint == begin tx's raw consensus prevout (displayed)"
    );

    // Binary internal vs display for every materialized outpoint.
    for op in [
        m.protected_outpoint(),
        graph.future_state_outpoints[&StateId::Cooling1],
        graph.future_state_outpoints[&StateId::Cooling2],
        graph.spending_outpoint,
        graph.safety_outpoints[&StateId::Protected],
        graph.safety_outpoints[&StateId::Cooling1],
        graph.safety_outpoints[&StateId::Cooling2],
    ] {
        let internal = op.txid.to_byte_array();
        let mut rev = internal;
        rev.reverse();
        assert_eq!(
            op.txid.to_string(),
            hex(&rev),
            "display == reverse(internal)"
        );
    }

    // Golden (symmetric protected) still satisfies the reversal.
    let golden_m = golden();
    let internal = golden_m.protected_outpoint().txid.to_byte_array();
    let mut rev = internal;
    rev.reverse();
    assert_eq!(golden_m.protected_outpoint().txid.to_string(), hex(&rev));
}

// ---------------------------------------------------------------------------
// Test 10 — JSON strictness.
// ---------------------------------------------------------------------------

fn doc_with(mut mutate: impl FnMut(&mut J)) -> String {
    let m = golden();
    let mut j = parse_json(manifest_to_json(&m, None).as_bytes()).expect("parses");
    mutate(&mut j);
    to_compact_string(&j)
}

#[test]
fn json_strictness_catalogue() {
    // Unknown key.
    let s = doc_with(|j| {
        j.as_obj_mut().push(("bogus".into(), J::Num("1".into())));
    });
    assert!(matches!(
        manifest_from_json(&s),
        Err(ManifestJsonError::UnknownKey { .. })
    ));

    // Duplicate key.
    let s = doc_with(|j| {
        let network = j.field_mut("network").clone();
        j.as_obj_mut().push(("network".into(), network));
    });
    assert!(matches!(
        manifest_from_json(&s),
        Err(ManifestJsonError::DuplicateKey { .. })
    ));

    // Float amount.
    let s = doc_with(|j| {
        *j.field_mut("policy").field_mut("protectedAmountSat").num() = "250000.5".to_string();
    });
    assert!(matches!(
        manifest_from_json(&s),
        Err(ManifestJsonError::FractionNotAllowed { .. })
    ));

    // Exponent notation.
    let s = doc_with(|j| {
        *j.field_mut("policy").field_mut("protectedAmountSat").num() = "25e4".to_string();
    });
    assert!(matches!(
        manifest_from_json(&s),
        Err(ManifestJsonError::ExponentNotAllowed { .. })
    ));

    // Out-of-range integer (created_at = 2^53).
    let s = doc_with(|j| {
        *j.field_mut("metadata").field_mut("createdAtUnixMs").num() =
            "9007199254740992".to_string();
    });
    assert!(matches!(
        manifest_from_json(&s),
        Err(ManifestJsonError::IntegerOutOfRange { .. })
    ));
    // Out-of-range integer (amount > MAX_MONEY).
    let s = doc_with(|j| {
        *j.field_mut("policy").field_mut("protectedAmountSat").num() =
            "2100000000000001".to_string();
    });
    assert!(matches!(
        manifest_from_json(&s),
        Err(ManifestJsonError::IntegerOutOfRange { .. })
    ));

    // Uppercase hex.
    let s = doc_with(|j| {
        let J::Str(v) = j.field_mut("policy").field_mut("withdrawalKey") else {
            unreachable!()
        };
        *v = v.to_uppercase();
    });
    assert!(matches!(
        manifest_from_json(&s),
        Err(ManifestJsonError::InvalidHex { .. })
    ));

    // Odd-length hex.
    let s = doc_with(|j| {
        let J::Str(v) = j.field_mut("policy").field_mut("spendingScriptPubKey") else {
            unreachable!()
        };
        v.pop();
    });
    assert!(matches!(
        manifest_from_json(&s),
        Err(ManifestJsonError::InvalidHex { .. })
    ));

    // h-style hardened marker.
    let s = doc_with(|j| {
        let J::Str(v) = j
            .field_mut("origins")
            .field_mut("withdrawal")
            .field_mut("path")
        else {
            unreachable!()
        };
        *v = "m/86h/1'/0'/3/7".to_string();
    });
    assert!(matches!(
        manifest_from_json(&s),
        Err(ManifestJsonError::InvalidOriginPath { .. })
    ));

    // Whitespace in a path.
    let s = doc_with(|j| {
        let J::Str(v) = j
            .field_mut("origins")
            .field_mut("withdrawal")
            .field_mut("path")
        else {
            unreachable!()
        };
        *v = "m/86' /1'/0'/3/7".to_string();
    });
    assert!(matches!(
        manifest_from_json(&s),
        Err(ManifestJsonError::InvalidOriginPath { .. })
    ));

    // Wrong element count.
    let s = doc_with(|j| {
        let J::Str(v) = j
            .field_mut("origins")
            .field_mut("withdrawal")
            .field_mut("path")
        else {
            unreachable!()
        };
        *v = "m/86'/1'/0'/3".to_string();
    });
    assert!(matches!(
        manifest_from_json(&s),
        Err(ManifestJsonError::InvalidOriginPath { .. })
    ));

    // Wrong network string.
    let s = doc_with(|j| {
        let J::Str(v) = j.field_mut("network") else {
            unreachable!()
        };
        *v = "mainnet".to_string();
    });
    assert!(matches!(
        manifest_from_json(&s),
        Err(ManifestJsonError::InvalidNetwork { .. })
    ));

    // The valid document still parses and verifies.
    let good = doc_with(|_| {});
    let doc = manifest_from_json(&good).expect("valid doc parses");
    assert!(verify_manifest_document(&doc).is_ok());
}

// ---------------------------------------------------------------------------
// Test 11 — builder agreement.
// ---------------------------------------------------------------------------

#[test]
fn builder_agreement_request_vs_graph() {
    let request = default_request();
    let graph = compile_two_stage_graph(request.clone()).expect("compiles");
    let from_request = manifest_from_request(&request, origins(), metadata()).unwrap();
    let from_graph = manifest_from_graph(&graph, origins(), metadata()).unwrap();
    assert_eq!(from_request, from_graph, "identical manifests");
    assert_eq!(
        from_request.encode(),
        from_graph.encode(),
        "identical bytes"
    );
    assert_eq!(from_request.policy_id(), from_graph.policy_id());
    assert_eq!(from_request.vault_id(), from_graph.vault_id());
    assert_eq!(from_request.manifest_hash(), from_graph.manifest_hash());
    assert_eq!(
        manifest_to_json(&from_request, None),
        manifest_to_json(&from_graph, None)
    );
    assert!(verify_manifest(&from_graph).is_ok());
}

// ---------------------------------------------------------------------------
// Test 13 — no-panic property coverage (10,000 deterministic byte strings).
// ---------------------------------------------------------------------------

#[test]
fn no_panics_across_ten_thousand_byte_strings() {
    let m = golden();
    let golden_bytes = m.encode();
    let mut seed = 0x0BAD_5EEDu64;
    let mut ok = 0;
    let mut err = 0;

    // 5,000 fully random byte strings.
    for _ in 0..5_000 {
        let len = (lcg(&mut seed) % 600) as usize;
        let bytes: Vec<u8> = (0..len).map(|_| (lcg(&mut seed) & 0xff) as u8).collect();
        match VaultManifest::decode(&bytes) {
            Ok(_) => ok += 1,
            Err(_) => err += 1,
        }
    }

    // 5,000 structured mutations of the golden M.
    for i in 0..5_000 {
        let mut bytes = golden_bytes.clone();
        let flips = (lcg(&mut seed) % 4) as usize;
        for _ in 0..flips {
            let idx = (lcg(&mut seed) as usize) % bytes.len();
            bytes[idx] ^= (lcg(&mut seed) & 0xff) as u8;
        }
        match i % 3 {
            0 => {}
            1 => {
                let cut = (lcg(&mut seed) as usize) % (bytes.len() + 1);
                bytes.truncate(cut);
            }
            _ => {
                let tail: Vec<u8> = (0..(lcg(&mut seed) % 8) as usize)
                    .map(|_| (lcg(&mut seed) & 0xff) as u8)
                    .collect();
                bytes.extend_from_slice(&tail);
            }
        }
        match VaultManifest::decode(&bytes) {
            Ok(_) => ok += 1,
            Err(_) => err += 1,
        }
    }

    assert_eq!(ok + err, 10_000);
    assert!(ok > 0, "some mutations must still decode");
    assert!(err > 0, "some mutations must be rejected");
    assert!(VaultManifest::decode(&golden_bytes).is_ok());
}

// ---------------------------------------------------------------------------
// Extra: JSON round-trip stability, metadata bounds, null outpoint.
// ---------------------------------------------------------------------------

#[test]
fn json_round_trip_is_stable() {
    let m = golden();
    let graph = compile_two_stage_graph(m.to_graph_request()).unwrap();
    let with_graph = manifest_to_json(&m, Some(&graph));
    let doc = manifest_from_json(&with_graph).expect("parses");
    assert_eq!(doc.manifest, m);
    assert!(verify_manifest_document(&doc).is_ok());
    let bare = manifest_to_json(&m, None);
    let doc2 = manifest_from_json(&bare).expect("parses");
    assert_eq!(doc2.manifest, m);
    assert!(verify_manifest_document(&doc2).is_ok());
    assert_eq!(manifest_to_json(&doc.manifest, Some(&graph)), with_graph);
}

#[test]
fn metadata_bounds_are_rejected() {
    let mut md = metadata();
    md.created_at_unix_ms = 1u64 << 53;
    assert!(matches!(
        manifest_from_request(&default_request(), origins(), md),
        Err(ManifestBuildError::InvalidMetadata { .. })
    ));
    let mut md = metadata();
    md.label = Some(" leading space".to_string());
    assert!(matches!(
        manifest_from_request(&default_request(), origins(), md),
        Err(ManifestBuildError::InvalidMetadata { .. })
    ));
    let mut md = metadata();
    md.label = Some("caf\u{e9}".to_string());
    assert!(matches!(
        manifest_from_request(&default_request(), origins(), md),
        Err(ManifestBuildError::InvalidMetadata { .. })
    ));
}

#[test]
fn null_outpoint_rejected_at_build_and_decode() {
    let mut r = default_request();
    r.protected_outpoint = OutPoint {
        txid: Txid::all_zeros(),
        vout: 0,
    };
    assert!(matches!(
        manifest_from_request(&r, origins(), metadata()),
        Err(ManifestBuildError::ProtectedOutpointNull)
    ));
    // Also rejected at decode (all-zero txid in F).
    let tampered = mutated_field_bytes("funding.protectedOutpointTxid", |b| b.fill(0x00));
    assert!(VaultManifest::decode(&tampered).is_err());
}
