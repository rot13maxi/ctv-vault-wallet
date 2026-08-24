//! Scratch downstream Rust consumer for the public Task 005 API.
//!
//! This example consumes ONLY the public `vault_core::scripts` and
//! `vault_core::taproot` interfaces (exactly as an independent downstream crate
//! would) to build one Begin and two Cancel leaves from the real frozen leaf
//! templates. It prints the full deterministic commitments (output key, Merkle
//! root, scriptPubKey, tapleaf hashes, and control blocks).
//!
//! This is deliberately *not* a live-spend driver: live CTV-leaf execution,
//! BIP-119 hashing, signing, and node/RPC integration belong to later tasks and
//! Task 008. No secret key ever appears — the leaf keys are fixed public x-only
//! points and the NUMS internal key has no known discrete logarithm.

use bitcoin::hashes::Hash;
use bitcoin::key::Secp256k1;
use vault_core::scripts::{begin_withdrawal_leaf, cancel_leaf};
use vault_core::taproot::{
    build_deterministic_taproot, nums_internal_key, TapLeafRole, TapLeafSpec,
};

/// A fixed, valid on-curve x-only key used as a leaf key (the x-coordinate of
/// the secp256k1 generator; deliberately not the NUMS key).
fn leaf_key() -> bitcoin::key::XOnlyPublicKey {
    let b: [u8; 32] = [
        0x79, 0xbe, 0x67, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b,
        0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8,
        0x17, 0x98,
    ];
    bitcoin::key::XOnlyPublicKey::from_slice(&b).expect("valid x-only key")
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Human-readable canonical role tag (kept JSON-safe).
fn role_str(role: &TapLeafRole) -> &'static str {
    match role {
        TapLeafRole::Begin => "Begin",
        TapLeafRole::Advance { .. } => "Advance",
        TapLeafRole::Cancel { .. } => "Cancel",
    }
}

fn main() {
    // Keep a verification context alive for control-block self-checks.
    let secp = Secp256k1::verification_only();

    // One Begin + two Cancel leaves from the real frozen leaf templates.
    let tree = build_deterministic_taproot(vec![
        TapLeafSpec {
            role: TapLeafRole::Begin,
            script: begin_withdrawal_leaf(leaf_key(), [0x11; 32]),
        },
        TapLeafSpec {
            role: TapLeafRole::Cancel {
                authority_id: "authority-one".to_string(),
            },
            script: cancel_leaf(leaf_key(), [0x22; 32]),
        },
        TapLeafSpec {
            role: TapLeafRole::Cancel {
                authority_id: "authority-two".to_string(),
            },
            script: cancel_leaf(leaf_key(), [0x33; 32]),
        },
    ])
    .expect("scratch tree builds");

    // Every returned control block must independently verify against the
    // output key before we print it (a consumer-level sanity check).
    for leaf in &tree.leaves {
        let cb = bitcoin::taproot::ControlBlock::decode(&leaf.control_block)
            .expect("control block decodes");
        assert!(
            cb.verify_taproot_commitment(
                &secp,
                tree.output_key.to_x_only_public_key(),
                &leaf.script,
            ),
            "control block must verify"
        );
    }

    let leaves: Vec<String> = tree
        .leaves
        .iter()
        .map(|l| {
            format!(
                "{{\"role\":\"{}\",\"script\":\"{}\",\"tapleaf\":\"{}\",\"ctrl\":\"{}\"}}",
                role_str(&l.role),
                hex(l.script.as_bytes()),
                hex(&l.tapleaf_hash.to_byte_array()),
                hex(&l.control_block)
            )
        })
        .collect();

    let out = format!(
        "{{\"internal_key\":\"{}\",\"output_key\":\"{}\",\"merkle_root\":\"{}\",\
         \"script_pubkey\":\"{}\",\"leaves\":[{}]}}",
        hex(&nums_internal_key().unwrap().serialize()),
        hex(&tree.output_key.serialize()),
        hex(&tree.merkle_root.to_byte_array()),
        hex(tree.script_pubkey.as_bytes()),
        leaves.join(","),
    );
    println!("{out}");
}
