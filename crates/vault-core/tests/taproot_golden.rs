//! Golden-vector and independent-verification tests for the deterministic CTV
//! script templates and Taproot trees.
//!
//! Golden vectors are frozen as plain-text hex fixtures under
//! `fixtures/taproot/` and reproduced here byte-for-byte through the *public*
//! `vault_core::scripts` / `vault_core::taproot` API. In addition to matching
//! the frozen bytes, this file independently:
//!
//! * decodes script bytes and checks opcodes / push lengths (not just assembly);
//! * recomputes tapleaf hashes (`sha256(0xc0 || script)`) and the Merkle root
//!   from the raw leaf hashes via the documented split rule;
//! * feeds every returned script/control-block pair into rust-bitcoin's own
//!   `ControlBlock::verify_taproot_commitment`;
//! * proves one-bit script/control-block mutations fail verification;
//! * byte-compares outputs across many shuffled permutations;
//! * inspects the fixed BIP-341 NUMS internal key.

use bitcoin::hashes::{sha256, Hash, HashEngine};
use bitcoin::key::{Secp256k1, XOnlyPublicKey};
use bitcoin::taproot::{ControlBlock, LeafVersion, TapNodeHash};
use bitcoin::ScriptBuf;
use vault_core::scripts::{advance_leaf, begin_withdrawal_leaf, cancel_leaf};
use vault_core::taproot::{
    build_deterministic_taproot, nums_internal_key, TapLeafRole, TapLeafSpec,
};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/taproot");

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn read_lines(path: &str) -> Vec<String> {
    std::fs::read_to_string(path)
        .expect("fixture exists")
        .lines()
        .map(str::to_string)
        .collect()
}

/// Parse a `TapLeafRole` from its `Debug` representation as printed by the
/// fixture generator.
fn parse_role(s: &str) -> TapLeafRole {
    let s = s.trim();
    if s == "Begin" {
        return TapLeafRole::Begin;
    }
    if let Some(rest) = s.strip_prefix("Advance { stage_index: ") {
        let n: u16 = rest
            .trim_end_matches('}')
            .trim()
            .parse()
            .expect("stage index");
        return TapLeafRole::Advance { stage_index: n };
    }
    if let Some(rest) = s.strip_prefix("Cancel { authority_id: \"") {
        let id = rest.trim_end_matches("\" }").to_string();
        return TapLeafRole::Cancel { authority_id: id };
    }
    panic!("cannot parse role {s:?}");
}

/// A single leaf row parsed from a tree fixture: role, script bytes, tapleaf
/// hash bytes, and control-block bytes.
type ParsedLeaf = (TapLeafRole, Vec<u8>, Vec<u8>, Vec<u8>);

/// Parsed tree fixture: output key, merkle root, script_pubkey, and leaves.
type ParsedTree = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<ParsedLeaf>);

/// Parse one tree fixture file into a list of `(output_key, merkle_root,
/// script_pubkey, Vec<(role, script, tapleaf, ctrl)>)`.
fn parse_tree(n: usize) -> ParsedTree {
    let lines = read_lines(&format!("{FIXTURES}/trees/{n}.txt"));
    let mut output = Vec::new();
    let mut merkle = Vec::new();
    let mut spk = Vec::new();
    let mut leaves = Vec::new();
    for line in lines {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("output_key = ") {
            output = unhex(v);
        } else if let Some(v) = line.strip_prefix("merkle_root = ") {
            merkle = unhex(v);
        } else if let Some(v) = line.strip_prefix("script_pubkey = ") {
            spk = unhex(v);
        } else if let Some(v) = line.strip_prefix("leaf[") {
            let body = v.split("] role=").nth(1).expect("role marker");
            let role_s = body.split(" script=").next().unwrap();
            let rest = body.split(" script=").nth(1).unwrap();
            let script_h = rest.split(" tapleaf=").next().unwrap();
            let rest2 = rest.split(" tapleaf=").nth(1).unwrap();
            let tapleaf_h = rest2.split(" ctrl=").next().unwrap();
            let ctrl_h = rest2.split(" ctrl=").nth(1).unwrap();
            leaves.push((
                parse_role(role_s),
                unhex(script_h),
                unhex(tapleaf_h),
                unhex(ctrl_h),
            ));
        }
    }
    (output, merkle, spk, leaves)
}

/// BIP-341 tagged hash: `sha256(sha256(tag) || sha256(tag) || msg)`.
fn tagged_sha256(tag: &[u8], msg: &[u8]) -> [u8; 32] {
    let tag_hash = sha256::Hash::hash(tag).to_byte_array();
    let mut eng = sha256::Hash::engine();
    eng.input(&tag_hash);
    eng.input(&tag_hash);
    eng.input(msg);
    sha256::Hash::from_engine(eng).to_byte_array()
}

/// Independently recompute a leaf's tapleaf hash per BIP-341:
/// `tagged_hash("TapLeaf", 0xc0 || compactsize(len) || script)`.
fn independent_tapleaf(script: &[u8]) -> [u8; 32] {
    assert!(
        script.len() < 253,
        "single-byte compactsize for our templates"
    );
    let mut pre = Vec::with_capacity(2 + script.len());
    pre.push(LeafVersion::TapScript.to_consensus());
    pre.push(script.len() as u8); // compactsize length prefix
    pre.extend_from_slice(script);
    tagged_sha256(b"TapLeaf", &pre)
}

/// Independently recompute the Merkle root from raw leaf hashes using the
/// documented deterministic split rule and BIP-341 `TapBranch` tagged hashing.
fn independent_merkle_root(leaves: &[TapNodeHash]) -> TapNodeHash {
    if leaves.len() == 1 {
        return leaves[0];
    }
    let left = leaves.len() / 2;
    let l = independent_merkle_root(&leaves[..left]);
    let r = independent_merkle_root(&leaves[left..]);
    // BIP-341 sorts the two child hashes before hashing.
    let (a, b) = if l.to_byte_array() <= r.to_byte_array() {
        (l.to_byte_array(), r.to_byte_array())
    } else {
        (r.to_byte_array(), l.to_byte_array())
    };
    let mut msg = Vec::with_capacity(64);
    msg.extend_from_slice(&a);
    msg.extend_from_slice(&b);
    TapNodeHash::from_byte_array(tagged_sha256(b"TapBranch", &msg))
}

#[test]
fn nums_key_is_bip341_point() {
    let k = nums_internal_key().expect("NUMS key parses");
    let bytes = k.serialize();
    assert_eq!(
        hex(&bytes),
        "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"
    );
    // x in a valid range and the point parses (done above); the serialization
    // round-trips.
    assert_eq!(XOnlyPublicKey::from_slice(&bytes).unwrap(), k);
}

#[test]
fn script_golden_vectors() {
    let secp = Secp256k1::new();
    // Derive the same keys the generator used: generator x plus tweaks.
    let gen = XOnlyPublicKey::from_slice(&[
        0x79, 0xbe, 0x67, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b,
        0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8,
        0x17, 0x98,
    ])
    .unwrap();
    let mut keys = vec![gen];
    for i in 1..5u32 {
        let mut buf = [0u8; 32];
        buf[31] = i as u8;
        buf[30] = (i >> 8) as u8;
        let sc = bitcoin::secp256k1::Scalar::from_be_bytes(buf).unwrap();
        let (k, _) = gen.add_tweak(&secp, &sc).unwrap();
        keys.push(k);
    }
    let hash = |n: u8| [n; 32];

    let want: std::collections::HashMap<String, String> =
        read_lines(&format!("{FIXTURES}/scripts.txt"))
            .iter()
            .filter_map(|l| {
                l.split_once(" = ")
                    .map(|(a, b)| (a.to_string(), b.to_string()))
            })
            .collect();

    let begin = begin_withdrawal_leaf(keys[0], hash(0x01));
    assert_eq!(hex(begin.as_bytes()), want["begin"]);

    let cancel = cancel_leaf(keys[1], hash(0x02));
    assert_eq!(hex(cancel.as_bytes()), want["cancel"]);

    for d in [1u16, 16, 17, 128, 255, 256, 65535] {
        let a = advance_leaf(d, keys[0], hash(0x03)).unwrap();
        assert_eq!(hex(a.as_bytes()), want[&format!("advance_{d}")]);
    }

    // Independent decode: assert exact opcode/push structure and minimal ints.
    let b = begin.as_bytes();
    assert_eq!(&b[0..1], &[0x20]);
    assert_eq!(&b[33..34], &[0xad]); // OP_CHECKSIGVERIFY
    assert_eq!(&b[34..35], &[0x20]);
    assert_eq!(&b[67..68], &[0xb3]); // CTV
                                     // advance 128 -> 0x02 0x80 0x00 (minimal with sign padding)
    let a128 = advance_leaf(128, keys[0], hash(0x03))
        .unwrap()
        .as_bytes()
        .to_vec();
    assert_eq!(&a128[0..3], &[0x02, 0x80, 0x00]);
    assert_eq!(a128[3], 0xb2); // OP_CSV
    assert_eq!(a128[4], 0x75); // OP_DROP
}

#[test]
fn tree_golden_vectors_rebuild_and_verify() {
    let secp = Secp256k1::verification_only();
    for n in [1usize, 2, 3, 4, 5, 128] {
        let (gold_output, gold_merkle, gold_spk, gold_leaves) = parse_tree(n);

        // Rebuild through the public API from the frozen leaf scripts/roles.
        let specs: Vec<TapLeafSpec> = gold_leaves
            .iter()
            .map(|(role, script, _, _)| TapLeafSpec {
                role: role.clone(),
                script: ScriptBuf::from_bytes(script.clone()),
            })
            .collect();
        let tree = build_deterministic_taproot(specs).expect("build");

        assert_eq!(
            hex(&tree.output_key.serialize()),
            hex(&gold_output),
            "n={n} output_key"
        );
        assert_eq!(
            hex(&tree.merkle_root.to_byte_array()),
            hex(&gold_merkle),
            "n={n} merkle"
        );
        assert_eq!(
            hex(tree.script_pubkey.as_bytes()),
            hex(&gold_spk),
            "n={n} spk"
        );
        assert_eq!(tree.leaves.len(), n);
        assert_eq!(tree.leaves.len(), gold_leaves.len());

        // Independent leaf-hash + merkle-root recomputation from raw bytes.
        let leaf_hashes: Vec<TapNodeHash> = gold_leaves
            .iter()
            .map(|(_, script, tapleaf, _)| {
                let ind = independent_tapleaf(script);
                assert_eq!(hex(&ind), hex(tapleaf), "n={n} independent tapleaf");
                TapNodeHash::from_byte_array(ind)
            })
            .collect();
        let ind_root = independent_merkle_root(&leaf_hashes);
        assert_eq!(
            hex(&ind_root.to_byte_array()),
            hex(&gold_merkle),
            "n={n} independent root"
        );

        for (i, (role, script, tapleaf, ctrl)) in gold_leaves.iter().enumerate() {
            let lc = &tree.leaves[i];
            assert_eq!(lc.role, *role, "n={n} role[{i}]");
            assert_eq!(hex(lc.script.as_bytes()), hex(script), "n={n} script[{i}]");
            assert_eq!(
                hex(&lc.tapleaf_hash.to_byte_array()),
                hex(tapleaf),
                "n={n} tapleaf[{i}]"
            );
            assert_eq!(hex(&lc.control_block), hex(ctrl), "n={n} ctrl[{i}]");
            // Verify the frozen control block independently with rust-bitcoin.
            let cb = ControlBlock::decode(ctrl).expect("decode control block");
            let sc = ScriptBuf::from_bytes(script.clone());
            assert!(
                cb.verify_taproot_commitment(&secp, tree.output_key.to_x_only_public_key(), &sc),
                "n={n} control block [{i}] must verify"
            );
        }
    }
}

#[test]
fn one_bit_mutations_fail_verification() {
    let secp = Secp256k1::verification_only();
    let (_, _, _, gold_leaves) = parse_tree(5);
    let specs: Vec<TapLeafSpec> = gold_leaves
        .iter()
        .map(|(role, script, _, _)| TapLeafSpec {
            role: role.clone(),
            script: ScriptBuf::from_bytes(script.clone()),
        })
        .collect();
    let tree = build_deterministic_taproot(specs).expect("build");

    for l in &tree.leaves {
        let ctrl = ControlBlock::decode(&l.control_block).expect("decode control block");
        let sc = l.script.clone();

        // Independent mutation 1: flip one bit in the SCRIPT only (control
        // block untouched) -> verification must fail.
        let mut script_mut = sc.clone().into_bytes();
        let last = *script_mut.last().unwrap();
        *script_mut.last_mut().unwrap() = last ^ 0x01;
        assert!(
            !ctrl.verify_taproot_commitment(
                &secp,
                tree.output_key.to_x_only_public_key(),
                &ScriptBuf::from_bytes(script_mut.clone()),
            ),
            "flipped script (control block unchanged) must NOT verify"
        );

        // Independent mutation 2: flip one bit in the CONTROL BLOCK only
        // (script untouched) -> verification must fail.
        let mut cb = l.control_block.clone();
        let n = cb.len();
        // Mutate a byte in the merkle branch (not the parity/leaf-version byte,
        // which would be caught by decoding; the builder already guarantees the
        // committed artifact decodes).
        cb[n - 1] ^= 0x01;
        let cbd = ControlBlock::decode(&cb).expect("decode mutated control block");
        assert!(
            !cbd.verify_taproot_commitment(&secp, tree.output_key.to_x_only_public_key(), &sc,),
            "flipped control block (script unchanged) must NOT verify"
        );

        // Both mutations together must also fail.
        let mut both = l.control_block.clone();
        both[n - 1] ^= 0x01;
        let cbd = ControlBlock::decode(&both).expect("decode both-mutated control block");
        assert!(
            !cbd.verify_taproot_commitment(
                &secp,
                tree.output_key.to_x_only_public_key(),
                &ScriptBuf::from_bytes(script_mut),
            ),
            "flipped script+control block must NOT verify"
        );
    }
}

#[test]
fn shuffled_permutations_are_byte_identical() {
    let (_, _, _, gold_leaves) = parse_tree(5);
    let mut specs: Vec<TapLeafSpec> = gold_leaves
        .iter()
        .map(|(role, script, _, _)| TapLeafSpec {
            role: role.clone(),
            script: ScriptBuf::from_bytes(script.clone()),
        })
        .collect();
    let reference = build_deterministic_taproot(specs.clone()).expect("build");
    let ref_output = hex(&reference.output_key.serialize());
    let ref_root = hex(&reference.merkle_root.to_byte_array());
    let ref_spk = hex(reference.script_pubkey.as_bytes());

    let mut seed = 0x9e3779b97f4a7c15u64;
    let mut shuffled = 0;
    for _ in 0..40 {
        for i in (1..specs.len()).rev() {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let j = ((seed >> 33) as usize) % (i + 1);
            specs.swap(i, j);
        }
        let t = build_deterministic_taproot(specs.clone()).expect("build");
        assert_eq!(hex(&t.output_key.serialize()), ref_output);
        assert_eq!(hex(&t.merkle_root.to_byte_array()), ref_root);
        assert_eq!(hex(t.script_pubkey.as_bytes()), ref_spk);
        for (a, b) in t.leaves.iter().zip(reference.leaves.iter()) {
            assert_eq!(hex(&a.control_block), hex(&b.control_block));
            assert_eq!(
                hex(&a.tapleaf_hash.to_byte_array()),
                hex(&b.tapleaf_hash.to_byte_array())
            );
        }
        shuffled += 1;
    }
    assert!(shuffled >= 25, "at least 25 permutations exercised");
}

#[test]
fn control_block_parity_and_version_are_sane() {
    let (_, _, _, gold_leaves) = parse_tree(5);
    let specs: Vec<TapLeafSpec> = gold_leaves
        .iter()
        .map(|(role, script, _, _)| TapLeafSpec {
            role: role.clone(),
            script: ScriptBuf::from_bytes(script.clone()),
        })
        .collect();
    let tree = build_deterministic_taproot(specs).expect("build");
    for l in &tree.leaves {
        let cb = ControlBlock::decode(&l.control_block).expect("decode");
        // First byte = parity | 0xc0 (tapscript leaf version).
        assert_eq!(l.control_block[0] & 0xfe, 0xc0);
        assert_eq!(cb.leaf_version, LeafVersion::TapScript);
        // Internal key embedded in control block must equal the NUMS key.
        assert_eq!(cb.internal_key, nums_internal_key().unwrap());
    }
}
