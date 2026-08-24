//! Deterministic Taproot tree/control-block construction for the vault
//! (DESIGN.md §8.4, §11.5).
//!
//! A fixed, documented BIP-341 NUMS internal key (no known discrete logarithm)
//! is used so that no key-path spend is available and script-path spends are
//! deterministic. Leaves are sorted into a canonical role order and balanced
//! deterministically (split `floor(n/2)` left / remainder right), never with
//! probability/Huffman tie behavior. Every returned control block is verified
//! against the returned output key before being handed out.
//!
//! No API in this module accepts, derives, or returns an internal private key.

use bitcoin::blockdata::opcodes::all::OP_PUSHNUM_1;
use bitcoin::blockdata::script::Builder;
use bitcoin::key::{Secp256k1, XOnlyPublicKey};
use bitcoin::taproot::{LeafVersion, TaprootBuilder};
use bitcoin::ScriptBuf;

/// Maximum number of leaves permitted in one deterministic Taproot tree.
pub const MAX_TAPROOT_LEAVES: usize = 128;

/// The fixed BIP-341 NUMS internal key (DESIGN.md §8.4). This is the documented
/// point from BIP-341 with no known discrete logarithm; no key-path spend is
/// intentionally available. There is deliberately no corresponding secret key.
pub const NUMS_INTERNAL_KEY_BYTES: [u8; 32] = [
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
];

/// Canonical role of a Taproot leaf. `Ord` follows the canonical ordering rule:
/// Begin, then Advance by numeric stage index, then Cancel by UTF-8 bytewise
/// authority ID.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum TapLeafRole {
    /// The single begin-withdrawal leaf.
    Begin,
    /// One advance leaf per cooling stage.
    Advance { stage_index: u16 },
    /// One cancel leaf per cancel authority.
    Cancel { authority_id: String },
}

/// A user-supplied leaf specification: its canonical role plus its script bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TapLeafSpec {
    /// Canonical role.
    pub role: TapLeafRole,
    /// The leaf script (built from the templates in [`crate::scripts`]).
    pub script: bitcoin::ScriptBuf,
}

/// The per-leaf commitment produced by a deterministic tree build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TapLeafCommitment {
    /// Canonical role.
    pub role: TapLeafRole,
    /// The leaf script.
    pub script: bitcoin::ScriptBuf,
    /// The tapleaf hash (`sha256(0xc0 || script)`).
    pub tapleaf_hash: bitcoin::taproot::TapLeafHash,
    /// The serialized control block proving this script under `output_key`.
    pub control_block: Vec<u8>,
}

/// A fully built deterministic Taproot output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeterministicTaproot {
    /// The fixed NUMS internal key.
    pub internal_key: bitcoin::key::XOnlyPublicKey,
    /// The tweaked output key (P2TR address key).
    pub output_key: bitcoin::key::TweakedPublicKey,
    /// The Taproot merkle root (always present: at least one leaf is required).
    pub merkle_root: bitcoin::taproot::TapNodeHash,
    /// The P2TR scriptPubKey (`OP_1 <32-byte output key>`).
    pub script_pubkey: bitcoin::ScriptBuf,
    /// Per-leaf commitments, in canonical role order.
    pub leaves: Vec<TapLeafCommitment>,
}

/// Errors produced while building a deterministic Taproot tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaprootBuildError {
    /// No leaves were supplied; at least one is required.
    NoLeaves,
    /// More than [`MAX_TAPROOT_LEAVES`] leaves were supplied.
    TooManyLeaves { count: usize, maximum: usize },
    /// A cancel leaf had an empty authority ID.
    EmptyAuthorityId,
    /// Two leaves shared the exact same canonical role.
    DuplicateRole,
    /// Two leaves had byte-identical scripts.
    DuplicateScript,
    /// The fixed NUMS key bytes failed to parse as a valid secp256k1 x-coordinate.
    InvalidNumsKey,
    /// An internal rust-bitcoin builder error (e.g. impossible depth).
    BuilderFailure,
    /// rust-bitcoin did not return a control block for a built leaf.
    MissingControlBlock,
}

/// Return the fixed BIP-341 NUMS internal key.
pub fn nums_internal_key() -> Result<bitcoin::key::XOnlyPublicKey, TaprootBuildError> {
    XOnlyPublicKey::from_slice(&NUMS_INTERNAL_KEY_BYTES)
        .map_err(|_| TaprootBuildError::InvalidNumsKey)
}

/// Assign each leaf (in canonical order) its depth-from-root under the
/// deterministic split rule: recursively split `floor(n/2)` leaves left and the
/// remainder right until one leaf remains.
fn assign_depths(depths: &mut [u8], lo: usize, hi: usize, depth: u8) {
    let n = hi - lo;
    debug_assert!(n >= 1);
    if n == 1 {
        depths[lo] = depth;
        return;
    }
    let left = n / 2;
    assign_depths(depths, lo, lo + left, depth + 1);
    assign_depths(depths, lo + left, hi, depth + 1);
}

/// Build the P2TR scriptPubKey for an output key: `OP_1 <0x20 32-byte key>`.
fn p2tr_script_pubkey(output_key: &bitcoin::key::TweakedPublicKey) -> ScriptBuf {
    Builder::new()
        .push_opcode(OP_PUSHNUM_1)
        .push_slice(output_key.serialize())
        .into_script()
}

/// Build a deterministic Taproot output from the given leaves.
///
/// Leaves are validated (non-empty, bounded, no empty authority IDs, no
/// duplicate roles or duplicate scripts), sorted into canonical role order, then
/// balanced deterministically. The resulting explicit leaf depths are fed into
/// [`TaprootBuilder`] in the canonical (right-first DFS / reverse) order so the
/// builder reconstructs exactly the split-rule tree without any Huffman/weight
/// behavior. Every returned control block is independently verified against the
/// output key.
pub fn build_deterministic_taproot(
    leaves: Vec<TapLeafSpec>,
) -> Result<DeterministicTaproot, TaprootBuildError> {
    if leaves.is_empty() {
        return Err(TaprootBuildError::NoLeaves);
    }
    if leaves.len() > MAX_TAPROOT_LEAVES {
        return Err(TaprootBuildError::TooManyLeaves {
            count: leaves.len(),
            maximum: MAX_TAPROOT_LEAVES,
        });
    }
    for leaf in &leaves {
        if let TapLeafRole::Cancel { authority_id } = &leaf.role {
            if authority_id.is_empty() {
                return Err(TaprootBuildError::EmptyAuthorityId);
            }
        }
    }

    // Duplicate scripts: byte-identical script bodies are ambiguous in a proof.
    for i in 0..leaves.len() {
        for j in (i + 1)..leaves.len() {
            if leaves[i].script.as_bytes() == leaves[j].script.as_bytes() {
                return Err(TaprootBuildError::DuplicateScript);
            }
        }
    }

    // Canonical role order: Begin < Advance(stage_index) < Cancel(authority_id).
    let mut sorted = leaves;
    sorted.sort_by(|a, b| a.role.cmp(&b.role));
    for w in sorted.windows(2) {
        if w[0].role == w[1].role {
            return Err(TaprootBuildError::DuplicateRole);
        }
    }

    let n = sorted.len();
    let mut depths = vec![0u8; n];
    assign_depths(&mut depths, 0, n, 0);

    let secp = Secp256k1::verification_only();
    let internal_key = nums_internal_key()?;

    // Feed the explicit leaf depths into the builder in canonical depth-first
    // (pre-order) order. The canonical role order is exactly the DFS pre-order
    // of the split-rule tree, so the builder's stack collapses into precisely
    // the split-rule tree — never using probability/Huffman weight behavior.
    let mut builder = TaprootBuilder::new();
    for i in 0..n {
        builder = builder
            .add_leaf_with_ver(depths[i], sorted[i].script.clone(), LeafVersion::TapScript)
            .map_err(|_| TaprootBuildError::BuilderFailure)?;
    }
    let spend_info = builder
        .finalize(&secp, internal_key)
        .map_err(|_| TaprootBuildError::BuilderFailure)?;

    let output_key = spend_info.output_key();
    let merkle_root = spend_info
        .merkle_root()
        .ok_or(TaprootBuildError::BuilderFailure)?;
    let script_pubkey = p2tr_script_pubkey(&output_key);

    let mut commitments = Vec::with_capacity(n);
    for leaf in &sorted {
        let tapleaf_hash =
            bitcoin::taproot::TapLeafHash::from_script(&leaf.script, LeafVersion::TapScript);
        let control_block = spend_info
            .control_block(&(leaf.script.clone(), LeafVersion::TapScript))
            .ok_or(TaprootBuildError::MissingControlBlock)?;
        // Independent verification: every control block must prove its script
        // under the returned output key before we expose it.
        if !control_block.verify_taproot_commitment(
            &secp,
            output_key.to_x_only_public_key(),
            &leaf.script,
        ) {
            return Err(TaprootBuildError::BuilderFailure);
        }
        commitments.push(TapLeafCommitment {
            role: leaf.role.clone(),
            script: leaf.script.clone(),
            tapleaf_hash,
            control_block: control_block.serialize(),
        });
    }

    Ok(DeterministicTaproot {
        internal_key,
        output_key,
        merkle_root,
        script_pubkey,
        leaves: commitments,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scripts::OP_CHECKTEMPLATEVERIFY_BYTE;
    use bitcoin::hashes::Hash;
    use bitcoin::taproot::ControlBlock;

    /// A leaf with a single script byte `b` (plus the CTV byte). Distinct roles
    /// must be given distinct `b` values so the duplicate-script check never
    /// fires accidentally.
    fn spec(role: TapLeafRole, b: u8) -> TapLeafSpec {
        TapLeafSpec {
            role,
            script: ScriptBuf::from_bytes(vec![b, OP_CHECKTEMPLATEVERIFY_BYTE]),
        }
    }

    fn begin() -> TapLeafSpec {
        spec(TapLeafRole::Begin, 0x01)
    }
    fn advance(stage_index: u16) -> TapLeafSpec {
        spec(
            TapLeafRole::Advance { stage_index },
            0x20 + stage_index as u8,
        )
    }
    fn cancel(id: &str, b: u8) -> TapLeafSpec {
        spec(
            TapLeafRole::Cancel {
                authority_id: id.to_string(),
            },
            b,
        )
    }

    #[test]
    fn nums_key_parses_and_matches_bip341() {
        let key = nums_internal_key().expect("NUMS key must parse");
        assert_eq!(key.serialize(), NUMS_INTERNAL_KEY_BYTES);
    }

    #[test]
    fn empty_input_is_error() {
        assert_eq!(
            build_deterministic_taproot(vec![]),
            Err(TaprootBuildError::NoLeaves)
        );
    }

    #[test]
    fn oversized_input_is_error() {
        let mut leaves = Vec::new();
        for i in 0..=MAX_TAPROOT_LEAVES {
            leaves.push(advance(i as u16));
        }
        assert_eq!(
            build_deterministic_taproot(leaves),
            Err(TaprootBuildError::TooManyLeaves {
                count: MAX_TAPROOT_LEAVES + 1,
                maximum: MAX_TAPROOT_LEAVES
            })
        );
    }

    #[test]
    fn empty_authority_is_error() {
        let leaves = vec![begin(), cancel("", 0x05)];
        assert_eq!(
            build_deterministic_taproot(leaves),
            Err(TaprootBuildError::EmptyAuthorityId)
        );
    }

    #[test]
    fn duplicate_role_is_error() {
        // Same authority role, distinct scripts -> duplicate role.
        let leaves = vec![cancel("a", 0x01), cancel("b", 0x02), cancel("a", 0x03)];
        assert_eq!(
            build_deterministic_taproot(leaves),
            Err(TaprootBuildError::DuplicateRole)
        );
        // Same stage role, distinct scripts -> duplicate role.
        let leaves = vec![
            spec(TapLeafRole::Advance { stage_index: 1 }, 0x21),
            spec(TapLeafRole::Advance { stage_index: 2 }, 0x22),
            spec(TapLeafRole::Advance { stage_index: 1 }, 0x23),
        ];
        assert_eq!(
            build_deterministic_taproot(leaves),
            Err(TaprootBuildError::DuplicateRole)
        );
    }

    #[test]
    fn duplicate_script_is_error() {
        // Same script bytes but distinct roles -> duplicate script.
        let leaves = vec![
            TapLeafSpec {
                role: TapLeafRole::Begin,
                script: ScriptBuf::from_bytes(vec![0x99]),
            },
            TapLeafSpec {
                role: TapLeafRole::Cancel {
                    authority_id: "x".into(),
                },
                script: ScriptBuf::from_bytes(vec![0x99]),
            },
        ];
        assert_eq!(
            build_deterministic_taproot(leaves),
            Err(TaprootBuildError::DuplicateScript)
        );
    }

    #[test]
    fn canonical_order_is_respected() {
        let leaves = vec![
            cancel("zz", 0x50),
            cancel("aa", 0x51),
            advance(2),
            begin(),
            advance(1),
        ];
        let tree = build_deterministic_taproot(leaves).expect("valid");
        let roles: Vec<&TapLeafRole> = tree.leaves.iter().map(|l| &l.role).collect();
        assert_eq!(
            roles,
            vec![
                &TapLeafRole::Begin,
                &TapLeafRole::Advance { stage_index: 1 },
                &TapLeafRole::Advance { stage_index: 2 },
                &TapLeafRole::Cancel {
                    authority_id: "aa".into()
                },
                &TapLeafRole::Cancel {
                    authority_id: "zz".into()
                },
            ]
        );
    }

    #[test]
    fn all_tree_sizes_build_and_verify() {
        // Every leaf count 1..=128 must build, produce a merkle root, and every
        // control block must verify against the output key.
        let secp = Secp256k1::verification_only();
        for n in 1..=MAX_TAPROOT_LEAVES {
            let mut leaves = vec![begin()];
            for i in 1..n {
                leaves.push(advance(i as u16));
            }
            let tree = build_deterministic_taproot(leaves).expect("build");
            assert_eq!(tree.leaves.len(), n);
            assert!(tree.merkle_root.as_byte_array().iter().any(|&b| b != 0));
            for leaf in &tree.leaves {
                // Re-serialize the control block and re-verify.
                let cb = ControlBlock::decode(&leaf.control_block).expect("valid control block");
                assert!(
                    cb.verify_taproot_commitment(
                        &secp,
                        tree.output_key.to_x_only_public_key(),
                        &leaf.script
                    ),
                    "control block for {n} leaves must verify"
                );
            }
        }
    }

    #[test]
    fn permutations_are_byte_identical() {
        // Shuffle the same five leaves and require identical output.
        let mut base = vec![
            begin(),
            advance(1),
            advance(2),
            cancel("a", 0x50),
            cancel("b", 0x51),
        ];
        let reference = build_deterministic_taproot(base.clone()).expect("build");
        let mut seed = 42u64;
        for _ in 0..50 {
            // deterministic Fisher-Yates
            for i in (1..base.len()).rev() {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let j = (seed >> 33) as usize % (i + 1);
                base.swap(i, j);
            }
            let tree = build_deterministic_taproot(base.clone()).expect("build");
            assert_eq!(tree.output_key, reference.output_key);
            assert_eq!(tree.merkle_root, reference.merkle_root);
            assert_eq!(tree.script_pubkey, reference.script_pubkey);
            for (a, b) in tree.leaves.iter().zip(reference.leaves.iter()) {
                assert_eq!(a.tapleaf_hash, b.tapleaf_hash);
                assert_eq!(a.control_block, b.control_block);
            }
        }
    }

    #[test]
    fn script_pubkey_is_p2tr_shape() {
        let tree = build_deterministic_taproot(vec![begin()]).expect("build");
        let b = tree.script_pubkey.as_bytes();
        assert_eq!(b[0], 0x51); // OP_1
        assert_eq!(b[1], 0x20);
        assert_eq!(&b[2..34], &tree.output_key.serialize());
        assert_eq!(b.len(), 34);
    }

    #[test]
    fn single_leaf_merkle_root_is_leaf_hash() {
        let tree = build_deterministic_taproot(vec![begin()]).expect("build");
        let leaf_hash = tree.leaves[0].tapleaf_hash;
        assert_eq!(tree.merkle_root.to_byte_array(), leaf_hash.to_byte_array());
        // Single-leaf control block has empty merkle branch (33 bytes total).
        assert_eq!(tree.leaves[0].control_block.len(), 33);
    }
}
