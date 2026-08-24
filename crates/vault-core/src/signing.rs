//! BIP-341 Taproot signing (script-path over the Task 009 leaves and key-path
//! over wallet-derived P2TR fee sources) and witness finalization (Task 011).
//!
//! The signer is an abstraction ([`TaprootSigner`]) so the same signing
//! procedures run over opaque wallet-derived signers ([`crate::keys::DerivedSigner`])
//! and over raw fixed test secrets ([`RawKeySigner`], which is exactly how the
//! Task 009 golden graph — whose policy keys are raw fixed test secrets — is
//! signed). `vault-core` uses no randomness, so BIP-340 signing takes the
//! no-aux-rand path and every signature is a pure function of (key, sighash).
//! The only signing call anywhere is `Secp256k1::sign_schnorr_no_aux_rand`; no
//! code path here calls aux-rand signing, `rand`, or `Keypair::new`.
//!
//! ## Script-path procedure (frozen)
//!
//! Sign a transaction template by its compiled transition kind (never by
//! vector index), decode the compiled bytes exactly, parse the frozen leaf
//! template, sign the BIP-341 `SIGHASH_DEFAULT` script-path sighash with the
//! untweaked key, verify immediately, and finalize the witness to exactly
//! `[signature(64), leaf script, control block]` — three items, no annex. CTV
//! commits to everything except the witness, so signing never changes a txid.
//!
//! This witness-stack layout is the same layout Task 008's accepted cases
//! already prove a real node accepts (`[sig, script, control]`, exactly three
//! items, no annex). The two paths cannot drift silently without someone
//! noticing: this module's `SCRIPT_PATH_WITNESS_ITEMS == 3` and the ctv
//! conformance helper's accepted witnesses are asserted to have exactly three
//! items by its harness.
//!
//! ## Key-path procedure (frozen)
//!
//! The P2A CPFP child spends wallet-derived BIP-86 P2TR fee sources with a
//! single 64-byte `SIGHASH_DEFAULT` key-path witness item per fee input and an
//! empty P2A witness (input 0 is keyless and anyone-can-spend). The key is
//! tweaked by `None` (the BIP-86 key-path-only tweak) and every signature is
//! verified against the tweaked output key before it escapes.

use bitcoin::amount::Amount;
use bitcoin::hashes::Hash;
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{LeafVersion, TapLeafHash};
use bitcoin::{
    consensus, key::XOnlyPublicKey, secp256k1::Secp256k1, ScriptBuf, Transaction, Txid, Witness,
};

use crate::bip119::default_check_template_preimage;
use crate::fees::{
    transaction_vsize, transaction_weight_wu, MAX_P2A_CHILD_VSIZE, P2A_SCRIPT_PUBKEY_BYTES,
    STANDARD_P2A_VALUE_SAT, STANDARD_P2A_VOUT,
};
use crate::graph::{
    AuthorityId, CompiledTwoStageGraph, GraphTransaction, LeafRole, StageId, StateId,
    TransitionKind,
};
use crate::package::{validate_parent_child_package, P2aChildPlan};

/// The length (bytes) of a BIP-340 Schnorr signature.
pub const TAPROOT_SIGNATURE_LEN: usize = 64;
/// The exact number of witness items in a finalized script-path witness stack.
pub const SCRIPT_PATH_WITNESS_ITEMS: usize = 3;
/// The executing input index of every vault transition template.
pub const EXECUTING_INPUT_INDEX: u32 = 0;

// ---------------------------------------------------------------------------
// Abstract signer interface (DESIGN.md §17.1).
// ---------------------------------------------------------------------------

/// A typed error from an opaque signer. Carries public data only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerError {
    /// The supplied 32-byte secret is not a valid secp256k1 scalar.
    InvalidSecretKey,
}

impl core::fmt::Display for SignerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SignerError::InvalidSecretKey => write!(f, "invalid secret key"),
        }
    }
}

impl std::error::Error for SignerError {}

/// DESIGN.md §17.1's abstract signer interface.
pub trait TaprootSigner {
    /// The signer's untweaked x-only public key.
    fn x_only_public_key(&self) -> XOnlyPublicKey;

    /// BIP-341 script-path: sign the sighash with the untweaked key, returning
    /// exactly 64 bytes.
    fn sign_script_path(&self, sighash: [u8; 32]) -> Result<[u8; 64], SignerError>;

    /// BIP-341 key-path: sign with the key tweaked by `merkle_root` (`None`
    /// for the BIP-86 key-path-only tweak), returning exactly 64 bytes.
    fn sign_key_path(
        &self,
        sighash: [u8; 32],
        merkle_root: Option<bitcoin::taproot::TapNodeHash>,
    ) -> Result<[u8; 64], SignerError>;
}

/// An opaque signer over a raw 32-byte secret (test secrets and the Task 009
/// golden graph's fixed policy keys).
pub struct RawKeySigner {
    x_only: XOnlyPublicKey,
    keypair: bitcoin::secp256k1::Keypair,
}

impl core::fmt::Debug for RawKeySigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Emits exactly the type name plus the x-only public key and nothing
        // else; never any private-key byte.
        write!(f, "RawKeySigner({})", hex(&self.x_only.serialize()))
    }
}

impl RawKeySigner {
    /// Construct a signer from a raw 32-byte secret. Invalid scalars are a
    /// typed rejection.
    pub fn from_secret_bytes(secret: &[u8; 32]) -> Result<Self, SignerError> {
        let secp = Secp256k1::new();
        let keypair = bitcoin::secp256k1::Keypair::from_seckey_slice(&secp, secret)
            .map_err(|_| SignerError::InvalidSecretKey)?;
        let x_only = keypair.x_only_public_key().0;
        Ok(RawKeySigner { x_only, keypair })
    }
}

impl TaprootSigner for RawKeySigner {
    fn x_only_public_key(&self) -> XOnlyPublicKey {
        self.x_only
    }

    fn sign_script_path(&self, sighash: [u8; 32]) -> Result<[u8; 64], SignerError> {
        let secp = Secp256k1::new();
        let message = bitcoin::secp256k1::Message::from_digest(sighash);
        let sig = secp.sign_schnorr_no_aux_rand(&message, &self.keypair);
        Ok(sig.serialize())
    }

    fn sign_key_path(
        &self,
        sighash: [u8; 32],
        merkle_root: Option<bitcoin::taproot::TapNodeHash>,
    ) -> Result<[u8; 64], SignerError> {
        use bitcoin::key::TapTweak;
        let secp = Secp256k1::new();
        let tweaked = self.keypair.tap_tweak(&secp, merkle_root).to_keypair();
        let message = bitcoin::secp256k1::Message::from_digest(sighash);
        let sig = secp.sign_schnorr_no_aux_rand(&message, &tweaked);
        Ok(sig.serialize())
    }
}

// ---------------------------------------------------------------------------
// Script-path signing.
// ---------------------------------------------------------------------------

/// A fully finalized, consensus-encoded script-path spend of one graph leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedTransition {
    /// The state whose output this transaction spends.
    pub state: StateId,
    /// The leaf role whose script authorizes this spend.
    pub leaf_role: LeafRole,
    /// The transition kind this leaf commits to.
    pub kind: TransitionKind,
    /// The signed transaction (witness finalized).
    pub signed_tx: Transaction,
    /// The signed transaction's consensus serialization (hex).
    pub signed_consensus_hex: String,
    /// The witness-independent txid of the signed transaction (identical to
    /// the compiled transition's txid by construction).
    pub txid: Txid,
    /// The tapleaf hash of the leaf used.
    pub tapleaf_hash: [u8; 32],
    /// The BIP-341 script-path sighash (SIGHASH_DEFAULT).
    pub sighash: [u8; 32],
    /// The 64-byte BIP-340 signature.
    pub signature: [u8; 64],
    /// The final witness items (exactly three: signature, leaf script, control
    /// block).
    pub witness_items: Vec<Vec<u8>>,
    /// The witness stack's weight contribution (`compact_size(3) + ...`).
    pub witness_weight_wu: u64,
    /// The signed transaction's consensus weight (`unsigned + 2 + witness`).
    pub signed_weight_wu: u64,
    /// The signed transaction's integer vsize (through `vault_core::fees`).
    pub signed_vsize: u64,
}

/// A typed error from script-path signing. Every variant names the offending
/// state, leaf role, transition kind, or input index; there is no stringly
/// typed catch-all, no `unwrap`, no `expect`, and no panic path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigningError {
    /// The `(state, leaf_role)` pair is outside the frozen table (or the leaf
    /// role is absent from the state).
    LeafNotPresentInState {
        /// The state.
        state: StateId,
        /// The leaf role.
        leaf_role: LeafRole,
    },
    /// The compiled graph has no transition for the frozen kind.
    TransitionNotPresent {
        /// The state.
        state: StateId,
        /// The transition kind.
        kind: TransitionKind,
    },
    /// The transition's `unsigned_consensus_hex` does not re-hash to its
    /// recorded `txid`.
    TransitionBytesInconsistent {
        /// The transition kind.
        kind: TransitionKind,
    },
    /// The leaf script is not one of the two frozen template shapes, or its
    /// pushed template hash disagrees with the leaf's recorded one, or its
    /// pushed key is not a valid x-only key.
    LeafScriptMalformed {
        /// The state.
        state: StateId,
        /// The leaf role.
        leaf_role: LeafRole,
    },
    /// The signer's key does not equal the leaf's pushed key; rejected before
    /// any signature exists.
    LeafKeyMismatch {
        /// The state.
        state: StateId,
        /// The leaf role.
        leaf_role: LeafRole,
        /// The leaf's expected key.
        expected: [u8; 32],
        /// The signer's provided key.
        provided: [u8; 32],
    },
    /// The recomputed tapleaf hash of the leaf script disagrees with the
    /// leaf's recorded tapleaf hash.
    TapleafHashMismatch {
        /// The state.
        state: StateId,
        /// The leaf role.
        leaf_role: LeafRole,
    },
    /// The leaf's serialized control block is not `33 + 32k` bytes (one
    /// leaf-version byte + 32-byte internal key + `k` 32-byte merkle branch
    /// nodes), so it cannot be a valid BIP-341 control block.
    ControlBlockMalformed {
        /// The state.
        state: StateId,
        /// The leaf role.
        leaf_role: LeafRole,
        /// The observed length.
        length: usize,
    },
    /// The BIP-341 sighash computation failed.
    SighashFailure {
        /// The state.
        state: StateId,
        /// The leaf role.
        leaf_role: LeafRole,
    },
    /// The freshly produced signature failed immediate verification against
    /// the leaf key.
    SignatureVerificationFailed {
        /// The state.
        state: StateId,
        /// The leaf role.
        leaf_role: LeafRole,
    },
    /// Signing changed the transaction's txid (a witness mutation leaked into
    /// a committed field). Should be unreachable by construction.
    TxidChanged {
        /// The transition kind.
        kind: TransitionKind,
    },
    /// The finalized witness weight disagrees with the compiler's prediction.
    WitnessWeightMismatch {
        /// The state.
        state: StateId,
        /// The leaf role.
        leaf_role: LeafRole,
        /// The predicted weight.
        expected_wu: u64,
        /// The observed weight.
        actual_wu: u64,
    },
    /// The signed weight disagrees with `unsigned + 2 + witness`.
    SignedWeightMismatch {
        /// The state.
        state: StateId,
        /// The leaf role.
        leaf_role: LeafRole,
        /// The predicted weight.
        expected_wu: u64,
        /// The observed weight.
        actual_wu: u64,
    },
    /// Signing perturbed a field BIP-119 commits to.
    CtvDisturbed {
        /// The state.
        state: StateId,
        /// The leaf role.
        leaf_role: LeafRole,
    },
}

impl core::fmt::Display for SigningError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SigningError::LeafNotPresentInState { state, leaf_role } => write!(
                f,
                "leaf {} is not present in state {}",
                leaf_role.as_str(),
                state.as_str()
            ),
            SigningError::TransitionNotPresent { state, kind } => write!(
                f,
                "transition {} not present for state {}",
                kind.as_str(),
                state.as_str()
            ),
            SigningError::TransitionBytesInconsistent { kind } => {
                write!(f, "transition {} bytes do not re-hash to its txid", kind.as_str())
            }
            SigningError::LeafScriptMalformed { state, leaf_role } => write!(
                f,
                "malformed leaf script for {} in state {}",
                leaf_role.as_str(),
                state.as_str()
            ),
            SigningError::LeafKeyMismatch {
                state,
                leaf_role,
                expected,
                provided,
            } => write!(
                f,
                "leaf key mismatch for {} in state {}: expected {} provided {}",
                leaf_role.as_str(),
                state.as_str(),
                hex(expected),
                hex(provided)
            ),
            SigningError::TapleafHashMismatch { state, leaf_role } => write!(
                f,
                "tapleaf hash mismatch for {} in state {}",
                leaf_role.as_str(),
                state.as_str()
            ),
            SigningError::ControlBlockMalformed {
                state,
                leaf_role,
                length,
            } => write!(
                f,
                "control block of length {length} for {} in state {} is not 33 + 32k",
                leaf_role.as_str(),
                state.as_str()
            ),
            SigningError::SighashFailure { state, leaf_role } => write!(
                f,
                "sighash failure for {} in state {}",
                leaf_role.as_str(),
                state.as_str()
            ),
            SigningError::SignatureVerificationFailed { state, leaf_role } => write!(
                f,
                "signature verification failed for {} in state {}",
                leaf_role.as_str(),
                state.as_str()
            ),
            SigningError::TxidChanged { kind } => {
                write!(f, "signing changed the {} txid", kind.as_str())
            }
            SigningError::WitnessWeightMismatch {
                state,
                leaf_role,
                expected_wu,
                actual_wu,
            } => write!(
                f,
                "witness weight mismatch for {} in state {}: expected {expected_wu} wu, got {actual_wu} wu",
                leaf_role.as_str(),
                state.as_str()
            ),
            SigningError::SignedWeightMismatch {
                state,
                leaf_role,
                expected_wu,
                actual_wu,
            } => write!(
                f,
                "signed weight mismatch for {} in state {}: expected {expected_wu} wu, got {actual_wu} wu",
                leaf_role.as_str(),
                state.as_str()
            ),
            SigningError::CtvDisturbed { state, leaf_role } => write!(
                f,
                "signing perturbed a CTV-committed field for {} in state {}",
                leaf_role.as_str(),
                state.as_str()
            ),
        }
    }
}

impl std::error::Error for SigningError {}

/// The frozen `(state, leaf_role) -> TransitionKind` table.
///
/// Any pair outside it is [`SigningError::LeafNotPresentInState`].
fn kind_for(state: StateId, leaf_role: &LeafRole) -> Result<TransitionKind, SigningError> {
    match (state, leaf_role) {
        (StateId::Protected, LeafRole::Begin) => Ok(TransitionKind::Begin),
        (
            StateId::Protected,
            LeafRole::Cancel {
                authority: AuthorityId::Phone,
            },
        ) => Ok(TransitionKind::PanicProtected),
        (
            StateId::Protected,
            LeafRole::Cancel {
                authority: AuthorityId::Guardian,
            },
        ) => Ok(TransitionKind::PanicProtected),
        (
            StateId::Cooling1,
            LeafRole::Advance {
                stage: StageId::Cooling1,
            },
        ) => Ok(TransitionKind::AdvanceCooling1),
        (
            StateId::Cooling1,
            LeafRole::Cancel {
                authority: AuthorityId::Phone,
            },
        ) => Ok(TransitionKind::PanicCooling1),
        (
            StateId::Cooling1,
            LeafRole::Cancel {
                authority: AuthorityId::Guardian,
            },
        ) => Ok(TransitionKind::PanicCooling1),
        (
            StateId::Cooling2,
            LeafRole::Advance {
                stage: StageId::Cooling2,
            },
        ) => Ok(TransitionKind::AdvanceCooling2),
        (
            StateId::Cooling2,
            LeafRole::Cancel {
                authority: AuthorityId::Phone,
            },
        ) => Ok(TransitionKind::PanicCooling2),
        (
            StateId::Cooling2,
            LeafRole::Cancel {
                authority: AuthorityId::Guardian,
            },
        ) => Ok(TransitionKind::PanicCooling2),
        _ => Err(SigningError::LeafNotPresentInState {
            state,
            leaf_role: leaf_role.clone(),
        }),
    }
}

/// Look up a compiled state record by its stable id.
fn state_record(
    graph: &CompiledTwoStageGraph,
    state: StateId,
) -> Result<&crate::graph::GraphState, SigningError> {
    match state {
        StateId::Protected => Ok(&graph.protected),
        StateId::Cooling1 => Ok(&graph.cooling1),
        StateId::Cooling2 => Ok(&graph.cooling2),
    }
}

/// Strictly parse one of the two frozen leaf template shapes and extract the
/// pushed x-only key and template hash.
///
/// * begin / cancel: `20 <32-byte key> ad 20 <32-byte hash> b3` (68 bytes);
/// * advance: `<minimal positive CScriptNum push> b2 75 20 <32-byte key> ad 20
///   <32-byte hash> b3`.
///
/// The shape must match the leaf role (begin/cancel vs advance). Anything else
/// is malformed.
fn parse_leaf_script(
    script: &bitcoin::ScriptBuf,
    leaf_role: &LeafRole,
) -> Result<(XOnlyPublicKey, [u8; 32]), ()> {
    let b = script.as_bytes();
    let len = b.len();
    // The shared tail is `ad 20 <32-byte hash> b3` in both shapes.
    if len < 35 {
        return Err(());
    }
    if b[len - 1] != 0xb3 {
        return Err(());
    }
    if b[len - 34] != 0x20 {
        return Err(());
    }
    if b[len - 35] != 0xad {
        return Err(());
    }
    let hash: [u8; 32] = b[len - 33..len - 1].try_into().map_err(|_| ())?;
    // The key push `20 <32-byte key>` precedes the tail.
    if len < 68 || b[len - 68] != 0x20 {
        return Err(());
    }
    let key_bytes: [u8; 32] = b[len - 67..len - 35].try_into().map_err(|_| ())?;
    let key = XOnlyPublicKey::from_slice(&key_bytes).map_err(|_| ())?;

    let prefix = &b[..len - 68];
    match leaf_role {
        LeafRole::Advance { .. } => {
            // advance: `<minimal positive CScriptNum push> b2 75` then the key.
            if prefix.len() < 2 {
                return Err(());
            }
            if prefix[prefix.len() - 2] != 0xb2 || prefix[prefix.len() - 1] != 0x75 {
                return Err(());
            }
            validate_delay_push(&prefix[..prefix.len() - 2])?;
        }
        LeafRole::Begin | LeafRole::Cancel { .. } => {
            // begin/cancel: nothing before the key push.
            if !prefix.is_empty() {
                return Err(());
            }
        }
    }
    Ok((key, hash))
}

/// Validate a minimal positive CScriptNum push for the frozen `u16` advance
/// delay: either `OP_1..=OP_16` (0x51..=0x60) or a 1-3 byte data push whose
/// bytes are a minimal positive CScriptNum.
fn validate_delay_push(push: &[u8]) -> Result<(), ()> {
    if push.is_empty() {
        return Err(());
    }
    if (0x51..=0x60).contains(&push[0]) {
        return Ok(());
    }
    let op = push[0] as usize;
    if !(0x01..=0x4b).contains(&op) || push.len() != 1 + op {
        return Err(());
    }
    let data = &push[1..];
    if data.is_empty() || data.len() > 3 {
        return Err(());
    }
    // Minimal positive CScriptNum: no sign bit set in the top byte, no
    // redundant leading zero byte, nonzero value.
    let last = data[data.len() - 1];
    if last & 0x80 != 0 {
        return Err(()); // negative encoding
    }
    if data.len() > 1 && last == 0x00 && (data[data.len() - 2] & 0x80) == 0 {
        return Err(()); // redundant leading zero byte
    }
    if data.iter().all(|&x| x == 0) {
        return Err(());
    }
    Ok(())
}

/// Sign one transition template in the frozen table.
///
/// `signer` must be the leaf's authority (enforced by the [`SigningError::LeafKeyMismatch`]
/// check before any signature exists); the caller chooses which key to pass.
pub fn sign_transition(
    graph: &CompiledTwoStageGraph,
    state: StateId,
    leaf_role: &LeafRole,
    signer: &dyn TaprootSigner,
) -> Result<SignedTransition, SigningError> {
    // 1. Look up the state and leaf by stable id/role.
    let state_record = state_record(graph, state)?;
    let leaf = state_record
        .leaf(leaf_role)
        .ok_or_else(|| SigningError::LeafNotPresentInState {
            state,
            leaf_role: leaf_role.clone(),
        })?;

    // 2. Look up the transition by kind, never by vector index.
    let kind = kind_for(state, leaf_role)?;
    let transition: &GraphTransaction = graph
        .transition(kind)
        .ok_or(SigningError::TransitionNotPresent { state, kind })?;

    // 3. Consensus-decode the compiled bytes and require they re-hash to the
    //    recorded txid. The signer signs exactly the compiled bytes and never
    //    rebuilds the transaction from typed fields.
    let tx_bytes = decode_hex(&transition.unsigned_consensus_hex)
        .ok_or(SigningError::TransitionBytesInconsistent { kind })?;
    let mut tx: Transaction = consensus::deserialize(&tx_bytes)
        .map_err(|_| SigningError::TransitionBytesInconsistent { kind })?;
    if tx.compute_txid() != transition.txid {
        return Err(SigningError::TransitionBytesInconsistent { kind });
    }

    // 4. Parse the leaf script strictly and extract key + template hash.
    let (leaf_key, template_hash) = parse_leaf_script(&leaf.script, leaf_role).map_err(|_| {
        SigningError::LeafScriptMalformed {
            state,
            leaf_role: leaf_role.clone(),
        }
    })?;
    if template_hash != leaf.ctv_template_hash {
        return Err(SigningError::LeafScriptMalformed {
            state,
            leaf_role: leaf_role.clone(),
        });
    }

    // 5. Require the signer's key to equal the leaf's pushed key.
    let provided = signer.x_only_public_key();
    if provided.serialize() != leaf_key.serialize() {
        return Err(SigningError::LeafKeyMismatch {
            state,
            leaf_role: leaf_role.clone(),
            expected: leaf_key.serialize(),
            provided: provided.serialize(),
        });
    }

    // 6. Recompute the tapleaf hash and require it to match, and require the
    //    control block to be a valid `33 + 32k` length.
    let recomputed_tapleaf = TapLeafHash::from_script(&leaf.script, LeafVersion::TapScript);
    if recomputed_tapleaf.to_byte_array() != leaf.tapleaf_hash {
        return Err(SigningError::TapleafHashMismatch {
            state,
            leaf_role: leaf_role.clone(),
        });
    }
    if leaf.control_block.len() < 33 || (leaf.control_block.len() - 33) % 32 != 0 {
        return Err(SigningError::ControlBlockMalformed {
            state,
            leaf_role: leaf_role.clone(),
            length: leaf.control_block.len(),
        });
    }

    // 7. Build the single prevout and compute the SIGHASH_DEFAULT script-path
    //    sighash at the executing input index (0).
    let prevout = bitcoin::TxOut {
        value: Amount::from_sat(state_record.amount_sat),
        script_pubkey: state_record.script_pubkey.clone(),
    };
    let tapleaf_hash = TapLeafHash::from_byte_array(leaf.tapleaf_hash);
    let mut cache = SighashCache::new(&tx);
    let sighash = cache
        .taproot_script_spend_signature_hash(
            EXECUTING_INPUT_INDEX as usize,
            &Prevouts::All(&[prevout]),
            tapleaf_hash,
            TapSighashType::Default,
        )
        .map_err(|_| SigningError::SighashFailure {
            state,
            leaf_role: leaf_role.clone(),
        })?;
    let sighash_bytes = sighash.to_byte_array();

    // 8. Sign with the untweaked key, no aux randomness.
    let signature = signer.sign_script_path(sighash_bytes).map_err(|_| {
        SigningError::SignatureVerificationFailed {
            state,
            leaf_role: leaf_role.clone(),
        }
    })?;

    // 9. Verify the signature immediately; no invalid signature escapes.
    let secp = Secp256k1::new();
    let message = bitcoin::secp256k1::Message::from_digest(sighash_bytes);
    let sig = bitcoin::secp256k1::schnorr::Signature::from_slice(&signature).map_err(|_| {
        SigningError::SignatureVerificationFailed {
            state,
            leaf_role: leaf_role.clone(),
        }
    })?;
    secp.verify_schnorr(&sig, &message, &leaf_key)
        .map_err(|_| SigningError::SignatureVerificationFailed {
            state,
            leaf_role: leaf_role.clone(),
        })?;

    // 10. Set the witness of input 0 to exactly three items.
    let witness_items = vec![
        signature.to_vec(),
        leaf.script.as_bytes().to_vec(),
        leaf.control_block.clone(),
    ];
    if witness_items.len() != SCRIPT_PATH_WITNESS_ITEMS {
        return Err(SigningError::WitnessWeightMismatch {
            state,
            leaf_role: leaf_role.clone(),
            expected_wu: leaf.expected_script_path_witness_weight_wu,
            actual_wu: 0,
        });
    }
    tx.input[EXECUTING_INPUT_INDEX as usize].witness = Witness::from_slice(&witness_items);
    let signed_tx = tx;

    // 11. Enforce every post-condition (each is a distinct typed error).
    if signed_tx.compute_txid() != transition.txid {
        return Err(SigningError::TxidChanged { kind });
    }

    let actual_witness_weight_wu = script_path_witness_weight_wu(&witness_items);
    if actual_witness_weight_wu != leaf.expected_script_path_witness_weight_wu {
        return Err(SigningError::WitnessWeightMismatch {
            state,
            leaf_role: leaf_role.clone(),
            expected_wu: leaf.expected_script_path_witness_weight_wu,
            actual_wu: actual_witness_weight_wu,
        });
    }

    let signed_weight_wu =
        transaction_weight_wu(&signed_tx).map_err(|_| SigningError::SignedWeightMismatch {
            state,
            leaf_role: leaf_role.clone(),
            expected_wu: transition.weight_wu + 2 + leaf.expected_script_path_witness_weight_wu,
            actual_wu: 0,
        })?;
    let expected_signed_wu = transition
        .weight_wu
        .checked_add(2)
        .and_then(|w| w.checked_add(leaf.expected_script_path_witness_weight_wu))
        .ok_or(SigningError::SignedWeightMismatch {
            state,
            leaf_role: leaf_role.clone(),
            expected_wu: transition.weight_wu + 2 + leaf.expected_script_path_witness_weight_wu,
            actual_wu: signed_weight_wu,
        })?;
    if signed_weight_wu != expected_signed_wu {
        return Err(SigningError::SignedWeightMismatch {
            state,
            leaf_role: leaf_role.clone(),
            expected_wu: expected_signed_wu,
            actual_wu: signed_weight_wu,
        });
    }
    let signed_vsize =
        transaction_vsize(&signed_tx).map_err(|_| SigningError::SignedWeightMismatch {
            state,
            leaf_role: leaf_role.clone(),
            expected_wu: expected_signed_wu,
            actual_wu: signed_weight_wu,
        })?;

    // CTV non-disturbance: the signed preimage equals the leaf's committed
    // preimage and hashes to its template hash.
    let preimage =
        default_check_template_preimage(&signed_tx, EXECUTING_INPUT_INDEX).map_err(|_| {
            SigningError::CtvDisturbed {
                state,
                leaf_role: leaf_role.clone(),
            }
        })?;
    let hash = sha256_of(&preimage);
    if preimage != leaf.ctv_preimage || hash != leaf.ctv_template_hash {
        return Err(SigningError::CtvDisturbed {
            state,
            leaf_role: leaf_role.clone(),
        });
    }

    let signed_consensus_hex = hex(&consensus::serialize(&signed_tx));
    let txid = signed_tx.compute_txid();
    Ok(SignedTransition {
        state,
        leaf_role: leaf_role.clone(),
        kind,
        signed_tx,
        signed_consensus_hex,
        txid,
        tapleaf_hash: leaf.tapleaf_hash,
        sighash: sighash_bytes,
        signature,
        witness_items,
        witness_weight_wu: actual_witness_weight_wu,
        signed_weight_wu,
        signed_vsize,
    })
}

/// The six phone-owned spends, in the frozen order: Begin, AdvanceCooling1,
/// AdvanceCooling2, PanicProtected, PanicCooling1, PanicCooling2 (matching
/// `TransitionKind`'s declaration order). The three guardian rows are
/// reachable only through [`sign_transition`], because a guardian key is not
/// phone-owned.
pub fn sign_phone_owned_transitions(
    graph: &CompiledTwoStageGraph,
    withdrawal: &dyn TaprootSigner,
    phone_cancel: &dyn TaprootSigner,
) -> Result<Vec<SignedTransition>, SigningError> {
    let begin = sign_transition(graph, StateId::Protected, &LeafRole::Begin, withdrawal)?;
    let adv1 = sign_transition(
        graph,
        StateId::Cooling1,
        &LeafRole::Advance {
            stage: StageId::Cooling1,
        },
        withdrawal,
    )?;
    let adv2 = sign_transition(
        graph,
        StateId::Cooling2,
        &LeafRole::Advance {
            stage: StageId::Cooling2,
        },
        withdrawal,
    )?;
    let panic_p = sign_transition(
        graph,
        StateId::Protected,
        &LeafRole::Cancel {
            authority: AuthorityId::Phone,
        },
        phone_cancel,
    )?;
    let panic_c1 = sign_transition(
        graph,
        StateId::Cooling1,
        &LeafRole::Cancel {
            authority: AuthorityId::Phone,
        },
        phone_cancel,
    )?;
    let panic_c2 = sign_transition(
        graph,
        StateId::Cooling2,
        &LeafRole::Cancel {
            authority: AuthorityId::Phone,
        },
        phone_cancel,
    )?;
    Ok(vec![begin, adv1, adv2, panic_p, panic_c1, panic_c2])
}

// ---------------------------------------------------------------------------
// Key-path signing (the P2A CPFP child).
// ---------------------------------------------------------------------------

/// A fully signed version-3 P2A CPFP child.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedP2aChild {
    /// The signed child transaction (P2A input empty, one 64-byte key-path
    /// witness item per fee input).
    pub signed_child: Transaction,
    /// The signed child's consensus serialization (hex).
    pub signed_consensus_hex: String,
    /// The signed child's txid.
    pub txid: Txid,
    /// One signature per fee-source input, in input order.
    pub signatures: Vec<[u8; 64]>,
    /// The signed child's consensus weight.
    pub signed_weight_wu: u64,
    /// The signed child's integer vsize (through `vault_core::fees`).
    pub signed_vsize: u64,
}

/// A typed error from P2A child signing. Every variant names the offending
/// input index or the precise failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChildSigningError {
    /// `fee_source_prevouts.len() != signers.len() !=
    /// plan.selected_fee_sources.len()`, or the child's input count is not
    /// `selected + 1`.
    ArityMismatch {
        /// The number of fee-source prevouts.
        prevouts: usize,
        /// The number of signers.
        signers: usize,
        /// The number of selected fee sources.
        selected: usize,
        /// The child's input count.
        inputs: usize,
    },
    /// The parent's vout 1 is not exactly the standard 240-sat P2A, or the
    /// child's input 0 does not spend it.
    P2aInputMismatch,
    /// A fee input's prevout script is not the BIP-86 P2TR script of the
    /// corresponding signer key.
    FeeSourceScriptMismatch {
        /// The child input index.
        input_index: usize,
        /// The expected (prevout) script.
        expected: bitcoin::ScriptBuf,
        /// The derived (signer) script.
        derived: bitcoin::ScriptBuf,
    },
    /// The key-path sighash computation failed.
    SighashFailure {
        /// The child input index.
        input_index: usize,
    },
    /// A freshly produced signature failed verification against the tweaked
    /// output key.
    SignatureVerificationFailed {
        /// The child input index.
        input_index: usize,
    },
    /// The signer rejected the request.
    Signer(SignerError),
    /// The signed child failed package topology validation.
    PackageValidation(crate::package::PackagePlanError),
    /// The signed weight disagrees with the planner's prediction.
    WeightMismatch {
        /// The predicted weight.
        expected: u64,
        /// The observed weight.
        actual: u64,
    },
    /// The signed vsize disagrees with the planner's prediction.
    VsizeMismatch {
        /// The predicted vsize.
        expected: u64,
        /// The observed vsize.
        actual: u64,
    },
    /// The signed child exceeds the 1,000 vB bound.
    ChildTooLarge {
        /// The observed vsize.
        vsize: u64,
        /// The maximum.
        maximum: u64,
    },
    /// The weight/vsize computation failed.
    Fee(crate::fees::FeeError),
}

impl core::fmt::Display for ChildSigningError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ChildSigningError::ArityMismatch {
                prevouts,
                signers,
                selected,
                inputs,
            } => write!(
                f,
                "arity mismatch: {prevouts} prevouts, {signers} signers, {selected} selected, {inputs} child inputs"
            ),
            ChildSigningError::P2aInputMismatch => {
                write!(f, "parent vout 1 is not the standard 240-sat P2A, or child input 0 does not spend it")
            }
            ChildSigningError::FeeSourceScriptMismatch {
                input_index,
                expected,
                derived,
            } => write!(
                f,
                "fee-source script mismatch at input {input_index}: expected {} derived {}",
                hex(expected.as_bytes()),
                hex(derived.as_bytes())
            ),
            ChildSigningError::SighashFailure { input_index } => {
                write!(f, "key-path sighash failure at input {input_index}")
            }
            ChildSigningError::SignatureVerificationFailed { input_index } => {
                write!(f, "signature verification failed at input {input_index}")
            }
            ChildSigningError::Signer(e) => write!(f, "signer error: {e}"),
            ChildSigningError::PackageValidation(e) => {
                write!(f, "package validation failed: {e}")
            }
            ChildSigningError::WeightMismatch { expected, actual } => write!(
                f,
                "signed weight {actual} wu != planner prediction {expected} wu"
            ),
            ChildSigningError::VsizeMismatch { expected, actual } => write!(
                f,
                "signed vsize {actual} vB != planner prediction {expected} vB"
            ),
            ChildSigningError::ChildTooLarge { vsize, maximum } => {
                write!(f, "signed child {vsize} vB exceeds the {maximum} vB bound")
            }
            ChildSigningError::Fee(e) => write!(f, "fee arithmetic failure: {e}"),
        }
    }
}

impl std::error::Error for ChildSigningError {}

/// Sign a `P2aChildPlan`'s fee-source inputs with a BIP-86 key-path
/// `SIGHASH_DEFAULT` signature each, leaving the P2A input (input 0) empty
/// forever.
///
/// `fee_source_prevouts` and `signers` are one-per-selected-fee-source in
/// `plan.selected_fee_sources` order. The full prevouts vector is
/// `[p2a_prevout] ++ fee_source_prevouts` and `Prevouts::All` is used —
/// BIP-341 requires every prevout, including the anchor's, even though input 0
/// is never signed.
pub fn sign_p2a_child(
    plan: &P2aChildPlan,
    parent: &Transaction,
    fee_source_prevouts: &[bitcoin::TxOut],
    signers: &[&dyn TaprootSigner],
) -> Result<SignedP2aChild, ChildSigningError> {
    // 1. Arity.
    if fee_source_prevouts.len() != signers.len()
        || fee_source_prevouts.len() != plan.selected_fee_sources.len()
    {
        return Err(ChildSigningError::ArityMismatch {
            prevouts: fee_source_prevouts.len(),
            signers: signers.len(),
            selected: plan.selected_fee_sources.len(),
            inputs: plan.unsigned_child.input.len(),
        });
    }
    if plan.unsigned_child.input.len() != plan.selected_fee_sources.len() + 1 {
        return Err(ChildSigningError::ArityMismatch {
            prevouts: fee_source_prevouts.len(),
            signers: signers.len(),
            selected: plan.selected_fee_sources.len(),
            inputs: plan.unsigned_child.input.len(),
        });
    }

    // 2. Derive the P2A prevout from the parent.
    let p2a_out = parent
        .output
        .get(STANDARD_P2A_VOUT as usize)
        .ok_or(ChildSigningError::P2aInputMismatch)?;
    if p2a_out.value.to_sat() != STANDARD_P2A_VALUE_SAT
        || p2a_out.script_pubkey.as_bytes() != P2A_SCRIPT_PUBKEY_BYTES
    {
        return Err(ChildSigningError::P2aInputMismatch);
    }
    let p2a_outpoint = bitcoin::OutPoint {
        txid: parent.compute_txid(),
        vout: STANDARD_P2A_VOUT,
    };
    if plan.unsigned_child.input[0].previous_output != p2a_outpoint {
        return Err(ChildSigningError::P2aInputMismatch);
    }

    // 3. Full prevouts: `[p2a_prevout] ++ fee_source_prevouts`.
    let mut prevouts = Vec::with_capacity(fee_source_prevouts.len() + 1);
    prevouts.push(bitcoin::TxOut {
        value: p2a_out.value,
        script_pubkey: p2a_out.script_pubkey.clone(),
    });
    prevouts.extend_from_slice(fee_source_prevouts);

    let mut tx = plan.unsigned_child.clone();
    let secp = Secp256k1::new();
    let mut signatures = Vec::with_capacity(signers.len());

    // 4/5/6. Sign each fee input; input 0 stays empty.
    for (i, signer) in signers.iter().enumerate() {
        let child_input = i + 1;
        // 4. The signer's BIP-86 P2TR script must equal the prevout's script.
        let derived_script = ScriptBuf::new_p2tr(&secp, signer.x_only_public_key(), None);
        if derived_script != fee_source_prevouts[i].script_pubkey {
            return Err(ChildSigningError::FeeSourceScriptMismatch {
                input_index: child_input,
                expected: fee_source_prevouts[i].script_pubkey.clone(),
                derived: derived_script,
            });
        }

        // 5. Key-path sighash + sign with the BIP-86 tweak (None).
        let mut cache = SighashCache::new(&tx);
        let sighash = cache
            .taproot_key_spend_signature_hash(
                child_input,
                &Prevouts::All(&prevouts),
                TapSighashType::Default,
            )
            .map_err(|_| ChildSigningError::SighashFailure {
                input_index: child_input,
            })?;
        let sighash_bytes = sighash.to_byte_array();
        let signature = signer
            .sign_key_path(sighash_bytes, None)
            .map_err(ChildSigningError::Signer)?;

        // Verify against the tweaked output key before it escapes.
        use bitcoin::key::TapTweak;
        let tweaked_key = signer
            .x_only_public_key()
            .tap_tweak(&secp, None)
            .0
            .to_x_only_public_key();
        let message = bitcoin::secp256k1::Message::from_digest(sighash_bytes);
        let sig = bitcoin::secp256k1::schnorr::Signature::from_slice(&signature).map_err(|_| {
            ChildSigningError::SignatureVerificationFailed {
                input_index: child_input,
            }
        })?;
        secp.verify_schnorr(&sig, &message, &tweaked_key)
            .map_err(|_| ChildSigningError::SignatureVerificationFailed {
                input_index: child_input,
            })?;

        signatures.push(signature);
        let mut witness = Witness::new();
        witness.push(signature);
        tx.input[child_input].witness = witness;
    }

    // 7. Post-conditions.
    validate_parent_child_package(parent, &tx).map_err(ChildSigningError::PackageValidation)?;

    let signed_weight_wu = transaction_weight_wu(&tx).map_err(ChildSigningError::Fee)?;
    if signed_weight_wu != plan.expected_signed_child_weight_wu {
        return Err(ChildSigningError::WeightMismatch {
            expected: plan.expected_signed_child_weight_wu,
            actual: signed_weight_wu,
        });
    }
    let signed_vsize = transaction_vsize(&tx).map_err(ChildSigningError::Fee)?;
    if signed_vsize != plan.expected_signed_child_vsize {
        return Err(ChildSigningError::VsizeMismatch {
            expected: plan.expected_signed_child_vsize,
            actual: signed_vsize,
        });
    }
    if signed_vsize > MAX_P2A_CHILD_VSIZE {
        return Err(ChildSigningError::ChildTooLarge {
            vsize: signed_vsize,
            maximum: MAX_P2A_CHILD_VSIZE,
        });
    }

    let txid = tx.compute_txid();
    let signed_consensus_hex = hex(&consensus::serialize(&tx));
    Ok(SignedP2aChild {
        signed_child: tx,
        signed_consensus_hex,
        txid,
        signatures,
        signed_weight_wu,
        signed_vsize,
    })
}

// ---------------------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------------------

/// CompactSize-prefixed weight of a three-item script-path witness stack.
fn script_path_witness_weight_wu(items: &[Vec<u8>]) -> u64 {
    let mut w = compact_size_len(items.len());
    for item in items {
        w += compact_size_len(item.len()) + item.len();
    }
    w as u64
}

fn compact_size_len(n: usize) -> usize {
    if n < 0xfd {
        1
    } else if n <= 0xffff {
        3
    } else if n <= 0xffff_ffff {
        5
    } else {
        9
    }
}

fn sha256_of(bytes: &[u8]) -> [u8; 32] {
    bitcoin::hashes::sha256::Hash::hash(bytes).to_byte_array()
}

/// Lowercase hex of a byte slice (public data only).
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Decode a lowercase hex string into bytes (internal helper).
fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks(2) {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fees::transaction_vsize;
    use crate::graph::{AuthorityId, StageId};
    use bitcoin::secp256k1::{Keypair, Secp256k1};

    fn xonly(secret: u8) -> XOnlyPublicKey {
        let secp = Secp256k1::new();
        let mut b = [0u8; 32];
        b[31] = secret;
        Keypair::from_seckey_slice(&secp, &b)
            .expect("valid secret")
            .x_only_public_key()
            .0
    }

    #[test]
    fn parse_accepts_begin_and_advance_shapes() {
        let key = xonly(1);
        let hash = [0xab; 32];
        let begin = crate::scripts::begin_withdrawal_leaf(key, hash);
        let (k, h) = parse_leaf_script(&begin, &LeafRole::Begin).expect("begin parses");
        assert_eq!(k, key);
        assert_eq!(h, hash);

        let cancel = crate::scripts::cancel_leaf(key, hash);
        let (k2, h2) = parse_leaf_script(
            &cancel,
            &LeafRole::Cancel {
                authority: AuthorityId::Phone,
            },
        )
        .expect("cancel parses");
        assert_eq!(k2, key);
        assert_eq!(h2, hash);

        let advance = crate::scripts::advance_leaf(100, key, hash).expect("advance");
        let (k3, h3) = parse_leaf_script(
            &advance,
            &LeafRole::Advance {
                stage: StageId::Cooling1,
            },
        )
        .expect("advance parses");
        assert_eq!(k3, key);
        assert_eq!(h3, hash);
    }

    #[test]
    fn parse_rejects_role_shape_mismatch_and_corruption() {
        let key = xonly(1);
        let hash = [0xab; 32];
        let begin = crate::scripts::begin_withdrawal_leaf(key, hash);
        // An advance role given a begin-shaped script is malformed.
        assert!(parse_leaf_script(
            &begin,
            &LeafRole::Advance {
                stage: StageId::Cooling1
            }
        )
        .is_err());
        // A begin role given an advance-shaped script is malformed.
        let advance = crate::scripts::advance_leaf(3, key, hash).expect("advance");
        assert!(parse_leaf_script(&advance, &LeafRole::Begin).is_err());
        // Corrupt a structural byte (OP_CHECKSIGVERIFY at index 33).
        let mut b = begin.as_bytes().to_vec();
        b[33] ^= 0x01;
        assert!(parse_leaf_script(&ScriptBuf::from_bytes(b), &LeafRole::Begin).is_err());
        // Corrupt the second key-push opcode (index 34).
        let mut b2 = begin.as_bytes().to_vec();
        b2[34] ^= 0x01;
        assert!(parse_leaf_script(&ScriptBuf::from_bytes(b2), &LeafRole::Begin).is_err());
        // Truncated script.
        let short = ScriptBuf::from_bytes(begin.as_bytes()[..20].to_vec());
        assert!(parse_leaf_script(&short, &LeafRole::Begin).is_err());
    }

    #[test]
    fn delay_push_validation_accepts_all_frozen_encodings() {
        // OP_1..OP_16.
        for d in 1u16..=16 {
            let script = crate::scripts::advance_leaf(d, xonly(1), [0x11; 32]).unwrap();
            let b = script.as_bytes();
            assert!(validate_delay_push(&b[..b.len() - 70]).is_ok(), "delay {d}");
        }
        // Data-push encodings 17..=65535.
        for d in [17u16, 127, 128, 255, 256, 32767, 32768, 65535] {
            let script = crate::scripts::advance_leaf(d, xonly(1), [0x11; 32]).unwrap();
            let b = script.as_bytes();
            assert!(validate_delay_push(&b[..b.len() - 70]).is_ok(), "delay {d}");
        }
    }

    #[test]
    fn delay_push_validation_rejects_bad_encodings() {
        // Empty push.
        assert!(validate_delay_push(&[]).is_err());
        // A lone OP_0 (zero delay).
        assert!(validate_delay_push(&[0x00]).is_err());
        // Negative sign bit in a data byte.
        assert!(validate_delay_push(&[0x01, 0x80]).is_err());
        // A redundant leading zero byte (0x00 0x01 is 256; 0x00 0x00 0x01 is
        // non-minimal).
        assert!(validate_delay_push(&[0x02, 0x00, 0x00]).is_err());
        // Length/opcode mismatch.
        assert!(validate_delay_push(&[0x02, 0x01]).is_err());
        // A push longer than 3 data bytes.
        assert!(validate_delay_push(&[0x04, 1, 2, 3, 4]).is_err());
    }

    #[test]
    fn witness_weight_matches_frozen_expected() {
        // begin/cancel 68-byte script with a 65-byte control block -> 201 wu.
        let items = vec![vec![0u8; 64], vec![0u8; 68], vec![0u8; 65]];
        assert_eq!(script_path_witness_weight_wu(&items), 201);
        // advance 71-byte script with a 65-byte control block -> 204 wu.
        let items = vec![vec![0u8; 64], vec![0u8; 71], vec![0u8; 65]];
        assert_eq!(script_path_witness_weight_wu(&items), 204);
        // 68-byte script with a 97-byte control block -> 233 wu.
        let items = vec![vec![0u8; 64], vec![0u8; 68], vec![0u8; 97]];
        assert_eq!(script_path_witness_weight_wu(&items), 233);
    }

    /// Signing twice in one process is byte-identical (the golden fixture test
    /// proves cross-process determinism against the checked fixture).
    #[test]
    fn signing_is_deterministic_within_a_process() {
        use crate::graph::compile_two_stage_graph;
        use bitcoin::{Network, OutPoint, Txid, WPubkeyHash};
        let request = crate::graph::TwoStageGraphRequest {
            network: Network::Regtest,
            protected_outpoint: OutPoint {
                txid: Txid::from_byte_array([0xaa; 32]),
                vout: 0,
            },
            protected_amount_sat: 250_000,
            spending_script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array(
                [0x22; 20],
            )),
            safety_script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([0x11; 20])),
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
        };
        let graph = compile_two_stage_graph(request).expect("graph");
        let w = RawKeySigner::from_secret_bytes(&[0u8; 32]).map(|_| ()).ok();
        // Build a signer matching withdrawal key 1.
        let _ = w;
        let mut secret = [0u8; 32];
        secret[31] = 1;
        let signer = RawKeySigner::from_secret_bytes(&secret).expect("signer");
        let a = sign_transition(&graph, StateId::Protected, &LeafRole::Begin, &signer).expect("a");
        let b = sign_transition(&graph, StateId::Protected, &LeafRole::Begin, &signer).expect("b");
        assert_eq!(a.signature, b.signature);
        assert_eq!(a.witness_items, b.witness_items);
        assert_eq!(a.signed_consensus_hex, b.signed_consensus_hex);
        assert_eq!(a.signed_weight_wu, b.signed_weight_wu);
        assert_eq!(transaction_vsize(&a.signed_tx).unwrap(), a.signed_vsize);
    }
}
