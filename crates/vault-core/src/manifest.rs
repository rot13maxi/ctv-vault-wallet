//! Durable, portable manifest identity, canonical binary encoding, JSON
//! interchange, and import verification for one vault bucket (Task 010,
//! DESIGN.md §15).
//!
//! A manifest names a vault, carries exactly the typed inputs needed to
//! reconstruct its graph, and is what a phone backs up and a guardian or
//! recovery flow imports. It is canonically encodable to bytes, hashed to
//! stable identifiers, and — critically — independently re-verifiable:
//! importing a manifest recompiles the entire graph from typed policy inputs
//! and compares byte-for-byte, never trusting a serialized script, hash,
//! txid, or address.
//!
//! # Frozen identity model
//!
//! Three layered BIP-340-style tagged hashes exist (each is
//! `sha256(sha256(tag) || sha256(tag) || msg)` using `bitcoin::hashes::sha256`,
//! the same primitive `bip119.rs` uses):
//!
//! ```text
//! policy_id     = tagged_hash("Latch/VaultPolicyId/v1", P)
//! vault_id      = tagged_hash("Latch/VaultId/v1",       policy_id || F)
//! manifest_hash = tagged_hash("Latch/ManifestHash/v1",  M)
//! ```
//!
//! `P` (section 1, policy core) commits to every field of
//! [`TwoStageGraphRequest`] except `protected_outpoint`; because CTV is
//! prevout-blind, `policy_id` alone fully determines every script, leaf,
//! tapleaf hash, merkle root, output key, control block, address, CTV template
//! hash/preimage, and amount in the compiled graph. `F` (section 2, funding
//! anchor) adds the Protected funding outpoint, so `vault_id` additionally
//! determines every txid and materialized outpoint. `M` (section 3, the
//! complete canonical manifest bytes including origins, creation metadata, and
//! the declared `policy_id`/`vault_id`) determines `manifest_hash`, the
//! backup/interchange checksum carried by the guardian receipt.
//!
//! Key origin paths are deliberately **outside** `policy_id`/`vault_id`: they
//! describe where a key came from, not what the contract is, and excluding them
//! preserves the exact property that `vault_id` is determined only by what the
//! chain can observe. Changing only the funding outpoint preserves `policy_id`
//! and changes `vault_id`/`manifest_hash`; changing only creation metadata or a
//! key origin preserves both `policy_id` and `vault_id` and changes
//! `manifest_hash`; changing any policy-core field changes all three.
//!
//! # Canonical binary encoding
//!
//! The canonical encoding is a hand-written, fixed-layout, field-name-free
//! binary blob (no maps, no tags, no varints, nothing self-describing). See the
//! frozen tables in `tasks/010-manifest.md`. `policy_id` and `vault_id` appear
//! inside `M` so the blob is self-describing, but they are **never trusted**:
//! [`VaultManifest::decode`] preserves what the blob claimed, and
//! [`verify_manifest`] recomputes both from the inlined `P`/`F` and rejects on
//! mismatch (DESIGN.md §6.5 invariant 11). `manifest_hash` is always the hash
//! of the full `M` (which itself commits to the declared IDs).
//!
//! # Import verification
//!
//! [`verify_manifest`] implements DESIGN.md §15.4 steps 1–5 (schema/version,
//! network + terminal scripts, identity recomputation, origin validation, fresh
//! graph recompilation, and the six-kind transition set), stopping at the first
//! failure with a typed, field-naming error. A manifest is either fully
//! accepted or quarantined; there is no partial acceptance.
//!
//! Step 6 (comparing the **advisory** `graph` section byte-for-byte against a
//! fresh compile) operates on the JSON document, whose advisory section lives
//! outside the canonical `M`; it is implemented by
//! [`verify_manifest_document`] (which calls [`verify_manifest`] for steps
//! 1–5/7 and then compares the advisory section). Every transition is looked up
//! by [`TransitionKind`], never by vector index, because
//! [`CompiledTwoStageGraph::transitions`] is a `Vec` whose order is not part of
//! Task 009's guaranteed contract.
//!
//! ## Import-verification deferrals (both now closed)
//!
//! Task 010 deliberately deferred two DESIGN.md §15.4 steps so nobody could read
//! import as complete. Both are now closed:
//!
//! 1. §15.4 step 6 — deriving and comparing phone-owned public keys against a
//!    seed — is closed by Task 011's [`crate::keys::manifest_seed_match`].
//! 2. §15.4 step 7 — chain rescan from the funding transaction or birthday
//!    height — is closed by this task's
//!    [`crate::observation::VaultObservation::rescan_plan`] +
//!    [`crate::observation::VaultObservation::confirm_funding_output`] +
//!    [`crate::observation::reduce`].
//!
//! A manifest is therefore finally fully verifiable end to end: `verify_manifest`
//! (steps 1–5), `manifest_seed_match` (step 6), and the observation reducer's
//! rescan plan / funding-output verification / interpretation (step 7).
//!
//! To make `birthday_height` (which bounds any rescan) reachable from a
//! `VerifiedManifest`, the verified record carries the manifest's validated
//! [`ManifestMetadata`] verbatim (see `VerifiedManifest::metadata`).
//!
//! # JSON interchange
//!
//! The separately versioned JSON encoding (DESIGN.md §15.2) is for interchange
//! only and is **never hashed** — `manifest_hash` is always over `M`. It is
//! UTF-8, no BOM, LF line endings, exactly one trailing newline, lowerCamelCase
//! keys in a frozen documented order, strict decoding (order-insensitive,
//! duplicate and unknown keys rejected), and every Txid/outpoint rendered in
//! Bitcoin **display** (byte-reversed) order while the binary encoding uses
//! internal order (see [`manifest_to_json`] / [`manifest_from_json`]).

use std::collections::BTreeMap;
use std::str::FromStr;

use bitcoin::hashes::sha256;
use bitcoin::hashes::Hash;
use bitcoin::key::XOnlyPublicKey;
use bitcoin::{Address, Network, OutPoint, ScriptBuf, Txid};

use crate::graph::{
    compile_two_stage_graph, CompiledTwoStageGraph, GraphCompileError, LeafRole, StateId,
    TransitionKind, TwoStageGraphRequest,
};
use crate::graph_presentation::graph_to_json;

/// The ASCII schema tag carried by every v1 manifest (frozen).
pub const MANIFEST_SCHEMA_TAG: &str = "latch.vault.manifest";
/// The frozen manifest envelope version.
pub const MANIFEST_VERSION: u16 = 1;
/// The frozen policy-core schema version.
pub const POLICY_SCHEMA_VERSION: u16 = 1;
/// BIP-340-style tagged-hash tag for `policy_id` (frozen).
pub const POLICY_ID_TAG: &str = "Latch/VaultPolicyId/v1";
/// BIP-340-style tagged-hash tag for `vault_id` (frozen).
pub const VAULT_ID_TAG: &str = "Latch/VaultId/v1";
/// BIP-340-style tagged-hash tag for `manifest_hash` (frozen).
pub const MANIFEST_HASH_TAG: &str = "Latch/ManifestHash/v1";

/// The frozen `graph_kind` discriminant for the two-stage (version-zero) graph.
pub const GRAPH_KIND_TWO_STAGE: u8 = 1;

/// Maximum `varbytes` payload length in the canonical encoding (1 MiB).
pub const MAX_VARBYTES_LEN: u64 = 1_048_576;

/// Maximum label content length in bytes (JSON and binary).
pub const MAX_LABEL_BYTES: usize = 64;

/// Bitcoin's consensus money range (`MAX_MONEY` = 21,000,000 BTC), exactly
/// representable in IEEE-754 double.
pub const MAX_MONEY: u64 = 21_000_000 * 100_000_000;

/// Maximum `created_at_unix_ms` (2^53 − 1, the largest exactly representable
/// IEEE-754 double integer).
pub const MAX_CREATED_AT_UNIX_MS: u64 = (1u64 << 53) - 1;

/// The frozen role numbers from DESIGN.md §8.1.
pub const ROLE_SPENDING_DESTINATION: u32 = 2;
/// The frozen role number for the withdrawal key.
pub const ROLE_WITHDRAWAL: u32 = 3;
/// The frozen role number for the phone-cancel key.
pub const ROLE_PHONE_CANCEL: u32 = 4;

/// The frozen BIP-32 purpose `86'` (with the hardened bit set).
const HARDENED_PURPOSE: u32 = 0x8000_0056;
/// The frozen coin type `1'` (used for both Regtest and Signet).
const HARDENED_COIN_TYPE: u32 = 0x8000_0001;
/// The BIP-32 hardened bit.
const HARDENED_BIT: u32 = 0x8000_0000;

/// A BIP-340-style tagged hash: `sha256(sha256(tag) || sha256(tag) || msg)`.
///
/// The tag is hashed twice and never length-prefixed (BIP-340 convention). The
/// result is the raw 32 bytes in natural (little-endian preimage-hash) order.
fn tagged_hash(tag: &str, msg: &[u8]) -> [u8; 32] {
    let tag_hash = sha256::Hash::hash(tag.as_bytes()).to_byte_array();
    let mut preimage = Vec::with_capacity(64 + msg.len());
    preimage.extend_from_slice(&tag_hash);
    preimage.extend_from_slice(&tag_hash);
    preimage.extend_from_slice(msg);
    sha256::Hash::hash(&preimage).to_byte_array()
}

/// Lowercase hex of a byte slice (no `0x` prefix).
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------
// Key origins, metadata, and the manifest itself.
// ---------------------------------------------------------------------------

/// The BIP-32 origin of a wallet-derived key: the master fingerprint and the
/// full derivation path (BIP-32 hardened bit set in place).
///
/// v1 well-formedness per DESIGN.md §8.1 (`m/86'/1'/account'/role/index`):
/// element 0 is `86'`, element 1 is `1'` (coin type 1 for Regtest and Signet),
/// element 2 (`account`) is hardened, element 3 (`role`) is unhardened and
/// equals the slot's frozen role number, and element 4 (`index`) is unhardened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyOrigin {
    /// BIP-32 master fingerprint (natural order).
    pub master_fingerprint: [u8; 4],
    /// The full derivation path. Its length is the BIP-32 depth; v1 requires
    /// exactly 5 elements.
    pub path: Vec<u32>,
}

impl KeyOrigin {
    /// Build a key origin from a fingerprint and path, validating the path
    /// length, purpose, coin type, and account hardening.
    fn validated(master_fingerprint: [u8; 4], path: Vec<u32>) -> Result<KeyOrigin, OriginError> {
        if path.len() != 5 {
            return Err(OriginError::InvalidDepth {
                depth: path.len(),
                expected: 5,
            });
        }
        if path[0] != HARDENED_PURPOSE {
            return Err(OriginError::InvalidPurpose { element: path[0] });
        }
        if path[1] != HARDENED_COIN_TYPE {
            return Err(OriginError::InvalidCoinType { element: path[1] });
        }
        if path[2] & HARDENED_BIT == 0 {
            return Err(OriginError::AccountNotHardened { element: path[2] });
        }
        Ok(KeyOrigin {
            master_fingerprint,
            path,
        })
    }
}

/// The four frozen key-origin slots of a v1 manifest.
///
/// The withdrawal and phone-cancel origins are mandatory (v1) and must share
/// one master fingerprint (they are derived from the same wallet seed). The
/// spending and safety destination origins are optional: a destination may live
/// in another wallet. The guardian cancel key never has an origin slot — it is
/// not wallet-derived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestKeyOrigins {
    /// The withdrawal key's origin (role 3).
    pub withdrawal: KeyOrigin,
    /// The phone-cancel key's origin (role 4).
    pub phone_cancel: KeyOrigin,
    /// The spending destination's origin (role 2), if wallet-derived.
    pub spending_destination: Option<KeyOrigin>,
    /// The safety destination's origin (role 0, 1, or 2), if wallet-derived.
    pub safety_destination: Option<KeyOrigin>,
}

impl ManifestKeyOrigins {
    /// Validate every slot's depth/purpose/coin/account/role/index pattern,
    /// the withdrawal↔phone fingerprint agreement, and the absence of any
    /// guardian origin (structurally guaranteed — there is no guardian slot).
    fn validate(&self) -> Result<(), ManifestBuildError> {
        validate_origin_slot("withdrawal", &self.withdrawal, OriginSlot::Withdrawal)?;
        validate_origin_slot("phoneCancel", &self.phone_cancel, OriginSlot::PhoneCancel)?;
        if let Some(o) = &self.spending_destination {
            validate_origin_slot("spendingDestination", o, OriginSlot::SpendingDestination)?;
        }
        if let Some(o) = &self.safety_destination {
            validate_origin_slot("safetyDestination", o, OriginSlot::SafetyDestination)?;
        }
        if self.withdrawal.master_fingerprint != self.phone_cancel.master_fingerprint {
            return Err(ManifestBuildError::InvalidOrigin {
                slot: "phoneCancel",
                error: OriginError::MasterFingerprintMismatch {
                    field_a: "withdrawal",
                    field_b: "phoneCancel",
                },
            });
        }
        Ok(())
    }
}

/// Creation/backup metadata carried by the manifest envelope. All three fields
/// are caller-supplied inputs — the core never reads a clock or a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestMetadata {
    /// Creation time in Unix milliseconds (must be ≤ 2^53 − 1).
    pub created_at_unix_ms: u64,
    /// The birthday height used to bound future chain rescans (≤ u32::MAX).
    pub birthday_height: u32,
    /// An optional human label (ASCII, ≤ 64 bytes, no leading/trailing space).
    pub label: Option<String>,
}

/// A frozen slot whose origin path must satisfy a specific role number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OriginSlot {
    /// Withdrawal (role 3).
    Withdrawal,
    /// Phone cancel (role 4).
    PhoneCancel,
    /// Spending destination (role 2).
    SpendingDestination,
    /// Safety destination (role 0, 1, or 2).
    SafetyDestination,
}

impl OriginSlot {
    fn name(self) -> &'static str {
        match self {
            OriginSlot::Withdrawal => "withdrawal",
            OriginSlot::PhoneCancel => "phoneCancel",
            OriginSlot::SpendingDestination => "spendingDestination",
            OriginSlot::SafetyDestination => "safetyDestination",
        }
    }

    /// The role-number constraint for this slot (as a human-readable
    /// description and a predicate over the unhardened element).
    fn role_description(self) -> (&'static str, fn(u32) -> bool) {
        match self {
            OriginSlot::Withdrawal => ("3", |r| r == ROLE_WITHDRAWAL),
            OriginSlot::PhoneCancel => ("4", |r| r == ROLE_PHONE_CANCEL),
            OriginSlot::SpendingDestination => ("2", |r| r == ROLE_SPENDING_DESTINATION),
            OriginSlot::SafetyDestination => ("0, 1, or 2", |r| (0..=2).contains(&r)),
        }
    }
}

/// A typed origin-validation failure (shared by build, decode, and verify).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OriginError {
    /// The path depth is not the frozen v1 depth (5).
    InvalidDepth {
        /// The observed depth.
        depth: usize,
        /// The frozen expected depth.
        expected: usize,
    },
    /// Element 0 is not `86'`.
    InvalidPurpose {
        /// The observed element.
        element: u32,
    },
    /// Element 1 is not `1'`.
    InvalidCoinType {
        /// The observed element.
        element: u32,
    },
    /// Element 2 (account) is not hardened.
    AccountNotHardened {
        /// The observed element.
        element: u32,
    },
    /// Element 3 (role) is hardened.
    RoleHardened {
        /// The observed element.
        role: u32,
    },
    /// Element 3 (role) does not match the slot's frozen role number.
    InvalidRoleForSlot {
        /// The slot name.
        slot: &'static str,
        /// The observed role.
        role: u32,
        /// The expected role description.
        expected: &'static str,
    },
    /// Element 4 (index) is hardened.
    IndexHardened {
        /// The observed element.
        index: u32,
    },
    /// Two origins that must share a fingerprint do not.
    MasterFingerprintMismatch {
        /// The first slot.
        field_a: &'static str,
        /// The second slot.
        field_b: &'static str,
    },
}

/// The complete, portable representation of one vault bucket.
///
/// Owns the network, the frozen policy core (every field of
/// [`TwoStageGraphRequest`] except `protected_outpoint`), the funding anchor,
/// the key origins, and the creation metadata. Keys are stored as validated
/// [`XOnlyPublicKey`], so [`VaultManifest::to_graph_request`] is infallible.
///
/// The `declared_*` identifiers are the values **claimed** by the manifest
/// blob (`decode`) or computed at build time (`manifest_from_request` /
/// `manifest_from_graph`). They are never trusted: [`verify_manifest`]
/// recomputes them from the inlined `P`/`F` and rejects on mismatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultManifest {
    network: Network,
    protected_amount_sat: u64,
    spending_script_pubkey: ScriptBuf,
    safety_script_pubkey: ScriptBuf,
    withdrawal_key: XOnlyPublicKey,
    phone_cancel_key: XOnlyPublicKey,
    guardian_cancel_key: XOnlyPublicKey,
    cooling1_delay_blocks: u16,
    cooling2_delay_blocks: u16,
    begin_fallback_fee_sat: u64,
    cooling1_advance_fallback_fee_sat: u64,
    cooling2_advance_fallback_fee_sat: u64,
    protected_panic_fallback_fee_sat: u64,
    cooling1_panic_fallback_fee_sat: u64,
    cooling2_panic_fallback_fee_sat: u64,
    protected_outpoint: OutPoint,
    declared_policy_id: [u8; 32],
    declared_vault_id: [u8; 32],
    origins: ManifestKeyOrigins,
    metadata: ManifestMetadata,
}

/// Validate the metadata field bounds (used by build, decode, and JSON import).
fn validate_metadata(metadata: &ManifestMetadata) -> Result<(), MetadataError> {
    if metadata.created_at_unix_ms > MAX_CREATED_AT_UNIX_MS {
        return Err(MetadataError::CreatedAtOutOfRange {
            created_at_unix_ms: metadata.created_at_unix_ms,
            maximum: MAX_CREATED_AT_UNIX_MS,
        });
    }
    if let Some(label) = &metadata.label {
        if !label.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            return Err(MetadataError::LabelNotAscii);
        }
        if label.len() > MAX_LABEL_BYTES {
            return Err(MetadataError::LabelTooLong {
                length: label.len(),
                maximum: MAX_LABEL_BYTES,
            });
        }
        if label.starts_with(' ') || label.ends_with(' ') {
            return Err(MetadataError::LabelHasLeadingOrTrailingSpace);
        }
    }
    Ok(())
}

/// A typed metadata-validation failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetadataError {
    /// `created_at_unix_ms` exceeds 2^53 − 1.
    CreatedAtOutOfRange {
        /// The observed value.
        created_at_unix_ms: u64,
        /// The frozen maximum.
        maximum: u64,
    },
    /// The label contains a byte outside `0x20..=0x7e`.
    LabelNotAscii,
    /// The label exceeds 64 bytes.
    LabelTooLong {
        /// The observed byte length.
        length: usize,
        /// The frozen maximum.
        maximum: usize,
    },
    /// The label has a leading or trailing space.
    LabelHasLeadingOrTrailingSpace,
}

impl VaultManifest {
    /// Construct a manifest after validating the format-level constraints that
    /// the canonical encoding itself requires: network, money range, origins,
    /// and metadata. The declared identifiers are supplied by the caller
    /// (computed for builders, claimed-by-blob for `decode`, claimed-by-JSON
    /// for `manifest_from_json`).
    #[allow(clippy::too_many_arguments)]
    fn new(
        network: Network,
        protected_amount_sat: u64,
        spending_script_pubkey: ScriptBuf,
        safety_script_pubkey: ScriptBuf,
        withdrawal_key: XOnlyPublicKey,
        phone_cancel_key: XOnlyPublicKey,
        guardian_cancel_key: XOnlyPublicKey,
        cooling1_delay_blocks: u16,
        cooling2_delay_blocks: u16,
        begin_fallback_fee_sat: u64,
        cooling1_advance_fallback_fee_sat: u64,
        cooling2_advance_fallback_fee_sat: u64,
        protected_panic_fallback_fee_sat: u64,
        cooling1_panic_fallback_fee_sat: u64,
        cooling2_panic_fallback_fee_sat: u64,
        protected_outpoint: OutPoint,
        declared_policy_id: [u8; 32],
        declared_vault_id: [u8; 32],
        origins: ManifestKeyOrigins,
        metadata: ManifestMetadata,
    ) -> Result<VaultManifest, ManifestBuildError> {
        match network {
            Network::Regtest | Network::Signet => {}
            other => return Err(ManifestBuildError::UnsupportedNetwork { network: other }),
        }
        if protected_amount_sat > MAX_MONEY {
            return Err(ManifestBuildError::AmountExceedsMoneyRange {
                amount_sat: protected_amount_sat,
            });
        }
        if protected_outpoint.txid == Txid::all_zeros() {
            return Err(ManifestBuildError::ProtectedOutpointNull);
        }
        validate_metadata(&metadata).map_err(|error| ManifestBuildError::InvalidMetadata {
            field: "metadata",
            error,
        })?;
        origins.validate()?;
        Ok(VaultManifest {
            network,
            protected_amount_sat,
            spending_script_pubkey,
            safety_script_pubkey,
            withdrawal_key,
            phone_cancel_key,
            guardian_cancel_key,
            cooling1_delay_blocks,
            cooling2_delay_blocks,
            begin_fallback_fee_sat,
            cooling1_advance_fallback_fee_sat,
            cooling2_advance_fallback_fee_sat,
            protected_panic_fallback_fee_sat,
            cooling1_panic_fallback_fee_sat,
            cooling2_panic_fallback_fee_sat,
            protected_outpoint,
            declared_policy_id,
            declared_vault_id,
            origins,
            metadata,
        })
    }

    /// The manifest's network (Regtest or Signet).
    pub fn network(&self) -> Network {
        self.network
    }

    /// The Protected bucket amount in satoshis.
    pub fn protected_amount_sat(&self) -> u64 {
        self.protected_amount_sat
    }

    /// The terminal Spending scriptPubKey.
    pub fn spending_script_pubkey(&self) -> &ScriptBuf {
        &self.spending_script_pubkey
    }

    /// The fixed Safety scriptPubKey.
    pub fn safety_script_pubkey(&self) -> &ScriptBuf {
        &self.safety_script_pubkey
    }

    /// The withdrawal key.
    pub fn withdrawal_key(&self) -> XOnlyPublicKey {
        self.withdrawal_key
    }

    /// The phone cancel key.
    pub fn phone_cancel_key(&self) -> XOnlyPublicKey {
        self.phone_cancel_key
    }

    /// The guardian cancel key.
    pub fn guardian_cancel_key(&self) -> XOnlyPublicKey {
        self.guardian_cancel_key
    }

    /// The BIP-68 delay of the first cooling stage.
    pub fn cooling1_delay_blocks(&self) -> u16 {
        self.cooling1_delay_blocks
    }

    /// The BIP-68 delay of the second cooling stage.
    pub fn cooling2_delay_blocks(&self) -> u16 {
        self.cooling2_delay_blocks
    }

    /// The begin fallback fee in satoshis.
    pub fn begin_fallback_fee_sat(&self) -> u64 {
        self.begin_fallback_fee_sat
    }

    /// The Cooling1 advance fallback fee in satoshis.
    pub fn cooling1_advance_fallback_fee_sat(&self) -> u64 {
        self.cooling1_advance_fallback_fee_sat
    }

    /// The Cooling2 advance fallback fee in satoshis.
    pub fn cooling2_advance_fallback_fee_sat(&self) -> u64 {
        self.cooling2_advance_fallback_fee_sat
    }

    /// The Protected panic fallback fee in satoshis.
    pub fn protected_panic_fallback_fee_sat(&self) -> u64 {
        self.protected_panic_fallback_fee_sat
    }

    /// The Cooling1 panic fallback fee in satoshis.
    pub fn cooling1_panic_fallback_fee_sat(&self) -> u64 {
        self.cooling1_panic_fallback_fee_sat
    }

    /// The Cooling2 panic fallback fee in satoshis.
    pub fn cooling2_panic_fallback_fee_sat(&self) -> u64 {
        self.cooling2_panic_fallback_fee_sat
    }

    /// The Protected funding outpoint.
    pub fn protected_outpoint(&self) -> OutPoint {
        self.protected_outpoint
    }

    /// The key origins.
    pub fn origins(&self) -> &ManifestKeyOrigins {
        &self.origins
    }

    /// The creation/backup metadata.
    pub fn metadata(&self) -> &ManifestMetadata {
        &self.metadata
    }

    /// The declared (never trusted) `policy_id` carried by the blob or computed
    /// at build time.
    pub fn declared_policy_id(&self) -> [u8; 32] {
        self.declared_policy_id
    }

    /// The declared (never trusted) `vault_id` carried by the blob or computed
    /// at build time.
    pub fn declared_vault_id(&self) -> [u8; 32] {
        self.declared_vault_id
    }

    /// Section 1 — the canonical policy-core bytes `P`.
    pub fn policy_core_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.encode_policy_core(&mut w);
        w.out
    }

    /// Section 2 — the canonical funding-anchor bytes `F` (36 bytes: the txid
    /// in internal byte order, then the `u32` LE vout).
    pub fn funding_anchor_bytes(&self) -> [u8; 36] {
        let mut out = [0u8; 36];
        out[..32].copy_from_slice(&self.protected_outpoint.txid.to_byte_array());
        out[32..36].copy_from_slice(&self.protected_outpoint.vout.to_le_bytes());
        out
    }

    /// Section 3 — the complete canonical manifest bytes `M`.
    pub fn encode(&self) -> Vec<u8> {
        self.encode_with_layout().0
    }

    /// The `policy_id` this manifest declares (computed at build time, claimed
    /// by the blob at decode time). Never trusted without
    /// [`verify_manifest`].
    pub fn policy_id(&self) -> [u8; 32] {
        self.declared_policy_id
    }

    /// The `vault_id` this manifest declares (computed at build time, claimed
    /// by the blob at decode time). Never trusted without
    /// [`verify_manifest`].
    pub fn vault_id(&self) -> [u8; 32] {
        self.declared_vault_id
    }

    /// The `manifest_hash`: the tagged hash of the complete canonical manifest
    /// bytes `M` (which themselves commit to the declared `policy_id` and
    /// `vault_id`). Always recomputed; there is no declared value to trust.
    pub fn manifest_hash(&self) -> [u8; 32] {
        tagged_hash(MANIFEST_HASH_TAG, &self.encode())
    }

    /// Decode a canonical manifest blob `M`.
    ///
    /// Strict and total: unknown discriminants, illegal `option`/`bool` bytes,
    /// truncated input, invalid x-only keys, a null funding outpoint, a missing
    /// mandatory origin, a non-v1 key-origin depth, and any trailing byte after
    /// the last field are all typed errors. The declared `policy_id`/`vault_id`
    /// are preserved as claimed (never trusted); [`verify_manifest`] recomputes
    /// and rejects on mismatch.
    pub fn decode(bytes: &[u8]) -> Result<VaultManifest, ManifestDecodeError> {
        let mut r = Reader { b: bytes, pos: 0 };

        // ---- M envelope ----
        let schema_tag = r.ascii("schemaTag")?;
        if schema_tag != MANIFEST_SCHEMA_TAG {
            return Err(ManifestDecodeError::InvalidSchemaTag {
                expected: MANIFEST_SCHEMA_TAG.to_string(),
                actual: schema_tag,
            });
        }
        let manifest_version = r.u16("manifestVersion")?;
        if manifest_version != MANIFEST_VERSION {
            return Err(ManifestDecodeError::UnsupportedManifestVersion {
                version: manifest_version,
            });
        }
        let declared_policy_id: [u8; 32] = r
            .take("declaredPolicyId", 32)?
            .try_into()
            .map_err(|_| ManifestDecodeError::Internal("declaredPolicyId width"))?;
        let declared_vault_id: [u8; 32] = r
            .take("declaredVaultId", 32)?
            .try_into()
            .map_err(|_| ManifestDecodeError::Internal("declaredVaultId width"))?;

        // ---- Section 1 (policy core) ----
        let policy_schema_version = r.u16("policy.policySchemaVersion")?;
        if policy_schema_version != POLICY_SCHEMA_VERSION {
            return Err(ManifestDecodeError::UnsupportedPolicySchemaVersion {
                version: policy_schema_version,
            });
        }
        let graph_kind = r.u8("policy.graphKind")?;
        if graph_kind != GRAPH_KIND_TWO_STAGE {
            return Err(ManifestDecodeError::UnsupportedGraphKind { kind: graph_kind });
        }
        let network = r.network("policy.network")?;
        let protected_amount_sat = r.u64("policy.protectedAmountSat")?;
        let spending_script_pubkey =
            ScriptBuf::from_bytes(r.varbytes("policy.spendingScriptPubKey")?);
        let safety_script_pubkey = ScriptBuf::from_bytes(r.varbytes("policy.safetyScriptPubKey")?);
        let withdrawal_key = r.xonly("policy.withdrawalKey")?;
        let phone_cancel_key = r.xonly("policy.phoneCancelKey")?;
        let guardian_cancel_key = r.xonly("policy.guardianCancelKey")?;
        let cooling1_delay_blocks = r.u16("policy.cooling1DelayBlocks")?;
        let cooling2_delay_blocks = r.u16("policy.cooling2DelayBlocks")?;
        let begin_fallback_fee_sat = r.u64("policy.beginFallbackFeeSat")?;
        let cooling1_advance_fallback_fee_sat = r.u64("policy.cooling1AdvanceFallbackFeeSat")?;
        let cooling2_advance_fallback_fee_sat = r.u64("policy.cooling2AdvanceFallbackFeeSat")?;
        let protected_panic_fallback_fee_sat = r.u64("policy.protectedPanicFallbackFeeSat")?;
        let cooling1_panic_fallback_fee_sat = r.u64("policy.cooling1PanicFallbackFeeSat")?;
        let cooling2_panic_fallback_fee_sat = r.u64("policy.cooling2PanicFallbackFeeSat")?;

        // ---- Section 2 (funding anchor) ----
        let txid_bytes: [u8; 32] = r
            .take("funding.protectedOutpointTxid", 32)?
            .try_into()
            .map_err(|_| ManifestDecodeError::Internal("protectedOutpointTxid width"))?;
        let protected_outpoint = OutPoint {
            txid: Txid::from_byte_array(txid_bytes),
            vout: r.u32("funding.protectedOutpointVout")?,
        };
        if protected_outpoint.txid == Txid::all_zeros() {
            return Err(ManifestDecodeError::NullProtectedOutpoint);
        }

        // ---- Section 3 (origins + metadata) ----
        let withdrawal = r.option_key_origin("origins.withdrawal")?.ok_or(
            ManifestDecodeError::MissingRequiredOrigin {
                field: "origins.withdrawal",
            },
        )?;
        let phone_cancel = r.option_key_origin("origins.phoneCancel")?.ok_or(
            ManifestDecodeError::MissingRequiredOrigin {
                field: "origins.phoneCancel",
            },
        )?;
        let spending_destination = r.option_key_origin("origins.spendingDestination")?;
        let safety_destination = r.option_key_origin("origins.safetyDestination")?;
        let created_at_unix_ms = r.u64("metadata.createdAtUnixMs")?;
        let birthday_height = r.u32("metadata.birthdayHeight")?;
        let label = r.option_ascii("metadata.label")?;

        if r.pos != bytes.len() {
            return Err(ManifestDecodeError::TrailingBytes { offset: r.pos });
        }

        let origins = ManifestKeyOrigins {
            withdrawal,
            phone_cancel,
            spending_destination,
            safety_destination,
        };
        let metadata = ManifestMetadata {
            created_at_unix_ms,
            birthday_height,
            label,
        };
        validate_metadata(&metadata).map_err(|e| ManifestDecodeError::InvalidMetadata {
            field: "metadata",
            error: e,
        })?;
        if protected_amount_sat > MAX_MONEY {
            return Err(ManifestDecodeError::AmountOutOfRange {
                amount_sat: protected_amount_sat,
                maximum: MAX_MONEY,
            });
        }

        VaultManifest::new(
            network,
            protected_amount_sat,
            spending_script_pubkey,
            safety_script_pubkey,
            withdrawal_key,
            phone_cancel_key,
            guardian_cancel_key,
            cooling1_delay_blocks,
            cooling2_delay_blocks,
            begin_fallback_fee_sat,
            cooling1_advance_fallback_fee_sat,
            cooling2_advance_fallback_fee_sat,
            protected_panic_fallback_fee_sat,
            cooling1_panic_fallback_fee_sat,
            cooling2_panic_fallback_fee_sat,
            protected_outpoint,
            declared_policy_id,
            declared_vault_id,
            origins,
            metadata,
        )
        .map_err(|e| ManifestDecodeError::Build { error: e })
    }

    /// Reconstruct the typed [`TwoStageGraphRequest`] this manifest describes.
    ///
    /// Infallible: every key is a validated [`XOnlyPublicKey`] and every field
    /// is already typed.
    pub fn to_graph_request(&self) -> TwoStageGraphRequest {
        TwoStageGraphRequest {
            network: self.network,
            protected_outpoint: self.protected_outpoint,
            protected_amount_sat: self.protected_amount_sat,
            spending_script_pubkey: self.spending_script_pubkey.clone(),
            safety_script_pubkey: self.safety_script_pubkey.clone(),
            withdrawal_key: self.withdrawal_key,
            phone_cancel_key: self.phone_cancel_key,
            guardian_cancel_key: self.guardian_cancel_key,
            cooling1_delay_blocks: self.cooling1_delay_blocks,
            cooling2_delay_blocks: self.cooling2_delay_blocks,
            begin_fallback_fee_sat: self.begin_fallback_fee_sat,
            cooling1_advance_fallback_fee_sat: self.cooling1_advance_fallback_fee_sat,
            cooling2_advance_fallback_fee_sat: self.cooling2_advance_fallback_fee_sat,
            protected_panic_fallback_fee_sat: self.protected_panic_fallback_fee_sat,
            cooling1_panic_fallback_fee_sat: self.cooling1_panic_fallback_fee_sat,
            cooling2_panic_fallback_fee_sat: self.cooling2_panic_fallback_fee_sat,
        }
    }

    /// Encode `M` and also record the byte offset and length of every field for
    /// the golden fixture's offset table.
    pub fn encode_with_layout(&self) -> (Vec<u8>, Vec<FieldOffset>) {
        let mut w = Writer::new();
        // M envelope.
        w.ascii("schemaTag", MANIFEST_SCHEMA_TAG);
        w.u16("manifestVersion", MANIFEST_VERSION);
        w.raw("declaredPolicyId", &self.declared_policy_id);
        w.raw("declaredVaultId", &self.declared_vault_id);
        // Section 1 inline.
        self.encode_policy_core(&mut w);
        // Section 2 inline.
        w.raw(
            "funding.protectedOutpointTxid",
            &self.protected_outpoint.txid.to_byte_array(),
        );
        w.u32(
            "funding.protectedOutpointVout",
            self.protected_outpoint.vout,
        );
        // Origins (option<KeyOrigin>).
        encode_option_key_origin(
            &mut w,
            "origins.withdrawal.tag",
            "origins.withdrawal",
            Some(&self.origins.withdrawal),
        );
        encode_option_key_origin(
            &mut w,
            "origins.phoneCancel.tag",
            "origins.phoneCancel",
            Some(&self.origins.phone_cancel),
        );
        encode_option_key_origin(
            &mut w,
            "origins.spendingDestination.tag",
            "origins.spendingDestination",
            self.origins.spending_destination.as_ref(),
        );
        encode_option_key_origin(
            &mut w,
            "origins.safetyDestination.tag",
            "origins.safetyDestination",
            self.origins.safety_destination.as_ref(),
        );
        // Metadata.
        w.u64("metadata.createdAtUnixMs", self.metadata.created_at_unix_ms);
        w.u32("metadata.birthdayHeight", self.metadata.birthday_height);
        match &self.metadata.label {
            Some(label) => {
                w.u8("metadata.label.tag", 1);
                w.ascii("metadata.label", label);
            }
            None => w.u8("metadata.label.tag", 0),
        }
        (w.out, w.layout)
    }

    /// Encode the section-1 policy-core bytes into `w`.
    fn encode_policy_core(&self, w: &mut Writer) {
        w.u16("policy.policySchemaVersion", POLICY_SCHEMA_VERSION);
        w.u8("policy.graphKind", GRAPH_KIND_TWO_STAGE);
        w.u8(
            "policy.network",
            match self.network {
                Network::Signet => 2,
                Network::Regtest => 3,
                // Encode is only reachable on a validated manifest (Regtest or
                // Signet); other networks are impossible by construction.
                _ => unreachable!("manifest network is regtest or signet"),
            },
        );
        w.u64("policy.protectedAmountSat", self.protected_amount_sat);
        w.varbytes(
            "policy.spendingScriptPubKey",
            self.spending_script_pubkey.as_bytes(),
        );
        w.varbytes(
            "policy.safetyScriptPubKey",
            self.safety_script_pubkey.as_bytes(),
        );
        w.xonly("policy.withdrawalKey", self.withdrawal_key);
        w.xonly("policy.phoneCancelKey", self.phone_cancel_key);
        w.xonly("policy.guardianCancelKey", self.guardian_cancel_key);
        w.u16("policy.cooling1DelayBlocks", self.cooling1_delay_blocks);
        w.u16("policy.cooling2DelayBlocks", self.cooling2_delay_blocks);
        w.u64("policy.beginFallbackFeeSat", self.begin_fallback_fee_sat);
        w.u64(
            "policy.cooling1AdvanceFallbackFeeSat",
            self.cooling1_advance_fallback_fee_sat,
        );
        w.u64(
            "policy.cooling2AdvanceFallbackFeeSat",
            self.cooling2_advance_fallback_fee_sat,
        );
        w.u64(
            "policy.protectedPanicFallbackFeeSat",
            self.protected_panic_fallback_fee_sat,
        );
        w.u64(
            "policy.cooling1PanicFallbackFeeSat",
            self.cooling1_panic_fallback_fee_sat,
        );
        w.u64(
            "policy.cooling2PanicFallbackFeeSat",
            self.cooling2_panic_fallback_fee_sat,
        );
    }
}

/// A byte offset and length of one field inside the canonical manifest `M`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldOffset {
    /// The frozen field name (dot-nested: `policy.protectedAmountSat`, ...).
    pub field: &'static str,
    /// The byte offset of the field's first byte in `M`.
    pub offset: usize,
    /// The byte length of the field (prefix included for variable-length
    /// fields; option tags and origin bodies are separate entries).
    pub length: usize,
}

// ---------------------------------------------------------------------------
// Canonical binary writer.
// ---------------------------------------------------------------------------

/// A fixed-layout canonical binary writer that also records field offsets.
struct Writer {
    out: Vec<u8>,
    layout: Vec<FieldOffset>,
}

impl Writer {
    fn new() -> Writer {
        Writer {
            out: Vec::new(),
            layout: Vec::new(),
        }
    }

    fn record(&mut self, field: &'static str, start: usize) {
        self.layout.push(FieldOffset {
            field,
            offset: start,
            length: self.out.len() - start,
        });
    }

    fn raw(&mut self, field: &'static str, bytes: &[u8]) {
        let start = self.out.len();
        self.out.extend_from_slice(bytes);
        self.record(field, start);
    }

    fn u8(&mut self, field: &'static str, v: u8) {
        self.raw(field, &[v]);
    }

    fn u16(&mut self, field: &'static str, v: u16) {
        self.raw(field, &v.to_le_bytes());
    }

    fn u32(&mut self, field: &'static str, v: u32) {
        self.raw(field, &v.to_le_bytes());
    }

    fn u64(&mut self, field: &'static str, v: u64) {
        self.raw(field, &v.to_le_bytes());
    }

    /// `varbytes`: `u32` LE length then bytes (length ≤ `MAX_VARBYTES_LEN`).
    fn varbytes(&mut self, field: &'static str, bytes: &[u8]) {
        let start = self.out.len();
        assert!(
            bytes.len() as u64 <= MAX_VARBYTES_LEN,
            "internal varbytes oversize"
        );
        self.out
            .extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        self.out.extend_from_slice(bytes);
        self.record(field, start);
    }

    /// `ascii`: a `varbytes` whose bytes are all in `0x20..=0x7e`.
    fn ascii(&mut self, field: &'static str, s: &str) {
        debug_assert!(s.bytes().all(|b| (0x20..=0x7e).contains(&b)));
        self.varbytes(field, s.as_bytes());
    }

    fn xonly(&mut self, field: &'static str, key: XOnlyPublicKey) {
        self.raw(field, &key.serialize());
    }
}

/// Encode an `option<KeyOrigin>`: the `u8` tag (0 absent / 1 present) then,
/// when present, the fingerprint + depth + path. The option discriminant byte is
/// recorded under `tag_field` and the origin body under `field`.
fn encode_option_key_origin(
    w: &mut Writer,
    tag_field: &'static str,
    field: &'static str,
    origin: Option<&KeyOrigin>,
) {
    match origin {
        None => w.u8(tag_field, 0),
        Some(origin) => {
            w.u8(tag_field, 1);
            let start = w.out.len();
            w.out.extend_from_slice(&origin.master_fingerprint);
            w.out.push(origin.path.len() as u8);
            for element in &origin.path {
                w.out.extend_from_slice(&element.to_le_bytes());
            }
            w.record(field, start);
        }
    }
}

// ---------------------------------------------------------------------------
// Canonical binary reader.
// ---------------------------------------------------------------------------

/// A strict cursor over the canonical manifest bytes.
struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, field: &'static str, n: usize) -> Result<&'a [u8], ManifestDecodeError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(ManifestDecodeError::Truncated {
                field,
                offset: self.pos,
            })?;
        if end > self.b.len() {
            return Err(ManifestDecodeError::Truncated {
                field,
                offset: self.pos,
            });
        }
        let out = &self.b[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn u8(&mut self, field: &'static str) -> Result<u8, ManifestDecodeError> {
        Ok(self.take(field, 1)?[0])
    }

    fn u16(&mut self, field: &'static str) -> Result<u16, ManifestDecodeError> {
        let b: [u8; 2] = self
            .take(field, 2)?
            .try_into()
            .map_err(|_| ManifestDecodeError::Internal("u16 width"))?;
        Ok(u16::from_le_bytes(b))
    }

    fn u32(&mut self, field: &'static str) -> Result<u32, ManifestDecodeError> {
        let b: [u8; 4] = self
            .take(field, 4)?
            .try_into()
            .map_err(|_| ManifestDecodeError::Internal("u32 width"))?;
        Ok(u32::from_le_bytes(b))
    }

    fn u64(&mut self, field: &'static str) -> Result<u64, ManifestDecodeError> {
        let b: [u8; 8] = self
            .take(field, 8)?
            .try_into()
            .map_err(|_| ManifestDecodeError::Internal("u64 width"))?;
        Ok(u64::from_le_bytes(b))
    }

    fn varbytes(&mut self, field: &'static str) -> Result<Vec<u8>, ManifestDecodeError> {
        let len = self.u32(field)?;
        if len as u64 > MAX_VARBYTES_LEN {
            return Err(ManifestDecodeError::OversizeVarBytes {
                field,
                length: len,
                maximum: MAX_VARBYTES_LEN,
            });
        }
        Ok(self.take(field, len as usize)?.to_vec())
    }

    fn ascii(&mut self, field: &'static str) -> Result<String, ManifestDecodeError> {
        let bytes = self.varbytes(field)?;
        if !bytes.iter().all(|b| (0x20..=0x7e).contains(b)) {
            return Err(ManifestDecodeError::NonAsciiBytes { field });
        }
        String::from_utf8(bytes).map_err(|_| ManifestDecodeError::NonAsciiBytes { field })
    }

    fn network(&mut self, field: &'static str) -> Result<Network, ManifestDecodeError> {
        match self.u8(field)? {
            2 => Ok(Network::Signet),
            3 => Ok(Network::Regtest),
            byte => Err(ManifestDecodeError::UnsupportedNetwork { byte }),
        }
    }

    fn xonly(&mut self, field: &'static str) -> Result<XOnlyPublicKey, ManifestDecodeError> {
        let bytes = self.take(field, 32)?;
        XOnlyPublicKey::from_slice(bytes)
            .map_err(|_| ManifestDecodeError::InvalidXOnlyKey { field })
    }

    /// Read one `option<T>` tag byte; only `0x00` (absent) and `0x01`
    /// (present) are legal.
    fn option_tag(&mut self, field: &'static str) -> Result<bool, ManifestDecodeError> {
        match self.u8(field)? {
            0 => Ok(false),
            1 => Ok(true),
            byte => Err(ManifestDecodeError::InvalidOptionTag { field, byte }),
        }
    }

    fn option_ascii(&mut self, field: &'static str) -> Result<Option<String>, ManifestDecodeError> {
        if self.option_tag(field)? {
            Ok(Some(self.ascii(field)?))
        } else {
            Ok(None)
        }
    }

    fn option_key_origin(
        &mut self,
        field: &'static str,
    ) -> Result<Option<KeyOrigin>, ManifestDecodeError> {
        if !self.option_tag(field)? {
            return Ok(None);
        }
        let fp: [u8; 4] = self
            .take(field, 4)?
            .try_into()
            .map_err(|_| ManifestDecodeError::Internal("masterFingerprint width"))?;
        let depth = self.u8(field)? as usize;
        if depth != 5 {
            return Err(ManifestDecodeError::InvalidOrigin {
                field,
                error: OriginError::InvalidDepth { depth, expected: 5 },
            });
        }
        let mut path = Vec::with_capacity(depth);
        for _ in 0..depth {
            path.push(self.u32(field)?);
        }
        // Only the structural depth is enforced here; the hardening/role
        // semantics are validated by `verify_manifest` (step 4) so a decoded
        // blob can be diffed and reported before it is quarantined.
        Ok(Some(KeyOrigin {
            master_fingerprint: fp,
            path,
        }))
    }
}

// ---------------------------------------------------------------------------
// Builders.
// ---------------------------------------------------------------------------

/// Errors produced while building a manifest from a request or a graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestBuildError {
    /// The network is not Regtest or Signet (the only networks v1 encodes).
    UnsupportedNetwork {
        /// The offending network.
        network: Network,
    },
    /// The Protected bucket amount exceeds `MAX_MONEY`.
    AmountExceedsMoneyRange {
        /// The offending amount.
        amount_sat: u64,
    },
    /// The protected funding outpoint is the null outpoint.
    ProtectedOutpointNull,
    /// A `NormalizedPolicy` key could not be re-parsed as a valid x-only key.
    InvalidGraphKey {
        /// Which key field.
        field: &'static str,
    },
    /// A key origin failed its slot validation.
    InvalidOrigin {
        /// Which origin slot.
        slot: &'static str,
        /// The precise failure.
        error: OriginError,
    },
    /// The metadata failed its field bounds.
    InvalidMetadata {
        /// The offending metadata field.
        field: &'static str,
        /// The precise failure.
        error: MetadataError,
    },
}

impl core::fmt::Display for ManifestBuildError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ManifestBuildError::UnsupportedNetwork { network } => {
                write!(f, "unsupported network {network}")
            }
            ManifestBuildError::AmountExceedsMoneyRange { amount_sat } => {
                write!(f, "protected amount {amount_sat} sat exceeds MAX_MONEY")
            }
            ManifestBuildError::ProtectedOutpointNull => {
                write!(
                    f,
                    "protected funding outpoint must not be the null outpoint"
                )
            }
            ManifestBuildError::InvalidGraphKey { field } => {
                write!(f, "graph key field {field} is not a valid x-only key")
            }
            ManifestBuildError::InvalidOrigin { slot, error } => {
                write!(f, "invalid {slot} origin: {error}")
            }
            ManifestBuildError::InvalidMetadata { field, error } => {
                write!(f, "invalid metadata field {field}: {error}")
            }
        }
    }
}

impl core::fmt::Display for OriginError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            OriginError::InvalidDepth { depth, expected } => {
                write!(f, "path depth {depth} != expected {expected}")
            }
            OriginError::InvalidPurpose { element } => {
                write!(f, "path element 0 {element:#x} is not 86'")
            }
            OriginError::InvalidCoinType { element } => {
                write!(f, "path element 1 {element:#x} is not 1'")
            }
            OriginError::AccountNotHardened { element } => {
                write!(f, "path element 2 (account) {element:#x} is not hardened")
            }
            OriginError::RoleHardened { role } => {
                write!(f, "path element 3 (role) {role:#x} is hardened")
            }
            OriginError::InvalidRoleForSlot {
                slot,
                role,
                expected,
            } => write!(f, "role {role} for slot {slot} != expected {expected}"),
            OriginError::IndexHardened { index } => {
                write!(f, "path element 4 (index) {index:#x} is hardened")
            }
            OriginError::MasterFingerprintMismatch { field_a, field_b } => {
                write!(f, "{field_a} and {field_b} master fingerprints differ")
            }
        }
    }
}

impl core::fmt::Display for MetadataError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            MetadataError::CreatedAtOutOfRange {
                created_at_unix_ms,
                maximum,
            } => write!(
                f,
                "created_at_unix_ms {created_at_unix_ms} exceeds maximum {maximum}"
            ),
            MetadataError::LabelNotAscii => write!(f, "label contains non-ASCII bytes"),
            MetadataError::LabelTooLong { length, maximum } => {
                write!(f, "label length {length} exceeds maximum {maximum}")
            }
            MetadataError::LabelHasLeadingOrTrailingSpace => {
                write!(f, "label has a leading or trailing space")
            }
        }
    }
}

impl std::error::Error for ManifestBuildError {}
impl std::error::Error for OriginError {}
impl std::error::Error for MetadataError {}

/// Errors produced while decoding the canonical binary encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestDecodeError {
    /// A field started before the buffer ended but its bytes did not fit.
    Truncated {
        /// The field being read.
        field: &'static str,
        /// The byte offset at which it was truncated.
        offset: usize,
    },
    /// Bytes remained after the last field.
    TrailingBytes {
        /// The byte offset of the first trailing byte.
        offset: usize,
    },
    /// The schema tag does not equal `latch.vault.manifest`.
    InvalidSchemaTag {
        /// The frozen expected tag.
        expected: String,
        /// The observed tag.
        actual: String,
    },
    /// The manifest version is not 1.
    UnsupportedManifestVersion {
        /// The observed version.
        version: u16,
    },
    /// The policy schema version is not 1.
    UnsupportedPolicySchemaVersion {
        /// The observed version.
        version: u16,
    },
    /// The `graph_kind` byte is not 1.
    UnsupportedGraphKind {
        /// The observed kind.
        kind: u8,
    },
    /// The network byte is not 2 (signet) or 3 (regtest).
    UnsupportedNetwork {
        /// The observed byte.
        byte: u8,
    },
    /// An `option`/`bool`-style discriminant byte is neither 0 nor 1.
    InvalidOptionTag {
        /// The field being read.
        field: &'static str,
        /// The offending byte.
        byte: u8,
    },
    /// A `varbytes` length exceeds `MAX_VARBYTES_LEN`.
    OversizeVarBytes {
        /// The field being read.
        field: &'static str,
        /// The offending length.
        length: u32,
        /// The frozen maximum.
        maximum: u64,
    },
    /// An `ascii` field contains a byte outside `0x20..=0x7e`.
    NonAsciiBytes {
        /// The offending field.
        field: &'static str,
    },
    /// An `xonly` field's 32 bytes are not a valid x-only key.
    InvalidXOnlyKey {
        /// The offending field.
        field: &'static str,
    },
    /// The protected funding outpoint is the null outpoint.
    NullProtectedOutpoint,
    /// A v1-mandatory origin is absent.
    MissingRequiredOrigin {
        /// Which origin field.
        field: &'static str,
    },
    /// A key origin failed structural (depth) or semantic validation.
    InvalidOrigin {
        /// The offending origin field.
        field: &'static str,
        /// The precise failure.
        error: OriginError,
    },
    /// The metadata failed its field bounds.
    InvalidMetadata {
        /// The offending metadata field.
        field: &'static str,
        /// The precise failure.
        error: MetadataError,
    },
    /// The Protected amount exceeds `MAX_MONEY`.
    AmountOutOfRange {
        /// The offending amount.
        amount_sat: u64,
        /// The frozen maximum.
        maximum: u64,
    },
    /// The decoded policy/inputs failed build validation.
    Build {
        /// The underlying build error.
        error: ManifestBuildError,
    },
    /// An internal width invariant was violated (unreachable).
    Internal(&'static str),
}

impl core::fmt::Display for ManifestDecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ManifestDecodeError::Truncated { field, offset } => {
                write!(f, "truncated field {field} at byte {offset}")
            }
            ManifestDecodeError::TrailingBytes { offset } => {
                write!(f, "trailing bytes after the last field at byte {offset}")
            }
            ManifestDecodeError::InvalidSchemaTag { expected, actual } => {
                write!(f, "schema tag {actual:?} != expected {expected:?}")
            }
            ManifestDecodeError::UnsupportedManifestVersion { version } => {
                write!(f, "unsupported manifest version {version}")
            }
            ManifestDecodeError::UnsupportedPolicySchemaVersion { version } => {
                write!(f, "unsupported policy schema version {version}")
            }
            ManifestDecodeError::UnsupportedGraphKind { kind } => {
                write!(f, "unsupported graph_kind {kind}")
            }
            ManifestDecodeError::UnsupportedNetwork { byte } => {
                write!(f, "unsupported network byte {byte}")
            }
            ManifestDecodeError::InvalidOptionTag { field, byte } => {
                write!(f, "illegal option/bool byte {byte} for field {field}")
            }
            ManifestDecodeError::OversizeVarBytes {
                field,
                length,
                maximum,
            } => write!(
                f,
                "field {field} varbytes length {length} exceeds maximum {maximum}"
            ),
            ManifestDecodeError::NonAsciiBytes { field } => {
                write!(f, "field {field} is not ASCII (0x20..=0x7e)")
            }
            ManifestDecodeError::InvalidXOnlyKey { field } => {
                write!(f, "field {field} is not a valid x-only key")
            }
            ManifestDecodeError::NullProtectedOutpoint => {
                write!(
                    f,
                    "protected funding outpoint must not be the null outpoint"
                )
            }
            ManifestDecodeError::MissingRequiredOrigin { field } => {
                write!(f, "mandatory v1 origin {field} is absent")
            }
            ManifestDecodeError::InvalidOrigin { field, error } => {
                write!(f, "invalid {field} origin: {error}")
            }
            ManifestDecodeError::InvalidMetadata { field, error } => {
                write!(f, "invalid metadata field {field}: {error}")
            }
            ManifestDecodeError::AmountOutOfRange {
                amount_sat,
                maximum,
            } => {
                write!(
                    f,
                    "protected amount {amount_sat} sat exceeds maximum {maximum}"
                )
            }
            ManifestDecodeError::Build { error } => write!(f, "{error}"),
            ManifestDecodeError::Internal(msg) => write!(f, "internal error: {msg}"),
        }
    }
}

impl std::error::Error for ManifestDecodeError {}

/// Validate one origin slot's hardening pattern and role number.
fn validate_origin_slot(
    slot: &'static str,
    origin: &KeyOrigin,
    slot_kind: OriginSlot,
) -> Result<(), ManifestBuildError> {
    if let Err(error) = KeyOrigin::validated(origin.master_fingerprint, origin.path.clone()) {
        return Err(ManifestBuildError::InvalidOrigin { slot, error });
    }
    let role_element = origin.path[3];
    if role_element & HARDENED_BIT != 0 {
        return Err(ManifestBuildError::InvalidOrigin {
            slot,
            error: OriginError::RoleHardened { role: role_element },
        });
    }
    let (description, predicate) = slot_kind.role_description();
    if !predicate(role_element) {
        return Err(ManifestBuildError::InvalidOrigin {
            slot,
            error: OriginError::InvalidRoleForSlot {
                slot: slot_kind.name(),
                role: role_element,
                expected: description,
            },
        });
    }
    let index_element = origin.path[4];
    if index_element & HARDENED_BIT != 0 {
        return Err(ManifestBuildError::InvalidOrigin {
            slot,
            error: OriginError::IndexHardened {
                index: index_element,
            },
        });
    }
    Ok(())
}

/// Build a manifest from a typed graph request (the request's
/// `protected_outpoint` becomes the funding anchor).
///
/// The resulting manifest's declared `policy_id`/`vault_id` are computed from
/// `P` and `F` (they equal what `encode` embeds).
pub fn manifest_from_request(
    request: &TwoStageGraphRequest,
    origins: ManifestKeyOrigins,
    metadata: ManifestMetadata,
) -> Result<VaultManifest, ManifestBuildError> {
    // Compute the declared identifiers from the canonical sections.
    let draft = VaultManifest::new(
        request.network,
        request.protected_amount_sat,
        request.spending_script_pubkey.clone(),
        request.safety_script_pubkey.clone(),
        request.withdrawal_key,
        request.phone_cancel_key,
        request.guardian_cancel_key,
        request.cooling1_delay_blocks,
        request.cooling2_delay_blocks,
        request.begin_fallback_fee_sat,
        request.cooling1_advance_fallback_fee_sat,
        request.cooling2_advance_fallback_fee_sat,
        request.protected_panic_fallback_fee_sat,
        request.cooling1_panic_fallback_fee_sat,
        request.cooling2_panic_fallback_fee_sat,
        request.protected_outpoint,
        [0u8; 32],
        [0u8; 32],
        origins,
        metadata,
    )?;
    let policy_id = tagged_hash(POLICY_ID_TAG, &draft.policy_core_bytes());
    let mut policy_funding = Vec::with_capacity(32 + 36);
    policy_funding.extend_from_slice(&policy_id);
    policy_funding.extend_from_slice(&draft.funding_anchor_bytes());
    let vault_id = tagged_hash(VAULT_ID_TAG, &policy_funding);
    // Reconstruct with the computed identifiers as declared.
    VaultManifest::new(
        request.network,
        request.protected_amount_sat,
        request.spending_script_pubkey.clone(),
        request.safety_script_pubkey.clone(),
        request.withdrawal_key,
        request.phone_cancel_key,
        request.guardian_cancel_key,
        request.cooling1_delay_blocks,
        request.cooling2_delay_blocks,
        request.begin_fallback_fee_sat,
        request.cooling1_advance_fallback_fee_sat,
        request.cooling2_advance_fallback_fee_sat,
        request.protected_panic_fallback_fee_sat,
        request.cooling1_panic_fallback_fee_sat,
        request.cooling2_panic_fallback_fee_sat,
        request.protected_outpoint,
        policy_id,
        vault_id,
        draft.origins,
        draft.metadata,
    )
}

/// Build a manifest from a compiled graph (the graph's `NormalizedPolicy`
/// supplies every input, including the funding outpoint the graph was compiled
/// with).
///
/// This re-parses `NormalizedPolicy`'s `[u8; 32]` key fields, so it returns
/// `Result`; for the same policy it produces a manifest identical to
/// [`manifest_from_request`] (tested).
pub fn manifest_from_graph(
    graph: &CompiledTwoStageGraph,
    origins: ManifestKeyOrigins,
    metadata: ManifestMetadata,
) -> Result<VaultManifest, ManifestBuildError> {
    let withdrawal = XOnlyPublicKey::from_slice(&graph.policy.withdrawal_key).map_err(|_| {
        ManifestBuildError::InvalidGraphKey {
            field: "withdrawal",
        }
    })?;
    let phone_cancel =
        XOnlyPublicKey::from_slice(&graph.policy.phone_cancel_key).map_err(|_| {
            ManifestBuildError::InvalidGraphKey {
                field: "phoneCancel",
            }
        })?;
    let guardian_cancel =
        XOnlyPublicKey::from_slice(&graph.policy.guardian_cancel_key).map_err(|_| {
            ManifestBuildError::InvalidGraphKey {
                field: "guardianCancel",
            }
        })?;
    let request = TwoStageGraphRequest {
        network: graph.policy.network,
        protected_outpoint: graph.policy.protected_outpoint,
        protected_amount_sat: graph.policy.protected_amount_sat,
        spending_script_pubkey: graph.policy.spending_script_pubkey.clone(),
        safety_script_pubkey: graph.policy.safety_script_pubkey.clone(),
        withdrawal_key: withdrawal,
        phone_cancel_key: phone_cancel,
        guardian_cancel_key: guardian_cancel,
        cooling1_delay_blocks: graph.policy.cooling1_delay_blocks,
        cooling2_delay_blocks: graph.policy.cooling2_delay_blocks,
        begin_fallback_fee_sat: graph.policy.begin_fallback_fee_sat,
        cooling1_advance_fallback_fee_sat: graph.policy.cooling1_advance_fallback_fee_sat,
        cooling2_advance_fallback_fee_sat: graph.policy.cooling2_advance_fallback_fee_sat,
        protected_panic_fallback_fee_sat: graph.policy.protected_panic_fallback_fee_sat,
        cooling1_panic_fallback_fee_sat: graph.policy.cooling1_panic_fallback_fee_sat,
        cooling2_panic_fallback_fee_sat: graph.policy.cooling2_panic_fallback_fee_sat,
    };
    manifest_from_request(&request, origins, metadata)
}

// ---------------------------------------------------------------------------
// Verification.
// ---------------------------------------------------------------------------

/// The result of a fully accepted import verification.
#[derive(Debug, Clone)]
pub struct VerifiedManifest {
    /// The recomputed (authoritative) `policy_id`.
    pub policy_id: [u8; 32],
    /// The recomputed (authoritative) `vault_id`.
    pub vault_id: [u8; 32],
    /// The recomputed (authoritative) `manifest_hash`.
    pub manifest_hash: [u8; 32],
    /// The freshly recompiled graph (never a cached/stored/advisory artifact).
    pub graph: CompiledTwoStageGraph,
    /// A summary of the validated key origins.
    pub origins: ManifestOriginsSummary,
    /// The manifest's validated creation/backup metadata (including
    /// `birthday_height`, which bounds any chain rescan — §15.4 step 7).
    /// Cloned verbatim from the underlying [`VaultManifest`]; purely additive,
    /// with no effect on any canonical byte, identifier, JSON key, or
    /// verification step.
    pub metadata: ManifestMetadata,
}

/// A validated origin in a [`VerifiedManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedOrigin {
    /// The BIP-32 master fingerprint.
    pub master_fingerprint: [u8; 4],
    /// The account element (hardened).
    pub account: u32,
    /// The role element (unhardened).
    pub role: u32,
    /// The index element (unhardened).
    pub index: u32,
}

/// A summary of the validated origins of a [`VerifiedManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestOriginsSummary {
    /// The withdrawal origin.
    pub withdrawal: ValidatedOrigin,
    /// The phone-cancel origin.
    pub phone_cancel: ValidatedOrigin,
    /// The spending-destination origin, if present.
    pub spending_destination: Option<ValidatedOrigin>,
    /// The safety-destination origin, if present.
    pub safety_destination: Option<ValidatedOrigin>,
}

fn summarize_origin(origin: &KeyOrigin) -> ValidatedOrigin {
    ValidatedOrigin {
        master_fingerprint: origin.master_fingerprint,
        account: origin.path[2],
        role: origin.path[3],
        index: origin.path[4],
    }
}

/// Errors produced by import verification. Every rejection names the offending
/// field or byte region; there is no stringly-typed catch-all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestVerifyError {
    /// Step 1 — the manifest/policy versions are not the frozen constants
    /// (defensive; `decode` already enforces these).
    UnsupportedSchemaVersion {
        /// Which version field.
        field: &'static str,
        /// The observed value.
        version: u16,
    },
    /// Step 2 — the network is not Regtest or Signet.
    UnsupportedNetwork {
        /// The offending network.
        network: Network,
    },
    /// Step 2 — a terminal script is not an address on the manifest network.
    TerminalScriptNotAddressable {
        /// Which terminal script.
        field: &'static str,
    },
    /// Step 2 — a terminal script's address does not round-trip.
    TerminalScriptRoundTripMismatch {
        /// Which terminal script.
        field: &'static str,
    },
    /// Step 2 — a terminal script is unspendable (e.g. OP_RETURN).
    TerminalScriptUnspendable {
        /// Which terminal script.
        field: &'static str,
    },
    /// Step 3 — the declared `policy_id` does not match the recomputed one.
    PolicyIdMismatch {
        /// The declared (claimed) value.
        declared: [u8; 32],
        /// The recomputed (authoritative) value.
        recomputed: [u8; 32],
    },
    /// Step 3 — the declared `vault_id` does not match the recomputed one.
    VaultIdMismatch {
        /// The declared (claimed) value.
        declared: [u8; 32],
        /// The recomputed (authoritative) value.
        recomputed: [u8; 32],
    },
    /// Step 3 (document path) — the JSON document's declared `manifestHash`
    /// does not match the recomputed one.
    ManifestHashMismatch {
        /// The declared (claimed) value.
        declared: [u8; 32],
        /// The recomputed (authoritative) value.
        recomputed: [u8; 32],
    },
    /// Step 4 — a key origin failed validation.
    InvalidOrigin {
        /// Which origin slot.
        slot: &'static str,
        /// The precise failure.
        error: OriginError,
    },
    /// Step 5 — recompiling the graph from the manifest's typed inputs failed.
    GraphCompilation {
        /// The underlying graph compiler error.
        error: GraphCompileError,
    },
    /// Step 7 — the transition set is not exactly the six `TransitionKind`
    /// values with no duplicates and no omissions.
    InvalidTransitionSet {
        /// The expected count (6).
        expected: usize,
        /// The observed count.
        actual: usize,
        /// Kinds present but not part of the six-kind set.
        unexpected: Vec<String>,
        /// Kinds that are duplicated.
        duplicates: Vec<String>,
    },
    /// Step 6 (document path) — an advisory graph field differs from the fresh
    /// compile byte-for-byte.
    AdvisoryGraphMismatch {
        /// The exact field being compared (e.g. `state.protected.scriptPubKey`).
        field: &'static str,
    },
    /// Step 6 — a state in the fresh compile is missing from the advisory.
    AdvisoryStateMissing {
        /// Which state.
        state: &'static str,
    },
    /// Step 6 — a transition in the fresh compile is missing from the advisory.
    AdvisoryTransitionMissing {
        /// Which transition kind.
        kind: &'static str,
    },
    /// Step 6 — the advisory carries a transition kind outside the six-kind set.
    AdvisoryUnexpectedTransition {
        /// The unexpected kind.
        kind: String,
    },
}

impl core::fmt::Display for ManifestVerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ManifestVerifyError::UnsupportedSchemaVersion { field, version } => {
                write!(f, "unsupported {field} version {version}")
            }
            ManifestVerifyError::UnsupportedNetwork { network } => {
                write!(f, "unsupported network {network}")
            }
            ManifestVerifyError::TerminalScriptNotAddressable { field } => {
                write!(f, "{field} script is not an address on the network")
            }
            ManifestVerifyError::TerminalScriptRoundTripMismatch { field } => {
                write!(f, "{field} script address does not round-trip to the script")
            }
            ManifestVerifyError::TerminalScriptUnspendable { field } => {
                write!(f, "{field} script is unspendable")
            }
            ManifestVerifyError::PolicyIdMismatch {
                declared,
                recomputed,
            } => write!(
                f,
                "declared policy_id {} != recomputed {}",
                hex(declared),
                hex(recomputed)
            ),
            ManifestVerifyError::VaultIdMismatch { declared, recomputed } => write!(
                f,
                "declared vault_id {} != recomputed {}",
                hex(declared),
                hex(recomputed)
            ),
            ManifestVerifyError::ManifestHashMismatch {
                declared,
                recomputed,
            } => write!(
                f,
                "declared manifestHash {} != recomputed {}",
                hex(declared),
                hex(recomputed)
            ),
            ManifestVerifyError::InvalidOrigin { slot, error } => {
                write!(f, "invalid {slot} origin: {error}")
            }
            ManifestVerifyError::GraphCompilation { error } => {
                write!(f, "graph recompilation failed: {error}")
            }
            ManifestVerifyError::InvalidTransitionSet {
                expected,
                actual,
                unexpected,
                duplicates,
            } => write!(
                f,
                "transition set has {actual} entries (expected {expected}); unexpected={unexpected:?} duplicates={duplicates:?}"
            ),
            ManifestVerifyError::AdvisoryGraphMismatch { field } => {
                write!(f, "advisory graph field {field} does not match the fresh compile")
            }
            ManifestVerifyError::AdvisoryStateMissing { state } => {
                write!(f, "advisory graph is missing state {state}")
            }
            ManifestVerifyError::AdvisoryTransitionMissing { kind } => {
                write!(f, "advisory graph is missing transition {kind}")
            }
            ManifestVerifyError::AdvisoryUnexpectedTransition { kind } => {
                write!(f, "advisory graph has unexpected transition {kind}")
            }
        }
    }
}

impl std::error::Error for ManifestVerifyError {}

/// Validate a terminal script against the manifest network (step 2).
fn verify_terminal_script(
    field: &'static str,
    script: &ScriptBuf,
    network: Network,
) -> Result<(), ManifestVerifyError> {
    if script.is_op_return() {
        return Err(ManifestVerifyError::TerminalScriptUnspendable { field });
    }
    let addr = Address::from_script(script, network)
        .map_err(|_| ManifestVerifyError::TerminalScriptNotAddressable { field })?;
    if &addr.script_pubkey() != script {
        return Err(ManifestVerifyError::TerminalScriptRoundTripMismatch { field });
    }
    Ok(())
}

/// The six transition kinds required by the version-zero graph.
const ALL_TRANSITION_KINDS: [TransitionKind; 6] = [
    TransitionKind::Begin,
    TransitionKind::AdvanceCooling1,
    TransitionKind::AdvanceCooling2,
    TransitionKind::PanicProtected,
    TransitionKind::PanicCooling1,
    TransitionKind::PanicCooling2,
];

/// Validate that the graph's transition set is exactly the six kinds (step 7).
fn validate_transition_set(graph: &CompiledTwoStageGraph) -> Result<(), ManifestVerifyError> {
    let mut seen = std::collections::BTreeSet::new();
    let mut duplicates = Vec::new();
    let mut unexpected = Vec::new();
    for tx in &graph.transitions {
        if !seen.insert(tx.kind) {
            duplicates.push(tx.kind.as_str().to_string());
        }
        if !ALL_TRANSITION_KINDS.contains(&tx.kind) {
            unexpected.push(tx.kind.as_str().to_string());
        }
    }
    if graph.transitions.len() != 6 || !duplicates.is_empty() || !unexpected.is_empty() {
        return Err(ManifestVerifyError::InvalidTransitionSet {
            expected: 6,
            actual: graph.transitions.len(),
            unexpected,
            duplicates,
        });
    }
    Ok(())
}

/// Implement DESIGN.md §15.4 steps 1–5 (including the six-kind transition-set
/// check) for a manifest, stopping at the first failure with a typed,
/// field-naming error. §15.4 steps 6 (seed match, Task 011) and 7 (chain
/// rescan, [`crate::observation`]) are closed by their own surfaces.
///
/// The graph is always recompiled from scratch via
/// [`compile_two_stage_graph`] on [`VaultManifest::to_graph_request`]; no
/// cached, stored, or advisory artifact is reused. The advisory `graph`
/// section (which lives in the JSON document, not in `M`) is compared by
/// [`verify_manifest_document`] (step 6).
pub fn verify_manifest(manifest: &VaultManifest) -> Result<VerifiedManifest, ManifestVerifyError> {
    // Step 1: schema/version. The constants are compile-time fixed; re-checked
    // defensively so the ordering contract stays explicit.
    if MANIFEST_VERSION != 1 {
        return Err(ManifestVerifyError::UnsupportedSchemaVersion {
            field: "manifestVersion",
            version: MANIFEST_VERSION,
        });
    }
    if POLICY_SCHEMA_VERSION != 1 {
        return Err(ManifestVerifyError::UnsupportedSchemaVersion {
            field: "policySchemaVersion",
            version: POLICY_SCHEMA_VERSION,
        });
    }

    // Step 2: network + every address-bearing terminal script.
    match manifest.network {
        Network::Regtest | Network::Signet => {}
        other => return Err(ManifestVerifyError::UnsupportedNetwork { network: other }),
    }
    verify_terminal_script(
        "spendingScriptPubKey",
        &manifest.spending_script_pubkey,
        manifest.network,
    )?;
    verify_terminal_script(
        "safetyScriptPubKey",
        &manifest.safety_script_pubkey,
        manifest.network,
    )?;

    // Step 3: recompute the identifiers from the canonical sections and compare
    // against the declared values. `manifest_hash` is always recomputed (there
    // is no declared value inside `M`); the document path additionally checks
    // the JSON-declared `manifestHash` in `verify_manifest_document`.
    let recomputed_policy_id = tagged_hash(POLICY_ID_TAG, &manifest.policy_core_bytes());
    if recomputed_policy_id != manifest.declared_policy_id {
        return Err(ManifestVerifyError::PolicyIdMismatch {
            declared: manifest.declared_policy_id,
            recomputed: recomputed_policy_id,
        });
    }
    let mut policy_funding = Vec::with_capacity(32 + 36);
    policy_funding.extend_from_slice(&recomputed_policy_id);
    policy_funding.extend_from_slice(&manifest.funding_anchor_bytes());
    let recomputed_vault_id = tagged_hash(VAULT_ID_TAG, &policy_funding);
    if recomputed_vault_id != manifest.declared_vault_id {
        return Err(ManifestVerifyError::VaultIdMismatch {
            declared: manifest.declared_vault_id,
            recomputed: recomputed_vault_id,
        });
    }
    let recomputed_manifest_hash = tagged_hash(MANIFEST_HASH_TAG, &manifest.encode());

    // Step 4: key origins (depth, purpose, coin, hardening, roles, fingerprint
    // agreement, and the structural absence of a guardian origin).
    manifest.origins.validate().map_err(|e| match e {
        ManifestBuildError::InvalidOrigin { slot, error } => {
            ManifestVerifyError::InvalidOrigin { slot, error }
        }
        _ => ManifestVerifyError::InvalidOrigin {
            slot: "origins",
            error: OriginError::InvalidDepth {
                depth: 0,
                expected: 5,
            },
        },
    })?;

    // Step 5: recompile the graph from scratch.
    let graph = compile_two_stage_graph(manifest.to_graph_request())
        .map_err(|error| ManifestVerifyError::GraphCompilation { error })?;

    // Step 7: the transition set is exactly the six kinds.
    validate_transition_set(&graph)?;

    Ok(VerifiedManifest {
        policy_id: recomputed_policy_id,
        vault_id: recomputed_vault_id,
        manifest_hash: recomputed_manifest_hash,
        graph,
        origins: ManifestOriginsSummary {
            withdrawal: summarize_origin(&manifest.origins.withdrawal),
            phone_cancel: summarize_origin(&manifest.origins.phone_cancel),
            spending_destination: manifest
                .origins
                .spending_destination
                .as_ref()
                .map(summarize_origin),
            safety_destination: manifest
                .origins
                .safety_destination
                .as_ref()
                .map(summarize_origin),
        },
        metadata: manifest.metadata().clone(),
    })
}

// ---------------------------------------------------------------------------
// Advisory graph (parsed from the JSON document's `graph` section).
// ---------------------------------------------------------------------------

/// The parsed advisory `graph` section of a JSON manifest document.
///
/// It is **not authoritative**: import recompiles and compares it byte-for-byte
/// against a fresh compile ([`verify_manifest_document`] step 6), and a
/// manifest that omits it still verifies.
#[derive(Debug, Clone)]
pub struct AdvisoryGraph {
    /// Advisory state records keyed by state id.
    pub states: BTreeMap<StateId, AdvisoryState>,
    /// Advisory transitions (looked up by kind, never by index).
    pub transitions: BTreeMap<TransitionKind, AdvisoryTransition>,
    /// The advisory Spending terminal script.
    pub spending_script_pubkey: ScriptBuf,
    /// The advisory final Spending amount.
    pub spending_amount_sat: u64,
    /// The advisory Safety terminal script.
    pub safety_script_pubkey: ScriptBuf,
    /// The advisory materialized future-state outpoints.
    pub future_state_outpoints: BTreeMap<StateId, OutPoint>,
    /// The advisory materialized Safety outpoints.
    pub safety_outpoints: BTreeMap<StateId, OutPoint>,
    /// The advisory final Spending outpoint.
    pub spending_outpoint: OutPoint,
}

/// One advisory state record.
#[derive(Debug, Clone)]
pub struct AdvisoryState {
    /// The state id.
    pub id: StateId,
    /// The state's amount.
    pub amount_sat: u64,
    /// The state's P2TR scriptPubKey.
    pub script_pubkey: ScriptBuf,
    /// The state's P2TR address.
    pub address: String,
    /// The state's Taproot output key.
    pub output_key: [u8; 32],
    /// The state's Taproot merkle root.
    pub merkle_root: [u8; 32],
    /// The state's leaves (looked up by role).
    pub leaves: BTreeMap<LeafRole, AdvisoryLeaf>,
}

/// One advisory leaf record.
#[derive(Debug, Clone)]
pub struct AdvisoryLeaf {
    /// The leaf script.
    pub script: ScriptBuf,
    /// The tapleaf hash.
    pub tapleaf_hash: [u8; 32],
    /// The serialized control block.
    pub control_block: Vec<u8>,
    /// The CTV template hash committed by this leaf.
    pub ctv_template_hash: [u8; 32],
    /// The CTV template preimage.
    pub ctv_preimage: Vec<u8>,
    /// The expected script-path witness weight.
    pub expected_script_path_witness_weight_wu: u64,
}

/// One advisory transition record.
#[derive(Debug, Clone)]
pub struct AdvisoryTransition {
    /// The transition kind.
    pub kind: TransitionKind,
    /// The unsigned consensus serialization (hex).
    pub unsigned_consensus_hex: String,
    /// The txid.
    pub txid: Txid,
    /// The input outpoint.
    pub input_outpoint: OutPoint,
    /// The input sequence.
    pub input_sequence: u32,
    /// The input amount.
    pub input_amount_sat: u64,
    /// The two outputs (value, script).
    pub outputs: Vec<(u64, ScriptBuf)>,
    /// The committed fallback fee.
    pub fallback_fee_sat: u64,
    /// The consensus weight.
    pub weight_wu: u64,
    /// The vsize.
    pub vsize: u64,
    /// The CTV template hash committed by the spending leaf.
    pub ctv_template_hash: [u8; 32],
    /// The CTV template preimage.
    pub ctv_preimage: Vec<u8>,
}

/// Implement DESIGN.md §15.4 in full for a JSON manifest document: steps 1–5
/// via [`verify_manifest`], plus the JSON-declared `manifestHash` check and
/// step 6 (byte-for-byte comparison of the advisory `graph` section against
/// a fresh compile). §15.4 steps 6 (seed match, Task 011) and 7 (chain rescan,
/// [`crate::observation`]) are closed by their own surfaces.
///
/// Every transition is looked up by [`TransitionKind`], never by vector index.
pub fn verify_manifest_document(
    document: &ManifestDocument,
) -> Result<VerifiedManifest, ManifestVerifyError> {
    let verified = verify_manifest(&document.manifest)?;
    if let Some(declared) = document.declared_manifest_hash {
        if declared != verified.manifest_hash {
            return Err(ManifestVerifyError::ManifestHashMismatch {
                declared,
                recomputed: verified.manifest_hash,
            });
        }
    }
    if let Some(advisory) = &document.advisory_graph {
        compare_advisory_graph(advisory, &verified.graph)?;
    }
    Ok(verified)
}

/// Compare a byte region and reject with a field-naming error on mismatch.
fn compare_bytes(
    field: &'static str,
    expected: &[u8],
    actual: &[u8],
) -> Result<(), ManifestVerifyError> {
    if expected != actual {
        return Err(ManifestVerifyError::AdvisoryGraphMismatch { field });
    }
    Ok(())
}

/// Compare an advisory graph section byte-for-byte against the fresh compile
/// (step 6), stopping at the first mismatch with a field-naming error.
fn compare_advisory_graph(
    advisory: &AdvisoryGraph,
    fresh: &CompiledTwoStageGraph,
) -> Result<(), ManifestVerifyError> {
    // Terminal scripts + amounts.
    compare_bytes(
        "spendingScriptPubKey",
        fresh.spending_script_pubkey.as_bytes(),
        advisory.spending_script_pubkey.as_bytes(),
    )?;
    if fresh.spending_amount_sat != advisory.spending_amount_sat {
        return Err(ManifestVerifyError::AdvisoryGraphMismatch {
            field: "spendingAmountSat",
        });
    }
    compare_bytes(
        "safetyScriptPubKey",
        fresh.safety_script_pubkey.as_bytes(),
        advisory.safety_script_pubkey.as_bytes(),
    )?;

    // Every state (looked up by state id).
    for fresh_state in [&fresh.protected, &fresh.cooling1, &fresh.cooling2] {
        let state_key = fresh_state.id.as_str();
        let adv_state = advisory
            .states
            .get(&fresh_state.id)
            .ok_or(ManifestVerifyError::AdvisoryStateMissing { state: state_key })?;
        if fresh_state.amount_sat != adv_state.amount_sat {
            return Err(ManifestVerifyError::AdvisoryGraphMismatch {
                field: concat_state(state_key, "amountSat"),
            });
        }
        compare_bytes(
            concat_state(state_key, "scriptPubKey"),
            fresh_state.script_pubkey.as_bytes(),
            adv_state.script_pubkey.as_bytes(),
        )?;
        if fresh_state.address != adv_state.address {
            return Err(ManifestVerifyError::AdvisoryGraphMismatch {
                field: concat_state(state_key, "address"),
            });
        }
        compare_bytes(
            concat_state(state_key, "outputKey"),
            &fresh_state.output_key,
            &adv_state.output_key,
        )?;
        compare_bytes(
            concat_state(state_key, "merkleRoot"),
            &fresh_state.merkle_root,
            &adv_state.merkle_root,
        )?;

        // Every leaf (looked up by role, never by index).
        if fresh_state.leaves.len() != adv_state.leaves.len() {
            return Err(ManifestVerifyError::AdvisoryGraphMismatch {
                field: concat_state(state_key, "leaves"),
            });
        }
        for fresh_leaf in &fresh_state.leaves {
            let adv_leaf = adv_state.leaves.get(&fresh_leaf.role).ok_or(
                ManifestVerifyError::AdvisoryGraphMismatch {
                    field: concat_leaf(state_key, fresh_leaf.role.as_str(), "role"),
                },
            )?;
            compare_bytes(
                concat_leaf(state_key, fresh_leaf.role.as_str(), "script"),
                fresh_leaf.script.as_bytes(),
                adv_leaf.script.as_bytes(),
            )?;
            compare_bytes(
                concat_leaf(state_key, fresh_leaf.role.as_str(), "tapleafHash"),
                &fresh_leaf.tapleaf_hash,
                &adv_leaf.tapleaf_hash,
            )?;
            compare_bytes(
                concat_leaf(state_key, fresh_leaf.role.as_str(), "controlBlock"),
                &fresh_leaf.control_block,
                &adv_leaf.control_block,
            )?;
            compare_bytes(
                concat_leaf(state_key, fresh_leaf.role.as_str(), "ctvTemplateHash"),
                &fresh_leaf.ctv_template_hash,
                &adv_leaf.ctv_template_hash,
            )?;
            compare_bytes(
                concat_leaf(state_key, fresh_leaf.role.as_str(), "ctvPreimage"),
                &fresh_leaf.ctv_preimage,
                &adv_leaf.ctv_preimage,
            )?;
            if fresh_leaf.expected_script_path_witness_weight_wu
                != adv_leaf.expected_script_path_witness_weight_wu
            {
                return Err(ManifestVerifyError::AdvisoryGraphMismatch {
                    field: concat_leaf(state_key, fresh_leaf.role.as_str(), "witnessWeightWu"),
                });
            }
        }
    }

    // Every transition (looked up by kind, never by vector index).
    for fresh_tx in &fresh.transitions {
        let kind_key = fresh_tx.kind.as_str();
        let adv_tx = advisory
            .transitions
            .get(&fresh_tx.kind)
            .ok_or(ManifestVerifyError::AdvisoryTransitionMissing { kind: kind_key })?;
        if fresh_tx.unsigned_consensus_hex != adv_tx.unsigned_consensus_hex {
            return Err(ManifestVerifyError::AdvisoryGraphMismatch {
                field: concat_tx(kind_key, "rawHex"),
            });
        }
        if fresh_tx.txid != adv_tx.txid {
            return Err(ManifestVerifyError::AdvisoryGraphMismatch {
                field: concat_tx(kind_key, "txid"),
            });
        }
        if fresh_tx.input_outpoint != adv_tx.input_outpoint {
            return Err(ManifestVerifyError::AdvisoryGraphMismatch {
                field: concat_tx(kind_key, "inputOutpoint"),
            });
        }
        if fresh_tx.input_sequence != adv_tx.input_sequence {
            return Err(ManifestVerifyError::AdvisoryGraphMismatch {
                field: concat_tx(kind_key, "inputSequence"),
            });
        }
        if fresh_tx.input_amount_sat != adv_tx.input_amount_sat {
            return Err(ManifestVerifyError::AdvisoryGraphMismatch {
                field: concat_tx(kind_key, "inputAmountSat"),
            });
        }
        if fresh_tx.outputs.len() != adv_tx.outputs.len() {
            return Err(ManifestVerifyError::AdvisoryGraphMismatch {
                field: concat_tx(kind_key, "outputs"),
            });
        }
        for (i, (fresh_out, adv_out)) in fresh_tx
            .outputs
            .iter()
            .zip(adv_tx.outputs.iter())
            .enumerate()
        {
            if fresh_out.value.to_sat() != adv_out.0
                || fresh_out.script_pubkey.as_bytes() != adv_out.1.as_bytes()
            {
                return Err(ManifestVerifyError::AdvisoryGraphMismatch {
                    field: concat_tx(kind_key, &format!("outputs[{i}]")),
                });
            }
        }
        if fresh_tx.fallback_fee_sat != adv_tx.fallback_fee_sat {
            return Err(ManifestVerifyError::AdvisoryGraphMismatch {
                field: concat_tx(kind_key, "fallbackFeeSat"),
            });
        }
        if fresh_tx.weight_wu != adv_tx.weight_wu {
            return Err(ManifestVerifyError::AdvisoryGraphMismatch {
                field: concat_tx(kind_key, "weightWu"),
            });
        }
        if fresh_tx.vsize != adv_tx.vsize {
            return Err(ManifestVerifyError::AdvisoryGraphMismatch {
                field: concat_tx(kind_key, "vsize"),
            });
        }
        if fresh_tx.ctv_template_hash != adv_tx.ctv_template_hash {
            return Err(ManifestVerifyError::AdvisoryGraphMismatch {
                field: concat_tx(kind_key, "ctvTemplateHash"),
            });
        }
        if fresh_tx.ctv_preimage != adv_tx.ctv_preimage {
            return Err(ManifestVerifyError::AdvisoryGraphMismatch {
                field: concat_tx(kind_key, "ctvPreimage"),
            });
        }
    }

    // Materialized outpoints.
    for (state_key, fresh_op, field) in [
        (
            "protected",
            fresh.future_state_outpoints[&StateId::Protected],
            "futureStateOutpoints.protected",
        ),
        (
            "cooling1",
            fresh.future_state_outpoints[&StateId::Cooling1],
            "futureStateOutpoints.cooling1",
        ),
        (
            "cooling2",
            fresh.future_state_outpoints[&StateId::Cooling2],
            "futureStateOutpoints.cooling2",
        ),
        (
            "protected",
            fresh.safety_outpoints[&StateId::Protected],
            "safetyOutpoints.protected",
        ),
        (
            "cooling1",
            fresh.safety_outpoints[&StateId::Cooling1],
            "safetyOutpoints.cooling1",
        ),
        (
            "cooling2",
            fresh.safety_outpoints[&StateId::Cooling2],
            "safetyOutpoints.cooling2",
        ),
    ] {
        let expected = match field {
            s if s.starts_with("futureStateOutpoints") => advisory
                .future_state_outpoints
                .get(&match state_key {
                    "protected" => StateId::Protected,
                    "cooling1" => StateId::Cooling1,
                    _ => StateId::Cooling2,
                })
                .copied(),
            _ => advisory
                .safety_outpoints
                .get(&match state_key {
                    "protected" => StateId::Protected,
                    "cooling1" => StateId::Cooling1,
                    _ => StateId::Cooling2,
                })
                .copied(),
        };
        if expected != Some(fresh_op) {
            return Err(ManifestVerifyError::AdvisoryGraphMismatch { field });
        }
    }
    if fresh.spending_outpoint != advisory.spending_outpoint {
        return Err(ManifestVerifyError::AdvisoryGraphMismatch {
            field: "spendingOutpoint",
        });
    }

    Ok(())
}

fn concat_state(state: &str, field: &str) -> &'static str {
    // Callers only ever pass statically known pairs; build a small static pool
    // of the exact field names used by the comparison so the error carries a
    // stable, diffable name.
    static POOL: [&str; 6] = [
        "amountSat",
        "scriptPubKey",
        "address",
        "outputKey",
        "merkleRoot",
        "leaves",
    ];
    let idx = POOL.iter().position(|f| *f == field).unwrap_or(5);
    match (state, idx) {
        ("protected", 0) => "state.protected.amountSat",
        ("protected", 1) => "state.protected.scriptPubKey",
        ("protected", 2) => "state.protected.address",
        ("protected", 3) => "state.protected.outputKey",
        ("protected", 4) => "state.protected.merkleRoot",
        ("protected", 5) => "state.protected.leaves",
        ("cooling1", 0) => "state.cooling1.amountSat",
        ("cooling1", 1) => "state.cooling1.scriptPubKey",
        ("cooling1", 2) => "state.cooling1.address",
        ("cooling1", 3) => "state.cooling1.outputKey",
        ("cooling1", 4) => "state.cooling1.merkleRoot",
        ("cooling1", 5) => "state.cooling1.leaves",
        ("cooling2", 0) => "state.cooling2.amountSat",
        ("cooling2", 1) => "state.cooling2.scriptPubKey",
        ("cooling2", 2) => "state.cooling2.address",
        ("cooling2", 3) => "state.cooling2.outputKey",
        ("cooling2", 4) => "state.cooling2.merkleRoot",
        ("cooling2", 5) => "state.cooling2.leaves",
        _ => "advisoryGraph",
    }
}

/// Concatenate a leaf field name into a static string (only the fixed leaf
/// field names are pooled).
fn concat_leaf(state: &str, role: &str, field: &str) -> &'static str {
    let field_idx = match field {
        "" => 0,
        "script" => 1,
        "tapleafHash" => 2,
        "controlBlock" => 3,
        "ctvTemplateHash" => 4,
        "ctvPreimage" => 5,
        "witnessWeightWu" => 6,
        _ => 0,
    };
    // Build the base name from state + role.
    match (state, role) {
        ("protected", "begin") => match field_idx {
            1 => "state.protected.leaf.begin.script",
            2 => "state.protected.leaf.begin.tapleafHash",
            3 => "state.protected.leaf.begin.controlBlock",
            4 => "state.protected.leaf.begin.ctvTemplateHash",
            5 => "state.protected.leaf.begin.ctvPreimage",
            6 => "state.protected.leaf.begin.witnessWeightWu",
            _ => "state.protected.leaf.begin.role",
        },
        ("protected", "cancel-guardian") => match field_idx {
            1 => "state.protected.leaf.cancel-guardian.script",
            2 => "state.protected.leaf.cancel-guardian.tapleafHash",
            3 => "state.protected.leaf.cancel-guardian.controlBlock",
            4 => "state.protected.leaf.cancel-guardian.ctvTemplateHash",
            5 => "state.protected.leaf.cancel-guardian.ctvPreimage",
            6 => "state.protected.leaf.cancel-guardian.witnessWeightWu",
            _ => "state.protected.leaf.cancel-guardian.role",
        },
        ("protected", "cancel-phone") => match field_idx {
            1 => "state.protected.leaf.cancel-phone.script",
            2 => "state.protected.leaf.cancel-phone.tapleafHash",
            3 => "state.protected.leaf.cancel-phone.controlBlock",
            4 => "state.protected.leaf.cancel-phone.ctvTemplateHash",
            5 => "state.protected.leaf.cancel-phone.ctvPreimage",
            6 => "state.protected.leaf.cancel-phone.witnessWeightWu",
            _ => "state.protected.leaf.cancel-phone.role",
        },
        ("cooling1", "advance-cooling1") => match field_idx {
            1 => "state.cooling1.leaf.advance-cooling1.script",
            2 => "state.cooling1.leaf.advance-cooling1.tapleafHash",
            3 => "state.cooling1.leaf.advance-cooling1.controlBlock",
            4 => "state.cooling1.leaf.advance-cooling1.ctvTemplateHash",
            5 => "state.cooling1.leaf.advance-cooling1.ctvPreimage",
            6 => "state.cooling1.leaf.advance-cooling1.witnessWeightWu",
            _ => "state.cooling1.leaf.advance-cooling1.role",
        },
        ("cooling1", "cancel-guardian") => match field_idx {
            1 => "state.cooling1.leaf.cancel-guardian.script",
            2 => "state.cooling1.leaf.cancel-guardian.tapleafHash",
            3 => "state.cooling1.leaf.cancel-guardian.controlBlock",
            4 => "state.cooling1.leaf.cancel-guardian.ctvTemplateHash",
            5 => "state.cooling1.leaf.cancel-guardian.ctvPreimage",
            6 => "state.cooling1.leaf.cancel-guardian.witnessWeightWu",
            _ => "state.cooling1.leaf.cancel-guardian.role",
        },
        ("cooling1", "cancel-phone") => match field_idx {
            1 => "state.cooling1.leaf.cancel-phone.script",
            2 => "state.cooling1.leaf.cancel-phone.tapleafHash",
            3 => "state.cooling1.leaf.cancel-phone.controlBlock",
            4 => "state.cooling1.leaf.cancel-phone.ctvTemplateHash",
            5 => "state.cooling1.leaf.cancel-phone.ctvPreimage",
            6 => "state.cooling1.leaf.cancel-phone.witnessWeightWu",
            _ => "state.cooling1.leaf.cancel-phone.role",
        },
        ("cooling2", "advance-cooling2") => match field_idx {
            1 => "state.cooling2.leaf.advance-cooling2.script",
            2 => "state.cooling2.leaf.advance-cooling2.tapleafHash",
            3 => "state.cooling2.leaf.advance-cooling2.controlBlock",
            4 => "state.cooling2.leaf.advance-cooling2.ctvTemplateHash",
            5 => "state.cooling2.leaf.advance-cooling2.ctvPreimage",
            6 => "state.cooling2.leaf.advance-cooling2.witnessWeightWu",
            _ => "state.cooling2.leaf.advance-cooling2.role",
        },
        ("cooling2", "cancel-guardian") => match field_idx {
            1 => "state.cooling2.leaf.cancel-guardian.script",
            2 => "state.cooling2.leaf.cancel-guardian.tapleafHash",
            3 => "state.cooling2.leaf.cancel-guardian.controlBlock",
            4 => "state.cooling2.leaf.cancel-guardian.ctvTemplateHash",
            5 => "state.cooling2.leaf.cancel-guardian.ctvPreimage",
            6 => "state.cooling2.leaf.cancel-guardian.witnessWeightWu",
            _ => "state.cooling2.leaf.cancel-guardian.role",
        },
        ("cooling2", "cancel-phone") => match field_idx {
            1 => "state.cooling2.leaf.cancel-phone.script",
            2 => "state.cooling2.leaf.cancel-phone.tapleafHash",
            3 => "state.cooling2.leaf.cancel-phone.controlBlock",
            4 => "state.cooling2.leaf.cancel-phone.ctvTemplateHash",
            5 => "state.cooling2.leaf.cancel-phone.ctvPreimage",
            6 => "state.cooling2.leaf.cancel-phone.witnessWeightWu",
            _ => "state.cooling2.leaf.cancel-phone.role",
        },
        _ => "advisoryGraph",
    }
}

/// Concatenate a transition field name into a static string (only the fixed
/// transition field names are pooled).
fn concat_tx(kind: &str, field: &str) -> &'static str {
    let field_idx = match field {
        "rawHex" => 0,
        "txid" => 1,
        "inputOutpoint" => 2,
        "inputSequence" => 3,
        "inputAmountSat" => 4,
        "outputs" => 5,
        "fallbackFeeSat" => 6,
        "weightWu" => 7,
        "vsize" => 8,
        "ctvTemplateHash" => 9,
        "ctvPreimage" => 10,
        s if s.starts_with("outputs[") => 11,
        _ => 12,
    };
    match (kind, field_idx) {
        ("begin", 0) => "transition.begin.rawHex",
        ("begin", 1) => "transition.begin.txid",
        ("begin", 2) => "transition.begin.inputOutpoint",
        ("begin", 3) => "transition.begin.inputSequence",
        ("begin", 4) => "transition.begin.inputAmountSat",
        ("begin", 5) => "transition.begin.outputs",
        ("begin", 6) => "transition.begin.fallbackFeeSat",
        ("begin", 7) => "transition.begin.weightWu",
        ("begin", 8) => "transition.begin.vsize",
        ("begin", 9) => "transition.begin.ctvTemplateHash",
        ("begin", 10) => "transition.begin.ctvPreimage",
        ("begin", 11) => "transition.begin.outputs[i]",
        ("advance-cooling1", 0) => "transition.advance-cooling1.rawHex",
        ("advance-cooling1", 1) => "transition.advance-cooling1.txid",
        ("advance-cooling1", 2) => "transition.advance-cooling1.inputOutpoint",
        ("advance-cooling1", 3) => "transition.advance-cooling1.inputSequence",
        ("advance-cooling1", 4) => "transition.advance-cooling1.inputAmountSat",
        ("advance-cooling1", 5) => "transition.advance-cooling1.outputs",
        ("advance-cooling1", 6) => "transition.advance-cooling1.fallbackFeeSat",
        ("advance-cooling1", 7) => "transition.advance-cooling1.weightWu",
        ("advance-cooling1", 8) => "transition.advance-cooling1.vsize",
        ("advance-cooling1", 9) => "transition.advance-cooling1.ctvTemplateHash",
        ("advance-cooling1", 10) => "transition.advance-cooling1.ctvPreimage",
        ("advance-cooling1", 11) => "transition.advance-cooling1.outputs[i]",
        ("advance-cooling2", 0) => "transition.advance-cooling2.rawHex",
        ("advance-cooling2", 1) => "transition.advance-cooling2.txid",
        ("advance-cooling2", 2) => "transition.advance-cooling2.inputOutpoint",
        ("advance-cooling2", 3) => "transition.advance-cooling2.inputSequence",
        ("advance-cooling2", 4) => "transition.advance-cooling2.inputAmountSat",
        ("advance-cooling2", 5) => "transition.advance-cooling2.outputs",
        ("advance-cooling2", 6) => "transition.advance-cooling2.fallbackFeeSat",
        ("advance-cooling2", 7) => "transition.advance-cooling2.weightWu",
        ("advance-cooling2", 8) => "transition.advance-cooling2.vsize",
        ("advance-cooling2", 9) => "transition.advance-cooling2.ctvTemplateHash",
        ("advance-cooling2", 10) => "transition.advance-cooling2.ctvPreimage",
        ("advance-cooling2", 11) => "transition.advance-cooling2.outputs[i]",
        ("panic-protected", 0) => "transition.panic-protected.rawHex",
        ("panic-protected", 1) => "transition.panic-protected.txid",
        ("panic-protected", 2) => "transition.panic-protected.inputOutpoint",
        ("panic-protected", 3) => "transition.panic-protected.inputSequence",
        ("panic-protected", 4) => "transition.panic-protected.inputAmountSat",
        ("panic-protected", 5) => "transition.panic-protected.outputs",
        ("panic-protected", 6) => "transition.panic-protected.fallbackFeeSat",
        ("panic-protected", 7) => "transition.panic-protected.weightWu",
        ("panic-protected", 8) => "transition.panic-protected.vsize",
        ("panic-protected", 9) => "transition.panic-protected.ctvTemplateHash",
        ("panic-protected", 10) => "transition.panic-protected.ctvPreimage",
        ("panic-protected", 11) => "transition.panic-protected.outputs[i]",
        ("panic-cooling1", 0) => "transition.panic-cooling1.rawHex",
        ("panic-cooling1", 1) => "transition.panic-cooling1.txid",
        ("panic-cooling1", 2) => "transition.panic-cooling1.inputOutpoint",
        ("panic-cooling1", 3) => "transition.panic-cooling1.inputSequence",
        ("panic-cooling1", 4) => "transition.panic-cooling1.inputAmountSat",
        ("panic-cooling1", 5) => "transition.panic-cooling1.outputs",
        ("panic-cooling1", 6) => "transition.panic-cooling1.fallbackFeeSat",
        ("panic-cooling1", 7) => "transition.panic-cooling1.weightWu",
        ("panic-cooling1", 8) => "transition.panic-cooling1.vsize",
        ("panic-cooling1", 9) => "transition.panic-cooling1.ctvTemplateHash",
        ("panic-cooling1", 10) => "transition.panic-cooling1.ctvPreimage",
        ("panic-cooling1", 11) => "transition.panic-cooling1.outputs[i]",
        ("panic-cooling2", 0) => "transition.panic-cooling2.rawHex",
        ("panic-cooling2", 1) => "transition.panic-cooling2.txid",
        ("panic-cooling2", 2) => "transition.panic-cooling2.inputOutpoint",
        ("panic-cooling2", 3) => "transition.panic-cooling2.inputSequence",
        ("panic-cooling2", 4) => "transition.panic-cooling2.inputAmountSat",
        ("panic-cooling2", 5) => "transition.panic-cooling2.outputs",
        ("panic-cooling2", 6) => "transition.panic-cooling2.fallbackFeeSat",
        ("panic-cooling2", 7) => "transition.panic-cooling2.weightWu",
        ("panic-cooling2", 8) => "transition.panic-cooling2.vsize",
        ("panic-cooling2", 9) => "transition.panic-cooling2.ctvTemplateHash",
        ("panic-cooling2", 10) => "transition.panic-cooling2.ctvPreimage",
        ("panic-cooling2", 11) => "transition.panic-cooling2.outputs[i]",
        _ => "advisoryGraph",
    }
}

// ---------------------------------------------------------------------------
// JSON interchange encoding + decoding (DESIGN.md §15.2).
// ---------------------------------------------------------------------------

/// The parsed JSON interchange document returned by [`manifest_from_json`].
///
/// Carries the [`VaultManifest`], the optional **advisory** `graph` section
/// (never authoritative — import recompiles and compares it byte-for-byte), and
/// the document's declared `manifestHash` (checked by
/// [`verify_manifest_document`]).
#[derive(Debug, Clone)]
pub struct ManifestDocument {
    /// The manifest parsed from the document's policy/funding/origins/metadata.
    pub manifest: VaultManifest,
    /// The parsed advisory `graph` section, if the document carried one.
    pub advisory_graph: Option<AdvisoryGraph>,
    /// The document's declared `manifestHash` (never trusted).
    pub declared_manifest_hash: Option<[u8; 32]>,
}

/// Escape a JSON string's backslashes and quotes.
fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// A JSON string literal.
fn json_quote(s: &str) -> String {
    format!("\"{}\"", esc(s))
}

/// A JSON string literal for a byte slice's lowercase hex.
fn json_hex_quote(bytes: &[u8]) -> String {
    json_quote(&hex(bytes))
}

/// Render an origin path as `m/86'/1'/account'/role/index`.
fn origin_path_string(path: &[u32]) -> String {
    let mut s = String::from("m");
    for element in path {
        if element & HARDENED_BIT != 0 {
            s.push_str(&format!("/{}'", element & !HARDENED_BIT));
        } else {
            s.push_str(&format!("/{element}"));
        }
    }
    s
}

/// Render an origin as a JSON object `{"masterFingerprint", "path"}`.
fn origin_json(origin: &KeyOrigin) -> String {
    format!(
        "{{\"masterFingerprint\": {},\"path\": {}}}",
        json_hex_quote(&origin.master_fingerprint),
        json_quote(&origin_path_string(&origin.path))
    )
}

/// Render an optional origin slot as a JSON object or `null`.
fn optional_origin_json(origin: &Option<KeyOrigin>) -> String {
    match origin {
        Some(o) => origin_json(o),
        None => "null".to_string(),
    }
}

/// Encode the manifest as the separately versioned JSON interchange document.
///
/// UTF-8, no BOM, LF line endings, exactly one trailing newline. Keys are
/// lowerCamelCase and emitted in a frozen documented order (stable across
/// runs). When `graph` is supplied, the document carries the **advisory**
/// `graph` section (the Task 009 presentation via the single consolidated
/// encoder). The JSON document is never hashed — `manifest_hash` is always over
/// `M`. Txids and outpoints are rendered in Bitcoin **display** (byte-reversed)
/// order, unlike the binary encoding's internal order.
///
/// Document key order: `schema`, `version`, `policyId`, `vaultId`, `network`,
/// `policy`, `funding`, `origins`, `metadata`, `manifestHash`, `graph`.
pub fn manifest_to_json(manifest: &VaultManifest, graph: Option<&CompiledTwoStageGraph>) -> String {
    let mut s = String::new();
    s.push_str("{\n");
    s.push_str(&format!(
        "  \"schema\": {},\n",
        json_quote(MANIFEST_SCHEMA_TAG)
    ));
    s.push_str(&format!("  \"version\": {},\n", MANIFEST_VERSION));
    s.push_str(&format!(
        "  \"policyId\": {},\n",
        json_hex_quote(&manifest.policy_id())
    ));
    s.push_str(&format!(
        "  \"vaultId\": {},\n",
        json_hex_quote(&manifest.vault_id())
    ));
    s.push_str(&format!(
        "  \"network\": {},\n",
        json_quote(match manifest.network {
            Network::Regtest => "regtest",
            Network::Signet => "signet",
            _ => unreachable!("manifest network is regtest or signet"),
        })
    ));

    // Policy core.
    s.push_str("  \"policy\": {\n");
    s.push_str(&format!(
        "    \"policySchemaVersion\": {},\n",
        POLICY_SCHEMA_VERSION
    ));
    s.push_str(&format!("    \"graphKind\": {},\n", GRAPH_KIND_TWO_STAGE));
    s.push_str(&format!(
        "    \"protectedAmountSat\": {},\n",
        manifest.protected_amount_sat
    ));
    s.push_str(&format!(
        "    \"spendingScriptPubKey\": {},\n",
        json_hex_quote(manifest.spending_script_pubkey.as_bytes())
    ));
    s.push_str(&format!(
        "    \"safetyScriptPubKey\": {},\n",
        json_hex_quote(manifest.safety_script_pubkey.as_bytes())
    ));
    s.push_str(&format!(
        "    \"withdrawalKey\": {},\n",
        json_hex_quote(&manifest.withdrawal_key.serialize())
    ));
    s.push_str(&format!(
        "    \"phoneCancelKey\": {},\n",
        json_hex_quote(&manifest.phone_cancel_key.serialize())
    ));
    s.push_str(&format!(
        "    \"guardianCancelKey\": {},\n",
        json_hex_quote(&manifest.guardian_cancel_key.serialize())
    ));
    s.push_str(&format!(
        "    \"cooling1DelayBlocks\": {},\n",
        manifest.cooling1_delay_blocks
    ));
    s.push_str(&format!(
        "    \"cooling2DelayBlocks\": {},\n",
        manifest.cooling2_delay_blocks
    ));
    s.push_str(&format!(
        "    \"beginFallbackFeeSat\": {},\n",
        manifest.begin_fallback_fee_sat
    ));
    s.push_str(&format!(
        "    \"cooling1AdvanceFallbackFeeSat\": {},\n",
        manifest.cooling1_advance_fallback_fee_sat
    ));
    s.push_str(&format!(
        "    \"cooling2AdvanceFallbackFeeSat\": {},\n",
        manifest.cooling2_advance_fallback_fee_sat
    ));
    s.push_str(&format!(
        "    \"protectedPanicFallbackFeeSat\": {},\n",
        manifest.protected_panic_fallback_fee_sat
    ));
    s.push_str(&format!(
        "    \"cooling1PanicFallbackFeeSat\": {},\n",
        manifest.cooling1_panic_fallback_fee_sat
    ));
    s.push_str(&format!(
        "    \"cooling2PanicFallbackFeeSat\": {}\n",
        manifest.cooling2_panic_fallback_fee_sat
    ));
    s.push_str("  },\n");

    // Funding anchor (display-order txid).
    s.push_str("  \"funding\": {\n");
    s.push_str(&format!(
        "    \"protectedOutpoint\": {}\n",
        json_quote(&format!(
            "{}:{}",
            manifest.protected_outpoint.txid, manifest.protected_outpoint.vout
        ))
    ));
    s.push_str("  },\n");

    // Origins.
    s.push_str("  \"origins\": {\n");
    s.push_str(&format!(
        "    \"withdrawal\": {},\n",
        origin_json(&manifest.origins.withdrawal)
    ));
    s.push_str(&format!(
        "    \"phoneCancel\": {},\n",
        origin_json(&manifest.origins.phone_cancel)
    ));
    s.push_str(&format!(
        "    \"spendingDestination\": {},\n",
        optional_origin_json(&manifest.origins.spending_destination)
    ));
    s.push_str(&format!(
        "    \"safetyDestination\": {}\n",
        optional_origin_json(&manifest.origins.safety_destination)
    ));
    s.push_str("  },\n");

    // Metadata.
    s.push_str("  \"metadata\": {\n");
    s.push_str(&format!(
        "    \"createdAtUnixMs\": {},\n",
        manifest.metadata.created_at_unix_ms
    ));
    s.push_str(&format!(
        "    \"birthdayHeight\": {},\n",
        manifest.metadata.birthday_height
    ));
    match &manifest.metadata.label {
        Some(label) => s.push_str(&format!("    \"label\": {}\n", json_quote(label))),
        None => s.push_str("    \"label\": null\n"),
    }
    s.push_str("  },\n");

    if let Some(g) = graph {
        s.push_str(&format!(
            "  \"manifestHash\": {},\n",
            json_hex_quote(&manifest.manifest_hash())
        ));
        s.push_str("  \"graph\": ");
        s.push_str(&graph_to_json(g));
        s.push('\n');
    } else {
        s.push_str(&format!(
            "  \"manifestHash\": {}\n",
            json_hex_quote(&manifest.manifest_hash())
        ));
    }
    s.push_str("}\n");
    s
}

// ---------------------------------------------------------------------------
// Strict JSON parser (no serde; vault-core keeps its zero-dependency policy).
// ---------------------------------------------------------------------------

/// A minimal strict JSON value. Object members preserve insertion order and are
/// checked for duplicate keys during parsing.
#[derive(Debug, Clone)]
enum JsonValue {
    Null,
    /// The manifest schema has no JSON `bool` fields; `true`/`false` parse to
    /// this marker and are rejected by the schema decoder wherever a string or
    /// integer is expected.
    Bool(()),
    /// The raw numeric text (may contain `.`/`e`/`E`; the schema decoder
    /// rejects fractions/exponents/out-of-range for integer fields).
    Num(String),
    Str(String),
    Arr(Vec<JsonValue>),
    Obj(Vec<(String, JsonValue)>),
}

impl JsonValue {
    fn as_obj(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            JsonValue::Obj(f) => Some(f),
            _ => None,
        }
    }
    fn as_arr(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Arr(a) => Some(a),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::Str(s) => Some(s),
            _ => None,
        }
    }
    fn is_null(&self) -> bool {
        matches!(self, JsonValue::Null)
    }
}

/// Errors produced while parsing/decoding the JSON interchange encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestJsonError {
    /// The document is not syntactically valid JSON.
    InvalidJson {
        /// A human-readable location message.
        message: String,
    },
    /// A JSON object repeats a key.
    DuplicateKey {
        /// The repeated key.
        key: String,
    },
    /// A JSON object carries a key this schema does not define (import never
    /// partially accepts).
    UnknownKey {
        /// The offending key.
        key: String,
    },
    /// A required field is absent.
    MissingField {
        /// The missing field.
        field: &'static str,
    },
    /// A field has the wrong JSON type.
    WrongType {
        /// The field.
        field: &'static str,
        /// The expected JSON type.
        expected: &'static str,
    },
    /// An integer field was given a fractional number.
    FractionNotAllowed {
        /// The field.
        field: &'static str,
    },
    /// An integer field was given exponent notation.
    ExponentNotAllowed {
        /// The field.
        field: &'static str,
    },
    /// An integer field is out of its representable/declared range.
    IntegerOutOfRange {
        /// The field.
        field: &'static str,
        /// The raw numeric text.
        value: String,
    },
    /// A hex field is malformed (odd length, uppercase, or non-hex).
    InvalidHex {
        /// The field.
        field: &'static str,
        /// A detail message.
        message: &'static str,
    },
    /// The network string is not `regtest` or `signet`.
    InvalidNetwork {
        /// The offending value.
        value: String,
    },
    /// An outpoint string is malformed.
    InvalidOutpoint {
        /// The field.
        field: &'static str,
        /// A detail message.
        message: String,
    },
    /// An origin path string is malformed.
    InvalidOriginPath {
        /// The origin slot.
        field: &'static str,
        /// A detail message.
        message: String,
    },
    /// An origin fingerprint string is malformed.
    InvalidOriginFingerprint {
        /// The origin slot.
        field: &'static str,
        /// A detail message.
        message: &'static str,
    },
    /// The document's `schema` is not `latch.vault.manifest`.
    InvalidSchema {
        /// The observed schema string.
        schema: String,
    },
    /// A version field is not 1.
    UnsupportedVersion {
        /// The field.
        field: &'static str,
        /// The observed value.
        version: u64,
    },
    /// A key origin failed validation.
    InvalidOrigin {
        /// The origin slot.
        slot: &'static str,
        /// The precise failure.
        error: OriginError,
    },
    /// The metadata failed its field bounds.
    InvalidMetadata {
        /// The offending metadata field.
        field: &'static str,
        /// The precise failure.
        error: MetadataError,
    },
    /// The manifest inputs failed build validation.
    Build {
        /// The underlying build error.
        error: ManifestBuildError,
    },
}

impl core::fmt::Display for ManifestJsonError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ManifestJsonError::InvalidJson { message } => write!(f, "invalid JSON: {message}"),
            ManifestJsonError::DuplicateKey { key } => write!(f, "duplicate JSON key {key:?}"),
            ManifestJsonError::UnknownKey { key } => write!(f, "unknown JSON key {key:?}"),
            ManifestJsonError::MissingField { field } => write!(f, "missing field {field}"),
            ManifestJsonError::WrongType { field, expected } => {
                write!(f, "field {field} must be a JSON {expected}")
            }
            ManifestJsonError::FractionNotAllowed { field } => {
                write!(f, "field {field} must be an integer (no fraction)")
            }
            ManifestJsonError::ExponentNotAllowed { field } => {
                write!(f, "field {field} must be an integer (no exponent)")
            }
            ManifestJsonError::IntegerOutOfRange { field, value } => {
                write!(f, "field {field} integer {value} is out of range")
            }
            ManifestJsonError::InvalidHex { field, message } => {
                write!(f, "field {field} invalid hex: {message}")
            }
            ManifestJsonError::InvalidNetwork { value } => {
                write!(f, "unsupported network string {value:?}")
            }
            ManifestJsonError::InvalidOutpoint { field, message } => {
                write!(f, "field {field} invalid outpoint: {message}")
            }
            ManifestJsonError::InvalidOriginPath { field, message } => {
                write!(f, "field {field} invalid origin path: {message}")
            }
            ManifestJsonError::InvalidOriginFingerprint { field, message } => {
                write!(f, "field {field} invalid fingerprint: {message}")
            }
            ManifestJsonError::InvalidSchema { schema } => {
                write!(f, "unsupported schema {schema:?}")
            }
            ManifestJsonError::UnsupportedVersion { field, version } => {
                write!(f, "unsupported {field} version {version}")
            }
            ManifestJsonError::InvalidOrigin { slot, error } => {
                write!(f, "invalid {slot} origin: {error}")
            }
            ManifestJsonError::InvalidMetadata { field, error } => {
                write!(f, "invalid metadata field {field}: {error}")
            }
            ManifestJsonError::Build { error } => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for ManifestJsonError {}

struct JsonParser<'a> {
    b: &'a [u8],
    p: usize,
}

fn parse_json(bytes: &[u8]) -> Result<JsonValue, ManifestJsonError> {
    // The JSON interchange format is UTF-8, no BOM. A leading BOM is rejected.
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        return Err(ManifestJsonError::InvalidJson {
            message: "leading BOM".to_string(),
        });
    }
    let mut parser = JsonParser { b: bytes, p: 0 };
    let value = parser.value()?;
    parser.skip_ws();
    if parser.p != parser.b.len() {
        return Err(ManifestJsonError::InvalidJson {
            message: format!("trailing bytes at byte {}", parser.p),
        });
    }
    Ok(value)
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.p < self.b.len() && matches!(self.b[self.p], b' ' | b'\t' | b'\n' | b'\r') {
            self.p += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.p).copied()
    }

    fn value(&mut self) -> Result<JsonValue, ManifestJsonError> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.obj(),
            Some(b'[') => self.arr(),
            Some(b'"') => Ok(JsonValue::Str(self.string()?)),
            Some(b't') => self.lit("true", JsonValue::Bool(())),
            Some(b'f') => self.lit("false", JsonValue::Bool(())),
            Some(b'n') => self.lit("null", JsonValue::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(c) => Err(ManifestJsonError::InvalidJson {
                message: format!("unexpected byte 0x{c:02x} at {}", self.p),
            }),
            None => Err(ManifestJsonError::InvalidJson {
                message: "unexpected end of input".to_string(),
            }),
        }
    }

    fn lit(&mut self, w: &str, v: JsonValue) -> Result<JsonValue, ManifestJsonError> {
        if self.b.len() - self.p < w.len() || &self.b[self.p..self.p + w.len()] != w.as_bytes() {
            return Err(ManifestJsonError::InvalidJson {
                message: format!("bad literal at {}", self.p),
            });
        }
        self.p += w.len();
        Ok(v)
    }

    fn number(&mut self) -> Result<JsonValue, ManifestJsonError> {
        let start = self.p;
        if self.peek() == Some(b'-') {
            self.p += 1;
        }
        match self.peek() {
            Some(b'0') => self.p += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.p += 1;
                }
            }
            _ => {
                return Err(ManifestJsonError::InvalidJson {
                    message: format!("bad number at {}", start),
                })
            }
        }
        if self.peek() == Some(b'.') {
            self.p += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(ManifestJsonError::InvalidJson {
                    message: format!("bad fraction at {}", self.p),
                });
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.p += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.p += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.p += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(ManifestJsonError::InvalidJson {
                    message: format!("bad exponent at {}", self.p),
                });
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.p += 1;
            }
        }
        Ok(JsonValue::Num(
            String::from_utf8_lossy(&self.b[start..self.p]).into_owned(),
        ))
    }

    fn string(&mut self) -> Result<String, ManifestJsonError> {
        debug_assert_eq!(self.peek(), Some(b'"'));
        self.p += 1;
        let mut out = Vec::new();
        loop {
            let b = *self.b.get(self.p).ok_or(ManifestJsonError::InvalidJson {
                message: "unterminated string".to_string(),
            })?;
            self.p += 1;
            match b {
                b'"' => break,
                b'\\' => {
                    let e = *self.b.get(self.p).ok_or(ManifestJsonError::InvalidJson {
                        message: "bad escape".to_string(),
                    })?;
                    self.p += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'\\' => out.push(b'\\'),
                        b'"' => out.push(b'"'),
                        b'/' => out.push(b'/'),
                        b'u' => {
                            let hex = self.b.get(self.p..self.p + 4).ok_or(
                                ManifestJsonError::InvalidJson {
                                    message: "bad unicode escape".to_string(),
                                },
                            )?;
                            let cp = u32::from_str_radix(
                                std::str::from_utf8(hex).map_err(|_| {
                                    ManifestJsonError::InvalidJson {
                                        message: "bad unicode escape".to_string(),
                                    }
                                })?,
                                16,
                            )
                            .map_err(|_| {
                                ManifestJsonError::InvalidJson {
                                    message: "bad unicode escape".to_string(),
                                }
                            })?;
                            self.p += 4;
                            let ch = char::from_u32(cp).ok_or(ManifestJsonError::InvalidJson {
                                message: "invalid unicode codepoint".to_string(),
                            })?;
                            out.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
                        }
                        _ => {
                            return Err(ManifestJsonError::InvalidJson {
                                message: "bad escape".to_string(),
                            })
                        }
                    }
                }
                _ => out.push(b),
            }
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    fn obj(&mut self) -> Result<JsonValue, ManifestJsonError> {
        debug_assert_eq!(self.peek(), Some(b'{'));
        self.p += 1;
        let mut fields = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.p += 1;
            return Ok(JsonValue::Obj(fields));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(ManifestJsonError::InvalidJson {
                    message: "expected object key".to_string(),
                });
            }
            let key = self.string()?;
            if fields.iter().any(|(k, _)| k == &key) {
                return Err(ManifestJsonError::DuplicateKey { key });
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(ManifestJsonError::InvalidJson {
                    message: "expected ':'".to_string(),
                });
            }
            self.p += 1;
            let value = self.value()?;
            fields.push((key, value));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.p += 1;
                }
                Some(b'}') => {
                    self.p += 1;
                    break;
                }
                _ => {
                    return Err(ManifestJsonError::InvalidJson {
                        message: "expected ',' or '}'".to_string(),
                    })
                }
            }
        }
        Ok(JsonValue::Obj(fields))
    }

    fn arr(&mut self) -> Result<JsonValue, ManifestJsonError> {
        debug_assert_eq!(self.peek(), Some(b'['));
        self.p += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.p += 1;
            return Ok(JsonValue::Arr(items));
        }
        loop {
            let value = self.value()?;
            items.push(value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.p += 1,
                Some(b']') => {
                    self.p += 1;
                    break;
                }
                _ => {
                    return Err(ManifestJsonError::InvalidJson {
                        message: "expected ',' or ']'".to_string(),
                    })
                }
            }
        }
        Ok(JsonValue::Arr(items))
    }
}

// ---------------------------------------------------------------------------
// Schema-aware JSON decoding helpers.
// ---------------------------------------------------------------------------

fn check_known_keys(
    obj: &[(String, JsonValue)],
    allowed: &[&str],
) -> Result<(), ManifestJsonError> {
    for (k, _) in obj {
        if !allowed.contains(&k.as_str()) {
            return Err(ManifestJsonError::UnknownKey { key: k.clone() });
        }
    }
    Ok(())
}

fn as_obj<'a>(
    v: &'a JsonValue,
    field: &'static str,
) -> Result<&'a [(String, JsonValue)], ManifestJsonError> {
    v.as_obj().ok_or(ManifestJsonError::WrongType {
        field,
        expected: "object",
    })
}

fn obj_get<'a>(
    obj: &'a [(String, JsonValue)],
    key: &'static str,
) -> Result<&'a JsonValue, ManifestJsonError> {
    obj.iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
        .ok_or(ManifestJsonError::MissingField { field: key })
}

fn json_str<'a>(v: &'a JsonValue, field: &'static str) -> Result<&'a str, ManifestJsonError> {
    v.as_str().ok_or(ManifestJsonError::WrongType {
        field,
        expected: "string",
    })
}

fn json_u64(v: &JsonValue, field: &'static str) -> Result<u64, ManifestJsonError> {
    let JsonValue::Num(text) = v else {
        return Err(ManifestJsonError::WrongType {
            field,
            expected: "integer",
        });
    };
    if text.contains('.') {
        return Err(ManifestJsonError::FractionNotAllowed { field });
    }
    if text.contains(['e', 'E']) {
        return Err(ManifestJsonError::ExponentNotAllowed { field });
    }
    text.parse::<u64>()
        .map_err(|_| ManifestJsonError::IntegerOutOfRange {
            field,
            value: text.clone(),
        })
}

fn json_hex_bytes(v: &JsonValue, field: &'static str) -> Result<Vec<u8>, ManifestJsonError> {
    let s = json_str(v, field)?;
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(ManifestJsonError::InvalidHex {
            field,
            message: "odd length",
        });
    }
    if bytes.iter().any(|b| matches!(b, b'A'..=b'F')) {
        return Err(ManifestJsonError::InvalidHex {
            field,
            message: "uppercase",
        });
    }
    bytes
        .chunks(2)
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16);
            let lo = (pair[1] as char).to_digit(16);
            match (hi, lo) {
                (Some(hi), Some(lo)) => Ok(((hi << 4) | lo) as u8),
                _ => Err(ManifestJsonError::InvalidHex {
                    field,
                    message: "non-hex character",
                }),
            }
        })
        .collect()
}

fn json_hex32(v: &JsonValue, field: &'static str) -> Result<[u8; 32], ManifestJsonError> {
    let bytes = json_hex_bytes(v, field)?;
    if bytes.len() != 32 {
        return Err(ManifestJsonError::InvalidHex {
            field,
            message: "must be 32 bytes",
        });
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn json_xonly(v: &JsonValue, field: &'static str) -> Result<XOnlyPublicKey, ManifestJsonError> {
    let bytes = json_hex32(v, field)?;
    XOnlyPublicKey::from_slice(&bytes).map_err(|_| ManifestJsonError::InvalidHex {
        field,
        message: "invalid x-only key",
    })
}

fn parse_network_str(value: &str) -> Result<Network, ManifestJsonError> {
    match value {
        "regtest" => Ok(Network::Regtest),
        "signet" => Ok(Network::Signet),
        other => Err(ManifestJsonError::InvalidNetwork {
            value: other.to_string(),
        }),
    }
}

/// Parse a display-order outpoint string `"<txid>:<vout>"` (Bitcoin display
/// byte order).
fn parse_outpoint_display(s: &str, field: &'static str) -> Result<OutPoint, ManifestJsonError> {
    let (txid, vout) = s
        .split_once(':')
        .ok_or(ManifestJsonError::InvalidOutpoint {
            field,
            message: "must be 'txid:vout'".to_string(),
        })?;
    let txid = Txid::from_str(txid).map_err(|_| ManifestJsonError::InvalidOutpoint {
        field,
        message: "bad txid".to_string(),
    })?;
    let vout: u32 = vout
        .parse()
        .map_err(|_| ManifestJsonError::InvalidOutpoint {
            field,
            message: "bad vout".to_string(),
        })?;
    Ok(OutPoint { txid, vout })
}

/// Parse a strict origin path string `m/86'/1'/account'/role/index`.
///
/// Rules: leading `m`, `/` separators, decimal elements with no leading zeros,
/// `'` (never `h`/`H`) for hardened, no whitespace, no sign, exactly 5
/// elements. The hardened bit is set in place on hardened elements.
fn parse_origin_path(s: &str, field: &'static str) -> Result<Vec<u32>, ManifestJsonError> {
    let body = s
        .strip_prefix("m")
        .ok_or(ManifestJsonError::InvalidOriginPath {
            field,
            message: "must begin with 'm'".to_string(),
        })?;
    if body.is_empty() {
        return Err(ManifestJsonError::InvalidOriginPath {
            field,
            message: "no path elements".to_string(),
        });
    }
    let elements: Vec<&str> = body.split('/').skip(1).collect();
    let mut path = Vec::with_capacity(elements.len());
    for (i, element) in elements.iter().enumerate() {
        let element = *element;
        if element.is_empty() {
            return Err(ManifestJsonError::InvalidOriginPath {
                field,
                message: "empty path element".to_string(),
            });
        }
        if element.chars().any(char::is_whitespace) {
            return Err(ManifestJsonError::InvalidOriginPath {
                field,
                message: "whitespace in path".to_string(),
            });
        }
        let (number, hardened) = if let Some(n) = element.strip_suffix('\'') {
            (n, true)
        } else if element.contains(['h', 'H']) {
            return Err(ManifestJsonError::InvalidOriginPath {
                field,
                message: "h/H hardened marker is not allowed".to_string(),
            });
        } else {
            (element, false)
        };
        if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ManifestJsonError::InvalidOriginPath {
                field,
                message: "non-decimal element".to_string(),
            });
        }
        if number.len() > 1 && number.starts_with('0') {
            return Err(ManifestJsonError::InvalidOriginPath {
                field,
                message: "leading zero".to_string(),
            });
        }
        let value: u32 = number
            .parse()
            .map_err(|_| ManifestJsonError::InvalidOriginPath {
                field,
                message: format!("element {i} out of range"),
            })?;
        path.push(if hardened {
            value | HARDENED_BIT
        } else {
            value
        });
    }
    if path.len() != 5 {
        return Err(ManifestJsonError::InvalidOriginPath {
            field,
            message: format!("expected 5 elements, got {}", path.len()),
        });
    }
    Ok(path)
}

fn parse_fingerprint(s: &str, field: &'static str) -> Result<[u8; 4], ManifestJsonError> {
    if s.len() != 8 {
        return Err(ManifestJsonError::InvalidOriginFingerprint {
            field,
            message: "must be 8 hex characters",
        });
    }
    if s.bytes().any(|b| matches!(b, b'A'..=b'F')) {
        return Err(ManifestJsonError::InvalidOriginFingerprint {
            field,
            message: "uppercase",
        });
    }
    let mut out = [0u8; 4];
    for (i, pair) in s.as_bytes().chunks(2).enumerate() {
        let hi = (pair[0] as char).to_digit(16);
        let lo = (pair[1] as char).to_digit(16);
        match (hi, lo) {
            (Some(hi), Some(lo)) => out[i] = ((hi << 4) | lo) as u8,
            _ => {
                return Err(ManifestJsonError::InvalidOriginFingerprint {
                    field,
                    message: "non-hex character",
                })
            }
        }
    }
    Ok(out)
}

fn parse_origin_value(v: &JsonValue, slot: &'static str) -> Result<KeyOrigin, ManifestJsonError> {
    let obj = as_obj(v, slot)?;
    check_known_keys(obj, &["masterFingerprint", "path"])?;
    let fp = parse_fingerprint(
        json_str(obj_get(obj, "masterFingerprint")?, "masterFingerprint")?,
        slot,
    )?;
    let path = parse_origin_path(json_str(obj_get(obj, "path")?, "path")?, slot)?;
    // Structural depth/purpose/coin/account are validated here; role/index
    // hardening and role-number semantics are validated by the builder.
    let origin = KeyOrigin::validated(fp, path)
        .map_err(|error| ManifestJsonError::InvalidOrigin { slot, error })?;
    Ok(origin)
}

fn parse_optional_origin(
    v: &JsonValue,
    slot: &'static str,
) -> Result<Option<KeyOrigin>, ManifestJsonError> {
    if v.is_null() {
        Ok(None)
    } else {
        Ok(Some(parse_origin_value(v, slot)?))
    }
}

fn parse_state_id(s: &str, field: &'static str) -> Result<StateId, ManifestJsonError> {
    match s {
        "protected" => Ok(StateId::Protected),
        "cooling1" => Ok(StateId::Cooling1),
        "cooling2" => Ok(StateId::Cooling2),
        other => Err(ManifestJsonError::InvalidJson {
            message: format!("{field}: unknown state id {other:?}"),
        }),
    }
}

fn parse_leaf_role(
    role: &str,
    declared_authority: Option<&str>,
    field: &'static str,
) -> Result<LeafRole, ManifestJsonError> {
    let parsed = match role {
        "begin" => LeafRole::Begin,
        "advance-cooling1" => LeafRole::Advance {
            stage: crate::graph::StageId::Cooling1,
        },
        "advance-cooling2" => LeafRole::Advance {
            stage: crate::graph::StageId::Cooling2,
        },
        "cancel-guardian" => LeafRole::Cancel {
            authority: crate::graph::AuthorityId::Guardian,
        },
        "cancel-phone" => LeafRole::Cancel {
            authority: crate::graph::AuthorityId::Phone,
        },
        other => {
            return Err(ManifestJsonError::InvalidJson {
                message: format!("{field}: unknown leaf role {other:?}"),
            })
        }
    };
    // The `authority` field (when present) must be consistent with the role.
    if let LeafRole::Cancel { authority } = &parsed {
        if let Some(declared) = declared_authority {
            if declared != authority.as_str() {
                return Err(ManifestJsonError::InvalidJson {
                    message: format!("{field}: authority {declared:?} != role {role:?}"),
                });
            }
        }
    }
    Ok(parsed)
}

fn parse_transition_kind(
    s: &str,
    field: &'static str,
) -> Result<TransitionKind, ManifestJsonError> {
    match s {
        "begin" => Ok(TransitionKind::Begin),
        "advance-cooling1" => Ok(TransitionKind::AdvanceCooling1),
        "advance-cooling2" => Ok(TransitionKind::AdvanceCooling2),
        "panic-protected" => Ok(TransitionKind::PanicProtected),
        "panic-cooling1" => Ok(TransitionKind::PanicCooling1),
        "panic-cooling2" => Ok(TransitionKind::PanicCooling2),
        other => Err(ManifestJsonError::InvalidJson {
            message: format!("{field}: unknown transition kind {other:?}"),
        }),
    }
}

/// Parse the advisory `graph` section into a typed [`AdvisoryGraph`]. The
/// `request` sub-object is advisory and redundant (the manifest's own policy is
/// authoritative), so it is only required to be an object.
fn parse_advisory_graph(v: &JsonValue) -> Result<AdvisoryGraph, ManifestJsonError> {
    let obj = as_obj(v, "graph")?;
    check_known_keys(
        obj,
        &[
            "schema",
            "version",
            "p2aValueSat",
            "request",
            "states",
            "transitions",
            "spendingScriptPubKey",
            "spendingAmountSat",
            "safetyScriptPubKey",
            "futureStateOutpoints",
            "spendingOutpoint",
            "safetyOutpoints",
        ],
    )?;
    let schema = json_str(obj_get(obj, "schema")?, "graph.schema")?;
    if schema != "ctv-vault-two-stage-graph" {
        return Err(ManifestJsonError::InvalidSchema {
            schema: schema.to_string(),
        });
    }
    let version = json_u64(obj_get(obj, "version")?, "graph.version")?;
    if version != 1 {
        return Err(ManifestJsonError::UnsupportedVersion {
            field: "graph.version",
            version,
        });
    }
    let _request = as_obj(obj_get(obj, "request")?, "graph.request")?;

    let mut states = BTreeMap::new();
    let states_arr = as_obj_get_arr(obj, "states")?;
    for state_v in states_arr {
        let state_obj = as_obj(state_v, "graph.states[]")?;
        check_known_keys(
            state_obj,
            &[
                "id",
                "amountSat",
                "scriptPubKey",
                "address",
                "outputKey",
                "merkleRoot",
                "leaves",
            ],
        )?;
        let id = parse_state_id(
            json_str(obj_get(state_obj, "id")?, "id")?,
            "graph.states[].id",
        )?;
        let amount_sat = json_u64(obj_get(state_obj, "amountSat")?, "amountSat")?;
        let script_pubkey = ScriptBuf::from_bytes(json_hex_bytes(
            obj_get(state_obj, "scriptPubKey")?,
            "scriptPubKey",
        )?);
        let address = json_str(obj_get(state_obj, "address")?, "address")?.to_string();
        let output_key = json_hex32(obj_get(state_obj, "outputKey")?, "outputKey")?;
        let merkle_root = json_hex32(obj_get(state_obj, "merkleRoot")?, "merkleRoot")?;
        let mut leaves = BTreeMap::new();
        let leaves_arr = as_obj_get_arr(state_obj, "leaves")?;
        for leaf_v in leaves_arr {
            let leaf_obj = as_obj(leaf_v, "graph.leaves[]")?;
            check_known_keys(
                leaf_obj,
                &[
                    "role",
                    "authority",
                    "script",
                    "tapleafHash",
                    "controlBlock",
                    "ctvTemplateHash",
                    "ctvPreimage",
                    "witnessWeightWu",
                ],
            )?;
            let role = parse_leaf_role(
                json_str(obj_get(leaf_obj, "role")?, "role")?,
                obj_get(leaf_obj, "authority")?.as_str(),
                "graph.leaves[].role",
            )?;
            let script =
                ScriptBuf::from_bytes(json_hex_bytes(obj_get(leaf_obj, "script")?, "script")?);
            let tapleaf_hash = json_hex32(obj_get(leaf_obj, "tapleafHash")?, "tapleafHash")?;
            let control_block = json_hex_bytes(obj_get(leaf_obj, "controlBlock")?, "controlBlock")?;
            let ctv_template_hash =
                json_hex32(obj_get(leaf_obj, "ctvTemplateHash")?, "ctvTemplateHash")?;
            let ctv_preimage = json_hex_bytes(obj_get(leaf_obj, "ctvPreimage")?, "ctvPreimage")?;
            let expected_script_path_witness_weight_wu =
                json_u64(obj_get(leaf_obj, "witnessWeightWu")?, "witnessWeightWu")?;
            leaves.insert(
                role.clone(),
                AdvisoryLeaf {
                    script,
                    tapleaf_hash,
                    control_block,
                    ctv_template_hash,
                    ctv_preimage,
                    expected_script_path_witness_weight_wu,
                },
            );
        }
        states.insert(
            id,
            AdvisoryState {
                id,
                amount_sat,
                script_pubkey,
                address,
                output_key,
                merkle_root,
                leaves,
            },
        );
    }

    let mut transitions = BTreeMap::new();
    let transitions_arr = as_obj_get_arr(obj, "transitions")?;
    for tx_v in transitions_arr {
        let tx_obj = as_obj(tx_v, "graph.transitions[]")?;
        check_known_keys(
            tx_obj,
            &[
                "kind",
                "rawHex",
                "txid",
                "inputOutpoint",
                "inputSequence",
                "inputAmountSat",
                "outputs",
                "fallbackFeeSat",
                "weightWu",
                "vsize",
                "ctvTemplateHash",
                "ctvPreimage",
            ],
        )?;
        let kind = parse_transition_kind(
            json_str(obj_get(tx_obj, "kind")?, "kind")?,
            "graph.transitions[].kind",
        )?;
        let unsigned_consensus_hex = json_str(obj_get(tx_obj, "rawHex")?, "rawHex")?.to_string();
        let txid = Txid::from_str(json_str(obj_get(tx_obj, "txid")?, "txid")?).map_err(|_| {
            ManifestJsonError::InvalidHex {
                field: "txid",
                message: "bad txid",
            }
        })?;
        let input_outpoint = parse_outpoint_display(
            json_str(obj_get(tx_obj, "inputOutpoint")?, "inputOutpoint")?,
            "inputOutpoint",
        )?;
        let input_sequence = json_u64(obj_get(tx_obj, "inputSequence")?, "inputSequence")? as u32;
        let input_amount_sat = json_u64(obj_get(tx_obj, "inputAmountSat")?, "inputAmountSat")?;
        let mut outputs = Vec::new();
        let outputs_arr = as_obj_get_arr(tx_obj, "outputs")?;
        for out_v in outputs_arr {
            let out_obj = as_obj(out_v, "graph.outputs[]")?;
            check_known_keys(out_obj, &["valueSat", "scriptPubKey"])?;
            let value = json_u64(obj_get(out_obj, "valueSat")?, "valueSat")?;
            let script = ScriptBuf::from_bytes(json_hex_bytes(
                obj_get(out_obj, "scriptPubKey")?,
                "scriptPubKey",
            )?);
            outputs.push((value, script));
        }
        let fallback_fee_sat = json_u64(obj_get(tx_obj, "fallbackFeeSat")?, "fallbackFeeSat")?;
        let weight_wu = json_u64(obj_get(tx_obj, "weightWu")?, "weightWu")?;
        let vsize = json_u64(obj_get(tx_obj, "vsize")?, "vsize")?;
        let ctv_template_hash = json_hex32(obj_get(tx_obj, "ctvTemplateHash")?, "ctvTemplateHash")?;
        let ctv_preimage = json_hex_bytes(obj_get(tx_obj, "ctvPreimage")?, "ctvPreimage")?;
        transitions.insert(
            kind,
            AdvisoryTransition {
                kind,
                unsigned_consensus_hex,
                txid,
                input_outpoint,
                input_sequence,
                input_amount_sat,
                outputs,
                fallback_fee_sat,
                weight_wu,
                vsize,
                ctv_template_hash,
                ctv_preimage,
            },
        );
    }

    let spending_script_pubkey = ScriptBuf::from_bytes(json_hex_bytes(
        obj_get(obj, "spendingScriptPubKey")?,
        "spendingScriptPubKey",
    )?);
    let spending_amount_sat = json_u64(obj_get(obj, "spendingAmountSat")?, "spendingAmountSat")?;
    let safety_script_pubkey = ScriptBuf::from_bytes(json_hex_bytes(
        obj_get(obj, "safetyScriptPubKey")?,
        "safetyScriptPubKey",
    )?);
    let future_state_outpoints = parse_outpoint_map(obj_get(obj, "futureStateOutpoints")?)?;
    let safety_outpoints = parse_outpoint_map(obj_get(obj, "safetyOutpoints")?)?;
    let spending_outpoint = parse_outpoint_display(
        json_str(obj_get(obj, "spendingOutpoint")?, "spendingOutpoint")?,
        "spendingOutpoint",
    )?;

    Ok(AdvisoryGraph {
        states,
        transitions,
        spending_script_pubkey,
        spending_amount_sat,
        safety_script_pubkey,
        future_state_outpoints,
        safety_outpoints,
        spending_outpoint,
    })
}

fn as_obj_get_arr<'a>(
    obj: &'a [(String, JsonValue)],
    key: &'static str,
) -> Result<&'a [JsonValue], ManifestJsonError> {
    obj_get(obj, key)?
        .as_arr()
        .ok_or(ManifestJsonError::WrongType {
            field: key,
            expected: "array",
        })
}

/// Parse the `{protected, cooling1, cooling2}` outpoint map (display order).
fn parse_outpoint_map(v: &JsonValue) -> Result<BTreeMap<StateId, OutPoint>, ManifestJsonError> {
    let obj = as_obj(v, "outpoints")?;
    check_known_keys(obj, &["protected", "cooling1", "cooling2"])?;
    let mut out = BTreeMap::new();
    for (key, state) in [
        ("protected", StateId::Protected),
        ("cooling1", StateId::Cooling1),
        ("cooling2", StateId::Cooling2),
    ] {
        let op = parse_outpoint_display(json_str(obj_get(obj, key)?, key)?, key)?;
        out.insert(state, op);
    }
    Ok(out)
}

/// Parse a strict JSON interchange document into a [`ManifestDocument`].
///
/// Decoding is order-insensitive; duplicate and unknown keys are rejected
/// (import never partially accepts). The document's declared `policyId`/
/// `vaultId`/`manifestHash` are parsed but **never trusted** —
/// [`verify_manifest_document`] recomputes and rejects on mismatch.
pub fn manifest_from_json(json: &str) -> Result<ManifestDocument, ManifestJsonError> {
    let value = parse_json(json.as_bytes())?;
    let doc = as_obj(&value, "manifest")?;
    check_known_keys(
        doc,
        &[
            "schema",
            "version",
            "policyId",
            "vaultId",
            "network",
            "policy",
            "funding",
            "origins",
            "metadata",
            "manifestHash",
            "graph",
        ],
    )?;

    let schema = json_str(obj_get(doc, "schema")?, "schema")?;
    if schema != MANIFEST_SCHEMA_TAG {
        return Err(ManifestJsonError::InvalidSchema {
            schema: schema.to_string(),
        });
    }
    let version = json_u64(obj_get(doc, "version")?, "version")?;
    if version != MANIFEST_VERSION as u64 {
        return Err(ManifestJsonError::UnsupportedVersion {
            field: "version",
            version,
        });
    }
    let policy_id = json_hex32(obj_get(doc, "policyId")?, "policyId")?;
    let vault_id = json_hex32(obj_get(doc, "vaultId")?, "vaultId")?;
    let network = parse_network_str(json_str(obj_get(doc, "network")?, "network")?)?;

    // ---- Policy core ----
    let policy_obj = as_obj(obj_get(doc, "policy")?, "policy")?;
    check_known_keys(
        policy_obj,
        &[
            "policySchemaVersion",
            "graphKind",
            "protectedAmountSat",
            "spendingScriptPubKey",
            "safetyScriptPubKey",
            "withdrawalKey",
            "phoneCancelKey",
            "guardianCancelKey",
            "cooling1DelayBlocks",
            "cooling2DelayBlocks",
            "beginFallbackFeeSat",
            "cooling1AdvanceFallbackFeeSat",
            "cooling2AdvanceFallbackFeeSat",
            "protectedPanicFallbackFeeSat",
            "cooling1PanicFallbackFeeSat",
            "cooling2PanicFallbackFeeSat",
        ],
    )?;
    let policy_schema_version = json_u64(
        obj_get(policy_obj, "policySchemaVersion")?,
        "policySchemaVersion",
    )?;
    if policy_schema_version != POLICY_SCHEMA_VERSION as u64 {
        return Err(ManifestJsonError::UnsupportedVersion {
            field: "policySchemaVersion",
            version: policy_schema_version,
        });
    }
    let graph_kind = json_u64(obj_get(policy_obj, "graphKind")?, "graphKind")?;
    if graph_kind != GRAPH_KIND_TWO_STAGE as u64 {
        return Err(ManifestJsonError::UnsupportedVersion {
            field: "graphKind",
            version: graph_kind,
        });
    }
    let protected_amount_sat = json_u64(
        obj_get(policy_obj, "protectedAmountSat")?,
        "protectedAmountSat",
    )?;
    if protected_amount_sat > MAX_MONEY {
        return Err(ManifestJsonError::IntegerOutOfRange {
            field: "protectedAmountSat",
            value: protected_amount_sat.to_string(),
        });
    }
    let spending_script_pubkey = ScriptBuf::from_bytes(json_hex_bytes(
        obj_get(policy_obj, "spendingScriptPubKey")?,
        "spendingScriptPubKey",
    )?);
    let safety_script_pubkey = ScriptBuf::from_bytes(json_hex_bytes(
        obj_get(policy_obj, "safetyScriptPubKey")?,
        "safetyScriptPubKey",
    )?);
    let withdrawal_key = json_xonly(obj_get(policy_obj, "withdrawalKey")?, "withdrawalKey")?;
    let phone_cancel_key = json_xonly(obj_get(policy_obj, "phoneCancelKey")?, "phoneCancelKey")?;
    let guardian_cancel_key = json_xonly(
        obj_get(policy_obj, "guardianCancelKey")?,
        "guardianCancelKey",
    )?;
    let cooling1_delay_blocks: u16 = json_u64(
        obj_get(policy_obj, "cooling1DelayBlocks")?,
        "cooling1DelayBlocks",
    )?
    .try_into()
    .map_err(|_| ManifestJsonError::IntegerOutOfRange {
        field: "cooling1DelayBlocks",
        value: "out of u16 range".to_string(),
    })?;
    let cooling2_delay_blocks: u16 = json_u64(
        obj_get(policy_obj, "cooling2DelayBlocks")?,
        "cooling2DelayBlocks",
    )?
    .try_into()
    .map_err(|_| ManifestJsonError::IntegerOutOfRange {
        field: "cooling2DelayBlocks",
        value: "out of u16 range".to_string(),
    })?;
    let begin_fallback_fee_sat = json_u64(
        obj_get(policy_obj, "beginFallbackFeeSat")?,
        "beginFallbackFeeSat",
    )?;
    let cooling1_advance_fallback_fee_sat = json_u64(
        obj_get(policy_obj, "cooling1AdvanceFallbackFeeSat")?,
        "cooling1AdvanceFallbackFeeSat",
    )?;
    let cooling2_advance_fallback_fee_sat = json_u64(
        obj_get(policy_obj, "cooling2AdvanceFallbackFeeSat")?,
        "cooling2AdvanceFallbackFeeSat",
    )?;
    let protected_panic_fallback_fee_sat = json_u64(
        obj_get(policy_obj, "protectedPanicFallbackFeeSat")?,
        "protectedPanicFallbackFeeSat",
    )?;
    let cooling1_panic_fallback_fee_sat = json_u64(
        obj_get(policy_obj, "cooling1PanicFallbackFeeSat")?,
        "cooling1PanicFallbackFeeSat",
    )?;
    let cooling2_panic_fallback_fee_sat = json_u64(
        obj_get(policy_obj, "cooling2PanicFallbackFeeSat")?,
        "cooling2PanicFallbackFeeSat",
    )?;

    // ---- Funding anchor ----
    let funding_obj = as_obj(obj_get(doc, "funding")?, "funding")?;
    check_known_keys(funding_obj, &["protectedOutpoint"])?;
    let protected_outpoint = parse_outpoint_display(
        json_str(
            obj_get(funding_obj, "protectedOutpoint")?,
            "protectedOutpoint",
        )?,
        "protectedOutpoint",
    )?;

    // ---- Origins ----
    let origins_obj = as_obj(obj_get(doc, "origins")?, "origins")?;
    check_known_keys(
        origins_obj,
        &[
            "withdrawal",
            "phoneCancel",
            "spendingDestination",
            "safetyDestination",
        ],
    )?;
    let withdrawal = parse_origin_value(obj_get(origins_obj, "withdrawal")?, "withdrawal")?;
    let phone_cancel = parse_origin_value(obj_get(origins_obj, "phoneCancel")?, "phoneCancel")?;
    let spending_destination = parse_optional_origin(
        obj_get(origins_obj, "spendingDestination")?,
        "spendingDestination",
    )?;
    let safety_destination = parse_optional_origin(
        obj_get(origins_obj, "safetyDestination")?,
        "safetyDestination",
    )?;

    // ---- Metadata ----
    let metadata_obj = as_obj(obj_get(doc, "metadata")?, "metadata")?;
    check_known_keys(
        metadata_obj,
        &["createdAtUnixMs", "birthdayHeight", "label"],
    )?;
    let created_at_unix_ms =
        json_u64(obj_get(metadata_obj, "createdAtUnixMs")?, "createdAtUnixMs")?;
    if created_at_unix_ms > MAX_CREATED_AT_UNIX_MS {
        return Err(ManifestJsonError::IntegerOutOfRange {
            field: "createdAtUnixMs",
            value: created_at_unix_ms.to_string(),
        });
    }
    let birthday_height = json_u64(obj_get(metadata_obj, "birthdayHeight")?, "birthdayHeight")?;
    if birthday_height > u32::MAX as u64 {
        return Err(ManifestJsonError::IntegerOutOfRange {
            field: "birthdayHeight",
            value: birthday_height.to_string(),
        });
    }
    let label_value = obj_get(metadata_obj, "label")?;
    let label = if label_value.is_null() {
        None
    } else {
        Some(json_str(label_value, "label")?.to_string())
    };

    // ---- Declared manifestHash (never trusted) ----
    let declared_manifest_hash = Some(json_hex32(obj_get(doc, "manifestHash")?, "manifestHash")?);

    // ---- Advisory graph (optional) ----
    let advisory_graph = match doc.iter().find(|(k, _)| k == "graph") {
        Some((_, v)) => Some(parse_advisory_graph(v)?),
        None => None,
    };

    let manifest = VaultManifest::new(
        network,
        protected_amount_sat,
        spending_script_pubkey,
        safety_script_pubkey,
        withdrawal_key,
        phone_cancel_key,
        guardian_cancel_key,
        cooling1_delay_blocks,
        cooling2_delay_blocks,
        begin_fallback_fee_sat,
        cooling1_advance_fallback_fee_sat,
        cooling2_advance_fallback_fee_sat,
        protected_panic_fallback_fee_sat,
        cooling1_panic_fallback_fee_sat,
        cooling2_panic_fallback_fee_sat,
        protected_outpoint,
        policy_id,
        vault_id,
        ManifestKeyOrigins {
            withdrawal,
            phone_cancel,
            spending_destination,
            safety_destination,
        },
        ManifestMetadata {
            created_at_unix_ms,
            birthday_height: birthday_height as u32,
            label,
        },
    )
    .map_err(|error| ManifestJsonError::Build { error })?;

    Ok(ManifestDocument {
        manifest,
        advisory_graph,
        declared_manifest_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::sha256;
    use bitcoin::hashes::Hash;
    use bitcoin::key::XOnlyPublicKey;
    use bitcoin::{Network, OutPoint, ScriptBuf, Txid, WPubkeyHash};

    /// Fixed x-only keys for test secrets 1..=3 (the same keys the golden
    /// fixtures use). Expressed as raw bytes so this module never names a
    /// secret-typed value (the module is source-gated key-free).
    fn xonly(secret: u8) -> XOnlyPublicKey {
        let bytes: [u8; 32] = match secret {
            1 => [
                0x79, 0xbe, 0x67, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
                0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b,
                0x16, 0xf8, 0x17, 0x98,
            ],
            2 => [
                0xc6, 0x04, 0x7f, 0x94, 0x41, 0xed, 0x7d, 0x6d, 0x30, 0x45, 0x40, 0x6e, 0x95, 0xc0,
                0x7c, 0xd8, 0x5c, 0x77, 0x8e, 0x4b, 0x8c, 0xef, 0x3c, 0xa7, 0xab, 0xac, 0x09, 0xb9,
                0x5c, 0x70, 0x9e, 0xe5,
            ],
            3 => [
                0xf9, 0x30, 0x8a, 0x01, 0x92, 0x58, 0xc3, 0x10, 0x49, 0x34, 0x4f, 0x85, 0xf8, 0x9d,
                0x52, 0x29, 0xb5, 0x31, 0xc8, 0x45, 0x83, 0x6f, 0x99, 0xb0, 0x86, 0x01, 0xf1, 0x13,
                0xbc, 0xe0, 0x36, 0xf9,
            ],
            _ => unreachable!("fixed test keys 1..=3"),
        };
        XOnlyPublicKey::from_slice(&bytes).expect("valid x-only key")
    }

    fn p2wpkh(byte: u8) -> ScriptBuf {
        ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([byte; 20]))
    }

    fn request() -> TwoStageGraphRequest {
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

    fn origins() -> ManifestKeyOrigins {
        let fp = [0x01, 0x02, 0x03, 0x04];
        let h = |v: u32| v | HARDENED_BIT;
        ManifestKeyOrigins {
            withdrawal: KeyOrigin {
                master_fingerprint: fp,
                path: vec![h(86), h(1), h(0), ROLE_WITHDRAWAL, 7],
            },
            phone_cancel: KeyOrigin {
                master_fingerprint: fp,
                path: vec![h(86), h(1), h(0), ROLE_PHONE_CANCEL, 7],
            },
            spending_destination: Some(KeyOrigin {
                master_fingerprint: [0x55, 0x66, 0x77, 0x88],
                path: vec![h(86), h(1), h(0), ROLE_SPENDING_DESTINATION, 7],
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

    #[test]
    fn constants_are_frozen() {
        assert_eq!(MANIFEST_SCHEMA_TAG, "latch.vault.manifest");
        assert_eq!(MANIFEST_VERSION, 1);
        assert_eq!(POLICY_SCHEMA_VERSION, 1);
        assert_eq!(POLICY_ID_TAG, "Latch/VaultPolicyId/v1");
        assert_eq!(VAULT_ID_TAG, "Latch/VaultId/v1");
        assert_eq!(MANIFEST_HASH_TAG, "Latch/ManifestHash/v1");
        assert_eq!(GRAPH_KIND_TWO_STAGE, 1);
        assert_eq!(MAX_MONEY, 21_000_000 * 100_000_000);
        assert_eq!(MAX_CREATED_AT_UNIX_MS, (1u64 << 53) - 1);
        assert_eq!(ROLE_WITHDRAWAL, 3);
        assert_eq!(ROLE_PHONE_CANCEL, 4);
        assert_eq!(ROLE_SPENDING_DESTINATION, 2);
    }

    /// Recompute the tagged-hash construction from raw SHA-256.
    #[test]
    fn tagged_hash_is_raw_sha256_construction() {
        let m = manifest_from_request(&request(), origins(), metadata()).unwrap();
        let p = m.policy_core_bytes();
        let f = m.funding_anchor_bytes();
        let recompute = |tag: &str, msg: &[u8]| {
            let th = sha256::Hash::hash(tag.as_bytes()).to_byte_array();
            let mut pre = Vec::with_capacity(64 + msg.len());
            pre.extend_from_slice(&th);
            pre.extend_from_slice(&th);
            pre.extend_from_slice(msg);
            sha256::Hash::hash(&pre).to_byte_array()
        };
        assert_eq!(m.policy_id(), recompute(POLICY_ID_TAG, &p));
        let mut pf = Vec::with_capacity(32 + 36);
        pf.extend_from_slice(&m.policy_id());
        pf.extend_from_slice(&f);
        assert_eq!(m.vault_id(), recompute(VAULT_ID_TAG, &pf));
        assert_eq!(m.manifest_hash(), recompute(MANIFEST_HASH_TAG, &m.encode()));
    }

    #[test]
    fn tagged_hash_is_len_extension_resistant_tag_twice() {
        // The tag is hashed twice and never length-prefixed; a wrong
        // construction (single tag hash) must differ.
        let m = manifest_from_request(&request(), origins(), metadata()).unwrap();
        let p = m.policy_core_bytes();
        let wrong = {
            let th = sha256::Hash::hash(POLICY_ID_TAG.as_bytes()).to_byte_array();
            let mut pre = Vec::new();
            pre.extend_from_slice(&th);
            pre.extend_from_slice(&p);
            sha256::Hash::hash(&pre).to_byte_array()
        };
        assert_ne!(wrong, m.policy_id());
    }

    #[test]
    fn encode_is_stable_and_layers() {
        let a = manifest_from_request(&request(), origins(), metadata()).unwrap();
        let b = manifest_from_request(&request(), origins(), metadata()).unwrap();
        assert_eq!(a.encode(), b.encode());
        // Different network -> different P -> different everything.
        let mut r = request();
        r.network = Network::Signet;
        let c = manifest_from_request(&r, origins(), metadata()).unwrap();
        assert_ne!(a.policy_core_bytes(), c.policy_core_bytes());
        assert_ne!(a.policy_id(), c.policy_id());
    }
}
