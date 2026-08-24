//! Deterministic two-stage transaction-graph compiler (Task 009).
//!
//! Given a fully explicit version-zero two-stage policy and a known Protected
//! funding outpoint, this module compiles the complete finite CTV graph from
//! terminal outputs backward, then materializes every descendant outpoint and
//! txid forward. The same input always produces byte-identical transactions
//! and commitments.
//!
//! ```text
//! Protected
//!   ├─ begin ───────────────▶ Cooling1
//!   ├─ phone_cancel ────────▶ Safety
//!   └─ guardian_cancel ─────▶ Safety
//!
//! Cooling1
//!   ├─ advance ─────────────▶ Cooling2
//!   ├─ phone_cancel ────────▶ Safety
//!   └─ guardian_cancel ─────▶ Safety
//!
//! Cooling2
//!   ├─ advance ─────────────▶ Spending
//!   ├─ phone_cancel ────────▶ Safety
//!   └─ guardian_cancel ─────▶ Safety
//! ```
//!
//! There are five distinct transaction templates: begin, two advances, and one
//! panic per state. Every template is version 3 (TRUC), locktime zero, one
//! input with an empty scriptSig, and two outputs (primary at vout 0, standard
//! 240-sat P2A at vout 1). Begin and panics use `RBF_NO_LOCKTIME_SEQUENCE`;
//! each advance uses its exact BIP-68 block delay. Executing input index is
//! zero.
//!
//! The compiler consumes only the accepted public primitives — BIP-119 hashing
//! ([`crate::bip119`]), leaf templates ([`crate::scripts`]), deterministic
//! Taproot trees ([`crate::taproot`]), and P2A/fee arithmetic ([`crate::fees`])
//! — and never re-implements them. It is deterministic and pure: no clock,
//! randomness, filesystem, async, RPC, float arithmetic, or host-specific
//! behavior. No private key or signature field exists.
//!
//! ## Reverse compilation and txid materialization
//!
//! 1. Validate terminal scripts/keys/delays/amounts/fees.
//! 2. Build the Cooling2 advance template (Spending + P2A), hash it, and build
//!    Cooling2 with advance + two cancel leaves.
//! 3. Build the Cooling1 advance template (Cooling2 + P2A), hash it, and build
//!    Cooling1.
//! 4. Build the begin template (Cooling1 + P2A), hash it, and build Protected.
//! 5. Build one panic template per state paying only its Safety amount + P2A;
//!    both cancel leaves at a state use that state's panic hash.
//! 6. Starting with `protected_outpoint`, set each transaction input outpoint,
//!    compute its witness-independent txid, and propagate vout 0 to the next
//!    state.
//!
//! Reverse construction uses placeholder prevouts (CTV does not commit
//! prevouts), and the returned hashes are recomputed from the returned final
//! transactions so the two provably agree.
//!
//! ## Amount accounting
//!
//! For a transition from state amount `A`: `next = A - fallback_fee - 240`,
//! and `panic = A - panic_fee - 240`. Every subtraction is checked. Primary
//! outputs must clear Bitcoin Core's standard dust threshold for their exact
//! script.

use std::collections::BTreeMap;

use bitcoin::absolute::LockTime;
use bitcoin::blockdata::transaction::Version;
use bitcoin::consensus;
use bitcoin::hashes::Hash;
use bitcoin::key::XOnlyPublicKey;
use bitcoin::{
    Address, Amount, KnownHrp, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut,
    Txid, Witness,
};

use crate::bip119::{default_check_template_preimage, default_check_template_verify_hash};
use crate::fees::{
    p2a_script_pubkey, transaction_vsize, transaction_weight_wu, RBF_NO_LOCKTIME_SEQUENCE,
    STANDARD_P2A_VALUE_SAT, TRUC_VERSION,
};
use crate::scripts::{advance_leaf, begin_withdrawal_leaf, cancel_leaf};
use crate::taproot::{build_deterministic_taproot, TapLeafRole, TapLeafSpec};

/// The value (satoshis) of the standard P2A anchor output, re-exported here for
/// convenience so graph callers do not need to reach into [`crate::fees`].
pub use crate::fees::STANDARD_P2A_VALUE_SAT as GRAPH_P2A_VALUE_SAT;

/// Bitcoin Core's standard dust relay feerate (sat/vB) used by the dust
/// threshold below (`DUST_RELAY_TX_FEE` = 3000 sat/kvB = 3 sat/vB).
const DUST_RELAY_FEE_SAT_PER_VB: u64 = 3;

/// The two cooling stages of the version-zero graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StageId {
    /// The first cooling stage.
    Cooling1,
    /// The second cooling stage.
    Cooling2,
}

impl StageId {
    /// Stable, human-readable identifier (never enum debug/display text).
    pub fn as_str(self) -> &'static str {
        match self {
            StageId::Cooling1 => "cooling1",
            StageId::Cooling2 => "cooling2",
        }
    }
}

/// A cancel authority. Version zero supports exactly a phone and a guardian.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AuthorityId {
    /// The phone cancel key.
    Phone,
    /// The guardian cancel key.
    Guardian,
}

impl AuthorityId {
    /// Stable, human-readable identifier (never enum debug/display text).
    pub fn as_str(self) -> &'static str {
        match self {
            AuthorityId::Phone => "phone",
            AuthorityId::Guardian => "guardian",
        }
    }
}

/// A vault state in the graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StateId {
    /// The initial protected bucket state.
    Protected,
    /// The first cooling stage.
    Cooling1,
    /// The second cooling stage.
    Cooling2,
}

impl StateId {
    /// Stable, human-readable identifier (never enum debug/display text).
    pub fn as_str(self) -> &'static str {
        match self {
            StateId::Protected => "protected",
            StateId::Cooling1 => "cooling1",
            StateId::Cooling2 => "cooling2",
        }
    }
}

/// The role of a Taproot leaf within a state.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum LeafRole {
    /// The single begin-withdrawal leaf (Protected only).
    Begin,
    /// The advance leaf of a cooling stage.
    Advance {
        /// The stage this advance leaf belongs to.
        stage: StageId,
    },
    /// A cancel leaf for a cancel authority.
    Cancel {
        /// Which authority owns this leaf.
        authority: AuthorityId,
    },
}

impl LeafRole {
    /// Stable, human-readable identifier (never enum debug/display text).
    pub fn as_str(&self) -> &'static str {
        match self {
            LeafRole::Begin => "begin",
            LeafRole::Advance { stage } => match stage {
                StageId::Cooling1 => "advance-cooling1",
                StageId::Cooling2 => "advance-cooling2",
            },
            LeafRole::Cancel { authority } => match authority {
                AuthorityId::Phone => "cancel-phone",
                AuthorityId::Guardian => "cancel-guardian",
            },
        }
    }
}

/// One transaction template in the graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TransitionKind {
    /// Protected → Cooling1 (phone signature + CTV).
    Begin,
    /// Cooling1 → Cooling2 (CSV + phone signature + CTV).
    AdvanceCooling1,
    /// Cooling2 → Spending (CSV + phone signature + CTV).
    AdvanceCooling2,
    /// Protected → Safety (phone or guardian + CTV).
    PanicProtected,
    /// Cooling1 → Safety (phone or guardian + CTV).
    PanicCooling1,
    /// Cooling2 → Safety (phone or guardian + CTV).
    PanicCooling2,
}

impl TransitionKind {
    /// Stable, human-readable identifier (never enum debug/display text).
    pub fn as_str(&self) -> &'static str {
        match self {
            TransitionKind::Begin => "begin",
            TransitionKind::AdvanceCooling1 => "advance-cooling1",
            TransitionKind::AdvanceCooling2 => "advance-cooling2",
            TransitionKind::PanicProtected => "panic-protected",
            TransitionKind::PanicCooling1 => "panic-cooling1",
            TransitionKind::PanicCooling2 => "panic-cooling2",
        }
    }
}

/// A single Taproot leaf commitment inside a state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphLeaf {
    /// The leaf's canonical role.
    pub role: LeafRole,
    /// The exact leaf script bytes.
    pub script: ScriptBuf,
    /// The tapleaf hash (`sha256(0xc0 || script)`).
    pub tapleaf_hash: [u8; 32],
    /// The serialized control block proving this script under the output key.
    pub control_block: Vec<u8>,
    /// The BIP-119 template hash committed by this leaf (CTV).
    pub ctv_template_hash: [u8; 32],
    /// The full BIP-119 template preimage committed by this leaf.
    pub ctv_preimage: Vec<u8>,
    /// Expected weight units contributed by this leaf's script-path witness
    /// stack (signature + script + control block, without the per-transaction
    /// SegWit marker/flag).
    pub expected_script_path_witness_weight_wu: u64,
}

/// One compiled state (Protected, Cooling1, or Cooling2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphState {
    /// The stable state identifier.
    pub id: StateId,
    /// The value of this state's primary output (its amount).
    pub amount_sat: u64,
    /// The state's P2TR scriptPubKey.
    pub script_pubkey: ScriptBuf,
    /// The state's P2TR address on the request network.
    pub address: String,
    /// The Taproot output key (32 bytes).
    pub output_key: [u8; 32],
    /// The Taproot merkle root.
    pub merkle_root: [u8; 32],
    /// The state's canonical leaves (Begin/Advance first, then Cancel leaves).
    pub leaves: Vec<GraphLeaf>,
}

impl CompiledTwoStageGraph {
    /// Look up a compiled transition template by its stable [`TransitionKind`],
    /// never by vector index (`transitions` order is not part of this
    /// module's guaranteed contract).
    pub fn transition(&self, kind: TransitionKind) -> Option<&GraphTransaction> {
        self.transitions.iter().find(|t| t.kind == kind)
    }
}

impl GraphState {
    /// Look up a compiled leaf by its stable [`LeafRole`], never by vector
    /// index.
    pub fn leaf(&self, role: &LeafRole) -> Option<&GraphLeaf> {
        self.leaves.iter().find(|l| &l.role == role)
    }
}

/// One compiled transaction template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphTransaction {
    /// Which transition this template performs.
    pub kind: TransitionKind,
    /// The unsigned consensus serialization (hex).
    pub unsigned_consensus_hex: String,
    /// The witness-independent txid of the finalized transaction.
    pub txid: Txid,
    /// The input outpoint this transaction spends.
    pub input_outpoint: OutPoint,
    /// The input sequence.
    pub input_sequence: u32,
    /// The total value of the single input (the state amount it spends).
    pub input_amount_sat: u64,
    /// The two outputs (primary at vout 0, P2A at vout 1).
    pub outputs: Vec<TxOut>,
    /// The committed fallback fee (input value minus both outputs).
    pub fallback_fee_sat: u64,
    /// Consensus weight in weight units.
    pub weight_wu: u64,
    /// Integer virtual size (vBytes).
    pub vsize: u64,
    /// The BIP-119 template hash committed by the leaf that spends this state
    /// via this template.
    pub ctv_template_hash: [u8; 32],
    /// The BIP-119 template preimage.
    pub ctv_preimage: Vec<u8>,
}

/// The normalized, validated input policy of a compiled graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedPolicy {
    /// The network the graph is compiled for (Regtest or Signet).
    pub network: Network,
    /// The known Protected funding outpoint.
    pub protected_outpoint: OutPoint,
    /// The Protected bucket amount.
    pub protected_amount_sat: u64,
    /// The terminal Spending scriptPubKey.
    pub spending_script_pubkey: ScriptBuf,
    /// The fixed Safety scriptPubKey (all cancellations pay this).
    pub safety_script_pubkey: ScriptBuf,
    /// The withdrawal key (x-only, 32 bytes).
    pub withdrawal_key: [u8; 32],
    /// The phone cancel key (x-only, 32 bytes).
    pub phone_cancel_key: [u8; 32],
    /// The guardian cancel key (x-only, 32 bytes).
    pub guardian_cancel_key: [u8; 32],
    /// BIP-68 block delay of the first cooling stage.
    pub cooling1_delay_blocks: u16,
    /// BIP-68 block delay of the second cooling stage.
    pub cooling2_delay_blocks: u16,
    /// Fallback fee (sat) of the begin transition.
    pub begin_fallback_fee_sat: u64,
    /// Fallback fee (sat) of the Cooling1 advance transition.
    pub cooling1_advance_fallback_fee_sat: u64,
    /// Fallback fee (sat) of the Cooling2 advance transition.
    pub cooling2_advance_fallback_fee_sat: u64,
    /// Fallback fee (sat) of the Protected panic transaction.
    pub protected_panic_fallback_fee_sat: u64,
    /// Fallback fee (sat) of the Cooling1 panic transaction.
    pub cooling1_panic_fallback_fee_sat: u64,
    /// Fallback fee (sat) of the Cooling2 panic transaction.
    pub cooling2_panic_fallback_fee_sat: u64,
}

/// The complete compiled two-stage graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledTwoStageGraph {
    /// The normalized input policy.
    pub policy: NormalizedPolicy,
    /// The Protected state record.
    pub protected: GraphState,
    /// The Cooling1 state record.
    pub cooling1: GraphState,
    /// The Cooling2 state record.
    pub cooling2: GraphState,
    /// All six transaction templates (begin, two advances, three panics), in a
    /// stable order.
    pub transitions: Vec<GraphTransaction>,
    /// The terminal Spending scriptPubKey.
    pub spending_script_pubkey: ScriptBuf,
    /// The final Spending amount.
    pub spending_amount_sat: u64,
    /// The fixed Safety scriptPubKey.
    pub safety_script_pubkey: ScriptBuf,
    /// Materialized primary outpoints for each state (Protected is the funding
    /// outpoint; Cooling1/2 and Spending are the vout-0 outputs of the begin/
    /// advance transactions).
    pub future_state_outpoints: BTreeMap<StateId, OutPoint>,
    /// Materialized Safety outpoints for each cancellable state (the vout-0
    /// output of each panic transaction).
    pub safety_outpoints: BTreeMap<StateId, OutPoint>,
    /// The materialized final Spending outpoint (vout 0 of the Cooling2
    /// advance transaction).
    pub spending_outpoint: OutPoint,
}

/// A typed, owned, serializable request (the public input contract).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwoStageGraphRequest {
    /// The network (Regtest or Signet).
    pub network: Network,
    /// The known Protected funding outpoint.
    pub protected_outpoint: OutPoint,
    /// The Protected bucket amount.
    pub protected_amount_sat: u64,
    /// The terminal Spending scriptPubKey (must be an address on `network`).
    pub spending_script_pubkey: ScriptBuf,
    /// The fixed Safety scriptPubKey (must be an address on `network`).
    pub safety_script_pubkey: ScriptBuf,
    /// The withdrawal key.
    pub withdrawal_key: XOnlyPublicKey,
    /// The phone cancel key.
    pub phone_cancel_key: XOnlyPublicKey,
    /// The guardian cancel key.
    pub guardian_cancel_key: XOnlyPublicKey,
    /// BIP-68 block delay of Cooling1 (nonzero).
    pub cooling1_delay_blocks: u16,
    /// BIP-68 block delay of Cooling2 (nonzero).
    pub cooling2_delay_blocks: u16,
    /// Fallback fee (sat) of the begin transition.
    pub begin_fallback_fee_sat: u64,
    /// Fallback fee (sat) of the Cooling1 advance.
    pub cooling1_advance_fallback_fee_sat: u64,
    /// Fallback fee (sat) of the Cooling2 advance.
    pub cooling2_advance_fallback_fee_sat: u64,
    /// Fallback fee (sat) of the Protected panic.
    pub protected_panic_fallback_fee_sat: u64,
    /// Fallback fee (sat) of the Cooling1 panic.
    pub cooling1_panic_fallback_fee_sat: u64,
    /// Fallback fee (sat) of the Cooling2 panic.
    pub cooling2_panic_fallback_fee_sat: u64,
}

/// Errors produced while compiling a two-stage graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphCompileError {
    /// The network is not Regtest or Signet.
    UnsupportedNetwork { network: Network },
    /// The protected funding outpoint is the null outpoint (`0000…:0`), which
    /// cannot name a real confirmed funding transaction.
    ProtectedOutpointNull,
    /// An amount (protected bucket or any derived output/fee total) exceeds
    /// Bitcoin's consensus money range (`MAX_MONEY` = 21,000,000 BTC).
    AmountExceedsMoneyRange {
        /// The state whose amount is out of range.
        state: StateId,
        /// The offending amount.
        amount_sat: u64,
    },
    /// A terminal (Spending or Safety) script has no address on the network.
    TerminalScriptNotAddressable,
    /// A terminal script's address does not round-trip to the same script.
    TerminalScriptRoundTripMismatch,
    /// A terminal script is unspendable (e.g. OP_RETURN).
    TerminalScriptUnspendable,
    /// Two of the three keys (withdrawal/phone/guardian) are identical.
    DuplicateKeys,
    /// A relative delay is zero.
    ZeroRelativeDelay { stage: StageId },
    /// Checked amount subtraction underflowed.
    AmountUnderflow { state: StateId },
    /// A primary output is below Bitcoin Core's standard dust threshold.
    DustOutput {
        /// The state whose primary output is dust.
        state: StateId,
        /// The amount of the primary output.
        amount_sat: u64,
        /// The dust threshold for its exact script.
        dust_threshold_sat: u64,
    },
    /// An internal arithmetic/fee overflow.
    FeeOverflow,
    /// An internal inconsistency (should be unreachable for a valid request).
    InternalInconsistency(&'static str),
}

impl core::fmt::Display for GraphCompileError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            GraphCompileError::UnsupportedNetwork { network } => {
                write!(f, "unsupported network {network}")
            }
            GraphCompileError::ProtectedOutpointNull => {
                write!(f, "protected funding outpoint must not be the null outpoint")
            }
            GraphCompileError::AmountExceedsMoneyRange {
                state,
                amount_sat,
            } => write!(
                f,
                "{} amount {amount_sat} sat exceeds the consensus money range (MAX_MONEY)",
                state.as_str()
            ),
            GraphCompileError::TerminalScriptNotAddressable => {
                write!(f, "terminal script is not an address on the network")
            }
            GraphCompileError::TerminalScriptRoundTripMismatch => {
                write!(f, "terminal script address does not round-trip to the script")
            }
            GraphCompileError::TerminalScriptUnspendable => {
                write!(f, "terminal script is unspendable")
            }
            GraphCompileError::DuplicateKeys => {
                write!(f, "withdrawal/phone/guardian keys are not pairwise distinct")
            }
            GraphCompileError::ZeroRelativeDelay { stage } => {
                write!(f, "{} relative delay is zero", stage.as_str())
            }
            GraphCompileError::AmountUnderflow { state } => {
                write!(f, "amount underflow for {}", state.as_str())
            }
            GraphCompileError::DustOutput {
                state,
                amount_sat,
                dust_threshold_sat,
            } => write!(
                f,
                "{} primary output {amount_sat} sat is below dust threshold {dust_threshold_sat} sat",
                state.as_str()
            ),
            GraphCompileError::FeeOverflow => write!(f, "fee arithmetic overflow"),
            GraphCompileError::InternalInconsistency(msg) => {
                write!(f, "internal inconsistency: {msg}")
            }
        }
    }
}

impl std::error::Error for GraphCompileError {}

/// Return the length (bytes) of a CompactSize prefix for a payload of length
/// `n`.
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

/// Bitcoin Core's standard dust threshold for a spendable output, using the
/// exact `GetDustThreshold` formula with `dustRelayFee = 3000 sat/kvB`.
///
/// The base `nSize` is the serialized size of the output itself
/// (8-byte value + CompactSize script-length prefix + script bytes). Core then
/// adds the *minimum transaction size* of an input spending this output so the
/// output would be economically spendable:
///
/// * witness program (P2WPKH/P2WSH/P2TR): `32 + 4 + 1 + (107 / 4) + 4 = 67`
///   bytes (75% SegWit discount applied to the 107-byte legacy input part);
/// * legacy/non-witness output (P2PKH/P2SH): the full `32 + 4 + 1 + 107 + 4 =
///   148` byte spend overhead.
///
/// The fee is `nSize * 3` satoshis (3000 sat/kvB = 3 sat/vB), giving the
/// canonical Core thresholds: P2PKH = 546, P2SH = 540, P2WPKH = 294, P2WSH =
/// 330, P2TR = 330.
fn dust_threshold_sat(script: &ScriptBuf) -> u64 {
    // An unspendable script has no dust threshold (Core returns 0), but the
    // graph rejects unspendable terminals up front.
    if script.is_op_return() {
        return 0;
    }
    let mut n_size = 8 + compact_size_len(script.len()) + script.len();
    if script.is_witness_program() {
        n_size += 32 + 4 + 1 + (107 / 4) + 4;
    } else {
        n_size += 32 + 4 + 1 + 107 + 4;
    }
    (n_size as u64) * DUST_RELAY_FEE_SAT_PER_VB
}

/// Map a network to its bech32 KnownHrp.
fn known_hrp(network: Network) -> Result<KnownHrp, GraphCompileError> {
    match network {
        Network::Regtest => Ok(KnownHrp::Regtest),
        Network::Signet | Network::Testnet | Network::Testnet4 => Ok(KnownHrp::Testnets),
        Network::Bitcoin => Ok(KnownHrp::Mainnet),
    }
}

/// Validate a terminal script: it must be spendable, addressable on the
/// network, and its address must round-trip to the exact script.
fn validate_terminal_script(script: &ScriptBuf, network: Network) -> Result<(), GraphCompileError> {
    if script.is_op_return() {
        return Err(GraphCompileError::TerminalScriptUnspendable);
    }
    let addr = Address::from_script(script, network)
        .map_err(|_| GraphCompileError::TerminalScriptNotAddressable)?;
    if &addr.script_pubkey() != script {
        return Err(GraphCompileError::TerminalScriptRoundTripMismatch);
    }
    Ok(())
}

/// Validate the whole request (network, scripts, keys, delays) without yet
/// building any graph structures.
fn validate_request(request: &TwoStageGraphRequest) -> Result<(), GraphCompileError> {
    match request.network {
        Network::Regtest | Network::Signet => {}
        other => return Err(GraphCompileError::UnsupportedNetwork { network: other }),
    }
    // Reject the null outpoint class: an all-zero txid cannot name a real
    // confirmed funding transaction on any chain, regardless of the vout it
    // names (both `0000…:0` and the canonical `OutPoint::null()` `…:0xFFFFFFFF`
    // form). A nonzero txid with `vout == 0` is an ordinary, legitimate
    // outpoint and must keep compiling.
    if request.protected_outpoint.txid == Txid::all_zeros() {
        return Err(GraphCompileError::ProtectedOutpointNull);
    }
    if request.protected_amount_sat > Amount::MAX_MONEY.to_sat() {
        return Err(GraphCompileError::AmountExceedsMoneyRange {
            state: StateId::Protected,
            amount_sat: request.protected_amount_sat,
        });
    }
    validate_terminal_script(&request.spending_script_pubkey, request.network)?;
    validate_terminal_script(&request.safety_script_pubkey, request.network)?;

    let withdrawal = request.withdrawal_key.serialize();
    let phone = request.phone_cancel_key.serialize();
    let guardian = request.guardian_cancel_key.serialize();
    if withdrawal == phone || withdrawal == guardian || phone == guardian {
        return Err(GraphCompileError::DuplicateKeys);
    }

    if request.cooling1_delay_blocks == 0 {
        return Err(GraphCompileError::ZeroRelativeDelay {
            stage: StageId::Cooling1,
        });
    }
    if request.cooling2_delay_blocks == 0 {
        return Err(GraphCompileError::ZeroRelativeDelay {
            stage: StageId::Cooling2,
        });
    }

    Ok(())
}

/// Compute all derived amounts with checked arithmetic.
///
/// Returns `(cooling1, cooling2, spending, panic_p, panic_c1, panic_c2)`.
fn compute_amounts(
    request: &TwoStageGraphRequest,
) -> Result<(u64, u64, u64, u64, u64, u64), GraphCompileError> {
    let sub3 = |a: u64, fee: u64| -> Result<u64, GraphCompileError> {
        a.checked_sub(fee)
            .and_then(|x| x.checked_sub(STANDARD_P2A_VALUE_SAT))
            .ok_or(GraphCompileError::AmountUnderflow {
                state: StateId::Protected,
            })
    };
    let cooling1 =
        sub3(request.protected_amount_sat, request.begin_fallback_fee_sat).map_err(|_| {
            GraphCompileError::AmountUnderflow {
                state: StateId::Cooling1,
            }
        })?;
    let cooling2 = sub3(cooling1, request.cooling1_advance_fallback_fee_sat).map_err(|_| {
        GraphCompileError::AmountUnderflow {
            state: StateId::Cooling2,
        }
    })?;
    let spending = sub3(cooling2, request.cooling2_advance_fallback_fee_sat).map_err(|_| {
        GraphCompileError::AmountUnderflow {
            state: StateId::Cooling2,
        }
    })?;
    let panic_p = sub3(
        request.protected_amount_sat,
        request.protected_panic_fallback_fee_sat,
    )
    .map_err(|_| GraphCompileError::AmountUnderflow {
        state: StateId::Protected,
    })?;
    let panic_c1 = sub3(cooling1, request.cooling1_panic_fallback_fee_sat).map_err(|_| {
        GraphCompileError::AmountUnderflow {
            state: StateId::Cooling1,
        }
    })?;
    let panic_c2 = sub3(cooling2, request.cooling2_panic_fallback_fee_sat).map_err(|_| {
        GraphCompileError::AmountUnderflow {
            state: StateId::Cooling2,
        }
    })?;

    // Every derived state amount (and therefore every transition output/fee
    // total, all of which are bounded above by the protected bucket) must stay
    // within Bitcoin's consensus money range. Since each derived value is no
    // greater than `protected_amount_sat` (already checked ≤ MAX_MONEY), these
    // are defensive checks that also guard any future evolution of the math.
    let range_check = |amount: u64, state: StateId| -> Result<(), GraphCompileError> {
        if amount > Amount::MAX_MONEY.to_sat() {
            return Err(GraphCompileError::AmountExceedsMoneyRange {
                state,
                amount_sat: amount,
            });
        }
        Ok(())
    };
    range_check(cooling1, StateId::Cooling1)?;
    range_check(cooling2, StateId::Cooling2)?;
    range_check(spending, StateId::Cooling2)?;
    range_check(panic_p, StateId::Protected)?;
    range_check(panic_c1, StateId::Cooling1)?;
    range_check(panic_c2, StateId::Cooling2)?;

    Ok((cooling1, cooling2, spending, panic_p, panic_c1, panic_c2))
}

/// Build a single-input, two-output transaction template with a placeholder
/// prevout (which does not affect the BIP-119 template hash).
fn template(seq: u32, primary: TxOut, p2a: TxOut) -> Transaction {
    Transaction {
        version: Version(TRUC_VERSION),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::from_consensus(seq),
            witness: Witness::new(),
        }],
        output: vec![primary, p2a],
    }
}

/// The primary output of a transition.
fn primary(value: u64, script: ScriptBuf) -> TxOut {
    TxOut {
        value: Amount::from_sat(value),
        script_pubkey: script,
    }
}

/// The standard P2A output.
fn p2a() -> TxOut {
    TxOut {
        value: Amount::from_sat(STANDARD_P2A_VALUE_SAT),
        script_pubkey: p2a_script_pubkey(),
    }
}

/// Hash a template at executing input index zero.
fn hash_template(tx: &Transaction) -> Result<[u8; 32], GraphCompileError> {
    default_check_template_verify_hash(tx, 0).map_err(|_| GraphCompileError::FeeOverflow)
}

/// Canonical ordering key for a graph leaf role, mirroring the Task 005
/// `TapLeafRole` ordering rule (Begin < Advance by numeric stage index < Cancel
/// by authority ID bytewise). Returns `(major, minor)` so cancel leaves tie on
/// major and break on their authority string.
fn canonical_leaf_major(role: &LeafRole) -> (u8, u8) {
    match role {
        LeafRole::Begin => (0, 0),
        LeafRole::Advance { stage } => (
            1,
            match stage {
                StageId::Cooling1 => 1,
                StageId::Cooling2 => 2,
            },
        ),
        LeafRole::Cancel { .. } => (2, 0),
    }
}

/// Order two graph leaves by the canonical TapLeafRole order (Begin < Advance
/// < Cancel-by-authority-string).
fn canonical_leaf_order(a: &LeafRole, b: &LeafRole) -> core::cmp::Ordering {
    let ka = canonical_leaf_major(a);
    let kb = canonical_leaf_major(b);
    ka.cmp(&kb).then_with(|| match (a, b) {
        (LeafRole::Cancel { authority: x }, LeafRole::Cancel { authority: y }) => {
            x.as_str().cmp(y.as_str())
        }
        _ => core::cmp::Ordering::Equal,
    })
}

/// Map a graph leaf role to the taproot leaf role used by the tree builder.
fn tap_role(role: &LeafRole) -> TapLeafRole {
    match role {
        LeafRole::Begin => TapLeafRole::Begin,
        LeafRole::Advance { stage } => TapLeafRole::Advance {
            stage_index: match stage {
                StageId::Cooling1 => 1,
                StageId::Cooling2 => 2,
            },
        },
        LeafRole::Cancel { authority } => TapLeafRole::Cancel {
            authority_id: authority.as_str().to_string(),
        },
    }
}

/// Expected witness-stack weight (weight units) for a script-path spend of a
/// leaf with the given script and control block, using a 64-byte
/// SIGHASH_DEFAULT Schnorr signature. This excludes the per-transaction SegWit
/// marker/flag (counted separately in the transaction's consensus weight).
fn expected_script_path_witness_weight_wu(script: &ScriptBuf, control_block: &[u8]) -> u64 {
    let sig_len = 64usize;
    (compact_size_len(3)
        + compact_size_len(sig_len)
        + sig_len
        + compact_size_len(script.len())
        + script.len()
        + compact_size_len(control_block.len())
        + control_block.len()) as u64
}

/// Build a deterministic Taproot tree from the given leaf triples
/// `(role, script, ctv_template_hash, ctv_preimage)`, returning the script,
/// output key, merkle root, and a leaf list aligned with the input order.
#[allow(clippy::type_complexity)]
fn build_state(
    id: StateId,
    amount_sat: u64,
    hrp: KnownHrp,
    leaves: Vec<(LeafRole, ScriptBuf, [u8; 32], Vec<u8>)>,
) -> Result<GraphState, GraphCompileError> {
    // Build the tree from canonical role order; the deterministic builder sorts
    // internally, so we rely on the (Begin, Advance, Cancel) input order and
    // then map each commitment back by role index.
    let specs: Vec<TapLeafSpec> = leaves
        .iter()
        .map(|(role, script, _, _)| TapLeafSpec {
            role: tap_role(role),
            script: script.clone(),
        })
        .collect();
    let tree = build_deterministic_taproot(specs)
        .map_err(|_| GraphCompileError::InternalInconsistency("taproot build"))?;

    let output_key = tree.output_key.serialize();
    let merkle_root = tree.merkle_root.to_byte_array();
    let script_pubkey = tree.script_pubkey.clone();

    let mut out_leaves = Vec::with_capacity(leaves.len());
    for (role, script, ctv_hash, preimage) in leaves.iter() {
        // Match each input leaf to its own commitment by canonical role (the
        // builder sorts cancel leaves by authority ID, so index order must NOT
        // be assumed to align with the input order).
        let t_role = tap_role(role);
        let commitment = tree.leaves.iter().find(|c| c.role == t_role).ok_or(
            GraphCompileError::InternalInconsistency("missing leaf commitment"),
        )?;
        let control_block = commitment.control_block.clone();
        out_leaves.push(GraphLeaf {
            role: role.clone(),
            script: script.clone(),
            tapleaf_hash: commitment.tapleaf_hash.to_byte_array(),
            control_block,
            ctv_template_hash: *ctv_hash,
            ctv_preimage: preimage.clone(),
            expected_script_path_witness_weight_wu: expected_script_path_witness_weight_wu(
                script,
                &commitment.control_block,
            ),
        });
    }

    // Return the leaves in the Task 005 canonical TapLeafRole order (Begin /
    // Advance first, then Cancel leaves by authority ID bytewise, so guardian
    // precedes phone) rather than the input (begin/phone/guardian) order. This
    // keeps the advertised "canonical leaves" contract true for native, golden,
    // and WASM outputs alike.
    out_leaves.sort_by(|a, b| canonical_leaf_order(&a.role, &b.role));

    let address = Address::p2tr_tweaked(tree.output_key, hrp).to_string();

    Ok(GraphState {
        id,
        amount_sat,
        script_pubkey,
        address,
        output_key,
        merkle_root,
        leaves: out_leaves,
    })
}

/// Set an input's prevout and return the finalized transaction with its txid.
fn finalize(
    mut tx: Transaction,
    input_outpoint: OutPoint,
    kind: TransitionKind,
    input_amount_sat: u64,
    fallback_fee_sat: u64,
    ctv_template_hash: [u8; 32],
) -> Result<GraphTransaction, GraphCompileError> {
    tx.input[0].previous_output = input_outpoint;
    let txid = tx.compute_txid();
    let weight_wu = transaction_weight_wu(&tx).map_err(|_| GraphCompileError::FeeOverflow)?;
    let vsize = transaction_vsize(&tx).map_err(|_| GraphCompileError::FeeOverflow)?;
    let preimage =
        default_check_template_preimage(&tx, 0).map_err(|_| GraphCompileError::FeeOverflow)?;
    Ok(GraphTransaction {
        kind,
        unsigned_consensus_hex: consensus::encode::serialize_hex(&tx),
        txid,
        input_outpoint,
        input_sequence: tx.input[0].sequence.to_consensus_u32(),
        input_amount_sat,
        outputs: tx.output,
        fallback_fee_sat,
        weight_wu,
        vsize,
        ctv_template_hash,
        ctv_preimage: preimage.clone(),
    })
}

/// Compile the complete two-stage graph for the given request.
pub fn compile_two_stage_graph(
    request: TwoStageGraphRequest,
) -> Result<CompiledTwoStageGraph, GraphCompileError> {
    validate_request(&request)?;
    let (cooling1_amount, cooling2_amount, spending_amount, panic_p, panic_c1, panic_c2) =
        compute_amounts(&request)?;

    let hrp = known_hrp(request.network)?;
    let withdrawal = request.withdrawal_key;
    let phone = request.phone_cancel_key;
    let guardian = request.guardian_cancel_key;

    // Early dust checks for the terminal destinations (scripts known up front).
    let spending_dust = dust_threshold_sat(&request.spending_script_pubkey);
    if spending_amount < spending_dust {
        return Err(GraphCompileError::DustOutput {
            state: StateId::Cooling2,
            amount_sat: spending_amount,
            dust_threshold_sat: spending_dust,
        });
    }
    let safety_dust = dust_threshold_sat(&request.safety_script_pubkey);
    for (state, amount) in [
        (StateId::Protected, panic_p),
        (StateId::Cooling1, panic_c1),
        (StateId::Cooling2, panic_c2),
    ] {
        if amount < safety_dust {
            return Err(GraphCompileError::DustOutput {
                state,
                amount_sat: amount,
                dust_threshold_sat: safety_dust,
            });
        }
    }

    // ---- Reverse build (backward from terminal outputs) ----

    // Cooling2: advance2 template (Spending + P2A) and panic template.
    let advance2_template = template(
        request.cooling2_delay_blocks as u32,
        primary(spending_amount, request.spending_script_pubkey.clone()),
        p2a(),
    );
    let advance2_hash = hash_template(&advance2_template)?;
    let panic_c2_template = template(
        RBF_NO_LOCKTIME_SEQUENCE,
        primary(panic_c2, request.safety_script_pubkey.clone()),
        p2a(),
    );
    let panic_c2_hash = hash_template(&panic_c2_template)?;

    let cooling2_leaf = advance_leaf(request.cooling2_delay_blocks, withdrawal, advance2_hash)
        .map_err(|_| GraphCompileError::ZeroRelativeDelay {
            stage: StageId::Cooling2,
        })?;
    let cooling2 = build_state(
        StateId::Cooling2,
        cooling2_amount,
        hrp,
        vec![
            (
                LeafRole::Advance {
                    stage: StageId::Cooling2,
                },
                cooling2_leaf,
                advance2_hash,
                default_check_template_preimage(&advance2_template, 0)
                    .map_err(|_| GraphCompileError::FeeOverflow)?,
            ),
            (
                LeafRole::Cancel {
                    authority: AuthorityId::Phone,
                },
                cancel_leaf(phone, panic_c2_hash),
                panic_c2_hash,
                default_check_template_preimage(&panic_c2_template, 0)
                    .map_err(|_| GraphCompileError::FeeOverflow)?,
            ),
            (
                LeafRole::Cancel {
                    authority: AuthorityId::Guardian,
                },
                cancel_leaf(guardian, panic_c2_hash),
                panic_c2_hash,
                default_check_template_preimage(&panic_c2_template, 0)
                    .map_err(|_| GraphCompileError::FeeOverflow)?,
            ),
        ],
    )?;

    // Cooling1: advance1 template (Cooling2 + P2A) and panic template.
    let cooling2_dust = dust_threshold_sat(&cooling2.script_pubkey);
    if cooling2_amount < cooling2_dust {
        return Err(GraphCompileError::DustOutput {
            state: StateId::Cooling2,
            amount_sat: cooling2_amount,
            dust_threshold_sat: cooling2_dust,
        });
    }
    let advance1_template = template(
        request.cooling1_delay_blocks as u32,
        primary(cooling2_amount, cooling2.script_pubkey.clone()),
        p2a(),
    );
    let advance1_hash = hash_template(&advance1_template)?;
    let panic_c1_template = template(
        RBF_NO_LOCKTIME_SEQUENCE,
        primary(panic_c1, request.safety_script_pubkey.clone()),
        p2a(),
    );
    let panic_c1_hash = hash_template(&panic_c1_template)?;

    let cooling1_leaf = advance_leaf(request.cooling1_delay_blocks, withdrawal, advance1_hash)
        .map_err(|_| GraphCompileError::ZeroRelativeDelay {
            stage: StageId::Cooling1,
        })?;
    let cooling1 = build_state(
        StateId::Cooling1,
        cooling1_amount,
        hrp,
        vec![
            (
                LeafRole::Advance {
                    stage: StageId::Cooling1,
                },
                cooling1_leaf,
                advance1_hash,
                default_check_template_preimage(&advance1_template, 0)
                    .map_err(|_| GraphCompileError::FeeOverflow)?,
            ),
            (
                LeafRole::Cancel {
                    authority: AuthorityId::Phone,
                },
                cancel_leaf(phone, panic_c1_hash),
                panic_c1_hash,
                default_check_template_preimage(&panic_c1_template, 0)
                    .map_err(|_| GraphCompileError::FeeOverflow)?,
            ),
            (
                LeafRole::Cancel {
                    authority: AuthorityId::Guardian,
                },
                cancel_leaf(guardian, panic_c1_hash),
                panic_c1_hash,
                default_check_template_preimage(&panic_c1_template, 0)
                    .map_err(|_| GraphCompileError::FeeOverflow)?,
            ),
        ],
    )?;

    // Protected: begin template (Cooling1 + P2A) and panic template.
    let cooling1_dust = dust_threshold_sat(&cooling1.script_pubkey);
    if cooling1_amount < cooling1_dust {
        return Err(GraphCompileError::DustOutput {
            state: StateId::Cooling1,
            amount_sat: cooling1_amount,
            dust_threshold_sat: cooling1_dust,
        });
    }
    let begin_template = template(
        RBF_NO_LOCKTIME_SEQUENCE,
        primary(cooling1_amount, cooling1.script_pubkey.clone()),
        p2a(),
    );
    let begin_hash = hash_template(&begin_template)?;
    let panic_p_template = template(
        RBF_NO_LOCKTIME_SEQUENCE,
        primary(panic_p, request.safety_script_pubkey.clone()),
        p2a(),
    );
    let panic_p_hash = hash_template(&panic_p_template)?;

    let begin_leaf = begin_withdrawal_leaf(withdrawal, begin_hash);
    let protected = build_state(
        StateId::Protected,
        request.protected_amount_sat,
        hrp,
        vec![
            (
                LeafRole::Begin,
                begin_leaf,
                begin_hash,
                default_check_template_preimage(&begin_template, 0)
                    .map_err(|_| GraphCompileError::FeeOverflow)?,
            ),
            (
                LeafRole::Cancel {
                    authority: AuthorityId::Phone,
                },
                cancel_leaf(phone, panic_p_hash),
                panic_p_hash,
                default_check_template_preimage(&panic_p_template, 0)
                    .map_err(|_| GraphCompileError::FeeOverflow)?,
            ),
            (
                LeafRole::Cancel {
                    authority: AuthorityId::Guardian,
                },
                cancel_leaf(guardian, panic_p_hash),
                panic_p_hash,
                default_check_template_preimage(&panic_p_template, 0)
                    .map_err(|_| GraphCompileError::FeeOverflow)?,
            ),
        ],
    )?;
    let protected_dust = dust_threshold_sat(&protected.script_pubkey);
    if request.protected_amount_sat < protected_dust {
        return Err(GraphCompileError::DustOutput {
            state: StateId::Protected,
            amount_sat: request.protected_amount_sat,
            dust_threshold_sat: protected_dust,
        });
    }

    // ---- Forward materialization (from protected_outpoint) ----

    let p_outpoint = request.protected_outpoint;

    let begin_tx = finalize(
        begin_template,
        p_outpoint,
        TransitionKind::Begin,
        request.protected_amount_sat,
        request.begin_fallback_fee_sat,
        begin_hash,
    )?;
    let c1_outpoint = OutPoint {
        txid: begin_tx.txid,
        vout: 0,
    };

    let advance1_tx = finalize(
        advance1_template,
        c1_outpoint,
        TransitionKind::AdvanceCooling1,
        cooling1_amount,
        request.cooling1_advance_fallback_fee_sat,
        advance1_hash,
    )?;
    let c2_outpoint = OutPoint {
        txid: advance1_tx.txid,
        vout: 0,
    };

    let advance2_tx = finalize(
        advance2_template,
        c2_outpoint,
        TransitionKind::AdvanceCooling2,
        cooling2_amount,
        request.cooling2_advance_fallback_fee_sat,
        advance2_hash,
    )?;
    let spending_outpoint = OutPoint {
        txid: advance2_tx.txid,
        vout: 0,
    };

    let panic_p_tx = finalize(
        panic_p_template,
        p_outpoint,
        TransitionKind::PanicProtected,
        request.protected_amount_sat,
        request.protected_panic_fallback_fee_sat,
        panic_p_hash,
    )?;
    let panic_c1_tx = finalize(
        panic_c1_template,
        c1_outpoint,
        TransitionKind::PanicCooling1,
        cooling1_amount,
        request.cooling1_panic_fallback_fee_sat,
        panic_c1_hash,
    )?;
    let panic_c2_tx = finalize(
        panic_c2_template,
        c2_outpoint,
        TransitionKind::PanicCooling2,
        cooling2_amount,
        request.cooling2_panic_fallback_fee_sat,
        panic_c2_hash,
    )?;

    // Recompute every committed CTV hash from the returned final transactions
    // (which carry real prevouts) to prove prevout replacement leaves them
    // unchanged, then attach those to the transitions.
    let mut transitions = vec![
        begin_tx,
        advance1_tx,
        advance2_tx,
        panic_p_tx,
        panic_c1_tx,
        panic_c2_tx,
    ];
    let recomputed = [
        default_check_template_verify_hash(&transactions_from(&transitions[0]), 0)
            .map_err(|_| GraphCompileError::FeeOverflow)?,
        default_check_template_verify_hash(&transactions_from(&transitions[1]), 0)
            .map_err(|_| GraphCompileError::FeeOverflow)?,
        default_check_template_verify_hash(&transactions_from(&transitions[2]), 0)
            .map_err(|_| GraphCompileError::FeeOverflow)?,
        default_check_template_verify_hash(&transactions_from(&transitions[3]), 0)
            .map_err(|_| GraphCompileError::FeeOverflow)?,
        default_check_template_verify_hash(&transactions_from(&transitions[4]), 0)
            .map_err(|_| GraphCompileError::FeeOverflow)?,
        default_check_template_verify_hash(&transactions_from(&transitions[5]), 0)
            .map_err(|_| GraphCompileError::FeeOverflow)?,
    ];
    for (tx, hash) in transitions.iter_mut().zip(recomputed.iter()) {
        if tx.ctv_template_hash != *hash {
            return Err(GraphCompileError::InternalInconsistency(
                "prevout replacement changed a committed CTV hash",
            ));
        }
    }

    let mut future_state_outpoints = BTreeMap::new();
    future_state_outpoints.insert(StateId::Protected, p_outpoint);
    future_state_outpoints.insert(StateId::Cooling1, c1_outpoint);
    future_state_outpoints.insert(StateId::Cooling2, c2_outpoint);

    let mut safety_outpoints = BTreeMap::new();
    safety_outpoints.insert(
        StateId::Protected,
        OutPoint {
            txid: transitions[3].txid,
            vout: 0,
        },
    );
    safety_outpoints.insert(
        StateId::Cooling1,
        OutPoint {
            txid: transitions[4].txid,
            vout: 0,
        },
    );
    safety_outpoints.insert(
        StateId::Cooling2,
        OutPoint {
            txid: transitions[5].txid,
            vout: 0,
        },
    );

    Ok(CompiledTwoStageGraph {
        policy: NormalizedPolicy {
            network: request.network,
            protected_outpoint: p_outpoint,
            protected_amount_sat: request.protected_amount_sat,
            spending_script_pubkey: request.spending_script_pubkey.clone(),
            safety_script_pubkey: request.safety_script_pubkey.clone(),
            withdrawal_key: request.withdrawal_key.serialize(),
            phone_cancel_key: request.phone_cancel_key.serialize(),
            guardian_cancel_key: request.guardian_cancel_key.serialize(),
            cooling1_delay_blocks: request.cooling1_delay_blocks,
            cooling2_delay_blocks: request.cooling2_delay_blocks,
            begin_fallback_fee_sat: request.begin_fallback_fee_sat,
            cooling1_advance_fallback_fee_sat: request.cooling1_advance_fallback_fee_sat,
            cooling2_advance_fallback_fee_sat: request.cooling2_advance_fallback_fee_sat,
            protected_panic_fallback_fee_sat: request.protected_panic_fallback_fee_sat,
            cooling1_panic_fallback_fee_sat: request.cooling1_panic_fallback_fee_sat,
            cooling2_panic_fallback_fee_sat: request.cooling2_panic_fallback_fee_sat,
        },
        protected,
        cooling1,
        cooling2,
        transitions,
        spending_script_pubkey: request.spending_script_pubkey,
        spending_amount_sat: spending_amount,
        safety_script_pubkey: request.safety_script_pubkey,
        future_state_outpoints,
        safety_outpoints,
        spending_outpoint,
    })
}

/// Reconstruct a `Transaction` from a finalized [`GraphTransaction`] by
/// re-decoding its unsigned consensus bytes.
fn transactions_from(tx: &GraphTransaction) -> Transaction {
    // Parse the stored hex back into a Transaction for hash recomputation.
    let bytes = hex_decode(&tx.unsigned_consensus_hex).expect("internal graph hex is valid");
    consensus::deserialize(&bytes).expect("internal graph transaction decodes")
}

/// Decode a lowercase hex string into bytes (internal helper).
fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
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
    use bitcoin::secp256k1::Secp256k1;
    use bitcoin::WPubkeyHash;

    fn keypair(secret: u8) -> bitcoin::secp256k1::Keypair {
        let secp = Secp256k1::new();
        let mut b = [0u8; 32];
        b[31] = secret;
        bitcoin::secp256k1::Keypair::from_seckey_slice(&secp, &b).expect("valid secret")
    }

    fn xonly(secret: u8) -> XOnlyPublicKey {
        keypair(secret).x_only_public_key().0
    }

    fn p2wpkh(byte: u8) -> ScriptBuf {
        let hash = WPubkeyHash::from_byte_array([byte; 20]);
        ScriptBuf::new_p2wpkh(&hash)
    }

    fn p2pkh(byte: u8) -> ScriptBuf {
        let hash = bitcoin::PubkeyHash::from_byte_array([byte; 20]);
        ScriptBuf::new_p2pkh(&hash)
    }

    fn p2sh(byte: u8) -> ScriptBuf {
        let hash = bitcoin::ScriptHash::from_byte_array([byte; 20]);
        ScriptBuf::new_p2sh(&hash)
    }

    fn p2wsh(byte: u8) -> ScriptBuf {
        let hash = bitcoin::WScriptHash::from_byte_array([byte; 32]);
        ScriptBuf::new_p2wsh(&hash)
    }

    fn p2tr(byte: u8) -> ScriptBuf {
        let secp = Secp256k1::new();
        let mut b = [0u8; 32];
        b[31] = byte;
        let kp = bitcoin::secp256k1::Keypair::from_seckey_slice(&secp, &b).expect("valid key");
        let xonly = kp.x_only_public_key().0;
        ScriptBuf::new_p2tr(&secp, xonly, None)
    }

    fn outpoint(tag: u8) -> OutPoint {
        OutPoint {
            txid: Txid::from_byte_array([tag; 32]),
            vout: 0,
        }
    }

    fn default_request() -> TwoStageGraphRequest {
        TwoStageGraphRequest {
            network: Network::Regtest,
            protected_outpoint: outpoint(0xaa),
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

    fn default_graph() -> CompiledTwoStageGraph {
        compile_two_stage_graph(default_request()).expect("default graph compiles")
    }

    #[test]
    fn compile_is_deterministic() {
        let a = default_graph();
        let b = default_graph();
        assert_eq!(a, b);
        // Serialized bytes are identical too.
        for (ta, tb) in a.transitions.iter().zip(b.transitions.iter()) {
            assert_eq!(ta.unsigned_consensus_hex, tb.unsigned_consensus_hex);
        }
    }

    #[test]
    fn graph_has_expected_shape() {
        let g = default_graph();
        // Five distinct templates: begin, two advances, three panics.
        assert_eq!(g.transitions.len(), 6);
        let kinds: Vec<&str> = g.transitions.iter().map(|t| t.kind.as_str()).collect();
        assert_eq!(
            kinds,
            vec![
                "begin",
                "advance-cooling1",
                "advance-cooling2",
                "panic-protected",
                "panic-cooling1",
                "panic-cooling2",
            ]
        );
        // Three states, each with three leaves.
        assert_eq!(g.protected.leaves.len(), 3);
        assert_eq!(g.cooling1.leaves.len(), 3);
        assert_eq!(g.cooling2.leaves.len(), 3);
        assert_eq!(g.protected.id, StateId::Protected);
        assert_eq!(g.cooling1.id, StateId::Cooling1);
        assert_eq!(g.cooling2.id, StateId::Cooling2);
    }

    #[test]
    fn amounts_are_computed_with_p2a_and_fees() {
        let g = default_graph();
        let p = 250_000u64;
        let fee = 1_000u64;
        let p2a = STANDARD_P2A_VALUE_SAT;
        assert_eq!(g.protected.amount_sat, p);
        assert_eq!(g.cooling1.amount_sat, p - fee - p2a);
        assert_eq!(g.cooling2.amount_sat, p - 2 * (fee + p2a));
        assert_eq!(g.spending_amount_sat, p - 3 * (fee + p2a));
        assert_eq!(g.policy.protected_amount_sat, p);
    }

    #[test]
    fn both_cancel_leaves_share_hash_but_differ() {
        let g = default_graph();
        for state in [&g.protected, &g.cooling1, &g.cooling2] {
            let phone = state
                .leaves
                .iter()
                .find(|l| {
                    matches!(
                        l.role,
                        LeafRole::Cancel {
                            authority: AuthorityId::Phone
                        }
                    )
                })
                .expect("phone cancel leaf");
            let guardian = state
                .leaves
                .iter()
                .find(|l| {
                    matches!(
                        l.role,
                        LeafRole::Cancel {
                            authority: AuthorityId::Guardian
                        }
                    )
                })
                .expect("guardian cancel leaf");
            assert_eq!(phone.ctv_template_hash, guardian.ctv_template_hash);
            assert_ne!(phone.script, guardian.script);
            assert_ne!(phone.control_block, guardian.control_block);
        }
    }

    #[test]
    fn advance_and_begin_leaves_commit_distinct_templates() {
        let g = default_graph();
        let begin = g
            .protected
            .leaves
            .iter()
            .find(|l| l.role == LeafRole::Begin)
            .unwrap();
        let adv1 = g
            .cooling1
            .leaves
            .iter()
            .find(|l| {
                matches!(
                    l.role,
                    LeafRole::Advance {
                        stage: StageId::Cooling1
                    }
                )
            })
            .unwrap();
        let adv2 = g
            .cooling2
            .leaves
            .iter()
            .find(|l| {
                matches!(
                    l.role,
                    LeafRole::Advance {
                        stage: StageId::Cooling2
                    }
                )
            })
            .unwrap();
        let mut hashes: Vec<[u8; 32]> = vec![
            begin.ctv_template_hash,
            adv1.ctv_template_hash,
            adv2.ctv_template_hash,
        ];
        hashes.dedup();
        assert_eq!(
            hashes.len(),
            3,
            "begin/advance1/advance2 hashes must differ"
        );
    }

    #[test]
    fn prevout_change_changes_txids_but_not_hashes() {
        let a = default_graph();
        let mut req = default_request();
        req.protected_outpoint = outpoint(0xbb);
        let b = compile_two_stage_graph(req).unwrap();
        for (ta, tb) in a.transitions.iter().zip(b.transitions.iter()) {
            assert_ne!(ta.txid, tb.txid, "{} txid must change", ta.kind.as_str());
            assert_eq!(
                ta.ctv_template_hash,
                tb.ctv_template_hash,
                "{} CTV hash must be prevout-independent",
                ta.kind.as_str()
            );
        }
        // The state leaf hashes and trees are prevout-independent too.
        assert_eq!(a.protected.script_pubkey, b.protected.script_pubkey);
        assert_eq!(a.protected.merkle_root, b.protected.merkle_root);
        // But the materialized outpoints differ.
        assert_ne!(
            a.future_state_outpoints[&StateId::Cooling1],
            b.future_state_outpoints[&StateId::Cooling1]
        );
    }

    #[test]
    fn changing_each_field_changes_cone_or_errors() {
        // Spending script change: the full downstream cone changes because the
        // Cooling2 advance commits to Spending, Cooling1 commits to Cooling2,
        // and Protected commits to Cooling1.
        let base = default_graph();
        let mut req = default_request();
        req.spending_script_pubkey = p2wpkh(0x33);
        let g = compile_two_stage_graph(req).unwrap();
        assert_ne!(base.cooling2.script_pubkey, g.cooling2.script_pubkey);
        assert_ne!(base.cooling1.script_pubkey, g.cooling1.script_pubkey);
        assert_ne!(base.protected.script_pubkey, g.protected.script_pubkey);
        assert_ne!(
            base.transitions
                .iter()
                .find(|t| t.kind == TransitionKind::AdvanceCooling2)
                .unwrap()
                .txid,
            g.transitions
                .iter()
                .find(|t| t.kind == TransitionKind::AdvanceCooling2)
                .unwrap()
                .txid
        );

        // Cooling1 delay change: advance1 cone changes (sequence + hash).
        let mut req = default_request();
        req.cooling1_delay_blocks = 7;
        let g = compile_two_stage_graph(req).unwrap();
        assert_ne!(
            base.cooling1
                .leaves
                .iter()
                .find(|l| matches!(
                    l.role,
                    LeafRole::Advance {
                        stage: StageId::Cooling1
                    }
                ))
                .unwrap()
                .ctv_template_hash,
            g.cooling1
                .leaves
                .iter()
                .find(|l| matches!(
                    l.role,
                    LeafRole::Advance {
                        stage: StageId::Cooling1
                    }
                ))
                .unwrap()
                .ctv_template_hash
        );

        // Fee change: downstream amounts change.
        let mut req = default_request();
        req.begin_fallback_fee_sat = 5_000;
        let g = compile_two_stage_graph(req).unwrap();
        assert_ne!(base.cooling1.amount_sat, g.cooling1.amount_sat);
        assert_ne!(base.spending_amount_sat, g.spending_amount_sat);

        // Panic fee change: that state's panic amount changes but not the
        // normal-path amounts.
        let mut req = default_request();
        req.protected_panic_fallback_fee_sat = 9_999;
        let g = compile_two_stage_graph(req).unwrap();
        assert_eq!(base.cooling1.amount_sat, g.cooling1.amount_sat);
        let p_panic = g
            .transitions
            .iter()
            .find(|t| t.kind == TransitionKind::PanicProtected)
            .unwrap();
        assert_eq!(p_panic.fallback_fee_sat, 9_999);
    }

    fn get_tx(g: &CompiledTwoStageGraph, k: TransitionKind) -> &GraphTransaction {
        g.transitions.iter().find(|t| t.kind == k).unwrap()
    }

    fn get_leaf<'a>(s: &'a GraphState, r: &'a LeafRole) -> &'a GraphLeaf {
        s.leaves.iter().find(|l| &l.role == r).unwrap()
    }

    /// Every advance fee field mutates exactly its own downstream cone.
    #[test]
    fn each_advance_fee_changes_its_downstream_cone() {
        let base = default_graph();
        let get = get_tx;

        // begin fee -> Cooling1 (and everything downstream) changes; no panic
        // amount that is computed from Cooling1 changes either, and the begin
        // transaction's committed fallback fee changes.
        let mut r = default_request();
        r.begin_fallback_fee_sat = 5_000;
        let g = compile_two_stage_graph(r).unwrap();
        assert_ne!(base.cooling1.amount_sat, g.cooling1.amount_sat);
        assert_ne!(base.cooling2.amount_sat, g.cooling2.amount_sat);
        assert_ne!(base.spending_amount_sat, g.spending_amount_sat);
        assert_eq!(get(&g, TransitionKind::Begin).fallback_fee_sat, 5_000);

        // cooling1 advance fee -> Cooling2 + Spending change; Cooling1 unchanged.
        let mut r = default_request();
        r.cooling1_advance_fallback_fee_sat = 5_000;
        let g = compile_two_stage_graph(r).unwrap();
        assert_eq!(base.cooling1.amount_sat, g.cooling1.amount_sat);
        assert_ne!(base.cooling2.amount_sat, g.cooling2.amount_sat);
        assert_ne!(base.spending_amount_sat, g.spending_amount_sat);
        assert_eq!(
            get(&g, TransitionKind::AdvanceCooling1).fallback_fee_sat,
            5_000
        );

        // cooling2 advance fee -> Spending changes only; both cooling stages and
        // the Cooling2 panic (computed from Cooling2, not from the advance fee)
        // are unchanged.
        let mut r = default_request();
        r.cooling2_advance_fallback_fee_sat = 5_000;
        let g = compile_two_stage_graph(r).unwrap();
        assert_eq!(base.cooling1.amount_sat, g.cooling1.amount_sat);
        assert_eq!(base.cooling2.amount_sat, g.cooling2.amount_sat);
        assert_ne!(base.spending_amount_sat, g.spending_amount_sat);
        assert_eq!(
            get(&g, TransitionKind::AdvanceCooling2).fallback_fee_sat,
            5_000
        );
    }

    /// Each panic fee changes only that state's panic transaction/amount; the
    /// normal path and other states' panics are untouched.
    #[test]
    fn each_panic_fee_changes_only_its_state_panic() {
        let base = default_graph();
        let get = get_tx;
        let amount_of = |tx: &GraphTransaction| tx.outputs[0].value.to_sat();

        for (field, kind) in [
            ("protected_panic", TransitionKind::PanicProtected),
            ("cooling1_panic", TransitionKind::PanicCooling1),
            ("cooling2_panic", TransitionKind::PanicCooling2),
        ] {
            let mut r = default_request();
            match field {
                "protected_panic" => r.protected_panic_fallback_fee_sat = 9_999,
                "cooling1_panic" => r.cooling1_panic_fallback_fee_sat = 9_999,
                "cooling2_panic" => r.cooling2_panic_fallback_fee_sat = 9_999,
                _ => unreachable!(),
            }
            let g = compile_two_stage_graph(r).unwrap();
            // Normal-path amounts are untouched by any panic fee.
            assert_eq!(base.cooling1.amount_sat, g.cooling1.amount_sat);
            assert_eq!(base.cooling2.amount_sat, g.cooling2.amount_sat);
            assert_eq!(base.spending_amount_sat, g.spending_amount_sat);
            // This state's panic changes.
            assert_ne!(
                amount_of(get(&base, kind)),
                amount_of(get(&g, kind)),
                "{field} panic amount must change"
            );
            assert_eq!(get(&g, kind).fallback_fee_sat, 9_999);
            // The other two states' panic *amounts* are untouched (their
            // templates differ only by the committed fee amount, never by this
            // state's panic fee). Note their txids may legitimately move: this
            // state's own tree is committed by earlier templates, so its
            // changed script propagates through the txid chain — the meaningful
            // invariant is that the *amounts* are independent.
            for (other_field, other_kind) in [
                ("protected_panic", TransitionKind::PanicProtected),
                ("cooling1_panic", TransitionKind::PanicCooling1),
                ("cooling2_panic", TransitionKind::PanicCooling2),
            ] {
                if other_field != field {
                    assert_eq!(
                        amount_of(get(&base, other_kind)),
                        amount_of(get(&g, other_kind)),
                        "{other_field} panic amount must be unchanged by {field}"
                    );
                }
            }
        }
    }

    /// The Cooling2 delay changes the Cooling2 advance template (sequence +
    /// hash) and therefore every state output that commits to it.
    #[test]
    fn cooling2_delay_changes_advance2_cone() {
        let base = default_graph();
        let mut r = default_request();
        r.cooling2_delay_blocks = 9;
        let g = compile_two_stage_graph(r).unwrap();
        let base_adv2 = base
            .transitions
            .iter()
            .find(|t| t.kind == TransitionKind::AdvanceCooling2)
            .unwrap();
        let adv2 = g
            .transitions
            .iter()
            .find(|t| t.kind == TransitionKind::AdvanceCooling2)
            .unwrap();
        assert_eq!(adv2.input_sequence, 9);
        assert_ne!(base_adv2.input_sequence, adv2.input_sequence);
        assert_ne!(base_adv2.ctv_template_hash, adv2.ctv_template_hash);
        assert_ne!(base_adv2.txid, adv2.txid);
        // The Cooling2 tree (which commits the advance2 hash) changes, and so
        // do Cooling1/Protected which commit to the Cooling2 output.
        assert_ne!(base.cooling2.output_key, g.cooling2.output_key);
        assert_ne!(base.cooling1.output_key, g.cooling1.output_key);
        assert_ne!(base.protected.output_key, g.protected.output_key);
        // Cooling1's own advance (Cooling1 -> Cooling2) commits to the Cooling2
        // output, so its template also changes.
        assert_ne!(
            base.transitions
                .iter()
                .find(|t| t.kind == TransitionKind::AdvanceCooling1)
                .unwrap()
                .ctv_template_hash,
            g.transitions
                .iter()
                .find(|t| t.kind == TransitionKind::AdvanceCooling1)
                .unwrap()
                .ctv_template_hash
        );
        // Amounts are unaffected (delays do not touch value).
        assert_eq!(base.cooling1.amount_sat, g.cooling1.amount_sat);
        assert_eq!(base.spending_amount_sat, g.spending_amount_sat);
    }

    /// Network changes the addresses (bech32 HRP) but never the consensus
    /// bytes/CTV hashes/txids (network is presentational only in this graph).
    #[test]
    fn network_change_changes_addresses_but_not_consensus() {
        let base = default_graph();
        let mut r = default_request();
        r.network = Network::Signet;
        let g = compile_two_stage_graph(r).expect("signet graph compiles");
        for (bs, gs) in [
            (&base.protected, &g.protected),
            (&base.cooling1, &g.cooling1),
            (&base.cooling2, &g.cooling2),
        ] {
            assert_ne!(
                bs.address,
                gs.address,
                "{} address must change",
                bs.id.as_str()
            );
            assert_eq!(bs.script_pubkey, gs.script_pubkey);
            assert_eq!(bs.output_key, gs.output_key);
            assert_eq!(bs.merkle_root, gs.merkle_root);
        }
        // Consensus artifacts are byte-identical.
        for (bt, gt) in base.transitions.iter().zip(g.transitions.iter()) {
            assert_eq!(bt.unsigned_consensus_hex, gt.unsigned_consensus_hex);
            assert_eq!(bt.txid, gt.txid);
            assert_eq!(bt.ctv_template_hash, gt.ctv_template_hash);
        }
    }

    /// Mutating either component of the funding outpoint (txid or vout) changes
    /// every descendant txid/outpoint but leaves every committed CTV hash
    /// unchanged (prevouts are not committed by BIP-119).
    #[test]
    fn prevout_txid_and_vout_mutation_changes_descendant_txids() {
        let base = default_graph();
        for make_op in [
            |r: &mut TwoStageGraphRequest| r.protected_outpoint.txid = outpoint(0xbb).txid,
            |r: &mut TwoStageGraphRequest| r.protected_outpoint.vout = 1,
        ] {
            let mut r = default_request();
            make_op(&mut r);
            let g = compile_two_stage_graph(r).unwrap();
            for (bt, gt) in base.transitions.iter().zip(g.transitions.iter()) {
                assert_ne!(bt.txid, gt.txid, "{} txid must change", bt.kind.as_str());
                assert_eq!(
                    bt.ctv_template_hash,
                    gt.ctv_template_hash,
                    "{} CTV hash is prevout-independent",
                    bt.kind.as_str()
                );
            }
            // The materialized Cooling1 outpoint differs (it follows the
            // changed funding outpoint through the chain of txids).
            assert_ne!(
                base.future_state_outpoints[&StateId::Cooling1],
                g.future_state_outpoints[&StateId::Cooling1]
            );
        }
    }

    /// Changing the Safety script changes the panic cone (outputs, panic
    /// hashes, panic txids) AND — because every state's cancel leaves commit to
    /// a panic hash that embeds the safety script — every state tree/script and
    /// therefore every template that commits to those state scripts. Amounts
    /// (which only depend on fees) stay fixed.
    #[test]
    fn safety_script_change_affects_panic_cone_and_trees() {
        let base = default_graph();
        let mut r = default_request();
        r.safety_script_pubkey = p2wpkh(0x77);
        let g = compile_two_stage_graph(r).unwrap();
        // Amounts are untouched (safety script carries no value).
        assert_eq!(base.cooling1.amount_sat, g.cooling1.amount_sat);
        assert_eq!(base.cooling2.amount_sat, g.cooling2.amount_sat);
        assert_eq!(base.spending_amount_sat, g.spending_amount_sat);
        // Every panic pays the new Safety script and changes hash + txid.
        for k in [
            TransitionKind::PanicProtected,
            TransitionKind::PanicCooling1,
            TransitionKind::PanicCooling2,
        ] {
            let bt = base.transitions.iter().find(|t| t.kind == k).unwrap();
            let gt = g.transitions.iter().find(|t| t.kind == k).unwrap();
            assert_eq!(gt.outputs[0].script_pubkey, p2wpkh(0x77));
            assert_ne!(bt.outputs[0].script_pubkey, gt.outputs[0].script_pubkey);
            assert_ne!(bt.ctv_template_hash, gt.ctv_template_hash, "{k:?}");
            assert_ne!(bt.txid, gt.txid, "{k:?}");
        }
        // Every cancel leaf commits to a changed panic hash, so every state
        // tree/script changes and every begin/advance template (which commits
        // those state scripts) changes too.
        for (bs, gs) in [
            (&base.protected, &g.protected),
            (&base.cooling1, &g.cooling1),
            (&base.cooling2, &g.cooling2),
        ] {
            assert_ne!(
                bs.output_key,
                gs.output_key,
                "{} output key",
                bs.id.as_str()
            );
            for lf in &gs.leaves {
                if matches!(lf.role, LeafRole::Cancel { .. }) {
                    let blf = bs.leaves.iter().find(|l| l.role == lf.role).unwrap();
                    assert_ne!(blf.ctv_template_hash, lf.ctv_template_hash);
                }
            }
        }
        // begin/advance templates change when they commit a changed state
        // script; advance-cooling2 commits only the fixed Spending script so it
        // is unchanged.
        for (k, expect_change) in [
            (TransitionKind::Begin, true),
            (TransitionKind::AdvanceCooling1, true),
            (TransitionKind::AdvanceCooling2, false),
        ] {
            let bt = base.transitions.iter().find(|t| t.kind == k).unwrap();
            let gt = g.transitions.iter().find(|t| t.kind == k).unwrap();
            if expect_change {
                assert_ne!(bt.ctv_template_hash, gt.ctv_template_hash, "{k:?}");
                assert_ne!(bt.txid, gt.txid, "{k:?}");
            } else {
                assert_eq!(bt.ctv_template_hash, gt.ctv_template_hash, "{k:?}");
            }
        }
    }

    /// Mutating the protected bucket amount changes every amount, every
    /// template, and every materialized value.
    #[test]
    fn protected_amount_change_affects_everything() {
        let base = default_graph();
        let mut r = default_request();
        r.protected_amount_sat = 300_000;
        let g = compile_two_stage_graph(r).unwrap();
        assert_ne!(base.cooling1.amount_sat, g.cooling1.amount_sat);
        assert_ne!(base.cooling2.amount_sat, g.cooling2.amount_sat);
        assert_ne!(base.spending_amount_sat, g.spending_amount_sat);
        for (bt, gt) in base.transitions.iter().zip(g.transitions.iter()) {
            assert_ne!(bt.txid, gt.txid, "{} txid must change", bt.kind.as_str());
        }
    }

    /// Withdrawal key mutation rewrites every begin/advance leaf script and
    /// therefore every state tree, while leaving all committed CTV template
    /// hashes unchanged (keys are not committed by BIP-119).
    #[test]
    fn withdrawal_key_changes_trees_not_hashes() {
        let base = default_graph();
        let mut r = default_request();
        r.withdrawal_key = xonly(9);
        let g = compile_two_stage_graph(r).unwrap();
        // Every state tree changes (withdrawal key is in begin + advance leaves
        // in every relevant state).
        for (bs, gs) in [
            (&base.protected, &g.protected),
            (&base.cooling1, &g.cooling1),
            (&base.cooling2, &g.cooling2),
        ] {
            assert_ne!(
                bs.output_key,
                gs.output_key,
                "{} output key",
                bs.id.as_str()
            );
            assert_ne!(bs.merkle_root, gs.merkle_root);
        }
        // CTV hashes: the panic/cancel hashes are key-independent and unchanged,
        // while the begin/advance hashes change because they commit state
        // scripts that embed the withdrawal key.
        for (bs, gs) in [
            (&base.protected, &g.protected),
            (&base.cooling1, &g.cooling1),
            (&base.cooling2, &g.cooling2),
        ] {
            for blf in &bs.leaves {
                let glf = gs.leaves.iter().find(|l| l.role == blf.role).unwrap();
                match &blf.role {
                    LeafRole::Begin
                    | LeafRole::Advance {
                        stage: StageId::Cooling1,
                    } => assert_ne!(
                        blf.ctv_template_hash,
                        glf.ctv_template_hash,
                        "{} ctv hash must change with withdrawal key",
                        blf.role.as_str()
                    ),
                    // advance-cooling2 commits the fixed Spending script (not a
                    // state output), so it is key-independent.
                    LeafRole::Advance {
                        stage: StageId::Cooling2,
                    }
                    | LeafRole::Cancel { .. } => assert_eq!(
                        blf.ctv_template_hash,
                        glf.ctv_template_hash,
                        "{} ctv hash must be key-independent",
                        blf.role.as_str()
                    ),
                }
            }
        }
        // Begin/advance leaf scripts change; cancel leaf scripts are untouched.
        assert_ne!(
            get_leaf(&base.protected, &LeafRole::Begin).script,
            get_leaf(&g.protected, &LeafRole::Begin).script
        );
        assert_eq!(
            get_leaf(
                &base.protected,
                &LeafRole::Cancel {
                    authority: AuthorityId::Phone
                }
            )
            .script,
            get_leaf(
                &g.protected,
                &LeafRole::Cancel {
                    authority: AuthorityId::Phone
                }
            )
            .script
        );
    }

    /// A phone cancel key mutation rewrites the phone cancel leaf scripts in
    /// every state (and thus every tree), leaving all CTV hashes unchanged.
    #[test]
    fn phone_cancel_key_changes_cancel_leaves_and_trees() {
        let base = default_graph();
        let mut r = default_request();
        r.phone_cancel_key = xonly(8);
        let g = compile_two_stage_graph(r).unwrap();
        for (bs, gs) in [
            (&base.protected, &g.protected),
            (&base.cooling1, &g.cooling1),
            (&base.cooling2, &g.cooling2),
        ] {
            assert_ne!(bs.output_key, gs.output_key);
            let blf = bs
                .leaves
                .iter()
                .find(|l| {
                    matches!(
                        l.role,
                        LeafRole::Cancel {
                            authority: AuthorityId::Phone
                        }
                    )
                })
                .unwrap();
            let glf = gs
                .leaves
                .iter()
                .find(|l| {
                    matches!(
                        l.role,
                        LeafRole::Cancel {
                            authority: AuthorityId::Phone
                        }
                    )
                })
                .unwrap();
            assert_ne!(blf.script, glf.script, "phone cancel script changes");
            assert_eq!(blf.ctv_template_hash, glf.ctv_template_hash);
            // Guardian and begin/advance leaves keep their scripts.
            let ggd = gs
                .leaves
                .iter()
                .find(|l| {
                    matches!(
                        l.role,
                        LeafRole::Cancel {
                            authority: AuthorityId::Guardian
                        }
                    )
                })
                .unwrap();
            let bgd = bs
                .leaves
                .iter()
                .find(|l| {
                    matches!(
                        l.role,
                        LeafRole::Cancel {
                            authority: AuthorityId::Guardian
                        }
                    )
                })
                .unwrap();
            assert_eq!(bgd.script, ggd.script);
        }
    }

    /// A guardian cancel key mutation rewrites the guardian cancel leaf scripts
    /// in every state (and thus every tree), leaving all CTV hashes unchanged.
    #[test]
    fn guardian_cancel_key_changes_cancel_leaves_and_trees() {
        let base = default_graph();
        let mut r = default_request();
        r.guardian_cancel_key = xonly(7);
        let g = compile_two_stage_graph(r).unwrap();
        for (bs, gs) in [
            (&base.protected, &g.protected),
            (&base.cooling1, &g.cooling1),
            (&base.cooling2, &g.cooling2),
        ] {
            assert_ne!(bs.output_key, gs.output_key);
            let blf = bs
                .leaves
                .iter()
                .find(|l| {
                    matches!(
                        l.role,
                        LeafRole::Cancel {
                            authority: AuthorityId::Guardian
                        }
                    )
                })
                .unwrap();
            let glf = gs
                .leaves
                .iter()
                .find(|l| {
                    matches!(
                        l.role,
                        LeafRole::Cancel {
                            authority: AuthorityId::Guardian
                        }
                    )
                })
                .unwrap();
            assert_ne!(blf.script, glf.script);
            assert_eq!(blf.ctv_template_hash, glf.ctv_template_hash);
            let bph = bs
                .leaves
                .iter()
                .find(|l| {
                    matches!(
                        l.role,
                        LeafRole::Cancel {
                            authority: AuthorityId::Phone
                        }
                    )
                })
                .unwrap();
            let gph = gs
                .leaves
                .iter()
                .find(|l| {
                    matches!(
                        l.role,
                        LeafRole::Cancel {
                            authority: AuthorityId::Phone
                        }
                    )
                })
                .unwrap();
            assert_eq!(bph.script, gph.script);
        }
    }

    /// Table-driven dependency coverage: changing ANY of the 17 external graph
    /// request fields must either change the expected downstream txid cone or
    /// produce a typed validation error. Each row asserts exactly which
    /// transition txids must change and which must remain byte-identical.
    #[test]
    fn table_driven_dependency_coverage_for_every_request_field() {
        let base = default_graph();
        let txid = |g: &CompiledTwoStageGraph, k: TransitionKind| {
            g.transitions.iter().find(|t| t.kind == k).unwrap().txid
        };
        const ALL: [TransitionKind; 6] = [
            TransitionKind::Begin,
            TransitionKind::AdvanceCooling1,
            TransitionKind::AdvanceCooling2,
            TransitionKind::PanicProtected,
            TransitionKind::PanicCooling1,
            TransitionKind::PanicCooling2,
        ];
        const PP: [TransitionKind; 1] = [TransitionKind::PanicProtected];
        const EXCEPT_PROTECTED_PANIC: [TransitionKind; 5] = [
            TransitionKind::Begin,
            TransitionKind::AdvanceCooling1,
            TransitionKind::AdvanceCooling2,
            TransitionKind::PanicCooling1,
            TransitionKind::PanicCooling2,
        ];

        const NONE: &[TransitionKind] = &[];
        struct Case {
            name: &'static str,
            mutate: fn(&mut TwoStageGraphRequest),
            changed: &'static [TransitionKind],
            unchanged: &'static [TransitionKind],
            extra: Option<fn(&CompiledTwoStageGraph, &CompiledTwoStageGraph)>,
        }
        let cases: Vec<Case> = vec![
            Case {
                name: "network",
                mutate: |r| r.network = Network::Signet,
                changed: NONE,
                unchanged: &ALL,
                extra: Some(|b, g| {
                    // Consensus bytes are network-independent, but the P2TR
                    // addresses change with the HRP.
                    assert_ne!(b.protected.address, g.protected.address);
                    assert_ne!(b.cooling1.address, g.cooling1.address);
                    assert_ne!(b.cooling2.address, g.cooling2.address);
                }),
            },
            Case {
                name: "outpoint-txid",
                mutate: |r| r.protected_outpoint = outpoint(0xbb),
                changed: &ALL,
                unchanged: NONE,
                extra: None,
            },
            Case {
                name: "outpoint-vout",
                mutate: |r| r.protected_outpoint.vout = 1,
                changed: &ALL,
                unchanged: NONE,
                extra: None,
            },
            Case {
                name: "amount",
                mutate: |r| r.protected_amount_sat = 500_000,
                changed: &ALL,
                unchanged: NONE,
                extra: None,
            },
            Case {
                name: "spending-script",
                mutate: |r| r.spending_script_pubkey = p2wpkh(0x33),
                changed: &EXCEPT_PROTECTED_PANIC,
                unchanged: &PP,
                extra: None,
            },
            Case {
                name: "safety-script",
                mutate: |r| r.safety_script_pubkey = p2wpkh(0x44),
                changed: &ALL,
                unchanged: NONE,
                extra: None,
            },
            Case {
                name: "withdrawal-key",
                mutate: |r| r.withdrawal_key = xonly(9),
                changed: &EXCEPT_PROTECTED_PANIC,
                unchanged: &PP,
                extra: None,
            },
            Case {
                name: "phone-key",
                mutate: |r| r.phone_cancel_key = xonly(8),
                changed: &EXCEPT_PROTECTED_PANIC,
                unchanged: &PP,
                extra: None,
            },
            Case {
                name: "guardian-key",
                mutate: |r| r.guardian_cancel_key = xonly(9),
                changed: &EXCEPT_PROTECTED_PANIC,
                unchanged: &PP,
                extra: None,
            },
            Case {
                name: "cooling1-delay",
                mutate: |r| r.cooling1_delay_blocks = 7,
                changed: &EXCEPT_PROTECTED_PANIC,
                unchanged: &PP,
                extra: None,
            },
            Case {
                name: "cooling2-delay",
                mutate: |r| r.cooling2_delay_blocks = 7,
                changed: &EXCEPT_PROTECTED_PANIC,
                unchanged: &PP,
                extra: None,
            },
            Case {
                name: "begin-fee",
                mutate: |r| r.begin_fallback_fee_sat = 5_000,
                changed: &EXCEPT_PROTECTED_PANIC,
                unchanged: &PP,
                extra: None,
            },
            Case {
                name: "cooling1-advance-fee",
                mutate: |r| r.cooling1_advance_fallback_fee_sat = 5_000,
                changed: &EXCEPT_PROTECTED_PANIC,
                unchanged: &PP,
                extra: None,
            },
            Case {
                name: "cooling2-advance-fee",
                mutate: |r| r.cooling2_advance_fallback_fee_sat = 5_000,
                changed: &EXCEPT_PROTECTED_PANIC,
                unchanged: &PP,
                extra: None,
            },
            Case {
                name: "protected-panic-fee",
                mutate: |r| r.protected_panic_fallback_fee_sat = 9_999,
                changed: &PP,
                unchanged: &[
                    TransitionKind::Begin,
                    TransitionKind::AdvanceCooling1,
                    TransitionKind::AdvanceCooling2,
                    TransitionKind::PanicCooling1,
                    TransitionKind::PanicCooling2,
                ],
                extra: None,
            },
            Case {
                name: "cooling1-panic-fee",
                mutate: |r| r.cooling1_panic_fallback_fee_sat = 9_999,
                changed: &EXCEPT_PROTECTED_PANIC,
                unchanged: &PP,
                extra: None,
            },
            Case {
                name: "cooling2-panic-fee",
                mutate: |r| r.cooling2_panic_fallback_fee_sat = 9_999,
                changed: &EXCEPT_PROTECTED_PANIC,
                unchanged: &PP,
                extra: None,
            },
        ];

        for case in cases {
            let mut req = default_request();
            (case.mutate)(&mut req);
            let g = compile_two_stage_graph(req)
                .unwrap_or_else(|e| panic!("{}: unexpected typed error {e}", case.name));
            for k in case.changed {
                assert_ne!(
                    txid(&base, *k),
                    txid(&g, *k),
                    "{}: {:?} txid must change",
                    case.name,
                    k
                );
            }
            for k in case.unchanged {
                assert_eq!(
                    txid(&base, *k),
                    txid(&g, *k),
                    "{}: {:?} txid must NOT change",
                    case.name,
                    k
                );
            }
            if let Some(f) = case.extra {
                f(&base, &g);
            }
        }
    }

    /// Table-driven typed-error coverage: invalid values for each request field
    /// class must produce the expected typed [`GraphCompileError`].
    #[test]
    fn table_driven_typed_errors_for_request_fields() {
        struct ErrCase {
            name: &'static str,
            mutate: fn(&mut TwoStageGraphRequest),
            check: fn(GraphCompileError) -> bool,
        }
        let cases: Vec<ErrCase> = vec![
            ErrCase {
                name: "network-unsupported",
                mutate: |r| r.network = Network::Bitcoin,
                check: |e| matches!(e, GraphCompileError::UnsupportedNetwork { .. }),
            },
            ErrCase {
                name: "outpoint-null",
                mutate: |r| r.protected_outpoint = OutPoint::null(),
                check: |e| matches!(e, GraphCompileError::ProtectedOutpointNull),
            },
            ErrCase {
                name: "outpoint-null-zero-txid-vout0",
                // All-zero txid with vout = 0 (the `0000…:0` form): a zero
                // txid can never name a real confirmed funding tx regardless of
                // vout, so it must be rejected even though `OutPoint::is_null()`
                // (which additionally requires vout == 0xFFFFFFFF) would not
                // catch it.
                mutate: |r| {
                    r.protected_outpoint = OutPoint {
                        txid: Txid::all_zeros(),
                        vout: 0,
                    }
                },
                check: |e| matches!(e, GraphCompileError::ProtectedOutpointNull),
            },
            ErrCase {
                name: "amount-too-high",
                mutate: |r| r.protected_amount_sat = Amount::MAX_MONEY.to_sat() + 1,
                check: |e| matches!(e, GraphCompileError::AmountExceedsMoneyRange { .. }),
            },
            ErrCase {
                name: "spending-terminal-invalid",
                mutate: |r| {
                    r.spending_script_pubkey = ScriptBuf::from_bytes(vec![0x51, 0x21, 0x00])
                },
                check: |e| {
                    matches!(
                        e,
                        GraphCompileError::TerminalScriptNotAddressable
                            | GraphCompileError::TerminalScriptRoundTripMismatch
                            | GraphCompileError::TerminalScriptUnspendable
                    )
                },
            },
            ErrCase {
                name: "safety-terminal-unspendable",
                mutate: |r| r.safety_script_pubkey = ScriptBuf::from_bytes(vec![0x6a, 0xaa, 0xbb]),
                check: |e| {
                    matches!(
                        e,
                        GraphCompileError::TerminalScriptNotAddressable
                            | GraphCompileError::TerminalScriptUnspendable
                    )
                },
            },
            ErrCase {
                name: "duplicate-keys",
                mutate: |r| r.phone_cancel_key = r.withdrawal_key,
                check: |e| matches!(e, GraphCompileError::DuplicateKeys),
            },
            ErrCase {
                name: "zero-delay-cooling1",
                mutate: |r| r.cooling1_delay_blocks = 0,
                check: |e| matches!(e, GraphCompileError::ZeroRelativeDelay { .. }),
            },
            ErrCase {
                name: "zero-delay-cooling2",
                mutate: |r| r.cooling2_delay_blocks = 0,
                check: |e| matches!(e, GraphCompileError::ZeroRelativeDelay { .. }),
            },
            ErrCase {
                name: "fee-underflow",
                mutate: |r| r.begin_fallback_fee_sat = r.protected_amount_sat,
                check: |e| matches!(e, GraphCompileError::AmountUnderflow { .. }),
            },
            ErrCase {
                name: "panic-dust",
                mutate: |r| {
                    r.protected_panic_fallback_fee_sat =
                        r.protected_amount_sat - STANDARD_P2A_VALUE_SAT - 100
                },
                check: |e| matches!(e, GraphCompileError::DustOutput { .. }),
            },
        ];
        for case in cases {
            let mut req = default_request();
            (case.mutate)(&mut req);
            let err = compile_two_stage_graph(req)
                .expect_err(&format!("{} must return a typed error", case.name));
            assert!(
                (case.check)(err.clone()),
                "{}: unexpected error type {:?}",
                case.name,
                err
            );
        }
    }

    #[test]
    fn each_tx_spends_predecessor_outpoint() {
        let g = default_graph();
        let get = |k| g.transitions.iter().find(|t| t.kind == k).unwrap();
        let begin = get(TransitionKind::Begin);
        let adv1 = get(TransitionKind::AdvanceCooling1);
        let adv2 = get(TransitionKind::AdvanceCooling2);
        // Begin spends the protected funding outpoint.
        assert_eq!(begin.input_outpoint, g.policy.protected_outpoint);
        // Advance1 spends Cooling1 = vout0 of begin.
        assert_eq!(adv1.input_outpoint.txid, begin.txid);
        assert_eq!(adv1.input_outpoint.vout, 0);
        // Advance2 spends Cooling2 = vout0 of advance1.
        assert_eq!(adv2.input_outpoint.txid, adv1.txid);
        assert_eq!(adv2.input_outpoint.vout, 0);
        // Materialized maps agree.
        assert_eq!(
            g.future_state_outpoints[&StateId::Cooling1],
            adv1.input_outpoint
        );
        assert_eq!(
            g.future_state_outpoints[&StateId::Cooling2],
            adv2.input_outpoint
        );
        assert_eq!(g.spending_outpoint.txid, adv2.txid);
        assert_eq!(g.spending_outpoint.vout, 0);
        // Panics spend the correct state outpoint.
        assert_eq!(
            get(TransitionKind::PanicCooling1).input_outpoint,
            adv1.input_outpoint
        );
        assert_eq!(
            get(TransitionKind::PanicCooling2).input_outpoint,
            adv2.input_outpoint
        );
        assert_eq!(
            get(TransitionKind::PanicProtected).input_outpoint,
            g.policy.protected_outpoint
        );
    }

    #[test]
    fn fees_and_outputs_balance() {
        let g = default_graph();
        for tx in &g.transitions {
            let input = tx.input_amount_sat;
            let out_sum: u64 = tx.outputs.iter().map(|o| o.value.to_sat()).sum();
            assert_eq!(input - out_sum, tx.fallback_fee_sat, "{}", tx.kind.as_str());
            // Two outputs: primary + P2A.
            assert_eq!(tx.outputs.len(), 2);
            assert_eq!(tx.outputs[1].value.to_sat(), STANDARD_P2A_VALUE_SAT);
            assert_eq!(
                tx.outputs[1].script_pubkey.as_bytes(),
                &[0x51, 0x02, 0x4e, 0x73]
            );
            // Version 3, locktime 0, one input, empty scriptSig.
            assert_eq!(
                tx.outputs[0].value.to_sat(),
                tx.input_amount_sat - tx.fallback_fee_sat - STANDARD_P2A_VALUE_SAT
            );
        }
    }

    #[test]
    fn sequences_are_correct() {
        let g = default_graph();
        let get = |k| g.transitions.iter().find(|t| t.kind == k).unwrap();
        assert_eq!(
            get(TransitionKind::Begin).input_sequence,
            RBF_NO_LOCKTIME_SEQUENCE
        );
        assert_eq!(
            get(TransitionKind::AdvanceCooling1).input_sequence,
            g.policy.cooling1_delay_blocks as u32
        );
        assert_eq!(
            get(TransitionKind::AdvanceCooling2).input_sequence,
            g.policy.cooling2_delay_blocks as u32
        );
        assert_eq!(
            get(TransitionKind::PanicProtected).input_sequence,
            RBF_NO_LOCKTIME_SEQUENCE
        );
        assert_eq!(
            get(TransitionKind::PanicCooling1).input_sequence,
            RBF_NO_LOCKTIME_SEQUENCE
        );
        assert_eq!(
            get(TransitionKind::PanicCooling2).input_sequence,
            RBF_NO_LOCKTIME_SEQUENCE
        );
    }

    #[test]
    fn addresses_roundtrip_to_script_pubkey() {
        let g = default_graph();
        let hrp = known_hrp(Network::Regtest).unwrap();
        for state in [&g.protected, &g.cooling1, &g.cooling2] {
            let xonly = XOnlyPublicKey::from_slice(&state.output_key).unwrap();
            let output_key = bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(xonly);
            let addr = Address::p2tr_tweaked(output_key, hrp);
            assert_eq!(addr.script_pubkey(), state.script_pubkey);
            assert_eq!(addr.to_string(), state.address);
        }
    }

    #[test]
    fn transition_hashes_recompute_from_final_bytes() {
        let g = default_graph();
        for tx in &g.transitions {
            let bytes = hex_decode(&tx.unsigned_consensus_hex).expect("hex decodes");
            let t: Transaction = consensus::deserialize(&bytes).expect("tx decodes");
            let h = default_check_template_verify_hash(&t, 0).unwrap();
            assert_eq!(h, tx.ctv_template_hash, "{}", tx.kind.as_str());
            // weight/vsize consistency
            let wu = transaction_weight_wu(&t).unwrap();
            assert_eq!(wu, tx.weight_wu);
            assert_eq!(wu.div_ceil(4), tx.vsize);
        }
    }

    #[test]
    fn checked_failures() {
        // Unsupported network.
        let mut r = default_request();
        r.network = Network::Bitcoin;
        assert_eq!(
            compile_two_stage_graph(r).unwrap_err(),
            GraphCompileError::UnsupportedNetwork {
                network: Network::Bitcoin
            }
        );

        // Null protected outpoint (canonical `OutPoint::null()` form).
        let mut r = default_request();
        r.protected_outpoint = OutPoint::null();
        assert_eq!(
            compile_two_stage_graph(r).unwrap_err(),
            GraphCompileError::ProtectedOutpointNull
        );

        // Null protected outpoint, all-zero txid with vout = 0 (`0000…:0`).
        let mut r = default_request();
        r.protected_outpoint = OutPoint {
            txid: Txid::all_zeros(),
            vout: 0,
        };
        assert_eq!(
            compile_two_stage_graph(r).unwrap_err(),
            GraphCompileError::ProtectedOutpointNull
        );

        // A nonzero txid with vout = 0 is an ordinary, legitimate outpoint
        // (e.g. the first output of most funding transactions) and must keep
        // compiling — regression guard against overcorrecting into rejecting
        // all `:0` outpoints.
        let g = compile_two_stage_graph(default_request()).expect(
            "nonzero txid with vout == 0 must compile (default protected outpoint is such an outpoint)",
        );
        assert_eq!(g.policy.protected_outpoint.vout, 0);
        assert_ne!(
            g.policy.protected_outpoint.txid,
            Txid::all_zeros(),
            "default protected txid is nonzero"
        );

        // Protected amount one satoshi above MAX_MONEY.
        let mut r = default_request();
        r.protected_amount_sat = Amount::MAX_MONEY.to_sat() + 1;
        assert_eq!(
            compile_two_stage_graph(r).unwrap_err(),
            GraphCompileError::AmountExceedsMoneyRange {
                state: StateId::Protected,
                amount_sat: Amount::MAX_MONEY.to_sat() + 1
            }
        );

        // Zero delays.
        let mut r = default_request();
        r.cooling1_delay_blocks = 0;
        assert_eq!(
            compile_two_stage_graph(r).unwrap_err(),
            GraphCompileError::ZeroRelativeDelay {
                stage: StageId::Cooling1
            }
        );
        let mut r = default_request();
        r.cooling2_delay_blocks = 0;
        assert_eq!(
            compile_two_stage_graph(r).unwrap_err(),
            GraphCompileError::ZeroRelativeDelay {
                stage: StageId::Cooling2
            }
        );

        // Duplicate keys.
        let mut r = default_request();
        r.phone_cancel_key = r.withdrawal_key;
        assert_eq!(
            compile_two_stage_graph(r).unwrap_err(),
            GraphCompileError::DuplicateKeys
        );
        let mut r = default_request();
        r.guardian_cancel_key = r.phone_cancel_key;
        assert_eq!(
            compile_two_stage_graph(r).unwrap_err(),
            GraphCompileError::DuplicateKeys
        );

        // Non-addressable terminal.
        let mut r = default_request();
        r.spending_script_pubkey = ScriptBuf::from_bytes(vec![0x51, 0x21, 0x00]); // non-standard
        assert_eq!(
            compile_two_stage_graph(r).unwrap_err(),
            GraphCompileError::TerminalScriptNotAddressable
        );

        // Amount underflow (fee + 240 exceeds amount).
        let mut r = default_request();
        r.begin_fallback_fee_sat = r.protected_amount_sat;
        let err = compile_two_stage_graph(r).unwrap_err();
        assert!(matches!(err, GraphCompileError::AmountUnderflow { .. }));

        // Dust primary output (panic path): normal path stays valid but the
        // Protected panic amount drops below dust.
        let mut r = default_request();
        r.protected_panic_fallback_fee_sat = r.protected_amount_sat - STANDARD_P2A_VALUE_SAT - 100;
        let err = compile_two_stage_graph(r).unwrap_err();
        assert!(matches!(err, GraphCompileError::DustOutput { .. }));

        // Dust primary output (spending path): the Cooling2 advance leaves a
        // sub-dust Spending amount.
        let mut r = default_request();
        r.cooling2_advance_fallback_fee_sat = 247_180; // spending = 100 sat
        let err = compile_two_stage_graph(r).unwrap_err();
        assert!(matches!(err, GraphCompileError::DustOutput { .. }));

        // Unspendable (OP_RETURN) terminal.
        let mut r = default_request();
        r.safety_script_pubkey = ScriptBuf::from_bytes(vec![0x6a, 0xaa, 0xbb]);
        assert!(matches!(
            compile_two_stage_graph(r).unwrap_err(),
            GraphCompileError::TerminalScriptNotAddressable
                | GraphCompileError::TerminalScriptUnspendable
        ));
    }

    /// Deterministic LCG for property-style generation without external deps.
    fn lcg(seed: &mut u64) -> u64 {
        *seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (*seed >> 33) & 0xffff_ffff
    }

    #[test]
    fn no_panics_across_many_generated_policies() {
        // Generate 2000 varied policies (valid and invalid) and prove compile
        // either returns Ok or a typed error, never panics.
        let mut seed = 0x1234_5678u64;
        let mut ok_count = 0;
        let mut err_count = 0;
        for _ in 0..2000 {
            let mut r = default_request();
            r.protected_amount_sat = (lcg(&mut seed) % 5_000_000) + 1000;
            // Alternate between small (usually valid) and amount-scale (often
            // invalid) fee budgets so both outcomes are well covered.
            let big_fees = (lcg(&mut seed) & 1) == 0;
            let fee = |seed: &mut u64| {
                if big_fees {
                    lcg(seed) % (r.protected_amount_sat + 1)
                } else {
                    lcg(seed) % 50_000
                }
            };
            r.begin_fallback_fee_sat = fee(&mut seed);
            r.cooling1_advance_fallback_fee_sat = fee(&mut seed);
            r.cooling2_advance_fallback_fee_sat = fee(&mut seed);
            r.protected_panic_fallback_fee_sat = fee(&mut seed);
            r.cooling1_panic_fallback_fee_sat = fee(&mut seed);
            r.cooling2_panic_fallback_fee_sat = fee(&mut seed);
            r.cooling1_delay_blocks = (lcg(&mut seed) % 65535) as u16 + 1;
            r.cooling2_delay_blocks = (lcg(&mut seed) % 65535) as u16 + 1;
            match compile_two_stage_graph(r) {
                Ok(_) => ok_count += 1,
                Err(_) => err_count += 1,
            }
        }
        assert!(
            ok_count > 20,
            "expected many valid policies, got {ok_count}"
        );
        assert!(
            err_count > 20,
            "expected many rejected policies, got {err_count}"
        );
    }

    #[test]
    fn extreme_checked_amounts_do_not_panic() {
        // u64::MAX-ish fees must not panic.
        let mut r = default_request();
        r.begin_fallback_fee_sat = u64::MAX;
        assert!(compile_two_stage_graph(r).is_err());
        let mut r = default_request();
        r.protected_amount_sat = u64::MAX;
        r.begin_fallback_fee_sat = u64::MAX - 1;
        r.cooling1_advance_fallback_fee_sat = u64::MAX - 1;
        r.cooling2_advance_fallback_fee_sat = u64::MAX - 1;
        assert!(compile_two_stage_graph(r).is_err());
    }

    #[test]
    fn max_money_accepted_only_when_all_derived_values_valid() {
        // MAX_MONEY protected bucket with ordinary (small) fees compiles
        // because every derived amount stays within the money range.
        let mut r = default_request();
        r.protected_amount_sat = Amount::MAX_MONEY.to_sat();
        let g = compile_two_stage_graph(r).expect("MAX_MONEY bucket compiles");
        assert_eq!(g.policy.protected_amount_sat, Amount::MAX_MONEY.to_sat());
        assert!(g.spending_amount_sat < Amount::MAX_MONEY.to_sat());
        for tx in &g.transitions {
            // Every output value is bounded by the protected bucket.
            for o in &tx.outputs {
                assert!(o.value.to_sat() <= Amount::MAX_MONEY.to_sat());
            }
            // Every fee total is a checked difference of two in-range amounts.
            assert!(tx.fallback_fee_sat <= Amount::MAX_MONEY.to_sat());
        }

        // MAX_MONEY + 1 is rejected outright.
        let mut r = default_request();
        r.protected_amount_sat = Amount::MAX_MONEY.to_sat() + 1;
        assert_eq!(
            compile_two_stage_graph(r).unwrap_err(),
            GraphCompileError::AmountExceedsMoneyRange {
                state: StateId::Protected,
                amount_sat: Amount::MAX_MONEY.to_sat() + 1
            }
        );
    }

    #[test]
    fn leaves_are_in_canonical_tapleafrole_order_guardian_before_phone() {
        let g = default_graph();
        // Protected: begin first, then guardian, then phone.
        let roles: Vec<&str> = g.protected.leaves.iter().map(|l| l.role.as_str()).collect();
        assert_eq!(roles, vec!["begin", "cancel-guardian", "cancel-phone"]);
        // Cooling stages: advance first, then guardian, then phone.
        for (state, adv) in [
            (&g.cooling1, "advance-cooling1"),
            (&g.cooling2, "advance-cooling2"),
        ] {
            let roles: Vec<&str> = state.leaves.iter().map(|l| l.role.as_str()).collect();
            assert_eq!(roles, vec![adv, "cancel-guardian", "cancel-phone"]);
        }
        // The canonical order must also hold regardless of input key order.
        let mut r = default_request();
        r.guardian_cancel_key = xonly(9);
        r.phone_cancel_key = xonly(8);
        let g = compile_two_stage_graph(r).unwrap();
        let roles: Vec<&str> = g.protected.leaves.iter().map(|l| l.role.as_str()).collect();
        assert_eq!(roles, vec!["begin", "cancel-guardian", "cancel-phone"]);
    }

    #[test]
    fn delayed_boundary_delays_are_bip68_valid() {
        // All u16 values 1..=65535 are valid BIP-68 block delays (no disable or
        // time flag bit reachable in a u16).
        for d in [1u16, 16, 17, 128, 255, 256, 65535] {
            let mut r = default_request();
            r.cooling1_delay_blocks = d;
            r.cooling2_delay_blocks = d;
            let g = compile_two_stage_graph(r).unwrap();
            let adv1 = g
                .transitions
                .iter()
                .find(|t| t.kind == TransitionKind::AdvanceCooling1)
                .unwrap();
            assert_eq!(adv1.input_sequence, d as u32);
            // The BIP-68 block-count field is bits 0-15 with no disable (31) or
            // type (22) bit set for any u16 value.
            assert_eq!(adv1.input_sequence & (1 << 22), 0);
            assert_eq!(adv1.input_sequence & (1 << 31), 0);
        }
    }

    /// Core's canonical dust thresholds (satoshis) for the standard script
    /// types, matching `GetDustThreshold` with `dustRelayFee = 3000 sat/kvB`.
    ///
    /// P2PKH = (8 + 1 + 25 + 148) * 3 = 546
    /// P2SH = (8 + 1 + 23 + 148) * 3 = 540
    /// P2WPKH = (8 + 1 + 22 + 67) * 3 = 294
    /// P2WSH = (8 + 1 + 34 + 67) * 3 = 330
    /// P2TR = (8 + 1 + 34 + 67) * 3 = 330
    #[test]
    fn dust_thresholds_match_core_for_all_standard_types() {
        let cases = [
            ("p2pkh", p2pkh(0x42), 546u64),
            ("p2sh", p2sh(0x42), 540u64),
            ("p2wpkh", p2wpkh(0x42), 294u64),
            ("p2wsh", p2wsh(0x42), 330u64),
            ("p2tr", p2tr(0x42), 330u64),
        ];
        for (name, script, expected) in cases {
            assert_eq!(
                dust_threshold_sat(&script),
                expected,
                "dust threshold for {name}"
            );
        }
    }

    /// Build a request whose final Spending amount lands exactly on `target`
    /// (by setting all three advance fees and the protected bucket), keeping
    /// the cooling-stage state outputs above their own P2TR dust so the only
    /// boundary under test is the Spending terminal script.
    fn req_spending_at(target: u64, spending_script: ScriptBuf) -> TwoStageGraphRequest {
        let fee = 1_000u64;
        let protected = target + 3 * (fee + STANDARD_P2A_VALUE_SAT);
        let mut r = default_request();
        r.spending_script_pubkey = spending_script;
        r.protected_amount_sat = protected;
        r.begin_fallback_fee_sat = fee;
        r.cooling1_advance_fallback_fee_sat = fee;
        r.cooling2_advance_fallback_fee_sat = fee;
        r
    }

    /// Build a request whose Protected panic amount lands exactly on `target`
    /// (by setting the Protected panic fee against a large bucket), keeping the
    /// normal path and the other panic amounts above dust.
    fn req_panic_protected_at(target: u64, safety_script: ScriptBuf) -> TwoStageGraphRequest {
        let protected = 250_000u64;
        let panic_fee = protected - STANDARD_P2A_VALUE_SAT - target;
        let mut r = default_request();
        r.safety_script_pubkey = safety_script;
        r.protected_amount_sat = protected;
        r.protected_panic_fallback_fee_sat = panic_fee;
        r
    }

    /// A Spending terminal at exactly `threshold` compiles and lands on
    /// `threshold`; at `threshold - 1` it is rejected as dust for Cooling2.
    fn assert_spending_dust_boundary(name: &str, script: ScriptBuf, threshold: u64) {
        let g = compile_two_stage_graph(req_spending_at(threshold, script.clone()))
            .unwrap_or_else(|_| panic!("{name}: spending at threshold {threshold} must compile"));
        assert_eq!(g.spending_amount_sat, threshold, "{name}: spending amount");

        let err = compile_two_stage_graph(req_spending_at(threshold - 1, script))
            .expect_err(&format!("{name}: spending at threshold-1 must be rejected"));
        assert!(
            matches!(
                err,
                GraphCompileError::DustOutput {
                    state: StateId::Cooling2,
                    amount_sat: t,
                    ..
                } if t == threshold - 1
            ),
            "{name}: expected Cooling2 dust at {} got {err:?}",
            threshold - 1
        );
    }

    /// A Safety terminal at exactly `threshold` compiles with its Protected
    /// panic amount on `threshold`; at `threshold - 1` it is rejected as dust
    /// for the Protected state.
    fn assert_safety_dust_boundary(name: &str, script: ScriptBuf, threshold: u64) {
        let g = compile_two_stage_graph(req_panic_protected_at(threshold, script.clone()))
            .unwrap_or_else(|_| panic!("{name}: safety at threshold {threshold} must compile"));
        let pp = g
            .transitions
            .iter()
            .find(|t| t.kind == TransitionKind::PanicProtected)
            .unwrap();
        assert_eq!(
            pp.outputs[0].value.to_sat(),
            threshold,
            "{name}: protected panic amount"
        );

        let err = compile_two_stage_graph(req_panic_protected_at(threshold - 1, script))
            .expect_err(&format!("{name}: safety at threshold-1 must be rejected"));
        assert!(
            matches!(
                err,
                GraphCompileError::DustOutput {
                    state: StateId::Protected,
                    amount_sat: t,
                    ..
                } if t == threshold - 1
            ),
            "{name}: expected Protected dust at {} got {err:?}",
            threshold - 1
        );
    }

    #[test]
    fn spending_terminal_dust_boundary_threshold_minus_one_and_threshold() {
        for (name, script, threshold) in [
            ("p2pkh", p2pkh(0x42), 546u64),
            ("p2sh", p2sh(0x42), 540u64),
            ("p2wpkh", p2wpkh(0x42), 294u64),
            ("p2wsh", p2wsh(0x42), 330u64),
            ("p2tr", p2tr(0x42), 330u64),
        ] {
            assert_spending_dust_boundary(name, script, threshold);
        }
    }

    #[test]
    fn safety_terminal_dust_boundary_threshold_minus_one_and_threshold() {
        for (name, script, threshold) in [
            ("p2pkh", p2pkh(0x42), 546u64),
            ("p2sh", p2sh(0x42), 540u64),
            ("p2wpkh", p2wpkh(0x42), 294u64),
            ("p2wsh", p2wsh(0x42), 330u64),
            ("p2tr", p2tr(0x42), 330u64),
        ] {
            assert_safety_dust_boundary(name, script, threshold);
        }
    }
}
