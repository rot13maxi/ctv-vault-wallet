//! The guardian's fee reserve: a separate, operator-funded, fee-only Bitcoin
//! balance that gives the guardian its own CPFP-capable cancellation (Task 022,
//! DESIGN.md §13.3).
//!
//! # Custody boundary (frozen, Task 022)
//!
//! Every prior guardian task (014, 021) kept the guardian fund-free: a guardian
//! is trusted for availability and timely cancellation, not custody. This task
//! deliberately, narrowly breaks that property in one bounded way — a small,
//! operator-funded fee-only reserve, never protected value, never large —
//! because DESIGN.md §13.3 requires it ("neither the phone nor guardian has
//! enough confirmed fee liquidity" is a joint requirement) and Task 017 named
//! the resulting gap ("the guardian genuinely cannot CPFP an unconfirmed
//! withdrawal").
//!
//! The custody risk is bounded in four parts (frozen):
//! 1. **A new, separate, single-purpose key** (`GUARDIAN_FEE_KEY_FILE`),
//!    never the cancel-authority key, never derived from or related to it.
//!    [`FeeReserve`]'s signer (the `identity.rs` `FeeReserveIdentity`) is a
//!    distinct type from `GuardianIdentity` with no accessor that returns the
//!    raw cancel signer type; its only signing bridge is
//!    `FeeReserveIdentity::as_taproot_signer`, used solely for
//!    `vault_core::signing::sign_p2a_child`. Even through that `&dyn
//!    TaprootSigner` bridge, `vault_core::signing::sign_transition` (the only
//!    way to sign a cancel leaf) enforces `LeafKeyMismatch` — the cancel
//!    leaf's key is the guardian's x-only key, which `build_guardian` proves
//!    distinct from the fee-reserve key at startup by re-reading both key
//!    files. Compromise of the fee-reserve key can waste the reserve's own
//!    small fee UTXOs but cannot move protected value, sign a fraudulent
//!    cancel, or redirect a withdrawal (the panic's destination is fixed by
//!    CTV and the cancel-authority key alone).
//! 2. **P2A children are keyless spends of the anchor**, but the fee-reserve
//!    input(s) funding them need a key-path signature — exactly the existing
//!    `sign_p2a_child` convention applied to the fee-reserve key.
//! 3. **No amount cap is enforced in code**; instead the guardian's
//!    `/healthz` and `GET /v1/provider` surface the confirmed balance and the
//!    `GUARDIAN_FEE_RESERVE_WARN_SAT` low-balance signal.
//! 4. **The fee-reserve key file follows the identical strict-grammar,
//!    fail-closed, best-effort-scrub loading discipline** as
//!    `GUARDIAN_KEY_FILE` (Task 014), via `identity::key_file_secret_bytes`.
//!
//! # Tracking model
//!
//! Confirmed fee-reserve UTXOs are discovered through a standing gateway watch
//! on the reserve's BIP-86 P2TR script (registered at startup, reusing
//! `gateway_client.rs`'s watch machinery) plus a bounded vout probe on each
//! confirmed transaction. Each discovered UTXO is persisted as a
//! `fee_reserve_funded` state-log record (Task 021's append-only machinery) so
//! the confirmed set survives a restart. A UTXO consumed by a successfully
//! submitted CPFP child is marked spent via a `fee_reserve_spent` state-log
//! record — the record the task freezes — so a concurrent or retried
//! cancellation cannot double-spend the same reserve input. Candidates are
//! re-verified live through `GET /v1/outpoints` immediately before every plan
//! (the phone's own frozen freshness rule).

use crate::gateway_client::GatewayClient;
use crate::identity::KeyFileError;
use api_types::{Network, OutpointState};
use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use vault_core::bitcoin::script::ScriptBuf;
use vault_core::bitcoin::{OutPoint, Txid};
use vault_core::package::ConfirmedP2trFeeSource;

/// The bounded vout probe bound for fee-reserve discovery (mirrors the phone's
/// frozen `FUNDING_VOUT_PROBE_MAX = 7`): vouts `0..=FEE_RESERVE_PROBE_MAX` are
/// probed, stopping after two consecutive unknown/not-found responses.
pub const FEE_RESERVE_PROBE_MAX: u32 = 7;

/// The minimum economical value of the guardian child's change output (mirrors
/// the phone's frozen `minimumChangeSat`).
pub const MINIMUM_CHANGE_SAT: u64 = 1_000;

/// The maximum target feerate the guardian will pay for a CPFP child
/// (sat/vB), mirroring the phone's frozen `MAX_FEE_RATE_SAT_PER_VB` cap.
pub const MAX_CPFP_SAT_PER_VBYTE: u64 = 500;

// ---------------------------------------------------------------------------
// The tracked UTXO state.
// ---------------------------------------------------------------------------

/// The status of a tracked fee-reserve UTXO.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReserveUtxoStatus {
    /// Confirmed and unspent — available to fund a CPFP child.
    Unspent,
    /// Selected by an in-flight CPFP attempt (reserved but not yet durably
    /// consumed; released back to `Unspent` if the package is refused or
    /// rejected).
    InFlight,
    /// Consumed by a submitted CPFP child (or observed as spent live). A
    /// consumed UTXO is never selected again.
    Spent,
}

/// One confirmed fee-reserve UTXO.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReserveUtxo {
    pub txid: String,
    pub vout: u32,
    pub value_sat: u64,
    pub script_pubkey_hex: String,
    pub confirmation_height: u64,
    pub status: ReserveUtxoStatus,
    pub spent_by_txid: Option<String>,
}

impl ReserveUtxo {
    /// The `txid:vout` outpoint string (the map key and state-log key).
    pub fn outpoint(&self) -> String {
        format!("{}:{}", self.txid, self.vout)
    }

    /// Convert to the core's `ConfirmedP2trFeeSource` when available.
    pub fn as_fee_source(&self) -> Option<ConfirmedP2trFeeSource> {
        if self.status != ReserveUtxoStatus::Unspent {
            return None;
        }
        let txid = Txid::from_str(&self.txid).ok()?;
        let script = ScriptBuf::from_hex(&self.script_pubkey_hex).ok()?;
        Some(ConfirmedP2trFeeSource {
            outpoint: OutPoint {
                txid,
                vout: self.vout,
            },
            value_sat: self.value_sat,
            script_pubkey: script,
            confirmations: 1,
        })
    }
}

/// The mutable fee-reserve tracking state (guarded by the `AppState` mutex).
#[derive(Default)]
pub struct FeeReserveState {
    /// `txid:vout` -> UTXO, in outpoint order (deterministic selection order).
    pub utxos: BTreeMap<String, ReserveUtxo>,
    /// The gateway watch id for the reserve script (`None` until registered).
    pub watch_id: Option<String>,
}

impl FeeReserveState {
    /// The confirmed (unspent, not in-flight) balance in satoshis.
    pub fn confirmed_balance_sat(&self) -> u64 {
        self.utxos
            .values()
            .filter(|u| u.status == ReserveUtxoStatus::Unspent)
            .map(|u| u.value_sat)
            .sum()
    }

    /// The frozen low-balance signal: true only when the confirmed balance is
    /// strictly below the configured warning threshold.
    pub fn low_balance(&self, warn_sat: u64) -> bool {
        self.confirmed_balance_sat() < warn_sat
    }

    /// A deterministic snapshot of the currently-unspent UTXOs in outpoint
    /// order (the CPFP candidate list before live re-verification).
    pub fn unspent_snapshot(&self) -> Vec<ReserveUtxo> {
        self.utxos
            .values()
            .filter(|u| u.status == ReserveUtxoStatus::Unspent)
            .cloned()
            .collect()
    }

    /// Apply a replayed `fee_reserve_funded` record (a UTXO that was confirmed
    /// and persisted before a restart). A replayed UTXO starts `Unspent`
    /// unless a `fee_reserve_spent` record for the same outpoint was already
    /// applied (file order; the spent marker always wins for an outpoint).
    pub fn replay_funded(&mut self, utxo: ReserveUtxo) {
        let spent_by = self
            .utxos
            .get(&utxo.outpoint())
            .and_then(|u| u.spent_by_txid.clone());
        let status = if spent_by.is_some() {
            ReserveUtxoStatus::Spent
        } else {
            ReserveUtxoStatus::Unspent
        };
        self.utxos.insert(
            utxo.outpoint(),
            ReserveUtxo {
                status,
                spent_by_txid: spent_by,
                ..utxo
            },
        );
    }

    /// Apply a replayed `fee_reserve_spent` record (a UTXO consumed by a CPFP
    /// child before a restart). The spent marker wins over any funded record,
    /// regardless of file order, so a restarted guardian never re-selects a
    /// consumed reserve input.
    pub fn replay_spent(&mut self, txid: &str, vout: u32, spent_by_txid: &str) {
        let outpoint = format!("{txid}:{vout}");
        match self.utxos.get_mut(&outpoint) {
            Some(u) => {
                u.status = ReserveUtxoStatus::Spent;
                u.spent_by_txid = Some(spent_by_txid.to_string());
            }
            None => {
                self.utxos.insert(
                    outpoint,
                    ReserveUtxo {
                        txid: txid.to_string(),
                        vout,
                        value_sat: 0,
                        script_pubkey_hex: String::new(),
                        confirmation_height: 0,
                        status: ReserveUtxoStatus::Spent,
                        spent_by_txid: Some(spent_by_txid.to_string()),
                    },
                );
            }
        }
    }
}

/// The full fee-reserve context handed to handlers and the monitor: the
/// immutable signer plus the mutable tracking state.
pub struct FeeReserve {
    /// The separate fee-reserve identity (the signer + its public address
    /// facts), loaded from `GUARDIAN_FEE_KEY_FILE` in `identity.rs`.
    pub signer: Arc<crate::identity::FeeReserveIdentity>,
    /// The mutable UTXO/watch tracking.
    pub state: Arc<Mutex<FeeReserveState>>,
}
/// The fee-reserve half of the replayed state (Task 022): confirmed UTXO
/// facts plus the consumed-outpoint markers, both keyed by `txid:vout`,
/// reconstructed by state-log replay and merged into the loaded `FeeReserve`.
#[derive(Default)]
pub struct FeeReserveReplay {
    /// `txid:vout` -> `(txid, vout, value_sat, script_pubkey_hex, confirmation_height)`.
    pub funded: BTreeMap<String, (String, u32, u64, String, u64)>,
    /// `txid:vout` -> `spent_by_txid`.
    pub spent: BTreeMap<String, String>,
}

impl FeeReserve {
    /// Construct from a key file path (fatal configuration error on failure).
    pub fn load(path: &std::path::Path, network: Network) -> Result<FeeReserve, KeyFileError> {
        let signer = Arc::new(crate::identity::FeeReserveIdentity::load_from_file(
            path, network,
        )?);
        Ok(FeeReserve {
            signer,
            state: Arc::new(Mutex::new(FeeReserveState::default())),
        })
    }

    /// The confirmed (unspent) balance in satoshis.
    pub fn confirmed_balance_sat(&self) -> u64 {
        self.state.lock().unwrap().confirmed_balance_sat()
    }

    /// The frozen low-balance signal (strictly below the threshold).
    pub fn low_balance(&self, warn_sat: u64) -> bool {
        self.state.lock().unwrap().low_balance(warn_sat)
    }

    /// Atomically reserve the selected outpoints (mark them `InFlight`) so a
    /// concurrent or retried cancellation cannot double-spend the same reserve
    /// input. Returns `false` (and reserves nothing) if any selected outpoint
    /// is no longer `Unspent`.
    pub fn reserve_sources(&self, selected: &[String]) -> bool {
        let mut st = self.state.lock().unwrap();
        for op in selected {
            match st.utxos.get(op) {
                Some(u) if u.status == ReserveUtxoStatus::Unspent => {}
                _ => return false,
            }
        }
        for op in selected {
            if let Some(u) = st.utxos.get_mut(op) {
                u.status = ReserveUtxoStatus::InFlight;
            }
        }
        true
    }

    /// Release a failed reservation back to `Unspent` (a package that was
    /// refused or rejected consumed nothing, so the reserve is not debited).
    pub fn release_sources(&self, selected: &[String]) {
        let mut st = self.state.lock().unwrap();
        for op in selected {
            if let Some(u) = st.utxos.get_mut(op) {
                if u.status == ReserveUtxoStatus::InFlight {
                    u.status = ReserveUtxoStatus::Unspent;
                }
            }
        }
    }

    /// Finalize the consumed outpoints as `Spent` (called by the cancel
    /// handler after it has durably written the `fee_reserve_spent` state-log
    /// records, before the response).
    pub fn mark_sources_spent(&self, selected: &[String], spent_by_txid: &str) {
        let mut st = self.state.lock().unwrap();
        for op in selected {
            if let Some(u) = st.utxos.get_mut(op) {
                u.status = ReserveUtxoStatus::Spent;
                u.spent_by_txid = Some(spent_by_txid.to_string());
            }
        }
    }
}

/// A helper used by the monitor's discovery: probe one confirmed transaction's
/// vouts for outputs paying the reserve script. Returns every matching unspent
/// output (bounded by `FEE_RESERVE_PROBE_MAX`, stopping after two consecutive
/// unknown/not-found responses), mirroring the phone's `handleTransactionConfirmed`.
pub async fn probe_reserve_outputs(
    gateway: &GatewayClient,
    reserve_script_hex: &str,
    txid: &str,
) -> Vec<ReserveUtxo> {
    let mut out = Vec::new();
    let mut consecutive_unknown = 0u32;
    for vout in 0..=FEE_RESERVE_PROBE_MAX {
        let resp = match gateway.outpoint(txid, vout).await {
            Ok(r) => r,
            Err(_) => break, // a transport failure stops the probe (retried next event)
        };
        match resp.state {
            OutpointState::Unknown => {
                consecutive_unknown += 1;
                if consecutive_unknown >= 2 {
                    break;
                }
                continue;
            }
            OutpointState::Spent => {
                consecutive_unknown = 0;
                continue;
            }
            OutpointState::Unspent => {
                consecutive_unknown = 0;
            }
        }
        let Some(spk) = resp.script_pubkey_hex.as_deref() else {
            continue;
        };
        if spk != reserve_script_hex {
            continue;
        }
        let Some(value_sat) = resp.value_sat else {
            continue;
        };
        if value_sat < 1 {
            continue;
        }
        out.push(ReserveUtxo {
            txid: txid.to_string(),
            vout,
            value_sat,
            script_pubkey_hex: spk.to_string(),
            confirmation_height: resp.confirmation_height.unwrap_or(0),
            status: ReserveUtxoStatus::Unspent,
            spent_by_txid: None,
        });
    }
    out
}
