//! `vault-core`: the dependency-free, consensus-sensitive core shared by the
//! native services, the guardian, and (through `vault-wasm`) the browser.
//!
//! This bootstrap task only needs a real identity/version/capabilities surface
//! so the Rust-to-WASM-to-browser boundary is provably real. Actual wallet, CTV,
//! key, and graph logic is added by later tasks; the module stays dependency-free
//! so it can compile to `wasm32-unknown-unknown` unchanged.

/// Re-export the `bitcoin` crate so thin adapters (like `vault-wasm`) that
/// depend on `vault-core` can name bitcoin types without adding a second
/// direct dependency (dependency-direction policy: vault-wasm may depend only
/// on `vault-core`, `wasm-bindgen`, and `serde_json`).
pub use bitcoin;

/// Pure P2A (BIP-433), exact fee/weight arithmetic, and deterministic
/// package planning (Task 006). Exposed unconditionally for every build
/// target: per Task 007 every full vault-core module — including fee and
/// package logic — must remain present in the `vault-wasm` build, and
/// DESIGN.md §7.1 mandates one shared core for native and WASM.
pub mod fees;
/// Deterministic version-3 CPFP child planner and parent/child topology
/// validation built on [`fees`].
pub mod package;

/// Stable machine name for this crate.
pub const CORE_NAME: &str = "vault-core";

/// Version taken from `Cargo.toml` at compile time.
pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Return the core crate version string.
pub fn core_version() -> &'static str {
    CORE_VERSION
}

/// BIP-119 `OP_CHECKTEMPLATEVERIFY` template hashing (Task 004).
pub mod bip119;

/// Return the set of capabilities this core build exposes.
///
/// This is intentionally small and honest for the bootstrap: it advertises the
/// version/wasm bridge only. Real capabilities are added by later feature tasks
/// as they are implemented, never ahead of implementation.
pub fn capabilities() -> Vec<&'static str> {
    vec![
        "core-version",
        "wasm-bridge",
        "workspace-bootstrap",
        "bip119-ctv-hash",
        "deterministic-ctv-scripts",
        "deterministic-taproot",
        "two-stage-transaction-graph",
        "vault-manifest",
        "vault-observation",
    ]
}

/// Deterministic BIP-119 CTV leaf script templates (Task 005, DESIGN.md §11).
pub mod scripts;

/// Deterministic Taproot tree/control-block construction (Task 005, §8.4/§11.5).
pub mod taproot;

/// Deterministic two-stage transaction-graph compiler (Task 009, §12).
pub mod graph;

/// The single canonical JSON presentation encoder for a compiled two-stage
/// graph (Task 010 consolidation). Every graph/JSON consumer — the golden
/// fixture generator, the manifest JSON encoder, and the `vault-wasm` binding —
/// serializes through [`crate::graph_presentation::graph_to_json`]; there is no
/// second hand-written emitter anywhere.
pub mod graph_presentation;

/// Durable, portable manifest identity, canonical binary encoding, JSON
/// interchange, and import verification for one vault bucket (Task 010, §15).
pub mod manifest;

/// Pure chain-event reducer and observation model (Task 012, §16). The
/// mutable chain-state half: maintains a [`observation::VaultObservation`]
/// keyed on the compiled graph's outpoints/txids and derives the single
/// [`observation::VaultViewState`] the product shows. Closes DESIGN.md §15.4
/// step 7 (chain rescan). Deliberately folds DESIGN.md §17.1's `observation.rs`
/// and `reducer.rs` into one module (see the module docs).
pub mod observation;

/// Seed derivation, BIP-39 mnemonic encoding, BIP-32 key derivation, and
/// manifest seed-matching (Task 011, DESIGN.md §8.1, §15.4 step 6). This is
/// the first `vault-core` surface that touches private key material; see its
/// module docs for the frozen secret-hygiene rules.
pub mod keys;

/// BIP-341 Taproot signing (script-path over the Task 009 leaves and key-path
/// over wallet-derived P2TR fee sources) and witness finalization (Task 011).
pub mod signing;

/// Ingress bucketization and the deposit sweep (Task 019): the deterministic
/// bucket-count/amount planner and the full ingress-UTXO → unsigned sweep +
/// per-bucket compiled-graph builder. See the module docs for the frozen
/// two-phase compile, the minimum-viable-bucket oracle, the sweep-fee
/// estimator, and the sweep transaction shape.
pub mod bucket;

/// Ordinary multi-input send planning and key-path signing (Task 025): the
/// deterministic largest-first coin-selection planner and the generalized
/// N-mixed-role-input key-path signer behind the Spending vertical's Send
/// flow. See the module docs for the frozen send shape, selection, and
/// dust-change convention.
pub mod spend;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_not_empty() {
        assert!(!core_version().is_empty());
    }

    #[test]
    fn capabilities_are_non_empty_and_stable() {
        let caps = capabilities();
        assert!(!caps.is_empty());
        assert!(caps.contains(&"core-version"));
    }
}
