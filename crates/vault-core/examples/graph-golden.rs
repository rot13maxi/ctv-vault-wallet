//! Task 009 — golden two-stage graph fixture emitter (test-only example).
//!
//! Builds one fixed, deterministic Regtest two-stage graph via the public
//! `vault_core::graph::compile_two_stage_graph` API and emits a complete,
//! human-inspectable JSON fixture (request, every state/leaf, every raw
//! unsigned transaction, preimages, hashes, txids/outpoints, amounts/fees,
//! weights/vsizes, scripts, control blocks, and addresses) to stdout.
//!
//! `crates/vault-core/tests/graph_golden.rs` reads this fixture, re-parses the
//! request, recompiles the graph, and independently re-derives every field to
//! prove the checked bytes are correct and drift-free.
//!
//! Since Task 010, the JSON is emitted by the **single canonical
//! graph-presentation encoder** (`vault_core::graph_presentation::graph_to_json`),
//! the same encoder the manifest JSON and the `vault-wasm` binding consume.
//! There is no second hand-written emitter anywhere. The `just` recipe
//! `regenerate-graph-golden` writes it to
//! `crates/vault-core/tests/fixtures/graph/two_stage_golden.json`.
//!
//! Usage:
//! ```text
//! cargo run -q -p vault-core --example graph-golden
//! ```

use bitcoin::hashes::Hash;
use bitcoin::key::XOnlyPublicKey;
use bitcoin::secp256k1::{Keypair, Secp256k1};
use bitcoin::{Network, OutPoint, ScriptBuf, Txid, WPubkeyHash};

use vault_core::graph::{compile_two_stage_graph, TwoStageGraphRequest};
use vault_core::graph_presentation::graph_to_json;

// ---------------------------------------------------------------------------
// Fixed golden request (Regtest-only, deterministic, keyless policy inputs).
// ---------------------------------------------------------------------------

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

fn main() {
    let g = compile_two_stage_graph(golden_request()).expect("golden graph compiles");
    // The single canonical graph-presentation encoder (Task 010).
    println!("{}", graph_to_json(&g));
}
