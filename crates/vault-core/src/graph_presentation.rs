//! The single canonical JSON presentation encoder for the compiled two-stage
//! transaction graph (Task 010 consolidation).
//!
//! Two hand-written encoders for [`CompiledTwoStageGraph`] previously existed
//! and were kept in agreement by hand: `crates/vault-core/examples/graph-golden.rs`
//! (hand-rolled) and `crates/vault-wasm/src/lib.rs` (`serde_json`). Task 010
//! consolidated them into this one hand-written, deterministic encoder that
//! every consumer shares:
//!
//! * `just regenerate-graph-golden` emits `two_stage_golden.json` through
//!   [`graph_to_json`];
//! * the manifest JSON encoder (`crate::manifest::manifest_to_json`) embeds the
//!   advisory `graph` section through [`graph_to_json`];
//! * the `vault-wasm` binding serializes compiled graphs through
//!   [`graph_to_json`].
//!
//! There is deliberately **no second** hand-written emitter anywhere in the
//! workspace: the Task 009 golden fixture, the manifest golden fixture, and the
//! WASM output all flow through this one function.
//!
//! The output is a deterministic, human-readable JSON document with every key
//! emitted in a fixed documented order (stable across runs and across native /
//! WASM targets). It is purely presentational — it is never hashed. The
//! byte-for-byte format is the exact format the Task 009 golden fixture has
//! always used, so regenerating that fixture through this encoder is a no-op.
//!
//! ```text
//! {
//!   "schema": "ctv-vault-two-stage-graph",
//!   "version": 1,
//!   "p2aValueSat": 240,
//!   "request": { ... policy inputs ... },
//!   "states":   [ ... state JSON ... ],
//!   "transitions": [ ... transition JSON ... ],
//!   "spendingScriptPubKey": "...",
//!   "spendingAmountSat": ...,
//!   "safetyScriptPubKey": "...",
//!   "futureStateOutpoints": {...},
//!   "spendingOutpoint": "...",
//!   "safetyOutpoints": {...}
//! }
//! ```

use crate::fees::STANDARD_P2A_VALUE_SAT;
use crate::graph::{CompiledTwoStageGraph, LeafRole, StateId};

/// Lowercase hex of a byte slice (no `0x` prefix).
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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
fn json_hex(bytes: &[u8]) -> String {
    json_quote(&hex(bytes))
}

/// An outpoint rendered as `"<display txid>:<vout>"` (Bitcoin display order).
fn op_string(op: &bitcoin::OutPoint) -> String {
    format!("{}:{}", op.txid, op.vout)
}

/// Present one [`crate::graph::GraphState`] as a JSON object.
///
/// Key order is fixed: `id`, `amountSat`, `scriptPubKey`, `address`,
/// `outputKey`, `merkleRoot`, `leaves`.
fn state_json(state: &crate::graph::GraphState) -> String {
    let mut s = String::new();
    s.push_str("{\n");
    s.push_str(&format!("    \"id\": {},", json_quote(state.id.as_str())));
    s.push_str(&format!("    \"amountSat\": {},", state.amount_sat));
    s.push_str(&format!(
        "    \"scriptPubKey\": {},",
        json_hex(state.script_pubkey.as_bytes())
    ));
    s.push_str(&format!("    \"address\": {},", json_quote(&state.address)));
    s.push_str(&format!(
        "    \"outputKey\": {},",
        json_hex(&state.output_key)
    ));
    s.push_str(&format!(
        "    \"merkleRoot\": {},",
        json_hex(&state.merkle_root)
    ));
    s.push_str("    \"leaves\": [");
    for (i, leaf) in state.leaves.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str("\n      {");
        s.push_str(&format!("\"role\": {}", json_quote(leaf.role.as_str())));
        s.push_str(&format!(
            ", \"authority\": {}",
            match &leaf.role {
                LeafRole::Cancel { authority } => json_quote(authority.as_str()),
                _ => "null".to_string(),
            }
        ));
        s.push_str(&format!(
            ", \"script\": {}",
            json_hex(leaf.script.as_bytes())
        ));
        s.push_str(&format!(
            ", \"tapleafHash\": {}",
            json_hex(&leaf.tapleaf_hash)
        ));
        s.push_str(&format!(
            ", \"controlBlock\": {}",
            json_hex(&leaf.control_block)
        ));
        s.push_str(&format!(
            ", \"ctvTemplateHash\": {}",
            json_hex(&leaf.ctv_template_hash)
        ));
        s.push_str(&format!(
            ", \"ctvPreimage\": {}",
            json_hex(&leaf.ctv_preimage)
        ));
        s.push_str(&format!(
            ", \"witnessWeightWu\": {}",
            leaf.expected_script_path_witness_weight_wu
        ));
        s.push('}');
    }
    s.push_str("\n    ]");
    s.push_str("\n  }");
    s
}

/// Present one [`crate::graph::GraphTransaction`] as a JSON object.
///
/// Key order is fixed: `kind`, `rawHex`, `txid`, `inputOutpoint`,
/// `inputSequence`, `inputAmountSat`, `outputs`, `fallbackFeeSat`, `weightWu`,
/// `vsize`, `ctvTemplateHash`, `ctvPreimage`.
fn tx_json(tx: &crate::graph::GraphTransaction) -> String {
    let mut s = String::new();
    s.push_str("{\n");
    s.push_str(&format!("    \"kind\": {},", json_quote(tx.kind.as_str())));
    s.push_str(&format!(
        "    \"rawHex\": {},",
        json_quote(&tx.unsigned_consensus_hex)
    ));
    s.push_str(&format!(
        "    \"txid\": {},",
        json_quote(&tx.txid.to_string())
    ));
    s.push_str(&format!(
        "    \"inputOutpoint\": {},",
        json_quote(&op_string(&tx.input_outpoint))
    ));
    s.push_str(&format!("    \"inputSequence\": {},", tx.input_sequence));
    s.push_str(&format!("    \"inputAmountSat\": {},", tx.input_amount_sat));
    s.push_str("    \"outputs\": [");
    for (i, out) in tx.outputs.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!(
            "{{\"valueSat\": {}, \"scriptPubKey\": {}}}",
            out.value.to_sat(),
            json_hex(out.script_pubkey.as_bytes())
        ));
    }
    s.push(']');
    s.push_str(&format!(", \"fallbackFeeSat\": {},", tx.fallback_fee_sat));
    s.push_str(&format!(" \"weightWu\": {},", tx.weight_wu));
    s.push_str(&format!(" \"vsize\": {},", tx.vsize));
    s.push_str(&format!(
        " \"ctvTemplateHash\": {},",
        json_hex(&tx.ctv_template_hash)
    ));
    s.push_str(&format!(" \"ctvPreimage\": {}", json_hex(&tx.ctv_preimage)));
    s.push_str("\n  }");
    s
}

/// The materialized outpoint maps keyed by state, emitted in the fixed
/// `protected`/`cooling1`/`cooling2` order.
fn state_outpoints_json(map: &std::collections::BTreeMap<StateId, bitcoin::OutPoint>) -> String {
    format!(
        "{{\"protected\": \"{}\", \"cooling1\": \"{}\", \"cooling2\": \"{}\"}}",
        op_string(&map[&StateId::Protected]),
        op_string(&map[&StateId::Cooling1]),
        op_string(&map[&StateId::Cooling2]),
    )
}

/// Return the stable network string for the graph's network (the graph only
/// compiles Regtest or Signet).
fn network_str(network: bitcoin::Network) -> &'static str {
    match network {
        bitcoin::Network::Regtest => "regtest",
        bitcoin::Network::Signet => "signet",
        _ => "unknown",
    }
}

/// Serialize the complete graph presentation for a compiled two-stage graph.
///
/// This is the single canonical graph-presentation encoder. The returned
/// document has NO trailing newline; callers add framing as needed.
pub fn graph_to_json(g: &CompiledTwoStageGraph) -> String {
    let mut s = String::new();
    s.push_str("{\n");
    s.push_str("  \"schema\": \"ctv-vault-two-stage-graph\",\n");
    s.push_str("  \"version\": 1,\n");
    s.push_str("  \"p2aValueSat\": ");
    s.push_str(&STANDARD_P2A_VALUE_SAT.to_string());
    s.push_str(",\n");

    // Request (the golden test re-parses this to recompile).
    s.push_str("  \"request\": {\n");
    s.push_str(&format!(
        "    \"network\": {},",
        json_quote(network_str(g.policy.network))
    ));
    s.push_str(&format!(
        "    \"protectedOutpoint\": {},",
        json_quote(&op_string(&g.policy.protected_outpoint))
    ));
    s.push_str(&format!(
        "    \"protectedAmountSat\": {},",
        g.policy.protected_amount_sat
    ));
    s.push_str(&format!(
        "    \"spendingScriptPubKey\": {},",
        json_hex(g.policy.spending_script_pubkey.as_bytes())
    ));
    s.push_str(&format!(
        "    \"safetyScriptPubKey\": {},",
        json_hex(g.policy.safety_script_pubkey.as_bytes())
    ));
    s.push_str(&format!(
        "    \"withdrawalKey\": {},",
        json_hex(&g.policy.withdrawal_key)
    ));
    s.push_str(&format!(
        "    \"phoneCancelKey\": {},",
        json_hex(&g.policy.phone_cancel_key)
    ));
    s.push_str(&format!(
        "    \"guardianCancelKey\": {},",
        json_hex(&g.policy.guardian_cancel_key)
    ));
    s.push_str(&format!(
        "    \"cooling1DelayBlocks\": {},",
        g.policy.cooling1_delay_blocks
    ));
    s.push_str(&format!(
        "    \"cooling2DelayBlocks\": {},",
        g.policy.cooling2_delay_blocks
    ));
    s.push_str(&format!(
        "    \"beginFallbackFeeSat\": {},",
        g.policy.begin_fallback_fee_sat
    ));
    s.push_str(&format!(
        "    \"cooling1AdvanceFallbackFeeSat\": {},",
        g.policy.cooling1_advance_fallback_fee_sat
    ));
    s.push_str(&format!(
        "    \"cooling2AdvanceFallbackFeeSat\": {},",
        g.policy.cooling2_advance_fallback_fee_sat
    ));
    s.push_str(&format!(
        "    \"protectedPanicFallbackFeeSat\": {},",
        g.policy.protected_panic_fallback_fee_sat
    ));
    s.push_str(&format!(
        "    \"cooling1PanicFallbackFeeSat\": {},",
        g.policy.cooling1_panic_fallback_fee_sat
    ));
    s.push_str(&format!(
        "    \"cooling2PanicFallbackFeeSat\": {}\n",
        g.policy.cooling2_panic_fallback_fee_sat
    ));
    s.push_str("  },\n");

    s.push_str("  \"states\": [\n");
    s.push_str(&format!("    {},\n", state_json(&g.protected)));
    s.push_str(&format!("    {},\n", state_json(&g.cooling1)));
    s.push_str(&format!("    {}\n", state_json(&g.cooling2)));
    s.push_str("  ],\n");

    s.push_str("  \"transitions\": [\n");
    for (i, tx) in g.transitions.iter().enumerate() {
        if i > 0 {
            s.push_str(",\n");
        }
        s.push_str(&tx_json(tx));
    }
    s.push_str("\n  ],\n");

    s.push_str(&format!(
        "  \"spendingScriptPubKey\": {},",
        json_hex(g.spending_script_pubkey.as_bytes())
    ));
    s.push_str(&format!(
        "  \"spendingAmountSat\": {},",
        g.spending_amount_sat
    ));
    s.push_str(&format!(
        "  \"safetyScriptPubKey\": {},",
        json_hex(g.safety_script_pubkey.as_bytes())
    ));
    s.push_str(&format!(
        "  \"futureStateOutpoints\": {},",
        state_outpoints_json(&g.future_state_outpoints)
    ));
    s.push_str(&format!(
        "  \"spendingOutpoint\": {},",
        json_quote(&op_string(&g.spending_outpoint))
    ));
    s.push_str(&format!(
        "  \"safetyOutpoints\": {}\n",
        state_outpoints_json(&g.safety_outpoints)
    ));
    s.push('}');
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::{compile_two_stage_graph, TwoStageGraphRequest};
    use bitcoin::hashes::Hash;
    use bitcoin::key::XOnlyPublicKey;
    use bitcoin::secp256k1::{Keypair, Secp256k1};
    use bitcoin::{Network, OutPoint, ScriptBuf, Txid, WPubkeyHash};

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

    fn default_request() -> TwoStageGraphRequest {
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

    #[test]
    fn encoder_is_deterministic() {
        let g = compile_two_stage_graph(default_request()).expect("compiles");
        let a = graph_to_json(&g);
        let b = graph_to_json(&g);
        assert_eq!(a, b);
        assert!(a.ends_with('}'));
        assert!(!a.ends_with('\n'));
    }

    #[test]
    fn encoder_produces_expected_key_order() {
        let g = compile_two_stage_graph(default_request()).expect("compiles");
        let s = graph_to_json(&g);
        // The fixed document order begins with schema/version/p2a then request.
        assert!(s.starts_with("{\n  \"schema\": \"ctv-vault-two-stage-graph\",\n"));
        assert!(s.contains("\"version\": 1,"));
        assert!(s.contains("\"p2aValueSat\": 240,"));
        // States array holds exactly three states with the expected ids.
        for id in ["protected", "cooling1", "cooling2"] {
            assert!(s.contains(&format!("\"id\": \"{id}\"")));
        }
        // Six transition kinds present.
        for kind in [
            "begin",
            "advance-cooling1",
            "advance-cooling2",
            "panic-protected",
            "panic-cooling1",
            "panic-cooling2",
        ] {
            assert!(s.contains(&format!("\"kind\": \"{kind}\"")));
        }
    }
}
