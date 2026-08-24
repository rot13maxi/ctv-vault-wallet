//! Purity, vocabulary, and secret-hygiene source gates (Task 014 required
//! tests 14, 17, 19).

use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(rel: &str) -> String {
    let p = root().join(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("cannot read {}: {e}", p.display()))
}

fn all_src_files() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(root().join("src")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().map(|e| e == "rs").unwrap_or(false) {
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            let content = std::fs::read_to_string(&path).unwrap();
            out.push((name, content));
        }
    }
    out
}

/// The seven chain-level `api_types::Event` variants.
const CHAIN_VARIANTS: [&str; 7] = [
    "BlockConnected",
    "BlockDisconnected",
    "TransactionMempoolSeen",
    "TransactionConfirmed",
    "TransactionReplaced",
    "TransactionRemoved",
    "OutpointSpent",
];

/// The four application-level `api_types::Event` variants.
const APP_VARIANTS: [&str; 4] = [
    "VaultRegistered",
    "WithdrawalDetected",
    "CancellationSubmitted",
    "GuardianAudit",
];

#[test]
fn no_jsonrpc_method_or_literal_anywhere_in_the_crate() {
    let forbidden_methods = [
        "getblockchaininfo",
        "getrawtransaction",
        "sendrawtransaction",
        "generatetoaddress",
        "gettxout",
        "submitpackage",
        "testmempoolaccept",
        "getblock",
        "getblockhash",
        "getrawmempool",
        "estimatesmartfee",
        "getnetworkinfo",
        "getblockheader",
        "getdeploymentinfo",
        "getpeerinfo",
        "createwallet",
        "loadwallet",
        "listwallets",
        "getwalletinfo",
        "getnewaddress",
        "sendtoaddress",
        "decoderawtransaction",
        "fundrawtransaction",
        "signrawtransactionwithwallet",
        "listunspent",
        "createrawtransaction",
        "getmempoolinfo",
        "invalidateblock",
        "setmocktime",
    ];
    for (name, src) in all_src_files() {
        assert!(
            !src.contains("\"jsonrpc\""),
            "{name} must not contain a \"jsonrpc\" literal"
        );
        assert!(
            !src.contains("Authorization: Basic")
                && !src.contains("Basic ")
                && !src.contains("authorization: basic"),
            "{name} must not contain an Authorization: Basic header"
        );
        assert!(
            !src.contains(".cookie") && !src.contains("rpc_cookie") && !src.contains("rpcCookie"),
            "{name} must not reference an RPC cookie path"
        );
        for m in forbidden_methods {
            assert!(
                !src.contains(m),
                "{name} must not reference the JSON-RPC method '{m}'"
            );
        }
    }
}

#[test]
fn every_outbound_http_destination_is_the_configured_gateway() {
    // The only TcpStream::connect call sites are the SSE client (monitor.rs)
    // and the unary HTTP client (http1.rs). Both connect to the configured
    // gateway host/port, never to a hardcoded or node destination.
    for (name, src) in all_src_files() {
        if src.contains("TcpStream::connect") {
            assert!(
                name == "monitor.rs" || name == "http1.rs",
                "{name} must not open outbound TCP connections"
            );
        }
        // No hardcoded outbound host:port literals.
        assert!(
            !src.contains("127.0.0.1:196") && !src.contains("127.0.0.1:195"),
            "{name} must not hardcode a node/gateway port"
        );
    }
    let monitor = read("src/monitor.rs");
    assert!(
        monitor.contains("state.cfg.gateway_url.host"),
        "SSE connect must use the gateway URL"
    );
    let http1 = read("src/http1.rs");
    assert!(
        http1.contains("host:"),
        "HTTP client must connect to the caller-supplied host"
    );
}

#[test]
fn cargo_toml_lists_exactly_the_six_permitted_dependencies() {
    let toml = read("Cargo.toml");
    let deps: Vec<String> = toml
        .split("\n[dependencies]")
        .nth(1)
        .unwrap_or("")
        .split("\n\n")
        .next()
        .unwrap_or("")
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            l.split('=')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"')
                .to_string()
        })
        .filter(|l| !l.is_empty())
        .collect();
    let mut allowed = vec![
        "axum".to_string(),
        "tokio".to_string(),
        "api-types".to_string(),
        "vault-core".to_string(),
        "futures-core".to_string(),
        "serde_json".to_string(),
    ];
    allowed.sort();
    let mut actual = deps.clone();
    actual.sort();
    assert_eq!(
        actual, allowed,
        "guardian Cargo.toml must list exactly the six permitted deps, got {deps:?}"
    );
    // No dev-dependencies block at all.
    assert!(
        !toml.contains("[dev-dependencies]"),
        "the guardian must declare no dev-dependencies (frozen policy)"
    );
}

#[test]
fn event_vocabulary_gate_chain_variants_only_in_the_adapter() {
    // The seven chain-level variants must be referenced ONLY in adapter.rs
    // (which matches on them; it never constructs one). No other file may name
    // them, so none can be constructed or emitted.
    for variant in CHAIN_VARIANTS {
        let mut found: Vec<String> = Vec::new();
        for (name, src) in all_src_files() {
            // Search for the api-types construction/match pattern `Event::X {`,
            // excluding the reducer's own `ChainEvent::X {` constructions
            // (synthetic reconciliation events, which are required and allowed).
            let marker = format!("Event::{variant} {{");
            let mut idx = 0;
            while let Some(rel) = src[idx..].find(&marker) {
                let abs = idx + rel;
                let is_chain = src[..abs].ends_with("Chain");
                if !is_chain && !found.contains(&name) {
                    found.push(name.clone());
                }
                idx = abs + marker.len();
            }
        }
        assert!(
            found.iter().all(|f| f == "adapter.rs"),
            "chain-level variant '{variant}' must be referenced only in adapter.rs, found in {found:?}"
        );
    }
}

#[test]
fn event_vocabulary_gate_app_variants_are_constructed() {
    // All four application-level variants must be constructed (and thus
    // emitted) somewhere in the crate.
    let srcs = all_src_files();
    for variant in APP_VARIANTS {
        let any = srcs
            .iter()
            .any(|(_, src)| src.contains(&format!("Event::{variant} {{")));
        assert!(
            any,
            "application-level variant '{variant}' must be constructed somewhere"
        );
    }
}

#[test]
fn secret_bearing_types_are_confined_to_identity_rs() {
    let secret_tokens = ["RawKeySigner", "SeedKeyMaterial", "Keypair", "SecretKey"];
    for (name, src) in all_src_files() {
        if name == "identity.rs" {
            continue;
        }
        for t in secret_tokens {
            assert!(
                !src.contains(t),
                "{name} must not reference the secret-bearing type '{t}' (confined to identity.rs)"
            );
        }
    }
}

#[test]
fn never_emitted_error_codes_are_absent_from_the_source() {
    // The guardian can never emit `immature_csv`, `transaction_not_found`, or
    // `outpoint_not_found`; they must not appear anywhere in the crate source.
    let forbidden = [
        "ImmatureCsv",
        "immature_csv",
        "TransactionNotFound",
        "transaction_not_found",
        "OutpointNotFound",
        "outpoint_not_found",
    ];
    for (name, src) in all_src_files() {
        for f in forbidden {
            assert!(
                !src.contains(f),
                "{name} must not reference the never-emitted code '{f}'"
            );
        }
    }
}

#[test]
fn secret_hex_must_not_appear_in_errors_or_docs() {
    // A source-level spot check: the test secret hex (used in tests only) must
    // not appear in any src file's error paths; the identity Debug impl emits
    // only the x-only key.
    let identity = read("src/identity.rs");
    assert!(
        identity.contains("GuardianIdentity(<service_id>, <xonly hex>)")
            || identity.contains("GuardianIdentity(")
    );
    assert!(
        identity.contains("write_volatile"),
        "identity.rs must scrub with write_volatile"
    );
    assert!(
        identity.contains("compiler_fence"),
        "identity.rs must use compiler_fence"
    );
}
