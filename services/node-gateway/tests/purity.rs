//! Purity and vocabulary gates (Task 013 required tests 4, 9, 13).
//!
//! - Amount-conversion module contains no `as f64` / `as u64` float cast.
//! - The crate cannot construct a guardian-only event variant.
//! - The crate references neither `vault-core` nor any manifest/graph/CTV
//!   concept, and its `Cargo.toml` lists exactly the five permitted
//!   dependencies.

use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(rel: &str) -> String {
    let p = root().join(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("cannot read {}: {e}", p.display()))
}

#[test]
fn no_float_casts_in_the_conversion_module() {
    let src = read("src/amount.rs");
    assert!(
        !src.contains("as f64"),
        "amount.rs must not contain a float cast `as f64`"
    );
    assert!(
        !src.contains("as u64"),
        "amount.rs must not contain a float cast `as u64`"
    );
    assert!(
        !src.contains("f64"),
        "amount.rs must not mention f64 at all (exact integer conversion only)"
    );
}
#[test]
fn guardian_only_event_variants_are_not_constructible() {
    // A source-level assertion: the four guardian-only variants must never be
    // named anywhere in the crate source (so they cannot be constructed or
    // emitted).
    let forbidden = [
        "VaultRegistered",
        "WithdrawalDetected",
        "CancellationSubmitted",
        "GuardianAudit",
        "vault_registered",
        "withdrawal_detected",
        "cancellation_submitted",
        "guardian_audit",
    ];
    for rel in [
        "src/lib.rs",
        "src/observer.rs",
        "src/handlers.rs",
        "src/eventbus.rs",
        "src/rescan.rs",
        "src/sse.rs",
        "src/state.rs",
        "src/watchers.rs",
        "src/errors.rs",
        "src/config.rs",
        "src/amount.rs",
        "src/auth.rs",
        "src/nonce.rs",
        "src/rpc.rs",
        "src/http1.rs",
        "src/fake.rs",
    ] {
        let src = read(rel);
        for f in forbidden {
            assert!(
                !src.contains(f),
                "{rel} must not reference the guardian-only variant '{f}'"
            );
        }
    }
}

#[test]
fn no_vault_core_manifest_graph_or_ctv_concept() {
    let forbidden_terms = [
        "vault_core",
        "vault-core",
        "manifest",
        "graph",
        "taproot",
        "tapleaf",
        "templateHash",
        "template_hash",
        "templatehash",
        "template hash",
        "viewState",
        "view_state",
        "viewstate",
        "view state",
        "csv maturity",
        "csv_maturity",
        "csvMaturity",
        "vault_id",
        "policy_id",
        "policyId",
        "manifest_hash",
        "manifestHash",
    ];
    // Note: the literal strings `/v1/vaults` and `vaultId` DO appear because
    // the six guardian route paths are part of the frozen 404 contract; the
    // forbidden terms above are the concept identifiers a validator greps for.
    for entry in std::fs::read_dir(root().join("src")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().map(|e| e == "rs").unwrap_or(false) {
            let src = std::fs::read_to_string(&path).unwrap();
            for term in forbidden_terms {
                assert!(
                    !src.contains(term),
                    "{} must not reference '{term}'",
                    path.display()
                );
            }
        }
    }
    // The only CTV-adjacent identifier allowed is the node deployment name
    // "checktemplateverify" (the gateway reports CTV state but never enforces
    // it), which is not one of the forbidden terms above.
    let observer = read("src/observer.rs");
    assert!(observer.contains("checktemplateverify"));
}

#[test]
fn cargo_toml_lists_exactly_the_five_permitted_dependencies() {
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
        "futures-core".to_string(),
        "serde_json".to_string(),
    ];
    allowed.sort();
    let mut actual = deps.clone();
    actual.sort();
    assert_eq!(
        actual, allowed,
        "node-gateway Cargo.toml must list exactly the five permitted deps, got {deps:?}"
    );
}

#[test]
fn event_emission_uses_only_the_seven_allowed_variants() {
    // The observer/rescan/handlers must only ever name the seven allowed Event
    // variants.
    let forbidden_in_emitters = [
        "Event::VaultRegistered",
        "Event::WithdrawalDetected",
        "Event::CancellationSubmitted",
        "Event::GuardianAudit",
    ];
    for rel in [
        "src/observer.rs",
        "src/rescan.rs",
        "src/handlers.rs",
        "src/eventbus.rs",
    ] {
        let src = read(rel);
        for f in forbidden_in_emitters {
            assert!(!src.contains(f), "{rel} must not emit {f}");
        }
    }
}
