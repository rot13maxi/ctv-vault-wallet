//! Independent test/support harness for Task 009's golden fixture.
//!
//! `graph_oracle.rs` is a deliberately separate, self-contained oracle that
//! reconstructs every expected golden field from the frozen request + raw
//! consensus bytes + the `bitcoin` crate (the workspace's shared standard
//! library) + the standard library. It does **not** import the production
//! BIP-119 / fees / Taproot primitives in `vault_core::{bip119, fees, taproot}`
//! that the compiler itself consumes, so it cannot share a latent bug with
//! them. The golden test (`../graph_golden.rs`) drives it.

#[allow(dead_code)]
pub mod graph_oracle;
#[allow(dead_code)]
pub mod mini_json;
