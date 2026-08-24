//! `ctv-hash`: print the BIP-119 `OP_CHECKTEMPLATEVERIFY` default template hash
//! of a raw transaction.
//!
//! Usage:
//!
//! ```text
//! cargo run -q -p vault-core --example ctv-hash -- <raw-tx-hex> <input-index>
//! ```
//!
//! It prints only the 64-character lowercase hash on stdout and exits nonzero
//! with a useful error for malformed hex/transaction or an input index outside
//! the `u32` domain. Any in-domain `u32` index — including one larger than the
//! transaction's input count — is hashed exactly (the pure BIP-119 function
//! does not bounds-check the index).
//!
//! For transactions too large to pass as a single shell argument (e.g. a
//! 65536-byte output script produces a >128 KiB hex string, exceeding the OS
//! per-argument limit), the hex may instead be read from a file by prefixing
//! the first argument with `@`, e.g. `ctv-hash @/tmp/tx.hex 0`. This is a
//! convenience extension only; the primary `<raw-tx-hex>` argv form above is
//! unchanged.

use std::process::ExitCode;

use bitcoin::consensus::encode;
use bitcoin::hashes::hex::FromHex;
use bitcoin::Transaction;
use vault_core::bip119::default_check_template_verify_hash_hex;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: ctv-hash <raw-tx-hex> <input-index>");
        return ExitCode::FAILURE;
    }

    let raw_hex: String = if let Some(path) = args[1].strip_prefix('@') {
        match std::fs::read_to_string(path) {
            Ok(s) => s.trim().to_string(),
            Err(e) => {
                eprintln!("error: cannot read hex file '{path}': {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        args[1].clone()
    };
    let index_str = &args[2];

    let input_index: u32 = match index_str.parse() {
        Ok(v) => v,
        Err(_) => {
            eprintln!("error: invalid input index '{index_str}' (expected a u32)");
            return ExitCode::FAILURE;
        }
    };

    let raw: Vec<u8> = match Vec::<u8>::from_hex(&raw_hex) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("error: malformed hex: {e}");
            return ExitCode::FAILURE;
        }
    };

    let transaction: Transaction = match encode::deserialize(&raw) {
        Ok(tx) => tx,
        Err(e) => {
            eprintln!("error: invalid transaction: {e}");
            return ExitCode::FAILURE;
        }
    };

    match default_check_template_verify_hash_hex(&transaction, input_index) {
        Ok(hash) => {
            println!("{hash}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e:?}");
            ExitCode::FAILURE
        }
    }
}
