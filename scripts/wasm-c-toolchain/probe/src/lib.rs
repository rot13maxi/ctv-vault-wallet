//! Deterministic secp256k1 round trip exported from WASM. Forces the bundled
//! secp256k1 C library (via secp256k1-sys / the `cc` crate) to be compiled by
//! the pinned project-local Zig toolchain and linked into a wasm32 module.
use bitcoin::hashes::sha256d::Hash;
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{ecdsa, Message, PublicKey, Secp256k1, SecretKey};

/// Deterministic ECDSA sign -> recover pubkey -> verify round trip.
/// Returns 1 on success, 0 on failure. RFC6979 keeps it deterministic (no rand).
#[no_mangle]
pub extern "C" fn wasm_secp_roundtrip() -> u32 {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(&[7u8; 32]).expect("valid secret key");
    let pk = PublicKey::from_secret_key(&secp, &sk);
    let digest = Hash::hash(&[0xabu8; 16]);
    let msg = Message::from_digest_slice(digest.as_byte_array()).expect("valid message");
    let rec: ecdsa::RecoverableSignature = secp.sign_ecdsa_recoverable(&msg, &sk);
    let recovered = secp.recover_ecdsa(&msg, &rec).expect("recoverable");
    if recovered != pk {
        return 0;
    }
    let sig: ecdsa::Signature = rec.to_standard();
    secp.verify_ecdsa(&msg, &sig, &pk).map(|_| 1).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    #[test]
    fn roundtrip_ok() {
        assert_eq!(super::wasm_secp_roundtrip(), 1);
    }
}
