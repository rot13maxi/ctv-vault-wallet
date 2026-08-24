//! Deterministic BIP-119 CTV leaf script templates (DESIGN.md §11).
//!
//! These templates are byte-exact consensus constants for the vault:
//! they serialize exactly as documented, independent of any library display
//! aliases. CTV itself is emitted as the raw opcode byte `0xb3` (historically
//! `OP_NOP4`); no library display name may affect the serialization.
//!
//! ```text
//! begin / cancel:
//!   <32-byte xonly key> OP_CHECKSIGVERIFY
//!   <32-byte template hash> 0xb3
//!
//! advance:
//!   <minimal positive script integer delay>
//!   OP_CHECKSEQUENCEVERIFY OP_DROP
//!   <32-byte xonly key> OP_CHECKSIGVERIFY
//!   <32-byte template hash> 0xb3
//! ```

use bitcoin::blockdata::opcodes;
use bitcoin::blockdata::script::Builder;

/// Consensus opcode byte for `OP_CHECKTEMPLATEVERIFY` (historically `OP_NOP4`).
///
/// This is a project-local consensus constant, byte-level and independent of
/// rust-bitcoin's display aliases (rust-bitcoin does not ship a CTV opcode).
pub const OP_CHECKTEMPLATEVERIFY_BYTE: u8 = 0xb3;

/// Errors produced while building a leaf template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptTemplateError {
    /// `advance_leaf` was given a zero relative delay. Zero would not activate a
    /// BIP-68 relative lock, so it is rejected at this layer. The `u16` input
    /// already prevents the disable/type/reserved BIP-68 bits from appearing.
    ZeroRelativeDelay,
}

/// Build the CTV opcode as a raw `Opcode` from the project-local byte constant.
///
/// This guarantees the emitted opcode byte is exactly `0xb3` and never depends
/// on (or collides with) rust-bitcoin's own opcode table.
#[inline]
fn op_ctv() -> opcodes::Opcode {
    opcodes::Opcode::from(OP_CHECKTEMPLATEVERIFY_BYTE)
}

/// Begin-withdrawal leaf: `OP_CHECKSIGVERIFY` over the withdrawal key followed
/// by the committed template hash and CTV.
pub fn begin_withdrawal_leaf(
    withdrawal_key: bitcoin::key::XOnlyPublicKey,
    template_hash: [u8; 32],
) -> bitcoin::ScriptBuf {
    Builder::new()
        .push_x_only_key(&withdrawal_key)
        .push_opcode(opcodes::all::OP_CHECKSIGVERIFY)
        .push_slice(template_hash)
        .push_opcode(op_ctv())
        .into_script()
}

/// Advance leaf: a minimal positive script-integer relative delay, CSV/DROP,
/// the withdrawal key check, the committed next-stage template hash, and CTV.
///
/// The delay is encoded with Bitcoin Core's minimal `CScriptNum` serialization
/// (`write_scriptint`), including the sign-padding edge case for values whose
/// most-significant byte would otherwise be interpreted as a sign bit.
pub fn advance_leaf(
    relative_delay_blocks: u16,
    withdrawal_key: bitcoin::key::XOnlyPublicKey,
    template_hash: [u8; 32],
) -> Result<bitcoin::ScriptBuf, ScriptTemplateError> {
    if relative_delay_blocks == 0 {
        return Err(ScriptTemplateError::ZeroRelativeDelay);
    }
    Ok(Builder::new()
        .push_int(relative_delay_blocks as i64)
        .push_opcode(opcodes::all::OP_CSV)
        .push_opcode(opcodes::all::OP_DROP)
        .push_x_only_key(&withdrawal_key)
        .push_opcode(opcodes::all::OP_CHECKSIGVERIFY)
        .push_slice(template_hash)
        .push_opcode(op_ctv())
        .into_script())
}

/// Cancel leaf: `OP_CHECKSIGVERIFY` over the cancel authority key followed by
/// the committed panic template hash and CTV.
pub fn cancel_leaf(
    cancel_key: bitcoin::key::XOnlyPublicKey,
    panic_template_hash: [u8; 32],
) -> bitcoin::ScriptBuf {
    Builder::new()
        .push_x_only_key(&cancel_key)
        .push_opcode(opcodes::all::OP_CHECKSIGVERIFY)
        .push_slice(panic_template_hash)
        .push_opcode(op_ctv())
        .into_script()
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::key::XOnlyPublicKey;

    /// A fixed, valid on-curve x-only key used only in tests (the x-coordinate
    /// of the secp256k1 generator; not the NUMS key).
    fn key() -> XOnlyPublicKey {
        let b: [u8; 32] = [
            0x79, 0xbe, 0x67, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
            0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b,
            0x16, 0xf8, 0x17, 0x98,
        ];
        XOnlyPublicKey::from_slice(&b).expect("valid x-only key")
    }

    #[test]
    fn opcode_byte_is_exact_b3() {
        assert_eq!(OP_CHECKTEMPLATEVERIFY_BYTE, 0xb3);
    }

    #[test]
    fn begin_leaf_is_byte_exact() {
        // <32-byte key> OP_CHECKSIGVERIFY <32-byte hash> 0xb3
        let k = key();
        let hash = [0xab; 32];
        let script = begin_withdrawal_leaf(k, hash);
        let b = script.as_bytes();
        assert_eq!(b[0], 0x20); // direct 32-byte push of key
        assert_eq!(&b[1..33], &k.serialize());
        assert_eq!(b[33], 0xad); // OP_CHECKSIGVERIFY
        assert_eq!(b[34], 0x20); // direct 32-byte push of hash
        assert_eq!(&b[35..67], &hash);
        assert_eq!(b[67], 0xb3); // OP_CHECKTEMPLATEVERIFY
        assert_eq!(b.len(), 68);
    }

    #[test]
    fn cancel_leaf_is_byte_exact_and_matches_begin_shape() {
        let k = key();
        let hash = [0xcd; 32];
        let script = cancel_leaf(k, hash);
        let b = script.as_bytes();
        assert_eq!(b[0], 0x20);
        assert_eq!(&b[1..33], &k.serialize());
        assert_eq!(b[33], 0xad);
        assert_eq!(b[34], 0x20);
        assert_eq!(&b[35..67], &hash);
        assert_eq!(b[67], 0xb3);
        assert_eq!(b.len(), 68);
    }

    #[test]
    fn zero_delay_is_rejected() {
        assert_eq!(
            advance_leaf(0, key(), [0u8; 32]),
            Err(ScriptTemplateError::ZeroRelativeDelay)
        );
    }

    /// Decode a minimal CScriptNum from the leading push of the advance leaf and
    /// assert it round-trips to the expected value with the expected raw bytes.
    fn advance_pushed_int(delay: u16) -> Vec<u8> {
        let script = advance_leaf(delay, key(), [0x11; 32]).expect("nonzero delay");
        let b = script.as_bytes();
        // First opcode is the delay push; a data push is <opcode> <len> <data>.
        let op = b[0];
        if (0x51..=0x60).contains(&op) {
            // OP_1..OP_16 encoded inline
            vec![op]
        } else {
            let len = b[0] as usize;
            b[1..1 + len].to_vec()
        }
    }

    fn scriptint_bytes(value: u16) -> Vec<u8> {
        let mut out = [0u8; 8];
        let len = bitcoin::blockdata::script::write_scriptint(&mut out, value as i64);
        out[..len].to_vec()
    }

    #[test]
    fn advance_delay_minimal_encodings() {
        // 1..=16 use OP_1..OP_16 (0x51..=0x60).
        assert_eq!(advance_pushed_int(1), vec![0x51]);
        assert_eq!(advance_pushed_int(16), vec![0x60]);
        // Values >16 are data pushes with Bitcoin Core minimal CScriptNum bytes.
        for delay in 17u16..=65535 {
            let got = advance_pushed_int(delay);
            assert_eq!(
                got,
                scriptint_bytes(delay),
                "minimal encoding mismatch for {delay}"
            );
        }
        // Explicit sign-padding edges.
        assert_eq!(advance_pushed_int(17), vec![0x11]);
        assert_eq!(advance_pushed_int(128), vec![0x80, 0x00]);
        assert_eq!(advance_pushed_int(255), vec![0xff, 0x00]);
        assert_eq!(advance_pushed_int(256), vec![0x00, 0x01]);
        assert_eq!(advance_pushed_int(65535), vec![0xff, 0xff, 0x00]);
    }

    #[test]
    fn advance_leaf_structure() {
        let k = key();
        let hash = [0x22; 32];
        let script = advance_leaf(100, k, hash).expect("nonzero");
        let b = script.as_bytes();
        // <minimal int 100> = 0x64
        assert_eq!(b[0], 0x01);
        assert_eq!(b[1], 0x64);
        assert_eq!(b[2], 0xb2); // OP_CHECKSEQUENCEVERIFY
        assert_eq!(b[3], 0x75); // OP_DROP
        assert_eq!(b[4], 0x20);
        assert_eq!(&b[5..37], &k.serialize());
        assert_eq!(b[37], 0xad);
        assert_eq!(b[38], 0x20);
        assert_eq!(&b[39..71], &hash);
        assert_eq!(b[71], 0xb3);
        assert_eq!(b.len(), 72);
    }

    #[test]
    fn scripts_are_stable_across_rebuilds() {
        let k = key();
        let h = [0x33; 32];
        let a = begin_withdrawal_leaf(k, h);
        let b = begin_withdrawal_leaf(k, h);
        assert_eq!(a, b);
    }
}
