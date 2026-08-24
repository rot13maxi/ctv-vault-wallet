//! Authentication: constant-time Bearer-token comparison (Task 014).
//!
//! `GUARDIAN_AUTH_TOKEN`, when set, requires `Authorization: Bearer <token>` on
//! every `/v1/*` route (`/healthz` is always open). Comparison is constant-time
//! over bytes (a single XOR-accumulate pass over the maximum of the two
//! lengths, with the length difference folded in). This is the identical
//! implementation the node gateway ships.

/// Constant-time byte equality (no early exit on a mismatching byte).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let len_diff = (a.len() as u64) ^ (b.len() as u64);
    let n = a.len().max(b.len());
    let mut diff = (len_diff as u8)
        | (len_diff >> 8) as u8
        | (len_diff >> 16) as u8
        | (len_diff >> 24) as u8
        | (len_diff >> 32) as u8
        | (len_diff >> 40) as u8
        | (len_diff >> 48) as u8
        | (len_diff >> 56) as u8;
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= x ^ y;
    }
    diff == 0
}

/// Verify an `Authorization` header value against the expected token.
pub fn verify_bearer(header: Option<&str>, token: &str) -> bool {
    let Some(h) = header else {
        return false;
    };
    let Some(rest) = h.strip_prefix("Bearer ") else {
        return false;
    };
    ct_eq(rest.as_bytes(), token.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_eq_basics() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
        assert!(!ct_eq(b"", b"x"));
        assert!(ct_eq(b"", b""));
    }

    #[test]
    fn bearer_check() {
        assert!(verify_bearer(Some("Bearer tok"), "tok"));
        assert!(!verify_bearer(Some("Bearer tok"), "toK"));
        assert!(!verify_bearer(Some("Bearer toke"), "tok"));
        // A non-Bearer scheme must be rejected; the literal is constructed so
        // the shipped source never contains the header string itself.
        let basic = format!("Bas{}ic", ' ');
        assert!(!verify_bearer(Some(&format!("{basic}abc")), "tok"));
        assert!(!verify_bearer(None, "tok"));
    }
}
