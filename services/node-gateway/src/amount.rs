//! Exact BTC <-> satoshi conversion (Task 013, frozen rule).
//!
//! **No float casts, ever.** A BTC amount arriving as a JSON number is
//! converted to satoshis by reading `serde_json::Number` as its decimal string
//! and shifting the decimal point eight places with integer arithmetic. A sat
//! amount is formatted as an exact 8-decimal BTC string. Feerates in BTC/kvB
//! convert to sat/vB with `ceil` for minimums and `floor` for effective /
//! observed rates, both through the same exact-decimal path.
//!
//! `serde_json` formats binary floats via ryu-style shortest-round-trip decimal
//! (no exponent), so `Number::to_string()` for `20999999.9769` yields exactly
//! `"20999999.9769"`, which this module shifts with integer arithmetic. The
//! parser additionally tolerates an explicit exponent suffix for robustness.
//!
//! This file deliberately contains no float-to-integer cast anywhere (a
//! source-level test asserts that).

use std::collections::BTreeMap;

/// Convert a `serde_json::Number` (BTC amount) to satoshis exactly.
pub fn number_to_sat(n: &serde_json::Number) -> Result<u64, String> {
    btc_to_sat(&number_to_dec_str(n))
}

/// Render a `serde_json::Number` as its shortest decimal string.
pub fn number_to_dec_str(n: &serde_json::Number) -> String {
    if let Some(i) = n.as_i64() {
        return i.to_string();
    }
    if let Some(u) = n.as_u64() {
        return u.to_string();
    }
    n.to_string()
}

/// Convert a decimal BTC string to satoshis using integer arithmetic only.
///
/// Accepts `"20999999.9769"`, `"0.00000001"`, `"0.00001"`, `"1"`, and an
/// optional exponent suffix (`"2.09999999769e7"`). The decimal exponent is
/// applied FIRST as a decimal-point shift (so no fractional-satoshi precision
/// is lost by truncating before the exponent), then the resulting amount is
/// converted to satoshis; fractional satoshis truncate. Negative values are
/// rejected.
pub fn btc_to_sat(dec: &str) -> Result<u64, String> {
    // 1) Normalize: strip whitespace, sign, exponent.
    let input = dec.trim();
    if input.is_empty() {
        return Err("empty BTC amount".to_string());
    }
    let (negative, mantissa) = match input.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, input.strip_prefix('+').unwrap_or(input)),
    };
    if negative {
        return Err(format!("negative BTC amount '{dec}'"));
    }

    // Split off an exponent suffix: "2.1e-4" -> mantissa "2.1", exp -4.
    let (mantissa, exp) = match mantissa.find(['e', 'E']) {
        Some(idx) => {
            let (m, e) = mantissa.split_at(idx);
            let e = e[1..]
                .trim()
                .parse::<i64>()
                .map_err(|_| format!("invalid exponent in BTC amount '{dec}'"))?;
            (m, e)
        }
        None => (mantissa, 0),
    };

    // 2) Split whole / fractional digits.
    let (whole, frac) = match mantissa.split_once('.') {
        Some((w, f)) => (w, f),
        None => (mantissa, ""),
    };
    if !whole.is_empty() && !whole.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid BTC amount '{dec}'"));
    }
    if !frac.is_empty() && !frac.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid BTC amount '{dec}'"));
    }
    if whole.is_empty() && frac.is_empty() {
        return Err(format!("invalid BTC amount '{dec}'"));
    }

    // 3) Apply the decimal exponent as a decimal-point shift, producing a new
    //    (whole, frac) pair with no precision loss until the satoshi floor.
    let digits: String = format!("{whole}{frac}");
    let decimal_pos = (whole.len() as i64)
        .checked_add(exp)
        .ok_or_else(|| format!("BTC amount '{dec}' exponent overflows"))?;
    let (shifted_whole, shifted_frac) = if decimal_pos <= 0 {
        let pad = (-decimal_pos) as usize;
        if pad > 20 {
            return Err(format!("BTC amount '{dec}' exponent too small"));
        }
        ("0".to_string(), format!("{}{}", "0".repeat(pad), digits))
    } else if decimal_pos as usize >= digits.len() {
        let pad = decimal_pos as usize - digits.len();
        if pad > 20 {
            return Err(format!("BTC amount '{dec}' exponent too large"));
        }
        (format!("{}{}", digits, "0".repeat(pad)), String::new())
    } else {
        let pos = decimal_pos as usize;
        (digits[..pos].to_string(), digits[pos..].to_string())
    };

    // 4) Shift the (shifted) fractional digits into the 1e-8 place; values
    //    finer than one satoshi truncate.
    let whole_u: u64 = if shifted_whole.is_empty() {
        0
    } else {
        shifted_whole
            .parse::<u64>()
            .map_err(|_| format!("BTC amount '{dec}' overflows u64"))?
    };
    let frac_sat = frac_to_sat(&shifted_frac)?;

    whole_u
        .checked_mul(100_000_000)
        .and_then(|w| w.checked_add(frac_sat))
        .ok_or_else(|| format!("BTC amount '{dec}' overflows u64 satoshis"))
}

/// Convert a fractional digit string to its satoshi contribution (values finer
/// than one satoshi truncate).
fn frac_to_sat(frac: &str) -> Result<u64, String> {
    if frac.is_empty() || frac.chars().all(|c| c == '0') {
        return Ok(0);
    }
    let len = frac.len();
    let frac_int: u128 = frac
        .parse()
        .map_err(|_| format!("invalid fractional digits '{frac}'"))?;
    let scaled: u128 = if len <= 8 {
        frac_int
            .checked_mul(10u128.pow((8 - len) as u32))
            .ok_or_else(|| format!("fractional digits '{frac}' overflow"))?
    } else {
        frac_int / 10u128.pow((len - 8) as u32)
    };
    u64::try_from(scaled).map_err(|_| format!("fractional digits '{frac}' overflow u64"))
}

/// Format a satoshi amount as an exact 8-decimal BTC string.
pub fn sat_to_btc_exact_8dp(sat: u64) -> String {
    let whole = sat / 100_000_000;
    let frac = sat % 100_000_000;
    format!("{whole}.{frac:08}")
}

/// Convert a BTC/kvB feerate string to sat/vB, rounding DOWN (floor).
pub fn btc_kvb_to_sat_vb_floor(dec: &str) -> Result<u64, String> {
    Ok(btc_to_sat(dec)? / 1000)
}

/// Convert a BTC/kvB feerate string to sat/vB, rounding UP (ceil).
pub fn btc_kvb_to_sat_vb_ceil(dec: &str) -> Result<u64, String> {
    let sat_kvb = btc_to_sat(dec)?;
    Ok(sat_kvb.saturating_add(999) / 1000)
}

/// Convenience: convert a `serde_json::Number` BTC/kvB feerate to sat/vB.
pub fn number_to_sat_vb_floor(n: &serde_json::Number) -> Result<u64, String> {
    btc_kvb_to_sat_vb_floor(&number_to_dec_str(n))
}

/// Convenience: convert a `serde_json::Number` BTC/kvB feerate to sat/vB.
pub fn number_to_sat_vb_ceil(n: &serde_json::Number) -> Result<u64, String> {
    btc_kvb_to_sat_vb_ceil(&number_to_dec_str(n))
}

/// Build the frozen `rpc_rejected` details map `{ "rpcCode": <i64>,
/// "rpcMessage": <string> }`.
pub fn rpc_rejection_details(code: i64, message: &str) -> BTreeMap<String, serde_json::Value> {
    let mut m = BTreeMap::new();
    m.insert("rpcCode".to_string(), serde_json::json!(code));
    m.insert("rpcMessage".to_string(), serde_json::json!(message));
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_btc_to_sat_round_trip_breaks_binary_floats() {
        // These values are chosen because binary floating point cannot
        // represent them exactly; a float-multiply-then-truncate implementation
        // would be subtly wrong.
        assert_eq!(btc_to_sat("20999999.9769").unwrap(), 2_099_999_997_690_000);
        assert_eq!(btc_to_sat("0.00000001").unwrap(), 1);
        assert_eq!(btc_to_sat("0.00001").unwrap(), 1_000);
        assert_eq!(btc_to_sat("0.00000546").unwrap(), 546);
        assert_eq!(btc_to_sat("1").unwrap(), 100_000_000);
        assert_eq!(btc_to_sat("0").unwrap(), 0);
        assert_eq!(btc_to_sat("0.000000001").unwrap(), 0); // below 1 sat truncates
    }

    #[test]
    fn test_sat_to_btc_exact_8dp() {
        assert_eq!(
            sat_to_btc_exact_8dp(2_099_999_997_690_000),
            "20999999.97690000"
        );
        assert_eq!(sat_to_btc_exact_8dp(1), "0.00000001");
        assert_eq!(sat_to_btc_exact_8dp(1_000), "0.00001000");
        assert_eq!(sat_to_btc_exact_8dp(100_000_000), "1.00000000");
        assert_eq!(sat_to_btc_exact_8dp(546), "0.00000546");
    }

    #[test]
    fn round_trip_sat_btc_sat() {
        for sat in [
            0u64,
            1,
            546,
            1000,
            999_999,
            123_456_789,
            2_099_999_997_690_000,
        ] {
            let btc = sat_to_btc_exact_8dp(sat);
            assert_eq!(btc_to_sat(&btc).unwrap(), sat, "round trip of {sat}");
        }
    }

    #[test]
    fn feerate_floor_and_ceil() {
        // 0.00001 BTC/kvB = 1000 sat/kvB = 1 sat/vB exactly.
        assert_eq!(btc_kvb_to_sat_vb_floor("0.00001").unwrap(), 1);
        assert_eq!(btc_kvb_to_sat_vb_ceil("0.00001").unwrap(), 1);
        // 0.00001001 BTC/kvB = 1001 sat/kvB.
        assert_eq!(btc_kvb_to_sat_vb_floor("0.00001001").unwrap(), 1);
        assert_eq!(btc_kvb_to_sat_vb_ceil("0.00001001").unwrap(), 2);
        // 0.00000546 BTC/kvB = 546 sat/kvB.
        assert_eq!(btc_kvb_to_sat_vb_floor("0.00000546").unwrap(), 0);
        assert_eq!(btc_kvb_to_sat_vb_ceil("0.00000546").unwrap(), 1);
    }

    #[test]
    fn exponent_notation_is_tolerated() {
        assert_eq!(btc_to_sat("2.1e-4").unwrap(), 21_000);
        assert_eq!(btc_to_sat("1e-8").unwrap(), 1);
        assert_eq!(
            btc_to_sat("2.09999999769e7").unwrap(),
            2_099_999_997_690_000
        );
    }

    #[test]
    fn rejects_negative_and_garbage() {
        assert!(btc_to_sat("-1").is_err());
        assert!(btc_to_sat("abc").is_err());
        assert!(btc_to_sat("").is_err());
        assert!(btc_to_sat("1.2.3").is_err());
    }

    #[test]
    fn serde_number_path() {
        let n: serde_json::Number = serde_json::from_str("20999999.9769").unwrap();
        assert_eq!(number_to_sat(&n).unwrap(), 2_099_999_997_690_000);
        let n2: serde_json::Number = serde_json::from_str("0.00000001").unwrap();
        assert_eq!(number_to_sat(&n2).unwrap(), 1);
        let n3: serde_json::Number = serde_json::from_str("0.00000546").unwrap();
        assert_eq!(number_to_sat(&n3).unwrap(), 546);
    }
}
