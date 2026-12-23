//! Amounts and times as people read them. Amounts never go through floating point.

pub const UNITS_PER_COIN: u64 = 100_000_000;

/// `123456789` base units -> `1.23456789`; trailing zeros are dropped down to two decimals.
pub fn amount(units: u64) -> String {
    let mut frac = format!("{:08}", units % UNITS_PER_COIN);
    while frac.len() > 2 && frac.ends_with('0') {
        frac.pop();
    }
    format!("{}.{frac}", group(units / UNITS_PER_COIN))
}

/// Whole number with thousands separators.
pub fn group(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Parse a typed amount such as `12.5` into base units. A comma is refused, because it can
/// mean either a decimal point or a thousands separator.
pub fn parse_amount(text: &str) -> Result<u64, &'static str> {
    let text = text.trim();
    if text.is_empty() {
        return Err("Enter an amount.");
    }
    if text.contains(',') {
        return Err("Use a dot for decimals and no commas, for example 1250.5");
    }
    let (whole, frac) = text.split_once('.').unwrap_or((text, ""));
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if !digits(whole) || !digits(frac) || (whole.is_empty() && frac.is_empty()) {
        return Err("That is not a valid amount.");
    }
    if frac.len() > 8 {
        return Err("QTMC has at most 8 decimals.");
    }
    let whole: u64 = if whole.is_empty() { 0 } else { whole.parse().map_err(|_| "That amount is too large.")? };
    let frac: u64 = format!("{frac:0<8}").parse().map_err(|_| "That is not a valid amount.")?;
    let units = whole
        .checked_mul(UNITS_PER_COIN)
        .and_then(|w| w.checked_add(frac))
        .ok_or("That amount is too large.")?;
    if units == 0 {
        return Err("The amount must be more than zero.");
    }
    Ok(units)
}

/// Local date and time of a block timestamp.
pub fn time(unix: u64) -> String {
    i64::try_from(unix)
        .ok()
        .and_then(|t| chrono::DateTime::from_timestamp(t, 0))
        .map(|t| t.with_timezone(&chrono::Local).format("%d %b %Y, %H:%M").to_string())
        .unwrap_or_default()
}

/// `qtmc1ab12…9f3c`
pub fn short(text: &str) -> String {
    if text.len() <= 20 || !text.is_ascii() {
        return text.to_string();
    }
    format!("{}…{}", &text[..11], &text[text.len() - 6..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amounts_round_trip_exactly() {
        assert_eq!(amount(0), "0.00");
        assert_eq!(amount(1), "0.00000001");
        assert_eq!(amount(227_864_583), "2.27864583");
        assert_eq!(amount(2_100_000_000_000_000), "21,000,000.00");
        for units in [1, 10, 99_999_999, 100_000_000, 227_864_583, 2_099_999_999_999_999] {
            assert_eq!(parse_amount(&amount(units).replace(',', "")), Ok(units));
        }
    }

    #[test]
    fn typed_amounts_are_checked() {
        assert_eq!(parse_amount(" 12.5 "), Ok(1_250_000_000));
        assert_eq!(parse_amount(".5"), Ok(50_000_000));
        assert_eq!(parse_amount("7."), Ok(700_000_000));
        for bad in ["", ".", "0", "0.00", "-1", "+1", "1e3", "1,5", "1,000", "0.123456789", "1.2.3",
            "184467440738", "99999999999999999999999", "one", "١"] {
            assert!(parse_amount(bad).is_err(), "{bad:?}");
        }
    }
}
