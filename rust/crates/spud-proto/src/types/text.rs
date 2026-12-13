//! Bounded-text helpers mirroring the Python validators.

use crate::reject::Rejected;

/// Python `intake.label(value, maximum)`: non-empty, at most `max_chars` code
/// points, no C0 control characters and no DEL. Codes match Python
/// (`invalid_label`, `control_character`).
pub fn label(value: &str, max_chars: usize) -> Result<&str, Rejected> {
    if value.is_empty() || value.chars().count() > max_chars {
        return Err(Rejected::new("invalid_label"));
    }
    if value.chars().any(|c| (c as u32) < 32 || c as u32 == 127) {
        return Err(Rejected::new("control_character"));
    }
    Ok(value)
}

/// A strict identifier token: `[A-Za-z0-9_.:-]{1,max}` (the Python
/// `signature_id` / `revision` pattern).
pub fn token(value: &str, max: usize) -> Result<&str, Rejected> {
    if !value.is_empty()
        && value.len() <= max
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
    {
        Ok(value)
    } else {
        Err(Rejected::new("invalid_token"))
    }
}

/// Truncate untrusted text to at most `max_chars` code points and replace
/// control characters, for bounded display (never for authority decisions).
pub fn bounded_untrusted(value: &str, max_chars: usize) -> String {
    value
        .chars()
        .take(max_chars)
        .map(|c| if c.is_control() && c != '\n' { '\u{fffd}' } else { c })
        .collect()
}

/// Normalize a MAC address to lowercase `aa:bb:cc:dd:ee:ff`.
/// Accepts `:` or `-` separators, either case.
pub fn normalize_mac(value: &str) -> Result<String, Rejected> {
    let parts: Vec<&str> = value.split([':', '-']).collect();
    if parts.len() != 6 || parts.iter().any(|p| p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Err(Rejected::new("invalid_mac"));
    }
    Ok(parts.join(":").to_ascii_lowercase())
}
