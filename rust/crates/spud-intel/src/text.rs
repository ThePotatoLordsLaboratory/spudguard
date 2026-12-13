//! Small validation helpers for untrusted text and timestamps.

use time::format_description::well_known::Rfc3339;
use time::{Date, OffsetDateTime};

/// Identifier: ASCII, starts alphanumeric, then `[A-Za-z0-9._:+-]`, within `max` bytes.
pub fn is_token(s: &str, max: usize) -> bool {
    let mut it = s.bytes();
    match it.next() {
        Some(b) if b.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    s.len() <= max && it.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'+' | b'-'))
}

/// Provenance label such as `cisa-kev` or `https://host/path`; no query, fragment or userinfo.
pub fn is_label(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
}

/// Characters that show nothing or break a line, without being control characters: the line and
/// paragraph separators, and Unicode's `Default_Ignorable_Code_Point` set (zero-width characters,
/// the BOM, every `Bidi_Control` character, fillers, variation selectors, tags) with the
/// interlinear annotation marks.
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{034f}'
            | '\u{061c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}'
    )
}

/// Printable display text: non-empty, bounded, no control characters, and none that reorder the
/// text, break its line or show nothing.
pub fn is_safe_text(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.chars().all(|c| !c.is_control() && !is_invisible(c))
}

/// Lower-case 64-digit hex.
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// RFC 3339 timestamp or `YYYY-MM-DD` (midnight UTC), as unix seconds.
pub fn parse_timestamp(s: &str) -> Option<i64> {
    if s.is_empty() || s.len() > 40 || !s.is_ascii() {
        return None;
    }
    if let Some(d) = parse_date(s) {
        return Some(d);
    }
    OffsetDateTime::parse(s, &Rfc3339).ok().map(OffsetDateTime::unix_timestamp)
}

/// `YYYY-MM-DD` as unix seconds at 00:00:00 UTC.
pub fn parse_date(s: &str) -> Option<i64> {
    if s.len() != 10 || !s.is_ascii() {
        return None;
    }
    let fmt = time::macros::format_description!("[year]-[month]-[day]");
    Date::parse(s, &fmt).ok().map(|d| d.midnight().assume_utc().unix_timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_token_rules() {
        assert!(is_token("feed-1.a:b+c_d", 64));
        assert!(!is_token("", 64));
        assert!(!is_token("-lead", 64));
        assert!(!is_token("has space", 64));
        assert!(!is_token("caf\u{e9}", 64));
        assert!(!is_token(&"a".repeat(65), 64));
    }

    #[test]
    fn test_safe_text_rejects_control_and_bidi() {
        assert!(is_safe_text("Vendor Inc.", 64));
        assert!(!is_safe_text("a\u{1b}[31mred", 64));
        assert!(!is_safe_text("a\u{202e}b", 64));
        assert!(!is_safe_text("a\nb", 64));
        assert!(!is_safe_text("", 64));
    }

    /// Review IN3: the doc promises no bidi formatting characters; U+061C ARABIC LETTER MARK is
    /// one (Unicode `Bidi_Control`) and was accepted, so feed text could reorder what an operator sees.
    #[test]
    fn review_in3_every_bidi_control_character_is_refused() {
        let bidi_control = ['\u{061c}', '\u{200e}', '\u{200f}', '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}']
            .into_iter()
            .chain(['\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}']);
        for c in bidi_control {
            assert!(!is_safe_text(&format!("Vendor{c}Inc"), 64), "U+{:04X}", u32::from(c));
        }
        assert!(is_safe_text("\u{0627}\u{0644}\u{0639}\u{0631}\u{0628}\u{064a}\u{0629}", 64), "Arabic letters themselves stay valid");
    }

    /// Wave 15I: U+2028 and U+2029 break a line without being control characters, and characters
    /// that show nothing (zero-width, fillers, tags, variation selectors) hide text from an operator
    /// or make two names look the same.
    #[test]
    fn wave15i_line_breaking_and_invisible_characters_are_refused() {
        for c in [
            '\u{2028}', '\u{2029}', '\u{00ad}', '\u{034f}', '\u{115f}', '\u{180e}', '\u{200b}', '\u{200c}', '\u{200d}',
            '\u{2060}', '\u{2064}', '\u{206f}', '\u{3164}', '\u{fe0f}', '\u{ffa0}', '\u{fff9}', '\u{1d173}', '\u{e0001}',
            '\u{e0041}', '\u{e007f}', '\u{e0100}',
        ] {
            assert!(!is_safe_text(&format!("Vendor{c}Inc"), 64), "U+{:04X}", u32::from(c));
        }
        for ok in ["Caf\u{e9} GmbH", "D\u{2013}Link", "Vendor\u{a0}Inc", "\u{65e5}\u{672c}"] {
            assert!(is_safe_text(ok, 64), "{ok:?}");
        }
    }

    #[test]
    fn test_timestamps() {
        assert_eq!(parse_timestamp("1970-01-02"), Some(86_400));
        assert_eq!(parse_timestamp("1970-01-01T00:00:10Z"), Some(10));
        assert_eq!(parse_timestamp("1970-01-01T01:00:00+01:00"), Some(0));
        assert_eq!(parse_timestamp("2026-13-01"), None);
        assert_eq!(parse_timestamp("garbage"), None);
        assert_eq!(parse_timestamp(""), None);
    }
}
