//! Hand-written matchers for the Python regular expressions in `ui_api.py`,
//! `operator_store.py` and `case_query.py` (this crate has no regex
//! dependency). Every matcher is a full match over ASCII classes, exactly like
//! Python `re.fullmatch` with the original patterns.

use spud_proto::Rejected;

/// `EVENT_ID = [A-Za-z0-9][A-Za-z0-9._:-]{0,127}` (also `operator_store.ID`).
pub fn is_event_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    match bytes.split_first() {
        Some((first, rest)) => {
            first.is_ascii_alphanumeric()
                && rest.len() <= 127
                && rest.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
        }
        None => false,
    }
}

/// `CODE = [a-z0-9_]{1,64}`.
pub fn is_code(value: &str) -> bool {
    (1..=64).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// `operator_store.TOKEN = [A-Za-z0-9_-]{43}` (Python `secrets.token_urlsafe(32)`).
pub fn is_token(value: &str) -> bool {
    value.len() == 43 && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// `operator_store.REQUEST`: lowercase hex UUID `8-4-4-4-12`.
pub fn is_request_id(value: &str) -> bool {
    let groups = [8usize, 4, 4, 4, 12];
    let mut parts = value.split('-');
    for want in groups {
        match parts.next() {
            Some(part)
                if part.len() == want && part.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) => {}
            _ => return false,
        }
    }
    parts.next().is_none()
}

fn is_port(text: &str) -> bool {
    (1..=5).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit())
}

/// `HOST = [A-Za-z0-9.-]{1,253}(:[0-9]{1,5})? | \[[0-9a-fA-F:]{2,39}\](:[0-9]{1,5})?`
/// (operator-supplied extra Host values for a reviewed proxy).
pub fn is_host(value: &str) -> bool {
    if let Some(rest) = value.strip_prefix('[') {
        let Some(close) = rest.find(']') else { return false };
        let (inside, after) = rest.split_at(close);
        let after = after.get(1..).unwrap_or("");
        let inside_ok = (2..=39).contains(&inside.len()) && inside.bytes().all(|b| b.is_ascii_hexdigit() || b == b':');
        let port_ok = after.is_empty() || after.strip_prefix(':').is_some_and(is_port);
        return inside_ok && port_ok;
    }
    let (name, port) = match value.split_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (value, None),
    };
    (1..=253).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && port.is_none_or(is_port)
}

/// A label that a reader of addresses takes for a number, and so for part of an IP address: all
/// digits, or `0x` and hexadecimal digits (none is a number too).
fn is_number_label(label: &str) -> bool {
    let hex = label.strip_prefix("0x").or_else(|| label.strip_prefix("0X"));
    (!label.is_empty() && label.bytes().all(|b| b.is_ascii_digit())) || hex.is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// A DNS name as the host of an address a person follows or a program asks: 1 to 253 characters
/// of labels of 1 to 63 letters, digits and `-`, neither end of a label a hyphen, and a last
/// label that is no number. Never an IP address in any spelling (`127.0.0.1`, `2130706433`,
/// `0x7f000001`, `[::1]`), and never an empty label.
pub fn is_dns_name(host: &str) -> bool {
    let label = |l: &str| (1..=63).contains(&l.len()) && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    (1..=253).contains(&host.len()) && host.split('.').all(label) && !is_number_label(host.rsplit('.').next().unwrap_or_default())
}

/// A port as such an address may name it: 1 to 5 digits with no leading zero, from 1 to 65535.
pub fn is_url_port(port: &str) -> bool {
    (1..=5).contains(&port.len()) && !port.starts_with('0') && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok_and(|n| n != 0)
}

/// Python `ui_api.validate_grafana`: an http(s) URL with a host, no
/// credentials, query or fragment, at most 300 characters. Stricter than
/// `urlsplit`: control characters and whitespace are refused too.
pub fn validate_grafana(url: &str) -> Result<String, Rejected> {
    let bad = Rejected::new("grafana_url");
    if url.len() > 300 || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(bad);
    }
    let lower = url.to_ascii_lowercase();
    let rest_start = if lower.starts_with("http://") {
        7
    } else if lower.starts_with("https://") {
        8
    } else {
        return Err(bad);
    };
    let rest = url.get(rest_start..).ok_or(bad)?;
    if rest.contains('?') || rest.contains('#') {
        return Err(bad);
    }
    let netloc = rest.split('/').next().unwrap_or("");
    if netloc.contains('@') || netloc.contains('\\') {
        return Err(bad);
    }
    let host = if let Some(v6) = netloc.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        netloc.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        return Err(bad);
    }
    Ok(url.to_owned())
}

/// Python `ui_api._text`: the first `limit` code points with C0 controls and
/// DEL removed; every other character that can hide or reorder text
/// ([`crate::views::is_hidden_char`]) is shown as U+FFFD (review F5).
pub fn clean_text(value: &str, limit: usize) -> String {
    value
        .chars()
        .take(limit)
        .filter(|c| (*c as u32) >= 32 && (*c as u32) != 127)
        .map(|c| if crate::views::is_hidden_char(c) { '\u{fffd}' } else { c })
        .collect()
}

/// `operator_store.update` value rule: no control characters other than
/// newline and tab, at most 8000 UTF-8 bytes.
pub fn is_operator_value(value: &str) -> bool {
    value.len() <= 8000 && value.chars().all(|c| (c as u32) >= 32 || c == '\n' || c == '\t')
}

/// Lowercase 64-hex digest (`response_store.hash_value`).
pub fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn event_ids() {
        assert!(is_event_id("evt-abc"));
        assert!(is_event_id(&"a".repeat(128)));
        assert!(!is_event_id(&"a".repeat(129)));
        assert!(!is_event_id(""));
        assert!(!is_event_id("-abc"));
        assert!(!is_event_id("../../etc/passwd"));
        assert!(!is_event_id("x' OR 1=1--"));
        assert!(!is_event_id("<script>"));
        assert!(!is_event_id("évt"));
    }

    #[test]
    fn codes_tokens_requests() {
        assert!(is_code("inference_deadline"));
        assert!(!is_code("Upper"));
        assert!(!is_code(""));
        assert!(!is_code(&"a".repeat(65)));
        assert!(is_token(&"A_-z".repeat(11).chars().take(43).collect::<String>()));
        assert!(!is_token(&"a".repeat(42)));
        assert!(!is_token(&"a".repeat(44)));
        assert!(!is_token(&format!("{}=", "a".repeat(42))));
        assert!(is_request_id("123e4567-e89b-12d3-a456-426614174000"));
        assert!(!is_request_id("123E4567-e89b-12d3-a456-426614174000"));
        assert!(!is_request_id("123e4567-e89b-12d3-a456-4266141740001"));
        assert!(!is_request_id("123e4567-e89b-12d3-a456"));
        assert!(!is_request_id("id"));
    }

    /// Ported from test_ui_api.py::test_non_loopback_bind_and_bad_config_refused (allowed-host and Grafana parts).
    #[test]
    fn test_non_loopback_bind_and_bad_config_refused_host_and_grafana() {
        assert!(is_host("console.example.test"));
        assert!(is_host("console.example.test:8443"));
        assert!(is_host("[::1]:8765"));
        assert!(!is_host("evil host/"));
        assert!(!is_host(""));
        assert!(!is_host("a:123456"));
        assert!(!is_host("[::1"));
        for url in ["http://admin:pw@192.0.2.78:3000/", "javascript:alert(1)", "http://192.0.2.78:3000/d?auth=x"] {
            assert!(validate_grafana(url).is_err(), "{url}");
        }
        assert!(validate_grafana("http://192.0.2.78:3000/d/observability-v1/observability").is_ok());
        assert!(validate_grafana("http:///nohost").is_err());
        assert!(validate_grafana("https://grafana.example/#x").is_err());
    }

    #[test]
    fn text_and_values() {
        assert_eq!(clean_text("a\u{0}b\u{7f}c\u{1b}[31m", 240), "abc[31m");
        assert_eq!(clean_text("abcdef", 3), "abc");
        assert_eq!(clean_text("a\u{202e}b\u{e0041}c\u{ad}d\u{85}", 240), "a\u{fffd}b\u{fffd}c\u{fffd}d\u{fffd}");
        assert!(is_operator_value("line\nnext\tTab"));
        assert!(!is_operator_value("bell\u{7}"));
        assert!(!is_operator_value(&"x".repeat(8001)));
    }

    proptest! {
        #[test]
        fn matchers_never_panic(s in ".{0,300}") {
            let _ = is_event_id(&s);
            let _ = is_code(&s);
            let _ = is_token(&s);
            let _ = is_request_id(&s);
            let _ = is_host(&s);
            let _ = validate_grafana(&s);
            let _ = clean_text(&s, 17);
        }

        #[test]
        fn event_id_accepts_exactly_the_grammar(s in "[A-Za-z0-9][A-Za-z0-9._:-]{0,127}") {
            prop_assert!(is_event_id(&s));
        }

        #[test]
        fn uuid_v4_is_request_id(bytes in any::<[u8; 16]>()) {
            let id = uuid::Builder::from_random_bytes(bytes).into_uuid().to_string();
            prop_assert!(is_request_id(&id));
        }
    }
}
