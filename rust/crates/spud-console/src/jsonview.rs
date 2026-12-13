//! Projection helpers over `serde_json::Value` (Python `_num`, `_bool`,
//! `_code`, `_text`, `_dict`, `_age`) and the inert JSON encoder.
//!
//! Views are allowlisted projections: every helper returns `null` for any
//! value of the wrong type, so arbitrary fields never pass through.

use serde_json::{Map, Value as Json};

use crate::validate;

/// Nested lookup through objects only (Python `_dict(x).get(k)` chains).
pub fn at<'a>(value: Option<&'a Json>, key: &str) -> Option<&'a Json> {
    value.and_then(Json::as_object).and_then(|m| m.get(key))
}

/// Path lookup through objects.
pub fn path<'a>(value: &'a Json, keys: &[&str]) -> Option<&'a Json> {
    keys.iter().try_fold(value, |v, k| v.as_object().and_then(|m| m.get(*k)))
}

/// Finite, non-negative number as f64.
pub fn num_f64(value: Option<&Json>) -> Option<f64> {
    match value {
        Some(Json::Number(n)) => n.as_f64().filter(|x| x.is_finite() && *x >= 0.0),
        _ => None,
    }
}

/// Python `_num`: the number itself (int or float preserved) if finite and
/// non-negative, else null.
pub fn num(value: Option<&Json>) -> Json {
    match value {
        Some(Json::Number(n)) if n.as_f64().is_some_and(|x| x.is_finite() && x >= 0.0) => Json::Number(n.clone()),
        _ => Json::Null,
    }
}

/// Python `_bool`.
pub fn boolean(value: Option<&Json>) -> Json {
    match value {
        Some(Json::Bool(b)) => Json::Bool(*b),
        _ => Json::Null,
    }
}

/// Python `_code`: `[a-z0-9_]{1,64}` strings only.
pub fn code(value: Option<&Json>) -> Json {
    match value {
        Some(Json::String(s)) if validate::is_code(s) => Json::String(s.clone()),
        _ => Json::Null,
    }
}

/// Python `_text`: bounded string with controls removed, else null.
pub fn text(value: Option<&Json>, limit: usize) -> Json {
    match value {
        Some(Json::String(s)) => Json::String(validate::clean_text(s, limit)),
        _ => Json::Null,
    }
}

/// Python `round(x, 1)` (to-nearest; display only).
pub fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

/// A finite f64 as JSON (null when not representable).
pub fn float(x: f64) -> Json {
    serde_json::Number::from_f64(x).map_or(Json::Null, Json::Number)
}

/// Python `_age(now, then)`: `round(now - then, 1)` for a valid timestamp.
pub fn age(now: f64, then: Option<&Json>) -> Json {
    num_f64(then).map_or(Json::Null, |t| float(round1(now - t)))
}

/// An empty object.
pub fn empty() -> Json {
    Json::Object(Map::new())
}

/// String field as `&str`.
pub fn str_at<'a>(value: &'a Json, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Json::as_str)
}

/// Python `ui_api.encode`: sorted keys, ASCII-only, no NaN, with `<`, `>` and
/// `&` escaped so JSON is inert even if mis-sniffed. Uses the canonical v1
/// writer (compact separators).
pub fn encode(value: &Json) -> Option<Vec<u8>> {
    let proto = spud_proto::Value::try_from(value.clone()).ok()?;
    let text = spud_proto::canonical::to_string(&proto);
    let mut out = Vec::with_capacity(text.len() + 16);
    for b in text.bytes() {
        match b {
            b'<' => out.extend_from_slice(b"\\u003c"),
            b'>' => out.extend_from_slice(b"\\u003e"),
            b'&' => out.extend_from_slice(b"\\u0026"),
            _ => out.push(b),
        }
    }
    Some(out)
}

/// Strict, bounded parse of untrusted JSON into `serde_json::Value`
/// (duplicate keys and NaN/Infinity refused by `spud_proto::strict`).
pub fn strict_parse(raw: &[u8], max_bytes: usize) -> Option<Json> {
    let limits = spud_proto::strict::Limits::with_max_bytes(max_bytes);
    let value = spud_proto::strict::parse(raw, &limits).ok()?;
    Json::try_from(value).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    #[test]
    fn projections_drop_wrong_types() {
        assert_eq!(num(Some(&json!(-1))), Json::Null);
        assert_eq!(num(Some(&json!(true))), Json::Null);
        assert_eq!(num(Some(&json!(2))), json!(2));
        assert_eq!(num(Some(&json!(2.5))), json!(2.5));
        assert_eq!(code(Some(&json!("SECRET ERROR"))), Json::Null);
        assert_eq!(code(Some(&json!("ok_code"))), json!("ok_code"));
        assert_eq!(boolean(Some(&json!(1))), Json::Null);
        assert_eq!(age(100.0, Some(&json!(40))), json!(60.0));
        assert_eq!(age(100.0, Some(&json!("x"))), Json::Null);
    }

    #[test]
    fn encode_is_inert_and_ascii() {
        let raw = encode(&json!({"b": "<img src=x onerror=alert(1)>&", "a": "caf\u{e9}"})).unwrap();
        let text = String::from_utf8(raw.clone()).unwrap();
        assert!(!text.contains('<') && !text.contains('>') && !text.contains('&'));
        assert!(text.is_ascii());
        assert!(text.starts_with("{\"a\""));
        let back: Json = serde_json::from_slice(&raw).unwrap();
        assert_eq!(back["b"], "<img src=x onerror=alert(1)>&");
    }

    #[test]
    fn strict_parse_refuses_duplicates_and_nonfinite() {
        assert!(strict_parse(br#"{"a":1,"a":2}"#, 100).is_none());
        assert!(strict_parse(b"[NaN]", 100).is_none());
        assert!(strict_parse(b"[1]", 2).is_none());
        assert_eq!(strict_parse(b"[1]", 10), Some(json!([1])));
    }

    proptest! {
        #[test]
        fn strict_parse_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = strict_parse(&bytes, 256);
        }

        #[test]
        fn encode_round_trips_strings(s in "\\PC{0,64}") {
            let raw = encode(&json!({"s": s.clone()})).unwrap();
            prop_assert!(raw.is_ascii());
            let back: Json = serde_json::from_slice(&raw).unwrap();
            prop_assert_eq!(back["s"].as_str().unwrap(), s.as_str());
        }
    }
}
