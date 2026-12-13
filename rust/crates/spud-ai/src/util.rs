//! Small helpers that mirror Python type checks on [`Value`] trees.
//!
//! Python's `type(x) is int` excludes `bool`; [`Value`] already keeps bools
//! separate from numbers, so `as_i64` is the exact analogue.

use crate::error::{AiError, AiResult, reject};
use spud_proto::{Map, Value};

/// Python `exact_keys(obj, keys)`: an object whose key set is exactly `keys`
/// (code `unexpected_fields`).
pub fn exact_keys<'a>(value: &'a Value, keys: &[&str]) -> AiResult<&'a Map> {
    let map = value.as_object().ok_or(AiError::rejected("unexpected_fields"))?;
    if map.len() != keys.len() || keys.iter().any(|k| !map.contains_key(*k)) {
        return reject("unexpected_fields");
    }
    Ok(map)
}

/// True when `map` has exactly the keys in `keys` (no error code).
pub fn has_exact_keys(map: &Map, keys: &[&str]) -> bool {
    map.len() == keys.len() && keys.iter().all(|k| map.contains_key(*k))
}

/// String member (`None` if missing or not a string).
pub fn get_str<'a>(map: &'a Map, key: &str) -> Option<&'a str> {
    map.get(key).and_then(Value::as_str)
}

/// `event.get(key)` as a `&Value`, with `Null` for missing (Python `.get` → `None`).
pub fn get_or_null<'a>(map: &'a Map, key: &str) -> &'a Value {
    const NULL: &Value = &Value::Null;
    map.get(key).unwrap_or(NULL)
}

/// Python `type(v) in (int, float) and math.isfinite(v)` as an f64.
pub fn finite_number(value: &Value) -> Option<f64> {
    value.as_number().and_then(|n| n.to_f64_lossy()).filter(|f| f.is_finite())
}

/// Python `type(v) in (int, float) and 0 <= v <= 1` (finite).
pub fn unit_interval(value: &Value) -> Option<f64> {
    finite_number(value).filter(|f| (0.0..=1.0).contains(f))
}

/// Number of Unicode code points (Python `len(str)`).
pub fn char_len(s: &str) -> usize {
    s.chars().count()
}

/// First `max` code points (Python `s[:max]`).
pub fn truncate_chars(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((idx, _)) => s.get(..idx).unwrap_or(s).to_owned(),
        None => s.to_owned(),
    }
}

/// Python `canonical(value)`.
pub fn canonical(value: &Value) -> String {
    spud_proto::canonical::to_string(value)
}

/// Python `digest(value)` as lowercase hex.
pub fn digest(value: &Value) -> String {
    spud_proto::digest::digest_value(value).as_str().to_owned()
}

/// Python `hashlib.sha256(data).hexdigest()`.
pub fn sha256_hex(data: &[u8]) -> String {
    spud_proto::digest::sha256_hex(data).as_str().to_owned()
}

/// `[0-9a-f]{n}`.
pub fn is_lower_hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Build an object value from pairs.
pub fn obj<const N: usize>(pairs: [(&str, Value); N]) -> Value {
    Value::Object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

/// Build a [`Map`] from pairs.
pub fn map<const N: usize>(pairs: [(&str, Value); N]) -> Map {
    pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
}

/// String array value.
pub fn str_array<I: IntoIterator<Item = S>, S: Into<String>>(items: I) -> Value {
    Value::Array(items.into_iter().map(|s| Value::String(s.into())).collect())
}

/// Float value (finite input required; non-finite becomes `null`, never a panic).
pub fn float(v: f64) -> Value {
    Value::from_f64(v).unwrap_or(Value::Null)
}

/// Python `round(x, ndigits)` for the probabilities the d1 gate returns.
///
/// Python rounds the exact binary value half-to-even. Formatting with `{:.N}`
/// in Rust also rounds the exact binary value (ties to even), so parsing the
/// formatted text reproduces Python's result.
pub fn py_round(x: f64, ndigits: usize) -> f64 {
    let text = format!("{x:.ndigits$}");
    text.parse::<f64>().unwrap_or(x)
}

/// Python `int(x)` for a finite JSON number (truncation toward zero).
pub fn py_int(value: &Value) -> Option<i64> {
    let n = value.as_number()?;
    if let Some(i) = n.as_i64() {
        return Some(i);
    }
    let f = n.as_f64()?;
    let t = f.trunc();
    if t >= i64::MIN as f64 && t < i64::MAX as f64 { Some(t as i64) } else { None }
}

/// Python `str(value)` for a string or int (others `None`).
pub fn str_or_int(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) if n.is_integer() => Some(n.to_string()),
        _ => None,
    }
}

/// 32 fresh random bytes from the operating system, for a one-time salt (a sanitized export's
/// pseudonyms). `no_randomness` when the system gives none; never a fixed or reused value.
pub fn fresh_salt() -> AiResult<[u8; 32]> {
    let mut salt = [0_u8; 32];
    getrandom::getrandom(&mut salt).map_err(|_| AiError::rejected("no_randomness"))?;
    Ok(salt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn py_round_matches_python_examples() {
        // round(0.12345, 4) == 0.1235 (binary value is slightly above the tie), round(2.675, 2) == 2.67.
        assert_eq!(py_round(0.12345, 4), 0.1235);
        assert_eq!(py_round(2.675, 2), 2.67);
        assert_eq!(py_round(0.5, 0), 0.0);
        assert_eq!(py_round(1.5, 0), 2.0);
    }

    #[test]
    fn truncate_chars_counts_code_points() {
        assert_eq!(truncate_chars("h\u{e9}llo", 2), "h\u{e9}");
        assert_eq!(truncate_chars("ab", 5), "ab");
    }
}
