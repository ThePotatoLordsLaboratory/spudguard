//! Small helpers that reproduce the Python semantics the ported code relies on
//! (`dict.get(k, {})`, `type(x) is int`, `str(x)`, `==` across int/float/bool,
//! `json.dumps(v, sort_keys=True)`), so decisions stay byte-for-byte compatible.

use spud_proto::{Map, Number, Rejected, Value};
use std::cmp::Ordering;

/// Python raised `TypeError`/`AttributeError`/`KeyError` (not `Rejected`). The
/// collector treats these exactly like other malformed records.
pub const TYPE_ERROR: Rejected = Rejected::new("python_type_error");

static EMPTY: Map = Map::new();

/// The empty map (`{}` default in `d.get(k, {})`).
pub fn empty_map() -> &'static Map {
    &EMPTY
}

/// Python `d.get(k)` treating JSON null as `None`.
pub fn get<'a>(m: &'a Map, key: &str) -> Option<&'a Value> {
    match m.get(key) {
        None | Some(Value::Null) => None,
        Some(v) => Some(v),
    }
}

/// Python `d.get(k, {})` followed by attribute access `.get(...)`: a missing key
/// gives `{}`, a dict is returned, anything else (including `null`) is an
/// `AttributeError` in Python.
pub fn sub<'a>(m: &'a Map, key: &str) -> Result<&'a Map, Rejected> {
    match m.get(key) {
        None => Ok(&EMPTY),
        Some(Value::Object(o)) => Ok(o),
        Some(_) => Err(TYPE_ERROR),
    }
}

/// `type(v) is dict` and `d.get(k)` in one step, `None` when not a dict.
pub fn obj(v: Option<&Value>) -> Option<&Map> {
    match v {
        Some(Value::Object(o)) => Some(o),
        _ => None,
    }
}

/// `type(v) is str`.
pub fn as_str(v: Option<&Value>) -> Option<&str> {
    match v {
        Some(Value::String(s)) => Some(s.as_str()),
        _ => None,
    }
}

/// `type(v) is int` (any size, never bool).
pub fn is_int(v: &Value) -> bool {
    matches!(v, Value::Number(n) if n.is_integer())
}

/// `type(v) in (int, float)` (never bool).
pub fn is_number(v: &Value) -> bool {
    matches!(v, Value::Number(_))
}

/// `type(v) is int and lo <= v <= hi`, returning the value.
pub fn int_in(v: Option<&Value>, lo: i64, hi: i64) -> Option<i64> {
    match v {
        Some(Value::Number(n)) if n.is_integer() => n.as_i64().filter(|i| (lo..=hi).contains(i)),
        _ => None,
    }
}

/// Numeric value of an int or float (big integers become `inf`-free lossy floats;
/// `None` if they overflow).
pub fn num_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.to_f64_lossy(),
        _ => None,
    }
}

/// Python `str(v)` for scalars. Containers yield a marker that never equals
/// any identifier the ported code compares against.
pub fn py_str(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "None".to_owned(),
        Some(Value::Bool(true)) => "True".to_owned(),
        Some(Value::Bool(false)) => "False".to_owned(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(_)) => "[<list>]".to_owned(),
        Some(Value::Object(_)) => "{<dict>}".to_owned(),
    }
}

/// Number of code points (Python `len(str)`).
pub fn char_len(s: &str) -> usize {
    s.chars().count()
}

#[derive(Clone, Copy)]
enum Num<'a> {
    Int(i128),
    Big(&'a str),
    Float(f64),
}

fn num_of(v: &Value) -> Option<Num<'_>> {
    match v {
        Value::Bool(b) => Some(Num::Int(i128::from(*b))),
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                Some(Num::Float(f))
            } else if let Some(i) = n.as_i64() {
                Some(Num::Int(i128::from(i)))
            } else if let Some(u) = n.as_u64() {
                Some(Num::Int(i128::from(u)))
            } else {
                n.as_big_str().map(Num::Big)
            }
        }
        _ => None,
    }
}

fn float_eq_int(f: f64, i: i128) -> bool {
    if f.fract() != 0.0 || !f.is_finite() {
        return false;
    }
    // |i| < 2^127 and f integral; compare exactly when f is in i128 range.
    if f.abs() >= 1.7e38 {
        return false;
    }
    (f as i128) == i
}

/// Python `a == b` (ints, floats and bools compare numerically; dicts and lists
/// element-wise; no cross-type equality otherwise).
pub fn py_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Array(x), Value::Array(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| py_eq(p, q)),
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len() && x.iter().all(|(k, v)| y.get(k).is_some_and(|w| py_eq(v, w)))
        }
        _ => match (num_of(a), num_of(b)) {
            (Some(Num::Int(x)), Some(Num::Int(y))) => x == y,
            (Some(Num::Big(x)), Some(Num::Big(y))) => x == y,
            (Some(Num::Float(x)), Some(Num::Float(y))) => x == y,
            (Some(Num::Float(f)), Some(Num::Int(i))) | (Some(Num::Int(i)), Some(Num::Float(f))) => float_eq_int(f, i),
            // A big integer exceeds every float that could be integral and equal
            // only if the float is huge; such values never occur in our records.
            _ => false,
        },
    }
}

/// Python ordering for two numbers (`None` if either is not a number).
pub fn py_cmp_num(a: &Value, b: &Value) -> Option<Ordering> {
    let (x, y) = (num_of(a)?, num_of(b)?);
    match (x, y) {
        (Num::Int(x), Num::Int(y)) => Some(x.cmp(&y)),
        (Num::Float(x), Num::Float(y)) => x.partial_cmp(&y),
        (Num::Float(x), Num::Int(y)) => x.partial_cmp(&(y as f64)),
        (Num::Int(x), Num::Float(y)) => (x as f64).partial_cmp(&y),
        _ => None,
    }
}

/// `x - y` for two Python numbers, preserving int form when both are ints.
pub fn py_sub(a: &Value, b: &Value) -> Option<Value> {
    match (num_of(a)?, num_of(b)?) {
        (Num::Int(x), Num::Int(y)) => {
            let d = x.checked_sub(y)?;
            Some(Value::Number(Number::from_i128(d)))
        }
        (Num::Float(x), Num::Float(y)) => Value::from_f64(x - y),
        (Num::Float(x), Num::Int(y)) => Value::from_f64(x - y as f64),
        (Num::Int(x), Num::Float(y)) => Value::from_f64(x as f64 - y),
        _ => None,
    }
}

/// Python `json.dumps(v, sort_keys=True)` (default `", "`/`": "` separators,
/// `ensure_ascii=True`). Used where Python stored that form (e.g.
/// `source_routine.event_json`), never for digests.
pub fn dumps_sorted(v: &Value) -> String {
    let mut out = Vec::with_capacity(512);
    write_spaced(v, &mut out);
    // Every byte written is ASCII (ensure_ascii escapes the rest).
    String::from_utf8_lossy(&out).into_owned()
}

fn write_spaced(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.extend_from_slice(b", ");
                }
                write_spaced(item, out);
            }
            out.push(b']');
        }
        Value::Object(map) => {
            out.push(b'{');
            for (i, (k, item)) in map.iter().enumerate() {
                if i > 0 {
                    out.extend_from_slice(b", ");
                }
                spud_proto::canonical::write_string(k, out);
                out.extend_from_slice(b": ");
                write_spaced(item, out);
            }
            out.push(b'}');
        }
        scalar => spud_proto::canonical::write_value(scalar, out),
    }
}

/// Python `str.isspace()` / `re` `\s` for `str` patterns (Unicode 16 table).
pub fn is_py_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n'
            | '\u{0b}'
            | '\u{0c}'
            | '\r'
            | '\u{1c}'..='\u{1f}'
            | ' '
            | '\u{85}'
            | '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
    )
}

/// Regex character-class body for Python `\s` (use inside `[...]`).
pub const PY_SPACE_CLASS: &str =
    r"\t\n\x0B\x0C\r\x1C-\x1F \x{85}\x{A0}\x{1680}\x{2000}-\x{200A}\x{2028}\x{2029}\x{202F}\x{205F}\x{3000}";

/// Python `$` without MULTILINE: end of text, or just before a final `\n`.
/// Returns the text with at most one trailing newline removed when that
/// newline is the last character.
pub fn strip_final_newline(s: &str) -> &str {
    s.strip_suffix('\n').unwrap_or(s)
}

/// `type(v) is str and re.fullmatch(r'[0-9a-f]{n}', v)`.
pub fn is_lower_hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `re.fullmatch(r'[A-Za-z0-9_.:-]{1,max}', s)`.
pub fn is_token(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

/// `re.fullmatch(r'[0-9]{lo,hi}', s)` (ASCII digits).
pub fn is_digits(s: &str, lo: usize, hi: usize) -> bool {
    (lo..=hi).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

/// Keys of a map as a sorted list of `&str` (for exact-key checks).
pub fn has_exact_keys(m: &Map, keys: &[&str]) -> bool {
    m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k))
}

/// Python `round(x, 3)` for a float (correct decimal rounding, ties to even
/// on the exact binary value), or the int unchanged.
pub fn round3(v: &Value) -> Option<Value> {
    match v {
        Value::Number(n) if n.is_integer() => Some(v.clone()),
        Value::Number(n) => {
            let x = n.as_f64()?;
            Value::from_f64(round3_f64(x))
        }
        _ => None,
    }
}

/// Python `round(x, 3)` on a finite float.
pub fn round3_f64(x: f64) -> f64 {
    if !x.is_finite() {
        return x;
    }
    // Exact ties at 3 decimals are exactly the floats q/16 with q odd.
    let s = x * 16.0;
    let text = if s.fract() == 0.0 && s.abs() < 9.0e15 && (s as i64) % 2 != 0 {
        // x*1000 = 62.5*q: choose the even neighbour.
        let scaled = x * 1000.0; // exact: q*62.5 is representable
        let lo = scaled.floor();
        let pick = if (lo as i64) % 2 == 0 { lo } else { lo + 1.0 };
        format!("{}e-3", pick as i64)
    } else {
        format!("{x:.3}")
    };
    text.parse::<f64>().unwrap_or(x)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round3_matches_python_ties_and_ordinary_values() {
        // python3: round(0.0625,3)=0.062 round(0.1875,3)=0.188 round(2.0625,3)=2.062 round(1.0005,3)=1.0
        assert_eq!(round3_f64(0.0625), 0.062);
        assert_eq!(round3_f64(0.1875), 0.188);
        assert_eq!(round3_f64(2.0625), 2.062);
        assert_eq!(round3_f64(1.0005), 1.0);
        assert_eq!(round3_f64(-0.0625), -0.062);
        assert_eq!(round3_f64(299.9999), 300.0);
        assert_eq!(round3(&Value::from(5)), Some(Value::from(5)));
    }

    #[test]
    fn py_eq_numeric_cross_type() {
        assert!(py_eq(&Value::from(1), &Value::from_f64(1.0).unwrap()));
        assert!(py_eq(&Value::Bool(true), &Value::from(1)));
        assert!(!py_eq(&Value::from(1), &Value::from("1")));
        assert!(!py_eq(&Value::from_f64(1.5).unwrap(), &Value::from(1)));
    }

    #[test]
    fn dumps_sorted_matches_python_default_separators() {
        let v = spud_proto::strict::parse(br#"{"b":[1,2.5,"\u00e9"],"a":{"x":null}}"#, &Default::default()).unwrap();
        assert_eq!(dumps_sorted(&v), r#"{"a": {"x": null}, "b": [1, 2.5, "\u00e9"]}"#);
    }
}
