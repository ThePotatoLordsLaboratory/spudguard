//! Canonical JSON.
//!
//! **v1** is byte-identical to the Python reference (`defense.py:27`):
//!
//! ```python
//! json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
//! ```
//!
//! with Python's default `ensure_ascii=True`: everything outside printable ASCII
//! (0x20..=0x7e) is escaped as lowercase `\uXXXX` (astral code points as a UTF-16
//! surrogate pair), `\b \f \n \r \t \" \\` use their short escapes, and `/` is
//! not escaped. Floats use Python `repr()` (shortest round-trip digits, `1e+16`,
//! `1e-05`, `-0.0`, `100.0`); integers print in full.
//!
//! Non-finite floats cannot exist in a [`Value`], so the v1 writer is infallible.
//! Typed values go through [`to_vec_serialize`], which fails on NaN/Infinity
//! (Python `allow_nan=False`) and on non-string map keys.
//!
//! **v2** ([`v2`]) is a bounded strict subset for wire/IPC: i64 integers only (no
//! floats), mandatory top-level `"schema"` string, depth <= 16, bounded field and
//! element counts, and a byte cap. Its bytes are produced by the v1 writer, so
//! Python produces identical bytes for any v2 value.

use crate::value::{Map, N, Number, Value};
use serde::Serialize;

/// Append the canonical v1 encoding of `value` to `out`.
pub fn write_value(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => write_number(n, out),
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_value(item, out);
            }
            out.push(b']');
        }
        Value::Object(map) => write_object(map, out),
    }
}

fn write_object(map: &Map, out: &mut Vec<u8>) {
    out.push(b'{');
    for (i, (k, v)) in map.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        write_string(k, out);
        out.push(b':');
        write_value(v, out);
    }
    out.push(b'}');
}

fn write_number(n: &Number, out: &mut Vec<u8>) {
    match &n.0 {
        N::I(i) => out.extend_from_slice(i.to_string().as_bytes()),
        N::U(u) => out.extend_from_slice(u.to_string().as_bytes()),
        N::Big(s) => out.extend_from_slice(s.as_bytes()),
        N::F(f) => out.extend_from_slice(python_float_repr(*f).as_bytes()),
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn push_u_escape(out: &mut Vec<u8>, unit: u16) {
    out.extend_from_slice(b"\\u");
    for shift in [12u16, 8, 4, 0] {
        let nibble = usize::from((unit >> shift) & 0xf);
        out.push(HEX.get(nibble).copied().unwrap_or(b'0'));
    }
}

/// Append a JSON string literal with Python `ensure_ascii=True` escaping.
pub fn write_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{08}' => out.extend_from_slice(b"\\b"),
            '\u{0c}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            ' '..='~' => out.push(c as u8),
            _ => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    push_u_escape(out, *unit);
                }
            }
        }
    }
    out.push(b'"');
}

/// Canonical v1 bytes of a [`Value`].
pub fn to_vec(value: &Value) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    write_value(value, &mut out);
    out
}

/// Canonical v1 text of a [`Value`] (always ASCII).
pub fn to_string(value: &Value) -> String {
    // The writer only emits ASCII, so this conversion cannot fail; fall back to
    // a lossy conversion rather than panicking if that invariant were broken.
    match String::from_utf8(to_vec(value)) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    }
}

/// Canonical v1 bytes of any `Serialize` value (Python `canonical(x).encode()`).
pub fn to_vec_serialize<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, crate::ser::SerError> {
    Ok(to_vec(&crate::ser::to_value(value)?))
}

/// Canonical v1 text of any `Serialize` value.
pub fn to_string_serialize<T: Serialize + ?Sized>(value: &T) -> Result<String, crate::ser::SerError> {
    Ok(to_string(&crate::ser::to_value(value)?))
}

/// Python `repr(float)` for a finite float (`float_repr_style == 'short'`).
///
/// Shortest round-trip digits; scientific notation when the decimal exponent
/// is < -4 or >= 16, with a signed, at-least-two-digit exponent; otherwise
/// fixed notation that always has a fractional part (`100.0`).
/// Non-finite input returns Python's spellings (`nan`, `inf`, `-inf`), which
/// can never appear in canonical JSON (a [`Value`] cannot hold them).
pub fn python_float_repr(x: f64) -> String {
    if x.is_nan() {
        return "nan".to_owned();
    }
    if x.is_infinite() {
        return if x > 0.0 { "inf".to_owned() } else { "-inf".to_owned() };
    }
    if x == 0.0 {
        return if x.is_sign_negative() { "-0.0".to_owned() } else { "0.0".to_owned() };
    }
    // Rust's `{:e}` gives the shortest round-trip digits, e.g. "-1.2345e-7", "1e16".
    let sci = format!("{x:e}");
    let (negative, body) = match sci.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, sci.as_str()),
    };
    let (mantissa, exp_text) = body.split_once('e').unwrap_or((body, "0"));
    let exp: i32 = exp_text.parse().unwrap_or(0);
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let digits = digits.trim_end_matches('0');
    let digits = if digits.is_empty() { "0" } else { digits };
    // Rust breaks exact decimal ties between two equally short candidates
    // upward; Python's dtoa (mode 0) breaks them to the even last digit.
    let (digits, exp) = match tie_to_even(x.abs(), digits, exp) {
        Some((d, e)) => (d, e),
        None => (digits.to_owned(), exp),
    };
    let digits = digits.as_str();
    let ndigits = i32::try_from(digits.len()).unwrap_or(i32::MAX);
    // x = 0.d1d2...dn * 10^decpt
    let decpt = exp.saturating_add(1);
    let mut out = String::with_capacity(32);
    if negative {
        out.push('-');
    }
    if decpt <= -4 || decpt > 16 {
        let mut chars = digits.chars();
        if let Some(first) = chars.next() {
            out.push(first);
        }
        let rest: String = chars.collect();
        if !rest.is_empty() {
            out.push('.');
            out.push_str(&rest);
        }
        let e = decpt.saturating_sub(1);
        out.push('e');
        out.push(if e < 0 { '-' } else { '+' });
        let mag = e.unsigned_abs();
        if mag < 10 {
            out.push('0');
        }
        out.push_str(&mag.to_string());
    } else if decpt <= 0 {
        out.push_str("0.");
        for _ in 0..decpt.unsigned_abs() {
            out.push('0');
        }
        out.push_str(digits);
    } else if decpt >= ndigits {
        out.push_str(digits);
        for _ in 0..(decpt.saturating_sub(ndigits)) {
            out.push('0');
        }
        out.push_str(".0");
    } else {
        let split = usize::try_from(decpt).unwrap_or(0);
        let (int_part, frac_part) = digits.split_at(split.min(digits.len()));
        out.push_str(int_part);
        out.push('.');
        out.push_str(frac_part);
    }
    out
}

/// Exact significant decimal digits of a positive finite `x` and the decimal
/// exponent of the last digit (`x == digits * 10^exp`), when the expansion is
/// short enough to matter for tie-breaking; `None` otherwise.
fn exact_decimal(x: f64) -> Option<(Vec<u8>, i32)> {
    let bits = x.to_bits();
    let biased = i32::try_from((bits >> 52) & 0x7ff).ok()?;
    let fraction = bits & ((1u64 << 52) - 1);
    let (mut m, mut k) = if biased == 0 { (fraction, -1074) } else { (fraction | (1u64 << 52), biased - 1075) };
    if m == 0 {
        return None;
    }
    while m & 1 == 0 {
        m >>= 1;
        k += 1;
    }
    // Ties need an exact expansion of at most 18 significant digits, which
    // is impossible outside this exponent window (see tests/vectors).
    if !(-64..=128).contains(&k) {
        return None;
    }
    // Little-endian decimal digits of m.
    let mut digs: Vec<u8> = m.to_string().bytes().rev().map(|b| b - b'0').collect();
    let (factor, times, mut exp10) = if k >= 0 { (2u8, k, 0i32) } else { (5u8, -k, k) };
    for _ in 0..times {
        let mut carry = 0u8;
        for d in &mut digs {
            let v = *d * factor + carry;
            *d = v % 10;
            carry = v / 10;
        }
        if carry > 0 {
            digs.push(carry);
        }
    }
    // Strip trailing zeros (low-order digits).
    while digs.len() > 1 && digs.first() == Some(&0) {
        digs.remove(0);
        exp10 += 1;
    }
    digs.reverse();
    Some((digs, exp10))
}

/// If `x` lies exactly halfway between two shortest candidates of
/// `digits.len()` digits, return the even candidate (Python's choice) as
/// `(digits, scientific exponent)`, provided it round-trips to `x`.
fn tie_to_even(x: f64, digits: &str, sci_exp: i32) -> Option<(String, i32)> {
    let n = digits.len();
    // Ties are only possible at 16+ significant digits (see tests/vectors).
    if n < 15 {
        return None;
    }
    let last = digits.bytes().last()?;
    if (last - b'0').is_multiple_of(2) {
        return None;
    }
    let (exact, exact_last_exp) = exact_decimal(x)?;
    let n_i32 = i32::try_from(n).ok()?;
    let shortest_last_exp = sci_exp - (n_i32 - 1);
    if exact.len() != n + 1 || exact.last() != Some(&5) || exact_last_exp != shortest_last_exp - 1 {
        return None;
    }
    // Lower candidate = exact truncated to n digits; upper = lower + 1.
    let lower: Vec<u8> = exact.get(..n)?.to_vec();
    let mut upper = lower.clone();
    let mut i = upper.len();
    loop {
        if i == 0 {
            upper.insert(0, 1);
            break;
        }
        i -= 1;
        let d = upper.get_mut(i)?;
        if *d == 9 {
            *d = 0;
        } else {
            *d += 1;
            break;
        }
    }
    let to_text = |d: &[u8]| d.iter().map(|b| char::from(b'0' + b)).collect::<String>();
    let given = digits.as_bytes().iter().map(|b| b - b'0').collect::<Vec<u8>>();
    let (alt, alt_exp) = if given == lower {
        let carried = upper.len() > n;
        (upper, if carried { sci_exp + 1 } else { sci_exp })
    } else if given == upper.get(..n)? && upper.len() == n {
        (lower, sci_exp)
    } else {
        return None;
    };
    let mut alt_text = to_text(&alt);
    while alt_text.len() > 1 && alt_text.ends_with('0') {
        alt_text.pop();
    }
    if alt_text.bytes().last().is_none_or(|b| !(b - b'0').is_multiple_of(2)) {
        return None;
    }
    // Only switch if the even candidate also round-trips (asymmetric
    // intervals at powers of two can exclude one side).
    let candidate = format!("{}e{}", alt_text, alt_exp - (i32::try_from(alt_text.len()).ok()? - 1));
    let parsed: f64 = candidate.parse().ok()?;
    (parsed == x).then_some((alt_text, alt_exp))
}

/// Bounded canonical JSON v2 (wire and IPC).
pub mod v2 {
    use super::*;
    use crate::strict::{self, Limits};

    /// Hard maximum depth for v2 (RUST-AND-REA-PROGRAM.md 3.6.4).
    pub const MAX_DEPTH: usize = 16;
    /// Default byte cap (equal to the wire frame cap).
    pub const DEFAULT_MAX_BYTES: usize = crate::frame::MAX_FRAME_BYTES;
    /// Maximum length of the `schema` string.
    pub const MAX_SCHEMA_LEN: usize = 128;

    /// v2 limits. `max_depth` is clamped to [`MAX_DEPTH`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct V2Limits {
        /// Maximum encoded size in bytes.
        pub max_bytes: usize,
        /// Maximum container nesting (top-level object = 1).
        pub max_depth: usize,
        /// Maximum members in any one object.
        pub max_object_fields: usize,
        /// Maximum elements in any one array.
        pub max_array_len: usize,
        /// Maximum bytes in any one string.
        pub max_string_bytes: usize,
    }

    impl Default for V2Limits {
        fn default() -> Self {
            V2Limits {
                max_bytes: DEFAULT_MAX_BYTES,
                max_depth: MAX_DEPTH,
                max_object_fields: 256,
                max_array_len: 4096,
                max_string_bytes: 64 * 1024,
            }
        }
    }

    /// Why a value is not valid v2.
    #[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
    pub enum V2Error {
        /// Top level is not an object with a non-empty `schema` string.
        #[error("v2_schema_required")]
        SchemaRequired,
        /// A float appeared (v2 is integers only; times are i64 milliseconds).
        #[error("v2_float_not_allowed")]
        Float,
        /// An integer outside i64.
        #[error("v2_integer_range")]
        IntegerRange,
        /// Nesting deeper than the limit.
        #[error("v2_too_deep")]
        TooDeep,
        /// Too many fields, elements, or string bytes.
        #[error("v2_budget")]
        Budget,
        /// Encoded size above the cap.
        #[error("v2_too_large")]
        TooLarge,
        /// Strict parse failure.
        #[error("{0}")]
        Parse(#[from] strict::ParseError),
        /// Serialization failure.
        #[error("{0}")]
        Ser(#[from] crate::ser::SerError),
        /// Typed decoding failure.
        #[error("{0}")]
        De(#[from] crate::de::DeError),
    }

    impl V2Error {
        /// Stable code for logs (never contains untrusted text).
        pub fn code(&self) -> &'static str {
            match self {
                V2Error::SchemaRequired => "v2_schema_required",
                V2Error::Float => "v2_float_not_allowed",
                V2Error::IntegerRange => "v2_integer_range",
                V2Error::TooDeep => "v2_too_deep",
                V2Error::Budget => "v2_budget",
                V2Error::TooLarge => "v2_too_large",
                V2Error::Parse(e) => e.code(),
                V2Error::Ser(e) => e.code(),
                V2Error::De(e) => e.code(),
            }
        }
    }

    /// The `schema` value of a v2 document.
    pub fn schema_of(value: &Value) -> Option<&str> {
        value.get("schema").and_then(Value::as_str)
    }

    /// Check that `value` is valid v2 under `limits` (size is checked by the writers).
    pub fn validate(value: &Value, limits: &V2Limits) -> Result<(), V2Error> {
        match schema_of(value) {
            Some(s) if !s.is_empty() && s.len() <= MAX_SCHEMA_LEN => {}
            _ => return Err(V2Error::SchemaRequired),
        }
        check(value, 0, limits)
    }

    fn check(value: &Value, depth: usize, limits: &V2Limits) -> Result<(), V2Error> {
        let max_depth = limits.max_depth.min(MAX_DEPTH);
        match value {
            Value::Number(n) => {
                if n.is_f64() {
                    Err(V2Error::Float)
                } else if n.as_i64().is_none() {
                    Err(V2Error::IntegerRange)
                } else {
                    Ok(())
                }
            }
            Value::String(s) => {
                if s.len() > limits.max_string_bytes {
                    Err(V2Error::Budget)
                } else {
                    Ok(())
                }
            }
            Value::Array(items) => {
                let depth = depth.saturating_add(1);
                if depth > max_depth {
                    return Err(V2Error::TooDeep);
                }
                if items.len() > limits.max_array_len {
                    return Err(V2Error::Budget);
                }
                items.iter().try_for_each(|v| check(v, depth, limits))
            }
            Value::Object(map) => {
                let depth = depth.saturating_add(1);
                if depth > max_depth {
                    return Err(V2Error::TooDeep);
                }
                if map.len() > limits.max_object_fields {
                    return Err(V2Error::Budget);
                }
                for (k, v) in map {
                    if k.len() > limits.max_string_bytes {
                        return Err(V2Error::Budget);
                    }
                    check(v, depth, limits)?;
                }
                Ok(())
            }
            Value::Null | Value::Bool(_) => Ok(()),
        }
    }

    /// Validate and encode a v2 value.
    pub fn to_vec(value: &Value, limits: &V2Limits) -> Result<Vec<u8>, V2Error> {
        validate(value, limits)?;
        let bytes = super::to_vec(value);
        if bytes.len() > limits.max_bytes {
            return Err(V2Error::TooLarge);
        }
        Ok(bytes)
    }

    /// Validate and encode a typed v2 value.
    pub fn to_vec_serialize<T: Serialize + ?Sized>(value: &T, limits: &V2Limits) -> Result<Vec<u8>, V2Error> {
        to_vec(&crate::ser::to_value(value)?, limits)
    }

    /// Strict-parse and validate a v2 document.
    pub fn parse(bytes: &[u8], limits: &V2Limits) -> Result<Value, V2Error> {
        if bytes.len() > limits.max_bytes {
            return Err(V2Error::TooLarge);
        }
        let parse_limits = Limits {
            max_bytes: limits.max_bytes,
            max_depth: limits.max_depth.min(MAX_DEPTH),
            max_string_bytes: limits.max_string_bytes,
            max_container_items: limits.max_object_fields.max(limits.max_array_len),
            max_total_values: Limits::default().max_total_values,
            allow_floats: false,
        };
        let value = strict::parse(bytes, &parse_limits)?;
        validate(&value, limits)?;
        Ok(value)
    }

    /// Strict-parse, validate and decode a typed v2 document.
    pub fn from_slice<T: serde::de::DeserializeOwned>(bytes: &[u8], limits: &V2Limits) -> Result<T, V2Error> {
        Ok(crate::de::from_value(parse(bytes, limits)?)?)
    }
}
