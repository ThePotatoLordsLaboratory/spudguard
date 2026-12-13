//! The JSON value model used by canonical JSON v1/v2 and the strict parser.
//!
//! Unlike `serde_json::Value`, this model:
//! - keeps Python's int/float distinction exactly (`1` and `1.0` are different
//!   values and serialize differently, as in Python `canonical()`),
//! - carries arbitrary-size integers (up to Python's 4300-digit `int()` limit)
//!   so legacy records can be re-hashed byte-identically,
//! - can only hold finite floats (NaN/Infinity are unrepresentable),
//! - stores objects in code-point key order (`BTreeMap<String, _>`), which is
//!   exactly Python's `sort_keys=True` order.

use std::collections::BTreeMap;
use std::fmt;

/// JSON object map, sorted by key code point (== UTF-8 byte order).
pub type Map = BTreeMap<String, Value>;

/// Python's default `sys.int_info.default_max_str_digits` (3.11+): `json.loads`
/// refuses integer literals with more digits than this.
pub const MAX_INT_DIGITS: usize = 4300;

/// Marker newtype name used to carry big integers through serde without loss.
pub(crate) const BIGINT_TOKEN: &str = "$spud_proto::private::BigInt";

/// A JSON value. See the module docs for how it differs from `serde_json::Value`.
#[derive(Clone, Debug, PartialEq, Default)]
pub enum Value {
    /// `null`
    #[default]
    Null,
    /// `true` / `false`
    Bool(bool),
    /// Integer or finite float.
    Number(Number),
    /// Unicode string (never contains lone surrogates).
    String(String),
    /// Array.
    Array(Vec<Value>),
    /// Object with unique keys in code-point order.
    Object(Map),
}

/// A JSON number: an integer of any size (Python `int`) or a finite `f64` (Python `float`).
#[derive(Clone, PartialEq)]
pub struct Number(pub(crate) N);

#[derive(Clone, PartialEq)]
pub(crate) enum N {
    /// Fits in i64.
    I(i64),
    /// Greater than i64::MAX, fits in u64.
    U(u64),
    /// Outside i64/u64 range; normalized decimal (`-?[1-9][0-9]*`), at most MAX_INT_DIGITS digits.
    Big(Box<str>),
    /// Finite float.
    F(f64),
}

/// Sign and digits of a JSON integer literal, after the checks every
/// integer literal must pass (shared by `parse_integer` and `check_integer`).
fn integer_digits(text: &str) -> Result<(bool, &str), NumberError> {
    let (neg, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(NumberError::InvalidInteger);
    }
    if digits.len() > 1 && digits.starts_with('0') {
        return Err(NumberError::InvalidInteger);
    }
    if digits.len() > MAX_INT_DIGITS {
        return Err(NumberError::TooManyDigits);
    }
    Ok((neg, digits))
}

/// Error building a [`Number`] from text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NumberError {
    /// Not a normalized decimal integer.
    #[error("invalid_integer")]
    InvalidInteger,
    /// More digits than Python's int limit.
    #[error("json_integer_too_long")]
    TooManyDigits,
    /// NaN or infinity.
    #[error("nonfinite_json")]
    NonFinite,
}

impl Number {
    /// Integer from i64.
    pub const fn from_i64(v: i64) -> Self {
        Number(N::I(v))
    }

    /// Integer from u64.
    pub fn from_u64(v: u64) -> Self {
        match i64::try_from(v) {
            Ok(i) => Number(N::I(i)),
            Err(_) => Number(N::U(v)),
        }
    }

    /// Integer from i128 (large values become big integers).
    pub fn from_i128(v: i128) -> Self {
        if let Ok(i) = i64::try_from(v) {
            Number(N::I(i))
        } else if let Ok(u) = u64::try_from(v) {
            Number(N::U(u))
        } else {
            Number(N::Big(v.to_string().into_boxed_str()))
        }
    }

    /// Integer from u128 (large values become big integers).
    pub fn from_u128(v: u128) -> Self {
        if let Ok(u) = u64::try_from(v) {
            Self::from_u64(u)
        } else {
            Number(N::Big(v.to_string().into_boxed_str()))
        }
    }

    /// Float; `None` if not finite. `-0.0` is preserved (Python prints `-0.0`).
    pub fn from_f64(v: f64) -> Option<Self> {
        v.is_finite().then_some(Number(N::F(v)))
    }

    /// Parse a JSON integer literal (`-?(0|[1-9][0-9]*)`), any size up to
    /// [`MAX_INT_DIGITS`] digits. `-0` is the integer 0, as in Python.
    pub fn parse_integer(text: &str) -> Result<Self, NumberError> {
        let (neg, digits) = integer_digits(text)?;
        if digits.len() <= 38 {
            // Fits in i128 comfortably (i128 max has 39 digits).
            let parsed: i128 = digits.parse().map_err(|_| NumberError::InvalidInteger)?;
            return Ok(Self::from_i128(if neg { -parsed } else { parsed }));
        }
        if digits == "0" {
            return Ok(Number(N::I(0)));
        }
        let mut s = String::with_capacity(digits.len().saturating_add(1));
        if neg {
            s.push('-');
        }
        s.push_str(digits);
        Ok(Number(N::Big(s.into_boxed_str())))
    }

    /// The checks of [`Number::parse_integer`] without building the number
    /// (no allocation): `Ok` exactly when `parse_integer` returns `Ok`, and
    /// the same error otherwise.
    pub(crate) fn check_integer(text: &str) -> Result<(), NumberError> {
        let (_, digits) = integer_digits(text)?;
        if digits.len() <= 38 {
            digits.parse::<i128>().map_err(|_| NumberError::InvalidInteger)?;
        }
        Ok(())
    }

    /// True for integers (any size).
    pub fn is_integer(&self) -> bool {
        !matches!(self.0, N::F(_))
    }

    /// True for floats.
    pub fn is_f64(&self) -> bool {
        matches!(self.0, N::F(_))
    }

    /// True for integers outside the i64/u64 range.
    pub fn is_big(&self) -> bool {
        matches!(self.0, N::Big(_))
    }

    /// The integer as i64, if it is an integer in range.
    pub fn as_i64(&self) -> Option<i64> {
        match self.0 {
            N::I(i) => Some(i),
            _ => None,
        }
    }

    /// The integer as u64, if it is a non-negative integer in range.
    pub fn as_u64(&self) -> Option<u64> {
        match self.0 {
            N::I(i) => u64::try_from(i).ok(),
            N::U(u) => Some(u),
            _ => None,
        }
    }

    /// The float, if this is a float (integers return `None`; see [`Number::to_f64_lossy`]).
    pub fn as_f64(&self) -> Option<f64> {
        match self.0 {
            N::F(f) => Some(f),
            _ => None,
        }
    }

    /// Any number as f64, like Python `float(x)` for `type(x) in (int, float)`.
    /// Big integers that overflow f64 return `None`.
    pub fn to_f64_lossy(&self) -> Option<f64> {
        match &self.0 {
            N::I(i) => Some(*i as f64),
            N::U(u) => Some(*u as f64),
            N::Big(s) => s.parse::<f64>().ok().filter(|f| f.is_finite()),
            N::F(f) => Some(*f),
        }
    }

    /// Decimal text of a big integer (only for [`Number::is_big`] values).
    pub fn as_big_str(&self) -> Option<&str> {
        match &self.0 {
            N::Big(s) => Some(s),
            _ => None,
        }
    }
}

impl fmt::Debug for Number {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            N::I(i) => write!(f, "Int({i})"),
            N::U(u) => write!(f, "Int({u})"),
            N::Big(s) => write!(f, "Int({s})"),
            N::F(x) => write!(f, "Float({})", crate::canonical::python_float_repr(*x)),
        }
    }
}

impl fmt::Display for Number {
    /// Python `repr()` of the number (the canonical JSON spelling).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            N::I(i) => write!(f, "{i}"),
            N::U(u) => write!(f, "{u}"),
            N::Big(s) => f.write_str(s),
            N::F(x) => f.write_str(&crate::canonical::python_float_repr(*x)),
        }
    }
}

impl Value {
    /// Python-style type name, for error codes and diagnostics.
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Null => "null",
            Value::Bool(_) => "bool",
            Value::Number(n) if n.is_integer() => "int",
            Value::Number(_) => "float",
            Value::String(_) => "str",
            Value::Array(_) => "list",
            Value::Object(_) => "dict",
        }
    }

    /// `true` for `null`.
    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }

    /// The bool, if this is a bool.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// The string, if this is a string.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    /// The number, if this is a number.
    pub fn as_number(&self) -> Option<&Number> {
        match self {
            Value::Number(n) => Some(n),
            _ => None,
        }
    }

    /// The integer as i64 (Python `type(x) is int` and in range). Bools are NOT ints here.
    pub fn as_i64(&self) -> Option<i64> {
        self.as_number().and_then(Number::as_i64)
    }

    /// The integer as u64.
    pub fn as_u64(&self) -> Option<u64> {
        self.as_number().and_then(Number::as_u64)
    }

    /// The float (only for float values).
    pub fn as_f64(&self) -> Option<f64> {
        self.as_number().and_then(Number::as_f64)
    }

    /// The array, if this is an array.
    pub fn as_array(&self) -> Option<&Vec<Value>> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }

    /// The object, if this is an object.
    pub fn as_object(&self) -> Option<&Map> {
        match self {
            Value::Object(m) => Some(m),
            _ => None,
        }
    }

    /// Mutable object access.
    pub fn as_object_mut(&mut self) -> Option<&mut Map> {
        match self {
            Value::Object(m) => Some(m),
            _ => None,
        }
    }

    /// Object member lookup (`None` for non-objects or missing keys).
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_object().and_then(|m| m.get(key))
    }

    /// Nesting depth (scalars are 0, `[]`/`{}` are 1).
    pub fn depth(&self) -> usize {
        match self {
            Value::Array(a) => 1usize.saturating_add(a.iter().map(Value::depth).max().unwrap_or(0)),
            Value::Object(m) => 1usize.saturating_add(m.values().map(Value::depth).max().unwrap_or(0)),
            _ => 0,
        }
    }

    /// Python `canonical(value)` text. See [`crate::canonical`].
    pub fn to_canonical_string(&self) -> String {
        crate::canonical::to_string(self)
    }
}

impl fmt::Display for Value {
    /// Canonical v1 JSON text.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&crate::canonical::to_string(self))
    }
}

macro_rules! from_int {
    ($($t:ty),*) => {$(
        impl From<$t> for Number {
            fn from(v: $t) -> Self { Number::from_i128(i128::from(v)) }
        }
        impl From<$t> for Value {
            fn from(v: $t) -> Self { Value::Number(Number::from(v)) }
        }
    )*};
}
from_int!(i8, i16, i32, i64, u8, u16, u32, u64);

impl From<usize> for Value {
    fn from(v: usize) -> Self {
        Value::Number(Number::from_u128(v as u128))
    }
}

impl From<bool> for Value {
    fn from(v: bool) -> Self {
        Value::Bool(v)
    }
}

impl From<&str> for Value {
    fn from(v: &str) -> Self {
        Value::String(v.to_owned())
    }
}

impl From<String> for Value {
    fn from(v: String) -> Self {
        Value::String(v)
    }
}

impl From<Number> for Value {
    fn from(v: Number) -> Self {
        Value::Number(v)
    }
}

impl From<Map> for Value {
    fn from(v: Map) -> Self {
        Value::Object(v)
    }
}

impl From<Vec<Value>> for Value {
    fn from(v: Vec<Value>) -> Self {
        Value::Array(v)
    }
}

impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(v: Option<T>) -> Self {
        v.map_or(Value::Null, Into::into)
    }
}

impl Value {
    /// Float value; `None` (not a panic) for NaN/infinity.
    pub fn from_f64(v: f64) -> Option<Value> {
        Number::from_f64(v).map(Value::Number)
    }
}

/// Build a [`Map`] from `(key, value)` pairs; later duplicates replace earlier ones.
pub fn map_of<K: Into<String>, V: Into<Value>>(pairs: impl IntoIterator<Item = (K, V)>) -> Map {
    pairs.into_iter().map(|(k, v)| (k.into(), v.into())).collect()
}

// ----------------------------------------------------------------------------
// serde integration for Value itself
// ----------------------------------------------------------------------------

impl serde::Serialize for Value {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{SerializeMap, SerializeSeq};
        match self {
            Value::Null => s.serialize_unit(),
            Value::Bool(b) => s.serialize_bool(*b),
            Value::Number(n) => n.serialize(s),
            Value::String(v) => s.serialize_str(v),
            Value::Array(a) => {
                let mut seq = s.serialize_seq(Some(a.len()))?;
                for v in a {
                    seq.serialize_element(v)?;
                }
                seq.end()
            }
            Value::Object(m) => {
                let mut map = s.serialize_map(Some(m.len()))?;
                for (k, v) in m {
                    map.serialize_entry(k, v)?;
                }
                map.end()
            }
        }
    }
}

impl serde::Serialize for Number {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match &self.0 {
            N::I(i) => s.serialize_i64(*i),
            N::U(u) => s.serialize_u64(*u),
            N::F(f) => s.serialize_f64(*f),
            // Our own serializer recognizes the token; other formats see a string.
            N::Big(b) => s.serialize_newtype_struct(BIGINT_TOKEN, &**b),
        }
    }
}

struct ValueVisitor;

impl<'de> serde::de::Visitor<'de> for ValueVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(Number::from_i64(v)))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(Number::from_u64(v)))
    }
    fn visit_i128<E>(self, v: i128) -> Result<Value, E> {
        Ok(Value::Number(Number::from_i128(v)))
    }
    fn visit_u128<E>(self, v: u128) -> Result<Value, E> {
        Ok(Value::Number(Number::from_u128(v)))
    }
    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Value, E> {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("nonfinite_json"))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_some<D: serde::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        serde::Deserialize::deserialize(d)
    }
    fn visit_newtype_struct<D: serde::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        // Only spud_proto's own deserializer produces newtype structs from
        // `deserialize_any`, and only for big integers.
        let text: String = serde::Deserialize::deserialize(d)?;
        Number::parse_integer(&text)
            .map(Value::Number)
            .map_err(|e| serde::de::Error::custom(e.to_string()))
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(4096));
        while let Some(v) = seq.next_element()? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(k) = map.next_key::<String>()? {
            if out.contains_key(&k) {
                return Err(serde::de::Error::custom("duplicate_json_key"));
            }
            let v: Value = map.next_value()?;
            out.insert(k, v);
        }
        Ok(Value::Object(out))
    }
}

impl<'de> serde::Deserialize<'de> for Value {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Value, D::Error> {
        d.deserialize_any(ValueVisitor)
    }
}

impl<'de> serde::Deserialize<'de> for Number {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Number, D::Error> {
        match d.deserialize_any(ValueVisitor)? {
            Value::Number(n) => Ok(n),
            other => Err(serde::de::Error::custom(format!(
                "invalid type: {}, expected number",
                other.type_name()
            ))),
        }
    }
}

// ----------------------------------------------------------------------------
// Optional serde_json interop
// ----------------------------------------------------------------------------

#[cfg(feature = "serde-json")]
mod json_interop {
    use super::{Map, Number, Value};

    /// Error converting a `serde_json::Value` (only possible for numbers that
    /// serde_json could not represent exactly).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
    #[error("unrepresentable_number")]
    pub struct InteropError;

    impl TryFrom<serde_json::Value> for Value {
        type Error = InteropError;
        fn try_from(v: serde_json::Value) -> Result<Self, InteropError> {
            Ok(match v {
                serde_json::Value::Null => Value::Null,
                serde_json::Value::Bool(b) => Value::Bool(b),
                serde_json::Value::Number(n) => {
                    if let Some(i) = n.as_i64() {
                        Value::Number(Number::from_i64(i))
                    } else if let Some(u) = n.as_u64() {
                        Value::Number(Number::from_u64(u))
                    } else if let Some(f) = n.as_f64() {
                        Value::Number(Number::from_f64(f).ok_or(InteropError)?)
                    } else {
                        return Err(InteropError);
                    }
                }
                serde_json::Value::String(s) => Value::String(s),
                serde_json::Value::Array(a) => {
                    Value::Array(a.into_iter().map(Value::try_from).collect::<Result<_, _>>()?)
                }
                serde_json::Value::Object(o) => {
                    let mut m = Map::new();
                    for (k, v) in o {
                        m.insert(k, Value::try_from(v)?);
                    }
                    Value::Object(m)
                }
            })
        }
    }

    impl TryFrom<Value> for serde_json::Value {
        type Error = InteropError;
        /// Fails only for big integers (serde_json cannot hold them without
        /// `arbitrary_precision`, which this workspace does not enable).
        fn try_from(v: Value) -> Result<Self, InteropError> {
            Ok(match v {
                Value::Null => serde_json::Value::Null,
                Value::Bool(b) => serde_json::Value::Bool(b),
                Value::Number(n) => {
                    if let Some(i) = n.as_i64() {
                        serde_json::Value::from(i)
                    } else if let Some(u) = n.as_u64() {
                        serde_json::Value::from(u)
                    } else if let Some(f) = n.as_f64() {
                        serde_json::Number::from_f64(f)
                            .map(serde_json::Value::Number)
                            .ok_or(InteropError)?
                    } else {
                        return Err(InteropError);
                    }
                }
                Value::String(s) => serde_json::Value::String(s),
                Value::Array(a) => serde_json::Value::Array(
                    a.into_iter().map(serde_json::Value::try_from).collect::<Result<_, _>>()?,
                ),
                Value::Object(m) => {
                    let mut o = serde_json::Map::new();
                    for (k, v) in m {
                        o.insert(k, serde_json::Value::try_from(v)?);
                    }
                    serde_json::Value::Object(o)
                }
            })
        }
    }
}

#[cfg(feature = "serde-json")]
pub use json_interop::InteropError;
