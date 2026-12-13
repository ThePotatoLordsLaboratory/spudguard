//! Timestamps as the Python code uses them: seconds since the epoch as an
//! `int` or `float`, finite, within `0..=4102444800` (`intake.timestamp`).
//!
//! The int/float *form* is preserved, because it changes canonical bytes and
//! therefore digests (`1700000000` vs `1700000000.0`). Values read back from a
//! SQLite `REAL` column are floats in Python; construct them with
//! [`Timestamp::from_secs_f64`] to match.

use crate::reject::Rejected;
use crate::value::{Number, Value};
use std::cmp::Ordering;
use std::fmt;

/// Upper bound accepted everywhere (2100-01-01T00:00:00Z), as in Python.
pub const MAX_TIMESTAMP_SECS: i64 = 4_102_444_800;

#[derive(Clone, Copy, Debug)]
enum Repr {
    Int(i64),
    Float(f64),
}

/// A validated timestamp in seconds. Equality and ordering are numeric
/// (`Timestamp(5) == Timestamp(5.0)`), but the serialized form is preserved.
#[derive(Clone, Copy)]
pub struct Timestamp(Repr);

const CODE: &str = "invalid_timestamp";

impl Timestamp {
    /// Integer seconds (Python `int`).
    pub fn from_secs(secs: i64) -> Result<Self, Rejected> {
        if (0..=MAX_TIMESTAMP_SECS).contains(&secs) {
            Ok(Timestamp(Repr::Int(secs)))
        } else {
            Err(Rejected::new(CODE))
        }
    }

    /// Float seconds (Python `float`, e.g. `time.time()` or a SQLite REAL).
    pub fn from_secs_f64(secs: f64) -> Result<Self, Rejected> {
        // Integer bounds are exactly representable in f64.
        if secs.is_finite() && (0.0..=MAX_TIMESTAMP_SECS as f64).contains(&secs) {
            Ok(Timestamp(Repr::Float(secs)))
        } else {
            Err(Rejected::new(CODE))
        }
    }

    /// The current wall-clock time as a float (Python `time.time()`).
    pub fn now() -> Result<Self, Rejected> {
        let d = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Rejected::new(CODE))?;
        Self::from_secs_f64(d.as_secs_f64())
    }

    /// Numeric value in seconds.
    pub fn as_f64(&self) -> f64 {
        match self.0 {
            Repr::Int(i) => i as f64,
            Repr::Float(f) => f,
        }
    }

    /// Whole seconds (floor).
    pub fn as_secs_floor(&self) -> i64 {
        match self.0 {
            Repr::Int(i) => i,
            // In range by construction, so the cast cannot saturate.
            Repr::Float(f) => f.floor() as i64,
        }
    }

    /// Milliseconds (floor), for v2 wire records.
    pub fn as_millis_floor(&self) -> i64 {
        match self.0 {
            Repr::Int(i) => i.saturating_mul(1000),
            Repr::Float(f) => (f * 1000.0).floor() as i64,
        }
    }

    /// True if this is in integer form.
    pub fn is_int_form(&self) -> bool {
        matches!(self.0, Repr::Int(_))
    }

    /// `self + seconds` (float form unless both are integers), range-checked.
    pub fn checked_add_secs(&self, seconds: i64) -> Result<Self, Rejected> {
        match self.0 {
            Repr::Int(i) => Self::from_secs(i.checked_add(seconds).ok_or(Rejected::new(CODE))?),
            Repr::Float(f) => Self::from_secs_f64(f + seconds as f64),
        }
    }

    /// As a JSON value in its preserved form.
    pub fn to_value(&self) -> Value {
        match self.0 {
            Repr::Int(i) => Value::from(i),
            Repr::Float(f) => Number::from_f64(f).map_or(Value::Null, Value::Number),
        }
    }

    /// From a JSON number (int or float; bools and other types rejected).
    pub fn from_value(v: &Value) -> Result<Self, Rejected> {
        let n = v.as_number().ok_or(Rejected::new(CODE))?;
        if let Some(f) = n.as_f64() {
            Self::from_secs_f64(f)
        } else if let Some(i) = n.as_i64() {
            Self::from_secs(i)
        } else {
            Err(Rejected::new(CODE))
        }
    }
}

impl PartialEq for Timestamp {
    fn eq(&self, other: &Self) -> bool {
        self.as_f64() == other.as_f64()
    }
}

impl PartialOrd for Timestamp {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        self.as_f64().partial_cmp(&other.as_f64())
    }
}

impl fmt::Debug for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Timestamp({})", self.to_value())
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_value())
    }
}

impl serde::Serialize for Timestamp {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Repr::Int(i) => s.serialize_i64(i),
            Repr::Float(f) => s.serialize_f64(f),
        }
    }
}

struct TsVisitor;

impl serde::de::Visitor<'_> for TsVisitor {
    type Value = Timestamp;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a timestamp in seconds (0..=4102444800)")
    }
    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Timestamp, E> {
        Timestamp::from_secs(v).map_err(|_| E::custom(CODE))
    }
    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Timestamp, E> {
        let v = i64::try_from(v).map_err(|_| E::custom(CODE))?;
        Timestamp::from_secs(v).map_err(|_| E::custom(CODE))
    }
    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Timestamp, E> {
        Timestamp::from_secs_f64(v).map_err(|_| E::custom(CODE))
    }
}

impl<'de> serde::Deserialize<'de> for Timestamp {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(TsVisitor)
    }
}
