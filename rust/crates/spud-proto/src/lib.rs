//! # spud-proto
//!
//! SpudGuard's protocol crate. **No I/O.** Owned by the foundation step;
//! crate agents must not modify it (see `CONVENTIONS.md`).
//!
//! - [`canonical`]: canonical JSON v1, byte-identical to Python
//!   `json.dumps(v, sort_keys=True, separators=(",",":"), allow_nan=False)`,
//!   and the bounded v2 subset for wire/IPC.
//! - [`strict`]: the strict bounded parser (Python `strict_json`: duplicate keys
//!   and NaN/Infinity rejected) with explicit [`strict::Limits`].
//! - [`Value`]: JSON model that preserves Python's int/float distinction and
//!   big integers.
//! - [`ser`]/[`de`]: serde to/from [`Value`] without serde_json.
//! - [`digest`]: `sha256(canonical(x))` and the exact ledger/audit/event-id/
//!   archive digests the Python code uses.
//! - [`frame`]: 4-byte big-endian length-prefixed frames with a 256 KiB cap.
//! - [`host_resources`]: host budgets, runtime sizing and attended rollout snippets.
//! - [`ip_intel`]: offline address scope, RIR region, port/service meaning and a bounded
//!   MaxMind DB reader over caller-supplied bytes.
//! - [`reject`]: `Rejected("code")` with static, log-safe codes.
//! - [`types`]: shared domain types (IDs, Timestamp, Severity, Alert, Evidence,
//!   CaseSummary, Verdict, quarantine Lease/Hold, ActionManifest, Receipt,
//!   RemediationProposalEnvelope, Asset/Target/Protection).
//!
//! ```
//! use spud_proto::{strict, canonical, digest};
//! let v = strict::parse("{\"b\": 1.0, \"a\": \"caf\u{e9}\"}".as_bytes(), &strict::Limits::default()).unwrap();
//! assert_eq!(canonical::to_string(&v), r#"{"a":"caf\u00e9","b":1.0}"#);
//! let _d = digest::digest_value(&v);
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

pub mod canonical;
pub mod de;
pub mod digest;
pub mod error;
pub mod frame;
pub mod host_resources;
pub mod ip_intel;
pub mod reject;
pub mod ser;
pub mod strict;
pub mod traffic;
pub mod types;
pub mod value;

pub use digest::{Sha256Hex, ZERO_HASH};
pub use error::Error;
pub use reject::Rejected;
pub use value::{Map, Number, Value, map_of};

#[cfg(feature = "serde-json")]
pub use value::InteropError;

/// Python `canonical(value)` for any `Serialize` value (UTF-8/ASCII text).
pub fn canonical<T: serde::Serialize + ?Sized>(value: &T) -> Result<String, ser::SerError> {
    canonical::to_string_serialize(value)
}

/// Python `digest(value)` for any `Serialize` value.
pub fn digest<T: serde::Serialize + ?Sized>(value: &T) -> Result<Sha256Hex, ser::SerError> {
    digest::digest(value)
}

/// Python `strict_json(raw)` with explicit limits, returning a [`Value`].
pub fn strict_json(raw: &[u8], limits: &strict::Limits) -> Result<Value, strict::ParseError> {
    strict::parse(raw, limits)
}

/// Strict parse + typed decode (use `#[serde(deny_unknown_fields)]` for Python `exact_keys`).
pub fn from_slice<T: serde::de::DeserializeOwned>(raw: &[u8], limits: &strict::Limits) -> Result<T, Error> {
    strict::from_slice(raw, limits)
}

/// Typed value to [`Value`].
pub fn to_value<T: serde::Serialize + ?Sized>(value: &T) -> Result<Value, ser::SerError> {
    ser::to_value(value)
}

/// [`Value`] to typed value.
pub fn from_value<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, de::DeError> {
    de::from_value(value)
}
