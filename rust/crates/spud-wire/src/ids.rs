//! Identifiers and bounded tokens used on the wire.
//!
//! - [`DeviceId`]: lowercase hex sha256 of the device certificate's
//!   SubjectPublicKeyInfo (DER). It is the device's client pin; the manager
//!   maps it to an immutable [`AssetId`]. It is never derived from a hostname
//!   or IP claim.
//! - [`AssetId`]: inventory host identifier (`[a-z0-9][a-z0-9._-]{0,63}`).
//! - [`StreamName`]: per-device stream (`[a-z][a-z0-9_-]{0,31}`).

use crate::error::WireError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use subtle::ConstantTimeEq;

/// `[a-z0-9_]{1,max}` (GOAWAY codes, reasons).
pub fn is_code_token(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

/// `[A-Za-z0-9][A-Za-z0-9._:+-]{0,max-1}` (versions, boot IDs, source kinds).
pub fn is_label(s: &str, max: usize) -> bool {
    let mut bytes = s.bytes();
    match bytes.next() {
        Some(b) if b.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    s.len() <= max && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'+' | b'-'))
}

/// Printable ASCII without spaces, 1..=max bytes (source cursor references).
pub fn is_printable(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Lowercase hex of exactly `len` bytes.
pub fn parse_hex_exact<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N.checked_mul(2)? || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

/// A device identity: sha256 of the device certificate's SPKI DER.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceId([u8; 32]);

impl DeviceId {
    /// From the raw 32-byte digest.
    pub const fn from_bytes(b: [u8; 32]) -> Self {
        DeviceId(b)
    }

    /// sha256 of a SubjectPublicKeyInfo DER.
    pub fn from_spki_der(spki: &[u8]) -> Self {
        DeviceId(spud_proto::digest::sha256_hex(spki).to_bytes())
    }

    /// Parse the canonical lowercase hex spelling.
    pub fn parse(s: &str) -> Result<Self, WireError> {
        parse_hex_exact::<32>(s).map(DeviceId).ok_or(WireError::Rejected("invalid_device_id"))
    }

    /// Raw digest bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Constant-time equality.
    pub fn ct_eq(&self, other: &DeviceId) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceId({self})")
    }
}

impl Serialize for DeviceId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for DeviceId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        DeviceId::parse(&s).map_err(|_| serde::de::Error::custom("invalid_device_id"))
    }
}

macro_rules! token_type {
    ($(#[$meta:meta])* $name:ident, $check:expr, $code:literal) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// Validate and wrap.
            pub fn new(s: impl Into<String>) -> Result<Self, WireError> {
                let s = s.into();
                let check: fn(&str) -> bool = $check;
                if check(&s) { Ok($name(s)) } else { Err(WireError::Rejected($code)) }
            }

            /// The text.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.0)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = String::deserialize(d)?;
                $name::new(s).map_err(|_| serde::de::Error::custom($code))
            }
        }
    };
}

fn asset_ok(s: &str) -> bool {
    let mut b = s.bytes();
    matches!(b.next(), Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit())
        && s.len() <= 64
        && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
}

fn stream_ok(s: &str) -> bool {
    let mut b = s.bytes();
    matches!(b.next(), Some(c) if c.is_ascii_lowercase())
        && s.len() <= 32
        && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}

token_type!(
    /// Immutable inventory asset identifier.
    AssetId,
    asset_ok,
    "invalid_asset_id"
);

token_type!(
    /// Per-device stream name.
    StreamName,
    stream_ok,
    "invalid_stream"
);

/// The reserved control stream for spool loss/gap evidence and health records.
pub const CONTROL_STREAM: &str = "control";

impl StreamName {
    /// The reserved control stream.
    pub fn control() -> StreamName {
        StreamName(CONTROL_STREAM.to_owned())
    }
}

/// Enrollment status of a device identity on the manager.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceStatus {
    /// Enrolled and allowed to send telemetry.
    Active,
    /// Enrolled but fenced (replay conflict, crash loop, operator action).
    Fenced,
    /// Not enrolled.
    Unknown,
}

impl DeviceStatus {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            DeviceStatus::Active => "active",
            DeviceStatus::Fenced => "fenced",
            DeviceStatus::Unknown => "unknown",
        }
    }

    /// Parse the stable code.
    pub fn parse(s: &str) -> Option<DeviceStatus> {
        match s {
            "active" => Some(DeviceStatus::Active),
            "fenced" => Some(DeviceStatus::Fenced),
            "unknown" => Some(DeviceStatus::Unknown),
            _ => None,
        }
    }
}

/// Canonical lowercase hyphenated UUID check (grant IDs).
pub fn is_canonical_uuid(s: &str) -> bool {
    uuid::Uuid::parse_str(s).map(|u| u.hyphenated().to_string() == s).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn device_id_roundtrip_and_strict_hex() {
        let d = DeviceId::from_spki_der(b"spki");
        let s = d.to_string();
        assert_eq!(DeviceId::parse(&s).unwrap(), d);
        assert!(DeviceId::parse(&s.to_uppercase()).is_err());
        assert!(DeviceId::parse(&s[..63]).is_err());
        assert!(DeviceId::parse("").is_err());
        assert!(d.ct_eq(&d));
    }

    #[test]
    fn tokens() {
        assert!(AssetId::new("vm9001").is_ok());
        assert!(AssetId::new("app01.example.test").is_ok());
        assert!(AssetId::new("-x").is_err());
        assert!(AssetId::new("UPPER").is_err());
        assert!(AssetId::new("a".repeat(65)).is_err());
        assert!(StreamName::new("journal").is_ok());
        assert!(StreamName::new("1journal").is_err());
        assert!(StreamName::new("j".repeat(33)).is_err());
        assert!(is_code_token("replay_conflict", 64));
        assert!(!is_code_token("Replay", 64));
        assert!(is_label("4.14.9-rc2+x", 64));
        assert!(!is_label("", 64));
        assert!(!is_label(" a", 64));
        assert!(is_printable("s=abc;i=1", 512));
        assert!(!is_printable("a b", 512));
        assert!(is_canonical_uuid("123e4567-e89b-42d3-a456-426614174000"));
        assert!(!is_canonical_uuid("123E4567-E89B-42D3-A456-426614174000"));
    }

    proptest! {
        #[test]
        fn token_parsers_never_panic(s in ".{0,80}") {
            let _ = AssetId::new(s.clone());
            let _ = StreamName::new(s.clone());
            let _ = DeviceId::parse(&s);
            let _ = is_label(&s, 64);
            let _ = is_printable(&s, 64);
            let _ = is_canonical_uuid(&s);
        }
    }
}
