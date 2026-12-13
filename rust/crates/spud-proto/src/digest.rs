//! SHA-256 digests exactly as the Python code computes them.
//!
//! The Python reference is `digest(value) = sha256(canonical(value).encode()).hexdigest()`
//! (`defense.py:30`). Every record digest in the system is that function applied
//! to a specific dict:
//!
//! | Python site | Rust helper |
//! |---|---|
//! | `digest(x)` anywhere (receipts, plans, leases, commands, runtime, operations) | [`digest_value`] / [`digest`] |
//! | `intake.normalize`: `event_id = "evt-" + digest(item)` | [`event_id_for`] |
//! | `ledger_history.append/record`: `digest({'kind','body','previous'})` | [`ledger_entry_hash`] / [`ledger_entry_hash_stored`] |
//! | `operator_store._audit/verify_audit`: `digest({'body','previous'})` | [`operator_audit_hash`] |
//! | `retention`/`archive_segments`: `record_digest = digest(record minus record_digest)` | [`digest_excluding`] |
//! | `archive_segments.validate_database`: `sha256(canonical([id, digest]) + "\n" ...)` | [`ContentChain`] |
//! | `intake`: `body_digest = digest(event)`; `source_digest = digest(record)` | [`digest_value`] |
//! | raw-bytes hashes (`hashlib.sha256(line)`, file digests) | [`sha256_hex`] / [`Sha256Hasher`] |

use crate::canonical;
use crate::value::{Map, Value};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::fmt;

/// The all-zero chain anchor (`ledger_history.ZERO`, operator audit genesis).
pub const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// A lowercase 64-character hex SHA-256 digest (Python `hexdigest()` form).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sha256Hex(String);

/// The input was not 64 lowercase hex characters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid_sha256")]
pub struct InvalidDigest;

impl Sha256Hex {
    /// Validate `[0-9a-f]{64}` (Python `re.fullmatch('[0-9a-f]{64}', v)`).
    pub fn parse(s: &str) -> Result<Self, InvalidDigest> {
        if s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            Ok(Sha256Hex(s.to_owned()))
        } else {
            Err(InvalidDigest)
        }
    }

    /// The zero anchor.
    pub fn zero() -> Self {
        Sha256Hex(ZERO_HASH.to_owned())
    }

    /// True for the zero anchor.
    pub fn is_zero(&self) -> bool {
        self.0 == ZERO_HASH
    }

    /// From raw digest bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Sha256Hex(hex::encode(bytes))
    }

    /// Raw digest bytes.
    pub fn to_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        // Valid by construction; on the impossible error path return zeros.
        if hex::decode_to_slice(&self.0, &mut out).is_err() {
            return [0u8; 32];
        }
        out
    }

    /// The hex text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The 4-character confirmation code (Q&R 5.4: first 4 hex characters).
    pub fn confirm_code(&self) -> &str {
        self.0.get(..4).unwrap_or("")
    }
}

impl fmt::Display for Sha256Hex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Sha256Hex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha256Hex({})", self.0)
    }
}

impl AsRef<str> for Sha256Hex {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl std::str::FromStr for Sha256Hex {
    type Err = InvalidDigest;
    fn from_str(s: &str) -> Result<Self, InvalidDigest> {
        Sha256Hex::parse(s)
    }
}

impl Serialize for Sha256Hex {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> serde::Deserialize<'de> for Sha256Hex {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Sha256Hex::parse(&s).map_err(|_| serde::de::Error::custom("invalid_sha256"))
    }
}

/// SHA-256 of raw bytes, hex (Python `hashlib.sha256(data).hexdigest()`).
pub fn sha256_hex(data: &[u8]) -> Sha256Hex {
    Sha256Hex::from_bytes(Sha256::digest(data).into())
}

/// Streaming SHA-256 (for files and bounded reads).
#[derive(Clone, Default)]
pub struct Sha256Hasher(Sha256);

impl Sha256Hasher {
    /// New hasher.
    pub fn new() -> Self {
        Self::default()
    }
    /// Feed bytes.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    /// Finish.
    pub fn finish(self) -> Sha256Hex {
        Sha256Hex::from_bytes(self.0.finalize().into())
    }
}

/// Python `digest(value)`: SHA-256 of the canonical v1 bytes.
pub fn digest_value(value: &Value) -> Sha256Hex {
    let mut h = Sha256::new();
    h.update(canonical::to_vec(value));
    Sha256Hex::from_bytes(h.finalize().into())
}

/// Python `digest(value)` for any `Serialize` value.
pub fn digest<T: Serialize + ?Sized>(value: &T) -> Result<Sha256Hex, crate::ser::SerError> {
    Ok(digest_value(&crate::ser::to_value(value)?))
}

/// Digest of an object with one field removed (Python `record.pop(field); digest(record)`).
/// Used for `record_digest` (retention/archive segments) and similar self-digests.
pub fn digest_excluding(object: &Map, field: &str) -> Sha256Hex {
    if !object.contains_key(field) {
        return digest_value_map(object);
    }
    let mut copy = object.clone();
    copy.remove(field);
    digest_value_map(&copy)
}

fn digest_value_map(map: &Map) -> Sha256Hex {
    let mut out = Vec::with_capacity(256);
    // Write the object directly without cloning into a Value.
    out.push(b'{');
    for (i, (k, v)) in map.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        canonical::write_string(k, &mut out);
        out.push(b':');
        canonical::write_value(v, &mut out);
    }
    out.push(b'}');
    sha256_hex(&out)
}

/// Python `digest(map)` for a [`Map`].
pub fn digest_map(map: &Map) -> Sha256Hex {
    digest_value_map(map)
}

/// `"evt-" + digest(item)` where `item` is the normalized event WITHOUT its
/// `event_id` field (any existing `event_id` member is excluded first, matching
/// `collector.normalize_verified_record`'s `pop` then re-digest).
pub fn event_id_for(item: &Map) -> crate::types::EventId {
    crate::types::EventId::from_digest(&digest_excluding(item, "event_id"))
}

/// Ledger entry hash: `digest({'kind': kind, 'body': body, 'previous': previous})`
/// (`ledger_history.append` / `record`).
pub fn ledger_entry_hash(kind: &str, body: &Value, previous: &Sha256Hex) -> Sha256Hex {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(b"{\"body\":");
    canonical::write_value(body, &mut out);
    out.extend_from_slice(b",\"kind\":");
    canonical::write_string(kind, &mut out);
    out.extend_from_slice(b",\"previous\":");
    canonical::write_string(previous.as_str(), &mut out);
    out.push(b'}');
    sha256_hex(&out)
}

/// Ledger entry hash from the **stored** body text (hash-the-stored-bytes rule,
/// RUST-AND-REA-PROGRAM.md 3.6.4). Python stores `canonical(body)` in the
/// `body` column, so `{"body":<stored>,"kind":...,"previous":...}` is exactly the
/// hashed text. This lets historical chains verify even where the Rust strict
/// parser would reject the body (e.g. lone surrogates).
///
/// Only valid when `stored_body` is the canonical v1 text written by Python or
/// by [`canonical::to_vec`]; it is checked to be printable ASCII (as all
/// canonical text is) and non-empty, else `None`.
pub fn ledger_entry_hash_stored(kind: &str, stored_body: &str, previous: &Sha256Hex) -> Option<Sha256Hex> {
    if stored_body.is_empty() || !stored_body.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return None;
    }
    let mut out = Vec::with_capacity(stored_body.len().saturating_add(128));
    out.extend_from_slice(b"{\"body\":");
    out.extend_from_slice(stored_body.as_bytes());
    out.extend_from_slice(b",\"kind\":");
    canonical::write_string(kind, &mut out);
    out.extend_from_slice(b",\"previous\":");
    canonical::write_string(previous.as_str(), &mut out);
    out.push(b'}');
    Some(sha256_hex(&out))
}

/// Operator audit chain hash: `digest({'body': body, 'previous': previous})`
/// (`operator_store._audit` / `verify_audit`).
pub fn operator_audit_hash(body: &Value, previous: &Sha256Hex) -> Sha256Hex {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(b"{\"body\":");
    canonical::write_value(body, &mut out);
    out.extend_from_slice(b",\"previous\":");
    canonical::write_string(previous.as_str(), &mut out);
    out.push(b'}');
    sha256_hex(&out)
}

/// Archive segment content digest (`archive_segments.validate_database`):
/// `sha256` over `canonical([id, record_digest]) + "\n"` for each record in `id` order.
#[derive(Clone, Default)]
pub struct ContentChain {
    hasher: Sha256,
    records: u64,
}

impl ContentChain {
    /// New, empty chain.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add one record (callers must feed records ordered by `id`).
    pub fn push(&mut self, id: &str, record_digest: &Sha256Hex) {
        let mut line = Vec::with_capacity(id.len().saturating_add(80));
        line.push(b'[');
        canonical::write_string(id, &mut line);
        line.push(b',');
        canonical::write_string(record_digest.as_str(), &mut line);
        line.extend_from_slice(b"]\n");
        self.hasher.update(&line);
        self.records = self.records.saturating_add(1);
    }

    /// Records pushed so far.
    pub fn records(&self) -> u64 {
        self.records
    }

    /// Final digest.
    pub fn finish(self) -> Sha256Hex {
        Sha256Hex::from_bytes(self.hasher.finalize().into())
    }
}
