//! Identifier newtypes. All serialize as strings in a single canonical spelling.
//!
//! - [`EventId`] is the Python form `evt-<sha256 hex>` (`intake.normalize`:
//!   `"evt-" + digest(item)`). It is content-derived, NOT a UUID, so Rust and
//!   Python produce the same IDs for the same alert (replay parity).
//! - [`CaseId`] is either the seed event's ID (legacy/Python cases are keyed by
//!   event; remediation proposals cite `evt-…` case IDs) or a lowercase UUID.
//! - Every other ID is a random v4 UUID in lowercase hyphenated form, with an
//!   optional fixed prefix (`rp-` for proposals, `ep-` for evidence packs).

use crate::digest::Sha256Hex;
use crate::reject::Rejected;
use std::fmt;
use uuid::Uuid;

fn parse_canonical_uuid(s: &str) -> Option<Uuid> {
    let u = Uuid::parse_str(s).ok()?;
    // Only the lowercase hyphenated spelling is accepted (one canonical form).
    (u.hyphenated().to_string() == s).then_some(u)
}

macro_rules! uuid_id {
    ($(#[$meta:meta])* $name:ident, $prefix:literal, $code:literal) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(Uuid);

        impl $name {
            /// Fixed textual prefix (may be empty).
            pub const PREFIX: &'static str = $prefix;

            /// A new random (v4) identifier.
            pub fn new_v4() -> Self {
                $name(Uuid::new_v4())
            }

            /// Wrap an existing UUID.
            pub const fn from_uuid(u: Uuid) -> Self {
                $name(u)
            }

            /// The UUID.
            pub const fn uuid(&self) -> Uuid {
                self.0
            }

            /// Parse the canonical spelling (prefix + lowercase hyphenated UUID).
            pub fn parse(s: &str) -> Result<Self, Rejected> {
                s.strip_prefix(Self::PREFIX)
                    .and_then(parse_canonical_uuid)
                    .map($name)
                    .ok_or(Rejected::new($code))
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}{}", Self::PREFIX, self.0.hyphenated())
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self)
            }
        }

        impl std::str::FromStr for $name {
            type Err = Rejected;
            fn from_str(s: &str) -> Result<Self, Rejected> {
                Self::parse(s)
            }
        }

        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.collect_str(self)
            }
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = <String as serde::Deserialize>::deserialize(d)?;
                Self::parse(&s).map_err(|_| serde::de::Error::custom($code))
            }
        }
    };
}

uuid_id!(
    /// Containment lease or hold identifier.
    LeaseId, "", "invalid_lease_id"
);
uuid_id!(
    /// Signed action manifest identifier (also the nonce-ledger key).
    ManifestId, "", "invalid_manifest_id"
);
uuid_id!(
    /// Receipt identifier.
    ReceiptId, "", "invalid_receipt_id"
);
uuid_id!(
    /// AI verdict identifier.
    VerdictId, "", "invalid_verdict_id"
);
uuid_id!(
    /// Evidence record identifier.
    EvidenceId, "", "invalid_evidence_id"
);
uuid_id!(
    /// Response plan identifier (Python `response_store` `plan_id`).
    PlanId, "", "invalid_plan_id"
);
uuid_id!(
    /// Remediation proposal identifier (`rp-<uuid>`, Q&R 8.3).
    ProposalId, "rp-", "invalid_proposal_id"
);
uuid_id!(
    /// Evidence pack identifier (`ep-<uuid>`, Q&R 8.3).
    EvidencePackId, "ep-", "invalid_evidence_pack_id"
);

/// Normalized event identifier: `evt-` + 64 lowercase hex (Python parity).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EventId(String);

impl EventId {
    /// Prefix.
    pub const PREFIX: &'static str = "evt-";

    /// From a digest (`"evt-" + digest(item)`).
    pub fn from_digest(d: &Sha256Hex) -> Self {
        EventId(format!("evt-{d}"))
    }

    /// Parse `evt-[0-9a-f]{64}`.
    pub fn parse(s: &str) -> Result<Self, Rejected> {
        match s.strip_prefix(Self::PREFIX) {
            Some(rest) if Sha256Hex::parse(rest).is_ok() => Ok(EventId(s.to_owned())),
            _ => Err(Rejected::new("invalid_event_id")),
        }
    }

    /// Text form.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The digest part.
    pub fn digest(&self) -> Option<Sha256Hex> {
        self.0.strip_prefix(Self::PREFIX).and_then(|d| Sha256Hex::parse(d).ok())
    }
}

impl fmt::Display for EventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for EventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EventId({})", self.0)
    }
}

impl std::str::FromStr for EventId {
    type Err = Rejected;
    fn from_str(s: &str) -> Result<Self, Rejected> {
        Self::parse(s)
    }
}

impl serde::Serialize for EventId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> serde::Deserialize<'de> for EventId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <String as serde::Deserialize>::deserialize(d)?;
        Self::parse(&s).map_err(|_| serde::de::Error::custom("invalid_event_id"))
    }
}

/// Case identifier: the seed event ID (`evt-…`) or a lowercase UUID.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CaseId {
    /// A case keyed by its seed event (all Python cases; Q&R 8.3 `case_ids`).
    Event(EventId),
    /// A Rust-native case identifier.
    Uuid(Uuid),
}

impl CaseId {
    /// A new random case identifier.
    pub fn new_v4() -> Self {
        CaseId::Uuid(Uuid::new_v4())
    }

    /// A case keyed by its seed event.
    pub fn from_event(e: &EventId) -> Self {
        CaseId::Event(e.clone())
    }

    /// Parse either form.
    pub fn parse(s: &str) -> Result<Self, Rejected> {
        if s.starts_with(EventId::PREFIX) {
            return EventId::parse(s).map(CaseId::Event).map_err(|_| Rejected::new("invalid_case_id"));
        }
        parse_canonical_uuid(s).map(CaseId::Uuid).ok_or(Rejected::new("invalid_case_id"))
    }

    /// The seed event, for event-keyed cases.
    pub fn as_event(&self) -> Option<&EventId> {
        match self {
            CaseId::Event(e) => Some(e),
            CaseId::Uuid(_) => None,
        }
    }
}

impl fmt::Display for CaseId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CaseId::Event(e) => f.write_str(e.as_str()),
            CaseId::Uuid(u) => write!(f, "{}", u.hyphenated()),
        }
    }
}

impl fmt::Debug for CaseId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CaseId({self})")
    }
}

impl std::str::FromStr for CaseId {
    type Err = Rejected;
    fn from_str(s: &str) -> Result<Self, Rejected> {
        Self::parse(s)
    }
}

impl serde::Serialize for CaseId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for CaseId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <String as serde::Deserialize>::deserialize(d)?;
        Self::parse(&s).map_err(|_| serde::de::Error::custom("invalid_case_id"))
    }
}
