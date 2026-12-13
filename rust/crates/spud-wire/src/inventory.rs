//! Additive inventory payloads carried inside existing DATA/EventRecord frames.
//! A receiver must bind context to the authenticated DATA device/epoch/stream,
//! stage ordered fragments, and apply only after Complete. Unknown never clears
//! the last census. This offline interface does not qualify any native source.
use crate::{
    error::{WireError, ensure},
    ids::{DeviceId, is_label},
    msg::EventRecord,
};
use serde::{Deserialize, Serialize};

pub const SCHEMA: &str = "spudguard.inventory.fragment.v1";
pub const MAX_ROWS: usize = 32_768;
pub const MAX_LISTENERS: usize = 4_096;
pub const MAX_ROW_BYTES: usize = 512;
pub const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Context {
    pub device_id: DeviceId,
    pub boot_id: String,
    pub stream: String,
    pub policy_digest: String,
    pub build_digest: String,
    pub census_id: String,
    pub release: String,
    pub arch: String,
    /// deb, rpm, listeners or unknown. Versions are opaque: no upstream comparison.
    pub ecosystem: String,
    /// Explicit kernel namespace label from an approved export, or unknown.
    pub namespace: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub source: Option<String>,
    pub source_version: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listener {
    pub proto: String,
    pub port: u16,
    pub bind: String,
    /// None explicitly means unattributed; no PID/argv or executable content.
    pub package: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Row {
    Package(Package),
    Listener(Listener),
}

fn version(s: &str) -> bool {
    !s.is_empty() && s.len() <= 192 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b".+:~_^-".contains(&b))
}
impl Row {
    pub fn validate(&self) -> Result<(), WireError> {
        let ok = match self {
            Self::Package(p) => {
                is_label(&p.name, 128)
                    && version(&p.version)
                    && is_label(&p.arch, 32)
                    && p.source.as_deref().is_none_or(|s| is_label(s, 128))
                    && p.source_version.as_deref().is_none_or(version)
                    && (p.source_version.is_none() || p.source.is_some())
            }
            Self::Listener(l) => {
                matches!(l.proto.as_str(), "tcp" | "udp")
                    && l.port > 0
                    && matches!(l.bind.as_str(), "loopback" | "private" | "public" | "wildcard")
                    && l.package.as_deref().is_none_or(|s| is_label(s, 128))
            }
        };
        ensure(ok, "inventory_row")?;
        ensure(spud_proto::canonical::to_vec_serialize(self)?.len() <= MAX_ROW_BYTES, "inventory_row_size")
    }
    /// Stable opaque key; contains only declared metadata.
    pub fn key(&self) -> String {
        match self {
            Self::Package(p) => format!("pkg:{}:{}", p.name, p.arch),
            Self::Listener(l) => format!("socket:{}:{}:{}", l.proto, l.port, l.bind),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Change {
    Begin {
        base_digest: Option<String>,
    },
    Upsert {
        row: Row,
    },
    Remove {
        key: String,
    },
    Complete {
        digest: String,
        rows: u32,
        input_bytes: u32,
    },
    /// No complete empty inventory can be inferred from this terminal record.
    Unknown {
        reason: String,
        rows: u32,
        input_bytes: u32,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryEvent {
    pub schema: String,
    pub context: Context,
    /// Per-census contiguous sequence, independent of DATA sequence.
    pub sequence: u32,
    /// Always injected_unqualified until native interface/resource gates pass.
    pub source_kind: String,
    pub change: Change,
}

fn digest(s: &str) -> bool {
    crate::ids::parse_hex_exact::<32>(s).is_some()
}
impl InventoryEvent {
    pub fn validate(&self) -> Result<(), WireError> {
        let c = &self.context;
        ensure(self.schema == SCHEMA && self.source_kind == "injected_unqualified", "inventory_schema")?;
        ensure(
            [&c.boot_id, &c.stream, &c.census_id, &c.release, &c.arch, &c.namespace]
                .into_iter()
                .all(|s| is_label(s, 64))
                && digest(&c.policy_digest)
                && digest(&c.build_digest)
                && matches!(c.ecosystem.as_str(), "deb" | "rpm" | "listeners" | "unknown"),
            "inventory_context",
        )?;
        match &self.change {
            Change::Begin { base_digest } => {
                ensure(self.sequence == 0 && base_digest.as_deref().is_none_or(digest), "inventory_begin")
            }
            Change::Upsert { row } => {
                ensure(
                    matches!(
                        (c.ecosystem.as_str(), row),
                        ("deb" | "rpm", Row::Package(_)) | ("listeners", Row::Listener(_))
                    ),
                    "inventory_ecosystem",
                )?;
                row.validate()
            }
            Change::Remove { key } => ensure(is_label(key, 256), "inventory_key"),
            Change::Complete { digest: d, rows, input_bytes } => ensure(
                digest(d)
                    && c.ecosystem != "unknown"
                    && *rows as usize <= if c.ecosystem == "listeners" { MAX_LISTENERS } else { MAX_ROWS }
                    && *input_bytes as usize <= MAX_INPUT_BYTES,
                "inventory_complete",
            ),
            Change::Unknown { reason, rows, input_bytes } => ensure(
                matches!(
                    reason.as_str(),
                    "unsupported"
                        | "absent"
                        | "source_failed"
                        | "malformed"
                        | "input_cap"
                        | "row_cap"
                        | "duplicate"
                        | "incomplete"
                ) && *rows as usize <= MAX_ROWS
                    && *input_bytes as usize <= MAX_INPUT_BYTES,
                "inventory_unknown",
            ),
        }
    }
    pub fn to_record(&self, observed_ms: i64, received_ms: i64) -> Result<EventRecord, WireError> {
        self.validate()?;
        let record = EventRecord {
            source: "inventory".into(),
            boot_id: Some(self.context.boot_id.clone()),
            cursor: None,
            observed_ms,
            received_ms,
            truncated: false,
            gap: matches!(self.change, Change::Unknown { .. }),
            body: spud_proto::to_value(self)?,
        };
        record.canonical_bytes(crate::limits::MAX_EVENT_BYTES)?;
        Ok(record)
    }
    /// Decode typed payload; bind device/epoch/stream at the authenticated caller.
    pub fn from_record(record: &EventRecord) -> Result<Self, WireError> {
        record.canonical_bytes(crate::limits::MAX_EVENT_BYTES)?;
        ensure(record.source == "inventory", "inventory_source")?;
        let event: Self = spud_proto::from_value(record.body.clone())?;
        event.validate()?;
        ensure(
            record.boot_id.as_ref() == Some(&event.context.boot_id)
                && record.gap == matches!(event.change, Change::Unknown { .. })
                && !record.truncated,
            "inventory_envelope",
        )?;
        Ok(event)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_secrets_malformed_rows_and_large_metadata() {
        let mut p = Package {
            name: "pkg".into(),
            version: "1:2.3~bpo-1".into(),
            arch: "amd64".into(),
            source: None,
            source_version: None,
        };
        assert!(Row::Package(p.clone()).validate().is_ok());
        p.version = "secret value".into();
        assert!(Row::Package(p.clone()).validate().is_err());
        p.version = "1".repeat(193);
        assert!(Row::Package(p).validate().is_err());
        let raw = br#"{"kind":"listener","proto":"tcp","port":443,"bind":"public","package":null,"argv":"secret"}"#;
        assert!(spud_proto::from_slice::<Row>(raw, &spud_proto::strict::Limits::with_max_bytes(512)).is_err());
    }
}
