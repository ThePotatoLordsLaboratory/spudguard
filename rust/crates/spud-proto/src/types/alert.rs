//! Normalized alert (the Python `intake.normalize` item, schema_version 1).
//!
//! Field names and value forms are exactly Python's so that
//! `digest(alert)` and `event_id` are byte-identical. Unknown members are
//! preserved in [`Alert::extra`] (flattened) so a parse/serialize round trip
//! never changes a digest.

use crate::digest::{self, Sha256Hex};
use crate::reject::Rejected;
use crate::types::ids::EventId;
use crate::types::severity::Severity;
use crate::types::time::Timestamp;
use crate::value::{Map, Value};
use serde::{Deserialize, Serialize};

/// Source formats accepted by `intake.normalize` (`intake.FORMATS`).
pub const SOURCE_FORMATS: [&str; 4] = ["suricata-eve", "ecs-alert", "unifi-manual-v1", "wazuh-alert"];

/// Transports kept by normalization; anything else becomes `unknown`.
pub const TRANSPORTS: [&str; 5] = ["tcp", "udp", "icmp", "icmpv6", "unknown"];

/// The normalized alert.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    /// Always 1.
    pub schema_version: u32,
    /// `"evt-" + digest(item without event_id)`.
    pub event_id: EventId,
    /// Event time (int or float form preserved).
    pub observed_at: Timestamp,
    /// Collector label (<= 80 chars).
    pub collector_id: String,
    /// One of [`SOURCE_FORMATS`] (or a later Rust-native format).
    pub source_format: String,
    /// `digest(original record)`.
    pub source_digest: Sha256Hex,
    /// e.g. `operator_import_unverified`, `verified_local_manager_file`.
    pub provenance: String,
    /// e.g. `unresolved`.
    pub identity_assurance: String,
    /// Normalized IP text or null.
    pub src_ip: Option<String>,
    /// Port or null.
    pub src_port: Option<u16>,
    /// Normalized IP text or null.
    pub dst_ip: Option<String>,
    /// Port or null.
    pub dst_port: Option<u16>,
    /// One of [`TRANSPORTS`].
    pub transport: String,
    /// Rule/signature identifier text or null.
    pub signature_id: Option<String>,
    /// Bounded label.
    pub signature: String,
    /// Bounded label.
    pub category: String,
    /// Mapped severity.
    pub detector_severity: Severity,
    /// Source-native severity (str, int or null).
    pub detector_severity_raw: Value,
    /// Rule revision text or null.
    pub signature_revision: Option<String>,
    /// Lowercased action label.
    pub action: String,
    /// Human-readable limitations (order matters for the digest).
    pub limitations: Vec<String>,
    /// Wazuh-only metadata (`agent_id_claim`, `manager_name_claim`, `review_context_sha256`, FIM area).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_metadata: Option<Map>,
    /// Present (true) only for the canary test event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_event: Option<bool>,
    /// Any other members, preserved verbatim.
    #[serde(flatten)]
    pub extra: Map,
}

impl Alert {
    /// The alert as a canonical-ready map.
    pub fn to_map(&self) -> Result<Map, crate::ser::SerError> {
        match crate::ser::to_value(self)? {
            Value::Object(m) => Ok(m),
            _ => Err(crate::ser::SerError::Custom("alert is not an object".to_owned())),
        }
    }

    /// Recompute `"evt-" + digest(item without event_id)`.
    pub fn compute_event_id(&self) -> Result<EventId, crate::ser::SerError> {
        Ok(digest::event_id_for(&self.to_map()?))
    }

    /// Python `digest(event)` (the queue's `body_digest`).
    pub fn body_digest(&self) -> Result<Sha256Hex, crate::ser::SerError> {
        Ok(digest::digest_map(&self.to_map()?))
    }

    /// Check identity and basic bounds (does not re-run normalization).
    pub fn validate(&self) -> Result<(), Rejected> {
        if self.schema_version != 1 {
            return Err(Rejected::new("unsupported_event"));
        }
        crate::types::text::label(&self.collector_id, 80)?;
        crate::types::text::label(&self.signature, 240)?;
        crate::types::text::label(&self.category, 240)?;
        crate::types::text::label(&self.action, 80)?;
        if !TRANSPORTS.contains(&self.transport.as_str()) {
            return Err(Rejected::new("invalid_transport"));
        }
        let expected = self.compute_event_id().map_err(|_| Rejected::new("invalid_event"))?;
        if expected != self.event_id {
            return Err(Rejected::new("event_identity_mismatch"));
        }
        let size = crate::canonical::to_vec_serialize(self).map_err(|_| Rejected::new("invalid_event"))?.len();
        if size > 65536 {
            return Err(Rejected::new("event_size_limit"));
        }
        Ok(())
    }
}
