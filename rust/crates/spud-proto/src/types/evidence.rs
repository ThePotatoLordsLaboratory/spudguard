//! Evidence record (SPUDGUARD-PLAN.md 3.5 data model).

use crate::digest::Sha256Hex;
use crate::reject::Rejected;
use crate::types::ids::{CaseId, EventId, EvidenceId};
use crate::types::time::Timestamp;
use crate::value::Value;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Schema tag.
pub const EVIDENCE_SCHEMA_V1: &str = "spudguard.evidence.v1";
/// Maximum characters of untrusted text carried with evidence.
pub const MAX_UNTRUSTED_TEXT_CHARS: usize = 2000;

/// One piece of admitted evidence. `features` are sanitised classes (never raw
/// bodies); `causal_keys` are digests of session/auid/ppid style keys;
/// `untrusted_text` is bounded and must be treated as prompt-injection-capable.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    /// [`EVIDENCE_SCHEMA_V1`].
    pub schema: String,
    /// Identifier.
    pub evidence_id: EvidenceId,
    /// Owning case, once attached.
    pub case_id: Option<CaseId>,
    /// Originating normalized event, if any.
    pub event_id: Option<EventId>,
    /// Source label (e.g. `wazuh-alert`, `zeek-conn`).
    pub source: String,
    /// Stable digest of the source record (normaliser-version independent).
    pub source_digest: Sha256Hex,
    /// When the source observed it.
    pub observed_at: Timestamp,
    /// When SpudGuard admitted it.
    pub admitted_at: Timestamp,
    /// Sanitised feature classes.
    pub features: BTreeMap<String, Value>,
    /// Digests of causal keys.
    pub causal_keys: BTreeMap<String, Sha256Hex>,
    /// Bounded untrusted text, if any.
    pub untrusted_text: Option<String>,
}

impl Evidence {
    /// Shape checks.
    pub fn validate(&self) -> Result<(), Rejected> {
        if self.schema != EVIDENCE_SCHEMA_V1 {
            return Err(Rejected::new("evidence_schema"));
        }
        crate::types::text::label(&self.source, 120)?;
        if self.features.len() > 64 || self.causal_keys.len() > 16 {
            return Err(Rejected::new("evidence_budget"));
        }
        if self.features.keys().chain(self.causal_keys.keys()).any(|k| crate::types::text::token(k, 64).is_err()) {
            return Err(Rejected::new("evidence_key"));
        }
        if let Some(t) = &self.untrusted_text
            && t.chars().count() > MAX_UNTRUSTED_TEXT_CHARS {
                return Err(Rejected::new("evidence_text_budget"));
            }
        Ok(())
    }
}
