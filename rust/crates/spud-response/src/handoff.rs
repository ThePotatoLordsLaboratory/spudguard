//! Pure handoff validation; evidence and snapshots are independently verified by consumers.
use serde::{Deserialize, Serialize};
use spud_proto::types::{CaseId, LeaseId, LeaseMode, QuarantineLevel};
use spud_proto::{Rejected, Sha256Hex};
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Handoff {
    pub schema: String,
    pub case_id: CaseId,
    pub lease_id: LeaseId,
    pub target_id: String,
    pub mode: LeaseMode,
    pub level: QuarantineLevel,
    pub contained_since: i64,
    pub verified_at: i64,
    pub effect_evidence_digest: Sha256Hex,
    pub s0_protected: bool,
    pub b0_verified_protected: bool,
    pub b_pre_protected: bool,
}
impl Handoff {
    pub fn validate(&self, now: i64) -> Result<(), Rejected> {
        spud_proto::types::text::token(&self.target_id, 120)?;
        if self.schema != "handoff.v1"
            || self.mode != LeaseMode::Hold
            || !matches!(self.level, QuarantineLevel::Q2 | QuarantineLevel::Q3)
        {
            return Err(Rejected::new("handoff_requires_hold"));
        }
        if self.contained_since < 0
            || self.verified_at < self.contained_since
            || now < self.verified_at
            || now.saturating_sub(self.verified_at) > 300
        {
            return Err(Rejected::new("handoff_stale"));
        }
        if !self.s0_protected || !self.b0_verified_protected || !self.b_pre_protected {
            return Err(Rejected::new("preservation_unverified"));
        }
        Ok(())
    }
}
