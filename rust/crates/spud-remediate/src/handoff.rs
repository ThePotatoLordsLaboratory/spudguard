//! Remediation consumes independently confirmed hold/evidence bindings, not an AI verdict.
use spud_proto::types::{ManifestId, QuarantineLevel};
use spud_proto::{Rejected, Sha256Hex};
pub struct Handoff {
    pub hold_id: ManifestId,
    pub target_id: String,
    pub level: QuarantineLevel,
    pub verified_at: i64,
    pub evidence_digest: Sha256Hex,
}
impl Handoff {
    pub fn check(&self, p: &crate::proposal::RemediationProposal, now: i64) -> Result<(), Rejected> {
        if Some(self.hold_id) != p.hold_id || self.target_id != p.target.target_id || self.level != QuarantineLevel::Q2
        {
            return Err(Rejected::new("active_q2_hold_required"));
        }
        if now < self.verified_at || now.saturating_sub(self.verified_at) > 300 {
            return Err(Rejected::new("handoff_stale"));
        }
        if p.evidence_pack.as_ref().is_none_or(|b| b.digest != self.evidence_digest) {
            return Err(Rejected::new("handoff_evidence_mismatch"));
        }
        Ok(())
    }
}
