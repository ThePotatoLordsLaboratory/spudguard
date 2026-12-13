//! Immutable subject binding. Observer evidence can never select a target.
use serde::{Deserialize, Serialize};
use spud_proto::types::{ActionManifest, CaseId};
use spud_proto::{Rejected, Sha256Hex};
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Linkage {
    pub case_id: CaseId,
    pub target_id: String,
    pub recommendation_id: String,
    pub plan_digest: Sha256Hex,
    pub evidence_digest: Sha256Hex,
    pub subject_confirmed: bool,
}
impl Linkage {
    pub fn check(&self, m: &ActionManifest) -> Result<(), Rejected> {
        if !self.subject_confirmed {
            return Err(Rejected::new("observer_not_subject"));
        }
        if self.case_id != m.case_id
            || self.target_id != m.target_id
            || self.recommendation_id != m.recommendation_id
            || self.plan_digest != m.plan_digest
            || self.evidence_digest != m.evidence_digest
        {
            return Err(Rejected::new("linkage_mismatch"));
        }
        Ok(())
    }
}
