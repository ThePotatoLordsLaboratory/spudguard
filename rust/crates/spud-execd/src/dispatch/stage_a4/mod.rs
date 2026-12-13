//! Owner-approved, offline Stage A4 actions. Neither is a bridge command, a
//! standing authorization, a lease renewal or a promotion out of shadow.
//!
//! The default build exposes only request checks. The optional store adapter
//! takes executor-local observations, reuses the installed verifier, and holds
//! the normal writer lock through the last freshness check. No binary registers
//! these actions. Never construct observations from the request or the desk.
use crate::evidence::Request;
use spud_proto::{
    Rejected, Sha256Hex, Value,
    types::{ActionManifest, Layer, LeaseMode, ManifestKind, QuarantineLevel, manifest::MANIFEST_SCHEMA_V2},
};
use spud_response::auto::ActionClass;

#[cfg(feature = "store")]
mod owner;
#[cfg(feature = "store")]
mod readiness;
#[cfg(feature = "store")]
pub use owner::{LocalState, Recheck, admit_undo, collect_evidence};
#[cfg(feature = "store")]
pub use readiness::EvidenceReview;

/// Read-only binding checks. These do not verify a signature or confer authority.
#[derive(Clone, Copy)]
pub enum Plan<'a> {
    /// One fixed probe on one offline snapshot.
    Evidence(&'a Request),
    /// Digest computed by spud_remediate::exact_undo::Request::plan_digest.
    /// The file adapter independently checks every field of that request.
    Undo(&'a Sha256Hex),
}

impl Plan<'_> {
    fn class(self) -> ActionClass {
        match self {
            Self::Evidence(_) => ActionClass::CollectEvidence,
            Self::Undo(_) => ActionClass::ExactUndoFix,
        }
    }

    /// Require the exact instance-bound v2 profile. In particular a different
    /// preserve request, or a general S1 operation, cannot select these effects.
    pub fn check(self, m: &ActionManifest) -> Result<(), Rejected> {
        m.validate_shape()?;
        let mismatch = Rejected::new("offline_action_mismatch");
        if m.schema != MANIFEST_SCHEMA_V2
            || m.containment_id.is_none()
            || m.layers != [Layer::BridgeNft]
            || m.scope_nodes.len() != 1
            || m.plan_digest.is_zero()
            || m.evidence_digest.is_zero()
        {
            return Err(mismatch);
        }
        match self {
            Self::Evidence(request) => {
                if m.kind != ManifestKind::Preserve
                    || m.mode != LeaseMode::Lease
                    || !matches!(m.level, QuarantineLevel::Q1 | QuarantineLevel::Q2)
                    || m.case_id != request.case_id
                    || m.target_id != request.target_id
                    || m.containment_id != Some(request.containment_id)
                    || m.plan_digest != request.digest()?
                    || m.preserve.len() != 2
                    || m.preserve.get("action").and_then(Value::as_str) != Some(self.class().code())
                    || m.preserve.get("probe_id").and_then(Value::as_str) != Some(request.probe_id.as_str())
                {
                    return Err(mismatch);
                }
            }
            Self::Undo(digest) => {
                let b = m.remediation.as_ref().ok_or(mismatch)?;
                if m.kind != ManifestKind::RevertS1
                    || m.mode != LeaseMode::Hold
                    || m.level != QuarantineLevel::Q2
                    || !m.preserve.is_empty()
                    || &m.plan_digest != digest
                    || &b.steps_digest != digest
                    || b.proposal_digest.is_zero()
                    || b.rehearsal_receipt_digest.is_zero()
                    || b.apply_mode != "offline_helper"
                    || b.on_failure != "revert_S1_under_hold"
                {
                    return Err(mismatch);
                }
            }
        }
        Ok(())
    }
}

#[cfg(any(test, feature = "store"))]
mod timing;
#[cfg(feature = "store")]
pub use timing::Observation;

#[cfg(test)]
mod tests;
