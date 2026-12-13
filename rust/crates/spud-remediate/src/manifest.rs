//! Exact remediation binding. The caller must independently admit the owner signature.
use crate::{proposal::RemediationProposal, rehearsal::RehearsalReceipt};
use spud_proto::{
    Rejected,
    types::{ActionManifest, LeaseMode, ManifestKind, QuarantineLevel},
};
pub fn check(
    m: &ActionManifest,
    p: &RemediationProposal,
    r: &RehearsalReceipt,
    target: &spud_proto::Sha256Hex,
    now: i64,
) -> Result<(), Rejected> {
    m.validate_shape()?;
    p.validate_shape()?;
    if m.kind != ManifestKind::RemediateApply
        || m.mode != LeaseMode::Hold
        || m.level != QuarantineLevel::Q2
        || m.target_id != p.target.target_id
        || !p.case_ids.contains(&m.case_id)
    {
        return Err(Rejected::new("remediation_manifest_mismatch"));
    }
    let b = m.remediation.as_ref().ok_or(Rejected::new("manifest_remediation"))?;
    let steps = spud_proto::digest(&p.actions).map_err(|_| Rejected::new("steps_encoding"))?;
    let mode = match p.apply_mode {
        crate::catalogue::ApplyMode::OfflineHelper => "offline_helper",
        crate::catalogue::ApplyMode::GuestAgent => "guest_agent",
    };
    if b.proposal_digest != p.digest
        || b.rehearsal_receipt_digest != r.digest()?
        || b.steps_digest != steps
        || b.apply_mode != mode
        || b.on_failure != "revert_S1_under_hold"
        || m.registry_digest != p.target.registry_digest
    {
        return Err(Rejected::new("remediation_manifest_mismatch"));
    }
    r.validate(&p.digest, target, now)
}
