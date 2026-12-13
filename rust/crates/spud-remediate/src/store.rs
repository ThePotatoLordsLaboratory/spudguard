//! Optional trusted configuration boundary. Never opens a database.
use crate::RemediateError;
use spud_proto::Sha256Hex;
use std::path::Path;
pub fn read_trusted_config(path: &Path) -> Result<(Vec<u8>, Sha256Hex), RemediateError> {
    spud_store::fs::read_trusted_config(path, 65536)
        .map(|(raw, d)| spud_proto::Sha256Hex::parse(&d).map(|h| (raw, h)).map_err(|_| RemediateError::Config))
        .map_err(|_| RemediateError::Config)?
}

/// Offline immutable proposal files, separate from desk/operator SQLite.
/// A failed write retains the reserved name for investigation; it is never replaced.
/// The owner-private directory must already exist and be trusted by the caller.
pub fn save_proposal(dir: &Path, proposal: &crate::RemediationProposal) -> Result<(), RemediateError> {
    use std::io::Write;
    let storage = |_| RemediateError::Rejected(spud_proto::Rejected::new("proposal_storage"));
    proposal.validate_shape()?;
    let case = proposal.case_ids.first().ok_or(spud_proto::Rejected::new("proposal_case_ids"))?;
    let bytes = proposal.canonical_bytes()?;
    crate::RemediationProposal::parse_for_case(case, &bytes)?;
    spud_store::fs::check_private_dir(dir).map_err(storage)?;
    let path = dir.join(format!("{}.json", proposal.proposal_id));
    spud_store::fs::create_private_file_excl(&path).map_err(storage)?;
    let mut file = spud_store::fs::open_private_append(&path).map_err(storage)?;
    file.write_all(&bytes).map_err(|_| spud_proto::Rejected::new("proposal_storage"))?;
    file.sync_all().map_err(|_| spud_proto::Rejected::new("proposal_storage"))?;
    spud_store::fs::sync_dir(dir).map_err(storage)?;
    Ok(())
}

/// Strict readback bound to an explicit case. No latest-file or schema guessing.
pub fn read_proposal(
    dir: &Path,
    id: spud_proto::types::ProposalId,
    case: &spud_proto::types::CaseId,
) -> Result<crate::RemediationProposal, RemediateError> {
    let storage = |_| RemediateError::Rejected(spud_proto::Rejected::new("proposal_storage"));
    spud_store::fs::check_private_dir(dir).map_err(storage)?;
    let bytes = spud_store::fs::read_private_file_bounded(
        &dir.join(format!("{id}.json")),
        crate::proposal::PROPOSAL_LIMITS.max_bytes as u64,
        spud_store::fs::ModeRule::ExactlyOwnerRw,
    )
    .map_err(storage)?;
    crate::RemediationProposal::parse_for_case(case, &bytes)
}
