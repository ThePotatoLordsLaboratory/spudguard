//! An owner-authorized rollback of a **single, already applied** offline
//! configuration replacement. It never authorizes the automatic fix class.
//!
//! The independently recorded FixApplied receipt binds the case, target and
//! proposal. The canonical Applied journal binds the original inode, owner,
//! mode, bytes, replacement and root. Obtain both digests from trusted custody
//! before signing. Recomputing them on a suspect tree cannot establish trust.
//!
//! The default build can prepare and check a binding. Only the optional store
//! adapter can publish a receipt or replace a file. It requires the same
//! exclusively owned, stopped tree as [crate::confined::Confined].

use crate::{
    Verb,
    execution::{Journal, Phase, Result, Step, require_regular},
    recovery::{self, ReceiptEvidence, ReceiptKind, ReceiptOutcome},
};
use serde::{Deserialize, Serialize};
use spud_proto::{
    Rejected, Sha256Hex,
    digest::sha256_hex,
    types::{
        ActionManifest, CaseId, Layer, LeaseId, LeaseMode, ManifestKind, QuarantineLevel, manifest::MANIFEST_SCHEMA_V2,
    },
};

#[cfg(feature = "store")]
mod file;
#[cfg(feature = "store")]
pub use file::{Recovery, apply, dry_run, read_receipt, recover};

/// The signed plan unambiguously distinguishes rollback from a forward fix.
pub const ACTION: &str = "exact_undo_fix";
pub const SCHEMA: &str = "spudguard.exact_undo_fix.v1";
const MAX_FILE: usize = 65_536;

/// Exact pins from the prior fix and the currently held target. No field
/// accepts a backup filename, a command, or bytes to install.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub case_id: CaseId,
    pub target_id: String,
    pub containment_id: LeaseId,
    pub fix_receipt_id: String,
    pub fix_receipt_digest: Sha256Hex,
    pub applied_journal_sha256: Sha256Hex,
    pub target_path: String,
    pub expected_current_sha256: Sha256Hex,
    pub restore_sha256: Sha256Hex,
    pub proposal_digest: Sha256Hex,
    pub rehearsal_receipt_digest: Sha256Hex,
}

/// Retained independently from the target tree. The state digest comes from
/// the executor's target-state observation, never from the rehearsal itself.
#[derive(Clone, Debug)]
pub struct UndoEvidence {
    pub fix: ReceiptEvidence,
    pub rehearsal: crate::rehearsal::RehearsalReceipt,
    pub target_state_digest: Sha256Hex,
}

impl UndoEvidence {
    /// Check the same diff, clone custody, V-checks and six-hour freshness as
    /// the forward transaction. The owner signs the whole rehearsal digest.
    pub fn check_rehearsal(&self, request: &Request, now: i64) -> Result<()> {
        let r = &self.rehearsal;
        if self.target_state_digest.is_zero()
            || r.expected_diff.is_zero()
            || spud_proto::types::Timestamp::from_secs(r.finished_at).is_err()
        {
            return Err(Rejected::new("rehearsal_binding_mismatch"));
        }
        r.validate(&request.proposal_digest, &self.target_state_digest, now)?;
        if r.digest()? != request.rehearsal_receipt_digest {
            return Err(Rejected::new("rehearsal_binding_mismatch"));
        }
        Ok(())
    }

    #[cfg(feature = "store")]
    fn check_approval(&self, request: &Request, manifest: &ActionManifest, now: i64) -> Result<()> {
        request.check_manifest(manifest, now)?;
        if self.fix.receipt.observed_at > manifest.signed_at || self.rehearsal.finished_at > manifest.signed_at {
            return Err(Rejected::new("undo_fix_postdates_approval"));
        }
        self.check_rehearsal(request, now)
    }
}

fn applied_step(journal: &Journal) -> Result<&Step> {
    let [step] = journal.steps.as_slice() else {
        return Err(Rejected::new("undo_single_replacement_required"));
    };
    let Some(verb @ (Verb::DeployReviewedConfig | Verb::RevertConfigFromBaseline)) = step.verb else {
        return Err(Rejected::new("undo_verb_refused"));
    };
    if journal.phase != Phase::Applied
        || journal.cursor != 1
        || journal.proposal.is_zero()
        || step.unit.is_some()
        || step.before.device != journal.root_device
        || step.before.mode & 0o7022 != 0
        || step.before.bytes.len() > MAX_FILE
        || step.after.as_ref().is_none_or(|bytes| bytes.len() > MAX_FILE || *bytes == step.before.bytes)
    {
        return Err(Rejected::new("undo_applied_receipt_required"));
    }
    require_regular(&step.before)?;
    crate::paths::check_path(verb, &step.path, None)?;
    Ok(step)
}

/// Content address of the original canonical Applied journal. An identical
/// proposal applied to another root or with a different preimage has another ID.
pub fn applied_journal_digest(journal: &Journal) -> Result<Sha256Hex> {
    applied_step(journal)?;
    spud_proto::digest(journal).map_err(|_| Rejected::new("undo_encoding"))
}

impl Request {
    /// The exact canonical, domain-separated digest for plan_digest and
    /// remediation.steps_digest in the signed RevertS1 manifest.
    pub fn plan_digest(&self) -> Result<Sha256Hex> {
        crate::text::token(&self.target_id, 120)?;
        spud_proto::types::text::token(&self.fix_receipt_id, recovery::MAX_RECEIPT_ID_LEN)?;
        crate::paths::check_path(Verb::DeployReviewedConfig, &self.target_path, None)?;
        if self.expected_current_sha256 == self.restore_sha256
            || self.fix_receipt_digest.is_zero()
            || self.applied_journal_sha256.is_zero()
            || self.expected_current_sha256.is_zero()
            || self.restore_sha256.is_zero()
            || self.proposal_digest.is_zero()
            || self.rehearsal_receipt_digest.is_zero()
        {
            return Err(Rejected::new("undo_request_invalid"));
        }
        #[derive(Serialize)]
        struct Plan<'a> {
            schema: &'static str,
            action: &'static str,
            request: &'a Request,
        }
        spud_proto::digest(&Plan { schema: SCHEMA, action: ACTION, request: self })
            .map_err(|_| Rejected::new("undo_encoding"))
    }

    /// Require a successful fix for this exact case, target and proposal.
    /// A self-consistent receipt without an independent record is insufficient.
    pub fn check_fix_receipt(&self, evidence: &ReceiptEvidence) -> Result<()> {
        self.plan_digest()?;
        let r = &evidence.receipt;
        if r.schema != recovery::RECEIPT_SCHEMA
            || r.kind != ReceiptKind::FixApplied
            || r.outcome != ReceiptOutcome::Passed
            || r.subject.is_some()
            || r.receipt_id != self.fix_receipt_id
            || r.case_id != self.case_id
            || r.target_digest != spud_proto::digest::digest_value(&spud_proto::Value::from(self.target_id.as_str()))
            || r.proposal_digest != self.proposal_digest
            || spud_proto::types::Timestamp::from_secs(r.observed_at).is_err()
            || r.digest != self.fix_receipt_digest
            || evidence.recorded_digest.as_ref() != Some(&r.digest)
            || r.compute_digest()? != r.digest
        {
            return Err(Rejected::new("undo_fix_receipt_mismatch"));
        }
        Ok(())
    }

    /// Check the prior executor record without accessing the target.
    pub fn check_applied(&self, journal: &Journal) -> Result<()> {
        self.plan_digest()?;
        let step = applied_step(journal)?;
        let after = step.after.as_ref().ok_or(Rejected::new("undo_applied_receipt_required"))?;
        if self.applied_journal_sha256 != applied_journal_digest(journal)?
            || self.proposal_digest != journal.proposal
            || self.target_path != step.path
            || self.expected_current_sha256 != sha256_hex(after)
            || self.restore_sha256 != sha256_hex(&step.before.bytes)
        {
            return Err(Rejected::new("undo_fix_mismatch"));
        }
        Ok(())
    }

    /// Shape and binding only. A matching manifest does not confer authority.
    pub fn check_manifest(&self, m: &ActionManifest, now: i64) -> Result<()> {
        m.validate_shape()?;
        if now < m.signed_at || now >= m.not_after {
            return Err(Rejected::new("approval_expired_or_changed"));
        }
        let binding = m.remediation.as_ref().ok_or(Rejected::new("undo_manifest_mismatch"))?;
        if m.schema != MANIFEST_SCHEMA_V2
            || m.kind != ManifestKind::RevertS1
            || m.mode != LeaseMode::Hold
            || m.level != QuarantineLevel::Q2
            || m.layers != [Layer::BridgeNft]
            || m.scope_nodes.len() != 1
            || !m.preserve.is_empty()
            || m.case_id != self.case_id
            || m.target_id != self.target_id
            || m.containment_id != Some(self.containment_id)
            || m.plan_digest != self.plan_digest()?
            || m.evidence_digest != self.fix_receipt_digest
            || binding.steps_digest != m.plan_digest
            || binding.proposal_digest != self.proposal_digest
            || binding.rehearsal_receipt_digest != self.rehearsal_receipt_digest
            || binding.apply_mode != "offline_helper"
            || binding.on_failure != "revert_S1_under_hold"
        {
            return Err(Rejected::new("undo_manifest_mismatch"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
