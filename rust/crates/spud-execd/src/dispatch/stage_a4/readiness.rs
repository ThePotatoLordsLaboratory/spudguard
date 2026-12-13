//! Apply the existing manager gates to evidence collection. A digest alone
//! cannot establish dependency freshness or a scenario's permission to act.
//! Owner-directed rollback is a separate RevertS1 operation. The automatic
//! ExactUndoFix proposal remains shadow-only in spud-response.
use super::{ActionClass, LocalState};
use spud_proto::{
    Rejected,
    types::{ActionManifest, ManifestKind},
};
use spud_response::{
    deadline::TimePoint,
    denylist::Denylist,
    preflight::{PreflightRequest, RequestedAction},
    readiness::{ActionReadinessGate, ClockReading, ProposalRef, ReadinessPolicy},
    registry::RegistryTarget,
    scenario_playbooks::{ActionProposalCheck, ProposalVerdict, evaluate_proposal},
};

/// Manager-owned inputs for one incident. Never construct this from a desk
/// report or an approval envelope. The site policy may only tighten defaults.
#[derive(Clone, Debug)]
pub struct EvidenceReview {
    pub policy: ReadinessPolicy,
    pub proposal: ProposalRef,
    pub dependencies: PreflightRequest,
    pub scenario: ActionProposalCheck,
}

impl EvidenceReview {
    pub(super) fn obtain(state: &dyn LocalState, m: &ActionManifest) -> Result<Option<Self>, Rejected> {
        match m.kind {
            ManifestKind::Preserve => state.evidence_review(m).map(Some),
            ManifestKind::RevertS1 => Ok(None),
            _ => Err(Rejected::new("offline_action_mismatch")),
        }
    }

    pub(super) fn check(&self, m: &ActionManifest, target: &RegistryTarget, now: &TimePoint) -> Result<i64, Rejected> {
        let class = ActionClass::CollectEvidence;
        let refused = Rejected::new("evidence_readiness_refused");
        if m.kind != ManifestKind::Preserve
            || self.proposal.case_id != m.case_id
            || self.proposal.digest != m.plan_digest
            || self.proposal.created_at_secs > m.signed_at
            || m.target_id != target.target_id
            || self.dependencies.target.name != target.name
            || self.dependencies.target.ipv4 != target.ipv4
            || self.dependencies.action != RequestedAction::Class(class)
            || self.scenario.action != class
            || evaluate_proposal(&self.scenario) != ProposalVerdict::PermittedForExecution
        {
            return Err(refused);
        }
        let denylist = Denylist::compiled();
        let gate = ActionReadinessGate::new(self.policy, &denylist).map_err(|_| refused)?;
        let report = gate
            .evaluate(&self.proposal, &self.dependencies, &ClockReading::Trusted(now.clone()))
            .map_err(|_| refused)?;
        if !report.is_current(now.wall_ms.div_euclid(1000)) {
            return Err(refused);
        }
        report.valid_before_secs().ok_or(refused)
    }
}
