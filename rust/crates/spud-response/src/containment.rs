//! Containment state machine: one per target and lease/hold
//! (QUARANTINE-AND-REMEDIATION.md §4.2, §5.6, §6.1, §6.5; SPUDGUARD-PLAN.md §3.6).
//!
//! ```text
//! PROPOSED → PLANNED → AWAITING_SIGNATURE ──(10 min)──▶ EXPIRED_PLAN
//!                          │ signed
//!                      DELIVERED ──(admission fail)──▶ REJECTED
//!                          │ intent fsynced (PersistedIntent)
//!                      APPLYING ──(any layer fails)──▶ ROLLING_BACK ─▶ RELEASED_VERIFIED | RECOVERY_PENDING
//!                    ACTIVE_UNVERIFIED ──(verify fails ×2)──▶ DEGRADED
//!                    ACTIVE_VERIFIED ⇄ RENEWING | ESCALATING | STEPPING_DOWN | AMENDING | UPGRADING | RESUMING
//!                          │ lease: expiry | signed release | console release | identity drift
//!                          │ hold:  signed release_hold | break-glass  (identity drift → SEVERED_PENDING_OWNER)
//!                      RELEASING ─▶ RELEASED_VERIFIED ─▶ CLOSED
//!                               └─▶ RECOVERY_PENDING (guardian retries)
//! ```
//!
//! Fail directions (Q&R §1.3): leases fail **open** (expiry needs nothing);
//! holds fail **closed** (never expire, never auto-release; drift maps to
//! sever). Every relaxation needs a fresh signature; nothing is pre-signed.

use crate::approval::KeyClass;
use crate::intent::{IntentAction, PersistedIntent};
use spud_proto::types::{
    ActionManifest, CaseId, Layer, Lease, LeaseId, LeaseMode, LeaseState, ManifestId, ManifestKind, QuarantineLevel,
};
use spud_proto::{Rejected, Sha256Hex};
use std::collections::BTreeMap;

/// Hold reminder (24 h), re-affirm (72 h) and review (7 d) ages (OD-28).
pub const HOLD_REMINDER_SECS: i64 = 24 * 3600;
/// Signed re-affirm interval; a lapse raises a critical alarm and never releases.
pub const HOLD_REAFFIRM_SECS: i64 = 72 * 3600;
/// Mandatory review age.
pub const HOLD_REVIEW_SECS: i64 = 7 * 24 * 3600;
/// Verification failures before `DEGRADED`.
pub const VERIFY_FAILURES_TO_DEGRADE: u8 = 2;
/// Manifest digests retained per containment.
pub const MAX_MANIFESTS_PER_CONTAINMENT: usize = 64;

/// States (Q&R §6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContainmentState {
    /// Recommendation exists.
    Proposed,
    /// Desk plan with typed fields.
    Planned,
    /// Card issued; waiting ≤ 10 min for a signature.
    AwaitingSignature,
    /// Plan expired unsigned.
    ExpiredPlan,
    /// Signed and delivered; admission passed.
    Delivered,
    /// Admission refused (signed refusal receipt).
    Rejected,
    /// Intent fsynced; layers being applied.
    Applying,
    /// A layer failed; undoing every layer.
    RollingBack,
    /// Elements active; outside verification pending.
    ActiveUnverified,
    /// Verification failed twice (alert; owner escalates or releases).
    Degraded,
    /// Verified per layer, out-of-guest.
    ActiveVerified,
    /// Signed renewal (lease) or re-affirm (hold) in progress.
    Renewing,
    /// Signed level increase in progress.
    Escalating,
    /// Signed level decrease in progress.
    SteppingDown,
    /// Signed allowance amendment in progress.
    Amending,
    /// Signed lease → hold upgrade in progress.
    Upgrading,
    /// Signed resume from pause in progress.
    Resuming,
    /// Hold whose identity changed: mapped to sever, waiting for the owner.
    SeveredPendingOwner,
    /// Undoing every layer.
    Releasing,
    /// Release verified.
    ReleasedVerified,
    /// Some layer could not be undone; guardian keeps retrying (critical alert).
    RecoveryPending,
    /// Handoff outcome recorded.
    Closed,
}

impl ContainmentState {
    /// snake_case label.
    pub fn as_str(self) -> &'static str {
        use ContainmentState::*;
        match self {
            Proposed => "proposed",
            Planned => "planned",
            AwaitingSignature => "awaiting_signature",
            ExpiredPlan => "expired_plan",
            Delivered => "delivered",
            Rejected => "rejected",
            Applying => "applying",
            RollingBack => "rolling_back",
            ActiveUnverified => "active_unverified",
            Degraded => "degraded",
            ActiveVerified => "active_verified",
            Renewing => "renewing",
            Escalating => "escalating",
            SteppingDown => "stepping_down",
            Amending => "amending",
            Upgrading => "upgrading",
            Resuming => "resuming",
            SeveredPendingOwner => "severed_pending_owner",
            Releasing => "releasing",
            ReleasedVerified => "released_verified",
            RecoveryPending => "recovery_pending",
            Closed => "closed",
        }
    }

    /// Elements are (or may be) in force: anything between applying and released.
    pub fn is_live(self) -> bool {
        use ContainmentState::*;
        matches!(
            self,
            Applying
                | RollingBack
                | ActiveUnverified
                | Degraded
                | ActiveVerified
                | Renewing
                | Escalating
                | SteppingDown
                | Amending
                | Upgrading
                | Resuming
                | SeveredPendingOwner
                | Releasing
                | RecoveryPending
        )
    }

    /// Active (a change verb may start).
    pub fn is_active(self) -> bool {
        matches!(
            self,
            ContainmentState::ActiveUnverified | ContainmentState::ActiveVerified | ContainmentState::Degraded
        )
    }

    /// A change is in progress.
    pub fn is_changing(self) -> bool {
        use ContainmentState::*;
        matches!(self, Renewing | Escalating | SteppingDown | Amending | Upgrading | Resuming)
    }

    /// No further transitions except `Close`.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            ContainmentState::ExpiredPlan
                | ContainmentState::Rejected
                | ContainmentState::ReleasedVerified
                | ContainmentState::Closed
        )
    }

    /// Map to the shared proto lifecycle (SPUDGUARD-PLAN.md §3.6).
    pub fn to_proto(self) -> LeaseState {
        use ContainmentState::*;
        match self {
            Proposed => LeaseState::Proposed,
            Planned | AwaitingSignature | ExpiredPlan => LeaseState::Planned,
            Delivered => LeaseState::Admitted,
            Rejected => LeaseState::Released,
            Applying => LeaseState::Applying,
            ActiveUnverified | Degraded | ActiveVerified | Renewing | Escalating | SteppingDown | Amending
            | Upgrading | Resuming => LeaseState::Active,
            SeveredPendingOwner => LeaseState::SeveredPendingOwner,
            RollingBack | Releasing => LeaseState::Releasing,
            ReleasedVerified | Closed => LeaseState::Released,
            RecoveryPending => LeaseState::RecoveryPending,
        }
    }
}

/// A change verb.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeKind {
    /// Lease renewal or hold re-affirm.
    Renew,
    /// Level up.
    Escalate,
    /// Level down.
    Stepdown,
    /// Allowance amendment (Q2 only).
    Amend,
    /// Lease → hold.
    Upgrade,
    /// Resume from pause.
    Resume,
}

impl ChangeKind {
    fn state(self) -> ContainmentState {
        match self {
            ChangeKind::Renew => ContainmentState::Renewing,
            ChangeKind::Escalate => ContainmentState::Escalating,
            ChangeKind::Stepdown => ContainmentState::SteppingDown,
            ChangeKind::Amend => ContainmentState::Amending,
            ChangeKind::Upgrade => ContainmentState::Upgrading,
            ChangeKind::Resume => ContainmentState::Resuming,
        }
    }
}

/// Why a release is requested (Q&R §5.6 rows).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseCause {
    /// Kernel element timeout elapsed.
    KernelExpiry,
    /// A verified signed manifest of `kind` by `class`.
    Signed {
        /// `release` or `release_hold`.
        kind: ManifestKind,
        /// Signer class.
        class: KeyClass,
    },
    /// Node console `spudguard release <lease_id>` (unsigned, physical presence).
    Console,
    /// A courier request without a signature.
    UnsignedCourier,
    /// Node-console break-glass `release-all`.
    BreakGlass,
    /// A transient read error (never releases).
    TransientError,
}

/// Plain transition events (data-free); [`Containment`] adds the data rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// Proposed → Planned.
    Plan,
    /// Planned → AwaitingSignature.
    IssueCard,
    /// AwaitingSignature → ExpiredPlan.
    PlanExpired,
    /// AwaitingSignature → Delivered.
    SignedAndAdmitted,
    /// Delivered → Rejected.
    AdmissionFailed,
    /// Delivered → Applying (needs a persisted intent).
    IntentPersisted,
    /// Applying | change → RollingBack.
    LayerFailed,
    /// RollingBack → ReleasedVerified | RecoveryPending.
    RolledBack {
        /// Every layer undone and verified.
        clean: bool,
    },
    /// Applying → ActiveUnverified.
    Applied,
    /// → ActiveVerified.
    VerifyOk,
    /// Verification failed (second failure → Degraded).
    VerifyFailed,
    /// Active → change state.
    BeginChange(ChangeKind),
    /// Change state → ActiveUnverified.
    ChangeApplied,
    /// Change failed (elements unchanged) → Degraded.
    ChangeFailed,
    /// Authorized release → Releasing.
    Release,
    /// Identity drift: lease → Releasing, hold → SeveredPendingOwner.
    IdentityDrift,
    /// Signed rebind of a severed hold → ActiveUnverified.
    Rebind,
    /// Releasing | RecoveryPending → ReleasedVerified.
    ReleaseVerified,
    /// Releasing | RecoveryPending → RecoveryPending.
    ReleaseFailed,
    /// ReleasedVerified | Rejected | ExpiredPlan → Closed.
    Close,
}

/// The pure transition function. `failures` is the verification failure count
/// **after** this event (for [`Event::VerifyFailed`]). Code: `invalid_transition`.
pub fn next(
    state: ContainmentState,
    mode: LeaseMode,
    event: Event,
    failures: u8,
) -> Result<ContainmentState, Rejected> {
    use ContainmentState as S;
    let bad = Err(Rejected::new("invalid_transition"));
    let to =
        match (state, event) {
            (S::Proposed, Event::Plan) => S::Planned,
            (S::Planned, Event::IssueCard) => S::AwaitingSignature,
            (S::AwaitingSignature, Event::PlanExpired) => S::ExpiredPlan,
            (S::AwaitingSignature, Event::SignedAndAdmitted) => S::Delivered,
            (S::Delivered, Event::AdmissionFailed) => S::Rejected,
            (S::Delivered, Event::IntentPersisted) => S::Applying,
            (S::Applying, Event::Applied) => S::ActiveUnverified,
            (S::Applying, Event::LayerFailed) => S::RollingBack,
            (s, Event::LayerFailed) if s.is_changing() => S::RollingBack,
            (S::RollingBack, Event::RolledBack { clean: true }) => S::ReleasedVerified,
            (S::RollingBack, Event::RolledBack { clean: false }) => S::RecoveryPending,
            (S::ActiveUnverified | S::Degraded | S::ActiveVerified, Event::VerifyOk) => S::ActiveVerified,
            (S::ActiveUnverified | S::ActiveVerified, Event::VerifyFailed) => {
                if failures >= VERIFY_FAILURES_TO_DEGRADE { S::Degraded } else { S::ActiveUnverified }
            }
            (S::Degraded, Event::VerifyFailed) => S::Degraded,
            (s, Event::BeginChange(k)) if s.is_active() => k.state(),
            (s, Event::ChangeApplied) if s.is_changing() => S::ActiveUnverified,
            (s, Event::ChangeFailed) if s.is_changing() => S::Degraded,
            (s, Event::Release)
                if s.is_active() || s.is_changing() || s == S::SeveredPendingOwner || s == S::Applying =>
            {
                S::Releasing
            }
            (s, Event::IdentityDrift) if s.is_active() || s.is_changing() => match mode {
                LeaseMode::Lease => S::Releasing,
                LeaseMode::Hold => S::SeveredPendingOwner,
            },
            (S::SeveredPendingOwner, Event::IdentityDrift) => S::SeveredPendingOwner,
            (S::SeveredPendingOwner, Event::Rebind) => S::ActiveUnverified,
            (S::Releasing | S::RecoveryPending, Event::ReleaseVerified) => S::ReleasedVerified,
            (S::Releasing | S::RecoveryPending, Event::ReleaseFailed) => S::RecoveryPending,
            (S::ReleasedVerified | S::Rejected | S::ExpiredPlan, Event::Close) => S::Closed,
            _ => return bad,
        };
    Ok(to)
}

/// Hold age alarms (never release).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HoldAlerts {
    /// 24 h reminder due.
    pub reminder: bool,
    /// 72 h re-affirm lapsed: critical alarm, no release.
    pub reaffirm_lapsed: bool,
    /// 7-day mandatory review due.
    pub review: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingChange {
    kind: ChangeKind,
    level: QuarantineLevel,
    mode: LeaseMode,
    expires_at: Option<i64>,
    manifest_digest: Option<Sha256Hex>,
}

/// One containment (lease or hold) as the executor tracks it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Containment {
    /// `lease_id = manifest_id` of the activating manifest (Q&R §7.2).
    pub lease_id: LeaseId,
    /// Activating manifest.
    pub manifest_id: ManifestId,
    /// Case.
    pub case_id: CaseId,
    /// Target.
    pub target_id: String,
    /// Current level.
    pub level: QuarantineLevel,
    /// Current mode.
    pub mode: LeaseMode,
    /// Layers in force.
    pub layers: Vec<Layer>,
    /// Nodes in scope.
    pub scope_nodes: Vec<String>,
    /// State.
    pub state: ContainmentState,
    /// Admission time.
    pub admitted_at: i64,
    /// First activation time.
    pub activated_at: Option<i64>,
    /// Lease expiry (leases only). A retry never extends beyond the signed seconds.
    pub expires_at: Option<i64>,
    /// When the hold was placed (holds only).
    pub hold_since: Option<i64>,
    /// Last signed re-affirm (holds only).
    pub reaffirmed_at: Option<i64>,
    /// Q3 pause in force (resume is its own signed verb).
    pub paused: bool,
    /// Consecutive verification failures.
    pub verify_failures: u8,
    /// Per-layer verification.
    pub per_layer_verified: BTreeMap<Layer, bool>,
    /// Admitted manifest digests (bounded).
    pub manifests: Vec<Sha256Hex>,
    /// Stable release reason.
    pub release_reason: Option<&'static str>,
    /// Digest of the last persisted intent.
    pub last_intent: Option<Sha256Hex>,
    pending: Option<PendingChange>,
}

fn manifest_lease_id(m: &ActionManifest) -> LeaseId {
    LeaseId::from_uuid(m.manifest_id.uuid())
}

impl Containment {
    /// A containment from an admitted `activate` (lease or hold) or `hold`
    /// manifest. Codes: `kind_not_activation`, `level_mode_not_allowed`,
    /// `manifest_seconds`.
    pub fn from_admission(m: &ActionManifest, digest: &Sha256Hex, now: i64) -> Result<Self, Rejected> {
        if !matches!(m.kind, ManifestKind::Activate | ManifestKind::Hold)
            || (m.kind == ManifestKind::Hold && m.mode != LeaseMode::Hold)
        {
            return Err(Rejected::new("kind_not_activation"));
        }
        if m.containment_id.is_some() {
            return Err(Rejected::new("activation_instance_binding"));
        }
        if !m.level.allows_mode(m.mode) {
            return Err(Rejected::new("level_mode_not_allowed"));
        }
        let (expires_at, hold_since) = match (m.mode, m.seconds) {
            (LeaseMode::Lease, Some(s)) => (Some(now.saturating_add(i64::from(s))), None),
            (LeaseMode::Hold, None) => (None, Some(now)),
            _ => return Err(Rejected::new("manifest_seconds")),
        };
        Ok(Containment {
            lease_id: manifest_lease_id(m),
            manifest_id: m.manifest_id,
            case_id: m.case_id.clone(),
            target_id: m.target_id.clone(),
            level: m.level,
            mode: m.mode,
            layers: m.layers.clone(),
            scope_nodes: m.scope_nodes.clone(),
            state: ContainmentState::Delivered,
            admitted_at: now,
            activated_at: None,
            expires_at,
            hold_since,
            reaffirmed_at: hold_since,
            paused: false,
            verify_failures: 0,
            per_layer_verified: BTreeMap::new(),
            manifests: vec![digest.clone()],
            release_reason: None,
            last_intent: None,
            pending: None,
        })
    }

    fn go(&mut self, event: Event) -> Result<(), Rejected> {
        self.state = next(self.state, self.mode, event, self.verify_failures)?;
        Ok(())
    }

    fn note_manifest(&mut self, digest: &Sha256Hex) {
        if self.manifests.len() >= MAX_MANIFESTS_PER_CONTAINMENT {
            self.manifests.remove(0);
        }
        self.manifests.push(digest.clone());
    }

    /// Delivered → Applying, only with a persisted `Apply` intent for this lease.
    /// Codes: `intent_mismatch`, `invalid_transition`.
    pub fn begin_apply(&mut self, intent: &PersistedIntent) -> Result<(), Rejected> {
        if intent.lease_id() != &self.lease_id || intent.action() != IntentAction::Apply {
            return Err(Rejected::new("intent_mismatch"));
        }
        self.go(Event::IntentPersisted)?;
        self.last_intent = Some(intent.digest().clone());
        Ok(())
    }

    /// Applying → ActiveUnverified.
    pub fn applied(&mut self, now: i64) -> Result<(), Rejected> {
        self.go(Event::Applied)?;
        self.activated_at = Some(now);
        Ok(())
    }

    /// A layer failed during apply or a change: roll back every layer.
    pub fn layer_failed(&mut self) -> Result<(), Rejected> {
        self.go(Event::LayerFailed)?;
        self.pending = None;
        self.release_reason = Some("operation_failed");
        Ok(())
    }

    /// Rollback finished.
    pub fn rolled_back(&mut self, clean: bool) -> Result<(), Rejected> {
        self.go(Event::RolledBack { clean })
    }

    /// Record outside verification (per layer).
    pub fn verified(&mut self, results: &[(Layer, bool)]) -> Result<(), Rejected> {
        for (layer, ok) in results {
            if !self.layers.contains(layer) {
                return Err(Rejected::new("verification_layer_scope"));
            }
            self.per_layer_verified.insert(*layer, *ok);
        }
        let all = !self.layers.is_empty() && self.layers.iter().all(|l| self.per_layer_verified.get(l) == Some(&true));
        if all {
            self.verify_failures = 0;
            self.go(Event::VerifyOk)
        } else {
            self.verify_failures = self.verify_failures.saturating_add(1);
            self.go(Event::VerifyFailed)
        }
    }

    /// Start a signed change from an admitted manifest. The caller must have
    /// persisted a `Change` intent first. Codes: `target_mismatch`,
    /// `case_mismatch`, `mode_mismatch`, `escalate_not_higher`,
    /// `stepdown_not_lower`, `q3_hold_only`, `already_hold`, `amend_q2_only`,
    /// `not_paused`, `renew_seconds`, `use_release`, `executor_verb`,
    /// `remediation_kind`, `target_already_contained`, `intent_mismatch`.
    pub fn begin_change(
        &mut self,
        m: &ActionManifest,
        digest: &Sha256Hex,
        now: i64,
        intent: &PersistedIntent,
    ) -> Result<ChangeKind, Rejected> {
        if intent.lease_id() != &self.lease_id || intent.action() != IntentAction::Change {
            return Err(Rejected::new("intent_mismatch"));
        }
        let change = self.plan_change(m, now)?;
        self.go(Event::BeginChange(change.kind))?;
        self.last_intent = Some(intent.digest().clone());
        let kind = change.kind;
        self.pending = Some(PendingChange { manifest_digest: Some(digest.clone()), ..change });
        Ok(kind)
    }

    /// All signed authority for this lineage must bind its immutable executor-owned ID.
    /// Persisted Lease/Intent records already retain this ID; never derive it from a new change.
    pub fn check_instance(&self, m: &ActionManifest) -> Result<(), Rejected> {
        if m.target_id != self.target_id || m.case_id != self.case_id {
            return Err(Rejected::new("containment_binding_mismatch"));
        }
        if m.schema != spud_proto::types::manifest::MANIFEST_SCHEMA_V2 || m.containment_id != Some(self.lease_id) {
            return Err(Rejected::new("containment_instance_mismatch"));
        }
        Ok(())
    }

    /// Validate against executor-owned state without writing an intent or changing it.
    pub fn validate_change(&self, m: &ActionManifest, now: i64) -> Result<ChangeKind, Rejected> {
        self.plan_change(m, now).map(|p| p.kind)
    }

    /// Validate a change without mutating (used by admission previews too).
    fn plan_change(&self, m: &ActionManifest, now: i64) -> Result<PendingChange, Rejected> {
        use ManifestKind as K;
        if m.target_id != self.target_id {
            return Err(Rejected::new("target_mismatch"));
        }
        if m.case_id != self.case_id {
            return Err(Rejected::new("case_mismatch"));
        }
        if m.kind != ManifestKind::Activate {
            self.check_instance(m)?;
        }
        if self.expiry_due(now) {
            return Err(Rejected::new("lease_expired"));
        }
        if m.layers != self.layers || m.scope_nodes != self.scope_nodes {
            return Err(Rejected::new("containment_scope_mismatch"));
        }
        if !self.state.is_active() {
            return Err(Rejected::new("invalid_transition"));
        }
        let same =
            |kind, level, mode, expires_at| PendingChange { kind, level, mode, expires_at, manifest_digest: None };
        match m.kind {
            K::Renew => {
                if m.level != self.level {
                    return Err(Rejected::new("level_mismatch"));
                }
                if m.mode != self.mode {
                    return Err(Rejected::new("mode_mismatch"));
                }
                match (self.mode, m.seconds) {
                    (LeaseMode::Lease, Some(s)) => {
                        Ok(same(ChangeKind::Renew, self.level, self.mode, Some(now.saturating_add(i64::from(s)))))
                    }
                    (LeaseMode::Hold, None) => Ok(same(ChangeKind::Renew, self.level, self.mode, None)),
                    _ => Err(Rejected::new("renew_seconds")),
                }
            }
            K::Escalate => {
                if m.level <= self.level {
                    return Err(Rejected::new("escalate_not_higher"));
                }
                if m.level == QuarantineLevel::Q3 && self.mode != LeaseMode::Hold {
                    return Err(Rejected::new("q3_hold_only"));
                }
                if m.mode != self.mode {
                    return Err(Rejected::new("mode_mismatch"));
                }
                Ok(same(ChangeKind::Escalate, m.level, self.mode, self.expires_at))
            }
            K::Stepdown => {
                if m.level >= self.level || m.level == QuarantineLevel::Q0 {
                    return Err(Rejected::new("stepdown_not_lower"));
                }
                if m.mode != self.mode {
                    return Err(Rejected::new("mode_mismatch"));
                }
                Ok(same(ChangeKind::Stepdown, m.level, self.mode, self.expires_at))
            }
            K::Hold => {
                if self.mode == LeaseMode::Hold {
                    return Err(Rejected::new("already_hold"));
                }
                if m.mode != LeaseMode::Hold || m.level < self.level {
                    return Err(Rejected::new("mode_mismatch"));
                }
                Ok(same(ChangeKind::Upgrade, m.level, LeaseMode::Hold, None))
            }
            K::AmendAllowance => {
                if self.level != QuarantineLevel::Q2 || m.level != QuarantineLevel::Q2 {
                    return Err(Rejected::new("amend_q2_only"));
                }
                if m.mode != self.mode {
                    return Err(Rejected::new("mode_mismatch"));
                }
                Ok(same(ChangeKind::Amend, self.level, self.mode, self.expires_at))
            }
            K::Resume => {
                if !self.paused {
                    return Err(Rejected::new("not_paused"));
                }
                Ok(same(ChangeKind::Resume, self.level, self.mode, self.expires_at))
            }
            K::EscalateRevertS1 => {
                // Q1 hold → Q2 hold first, then the revert (one admission, Q&R §6.5).
                if self.mode != LeaseMode::Hold || self.level != QuarantineLevel::Q1 || m.level != QuarantineLevel::Q2 {
                    return Err(Rejected::new("escalate_revert_requires_q1_hold"));
                }
                Ok(same(ChangeKind::Escalate, QuarantineLevel::Q2, LeaseMode::Hold, None))
            }
            K::Activate => Err(Rejected::new("target_already_contained")),
            K::Release | K::ReleaseHold => Err(Rejected::new("use_release")),
            K::Freeze | K::Unfreeze => Err(Rejected::new("executor_verb")),
            K::Preserve | K::RemediateApply | K::RevertS1 => Err(Rejected::new("remediation_kind")),
        }
    }

    /// Check a verb that does not change containment (preserve, remediation).
    /// Codes: `remediation_requires_q2_hold`, `revert_requires_q2_q3_hold`,
    /// `not_contained`, `target_mismatch`.
    pub fn check_remediation_kind(&self, m: &ActionManifest) -> Result<(), Rejected> {
        self.check_instance(m)?;
        if m.target_id != self.target_id {
            return Err(Rejected::new("target_mismatch"));
        }
        if !(self.state.is_active() || self.state == ContainmentState::SeveredPendingOwner) {
            return Err(Rejected::new("not_contained"));
        }
        let hold = self.mode == LeaseMode::Hold;
        match m.kind {
            ManifestKind::Preserve => Ok(()),
            ManifestKind::RemediateApply if hold && self.level == QuarantineLevel::Q2 => Ok(()),
            ManifestKind::RemediateApply => Err(Rejected::new("remediation_requires_q2_hold")),
            ManifestKind::RevertS1 if hold && matches!(self.level, QuarantineLevel::Q2 | QuarantineLevel::Q3) => Ok(()),
            ManifestKind::RevertS1 => Err(Rejected::new("revert_requires_q2_q3_hold")),
            _ => Err(Rejected::new("remediation_kind")),
        }
    }

    /// Commit the pending change.
    pub fn change_applied(&mut self, now: i64) -> Result<(), Rejected> {
        let p = self.pending.take().ok_or(Rejected::new("invalid_transition"))?;
        self.go(Event::ChangeApplied)?;
        if p.kind == ChangeKind::Upgrade {
            self.hold_since = Some(now);
        }
        if p.mode == LeaseMode::Hold && matches!(p.kind, ChangeKind::Renew | ChangeKind::Upgrade) {
            self.reaffirmed_at = Some(now);
        }
        if p.kind == ChangeKind::Resume {
            self.paused = false;
        }
        self.level = p.level;
        self.mode = p.mode;
        self.expires_at = p.expires_at;
        self.verify_failures = 0;
        self.per_layer_verified.clear();
        if let Some(d) = p.manifest_digest {
            self.note_manifest(&d);
        }
        Ok(())
    }

    /// The change could not be applied; elements are unchanged (alert).
    pub fn change_failed(&mut self) -> Result<(), Rejected> {
        self.pending = None;
        self.go(Event::ChangeFailed)
    }

    /// Release authority (Q&R §5.6). Returns the stable release reason.
    /// Codes: `lease_not_expired`, `hold_never_expires`, `unsigned_release_refused`,
    /// `transient_error_never_releases`, `hold_requires_release_hold`,
    /// `release_hold_on_lease`, `hold_requires_break_glass`, `key_class_kind`.
    pub fn authorize_release(&self, cause: ReleaseCause, now: i64) -> Result<&'static str, Rejected> {
        let lease = self.mode == LeaseMode::Lease;
        match cause {
            ReleaseCause::KernelExpiry if lease => {
                if self.expires_at.is_some_and(|e| now >= e) {
                    Ok("expired")
                } else {
                    Err(Rejected::new("lease_not_expired"))
                }
            }
            ReleaseCause::KernelExpiry => Err(Rejected::new("hold_never_expires")),
            ReleaseCause::UnsignedCourier => Err(Rejected::new("unsigned_release_refused")),
            ReleaseCause::TransientError => Err(Rejected::new("transient_error_never_releases")),
            ReleaseCause::BreakGlass => Ok("break_glass"),
            ReleaseCause::Console if lease => Ok("console_release"),
            ReleaseCause::Console => Err(Rejected::new("hold_requires_break_glass")),
            ReleaseCause::Signed { kind: ManifestKind::Release, class } if lease => {
                if matches!(class, KeyClass::Act | KeyClass::Totp | KeyClass::SshKey | KeyClass::TwoCodeApprove | KeyClass::Rel | KeyClass::Test | KeyClass::Auto) {
                    Ok("operator_release")
                } else {
                    Err(Rejected::new("key_class_kind"))
                }
            }
            ReleaseCause::Signed { kind: ManifestKind::Release, .. } => {
                Err(Rejected::new("hold_requires_release_hold"))
            }
            ReleaseCause::Signed { kind: ManifestKind::ReleaseHold, class } if !lease => {
                if matches!(class, KeyClass::Act | KeyClass::Totp | KeyClass::Test) {
                    Ok("hold_released")
                } else {
                    Err(Rejected::new("key_class_kind"))
                }
            }
            ReleaseCause::Signed { kind: ManifestKind::ReleaseHold, .. } => Err(Rejected::new("release_hold_on_lease")),
            ReleaseCause::Signed { .. } => Err(Rejected::new("use_release")),
        }
    }

    /// Authorized release → Releasing. Idempotent while already releasing.
    pub fn release(&mut self, cause: ReleaseCause, now: i64) -> Result<(), Rejected> {
        let reason = self.authorize_release(cause, now)?;
        if matches!(self.state, ContainmentState::Releasing | ContainmentState::RecoveryPending) {
            return Ok(());
        }
        if self.state.is_terminal() {
            return Ok(());
        }
        self.go(Event::Release)?;
        self.pending = None;
        self.release_reason = Some(reason);
        Ok(())
    }

    /// Wall-clock expiry due (leases only; holds never).
    pub fn expiry_due(&self, now: i64) -> bool {
        self.mode == LeaseMode::Lease && self.expires_at.is_some_and(|e| now >= e)
    }

    /// Executor-owned monotonic/boot expiry. Holds categorically refuse this path.
    /// Clock facts must come from the local guardian, never a carrier payload.
    pub fn guardian_expired(&mut self, now: i64, monotonic_due: bool, boot_changed: bool) -> Result<(), Rejected> {
        if self.mode != LeaseMode::Lease {
            return Err(Rejected::new("hold_never_expires"));
        }
        if !self.expiry_due(now) && !monotonic_due && !boot_changed {
            return Err(Rejected::new("lease_not_expired"));
        }
        if matches!(self.state, ContainmentState::Releasing | ContainmentState::RecoveryPending) {
            return Ok(());
        }
        self.go(Event::Release)?;
        self.pending = None;
        self.release_reason = Some("expired");
        Ok(())
    }

    /// Guardian: identity drift, disallowed config key, unarmed node.
    /// Lease → Releasing (fail open); hold → SeveredPendingOwner (fail closed).
    pub fn identity_drift(&mut self) -> Result<(), Rejected> {
        self.go(Event::IdentityDrift)?;
        self.pending = None;
        if self.mode == LeaseMode::Lease {
            self.release_reason = Some("identity_drift");
        }
        Ok(())
    }

    /// Signed rebind of a severed hold (`hold` kind for the same target).
    /// Codes: `target_mismatch`, `rebind_requires_hold`.
    pub fn rebind(&mut self, m: &ActionManifest, digest: &Sha256Hex, now: i64) -> Result<(), Rejected> {
        self.check_instance(m)?;
        if m.target_id != self.target_id {
            return Err(Rejected::new("target_mismatch"));
        }
        if m.kind != ManifestKind::Hold || m.mode != LeaseMode::Hold {
            return Err(Rejected::new("rebind_requires_hold"));
        }
        self.go(Event::Rebind)?;
        self.level = m.level;
        self.reaffirmed_at = Some(now);
        self.verify_failures = 0;
        self.per_layer_verified.clear();
        self.note_manifest(digest);
        Ok(())
    }

    /// Release outcome.
    pub fn release_done(&mut self, verified: bool) -> Result<(), Rejected> {
        self.go(if verified { Event::ReleaseVerified } else { Event::ReleaseFailed })
    }

    /// Close (handoff outcome recorded).
    pub fn close(&mut self) -> Result<(), Rejected> {
        self.go(Event::Close)
    }

    /// Mark the Q3 pause as in force (set by the hv layer).
    pub fn set_paused(&mut self) -> Result<(), Rejected> {
        if self.level != QuarantineLevel::Q3 || self.mode != LeaseMode::Hold {
            return Err(Rejected::new("pause_requires_q3_hold"));
        }
        self.paused = true;
        Ok(())
    }

    /// Hold age alarms (OD-28). Never releases.
    pub fn hold_alerts(&self, now: i64) -> HoldAlerts {
        if self.mode != LeaseMode::Hold || !self.state.is_live() {
            return HoldAlerts::default();
        }
        let since = self.hold_since.unwrap_or(self.admitted_at);
        let affirmed = self.reaffirmed_at.unwrap_or(since);
        HoldAlerts {
            reminder: now.saturating_sub(since) >= HOLD_REMINDER_SECS,
            reaffirm_lapsed: now.saturating_sub(affirmed) >= HOLD_REAFFIRM_SECS,
            review: now.saturating_sub(since) >= HOLD_REVIEW_SECS,
        }
    }

    /// The shared proto record.
    pub fn to_proto(&self) -> Result<Lease, Rejected> {
        let ts = |v: Option<i64>| v.map(spud_proto::types::Timestamp::from_secs).transpose();
        let lease = Lease {
            lease_id: self.lease_id,
            manifest_id: self.manifest_id,
            target_id: self.target_id.clone(),
            level: self.level,
            mode: self.mode,
            layers: self.layers.clone(),
            expires_at: if self.mode == LeaseMode::Lease { ts(self.expires_at)? } else { None },
            reaffirm_by: if self.mode == LeaseMode::Hold {
                ts(self.reaffirmed_at.map(|t| t.saturating_add(HOLD_REAFFIRM_SECS)))?
            } else {
                None
            },
            per_layer_verified: self.per_layer_verified.clone(),
            state: self.state.to_proto(),
            release_reason: self.release_reason.map(str::to_owned),
        };
        lease.validate()?;
        Ok(lease)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::intent::{INTENT_SCHEMA_V1, Intent, IntentStore, MemoryIntentStore};
    use crate::manifest::tests::manifest;

    const T0: i64 = 1_800_000_000;

    pub(crate) fn persisted(c: &Containment, action: IntentAction) -> PersistedIntent {
        let intent = Intent {
            schema: INTENT_SCHEMA_V1.into(),
            seq: 1,
            action,
            lease_id: c.lease_id,
            manifest_digest: None,
            target_id: c.target_id.clone(),
            level: c.level,
            mode: c.mode,
            desired_digest: Sha256Hex::zero(),
            expires_at: c.expires_at,
            authority_deadline: None,
            created_at: T0,
        };
        MemoryIntentStore::default().persist(&intent).unwrap()
    }

    pub(crate) fn active(kind: ManifestKind, level: QuarantineLevel, mode: LeaseMode) -> Containment {
        let m = manifest(kind, level, mode, T0);
        let mut c = Containment::from_admission(&m, &m.digest().unwrap(), T0).unwrap();
        let p = persisted(&c, IntentAction::Apply);
        c.begin_apply(&p).unwrap();
        c.applied(T0 + 1).unwrap();
        c.verified(&[(Layer::BridgeNft, true)]).unwrap();
        assert_eq!(c.state, ContainmentState::ActiveVerified);
        c
    }

    fn change(
        c: &mut Containment,
        kind: ManifestKind,
        level: QuarantineLevel,
        mode: LeaseMode,
        now: i64,
    ) -> Result<ChangeKind, Rejected> {
        let mut m = manifest(kind, level, mode, now);
        m.target_id = c.target_id.clone();
        m.case_id = c.case_id.clone();
        m.containment_id = Some(c.lease_id);
        let p = persisted(c, IntentAction::Change);
        let d = m.digest().unwrap();
        c.begin_change(&m, &d, now, &p)
    }

    #[test]
    fn apply_requires_persisted_intent_for_this_lease() {
        crate::denylist::enable_test_site();
        let m = manifest(ManifestKind::Activate, QuarantineLevel::Q2, LeaseMode::Lease, T0);
        let mut c = Containment::from_admission(&m, &m.digest().unwrap(), T0).unwrap();
        assert_eq!(c.expires_at, Some(T0 + 600));
        // Wrong lease or wrong action: refused, state unchanged.
        let mut other = c.clone();
        other.lease_id = LeaseId::new_v4();
        assert_eq!(c.begin_apply(&persisted(&other, IntentAction::Apply)).unwrap_err().code(), "intent_mismatch");
        assert_eq!(c.begin_apply(&persisted(&c.clone(), IntentAction::Release)).unwrap_err().code(), "intent_mismatch");
        assert_eq!(c.state, ContainmentState::Delivered);
        // Cannot skip to active.
        assert_eq!(c.applied(T0).unwrap_err().code(), "invalid_transition");
        c.begin_apply(&persisted(&c.clone(), IntentAction::Apply)).unwrap();
        assert_eq!(c.state, ContainmentState::Applying);
    }

    #[test]
    fn failed_layer_rolls_back_to_released_or_recovery() {
        crate::denylist::enable_test_site();
        for (clean, expect) in [(true, ContainmentState::ReleasedVerified), (false, ContainmentState::RecoveryPending)]
        {
            let m = manifest(ManifestKind::Activate, QuarantineLevel::Q2, LeaseMode::Lease, T0);
            let mut c = Containment::from_admission(&m, &m.digest().unwrap(), T0).unwrap();
            c.begin_apply(&persisted(&c.clone(), IntentAction::Apply)).unwrap();
            c.layer_failed().unwrap();
            assert_eq!(c.state, ContainmentState::RollingBack);
            c.rolled_back(clean).unwrap();
            assert_eq!(c.state, expect);
            assert_eq!(c.release_reason, Some("operation_failed"));
        }
    }

    #[test]
    fn two_verification_failures_degrade() {
        crate::denylist::enable_test_site();
        let m = manifest(ManifestKind::Activate, QuarantineLevel::Q2, LeaseMode::Lease, T0);
        let mut c = Containment::from_admission(&m, &m.digest().unwrap(), T0).unwrap();
        c.begin_apply(&persisted(&c.clone(), IntentAction::Apply)).unwrap();
        c.applied(T0).unwrap();
        c.verified(&[(Layer::BridgeNft, false)]).unwrap();
        assert_eq!(c.state, ContainmentState::ActiveUnverified);
        c.verified(&[(Layer::BridgeNft, false)]).unwrap();
        assert_eq!(c.state, ContainmentState::Degraded);
        assert_eq!(c.verified(&[(Layer::Unifi, true)]).unwrap_err().code(), "verification_layer_scope");
        c.verified(&[(Layer::BridgeNft, true)]).unwrap();
        assert_eq!(c.state, ContainmentState::ActiveVerified);
    }

    #[test]
    fn release_authority_table_for_leases() {
        crate::denylist::enable_test_site();
        let c = active(ManifestKind::Activate, QuarantineLevel::Q2, LeaseMode::Lease);
        let signed = |kind, class| ReleaseCause::Signed { kind, class };
        assert_eq!(c.authorize_release(ReleaseCause::KernelExpiry, T0 + 599).unwrap_err().code(), "lease_not_expired");
        assert_eq!(c.authorize_release(ReleaseCause::KernelExpiry, T0 + 600).unwrap(), "expired");
        assert_eq!(c.authorize_release(signed(ManifestKind::Release, KeyClass::Act), T0).unwrap(), "operator_release");
        assert_eq!(c.authorize_release(signed(ManifestKind::Release, KeyClass::SshKey), T0).unwrap(), "operator_release");
        assert_eq!(c.authorize_release(signed(ManifestKind::Release, KeyClass::Rel), T0).unwrap(), "operator_release");
        assert_eq!(
            c.authorize_release(signed(ManifestKind::Release, KeyClass::Admin), T0).unwrap_err().code(),
            "key_class_kind"
        );
        assert_eq!(
            c.authorize_release(signed(ManifestKind::ReleaseHold, KeyClass::Act), T0).unwrap_err().code(),
            "release_hold_on_lease"
        );
        assert_eq!(c.authorize_release(ReleaseCause::Console, T0).unwrap(), "console_release");
        assert_eq!(
            c.authorize_release(ReleaseCause::UnsignedCourier, T0).unwrap_err().code(),
            "unsigned_release_refused"
        );
        assert_eq!(
            c.authorize_release(ReleaseCause::TransientError, T0).unwrap_err().code(),
            "transient_error_never_releases"
        );
        assert_eq!(c.authorize_release(ReleaseCause::BreakGlass, T0).unwrap(), "break_glass");
    }

    #[test]
    fn release_authority_table_for_holds() {
        crate::denylist::enable_test_site();
        let c = active(ManifestKind::Activate, QuarantineLevel::Q3, LeaseMode::Hold);
        let signed = |kind, class| ReleaseCause::Signed { kind, class };
        assert_eq!(
            c.authorize_release(ReleaseCause::KernelExpiry, T0 + 10 * 86_400).unwrap_err().code(),
            "hold_never_expires"
        );
        assert_eq!(
            c.authorize_release(signed(ManifestKind::Release, KeyClass::Act), T0).unwrap_err().code(),
            "hold_requires_release_hold"
        );
        assert_eq!(
            c.authorize_release(signed(ManifestKind::ReleaseHold, KeyClass::Rel), T0).unwrap_err().code(),
            "key_class_kind"
        );
        assert_eq!(c.authorize_release(signed(ManifestKind::ReleaseHold, KeyClass::Act), T0).unwrap(), "hold_released");
        assert_eq!(c.authorize_release(ReleaseCause::Console, T0).unwrap_err().code(), "hold_requires_break_glass");
        assert_eq!(
            c.authorize_release(ReleaseCause::UnsignedCourier, T0).unwrap_err().code(),
            "unsigned_release_refused"
        );
        assert_eq!(c.authorize_release(ReleaseCause::BreakGlass, T0).unwrap(), "break_glass");
        assert!(!c.expiry_due(T0 + 365 * 86_400));
    }

    #[test]
    fn identity_drift_fails_open_for_leases_and_closed_for_holds() {
        crate::denylist::enable_test_site();
        let mut lease = active(ManifestKind::Activate, QuarantineLevel::Q2, LeaseMode::Lease);
        lease.identity_drift().unwrap();
        assert_eq!(lease.state, ContainmentState::Releasing);
        assert_eq!(lease.release_reason, Some("identity_drift"));
        let mut hold = active(ManifestKind::Activate, QuarantineLevel::Q2, LeaseMode::Hold);
        hold.identity_drift().unwrap();
        assert_eq!(hold.state, ContainmentState::SeveredPendingOwner);
        assert_eq!(hold.release_reason, None);
        // A severed hold still needs release_hold or break-glass.
        assert!(hold.release(ReleaseCause::Console, T0).is_err());
        // Signed rebind restores it.
        let mut m = manifest(ManifestKind::Hold, QuarantineLevel::Q2, LeaseMode::Hold, T0);
        m.target_id = hold.target_id.clone();
        m.containment_id = Some(hold.lease_id);
        m.case_id = hold.case_id.clone();
        hold.rebind(&m, &m.digest().unwrap(), T0 + 5).unwrap();
        assert_eq!(hold.state, ContainmentState::ActiveUnverified);
    }

    #[test]
    fn renew_escalate_stepdown_rules() {
        crate::denylist::enable_test_site();
        let mut c = active(ManifestKind::Activate, QuarantineLevel::Q1, LeaseMode::Lease);
        assert_eq!(
            change(&mut c, ManifestKind::Escalate, QuarantineLevel::Q1, LeaseMode::Lease, T0).unwrap_err().code(),
            "escalate_not_higher"
        );
        assert_eq!(
            change(&mut c, ManifestKind::Stepdown, QuarantineLevel::Q1, LeaseMode::Lease, T0).unwrap_err().code(),
            "stepdown_not_lower"
        );
        assert_eq!(
            change(&mut c, ManifestKind::Escalate, QuarantineLevel::Q3, LeaseMode::Hold, T0).unwrap_err().code(),
            "q3_hold_only"
        );
        assert_eq!(
            change(&mut c, ManifestKind::AmendAllowance, QuarantineLevel::Q1, LeaseMode::Lease, T0).unwrap_err().code(),
            "amend_q2_only"
        );
        assert_eq!(
            change(&mut c, ManifestKind::Activate, QuarantineLevel::Q1, LeaseMode::Lease, T0).unwrap_err().code(),
            "target_already_contained"
        );
        assert_eq!(
            change(&mut c, ManifestKind::Release, QuarantineLevel::Q1, LeaseMode::Lease, T0).unwrap_err().code(),
            "use_release"
        );
        assert_eq!(
            change(&mut c, ManifestKind::Escalate, QuarantineLevel::Q2, LeaseMode::Lease, T0).unwrap(),
            ChangeKind::Escalate
        );
        assert_eq!(c.state, ContainmentState::Escalating);
        c.change_applied(T0 + 2).unwrap();
        assert_eq!((c.level, c.state), (QuarantineLevel::Q2, ContainmentState::ActiveUnverified));
        // Renewal: new expiry from now, never from the old expiry.
        c.verified(&[(Layer::BridgeNft, true)]).unwrap();
        change(&mut c, ManifestKind::Renew, QuarantineLevel::Q2, LeaseMode::Lease, T0 + 300).unwrap();
        c.change_applied(T0 + 300).unwrap();
        assert_eq!(c.expires_at, Some(T0 + 300 + 600));
        // Upgrade to hold, then escalate to Q3, then step down.
        c.verified(&[(Layer::BridgeNft, true)]).unwrap();
        assert_eq!(
            change(&mut c, ManifestKind::Hold, QuarantineLevel::Q2, LeaseMode::Hold, T0 + 400).unwrap(),
            ChangeKind::Upgrade
        );
        c.change_applied(T0 + 400).unwrap();
        assert_eq!((c.mode, c.expires_at, c.hold_since), (LeaseMode::Hold, None, Some(T0 + 400)));
        c.verified(&[(Layer::BridgeNft, true)]).unwrap();
        change(&mut c, ManifestKind::Escalate, QuarantineLevel::Q3, LeaseMode::Hold, T0 + 500).unwrap();
        c.change_applied(T0 + 500).unwrap();
        assert_eq!(c.level, QuarantineLevel::Q3);
        c.set_paused().unwrap();
        c.verified(&[(Layer::BridgeNft, true)]).unwrap();
        change(&mut c, ManifestKind::Resume, QuarantineLevel::Q3, LeaseMode::Hold, T0 + 600).unwrap();
        c.change_applied(T0 + 600).unwrap();
        assert!(!c.paused);
        c.verified(&[(Layer::BridgeNft, true)]).unwrap();
        assert_eq!(
            change(&mut c, ManifestKind::Resume, QuarantineLevel::Q3, LeaseMode::Hold, T0).unwrap_err().code(),
            "not_paused"
        );
        assert_eq!(
            change(&mut c, ManifestKind::Hold, QuarantineLevel::Q3, LeaseMode::Hold, T0).unwrap_err().code(),
            "already_hold"
        );
        change(&mut c, ManifestKind::Stepdown, QuarantineLevel::Q2, LeaseMode::Hold, T0 + 700).unwrap();
        c.change_applied(T0 + 700).unwrap();
        assert_eq!(c.level, QuarantineLevel::Q2);
        assert!(c.to_proto().is_ok());
    }

    #[test]
    fn remediation_kinds_require_the_right_hold() {
        crate::denylist::enable_test_site();
        let c = active(ManifestKind::Activate, QuarantineLevel::Q2, LeaseMode::Lease);
        let mut m = manifest(ManifestKind::Preserve, QuarantineLevel::Q2, LeaseMode::Lease, T0);
        m.target_id = c.target_id.clone();
        m.containment_id = Some(c.lease_id);
        m.case_id = c.case_id.clone();
        assert!(c.check_remediation_kind(&m).is_ok());
        m.kind = ManifestKind::RemediateApply;
        assert_eq!(c.check_remediation_kind(&m).unwrap_err().code(), "remediation_requires_q2_hold");
        let h = active(ManifestKind::Activate, QuarantineLevel::Q2, LeaseMode::Hold);
        m.target_id = h.target_id.clone();
        m.containment_id = Some(h.lease_id);
        m.case_id = h.case_id.clone();
        assert!(h.check_remediation_kind(&m).is_ok());
        m.kind = ManifestKind::RevertS1;
        assert!(h.check_remediation_kind(&m).is_ok());
        let q1 = active(ManifestKind::Activate, QuarantineLevel::Q1, LeaseMode::Hold);
        m.target_id = q1.target_id.clone();
        m.containment_id = Some(q1.lease_id);
        m.case_id = q1.case_id.clone();
        assert_eq!(q1.check_remediation_kind(&m).unwrap_err().code(), "revert_requires_q2_q3_hold");
        // From Q1 the owner signs escalate_revert_S1 (Q2 hold first).
        let mut q1 = q1;
        assert_eq!(
            change(&mut q1, ManifestKind::EscalateRevertS1, QuarantineLevel::Q2, LeaseMode::Hold, T0).unwrap(),
            ChangeKind::Escalate
        );
    }

    #[test]
    fn hold_alerts_never_release() {
        crate::denylist::enable_test_site();
        let c = active(ManifestKind::Activate, QuarantineLevel::Q2, LeaseMode::Hold);
        assert_eq!(c.hold_alerts(T0 + 3600), HoldAlerts::default());
        let a = c.hold_alerts(T0 + HOLD_REAFFIRM_SECS);
        assert!(a.reminder && a.reaffirm_lapsed && !a.review);
        assert!(c.hold_alerts(T0 + HOLD_REVIEW_SECS).review);
        assert_eq!(c.state, ContainmentState::ActiveVerified);
    }

    #[test]
    fn released_is_terminal() {
        crate::denylist::enable_test_site();
        let mut c = active(ManifestKind::Activate, QuarantineLevel::Q2, LeaseMode::Lease);
        c.release(ReleaseCause::Console, T0).unwrap();
        c.release(ReleaseCause::Console, T0).unwrap(); // idempotent
        c.release_done(false).unwrap();
        assert_eq!(c.state, ContainmentState::RecoveryPending);
        c.release_done(true).unwrap();
        assert_eq!(c.state, ContainmentState::ReleasedVerified);
        assert_eq!(c.identity_drift().unwrap_err().code(), "invalid_transition");
        c.close().unwrap();
        assert_eq!(c.to_proto().unwrap().state, LeaseState::Released);
    }

    fn any_state() -> impl proptest::strategy::Strategy<Value = ContainmentState> {
        use ContainmentState::*;
        proptest::sample::select(vec![
            Proposed,
            Planned,
            AwaitingSignature,
            ExpiredPlan,
            Delivered,
            Rejected,
            Applying,
            RollingBack,
            ActiveUnverified,
            Degraded,
            ActiveVerified,
            Renewing,
            Escalating,
            SteppingDown,
            Amending,
            Upgrading,
            Resuming,
            SeveredPendingOwner,
            Releasing,
            ReleasedVerified,
            RecoveryPending,
            Closed,
        ])
    }

    fn any_event() -> impl proptest::strategy::Strategy<Value = Event> {
        proptest::sample::select(vec![
            Event::Plan,
            Event::IssueCard,
            Event::PlanExpired,
            Event::SignedAndAdmitted,
            Event::AdmissionFailed,
            Event::IntentPersisted,
            Event::LayerFailed,
            Event::RolledBack { clean: true },
            Event::RolledBack { clean: false },
            Event::Applied,
            Event::VerifyOk,
            Event::VerifyFailed,
            Event::BeginChange(ChangeKind::Renew),
            Event::BeginChange(ChangeKind::Escalate),
            Event::ChangeApplied,
            Event::ChangeFailed,
            Event::Release,
            Event::IdentityDrift,
            Event::Rebind,
            Event::ReleaseVerified,
            Event::ReleaseFailed,
            Event::Close,
        ])
    }

    proptest::proptest! {
        /// Only `IntentPersisted` enters `Applying`; nothing becomes live without it.
        #[test]
        fn applying_is_only_reached_through_a_persisted_intent(s in any_state(), e in any_event(), f in 0u8..4) {
            if let Ok(to) = next(s, LeaseMode::Lease, e, f) {
                if to == ContainmentState::Applying {
                    proptest::prop_assert_eq!(e, Event::IntentPersisted);
                }
                if !s.is_live() && to.is_live() {
                    proptest::prop_assert_eq!(to, ContainmentState::Applying);
                }
            }
        }

        /// Holds never leave containment except through Release (authorized) or Rebind.
        #[test]
        fn holds_never_auto_release(s in any_state(), e in any_event(), f in 0u8..4) {
            if let Ok(to) = next(s, LeaseMode::Hold, e, f) {
                if s.is_live() && !to.is_live() {
                    proptest::prop_assert!(matches!(e, Event::RolledBack { .. } | Event::ReleaseVerified), "hold left containment without rollback or verified release");
                }
                if e == Event::IdentityDrift {
                    proptest::prop_assert_eq!(to, ContainmentState::SeveredPendingOwner);
                }
            }
        }

        /// Terminal states only close.
        #[test]
        fn terminal_states_only_close(s in any_state(), e in any_event(), m in proptest::bool::ANY) {
            let mode = if m { LeaseMode::Lease } else { LeaseMode::Hold };
            if s.is_terminal() && let Ok(to) = next(s, mode, e, 0) {
                proptest::prop_assert_eq!(to, ContainmentState::Closed);
            }
        }
    }
}

#[cfg(test)]
mod lineage_tests {
    use super::*;
    #[test]
    fn stable_instance_survives_manifest_history_rotation_and_proto_persistence() {
        crate::denylist::enable_test_site();
        let mut c = super::tests::active(ManifestKind::Activate, QuarantineLevel::Q2, LeaseMode::Hold);
        let mut release = crate::manifest::tests::manifest(ManifestKind::ReleaseHold, c.level, c.mode, 1800000010);
        release.containment_id = Some(c.lease_id);
        release.case_id = c.case_id.clone();
        let root_digest = c.manifests[0].clone();
        for i in 0..MAX_MANIFESTS_PER_CONTAINMENT + 1 {
            c.note_manifest(&spud_proto::digest::sha256_hex(&i.to_be_bytes()));
        }
        assert!(!c.manifests.contains(&root_digest));
        c.check_instance(&release).unwrap();
        let saved = c.to_proto().unwrap();
        assert_eq!(release.containment_id, Some(saved.lease_id));
    }
}
