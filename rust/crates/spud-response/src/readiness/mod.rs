//! Pre-action readiness gate: may this proposal even be **shown to the owner for approval**?
//!
//! [`ActionReadinessGate`] joins two questions that were answered separately:
//!
//! - are the dependencies of the action known and verified ([`crate::preflight`], always with
//!   the protected list); and
//! - is the proposal still in time, on a clock that can be trusted to say so.
//!
//! The answer is one [`ReadinessVerdict`] with the exact blockers behind it and the recovery
//! obligations the action carries:
//!
//! | Verdict | When |
//! |---|---|
//! | [`ReadinessVerdict::Refuse`] | a preflight conflict; an expired, stale, future-dated or unbounded proposal; a clock that is unknown or not qualified |
//! | [`ReadinessVerdict::Hold`] | a dependency is unknown, missing, stale, degraded or unqualified |
//! | [`ReadinessVerdict::AllowForApproval`] | no blocker at all |
//!
//! # What an allow means
//!
//! Only that asking the owner is not premature. It is not an approval and carries none:
//! [`ReadinessReport::requires_owner_signature`] is always true, and the decision
//! ([`crate::auto::decide`]), site policy, the protected list ([`crate::denylist`]), the
//! compiled allowance classes ([`crate::allowance`]), the caps ([`crate::caps`]), the owner's
//! signature and executor admission ([`crate::admission`]) all still apply ([`REMAINING_GATES`]).
//! The gate takes every input by shared reference, returns plain data that cannot be parsed back
//! into a report, and performs no I/O. [`ReadinessReport::is_current`] bounds how long an allow
//! may be relied on: no longer than the proposal's deadline or its least fresh receipt.
//!
//! [`snapshot`] files a finished report for the owner to read. That is the only I/O here, it is
//! never done by the gate, and what is read back is a record, not a [`ReadinessReport`].
//!
//! # The clock
//!
//! Preflight holds on an unhealthy time source, because a dependency may recover. This gate
//! refuses, because the deadline it must enforce cannot be judged without one. The original
//! hold stays in the list so the operator sees which reading to repair.
//!
//! Classes that are never automatic refuse here, as they do in preflight: this gate narrows the
//! closed list of classes and is not the route for an owner-initiated hold.

use crate::ResponseError;
use crate::auto::ActionClass;
use crate::deadline::{AuthorityClock, TimePoint};
use crate::denylist::Denylist;
use crate::preflight::{
    self, Check, Effect, PreflightFinding, PreflightPolicy, PreflightReport, PreflightRequest, RequestedAction,
};
use serde::{Serialize, Serializer};
use spud_proto::types::CaseId;
use spud_proto::{Rejected, Sha256Hex, Value};

pub mod snapshot;
#[cfg(test)]
mod tests;

pub use snapshot::{ReadinessSnapshot, read_readiness_snapshot_bounded, write_readiness_snapshot_atomic};

/// Schema of the canonical verdict. Not an execution or approval protocol.
pub const READINESS_SCHEMA: &str = "spudguard.action-readiness.v1";
/// Longest a proposal may live, and oldest it may be. The same six hours as remediation
/// policy rule PR5 (`spud_remediate::policy::MAX_PROPOSAL_AGE_S`), which this crate cannot name.
pub const MAX_PROPOSAL_AGE_SECS: i64 = 21_600;
/// Most blockers listed. Any further ones are counted, never dropped silently.
pub const MAX_BLOCKERS: usize = 64;
/// Largest canonical verdict.
pub const MAX_READINESS_BYTES: usize = 48 * 1024;
/// Longest boot identifier in a clock reading (the bound [`crate::deadline`] uses).
const MAX_BOOT_ID_LEN: usize = 64;

/// Every gate an allowed proposal still has to pass.
pub const REMAINING_GATES: [&str; 7] = [
    "class_decision",
    "class_modes_and_site_policy",
    "protected_list",
    "compiled_allowances",
    "caps",
    "owner_signature",
    "executor_admission",
];

/// What containment owes afterwards, whatever its outcome. These name the items of
/// `spud_remediate::recovery`; releasing the target settles none of them.
pub const AFTER_ACTION_OBLIGATIONS: [&str; 5] =
    ["containment_release", "service_health", "baseline_restore", "sensor_acknowledgement", "credential_rotation"];

/// The outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReadinessVerdict {
    /// Ready to be put to the owner. Not an approval.
    AllowForApproval,
    /// Wait until the listed dependencies are known.
    Hold,
    /// Do not propose this.
    Refuse,
}

impl ReadinessVerdict {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            ReadinessVerdict::AllowForApproval => "allow_for_approval",
            ReadinessVerdict::Hold => "hold",
            ReadinessVerdict::Refuse => "refuse",
        }
    }
}

impl Serialize for ReadinessVerdict {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.code())
    }
}

/// What the caller's clock said.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClockReading {
    /// A fresh observation the caller attests to.
    Trusted(TimePoint),
    /// No trusted observation. Always refuses.
    Unknown,
}

impl ClockReading {
    /// Read once. A clock that refuses is [`ClockReading::Unknown`].
    pub fn from_clock(clock: &dyn AuthorityClock) -> Self {
        clock.read_trusted().map_or(ClockReading::Unknown, ClockReading::Trusted)
    }

    fn now_secs(&self) -> Result<i64, Problem> {
        match self {
            ClockReading::Unknown => Err(Problem::ClockUnknown),
            ClockReading::Trusted(t) => {
                let now = t.wall_ms.div_euclid(1000);
                let boot_ok = t.boot_ms >= 0 && !t.boot_id.is_empty() && t.boot_id.len() <= MAX_BOOT_ID_LEN;
                if now > 0 && boot_ok { Ok(now) } else { Err(Problem::ClockInvalid) }
            }
        }
    }
}

/// The proposal being gated. The caller must have checked that it names the same target and
/// action as the preflight request; this gate cannot see inside the digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposalRef {
    /// Its case.
    pub case_id: CaseId,
    /// Its self digest. The zero digest is refused as malformed.
    pub digest: Sha256Hex,
    /// When it was made (unix seconds).
    pub created_at_secs: i64,
    /// When it stops being valid (unix seconds, exclusive). `None` refuses.
    pub not_after_secs: Option<i64>,
}

/// Gate policy. A site may only tighten it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadinessPolicy {
    /// Dependency freshness windows.
    pub preflight: PreflightPolicy,
    /// Oldest acceptable proposal.
    pub max_proposal_age_secs: i64,
}

impl Default for ReadinessPolicy {
    fn default() -> Self {
        Self::compiled()
    }
}

impl ReadinessPolicy {
    /// The compiled policy.
    pub const fn compiled() -> Self {
        ReadinessPolicy { preflight: PreflightPolicy::compiled(), max_proposal_age_secs: MAX_PROPOSAL_AGE_SECS }
    }

    /// Refuses anything looser than compiled. Codes: `readiness_policy_invalid`,
    /// `readiness_policy_looser_than_compiled`, and those of [`PreflightPolicy::validate`].
    pub fn validate(&self) -> Result<(), Rejected> {
        self.preflight.validate()?;
        if self.max_proposal_age_secs <= 0 {
            return Err(Rejected::new("readiness_policy_invalid"));
        }
        if self.max_proposal_age_secs > MAX_PROPOSAL_AGE_SECS {
            return Err(Rejected::new("readiness_policy_looser_than_compiled"));
        }
        Ok(())
    }
}

/// What is wrong with the clock or the proposal's timing. Every one refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Problem {
    ClockUnknown,
    ClockInvalid,
    ClockNotQualified,
    DeadlineMissing,
    DeadlineInvalid,
    DeadlineTooFar,
    DeadlineExpired,
    ProposalStale,
    ProposalFromFuture,
}

impl Problem {
    fn blocker(self) -> Blocker {
        let (domain, check, problem, reason) = match self {
            Problem::ClockUnknown => {
                ("clock", "trusted_clock", "clock_unknown", "There is no trusted clock reading, so no deadline holds.")
            }
            Problem::ClockInvalid => {
                ("clock", "trusted_clock", "clock_invalid", "The clock reading is malformed, so no deadline holds.")
            }
            Problem::ClockNotQualified => (
                "clock",
                "deadline_clock",
                "clock_not_qualified",
                "The time source or its offset is not verified, so no deadline holds.",
            ),
            Problem::DeadlineMissing => {
                ("proposal", "deadline", "deadline_missing", "The proposal does not say when it expires.")
            }
            Problem::DeadlineInvalid => {
                ("proposal", "deadline", "deadline_invalid", "The proposal expires before it was made.")
            }
            Problem::DeadlineTooFar => {
                ("proposal", "deadline", "deadline_too_far", "The proposal lives longer than any proposal may.")
            }
            Problem::DeadlineExpired => ("proposal", "deadline", "deadline_expired", "The proposal has expired."),
            Problem::ProposalStale => ("proposal", "age", "proposal_stale", "The proposal is too old."),
            Problem::ProposalFromFuture => {
                ("proposal", "age", "proposal_from_future", "The proposal is dated in the future.")
            }
        };
        Blocker { domain, check, problem, effect: "refuse", subject: None, reason }
    }
}

/// One reason the proposal is not ready. Every field but `subject` is a compiled constant;
/// `subject` is a dependent's validated name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Blocker {
    /// `clock`, `proposal`, or a preflight domain.
    pub domain: &'static str,
    /// The check.
    pub check: &'static str,
    /// What is wrong.
    pub problem: &'static str,
    /// `hold` or `refuse`.
    pub effect: &'static str,
    /// The dependent it concerns.
    pub subject: Option<String>,
    /// One plain sentence.
    pub reason: &'static str,
}

impl Blocker {
    fn refuses(&self) -> bool {
        self.effect == "refuse"
    }
}

impl From<&PreflightFinding> for Blocker {
    fn from(f: &PreflightFinding) -> Self {
        Blocker {
            domain: f.domain().code(),
            check: f.check.code(),
            problem: f.code(),
            effect: match f.effect() {
                Effect::Hold => "hold",
                Effect::Refuse => "refuse",
            },
            subject: f.subject.clone(),
            reason: f.reason(),
        }
    }
}

/// A recovery obligation of the action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Obligation {
    /// What is owed.
    pub obligation: &'static str,
    /// `before_action` or `after_action`.
    pub phase: &'static str,
    /// `verified` or `unverified` before the action; `owed` after it.
    pub state: &'static str,
}

/// The recovery checks preflight requires of an action.
fn recovery_checks(action: RequestedAction) -> &'static [Check] {
    match action {
        RequestedAction::Class(ActionClass::CollectEvidence) => &[Check::Qualification, Check::EvidenceCustody],
        _ => &[Check::Rollback, Check::LeaseExpiry, Check::Qualification],
    }
}

fn obligations(action: RequestedAction, report: Option<&PreflightReport>) -> Vec<Obligation> {
    let mut out: Vec<_> = recovery_checks(action)
        .iter()
        .map(|check| {
            let verified = report.is_some_and(|r| r.evidence.iter().any(|c| c.check == *check && c.satisfied));
            Obligation {
                obligation: check.code(),
                phase: "before_action",
                state: if verified { "verified" } else { "unverified" },
            }
        })
        .collect();
    if action != RequestedAction::Class(ActionClass::CollectEvidence) {
        out.extend(AFTER_ACTION_OBLIGATIONS.iter().map(|o| Obligation {
            obligation: o,
            phase: "after_action",
            state: "owed",
        }));
    }
    out
}

/// The result. Made only by [`ActionReadinessGate::evaluate`]; there is no parser for it
/// (a filed one is read back as a [`ReadinessSnapshot`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReadinessReport {
    schema: &'static str,
    privacy: &'static str,
    read_only: bool,
    execution_available: bool,
    grants_authority: bool,
    requires_owner_signature: bool,
    verdict: ReadinessVerdict,
    action: &'static str,
    case_id: CaseId,
    proposal_digest: Sha256Hex,
    target_digest: Sha256Hex,
    evaluated_at_secs: Option<i64>,
    valid_before_secs: Option<i64>,
    dependencies_evaluated: bool,
    blockers: Vec<Blocker>,
    omitted_blockers: u32,
    recovery_obligations: Vec<Obligation>,
    remaining_gates: [&'static str; 7],
}

impl ReadinessReport {
    /// The verdict.
    pub fn verdict(&self) -> ReadinessVerdict {
        self.verdict
    }
    /// Always true: no verdict stands in for the owner's signature.
    pub fn requires_owner_signature(&self) -> bool {
        self.requires_owner_signature
    }
    /// What blocks it, refusals first. At most [`MAX_BLOCKERS`].
    pub fn blockers(&self) -> &[Blocker] {
        &self.blockers
    }
    /// How many further blockers were left off the list.
    pub fn omitted_blockers(&self) -> u32 {
        self.omitted_blockers
    }
    /// What recovery needs, before and after.
    pub fn recovery_obligations(&self) -> &[Obligation] {
        &self.recovery_obligations
    }
    /// When an allow lapses (unix seconds, exclusive). `None` for any other verdict.
    pub fn valid_before_secs(&self) -> Option<i64> {
        self.valid_before_secs
    }
    /// An allow (only an allow has an end) that has not lapsed. Never a substitute for evaluating again.
    pub fn is_current(&self, now_secs: i64) -> bool {
        self.evaluated_at_secs.is_some_and(|at| now_secs >= at)
            && self.valid_before_secs.is_some_and(|until| now_secs < until)
    }
    /// Canonical JSON, at most [`MAX_READINESS_BYTES`]. Owner-private: it names dependents.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ResponseError> {
        let bytes = spud_proto::canonical::to_vec_serialize(self).map_err(|_| bad("readiness_encoding"))?;
        if bytes.len() > MAX_READINESS_BYTES {
            return Err(bad("readiness_too_large"));
        }
        Ok(bytes)
    }
}

/// The gate: a validated policy and the protected list.
#[derive(Clone, Copy, Debug)]
pub struct ActionReadinessGate<'a> {
    policy: ReadinessPolicy,
    denylist: &'a Denylist,
}

impl<'a> ActionReadinessGate<'a> {
    /// A gate with this policy. An unavailable protected list is accepted here and refuses every
    /// request, by its own fail-closed rule.
    pub fn new(policy: ReadinessPolicy, denylist: &'a Denylist) -> Result<Self, ResponseError> {
        policy.validate()?;
        Ok(ActionReadinessGate { policy, denylist })
    }

    /// Evaluate one proposal. A malformed proposal or request is an error, never a verdict.
    pub fn evaluate(
        &self,
        proposal: &ProposalRef,
        request: &PreflightRequest,
        clock: &ClockReading,
    ) -> Result<ReadinessReport, ResponseError> {
        if proposal.digest.is_zero() {
            return Err(bad("readiness_proposal_digest_invalid"));
        }
        if proposal.created_at_secs <= 0 {
            return Err(bad("readiness_proposal_time_invalid"));
        }
        let mut problems = Vec::new();
        let (now, report) = match clock.now_secs() {
            Ok(now) => {
                let report = preflight::evaluate_with_denylist(request, &self.policy.preflight, self.denylist, now)?;
                self.timing(proposal, now, &mut problems);
                if report.findings.iter().any(|f| matches!(f.check, Check::TimeSync | Check::ClockOffset)) {
                    problems.push(Problem::ClockNotQualified);
                }
                (Some(now), Some(report))
            }
            Err(problem) => {
                // Nothing can be fresh without a clock. The request is still held to its
                // bounds, at the proposal's own time, so a malformed one errors either way.
                preflight::evaluate(request, &self.policy.preflight, proposal.created_at_secs)?;
                problems.push(problem);
                (None, None)
            }
        };

        let mut blockers: Vec<Blocker> = problems.into_iter().map(Problem::blocker).collect();
        if let Some(r) = &report {
            blockers.extend(r.findings.iter().map(Blocker::from));
        }
        let verdict = if blockers.iter().any(Blocker::refuses) {
            ReadinessVerdict::Refuse
        } else if blockers.is_empty() && report.as_ref().is_some_and(PreflightReport::is_clear) {
            ReadinessVerdict::AllowForApproval
        } else {
            ReadinessVerdict::Hold
        };
        // Stable, so a cut list loses holds before refusals.
        blockers.sort_by_key(|b| !b.refuses());
        let omitted = blockers.len().saturating_sub(MAX_BLOCKERS);
        blockers.truncate(MAX_BLOCKERS);

        let valid_before_secs = match (&report, verdict) {
            (Some(r), ReadinessVerdict::AllowForApproval) => self.valid_before(proposal, r),
            _ => None,
        };
        Ok(ReadinessReport {
            schema: READINESS_SCHEMA,
            privacy: "owner_private_not_share_export",
            read_only: true,
            execution_available: false,
            grants_authority: false,
            requires_owner_signature: true,
            verdict,
            action: match request.action {
                RequestedAction::Class(c) => c.code(),
                RequestedAction::Never(n) => n.code(),
            },
            case_id: proposal.case_id.clone(),
            proposal_digest: proposal.digest.clone(),
            target_digest: spud_proto::digest::digest_value(&Value::from(request.target.name.as_str())),
            evaluated_at_secs: now,
            valid_before_secs,
            dependencies_evaluated: report.is_some(),
            blockers,
            omitted_blockers: u32::try_from(omitted).unwrap_or(u32::MAX),
            recovery_obligations: obligations(request.action, report.as_ref()),
            remaining_gates: REMAINING_GATES,
        })
    }

    fn timing(&self, p: &ProposalRef, now: i64, out: &mut Vec<Problem>) {
        match p.not_after_secs {
            None => out.push(Problem::DeadlineMissing),
            Some(end) if end <= p.created_at_secs => out.push(Problem::DeadlineInvalid),
            Some(end) => {
                if end.saturating_sub(p.created_at_secs) > MAX_PROPOSAL_AGE_SECS {
                    out.push(Problem::DeadlineTooFar);
                }
                if now >= end {
                    out.push(Problem::DeadlineExpired);
                }
            }
        }
        if now < p.created_at_secs {
            out.push(Problem::ProposalFromFuture);
        } else if now.saturating_sub(p.created_at_secs) > self.policy.max_proposal_age_secs {
            out.push(Problem::ProposalStale);
        }
    }

    /// The first second at which any part of an allow stops being true.
    fn valid_before(&self, p: &ProposalRef, r: &PreflightReport) -> Option<i64> {
        let age = p.created_at_secs.saturating_add(self.policy.max_proposal_age_secs).saturating_add(1);
        r.evidence
            .iter()
            .map(|c| c.evidence.observed_at_secs.saturating_add(c.check.ttl(&self.policy.preflight)).saturating_add(1))
            .chain([age])
            .chain(p.not_after_secs)
            .min()
    }
}

fn bad(code: &'static str) -> ResponseError {
    ResponseError::from(Rejected::new(code))
}
