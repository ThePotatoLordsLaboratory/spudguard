//! RS0–RS14. No timer, model output, or unsigned request can relax a hold.
use crate::catalogue::TypedAction;
use spud_proto::Rejected;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemediationState {
    ContainedHold,
    Triaged,
    Preserved,
    Scoped,
    Proposed,
    Validated,
    Rehearsed,
    AwaitingApproval,
    Applying,
    Verifying,
    AwaitingRelax,
    Observing,
    AwaitingRelease,
    Monitoring,
    Closed,
    FailedSafe,
    ManualRunbook,
    RebuildPlanned,
    HeldNoFix,
    RevertedToS1,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Triage,
    Preserve,
    Scope,
    Propose,
    Validate,
    Rehearse,
    RequestApproval,
    Apply,
    Applied,
    Verified,
    Stepdown,
    ObservationComplete,
    ReleaseHold,
    Close,
    Decline,
    Fail,
    Revert,
}
/// Executor-owned evidence for a transition. Default denies every gate.
#[derive(Clone, Debug, Default)]
pub struct Gates {
    pub hold_verified: bool,
    pub deterministic_trigger: bool,
    pub preservation_verified: bool,
    pub capacity_ok: bool,
    pub facts_verified: bool,
    pub policy_valid: bool,
    pub rehearsal_verified: bool,
    pub baseline_fresh: bool,
    pub target_unchanged: bool,
    pub owner_signature: bool,
    pub q2_hold: bool,
    pub postconditions: bool,
    pub independent_diff: bool,
    pub health_ok: bool,
    pub zero_triggers: bool,
    pub blocking_tasks_attested: bool,
    pub frozen: bool,
}
#[derive(Clone, Debug)]
pub struct RemediationRecord {
    pub state: RemediationState,
    pub state_since: i64,
    pub last_time: i64,
    pub attempts: u32,
    pub observation_s: i64,
}
impl RemediationRecord {
    pub fn new(now: i64, observation_s: i64) -> Result<Self, Rejected> {
        if now < 0 || !(86400..=259200).contains(&observation_s) {
            return Err(Rejected::new("remediation_time"));
        }
        Ok(Self {
            state: RemediationState::ContainedHold,
            state_since: now,
            last_time: now,
            attempts: 0,
            observation_s,
        })
    }
    pub fn transition(&mut self, e: Event, g: &Gates, now: i64) -> Result<(), Rejected> {
        use RemediationState as S;
        if now < self.last_time {
            return Err(Rejected::new("clock_reversed"));
        }
        if g.frozen && !matches!(e, Event::Fail | Event::Decline | Event::Revert) {
            return Err(Rejected::new("executor_frozen"));
        }
        let next = match (self.state, e) {
            (S::ContainedHold, Event::Triage) if g.hold_verified && g.deterministic_trigger => S::Triaged,
            (S::Triaged, Event::Preserve) if g.preservation_verified && g.capacity_ok => S::Preserved,
            (S::Preserved, Event::Scope) if g.facts_verified => S::Scoped,
            (S::Scoped, Event::Propose) => S::Proposed,
            (S::Proposed, Event::Validate) if g.policy_valid => S::Validated,
            (S::Validated, Event::Rehearse) if g.rehearsal_verified => S::Rehearsed,
            (S::Rehearsed, Event::RequestApproval) if g.baseline_fresh && g.target_unchanged => S::AwaitingApproval,
            (S::AwaitingApproval, Event::Apply)
                if g.owner_signature && g.q2_hold && g.policy_valid && self.attempts < 2 =>
            {
                self.attempts += 1;
                S::Applying
            }
            (S::Applying, Event::Applied) if g.postconditions && g.q2_hold => S::Verifying,
            (S::Applying, Event::Revert) if g.q2_hold => S::RevertedToS1,
            (S::RevertedToS1, Event::Triage) if g.hold_verified => S::ContainedHold,
            (S::Verifying, Event::Verified) if g.independent_diff && g.health_ok => S::AwaitingRelax,
            (S::AwaitingRelax, Event::Stepdown) if g.owner_signature => S::Observing,
            (S::Observing, Event::ObservationComplete)
                if now.saturating_sub(self.state_since) >= self.observation_s && g.zero_triggers && g.health_ok =>
            {
                S::AwaitingRelease
            }
            (S::AwaitingRelease, Event::ReleaseHold) if g.owner_signature && g.blocking_tasks_attested => S::Monitoring,
            (S::Monitoring, Event::Close) if now.saturating_sub(self.state_since) >= 604800 && g.zero_triggers => {
                S::Closed
            }
            (S::AwaitingApproval, Event::Decline) => S::HeldNoFix,
            (s, Event::Fail) if s != S::Closed => S::FailedSafe,
            _ => return Err(Rejected::new("remediation_transition_refused")),
        };
        self.state = next;
        self.state_since = now;
        self.last_time = now;
        Ok(())
    }
}
/// One executor lock/admission covers snapshot, ordered steps, checks and revert.
/// Backends must keep Q2 in force and implement fixed recipes only.
pub trait ApplyBackend {
    fn snapshot_s1(&mut self) -> Result<(), Rejected>;
    fn interrupted(&mut self) -> bool;
    fn apply(&mut self, action: &TypedAction) -> Result<(), Rejected>;
    fn postcondition(&mut self, action: &TypedAction) -> Result<bool, Rejected>;
    fn revert_s1(&mut self) -> Result<(), Rejected>;
    fn verify_reverted(&mut self) -> Result<bool, Rejected>;
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyResult {
    Applied,
    RevertedToS1,
    FailedSafe,
}
/// Takes only an executor-re-evaluated policy outcome. Never takes raw AI text.
pub fn apply_same_admission(
    policy: &crate::policy::PolicyOutcome,
    backend: &mut dyn ApplyBackend,
) -> Result<ApplyResult, Rejected> {
    if !policy.apply_authorized() || policy.actions().is_empty() || policy.actions().len() > 5 {
        return Err(Rejected::new("policy_refused"));
    }
    backend.snapshot_s1()?;
    let mut failed = backend.interrupted();
    for action in policy.actions() {
        if failed {
            break;
        }
        failed = backend.interrupted()
            || backend.apply(action).is_err()
            || !backend.postcondition(action).unwrap_or(false)
            || backend.interrupted();
    }
    if !failed {
        return Ok(ApplyResult::Applied);
    }
    let reverted = backend.revert_s1().is_ok();
    let verified = backend.verify_reverted().unwrap_or(false);
    Ok(if reverted && verified { ApplyResult::RevertedToS1 } else { ApplyResult::FailedSafe })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn releases_need_fresh_signature_and_observation() {
        let mut r = RemediationRecord::new(0, 86400).unwrap();
        r.state = RemediationState::AwaitingRelax;
        assert!(r.transition(Event::Stepdown, &Gates::default(), 1).is_err());
        let g = Gates { owner_signature: true, zero_triggers: true, health_ok: true, ..Gates::default() };
        r.transition(Event::Stepdown, &g, 1).unwrap();
        assert!(r.transition(Event::ObservationComplete, &g, 86400).is_err());
        r.transition(Event::ObservationComplete, &g, 86401).unwrap();
        assert!(r.transition(Event::ReleaseHold, &g, 86402).is_err());
    }
    struct Back {
        interrupted: bool,
        fail: bool,
        revert: bool,
        steps: u32,
    }
    impl ApplyBackend for Back {
        fn snapshot_s1(&mut self) -> Result<(), Rejected> {
            Ok(())
        }
        fn interrupted(&mut self) -> bool {
            self.interrupted
        }
        fn apply(&mut self, _: &TypedAction) -> Result<(), Rejected> {
            self.steps += 1;
            Ok(())
        }
        fn postcondition(&mut self, _: &TypedAction) -> Result<bool, Rejected> {
            Ok(!self.fail)
        }
        fn revert_s1(&mut self) -> Result<(), Rejected> {
            self.revert = true;
            Ok(())
        }
        fn verify_reverted(&mut self) -> Result<bool, Rejected> {
            Ok(self.revert)
        }
    }
    #[test]
    fn interruption_and_postcondition_failure_revert_inside_admission() {
        let p = crate::policy::PolicyOutcome::fixture(vec![TypedAction::KeepQuarantined { level: "Q2".into() }]);
        for (interrupted, fail) in [(true, false), (false, true)] {
            let mut b = Back { interrupted, fail, revert: false, steps: 0 };
            assert_eq!(apply_same_admission(&p, &mut b).unwrap(), ApplyResult::RevertedToS1);
            assert!(b.revert);
            if interrupted {
                assert_eq!(b.steps, 0);
            }
        }
    }
}
