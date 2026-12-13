//! The wait for the owner, as a durable state machine.
//!
//! ```text
//!            created (decide → ask owner, would act or act now)
//!                │
//!             WAITING ── owner "deny" ─────────────▶ DENIED
//!                │  ├─── case changed / card ──────────▶ CASE_CHANGED | CARD
//!                │  ├─── class in shadow at the end ───▶ WOULD_ACT
//!                │  └─── (approve, or time limit) live ▶ DISPATCHING
//!                │                                         │ executor answer
//!                │                                         ├──▶ ACTED
//!                │                                         ├──▶ REFUSED
//!                │                                         └──▶ OUTCOME_UNKNOWN (restart, or no answer)
//! ```
//!
//! What a restart of the manager does in each state ([`on_restart`]):
//! - **waiting**: nothing is lost. The request is decided again at the next tick with fresh
//!   facts; its end time is stored as an absolute time, so time spent down counts. If it is
//!   picked up long after its end, [`super::decide::decide`] returns a card, not an action.
//! - **dispatching**: the manager may or may not have sent the standing authorisation. It
//!   **never builds or sends another**: the request ends as "outcome unknown" and becomes a
//!   card. The action, if it happened, ends by itself (kernel timeout or lease), and it stays
//!   charged against the limits, so a later request cannot make a second one inside them.
//!   The executor would refuse a resend anyway, because each authorisation's id is burned
//!   on first use.
//! - **ended** (any other state): nothing to do.
//!
//! No state leaves a machine restricted because the manager died: every action carries its own
//! end, enforced by the executor and the kernel, not by this table.
//!
//! The number of open requests is bounded ([`MAX_OPEN_REQUESTS`]), with at most one open per
//! class and machine and one per class and case.

use super::ActionClass;
use super::decide::{Decision, LiveAction, OwnerAnswer, Plan, Reason, ShadowAction};
use spud_proto::types::ManifestId;
use spud_proto::{Rejected, Sha256Hex};

/// Most requests waiting or dispatching at once, across the lab.
pub const MAX_OPEN_REQUESTS: usize = 8;
/// How long after a standing authorisation's own validity the manager waits for the
/// executor's answer before calling the outcome unknown.
pub const DISPATCH_ANSWER_GRACE_SECS: i64 = 60;

/// Where a request is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WaitState {
    /// Waiting for the owner or for its time limit.
    Waiting,
    /// The standing authorisation was recorded and may have been sent; no answer yet.
    Dispatching,
    /// The executor applied it.
    Acted,
    /// The class was in shadow: recorded only.
    WouldAct,
    /// The owner said no.
    Denied,
    /// The case changed (the threat ended, the class was switched off).
    CaseChanged,
    /// A condition failed at a later check: a card was left.
    Card,
    /// It may or may not have happened (restart or no answer). A card was left.
    OutcomeUnknown,
    /// The executor refused it.
    Refused,
}

impl WaitState {
    /// Every state.
    pub const ALL: [WaitState; 9] = [
        WaitState::Waiting,
        WaitState::Dispatching,
        WaitState::Acted,
        WaitState::WouldAct,
        WaitState::Denied,
        WaitState::CaseChanged,
        WaitState::Card,
        WaitState::OutcomeUnknown,
        WaitState::Refused,
    ];
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            WaitState::Waiting => "waiting",
            WaitState::Dispatching => "dispatching",
            WaitState::Acted => "acted",
            WaitState::WouldAct => "would_act",
            WaitState::Denied => "denied",
            WaitState::CaseChanged => "case_changed",
            WaitState::Card => "card",
            WaitState::OutcomeUnknown => "outcome_unknown",
            WaitState::Refused => "refused",
        }
    }
    /// Parse a stored code.
    pub fn parse(s: &str) -> Result<Self, Rejected> {
        WaitState::ALL.into_iter().find(|w| w.code() == s).ok_or(Rejected::new("invalid_wait_state"))
    }
    /// Still open (waiting or dispatching).
    pub fn is_open(self) -> bool {
        matches!(self, WaitState::Waiting | WaitState::Dispatching)
    }
}

/// What was sent to the executor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dispatch {
    /// The standing authorisation's id (burned by the executor on first use).
    pub manifest_id: ManifestId,
    /// Its digest.
    pub manifest_digest: Sha256Hex,
    /// The end of its validity window.
    pub not_after: i64,
    /// When the action ends by itself if applied.
    pub ends_at: i64,
}

/// A request as stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// Id.
    pub request_id: String,
    /// Case.
    pub case_id: String,
    /// Class.
    pub class: ActionClass,
    /// Machine.
    pub target: String,
    /// Created.
    pub created_at: i64,
    /// End of the wait.
    pub wait_until: i64,
    /// The owner's answer.
    pub owner: OwnerAnswer,
    /// When answered.
    pub answered_at: Option<i64>,
    /// State.
    pub state: WaitState,
    /// What was sent, once dispatching.
    pub dispatch: Option<Dispatch>,
    /// When it ended.
    pub ended_at: Option<i64>,
    /// Why it ended (stable code).
    pub end_reason: Option<String>,
}

/// What the caller must do next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Nothing changes.
    Nothing,
    /// Keep waiting; decide again at the next tick, at the latest at `until`.
    Wait {
        /// End of the wait.
        until: i64,
    },
    /// Record "dispatching" with the authorisation's id, digest and validity, and the ledger
    /// row, in one transaction; commit; only then send. Never send without that record.
    Dispatch(Plan<LiveAction>),
    /// Record the would-act ledger row and end the request as "would act".
    WouldAct(Plan<ShadowAction>),
    /// End the request.
    End {
        /// Final state.
        state: WaitState,
        /// Why (stable code).
        reason: &'static str,
        /// A limit stopped the class: counted (a `cap_tripped` event), not trouble.
        trips_class: bool,
        /// The owner said no to something the class proposed: a disagreement.
        disagreement: bool,
    },
}

/// Map a fresh decision onto a waiting request.
pub fn step(req: &Request, decision: &Decision) -> Result<Step, Rejected> {
    if req.state != WaitState::Waiting {
        return Err(Rejected::new("request_not_waiting"));
    }
    Ok(match decision {
        Decision::NoAction { reason: Reason::OwnerDenied, .. } => {
            Step::End { state: WaitState::Denied, reason: "owner_denied", trips_class: false, disagreement: true }
        }
        Decision::NoAction { reason, .. } => {
            Step::End { state: WaitState::CaseChanged, reason: reason.code(), trips_class: false, disagreement: false }
        }
        Decision::Card(c) => Step::End {
            state: WaitState::Card,
            // When a limit stopped it, the limit's own code, so its count names the limit.
            reason: c
                .reasons
                .iter()
                .find(|r| c.trips_class && r.trips_class())
                .or(c.reasons.first())
                .map_or("card", |r| r.code()),
            trips_class: c.trips_class,
            disagreement: false,
        },
        Decision::AskOwner { until, plan } => {
            if plan.class() != req.class {
                return Err(Rejected::new("request_class_mismatch"));
            }
            Step::Wait { until: *until }
        }
        Decision::WouldAct(plan) => {
            if plan.class() != req.class {
                return Err(Rejected::new("request_class_mismatch"));
            }
            Step::WouldAct(plan.clone())
        }
        Decision::ActNow(plan) => {
            if plan.class() != req.class {
                return Err(Rejected::new("request_class_mismatch"));
            }
            Step::Dispatch(plan.clone())
        }
    })
}

/// Record the owner's answer on a waiting request. "Deny" always wins over an earlier
/// "approve"; an "approve" after a "deny" is ignored.
pub fn on_owner_answer(req: &Request, answer: OwnerAnswer, at: i64) -> Result<Request, Rejected> {
    if req.state != WaitState::Waiting {
        return Err(Rejected::new("request_not_waiting"));
    }
    let mut r = req.clone();
    match (req.owner, answer) {
        (_, OwnerAnswer::None) => return Err(Rejected::new("owner_answer_empty")),
        (OwnerAnswer::Deny, _) => {}
        (_, OwnerAnswer::Deny) | (OwnerAnswer::None, OwnerAnswer::Approve) => {
            r.owner = answer;
            r.answered_at = Some(at);
        }
        (OwnerAnswer::Approve, OwnerAnswer::Approve) => {}
    }
    Ok(r)
}

/// What a restart does (see the module text).
pub fn on_restart(req: &Request) -> Step {
    match req.state {
        WaitState::Waiting => Step::Wait { until: req.wait_until },
        WaitState::Dispatching => Step::End {
            state: WaitState::OutcomeUnknown,
            reason: "manager_restarted_while_dispatching",
            trips_class: false,
            disagreement: false,
        },
        _ => Step::Nothing,
    }
}

/// The executor's answer to a dispatched request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecutorAnswer {
    /// Applied; ends by itself at `ends_at`.
    Applied {
        /// When it ends by itself.
        ends_at: i64,
        /// The handle the owner's one-tap undo uses (element or lease).
        undo_handle: String,
    },
    /// Refused, with the executor's code.
    Refused {
        /// Code.
        code: String,
    },
}

/// Map the executor's answer onto a dispatching request.
pub fn on_executor_answer(req: &Request, answer: &ExecutorAnswer) -> Result<Step, Rejected> {
    if req.state != WaitState::Dispatching {
        return Err(Rejected::new("request_not_dispatching"));
    }
    Ok(match answer {
        ExecutorAnswer::Applied { .. } => {
            Step::End { state: WaitState::Acted, reason: "applied", trips_class: false, disagreement: false }
        }
        ExecutorAnswer::Refused { .. } => {
            Step::End { state: WaitState::Refused, reason: "executor_refused", trips_class: false, disagreement: false }
        }
    })
}

/// A dispatching request with no answer long after its authorisation stopped being valid.
pub fn on_dispatch_timeout(req: &Request, now: i64) -> Step {
    match (&req.state, &req.dispatch) {
        (WaitState::Dispatching, Some(d)) if now > d.not_after.saturating_add(DISPATCH_ANSWER_GRACE_SECS) => {
            Step::End {
                state: WaitState::OutcomeUnknown,
                reason: "no_answer_from_executor",
                trips_class: false,
                disagreement: false,
            }
        }
        (WaitState::Dispatching, None) => Step::End {
            state: WaitState::OutcomeUnknown,
            reason: "dispatch_record_incomplete",
            trips_class: false,
            disagreement: false,
        },
        _ => Step::Nothing,
    }
}

/// Check a new request against the open ones: bounded in number, one per class and machine,
/// one per class and case.
pub fn check_bounds(open: &[Request], class: ActionClass, target: &str, case_id: &str) -> Result<(), Rejected> {
    let open: Vec<&Request> = open.iter().filter(|r| r.state.is_open()).collect();
    if open.len() >= MAX_OPEN_REQUESTS {
        return Err(Rejected::new("too_many_open_requests"));
    }
    if open.iter().any(|r| r.class == class && r.target == target) {
        return Err(Rejected::new("request_already_open_for_machine"));
    }
    if open.iter().any(|r| r.class == class && r.case_id == case_id) {
        return Err(Rejected::new("request_already_open_for_case"));
    }
    Ok(())
}
