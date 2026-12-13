//! Case summary and states (SPUDGUARD-PLAN.md 3.5/3.6). Transition rules live
//! in spud-cases; this module only names the states.

use crate::types::ids::{CaseId, EventId, LeaseId, ProposalId, VerdictId};
use crate::types::severity::Severity;
use crate::types::time::Timestamp;
use serde::{Deserialize, Serialize};

/// Case states (SPUDGUARD-PLAN.md 3.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseState {
    /// new
    New,
    /// screening
    Screening,
    /// screened_cleared
    ScreenedCleared,
    /// queued
    Queued,
    /// investigating
    Investigating,
    /// verdict_recorded
    VerdictRecorded,
    /// retry_wait
    RetryWait,
    /// incomplete
    Incomplete,
    /// auto_cleared
    AutoCleared,
    /// awaiting_operator
    AwaitingOperator,
    /// operator_reviewed
    OperatorReviewed,
    /// operator_dismissed
    OperatorDismissed,
    /// containment_proposed
    ContainmentProposed,
    /// contained
    Contained,
    /// remediating
    Remediating,
    /// recovered
    Recovered,
    /// observe
    Observe,
    /// monitor
    Monitor,
    /// closed
    Closed,
    /// archived_aging_unreviewed
    ArchivedAgingUnreviewed,
}

impl CaseState {
    /// Map a Python queue state (`cases.STATES`) to the Rust state.
    pub fn from_legacy_queue_state(s: &str) -> Option<CaseState> {
        match s {
            "pending" => Some(CaseState::Queued),
            "processing" => Some(CaseState::Investigating),
            "needs_review" => Some(CaseState::AwaitingOperator),
            "incomplete" => Some(CaseState::Incomplete),
            _ => None,
        }
    }

    /// The Python queue state this maps back to, where one exists.
    pub fn to_legacy_queue_state(self) -> Option<&'static str> {
        match self {
            CaseState::Queued | CaseState::RetryWait => Some("pending"),
            CaseState::Investigating => Some("processing"),
            CaseState::AwaitingOperator | CaseState::VerdictRecorded => Some("needs_review"),
            CaseState::Incomplete => Some("incomplete"),
            _ => None,
        }
    }

    /// States with no outgoing transition except reopen.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            CaseState::ScreenedCleared
                | CaseState::AutoCleared
                | CaseState::OperatorDismissed
                | CaseState::Closed
                | CaseState::Incomplete
        )
    }
}

/// How well the host identity is established.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityAssurance {
    /// Device key / enrolment proven.
    Authenticated,
    /// Agent-claimed identity (e.g. Wazuh agent ID).
    Claimed,
    /// Network observation only.
    NetworkOnly,
    /// Not resolved (Python `identity_assurance: "unresolved"`).
    Unresolved,
}

/// Case summary row.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseSummary {
    /// Case identifier.
    pub case_id: CaseId,
    /// Event that opened the case.
    pub seed_event_id: EventId,
    /// Resolved host, or `None` (`unresolved-*`).
    pub host_id: Option<String>,
    /// Identity assurance.
    pub identity_assurance: IdentityAssurance,
    /// Source severity (never downgraded by context).
    pub severity: Severity,
    /// AI lane label.
    pub lane: String,
    /// Current state.
    pub state: CaseState,
    /// Investigation attempts so far.
    pub attempts: u32,
    /// Next retry time.
    pub next_attempt_at: Option<Timestamp>,
    /// Recorded verdict.
    pub verdict_id: Option<VerdictId>,
    /// Operator disposition label.
    pub operator_disposition: Option<String>,
    /// Containment leases/holds.
    pub lease_ids: Vec<LeaseId>,
    /// Remediation proposals.
    pub proposal_ids: Vec<ProposalId>,
    /// Created.
    pub created_at: Timestamp,
    /// Last update.
    pub updated_at: Timestamp,
}
