//! The recovery snapshot: one [`RecoveryChecklist`] filed for the owner to read.
//!
//! [`write_recovery_snapshot_atomic`] puts a checklist's canonical
//! `spudguard.recovery-checklist.v1` bytes in one `0600` file in an owner-only folder; the
//! console's `/readiness` page is what reads it. [`read_recovery_snapshot_bounded`] reads one
//! back.
//!
//! Filing a checklist releases nothing, rotates nothing and closes nothing. What is read back is
//! a [`RecoverySnapshot`]: what a file says, with no receipt behind it, and never a
//! [`RecoveryChecklist`].
//!
//! Both directions hold the bytes to the same rules, which are the console's own: canonical JSON
//! within [`SNAPSHOT_LIMITS`], the evaluator's closed codes, no claim of authority, and a status
//! that is exactly what the items add up to. So "fully recovered" over an unsettled credential
//! is never written and never read, and `containment_released_credentials_pending` can only be
//! filed, and read, as itself.

use super::{
    CHECKLIST_SCHEMA, ChecklistItem, CredentialItem, IncidentClass, Item, ItemState, LIMITATIONS, MAX_CHECKLIST_BYTES,
    MAX_CREDENTIALS, MAX_REFERENCE_LEN, NotRequiredReason, Problem, RecoveryChecklist, RecoveryStatus,
};
use crate::error::RemediateError;
use crate::proposal::MAX_HUMAN_TASKS;
use serde::{Deserialize, Deserializer};
use spud_proto::strict::{self, Limits};
use spud_proto::types::CaseId;
use spud_proto::types::text::token;
use spud_proto::{Rejected, Sha256Hex};
use std::path::Path;

mod file;
#[cfg(test)]
mod tests;

/// Largest snapshot: the checklist's own bound.
pub const MAX_SNAPSHOT_BYTES: usize = MAX_CHECKLIST_BYTES;
/// Most credentials listed: the record's and the plan's.
pub const MAX_REFERENCES: usize = MAX_CREDENTIALS + MAX_HUMAN_TASKS;
/// Strict parse budget, the same as the console's.
pub const SNAPSHOT_LIMITS: Limits = Limits {
    max_bytes: MAX_SNAPSHOT_BYTES,
    max_depth: 4,
    max_string_bytes: 256,
    max_container_items: MAX_REFERENCES,
    max_total_values: 512,
    allow_floats: false,
};

/// Not this schema's shape, or over a bound.
const FORMAT: &str = "recovery_snapshot_format";
/// Another schema, or a code the evaluator does not have.
const UNSUPPORTED: &str = "recovery_snapshot_unsupported";
/// It claims it may act, release or close.
const AUTHORITY: &str = "recovery_snapshot_claims_authority";
/// It contradicts itself.
const CONTRADICTION: &str = "recovery_snapshot_contradiction";

/// What in a plan points at exposed credentials.
const INDICATIONS: [&str; 5] = [
    "rotate_credential_task",
    "implicated_authorized_key_fact",
    "implicated_account_fact",
    "credential_action",
    "privilege_playbook",
];

/// What a snapshot file says. A record: its receipts are not checked again, and its readings
/// age. To rely on it, evaluate again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoverySnapshot {
    status: RecoveryStatus,
    case_id: CaseId,
    evaluated_at: Option<i64>,
    items: Vec<ChecklistItem>,
    credentials: Vec<CredentialItem>,
    bytes: Vec<u8>,
}

impl RecoverySnapshot {
    /// The status it records.
    pub fn recorded_status(&self) -> RecoveryStatus {
        self.status
    }
    /// Its case.
    pub fn case_id(&self) -> &CaseId {
        &self.case_id
    }
    /// When it was evaluated (unix seconds). `None`: there was no trusted clock.
    pub fn evaluated_at(&self) -> Option<i64> {
        self.evaluated_at
    }
    /// Every item it records, in order.
    pub fn items(&self) -> &[ChecklistItem] {
        &self.items
    }
    /// Every credential it records, by reference. Treat references as inert text.
    pub fn credentials(&self) -> &[CredentialItem] {
        &self.credentials
    }
    /// The file's bytes: canonical JSON. Owner-private.
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn parse(bytes: Vec<u8>) -> Result<Self, &'static str> {
        let value = strict::parse(&bytes, &SNAPSHOT_LIMITS).map_err(|_| FORMAT)?;
        if spud_proto::canonical::to_vec(&value) != bytes {
            return Err(FORMAT);
        }
        let raw: Raw = spud_proto::from_value(value).map_err(|_| FORMAT)?;
        raw.check(bytes)
    }
}

/// File `checklist` at `path`, replacing what is there, and return its size. All or nothing: on
/// an error before the rename, `path` is as it was. Grants and closes nothing.
///
/// `path` must be absolute, free of `..` and links, in an existing folder of the owner's that
/// is closed to everyone else (`0700`). Codes: `recovery_snapshot_path`, `_parent`,
/// `_destination`, `_io`; and for a checklist that does not hold together, `_too_large`,
/// `_format`, `_unsupported`, `_claims_authority` or `_contradiction`.
pub fn write_recovery_snapshot_atomic(path: &Path, checklist: &RecoveryChecklist) -> Result<usize, RemediateError> {
    let bytes = checklist.canonical_bytes();
    if bytes.len() > MAX_SNAPSHOT_BYTES {
        return Err(refused(file::Fault::TooLarge));
    }
    let snapshot = RecoverySnapshot::parse(bytes.to_vec()).map_err(bad)?;
    if snapshot.status != checklist.status
        || snapshot.items != checklist.items
        || snapshot.credentials != checklist.credentials
    {
        return Err(bad(CONTRADICTION));
    }
    file::write_atomic(path, &snapshot.bytes).map_err(refused)?;
    Ok(snapshot.bytes.len())
}

/// Read the snapshot at `path`: an ordinary `0600` file under the same folder rules, at most
/// [`MAX_SNAPSHOT_BYTES`]. Further codes: `recovery_snapshot_missing`, `_custody`.
pub fn read_recovery_snapshot_bounded(path: &Path) -> Result<RecoverySnapshot, RemediateError> {
    let bytes = file::read_bounded(path, MAX_SNAPSHOT_BYTES).map_err(refused)?;
    RecoverySnapshot::parse(bytes).map_err(bad)
}

fn bad(code: &'static str) -> RemediateError {
    Rejected::new(code).into()
}

fn refused(fault: file::Fault) -> RemediateError {
    bad(match fault {
        file::Fault::Path => "recovery_snapshot_path",
        file::Fault::Parent => "recovery_snapshot_parent",
        file::Fault::Destination => "recovery_snapshot_destination",
        file::Fault::Missing => "recovery_snapshot_missing",
        file::Fault::Custody => "recovery_snapshot_custody",
        file::Fault::TooLarge => "recovery_snapshot_too_large",
        file::Fault::Io => "recovery_snapshot_io",
    })
}

/// A member that may be null but must be there.
fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    Option::deserialize(d)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    schema: String,
    privacy: String,
    read_only: bool,
    execution_available: bool,
    can_release: bool,
    closes_case: bool,
    status: String,
    fully_recovered: bool,
    case_id: String,
    #[serde(deserialize_with = "nullable")]
    proposal_digest: Option<String>,
    #[serde(deserialize_with = "nullable")]
    target_digest: Option<String>,
    #[serde(deserialize_with = "nullable")]
    evaluated_at: Option<i64>,
    incident_classes: Vec<String>,
    items: Vec<RawItem>,
    host_containment: RawHost,
    credentials: RawCredentials,
    limitations: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawItem {
    item: String,
    state: String,
    #[serde(deserialize_with = "nullable")]
    problem: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHost {
    release: String,
    establishes_credential_safety: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCredentials {
    state: String,
    closed_by_host_release: bool,
    #[serde(deserialize_with = "nullable")]
    indicated_by: Option<Vec<String>>,
    references: Vec<RawReference>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReference {
    reference: String,
    state: String,
    #[serde(deserialize_with = "nullable")]
    problem: Option<String>,
    #[serde(deserialize_with = "nullable")]
    not_required_reason: Option<String>,
}

/// The one of `all` with this code.
fn coded<T: Copy>(all: &[T], code: fn(T) -> &'static str, text: &str) -> Result<T, &'static str> {
    all.iter().copied().find(|v| code(*v) == text).ok_or(UNSUPPORTED)
}

/// A state and its problem, if the evaluator can write the two together.
fn standing(state: &str, problem: Option<&str>) -> Result<(ItemState, Option<Problem>), &'static str> {
    let state = coded(ItemState::ALL, ItemState::code, state)?;
    let problem = problem.map(|p| coded(Problem::ALL, Problem::code, p)).transpose()?;
    if problem.map_or(state.is_settled(), |p| p.state() == state) { Ok((state, problem)) } else { Err(CONTRADICTION) }
}

impl Raw {
    fn check(self, bytes: Vec<u8>) -> Result<RecoverySnapshot, &'static str> {
        if self.schema != CHECKLIST_SCHEMA
            || self.privacy != "owner_private_not_share_export"
            || self.limitations != LIMITATIONS
        {
            return Err(UNSUPPORTED);
        }
        if !self.read_only
            || self.execution_available
            || self.can_release
            || self.closes_case
            || self.host_containment.establishes_credential_safety
            || self.credentials.closed_by_host_release
        {
            return Err(AUTHORITY);
        }
        let case_id = CaseId::parse(&self.case_id).map_err(|_| FORMAT)?;
        if ![&self.proposal_digest, &self.target_digest].into_iter().flatten().all(|d| Sha256Hex::parse(d).is_ok())
            || self.evaluated_at.is_some_and(|at| at <= 0)
            || self.credentials.references.len() > MAX_REFERENCES
        {
            return Err(FORMAT);
        }
        let status = coded(RecoveryStatus::ALL, RecoveryStatus::code, &self.status)?;
        let classes = self
            .incident_classes
            .iter()
            .map(|c| coded(IncidentClass::ALL, IncidentClass::code, c))
            .collect::<Result<Vec<_>, _>>()?;
        let indicated_by = self.credentials.indicated_by.as_deref();
        if !indicated_by.unwrap_or_default().iter().all(|i| INDICATIONS.contains(&i.as_str())) {
            return Err(UNSUPPORTED);
        }
        // Every item, once, in order.
        if !self.items.iter().map(|i| i.item.as_str()).eq(Item::ALL.iter().map(|i| i.code())) {
            return Err(UNSUPPORTED);
        }
        let items = Item::ALL
            .iter()
            .zip(&self.items)
            .map(|(item, i)| {
                let (state, problem) = standing(&i.state, i.problem.as_deref())?;
                Ok(ChecklistItem { item: *item, state, problem })
            })
            .collect::<Result<Vec<_>, &'static str>>()?;
        let credentials = self
            .credentials
            .references
            .into_iter()
            .map(|r| {
                token(&r.reference, MAX_REFERENCE_LEN).map_err(|_| FORMAT)?;
                let (state, problem) = standing(&r.state, r.problem.as_deref())?;
                let not_required_reason = r
                    .not_required_reason
                    .map(|c| coded(NotRequiredReason::ALL, NotRequiredReason::code, &c))
                    .transpose()?;
                Ok(CredentialItem { reference: r.reference, state, problem, not_required_reason })
            })
            .collect::<Result<Vec<_>, &'static str>>()?;

        let state_of = |item| items.iter().find(|i| i.item == item).map(|i| i.state.code());
        let consistent = consistent(status, &items, &credentials, &classes, indicated_by, self.evaluated_at)
            && self.fully_recovered == (status == RecoveryStatus::FullyRecovered)
            && self.proposal_digest.is_some() == indicated_by.is_some()
            && self.target_digest.is_some() == indicated_by.is_some()
            && state_of(Item::ContainmentRelease) == Some(self.host_containment.release.as_str())
            && state_of(Item::CredentialRotation) == Some(self.credentials.state.as_str());
        if !consistent {
            return Err(CONTRADICTION);
        }
        Ok(RecoverySnapshot { status, case_id, evaluated_at: self.evaluated_at, items, credentials, bytes })
    }
}

/// Whether the evaluator could have written all of this together. `indicated_by` is present only
/// when there was a plan.
fn consistent(
    status: RecoveryStatus,
    items: &[ChecklistItem],
    credentials: &[CredentialItem],
    classes: &[IncidentClass],
    indicated_by: Option<&[String]>,
    evaluated_at: Option<i64>,
) -> bool {
    let problem_of = |item| items.iter().find(|i| i.item == item).and_then(|i| i.problem);
    let rotation = items.iter().find(|i| i.item == Item::CredentialRotation).map(|i| (i.state, i.problem));
    let no_plan = Some(Problem::PlanMissing);

    // The status is worked out again from the items, by the evaluator's own rule.
    status == super::status(problem_of(Item::ContainmentRelease) == Some(Problem::StillContained), items)
        && classes.is_sorted_by(|a, b| a < b)
        && !classes.is_empty()
        && credentials.is_sorted_by(|a, b| a.reference < b.reference)
        // Only these can be called "not required".
        && items.iter().all(|i| {
            i.state != ItemState::NotRequired
                || matches!(i.item, Item::FixApplied | Item::BlockingTasks | Item::CredentialRotation)
        })
        // With no plan nothing is verified.
        && (problem_of(Item::Plan) == no_plan) == indicated_by.is_none()
        && (indicated_by.is_some()
            || items.iter().all(|i| i.problem == no_plan || i.problem == Some(Problem::StillContained))
                && credentials.iter().all(|c| c.problem == no_plan))
        // With no clock nothing that needs a dated receipt is.
        && (evaluated_at.is_some()
            || items.iter().all(|i| i.item == Item::Plan || i.state != ItemState::Verified)
                && credentials.iter().all(|c| !c.state.is_settled()))
        // Credentials are as settled as the least settled of them, and unknown when none is named.
        && match credentials.iter().map(|c| c.state).max() {
            Some(worst) => credentials.iter().any(|c| c.state == worst && rotation == Some((c.state, c.problem))),
            None => rotation.is_some_and(|(_, p)| matches!(p, Some(Problem::RotationUnknown | Problem::PlanMissing))),
        }
        // "Not required" needs a reason, and one this incident accepts.
        && credentials.iter().all(|c| match (c.state, c.not_required_reason) {
            (ItemState::NotRequired, Some(reason)) => {
                indicated_by.is_some_and(<[String]>::is_empty) && classes.iter().all(|k| k.accepts_not_required(reason))
            }
            (ItemState::NotRequired, None) | (ItemState::Verified, Some(_)) => false,
            _ => true,
        })
}
