//! Post-recovery verification checklist: is this incident actually over?
//!
//! Letting a host back onto the network and making stolen credentials useless are two
//! different jobs (PROJECT-ADDITIONS.md #4: "releasing a host does not prove stolen credentials
//! are safe"). [`evaluate`] keeps them apart. It joins one strictly parsed proposal with the
//! receipts recorded for it and answers with a [`RecoveryChecklist`]:
//!
//! | [`RecoveryStatus`] | Meaning |
//! |---|---|
//! | `containment_active` | the host is still contained |
//! | `containment_released_credentials_pending` | the host was released, and credential rotation is not settled |
//! | `incomplete` | something else is missing, unknown, failed or tampered with |
//! | `fully_recovered` | every item is verified |
//!
//! # What settles credentials
//!
//! [`CredentialRotation::Verified`] for every credential the plan or the record names.
//! [`CredentialRotation::NotRequired`] is accepted only where nothing points the other way: not
//! for a credential the plan names, not when the plan indicates credential exposure
//! ([`crate::decision_card`]), and not for a class whose compromise is credential-bearing
//! ([`IncidentClass`]). Saying nothing is never "not required". No receipt about the host,
//! including its release, ever counts towards credentials.
//!
//! # What a receipt proves
//!
//! Each obligation wants its own [`ReceiptKind`], bound to this case, target and plan, whose
//! digest matches both its own content and the digest the caller read from its receipt record.
//! That catches a swapped, edited or replayed receipt. It does not authenticate the recorder:
//! the caller must take `recorded_digest` from a store it trusts. A revert to the pre-fix
//! snapshot (S1) is not a baseline: it restores the compromised state, so it has no receipt kind.
//!
//! The evaluation is pure (no I/O; the caller passes the clock), grants nothing, and closes no
//! case: the state machine ([`crate::state`]) and its owner signatures still decide that.
//! [`snapshot`] files a finished checklist for the owner to read, and is the only I/O here.
//! [`scenario_templates`] says what else each attack scenario owes.

use crate::catalogue::Verb;
use crate::error::{RemediateError, reject};
use crate::playbook::RuleFamily;
use crate::policy::MAX_PROPOSAL_AGE_S;
use crate::proposal::{HumanTaskKind, PolicyResultTag, RemediationProposal};
use scenario_templates::{CHECK_BACKUP, CHECK_PERSISTENCE, CHECK_SENSOR};
use serde::{Deserialize, Serialize};
use spud_proto::strict::Limits;
use spud_proto::types::CaseId;
use spud_proto::types::text::token;
use spud_proto::{Rejected, Sha256Hex, Value};
use std::collections::{BTreeMap, BTreeSet};

pub mod scenario_templates;
pub mod snapshot;
#[cfg(test)]
mod tests;

pub use scenario_templates::{
    SCENARIO_RECOVERY_TEMPLATES, ScenarioCheck, ScenarioRecord, ScenarioRecoveryTemplate,
    build_initial_checklist_for_scenario, evaluate_scenario, scenario_recovery_template,
};
pub use snapshot::{RecoverySnapshot, read_recovery_snapshot_bounded, write_recovery_snapshot_atomic};

/// Schema of the canonical checklist.
pub const CHECKLIST_SCHEMA: &str = "spudguard.recovery-checklist.v1";
/// Schema of a receipt.
pub const RECEIPT_SCHEMA: &str = "spudguard.recovery-receipt.v1";
/// Largest canonical checklist.
pub const MAX_CHECKLIST_BYTES: usize = 16 * 1024;
/// Most credentials one record may list.
pub const MAX_CREDENTIALS: usize = 16;
/// Longest credential reference (the proposal's own bound for a task reference).
pub const MAX_REFERENCE_LEN: usize = 64;
/// Longest receipt identifier.
pub const MAX_RECEIPT_ID_LEN: usize = 128;
/// Oldest sensor acknowledgement that still shows the sensor is reporting.
pub const SENSOR_ACK_MAX_AGE_S: i64 = 300;
/// Oldest service health check that still describes the service.
pub const SERVICE_HEALTH_MAX_AGE_S: i64 = 3600;
/// What every checklist says about itself.
const LIMITATIONS: [&str; 3] = [
    "Releasing or rebuilding the host does not make stolen credentials safe.",
    "A matching receipt digest shows it is unchanged, not who recorded it.",
    "This checklist authorizes no release and closes no case.",
];
/// How far ahead of the caller's clock a receipt may be.
pub const MAX_FUTURE_SKEW_S: i64 = 30;

/// Strict parse budget for one receipt.
pub const RECEIPT_LIMITS: Limits = Limits {
    max_bytes: 4096,
    max_depth: 2,
    max_string_bytes: 256,
    max_container_items: 16,
    max_total_values: 32,
    allow_floats: false,
};

macro_rules! codes {
    ($ty:ident { $($variant:ident => $code:literal),+ $(,)? }) => {
        impl $ty {
            /// Every one, in order.
            const ALL: &'static [$ty] = &[$($ty::$variant),+];

            /// Stable code.
            pub fn code(self) -> &'static str {
                match self { $($ty::$variant => $code),+ }
            }
        }
    };
}

/// Why the incident is taken seriously. An incident may carry several; the strictest wins.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IncidentClass {
    /// Credentials were read, dumped, sprayed or used. Rotation is mandatory.
    CredentialAccess,
    /// Higher privilege was gained, so whatever that privilege can read is exposed. Mandatory.
    PrivilegeEscalation,
    /// An internal canary fired. Rotation, unless it was a confirmed authorized test.
    CanaryTrigger,
    /// A honeyfile was touched. As for a canary.
    HoneyfileTrigger,
    /// The host was quarantined, with nothing more specific known.
    HostQuarantine,
    /// Not classified. As strict as credential access.
    Unclassified,
}
codes!(IncidentClass {
    CredentialAccess => "credential_access",
    PrivilegeEscalation => "privilege_escalation",
    CanaryTrigger => "canary_trigger",
    HoneyfileTrigger => "honeyfile_trigger",
    HostQuarantine => "host_quarantine",
    Unclassified => "unclassified",
});

impl IncidentClass {
    /// Whether this class lets an owner say rotation is not required, for this reason.
    pub fn accepts_not_required(self, reason: NotRequiredReason) -> bool {
        match self {
            IncidentClass::CredentialAccess | IncidentClass::PrivilegeEscalation | IncidentClass::Unclassified => false,
            IncidentClass::CanaryTrigger | IncidentClass::HoneyfileTrigger => {
                reason == NotRequiredReason::ConfirmedAuthorizedTest
            }
            IncidentClass::HostQuarantine => true,
        }
    }
}

/// Why rotation is not required. Closed: there is no free-text reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NotRequiredReason {
    /// The activity was an authorized test.
    ConfirmedAuthorizedTest,
    /// It was investigated, and no credential was exposed.
    NoCredentialExposure,
}
codes!(NotRequiredReason {
    ConfirmedAuthorizedTest => "confirmed_authorized_test",
    NoCredentialExposure => "no_credential_exposure",
});

impl NotRequiredReason {
    /// The receipt that backs it. The reason is in the receipt, so it cannot be changed later.
    fn receipt_kind(self) -> ReceiptKind {
        match self {
            NotRequiredReason::ConfirmedAuthorizedTest => ReceiptKind::AuthorizedTestConfirmed,
            NotRequiredReason::NoCredentialExposure => ReceiptKind::NoCredentialExposure,
        }
    }
}

/// What a receipt is about. One receipt settles one obligation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptKind {
    /// The plan's actions were applied.
    FixApplied,
    /// Containment of the host was released.
    ContainmentReleased,
    /// The service was checked and is healthy.
    ServiceHealth,
    /// The host was restored to, or compared with, its known-good baseline.
    BaselineRestored,
    /// The host was rolled back to a state from before the incident (never S1).
    RolledBackToPreIncident,
    /// The target's sensor acknowledged it is reporting.
    SensorAcknowledged,
    /// The plan's release-blocking owner tasks were attested.
    BlockingTasksAttested,
    /// One credential was revoked or rotated. The subject names it.
    CredentialRotated,
    /// One credential needs no rotation: confirmed authorized test. The subject names it.
    AuthorizedTestConfirmed,
    /// One credential needs no rotation: not exposed. The subject names it.
    NoCredentialExposure,
}

/// What the recorded step found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptOutcome {
    /// It succeeded.
    Passed,
    /// It did not.
    Failed,
}

/// A record that one recovery step was done and checked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryReceipt {
    /// [`RECEIPT_SCHEMA`].
    pub schema: String,
    /// Identifier (`[A-Za-z0-9_.:-]`, 1..=[`MAX_RECEIPT_ID_LEN`]).
    pub receipt_id: String,
    /// What it is about.
    pub kind: ReceiptKind,
    /// The case.
    pub case_id: CaseId,
    /// Digest of the proposal's target label, as on the decision card.
    pub target_digest: Sha256Hex,
    /// The plan.
    pub proposal_digest: Sha256Hex,
    /// The credential reference, for the credential kinds; the check's code, for a scenario's
    /// check; null for every other.
    pub subject: Option<String>,
    /// What was found.
    pub outcome: ReceiptOutcome,
    /// When (unix seconds).
    pub observed_at: i64,
    /// SHA-256 of the canonical receipt without this field.
    pub digest: Sha256Hex,
}

impl RecoveryReceipt {
    /// Strict, bounded parse. Content is judged by [`evaluate`], not here.
    pub fn parse(bytes: &[u8]) -> Result<Self, RemediateError> {
        Ok(spud_proto::from_slice(bytes, &RECEIPT_LIMITS)?)
    }

    /// Digest of every field but `digest`.
    pub fn compute_digest(&self) -> Result<Sha256Hex, Rejected> {
        match spud_proto::to_value(self).map_err(|_| Rejected::new("recovery_receipt_encoding"))? {
            Value::Object(m) => Ok(spud_proto::digest::digest_excluding(&m, "digest")),
            _ => reject("recovery_receipt_encoding"),
        }
    }

    /// Set `digest`.
    pub fn seal(mut self) -> Result<Self, Rejected> {
        self.digest = self.compute_digest()?;
        Ok(self)
    }
}

/// A receipt and what the caller's receipt record says its digest is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptEvidence {
    /// The receipt.
    pub receipt: RecoveryReceipt,
    /// Its digest in the record. `None` leaves the obligation unknown.
    pub recorded_digest: Option<Sha256Hex>,
}

/// Whether the host is still contained.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum HostContainment {
    /// Not known.
    #[default]
    Unknown,
    /// Still contained.
    Contained,
    /// Released, with the receipt.
    Released(Box<ReceiptEvidence>),
}

/// Where one credential stands.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum CredentialRotation {
    /// Not known.
    #[default]
    Unknown,
    /// Still to be done.
    Pending,
    /// Revoked or rotated, with the receipt.
    Verified(ReceiptEvidence),
    /// Not required, with a closed reason and the receipt that says so.
    NotRequired {
        /// Why.
        reason: NotRequiredReason,
        /// Who says so.
        evidence: ReceiptEvidence,
    },
}

/// What has been recorded about the recovery. Everything absent counts against it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryRecord {
    /// Why the incident is taken seriously. Must not be empty.
    pub classes: BTreeSet<IncidentClass>,
    /// When containment began. Nothing recorded earlier counts as recovery.
    pub contained_since: i64,
    /// The host.
    pub containment: HostContainment,
    /// The fix.
    pub fix_applied: Option<ReceiptEvidence>,
    /// The service.
    pub service_health: Option<ReceiptEvidence>,
    /// The baseline restore or the pre-incident rollback.
    pub baseline: Option<ReceiptEvidence>,
    /// The sensor.
    pub sensor_ack: Option<ReceiptEvidence>,
    /// The plan's other release-blocking tasks.
    pub blocking_tasks: Option<ReceiptEvidence>,
    /// Each credential, by reference. At most [`MAX_CREDENTIALS`].
    pub credentials: BTreeMap<String, CredentialRotation>,
}

impl RecoveryRecord {
    /// A record with nothing in it yet.
    pub fn new(class: IncidentClass, contained_since: i64) -> Self {
        RecoveryRecord {
            classes: BTreeSet::from([class]),
            contained_since,
            containment: HostContainment::Unknown,
            fix_applied: None,
            service_health: None,
            baseline: None,
            sensor_ack: None,
            blocking_tasks: None,
            credentials: BTreeMap::new(),
        }
    }

    fn validate(&self) -> Result<(), Rejected> {
        if self.classes.is_empty() {
            return reject("recovery_class_missing");
        }
        if self.contained_since <= 0 {
            return reject("recovery_time_invalid");
        }
        if self.credentials.len() > MAX_CREDENTIALS {
            return reject("recovery_credential_budget");
        }
        for reference in self.credentials.keys() {
            token(reference, MAX_REFERENCE_LEN).map_err(|_| Rejected::new("recovery_credential_reference"))?;
        }
        Ok(())
    }
}

/// The overall answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecoveryStatus {
    /// The host is still contained.
    ContainmentActive,
    /// The host was released; credentials are not settled.
    ContainmentReleasedCredentialsPending,
    /// Something is missing, unknown or failed.
    Incomplete,
    /// Every item is verified.
    FullyRecovered,
}
codes!(RecoveryStatus {
    ContainmentActive => "containment_active",
    ContainmentReleasedCredentialsPending => "containment_released_credentials_pending",
    Incomplete => "incomplete",
    FullyRecovered => "fully_recovered",
});

/// One thing to verify. The order here is the order of the checklist.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Item {
    /// The plan passed policy.
    Plan,
    /// The plan's actions were applied in time.
    FixApplied,
    /// The host was released.
    ContainmentRelease,
    /// The service is healthy.
    ServiceHealth,
    /// The host matches a known-good state.
    BaselineRestore,
    /// The sensor is reporting.
    SensorAcknowledgement,
    /// The plan's other release-blocking tasks, and the scenario's checks, are done.
    BlockingTasks,
    /// Credentials are revoked or rotated.
    CredentialRotation,
}
codes!(Item {
    Plan => "plan",
    FixApplied => "fix_applied",
    ContainmentRelease => "containment_release",
    ServiceHealth => "service_health",
    BaselineRestore => "baseline_restore",
    SensorAcknowledgement => "sensor_acknowledgement",
    BlockingTasks => "blocking_tasks",
    CredentialRotation => "credential_rotation",
});

/// Where one item stands, best first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ItemState {
    /// Not required here.
    NotRequired,
    /// Verified.
    Verified,
    /// Known not to be done yet.
    Pending,
    /// Not known.
    Unknown,
    /// Contradicted.
    Failed,
}
codes!(ItemState {
    NotRequired => "not_required",
    Verified => "verified",
    Pending => "pending",
    Unknown => "unknown",
    Failed => "failed",
});

impl ItemState {
    /// Nothing is left to do.
    pub fn is_settled(self) -> bool {
        matches!(self, ItemState::NotRequired | ItemState::Verified)
    }
}

/// Why an item is not settled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Problem {
    /// There is no plan, so nothing can be bound to it.
    PlanMissing,
    /// Policy has not validated the plan.
    PlanNotValidated,
    /// Policy refused the plan.
    PlanRefused,
    /// The host is still contained.
    StillContained,
    /// Not known whether the host is contained.
    ContainmentUnknown,
    /// Rotation is still to be done.
    RotationPending,
    /// Not known whether the credential was rotated, or no credential was named at all.
    RotationUnknown,
    /// "Not required" was claimed where rotation is mandatory.
    RotationMandatory,
    /// There is no receipt.
    ReceiptMissing,
    /// The receipt breaks its own bounds.
    ReceiptMalformed,
    /// The receipt does not match its digest, or the recorded one.
    ReceiptTampered,
    /// The receipt is not in the record.
    ReceiptNotRecorded,
    /// The receipt is about something else.
    ReceiptMismatch,
    /// The receipt says the step failed.
    ReceiptFailed,
    /// There is no clock to judge it by.
    ClockUnknown,
    /// The receipt is from the future.
    ReceiptFromFuture,
    /// The receipt is from before the thing it should follow.
    ReceiptTooEarly,
    /// The receipt is too old.
    ReceiptStale,
    /// The plan was applied after its deadline.
    AppliedAfterDeadline,
    /// The plan was applied to a host that had already been released.
    AppliedAfterRelease,
}
codes!(Problem {
    PlanMissing => "plan_missing",
    PlanNotValidated => "plan_not_validated",
    PlanRefused => "plan_refused",
    StillContained => "still_contained",
    ContainmentUnknown => "containment_unknown",
    RotationPending => "rotation_pending",
    RotationUnknown => "rotation_unknown",
    RotationMandatory => "rotation_mandatory",
    ReceiptMissing => "receipt_missing",
    ReceiptMalformed => "receipt_malformed",
    ReceiptTampered => "receipt_tampered",
    ReceiptNotRecorded => "receipt_not_recorded",
    ReceiptMismatch => "receipt_mismatch",
    ReceiptFailed => "receipt_failed",
    ClockUnknown => "clock_unknown",
    ReceiptFromFuture => "receipt_from_future",
    ReceiptTooEarly => "receipt_too_early",
    ReceiptStale => "receipt_stale",
    AppliedAfterDeadline => "applied_after_deadline",
    AppliedAfterRelease => "applied_after_release",
});

impl Problem {
    fn state(self) -> ItemState {
        match self {
            Problem::PlanNotValidated | Problem::StillContained | Problem::RotationPending => ItemState::Pending,
            Problem::PlanMissing
            | Problem::ContainmentUnknown
            | Problem::RotationUnknown
            | Problem::ReceiptMissing
            | Problem::ReceiptNotRecorded
            | Problem::ClockUnknown
            | Problem::ReceiptFromFuture
            | Problem::ReceiptStale => ItemState::Unknown,
            Problem::PlanRefused
            | Problem::RotationMandatory
            | Problem::ReceiptMalformed
            | Problem::ReceiptTampered
            | Problem::ReceiptMismatch
            | Problem::ReceiptFailed
            | Problem::ReceiptTooEarly
            | Problem::AppliedAfterDeadline
            | Problem::AppliedAfterRelease => ItemState::Failed,
        }
    }
}

/// One line of the checklist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChecklistItem {
    /// What.
    pub item: Item,
    /// Where it stands.
    pub state: ItemState,
    /// Why it is not settled.
    pub problem: Option<Problem>,
}

/// One credential of the checklist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialItem {
    /// Its reference.
    pub reference: String,
    /// Where it stands.
    pub state: ItemState,
    /// Why it is not settled.
    pub problem: Option<Problem>,
    /// Why it need not be rotated.
    pub not_required_reason: Option<NotRequiredReason>,
}

/// The evaluated checklist. Made only by [`evaluate`]; there is no parser for it (a filed one is
/// read back as a [`RecoverySnapshot`]).
#[derive(Clone, Debug, PartialEq)]
pub struct RecoveryChecklist {
    status: RecoveryStatus,
    items: Vec<ChecklistItem>,
    credentials: Vec<CredentialItem>,
    scenario_checks: Vec<ScenarioCheck>,
    value: Value,
    canonical: Vec<u8>,
}

impl RecoveryChecklist {
    /// The overall answer.
    pub fn status(&self) -> RecoveryStatus {
        self.status
    }
    /// True only for [`RecoveryStatus::FullyRecovered`].
    pub fn is_fully_recovered(&self) -> bool {
        self.status == RecoveryStatus::FullyRecovered
    }
    /// Every item, in order.
    pub fn items(&self) -> &[ChecklistItem] {
        &self.items
    }
    /// Every credential, by reference.
    pub fn credentials(&self) -> &[CredentialItem] {
        &self.credentials
    }
    /// Every check the scenario owes, by code; [`Item::BlockingTasks`] is no better than the
    /// worst of them. Empty without a scenario. Not in the canonical JSON.
    pub fn scenario_checks(&self) -> &[ScenarioCheck] {
        &self.scenario_checks
    }
    /// The complete checklist for a read-only view. Treat references as inert text.
    pub fn as_value(&self) -> &Value {
        &self.value
    }
    /// Canonical JSON, at most [`MAX_CHECKLIST_BYTES`]. Owner-private.
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical
    }
}

/// Evaluate the recovery of one case.
///
/// `proposal_bytes` is parsed strictly for `selected_case`; `None` means there is no plan, and
/// nothing can be verified. `now` is the caller's trusted clock; `None` means it has none, and
/// nothing dated can be verified. Errors are malformed input, never a status.
pub fn evaluate(
    selected_case: &CaseId,
    proposal_bytes: Option<&[u8]>,
    record: &RecoveryRecord,
    now: Option<i64>,
) -> Result<RecoveryChecklist, RemediateError> {
    evaluate_with(selected_case, proposal_bytes, record, &[], now)
}

/// [`evaluate`], with these scenario checks owed as well.
fn evaluate_with(
    selected_case: &CaseId,
    proposal_bytes: Option<&[u8]>,
    record: &RecoveryRecord,
    checks: &[OwedCheck<'_>],
    now: Option<i64>,
) -> Result<RecoveryChecklist, RemediateError> {
    record.validate()?;
    if now.is_some_and(|n| n < record.contained_since) {
        return Err(Rejected::new("recovery_time_invalid").into());
    }
    let proposal = match proposal_bytes {
        Some(bytes) => Some(RemediationProposal::parse_for_case(selected_case, bytes)?),
        None if selected_case.as_event().is_none() => {
            return Err(Rejected::new("unsupported_selected_case").into());
        }
        None => None,
    };
    let plan = proposal.as_ref().map(|p| Plan::new(selected_case, p, record, now));
    let (items, credentials, scenario_checks) = match &plan {
        Some(plan) => plan.check(checks),
        None => without_plan(record, checks),
    };
    let status = status(record.containment == HostContainment::Contained, &items);
    let value = render(selected_case, proposal.as_ref(), record, now, status, &items, &credentials);
    let canonical = spud_proto::canonical::to_vec(&value);
    if canonical.len() > MAX_CHECKLIST_BYTES {
        return Err(Rejected::new("recovery_checklist_too_large").into());
    }
    Ok(RecoveryChecklist { status, items, credentials, scenario_checks, value, canonical })
}

fn status(contained: bool, items: &[ChecklistItem]) -> RecoveryStatus {
    let settled = |item| items.iter().any(|i: &ChecklistItem| i.item == item && i.state.is_settled());
    if contained {
        RecoveryStatus::ContainmentActive
    } else if settled(Item::ContainmentRelease) && !settled(Item::CredentialRotation) {
        RecoveryStatus::ContainmentReleasedCredentialsPending
    } else if !items.is_empty() && items.iter().all(|i| i.state.is_settled()) {
        RecoveryStatus::FullyRecovered
    } else {
        RecoveryStatus::Incomplete
    }
}

/// One scenario check owed, and its receipt.
type OwedCheck<'a> = (&'static str, Option<&'a ReceiptEvidence>);

/// What a plan, or the lack of one, comes to.
type Findings = (Vec<ChecklistItem>, Vec<CredentialItem>, Vec<ScenarioCheck>);

/// With no plan there is nothing to bind a receipt to, so nothing is verified.
fn without_plan(record: &RecoveryRecord, checks: &[OwedCheck<'_>]) -> Findings {
    let unknown = |item| line(item, Some(Problem::PlanMissing));
    let items = vec![
        unknown(Item::Plan),
        unknown(Item::FixApplied),
        match record.containment {
            HostContainment::Contained => line(Item::ContainmentRelease, Some(Problem::StillContained)),
            _ => unknown(Item::ContainmentRelease),
        },
        unknown(Item::ServiceHealth),
        unknown(Item::BaselineRestore),
        unknown(Item::SensorAcknowledgement),
        unknown(Item::BlockingTasks),
        unknown(Item::CredentialRotation),
    ];
    let credentials = record.credentials.keys().map(|r| credential_line(r, Some(Problem::PlanMissing), None)).collect();
    let checks = checks.iter().map(|(check, _)| check_line(check, Some(Problem::PlanMissing))).collect();
    (items, credentials, checks)
}

/// Where something that is owed stands.
fn owed_state(problem: Option<Problem>) -> ItemState {
    problem.map_or(ItemState::Verified, Problem::state)
}

fn line(item: Item, problem: Option<Problem>) -> ChecklistItem {
    ChecklistItem { item, state: owed_state(problem), problem }
}

fn check_line(check: &'static str, problem: Option<Problem>) -> ScenarioCheck {
    ScenarioCheck { check, state: owed_state(problem), problem }
}

fn not_required(item: Item) -> ChecklistItem {
    ChecklistItem { item, state: ItemState::NotRequired, problem: None }
}

fn credential_line(
    reference: &str,
    problem: Option<Problem>,
    not_required_reason: Option<NotRequiredReason>,
) -> CredentialItem {
    let settled = if not_required_reason.is_some() { ItemState::NotRequired } else { ItemState::Verified };
    CredentialItem {
        reference: reference.to_owned(),
        state: problem.map_or(settled, Problem::state),
        problem,
        not_required_reason,
    }
}

/// What says that credentials were exposed, including a privilege playbook.
fn indications(p: &RemediationProposal) -> Vec<&'static str> {
    let mut by = crate::decision_card::credential_indications(p);
    if crate::playbook::family(&p.playbook.id) == RuleFamily::Privilege {
        by.push("privilege_playbook");
    }
    by
}

/// A plan and everything its receipts are judged against.
struct Plan<'a> {
    case: &'a CaseId,
    proposal: &'a RemediationProposal,
    record: &'a RecoveryRecord,
    target: Sha256Hex,
    now: Option<i64>,
}

/// What a receipt must be, beyond intact and about this plan.
struct Want<'a> {
    kinds: &'a [ReceiptKind],
    subject: Option<&'a str>,
    not_before: i64,
    max_age: Option<i64>,
}

impl<'a> Plan<'a> {
    fn new(case: &'a CaseId, proposal: &'a RemediationProposal, record: &'a RecoveryRecord, now: Option<i64>) -> Self {
        Plan { case, proposal, record, target: crate::decision_card::target_id_digest(proposal), now }
    }

    /// When the receipt was made, if it proves what it should.
    fn receipt(&self, evidence: Option<&ReceiptEvidence>, want: &Want<'_>) -> Result<i64, Problem> {
        let e = evidence.ok_or(Problem::ReceiptMissing)?;
        let r = &e.receipt;
        if r.schema != RECEIPT_SCHEMA || token(&r.receipt_id, MAX_RECEIPT_ID_LEN).is_err() {
            return Err(Problem::ReceiptMalformed);
        }
        if r.compute_digest().ok().as_ref() != Some(&r.digest) {
            return Err(Problem::ReceiptTampered);
        }
        match &e.recorded_digest {
            None => return Err(Problem::ReceiptNotRecorded),
            Some(d) if *d != r.digest => return Err(Problem::ReceiptTampered),
            Some(_) => {}
        }
        if !want.kinds.contains(&r.kind)
            || r.subject.as_deref() != want.subject
            || r.case_id != *self.case
            || r.target_digest != self.target
            || r.proposal_digest != self.proposal.digest
        {
            return Err(Problem::ReceiptMismatch);
        }
        if r.outcome != ReceiptOutcome::Passed {
            return Err(Problem::ReceiptFailed);
        }
        let now = self.now.ok_or(Problem::ClockUnknown)?;
        if r.observed_at > now.saturating_add(MAX_FUTURE_SKEW_S) {
            return Err(Problem::ReceiptFromFuture);
        }
        if r.observed_at < want.not_before.max(self.record.contained_since) {
            return Err(Problem::ReceiptTooEarly);
        }
        if want.max_age.is_some_and(|max| now.saturating_sub(r.observed_at) > max) {
            return Err(Problem::ReceiptStale);
        }
        Ok(r.observed_at)
    }

    fn check(&self, owed: &[OwedCheck<'_>]) -> Findings {
        let p = self.proposal;
        let want = |kinds, not_before, max_age| Want { kinds, subject: None, not_before, max_age };
        let start = self.record.contained_since;

        let plan = match p.policy.result {
            PolicyResultTag::Valid => Ok(()),
            PolicyResultTag::Pending => Err(Problem::PlanNotValidated),
            PolicyResultTag::Refused => Err(Problem::PlanRefused),
        };
        let fix = self
            .receipt(self.record.fix_applied.as_ref(), &want(&[ReceiptKind::FixApplied], p.created_at, None))
            .and_then(|at| {
                let deadline = p.created_at.saturating_add(MAX_PROPOSAL_AGE_S);
                if at > deadline { Err(Problem::AppliedAfterDeadline) } else { Ok(at) }
            });
        // What is checked afterwards must be checked after the fix and after the release.
        let fixed = fix.unwrap_or(start);
        let release = match &self.record.containment {
            HostContainment::Unknown => Err(Problem::ContainmentUnknown),
            HostContainment::Contained => Err(Problem::StillContained),
            HostContainment::Released(e) => {
                self.receipt(Some(e), &want(&[ReceiptKind::ContainmentReleased], start, None))
            }
        };
        let attested = |(check, evidence): &OwedCheck<'_>, not_before| {
            let want = Want { subject: Some(check), ..want(&[ReceiptKind::BlockingTasksAttested], not_before, None) };
            self.receipt(*evidence, &want)
        };
        // When this check was made, if it is owed and sound. If not, its own line says so.
        let made = |code, not_before| {
            let check = owed.iter().find(|(check, _)| *check == code);
            check.and_then(|check| attested(check, not_before).ok()).unwrap_or(not_before)
        };
        // Where the sensor was in doubt: credentials first, or the new ones pass through what may
        // still be the intruder's; then the sensor; then what is audited by it.
        let sensor_doubted = owed.iter().any(|(check, _)| *check == CHECK_SENSOR);
        let rotated = self.last_rotation().filter(|_| sensor_doubted).map_or(fixed, |at| at.max(fixed));
        let reattested = made(CHECK_SENSOR, rotated);
        // Where the backup was in doubt, nothing is restored from it until it is verified.
        let backed_up = made(CHECK_BACKUP, fixed);
        // A fix is applied under containment, never to a host already let go.
        let fix = fix
            .and_then(|at| if release.is_ok_and(|out| at > out) { Err(Problem::AppliedAfterRelease) } else { Ok(at) });
        let released = release.unwrap_or(fixed).max(fixed);
        let health = self.receipt(
            self.record.service_health.as_ref(),
            &want(&[ReceiptKind::ServiceHealth], released, Some(SERVICE_HEALTH_MAX_AGE_S)),
        );
        let baseline = self.receipt(
            self.record.baseline.as_ref(),
            &want(&[ReceiptKind::BaselineRestored, ReceiptKind::RolledBackToPreIncident], backed_up, None),
        );
        let sensor = self.receipt(
            self.record.sensor_ack.as_ref(),
            &want(&[ReceiptKind::SensorAcknowledged], released.max(rotated), Some(SENSOR_ACK_MAX_AGE_S)),
        );
        let has_fix = p.actions.iter().any(|a| !matches!(a.verb, Verb::KeepQuarantined | Verb::CollectEvidence));
        let has_tasks = p.human_tasks.iter().any(|h| h.blocks_release && h.kind != HumanTaskKind::RotateCredential);
        let tasks = self
            .receipt(self.record.blocking_tasks.as_ref(), &want(&[ReceiptKind::BlockingTasksAttested], start, None));
        // An attestation from before the fix is about the host that was still broken.
        let checks: Vec<ScenarioCheck> = owed
            .iter()
            .map(|check| {
                let not_before = match check.0 {
                    CHECK_SENSOR => rotated,
                    CHECK_PERSISTENCE => reattested,
                    _ => fixed,
                };
                check_line(check.0, attested(check, not_before).err())
            })
            .collect();
        let blocking = has_tasks
            .then(|| tasks.err())
            .into_iter()
            .chain(checks.iter().map(|c| c.problem))
            .max_by_key(|p| owed_state(*p));
        let credentials = self.credentials();
        let worst = credentials.iter().max_by_key(|c| c.state);

        let items = vec![
            line(Item::Plan, plan.err()),
            if has_fix { line(Item::FixApplied, fix.err()) } else { not_required(Item::FixApplied) },
            line(Item::ContainmentRelease, release.err()),
            line(Item::ServiceHealth, health.err()),
            line(Item::BaselineRestore, baseline.err()),
            line(Item::SensorAcknowledgement, sensor.err()),
            blocking.map_or(not_required(Item::BlockingTasks), |problem| line(Item::BlockingTasks, problem)),
            match worst {
                Some(c) => ChecklistItem { item: Item::CredentialRotation, state: c.state, problem: c.problem },
                // Nobody has said anything about credentials.
                None => line(Item::CredentialRotation, Some(Problem::RotationUnknown)),
            },
        ];
        (items, credentials, checks)
    }

    /// A receipt about one credential.
    fn credential_receipt(&self, reference: &str, e: &ReceiptEvidence, kind: ReceiptKind) -> Result<i64, Problem> {
        let not_before = self.record.contained_since;
        self.receipt(Some(e), &Want { kinds: &[kind], subject: Some(reference), not_before, max_age: None })
    }

    /// When the last of the credentials shown to be rotated was.
    fn last_rotation(&self) -> Option<i64> {
        let rotated = self.record.credentials.iter().filter_map(|(reference, state)| match state {
            CredentialRotation::Verified(e) => {
                self.credential_receipt(reference, e, ReceiptKind::CredentialRotated).ok()
            }
            _ => None,
        });
        rotated.max()
    }

    fn credentials(&self) -> Vec<CredentialItem> {
        let named: BTreeSet<&str> = self
            .proposal
            .human_tasks
            .iter()
            .filter(|h| h.kind == HumanTaskKind::RotateCredential)
            .map(|h| h.reference.as_str())
            .collect();
        let indicated = !indications(self.proposal).is_empty();
        let all: BTreeSet<&str> =
            named.iter().copied().chain(self.record.credentials.keys().map(String::as_str)).collect();
        all.into_iter()
            .map(|reference| {
                let receipt = |evidence, kind| self.credential_receipt(reference, evidence, kind);
                match self.record.credentials.get(reference) {
                    None | Some(CredentialRotation::Unknown) => {
                        credential_line(reference, Some(Problem::RotationUnknown), None)
                    }
                    Some(CredentialRotation::Pending) => {
                        credential_line(reference, Some(Problem::RotationPending), None)
                    }
                    Some(CredentialRotation::Verified(e)) => {
                        credential_line(reference, receipt(e, ReceiptKind::CredentialRotated).err(), None)
                    }
                    Some(CredentialRotation::NotRequired { reason, evidence }) => {
                        let mandatory =
                            indicated || self.record.classes.iter().any(|c| !c.accepts_not_required(*reason));
                        let problem = if mandatory {
                            Some(Problem::RotationMandatory)
                        } else {
                            receipt(evidence, reason.receipt_kind()).err()
                        };
                        credential_line(reference, problem, Some(*reason))
                    }
                }
            })
            .collect()
    }
}

fn object<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

fn code_or_null(code: Option<&'static str>) -> Value {
    code.map_or(Value::Null, Value::from)
}

fn render(
    case: &CaseId,
    proposal: Option<&RemediationProposal>,
    record: &RecoveryRecord,
    now: Option<i64>,
    status: RecoveryStatus,
    items: &[ChecklistItem],
    credentials: &[CredentialItem],
) -> Value {
    let line_of = |item| items.iter().find(|i| i.item == item);
    let state_of = |item| code_or_null(line_of(item).map(|i| i.state.code()));
    object([
        ("schema", Value::from(CHECKLIST_SCHEMA)),
        ("privacy", Value::from("owner_private_not_share_export")),
        ("read_only", Value::from(true)),
        ("execution_available", Value::from(false)),
        ("can_release", Value::from(false)),
        ("closes_case", Value::from(false)),
        ("status", Value::from(status.code())),
        ("fully_recovered", Value::from(status == RecoveryStatus::FullyRecovered)),
        ("case_id", Value::from(case.to_string())),
        ("proposal_digest", proposal.map_or(Value::Null, |p| Value::from(p.digest.as_str()))),
        (
            "target_digest",
            proposal.map_or(Value::Null, |p| Value::from(crate::decision_card::target_id_digest(p).as_str())),
        ),
        ("evaluated_at", now.map_or(Value::Null, Value::from)),
        ("incident_classes", Value::Array(record.classes.iter().map(|c| Value::from(c.code())).collect())),
        (
            "items",
            Value::Array(
                items
                    .iter()
                    .map(|i| {
                        object([
                            ("item", Value::from(i.item.code())),
                            ("state", Value::from(i.state.code())),
                            ("problem", code_or_null(i.problem.map(Problem::code))),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "host_containment",
            object([
                ("release", state_of(Item::ContainmentRelease)),
                ("establishes_credential_safety", Value::from(false)),
            ]),
        ),
        (
            "credentials",
            object([
                ("state", state_of(Item::CredentialRotation)),
                ("closed_by_host_release", Value::from(false)),
                (
                    "indicated_by",
                    proposal
                        .map_or(Value::Null, |p| Value::Array(indications(p).into_iter().map(Value::from).collect())),
                ),
                (
                    "references",
                    Value::Array(
                        credentials
                            .iter()
                            .map(|c| {
                                object([
                                    ("reference", Value::from(c.reference.as_str())),
                                    ("state", Value::from(c.state.code())),
                                    ("problem", code_or_null(c.problem.map(Problem::code))),
                                    (
                                        "not_required_reason",
                                        code_or_null(c.not_required_reason.map(NotRequiredReason::code)),
                                    ),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ]),
        ),
        ("limitations", Value::Array(LIMITATIONS.into_iter().map(Value::from).collect())),
    ])
}
