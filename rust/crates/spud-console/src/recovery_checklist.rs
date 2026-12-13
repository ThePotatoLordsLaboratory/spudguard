//! The post-containment recovery card: a read-only view of one checklist of
//! [`spud_remediate::recovery::evaluate`] (`spudguard.recovery-checklist.v1`).
//!
//! **Letting a machine back onto the network does not make stolen credentials safe.** A host that
//! was released with its credentials not settled
//! (`containment_released_credentials_pending`) is the state this card exists to make
//! unmistakable: it is drawn as an alert and never as recovered.
//!
//! Rules:
//! - Pure: bytes and the time in, markup out. No I/O; nothing here releases, rotates or closes.
//! - The status the file names is not taken on trust: it is worked out again from the items, and a
//!   file whose status, items, credentials and fixed statements disagree is refused whole.
//! - "Recovered" holds for as long as the readings behind it do
//!   ([`spud_remediate::recovery::SENSOR_ACK_MAX_AGE_S`]). After that the card says it is too old.
//! - Fail closed: canonical bytes only, every code checked against the evaluator's closed lists.
//! - The one text not fixed by the code that wrote it is a credential's reference: redacted,
//!   bounded and escaped ([`crate::redact::shown`]).

use maud::{Markup, html};
use serde::Deserialize;
use spud_proto::Sha256Hex;
use spud_proto::strict::Limits;
use spud_proto::types::CaseId;
use spud_proto::types::text::token;
use spud_remediate::proposal::MAX_HUMAN_TASKS;
use spud_remediate::recovery::{
    CHECKLIST_SCHEMA, IncidentClass, Item, ItemState, MAX_CHECKLIST_BYTES, MAX_CREDENTIALS, MAX_FUTURE_SKEW_S, MAX_REFERENCE_LEN,
    NotRequiredReason, Problem, RecoveryStatus, SENSOR_ACK_MAX_AGE_S,
};

use crate::bounded_json::{nullable, parse_canonical};
use crate::logic::{Tone, format_time};
use crate::redact::shown;
use crate::views::{badge, card, kv, notice};

/// The card's title.
pub const TITLE: &str = "Recovery after containment";
/// Strict JSON limits for the checklist (the evaluator's own byte bound).
pub const CHECKLIST_JSON_LIMITS: Limits = Limits {
    max_bytes: MAX_CHECKLIST_BYTES,
    max_depth: 4,
    max_string_bytes: 256,
    max_container_items: MAX_REFERENCES,
    max_total_values: 512,
    allow_floats: false,
};
/// Most credentials listed: the record's and the plan's.
pub const MAX_REFERENCES: usize = MAX_CREDENTIALS + MAX_HUMAN_TASKS;
/// The alert for a host that was released with its credentials not settled.
pub const CREDENTIALS_PENDING: &str = "NOT RECOVERED: the machine was released, its credentials are still pending.";

/// Not canonical JSON of this schema's shape, or over a bound.
const FORMAT: &str = "recovery_checklist_format";
/// Another schema or version, or a code the evaluator does not have.
const UNSUPPORTED: &str = "recovery_checklist_unsupported";
/// It claims it may act, release or close.
const AUTHORITY: &str = "recovery_checklist_claims_authority";
/// Its members contradict each other.
const CONTRADICTION: &str = "recovery_checklist_contradiction";

type Result<T> = std::result::Result<T, &'static str>;

// ------------------------------------------------------------------ the evaluator's closed lists

const STATUSES: [RecoveryStatus; 4] = [
    RecoveryStatus::ContainmentActive,
    RecoveryStatus::ContainmentReleasedCredentialsPending,
    RecoveryStatus::Incomplete,
    RecoveryStatus::FullyRecovered,
];

/// Every item, in the checklist's order, with its name.
const ITEMS: [(Item, &str); 8] = [
    (Item::Plan, "The plan passed policy"),
    (Item::FixApplied, "The fix was applied"),
    (Item::ContainmentRelease, "The machine was released"),
    (Item::ServiceHealth, "The service is healthy"),
    (Item::BaselineRestore, "It matches a known-good state"),
    (Item::SensorAcknowledgement, "Its sensor is reporting"),
    (Item::BlockingTasks, "The tasks that block release are done"),
    (Item::CredentialRotation, "Credentials were rotated or revoked"),
];

const STATES: [ItemState; 5] = [ItemState::NotRequired, ItemState::Verified, ItemState::Pending, ItemState::Unknown, ItemState::Failed];

const PROBLEMS: [Problem; 20] = [
    Problem::PlanMissing,
    Problem::PlanNotValidated,
    Problem::PlanRefused,
    Problem::StillContained,
    Problem::ContainmentUnknown,
    Problem::RotationPending,
    Problem::RotationUnknown,
    Problem::RotationMandatory,
    Problem::ReceiptMissing,
    Problem::ReceiptMalformed,
    Problem::ReceiptTampered,
    Problem::ReceiptNotRecorded,
    Problem::ReceiptMismatch,
    Problem::ReceiptFailed,
    Problem::ClockUnknown,
    Problem::ReceiptFromFuture,
    Problem::ReceiptTooEarly,
    Problem::ReceiptStale,
    Problem::AppliedAfterDeadline,
    Problem::AppliedAfterRelease,
];

const CLASSES: [IncidentClass; 6] = [
    IncidentClass::CredentialAccess,
    IncidentClass::PrivilegeEscalation,
    IncidentClass::CanaryTrigger,
    IncidentClass::HoneyfileTrigger,
    IncidentClass::HostQuarantine,
    IncidentClass::Unclassified,
];

const REASONS: [NotRequiredReason; 2] = [NotRequiredReason::ConfirmedAuthorizedTest, NotRequiredReason::NoCredentialExposure];

/// What in a plan points at exposed credentials.
const INDICATIONS: [(&str, &str); 5] = [
    ("rotate_credential_task", "the plan asks for a credential to be rotated"),
    ("implicated_authorized_key_fact", "an SSH key is implicated"),
    ("implicated_account_fact", "an account is implicated"),
    ("credential_action", "the plan acts on a credential"),
    ("privilege_playbook", "the plan answers a gain of privilege"),
];

const LIMITATIONS: [&str; 3] = [
    "Releasing or rebuilding the host does not make stolen credentials safe.",
    "A matching receipt digest shows it is unchanged, not who recorded it.",
    "This checklist authorizes no release and closes no case.",
];

/// The state a problem leaves an item in, and what it means.
const fn problem_words(p: Problem) -> (ItemState, &'static str) {
    match p {
        Problem::PlanMissing => (ItemState::Unknown, "there is no plan to check it against"),
        Problem::PlanNotValidated => (ItemState::Pending, "policy has not validated the plan"),
        Problem::PlanRefused => (ItemState::Failed, "policy refused the plan"),
        Problem::StillContained => (ItemState::Pending, "the machine is still contained"),
        Problem::ContainmentUnknown => (ItemState::Unknown, "whether the machine is contained is not known"),
        Problem::RotationPending => (ItemState::Pending, "rotation is still to be done"),
        Problem::RotationUnknown => (ItemState::Unknown, "nobody has recorded whether it was rotated"),
        Problem::RotationMandatory => (ItemState::Failed, "it was called not required, but this incident requires it"),
        Problem::ReceiptMissing => (ItemState::Unknown, "there is no receipt"),
        Problem::ReceiptMalformed => (ItemState::Failed, "the receipt is malformed"),
        Problem::ReceiptTampered => (ItemState::Failed, "the receipt was changed after it was recorded"),
        Problem::ReceiptNotRecorded => (ItemState::Unknown, "the receipt is not in the record"),
        Problem::ReceiptMismatch => (ItemState::Failed, "the receipt is about something else"),
        Problem::ReceiptFailed => (ItemState::Failed, "the receipt says the step failed"),
        Problem::ClockUnknown => (ItemState::Unknown, "there was no clock to judge the receipt by"),
        Problem::ReceiptFromFuture => (ItemState::Unknown, "the receipt is dated in the future"),
        Problem::ReceiptTooEarly => (ItemState::Failed, "the receipt is from before what it should follow"),
        Problem::ReceiptStale => (ItemState::Unknown, "the receipt is too old"),
        Problem::AppliedAfterDeadline => (ItemState::Failed, "the plan was applied after its deadline"),
        Problem::AppliedAfterRelease => (ItemState::Failed, "the plan was applied after the machine was released"),
    }
}

const fn reason_words(r: NotRequiredReason) -> &'static str {
    match r {
        NotRequiredReason::ConfirmedAuthorizedTest => "not required: a confirmed authorized test",
        NotRequiredReason::NoCredentialExposure => "not required: not exposed",
    }
}

fn find<T: Copy>(all: &[T], code: fn(T) -> &'static str, text: &str) -> Result<T> {
    all.iter().copied().find(|t| code(*t) == text).ok_or(UNSUPPORTED)
}

// ------------------------------------------------------------------ schema

#[derive(Clone, Debug, Deserialize)]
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

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawItem {
    item: String,
    state: String,
    #[serde(deserialize_with = "nullable")]
    problem: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHost {
    release: String,
    establishes_credential_safety: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCredentials {
    state: String,
    closed_by_host_release: bool,
    #[serde(deserialize_with = "nullable")]
    indicated_by: Option<Vec<String>>,
    references: Vec<RawReference>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReference {
    reference: String,
    state: String,
    #[serde(deserialize_with = "nullable")]
    problem: Option<String>,
    #[serde(deserialize_with = "nullable")]
    not_required_reason: Option<String>,
}

/// Where one thing stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Line {
    state: ItemState,
    problem: Option<Problem>,
}

impl Line {
    fn parse(state: &str, problem: Option<&str>) -> Result<Self> {
        let state = find(&STATES, ItemState::code, state)?;
        let problem = problem.map(|p| find(&PROBLEMS, Problem::code, p)).transpose()?;
        let fits = match problem {
            Some(p) => problem_words(p).0 == state,
            None => state.is_settled(),
        };
        if fits { Ok(Line { state, problem }) } else { Err(CONTRADICTION) }
    }
}

/// One credential.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Credential {
    /// Checked, still drawn through [`shown`].
    reference: String,
    line: Line,
    reason: Option<NotRequiredReason>,
}

/// A checked checklist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checklist {
    status: RecoveryStatus,
    case_id: CaseId,
    evaluated_at: Option<i64>,
    classes: Vec<IncidentClass>,
    /// In the order of [`ITEMS`].
    items: Vec<Line>,
    indicated_by: Option<Vec<&'static str>>,
    credentials: Vec<Credential>,
}

// ------------------------------------------------------------------ checks

impl Checklist {
    fn line(&self, item: Item) -> Option<Line> {
        ITEMS.iter().zip(&self.items).find(|((i, _), _)| *i == item).map(|(_, line)| *line)
    }

    fn settled(&self, item: Item) -> bool {
        self.line(item).is_some_and(|l| l.state.is_settled())
    }

    /// The status the items add up to, as the evaluator works it out.
    fn derived_status(&self) -> RecoveryStatus {
        if self.line(Item::ContainmentRelease).is_some_and(|l| l.problem == Some(Problem::StillContained)) {
            RecoveryStatus::ContainmentActive
        } else if self.settled(Item::ContainmentRelease) && !self.settled(Item::CredentialRotation) {
            RecoveryStatus::ContainmentReleasedCredentialsPending
        } else if ITEMS.iter().all(|(item, _)| self.settled(*item)) {
            RecoveryStatus::FullyRecovered
        } else {
            RecoveryStatus::Incomplete
        }
    }

    fn consistent(&self) -> bool {
        let no_plan = |l: &Line| l.problem == Some(Problem::PlanMissing);
        let rotation = self.line(Item::CredentialRotation);
        let worst = self.credentials.iter().map(|c| c.line).max_by_key(|l| l.state);
        let dated = |item: &Item| *item != Item::Plan;
        self.status == self.derived_status()
            // Only what the evaluator can call "not required" may be.
            && ITEMS.iter().all(|(item, _)| {
                matches!(item, Item::FixApplied | Item::BlockingTasks | Item::CredentialRotation)
                    || self.line(*item).is_some_and(|l| l.state != ItemState::NotRequired)
            })
            && self.line(Item::Plan).is_some_and(|l| no_plan(&l) != self.indicated_by.is_some())
            // With no plan nothing is verified.
            && (self.indicated_by.is_some()
                || self.items.iter().all(|l| no_plan(l) || l.problem == Some(Problem::StillContained))
                    && self.credentials.iter().all(|c| no_plan(&c.line)))
            // With no clock nothing that needs a dated receipt is.
            && (self.evaluated_at.is_some()
                || ITEMS.iter().all(|(item, _)| !dated(item) || self.line(*item).is_some_and(|l| l.state != ItemState::Verified))
                    && self.credentials.iter().all(|c| !c.line.state.is_settled()))
            // Credentials are as settled as the least settled of them, and unknown when none is named.
            && match worst {
                Some(worst) => rotation.is_some_and(|r| r.state == worst.state && self.credentials.iter().any(|c| c.line == r)),
                None => rotation.is_some_and(|r| matches!(r.problem, Some(Problem::RotationUnknown | Problem::PlanMissing))),
            }
            && self.credentials.iter().all(|c| self.credential_consistent(c))
            && self.credentials.windows(2).all(|w| matches!(w, [a, b] if a.reference < b.reference))
    }

    /// "Not required" needs a reason, and one this incident accepts.
    fn credential_consistent(&self, c: &Credential) -> bool {
        match (c.line.state, c.reason) {
            (ItemState::NotRequired, Some(reason)) => {
                self.indicated_by.as_ref().is_some_and(Vec::is_empty) && self.classes.iter().all(|class| class.accepts_not_required(reason))
            }
            (ItemState::NotRequired, None) | (ItemState::Verified, Some(_)) => false,
            _ => true,
        }
    }

    /// The case it is about.
    pub fn case_id(&self) -> &CaseId {
        &self.case_id
    }

    /// When it was evaluated (Unix seconds); `None` when there was no trusted clock.
    pub fn evaluated_at(&self) -> Option<u64> {
        self.evaluated_at.and_then(|at| u64::try_from(at).ok())
    }
}

fn check(raw: Raw) -> Result<Checklist> {
    if raw.schema != CHECKLIST_SCHEMA || raw.privacy != "owner_private_not_share_export" || raw.limitations != LIMITATIONS {
        return Err(UNSUPPORTED);
    }
    if !raw.read_only
        || raw.execution_available
        || raw.can_release
        || raw.closes_case
        || raw.host_containment.establishes_credential_safety
        || raw.credentials.closed_by_host_release
    {
        return Err(AUTHORITY);
    }
    let case_id = CaseId::parse(&raw.case_id).map_err(|_| FORMAT)?;
    for digest in [&raw.proposal_digest, &raw.target_digest].into_iter().flatten() {
        Sha256Hex::parse(digest).map_err(|_| FORMAT)?;
    }
    if raw.evaluated_at.is_some_and(|at| at <= 0) || raw.credentials.references.len() > MAX_REFERENCES {
        return Err(FORMAT);
    }
    let status = find(&STATUSES, RecoveryStatus::code, &raw.status)?;
    let classes = raw.incident_classes.iter().map(|c| find(&CLASSES, IncidentClass::code, c)).collect::<Result<Vec<_>>>()?;
    if !raw.items.iter().map(|i| i.item.as_str()).eq(ITEMS.iter().map(|(item, _)| item.code())) {
        return Err(UNSUPPORTED);
    }
    let items = raw.items.iter().map(|i| Line::parse(&i.state, i.problem.as_deref())).collect::<Result<Vec<_>>>()?;
    let indicated_by = match &raw.credentials.indicated_by {
        None => None,
        Some(codes) => Some(
            codes
                .iter()
                .map(|code| INDICATIONS.iter().find(|(c, _)| c == code).map(|(_, words)| *words).ok_or(UNSUPPORTED))
                .collect::<Result<Vec<_>>>()?,
        ),
    };
    let credentials = raw
        .credentials
        .references
        .into_iter()
        .map(|r| {
            token(&r.reference, MAX_REFERENCE_LEN).map_err(|_| FORMAT)?;
            let reason = r.not_required_reason.map(|c| find(&REASONS, NotRequiredReason::code, &c)).transpose()?;
            Ok(Credential { line: Line::parse(&r.state, r.problem.as_deref())?, reference: r.reference, reason })
        })
        .collect::<Result<Vec<_>>>()?;
    let checklist = Checklist { status, case_id, evaluated_at: raw.evaluated_at, classes, items, indicated_by, credentials };

    let state = |item| checklist.line(item).map(|l| l.state.code());
    let consistent = checklist.consistent()
        && !checklist.classes.is_empty()
        && checklist.classes.is_sorted_by(|a, b| a < b)
        && raw.fully_recovered == (status == RecoveryStatus::FullyRecovered)
        && raw.proposal_digest.is_some() == checklist.indicated_by.is_some()
        && raw.target_digest.is_some() == checklist.indicated_by.is_some()
        && state(Item::ContainmentRelease) == Some(raw.host_containment.release.as_str())
        && state(Item::CredentialRotation) == Some(raw.credentials.state.as_str());
    if consistent { Ok(checklist) } else { Err(CONTRADICTION) }
}

/// Strictly parse and check a checklist.
pub fn parse(bytes: &[u8]) -> Result<Checklist> {
    let value = parse_canonical(bytes, &CHECKLIST_JSON_LIMITS).ok_or(FORMAT)?;
    check(Raw::deserialize(value).map_err(|_| FORMAT)?)
}

// ------------------------------------------------------------------ render

fn state_badge(state: ItemState) -> Markup {
    match state {
        ItemState::NotRequired => badge(Tone::Info, "Not required"),
        ItemState::Verified => badge(Tone::Ok, "Verified"),
        ItemState::Pending => badge(Tone::Warn, "Pending"),
        ItemState::Unknown => badge(Tone::Unknown, "Unknown"),
        ItemState::Failed => badge(Tone::Bad, "Failed"),
    }
}

fn status_notice(c: &Checklist, now: f64) -> Markup {
    match c.status {
        RecoveryStatus::ContainmentReleasedCredentialsPending => notice(
            Tone::Bad,
            CREDENTIALS_PENDING,
            "It is back on the network, but credentials that may have been stolen are not shown to be rotated or revoked. Whoever took them can still use them. This incident is not over.",
        ),
        RecoveryStatus::ContainmentActive => notice(Tone::Warn, "Not recovered: the machine is still contained.", ""),
        RecoveryStatus::Incomplete => notice(Tone::Warn, "Not recovered: something is missing, not known or failed.", ""),
        RecoveryStatus::FullyRecovered => {
            let fresh = c.evaluated_at.is_some_and(|at| {
                let at = at as f64;
                now.is_finite() && now >= at - MAX_FUTURE_SKEW_S as f64 && now - at <= SENSOR_ACK_MAX_AGE_S as f64
            });
            if fresh {
                notice(Tone::Ok, "Fully recovered when it was evaluated.", "Every item was verified, credentials included. This closes no case.")
            } else {
                notice(
                    Tone::Unknown,
                    "Was fully recovered when it was evaluated; not known now.",
                    "The readings behind it hold for five minutes, and this one cannot be placed within them. It has to be evaluated again.",
                )
            }
        }
    }
}

/// The card, from a checked checklist, at `now` (Unix seconds).
pub fn render(c: &Checklist, now: f64) -> Markup {
    let evaluated = match c.evaluated_at {
        Some(at) => html! { (format_time(Some(at as f64))) },
        None => html! { (badge(Tone::Unknown, "not known")) " There was no trusted clock." },
    };
    let classes = c.classes.iter().map(|class| class.code().replace('_', " ")).collect::<Vec<_>>().join(", ");
    let unsettled = !c.settled(Item::CredentialRotation);
    card(TITLE, Some("Is this incident actually over?"), html! {
        (status_notice(c, now))
        @if unsettled && c.status != RecoveryStatus::ContainmentReleasedCredentialsPending {
            (notice(Tone::Warn, "Credentials are not settled.", "Releasing the machine will not make them safe."))
        }
        (kv(vec![
            ("Status", html! { code.wrap { (c.status.code()) } }),
            ("Case", html! { code.wrap { (c.case_id) } }),
            ("Incident", html! { (classes) }),
            ("Evaluated", evaluated),
        ]))
        table.stack {
            thead { tr { th scope="col" { "To verify" } th scope="col" { "State" } th scope="col" { "Why" } } }
            tbody { @for ((_, name), line) in ITEMS.iter().zip(&c.items) {
                tr {
                    th scope="row" { (name) }
                    td data-label="State" { (state_badge(line.state)) }
                    td data-label="Why" { @match line.problem { Some(p) => (problem_words(p).1), None => "Nothing outstanding" } }
                }
            } }
        }
        h3 { "Credentials" }
        p { "A separate job from releasing the machine: only a rotation or revocation makes a stolen credential useless." }
        @match &c.indicated_by {
            Some(by) if by.is_empty() => { p.fine { "The plan does not point at exposed credentials. That does not show they are safe." } }
            Some(by) => { p { "Exposure is indicated: " (by.join("; ")) "." } }
            None => { p { "There is no plan, so whether credentials were exposed is not known." } }
        }
        @if c.credentials.is_empty() {
            p { (badge(Tone::Unknown, "None named")) " Nothing is recorded about any credential." }
        } @else {
            ul { @for cred in &c.credentials {
                li {
                    code.wrap { (shown(&cred.reference, MAX_REFERENCE_LEN)) } " · " (state_badge(cred.line.state))
                    @match (cred.line.problem, cred.reason) {
                        (Some(p), _) => { " · " (problem_words(p).1) }
                        (None, Some(reason)) => { " · " (reason_words(reason)) }
                        (None, None) => {}
                    }
                }
            } }
        }
        h3 { "What this cannot tell" }
        ul { @for l in LIMITATIONS { li { (l) } } }
    })
}

#[cfg(test)]
#[path = "recovery_checklist_tests.rs"]
pub(crate) mod tests;
