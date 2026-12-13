//! The pre-action readiness card: a read-only view of one verdict of
//! [`spud_response::readiness::ActionReadinessGate`] (`spudguard.action-readiness.v1`), which says
//! whether asking the owner to approve a proposal is premature.
//!
//! Rules:
//! - Pure: bytes and the time in, markup out. No I/O; nothing here evaluates, approves or acts.
//! - A verdict is not an approval. The card says the owner's signature is required whatever the
//!   verdict, and "ready" is never drawn as a success.
//! - A "ready" holds only until the end it names. After it, before it was made, or with no clock to
//!   judge by, the card says so instead.
//! - Fail closed: canonical bytes only, every code checked against the gate's own closed lists, and
//!   the verdict checked against its blockers. A file that claims authority, waives the signature
//!   or contradicts itself is refused whole.
//! - The one text not fixed by the code that wrote it is a dependent's name: redacted, bounded and
//!   escaped ([`crate::redact::shown`]).

use maud::{Markup, html};
use serde::Deserialize;
use spud_proto::Sha256Hex;
use spud_proto::strict::Limits;
use spud_proto::types::CaseId;
use spud_response::auto::{ActionClass, NeverAutomatic};
use spud_response::preflight::{Check, Effect, MAX_ID_LEN, Problem};
use spud_response::readiness::{
    AFTER_ACTION_OBLIGATIONS, MAX_BLOCKERS, MAX_PROPOSAL_AGE_SECS, MAX_READINESS_BYTES, READINESS_SCHEMA, REMAINING_GATES,
    ReadinessVerdict,
};

use crate::bounded_json::{nullable, parse_canonical};
use crate::logic::{Tone, format_time};
use crate::redact::shown;
use crate::views::{badge, card, kv, notice};

/// The card's title.
pub const TITLE: &str = "Pre-action readiness";
/// Strict JSON limits for the verdict (the gate's own byte bound).
pub const READINESS_JSON_LIMITS: Limits = Limits {
    max_bytes: MAX_READINESS_BYTES,
    max_depth: 3,
    max_string_bytes: 256,
    max_container_items: MAX_BLOCKERS,
    max_total_values: 1024,
    allow_floats: false,
};
/// The statement the card always carries.
pub const SIGNATURE: &str =
    "Your signature is still required. This is a recorded reading: it approves nothing, and nothing on this page acts.";

/// Not canonical JSON of this schema's shape, or over a bound.
const FORMAT: &str = "action_readiness_format";
/// Another schema or version, or a code the gate does not have.
const UNSUPPORTED: &str = "action_readiness_unsupported";
/// It claims authority, or says the owner's signature is not needed.
const AUTHORITY: &str = "action_readiness_claims_authority";
/// Its members contradict each other.
const CONTRADICTION: &str = "action_readiness_contradiction";

type Result<T> = std::result::Result<T, &'static str>;

// ------------------------------------------------------------------ the gate's closed lists

const VERDICTS: [ReadinessVerdict; 3] = [ReadinessVerdict::AllowForApproval, ReadinessVerdict::Hold, ReadinessVerdict::Refuse];

const NEVER: [NeverAutomatic; 7] = [
    NeverAutomatic::Hold,
    NeverAutomatic::Sever,
    NeverAutomatic::ProtectedMachine,
    NeverAutomatic::NoTestedUndo,
    NeverAutomatic::ListChange,
    NeverAutomatic::Extend,
    NeverAutomatic::Other,
];

const CHECKS: [Check; 19] = [
    Check::ActionClass,
    Check::ConsoleHealth,
    Check::ConsoleIndependence,
    Check::BreakGlassHealth,
    Check::BreakGlassIndependence,
    Check::ManagerTelemetry,
    Check::SensorTelemetry,
    Check::Witness,
    Check::TimeSync,
    Check::ClockOffset,
    Check::Rollback,
    Check::LeaseExpiry,
    Check::Qualification,
    Check::EvidenceCustody,
    Check::TargetProtection,
    Check::DenylistTarget,
    Check::DependencyInventory,
    Check::Dependents,
    Check::CoResidency,
];

const PROBLEMS: [Problem; 20] = [
    Problem::Stale,
    Problem::Missing,
    Problem::Unknown,
    Problem::Unqualified,
    Problem::Degraded,
    Problem::Conflicted,
    Problem::FutureTimestamp,
    Problem::ClockOffsetUnknown,
    Problem::ClockSkew,
    Problem::NotSupplied,
    Problem::InventoryPartial,
    Problem::SharesFate,
    Problem::SafeguardAbsent,
    Problem::ProtectedTarget,
    Problem::ProtectedDependent,
    Problem::CriticalDependent,
    Problem::CoupledProtectedCoresident,
    Problem::CoupledHostService,
    Problem::NeverAutomatic,
    Problem::ShadowOnly,
];

/// The gate's own findings about the clock and the proposal, all of which refuse: domain, check,
/// problem, reason. The tests hold these to what the gate writes.
const TIMING: [(&str, &str, &str, &str); 9] = [
    ("clock", "trusted_clock", "clock_unknown", "There is no trusted clock reading, so no deadline holds."),
    ("clock", "trusted_clock", "clock_invalid", "The clock reading is malformed, so no deadline holds."),
    ("clock", "deadline_clock", "clock_not_qualified", "The time source or its offset is not verified, so no deadline holds."),
    ("proposal", "deadline", "deadline_missing", "The proposal does not say when it expires."),
    ("proposal", "deadline", "deadline_invalid", "The proposal expires before it was made."),
    ("proposal", "deadline", "deadline_too_far", "The proposal lives longer than any proposal may."),
    ("proposal", "deadline", "deadline_expired", "The proposal has expired."),
    ("proposal", "age", "proposal_stale", "The proposal is too old."),
    ("proposal", "age", "proposal_from_future", "The proposal is dated in the future."),
];

// ------------------------------------------------------------------ schema

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    schema: String,
    privacy: String,
    read_only: bool,
    execution_available: bool,
    grants_authority: bool,
    requires_owner_signature: bool,
    verdict: String,
    action: String,
    case_id: String,
    proposal_digest: String,
    target_digest: String,
    #[serde(deserialize_with = "nullable")]
    evaluated_at_secs: Option<i64>,
    #[serde(deserialize_with = "nullable")]
    valid_before_secs: Option<i64>,
    dependencies_evaluated: bool,
    blockers: Vec<RawBlocker>,
    omitted_blockers: u32,
    recovery_obligations: Vec<RawObligation>,
    remaining_gates: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBlocker {
    domain: String,
    check: String,
    problem: String,
    effect: String,
    #[serde(deserialize_with = "nullable")]
    subject: Option<String>,
    reason: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawObligation {
    obligation: String,
    phase: String,
    state: String,
}

/// What is being proposed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    Class(ActionClass),
    Never(NeverAutomatic),
}

impl Action {
    fn parse(code: &str) -> Result<Self> {
        ActionClass::parse(code)
            .map(Action::Class)
            .ok()
            .or_else(|| NEVER.into_iter().find(|n| n.code() == code).map(Action::Never))
            .ok_or(UNSUPPORTED)
    }

    fn may_act(self) -> bool {
        matches!(self, Action::Class(c) if c.rules().may_act)
    }

    fn plain(self) -> &'static str {
        match self {
            Action::Class(c) => c.plain(),
            Action::Never(n) => n.plain(),
        }
    }

    /// What must be verified before it.
    fn before(self) -> &'static [Check] {
        match self {
            Action::Class(ActionClass::CollectEvidence) => &[Check::Qualification, Check::EvidenceCustody],
            _ => &[Check::Rollback, Check::LeaseExpiry, Check::Qualification],
        }
    }

    /// What it leaves owing.
    fn after(self) -> &'static [&'static str] {
        if self == Action::Class(ActionClass::CollectEvidence) { &[] } else { &AFTER_ACTION_OBLIGATIONS }
    }
}

/// One reason it is not ready, in the gate's own fixed words.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Blocker {
    check: &'static str,
    problem: &'static str,
    reason: &'static str,
    refuses: bool,
    /// The dependent it concerns (checked, still drawn through [`shown`]).
    subject: Option<String>,
}

/// A checked verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionReadiness {
    verdict: ReadinessVerdict,
    action: Action,
    case_id: CaseId,
    evaluated_at: Option<i64>,
    valid_before: Option<i64>,
    blockers: Vec<Blocker>,
    omitted: u32,
    /// What must be verified before the action, and whether it is.
    before: Vec<(Check, bool)>,
}

// ------------------------------------------------------------------ checks

fn blocker(raw: RawBlocker) -> Result<Blocker> {
    let timing = TIMING.into_iter().find(|t| (t.0, t.1, t.2) == (raw.domain.as_str(), raw.check.as_str(), raw.problem.as_str()));
    let (check, problem, reason, refuses) = match timing {
        Some((_, check, problem, reason)) => (check, problem, reason, true),
        None => {
            let check = CHECKS.into_iter().find(|c| c.code() == raw.check && c.domain().code() == raw.domain).ok_or(UNSUPPORTED)?;
            let problem = PROBLEMS.into_iter().find(|p| p.code() == raw.problem).ok_or(UNSUPPORTED)?;
            (check.code(), problem.code(), problem.reason(), problem.effect() == Effect::Refuse)
        }
    };
    if raw.reason != reason {
        return Err(UNSUPPORTED);
    }
    if raw.effect != if refuses { "refuse" } else { "hold" } || raw.subject.is_some() != (check == Check::Dependents.code()) {
        return Err(CONTRADICTION);
    }
    let named = |s: &String| !s.is_empty() && s.len() <= MAX_ID_LEN && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b));
    if !raw.subject.as_ref().is_none_or(named) {
        return Err(FORMAT);
    }
    Ok(Blocker { check, problem, reason, refuses, subject: raw.subject })
}

/// The obligations before the action, if the list is exactly the one the action carries.
fn obligations(action: Action, raw: &[RawObligation]) -> Result<Vec<(Check, bool)>> {
    let (before, after) = (action.before(), action.after());
    let (first, rest) = raw.split_at_checked(before.len()).ok_or(CONTRADICTION)?;
    if !rest.iter().map(|o| (o.obligation.as_str(), o.phase.as_str(), o.state.as_str())).eq(after.iter().map(|o| (*o, "after_action", "owed"))) {
        return Err(CONTRADICTION);
    }
    before
        .iter()
        .zip(first)
        .map(|(check, o)| match (o.obligation == check.code() && o.phase == "before_action", o.state.as_str()) {
            (true, "verified") => Ok((*check, true)),
            (true, "unverified") => Ok((*check, false)),
            _ => Err(CONTRADICTION),
        })
        .collect()
}

fn check(raw: Raw) -> Result<ActionReadiness> {
    if raw.schema != READINESS_SCHEMA || raw.privacy != "owner_private_not_share_export" {
        return Err(UNSUPPORTED);
    }
    if !raw.read_only || raw.execution_available || raw.grants_authority || !raw.requires_owner_signature || raw.remaining_gates != REMAINING_GATES {
        return Err(AUTHORITY);
    }
    let verdict = VERDICTS.into_iter().find(|v| v.code() == raw.verdict).ok_or(UNSUPPORTED)?;
    let action = Action::parse(&raw.action)?;
    let case_id = CaseId::parse(&raw.case_id).map_err(|_| FORMAT)?;
    let digests = [&raw.proposal_digest, &raw.target_digest];
    if !digests.into_iter().all(|d| Sha256Hex::parse(d).is_ok_and(|d| !d.is_zero())) {
        return Err(FORMAT);
    }
    if raw.blockers.len() > MAX_BLOCKERS || raw.evaluated_at_secs.is_some_and(|at| at <= 0) {
        return Err(FORMAT);
    }
    let before = obligations(action, &raw.recovery_obligations)?;
    let blockers = raw.blockers.into_iter().map(blocker).collect::<Result<Vec<_>>>()?;

    // Refusals come first, so a cut list still holds one.
    let refused = blockers.first().is_some_and(|b| b.refuses);
    let derived = match blockers.is_empty() {
        true => ReadinessVerdict::AllowForApproval,
        false if refused => ReadinessVerdict::Refuse,
        false => ReadinessVerdict::Hold,
    };
    let no_clock = blockers.iter().any(|b| b.check == "trusted_clock");
    let consistent = verdict == derived
        && blockers.is_sorted_by_key(|b| !b.refuses)
        && (raw.omitted_blockers == 0 || blockers.len() == MAX_BLOCKERS)
        && (action.may_act() || verdict == ReadinessVerdict::Refuse)
        && raw.dependencies_evaluated == raw.evaluated_at_secs.is_some()
        && raw.dependencies_evaluated != no_clock
        && (raw.dependencies_evaluated || before.iter().all(|(_, verified)| !verified))
        && match (verdict, raw.evaluated_at_secs, raw.valid_before_secs) {
            (ReadinessVerdict::AllowForApproval, Some(at), Some(end)) => {
                end > at && end <= at.saturating_add(MAX_PROPOSAL_AGE_SECS + 1) && before.iter().all(|(_, verified)| *verified)
            }
            (ReadinessVerdict::AllowForApproval, _, _) => false,
            (_, _, end) => end.is_none(),
        };
    if !consistent {
        return Err(CONTRADICTION);
    }
    Ok(ActionReadiness {
        verdict,
        action,
        case_id,
        evaluated_at: raw.evaluated_at_secs,
        valid_before: raw.valid_before_secs,
        blockers,
        omitted: raw.omitted_blockers,
        before,
    })
}

/// Strictly parse and check a verdict.
pub fn parse(bytes: &[u8]) -> Result<ActionReadiness> {
    let value = parse_canonical(bytes, &READINESS_JSON_LIMITS).ok_or(FORMAT)?;
    check(Raw::deserialize(value).map_err(|_| FORMAT)?)
}

impl ActionReadiness {
    /// The case it is about.
    pub fn case_id(&self) -> &CaseId {
        &self.case_id
    }

    /// When the gate made it (Unix seconds); `None` when it had no trusted clock.
    pub fn evaluated_at(&self) -> Option<u64> {
        self.evaluated_at.and_then(|at| u64::try_from(at).ok())
    }

    /// What the approval helper says of the verdict at `now`, and of the end of a lease as the
    /// verdict recorded it (`None` when it does not speak of one).
    pub fn helper_words(&self, now: f64) -> ((Tone, &'static str), Option<bool>) {
        let (tone, words, _) = self.standing(now);
        let lease = self.before.iter().find(|(check, _)| *check == Check::LeaseExpiry).map(|(_, verified)| *verified);
        ((tone, words), lease)
    }

    /// What the verdict amounts to at `now`: its colour, its words and what they mean.
    fn standing(&self, now: f64) -> (Tone, &'static str, &'static str) {
        match self.verdict {
            ReadinessVerdict::Refuse => (Tone::Bad, "Refused.", "Do not propose this action."),
            ReadinessVerdict::Hold => (Tone::Warn, "On hold.", "Wait until what is listed below is known."),
            ReadinessVerdict::AllowForApproval => {
                let after = |end: Option<i64>| end.is_some_and(|end| now >= end as f64);
                if !now.is_finite() || now < 0.0 {
                    (Tone::Unknown, "Not known whether it is still ready.", "The console's clock could not be read.")
                } else if !after(self.evaluated_at) {
                    (Tone::Unknown, "Not ready: dated in the future.", "The file says it was made after now, so it is not relied on.")
                } else if after(self.valid_before) {
                    (Tone::Warn, "No longer ready: it has lapsed.", "Its time is over. It has to be evaluated again.")
                } else {
                    (Tone::Info, "Ready to be put to you.", "Nothing blocks asking you to approve it. This is not an approval.")
                }
            }
        }
    }
}

// ------------------------------------------------------------------ render

/// A code as words: its underscores as spaces.
fn words(code: &str) -> String {
    code.replace('_', " ")
}

fn time(at: Option<i64>) -> Markup {
    match at {
        Some(at) => html! { (format_time(Some(at as f64))) },
        None => badge(Tone::Unknown, "not known"),
    }
}

/// The card, from a checked verdict, at `now` (Unix seconds).
pub fn render(r: &ActionReadiness, now: f64) -> Markup {
    let (tone, title, meaning) = r.standing(now);
    let mut rows = vec![
        ("Case", html! { code.wrap { (r.case_id) } }),
        ("Proposed action", html! { (r.action.plain()) }),
        ("Evaluated", time(r.evaluated_at)),
    ];
    if r.valid_before.is_some() {
        rows.push(("Ready until", time(r.valid_before)));
    }
    card(TITLE, Some("May this proposal be put to you at all?"), html! {
        (notice(tone, title, meaning))
        (notice(Tone::Info, "Not an approval.", SIGNATURE))
        (kv(rows))
        h3 { "What blocks it" }
        @if r.blockers.is_empty() {
            p { "Nothing, when it was evaluated." }
        } @else {
            ul { @for b in &r.blockers {
                li {
                    (badge(if b.refuses { Tone::Bad } else { Tone::Warn }, if b.refuses { "refuses" } else { "holds" }))
                    " " (words(b.check)) @if let Some(name) = &b.subject { " (" (shown(name, MAX_ID_LEN)) ")" } ": " (b.reason)
                    " " code.wrap { (b.problem) }
                }
            } }
            @if r.omitted > 0 { p { strong { (r.omitted) " more are not listed." } } }
        }
        h3 { "What recovery needs" }
        ul {
            @for (check, verified) in &r.before {
                li { "Before: " (words(check.code())) " · " @if *verified { "verified" } @else { (badge(Tone::Warn, "not verified")) } }
            }
            @for owed in r.action.after() { li { "Afterwards: " (words(owed)) " · owed" } }
        }
        h3 { "What it still has to pass" }
        ul { @for gate in REMAINING_GATES { li { (words(gate)) } } }
    })
}

#[cfg(test)]
#[path = "action_readiness_tests.rs"]
pub(crate) mod tests;
