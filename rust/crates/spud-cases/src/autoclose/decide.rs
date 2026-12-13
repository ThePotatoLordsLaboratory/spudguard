//! The one decision: given a case's facts, the policy, the classes' standing and the time,
//! return exactly one of "stays open", "would close" (shadow) or "closes" (live).
//!
//! Pure: no I/O and no clock. The caller passes `now`.

use super::facts::{AnchorBasis, CaseFacts, CaseRef, Fact, Machine};
use super::never::{NeverHit, never_hits};
use super::policy::{ClassBoard, ClassMode, MODEL_MAX_SEVERITY, Policy, Trip, tripwire_for};
use super::{ClosingClass, Ending};
use spud_proto::types::Severity;
use spud_proto::types::Timestamp;
use spud_proto::types::verdict::{ConfidenceBand, Disposition};
use spud_proto::{Map, Sha256Hex, Value};

/// Why one class did not match.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Unmet {
    /// The site switched the class off.
    ClassOff,
    /// No exact site binding matched.
    NoSiteBinding,
    /// No earlier case was found to be a repeat of.
    NoEarlierCase,
    /// The earlier case is this same case.
    EarlierCaseIsThisCase,
    /// The earlier case was closed or reviewed too long ago.
    EarlierCaseTooOld,
    /// The earlier case's time is later than now.
    EarlierCaseInFuture,
    /// The earlier case is on another machine, or this one is not identified.
    EarlierCaseOtherMachine,
    /// The earlier case came from another rule.
    EarlierCaseOtherRule,
    /// The earlier case had other addresses.
    EarlierCaseOtherAddresses,
    /// This case is more severe than the earlier one.
    MoreSevereThanEarlier,
    /// The earlier case was itself a repeat, or closed only because nobody looked.
    EarlierCaseNotJudged,
    /// The earlier case's model verdict was not a sure "expected activity".
    EarlierCaseSuspicious,
    /// The earlier case was reopened or a check disagreed with it.
    EarlierCaseReopened,
    /// No model reviewed the case.
    NoModelVerdict,
    /// A model was not sure the activity is expected.
    ModelNotSure,
    /// The case is above low severity, the most a model may clear.
    AboveLowForModel,
    /// The case is a first appearance (or that fact was not supplied).
    FirstAppearance,
    /// A model already reviewed the case, so it is not "unreviewed".
    ReviewedByModel,
    /// The case is above the most severe level that may close unreviewed.
    TooSevereToCloseUnreviewed,
    /// The case is not yet old enough to close unreviewed.
    NotOldEnough,
    /// The earlier case was only a would-close in shadow, and the repeat class is live: only
    /// a real closing may be followed by a real closing.
    EarlierCaseShadowWhileLive,
}

impl Unmet {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            Unmet::ClassOff => "class_off",
            Unmet::NoSiteBinding => "no_site_binding",
            Unmet::NoEarlierCase => "no_earlier_case",
            Unmet::EarlierCaseIsThisCase => "earlier_case_is_this_case",
            Unmet::EarlierCaseTooOld => "earlier_case_too_old",
            Unmet::EarlierCaseInFuture => "earlier_case_in_future",
            Unmet::EarlierCaseOtherMachine => "earlier_case_other_machine",
            Unmet::EarlierCaseOtherRule => "earlier_case_other_rule",
            Unmet::EarlierCaseOtherAddresses => "earlier_case_other_addresses",
            Unmet::MoreSevereThanEarlier => "more_severe_than_earlier",
            Unmet::EarlierCaseNotJudged => "earlier_case_not_judged",
            Unmet::EarlierCaseSuspicious => "earlier_case_suspicious",
            Unmet::EarlierCaseReopened => "earlier_case_reopened",
            Unmet::NoModelVerdict => "no_model_verdict",
            Unmet::ModelNotSure => "model_not_sure",
            Unmet::AboveLowForModel => "above_low_for_model",
            Unmet::FirstAppearance => "first_appearance",
            Unmet::ReviewedByModel => "reviewed_by_model",
            Unmet::TooSevereToCloseUnreviewed => "too_severe_to_close_unreviewed",
            Unmet::NotOldEnough => "not_old_enough",
            Unmet::EarlierCaseShadowWhileLive => "earlier_case_shadow_while_live",
        }
    }

    /// Plain words.
    pub fn plain(self) -> &'static str {
        match self {
            Unmet::ClassOff => "This way of closing is switched off here.",
            Unmet::NoSiteBinding => "No routine binding matched exactly.",
            Unmet::NoEarlierCase => "There is no earlier case like it.",
            Unmet::EarlierCaseIsThisCase => "The earlier case is this case.",
            Unmet::EarlierCaseTooOld => "The earlier case is too old.",
            Unmet::EarlierCaseInFuture => "The earlier case's time is in the future.",
            Unmet::EarlierCaseOtherMachine => "The earlier case was on another machine.",
            Unmet::EarlierCaseOtherRule => "The earlier case came from another rule.",
            Unmet::EarlierCaseOtherAddresses => "The earlier case had other addresses.",
            Unmet::MoreSevereThanEarlier => "This one is more severe than the earlier case.",
            Unmet::EarlierCaseNotJudged => "The earlier case was itself not judged by a rule or a model.",
            Unmet::EarlierCaseSuspicious => "The earlier case was not judged clearly harmless.",
            Unmet::EarlierCaseReopened => "The earlier case was reopened or disagreed with.",
            Unmet::NoModelVerdict => "No model reviewed it.",
            Unmet::ModelNotSure => "A model was not sure it is expected activity.",
            Unmet::AboveLowForModel => "It is above low severity, the most a model may clear.",
            Unmet::FirstAppearance => "It may be the first time this was seen here.",
            Unmet::ReviewedByModel => "A model reviewed it, so it is not unreviewed.",
            Unmet::TooSevereToCloseUnreviewed => "It is too severe to close without a review.",
            Unmet::NotOldEnough => "It is not old enough to close without a review.",
            Unmet::EarlierCaseShadowWhileLive => {
                "The earlier case was never really closed, only recorded as one that would have been."
            }
        }
    }
}

/// Why a case stays open.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StayReason {
    /// The facts were malformed; nothing was tried.
    MalformedFacts,
    /// A never-list kind applies.
    NeverList,
    /// No class matched.
    NoClassMatched,
}

impl StayReason {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            StayReason::MalformedFacts => "stays_open_malformed_facts",
            StayReason::NeverList => "stays_open_never_list",
            StayReason::NoClassMatched => "stays_open_no_class_matched",
        }
    }
}

/// A case that stays open (it becomes a card for the owner).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaysOpen {
    /// The case.
    pub case_id: CaseRef,
    /// The main reason.
    pub reason: StayReason,
    /// Every never-list kind that applied (empty unless the reason is the never-list).
    pub never: Vec<NeverHit>,
    /// Why each class did not match (empty when the never-list applied).
    pub unmet: Vec<(ClosingClass, Unmet)>,
}

impl StaysOpen {
    /// One plain paragraph for a card.
    pub fn plain(&self) -> String {
        match self.reason {
            StayReason::MalformedFacts => "Kept open: the facts about this case could not be read.".to_owned(),
            StayReason::NeverList => {
                let mut s = String::from("Kept open, never closed by itself:");
                for h in &self.never {
                    s.push(' ');
                    s.push_str(h.kind.plain());
                    if h.basis == super::never::Basis::NotSupplied {
                        s.push_str(" (not known yet, so assumed)");
                    }
                }
                s
            }
            StayReason::NoClassMatched => "Kept open: no automatic way of closing applied.".to_owned(),
        }
    }
}

/// Everything a ledger record needs about one automatic outcome. Only [`decide`] makes one,
/// so the ledger can only record outcomes the decision produced.
#[derive(Clone, Debug, PartialEq)]
pub struct Outcome {
    case_id: CaseRef,
    class: ClosingClass,
    live: bool,
    held_by: Option<Trip>,
    decided_at: i64,
    rule_id: u32,
    rule_code: Option<String>,
    rule_level: u8,
    severity: Severity,
    asset_id: String,
    address_key: String,
    verdicts: Vec<(String, String)>,
    evidence_digest: Sha256Hex,
    anchor_case_id: Option<CaseRef>,
    anchor_shadow: bool,
    facts: Value,
}

impl Outcome {
    /// The case.
    pub fn case_id(&self) -> &CaseRef {
        &self.case_id
    }
    /// The class.
    pub fn class(&self) -> ClosingClass {
        self.class
    }
    /// True if the case is to be closed now.
    pub fn is_closing(&self) -> bool {
        self.live && self.held_by.is_none()
    }
    /// How the case ends (or would end).
    pub fn ending(&self) -> Ending {
        self.class.ending()
    }
    /// If the tripwire stopped a live class: the caller must put the class back to shadow.
    pub fn held_by(&self) -> Option<Trip> {
        self.held_by
    }
    /// Decision time, whole seconds.
    pub fn decided_at(&self) -> i64 {
        self.decided_at
    }
    /// Rule id.
    pub fn rule_id(&self) -> u32 {
        self.rule_id
    }
    /// Rule code, for a rule of the built-in rule set.
    pub fn rule_code(&self) -> Option<&str> {
        self.rule_code.as_deref()
    }
    /// Rule level.
    pub fn rule_level(&self) -> u8 {
        self.rule_level
    }
    /// Effective severity.
    pub fn severity(&self) -> Severity {
        self.severity
    }
    /// Machine.
    pub fn asset_id(&self) -> &str {
        &self.asset_id
    }
    /// sha256 of the address list.
    pub fn address_key(&self) -> &str {
        &self.address_key
    }
    /// `(verdict id, model name and version)` for each verdict.
    pub fn verdicts(&self) -> &[(String, String)] {
        &self.verdicts
    }
    /// Evidence digest.
    pub fn evidence_digest(&self) -> &Sha256Hex {
        &self.evidence_digest
    }
    /// The earlier case, for a repeat.
    pub fn anchor_case_id(&self) -> Option<&CaseRef> {
        self.anchor_case_id.as_ref()
    }
    /// For a repeat: the earlier case was a shadow anchor (a would-close, not a closing).
    pub fn anchor_shadow(&self) -> bool {
        self.anchor_shadow
    }
    /// The facts and thresholds used, as one JSON object.
    pub fn facts(&self) -> &Value {
        &self.facts
    }
}

/// The result of the decision.
#[derive(Clone, Debug, PartialEq)]
pub enum Decision {
    /// The case stays open.
    StaysOpen(StaysOpen),
    /// A class in shadow (or a live class the tripwire stopped) would have closed it. Nothing
    /// changes except the ledger row.
    WouldClose(Outcome),
    /// A live class closes it.
    Closes(Outcome),
}

impl Decision {
    /// Stable reason code.
    pub fn code(&self) -> &'static str {
        match self {
            Decision::StaysOpen(s) => s.reason.code(),
            Decision::WouldClose(o) if o.held_by.is_some() => "would_close_held_by_tripwire",
            Decision::WouldClose(_) => "would_close_in_shadow",
            Decision::Closes(_) => "closed_automatically",
        }
    }
    /// The outcome to record, if any.
    pub fn outcome(&self) -> Option<&Outcome> {
        match self {
            Decision::StaysOpen(_) => None,
            Decision::WouldClose(o) | Decision::Closes(o) => Some(o),
        }
    }
}

fn check_class(class: ClosingClass, mode: ClassMode, f: &CaseFacts, policy: &Policy, now: i64) -> Result<(), Unmet> {
    let severity = f.effective_severity();
    match class {
        ClosingClass::SiteBinding => f.site_binding.as_ref().map(|_| ()).ok_or(Unmet::NoSiteBinding),
        ClosingClass::RepeatOfClosed => {
            let a = f.anchor.as_ref().ok_or(Unmet::NoEarlierCase)?;
            if a.case_id == f.case_id {
                return Err(Unmet::EarlierCaseIsThisCase);
            }
            let at = a.closed_at.as_secs_floor();
            if at > now {
                return Err(Unmet::EarlierCaseInFuture);
            }
            if now.saturating_sub(at) > policy.repeat_window_secs {
                return Err(Unmet::EarlierCaseTooOld);
            }
            if f.machine.asset_id() != Some(a.asset_id.as_str()) {
                return Err(Unmet::EarlierCaseOtherMachine);
            }
            if !f.rule.is_rule(a.rule_id, a.rule_code.as_deref()) {
                return Err(Unmet::EarlierCaseOtherRule);
            }
            if f.addresses.key() != a.address_key {
                return Err(Unmet::EarlierCaseOtherAddresses);
            }
            if severity > a.severity {
                return Err(Unmet::MoreSevereThanEarlier);
            }
            match &a.basis {
                AnchorBasis::ClosedBy(ClosingClass::SiteBinding | ClosingClass::ModelExpected) => {}
                AnchorBasis::ClosedBy(_) => return Err(Unmet::EarlierCaseNotJudged),
                AnchorBasis::ModelReviewed(v) if v.is_sure_expected() => {}
                AnchorBasis::ModelReviewed(_) => return Err(Unmet::EarlierCaseSuspicious),
            }
            if a.reopened_or_disagreed {
                return Err(Unmet::EarlierCaseReopened);
            }
            // A shadow anchor carries no real judgement into a real closing.
            if a.shadow && mode != ClassMode::Shadow {
                return Err(Unmet::EarlierCaseShadowWhileLive);
            }
            Ok(())
        }
        ClosingClass::ModelExpected => {
            if f.verdicts.is_empty() {
                return Err(Unmet::NoModelVerdict);
            }
            if !f.verdicts.iter().all(|v| v.is_sure_expected()) {
                return Err(Unmet::ModelNotSure);
            }
            if severity > MODEL_MAX_SEVERITY {
                return Err(Unmet::AboveLowForModel);
            }
            // Repeated here although the never-list already covers it: this class's own
            // conditions must hold even if the never-list were ever edited.
            if f.first_appearance != Fact::No {
                return Err(Unmet::FirstAppearance);
            }
            Ok(())
        }
        ClosingClass::UnreviewedAfterADay => {
            if !f.verdicts.is_empty() {
                return Err(Unmet::ReviewedByModel);
            }
            if severity > policy.unreviewed_max_severity {
                return Err(Unmet::TooSevereToCloseUnreviewed);
            }
            let opened = f.opened_at.as_secs_floor();
            if opened > now || now.saturating_sub(opened) < policy.unreviewed_after_secs {
                return Err(Unmet::NotOldEnough);
            }
            Ok(())
        }
    }
}

pub(super) fn disposition(d: Disposition) -> &'static str {
    match d {
        Disposition::ExpectedActivity => "expected_activity",
        Disposition::NeedsReview => "needs_review",
        Disposition::Suspicious => "suspicious",
        Disposition::InsufficientEvidence => "insufficient_evidence",
    }
}

pub(super) fn confidence(c: ConfidenceBand) -> &'static str {
    match c {
        ConfidenceBand::Low => "low",
        ConfidenceBand::Medium => "medium",
        ConfidenceBand::High => "high",
    }
}

fn s(v: &str) -> Value {
    Value::from(v)
}

fn facts_record(f: &CaseFacts, class: ClosingClass, live: bool, held: Option<Trip>, policy: &Policy, now: i64) -> Value {
    let mut m = Map::new();
    m.insert("case_id".into(), s(f.case_id.as_str()));
    m.insert("class".into(), s(class.code()));
    m.insert("mode".into(), s(if live { "live" } else { "shadow" }));
    m.insert("ending".into(), s(class.ending().as_str()));
    m.insert("decided_at".into(), Value::from(now));
    m.insert("opened_at".into(), Value::from(f.opened_at.as_secs_floor()));
    m.insert("rule_id".into(), Value::from(i64::from(f.rule.id())));
    // Only present for a coded rule, so the records of numbered rules are unchanged.
    if let Some(code) = f.rule.code() {
        m.insert("rule_code".into(), s(code));
    }
    m.insert("rule_level".into(), Value::from(i64::from(f.rule.level())));
    m.insert(
        "rule_categories".into(),
        Value::Array(f.rule.categories().iter().map(|c| s(c)).collect()),
    );
    m.insert("stored_severity".into(), s(f.severity.as_str()));
    m.insert("effective_severity".into(), s(f.effective_severity().as_str()));
    m.insert("asset_id".into(), s(f.machine.asset_id().unwrap_or("")));
    if let Machine::Mapped { protected, .. } = &f.machine {
        m.insert("protected".into(), s(protected.as_str()));
    }
    m.insert("addresses".into(), Value::Array(f.addresses.list().iter().map(|a| s(a)).collect()));
    m.insert("evidence_digest".into(), s(f.evidence_digest.as_str()));
    m.insert("first_appearance".into(), s(f.first_appearance.as_str()));
    m.insert("persistence_change".into(), s(f.persistence_change.as_str()));
    m.insert("never_login_account".into(), s(f.never_login_account.as_str()));
    m.insert("root_shell_without_session".into(), s(f.root_shell_without_session.as_str()));
    m.insert("sensor_problem".into(), s(f.sensor_problem.as_str()));
    m.insert("message_too_long".into(), Value::Bool(f.message_too_long));
    m.insert("reopened_before".into(), Value::Bool(f.reopened_before));
    if let Some(b) = &f.site_binding {
        m.insert("site_binding".into(), s(b));
    }
    let verdicts = f
        .verdicts
        .iter()
        .map(|v| {
            let mut o = Map::new();
            o.insert("verdict_id".into(), s(v.verdict_id()));
            o.insert("model".into(), s(v.model()));
            o.insert("disposition".into(), s(disposition(v.disposition)));
            o.insert("confidence".into(), s(confidence(v.confidence)));
            o.insert("abstained".into(), Value::Bool(v.abstained));
            o.insert("disagrees_with_rule".into(), s(v.disagrees_with_rule.as_str()));
            Value::Object(o)
        })
        .collect();
    m.insert("verdicts".into(), Value::Array(verdicts));
    if class == ClosingClass::RepeatOfClosed
        && let Some(a) = &f.anchor
    {
        let mut o = Map::new();
        o.insert("case_id".into(), s(a.case_id.as_str()));
        o.insert("closed_at".into(), Value::from(a.closed_at.as_secs_floor()));
        o.insert("severity".into(), s(a.severity.as_str()));
        o.insert(
            "basis".into(),
            s(match &a.basis {
                AnchorBasis::ClosedBy(c) => c.code(),
                AnchorBasis::ModelReviewed(_) => "model_reviewed",
            }),
        );
        if let AnchorBasis::ModelReviewed(v) = &a.basis {
            o.insert("verdict_id".into(), s(v.verdict_id()));
            o.insert("model".into(), s(v.model()));
        }
        if a.shadow {
            o.insert("shadow".into(), Value::Bool(true));
        }
        m.insert("earlier_case".into(), Value::Object(o));
    }
    let mut t = Map::new();
    match class {
        ClosingClass::SiteBinding => {}
        ClosingClass::RepeatOfClosed => {
            t.insert("repeat_window_secs".into(), Value::from(policy.repeat_window_secs));
        }
        ClosingClass::ModelExpected => {
            t.insert("max_severity".into(), s(MODEL_MAX_SEVERITY.as_str()));
            t.insert("min_confidence".into(), s("high"));
        }
        ClosingClass::UnreviewedAfterADay => {
            t.insert("unreviewed_after_secs".into(), Value::from(policy.unreviewed_after_secs));
            t.insert("max_severity".into(), s(policy.unreviewed_max_severity.as_str()));
        }
    }
    t.insert("tripwire_multiple".into(), Value::from(policy.tripwire_multiple as i64));
    t.insert("tripwire_share_percent".into(), Value::from(policy.tripwire_share_percent as i64));
    if policy.share_tripwire_exempt(class) {
        t.insert("tripwire_share_exempt".into(), Value::Bool(true));
    }
    m.insert("thresholds".into(), Value::Object(t));
    if let Some(trip) = held {
        m.insert("held_by_tripwire".into(), s(trip.code()));
    }
    Value::Object(m)
}

fn outcome(f: &CaseFacts, class: ClosingClass, live: bool, held: Option<Trip>, policy: &Policy, now: i64) -> Outcome {
    Outcome {
        case_id: f.case_id.clone(),
        class,
        live,
        held_by: held,
        decided_at: now,
        rule_id: f.rule.id(),
        rule_code: f.rule.code().map(str::to_owned),
        rule_level: f.rule.level(),
        severity: f.effective_severity(),
        asset_id: f.machine.asset_id().unwrap_or("").to_owned(),
        address_key: f.addresses.key(),
        verdicts: f.verdicts.iter().map(|v| (v.verdict_id().to_owned(), v.model().to_owned())).collect(),
        evidence_digest: f.evidence_digest.clone(),
        anchor_case_id: if class == ClosingClass::RepeatOfClosed { f.anchor.as_ref().map(|a| a.case_id.clone()) } else { None },
        anchor_shadow: class == ClosingClass::RepeatOfClosed && f.anchor.as_ref().is_some_and(|a| a.shadow),
        facts: facts_record(f, class, live, held, policy, now),
    }
}

/// Decide how one case leaves, or that it stays open.
///
/// Order: malformed facts stay open; then the never-list; then the classes in
/// [`ClosingClass::ALL`] order. The first matching live class closes the case (unless the
/// tripwire stops it); otherwise the first matching shadow class records "would close".
/// An "off" class is skipped. Live and shadow apply exactly the same conditions, with one
/// exception that only ever keeps a case open: a repeat of a shadow anchor
/// ([`super::Anchor::shadow`]) matches only while the repeat class is in shadow. Otherwise the
/// mode only decides whether anything changes.
pub fn decide(facts: &CaseFacts, policy: &Policy, board: &ClassBoard, now: Timestamp) -> Decision {
    let now = now.as_secs_floor();
    if facts.check().is_err() {
        return Decision::StaysOpen(StaysOpen {
            case_id: facts.case_id.clone(),
            reason: StayReason::MalformedFacts,
            never: Vec::new(),
            unmet: Vec::new(),
        });
    }
    let never = never_hits(facts);
    if !never.is_empty() {
        return Decision::StaysOpen(StaysOpen {
            case_id: facts.case_id.clone(),
            reason: StayReason::NeverList,
            never,
            unmet: Vec::new(),
        });
    }
    let mut unmet = Vec::new();
    let mut first_shadow = None;
    for class in ClosingClass::ALL {
        let mode = board.mode(policy, class);
        if mode == ClassMode::Off {
            unmet.push((class, Unmet::ClassOff));
            continue;
        }
        match check_class(class, mode, facts, policy, now) {
            Err(why) => unmet.push((class, why)),
            Ok(()) if mode == ClassMode::Live => {
                let status = board.get(class);
                let held =
                    tripwire_for(policy, class, status.closed_today.saturating_add(1), status.median_14d, board.cases_today);
                let o = outcome(facts, class, true, held, policy, now);
                return if held.is_some() { Decision::WouldClose(o) } else { Decision::Closes(o) };
            }
            Ok(()) => {
                if first_shadow.is_none() {
                    first_shadow = Some(class);
                }
            }
        }
    }
    match first_shadow {
        Some(class) => Decision::WouldClose(outcome(facts, class, false, None, policy, now)),
        None => Decision::StaysOpen(StaysOpen {
            case_id: facts.case_id.clone(),
            reason: StayReason::NoClassMatched,
            never: Vec::new(),
            unmet,
        }),
    }
}
