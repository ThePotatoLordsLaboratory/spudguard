//! The front line (model line 1, `docs/MODEL-LINES.md` section 2): a decision model the manager
//! asks about every case the rules did not close. In trial it records its answer and what it would
//! have done, and clears nothing. This module reads what the manager reports about it (the health
//! record's `review_front` member, and one case's answer through
//! [`crate::live::LiveSource::case_front`]) and gives every code its plain words. The Model page
//! and the case page draw it.
//!
//! The rules of the other readers hold: what is absent, `null` or malformed is "not known", never
//! a zero; a code is never shown raw in a sentence, only after its words, in a fold.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use crate::logic::Tone;

/// [`crate::live::LiveSource::case_front`] of a reader that does not supply it.
pub const FRONT_NOT_SUPPLIED: &str = "front_line_not_supplied";

/// One of the front line's two questions, as answered: its choice, a probability for each label
/// and its confidence.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FrontQuestion {
    /// The label it chose.
    pub choice: String,
    /// A probability (0 to 1) for each label.
    pub probabilities: BTreeMap<String, f64>,
    /// Its confidence (0 to 1).
    pub confidence: Option<f64>,
}

/// The front line's answer about one case, or why it was not asked (`not_asked`), as the manager
/// recorded it. Every member may be missing in a record; the page says "not known" for it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FrontLineAnswer {
    /// When it was asked (RFC 3339 text).
    pub asked_at: String,
    /// The model's name in the manager's settings.
    pub model: String,
    /// Hash of the caller's configured profile when it pins a model revision.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_sha256: Option<String>,
    /// The version of the bounds in force when it answered.
    pub thresholds_version: String,
    /// `would_clear` or `passed_on`.
    pub outcome: String,
    /// Why: `cleared`, `passed_on:below_expected_bound`, `passed_on:suspicious_bound`,
    /// `passed_on:rule_not_consistent` or `passed_on:severity`.
    pub reason: String,
    /// Its answer about the case: over `expected_activity`, `needs_review`, `suspicious`,
    /// `insufficient_evidence`.
    pub disposition: FrontQuestion,
    /// Its reading of the rule: over `consistent`, `inconsistent`, `not_assessed`.
    pub rule_assessment: FrontQuestion,
    /// Optional 3rd context-anomaly reading: over `clean`, `flagged`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_anomaly: Option<FrontQuestion>,
    /// Non-binding triage lean (`likely_suspicious`, `likely_routine`, `needs_triage`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub front_lean: Option<String>,
    /// How long the call took, seconds.
    pub seconds: Option<f64>,
    /// The fingerprint of the evidence document it was shown.
    pub evidence_sha256: String,
    /// Why it was not asked, when it was not (then the other members are empty).
    pub not_asked: Option<String>,
}

/// The disposition labels, in the page's order, with their words.
pub const DISPOSITION_LABELS: [(&str, &str); 4] = [
    ("expected_activity", "Expected activity"),
    ("needs_review", "Needs a look"),
    ("suspicious", "Suspicious"),
    ("insufficient_evidence", "Could not be judged"),
];

/// The rule-reading labels, in the page's order, with their words.
pub const RULE_LABELS: [(&str, &str); 3] =
    [("consistent", "The rule fits the case"), ("inconsistent", "The rule does not fit the case"), ("not_assessed", "Not assessed")];

/// Why it cleared or passed a case on, each with a few words for "In short" and a sentence.
pub const REASONS: [(&str, &str, &str); 8] = [
    ("cleared", "would have cleared it as expected", "It was sure enough that this is expected activity, and found the rule fits the case."),
    ("passed_on:below_expected_bound", "not sure enough", "It was not sure enough that this is expected activity."),
    ("passed_on:suspicious_bound", "too much chance it is suspicious", "It gave too much chance that this is suspicious."),
    ("passed_on:choice_not_expected", "did not choose expected", "Its top disposition choice was not expected activity."),
    ("passed_on:rule_not_consistent", "the rule does not fit", "It did not find that the rule fits the case."),
    ("passed_on:context_anomaly", "context flagged an anomaly", "Its context-anomaly check flagged something unusual or was below its bound."),
    ("passed_on:context_guard", "held by deterministic safety guard", "The case carries a hard-stop fact (reopened, owner disagreed, pending action, flow alert, network spike, or multi-host source) that line 1 may never clear."),
    ("passed_on:severity", "too severe for it to decide", "The case is above the level the front line may decide."),
];

/// Why a case was not asked, in a few words and as a sentence with what would change it.
pub const NOT_ASKED: [(&str, &str, &str); 7] = [
    ("state_over_limit", "the evidence was too long to show whole", "A model setup with room for longer evidence. A cut document is never shown."),
    ("kind_not_built", "it is not shown this kind of case yet", "A later evidence version that shows this kind."),
    ("budget", "its hourly budget was used", "A larger hourly budget; it asks again as the hour moves on."),
    ("permit", "the shared model host's permit said no", "Nothing: it asks again when the shared model host is quiet."),
    ("rules_closed", "the rules closed it first", "Nothing: a case the rules close needs no model."),
    ("evidence_refused", "the evidence could not be built for it", "A fix to how the manager builds the evidence for this kind of case; its log says why."),
    ("gate_files", "the model host's pinned files failed their check", "Put the model host's pinned files back as pinned; it asks again once they pass."),
];

/// Calls the model host's gate refused, or answers refused as malformed, in words.
pub const REFUSED: [(&str, &str); 9] = [
    ("context_budget", "Requests larger than the model host allows"),
    ("request_schema", "Requests the model host refused as wrongly formed"),
    ("decision_response", "Answers from the model host not in the expected form"),
    ("backend_unavailable", "Calls that could not reach the model"),
    ("inference_deadline", "Calls that ran out of time"),
    ("admission_limit", "Calls turned away because the model host was full"),
    ("busy", "Calls turned away because the model was busy"),
    ("rate_limited", "Calls turned away by the model host's limit on how often it may be asked"),
    ("answer_invalid", "Answers refused as malformed"),
];

/// Why the front line could not answer about one case (its outcome `refused`), in a few words.
pub const REFUSED_CASE: [(&str, &str); 9] = [
    ("context_budget", "the request was larger than the model host allows"),
    ("request_schema", "the model host refused the request as wrongly formed"),
    ("decision_response", "the model host's answer was not in the expected form"),
    ("backend_unavailable", "the model could not be reached"),
    ("inference_deadline", "the call ran out of time"),
    ("admission_limit", "the model host was full"),
    ("busy", "the model was busy"),
    ("rate_limited", "the model host's limit on how often it may be asked was reached"),
    ("answer_invalid", "its answer was refused as malformed"),
];

/// The few words for why one case's call was refused, or `None` for a code with no words.
pub fn refused_case_words(code: &str) -> Option<&'static str> {
    REFUSED_CASE.iter().find(|(c, _)| *c == code).map(|(_, w)| *w)
}

/// Faults the front line can report, in words: why it stopped and what would start it again.
pub const FAULTS: [(&str, &str, &str); 6] = [
    ("no_model_service", "no model service is set up for it", "Name the model service when the manager starts, then restart it."),
    ("thresholds_missing", "its bounds file is missing", "Put the bounds file where the site file says, then restart the manager."),
    ("thresholds_invalid", "its bounds file could not be read", "Fix the bounds file named in the site file, then restart the manager."),
    ("model_settings_invalid", "its model settings could not be used", "Fix the model settings, then restart the manager."),
    ("front_store", "the manager could not open its records of the front line", "Look at the manager's disk and its store; restart the manager once it is fixed."),
    ("front_worker_lost", "a call to the model stopped without an answer and could not be collected", "Restart the manager. If it happens again, read its log."),
];

/// The few words for a reason, or "another reason".
pub fn reason_short(code: &str) -> &'static str {
    REASONS.iter().find(|(c, _, _)| *c == code).map_or("for another reason", |(_, w, _)| w)
}

/// The sentence for a reason, or `None` for a code this console has no words for.
pub fn reason_sentence(code: &str) -> Option<&'static str> {
    REASONS.iter().find(|(c, _, _)| *c == code).map(|(_, _, s)| *s)
}

/// The few words for why a case was not asked, or `None`.
pub fn not_asked_short(code: &str) -> Option<&'static str> {
    NOT_ASKED.iter().find(|(c, _, _)| *c == code).map(|(_, w, _)| *w)
}

/// What would change a not-asked reason, or `None`.
pub fn not_asked_fix(code: &str) -> Option<&'static str> {
    NOT_ASKED.iter().find(|(c, _, _)| *c == code).map(|(_, _, f)| *f)
}

/// The words for a refused call, or `None`.
pub fn refused_words(code: &str) -> Option<&'static str> {
    REFUSED.iter().find(|(c, _)| *c == code).map(|(_, w)| *w)
}

/// A fault's words: why, and what would start it again; a code this console does not know gets
/// words that say so, never the code.
pub fn fault_words(code: Option<&str>) -> (&'static str, &'static str) {
    match FAULTS.iter().find(|(c, _, _)| Some(*c) == code) {
        Some((_, why, fix)) => (why, fix),
        None => ("it stopped for a reason this console has no words for", "Read the manager's code below and its log."),
    }
}

/// A label's words in a question, or `None`.
pub fn label_words(code: &str) -> Option<&'static str> {
    DISPOSITION_LABELS.iter().chain(RULE_LABELS.iter()).find(|(c, _)| *c == code).map(|(_, w)| *w)
}

/// A share as a whole percentage, "97%"; a share under 1% but above 0 is "under 1%".
pub fn percent(p: f64) -> String {
    let n = (p * 100.0).round();
    if p > 0.0 && n < 1.0 { "under 1%".into() } else { format!("{n:.0}%") }
}

/// A question's probabilities, in its labels' order, when every one is a number from 0 to 1 and
/// each label has one. `None` otherwise: the page then says they could not be read.
pub fn probabilities(q: &FrontQuestion, labels: &[(&'static str, &'static str)]) -> Option<Vec<(&'static str, &'static str, f64)>> {
    labels
        .iter()
        .map(|(code, words)| q.probabilities.get(*code).copied().filter(|p| p.is_finite() && (0.0..=1.0).contains(p)).map(|p| (*code, *words, p)))
        .collect()
}

// ------------------------------------------------------------------------- health record

/// The bounds in force: when the front line may call a case expected.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Bounds {
    /// "Expected activity" must be at least this (0 to 1).
    pub expected_at_least: Option<f64>,
    /// "Suspicious" must be below this (0 to 1).
    pub suspicious_below: Option<f64>,
    /// What its reading of the rule must be (`consistent`).
    pub rule: Option<String>,
}

impl Bounds {
    /// The bounds in one plain sentence; each part not reported is said to be not known.
    pub fn sentence(&self) -> String {
        let expected = self.expected_at_least.map_or_else(|| "a share not known".to_owned(), |p| format!("{} or more", percent(p)));
        let suspicious = self.suspicious_below.map_or_else(|| "a share not known".to_owned(), |p| format!("under {}", percent(p)));
        let rule = match self.rule.as_deref() {
            Some("consistent") => "and it must find that the rule fits the case".to_owned(),
            Some(_) => "and a reading of the rule this console has no words for".to_owned(),
            None => "and a reading of the rule that is not known".to_owned(),
        };
        format!("It may call a case expected only when it gives \"expected activity\" {expected}, \"suspicious\" {suspicious}, {rule}.")
    }
}

/// Counts over one span (today, or since the manager started).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Counts {
    /// Cases it was asked about.
    pub asked: Option<u64>,
    /// Of them, cases it would have cleared (in trial) or cleared.
    pub would_clear: Option<u64>,
    /// Of them, cases it passed on to the second line.
    pub passed_on: Option<u64>,
    /// Cases not asked, by code, sorted by name. `None` when not an object of whole counts.
    pub not_asked: Option<Vec<(String, u64)>>,
    /// Calls refused, by code, sorted by name.
    pub refused: Option<Vec<(String, u64)>>,
    /// The middle time of one answer, seconds (today only).
    pub median_seconds: Option<f64>,
}

/// What the health record said about the front line (`review_front`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FrontLine {
    /// `trial` (records only) or `clear`; another code is kept as it is. `None` when absent.
    pub mode: Option<String>,
    /// `on`, `off`, `fault` or `standing_back`; another code is kept as it is.
    pub state: String,
    /// The fault code, when the state is `fault`.
    pub fault: Option<String>,
    /// When the current state began, seconds since 1970.
    pub state_since: Option<f64>,
    /// The model's name in the manager's settings.
    pub model: Option<String>,
    /// The version of the bounds in force.
    pub thresholds_version: Option<String>,
    /// The bounds in force. `None` when the member is absent or not an object.
    pub bounds: Option<Bounds>,
    /// Calls allowed in any hour.
    pub budget_per_hour: Option<u64>,
    /// Today's counts (UTC day). `None` when the member is absent or not an object.
    pub today: Option<Counts>,
    /// Counts since the manager started.
    pub since_start: Option<Counts>,
    /// When it last answered, seconds since 1970 (RFC 3339 text or a number).
    pub last_answer_at: Option<f64>,
}

impl FrontLine {
    /// It is in trial: it records and clears nothing. Only `clear` is not trial; a mode not
    /// reported or not known is treated as trial in words, never as clearing.
    pub fn in_trial(&self) -> bool {
        self.mode.as_deref() != Some("clear")
    }
}

/// What the health record said about the front line, including that it said nothing.
#[derive(Clone, Debug, PartialEq)]
pub enum FrontLineReading {
    /// No `review_front` member: a manager without the front line.
    Absent,
    /// The member is there, but has no state this console can read.
    Unreadable,
    /// The report.
    Reported(Box<FrontLine>),
}

/// Most code rows read from one count object.
const MAX_CODES: usize = 16;

fn code_of(v: Option<&Json>) -> Option<String> {
    v.and_then(Json::as_str).filter(|s| crate::validate::is_code(s)).map(str::to_owned)
}

/// A name from the manager's settings: printable, short. Anything else stays unknown.
fn name_of(v: Option<&Json>) -> Option<String> {
    v.and_then(Json::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 80 && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_.:+".contains(c)))
        .map(str::to_owned)
}

fn share_of(v: Option<&Json>) -> Option<f64> {
    v.and_then(Json::as_f64).filter(|p| p.is_finite() && (0.0..=1.0).contains(p))
}

fn seconds_of(v: Option<&Json>) -> Option<f64> {
    v.and_then(Json::as_f64).filter(|s| s.is_finite() && *s >= 0.0)
}

/// Counts by code: `None` unless an object of whole counts under code names.
fn codes_of(v: Option<&Json>) -> Option<Vec<(String, u64)>> {
    let object = v?.as_object()?;
    let mut out = Vec::new();
    for (name, n) in object {
        if !crate::validate::is_code(name) {
            return None;
        }
        out.push((name.clone(), n.as_u64()?));
    }
    out.sort();
    out.truncate(MAX_CODES);
    Some(out)
}

fn counts_of(v: Option<&Json>) -> Option<Counts> {
    let o = v?.as_object()?;
    Some(Counts {
        asked: o.get("asked").and_then(Json::as_u64),
        would_clear: o.get("would_clear").and_then(Json::as_u64),
        passed_on: o.get("passed_on").and_then(Json::as_u64),
        not_asked: codes_of(o.get("not_asked")),
        refused: codes_of(o.get("refused")),
        median_seconds: seconds_of(o.get("median_seconds")),
    })
}

/// A time as RFC 3339 text or as seconds since 1970 (the manager writes numbers).
pub(crate) fn time_of(v: Option<&Json>) -> Option<f64> {
    match v {
        Some(Json::String(_)) => crate::live::rfc3339_of(v),
        Some(n) => seconds_of(Some(n)),
        None => None,
    }
}

impl FrontLineReading {
    /// Read the `review_front` member of a health record.
    pub fn from_health(health: &Json) -> Self {
        let Some(member) = health.get("review_front").filter(|m| !m.is_null()) else { return Self::Absent };
        let Some(r) = member.as_object() else { return Self::Unreadable };
        let Some(state) = code_of(r.get("state")) else { return Self::Unreadable };
        let bounds = r.get("bounds").and_then(Json::as_object).map(|b| Bounds {
            expected_at_least: share_of(b.get("expected_at_least")),
            suspicious_below: share_of(b.get("suspicious_below")),
            rule: code_of(b.get("rule")),
        });
        Self::Reported(Box::new(FrontLine {
            mode: code_of(r.get("mode")),
            state,
            fault: code_of(r.get("fault")),
            // The manager writes whole seconds since 1970; RFC 3339 text is read as well.
            state_since: time_of(r.get("state_since")),
            model: name_of(r.get("model")),
            thresholds_version: name_of(r.get("thresholds_version")),
            bounds,
            budget_per_hour: r.get("budget_per_hour").and_then(Json::as_u64),
            today: counts_of(r.get("today")),
            since_start: counts_of(r.get("since_start")),
            last_answer_at: time_of(r.get("last_answer_at")),
        }))
    }
}

/// The front line's state in a word with its tone, and one plain sentence.
pub fn state_words(f: &FrontLine) -> (Tone, &'static str, String) {
    match f.state.as_str() {
        "on" if f.in_trial() => (Tone::Info, "On, in trial", "It looks at every case first and only records what it would do.".into()),
        "on" => (Tone::Ok, "On, clearing", "It looks at every case first, and a low case it is sure is expected may close without the second line.".into()),
        "off" => (Tone::Info, "Off", "It is not asking: every case goes straight to the second line.".into()),
        "standing_back" => (Tone::Warn, "Resting", "It stopped answering, so the manager rests it for a while; cases go straight to the second line.".into()),
        "fault" => {
            let (why, _) = fault_words(f.fault.as_deref());
            (Tone::Bad, "Stopped", format!("It is not asking: {why}."))
        }
        _ => (Tone::Unknown, "Can't tell", "It reports a state this console has no words for.".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn full() -> Json {
        json!({"review_front": {
            "mode": "trial", "state": "on", "fault": null, "state_since": "2026-11-13T09:00:00Z", "model": "defense-d1",
            "thresholds_version": "line1-2026-11-13-start",
            "bounds": {"expected_at_least": 0.95, "suspicious_below": 0.05, "rule": "consistent"},
            "budget_per_hour": 600,
            "today": {"asked": 40, "would_clear": 12, "passed_on": 28, "not_asked": {"kind_not_built": 3}, "refused": {"inference_deadline": 1}, "median_seconds": 1.5},
            "since_start": {"asked": 90, "would_clear": 30, "passed_on": 60, "not_asked": {}, "refused": {}},
            "last_answer_at": null,
        }})
    }

    #[test]
    fn the_health_record_is_read_and_nothing_is_guessed() {
        let FrontLineReading::Reported(f) = FrontLineReading::from_health(&full()) else { panic!("front") };
        assert_eq!((f.mode.as_deref(), f.state.as_str(), f.in_trial()), (Some("trial"), "on", true));
        assert_eq!(f.state_since, Some(1_794_560_400.0));
        assert_eq!((f.model.as_deref(), f.thresholds_version.as_deref(), f.budget_per_hour), (Some("defense-d1"), Some("line1-2026-11-13-start"), Some(600)));
        assert_eq!(f.bounds, Some(Bounds { expected_at_least: Some(0.95), suspicious_below: Some(0.05), rule: Some("consistent".into()) }));
        let t = f.today.as_ref().unwrap();
        assert_eq!((t.asked, t.would_clear, t.passed_on, t.median_seconds), (Some(40), Some(12), Some(28), Some(1.5)));
        assert_eq!(t.not_asked, Some(vec![("kind_not_built".into(), 3)]));
        assert_eq!(f.last_answer_at, None);
        // Absent, null, not an object, no state.
        assert_eq!(FrontLineReading::from_health(&json!({})), FrontLineReading::Absent);
        assert_eq!(FrontLineReading::from_health(&json!({"review_front": null})), FrontLineReading::Absent);
        assert_eq!(FrontLineReading::from_health(&json!({"review_front": [1]})), FrontLineReading::Unreadable);
        assert_eq!(FrontLineReading::from_health(&json!({"review_front": {"mode": "trial"}})), FrontLineReading::Unreadable);
        // Malformed members stay unknown, never zero.
        let mut bad = full();
        bad["review_front"]["today"] = json!({"asked": "40", "would_clear": -1, "not_asked": {"budget": "x"}, "refused": {"<b>": 1}, "median_seconds": -2});
        bad["review_front"]["bounds"] = json!({"expected_at_least": 95, "suspicious_below": null, "rule": 3});
        bad["review_front"]["model"] = json!("a model\u{202e}");
        bad["review_front"]["mode"] = json!(null);
        bad["review_front"]["last_answer_at"] = json!("yesterday");
        let FrontLineReading::Reported(f) = FrontLineReading::from_health(&bad) else { panic!("front") };
        assert_eq!(f.today, Some(Counts::default()));
        assert_eq!(f.bounds, Some(Bounds::default()));
        assert_eq!((f.model.clone(), f.mode.clone(), f.last_answer_at), (None, None, None));
        // A mode not reported is said as trial, never as clearing.
        assert!(f.in_trial());
        let mut num = full();
        num["review_front"]["last_answer_at"] = json!(1_794_560_400.5);
        let FrontLineReading::Reported(f) = FrontLineReading::from_health(&num) else { panic!("front") };
        assert_eq!(f.last_answer_at, Some(1_794_560_400.5));
        // `state_since` as the manager writes it, whole seconds since 1970; text is read too, and
        // anything else is not known.
        let mut num = full();
        num["review_front"]["state_since"] = json!(1_794_560_000u64);
        let FrontLineReading::Reported(f) = FrontLineReading::from_health(&num) else { panic!("front") };
        assert_eq!(f.state_since, Some(1_794_560_000.0));
        num["review_front"]["state_since"] = json!("2026-11-13T09:00:00Z");
        let FrontLineReading::Reported(f) = FrontLineReading::from_health(&num) else { panic!("front") };
        assert_eq!(f.state_since, crate::live::rfc3339_of(Some(&json!("2026-11-13T09:00:00Z"))));
        assert!(f.state_since.is_some());
        for bad in [json!("since lunch"), json!(-5), json!(true)] {
            num["review_front"]["state_since"] = bad.clone();
            let FrontLineReading::Reported(f) = FrontLineReading::from_health(&num) else { panic!("front") };
            assert_eq!(f.state_since, None, "{bad}");
        }
    }

    #[test]
    fn every_code_has_words_and_no_words_hold_a_code() {
        for (code, short, sentence) in REASONS {
            assert_eq!(reason_short(code), short);
            assert!(!short.contains('_') && !sentence.contains('_'), "{code}");
        }
        assert_eq!(reason_short("passed_on:something_new"), "for another reason");
        for (code, short, fix) in NOT_ASKED {
            assert!(not_asked_short(code).is_some() && !short.contains('_') && !fix.contains('_'));
        }
        for (code, words) in REFUSED {
            assert!(refused_words(code).is_some() && !words.contains('_'));
            // Every refused code has words for one case too, and the other way round.
            assert!(refused_case_words(code).is_some_and(|w| !w.contains('_')), "{code}");
        }
        assert!(REFUSED_CASE.iter().all(|(c, _)| refused_words(c).is_some()));
        assert_eq!(refused_case_words("a_newer_code"), None);
        // The codes the manager added with the front line's own store.
        assert_eq!(refused_words("busy"), Some("Calls turned away because the model was busy"));
        assert_eq!(refused_case_words("rate_limited"), Some("the model host's limit on how often it may be asked was reached"));
        assert_eq!(not_asked_short("evidence_refused"), Some("the evidence could not be built for it"));
        assert_eq!(not_asked_short("gate_files"), Some("the model host's pinned files failed their check"));
        for (code, why, fix) in FAULTS {
            assert_eq!(fault_words(Some(code)), (why, fix));
            assert!(!why.contains('_'));
        }
        assert_eq!(fault_words(Some("new_code")).0, "it stopped for a reason this console has no words for");
    }

    #[test]
    fn an_answer_reads_from_the_managers_shape_and_probabilities_are_checked() {
        let a: FrontLineAnswer = serde_json::from_value(json!({
            "asked_at": "2026-11-13T09:01:00Z", "model": "defense-d1", "thresholds_version": "v1", "outcome": "would_clear", "reason": "cleared",
            "disposition": {"choice": "expected_activity", "probabilities": {"expected_activity": 0.97, "needs_review": 0.02, "suspicious": 0.004, "insufficient_evidence": 0.006}, "confidence": 0.97},
            "rule_assessment": {"choice": "consistent", "probabilities": {"consistent": 0.99, "inconsistent": 0.01, "not_assessed": 0.0}, "confidence": 0.99},
            "seconds": 1.2, "evidence_sha256": "ab", "not_asked": null
        }))
        .unwrap();
        let d = probabilities(&a.disposition, &DISPOSITION_LABELS).unwrap();
        assert_eq!(d.iter().map(|(_, _, p)| percent(*p)).collect::<Vec<_>>(), ["97%", "2%", "under 1%", "1%"]);
        // A missing label or a share outside 0 to 1 makes the question unreadable, never guessed.
        let mut q = a.rule_assessment.clone();
        q.probabilities.remove("not_assessed");
        assert!(probabilities(&q, &RULE_LABELS).is_none());
        q.probabilities.insert("not_assessed".into(), 1.5);
        assert!(probabilities(&q, &RULE_LABELS).is_none());
        // A not-asked record carries only its code.
        let n: FrontLineAnswer = serde_json::from_value(json!({"not_asked": "budget"})).unwrap();
        assert_eq!((n.not_asked.as_deref(), n.outcome.as_str()), (Some("budget"), ""));
    }
}
