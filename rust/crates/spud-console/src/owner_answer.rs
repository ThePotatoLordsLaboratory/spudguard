//! What an owner's answer on a case is about, read from the same readings the case page is drawn
//! from (`UI-DESIGN.md` section 3, "The owner's answer").
//!
//! [`Subject::of`] gives three codes, one per decision the page showed (the rules' conclusion,
//! the front line's answer, the second line's answer), the question the page asks, the sentence
//! that says what "right" records, and `shown_sha256`: the digest of what the page showed. The
//! answer form carries that digest; when the answer arrives the console reads the case again and
//! refuses the answer if the digest is not the same ("This case changed. Look again.").
//!
//! `shown_sha256` is `digest_value` (SHA-256 of the canonical JSON, `spud_proto`) of one object:
//! `case` (id, stored state, severity, last change, result and its reason, and whether the body
//! matched its hash), `about` (the three codes), `evidence` (the document as sent, `null`, or a
//! code for why it is not there), `steps` (each step as `kind:code:trial|real`), the second line's
//! confidence and proposal, and the front line's evidence fingerprint. The console's clock is not
//! in it.

use serde_json::{Value as Json, json};

use crate::answers::{ABOUT_CHARS, About, Answer, NOTE_CHARS, StoredAnswer, Wrong};
use crate::case_detail::{
    ACTIONS_NOT_SUPPLIED, CaseReview, Closing, EVIDENCE_NOT_SUPPLIED, REVIEW_NOT_SUPPLIED, RULES_NOT_SUPPLIED, StepKind,
};
use crate::front_line::FRONT_NOT_SUPPLIED;
use crate::live::LiveReading;
use crate::views::case_live::CaseView;

/// A manager code made safe to store: `[a-z0-9_]` only, else `other`.
fn safe_code(code: &str) -> String {
    if crate::validate::is_code(code) { code.to_owned() } else { "other".to_owned() }
}

fn joined(prefix: &str, code: &str) -> String {
    let out = format!("{prefix}:{}", safe_code(code));
    if out.len() <= ABOUT_CHARS { out } else { format!("{prefix}:other") }
}

/// A reading that holds nothing to answer about.
fn missing<T>(reading: &LiveReading<T>, not_supplied: &str) -> Option<&'static str> {
    match reading {
        LiveReading::Available(_) => None,
        LiveReading::Unavailable(c) if *c == not_supplied => Some("not_supplied"),
        _ => Some("not_read"),
    }
}

/// The rules' conclusion as a code: `would_close:<class>`, `stays_open`,
/// `not_decided:<reason>`, `not_supplied` or `not_read`.
pub fn rules_code(v: &CaseView) -> String {
    if let Some(m) = missing(&v.rules, RULES_NOT_SUPPLIED) {
        return m.to_owned();
    }
    match &v.rules {
        LiveReading::Available(r) => match &r.closing {
            Closing::WouldClose(c) => joined("would_close", c),
            Closing::StaysOpen => "stays_open".to_owned(),
            Closing::NotDecided(c) => joined("not_decided", c),
        },
        _ => "not_read".to_owned(),
    }
}

/// The front line's answer as a code: `would_clear`, `passed_on:<reason>`, `refused:<code>` (it
/// could not answer), `not_asked:<code>`, `not_asked` (no record of it), `other`, `not_supplied`
/// or `not_read`.
pub fn front_code(v: &CaseView) -> String {
    if let Some(m) = missing(&v.front, FRONT_NOT_SUPPLIED) {
        return m.to_owned();
    }
    match &v.front {
        LiveReading::Available(None) => "not_asked".to_owned(),
        LiveReading::Available(Some(a)) => match (&a.not_asked, a.outcome.as_str()) {
            (Some(code), _) => joined("not_asked", code),
            (None, "would_clear") => "would_clear".to_owned(),
            (None, "passed_on") => joined("passed_on", a.reason.strip_prefix("passed_on:").unwrap_or(&a.reason)),
            (None, "refused") => joined("refused", &a.reason),
            _ => "other".to_owned(),
        },
        _ => "not_read".to_owned(),
    }
}

/// The second line's answer as a code: `answered:<disposition>`, `no_usable_answer:<outcome>`,
/// `not_asked:<code>`, `waiting`, `not_supplied` or `not_read`.
pub fn second_code(v: &CaseView) -> String {
    if let Some(m) = missing(&v.review, REVIEW_NOT_SUPPLIED) {
        return m.to_owned();
    }
    match &v.review {
        LiveReading::Available(CaseReview::Asked(a)) => match &a.answer {
            Some(ans) => joined("answered", &ans.disposition),
            None => joined("no_usable_answer", &a.outcome),
        },
        LiveReading::Available(CaseReview::Waiting) => "waiting".to_owned(),
        LiveReading::Available(CaseReview::NotAsked(c)) => joined("not_asked", c),
        _ => "not_read".to_owned(),
    }
}

/// Everything the answer forms need about a case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subject {
    /// The case id.
    pub case_id: String,
    /// The three codes.
    pub about: About,
    /// The digest of what the page showed.
    pub shown_sha256: String,
    /// A model (either line) gave an answer about the case.
    pub model_answered: bool,
    /// An action was on the table: a step that acted or would act, or the model's proposal.
    pub action_on_table: bool,
}

impl Subject {
    /// Read the subject from a case page's readings.
    pub fn of(v: &CaseView) -> Self {
        let about = About { rules: rules_code(v), front: front_code(v), second: second_code(v) };
        let case = &v.case;
        let evidence = match &v.evidence {
            LiveReading::Available(Some(sent)) if sent.digest_verified => sent.document.clone(),
            LiveReading::Available(Some(_)) => json!("digest_mismatch"),
            LiveReading::Available(None) => Json::Null,
            other => json!(missing(other, EVIDENCE_NOT_SUPPLIED).unwrap_or("not_read")),
        };
        let steps: Json = match &v.steps {
            LiveReading::Available(steps) => steps
                .iter()
                .map(|s| {
                    let mode = if s.for_real { "real" } else { "trial" };
                    json!(match &s.kind {
                        StepKind::KeptOpen => format!("kept_open::{mode}"),
                        StepKind::Closed(c) => format!("closed:{}:{mode}", safe_code(c)),
                        StepKind::Action(c) => format!("action:{}:{mode}", safe_code(c)),
                        StepKind::Waiting(c) => format!("waiting:{}:{mode}", safe_code(c)),
                        StepKind::NotActed(c, why) => format!("not_acted:{}:{}:{mode}", safe_code(c), safe_code(why)),
                        StepKind::NoAction => format!("no_action::{mode}"),
                    })
                })
                .collect(),
            other => json!(missing(other, ACTIONS_NOT_SUPPLIED).unwrap_or("not_read")),
        };
        let (confidence, proposal) = match &v.review {
            LiveReading::Available(CaseReview::Asked(a)) => match &a.answer {
                Some(ans) => (ans.confidence.clone(), ans.proposed_action.clone()),
                None => (None, None),
            },
            _ => (None, None),
        };
        let fingerprint = match &v.front {
            LiveReading::Available(Some(a)) => Some(a.evidence_sha256.clone()),
            _ => None,
        };
        let mut subject = json!({
            "case": {
                "id": case.id, "state": case.state, "severity": case.severity, "updated": case.updated,
                "result_status": case.result_status, "result_reason": case.result_reason,
                "digest_verified": case.digest_verified,
            },
            "about": {"rules": about.rules, "front": about.front, "second": about.second},
            "evidence": evidence,
            "steps": steps,
            "second": {"confidence": confidence, "proposal": proposal},
            "front": {"evidence_sha256": fingerprint},
        });
        // The same key and value as before, at the top of the subject: the canonical form orders
        // an object's keys itself, so where it is inserted cannot move a byte (pinned in tests).
        if let (Some(digest), Some(map)) = (&case.shadow_event_sha256, subject.as_object_mut()) {
            map.insert("shadow_event_sha256".to_owned(), json!(digest));
        }
        let shown_sha256 = spud_proto::Value::try_from(subject)
            .map(|v| spud_proto::digest::digest_value(&v).as_str().to_owned())
            // Only a number JSON cannot hold would fail; such a page can never be answered.
            .unwrap_or_else(|_| "0".repeat(64));
        let action_steps = matches!(&v.steps, LiveReading::Available(s) if s.iter().any(|s| matches!(s.kind, StepKind::Action(_) | StepKind::Waiting(_))));
        let proposed = proposal.as_deref().is_some_and(|p| p != "none");
        Subject {
            case_id: case.id.clone(),
            model_answered: model_answered(&about),
            action_on_table: action_steps || proposed,
            about,
            shown_sha256,
        }
    }

    /// The subject as a 1-tap form gives it (Wave 33): its case, its three codes and the digest
    /// of what was shown. Whether an action was on the table is not in the form, and no 1-tap
    /// ruling depends on it (none resolves to "The action would have been wrong"); the POST checks
    /// the answer against the case as it is now ([`Subject::of`]) all the same.
    pub fn from_form(case_id: &str, about: About, shown_sha256: &str) -> Self {
        Subject {
            case_id: case_id.to_owned(),
            model_answered: model_answered(&about),
            action_on_table: false,
            about,
            shown_sha256: shown_sha256.to_owned(),
        }
    }

    /// Something was decided that the owner can answer about.
    pub fn answerable(&self) -> bool {
        self.decisions().iter().any(Option::is_some)
    }

    fn decisions(&self) -> [Option<String>; 3] {
        [rules_phrase(&self.about.rules), front_phrase(&self.about.front), second_phrase(&self.about.second)]
    }

    /// The page's question, worded by what happened.
    pub fn question(&self) -> &'static str {
        let r = &self.about.rules;
        if r.starts_with("would_close:") {
            "Closing this without you: right?"
        } else if r == "stays_open" {
            "Keeping this open for you: needed?"
        } else if self.model_answered {
            "The model's reading: right?"
        } else {
            "Was this right?"
        }
    }

    /// What "This was right" records, in a sentence.
    pub fn records_right(&self) -> String {
        let parts: Vec<String> = self.decisions().into_iter().flatten().collect();
        let verb = if parts.len() == 1 { "was" } else { "were" };
        format!("Records that {} {verb} right.", join_and(&parts))
    }

    /// What "This was wrong" with `wrong` records, in a sentence.
    pub fn records_wrong(&self, wrong: Wrong) -> String {
        format!("Records that this was wrong: {}.", lower_first(wrong.words()))
    }

    /// The second step's choices that apply to this case, in order.
    pub fn wrong_choices(&self) -> Vec<Wrong> {
        Wrong::ALL
            .into_iter()
            .filter(|w| (!w.about_model() || self.model_answered) && (*w != Wrong::ActionWrong || self.action_on_table))
            .collect()
    }
}

/// A model (either line) gave an answer about the case, by its codes.
fn model_answered(about: &About) -> bool {
    about.second.starts_with("answered:") || about.front == "would_clear" || about.front.starts_with("passed_on:")
}

fn lower_first(s: &str) -> String {
    let mut c = s.chars();
    c.next().map_or_else(String::new, |f| f.to_lowercase().chain(c).collect())
}

fn join_and(parts: &[String]) -> String {
    match parts {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

fn class_name(code: &str) -> String {
    crate::case_detail::class_words(code).map_or_else(|| "a way of closing this console has no words for".to_owned(), |w| lower_first(&w))
}

/// The rules' decision in a few words, or `None` when there is none to answer about.
pub fn rules_phrase(code: &str) -> Option<String> {
    if let Some(class) = code.strip_prefix("would_close:") {
        return Some(format!("the rules' closing of this case ({})", class_name(class)));
    }
    (code == "stays_open").then(|| "the rules keeping this case open for you".to_owned())
}

/// The front line's answer in a few words, or `None`.
pub fn front_phrase(code: &str) -> Option<String> {
    if code == "would_clear" {
        return Some("the front line calling it expected activity".to_owned());
    }
    code.strip_prefix("passed_on:").map(|r| format!("the front line passing it on ({})", crate::front_line::reason_short(&format!("passed_on:{r}"))))
}

/// The second line's answer in a few words, or `None`.
pub fn second_phrase(code: &str) -> Option<String> {
    code.strip_prefix("answered:").map(|d| {
        let (_, words) = crate::case_detail::disposition_words(d);
        format!("the model's reading ({})", lower_first(words))
    })
}

// ------------------------------------------------------------ 1-tap rulings (Wave 33)

/// The owner's plain-English ruling on a case, one tap on Needs you or at the top of a case page.
/// Each maps, for the case as it is now, to exactly one answer the inbox takes
/// ([`resolve_quick_ruling`]): nothing new is stored and the inbox's layout is unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuickRuling {
    /// "Safe / Routine".
    Routine,
    /// "Needs a look".
    WorthALook,
    /// "Suspicious".
    Suspicious,
}

impl QuickRuling {
    /// Every ruling, in the order the buttons are drawn.
    pub const ALL: [QuickRuling; 3] = [QuickRuling::Routine, QuickRuling::WorthALook, QuickRuling::Suspicious];

    /// The button's words.
    pub const fn label(self) -> &'static str {
        match self {
            QuickRuling::Routine => "Safe / Routine",
            QuickRuling::WorthALook => "Needs a look",
            QuickRuling::Suspicious => "Suspicious",
        }
    }

    /// The form's code (`quick=<code>`).
    pub const fn code(self) -> &'static str {
        match self {
            QuickRuling::Routine => "routine",
            QuickRuling::WorthALook => "worth_a_look",
            QuickRuling::Suspicious => "suspicious",
        }
    }

    /// The ruling for a form's code.
    pub fn parse(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.code() == code)
    }

    /// The note stored with an answer made by this ruling, "right" or "wrong" (a "right" answer
    /// carries no other note: the inbox's own rule, [`crate::answers::QUICK_RULING_NOTES`]). It
    /// tells "Needs a look" from "Suspicious" where both record "It needed me", or both record
    /// "right" (a case kept open without a second line's reading; Astra R1 of Wave 33, P2 #2).
    pub const fn default_note(self) -> &'static str {
        match self {
            QuickRuling::Routine => crate::answers::QUICK_RULING_NOTES[0],
            QuickRuling::WorthALook => crate::answers::QUICK_RULING_NOTES[1],
            QuickRuling::Suspicious => crate::answers::QUICK_RULING_NOTES[2],
        }
    }

    /// The model's misreading this ruling means.
    const fn misread(self) -> Wrong {
        match self {
            QuickRuling::Routine => Wrong::ModelMisreadRoutine,
            QuickRuling::WorthALook => Wrong::ModelMisreadWorthALook,
            QuickRuling::Suspicious => Wrong::ModelMisreadSuspicious,
        }
    }

    /// The ruling a second-line disposition code means, if any (`expected_activity`,
    /// `needs_review`, `suspicious`; the console's own names are taken too).
    pub fn of_disposition(code: &str) -> Option<Self> {
        match code {
            "expected_activity" | "routine" => Some(QuickRuling::Routine),
            "needs_review" | "worth_a_look" => Some(QuickRuling::WorthALook),
            "suspicious" => Some(QuickRuling::Suspicious),
            _ => None,
        }
    }
}

/// How one decision on the case stands to a ruling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stance {
    Agrees,
    Disagrees,
    /// Not a decision ("not asked", "waiting", "not read" ...).
    Neither,
}

fn rules_stance(code: &str, r: QuickRuling) -> Stance {
    match (code.starts_with("would_close:"), code == "stays_open", r) {
        (true, _, QuickRuling::Routine) | (_, true, QuickRuling::WorthALook | QuickRuling::Suspicious) => Stance::Agrees,
        (true, _, _) | (_, true, _) => Stance::Disagrees,
        _ => Stance::Neither,
    }
}

fn front_stance(code: &str, r: QuickRuling) -> Stance {
    match (code == "would_clear", code.starts_with("passed_on:"), r) {
        (true, _, QuickRuling::Routine) | (_, true, QuickRuling::WorthALook | QuickRuling::Suspicious) => Stance::Agrees,
        (true, _, _) | (_, true, _) => Stance::Disagrees,
        _ => Stance::Neither,
    }
}

fn second_stance(code: &str, r: QuickRuling) -> Stance {
    match code.strip_prefix("answered:") {
        // Any other reading, "could not be judged" included, is not this ruling.
        Some(d) if QuickRuling::of_disposition(d) == Some(r) => Stance::Agrees,
        Some(_) => Stance::Disagrees,
        None => Stance::Neither,
    }
}

/// The answer a 1-tap ruling records on this case as it is now, and the note that goes with it
/// ([`QuickRuling::default_note`], with a "right" answer too); `None` when nothing on the case can
/// be answered about. Deterministic: the
/// same subject and ruling always give the same answer, and the answer is always one the POST's
/// own check takes (`Right`, or a `Wrong` in [`Subject::wrong_choices`]).
///
/// - Every decision shown agrees with the ruling (and at least one was made): `Right`.
/// - "Safe / Routine": the model read it otherwise, "The model misread it: it was routine";
///   else "It did not need me" (rules that kept it open, or a model that agreed while the rules
///   did not).
/// - "Needs a look" / "Suspicious": the rules would close it without the owner, "It needed me"
///   first (the answer that always counts against that kind of closing); else the model read it
///   otherwise, "The model misread it" with this reading; else "It needed me".
pub fn resolve_quick_ruling(subject: &Subject, ruling: QuickRuling) -> Option<(Answer, &'static str)> {
    if !subject.answerable() {
        return None;
    }
    let a = &subject.about;
    let stances = [rules_stance(&a.rules, ruling), front_stance(&a.front, ruling), second_stance(&a.second, ruling)];
    let note = ruling.default_note();
    if stances.contains(&Stance::Agrees) && !stances.contains(&Stance::Disagrees) {
        return Some((Answer::Right, note));
    }
    let choices = subject.wrong_choices();
    let allowed = |w: Wrong| choices.contains(&w).then_some((Answer::Wrong(w), note));
    let model_disagrees = stances[1] == Stance::Disagrees || stances[2] == Stance::Disagrees;
    let misread = || model_disagrees.then(|| allowed(ruling.misread())).flatten();
    match ruling {
        QuickRuling::Routine => misread().or_else(|| allowed(Wrong::DidNotNeedMe)),
        _ if stances[0] == Stance::Disagrees => allowed(Wrong::NeededMe).or_else(misread),
        _ => misread().or_else(|| allowed(Wrong::NeededMe)),
    }
}

/// The ruling a stored note names (a 1-tap note, with Line 3's reason after it or not, or Line 3's
/// older note), if any.
fn note_ruling(note: Option<&str>) -> Option<QuickRuling> {
    let note = note?;
    let rest = note
        .strip_prefix("1-tap ruling: ")
        .or_else(|| note.strip_prefix("Line 3 (").and_then(|n| n.split_once("): ")).map(|(_, r)| r))?;
    QuickRuling::ALL.into_iter().find(|r| rest.starts_with(r.label()))
}

/// The standing answer on a case as a ruling's pill: its words, and whether it is Line 3's
/// advice (an advisory actor, `line3:*`; [`crate::answers::is_advisory_actor`]). A "right" answer
/// is named by the 1-tap ruling its note names, else by what was decided; a "wrong" one by its
/// choice (and, for "It needed me", by the ruling its note names).
pub fn ruling_summary(row: &StoredAnswer) -> (&'static str, bool) {
    let line3 = crate::answers::is_advisory_actor(&row.actor);
    let label = match (row.answer.as_str(), row.wrong) {
        ("right", _) => {
            let a = &row.about;
            match note_ruling(row.note.as_deref()).or_else(|| a.second.strip_prefix("answered:").and_then(QuickRuling::of_disposition)) {
                Some(r) => r.label(),
                None if a.rules.starts_with("would_close:") || a.front == "would_clear" => QuickRuling::Routine.label(),
                None if a.rules == "stays_open" || a.front.starts_with("passed_on:") => QuickRuling::WorthALook.label(),
                None => "Confirmed right",
            }
        }
        (_, Some(Wrong::ModelMisreadRoutine | Wrong::DidNotNeedMe)) => QuickRuling::Routine.label(),
        (_, Some(Wrong::ModelMisreadWorthALook)) => QuickRuling::WorthALook.label(),
        (_, Some(Wrong::ModelMisreadSuspicious)) => QuickRuling::Suspicious.label(),
        (_, Some(Wrong::NeededMe)) => match note_ruling(row.note.as_deref()) {
            Some(QuickRuling::Suspicious) => QuickRuling::Suspicious.label(),
            _ => QuickRuling::WorthALook.label(),
        },
        _ => "Flagged wrong",
    };
    (label, line3)
}

/// Line 3's short reason on one of its own rows (Wave 34), for its pill and its prompt: the words
/// after the 1-tap ruling note (`"<quick ruling note> — <why>"`,
/// [`crate::answers::split_quick_note`]); the words of an older Line 3 note
/// (`Line 3 (<model>, <confidence>): <ruling>. <words>`) without its head; else the whole note of
/// one of its "wrong" answers. `None` for a person's row (a person's own note is shown only in
/// the list of answers), a bare 1-tap note, or no note. Untrusted text: shown only fenced.
pub fn ruling_why(row: &StoredAnswer) -> Option<&str> {
    if !crate::answers::is_advisory_actor(&row.actor) {
        return None;
    }
    let note = row.note.as_deref()?.trim();
    if let Some((_, why)) = crate::answers::split_quick_note(note) {
        return why;
    }
    let words = match note.strip_prefix("Line 3 (").and_then(|n| n.split_once("): ")).map(|(_, r)| r) {
        Some(rest) => QuickRuling::ALL
            .into_iter()
            .find_map(|r| rest.strip_prefix(r.label()))
            .map_or(rest, |w| w.strip_prefix('.').unwrap_or(w))
            .trim(),
        None => note,
    };
    (!words.is_empty()).then_some(words)
}

/// What a model may open its words with that only names its verdict: left out of Line 3's reason
/// (with the `:`, `.` or dash after it), since the card names the ruling already ("Needs a look —
/// Needs a look: ..." would say it twice). A verdict word that begins a sentence of its own
/// ("Suspicious login at night") is kept.
const VERDICT_OPENINGS: [&str; 10] = [
    "safe / routine",
    "safe/routine",
    "routine",
    "needs a look",
    "worth a look",
    "needs review",
    "needs_review",
    "suspicious",
    "expected activity",
    "expected_activity",
];

/// `s` after `prefix`, compared without ASCII case; `None` when `s` does not start with it.
fn strip_prefix_ascii_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    s.get(..prefix.len()).filter(|head| head.eq_ignore_ascii_case(prefix)).and_then(|_| s.get(prefix.len()..))
}

/// `words` without a verdict it opens with ([`VERDICT_OPENINGS`]), and without a `Verdict:` before it.
fn without_verdict(words: &str) -> &str {
    let mut rest = words.trim();
    if let Some(after) = strip_prefix_ascii_ci(rest, "verdict").and_then(|r| r.trim_start().strip_prefix(':')) {
        rest = after.trim_start();
    }
    for verdict in VERDICT_OPENINGS {
        let Some(after) = strip_prefix_ascii_ci(rest, verdict).map(str::trim_start) else { continue };
        if after.is_empty() {
            return after;
        }
        if let Some(after) = after.strip_prefix([':', '.', ',', ';', '-', '\u{2013}', '\u{2014}']) {
            return after.trim_start();
        }
    }
    rest
}

/// Line 3's short reason (Wave 34): its confidence, then its own words with credentials
/// scrubbed again after the bridge, on one line without control or hidden characters, and
/// without a verdict they open with ([`without_verdict`]). Its words are cut later, with the
/// note ([`line3_note`]).
pub fn line3_why(confidence: &str, summary: &str) -> String {
    let conf = if crate::validate::is_code(confidence) && confidence.len() <= 16 { confidence } else { "unstated" };
    let words = crate::redact::redact_secrets_only(summary);
    // A line break (any control character) parts words; it is never kept.
    let words: String = words.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let words = crate::validate::clean_text(&words, NOTE_CHARS * 2);
    let words = words.split_whitespace().collect::<Vec<_>>().join(" ");
    let words = without_verdict(&words);
    let head = match conf {
        "unstated" => "Confidence not stated.".to_owned(),
        c => {
            let c = c.replace('_', " ");
            let mut chars = c.chars();
            let first = chars.next().map(|f| f.to_ascii_uppercase()).into_iter();
            format!("{} confidence.", first.chain(chars).collect::<String>())
        }
    };
    if words.is_empty() { format!("{head} No reason given.") } else { format!("{head} {words}") }
}

/// Longest model name in Line 3's actor.
pub const LINE3_MODEL_CHARS: usize = 48;

/// A model's name as Line 3's actor takes it: ASCII `[a-z0-9._-]`, every other character a `-`,
/// at most [`LINE3_MODEL_CHARS`]; `model` when nothing is left.
pub fn line3_model_slug(model: &str) -> String {
    let slug: String = model
        .chars()
        .map(|c| c.to_ascii_lowercase())
        .map(|c| if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-') { c } else { '-' })
        .take(LINE3_MODEL_CHARS)
        .collect();
    let slug = slug.trim_matches('-').to_owned();
    if slug.is_empty() { "model".to_owned() } else { slug }
}

/// Line 3's actor for `model` (`line3:<slug>`): never a person's (a person's answers carry the
/// session's actor, `operator`), and within the inbox's 80 characters.
pub fn line3_actor(model: &str) -> String {
    format!("line3:{}", line3_model_slug(model))
}

/// Line 3's note on any answer it made, "right" or "wrong" (Wave 34): the ruling's 1-tap note,
/// then its short reason ([`line3_why`]): `"<quick ruling note> — <why>"`, at most
/// [`NOTE_CHARS`] characters, cut on a character (with `…`) when longer. The note names the
/// ruling, so "It needed me" still tells "Needs a look" from "Suspicious"; its reason is read back
/// by [`ruling_why`]. Always a note the inbox takes on Line 3's "right"
/// ([`crate::answers::is_valid_right_note`]) and on a "wrong" ([`crate::answers::clean_note`]).
pub fn line3_note(confidence: &str, ruling: QuickRuling, summary: &str) -> String {
    let head = format!("{}{}", ruling.default_note(), crate::answers::QUICK_RULING_WHY_SEP);
    let why = line3_why(confidence, summary);
    let room = NOTE_CHARS.saturating_sub(head.chars().count());
    let why = if why.chars().count() > room {
        let cut: String = why.chars().take(room.saturating_sub(1)).collect();
        format!("{}\u{2026}", cut.trim_end())
    } else {
        why
    };
    format!("{head}{why}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::case_fixtures::DemoCase;

    #[test]
    fn each_made_up_case_has_codes_a_question_and_a_stable_digest() {
        for case in DemoCase::ALL {
            let v = case.view(1_700_000_200.0);
            let s = Subject::of(&v);
            for code in [&s.about.rules, &s.about.front, &s.about.second] {
                assert!(crate::answers::is_about_code(code), "{case:?}: {code}");
            }
            assert!(crate::answers::is_sha256(&s.shown_sha256), "{case:?}");
            // The console's clock is not part of what was shown.
            let later = crate::views::case_live::CaseView { now: 1_800_000_000.0, ..v.clone() };
            assert_eq!(Subject::of(&later).shown_sha256, s.shown_sha256, "{case:?}");
            if s.answerable() {
                assert!(s.records_right().starts_with("Records that the "), "{case:?}: {}", s.records_right());
            }
        }
        let bare = Subject::of(&DemoCase::BareManager.view(1.0));
        assert_eq!((bare.about.rules.as_str(), bare.about.front.as_str(), bare.about.second.as_str()), ("not_supplied", "not_supplied", "not_supplied"));
        assert!(!bare.answerable());
    }

    /// The bytes of `shown_sha256` are pinned: an answer inbox may hold answers made against them,
    /// so neither the subject's keys, their canonical order nor any value may move. One subject
    /// without the stored event's digest and one with it.
    #[test]
    fn the_shown_digest_is_pinned_with_and_without_the_stored_event_s_digest() {
        let v = DemoCase::RoutineSudo.view(1.0);
        assert_eq!(v.case.shadow_event_sha256, None);
        assert_eq!(Subject::of(&v).shown_sha256, "1a74fb61238bb6503f5705c864eefa74ce1b7f03bcf955fc5bf9f60ce1f37129");
        let mut with = v;
        with.case.shadow_event_sha256 = Some("ab".repeat(32));
        assert_eq!(Subject::of(&with).shown_sha256, "cfe7d3ac0452587eb80b185f6152f23f831afe5e4d8a08fe22c7dc5c3f42c307");
    }

    #[test]
    fn a_change_in_what_was_shown_changes_the_digest() {
        let v = DemoCase::RoutineSudo.view(1.0);
        let before = Subject::of(&v).shown_sha256;
        let mut changed = v.clone();
        changed.case.state = "needs_review".into();
        assert_ne!(Subject::of(&changed).shown_sha256, before);
        let mut changed = v.clone();
        if let LiveReading::Available(Some(sent)) = &mut changed.evidence {
            sent.document["machine"] = json!("another");
        }
        assert_ne!(Subject::of(&changed).shown_sha256, before);
        let mut changed = v;
        changed.rules = LiveReading::Busy;
        assert_ne!(Subject::of(&changed).shown_sha256, before);
    }

    /// A subject with these three codes, as [`Subject::of`] would read them.
    fn subject(rules: &str, front: &str, second: &str, action: bool) -> Subject {
        Subject {
            case_id: format!("evt-{}", "a".repeat(64)),
            model_answered: second.starts_with("answered:") || front == "would_clear" || front.starts_with("passed_on:"),
            action_on_table: action,
            about: About { rules: rules.into(), front: front.into(), second: second.into() },
            shown_sha256: "b".repeat(64),
        }
    }

    fn resolved(s: &Subject) -> [Option<Answer>; 3] {
        QuickRuling::ALL.map(|r| resolve_quick_ruling(s, r).map(|(a, _)| a))
    }

    /// Wave 33: an open high or critical case, as Needs you lists most of them (the rules keep it
    /// open, no model answered): every ruling records something the POST takes.
    #[test]
    fn every_quick_ruling_works_on_an_open_high_or_critical_case() {
        for (front, second) in [("not_asked", "waiting"), ("not_supplied", "not_supplied"), ("not_asked:review_off", "not_asked:flow_alert")] {
            let s = subject("stays_open", front, second, false);
            assert!(s.answerable());
            assert!(s.wrong_choices().contains(&Wrong::DidNotNeedMe), "{front} {second}");
            assert_eq!(resolved(&s), [Some(Answer::Wrong(Wrong::DidNotNeedMe)), Some(Answer::Right), Some(Answer::Right)], "{front} {second}");
        }
    }

    #[test]
    fn quick_rulings_map_deterministically_by_what_was_decided() {
        use Answer::{Right, Wrong as W};
        // Closed as routine by every line.
        let closed = subject("would_close:site_binding", "would_clear", "answered:expected_activity", false);
        assert_eq!(resolved(&closed), [Some(Right), Some(W(Wrong::NeededMe)), Some(W(Wrong::NeededMe))]);
        assert_eq!(resolve_quick_ruling(&closed, QuickRuling::Suspicious).unwrap().1, "1-tap ruling: Suspicious");
        // Kept open, the model said routine: the rules were right to ask only if it needed a look.
        let model_routine = subject("stays_open", "not_asked", "answered:expected_activity", false);
        assert_eq!(resolved(&model_routine), [Some(W(Wrong::DidNotNeedMe)), Some(W(Wrong::ModelMisreadWorthALook)), Some(W(Wrong::ModelMisreadSuspicious))]);
        // Kept open, the model said suspicious.
        let model_bad = subject("stays_open", "passed_on:x", "answered:suspicious", true);
        assert_eq!(resolved(&model_bad), [Some(W(Wrong::ModelMisreadRoutine)), Some(W(Wrong::ModelMisreadWorthALook)), Some(Right)]);
        // Kept open, the model said it needs a look; or could not judge.
        let model_look = subject("stays_open", "not_asked", "answered:needs_review", false);
        assert_eq!(resolved(&model_look), [Some(W(Wrong::ModelMisreadRoutine)), Some(Right), Some(W(Wrong::ModelMisreadSuspicious))]);
        let unsure = subject("not_supplied", "not_asked", "answered:insufficient_evidence", false);
        assert_eq!(resolved(&unsure), [Some(W(Wrong::ModelMisreadRoutine)), Some(W(Wrong::ModelMisreadWorthALook)), Some(W(Wrong::ModelMisreadSuspicious))]);
        // Only the front line answered, and cleared it.
        let front_only = subject("not_supplied", "would_clear", "waiting", false);
        assert_eq!(resolved(&front_only), [Some(Right), Some(W(Wrong::ModelMisreadWorthALook)), Some(W(Wrong::ModelMisreadSuspicious))]);
        // Nothing decided: nothing to rule on.
        let bare = subject("not_supplied", "not_supplied", "not_supplied", false);
        assert_eq!(resolved(&bare), [None, None, None]);
        // The same subject, the same answer, every time.
        assert_eq!(resolved(&model_bad), resolved(&model_bad.clone()));
    }

    /// Every made-up case and every ruling: the answer is one the POST's own check takes, it is
    /// recorded, and the pill read back from the stored row names exactly the ruling: "Safe /
    /// Routine", "Needs a look" or "Suspicious", a "right" on a case kept open without a model's
    /// reading included (Astra R1 of Wave 33, P2 #2: it read "Needs a look" for "Suspicious").
    #[test]
    fn every_resolved_ruling_is_accepted_and_reads_back_as_its_pill() {
        use crate::answers::{AnswerInbox, NewAnswer, for_case};
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let mut n = 0u32;
        for case in DemoCase::ALL {
            let s = Subject::of(&case.view(1.0));
            for r in QuickRuling::ALL {
                let Some((answer, note)) = resolve_quick_ruling(&s, r) else {
                    assert!(!s.answerable(), "{case:?} {r:?}");
                    continue;
                };
                assert!(answer.wrong().is_none_or(|w| s.wrong_choices().contains(&w)), "{case:?} {r:?}: {answer:?}");
                assert_eq!(crate::answers::clean_note(note), Ok(Some(note.to_owned())));
                assert_eq!(note, r.default_note());
                // Recorded as the POST records it (the note with "right" too), and read back.
                n += 1;
                let path = d.path().join(format!("answers-{n}.sqlite"));
                let new = NewAnswer {
                    case_id: s.case_id.clone(), about: s.about.clone(), answer, note: Some(note.to_owned()),
                    shown_sha256: s.shown_sha256.clone(), request_id: format!("00000000-0000-4000-8000-{n:012}"),
                };
                AnswerInbox::open(&path).unwrap().record(&new, "operator", 1.0).unwrap();
                let row = for_case(&path, &s.case_id).unwrap().into_iter().next().unwrap();
                let (label, line3) = ruling_summary(&row);
                assert!(!line3);
                assert_eq!(label, r.label(), "{case:?} {r:?}: {answer:?}");
            }
        }
        // Every answerable shape of case, kept open without a second line's reading among them:
        // each ruling reads back as itself.
        let shapes = [
            ("stays_open", "not_asked", "waiting"),
            ("stays_open", "not_supplied", "not_supplied"),
            ("stays_open", "not_asked:review_off", "not_asked:flow_alert"),
            ("would_close:site_binding", "would_clear", "answered:expected_activity"),
            ("stays_open", "not_asked", "answered:expected_activity"),
            ("stays_open", "passed_on:x", "answered:suspicious"),
            ("stays_open", "not_asked", "answered:needs_review"),
            ("not_supplied", "not_asked", "answered:insufficient_evidence"),
            ("not_supplied", "would_clear", "waiting"),
        ];
        for (rules, front, second) in shapes {
            for action in [false, true] {
                let s = subject(rules, front, second, action);
                for r in QuickRuling::ALL {
                    let (answer, note) = resolve_quick_ruling(&s, r).unwrap();
                    let row = StoredAnswer {
                        seq: 1, at: 1, answer: answer.code().into(), wrong: answer.wrong(),
                        note: Some(note.to_owned()), actor: "operator".into(), about: s.about.clone(),
                    };
                    assert_eq!(ruling_summary(&row).0, r.label(), "{rules} {front} {second} {r:?}: {answer:?}");
                }
            }
        }
        for case in DemoCase::ALL {
            let s = Subject::of(&case.view(1.0));
            let form = Subject::from_form(&s.case_id, s.about.clone(), &s.shown_sha256);
            assert_eq!(resolved(&form), resolved(&s), "{case:?}: the form resolves as the page did");
        }
        assert_eq!(QuickRuling::parse("worth_a_look"), Some(QuickRuling::WorthALook));
        assert_eq!(QuickRuling::parse("Routine"), None);
    }

    #[test]
    fn the_pill_names_line3_and_flags_other_wrongs() {
        let about = About { rules: "stays_open".into(), front: "not_asked".into(), second: "waiting".into() };
        let row = |answer: &str, wrong: Option<Wrong>, note: Option<&str>, actor: &str| StoredAnswer {
            seq: 1, at: 1, answer: answer.into(), wrong, note: note.map(str::to_owned), actor: actor.into(), about: about.clone(),
        };
        assert_eq!(ruling_summary(&row("right", None, None, "line3:qwen-big")), ("Needs a look", true));
        assert_eq!(ruling_summary(&row("wrong", Some(Wrong::NeededMe), Some("Line 3 (qwen-big, high): Suspicious. made-up"), "line3:qwen-big")), ("Suspicious", true));
        assert_eq!(ruling_summary(&row("wrong", Some(Wrong::DidNotNeedMe), None, "operator")), ("Safe / Routine", false));
        assert_eq!(ruling_summary(&row("wrong", Some(Wrong::ActionWrong), None, "operator")), ("Flagged wrong", false));
        assert_eq!(ruling_summary(&row("wrong", Some(Wrong::ModelMisreadCannotTell), None, "operator")).0, "Flagged wrong");
        let mut bare = row("right", None, None, "operator");
        bare.about.rules = "not_supplied".into();
        bare.about.second = "answered:insufficient_evidence".into();
        assert_eq!(ruling_summary(&bare).0, "Confirmed right");
    }

    #[test]
    fn line3_actor_and_note_are_bounded_redacted_and_never_a_person_s() {
        assert_eq!(line3_actor("Qwen3:235B / A22B"), "line3:qwen3-235b---a22b");
        assert_eq!(line3_actor("<script>"), "line3:script");
        assert_eq!(line3_actor("///"), "line3:model");
        let long = line3_actor(&"x".repeat(500));
        assert_eq!(long.len(), "line3:".len() + LINE3_MODEL_CHARS);
        assert_ne!(line3_actor("operator"), crate::operator::TICKET_ACTOR);
        let note = line3_note("high", QuickRuling::Suspicious, "Login from password=hunter2 \u{7}then more words, ".repeat(10).as_str());
        assert!(note.starts_with("1-tap ruling: Suspicious \u{2014} High confidence. Login from "), "{note}");
        assert!(!note.contains("hunter2") && note.chars().count() <= NOTE_CHARS && !note.chars().any(char::is_control), "{note}");
        assert!(note.ends_with('\u{2026}') && note.chars().count() == NOTE_CHARS, "cut on a character: {note}");
        assert_eq!(crate::answers::clean_note(&note), Ok(Some(note.clone())));
        assert!(crate::answers::is_valid_right_note("line3:big-model", &note) && !crate::answers::is_valid_right_note("operator", &note));
        assert_eq!(line3_note("Very Sure!", QuickRuling::Routine, "  "), "1-tap ruling: Safe / Routine \u{2014} Confidence not stated. No reason given.");
        assert_eq!(note_ruling(Some(&note)), Some(QuickRuling::Suspicious));
    }

    /// Wave 34: Line 3's reason, on "right" and on "wrong", without a verdict it opens with, read
    /// back for its pill and its prompt; a person's row has none.
    #[test]
    fn line3_s_reason_is_kept_on_both_answers_and_read_back_without_its_verdict() {
        assert_eq!(line3_why("medium", "Needs a look: a new login\nfrom a new place."), "Medium confidence. a new login from a new place.");
        assert_eq!(line3_why("high", "SUSPICIOUS. Beaconing every minute."), "High confidence. Beaconing every minute.");
        assert_eq!(line3_why("very_high", "Verdict: Safe / Routine \u{2014} a planned job."), "Very high confidence. a planned job.");
        assert_eq!(line3_why("low", "Suspicious login at night."), "Low confidence. Suspicious login at night.");
        assert_eq!(line3_why("high", "Routine"), "High confidence. No reason given.");
        let about = About { rules: "stays_open".into(), front: "not_asked".into(), second: "waiting".into() };
        let row = |answer: &str, wrong: Option<Wrong>, note: &str, actor: &str| StoredAnswer {
            seq: 1, at: 1, answer: answer.into(), wrong, note: Some(note.to_owned()), actor: actor.into(), about: about.clone(),
        };
        let right = line3_note("high", QuickRuling::Suspicious, "Suspicious: beaconing.");
        let wrong = line3_note("high", QuickRuling::Suspicious, "Beaconing.");
        for (r, label) in [(row("right", None, &right, "line3:fxbot"), "Suspicious"), (row("wrong", Some(Wrong::NeededMe), &wrong, "line3:fxbot"), "Suspicious")] {
            assert_eq!(ruling_summary(&r), (label, true));
        }
        assert_eq!(ruling_why(&row("right", None, &right, "line3:fxbot")), Some("High confidence. beaconing."));
        assert_eq!(ruling_why(&row("wrong", Some(Wrong::NeededMe), &wrong, "line3:fxbot")), Some("High confidence. Beaconing."));
        // Each label is recovered whole, its reason after it or not.
        for r in QuickRuling::ALL {
            let n = line3_note("high", r, "x");
            assert_eq!(ruling_summary(&row("right", None, &n, "line3:fxbot")).0, r.label());
            assert_eq!(ruling_summary(&row("right", None, r.default_note(), "line3:fxbot")).0, r.label());
        }
        // Older notes, and what has no reason.
        assert_eq!(ruling_why(&row("wrong", Some(Wrong::NeededMe), "Line 3 (qwen-big, high): Suspicious. made-up", "line3:qwen-big")), Some("made-up"));
        assert_eq!(ruling_why(&row("wrong", Some(Wrong::NeededMe), "Line 3 (m, high): Suspicious.", "line3:m")), None);
        assert_eq!(ruling_why(&row("right", None, "1-tap ruling: Suspicious", "line3:fxbot")), None);
        assert_eq!(ruling_why(&row("wrong", Some(Wrong::NeededMe), "my own words", "operator")), None);
        assert_eq!(ruling_why(&row("right", None, &right, "operator")), None);
    }
}
