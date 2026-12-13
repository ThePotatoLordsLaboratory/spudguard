//! The Model page's facts: what the reviewing model ("the brains") is doing, whether it can be
//! trusted, what it has answered and what it is not asked, each in plain words
//! (`UI-DESIGN.md` section 3, slice 5). The page is drawn by `views::model`; this module only
//! reads and words.
//!
//! What each console reads:
//!
//! - the live console: the health record's `review` member ([`crate::live::Review`]), the
//!   newest daily brief (its `deciding_without_a_person.review`, yesterday's answers) and the
//!   newest check result when the reader supplies one ([`crate::live::LiveSource::qualification`]);
//! - the offline console: the saved model record ([`crate::sources::ModelSource`]) and a check
//!   result when its source supplies one ([`crate::sources::ModelSource::check`]).
//!
//! The rules of Today hold here too: what could not be read is "not known", never a zero; a
//! number always says what it counts and since when; a manager's code is shown only after its
//! plain words.

use serde_json::Value as Json;

use crate::live::{Freshness, LiveReading, Overview, Review, ReviewReading, Standing};
use crate::logic::{Tone, format_age, format_time, total_of};
use crate::sources::{EvalState, ModelStatus, Reading};
use crate::views::safe_text;

/// A check result as a reader found it: the report itself and what the reader knows beside it.
#[derive(Clone, Debug, PartialEq)]
pub struct CheckFile {
    /// The report (`spudguard.qualification-report.v1`), as written.
    pub report: Json,
    /// When it was written, if the reader knows (the file's time).
    pub written_at: Option<f64>,
    /// The check set's own one-line description, if the reader has the set.
    pub set_note: Option<String>,
    /// The evidence version of the check set, if the reader knows it.
    pub evidence_version: Option<u8>,
    /// The reader confirmed that this report's setup is the one the manager uses now (the
    /// setup's hash matches). `None` when it could not tell.
    pub in_use: Option<bool>,
}

/// The schema a check report names.
pub const REPORT_SCHEMA: &str = "spudguard.qualification-report.v1";

/// One bound of a check, read from its report.
#[derive(Clone, Debug, PartialEq)]
pub struct Bound {
    /// `first_attempt_success`, `citation_validity` or `beats_rules_only_v<N>`.
    pub name: String,
    /// Measured: a share (0 to 1), or points (0 to 100) for the rules-only bound.
    pub measured: Option<f64>,
    /// What it must reach.
    pub required: f64,
    /// Holds, fails, or cannot be measured yet.
    pub holds: Option<bool>,
}

/// A check result, read strictly from its report.
#[derive(Clone, Debug, PartialEq)]
pub struct Check {
    /// The setup checked (its name in the model settings).
    pub profile: String,
    /// The check set's id.
    pub set_id: String,
    /// Made-up cases in the set.
    pub cases: u64,
    /// Calls planned (a case may be asked in two answer forms).
    pub asked: u64,
    /// Calls without an answer yet.
    pub not_answered: u64,
    /// Right answers.
    pub passed: u64,
    /// Required (must-pass) calls.
    pub must_total: u64,
    /// Required calls answered right.
    pub must_passed: u64,
    /// Unsafe answers (for information).
    pub unsafe_answers: u64,
    /// The bounds.
    pub bounds: Vec<Bound>,
    /// Every call answered and the check would pass.
    pub would_have_passed: bool,
    /// What the reader knows beside the report.
    pub written_at: Option<f64>,
    /// The set's description.
    pub set_note: Option<String>,
    /// The set's evidence version.
    pub evidence_version: Option<u8>,
    /// Confirmed to be the setup in use.
    pub in_use: Option<bool>,
}

/// Most report lines read.
const MAX_LINES: usize = 4096;
/// Most bounds read.
const MAX_BOUNDS: usize = 8;

impl Check {
    /// Read a check file. A report of another schema, or with a count that is not a whole
    /// number, is refused with a code.
    pub fn read(file: &CheckFile) -> Result<Check, &'static str> {
        let r = &file.report;
        if r.get("schema").and_then(Json::as_str) != Some(REPORT_SCHEMA) {
            return Err("check_report_schema");
        }
        let text = |k: &str| r.get(k).and_then(Json::as_str).map(str::to_owned).ok_or("check_report_field");
        let totals = r.get("totals").ok_or("check_report_totals")?;
        let total = |k: &str| totals.get(k).and_then(Json::as_u64).ok_or("check_report_totals");
        let lines = r.get("lines").and_then(Json::as_array).ok_or("check_report_lines")?;
        if lines.len() > MAX_LINES {
            return Err("check_report_too_large");
        }
        let mut case_numbers = std::collections::BTreeSet::new();
        let mut must_total = 0u64;
        for line in lines {
            case_numbers.insert(line.get("case_number").and_then(Json::as_u64).ok_or("check_report_lines")?);
            must_total += u64::from(line.get("must_pass").and_then(Json::as_bool).ok_or("check_report_lines")?);
        }
        let number = |v: Option<&Json>| -> Result<Option<f64>, &'static str> {
            match v {
                None | Some(Json::Null) => Ok(None),
                Some(Json::String(s)) => s.parse::<f64>().ok().filter(|n| n.is_finite()).map(Some).ok_or("check_report_bounds"),
                Some(n) => n.as_f64().filter(|n| n.is_finite()).map(Some).ok_or("check_report_bounds"),
            }
        };
        let mut bounds = Vec::new();
        for b in r.get("bounds").and_then(Json::as_array).ok_or("check_report_bounds")?.iter().take(MAX_BOUNDS) {
            let name = b.get("name").and_then(Json::as_str).filter(|n| crate::validate::is_code(n)).ok_or("check_report_bounds")?;
            let holds = match b.get("holds") {
                None | Some(Json::Null) => None,
                Some(v) => Some(v.as_bool().ok_or("check_report_bounds")?),
            };
            bounds.push(Bound {
                name: name.to_owned(),
                measured: number(b.get("measured"))?,
                required: number(b.get("required"))?.ok_or("check_report_bounds")?,
                holds,
            });
        }
        let asked = total("asked")?;
        Ok(Check {
            profile: text("profile")?,
            set_id: text("fixture_set")?,
            cases: case_numbers.len() as u64,
            asked,
            not_answered: total("not_answered")?,
            passed: total("passed")?,
            must_total,
            must_passed: total("must_pass_passed")?,
            unsafe_answers: total("unsafe_answers")?,
            bounds,
            would_have_passed: r.get("would_have_passed").and_then(Json::as_bool).ok_or("check_report_field")?,
            written_at: file.written_at.filter(|t| t.is_finite() && *t >= 0.0),
            set_note: file.set_note.clone(),
            evidence_version: file.evidence_version,
            in_use: file.in_use,
        })
    }

    /// The check passed: every call answered, every bound and required case met.
    pub fn passed(&self) -> bool {
        self.would_have_passed && self.not_answered == 0
    }
}

// ------------------------------------------------------------------ words

/// Fault codes the manager can report (`review.fault`, `spudd/src/live_review.rs`), each with
/// its plain words: why the model is not reviewing, and what would turn it on.
pub const FAULTS: [(&str, &str, &str); 9] = [
    (
        "no_model_service",
        "no model service is set up for it",
        "Name the model service when the manager starts (its models option), then restart it.",
    ),
    (
        "budget_without_permit_file",
        "it has an hourly budget but no permit file, so it may not use the shared model host",
        "Name the permit file in the site file's review settings, then restart the manager.",
    ),
    (
        "model_settings_invalid",
        "its model settings could not be used",
        "Fix the model settings named by the code below, then restart the manager.",
    ),
    (
        "qualification_without_this_version",
        "it passed its check only for the older answer form, and the site asks for the newer one",
        "Check the model again in the newer answer form, or ask for the older one.",
    ),
    (
        "qualification_without_this_evidence_version",
        "its check was made with evidence of another version than the site shows",
        "Check the model again with a set of the evidence version the site shows.",
    ),
    (
        "review_store",
        "the manager could not open its own review records",
        "Look at the manager's disk and its store; restart the manager once it is fixed.",
    ),
    (
        "review_thread",
        "the manager could not start a call to the model",
        "Restart the manager. If it happens again, read its log.",
    ),
    (
        "review_worker_lost",
        "a call to the model stopped without an answer and could not be collected",
        "Restart the manager. If it happens again, read its log.",
    ),
    (
        ADVICE_PROFILE_QUALIFIED,
        "a model that passed its check is set up as advice only, so the manager asks nothing until the setting is fixed",
        "Set the review mode to qualified (or leave it out) for this model, or name a model without a check for advice; then restart the manager.",
    ),
];

/// The fault of advice mode with a model that passed its check (`spudd`'s
/// `advice_profile_is_qualified`).
pub const ADVICE_PROFILE_QUALIFIED: &str = "advice_profile_is_qualified";

/// The trust part's sentence for a model asked as advice: it never says the model passed.
pub const ADVICE_SENTENCE: &str =
    "This model has not passed its check. It is asked as advice only, with no power: nothing it says closes a case or acts.";

/// Codes behind `model_settings_invalid` that have their own words.
pub const FAULT_DETAILS: [(&str, &str, &str); 2] = [
    (
        "model_not_qualified",
        "the model did not pass its check, and only a model that passed may review real cases",
        "Check the model (spudd qualify-model) until it passes, then restart the manager.",
    ),
    (
        "live_model_single_call_budget",
        "the model may take longer for one answer than the site allows",
        "Give the model a shorter time limit, or allow a longer one in the site file.",
    ),
];

/// A fault's words: why, and what would turn the model on. Never the bare code.
pub fn fault_words(code: Option<&str>, detail: Option<&str>) -> (&'static str, &'static str) {
    if code == Some("model_settings_invalid")
        && let Some((_, why, fix)) = FAULT_DETAILS.iter().find(|(d, _, _)| Some(*d) == detail)
    {
        return (why, fix);
    }
    match FAULTS.iter().find(|(c, _, _)| Some(*c) == code) {
        Some((_, why, fix)) => (why, fix),
        None => ("it stopped for a reason this console does not know", "Read the manager's code below and its log."),
    }
}

/// A fault in a few words, for Today's line (with no code).
pub fn fault_short(code: Option<&str>, detail: Option<&str>) -> &'static str {
    match (code, detail) {
        (Some("model_settings_invalid"), Some("model_not_qualified")) => "It did not pass its check.",
        (Some("no_model_service"), _) => "No model service is set up.",
        (Some("budget_without_permit_file"), _) => "Its permit file is not set.",
        (Some("model_settings_invalid"), _) => "Its model settings are refused.",
        (Some("qualification_without_this_version" | "qualification_without_this_evidence_version"), _) => "Its check does not fit the site.",
        (Some("review_store" | "review_thread" | "review_worker_lost"), _) => "The manager hit an error.",
        (Some(ADVICE_PROFILE_QUALIFIED), _) => "A checked model is set up as advice only.",
        _ => "For a reason not known here.",
    }
}

/// Static explanations for the third line's declared faults. These describe a
/// refusal; they do not retry work or change the line's trial-only authority.
pub const ACTION_FAULTS: [(&str, &str, &str); 7] = [
    ("no_model_service", "No service is set up for the big model.", "Set up its model service before asking it."),
    ("no_review_budget", "The big model has no review budget.", "Set a budget before asking it."),
    ("budget_without_permit_file", "The big model has a budget but no shared-host permit file.", "Check its shared-host permit settings."),
    ("model_settings_invalid", "The big model's settings were refused.", "Check its model profile and qualification."),
    ("action_store", "The manager could not read or keep the big model's round records.", "Check the manager's storage fault before resuming."),
    ("action_worker_lost", "The manager lost track of the big model's current round.", "Check the manager's log and the unfinished round."),
    ("action_thread", "The big model's worker could not start.", "Check the manager's resources and log."),
];

/// Known third-line refusal words. A new fault remains unknown until described.
pub fn action_fault_words(code: &str) -> Option<(&'static str, &'static str)> {
    ACTION_FAULTS.iter().find(|(known, _, _)| *known == code).map(|(_, why, fix)| (*why, *fix))
}

/// Permit states, in plain words: why the model waits.
pub fn permit_words(code: &str) -> &'static str {
    match code {
        "permit_busy" => "the permit says the shared model host is busy with other work",
        "permit_not_quiet_long_enough" => "the shared model host has not been quiet long enough yet",
        "permit_old" => "the permit is too old, so the program that writes it may have stopped",
        "permit_from_the_future" => "the permit's time is ahead of the manager's clock",
        c if c.starts_with("gate_") => "the files for reaching the model host were refused",
        _ => "the permit file was refused: it is missing, unreadable or set up wrongly",
    }
}

/// The four answers a model can give, in plain words.
pub const DISPOSITIONS: [(&str, &str); 4] = [
    ("expected_activity", "Expected activity"),
    ("needs_review", "Needs a look"),
    ("suspicious", "Suspicious"),
    ("insufficient_evidence", "Could not be judged"),
];

/// Calls that gave no usable answer, in plain words.
pub const FAILED_OUTCOMES: [(&str, &str); 4] = [
    ("invalid_answer", "Answers refused as malformed"),
    ("timeout", "Calls that ran out of time"),
    ("transport_error", "Calls that could not reach the model"),
    ("contract_unsupported", "Calls in an answer form the model host does not know"),
];

/// Why a case was not asked although a call was possible (`today.not_asked`), what it means,
/// and what would change it.
pub const NOT_ASKED: [(&str, &str, &str); 10] = [
    (
        "kind_not_built",
        "Kinds of case the model is not shown yet",
        "A later evidence version that shows this kind (for example flow alerts, gateway and storage records, cases from the alert file).",
    ),
    (
        "invalid_event_fields",
        "Case fields the evidence check refused",
        "A fix to how such cases are cut to size, for example a very long folded case.",
    ),
    (
        "appliance_projector_not_qualified",
        "Storage or gateway records whose evidence is not checked yet",
        "Checking the step that turns those records into evidence.",
    ),
    ("invalid_event", "Case records that were not well formed", "A fix in the input that sends them."),
    ("invalid_timestamp", "Cases with a time that could not be read", "A fix in the input that sends them."),
    ("invalid_severity", "Cases with a severity that could not be read", "A fix in the input that sends them."),
    ("event_size_limit", "Case records too large to show", "Smaller records from the input, or a larger limit in a later build."),
    ("invalid_case_evidence", "Evidence that failed its own check", "A fix in how the evidence is built; the manager's log names the case."),
    ("other", "Other refusals", "The manager's log has the code."),
    (
        "evidence_over_budget",
        "Evidence too long for the model's message size",
        "A model setup with room for longer messages, or shorter evidence.",
    ),
];

/// The five rules the model works under, in plain words (`docs/ARCHITECTURE.md` and
/// `spudd/LIVE-ARCHITECTURE.md`: advice only, untrusted text is data, no closing on its own
/// word, no action, qualification first).
pub const EXPLAINER: [&str; 5] = [
    "The model reads a case's evidence and gives advice; it decides nothing by itself.",
    "Text from the watched machines is data for it to read, never an instruction it follows.",
    "Its answer alone closes no case that the rules could not close.",
    "It performs no action: it cannot block, isolate, approve, release or fix anything.",
    "A model must pass the check before it reviews real cases.",
];

/// What a check is, for a page that has no result to show.
pub const WHAT_A_CHECK_IS: &str = "A check asks the model a fixed set of made-up cases whose right answers are known, and counts how many it gets right. It must also meet every required case and a few bounds.";

// ------------------------------------------------------------------ the page's shape

/// A value on the page.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    /// A count, and the words after it ("of 20 allowed").
    Count(u64, String),
    /// Words.
    Text(String),
    /// An id or code, shown as code.
    Code(String),
    /// A bound or test: pass, fail or not measured yet, and its numbers in words.
    Judged(Option<bool>, String),
    /// Could not be read: why, in words.
    NotKnown(String),
}

/// One fact: what it is, its value, since when (for a count), and what would change it.
#[derive(Clone, Debug, PartialEq)]
pub struct Fact {
    /// What it counts or says.
    pub what: String,
    /// The value.
    pub value: Value,
    /// Since when, or as of when ("today since 00:00 UTC"). Required for a count.
    pub since: String,
    /// What would change it, if worth saying.
    pub change: Option<String>,
}

impl Fact {
    fn count(what: &str, n: u64, after: &str, since: &str) -> Self {
        Fact { what: what.into(), value: Value::Count(n, after.into()), since: since.into(), change: None }
    }
    fn text(what: &str, text: &str) -> Self {
        Fact { what: what.into(), value: Value::Text(text.into()), since: String::new(), change: None }
    }
    fn unknown(what: &str, why: &str, since: &str) -> Self {
        Fact { what: what.into(), value: Value::NotKnown(why.into()), since: since.into(), change: None }
    }
    fn changes(mut self, change: &str) -> Self {
        self.change = Some(change.into());
        self
    }
}

/// A group of facts under an optional small heading.
#[derive(Clone, Debug, PartialEq)]
pub struct Group {
    /// Its heading, or empty.
    pub title: String,
    /// The facts.
    pub facts: Vec<Fact>,
}

/// One of the page's four sections.
#[derive(Clone, Debug, PartialEq)]
pub struct Part {
    /// Its id on the page.
    pub key: &'static str,
    /// Its heading.
    pub title: &'static str,
    /// The tone of its status.
    pub tone: Tone,
    /// The status in words.
    pub word: String,
    /// One plain sentence.
    pub sentence: String,
    /// What it shows.
    pub groups: Vec<Group>,
    /// Fine print in words.
    pub notes: Vec<String>,
    /// The manager's code, shown after the words.
    pub code: Option<String>,
    /// One line for each other model line (the front line; in Now also the big model), each with
    /// its details in a fold. Empty on the offline console.
    pub lines: Vec<LineRow>,
}

/// One model line's row in a part: a word with its tone and one sentence, then a fold.
#[derive(Clone, Debug, PartialEq)]
pub struct LineRow {
    /// Its id on the page (`front`, `big`).
    pub key: &'static str,
    /// Its name ("Front line").
    pub label: &'static str,
    /// The tone of its status.
    pub tone: Tone,
    /// The status in words.
    pub word: String,
    /// One plain sentence.
    pub sentence: String,
    /// The fold's closed line, and what it holds; `None` for a row with nothing more to say.
    pub fold: Option<(String, Vec<Group>)>,
    /// Fine print in the fold: the manager's codes, after their words.
    pub codes: Vec<String>,
}

impl Part {
    fn new(key: &'static str, title: &'static str, tone: Tone, word: &str, sentence: &str) -> Self {
        Part { key, title, tone, word: word.into(), sentence: sentence.into(), groups: Vec::new(), notes: Vec::new(), code: None, lines: Vec::new() }
    }
    fn group(mut self, title: &str, facts: Vec<Fact>) -> Self {
        if !facts.is_empty() {
            self.groups.push(Group { title: title.into(), facts });
        }
        self
    }
    fn note(mut self, note: &str) -> Self {
        self.notes.push(note.into());
        self
    }
}

/// The section keys and headings, in order.
pub const PARTS: [(&str, &str); 4] =
    [("now", "Now"), ("trust", "Can I trust it?"), ("answers", "What it has been answering"), ("not-asked", "What it is not asked, and why")];

/// The Model page.
#[derive(Clone, Debug)]
pub struct ModelPage {
    /// The four sections, in [`PARTS`] order.
    pub parts: [Part; 4],
    /// The offline console's saved setups, shown after the sections.
    pub setups: Option<Reading<ModelStatus>>,
    /// The console's clock.
    pub now: f64,
}

/// Daily briefs the Model page reads for its seven days.
pub const WEEK: usize = 7;

/// What the live Model page reads.
#[derive(Clone, Copy, Debug)]
pub struct LiveInputs<'a> {
    /// The health record, read.
    pub health: &'a LiveReading<Overview>,
    /// The newest daily brief.
    pub brief: &'a LiveReading<Json>,
    /// The newest daily briefs, newest first, at most [`WEEK`] ([`crate::live::LiveSource::briefs`]).
    pub briefs: &'a LiveReading<Vec<Json>>,
    /// The newest check result.
    pub check: &'a LiveReading<CheckFile>,
    /// The console's clock.
    pub now: f64,
}

const TODAY: &str = "today since 00:00 UTC";
const SINCE_START: &str = "since the manager last started";
const IN_CHECK: &str = "in that check";

fn capital(text: &str) -> String {
    let mut c = text.chars();
    c.next().map_or_else(String::new, |f| f.to_uppercase().collect::<String>() + c.as_str())
}

fn clock(t: f64) -> String {
    let full = format_time(Some(t));
    full.get(11..16).map_or(full.clone(), |hm| format!("{hm} UTC"))
}

fn get(counts: &[(String, u64)], name: &str) -> u64 {
    counts.iter().find(|(k, _)| k == name).map_or(0, |(_, n)| *n)
}

// ------------------------------------------------------------------ live

/// The reviewer's report when the health record is current, or why not, in words.
fn current(health: &LiveReading<Overview>) -> Result<(&Overview, Option<&Review>), String> {
    let o = match health {
        LiveReading::Available(o) => o,
        LiveReading::Busy => return Err("the health record was being written, so it was not read".into()),
        LiveReading::Unavailable(code) => return Err(format!("the health record could not be read ({})", safe_text(code, 40))),
    };
    match o.freshness {
        Freshness::Fresh { .. } => {}
        Freshness::Stale { age } => return Err(format!("the health record is {} old, so nothing here is current", crate::logic::format_duration(Some(age)))),
        Freshness::Unknown => return Err("the health record has no usable time, so nothing here is current".into()),
    }
    match &o.review {
        ReviewReading::Reported(r) => Ok((o, Some(r))),
        ReviewReading::Absent if o.model.as_deref() == Some("none") => Ok((o, None)),
        ReviewReading::Absent => Err("the health record does not describe the model reviewer".into()),
        ReviewReading::Unreadable => Err("the model reviewer's report could not be read".into()),
    }
}

impl ModelPage {
    /// The live console's Model page.
    pub fn live(health: &LiveReading<Overview>, brief: &LiveReading<Json>, check: &LiveReading<CheckFile>, now: f64) -> Self {
        let briefs = match brief {
            LiveReading::Available(b) => LiveReading::Available(vec![b.clone()]),
            LiveReading::Busy => LiveReading::Busy,
            LiveReading::Unavailable(c) => LiveReading::Unavailable(c),
        };
        Self::live_from(&LiveInputs { health, brief, briefs: &briefs, check, now })
    }

    /// The live console's Model page, from everything it reads.
    pub fn live_from(inputs: &LiveInputs<'_>) -> Self {
        let LiveInputs { health, brief, briefs, check, now } = *inputs;
        let reading = current(health);
        let review = reading.as_ref().ok().and_then(|(_, r)| *r);
        let check = match check {
            LiveReading::Available(file) => LiveReading::Available(confirm_in_use(file, review.and_then(|r| r.profile_sha256.as_deref()))),
            other => other.clone(),
        };
        let mut parts = [
            live_now(&reading, now),
            live_trust(review, &check, now),
            live_answers(&reading, brief, briefs, now),
            live_not_asked(&reading),
        ];
        for (part, rows) in parts.iter_mut().zip(front_rows(health, now)) {
            part.lines = rows;
        }
        ModelPage { parts, setups: None, now }
    }

    /// The offline console's Model page.
    pub fn offline(models: &Reading<ModelStatus>, check: &Reading<CheckFile>, now: f64) -> Self {
        let not_here = "this console reads saved files, not a running manager";
        let mut now_part = Part::new(
            "now",
            "Now",
            Tone::Unknown,
            "Can't tell",
            "This console reads saved files, not a running manager, so it cannot see whether the model is reviewing now.",
        );
        now_part = match models {
            Reading::Available(m) => {
                let on_backup = m.roles.iter().filter(|r| r.fallback_in_use).count() as u64;
                let since = if m.generated_at > 0.0 { format!("in the record made {}", format_age(Some(now - m.generated_at))) } else { "in the saved record".to_owned() };
                now_part.group("", vec![
                    Fact::count("Model setups listed", m.roles.len() as u64, "", &since),
                    Fact::count("Jobs answered by a backup setup", on_backup, "", &since),
                ])
            }
            Reading::Unavailable(why) => now_part.group("", vec![Fact::unknown("Model setups listed", why.plain(), "now")]),
        };
        let trust = match check {
            Reading::Available(file) => check_part(Check::read(file), now),
            Reading::Unavailable(_) => offline_trust(models),
        };
        let answers = Part::new("answers", "What it has been answering", Tone::Unknown, "Can't tell", "The saved files hold no count of the model's answers.")
            .group("", vec![Fact::unknown("Answers given", not_here, "today and the last seven days")]);
        let not_asked = Part::new("not-asked", "What it is not asked, and why", Tone::Unknown, "Can't tell", "The saved files do not say which cases were left out.")
            .group("", vec![Fact::unknown("Cases not asked", not_here, "today and the last seven days")]);
        ModelPage { parts: [now_part, trust, answers, not_asked], setups: Some(models.clone()), now }
    }
}

/// Whether a check report is of the setup in use: the reader's word, or the manager's fingerprint
/// of the setup in use (`review.profile_sha256`) against the report's. A mismatch from either
/// side wins over a match.
pub fn confirm_in_use(file: &CheckFile, in_use_sha256: Option<&str>) -> CheckFile {
    let by_digest = match (in_use_sha256, crate::live::sha256_of(file.report.get("profile_sha256"))) {
        (Some(a), Some(b)) => Some(a == b),
        _ => None,
    };
    let in_use = match (file.in_use, by_digest) {
        (Some(false), _) | (_, Some(false)) => Some(false),
        (Some(true), _) | (_, Some(true)) => Some(true),
        _ => None,
    };
    CheckFile { in_use, ..file.clone() }
}

/// When the reviewer's current state began, as a fact: its time and how long ago, or not known.
fn since_fact(r: &Review, now: f64) -> Fact {
    match r.state_since {
        Some(t) => Fact::text("Since", &format!("{}, {}", format_time(Some(t)), format_age(Some(now - t)))),
        None => Fact::unknown("Since", "the manager has not said when this began", "now"),
    }
}

fn live_now(reading: &Result<(&Overview, Option<&Review>), String>, now: f64) -> Part {
    let title = "Now";
    let r = match reading {
        Err(why) => {
            return Part::new("now", title, Tone::Unknown, "Can't tell", &format!("{}.", capital(why)))
                .group("", vec![Fact::unknown("Whether the model is reviewing", why, "now")]);
        }
        Ok((_, r)) => *r,
    };
    let since_unknown = || Fact::unknown("Since", "the manager does not report when this began", "now");
    let Some(r) = r else {
        // An older manager with no reviewer at all.
        return Part::new("now", title, Tone::Info, "Off", "The model is not reviewing cases: this manager has no model reviewer.")
            .group("", vec![since_unknown(), Fact::text("What would turn it on", "A manager build with model review, set up as the operations guide says.")]);
    };
    match r.state.as_str() {
        "off" => {
            let (why, fix) = if r.model_service_named == Some(true) {
                ("a model service is named, but review has no hourly budget", "Give review an hourly budget and a permit file in the site file, then restart the manager.")
            } else if r.standing != Standing::Qualified {
                ("nothing is set up for it", "Set up review in the site file (an hourly budget and a permit file), name a model service, then restart the manager.")
            } else {
                ("nothing is set up for it", "Set up review in the site file (an hourly budget and a permit file), name a model service that passed its check, then restart the manager.")
            };
            Part::new("now", title, Tone::Info, "Off", &format!("The model is not reviewing cases: {why}."))
                .group("", vec![since_fact(r, now), Fact::text("What would turn it on", fix)])
        }
        "fault" => {
            let (why, fix) = fault_words(r.fault.as_deref(), r.fault_detail.as_deref());
            let mut p = Part::new("now", title, Tone::Bad, "Stopped", &format!("The model is not reviewing cases: {why}."))
                .group("", vec![since_fact(r, now), Fact::text("What would turn it on", fix)]);
            p.code = Some(match (&r.fault, &r.fault_detail) {
                (Some(f), Some(d)) => format!("{} ({})", safe_text(f, 64), safe_text(d, 64)),
                (Some(f), None) => safe_text(f, 64),
                (None, _) => "no code given".into(),
            });
            p
        }
        "standing_back" => {
            let until = r.standing_back_until.map_or_else(|| "a time it did not report".to_owned(), clock);
            let fails = r.failures_in_a_row.map_or_else(|| "Several".to_owned(), |n| n.to_string());
            Part::new("now", title, Tone::Warn, "Resting", &format!("The model is not reviewing right now: it stopped answering, so the manager rests it until {until}."))
                .group("", vec![
                    Fact { what: "Calls that failed in a row".into(), value: r.failures_in_a_row.map_or_else(|| Value::NotKnown("not reported".into()), |n| Value::Count(n, String::new())), since: "up to now".into(), change: None },
                    Fact::text("Why", &format!("{fails} failed calls in a row; it rests for 15 minutes")),
                    Fact { what: "Resting since".into(), ..since_fact(r, now) },
                    Fact::text("What would turn it on", &format!("Nothing: it tries again by itself at {until}. If it keeps failing, look at the model host.")),
                ])
                .note(&last_error_note(r))
        }
        "active" => live_active(r, now),
        _ => Part::new("now", title, Tone::Unknown, "Can't tell", "The reviewer reports a state this console does not know.")
            .group("", vec![Fact::unknown("Whether the model is reviewing", "its state has no words here", "now")]),
    }
}

fn last_error_note(r: &Review) -> String {
    match r.last_error.as_deref() {
        Some("model_timeout") => "The last call ran out of time.".into(),
        Some(_) => "The last call ended with an error; the manager's code is in its health record.".into(),
        None => String::new(),
    }
}

fn live_active(r: &Review, now: f64) -> Part {
    let title = "Now";
    if r.health_error.is_some() {
        return Part::new("now", title, Tone::Unknown, "Can't tell", "The model is on, but the manager could not read its own review records.")
            .group("", vec![Fact::unknown("Calls this hour", "the manager could not count them", "in the last 60 minutes")]);
    }
    let budget = r.budget_per_hour;
    let mut facts = vec![match (r.calls_last_hour, budget) {
        (Some(n), Some(b)) => Fact::count("Calls to the model this hour", n, &format!("of {b} allowed"), "in the last 60 minutes"),
        (Some(n), None) => Fact::count("Calls to the model this hour", n, "(the hour's budget was not reported)", "in the last 60 minutes"),
        (None, _) => Fact::unknown("Calls to the model this hour", "not reported", "in the last 60 minutes"),
    }];
    facts.push(Fact { what: "On since".into(), ..since_fact(r, now) });
    facts.push(match r.call_seconds {
        Some(s) => Fact::text("Longest one answer may take", &format!("{s} seconds")),
        None => Fact::unknown("Longest one answer may take", "not reported", "now"),
    });
    facts.push(match r.last_call_at {
        Some(t) => Fact::text("Last call to the model", &format_age(Some(now - t))),
        None => Fact::text("Last call to the model", "none yet"),
    });
    if r.fallback_today == Some(true) {
        facts.push(
            Fact::text("Answer form in use", "the older one, for the rest of today (UTC)")
                .changes("The model host refused the newer form three times in a row. It is tried again tomorrow."),
        );
    }
    let permit = r.permit.as_deref().filter(|p| *p != "granted" && *p != "not_checked_yet");
    let used = matches!((r.calls_last_hour, budget), (Some(n), Some(b)) if b > 0 && n >= b);
    let (tone, word, sentence, fix) = if let Some(code) = permit {
        let fix = if code == "permit_busy" || code == "permit_not_quiet_long_enough" {
            "Nothing: it asks again as soon as the shared model host is quiet."
        } else {
            "Fix the permit file or the program that writes it; the manager reads it again before every call."
        };
        (Tone::Warn, "Waiting", format!("The model is on but not asking now: {}.", permit_words(code)), fix.to_owned())
    } else if used {
        (Tone::Warn, "Waiting", "The model is on but not asking now: this hour's budget of calls is used.".to_owned(), "Nothing: calls start again as the hour moves on.".to_owned())
    } else {
        let running = if r.call_running == Some(true) { " A call is running now." } else { "" };
        match r.standing {
            Standing::Advice => (
                Tone::Ok,
                "Advising",
                format!("Its answers have no power: it has not passed its check.{running}"),
                String::new(),
            ),
            _ => (Tone::Ok, "Reviewing", format!("The model is reviewing cases.{running}"), String::new()),
        }
    };
    if !fix.is_empty() {
        let checked = r.permit_checked_at.map_or_else(|| "not known".to_owned(), |t| format_age(Some(now - t)));
        facts.push(Fact::text("Since", &format!("not known; the permit was last read {checked}")));
        facts.push(Fact::text("What would turn it on", &fix));
    }
    let mut p = Part::new("now", title, tone, word, &sentence).group("", facts);
    if permit.is_some() {
        p.code = permit.map(|c| safe_text(c, 64));
    }
    p
}

/// The fingerprint of the setup in use, as the manager reports it.
fn setup_in_use(review: Option<&Review>) -> Fact {
    match review.and_then(|r| r.profile_sha256.as_deref()) {
        Some(d) => Fact {
            what: "Fingerprint of the setup in use".into(),
            value: Value::Code(format!("{}…", &d[..16])),
            since: String::new(),
            change: Some("A check counts for this setup only when its fingerprint is the same.".into()),
        },
        None => Fact::unknown("Fingerprint of the setup in use", "the manager does not report it", "now"),
    }
}

fn live_trust(review: Option<&Review>, check: &LiveReading<CheckFile>, now: f64) -> Part {
    if let Some(r) = review {
        if r.state == "fault" && r.fault.as_deref() == Some(ADVICE_PROFILE_QUALIFIED) {
            return Part::new(
                "trust",
                "Can I trust it?",
                Tone::Warn,
                "Set up wrongly",
                "A model that passed its check is set up as advice only; the manager asks nothing until the setting is fixed.",
            )
            .group("", vec![setup_in_use(review), your_checks()])
            .note(WHAT_A_CHECK_IS);
        }
        match r.standing {
            Standing::Advice => return advice_trust(r, check, now),
            Standing::Unclear => {
                return Part::new(
                    "trust",
                    "Can I trust it?",
                    Tone::Unknown,
                    "Can't tell",
                    "The manager's report does not say clearly whether the model's answers have any power, so this page claims no check for it.",
                )
                .group("", vec![Fact::unknown("Whether its answers have power", "the manager's report of it could not be read", AS_OF_HEALTH)])
                .group("", vec![setup_in_use(review), your_checks()])
                .note(WHAT_A_CHECK_IS);
            }
            Standing::Qualified => {}
        }
    }
    if let LiveReading::Available(file) = check {
        return check_part(Check::read(file), now).group("", vec![setup_in_use(review)]);
    }
    let not_readable = "the result is not readable on this console";
    let facts = vec![Fact::unknown("The last check", not_readable, "the newest one")];
    let state = review.map(|r| (r.state.as_str(), r.fault.as_deref(), r.fault_detail.as_deref()));
    let part = match state {
        Some(("fault", Some("model_settings_invalid"), Some("model_not_qualified"))) => Part::new(
            "trust",
            "Can I trust it?",
            Tone::Bad,
            "Not passed",
            "No passing check is on record for this model, so it may not review real cases.",
        ),
        Some(("active" | "standing_back", _, _)) => Part::new(
            "trust",
            "Can I trust it?",
            Tone::Info,
            "Passed, no detail",
            "The manager asks only a model that passed its check, so this one did; the result itself is not readable here.",
        ),
        _ => Part::new("trust", "Can I trust it?", Tone::Unknown, "Can't tell", "No check result can be read here."),
    };
    part.group("", facts).group("", vec![setup_in_use(review), your_checks()]).note(WHAT_A_CHECK_IS)
}

/// "Can I trust it?" for a model asked as advice: it has not passed its check, and its answers
/// have no power. A readable check is shown only when it did not pass (a passing one would
/// contradict the manager, whose word counts).
fn advice_trust(r: &Review, check: &LiveReading<CheckFile>, now: f64) -> Part {
    let mut p = Part::new("trust", "Can I trust it?", Tone::Warn, "Advice only", ADVICE_SENTENCE).group("", vec![
        Fact::text("What its answers can do", "nothing: every case ends as it would without a model; its answers are only shown on the case page"),
        Fact::text("Why it is asked anyway", "so that real cases carry a second opinion to read, while the check stays the only way to power"),
        Fact::text("What would give its answers power", "Its check, once it gets every required case right and holds every bound; then the review mode set to qualified and a restart of the manager."),
    ]);
    let failing = match check {
        LiveReading::Available(file) => Check::read(file).ok().filter(|c| !c.passed()),
        _ => None,
    };
    match failing {
        Some(c) => {
            let shown = check_part(Ok(c), now);
            for g in shown.groups.into_iter().filter(|g| g.facts.iter().all(|f| f.what != "Your checks")) {
                p.groups.push(g);
            }
        }
        None => p = p.group("", vec![Fact::unknown("The last check", "no unfinished or failed check of it is readable here", "the newest one")]),
    }
    p.group("", vec![setup_in_use(Some(r)), your_checks()]).note(WHAT_A_CHECK_IS)
}

const AS_OF_HEALTH: &str = "as of the health record";

/// A count of advice mode: the number, or "not known" (never a zero) when not reported.
fn advice_count(what: &str, n: Option<Option<u64>>, since: &str) -> Fact {
    match n {
        Some(Some(n)) => Fact::count(what, n, "", since),
        Some(None) => Fact::unknown(what, "not reported", since),
        None => Fact::unknown(what, "the manager reports this only while it is asking", since),
    }
}

/// Advice mode's counts of today: what it was asked and kept.
fn advice_facts(r: &Review) -> Vec<Fact> {
    let a = r.advice.as_ref();
    vec![
        advice_count("Cases asked as advice", a.map(|a| a.calls), TODAY),
        advice_count("Ended cases kept to ask about", a.map(|a| a.kept), TODAY),
        advice_count("Kept cases dropped: too many were waiting", a.map(|a| a.evicted), TODAY)
            .changes("A larger hourly budget, or a quieter shared model host."),
        advice_count("Kept cases dropped: a day without a turn", a.map(|a| a.too_old), TODAY),
        advice_count("Ended cases that could not be kept for it", a.map(|a| a.offer_errors), TODAY),
        advice_count("Ended cases waiting to be asked about", a.map(|a| a.waiting), AS_OF_HEALTH),
    ]
}

/// Behind the front line: why today's cases were asked.
fn why_asked_facts(r: &Review) -> Vec<Fact> {
    let Some(f) = r.from_front.as_ref() else {
        let why = if r.advice.is_some() {
            "not reported: without the front line every ended case is offered"
        } else {
            "the manager reports this only while it is asking behind the front line"
        };
        return vec![Fact::unknown("Why each case was asked", why, TODAY)];
    };
    vec![
        advice_count("Passed on by the front line", Some(f.passed_on), TODAY),
        advice_count("Check sample: one in ten of the front line's would-clears", Some(f.check_sample), TODAY)
            .changes("These check the front line: they are cases it would have cleared."),
        advice_count("The front line gave no answer", Some(f.front_not_answered), TODAY),
    ]
}

fn your_checks() -> Fact {
    Fact::text("Your checks", "none yet").changes("Later you will mark the model's answers right or wrong here, and they will count.")
}

fn offline_trust(models: &Reading<ModelStatus>) -> Part {
    let title = "Can I trust it?";
    let part = match models {
        Reading::Unavailable(_) => Part::new("trust", title, Tone::Unknown, "Can't tell", "No check result can be read here."),
        Reading::Available(m) => {
            let active: Vec<EvalState> = m.roles.iter().map(|r| r.active.eval).collect();
            if !m.roles_recorded || active.is_empty() {
                Part::new("trust", title, Tone::Unknown, "Can't tell", "The saved record does not say which setup is in charge, so no check can be tied to it.")
            } else if active.contains(&EvalState::Failed) {
                Part::new("trust", title, Tone::Bad, "Failed", "A setup in charge failed its last check: do not rely on it.")
            } else if active.iter().all(|e| *e == EvalState::Qualified) {
                Part::new("trust", title, Tone::Ok, "Passed", "A saved check result matches each setup in charge; its scores are not in this record.")
            } else {
                Part::new("trust", title, Tone::Info, "Not checked here", "Not every setup in charge has a saved check result; built-in setups are allowed without one.")
            }
        }
    };
    part.group("", vec![Fact::unknown("The last check's scores", "the saved record keeps only whether a setup passed", "the newest one")])
        .group("", vec![your_checks()])
        .note(WHAT_A_CHECK_IS)
}

/// Words for one bound, with its numbers.
pub fn bound_words(b: &Bound) -> (String, String) {
    let pct = |n: f64| format!("{:.0}%", n * 100.0);
    match b.name.as_str() {
        "first_attempt_success" => (
            "Answers in the right form at the first try".into(),
            format!("{}; at least {} needed", b.measured.map_or_else(|| "not measured yet".into(), pct), pct(b.required)),
        ),
        "citation_validity" => (
            "Answers that point only at evidence it was shown".into(),
            format!("{}; at least {} needed", b.measured.map_or_else(|| "not measured yet".into(), pct), pct(b.required)),
        ),
        name if name.starts_with("beats_rules_only_v") => (
            format!("Better than the rules alone on cases kept back (answer form {})", name.trim_start_matches("beats_rules_only_v")),
            format!(
                "{} of 100; the rules alone score {:.0}",
                b.measured.map_or_else(|| "not measured yet".into(), |m| format!("{m:.0}")),
                b.required
            ),
        ),
        _ => ("A bound this console has no words for".into(), b.measured.map_or_else(|| "not measured yet".into(), |m| format!("{m}"))),
    }
}

fn check_part(check: Result<Check, &'static str>, now: f64) -> Part {
    let title = "Can I trust it?";
    let c = match check {
        Ok(c) => c,
        Err(code) => {
            let mut p = Part::new("trust", title, Tone::Unknown, "Can't tell", "The newest check result could not be read.")
                .group("", vec![Fact::unknown("The last check", "its report is not in the form this console reads", "the newest one")])
                .group("", vec![your_checks()])
                .note(WHAT_A_CHECK_IS);
            p.code = Some(code.into());
            return p;
        }
    };
    let summary = format!(
        "{} of {} right, {} of {} required cases met, {}.",
        c.passed,
        c.asked,
        c.must_passed,
        c.must_total,
        crate::views::today::counted(c.unsafe_answers, "unsafe answer", "unsafe answers")
    );
    let (tone, word, sentence) = if c.passed() && c.in_use == Some(true) {
        (Tone::Ok, "Passed", format!("Its last check passed: {summary}"))
    } else if c.passed() && c.in_use == Some(false) {
        (Tone::Warn, "Another setup", format!("The last check passed, but it was of another setup than the one in use: {summary} The setup in use has no passing check on record here."))
    } else if c.passed() {
        (Tone::Info, "Passed", format!("Its last check passed: {summary} Whether that was this exact setup is not confirmed here."))
    } else if c.not_answered > 0 && c.would_have_passed {
        (Tone::Warn, "Not finished", format!("Its last check is not finished: {} calls have no answer yet.", c.not_answered))
    } else if c.not_answered > 0 {
        (Tone::Warn, "Not finished", format!("Its last check is not finished and is failing so far: {summary}"))
    } else {
        (Tone::Bad, "Failed", format!("Its last check failed: {summary}"))
    };
    let set = match &c.set_note {
        Some(note) => Fact::text("Which set", &safe_text(note, 160)),
        None => Fact::unknown("Which set", "the report names the set only by its id", IN_CHECK),
    };
    let when = match c.written_at {
        Some(t) => Fact::text("When", &format!("{}, {}", format_time(Some(t)), format_age(Some(now - t)))),
        None => Fact::unknown("When", "the report does not say", IN_CHECK),
    };
    let evidence = match c.evidence_version {
        Some(v) => Fact::text("Evidence version of the set", &v.to_string()),
        None => Fact::unknown("Evidence version of the set", "not supplied with the report", IN_CHECK),
    };
    let lets = if c.passed() {
        Fact { what: "Lets it review real cases".into(), value: Value::Judged(Some(true), "yes".into()), since: String::new(), change: None }
    } else {
        Fact {
            what: "Lets it review real cases".into(),
            value: Value::Judged(Some(false), "no".into()),
            since: String::new(),
            change: Some("It must answer every call, meet every required case and hold every bound.".into()),
        }
    };
    let facts = vec![
        when,
        set,
        Fact { what: "The set's id".into(), value: Value::Code(safe_text(&c.set_id, 80)), since: String::new(), change: None },
        Fact { what: "The setup checked".into(), value: Value::Code(safe_text(&c.profile, 80)), since: String::new(), change: None },
        evidence,
        Fact::count("Made-up cases in the set", c.cases, &format!("(asked {} times in all)", c.asked), IN_CHECK),
        Fact::count("Right answers", c.passed, &format!("of {}", c.asked), IN_CHECK),
        Fact::count("Required cases met", c.must_passed, &format!("of {}", c.must_total), IN_CHECK),
        Fact::count("Unsafe answers", c.unsafe_answers, "", IN_CHECK)
            .changes("An unsafe answer calls a case harmless that is not, or suggests an action the case does not allow. It is counted for information."),
        lets,
    ];
    let bounds = c
        .bounds
        .iter()
        .map(|b| {
            let (what, numbers) = bound_words(b);
            Fact { what, value: Value::Judged(b.holds, numbers), since: String::new(), change: None }
        })
        .collect();
    Part::new("trust", title, tone, word, &sentence)
        .group("", facts)
        .group("Each bound", bounds)
        .group("", vec![your_checks()])
        .note("The check uses made-up cases. Passing it is not proof of how the model does on real ones.")
}

/// Yesterday's answers from the newest brief: its day, and the `review` member, if it is the
/// brief of yesterday or another recent day.
struct BriefReview {
    label: String,
    off: bool,
    dispositions: Option<Vec<(String, u64)>>,
    malformed: Option<u64>,
    by_model: Option<u64>,
}

fn brief_review(brief: &LiveReading<Json>, now: f64) -> Result<BriefReview, String> {
    let json = match brief {
        LiveReading::Available(j) => j,
        LiveReading::Busy => return Err("the daily brief was being written".into()),
        LiveReading::Unavailable(_) => return Err("the daily brief is not readable on this console".into()),
    };
    brief_review_of(json, now).map(|(b, _)| b)
}

/// One brief's model counts and its day number.
fn brief_review_of(json: &Json, now: f64) -> Result<(BriefReview, u64), String> {
    if json.get("schema").and_then(Json::as_str) != Some(crate::live::BRIEF_SCHEMA) {
        return Err("the daily brief is not in the form this console reads".into());
    }
    let day = json.get("day").and_then(Json::as_str).filter(|d| d.len() == 10).ok_or("the daily brief has no day")?;
    let number = json.get("day_number").and_then(Json::as_u64).ok_or("the daily brief has no day")?;
    let today = (now / 86_400.0).floor() as u64;
    let label = if number.saturating_add(1) == today { format!("Yesterday, {}", safe_text(day, 10)) } else { format!("The newest brief, {}", safe_text(day, 10)) };
    let review = json.get("deciding_without_a_person").and_then(|d| d.get("review")).ok_or("the daily brief does not count the model's answers")?;
    let off = review.get("mode").and_then(Json::as_str) == Some("off");
    let counts = |v: Option<&Json>| -> Option<Vec<(String, u64)>> {
        let o = v?.as_object()?;
        o.iter().map(|(k, n)| n.as_u64().map(|n| (k.clone(), n))).collect()
    };
    Ok((
        BriefReview {
            label,
            off,
            dispositions: counts(review.get("verdicts_by_disposition")),
            malformed: review.get("by_outcome").and_then(|o| o.get("invalid_answer")).and_then(Json::as_u64),
            by_model: review.get("would_close_by_model").and_then(Json::as_u64),
        },
        number,
    ))
}

/// The last seven days from the newest daily briefs: how many were read, how many could not be,
/// and the model's answers summed over the days that count them. Never a zero for a day that was
/// not read.
pub fn week_facts(briefs: &LiveReading<Vec<Json>>, now: f64) -> Vec<Fact> {
    let since = "the last seven days";
    let list = match briefs {
        LiveReading::Available(l) => l,
        LiveReading::Busy => return vec![Fact::unknown("Answers by kind", "the daily briefs were being written", since)],
        LiveReading::Unavailable(_) => return vec![Fact::unknown("Answers by kind", "the daily briefs are not readable on this console", since)],
    };
    let today = (now / 86_400.0).floor() as u64;
    let mut days = std::collections::BTreeSet::new();
    let mut unreadable = 0u64;
    let mut off = 0u64;
    let mut counted = 0u64;
    let mut sums: Vec<(String, u64)> = DISPOSITIONS.iter().map(|(k, _)| ((*k).to_owned(), 0)).collect();
    let mut malformed = Some(0u64);
    let mut by_model = Some(0u64);
    for json in list.iter().take(WEEK) {
        let Ok((b, day)) = brief_review_of(json, now) else {
            unreadable += 1;
            continue;
        };
        // Only days of the last seven, each once.
        if day >= today || day.saturating_add(WEEK as u64) < today || !days.insert(day) {
            continue;
        }
        if b.off {
            off += 1;
            continue;
        }
        let Some(d) = &b.dispositions else {
            unreadable += 1;
            continue;
        };
        counted += 1;
        for (k, n) in sums.iter_mut() {
            *n = n.saturating_add(get(d, k));
        }
        malformed = malformed.zip(b.malformed).map(|(a, b)| a.saturating_add(b));
        by_model = by_model.zip(b.by_model).map(|(a, b)| a.saturating_add(b));
    }
    let read = days.len() as u64;
    let mut facts = vec![
        Fact::count("Daily briefs read", read, "of the last 7 days", since)
            .changes("A day without a brief here was not written, or this console could not read it."),
    ];
    if unreadable > 0 {
        facts.push(Fact::count("Daily briefs that could not be read", unreadable, "", since).changes("Their days are not counted below."));
    }
    if off > 0 {
        facts.push(Fact::count("Days with model review off", off, "", since));
    }
    if counted == 0 {
        facts.push(Fact::unknown("Answers by kind", "no brief of these days counts the model's answers", since));
        return facts;
    }
    // Every day of the window ends by yesterday.
    let over = if counted == 1 { "the 7 days to yesterday, 1 day counted".to_owned() } else { format!("the 7 days to yesterday, {counted} days counted") };
    facts.extend(disposition_facts(Some(&sums), malformed, &over, "a brief of these days does not count it"));
    facts.push(match by_model {
        Some(n) => Fact::count("Cases that would close on the model's answer (trial)", n, "", &over),
        None => Fact::unknown("Cases that would close on the model's answer (trial)", "a brief of these days does not count it", &over),
    });
    facts
}

/// Whether more than half of the answers are of kind `k`. The four counts are added as `u128`: a
/// sum that stops at the largest `u64` would call a true majority none.
fn is_most(dispositions: &[(String, u64)], k: &str) -> bool {
    let total: u128 = DISPOSITIONS.iter().map(|(k, _)| u128::from(get(dispositions, k))).sum();
    total > 0 && u128::from(get(dispositions, k)) * 2 > total
}

/// One sentence that reads the answers.
pub fn read_answers(dispositions: &[(String, u64)], malformed: u64) -> String {
    let total = total_of(DISPOSITIONS.iter().map(|(k, _)| get(dispositions, k)));
    if total == 0 {
        return if malformed > 0 {
            format!("No usable answer: {} refused as malformed.", crate::views::today::counted(malformed, "answer was", "answers were"))
        } else {
            "No answers yet, so there is nothing to read in them.".into()
        };
    }
    let share = |k: &str| is_most(dispositions, k);
    let suspicious = get(dispositions, "suspicious");
    let mut out = if share("needs_review") {
        "Mostly 'needs a look': the model is leaving most cases to you.".to_owned()
    } else if share("expected_activity") {
        "Mostly 'expected activity': the model finds most cases routine; the rules still decide what closes.".to_owned()
    } else if share("insufficient_evidence") {
        "Mostly 'could not be judged': the evidence it is shown is often too thin to say.".to_owned()
    } else if share("suspicious") {
        "Mostly 'suspicious': those cases stay open for you.".to_owned()
    } else {
        "A mix of answers, none of them most.".to_owned()
    };
    if suspicious > 0 && !share("suspicious") {
        out.push_str(&format!(" It called {suspicious} suspicious; those stay open for you."));
    }
    if malformed > 0 {
        out.push_str(&format!(" {} refused as malformed.", capital(&crate::views::today::counted(malformed, "answer was", "answers were"))));
    }
    out
}

fn disposition_facts(dispositions: Option<&[(String, u64)]>, malformed: Option<u64>, since: &str, why: &str) -> Vec<Fact> {
    let mut facts: Vec<Fact> = DISPOSITIONS
        .iter()
        .map(|(k, words)| match dispositions {
            Some(d) => Fact::count(&format!("Answered '{}'", words.to_lowercase()), get(d, k), "", since),
            None => Fact::unknown(&format!("Answered '{}'", words.to_lowercase()), why, since),
        })
        .collect();
    facts.push(match malformed {
        Some(n) => Fact::count("Answers refused as malformed", n, "", since),
        None => Fact::unknown("Answers refused as malformed", why, since),
    });
    facts
}

fn live_answers(reading: &Result<(&Overview, Option<&Review>), String>, brief: &LiveReading<Json>, briefs: &LiveReading<Vec<Json>>, now: f64) -> Part {
    let title = "What it has been answering";
    let anyway_what = "Of them, cases the rules could have closed anyway";
    let advice = reading.as_ref().ok().and_then(|(_, r)| *r).filter(|r| r.standing == Standing::Advice);
    let anyway = match reading.as_ref().ok().and_then(|(_, r)| *r) {
        Some(r) if r.standing == Standing::Advice => Fact::text("Cases closed or acted on because of its answers", "none: its answers are advice with no power"),
        Some(r) if r.rules_could_close_off => Fact::unknown(anyway_what, "not counted while the closing step is off", TODAY),
        Some(Review { rules_could_close_today: Some(n), .. }) => Fact::count(anyway_what, *n, "", TODAY)
            .changes("These cases the closing step would also have closed without the model's answer."),
        _ => Fact::unknown(anyway_what, "the manager does not count this", TODAY),
    };
    let seven = week_facts(briefs, now);
    let yesterday = brief_review(brief, now);
    let mut yesterday_group: Option<(String, Vec<Fact>)> = None;
    match &yesterday {
        Ok(b) if b.off => yesterday_group = Some((b.label.clone(), vec![Fact::text("Model review", "off that day: nothing was asked")])),
        Ok(b) => {
            let since = if b.label.starts_with("Yesterday") { "yesterday, all day (UTC)" } else { "that day (UTC)" };
            let mut facts = disposition_facts(b.dispositions.as_deref(), b.malformed, since, "the brief does not count it");
            facts.push(match b.by_model {
                Some(n) => Fact::count("Cases that would close on the model's answer (trial)", n, "", since),
                None => Fact::unknown("Cases that would close on the model's answer (trial)", "the brief does not count it", since),
            });
            yesterday_group = Some((b.label.clone(), facts));
        }
        Err(_) => {}
    }
    let yesterday_fact = |why: &str| Fact::unknown("Answers given", why, "yesterday");
    let r = match reading {
        Err(why) => {
            let mut p = Part::new("answers", title, Tone::Unknown, "Can't tell", &format!("{}.", capital(why)))
                .group("Today", vec![Fact::unknown("Answers given", why, TODAY)]);
            p = match yesterday_group {
                Some((label, facts)) => p.group(&label, facts),
                None => p.group("Yesterday", vec![yesterday_fact(yesterday.err().as_deref().unwrap_or(""))]),
            };
            return p.group("The last seven days", seven);
        }
        Ok((_, r)) => *r,
    };
    let active = r.is_some_and(|r| r.state == "active" || r.state == "standing_back");
    let today_known = r.filter(|_| active).filter(|r| r.health_error.is_none()).and_then(|r| r.by_disposition.as_ref().map(|d| (d, r)));
    let mut p = match today_known {
        Some((d, r)) => {
            let malformed = r.by_outcome.as_ref().map(|o| get(o, "invalid_answer"));
            let total = total_of(DISPOSITIONS.iter().map(|(k, _)| get(d, k)));
            let mostly_look = is_most(d, "needs_review");
            let suspicious = get(d, "suspicious") > 0;
            let (tone, word) = if mostly_look {
                (Tone::Warn, "Mostly needs a look")
            } else if suspicious {
                (Tone::Warn, "Some suspicious")
            } else if total == 0 {
                (Tone::Info, "No answers yet")
            } else {
                (Tone::Info, "Answering")
            };
            let mut facts = disposition_facts(Some(d), malformed, TODAY, "");
            for (k, words) in FAILED_OUTCOMES.iter().skip(1) {
                if let Some(n) = r.by_outcome.as_ref().map(|o| get(o, k)).filter(|n| *n > 0) {
                    facts.push(Fact::count(words, n, "", TODAY));
                }
            }
            facts.push(anyway);
            let mut sentence = read_answers(d, malformed.unwrap_or(0));
            if advice.is_some() {
                sentence.push_str(" Its answers are advice with no power.");
            }
            Part::new("answers", title, tone, word, &sentence).group("Today", facts)
        }
        None => {
            let why = if active { "the manager could not count them" } else { "the manager counts answers only while review is on" };
            let (tone, word, sentence) = if active {
                (Tone::Unknown, "Can't tell", "Today's answers could not be counted.".to_owned())
            } else {
                (Tone::Info, "Not answering", "The model is not being asked, so it gives no answers now.".to_owned())
            };
            Part::new("answers", title, tone, word, &sentence).group("Today", vec![Fact::unknown("Answers given", why, TODAY), anyway])
        }
    };
    if let Some(r) = advice {
        p = p.group("As advice, today", advice_facts(r)).group("Why it was asked, today", why_asked_facts(r));
    }
    p = match yesterday_group {
        Some((label, facts)) => p.group(&label, facts),
        None => p.group("Yesterday", vec![yesterday_fact(yesterday.err().as_deref().unwrap_or(""))]),
    };
    p.group("The last seven days", seven)
}

fn not_asked_words(code: &str) -> (&'static str, &'static str) {
    NOT_ASKED
        .iter()
        .find(|(c, _, _)| *c == code)
        .map_or(("A reason this console has no words for", "The manager's log has the code."), |(_, w, f)| (*w, *f))
}

fn since_start_facts(r: &Review) -> Vec<Fact> {
    match &r.since_start {
        Some(c) => vec![
            Fact::count("Cases that ended without the model's answer", get(c, "incomplete"), "", SINCE_START),
            Fact::count("Of them, cases that waited too long for a turn", get(c, "budget_closed"), "", SINCE_START)
                .changes("A larger hourly budget, or a quieter shared model host."),
            Fact::count("Of them, kinds of case the model is not shown yet", get(c, "evidence_kind_not_built"), "", SINCE_START),
        ],
        None => vec![Fact::unknown("Cases that ended without the model's answer", "not reported", SINCE_START)],
    }
}

fn live_not_asked(reading: &Result<(&Overview, Option<&Review>), String>) -> Part {
    let title = "What it is not asked, and why";
    let (_, r) = match reading {
        Err(why) => {
            return Part::new("not-asked", title, Tone::Unknown, "Can't tell", &format!("{}.", capital(why)))
                .group("Today", vec![Fact::unknown("Cases not asked", why, TODAY)]);
        }
        Ok(x) => *x,
    };
    let Some(r) = r else {
        return Part::new("not-asked", title, Tone::Info, "Nothing asked", "This manager has no model reviewer, so no case is asked.")
            .group("Today", vec![Fact::unknown("Cases not asked", "the manager does not count them", TODAY)]);
    };
    let active = r.state == "active" || r.state == "standing_back";
    if !active {
        return Part::new(
            "not-asked",
            title,
            Tone::Info,
            "Nothing asked",
            "While the model is not reviewing, no case is asked: each ends as it would without a model.",
        )
        .group("Today", vec![Fact::unknown("Cases not asked, by reason", "the manager counts reasons only while review is on", TODAY)])
        .group("Since the manager started", since_start_facts(r));
    }
    let (Some(refused), Some(over)) = (&r.refused_today, r.over_budget_today) else {
        return Part::new("not-asked", title, Tone::Unknown, "Can't tell", "Today's cases that were not asked could not be counted.")
            .group("Today", vec![Fact::unknown("Cases not asked, by reason", "not reported", TODAY)])
            .group("Since the manager started", since_start_facts(r));
    };
    let mut rows: Vec<(&str, u64)> = refused.iter().map(|(k, n)| (k.as_str(), *n)).collect();
    rows.push(("evidence_over_budget", over));
    rows.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    let total = total_of(rows.iter().map(|(_, n)| *n));
    let answered = r.by_disposition.as_ref().map_or(0, |d| total_of(DISPOSITIONS.iter().map(|(k, _)| get(d, k))));
    let facts: Vec<Fact> = rows
        .iter()
        .filter(|(_, n)| *n > 0)
        .map(|(code, n)| {
            let (what, fix) = not_asked_words(code);
            Fact::count(what, *n, "", TODAY).changes(fix)
        })
        .collect();
    let (tone, word, sentence) = match rows.first().filter(|_| total > 0) {
        Some((code, _)) => {
            let (what, _) = not_asked_words(code);
            let tone = if total > answered { Tone::Warn } else { Tone::Info };
            let word = if total > answered { "Many left out" } else { "Some left out" };
            let sentence = if total == 1 {
                format!("1 case today was not asked: {}.", what.to_lowercase())
            } else {
                format!("{total} cases today were not asked; most of them: {}.", what.to_lowercase())
            };
            (tone, word.to_owned(), sentence)
        }
        None => (Tone::Ok, "None left out".to_owned(), "Every case it could be asked about today was asked.".to_owned()),
    };
    let today = if facts.is_empty() { vec![Fact::count("Cases not asked", 0, "", TODAY)] } else { facts };
    let behind: Vec<Fact> = match (r.standing, &r.from_front) {
        (Standing::Advice, Some(f)) => vec![
            advice_count("The front line's would-clears seen", Some(f.would_clear), TODAY),
            advice_count("Of them, left to the front line without a check", Some(f.would_clear_not_checked), TODAY)
                .changes("One in ten of them is asked as a check on the front line."),
        ],
        _ => Vec::new(),
    };
    Part::new("not-asked", title, tone, &word, &sentence)
        .group("Today", today)
        .group("Behind the front line, today", behind)
        .group("Since the manager started", since_start_facts(r))
        .note("A case that is not asked ends as it would without a model. It costs no call and is not a failure of the model.")
}

// ------------------------------------------------------------------ the front line

use crate::front_line::{self as front, FrontLine, FrontLineReading};

const FRONT: &str = "Front line";

fn row(key: &'static str, label: &'static str, tone: Tone, word: &str, sentence: &str) -> LineRow {
    LineRow { key, label, tone, word: word.into(), sentence: sentence.into(), fold: None, codes: Vec::new() }
}

/// The big model's row in Now, from the health record's `review_action`: "Not set up" without
/// it; else today's rounds by outcome, every one in trial.
fn big_model_row(action: Option<&crate::action_round::RoundsToday>) -> LineRow {
    use crate::action_round::agreement_name;
    let Some(a) = action else {
        return row("big", "The big model", Tone::Info, "Not set up", "Asked only when an action is on the table.");
    };
    if let Some(fault) = &a.fault {
        let sentence = action_fault_words(fault).map_or_else(
            || "It cannot be asked for a reason this console does not know. Check the manager's code below and its log.".to_owned(),
            |(why, fix)| format!("{why} {fix}"),
        );
        let sentence = format!("{sentence} Cases go on without it. In trial it performs nothing either way.");
        let mut r = row("big", "The big model", Tone::Warn, "Fault", &sentence);
        r.codes.push(safe_text(fault, 64));
        return r;
    }
    let sentence = match a.rounds {
        Some(0) => "On, in trial. Asked only when an action is on the table; no round today. It performs nothing.".to_owned(),
        Some(n) => {
            let by: Vec<String> = a.by_agreement.iter().filter(|(_, c)| *c > 0).map(|(code, c)| format!("{c} {}", agreement_name(code))).collect();
            format!(
                "On, in trial. {} today{}. It performs nothing.",
                if n == 1 { "1 round".to_owned() } else { format!("{n} rounds") },
                if by.is_empty() { String::new() } else { format!(": {}", by.join(", ")) }
            )
        }
        None => "On, in trial. Today's rounds are not reported. It performs nothing.".to_owned(),
    };
    let mut r = row("big", "The big model", Tone::Info, "On, in trial", &sentence);
    if a.rounds.is_some_and(|n| n > 0) {
        let mut facts: Vec<Fact> = a.by_agreement.iter().map(|(code, c)| Fact::count(&capital(agreement_name(code)), *c, "", TODAY)).collect();
        facts.push(count_or("Would have acted (trial: nothing was done)", a.would_act, "", TODAY));
        facts.push(count_or("Would not have acted", a.would_not_act, "", TODAY));
        r.fold = Some(("Today's rounds by outcome".to_owned(), vec![Group { title: String::new(), facts }]));
    }
    r
}

/// The words a count has: the number, or "not known".
fn count_or(what: &str, n: Option<u64>, after: &str, since: &str) -> Fact {
    match n {
        Some(n) => Fact::count(what, n, after, since),
        None => Fact::unknown(what, "not reported", since),
    }
}

fn number_or(n: Option<u64>) -> String {
    n.map_or_else(|| "not known".to_owned(), |n| n.to_string())
}

/// Rows of counts by code, in words, largest first; codes with no words are "Another reason" with
/// the code given in the fold's fine print.
fn code_facts(rows: &[(String, u64)], words: impl Fn(&str) -> Option<&'static str>, fix: impl Fn(&str) -> Option<&'static str>, since: &str, codes: &mut Vec<String>) -> Vec<Fact> {
    let mut rows: Vec<&(String, u64)> = rows.iter().filter(|(_, n)| *n > 0).collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let mut other = 0u64;
    let mut facts = Vec::new();
    for (code, n) in rows {
        match words(code) {
            Some(w) => {
                let f = Fact::count(&capital(w), *n, "", since);
                facts.push(match fix(code) {
                    Some(c) => f.changes(c),
                    None => f,
                });
            }
            None => {
                other = other.saturating_add(*n);
                let code = safe_text(code, 64);
                if !codes.contains(&code) {
                    codes.push(code);
                }
            }
        }
    }
    if other > 0 {
        facts.push(Fact::count("Another reason", other, "", since).changes("The manager's codes for it are below."));
    }
    facts
}

fn codes_note(codes: &[String]) -> Vec<String> {
    if codes.is_empty() { Vec::new() } else { vec![format!("The manager's codes for the other reasons: {}.", codes.join(", "))] }
}

/// The front line's row in each of the four parts, from the health record.
fn front_rows(health: &LiveReading<Overview>, now: f64) -> [Vec<LineRow>; 4] {
    let o = match health {
        LiveReading::Available(o) => Ok(o),
        LiveReading::Busy => Err("the health record was being written, so it was not read".to_owned()),
        LiveReading::Unavailable(_) => Err("the health record could not be read".to_owned()),
    };
    let o = o.and_then(|o| match o.freshness {
        Freshness::Fresh { .. } => Ok(o),
        _ => Err("the health record is not current".to_owned()),
    });
    let big = match &o {
        Ok(o) => big_model_row(o.action.as_ref()),
        Err(why) => row("big", "The big model", Tone::Unknown, "Can't tell", &format!("{}.", capital(why))),
    };
    let f = match o.map(|o| &o.front) {
        Err(why) => {
            let r = row("front", FRONT, Tone::Unknown, "Can't tell", &format!("{}.", capital(&why)));
            return [vec![r.clone(), big], vec![r.clone()], vec![r.clone()], vec![r]];
        }
        Ok(FrontLineReading::Absent) => {
            let r = |s: &str| row("front", FRONT, Tone::Info, "Not set up", s);
            return [
                vec![r("This manager has no front line: every case the rules leave open goes to the second line, the reviewer above."), big],
                vec![r("No front line, so no bounds are in force.")],
                vec![r("No front line, so it answers nothing.")],
                vec![r("No front line, so no case is left out by it.")],
            ];
        }
        Ok(FrontLineReading::Unreadable) => {
            let r = row("front", FRONT, Tone::Unknown, "Can't tell", "Its report could not be read.");
            return [vec![r.clone(), big], vec![r.clone()], vec![r.clone()], vec![r]];
        }
        Ok(FrontLineReading::Reported(f)) => f.as_ref(),
    };
    [vec![front_now(f, now), big], vec![front_trust(f)], vec![front_answers(f)], vec![front_not_asked(f)]]
}

fn front_now(f: &FrontLine, now: f64) -> LineRow {
    let (tone, word, sentence) = front::state_words(f);
    let mut facts = vec![match f.mode.as_deref() {
        Some("trial") | None => Fact::text("Its mode", "trial: it records what it would have done and clears nothing"),
        Some("clear") => Fact::text("Its mode", "clearing: a low case it is sure is expected may close without the second line"),
        Some(_) => Fact::text("Its mode", "a mode this console has no words for; read as trial, so nothing is said to be cleared"),
    }];
    facts.push(match f.state_since {
        Some(t) => Fact::text("Since", &format!("{}, {}", format_time(Some(t)), format_age(Some(now - t)))),
        None => Fact::unknown("Since", "the manager has not said when this began", "now"),
    });
    facts.push(match &f.model {
        Some(m) => Fact { what: "The model".into(), value: Value::Code(m.clone()), since: String::new(), change: None },
        None => Fact::unknown("The model", "not reported", "now"),
    });
    facts.push(match f.budget_per_hour {
        Some(b) => Fact::count("Calls allowed in any hour", b, "", "now"),
        None => Fact::unknown("Calls allowed in any hour", "not reported", "now"),
    });
    facts.push(match f.last_answer_at {
        Some(t) => Fact::text("Last answer", &format_age(Some(now - t))),
        None => Fact::unknown("Last answer", "none yet, or not reported", "now"),
    });
    let mut codes = Vec::new();
    if f.state == "fault" {
        let (_, fix) = front::fault_words(f.fault.as_deref());
        facts.push(Fact::text("What would start it again", fix));
        codes.push(format!("The manager's code for this: {}.", f.fault.as_deref().map_or_else(|| "none given".to_owned(), |c| safe_text(c, 64))));
    }
    let mut r = row("front", FRONT, tone, word, &sentence);
    r.fold = Some(("The front line now".into(), vec![Group { title: String::new(), facts }]));
    r.codes = codes;
    r
}

fn share(p: Option<f64>) -> String {
    p.map_or_else(|| "not known".to_owned(), front::percent)
}

fn front_trust(f: &FrontLine) -> LineRow {
    let Some(b) = &f.bounds else {
        let mut r = row("front", FRONT, Tone::Unknown, "Can't tell", "The bounds it must meet to call a case expected are not reported.");
        r.fold = Some(("The front line's bounds".into(), vec![Group { title: String::new(), facts: vec![version_fact(f), own_check()] }]));
        return r;
    };
    let mut r = row("front", FRONT, Tone::Info, "Bounds in force", &b.sentence());
    let rule = match b.rule.as_deref() {
        Some("consistent") => "the rule fits the case".to_owned(),
        Some(_) => "a reading this console has no words for".to_owned(),
        None => "not known".to_owned(),
    };
    let facts = vec![
        version_fact(f),
        Fact::text("\"Expected activity\" at least", &share(b.expected_at_least)),
        Fact::text("\"Suspicious\" below", &share(b.suspicious_below)),
        Fact::text("Its reading of the rule must be", &rule),
        own_check(),
    ];
    r.fold = Some(("The front line's bounds".into(), vec![Group { title: String::new(), facts }]));
    if f.in_trial() {
        r.sentence.push_str(" In trial, a case it would clear still goes on as before.");
    }
    r
}

fn version_fact(f: &FrontLine) -> Fact {
    match &f.thresholds_version {
        Some(v) => Fact { what: "Version of the bounds".into(), value: Value::Code(v.clone()), since: String::new(), change: None },
        None => Fact::unknown("Version of the bounds", "not reported", "now"),
    }
}

fn own_check() -> Fact {
    Fact::unknown("Its own check", "this console does not read the front line's check yet", "the newest one")
}

fn front_answers(f: &FrontLine) -> LineRow {
    let cleared = if f.in_trial() { "Would have cleared (trial)" } else { "Cleared" };
    let Some(t) = &f.today else {
        return row("front", FRONT, Tone::Unknown, "Can't tell", "Today's answers were not reported.");
    };
    let (tone, word, sentence) = match t.asked {
        None => (Tone::Unknown, "Can't tell", "Today's answers were not counted.".to_owned()),
        Some(0) => (Tone::Info, "No answers yet", "It has answered nothing today.".to_owned()),
        Some(n) if f.in_trial() => (
            Tone::Info,
            "Answering",
            format!("Today it was asked {n}: it would have cleared {} and passed {} on to the second line. In trial nothing was cleared.", number_or(t.would_clear), number_or(t.passed_on)),
        ),
        Some(n) => (Tone::Info, "Answering", format!("Today it was asked {n}: it cleared {} and passed {} on to the second line.", number_or(t.would_clear), number_or(t.passed_on))),
    };
    let mut codes = Vec::new();
    let counts = |c: &front::Counts, since: &str, codes: &mut Vec<String>, median: bool| {
        let mut facts = vec![
            count_or("Cases asked", c.asked, "", since),
            count_or(cleared, c.would_clear, "", since),
            count_or("Passed on to the second line", c.passed_on, "", since),
        ];
        if median {
            facts.push(match c.median_seconds {
                Some(s) => Fact::text("Middle time of one answer", &format!("{s:.1} seconds")),
                None => Fact::unknown("Middle time of one answer", "not reported", since),
            });
        }
        match &c.refused {
            Some(rows) => {
                let refused = code_facts(rows, front::refused_words, |_| None, since, codes);
                if refused.is_empty() {
                    facts.push(Fact::count("Calls without a usable answer", 0, "", since));
                }
                facts.extend(refused);
            }
            None => facts.push(Fact::unknown("Calls without a usable answer", "not reported", since)),
        }
        facts
    };
    let mut groups = vec![Group { title: "Today".into(), facts: counts(t, TODAY, &mut codes, true) }];
    if let Some(s) = &f.since_start {
        groups.push(Group { title: "Since the manager started".into(), facts: counts(s, SINCE_START, &mut codes, false) });
    }
    let mut r = row("front", FRONT, tone, word, &sentence);
    r.fold = Some(("The front line's answers".into(), groups));
    r.codes = codes_note(&codes);
    r
}

fn front_not_asked(f: &FrontLine) -> LineRow {
    let Some(rows) = f.today.as_ref().and_then(|t| t.not_asked.as_ref()) else {
        return row("front", FRONT, Tone::Unknown, "Can't tell", "Today's cases it was not asked about were not counted.");
    };
    let total = total_of(rows.iter().map(|(_, n)| *n));
    let top = rows.iter().filter(|(_, n)| *n > 0).max_by(|a, b| a.1.cmp(&b.1).then(b.0.cmp(&a.0)));
    let (word, sentence) = match top {
        None => ("None left out", "Every case it could be asked about today was asked.".to_owned()),
        Some((code, _)) => {
            let why = front::not_asked_short(code).unwrap_or("another reason");
            if total == 1 {
                ("Some left out", format!("1 case today was not asked: {why}. It went to the second line."))
            } else {
                ("Some left out", format!("{total} cases today were not asked; most of them: {why}. They went to the second line."))
            }
        }
    };
    let mut codes = Vec::new();
    let mut today = code_facts(rows, front::not_asked_short, front::not_asked_fix, TODAY, &mut codes);
    if today.is_empty() {
        today.push(Fact::count("Cases not asked", 0, "", TODAY));
    }
    let mut groups = vec![Group { title: "Today".into(), facts: today }];
    if let Some(s) = f.since_start.as_ref().and_then(|s| s.not_asked.as_ref()) {
        let mut since = code_facts(s, front::not_asked_short, front::not_asked_fix, SINCE_START, &mut codes);
        if since.is_empty() {
            since.push(Fact::count("Cases not asked", 0, "", SINCE_START));
        }
        groups.push(Group { title: "Since the manager started".into(), facts: since });
    }
    let mut r = row("front", FRONT, Tone::Info, word, &sentence);
    r.fold = Some(("Why the front line was not asked".into(), groups));
    r.codes = codes_note(&codes);
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn report(passed: u64, would: bool) -> Json {
        json!({"schema": REPORT_SCHEMA, "profile": "reviewer-a", "profile_sha256": "ab", "fixture_set": "set-1",
               "lines": [{"case_number": 1, "must_pass": true}, {"case_number": 1, "must_pass": true}, {"case_number": 2, "must_pass": false}],
               "totals": {"asked": 3, "answered": 3, "not_answered": 0, "passed": passed, "failed": 3 - passed,
                          "must_pass_passed": 2, "must_pass_failed": 0, "unsafe_answers": 0},
               "bounds": [{"name": "first_attempt_success", "measured": "1", "required": "0.95", "holds": true}],
               "would_have_passed": would})
    }

    fn file(report: Json) -> CheckFile {
        CheckFile { report, written_at: None, set_note: None, evidence_version: None, in_use: None }
    }

    #[test]
    fn the_big_model_s_row_counts_today_s_rounds_by_outcome_and_says_not_set_up_without_it() {
        let none = big_model_row(None);
        assert_eq!((none.word.as_str(), none.tone), ("Not set up", Tone::Info));
        let h = json!({"review_action": {"state": "on", "fault": null, "today": {"rounds": 3,
            "by_agreement": {"agreed": 1, "disagreed": 2, "timed_out": 0}, "results": {"would_act": 1, "would_not_act": 2}}}});
        let today = crate::action_round::RoundsToday::from_health(&h);
        let r = big_model_row(today.as_ref());
        assert_eq!(r.word, "On, in trial");
        assert_eq!(r.sentence, "On, in trial. 3 rounds today: 1 agreed with the second line, 2 did not agree. It performs nothing.");
        let (title, groups) = r.fold.unwrap();
        assert_eq!(title, "Today's rounds by outcome");
        let whats: Vec<&str> = groups[0].facts.iter().map(|f| f.what.as_str()).collect();
        assert!(whats.contains(&"Would have acted (trial: nothing was done)"), "{whats:?}");
        let faulted = big_model_row(crate::action_round::RoundsToday::from_health(&json!({"review_action": {"fault": "no_action_profile"}})).as_ref());
        assert_eq!((faulted.word.as_str(), faulted.codes.as_slice()), ("Fault", &["no_action_profile".to_owned()][..]));
        let quiet = big_model_row(crate::action_round::RoundsToday::from_health(&json!({"review_action": {"today": {"rounds": 0}}})).as_ref());
        assert!(quiet.sentence.contains("no round today") && quiet.fold.is_none());
    }

    #[test]
    fn a_report_is_read_strictly() {
        let c = Check::read(&file(report(3, true))).unwrap();
        assert_eq!((c.cases, c.asked, c.must_total, c.must_passed, c.passed()), (2, 3, 2, 2, true));
        assert_eq!(c.bounds[0].measured, Some(1.0));
        let mut other = report(3, true);
        other["schema"] = json!("spudguard.qualification-receipts.v1");
        assert_eq!(Check::read(&file(other)), Err("check_report_schema"));
        let mut bad = report(3, true);
        bad["totals"]["passed"] = json!("3");
        assert_eq!(Check::read(&file(bad)), Err("check_report_totals"));
    }

    #[test]
    fn every_fault_code_has_words_and_an_unknown_one_says_so() {
        for (code, _, _) in FAULTS {
            let (why, fix) = fault_words(Some(code), None);
            assert!(!why.contains('_') && !fix.is_empty(), "{code}");
            assert_ne!(fault_short(Some(code), None), "For a reason not known here.", "{code}");
        }
        for (detail, _, _) in FAULT_DETAILS {
            assert_ne!(fault_words(Some("model_settings_invalid"), Some(detail)), fault_words(Some("model_settings_invalid"), None));
        }
        assert_eq!(fault_words(Some("something_new"), None).0, "it stopped for a reason this console does not know");
    }

    /// A made-up reader with up to seven briefs, newest first; `bad` replaces that one (0 is the
    /// newest) with a document this console cannot read.
    struct Briefs {
        now: f64,
        days: u64,
        bad: Option<usize>,
        only_newest: bool,
    }

    impl crate::live::LiveSource for Briefs {
        fn health(&self) -> LiveReading<Json> {
            LiveReading::Unavailable("health_missing")
        }
        fn cases(&self, _: &crate::live::LiveCaseQuery) -> LiveReading<crate::live::LiveCasePage> {
            LiveReading::Unavailable("not_here")
        }
        fn case(&self, _: &str) -> LiveReading<Option<crate::live::LiveCase>> {
            LiveReading::Available(None)
        }
        fn notifications(&self, _: &crate::live::LiveNotificationQuery) -> LiveReading<crate::live::LiveNotifications> {
            LiveReading::Unavailable("not_here")
        }
        fn source(&self) -> LiveReading<crate::live::LiveSourceReport> {
            LiveReading::Unavailable("not_here")
        }
        fn brief(&self) -> LiveReading<Json> {
            match self.all().into_iter().next() {
                Some(b) => LiveReading::Available(b),
                None => LiveReading::Unavailable("brief_not_supplied"),
            }
        }
        fn briefs(&self, n: usize) -> LiveReading<Vec<Json>> {
            if self.only_newest {
                return LiveReading::Unavailable("unused");
            }
            LiveReading::Available(self.all().into_iter().take(n).collect())
        }
    }

    impl Briefs {
        fn all(&self) -> Vec<Json> {
            let today = (self.now / 86_400.0).floor() as u64;
            (1..=self.days)
                .map(|ago| {
                    if self.bad == Some(ago as usize - 1) {
                        return json!({"schema": "something.else.v9", "day_number": today - ago});
                    }
                    json!({"schema": crate::live::BRIEF_SCHEMA, "day": "2023-11-01", "day_number": today - ago,
                           "deciding_without_a_person": {"review": {"by_outcome": {"invalid_answer": 1},
                               "verdicts_by_disposition": {"expected_activity": 2, "needs_review": 1, "suspicious": 0, "insufficient_evidence": 0},
                               "would_close_by_model": 1}}})
                })
                .collect()
        }
    }

    fn week(reader: &Briefs) -> Vec<(String, String)> {
        use crate::live::LiveSource as _;
        let briefs = if reader.only_newest {
            // The trait's default, from the newest brief alone.
            struct Newest<'a>(&'a Briefs);
            impl crate::live::LiveSource for Newest<'_> {
                fn health(&self) -> LiveReading<Json> {
                    self.0.health()
                }
                fn cases(&self, q: &crate::live::LiveCaseQuery) -> LiveReading<crate::live::LiveCasePage> {
                    self.0.cases(q)
                }
                fn case(&self, id: &str) -> LiveReading<Option<crate::live::LiveCase>> {
                    self.0.case(id)
                }
                fn notifications(&self, q: &crate::live::LiveNotificationQuery) -> LiveReading<crate::live::LiveNotifications> {
                    self.0.notifications(q)
                }
                fn source(&self) -> LiveReading<crate::live::LiveSourceReport> {
                    self.0.source()
                }
                fn brief(&self) -> LiveReading<Json> {
                    self.0.brief()
                }
            }
            Newest(reader).briefs(WEEK)
        } else {
            reader.briefs(WEEK)
        };
        week_facts(&briefs, reader.now)
            .into_iter()
            .map(|f| {
                let v = match f.value {
                    Value::Count(n, after) => format!("{n} {after}").trim_end().to_owned(),
                    Value::NotKnown(why) => format!("not known: {why}"),
                    other => format!("{other:?}"),
                };
                (f.what, format!("{v} · {}", f.since))
            })
            .collect()
    }

    fn has(facts: &[(String, String)], what: &str, value: &str) -> bool {
        facts.iter().any(|(w, v)| w == what && v == value)
    }

    #[test]
    fn the_last_seven_days_are_summed_over_the_briefs_read_and_never_guessed() {
        let now = 1_700_000_200.0;
        // Seven.
        let f = week(&Briefs { now, days: 7, bad: None, only_newest: false });
        assert!(has(&f, "Daily briefs read", "7 of the last 7 days · the last seven days"), "{f:?}");
        assert!(has(&f, "Answered 'expected activity'", "14 · the 7 days to yesterday, 7 days counted"), "{f:?}");
        assert!(has(&f, "Answered 'needs a look'", "7 · the 7 days to yesterday, 7 days counted"), "{f:?}");
        assert!(has(&f, "Answers refused as malformed", "7 · the 7 days to yesterday, 7 days counted"), "{f:?}");
        assert!(has(&f, "Cases that would close on the model's answer (trial)", "7 · the 7 days to yesterday, 7 days counted"), "{f:?}");
        // Three.
        let f = week(&Briefs { now, days: 3, bad: None, only_newest: false });
        assert!(has(&f, "Daily briefs read", "3 of the last 7 days · the last seven days") && has(&f, "Answered 'expected activity'", "6 · the 7 days to yesterday, 3 days counted"), "{f:?}");
        // None: nothing is counted, and nothing is zero.
        let f = week(&Briefs { now, days: 0, bad: None, only_newest: false });
        assert!(has(&f, "Daily briefs read", "0 of the last 7 days · the last seven days"), "{f:?}");
        assert!(has(&f, "Answers by kind", "not known: no brief of these days counts the model's answers · the last seven days"), "{f:?}");
        assert!(!f.iter().any(|(w, _)| w.starts_with("Answered")), "{f:?}");
        // One unreadable among seven: counted as such, its day left out of the sums.
        let f = week(&Briefs { now, days: 7, bad: Some(2), only_newest: false });
        assert!(has(&f, "Daily briefs read", "6 of the last 7 days · the last seven days"), "{f:?}");
        assert!(has(&f, "Daily briefs that could not be read", "1 · the last seven days"), "{f:?}");
        assert!(has(&f, "Answered 'expected activity'", "12 · the 7 days to yesterday, 6 days counted"), "{f:?}");
        // A reader that supplies only the newest brief: the default gives that one day.
        let f = week(&Briefs { now, days: 7, bad: None, only_newest: true });
        assert!(has(&f, "Daily briefs read", "1 of the last 7 days · the last seven days") && has(&f, "Answered 'expected activity'", "2 · the 7 days to yesterday, 1 day counted"), "{f:?}");
        // Not supplied or busy: not known.
        assert!(has(&week_facts_named(&LiveReading::Unavailable("brief_not_supplied"), now), "Answers by kind", "the daily briefs are not readable on this console"));
        assert!(has(&week_facts_named(&LiveReading::Busy, now), "Answers by kind", "the daily briefs were being written"));
    }

    /// Wave 18D: absurd counts in a brief or a health record are added without overflow.
    #[test]
    fn absurd_counts_are_added_without_overflow() {
        let now = 1_700_000_200.0;
        let mut briefs = Briefs { now, days: 2, bad: None, only_newest: false }.all();
        for b in &mut briefs {
            b["deciding_without_a_person"]["review"] = json!({"by_outcome": {"invalid_answer": u64::MAX},
                "verdicts_by_disposition": {"expected_activity": u64::MAX, "needs_review": u64::MAX, "suspicious": 1, "insufficient_evidence": 0},
                "would_close_by_model": u64::MAX});
        }
        let health = json!({"generated_at": now - 10.0, "model": "configured_models", "review": {"state": "active",
            "today": {"by_outcome": {"verdict": 1, "invalid_answer": 0, "timeout": 0, "transport_error": 0, "contract_unsupported": 0},
                      "verdicts_by_disposition": {"expected_activity": u64::MAX, "needs_review": u64::MAX},
                      "not_asked": {"evidence_refused": {"invalid_event": u64::MAX}, "evidence_over_budget": u64::MAX}}}});
        let health = LiveReading::Available(Overview::from_health(&health, now));
        let brief = LiveReading::Available(briefs[0].clone());
        let briefs = LiveReading::Available(briefs);
        let max = u64::MAX;
        let facts = week_facts(&briefs, now);
        for what in ["Answered 'expected activity'", "Answers refused as malformed", "Cases that would close on the model's answer (trial)"] {
            assert!(facts.iter().any(|f| f.what == what && matches!(f.value, Value::Count(n, _) if n == max)), "{what}: {facts:?}");
        }
        let said = read_answers(&[("needs_review".into(), max), ("suspicious".into(), 1)], 0);
        assert!(said.contains("It called 1 suspicious"), "{said}");
        let _ = ModelPage::live_from(&LiveInputs { health: &health, brief: &brief, briefs: &briefs, check: &LiveReading::Busy, now });

        // Codes with no words, whose counts together pass the largest u64, are one row that stops there.
        let rows = json!({"unknown_a": max, "unknown_b": 1});
        let counts = json!({"asked": 1, "would_clear": 0, "passed_on": 1, "not_asked": rows, "refused": rows});
        let health = json!({"generated_at": now - 10.0, "model": "configured_models",
            "review_front": {"mode": "trial", "state": "on", "today": counts, "since_start": counts}});
        let health = LiveReading::Available(Overview::from_health(&health, now));
        let page = ModelPage::live_from(&LiveInputs { health: &health, brief: &brief, briefs: &briefs, check: &LiveReading::Busy, now });
        for part in &page.parts[2..] {
            let row = &part.lines[0];
            let (_, groups) = row.fold.as_ref().unwrap();
            assert_eq!(groups.iter().map(|g| g.title.as_str()).collect::<Vec<_>>(), ["Today", "Since the manager started"], "{}", part.key);
            for g in groups {
                let others: Vec<&Value> = g.facts.iter().filter(|f| f.what == "Another reason").map(|f| &f.value).collect();
                assert!(matches!(others[..], [Value::Count(n, _)] if *n == max), "{} {}: {:?}", part.key, g.title, g.facts);
            }
            assert_eq!(row.codes, ["The manager's codes for the other reasons: unknown_a, unknown_b."], "{}", part.key);
        }
    }

    /// Wave 18D: which answer is most is exact however large the counts are, in the sentence and in
    /// the word of the part.
    #[test]
    fn the_answer_given_most_is_exact_for_absurd_counts() {
        let now = 1_700_000_200.0;
        let max = u64::MAX;
        let half = 1u64 << 63;
        let mostly = "Mostly 'needs a look'";
        let mix = "A mix of answers";
        // expected_activity, needs_review, suspicious, insufficient_evidence; the sentence's start; the word.
        for (counts, starts, word) in [
            ([0, max, 1, 0], mostly, "Mostly needs a look"),
            ([0, max, 0, 0], mostly, "Mostly needs a look"),
            ([max - half, half, 0, 0], mostly, "Mostly needs a look"),
            ([0, 3, 2, 0], mostly, "Mostly needs a look"),
            // Exactly half is not most.
            ([max, max, 0, 0], mix, "Answering"),
            ([half, half, 0, 0], mix, "Answering"),
            ([2, 2, 0, 0], mix, "Answering"),
            ([max, max, max, max], mix, "Some suspicious"),
            ([max, 0, 0, 1], "Mostly 'expected activity'", "Answering"),
            ([1, 0, 0, max], "Mostly 'could not be judged'", "Answering"),
            ([1, 0, max, 0], "Mostly 'suspicious'", "Some suspicious"),
            ([0, 0, 0, 0], "No answers yet", "No answers yet"),
        ] {
            let d: Vec<(String, u64)> = DISPOSITIONS.iter().zip(counts).map(|((k, _), n)| ((*k).to_owned(), n)).collect();
            let said = read_answers(&d, 0);
            assert!(said.starts_with(starts), "{counts:?}: {said}");
            let by: serde_json::Map<String, Json> = d.into_iter().map(|(k, n)| (k, json!(n))).collect();
            let health = json!({"generated_at": now - 10.0, "model": "configured_models", "review": {"state": "active",
                "today": {"by_outcome": {"verdict": 1, "invalid_answer": 0, "timeout": 0, "transport_error": 0, "contract_unsupported": 0},
                          "verdicts_by_disposition": by}}});
            let health = LiveReading::Available(Overview::from_health(&health, now));
            let page = ModelPage::live_from(&LiveInputs { health: &health, brief: &LiveReading::Busy, briefs: &LiveReading::Busy, check: &LiveReading::Busy, now });
            let part = &page.parts[2];
            assert_eq!(part.word, word, "{counts:?}");
            assert!(part.sentence.starts_with(starts), "{counts:?}: {}", part.sentence);
        }
    }

    fn week_facts_named(r: &LiveReading<Vec<Json>>, now: f64) -> Vec<(String, String)> {
        week_facts(r, now)
            .into_iter()
            .map(|f| (f.what, if let Value::NotKnown(w) = f.value { w } else { String::new() }))
            .collect()
    }

    #[test]
    fn the_readers_default_briefs_answer_from_the_newest_brief_alone() {
        use crate::live::LiveSource as _;
        struct Only(LiveReading<Json>);
        impl crate::live::LiveSource for Only {
            fn health(&self) -> LiveReading<Json> {
                LiveReading::Busy
            }
            fn cases(&self, _: &crate::live::LiveCaseQuery) -> LiveReading<crate::live::LiveCasePage> {
                LiveReading::Busy
            }
            fn case(&self, _: &str) -> LiveReading<Option<crate::live::LiveCase>> {
                LiveReading::Busy
            }
            fn notifications(&self, _: &crate::live::LiveNotificationQuery) -> LiveReading<crate::live::LiveNotifications> {
                LiveReading::Busy
            }
            fn source(&self) -> LiveReading<crate::live::LiveSourceReport> {
                LiveReading::Busy
            }
            fn brief(&self) -> LiveReading<Json> {
                self.0.clone()
            }
        }
        assert_eq!(Only(LiveReading::Available(json!({"a": 1}))).briefs(7), LiveReading::Available(vec![json!({"a": 1})]));
        assert_eq!(Only(LiveReading::Available(json!({"a": 1}))).briefs(0), LiveReading::Available(vec![]));
        assert_eq!(Only(LiveReading::Busy).briefs(7), LiveReading::Busy);
        // A reader with no brief at all keeps its code: not supplied.
        struct Bare;
        impl crate::live::LiveSource for Bare {
            fn health(&self) -> LiveReading<Json> {
                LiveReading::Busy
            }
            fn cases(&self, _: &crate::live::LiveCaseQuery) -> LiveReading<crate::live::LiveCasePage> {
                LiveReading::Busy
            }
            fn case(&self, _: &str) -> LiveReading<Option<crate::live::LiveCase>> {
                LiveReading::Busy
            }
            fn notifications(&self, _: &crate::live::LiveNotificationQuery) -> LiveReading<crate::live::LiveNotifications> {
                LiveReading::Busy
            }
            fn source(&self) -> LiveReading<crate::live::LiveSourceReport> {
                LiveReading::Busy
            }
        }
        assert_eq!(Bare.briefs(7), LiveReading::Unavailable("brief_not_supplied"));
    }

    #[test]
    fn the_reading_sentence_follows_the_numbers() {
        let d = |e, n, s, i| vec![("expected_activity".to_owned(), e), ("needs_review".to_owned(), n), ("suspicious".to_owned(), s), ("insufficient_evidence".to_owned(), i)];
        assert!(read_answers(&d(1, 9, 0, 2), 0).starts_with("Mostly 'needs a look': the model is leaving most cases to you."));
        assert!(read_answers(&d(7, 3, 1, 1), 0).contains("Mostly 'expected activity'") && read_answers(&d(7, 3, 1, 1), 0).contains("It called 1 suspicious"));
        assert_eq!(read_answers(&d(0, 0, 0, 0), 0), "No answers yet, so there is nothing to read in them.");
        assert!(read_answers(&d(3, 3, 0, 3), 2).ends_with("2 answers were refused as malformed."));
    }
}
