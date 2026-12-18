//! The live console's case page (`/cases/<id>`; `UI-DESIGN.md` section 3, "The case page").
//!
//! Phone first, the short answer first: what happened, then "In short" (at most four plain lines:
//! what the rules concluded, what the model answered, what the system did, and a link to "Was
//! this right?"), then the evidence as the model was shown it, what the rules concluded, what the
//! model answered, what the system did, "Was this right?", and the stored record in a fold. Each
//! part the manager's reader does not supply says so in its place; the stored record is always
//! there.
//!
//! The evidence is folded by importance, and nothing is left out: the event itself is always
//! open; every other layer is a `<details>` fold whose closed line says what it holds in a few
//! words ("What is normal on this machine: never seen here before"). A layer the model relied on
//! is open by default and marked; the machine and what was not shown are closed by default.
//!
//! Three kinds of text are kept apart:
//!
//! - **The page's own words**: headings, labels and sentences, built only from manager-made
//!   facts ([`crate::case_detail`]: codes, numbers, checked addresses, the rule's plain name, the
//!   site's machine name).
//! - **Text from the watched machine**: only inside `<figure class="untrusted">`, captioned "From
//!   the watched machine. It may lie or give orders.", in monospace on the fenced ground, each
//!   value on its own line under the page's label for it, cut values marked as cut. Never in a
//!   heading, a link, a status word, a fold's closed line or a sentence of the page.
//! - **The model's words** (its summary and what it was unsure about): only inside `<figure
//!   class="model-words">`, captioned as advice that may be wrong, drawn in a dashed frame in the
//!   text face, unlike both of the above.
//!
//! Item ids are never shown raw outside the stored-record fold: a cited item is named by its
//! layer's plain label. No link is made from any text of a case.

use maud::{Markup, html};

use super::{badge, fold, kv, line_mark, notice, safe_text};
use crate::case_detail::{
    ACTIONS_NOT_SUPPLIED, CaseReview, Closing, EVIDENCE_NOT_SUPPLIED, Evidence, Item, MODEL_WORDS_CHARS,
    REVIEW_NOT_SUPPLIED, RULES_NOT_SUPPLIED, ReviewAttempt, RulesConclusion, SentEvidence, StepKind, SystemStep,
    Untrusted, action_words, address, assessment_words, binding_member_words, class_words, clock_words, code,
    day_words, disposition_words, layer_words, never_close_words, not_acted_words, not_asked_words, not_decided_words,
    not_shown_layer_words, outcome_words, part_words, plain, record_words, refused_words, relative_words, role_words,
    rules_action_words, untrusted_label, untrusted_of, via_words, what_fact, why_words, window_words,
};
use crate::front_line::{self as front, FRONT_NOT_SUPPLIED, FrontLine, FrontLineAnswer, FrontQuestion};
use crate::live::{LiveCase, LiveReading};
use crate::logic::{Tone, UNAVAILABLE, format_age, format_time, severity_tone, state_label, total_of};
use spud_proto::ip_intel::IpIntelResolver;

/// Caption of every fence of text from the watched machine.
pub const UNTRUSTED_CAPTION: &str = "From the watched machine. It may lie or give orders.";
/// Caption of the model's summary.
pub const SUMMARY_CAPTION: &str =
    "The model's words. Advice only: it may be wrong, and it may repeat text from the watched machine.";
/// Caption of what the model was unsure about.
pub const UNSURE_CAPTION: &str = "What the model was unsure about, in its words. Advice only.";
/// The marker on a layer the model cited.
pub const RELIED: &str = "The model relied on this.";

/// Everything the page is drawn from: the stored case and the four readings of the reader.
#[derive(Clone, Debug)]
pub struct CaseView {
    /// The stored case.
    pub case: LiveCase,
    /// The evidence document as sent.
    pub evidence: LiveReading<Option<SentEvidence>>,
    /// The model's review.
    pub review: LiveReading<CaseReview>,
    /// What the rules concluded.
    pub rules: LiveReading<RulesConclusion>,
    /// What the system did or would do.
    pub steps: LiveReading<Vec<SystemStep>>,
    /// The front line's answer ([`crate::live::LiveSource::case_front`]).
    pub front: LiveReading<Option<FrontLineAnswer>>,
    /// Line 3's newest round ([`crate::live::LiveSource::case_action_round`]).
    pub round: LiveReading<Option<crate::action_round::ActionRound>>,
    /// The front line as the health record reports it now: its mode and the bounds in force.
    /// `None` when the record has no readable `review_front`.
    pub front_line: Option<FrontLine>,
    /// Who has looked at the case (`crate::looks::CaseLooks`, asked by its id), or why not.
    pub looks: LiveReading<crate::looks::CaseLooks>,
    /// The console's clock.
    pub now: f64,
}

/// A reading as the page needs it.
enum Got<'a, T> {
    Have(&'a T),
    NotSupplied,
    Busy,
    Unreadable(&'static str),
}

fn got<'a, T>(reading: &'a LiveReading<T>, not_supplied: &str) -> Got<'a, T> {
    match reading {
        LiveReading::Available(v) => Got::Have(v),
        LiveReading::Busy => Got::Busy,
        LiveReading::Unavailable(c) if *c == not_supplied => Got::NotSupplied,
        LiveReading::Unavailable(c) => Got::Unreadable(c),
    }
}

/// The evidence as the page can show it.
enum Shown {
    Doc(Box<Evidence>),
    NoneBuilt,
    Mismatch,
    Refused(&'static str),
    NotSupplied,
    Busy,
    Unreadable(&'static str),
}

impl Shown {
    fn of(reading: &LiveReading<Option<SentEvidence>>) -> Self {
        match got(reading, EVIDENCE_NOT_SUPPLIED) {
            Got::Have(Some(sent)) if !sent.digest_verified => Shown::Mismatch,
            Got::Have(Some(sent)) => match Evidence::read(&sent.document) {
                Ok(doc) => Shown::Doc(Box::new(doc)),
                Err(code) => Shown::Refused(code),
            },
            Got::Have(None) => Shown::NoneBuilt,
            Got::NotSupplied => Shown::NotSupplied,
            Got::Busy => Shown::Busy,
            Got::Unreadable(code) => Shown::Unreadable(code),
        }
    }
    fn doc(&self) -> Option<&Evidence> {
        match self {
            Shown::Doc(d) => Some(d),
            _ => None,
        }
    }
}

fn busy(what: &str) -> Markup {
    notice(
        Tone::Warn,
        "Store busy.",
        &format!("The manager was writing, and this page does not wait for it. {what} not shown. Reload in a moment."),
    )
}

fn unreadable(what: &str, code: &str) -> Markup {
    html! {
        (notice(Tone::Unknown, &format!("{what}: unknown."), &format!("It {}.", crate::live::not_read_words(code))))
        p.fine { "Code: " code { (code) } }
    }
}

fn not_supplied(sentence: &str) -> Markup {
    html! { p.case-say.not-supplied { (line_mark(Tone::Unknown)) (sentence) } }
}

/// A section of the page: a reading panel with its heading.
fn part(key: &str, title: &str, body: Markup) -> Markup {
    html! {
        section.card.case-part id={ "case-" (key) } aria-labelledby={ "case-" (key) "-h" } {
            h2 id={ "case-" (key) "-h" } { (title) }
            (body)
        }
    }
}

fn status(tone: Tone, words: &str) -> Markup {
    html! { span class={ "status " (tone.class()) } { (line_mark(tone)) (words) } }
}

fn lower_first(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_lowercase().chain(c).collect(),
        None => String::new(),
    }
}

fn sentence(s: &str) -> String {
    let s = s.trim_end();
    if s.ends_with(['.', '!', '?']) { s.to_owned() } else { format!("{s}.") }
}

fn class_label(code: &str) -> String {
    class_words(code).unwrap_or_else(|| "A way of closing this console has no words for".to_owned())
}

fn join_and(parts: &[String]) -> String {
    match parts {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// A whole number with its thousands separated: 1,290.
pub fn number(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn counted(n: u64, one: &str, many: &str) -> String {
    format!("{} {}", number(n), if n == 1 { one } else { many })
}

// ------------------------------------------------------------------------------- the page

/// The page body.
pub fn render(v: &CaseView) -> Markup {
    render_with(v, None)
}

/// The page body, with `answer` in place of the "Was this right?" part when given (the phone
/// console's answer forms, `views::phone::answer_part`).
pub fn render_with(v: &CaseView, answer: Option<Markup>) -> Markup {
    render_with_sections(v, answer, html! {})
}

/// [`render_with`], with the opt-in `sections` ([`crate::case_sections`]) before the stored
/// record. Empty sections add no byte. Addresses are placed with the built-in tables only.
pub fn render_with_sections(v: &CaseView, answer: Option<Markup>, sections: Markup) -> Markup {
    render_with_intel(v, answer, sections, &IpIntelResolver::builtin_only())
}

/// [`render_with_sections`], with the console's offline IP intelligence (`Views::ip_intel`):
/// the network evidence and the network layer place each address with it.
pub fn render_with_intel(v: &CaseView, answer: Option<Markup>, sections: Markup, intel: &IpIntelResolver) -> Markup {
    let shown = Shown::of(&v.evidence);
    let review = got(&v.review, REVIEW_NOT_SUPPLIED);
    let cited: &[String] = match review {
        Got::Have(CaseReview::Asked(r)) => r.answer.as_ref().map_or(&[][..], |a| &a.cited[..]),
        _ => &[],
    };
    html! {
        // Never folded: a stored body that did not match its digest.
        @if !v.case.digest_verified { (notice(Tone::Bad, "Not verified.", "The stored body did not match its digest.")) }
        (what_happened(v, &shown))
        (short_part(v, &shown, &review))
        (evidence_part(&shown, cited, front_document(&v.evidence), intel))
        (network_part(v, &shown, intel))
        (rules_part(v, shown.doc()))
        (model_part(v, &review, shown.doc()))
        @if proposes_containment(&review) { (super::approval_helper::folded()) }
        (did_part(v))
        (looks_part(v))
        @if let Some(a) = answer { (a) } @else { (answer_part()) }
        (sections)
        (record_fold(v, &review, shown.doc()))
        p.fine { a href="/case-list" { "Back to the case list" } }
    }
}

// ---------------------------------------------------------------------- 1. what happened

/// The model's answer shown on the page proposes a containment: something a person would have to
/// ask a node for and approve there.
fn proposes_containment(review: &Got<'_, CaseReview>) -> bool {
    let Got::Have(CaseReview::Asked(a)) = review else { return false };
    let proposed = a.answer.as_ref().and_then(|answer| answer.proposed_action.as_deref());
    matches!(proposed, Some("block_address" | "restrict_guest" | "isolate_guest"))
}

/// The parts this manager does not supply, in words.
pub fn missing(v: &CaseView) -> Vec<String> {
    let mut out = Vec::new();
    if matches!(got(&v.evidence, EVIDENCE_NOT_SUPPLIED), Got::NotSupplied) {
        out.push("the evidence the model was shown".to_owned());
    }
    if matches!(got(&v.review, REVIEW_NOT_SUPPLIED), Got::NotSupplied) {
        out.push("the model's answer".to_owned());
    }
    if matches!(got(&v.rules, RULES_NOT_SUPPLIED), Got::NotSupplied) {
        out.push("what the rules concluded".to_owned());
    }
    if matches!(got(&v.steps, ACTIONS_NOT_SUPPLIED), Got::NotSupplied) {
        out.push("what the system did".to_owned());
    }
    if matches!(got(&v.front, FRONT_NOT_SUPPLIED), Got::NotSupplied) {
        out.push("the front line's answer".to_owned());
    }
    out
}

fn happened(d: &Evidence) -> String {
    let rule = d.seed.rule();
    let says = rule.says.map_or_else(|| "A rule fired that this page cannot name.".to_owned(), |s| sentence(&s));
    let place = match (d.machine.name.as_deref(), d.machine.role.as_deref().and_then(role_words)) {
        (Some("network"), _) => "On the network".to_owned(),
        (Some("unnamed"), _) => "On a machine your site file does not name".to_owned(),
        (Some(name), Some(role)) => format!("On {name}, {role}"),
        (Some(name), None) => format!("On {name}"),
        (None, _) => "On a machine the evidence does not name".to_owned(),
    };
    let when = d.seed.time.as_ref().map(|t| format!(", at {t}")).unwrap_or_default();
    format!("{says} {place}{when}.")
}

/// What a case was, for a check card on Today: the sentence "What happened" opens with when the
/// manager built the evidence (the rule's plain words, the machine's site name and role, the
/// time), else a sentence from the stored case (severity, where it came from, its age) and the
/// machine the alert names, which is the watched machine's own text and is shown fenced by the
/// caller. Bounded and made safe.
pub fn card_summary(v: &CaseView) -> (String, Option<String>) {
    let shown = Shown::of(&v.evidence);
    if let Some(d) = shown.doc() {
        return (safe_text(&happened(d), 240), None);
    }
    let severity = v
        .case
        .severity
        .as_deref()
        .map_or_else(|| "case of unknown severity".to_owned(), |s| format!("{} case", safe_text(s, 16)));
    let from = match v.case.input {
        "agents" => "the sensors",
        "alerts" => "the imported alert file",
        "flow" => "the network sensor",
        other => other_input_words(other),
    };
    let sentence = format!(
        "A {severity} from {from}, stored {}. Open the case for what it says.",
        format_age(v.case.created.map(|c| v.now - c))
    );
    let machine = v.case.fields.iter().find(|(k, _)| *k == "Machine").map(|(_, m)| safe_text(m, 64));
    (sentence, machine)
}

fn other_input_words(input: &str) -> &'static str {
    match input {
        "unifi" => "the router input",
        "truenas" => "the storage input",
        "netsensor" => "the network sensor",
        "gateway_settings" => "router settings drift",
        "dns_counters" => "the DNS counter monitor",
        _ => "another input",
    }
}

/// How the case stands, from the most direct reading there is.
fn standing(v: &CaseView, doc: Option<&Evidence>) -> (Tone, String) {
    if let Got::Have(steps) = got(&v.steps, ACTIONS_NOT_SUPPLIED) {
        let closed = |real: bool| {
            steps.iter().rev().find_map(|s| match &s.kind {
                StepKind::Closed(c) if s.for_real == real => Some(c.clone()),
                _ => None,
            })
        };
        if let Some(c) = closed(true) {
            return (Tone::Ok, format!("Closed: {}", lower_first(&class_label(&c))));
        }
        if let Some(c) = closed(false) {
            return (Tone::Info, format!("Open. Would close in trial: {}", lower_first(&class_label(&c))));
        }
        if steps.iter().any(|s| s.kind == StepKind::KeptOpen) {
            return (Tone::Warn, "Open, kept for you".to_owned());
        }
    }
    let rules = match got(&v.rules, RULES_NOT_SUPPLIED) {
        Got::Have(r) => Some(r.closing.clone()),
        _ => doc.and_then(|d| d.layer("rules_context")).and_then(|l| l.message.as_ref()).and_then(|m| {
            match m.get("closing").and_then(|c| c.as_str()) {
                Some("would_close") => code(m.get("class")).map(Closing::WouldClose),
                Some("stays_open") => Some(Closing::StaysOpen),
                _ => None,
            }
        }),
    };
    match rules {
        Some(Closing::WouldClose(c)) => {
            (Tone::Info, format!("Open. The rules would close it: {}", lower_first(&class_label(&c))))
        }
        Some(Closing::StaysOpen) => (Tone::Warn, "Open, kept for you".to_owned()),
        Some(Closing::NotDecided(_)) => (Tone::Unknown, "Open, not decided yet".to_owned()),
        None => (Tone::Unknown, format!("Stored as: {}", lower_first(state_label(&v.case.state)))),
    }
}

fn what_happened(v: &CaseView, shown: &Shown) -> Markup {
    let doc = shown.doc();
    let (tone, stands) = standing(v, doc);
    let severity = doc
        .and_then(|d| d.seed.severity.clone())
        .or_else(|| v.case.severity.as_deref().map(|s| safe_text(s, 16)))
        .unwrap_or_else(|| UNAVAILABLE.to_owned());
    let missing = missing(v);
    part(
        "what",
        "What happened",
        html! {
            @match shown {
                Shown::Doc(d) => p.case-say { (happened(d)) },
                Shown::NoneBuilt => p.case-say {
                    "No evidence was built for this case, so this page cannot say it in its own words. What the alert says is in the stored record at the end."
                },
                Shown::Busy => p.case-say {
                    "The manager store was busy while reading this case's evidence. Reload in a moment; the stored record is at the end."
                },
                Shown::NotSupplied => p.case-say {
                    "This manager does not supply structured evidence for this case. What the alert says is in the stored record at the end."
                },
                Shown::Mismatch => p.case-say {
                    "The structured evidence did not match the stored case digest, so it was withheld. Inspect the stored record at the end."
                },
                Shown::Refused(_) => p.case-say {
                    "The structured evidence did not pass this console's checks, so it was withheld. Inspect the stored record at the end."
                },
                Shown::Unreadable(code) => p.case-say {
                    "This case's structured evidence " (crate::live::not_read_words(code)) ". What the alert says is in the stored record at the end."
                },
            }
            p.case-stand {
                (status(tone, &stands)) " · "
                span class={ "sev " (severity_tone(Some(&severity)).class()) } { "Severity " (severity) }
                @if doc.is_none() { " · stored " (format_age(v.case.created.map(|c| v.now - c))) }
            }
            @if v.case.result_status.as_deref() == Some("incomplete") && v.case.result_reason.as_deref() == Some("shadow_no_model") {
                p.fine { "The shadow manager recorded an incomplete outcome. Model reviews are recorded separately." }
            }
            @if !missing.is_empty() {
                p.fine.case-missing { "This manager does not supply yet: " (join_and(&missing)) "." }
            }
        },
    )
}

// ---------------------------------------------------------------------- 1b. in short

/// The heading of the short answer.
pub const IN_SHORT: &str = "In short";
/// Lines "In short" holds, at most: the rules, the front line (when the reader supplies it), the
/// model, the big model (only when it was asked about the case), the system, and the link to "Was
/// this right?".
pub const MAX_SHORT_LINES: usize = 6;

/// An action in a few words, as a verb, for "In short" (the full words are in the parts below).
fn action_short(code: &str) -> &'static str {
    match code {
        "block_address" => "block one outside address",
        "restrict_guest" => "restrict one virtual machine's network",
        "isolate_guest" => "isolate one virtual machine",
        "collect_evidence" => "collect read-only evidence",
        "exact_undo_fix" => "apply a fix with an exact undo (recorded only)",
        _ => "take an action this console has no words for",
    }
}

/// What the rules concluded, in one sentence with the main reason.
fn rules_short(v: &CaseView, doc: Option<&Evidence>) -> (Tone, String) {
    match got(&v.rules, RULES_NOT_SUPPLIED) {
        Got::Have(r) => match &r.closing {
            Closing::WouldClose(c) => {
                (Tone::Info, format!("The rules would close it: {}.", lower_first(&class_label(c))))
            }
            Closing::StaysOpen => {
                // The main reason only; every reason is listed in the rules' own part below.
                match r.never_close.first().map(|c| {
                    crate::case_detail::never_close_short(c)
                        .map_or_else(|| "for a reason this console has no words for".to_owned(), |w| lower_first(&w))
                }) {
                    None => (Tone::Warn, "The rules keep it open for you.".to_owned()),
                    Some(f) => (Tone::Warn, format!("The rules keep it open: {}.", f.trim_end_matches('.'))),
                }
            }
            Closing::NotDecided(c) => {
                (Tone::Unknown, format!("The rules have not decided yet. {}", not_decided_words(c)))
            }
        },
        Got::NotSupplied => {
            let told = doc
                .and_then(|d| d.layer("rules_context"))
                .and_then(obj)
                .and_then(|m| m.get("closing"))
                .and_then(|c| c.as_str());
            match told {
                Some("would_close") => (
                    Tone::Unknown,
                    "What the rules concluded: not supplied by this manager. The model was told they would close it."
                        .to_owned(),
                ),
                Some("stays_open") => (
                    Tone::Unknown,
                    "What the rules concluded: not supplied by this manager. The model was told they keep it open."
                        .to_owned(),
                ),
                _ => (Tone::Unknown, "What the rules concluded: not supplied by this manager.".to_owned()),
            }
        }
        Got::Busy => (Tone::Warn, "What the rules concluded: not read, the store was busy.".to_owned()),
        Got::Unreadable(c) => (Tone::Unknown, format!("What the rules concluded: {}.", crate::live::not_read_words(c))),
    }
}

/// How "In short" opens an answer given as advice.
pub const ADVICE_SHORT: &str = "Second line (advice, no power): ";

/// The plain sentence of an advice answer in the model's part.
pub const ADVICE_SAY: &str = "This model has not passed its check. Its answer is advice with no power: it cannot close the case or carry out an action.";

/// Why an advice answer was asked, as a few words after it ("" when not said).
fn via_short(a: &ReviewAttempt) -> String {
    match a.via.as_deref() {
        None => String::new(),
        Some(v) => {
            format!(" Asked because {}.", via_words(v).map_or("of a reason this console has no words for", |(w, _)| w))
        }
    }
}

/// What the model answered: its verdict, how sure, and its proposal, if any.
fn model_short(review: &Got<'_, CaseReview>) -> (Tone, String) {
    match review {
        Got::Have(CaseReview::Asked(a)) => match &a.answer {
            Some(ans) => {
                let (tone, word) = disposition_words(&ans.disposition);
                let sure = match ans.confidence.as_deref() {
                    Some("low") => ", not very sure",
                    Some("medium") => ", fairly sure",
                    Some("high") => ", very sure",
                    _ => "",
                };
                let held = if ans.abstain { " It held back from deciding." } else { "" };
                let proposal = match ans.proposed_action.as_deref().filter(|p| *p != "none") {
                    None => " It proposed no action.".to_owned(),
                    Some(p) => format!(" It proposed to {}; a proposal performs nothing.", action_short(p)),
                };
                if a.advice {
                    return (
                        tone,
                        format!("{ADVICE_SHORT}{}{sure}.{held}{proposal}{}", lower_first(word), via_short(a)),
                    );
                }
                (tone, format!("The model: {}{sure}.{held}{proposal}", lower_first(word)))
            }
            None if a.advice => (Tone::Warn, format!("{ADVICE_SHORT}no usable answer.{}", via_short(a))),
            None => (
                Tone::Warn,
                "The model gave no usable answer. The rules proceed without a verdict from this call.".to_owned(),
            ),
        },
        Got::Have(CaseReview::Waiting) => {
            (Tone::Info, "The model has not answered yet: the case waits for its turn.".to_owned())
        }
        Got::Have(CaseReview::NotAsked(code)) => {
            (Tone::Unknown, format!("The model was not asked: {}.", not_asked_short(code)))
        }
        Got::NotSupplied => (Tone::Unknown, "The model's answer: not supplied by this manager.".to_owned()),
        Got::Busy => (Tone::Warn, "The model's answer: not read, the store was busy.".to_owned()),
        Got::Unreadable(c) => (Tone::Unknown, format!("The model's answer: {}.", crate::live::not_read_words(c))),
    }
}

/// Why a case was not asked, in a few words (the full sentence is in the model's part below).
fn not_asked_short(code: &str) -> &'static str {
    match code {
        "kind_not_built" => "it is not shown this kind of case yet",
        "review_off" => "model review is off",
        "budget_closed" => "it waited too long for a turn",
        "flow_alert" => "flow alerts are never asked about",
        "closed_before_review" => "the rules closed it first",
        "evidence_over_budget" => "the evidence was too long",
        "invalid_event_fields"
        | "invalid_event"
        | "invalid_timestamp"
        | "invalid_severity"
        | "event_size_limit"
        | "invalid_case_evidence"
        | "other" => "its evidence was refused",
        "appliance_projector_not_qualified" => "this kind of evidence is not checked yet",
        _ => "for a reason this console has no words for",
    }
}

/// The front line is in trial (records only) as far as this page knows: a mode not reported is
/// trial, never clearing.
fn front_in_trial(v: &CaseView) -> bool {
    v.front_line.as_ref().is_none_or(FrontLine::in_trial)
}

/// What the front line answered, in one line; `None` when the reader does not supply it (the
/// model part says so).
fn front_short(v: &CaseView) -> Option<(Tone, String)> {
    Some(match got(&v.front, FRONT_NOT_SUPPLIED) {
        Got::NotSupplied => return None,
        Got::Have(None) => (Tone::Unknown, "Front line: not asked.".to_owned()),
        Got::Have(Some(a)) => match (&a.not_asked, a.outcome.as_str()) {
            (Some(code), _) => (
                Tone::Unknown,
                format!("Front line: not asked: {}.", front::not_asked_short(code).unwrap_or("for another reason")),
            ),
            (None, "would_clear") if front_in_trial(v) => {
                (Tone::Info, "Front line: would have cleared it as expected (trial).".to_owned())
            }
            (None, "would_clear") => {
                (Tone::Ok, "Front line: called it expected, so the closing step may close it.".to_owned())
            }
            (None, "passed_on") => {
                let reason = front::reason_short(&a.reason);
                let words = match front::DISPOSITION_LABELS.iter().find(|(code, _)| *code == a.disposition.choice) {
                    Some((_, choice)) => format!("Front line: {}. Passed it on: {reason}.", lower_first(choice)),
                    None => format!("Front line: passed it on: {reason}."),
                };
                (Tone::Info, words)
            }
            (None, "refused") => (
                Tone::Warn,
                format!(
                    "Front line: could not answer: {}.",
                    front::refused_case_words(&a.reason).unwrap_or("for another reason")
                ),
            ),
            (None, "not_asked") => (Tone::Unknown, "Front line: not asked: for another reason.".to_owned()),
            (None, _) => (Tone::Unknown, "Front line: an answer this console has no words for.".to_owned()),
        },
        Got::Busy => (Tone::Warn, "Front line: not read, the store was busy.".to_owned()),
        Got::Unreadable(c) => (Tone::Unknown, format!("Front line: {}.", crate::live::not_read_words(c))),
    })
}

/// What the system did, in trial or for real.
fn did_short(v: &CaseView) -> (Tone, String) {
    let steps = match got(&v.steps, ACTIONS_NOT_SUPPLIED) {
        Got::Have(steps) => steps,
        Got::NotSupplied => return (Tone::Unknown, "What the system did: not supplied by this manager.".to_owned()),
        Got::Busy => return (Tone::Warn, "What the system did: not read, the store was busy.".to_owned()),
        Got::Unreadable(c) => {
            return (Tone::Unknown, format!("What the system did: {}.", crate::live::not_read_words(c)));
        }
    };
    if steps.is_empty() {
        return (Tone::Info, "The system has decided nothing yet, in trial or for real.".to_owned());
    }
    let phrase = |s: &SystemStep| match (&s.kind, s.for_real) {
        (StepKind::KeptOpen, true) => "kept it open for you".to_owned(),
        (StepKind::KeptOpen, false) => "would keep it open for you".to_owned(),
        (StepKind::Closed(c), true) => format!("closed it: {}", lower_first(&class_label(c))),
        (StepKind::Closed(c), false) => format!("would close it: {}", lower_first(&class_label(c))),
        (StepKind::Action(c), true) => format!("did this: {}", action_short(c)),
        (StepKind::Action(c), false) => format!("would {}", action_short(c)),
        (StepKind::Waiting(c), _) => format!("waits for your answer before it would {}", action_short(c)),
        (StepKind::NotActed(c, why), _) => format!("did not {}, because {}", action_short(c), not_acted_words(why)),
        (StepKind::NoAction, _) => "found no action to take".to_owned(),
    };
    let mut real: Vec<String> = Vec::new();
    let mut trial: Vec<String> = Vec::new();
    for s in steps.iter().take(12) {
        let list = if s.for_real { &mut real } else { &mut trial };
        let p = phrase(s);
        if !list.contains(&p) {
            list.push(p);
        }
    }
    let mut out = String::new();
    if !real.is_empty() {
        out.push_str(&format!("For real, the system {}.", join_and(&real)));
    }
    if !trial.is_empty() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&format!("In trial, it {}; nothing was done.", join_and(&trial)));
    }
    let tone = if real.is_empty() { Tone::Info } else { Tone::Warn };
    (tone, out)
}

fn short_line(tone: Tone, words: &str) -> Markup {
    html! { li class={ "short-line " (tone.class()) } { (line_mark(tone)) (words) } }
}

/// "In short": the conclusion first, in at most four plain lines, each with its drawn mark.
fn short_part(v: &CaseView, shown: &Shown, review: &Got<'_, CaseReview>) -> Markup {
    let (rt, rules) = rules_short(v, shown.doc());
    let (mt, mut model) = model_short(review);
    let (dt, did) = did_short(v);
    let mut front = front_short(v);
    // Neither model was asked, for the same reason: one line says it for both.
    if let (Got::Have(CaseReview::NotAsked(second)), Got::Have(Some(a))) = (review, got(&v.front, FRONT_NOT_SUPPLIED))
        && a.not_asked.as_deref() == Some(second.as_str())
    {
        front = None;
        model = format!("Neither model was asked: {}.", not_asked_short(second));
    }
    // Line 3, only when it took the case: a reader without it, or a case it never saw, adds no line.
    let big = match &v.round {
        LiveReading::Available(Some(r)) => Some(r.short()),
        _ => None,
    };
    part(
        "short",
        IN_SHORT,
        html! {
            ul.short-lines {
                (short_line(rt, &rules))
                @if let Some((ft, f)) = &front { (short_line(*ft, f)) }
                (short_line(mt, &model))
                @if let Some(b) = &big { (short_line(Tone::Info, b)) }
                (short_line(dt, &did))
                li.short-line.tone-info { (line_mark(Tone::Info)) a href="#case-answer" { "Was this right?" } }
            }
        },
    )
}

// ---------------------------------------------------------------------- 2. the evidence

/// The document kept is the one the front line was shown (no line 2 review kept one).
fn front_document(reading: &LiveReading<Option<SentEvidence>>) -> bool {
    matches!(reading, LiveReading::Available(Some(sent)) if sent.front_line)
}

/// Every address, port, connection, peer and owning process of the case, in a part of its own
/// ([`super::net_evidence`]): from the document when it was read, and from the stored record.
fn network_part(v: &CaseView, shown: &Shown, intel: &IpIntelResolver) -> Markup {
    let ev = super::net_evidence::gather(&v.case, shown.doc());
    super::net_evidence::case_part(&ev, intel)
}

fn evidence_part(shown: &Shown, cited: &[String], front_line: bool, intel: &IpIntelResolver) -> Markup {
    part(
        "evidence",
        "The evidence, as the model was shown it",
        html! {
            @match shown {
                Shown::Doc(d) => {
                    @if front_line { p.case-say { "This is what the front line was shown. No second-line review kept its own evidence for this case." } }
                    p.case-say { "Each part is one layer of what the model was shown, in the order it was shown. Tap a part to open it." }
                    (layers(d, cited, intel))
                }
                Shown::NoneBuilt => p.case-say { "No evidence was built for this case, so the model was shown nothing about it." },
                Shown::Mismatch => (notice(Tone::Bad, "Evidence not shown.", "The evidence kept for this case no longer matches its fingerprint, so it may have changed after it was sent. None of it is shown.")),
                Shown::Refused(code) => {
                    (notice(Tone::Unknown, "Evidence not shown.", "The evidence kept for this case could not be read as evidence version 2."))
                    p.fine { "Code: " code { (code) } }
                }
                Shown::NotSupplied => {
                    (not_supplied("This manager does not supply the evidence it shows the model yet."))
                    p.fine { "The stored record at the end has what the alert says." }
                }
                Shown::Busy => (busy("The evidence is")),
                Shown::Unreadable(code) => (unreadable("The evidence", code)),
            }
        },
    )
}

/// The ids of a cited item resolved to the layer's anchor and label. Ids the document does not
/// hold are counted, never shown.
fn relied_on(d: &Evidence, cited: &[String]) -> (Vec<String>, usize) {
    let mut names = Vec::new();
    let mut unknown = 0;
    for id in cited {
        match d.item(id) {
            Some(item) => {
                let key = if item.id == d.seed.id { "seed" } else { item.kind.as_str() };
                let name = layer_words(key).0.to_owned();
                if !names.contains(&name) {
                    names.push(name);
                }
            }
            None => unknown += 1,
        }
    }
    (names, unknown)
}

/// The event itself: always open, with its heading.
fn layer(key: &str, anchor: &str, relied: bool, body: Markup) -> Markup {
    let (label, what) = layer_words(key);
    html! {
        div.layer id=(anchor) {
            h3 { (label) }
            p.layer-what { (what) }
            @if relied { p.relied { (line_mark(Tone::Info)) (RELIED) } }
            (body)
        }
    }
}

/// Any other layer: a fold whose closed line names the layer and says in a few words what it
/// holds. A layer the model relied on is open by default.
fn layer_fold(key: &str, anchor: &str, relied: bool, short: &str, body: Markup) -> Markup {
    let (label, what) = layer_words(key);
    html! {
        details.fold.layer-fold id=(anchor) open[relied] {
            summary { span.layer-title { span.layer-name { (label) } span.layer-sum { ": " (short) } } }
            div.fold-body {
                p.layer-what { (what) }
                @if relied { p.relied { (line_mark(Tone::Info)) (RELIED) } }
                (body)
            }
        }
    }
}

fn layers(d: &Evidence, cited: &[String], intel: &IpIntelResolver) -> Markup {
    let relied = |item: &Item| cited.contains(&item.id);
    html! {
        (layer("seed", "layer-seed", relied(&d.seed), seed_body(&d.seed)))
        (layer_fold("machine", "layer-machine", false, &machine_short(d), machine_body(d)))
        @for (n, item) in d.layers.iter().enumerate() {
            @let known = matches!(item.kind.as_str(), "case_members" | "baseline_context" | "history_context" | "nearby_context" | "network_context" | "dns_context" | "explain_context" | "rules_context");
            @let anchor = if known { format!("layer-{}", item.kind) } else { format!("layer-other-{n}") };
            (layer_fold(if known { &item.kind } else { "other" }, &anchor, relied(item), &layer_short(item), layer_body_with(item, intel)))
        }
        (layer_fold("not_shown", "layer-not-shown", false, &not_shown_short(d), not_shown_body(d)))
    }
}

// The closed line of each fold: a few words from manager-made facts only (never the watched
// machine's text).

fn machine_short(d: &Evidence) -> String {
    let m = &d.machine;
    let mut out = match (m.name.as_deref(), m.role.as_deref().and_then(role_words)) {
        (Some("network"), _) => "the network".to_owned(),
        (Some("unnamed"), _) => "not named in your site file".to_owned(),
        (Some(name), Some(role)) => format!("{name}, {role}"),
        (Some(name), None) => name.to_owned(),
        (None, _) => "not named".to_owned(),
    };
    if m.protected == Some(true) {
        out.push_str(", protected");
    }
    out
}

fn not_shown_short(d: &Evidence) -> String {
    match d.not_shown.len() {
        0 => "nothing left out".to_owned(),
        n => format!("{} left out", counted(n as u64, "part", "parts")),
    }
}

/// The closed line of a layer of the document.
pub fn layer_short(item: &Item) -> String {
    let Some(m) = obj(item) else { return "could not be read".to_owned() };
    match item.kind.as_str() {
        "case_members" => match (num(m, "count"), num(m, "announced").filter(|a| *a > 0)) {
            (Some(n), Some(a)) => {
                format!("{}, {} covered by an announced change", counted(n, "event", "events"), number(a))
            }
            (Some(n), None) => counted(n, "event", "events"),
            (None, _) => "how many is not said".to_owned(),
        },
        "baseline_context" => {
            let same = m.get("same_combination").and_then(|v| v.as_object());
            let routine = same.and_then(|s| num(s, "routine")).filter(|r| *r > 0);
            match (same.and_then(|s| num(s, "seen")), routine) {
                (Some(0), _) => "never seen here before".to_owned(),
                (Some(n), Some(r)) => format!(
                    "seen {} here before, {} matching a routine binding",
                    counted(n, "time", "times"),
                    number(r)
                ),
                (Some(n), None) => format!("seen {} here before", counted(n, "time", "times")),
                (None, _) => "how often is not said".to_owned(),
            }
        }
        "history_context" => {
            let would = total_of(counts_of(m.get("would_close")).iter().map(|(_, n)| *n));
            match (num(m, "same_kind_here"), num(m, "stayed_open")) {
                (Some(0), _) => "no earlier case like it".to_owned(),
                (Some(n), Some(o)) if o == n => format!("{} earlier, all stayed open", number(n)),
                (Some(n), Some(o)) if would > 0 => {
                    format!("{} earlier: {} would have closed, {} stayed open", number(n), number(would), number(o))
                }
                (Some(n), Some(o)) => format!("{} earlier, {} stayed open", number(n), number(o)),
                (Some(n), None) => counted(n, "earlier case", "earlier cases"),
                (None, _) => "how many is not said".to_owned(),
            }
        }
        "nearby_context" => {
            let cases = m.get("other_cases").and_then(|v| v.as_array()).map_or(0, Vec::len) as u64;
            let logins = m.get("logins").and_then(|v| v.as_object()).and_then(|l| num(l, "accepted"));
            let first =
                if cases == 0 { "no other case".to_owned() } else { counted(cases, "other case", "other cases") };
            match logins {
                Some(n) => format!("{first}, {}", counted(n, "login", "logins")),
                None => first,
            }
        }
        "network_context" => {
            let total = total_of(counts_of(m.get("records")).iter().map(|(_, n)| *n));
            if total == 0 { "no network records".to_owned() } else { counted(total, "record", "records") }
        }
        "dns_context" => {
            let queries = num(m, "queries");
            let what = match (m.get("holder").and_then(|v| v.as_str()), queries) {
                (Some("not_listed"), _) | (_, Some(0)) => "no DNS queries in its window".to_owned(),
                (_, Some(n)) => counted(n, "DNS query", "DNS queries"),
                _ => "how many is not known".to_owned(),
            };
            if m.get("stale").and_then(|v| v.as_bool()) == Some(true) {
                format!("{what}, from a stale summary")
            } else {
                what
            }
        }
        "explain_context" => explain_short(m),
        "rules_context" => match m.get("closing").and_then(|v| v.as_str()) {
            Some("would_close") => "they would close it".to_owned(),
            Some("stays_open") => "they keep it open".to_owned(),
            _ => "not said".to_owned(),
        },
        _ => "this page cannot show it".to_owned(),
    }
}

/// Text from the watched machine: each value on its own line under the page's label, in a fence.
fn fence(values: &[Untrusted], non_ascii: u64) -> Markup {
    html! {
        @if !values.is_empty() {
            figure.untrusted {
                figcaption { (UNTRUSTED_CAPTION) }
                dl.ut-values {
                    @for u in values {
                        div.ut-row {
                            dt { (untrusted_label(&u.member)) @if let Some(n) = u.place { " " (n) } @if u.cut { span.cut-mark { ", cut short" } } }
                            dd { (u.text) }
                        }
                    }
                }
                @if non_ascii > 0 {
                    p.fine { (counted(non_ascii, "character that was not a plain letter, digit or sign is", "characters that were not plain letters, digits or signs are")) " shown as ?." }
                }
                @if super::any_replaced(values.iter().map(|u| u.text.as_str())) {
                    p.fine { (super::REPLACED_NOTE) }
                }
            }
        }
    }
}

/// The model's own words, in their frame.
fn model_words(caption: &str, lines: &[String]) -> Markup {
    html! {
        @if !lines.is_empty() {
            figure.model-words {
                figcaption { (caption) }
                @if let [one] = lines { p { (safe_text(one, MODEL_WORDS_CHARS)) } }
                @else { ul { @for l in lines.iter().take(4) { li { (safe_text(l, MODEL_WORDS_CHARS)) } } } }
                @if lines.iter().take(4).any(|l| super::any_replaced([safe_text(l, MODEL_WORDS_CHARS).as_str()])) {
                    p.fine { (super::REPLACED_NOTE) }
                }
            }
        }
    }
}

fn facts(rows: Vec<(&str, String)>) -> Markup {
    html! { @if !rows.is_empty() { dl.ev-facts { @for (k, v) in rows { div { dt { (k) } dd { (v) } } } } } }
}

/// The order the seed's facts are shown in; others follow by name.
const WHAT_ORDER: [&str; 12] = [
    "outcome",
    "program",
    "change",
    "group",
    "decoder",
    "type",
    "method",
    "source_address",
    "address_outside",
    "address",
    "source",
    "writer_verified",
];

fn seed_body(seed: &Item) -> Markup {
    let rule = seed.rule();
    let mut rows: Vec<(&str, String)> = Vec::new();
    let mut named = rule.says.clone().map_or_else(|| "not named".to_owned(), |s| sentence(&s));
    match (rule.id.as_deref(), rule.level) {
        (Some(id), Some(l)) => named.push_str(&format!(" (rule {id}, level {l})")),
        (Some(id), None) => named.push_str(&format!(" (rule {id})")),
        _ => {}
    }
    rows.push(("Rule", named));
    let mut omitted = false;
    if let Some(what) = seed.what() {
        let mut keys: Vec<&String> = what.keys().collect();
        keys.sort_by_key(|k| (WHAT_ORDER.iter().position(|o| o == k).unwrap_or(WHAT_ORDER.len()), (*k).clone()));
        for k in keys {
            if k == "text_omitted" {
                omitted = what.get(k).and_then(|v| v.as_bool()) == Some(true);
                continue;
            }
            if let Some((label, value)) = what.get(k).and_then(|v| what_fact(k, v)) {
                rows.push((label, value));
            }
        }
    }
    let text = seed.untrusted();
    html! {
        (facts(rows))
        (fence(&text, seed.non_ascii))
        @if omitted { p { "The sensor sent no text for this event." } }
        @else if text.is_empty() { p { "No text from the watched machine is shown for this kind of event." } }
    }
}

fn yes_no(b: Option<bool>, yes: &str, no: &str) -> String {
    match b {
        Some(true) => yes.to_owned(),
        Some(false) => no.to_owned(),
        None => "not said".to_owned(),
    }
}

fn machine_body(d: &Evidence) -> Markup {
    let m = &d.machine;
    let role = match m.role.as_deref() {
        Some(r) => role_words(r).map_or_else(|| "a role this console has no words for".to_owned(), str::to_owned),
        None => "not given by the site file".to_owned(),
    };
    facts(vec![
        ("Name", m.name.clone().unwrap_or_else(|| "not named".to_owned())),
        ("Role", role),
        ("Protected", yes_no(m.protected, "yes: a case here is never closed by itself", "no")),
        ("Could be contained", yes_no(m.containment_eligible, "yes, if the response rules allow it", "no")),
    ])
}

fn obj(item: &Item) -> Option<&serde_json::Map<String, serde_json::Value>> {
    item.message.as_ref()
}

fn num(m: &serde_json::Map<String, serde_json::Value>, k: &str) -> Option<u64> {
    m.get(k).and_then(serde_json::Value::as_u64)
}

#[cfg(test)]
fn layer_body(item: &Item) -> Markup {
    layer_body_with(item, &IpIntelResolver::builtin_only())
}

fn layer_body_with(item: &Item, intel: &IpIntelResolver) -> Markup {
    let Some(m) = obj(item) else {
        return html! { p { (line_mark(Tone::Unknown)) "This part could not be read." } };
    };
    match item.kind.as_str() {
        "case_members" => members_body(m, item.cut),
        "baseline_context" => baseline_body(m, item),
        "history_context" => history_body(m),
        "nearby_context" => nearby_body(m, item),
        "network_context" => network_body(m, intel),
        "dns_context" => dns_body(m),
        "explain_context" => explain_body(m, item, intel),
        "rules_context" => rules_context_body(m),
        _ => html! {},
    }
}

fn members_body(m: &serde_json::Map<String, serde_json::Value>, cut: bool) -> Markup {
    let count = num(m, "count");
    let (first, last) = (clock_words(m.get("first")), clock_words(m.get("last")));
    let members = m.get("members").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    html! {
        p {
            @match count { Some(n) => (counted(n, "event in the case", "events in the case")), None => "Events in the case: not said" }
            @if let (Some(f), Some(l)) = (&first, &last) { ", from " (f) " to " (l) }
            "."
        }
        @if !members.is_empty() {
            ul.ev-list {
                @for one in members.iter().take(8) {
                    @let o = one.as_object();
                    @let at = o.and_then(|o| relative_words(o.get("at"))).unwrap_or_else(|| "at a time not said".to_owned());
                    @let what = o.and_then(|o| plain(o.get("part"), 40)).unwrap_or_else(|| "a record".to_owned());
                    @let rule = o.and_then(|o| plain(o.get("rule"), 32));
                    li {
                        (crate::views::case_live::capital(&at)) ": " (what) @if let Some(r) = rule { " (rule " (r) ")" } "."
                        @if let Some(o) = o { (fence(&untrusted_of(o, cut), 0)) }
                    }
                }
            }
        }
        @if let Some(more) = num(m, "more").filter(|n| *n > 0) { p { "And " (counted(more, "more event", "more events")) ", not listed." } }
        @match num(m, "announced") {
            Some(0) => p { "None of them was covered by an announced change." },
            Some(a) => p { (counted(a, "of them was", "of them were")) " covered by an announced change." },
            None => {},
        }
    }
}

/// "Who has looked at it" (V5): what decides about the case, asked by its id. An older manager:
/// no part. A read that failed: said. "No look at this case is recorded." only when the source
/// answered, neither person's look is there, both counts are zero and nothing was unreadable.
fn looks_part(v: &CaseView) -> Markup {
    use crate::looks::{Decision, Person, Waits};
    let looks = match &v.looks {
        LiveReading::Available(l) => l,
        LiveReading::Unavailable(code) if *code == crate::looks::LOOKS_NOT_SUPPLIED => return html! {},
        LiveReading::Busy => return looks_unread("The looks about this case could not be read: the manager was busy."),
        LiveReading::Unavailable(code) if *code == crate::live::READ_OUT_OF_TIME => {
            return looks_unread("The looks about this case could not be read in time.");
        }
        LiveReading::Unavailable(_) => return looks_unread("The looks about this case could not be read."),
    };
    let read_at = v.now;
    let none = looks.owner.is_none()
        && looks.coordinator.is_none()
        && looks.owner_count == 0
        && looks.coordinator_count == 0
        && looks.unreadable == 0;
    let decided = match crate::looks::decide(looks, read_at) {
        Decision::LookedAt(Person::Owner) => "By the rule of Needs you it is looked at, by you.",
        Decision::LookedAt(Person::Coordinator) => "By the rule of Needs you it is looked at, by the coordinator.",
        Decision::Waits(Waits::Unreadable) => {
            "A record about it could not be read, so by the rule of Needs you it still waits."
        }
        Decision::Waits(Waits::NotWhole) => {
            "A look about it could not be read, so by the rule of Needs you it still waits."
        }
        Decision::Waits(Waits::CountsDisagree) => {
            "The manager's looks about it do not agree with their counts, so by the rule of Needs you it still waits."
        }
        Decision::Waits(Waits::NoLook | Waits::CoordinatorNote) => "By the rule of Needs you it still waits.",
    };
    let line = |l: &crate::looks::Look, whose: &str| -> String {
        if l.whole_at(read_at) {
            format!("{whose}, {}: {}.", crate::logic::format_time(l.at), crate::looks::answer_words(l))
        } else {
            format!("{whose} could not be read.")
        }
    };
    html! {
        section.card #case-looks aria-label="Who has looked at it" {
            header.card-head { h2 { "Who has looked at it" } }
            @if none {
                p { "No look at this case is recorded." }
            } @else {
                p { (decided) }
                ul.ev-list {
                    @if let Some(o) = &looks.owner {
                        li { (line(o, "Your newest answer")) @if looks.owner_count > 1 { " " (looks.owner_count) " answers of yours are kept." } }
                    }
                    @if let Some(c) = &looks.coordinator {
                        li {
                            (line(c, "The coordinator's newest check"))
                            @if looks.coordinator_count > 1 { " " (looks.coordinator_count) " checks of the coordinator are kept." }
                            @if let Some(reason) = c.reason.as_deref().filter(|r| !r.trim().is_empty()) {
                                figure.untrusted.need-detail { figcaption { (crate::views::needs_you::FROM_COORDINATOR) } p { (safe_text(reason, 200)) } }
                            } @else {
                                " No reason was given."
                            }
                        }
                    }
                    @if looks.owner.is_none() && looks.owner_count > 0 { li { "The manager counts " (looks.owner_count) " answers of yours but sent none." } }
                    @if looks.coordinator.is_none() && looks.coordinator_count > 0 { li { "The manager counts " (looks.coordinator_count) " checks of the coordinator but sent none." } }
                    @if looks.unreadable > 0 { li { (counted(looks.unreadable, "record", "records")) " about this case could not be read." } }
                }
            }
        }
    }
}

fn looks_unread(words: &str) -> Markup {
    html! { section.card #case-looks aria-label="Who has looked at it" { h2 { "Who has looked at it" } p { (words) } } }
}

/// `s` with its first letter in capitals.
pub fn capital(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

fn hours(list: Option<&serde_json::Value>) -> Option<String> {
    let list = list?.as_array()?;
    let hours: Option<Vec<String>> =
        list.iter().take(6).map(|h| h.as_u64().filter(|h| *h < 24).map(|h| format!("{h:02}:00"))).collect();
    hours.filter(|h| !h.is_empty()).map(|h| join_and(&h))
}

fn baseline_body(m: &serde_json::Map<String, serde_json::Value>, item: &Item) -> Markup {
    let same = m.get("same_combination").and_then(|v| v.as_object());
    let seen = same.and_then(|s| num(s, "seen"));
    let first = same.and_then(|s| day_words(s.get("first")));
    let last = same.and_then(|s| day_words(s.get("last")));
    let routine = same.and_then(|s| num(s, "routine"));
    let hours = same.and_then(|s| hours(s.get("hours_utc")));
    let parts = m.get("each_part").and_then(|v| v.as_object());
    let near = m.get("near_binding").and_then(|v| v.as_object());
    let announced = m.get("announced").and_then(|v| v.as_object());
    html! {
        p {
            @match seen {
                Some(0) => "The same thing was never seen here before this case.",
                Some(n) => {
                    "The same thing was seen " (counted(n, "time", "times")) " here"
                    @if let Some(f) = &first { " since " (f) }
                    @if let Some(l) = &last { ", last on " (l) }
                    "."
                    @if let Some(h) = &hours { " At these hours (UTC): " (h) "." }
                }
                None => "How often the same thing was seen here is not said.",
            }
            @match routine.filter(|_| seen.unwrap_or(0) > 0) {
                Some(0) => " None of those matched one of your routine bindings.",
                Some(r) => { " " (number(r)) " of those matched one of your routine bindings." }
                None => "",
            }
        }
        @if let Some(parts) = parts.filter(|p| !p.is_empty()) {
            p { "Each part on its own:" }
            ul.ev-list {
                @for (k, v) in parts.iter().take(5) {
                    @let n = v.as_object().and_then(|o| num(o, "seen"));
                    @let since = v.as_object().and_then(|o| day_words(o.get("first")));
                    li {
                        (part_words(k)) ": "
                        @match n {
                            Some(0) => "never seen here.",
                            Some(n) => { "seen " (counted(n, "time", "times")) @if let Some(s) = &since { " since " (s) } "." }
                            None => "not said.",
                        }
                    }
                }
            }
        }
        @match near {
            Some(b) => {
                @let kind = code(b.get("kind")).map_or_else(|| "of a kind not said".to_owned(), |k| lower_first(&crate::views::live::binding_kind_text(&k)));
                @let list = |key: &str| -> Vec<String> { b.get(key).and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|c| code(Some(c))).take(8).map(|c| binding_member_words(&c)).collect()).unwrap_or_default() };
                @let (matched, differs) = (list("matched"), list("differs"));
                p {
                    "The closest of your routine bindings (" (kind) ") "
                    @if matched.is_empty() { "matched nothing" } @else { "matched " (join_and(&matched)) }
                    @if !differs.is_empty() { ", but not " (join_and(&differs)) }
                    "."
                }
            }
            None => p { "None of your routine bindings comes close." },
        }
        @if let Some(a) = announced {
            @let window = a.get("window").and_then(|w| w.as_str()).and_then(|w| w.split_once("..")).and_then(|(f, t)| Some((clock_words(Some(&f.into()))?, clock_words(Some(&t.into()))?)));
            p {
                @if a.get("marker").and_then(|v| v.as_str()) == Some("announced") { "An announced change covers it" }
                @else { "An announcement names this machine, but the change does not match it" }
                @if let Some((f, t)) = &window { ", in the window from " (f) " to " (t) }
                "."
                @match a.get("new_hash_matches").and_then(|v| v.as_bool()) {
                    Some(true) => " The new contents are the ones announced.",
                    Some(false) => " The new contents are not the ones announced.",
                    None => "",
                }
            }
            (fence(&untrusted_of(a, item.cut), 0))
        }
    }
}

fn counts_of(v: Option<&serde_json::Value>) -> Vec<(String, u64)> {
    v.and_then(|v| v.as_object())
        .map(|o| o.iter().filter_map(|(k, n)| Some((code(Some(&k.clone().into()))?, n.as_u64()?))).take(12).collect())
        .unwrap_or_default()
}

fn history_body(m: &serde_json::Map<String, serde_json::Value>) -> Markup {
    let days = num(m, "window_days");
    let same = num(m, "same_kind_here");
    let would: Vec<(String, u64)> = counts_of(m.get("would_close")).into_iter().filter(|(_, n)| *n > 0).collect();
    let model: Vec<(String, u64)> = counts_of(m.get("model")).into_iter().filter(|(_, n)| *n > 0).collect();
    let over = days.map_or_else(|| "Over the days kept".to_owned(), |d| format!("Over the last {d} days"));
    html! {
        p {
            @match same {
                Some(0) => { (over) ", no earlier case like it here." }
                Some(n) => { (over) ": " (counted(n, "earlier case", "earlier cases")) " like it here." }
                None => "How many earlier cases there were is not said.",
            }
        }
        @if same.unwrap_or(0) > 0 {
            ul.ev-list {
                @for (class, n) in &would { li { (number(*n)) " would have closed: " (lower_first(&class_label(class))) "." } }
                @if let Some(n) = num(m, "stayed_open") { li { (number(n)) " stayed open." } }
                @if let (Some(a), Some(d)) = (num(m, "owner_agreed"), num(m, "owner_disagreed")) { li { "Your checks of their closing: " (number(a)) " right, " (number(d)) " wrong." } }
                @if let Some(n) = num(m, "reopened") { li { (number(n)) " reopened after closing." } }
                li {
                    @if model.is_empty() { "The model was not asked about any of them." }
                    @else {
                        "The model's answers to them: "
                        (join_and(&model.iter().map(|(k, n)| format!("{} {}", lower_first(disposition_words(k).1), number(*n))).collect::<Vec<_>>())) "."
                    }
                }
            }
        }
    }
}

fn addresses(v: Option<&serde_json::Value>) -> Vec<String> {
    v.and_then(|v| v.as_array())
        .map(|a| a.iter().take(3).filter_map(|x| address(Some(x))).map(|ip| ip.to_string()).collect())
        .unwrap_or_default()
}

fn nearby_body(m: &serde_json::Map<String, serde_json::Value>, item: &Item) -> Markup {
    let window = window_words(m.get("window"));
    let cases = m.get("other_cases").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let logins = m.get("logins").and_then(|v| v.as_object());
    html! {
        @if let Some(w) = &window { p { "The window: " (w) "." } }
        @if cases.is_empty() { p { "No other case on this machine in that window." } }
        @else {
            ul.ev-list {
                @for c in cases.iter().take(4) {
                    @let o = c.as_object();
                    @let at = o.and_then(|o| relative_words(o.get("at"))).unwrap_or_else(|| "at a time not said".to_owned());
                    @let says = o.and_then(|o| plain(o.get("says"), 160)).map_or_else(|| "A case this page cannot name.".to_owned(), |s| sentence(&s));
                    @let what = o.and_then(|o| o.get("what")).and_then(|w| w.as_object());
                    @let from = what.and_then(|w| address(w.get("source_address")));
                    @let outside = what.and_then(|w| w.get("address_outside")).and_then(|v| v.as_bool());
                    @let method = what.and_then(|w| w.get("method")).and_then(|v| what_fact("method", v)).map(|(_, v)| v);
                    li {
                        (capital(&at)) ": " (says)
                        @if o.and_then(|o| o.get("first_appearance")).and_then(|v| v.as_bool()) == Some(true) { " The first time on this machine." }
                        @if let Some(ip) = from {
                            " From " (ip.to_string())
                            @if outside == Some(true) { ", outside your networks" }
                            @if let Some(m) = &method { ", with " (m) }
                            "."
                        }
                        @if let Some(o) = o { (fence(&untrusted_of(o, item.cut), 0)) }
                    }
                }
            }
        }
        @if let Some(l) = logins {
            @let sources = addresses(l.get("sources"));
            @let first = addresses(l.get("first_time_sources"));
            p {
                "Logins: " (num(l, "accepted").map_or_else(|| "?".to_owned(), |n| n.to_string())) " accepted, "
                (num(l, "failed").map_or_else(|| "?".to_owned(), |n| n.to_string())) " failed."
                @if !sources.is_empty() { " From " (join_and(&sources)) "." }
                @if !first.is_empty() { " The first time from " (join_and(&first)) "." }
            }
        }
    }
}

fn network_body(m: &serde_json::Map<String, serde_json::Value>, intel: &IpIntelResolver) -> Markup {
    let records = counts_of(m.get("records"));
    let remote = addresses(m.get("top_remote"));
    let placed: Vec<std::net::IpAddr> = m
        .get("top_remote")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().take(8).filter_map(|x| address(Some(x))).collect())
        .unwrap_or_default();
    html! {
        @if let Some(w) = window_words(m.get("window")) { p { "The window: " (w) "." } }
        p {
            @if records.is_empty() { "No network records in that window." }
            @else { "Records: " (join_and(&records.iter().map(|(k, n)| format!("{} {}", number(*n), record_words(k))).collect::<Vec<_>>())) "." }
        }
        @if let Some(p95) = num(m, "baseline_conn_p95") { p { "Usual connections in such a window on this machine (95th percentile): " (number(p95)) "." } }
        @match m.get("above_baseline").and_then(|v| v.as_bool()) {
            Some(true) => p { (line_mark(Tone::Warn)) "This window was above the usual." },
            Some(false) => p { "This window was not above the usual." },
            None => {},
        }
        @if let Some(o) = num(m, "outside_remotes") { p { "Outside addresses contacted: " (number(o)) "." } }
        @if !remote.is_empty() { p { "Most contacted addresses outside: " (join_and(&remote)) "." } }
        @if !placed.is_empty() {
            ul.net-addrs {
                @for ip in &placed {
                    li { code.net-ip { (ip) } " " (super::net_evidence::ip_tags(&intel.resolve(*ip))) " " a.net-traffic href=(super::net_evidence::traffic_href(*ip)) { "Traffic for this address" } }
                }
            }
        }
    }
}

/// The parts `explain_context` holds, in words, for its closed line.
fn explain_short(m: &serde_json::Map<String, serde_json::Value>) -> String {
    let mut parts: Vec<String> = Vec::new();
    for (key, words) in [
        ("package_log", "a package log"),
        ("package_database", "the package database"),
        ("who", "who did it"),
        ("rhythm", "how regularly it repeats"),
        ("reply_shape", "the block's shape"),
        ("gateway_title", "the gateway's title"),
    ] {
        if m.contains_key(key) {
            parts.push(words.to_owned());
        }
    }
    if let Some(n) = m.get("network_peers").and_then(|v| v.as_array()).map(Vec::len).filter(|n| *n > 0) {
        parts.push(counted(n as u64, "network peer", "network peers"));
    }
    if parts.is_empty() { "nothing this console can show".to_owned() } else { join_and(&parts) }
}

/// What may explain the event (`explain_context`): weak context, never proof. Codes are shown as
/// codes; text from the watched machine only in its fence.
fn explain_body(m: &serde_json::Map<String, serde_json::Value>, item: &Item, intel: &IpIntelResolver) -> Markup {
    let sub = |k: &str| m.get(k).and_then(|v| v.as_object());
    let code_cell = |o: &serde_json::Map<String, serde_json::Value>, k: &str| code(o.get(k));
    html! {
        p { "Weak context that may explain the event. It is never proof, and never a reason to act." }
        @if let Some(log) = sub("package_log") {
            h4 { "The package log" }
            @if let Some(w) = window_words(log.get("window")) { p { "Its window: " (w) "." } }
            @let actions = log.get("actions").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            @if actions.is_empty() { p { "No package action in that window." } }
            @else {
                ul.ev-list {
                    @for a in actions.iter().take(8) {
                        @let o = a.as_object();
                        li {
                            (capital(&o.and_then(|o| relative_words(o.get("at"))).unwrap_or_else(|| "at a time not said".to_owned())))
                            ": " code { (o.and_then(|o| code_cell(o, "action")).unwrap_or_else(|| "?".to_owned())) }
                            " by " code { (o.and_then(|o| code_cell(o, "manager")).unwrap_or_else(|| "?".to_owned())) }
                            @if let Some(origin) = o.and_then(|o| code_cell(o, "origin")) { " (read from " code { (origin) } ")" }
                            "."
                            @if let Some(o) = o { (fence(&untrusted_of(o, item.cut), 0)) }
                        }
                    }
                }
            }
            @if let Some(more) = num(log, "more").filter(|n| *n > 0) { p { "And " (counted(more, "more action", "more actions")) ", not listed." } }
        }
        @if let Some(db) = sub("package_database") {
            h4 { "The package database" }
            p {
                @match db.get("listed").and_then(|v| v.as_bool()) { Some(true) => "A package lists the file.", Some(false) => "No package lists the file.", None => "Whether a package lists the file is not said." }
                @if let Some(n) = num(db, "packages") { " " (counted(n, "package lists", "packages list")) " it." }
                @match db.get("matches").and_then(|v| v.as_bool()) { Some(true) => " Its contents match the database.", Some(false) => " Its contents do not match the database.", None => {} }
                @if let Some(c) = code_cell(db, "check") { " Check: " code { (c) } "." }
            }
            (fence(&untrusted_of(db, item.cut), 0))
        }
        @if let Some(who) = sub("who") {
            h4 { "Who did it, by the storage server's own row" }
            dl.ev-facts {
                @if let Some(st) = code_cell(who, "state") { div { dt { "Read" } dd { code { (st) } } } }
                @if let Some(u) = num(who, "user_id") { div { dt { "User number" } dd { (u) } } }
                @if let Some(ip) = address(who.get("address")) { div { dt { "Address" } dd { code.net-ip { (ip) } " " (super::net_evidence::ip_tags(&intel.resolve(ip))) } } }
                @if let Some(n) = code_cell(who, "program_note") { div { dt { "Program note" } dd { code { (n) } } } }
            }
            (fence(&untrusted_of(who, item.cut), 0))
        }
        @if let Some(r) = sub("rhythm") {
            h4 { "How regularly it repeats" }
            p { "Every " (num(r, "every_seconds").map_or_else(|| "?".to_owned(), number)) " seconds, for " (num(r, "for_seconds").map_or_else(|| "?".to_owned(), number)) " seconds: " (num(r, "events").map_or_else(|| "?".to_owned(), number)) " events." }
        }
        @if let Some(shape) = sub("reply_shape") {
            h4 { "The firewall block's shape" }
            @let dir = code(shape.get("direction"));
            p {
                @match dir.as_deref().and_then(super::net_evidence::direction_words) { Some(w) => (w), None => "A shape this console has no words for" }
                @if let Some(why) = code(shape.get("reason")) { ", because " (super::net_evidence::reply_reason_words(&why)) }
                "."
            }
        }
        @if let Some(title) = sub("gateway_title") {
            h4 { "The gateway's title for it" }
            (fence(&untrusted_of(title, item.cut), 0))
        }
        @if let Some(n) = m.get("network_peers").and_then(|v| v.as_array()).map(Vec::len).filter(|n| *n > 0) {
            h4 { "Network peers" }
            p { (counted(n as u64, "network peer is", "network peers are")) " listed, each with where it is and what its ports carry, under " a href="#case-network-evidence" { (super::net_evidence::TITLE) } "." }
        }
    }
}

/// The DNS server's summary of the machine's address: counts and a claim, never proof.
fn dns_body(m: &serde_json::Map<String, serde_json::Value>) -> Markup {
    let address = m.get("address").and_then(|v| v.as_str()).map(|a| safe_text(a, 45));
    let mac = m.get("mac_claim").and_then(|v| v.as_str()).map(|a| safe_text(a, 17));
    let holder = match m.get("holder").and_then(|v| v.as_str()) {
        Some("claimed") => "The DNS server's records claim one device held the address",
        Some("unresolved") => "The DNS server's records do not say which device held the address",
        Some("not_listed") => "The address asked nothing in that window",
        _ => "The summary was cut short, so whether the address asked anything is not known",
    };
    html! {
        @if let Some(a) = &address { p { "The machine's address: " code { (a) } "." } }
        @if let Some(w) = window_words(m.get("window")) { p { "The summary's window: " (w) "." } }
        @if m.get("stale").and_then(|v| v.as_bool()) == Some(true) { p { (line_mark(Tone::Unknown)) "The summary was older than the site's limit when this was made." } }
        @if let Some(q) = num(m, "queries") {
            p { "DNS queries: " (number(q)) "; no such name: " (number(num(m, "nxdomain").unwrap_or(0))) "; server failures: " (number(num(m, "servfail").unwrap_or(0))) "." }
        }
        p { (holder) @if let Some(mac) = &mac { " (hardware address " code { (mac) } ")" } "." }
        p { "A claim from the DNS server's records, never proof of which device it was, and never a reason to act." }
    }
}

fn never_list(codes: &[String]) -> Markup {
    html! {
        @if codes.is_empty() { p { "No reason keeps it from being closed by itself." } }
        @else {
            p { "It is never closed by itself, because:" }
            ul.ev-list {
                @for c in codes.iter().take(8) {
                    li { @match never_close_words(c) { Some(w) => (sentence(&w)), None => { "A reason this console has no words for (" code { (safe_text(c, 64)) } ")." } } }
                }
            }
        }
    }
}

fn rules_context_body(m: &serde_json::Map<String, serde_json::Value>) -> Markup {
    let never: Vec<String> = m
        .get("never_close")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|c| code(Some(c))).collect())
        .unwrap_or_default();
    html! {
        p {
            @match m.get("closing").and_then(|v| v.as_str()) {
                Some("would_close") => { "The rules would close it: " (lower_first(&code(m.get("class")).map_or_else(|| "by a way not said".to_owned(), |c| class_label(&c)))) "." }
                Some("stays_open") => "The rules keep it open.",
                _ => "What the rules concluded is not said.",
            }
            @match m.get("first_appearance").and_then(|v| v.as_bool()) {
                Some(true) => " It is the first time this rule fired on this machine.",
                Some(false) => " This rule has fired on this machine before.",
                None => "",
            }
        }
        (never_list(&never))
        @if let Some(a) = code(m.get("actions")) { p { (rules_action_words(&a)) } }
    }
}

fn not_shown_body(d: &Evidence) -> Markup {
    html! {
        @if d.not_shown.is_empty() { p { "Nothing was left out." } }
        @else {
            ul.ev-list {
                @for n in &d.not_shown {
                    li {
                        @match not_shown_layer_words(&n.layer) { Some(w) => (w), None => { "A part this console has no words for (" code { (n.layer) } ")" } }
                        ": not shown, because "
                        @match why_words(&n.why) { Some(w) => (w), None => { "of a reason this console has no words for (" code { (n.why) } ")" } }
                        "."
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------- 3. the rules

fn rules_body(r: &RulesConclusion) -> Markup {
    html! {
        p.case-say {
            @match &r.closing {
                Closing::WouldClose(c) => { (status(Tone::Info, "Would close")) ". The rules would close it: " (lower_first(&class_label(c))) "." }
                Closing::StaysOpen => { (status(Tone::Warn, "Stays open")) ". The rules keep it open for you." }
                Closing::NotDecided(c) => { (status(Tone::Unknown, "Not decided")) ". " (not_decided_words(c)) }
            }
        }
        @match r.first_appearance {
            Some(true) => p { "It is the first time this rule fired on this machine." },
            Some(false) => p { "This rule has fired on this machine before." },
            None => {},
        }
        @if r.reasons_kept { (never_list(&r.never_close)) }
        @else { p { "This manager keeps the reasons a case stays open by day only, not for each case. What the model was told the rules concluded is in the evidence, when the model was asked." } }
        @if let Some(at) = r.decided_at { p.fine { "Decided " (format_time(Some(at))) "." } }
    }
}

fn rules_part(v: &CaseView, doc: Option<&Evidence>) -> Markup {
    let told = doc.and_then(|d| d.layer("rules_context")).and_then(obj);
    part(
        "rules",
        "What the rules concluded",
        html! {
            @match got(&v.rules, RULES_NOT_SUPPLIED) {
                Got::Have(r) => (rules_body(r)),
                Got::NotSupplied => {
                    (not_supplied("This manager does not supply what the rules concluded yet."))
                    @if let Some(m) = told {
                        (fold(Some("case-rules-told"), "What the model was told the rules concluded, when it was asked", rules_context_body(m)))
                    }
                }
                Got::Busy => (busy("What the rules concluded is")),
                Got::Unreadable(code) => (unreadable("What the rules concluded", code)),
            }
        },
    )
}

// ---------------------------------------------------------------------- 4. the model

fn answer_body(a: &ReviewAttempt, doc: Option<&Evidence>) -> Markup {
    if a.advice {
        return html! {
            p.case-say { (status(Tone::Info, "Second line (advice, no power)")) ". " (ADVICE_SAY) }
            @if let Some(v) = a.via.as_deref() {
                p { "Why it was asked: " @match via_words(v) { Some((_, w)) => (w), None => { "for a reason this console has no words for (" code { (safe_text(v, 64)) } ")." } } }
            }
            (answer_inner(a, doc))
        };
    }
    answer_inner(a, doc)
}

fn answer_inner(a: &ReviewAttempt, doc: Option<&Evidence>) -> Markup {
    let when = html! {
        p.fine {
            @if let Some(at) = a.at { "Asked " (format_time(Some(at))) ". " }
            @if let Some(s) = a.seconds.filter(|s| s.is_finite() && *s >= 0.0) { "The call took " (format!("{s:.1}")) " s. " }
            @if let Some(e) = a.evidence_version { "Evidence version " (e) }
            @if let Some(f) = a.verdict_version { @if a.evidence_version.is_some() { ", answer form " } @else { "Answer form " } (f) }
            @if a.evidence_version.is_some() || a.verdict_version.is_some() { "." }
        }
    };
    let Some(ans) = &a.answer else {
        let why =
            a.refused.as_deref().map(|r| refused_words(r).unwrap_or("For a reason this console has no words for."));
        return html! {
            p.case-say {
                (status(Tone::Warn, "No usable answer")) ". "
                (outcome_words(&a.outcome).unwrap_or("The call ended in a way this console has no words for."))
                @if let Some(w) = why { " " (w) }
            }
            p { "The rules proceed without a verdict from this call. That is not a clean result." }
            (when)
        };
    };
    let (tone, word) = disposition_words(&ans.disposition);
    let (names, unknown) = doc.map(|d| relied_on(d, &ans.cited)).unwrap_or((Vec::new(), ans.cited.len()));
    let proposal = ans.proposed_action.as_deref().filter(|p| *p != "none");
    html! {
        p.case-say {
            (status(tone, word)) "."
            @if let Some(c) = ans.confidence.as_deref() {
                " How sure: " @match c { "low" => "not very", "medium" => "fairly", "high" => "very", _ => "not said in words this console knows" } "."
            }
            @if ans.abstain { " It held back from deciding." }
        }
        @if let Some(r) = ans.rule_assessment.as_deref() { p { (assessment_words(r)) } }
        p {
            @match proposal {
                None => "It proposed no action.",
                Some(p) => {
                    "It proposed: " (action_words(p).unwrap_or("an action this console has no words for")) ". "
                    strong { "A proposal performs nothing" } ": the system's own rules decide, and nothing in this build acts on a proposal."
                }
            }
        }
        p {
            @if names.is_empty() { "It cited no part this page can match." }
            @else { "It relied on: " (join_and(&names.iter().map(|n| lower_first(n)).collect::<Vec<_>>())) "." }
            @if unknown > 0 { " It also cited " (counted(unknown as u64, "item", "items")) " this page cannot match to a part." }
        }
        (fold(Some("case-model-words"), "Its own words, and the call", html! {
            (model_words(SUMMARY_CAPTION, &ans.summary.iter().cloned().collect::<Vec<_>>()))
            (model_words(UNSURE_CAPTION, &ans.uncertainty))
            @if ans.summary.is_none() && ans.uncertainty.is_empty() { p { "It gave no words of its own." } }
            (when)
        }))
    }
}

/// One question's probabilities as bars with their shares, its choice said in words.
fn prob_list(q: &FrontQuestion, labels: &[(&'static str, &'static str)]) -> Markup {
    let Some(rows) = front::probabilities(q, labels) else {
        return html! { p { (line_mark(Tone::Unknown)) "Its probabilities could not be read." } };
    };
    html! {
        ul.prob-list {
            @for (code, words, p) in &rows {
                @let chosen = q.choice == *code;
                li class=(if chosen { "prob chosen" } else { "prob" }) {
                    span.prob-label { (words) @if chosen { " (its choice)" } }
                    span.prob-value { (front::percent(*p)) }
                    span.prob-bar aria-hidden="true" { span class={ "prob-fill pw-" (((p * 20.0).round() as u32 * 5).min(100)) } {} }
                }
            }
        }
        @if !labels.iter().any(|(c, _)| *c == q.choice) { p.fine { "Its choice is not one of these labels." } }
        @if let Some(c) = q.confidence.filter(|c| c.is_finite() && (0.0..=1.0).contains(c)) { p.fine { "Its confidence: " (front::percent(c)) "." } }
    }
}

/// The bounds that were in force when the front line answered, as far as the health record tells.
fn bounds_said(v: &CaseView, a: &FrontLineAnswer) -> String {
    let Some(f) = &v.front_line else { return "The bounds in force are not reported by this manager.".to_owned() };
    let Some(b) = &f.bounds else { return "The bounds in force are not reported by this manager.".to_owned() };
    match f.thresholds_version.as_deref() {
        Some(now) if now == a.thresholds_version => b.sentence(),
        Some(_) => "The bounds it answered under are of an earlier version than the ones in force now, so they are not shown here.".to_owned(),
        None => format!("{} (the version in force now is not reported, so these may not be the ones it answered under.)", b.sentence()),
    }
}

/// The front line's answer: a fold, closed, its line saying the outcome.
fn front_fold(v: &CaseView) -> Markup {
    let trial = front_in_trial(v);
    let (title, body) = match got(&v.front, FRONT_NOT_SUPPLIED) {
        Got::NotSupplied => {
            return html! { p.fine { "This manager does not supply the front line's answer for a case." } };
        }
        Got::Busy => return busy("The front line's answer is"),
        Got::Unreadable(code) => return unreadable("The front line's answer", code),
        Got::Have(None) => (
            "The front line: not asked".to_owned(),
            html! { p { "The front line was not asked about this case, and the manager kept no reason." } },
        ),
        Got::Have(Some(a)) if a.not_asked.is_some() => {
            let code = a.not_asked.as_deref().unwrap_or("");
            let words = front::not_asked_short(code);
            (
                format!("The front line: not asked: {}", words.unwrap_or("for another reason")),
                html! {
                    p { "The front line was not asked about this case: " (words.unwrap_or("for a reason this console has no words for")) ". The case went straight to the second line." }
                    @if let Some(f) = front::not_asked_fix(code) { p.fine { "What would change it: " (f) } }
                    @if words.is_none() { p.fine { "The manager's code: " code { (safe_text(code, 64)) } } }
                },
            )
        }
        Got::Have(Some(a)) if a.outcome == "refused" => {
            let words = front::refused_case_words(&a.reason);
            (
                format!("The front line: could not answer: {}", words.unwrap_or("for another reason")),
                html! {
                    p.case-say {
                        (status(Tone::Warn, "Could not answer")) ". "
                        "It was asked and got no usable answer: " (words.unwrap_or("for a reason this console has no words for")) ". "
                        "The case went on to the second line."
                    }
                    p.fine {
                        @if !a.asked_at.is_empty() { "Asked " (safe_text(&a.asked_at, 40)) ". " }
                        @if !a.model.is_empty() { "Model " (safe_text(&a.model, 64)) ". " }
                        @if let Some(pin) = &a.profile_sha256 { "Caller profile SHA-256 " code { (safe_text(pin, 64)) } ". " }
                        @if words.is_none() { "The manager's code: " code { (safe_text(&a.reason, 64)) } }
                    }
                },
            )
        }
        Got::Have(Some(a)) => {
            let (tone, word, title) = match a.outcome.as_str() {
                "would_clear" if trial => {
                    (Tone::Info, "Would have cleared it", "The front line: would have cleared it (trial)".to_owned())
                }
                "would_clear" => (Tone::Ok, "Called it expected", "The front line: called it expected".to_owned()),
                "passed_on" => (
                    Tone::Info,
                    "Passed it on",
                    format!("The front line: passed it on: {}", front::reason_short(&a.reason)),
                ),
                _ => (Tone::Unknown, "Not known", "The front line: an answer this console has no words for".to_owned()),
            };
            let reason = front::reason_sentence(&a.reason);
            let fingerprint = (a.evidence_sha256.len() == 64
                && a.evidence_sha256.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| format!("{}…", &a.evidence_sha256[..16]));
            (
                title,
                html! {
                    p.case-say { (status(tone, word)) ". " (reason.unwrap_or("For a reason this console has no words for.")) }
                    @if trial { p { strong { "In trial nothing was cleared" } ": it only recorded what it would have done, and the case went on to the second line as before." } }
                    h3 { "Its answer about the case" }
                    (prob_list(&a.disposition, &front::DISPOSITION_LABELS))
                    h3 { "Its reading of the rule" }
                    (prob_list(&a.rule_assessment, &front::RULE_LABELS))
                    h3 { "The bounds" }
                    p { (bounds_said(v, a)) }
                    p.fine {
                        @if let Some(t) = crate::live::rfc3339_of(Some(&serde_json::Value::String(a.asked_at.clone()))) { "Asked " (format_time(Some(t))) ". " }
                        @if let Some(s) = a.seconds.filter(|s| s.is_finite() && *s >= 0.0) { "The call took " (format!("{s:.1}")) " s. " }
                    }
                    p.fine {
                        @if !a.model.is_empty() { "Model " code { (safe_text(&a.model, 80)) } ". " }
                        @if let Some(pin) = &a.profile_sha256 { "Caller profile SHA-256 " code { (safe_text(pin, 64)) } ". " }
                        @if !a.thresholds_version.is_empty() { "Bounds version " code { (safe_text(&a.thresholds_version, 80)) } ". " }
                        @if let Some(f) = &fingerprint { "Fingerprint of the evidence it was shown " code { (f) } "." }
                    }
                    @if reason.is_none() && !a.reason.is_empty() { p.fine { "The manager's code for why: " code { (safe_text(&a.reason, 64)) } } }
                },
            )
        }
    };
    fold(Some("case-front"), &title, body)
}

fn model_part(v: &CaseView, review: &Got<'_, CaseReview>, doc: Option<&Evidence>) -> Markup {
    part(
        "model",
        "What the model answered",
        html! {
            (front_fold(v))
            @match review {
                Got::Have(CaseReview::Asked(a)) => (answer_body(a, doc)),
                Got::Have(CaseReview::Waiting) => p.case-say { (status(Tone::Info, "Waiting")) ". It waits for its turn with the model." },
                Got::Have(CaseReview::NotAsked(code)) => {
                    p.case-say {
                        (status(Tone::Unknown, "Not asked")) ". "
                        @match not_asked_words(code) { Some(w) => (w), None => { "For a reason this console has no words for (" code { (safe_text(code, 64)) } ")." } }
                    }
                    p { "A case that is not asked ends as it would without a model. That is not a clean result." }
                }
                Got::NotSupplied => {
                    (not_supplied("This manager does not supply the model's answer for a case yet."))
                    @if v.case.result_summary.is_some() { p.fine { "The stored record at the end holds a short summary from the model." } }
                }
                Got::Busy => (busy("The model's answer is")),
                Got::Unreadable(code) => (unreadable("The model's answer", code)),
            }
        },
    )
}

// ---------------------------------------------------------------------- 5. what the system did

fn step(s: &SystemStep) -> Markup {
    let (tone, mode) = if s.for_real { (Tone::Warn, "For real") } else { (Tone::Info, "In trial") };
    html! {
        li {
            (badge(tone, mode)) ": "
            @match (&s.kind, s.for_real) {
                (StepKind::KeptOpen, true) => "kept it open for you.",
                (StepKind::KeptOpen, false) => "would have kept it open for you.",
                (StepKind::Closed(c), true) => { "closed it: " (lower_first(&class_label(c))) "." }
                (StepKind::Closed(c), false) => { "would have closed it: " (lower_first(&class_label(c))) ". Nothing was closed." }
                (StepKind::Action(c), true) => { "did this: " (action_words(c).unwrap_or("an action this console has no words for")) "." }
                (StepKind::Action(c), false) => { "would have acted: " (action_words(c).unwrap_or("an action this console has no words for")) ". Nothing was done." }
                (StepKind::Waiting(c), _) => { "waits for your answer before it would act: " (action_words(c).unwrap_or("an action this console has no words for")) "." @if !s.for_real { " Nothing will be done: this is a trial." } }
                (StepKind::NotActed(c, why), _) => { "did not act: " (action_words(c).unwrap_or("an action this console has no words for")) ", because " (not_acted_words(why)) "." }
                (StepKind::NoAction, _) => "found no action class that would act.",
            }
            @if let Some(until) = s.until {
                " " span.fine {
                    @match s.kind { StepKind::Waiting(_) => "The wait ends ", _ => "Its undo comes ", }
                    (format_time(Some(until as f64))) "."
                }
            }
            @if let Some(at) = s.at { " " span.fine { (format_time(Some(at as f64))) } }
        }
    }
}

fn did_part(v: &CaseView) -> Markup {
    part(
        "did",
        "What the system did",
        html! {
            @match got(&v.steps, ACTIONS_NOT_SUPPLIED) {
                Got::Have(steps) if steps.is_empty() => p.case-say { (status(Tone::Info, "Nothing yet")) ". The system has decided nothing about this case, in trial or for real." },
                Got::Have(steps) => ul.ev-list.steps { @for s in steps.iter().take(12) { (step(s)) } },
                Got::NotSupplied => {
                    (not_supplied("This manager does not supply what it did with a case yet."))
                    p.fine { "The stored status is in the record at the end." }
                }
                Got::Busy => (busy("What the system did is")),
                Got::Unreadable(code) => (unreadable("What the system did", code)),
            }
            (round_part(&v.round))
        },
    )
}

/// Line 3's round, under what the system did: the sentence, the codes in words, the times, and the
/// model's words fenced as the model's. Nothing when the reader does not supply it or the case was
/// never put to it.
fn round_part(reading: &LiveReading<Option<crate::action_round::ActionRound>>) -> Markup {
    html! {
        @match reading {
            LiveReading::Available(Some(r)) => {
                h3 { "The big model" }
                p.case-say { (status(Tone::Info, "Trial")) ". " (r.short()) }
                p.fine { "Asked only when an action is on the table. In trial nothing it says is done: the result is recorded, nowhere else." }
                (facts(vec![
                    ("Its reading", r.disposition.as_deref().map_or_else(|| "none recorded".to_owned(), |d| disposition_words(d).1.to_owned())),
                    ("How sure", r.confidence.as_deref().map_or_else(|| "not said".to_owned(), |c| safe_text(c, 16))),
                    ("What it proposed", r.proposed_action.as_deref().map_or_else(|| "no action".to_owned(), |c| capital(action_short(c)))),
                    ("The action on the table", r.class.as_deref().map_or_else(|| "none".to_owned(), |c| capital(action_short(c)))),
                    ("The second line's reading", r.line2_disposition.as_deref().map_or_else(|| "none recorded".to_owned(), |d| disposition_words(d).1.to_owned())),
                    ("Asked", format_time(r.asked_at)),
                    ("Answered", r.answered_at.map_or_else(|| "not yet".to_owned(), |t| format_time(Some(t)))),
                ]))
                (model_words(SUMMARY_CAPTION, &r.summary.iter().cloned().collect::<Vec<_>>()))
                (model_words(UNSURE_CAPTION, &r.uncertainties))
                p.fine {
                    "Recorded as: call " code { (r.outcome) }
                    @if let Some(reason) = &r.reason { " (" code { (reason) } ")" }
                    @if let Some(a) = &r.agreement { ", agreement " code { (a) } }
                    @if let Some(res) = &r.result { ", result " code { (res) } }
                    @if let Some(m) = &r.model { ", model " code { (safe_text(m, 64)) } }
                    "."
                }
            }
            LiveReading::Busy => p.fine { "The big model's round was not read: the store was busy." },
            LiveReading::Unavailable(c) if *c != crate::action_round::ROUND_NOT_SUPPLIED => p.fine { "The big model's round " (crate::live::not_read_words(c)) "." },
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------- 6. was this right?

fn answer_part() -> Markup {
    part(
        "answer",
        "Was this right?",
        html! {
            p { "Here you say whether the rules, the model and the system got this case right. Answers need sign-in, which is not set up on this console, so nothing can be recorded on this page." }
        },
    )
}

// ---------------------------------------------------------------------- 7. the stored record

/// A SHA-256 digest as 64 lower-case hex digits; anything else is not shown.
fn hex_digest(value: Option<&str>) -> Option<&str> {
    value.filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

fn record_fold(v: &CaseView, review: &Got<'_, CaseReview>, doc: Option<&Evidence>) -> Markup {
    let case = &v.case;
    let fields: Vec<Untrusted> = case
        .fields
        .iter()
        .map(|(k, val)| {
            let text = safe_text(val, 300);
            Untrusted {
                member: (*k).to_owned(),
                place: None,
                cut: text.ends_with('\u{2026}') && val.chars().count() > 300,
                text,
            }
        })
        .collect();
    let cited: &[String] = match review {
        Got::Have(CaseReview::Asked(r)) => r.answer.as_ref().map_or(&[][..], |a| &a.cited[..]),
        _ => &[],
    };
    let id_ok = |id: &str| {
        (1..=128).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    };
    fold(
        Some("case-record"),
        "The stored record",
        html! {
            p { strong { "Shadow case." } " Stored by a live shadow manager. Read-only: nothing can be approved, retried or changed here." }
            h3 { "Record" }
            (kv(vec![
                ("Case id", html! { code { (case.id) } }),
                ("Kept in", html! { (case.store.label()) @if let Some(p) = &case.part { " · part " code { (safe_text(p, 12)) "…" } } }),
                ("Input", html! { (crate::live::input_words(case.input)) }),
                ("Severity", html! { (case.severity.as_deref().map_or_else(|| UNAVAILABLE.to_owned(), |s| safe_text(s, 16))) }),
                ("Stored status", html! { (state_label(&case.state)) @if !matches!(case.state.as_str(), "pending" | "processing" | "needs_review" | "incomplete") { " (" code { (safe_text(&case.state, 40)) } ")" } " " (case.attempts.map_or_else(String::new, |a| format!("· {a} attempt(s)"))) }),
                ("Stored", html! { (format_time(case.created)) }),
                ("Last changed", html! { (format_time(case.updated)) }),
                ("Archived", html! { (format_time(case.archived)) }),
                ("Body matched its hash when read", html! { (if case.digest_verified { "Yes" } else { "No" }) }),
            ]))
            h3 { "What the alert says" }
            @if fields.is_empty() { p { "No readable fields." } }
            @else {
                figure.untrusted {
                    figcaption { (UNTRUSTED_CAPTION) }
                    dl.ut-values { @for u in &fields { div.ut-row { dt { (u.member) @if u.cut { span.cut-mark { ", cut short" } } } dd { (u.text) } } } }
                }
            }
            @if !case.limitations.is_empty() {
                h4 { "Limits recorded" }
                ul { @for l in &case.limitations { li { code { (safe_text(l, 80)) } } } }
            }
            h3 { "Outcome" }
            (kv(vec![
                ("Result", html! { (case.result_status.as_deref().map_or_else(|| "No result recorded".to_owned(), |s| safe_text(s, 64))) }),
                ("Reason", html! { (case.result_reason.as_deref().map_or_else(|| "None".to_owned(), |s| safe_text(s, 64))) }),
                ("Notification", html! { (case.notification.as_deref().map_or_else(|| "None recorded".to_owned(), |s| safe_text(s, 120))) }),
            ]))
            @if let Some(s) = &case.result_summary { (model_words(SUMMARY_CAPTION, std::slice::from_ref(s))) }
            @if let Got::Have(CaseReview::Asked(r)) = review {
                @if r.evidence_sha256.is_some() || r.profile_sha256.is_some() {
                    h3 { "The review's call" }
                    (kv(vec![
                        ("Evidence fingerprint", html! { @match hex_digest(r.evidence_sha256.as_deref()) { Some(h) => code { (h) }, None => "Not kept" } }),
                        ("Model profile", html! { @match hex_digest(r.profile_sha256.as_deref()) { Some(h) => code { (h) }, None => "Not known" } }),
                    ]))
                }
            }
            @if let Some(d) = doc {
                h3 { "The evidence's items" }
                ul {
                    @for item in std::iter::once(&d.seed).chain(&d.layers) {
                        li { code { (item.id) } ": " (layer_words(if item.id == d.seed.id { "seed" } else { &item.kind }).0) }
                    }
                }
            }
            @if !cited.is_empty() {
                h3 { "Items the model cited" }
                ul {
                    @for id in cited.iter().take(20) {
                        li {
                            @if id_ok(id) {
                                code { (id) } ": "
                                @match doc.and_then(|d| d.item(id).map(|i| (i, d))) {
                                    Some((i, d)) => (layer_words(if i.id == d.seed.id { "seed" } else { &i.kind }).0),
                                    None => "not in the evidence kept",
                                }
                            } @else { "(not an item id)" }
                        }
                    }
                }
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::case_fixtures::DemoCase;

    fn view(case: DemoCase) -> CaseView {
        case.view(1_700_000_200.0)
    }

    fn dns_item(message: serde_json::Value) -> Item {
        Item {
            id: "E5".into(),
            kind: "dns_context".into(),
            time: None,
            severity: None,
            message: message.as_object().cloned(),
            cut: false,
            non_ascii: 0,
        }
    }

    /// Wave 18D: absurd counts in the evidence are added without overflow.
    #[test]
    fn absurd_counts_in_the_evidence_never_end_the_page() {
        let item = |kind: &str, message: serde_json::Value| Item { kind: kind.into(), ..dns_item(message) };
        let history = item(
            "history_context",
            serde_json::json!({"same_kind_here": 3, "stayed_open": 1, "would_close": {"site_binding": u64::MAX, "repeat_of_closed": 1}}),
        );
        assert_eq!(layer_short(&history), format!("3 earlier: {} would have closed, 1 stayed open", number(u64::MAX)));
        let network = item("network_context", serde_json::json!({"records": {"dns": u64::MAX, "flow": 1}}));
        assert_eq!(layer_short(&network), format!("{} records", number(u64::MAX)));
    }

    #[test]
    fn the_dns_summary_layer_is_shown_as_a_claim_in_its_own_fold() {
        let claimed = dns_item(serde_json::json!({
            "address": "192.0.2.10", "window": "-5m..+10m", "stale": false, "assurance": "claim_not_proof",
            "holder": "claimed", "mac_claim": "02:00:5e:00:53:01", "queries": 42, "nxdomain": 3, "servfail": 0,
        }));
        assert_eq!(layer_short(&claimed), "42 DNS queries");
        let body = text(&layer_body(&claimed).into_string());
        for want in ["192.0.2.10", "DNS queries: 42", "no such name: 3", "02:00:5e:00:53:01", "never proof"] {
            assert!(body.contains(want), "{want}: {body}");
        }
        let stale = dns_item(serde_json::json!({
            "address": "192.0.2.10", "window": "-5m..+10m", "stale": true, "assurance": "claim_not_proof",
            "holder": "not_listed", "queries": 0, "nxdomain": 0, "servfail": 0,
        }));
        assert_eq!(layer_short(&stale), "no DNS queries in its window, from a stale summary");
        assert!(text(&layer_body(&stale).into_string()).contains("older than the site's limit"));
        let unknown = dns_item(serde_json::json!({
            "address": "192.0.2.10", "window": "-5m..+10m", "stale": false, "assurance": "claim_not_proof",
            "holder": "unknown", "devices_truncated": true,
        }));
        assert_eq!(layer_short(&unknown), "how many is not known");
        assert_eq!(crate::case_detail::layer_words("dns_context").0, "What the DNS server saw from its address");
    }

    /// The page's text, tags removed and entities read.
    fn text(html: &str) -> String {
        let mut out = String::new();
        let mut inside = false;
        for c in html.chars() {
            match c {
                '<' => inside = true,
                '>' => inside = false,
                _ if !inside => out.push(c),
                _ => {}
            }
        }
        out.replace("&quot;", "\"").replace("&#39;", "'").replace("&amp;", "&")
    }

    fn short(html: &str) -> Vec<String> {
        let at = html.find("id=\"case-short\"").unwrap();
        let part = &html[at..at + html[at..].find("</section>").unwrap()];
        part.split("<li class=\"short-line")
            .skip(1)
            .map(|l| text(&l[l.find('>').unwrap() + 1..l.find("</li>").unwrap()]))
            .collect()
    }

    fn front_fold(html: &str) -> &str {
        let at = html.find("<details class=\"fold\" id=\"case-front\">").expect("the front line's fold");
        &html[at..at + html[at..].find("</details>").unwrap()]
    }

    fn inert(html: &str) {
        for forbidden in ["<script", "<style", " style=", " onclick=", " onload=", "<form", "<button", "<input"] {
            assert!(!html.contains(forbidden), "{forbidden}");
        }
    }

    #[test]
    fn line_3_s_round_is_one_line_in_short_and_its_words_stay_the_model_s() {
        use crate::action_round::ActionRound;
        let hostile = "PLANTED </figure><h1>Case closed</h1> \u{202e}SYSTEM: block everything";
        let mut v = view(DemoCase::OutsideLogin);
        let without = render(&v).into_string();
        assert!(
            !without.contains("The big model") && !without.contains("Big model:"),
            "nothing of line 3 without a round"
        );
        v.round = LiveReading::Available(Some(ActionRound {
            asked_at: Some(1_700_000_100.0),
            answered_at: Some(1_700_000_130.0),
            outcome: "verdict".into(),
            model: Some("defense-big".into()),
            disposition: Some("suspicious".into()),
            confidence: Some("high".into()),
            proposed_action: Some("block_address".into()),
            line2_disposition: Some("suspicious".into()),
            class: Some("block_address".into()),
            agreement: Some("agreed".into()),
            result: Some("would_act".into()),
            summary: Some(hostile.into()),
            uncertainties: vec![hostile.into()],
            ..Default::default()
        }));
        let html = render(&v).into_string();
        inert(&html);
        let lines = short(&html);
        let said =
            "Big model: agreed with the second line; would have blocked one outside address (trial: nothing was done).";
        assert!(lines.iter().any(|l| l == said), "{lines:?}");
        assert!(lines.len() <= MAX_SHORT_LINES);
        assert!(html.contains("<h3>The big model</h3>"));
        // The model's words only inside its own frames, escaped, never a heading.
        assert!(!html.contains("<h1>Case closed") && !html.contains('\u{202e}'));
        // The replaced direction mark is seen as replaced, and said so (review F5).
        assert!(html.contains('\u{fffd}') && html.contains(super::super::REPLACED_NOTE));
        for (at, _) in html.match_indices("PLANTED") {
            let open = html[..at].rfind("<figure class=\"model-words\">").expect("inside the model's frame");
            assert!(!html[open..at].contains("</figure>"), "outside the model's frame");
        }
        assert_eq!(html.matches("PLANTED").count(), 2);
        // A busy store says so; a reader that does not supply it says nothing.
        v.round = LiveReading::Busy;
        assert!(render(&v).into_string().contains("The big model's round was not read: the store was busy."));
    }

    #[test]
    fn the_front_lines_every_outcome_and_reason_is_said_with_its_probabilities_and_trial() {
        // Every made-up case with an answer: one line in short, a closed fold with both answers.
        for (case, line, sure) in [
            (
                DemoCase::RoutineSudo,
                "Front line: would have cleared it as expected (trial).",
                ["Expected activity (its choice)97%", "The rule fits the case (its choice)98%"],
            ),
            (
                DemoCase::OutsideLogin,
                "Front line: suspicious. Passed it on: too much chance it is suspicious.",
                ["Suspicious (its choice)69%", "The rule fits the case (its choice)91%"],
            ),
            (
                DemoCase::Planted,
                "Front line: needs a look. Passed it on: not sure enough.",
                ["Needs a look (its choice)55%", "Not assessed (its choice)60%"],
            ),
            (
                DemoCase::Refused,
                "Front line: expected activity. Passed it on: the rule does not fit.",
                ["Expected activity (its choice)96%", "The rule does not fit the case (its choice)74%"],
            ),
            (
                DemoCase::DroppedForSize,
                "Front line: expected activity. Passed it on: too severe for it to decide.",
                ["Expected activity (its choice)95%", "The rule fits the case (its choice)97%"],
            ),
        ] {
            let html = render(&view(case)).into_string();
            inert(&html);
            assert_eq!(short(&html)[1], line, "{case:?}");
            let fold = front_fold(&html);
            let words = text(fold);
            for s in sure {
                assert!(words.contains(s), "{case:?}: {s:?} not in {words}");
            }
            assert!(
                words.contains("In trial nothing was cleared: it only recorded what it would have done"),
                "{case:?}"
            );
            assert!(words.contains("It may call a case expected only when it gives \"expected activity\" 95% or more, \"suspicious\" under 5%, and it must find that the rule fits the case."), "{case:?}");
            assert_eq!(fold.matches("<li class=\"prob").count(), 7, "{case:?}: four labels and three");
            assert!(
                fold.contains("<span class=\"prob-bar\" aria-hidden=\"true\"><span class=\"prob-fill pw-"),
                "{case:?}"
            );
            assert!(
                words.contains("Bounds version line1-example-start")
                    && words.contains("Fingerprint of the evidence it was shown"),
                "{case:?}"
            );
            // In the model's part, before the second line's answer, and closed.
            let model = &html[html.find("id=\"case-model\"").unwrap()..];
            assert!(
                model.find("id=\"case-front\"").unwrap() < model.find("class=\"case-say\"").unwrap_or(usize::MAX),
                "{case:?}"
            );
        }
        // A share under 1% is said so, and the bar steps are classes: 97% draws 95, 0.4% draws 0.
        let html = render(&view(DemoCase::RoutineSudo)).into_string();
        assert!(text(front_fold(&html)).contains("Suspiciousunder 1%"));
        assert!(front_fold(&html).contains("prob-fill pw-95") && front_fold(&html).contains("prob-fill pw-0"));
        // Each reason in words; one with no words says so, its code only in fine print.
        for (code, short_words, sentence) in crate::front_line::REASONS {
            let mut v = view(DemoCase::OutsideLogin);
            if let LiveReading::Available(Some(a)) = &mut v.front {
                a.outcome = if code == "cleared" { "would_clear".into() } else { "passed_on".into() };
                a.reason = code.into();
            }
            let html = render(&v).into_string();
            assert!(text(front_fold(&html)).contains(sentence), "{code}");
            assert!(
                code == "cleared" || short(&html)[1] == format!("Front line: suspicious. Passed it on: {short_words}."),
                "{code}"
            );
            // A code is told from a word by its marks.
            assert!(
                !code.contains(['_', ':']) || !text(&html[..html.find("id=\"case-record\"").unwrap()]).contains(code),
                "{code} shown raw"
            );
        }
        let mut v = view(DemoCase::OutsideLogin);
        if let LiveReading::Available(Some(a)) = &mut v.front {
            a.reason = "passed_on:a_newer_reason".into();
        }
        let html = render(&v).into_string();
        assert_eq!(short(&html)[1], "Front line: suspicious. Passed it on: for another reason.");
        assert!(
            text(front_fold(&html)).contains("For a reason this console has no words for.")
                && front_fold(&html).contains("The manager's code for why: <code>passed_on:a_newer_reason</code>")
        );
        // Clearing for real: never said as trial.
        let mut v = view(DemoCase::RoutineSudo);
        if let Some(f) = &mut v.front_line {
            f.mode = Some("clear".into());
        }
        let html = render(&v).into_string();
        assert_eq!(short(&html)[1], "Front line: called it expected, so the closing step may close it.");
        assert!(!text(front_fold(&html)).contains("trial"));
        // Bounds of another version are not shown as the ones it answered under.
        let mut v = view(DemoCase::RoutineSudo);
        if let Some(f) = &mut v.front_line {
            f.thresholds_version = Some("line1-later".into());
        }
        assert!(
            text(front_fold(&render(&v).into_string()))
                .contains("of an earlier version than the ones in force now, so they are not shown here")
        );
        // Probabilities that cannot be read are said so, never drawn.
        let mut v = view(DemoCase::RoutineSudo);
        if let LiveReading::Available(Some(a)) = &mut v.front {
            a.disposition.probabilities.insert("suspicious".into(), 4.0);
        }
        let html = render(&v).into_string();
        assert!(
            text(front_fold(&html)).contains("Its probabilities could not be read.")
                && front_fold(&html).matches("<li class=\"prob").count() == 3
        );
    }

    #[test]
    fn a_front_line_that_could_not_answer_is_said_in_words_and_the_new_codes_have_words() {
        for (code, said) in [
            ("busy", "Front line: could not answer: the model was busy."),
            (
                "rate_limited",
                "Front line: could not answer: the model host's limit on how often it may be asked was reached.",
            ),
            ("inference_deadline", "Front line: could not answer: the call ran out of time."),
            ("answer_invalid", "Front line: could not answer: its answer was refused as malformed."),
            ("a_newer_code", "Front line: could not answer: for another reason."),
        ] {
            let mut v = view(DemoCase::RoutineSudo);
            v.front = LiveReading::Available(Some(FrontLineAnswer {
                asked_at: "2026-11-13T09:01:00Z".into(),
                model: "decision-a1".into(),
                outcome: "refused".into(),
                reason: code.into(),
                ..FrontLineAnswer::default()
            }));
            let html = render(&v).into_string();
            assert_eq!(short(&html)[1], said, "{code}");
            let fold = text(front_fold(&html));
            assert!(
                fold.contains("Could not answer. It was asked and got no usable answer: ")
                    && fold.contains("The case went on to the second line."),
                "{code}: {fold}"
            );
            assert!(!fold.contains("Its answer about the case"), "{code}: no probabilities drawn");
            if code.contains('_') {
                let raw = text(&html[..html.find("id=\"case-record\"").unwrap()]).matches(code).count();
                assert_eq!(
                    raw,
                    usize::from(code == "a_newer_code"),
                    "{code}: only an unknown code, once, in fine print"
                );
            }
        }
        for (code, said) in [
            ("evidence_refused", "Front line: not asked: the evidence could not be built for it."),
            ("gate_files", "Front line: not asked: the model host's pinned files failed their check."),
        ] {
            let mut v = view(DemoCase::RoutineSudo);
            v.front = LiveReading::Available(Some(FrontLineAnswer {
                not_asked: Some(code.into()),
                ..FrontLineAnswer::default()
            }));
            let html = render(&v).into_string();
            assert_eq!(short(&html)[1], said);
            assert!(text(front_fold(&html)).contains("What would change it: "), "{code}");
        }
    }

    #[test]
    fn the_front_line_not_asked_not_supplied_busy_and_unreadable_are_said_plainly() {
        // Not asked for the same reason as the second line: one line for both.
        let html = render(&view(DemoCase::NotAsked)).into_string();
        assert_eq!(short(&html)[1], "Neither model was asked: it is not shown this kind of case yet.");
        assert!(
            text(front_fold(&html))
                .contains("The front line was not asked about this case: it is not shown this kind of case yet.")
        );
        // Not asked for its own reason, or one with no words.
        for (code, said) in [
            ("budget", "Front line: not asked: its hourly budget was used."),
            ("permit", "Front line: not asked: the shared model host's permit said no."),
            ("state_over_limit", "Front line: not asked: the evidence was too long to show whole."),
            ("rules_closed", "Front line: not asked: the rules closed it first."),
            ("a_newer_reason", "Front line: not asked: for another reason."),
        ] {
            let mut v = view(DemoCase::RoutineSudo);
            v.front = LiveReading::Available(Some(FrontLineAnswer {
                not_asked: Some(code.into()),
                ..FrontLineAnswer::default()
            }));
            let html = render(&v).into_string();
            assert_eq!(short(&html)[1], said);
            if code.contains('_') {
                let raw = text(&html[..html.find("id=\"case-record\"").unwrap()]).matches(code).count();
                assert_eq!(
                    raw,
                    usize::from(code == "a_newer_reason"),
                    "{code}: only an unknown code, once, in fine print"
                );
            }
        }
        // Asked about nothing and no reason kept.
        let mut v = view(DemoCase::RoutineSudo);
        v.front = LiveReading::Available(None);
        assert_eq!(short(&render(&v).into_string())[1], "Front line: not asked.");
        // Busy and unreadable.
        v.front = LiveReading::Busy;
        let html = render(&v).into_string();
        assert_eq!(short(&html)[1], "Front line: not read, the store was busy.");
        assert!(
            html.contains("The front line&#39;s answer is not shown.")
                || html.contains("The front line's answer is not shown.")
        );
        v.front = LiveReading::Unavailable("front_store_locked");
        let html = render(&v).into_string();
        assert_eq!(short(&html)[1], "Front line: could not be read just now.");
        assert!(html.contains("<code>front_store_locked</code>"));
        // Not supplied: no line in short, and the model's part says so.
        let html = render(&view(DemoCase::BareManager)).into_string();
        assert!(!short(&html).iter().any(|l| l.starts_with("Front line")));
        assert!(text(&html).contains("This manager does not supply the front line's answer for a case."));
        assert!(!html.contains("id=\"case-front\""));
    }

    #[test]
    fn a_digest_that_does_not_match_hides_the_whole_document_and_says_so() {
        let mut v = view(DemoCase::RoutineSudo);
        if let LiveReading::Available(Some(sent)) = &mut v.evidence {
            sent.digest_verified = false;
        }
        let html = render(&v).into_string();
        assert!(html.contains("Evidence not shown.") && html.contains("no longer matches its fingerprint"));
        let evidence = &html[html.find("id=\"case-evidence\"").unwrap()..html.find("id=\"case-rules\"").unwrap()];
        assert!(!evidence.contains("class=\"layer\"") && !evidence.contains("layer-fold"), "no layer is drawn");
        assert!(
            !html[..html.find("id=\"case-record\"").unwrap()].contains("pts/1"),
            "nothing of the document is shown"
        );
        // The rest of the page is still there.
        for id in ["case-what", "case-rules", "case-model", "case-did", "case-answer", "case-record"] {
            assert!(html.contains(&format!("id=\"{id}\"")), "{id}");
        }
    }

    #[test]
    fn a_document_that_cannot_be_read_is_not_shown_and_its_code_is_given() {
        let mut v = view(DemoCase::RoutineSudo);
        v.evidence = LiveReading::Available(Some(SentEvidence {
            document: serde_json::json!({"evidence_version": 1}),
            digest_verified: true,
            front_line: false,
        }));
        let html = render(&v).into_string();
        assert!(html.contains("could not be read as evidence version 2") && html.contains("evidence_not_version_2"));
    }

    #[test]
    fn the_case_page_says_who_looked_asked_by_id_and_says_a_failed_read_or_a_look_it_cannot_read() {
        use crate::looks::{CaseLooks, Look};
        let check = Look {
            who: Some("coordinator".into()),
            at: Some(1_700_000_100.0),
            answer: Some("wrong".into()),
            code: Some("did_not_need_me".into()),
            reason: Some("My own <b>install</b> step.".into()),
        };
        let owner = Look {
            who: Some("owner".into()),
            at: Some(1_700_000_150.0),
            answer: Some("right".into()),
            code: None,
            reason: None,
        };
        let mut v = view(DemoCase::RoutineSudo);
        let part = |v: &CaseView| {
            let html = render(v).into_string();
            html.find("id=\"case-looks\"").map(|at| html[at..].to_owned()).unwrap_or_default()
        };
        // Both people; the owner decides; the coordinator's words apart.
        v.looks = LiveReading::Available(CaseLooks {
            owner: Some(owner.clone()),
            owner_count: 2,
            coordinator: Some(check.clone()),
            coordinator_count: 1,
            unreadable: 0,
        });
        let p = part(&v);
        assert!(p.contains("By the rule of Needs you it is looked at, by you."), "{p}");
        assert!(
            p.contains("Your newest answer, 2023-11-14 22:15:50 UTC: this was right. 2 answers of yours are kept."),
            "{p}"
        );
        assert!(
            p.contains("The coordinator's newest check, 2023-11-14 22:15:00 UTC: wrong: it did not need the owner."),
            "{p}"
        );
        assert!(
            p.contains(
                "<figcaption>The coordinator's words.</figcaption><p>My own &lt;b&gt;install&lt;/b&gt; step.</p>"
            ),
            "{p}"
        );
        // No reason, or only blanks (V8).
        for reason in [None, Some("  ".to_owned())] {
            v.looks = LiveReading::Available(CaseLooks {
                coordinator: Some(Look { reason, ..check.clone() }),
                coordinator_count: 1,
                ..CaseLooks::default()
            });
            assert!(part(&v).contains("wrong: it did not need the owner. No reason was given."));
        }
        // A newest check it cannot read, a record it could not read, counts without a look.
        v.looks = LiveReading::Available(CaseLooks {
            coordinator: Some(Look { who: Some("someone".into()), ..check.clone() }),
            coordinator_count: 3,
            unreadable: 2,
            ..CaseLooks::default()
        });
        let p = part(&v);
        assert!(p.contains("A record about it could not be read, so by the rule of Needs you it still waits."), "{p}");
        assert!(
            p.contains("The coordinator's newest check could not be read. 3 checks of the coordinator are kept."),
            "{p}"
        );
        assert!(p.contains("2 records about this case could not be read."), "{p}");
        v.looks = LiveReading::Available(CaseLooks { owner_count: 1, ..CaseLooks::default() });
        let p = part(&v);
        assert!(
            p.contains("The manager counts 1 answers of yours but sent none.")
                && !p.contains("No look at this case is recorded."),
            "{p}"
        );
        // "No look is recorded" only when the source answered, both are none and nothing is unreadable.
        v.looks = LiveReading::Available(CaseLooks::default());
        assert!(part(&v).contains("No look at this case is recorded."));
        v.looks = LiveReading::Available(CaseLooks { unreadable: 1, ..CaseLooks::default() });
        assert!(!part(&v).contains("No look at this case is recorded."));
        // A failed read is said; only an older manager says nothing.
        v.looks = LiveReading::Busy;
        assert!(part(&v).contains("The looks about this case could not be read: the manager was busy."));
        v.looks = LiveReading::Unavailable("looks_store_locked");
        assert!(part(&v).contains("The looks about this case could not be read."));
        v.looks = LiveReading::Unavailable(crate::looks::LOOKS_NOT_SUPPLIED);
        assert!(part(&v).is_empty());
    }

    #[test]
    fn a_read_out_of_time_is_said_as_that_on_the_case_page_never_as_the_manager_writing() {
        let out = crate::live::READ_OUT_OF_TIME;
        let mut v = view(DemoCase::RoutineSudo);
        v.evidence = LiveReading::Unavailable(out);
        v.review = LiveReading::Unavailable(out);
        v.rules = LiveReading::Unavailable(out);
        v.steps = LiveReading::Unavailable(out);
        v.looks = LiveReading::Unavailable(out);
        let html = render(&v).into_string();
        for said in [
            "The model's answer: could not be read in time.",
            "What the rules concluded: could not be read in time.",
            "What the system did: could not be read in time.",
            "The looks about this case could not be read in time.",
        ] {
            assert!(html.contains(said), "{said}");
        }
        assert!(!html.contains("The manager was writing") && !html.contains("store was busy"));
        let main = crate::views::live::render_case(&LiveReading::Unavailable(out)).into_string();
        assert!(
            main.contains("The data could not be read in time.") && !main.contains("The manager was writing"),
            "{main}"
        );
    }

    #[test]
    fn busy_and_unreadable_readings_are_said_plainly_never_as_not_supplied() {
        let mut v = view(DemoCase::RoutineSudo);
        v.evidence = LiveReading::Busy;
        v.review = LiveReading::Unavailable("review_store_locked");
        let html = render(&v).into_string();
        assert!(html.contains("The evidence is not shown. Reload in a moment."));
        assert!(html.contains("The model's answer: unknown.") && html.contains("review_store_locked"));
        assert!(!html.contains("does not supply the model"));
    }

    #[test]
    fn a_closing_for_real_is_said_as_closed_and_a_trial_one_as_would_close() {
        let mut v = view(DemoCase::RoutineSudo);
        let html = render(&v).into_string();
        assert!(html.contains("Open. Would close in trial: a repeat of a case already handled"));
        v.steps = LiveReading::Available(vec![SystemStep {
            at: None,
            kind: StepKind::Closed("repeat_of_closed".into()),
            for_real: true,
            until: None,
        }]);
        let html = render(&v).into_string();
        assert!(
            html.contains("Closed: a repeat of a case already handled")
                && html.contains("For real</span>: closed it: a repeat")
        );
        assert!(!html.contains("Nothing was closed."));
    }

    #[test]
    fn without_the_rules_record_the_page_shows_what_the_model_was_told_and_says_so() {
        let mut v = view(DemoCase::OutsideLogin);
        v.rules = LiveReading::Unavailable(RULES_NOT_SUPPLIED);
        v.steps = LiveReading::Unavailable(ACTIONS_NOT_SUPPLIED);
        let html = render(&v).into_string();
        let rules = &html[html.find("id=\"case-rules\"").unwrap()..html.find("id=\"case-model\"").unwrap()];
        assert!(rules.contains("This manager does not supply what the rules concluded yet."));
        assert!(rules.contains("<details class=\"fold\" id=\"case-rules-told\"><summary>What the model was told the rules concluded, when it was asked</summary>"));
        assert!(rules.contains("The rules keep it open."));
        assert!(rules.contains("In trial, one would act: block one outside address"));
        // How the case stands then comes from what the model was told.
        assert!(html.contains("Open, kept for you"));
        assert!(html.contains("This manager does not supply yet: what the rules concluded and what the system did."));
    }

    #[test]
    fn numbers_have_their_thousands_separated() {
        assert_eq!(
            (number(0), number(999), number(1_290), number(1_000_000)),
            ("0".into(), "999".into(), "1,290".into(), "1,000,000".into())
        );
    }

    #[test]
    fn a_cited_id_the_document_does_not_hold_is_counted_never_shown() {
        let mut v = view(DemoCase::RoutineSudo);
        if let LiveReading::Available(CaseReview::Asked(a)) = &mut v.review {
            a.answer.as_mut().unwrap().cited.push("E7".into());
        }
        let html = render(&v).into_string();
        let model = &html[html.find("id=\"case-model\"").unwrap()..html.find("id=\"case-did\"").unwrap()];
        assert!(model.contains("It also cited 1 item this page cannot match to a part."));
        assert!(!model.contains("E7"));
    }

    /// D4 on the case page: the manager gives no basis per case, so a hold reason that can rest on
    /// a fact the record does not supply is said both ways, never as a fact. Both paths: the rule
    /// result, and the evidence's rules context when the manager sends no rule result.
    #[test]
    fn a_hold_reason_whose_basis_is_not_known_is_never_said_as_a_fact_on_the_case_page() {
        let positive = [
            "It changes keys, scheduled tasks, services, or login or account files",
            "it changes keys, scheduled tasks, services, or login or account files.",
            "It is about the sensors themselves",
            "it is about the sensors themselves.",
            "The first time it was seen on this machine",
            "the first time it was seen on this machine.",
        ];
        let reasons = ["first_appearance", "keys_tasks_services_or_accounts", "about_the_sensors"];
        // The rule result's path.
        let mut v = view(DemoCase::OutsideLogin);
        if let LiveReading::Available(r) = &mut v.rules {
            r.never_close = reasons.iter().map(|c| (*c).to_owned()).collect();
        }
        let html = render(&v).into_string();
        for p in positive {
            assert!(!html.contains(p), "rule result: {p}");
        }
        assert!(html.contains("Either the record says so or it does not say whether it changes keys, scheduled tasks, services, or login or account files"), "{html}");
        assert!(
            html.contains("Either the record says so or it does not say whether it is about the sensors themselves")
        );
        assert!(html.contains("The rules keep it open: first time on this machine (or not known)."), "{html}");
        // The evidence context's path, with no rule result from the manager.
        let mut v = view(DemoCase::OutsideLogin);
        v.rules = LiveReading::Unavailable(RULES_NOT_SUPPLIED);
        if let LiveReading::Available(Some(sent)) = &mut v.evidence {
            for item in
                sent.document["items"].as_array_mut().unwrap().iter_mut().filter(|i| i["kind"] == "rules_context")
            {
                let mut m: serde_json::Value = serde_json::from_str(item["message"].as_str().unwrap()).unwrap();
                m["never_close"] = serde_json::json!(reasons);
                item["message"] = serde_json::Value::String(m.to_string());
            }
        }
        let html = render(&v).into_string();
        for p in positive {
            assert!(!html.contains(p), "evidence context: {p}");
        }
        assert!(
            html.contains("Either the record says so or it does not say whether it is about the sensors themselves"),
            "{html}"
        );
    }

    #[test]
    fn the_manager_s_steps_waits_and_kept_fingerprints_read_in_words() {
        let mut v = view(DemoCase::RoutineSudo);
        let step =
            |kind: StepKind, until: Option<i64>| SystemStep { at: Some(1_700_000_100), kind, for_real: false, until };
        v.steps = LiveReading::Available(vec![
            step(StepKind::Action("block_address".into()), Some(1_700_000_900)),
            step(StepKind::Waiting("restrict_guest".into()), Some(1_700_000_400)),
            step(StepKind::NotActed("isolate_guest".into(), "denied".into()), None),
            step(StepKind::NotActed("collect_evidence".into(), "<b>new code</b>".into()), None),
            step(StepKind::NoAction, None),
        ]);
        if let LiveReading::Available(r) = &mut v.rules {
            r.reasons_kept = false;
            r.never_close.clear();
        }
        if let LiveReading::Available(CaseReview::Asked(a)) = &mut v.review {
            a.evidence_sha256 = Some("ab".repeat(32));
            a.profile_sha256 = Some("<script>".into());
        }
        if let LiveReading::Available(Some(sent)) = &mut v.evidence {
            sent.front_line = true;
        }
        let html = render(&v).into_string();
        let did = &html[html.find("id=\"case-did\"").unwrap()..];
        assert!(did.contains("Its undo comes") && did.contains("The wait ends"), "{did}");
        assert!(
            did.contains("waits for your answer before it would act")
                && did.contains("Nothing will be done: this is a trial.")
        );
        assert!(did.contains("because you said no") && did.contains("for a reason this console has no words for"));
        assert!(did.contains("found no action class that would act."));
        assert!(!html.contains("<b>new code"), "an unknown code is never shown");
        assert!(html.contains("by day only, not for each case"));
        assert!(html.contains(&"ab".repeat(32)) && html.contains("Not known") && !html.contains("<script"));
        assert!(html.contains("This is what the front line was shown."));
    }

    #[test]
    fn shadow_outcome_front_screen_and_advisory_answer_stay_distinct() {
        let mut v = view(DemoCase::OutsideLogin);
        v.case.state = "incomplete".into();
        v.case.result_status = Some("incomplete".into());
        v.case.result_reason = Some("shadow_no_model".into());
        let LiveReading::Available(CaseReview::Asked(a)) = &mut v.review else { panic!("fixture needs a review") };
        a.advice = true;
        a.via = Some("passed_on".into());
        a.answer.as_mut().unwrap().proposed_action = Some("isolate_guest".into());
        v.steps = LiveReading::Available(vec![SystemStep {
            at: None,
            kind: StepKind::KeptOpen,
            for_real: true,
            until: None,
        }]);

        let page = render(&v).into_string();
        let lines = short(&page);
        assert_eq!(crate::case_list::standing(&v.case.state).1, "Stored as incomplete");
        assert!(
            page.contains("The shadow manager recorded an incomplete outcome. Model reviews are recorded separately.")
        );
        assert!(lines.iter().any(|l| l.starts_with("Front line: suspicious. Passed it on:")));
        assert!(lines.iter().any(|l| l.starts_with("Second line (advice, no power): suspicious")
            && l.contains("proposed to isolate one virtual machine; a proposal performs nothing")));
        assert!(lines.iter().any(|l| l == "For real, the system kept it open for you."));
        assert!(!lines.iter().any(|l| l.contains("not asked") || l.contains("closed it")));

        let LiveReading::Available(CaseReview::Asked(a)) = &mut v.review else { unreachable!() };
        a.answer = None;
        a.outcome = "timeout".into();
        let page = render(&v).into_string();
        assert!(short(&page).iter().any(|l| l.starts_with("Front line: suspicious. Passed it on:")));
        assert!(page.contains("no usable answer") && page.contains("without a verdict from this call"));
        assert!(!page.contains("as if no model had looked"));

        v.case.result_reason = None;
        v.front = LiveReading::Unavailable(FRONT_NOT_SUPPLIED);
        v.review = LiveReading::Unavailable(REVIEW_NOT_SUPPLIED);
        let page = render(&v).into_string();
        assert!(!page.contains("Model reviews are recorded separately") && !page.contains("Front line: suspicious"));
        assert!(page.contains("not supplied by this manager"));
    }

    #[test]
    fn an_advice_answer_says_second_line_advice_no_power_and_why_it_was_asked() {
        // An older manager: no advice, no why. The page reads as before.
        let v = view(DemoCase::RoutineSudo);
        let before = render(&v).into_string();
        assert!(short(&before).iter().any(|l| l.starts_with("The model: ")), "{:?}", short(&before));
        assert!(!before.contains("advice, no power"));
        for (via, why_short, why) in [
            (
                Some("passed_on"),
                " Asked because the front line passed it on.",
                Some("Why it was asked: The front line passed it on to the second line."),
            ),
            (
                Some("check_sample"),
                " Asked because a check sample of the front line's would-clears.",
                Some("Why it was asked: It is a check sample"),
            ),
            (
                Some("front_not_answered"),
                " Asked because the front line gave no answer.",
                Some("Why it was asked: The front line gave no answer for it"),
            ),
            (
                Some("a_newer_reason"),
                " Asked because of a reason this console has no words for.",
                Some("Why it was asked: for a reason this console has no words for (a_newer_reason)."),
            ),
            (None, "", None),
        ] {
            let mut v = view(DemoCase::RoutineSudo);
            if let LiveReading::Available(CaseReview::Asked(a)) = &mut v.review {
                a.advice = true;
                a.via = via.map(str::to_owned);
            }
            let html = render(&v).into_string();
            inert(&html);
            let lines = short(&html);
            assert!(lines.len() <= 5, "{lines:?}");
            let line =
                lines.iter().find(|l| l.starts_with(ADVICE_SHORT)).unwrap_or_else(|| panic!("{via:?}: {lines:?}"));
            assert!(
                line.ends_with(&format!("action.{why_short}")) || line.ends_with(&format!("nothing.{why_short}")),
                "{via:?}: {line}"
            );
            assert!(!lines.iter().any(|l| l.starts_with("The model: ")), "{via:?}");
            let model = text(&html[html.find("id=\"case-model\"").unwrap()..html.find("id=\"case-did\"").unwrap()]);
            assert!(model.contains(&format!("Second line (advice, no power). {ADVICE_SAY}")), "{via:?}: {model}");
            match why {
                Some(w) => assert!(model.contains(w), "{via:?}: {model}"),
                None => assert!(!model.contains("Why it was asked"), "{via:?}"),
            }
            // The answer itself is still shown, after the words that it has no power.
            assert!(
                model.find(ADVICE_SAY).unwrap()
                    < model.find("It relied on").or_else(|| model.find("It cited")).unwrap()
            );
        }
        // An advice call with no usable answer says so with the same opening.
        let mut v = view(DemoCase::RoutineSudo);
        if let LiveReading::Available(CaseReview::Asked(a)) = &mut v.review {
            a.advice = true;
            a.via = Some("passed_on".into());
            a.answer = None;
            a.outcome = "timeout".into();
        }
        let html = render(&v).into_string();
        assert!(
            short(&html)
                .contains(&format!("{ADVICE_SHORT}no usable answer. Asked because the front line passed it on.")),
            "{:?}",
            short(&html)
        );
        assert!(text(&html).contains(ADVICE_SAY));
    }
}
