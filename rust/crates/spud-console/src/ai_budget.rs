//! The AI explanation and budget pane: a read-only view of a summary a producer wrote about the
//! three model lines (line 1, the front line; line 2, the second opinion; line 3, the big-model
//! trial), the evidence references the manager admitted, the deterministic findings, the
//! inference limitations and the budget used.
//!
//! The pane is strictly optional. The offline overview carries an `ai_budget` member only when its
//! summary file is configured ([`crate::api::Config::ai_budget_summary`]); without the member the
//! pane is not drawn at all and every page is as before.
//!
//! Rules:
//! - Pure: no I/O, clocks, readers or counters here; the caller supplies bytes or a value.
//! - Every size is bounded twice: the JSON by [`AI_BUDGET_JSON_LIMITS`] (bytes on disk and values
//!   in memory alike, see [`crate::bounded_json`]) and the complete markup by
//!   [`MAX_AI_BUDGET_HTML_BYTES`], checked after rendering and never truncated.
//! - A summary that claims any authority (`authority` other than `"none"`, `performs_nothing`
//!   not `true`, on the summary or on line 2 or line 3) or contradicts its own counts is refused
//!   whole; no partial pane is drawn.
//! - Untrusted text is redacted and made safe ([`shown`]) and escaped by Maud; codes and references must also
//!   match a narrow character set. No `PreEscaped`, no links, no input-derived attributes.
//! - The pane has no controls: no general-purpose action agent and no inferred authority.

use maud::{Markup, html};
use serde::Deserialize;
use serde_json::{Value, json};
use spud_proto::strict::Limits;

use crate::bounded_json;
use crate::logic::{Tone, format_time};
use crate::redact::shown;
use crate::views::{badge, card, notice};

/// The schema the summary names.
pub const AI_BUDGET_SCHEMA: &str = "spudguard.ai_budget_summary/v1";
/// Largest summary read, in bytes.
pub const MAX_AI_BUDGET_JSON_BYTES: usize = 64 * 1024;
/// Strict JSON limits for the summary, on disk and in memory.
pub const AI_BUDGET_JSON_LIMITS: Limits = Limits {
    max_bytes: MAX_AI_BUDGET_JSON_BYTES,
    max_depth: 8,
    max_string_bytes: 512,
    max_container_items: 64,
    max_total_values: 4096,
    allow_floats: false,
};
/// Complete markup ceiling, checked after rendering; an over-long pane is refused, never cut.
pub const MAX_AI_BUDGET_HTML_BYTES: usize = 64 * 1024;

/// Most admitted evidence references shown.
pub const MAX_EVIDENCE_REFS: usize = 32;
/// Most deterministic findings shown.
pub const MAX_FINDINGS: usize = 32;
/// Most fault codes shown per line.
pub const MAX_FAULT_CODES: usize = 16;
/// Most producer-supplied limitations shown.
pub const MAX_LIMITATIONS: usize = 16;
/// Longest code or reference, in characters.
pub const MAX_CODE_CHARS: usize = 96;
/// Longest producer-supplied sentence shown, in characters.
pub const MAX_TEXT_CHARS: usize = 200;
/// Longest model label shown, in characters.
pub const MAX_LABEL_CHARS: usize = 64;

/// The fixed statement the pane always carries.
pub const NO_AUTHORITY: &str = "The model lines advise and record only. This pane has no controls; nothing it shows clears, closes, isolates or changes anything, and no model answer acts on its own.";

/// Fixed safe refusal; no input text or nested error is retained.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{code}")]
pub struct AiBudgetError {
    code: &'static str,
}

impl AiBudgetError {
    /// Stable safe code only.
    pub fn code(&self) -> &'static str {
        self.code
    }
}

const FORMAT: AiBudgetError = AiBudgetError { code: "ai_budget_input_format" };
const BOUND: AiBudgetError = AiBudgetError { code: "ai_budget_input_bound" };
const UNSUPPORTED: AiBudgetError = AiBudgetError { code: "ai_budget_unsupported" };
const CONTRADICTION: AiBudgetError = AiBudgetError { code: "ai_budget_contradiction" };
const AUTHORITY: AiBudgetError = AiBudgetError { code: "ai_budget_claims_authority" };
const HTML_BOUND: AiBudgetError = AiBudgetError { code: "ai_budget_html_bound" };

type Result<T> = std::result::Result<T, AiBudgetError>;

// ------------------------------------------------------------------ schema

/// The summary, as the producer wrote it. Unknown members are refused.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    /// [`AI_BUDGET_SCHEMA`].
    pub schema: String,
    /// When the producer made it (Unix seconds).
    pub generated_at_unix: u64,
    /// Must be `"none"`.
    pub authority: String,
    /// Must be `true`.
    pub performs_nothing: bool,
    /// Line 1, the front line.
    #[serde(default)]
    pub line1: Option<Line1>,
    /// Line 2, the second opinion.
    #[serde(default)]
    pub line2: Option<Advisory>,
    /// Line 3, the big-model trial.
    #[serde(default)]
    pub line3: Option<Advisory>,
    /// Evidence references the manager admitted for the model's view.
    #[serde(default)]
    pub admitted_evidence: Vec<EvidenceRef>,
    /// Deterministic (rule) findings by rule.
    #[serde(default)]
    pub deterministic_findings: Vec<CodeCount>,
    /// The producer's own limitations, in sentences.
    #[serde(default)]
    pub limitations: Vec<String>,
}

/// Line 1's counts over the summary's window.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Line1 {
    /// `kev4b_3q` (three questions) or `legacy_2q` (two questions).
    pub mode: String,
    /// The bounds' version in force (for example `kev4b_delta_v1`).
    #[serde(default)]
    pub thresholds_version: Option<String>,
    /// `trial`, `shadow`, `off` or `faulted`.
    pub status: String,
    /// Answers received.
    pub answered: u64,
    /// Answers it would have cleared.
    pub would_clear: u64,
    /// Of those, the ones a stricter replay of the bounds would also clear.
    pub strict_would_clear: u64,
    /// Answers it passed on to a person.
    pub passed_on: u64,
    /// Of those, the ones the deterministic ContextGuard held.
    pub context_guard: u64,
    /// Of those, the ones the third (context-anomaly) question held; three-question mode only.
    #[serde(default)]
    pub context_anomaly: u64,
    /// Non-binding triage leans.
    #[serde(default)]
    pub leans: Option<Leans>,
    /// Calls that gave no usable answer.
    pub refused: u64,
    /// Faults reported.
    pub faults: u64,
    /// Faults by code.
    #[serde(default)]
    pub fault_codes: Vec<CodeCount>,
    /// Calls used against the cap.
    #[serde(default)]
    pub budget: Option<Budget>,
}

/// Line 1's non-binding triage leans.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Leans {
    /// `likely_routine`.
    pub likely_routine: u64,
    /// `likely_suspicious`.
    pub likely_suspicious: u64,
    /// `needs_triage`.
    pub needs_triage: u64,
}

/// Calls used against a cap.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Budget {
    /// Calls used.
    pub used: u64,
    /// The cap.
    pub cap: u64,
    /// `calls_per_hour`, `calls_per_day` or `calls_per_window`.
    pub unit: String,
}

/// Line 2 or line 3: advice or trial only.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Advisory {
    /// `advice`, `trial`, `held`, `off` or `faulted`.
    pub status: String,
    /// A short model label (for example `27B`).
    #[serde(default)]
    pub model: Option<String>,
    /// `quiet_only`, `not_required` or `withheld`.
    #[serde(default)]
    pub permit: Option<String>,
    /// Whether the producer attests to the serving setup in use.
    pub serving_attested: bool,
    /// Must be `true`.
    pub performs_nothing: bool,
    /// Must be `"none"`.
    pub authority: String,
    /// Answers received.
    #[serde(default)]
    pub answered: Option<u64>,
    /// Calls used against the cap.
    #[serde(default)]
    pub calls: Option<Budget>,
}

/// One admitted evidence reference.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRef {
    /// `case`, `receipt`, `check` or `brief`.
    pub kind: String,
    /// The reference itself (a code: letters, digits and `._:/-`).
    pub reference: String,
}

/// A code with its count.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeCount {
    /// The code (letters, digits and `._:/-`).
    pub code: String,
    /// Its count.
    pub count: u64,
}

// ------------------------------------------------------------------ words

const LINE1_MODES: [(&str, &str); 2] =
    [("kev4b_3q", "Three questions (disposition, rule fit, context anomaly)"), ("legacy_2q", "Two questions (disposition, rule fit)")];
const LINE1_STATUS: [(&str, &str, Tone); 4] = [
    ("trial", "In trial: records what it would have done, clears nothing", Tone::Info),
    ("shadow", "In shadow: answers are recorded only", Tone::Info),
    ("off", "Off", Tone::Unknown),
    ("faulted", "Faulted: not answering", Tone::Warn),
];
const ADVISORY_STATUS: [(&str, &str, Tone); 5] = [
    ("advice", "Advice only", Tone::Info),
    ("trial", "In trial only", Tone::Info),
    ("held", "Held: not asked", Tone::Unknown),
    ("off", "Off", Tone::Unknown),
    ("faulted", "Faulted: not answering", Tone::Warn),
];
const PERMITS: [(&str, &str); 3] = [
    ("quiet_only", "Asked only while the shared model host is quiet"),
    ("not_required", "No shared-host permit is needed"),
    ("withheld", "The shared model host's permit is withheld"),
];
const UNITS: [(&str, &str); 3] = [("calls_per_hour", "calls this hour"), ("calls_per_day", "calls today"), ("calls_per_window", "calls in this window")];
const EVIDENCE_KINDS: [(&str, &str); 4] = [("case", "Case"), ("receipt", "Receipt"), ("check", "Check"), ("brief", "Brief")];

fn word<T: Copy>(table: &[(&'static str, T)], code: &str) -> Result<T> {
    table.iter().find(|(c, _)| *c == code).map(|(_, w)| *w).ok_or(UNSUPPORTED)
}

fn status_word(table: &[(&'static str, &'static str, Tone)], code: &str) -> Result<(&'static str, Tone)> {
    table.iter().find(|(c, _, _)| *c == code).map(|(_, w, t)| (*w, *t)).ok_or(UNSUPPORTED)
}

/// A code or reference: 1 to [`MAX_CODE_CHARS`] of letters, digits and `._:/-`.
pub(crate) fn is_code(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_CODE_CHARS && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b))
}

// ------------------------------------------------------------------ checks

fn checked_sum(values: &[u64]) -> Result<u64> {
    values.iter().try_fold(0u64, |a, b| a.checked_add(*b)).ok_or(CONTRADICTION)
}

fn check_budget(b: &Budget) -> Result<()> {
    word(&UNITS, &b.unit)?;
    // A cap is a cap: more calls used than it allows (including any use of a zero cap) is a
    // contradiction, not an overrun to draw.
    if b.used > b.cap {
        return Err(CONTRADICTION);
    }
    Ok(())
}

fn check_codes(list: &[CodeCount], max: usize) -> Result<()> {
    if list.len() > max {
        return Err(BOUND);
    }
    if !list.iter().all(|c| is_code(&c.code)) {
        return Err(FORMAT);
    }
    Ok(())
}

fn check_line1(l: &Line1) -> Result<()> {
    let mode = l.mode.as_str();
    word(&LINE1_MODES, mode)?;
    status_word(&LINE1_STATUS, &l.status)?;
    if l.thresholds_version.as_deref().is_some_and(|v| !is_code(v)) {
        return Err(FORMAT);
    }
    // An answer is either would-clear or passed-on; a refused call is not an answer.
    if checked_sum(&[l.would_clear, l.passed_on])? > l.answered
        || l.strict_would_clear > l.would_clear
        || checked_sum(&[l.context_guard, l.context_anomaly])? > l.passed_on
    {
        return Err(CONTRADICTION);
    }
    // The third question exists only in three-question mode.
    if mode == "legacy_2q" && l.context_anomaly > 0 {
        return Err(CONTRADICTION);
    }
    if let Some(leans) = &l.leans
        && checked_sum(&[leans.likely_routine, leans.likely_suspicious, leans.needs_triage])? > l.answered
    {
        return Err(CONTRADICTION);
    }
    // An "off" line answered, refused, faulted and spent nothing (as for lines 2 and 3).
    if l.status == "off" && (checked_sum(&[l.answered, l.refused, l.faults])? > 0 || l.budget.as_ref().is_some_and(|b| b.used > 0)) {
        return Err(CONTRADICTION);
    }
    check_codes(&l.fault_codes, MAX_FAULT_CODES)?;
    if checked_sum(&l.fault_codes.iter().map(|c| c.count).collect::<Vec<_>>())? > l.faults {
        return Err(CONTRADICTION);
    }
    if let Some(b) = &l.budget {
        check_budget(b)?;
    }
    Ok(())
}

fn check_advisory(a: &Advisory) -> Result<()> {
    if a.authority != "none" || !a.performs_nothing {
        return Err(AUTHORITY);
    }
    status_word(&ADVISORY_STATUS, &a.status)?;
    if let Some(p) = &a.permit {
        word(&PERMITS, p)?;
    }
    if a.model.as_deref().is_some_and(|m| m.trim().is_empty() || m.chars().count() > MAX_LABEL_CHARS) {
        return Err(FORMAT);
    }
    if let Some(b) = &a.calls {
        check_budget(b)?;
    }
    if a.status == "off" && (a.answered.unwrap_or(0) > 0 || a.calls.as_ref().is_some_and(|b| b.used > 0)) {
        return Err(CONTRADICTION);
    }
    Ok(())
}

impl Summary {
    /// Every rule of the pane, or the first refusal.
    pub fn check(&self) -> Result<()> {
        if self.schema != AI_BUDGET_SCHEMA {
            return Err(UNSUPPORTED);
        }
        if self.authority != "none" || !self.performs_nothing {
            return Err(AUTHORITY);
        }
        if let Some(l) = &self.line1 {
            check_line1(l)?;
        }
        for a in [&self.line2, &self.line3].into_iter().flatten() {
            check_advisory(a)?;
        }
        if self.admitted_evidence.len() > MAX_EVIDENCE_REFS
            || self.deterministic_findings.len() > MAX_FINDINGS
            || self.limitations.len() > MAX_LIMITATIONS
        {
            return Err(BOUND);
        }
        for r in &self.admitted_evidence {
            word(&EVIDENCE_KINDS, &r.kind)?;
            if !is_code(&r.reference) {
                return Err(FORMAT);
            }
        }
        check_codes(&self.deterministic_findings, MAX_FINDINGS)?;
        if self.limitations.iter().any(|s| s.trim().is_empty()) {
            return Err(FORMAT);
        }
        Ok(())
    }
}

/// Strictly parse and check summary bytes (the file route).
pub fn summary_from_bytes(bytes: &[u8]) -> Result<Value> {
    let value = bounded_json::parse(bytes, &AI_BUDGET_JSON_LIMITS).ok_or(BOUND)?;
    summary_from_value(&value)?;
    Ok(value)
}

/// Re-bound and check a summary value already in memory.
pub fn summary_from_value(value: &Value) -> Result<Summary> {
    let value = bounded_json::rebound(value, &AI_BUDGET_JSON_LIMITS).ok_or(BOUND)?;
    let summary = Summary::deserialize(&value).map_err(|_| FORMAT)?;
    summary.check()?;
    Ok(summary)
}

// ------------------------------------------------------------------ the overview member

/// Why the configured summary could not be shown, as the overview member says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unavailable {
    /// The file does not exist.
    Missing,
    /// Unsafe ownership or mode, a link, too large, or an I/O failure.
    Unreadable,
    /// The file was read but its contents were refused.
    Invalid,
}

impl Unavailable {
    /// The stable code the overview member carries.
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Unavailable::Missing => "snapshot_missing",
            Unavailable::Unreadable => "snapshot_unreadable",
            Unavailable::Invalid => "snapshot_invalid",
        }
    }

    fn from_code(code: &str) -> Option<Self> {
        [Unavailable::Missing, Unavailable::Unreadable, Unavailable::Invalid].into_iter().find(|u| u.code() == code)
    }
}

/// An overview member envelope, read exactly as [`member`] writes it.
#[derive(Debug, PartialEq)]
pub(crate) enum Envelope<'a> {
    /// `{"status": "available", <key>: <value>}` and nothing else.
    Available(&'a Value),
    /// `{"status": "unavailable", "reason": <known code>}` and nothing else.
    Unavailable(Unavailable),
    /// Anything else: wrong type, missing, extra or contradictory members, an unknown reason.
    Malformed,
}

/// Read an overview member envelope strictly: exactly two members, `status` and either `key`
/// (when available) or a known `reason` (when unavailable). Shared with [`crate::compat`].
pub(crate) fn envelope<'a>(member: &'a Value, key: &str) -> Envelope<'a> {
    let Some(object) = member.as_object().filter(|o| o.len() == 2) else {
        return Envelope::Malformed;
    };
    match (object.get("status").and_then(Value::as_str), object.get(key), object.get("reason")) {
        (Some("available"), Some(value), None) => Envelope::Available(value),
        (Some("unavailable"), None, Some(reason)) => match reason.as_str().and_then(Unavailable::from_code) {
            Some(why) => Envelope::Unavailable(why),
            None => Envelope::Malformed,
        },
        _ => Envelope::Malformed,
    }
}

/// The overview's `ai_budget` member: the checked summary, or why it is not available.
pub fn member(read: std::result::Result<Vec<u8>, Unavailable>) -> Value {
    match read.and_then(|bytes| summary_from_bytes(&bytes).map_err(|_| Unavailable::Invalid)) {
        Ok(summary) => json!({"status": "available", "summary": summary}),
        Err(why) => json!({"status": "unavailable", "reason": why.code()}),
    }
}

// ------------------------------------------------------------------ render

fn count_or_dash(n: Option<u64>) -> Markup {
    match n {
        Some(n) => html! { data.num value=(n) { (n) } },
        None => html! { span.not-known { "not reported" } },
    }
}

fn budget_row(b: Option<&Budget>) -> Markup {
    match b {
        None => html! { span.not-known { "not reported" } },
        Some(b) => {
            let unit = word(&UNITS, &b.unit).unwrap_or("calls");
            html! {
                data.num value=(b.used) { (b.used) } " of " data.num value=(b.cap) { (b.cap) } " " (unit)
                // `used > cap` is refused by `check_budget`; a zero cap with nothing used is not "reached".
                @if b.cap == 0 { " " (badge(Tone::Unknown, "zero cap")) }
                @else if b.used >= b.cap { " " (badge(Tone::Warn, "cap reached")) }
            }
        }
    }
}

fn row(label: &str, value: Markup) -> Markup {
    html! { div.kv-row { dt { (label) } dd { (value) } } }
}

fn render_line1(l: &Line1) -> Markup {
    let mode = word(&LINE1_MODES, &l.mode).unwrap_or("Not known");
    let (status, tone) = status_word(&LINE1_STATUS, &l.status).unwrap_or(("Not known", Tone::Unknown));
    html! {
        h3 { "Line 1: the front line" }
        dl.kv {
            (row("Status", badge(tone, status)))
            (row("Questions", html! { (mode) }))
            (row("Bounds version", match &l.thresholds_version {
                Some(v) => html! { code { (shown(v, MAX_CODE_CHARS)) } },
                None => html! { span.not-known { "not reported" } },
            }))
            (row("Answered", count_or_dash(Some(l.answered))))
            (row("Would have cleared (trial; nothing cleared)", count_or_dash(Some(l.would_clear))))
            (row("Of those, also under the strict bounds", count_or_dash(Some(l.strict_would_clear))))
            (row("Passed on to a person", count_or_dash(Some(l.passed_on))))
            (row("Of those, held by ContextGuard", count_or_dash(Some(l.context_guard))))
            @if l.mode == "kev4b_3q" { (row("Of those, held by the context-anomaly question", count_or_dash(Some(l.context_anomaly)))) }
            (row("Calls with no usable answer", count_or_dash(Some(l.refused))))
            (row("Faults", count_or_dash(Some(l.faults))))
            (row("Budget used", budget_row(l.budget.as_ref())))
        }
        @if let Some(leans) = &l.leans {
            p { "Triage leans (non-binding; never clear anything):" }
            dl.kv {
                (row("Likely routine", count_or_dash(Some(leans.likely_routine))))
                (row("Likely suspicious", count_or_dash(Some(leans.likely_suspicious))))
                (row("Needs triage", count_or_dash(Some(leans.needs_triage))))
            }
        }
        @if !l.fault_codes.is_empty() {
            p { "Faults by code:" }
            ul { @for c in &l.fault_codes { li { code { (shown(&c.code, MAX_CODE_CHARS)) } ": " data.num value=(c.count) { (c.count) } } } }
        }
    }
}

fn render_advisory(title: &str, a: &Advisory) -> Markup {
    let (status, tone) = status_word(&ADVISORY_STATUS, &a.status).unwrap_or(("Not known", Tone::Unknown));
    html! {
        h3 { (title) }
        dl.kv {
            (row("Status", badge(tone, status)))
            (row("Model", match &a.model {
                Some(m) => html! { (shown(m, MAX_LABEL_CHARS)) },
                None => html! { span.not-known { "not reported" } },
            }))
            (row("Permit", match &a.permit {
                Some(p) => html! { (word(&PERMITS, p).unwrap_or("Not known")) },
                None => html! { span.not-known { "not reported" } },
            }))
            (row("Serving setup", if a.serving_attested {
                html! { "Attested by the summary's producer (not checked by this console)" }
            } else {
                badge(Tone::Unknown, "Not attested")
            }))
            (row("Answered", count_or_dash(a.answered)))
            (row("Calls used", budget_row(a.calls.as_ref())))
            (row("Authority", html! { "None: performs nothing" }))
        }
    }
}

const FIXED_LIMITS: [&str; 4] = [
    "This pane shows a summary its producer wrote; this console does not authenticate the producer, re-read the cases or recount the numbers.",
    "Only evidence references the manager admitted are listed; a reference is a pointer, not the evidence itself.",
    "No model line has enforcement authority; trial and advice answers are records, not decisions.",
    "Freshness is not judged here; the time shown is when the summary says it was made.",
];

/// The pane, from a checked summary.
pub fn render_summary(s: &Summary) -> Result<Markup> {
    s.check()?;
    let unattested: Vec<&str> = [("Line 2", &s.line2), ("Line 3", &s.line3)]
        .into_iter()
        .filter_map(|(name, line)| line.as_ref().filter(|a| !a.serving_attested).map(|_| name))
        .collect();
    let markup = html! {
        section.card aria-label="AI explanation and budget" id="ai-budget" {
            header.card-head { h2 { "AI explanation and budget" } p.card-sub { "Read-only summary; no action authority" } }
            (notice(Tone::Info, "Advice and records only.", NO_AUTHORITY))
            p.fine { "Summary made " (format_time(Some(s.generated_at_unix as f64))) "." }
            @if !unattested.is_empty() {
                (notice(Tone::Unknown, "Serving status not attested.",
                    &format!("{} is shown as reported; which model setup served it is not attested.", unattested.join(" and "))))
            }
            @match &s.line1 {
                Some(l) => (render_line1(l)),
                None => { h3 { "Line 1: the front line" } p { span.not-known { "Not reported in this summary." } } }
            }
            @match &s.line2 {
                Some(a) => (render_advisory("Line 2: the second opinion", a)),
                None => { h3 { "Line 2: the second opinion" } p { span.not-known { "Not reported in this summary." } } }
            }
            @match &s.line3 {
                Some(a) => (render_advisory("Line 3: the big-model trial", a)),
                None => { h3 { "Line 3: the big-model trial" } p { span.not-known { "Not reported in this summary." } } }
            }
            h3 { "Admitted evidence references" }
            @if s.admitted_evidence.is_empty() {
                p { span.not-known { "None listed." } }
            } @else {
                ul { @for r in &s.admitted_evidence {
                    li { (word(&EVIDENCE_KINDS, &r.kind).unwrap_or("Reference")) ": " code { (shown(&r.reference, MAX_CODE_CHARS)) } }
                } }
            }
            h3 { "Deterministic findings" }
            @if s.deterministic_findings.is_empty() {
                p { span.not-known { "None listed." } }
            } @else {
                ul { @for f in &s.deterministic_findings {
                    li { code { (shown(&f.code, MAX_CODE_CHARS)) } ": " data.num value=(f.count) { (f.count) } }
                } }
            }
            h3 { "Inference limitations" }
            ul {
                @for l in FIXED_LIMITS { li { (l) } }
                @for l in &s.limitations { li { "From the summary: " (shown(l, MAX_TEXT_CHARS)) } }
            }
        }
    };
    if markup.0.len() > MAX_AI_BUDGET_HTML_BYTES {
        return Err(HTML_BOUND);
    }
    Ok(markup)
}

fn fallback(body: &str) -> Markup {
    card("AI explanation and budget", Some("Read-only summary; no action authority"), notice(Tone::Unknown, "The AI summary is not shown.", body))
}

/// The pane for the overview's `ai_budget` member: `None` when the member is absent (the pane is
/// not drawn at all), else the pane or a fixed fail-closed notice.
pub fn render_member(member: Option<&Value>) -> Option<Markup> {
    const NOT_VALIDATED: &str = "The summary could not be validated. Nothing about the model lines is inferred from it.";
    Some(match envelope(member?, "summary") {
        Envelope::Available(summary) => match summary_from_value(summary).and_then(|s| render_summary(&s)) {
            Ok(m) => m,
            Err(_) => fallback(NOT_VALIDATED),
        },
        Envelope::Unavailable(Unavailable::Missing) => fallback("The configured summary file is missing."),
        Envelope::Unavailable(Unavailable::Unreadable) => fallback("The configured summary file could not be read as a private file."),
        Envelope::Unavailable(Unavailable::Invalid) => fallback("The configured summary was refused."),
        Envelope::Malformed => fallback(NOT_VALIDATED),
    })
}

#[cfg(test)]
#[path = "ai_budget_tests.rs"]
mod tests;
