//! The sanitized, offline, printable case or status report: one self-contained HTML document a
//! browser can print or save as PDF ("Print, Save as PDF").
//!
//! Private by default and opt-in: the console serves it only when an owner-private input file is
//! configured ([`crate::api::Config::printable_export_input`]), at [`ROUTE`], behind the same
//! guard as every other page. Without the setting the path is an ordinary 404. Nothing here
//! publishes, uploads, writes or sends the document anywhere; the person who asked for it decides
//! what to do with what their browser shows.
//!
//! Rules:
//! - Allowlisted input only: [`ExportInput`] names every member (unknown members are refused), is
//!   read under strict JSON limits ([`EXPORT_JSON_LIMITS`]) and checked whole before anything is
//!   drawn. No raw blob, log or free-form JSON reaches the page.
//! - Sanitization is always on; there is no unsanitized mode. Every text, code and reference
//!   passes through [`crate::redact::redact`] before it is bounded, and the header shows the
//!   number of redactions applied, by kind.
//! - Bounds are shown, never hidden: lists and texts cut at a display bound say so
//!   (`truncated_at_bound`), and a producer's own `incomplete` and `truncated_at_bound` flags are
//!   repeated in the header.
//! - Clock order is never invented: a timeline carries an explicit `clock_ordering`
//!   (`uncertain` or `sequence_only`), drawn as a banner; entries are listed in the producer's
//!   sequence, which is not proof of cause and effect.
//! - The document holds no script, no external stylesheet, font, image, frame or form, and no
//!   link. Its one inline stylesheet is a constant, allowed by hash in the document's own
//!   content policy and in the response's ([`export_csp`]).
//! - Pure apart from [`document_from_file`], which reads one owner-only file.

use std::sync::LazyLock;

use base64::Engine;
use maud::{DOCTYPE, Markup, html};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use spud_proto::strict::Limits;

use crate::bounded_json;
use crate::logic::format_time;
use crate::redact::{Tally, redact, visibly_blank};
use crate::views::safe_text;

/// The schema the input names.
pub const EXPORT_SCHEMA: &str = "spudguard.printable_export_input/v1";
/// The console path that serves the document when configured.
pub const ROUTE: &str = "/export/report.html";
/// Largest input file read, in bytes.
pub const MAX_EXPORT_INPUT_BYTES: usize = 128 * 1024;
/// Strict JSON limits for the input.
pub const EXPORT_JSON_LIMITS: Limits = Limits {
    max_bytes: MAX_EXPORT_INPUT_BYTES,
    max_depth: 6,
    max_string_bytes: 2048,
    max_container_items: 512,
    max_total_values: 16_384,
    allow_floats: false,
};
/// Complete document ceiling, checked after rendering; an over-long document is refused, never cut.
pub const MAX_EXPORT_HTML_BYTES: usize = 512 * 1024;

/// Most findings drawn.
pub const MAX_FINDINGS: usize = 32;
/// Most evidence counts drawn.
pub const MAX_EVIDENCE: usize = 32;
/// Most timeline entries drawn.
pub const MAX_TIMELINE: usize = 64;
/// Most obligations drawn.
pub const MAX_OBLIGATIONS: usize = 32;
/// Most status items drawn.
pub const MAX_STATUS_ITEMS: usize = 32;
/// Most incomplete reasons drawn.
pub const MAX_REASONS: usize = 16;
/// Longest sentence drawn, in characters (after redaction).
pub const MAX_TEXT_CHARS: usize = 300;
/// Longest title or label drawn, in characters (after redaction).
pub const MAX_TITLE_CHARS: usize = 120;
/// Longest code drawn, in characters (after redaction).
pub const MAX_CODE_CHARS: usize = 96;
/// Longest report id.
pub const MAX_REPORT_ID_CHARS: usize = 64;

/// The fixed private-by-default statement every document carries.
pub const PRIVATE_NOTICE: &str = "Private: for the owner of this SpudGuard install. Sanitized for printing; the console has not published, uploaded or sent this document anywhere.";

/// Fixed safe refusal; no input text or nested error is retained.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{code}")]
pub struct ExportError {
    code: &'static str,
}

impl ExportError {
    /// Stable safe code only.
    pub fn code(&self) -> &'static str {
        self.code
    }
}

const MISSING: ExportError = ExportError { code: "export_input_missing" };
const UNREADABLE: ExportError = ExportError { code: "export_input_unreadable" };
const BOUND: ExportError = ExportError { code: "export_input_bound" };
const FORMAT: ExportError = ExportError { code: "export_input_format" };
const UNSUPPORTED: ExportError = ExportError { code: "export_input_unsupported" };
const CONTRADICTION: ExportError = ExportError { code: "export_input_contradiction" };
const HTML_BOUND: ExportError = ExportError { code: "export_html_bound" };

type Result<T> = std::result::Result<T, ExportError>;

// ------------------------------------------------------------------ input

/// The allowlisted input, as a producer wrote it. Unknown members are refused.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportInput {
    /// [`EXPORT_SCHEMA`].
    pub schema: String,
    /// `sanitized_case_report` or `sanitized_status_report`.
    pub scope: String,
    /// 1 to 64 of letters, digits, `_` and `-`; names the file.
    pub report_id: String,
    /// When the producer made the input (Unix seconds).
    pub generated_at_unix: u64,
    /// The document's title.
    pub title: String,
    /// The case reference (required for a case report).
    #[serde(default)]
    pub case_reference: Option<String>,
    /// The case severity (required for a case report).
    #[serde(default)]
    pub severity: Option<String>,
    /// A short summary.
    #[serde(default)]
    pub summary: Option<String>,
    /// Deterministic findings.
    #[serde(default)]
    pub findings: Vec<Finding>,
    /// Evidence counts by kind.
    #[serde(default)]
    pub evidence_counts: Vec<EvidenceCount>,
    /// The timeline, with its clock ordering.
    #[serde(default)]
    pub timeline: Option<Timeline>,
    /// Recovery and rollback obligations.
    #[serde(default)]
    pub obligations: Vec<Obligation>,
    /// Status items (required for a status report).
    #[serde(default)]
    pub status_items: Vec<StatusItem>,
    /// The producer says its input is incomplete.
    #[serde(default)]
    pub incomplete: bool,
    /// Why, as codes (only with `incomplete`).
    #[serde(default)]
    pub incomplete_reasons: Vec<String>,
    /// The producer cut its own input at one of its bounds.
    #[serde(default)]
    pub truncated_at_bound: bool,
}

/// A deterministic finding.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    /// The rule or check code.
    pub code: String,
    /// One of [`SEVERITIES`].
    pub severity: String,
    /// What it found, in a sentence.
    pub text: String,
}

/// A count of evidence of one kind.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceCount {
    /// The kind, as a code.
    pub kind: String,
    /// How many.
    pub count: u64,
}

/// The timeline.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timeline {
    /// `uncertain` or `sequence_only`.
    pub clock_ordering: String,
    /// Entries, each with a unique sequence number.
    pub entries: Vec<TimelineEntry>,
}

/// One timeline entry.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimelineEntry {
    /// The producer's sequence number (unique).
    pub sequence: u64,
    /// The time a machine reported (not proven in step with any other clock).
    #[serde(default)]
    pub at_unix: Option<u64>,
    /// What happened, in a sentence.
    pub text: String,
}

/// A recovery or rollback obligation.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Obligation {
    /// `recovery` or `rollback`.
    pub kind: String,
    /// `open`, `done` or `unknown`.
    pub status: String,
    /// What is owed, in a sentence.
    pub text: String,
}

/// A status item.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusItem {
    /// What it is about.
    pub label: String,
    /// One of [`STATUS_STATES`].
    pub state: String,
    /// A sentence of detail.
    #[serde(default)]
    pub detail: Option<String>,
}

/// What the document is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportScope {
    /// A sanitized report on one case.
    SanitizedCaseReport,
    /// A sanitized report on the system's status.
    SanitizedStatusReport,
}

impl ExportScope {
    fn parse(s: &str) -> Result<Self> {
        match s {
            "sanitized_case_report" => Ok(Self::SanitizedCaseReport),
            "sanitized_status_report" => Ok(Self::SanitizedStatusReport),
            _ => Err(UNSUPPORTED),
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::SanitizedCaseReport => "Sanitized case report",
            Self::SanitizedStatusReport => "Sanitized status report",
        }
    }
}

/// How far the timeline's clock times may be trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockOrdering {
    /// Times are shown as reported; clocks are not proven in step.
    Uncertain,
    /// Only the sequence is known; no times are shown.
    SequenceOnly,
}

impl ClockOrdering {
    fn parse(s: &str) -> Result<Self> {
        match s {
            "uncertain" => Ok(Self::Uncertain),
            "sequence_only" => Ok(Self::SequenceOnly),
            _ => Err(UNSUPPORTED),
        }
    }

    const fn code(self) -> &'static str {
        match self {
            Self::Uncertain => "uncertain",
            Self::SequenceOnly => "sequence_only",
        }
    }
}

/// Severities a case or a finding may carry.
pub const SEVERITIES: [(&str, &str); 6] =
    [("info", "Info"), ("low", "Low"), ("medium", "Medium"), ("high", "High"), ("critical", "Critical"), ("unknown", "Unknown")];
/// Status item states.
pub const STATUS_STATES: [(&str, &str); 5] =
    [("ok", "OK"), ("degraded", "Degraded"), ("down", "Down"), ("unknown", "Unknown"), ("not_qualified", "Not qualified")];
const OBLIGATION_KINDS: [(&str, &str); 2] = [("recovery", "Recovery"), ("rollback", "Rollback")];
const OBLIGATION_STATUS: [(&str, &str); 3] = [("open", "Open"), ("done", "Done (as reported)"), ("unknown", "Unknown")];

fn word(table: &[(&'static str, &'static str)], code: &str) -> Result<&'static str> {
    table.iter().find(|(c, _)| *c == code).map(|(_, w)| *w).ok_or(UNSUPPORTED)
}

fn is_report_id(s: &str) -> bool {
    (1..=MAX_REPORT_ID_CHARS).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Required text must show something: white space and hidden characters alone are blank.
fn nonblank(s: &str) -> Result<()> {
    if visibly_blank(s) { Err(FORMAT) } else { Ok(()) }
}

impl ExportInput {
    /// Every rule of the input, or the first refusal.
    pub fn check(&self) -> Result<ExportScope> {
        if self.schema != EXPORT_SCHEMA {
            return Err(UNSUPPORTED);
        }
        let scope = ExportScope::parse(&self.scope)?;
        if !is_report_id(&self.report_id) {
            return Err(FORMAT);
        }
        nonblank(&self.title)?;
        for s in [&self.case_reference, &self.summary].into_iter().flatten() {
            nonblank(s)?;
        }
        if let Some(s) = &self.severity {
            word(&SEVERITIES, s)?;
        }
        for f in &self.findings {
            word(&SEVERITIES, &f.severity)?;
            nonblank(&f.code)?;
            nonblank(&f.text)?;
        }
        for e in &self.evidence_counts {
            nonblank(&e.kind)?;
        }
        if let Some(t) = &self.timeline {
            ClockOrdering::parse(&t.clock_ordering)?;
            let mut seen: Vec<u64> = t.entries.iter().map(|e| e.sequence).collect();
            seen.sort_unstable();
            if seen.windows(2).any(|w| w.first() == w.get(1)) {
                return Err(CONTRADICTION);
            }
            for e in &t.entries {
                nonblank(&e.text)?;
            }
        }
        for o in &self.obligations {
            word(&OBLIGATION_KINDS, &o.kind)?;
            word(&OBLIGATION_STATUS, &o.status)?;
            nonblank(&o.text)?;
        }
        for s in &self.status_items {
            word(&STATUS_STATES, &s.state)?;
            nonblank(&s.label)?;
            if let Some(d) = &s.detail {
                nonblank(d)?;
            }
        }
        for r in &self.incomplete_reasons {
            nonblank(r)?;
        }
        if !self.incomplete && !self.incomplete_reasons.is_empty() {
            return Err(CONTRADICTION);
        }
        match scope {
            ExportScope::SanitizedCaseReport if self.case_reference.is_none() || self.severity.is_none() => Err(FORMAT),
            ExportScope::SanitizedStatusReport if self.status_items.is_empty() => Err(FORMAT),
            _ => Ok(scope),
        }
    }
}

/// Strictly parse and check input bytes.
pub fn input_from_bytes(bytes: &[u8]) -> Result<ExportInput> {
    let value = bounded_json::parse(bytes, &EXPORT_JSON_LIMITS).ok_or(BOUND)?;
    let input = ExportInput::deserialize(&value).map_err(|_| FORMAT)?;
    input.check()?;
    Ok(input)
}

// ------------------------------------------------------------------ sanitize

/// Redaction and bounds applied while drawing.
struct Clean {
    tally: Tally,
    cut: bool,
}

impl Clean {
    /// Redact first (so a secret is never half cut), then bound and hide control characters.
    fn text(&mut self, raw: &str, limit: usize) -> String {
        let redacted = redact(raw, &mut self.tally);
        if redacted.chars().count() > limit {
            self.cut = true;
        }
        safe_text(&redacted, limit)
    }

    fn take<'a, T>(&mut self, list: &'a [T], limit: usize) -> &'a [T] {
        if list.len() > limit {
            self.cut = true;
        }
        list.get(..limit.min(list.len())).unwrap_or(&[])
    }
}

// ------------------------------------------------------------------ style and headers

/// The document's only stylesheet: a constant, with print rules. It holds no `&`, `<`, `>` or
/// quote, so escaping leaves it byte for byte as hashed.
pub const STYLE: &str = "\
:root{color-scheme:light}\
body{font-family:system-ui,sans-serif;color:#111;background:#fff;margin:24px auto;max-width:860px;padding:0 16px;line-height:1.45}\
h1{font-size:1.5rem;margin:.2rem 0 .6rem}\
h2{font-size:1.15rem;margin:1.4rem 0 .4rem;border-bottom:1px solid #999}\
.private{border:2px solid #111;padding:.5rem .75rem;font-weight:600}\
.flag{border-left:4px solid #b45309;background:#fff7ed;padding:.4rem .75rem;margin:.5rem 0}\
.clock{border-left:4px solid #1d4ed8;background:#eff6ff;padding:.4rem .75rem;margin:.5rem 0}\
dl.meta{display:grid;grid-template-columns:max-content 1fr;gap:.2rem 1rem}\
dl.meta dt{font-weight:600}\
dl.meta dd{margin:0}\
table{border-collapse:collapse;width:100%}\
th,td{border:1px solid #999;padding:.25rem .5rem;text-align:left;vertical-align:top}\
code{font-family:ui-monospace,monospace;overflow-wrap:anywhere}\
footer{margin-top:2rem;font-size:.85rem;color:#333}\
@media print{\
@page{margin:16mm}\
body{margin:0;max-width:none;padding:0;font-size:11pt}\
section,tr,.flag,.clock,.private{break-inside:avoid;page-break-inside:avoid}\
h2{break-after:avoid;page-break-after:avoid}\
thead{display:table-header-group}\
}";

static STYLE_HASH: LazyLock<String> =
    LazyLock::new(|| format!("'sha256-{}'", base64::engine::general_purpose::STANDARD.encode(Sha256::digest(STYLE.as_bytes()))));

/// The content policy sent with the document: nothing may load, run, post or frame it; only its
/// own constant stylesheet applies (by hash, so no injected style would).
pub fn export_csp() -> String {
    format!("default-src 'none'; style-src {}; base-uri 'none'; form-action 'none'; frame-ancestors 'none'", *STYLE_HASH)
}

/// The same policy inside the document, for a saved copy opened later (a `<meta>` policy cannot
/// carry `frame-ancestors`).
pub fn meta_csp() -> String {
    format!("default-src 'none'; style-src {}; base-uri 'none'; form-action 'none'", *STYLE_HASH)
}

/// The response headers for a served document. The report id is checked to be letters, digits,
/// `_` and `-` only, so the file name is plain ASCII.
pub fn response_headers(report_id: &str) -> Vec<(&'static str, String)> {
    let id = if is_report_id(report_id) { report_id } else { "report" };
    vec![
        ("content-type", "text/html; charset=utf-8".to_owned()),
        ("content-security-policy", export_csp()),
        ("cache-control", "no-store, private".to_owned()),
        ("pragma", "no-cache".to_owned()),
        ("x-content-type-options", "nosniff".to_owned()),
        ("referrer-policy", "no-referrer".to_owned()),
        ("content-disposition", format!("inline; filename=\"spudguard-report-{id}.html\"")),
    ]
}

// ------------------------------------------------------------------ render

/// A rendered document.
#[derive(Clone, Debug, PartialEq)]
pub struct ExportDocument {
    /// The complete HTML.
    pub html: String,
    /// The checked report id.
    pub report_id: String,
    /// Redactions applied, by kind.
    pub redactions: Tally,
    /// Something was cut at a display bound.
    pub truncated_at_display_bound: bool,
}

fn row(label: &str, value: Markup) -> Markup {
    html! { dt { (label) } dd { (value) } }
}

fn flag(title: &str, code: &str, body: &str) -> Markup {
    html! { div.flag role="note" { strong { (title) } " " code { (code) } ". " (body) } }
}

fn body(input: &ExportInput, scope: ExportScope, c: &mut Clean) -> Markup {
    let findings = c.take(&input.findings, MAX_FINDINGS);
    let evidence = c.take(&input.evidence_counts, MAX_EVIDENCE);
    let obligations = c.take(&input.obligations, MAX_OBLIGATIONS);
    let status = c.take(&input.status_items, MAX_STATUS_ITEMS);
    let reasons = c.take(&input.incomplete_reasons, MAX_REASONS);
    let mut timeline: Vec<&TimelineEntry> = input.timeline.iter().flat_map(|t| t.entries.iter()).collect();
    timeline.sort_by_key(|e| e.sequence);
    let shown_timeline = c.take(&timeline, MAX_TIMELINE);
    let ordering = input.timeline.as_ref().and_then(|t| ClockOrdering::parse(&t.clock_ordering).ok());
    html! {
        @if scope == ExportScope::SanitizedCaseReport {
            section aria-label="Case" {
                h2 { "Case" }
                dl.meta {
                    (row("Case reference", html! { code { (c.text(input.case_reference.as_deref().unwrap_or(""), MAX_CODE_CHARS)) } }))
                    (row("Severity", html! { (input.severity.as_deref().and_then(|s| word(&SEVERITIES, s).ok()).unwrap_or("Unknown")) }))
                }
            }
        }
        @if let Some(s) = &input.summary {
            section aria-label="Summary" { h2 { "Summary" } p { (c.text(s, MAX_TEXT_CHARS)) } }
        }
        section aria-label="Deterministic findings" {
            h2 { "Deterministic findings" }
            @if findings.is_empty() { p { "None listed." } } @else {
                table {
                    thead { tr { th scope="col" { "Code" } th scope="col" { "Severity" } th scope="col" { "Finding" } } }
                    tbody { @for f in findings { tr {
                        td { code { (c.text(&f.code, MAX_CODE_CHARS)) } }
                        td { (word(&SEVERITIES, &f.severity).unwrap_or("Unknown")) }
                        td { (c.text(&f.text, MAX_TEXT_CHARS)) }
                    } } }
                }
            }
        }
        section aria-label="Evidence counts" {
            h2 { "Evidence counts" }
            @if evidence.is_empty() { p { "None listed." } } @else {
                table {
                    thead { tr { th scope="col" { "Kind" } th scope="col" { "Count" } } }
                    tbody { @for e in evidence { tr { td { code { (c.text(&e.kind, MAX_CODE_CHARS)) } } td { (e.count) } } } }
                }
            }
        }
        section aria-label="Timeline" {
            h2 { "Timeline" }
            @match ordering {
                None => p { "No timeline supplied." },
                Some(o) => {
                    div.clock role="note" {
                        strong { "Clock ordering: " code { "clock_ordering: " (o.code()) } } ". "
                        @match o {
                            ClockOrdering::Uncertain => "Times are as each machine reported them; the clocks are not proven to agree. Entries are listed in the recorded sequence, which is not proof of cause and effect.",
                            ClockOrdering::SequenceOnly => "Only the recorded sequence is known; no clock times are shown. The sequence is not proof of cause and effect.",
                        }
                    }
                    @if shown_timeline.is_empty() { p { "No entries." } } @else {
                        ol { @for e in shown_timeline { li {
                            "Sequence " (e.sequence)
                            @if let (ClockOrdering::Uncertain, Some(t)) = (o, e.at_unix) { ", reported time " (format_time(Some(t as f64))) " (clock not proven)" }
                            ": " (c.text(&e.text, MAX_TEXT_CHARS))
                        } } }
                    }
                }
            }
        }
        section aria-label="Recovery and rollback obligations" {
            h2 { "Recovery and rollback obligations" }
            @if obligations.is_empty() { p { "None listed. This does not mean none are owed." } } @else {
                table {
                    thead { tr { th scope="col" { "Kind" } th scope="col" { "Status" } th scope="col" { "Obligation" } } }
                    tbody { @for o in obligations { tr {
                        td { (word(&OBLIGATION_KINDS, &o.kind).unwrap_or("Unknown")) }
                        td { (word(&OBLIGATION_STATUS, &o.status).unwrap_or("Unknown")) }
                        td { (c.text(&o.text, MAX_TEXT_CHARS)) }
                    } } }
                }
            }
        }
        @if !status.is_empty() {
            section aria-label="Status" {
                h2 { "Status" }
                table {
                    thead { tr { th scope="col" { "Item" } th scope="col" { "State" } th scope="col" { "Detail" } } }
                    tbody { @for s in status { tr {
                        td { (c.text(&s.label, MAX_TITLE_CHARS)) }
                        td { (word(&STATUS_STATES, &s.state).unwrap_or("Unknown")) }
                        td { @match &s.detail { Some(d) => (c.text(d, MAX_TEXT_CHARS)), None => "Not reported" } }
                    } } }
                }
            }
        }
        @if input.incomplete {
            section aria-label="Why incomplete" {
                h2 { "Why the report is incomplete" }
                @if reasons.is_empty() { p { "No reason given." } } @else {
                    ul { @for r in reasons { li { code { (c.text(r, MAX_CODE_CHARS)) } } } }
                }
            }
        }
    }
}

/// The document, from checked input.
pub fn render_document(input: &ExportInput) -> Result<ExportDocument> {
    let scope = input.check()?;
    let mut c = Clean { tally: Tally::default(), cut: false };
    let title = c.text(&input.title, MAX_TITLE_CHARS);
    // The body is drawn first so the header can show every redaction and cut it made.
    let main = body(input, scope, &mut c);
    let Clean { tally, cut } = c;
    let markup = html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                meta http-equiv="Content-Security-Policy" content=(meta_csp());
                meta name="referrer" content="no-referrer";
                meta name="robots" content="noindex, nofollow, noarchive";
                title { "SpudGuard report " (input.report_id) }
                style { (STYLE) }
            }
            body {
                header {
                    p.private role="note" { (PRIVATE_NOTICE) }
                    h1 { (title) }
                    dl.meta {
                        (row("Scope", html! { (scope.label()) }))
                        (row("Report", html! { code { (input.report_id) } }))
                        (row("Input made", html! { (format_time(Some(input.generated_at_unix as f64))) " (as the producer says)" }))
                        (row("Sanitization", html! { "Always on. " }))
                        (row("Redactions applied", html! {
                            span id="redactions-applied" data-redactions-applied=(tally.total()) { "redactions_applied: " (tally.total()) }
                            @let kinds = tally.by_kind();
                            @if !kinds.is_empty() {
                                " (" @for (i, (k, n)) in kinds.iter().enumerate() { @if i > 0 { ", " } (n) " " (k) } ")"
                            }
                        }))
                    }
                    @if input.incomplete {
                        (flag("Incomplete.", "incomplete", "The producer says this report does not hold everything; what is missing is not inferred."))
                    }
                    @if input.truncated_at_bound {
                        (flag("Truncated at a bound.", "truncated_at_bound", "The producer cut its input at one of its own bounds; more existed than is shown."))
                    }
                    @if cut {
                        (flag("Truncated at a bound.", "truncated_at_bound", "This document cut lists or sentences at its display bounds; more existed than is shown."))
                    }
                }
                main { (main) }
                footer {
                    p { "Made offline by the SpudGuard console from an allowlisted input. It holds no scripts, links or external resources. Use the browser's Print command to save it as PDF." }
                    p { "Findings, counts and obligations are shown as the producer recorded them; this document does not re-check them and grants no authority." }
                }
            }
        }
    };
    let html = markup.into_string();
    if html.len() > MAX_EXPORT_HTML_BYTES {
        return Err(HTML_BOUND);
    }
    Ok(ExportDocument { html, report_id: input.report_id.clone(), redactions: tally, truncated_at_display_bound: cut })
}

/// Read the configured owner-only input file and render it.
pub fn document_from_file(path: &std::path::Path) -> Result<ExportDocument> {
    use crate::ai_budget::Unavailable;
    let bytes = crate::api::optional_private_read(path, MAX_EXPORT_INPUT_BYTES).map_err(|e| match e {
        Unavailable::Missing => MISSING,
        _ => UNREADABLE,
    })?;
    render_document(&input_from_bytes(&bytes)?)
}

#[cfg(test)]
#[path = "printable_export_tests.rs"]
mod tests;
