//! The "Related cases" card: what one operator-initiated retrospective report
//! (`spud_cases::retrospective`, schema [`REPORT_SCHEMA`]) says about the case on the page.
//!
//! Off by default: only [`crate::case_sections`] calls this module, and only when an operator's
//! report is configured ([`crate::api::Config::retrospective_report`]). Nothing here asks for a
//! report: an operator selects the cases and a caller hands over the finished report's JSON. This
//! crate does not depend on `spud-cases`, so [`project`] reads the document strictly by its schema:
//! bounded, no unknown member, its own digest recomputed, and every claim checked against the
//! others. Anything else is refused whole with one fixed code. `spudd`'s test
//! `retrospective_parity` feeds it real `spud-cases` reports.
//!
//! Rules:
//! - Links are shared recorded facts. No case is merged, changed, ordered in time or blamed.
//! - Each related case's own verdict, severity and state are shown as recorded.
//! - [`RelatedCases::incomplete_at_bound`] is the report's own `incomplete`, shown with every
//!   kind of reason; no match is never said to be proof of none.
//! - Every text passes through [`crate::redact::redact`]; an address therefore shows as a marker.

use std::collections::{BTreeMap, BTreeSet};

use maud::{Markup, html};
use serde::Deserialize;
use spud_proto::strict::{self, Limits, ParseErrorKind};
use spud_proto::types::EventId;
use spud_proto::{Sha256Hex, Value, digest::digest_excluding};

use crate::logic::{Tone, format_time};
use crate::redact::{Tally, redact};
use crate::views::{card, fold, notice, safe_text};

/// The schema of the report read.
pub const REPORT_SCHEMA: &str = "spudguard.retrospective_links.v1";
/// The statement every report of that schema carries.
pub const REPORT_STATEMENT: &str = "Shared recorded facts only. A link does not merge cases, change a verdict, order events in time or assign cause or responsibility.";
/// Largest report read. The largest the producer's own bounds allow from a store is under 1 MiB.
pub const MAX_REPORT_BYTES: usize = 2 * 1024 * 1024;
/// Fewest and most cases in a report, as the producer bounds them.
pub const SELECTED_CASES: std::ops::RangeInclusive<usize> = 2..=16;
/// Most links in a report, as the producer bounds them.
pub const MAX_LINKS: usize = 128;
/// Most citations on one link, as the producer bounds them.
pub const MAX_CITATIONS: usize = 32;
/// Largest time window, in seconds, as the producer bounds it.
pub const MAX_WINDOW_SECS: u32 = 86_400;
/// Longest text shown for one value, in characters (after redaction).
pub const MAX_TEXT_CHARS: usize = 160;

const LIMITS: Limits = Limits {
    max_bytes: MAX_REPORT_BYTES,
    max_depth: 8,
    max_string_bytes: 8192,
    max_container_items: 1024,
    max_total_values: 65_536,
    allow_floats: true,
};

/// Fixed, input-free refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{code}")]
pub struct RetrospectiveViewError {
    code: &'static str,
}

impl RetrospectiveViewError {
    /// Stable, log-safe code.
    pub fn code(&self) -> &'static str {
        self.code
    }

    /// The report is of another selection: it says nothing about the case asked for.
    pub fn is_not_selected(&self) -> bool {
        *self == NOT_SELECTED
    }
}

const FORMAT: RetrospectiveViewError = RetrospectiveViewError { code: "retrospective_report_format" };
const BOUND: RetrospectiveViewError = RetrospectiveViewError { code: "retrospective_report_bound" };
const UNSUPPORTED: RetrospectiveViewError = RetrospectiveViewError { code: "retrospective_report_unsupported" };
const DIGEST: RetrospectiveViewError = RetrospectiveViewError { code: "retrospective_report_digest" };
const IDENTIFIER: RetrospectiveViewError = RetrospectiveViewError { code: "retrospective_report_identifier" };
const CONTRADICTION: RetrospectiveViewError = RetrospectiveViewError { code: "retrospective_report_contradiction" };
const NOT_SELECTED: RetrospectiveViewError = RetrospectiveViewError { code: "retrospective_case_not_selected" };

type Result<T> = std::result::Result<T, RetrospectiveViewError>;

// --------------------------------------------------------------------------------- the report

/// What two cases share. The report's own link kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    /// The same source address.
    SharedSourceIp,
    /// The same machine or device.
    SharedAsset,
    /// The same detection rule.
    SharedRuleId,
    /// The same account name.
    SharedPrincipal,
    /// The same file digest.
    SharedArtifactDigest,
    /// Observation times within the report's window.
    OverlappingTimeWindow,
}

impl LinkKind {
    /// Plain words for the page.
    pub const fn words(self) -> &'static str {
        match self {
            LinkKind::SharedSourceIp => "Same source address",
            LinkKind::SharedAsset => "Same machine or device",
            LinkKind::SharedRuleId => "Same rule",
            LinkKind::SharedPrincipal => "Same account",
            LinkKind::SharedArtifactDigest => "Same file digest",
            LinkKind::OverlappingTimeWindow => "Close in time",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Unavailable {
    StoreLacksPrincipalFields,
    StoreLacksArtifactDigestFields,
    StoreLacksNonWazuhAssetFields,
    StoredAssetClaimIncomplete,
}

impl Unavailable {
    const fn words(self) -> &'static str {
        match self {
            Unavailable::StoreLacksPrincipalFields => "the stored record has no account name",
            Unavailable::StoreLacksArtifactDigestFields => "the stored record has no file digest",
            Unavailable::StoreLacksNonWazuhAssetFields => "the stored record names no machine",
            Unavailable::StoredAssetClaimIncomplete => "the stored record names its machine only in part",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Verdict {
    status: Option<String>,
    reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaseIn {
    case_id: String,
    state: String,
    severity: Option<String>,
    original_verdict: Option<Verdict>,
    opened_at: Option<f64>,
    clock_uncertainty: bool,
    source_clock_untrusted: bool,
    evidence_available: bool,
    record_digest: Option<Sha256Hex>,
    evidence_count: usize,
    evidence_considered: usize,
    evidence_digest: Sha256Hex,
    evidence_refs: Vec<String>,
    indicators_considered: usize,
    indicators_rejected: usize,
    invalid_timestamps: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CitationIn {
    case_id: String,
    evidence_ref: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkIn {
    kind: LinkKind,
    value: String,
    case_ids: Vec<String>,
    supporting_evidence_refs: Vec<CitationIn>,
    refs_truncated: bool,
    clock_ordering_uncertain: bool,
}

#[derive(Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case", deny_unknown_fields)]
enum BoundIn {
    MissingCase { case_id: String },
    ArchivedEvidenceUnavailable { case_id: String },
    EvidenceUnreadable { case_id: String },
    IndicatorsUnavailable { case_id: String, kind: LinkKind, unavailable: Unavailable },
    EvidenceBoundHit { case_id: String, supplied: usize, kept: usize },
    IndicatorBoundHit { case_id: String, found: usize, kept: usize },
    RefBoundHit { kind: LinkKind, value: String, found: usize, kept: usize },
    LinkBoundHit { found: usize, kept: usize },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    schema: String,
    statement: String,
    selected_case_ids: Vec<String>,
    duplicates_removed: usize,
    time_window_secs: u32,
    link_kinds: Vec<LinkKind>,
    cases: Vec<CaseIn>,
    missing_case_ids: Vec<String>,
    unavailable_case_ids: Vec<String>,
    links: Vec<LinkIn>,
    incomplete: bool,
    bounds_hit: Vec<BoundIn>,
    execution: String,
    report_digest: Sha256Hex,
}

// ------------------------------------------------------------------------------ the projection

/// One thing a related case shares with the case on the page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reason {
    kind: LinkKind,
    value: String,
    clock_ordering_uncertain: bool,
    citations: usize,
    citations_truncated: bool,
}

impl Reason {
    /// What is shared.
    pub fn kind(&self) -> LinkKind {
        self.kind
    }

    /// The shared value, redacted; for a time link, the window in words.
    pub fn value(&self) -> &str {
        &self.value
    }

    /// The clocks may disagree (every time link).
    pub fn clock_ordering_uncertain(&self) -> bool {
        self.clock_ordering_uncertain
    }
}

/// Another selected case, as recorded, with what it shares with the case on the page.
#[derive(Clone, Debug, PartialEq)]
pub struct RelatedCase {
    case_id: EventId,
    state: String,
    severity: Option<String>,
    verdict: Option<String>,
    opened_at: Option<f64>,
    clock_uncertain: bool,
    evidence_available: bool,
    evidence: String,
    record_digest: Option<Sha256Hex>,
    evidence_digest: Sha256Hex,
    reasons: Vec<Reason>,
}

impl RelatedCase {
    /// The case id.
    pub fn case_id(&self) -> &EventId {
        &self.case_id
    }

    /// What it shares, in the report's order. Empty: no shared recorded fact was found.
    pub fn reasons(&self) -> &[Reason] {
        &self.reasons
    }

    /// Its recorded verdict, redacted.
    pub fn verdict(&self) -> Option<&str> {
        self.verdict.as_deref()
    }
}

/// What one report says about one case. Built only by [`project`].
#[derive(Clone, Debug, PartialEq)]
pub struct RelatedCases {
    case_id: EventId,
    cases: Vec<RelatedCase>,
    missing: Vec<EventId>,
    unavailable: Vec<EventId>,
    links_between_others: usize,
    duplicates_removed: usize,
    incomplete_at_bound: bool,
    bounds: Vec<String>,
    redactions: Tally,
}

impl RelatedCases {
    /// The case on the page.
    pub fn case_id(&self) -> &EventId {
        &self.case_id
    }

    /// The other selected cases, sorted by id.
    pub fn cases(&self) -> &[RelatedCase] {
        &self.cases
    }

    /// The report stopped at a bound or could not read something.
    pub fn incomplete_at_bound(&self) -> bool {
        self.incomplete_at_bound
    }

    /// Why, one sentence for each kind of reason.
    pub fn bounds(&self) -> &[String] {
        &self.bounds
    }

    /// Redactions made.
    pub fn redactions(&self) -> Tally {
        self.redactions
    }
}

fn ids(raw: &[String]) -> Result<BTreeSet<EventId>> {
    let out: BTreeSet<EventId> = raw.iter().map(|s| EventId::parse(s).map_err(|_| IDENTIFIER)).collect::<Result<_>>()?;
    // The producer lists ids sorted and distinct.
    if out.len() == raw.len() && out.iter().map(EventId::as_str).eq(raw.iter().map(String::as_str)) { Ok(out) } else { Err(CONTRADICTION) }
}

fn clean(text: &str, tally: &mut Tally) -> String {
    safe_text(&redact(text, tally), MAX_TEXT_CHARS)
}

fn window_words(secs: u32) -> String {
    match (secs % 3600, secs % 60) {
        (0, _) => format!("within {} h of each other", secs / 3600),
        (_, 0) => format!("within {} min of each other", secs / 60),
        _ => format!("within {secs} s of each other"),
    }
}

/// Check a link against the rest of its report; its cases.
fn check_link(link: &LinkIn, report: &Report, read: &BTreeSet<EventId>) -> Result<BTreeSet<EventId>> {
    if link.supporting_evidence_refs.len() > MAX_CITATIONS {
        return Err(BOUND);
    }
    let cases = ids(&link.case_ids)?;
    let time = link.kind == LinkKind::OverlappingTimeWindow;
    let sound = cases.len() >= 2
        && cases.is_subset(read)
        && report.link_kinds.contains(&link.kind)
        && link.clock_ordering_uncertain == time
        && (!time || (cases.len() == 2 && link.value == format!("within_{}s", report.time_window_secs)))
        && !link.value.is_empty()
        && !link.supporting_evidence_refs.is_empty()
        && link.supporting_evidence_refs.iter().all(|c| !c.evidence_ref.is_empty() && link.case_ids.contains(&c.case_id));
    if sound { Ok(cases) } else { Err(CONTRADICTION) }
}

/// The reasons a report is incomplete, one sentence for each kind, so a long list stays readable
/// and nothing in it is dropped.
fn bound_words(bounds: &[BoundIn], selected: &BTreeSet<EventId>) -> Result<Vec<String>> {
    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    enum Group {
        Links(usize, usize),
        Missing,
        Archived,
        Unreadable,
        Evidence,
        Indicators,
        Kind(LinkKind, Unavailable),
        Citations(LinkKind),
    }
    let mut groups: BTreeMap<Group, usize> = BTreeMap::new();
    for bound in bounds {
        let (case, group, counts) = match bound {
            BoundIn::MissingCase { case_id } => (Some(case_id), Group::Missing, None),
            BoundIn::ArchivedEvidenceUnavailable { case_id } => (Some(case_id), Group::Archived, None),
            BoundIn::EvidenceUnreadable { case_id } => (Some(case_id), Group::Unreadable, None),
            BoundIn::IndicatorsUnavailable { case_id, kind, unavailable } => (Some(case_id), Group::Kind(*kind, *unavailable), None),
            BoundIn::EvidenceBoundHit { case_id, supplied, kept } => (Some(case_id), Group::Evidence, Some((*supplied, *kept))),
            BoundIn::IndicatorBoundHit { case_id, found, kept } => (Some(case_id), Group::Indicators, Some((*found, *kept))),
            BoundIn::RefBoundHit { kind, value, found, kept } => {
                if value.is_empty() {
                    return Err(CONTRADICTION);
                }
                (None, Group::Citations(*kind), Some((*found, *kept)))
            }
            BoundIn::LinkBoundHit { found, kept } => (None, Group::Links(*found, *kept), Some((*found, *kept))),
        };
        if let Some(case) = case
            && !selected.contains(&EventId::parse(case).map_err(|_| IDENTIFIER)?)
        {
            return Err(CONTRADICTION);
        }
        if counts.is_some_and(|(found, kept)| kept >= found) {
            return Err(CONTRADICTION);
        }
        *groups.entry(group).or_default() += 1;
    }
    Ok(groups
        .into_iter()
        .map(|(group, n)| match group {
            Group::Links(found, kept) => format!("{found} links were found and only {kept} are in the report."),
            Group::Missing => format!("Selected cases not found: {n}."),
            Group::Archived => format!("Selected cases whose evidence is archived or not loaded: {n}."),
            Group::Unreadable => format!("Selected cases whose stored record failed its check: {n}."),
            Group::Evidence => format!("Selected cases with more evidence than the report reads: {n}."),
            Group::Indicators => format!("Selected cases with more details than the report compares: {n}."),
            Group::Kind(kind, why) => format!("\"{}\" cannot be checked for {n} of the selected cases: {}.", kind.words(), why.words()),
            Group::Citations(kind) => format!("\"{}\": links that list only some of their evidence: {n}.", kind.words()),
        })
        .collect())
}

fn related_case(c: &CaseIn, case_id: EventId, reasons: Vec<Reason>, tally: &mut Tally) -> RelatedCase {
    let verdict = c.original_verdict.as_ref().map(|v| {
        let part = |p: &Option<String>| p.as_deref().unwrap_or("not recorded").to_owned();
        clean(&format!("{} · reason: {}", part(&v.status), part(&v.reason)), tally)
    });
    RelatedCase {
        case_id,
        state: clean(&c.state, tally),
        severity: c.severity.as_deref().map(|s| clean(s, tally)),
        verdict,
        opened_at: c.opened_at,
        clock_uncertain: c.clock_uncertainty || c.source_clock_untrusted,
        evidence_available: c.evidence_available,
        evidence: format!(
            "{} of {} pieces read; {} details compared, {} refused; {} times not valid",
            c.evidence_considered, c.evidence_count, c.indicators_considered, c.indicators_rejected, c.invalid_timestamps
        ),
        record_digest: c.record_digest.clone(),
        evidence_digest: c.evidence_digest.clone(),
        reasons,
    }
}

/// Read one report and keep what it says about `case_id`, or refuse it whole.
pub fn project(case_id: &str, report: &[u8]) -> Result<RelatedCases> {
    let case_id = EventId::parse(case_id).map_err(|_| IDENTIFIER)?;
    if report.len() > MAX_REPORT_BYTES {
        return Err(BOUND);
    }
    let value = strict::parse(report, &LIMITS).map_err(|e| match e.kind {
        ParseErrorKind::TooLarge | ParseErrorKind::TooDeep | ParseErrorKind::Budget => BOUND,
        _ => FORMAT,
    })?;
    let Value::Object(map) = &value else { return Err(FORMAT) };
    match map.get("schema") {
        Some(Value::String(s)) if s == REPORT_SCHEMA => {}
        _ => return Err(UNSUPPORTED),
    }
    let digest = digest_excluding(map, "report_digest");
    let report: Report = spud_proto::de::from_value(value).map_err(|_| FORMAT)?;
    if report.schema != REPORT_SCHEMA || report.statement != REPORT_STATEMENT || report.execution != "none" {
        return Err(UNSUPPORTED);
    }
    if report.report_digest != digest {
        return Err(DIGEST);
    }
    if !SELECTED_CASES.contains(&report.selected_case_ids.len())
        || report.links.len() > MAX_LINKS
        || !(1..=MAX_WINDOW_SECS).contains(&report.time_window_secs)
    {
        return Err(BOUND);
    }

    let selected = ids(&report.selected_case_ids)?;
    let read = ids(&report.cases.iter().map(|c| c.case_id.clone()).collect::<Vec<_>>())?;
    let missing = ids(&report.missing_case_ids)?;
    let unavailable = ids(&report.unavailable_case_ids)?;
    let parts = read.len() + missing.len() + unavailable.len();
    let union: BTreeSet<EventId> = read.iter().chain(&missing).chain(&unavailable).cloned().collect();
    // Every selected case is in exactly one of the three.
    if union != selected || parts != selected.len() {
        return Err(CONTRADICTION);
    }
    if !selected.contains(&case_id) {
        return Err(NOT_SELECTED);
    }
    let gaps = !missing.is_empty() || !unavailable.is_empty() || report.cases.iter().any(|c| !c.evidence_available);
    if report.incomplete == report.bounds_hit.is_empty()
        || (gaps && !report.incomplete)
        || (report.links.iter().any(|l| l.refs_truncated) && !report.incomplete)
        || report.cases.iter().any(|c| c.evidence_refs.len() != c.evidence_considered || c.evidence_considered > c.evidence_count)
    {
        return Err(CONTRADICTION);
    }
    let bounds = bound_words(&report.bounds_hit, &selected)?;

    let mut redactions = Tally::default();
    let mut reasons: BTreeMap<EventId, Vec<Reason>> = BTreeMap::new();
    let mut links_between_others = 0;
    for link in &report.links {
        let cases = check_link(link, &report, &read)?;
        if !cases.contains(&case_id) {
            links_between_others += 1;
            continue;
        }
        let value = if link.kind == LinkKind::OverlappingTimeWindow {
            window_words(report.time_window_secs)
        } else {
            clean(&link.value, &mut redactions)
        };
        for other in cases.into_iter().filter(|c| *c != case_id) {
            reasons.entry(other).or_default().push(Reason {
                kind: link.kind,
                value: value.clone(),
                clock_ordering_uncertain: link.clock_ordering_uncertain,
                citations: link.supporting_evidence_refs.len(),
                citations_truncated: link.refs_truncated,
            });
        }
    }
    let mut cases = Vec::new();
    for c in &report.cases {
        let id = EventId::parse(&c.case_id).map_err(|_| IDENTIFIER)?;
        if id != case_id {
            let mine = reasons.remove(&id).unwrap_or_default();
            cases.push(related_case(c, id, mine, &mut redactions));
        }
    }
    Ok(RelatedCases {
        case_id,
        cases,
        missing: missing.into_iter().collect(),
        unavailable: unavailable.into_iter().collect(),
        links_between_others,
        duplicates_removed: report.duplicates_removed,
        incomplete_at_bound: report.incomplete,
        bounds,
        redactions,
    })
}

// --------------------------------------------------------------------------------------- page

/// Where a related case's id leads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaseLinks {
    /// Nowhere: the id alone.
    None,
    /// The console's case page, live or offline (`/cases/<id>`).
    Page,
}

fn case_ref(id: &EventId, links: CaseLinks) -> Markup {
    let href = match links {
        CaseLinks::None => None,
        CaseLinks::Page => Some(format!("/cases/{id}")),
    };
    html! {
        @match href {
            Some(href) => a href=(href) { code.wrap { (id) } },
            None => code.wrap { (id) },
        }
    }
}

fn case_row(c: &RelatedCase, links: CaseLinks) -> Markup {
    html! {
        li {
            p { (case_ref(&c.case_id, links)) }
            @if c.reasons.is_empty() {
                p { "No shared recorded fact found with this case." }
            } @else {
                ul {
                    @for r in &c.reasons {
                        li {
                            strong { (r.kind.words()) } ": " (r.value)
                            @if r.clock_ordering_uncertain { ". Clocks may disagree; this says nothing about which came first." }
                            span.fine { " (evidence cited: " (r.citations) @if r.citations_truncated { ", more not listed" } ")" }
                        }
                    }
                }
            }
            p {
                "Its own verdict, unchanged: " (c.verdict.as_deref().unwrap_or("none recorded"))
                " · state " (c.state) " · severity " (c.severity.as_deref().unwrap_or("not recorded"))
            }
            @if !c.evidence_available { p { strong { "Its evidence could not be read here." } } }
            @if c.clock_uncertain { p.fine { "Its recorded time is missing, not valid or from a clock that is not trusted." } }
            p.fine {
                "Opened " (format_time(c.opened_at)) " (manager's clock). Evidence: " (c.evidence) ". Evidence digest "
                code.wrap { (c.evidence_digest) }
                @if let Some(d) = &c.record_digest { ", record digest " code.wrap { (d) } }
            }
        }
    }
}

/// The "Related cases" card; nothing at all where no operator asked for a report.
pub fn render_related_cases(related: Option<&RelatedCases>, links: CaseLinks) -> Markup {
    let Some(r) = related else { return html! {} };
    let (linked, unlinked): (Vec<_>, Vec<_>) = r.cases.iter().partition(|c| !c.reasons.is_empty());
    let others = linked.len() + unlinked.len();
    let id_list = |title: &str, list: &[EventId]| html! {
        @if !list.is_empty() {
            p { (title) @for id in list { " " (case_ref(id, CaseLinks::None)) } }
        }
    };
    let body = html! {
        @if r.incomplete_at_bound {
            (notice(Tone::Warn, "This report is incomplete (incomplete_at_bound).",
                "It stopped at a limit or could not read something, so a case or link that is not listed may still exist."))
            ul { @for b in &r.bounds { li { (b) } } }
        }
        @if linked.is_empty() {
            (notice(Tone::Info, "No shared recorded fact found.", if r.incomplete_at_bound {
                "That is not proof that there is none: the report is incomplete."
            } else {
                "That covers only the selected cases and the facts their records hold."
            }))
        } @else {
            p { "Other selected cases that share a recorded fact with this one: " (linked.len()) " of " (others) "." }
            ol.timeline { @for c in &linked { (case_row(c, links)) } }
        }
        (id_list("Selected, not found:", &r.missing))
        (id_list("Selected, evidence not readable here:", &r.unavailable))
        @if !unlinked.is_empty() {
            (fold(None, &format!("Selected cases with nothing shared ({})", unlinked.len()), html! {
                ol.timeline { @for c in &unlinked { (case_row(c, links)) } }
            }))
        }
        @if r.links_between_others > 0 {
            p.fine { "Links only between the other selected cases: " (r.links_between_others) "." }
        }
        @if r.duplicates_removed > 0 {
            p.fine { "Repeated selections, counted once: " (r.duplicates_removed) "." }
        }
        p.fine { "Cases are listed by id, not by time. " (REPORT_STATEMENT) }
        @if r.redactions.total() > 0 {
            p.fine { "Private details replaced with a marker: " (r.redactions.total()) "." }
        }
    };
    card("Related cases", Some("From the cases an operator selected, read-only"), body)
}

#[cfg(test)]
#[path = "retrospective_view_tests.rs"]
mod tests;
