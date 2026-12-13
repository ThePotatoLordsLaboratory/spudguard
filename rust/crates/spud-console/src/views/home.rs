//! The home page: three questions a person asks on a phone.
//!
//! 1. Is anything wrong?
//! 2. What needs me?
//! 3. Is the system healthy?
//!
//! Rules this page follows:
//! * A positive answer (`Good`) must carry at least one evidence link. The
//!   [`Claim::good`] constructor enforces it: with no link it degrades to
//!   `Unknown`.
//! * Missing, unreadable or old data is `Unknown`, never `Good`.
//! * "Not found" is only said when every source that could have found
//!   something was actually read.

use maud::{Markup, html};
use serde_json::Value as Json;
use spud_proto::types::EventId;

use crate::cases::SEVERITIES;
use crate::logic::{Tone, attention_items, collector_status, format_age};
use crate::sources::{CoverageReport, ModelStatus, PendingDecision, Reading, SensorReport};

use super::{card, fold, models, notice, safe_text, sensors};

/// Where raw status evidence lives.
pub const EVIDENCE_STATUS: &str = "/api/v1/overview";
/// Where the list of cases awaiting review lives.
pub const EVIDENCE_REVIEW_CASES: &str = "/api/v1/cases?source=active&state=needs_review";
/// Cases listed on the home page.
pub const MAX_HOME_CASES: usize = 3;
/// The paged list of every case.
pub const CASE_LIST_PATH: &str = "/case-list";
/// Reasons listed under one answer.
pub const MAX_REASONS: usize = 5;

/// The one title `logic::attention_items` uses when health cannot be read.
const HEALTH_UNREADABLE_TITLE: &str = "Health snapshot unavailable";

/// An answer's strength.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    /// Evidence shows it is fine.
    Good,
    /// Cannot tell. Missing or old data.
    Unknown,
    /// Needs a look.
    Attention,
    /// Something is wrong.
    Problem,
}

impl Verdict {
    /// Display tone.
    pub const fn tone(self) -> Tone {
        match self {
            Verdict::Good => Tone::Ok,
            Verdict::Unknown => Tone::Unknown,
            Verdict::Attention => Tone::Warn,
            Verdict::Problem => Tone::Bad,
        }
    }

    /// Its words. The page draws its mark beside them (colour is never the only signal).
    pub const fn word(self) -> &'static str {
        match self {
            Verdict::Good => "All good",
            Verdict::Unknown => "Can't tell",
            Verdict::Attention => "Needs a look",
            Verdict::Problem => "Problem",
        }
    }

    /// The more serious of two.
    pub fn worst(self, other: Verdict) -> Verdict {
        // Problem > Attention > Unknown > Good.
        self.max(other)
    }
}

/// A link to evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    /// Link text.
    pub label: String,
    /// Same-origin path.
    pub href: String,
}

impl Link {
    fn new(label: &str, href: &str) -> Self {
        Link { label: label.to_owned(), href: href.to_owned() }
    }
}

/// One line under an answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reason {
    /// Text (fixed wording and numbers only).
    pub text: String,
    /// Where to look.
    pub href: Option<String>,
}

/// An answer with its evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    /// Strength.
    pub verdict: Verdict,
    /// One line.
    pub headline: String,
    /// Explanation.
    pub detail: String,
    /// Supporting lines.
    pub reasons: Vec<Reason>,
    /// Evidence links.
    pub evidence: Vec<Link>,
}

impl Claim {
    /// A positive claim. Without evidence it is not allowed to be positive.
    pub fn good(headline: &str, detail: &str, evidence: Vec<Link>) -> Claim {
        if evidence.is_empty() {
            return Claim::unknown(
                "Can't tell",
                "A positive answer needs a link to its evidence, and none is available.",
            );
        }
        Claim { verdict: Verdict::Good, headline: headline.into(), detail: detail.into(), reasons: vec![], evidence }
    }

    /// Cannot tell.
    pub fn unknown(headline: &str, detail: &str) -> Claim {
        Claim { verdict: Verdict::Unknown, headline: headline.into(), detail: detail.into(), reasons: vec![], evidence: vec![] }
    }

    fn with(verdict: Verdict, headline: &str, detail: &str, reasons: Vec<Reason>, evidence: Vec<Link>) -> Claim {
        Claim { verdict, headline: headline.into(), detail: detail.into(), reasons, evidence }
    }
}

/// One row of the case list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseRow {
    /// Case.
    pub event: EventId,
    /// Detector severity, if recognised.
    pub severity: Option<&'static str>,
    /// Short description, untrusted.
    pub description: Option<String>,
}

/// Cases awaiting review.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseList {
    /// Total matching, if the store said.
    pub total: Option<u64>,
    /// The first few.
    pub rows: Vec<CaseRow>,
}

/// Reduce a case-listing JSON page to what the home page uses. Rows that do
/// not carry a valid event ID are skipped; a skipped row makes `total`
/// unreliable, so it is dropped to `None`.
pub fn case_list_from(page: &Json) -> CaseList {
    let cases = page.get("cases").and_then(Json::as_array);
    let mut rows = Vec::new();
    let mut skipped = false;
    for c in cases.into_iter().flatten().take(100) {
        let Some(event) = c.get("event_id").and_then(Json::as_str).and_then(|s| EventId::parse(s).ok()) else {
            skipped = true;
            continue;
        };
        let severity = ["detector_severity", "severity"]
            .iter()
            .filter_map(|k| c.get(*k).and_then(Json::as_str))
            .find_map(|s| SEVERITIES.iter().copied().find(|x| *x == s));
        let description = ["description", "title", "rule_description"]
            .iter()
            .find_map(|k| c.get(*k).and_then(Json::as_str))
            .map(|s| safe_text(s, 160));
        rows.push(CaseRow { event, severity, description });
    }
    let total = if skipped { None } else { page.get("total").and_then(Json::as_u64) };
    CaseList { total, rows }
}

/// Everything the home page reads.
pub struct HomeInput<'a> {
    /// The overview JSON (`Api::overview`).
    pub status: &'a Json,
    /// Case facets, if readable (for open critical/high alerts).
    pub facets: Option<&'a Json>,
    /// Manager time.
    pub now: f64,
    /// Sensors.
    pub sensors: &'a Reading<SensorReport>,
    /// Detection coverage.
    pub coverage: &'a Reading<CoverageReport>,
    /// AI models.
    pub models: &'a Reading<ModelStatus>,
    /// Cases awaiting review.
    pub needs_review: &'a Reading<CaseList>,
    /// Suggested fixes awaiting a decision.
    pub pending: &'a Reading<Vec<PendingDecision>>,
    /// Link case rows to their decision page.
    pub case_links: bool,
}

/// Only pages that exist. Anything else points at the raw status record.
fn local_href(href: &str) -> String {
    match href {
        // The Model page; `/ai` is its older address.
        "/ai" | "/model" => "/model".to_owned(),
        "/coverage" => "/sensors#coverage".to_owned(),
        "/" => "/".to_owned(),
        _ => EVIDENCE_STATUS.to_owned(),
    }
}

fn health_state(status: &Json) -> (&str, &str) {
    let h = status.get("health");
    (
        h.and_then(|h| h.get("status")).and_then(Json::as_str).unwrap_or("unavailable"),
        h.and_then(|h| h.get("reason")).and_then(Json::as_str).unwrap_or(""),
    )
}

/// The "Health reports" row.
pub fn health_claim(input: &HomeInput<'_>) -> Claim {
    let (state, reason) = health_state(input.status);
    let evidence = vec![Link::new("Raw health report", EVIDENCE_STATUS)];
    let items: Vec<_> = attention_items(input.status, input.facets, input.now)
        .into_iter()
        .filter(|i| i.title != HEALTH_UNREADABLE_TITLE)
        .filter(|i| matches!(i.tone, Tone::Bad | Tone::Warn | Tone::Critical))
        .collect();
    let worst_item = items.iter().map(|i| if matches!(i.tone, Tone::Warn) { Verdict::Attention } else { Verdict::Problem }).max();
    let reasons: Vec<Reason> = items
        .iter()
        .take(MAX_REASONS)
        .map(|i| Reason { text: format!("{}. {}", i.title, i.detail), href: Some(local_href(&i.href)) })
        .collect();
    match state {
        "current" => {
            let (_, collector_text, _) = collector_status(input.status.get("collector_status").and_then(Json::as_str));
            let collector_fresh = input.status.get("collector_status").and_then(Json::as_str) == Some("fresh");
            match worst_item {
                Some(v) => Claim::with(v, "Health reports show problems", "Details below.", reasons, evidence),
                None if collector_fresh => Claim::good(
                    "Health reports are current and clean",
                    "The log reader reported in recently and no worker, storage or alert problem is listed.",
                    evidence,
                ),
                None => Claim::with(
                    Verdict::Attention,
                    "The log reader is not confirmed",
                    &format!("Status: {collector_text}."),
                    vec![],
                    evidence,
                ),
            }
        }
        "stale" => Claim::with(
            worst_item.unwrap_or(Verdict::Attention).max(Verdict::Attention),
            "Health reports are old",
            "What they say is history, not the present.",
            reasons,
            evidence,
        ),
        _ => match reason {
            "snapshot_unreadable" => Claim::with(
                Verdict::Problem,
                "Health reports cannot be read",
                "The file exists but could not be understood.",
                vec![],
                evidence,
            ),
            _ => Claim::unknown("No health reports", "No health report is connected, so health is unknown."),
        },
    }
}

/// The "Sensors" row.
pub fn sensors_claim(input: &HomeInput<'_>) -> Claim {
    let link = vec![Link::new("Sensor details", "/sensors")];
    let report = match input.sensors {
        Reading::Unavailable(why) => return Claim::unknown("Sensors unknown", why.plain()),
        Reading::Available(r) => r,
    };
    if report.sensors.is_empty() {
        return Claim::unknown("No sensors listed", "An empty list is not the same as everything being fine.");
    }
    let t = sensors::tally(report, input.now);
    let stale = sensors::report_is_stale(report, input.now);
    let mut reasons = Vec::new();
    let mut push = |n: usize, text: &str| {
        if n > 0 {
            reasons.push(Reason { text: format!("{n} {text}"), href: Some("/sensors".into()) });
        }
    };
    push(t.silent, "sensor(s) silent");
    push(t.late, "sensor(s) late");
    push(t.stalled, "sensor(s) stuck");
    push(t.with_loss, "sensor(s) with recorded lost events");
    push(t.unknown, "sensor(s) unknown");
    let total = t.total;
    if t.silent > 0 {
        Claim::with(Verdict::Problem, &format!("{} of {total} sensors are silent", t.silent), "No recent check-in.", reasons, link)
    } else if t.late + t.stalled + t.with_loss > 0 {
        Claim::with(Verdict::Attention, "Some sensors need a look", "Late, stuck, or lost events.", reasons, link)
    } else if stale {
        Claim::with(
            Verdict::Attention,
            "The sensor report is old",
            &format!("Produced {}.", format_age(Some(input.now - report.generated_at))),
            reasons,
            link,
        )
    } else if t.unknown > 0 {
        Claim::with(Verdict::Unknown, "Some sensors are unknown", "Never heard from, or clocks disagree.", reasons, link)
    } else {
        Claim::good(
            &format!("All {total} sensors are reporting"),
            "Each checked in on time and no lost events are recorded. Sensors report on themselves.",
            link,
        )
    }
}

/// The "AI models" row.
pub fn models_claim(input: &HomeInput<'_>) -> Claim {
    let link = vec![Link::new("Model details", "/model")];
    let status = match input.models {
        Reading::Unavailable(why) => return Claim::unknown("AI models unknown", why.plain()),
        Reading::Available(s) => s,
    };
    if status.roles.is_empty() {
        return Claim::unknown("No AI jobs listed", "That does not mean the AI is off or healthy.");
    }
    let t = models::tally(status);
    let mut reasons = Vec::new();
    if t.on_backup > 0 {
        reasons.push(Reason { text: format!("{} job(s) running on a backup", t.on_backup), href: Some("/model".into()) });
    }
    if t.active_unproven > 0 {
        let text = if status.roles_recorded {
            format!("{} job(s) led by an untested setup", t.active_unproven)
        } else {
            format!("{} setup(s) with no saved test result (roles not recorded)", t.active_unproven)
        };
        reasons.push(Reason { text, href: Some("/model".into()) });
    }
    if t.external > 0 {
        reasons.push(Reason { text: format!("{} setup(s) send data outside your network", t.external), href: Some("/model".into()) });
    }
    if reasons.is_empty() && !status.roles_recorded {
        // Tested setups, but nobody recorded which one is in charge: not a green light.
        Claim::unknown("AI setups listed, roles not recorded", "The record does not say which setup is in charge or whether a backup is answering.")
    } else if reasons.is_empty() {
        Claim::good("The AI setups in charge are tested", "No backup is answering and nothing sends data outside the network.", link)
    } else {
        Claim::with(Verdict::Attention, "The AI setup needs a look", "Advice may be lower quality.", reasons, link)
    }
}

/// The "Phone alerts" row. Delivery to a phone is never verified in this build.
pub fn alerts_claim(input: &HomeInput<'_>) -> Claim {
    let failed = input
        .status
        .get("queue_live")
        .and_then(|q| q.get("notifications"))
        .and_then(|n| n.get("failed"))
        .and_then(Json::as_u64)
        .unwrap_or(0);
    let evidence = vec![Link::new("Alert counts", "#notifications")];
    if failed > 0 {
        Claim::with(Verdict::Attention, &format!("{failed} phone alert(s) failed to send"), "See the counts below.", vec![], evidence)
    } else {
        Claim::unknown(
            "Phone delivery is not confirmed",
            "The console can see that an alert was handed to the notification service, not that your phone received it.",
        )
    }
}

/// Everything the three answers and the checklist are built from.
pub struct HomeModel {
    /// Is anything wrong?
    pub wrong: Claim,
    /// What needs me?
    pub needs_me: Claim,
    /// Is the system healthy?
    pub healthy: Claim,
    /// Checklist rows: label, anchor, claim.
    pub rows: Vec<(&'static str, Claim)>,
    /// Automatic response state: `Some(true)` = off, as the status record reports.
    pub auto_response_off: Option<bool>,
}

/// Compute the home model.
pub fn build(input: &HomeInput<'_>) -> HomeModel {
    let health = health_claim(input);
    let sensors_row = sensors_claim(input);
    let models_row = models_claim(input);
    let alerts = alerts_claim(input);
    let rows = vec![
        ("Health reports", health.clone()),
        ("Sensors", sensors_row.clone()),
        ("AI models", models_row.clone()),
        ("Phone alerts", alerts),
    ];

    // Is the system healthy? Instruments only. Phone alerts are shown but,
    // being unverifiable, would hold every answer at "can't tell"; they only
    // lower the verdict when they have failed.
    let core = [&health, &sensors_row, &models_row];
    let worst = core.iter().map(|c| c.verdict).fold(Verdict::Good, Verdict::worst);
    let healthy = match worst {
        Verdict::Good => Claim::good(
            "Every check we can make is passing",
            "Health reports, sensors and AI setups are all current and clean. Phone delivery is not confirmed.",
            core.iter().flat_map(|c| c.evidence.clone()).collect(),
        ),
        Verdict::Unknown => Claim::unknown("Can't tell yet", "Some checks have no data. Missing data is never counted as healthy."),
        v => Claim::with(v, "Something is not healthy", "See the checklist.", vec![], vec![Link::new("Checklist", "#checklist")]),
    };
    let healthy = if worst >= Verdict::Unknown {
        let mut h = healthy;
        h.reasons = core
            .iter()
            .zip(["Health reports", "Sensors", "AI models"])
            .filter(|(c, _)| c.verdict != Verdict::Good)
            .map(|(c, n)| Reason { text: format!("{n}: {}", c.headline), href: Some("#checklist".into()) })
            .collect();
        h
    } else {
        healthy
    };

    // Is anything wrong? Real findings first; "nothing found" only when every
    // source that could have found something was read.
    let mut reasons: Vec<Reason> = health.reasons.clone();
    for (c, name) in [(&sensors_row, "Sensors"), (&models_row, "AI models")] {
        if matches!(c.verdict, Verdict::Problem | Verdict::Attention) {
            reasons.push(Reason { text: format!("{name}: {}", c.headline), href: c.evidence.first().map(|l| l.href.clone()) });
        }
    }
    reasons.truncate(MAX_REASONS);
    let cases_read = input.needs_review.available().is_some();
    let top = core.iter().map(|c| c.verdict).filter(|v| matches!(v, Verdict::Problem | Verdict::Attention)).max();
    let wrong = match top {
        Some(Verdict::Problem) => Claim::with(
            Verdict::Problem,
            "Something is wrong",
            "These need fixing first.",
            reasons,
            vec![Link::new("Health checklist", "#checklist")],
        ),
        Some(_) => Claim::with(
            Verdict::Attention,
            "Something needs a look",
            "Not an emergency in the data we have.",
            reasons,
            vec![Link::new("Health checklist", "#checklist")],
        ),
        None if worst == Verdict::Good && cases_read => {
            let mut ev: Vec<Link> = core.iter().flat_map(|c| c.evidence.clone()).collect();
            ev.push(Link::new("Cases awaiting review", EVIDENCE_REVIEW_CASES));
            Claim::good("Nothing wrong found", "Every source was read and none reported a problem. That is not proof of safety: sensors only see what they watch.", ev)
        }
        None => Claim::unknown(
            "Nothing found, but we can't tell",
            "Some sources have no data, so \"nothing wrong\" would be a guess.",
        ),
    };

    // What needs me?
    let mut waiting = 0u64;
    let mut reasons = Vec::new();
    let mut complete = true;
    match input.needs_review {
        Reading::Available(list) => {
            let n = list.total.unwrap_or(list.rows.len() as u64);
            if list.total.is_none() && !list.rows.is_empty() {
                complete = false;
            }
            if n > 0 {
                waiting = waiting.saturating_add(n);
                reasons.push(Reason { text: format!("{n} case(s) waiting for your review"), href: Some("#waiting".into()) });
            }
        }
        Reading::Unavailable(_) => complete = false,
    }
    match input.pending {
        Reading::Available(list) => {
            if !list.is_empty() {
                waiting = waiting.saturating_add(list.len() as u64);
                reasons.push(Reason { text: format!("{} suggested fix(es) waiting for a decision", list.len()), href: Some("#waiting".into()) });
            }
        }
        Reading::Unavailable(_) => complete = false,
    }
    let needs_me = if waiting > 0 {
        Claim::with(Verdict::Attention, &format!("{waiting} thing(s) waiting for you"), "Open one to decide. Nothing happens until you do.", reasons, vec![Link::new("Waiting list", "#waiting")])
    } else if complete {
        Claim::good(
            "Nothing is waiting for you",
            "No case awaits review and no suggested fix awaits a decision.",
            vec![Link::new("Cases awaiting review", EVIDENCE_REVIEW_CASES)],
        )
    } else {
        Claim::unknown("Can't tell what is waiting", "The case or fix source is not connected, so a short list would not mean an empty one.")
    };

    let auto_response_off = input.status.get("production_automatic_response").and_then(Json::as_bool).map(|on| !on);
    HomeModel { wrong, needs_me, healthy, rows, auto_response_off }
}

fn claim_card(question: &str, id: &str, c: &Claim) -> Markup {
    html! {
        article class={ "claim " (c.verdict.tone().class()) } id=(id) aria-labelledby=(format!("{id}-q")) {
            h2 id=(format!("{id}-q")) { (question) }
            p.verdict { span class={ "status " (c.verdict.tone().class()) } { (super::mark(c.verdict.tone())) (c.verdict.word()) } }
            p.headline { strong { (c.headline) } }
            p { (c.detail) }
            @if !c.reasons.is_empty() {
                ul.reasons { @for r in &c.reasons { li { @if let Some(h) = &r.href { a href=(h) { (r.text) } } @else { (r.text) } } } }
            }
            @if !c.evidence.is_empty() {
                p.evidence { "Evidence: " @for (i, l) in c.evidence.iter().enumerate() { @if i > 0 { " · " } a href=(l.href) { (l.label) } } }
            } @else if c.verdict == Verdict::Good {
                p.evidence { "No evidence link available." }
            }
        }
    }
}

fn failsafe(model: &HomeModel) -> Markup {
    match model.auto_response_off {
        Some(true) => html! {
            section.failsafe.safe aria-label="Fail-safe state" {
                h2 { "Safe mode: watching only" }
                p { "SpudGuard tells you what it sees. It will not block, isolate or change anything on its own. Every fix waits for you." }
                p.fine { "Reported by the status record. " a href=(EVIDENCE_STATUS) { "See the record" } "." }
            }
        },
        Some(false) => html! {
            section.failsafe.unsafe-state role="alert" aria-label="Fail-safe state" {
                h2 { "Automatic response is ON" }
                p { "The status record says the system may act on its own. Check it before trusting this page." }
                p.fine { a href=(EVIDENCE_STATUS) { "See the record" } }
            }
        },
        None => html! {
            section.failsafe.unsafe-state role="alert" aria-label="Fail-safe state" {
                h2 { "Safe mode is not confirmed" }
                p { "The status record does not say whether the system may act on its own. Do not assume it is only watching." }
                p.fine { a href=(EVIDENCE_STATUS) { "See the record" } }
            }
        },
    }
}

pub(super) fn case_line(row: &CaseRow, links: bool) -> Markup {
    let sev = row.severity.map_or("severity unknown", |s| s);
    let text = row.description.as_deref().map_or_else(|| "(no description)".to_owned(), str::to_owned);
    html! {
        li {
            @if links { a href=(format!("/cases/{}", row.event.as_str())) { strong { (text) } } } @else { strong { (text) } }
            p.fine { (sev) " · " code { (row.event.as_str().get(..20).unwrap_or("")) "…" }
                @if !links { " · decision page is not enabled" } }
        }
    }
}

fn waiting_card(input: &HomeInput<'_>) -> Markup {
    card("Waiting for you", Some("Open one to review it. Opening changes nothing."), html! {
        div id="waiting" {
            @match input.needs_review {
                Reading::Unavailable(w) => { (notice(Tone::Unknown, "Cases awaiting review: unknown.", w.plain())) }
                Reading::Available(list) => {
                    @if list.rows.is_empty() { p { "No cases awaiting review." } }
                    @else {
                        ul.cases { @for r in list.rows.iter().take(MAX_HOME_CASES) { (case_line(r, input.case_links)) } }
                        @if let Some(t) = list.total { @if t as usize > MAX_HOME_CASES.min(list.rows.len()) { p.fine { (t as usize - MAX_HOME_CASES.min(list.rows.len())) " more not listed. " a href=(CASE_LIST_PATH) { "See all cases" } "." } } }
                    }
                }
            }
            @match input.pending {
                Reading::Unavailable(w) => { (notice(Tone::Unknown, "Suggested fixes: unknown.", w.plain())) }
                Reading::Available(list) => {
                    @if !list.is_empty() {
                        h3 { "Suggested fixes" }
                        ul.cases { @for p in list.iter().take(MAX_HOME_CASES) { li {
                            @if input.case_links { a href=(format!("/cases/{}", p.event.as_str())) { strong { (safe_text(&p.summary, 160)) } } }
                            @else { strong { (safe_text(&p.summary, 160)) } }
                        } } }
                    }
                }
            }
        }
    })
}

fn checklist_fold(model: &HomeModel) -> Markup {
    let open = model.rows.iter().filter(|(_, c)| c.verdict != Verdict::Good).count();
    let title = if open == 0 { "Health checklist".to_owned() } else { format!("Health checklist ({open} not green)") };
    fold(Some("checklist"), &title, html! {
        p.card-sub { "Each line links to what it is based on" }
        ul.checklist {
            @for (label, c) in &model.rows {
                li class=(c.verdict.tone().class()) {
                    p { strong { (label) } " " span class={ "status " (c.verdict.tone().class()) } { (super::mark(c.verdict.tone())) (c.verdict.word()) } }
                    p { (c.headline) ". " span.fine { (c.detail) } }
                    @if let Some(l) = c.evidence.first() { p.evidence { a href=(l.href) { (l.label) } } }
                    @for r in c.reasons.iter().take(MAX_REASONS) { p.fine { (r.text) } }
                }
            }
        }
    })
}

/// The home page body. `details` is extra markup shown last (for example the
/// readiness and notification folds from `pages::detail_folds`).
pub fn render_home(input: &HomeInput<'_>, details: Markup) -> Markup {
    let (primary, rest) = render_home_parts(input, details);
    html! { (primary) (rest) }
}

/// The home page body in two parts (Wave 30E): first the fail-safe line, the three claims and
/// what waits; then the health checklist, "More detail" and `details`. [`render_home`] draws the
/// two together.
pub fn render_home_parts(input: &HomeInput<'_>, details: Markup) -> (Markup, Markup) {
    let model = build(input);
    let primary = html! {
        (failsafe(&model))
        (claim_card("Is anything wrong?", "wrong", &model.wrong))
        (claim_card("What needs me?", "needs-me", &model.needs_me))
        (claim_card("Is the system healthy?", "healthy", &model.healthy))
        (waiting_card(input))
    };
    let rest = html! {
        (checklist_fold(&model))
        (fold(None, "More detail", html! {
            p.card-sub { "Raw reports and limits" }
            p { a href="/sensors" { "Sensors and detection coverage" } " · " a href="/model" { "Model" } " · " a href=(CASE_LIST_PATH) { "All cases" } " · " a href=(EVIDENCE_STATUS) { "Raw status record" } }
        }))
        (details)
    };
    (primary, rest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::*;
    use crate::sources::{CoverageSource, ModelSource, SensorSource, Why};
    use serde_json::json;

    const NOW: f64 = 1_000_000.0;

    fn healthy_status() -> Json {
        json!({"health": {"status": "current", "snapshot_age_seconds": 5}, "collector_status": "fresh",
               "production_automatic_response": false,
               "queue_live": {"status": "unavailable", "reason": "not_configured"}})
    }

    struct Fixture {
        status: Json,
        sensors: Reading<SensorReport>,
        coverage: Reading<CoverageReport>,
        models: Reading<ModelStatus>,
        review: Reading<CaseList>,
        pending: Reading<Vec<PendingDecision>>,
    }

    impl Fixture {
        fn clean() -> Self {
            Fixture {
                status: healthy_status(),
                sensors: FixtureSensors::all_healthy().sensors(NOW),
                coverage: FixtureCoverage::demo().coverage(),
                models: FixtureModels::healthy().models(),
                review: Reading::Available(CaseList { total: Some(0), rows: vec![] }),
                pending: Reading::Available(vec![]),
            }
        }
        fn unwired() -> Self {
            Fixture {
                status: json!({"health": {"status": "unavailable", "reason": "not_configured"},
                               "production_automatic_response": false}),
                sensors: Reading::not_wired(),
                coverage: Reading::not_wired(),
                models: Reading::not_wired(),
                review: Reading::not_wired(),
                pending: Reading::not_wired(),
            }
        }
        fn model(&self) -> HomeModel {
            build(&self.input())
        }
        fn input(&self) -> HomeInput<'_> {
            HomeInput {
                status: &self.status, facets: None, now: NOW, sensors: &self.sensors, coverage: &self.coverage,
                models: &self.models, needs_review: &self.review, pending: &self.pending, case_links: true,
            }
        }
        fn html(&self) -> String {
            render_home(&self.input(), html! {}).into_string()
        }
    }

    #[test]
    fn tested_setups_with_unrecorded_roles_are_not_a_green_light() {
        let mut f = Fixture::clean();
        let Reading::Available(status) = &mut f.models else { panic!("fixture is available") };
        status.roles_recorded = false;
        status.roles[0].shadow = None;
        status.roles[0].fallbacks.clear();
        let claim = models_claim(&f.input());
        assert_eq!(claim.verdict, Verdict::Unknown);
        assert!(claim.headline.contains("roles not recorded"));
        assert!(f.model().healthy.verdict != Verdict::Good);
    }

    #[test]
    fn good_without_evidence_is_not_allowed() {
        let c = Claim::good("fine", "really", vec![]);
        assert_eq!(c.verdict, Verdict::Unknown);
        let c = Claim::good("fine", "really", vec![Link::new("here", "/x")]);
        assert_eq!(c.verdict, Verdict::Good);
    }

    #[test]
    fn nothing_connected_means_unknown_everywhere_never_green() {
        let f = Fixture::unwired();
        let m = f.model();
        for c in [&m.wrong, &m.needs_me, &m.healthy] {
            assert_eq!(c.verdict, Verdict::Unknown, "{c:?}");
        }
        for (label, c) in &m.rows {
            assert_ne!(c.verdict, Verdict::Good, "{label}");
        }
        let html = f.html();
        assert!(!html.contains("tone-ok"), "no green with nothing connected");
        assert!(html.contains("Can't tell"));
        assert!(html.contains("Cases awaiting review: unknown."));
    }

    #[test]
    fn all_clean_is_good_and_every_good_claim_links_evidence() {
        let f = Fixture::clean();
        let m = f.model();
        for c in [&m.wrong, &m.needs_me, &m.healthy] {
            assert_eq!(c.verdict, Verdict::Good, "{c:?}");
            assert!(!c.evidence.is_empty());
            assert!(c.evidence.iter().all(|l| l.href.starts_with('/') || l.href.starts_with('#')));
        }
        for (_, c) in &m.rows {
            if c.verdict == Verdict::Good {
                assert!(!c.evidence.is_empty());
            }
        }
        let html = f.html();
        assert!(html.contains("Evidence:"));
        assert!(html.contains("href=\"/sensors\""));
        assert!(html.contains("href=\"/api/v1/overview\""));
        // The phone-delivery row can never be green.
        assert_eq!(m.rows.iter().find(|(l, _)| *l == "Phone alerts").unwrap().1.verdict, Verdict::Unknown);
    }

    #[test]
    fn one_missing_source_downgrades_a_clean_picture_to_unknown() {
        for pick in 0..3 {
            let mut f = Fixture::clean();
            match pick {
                0 => f.sensors = Reading::Unavailable(Why::ReadFailed),
                1 => f.models = Reading::not_wired(),
                _ => f.review = Reading::not_wired(),
            }
            let m = f.model();
            assert_eq!(m.wrong.verdict, Verdict::Unknown, "pick {pick}");
            if pick < 2 {
                // The healthy checklist covers instruments only, not the case store.
                assert_ne!(m.healthy.verdict, Verdict::Good, "pick {pick}");
            }
        }
        let mut f = Fixture::clean();
        f.pending = Reading::not_wired();
        assert_eq!(f.model().needs_me.verdict, Verdict::Unknown);
        let mut f = Fixture::clean();
        f.status["health"] = json!({"status": "stale", "snapshot_age_seconds": 9999});
        assert_ne!(f.model().healthy.verdict, Verdict::Good);
    }

    #[test]
    fn silent_sensor_is_a_problem_and_late_is_attention() {
        let mut f = Fixture::clean();
        f.sensors = FixtureSensors::demo().sensors(NOW);
        let m = f.model();
        assert_eq!(m.wrong.verdict, Verdict::Problem);
        assert_eq!(m.healthy.verdict, Verdict::Problem);
        let row = &m.rows[1].1;
        assert_eq!(row.verdict, Verdict::Problem);
        assert!(f.html().contains("Problem"));
        let late = FixtureSensors::with_rows(vec![(FixtureSensors::demo().sensors(NOW).available().unwrap().sensors[1].clone(), Some(200.0))]);
        f.sensors = late.sensors(NOW);
        assert_eq!(f.model().rows[1].1.verdict, Verdict::Attention);
    }

    #[test]
    fn waiting_cases_and_fixes_are_listed_and_linked() {
        let mut f = Fixture::clean();
        let e = example_event();
        f.review = Reading::Available(CaseList {
            total: Some(7),
            rows: vec![CaseRow { event: e.clone(), severity: Some("high"), description: Some("Unexpected <b>file</b>".into()) }],
        });
        f.pending = Reading::Available(vec![PendingDecision { event: e.clone(), summary: "Remove one file".into() }]);
        let m = f.model();
        assert_eq!(m.needs_me.verdict, Verdict::Attention);
        assert_eq!(m.needs_me.headline, "8 thing(s) waiting for you");
        let html = f.html();
        assert!(html.contains(&format!("href=\"/cases/{}\"", e.as_str())));
        assert!(html.contains("Unexpected &lt;b&gt;file&lt;/b&gt;"));
        assert!(html.contains("6 more not listed."));
        let mut input_off = f.input();
        input_off.case_links = false;
        let html = render_home(&input_off, html! {}).into_string();
        assert!(!html.contains("href=\"/cases/"));
        assert!(html.contains("decision page is not enabled"));
    }

    /// Wave 18D: the largest total of cases and a fix beside it are added without overflow.
    #[test]
    fn an_absurd_total_of_waiting_cases_and_a_waiting_fix_are_added_without_overflow() {
        let mut f = Fixture::clean();
        f.review = Reading::Available(CaseList { total: Some(u64::MAX), rows: vec![] });
        f.pending = Reading::Available(vec![PendingDecision { event: example_event(), summary: "Remove one file".into() }]);
        let m = f.model();
        assert_eq!(m.needs_me.verdict, Verdict::Attention);
        assert_eq!(m.needs_me.headline, format!("{} thing(s) waiting for you", u64::MAX));
        assert_eq!(m.needs_me.reasons.len(), 2);
        assert!(f.html().contains(&m.needs_me.headline));
    }

    #[test]
    fn safe_mode_is_loud_and_only_claimed_when_reported() {
        let f = Fixture::clean();
        assert!(f.html().contains("Safe mode: watching only"));
        let mut g = Fixture::clean();
        g.status["production_automatic_response"] = json!(true);
        let html = g.html();
        assert!(html.contains("Automatic response is ON") && !html.contains("Safe mode: watching only"));
        let mut h = Fixture::clean();
        h.status.as_object_mut().unwrap().remove("production_automatic_response");
        let html = h.html();
        assert!(html.contains("Safe mode is not confirmed") && !html.contains("Safe mode: watching only"));
    }

    #[test]
    fn unreadable_health_is_a_problem_but_unconfigured_health_is_unknown() {
        let mut f = Fixture::clean();
        f.status["health"] = json!({"status": "unavailable", "reason": "snapshot_unreadable"});
        assert_eq!(f.model().rows[0].1.verdict, Verdict::Problem);
        f.status["health"] = json!({"status": "unavailable", "reason": "not_configured"});
        assert_eq!(f.model().rows[0].1.verdict, Verdict::Unknown);
    }

    #[test]
    fn case_list_parsing_is_strict_about_ids_and_severity() {
        let ok = format!("evt-{}", "a".repeat(64));
        let page = json!({"total": 3, "cases": [
            {"event_id": ok, "detector_severity": "critical", "description": "x\u{1b}[31my"},
            {"event_id": "../../etc/passwd", "detector_severity": "high"},
            {"event_id": ok, "severity": "nonsense"},
        ]});
        let l = case_list_from(&page);
        assert_eq!(l.rows.len(), 2);
        assert_eq!(l.total, None, "a skipped row makes the total unreliable");
        assert_eq!(l.rows[0].severity, Some("critical"));
        assert_eq!(l.rows[1].severity, None);
        assert!(!l.rows[0].description.as_deref().unwrap().contains('\u{1b}'));
        let page = json!({"total": 2, "cases": [{"event_id": ok}, {"event_id": ok}]});
        assert_eq!(case_list_from(&page).total, Some(2));
    }

    #[test]
    fn model_issues_lower_the_picture() {
        let mut f = Fixture::clean();
        f.models = FixtureModels::demo().models();
        let m = f.model();
        assert_eq!(m.rows[2].1.verdict, Verdict::Attention);
        assert_eq!(m.wrong.verdict, Verdict::Attention);
        assert!(f.html().contains("running on a backup"));
    }
}
