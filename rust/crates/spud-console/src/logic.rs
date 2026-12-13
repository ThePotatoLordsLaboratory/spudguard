//! Pure display helpers (port of `defense-ui/logic.js`). No I/O. Values come
//! from the API views; anything absent or of the wrong type renders as
//! "Unavailable", never as a healthy default.

use serde_json::Value as Json;

use crate::api::{Params, param};
use crate::cases::{FAILURE_CODES, MAX_OFFSET, MODELS, SEVERITIES, STATES};
use crate::jsonview::{at, path};
use crate::validate::is_event_id;

/// Fallback text for absent values.
pub const UNAVAILABLE: &str = "Unavailable";
/// Page sizes.
pub const PAGE_SIZES: [u32; 3] = [25, 50, 100];
/// Orders and labels.
pub const ORDERS: [(&str, &str); 3] =
    [("newest", "Newest admitted"), ("oldest", "Oldest admitted"), ("updated", "Recently updated")];

/// `STATE_LABELS`.
pub fn state_label(state: &str) -> &'static str {
    match state {
        "pending" => "Pending",
        "processing" => "Processing",
        "needs_review" => "Needs review",
        "incomplete" => "Incomplete",
        _ => "Unknown state",
    }
}

/// `STATE_HELP`.
pub fn state_help(state: &str) -> &'static str {
    match state {
        "pending" => "Admitted and waiting for the investigation worker.",
        "processing" => "Claimed by the investigation worker under a lease.",
        "needs_review" => "The model finished a report. A person still has to judge it.",
        "incomplete" => "The AI review did not finish. The source alert is retained; this is not a clean verdict.",
        _ => "",
    }
}

/// `REASON_TEXT` / `reasonExplain`.
pub fn reason_explain(code: &str) -> &'static str {
    match code {
        "inference_deadline" => "The model did not answer within its time limit.",
        "inference_unavailable" => "The inference gate could not be reached or refused the call.",
        "inference_busy" => "The inference gate was busy with another call.",
        "inference_rate_limited" => "The gate admission limit (twelve calls per five minutes) was reached.",
        "inference_backend_unavailable" => "The model server behind the gate was not available.",
        "inference_generation_incomplete" => "The model stopped before producing a complete answer.",
        "inference_response_budget" => "The model answer exceeded the size budget.",
        "inference_response_invalid" => "The model answer did not match the fixed output schema.",
        "inference_context_budget" => "The evidence did not fit the model context budget.",
        "inference_clock_reversed" => "The pacing clock moved backwards, so the call was refused.",
        "inference_transport_failed" => "The restricted SSH transport to the inference host failed.",
        "turn_budget" => "The model used all four turns without a final report.",
        "invalid_citations" => "The report cited evidence the model had not been shown, so it was rejected.",
        "invalid_group_report" => "The aggregate authentication report failed its schema or group-citation check.",
        "group_review_failed" => "The aggregate authentication review failed. Every source record remains retained.",
        "invalid_reference_citations" => "The report cited reference material it had not been shown.",
        "repeated_query" => "The model repeated an identical evidence query.",
        "lease_expired" => "The worker lease expired on every allowed attempt.",
        "processing_or_audit_failed" => "Processing or the audit ledger failed; no result was committed.",
        "investigator_not_configured" => "No investigator model was configured for this run.",
        "other_incomplete" => "An unlisted failure code was recorded.",
        "unrecorded" => "No failure code was recorded.",
        "source_unavailable" => "The source file could not be read at that poll.",
        _ => "No explanation is available for this code.",
    }
}

/// `REASONS` / `reasonText` (API and boundary reason codes).
pub fn reason_text(code: &str) -> &'static str {
    match code {
        "not_configured" => "Not configured on this server.",
        "snapshot_missing" => "The health snapshot file is missing.",
        "snapshot_unreadable" => "The health snapshot could not be read or parsed.",
        "snapshot_too_old" => "The health snapshot is older than the freshness limit.",
        "snapshot_time_in_future" => "The health snapshot time is in the future.",
        "store_missing" => "The store does not exist. It was not created.",
        "store_unreadable" => "The store could not be read.",
        "store_unavailable" => "The store could not be opened read-only.",
        "store_not_configured" => "This store is not configured on the server.",
        "case_not_found" => "No case with this ID in the selected store.",
        "integrity_check_failed" => "Stored evidence failed its integrity check. Do not rely on this record.",
        "case_size_limit" => "The stored case exceeds the viewer size limit.",
        "case_format_rejected" => "The stored case is not in the expected format.",
        "invalid_event_id" => "That event ID is not valid.",
        "invalid_query" => "The request was rejected.",
        "invalid_limit" => "The request limit was rejected.",
        "invalid_offset" => "The requested page is out of range.",
        "rate_limited" => "Too many requests. Wait a moment.",
        "busy" => "The server is busy. Try again shortly.",
        "unexpected_host" => "Request rejected by the host check.",
        "unexpected_origin" => "Request rejected by the origin check.",
        "not_found" => "This console does not provide that view.",
        "internal_error" => "The console failed. No details are exposed.",
        "authentication_required" => "Sign in first. Sessions expire after one hour or ten idle minutes.",
        "csrf_required" => "The form was stale or did not come from this console. Reload and try again.",
        "origin_required" => "The request did not come from this console's origin.",
        "invalid_or_expired_ticket" => "The sign-in ticket is invalid, used or expired. Mint a new one.",
        "session_capacity" => "Too many active sessions. Sign out elsewhere or wait.",
        "operator_unavailable" => "Operator access is unavailable; evidence remains read-only.",
        "request_conflict" => "This request was already used with different content. Reload and try again.",
        "case_version_conflict" => "This case changed. Current metadata was reloaded; review it before trying again.",
        "retry_not_eligible" => "This case is not eligible for a retry.",
        "response_unavailable" => "The response desk is not available on this console.",
        "test_target_not_ready" => "The test target is not ready. Refresh response status.",
        "approval_expired_or_changed" => "The plan expired or changed. Create a new plan.",
        "target_changed" => "The test target changed since planning. Create a new plan.",
        _ => "Unavailable.",
    }
}

/// Finite number at a JSON value.
pub fn num(value: Option<&Json>) -> Option<f64> {
    value.and_then(Json::as_f64).filter(|x| x.is_finite())
}

/// `formatAge`.
pub fn format_age(seconds: Option<f64>) -> String {
    let Some(s) = seconds.filter(|s| s.is_finite()) else { return UNAVAILABLE.into() };
    if s < 0.0 {
        "in the future (clock skew)".into()
    } else if s < 90.0 {
        format!("{} s ago", s.round())
    } else if s < 5400.0 {
        format!("{} min ago", (s / 60.0).round())
    } else if s < 172_800.0 {
        format!("{} h ago", (s / 3600.0).round())
    } else {
        format!("{} d ago", (s / 86400.0).round())
    }
}

/// `formatDuration`.
pub fn format_duration(seconds: Option<f64>) -> String {
    match seconds {
        Some(s) if s.is_finite() && s >= 0.0 => format_age(Some(s)).replace(" ago", ""),
        _ => UNAVAILABLE.into(),
    }
}

/// `formatBytes`.
pub fn format_bytes(bytes: Option<f64>) -> String {
    let Some(mut value) = bytes.filter(|b| b.is_finite() && *b >= 0.0) else { return UNAVAILABLE.into() };
    let units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut unit = 0usize;
    while value >= 1024.0 && unit < units.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    let name = units.get(unit).copied().unwrap_or("B");
    if value >= 10.0 || unit == 0 { format!("{} {name}", value.round()) } else { format!("{value:.1} {name}") }
}

/// `formatTime` (UTC only on the server: `YYYY-MM-DD HH:MM:SS UTC`).
pub fn format_time(epoch: Option<f64>) -> String {
    let Some(e) = epoch.filter(|e| e.is_finite() && *e >= 0.0 && *e < 253_402_300_800.0) else {
        return UNAVAILABLE.into();
    };
    match time::OffsetDateTime::from_unix_timestamp(e.floor() as i64) {
        Ok(t) => format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
            t.year(),
            u8::from(t.month()),
            t.day(),
            t.hour(),
            t.minute(),
            t.second()
        ),
        Err(_) => UNAVAILABLE.into(),
    }
}

/// `formatCount`.
pub fn format_count(value: Option<&Json>) -> String {
    match value {
        Some(Json::Number(n)) => n.to_string(),
        _ => UNAVAILABLE.into(),
    }
}

/// The sum of counts read from a file or a store. It stops at the largest number instead of
/// overflowing: the builds check for overflow, so one absurd count in a record would otherwise
/// end every page that adds it up.
pub fn total_of(counts: impl IntoIterator<Item = u64>) -> u64 {
    counts.into_iter().fold(0, u64::saturating_add)
}

/// `percentOf`.
pub fn percent_of(used: Option<f64>, limit: Option<f64>) -> Option<f64> {
    match (used, limit) {
        (Some(u), Some(l)) if l > 0.0 => Some((u / l * 100.0).clamp(0.0, 100.0)),
        _ => None,
    }
}

/// `countdown`.
pub fn countdown(until: Option<f64>, now: f64) -> String {
    let Some(u) = until else { return UNAVAILABLE.into() };
    let left = u - now;
    if left <= 0.0 {
        return "expired; awaiting next health report".into();
    }
    let seconds = left.ceil() as u64;
    let m = seconds / 60;
    if m > 0 { format!("{m} min {} s left", seconds % 60) } else { format!("{} s left", seconds % 60) }
}

/// Display tone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// Healthy.
    Ok,
    /// Needs attention.
    Warn,
    /// Problem.
    Bad,
    /// Informational.
    Info,
    /// Unknown.
    Unknown,
    /// Critical severity.
    Critical,
}

impl Tone {
    /// CSS class suffix.
    pub const fn class(self) -> &'static str {
        match self {
            Tone::Ok => "tone-ok",
            Tone::Warn => "tone-warn",
            Tone::Bad => "tone-bad",
            Tone::Info => "tone-info",
            Tone::Unknown => "tone-unknown",
            Tone::Critical => "tone-critical",
        }
    }
}

/// `collectorStatus`: (tone, text, detail).
pub fn collector_status(code: Option<&str>) -> (Tone, &'static str, &'static str) {
    match code {
        Some("fresh") => (Tone::Ok, "Reporting", "Recent successful read in a current health snapshot."),
        Some("not_fresh") => (Tone::Warn, "Not fresh", "No recent successful source read."),
        Some("reported_unhealthy") => {
            (Tone::Bad, "Reported unhealthy", "The health worker reported the collector unhealthy.")
        }
        Some("stale_snapshot") => {
            (Tone::Warn, "Snapshot stale", "Health data is old. Values shown are history, not live status.")
        }
        Some("unavailable") => (Tone::Bad, "Unavailable", "Health data could not be read."),
        _ => (Tone::Unknown, "Unknown", "Collector health was not reported."),
    }
}

/// `snapshotStatus`: (tone, text, detail).
pub fn snapshot_status(health: &Json) -> (Tone, &'static str, String) {
    if path(health, &["integrity", "status"]).and_then(Json::as_str) == Some("degraded") {
        return (Tone::Bad, "Defender integrity degraded", "Executable or config digest differs from the expected baseline. Snapshot freshness is reported separately.".into());
    }
    if health.get("status").and_then(Json::as_str) == Some("current")
        && path(health, &["integrity", "status"]).and_then(Json::as_str) != Some("match")
    {
        return (Tone::Unknown, "Defender integrity unknown", "Current snapshot; executable or config digest comparison is unavailable.".into());
    }
    match health.get("status").and_then(Json::as_str) {
        Some("stale") => (
            Tone::Warn,
            "Health snapshot stale",
            format!("Last written {}. Not live.", format_age(num(health.get("snapshot_age_seconds")))),
        ),
        Some("current") => (
            Tone::Ok,
            "Health snapshot current",
            format!("Written {}.", format_age(num(health.get("snapshot_age_seconds")))),
        ),
        _ => (
            Tone::Bad,
            "Health unavailable",
            reason_text(health.get("reason").and_then(Json::as_str).unwrap_or("")).to_owned(),
        ),
    }
}

/// `severityTone`.
pub fn severity_tone(severity: Option<&str>) -> Tone {
    match severity.map(str::to_ascii_lowercase).as_deref() {
        Some("critical") => Tone::Critical,
        Some("high") => Tone::Bad,
        Some("medium") => Tone::Warn,
        Some("low" | "informational") => Tone::Info,
        _ => Tone::Unknown,
    }
}

/// `stateTone`.
pub fn state_tone(state: Option<&str>) -> Tone {
    match state {
        Some("incomplete") => Tone::Warn,
        Some("needs_review") => Tone::Info,
        _ => Tone::Unknown,
    }
}

/// Failure codes accepted as a filter (`FILTER_REASONS`).
pub fn filter_reasons() -> &'static [&'static str] {
    &FAILURE_CODES
}

/// Case-list filters (`normalizeFilters`), carried in the `/cases` query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filters {
    /// `active` or `archive`.
    pub source: &'static str,
    /// State or empty.
    pub state: &'static str,
    /// Severity or empty.
    pub severity: &'static str,
    /// Failure reason or empty.
    pub reason: &'static str,
    /// Model, `none` or empty.
    pub model: &'static str,
    /// Order key.
    pub order: &'static str,
    /// 1-based page.
    pub page: u64,
    /// Page size.
    pub size: u32,
}

impl Default for Filters {
    fn default() -> Self {
        Filters { source: "active", state: "", severity: "", reason: "", model: "", order: "newest", page: 1, size: 50 }
    }
}

fn pick(value: Option<&str>, allowed: &[&'static str]) -> &'static str {
    value.and_then(|v| allowed.iter().copied().find(|a| *a == v)).unwrap_or("")
}

impl Filters {
    /// `normalizeFilters` over parsed query params (unknown values fall back
    /// to defaults, as in the JS console).
    pub fn from_params(params: &Params) -> Self {
        let size =
            param(params, "size").and_then(|s| s.parse::<u32>().ok()).filter(|s| PAGE_SIZES.contains(s)).unwrap_or(50);
        let max_page = MAX_OFFSET / u64::from(size) + 1;
        let page = param(params, "page")
            .filter(|p| p.len() <= 7 && p.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|p| p.parse::<u64>().ok())
            .filter(|p| (1..=max_page).contains(p))
            .unwrap_or(1);
        let order = pick(param(params, "order"), &["newest", "oldest", "updated"]);
        Filters {
            source: if param(params, "source") == Some("archive") { "archive" } else { "active" },
            state: pick(param(params, "state"), &STATES),
            severity: pick(param(params, "severity"), &SEVERITIES),
            reason: pick(param(params, "reason"), &FAILURE_CODES),
            model: pick(param(params, "model"), &["defense-fast", "defense-security", "none"]),
            order: if order.is_empty() { "newest" } else { order },
            page,
            size,
        }
    }

    /// Offset for the API query.
    pub fn offset(&self) -> u64 {
        (self.page.saturating_sub(1)).saturating_mul(u64::from(self.size))
    }

    /// `casesHash` as a server URL (`/cases?...`), non-default keys only.
    pub fn href(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        let defaults = Filters::default();
        if self.source != defaults.source {
            parts.push(format!("source={}", self.source));
        }
        for (k, v) in
            [("state", self.state), ("severity", self.severity), ("reason", self.reason), ("model", self.model)]
        {
            if !v.is_empty() {
                parts.push(format!("{k}={v}"));
            }
        }
        if self.order != defaults.order {
            parts.push(format!("order={}", self.order));
        }
        if self.page != 1 {
            parts.push(format!("page={}", self.page));
        }
        if self.size != defaults.size {
            parts.push(format!("size={}", self.size));
        }
        if parts.is_empty() { "/cases".into() } else { format!("/cases?{}", parts.join("&")) }
    }

    /// `activeFilterCount`.
    pub fn active_count(&self) -> usize {
        [self.state, self.severity, self.reason, self.model].iter().filter(|v| !v.is_empty()).count()
            + usize::from(self.source == "archive")
    }

    /// The same filters at another page.
    pub fn at_page(&self, page: u64) -> Self {
        Filters { page, ..self.clone() }
    }
}

/// Builder for `/cases` links (`casesHash({...})`).
pub fn cases_href(state: &str, severity: &str, reason: &str, model: &str, order: &str, source: &str) -> String {
    let f = Filters {
        source: if source == "archive" { "archive" } else { "active" },
        state: pick(Some(state), &STATES),
        severity: pick(Some(severity), &SEVERITIES),
        reason: pick(Some(reason), &FAILURE_CODES),
        model: pick(Some(model), &["defense-fast", "defense-security", "none"]),
        order: match pick(Some(order), &["newest", "oldest", "updated"]) {
            "" => "newest",
            o => o,
        },
        page: 1,
        size: 50,
    };
    f.href()
}

/// `caseHash` as a server URL.
pub fn case_href(source: &str, id: &str) -> Option<String> {
    is_event_id(id).then(|| format!("/case?source={}&id={id}", if source == "archive" { "archive" } else { "active" }))
}

/// `pageSummary`: (text, pages).
pub fn page_summary(listing: &Json, filters: &Filters) -> (String, Option<u64>) {
    let total = listing.get("total").and_then(Json::as_u64);
    let count = listing.get("cases").and_then(Json::as_array).map_or(0, Vec::len) as u64;
    let start = filters.offset();
    let size = u64::from(filters.size.max(1));
    match total {
        None => (format!("{count} cases loaded"), None),
        Some(t) if count == 0 => (format!("No matching cases ({t} total)"), Some(t.div_ceil(size).max(1))),
        Some(t) => (format!("{}–{} of {t} matching cases", start + 1, start + count), Some(t.div_ceil(size).max(1))),
    }
}

/// `safeExternalUrl`.
pub fn safe_external_url(url: Option<&str>) -> Option<String> {
    let u = url?;
    crate::validate::validate_grafana(u).ok()
}

/// One attention item.
#[derive(Debug, Clone, PartialEq)]
pub struct Attention {
    /// Tone.
    pub tone: Tone,
    /// Title.
    pub title: String,
    /// Detail.
    pub detail: String,
    /// Local link.
    pub href: String,
    /// Sort rank (0 first).
    pub rank: u8,
}

fn live_count(data: &Json, state: &str) -> Option<f64> {
    let live = data.get("queue_live");
    if at(live, "status").and_then(Json::as_str) == Some("current") {
        return num(at(at(at(live, "states"), state), "count"));
    }
    num(path(data, &["health", "queue", "states", state]))
}

/// `attentionItems`: actionable items derived only from recorded values.
pub fn attention_items(data: &Json, facets: Option<&Json>, now: f64) -> Vec<Attention> {
    let mut items: Vec<Attention> = Vec::new();
    let mut add = |tone: Tone, title: String, detail: String, href: String, rank: u8| {
        items.push(Attention { tone, title, detail, href, rank });
    };
    let health = data.get("health").cloned().unwrap_or(Json::Null);
    let h = Some(&health);
    match at(h, "status").and_then(Json::as_str) {
        Some("stale") => add(
            Tone::Warn,
            "Health snapshot stale".into(),
            format!("Last written {}. Status values are history.", format_age(num(at(h, "snapshot_age_seconds")))),
            "/operations".into(),
            1,
        ),
        Some("current") => {}
        _ => add(
            Tone::Bad,
            "Health snapshot unavailable".into(),
            reason_text(at(h, "reason").and_then(Json::as_str).unwrap_or("")).into(),
            "/operations".into(),
            0,
        ),
    }
    match path(&health, &["integrity", "status"]).and_then(Json::as_str) {
        Some("degraded") => add(Tone::Bad, "Defender integrity degraded".into(),
            "Executable or config SHA-256 differs from its expected baseline.".into(), "/operations".into(), 0),
        Some("match") => {}
        _ => add(Tone::Unknown, "Defender integrity unknown".into(),
            "Executable or config digest evidence is missing or invalid.".into(), "/operations".into(), 1),
    }
    let (ctone, ctext, cdetail) = collector_status(data.get("collector_status").and_then(Json::as_str));
    if ctone != Tone::Ok {
        add(
            if ctone == Tone::Bad { Tone::Bad } else { Tone::Warn },
            format!("Collector: {ctext}"),
            cdetail.into(),
            "/coverage".into(),
            1,
        );
    }
    if at(at(h, "processing_fault"), "active") == Some(&Json::Bool(true)) {
        add(
            Tone::Bad,
            "Processing or audit failure unresolved".into(),
            "A later committed investigation must verify recovery. An idle worker does not clear it.".into(),
            "/ai".into(),
            0,
        );
    }
    if let Some(workers) = at(h, "workers").and_then(Json::as_object) {
        let late: Vec<&str> = workers
            .iter()
            .filter(|(_, w)| {
                w.get("overdue") == Some(&Json::Bool(true))
                    || matches!(
                        w.get("status").and_then(Json::as_str),
                        Some("worker_error" | "source_unavailable" | "publication_failed")
                    )
            })
            .map(|(r, _)| r.as_str())
            .collect();
        if !late.is_empty() {
            add(
                Tone::Bad,
                format!("Worker problem: {}", late.join(", ")),
                "Overdue or failing worker reports. See worker freshness.".into(),
                "/operations".into(),
                0,
            );
        }
    }
    let route = at(h, "model_routing");
    if at(route, "fast_cooldown_active") == Some(&Json::Bool(true)) {
        add(
            Tone::Warn,
            "Fast model cooling down".into(),
            format!(
                "{} Low-severity cases use {} ({}).",
                reason_explain(at(route, "reason").and_then(Json::as_str).unwrap_or("")),
                at(route, "low_severity_route").and_then(Json::as_str).unwrap_or("the security model"),
                countdown(num(at(route, "retry_after")), now)
            ),
            "/ai".into(),
            2,
        );
    }
    if let Some(n) = live_count(data, "incomplete").filter(|n| *n > 0.0) {
        add(
            Tone::Warn,
            format!("{n} incomplete AI reviews"),
            "Source alerts are retained. No automatic retry; each needs a person.".into(),
            cases_href("incomplete", "", "", "", "", ""),
            2,
        );
    }
    if let Some(n) = live_count(data, "needs_review").filter(|n| *n > 0.0) {
        add(
            Tone::Info,
            format!("{n} cases awaiting operator review"),
            "Model reports are leads, not findings.".into(),
            cases_href("needs_review", "", "", "", "", ""),
            3,
        );
    }
    if let Some(matrix) = facets.and_then(|f| f.get("state_severity")) {
        for severity in ["critical", "high"] {
            let urgent: f64 = ["needs_review", "incomplete", "pending", "processing"]
                .iter()
                .map(|s| num(path(matrix, &[s, severity])).unwrap_or(0.0))
                .sum();
            if urgent > 0.0 {
                add(
                    Tone::Bad,
                    format!("{urgent} open {severity} source alerts"),
                    "Detector severity as recorded by the source.".into(),
                    cases_href("", severity, "", "", "", ""),
                    0,
                );
            }
        }
    }
    let live = data.get("queue_live");
    if at(live, "status").and_then(Json::as_str) == Some("current")
        && let Some(oldest) = num(at(at(at(live, "states"), "pending"), "oldest_age_seconds")).filter(|o| *o > 3600.0)
    {
        add(
            Tone::Warn,
            format!("Oldest pending case waited {}", format_duration(Some(oldest))),
            "Investigation is paced; the backlog is growing faster than it drains.".into(),
            cases_href("pending", "", "", "", "oldest", ""),
            2,
        );
    }
    if let Some(n) = num(at(at(at(live, "recent_outcomes"), "counts"), "unreadable")).filter(|n| *n > 0.0) {
        add(
            Tone::Bad,
            format!("{n} recent records unreadable"),
            "Integrity or format checks failed for recent finished cases.".into(),
            "/cases".into(),
            0,
        );
    }
    if let Some(n) = num(at(at(live, "notifications"), "failed")).filter(|n| *n > 0.0) {
        add(
            Tone::Warn,
            format!("{n} notification publications failed"),
            "Publication to ntfy failed after three attempts.".into(),
            "/operations".into(),
            2,
        );
    }
    let st = at(h, "storage");
    let current = at(h, "status").and_then(Json::as_str) == Some("current");
    if current {
        if at(st, "object_capacity_pressure") == Some(&Json::Bool(true)) {
            add(
                Tone::Warn,
                "Archive file budget approaching its limit".into(),
                "Case and audit archives share a fixed file and byte budget.".into(),
                "/operations".into(),
                1,
            );
        }
        if let (Some(free), Some(reserve)) = (num(at(st, "filesystem_free_bytes")), num(at(st, "free_reserve_bytes")))
            && free < reserve
        {
            add(
                Tone::Bad,
                "Evidence storage is below its free-space reserve".into(),
                "Maintenance preserves existing evidence and stops when space is insufficient.".into(),
                "/operations".into(),
                0,
            );
        }
        for (kind, label) in [("case", "Case"), ("ledger", "Audit")] {
            let status = at(at(at(h, "storage_maintenance"), kind), "status").and_then(Json::as_str);
            if matches!(status, Some("blocked" | "error" | "stale")) {
                add(
                    Tone::Warn,
                    format!("{label} rollover needs attention"),
                    "Open Operations for the recorded maintenance status. A failed or stale pass is not a successful rollover.".into(),
                    "/operations".into(),
                    1,
                );
            }
        }
        let q = at(h, "queue");
        if num(at(q, "urgent_reserve_events")).is_some_and(|r| r > 0.0)
            && num(at(q, "urgent_reserve_available")) == Some(0.0)
        {
            add(
                Tone::Bad,
                "Urgent intake reserve exhausted".into(),
                "High and critical events may wait for queue capacity.".into(),
                "/".into(),
                0,
            );
        }
        if at(at(h, "urgent_collector"), "reported_healthy") == Some(&Json::Bool(false)) {
            add(
                Tone::Warn,
                "Urgent source scan needs attention".into(),
                "Check scan freshness, unread bytes, gaps and errors. Ordinary work has its own checkpoint.".into(),
                "/".into(),
                1,
            );
        }
    }
    if at(st, "retention_healthy") == Some(&Json::Bool(false)) {
        add(
            Tone::Bad,
            "Retention pass failed".into(),
            "The last archive/retention pass did not complete.".into(),
            "/operations".into(),
            1,
        );
    }
    let limits = at(st, "limits");
    for (key, label) in
        [("queue_bytes", "Hot queue"), ("ledger_bytes", "Audit ledger"), ("archive_bytes", "Cold archive")]
    {
        if let Some(pct) = percent_of(num(at(st, key)), num(at(limits, key))).filter(|p| *p >= 80.0) {
            add(
                Tone::Warn,
                format!("{label} {pct:.0}% of its cap"),
                "Storage is approaching its configured limit.".into(),
                "/operations".into(),
                1,
            );
        }
    }
    items.sort_by_key(|i| i.rank);
    items
}

/// Models known to the console (for filter selects).
pub fn models() -> &'static [&'static str] {
    &MODELS
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn formatting() {
        assert_eq!(format_age(None), UNAVAILABLE);
        assert_eq!(format_age(Some(-1.0)), "in the future (clock skew)");
        assert_eq!(format_age(Some(30.0)), "30 s ago");
        assert_eq!(format_age(Some(600.0)), "10 min ago");
        assert_eq!(format_age(Some(7200.0)), "2 h ago");
        assert_eq!(format_age(Some(259_200.0)), "3 d ago");
        assert_eq!(format_duration(Some(600.0)), "10 min");
        assert_eq!(format_bytes(Some(512.0)), "512 B");
        assert_eq!(format_bytes(Some(1536.0)), "1.5 KiB");
        assert_eq!(format_bytes(Some(33_554_432.0)), "32 MiB");
        assert_eq!(format_time(Some(0.0)), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_time(Some(-1.0)), UNAVAILABLE);
        assert_eq!(countdown(Some(100.0), 30.0), "1 min 10 s left");
        assert_eq!(countdown(Some(10.0), 30.0), "expired; awaiting next health report");
        assert_eq!(format_count(Some(&json!(3))), "3");
        assert_eq!(format_count(Some(&json!("3"))), UNAVAILABLE);
    }

    #[test]
    fn filters_normalize_and_link() {
        let params = crate::api::parse_query("state=incomplete&severity=bogus&page=3&size=25&order=oldest").unwrap();
        let f = Filters::from_params(&params);
        assert_eq!((f.state, f.severity, f.page, f.size, f.order), ("incomplete", "", 3, 25, "oldest"));
        assert_eq!(f.offset(), 50);
        assert_eq!(f.href(), "/cases?state=incomplete&order=oldest&page=3&size=25");
        assert_eq!(f.active_count(), 1);
        let huge = Filters::from_params(&crate::api::parse_query("page=99999999").unwrap());
        assert_eq!(huge.page, 1);
        assert_eq!(cases_href("pending", "", "", "", "oldest", ""), "/cases?state=pending&order=oldest");
        assert_eq!(case_href("archive", "evt-1").as_deref(), Some("/case?source=archive&id=evt-1"));
        assert_eq!(case_href("active", "<x>"), None);
    }

    #[test]
    fn attention_from_recorded_values_only() {
        let data = json!({"health": {"status": "unavailable", "reason": "snapshot_missing"}, "collector_status": "unavailable",
                          "queue_live": {"status": "current", "states": {"incomplete": {"count": 2}, "needs_review": {"count": 0},
                          "pending": {"count": 1, "oldest_age_seconds": 7200}}, "recent_outcomes": {"counts": {"unreadable": 1}}}});
        let facets = json!({"state_severity": {"pending": {"critical": 1}}});
        let items = attention_items(&data, Some(&facets), 0.0);
        let titles: Vec<&str> = items.iter().map(|i| i.title.as_str()).collect();
        assert!(titles.contains(&"Health snapshot unavailable"));
        assert!(titles.contains(&"2 incomplete AI reviews"));
        assert!(titles.contains(&"1 open critical source alerts"));
        assert!(titles.iter().any(|t| t.starts_with("Oldest pending case waited")));
        assert!(items.windows(2).all(|w| w[0].rank <= w[1].rank));
        assert!(attention_items(&json!({}), None, 0.0).iter().any(|i| i.tone == Tone::Bad));
    }

    #[test]
    fn page_summary_counts() {
        let f = Filters::default();
        let (text, pages) = page_summary(&json!({"total": 120, "cases": [{}, {}]}), &f);
        assert_eq!(text, "1–2 of 120 matching cases");
        assert_eq!(pages, Some(3));
        assert_eq!(page_summary(&json!({"total": 0, "cases": []}), &f).0, "No matching cases (0 total)");
    }
}
