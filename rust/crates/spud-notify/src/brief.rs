//! Daily plain-language defense brief. Port of `brief.py` (sha256
//! `2e2c490ed5247dee3d4a9387f428295877fc65730e08ee627c714ebf65010383`).
//!
//! Reads the live queue **read-only** and summarizes the last 24 hours: cases
//! waiting for operator review, high/critical cases, the AI backlog and routine
//! automation set aside. It never sends raw log text, commands, addresses or
//! user names. It changes no case state and grants no response authority.
//! HTTP acceptance by ntfy is not proof of phone delivery.
//!
//! **OD-7 / QW-10:** by default ([`BriefPrivacy::IdOnly`]) the brief carries
//! counts and opaque case-ID prefixes only: no host names and no detection
//! labels, because public ntfy.sh topics are readable by anyone who has the
//! topic name. [`BriefPrivacy::Labelled`] reproduces the Python text (host
//! names from the qualified enrollment registry, redacted detection labels)
//! and should only be enabled for a self-hosted ntfy with access control
//! ([`crate::config::NotifyConfig`] refuses it for `ntfy.sh`).
//!
//! Rust additions (never present in Python output for well-formed data): every
//! input is bounded ([`MAX_QUEUE_ROWS`], [`MAX_ROUTINE_ROWS`], per-record byte
//! caps), records are parsed with the strict parser, and records that cannot be
//! read are **counted and reported** instead of silently dropped.

use crate::error::{NotifyError, Result};
use crate::hosts::HostLabels;
use crate::message::{OutgoingMessage, case_ref};
use crate::redact;
use rusqlite::Connection;
use rusqlite::types::ValueRef;
use spud_proto::strict::{Limits, parse};
use spud_proto::types::Severity;
use spud_proto::{Map, Value};
use std::collections::HashMap;
use std::hash::Hash;

/// Summary window (Python `WINDOW`).
pub const WINDOW_SECONDS: f64 = 86400.0;
/// Grouped review lines shown (Python `MAX_LINES`).
pub const MAX_LINES: usize = 8;
/// Serious cases listed.
pub const MAX_SERIOUS_LINES: usize = 4;
/// Message byte cap (Python `MAX_BYTES`).
pub const MAX_BYTES: usize = 3500;
/// The collector keeps the newest 1,000 routine records (Python `ROUTINE_CAP`).
pub const ROUTINE_CAP: u64 = 1000;
/// Queue rows read (the queue holds at most 10,000).
pub const MAX_QUEUE_ROWS: usize = 20_000;
/// Routine rows read (the collector keeps at most 1,000).
pub const MAX_ROUTINE_ROWS: usize = 5_000;
/// Event body cap (`intake.MAX_EVENT_BYTES`).
pub const MAX_BODY_BYTES: usize = 65_536;
/// Stored result cap.
pub const MAX_RESULT_BYTES: usize = 1024 * 1024;

/// What the brief may name (OD-7).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BriefPrivacy {
    /// Counts and case-ID prefixes only (default; safe for public ntfy.sh).
    #[default]
    IdOnly,
    /// Python text: enrolled host names and redacted detection labels.
    Labelled,
}

/// Insertion-ordered counter (Python `collections.Counter` semantics for
/// `most_common`: count descending, ties in first-seen order).
#[derive(Clone, Debug)]
pub struct Counter<K> {
    index: HashMap<K, usize>,
    entries: Vec<(K, u64)>,
}

impl<K> Default for Counter<K> {
    fn default() -> Self {
        Counter { index: HashMap::new(), entries: Vec::new() }
    }
}

impl<K: Clone + Eq + Hash> Counter<K> {
    /// Add one.
    pub fn add(&mut self, key: K) {
        if let Some(i) = self.index.get(&key).copied() {
            if let Some(e) = self.entries.get_mut(i) {
                e.1 += 1;
            }
        } else {
            self.index.insert(key.clone(), self.entries.len());
            self.entries.push((key, 1));
        }
    }

    /// Sum of counts.
    pub fn total(&self) -> u64 {
        self.entries.iter().map(|e| e.1).sum()
    }

    /// Distinct keys.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Python `most_common(n)`.
    pub fn most_common(&self, n: usize) -> Vec<(&K, u64)> {
        let mut all: Vec<(&K, u64)> = self.entries.iter().map(|(k, c)| (k, *c)).collect();
        all.sort_by_key(|a| std::cmp::Reverse(a.1));
        all.truncate(n);
        all
    }
}

/// A high/critical case in the window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Serious {
    /// Raw severity text (`high` or `critical`).
    pub severity: String,
    /// Host label (only rendered in [`BriefPrivacy::Labelled`]).
    pub host: String,
    /// Redacted detection label (only rendered in [`BriefPrivacy::Labelled`]).
    pub signature: String,
    /// `event_id[4:20]` when the ID is a valid event reference.
    pub case_ref: Option<String>,
}

/// Auto-cleared counts by screening model.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cleared {
    /// `defense-d1` first pass.
    pub d1: u64,
    /// Repeats of already-cleared patterns.
    pub pattern_memory: u64,
    /// Any other model label.
    pub other: u64,
}

impl Cleared {
    /// Total.
    pub fn total(&self) -> u64 {
        self.d1.saturating_add(self.pattern_memory).saturating_add(self.other)
    }
}

/// Python `collect()` result plus bounded-input diagnostics.
#[derive(Clone, Debug, Default)]
pub struct Summary {
    /// Waiting for review, by (host, redacted signature).
    pub review: Counter<(String, String)>,
    /// Waiting for review by severity: low, medium, high, critical, other.
    pub review_by_severity: [u64; 5],
    /// Newest review case references (≤ [`MAX_LINES`]), newest first.
    pub review_refs: Vec<String>,
    /// Auto-cleared counts.
    pub cleared: Cleared,
    /// High/critical cases in the window (canaries excluded).
    pub serious: Vec<Serious>,
    /// Pending AI work (all time).
    pub pending: u64,
    /// Age of the oldest pending record, hours.
    pub oldest_hours: Option<f64>,
    /// Routine records set aside, by host.
    pub routine: Counter<String>,
    /// Records that could not be read (bad JSON, wrong types, oversize).
    pub unreadable: u64,
    /// True when a row bound was reached.
    pub truncated: bool,
}

impl Summary {
    /// Total cases waiting for review.
    pub fn review_total(&self) -> u64 {
        self.review.total()
    }
}

fn text(v: ValueRef<'_>) -> Option<&str> {
    match v {
        ValueRef::Text(b) => std::str::from_utf8(b).ok(),
        _ => None,
    }
}

fn real(v: ValueRef<'_>) -> Option<f64> {
    match v {
        ValueRef::Real(f) if f.is_finite() => Some(f),
        ValueRef::Integer(i) => Some(i as f64),
        _ => None,
    }
}

fn parse_object(raw: &str, max: usize) -> Option<Map> {
    if raw.len() > max {
        return None;
    }
    match parse(raw.as_bytes(), &Limits::with_max_bytes(max)) {
        Ok(Value::Object(m)) => Some(m),
        _ => None,
    }
}

fn table_exists(conn: &Connection, name: &str) -> Result<bool> {
    let mut stmt = conn.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1")?;
    Ok(stmt.exists([name])?)
}

fn severity_slot(body: &Map) -> usize {
    match body.get("detector_severity").and_then(Value::as_str).and_then(Severity::parse) {
        Some(Severity::Low) => 0,
        Some(Severity::Medium) => 1,
        Some(Severity::High) => 2,
        Some(Severity::Critical) => 3,
        None => 4,
    }
}

/// Python `collect(db, now)`. Pass a read-only connection to the queue
/// (see [`collect_from_path`]).
pub fn collect(conn: &Connection, hosts: &HostLabels, now: f64) -> Result<Summary> {
    if !now.is_finite() || now < 0.0 {
        return Err(NotifyError::rejected("invalid_brief_time"));
    }
    let since = now - WINDOW_SECONDS;
    let mut s = Summary::default();
    let mut oldest: Option<f64> = None;
    let mut refs: Vec<(f64, String)> = Vec::new();
    let mut stmt = conn.prepare("SELECT id,body,state,created,updated,result FROM events LIMIT ?1")?;
    let mut rows = stmt.query([(MAX_QUEUE_ROWS + 1) as i64])?;
    let mut seen = 0usize;
    while let Some(row) = rows.next()? {
        seen += 1;
        if seen > MAX_QUEUE_ROWS {
            s.truncated = true;
            break;
        }
        let reference = text(row.get_ref(0)?).and_then(case_ref);
        let body = text(row.get_ref(1)?).and_then(|b| parse_object(b, MAX_BODY_BYTES));
        let state = text(row.get_ref(2)?).unwrap_or("");
        let created = real(row.get_ref(3)?);
        let updated = real(row.get_ref(4)?);
        let result = match row.get_ref(5)? {
            ValueRef::Null => Some(None),
            v => match text(v) {
                Some("") => Some(None),
                Some(raw) if raw.len() <= MAX_RESULT_BYTES => {
                    parse(raw.as_bytes(), &Limits::with_max_bytes(MAX_RESULT_BYTES)).ok().map(Some)
                }
                _ => None,
            },
        };
        let (Some(body), Some(created), Some(updated), Some(result)) = (body, created, updated, result) else {
            s.unreadable += 1;
            continue;
        };
        let severity = body.get("detector_severity").and_then(Value::as_str);
        if state == "pending" {
            s.pending += 1;
            oldest = Some(oldest.map_or(created, |o| o.min(created)));
        }
        if updated < since && created < since {
            continue;
        }
        let test_event = body.get("test_event") == Some(&Value::Bool(true));
        if let Some(sev @ ("high" | "critical")) = severity
            && !test_event
        {
            s.serious.push(Serious {
                severity: sev.to_owned(),
                host: hosts.host(&body),
                signature: redact::label(body.get("signature")),
                case_ref: reference.map(str::to_owned),
            });
        }
        let result = result.as_ref().and_then(Value::as_object);
        let auto_cleared = result.is_some_and(|r| r.get("auto_cleared") == Some(&Value::Bool(true)));
        if state == "needs_review" && auto_cleared {
            match result.and_then(|r| r.get("investigator_model")).and_then(Value::as_str) {
                Some("defense-d1") => s.cleared.d1 += 1,
                Some("pattern-memory") => s.cleared.pattern_memory += 1,
                _ => s.cleared.other += 1,
            }
        } else if state == "needs_review" || state == "incomplete" {
            s.review.add((hosts.host(&body), redact::label(body.get("signature"))));
            if let Some(slot) = s.review_by_severity.get_mut(severity_slot(&body)) {
                *slot += 1;
            }
            if let Some(r) = reference {
                refs.push((updated, r.to_owned()));
            }
        }
    }
    drop(rows);
    refs.sort_by(|a, b| b.0.total_cmp(&a.0));
    s.review_refs = refs.into_iter().take(MAX_LINES).map(|(_, r)| r).collect();
    s.oldest_hours = oldest.map(|o| {
        let h = (now - o) / 3600.0;
        if h > 0.0 { h } else { 0.0 }
    });
    if table_exists(conn, "source_routine")? {
        let mut stmt = conn.prepare("SELECT event_json FROM source_routine WHERE observed_at >= ?1 LIMIT ?2")?;
        let mut rows = stmt.query(rusqlite::params![since, (MAX_ROUTINE_ROWS + 1) as i64])?;
        let mut seen = 0usize;
        while let Some(row) = rows.next()? {
            seen += 1;
            if seen > MAX_ROUTINE_ROWS {
                s.truncated = true;
                break;
            }
            match text(row.get_ref(0)?).and_then(|b| parse_object(b, MAX_BODY_BYTES)) {
                Some(event) => s.routine.add(hosts.host(&event)),
                None => s.unreadable += 1,
            }
        }
    }
    Ok(s)
}

/// Open the queue read-only (lock-safe, `spud_store::open_ro`) and [`collect`].
pub fn collect_from_path(queue: &std::path::Path, hosts: &HostLabels, now: f64) -> Result<Summary> {
    let path = spud_store::DbPath::new(queue)?;
    let db = spud_store::open_ro(&path, &spud_store::OpenOptions::read_only())?;
    collect(&db, hosts, now)
}

fn plural(n: u64) -> &'static str {
    if n != 1 { " cases" } else { " case" }
}

fn routine_shown(total: u64) -> String {
    if total >= ROUTINE_CAP { format!("{total}+ (only the newest {ROUTINE_CAP} are kept)") } else { total.to_string() }
}

fn common_tail(summary: &Summary, lines: &mut Vec<String>) {
    let cleared = summary.cleared;
    if cleared.total() > 0 {
        lines.push(format!(
            "Auto-cleared low-severity cases: {} (d1-2B first pass {}, repeats of already-cleared patterns {}).",
            cleared.total(),
            cleared.d1,
            cleared.pattern_memory
        ));
    }
    let mut backlog = format!("AI backlog: {} waiting", summary.pending);
    if let Some(hours) = summary.oldest_hours {
        // Python str(round(x, 1)); both round the exact binary value half-to-even.
        backlog.push_str(&format!(", oldest {hours:.1}h"));
    }
    lines.push(backlog + ".");
}

fn diagnostics(summary: &Summary, lines: &mut Vec<String>) {
    if summary.unreadable > 0 {
        lines.push(format!("Unreadable records skipped: {} (see the console).", summary.unreadable));
    }
    if summary.truncated {
        lines.push(format!("Only the first {MAX_QUEUE_ROWS} queue records were read."));
    }
}

const FOOTER: &str = "Automatic response is off. This brief does not confirm or rule out an attack.";

// Summary is public. Bound individual fields before building a line even for a caller
// that did not go through collect(), and never let a label start another line.
fn line_field(value: &str) -> &str {
    let clipped = value.get(..value.floor_char_boundary(MAX_BYTES)).unwrap_or_default();
    if clipped.contains(['\r', '\n', '\0', '\u{2028}', '\u{2029}']) { "(withheld)" } else { clipped }
}

fn serious_label(severity: &str) -> &str {
    match severity {
        "high" | "critical" => severity,
        _ => "unknown",
    }
}

fn valid_ref(value: &str) -> bool {
    value.len() == 16 && value.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn render_labelled(summary: &Summary) -> Vec<String> {
    let mut lines = Vec::new();
    if summary.serious.is_empty() {
        lines.push("No high or critical signals in the last 24h.".to_owned());
    } else {
        lines.push(format!("HIGH/CRITICAL in last 24h: {} (open the console):", summary.serious.len()));
        for s in summary.serious.iter().take(MAX_SERIOUS_LINES) {
            lines.push(format!(
                "- {}: {} - {}",
                serious_label(&s.severity),
                line_field(&s.host),
                line_field(&s.signature)
            ));
        }
    }
    let total = summary.review_total();
    lines.push(format!(
        "Waiting for your review: {total}{}{}",
        plural(total),
        if total > 0 { "." } else { " - nothing to do." }
    ));
    for ((host, signature), count) in summary.review.most_common(MAX_LINES) {
        lines.push(format!("- {}: {} x{count}", line_field(host), line_field(signature)));
    }
    if summary.review.len() > MAX_LINES {
        lines.push(format!("- ...and {} more kinds in the console", summary.review.len() - MAX_LINES));
    }
    common_tail(summary, &mut lines);
    let routine_total = summary.routine.total();
    if routine_total > 0 {
        let top: Vec<String> =
            summary.routine.most_common(3).into_iter().map(|(host, n)| format!("{} {n}", line_field(host))).collect();
        lines.push(format!(
            "Routine automation set aside (approved automation keys): {} ({}).",
            routine_shown(routine_total),
            top.join(", ")
        ));
    }
    diagnostics(summary, &mut lines);
    lines.push(FOOTER.to_owned());
    lines
}

fn render_id_only(summary: &Summary) -> Vec<String> {
    let mut lines = Vec::new();
    if summary.serious.is_empty() {
        lines.push("No high or critical signals in the last 24h.".to_owned());
    } else {
        lines.push(format!("HIGH/CRITICAL in last 24h: {} (open the console):", summary.serious.len()));
        for s in summary.serious.iter().take(MAX_SERIOUS_LINES) {
            let reference = s.case_ref.as_deref().filter(|r| valid_ref(r)).unwrap_or("(no reference)");
            lines.push(format!("- {}: case {reference}", serious_label(&s.severity)));
        }
    }
    let total = summary.review_total();
    lines.push(format!(
        "Waiting for your review: {total}{}{}",
        plural(total),
        if total > 0 { "." } else { " - nothing to do." }
    ));
    if total > 0 {
        let [low, medium, high, critical, other] = summary.review_by_severity;
        let mut by = format!("- by severity: critical {critical}, high {high}, medium {medium}, low {low}");
        if other > 0 {
            by.push_str(&format!(", other {other}"));
        }
        lines.push(by);
        let refs: Vec<_> =
            summary.review_refs.iter().take(MAX_LINES).map(String::as_str).filter(|r| valid_ref(r)).collect();
        if !refs.is_empty() {
            lines.push(format!("- newest: {}", refs.join(", ")));
        }
    }
    common_tail(summary, &mut lines);
    let routine_total = summary.routine.total();
    if routine_total > 0 {
        lines.push(format!(
            "Routine automation set aside (approved automation keys): {}.",
            routine_shown(routine_total)
        ));
    }
    diagnostics(summary, &mut lines);
    lines.push("Host and detection names are withheld (ID-only brief); open the console for details.".to_owned());
    lines.push(FOOTER.to_owned());
    lines
}

/// Python `render(summary)`: at most [`MAX_BYTES`] bytes.
pub fn render(summary: &Summary, privacy: BriefPrivacy) -> Vec<u8> {
    let lines = match privacy {
        BriefPrivacy::IdOnly => render_id_only(summary),
        BriefPrivacy::Labelled => render_labelled(summary),
    };
    let mut body = lines.join("\n");
    if body.len() > MAX_BYTES {
        // Keep the disclaimer intact and make the omission explicit. Never split a UTF-8 scalar.
        let tail = format!("...\nBrief shortened. Open the console for details.\n{FOOTER}");
        body.truncate(body.floor_char_boundary(MAX_BYTES.saturating_sub(tail.len())));
        body.push_str(&tail);
    }
    body.into_bytes()
}

/// The ntfy message for a brief (Python `publish` headers).
pub fn message(summary: &Summary, privacy: BriefPrivacy) -> OutgoingMessage {
    OutgoingMessage {
        title: "Homelab defense: daily brief",
        priority: if summary.serious.is_empty() { "default" } else { "high" },
        tags: Some("shield"),
        body: render(summary, privacy),
    }
}

/// Python `main` JSON result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BriefReport {
    /// HTTP acceptance (not phone delivery).
    pub published: bool,
    /// Message bytes.
    pub bytes: usize,
    /// Cases waiting for review.
    pub review_cases: u64,
    /// High/critical cases in the window.
    pub serious: usize,
    /// Failure code, if not published.
    pub code: Option<&'static str>,
    /// Always false.
    pub phone_delivery_verified: bool,
}

impl BriefReport {
    /// Build from a summary and a publication outcome.
    pub fn new(summary: &Summary, message: &OutgoingMessage, outcome: &crate::outbox::PublishOutcome) -> Self {
        use crate::outbox::PublishOutcome;
        BriefReport {
            published: outcome.is_accepted(),
            bytes: message.body.len(),
            review_cases: summary.review_total(),
            serious: summary.serious.len(),
            code: match outcome {
                PublishOutcome::Accepted { .. } => None,
                PublishOutcome::RateLimited { .. } => Some("notification_rate_limited"),
                PublishOutcome::Failed { code } => Some(code),
            },
            phone_delivery_verified: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_only_brief_checks_public_summary_fields_again() {
        let mut s = Summary::default();
        s.serious.push(Serious {
            severity: "private-severity".into(),
            host: "private-host".into(),
            signature: "private-signature".into(),
            case_ref: Some("private-reference".into()),
        });
        s.review.add(("private-host".into(), "private-signature".into()));
        s.review_refs = vec!["0123456789abcdef".into(), "private-reference".into(), "ABCDEF0123456789".into()];
        s.review_refs.resize(MAX_LINES, "a".repeat(16));
        s.review_refs.push("b".repeat(16));
        s.cleared = Cleared { d1: u64::MAX, pattern_memory: 1, other: 1 };
        let m = message(&s, BriefPrivacy::IdOnly);
        let text = String::from_utf8(m.body).unwrap();
        assert!(!text.contains("private-") && !text.contains("ABCDEF") && !text.contains(&"b".repeat(16)));
        assert!(text.contains("- unknown: case (no reference)"));
        assert!(text.contains("- newest: 0123456789abcdef, aaaaaaaaaaaaaaaa"));
        assert_eq!(s.cleared.total(), u64::MAX);
        assert_eq!(m.priority, "high");
    }

    #[test]
    fn labelled_brief_bounds_utf8_and_keeps_the_disclaimer() {
        let mut s = Summary::default();
        s.serious.push(Serious {
            severity: "critical".into(),
            host: "one\r\ntwo".into(),
            signature: "Review".into(),
            case_ref: None,
        });
        let normal = String::from_utf8(render(&s, BriefPrivacy::Labelled)).unwrap();
        assert!(normal.contains("critical: (withheld) - Review"));
        assert!(!normal.contains("shortened"));
        for extra in 0..4 {
            s.serious[0].signature = "x".repeat(extra) + &"🔔".repeat(MAX_BYTES);
            let body = String::from_utf8(render(&s, BriefPrivacy::Labelled)).unwrap();
            assert!((MAX_BYTES - 3..=MAX_BYTES).contains(&body.len()));
            assert!(body.contains("Brief shortened.") && body.ends_with(FOOTER));
        }
    }
}
