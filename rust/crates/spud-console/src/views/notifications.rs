//! Owner-private, read-only notification counts from a caller-owned snapshot.
//! JSON consistency is not source authentication. No I/O, clock, store reader,
//! mutation, route, polling, retry or receipt/acknowledgement admission.

use maud::{Markup, html};
use serde_json::{Map, Value};

use crate::logic::Tone;
use super::{card, notice};

/// Ceiling on COMPLETE successful markup, after allocation, without truncation.
/// This is not a measured peak-memory or latency guarantee.
pub const MAX_NOTIFICATION_STATUS_HTML_BYTES: usize = 16 * 1024;

const MAX_QUEUE_KEYS: usize = 32;
const MAX_PROVENANCE_KEYS: usize = 32;
const MAX_NOTIFICATION_KEYS: usize = 8;
const MAX_NOTICES: u64 = 1000;
const STATES: [(&str, &str); 5] = [
    ("pending", "Queued in this snapshot"),
    ("held_stale", "Held as stale"),
    ("publishing", "Publication attempt state recorded"),
    ("published", "Publication recorded"),
    ("failed", "Failure state recorded"),
];

/// Fixed log-safe refusal. No caller data or nested errors are retained.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{code}")]
pub struct NotificationStatusViewError {
    code: &'static str,
}

impl NotificationStatusViewError {
    /// Stable safe code only.
    pub fn code(&self) -> &'static str { self.code }
}

fn object(value: Option<&Value>, max: usize) -> Result<&Map<String, Value>, NotificationStatusViewError> {
    let obj = value.and_then(Value::as_object)
        .ok_or(NotificationStatusViewError { code: "notification_status_input_format" })?;
    if obj.len() > max {
        return Err(NotificationStatusViewError { code: "notification_status_input_bound" });
    }
    Ok(obj)
}

fn text_is(obj: &Map<String, Value>, key: &str, expected: &str) -> bool {
    obj.get(key).and_then(Value::as_str) == Some(expected)
}

fn flag_is(obj: &Map<String, Value>, key: &str, expected: bool) -> bool {
    obj.get(key).and_then(Value::as_bool) == Some(expected)
}

fn provenance(value: &Value) -> Result<(), NotificationStatusViewError> {
    let obj = object(Some(value), MAX_PROVENANCE_KEYS)?;
    if !text_is(obj, "schema", "spudguard.offline-console-provenance.v1")
        || !text_is(obj, "source", "explicit_offline_manager")
        || !text_is(obj, "health", "unknown")
        || !text_is(obj, "source_coverage", "unqualified")
        || !text_is(obj, "execution", "none")
        || !["offline_only", "test_only"].into_iter().all(|key| flag_is(obj, key, true))
        || !["device_authenticated", "live_collection_verified", "real_inference_verified",
            "real_publication_verified", "phone_delivery_verified"]
            .into_iter().all(|key| flag_is(obj, key, false)) {
        return Err(NotificationStatusViewError { code: "notification_status_envelope_unsupported" });
    }
    Ok(())
}

fn count(obj: &Map<String, Value>, key: &str) -> Result<u64, NotificationStatusViewError> {
    obj.get(key).and_then(Value::as_u64).filter(|n| *n <= MAX_NOTICES)
        .ok_or(NotificationStatusViewError { code: "notification_status_aggregate_invalid" })
}

struct Counts {
    states: [u64; 5],
    total: u64,
}

fn snapshot_counts(queue: &Map<String, Value>) -> Result<Counts, NotificationStatusViewError> {
    if !text_is(queue, "status", "offline_snapshot")
        || !text_is(queue, "live_health", "not_configured")
        || !["offline_only", "test_only", "evidence_read_only"]
            .into_iter().all(|key| flag_is(queue, key, true)) {
        return Err(NotificationStatusViewError { code: "notification_status_envelope_unsupported" });
    }
    provenance(queue.get("provenance_limitations")
        .ok_or(NotificationStatusViewError { code: "notification_status_input_format" })?)?;
    let notifications = object(queue.get("notifications"), MAX_NOTIFICATION_KEYS)?;
    if !text_is(notifications, "status", "offline_snapshot")
        || !flag_is(notifications, "real_publication_verified", false)
        || !flag_is(notifications, "phone_delivery_verified", false) {
        return Err(NotificationStatusViewError { code: "notification_status_envelope_unsupported" });
    }
    let counts = object(notifications.get("counts"), STATES.len())?;
    if counts.len() != STATES.len() {
        return Err(NotificationStatusViewError { code: "notification_status_aggregate_invalid" });
    }
    // Exactly five known-key reads. Missing, negative, float, null, string,
    // boolean, over-bound and substituted/extra count keys cannot become zero.
    let mut states = [0_u64; 5];
    let mut sum = 0_u64;
    for (slot, (key, _)) in states.iter_mut().zip(STATES) {
        *slot = count(counts, key)?;
        // Five individually bounded values sum to at most 5000, within u64.
        sum += *slot;
    }
    let total = count(notifications, "total")?;
    if sum != total {
        return Err(NotificationStatusViewError { code: "notification_status_aggregate_invalid" });
    }
    // queue.total counts CASES, not notices: deliberately never read it.
    Ok(Counts { states, total })
}

fn unavailable_claims(queue: &Map<String, Value>) -> Result<(), NotificationStatusViewError> {
    // Both current unavailable producers are supported: the unconfigured
    // store's status/reason and the offline adapter's additional provenance.
    // Optional known claims may not contradict the unavailable offline role.
    // A simultaneous notification aggregate is contradictory, not zero-success.
    if queue.contains_key("notifications")
        || (queue.contains_key("live_health") && !text_is(queue, "live_health", "not_configured"))
        || ["offline_only", "test_only", "evidence_read_only"].into_iter()
            .any(|key| queue.contains_key(key) && !flag_is(queue, key, true)) {
        return Err(NotificationStatusViewError { code: "notification_status_envelope_unsupported" });
    }
    if let Some(value) = queue.get("provenance_limitations") {
        provenance(value)?;
    }
    Ok(())
}

fn truth_limits() -> Markup {
    html! {
        p { "Real provider acceptance is unverified. Handset acknowledgement is unavailable." }
        p { "Current freshness is not evaluated. Human review is separate and is not evaluated here." }
        p { "Detailed uncertainty, attempt history and retry timing are unavailable in this panel." }
        p { "Missing receipt evidence does not prove non-delivery. No retry eligibility, safe target or authority to respond is established here." }
        p.fine { "Private review. Matching status fields and counts do not authenticate the supplied records. Sharing requires a separate sanitized export." }
    }
}

/// Render the queue_live field of an ALREADY obtained Api::overview snapshot.
/// The established OfflineCaseStore supplies source validation separately;
/// matching JSON claims cannot authenticate an arbitrary caller or source.
///
/// None or an explicit consistent unavailable status yields a fixed panel with
/// no counters. A supplied null, malformed, unsupported or contradictory value
/// refuses. Only four bounded objects and fixed known keys are inspected; no
/// states/recent_outcomes/reason/other subtree is cloned, serialized or walked.
/// Only five validated counts and their validated total reach interpolation.
/// Errors return no successful fragment; the whole output bound applies to
/// BOTH available and unavailable panels, without truncating safety copy.
pub fn render_offline_notification_status(
    queue_live: Option<&serde_json::Value>,
) -> Result<maud::Markup, NotificationStatusViewError> {
    let counts = match queue_live {
        None => None,
        Some(value) => {
            let queue = object(Some(value), MAX_QUEUE_KEYS)?;
            match queue.get("status").and_then(Value::as_str) {
                Some("unavailable") => {
                    unavailable_claims(queue)?;
                    None
                }
                Some("offline_snapshot") => Some(snapshot_counts(queue)?),
                Some(_) => return Err(NotificationStatusViewError { code: "notification_status_envelope_unsupported" }),
                None => return Err(NotificationStatusViewError { code: "notification_status_input_format" }),
            }
        }
    };
    let body = match counts {
        None => html! {
            (notice(Tone::Unknown, "Notification status unavailable.",
                "No notification counts are available. This does not establish an empty queue or healthy delivery."))
            (truth_limits())
        },
        Some(counts) => html! {
            (notice(Tone::Unknown, "Offline test records",
                "Counts describe retained offline test records. Publication is not phone delivery."))
            dl.kv {
                @for ((_, label), value) in STATES.into_iter().zip(counts.states) {
                    div.kv-row { dt { (label) } dd { (value) } }
                }
                div.kv-row { dt { "Total notification records" } dd { (counts.total) } }
            }
            p { "Queued records can include retries or recovered uncertain attempts; they are not guaranteed ready or due." }
            p { "Held as stale records an admission decision, not present freshness." }
            p { "Publication attempt state records an attempt, not a known outcome." }
            p { "Publication recorded can include simulated acceptance." }
            p { "Failure state recorded describes the current record state, not a count of all failed attempts." }
            (truth_limits())
        },
    };
    let complete = card("Offline notification status", Some("Private, read-only review"), body);
    // Check Maud's complete owned markup only; no raw HTML construction,
    // fallback partial success, serialization of caller data or truncation.
    if complete.0.len() > MAX_NOTIFICATION_STATUS_HTML_BYTES {
        return Err(NotificationStatusViewError { code: "notification_status_html_bound" });
    }
    Ok(complete)
}
