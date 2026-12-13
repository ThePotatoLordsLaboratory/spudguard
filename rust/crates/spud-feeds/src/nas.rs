//! The storage server's audit metadata and health summary.
//!
//! Ports of the earlier Python `nas_events.project/validate/disposition`, the event checks of
//! `nas_sync.admit` and `nas_health.validate/publish`.
//!
//! The old system received, over a fixed restricted channel, one JSON document per call:
//! `{"operation": "admit", "events": [...]}` with up to five already projected events, or
//! `{"operation": "publish", "summary": {...}}` with the collector's health summary. This module
//! takes exactly those documents. Every event is projected again from its own source fields and
//! must come out byte-identical (so a forged digest, severity or id is refused), the whole batch is
//! refused when any event is refused (as the old admission was), and only events the old system
//! admitted (failures and `SYSTEM` `ESCALATION`) are returned.
//!
//! [`project`] is public so that a future pulling side builds its events with the same code.

use spud_ingest::native;
use spud_proto::{Map, Rejected, Value, canonical, digest::digest_value};

/// Largest document, in bytes (`nas_sync.main`).
pub const MAX_DOCUMENT_BYTES: usize = 65536;
/// Largest health summary, canonical bytes (`nas_health.MAX_BYTES`).
pub const MAX_HEALTH_BYTES: usize = 16384;
/// Most events in one admission.
pub const MAX_BATCH: usize = 5;

const SERVICES: [&str; 2] = ["SYSTEM", "SUDO"];
const LIMITATIONS: [&str; 5] = [
    "Pinned TLS API metadata reported by the collector; not independently attested evidence.",
    "SYSTEM and SUDO event/outcome metadata only; no usernames, commands, IPs or file contents.",
    "Timestamp is database message time, not necessarily event time.",
    "Failure or privilege escalation is not proof of an attack; severity is local policy.",
    "No authenticated actor or client identity and no notification or response authority.",
];
const METADATA_KEYS: [&str; 5] = ["audit_id", "message_timestamp", "event", "success", "service"];
const HEALTH_COUNTERS: [&str; 9] = [
    "poll_errors",
    "incomplete_source_seconds",
    "ambiguous_occurrences",
    "expired_unadmitted",
    "received_unique",
    "duplicates",
    "retention_expired",
    "capacity_evicted",
    "sources_started_without_historical_backfill",
];
const HEALTH_KEYS: [&str; 9] = [
    "schema_version",
    "generated_at",
    "collection_generated_at",
    "records",
    "pending_investigations",
    "counters",
    "sources",
    "admission",
    "response_enabled",
];
const SOURCE_KEYS: [&str; 5] = ["endpoint", "service", "cursor", "initial_collection_start", "updated"];

fn reject(code: &'static str) -> Rejected {
    Rejected::new(code)
}

pub(crate) fn exact(m: &Map, keys: &[&str]) -> bool {
    m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k))
}

/// `type(v) is int` within `lo..=hi`.
pub(crate) fn int_in(v: Option<&Value>, lo: i64, hi: i64) -> Option<i64> {
    spud_ingest::py::int_in(v, lo, hi)
}

fn is_event_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}

fn is_audit_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

/// Python `nas_events.project(endpoint, metadata, occurrence)`.
pub fn project(endpoint: &Value, metadata: &Value, occurrence: &Value, endpoints: &[String]) -> Result<Map, Rejected> {
    let endpoint = endpoint.as_str().filter(|e| endpoints.iter().any(|x| x == e)).ok_or(reject("nas_endpoint"))?;
    let meta = metadata.as_object().filter(|m| exact(m, &METADATA_KEYS)).ok_or(reject("nas_metadata"))?;
    let service = meta.get("service").and_then(Value::as_str).filter(|s| SERVICES.contains(s));
    let timestamp = int_in(meta.get("message_timestamp"), 0, 4_102_444_800);
    let success = meta.get("success").and_then(Value::as_bool);
    let name = meta.get("event").and_then(Value::as_str).filter(|s| is_event_name(s));
    let (Some(service), Some(timestamp), Some(success), Some(name)) = (service, timestamp, success, name) else {
        return Err(reject("nas_metadata"));
    };
    match meta.get("audit_id") {
        Some(Value::Null) => {}
        Some(Value::String(s)) if is_audit_id(s) => {}
        _ => return Err(reject("nas_audit_id")),
    }
    let occurrence = int_in(Some(occurrence), 0, 6399).ok_or(reject("nas_occurrence"))?;
    let selected = !success || (service == "SYSTEM" && name == "ESCALATION");
    let mut source = Map::new();
    source.insert("endpoint".into(), endpoint.into());
    source.insert("metadata".into(), Value::Object(meta.clone()));
    source.insert("occurrence".into(), Value::from(occurrence));
    let source = Value::Object(source);
    let mut e = Map::new();
    e.insert("schema_version".into(), Value::from(1));
    e.insert("observed_at".into(), Value::from(timestamp));
    e.insert("collector_id".into(), format!("truenas-audit-{endpoint}").into());
    e.insert("source_format".into(), "truenas-audit-v1".into());
    e.insert("source_digest".into(), digest_value(&source).as_str().into());
    e.insert("source_occurrence".into(), source);
    e.insert("provenance".into(), "collector_reported_pinned_tls_api".into());
    e.insert("identity_assurance".into(), "unresolved".into());
    for key in ["src_ip", "src_port", "dst_ip", "dst_port", "detector_severity_raw", "signature_revision"] {
        e.insert(key.into(), Value::Null);
    }
    e.insert("transport".into(), "unknown".into());
    e.insert("signature_id".into(), format!("{service}:{name}").into());
    let outcome = if success { "succeeded" } else { "failed" };
    e.insert("signature".into(), format!("TrueNAS {endpoint} {service} {name} {outcome}").into());
    e.insert("category".into(), "appliance_audit".into());
    e.insert("detector_severity".into(), if selected { "medium" } else { "low" }.into());
    e.insert("action".into(), "observed".into());
    e.insert("limitations".into(), Value::Array(LIMITATIONS.iter().map(|s| Value::from(*s)).collect()));
    let id = format!("evt-{}", digest_value(&Value::Object(e.clone())));
    e.insert("event_id".into(), id.into());
    Ok(e)
}

/// Python `nas_events.validate`: project again from the event's own source fields; identical or refused.
pub fn validate(event: &Value, endpoints: &[String]) -> Result<Map, Rejected> {
    let m = event.as_object().ok_or(reject("nas_event_schema"))?;
    let source = m.get("source_occurrence").and_then(Value::as_object).ok_or(reject("nas_event_schema"))?;
    if !exact(source, &["endpoint", "metadata", "occurrence"]) {
        return Err(reject("nas_event_schema"));
    }
    let null = Value::Null;
    let get = |k: &str| source.get(k).unwrap_or(&null);
    let expected = project(get("endpoint"), get("metadata"), get("occurrence"), endpoints)?;
    if canonical::to_vec(event) != canonical::to_vec(&Value::Object(expected)) {
        return Err(reject("nas_event_integrity"));
    }
    Ok(m.clone())
}

/// What one document produced.
#[derive(Clone, Debug, PartialEq)]
pub enum Document {
    /// Admitted events, in order, each once. May be empty (the old empty probe).
    Events(Vec<Map>),
    /// A valid, fresh health summary: the exact snapshot bytes the old publisher wrote.
    Health(Vec<u8>),
}

/// Python `nas_sync.process` without the queue: an admission or a health publication.
/// `now` is the receive time of the document.
pub fn document(payload: &Value, endpoints: &[String], now: f64) -> Result<Document, Rejected> {
    let m = payload.as_object().ok_or(reject("nas_sync_schema"))?;
    let op = m.get("operation").and_then(Value::as_str);
    if exact(m, &["operation", "summary"]) && op == Some("publish") {
        let summary = m.get("summary").unwrap_or(&Value::Null);
        return publish(summary, endpoints, now).map(Document::Health);
    }
    if exact(m, &["operation", "events"]) && op == Some("admit") {
        return admit(m.get("events").unwrap_or(&Value::Null), endpoints, now).map(Document::Events);
    }
    Err(reject("nas_sync_schema"))
}

/// The event checks of `nas_sync.admit`, all before anything is returned. Then the manager's validator.
pub fn admit(events: &Value, endpoints: &[String], now: f64) -> Result<Vec<Map>, Rejected> {
    let list = events.as_array().filter(|l| l.len() <= MAX_BATCH).ok_or(reject("nas_batch_limit"))?;
    if !now.is_finite() || !(0.0..=4_102_444_800.0).contains(&now) {
        return Err(reject("nas_health_number"));
    }
    let mut out: Vec<Map> = Vec::with_capacity(list.len());
    for event in list {
        let m = validate(event, endpoints)?;
        if m.get("detector_severity").and_then(Value::as_str) != Some("medium") {
            return Err(reject("nas_retention_only"));
        }
        let observed = m.get("observed_at").and_then(spud_ingest::py::num_f64).unwrap_or(f64::INFINITY);
        if observed > now + 5.0 {
            return Err(reject("nas_future_event"));
        }
        let endpoint_list: Vec<&str> = endpoints.iter().map(String::as_str).collect();
        native::validate_nas(event, &endpoint_list)?;
        if !out.iter().any(|o| o.get("event_id") == m.get("event_id")) {
            out.push(m);
        }
    }
    Ok(out)
}

/// `nas_health.number`: an int (or a float unless `integer`), finite, within `0..=max`.
pub(crate) fn number(v: Option<&Value>, max: f64, integer: bool, code: &'static str) -> Result<f64, Rejected> {
    match v {
        Some(Value::Number(n)) if !integer || n.is_integer() => {
            n.to_f64_lossy().filter(|f| f.is_finite() && (0.0..=max).contains(f)).ok_or(reject(code))
        }
        _ => Err(reject(code)),
    }
}

const MAX_SAFE: f64 = 9_007_199_254_740_991.0;

/// Python `nas_health.validate`.
pub fn validate_health(value: &Value, endpoints: &[String]) -> Result<(), Rejected> {
    let n = |v: Option<&Value>| number(v, 4_102_444_800.0, false, "nas_health_number");
    let ni = |v: Option<&Value>, max: f64| number(v, max, true, "nas_health_number");
    let m = value.as_object().filter(|m| exact(m, &HEALTH_KEYS)).ok_or(reject("nas_health_schema"))?;
    if int_in(m.get("schema_version"), 1, 1).is_none() || m.get("response_enabled") != Some(&Value::Bool(false)) {
        return Err(reject("nas_health_constants"));
    }
    let generated = n(m.get("generated_at"))?;
    let collection = n(m.get("collection_generated_at"))?;
    if collection > generated + 5.0 {
        return Err(reject("nas_health_time"));
    }
    let records = ni(m.get("records"), 100_000.0)?;
    let pending = ni(m.get("pending_investigations"), 100_000.0)?;
    if pending > records {
        return Err(reject("nas_health_counts"));
    }
    let counters = m.get("counters").and_then(Value::as_object).ok_or(reject("nas_health_counters"))?;
    if counters.keys().any(|k| !HEALTH_COUNTERS.contains(&k.as_str())) {
        return Err(reject("nas_health_counters"));
    }
    for v in counters.values() {
        ni(Some(v), MAX_SAFE)?;
    }
    let sources = m.get("sources").and_then(Value::as_array).filter(|s| s.len() <= 4).ok_or(reject("nas_health_sources"))?;
    let mut seen: Vec<(&str, &str)> = Vec::new();
    for s in sources {
        let s = s.as_object().filter(|s| exact(s, &SOURCE_KEYS)).ok_or(reject("nas_health_source"))?;
        let endpoint = s.get("endpoint").and_then(Value::as_str).filter(|e| endpoints.iter().any(|x| x == e));
        let service = s.get("service").and_then(Value::as_str).filter(|v| SERVICES.contains(v));
        let (Some(endpoint), Some(service)) = (endpoint, service) else {
            return Err(reject("nas_health_source"));
        };
        if seen.contains(&(endpoint, service)) {
            return Err(reject("nas_health_duplicate_source"));
        }
        seen.push((endpoint, service));
        let cursor = n(s.get("cursor"))?;
        let start = n(s.get("initial_collection_start"))?;
        let updated = n(s.get("updated"))?;
        if !(start <= cursor && cursor <= updated && updated <= collection + 5.0) {
            return Err(reject("nas_health_source_time"));
        }
    }
    let a = m
        .get("admission")
        .and_then(Value::as_object)
        .filter(|a| exact(a, &["status", "last_success", "accepted_events", "errors"]))
        .ok_or(reject("nas_health_admission"))?;
    let status = a
        .get("status")
        .and_then(Value::as_str)
        .filter(|s| matches!(*s, "disabled" | "current" | "backpressure" | "unavailable"))
        .ok_or(reject("nas_health_admission"))?;
    match a.get("last_success") {
        Some(Value::Null) => {
            if status == "current" {
                return Err(reject("nas_health_admission"));
            }
        }
        v => {
            if n(v)? > generated + 5.0 {
                return Err(reject("nas_health_time"));
            }
        }
    }
    ni(a.get("accepted_events"), MAX_SAFE)?;
    ni(a.get("errors"), MAX_SAFE)?;
    Ok(())
}

/// Python `nas_health.publish` without the file: validate, check freshness, return the snapshot bytes.
pub fn publish(summary: &Value, endpoints: &[String], now: f64) -> Result<Vec<u8>, Rejected> {
    validate_health(summary, endpoints)?;
    let generated = summary.get("generated_at").and_then(spud_ingest::py::num_f64).ok_or(reject("nas_health_number"))?;
    let age = now - generated;
    if !(-5.0..=150.0).contains(&age) {
        return Err(reject("nas_publication_stale"));
    }
    let bytes = canonical::to_vec(summary);
    if bytes.len() > MAX_HEALTH_BYTES {
        return Err(reject("nas_health_size"));
    }
    Ok(bytes)
}

/// Every refusal code this module can return.
pub const CODES: &[&str] = &[
    "nas_endpoint",
    "nas_metadata",
    "nas_audit_id",
    "nas_occurrence",
    "nas_event_schema",
    "nas_event_integrity",
    "nas_sync_schema",
    "nas_batch_limit",
    "nas_retention_only",
    "nas_future_event",
    "nas_health_number",
    "nas_health_schema",
    "nas_health_constants",
    "nas_health_time",
    "nas_health_counts",
    "nas_health_counters",
    "nas_health_sources",
    "nas_health_source",
    "nas_health_duplicate_source",
    "nas_health_source_time",
    "nas_health_admission",
    "nas_publication_stale",
    "nas_health_size",
];
