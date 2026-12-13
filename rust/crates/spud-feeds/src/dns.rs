//! The DNS server's read-only statistics summary.
//!
//! A port of the earlier Python `network_context.validate_summary`, `validate_case` and the checks of
//! `publish`. The old system received one document per call from the DNS-side producer:
//! `{"summary": {...}, "cases": [...]}`. The summary holds per-address query counts for the last
//! fifteen minutes and claims (never proof) of which device held each address; no domain names
//! and no answers are collected. The old publisher wrote the canonical summary to a snapshot file;
//! [`publish`] returns exactly those bytes.
//!
//! The manager has no DNS input yet, so nothing here produces a queue event. Case context is
//! validated but not stored: the old system bound each case to a gateway event already in its
//! queue, and this program has no queue (the caller counts the cases it could not bind).

use crate::nas::{exact, int_in};
use spud_ingest::netaddr;
use spud_proto::{Map, Rejected, Value, canonical, digest::sha256_hex};

/// Largest document, in bytes (`network_context.MAX_BYTES`).
pub const MAX_DOCUMENT_BYTES: usize = 131_072;
/// Most cases in one document.
pub const MAX_CASES: usize = 20;
/// Most devices in one summary.
pub const MAX_DEVICES: usize = 64;

/// The summary's counter names (`network_context.COUNTERS`).
pub const COUNTERS: [&str; 11] = [
    "continuity_gaps",
    "initial_baselines",
    "metadata_retention_expired",
    "associated_events",
    "unresolved_events",
    "received_events",
    "dns_export_failed",
    "inventory_failed",
    "publication_failed",
    "backlogged_polls",
    "clock_uncertain_polls",
];
const SUMMARY_KEYS: [&str; 23] = [
    "schema_version",
    "generated_at",
    "status",
    "last_success",
    "inventory_status",
    "inventory_last_success",
    "source",
    "source_transport",
    "timestamp_basis",
    "endpoint_authenticated",
    "response_enabled",
    "domains_collected",
    "answers_collected",
    "retained_records",
    "database_bytes",
    "counters",
    "window_seconds",
    "window_records",
    "window_limit",
    "window_truncated",
    "devices",
    "devices_truncated",
    "identity_meaning",
];
const DEVICE_KEYS: [&str; 12] = [
    "ip",
    "asset_id",
    "mac_claim",
    "identity_assurance",
    "endpoint_authenticated",
    "containment_eligible",
    "queries",
    "nxdomain",
    "servfail",
    "missing_question",
    "first_at",
    "last_at",
];
const CASE_KEYS: [&str; 14] = [
    "event_id",
    "source_digest",
    "ip",
    "mac_claim",
    "asset_id",
    "first_at",
    "last_at",
    "queries",
    "nxdomain",
    "servfail",
    "missing_question",
    "sample_limit",
    "sample_truncated",
    "snapshot_ids",
];
/// The fixed `identity_meaning` text.
pub const MEANING: &str = "Controller time-bracketed association claims; not authenticated endpoint identity.";
const MAX_SAFE: f64 = 9_007_199_254_740_991.0;

fn reject(code: &'static str) -> Rejected {
    Rejected::new(code)
}

/// `'asset-' + sha256(site_id + '|' + mac)`. The site id is configuration.
pub fn asset_for(site_id: &str, mac_claim: &str) -> String {
    format!("asset-{}", sha256_hex(format!("{site_id}|{mac_claim}").as_bytes()))
}

fn num(v: Option<&Value>, max: f64, integer: bool) -> Result<f64, Rejected> {
    crate::nas::number(v, max, integer, "network_context_number")
}

fn time(v: Option<&Value>) -> Result<f64, Rejected> {
    num(v, 4_102_444_800.0, false)
}

/// `network_context.address`: text of at most 50 characters, an address, an IPv6 scope only as `%digits`.
pub(crate) fn address(v: Option<&Value>) -> Result<(), Rejected> {
    let s = v.and_then(Value::as_str).ok_or(reject("network_context_address"))?;
    if s.chars().count() > 50 {
        return Err(reject("network_context_address"));
    }
    if let Some((head, scope)) = s.rsplit_once('%') {
        // `.+%[0-9]{1,10}`: `.` excludes a newline; the last `%` starts the scope.
        let ok_scope = !scope.is_empty() && scope.len() <= 10 && scope.bytes().all(|b| b.is_ascii_digit());
        if head.is_empty() || head.contains('\n') || !ok_scope {
            return Err(reject("network_context_address"));
        }
    }
    if netaddr::valid_ip_with_scope(s) { Ok(()) } else { Err(reject("network_context_address")) }
}

/// `network_context.mac`: lowercase colon form, unicast, not all-zero.
fn mac(v: Option<&Value>) -> Result<&str, Rejected> {
    let s = v.and_then(Value::as_str).ok_or(reject("network_context_mac"))?;
    let b = s.as_bytes();
    let shape = b.len() == 17
        && b.iter().enumerate().all(|(i, c)| if i % 3 == 2 { *c == b':' } else { c.is_ascii_digit() || (b'a'..=b'f').contains(c) });
    let first = s.get(..2).and_then(|h| u8::from_str_radix(h, 16).ok());
    match first {
        Some(f) if shape && f & 1 == 0 && s != "00:00:00:00:00:00" => Ok(s),
        _ => Err(reject("network_context_mac")),
    }
}

fn hex_id(v: Option<&Value>, prefix: &str) -> Result<(), Rejected> {
    let ok = v.and_then(Value::as_str).and_then(|s| s.strip_prefix(prefix)).is_some_and(|h| {
        h.len() == 64 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    if ok { Ok(()) } else { Err(reject("network_context_id")) }
}

fn counts(m: &Map, limit: f64) -> Result<f64, Rejected> {
    let mut values = [0.0f64; 4];
    for (slot, key) in values.iter_mut().zip(["queries", "nxdomain", "servfail", "missing_question"]) {
        *slot = num(m.get(key), limit, true)?;
    }
    let [queries, rest @ ..] = values;
    if rest.iter().any(|v| *v > queries) {
        return Err(reject("network_context_counts"));
    }
    let first = time(m.get("first_at"))?;
    let last = time(m.get("last_at"))?;
    if first > last {
        return Err(reject("network_context_time_range"));
    }
    Ok(queries)
}

fn same(v: Option<&Value>, expected: &Value) -> bool {
    v.is_some_and(|v| canonical::to_vec(v) == canonical::to_vec(expected))
}

/// Python `network_context.validate_summary`. `source_label` is the fixed `source` value the
/// producer writes (site configuration: it names the DNS server product).
pub fn validate_summary(value: &Value, site_id: &str, source_label: &str) -> Result<(), Rejected> {
    let m = value.as_object().filter(|m| exact(m, &SUMMARY_KEYS)).ok_or(reject("dns_summary_schema"))?;
    let constants: [(&str, Value); 11] = [
        ("schema_version", Value::from(1)),
        ("source", source_label.into()),
        ("source_transport", "pinned_ssh".into()),
        ("timestamp_basis", "producer_utc_claim".into()),
        ("endpoint_authenticated", Value::Bool(false)),
        ("response_enabled", Value::Bool(false)),
        ("domains_collected", Value::Bool(false)),
        ("answers_collected", Value::Bool(false)),
        ("window_seconds", Value::from(900)),
        ("window_limit", Value::from(10000)),
        ("identity_meaning", MEANING.into()),
    ];
    // Integers must be integers: canonical bytes of 900.0 differ from 900.
    if !constants.iter().all(|(k, v)| same(m.get(*k), v)) {
        return Err(reject("dns_summary_constants"));
    }
    let generated = time(m.get("generated_at"))?;
    for key in ["last_success", "inventory_last_success"] {
        match m.get(key) {
            Some(Value::Null) => {}
            v => {
                if time(v)? > generated + 5.0 {
                    return Err(reject("dns_summary_future"));
                }
            }
        }
    }
    for key in ["status", "inventory_status"] {
        if !matches!(m.get(key).and_then(Value::as_str), Some("current" | "unavailable")) {
            return Err(reject("dns_summary_status"));
        }
    }
    for key in ["window_truncated", "devices_truncated"] {
        if m.get(key).and_then(Value::as_bool).is_none() {
            return Err(reject("dns_summary_flag"));
        }
    }
    num(m.get("retained_records"), 100_000.0, true)?;
    num(m.get("database_bytes"), 64.0 * 1024.0 * 1024.0, true)?;
    let window_records = num(m.get("window_records"), 10_000.0, true)?;
    let counters = m.get("counters").and_then(Value::as_object).ok_or(reject("dns_counter_schema"))?;
    if counters.keys().any(|k| !COUNTERS.contains(&k.as_str())) {
        return Err(reject("dns_counter_schema"));
    }
    for v in counters.values() {
        num(Some(v), MAX_SAFE, true)?;
    }
    let devices =
        m.get("devices").and_then(Value::as_array).filter(|d| d.len() <= MAX_DEVICES).ok_or(reject("dns_device_limit"))?;
    let mut total = 0.0;
    for d in devices {
        let d = d.as_object().filter(|d| exact(d, &DEVICE_KEYS)).ok_or(reject("dns_device_schema"))?;
        address(d.get("ip"))?;
        total += counts(d, 10_000.0)?;
        if d.get("endpoint_authenticated") != Some(&Value::Bool(false))
            || d.get("containment_eligible") != Some(&Value::Bool(false))
        {
            return Err(reject("dns_identity_authority"));
        }
        match d.get("identity_assurance").and_then(Value::as_str) {
            Some("controller_time_bracketed_claim") => {
                hex_id(d.get("asset_id"), "asset-")?;
                let claim = mac(d.get("mac_claim"))?;
                if d.get("asset_id").and_then(Value::as_str) != Some(asset_for(site_id, claim).as_str()) {
                    return Err(reject("dns_asset_binding"));
                }
            }
            Some("unresolved") => {
                if d.get("asset_id") != Some(&Value::Null) || d.get("mac_claim") != Some(&Value::Null) {
                    return Err(reject("dns_unresolved_identity"));
                }
            }
            _ => return Err(reject("dns_identity_assurance")),
        }
        let first = time(d.get("first_at"))?;
        let last = time(d.get("last_at"))?;
        if !(generated - 900.0 <= first && first <= last && last <= generated + 5.0) {
            return Err(reject("dns_window_range"));
        }
    }
    if total > window_records {
        return Err(reject("dns_window_count"));
    }
    Ok(())
}

/// Python `network_context.validate_case`.
pub fn validate_case(value: &Value, site_id: &str) -> Result<(), Rejected> {
    let m = value.as_object().filter(|m| exact(m, &CASE_KEYS)).ok_or(reject("dns_case_schema"))?;
    hex_id(m.get("event_id"), "evt-")?;
    hex_id(m.get("source_digest"), "")?;
    hex_id(m.get("asset_id"), "asset-")?;
    address(m.get("ip"))?;
    let claim = mac(m.get("mac_claim"))?;
    counts(m, 100.0)?;
    if m.get("asset_id").and_then(Value::as_str) != Some(asset_for(site_id, claim).as_str()) {
        return Err(reject("dns_asset_binding"));
    }
    if int_in(m.get("sample_limit"), 100, 100).is_none() || m.get("sample_truncated").and_then(Value::as_bool).is_none()
    {
        return Err(reject("dns_case_limit"));
    }
    let ids = m
        .get("snapshot_ids")
        .and_then(Value::as_array)
        .filter(|s| (2..=16).contains(&s.len()))
        .ok_or(reject("dns_case_snapshots"))?;
    for id in ids {
        hex_id(Some(id), "inv-")?;
    }
    Ok(())
}

/// A valid publication: the snapshot bytes and how many cases it carried.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Publication {
    pub snapshot: Vec<u8>,
    pub cases: usize,
}

/// The checks of `network_context.publish` without the queue and file. `now` is the receive time.
pub fn publish(payload: &Value, site_id: &str, source_label: &str, now: f64) -> Result<Publication, Rejected> {
    let m = payload.as_object().filter(|m| exact(m, &["summary", "cases"])).ok_or(reject("dns_publication_schema"))?;
    let summary = m.get("summary").unwrap_or(&Value::Null);
    validate_summary(summary, site_id, source_label)?;
    let generated = summary.get("generated_at").and_then(spud_ingest::py::num_f64).ok_or(reject("network_context_number"))?;
    if !(-5.0..=150.0).contains(&(now - generated)) {
        return Err(reject("dns_publication_stale"));
    }
    let cases =
        m.get("cases").and_then(Value::as_array).filter(|c| c.len() <= MAX_CASES).ok_or(reject("dns_context_limit"))?;
    for case in cases {
        validate_case(case, site_id)?;
    }
    Ok(Publication { snapshot: canonical::to_vec(summary), cases: cases.len() })
}

/// Every refusal code this module can return.
pub const CODES: &[&str] = &[
    "network_context_number",
    "network_context_address",
    "network_context_mac",
    "network_context_id",
    "network_context_counts",
    "network_context_time_range",
    "dns_summary_schema",
    "dns_summary_constants",
    "dns_summary_future",
    "dns_summary_status",
    "dns_summary_flag",
    "dns_counter_schema",
    "dns_device_limit",
    "dns_device_schema",
    "dns_identity_authority",
    "dns_asset_binding",
    "dns_unresolved_identity",
    "dns_identity_assurance",
    "dns_window_range",
    "dns_window_count",
    "dns_case_schema",
    "dns_case_limit",
    "dns_case_snapshots",
    "dns_publication_schema",
    "dns_publication_stale",
    "dns_context_limit",
];
