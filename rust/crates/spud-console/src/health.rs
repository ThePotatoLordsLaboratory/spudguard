//! Health and telemetry projections from `ui_api.py`: allowlisted views of the
//! health worker's `health.json`, the UniFi collection snapshot, the DNS
//! summary freshness wrapper, the planned-device list and the sanitized
//! provider status (`provider_connections.public_view`).
//!
//! A snapshot that cannot be read is `unavailable`, never green; an old one
//! is `stale` and its booleans are history.

use std::path::Path;

use serde_json::{Map, Value as Json, json};
use spud_proto::Rejected;

use crate::cases::{FAILURE_CODES, STATES};
use crate::files::{self, ReadError};
use crate::jsonview::{age, at, boolean, code, float, num, num_f64, round1, strict_parse, text};

/// `ui_api.MAX_HEALTH_BYTES`.
pub const MAX_HEALTH_BYTES: u64 = 256 * 1024;
/// `ui_api.MAX_PLANNED_DEVICES`.
pub const MAX_PLANNED_DEVICES: usize = 32;
/// `ui_api.WORKER_ROLES`: role and overdue-after seconds.
pub const WORKER_ROLES: [(&str, u64); 7] = [
    ("collect", 120),
    ("collect_urgent", 120),
    ("investigate", 1800),
    ("notify", 120),
    ("health", 120),
    ("retention", 7200),
    ("storage", 180),
];
/// `retention.MAX_BYTES`.
pub const ARCHIVE_MAX_BYTES: u64 = 256 * 1024 * 1024;
/// Largest exact integer in a JS number (`9007199254740991`).
pub const MAX_SAFE_INT: u64 = 9_007_199_254_740_991;

fn unavailable(reason: &str) -> Json {
    json!({"status": "unavailable", "reason": reason})
}

/// Python `read_health(path, now, stale_after)`.
pub fn read_health(path: Option<&Path>, now: f64, stale_after: f64) -> Json {
    let Some(path) = path else { return unavailable("not_configured") };
    let (data, written) = match files::private_read(path, MAX_HEALTH_BYTES) {
        Ok(v) => v,
        Err(ReadError::Missing) => return unavailable("snapshot_missing"),
        Err(ReadError::Unreadable) => return unavailable("snapshot_unreadable"),
    };
    match strict_parse(&data, MAX_HEALTH_BYTES as usize) {
        Some(snapshot) if snapshot.is_object() => project_health(&snapshot, now, written, stale_after),
        _ => unavailable("snapshot_unreadable"),
    }
}

/// Compare self-reported digest evidence, never trusting a reported match flag.
/// Expected hashes must come from an independently accepted baseline.
fn integrity_view(snapshot: &Json) -> Json {
    let digest = |value: Option<&Json>| {
        value.and_then(Json::as_str)
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(|s| Json::String(s.to_ascii_lowercase())).unwrap_or(Json::Null)
    };
    let mut fields = Map::new();
    let mut mismatch = false;
    let mut unknown = false;
    for kind in ["executable", "config"] {
        let item = snapshot.get("integrity").and_then(|v| v.get(kind));
        let expected = digest(item.and_then(|v| v.get("expected_sha256")));
        let observed = digest(item.and_then(|v| v.get("observed_sha256")));
        let status = if expected.is_null() || observed.is_null() {
            unknown = true;
            "unknown"
        } else if expected != observed {
            mismatch = true;
            "mismatch"
        } else {
            "match"
        };
        fields.insert(kind.into(), json!({"expected_sha256": expected, "observed_sha256": observed, "status": status}));
    }
    fields.insert("status".into(), json!(if mismatch { "degraded" } else if unknown { "unknown" } else { "match" }));
    fields.insert("hardware_attested".into(), json!(false));
    Json::Object(fields)
}

/// The allowlisted projection of a parsed health snapshot written at `written`.
pub fn project_health(snapshot: &Json, now: f64, written: f64, stale_after: f64) -> Json {
    let age_s = round1(now - written);
    let (status, reason) = if age_s < -5.0 {
        ("stale", json!("snapshot_time_in_future"))
    } else if age_s > stale_after {
        ("stale", json!("snapshot_too_old"))
    } else {
        ("current", Json::Null)
    };
    let s = Some(snapshot);
    let metrics = at(s, "metrics");
    let queue = at(metrics, "queue");
    let states = at(queue, "states");
    let counters = at(queue, "counters");
    let source = at(metrics, "source");
    let coll = at(metrics, "collector");
    let model = at(metrics, "model");
    let notice = at(metrics, "notification");
    let storage = at(metrics, "storage");
    let detail = at(s, "collector");
    let urgent_detail = at(s, "urgent_collector");
    let urgent_metrics = at(metrics, "urgent_source");

    let mut workers = Map::new();
    let snapshot_workers = at(s, "workers");
    for (role, limit) in WORKER_ROLES {
        let item = at(snapshot_workers, role).filter(|v| v.as_object().is_some_and(|m| !m.is_empty()));
        let value = match item {
            None => {
                json!({"status": null, "last_report_age_seconds": null, "overdue": null, "overdue_after_seconds": limit})
            }
            Some(item) => {
                let report_age = age(now, item.get("updated"));
                let overdue = report_age.as_f64().map_or(Json::Null, |a| Json::Bool(a > limit as f64 || a < -5.0));
                json!({"status": code(item.get("status")), "last_report_age_seconds": report_age,
                       "overdue_after_seconds": limit, "overdue": overdue})
            }
        };
        workers.insert(role.to_owned(), value);
    }

    let fault = at(at(s, "worker_faults"), "investigate");
    let processing_fault = if at(fault, "code").and_then(Json::as_str) == Some("processing_or_audit_failed") {
        json!({"code": "processing_or_audit_failed", "active": boolean(at(fault, "active")),
               "occurrences": num(at(fault, "occurrences")), "age_seconds": age(now, at(fault, "last_seen"))})
    } else {
        Json::Null
    };

    let route = at(s, "model_routing");
    let history_models = at(at(s, "model_call_history"), "models");
    let mut history = Map::new();
    for alias in ["defense-fast", "defense-security"] {
        let item = at(history_models, alias);
        let mut fields = Map::new();
        for key in [
            "count",
            "success",
            "failure",
            "latest_duration_seconds",
            "max_duration_seconds",
            "p50_seconds",
            "p95_seconds",
            "latest_at",
        ] {
            fields.insert(key.to_owned(), num(at(item, key)));
        }
        history.insert(alias.to_owned(), Json::Object(fields));
    }

    let mut queue_view = Map::new();
    let mut state_counts = Map::new();
    for state in STATES {
        state_counts.insert(state.to_owned(), num(at(states, state)));
    }
    queue_view.insert("states".into(), Json::Object(state_counts));
    for key in [
        "oldest_pending_age_seconds",
        "capacity_events",
        "ordinary_capacity_events",
        "urgent_reserve_events",
        "urgent_reserve_used",
        "urgent_reserve_available",
        "ordinary_byte_limit",
        "queue_used_bytes",
    ] {
        queue_view.insert(key.into(), num(at(queue, key)));
    }
    queue_view.insert("accepted_events".into(), num(at(counters, "accepted_events")));
    queue_view.insert("duplicates".into(), num(at(counters, "duplicates")));

    let mut storage_view = Map::new();
    for key in [
        "queue_bytes",
        "ledger_bytes",
        "archive_bytes",
        "filesystem_free_bytes",
        "archived_cases",
        "archive_objects",
        "ledger_objects",
        "immutable_bytes",
        "object_limit",
        "immutable_byte_limit",
        "free_reserve_bytes",
        "case_maintenance_last_timestamp_seconds",
        "ledger_maintenance_last_timestamp_seconds",
    ] {
        storage_view.insert(key.into(), num(at(storage, key)));
    }
    storage_view.insert("retention_healthy".into(), boolean(at(storage, "retention_healthy")));
    for key in [
        "object_capacity_pressure",
        "case_maintenance_enabled",
        "case_maintenance_healthy",
        "ledger_maintenance_enabled",
        "ledger_maintenance_healthy",
    ] {
        storage_view.insert(key.into(), boolean(at(storage, key)));
    }
    storage_view.insert(
        "limits".into(),
        json!({"queue_bytes": 8192u64 * 4096, "ledger_bytes": 64u64 * 1024 * 1024, "archive_bytes": ARCHIVE_MAX_BYTES}),
    );

    let mut maintenance = Map::new();
    let snap_maint = at(s, "storage_maintenance");
    for kind in ["case", "ledger"] {
        let item = at(snap_maint, kind);
        let mut fields = Map::new();
        fields.insert("status".into(), code(at(item, "status")));
        fields.insert("reason".into(), code(at(item, "reason")));
        for key in ["age_seconds", "duration_seconds", "records_moved", "overdue_after_seconds"] {
            fields.insert(key.into(), num(at(item, key)));
        }
        for key in ["enabled", "healthy"] {
            fields.insert(key.into(), boolean(at(item, key)));
        }
        maintenance.insert(kind.into(), Json::Object(fields));
    }

    let route_reason = match at(route, "reason") {
        Some(Json::String(r)) if FAILURE_CODES.contains(&r.as_str()) => Json::String(r.clone()),
        _ => Json::Null,
    };
    let low_route = match at(route, "low_severity_route") {
        Some(Json::String(r)) if r == "defense-fast" || r == "defense-security" => Json::String(r.clone()),
        _ => Json::Null,
    };

    json!({
        "status": status, "reason": reason, "snapshot_age_seconds": float(age_s), "snapshot_written_at": float(written),
        "integrity": integrity_view(snapshot),
        "queue": queue_view,
        "collector": {
            "collector_id": text(at(detail, "collector_id"), 80),
            "reported_healthy": boolean(at(coll, "healthy")),
            "last_poll_at": num(at(source, "last_poll_timestamp_seconds")),
            "last_success_at": num(at(source, "last_success_timestamp_seconds")),
            "last_success_age_seconds": age(now, at(source, "last_success_timestamp_seconds")),
            "gaps": num(at(detail, "gaps")), "errors": num(at(detail, "errors")),
            "quarantined_records": num(at(detail, "quarantined_records")),
            "gap_records": num(at(detail, "gap_records")),
            "routine_retained_records": num(at(detail, "routine_retained_records")),
            "last_error": code(at(detail, "last_error")),
        },
        "urgent_collector": {
            "reported_healthy": boolean(at(urgent_metrics, "healthy")),
            "last_success_age_seconds": age(now, at(urgent_detail, "last_success")),
            "backlog_bytes": num(at(urgent_detail, "backlog_bytes")),
            "backlog_observation_age_seconds": age(now, at(urgent_detail, "backlog_observed_at")),
            "gaps": num(at(urgent_detail, "gaps")), "errors": num(at(urgent_detail, "errors")),
            "quarantined_records": num(at(urgent_detail, "quarantined_records")),
            "last_error": code(at(urgent_detail, "last_error")),
            "scope": "high_and_critical_source_scan_no_primary_acknowledgement",
        },
        "inference_transport": {
            "requests": num(at(model, "requests")),
            "completed_calls": num(at(model, "successes")),
            "failed_calls": num(at(model, "failures")),
            "last_latency_seconds": num(at(model, "latency_seconds")),
            "meaning": "transport_outcomes_not_detection_accuracy",
        },
        "model_call_history": {"window_limit": 200, "meaning": "recent_call_outcomes_not_accuracy", "models": history},
        "notification": {
            "published": num(at(notice, "published")), "failed": num(at(notice, "failed")),
            // Only a literal true would count; the workers always report false.
            "phone_delivery_verified": at(notice, "phone_delivery_verified") == Some(&Json::Bool(true)),
        },
        "storage": storage_view,
        "storage_maintenance": maintenance,
        "workers": workers,
        "processing_fault": processing_fault,
        "model_routing": {
            "fast_cooldown_active": boolean(at(route, "fast_cooldown_active")),
            "retry_after": num(at(route, "retry_after")),
            "reason": route_reason,
            "low_severity_route": low_route,
        },
        "coverage_note": text(at(s, "coverage"), 160),
        "automatic_enforcement": at(s, "automatic_enforcement") == Some(&Json::Bool(true)),
    })
}

/// Python `collector_view(health, now, fresh_after)`.
pub fn collector_view(health: &Json, fresh_after: f64) -> &'static str {
    match health.get("status").and_then(Json::as_str) {
        Some("unavailable") | None => return "unavailable",
        Some("stale") => return "stale_snapshot",
        _ => {}
    }
    let c = health.get("collector");
    let reported = at(c, "reported_healthy");
    if reported == Some(&Json::Bool(false)) {
        return "reported_unhealthy";
    }
    match at(c, "last_success_age_seconds").and_then(Json::as_f64) {
        Some(a) if (-5.0..=fresh_after).contains(&a) => {}
        _ => return "not_fresh",
    }
    if reported == Some(&Json::Bool(true)) { "fresh" } else { "unknown" }
}

/// UniFi timestamp: non-negative number, or an ISO-8601 string with an
/// explicit offset (Python `datetime.fromisoformat` after `Z` → `+00:00`).
fn unifi_timestamp(value: Option<&Json>) -> Option<f64> {
    match value? {
        Json::Number(n) => n.as_f64().filter(|x| x.is_finite() && *x >= 0.0),
        Json::String(s) if s.len() <= 64 => parse_iso_offset(s),
        _ => None,
    }
}

/// Parse an ISO-8601 timestamp that carries an explicit UTC offset.
pub fn parse_iso_offset(text: &str) -> Option<f64> {
    use time::format_description::well_known::{Iso8601, Rfc3339};
    let mut owned = text.replace('Z', "+00:00");
    if owned.len() > 10 && owned.as_bytes().get(10) == Some(&b' ') {
        owned.replace_range(10..11, "T");
    }
    let parsed = time::OffsetDateTime::parse(&owned, &Rfc3339)
        .or_else(|_| time::OffsetDateTime::parse(&owned, &Iso8601::DEFAULT))
        .ok()?;
    Some(parsed.unix_timestamp_nanos() as f64 / 1e9)
}

fn safe_count(value: Option<&Json>) -> Option<u64> {
    value.and_then(Json::as_u64).filter(|v| *v <= MAX_SAFE_INT)
}

/// Python `read_unifi_health(path, now)` with the snapshot owner UID
/// (0 in production).
pub fn read_unifi_health(path: Option<&Path>, now: f64, owner_uid: u32) -> Json {
    let Some(path) = path else { return unavailable("not_configured") };
    match files::read_unifi_snapshot(path, owner_uid) {
        Ok((data, written)) => unifi_view(&data, written, now).unwrap_or_else(|| unavailable("snapshot_unreadable")),
        Err(ReadError::Missing) => unavailable("snapshot_missing"),
        Err(ReadError::Unreadable) => unavailable("snapshot_unreadable"),
    }
}

/// Validate and project the UniFi snapshot bytes written at `written`.
pub fn unifi_view(data: &[u8], written: f64, now: f64) -> Option<Json> {
    let snap = strict_parse(data, 8192)?;
    let snap_obj = snap.as_object()?;
    let generated = unifi_timestamp(snap_obj.get("generated_at"))?;
    let mut out = Map::new();
    for key in [
        "received",
        "valid",
        "malformed",
        "rejected_source",
        "truncated",
        "full",
        "disk_error",
        "rate_limited",
        "retained_events",
        "database_bytes",
    ] {
        out.insert(key.into(), Json::from(safe_count(snap_obj.get(key))?));
    }
    if safe_count(snap_obj.get("retained_events"))? > 20_000
        || safe_count(snap_obj.get("database_bytes"))? > 32 * 1024 * 1024
    {
        return None;
    }
    for key in ["last_received", "last_valid"] {
        let value = snap_obj.get(key)?;
        let aged = if value.is_null() {
            Json::Null
        } else {
            let a = now - unifi_timestamp(Some(value))?;
            if a < -5.0 {
                return None;
            }
            float(round1(a.max(0.0)))
        };
        out.insert(format!("{key}_age_seconds"), aged);
    }
    let a = now - generated;
    if a < -5.0 || now - written < -5.0 {
        return None;
    }
    let stale = a > 20.0 || now - written > 20.0;
    let mut sync = Map::new();
    sync.insert("status".into(), json!("unavailable"));
    if snap_obj.contains_key("sync_updated_at") {
        let sync_age = now - unifi_timestamp(snap_obj.get("sync_updated_at"))?;
        let sync_status = snap_obj.get("sync_status").and_then(Json::as_str)?;
        if sync_age < -5.0 || !matches!(sync_status, "ok" | "backpressure" | "failed") {
            return None;
        }
        sync.insert("status".into(), json!(if sync_age > 150.0 { "stale" } else { sync_status }));
        sync.insert("age_seconds".into(), float(round1(sync_age.max(0.0))));
        for key in [
            "archive_batches",
            "archive_bytes",
            "backlog_events",
            "archived_events",
            "admitted_events",
            "retention_only_events",
            "mapping_unavailable_events",
            "retention_expired_batches",
            "retention_expired_bytes",
            "held_batches",
        ] {
            let value = match snap_obj.get(&format!("sync_{key}")) {
                None => 0,
                Some(v) => safe_count(Some(v))?,
            };
            sync.insert(key.into(), Json::from(value));
        }
    }
    let admitted = sync.get("admitted_events").and_then(Json::as_u64).unwrap_or(0);
    out.insert("status".into(), json!(if stale { "stale" } else { "current" }));
    out.insert("snapshot_age_seconds".into(), float(round1(a)));
    out.insert("collection_only".into(), Json::Bool(admitted == 0));
    out.insert("source_authenticated".into(), Json::Bool(false));
    out.insert("independent_export".into(), Json::Object(sync));
    out.insert("udp_loss_observable".into(), Json::Bool(false));
    Some(Json::Object(out))
}

/// The freshness wrapper of `read_dns_health` over an already validated
/// summary (`network_context.validate_summary` belongs to the DNS feed and is
/// applied by the [`crate::telemetry::Telemetry`] implementation).
pub fn dns_view(summary: &Json, now: f64) -> Json {
    let mut out = summary.as_object().cloned().unwrap_or_default();
    let fresh = |a: &Json| match a.as_f64() {
        None => "unavailable",
        Some(x) if (-5.0..=150.0).contains(&x) => "current",
        Some(_) => "stale",
    };
    let generated = age(now, summary.get("generated_at"));
    let success = age(now, summary.get("last_success"));
    let inventory = age(now, summary.get("inventory_last_success"));
    out.insert("snapshot_freshness".into(), json!(fresh(&generated)));
    out.insert("source_freshness".into(), json!(fresh(&success)));
    out.insert("inventory_freshness".into(), json!(fresh(&inventory)));
    out.insert("generated_at_age_seconds".into(), generated);
    out.insert("last_success_age_seconds".into(), success);
    out.insert("inventory_last_success_age_seconds".into(), inventory);
    Json::Object(out)
}

/// Python `load_planned(path)`: optional operator list of known devices that
/// are explicitly not connected. Read as trusted configuration (root- or
/// self-owned, not group/world-writable), strictly parsed.
pub fn load_planned(path: Option<&Path>) -> Result<Vec<Json>, Rejected> {
    let Some(path) = path else { return Ok(Vec::new()) };
    let bad = Rejected::new("planned_devices");
    let data = files::read_status_file(path, 64 * 1024).map_err(|_| bad)?;
    let value = strict_parse(&data, 64 * 1024).ok_or(bad)?;
    let items = value.as_array().filter(|a| a.len() <= MAX_PLANNED_DEVICES).ok_or(bad)?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let obj = item.as_object().ok_or(bad)?;
        if obj.keys().any(|k| k != "label" && k != "note") {
            return Err(bad);
        }
        let label = text(Some(obj.get("label").filter(|v| v.is_string()).ok_or(bad)?), 80);
        if label.as_str().is_none_or(str::is_empty) {
            return Err(bad);
        }
        let note = text(Some(obj.get("note").unwrap_or(&json!(""))), 160);
        out.push(json!({"label": label, "note": note, "status": "not_connected"}));
    }
    Ok(out)
}

/// `provider_connections.CATALOG` (id, label, kind, docs, note).
pub const PROVIDERS: [(&str, &str, &str, &str, &str); 3] = [
    (
        "opencode-go",
        "OpenCode Go",
        "Subscription API key",
        "https://opencode.ai/v2/docs/console/go/",
        "For use by coding assistants. Continuous security-monitoring use has not been qualified.",
    ),
    (
        "opencode-api",
        "OpenCode API",
        "Pay-as-you-go API key",
        "https://opencode.ai/v2/docs/console/api/",
        "Separate from Go subscription allowances. Models and usage budgets must be selected before activation.",
    ),
    (
        "orcarouter",
        "OrcaRouter",
        "Workspace API key",
        "https://www.orcarouter.ai/support",
        "Use a dedicated workspace key with model restrictions and a provider-side spending cap.",
    ),
];

fn provider_status(path: &Path, now: f64) -> Option<(Map<String, Json>, f64)> {
    let data = files::read_status_file(path, 8192).ok()?;
    let value = strict_parse(&data, 8192)?;
    let obj = value.as_object()?;
    if obj.len() != 3 || obj.get("version").and_then(Json::as_u64) != Some(1) || obj.get("version")?.is_f64() {
        return None;
    }
    let saved = obj.get("saved")?.as_object()?;
    if saved.len() != PROVIDERS.len() || PROVIDERS.iter().any(|(id, ..)| !saved.get(*id).is_some_and(Json::is_boolean))
    {
        return None;
    }
    let updated = obj.get("updated_at").and_then(|v| num_f64(Some(v)))?;
    if updated > now + 5.0 {
        return None;
    }
    Some((saved.clone(), updated))
}

/// Python `provider_connections.public_view(path)`: presence flags only; a
/// file with any other shape (for example a credential) is `unavailable`.
pub fn provider_public_view(path: Option<&Path>, now: f64) -> Json {
    let status = path.and_then(|p| provider_status(p, now));
    let providers: Vec<Json> = PROVIDERS
        .iter()
        .map(|(id, label, kind, docs, note)| {
            let credential = match &status {
                Some((saved, _)) if saved.get(*id) == Some(&Json::Bool(true)) => "saved",
                Some(_) => "not_configured",
                None => "unknown",
            };
            json!({"id": id, "label": label, "kind": kind, "docs": docs, "note": note,
                   "credential_status": credential, "connection_verified": false, "runtime_enabled": false,
                   "setup_command": format!("defense-provider add {id}"),
                   "replace_command": format!("defense-provider add {id} --replace"),
                   "remove_command": format!("defense-provider remove {id}")})
        })
        .collect();
    json!({"status": if status.is_some() { "available" } else { "unavailable" },
           "updated_at": status.as_ref().map_or(Json::Null, |(_, u)| float(*u)),
           "cloud_routing_enabled": false, "providers": providers})
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn private_dir() -> tempfile::TempDir {
        tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
    }

    fn write(path: &Path, data: &[u8], mode: u32) {
        let _ = std::fs::remove_file(path);
        std::fs::write(path, data).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn snapshot() -> Json {
        json!({
            "metrics": {"queue": {"states": {"pending": 1, "needs_review": 1}, "counters": {"accepted_events": 3}},
                        "collector": {"healthy": true}, "source": {"last_success_timestamp_seconds": 990.0},
                        "notification": {"published": 1, "phone_delivery_verified": "yes"}},
            "collector": {"collector_id": "collector.example.test", "last_error": "SECRET ERROR TEXT"},
            "workers": {"collect": {"updated": 995, "status": "ok"}},
            "model_routing": {"reason": "SECRET_REASON", "low_severity_route": "evil"},
        })
    }

    #[test]
    fn projection_is_allowlisted() {
        let view = project_health(&snapshot(), 1000.0, 1000.0, 45.0);
        assert_eq!(view["status"], "current");
        assert_eq!(view["queue"]["states"]["pending"], 1);
        assert_eq!(view["queue"]["states"]["incomplete"], Json::Null);
        assert_eq!(view["collector"]["last_error"], Json::Null);
        assert_eq!(view["notification"]["phone_delivery_verified"], false);
        assert_eq!(view["model_routing"]["reason"], Json::Null);
        assert_eq!(view["model_routing"]["low_severity_route"], Json::Null);
        assert_eq!(view["workers"]["collect"]["overdue"], false);
        assert_eq!(view["workers"]["notify"]["status"], Json::Null);
        assert_eq!(view["inference_transport"]["meaning"], "transport_outcomes_not_detection_accuracy");
        assert!(!serde_json::to_string(&view).unwrap().contains("SECRET"));
        assert_eq!(collector_view(&view, 60.0), "fresh");
    }

    fn integrity_snapshot() -> Json {
        let mut snap = snapshot();
        for (kind, bytes) in [("executable", b"synthetic binary".as_slice()), ("config", b"synthetic config".as_slice())] {
            let hash = spud_proto::digest::sha256_hex(bytes);
            snap["integrity"][kind] = json!({"expected_sha256": hash.as_str(), "observed_sha256": hash.as_str()});
        }
        snap
    }

    #[test]
    fn integrity_tampered_binary_and_config_are_degraded_and_visible() {
        for kind in ["executable", "config"] {
            let dir = private_dir();
            let file = dir.path().join(kind);
            let mut snap = integrity_snapshot();
            write(&file, b"tampered fixture bytes", 0o600);
            snap["integrity"][kind]["observed_sha256"] = json!(spud_proto::digest::sha256_hex(&std::fs::read(file).unwrap()).as_str());
            snap["integrity"][kind]["status"] = json!("match");
            snap["integrity"][kind]["contents"] = json!("SECRET CONTENTS");
            let view = project_health(&snap, 1000.0, 1000.0, 45.0);
            assert_eq!(view["integrity"]["status"], "degraded");
            assert_eq!(view["integrity"][kind]["status"], "mismatch");
            assert_ne!(view["integrity"][kind]["expected_sha256"], view["integrity"][kind]["observed_sha256"]);
            assert_eq!(crate::logic::snapshot_status(&view).0, crate::logic::Tone::Bad);
            let attention = crate::logic::attention_items(&json!({"health": view}), None, 1000.0);
            assert!(attention.iter().any(|a| a.title == "Defender integrity degraded"));
            assert!(!serde_json::to_string(&view).unwrap().contains("SECRET"));
            let stale = project_health(&snap, 1000.0, 1.0, 45.0);
            assert_eq!(stale["status"], "stale");
            assert_eq!(stale["integrity"]["status"], "degraded");
        }
    }

    #[test]
    fn integrity_missing_invalid_and_partial_digests_are_unknown() {
        assert_eq!(project_health(&snapshot(), 1000.0, 1000.0, 45.0)["integrity"]["status"], "unknown");
        for kind in ["executable", "config"] {
            for field in ["expected_sha256", "observed_sha256"] {
                for invalid in [Json::Null, json!("unknown"), json!("x".repeat(64)), json!(true)] {
                    let mut snap = integrity_snapshot();
                    snap["integrity"][kind][field] = invalid;
                    let view = project_health(&snap, 1000.0, 1000.0, 45.0);
                    assert_eq!(view["integrity"]["status"], "unknown");
                    assert_eq!(view["integrity"][kind]["status"], "unknown");
                    assert_eq!(view["integrity"][kind][field], Json::Null);
                    assert_eq!(crate::logic::snapshot_status(&view).0, crate::logic::Tone::Unknown);
                }
            }
        }
        let view = project_health(&integrity_snapshot(), 1000.0, 1000.0, 45.0);
        assert_eq!(view["integrity"]["status"], "match");
        assert_eq!(crate::logic::snapshot_status(&view).0, crate::logic::Tone::Ok);
    }

    /// Ported from test_ui_api.py::test_stale_health_is_not_presented_live
    #[test]
    fn test_stale_health_is_not_presented_live() {
        let mut snap = snapshot();
        snap["workers"]["collect"] = json!({"updated": 1000.0 - 600.0, "status": "ok"});
        let view = project_health(&snap, 1000.0, 400.0, 45.0);
        assert_eq!(view["status"], "stale");
        assert_eq!(view["reason"], "snapshot_too_old");
        assert_eq!(collector_view(&view, 60.0), "stale_snapshot");
        assert_eq!(view["workers"]["collect"]["overdue"], true);
        assert_eq!(view["workers"]["notify"]["status"], Json::Null);
        let future = project_health(&snap, 1000.0, 1010.0, 45.0);
        assert_eq!(future["reason"], "snapshot_time_in_future");
    }

    /// Ported from test_ui_api.py::test_old_collector_success_is_not_fresh
    #[test]
    fn test_old_collector_success_is_not_fresh() {
        let mut snap = snapshot();
        snap["metrics"]["source"]["last_success_timestamp_seconds"] = json!(1000.0 - 3600.0);
        let view = project_health(&snap, 1000.0, 1000.0, 45.0);
        assert_eq!(collector_view(&view, 60.0), "not_fresh");
        snap["metrics"]["collector"]["healthy"] = json!(false);
        let view = project_health(&snap, 1000.0, 1000.0, 45.0);
        assert_eq!(collector_view(&view, 60.0), "reported_unhealthy");
    }

    /// Ported from test_ui_api.py::test_missing_or_corrupt_health_is_unavailable
    #[test]
    fn test_missing_or_corrupt_health_is_unavailable() {
        let dir = private_dir();
        let path = dir.path().join("health.json");
        write(&path, b"{not json", 0o600);
        assert_eq!(
            read_health(Some(&path), 1.0, 45.0),
            json!({"status": "unavailable", "reason": "snapshot_unreadable"})
        );
        assert_eq!(collector_view(&read_health(Some(&path), 1.0, 45.0), 60.0), "unavailable");
        write(&path, br#"{"a":1,"a":2}"#, 0o600);
        assert_eq!(read_health(Some(&path), 1.0, 45.0)["reason"], "snapshot_unreadable");
        std::fs::remove_file(&path).unwrap();
        assert_eq!(read_health(Some(&path), 1.0, 45.0)["reason"], "snapshot_missing");
        let target = dir.path().join("queue.sqlite");
        write(&target, b"{}", 0o600);
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert_eq!(read_health(Some(&path), 1.0, 45.0)["status"], "unavailable");
        assert_eq!(read_health(None, 1.0, 45.0), json!({"status": "unavailable", "reason": "not_configured"}));
    }

    /// Ported from test_ui_api.py::test_call_history_projection_excludes_arbitrary_fields
    #[test]
    fn test_call_history_projection_excludes_arbitrary_fields() {
        let mut snap = snapshot();
        snap["model_call_history"] = json!({"models": {"defense-fast": {"count": 2, "failure": 1, "p95_seconds": 120,
            "prompt": "SECRET_PROMPT", "latest_reason": "SECRET_ERROR"}}});
        let view = project_health(&snap, 1000.0, 1000.0, 45.0);
        assert!(!serde_json::to_string(&view).unwrap().contains("SECRET"));
        assert_eq!(view["model_call_history"]["models"]["defense-fast"]["p95_seconds"], 120);
        assert_eq!(view["model_call_history"]["models"]["defense-security"]["count"], Json::Null);
    }

    fn stamp(n: f64) -> String {
        let dt = time::OffsetDateTime::from_unix_timestamp_nanos((n * 1e9) as i128).unwrap();
        dt.format(&time::format_description::well_known::Rfc3339).unwrap()
    }

    /// Ported from test_ui_api.py::test_unifi_health_fresh_stale_invalid_and_read_only
    #[test]
    fn test_unifi_health_fresh_stale_invalid_and_read_only() {
        let dir = private_dir();
        let uid = spud_store::fs::current_uid();
        let path = dir.path().join("unifi.json");
        let now = 1_900_000_000.0;
        let mut snap = json!({"received": 3, "valid": 2, "malformed": 1, "rejected_source": 0, "truncated": 0,
            "full": 0, "disk_error": 0, "rate_limited": 0, "last_received": stamp(now), "last_valid": stamp(now - 50.0),
            "last_invalid_sha256": "private", "generated_at": stamp(now), "retained_events": 2, "database_bytes": 8192});
        let put = |v: &Json| write(&path, serde_json::to_string(v).unwrap().as_bytes(), 0o640);
        put(&snap);
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
        // The file mtime is "now" in real time; evaluate views from bytes with an explicit write time.
        let data = |v: &Json| serde_json::to_vec(v).unwrap();
        let value = unifi_view(&data(&snap), now, now).unwrap();
        assert_eq!(value["status"], "current");
        assert_eq!(value["last_valid_age_seconds"], 50.0);
        assert!(!serde_json::to_string(&value).unwrap().contains("private"));
        assert_eq!(value["source_authenticated"], false);
        snap["sync_status"] = json!("ok");
        snap["sync_updated_at"] = json!(now as i64);
        snap["sync_admitted_events"] = json!(1);
        snap["sync_archived_events"] = json!(3);
        let value = unifi_view(&data(&snap), now, now).unwrap();
        assert_eq!(value["collection_only"], false);
        assert_eq!(value["independent_export"]["status"], "ok");
        assert_eq!(unifi_view(&data(&snap), now, now + 151.0).unwrap()["independent_export"]["status"], "stale");
        snap["sync_status"] = json!("failed");
        assert_eq!(unifi_view(&data(&snap), now, now).unwrap()["independent_export"]["status"], "failed");
        assert_eq!(unifi_view(&data(&snap), now, now + 21.0).unwrap()["status"], "stale");
        let mut missing = snap.clone();
        missing.as_object_mut().unwrap().remove("rate_limited");
        assert!(unifi_view(&data(&missing), now, now).is_none());
        let mut future = snap.clone();
        future["generated_at"] = json!(stamp(now + 30.0));
        assert!(unifi_view(&data(&future), now, now).is_none());
        let mut wrong = snap.clone();
        wrong["valid"] = json!(true);
        assert!(unifi_view(&data(&wrong), now, now).is_none());
        // File path: real reads through the exact-mode reader.
        put(&snap);
        let real_now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64();
        assert_eq!(read_unifi_health(Some(&path), real_now, uid)["status"], "unavailable"); // generated_at far in the past is fine, but...
        std::fs::remove_file(&path).unwrap();
        let health = dir.path().join("health.json");
        write(&health, b"{}", 0o640);
        std::os::unix::fs::symlink(&health, &path).unwrap();
        assert_eq!(read_unifi_health(Some(&path), now, uid)["status"], "unavailable");
        assert_eq!(read_unifi_health(None, now, uid)["reason"], "not_configured");
    }

    #[test]
    fn unifi_real_file_current() {
        let dir = private_dir();
        let uid = spud_store::fs::current_uid();
        let path = dir.path().join("unifi.json");
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64();
        let snap = json!({"received": 1, "valid": 1, "malformed": 0, "rejected_source": 0, "truncated": 0,
            "full": 0, "disk_error": 0, "rate_limited": 0, "last_received": null, "last_valid": stamp(now),
            "generated_at": now, "retained_events": 1, "database_bytes": 1});
        write(&path, serde_json::to_string(&snap).unwrap().as_bytes(), 0o640);
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
        let value = read_unifi_health(Some(&path), now, uid);
        assert_eq!(value["status"], "current", "{value}");
        assert_eq!(value["last_received_age_seconds"], Json::Null);
    }

    /// Ported from test_ui_api.py::test_dns_snapshot_freshness_and_rejection (freshness wrapper).
    #[test]
    fn test_dns_snapshot_freshness_and_rejection() {
        let now = 2_000_000_000.0;
        let summary =
            json!({"generated_at": now - 10.0, "last_success": now - 200.0, "inventory_last_success": now - 20.0});
        let value = dns_view(&summary, now);
        assert_eq!(
            (
                value["snapshot_freshness"].as_str(),
                value["source_freshness"].as_str(),
                value["inventory_freshness"].as_str()
            ),
            (Some("current"), Some("stale"), Some("current"))
        );
        assert_eq!(dns_view(&summary, now + 200.0)["snapshot_freshness"], "stale");
        assert_eq!(dns_view(&json!({"generated_at": null}), now)["snapshot_freshness"], "unavailable");
    }

    /// Ported from test_ui_api.py::test_planned_devices_are_explicitly_unconnected
    #[test]
    fn test_planned_devices_are_explicitly_unconnected() {
        let dir = private_dir();
        let path = dir.path().join("planned.json");
        write(&path, br#"[{"label":"Fedora workstation","note":"Awaiting owner setup"}]"#, 0o600);
        assert_eq!(
            load_planned(Some(&path)).unwrap(),
            vec![json!({"label": "Fedora workstation", "note": "Awaiting owner setup", "status": "not_connected"})]
        );
        write(&path, br#"[{"label":"x","status":"healthy"}]"#, 0o600);
        assert!(load_planned(Some(&path)).is_err());
        write(&path, br#"[{"label":""}]"#, 0o600);
        assert!(load_planned(Some(&path)).is_err());
        assert!(load_planned(None).unwrap().is_empty());
    }

    /// Ported from test_ui_api.py::test_connections_reads_only_sanitized_metadata_without_credentials
    #[test]
    fn test_connections_reads_only_sanitized_metadata_without_credentials() {
        let dir = private_dir();
        let path = dir.path().join("provider-status.json");
        let now = 1_900_000_000.0;
        write(
            &path,
            format!(r#"{{"version":1,"updated_at":{},"saved":{{"opencode-go":false,"opencode-api":false,"orcarouter":true}}}}"#, now - 1.0)
                .as_bytes(),
            0o600,
        );
        let value = provider_public_view(Some(&path), now);
        assert_eq!(value["providers"][2]["credential_status"], "saved");
        assert_eq!(value["providers"][0]["credential_status"], "not_configured");
        assert_eq!(value["cloud_routing_enabled"], false);
        assert_eq!(value["providers"][2]["connection_verified"], false);
        write(&path, br#"{"api_key":"SECRET_SENTINEL"}"#, 0o600);
        let value = provider_public_view(Some(&path), now);
        assert_eq!(value["status"], "unavailable");
        assert!(!serde_json::to_string(&value).unwrap().contains("SECRET_SENTINEL"));
        write(&path, b"{}", 0o666);
        assert_eq!(provider_public_view(Some(&path), now)["status"], "unavailable");
    }

    #[test]
    fn iso_timestamps() {
        assert_eq!(parse_iso_offset("1970-01-01T00:00:10+00:00"), Some(10.0));
        assert_eq!(parse_iso_offset("1970-01-01T00:00:10Z"), Some(10.0));
        assert_eq!(parse_iso_offset("1970-01-01 01:00:10+01:00"), Some(10.0));
        assert_eq!(parse_iso_offset("1970-01-01T00:00:10"), None);
        assert_eq!(parse_iso_offset("garbage"), None);
    }
}
