//! Strict metrics projection: port of `observability.render_metrics`
//! (sha256 `c9394c17d5f1d075557c8f1920f8bdbbbfaf7a8a1f27427cd469d0bf07ab5587`).
//!
//! Snapshot sections are optional: `queue` accepts `WorkQueue.health` plus
//! `oldest_pending_age_seconds`; `source` accepts `last_poll_timestamp_seconds`
//! and `last_success_timestamp_seconds`; `collector` accepts `expected` and
//! `healthy` booleans; `model` accepts `requests`, `successes`, `failures` and
//! `latency_seconds`; `notification` accepts `published`, `failed` and the
//! `phone_delivery_verified` boolean; `urgent_source` and `storage` accept
//! their documented fields. **Any other key is refused** (the Nov 2 regression:
//! a batch counter leaked into the `notification` section and broke health
//! rendering; batch counters now stay in SQLite only, see
//! [`crate::outbox::health`]). Missing or null measurements are omitted.
//! Numbers must be finite and non-negative; booleans must be booleans.
//!
//! Output order follows Python. `urgent_source` fields, which Python emits in
//! input-dict order, are emitted in the order the health worker builds them
//! (`last_success_timestamp_seconds`, `backlog_bytes`, `healthy`), because
//! [`Value`] objects are key-sorted.

use spud_proto::{Map, Value};

/// A refused snapshot (Python `ValueError`). Codes are static and log-safe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MetricsError {
    /// Not an object, or an undocumented field (`invalid fields`).
    #[error("invalid_metric_fields")]
    InvalidFields,
    /// A boolean field holds something else (`expected boolean`).
    #[error("metric_expected_boolean")]
    ExpectedBoolean,
    /// A numeric field holds a non-number or a boolean (`expected number`).
    #[error("metric_expected_number")]
    ExpectedNumber,
    /// Negative, non-finite or overflowing number (`invalid number`).
    #[error("invalid_metric_number")]
    InvalidNumber,
}

impl MetricsError {
    /// Stable code.
    pub fn code(&self) -> &'static str {
        match self {
            MetricsError::InvalidFields => "invalid_metric_fields",
            MetricsError::ExpectedBoolean => "metric_expected_boolean",
            MetricsError::ExpectedNumber => "metric_expected_number",
            MetricsError::InvalidNumber => "invalid_metric_number",
        }
    }
}

/// Top-level sections.
pub const SECTIONS: [&str; 7] = ["queue", "source", "urgent_source", "collector", "model", "notification", "storage"];

/// `storage` fields, in emission order.
pub const STORAGE_FIELDS: [&str; 19] = [
    "queue_bytes",
    "ledger_bytes",
    "archive_bytes",
    "filesystem_free_bytes",
    "archived_cases",
    "retention_healthy",
    "archive_objects",
    "ledger_objects",
    "immutable_bytes",
    "object_limit",
    "immutable_byte_limit",
    "free_reserve_bytes",
    "object_capacity_pressure",
    "case_maintenance_enabled",
    "case_maintenance_healthy",
    "case_maintenance_last_timestamp_seconds",
    "ledger_maintenance_enabled",
    "ledger_maintenance_healthy",
    "ledger_maintenance_last_timestamp_seconds",
];

const STORAGE_BOOLEANS: [&str; 6] = [
    "retention_healthy",
    "object_capacity_pressure",
    "case_maintenance_enabled",
    "case_maintenance_healthy",
    "ledger_maintenance_enabled",
    "ledger_maintenance_healthy",
];

/// `queue` fields accepted (most are ignored, never inferred as health).
pub const QUEUE_FIELDS: [&str; 14] = [
    "states",
    "counters",
    "capacity_events",
    "continuous_collector",
    "inference_health",
    "notifications_delivered",
    "execution",
    "oldest_pending_age_seconds",
    "ordinary_capacity_events",
    "urgent_reserve_events",
    "urgent_reserve_used",
    "urgent_reserve_available",
    "ordinary_byte_limit",
    "queue_used_bytes",
];

const QUEUE_STATES: [&str; 4] = ["pending", "processing", "needs_review", "incomplete"];

const QUEUE_CAPACITY: [&str; 7] = [
    "capacity_events",
    "ordinary_capacity_events",
    "urgent_reserve_events",
    "urgent_reserve_used",
    "urgent_reserve_available",
    "ordinary_byte_limit",
    "queue_used_bytes",
];

const URGENT_FIELDS: [&str; 3] = ["last_success_timestamp_seconds", "backlog_bytes", "healthy"];

const SIMPLE_SECTIONS: [(&str, &[&str]); 4] = [
    ("source", &["last_poll_timestamp_seconds", "last_success_timestamp_seconds"]),
    ("collector", &["expected", "healthy"]),
    ("model", &["requests", "successes", "failures", "latency_seconds"]),
    ("notification", &["published", "failed", "phone_delivery_verified"]),
];

fn obj<'a>(v: &'a Value, keys: &[&str], extra: bool) -> Result<&'a Map, MetricsError> {
    let map = v.as_object().ok_or(MetricsError::InvalidFields)?;
    if !extra && map.keys().any(|k| !keys.contains(&k.as_str())) {
        return Err(MetricsError::InvalidFields);
    }
    Ok(map)
}

struct Lines(String);

impl Lines {
    fn emit(&mut self, name: &str, value: Option<&Value>, label: &str, boolean: bool) -> Result<(), MetricsError> {
        let rendered = match value {
            None | Some(Value::Null) => return Ok(()),
            Some(v) if boolean => match v {
                Value::Bool(b) => if *b { "1" } else { "0" }.to_owned(),
                _ => return Err(MetricsError::ExpectedBoolean),
            },
            Some(Value::Number(n)) => {
                // Python: value >= 0 and math.isfinite(value) (OverflowError counts as invalid).
                let f = n.to_f64_lossy().ok_or(MetricsError::InvalidNumber)?;
                if !(f.is_finite() && f >= 0.0) {
                    return Err(MetricsError::InvalidNumber);
                }
                if n.is_f64() { spud_proto::canonical::python_float_repr(f) } else { n.to_string() }
            }
            Some(_) => return Err(MetricsError::ExpectedNumber),
        };
        self.0.push_str(name);
        self.0.push_str(label);
        self.0.push(' ');
        self.0.push_str(&rendered);
        self.0.push('\n');
        Ok(())
    }
}

/// Python `render_metrics(snapshot)`: Prometheus text lines, or `""` for an
/// empty snapshot.
pub fn render_metrics(snapshot: &Value) -> Result<String, MetricsError> {
    let root = obj(snapshot, &SECTIONS, false)?;
    let mut out = Lines(String::new());
    if let Some(storage) = root.get("storage") {
        let storage = obj(storage, &STORAGE_FIELDS, false)?;
        for field in STORAGE_FIELDS {
            if let Some(v) = storage.get(field) {
                out.emit(&format!("defense_storage_{field}"), Some(v), "", STORAGE_BOOLEANS.contains(&field))?;
            }
        }
    }
    if let Some(queue) = root.get("queue") {
        let q = obj(queue, &QUEUE_FIELDS, false)?;
        let empty = Value::Object(Map::new());
        let states = obj(q.get("states").unwrap_or(&empty), &QUEUE_STATES, false)?;
        for state in QUEUE_STATES {
            if let Some(v) = states.get(state) {
                out.emit("defense_queue_events", Some(v), &format!("{{state=\"{state}\"}}"), false)?;
            }
        }
        let counters = obj(q.get("counters").unwrap_or(&empty), &[], true)?;
        for (key, label) in [("accepted_events", "accepted"), ("duplicates", "duplicate")] {
            if let Some(v) = counters.get(key) {
                out.emit("defense_queue_events_total", Some(v), &format!("{{result=\"{label}\"}}"), false)?;
            }
        }
        if let Some(v) = q.get("oldest_pending_age_seconds") {
            out.emit("defense_queue_oldest_pending_age_seconds", Some(v), "", false)?;
        }
        for key in QUEUE_CAPACITY {
            if let Some(v) = q.get(key) {
                out.emit(&format!("defense_queue_{key}"), Some(v), "", false)?;
            }
        }
    }
    if let Some(urgent) = root.get("urgent_source") {
        let urgent = obj(urgent, &URGENT_FIELDS, false)?;
        for key in URGENT_FIELDS {
            if let Some(v) = urgent.get(key) {
                out.emit(&format!("defense_urgent_source_{key}"), Some(v), "", key == "healthy")?;
            }
        }
    }
    for (section, fields) in SIMPLE_SECTIONS {
        let Some(values) = root.get(section) else { continue };
        let values = obj(values, fields, false)?;
        for field in fields {
            if let Some(v) = values.get(*field) {
                let total = (section == "model" && *field != "latency_seconds")
                    || (section == "notification" && *field != "phone_delivery_verified");
                let boolean = section == "collector" || *field == "phone_delivery_verified";
                let name = format!("defense_{section}_{field}{}", if total { "_total" } else { "" });
                out.emit(&name, Some(v), "", boolean)?;
            }
        }
    }
    Ok(out.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use spud_proto::strict::{Limits, parse};

    fn j(text: &str) -> Value {
        parse(text.as_bytes(), &Limits::default()).unwrap()
    }

    /// Ported from test_observability.py::test_render_and_omission
    #[test]
    fn test_render_and_omission() {
        let text = render_metrics(&j(r#"{"queue": {"states": {"pending": 2}, "counters": {"accepted_events": 4,
            "duplicates": 1}, "inference_health": "not_measured"}, "collector": {"expected": true, "healthy": null},
            "model": {"requests": 2, "successes": 1, "failures": 1, "latency_seconds": 0.5},
            "notification": {"published": 1, "phone_delivery_verified": false}}"#))
        .unwrap();
        assert!(text.contains("defense_queue_events{state=\"pending\"} 2\n"));
        assert!(text.contains("defense_queue_events_total{result=\"duplicate\"} 1\n"));
        assert!(text.contains("defense_model_latency_seconds 0.5\n"));
        assert!(text.contains("defense_notification_phone_delivery_verified 0\n"));
        assert!(text.contains("defense_notification_published_total 1\n"));
        assert!(!text.contains("healthy"));
        assert!(!text.contains("processing"));
        assert_eq!(render_metrics(&j("{}")).unwrap(), "");
    }

    /// Ported from test_observability.py::test_injection
    #[test]
    fn test_injection() {
        for value in [
            r#"{"queue": {"states": {"pending\"} 1\nevil": 1}}}"#,
            r#"{"source": {"label": "192.0.2.1"}}"#,
            r#"{"model": {"requests": "1\nevil 1"}}"#,
        ] {
            assert!(render_metrics(&j(value)).is_err(), "{value}");
        }
    }

    /// Ported from test_observability.py::test_numbers
    #[test]
    fn test_numbers() {
        for value in ["true", "-1", "-0.5"] {
            let doc = format!(r#"{{"model": {{"requests": {value}}}}}"#);
            assert!(render_metrics(&j(&doc)).is_err(), "{value}");
        }
        // NaN/Infinity cannot be represented in a Value (the strict parser refuses
        // them); an overflowing big integer is the remaining non-finite case.
        let huge = format!(r#"{{"model": {{"requests": {}}}}}"#, "9".repeat(400));
        assert_eq!(render_metrics(&j(&huge)).unwrap_err(), MetricsError::InvalidNumber);
        assert_eq!(render_metrics(&j(r#"{"collector": {"healthy": 1}}"#)).unwrap_err(), MetricsError::ExpectedBoolean);
        // A big integer that still fits a float is valid and printed exactly.
        let big = "1".repeat(30);
        let text = render_metrics(&j(&format!(r#"{{"model": {{"requests": {big}}}}}"#))).unwrap();
        assert_eq!(text, format!("defense_model_requests_total {big}\n"));
    }

    /// The Nov 2 regression: a batch counter in the strict `notification`
    /// section must be refused, and the documented projection never emits it.
    #[test]
    fn test_batch_counter_is_outside_the_strict_schema() {
        let leaked = j(r#"{"notification": {"published": 1, "failed": 0, "phone_delivery_verified": false,
            "batch_requests_published": 1}}"#);
        assert_eq!(render_metrics(&leaked).unwrap_err(), MetricsError::InvalidFields);
        let mut snapshot = Map::new();
        let health = crate::outbox::NotificationHealth { published: Some(3), failed: Some(1) };
        snapshot.insert("notification".into(), health.to_value());
        let text = render_metrics(&Value::Object(snapshot)).unwrap();
        assert_eq!(
            text,
            "defense_notification_published_total 3\ndefense_notification_failed_total 1\n\
             defense_notification_phone_delivery_verified 0\n"
        );
    }

    /// Ported from test_urgent_intake.py (metrics rendering of the urgent source).
    #[test]
    fn urgent_source_and_storage_render_in_python_order() {
        let text = render_metrics(&j(r#"{"urgent_source": {"healthy": false, "backlog_bytes": 0,
            "last_success_timestamp_seconds": 1793423400.5}, "storage": {"queue_bytes": 4096,
            "retention_healthy": true}}"#))
        .unwrap();
        assert_eq!(
            text,
            "defense_storage_queue_bytes 4096\ndefense_storage_retention_healthy 1\n\
             defense_urgent_source_last_success_timestamp_seconds 1793423400.5\n\
             defense_urgent_source_backlog_bytes 0\ndefense_urgent_source_healthy 0\n"
        );
        assert!(render_metrics(&j(r#"{"storage": {"retention_healthy": 1}}"#)).is_err());
        assert!(render_metrics(&j(r#"{"storage": {"queue_bytes": true}}"#)).is_err());
        assert!(render_metrics(&j(r#"{"queue": {"states": null}}"#)).is_err());
        assert!(render_metrics(&j(r#"{"queue": {"states": {"archived": 1}}}"#)).is_err());
        assert!(render_metrics(&j(r#"{"extra": {}}"#)).is_err());
        assert!(render_metrics(&j("[]")).is_err());
    }

    #[test]
    fn floats_use_python_repr() {
        let text = render_metrics(&j(r#"{"model": {"latency_seconds": 1e16, "requests": 2.0}}"#)).unwrap();
        assert_eq!(text, "defense_model_requests_total 2.0\ndefense_model_latency_seconds 1e+16\n");
    }
}
