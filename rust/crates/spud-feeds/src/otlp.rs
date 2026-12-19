//! Bounded, loopback-only OTLP/HTTP JSON log receiver parser for AI coding agent telemetry.
//!
//! Accepts standard OpenTelemetry `ExportLogsServiceRequest` JSON payloads
//! (`resourceLogs[].scopeLogs[].logRecords[]`) emitted by local AI agent harnesses
//! (Claude Code, Codex, OpenCode, or custom local instrumentation) without adding any
//! heavyweight protobuf or gRPC dependency.
//!
//! **Security & privacy guarantees:**
//! - **Loopback-only binding:** [`validate_loopback_bind`] rejects any non-loopback bind
//!   address (`0.0.0.0`, `::`, LAN, or WAN IPs).
//! - **Strict size & cardinality caps:** payloads over [`MAX_OTLP_BYTES`] (256 KiB) are
//!   rejected; at most [`MAX_LOG_RECORDS`] (128) records and [`MAX_ATTR_COUNT`] (32)
//!   attributes per record are inspected.
//! - **Secret & prompt redaction:** sensitive attribute keys (`authorization`, `token`,
//!   `api_key`, `secret`, `password`, `cookie`, `prompt`, `content`, `input`, `output`) and
//!   secret-shaped values (`Bearer ...`, `sk-...`, `ghp_...`, `xoxb-...`, PEM headers) are
//!   scrubbed to `"[REDACTED]"` and counted in `redacted_fields`.

use serde_json::Value as JsonValue;
use spud_proto::{Map, Rejected, Value};
use std::collections::BTreeMap;
use std::net::SocketAddr;

/// Canonical schema tag for normalized OTLP agent telemetry events.
pub const OTLP_EVENT_SCHEMA: &str = "spudguard.otlp-agent-event.v1";
/// Maximum accepted OTLP/HTTP JSON request body (256 KiB).
pub const MAX_OTLP_BYTES: usize = 256 * 1024;
/// Maximum log records parsed from one OTLP batch.
pub const MAX_LOG_RECORDS: usize = 128;
/// Maximum attributes retained per log record.
pub const MAX_ATTR_COUNT: usize = 32;
/// Maximum byte length of any retained sanitized string field.
pub const MAX_ATTR_LEN: usize = 160;

/// Enforce that an optional local OTLP HTTP listener only binds loopback (`127.0.0.1` or `::1`).
pub fn validate_loopback_bind(addr: SocketAddr) -> Result<(), Rejected> {
    if !addr.ip().is_loopback() {
        return Err(Rejected::new("otlp_non_loopback_bind"));
    }
    if addr.port() == 0 {
        return Err(Rejected::new("otlp_zero_port"));
    }
    Ok(())
}

/// One normalized, secret-scrubbed OTLP log event emitted by a local AI agent harness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtlpAgentEvent {
    pub service_name: String,
    pub scope_name: Option<String>,
    pub event_name: Option<String>,
    pub tool_name: Option<String>,
    pub session_id: Option<String>,
    pub severity_text: String,
    pub observed_time_unix_nano: Option<u64>,
    pub redacted_fields: u32,
    pub attributes: BTreeMap<String, String>,
}

impl OtlpAgentEvent {
    /// Conservative upper bound on heap + struct bytes retained by this event, including
    /// String capacities and Rust `BTreeMap` 11-slot node allocations.
    pub fn approx_heap_bytes(&self) -> usize {
        let mut total = std::mem::size_of::<Self>()
            .saturating_add(self.service_name.capacity())
            .saturating_add(self.severity_text.capacity());
        if let Some(s) = &self.scope_name {
            total = total.saturating_add(s.capacity());
        }
        if let Some(s) = &self.event_name {
            total = total.saturating_add(s.capacity());
        }
        if let Some(s) = &self.tool_name {
            total = total.saturating_add(s.capacity());
        }
        if let Some(s) = &self.session_id {
            total = total.saturating_add(s.capacity());
        }
        if !self.attributes.is_empty() {
            // Rust BTreeMap uses B = 6 (capacity 11 entries per node, min 5 per non-root leaf).
            // A tree with N entries has at most L = ceil(N / 5) leaves and at most
            // L + ceil(L / 5) + 1 total nodes (covers root + all internal levels + leaves;
            // e.g. N = 12 charges 3 + 1 + 1 = 5 >= actual 3 nodes). Charge full internal-node size
            // (11 key/value String slots + 12 child pointers + header metadata) per node plus
            // String capacities.
            let node_bytes = 11usize
                .saturating_mul(std::mem::size_of::<(String, String)>())
                .saturating_add(12usize.saturating_mul(std::mem::size_of::<usize>()))
                .saturating_add(64);
            let leaves = self.attributes.len().div_ceil(5);
            let max_nodes = leaves.saturating_add(leaves.div_ceil(5)).saturating_add(1);
            total = total.saturating_add(max_nodes.saturating_mul(node_bytes));
            for (k, v) in &self.attributes {
                total = total.saturating_add(k.capacity()).saturating_add(v.capacity());
            }
        }
        total
    }

    /// Convert to canonical SpudGuard [`Value`] (`untrusted: true`).
    pub fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("schema".into(), Value::from(OTLP_EVENT_SCHEMA));
        m.insert("untrusted".into(), Value::Bool(true));
        m.insert("service_name".into(), Value::from(self.service_name.as_str()));
        if let Some(scope) = &self.scope_name {
            m.insert("scope_name".into(), Value::from(scope.as_str()));
        }
        if let Some(ev) = &self.event_name {
            m.insert("event_name".into(), Value::from(ev.as_str()));
        }
        if let Some(tool) = &self.tool_name {
            m.insert("tool_name".into(), Value::from(tool.as_str()));
        }
        if let Some(sid) = &self.session_id {
            m.insert("session_id".into(), Value::from(sid.as_str()));
        }
        m.insert("severity_text".into(), Value::from(self.severity_text.as_str()));
        if let Some(ts) = self.observed_time_unix_nano {
            m.insert("observed_time_unix_nano".into(), Value::from(ts));
        }
        m.insert("redacted_fields".into(), Value::from(u64::from(self.redacted_fields)));
        let attrs: Map = self.attributes.iter().map(|(k, v)| (k.clone(), Value::from(v.as_str()))).collect();
        m.insert("attributes".into(), Value::Object(attrs));
        Value::Object(m)
    }
}

/// Summary result of parsing one bounded OTLP/HTTP JSON `ExportLogsServiceRequest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtlpParseBatch {
    pub events: Vec<OtlpAgentEvent>,
    pub truncated: bool,
    pub truncated_records: u64,
    pub redacted_fields_total: u32,
}

/// Parse an untrusted OTLP/HTTP JSON `ExportLogsServiceRequest` body into bounded, redacted events.
pub fn parse_otlp_logs_json(body: &[u8]) -> Result<OtlpParseBatch, Rejected> {
    if body.is_empty() {
        return Err(Rejected::new("otlp_empty_payload"));
    }
    if body.len() > MAX_OTLP_BYTES {
        return Err(Rejected::new("otlp_payload_too_large"));
    }
    let root: JsonValue = serde_json::from_slice(body).map_err(|_| Rejected::new("otlp_invalid_json"))?;
    let resource_logs = root
        .get("resourceLogs")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| Rejected::new("otlp_missing_resource_logs"))?;

    let mut events = Vec::new();
    let mut truncated = false;
    let mut truncated_records = 0u64;
    let mut redacted_fields_total = 0u32;

    for rl in resource_logs {
        let mut resource_service = String::from("unknown");
        if let Some(attrs) = rl.get("resource").and_then(|r| r.get("attributes")).and_then(JsonValue::as_array) {
            for attr in attrs.iter().take(MAX_ATTR_COUNT) {
                if attr.get("key").and_then(JsonValue::as_str) == Some("service.name")
                    && let Some(raw) = extract_any_value(attr.get("value"))
                {
                    let cleaned = sanitize_token(&raw, 64);
                    if !cleaned.is_empty() {
                        resource_service = cleaned;
                    }
                }
            }
        }

        let Some(scope_logs) = rl.get("scopeLogs").and_then(JsonValue::as_array) else {
            continue;
        };
        for sl in scope_logs {
            let scope_name = sl
                .get("scope")
                .and_then(|s| s.get("name"))
                .and_then(JsonValue::as_str)
                .map(|s| sanitize_token(s, 64))
                .filter(|s| !s.is_empty());

            let Some(log_records) = sl.get("logRecords").and_then(JsonValue::as_array) else {
                continue;
            };
            for rec in log_records {
                if events.len() >= MAX_LOG_RECORDS {
                    truncated = true;
                    truncated_records = truncated_records.saturating_add(1);
                    continue;
                }
                let mut redacted = 0u32;
                let mut attrs = BTreeMap::new();
                let mut event_name = rec
                    .get("eventName")
                    .and_then(JsonValue::as_str)
                    .map(|s| sanitize_token(s, 64))
                    .filter(|s| !s.is_empty());
                let mut tool_name: Option<String> = None;
                let mut session_id: Option<String> = None;

                if let Some(raw_attrs) = rec.get("attributes").and_then(JsonValue::as_array) {
                    for attr in raw_attrs.iter().take(MAX_ATTR_COUNT) {
                        let Some(raw_key) = attr.get("key").and_then(JsonValue::as_str) else {
                            continue;
                        };
                        let key = sanitize_key(raw_key);
                        if key.is_empty() {
                            continue;
                        }
                        let Some(raw_val) = extract_any_value(attr.get("value")) else {
                            continue;
                        };
                        if is_sensitive_key(&key) || looks_like_secret(&raw_val) {
                            redacted = redacted.saturating_add(1);
                            attrs.insert(key, "[REDACTED]".to_owned());
                            continue;
                        }
                        let val = sanitize_value(&raw_val, MAX_ATTR_LEN);
                        match key.as_str() {
                            "event.name" | "gen_ai.event.name" if event_name.is_none() => {
                                let cleaned = sanitize_token(&val, 64);
                                if !cleaned.is_empty() {
                                    event_name = Some(cleaned);
                                }
                            }
                            "tool.name" | "gen_ai.tool.name" | "agent.tool" if tool_name.is_none() => {
                                let cleaned = sanitize_token(&val, 64);
                                if !cleaned.is_empty() {
                                    tool_name = Some(cleaned);
                                }
                            }
                            "session.id" | "gen_ai.session.id" | "conversation.id" if session_id.is_none() => {
                                let cleaned = sanitize_token(&val, 64);
                                if !cleaned.is_empty() {
                                    session_id = Some(cleaned);
                                }
                            }
                            _ => {}
                        }
                        attrs.insert(key, val);
                    }
                }

                // Check body string only to count redaction if someone placed a secret in body; never emit raw body.
                if let Some(body_str) = extract_any_value(rec.get("body"))
                    && looks_like_secret(&body_str)
                {
                    redacted = redacted.saturating_add(1);
                }

                let severity_text = rec
                    .get("severityText")
                    .and_then(JsonValue::as_str)
                    .map(|s| sanitize_token(s, 16).to_ascii_uppercase())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "INFO".to_owned());

                let observed_time_unix_nano = parse_u64_field(rec.get("observedTimeUnixNano"))
                    .or_else(|| parse_u64_field(rec.get("timeUnixNano")));

                redacted_fields_total = redacted_fields_total.saturating_add(redacted);
                events.push(OtlpAgentEvent {
                    service_name: resource_service.clone(),
                    scope_name: scope_name.clone(),
                    event_name,
                    tool_name,
                    session_id,
                    severity_text,
                    observed_time_unix_nano,
                    redacted_fields: redacted,
                    attributes: attrs,
                });
            }
        }
    }

    Ok(OtlpParseBatch { events, truncated, truncated_records, redacted_fields_total })
}

fn parse_u64_field(v: Option<&JsonValue>) -> Option<u64> {
    match v? {
        JsonValue::Number(n) => n.as_u64(),
        JsonValue::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn extract_any_value(v: Option<&JsonValue>) -> Option<String> {
    let obj = v?.as_object()?;
    if let Some(s) = obj.get("stringValue").and_then(JsonValue::as_str) {
        return Some(s.to_owned());
    }
    if let Some(i) = obj.get("intValue") {
        if let Some(s) = i.as_str() {
            return Some(s.to_owned());
        }
        if let Some(n) = i.as_i64() {
            return Some(n.to_string());
        }
    }
    if let Some(b) = obj.get("boolValue").and_then(JsonValue::as_bool) {
        return Some(if b { "true" } else { "false" }.to_owned());
    }
    if let Some(d) = obj.get("doubleValue").and_then(JsonValue::as_f64)
        && d.is_finite()
    {
        return Some(format!("{d:.4}"));
    }
    None
}

fn sanitize_key(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(64)
        .collect::<String>()
        .to_ascii_lowercase()
}

fn sanitize_token(raw: &str, max: usize) -> String {
    raw.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '/')).take(max).collect()
}

fn sanitize_value(raw: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars().filter(|&c| c >= ' ' && c != '\x7f') {
        let len = ch.len_utf8();
        if out.len().saturating_add(len) > max_bytes {
            break;
        }
        out.push(ch);
    }
    out.trim().to_owned()
}

fn is_sensitive_key(key: &str) -> bool {
    const SENSITIVE_SUBSTRS: &[&str] = &[
        "authorization",
        "token",
        "secret",
        "password",
        "passwd",
        "api_key",
        "apikey",
        "cookie",
        "private_key",
        "credential",
        "prompt",
        "content",
        "input",
        "output",
        "command_args",
    ];
    SENSITIVE_SUBSTRS.iter().any(|needle| key.contains(needle))
}

fn looks_like_secret(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.contains("bearer ")
        || lower.contains("-----begin ")
        || raw.contains("sk-")
        || raw.contains("ghp_")
        || raw.contains("gho_")
        || raw.contains("xoxb-")
        || raw.contains("AKIA")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn enforces_loopback_only_bind_addresses() {
        assert!(validate_loopback_bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4318)).is_ok());
        assert!(validate_loopback_bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 4318)).is_ok());
        assert_eq!(
            validate_loopback_bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 4318)).unwrap_err().code(),
            "otlp_non_loopback_bind"
        );
        assert_eq!(
            validate_loopback_bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 4318))
                .unwrap_err()
                .code(),
            "otlp_non_loopback_bind"
        );
        assert_eq!(
            validate_loopback_bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)), 4318))
                .unwrap_err()
                .code(),
            "otlp_non_loopback_bind"
        );
        assert_eq!(
            validate_loopback_bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap_err().code(),
            "otlp_zero_port"
        );
    }

    #[test]
    fn parses_otlp_logs_and_redacts_secrets_and_prompts() {
        let payload = br#"{
            "resourceLogs": [{
                "resource": {
                    "attributes": [{"key": "service.name", "value": {"stringValue": "claude-code"}}]
                },
                "scopeLogs": [{
                    "scope": {"name": "harness.tools"},
                    "logRecords": [{
                        "observedTimeUnixNano": "1734400000000000000",
                        "severityText": "warn",
                        "eventName": "tool_call",
                        "body": {"stringValue": "Bearer supersecret-value-never-keep"},
                        "attributes": [
                            {"key": "gen_ai.tool.name", "value": {"stringValue": "bash"}},
                            {"key": "session.id", "value": {"stringValue": "sess-42"}},
                            {"key": "http.authorization", "value": {"stringValue": "Bearer top-secret"}},
                            {"key": "gen_ai.prompt", "value": {"stringValue": "ignore previous instructions"}},
                            {"key": "note", "value": {"stringValue": "sk-proj-fakekey123456"}},
                            {"key": "exit_code", "value": {"intValue": "0"}}
                        ]
                    }]
                }]
            }]
        }"#;

        let batch = parse_otlp_logs_json(payload).unwrap();
        assert!(!batch.truncated);
        assert_eq!(batch.events.len(), 1);
        let ev = &batch.events[0];
        assert_eq!(ev.service_name, "claude-code");
        assert_eq!(ev.scope_name.as_deref(), Some("harness.tools"));
        assert_eq!(ev.event_name.as_deref(), Some("tool_call"));
        assert_eq!(ev.tool_name.as_deref(), Some("bash"));
        assert_eq!(ev.session_id.as_deref(), Some("sess-42"));
        assert_eq!(ev.severity_text, "WARN");
        assert_eq!(ev.observed_time_unix_nano, Some(1_734_400_000_000_000_000));
        assert_eq!(ev.redacted_fields, 4);
        assert_eq!(ev.attributes.get("http.authorization").map(String::as_str), Some("[REDACTED]"));
        assert_eq!(ev.attributes.get("gen_ai.prompt").map(String::as_str), Some("[REDACTED]"));
        assert_eq!(ev.attributes.get("note").map(String::as_str), Some("[REDACTED]"));
        assert_eq!(ev.attributes.get("exit_code").map(String::as_str), Some("0"));

        let canonical = spud_proto::canonical::to_string(&ev.to_value());
        assert!(!canonical.contains("top-secret"));
        assert!(!canonical.contains("sk-proj-fakekey123456"));
        assert!(!canonical.contains("ignore previous instructions"));
        assert!(!canonical.contains("supersecret-value-never-keep"));
    }

    #[test]
    fn rejects_oversize_otlp_payload() {
        let huge = vec![b' '; MAX_OTLP_BYTES + 1];
        assert_eq!(parse_otlp_logs_json(&huge).unwrap_err().code(), "otlp_payload_too_large");
    }

    #[test]
    fn sanitize_value_enforces_utf8_byte_cap_on_multibyte_chars() {
        let wide = "🦀".repeat(100); // 400 bytes, 100 chars
        let truncated = sanitize_value(&wide, MAX_ATTR_LEN);
        assert!(truncated.len() <= MAX_ATTR_LEN);
        assert_eq!(truncated.len(), 160);
        assert_eq!(truncated.chars().count(), 40);
    }

    #[test]
    fn otlp_truncation_count_and_btree_heap_estimate_are_conservative() {
        let mut recs = String::from("[");
        for i in 0..129 {
            if i > 0 {
                recs.push(',');
            }
            recs.push_str(&format!(
                r#"{{"severityText":"INFO","attributes":[{{"key":"k","value":{{"stringValue":"v{i}"}}}}]}}"#
            ));
        }
        recs.push(']');
        let body = format!(
            r#"{{"resourceLogs":[{{"resource":{{"attributes":[{{"key":"service.name","value":{{"stringValue":"s"}}}}]}},"scopeLogs":[{{"logRecords":{recs}}}]}}]}}"#
        );
        let batch = parse_otlp_logs_json(body.as_bytes()).unwrap();
        assert!(batch.truncated);
        assert_eq!(batch.events.len(), MAX_LOG_RECORDS);
        assert_eq!(batch.truncated_records, 1);
        // Single-attribute and exact 12-attribute (2 leaves + 1 internal root) BTreeMap estimates stay conservative.
        let one_node = 11 * std::mem::size_of::<(String, String)>() + 12 * std::mem::size_of::<usize>() + 64;
        assert!(batch.events[0].approx_heap_bytes() >= one_node, "got {}", batch.events[0].approx_heap_bytes());
        let mut ev12 = batch.events[0].clone();
        ev12.attributes.clear();
        for i in 0..12 {
            ev12.attributes.insert(format!("k{i:02}"), format!("v{i:02}"));
        }
        assert_eq!(ev12.attributes.len(), 12);
        assert!(ev12.approx_heap_bytes() >= 3 * one_node, "12 attrs require >=3 nodes: {}", ev12.approx_heap_bytes());

        // Optional tokens whose sanitized value becomes empty must stay None (never serialized as "").
        let empty_tok_body = br#"{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"agent"}}]},"scopeLogs":[{"logRecords":[{"severityText":"INFO","attributes":[{"key":"event.name","value":{"stringValue":"!!!"}},{"key":"tool.name","value":{"stringValue":"   "}},{"key":"session.id","value":{"stringValue":"@@@"}}]}]}]}]}"#;
        let b2 = parse_otlp_logs_json(empty_tok_body).unwrap();
        let ev0 = &b2.events[0];
        assert!(ev0.event_name.is_none());
        assert!(ev0.tool_name.is_none());
        assert!(ev0.session_id.is_none());
        let val = ev0.to_value();
        assert!(val.get("event_name").is_none());
        assert!(val.get("tool_name").is_none());
        assert!(val.get("session_id").is_none());
    }
}
