//! Port of `intake.py`'s projection half: `label`, `timestamp`, `ip`, `port`,
//! `field`, `fim_area`, `normalize` (all four formats) and `read_import`.
//!
//! The normalized item is built as a [`Map`] so that its canonical bytes (and
//! therefore `event_id`/`source_digest`) are byte-identical to Python. Use
//! [`to_alert`] for the typed [`spud_proto::types::alert::Alert`] view.

use crate::isotime;
use crate::netaddr;
use crate::py::{self, TYPE_ERROR, char_len, get, py_eq, py_str};
use regex::Regex;
use spud_proto::types::time::Timestamp;
use spud_proto::{Map, Rejected, Value, digest::digest_value, strict};
use std::sync::LazyLock;

/// `intake.MAX_EVENT_BYTES`.
pub const MAX_EVENT_BYTES: usize = 65536;
/// `intake.MAX_IMPORT_BYTES`.
pub const MAX_IMPORT_BYTES: usize = 4 * 1024 * 1024;
/// `intake.MAX_IMPORT_EVENTS`.
pub const MAX_IMPORT_EVENTS: usize = 1000;
/// `intake.FORMATS`.
pub const FORMATS: [&str; 4] = ["suricata-eve", "ecs-alert", "unifi-manual-v1", "wazuh-alert"];
/// `intake.SEVERITIES`.
pub const SEVERITIES: [&str; 4] = ["low", "medium", "high", "critical"];

/// Python `intake.label(value, maximum)` on a JSON value.
pub fn label(value: Option<&Value>, maximum: usize) -> Result<&str, Rejected> {
    match value {
        Some(Value::String(s)) => spud_proto::types::text::label(s, maximum),
        _ => Err(Rejected::new("invalid_label")),
    }
}

/// Python `intake.timestamp(value)`: int/float kept in form, ISO 8601 text
/// (with `Z` replaced by `+00:00`) converted to a float; 0..=4102444800.
pub fn timestamp(value: Option<&Value>) -> Result<Timestamp, Rejected> {
    match value {
        Some(v @ Value::Number(_)) => Timestamp::from_value(v),
        Some(Value::String(s)) => timestamp_text(s),
        _ => Err(Rejected::new("invalid_timestamp")),
    }
}

/// The string branch of [`timestamp`].
pub fn timestamp_text(s: &str) -> Result<Timestamp, Rejected> {
    let replaced = s.replace('Z', "+00:00");
    match isotime::fromisoformat(&replaced) {
        None => Err(Rejected::new("invalid_timestamp")),
        Some(isotime::IsoDateTime::Naive) => Err(Rejected::new("timestamp_requires_timezone")),
        Some(dt) => {
            let secs = dt.timestamp().ok_or(Rejected::new("invalid_timestamp"))?;
            Timestamp::from_secs_f64(secs)
        }
    }
}

/// Python `intake.ip(value)`: `None` stays `None`; strings normalized; `%` refused.
pub fn ip(value: Option<&Value>) -> Result<Option<String>, Rejected> {
    match value {
        None => Ok(None),
        Some(Value::String(s)) if !s.contains('%') => {
            netaddr::normalize_ip(s).map(Some).ok_or(Rejected::new("invalid_ip"))
        }
        Some(_) => Err(Rejected::new("invalid_ip")),
    }
}

/// Python `intake.port(value)`.
pub fn port(value: Option<&Value>) -> Result<Option<u16>, Rejected> {
    match value {
        None => Ok(None),
        Some(v) => py::int_in(Some(v), 0, 65535)
            .and_then(|p| u16::try_from(p).ok())
            .map(Some)
            .ok_or(Rejected::new("invalid_port")),
    }
}

/// Python `intake.field(record, dotted)`: nested or dotted ECS, contradictions refused.
pub fn field<'a>(record: &'a Map, dotted: &str) -> Result<Option<&'a Value>, Rejected> {
    let direct = get(record, dotted);
    let mut nested: Option<&Value> = None;
    let mut cursor: Option<&Map> = Some(record);
    for part in dotted.split('.') {
        nested = cursor.and_then(|m| get(m, part));
        cursor = py::obj(nested);
    }
    if let (Some(d), Some(n)) = (direct, nested)
        && !py_eq(d, n)
    {
        return Err(Rejected::new("ambiguous_ecs_field"));
    }
    Ok(direct.or(nested))
}

const FIM_AREAS: [(&str, &str); 2] = [
    ("/etc/ssh/sshd_config.d/", "ssh_server_config_dropin"),
    ("/etc/systemd/system/", "systemd_admin_unit_or_override"),
];

/// Python `intake.fim_area(record)`: `Ok(None)`, `Ok(Some((area, change)))`, or
/// `Err(TYPE_ERROR)` where Python's `change in FIM_CHANGES` raises on an unhashable value.
pub fn fim_area(record: &Map) -> Result<Option<(&'static str, &'static str)>, Rejected> {
    let rule = match record.get("rule") {
        None => py::empty_map(),
        Some(Value::Object(o)) => o,
        Some(_) => return Ok(None),
    };
    let id = py_str(get(rule, "id"));
    let Some(syscheck) = py::obj(record.get("syscheck")) else { return Ok(None) };
    if !matches!(id.as_str(), "550" | "553" | "554") {
        return Ok(None);
    }
    let Some(Value::String(path)) = syscheck.get("path") else { return Ok(None) };
    if char_len(path) > 4096 {
        return Ok(None);
    }
    let area = if path == "/etc/ssh/sshd_config" {
        "ssh_server_config"
    } else {
        FIM_AREAS
            .iter()
            .find(|(prefix, _)| path.starts_with(prefix) && !path.contains("/../"))
            .map_or("other_monitored_path", |(_, name)| name)
    };
    let change = match syscheck.get("event") {
        Some(Value::Array(_) | Value::Object(_)) => return Err(TYPE_ERROR),
        Some(Value::String(c)) if matches!(c.as_str(), "added" | "modified" | "deleted") => match c.as_str() {
            "added" => "added",
            "modified" => "modified",
            _ => "deleted",
        },
        _ => "unspecified",
    };
    Ok(Some((area, change)))
}

static AUTH_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    let ns = format!("[^{}]", py::PY_SPACE_CLASS);
    Regex::new(&format!(
        r"Accepted (publickey|password|keyboard-interactive) for {ns}+ from {ns}+ port [0-9]+ ssh2(?:: ([^\r\n]+))?"
    ))
    .ok()
});
static SYSLOG_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    let s = format!("[{}]", py::PY_SPACE_CLASS);
    let ns = format!("[^{}]", py::PY_SPACE_CLASS);
    let not_s_colon = format!("[^{}:]", py::PY_SPACE_CLASS);
    Regex::new(&format!(r"^[A-Z][a-z]{{2}}{s}+\d{{1,2}}{s}+\d{{2}}:\d{{2}}:\d{{2}}{s}+{ns}+{s}+{not_s_colon}+:{s}*"))
        .ok()
});
static PORT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r" port [0-9]+ ssh2").ok());

fn signature_token(v: &Value, max: usize) -> Option<String> {
    let text = match v {
        Value::String(s) => s.clone(),
        Value::Number(n) if n.is_integer() => n.to_string(),
        _ => return None,
    };
    py::is_token(&text, max).then_some(text)
}

/// Python `intake.normalize(record, source_format, collector_id)`.
///
/// Returns the normalized item (with `event_id`). Errors carry the Python
/// `Rejected` code; [`TYPE_ERROR`] marks a Python `TypeError`.
pub fn normalize(record: &Value, source_format: &str, collector_id: &str) -> Result<Map, Rejected> {
    let Value::Object(rec) = record else { return Err(Rejected::new("unsupported_event")) };
    if !FORMATS.contains(&source_format) {
        return Err(Rejected::new("unsupported_event"));
    }
    if spud_proto::canonical::to_vec(record).len() > MAX_EVENT_BYTES {
        return Err(Rejected::new("event_size_limit"));
    }
    spud_proto::types::text::label(collector_id, 80)?;
    let mut limitations: Vec<Value> = vec![
        "Operator import; source and device identity are not authenticated.".into(),
        "Selected metadata only; original body and packet payload are not retained.".into(),
    ];
    let severity: &'static str;
    let raw_severity: Option<Value>;
    let revision: Option<&Value>;
    // (ts, src, sport, dst, dport, transport, sid, signature, category, action)
    let ts: Option<&Value>;
    type Fields<'a> = (
        Option<&'a Value>,
        Option<&'a Value>,
        Option<&'a Value>,
        Option<&'a Value>,
        Option<&'a Value>,
        Option<&'a Value>,
        Option<&'a Value>,
    );
    let (src, sport, dst, dport, transport, sid, signature): Fields<'_>;
    let (projected_src_port, projected_dst_port);
    let category_owned: Option<Value>;
    let category: Option<&Value>;
    let action_owned: Value;
    let action: Option<&Value>;
    let mut wazuh: Option<(&Map, &Map, &Map)> = None;
    match source_format {
        "suricata-eve" => {
            let a = py::obj(get(rec, "alert"));
            let Some(a) = a.filter(|_| matches!(get(rec, "event_type"), Some(Value::String(s)) if s == "alert")) else {
                return Err(Rejected::new("not_an_eve_alert"));
            };
            let level = py::int_in(get(a, "severity"), 1, 4).ok_or(Rejected::new("invalid_detector_severity"))?;
            severity = match level {
                1 => "high",
                2 => "medium",
                _ => "low",
            };
            raw_severity = Some(Value::from(level));
            revision = get(a, "rev");
            ts = get(rec, "timestamp");
            (src, sport, dst, dport, transport) = (
                get(rec, "src_ip"),
                get(rec, "src_port"),
                get(rec, "dest_ip"),
                get(rec, "dest_port"),
                get(rec, "proto"),
            );
            (sid, signature) = (get(a, "signature_id"), get(a, "signature"));
            category = get(a, "category");
            action = get(a, "action");
        }
        "ecs-alert" => {
            if !matches!(field(rec, "event.kind")?, Some(Value::String(s)) if s == "alert") {
                return Err(Rejected::new("not_an_ecs_alert"));
            }
            let level = field(rec, "log.level")?;
            raw_severity = field(rec, "event.severity")?.cloned();
            revision = field(rec, "rule.version")?;
            severity = match py_str(level).to_lowercase().as_str() {
                "debug" | "info" | "notice" => "low",
                "warning" | "warn" => "medium",
                "error" => "high",
                "critical" | "alert" | "emergency" => "critical",
                _ => "medium",
            };
            limitations.push("ECS numeric severity is not mapped without a producer-specific contract.".into());
            ts = get(rec, "@timestamp");
            src = field(rec, "source.ip")?;
            sport = field(rec, "source.port")?;
            dst = field(rec, "destination.ip")?;
            dport = field(rec, "destination.port")?;
            transport = field(rec, "network.transport")?;
            sid = field(rec, "rule.id")?;
            signature = field(rec, "rule.name")?;
            category = field(rec, "rule.category")?;
            action = field(rec, "event.action")?;
        }
        "wazuh-alert" => {
            let rule = py::obj(get(rec, "rule"));
            let agent = py::obj(get(rec, "agent"));
            let data = match rec.get("data") {
                None => Some(py::empty_map()),
                Some(v) => py::obj(Some(v)),
            };
            let (Some(rule), Some(agent), Some(data)) = (rule, agent, data) else {
                return Err(Rejected::new("invalid_wazuh_record"));
            };
            let level = py::int_in(get(rule, "level"), 0, 15).ok_or(Rejected::new("invalid_detector_severity"))?;
            severity = if level >= 13 {
                "critical"
            } else if level >= 10 {
                "high"
            } else if level >= 5 {
                "medium"
            } else {
                "low"
            };
            let groups: &[Value] = match rule.get("groups") {
                None => &[],
                Some(Value::Array(g)) => g,
                Some(_) => return Err(Rejected::new("invalid_wazuh_groups")),
            };
            if groups.len() > 24 || groups.iter().any(|g| !matches!(g, Value::String(s) if char_len(s) <= 80)) {
                return Err(Rejected::new("invalid_wazuh_groups"));
            }
            let joined: Vec<&str> = groups.iter().take(3).filter_map(Value::as_str).collect();
            let joined = joined.join(",");
            category_owned = Some(Value::String(if joined.is_empty() { "endpoint_alert".to_owned() } else { joined }));
            category = category_owned.as_ref();
            raw_severity = Some(Value::from(level));
            revision = None;
            ts = get(rec, "timestamp");
            // The agent projector writes text for rule matching. Index its socket ports
            // as numbers, without changing ordinary Wazuh or syslog normalization.
            let decoder = rec.get("decoder").and_then(|d| d.get("name")).and_then(Value::as_str);
            let net = decoder == Some(crate::agent_alert::typed::NET_WATCH_DECODER)
                && matches!(data.get("net"), Some(Value::Object(_)));
            let audit_peer = decoder == Some("auditd") && matches!(data.get("sockaddr"), Some(Value::Object(_)))
                && get(data, "dstip").is_some();
            let socket_port = |key| get(data, key).and_then(crate::agent_alert::projected_port).map(Value::from);
            projected_src_port = if net { socket_port("srcport") } else { None };
            projected_dst_port = if net || audit_peer { socket_port("dstport") } else { None };
            (src, dst) = (get(data, "srcip"), get(data, "dstip"));
            (sport, dport) = (projected_src_port.as_ref(), projected_dst_port.as_ref());
            transport = if net { get(data, "transport") } else { None };
            (sid, signature) = (get(rule, "id"), get(rule, "description"));
            action_owned = Value::from("observed");
            action = Some(&action_owned);
            limitations.push(
                "Wazuh level mapping is local policy; an agent ID alone is not an authorized response target.".into(),
            );
            wazuh = Some((rule, agent, data));
        }
        _ => {
            // unifi-manual-v1
            if !get(rec, "schema_version").is_some_and(|v| py_eq(v, &Value::from(1)))
                || !matches!(get(rec, "event"), Some(Value::String(s)) if s == "Threat Detected")
            {
                return Err(Rejected::new("invalid_manual_unifi_record"));
            }
            let sev_value = get(rec, "severity");
            if matches!(sev_value, Some(Value::Array(_) | Value::Object(_))) {
                return Err(TYPE_ERROR);
            }
            severity = match sev_value {
                Some(Value::String(s)) => match s.as_str() {
                    "Low" => "low",
                    "Medium" => "medium",
                    "High" => "high",
                    "Very High" => "critical",
                    _ => return Err(Rejected::new("invalid_detector_severity")),
                },
                _ => return Err(Rejected::new("invalid_detector_severity")),
            };
            raw_severity = sev_value.cloned();
            revision = None;
            let (Some(s), Some(d)) = (py::obj(get(rec, "source")), py::obj(get(rec, "destination"))) else {
                return Err(Rejected::new("invalid_endpoints"));
            };
            ts = get(rec, "timestamp");
            (src, sport, dst, dport, transport) =
                (get(s, "ip"), get(s, "port"), get(d, "ip"), get(d, "port"), get(rec, "protocol"));
            (sid, signature) = (get(rec, "signature_id"), get(rec, "signature"));
            category = get(rec, "category");
            action = get(rec, "action");
            limitations.push("Manual transcription of UniFi UI evidence, not a native UniFi export adapter.".into());
        }
    }
    let sid_text = match sid {
        None => None,
        Some(v) => Some(signature_token(v, 120).ok_or(Rejected::new("invalid_signature_id"))?),
    };
    if let Some(raw) = &raw_severity {
        let ok = match raw {
            Value::String(s) => char_len(s) <= 80,
            Value::Number(n) if n.is_integer() => n.to_string().len() <= 80,
            _ => false,
        };
        if !ok {
            return Err(Rejected::new("invalid_raw_severity"));
        }
    }
    let revision_text = match revision {
        None => None,
        Some(v) => Some(signature_token(v, 80).ok_or(Rejected::new("invalid_rule_revision"))?),
    };
    let transport = match transport {
        None => "unknown".to_owned(),
        Some(t) => label(Some(t), 16)?.to_lowercase(),
    };
    let transport = if spud_proto::types::alert::TRANSPORTS.contains(&transport.as_str()) {
        transport
    } else {
        "unknown".to_owned()
    };
    let observed = timestamp(ts)?;
    let mut item = Map::new();
    item.insert("schema_version".into(), Value::from(1));
    item.insert("observed_at".into(), observed.to_value());
    item.insert("collector_id".into(), collector_id.into());
    item.insert("source_format".into(), source_format.into());
    item.insert("source_digest".into(), digest_value(record).as_str().into());
    item.insert("provenance".into(), "operator_import_unverified".into());
    item.insert("identity_assurance".into(), "unresolved".into());
    item.insert("src_ip".into(), ip(src)?.into());
    item.insert("src_port".into(), port(sport)?.map(u64::from).into());
    item.insert("dst_ip".into(), ip(dst)?.into());
    item.insert("dst_port".into(), port(dport)?.map(u64::from).into());
    item.insert("transport".into(), transport.into());
    item.insert("signature_id".into(), sid_text.into());
    let signature = match signature {
        None => "Unspecified alert".to_owned(),
        Some(v) => label(Some(v), 240)?.to_owned(),
    };
    item.insert("signature".into(), signature.into());
    let category = match category {
        None => "unspecified".to_owned(),
        Some(v) => label(Some(v), 240)?.to_owned(),
    };
    item.insert("category".into(), category.into());
    item.insert("detector_severity".into(), severity.into());
    item.insert("detector_severity_raw".into(), raw_severity.unwrap_or(Value::Null));
    item.insert("signature_revision".into(), revision_text.into());
    let action = match action {
        None => "unknown".to_owned(),
        Some(v) => label(Some(v), 80)?.to_lowercase(),
    };
    item.insert("action".into(), action.into());
    item.insert("limitations".into(), Value::Array(limitations));
    if let Some((rule, agent, data)) = wazuh {
        let agent_id = match get(agent, "id") {
            Some(Value::String(s)) if py::is_digits(s, 3, 8) => s.clone(),
            _ => return Err(Rejected::new("invalid_wazuh_agent_id")),
        };
        let manager = match rec.get("manager") {
            None => py::empty_map(),
            Some(Value::Object(m)) => m,
            Some(_) => return Err(Rejected::new("invalid_wazuh_manager")),
        };
        let manager_name = match manager.get("name") {
            None => "unspecified".to_owned(),
            Some(v) => label(Some(v), 120)?.to_owned(),
        };
        let mut meta = Map::new();
        meta.insert("agent_id_claim".into(), agent_id.into());
        meta.insert("manager_name_claim".into(), manager_name.into());
        let rule_id = py_str(get(rule, "id"));
        let mut context_data = data.clone();
        if rule_id == "5715" {
            context_data.remove("srcport");
        }
        let full_log = match rec.get("full_log") {
            None => Some(""),
            Some(Value::String(s)) => Some(s.as_str()),
            Some(_) => None,
        };
        let auth = match (full_log, AUTH_RE.as_ref()) {
            (Some(text), Some(re)) => re.captures(text).map(|c| {
                Value::Array(vec![
                    c.get(1).map_or(Value::Null, |m| m.as_str().into()),
                    c.get(2).map_or(Value::Null, |m| m.as_str().into()),
                ])
            }),
            _ => None,
        };
        let message = full_log.map(|text| {
            let mut message = match SYSLOG_RE.as_ref() {
                Some(re) => re.replacen(text, 1, "").into_owned(),
                None => text.to_owned(),
            };
            if rule_id == "5715"
                && message.starts_with("Accepted ")
                && let Some(re) = PORT_RE.as_ref()
            {
                message = re.replacen(&message, 1, " port <ephemeral> ssh2").into_owned();
            }
            message
        });
        let program = match rec.get("predecoder") {
            Some(Value::Object(p)) => p.get("program_name").cloned().unwrap_or(Value::Null),
            _ => Value::Null,
        };
        let mut context = Map::new();
        context.insert("data".into(), Value::Object(context_data));
        context.insert("syscheck".into(), rec.get("syscheck").cloned().unwrap_or(Value::Null));
        context.insert("decoder".into(), rec.get("decoder").cloned().unwrap_or(Value::Null));
        context.insert("program".into(), program);
        context.insert("authentication".into(), auth.unwrap_or(Value::Null));
        context.insert("message".into(), message.into());
        meta.insert("review_context_sha256".into(), digest_value(&Value::Object(context)).as_str().into());
        if let Some((area, change)) = fim_area(rec)? {
            meta.insert("fim_area".into(), area.into());
            meta.insert("fim_change".into(), change.into());
        }
        item.insert("source_metadata".into(), Value::Object(meta));
    }
    let id = spud_proto::digest::event_id_for(&item);
    item.insert("event_id".into(), id.as_str().into());
    Ok(item)
}

/// Recompute `"evt-" + digest(item without event_id)` and compare.
pub fn has_valid_event_id(item: &Map) -> bool {
    match item.get("event_id") {
        Some(Value::String(id)) => spud_proto::digest::event_id_for(item).as_str() == id,
        _ => false,
    }
}

/// Typed view of a normalized item.
pub fn to_alert(item: &Map) -> Result<spud_proto::types::alert::Alert, Rejected> {
    spud_proto::from_value(Value::Object(item.clone())).map_err(|_| Rejected::new("invalid_event"))
}

fn is_py_byte_space(b: &u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

fn import_parse_error(e: strict::ParseError) -> Rejected {
    match e.code() {
        "duplicate_json_key" => Rejected::new("duplicate_json_key"),
        "nonfinite_json" => Rejected::new("nonfinite_json"),
        _ => Rejected::new("invalid_import"),
    }
}

/// Python `intake.read_import` after the bounded read: a JSON array, a single
/// object, or bounded NDJSON, each normalized.
pub fn parse_import(raw: &[u8], source_format: &str, collector_id: &str) -> Result<Vec<Map>, Rejected> {
    if raw.len() > MAX_IMPORT_BYTES {
        return Err(Rejected::new("import_size_limit"));
    }
    let limits = strict::Limits::IMPORT;
    let stripped = raw.iter().position(|b| !is_py_byte_space(b)).and_then(|i| raw.get(i..)).unwrap_or(&[]);
    let records: Vec<Value> = if stripped.starts_with(b"[") {
        match strict::parse(raw, &limits).map_err(import_parse_error)? {
            Value::Array(items) => items,
            _ => return Err(Rejected::new("import_count_limit")),
        }
    } else {
        match strict::parse(raw, &limits) {
            Ok(v) => vec![v],
            Err(_) => {
                let mut out = Vec::new();
                for line in raw.split(|b| matches!(b, b'\n' | b'\r')) {
                    if line.iter().all(is_py_byte_space) {
                        continue;
                    }
                    out.push(strict::parse(line, &strict::Limits::IMPORT).map_err(import_parse_error)?);
                    if out.len() > MAX_IMPORT_EVENTS {
                        return Err(Rejected::new("import_count_limit"));
                    }
                }
                out
            }
        }
    };
    if !(1..=MAX_IMPORT_EVENTS).contains(&records.len()) {
        return Err(Rejected::new("import_count_limit"));
    }
    records
        .iter()
        .map(|r| {
            normalize(r, source_format, collector_id)
                .map_err(|e| if e == TYPE_ERROR { Rejected::new("invalid_import") } else { e })
        })
        .collect()
}
