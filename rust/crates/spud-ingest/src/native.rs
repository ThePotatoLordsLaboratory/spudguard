//! Projected native events, ported from `unifi_events.validate`,
//! `nas_events.validate/project`, `unifi_admit.admit` and `nas_sync.admit`.
//! No receiver decoding, repair, queue I/O or source authentication occurs here.
//! Parse JSON lines with `spud_proto::strict` and `Limits::EVENT` first.
//!
//! Manager obligations (`unifi_admit.admit`, `nas_sync.admit`): serialize admission;
//! validate the entire batch before writes; UniFi batch size 1..=5, NAS 0..=5;
//! count only new unique IDs, deduplicating durably across hot, archived and sealed
//! cases; at most 100 pending/processing per format and 10 new IDs in a rolling
//! 300 seconds. Recent IDs are the union of queue creation and admission history;
//! prune history older than 86400 seconds. Apply queue capacity/reservation limits
//! atomically (`intake.WorkQueue.enqueue_many`); duplicates spend no new budget.
//!
//! `intake.priority`: low scores/floors 25, medium 50, no critical bypass.
//! Context and age can add uncertainties but do not change that score.
//! `notifications.admit`: neither format is eligible (both lack verified local
//! manager provenance and high/critical severity). `intake::to_alert` preserves
//! source occurrence in `Alert::extra`; it is a typed view, not validation.

use crate::{netaddr, py};
use spud_proto::{Map, Rejected, Value, canonical, digest::digest_value};

pub const MAX_BATCH_EVENTS: usize = 5;
pub const MAX_PENDING_PER_FORMAT: usize = 100;
pub const MAX_NEW_PER_WINDOW: usize = 10;
pub const ADMISSION_WINDOW_SECONDS: u64 = 300;
pub const ADMISSION_HISTORY_SECONDS: u64 = 86400;

const KEYS: &[&str] = &[
    "schema_version",
    "observed_at",
    "collector_id",
    "source_format",
    "source_digest",
    "provenance",
    "identity_assurance",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "transport",
    "signature_id",
    "signature",
    "category",
    "detector_severity",
    "detector_severity_raw",
    "signature_revision",
    "action",
    "limitations",
    "source_occurrence",
    "event_id",
];
/// The optional class-200 IPS member and its exact members.
const IPS_KEY: &str = "ips";
const IPS_KEYS: &[&str] = &["signature_id", "mapping"];
/// Longest class-200 signature id accepted (`UNIFIipsSignatureId`).
pub const MAX_IPS_SIGNATURE_ID_CHARS: usize = 20;

/// The member that marks a gateway record written with the named-class mapping.
///
/// A record without it is a version 1 record (every record written before this build) and is
/// validated exactly as before, byte for byte, so its bytes and event id never change. A record
/// with it must carry exactly [`UNIFI_MAPPING_VERSION`] and match the version 2 rules; any other
/// value is refused (`invalid_mapping_version`). Version 1 is never written explicitly.
pub const UNIFI_MAPPING_VERSION_KEY: &str = "mapping_version";
/// The one explicit mapping version accepted.
pub const UNIFI_MAPPING_VERSION: i64 = 2;
/// Version 2's class-200 `ips` members, always all present (null when absent or refused).
const IPS_KEYS_V2: &[&str] = &["signature_id", "mapping", "signature_name", "policy_name", "risk"];
/// Longest class-200 signature or policy name kept, in characters (version 2).
pub const MAX_IPS_NAME_CHARS: usize = 128;
/// The class-200 risk words kept (version 2). Any other value is refused.
pub const IPS_RISKS: [&str; 3] = ["low", "medium", "high"];

/// A class-200 signature id: 1 to [`MAX_IPS_SIGNATURE_ID_CHARS`] ASCII digits.
pub fn ips_signature_id_ok(s: &str) -> bool {
    (1..=MAX_IPS_SIGNATURE_ID_CHARS).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

/// A class-200 signature or policy name: 1 to [`MAX_IPS_NAME_CHARS`] characters of printable
/// ASCII (space to `~`), without leading or trailing space. Control characters, non-ASCII text
/// (which could hide direction or zero-width marks) and overlong names are refused.
pub fn ips_name_ok(s: &str) -> bool {
    (1..=MAX_IPS_NAME_CHARS).contains(&s.len())
        && s.bytes().all(|b| (0x20..=0x7e).contains(&b))
        && !s.starts_with(' ')
        && !s.ends_with(' ')
}

/// A gateway class with a fixed, plain name (version 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnifiClassName {
    pub class: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    pub action: &'static str,
    pub detector_severity: &'static str,
}

const fn class(
    class: &'static str,
    name: &'static str,
    category: &'static str,
    action: &'static str,
    detector_severity: &'static str,
) -> UnifiClassName {
    UnifiClassName { class, name, category, action, detector_severity }
}

/// Version 2 names for the gateway classes whose meaning is certain. A class absent here stays
/// "Unclassified UniFi event". Severity follows the retention rule for every class (retention-only
/// classes low, all others medium): routine client lifecycle classes 400..=404 and configuration
/// classes 545, 546, 548 and 549 are low and retention-only, and administrator sign-in 544 is
/// medium, as it already was. Naming changes no severity, retention or queue priority.
pub const UNIFI_CLASS_NAMES: &[UnifiClassName] = &[
    class("107", "Internet connection restored", "wan_status", "observed", "medium"),
    class("200", "Gateway IPS signature detected", "ips_detection", "detected", "medium"),
    class("203", "Firewall traffic blocked", "firewall_policy", "blocked", "medium"),
    class("400", "Wireless client connected", "client_lifecycle", "observed", "low"),
    class("401", "Wireless client disconnected", "client_lifecycle", "observed", "low"),
    class("402", "Wireless client roamed", "client_lifecycle", "observed", "low"),
    class("403", "Wired client connected", "client_lifecycle", "observed", "low"),
    class("404", "Wired client disconnected", "client_lifecycle", "observed", "low"),
    class("510", "Network device firmware updated", "software_update", "observed", "medium"),
    class("520", "VPN client connected", "vpn_session", "observed", "medium"),
    class("521", "VPN client disconnected", "vpn_session", "observed", "medium"),
    class("544", "Administrator signed in to the network application", "admin_access", "observed", "medium"),
    class("545", "Configuration item created", "configuration_audit", "observed", "low"),
    class("546", "Configuration item changed", "configuration_audit", "observed", "low"),
    class("547", "Configuration item paused", "configuration_audit", "observed", "medium"),
    class("548", "Configuration item resumed", "configuration_audit", "observed", "low"),
    class("549", "Configuration item removed", "configuration_audit", "observed", "low"),
    class("575", "Access point joined a wireless mesh", "device_status", "observed", "medium"),
    class("576", "Access point left a wireless mesh", "device_status", "observed", "medium"),
    class("578", "Network application updated", "software_update", "observed", "medium"),
];

/// The version 2 name of `class`, or `None` when the class stays unclassified.
pub fn unifi_class_name(class: &str) -> Option<&'static UnifiClassName> {
    UNIFI_CLASS_NAMES.iter().find(|c| c.class == class)
}

/// The version 2 fixed words of a class: name, category, action and severity.
pub fn unifi_v2_fixed(sid: &str) -> (&'static str, &'static str, &'static str, &'static str) {
    match unifi_class_name(sid) {
        Some(c) => (c.name, c.category, c.action, c.detector_severity),
        None => ("Unclassified UniFi event", "unclassified", "observed", if retention(sid) { "low" } else { "medium" }),
    }
}

/// Which mapping a gateway record was written with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnifiMapping {
    /// No `mapping_version` member: today's names, validated exactly as before.
    V1,
    /// `mapping_version: 2`: the named classes and the bounded class-200 details.
    V2,
}

/// The mapping a record claims. A `mapping_version` other than the integer 2 is refused.
pub fn unifi_mapping(m: &Map) -> Result<UnifiMapping, Rejected> {
    match m.get(UNIFI_MAPPING_VERSION_KEY) {
        None => Ok(UnifiMapping::V1),
        Some(v) if py::int_in(Some(v), UNIFI_MAPPING_VERSION, UNIFI_MAPPING_VERSION).is_some() => Ok(UnifiMapping::V2),
        Some(_) => Err(Rejected::new("invalid_mapping_version")),
    }
}
const UNIFI_LIMITS: &[&str] = &[
    "Source-filtered UDP is unauthenticated; source and device identity are unresolved.",
    "Only selected metadata is retained; the source clock and arbitrary CEF text are not trusted.",
    "Severity is local policy and does not mean an attack occurred.",
];
const NAS_LIMITS: &[&str] = &[
    "Pinned TLS API metadata reported by the collector; not independently attested evidence.",
    "SYSTEM and SUDO event/outcome metadata only; no usernames, commands, IPs or file contents.",
    "Timestamp is database message time, not necessarily event time.",
    "Failure or privilege escalation is not proof of an attack; severity is local policy.",
    "No authenticated actor or client identity and no notification or response authority.",
];
fn check(ok: bool, code: &'static str) -> Result<(), Rejected> {
    if ok { Ok(()) } else { Err(Rejected::new(code)) }
}
fn exact(m: &Map, keys: &[&str]) -> bool {
    m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k))
}
/// Exactly [`KEYS`], or exactly [`KEYS`] plus the optional class-200 `ips` member; version 2
/// adds the `mapping_version` member.
fn exact_unifi(m: &Map, mapping: UnifiMapping) -> bool {
    let extra = usize::from(m.contains_key(IPS_KEY)) + usize::from(mapping == UnifiMapping::V2);
    m.len() == KEYS.len() + extra && KEYS.iter().all(|k| m.contains_key(*k))
}
/// `null`, or a string `ok` accepts.
fn null_or(v: Option<&Value>, ok: impl Fn(&str) -> bool) -> bool {
    match v {
        Some(Value::Null) => true,
        Some(Value::String(s)) => ok(s),
        _ => false,
    }
}
fn text<'a>(m: &'a Map, key: &str) -> Option<&'a str> {
    py::as_str(m.get(key))
}
fn strings(items: &[&str]) -> Value {
    Value::Array(items.iter().map(|s| Value::from(*s)).collect())
}
fn hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn retention(s: &str) -> bool {
    matches!(s, "400" | "401" | "402" | "403" | "404" | "545" | "546" | "548" | "549")
}
fn sign(m: &mut Map) {
    let id = format!("evt-{}", digest_value(&Value::Object(m.clone())));
    m.insert("event_id".into(), id.into());
}
fn size(m: &Map) -> Result<(), Rejected> {
    check(
        canonical::to_vec(&Value::Object(m.clone())).len() <= crate::intake::MAX_EVENT_BYTES,
        "normalized_event_integrity",
    )
}

/// Python `unifi_events.validate`. Includes retention classes; returns the exact
/// canonical body without changing any types. Errors retain Python's codes.
///
/// Records with `mapping_version: 2` follow the version 2 rules instead (see
/// [`UNIFI_MAPPING_VERSION_KEY`]); `invalid_mapping_version` is this build's own code.
pub fn validate_unifi(event: &Value) -> Result<Map, Rejected> {
    let m = event.as_object().ok_or(Rejected::new("invalid_schema"))?;
    // Version 1 (no marker) is validated exactly as before this build. Version 2 must match its
    // own rules exactly; an unknown version is refused before anything else.
    let mapping = unifi_mapping(m)?;
    // Version 1 has exactly two shapes: the legacy key set (unchanged, so every stored record
    // still validates) or the same set plus the optional class-200 `ips` member. Version 2 is the
    // same plus `mapping_version`.
    check(exact_unifi(m, mapping), "invalid_schema")?;
    let occurrence =
        m.get("source_occurrence").and_then(Value::as_object).ok_or(Rejected::new("invalid_occurrence"))?;
    check(
        exact(occurrence, &["stream", "sequence"])
            && text(occurrence, "stream").is_some_and(|s| hex(s, 32))
            && py::int_in(occurrence.get("sequence"), 1, i64::MAX).is_some(),
        "invalid_occurrence",
    )?;
    let sid = text(m, "signature_id").ok_or(Rejected::new("invalid_class"))?;
    check(
        !sid.is_empty()
            && sid.len() <= 10
            && sid.bytes().all(|b| b.is_ascii_digit())
            && (sid == "0" || !sid.starts_with('0')),
        "invalid_class",
    )?;
    let has_ips = m.contains_key(IPS_KEY);
    // Version 1: `ips` only on class 200, optional. Version 2: on class 200 always, nowhere else.
    check(
        match mapping {
            UnifiMapping::V1 => !has_ips || sid == "200",
            UnifiMapping::V2 => has_ips == (sid == "200"),
        },
        "invalid_ips",
    )?;
    if let Some(value) = m.get(IPS_KEY) {
        let ips = value.as_object().ok_or(Rejected::new("invalid_ips"))?;
        check(exact(ips, if mapping == UnifiMapping::V2 { IPS_KEYS_V2 } else { IPS_KEYS }), "invalid_ips")?;
        check(text(ips, "mapping") == Some("unresolved"), "invalid_ips")?;
        check(null_or(ips.get("signature_id"), ips_signature_id_ok), "invalid_ips")?;
        if mapping == UnifiMapping::V2 {
            check(
                null_or(ips.get("signature_name"), ips_name_ok)
                    && null_or(ips.get("policy_name"), ips_name_ok)
                    && null_or(ips.get("risk"), |r| IPS_RISKS.contains(&r)),
                "invalid_ips",
            )?;
        }
    }
    let (signature, category, action, severity) = match mapping {
        UnifiMapping::V2 => {
            let (name, category, action, severity) = unifi_v2_fixed(sid);
            (name.to_owned(), category, action, severity)
        }
        // A class-200 event written before the `ips` member (none) keeps its unclassified
        // projection; later class-200 events carry `ips` and are written as an IPS detection.
        UnifiMapping::V1 => {
            let (signature, category, action) = match (sid, has_ips) {
                ("200", true) => ("Gateway IPS signature detected".to_owned(), "ips_detection", "detected"),
                ("200", false) => ("Unclassified UniFi event".to_owned(), "unclassified", "observed"),
                ("203", _) => ("Firewall traffic blocked".to_owned(), "firewall_policy", "blocked"),
                ("404", _) => ("Wired client disconnected".to_owned(), "client_lifecycle", "observed"),
                ("545" | "546" | "548" | "549", _) => {
                    (format!("Configuration audit event {sid}"), "configuration_audit", "observed")
                }
                _ => ("Unclassified UniFi event".to_owned(), "unclassified", "observed"),
            };
            (signature, category, action, if retention(sid) { "low" } else { "medium" })
        }
    };
    let fixed = [
        ("schema_version", Value::from(1)),
        ("collector_id", "unifi-cef-receiver".into()),
        ("source_format", "unifi-cef-v1".into()),
        ("provenance", "source_filtered_udp_unverified".into()),
        ("identity_assurance", "unresolved".into()),
        ("limitations", strings(UNIFI_LIMITS)),
        ("signature_id", sid.into()),
        ("signature", signature.into()),
        ("category", category.into()),
        ("detector_severity", severity.into()),
        ("signature_revision", Value::Null),
        ("action", action.into()),
    ];
    check(
        fixed.iter().all(|(k, v)| m.get(*k).is_some_and(|actual| canonical::to_vec(actual) == canonical::to_vec(v))),
        "invalid_fixed_fields",
    )?;
    check(
        m.get("observed_at").and_then(py::num_f64).is_some_and(|n| n.is_finite() && (0.0..=4102444800.0).contains(&n)),
        "invalid_time",
    )?;
    check(text(m, "source_digest").is_some_and(|s| hex(s, 64)), "invalid_digest")?;
    for key in ["src_ip", "dst_ip"] {
        check(
            matches!(m.get(key), Some(Value::Null))
                || text(m, key).is_some_and(|s| !s.contains('%') && netaddr::normalize_ip(s).as_deref() == Some(s)),
            "invalid_ip",
        )?;
    }
    for key in ["src_port", "dst_port"] {
        check(matches!(m.get(key), Some(Value::Null)) || py::int_in(m.get(key), 1, 65535).is_some(), "invalid_port")?;
    }
    check(
        text(m, "transport").is_some_and(|s| matches!(s, "tcp" | "udp" | "icmp" | "icmpv6" | "unknown")),
        "invalid_transport",
    )?;
    check(
        text(m, "detector_severity_raw").is_some_and(|s| {
            matches!(s, "Unknown" | "Low" | "Medium" | "High" | "Very-High" | "10")
                || (s.len() == 1 && s.bytes().all(|b| b.is_ascii_digit()))
        }),
        "invalid_severity",
    )?;
    let mut expected = m.clone();
    expected.remove("event_id");
    sign(&mut expected);
    check(m.get("event_id") == expected.get("event_id"), "invalid_event_hash")?;
    size(m)?;
    Ok(m.clone())
}

/// Python `nas_events.validate/project`. Endpoint allowlist is supplied by the
/// caller's private site configuration; an empty list admits no endpoint.
pub fn validate_nas(event: &Value, endpoints: &[&str]) -> Result<Map, Rejected> {
    let m = event.as_object().ok_or(Rejected::new("nas_event_schema"))?;
    let source = m.get("source_occurrence").and_then(Value::as_object).ok_or(Rejected::new("nas_event_schema"))?;
    check(exact(source, &["endpoint", "metadata", "occurrence"]), "nas_event_schema")?;
    let endpoint = text(source, "endpoint").filter(|s| endpoints.contains(s)).ok_or(Rejected::new("nas_endpoint"))?;
    let metadata = source.get("metadata").and_then(Value::as_object).ok_or(Rejected::new("nas_metadata"))?;
    check(exact(metadata, &["audit_id", "message_timestamp", "event", "success", "service"]), "nas_metadata")?;
    let service =
        text(metadata, "service").filter(|s| matches!(*s, "SYSTEM" | "SUDO")).ok_or(Rejected::new("nas_metadata"))?;
    let timestamp =
        py::int_in(metadata.get("message_timestamp"), 0, 4102444800).ok_or(Rejected::new("nas_metadata"))?;
    let success = metadata.get("success").and_then(Value::as_bool).ok_or(Rejected::new("nas_metadata"))?;
    let name = text(metadata, "event")
        .filter(|s| {
            !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
        })
        .ok_or(Rejected::new("nas_metadata"))?;
    check(
        matches!(metadata.get("audit_id"), Some(Value::Null))
            || text(metadata, "audit_id").is_some_and(|s| {
                !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
            }),
        "nas_audit_id",
    )?;
    check(py::int_in(source.get("occurrence"), 0, 6399).is_some(), "nas_occurrence")?;
    let selected = !success || (service == "SYSTEM" && name == "ESCALATION");
    let mut expected = Map::new();
    for (key, value) in [
        ("schema_version", Value::from(1)),
        ("observed_at", timestamp.into()),
        ("collector_id", format!("truenas-audit-{endpoint}").into()),
        ("source_format", "truenas-audit-v1".into()),
        ("source_digest", digest_value(&Value::Object(source.clone())).as_str().into()),
        ("source_occurrence", Value::Object(source.clone())),
        ("provenance", "collector_reported_pinned_tls_api".into()),
        ("identity_assurance", "unresolved".into()),
        ("src_ip", Value::Null),
        ("src_port", Value::Null),
        ("dst_ip", Value::Null),
        ("dst_port", Value::Null),
        ("transport", "unknown".into()),
        ("signature_id", format!("{service}:{name}").into()),
        (
            "signature",
            format!("TrueNAS {endpoint} {service} {name} {}", if success { "succeeded" } else { "failed" }).into(),
        ),
        ("category", "appliance_audit".into()),
        ("detector_severity", if selected { "medium" } else { "low" }.into()),
        ("detector_severity_raw", Value::Null),
        ("signature_revision", Value::Null),
        ("action", "observed".into()),
        ("limitations", strings(NAS_LIMITS)),
    ] {
        expected.insert(key.into(), value);
    }
    sign(&mut expected);
    check(canonical::to_vec(event) == canonical::to_vec(&Value::Object(expected)), "nas_event_integrity")?;
    size(m)?;
    Ok(m.clone())
}

/// One event's pre-queue admission checks. `now` is the manager's trusted clock;
/// NAS refuses events more than five seconds ahead. UniFi has no future gate.
/// Batch/rate/capacity/durable identity checks remain the manager's responsibility.
pub fn validate_for_admission(event: &Value, format: &str, endpoints: &[&str], now: f64) -> Result<Map, Rejected> {
    match format {
        "unifi-cef-v1" => {
            let m = validate_unifi(event)?;
            check(!text(&m, "signature_id").is_some_and(retention), "retention_only_event")?;
            Ok(m)
        }
        "truenas-audit-v1" => {
            let m = validate_nas(event, endpoints)?;
            check(text(&m, "detector_severity") == Some("medium"), "nas_retention_only")?;
            check(now.is_finite() && (0.0..=4102444800.0).contains(&now), "nas_health_number")?;
            check(m.get("observed_at").and_then(py::num_f64).is_some_and(|ts| ts <= now + 5.0), "nas_future_event")?;
            Ok(m)
        }
        _ => Err(Rejected::new("unsupported_event")),
    }
}

/// Queue score/floor from `intake.priority` for a validated native event.
/// Neither format has critical bypass or notification eligibility.
pub fn queue_priority(event: &Map) -> Result<u8, Rejected> {
    match text(event, "detector_severity") {
        Some("low") => Ok(25),
        Some("medium") => Ok(50),
        _ => Err(Rejected::new("invalid_detector_severity")),
    }
}
