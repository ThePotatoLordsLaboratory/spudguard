//! The gateway's CEF messages projected to the manager's `unifi-cef-v1` event.
//!
//! A port of the earlier Python `unifi_events.project`. One received datagram, with the time and source
//! address it arrived with and its place in a receiver stream, becomes an event. Mapping version 1
//! ([`Mapping::V1`], [`project`]) is exactly the event the old system's receiver produced and its
//! exporter copied out (plus the class-200 `ips` member): the same keys, values, number types and
//! therefore the same canonical bytes and event id. Mapping version 2 ([`Mapping::V2`], what the
//! service writes by default) adds `mapping_version: 2`, the named classes and the bounded
//! class-200 details. The manager's own validator (`spud_ingest::native::validate_unifi`) is run
//! on every result before it is returned.
//!
//! Identity is never taken from the message: the source address is the one the datagram came from
//! and must be configured; the stream id is configuration; the sequence is the receiver's own
//! counter. Text fields of the message (name, message, administrator) are never copied out. The one
//! exception is the optional device facts ([`device_reading`]: the client's hardware address and
//! where it was attached), which never enter the event (the manager's validator refuses any extra
//! key) but go, bounded and cleaned, into the separate [`device_record`].

use crate::cef;
use spud_ingest::{isotime, native, netaddr};
use spud_proto::{Map, Rejected, Value, canonical, digest::digest_value, digest::sha256_hex, strict};

/// Largest raw datagram accepted (the earlier Python adapter's limit).
pub const MAX_RAW_BYTES: usize = 65536;
/// `CEF:` must start within this many bytes of the datagram (room for a syslog header).
pub const MAX_CEF_OFFSET: usize = 1024;
/// Longest receive time text, in characters.
pub const MAX_RECEIVED_AT_CHARS: usize = 64;
/// Longest stored parse (`canonical_json`) accepted from a receiver row, in characters.
pub const MAX_CANONICAL_CHARS: usize = 1_000_000;

const LIMITS: [&str; 3] = [
    "Source-filtered UDP is unauthenticated; source and device identity are unresolved.",
    "Only selected metadata is retained; the source clock and arbitrary CEF text are not trusted.",
    "Severity is local policy and does not mean an attack occurred.",
];

/// One received message, as the earlier Python receiver stored it.
#[derive(Clone, Copy, Debug)]
pub struct Received<'a> {
    /// The receiver's sequence number for this message (its row id), from 1.
    pub sequence: i64,
    /// Receive time, ISO 8601 with an offset (`2026-01-01T00:00:00.5+00:00`).
    pub received_at: &'a str,
    /// The address the datagram came from, as text.
    pub source_ip: &'a str,
    /// The whole datagram.
    pub raw: &'a [u8],
    /// The receiver's stored sha256 of `raw`, when the input carries one (checked, never trusted).
    pub sha256: Option<&'a str>,
    /// The receiver's stored parse, when the input carries one (checked, never trusted).
    pub canonical_json: Option<&'a str>,
}

/// Site configuration for the projection.
#[derive(Clone, Copy, Debug)]
pub struct Site<'a> {
    /// The receiver stream id: 32 lowercase hex characters.
    pub stream: &'a str,
    /// Addresses messages may come from, compared as text exactly as received.
    pub allowed_sources: &'a [String],
}

fn reject(code: &'static str) -> Rejected {
    Rejected::new(code)
}

fn is_hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `(?:0|[1-9][0-9]{0,9})`
fn is_class(s: &str) -> bool {
    !s.is_empty() && s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'))
}

/// Python `unifi_events.ip`: absent is `None`; a scope id or anything not an address is refused.
fn ip(v: Option<&String>) -> Result<Option<String>, Rejected> {
    match v {
        None => Ok(None),
        Some(s) if s.contains('%') => Err(reject("invalid_ip")),
        Some(s) => netaddr::normalize_ip(s).map(Some).ok_or(reject("invalid_ip")),
    }
}

/// Python `unifi_events.port`: `[0-9]{1,5}` and 1..=65535.
fn port(v: Option<&String>) -> Result<Value, Rejected> {
    match v {
        None => Ok(Value::Null),
        Some(s) if !s.is_empty() && s.len() <= 5 && s.bytes().all(|b| b.is_ascii_digit()) => match s.parse::<u16>() {
            Ok(p) if p >= 1 => Ok(Value::from(i64::from(p))),
            _ => Err(reject("invalid_port")),
        },
        Some(_) => Err(reject("invalid_port")),
    }
}

fn severity_ok(s: &str) -> bool {
    matches!(s, "Unknown" | "Low" | "Medium" | "High" | "Very-High" | "10") || (s.len() == 1 && s.bytes().all(|b| b.is_ascii_digit()))
}

/// Retention-only classes kept out of `unifi.jsonl` by default: routine client lifecycle
/// (`400`–`404`) and configuration audit (`545`, `546`, `548`, `549`).
pub fn retention_only(signature_id: &str) -> bool {
    matches!(signature_id, "400" | "401" | "402" | "403" | "404" | "545" | "546" | "548" | "549")
}

/// The one class-200 wire key whose mapping is confirmed so far, and its bound.
///
/// The gateway's IPS detection is class 200. Only `UNIFIipsSignatureId` is confirmed as a real
/// field name; the signature's name, policy and risk keys are not, so the projection never reads
/// or invents them. A value is carried only when it is present and strictly digits, 1 to 20; any
/// other value is dropped (the detection itself is still kept, with `signature_id: null`).
pub const IPS_SIGNATURE_ID_KEY: &str = "UNIFIipsSignatureId";
/// Longest class-200 signature id carried (the manager validator's bound).
pub use native::MAX_IPS_SIGNATURE_ID_CHARS;
use native::ips_signature_id_ok;

fn ips_signature_id(ext: &std::collections::BTreeMap<String, String>) -> Option<&str> {
    ext.get(IPS_SIGNATURE_ID_KEY).map(String::as_str).filter(|s| ips_signature_id_ok(s))
}

/// Class-200 detail keys, confirmed from the gateway's own class-200 messages (an archive of
/// received messages): the signature's name, the policy that matched, and the
/// gateway's risk word.
pub const IPS_SIGNATURE_NAME_KEY: &str = "UNIFIipsSignature";
/// See [`IPS_SIGNATURE_NAME_KEY`].
pub const IPS_POLICY_NAME_KEY: &str = "UNIFIpolicyName";
/// See [`IPS_SIGNATURE_NAME_KEY`].
pub const IPS_RISK_KEY: &str = "UNIFIrisk";
/// Longest signature or policy name kept, in characters. The longest signature name in the
/// archive was 63 characters; 128 leaves room for longer rule names without carrying prose.
/// The risk words kept; any other value is dropped. Both are the manager validator's own bounds.
pub use native::{IPS_RISKS, MAX_IPS_NAME_CHARS};

/// Which class-200 detail values were present but refused (and so dropped).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IpsDrops {
    pub signature_id: bool,
    pub signature_name: bool,
    pub policy_name: bool,
    pub risk: bool,
}

impl IpsDrops {
    /// How many present values were dropped (0 to 4).
    pub fn count(&self) -> u64 {
        [self.signature_id, self.signature_name, self.policy_name, self.risk].iter().map(|d| u64::from(*d)).sum()
    }
}

/// The bounded class-200 details of one message. Absent and refused values are both `None`;
/// [`IpsDrops`] tells them apart so refusals can be counted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpsDetail {
    pub signature_id: Option<String>,
    pub signature_name: Option<String>,
    pub policy_name: Option<String>,
    pub risk: Option<&'static str>,
    pub dropped: IpsDrops,
}

/// A name is kept only when it is 1 to [`MAX_IPS_NAME_CHARS`] characters of printable ASCII
/// (space to `~`), not blank, and without leading or trailing space. Everything else, including
/// control characters, non-ASCII text (which could hide direction or zero-width marks) and
/// overlong names, is refused. This is the manager validator's own check.
pub use native::ips_name_ok;

/// Read the bounded class-200 details from a parsed extension. Nothing else is read.
///
/// Written only by mapping version 2 ([`Mapping::V2`]); version 1 carries the signature id alone.
/// See `UNIFI-IPS.md`.
pub fn ips_detail(ext: &std::collections::BTreeMap<String, String>) -> IpsDetail {
    // `None`: absent. `Some(None)`: present but refused. `Some(Some(v))`: kept.
    fn bounded(raw: Option<&String>, ok: impl Fn(&str) -> bool) -> Option<Option<String>> {
        raw.map(|v| ok(v).then(|| v.clone()))
    }
    let id = bounded(ext.get(IPS_SIGNATURE_ID_KEY), ips_signature_id_ok);
    let name = bounded(ext.get(IPS_SIGNATURE_NAME_KEY), ips_name_ok);
    let policy = bounded(ext.get(IPS_POLICY_NAME_KEY), ips_name_ok);
    let risk = ext.get(IPS_RISK_KEY).map(|v| IPS_RISKS.iter().copied().find(|r| *r == v.as_str()));
    IpsDetail {
        dropped: IpsDrops {
            signature_id: matches!(id, Some(None)),
            signature_name: matches!(name, Some(None)),
            policy_name: matches!(policy, Some(None)),
            risk: matches!(risk, Some(None)),
        },
        signature_id: id.flatten(),
        signature_name: name.flatten(),
        policy_name: policy.flatten(),
        risk: risk.flatten(),
    }
}

/// A gateway class with a fixed, plain name (mapping version 2). The table is the manager
/// validator's own, so the writer and the validator cannot disagree.
pub use native::UnifiClassName as ClassName;
/// Names for the classes a gateway was seen sending (counted from an archive of received
/// messages). A class absent here stays "Unclassified UniFi event". Severity is today's
/// rule for every class (retention-only classes low, all others medium); retention-only
/// membership is not changed by naming.
pub use native::UNIFI_CLASS_NAMES as CLASS_NAMES;

/// The fixed name for `class`, or `None` when the class stays unclassified.
pub fn class_name(class: &str) -> Option<&'static ClassName> {
    native::unifi_class_name(class)
}

/// Which mapping a projection writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mapping {
    /// Today's records, byte for byte (no `mapping_version` member). Kept for parity and for
    /// writing to a manager built before mapping version 2.
    V1,
    /// `mapping_version: 2`: the named classes and the bounded class-200 details.
    V2,
}

impl Mapping {
    /// What the service writes when its configuration does not say.
    pub const DEFAULT: Mapping = Mapping::V2;

    /// The configured version number: 1 or 2.
    pub fn from_version(version: u8) -> Option<Mapping> {
        match version {
            1 => Some(Mapping::V1),
            2 => Some(Mapping::V2),
            _ => None,
        }
    }
}

/// A projected event and which of its class-200 details were present but refused (always none
/// for version 1, which does not read them).
#[derive(Clone, Debug, PartialEq)]
pub struct Projected {
    pub event: Map,
    pub ips_dropped: IpsDrops,
    /// What the message says about a class the decoder does not name; `None` for named classes.
    pub unnamed: Option<UnnamedClass>,
    /// The device facts the message names (see [`device_reading`]); empty unless [`Options::device`]
    /// was asked for. Never part of `event`: the manager's validator refuses any key beyond its exact
    /// set, so these travel only in the optional device record ([`device_record`]).
    pub device: DeviceReading,
    /// Bounded enforcement action, destination MAC, zones and key names for class-200 IPS events
    /// (see [`ips_enforcement_reading`]); `None` for every non-200 class. Never part of `event`.
    pub ips_enforcement: Option<IpsEnforcementReading>,
}

/// The facts kept from a message of a class the decoder does not name (`category`
/// `unclassified`), for its context record: the gateway's own title for the event (the CEF
/// header's name, under the class-200 name rule) and the names of the extension keys it carried.
/// Never a value of a key: those can hold names, addresses or free text.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnnamedClass {
    /// The title, when present and within the rule.
    pub title: Option<String>,
    /// A title was present but refused by the rule (counted, not written).
    pub title_dropped: bool,
    /// Key names, sorted and distinct, at most `event_context::MAX_EXTENSION_KEYS`.
    pub extension_keys: Vec<String>,
    /// Key names refused by their rule or beyond the bound.
    pub keys_dropped: u64,
}

fn unnamed_class(parsed: &cef::Cef) -> UnnamedClass {
    use spud_ingest::event_context::{MAX_EXTENSION_KEYS, class_title_ok, extension_key_ok};
    let title = parsed.name.as_str();
    let kept = class_title_ok(title).then(|| title.to_owned());
    let mut keys = Vec::new();
    let mut dropped = 0u64;
    // The extension is a sorted map, so the names come sorted and distinct.
    for key in parsed.extension.keys() {
        if extension_key_ok(key) && keys.len() < MAX_EXTENSION_KEYS {
            keys.push(key.clone());
        } else {
            dropped += 1;
        }
    }
    UnnamedClass { title_dropped: kept.is_none() && !title.is_empty(), title: kept, extension_keys: keys, keys_dropped: dropped }
}

fn fixed_v2(class: &str, ext: &std::collections::BTreeMap<String, String>, m: &mut Map) -> IpsDrops {
    let (name, category, action, severity) = native::unifi_v2_fixed(class);
    m.insert(native::UNIFI_MAPPING_VERSION_KEY.into(), Value::from(native::UNIFI_MAPPING_VERSION));
    m.insert("signature_id".into(), class.into());
    m.insert("signature".into(), name.into());
    m.insert("category".into(), category.into());
    m.insert("detector_severity".into(), severity.into());
    m.insert("signature_revision".into(), Value::Null);
    m.insert("action".into(), action.into());
    if class != "200" {
        return IpsDrops::default();
    }
    let d = ips_detail(ext);
    let or_null = |v: Option<&str>| v.map_or(Value::Null, Value::from);
    let mut ips = Map::new();
    ips.insert("signature_id".into(), or_null(d.signature_id.as_deref()));
    ips.insert("mapping".into(), "unresolved".into());
    ips.insert("signature_name".into(), or_null(d.signature_name.as_deref()));
    ips.insert("policy_name".into(), or_null(d.policy_name.as_deref()));
    ips.insert("risk".into(), or_null(d.risk));
    m.insert("ips".into(), Value::Object(ips));
    d.dropped
}

fn fixed(class: &str, ips: Option<&str>, m: &mut Map) {
    let (name, category) = match class {
        "200" => ("Gateway IPS signature detected".to_owned(), "ips_detection"),
        "203" => ("Firewall traffic blocked".to_owned(), "firewall_policy"),
        "404" => ("Wired client disconnected".to_owned(), "client_lifecycle"),
        "545" | "546" | "548" | "549" => (format!("Configuration audit event {class}"), "configuration_audit"),
        _ => ("Unclassified UniFi event".to_owned(), "unclassified"),
    };
    m.insert("signature_id".into(), class.into());
    m.insert("signature".into(), name.into());
    m.insert("category".into(), category.into());
    // Must match `spud_ingest::native::validate_unifi`, which checks every projected V1/V2 event.
    m.insert("detector_severity".into(), native::unifi_v2_fixed(class).3.into());
    m.insert("signature_revision".into(), Value::Null);
    let action = match class {
        "200" => "detected",
        "203" => "blocked",
        _ => "observed",
    };
    m.insert("action".into(), action.into());
    if class == "200" {
        // The writer always emits this shape for class 200; the legacy class-200 projection is
        // accepted by the validator only so historical records stay valid.
        let mut ips_facts = Map::new();
        ips_facts.insert("signature_id".into(), ips.map_or(Value::Null, Value::from));
        ips_facts.insert("mapping".into(), "unresolved".into());
        m.insert("ips".into(), Value::Object(ips_facts));
    }
}

fn framing_control(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')
}

/// One bounded, single-line receive time with an explicit offset.
pub fn received_time(received_at: &str) -> Result<f64, Rejected> {
    if received_at.chars().nth(MAX_RECEIVED_AT_CHARS).is_some() || received_at.chars().any(framing_control) {
        return Err(reject("invalid_received_at"));
    }
    match isotime::fromisoformat(received_at) {
        Some(t @ isotime::IsoDateTime::Aware(_)) => {
            t.timestamp().filter(|t| t.is_finite()).ok_or(reject("invalid_received_at"))
        }
        Some(isotime::IsoDateTime::Naive) => Err(reject("missing_timezone")),
        None => Err(reject("invalid_received_at")),
    }
}

/// Find `CEF:` within the first 1,028 bytes; it must start at or before byte 1,024.
fn cef_start(raw: &[u8]) -> Option<usize> {
    let window = raw.get(..raw.len().min(MAX_CEF_OFFSET + 4)).unwrap_or(raw);
    window.windows(4).position(|w| w == b"CEF:").filter(|p| *p <= MAX_CEF_OFFSET)
}

fn check_stored_parse(stored: &str, parsed: &cef::Cef) -> Result<(), Rejected> {
    if stored.chars().count() > MAX_CANONICAL_CHARS {
        return Err(reject("invalid_canonical"));
    }
    let limits = strict::Limits::with_max_bytes(4 * MAX_CANONICAL_CHARS);
    let value = strict::parse(stored.as_bytes(), &limits).map_err(|e| {
        if e.code() == "duplicate_json_key" { reject("duplicate_key") } else { reject("invalid_canonical") }
    })?;
    if value.as_object().is_none() || canonical::to_vec(&value) != canonical::to_vec(&parsed.to_value()) {
        return Err(reject("canonical_mismatch"));
    }
    Ok(())
}

/// Python `unifi_events.project(row, stream_id)`, then the manager's validator: mapping version 1,
/// today's records byte for byte. The service writes [`Mapping::DEFAULT`] through [`project_as`].
pub fn project(row: &Received<'_>, site: &Site<'_>) -> Result<Map, Rejected> {
    project_as(row, site, Mapping::V1).map(|p| p.event)
}

/// What else a projection does besides the event itself. The default does nothing more.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Read the device facts ([`device_reading`]). Off by default: nothing is extracted.
    pub device: bool,
}

/// [`project`] with the given mapping. Both mappings refuse exactly the same rows; they differ
/// only in the fixed words, the `mapping_version` member and the class-200 details.
pub fn project_as(row: &Received<'_>, site: &Site<'_>, mapping: Mapping) -> Result<Projected, Rejected> {
    project_with(row, site, mapping, Options::default())
}

/// [`project_as`] with [`Options`].
pub fn project_with(row: &Received<'_>, site: &Site<'_>, mapping: Mapping, options: Options) -> Result<Projected, Rejected> {
    if row.sequence <= 0 || !is_hex(site.stream, 32) {
        return Err(reject("invalid_occurrence"));
    }
    if !site.allowed_sources.iter().any(|s| s == row.source_ip)
        || row.received_at.chars().nth(MAX_RECEIVED_AT_CHARS).is_some()
    {
        return Err(reject("invalid_source_or_time"));
    }
    let observed = received_time(row.received_at)?;
    if row.raw.is_empty() || row.raw.len() > MAX_RAW_BYTES {
        return Err(reject("invalid_raw"));
    }
    let text = std::str::from_utf8(row.raw).map_err(|_| reject("invalid_row"))?;
    let digest = sha256_hex(row.raw);
    if let Some(stored) = row.sha256
        && (!is_hex(stored, 64) || stored != digest.as_str())
    {
        return Err(reject("invalid_digest"));
    }
    let pos = cef_start(row.raw).ok_or(reject("missing_cef"))?;
    // The prefix is framing only. Keep horizontal padding and leave CEF's own
    // whitespace and escape rules to its parser.
    let prefix = text.get(..pos).ok_or(reject("missing_cef"))?;
    if prefix.chars().any(|c| c != '\t' && framing_control(c)) {
        return Err(reject("invalid_row"));
    }
    let parsed = cef::parse(text.get(pos..).ok_or(reject("missing_cef"))?)?;
    if let Some(stored) = row.canonical_json {
        check_stored_parse(stored, &parsed)?;
    }
    let class = parsed.device_event_class_id.as_str();
    if !is_class(class) {
        return Err(reject("invalid_class"));
    }
    let ext = &parsed.extension;
    let src = ip(ext.get("src"))?;
    let client = ip(ext.get("UNIFIsrcClientIp"))?;
    if let (Some(a), Some(b)) = (&src, &client)
        && a != b
    {
        return Err(reject("conflicting_source"));
    }
    let proto = ext.get("proto").map(|p| p.to_lowercase()).unwrap_or_default();
    let severity = parsed.source_severity.as_str();
    if !severity_ok(severity) {
        return Err(reject("unmapped_severity"));
    }
    let src_port = port(ext.get("spt"))?;
    let dst_ip = ip(ext.get("dst"))?;
    let dst_port = port(ext.get("dpt"))?;
    let observed_at = Value::from_f64(observed).ok_or(reject("invalid_time"))?;
    let mut occurrence = Map::new();
    occurrence.insert("stream".into(), site.stream.into());
    occurrence.insert("sequence".into(), Value::from(row.sequence));
    let mut m = Map::new();
    m.insert("schema_version".into(), Value::from(1));
    m.insert("observed_at".into(), observed_at);
    m.insert("collector_id".into(), "unifi-cef-receiver".into());
    m.insert("source_format".into(), "unifi-cef-v1".into());
    m.insert("source_digest".into(), digest.as_str().into());
    m.insert("provenance".into(), "source_filtered_udp_unverified".into());
    m.insert("identity_assurance".into(), "unresolved".into());
    m.insert("src_ip".into(), src.or(client).map_or(Value::Null, Value::from));
    m.insert("src_port".into(), src_port);
    m.insert("dst_ip".into(), dst_ip.map_or(Value::Null, Value::from));
    m.insert("dst_port".into(), dst_port);
    let transport = if matches!(proto.as_str(), "tcp" | "udp" | "icmp" | "icmpv6") { proto.as_str() } else { "unknown" };
    m.insert("transport".into(), transport.into());
    m.insert("detector_severity_raw".into(), severity.into());
    m.insert("limitations".into(), Value::Array(LIMITS.iter().map(|s| Value::from(*s)).collect()));
    m.insert("source_occurrence".into(), Value::Object(occurrence));
    let ips_dropped = match mapping {
        Mapping::V1 => {
            fixed(class, ips_signature_id(ext), &mut m);
            IpsDrops::default()
        }
        Mapping::V2 => fixed_v2(class, ext, &mut m),
    };
    let unnamed = (m.get("category").and_then(Value::as_str) == Some("unclassified")).then(|| unnamed_class(&parsed));
    let id = format!("evt-{}", digest_value(&Value::Object(m.clone())));
    m.insert("event_id".into(), id.into());
    let device = if options.device { device_reading(class, ext) } else { DeviceReading::default() };
    let ips_enforcement = (class == "200").then(|| ips_enforcement_reading(ext));
    Ok(Projected { event: native::validate_unifi(&Value::Object(m))?, ips_dropped, unnamed, device, ips_enforcement })
}

/// The context record of a written gateway event (`spudguard.gateway-event-context.v1`, see
/// `spud_ingest::event_context`), or `None` when there is nothing to say: a firewall block
/// (class 203) gets its direction by [`spud_ingest::event_context::reply_shape`] with the site's
/// declared service ports; a class the decoder does not name gets its title and key names. The
/// event itself is never changed.
pub fn context_record(event: &Map, unnamed: Option<&UnnamedClass>, site_ports: &[u16]) -> Option<Map> {
    use spud_ingest::event_context::{GATEWAY_EVENT_CONTEXT_SCHEMA, gateway_context_id, reply_shape};
    let event_id = event.get("event_id").and_then(Value::as_str)?;
    let class = event.get("signature_id").and_then(Value::as_str)?;
    let text = |k: &str| event.get(k).and_then(Value::as_str);
    let port = |k: &str| event.get(k).and_then(Value::as_i64).and_then(|p| u16::try_from(p).ok());
    let direction = (class == "203").then(|| {
        reply_shape(text("src_ip"), port("src_port"), text("dst_ip"), port("dst_port"), text("transport").unwrap_or(""), site_ports)
    });
    let unnamed = unnamed.filter(|u| u.title.is_some() || !u.extension_keys.is_empty());
    if direction.is_none() && unnamed.is_none() {
        return None;
    }
    let or_null = |v: Option<&str>| v.map_or(Value::Null, Value::from);
    let mut m = Map::new();
    m.insert("schema".into(), GATEWAY_EVENT_CONTEXT_SCHEMA.into());
    m.insert("id".into(), gateway_context_id(event_id).into());
    m.insert("event_id".into(), event_id.into());
    m.insert("class".into(), class.into());
    m.insert("direction".into(), or_null(direction.map(|d| d.0)));
    m.insert("direction_reason".into(), or_null(direction.map(|d| d.1)));
    m.insert("class_title".into(), or_null(unnamed.and_then(|u| u.title.as_deref())));
    let keys = unnamed
        .filter(|u| !u.extension_keys.is_empty())
        .map_or(Value::Null, |u| Value::Array(u.extension_keys.iter().map(|k| Value::from(k.as_str())).collect()));
    m.insert("extension_keys".into(), keys);
    Some(m)
}

/// How a device value is checked and cleaned before it goes into the device record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceRule {
    /// Six colon-separated hex pairs, written lowercase, not multicast, not all zero.
    Mac,
    /// Untrusted display text: 1 to [`MAX_DEVICE_NAME_CHARS`] characters, invisible ones replaced.
    Name,
    /// Untrusted display text, at most [`MAX_DEVICE_PORT_CHARS`].
    Port,
    /// Digits only, 0 to 4094.
    Vlan,
    /// Untrusted display text, at most [`MAX_DEVICE_BAND_CHARS`].
    Band,
}

/// Longest access point, switch or network name kept, in characters.
pub const MAX_DEVICE_NAME_CHARS: usize = 64;
/// Longest switch port text kept.
pub const MAX_DEVICE_PORT_CHARS: usize = 32;
/// Longest radio band text kept.
pub const MAX_DEVICE_BAND_CHARS: usize = 16;
/// The schema word of the optional device record.
pub const DEVICE_CONTEXT_SCHEMA: &str = "spudguard.gateway-device-context.v1";

/// Every member a device record may carry besides its four fixed ones, and its rule. "Now" is where
/// the client is attached after the event; "was" is where it was attached before it. They are never
/// merged.
pub const DEVICE_MEMBERS: [(&str, DeviceRule); 11] = [
    ("client_mac", DeviceRule::Mac),
    ("attached_now_name", DeviceRule::Name),
    ("attached_now_mac", DeviceRule::Mac),
    ("attached_now_port", DeviceRule::Port),
    ("was_attached_name", DeviceRule::Name),
    ("was_attached_mac", DeviceRule::Mac),
    ("was_attached_port", DeviceRule::Port),
    ("network", DeviceRule::Name),
    ("vlan", DeviceRule::Vlan),
    ("radio_band", DeviceRule::Band),
    ("was_radio_band", DeviceRule::Band),
];

/// Which message key gives which member, for which classes. **Only a class listed here is read, and
/// only the keys listed for it**: a field is never taken as the client's unless the class says which
/// endpoint it describes. The gateway's own device keys (`UNIFIdevice*`, which name the gateway that
/// reported, not a client), a firewall block's destination, and the client's alias or host name
/// (display text that sometimes holds an address) are deliberately absent.
///
/// The key names are the ones the gateway was seen to send for each class (counted over its stored
/// messages, names only). The role of each is the class's own: 400 to 404 are about the client
/// (connected: where it is now; disconnected: where it was; roamed: both), 200 and 203 name the
/// source as the client and often carry none. Anything not listed is unconfirmed and not read.
/// The member and the extension key it is read from.
pub type DeviceKey = (&'static str, &'static str);
pub const DEVICE_MAPS: &[(&[&str], &[DeviceKey])] = &[
    (
        &["400"],
        &[
            ("client_mac", "UNIFIclientMac"),
            ("attached_now_name", "UNIFIconnectedToDeviceName"),
            ("attached_now_mac", "UNIFIconnectedToDeviceMac"),
            ("network", "UNIFInetworkName"),
            ("vlan", "UNIFInetworkVlan"),
            ("radio_band", "UNIFIwifiBand"),
        ],
    ),
    (
        &["401"],
        &[
            ("client_mac", "UNIFIclientMac"),
            ("was_attached_name", "UNIFIlastConnectedToDeviceName"),
            ("was_attached_mac", "UNIFIlastConnectedToDeviceMac"),
            ("network", "UNIFInetworkName"),
            ("vlan", "UNIFInetworkVlan"),
            ("was_radio_band", "UNIFIwifiBand"),
        ],
    ),
    (
        &["402"],
        &[
            ("client_mac", "UNIFIclientMac"),
            ("attached_now_name", "UNIFIconnectedToDeviceName"),
            ("attached_now_mac", "UNIFIconnectedToDeviceMac"),
            ("was_attached_name", "UNIFIlastConnectedToDeviceName"),
            ("was_attached_mac", "UNIFIlastConnectedToDeviceMac"),
            ("radio_band", "UNIFIwifiBand"),
            ("was_radio_band", "UNIFIlastConnectedToWiFiBand"),
        ],
    ),
    (
        &["403"],
        &[
            ("client_mac", "UNIFIclientMac"),
            ("attached_now_name", "UNIFIconnectedToDeviceName"),
            ("attached_now_mac", "UNIFIconnectedToDeviceMac"),
            ("attached_now_port", "UNIFIconnectedToDevicePort"),
            ("network", "UNIFInetworkName"),
            ("vlan", "UNIFInetworkVlan"),
        ],
    ),
    (
        &["404"],
        &[
            ("client_mac", "UNIFIclientMac"),
            ("was_attached_name", "UNIFIlastConnectedToDeviceName"),
            ("was_attached_mac", "UNIFIlastConnectedToDeviceMac"),
            ("was_attached_port", "UNIFIlastConnectedToDevicePort"),
            ("network", "UNIFInetworkName"),
            ("vlan", "UNIFInetworkVlan"),
        ],
    ),
    // The source is the client, and often absent. The destination is never read.
    (&["200", "203"], &[("client_mac", "UNIFIsrcClientMac")]),
];

/// The map for `class`, if the class says which endpoint is the client.
pub fn device_map(class: &str) -> Option<&'static [(&'static str, &'static str)]> {
    DEVICE_MAPS.iter().find(|(classes, _)| classes.contains(&class)).map(|(_, keys)| *keys)
}

/// What the message said about one key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyOutcome {
    Absent,
    Present,
    Refused,
}

/// What the message said about a device, as the message itself says it. Every member is absent
/// unless the message carried it and it passed its rule; all of it is the gateway's claim, never
/// authenticated identity.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceIdentity {
    fields: std::collections::BTreeMap<&'static str, String>,
}

impl DeviceIdentity {
    /// Whether the message named nothing usable about a device.
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }
    /// A member by its record name (see [`DEVICE_MEMBERS`]).
    pub fn get(&self, member: &str) -> Option<&str> {
        self.fields.get(member).map(String::as_str)
    }
}

/// The device reading of one message: the facts, and per key what became of it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceReading {
    pub identity: DeviceIdentity,
    /// The class has a map in [`DEVICE_MAPS`] (so its keys were looked for).
    pub mapped: bool,
    /// Each key looked for, with its outcome, in the map's order.
    pub keys: Vec<(&'static str, KeyOutcome)>,
    /// Values kept with invisible characters replaced or cut.
    pub cleaned: u64,
}

fn check_device_value(rule: DeviceRule, raw: &str) -> Option<(String, bool)> {
    let max = match rule {
        DeviceRule::Mac => return crate::inventory::mac(raw).map(|m| (m, false)),
        DeviceRule::Vlan => {
            let ok = !raw.is_empty() && raw.len() <= 4 && raw.bytes().all(|b| b.is_ascii_digit());
            return (ok && raw.parse::<u16>().is_ok_and(|v| v <= 4094) && (raw == "0" || !raw.starts_with('0')))
                .then(|| (raw.to_owned(), false));
        }
        DeviceRule::Name => MAX_DEVICE_NAME_CHARS,
        DeviceRule::Port => MAX_DEVICE_PORT_CHARS,
        DeviceRule::Band => MAX_DEVICE_BAND_CHARS,
    };
    if raw.trim().is_empty() {
        return None;
    }
    let cleaned = crate::device_text::clean(raw, max);
    let changed = cleaned != raw;
    Some((cleaned, changed))
}

/// Read the device facts of a message of `class` from its parsed extension. Nothing else is read.
/// An empty value is the same as an absent one.
pub fn device_reading(class: &str, ext: &std::collections::BTreeMap<String, String>) -> DeviceReading {
    let Some(map) = device_map(class) else { return DeviceReading::default() };
    let mut out = DeviceReading { mapped: true, ..Default::default() };
    for (member, key) in map {
        let Some(rule) = DEVICE_MEMBERS.iter().find(|(m, _)| m == member).map(|(_, r)| *r) else { continue };
        let outcome = match ext.get(*key).filter(|v| !v.is_empty()) {
            None => KeyOutcome::Absent,
            Some(raw) => match check_device_value(rule, raw) {
                None => KeyOutcome::Refused,
                Some((value, changed)) => {
                    out.cleaned += u64::from(changed);
                    out.identity.fields.insert(member, value);
                    KeyOutcome::Present
                }
            },
        };
        out.keys.push((key, outcome));
    }
    out
}

/// The id of the device record of `event_id`.
pub fn device_record_id(event_id: &str) -> String {
    format!("gdv-{}", sha256_hex(format!("{DEVICE_CONTEXT_SCHEMA}\n{event_id}").as_bytes()))
}

/// The optional device record of a written gateway event (`spudguard.gateway-device-context.v1`),
/// or `None` when the message named nothing usable about a device. It is a separate record beside
/// the event: the event itself is never changed. Members: `schema`, `id`, `event_id`, `class`, then
/// only those of [`DEVICE_MEMBERS`] the message carried.
pub fn device_record(event: &Map, device: &DeviceIdentity) -> Option<Map> {
    if device.is_empty() {
        return None;
    }
    let event_id = event.get("event_id").and_then(Value::as_str)?;
    let class = event.get("signature_id").and_then(Value::as_str)?;
    let mut m = Map::new();
    m.insert("schema".into(), DEVICE_CONTEXT_SCHEMA.into());
    m.insert("id".into(), device_record_id(event_id).into());
    m.insert("event_id".into(), event_id.into());
    m.insert("class".into(), class.into());
    for (member, value) in &device.fields {
        m.insert((*member).into(), value.as_str().into());
    }
    Some(m)
}

/// Whether a device record is exactly what [`device_record`] writes: the fixed members, a known
/// id, at least one device member, and every device member known and within its rule.
pub fn device_record_ok(m: &Map) -> bool {
    let text = |k: &str| m.get(k).and_then(Value::as_str);
    let (Some(event_id), Some(class)) = (text("event_id"), text("class")) else { return false };
    let Some(map) = device_map(class) else { return false };
    let event_ok = event_id.strip_prefix("evt-").is_some_and(|h| is_hex(h, 64));
    let members = m.keys().filter(|k| !matches!(k.as_str(), "schema" | "id" | "event_id" | "class")).count();
    let each_ok = DEVICE_MEMBERS.iter().all(|(member, rule)| {
        m.get(*member).is_none_or(|v| {
            map.iter().any(|(allowed, _)| allowed == member) && v.as_str().is_some_and(|s| match rule {
                DeviceRule::Mac | DeviceRule::Vlan => check_device_value(*rule, s).is_some_and(|(c, _)| c == s),
                DeviceRule::Name | DeviceRule::Port | DeviceRule::Band => {
                    let max = match rule {
                        DeviceRule::Name => MAX_DEVICE_NAME_CHARS,
                        DeviceRule::Port => MAX_DEVICE_PORT_CHARS,
                        _ => MAX_DEVICE_BAND_CHARS,
                    };
                    !s.is_empty() && !s.trim().is_empty() && s.chars().count() <= max && !s.chars().any(crate::device_text::invisible)
                }
            })
        })
    });
    let present = DEVICE_MEMBERS.iter().filter(|(member, _)| m.contains_key(*member)).count();
    m.len() == 4 + present
        && members == present
        && present > 0
        && text("schema") == Some(DEVICE_CONTEXT_SCHEMA)
        && text("id") == Some(device_record_id(event_id).as_str())
        && event_ok
        && is_class(class)
        && each_ok
}

/// The schema word of the optional class-200 IPS enforcement context record.
pub const IPS_CONTEXT_SCHEMA: &str = "spudguard.gateway-ips-context.v1";

/// Keys checked for the gateway's reported IPS enforcement action.
pub const IPS_ACTION_KEYS: [&str; 3] = ["act", "UNIFIipsAction", "UNIFIaction"];
/// Keys checked (in priority order) for the destination client hardware address on class-200 events.
pub const IPS_DST_MAC_KEYS: [&str; 2] = ["UNIFIdstClientMac", "dmac"];
/// Keys checked (in priority order) for the source network/zone label on class-200 events.
pub const IPS_SRC_ZONE_KEYS: [&str; 2] = ["UNIFIsrcZone", "UNIFIsrcNetworkName"];
/// Keys checked (in priority order) for the destination network/zone label on class-200 events.
pub const IPS_DST_ZONE_KEYS: [&str; 2] = ["UNIFIdstZone", "UNIFIdstNetworkName"];

/// Bounded enforcement action, destination MAC, zones and key names extracted from a class-200
/// IPS CEF extension.
///
/// Carried in a separate companion record ([`ips_context_record`]) so the wire `unifi-cef-v1`
/// event and `spudguard.gateway-event-context.v1` stay byte-for-byte compatible. Every field is
/// the gateway's unverified claim; absent, unrecognized or conflicting action words stay `None`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpsEnforcementReading {
    /// Parsed enforcement action: `"blocked"` or `"detected"`, or `None` when absent/unrecognized.
    pub action: Option<&'static str>,
    /// Destination client MAC (lowercase unicast non-zero), when carried and valid.
    pub dst_mac: Option<String>,
    /// Source zone/network label cleaned under [`DeviceRule::Name`], when carried.
    pub src_zone: Option<String>,
    /// Destination zone/network label cleaned under [`DeviceRule::Name`], when carried.
    pub dst_zone: Option<String>,
    /// Extension key names carried by the class-200 message (never their values), sorted and
    /// distinct, bounded by `spud_ingest::event_context::MAX_EXTENSION_KEYS`.
    pub extension_keys: Vec<String>,
    /// Extension key names refused by `extension_key_ok` or dropped beyond the bound.
    pub keys_dropped: u64,
}

impl IpsEnforcementReading {
    /// Whether the message carried no usable enforcement, MAC, zone or key-name facts.
    pub fn is_empty(&self) -> bool {
        self.action.is_none()
            && self.dst_mac.is_none()
            && self.src_zone.is_none()
            && self.dst_zone.is_none()
            && self.extension_keys.is_empty()
    }
}

fn parse_ips_action(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 32 || !trimmed.is_ascii() {
        return None;
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "blocked" | "block" | "dropped" | "drop" | "prevented" | "prevent" | "reject" | "rejected" => Some("blocked"),
        "alert" | "alerted" | "detect" | "detected" | "allow" | "allowed" | "notify" | "notified" | "log" | "logged" => {
            Some("detected")
        }
        _ => None,
    }
}

/// Read bounded enforcement action, destination MAC, source/destination zones and extension key
/// names from a class-200 IPS CEF extension. Fails closed to `None` on unrecognized or conflicting
/// action values and never copies arbitrary key values into `extension_keys`.
pub fn ips_enforcement_reading(ext: &std::collections::BTreeMap<String, String>) -> IpsEnforcementReading {
    use spud_ingest::event_context::{MAX_EXTENSION_KEYS, extension_key_ok};

    let mut action: Option<&'static str> = None;
    let mut conflict = false;
    for key in IPS_ACTION_KEYS {
        if let Some(raw) = ext.get(key).filter(|v| !v.trim().is_empty())
            && let Some(parsed) = parse_ips_action(raw)
        {
            match action {
                None => action = Some(parsed),
                Some(prev) if prev == parsed => {}
                Some(_) => {
                    conflict = true;
                    break;
                }
            }
        }
    }
    if conflict {
        action = None;
    }

    let dst_mac = IPS_DST_MAC_KEYS
        .iter()
        .find_map(|k| ext.get(*k).filter(|v| !v.is_empty()).and_then(|v| check_device_value(DeviceRule::Mac, v)))
        .map(|(v, _)| v);
    let src_zone = IPS_SRC_ZONE_KEYS
        .iter()
        .find_map(|k| ext.get(*k).filter(|v| !v.trim().is_empty()).and_then(|v| check_device_value(DeviceRule::Name, v)))
        .map(|(v, _)| v);
    let dst_zone = IPS_DST_ZONE_KEYS
        .iter()
        .find_map(|k| ext.get(*k).filter(|v| !v.trim().is_empty()).and_then(|v| check_device_value(DeviceRule::Name, v)))
        .map(|(v, _)| v);

    let mut extension_keys = Vec::new();
    let mut keys_dropped = 0u64;
    for key in ext.keys() {
        if extension_key_ok(key) && extension_keys.len() < MAX_EXTENSION_KEYS {
            extension_keys.push(key.clone());
        } else {
            keys_dropped += 1;
        }
    }

    IpsEnforcementReading { action, dst_mac, src_zone, dst_zone, extension_keys, keys_dropped }
}

/// The deterministic id of the IPS enforcement context record for `event_id`.
pub fn ips_context_record_id(event_id: &str) -> String {
    format!("gic-{}", sha256_hex(format!("{IPS_CONTEXT_SCHEMA}\n{event_id}").as_bytes()))
}

/// Build the companion class-200 IPS context record (`spudguard.gateway-ips-context.v1`), or
/// `None` for non-200 events or empty readings. The `unifi-cef-v1` event itself is never mutated.
pub fn ips_context_record(event: &Map, reading: &IpsEnforcementReading) -> Option<Map> {
    if reading.is_empty() {
        return None;
    }
    let event_id = event.get("event_id").and_then(Value::as_str)?;
    let class = event.get("signature_id").and_then(Value::as_str)?;
    if class != "200" {
        return None;
    }
    let or_null = |v: Option<&str>| v.map_or(Value::Null, Value::from);
    let mut m = Map::new();
    m.insert("schema".into(), IPS_CONTEXT_SCHEMA.into());
    m.insert("id".into(), ips_context_record_id(event_id).into());
    m.insert("event_id".into(), event_id.into());
    m.insert("class".into(), class.into());
    m.insert("ips_action".into(), or_null(reading.action));
    m.insert("dst_mac".into(), or_null(reading.dst_mac.as_deref()));
    m.insert("src_zone".into(), or_null(reading.src_zone.as_deref()));
    m.insert("dst_zone".into(), or_null(reading.dst_zone.as_deref()));
    let keys = if reading.extension_keys.is_empty() {
        Value::Null
    } else {
        Value::Array(reading.extension_keys.iter().map(|k| Value::from(k.as_str())).collect())
    };
    m.insert("extension_keys".into(), keys);
    Some(m)
}

/// Validate that `m` is an exact [`ips_context_record`] matching [`IPS_CONTEXT_SCHEMA`].
pub fn ips_context_record_ok(m: &Map) -> bool {
    use spud_ingest::event_context::{MAX_EXTENSION_KEYS, extension_key_ok};

    const KEYS: [&str; 9] =
        ["schema", "id", "event_id", "class", "ips_action", "dst_mac", "src_zone", "dst_zone", "extension_keys"];
    if m.len() != KEYS.len() || !KEYS.iter().all(|k| m.contains_key(*k)) {
        return false;
    }
    let text = |k: &str| m.get(k).and_then(Value::as_str);
    let (Some(event_id), Some(class)) = (text("event_id"), text("class")) else { return false };
    let event_ok = event_id.strip_prefix("evt-").is_some_and(|h| is_hex(h, 64));
    if !event_ok
        || class != "200"
        || text("schema") != Some(IPS_CONTEXT_SCHEMA)
        || text("id") != Some(ips_context_record_id(event_id).as_str())
    {
        return false;
    }
    let action_ok = match m.get("ips_action") {
        Some(Value::Null) => true,
        Some(Value::String(s)) => matches!(s.as_str(), "blocked" | "detected"),
        _ => false,
    };
    let mac_ok = match m.get("dst_mac") {
        Some(Value::Null) => true,
        Some(Value::String(s)) => check_device_value(DeviceRule::Mac, s).is_some_and(|(c, _)| c == *s),
        _ => false,
    };
    let zone_ok = |k: &str| match m.get(k) {
        Some(Value::Null) => true,
        Some(Value::String(s)) => {
            !s.is_empty()
                && !s.trim().is_empty()
                && s.chars().count() <= MAX_DEVICE_NAME_CHARS
                && !s.chars().any(crate::device_text::invisible)
        }
        _ => false,
    };
    let keys_ok = match m.get("extension_keys") {
        Some(Value::Null) => true,
        Some(Value::Array(arr)) => {
            !arr.is_empty()
                && arr.len() <= MAX_EXTENSION_KEYS
                && arr.iter().all(|v| v.as_str().is_some_and(extension_key_ok))
                && arr.windows(2).all(|w| {
                    matches!((w.first().and_then(Value::as_str), w.get(1).and_then(Value::as_str)), (Some(a), Some(b)) if a < b)
                })
        }
        _ => false,
    };
    let any_present = ["ips_action", "dst_mac", "src_zone", "dst_zone", "extension_keys"]
        .iter()
        .any(|k| !matches!(m.get(*k), None | Some(Value::Null)));
    action_ok && mac_ok && zone_ok("src_zone") && zone_ok("dst_zone") && keys_ok && any_present
}

/// Every refusal code [`project`] can return besides [`cef::CODES`] and the manager validator's.
pub const CODES: &[&str] = &[
    "invalid_occurrence",
    "invalid_source_or_time",
    "missing_timezone",
    "invalid_received_at",
    "invalid_raw",
    "invalid_row",
    "invalid_digest",
    "missing_cef",
    "invalid_canonical",
    "duplicate_key",
    "canonical_mismatch",
    "invalid_class",
    "invalid_ip",
    "conflicting_source",
    "unmapped_severity",
    "invalid_port",
    "invalid_time",
];

/// Format a receive time the way the earlier Python receiver writes it (`datetime.isoformat()` in UTC):
/// `YYYY-MM-DDTHH:MM:SS[.ffffff]+00:00`, the fraction omitted when it is zero.
pub fn format_received_at(unix_micros: i64) -> String {
    let secs = unix_micros.div_euclid(1_000_000);
    let micros = unix_micros.rem_euclid(1_000_000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, mo, d) = civil_from_days(days);
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    if micros == 0 {
        format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}+00:00")
    } else {
        format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{micros:06}+00:00")
    }
}

/// Days since 1970-01-01 to a proleptic Gregorian date (Howard Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receive_times_round_trip() {
        assert_eq!(format_received_at(1_767_225_600_000_000), "2026-01-01T00:00:00+00:00");
        assert_eq!(format_received_at(1_767_225_600_500_000), "2026-01-01T00:00:00.500000+00:00");
        assert_eq!(format_received_at(951_782_400_000_000), "2000-02-29T00:00:00+00:00");
        for t in [0i64, 1, 999_999, 1_767_225_600_123_456, 4_102_444_799_999_999] {
            let back = received_time(&format_received_at(t)).unwrap();
            assert_eq!(back, t as f64 / 1e6);
        }
    }

    #[test]
    fn cef_offset_window() {
        let mut raw = vec![b' '; 1024];
        raw.extend_from_slice(b"CEF:");
        assert_eq!(cef_start(&raw), Some(1024));
        raw.insert(0, b' ');
        assert_eq!(cef_start(&raw), None);
    }

    fn ext(pairs: &[(&str, &str)]) -> std::collections::BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect()
    }

    fn member<'a>(r: &'a DeviceReading, m: &str) -> Option<&'a str> {
        r.identity.get(m)
    }

    #[test]
    fn a_class_says_which_keys_describe_the_client_and_nothing_else_is_read() {
        // 400: attached now; 401: was attached; 402: both, apart.
        let r = device_reading("400", &ext(&[
            ("UNIFIclientMac", "02:00:00:AA:BB:0C"),
            ("UNIFIconnectedToDeviceName", "AP Hall A"),
            ("UNIFIconnectedToDeviceMac", "02:00:00:00:00:a1"),
            ("UNIFInetworkName", "Guests"),
            ("UNIFInetworkVlan", "20"),
            ("UNIFIwifiBand", "5GHz"),
            // Display text and other roles are never read.
            ("UNIFIclientAlias", "02:00:00:aa:bb:0c"),
            ("UNIFIclientHostname", "host-a"),
            ("UNIFIlastConnectedToDeviceName", "AP Old"),
        ]));
        assert!(r.mapped && r.cleaned == 0);
        assert_eq!(member(&r, "client_mac"), Some("02:00:00:aa:bb:0c"));
        assert_eq!((member(&r, "attached_now_name"), member(&r, "attached_now_mac")), (Some("AP Hall A"), Some("02:00:00:00:00:a1")));
        assert_eq!((member(&r, "network"), member(&r, "vlan"), member(&r, "radio_band")), (Some("Guests"), Some("20"), Some("5GHz")));
        assert!(member(&r, "was_attached_name").is_none());
        let r = device_reading("401", &ext(&[("UNIFIclientMac", "02:00:00:aa:bb:0c"), ("UNIFIlastConnectedToDeviceName", "AP Old"), ("UNIFIconnectedToDeviceName", "AP New")]));
        assert_eq!((member(&r, "was_attached_name"), member(&r, "attached_now_name")), (Some("AP Old"), None));
        let r = device_reading("402", &ext(&[
            ("UNIFIclientMac", "02:00:00:aa:bb:0c"),
            ("UNIFIconnectedToDeviceName", "AP New"),
            ("UNIFIlastConnectedToDeviceName", "AP Old"),
            ("UNIFIwifiBand", "5GHz"),
            ("UNIFIlastConnectedToWiFiBand", "2.4GHz"),
            ("UNIFInetworkName", "Not In This Class"),
        ]));
        assert_eq!((member(&r, "attached_now_name"), member(&r, "was_attached_name")), (Some("AP New"), Some("AP Old")));
        assert_eq!((member(&r, "radio_band"), member(&r, "was_radio_band"), member(&r, "network")), (Some("5GHz"), Some("2.4GHz"), None));
        // Wired: the port.
        let r = device_reading("403", &ext(&[("UNIFIconnectedToDevicePort", "7")]));
        assert_eq!(member(&r, "attached_now_port"), Some("7"));
        let r = device_reading("404", &ext(&[("UNIFIlastConnectedToDevicePort", "9")]));
        assert_eq!(member(&r, "was_attached_port"), Some("9"));
        // Firewall block and detection: the source is the client; the destination and the gateway's own
        // device keys are never the client's.
        for class in ["200", "203"] {
            let r = device_reading(class, &ext(&[
                ("UNIFIsrcClientMac", "02:00:00:aa:bb:0c"),
                ("UNIFIdstDeviceMac", "02:00:00:00:00:b2"),
                ("UNIFIdeviceMac", "02:00:00:00:00:b3"),
                ("UNIFIdeviceName", "Gateway A"),
                ("UNIFIclientMac", "02:00:00:00:00:b4"),
            ]));
            assert_eq!(member(&r, "client_mac"), Some("02:00:00:aa:bb:0c"), "{class}");
            assert_eq!(r.keys, [("UNIFIsrcClientMac", KeyOutcome::Present)]);
        }
        // A class that does not say which endpoint is the client is not read at all.
        for class in ["510", "576", "544", "107", "999"] {
            let r = device_reading(class, &ext(&[("UNIFIdeviceMac", "02:00:00:00:00:b3"), ("UNIFIclientMac", "02:00:00:aa:bb:0c")]));
            assert!(!r.mapped && r.identity.is_empty() && r.keys.is_empty(), "{class}");
        }
        // Every member of every map is a known member.
        for (_, keys) in DEVICE_MAPS {
            assert!(keys.iter().all(|(m, _)| DEVICE_MEMBERS.iter().any(|(k, _)| k == m)));
        }
    }

    #[test]
    fn absent_refused_and_over_long_values_are_told_apart() {
        let r = device_reading("403", &ext(&[]));
        assert!(r.identity.is_empty() && r.keys.iter().all(|(_, o)| *o == KeyOutcome::Absent) && r.keys.len() == 6);
        // An empty value is an absent one.
        let r = device_reading("403", &ext(&[("UNIFIclientMac", ""), ("UNIFInetworkName", "")]));
        assert!(r.identity.is_empty() && r.keys.iter().all(|(_, o)| *o == KeyOutcome::Absent));
        for bad in ["02:00:00:aa:bb", "02-00-00-aa-bb-0c", "0200.00aa.bb0c", "gg:00:00:aa:bb:0c", "02:00:00:aa:bb:0c ", "0"] {
            let r = device_reading("403", &ext(&[("UNIFIclientMac", bad)]));
            assert!(r.identity.get("client_mac").is_none() && r.keys[0] == ("UNIFIclientMac", KeyOutcome::Refused), "{bad}");
        }
        // Multicast and all-zero are refused too, built from their parts.
        for first in ["01", "03"] {
            let bad = format!("{first}:00:00:00:00:01");
            assert_eq!(device_reading("403", &ext(&[("UNIFIclientMac", &bad)])).keys[0].1, KeyOutcome::Refused, "{bad}");
        }
        assert_eq!(device_reading("403", &ext(&[("UNIFIclientMac", &["00"; 6].join(":"))])).keys[0].1, KeyOutcome::Refused);
        for bad in ["4095", "-1", "x", "020", " 2", "99999"] {
            let r = device_reading("403", &ext(&[("UNIFInetworkVlan", bad)]));
            assert_eq!(r.keys.iter().find(|(k, _)| *k == "UNIFInetworkVlan").unwrap().1, KeyOutcome::Refused, "{bad}");
        }
        let r = device_reading("403", &ext(&[("UNIFInetworkVlan", "4094"), ("UNIFInetworkName", "  \t")]));
        assert_eq!(member(&r, "vlan"), Some("4094"));
        assert_eq!(r.keys.iter().find(|(k, _)| *k == "UNIFInetworkName").unwrap().1, KeyOutcome::Refused);
        // Invisible characters replaced, an over-long name cut and marked.
        let r = device_reading("403", &ext(&[
            ("UNIFIconnectedToDeviceName", "AP\u{202E}One"),
            ("UNIFInetworkName", &"n".repeat(100)),
            ("UNIFIconnectedToDevicePort", &"7".repeat(33)),
        ]));
        assert_eq!(member(&r, "attached_now_name"), Some("AP\u{FFFD}One"));
        assert_eq!(member(&r, "network").map(|n| n.chars().count()), Some(MAX_DEVICE_NAME_CHARS));
        assert!(member(&r, "network").is_some_and(|n| n.ends_with('\u{FFFD}')));
        assert_eq!(member(&r, "attached_now_port").map(|n| n.chars().count()), Some(MAX_DEVICE_PORT_CHARS));
        assert_eq!(r.cleaned, 3);
    }

    fn raw(class: &str, extra: &str) -> Vec<u8> {
        format!("CEF:0|Ubiquiti|UniFi Network|1|{class}|Event|5|src=192.0.2.5 dst=198.51.100.2 spt=40000 dpt=443 proto=TCP {extra}").into_bytes()
    }

    fn project_raw(raw: &[u8], mapping: Mapping, device: bool) -> Projected {
        let allowed = ["192.0.2.10".to_owned()];
        let site = Site { stream: "11111111111111111111111111111111", allowed_sources: &allowed };
        let row = Received { sequence: 1, received_at: "2026-01-01T00:00:00+00:00", source_ip: "192.0.2.10", raw, sha256: None, canonical_json: None };
        project_with(&row, &site, mapping, Options { device }).unwrap()
    }

    #[test]
    fn nothing_is_extracted_unless_asked_and_the_event_never_carries_the_device() {
        let with = raw("403", "UNIFIclientMac=02:00:00:aa:bb:0c UNIFIconnectedToDeviceName=AP-Hall-A UNIFInetworkName=Guests");
        for mapping in [Mapping::V1, Mapping::V2] {
            // Off (the default): the same event, and no reading at all.
            let off = project_raw(&with, mapping, false);
            assert_eq!(off.device, DeviceReading::default());
            let default = {
                let allowed = ["192.0.2.10".to_owned()];
                let site = Site { stream: "11111111111111111111111111111111", allowed_sources: &allowed };
                let row = Received { sequence: 1, received_at: "2026-01-01T00:00:00+00:00", source_ip: "192.0.2.10", raw: &with, sha256: None, canonical_json: None };
                project_as(&row, &site, mapping).unwrap()
            };
            assert_eq!(default, off);
            // On: the event is byte for byte the same.
            let on = project_raw(&with, mapping, true);
            assert_eq!(on.event, off.event);
            assert_eq!(canonical::to_vec(&Value::Object(on.event.clone())), canonical::to_vec(&Value::Object(off.event.clone())));
            assert!(native::validate_unifi(&Value::Object(on.event.clone())).is_ok());
            for k in ["client_mac", "attached_now_name", "network", "device"] {
                assert!(!on.event.contains_key(k), "{k}");
            }
            assert_eq!(member(&on.device, "client_mac"), Some("02:00:00:aa:bb:0c"));
            // Putting a device key into the event is refused by the manager's validator, which is why
            // the facts travel in their own record.
            let mut bad = on.event.clone();
            bad.insert("client_mac".into(), "02:00:00:aa:bb:0c".into());
            assert!(native::validate_unifi(&Value::Object(bad)).is_err());
        }
        // A message of a mapped class that names nothing gives an empty identity and no record.
        let p = project_raw(&raw("403", ""), Mapping::V2, true);
        assert!(p.device.mapped && p.device.identity.is_empty() && device_record(&p.event, &p.device.identity).is_none());
    }

    #[test]
    fn the_device_record_holds_only_what_was_named_and_checks_itself() {
        let p = project_raw(&raw("402", "UNIFIclientMac=02:00:00:aa:bb:0c UNIFIconnectedToDeviceName=AP-New UNIFIlastConnectedToDeviceName=AP-Old"), Mapping::V2, true);
        let r = device_record(&p.event, &p.device.identity).unwrap();
        assert!(device_record_ok(&r));
        let keys: Vec<&str> = r.keys().map(String::as_str).collect();
        assert_eq!(keys, ["attached_now_name", "class", "client_mac", "event_id", "id", "schema", "was_attached_name"]);
        assert_eq!(r.get("event_id"), p.event.get("event_id"));
        let mutate = |f: &dyn Fn(&mut Map)| {
            let mut m = r.clone();
            f(&mut m);
            device_record_ok(&m)
        };
        assert!(!mutate(&|m| { m.insert("extra".into(), "x".into()); }));
        assert!(!mutate(&|m| { m.insert("network".into(), "".into()); }));
        assert!(!mutate(&|m| { m.insert("client_mac".into(), "02:00:00:AA:BB:0C".into()); }));
        assert!(!mutate(&|m| { m.insert("network".into(), "a\u{202E}b".into()); }));
        assert!(!mutate(&|m| { m.insert("attached_now_port".into(), "7".into()); }));
        assert!(!mutate(&|m| { m.insert("radio_band".into(), "b".repeat(17).into()); }));
        assert!(!mutate(&|m| { m.insert("vlan".into(), "5000".into()); }));
        assert!(!mutate(&|m| { m.insert("id".into(), "gdv-x".into()); }));
        assert!(!mutate(&|m| { m.insert("class".into(), "510".into()); }));
        assert!(!mutate(&|m| { for k in ["client_mac", "attached_now_name", "was_attached_name"] { m.remove(k); } }));
        assert!(!mutate(&|m| { m.insert("schema".into(), "other".into()); }));
    }

    #[test]
    fn routine_client_lifecycle_classes_are_retention_only_and_security_classes_are_not() {
        for class in ["400", "401", "402", "403", "404", "545", "546", "548", "549"] {
            assert!(retention_only(class), "{class}");
        }
        for class in ["107", "200", "203", "510", "520", "521", "544", "547", "575", "576", "578", "999"] {
            assert!(!retention_only(class), "{class}");
        }
        for (class, extra) in [
            ("400", "UNIFIclientMac=02:00:00:aa:bb:01 UNIFIconnectedToDeviceName=AP-A UNIFIwifiBand=5GHz"),
            ("401", "UNIFIclientMac=02:00:00:aa:bb:02 UNIFIlastConnectedToDeviceName=AP-A UNIFIwifiBand=5GHz"),
            ("402", "UNIFIclientMac=02:00:00:aa:bb:03 UNIFIconnectedToDeviceName=AP-B UNIFIlastConnectedToDeviceName=AP-A"),
            ("403", "UNIFIclientMac=02:00:00:aa:bb:04 UNIFIconnectedToDeviceName=Switch-A UNIFIconnectedToDevicePort=4"),
            ("404", "UNIFIclientMac=02:00:00:aa:bb:05 UNIFIlastConnectedToDeviceName=Switch-A UNIFIlastConnectedToDevicePort=4"),
        ] {
            for mapping in [Mapping::V1, Mapping::V2] {
                let p = project_raw(&raw(class, extra), mapping, true);
                assert_eq!(
                    p.event.get("detector_severity").and_then(Value::as_str),
                    Some(native::unifi_v2_fixed(class).3),
                    "{class} {mapping:?}"
                );
                let rec = device_record(&p.event, &p.device.identity).unwrap();
                assert!(device_record_ok(&rec), "{class} {mapping:?}");
                assert_eq!(rec.get("class").and_then(Value::as_str), Some(class));
                assert_eq!(rec.get("event_id"), p.event.get("event_id"));
            }
            assert_eq!(
                project_raw(&raw(class, extra), Mapping::V2, false).event.get("detector_severity").and_then(Value::as_str),
                Some(native::unifi_v2_fixed(class).3)
            );
        }
        for class in ["200", "203"] {
            for mapping in [Mapping::V1, Mapping::V2] {
                let p = project_raw(&raw(class, "UNIFIsrcClientMac=02:00:00:aa:bb:09"), mapping, true);
                assert_eq!(p.event.get("detector_severity").and_then(Value::as_str), Some("medium"), "{class}");
                let rec = device_record(&p.event, &p.device.identity).unwrap();
                assert!(device_record_ok(&rec), "{class}");
            }
        }
    }

    #[test]
    fn ips_enforcement_reading_parses_blocked_detected_zones_mac_and_keys() {
        let blocked = ips_enforcement_reading(&ext(&[
            ("act", "Blocked"),
            ("UNIFIdstClientMac", "02:00:00:AA:BB:11"),
            ("UNIFIsrcZone", "External"),
            ("UNIFIdstZone", "Example DMZ"),
            ("UNIFIipsSignatureId", "2403496"),
        ]));
        assert_eq!(blocked.action, Some("blocked"));
        assert_eq!(blocked.dst_mac.as_deref(), Some("02:00:00:aa:bb:11"));
        assert_eq!(blocked.src_zone.as_deref(), Some("External"));
        assert_eq!(blocked.dst_zone.as_deref(), Some("Example DMZ"));
        assert_eq!(
            blocked.extension_keys,
            vec!["UNIFIdstClientMac", "UNIFIdstZone", "UNIFIipsSignatureId", "UNIFIsrcZone", "act"]
        );
        assert_eq!(blocked.keys_dropped, 0);

        let detected = ips_enforcement_reading(&ext(&[
            ("UNIFIipsAction", "alert"),
            ("dmac", "02:00:00:aa:bb:33"),
            ("UNIFIdstNetworkName", "Game\u{202E}DMZ"),
        ]));
        assert_eq!(detected.action, Some("detected"));
        assert_eq!(detected.dst_mac.as_deref(), Some("02:00:00:aa:bb:33"));
        assert_eq!(detected.dst_zone.as_deref(), Some("Game\u{FFFD}DMZ"));

        // Conflicting action words fail closed to None.
        let conflict = ips_enforcement_reading(&ext(&[("act", "blocked"), ("UNIFIipsAction", "alert")]));
        assert_eq!(conflict.action, None);

        // Unrecognized action and multicast MAC are refused cleanly (built dynamically like above).
        let mcast = format!("{}:00:00:00:00:01", "01");
        let bad = ips_enforcement_reading(&ext(&[("act", "mystery"), ("dmac", &mcast)]));
        assert_eq!(bad.action, None);
        assert_eq!(bad.dst_mac, None);
    }

    #[test]
    fn ips_context_record_leaves_unifi_event_unchanged_and_validates_strictly() {
        let with_ips = raw(
            "200",
            "act=blocked UNIFIdstClientMac=02:00:00:aa:bb:22 UNIFIsrcZone=External UNIFIdstZone=ExampleDMZ UNIFIipsSignatureId=2403496",
        );
        let p = project_raw(&with_ips, Mapping::V2, false);
        assert!(native::validate_unifi(&Value::Object(p.event.clone())).is_ok());
        // Wire event still holds no extra keys from the companion IPS context.
        for k in ["ips_action", "dst_mac", "src_zone", "dst_zone", "extension_keys"] {
            assert!(!p.event.contains_key(k), "{k}");
        }
        let reading = p.ips_enforcement.as_ref().unwrap();
        assert_eq!(reading.action, Some("blocked"));
        let rec = ips_context_record(&p.event, reading).unwrap();
        assert!(ips_context_record_ok(&rec));
        assert_eq!(rec.get("ips_action").and_then(Value::as_str), Some("blocked"));
        assert_eq!(rec.get("dst_mac").and_then(Value::as_str), Some("02:00:00:aa:bb:22"));
        assert_eq!(rec.get("dst_zone").and_then(Value::as_str), Some("ExampleDMZ"));

        // Non-200 events produce no IPS enforcement reading and no IPS context record.
        let p203 = project_raw(&raw("203", "act=blocked"), Mapping::V2, false);
        assert!(p203.ips_enforcement.is_none());
        assert!(ips_context_record(&p203.event, reading).is_none());

        // Validation refuses mutated records.
        let mut bad = rec.clone();
        bad.insert("ips_action".into(), "maybe".into());
        assert!(!ips_context_record_ok(&bad));
        let mut extra = rec.clone();
        extra.insert("extra".into(), "x".into());
        assert!(!ips_context_record_ok(&extra));
        let mut bidi = rec;
        bidi.insert("dst_zone".into(), "Bad\u{202E}Zone".into());
        assert!(!ips_context_record_ok(&bidi));
    }
}
