//! The flow collector's alerts (`spud-flowd`'s `alerts.jsonl`) as a manager input
//! (`[feeds.flow]`): each alert line becomes one projected event in the hot queue, as a line of
//! `[feeds.unifi]` or `[feeds.truenas]` does.
//!
//! **What a line is.** The collector's detector writes one compact JSON object per alert
//! (`spud_flow::detector::Alert`): its type (`defense_flow_type`), the detector's time
//! (`observed_at`, seconds, rounded to milliseconds), the source address and the name of its
//! network, and, by type, a destination address, port and network name, counts, a list name or a
//! hardware address, and for a `large_upload` from a sampled exporter the sampling rate its byte
//! figure was scaled by ([`OPTIONAL`]). [`validate_alert`] checks a line strictly against exactly
//! that shape: the type is one of [`TYPES`], each type has exactly its own members (and at most
//! its optional ones), addresses are canonical,
//! numbers are in range, names are the collector's own shape. Anything else is refused with a
//! code and counted; nothing in a line is repaired.
//!
//! **Where it comes from.** The configured file, written by the collector on the same host. The
//! file is not signed, and the collector's own input (flow export over UDP) is unauthenticated, so
//! an alert is evidence of what the collector said, not of what happened. No member of a line
//! names a machine or is believed to: the event's provenance is [`PROVENANCE`] and its identity
//! `unresolved`.
//!
//! **No site machine.** A flow alert is about addresses. The site file's `[flow]` section (the
//! facts the flow crate uses: networks by prefix, administrator addresses, the gateway's hardware
//! prefix) maps an address to a *network*, never to a machine, so the manager names the networks
//! of the alert's addresses from its own `[flow]` (first match wins, as the detector does) in the
//! event's `flow_site`, and names no machine. `[feeds.agents.devices] address` is not used: it
//! labels an agent's own records for routine bindings, and an address seen on the network is not
//! proof of which machine sent it (address reuse, translation, forgery). The line's own network
//! names are kept in the retained alert, as written, and used for nothing.
//!
//! **Severity.** From the alert's type only, by the fixed table [`TYPES`]: the levels the old
//! system's own rules gave these exact alert types, mapped as the alert file's levels are (10 and
//! above high, 5 to 9 medium, below 5 low; nothing is critical). No member of a line (a count, a
//! list name, a network name) changes it.
//!
//! **The event.** [`project`] builds the projected event: the fixed members of [`KEYS`] (the same
//! shape as the other two inputs), the alert itself unchanged as `source_occurrence`, and
//! `flow_site`. Its id is the digest of the event, so the same line read again (after a restart,
//! a truncation or a replacement of the file) is a duplicate and uses no budget. A change of the
//! site's `[flow]` networks changes `flow_site` and so the id: a line read again after such a
//! change is a new case. The queue's format check ([`validate_event`]) projects the retained
//! alert again and requires the very same event.
use crate::{Error, Result};
use spud_proto::{Map, Value, canonical, digest::digest_value};
use std::net::IpAddr;

/// The event's `source_format`.
pub const FORMAT: &str = "spud-flow-alert-v1";
/// The event's `collector_id`.
pub const COLLECTOR: &str = "spud-flowd";
/// The event's `provenance`.
pub const PROVENANCE: &str = "local_service_file_unverified";
/// The event's `category`.
pub const CATEGORY: &str = "network_flow";
/// Longest alert line accepted, in bytes (the collector's lines are a few hundred).
pub const MAX_LINE_BYTES: usize = 4096;
/// How far ahead of the manager's clock an alert's time may be (same host).
pub const MAX_AHEAD_SECONDS: f64 = 5.0;

/// One row of [`TYPES`]: the type, its shapes (the members besides the four every alert has),
/// its severity, the old rules' level it comes from and the words of the event's `signature`.
pub type TypeRow = (&'static str, &'static [&'static [&'static str]], &'static str, i64, &'static str);

/// The collector's alert types, by severity, then level.
pub const TYPES: [TypeRow; 14] = [
    ("vertical_scan", &[&["distinct_ports", "dst_network", "dstip"]], "high", 10, "Many ports of one host were tried"),
    ("horizontal_scan", &[&["distinct_hosts", "dstport"]], "high", 10, "One port was tried on many hosts"),
    (
        "untrusted_admin_attempt",
        &[&["dst_network", "dstip", "dstport"]],
        "high",
        10,
        "An administrative service was reached from an untrusted network",
    ),
    ("new_device_sensitive", &[&["mac"]], "high", 10, "A device not seen before appeared on a sensitive network"),
    ("threat_intel_contact", &[&["dstip", "dstport", "list"]], "high", 12, "Traffic reached a listed threat address"),
    (
        "untrusted_outbound_port",
        &[&["dstip", "dstport"]],
        "high",
        10,
        "An untrusted network used a forbidden outbound port",
    ),
    (
        "c2_beaconing",
        &[&["dstip", "dstport"]],
        "high",
        10,
        "A host contacted an external address at suspiciously regular intervals",
    ),
    ("new_admin_path", &[&["dst_network", "dstip", "dstport"]], "medium", 7, "A new path to an administrative service"),
    ("large_upload", &[&["bytes_last_hour"]], "medium", 7, "A large upload left the network within an hour"),
    ("suspicious_outbound_port", &[&["dstip", "dstport"]], "medium", 7, "Outbound traffic used a suspicious port"),
    (
        "doh_dot_bypass",
        &[&["dstip", "dstport"]],
        "medium",
        7,
        "A host sent encrypted DNS directly to a public resolver bypassing local DNS",
    ),
    (
        "rogue_dns_bypass",
        &[&["dstip", "dstport"]],
        "medium",
        7,
        "A host sent plain DNS directly to an external server bypassing local DNS",
    ),
    ("new_device", &[&["mac"]], "medium", 6, "A device not seen before appeared on the network"),
    (
        "admin_sweep",
        &[&["distinct_ports", "dst_network", "dstip"], &["distinct_hosts", "dstport"]],
        "low",
        3,
        "An administrator workstation swept ports or hosts",
    ),
];

/// Members a type's alert may carry besides its shape: `(type, member)`. The collector writes
/// `sampling_rate` in a `large_upload` alert only when some of the hour's bytes came from a
/// sampled exporter: the largest rate the figure was scaled by, always above 1
/// (`spud_flow::detector::Alert::sampling_rate`), so the byte count is an estimate.
pub const OPTIONAL: [(&str, &str); 1] = [("large_upload", "sampling_rate")];

/// Members any alert may carry besides its shape (Wave 39C): the facts of the flow record that
/// crossed the detector's threshold (`spud_flow::detector::Alert::attach_record`), each written
/// only when known. `dstip` and `dstport` are here for the types whose shape lacks them (the
/// record completes the tuple). Each is kept in `source_occurrence`, and `srcport` and the
/// transport also fill the event's `src_port` and `transport` (Wave 39D).
pub const RECORD_OPTIONAL: [&str; 11] = [
    "bytes",
    "direction",
    "dstip",
    "dstport",
    "in_if",
    "out_if",
    "packets",
    "proto",
    "proto_num",
    "srcport",
    "tcp_flags",
];

/// The event's `transport` for an alert's `proto` (the record's protocol, lower case): the four
/// the projected events name, `unknown` for any other or none.
fn transport_of(alert: &Map) -> &'static str {
    match alert.get("proto").and_then(Value::as_str) {
        Some("tcp") => "tcp",
        Some("udp") => "udp",
        Some("icmp") => "icmp",
        Some("icmpv6" | "ipv6-icmp") => "icmpv6",
        _ => "unknown",
    }
}

/// The projected event's members (the same as the other projected inputs, and `flow_site`).
pub const KEYS: [&str; 23] = [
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
    "flow_site",
    "event_id",
];

const LIMITATIONS: [&str; 4] = [
    "Read from the local flow collector's alert file; the file is not signed and flow export is unauthenticated UDP.",
    "Addresses are network addresses, not machine identities; no site machine is named.",
    "Severity is the manager's fixed table for the collector's alert type and does not mean an attack occurred.",
    "Network names in flow_site come from the manager's own site file, not from the alert line.",
];

/// The networks of the site's `[flow]` section, as the flow crate's detector holds them (in match
/// order, first match wins).
#[derive(Clone, Debug, Default)]
pub struct Networks(Option<spud_flow::detector::DetectorConfig>);

impl Networks {
    /// From the site's `[flow]` section (already validated when the site file was read).
    pub fn of(site: &spud_flow::site::FlowSite) -> Self {
        Self(site.detector_config().ok().filter(|c| !c.networks.is_empty()))
    }
    /// The name of the first network holding `ip`, or `None`.
    fn name(&self, ip: IpAddr) -> Option<&str> {
        let config = self.0.as_ref()?;
        config.networks.iter().find(|(net, _)| net.contains(&ip)).map(|(_, name)| name.as_str())
    }
    fn configured(&self) -> bool {
        self.0.is_some()
    }
    /// Whether `ip` is in one of the site's `[flow]` networks; `None` when it names none.
    pub(crate) fn holds(&self, ip: IpAddr) -> Option<bool> {
        self.configured().then(|| self.name(ip).is_some())
    }
    /// For an address inside the site: whether it is one of `[flow] admins`, and whether its
    /// network is marked `server` or `untrusted`. `None` when it is neither an admin nor in a
    /// `[flow]` network (or the site names none).
    pub(crate) fn describe(&self, ip: IpAddr) -> Option<(bool, bool)> {
        let config = self.0.as_ref()?;
        if config.admins.contains(&ip) {
            return Some((true, false));
        }
        let name = self.name(ip)?;
        Some((false, config.server_networks.contains(name) || config.untrusted.contains(name)))
    }
}

fn reject(code: &'static str) -> Error {
    Error::new(code)
}

/// A canonical address as the collector writes it (`IpAddr` text, IPv4-mapped IPv6 as IPv4).
fn address(value: Option<&Value>) -> Result<IpAddr> {
    let text = value.and_then(Value::as_str).ok_or(reject("flow_alert_address"))?;
    let ip: IpAddr = text.parse().map_err(|_| reject("flow_alert_address"))?;
    if spud_flow::model::normalize_ip(ip) != ip || ip.to_string() != text {
        return Err(reject("flow_alert_address"));
    }
    Ok(ip)
}

/// A network name as the collector writes it: a site network's name (1 to 48 printable ASCII
/// characters, no surrounding space) or `external`.
fn network_name(value: Option<&Value>) -> Result<()> {
    let ok = value
        .and_then(Value::as_str)
        .is_some_and(|s| (1..=48).contains(&s.len()) && s.bytes().all(|b| (0x20..0x7f).contains(&b)) && s.trim() == s);
    if ok { Ok(()) } else { Err(reject("flow_alert_network")) }
}

fn whole(value: Option<&Value>, min: u64, max: u64, code: &'static str) -> Result<u64> {
    value.and_then(Value::as_u64).filter(|n| (min..=max).contains(n)).ok_or(reject(code))
}

/// The type's row of [`TYPES`].
fn type_of(alert: &Map) -> Result<&'static TypeRow> {
    let kind = alert.get("defense_flow_type").and_then(Value::as_str).ok_or(reject("flow_alert_type"))?;
    TYPES.iter().find(|t| t.0 == kind).ok_or(reject("flow_alert_type"))
}

/// Check one alert line (already strictly parsed) against the collector's shape. `now` is the
/// manager's clock: an alert more than [`MAX_AHEAD_SECONDS`] ahead of it is refused.
pub fn validate_alert(value: &Value, now: f64) -> Result<()> {
    let alert = value.as_object().ok_or(reject("flow_alert_schema"))?;
    let row = type_of(alert)?;
    const ALWAYS: [&str; 4] = ["defense_flow_type", "observed_at", "src_network", "srcip"];
    let optional = OPTIONAL.iter().filter(|(t, k)| *t == row.0 && alert.contains_key(*k)).count();
    let shape_ok = row.1.iter().any(|extra| {
        let record = RECORD_OPTIONAL.iter().filter(|k| !extra.contains(k) && alert.contains_key(**k)).count();
        alert.len() == ALWAYS.len() + extra.len() + optional + record
            && ALWAYS.iter().chain(extra.iter()).all(|k| alert.contains_key(*k))
    });
    if !shape_ok {
        return Err(reject("flow_alert_schema"));
    }
    let at = alert.get("observed_at").and_then(Value::as_f64).ok_or(reject("flow_alert_time"))?;
    if !(at.is_finite() && (0.0..=4_102_444_800.0).contains(&at)) {
        return Err(reject("flow_alert_time"));
    }
    if !(now.is_finite() && at <= now + MAX_AHEAD_SECONDS) {
        return Err(reject("flow_alert_future"));
    }
    address(alert.get("srcip"))?;
    network_name(alert.get("src_network"))?;
    if alert.contains_key("dstip") {
        address(alert.get("dstip"))?;
    }
    if alert.contains_key("dst_network") {
        network_name(alert.get("dst_network"))?;
    }
    if alert.contains_key("dstport") {
        whole(alert.get("dstport"), 0, 65_535, "flow_alert_port")?;
    }
    for key in ["distinct_ports", "distinct_hosts"] {
        if alert.contains_key(key) {
            whole(alert.get(key), 1, 1_000_000, "flow_alert_count")?;
        }
    }
    if alert.contains_key("bytes_last_hour") {
        whole(alert.get("bytes_last_hour"), 1, i64::MAX as u64, "flow_alert_count")?;
    }
    if alert.contains_key("sampling_rate") {
        // Written only when above 1 (a scaled figure); the collector's own type is `u32`.
        whole(alert.get("sampling_rate"), 2, u64::from(u32::MAX), "flow_alert_sampling_rate")?;
    }
    for (key, min, max, code) in [
        ("bytes", 1, i64::MAX as u64, "flow_alert_count"),
        ("packets", 1, i64::MAX as u64, "flow_alert_count"),
        ("in_if", 1, u64::from(u32::MAX), "flow_alert_interface"),
        ("out_if", 1, u64::from(u32::MAX), "flow_alert_interface"),
        ("proto_num", 1, 255, "flow_alert_proto"),
        ("srcport", 1, 65_535, "flow_alert_port"),
        ("tcp_flags", 1, 255, "flow_alert_flags"),
    ] {
        if alert.contains_key(key) {
            whole(alert.get(key), min, max, code)?;
        }
    }
    if alert.contains_key("direction")
        && !matches!(alert.get("direction").and_then(Value::as_str), Some("ingress" | "egress"))
    {
        return Err(reject("flow_alert_direction"));
    }
    if alert.contains_key("proto") {
        let ok = alert.get("proto").and_then(Value::as_str).is_some_and(|p| {
            (1..=24).contains(&p.len())
                && p.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'+'))
        });
        if !ok {
            return Err(reject("flow_alert_proto"));
        }
    }
    if alert.contains_key("list")
        && !matches!(alert.get("list").and_then(Value::as_str), Some("c2_ip" | "drop_network"))
    {
        return Err(reject("flow_alert_list"));
    }
    if alert.contains_key("mac") {
        let text = alert.get("mac").and_then(Value::as_str).ok_or(reject("flow_alert_mac"))?;
        let mac = spud_flow::model::parse_mac(text).ok_or(reject("flow_alert_mac"))?;
        if spud_flow::model::format_mac(&mac) != text || mac == [0; 6] {
            return Err(reject("flow_alert_mac"));
        }
    }
    Ok(())
}

/// The severity the type of a validated alert gives, by [`TYPES`].
pub fn severity(alert: &Value) -> Option<&'static str> {
    type_of(alert.as_object()?).ok().map(|t| t.2)
}

/// The projected event of one validated alert. `flow_site` is the manager's own naming of its
/// addresses' networks (see the module notes).
fn build(alert: &Map, flow_site: Value) -> Result<Map> {
    let row = type_of(alert)?;
    let ip = |key: &str| alert.get(key).cloned().unwrap_or(Value::Null);
    let port = alert
        .get("dstport")
        .and_then(Value::as_u64)
        .filter(|p| (1..=65_535).contains(p))
        .map_or(Value::Null, Value::from);
    let occurrence = Value::Object(alert.clone());
    let mut m = Map::new();
    for (key, value) in [
        ("schema_version", Value::from(1)),
        ("observed_at", alert.get("observed_at").cloned().unwrap_or(Value::Null)),
        ("collector_id", Value::from(COLLECTOR)),
        ("source_format", Value::from(FORMAT)),
        ("source_digest", Value::from(digest_value(&occurrence).as_str())),
        ("provenance", Value::from(PROVENANCE)),
        ("identity_assurance", Value::from("unresolved")),
        ("src_ip", ip("srcip")),
        // Wave 39D: the record's source port and transport (absent in older lines, which keep
        // their event and id unchanged).
        (
            "src_port",
            alert
                .get("srcport")
                .and_then(Value::as_u64)
                .filter(|p| (1..=65_535).contains(p))
                .map_or(Value::Null, Value::from),
        ),
        ("dst_ip", ip("dstip")),
        ("dst_port", port),
        ("transport", Value::from(transport_of(alert))),
        ("signature_id", Value::from(row.0)),
        ("signature", Value::from(row.4)),
        ("category", Value::from(CATEGORY)),
        ("detector_severity", Value::from(row.2)),
        ("detector_severity_raw", Value::Null),
        ("signature_revision", Value::Null),
        ("action", Value::from("observed")),
        ("limitations", Value::Array(LIMITATIONS.iter().map(|s| Value::from(*s)).collect())),
        ("source_occurrence", occurrence),
        ("flow_site", flow_site),
    ] {
        m.insert(key.into(), value);
    }
    let id = format!("evt-{}", digest_value(&Value::Object(m.clone())));
    m.insert("event_id".into(), Value::from(id));
    if canonical::to_vec(&Value::Object(m.clone())).len() > spud_ingest::intake::MAX_EVENT_BYTES {
        return Err(reject("flow_alert_too_large"));
    }
    Ok(m)
}

/// The manager's naming of an alert's networks from its own `[flow]` section.
fn flow_site(alert: &Map, networks: &Networks) -> Value {
    let name = |key: &str| {
        let ip = alert.get(key).and_then(Value::as_str).and_then(|s| s.parse::<IpAddr>().ok());
        match ip {
            None => Value::Null,
            Some(ip) => networks.name(ip).map_or(Value::from("external"), Value::from),
        }
    };
    let mut m = Map::new();
    m.insert("configured".into(), Value::Bool(networks.configured()));
    m.insert("dst_network".into(), if networks.configured() { name("dstip") } else { Value::Null });
    m.insert("src_network".into(), if networks.configured() { name("srcip") } else { Value::Null });
    Value::Object(m)
}

/// One alert line (its bytes) as the projected event: strict parse, [`validate_alert`], then the
/// event. Refused lines give a code.
pub fn project(line: &[u8], networks: &Networks, now: f64) -> Result<Map> {
    if line.len() > MAX_LINE_BYTES {
        return Err(reject("flow_alert_too_large"));
    }
    let value =
        spud_proto::strict::parse(line, &spud_proto::strict::Limits::EVENT).map_err(|e| Error::new(e.code()))?;
    validate_alert(&value, now)?;
    let alert = value.as_object().ok_or(reject("flow_alert_schema"))?;
    build(alert, flow_site(alert, networks))
}

/// The `flow_site` member's shape: `configured`, and the two names (null, `external` or a site
/// network's name).
fn flow_site_ok(value: Option<&Value>) -> bool {
    let Some(m) = value.and_then(Value::as_object) else { return false };
    let name_ok = |v: Option<&Value>| match v {
        Some(Value::Null) => true,
        Some(v) => network_name(Some(v)).is_ok(),
        None => false,
    };
    m.len() == 3
        && m.get("configured").and_then(Value::as_bool).is_some()
        && name_ok(m.get("src_network"))
        && name_ok(m.get("dst_network"))
}

/// The queue's check of a projected flow event: exactly [`KEYS`], a retained alert of the
/// collector's shape, and every other member exactly what [`project`] makes of that alert.
pub(crate) fn validate_event(event: &Map) -> std::result::Result<(), spud_proto::Rejected> {
    let bad = || spud_proto::Rejected::new("flow_event_integrity");
    if event.len() != KEYS.len()
        || !KEYS.iter().all(|k| event.contains_key(*k))
        || !flow_site_ok(event.get("flow_site"))
    {
        return Err(bad());
    }
    let occurrence = event.get("source_occurrence").ok_or_else(bad)?;
    // The time gate belongs to admission; here only the shape is checked.
    validate_alert(occurrence, f64::MAX).map_err(|_| bad())?;
    let alert = occurrence.as_object().ok_or_else(bad)?;
    let expected = build(alert, event.get("flow_site").cloned().unwrap_or(Value::Null)).map_err(|_| bad())?;
    if canonical::to_vec(&Value::Object(expected)) != canonical::to_vec(&Value::Object(event.clone())) {
        return Err(bad());
    }
    Ok(())
}

/// The queue score of a validated flow event: the base score of its severity.
pub(crate) fn queue_priority(event: &Map) -> std::result::Result<u8, spud_proto::Rejected> {
    match event.get("detector_severity").and_then(Value::as_str) {
        Some("low") => Ok(25),
        Some("medium") => Ok(50),
        Some("high") => Ok(75),
        _ => Err(spud_proto::Rejected::new("invalid_detector_severity")),
    }
}

/// The words a brief shows for a flow alert's type; `None` for anything else.
pub fn type_words(kind: &str) -> Option<&'static str> {
    TYPES.iter().find(|t| t.0 == kind).map(|t| t.4)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    /// One alert of `kind` in each of its shapes, as the collector's detector writes it.
    fn alerts(kind: &'static str) -> Vec<Vec<u8>> {
        let row = TYPES.iter().find(|t| t.0 == kind).unwrap();
        row.1
            .iter()
            .map(|extra| {
                let mut a = spud_flow::detector::Alert {
                    bytes_last_hour: None,
                    defense_flow_type: kind,
                    distinct_hosts: None,
                    distinct_ports: None,
                    dst_network: None,
                    dstip: None,
                    dstport: None,
                    list: None,
                    mac: None,
                    observed_at: 1_800_000_000.5,
                    sampling_rate: None,
                    src_network: "LAN".into(),
                    srcip: "192.0.2.10".into(),
                    bytes: None,
                    direction: None,
                    in_if: None,
                    out_if: None,
                    packets: None,
                    proto: None,
                    proto_num: None,
                    srcport: None,
                    tcp_flags: None,
                };
                for key in *extra {
                    match *key {
                        "bytes_last_hour" => a.bytes_last_hour = Some(5_000_000_000),
                        "distinct_hosts" => a.distinct_hosts = Some(30),
                        "distinct_ports" => a.distinct_ports = Some(25),
                        "dst_network" => a.dst_network = Some("external".into()),
                        "dstip" => a.dstip = Some("2001:db8::7".into()),
                        "dstport" => a.dstport = Some(445),
                        "list" => a.list = Some("drop_network"),
                        "mac" => a.mac = Some("02:00:5e:00:53:01".into()),
                        other => panic!("{other}"),
                    }
                }
                let mut line = a.to_json_line().unwrap();
                line.pop();
                line
            })
            .collect()
    }

    #[test]
    fn every_type_the_collector_writes_is_read_and_the_queue_check_accepts_only_the_projection() {
        let networks = Networks::of(&spud_flow::site::testing::site());
        let now = 1_800_000_100.0;
        let mut seen = 0;
        for (kind, _, severity, level, words) in TYPES {
            // The table's severity follows the alert file's mapping of the level it names.
            let expected = if level >= 10 {
                "high"
            } else if level >= 5 {
                "medium"
            } else {
                "low"
            };
            assert_eq!(severity, expected, "{kind}");
            assert_eq!(type_words(kind), Some(words));
            for line in alerts(kind) {
                let event = project(&line, &networks, now).unwrap_or_else(|e| panic!("{kind}: {}", e.code()));
                assert_eq!(event.get("detector_severity").and_then(Value::as_str), Some(severity));
                assert_eq!(event.get("signature_id").and_then(Value::as_str), Some(kind));
                validate_event(&event).unwrap();
                assert_eq!(
                    queue_priority(&event).unwrap(),
                    spud_core::queue::priority::priority(
                        &event,
                        spud_proto::types::Timestamp::from_secs_f64(now).unwrap()
                    )
                    .unwrap()
                    .score
                );
                // Anything else is refused at the queue: a raised severity, another site naming
                // shape, a member more or less, an edited alert.
                let mut raised = event.clone();
                raised.insert("detector_severity".into(), Value::from("critical"));
                assert!(validate_event(&raised).is_err());
                let mut extra = event.clone();
                extra.insert("source_metadata".into(), Value::Object(Map::new()));
                assert!(validate_event(&extra).is_err());
                let mut site = event.clone();
                site.insert("flow_site".into(), Value::from("anything"));
                assert!(validate_event(&site).is_err());
                let mut edited = event.clone();
                let mut occurrence = edited.get("source_occurrence").unwrap().as_object().unwrap().clone();
                occurrence.insert("srcip".into(), Value::from("192.0.2.11"));
                edited.insert("source_occurrence".into(), Value::Object(occurrence));
                assert!(validate_event(&edited).is_err());
                seen += 1;
            }
        }
        assert_eq!(seen, 15, "fourteen types, one with two shapes");
    }

    #[test]
    fn the_sites_networks_name_the_addresses_and_without_them_nothing_is_named() {
        let line = alerts("untrusted_admin_attempt").remove(0);
        let line = String::from_utf8(line).unwrap().replace("2001:db8::7", "198.51.100.11");
        let named =
            project(line.as_bytes(), &Networks::of(&spud_flow::site::testing::site()), 1_800_000_100.0).unwrap();
        let site = named.get("flow_site").unwrap();
        assert_eq!(site.get("configured"), Some(&Value::Bool(true)));
        assert_eq!(site.get("src_network").and_then(Value::as_str), Some("MAIN LAN"));
        assert_eq!(site.get("dst_network").and_then(Value::as_str), Some("Servers"));
        // The line's own names ("LAN", "external") are kept in the alert and used for nothing.
        let plain = project(line.as_bytes(), &Networks::default(), 1_800_000_100.0).unwrap();
        let site = plain.get("flow_site").unwrap();
        assert_eq!((site.get("src_network"), site.get("dst_network")), (Some(&Value::Null), Some(&Value::Null)));
        assert_ne!(named.get("event_id"), plain.get("event_id"), "the naming is part of the event");
        // A port of zero (the collector writes it for traffic without ports) is no port.
        let zero = String::from_utf8(alerts("threat_intel_contact").remove(0))
            .unwrap()
            .replace("\"dstport\":445", "\"dstport\":0");
        let event = project(zero.as_bytes(), &Networks::default(), 1_800_000_100.0).unwrap();
        assert_eq!(event.get("dst_port"), Some(&Value::Null));
    }

    #[test]
    fn a_flow_case_is_a_review_candidate_like_any_other() {
        let conn = spud_store::rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE events(id TEXT PRIMARY KEY, body TEXT NOT NULL, created REAL NOT NULL, state TEXT NOT NULL, \
             attempts INTEGER NOT NULL, lease_until REAL);",
        )
        .unwrap();
        crate::review_store::prepare(&conn).unwrap();
        let flow = project(&alerts("threat_intel_contact").remove(0), &Networks::default(), 1_800_000_100.0).unwrap();
        let mut other = flow.clone();
        other.insert("source_format".into(), Value::from("unifi-cef-v1"));
        for (id, body) in [("evt-flow", &flow), ("evt-other", &other)] {
            let text = String::from_utf8(canonical::to_vec(&Value::Object(body.clone()))).unwrap();
            conn.execute(
                "INSERT INTO events VALUES(?1,?2,1800000100,'pending',0,NULL)",
                spud_store::rusqlite::params![id, text],
            )
            .unwrap();
        }
        let ids: Vec<String> = crate::review_store::candidates(&conn, 1_800_000_200.0, 10)
            .unwrap()
            .into_iter()
            .map(|c| c.case_id)
            .collect();
        // Wave 39D: line 2 is asked about flow alerts too (both cases, same level and time: by id).
        assert_eq!(ids, vec!["evt-flow".to_owned(), "evt-other".to_owned()]);
    }

    /// A `large_upload` from a sampled exporter carries `sampling_rate` (spud-flow since its
    /// sampling change): the very line the collector writes is read, its rate checked, and the
    /// member is refused on any other type, out of range or of another type.
    #[test]
    fn a_sampled_large_upload_is_read_with_its_rate_and_nothing_else_is_let_in() {
        let mut a = spud_flow::detector::Alert {
            bytes_last_hour: Some(5_000_000_000),
            defense_flow_type: "large_upload",
            distinct_hosts: None,
            distinct_ports: None,
            dst_network: None,
            dstip: None,
            dstport: None,
            list: None,
            mac: None,
            observed_at: 1_800_000_000.5,
            sampling_rate: Some(100),
            src_network: "LAN".into(),
            srcip: "192.0.2.10".into(),
            bytes: None,
            direction: None,
            in_if: None,
            out_if: None,
            packets: None,
            proto: None,
            proto_num: None,
            srcport: None,
            tcp_flags: None,
        };
        let mut written = a.to_json_line().unwrap();
        written.pop();
        let line = r#"{"bytes_last_hour":5000000000,"defense_flow_type":"large_upload","observed_at":1800000000.5,"sampling_rate":100,"src_network":"LAN","srcip":"192.0.2.10"}"#;
        assert_eq!(String::from_utf8(written).unwrap(), line, "the collector's own line");
        let now = 1_800_000_100.0;
        let event = project(line.as_bytes(), &Networks::default(), now).unwrap();
        validate_event(&event).unwrap();
        let kept = event.get("source_occurrence").and_then(|o| o.get("sampling_rate")).and_then(Value::as_u64);
        assert_eq!(kept, Some(100));
        // The largest rate the collector can write.
        a.sampling_rate = Some(u32::MAX);
        let mut max = a.to_json_line().unwrap();
        max.pop();
        assert!(project(&max, &Networks::default(), now).is_ok());
        let code = |text: &str| project(text.as_bytes(), &Networks::default(), now).err().map(|e| e.code());
        for bad in ["0", "1", "4294967296", "-5", "100.0", "\"100\"", "null"] {
            assert_eq!(code(&line.replace("100,", &format!("{bad},"))), Some("flow_alert_sampling_rate"), "{bad}");
        }
        // On another type the member is one too many.
        let scan = String::from_utf8(alerts("horizontal_scan").remove(0)).unwrap();
        let with_rate = scan.replacen('{', r#"{"sampling_rate":100,"#, 1);
        assert_eq!(code(&with_rate), Some("flow_alert_schema"));
        // Without it, a large upload is read exactly as before.
        let plain = String::from_utf8(alerts("large_upload").remove(0)).unwrap();
        assert!(!plain.contains("sampling_rate"));
        assert!(project(plain.as_bytes(), &Networks::default(), now).is_ok());
    }
}
