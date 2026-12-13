//! Network and connection evidence (Wave 39E): every address, port, connection, peer and owning
//! process a case holds, gathered from the evidence document the model was shown (the event's
//! own facts, `network_context`, `explain_context.network_peers`, `dns_context`,
//! `nearby_context`) and from the stored record's fields, and drawn in three places: a part of
//! its own on the case page, a one- or two-line glance on a Needs you row, and compact tags on
//! the Traffic table.
//!
//! The case page's trust boundary holds here too ([`crate::views::case_live`]):
//!
//! - **Facts**: an address is shown only once it parses as an [`IpAddr`], a port only as a
//!   `u16`, a count only as a number, a protocol, direction or state only as a short code. Their
//!   meaning (scope, RIR region, country, city, AS; service and risk of a port) is worked out
//!   here, offline, by [`IpIntelResolver`] and [`classify_port`], and drawn as `<dl>` facts,
//!   `<table class="stack">` rows and tags.
//! - **Text from the watched machine** (a program's name or file, a unit, a command line, an
//!   account, a path; a stored value that does not read as a fact) only inside `<figure
//!   class="untrusted">` with [`UNTRUSTED_CAPTION`], cleaned by [`safe_text`]. Never in a link,
//!   a heading or a tag.
//!
//! Nothing here looks anything up over the network: the resolver holds the built-in tables and
//! whatever local databases the console read when it started ([`crate::sources::load_geoip_dir`]).

use std::net::IpAddr;

use maud::{Markup, html};
use serde_json::{Map, Value as Json};
use spud_proto::ip_intel::{IpIntel, IpIntelResolver, PortIntel, PortRisk, classify_port};

use super::case_live::{UNTRUSTED_CAPTION, number};
use super::{badge, line_mark, safe_text};
use crate::case_detail::{Evidence, UNTRUSTED_CHARS, Untrusted, address, code, plain, record_words, untrusted_label, untrusted_of};
use crate::live::LiveCase;
use crate::logic::Tone;

/// Connections listed at most.
pub const MAX_CONNECTIONS: usize = 8;
/// Peers listed at most.
pub const MAX_PEERS: usize = 16;
/// Other addresses listed at most.
pub const MAX_ADDRESSES: usize = 16;
/// Ports of one peer listed at most.
pub const MAX_PEER_PORTS: usize = 6;
/// Values of the watched machine shown in one fence at most.
pub const MAX_FENCED: usize = 16;

/// The heading of the case page's part.
pub const TITLE: &str = "Network & connection evidence";
/// The one line of a case with no network fact.
pub const NONE_RECORDED: &str = "No network or socket detail was recorded for this case: no address, port, connection or owning process.";
/// What the page says of where places come from.
pub const OFFLINE_NOTE: &str = "Places, networks and services are worked out on this console from built-in tables and local databases. No address is looked up over the network.";

/// Members of the watched machine's text that name the program behind a connection.
const PROCESS_MEMBERS: [&str; 11] = ["comm", "exe", "unit", "cmdline", "command", "args", "account", "run_as", "cwd", "path", "url"];
/// Of those, the ones short enough for a Needs you glance.
const GLANCE_MEMBERS: [&str; 3] = ["comm", "exe", "unit"];

/// One connection: two ends, each an address and a port when known.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Connection {
    /// Where it was read, in the page's words.
    pub from: &'static str,
    /// The source address.
    pub src: Option<IpAddr>,
    /// The source port.
    pub src_port: Option<u16>,
    /// The destination address.
    pub dst: Option<IpAddr>,
    /// The destination port.
    pub dst_port: Option<u16>,
    /// The transport, a code (`tcp`, `udp`, `6`, …).
    pub proto: Option<String>,
    /// The direction, a code (`inbound`, `outbound`, `ingress`, `egress`, …).
    pub direction: Option<String>,
    /// The connection's state, a code (`established`, `SF`, …).
    pub state: Option<String>,
    /// Bytes, both ways together when the record splits them.
    pub bytes: Option<u64>,
    /// Packets, both ways together when the record splits them.
    pub packets: Option<u64>,
    /// The service the manager named, a short plain value.
    pub service: Option<String>,
    /// The other address was outside the site's networks, as the manager says.
    pub outside: Option<bool>,
}

impl Connection {
    fn is_empty(&self) -> bool {
        self.src.is_none() && self.dst.is_none() && self.src_port.is_none() && self.dst_port.is_none()
    }

    fn same_ends(&self, other: &Connection) -> bool {
        (self.src, self.src_port, self.dst, self.dst_port) == (other.src, other.src_port, other.dst, other.dst_port)
    }

    /// The end most worth placing: a public one first, else the destination, else the source.
    fn remote(&self, intel: &IpIntelResolver) -> Option<IpAddr> {
        let public = |ip: &IpAddr| intel.resolve(*ip).scope.is_public();
        self.dst.filter(public).or(self.src.filter(public)).or(self.dst).or(self.src)
    }
}

/// One peer of `explain_context.network_peers`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Peer {
    /// Its address.
    pub ip: Option<IpAddr>,
    /// A code.
    pub direction: Option<String>,
    /// A code.
    pub proto: Option<String>,
    /// The machine's own port, when one is named.
    pub local_port: Option<u16>,
    /// The peer's ports.
    pub ports: Vec<u16>,
    /// Connections counted.
    pub connections: Option<u64>,
    /// Bytes.
    pub bytes: Option<u64>,
    /// Packets.
    pub packets: Option<u64>,
    /// A code.
    pub state: Option<String>,
    /// The owning process's number.
    pub pid: Option<u64>,
    /// Its text from the watched machine, fenced.
    pub untrusted: Vec<Untrusted>,
}

/// The process that owns a socket.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Process {
    /// Process number.
    pub pid: Option<u64>,
    /// Parent's process number.
    pub ppid: Option<u64>,
    /// User number.
    pub uid: Option<u64>,
    /// Its text from the watched machine (`comm`, `exe`, `unit`, …), fenced.
    pub untrusted: Vec<Untrusted>,
}

impl Process {
    fn is_empty(&self) -> bool {
        self.pid.is_none() && self.ppid.is_none() && self.untrusted.is_empty()
    }
}

/// What the network sensor recorded around the case (`network_context`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkSummary {
    /// The window, in words.
    pub window: Option<String>,
    /// Records by kind.
    pub records: Vec<(String, u64)>,
    /// The most contacted outside addresses.
    pub top_remote: Vec<IpAddr>,
    /// The usual number of connections in such a window (95th percentile).
    pub baseline_conn_p95: Option<u64>,
    /// The window was above the usual.
    pub above_baseline: Option<bool>,
    /// Outside addresses contacted.
    pub outside_remotes: Option<u64>,
}

/// An address the evidence names besides a connection, with what it is in the page's words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    /// The address.
    pub ip: IpAddr,
    /// Its part in the case.
    pub role: &'static str,
}

/// A stored value that could not be read as a fact: shown as the watched machine wrote it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fenced {
    /// The page's label for it.
    pub label: &'static str,
    /// The text, cleaned and bounded.
    pub text: String,
    /// Cut here.
    pub cut: bool,
}

/// Everything network about one case.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetEvidence {
    /// Connections, the event's first.
    pub connections: Vec<Connection>,
    /// Peers of `explain_context.network_peers`.
    pub peers: Vec<Peer>,
    /// Other addresses.
    pub addresses: Vec<Address>,
    /// The network sensor's summary.
    pub network: Option<NetworkSummary>,
    /// Hardware address, interface, DNS counts: label and value.
    pub link: Vec<(&'static str, String)>,
    /// The owning process.
    pub process: Process,
    /// A firewall block's shape: direction and reason codes.
    pub reply_shape: Option<(String, String)>,
    /// Stored values that could not be read as facts.
    pub fenced: Vec<Fenced>,
}

impl NetEvidence {
    /// Nothing network at all (a process alone is not network evidence).
    pub fn is_empty(&self) -> bool {
        self.connections.is_empty()
            && self.peers.is_empty()
            && self.addresses.is_empty()
            && self.network.is_none()
            && self.link.is_empty()
            && self.reply_shape.is_none()
            && self.fenced.is_empty()
    }

    fn add_address(&mut self, ip: IpAddr, role: &'static str) {
        let known = self.addresses.iter().any(|a| a.ip == ip)
            || self.connections.iter().any(|c| c.src == Some(ip) || c.dst == Some(ip))
            || self.peers.iter().any(|p| p.ip == Some(ip));
        if !known && self.addresses.len() < MAX_ADDRESSES {
            self.addresses.push(Address { ip, role });
        }
    }

    fn add_connection(&mut self, c: Connection) {
        if !c.is_empty() && !self.connections.iter().any(|o| o.same_ends(&c)) && self.connections.len() < MAX_CONNECTIONS {
            self.addresses.retain(|a| c.src != Some(a.ip) && c.dst != Some(a.ip));
            self.connections.push(c);
        }
    }
}

// ------------------------------------------------------------------------------- reading

fn num_of(v: Option<&Json>) -> Option<u64> {
    match v? {
        Json::Number(n) => n.as_u64(),
        Json::String(s) if (1..=20).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit()) => s.parse().ok(),
        _ => None,
    }
}

fn port_of(v: Option<&Json>) -> Option<u16> {
    num_of(v).and_then(|n| u16::try_from(n).ok())
}

/// A short code as written: letters, digits, `_`, `.`, `-`, at most 32; lower-cased.
fn short_code(text: &str) -> Option<String> {
    let ok = (1..=32).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    ok.then(|| text.to_ascii_lowercase())
}

fn code_of(v: Option<&Json>) -> Option<String> {
    match v? {
        Json::String(s) => short_code(s),
        Json::Number(n) => n.as_u64().map(|n| n.to_string()),
        _ => None,
    }
}

/// A hardware address: six pairs of hex digits split by `:` or `-`.
fn mac_of(text: &str) -> Option<String> {
    let parts: Vec<&str> = text.split([':', '-']).collect();
    let ok = parts.len() == 6 && parts.iter().all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()));
    ok.then(|| parts.join(":").to_ascii_lowercase())
}

/// The sum of two counters when either is there.
fn both(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (None, None) => None,
        (a, b) => Some(a.unwrap_or(0).saturating_add(b.unwrap_or(0))),
    }
}

fn first_of<'a>(m: &'a Map<String, Json>, keys: &[&str]) -> Option<&'a Json> {
    keys.iter().find_map(|k| m.get(*k))
}

fn first_address(m: &Map<String, Json>, keys: &[&str]) -> Option<IpAddr> {
    keys.iter().find_map(|k| address(m.get(*k)))
}

fn connection_of(m: &Map<String, Json>, from: &'static str) -> Connection {
    Connection {
        from,
        src: first_address(m, &["source_address", "src_ip", "local_ip", "src"]),
        src_port: first_of(m, &["source_port", "src_port", "local_port"]).and_then(|v| port_of(Some(v))),
        dst: first_address(m, &["destination_address", "dst_ip", "remote_ip", "dst"]),
        dst_port: first_of(m, &["destination_port", "dst_port", "remote_port"]).and_then(|v| port_of(Some(v))),
        proto: first_of(m, &["transport", "protocol", "proto"]).and_then(|v| code_of(Some(v))),
        direction: code_of(m.get("direction")),
        state: code_of(m.get("state")),
        bytes: num_of(m.get("bytes")).or_else(|| both(num_of(m.get("orig_bytes")), num_of(m.get("resp_bytes")))),
        packets: num_of(m.get("packets")).or_else(|| both(num_of(m.get("orig_pkts")), num_of(m.get("resp_pkts")))),
        service: plain(m.get("service"), 32),
        outside: m.get("address_outside").and_then(Json::as_bool),
    }
}

fn process_of(m: &Map<String, Json>) -> (Option<u64>, Option<u64>, Option<u64>) {
    (num_of(m.get("pid")), num_of(m.get("ppid")), num_of(m.get("uid")))
}

fn peer_of(v: &Json) -> Option<Peer> {
    let m = v.as_object()?;
    let ip = first_address(m, &["ip", "address", "peer", "remote_ip", "remote"]);
    let mut ports: Vec<u16> = Vec::new();
    for v in first_of(m, &["ports", "remote_ports"]).and_then(Json::as_array).into_iter().flatten().take(MAX_PEER_PORTS) {
        let port = port_of(Some(v)).or_else(|| v.as_object().and_then(|o| port_of(o.get("port"))));
        if let Some(p) = port.filter(|p| !ports.contains(p)) {
            ports.push(p);
        }
    }
    if let Some(p) = first_of(m, &["port", "remote_port", "dst_port"]).and_then(|v| port_of(Some(v))).filter(|p| !ports.contains(p)) {
        ports.insert(0, p);
    }
    let state = code_of(m.get("state")).or_else(|| {
        let joined: Vec<String> = m
            .get("states")
            .and_then(Json::as_array)
            .into_iter()
            .flatten()
            .take(4)
            .filter_map(|s| code_of(Some(s)))
            .collect();
        (!joined.is_empty()).then(|| joined.join(", "))
    });
    let peer = Peer {
        ip,
        direction: code_of(m.get("direction")),
        proto: first_of(m, &["proto", "transport", "protocol"]).and_then(|v| code_of(Some(v))),
        local_port: first_of(m, &["local_port", "src_port"]).and_then(|v| port_of(Some(v))),
        ports,
        connections: first_of(m, &["connections", "conns", "count"]).and_then(|v| num_of(Some(v))),
        bytes: num_of(m.get("bytes"))
            .or_else(|| both(num_of(m.get("orig_bytes")), num_of(m.get("resp_bytes"))))
            .or_else(|| both(num_of(m.get("bytes_out")), num_of(m.get("bytes_in")))),
        packets: num_of(m.get("packets"))
            .or_else(|| both(num_of(m.get("orig_pkts")), num_of(m.get("resp_pkts"))))
            .or_else(|| both(num_of(m.get("packets_out")), num_of(m.get("packets_in")))),
        state,
        pid: num_of(m.get("pid")),
        untrusted: untrusted_of(m, false).into_iter().take(MAX_FENCED).collect(),
    };
    (peer.ip.is_some() || !peer.ports.is_empty()).then_some(peer)
}

/// Every network fact of one case: the evidence document (when it was read) and the stored record.
pub fn gather(case: &LiveCase, doc: Option<&Evidence>) -> NetEvidence {
    let mut ev = NetEvidence::default();
    if let Some(d) = doc {
        from_document(&mut ev, d);
    }
    from_fields(&mut ev, case);
    ev
}

fn from_document(ev: &mut NetEvidence, d: &Evidence) {
    let untrusted = d.seed.untrusted();
    if let Some(what) = d.seed.what() {
        let c = connection_of(what, "The event itself");
        let single = address(what.get("address"));
        let port = port_of(what.get("port"));
        if c.is_empty() && port.is_some() {
            // One address and one port: the machine's listener or the far end, as the rule says.
            ev.add_connection(Connection { dst: single, dst_port: port, ..c });
        } else {
            ev.add_connection(c);
            if let Some(ip) = single {
                ev.add_address(ip, "Address in the event");
            }
        }
        if let Some(mac) = what.get("mac").and_then(Json::as_str).and_then(mac_of) {
            ev.link.push(("Hardware address", mac));
        }
        if let Some(i) = code_of(what.get("interface")) {
            ev.link.push(("Interface", i));
        }
        let (pid, ppid, uid) = process_of(what);
        ev.process.pid = pid;
        ev.process.ppid = ppid;
        ev.process.uid = uid;
    }
    ev.process.untrusted = untrusted.into_iter().filter(|u| PROCESS_MEMBERS.contains(&u.member.as_str())).take(MAX_FENCED).collect();
    for item in &d.layers {
        let Some(m) = item.message.as_ref() else { continue };
        match item.kind.as_str() {
            "network_context" => {
                let mut records: Vec<(String, u64)> = match m.get("records") {
                    Some(Json::Object(r)) => r.iter().filter_map(|(k, v)| Some((code(Some(&Json::from(k.as_str())))?, v.as_u64()?))).take(8).collect(),
                    _ => Vec::new(),
                };
                records.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                let top_remote: Vec<IpAddr> = m.get("top_remote").and_then(Json::as_array).map(|a| a.iter().take(8).filter_map(|v| address(Some(v))).collect()).unwrap_or_default();
                ev.network = Some(NetworkSummary {
                    window: crate::case_detail::window_words(m.get("window")),
                    records,
                    top_remote,
                    baseline_conn_p95: num_of(m.get("baseline_conn_p95")),
                    above_baseline: m.get("above_baseline").and_then(Json::as_bool),
                    outside_remotes: num_of(m.get("outside_remotes")),
                });
            }
            "explain_context" => {
                if let Some(list) = m.get("network_peers").and_then(Json::as_array) {
                    ev.peers.extend(list.iter().filter_map(peer_of).take(MAX_PEERS));
                }
                if let Some(shape) = m.get("reply_shape").and_then(Json::as_object)
                    && let (Some(dir), Some(why)) = (code(shape.get("direction")), code(shape.get("reason")))
                {
                    ev.reply_shape = Some((dir, why));
                }
                if let Some(ip) = m.get("who").and_then(Json::as_object).and_then(|w| address(w.get("address"))) {
                    ev.add_address(ip, "Who did it, by the storage server's own row");
                }
            }
            "dns_context" => {
                if let Some(ip) = address(m.get("address")) {
                    ev.add_address(ip, "The machine's address, as the DNS server saw it");
                }
                if let Some(mac) = m.get("mac_claim").and_then(Json::as_str).and_then(mac_of) {
                    ev.link.push(("Hardware address the DNS server claims (never proof)", mac));
                }
                if let Some(q) = num_of(m.get("queries")) {
                    ev.link.push(("DNS queries in its window", number(q)));
                }
            }
            "nearby_context" => {
                let logins = m.get("logins").and_then(Json::as_object);
                for (key, role) in [("first_time_sources", "First-time login source nearby"), ("sources", "Login source nearby")] {
                    for ip in logins.and_then(|l| l.get(key)).and_then(Json::as_array).into_iter().flatten().take(8).filter_map(|v| address(Some(v))) {
                        ev.add_address(ip, role);
                    }
                }
            }
            _ => {}
        }
    }
}

/// The stored record's fields this part reads, with how each is read.
#[derive(Clone, Copy)]
enum FieldKind {
    SrcIp,
    SrcPort,
    DstIp,
    DstPort,
    Proto,
    Direction,
    Packets,
    Bytes,
    Mac,
    Interface,
    /// Shown as written, in the fence.
    Text,
}

const FIELDS: [(&str, FieldKind); 18] = [
    ("Source address", FieldKind::SrcIp),
    ("Source port", FieldKind::SrcPort),
    ("Destination address", FieldKind::DstIp),
    ("Destination port", FieldKind::DstPort),
    ("Transport", FieldKind::Proto),
    ("Flow direction", FieldKind::Direction),
    ("Packets", FieldKind::Packets),
    ("Bytes", FieldKind::Bytes),
    ("MAC", FieldKind::Mac),
    ("Interface", FieldKind::Interface),
    ("Network connections", FieldKind::Text),
    ("Network records", FieldKind::Text),
    ("Network endpoints", FieldKind::Text),
    ("Source location", FieldKind::Text),
    ("Destination location", FieldKind::Text),
    ("Port service", FieldKind::Text),
    ("Process", FieldKind::Text),
    ("SOCKADDR target", FieldKind::Text),
];

fn fence_value(label: &'static str, raw: &str) -> Fenced {
    let text = safe_text(raw, UNTRUSTED_CHARS);
    Fenced { label, cut: raw.chars().count() > UNTRUSTED_CHARS, text }
}

fn from_fields(ev: &mut NetEvidence, case: &LiveCase) {
    let mut c = Connection { from: "The stored record", ..Connection::default() };
    for (label, raw) in &case.fields {
        let Some((label, kind)) = FIELDS.iter().find(|(l, _)| l == label).copied() else { continue };
        let t = raw.trim();
        let read = match kind {
            FieldKind::SrcIp => t.parse().ok().map(|ip| c.src = Some(ip)),
            FieldKind::DstIp => t.parse().ok().map(|ip| c.dst = Some(ip)),
            FieldKind::SrcPort => t.parse().ok().map(|p| c.src_port = Some(p)),
            FieldKind::DstPort => t.parse().ok().map(|p| c.dst_port = Some(p)),
            FieldKind::Proto => short_code(t).map(|p| c.proto = Some(p)),
            FieldKind::Direction => short_code(t).map(|d| c.direction = Some(d)),
            FieldKind::Packets => t.parse().ok().map(|n| c.packets = Some(n)),
            FieldKind::Bytes => t.parse().ok().map(|n| c.bytes = Some(n)),
            FieldKind::Mac => mac_of(t).map(|m| {
                if !ev.link.iter().any(|(_, v)| *v == m) {
                    ev.link.push(("Hardware address", m));
                }
            }),
            FieldKind::Interface => short_code(t).map(|i| {
                if !ev.link.iter().any(|(k, _)| *k == "Interface") {
                    ev.link.push(("Interface", i));
                }
            }),
            FieldKind::Text => None,
        };
        if read.is_none() && ev.fenced.len() < MAX_FENCED {
            ev.fenced.push(fence_value(label, raw));
        }
    }
    // The record's connection fills what the event left out; the same ends are one connection.
    match ev.connections.iter_mut().find(|o| o.same_ends(&c)) {
        Some(o) => {
            o.proto = o.proto.take().or(c.proto);
            o.direction = o.direction.take().or(c.direction);
            o.bytes = o.bytes.or(c.bytes);
            o.packets = o.packets.or(c.packets);
        }
        None => ev.add_connection(c),
    }
}

// ------------------------------------------------------------------------------- words

/// A direction code in words.
pub fn direction_words(code: &str) -> Option<&'static str> {
    Some(match code {
        "inbound" | "ingress" | "in" => "Inbound, towards the machine",
        "outbound" | "egress" | "out" => "Outbound, from the machine",
        "both" | "bidirectional" => "Both ways",
        "local" | "internal" | "lateral" => "Inside the site",
        "reply_like" => "Looks like a reply to the machine's own connection",
        "not_reply_like" => "Does not look like a reply",
        _ => return None,
    })
}

fn direction_text(code: &str) -> String {
    direction_words(code).map_or_else(|| format!("{code} (a direction this console has no words for)"), str::to_owned)
}

/// A reply shape's reason code in words.
pub fn reply_reason_words(code: &str) -> &'static str {
    match code {
        "well_known_service_port" => "the far end used a well-known service port",
        "site_service_port" => "the far end used one of the site's service ports",
        "ports_missing" => "the ports were not recorded",
        "not_both_private" => "the two ends are not both inside private networks",
        "destination_port_low" => "the destination port is a low, service-like port",
        "source_port_not_service" => "the source port is not a service port",
        _ => "a reason this console has no words for",
    }
}

fn proto_label(proto: &str) -> String {
    match proto {
        "6" | "tcp" => "TCP".to_owned(),
        "17" | "udp" => "UDP".to_owned(),
        "1" | "icmp" => "ICMP".to_owned(),
        "58" | "icmpv6" | "ipv6-icmp" => "ICMPv6".to_owned(),
        "132" | "sctp" => "SCTP".to_owned(),
        other => other.to_ascii_uppercase(),
    }
}

/// The address's own page on Traffic: the address percent-encoded, so an IPv6 address is a
/// plain query value.
pub fn traffic_href(ip: IpAddr) -> String {
    format!("/traffic?ip={}", crate::display::percent_encode(&ip.to_string()))
}

// ------------------------------------------------------------------------------- tags

/// Where an address is, as tags: the scope (and, for a public address, the place or RIR region
/// and the AS), worked out offline. Each tag is plain text the resolver made.
pub fn ip_tags(intel: &IpIntel) -> Markup {
    let public = intel.scope.is_public();
    let label = intel.location_label();
    html! {
        span.net-tags {
            @if public {
                span.net-tag.net-public { "Public" }
                @for part in label.split(" \u{b7} ").filter(|p| *p != "Public") { span.net-tag { (part) } }
            } @else {
                span.net-tag.net-private { (label) }
            }
        }
    }
}

/// One compact tag for a dense table: `US/Chicago AS15169`, `ARIN`, `lan_private`.
pub fn ip_tag_compact(intel: &IpIntel) -> Markup {
    let class = if intel.scope.is_public() { "net-tag net-public" } else { "net-tag net-private" };
    html! { span class=(class) title=(intel.location_label()) { (intel.compact_label()) } }
}

/// A port's risk as a tag: the sensitive ones as the console's own status badges.
pub fn risk_tag(p: &PortIntel) -> Markup {
    match p.risk {
        PortRisk::Suspicious => badge(Tone::Bad, "Suspicious port"),
        PortRisk::Admin => badge(Tone::Warn, "Admin port"),
        PortRisk::Database => badge(Tone::Warn, "Database port"),
        PortRisk::ControlPlane => badge(Tone::Warn, "Control-plane port"),
        PortRisk::Common => html! { span.net-tag { "Common service" } },
        PortRisk::Ephemeral => html! { span.net-tag { "Ephemeral" } },
        PortRisk::Unregistered => html! { span.net-tag { "Unregistered" } },
    }
}

/// A port with its usual service, category and risk. Without a transport TCP is assumed, and the
/// tags say so.
pub fn port_tags(proto: Option<&str>, port: u16) -> Markup {
    let p = classify_port(proto.unwrap_or("tcp"), port);
    html! {
        span.net-tags {
            span.net-tag.net-port { (port) "/" (p.proto) }
            @if p.service != "unknown" && p.service != "ephemeral" { span.net-tag { (p.service) } }
            @if p.category != p.service && p.category != "unregistered" && p.category != "ephemeral" { span.net-tag { (p.category) } }
            (risk_tag(&p))
            @if proto.is_none() { span.net-tag { "TCP assumed" } }
        }
    }
}

/// An address with its offline tags and its link to Traffic.
fn ip_cell(ip: IpAddr, intel: &IpIntelResolver) -> Markup {
    html! {
        code.net-ip { (ip) }
        " " (ip_tags(&intel.resolve(ip)))
        " " a.net-traffic href=(traffic_href(ip)) { "Traffic for this address" }
    }
}

fn end_text(ip: Option<IpAddr>, port: Option<u16>) -> String {
    match (ip, port) {
        (Some(ip), Some(p)) => std::net::SocketAddr::new(ip, p).to_string(),
        (Some(ip), None) => ip.to_string(),
        (None, Some(p)) => format!("port {p}"),
        (None, None) => "not recorded".to_owned(),
    }
}

/// `198.51.100.7:51544 → 203.0.113.9:443`.
pub fn flow_text(c: &Connection) -> String {
    format!("{} \u{2192} {}", end_text(c.src, c.src_port), end_text(c.dst, c.dst_port))
}

// ------------------------------------------------------------------------------- fences

fn fence(untrusted: &[Untrusted], fenced: &[Fenced]) -> Markup {
    html! {
        @if !untrusted.is_empty() || !fenced.is_empty() {
            figure.untrusted {
                figcaption { (UNTRUSTED_CAPTION) }
                dl.ut-values {
                    @for u in untrusted {
                        div.ut-row {
                            dt { (untrusted_label(&u.member)) @if let Some(n) = u.place { " " (n) } @if u.cut { span.cut-mark { ", cut short" } } }
                            dd { (u.text) }
                        }
                    }
                    @for f in fenced {
                        div.ut-row {
                            dt { (f.label) @if f.cut { span.cut-mark { ", cut short" } } }
                            dd { (f.text) }
                        }
                    }
                }
                @if super::any_replaced(untrusted.iter().map(|u| u.text.as_str()).chain(fenced.iter().map(|f| f.text.as_str()))) {
                    p.fine { (super::REPLACED_NOTE) }
                }
            }
        }
    }
}

// ------------------------------------------------------------------------------- the case part

fn connection_block(c: &Connection, intel: &IpIntelResolver) -> Markup {
    let proto = c.proto.as_deref();
    html! {
        div.net-conn {
            p.net-flow { code { (flow_text(c)) } }
            dl.ev-facts {
                div { dt { "Read from" } dd { (c.from) } }
                @if let Some(p) = proto { div { dt { "Protocol" } dd { (proto_label(p)) } } }
                @if let Some(d) = &c.direction { div { dt { "Direction" } dd { (direction_text(d)) } } }
                @if let Some(ip) = c.src { div { dt { "Source" } dd { (ip_cell(ip, intel)) } } }
                @if let Some(p) = c.src_port { div { dt { "Source port" } dd { (port_tags(proto, p)) } } }
                @if let Some(ip) = c.dst { div { dt { "Destination" } dd { (ip_cell(ip, intel)) } } }
                @if let Some(p) = c.dst_port { div { dt { "Destination port" } dd { (port_tags(proto, p)) } } }
                @if let Some(s) = &c.service { div { dt { "Service, as the manager names it" } dd { (s) } } }
                @if let Some(o) = c.outside { div { dt { "From outside your networks" } dd { (if o { "yes" } else { "no" }) } } }
                @if let Some(s) = &c.state { div { dt { "Connection state" } dd { code { (s) } } } }
                @if let Some(b) = c.bytes { div { dt { "Bytes" } dd { (number(b)) } } }
                @if let Some(p) = c.packets { div { dt { "Packets" } dd { (number(p)) } } }
            }
        }
    }
}

fn peers_table(peers: &[Peer], intel: &IpIntelResolver) -> Markup {
    html! {
        table.stack.net-peers {
            thead { tr { th { "Peer" } th { "Direction and ports" } th { "Connections, bytes, packets" } th { "State and details" } } }
            tbody {
                @for p in peers {
                    tr {
                        td data-label="Peer" {
                            @match p.ip { Some(ip) => (ip_cell(ip, intel)), None => "Address not recorded" }
                        }
                        td data-label="Direction and ports" {
                            @if let Some(d) = &p.direction { (direction_text(d)) br; }
                            @if let Some(pr) = &p.proto { (proto_label(pr)) " " }
                            @for port in &p.ports { (port_tags(p.proto.as_deref(), *port)) " " }
                            @if let Some(l) = p.local_port { br; "The machine's port: " (port_tags(p.proto.as_deref(), l)) }
                        }
                        td data-label="Connections, bytes, packets" {
                            (p.connections.map_or_else(|| "?".to_owned(), number)) " connections \u{b7} "
                            (p.bytes.map_or_else(|| "?".to_owned(), number)) " bytes \u{b7} "
                            (p.packets.map_or_else(|| "?".to_owned(), number)) " packets"
                        }
                        td data-label="State and details" {
                            @match &p.state { Some(s) => code { (s) }, None => "State not recorded" }
                            @if let Some(pid) = p.pid { br; "Owning process " (pid) }
                            (fence(&p.untrusted, &[]))
                        }
                    }
                }
            }
        }
    }
}

fn network_block(n: &NetworkSummary, intel: &IpIntelResolver) -> Markup {
    html! {
        dl.ev-facts {
            @if let Some(w) = &n.window { div { dt { "Window" } dd { (w) } } }
            div { dt { "Records" } dd {
                @if n.records.is_empty() { "none in that window" }
                @else { (n.records.iter().map(|(k, c)| format!("{} {}", number(*c), record_words(k))).collect::<Vec<_>>().join(", ")) }
            } }
            @if let Some(p) = n.baseline_conn_p95 { div { dt { "Usual connections in such a window (95th percentile)" } dd { (number(p)) } } }
            @if let Some(a) = n.above_baseline { div { dt { "Above the usual" } dd { (if a { "yes" } else { "no" }) } } }
            @if let Some(o) = n.outside_remotes { div { dt { "Outside addresses contacted" } dd { (number(o)) } } }
        }
        @if !n.top_remote.is_empty() {
            p { "Most contacted addresses outside:" }
            ul.net-addrs { @for ip in &n.top_remote { li { (ip_cell(*ip, intel)) } } }
        }
    }
}

/// The case page's part ([`TITLE`], `#case-network-evidence`). With nothing recorded it is an
/// ordinary part that says so. Otherwise it is one card that folds, as Settings' are: its closed
/// line is the part's heading and what the case holds in short counts, so a phone sees one line
/// and the detail is a tap away.
pub fn case_part(ev: &NetEvidence, intel: &IpIntelResolver) -> Markup {
    html! {
        @if ev.is_empty() {
            section.card.case-part id="case-network-evidence" aria-labelledby="case-network-evidence-h" {
                h2 id="case-network-evidence-h" { (TITLE) }
                (case_body(ev, intel))
            }
        } @else {
            details.card-fold.net-part id="case-network-evidence" aria-labelledby="case-network-evidence-h" {
                summary {
                    span.fold-title { h2.fold-h id="case-network-evidence-h" { (TITLE) } }
                    span.fold-status { (holds_words(ev)) }
                }
                div.card-fold-body { (case_body(ev, intel)) }
            }
        }
    }
}

/// The part's body: the empty state, or every connection, peer, address and process.
pub fn case_body(ev: &NetEvidence, intel: &IpIntelResolver) -> Markup {
    html! {
        @if ev.is_empty() {
            p.case-say.net-none { (line_mark(Tone::Info)) (NONE_RECORDED) }
        } @else {
            p.fine { "From the event, the evidence layers and the stored record, with where each address is and what each port usually carries." }
            @if !ev.connections.is_empty() {
                h3 { "Connections" }
                @for c in &ev.connections { (connection_block(c, intel)) }
            }
            @if let Some((dir, why)) = &ev.reply_shape {
                p { "The firewall block's shape: " (direction_text(dir)) ", because " (reply_reason_words(why)) "." }
            }
            @if !ev.peers.is_empty() {
                h3 { "Peers it talked to" }
                (peers_table(&ev.peers, intel))
            }
            @if !ev.addresses.is_empty() {
                h3 { "Other addresses in the evidence" }
                table.stack.net-addresses {
                    thead { tr { th { "Address" } th { "Its part in the case" } } }
                    tbody { @for a in &ev.addresses { tr { td data-label="Address" { (ip_cell(a.ip, intel)) } td data-label="Its part in the case" { (a.role) } } } }
                }
            }
            @if let Some(n) = &ev.network {
                h3 { "The network sensor around that time" }
                (network_block(n, intel))
            }
            @if !ev.link.is_empty() {
                h3 { "Link" }
                dl.ev-facts { @for (k, v) in &ev.link { div { dt { (k) } dd { code { (v) } } } } }
            }
            @if !ev.process.is_empty() {
                h3 { "Owning process" }
                @if ev.process.pid.is_some() || ev.process.ppid.is_some() || ev.process.uid.is_some() {
                    dl.ev-facts {
                        @if let Some(p) = ev.process.pid { div { dt { "Process number" } dd { (p) } } }
                        @if let Some(p) = ev.process.ppid { div { dt { "Parent's process number" } dd { (p) } } }
                        @if let Some(u) = ev.process.uid { div { dt { "User number" } dd { (u) } } }
                    }
                }
                (fence(&ev.process.untrusted, &[]))
            }
            @if !ev.fenced.is_empty() {
                h3 { "Stored values not read as facts" }
                p { "These stored values are not plain addresses, ports or numbers, so they are shown as the watched machine wrote them." }
                (fence(&[], &ev.fenced))
            }
            p.fine { (OFFLINE_NOTE) }
        }
    }
}

/// The fold's closed line beside the heading: what the case holds, in short counts.
fn holds_words(ev: &NetEvidence) -> String {
    let count = |n: usize, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
    let mut parts = Vec::new();
    if !ev.connections.is_empty() { parts.push(count(ev.connections.len(), "connection", "connections")); }
    if !ev.peers.is_empty() { parts.push(count(ev.peers.len(), "peer", "peers")); }
    if !ev.addresses.is_empty() { parts.push(count(ev.addresses.len(), "address", "addresses")); }
    if ev.network.is_some() { parts.push("sensor counts".to_string()); }
    if !ev.process.is_empty() { parts.push("process".to_string()); }
    if !ev.fenced.is_empty() { parts.push(count(ev.fenced.len(), "value as written", "values as written")); }
    if parts.is_empty() { parts.push("network details".to_string()); }
    parts.join(", ")
}

// ------------------------------------------------------------------------------- the glance

/// One or two lines for a Needs you row: the main connection with where its far end is, and
/// the owning process. `None` when the case holds neither.
pub fn glance(ev: &NetEvidence, intel: &IpIntelResolver) -> Option<Markup> {
    let conn = ev.connections.first();
    let peer = ev.peers.first().filter(|_| conn.is_none());
    let lone = ev.addresses.first().filter(|_| conn.is_none() && peer.is_none());
    let short: Vec<&Untrusted> = ev.process.untrusted.iter().filter(|u| GLANCE_MEMBERS.contains(&u.member.as_str())).take(2).collect();
    let process = ev.process.pid.is_some() || !short.is_empty();
    if conn.is_none() && peer.is_none() && lone.is_none() && !(process && ev.process.pid.is_some()) {
        return None;
    }
    let (proto, port) = match (conn, peer) {
        (Some(c), _) => (c.proto.as_deref(), c.dst_port.or(c.src_port)),
        (None, Some(p)) => (p.proto.as_deref(), p.ports.first().copied()),
        _ => (None, None),
    };
    let remote = conn.and_then(|c| c.remote(intel)).or(peer.and_then(|p| p.ip)).or(lone.map(|a| a.ip));
    Some(html! {
        div.need-net {
            @if conn.is_some() || peer.is_some() || lone.is_some() {
                p.need-net-line {
                    span.need-net-k { "Network" }
                    " "
                    @if let Some(c) = conn { code { (flow_text(c)) } }
                    @else if let Some(p) = peer { code { (p.ip.map_or_else(|| "address not recorded".to_owned(), |ip| ip.to_string())) } }
                    @else if let Some(a) = lone { code { (a.ip) } }
                    @if let Some(p) = proto { " " span.net-tag { (proto_label(p)) } }
                    @if let Some(p) = port { " " (port_tags(proto, p)) }
                    @if let Some(ip) = remote { " " (ip_tags(&intel.resolve(ip))) }
                }
            }
            @if process {
                p.need-net-line {
                    span.need-net-k { "Process" }
                    " "
                    @match ev.process.pid { Some(pid) => { "number " (pid) }, None => "number not recorded" }
                    @if let Some(pp) = ev.process.ppid { ", parent " (pp) }
                }
                @if !short.is_empty() {
                    figure.untrusted.need-detail {
                        figcaption { (UNTRUSTED_CAPTION) }
                        p { (short.iter().map(|u| format!("{}: {}", untrusted_label(&u.member), safe_text(&u.text, 80))).collect::<Vec<_>>().join(" \u{b7} ")) }
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::case_detail::Item;
    use serde_json::json;

    fn evidence(what: Json, untrusted: Json, layers: Vec<(&str, Json)>) -> Evidence {
        let seed = Item {
            id: "evt-1".into(),
            kind: "net_conn".into(),
            time: None,
            severity: None,
            message: json!({"rule": {"id": "100", "says": "A connection."}, "what": what, "untrusted": untrusted}).as_object().cloned(),
            cut: false,
            non_ascii: 0,
        };
        let layers = layers
            .into_iter()
            .enumerate()
            .map(|(n, (kind, m))| Item { id: format!("E{}", n + 2), kind: kind.into(), time: None, severity: None, message: m.as_object().cloned(), cut: false, non_ascii: 0 })
            .collect();
        Evidence { machine: Default::default(), seed, layers, not_shown: Vec::new() }
    }

    fn case(fields: Vec<(&'static str, &str)>) -> LiveCase {
        let mut c = crate::case_fixtures::DemoCase::NotAsked.case(1_700_000_000.0);
        c.fields = fields.into_iter().map(|(k, v)| (k, v.to_owned())).collect();
        c
    }

    #[test]
    fn the_event_s_connection_is_read_with_its_ports_process_and_link_facts() {
        let d = evidence(
            json!({"source_address": "192.0.2.10", "source_port": 51544, "destination_address": "203.0.113.9", "destination_port": 4444,
                   "transport": "tcp", "direction": "outbound", "orig_bytes": 100, "resp_bytes": 20, "orig_pkts": 3, "resp_pkts": 2,
                   "state": "SF", "interface": "eth0", "mac": "02-00-5E-00-53-01", "pid": 4242, "ppid": 1, "uid": 1000}),
            json!({"comm": "nc", "exe": "/usr/bin/nc", "unit": "evil.service", "line": "ignored"}),
            vec![],
        );
        let ev = gather(&case(vec![]), Some(&d));
        assert_eq!(ev.connections.len(), 1);
        let c = &ev.connections[0];
        assert_eq!(flow_text(c), "192.0.2.10:51544 \u{2192} 203.0.113.9:4444");
        assert_eq!((c.bytes, c.packets, c.state.as_deref(), c.direction.as_deref()), (Some(120), Some(5), Some("sf"), Some("outbound")));
        assert_eq!((ev.process.pid, ev.process.ppid, ev.process.uid), (Some(4242), Some(1), Some(1000)));
        let members: Vec<&str> = ev.process.untrusted.iter().map(|u| u.member.as_str()).collect();
        assert!(members.contains(&"comm") && members.contains(&"exe") && members.contains(&"unit") && !members.contains(&"line"), "{members:?}");
        assert!(ev.link.contains(&("Hardware address", "02:00:5e:00:53:01".to_owned())) && ev.link.contains(&("Interface", "eth0".to_owned())));
        let html = case_body(&ev, &IpIntelResolver::builtin_only()).into_string();
        for want in ["Documentation range", "4444/tcp", "Suspicious port", "51544/tcp", "Outbound, from the machine", "Process number", "4242",
                     "href=\"/traffic?ip=203.0.113.9\"", "120", OFFLINE_NOTE] {
            assert!(html.contains(want), "{want}: {html}");
        }
        assert!(html.contains("<span class=\"status tone-bad\">"), "the suspicious port is the console's bad badge");
    }

    #[test]
    fn stored_fields_are_read_as_facts_or_fenced_and_the_event_s_ends_are_one_connection() {
        let d = evidence(json!({"source_address": "198.51.100.23", "destination_address": "192.0.2.5", "destination_port": 22}), json!({}), vec![]);
        let fields = vec![
            ("Source address", "198.51.100.23"),
            ("Destination address", "192.0.2.5"),
            ("Destination port", "22"),
            ("Transport", "tcp"),
            ("Flow direction", "inbound"),
            ("Packets", "7"),
            ("Bytes", "not a number <b>"),
            ("Process", "sshd: root [priv] </dd><h1>x</h1>"),
            ("MAC", "02:00:5e:00:53:02"),
            ("Rule", "never read here"),
        ];
        let ev = gather(&case(fields), Some(&d));
        assert_eq!(ev.connections.len(), 1, "{:?}", ev.connections);
        let c = &ev.connections[0];
        assert_eq!((c.proto.as_deref(), c.direction.as_deref(), c.packets), (Some("tcp"), Some("inbound"), Some(7)));
        let labels: Vec<&str> = ev.fenced.iter().map(|f| f.label).collect();
        assert_eq!(labels, ["Bytes", "Process"]);
        let html = case_body(&ev, &IpIntelResolver::builtin_only()).into_string();
        assert!(html.contains("Admin port") && html.contains("<span class=\"status tone-warn\">"), "{html}");
        assert!(!html.contains("<h1>x") && html.contains("&lt;/dd&gt;&lt;h1&gt;"));
        // Every fenced value is inside a fence with the caption.
        let at = html.find("sshd: root").unwrap();
        let open = html[..at].rfind("<figure class=\"untrusted\">").expect("inside the fence");
        assert!(!html[open..at].contains("</figure>") && html[open..at].contains(UNTRUSTED_CAPTION));
        // Without the document: the stored record alone.
        let alone = gather(&case(vec![("Source address", "2001:db8::7"), ("Destination port", "53"), ("Transport", "udp")]), None);
        assert_eq!(flow_text(&alone.connections[0]), "2001:db8::7 \u{2192} port 53");
        let html = case_body(&alone, &IpIntelResolver::builtin_only()).into_string();
        assert!(html.contains("href=\"/traffic?ip=2001%3Adb8%3A%3A7\"") && html.contains("53/udp") && html.contains("dns"), "{html}");
    }

    #[test]
    fn peers_network_summary_and_other_addresses_are_drawn_with_offline_tags() {
        let d = evidence(
            json!({"outcome": "accepted"}),
            json!({"account": "maint"}),
            vec![
                ("network_context", json!({"records": {"conn": 214, "dns": 38}, "top_remote": ["203.0.113.45", "not-an-ip"], "window": "-15m..+5m",
                                           "baseline_conn_p95": 90, "above_baseline": true, "outside_remotes": 12})),
                ("explain_context", json!({"network_peers": [
                    {"ip": "198.51.100.80", "direction": "egress", "proto": "udp", "ports": [53, 53, 123], "connections": 4, "bytes": 900, "packets": 9, "state": "established",
                     "pid": 77, "untrusted": {"comm": "PLANTED </td><script>"}},
                    {"ip": "203.0.113.30", "proto": "tcp", "port": 3389},
                    {"nothing": true}
                ], "reply_shape": {"direction": "reply_like", "reason": "well_known_service_port"}})),
                ("dns_context", json!({"address": "192.0.2.10", "mac_claim": "02:00:5e:00:53:01", "queries": 42})),
                ("nearby_context", json!({"logins": {"first_time_sources": ["2001:db8::9"], "sources": ["2001:db8::9", "192.0.2.10"]}})),
            ],
        );
        let ev = gather(&case(vec![]), Some(&d));
        assert_eq!(ev.peers.len(), 2);
        assert_eq!(ev.peers[0].ports, vec![53, 123]);
        assert_eq!(ev.addresses.iter().map(|a| a.ip.to_string()).collect::<Vec<_>>(), ["192.0.2.10", "2001:db8::9"]);
        let n = ev.network.as_ref().unwrap();
        assert_eq!((n.baseline_conn_p95, n.above_baseline, n.outside_remotes, n.top_remote.len()), (Some(90), Some(true), Some(12), 1));
        // The site's own networks are named by the resolver the console was given.
        let site = IpIntelResolver::new(vec![spud_proto::ip_intel::IpCidr::parse("192.0.2.0/24").unwrap()], None, None);
        let html = case_body(&ev, &site).into_string();
        assert!(html.contains("<code class=\"net-ip\">192.0.2.10</code> <span class=\"net-tags\"><span class=\"net-tag net-private\">Site inside</span>"), "{html}");
        for want in ["<table class=\"stack net-peers\">", "Outbound, from the machine", "53/udp", "123/udp", "ntp", "3389/tcp", "Admin port",
                     "Documentation range", "First-time login source nearby", "Usual connections in such a window (95th percentile)", "Outside addresses contacted",
                     "214 connections", "Looks like a reply", "well-known service port", "DNS queries in its window", "Owning process 77"] {
            assert!(html.contains(want), "{want}: {html}");
        }
        assert!(!html.contains("<script>") && html.contains("&lt;/td&gt;&lt;script&gt;"));
        let at = html.find("PLANTED").unwrap();
        assert!(html[..at].rfind("<figure class=\"untrusted\">").is_some_and(|o| !html[o..at].contains("</figure>")));
    }

    #[test]
    fn a_case_with_no_network_fact_says_so_in_one_line_and_has_no_glance() {
        let d = evidence(json!({"change": "modified"}), json!({"path": "/etc/example.conf", "command": "vi"}), vec![]);
        let ev = gather(&case(vec![("Rule", "A file changed")]), Some(&d));
        assert!(ev.is_empty());
        let html = case_body(&ev, &IpIntelResolver::builtin_only()).into_string();
        assert!(html.contains(NONE_RECORDED) && !html.contains("<h3>") && !html.contains("<figure"), "{html}");
        assert!(glance(&ev, &IpIntelResolver::builtin_only()).is_none());
        // Nothing recorded: an ordinary part with its heading and the one line, nothing folded.
        let part = case_part(&ev, &IpIntelResolver::builtin_only()).into_string();
        assert!(part.starts_with("<section class=\"card case-part\" id=\"case-network-evidence\""), "{part}");
        assert!(part.contains("<h2 id=\"case-network-evidence-h\">") && part.contains(NONE_RECORDED) && !part.contains("<details"), "{part}");
    }

    #[test]
    fn a_case_with_network_facts_is_one_closed_card_fold_headed_by_the_part_and_its_counts() {
        let d = evidence(
            json!({"source_address": "192.0.2.20", "source_port": 40000, "destination_address": "198.51.100.7", "destination_port": 22, "transport": "tcp", "pid": 31337}),
            json!({"comm": "ssh"}),
            vec![],
        );
        let ev = gather(&case(vec![]), Some(&d));
        let part = case_part(&ev, &IpIntelResolver::builtin_only()).into_string();
        assert!(part.starts_with("<details class=\"card-fold net-part\" id=\"case-network-evidence\" aria-labelledby=\"case-network-evidence-h\">"), "closed by default: {part}");
        let summary = &part[..part.find("</summary>").unwrap()];
        assert!(summary.contains("<h2 class=\"fold-h\" id=\"case-network-evidence-h\">Network &amp; connection evidence</h2>"), "{summary}");
        assert!(summary.contains("1 connection") && summary.contains("process") && !summary.contains("ssh"), "counts only, no machine text: {summary}");
        // Inside: the whole body, with no fold nested in the fold.
        assert!(part.contains("198.51.100.7") && part.contains(UNTRUSTED_CAPTION) && part.matches("<details").count() == 1, "{part}");
        let plural = NetEvidence { peers: vec![Peer::default(), Peer::default()], ..NetEvidence::default() };
        assert_eq!(holds_words(&plural), "2 peers");
    }

    #[test]
    fn the_glance_is_the_main_connection_its_far_end_and_the_fenced_process() {
        let d = evidence(
            json!({"source_address": "192.0.2.20", "source_port": 40000, "destination_address": "198.51.100.7", "destination_port": 22, "transport": "tcp", "pid": 31337}),
            json!({"comm": "ssh </p><a href=x>", "exe": "/usr/bin/ssh", "args": ["-p", "22"]}),
            vec![],
        );
        let ev = gather(&case(vec![]), Some(&d));
        let html = glance(&ev, &IpIntelResolver::builtin_only()).unwrap().into_string();
        for want in ["192.0.2.20:40000 \u{2192} 198.51.100.7:22", "22/tcp", "ssh", "Admin port", "Documentation range", "number 31337", UNTRUSTED_CAPTION] {
            assert!(html.contains(want), "{want}: {html}");
        }
        assert!(!html.contains("<a href=x") && !html.contains("-p 22") && !html.contains("&quot;-p"), "only the short members, escaped: {html}");
        // A process number alone still gives a glance; nothing at all gives none.
        let alone = NetEvidence { process: Process { pid: Some(9), ..Process::default() }, ..NetEvidence::default() };
        assert!(glance(&alone, &IpIntelResolver::builtin_only()).unwrap().into_string().contains("number 9"));
        assert!(glance(&NetEvidence::default(), &IpIntelResolver::builtin_only()).is_none());
    }

    /// A public address's tags: the place or RIR region, and the AS, each its own tag (an
    /// `IpIntel` made by hand: tests use documentation addresses only, which are never public).
    #[test]
    fn a_public_address_is_tagged_with_its_place_region_and_as() {
        use spud_proto::ip_intel::{AsnInfo, GeoLocation, IpScope, RirRegion};
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        let mut intel = IpIntel { ip, scope: IpScope::Public, rir: Some(RirRegion::Arin), rir_administrator: None, geo: None, asn: None };
        let html = ip_tags(&intel).into_string();
        assert_eq!(html, "<span class=\"net-tags\"><span class=\"net-tag net-public\">Public</span><span class=\"net-tag\">North America (ARIN)</span></span>");
        intel.geo = Some(GeoLocation { country_iso: Some("US".into()), city: Some("Chicago".into()), ..GeoLocation::default() });
        intel.asn = Some(AsnInfo { asn: 64_500, org: Some("Example <Net>".into()) });
        let html = ip_tags(&intel).into_string();
        for want in [">Public<", ">US, Chicago<", ">AS64500 Example &lt;Net&gt;<"] {
            assert!(html.contains(want), "{want}: {html}");
        }
        assert!(ip_tag_compact(&intel).into_string().contains(">US/Chicago AS64500<"));
        // A port of offensive tooling, a database and an ephemeral port.
        assert!(port_tags(Some("tcp"), 4444).into_string().contains("Suspicious port"));
        assert!(port_tags(Some("tcp"), 5432).into_string().contains("Database port"));
        let eph = port_tags(Some("udp"), 50_000).into_string();
        assert!(eph.contains("Ephemeral") && !eph.contains("status"), "{eph}");
        assert!(port_tags(None, 443).into_string().contains("TCP assumed"));
    }

    #[test]
    fn codes_and_numbers_are_read_strictly() {
        assert_eq!(mac_of("02:00:5E:00:53:01").as_deref(), Some("02:00:5e:00:53:01"));
        assert!(mac_of("02:00:5e:00:53").is_none() && mac_of("zz:00:5e:00:53:01").is_none());
        assert_eq!(short_code("TCP").as_deref(), Some("tcp"));
        assert!(short_code("tcp <b>").is_none() && short_code("").is_none());
        assert_eq!(port_of(Some(&json!("443"))), Some(443));
        assert!(port_of(Some(&json!(70_000))).is_none() && port_of(Some(&json!("-1"))).is_none());
        assert_eq!(both(Some(u64::MAX), Some(1)), Some(u64::MAX));
        assert_eq!(traffic_href("2001:db8::1".parse().unwrap()), "/traffic?ip=2001%3Adb8%3A%3A1");
        assert_eq!(direction_words("ingress"), Some("Inbound, towards the machine"));
        assert!(direction_text("sideways").contains("no words for"));
    }

    #[test]
    fn wave39d_structured_network_peer_objects_render_ports_bytes_packets_and_states() {
        let d = evidence(
            json!({}),
            json!({}),
            vec![(
                "explain_context",
                json!({
                    "network_peers": [{
                        "role": "remote_peer",
                        "address": "203.0.113.55",
                        "direction": "outbound",
                        "transport": "tcp",
                        "ports": [
                            {"port": 4444, "service": "metasploit-default", "risk": "suspicious", "count": 4},
                            {"port": 443, "service": "https", "risk": "common", "count": 2}
                        ],
                        "local_port": 51234,
                        "connections": 6,
                        "bytes_out": 4096,
                        "bytes_in": 1024,
                        "packets_out": 20,
                        "packets_in": 10,
                        "states": ["ESTABLISHED", "TIME_WAIT"],
                        "pid": 8842,
                        "untrusted": {"program": "curl", "location": "US, Chicago"}
                    }]
                }),
            )],
        );
        let ev = gather(&case(vec![]), Some(&d));
        assert_eq!(ev.peers.len(), 1);
        let p = &ev.peers[0];
        assert_eq!(p.ports, vec![4444, 443]);
        assert_eq!(p.bytes, Some(5120));
        assert_eq!(p.packets, Some(30));
        assert_eq!(p.state.as_deref(), Some("established, time_wait"));
        assert_eq!(p.pid, Some(8842));
        let html = case_body(&ev, &IpIntelResolver::builtin_only()).into_string();
        for want in ["203.0.113.55", "4444/tcp", "Suspicious port", "443/tcp", "6 connections", "30 packets", "established, time_wait"] {
            assert!(html.contains(want), "{want}: {html}");
        }
    }
}
