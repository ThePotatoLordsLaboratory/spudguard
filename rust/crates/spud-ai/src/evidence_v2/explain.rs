//! `explain_context`: what may explain the event, and what it is worth (context only, never
//! primary evidence; `rust/crates/spudd/CONTEXT-BESIDE-CASES.md`).
//!
//! One optional item, made of typed parts, each optional:
//!
//! - `package_log`: the package manager's actions on the machine near a file change: when
//!   (relative to the change), which manager, what the log's origin is worth (`root`,
//!   `root_file`, `unverified`), the action; the package and its versions under `untrusted`.
//!   At most [`ACTIONS_MAX`]; `more` counts the rest, `left_out` the records of another shape.
//! - `package_database`: the changed file's own answer from the package database: listed by a
//!   package or not, how many list it, whether its content matches (`null`: unknown) and the
//!   sensor's reason word; the owner package under `untrusted`.
//! - `who`: who did a storage audit event, from the storage server's own row: the row's state,
//!   the user id, the address, what happened to the program's arguments; the account (only when
//!   it looks like one), the program and the session under `untrusted`.
//! - `rhythm`: how regularly the same storage audit event repeats (interval, span, count).
//! - `reply_shape`: whether a firewall block is shaped like a late reply between two of the
//!   site's own machines, and the fixed reason.
//! - `gateway_title`: the gateway's own title for a class the decoder does not name, under
//!   `untrusted`.
//! - `gateway_ips` (Wave 39D): a class-200 detection's risk word, and the gateway's own
//!   signature and policy names under `untrusted`.
//! - `network_peers` (Wave 39D): the connections around the case, one entry per peer address
//!   (at most [`PEERS_MAX`], `network_peers_more` counts the rest): its role, the address in
//!   full, its offline scope, RIR region, country and AS number (`spud_proto::ip_intel`), the
//!   direction, transport, the ports with their usual service and risk, connection, byte and
//!   packet counts, the connection states and protocol facts (DNS, TLS, HTTP), and the owning
//!   process's ids; the place name, the AS organisation, the program and the executable under
//!   `untrusted`. Addresses are never masked: the defender lines see the network as it is.
//!
//! Everything a watched machine or a device chose (package names, versions, account, program,
//! session, title) is text: cleaned, secrets masked and bounded by [`super::clean::clean`], and
//! placed only under `untrusted`. Codes are checked against the fixed word lists below.
//!
//! **Read by nothing that decides.** The item is shown to the second line and the big model
//! only. The front line's state leaves it out ([`crate::front_line::state`]), so line 1 is shown
//! byte for byte what it was shown before this item existed. In the budget it is the first thing
//! left out ([`super::fit`]), so its presence never shortens or removes anything else.

use super::clean;
use super::schema;
use super::{Writer, addr, put, relative, window_rel};
use crate::error::{AiResult, ensure};
use spud_proto::{Map, Value};
use std::net::IpAddr;

/// Most package actions listed.
pub const ACTIONS_MAX: usize = 4;
/// Most network peers listed (Wave 39D); the rest are counted in `network_peers_more`.
pub const PEERS_MAX: usize = 6;
/// Most ports listed for one peer.
pub const PEER_PORTS_MAX: usize = 4;
/// Most connection states listed for one peer.
pub const PEER_STATES_MAX: usize = 4;
/// Most protocol facts listed for one peer.
pub const PEER_PROTOCOLS_MAX: usize = 6;
/// Longest place name or AS organisation shown.
pub const PLACE_MAX: usize = 80;
/// Longest program (command name) of a peer's owning process shown.
pub const PEER_PROGRAM_MAX: usize = 64;
/// Longest gateway IPS signature or policy name shown.
pub const IPS_NAME_MAX: usize = 128;
/// Longest package name or version shown.
pub const PACKAGE_TEXT_MAX: usize = 128;
/// Longest program shown.
pub const PROGRAM_MAX: usize = 160;
/// Longest session shown.
pub const SESSION_MAX: usize = 32;
/// Longest gateway title shown.
pub const TITLE_MAX: usize = 128;

/// Package managers.
pub const PACKAGE_MANAGERS: [&str; 2] = ["dpkg", "pacman"];
/// What a package log's origin is worth (the sensor's words, `spud-agent`
/// `docs/PACKAGE-ACTIVITY.md`): only root could have written it; root's file in a folder others
/// may write; anything else.
pub const PACKAGE_ORIGINS: [&str; 3] = ["root", "root_file", "unverified"];
/// Package actions: dpkg's seven, then pacman's five.
pub const PACKAGE_ACTIONS: [&str; 12] = [
    "install",
    "upgrade",
    "remove",
    "purge",
    "configure",
    "trigproc",
    "status",
    "installed",
    "removed",
    "reinstalled",
    "upgraded",
    "downgraded",
];
/// The sensor's reason words of a file's package answer (`package_check`).
pub const PACKAGE_CHECKS: [&str; 13] = [
    "compared",
    "not_listed",
    "no_checksum",
    "obsolete_conffile",
    "not_hashed",
    "too_large",
    "budget",
    "changed",
    "index_stale",
    "index_partial",
    "index_building",
    "index_refused",
    "removed",
];
/// A storage audit row's state (the receiver's `AUDIT_CONTEXT_STATES`).
pub const WHO_STATES: [&str; 8] = ["ok", "not_found", "ambiguous", "no_audit_id", "refused", "skipped", "failed", "invalid"];
/// What happened to the program's arguments (the receiver's `ACTION_NOTES`).
pub const PROGRAM_NOTES: [&str; 2] = ["arguments_dropped", "refused"];
/// A firewall block's shape (the receiver's `DIRECTIONS`).
pub const DIRECTIONS: [&str; 2] = ["reply_like", "not_reply_like"];
/// What a peer is to the case: the remote end of the machine's connection, the source or
/// destination of a network event, or the case machine's own local end.
pub const PEER_ROLES: [&str; 4] = ["remote", "source", "destination", "local"];
/// Which way a peer's traffic went, as the sensor or exporter saw it: relative to the case
/// machine (`inbound`, `outbound`), the exporter's own words (`ingress`, `egress`), both ends
/// inside, or unknown.
pub const PEER_DIRECTIONS: [&str; 7] = ["inbound", "outbound", "ingress", "egress", "listening", "internal", "unknown"];
/// A gateway class-200 detection's risk word.
pub const IPS_RISKS: [&str; 3] = ["low", "medium", "high"];
/// Why (the receiver's `DIRECTION_REASONS`).
pub const DIRECTION_REASONS: [&str; 6] = [
    "well_known_service_port",
    "site_service_port",
    "ports_missing",
    "not_both_private",
    "destination_port_low",
    "source_port_not_service",
];

/// One package manager action near the change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageAction {
    /// Seconds relative to the seed (negative: before the change).
    pub at: i64,
    /// [`PACKAGE_MANAGERS`].
    pub manager: String,
    /// [`PACKAGE_ORIGINS`].
    pub origin: String,
    /// [`PACKAGE_ACTIONS`].
    pub action: String,
    /// The package (machine text).
    pub package: String,
    /// The version before (machine text).
    pub old: Option<String>,
    /// The version after (machine text).
    pub new: Option<String>,
}

/// The package manager's actions in a window around a file change.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackageLog {
    /// The window looked at, seconds relative to the seed.
    pub window: (i64, i64),
    /// The actions, nearest first or in time order as the caller lists them; at most
    /// [`ACTIONS_MAX`] are shown and the rest counted in `more`.
    pub actions: Vec<PackageAction>,
    /// Actions not listed, besides any past [`ACTIONS_MAX`] in `actions`.
    pub more: u64,
    /// Package records left out: of another shape, or a repeat.
    pub left_out: u64,
}

/// The changed file's own answer from the package database.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackageDatabase {
    /// The owner package (machine text); `None` when no package lists the file.
    pub package: Option<String>,
    /// More than one package lists it: how many (2 to 1,000).
    pub packages: Option<u64>,
    /// Its content matches what the database records; `None`: unknown.
    pub matches: Option<bool>,
    /// The sensor's reason word ([`PACKAGE_CHECKS`]).
    pub check: Option<String>,
}

/// Who did a storage audit event, from the storage server's own row.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Who {
    /// [`WHO_STATES`]: `ok` when the row was read; otherwise why not.
    pub state: String,
    /// The user id.
    pub user_id: Option<u32>,
    /// The address.
    pub address: Option<IpAddr>,
    /// [`PROGRAM_NOTES`].
    pub program_note: Option<String>,
    /// The account (device text; shown only when it looks like an account name).
    pub account: Option<String>,
    /// The program (device text; never its arguments).
    pub program: Option<String>,
    /// The session (device text).
    pub session: Option<String>,
}

/// How regularly the same storage audit event repeats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rhythm {
    /// The interval, seconds (at least 60).
    pub every_seconds: u64,
    /// The span it holds for, seconds.
    pub for_seconds: u64,
    /// How many events (2 to 1,000).
    pub events: u64,
}

/// A firewall block's shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplyShape {
    /// [`DIRECTIONS`].
    pub direction: String,
    /// [`DIRECTION_REASONS`].
    pub reason: String,
}

/// One port of a peer, with its usual service and risk (`spud_proto::ip_intel::classify_port`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerPort {
    /// The port number.
    pub port: u16,
    /// Usual service (a code: `ssh`, `https`, `metasploit-default`, `ephemeral`, `unknown`).
    pub service: String,
    /// How much an unexpected flow here matters (a code: `admin`, `suspicious`, ...).
    pub risk: String,
    /// Connections seen on it.
    pub count: Option<u64>,
}

/// One peer address of the connections around a case (Wave 39D), never masked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkPeer {
    /// [`PEER_ROLES`].
    pub role: String,
    /// The address, in full.
    pub address: Option<IpAddr>,
    /// Offline scope code (`public`, `lan_private`, `site_inside`, `cgnat`, ...).
    pub scope: Option<String>,
    /// RIR region code (`ARIN`, `RIPE`, `LEGACY`, ...).
    pub region: Option<String>,
    /// ISO country code, from an offline database.
    pub country: Option<String>,
    /// AS number, from an offline database.
    pub asn: Option<u32>,
    /// Place name (database text).
    pub location: Option<String>,
    /// AS organisation (database text).
    pub as_org: Option<String>,
    /// [`PEER_DIRECTIONS`].
    pub direction: Option<String>,
    /// Transport code (`tcp`, `udp`, `icmp`, ...).
    pub transport: Option<String>,
    /// The ports used, busiest first (at most [`PEER_PORTS_MAX`] shown).
    pub ports: Vec<PeerPort>,
    /// The case machine's own port, when one.
    pub local_port: Option<u16>,
    /// Connections or records seen.
    pub connections: Option<u64>,
    /// Bytes sent towards the peer.
    pub bytes_out: Option<u64>,
    /// Bytes received from the peer.
    pub bytes_in: Option<u64>,
    /// Packets sent towards the peer.
    pub packets_out: Option<u64>,
    /// Packets received from the peer.
    pub packets_in: Option<u64>,
    /// Longest connection, milliseconds.
    pub duration_ms: Option<u64>,
    /// Connection or socket states (`SF`, `S0`, `REJ`, `listen`, `established`, ...).
    pub states: Vec<String>,
    /// Protocol facts (`service:ssl`, `dns_qtype:1`, `dns_rcode:3`, `tls:TLSv1.3`,
    /// `cipher:TLS_AES_128_GCM_SHA256`, `http:GET`, `http_status:200`).
    pub protocols: Vec<String>,
    /// The owning process.
    pub pid: Option<u32>,
    /// The owning account's id.
    pub uid: Option<u32>,
    /// The owning program's name (machine text).
    pub program: Option<String>,
    /// The owning executable (machine text).
    pub exe: Option<String>,
}

impl NetworkPeer {
    /// Nothing but a role: no address, nothing counted.
    fn is_bare(&self) -> bool {
        self.address.is_none() && self.ports.is_empty() && self.connections.is_none() && self.pid.is_none() && self.exe.is_none() && self.program.is_none()
    }
}

/// A gateway class-200 detection's names and risk (Wave 39D).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GatewayIps {
    /// [`IPS_RISKS`].
    pub risk: Option<String>,
    /// The gateway's signature name (device text).
    pub signature_name: Option<String>,
    /// The gateway's policy name (device text).
    pub policy_name: Option<String>,
}

impl GatewayIps {
    /// No part at all.
    pub fn is_empty(&self) -> bool {
        self.risk.as_deref().is_none_or(|r| !IPS_RISKS.contains(&r)) && self.signature_name.is_none() && self.policy_name.is_none()
    }
}

fn code_ok(s: &str, max: usize) -> bool {
    schema::is_code(s, max)
}

fn name_ok(s: &str, max: usize) -> bool {
    schema::is_name(s, max)
}

/// `explain_context`. An item with no part is refused (`invalid_evidence_member`): a caller
/// with nothing to say adds no item, and the document is then exactly what it was before this
/// item existed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExplainContext {
    /// `package_log`.
    pub package_log: Option<PackageLog>,
    /// `package_database`.
    pub package_database: Option<PackageDatabase>,
    /// `who`.
    pub who: Option<Who>,
    /// `rhythm`.
    pub rhythm: Option<Rhythm>,
    /// `reply_shape`.
    pub reply_shape: Option<ReplyShape>,
    /// `gateway_title` (device text).
    pub gateway_title: Option<String>,
    /// `gateway_ips` (Wave 39D).
    pub gateway_ips: Option<Box<GatewayIps>>,
    /// `network_peers` (Wave 39D): at most [`PEERS_MAX`] shown, the rest counted.
    pub network_peers: Vec<NetworkPeer>,
    /// Peers not listed, besides any past [`PEERS_MAX`] in `network_peers`.
    pub network_peers_more: u64,
}

impl ExplainContext {
    /// No part at all.
    pub fn is_empty(&self) -> bool {
        self.package_log.is_none()
            && self.package_database.is_none()
            && self.who.is_none()
            && self.rhythm.is_none()
            && self.reply_shape.is_none()
            && self.gateway_title.is_none()
            && self.gateway_ips.as_ref().is_none_or(|i| i.is_empty())
            && self.network_peers.iter().all(NetworkPeer::is_bare)
    }

    pub(super) fn message(&self, w: &mut Writer) -> AiResult<Map> {
        ensure(!self.is_empty(), "invalid_evidence_member")?;
        let mut m = Map::new();
        if let Some(log) = &self.package_log {
            let mut one = Map::new();
            one.insert("window".into(), window_rel(log.window)?);
            let mut actions = Vec::new();
            for a in log.actions.iter().take(ACTIONS_MAX) {
                let mut action = Map::new();
                action.insert("at".into(), Value::from(relative(a.at)?));
                action.insert("manager".into(), Value::from(a.manager.as_str()));
                action.insert("origin".into(), Value::from(a.origin.as_str()));
                action.insert("action".into(), Value::from(a.action.as_str()));
                let mut u = Map::new();
                u.insert("package".into(), w.take(clean::clean(&a.package, PACKAGE_TEXT_MAX)));
                w.text(&mut u, "old", a.old.as_deref(), PACKAGE_TEXT_MAX);
                w.text(&mut u, "new", a.new.as_deref(), PACKAGE_TEXT_MAX);
                action.insert(schema::UNTRUSTED.into(), Value::Object(u));
                actions.push(Value::Object(action));
            }
            one.insert("actions".into(), Value::Array(actions));
            let past = u64::try_from(log.actions.len().saturating_sub(ACTIONS_MAX)).unwrap_or(u64::MAX);
            let more = past.saturating_add(log.more).min(schema::COUNT_MAX);
            if more > 0 {
                one.insert("more".into(), Value::from(more));
            }
            if log.left_out > 0 {
                one.insert("left_out".into(), Value::from(log.left_out.min(schema::COUNT_MAX)));
            }
            m.insert("package_log".into(), Value::Object(one));
        }
        if let Some(db) = &self.package_database {
            let mut one = Map::new();
            one.insert("listed".into(), Value::Bool(db.package.is_some() || db.packages.is_some()));
            put(&mut one, "packages", db.packages);
            one.insert("matches".into(), db.matches.map_or(Value::Null, Value::Bool));
            put(&mut one, "check", db.check.as_deref());
            if let Some(p) = &db.package {
                let mut u = Map::new();
                u.insert("package".into(), w.take(clean::clean(p, PACKAGE_TEXT_MAX)));
                one.insert(schema::UNTRUSTED.into(), Value::Object(u));
            }
            m.insert("package_database".into(), Value::Object(one));
        }
        if let Some(who) = &self.who {
            let mut one = Map::new();
            one.insert("state".into(), Value::from(who.state.as_str()));
            put(&mut one, "user_id", who.user_id.map(i64::from));
            put(&mut one, "address", who.address.map(addr));
            put(&mut one, "program_note", who.program_note.as_deref());
            let mut u = Map::new();
            if let Some(account) = &who.account {
                u.insert("account".into(), w.take(clean::clean_account(account)));
            }
            w.text(&mut u, "program", who.program.as_deref(), PROGRAM_MAX);
            w.text(&mut u, "session", who.session.as_deref(), SESSION_MAX);
            if !u.is_empty() {
                one.insert(schema::UNTRUSTED.into(), Value::Object(u));
            }
            m.insert("who".into(), Value::Object(one));
        }
        if let Some(r) = self.rhythm {
            m.insert(
                "rhythm".into(),
                crate::util::obj([
                    ("every_seconds", Value::from(r.every_seconds.min(schema::COUNT_MAX))),
                    ("for_seconds", Value::from(r.for_seconds.min(schema::COUNT_MAX))),
                    ("events", Value::from(r.events)),
                ]),
            );
        }
        if let Some(s) = &self.reply_shape {
            m.insert(
                "reply_shape".into(),
                crate::util::obj([("direction", Value::from(s.direction.as_str())), ("reason", Value::from(s.reason.as_str()))]),
            );
        }
        if let Some(title) = &self.gateway_title {
            let mut u = Map::new();
            u.insert("class_title".into(), w.take(clean::clean(title, TITLE_MAX)));
            m.insert("gateway_title".into(), crate::util::obj([(schema::UNTRUSTED, Value::Object(u))]));
        }
        if let Some(ips) = self.gateway_ips.as_ref().filter(|i| !i.is_empty()) {
            let mut one = Map::new();
            put(&mut one, "risk", ips.risk.as_deref().filter(|r| IPS_RISKS.contains(r)));
            let mut u = Map::new();
            w.text(&mut u, "signature_name", ips.signature_name.as_deref(), IPS_NAME_MAX);
            w.text(&mut u, "policy_name", ips.policy_name.as_deref(), IPS_NAME_MAX);
            if !u.is_empty() {
                one.insert(schema::UNTRUSTED.into(), Value::Object(u));
            }
            m.insert("gateway_ips".into(), Value::Object(one));
        }
        let listed: Vec<&NetworkPeer> = self.network_peers.iter().filter(|p| !p.is_bare() && PEER_ROLES.contains(&p.role.as_str())).collect();
        if !listed.is_empty() {
            let peers: Vec<Value> = listed.iter().take(PEERS_MAX).map(|p| peer_message(p, w)).collect();
            m.insert("network_peers".into(), Value::Array(peers));
            let past = u64::try_from(listed.len().saturating_sub(PEERS_MAX)).unwrap_or(u64::MAX);
            let more = past.saturating_add(self.network_peers_more).min(schema::COUNT_MAX);
            if more > 0 {
                m.insert("network_peers_more".into(), Value::from(more));
            }
        }
        Ok(m)
    }
}

/// One peer's message: codes and numbers that pass their checks (anything else is left out,
/// never guessed); database and machine text under `untrusted`.
fn peer_message(p: &NetworkPeer, w: &mut Writer) -> Value {
    let mut one = Map::new();
    one.insert("role".into(), Value::from(p.role.as_str()));
    put(&mut one, "address", p.address.map(addr));
    put(&mut one, "scope", p.scope.as_deref().filter(|s| code_ok(s, 32)));
    put(&mut one, "region", p.region.as_deref().filter(|s| name_ok(s, 16)));
    put(&mut one, "country", p.country.as_deref().filter(|s| name_ok(s, 8)));
    put(&mut one, "asn", p.asn.map(i64::from));
    put(&mut one, "direction", p.direction.as_deref().filter(|d| PEER_DIRECTIONS.contains(d)));
    put(&mut one, "transport", p.transport.as_deref().filter(|t| code_ok(t, 16)));
    let ports: Vec<Value> = p
        .ports
        .iter()
        .filter(|port| code_ok(&port.service, 40) && code_ok(&port.risk, 24))
        .take(PEER_PORTS_MAX)
        .map(|port| {
            let mut o = Map::new();
            o.insert("port".into(), Value::from(i64::from(port.port)));
            o.insert("service".into(), Value::from(port.service.as_str()));
            o.insert("risk".into(), Value::from(port.risk.as_str()));
            put(&mut o, "count", port.count.map(|c| c.min(schema::COUNT_MAX)));
            Value::Object(o)
        })
        .collect();
    if !ports.is_empty() {
        one.insert("ports".into(), Value::Array(ports));
    }
    put(&mut one, "local_port", p.local_port.map(i64::from));
    for (key, n) in [
        ("connections", p.connections),
        ("bytes_out", p.bytes_out),
        ("bytes_in", p.bytes_in),
        ("packets_out", p.packets_out),
        ("packets_in", p.packets_in),
        ("duration_ms", p.duration_ms),
    ] {
        put(&mut one, key, n.map(|n| n.min(schema::COUNT_MAX)));
    }
    let states: Vec<Value> = p.states.iter().filter(|s| name_ok(s, 24)).take(PEER_STATES_MAX).map(|s| Value::from(s.as_str())).collect();
    if !states.is_empty() {
        one.insert("states".into(), Value::Array(states));
    }
    let protocols: Vec<Value> =
        p.protocols.iter().filter(|s| name_ok(s, 64)).take(PEER_PROTOCOLS_MAX).map(|s| Value::from(s.as_str())).collect();
    if !protocols.is_empty() {
        one.insert("protocols".into(), Value::Array(protocols));
    }
    put(&mut one, "pid", p.pid.map(i64::from));
    put(&mut one, "uid", p.uid.map(i64::from));
    let mut u = Map::new();
    w.text(&mut u, "location", p.location.as_deref(), PLACE_MAX);
    w.text(&mut u, "as_org", p.as_org.as_deref(), PLACE_MAX);
    w.text(&mut u, "program", p.program.as_deref(), PEER_PROGRAM_MAX);
    w.text(&mut u, "exe", p.exe.as_deref(), PROGRAM_MAX);
    if !u.is_empty() {
        one.insert(schema::UNTRUSTED.into(), Value::Object(u));
    }
    Value::Object(one)
}
