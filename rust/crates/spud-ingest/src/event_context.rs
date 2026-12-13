//! Context for events whose own line cannot grow: companion records that `spud-feeds` writes
//! next to an event, checked here exactly as the producer bounds them, and the gateway's
//! reply-shape rule, defined once for the producer and the manager.
//!
//! **Why a companion record.** The manager accepts a storage audit event (`truenas-audit-v1`,
//! [`crate::native::validate_nas`]) and a gateway event (`unifi-cef-v1`,
//! [`crate::native::validate_unifi`]) only in their exact shapes: one member more refuses the
//! line (`nas_event_integrity`, `invalid_schema`), and a running manager built before this module
//! would refuse every such line. The event id is also a digest of the whole body, so a new member
//! would give every event a new id. The context therefore goes into its own record, in its own
//! file, keyed by the event's id. A manager that does not read the file loses nothing; a reader
//! joins a record to its event by `event_id`.
//!
//! - `spudguard.truenas-audit-context.v1`: one record per storage audit event the collector
//!   wrote: who (account, user id), what (the program, never its arguments), the session, the
//!   source address and the row's own outcome, as far as the server's audit row gives them.
//!   `state` says whether the context could be read (`ok`) or why not.
//! - `spudguard.gateway-event-context.v1`: one record per gateway event that is a firewall block
//!   (class 203: whether it is shaped like a late reply, [`reply_shape`]) or of a class the
//!   decoder does not name (the gateway's own title for it and the names of the extension keys
//!   it carried, never their values).
//!
//! **Data, not authority.** Every text member is what a device sent. The records never change an
//! event's severity, its admission or its id; they are context for a reader.
//!
//! Pure functions, no I/O, no clock. Nothing here panics; every input is bounded before parsing.

use crate::netaddr::normalize_ip;
use crate::py;
use spud_proto::{Map, Rejected, Value, strict};
use std::net::IpAddr;

pub const TRUENAS_AUDIT_CONTEXT_SCHEMA: &str = "spudguard.truenas-audit-context.v1";
pub const GATEWAY_EVENT_CONTEXT_SCHEMA: &str = "spudguard.gateway-event-context.v1";
/// Largest line of either file.
pub const MAX_LINE: usize = 8 * 1024;
const MAX_DEPTH: usize = 4;
/// The latest time accepted (2100-01-01).
pub const MAX_TIME: i64 = 4_102_444_800;

// ------------------------------------------------------------------------- storage audit

/// The members of a storage audit context record, always all present.
pub const AUDIT_CONTEXT_KEYS: [&str; 16] = [
    "schema",
    "id",
    "server",
    "service",
    "event_id",
    "audit_id",
    "time",
    "success",
    "state",
    "select",
    "username",
    "user_id",
    "action",
    "action_note",
    "session",
    "address",
];
/// Whether the context of an event could be read:
/// - `ok`: the row was read again with the context fields (`select` says which set);
/// - `not_found`: the server returned no row with the event's id and time;
/// - `ambiguous`: the event stands for more than one identical row (or the row has no id), so
///   one row's context cannot be told from another's;
/// - `no_audit_id`: the row has no id to ask for;
/// - `refused`: the server refused every context field set ([`AUDIT_CONTEXT_SELECTS`]);
/// - `skipped`: the poll's context budget was spent;
/// - `failed`: the context query failed (a timeout, a lost connection, an answer too large);
/// - `invalid`: the answer did not have the asked-for shape.
pub const AUDIT_CONTEXT_STATES: [&str; 8] =
    ["ok", "not_found", "ambiguous", "no_audit_id", "refused", "skipped", "failed", "invalid"];
/// The field sets asked for, widest first; the collector steps down when the server refuses one.
pub const AUDIT_CONTEXT_SELECTS: [&str; 3] = ["detail", "base", "account"];
/// What happened to `action`: `arguments_dropped` (the value had more than the program; only the
/// first word was kept), `refused` (the value could not be kept as a program name and is null).
pub const ACTION_NOTES: [&str; 2] = ["arguments_dropped", "refused"];
pub const MAX_ACCOUNT_CHARS: usize = 128;
pub const MAX_ACTION_CHARS: usize = 256;
pub const MAX_SESSION_CHARS: usize = 128;
/// Largest user id carried; `4294967295` is "unset" in the kernel's audit records and is null.
pub const MAX_USER_ID: i64 = 4_294_967_294;

/// A checked storage audit context record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditContext {
    pub id: String,
    pub server: String,
    pub service: String,
    pub event_id: String,
    pub audit_id: Option<String>,
    pub time: i64,
    /// The audit row's own `success`.
    pub success: bool,
    pub state: String,
    pub select: Option<String>,
    pub username: Option<String>,
    pub user_id: Option<i64>,
    pub action: Option<String>,
    pub action_note: Option<String>,
    pub session: Option<String>,
    pub address: Option<String>,
}

/// The id of the context record of `event_id` from `server`.
pub fn audit_context_id(server: &str, event_id: &str) -> String {
    digest(&[TRUENAS_AUDIT_CONTEXT_SCHEMA, server, event_id])
}

/// The collector's server names (`collect::is_server_name`).
pub fn server_name_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// An audit row id (`collect::is_audit_id`).
pub fn audit_id_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

/// Device text in a context record: 1 to `max` characters, no control character. The producer
/// also replaces direction and zero-width characters (`spud-feeds` `device_text`).
pub fn text_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.chars().count() <= max && !s.chars().any(char::is_control)
}

/// A kept program name: one word (no white space), not starting with `-`, no `=` (an
/// environment assignment), 1 to [`MAX_ACTION_CHARS`] characters, no control character.
pub fn action_ok(s: &str) -> bool {
    text_ok(s, MAX_ACTION_CHARS) && !s.chars().any(char::is_whitespace) && !s.starts_with('-') && !s.contains('=')
}

/// Check one line of the storage audit context file.
pub fn check_audit_context(line: &[u8]) -> Result<AuditContext, Rejected> {
    let value = parse(line, TRUENAS_AUDIT_CONTEXT_SCHEMA, "spudguard.truenas-audit-context.")?;
    let m = value.as_object().ok_or(SHAPE)?;
    exact(m, &AUDIT_CONTEXT_KEYS)?;
    let server = string(m.get("server"), server_name_ok)?;
    let service = string(m.get("service"), |s| matches!(s, "SYSTEM" | "SUDO"))?;
    let event_id = string(m.get("event_id"), event_id_ok)?;
    let id = string(m.get("id"), hex64)?;
    if id != audit_context_id(server, event_id) {
        return Err(Rejected::new("record_id_mismatch"));
    }
    let audit_id = opt_str(m.get("audit_id"), audit_id_ok)?;
    let time = py::int_in(m.get("time"), 0, MAX_TIME).ok_or(SHAPE)?;
    let success = m.get("success").and_then(Value::as_bool).ok_or(SHAPE)?;
    let state = string(m.get("state"), |s| AUDIT_CONTEXT_STATES.contains(&s))?;
    let select = opt_str(m.get("select"), |s| AUDIT_CONTEXT_SELECTS.contains(&s))?;
    let username = opt_str(m.get("username"), |s| text_ok(s, MAX_ACCOUNT_CHARS))?;
    let user_id = match m.get("user_id") {
        Some(Value::Null) => None,
        v => Some(py::int_in(v, 0, MAX_USER_ID).ok_or(SHAPE)?),
    };
    let action = opt_str(m.get("action"), action_ok)?;
    let action_note = opt_str(m.get("action_note"), |s| ACTION_NOTES.contains(&s))?;
    let session = opt_str(m.get("session"), |s| text_ok(s, MAX_SESSION_CHARS))?;
    let address = opt_str(m.get("address"), canonical_ip)?;
    let any_value =
        username.is_some() || user_id.is_some() || action.is_some() || action_note.is_some() || session.is_some() || address.is_some();
    // Values only when the row was read; a refused action has no value, a cut one has.
    let consistent = match state {
        "ok" => select.is_some(),
        _ => !any_value,
    } && match action_note {
        Some("refused") => action.is_none(),
        Some(_) => action.is_some(),
        None => true,
    } && (audit_id.is_some() || state != "ok");
    if !consistent {
        return Err(SHAPE);
    }
    let owned = |s: Option<&str>| s.map(str::to_owned);
    Ok(AuditContext {
        id: id.to_owned(),
        server: server.to_owned(),
        service: service.to_owned(),
        event_id: event_id.to_owned(),
        audit_id: owned(audit_id),
        time,
        success,
        state: state.to_owned(),
        select: owned(select),
        username: owned(username),
        user_id,
        action: owned(action),
        action_note: owned(action_note),
        session: owned(session),
        address: owned(address),
    })
}

// ------------------------------------------------------------------------------ gateway

/// The members of a gateway event context record, always all present.
pub const GATEWAY_CONTEXT_KEYS: [&str; 8] =
    ["schema", "id", "event_id", "class", "direction", "direction_reason", "class_title", "extension_keys"];
/// The two judgements of a firewall block's direction.
pub const DIRECTIONS: [&str; 2] = ["reply_like", "not_reply_like"];
/// The fixed reason words of [`reply_shape`]: the first two go with `reply_like`, the others
/// with `not_reply_like`.
pub const DIRECTION_REASONS: [&str; 6] = [
    "well_known_service_port",
    "site_service_port",
    "ports_missing",
    "not_both_private",
    "destination_port_low",
    "source_port_not_service",
];
/// The reasons that go with `reply_like`.
pub const REPLY_REASONS: [&str; 2] = ["well_known_service_port", "site_service_port"];
/// Highest well-known port.
pub const WELL_KNOWN_PORT_MAX: u16 = 1023;
/// Most site-declared service ports.
pub const MAX_SITE_SERVICE_PORTS: usize = 64;
/// Longest gateway class title kept (the class-200 name bound).
pub const MAX_CLASS_TITLE_CHARS: usize = crate::native::MAX_IPS_NAME_CHARS;
/// Most extension key names kept, and the longest.
pub const MAX_EXTENSION_KEYS: usize = 32;
pub const MAX_EXTENSION_KEY_CHARS: usize = 40;

/// A checked gateway event context record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayContext {
    pub id: String,
    pub event_id: String,
    pub class: String,
    pub direction: Option<String>,
    pub direction_reason: Option<String>,
    pub class_title: Option<String>,
    pub extension_keys: Option<Vec<String>>,
}

/// The id of the gateway context record of `event_id`.
pub fn gateway_context_id(event_id: &str) -> String {
    digest(&[GATEWAY_EVENT_CONTEXT_SCHEMA, event_id])
}

/// A gateway class title: the class-200 name rule (1 to [`MAX_CLASS_TITLE_CHARS`] characters of
/// printable ASCII, no leading or trailing space). Anything else is dropped and counted.
pub fn class_title_ok(s: &str) -> bool {
    crate::native::ips_name_ok(s)
}

/// A CEF extension key name: 1 to [`MAX_EXTENSION_KEY_CHARS`] ASCII letters, digits or `_`.
pub fn extension_key_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_EXTENSION_KEY_CHARS && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Private address: IPv4 `10/8`, `172.16/12`, `192.168/16`; IPv6 unique local `fc00::/7`.
/// Link-local, loopback, shared (`100.64/10`) and public addresses are not.
pub fn is_private(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some_and(|v4| v4.is_private()) || (v6.octets().first().copied().unwrap_or(0) & 0xfe) == 0xfc,
    }
}

/// Whether a firewall block between two addresses is shaped like a late reply, and why.
///
/// The gateway reports a block when a server's reply arrives after it dropped the connection's
/// state: the source port is the server's service port and the destination is the client's
/// ephemeral port, both on the site. The rule, in order:
///
/// 1. both ports present and the transport `tcp` or `udp`, else `not_reply_like` /
///    `ports_missing`;
/// 2. both addresses private ([`is_private`]), else `not_reply_like` / `not_both_private`;
/// 3. the destination port above [`WELL_KNOWN_PORT_MAX`], else `not_reply_like` /
///    `destination_port_low`;
/// 4. the source port at most [`WELL_KNOWN_PORT_MAX`]: `reply_like` / `well_known_service_port`;
///    or one of `site_ports`: `reply_like` / `site_service_port`; else `not_reply_like` /
///    `source_port_not_service`.
///
/// **It judges a shape, not intent.** A packet sent on purpose from a low source port (53, 80,
/// 22, …) to a high port of another machine on the site has the same shape and is marked
/// `reply_like` too. The mark is context for a reader; the event itself is kept in full.
pub fn reply_shape(
    src_ip: Option<&str>,
    src_port: Option<u16>,
    dst_ip: Option<&str>,
    dst_port: Option<u16>,
    transport: &str,
    site_ports: &[u16],
) -> (&'static str, &'static str) {
    let (Some(src_port), Some(dst_port)) = (src_port, dst_port) else { return ("not_reply_like", "ports_missing") };
    if !matches!(transport, "tcp" | "udp") || src_port == 0 || dst_port == 0 {
        return ("not_reply_like", "ports_missing");
    }
    let private = |ip: Option<&str>| ip.and_then(crate::netaddr::parse_ip).is_some_and(|a| is_private(&a));
    if !private(src_ip) || !private(dst_ip) {
        return ("not_reply_like", "not_both_private");
    }
    if dst_port <= WELL_KNOWN_PORT_MAX {
        return ("not_reply_like", "destination_port_low");
    }
    if src_port <= WELL_KNOWN_PORT_MAX {
        return ("reply_like", "well_known_service_port");
    }
    if site_ports.contains(&src_port) {
        return ("reply_like", "site_service_port");
    }
    ("not_reply_like", "source_port_not_service")
}

/// Check one line of the gateway event context file.
pub fn check_gateway_context(line: &[u8]) -> Result<GatewayContext, Rejected> {
    let value = parse(line, GATEWAY_EVENT_CONTEXT_SCHEMA, "spudguard.gateway-event-context.")?;
    let m = value.as_object().ok_or(SHAPE)?;
    exact(m, &GATEWAY_CONTEXT_KEYS)?;
    let event_id = string(m.get("event_id"), event_id_ok)?;
    let id = string(m.get("id"), hex64)?;
    if id != gateway_context_id(event_id) {
        return Err(Rejected::new("record_id_mismatch"));
    }
    let class = string(m.get("class"), class_ok)?;
    let direction = opt_str(m.get("direction"), |s| DIRECTIONS.contains(&s))?;
    let reason = opt_str(m.get("direction_reason"), |s| DIRECTION_REASONS.contains(&s))?;
    let title = opt_str(m.get("class_title"), class_title_ok)?;
    let keys = match m.get("extension_keys") {
        Some(Value::Null) => None,
        Some(Value::Array(a)) if a.len() <= MAX_EXTENSION_KEYS => {
            let keys: Vec<&str> = a.iter().map(|k| k.as_str().filter(|s| extension_key_ok(s)).ok_or(SHAPE)).collect::<Result<_, _>>()?;
            // Sorted and distinct, as the producer writes them.
            if keys.windows(2).any(|w| matches!(w, [a, b] if a >= b)) {
                return Err(SHAPE);
            }
            Some(keys.into_iter().map(str::to_owned).collect())
        }
        _ => return Err(SHAPE),
    };
    // A direction only on a block, always with a reason that belongs to it.
    let direction_consistent = match (direction, reason) {
        (None, None) => class != "203",
        (Some("reply_like"), Some(r)) => class == "203" && REPLY_REASONS.contains(&r),
        (Some(_), Some(r)) => class == "203" && DIRECTION_REASONS.contains(&r) && !REPLY_REASONS.contains(&r),
        _ => false,
    };
    // A record says something: a direction, or the facts of an unnamed class.
    if !direction_consistent || (direction.is_none() && title.is_none() && keys.is_none()) {
        return Err(SHAPE);
    }
    Ok(GatewayContext {
        id: id.to_owned(),
        event_id: event_id.to_owned(),
        class: class.to_owned(),
        direction: direction.map(str::to_owned),
        direction_reason: reason.map(str::to_owned),
        class_title: title.map(str::to_owned),
        extension_keys: keys,
    })
}

// ------------------------------------------------------------------------------ pieces

/// Every code a check refuses with.
pub const CODES: [&str; 6] =
    ["record_json_invalid", "record_too_large", "schema_unexpected", "schema_version_unknown", "record_shape", "record_id_mismatch"];

const SHAPE: Rejected = Rejected::new("record_shape");

/// Bound, parse strictly and check the schema: a later version of the same record is
/// `schema_version_unknown`, anything else `schema_unexpected`.
fn parse(line: &[u8], schema: &str, family: &str) -> Result<Value, Rejected> {
    if line.len() > MAX_LINE {
        return Err(Rejected::new("record_too_large"));
    }
    let limits = strict::Limits::with_max_bytes(MAX_LINE).max_depth(MAX_DEPTH);
    let value = strict::parse(line, &limits).map_err(|_| Rejected::new("record_json_invalid"))?;
    let m = value.as_object().ok_or(SHAPE)?;
    match m.get("schema").and_then(Value::as_str) {
        Some(s) if s == schema => Ok(value),
        Some(s) if s.len() <= 64 && s.strip_prefix(family).is_some_and(|v| v.starts_with('v')) => {
            Err(Rejected::new("schema_version_unknown"))
        }
        _ => Err(Rejected::new("schema_unexpected")),
    }
}

fn exact(m: &Map, keys: &[&str]) -> Result<(), Rejected> {
    if m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k)) { Ok(()) } else { Err(SHAPE) }
}

fn string(v: Option<&Value>, ok: impl Fn(&str) -> bool) -> Result<&str, Rejected> {
    v.and_then(Value::as_str).filter(|s| ok(s)).ok_or(SHAPE)
}

fn opt_str(v: Option<&Value>, ok: impl Fn(&str) -> bool) -> Result<Option<&str>, Rejected> {
    match v {
        Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if ok(s) => Ok(Some(s.as_str())),
        _ => Err(SHAPE),
    }
}

fn hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `evt-` and 64 lowercase hex digits.
fn event_id_ok(s: &str) -> bool {
    s.strip_prefix("evt-").is_some_and(hex64)
}

/// A gateway class: `0` or 1 to 10 digits without a leading zero.
fn class_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'))
}

fn canonical_ip(s: &str) -> bool {
    s.len() <= 64 && normalize_ip(s).as_deref() == Some(s)
}

fn digest(parts: &[&str]) -> String {
    spud_proto::digest::sha256_hex(parts.join("\0").as_bytes()).as_str().to_owned()
}

#[cfg(test)]
mod tests;
