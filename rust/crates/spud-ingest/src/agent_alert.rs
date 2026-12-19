//! An agent record in the shape the manager's rules and routine classification already read.
//!
//! The manager decides cases on a record with `agent`, `location`, `full_log`, `predecoder`,
//! `decoder`, `data` and `syscheck` members (see `spudd/LIVE-ARCHITECTURE.md`, "Cases from
//! agent records"). [`project`] builds that record from one agent event **without a `rule`**:
//! the manager's own rule engine supplies the rule, or the record stays evidence only.
//!
//! Pure functions, no I/O, no clock. Nothing here is trusted identity: the caller passes the
//! [`Asset`] it resolved from the authenticated device, and no field of the event can change it.
//!
//! What each source becomes:
//! - `journal`: a verified record that carries its message text, host name and program
//!   (`SYSLOG_IDENTIFIER`) is rebuilt as the syslog line `Mon DD HH:MM:SS host
//!   program[pid]: message` (journal time, UTC, day zero-padded) at `location` `journald`,
//!   with `predecoder` and the fields of the program's decoder ([`DECODERS`]).
//! - `tail`: a JSON object line gives decoder `json` with its members in `data`; a syslog
//!   line gives the same program decoders as the journal, with the header as written; a
//!   common/combined access line gives `web-accesslog`. `location` is the tailed path.
//! - `audit`: `data.audit` at `location` `/var/log/audit/audit.log`, decoder `auditd`, no
//!   `full_log` (the agent does not carry the raw records), except for a promiscuous-mode
//!   record, whose text is rebuilt from its members.
//! - `fim` (`fim_extended`): the `syscheck` member at `location` `syscheck`.
//! - Typed facts the sensor builds itself ([`typed`]): an audit event of `data.kind`
//!   `secret_path_touch` or `uid_change` gives decoder `spud-secret-watch` with its members in
//!   `data.secret_watch`; a journal event of `data.kind = "product_login"` gives decoder
//!   `spud-product-login` (account as `dstuser`, address as `srcip`). Neither carries text.
//!   `secret_path_reads` (cumulative counts) is evidence only. An event without one of these
//!   kinds is projected exactly as before.
//! - A canary event with a `canary_kind` ([`canary`]) gives decoder `spud-canary`: a honeyfile
//!   touched, or a decoy port connected to. A benign one, and the older sequence canary, stay
//!   evidence only.
//! - Everything else is evidence only, with a reason code ([`EVIDENCE_CODES`]).
//!
//! A sudo line is read in sudo's fixed item order, because its working folder, variables and
//! command are text the user chooses. When that text lets the line be read two ways, the fields
//! the readings disagree on are left out and named in `data.sudo_ambiguous` (comma-separated).
//!
//! Text the agent cut to its size budget (`truncated: true`) is still decoded: `full_log`
//! holds the carried prefix, and any field whose value runs to the cut is left out, so a
//! long attacker-chosen value can hide neither the record nor give a shortened value. A cut
//! sudo line keeps only the invoking account and the terminal.
//!
//! Text with a byte that is not UTF-8 reaches the manager as base64. It is read with each run
//! of bad bytes shown as one U+FFFD, so odd bytes in a command or a name cannot hide the record.
//! That text is cut at 4,096 bytes ([`MAX_LOSSY`]) and then counts as cut by the agent.
use base64::Engine as _;
use spud_proto::{Map, Rejected, Value};
use std::borrow::Cow;

mod audit;
pub mod canary;
mod fim;
mod syslog;
pub mod typed;
mod web;

/// Who the record is about, resolved by the caller from the authenticated device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Asset<'a> {
    /// The asset id the site's bindings use for this device.
    pub id: &'a str,
    /// The host label the site's bindings use for this device.
    pub name: &'a str,
    /// The manager name the site's routine rules expect.
    pub manager: &'a str,
}

/// What one agent event is to the manager.
#[derive(Clone, Debug, PartialEq)]
pub enum Projection {
    /// Never a case on its own. The code says why (for counters), for example a health
    /// record, a retain-only route or a line no decoder recognises.
    EvidenceOnly(&'static str),
    /// A record ready for rule evaluation. It has no `rule` member.
    Candidate(Map),
}

/// The agent event schema this module reads.
pub const EVENT_SCHEMA: &str = "spudguard.agent.event.v1";
/// `location` of a projected journal record.
pub const JOURNAL_LOCATION: &str = "journald";
/// `location` of a projected audit record.
pub const AUDIT_LOCATION: &str = "/var/log/audit/audit.log";
/// `location` of a projected file change.
pub const SYSCHECK_LOCATION: &str = "syscheck";
/// The `decoder.name` values a projected record can carry.
pub const DECODERS: [&str; 20] = [
    "sshd",
    "pam",
    "sudo",
    "su",
    "unix_chkpwd",
    "systemd-logind",
    "kernel",
    "auditd",
    "json",
    "web-accesslog",
    "syscheck_new_entry",
    "syscheck_integrity_changed",
    "syscheck_deleted",
    typed::SECRET_WATCH_DECODER,
    typed::PRODUCT_LOGIN_DECODER,
    typed::NET_WATCH_DECODER,
    typed::BLACKBOX_DECODER,
    typed::PROC_WATCH_DECODER,
    typed::PERSISTENCE_WATCH_DECODER,
    canary::DECODER,
];
/// Every [`Projection::EvidenceOnly`] code.
pub const EVIDENCE_CODES: [&str; 43] = [
    "health",
    "canary",
    "gap",
    "quarantine",
    "policy",
    "inventory",
    "unknown_source",
    "retain_only_route",
    "journal_imported",
    "journal_unverified",
    "journal_no_text",
    "journal_text_omitted",
    "journal_no_hostname",
    "journal_no_program",
    "journal_shape",
    "journal_not_decoded",
    "text_base64",
    "text_too_long",
    "tail_no_path",
    "tail_shape",
    "tail_json_invalid",
    "syslog_not_decoded",
    "tail_unrecognised",
    "audit_shape",
    "audit_late_component",
    "audit_no_primary",
    "fim_shape",
    "fim_not_extended",
    "fim_baseline",
    "fim_no_root_path",
    "fim_path_base64",
    "fim_path_truncated",
    "empty_text",
    "secret_watch_shape",
    "secret_path_reads",
    "product_login_shape",
    "net_shape",
    "pull_copy",
    "blackbox_report",
    "canary_shape",
    "canary_benign_excluded",
    "proc_watch_shape",
    "persistence_watch_shape",
];

/// The longest text (message or line) decoded; the agent's own budgets are smaller.
const MAX_TEXT: usize = 64 * 1024;
/// The longest text made from bytes that are not UTF-8. U+FFFD is longer than the byte it stands
/// for, so without a cap the text outgrows the agent's budget. The rules refuse a record whose
/// members pass 16 KiB in all, and they read a line twice (whole, and as `command` or `url`):
/// twice this stays well below.
const MAX_LOSSY: usize = 4_096;
/// The latest observation time `intake::timestamp` accepts, in milliseconds.
const MAX_OBSERVED_MS: i64 = 4_102_444_800_000;

/// Project one decoded agent event document (`schema`, `source`, `data`, `event_id`,
/// `observed_ms`, `route`). A document that is not a well-formed agent event is refused.
pub fn project(asset: &Asset<'_>, event: &Value) -> Result<Projection, Rejected> {
    let invalid = || Rejected::new("invalid_agent_event");
    let Value::Object(doc) = event else { return Err(invalid()) };
    let text = |key: &str| doc.get(key).and_then(Value::as_str);
    let data = doc.get("data").and_then(Value::as_object).ok_or_else(invalid)?;
    let (Some(EVENT_SCHEMA), Some(source), Some(event_id), Some(route)) =
        (text("schema"), text("source"), text("event_id"), text("route"))
    else {
        return Err(invalid());
    };
    let observed = doc.get("observed_ms").and_then(integer);
    let Some(observed) = observed.filter(|ms| (0..=MAX_OBSERVED_MS).contains(ms)) else { return Err(invalid()) };
    // The id becomes the record's `id`, which cases, logs and the console show. A sensor writes
    // `evt-<hex digest>`; an id with a space, a control, direction or other non-ASCII character is
    // refused like an overlong one (the manager's own fallback id has the same rule).
    if event_id.is_empty()
        || event_id.len() > 128
        || !event_id.bytes().all(|b| b.is_ascii_graphic())
        || !matches!(route, "alert" | "retain_only")
    {
        return Err(invalid());
    }
    let body = match source {
        "health" => return Ok(Projection::EvidenceOnly("health")),
        "gap" => return Ok(Projection::EvidenceOnly("gap")),
        "quarantine" => return Ok(Projection::EvidenceOnly("quarantine")),
        "policy" => return Ok(Projection::EvidenceOnly("policy")),
        "inventory" => return Ok(Projection::EvidenceOnly("inventory")),
        // B1: a pulled copy is evidence for the case that asked for it, never a case itself.
        "pull" => return Ok(Projection::EvidenceOnly("pull_copy")),
        "journal" | "tail" | "audit" | "fim" | "net" if route == "retain_only" => {
            return Ok(Projection::EvidenceOnly("retain_only_route"));
        }
        "journal" if data.get("kind").and_then(Value::as_str) == Some("product_login") => typed::product_login(data),
        "journal" => journal(data),
        "tail" => tail(data),
        "audit" => match data.get("kind").and_then(Value::as_str) {
            Some(kind) if typed::SECRET_KINDS.contains(&kind) => typed::secret_watch(data),
            Some(kind) if typed::PROC_WATCH_KINDS.contains(&kind) => typed::proc_watch(data),
            Some("secret_path_reads") => return Ok(Projection::EvidenceOnly("secret_path_reads")),
            _ => audit_body(data, observed),
        },
        "fim" => match data.get("kind").and_then(Value::as_str) {
            Some(kind) if typed::PERSISTENCE_WATCH_KINDS.contains(&kind) => typed::persistence_watch(data),
            _ => fim(data),
        },
        "net" => typed::net_watch(data),
        "blackbox" => typed::blackbox(data),
        "canary" => canary::canary(data, route),
        _ => return Ok(Projection::EvidenceOnly("unknown_source")),
    };
    Ok(match body {
        Ok(body) => Projection::Candidate(body.record(asset, observed, event_id)),
        Err(code) => Projection::EvidenceOnly(code),
    })
}

/// An assembled audit event (every audit event but the sensor's typed facts).
fn audit_body(data: &Map, observed: i64) -> Result<Body, &'static str> {
    let audit = audit::audit(data)?;
    let full_log = audit::line(data, observed);
    let mut out = Map::new();
    // A user-space record's peer address is the source address the rules count.
    if let Some(ip) = audit.get("addr").and_then(Value::as_str).filter(|ip| syslog::is_ip(ip)) {
        out.insert("srcip".into(), Value::from(ip));
    }
    out.insert("audit".into(), Value::Object(audit));
    if let Some(sa) = data.get("sockaddr").and_then(Value::as_object) {
        audit_sockaddr(data, sa, &mut out);
    }
    Ok(Body {
        location: AUDIT_LOCATION.into(),
        full_log,
        predecoder: None,
        decoder: ("auditd", true),
        data: out,
        syscheck: None,
    })
}

/// Keep only the fields the agent decodes for this family. An incomplete component must
/// neither hide the primary audit record nor supply a port without a matching address.
fn audit_sockaddr(data: &Map, sa: &Map, out: &mut Map) {
    let Some(family) = sa.get("addr_family").and_then(Value::as_str) else { return };
    let mut fact = Map::new();
    let number = |key: &str| sa.get(key).and_then(Value::as_u64).and_then(|n| u16::try_from(n).ok());
    match family {
        "ipv4" | "ipv6" => {
            let ip = sa.get("remote_ip").and_then(Value::as_str).and_then(crate::netaddr::parse_ip);
            if let Some(ip) = ip.filter(|ip| ip.is_ipv4() == (family == "ipv4")) {
                fact.insert("remote_ip".into(), Value::from(ip.to_string()));
                let port = number("remote_port");
                if let Some(p) = port {
                    fact.insert("remote_port".into(), Value::from(p));
                }
                // Explicit destination fields take precedence. Never pair another
                // destination's address with this socket's port.
                let dst = data.get("dstip").and_then(Value::as_str).and_then(crate::netaddr::parse_ip).unwrap_or(ip);
                out.insert("dstip".into(), Value::from(dst.to_string()));
                let explicit = data.get("dstport").and_then(projected_port);
                if let Some(p) = explicit.or(port.filter(|p| dst == ip && *p > 0)) {
                    out.insert("dstport".into(), Value::from(p.to_string()));
                }
            }
        }
        "unix" => {
            if let Some(path) = sa.get("unix_path").and_then(Value::as_str) {
                fact.insert("unix_path".into(), Value::from(typed::socket_text(path, 160)));
            }
        }
        "other" => {
            if let Some(raw) = number("family") {
                fact.insert("family".into(), Value::from(raw));
            }
        }
        _ => return,
    }
    fact.insert("addr_family".into(), Value::from(family));
    out.insert("sockaddr".into(), Value::Object(fact));
}

/// Flat rule fields are decimal text, while the sensor's typed fields are numbers.
pub(crate) fn projected_port(value: &Value) -> Option<u16> {
    match value {
        Value::String(s) if syslog::is_port(s) => s.parse().ok(),
        _ => u16::try_from(value.as_u64()?).ok(),
    }
}

/// The members a source decoder fills; [`Body::record`] adds the envelope.
struct Body {
    location: String,
    full_log: Option<String>,
    predecoder: Option<Map>,
    /// The decoder name and whether it is its own parent (syslog families and `auditd`).
    decoder: (&'static str, bool),
    data: Map,
    syscheck: Option<Map>,
}

impl Body {
    fn record(self, asset: &Asset<'_>, observed_ms: i64, event_id: &str) -> Map {
        let mut r = Map::new();
        r.insert(
            "agent".into(),
            Value::Object(Map::from([
                ("id".to_owned(), Value::from(asset.id)),
                ("name".to_owned(), Value::from(asset.name)),
            ])),
        );
        r.insert("manager".into(), Value::Object(Map::from([("name".to_owned(), Value::from(asset.manager))])));
        r.insert("timestamp".into(), Value::from(alert_timestamp(observed_ms)));
        r.insert("id".into(), Value::from(event_id));
        r.insert("location".into(), Value::from(self.location));
        if let Some(full_log) = self.full_log {
            r.insert("full_log".into(), Value::from(full_log));
        }
        if let Some(pre) = self.predecoder {
            r.insert("predecoder".into(), Value::Object(pre));
        }
        let (name, parent) = self.decoder;
        let mut decoder = Map::from([("name".to_owned(), Value::from(name))]);
        if parent {
            decoder.insert("parent".into(), Value::from(name));
        }
        r.insert("decoder".into(), Value::Object(decoder));
        if !self.data.is_empty() {
            r.insert("data".into(), Value::Object(self.data));
        }
        if let Some(s) = self.syscheck {
            r.insert("syscheck".into(), Value::Object(s));
        }
        r
    }
}

/// `observed_ms` as recorded alerts write their `timestamp`: `YYYY-MM-DDTHH:MM:SS.mmm+0000`.
pub fn alert_timestamp(observed_ms: i64) -> String {
    let (secs, ms) = (observed_ms.div_euclid(1000), observed_ms.rem_euclid(1000));
    match time::OffsetDateTime::from_unix_timestamp(secs) {
        Ok(t) => format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{ms:03}+0000",
            t.year(),
            u8::from(t.month()),
            t.day(),
            t.hour(),
            t.minute(),
            t.second()
        ),
        Err(_) => "1970-01-01T00:00:00.000+0000".into(),
    }
}

/// A syslog header time, `Mon DD HH:MM:SS` in UTC with the day zero-padded.
pub fn syslog_timestamp(unix_us: i64) -> String {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let t = time::OffsetDateTime::from_unix_timestamp(unix_us.div_euclid(1_000_000))
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    let month = MONTHS.get(usize::from(u8::from(t.month())).saturating_sub(1)).copied().unwrap_or("Jan");
    format!("{month} {:02} {:02}:{:02}:{:02}", t.day(), t.hour(), t.minute(), t.second())
}

/// The longest start of `s` that is at most `max` bytes and ends between characters.
fn prefix(s: &str, max: usize) -> &str {
    s.get(..s.floor_char_boundary(max)).unwrap_or("")
}

/// The text of base64 the agent sent because the bytes are not UTF-8, each run of bad bytes as
/// one U+FFFD, and whether it is all there: text over [`MAX_LOSSY`] is cut. `None` when it is
/// not base64, or is complete text the agent would have sent as it is (cut text may be valid as
/// far as it was carried: the bad byte was past the cut).
fn lossy_base64(value: &str, complete: bool) -> Option<(String, bool)> {
    let raw = base64::engine::general_purpose::STANDARD.decode(value).ok()?;
    if complete && std::str::from_utf8(&raw).is_ok() {
        return None;
    }
    let mut text = String::new();
    let mut in_run = false;
    for chunk in raw.utf8_chunks() {
        if !chunk.valid().is_empty() {
            text.push_str(chunk.valid());
            in_run = false;
        }
        if !chunk.invalid().is_empty() && !in_run {
            text.push(char::REPLACEMENT_CHARACTER);
            in_run = true;
        }
    }
    let kept = prefix(&text, MAX_LOSSY).len();
    let whole = kept == text.len();
    text.truncate(kept);
    Some((text, complete && whole))
}

/// The text of a `BytesField` object, and whether it is complete (not cut, by the agent or here).
fn bytes_text<'a>(field: Option<&'a Value>, missing: &'static str) -> Result<(Cow<'a, str>, bool), &'static str> {
    let field = field.and_then(Value::as_object).ok_or(missing)?;
    let value = field.get("value").and_then(Value::as_str).ok_or(missing)?;
    let complete = field.get("truncated").and_then(Value::as_bool) == Some(false);
    if value.len() > MAX_TEXT {
        return Err("text_too_long");
    }
    let (text, complete) = match field.get("encoding").and_then(Value::as_str) {
        Some("utf8") => (Cow::Borrowed(value), complete),
        Some("base64") => {
            let (text, complete) = lossy_base64(value, complete).ok_or("text_base64")?;
            (Cow::Owned(text), complete)
        }
        _ => return Err(missing),
    };
    if text.is_empty() {
        return Err("empty_text");
    }
    Ok((text, complete))
}

/// `fields` as a `data` map; for cut text, values that reach the cut are dropped (never the
/// `sudo_ambiguous` marker, which is this module's own text).
fn data_of(fields: Vec<(&'static str, String)>, text: &str, complete: bool) -> Map {
    fields
        .into_iter()
        .filter(|(k, v)| complete || *k == "sudo_ambiguous" || !text.ends_with(v.as_str()))
        .map(|(k, v)| (k.to_owned(), Value::from(v)))
        .collect()
}

/// An integer JSON number (never a float) as `i64`.
fn integer(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) if n.is_integer() => n.as_i64(),
        _ => None,
    }
}

fn predecoder(timestamp: &str, hostname: &str, program: &str) -> Map {
    Map::from([
        ("timestamp".to_owned(), Value::from(timestamp)),
        ("hostname".to_owned(), Value::from(hostname)),
        ("program_name".to_owned(), Value::from(program)),
    ])
}

/// A name that can sit in a syslog header: printable, no spaces.
fn header_word(s: &str, max: usize) -> bool {
    (1..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic()) && !s.contains(['[', ']', ':'])
}

/// `key` in the journal sub-object `m`, else at the top of `data`.
fn member<'a>(m: Option<&'a Map>, data: &'a Map, key: &str) -> Option<&'a Value> {
    m.and_then(|m| m.get(key)).or_else(|| data.get(key))
}

fn journal<'a>(data: &'a Map) -> Result<Body, &'static str> {
    if data.get("native_reader_origin").and_then(Value::as_bool) != Some(true) {
        return Err("journal_imported");
    }
    let identity = data.get("selector").and_then(|s| s.get("identity")).and_then(Value::as_str);
    if identity != Some("verified") {
        return Err("journal_unverified");
    }
    // The agent wanted to send this record's text and could not (the journal tool prints
    // nothing for a field over its size limit). Counted under its own name: a line too long
    // to read is not the same as a line nobody asked for.
    if data.get("message_text_omitted").and_then(Value::as_bool) == Some(true) {
        return Err("journal_text_omitted");
    }
    let claimed = data.get("claimed_fields").and_then(Value::as_object);
    let trusted = data.get("trusted_journal_fields").and_then(Value::as_object);
    let member = |m: Option<&'a Map>, key: &str| member(m, data, key);
    let (text, complete) = bytes_text(member(claimed, "MESSAGE"), "journal_no_text")?;
    let text = text.as_ref();
    let host = member(trusted, "_HOSTNAME").and_then(Value::as_str).ok_or("journal_no_hostname")?;
    if !header_word(host, 255) {
        return Err("journal_no_hostname");
    }
    let program = member(claimed, "SYSLOG_IDENTIFIER").and_then(Value::as_str).ok_or("journal_no_program")?;
    if !header_word(program, 64) {
        return Err("journal_no_program");
    }
    let pid = match member(trusted, "_PID") {
        None => None,
        Some(Value::String(p)) if (1..=10).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()) => {
            Some(p.as_str())
        }
        Some(_) => return Err("journal_shape"),
    };
    let realtime = data.get("realtime_us").and_then(integer).ok_or("journal_shape")?;
    let decoded = syslog::decode(program, text, false, complete).ok_or("journal_not_decoded")?;
    let stamp = syslog_timestamp(realtime);
    let full_log = match pid {
        Some(pid) => format!("{stamp} {host} {program}[{pid}]: {text}"),
        None => format!("{stamp} {host} {program}: {text}"),
    };
    Ok(Body {
        location: JOURNAL_LOCATION.into(),
        full_log: Some(full_log),
        predecoder: Some(predecoder(&stamp, host, program)),
        decoder: (decoded.name, true),
        data: data_of(decoded.fields, text, complete),
        syscheck: None,
    })
}

fn tail(data: &Map) -> Result<Body, &'static str> {
    let path = data.get("path").and_then(Value::as_str).ok_or("tail_no_path")?;
    if !path.starts_with('/') {
        return Err("tail_no_path");
    }
    let (line, complete) = bytes_text(data.get("line"), "tail_shape")?;
    let line = line.strip_suffix('\n').unwrap_or(&line);
    let line = line.strip_suffix('\r').unwrap_or(line);
    let body = |full_log: &str, predecoder: Option<Map>, decoder: (&'static str, bool), data: Map| Body {
        location: path.to_owned(),
        full_log: Some(full_log.to_owned()),
        predecoder,
        decoder,
        data,
        syscheck: None,
    };
    if line.starts_with('{') {
        if !complete {
            return Err("tail_json_invalid");
        }
        return match spud_proto::strict::parse(line.as_bytes(), &spud_proto::strict::Limits::EVENT) {
            Ok(Value::Object(members)) => Ok(body(line, None, ("json", false), members)),
            _ => Err("tail_json_invalid"),
        };
    }
    if let Some(h) = syslog::header(line) {
        let decoded = syslog::decode(h.program, h.message, true, complete).ok_or("syslog_not_decoded")?;
        let pre = predecoder(h.timestamp, h.hostname, h.program);
        return Ok(body(line, Some(pre), (decoded.name, true), data_of(decoded.fields, line, complete)));
    }
    if let Some(fields) = web::access(line, complete) {
        return Ok(body(line, None, ("web-accesslog", false), data_of(fields, line, complete)));
    }
    Err("tail_unrecognised")
}

fn fim(data: &Map) -> Result<Body, &'static str> {
    if data.get("kind").and_then(Value::as_str) != Some("fim_extended") {
        return Err("fim_not_extended");
    }
    let syscheck = fim::syscheck(data)?;
    let event = syscheck.get("event").and_then(Value::as_str).unwrap_or("modified");
    Ok(Body {
        location: SYSCHECK_LOCATION.into(),
        full_log: None,
        predecoder: None,
        decoder: (fim::decoder_name(event), false),
        data: Map::new(),
        syscheck: Some(syscheck),
    })
}

#[cfg(test)]
mod tests;
