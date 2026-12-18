//! Retention-only routine classifiers, ported from `routine_sessions.py`,
//! `admin_sessions.py`, `package_context.py` and
//! `collector.routine_integration_session`.
//!
//! Every classifier returns `Ok(true)` only for an exact, owner-approved
//! binding; anything else stays eligible for AI review. `Err(TYPE_ERROR)`
//! reproduces the cases where the Python code raises `AttributeError` /
//! `TypeError` (the collector then quarantines the record as malformed, as
//! Python does). Nothing here grants response authority.

use crate::binding_id::{self, BindingMatch};
use crate::error::{IngestError, Result};
use crate::py::{self, TYPE_ERROR, get, py_eq, py_str, sub};
pub use crate::site::RoutineSite;
use crate::site::{AdminSudo, AuditHost, ServiceSudo, SessionBinding};
use regex::Regex;
use spud_proto::{Map, Rejected, Value, strict};
use spud_store::rusqlite::{Connection, OptionalExtension, params};
use std::collections::BTreeMap;
use std::sync::LazyLock;

mod why_not;
pub use why_not::{
    KIND_ORDER, MEMBERS, NearMiss, admin_why_not, audit_why_not, integration_why_not, package_why_not,
    sessions_why_not, why_not,
};

/// `routine_sessions.MAX_SESSIONS`.
pub const MAX_SESSIONS: usize = 32;

/// Correlation context: key -> observed_at (int or float form preserved).
pub type Sessions = BTreeMap<String, Value>;

/// How far ahead of `now` a remembered time may be: clocks of two machines may differ a little.
const MAX_AHEAD_SECONDS: f64 = 3600.0;

/// Whether a remembered time is older than `window` seconds or far ahead of `now`: a time from
/// a machine whose clock ran far ahead would otherwise hold its place in the shared table for
/// good. A time that is not a number is not outside.
fn outside(now: f64, at: f64, window: f64) -> bool {
    now - at > window || at - now > MAX_AHEAD_SECONDS
}

fn at_f64(v: &Value) -> f64 {
    py::num_f64(v).unwrap_or(f64::NAN)
}

/// `routine_sessions.binding(agent)`: the site's binding for exactly this agent
/// ID and name, else `None` (an unconfigured site binds nothing).
pub fn binding<'a>(site: &'a RoutineSite, id: Option<&Value>, name: Option<&Value>) -> Option<&'a SessionBinding> {
    let is = |v: Option<&Value>, s: &str| matches!(v, Some(Value::String(x)) if x == s);
    site.rules().session.iter().find(|b| is(id, &b.agent_id) && is(name, &b.host))
}

/// `routine_sessions.initialize` DDL (byte-identical to Python).
pub const CONTEXT_DDL: &str = "CREATE TABLE IF NOT EXISTS source_routine_context(
        collector_id TEXT PRIMARY KEY, device INTEGER NOT NULL, inode INTEGER NOT NULL,
        epoch INTEGER NOT NULL, body TEXT NOT NULL)";

/// `routine_sessions.initialize(db)`.
pub fn initialize(conn: &Connection) -> Result<()> {
    conn.execute_batch(CONTEXT_DDL)?;
    Ok(())
}

fn valid_session_key(k: &str) -> bool {
    match k.split_once(':') {
        Some((prefix, pid)) => py::is_digits(prefix, 3, 8) && py::is_digits(pid, 1, 10),
        None => py::is_digits(k, 1, 10),
    }
}

/// `routine_sessions.load`: the stored context for exactly this source epoch, else empty.
pub fn load(conn: &Connection, collector_id: &str, device: i64, inode: i64, epoch: i64) -> Result<Sessions> {
    let row: Option<(i64, i64, i64, String)> = conn
        .query_row(
            "SELECT device,inode,epoch,body FROM source_routine_context WHERE collector_id=?",
            [collector_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((d, i, e, body)) = row else { return Ok(Sessions::new()) };
    if (d, i, e) != (device, inode, epoch) || body.chars().count() > 4096 {
        return Ok(Sessions::new());
    }
    let Ok(Value::Object(data)) = strict::parse(body.as_bytes(), &strict::Limits::with_max_bytes(4 * 4096)) else {
        return Ok(Sessions::new());
    };
    if data.len() > MAX_SESSIONS {
        return Ok(Sessions::new());
    }
    let ok = data.iter().all(|(k, v)| {
        valid_session_key(k) && py::is_number(v) && py::num_f64(v).is_some_and(|f| (0.0..=4_102_444_800.0).contains(&f))
    });
    Ok(if ok { data } else { Sessions::new() })
}

/// `routine_sessions.save` (caller commits with the source checkpoint).
pub fn save(
    conn: &Connection,
    collector_id: &str,
    device: i64,
    inode: i64,
    epoch: i64,
    sessions: &Sessions,
) -> Result<()> {
    let body = spud_proto::canonical::to_string(&Value::Object(sessions.clone()));
    conn.execute(
        "INSERT INTO source_routine_context VALUES(?,?,?,?,?) ON CONFLICT(collector_id) DO UPDATE SET device=excluded.device,inode=excluded.inode,epoch=excluded.epoch,body=excluded.body",
        params![collector_id, device, inode, epoch, body],
    )?;
    Ok(())
}

/// `re.match('^'+escape(stamp)+' '+escape(host)+' '+program+r'\[([0-9]{1,10})\]: ', raw)`;
/// returns (pid, rest-after-header).
fn match_header<'a>(raw: &'a str, stamp: &str, host: &str, program: &str) -> Option<(&'a str, &'a str)> {
    let rest = raw.strip_prefix(stamp)?.strip_prefix(' ')?.strip_prefix(host)?.strip_prefix(' ')?;
    let rest = rest.strip_prefix(program)?.strip_prefix('[')?;
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if !(1..=10).contains(&digits) {
        return None;
    }
    let (pid, tail) = rest.split_at_checked(digits)?;
    let tail = tail.strip_prefix("]: ")?;
    Some((pid, tail))
}

/// Python `(.*)$` on the remainder: no newline, except one final newline.
fn rest_line(tail: &str) -> Option<&str> {
    let text = py::strip_final_newline(tail);
    (!text.contains('\n')).then_some(text)
}

/// `re.search(literal + r'(?:[ (]|$)', raw)`.
fn search_followed_by_space_paren_or_end(raw: &str, literal: &str) -> bool {
    raw.match_indices(literal).any(|(i, _)| {
        let after = raw.get(i + literal.len()..).unwrap_or("");
        after.is_empty() || after == "\n" || after.starts_with(' ') || after.starts_with('(')
    })
}

// Python binds this suffix to the selected integration account, including DNS.
fn integration_sudo_open(raw: &str, account: &str) -> bool {
    Regex::new(&format!(
        r"pam_unix\(sudo:session\): session opened for user root\(uid=0\) by {}\(uid=[0-9]+\)$",
        regex::escape(account)
    ))
    .is_ok_and(|re| re.is_match(raw))
}

fn decoder_name(record: &Map) -> std::result::Result<Option<&Value>, Rejected> {
    Ok(get(sub(record, "decoder")?, "name"))
}

fn is_str(v: Option<&Value>, s: &str) -> bool {
    matches!(v, Some(Value::String(x)) if x == s)
}

/// `routine_sessions.classify(record, collector_id, observed_at, sessions)`: true when a
/// session binding matched. Same as [`classify_sessions_binding`], without the binding.
pub fn classify_sessions(
    site: &RoutineSite,
    record: &Map,
    collector_id: &str,
    observed_at: &Value,
    sessions: &mut Sessions,
) -> std::result::Result<bool, Rejected> {
    Ok(classify_sessions_binding(site, record, collector_id, observed_at, sessions)?.is_some())
}

/// [`classify_sessions`] that names the session binding that matched (kind `session`), or `None`.
pub fn classify_sessions_binding(
    site: &RoutineSite,
    record: &Map,
    collector_id: &str,
    observed_at: &Value,
    sessions: &mut Sessions,
) -> std::result::Result<Option<BindingMatch>, Rejected> {
    if !site.applies_to(collector_id) || !is_str(get(record, "location"), "journald") {
        return Ok(None);
    }
    if let Some(found) = classify_service_sudo(site, record, observed_at, sessions) {
        return Ok(Some(found));
    }
    let agent = sub(record, "agent")?;
    let Some(bound) = binding(site, get(agent, "id"), get(agent, "name")) else {
        return Ok(None);
    };
    let hit = |yes: bool| yes.then(|| binding_id::session_match(bound));
    let (account, source_ip, command, prefix) =
        (bound.account.as_str(), bound.source_ip.as_str(), bound.command.as_deref(), bound.key_prefix());
    let hostname = match get(agent, "name") {
        Some(Value::String(s)) => s.as_str(),
        _ => return Ok(None),
    };
    let rule = sub(record, "rule")?;
    let data = sub(record, "data")?;
    let pre = sub(record, "predecoder")?;
    if !is_str(get(pre, "hostname"), hostname) {
        return Ok(None);
    }
    let rid = py_str(get(rule, "id"));
    let now = at_f64(observed_at);
    if py::int_in(get(rule, "level"), 0, 3).is_none() {
        if is_str(get(pre, "program_name"), "sudo")
            && let (Some(Value::String(stamp)), Some(Value::String(full))) =
                (get(pre, "timestamp"), get(record, "full_log"))
            && let Some((pid, _)) = match_header(full, stamp, hostname, "sudo")
        {
            sessions.remove(&format!("{prefix}{pid}"));
        }
        return Ok(None);
    }
    let decoder = decoder_name(record)?;
    let program = get(pre, "program_name");
    let raw = match record.get("full_log") {
        None => "",
        Some(Value::String(s)) => s.as_str(),
        Some(_) => return Ok(None),
    };
    if (is_str(program, "sshd") || is_str(program, "sshd-session")) && is_str(get(data, "dstuser"), account) {
        if data.contains_key("srcip") && !matches!(data.get("srcip"), Some(Value::String(s)) if s == source_ip) {
            return Ok(None);
        }
        if rid == "5715" {
            return Ok(hit(is_str(decoder, "sshd") && is_str(get(data, "srcip"), source_ip)));
        }
        if rid == "5501" || rid == "5502" {
            let action = if rid == "5501" { "opened" } else { "closed" };
            let literal = format!("pam_unix(sshd:session): session {action} for user {account}");
            return Ok(hit(is_str(decoder, "pam") && search_followed_by_space_paren_or_end(raw, &literal)));
        }
    }
    let Some(command) = command else { return Ok(None) };
    if !is_str(program, "sudo") {
        return Ok(None);
    }
    let Some(Value::String(stamp)) = get(pre, "timestamp") else { return Ok(None) };
    if !is_str(get(pre, "hostname"), hostname) {
        return Ok(None);
    }
    let Some((pid, _)) = match_header(raw, stamp, hostname, "sudo") else { return Ok(None) };
    let pid = format!("{prefix}{pid}");
    sessions.retain(|k, at| is_service_key(k) || !outside(now, at_f64(at), 120.0));
    let seed = (rid == "5402"
        && is_str(decoder, "sudo")
        && is_str(get(data, "srcuser"), account)
        && is_str(get(data, "dstuser"), "root")
        && is_str(get(data, "command"), command))
        || (rid == "5501"
            && is_str(decoder, "pam")
            && is_str(get(data, "srcuser"), account)
            && is_str(get(data, "dstuser"), "root")
            && integration_sudo_open(py::strip_final_newline(raw), account));
    if seed {
        if !sessions.contains_key(&pid) && sessions.len() >= MAX_SESSIONS {
            return Ok(None);
        }
        sessions.insert(pid, observed_at.clone());
        return Ok(hit(true));
    }
    if rid == "5502"
        && is_str(decoder, "pam")
        && is_str(get(data, "dstuser"), "root")
        && py::strip_final_newline(raw).ends_with("pam_unix(sudo:session): session closed for user root")
    {
        let at = sessions.remove(&pid);
        return Ok(hit(at.is_some_and(|at| (0.0..=120.0).contains(&(now - at_f64(&at))))));
    }
    sessions.remove(&pid);
    Ok(None)
}

// ---------------------------------------------------------------- scheduled service sudo

/// How long the command line of a scheduled sudo run is remembered for its two session lines.
const SERVICE_SECONDS: f64 = 3600.0;
/// Key stage: the command line was seen, the session has not opened.
const SERVICE_WAITING: char = '7';
/// Key stage: the session opened, it has not closed.
const SERVICE_OPEN: char = '6';

/// A key of a scheduled sudo run in the shared session table: stage digit, the agent ID, four
/// digits taken from the binding's identifier, `:`, the sudo process ID. The prefix is eight
/// digits, which neither an unscoped key (digits only) nor a scoped key (three digits before
/// the colon) ever is, so the three kinds cannot meet, and an older saved table still loads.
fn service_key(stage: char, b: &ServiceSudo, pid: &str) -> String {
    let id = binding_id::service_sudo_match(b).id;
    let n = id.get(..4).and_then(|h| u32::from_str_radix(h, 16).ok()).unwrap_or(0) % 10_000;
    format!("{stage}{}{n:04}:{pid}", b.agent_id)
}

fn is_service_key(key: &str) -> bool {
    key.split_once(':').is_some_and(|(prefix, _)| prefix.len() == 8)
}

fn service_fresh(sessions: &Sessions, key: &str, now: f64) -> Option<Value> {
    let at = sessions.get(key)?;
    (0.0..=SERVICE_SECONDS).contains(&(now - at_f64(at))).then(|| at.clone())
}

/// `pam_unix(sudo:session): session opened for user RUNAS(uid=N) by ACCOUNT(uid=M)`, nothing else.
fn service_open_text(text: &str, runas: &str, account: &str) -> bool {
    let digits = |r: &str| -> Option<usize> {
        let n = r.bytes().take_while(u8::is_ascii_digit).count();
        (1..=10).contains(&n).then_some(n)
    };
    let Some(rest) = text
        .strip_prefix("pam_unix(sudo:session): session opened for user ")
        .and_then(|r| r.strip_prefix(runas))
        .and_then(|r| r.strip_prefix("(uid="))
    else {
        return false;
    };
    let Some(rest) = digits(rest).and_then(|n| rest.get(n..)).and_then(|r| r.strip_prefix(") by ")) else {
        return false;
    };
    let Some(rest) = rest.strip_prefix(account).and_then(|r| r.strip_prefix("(uid=")) else { return false };
    digits(rest).and_then(|n| rest.get(n..)) == Some(")")
}

/// Strip sudo's syslog `%8s` username padding (or the legacy 4-space prefix) before comparing the
/// whole command line. Any other leading whitespace is kept so unexpected padding still fails the
/// exact line check.
pub(crate) fn strip_sudo_padding<'a>(text: &'a str, account: &str) -> &'a str {
    let spaces = text.bytes().take_while(|&b| b == b' ').count();
    let sudo_pad = 8usize.saturating_sub(account.len());
    if spaces == 0 || spaces == 4 || spaces == sudo_pad { text.get(spaces..).unwrap_or(text) } else { text }
}

/// A scheduled service-account sudo run (the `service_sudo` bindings). Three lines of the
/// program `sudo` make one run: the command line, then the session opening and closing. The
/// command line is routine only when the whole line is exactly the binding's (so a line with a
/// `TTY=` member is not), and it makes the sudo process ID remembered for an hour; each of the
/// two session lines is routine only for a remembered process, once, and for the binding's own
/// accounts. Never raises: a record of an unexpected shape is simply not this kind, and the
/// caller goes on to the other checks as before. With no such binding it changes nothing.
fn classify_service_sudo(
    site: &RoutineSite,
    record: &Map,
    observed_at: &Value,
    sessions: &mut Sessions,
) -> Option<BindingMatch> {
    let all = &site.rules().service_sudo;
    if all.is_empty() {
        return None;
    }
    fn obj<'a>(m: &'a Map, k: &str) -> Option<&'a Map> {
        m.get(k).and_then(Value::as_object)
    }
    let agent = obj(record, "agent")?;
    let (Some(Value::String(id)), Some(Value::String(host))) = (agent.get("id"), agent.get("name")) else {
        return None;
    };
    let mine: Vec<&ServiceSudo> = all.iter().filter(|b| b.agent_id == *id && b.host == *host).collect();
    if mine.is_empty() {
        return None;
    }
    let pre = obj(record, "predecoder")?;
    let (rule, data) = (obj(record, "rule")?, obj(record, "data")?);
    if !is_str(pre.get("hostname"), host)
        || !is_str(pre.get("program_name"), "sudo")
        || py::int_in(rule.get("level"), 0, 3).is_none()
    {
        return None;
    }
    let (Some(Value::String(raw)), Some(Value::String(stamp))) = (record.get("full_log"), pre.get("timestamp")) else {
        return None;
    };
    let (pid, tail) = match_header(raw, stamp, host, "sudo")?;
    let text = rest_line(tail)?;
    let now = at_f64(observed_at);
    if !py::is_number(observed_at) || !now.is_finite() {
        return None;
    }
    let decoder = obj(record, "decoder").and_then(|d| d.get("name"));
    let rid = py_str(rule.get("id"));
    let user = |k: &str, want: &str| is_str(data.get(k), want);
    sessions.retain(|k, at| !is_service_key(k) || (0.0..=SERVICE_SECONDS).contains(&(now - at_f64(at))));
    match rid.as_str() {
        "5402" | "5407" if is_str(decoder, "sudo") => {
            let b = mine.iter().find(|b| {
                strip_sudo_padding(text, &b.account) == b.command_line()
                    && data.len() == 4
                    && user("srcuser", &b.account)
                    && user("dstuser", &b.runas)
                    && user("pwd", &b.cwd)
                    && user("command", &b.command)
            })?;
            let (waiting, open) = (service_key(SERVICE_WAITING, b, pid), service_key(SERVICE_OPEN, b, pid));
            sessions.remove(&open);
            if !sessions.contains_key(&waiting) && sessions.len() >= MAX_SESSIONS {
                return None;
            }
            sessions.insert(waiting, observed_at.clone());
            Some(binding_id::service_sudo_match(b))
        }
        "5501" if is_str(decoder, "pam") => {
            let b = mine.iter().find(|b| {
                service_open_text(text, &b.runas, &b.account)
                    && user("srcuser", &b.account)
                    && user("dstuser", &b.runas)
                    && service_fresh(sessions, &service_key(SERVICE_WAITING, b, pid), now).is_some()
            })?;
            let at = service_fresh(sessions, &service_key(SERVICE_WAITING, b, pid), now)?;
            sessions.remove(&service_key(SERVICE_WAITING, b, pid));
            sessions.insert(service_key(SERVICE_OPEN, b, pid), at);
            Some(binding_id::service_sudo_match(b))
        }
        "5502" if is_str(decoder, "pam") => {
            let b = mine.iter().find(|b| {
                text == format!("pam_unix(sudo:session): session closed for user {}", b.runas)
                    && user("dstuser", &b.runas)
                    && service_fresh(sessions, &service_key(SERVICE_OPEN, b, pid), now).is_some()
            })?;
            sessions.remove(&service_key(SERVICE_OPEN, b, pid));
            Some(binding_id::service_sudo_match(b))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------- admin_sessions

const SUDO_PREFIX: &str = "8";
const SUDO_SECONDS: f64 = 120.0;
const SESSION_SECONDS: f64 = 300.0;
const ADMIN_PREFIX: &str = "9";

/// Python `(agent.get('id'), agent.get('name'))` as a dict key: unhashable values raise.
fn agent_key(agent: &Map) -> std::result::Result<(Option<&str>, Option<&str>), Rejected> {
    fn part(v: Option<&Value>) -> std::result::Result<Option<&str>, Rejected> {
        match v {
            Some(Value::Array(_) | Value::Object(_)) => Err(TYPE_ERROR),
            Some(Value::String(s)) => Ok(Some(s.as_str())),
            _ => Ok(None),
        }
    }
    Ok((part(get(agent, "id"))?, part(get(agent, "name"))?))
}

fn approved<'a>(site: &'a RoutineSite, key: (Option<&str>, Option<&str>)) -> Option<&'a crate::site::AdminSsh> {
    let (Some(id), Some(name)) = key else { return None };
    site.rules().admin_ssh.iter().find(|a| a.agent_id == id && a.host == name)
}

fn approved_sudo<'a>(site: &'a RoutineSite, key: (Option<&str>, Option<&str>)) -> Option<&'a AdminSudo> {
    let (Some(id), Some(name)) = key else { return None };
    site.rules().admin_sudo.iter().find(|a| a.agent_id == id && a.host == name)
}

/// The operator-tool grammar for `prepare` is anchored on the site's job root.
fn stopgap_regex(exec: &str, job_root: &str) -> Option<Regex> {
    Regex::new(&format!(
        concat!(
            r"^{} (?:",
            r"(identity-observe) production --hash|(probe-client) production|(start|abort) [0-9a-f]{{32}}|",
            r"(prepare) {}(?:[a-z0-9][a-z0-9._-]{{0,95}}/){{1,3}}evidence/PLAN\.json)$"
        ),
        regex::escape(exec),
        regex::escape(job_root)
    ))
    .ok()
}

/// `admin_sessions.stopgap_subcommand(agent, account, command)`.
pub fn stopgap_subcommand(
    site: &RoutineSite,
    agent: Option<&Value>,
    account: Option<&Value>,
    command: Option<&Value>,
) -> std::result::Result<Option<String>, Rejected> {
    let Some(Value::Object(agent)) = agent else { return Ok(None) };
    let key = agent_key(agent)?;
    let Some(approval) = approved_sudo(site, key) else { return Ok(None) };
    let Some(stopgap) = &approval.stopgap else { return Ok(None) };
    if !is_str(account, &approval.account) {
        return Ok(None);
    }
    let Some(Value::String(command)) = command else { return Ok(None) };
    if command.chars().count() > 400 {
        return Ok(None);
    }
    let Some(re) = stopgap_regex(&stopgap.exec, &stopgap.job_root) else { return Ok(None) };
    Ok(re
        .captures(command)
        .and_then(|c| c.iter().skip(1).flatten().find(|m| !m.as_str().is_empty()).map(|m| m.as_str().to_owned())))
}

/// `admin_sessions.stopgap_counter(record)`.
pub fn stopgap_counter(site: &RoutineSite, record: &Map) -> std::result::Result<Option<String>, Rejected> {
    Ok(stopgap_counter_matched(site, record)?.map(|(counter, _)| counter))
}

/// [`stopgap_counter`] that also names the sudo approval (kind `admin_sudo`) the counter
/// came from.
pub fn stopgap_counter_matched(
    site: &RoutineSite,
    record: &Map,
) -> std::result::Result<Option<(String, BindingMatch)>, Rejected> {
    let (Some(Value::Object(data)), Some(Value::Object(rule))) = (get(record, "data"), get(record, "rule")) else {
        return Ok(None);
    };
    // The approval the counter came from: the same agent id and name lookup both paths used.
    let approval = || {
        let agent = record.get("agent").and_then(Value::as_object)?;
        approved_sudo(site, (agent.get("id").and_then(Value::as_str), agent.get("name").and_then(Value::as_str)))
    };
    if py_str(get(rule, "id")) == "5407" {
        return Ok(runas_data(site, record.get("agent"), data)
            .then(|| {
                approval().map(|a| {
                    ("routine_stopgap_nas_gpu_supervisor_status_retained".to_owned(), binding_id::admin_sudo_match(a))
                })
            })
            .flatten());
    }
    if py_str(get(rule, "id")) != "5402" {
        return Ok(None);
    }
    let sub = stopgap_subcommand(site, get(record, "agent"), get(data, "srcuser"), get(data, "command"))?;
    Ok(sub.and_then(|s| {
        approval().map(|a| {
            (format!("routine_stopgap_nas_exec_{}_retained", s.replace('-', "_")), binding_id::admin_sudo_match(a))
        })
    }))
}

/// The exact observed `root -> account` sudo form for the approved agent.
fn runas_data(site: &RoutineSite, agent: Option<&Value>, data: &Map) -> bool {
    let Some(agent) = agent.and_then(Value::as_object) else { return false };
    let key = (agent.get("id").and_then(Value::as_str), agent.get("name").and_then(Value::as_str));
    let Some(approval) = approved_sudo(site, key) else { return false };
    let Some(run) = &approval.runas else { return false };
    data.len() == 4
        && is_str(data.get("srcuser"), "root")
        && is_str(data.get("dstuser"), &approval.account)
        && is_str(data.get("pwd"), &run.pwd)
        && is_str(data.get("command"), &run.command)
}

fn prune(sessions: &mut Sessions, prefix: &str, now: f64, window: f64) {
    sessions.retain(|k, at| {
        let stale = k.starts_with(prefix)
            && k.split(':').next().is_some_and(|p| p.chars().count() == 4)
            && outside(now, at_f64(at), window);
        !stale
    });
}

fn admin_sudo_open(text: &str, account: &str) -> bool {
    Regex::new(&format!(
        r"^pam_unix\(sudo:session\): session opened for user root\(uid=0\) by {}\(uid=[0-9]{{1,10}}\)$",
        regex::escape(account)
    ))
    .is_ok_and(|re| re.is_match(text))
}

fn classify_sudo(
    site: &RoutineSite,
    record: &Map,
    agent: &Map,
    observed_at: &Value,
    sessions: &mut Sessions,
) -> std::result::Result<Option<BindingMatch>, Rejected> {
    let key_parts = agent_key(agent)?;
    let Some(approval) = approved_sudo(site, key_parts) else { return Ok(None) };
    let hit = |yes: bool| yes.then(|| binding_id::admin_sudo_match(approval));
    let (account, command) = (approval.account.as_str(), approval.command.as_str());
    let (Some(agent_id), Some(hostname)) = key_parts else { return Ok(None) };
    let (Some(Value::Object(rule)), Some(Value::Object(data)), Some(Value::Object(pre))) =
        (record.get("rule"), record.get("data"), record.get("predecoder"))
    else {
        // Python: missing members default to {} (then fail the later checks).
        return Ok(None);
    };
    let now = at_f64(observed_at);
    let rid = py_str(get(rule, "id"));
    if py::int_in(get(rule, "level"), 0, 3).is_none() || !matches!(rid.as_str(), "5402" | "5407" | "5501" | "5502") {
        return Ok(None);
    }
    let (Some(Value::String(raw)), Some(Value::String(stamp))) = (get(record, "full_log"), get(pre, "timestamp"))
    else {
        return Ok(None);
    };
    if !is_str(get(pre, "hostname"), hostname) || !is_str(get(pre, "program_name"), "sudo") {
        return Ok(None);
    }
    let Some((pid, tail)) = match_header(raw, stamp, hostname, "sudo") else { return Ok(None) };
    let Some(text) = rest_line(tail) else { return Ok(None) };
    prune(sessions, SUDO_PREFIX, now, SUDO_SECONDS);
    let key = format!("{SUDO_PREFIX}{agent_id}:{pid}");
    let decoder = decoder_name(record)?;
    if rid == "5407" {
        let Some(run) = &approval.runas else { return Ok(None) };
        return Ok(hit(is_str(decoder, "sudo")
            && runas_data(site, Some(&Value::Object(agent.clone())), data)
            && text == format!("    root : PWD={} ; USER={account} ; COMMAND={}", run.pwd, run.command)));
    }
    if rid == "5402" {
        if !is_str(decoder, "sudo") || !is_str(get(data, "srcuser"), account) || !is_str(get(data, "dstuser"), "root") {
            return Ok(None);
        }
        if !is_str(get(data, "command"), command) {
            let agent_value = Value::Object(agent.clone());
            return Ok(hit(stopgap_subcommand(
                site,
                Some(&agent_value),
                Some(&Value::from(account)),
                get(data, "command"),
            )?
            .is_some()));
        }
        if !sessions.contains_key(&key) && sessions.len() >= 32 {
            return Ok(None);
        }
        sessions.insert(key, observed_at.clone());
        return Ok(hit(true));
    }
    let fresh = sessions.get(&key).is_some_and(|at| (0.0..=SUDO_SECONDS).contains(&(now - at_f64(at))));
    if !is_str(decoder, "pam") || !fresh {
        return Ok(None);
    }
    if rid == "5501" {
        return Ok(hit(admin_sudo_open(text, account)));
    }
    if text != "pam_unix(sudo:session): session closed for user root" {
        return Ok(None);
    }
    sessions.remove(&key);
    Ok(hit(true))
}

fn ssh_accepted(text: &str, account: &str, source_ip: &str, fingerprint: &str) -> bool {
    let Some(rest) = text
        .strip_prefix("Accepted publickey for ")
        .and_then(|r| r.strip_prefix(account))
        .and_then(|r| r.strip_prefix(" from "))
        .and_then(|r| r.strip_prefix(source_ip))
        .and_then(|r| r.strip_prefix(" port "))
    else {
        return false;
    };
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if !(1..=5).contains(&digits) {
        return false;
    }
    let Some(rest) = rest.get(digits..).and_then(|r| r.strip_prefix(" ssh2: ")) else { return false };
    let kind = rest.bytes().take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'-').count();
    if !(3..=20).contains(&kind) {
        return false;
    }
    rest.get(kind..).and_then(|r| r.strip_prefix(' ')) == Some(fingerprint)
}

fn ssh_session_opened(text: &str, account: &str) -> bool {
    let Some(rest) = text
        .strip_prefix("pam_unix(sshd:session): session opened for user ")
        .and_then(|r| r.strip_prefix(account))
        .and_then(|r| r.strip_prefix("(uid="))
    else {
        return false;
    };
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if !(1..=10).contains(&digits) {
        return false;
    }
    rest.get(digits..)
        .and_then(|r| r.strip_prefix(") by "))
        .and_then(|r| r.strip_prefix(account))
        .is_some_and(|r| r == "(uid=0)")
}

/// `admin_sessions.classify(record, collector_id, observed_at, sessions)`: true when an
/// administrator approval matched. Same as [`classify_admin_binding`], without the binding.
pub fn classify_admin(
    site: &RoutineSite,
    record: &Map,
    collector_id: &str,
    observed_at: &Value,
    sessions: Option<&mut Sessions>,
) -> std::result::Result<bool, Rejected> {
    Ok(classify_admin_binding(site, record, collector_id, observed_at, sessions)?.is_some())
}

/// [`classify_admin`] that names the approval that matched: kind `admin_sudo` for a sudo
/// record, `admin_ssh` for an SSH session record, or `None`.
pub fn classify_admin_binding(
    site: &RoutineSite,
    record: &Map,
    collector_id: &str,
    observed_at: &Value,
    sessions: Option<&mut Sessions>,
) -> std::result::Result<Option<BindingMatch>, Rejected> {
    let Some(sessions) = sessions else { return Ok(None) };
    if !site.applies_to(collector_id) || !is_str(get(record, "location"), "journald") {
        return Ok(None);
    }
    let agent = match record.get("agent") {
        None => py::empty_map(),
        Some(Value::Object(a)) => a,
        Some(_) => return Ok(None),
    };
    if is_str(get(sub(record, "predecoder")?, "program_name"), "sudo") {
        return classify_sudo(site, record, agent, observed_at, sessions);
    }
    let key_parts = agent_key(agent)?;
    let Some(approval) = approved(site, key_parts) else { return Ok(None) };
    let hit = |yes: bool| yes.then(|| binding_id::admin_ssh_match(approval));
    let (account, source_ip, fingerprint) =
        (approval.account.as_str(), approval.source_ip.as_str(), approval.fingerprint.as_str());
    let (Some(agent_id), Some(hostname)) = key_parts else { return Ok(None) };
    let (Some(Value::Object(rule)), Some(Value::Object(data)), Some(Value::Object(pre))) =
        (record.get("rule"), record.get("data"), record.get("predecoder"))
    else {
        return Ok(None);
    };
    let now = at_f64(observed_at);
    let rid = py_str(get(rule, "id"));
    if py::int_in(get(rule, "level"), 0, 3).is_none() || !matches!(rid.as_str(), "5715" | "5501" | "5502") {
        return Ok(None);
    }
    let (Some(Value::String(raw)), Some(Value::String(stamp))) = (get(record, "full_log"), get(pre, "timestamp"))
    else {
        return Ok(None);
    };
    if !is_str(get(pre, "hostname"), hostname) {
        return Ok(None);
    }
    let (program, header) = match match_header(raw, stamp, hostname, "sshd") {
        Some(h) => ("sshd", Some(h)),
        None => ("sshd-session", match_header(raw, stamp, hostname, "sshd-session")),
    };
    let Some((pid, tail)) = header else { return Ok(None) };
    let Some(text) = rest_line(tail) else { return Ok(None) };
    if !is_str(get(pre, "program_name"), program) {
        return Ok(None);
    }
    prune(sessions, ADMIN_PREFIX, now, SESSION_SECONDS);
    let key = format!("{ADMIN_PREFIX}{agent_id}:{pid}");
    if rid == "5715" {
        if !ssh_accepted(text, account, source_ip, fingerprint)
            || !is_str(decoder_name(record)?, "sshd")
            || !is_str(get(data, "srcip"), source_ip)
            || !is_str(get(data, "dstuser"), account)
        {
            return Ok(None);
        }
        if !sessions.contains_key(&key) && sessions.len() >= 32 {
            return Ok(None);
        }
        sessions.insert(key, observed_at.clone());
        return Ok(hit(true));
    }
    if !is_str(decoder_name(record)?, "pam") || !sessions.contains_key(&key) {
        return Ok(None);
    }
    let fresh = sessions.get(&key).is_some_and(|at| (0.0..=SESSION_SECONDS).contains(&(now - at_f64(at))));
    if !fresh {
        sessions.remove(&key);
        return Ok(None);
    }
    if rid == "5501" {
        return Ok(hit(ssh_session_opened(text, account)));
    }
    if text != format!("pam_unix(sshd:session): session closed for user {account}") {
        return Ok(None);
    }
    sessions.remove(&key);
    Ok(hit(true))
}

// ---------------------------------------------------------------- integration sessions

/// `collector.routine_integration_session(record, collector_id)`: true when the integration
/// binding matched. Same as [`routine_integration_session_binding`], without the binding.
pub fn routine_integration_session(
    site: &RoutineSite,
    record: &Map,
    collector_id: &str,
) -> std::result::Result<bool, Rejected> {
    Ok(routine_integration_session_binding(site, record, collector_id)?.is_some())
}

/// [`routine_integration_session`] that names the binding (kind `integration`), or `None`.
pub fn routine_integration_session_binding(
    site: &RoutineSite,
    record: &Map,
    collector_id: &str,
) -> std::result::Result<Option<BindingMatch>, Rejected> {
    if !site.applies_to(collector_id) {
        return Ok(None);
    }
    let Some(integration) = &site.rules().integration else { return Ok(None) };
    if !is_str(get(sub(record, "agent")?, "id"), &integration.agent_id) || !is_str(get(record, "location"), "journald")
    {
        return Ok(None);
    }
    let rule = sub(record, "rule")?;
    let data = sub(record, "data")?;
    if py::int_in(get(rule, "level"), 0, 3).is_none() {
        return Ok(None);
    }
    let Some(Value::String(account)) = get(data, "dstuser") else { return Ok(None) };
    if !integration.accounts.contains(account) {
        return Ok(None);
    }
    let rid = py_str(get(rule, "id"));
    let decoder = decoder_name(record)?;
    let hit = |yes: bool| yes.then(|| binding_id::integration_match(integration));
    if rid == "5715" {
        return Ok(hit(is_str(decoder, "sshd") && is_str(get(data, "srcip"), &integration.source_ip)));
    }
    if (rid == "5501" || rid == "5502") && is_str(decoder, "pam") {
        let text = match record.get("full_log") {
            None => "",
            Some(Value::String(s)) => s.as_str(),
            Some(_) => return Ok(None),
        };
        let action = if rid == "5501" { "opened" } else { "closed" };
        let literal = format!("pam_unix(sshd:session): session {action} for user {account}");
        return Ok(hit(search_followed_by_space_paren_or_end(text, &literal)));
    }
    Ok(None)
}

// ---------------------------------------------------------------- audit stopgap

/// `routine_sessions.AUDIT_FAMILIES` keys.
pub const AUDIT_FAMILY_NAMES: [&str; 4] = ["docker_healthcheck", "no_mptcp_containers", "sysstat_sa1", "dpkg_savelog"];

const AUDIT_RECORD_KEYS: [&str; 8] = ["agent", "data", "decoder", "id", "location", "manager", "rule", "timestamp"];
const AUDIT_KEYS: [&str; 25] = [
    "arch", "auid", "command", "cwd", "egid", "euid", "exe", "execve", "exit", "file", "fsgid", "fsuid", "gid", "id",
    "key", "pid", "ppid", "session", "sgid", "success", "suid", "syscall", "tty", "type", "uid",
];
const AUDIT_FIXED: [(&str, &str); 18] = [
    ("type", "SYSCALL"),
    ("arch", "c000003e"),
    ("syscall", "59"),
    ("success", "yes"),
    ("exit", "0"),
    ("tty", "(none)"),
    ("session", "4294967295"),
    ("key", "defense_exec"),
    ("exe", "/usr/bin/dash"),
    ("auid", "4294967295"),
    ("uid", "0"),
    ("euid", "0"),
    ("suid", "0"),
    ("fsuid", "0"),
    ("gid", "0"),
    ("egid", "0"),
    ("sgid", "0"),
    ("fsgid", "0"),
];

fn audit_rule() -> Map {
    let strs = |v: &[&str]| Value::Array(v.iter().map(|s| Value::from(*s)).collect());
    let mut mitre = Map::new();
    mitre.insert("id".into(), strs(&["T1059"]));
    mitre.insert("tactic".into(), strs(&["Execution"]));
    mitre.insert("technique".into(), strs(&["Command and Scripting Interpreter"]));
    let mut rule = Map::new();
    rule.insert("id".into(), "100743".into());
    rule.insert("level".into(), Value::from(7));
    rule.insert("mail".into(), Value::Bool(false));
    rule.insert("groups".into(), strs(&["defense_exec", "audit"]));
    rule.insert(
        "description".into(),
        "Root shell launched without a login session; investigate service context".into(),
    );
    rule.insert("mitre".into(), Value::Object(mitre));
    rule
}

static AUDIT_RULE: LazyLock<Map> = LazyLock::new(audit_rule);

/// The exact `rule` member a routine classifier compares as a whole object, for the rule
/// ids that have one (today only `100743`, see [`classify_audit`]); `None` for every other
/// id. A manager that writes the `rule` member of a record it decided itself writes this
/// object for such an id, so the routine check sees the same rule a recorded alert carried.
pub fn fixed_rule(rule_id: &str) -> Option<&'static Map> {
    (rule_id == "100743").then(|| &*AUDIT_RULE)
}

fn same_python_type(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.is_integer() == y.is_integer(),
        _ => std::mem::discriminant(a) == std::mem::discriminant(b),
    }
}

fn audit_agent_ok(host: &AuditHost, agent: &Map) -> bool {
    let mut expected: Vec<(&str, &str)> = vec![("id", &host.agent_id), ("name", &host.host)];
    if let Some(ip) = &host.ip {
        expected.push(("ip", ip));
    }
    agent.len() == expected.len() && expected.iter().all(|(k, v)| is_str(agent.get(*k), v))
}

fn audit_family(host: &AuditHost, argv: &[&str]) -> Option<&'static str> {
    const SAVELOG: [&str; 4] = ["/bin/sh", "/usr/bin/savelog", "-c", "7"];
    let allowed = |family: &str| host.families.iter().any(|f| f == family);
    match argv {
        ["sh", "/healthcheck.sh"] if allowed("docker_healthcheck") => return Some("docker_healthcheck"),
        ["/bin/sh", "/usr/local/sbin/no-mptcp-containers.sh"] if allowed("no_mptcp_containers") => {
            return Some("no_mptcp_containers");
        }
        ["/bin/sh", "/usr/lib/sysstat/sa1", "1", "1"] if allowed("sysstat_sa1") => return Some("sysstat_sa1"),
        _ => {}
    }
    let (head, name) = argv.split_at_checked(4)?;
    let [name] = name else { return None };
    if head != SAVELOG || !allowed("dpkg_savelog") {
        return None;
    }
    host.savelog_names.iter().any(|n| n == name).then_some("dpkg_savelog")
}

fn family_fixed(family: &str) -> (&'static str, &'static str, &'static str) {
    match family {
        "docker_healthcheck" => ("sh", "/", "/usr/bin/sh"),
        "no_mptcp_containers" => ("sh", "/", "/bin/sh"),
        "sysstat_sa1" => ("sa1", "/", "/usr/lib/sysstat/sa1"),
        _ => ("savelog", "/var/backups", "/usr/bin/savelog"),
    }
}

/// `routine_sessions.classify_audit(record, collector_id)`: the bound family for
/// an exact routine rule-100743 record, else `None`. Never raises. Same as
/// [`classify_audit_binding`], without the binding.
pub fn classify_audit(site: &RoutineSite, record: &Value, collector_id: &str) -> Option<&'static str> {
    classify_audit_binding(site, record, collector_id).map(|(family, _)| family)
}

/// [`classify_audit`] that also names the host binding that matched (kind `audit_host`). The
/// identifier is that of the host's whole entry; the family says which of its commands ran.
pub fn classify_audit_binding(
    site: &RoutineSite,
    record: &Value,
    collector_id: &str,
) -> Option<(&'static str, BindingMatch)> {
    if !site.applies_to(collector_id) {
        return None;
    }
    let Value::Object(record) = record else { return None };
    if !py::has_exact_keys(record, &AUDIT_RECORD_KEYS) {
        return None;
    }
    let (Value::Object(agent), Value::Object(rule), Value::Object(data)) =
        (record.get("agent")?, record.get("rule")?, record.get("data")?)
    else {
        return None;
    };
    let mut manager = Map::new();
    manager.insert("name".into(), site.manager_name().into());
    let mut decoder = Map::new();
    decoder.insert("name".into(), "auditd".into());
    decoder.insert("parent".into(), "auditd".into());
    if !is_str(record.get("location"), "/var/log/audit/audit.log")
        || !py_eq(record.get("manager")?, &Value::Object(manager))
        || !py_eq(record.get("decoder")?, &Value::Object(decoder))
        || !py::has_exact_keys(data, &["audit"])
    {
        return None;
    }
    let Some(Value::String(host)) = agent.get("name") else { return None };
    let audit_host = site.rules().audit_host.iter().find(|h| h.host == *host)?;
    if !audit_agent_ok(audit_host, agent) {
        return None;
    }
    let expected = &*AUDIT_RULE;
    let keys_ok = rule.keys().filter(|k| *k != "firedtimes").count() == expected.len()
        && expected.keys().all(|k| rule.contains_key(k));
    if !keys_ok || expected.iter().any(|(k, v)| rule.get(k).is_none_or(|r| !py_eq(r, v) || !same_python_type(r, v))) {
        return None;
    }
    let Value::Object(audit) = data.get("audit")? else { return None };
    if !py::has_exact_keys(audit, &AUDIT_KEYS) || AUDIT_FIXED.iter().any(|(k, v)| !is_str(audit.get(*k), v)) {
        return None;
    }
    let (Value::Object(execve), Value::Object(item)) = (audit.get("execve")?, audit.get("file")?) else { return None };
    if !py::has_exact_keys(item, &["inode", "mode", "name"]) || !is_str(item.get("mode"), "0100755") {
        return None;
    }
    let Some(Value::String(argc)) = execve.get("argc") else { return None };
    let argc: usize = match argc.as_bytes() {
        [d @ b'1'..=b'9'] => usize::from(d - b'0'),
        _ => return None,
    };
    if execve.len() != argc + 1 || (0..argc).any(|i| !execve.contains_key(&format!("a{i}"))) {
        return None;
    }
    let mut argv = Vec::with_capacity(argc);
    for i in 0..argc {
        let Some(Value::String(a)) = execve.get(&format!("a{i}")) else { return None };
        argv.push(a.as_str());
    }
    let family = audit_family(audit_host, &argv)?;
    let (command, cwd, name) = family_fixed(family);
    (is_str(audit.get("command"), command) && is_str(audit.get("cwd"), cwd) && is_str(item.get("name"), name))
        .then(|| (family, binding_id::audit_host_match(audit_host)))
}

// ---------------------------------------------------------------- package_context

/// `package_context.LOCATION`.
pub const DPKG_LOCATION: &str = "/var/log/dpkg.log";
/// `package_context.WINDOW_SECONDS`.
pub const PACKAGE_WINDOW_SECONDS: i64 = 900;
/// `package_context.MAX_ROWS`.
pub const PACKAGE_MAX_ROWS: usize = 256;

/// `package_context.classify(record, collector_id)`. Same as [`classify_package_binding`],
/// without the binding.
pub fn classify_package(site: &RoutineSite, record: &Map, collector_id: &str) -> bool {
    classify_package_binding(site, record, collector_id).is_some()
}

/// [`classify_package`] that names the binding (kind `package`: the site's collector as a
/// whole, since package context has no finer binding), or `None`.
pub fn classify_package_binding(site: &RoutineSite, record: &Map, collector_id: &str) -> Option<BindingMatch> {
    if !site.applies_to(collector_id) || !is_str(get(record, "location"), DPKG_LOCATION) {
        return None;
    }
    let rule = match record.get("rule") {
        None => py::empty_map(),
        Some(Value::Object(r)) => r,
        Some(_) => return None,
    };
    if !matches!(py_str(get(rule, "id")).as_str(), "2901" | "2902" | "2904") {
        return None;
    }
    let groups_ok = match rule.get("groups") {
        None => false,
        Some(Value::Array(g)) => g.iter().any(|v| is_str(Some(v), "dpkg")),
        Some(_) => false,
    };
    (py::int_in(get(rule, "level"), 0, 7).is_some() && groups_ok)
        .then(|| binding_id::package_match(site.collector_id()))
}

/// `package_context.eligible_seed(event)`.
pub fn package_eligible_seed(site: &RoutineSite, event: &Map) -> bool {
    let meta = py::obj(event.get("source_metadata"));
    is_str(event.get("source_format"), "wazuh-alert")
        && py::as_str(event.get("collector_id")).is_some_and(|c| site.applies_to(c))
        && is_str(event.get("provenance"), "verified_local_manager_file")
        && matches!(event.get("signature_id"), Some(Value::String(s)) if matches!(s.as_str(), "550" | "553" | "554"))
        && meta.is_some_and(|m| {
            matches!(m.get("agent_id_claim"), Some(Value::String(_)))
                && matches!(m.get("manager_name_claim"), Some(Value::String(_)))
        })
}

/// `package_context.for_event(queue, event)`: bounded summary of preceding
/// same-agent dpkg activity, or `None`.
pub fn package_for_event(site: &RoutineSite, conn: &Connection, event: &Map) -> Result<Option<Map>> {
    if !package_eligible_seed(site, event) {
        return Ok(None);
    }
    let meta = py::obj(event.get("source_metadata")).ok_or(Rejected::new("package_context_scope"))?;
    let agent = py::as_str(meta.get("agent_id_claim")).unwrap_or_default();
    let manager = py::as_str(meta.get("manager_name_claim")).unwrap_or_default();
    let seed_at = event.get("observed_at").and_then(py::num_f64).ok_or(Rejected::new("package_context_time"))?;
    let mut stmt = conn.prepare(
        "SELECT event_json FROM source_routine
        WHERE json_extract(event_json,'$.collector_id')=?
          AND json_extract(event_json,'$.source_metadata.agent_id_claim')=?
          AND json_extract(event_json,'$.source_metadata.manager_name_claim')=?
          AND json_extract(event_json,'$.signature_id') IN ('2901','2902','2904')
          AND json_extract(event_json,'$.observed_at') BETWEEN ? AND ?
        ORDER BY json_extract(event_json,'$.observed_at') DESC LIMIT ?",
    )?;
    let limit = i64::try_from(PACKAGE_MAX_ROWS + 1).unwrap_or(257);
    let rows: Vec<String> = stmt
        .query_map(
            params![
                site.collector_id(),
                agent,
                manager,
                seed_at - PACKAGE_WINDOW_SECONDS as f64,
                seed_at + 60.0,
                limit
            ],
            |r| r.get::<_, String>(0),
        )?
        .collect::<std::result::Result<_, _>>()?;
    if rows.is_empty() {
        return Ok(None);
    }
    let (mut requested, mut installed, mut half) = (0i64, 0i64, 0i64);
    let mut first: Option<Value> = None;
    let mut last: Option<Value> = None;
    for body in rows.iter().take(PACKAGE_MAX_ROWS) {
        let Value::Object(item) = strict::parse(body.as_bytes(), &strict::Limits::EVENT)
            .map_err(|_| Rejected::new("package_context_scope"))?
        else {
            return Err(Rejected::new("package_context_scope").into());
        };
        let claim = py::obj(item.get("source_metadata")).and_then(|m| m.get("agent_id_claim"));
        if !is_str(claim, agent) {
            return Err(Rejected::new("package_context_scope").into());
        }
        match py::as_str(item.get("signature_id")) {
            Some("2901") => requested += 1,
            Some("2902") => installed += 1,
            Some("2904") => half += 1,
            _ => return Err(Rejected::new("package_context_scope").into()),
        }
        let at = item.get("observed_at").cloned().unwrap_or(Value::Null);
        if first.as_ref().is_none_or(|f| py::py_cmp_num(&at, f) == Some(std::cmp::Ordering::Less)) {
            first = Some(at.clone());
        }
        if last.as_ref().is_none_or(|l| py::py_cmp_num(&at, l) == Some(std::cmp::Ordering::Greater)) {
            last = Some(at);
        }
    }
    let mut summary = Map::new();
    summary.insert(
        "relationship".into(),
        "Same Wazuh agent ID claim; dpkg activity in the 15 minutes before this file change (plus one minute after). Context only: it does not prove this file came from a package.".into(),
    );
    summary.insert("package_events".into(), Value::from(requested + installed + half));
    summary.insert("installed".into(), Value::from(installed));
    summary.insert("requested".into(), Value::from(requested));
    summary.insert("half_configured".into(), Value::from(half));
    summary.insert("first_at".into(), first.unwrap_or(Value::Null));
    summary.insert("last_at".into(), last.unwrap_or(Value::Null));
    summary.insert("window_seconds".into(), Value::from(PACKAGE_WINDOW_SECONDS));
    summary.insert("truncated".into(), Value::Bool(rows.len() > PACKAGE_MAX_ROWS));
    summary.insert("agent_id_claim".into(), agent.into());
    validate_package_summary(&summary, event)?;
    Ok(Some(summary))
}

/// `package_context.validate_summary(summary, event)`; returns its digest.
pub fn validate_package_summary(summary: &Map, event: &Map) -> std::result::Result<spud_proto::Sha256Hex, Rejected> {
    const KEYS: [&str; 10] = [
        "relationship",
        "package_events",
        "installed",
        "requested",
        "half_configured",
        "first_at",
        "last_at",
        "window_seconds",
        "truncated",
        "agent_id_claim",
    ];
    if !py::has_exact_keys(summary, &KEYS) {
        return Err(Rejected::new("package_context_shape"));
    }
    let claim = py::obj(event.get("source_metadata")).and_then(|m| m.get("agent_id_claim"));
    let ok = match (summary.get("agent_id_claim"), claim) {
        (Some(a), Some(b)) => py_eq(a, b),
        (Some(Value::Null), None) => true,
        _ => false,
    };
    if !ok {
        return Err(Rejected::new("package_context_scope"));
    }
    for key in ["package_events", "installed", "requested", "half_configured"] {
        if py::int_in(summary.get(key), 0, PACKAGE_MAX_ROWS as i64).is_none() {
            return Err(Rejected::new("package_context_count"));
        }
    }
    if py::int_in(summary.get("package_events"), 1, i64::MAX).is_none()
        || !matches!(summary.get("truncated"), Some(Value::Bool(_)))
    {
        return Err(Rejected::new("package_context_count"));
    }
    for key in ["first_at", "last_at"] {
        let ok = summary
            .get(key)
            .filter(|v| py::is_number(v))
            .and_then(py::num_f64)
            .is_some_and(|f| (0.0..=4_102_444_800.0).contains(&f));
        if !ok {
            return Err(Rejected::new("package_context_time"));
        }
    }
    Ok(spud_proto::digest::digest_map(summary))
}

/// Map an [`IngestError`] from a classifier to the collector's malformed path.
pub fn is_python_error(e: &IngestError) -> bool {
    matches!(e, IngestError::Rejected(_))
}

#[cfg(test)]
mod r2_tests {
    use super::*;
    use crate::site::testing::{self, ADMIN, COLLECTOR, RUNAS_COMMAND, RUNAS_PWD};
    fn runas() -> Map {
        let raw = serde_json::json!({"rule":{"id":"5407","level":3}, "agent":{"id":"021","name":"nas-a.example.test"},
            "location":"journald", "predecoder":{"program_name":"sudo","timestamp":"Nov 01 14:07:08","hostname":"nas-a.example.test"},
            "decoder":{"name":"sudo"},"data":{"srcuser":"root","dstuser":ADMIN,"pwd":RUNAS_PWD,"command":RUNAS_COMMAND},
            "full_log":format!("Nov 01 14:07:08 nas-a.example.test sudo[123]:     root : PWD={RUNAS_PWD} ; USER={ADMIN} ; COMMAND={RUNAS_COMMAND}")});
        Value::try_from(raw).unwrap().as_object().unwrap().clone()
    }
    /// Ported from test_routine_stopgap_r2.py::test_exact_observed_form_is_routine_without_seed.
    #[test]
    fn test_exact_observed_form_is_routine_without_seed() {
        let (site, item) = (testing::site(), runas());
        let mut state = Sessions::new();
        assert!(classify_admin(&site, &item, COLLECTOR, &Value::from(1000), Some(&mut state)).unwrap());
        assert!(state.is_empty());
        assert_eq!(
            stopgap_counter(&site, &item).unwrap().as_deref(),
            Some("routine_stopgap_nas_gpu_supervisor_status_retained")
        );
    }
    /// An unconfigured install binds nothing: the same exact record stays for review.
    #[test]
    fn unconfigured_site_retains_nothing() {
        let (site, item) = (RoutineSite::default(), runas());
        assert!(!classify_admin(&site, &item, COLLECTOR, &Value::from(1000), Some(&mut Sessions::new())).unwrap());
        assert!(!classify_admin(&site, &item, "", &Value::from(1000), Some(&mut Sessions::new())).unwrap());
        assert_eq!(stopgap_counter(&site, &item).unwrap(), None);
        assert!(!classify_sessions(&site, &item, "", &Value::from(1000), &mut Sessions::new()).unwrap());
        assert!(!routine_integration_session(&site, &item, "").unwrap());
        assert_eq!(classify_audit(&site, &Value::Object(item.clone()), ""), None);
        assert!(!classify_package(&site, &item, ""));
    }
    /// Ported from test_routine_stopgap_r2.py::test_any_other_form_stays_for_ai.
    #[test]
    fn test_any_other_form_stays_for_ai() {
        let site = testing::site();
        for (branch, key, value) in [
            ("data", "command", Value::from(format!("{RUNAS_COMMAND};id"))),
            ("data", "command", Value::from(format!("{RUNAS_COMMAND} --all"))),
            ("data", "srcuser", Value::from(ADMIN)),
            ("data", "dstuser", Value::from("root")),
            ("data", "pwd", Value::from("/tmp")),
            ("data", "extra", Value::from("x")),
            ("agent", "id", Value::from("008")),
            ("agent", "name", Value::from("other")),
            ("rule", "level", Value::from(5)),
            ("rule", "level", Value::Bool(true)),
            ("rule", "id", Value::from("5402")),
            ("decoder", "name", Value::from("pam")),
            ("predecoder", "hostname", Value::from("other")),
            ("predecoder", "program_name", Value::from("su")),
        ] {
            let mut item = runas();
            item.get_mut(branch).unwrap().as_object_mut().unwrap().insert(key.into(), value);
            assert!(
                !classify_admin(&site, &item, COLLECTOR, &Value::from(1000), Some(&mut Sessions::new())).unwrap(),
                "{branch}/{key}"
            );
        }
        for (key, value) in
            [("location", "auth.log"), ("full_log", "Nov 01 14:07:08 nas-a.example.test sudo[123]:  root : bad")]
        {
            let mut item = runas();
            item.insert(key.into(), Value::from(value));
            assert!(!classify_admin(&site, &item, COLLECTOR, &Value::from(1000), Some(&mut Sessions::new())).unwrap());
        }
        assert!(!classify_admin(&site, &runas(), "other", &Value::from(1000), Some(&mut Sessions::new())).unwrap());
    }
    #[test]
    fn routine_context_never_crosses_inode_or_epoch() {
        let db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        let sessions = Sessions::from([("8021:123".into(), Value::from(1000))]);
        save(&db, COLLECTOR, 1, 2, 3, &sessions).unwrap();
        assert_eq!(load(&db, COLLECTOR, 1, 2, 3).unwrap(), sessions);
        for (d, i, e) in [(9, 2, 3), (1, 9, 3), (1, 2, 9)] {
            assert!(load(&db, COLLECTOR, d, i, e).unwrap().is_empty());
        }
    }
}

#[cfg(test)]
mod integration_binding_tests {
    use super::*;
    use crate::site::testing::{self, COLLECTOR, DNS_ACCOUNT};
    // Synthetic record; enrolled policy identity is required by the classifier.
    fn opened(account: &str, suffix: &str) -> Map {
        Value::try_from(serde_json::json!({
            "agent":{"id":"020","name":"dns.example.test"},"location":"journald",
            "rule":{"id":"5501","level":3},"decoder":{"name":"pam"},
            "predecoder":{"hostname":"dns.example.test","timestamp":"Nov 01 12:00:00","program_name":"sudo"},
            "data":{"srcuser":account,"dstuser":"root"},
            "full_log":format!("Nov 01 12:00:00 dns.example.test sudo[123]: pam_unix(sudo:session): session opened for user root(uid=0) by {account}(uid=123){suffix}")
        })).unwrap().as_object().unwrap().clone()
    }
    /// Wave 15J: one machine whose clock runs far ahead cannot fill the table all machines
    /// share for good; a clock a few minutes ahead still keeps its sessions.
    #[test]
    fn far_future_times_do_not_hold_the_table() {
        let site = testing::site();
        let mut sessions: Sessions =
            (0..MAX_SESSIONS).map(|pid| (format!("021:{pid}"), Value::from(4_000_000_000_i64))).collect();
        sessions.pop_last();
        sessions.insert("021:ahead".into(), Value::from(1300));
        assert_eq!(sessions.len(), MAX_SESSIONS);
        assert!(
            classify_sessions(&site, &opened(DNS_ACCOUNT, ""), COLLECTOR, &Value::from(1000), &mut sessions).unwrap()
        );
        assert_eq!(sessions.keys().collect::<Vec<_>>(), ["020:123", "021:ahead"]);
        // The administrator's own entries are pruned by the same rule.
        for prefix in [SUDO_PREFIX, ADMIN_PREFIX] {
            let mut sessions = Sessions::from([
                (format!("{prefix}021:1"), Value::from(4_000_000_000_i64)),
                (format!("{prefix}021:2"), Value::from(1300)),
            ]);
            prune(&mut sessions, prefix, 1000.0, 120.0);
            assert_eq!(sessions.into_keys().collect::<Vec<_>>(), [format!("{prefix}021:2")]);
        }
    }
    #[test]
    fn dns_pam_open_seeds_only_exact_bound_account_and_close() {
        let site = testing::site();
        let at = Value::from(1000);
        let mut sessions = Sessions::new();
        assert!(classify_sessions(&site, &opened(DNS_ACCOUNT, ""), COLLECTOR, &at, &mut sessions).unwrap());
        assert!(sessions.contains_key("020:123"));
        let mut close = opened(DNS_ACCOUNT, "");
        close.get_mut("rule").unwrap().as_object_mut().unwrap().insert("id".into(), "5502".into());
        close.insert(
            "full_log".into(),
            "Nov 01 12:00:00 dns.example.test sudo[123]: pam_unix(sudo:session): session closed for user root".into(),
        );
        assert!(classify_sessions(&site, &close, COLLECTOR, &at, &mut sessions).unwrap());
        assert!(sessions.is_empty());
        assert!(!classify_sessions(&site, &close, COLLECTOR, &at, &mut sessions).unwrap());
        for (account, suffix) in [("example", ""), (DNS_ACCOUNT, " extra"), (DNS_ACCOUNT, ";id")] {
            assert!(!classify_sessions(&site, &opened(account, suffix), COLLECTOR, &at, &mut sessions).unwrap());
            assert!(sessions.is_empty());
        }
        assert!(!classify_sessions(&site, &opened(DNS_ACCOUNT, ""), "example", &at, &mut sessions).unwrap());
    }
}
