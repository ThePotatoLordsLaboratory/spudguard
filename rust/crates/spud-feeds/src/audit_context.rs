//! Who and what for each storage audit event: the `spudguard.truenas-audit-context.v1` record
//! (checked by `spud_ingest::event_context::check_audit_context`), one per event the collector
//! wrote, in its own file. Off unless `truenas.collect.context` is configured.
//!
//! **Why a second read.** The collector's audit query asks for exactly the five fields the older
//! collector asked for ([`crate::nas_api::FIELDS`]), so the events and their ids never change,
//! and an answer of 200 rows stays well inside the 64 KiB message bound. The account, the
//! program, the session and the address of a row are therefore asked for afterwards, only for
//! the rows that became events (a failure, or the `SYSTEM` `ESCALATION` event), by their
//! `audit_id`: at most [`IDS_PER_QUERY`] ids per `audit.query`, at most [`QUERIES_PER_POLL`]
//! such queries per server and poll, after the window's events and place are on disk. A
//! context read never holds the place, never fails a poll and never changes an event: what it
//! cannot read is written as a record whose `state` says why (`skipped`, `failed`, …) and
//! counted in the server's health under `context`.
//!
//! **What is asked for** ([`fields`]), widest first. The server refuses a `select` naming a path
//! its audit schema does not know (an error answer that keeps the connection open); records are
//! then read with the next set down (`detail`, `base`, `account`), as many steps as the poll's
//! budget allows, and after the last one written `refused`; nothing more is asked for a day.
//! Once `base` or `account` answers, wider subsets of the same approved detail paths are looked
//! for, but only at the end of a server's poll with the budget no record needed
//! ([`Context::finish_poll`]): a search never costs a record its context, and a probe's answer is
//! never written. A day later only the full set is asked again; the subsets are searched again
//! only when its answer changed (it answered, or was refused with another code). The search is
//! kept per server and service; a restart starts it over.
//!
//! An error answer that says the server is busy, short of memory, timed out or failed inside
//! ([`PASSING_FAULTS`]) is not a refusal. That chunk is read with the next narrower set when the
//! budget allows (else it is `failed`), and the remembered set is kept; after
//! [`FAULTS_BEFORE_FALLBACK`] in a row on it, every chunk is read with the narrower set, and the
//! remembered set is asked again at a poll's end at most every [`FAULT_RECHECK_SECS`]. Health
//! names the set in use ([`Projection::name`]), the set it falls back from, and the last refusal
//! and fault code per service. Records keep the three labels of the record schema.
//!
//! - `detail`: `base`, and for `SUDO` the command of an accepted or refused sudo
//!   (`event_data.sudo.accept.command`, `event_data.sudo.reject.command`), for `SYSTEM` the
//!   kernel audit's program and login user id (`event_data.syscall.exe`, `.comm`, `.auid`).
//!   These paths are not confirmed against a server; health says whether the server took them.
//! - `base`: `username`, `address` and `session`, top-level members of every audit row.
//! - `account`: `username` and `address` (both confirmed: the `MIDDLEWARE` audit asks for them).
//!
//! **What is never asked for or kept** ([`REFUSED_FIELDS`]): the whole `event_data` or
//! `service_data`, the process title (`proctitle`, the full command line), sudo's argument
//! vector and environments (`runargv`, `runenv`, `submitenv`), credentials, and call parameters.
//! Of a command only the first word, the program, is kept: everything after the first white
//! space is dropped (`action_note: arguments_dropped`), and a first word that looks like an
//! option or an assignment (`-…`, `…=…`) is not kept at all (`action_note: refused`). Device
//! text is bounded and cleaned by [`crate::device_text`]; the address is kept only in canonical
//! form.

use crate::collect::{AuditSource, Sink};
use crate::device_text;
use serde::{Deserialize, Serialize};
use spud_ingest::event_context::{
    self as ec, MAX_ACCOUNT_CHARS, MAX_ACTION_CHARS, MAX_SESSION_CHARS, MAX_USER_ID, TRUENAS_AUDIT_CONTEXT_SCHEMA,
};
use spud_proto::{Map, Value, canonical};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

/// Default output file name.
pub const DEFAULT_OUTPUT: &str = "truenas-audit-context.jsonl";
/// Event ids asked for in one context query.
pub const IDS_PER_QUERY: usize = 5;
/// Context queries per server and poll (refused field sets included).
pub const QUERIES_PER_POLL: u32 = 4;
/// After this long, a server and service whose sets were refused is asked the widest set again.
pub const REPROBE_SECS: i64 = 86_400;

fn default_output() -> String {
    DEFAULT_OUTPUT.into()
}

/// `truenas.collect.context`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextConfig {
    #[serde(default = "default_output")]
    pub output: String,
}

/// A field asked for: a top-level member, or a path inside `event_data` with its label.
pub type Field = (&'static str, Option<&'static str>);

const BASE: [Field; 3] = [("username", None), ("address", None), ("session", None)];
const ACCOUNT: [Field; 2] = [("username", None), ("address", None)];
const SUDO_DETAIL: [Field; 2] =
    [("event_data.sudo.accept.command", Some("accept_command")), ("event_data.sudo.reject.command", Some("reject_command"))];
const SYSTEM_DETAIL: [Field; 3] =
    [("event_data.syscall.exe", Some("exe")), ("event_data.syscall.comm", Some("comm")), ("event_data.syscall.auid", Some("auid"))];

/// Audit fields never asked for (they hold command lines with arguments, environments, call
/// parameters or credential data). A test checks that no field set names one or a path below one.
pub const REFUSED_FIELDS: [&str; 10] = [
    "event_data",
    "service_data",
    "event_data.proctitle",
    "event_data.sudo.accept.runargv",
    "event_data.sudo.reject.runargv",
    "event_data.sudo.accept.runenv",
    "event_data.sudo.accept.submitenv",
    "event_data.credentials",
    "event_data.params",
    "service_data.credentials",
];

/// The levels' names, widest first ([`ec::AUDIT_CONTEXT_SELECTS`]).
pub const LEVELS: [&str; 3] = ec::AUDIT_CONTEXT_SELECTS;

/// The session flag and the selected members of the fixed service-specific detail list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Projection {
    session: bool,
    detail: u8,
}

// Detail bits follow the field order in SUDO_DETAIL and SYSTEM_DETAIL.
const FIRST_PROGRAM: u8 = 1;
const SECOND_PROGRAM: u8 = 2;
const LOGIN_ID: u8 = 4;
const PROGRAMS: u8 = FIRST_PROGRAM | SECOND_PROGRAM;
const SYSTEM_SUBSETS: &[u8] = &[
    PROGRAMS | LOGIN_ID, FIRST_PROGRAM | LOGIN_ID, SECOND_PROGRAM | LOGIN_ID,
    PROGRAMS, FIRST_PROGRAM, SECOND_PROGRAM, LOGIN_ID,
];
const SUDO_SUBSETS: &[u8] = &[PROGRAMS, FIRST_PROGRAM, SECOND_PROGRAM];
// Health names by [session][detail bits]; the bits follow SYSTEM_DETAIL and SUDO_DETAIL.
const SYSTEM_NAMES: [[&str; 8]; 2] = [
    ["account", "account_exe", "account_comm", "account_exe_comm", "account_auid", "account_exe_auid", "account_comm_auid", "account_exe_comm_auid"],
    ["base", "detail_exe", "detail_comm", "detail_exe_comm", "detail_auid", "detail_exe_auid", "detail_comm_auid", "detail"],
];
const SUDO_NAMES: [[&str; 8]; 2] = [
    ["account", "account_accept", "account_reject", "account_accept_reject", "detail_unknown", "detail_unknown", "detail_unknown", "detail_unknown"],
    ["base", "detail_accept", "detail_reject", "detail", "detail_unknown", "detail_unknown", "detail_unknown", "detail_unknown"],
];

impl Projection {
    const BASE: Self = Self { session: true, detail: 0 };
    const ACCOUNT: Self = Self { session: false, detail: 0 };

    fn full(service: &str) -> Self {
        Self { session: true, detail: if service == "SUDO" { PROGRAMS } else { PROGRAMS | LOGIN_ID } }
    }

    fn level(self) -> usize {
        if self.detail != 0 { 0 } else if self.session { 1 } else { 2 }
    }

    pub fn fields(self, service: &str) -> Vec<Field> {
        let mut fields = if self.session { BASE.to_vec() } else { ACCOUNT.to_vec() };
        let detail = if service == "SUDO" { &SUDO_DETAIL[..] } else { &SYSTEM_DETAIL[..] };
        for (n, field) in detail.iter().enumerate() {
            if self.detail & (1 << n) != 0 { fields.push(*field); }
        }
        fields
    }

    /// The fixed name of this set in health: `detail` (every approved detail path), `base`,
    /// `account`, or for a subset the set below it and the labels of the detail paths it keeps
    /// (`detail_exe_auid`: base with `exe` and `auid`; `account_…`: without the session).
    pub fn name(self, service: &str) -> &'static str {
        let table: &[[&'static str; 8]; 2] = if service == "SUDO" { &SUDO_NAMES } else { &SYSTEM_NAMES };
        table.get(usize::from(self.session)).and_then(|t| t.get(usize::from(self.detail))).copied().unwrap_or("detail_unknown")
    }

    pub(crate) fn legacy_level(self, service: &str) -> Option<usize> {
        let level = self.level();
        (Self::legacy(service, level) == Some(self)).then_some(level)
    }

    fn legacy(service: &str, level: usize) -> Option<Self> {
        match level {
            0 => Some(Self::full(service)),
            1 => Some(Self::BASE),
            2 => Some(Self::ACCOUNT),
            _ => None,
        }
    }
}

/// The original full detail, base and account projections.
pub fn fields(service: &str, level: usize) -> Vec<Field> {
    Projection::legacy(service, level).map(|p| p.fields(service)).unwrap_or_default()
}

/// The member a field comes back under.
fn label(f: &Field) -> &'static str {
    f.1.unwrap_or(f.0)
}

/// The `audit.query` parameters of a context query: the rows of `service` with these ids in
/// `[start, end)`, the five fields and the level's fields, at most `limit` rows.
pub fn params(service: &str, ids: &[&str], start: i64, end: i64, level: usize, limit: usize) -> Value {
    selected_params(service, ids, start, end, Projection::legacy(service, level), limit)
}

pub(crate) fn selected_params(service: &str, ids: &[&str], start: i64, end: i64, selected: Option<Projection>, limit: usize) -> Value {
    let mut select: Vec<Value> = crate::nas_api::FIELDS.iter().map(|f| Value::from(*f)).collect();
    for (path, label) in selected.into_iter().flat_map(|p| p.fields(service)) {
        select.push(match label {
            None => Value::from(path),
            Some(l) => Value::Array(vec![Value::from(path), Value::from(l)]),
        });
    }
    let filter = |field: &str, op: &str, v: Value| Value::Array(vec![field.into(), op.into(), v]);
    let mut options = Map::new();
    options.insert("select".into(), Value::Array(select));
    options.insert("limit".into(), Value::from(limit as i64));
    options.insert("order_by".into(), Value::Array(vec!["message_timestamp".into(), "audit_id".into()]));
    let mut p = Map::new();
    p.insert("services".into(), Value::Array(vec![service.into()]));
    p.insert(
        "query-filters".into(),
        Value::Array(vec![
            filter("message_timestamp", ">=", Value::from(start)),
            filter("message_timestamp", "<", Value::from(end)),
            filter("audit_id", "in", Value::Array(ids.iter().map(|i| Value::from(*i)).collect())),
        ]),
    );
    p.insert("query-options".into(), Value::Object(options));
    Value::Array(vec![Value::Object(p)])
}

/// An event the collector appended, as the context needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Written {
    pub event_id: String,
    pub time: i64,
    pub audit_id: Option<String>,
    pub success: bool,
    /// The event stands for more than one identical row.
    pub repeated: bool,
}

/// What was read for one event.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    pub username: Option<String>,
    pub user_id: Option<i64>,
    pub action: Option<String>,
    pub action_note: Option<&'static str>,
    pub session: Option<String>,
    pub address: Option<String>,
}

fn text(v: Option<&Value>, max: usize) -> Option<String> {
    let s = v?.as_str()?;
    (!s.is_empty()).then(|| device_text::clean(s, max))
}

/// The program of a command, its first word; whether more was dropped, or why it was refused.
pub fn program(command: &str) -> (Option<String>, Option<&'static str>) {
    let mut words = command.split_whitespace();
    let Some(first) = words.next() else { return (None, None) };
    let more = words.next().is_some();
    let kept = device_text::clean(first, MAX_ACTION_CHARS);
    if !ec::action_ok(&kept) {
        return (None, Some("refused"));
    }
    (Some(kept), more.then_some("arguments_dropped"))
}

/// The facts of one checked row (its context members, under their labels).
pub fn facts(service: &str, row: &Map) -> Facts {
    let session = match row.get("session") {
        Some(Value::String(s)) if !s.is_empty() => Some(device_text::clean(s, MAX_SESSION_CHARS)),
        Some(v @ Value::Number(_)) => spud_ingest::py::int_in(Some(v), 0, i64::MAX).map(|n| n.to_string()),
        _ => None,
    };
    let user_id = match row.get("auid") {
        Some(Value::String(s)) if (1..=10).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit()) => {
            s.parse::<i64>().ok().filter(|n| *n <= MAX_USER_ID)
        }
        v => spud_ingest::py::int_in(v, 0, MAX_USER_ID),
    };
    let command = if service == "SUDO" { ["accept_command", "reject_command"] } else { ["exe", "comm"] };
    let command = command.iter().find_map(|k| row.get(*k).and_then(Value::as_str).filter(|s| !s.trim().is_empty()));
    let (action, action_note) = command.map_or((None, None), program);
    Facts {
        username: text(row.get("username"), MAX_ACCOUNT_CHARS),
        user_id,
        action,
        action_note,
        session,
        address: crate::nas_extra::address(row.get("address")),
    }
}

/// Check a context answer row: the five fields as the collector checks them, an asked-for id,
/// and nothing but the level's members.
fn check(row: &Value, service: &str, start: i64, end: i64, selected: Projection, ids: &[&str]) -> Option<(String, Map)> {
    let m = row.as_object()?;
    let allowed: Vec<&str> = selected.fields(service).iter().map(label).collect();
    let mut five = Map::new();
    for (k, v) in m {
        if crate::nas_api::FIELDS.contains(&k.as_str()) {
            five.insert(k.clone(), v.clone());
        } else if !allowed.contains(&k.as_str()) {
            return None;
        }
    }
    if !crate::collect::check_row(&Value::Object(five), service, start, end) {
        return None;
    }
    let id = m.get("audit_id").and_then(Value::as_str).filter(|i| ids.contains(i))?;
    Some((id.to_owned(), m.clone()))
}

/// Counts shown in health.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ContextCounts {
    pub records: u64,
    pub states: BTreeMap<&'static str, u64>,
    /// Every context query, the probes at a poll's end included.
    pub queries: u64,
    /// Field sets the server refused (an error answer that names no passing fault).
    pub selects_refused: u64,
    /// Error answers that say the server is busy, short of memory, timed out or failed inside
    /// ([`PASSING_FAULTS`]): never remembered as a refusal.
    pub passing_faults: u64,
    /// Queries made at a poll's end, with budget no record needed, to find a wider field set.
    pub probes: u64,
    /// Probe answers whose rows did not have the asked-for shape: the probed set is not asked
    /// again and the set in use is kept.
    pub probes_dropped_invalid: u64,
    /// Probes given up after [`FAULTS_BEFORE_FALLBACK`] passing faults or empty answers in a row.
    pub probes_dropped_faulting: u64,
    /// Queries that read records with the next narrower set because the remembered set had a
    /// passing fault in that chunk, or [`FAULTS_BEFORE_FALLBACK`] in a row before it.
    pub fallback_reads: u64,
    pub write_failures: u64,
    pub text_replaced: u64,
    pub text_cut: u64,
}

/// One server's context in health. Every value is a fixed name the collector makes; no text from
/// a server is shown.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ContextHealth {
    /// Per service: the set that reads records ([`Projection::name`]), or `refused`.
    pub select: BTreeMap<String, &'static str>,
    /// Per service, while records are read with a narrower set because of passing faults: the
    /// remembered set that kept failing.
    pub fallback_from: BTreeMap<String, &'static str>,
    /// Per service: the code of the last refusal (a code from the collector's closed list).
    pub last_refusal: BTreeMap<String, &'static str>,
    /// Per service: the code of the last passing fault.
    pub last_fault: BTreeMap<String, &'static str>,
    pub counts: ContextCounts,
}

#[derive(Default)]
struct ServerContext {
    selections: BTreeMap<String, ServiceSelect>,
    counts: ContextCounts,
}

/// Error answers that say nothing about the field set: busy, try again, out of memory, timed
/// out, internal error. They never count as a refusal.
pub const PASSING_FAULTS: [&str; 5] =
    ["rpc_error_ebusy", "rpc_error_eagain", "rpc_error_enomem", "rpc_error_etimedout", "rpc_error_internal"];
/// Passing faults in a row on the remembered set before records are read with the next narrower
/// set (the remembered set is kept; it is asked again at a poll's end, see [`FAULT_RECHECK_SECS`]).
/// The same count gives up a probe that keeps faulting or answering nothing.
pub const FAULTS_BEFORE_FALLBACK: u8 = 3;
/// While records are read with the narrower set, the remembered set is asked again at most this
/// often, at a poll's end and only with budget no record needed.
pub const FAULT_RECHECK_SECS: i64 = 3_600;

/// How an answer to one context query is taken.
enum Answer {
    /// Rows, checked; at least one when probing.
    Rows(BTreeMap<String, Vec<Map>>),
    /// Rows that did not check.
    Invalid,
    /// No row (a probe cannot tell from it whether the set works).
    Empty,
    /// An error answer naming no passing fault: the set is refused.
    Refused(&'static str),
    /// A passing fault ([`PASSING_FAULTS`]).
    Fault(&'static str),
    /// No answer (a lost connection, a timeout, an answer too large).
    Failed,
    /// An in-process source that cannot ask this set; no query was made.
    NotSupported,
}

fn answer(
    result: Result<Vec<Value>, &'static str>,
    service: &str,
    start: i64,
    end: i64,
    projection: Projection,
    ids: &[&str],
) -> Answer {
    let rows = match result {
        Ok(rows) => rows,
        Err("projection_not_supported") => return Answer::NotSupported,
        Err(code) if PASSING_FAULTS.contains(&code) => return Answer::Fault(code),
        // A server reports a path its schema does not know as an RPC error.
        Err(code) if code.starts_with("rpc_error_") => return Answer::Refused(code),
        Err(_) => return Answer::Failed,
    };
    if rows.len() > 2 * ids.len() {
        return Answer::Invalid;
    }
    if rows.is_empty() {
        return Answer::Empty;
    }
    let mut by_id: BTreeMap<String, Vec<Map>> = BTreeMap::new();
    for row in &rows {
        match check(row, service, start, end, projection, ids) {
            Some((id, m)) => by_id.entry(id).or_default().push(m),
            None => return Answer::Invalid,
        }
    }
    Answer::Rows(by_id)
}

/// Which set a poll-end probe asks.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Probe {
    /// The remembered set, while records are read with the narrower one.
    Recheck,
    /// A wider subset of the approved detail paths.
    Subset,
    /// The full set, once a day while a narrower set is in use.
    Daily,
}

/// The field sets of one server and service.
///
/// Records are read only with `ladder` (the remembered set at its front, then the narrower legacy
/// sets). Finding a wider set is done with `probes` at a poll's end, with budget no record needed
/// ([`Context::finish_poll`]), so a search never costs a record its context.
struct ServiceSelect {
    /// The sets that may read records, widest first; the front is the remembered set.
    ladder: VecDeque<Projection>,
    /// The front has answered at least once.
    confirmed: bool,
    /// Wider subsets still to try at a poll's end, best first.
    probes: VecDeque<Projection>,
    /// When the last search ended; the full set is asked again [`REPROBE_SECS`] later.
    since: i64,
    /// The code the full set was last refused with: the subsets are searched again only when the
    /// full set's answer changes.
    full_refusal: Option<&'static str>,
    /// Passing faults in a row on the front.
    faults: u8,
    /// When the front was last asked while records were read with the narrower set.
    fault_asked: i64,
    /// Passing faults or empty answers in a row on the current probe.
    probe_faults: u8,
    last_refusal: Option<&'static str>,
    last_fault: Option<&'static str>,
}

impl ServiceSelect {
    fn new(service: &str, now: i64) -> Self {
        Self {
            ladder: [Projection::full(service), Projection::BASE, Projection::ACCOUNT].into(),
            confirmed: false,
            probes: VecDeque::new(),
            since: now,
            full_refusal: None,
            faults: 0,
            fault_asked: now,
            probe_faults: 0,
            last_refusal: None,
            last_fault: None,
        }
    }

    fn falling_back(&self) -> bool {
        self.faults >= FAULTS_BEFORE_FALLBACK && self.ladder.len() > 1
    }

    /// The set that reads records now.
    fn answer_set(&self) -> Option<Projection> {
        if self.falling_back() { self.ladder.get(1).copied() } else { self.ladder.front().copied() }
    }

    fn label(&self, service: &str) -> &'static str {
        self.answer_set().map_or("refused", |p| p.name(service))
    }

    fn remove(&mut self, p: Projection) {
        if self.ladder.front() == Some(&p) {
            self.confirmed = false;
            self.faults = 0;
        }
        self.ladder.retain(|s| *s != p);
    }

    fn refused(&mut self, service: &str, p: Projection, code: &'static str, now: i64) {
        self.last_refusal = Some(code);
        if p == Projection::full(service) {
            self.full_refusal = Some(code);
        }
        self.remove(p);
        if self.ladder.is_empty() {
            // Every set refused: nothing is asked until a day from now.
            self.since = now;
        }
    }

    /// The front answered.
    fn front_answered(&mut self, service: &str) {
        self.faults = 0;
        if self.confirmed {
            return;
        }
        self.confirmed = true;
        let full = Projection::full(service);
        if let Some(&front) = self.ladder.front()
            && front.detail == 0
            && !self.ladder.contains(&full)
        {
            self.search_subsets(service, front);
        }
    }

    /// Queue the approved detail subsets wider than what the front reads, on the base or account
    /// set below it.
    fn search_subsets(&mut self, service: &str, front: Projection) {
        let Some(below) = self.ladder.iter().copied().find(|p| p.detail == 0) else { return };
        let full = Projection::full(service);
        let masks = if service == "SUDO" { SUDO_SUBSETS } else { SYSTEM_SUBSETS };
        self.probes = masks
            .iter()
            .map(|&detail| Projection { detail, ..below })
            .filter(|c| *c != full && c.detail & front.detail == front.detail && c.detail != front.detail)
            .collect();
        self.probe_faults = 0;
    }

    fn next_probe(&self, service: &str, now: i64) -> Option<(Projection, Probe)> {
        if self.falling_back() {
            let front = self.ladder.front().copied()?;
            return (now.saturating_sub(self.fault_asked) >= FAULT_RECHECK_SECS).then_some((front, Probe::Recheck));
        }
        if !self.confirmed {
            return None;
        }
        if let Some(&p) = self.probes.front() {
            return Some((p, Probe::Subset));
        }
        let full = Projection::full(service);
        (self.ladder.front() != Some(&full) && now.saturating_sub(self.since) >= REPROBE_SECS).then_some((full, Probe::Daily))
    }

    /// Take a probe's answer. Returns whether to go on probing this service in this poll.
    fn probed(&mut self, service: &str, p: Projection, kind: Probe, a: &Answer, now: i64, counts: &mut ContextCounts) -> bool {
        match (kind, a) {
            (Probe::Recheck, Answer::Rows(_)) => {
                self.front_answered(service);
                true
            }
            (Probe::Subset | Probe::Daily, Answer::Rows(_)) => {
                if kind == Probe::Daily {
                    self.ladder.retain(|s| s.detail == 0);
                    self.full_refusal = None;
                    self.since = now;
                }
                self.ladder.push_front(p);
                self.confirmed = true;
                self.faults = 0;
                self.probes.clear();
                self.probe_faults = 0;
                true
            }
            (_, Answer::Refused(code)) => {
                counts.selects_refused += 1;
                let changed = kind == Probe::Daily && self.full_refusal != Some(*code);
                match kind {
                    Probe::Recheck => self.refused(service, p, code, now),
                    Probe::Subset => {
                        self.last_refusal = Some(code);
                        self.probes.pop_front();
                        self.probe_faults = 0;
                    }
                    Probe::Daily => {
                        self.refused(service, p, code, now);
                        self.since = now;
                        self.probe_faults = 0;
                        // The same refusal as before: the narrower sets were answered then.
                        if changed && let Some(&front) = self.ladder.front() {
                            self.search_subsets(service, front);
                        }
                    }
                }
                true
            }
            (_, Answer::Invalid) => {
                counts.probes_dropped_invalid += 1;
                match kind {
                    Probe::Recheck => self.fault_asked = now,
                    Probe::Subset => {
                        self.probes.pop_front();
                        self.probe_faults = 0;
                    }
                    Probe::Daily => self.since = now,
                }
                true
            }
            (_, Answer::NotSupported) => {
                // No query was made; this source can only ask the legacy sets.
                self.probes.clear();
                if kind == Probe::Daily || kind == Probe::Recheck {
                    self.since = now;
                    self.fault_asked = now;
                }
                false
            }
            (_, Answer::Fault(_) | Answer::Empty | Answer::Failed) => {
                if let Answer::Fault(code) = a {
                    counts.passing_faults += 1;
                    self.last_fault = Some(code);
                }
                match kind {
                    Probe::Recheck => {
                        if matches!(a, Answer::Fault(_)) {
                            self.faults = self.faults.saturating_add(1);
                        }
                        self.fault_asked = now;
                    }
                    Probe::Subset | Probe::Daily => {
                        self.probe_faults = self.probe_faults.saturating_add(1);
                        if self.probe_faults >= FAULTS_BEFORE_FALLBACK {
                            counts.probes_dropped_faulting += 1;
                            self.probe_faults = 0;
                            if kind == Probe::Subset { self.probes.pop_front(); } else { self.since = now; }
                        }
                    }
                }
                false
            }
        }
    }
}

/// The ids of one answered chunk of this poll, kept for the probes at its end.
struct Sample {
    ids: Vec<String>,
    start: i64,
    end: i64,
}

/// The storage audit context writer, owned by the collector.
pub struct Context {
    sink: Box<dyn Sink>,
    servers: BTreeMap<String, ServerContext>,
    budget: u32,
    /// The server of this poll and, per service, one answered chunk to probe with.
    samples: Option<(String, BTreeMap<String, Sample>)>,
}

impl Context {
    pub fn new(sink: Box<dyn Sink>) -> Self {
        Context { sink, servers: BTreeMap::new(), budget: QUERIES_PER_POLL, samples: None }
    }

    /// At the start of each server's poll.
    pub fn start_poll(&mut self) {
        self.budget = QUERIES_PER_POLL;
        self.samples = None;
    }

    pub fn health(&self, server: &str) -> ContextHealth {
        let Some(s) = self.servers.get(server) else { return ContextHealth::default() };
        let mut h = ContextHealth { counts: s.counts.clone(), ..ContextHealth::default() };
        for (k, v) in &s.selections {
            h.select.insert(k.clone(), v.label(k));
            if let Some(front) = v.ladder.front().filter(|_| v.falling_back()) {
                h.fallback_from.insert(k.clone(), front.name(k));
            }
            if let Some(code) = v.last_refusal {
                h.last_refusal.insert(k.clone(), code);
            }
            if let Some(code) = v.last_fault {
                h.last_fault.insert(k.clone(), code);
            }
        }
        h
    }

    /// Read the context of the events just written for `service` and append one record each,
    /// then sync. Never returns an error: what fails is a record state and a count. Only the
    /// remembered set (or, after passing faults, the next narrower one) is asked here; wider sets
    /// are probed by [`Context::finish_poll`] with what budget is left.
    #[allow(clippy::too_many_arguments)]
    pub fn write(
        &mut self,
        server: &str,
        service: &str,
        written: &[Written],
        source: &mut dyn AuditSource,
        now: i64,
        deadline: Instant,
        stop: &AtomicBool,
    ) {
        if written.is_empty() {
            return;
        }
        let sc = self.servers.entry(server.to_owned()).or_default();
        let selection = sc.selections.entry(service.to_owned()).or_insert_with(|| ServiceSelect::new(service, now));
        if now < selection.since {
            // The clock went back: count the day again from now, never sooner.
            selection.since = now;
            selection.fault_asked = selection.fault_asked.min(now);
        }
        if selection.ladder.is_empty() && now - selection.since >= REPROBE_SECS {
            let (refusal, fault) = (selection.last_refusal, selection.last_fault);
            *selection = ServiceSelect::new(service, now);
            (selection.last_refusal, selection.last_fault) = (refusal, fault);
        }
        if self.samples.as_ref().is_none_or(|(s, _)| s != server) {
            self.samples = Some((server.to_owned(), BTreeMap::new()));
        }
        let mut results: Vec<(&'static str, Option<usize>, Facts)> =
            written.iter().map(|w| (if w.audit_id.is_none() { "no_audit_id" } else { "ambiguous" }, None, Facts::default())).collect();
        let askable: Vec<usize> =
            written.iter().enumerate().filter(|(_, w)| w.audit_id.is_some() && !w.repeated).map(|(i, _)| i).collect();
        for chunk in askable.chunks(IDS_PER_QUERY) {
            let ids: Vec<&str> = chunk.iter().filter_map(|i| written.get(*i)?.audit_id.as_deref()).collect();
            let times: Vec<i64> = chunk.iter().filter_map(|i| written.get(*i).map(|w| w.time)).collect();
            let start = times.iter().copied().min().unwrap_or(0);
            let end = times.iter().copied().max().unwrap_or(0) + 1;
            let mut outcome: Result<BTreeMap<String, Vec<Map>>, &'static str> = Err("skipped");
            let mut level = None;
            // The front had a passing fault in this chunk: read the chunk with the next set down.
            let mut below_front = false;
            loop {
                let next = if below_front { selection.ladder.get(1).copied() } else { selection.answer_set() };
                let Some(projection) = next else {
                    if !below_front {
                        outcome = Err("refused");
                    }
                    break;
                };
                if self.budget == 0 || Instant::now() >= deadline || stop.load(Ordering::Relaxed) {
                    break;
                }
                let front = selection.ladder.front() == Some(&projection);
                self.budget -= 1;
                sc.counts.queries += 1;
                if !front {
                    sc.counts.fallback_reads += 1;
                }
                let result = source.context_selected(service, &ids, start, end, projection, 2 * ids.len());
                match answer(result, service, start, end, projection, &ids) {
                    a @ (Answer::Rows(_) | Answer::Empty) => {
                        if front {
                            selection.front_answered(service);
                        }
                        level = Some(projection.level());
                        let by_id = if let Answer::Rows(by_id) = a { by_id } else { BTreeMap::new() };
                        if !by_id.is_empty()
                            && let Some((_, samples)) = self.samples.as_mut()
                        {
                            let ids = ids.iter().map(|i| (*i).to_owned()).collect();
                            samples.insert(service.to_owned(), Sample { ids, start, end });
                        }
                        outcome = Ok(by_id);
                        break;
                    }
                    Answer::Invalid => {
                        outcome = Err("invalid");
                        break;
                    }
                    Answer::Refused(code) => {
                        sc.counts.selects_refused += 1;
                        selection.refused(service, projection, code, now);
                    }
                    Answer::NotSupported => {
                        // No query was made: give the budget back and never ask this set again.
                        self.budget += 1;
                        sc.counts.queries -= 1;
                        if !front {
                            sc.counts.fallback_reads -= 1;
                        }
                        selection.remove(projection);
                    }
                    Answer::Fault(code) => {
                        sc.counts.passing_faults += 1;
                        selection.last_fault = Some(code);
                        outcome = Err("failed");
                        if !front {
                            break;
                        }
                        // Not a refusal: the front stays remembered. This chunk is read with the
                        // next set down if the budget allows; after FAULTS_BEFORE_FALLBACK in a
                        // row, later chunks are too, and the front is asked again later.
                        selection.faults = selection.faults.saturating_add(1);
                        if selection.falling_back() {
                            selection.fault_asked = now;
                        } else if selection.ladder.len() > 1 {
                            below_front = true;
                        } else {
                            break;
                        }
                    }
                    Answer::Failed => {
                        outcome = Err("failed");
                        break;
                    }
                }
            }
            for i in chunk {
                let (Some(w), Some(slot)) = (written.get(*i), results.get_mut(*i)) else { continue };
                *slot = match &outcome {
                    Err(state) => (*state, None, Facts::default()),
                    Ok(by_id) => match by_id.get(w.audit_id.as_deref().unwrap_or("")).map(Vec::as_slice) {
                        None | Some([]) => ("not_found", None, Facts::default()),
                        Some([row]) => ("ok", level, facts(service, row)),
                        Some(_) => ("ambiguous", None, Facts::default()),
                    },
                };
            }
        }
        let (replaced, cut) = device_text::take_counts();
        sc.counts.text_replaced += replaced;
        sc.counts.text_cut += cut;
        let mut lines: Vec<Vec<u8>> = Vec::with_capacity(written.len());
        for (w, (state, level, f)) in written.iter().zip(results) {
            let (mut line, mut state) = (record(server, service, w, state, level, &f), state);
            if ec::check_audit_context(&line).is_err() {
                // Cannot happen with the bounds above; if it did, say so rather than guess.
                line = record(server, service, w, "invalid", None, &Facts::default());
                state = "invalid";
            }
            *sc.counts.states.entry(state).or_insert(0) += 1;
            line.push(b'\n');
            lines.push(line);
        }
        for line in &lines {
            if self.sink.append(line).is_err() {
                sc.counts.write_failures += 1;
                return;
            }
            sc.counts.records += 1;
        }
        if self.sink.sync().is_err() {
            sc.counts.write_failures += 1;
        }
    }

    /// At the end of a server's poll, after every service's records: spend the budget no record
    /// needed on finding wider field sets, with the ids of a chunk answered in this poll. Its
    /// answers are never written; they only choose the set later polls read with.
    pub fn finish_poll(&mut self, server: &str, source: &mut dyn AuditSource, now: i64, deadline: Instant, stop: &AtomicBool) {
        let Some((poll_server, samples)) = self.samples.take() else { return };
        if poll_server != server {
            return;
        }
        let Some(sc) = self.servers.get_mut(server) else { return };
        for (service, sample) in &samples {
            let Some(selection) = sc.selections.get_mut(service) else { continue };
            let ids: Vec<&str> = sample.ids.iter().map(String::as_str).collect();
            loop {
                if self.budget == 0 || Instant::now() >= deadline || stop.load(Ordering::Relaxed) {
                    return;
                }
                let Some((projection, kind)) = selection.next_probe(service, now) else { break };
                let result = source.context_selected(service, &ids, sample.start, sample.end, projection, 2 * ids.len());
                let a = answer(result, service, sample.start, sample.end, projection, &ids);
                if !matches!(a, Answer::NotSupported) {
                    self.budget -= 1;
                    sc.counts.queries += 1;
                    sc.counts.probes += 1;
                }
                if !selection.probed(service, projection, kind, &a, now, &mut sc.counts) {
                    break;
                }
            }
        }
    }
}

/// The canonical bytes of one context record (without its newline).
pub fn record(server: &str, service: &str, w: &Written, state: &str, level: Option<usize>, f: &Facts) -> Vec<u8> {
    let or_null = |v: Option<&str>| v.map_or(Value::Null, Value::from);
    let mut m = Map::new();
    m.insert("schema".into(), TRUENAS_AUDIT_CONTEXT_SCHEMA.into());
    m.insert("id".into(), ec::audit_context_id(server, &w.event_id).into());
    m.insert("server".into(), server.into());
    m.insert("service".into(), service.into());
    m.insert("event_id".into(), w.event_id.as_str().into());
    m.insert("audit_id".into(), or_null(w.audit_id.as_deref()));
    m.insert("time".into(), Value::from(w.time));
    m.insert("success".into(), Value::Bool(w.success));
    m.insert("state".into(), state.into());
    m.insert("select".into(), or_null(level.and_then(|l| LEVELS.get(l).copied())));
    m.insert("username".into(), or_null(f.username.as_deref()));
    m.insert("user_id".into(), f.user_id.map_or(Value::Null, Value::from));
    m.insert("action".into(), or_null(f.action.as_deref()));
    m.insert("action_note".into(), or_null(f.action_note));
    m.insert("session".into(), or_null(f.session.as_deref()));
    m.insert("address".into(), or_null(f.address.as_deref()));
    canonical::to_vec(&Value::Object(m))
}

#[cfg(test)]
mod tests;
