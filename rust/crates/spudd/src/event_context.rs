//! Context for storage audit events and gateway events, from the receiver's two companion files
//! (`spud-feeds`, `FEEDSD-INSTALL.md` "Who and what for storage audit events" and "Gateway event
//! context"; checkers in [`spud_ingest::event_context`]):
//!
//! - `[feeds.truenas_audit_context]`: `spudguard.truenas-audit-context.v1`, one record per storage
//!   audit event the collector wrote: who (account, user id), what (the program only), the session
//!   and the address, or why it is not known (`state`);
//! - `[feeds.gateway_context]`: `spudguard.gateway-event-context.v1`, one record per firewall block
//!   (whether it is shaped like a late reply, and why) and per event of a class the decoder does
//!   not name (the gateway's own title).
//!
//! **Off unless declared.** Each is a file input of the site file, like the record files
//! ([`crate::record_feeds::RecordInput`]: `path`, `stale_after_seconds`, `new_path_start`). Without
//! the section nothing is opened, nothing is created and nothing anywhere changes. A file that is
//! not there is `waiting_for_file`. An older manager refuses a site file with either section (the
//! feeds' settings accept no unknown member): remove them before going back.
//!
//! **Shown only.** Nothing here makes, closes, raises or lowers a case, and no other step reads
//! it: the deciding, folding and closing steps, the level, the reserved lane and the playbooks do
//! not. The event's own line is never touched (its reader accepts only the exact members of an
//! event line, which is why the receiver writes these records apart). The record kinds of
//! [`crate::record_feeds`] are not extended. What is shown: on the console's case page of a
//! storage or gateway case ([`lines_for`]), and on the daily brief's listed lines and in its
//! count of blocks that looked like late replies ([`brief_words`], [`day_counts`]). A block marked
//! reply-like makes whatever it made before: only words and a count are added.
//!
//! **Kept** (`event-context.sqlite` in the state directory, owner-only): the newest record per event
//! id, as checked, at most [`MAX_ROWS_PER_KIND`] per file (the oldest stored go first, counted in
//! `pruned`). A record read again (the receiver writes the same records again after a crash) only
//! replaces its row and is counted `repeated`, never twice in the day counts. The position in each
//! file is saved after the rows (a crash replays lines; their rows and counts do not change).
//! Every line is checked with the receiver's own checker; a line that fails is counted by code
//! (`rejected`) and never stored.
//!
//! **Repeats** ([`rhythm`]): a storage audit event of the same server, service, outcome, account
//! and program as [`RHYTHM_EVENTS`] stored records before it, when the last [`RHYTHM_MIN_RUN`] or
//! more gaps between them are all within a tenth (at least 30 s) of their median, and the median
//! is at least a minute: "the same event has come every 60 minutes for the last 39 hours". Only
//! from records of state `ok` (with an account). Shown only; it closes nothing.
//!
//! Everything a record holds is data from a device: bounded by the checker, cleaned again before
//! it is shown (an account that does not look like one is not shown), never followed.
// Reading a JSON value by key (`value["key"]`) gives `null` for anything missing and never
// panics (as in `daily_brief`); the crate-wide indexing lint cannot tell it from slice indexing,
// so it is allowed here for reads of `serde_json::Value` only. Nothing here indexes a slice.
#![allow(clippy::indexing_slicing)]
use crate::{
    Error, Result,
    follow::{FollowStore, Follower, PathHistory, Start},
    record_feeds::RecordInput,
};
use spud_ingest::event_context::{self as ec, AuditContext, GatewayContext};
use spud_proto::types::Timestamp;
use spud_store::{
    Db, DbPath, OpenOptions, migrate,
    migrate::Migration,
    open_rw,
    rusqlite::{Connection, OptionalExtension, params},
};
use std::{
    collections::BTreeMap,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

/// The store's file in the state directory.
pub const STORE: &str = "event-context.sqlite";
/// Records kept per file (the newest stored).
pub const MAX_ROWS_PER_KIND: i64 = 20_000;
/// Lines read from one file in one poll.
pub const LINES_PER_POLL: usize = 256;
/// Earlier records of the same kind looked at for a rhythm.
pub const RHYTHM_EVENTS: i64 = 64;
/// Gaps in a row needed to call a rhythm steady.
pub const RHYTHM_MIN_RUN: usize = 4;
/// The shortest steady interval said, seconds.
pub const RHYTHM_MIN_SECONDS: i64 = 60;
/// Days of counts kept.
pub const KEEP_DAYS: i64 = 400;
const MAX_DB_BYTES: u64 = 64 * 1024 * 1024;

/// The two files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Audit,
    Gateway,
}

impl Kind {
    /// The site section's name (and the follow store's label `feed:<name>`).
    pub fn input(self) -> &'static str {
        match self {
            Kind::Audit => "truenas_audit_context",
            Kind::Gateway => "gateway_context",
        }
    }
    fn code(self) -> &'static str {
        match self {
            Kind::Audit => "audit",
            Kind::Gateway => "gateway",
        }
    }
    fn schema(self) -> &'static str {
        match self {
            Kind::Audit => ec::TRUENAS_AUDIT_CONTEXT_SCHEMA,
            Kind::Gateway => ec::GATEWAY_EVENT_CONTEXT_SCHEMA,
        }
    }
}

const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    name: "event_context",
    sql: "CREATE TABLE event_context(event_id TEXT PRIMARY KEY, kind TEXT NOT NULL, stored REAL NOT NULL, \
          time INTEGER, audit_kind TEXT, body TEXT NOT NULL);\
          CREATE INDEX event_context_stored ON event_context(kind, stored);\
          CREATE INDEX event_context_rhythm ON event_context(audit_kind, time);\
          CREATE TABLE event_context_days(day INTEGER NOT NULL, name TEXT NOT NULL, count INTEGER NOT NULL, \
          PRIMARY KEY(day,name));\
          CREATE TABLE event_context_counters(name TEXT PRIMARY KEY, value INTEGER NOT NULL);",
}];

/// The inputs the site names, in a fixed order.
pub(crate) fn inputs(config: &crate::feeds::Config) -> Vec<(Kind, &RecordInput)> {
    [(Kind::Audit, config.truenas_audit_context.as_ref()), (Kind::Gateway, config.gateway_context.as_ref())]
        .into_iter()
        .filter_map(|(k, i)| i.map(|i| (k, i)))
        .collect()
}

// ------------------------------------------------------------------------------ the store

/// The key of a storage audit event's kind for its rhythm: a digest of server, service, outcome,
/// account and program. `None` without an account (state not `ok`).
fn audit_kind(c: &AuditContext) -> Option<String> {
    let user = c.username.as_deref()?;
    let parts = [c.server.as_str(), c.service.as_str(), if c.success { "1" } else { "0" }, user, c.action.as_deref().unwrap_or("")];
    let joined = parts.iter().map(|p| format!("{}:{p}", p.len())).collect::<String>();
    Some(spud_proto::digest::sha256_hex(joined.as_bytes()).as_str().to_owned())
}

fn audit_body(c: &AuditContext) -> serde_json::Value {
    serde_json::json!({
        "server": c.server, "service": c.service, "time": c.time, "success": c.success, "state": c.state,
        "username": c.username, "user_id": c.user_id, "action": c.action, "action_note": c.action_note,
        "session": c.session, "address": c.address,
    })
}

fn gateway_body(c: &GatewayContext) -> serde_json::Value {
    serde_json::json!({
        "class": c.class, "direction": c.direction, "direction_reason": c.direction_reason,
        "class_title": c.class_title, "extension_keys": c.extension_keys,
    })
}

/// A checked record, ready to keep.
enum Checked {
    Audit(AuditContext),
    Gateway(GatewayContext),
}

impl Checked {
    fn event_id(&self) -> &str {
        match self {
            Checked::Audit(c) => &c.event_id,
            Checked::Gateway(c) => &c.event_id,
        }
    }
    /// The day counts a new record adds.
    fn day_names(&self) -> Vec<String> {
        match self {
            Checked::Audit(c) => vec!["audit_records".into(), format!("audit_state:{}", c.state)],
            Checked::Gateway(c) => {
                let mut out = vec!["gateway_records".into()];
                if c.class == "203" {
                    out.push("blocks".into());
                    if let Some(d) = &c.direction {
                        out.push(format!("block_{d}"));
                    }
                    if let Some(r) = &c.direction_reason {
                        out.push(format!("block_reason:{r}"));
                    }
                }
                if c.class_title.is_some() {
                    out.push("titled_classes".into());
                }
                out
            }
        }
    }
}

/// The store, opened read-write by the manager.
struct Store {
    db: Db,
}

impl Store {
    fn open(state: &Path, now: f64) -> Result<Self> {
        spud_store::fs::check_private_dir(state)?;
        let mut opts = OpenOptions::rust_owned();
        opts.max_bytes = Some(MAX_DB_BYTES);
        let mut db = open_rw(&DbPath::new(state.join(STORE))?, &opts)?;
        migrate::migrate(&mut db, MIGRATIONS, now)?;
        Ok(Self { db })
    }

    /// Keep `records` (newest per event id), count, prune to the bound; one transaction.
    fn keep(&mut self, kind: Kind, records: &[Checked], now: f64) -> Result<(u64, u64)> {
        let tx = self.db.immediate()?;
        let day = (now / 86_400.0).floor() as i64;
        let (mut new, mut repeated) = (0u64, 0u64);
        for r in records {
            let (time, akind, body) = match r {
                Checked::Audit(c) => (Some(c.time), audit_kind(c), audit_body(c)),
                Checked::Gateway(c) => (None, None, gateway_body(c)),
            };
            let existed: bool =
                tx.query_row("SELECT count(*)>0 FROM event_context WHERE event_id=?1", [r.event_id()], |row| row.get(0))?;
            tx.execute(
                "INSERT OR REPLACE INTO event_context(event_id,kind,stored,time,audit_kind,body) VALUES(?1,?2,?3,?4,?5,?6)",
                params![r.event_id(), kind.code(), now, time, akind, body.to_string()],
            )?;
            if existed {
                repeated += 1;
                continue;
            }
            new += 1;
            for name in r.day_names() {
                tx.execute(
                    "INSERT INTO event_context_days(day,name,count) VALUES(?1,?2,1) \
                     ON CONFLICT(day,name) DO UPDATE SET count=count+1",
                    params![day, name],
                )?;
            }
        }
        let count: i64 = tx.query_row("SELECT count(*) FROM event_context WHERE kind=?1", [kind.code()], |r| r.get(0))?;
        let excess = count - MAX_ROWS_PER_KIND;
        if excess > 0 {
            tx.execute(
                "DELETE FROM event_context WHERE event_id IN \
                 (SELECT event_id FROM event_context WHERE kind=?1 ORDER BY stored,event_id LIMIT ?2)",
                params![kind.code(), excess],
            )?;
            tx.execute(
                "INSERT INTO event_context_counters(name,value) VALUES(?1,?2) ON CONFLICT(name) DO UPDATE SET value=value+?2",
                params![format!("{}_pruned", kind.code()), excess],
            )?;
        }
        tx.execute("DELETE FROM event_context_days WHERE day<?1", [day - KEEP_DAYS])?;
        tx.commit()?;
        Ok((new, repeated))
    }

    fn summary(&self) -> Result<serde_json::Value> {
        let conn = self.db.conn();
        let rows = |k: &str| -> Result<i64> {
            Ok(conn.query_row("SELECT count(*) FROM event_context WHERE kind=?1", [k], |r| r.get(0))?)
        };
        let counter = |k: &str| -> Result<i64> {
            Ok(conn
                .query_row("SELECT value FROM event_context_counters WHERE name=?1", [k], |r| r.get(0))
                .optional()?
                .unwrap_or(0))
        };
        Ok(serde_json::json!({
            "rows": {"audit": rows("audit")?, "gateway": rows("gateway")?},
            "rows_bound_per_file": MAX_ROWS_PER_KIND,
            "pruned": {"audit": counter("audit_pruned")?, "gateway": counter("gateway_pruned")?},
        }))
    }
}

// ------------------------------------------------------------------------------ the reader

struct Input {
    kind: Kind,
    path: PathBuf,
    stale_after_seconds: Option<u64>,
    new_path_at_end: bool,
    follower: Option<Follower>,
    follow: FollowStore,
    state: &'static str,
    error: Option<&'static str>,
}

/// The two inputs and their store. Polled by the feeds with the other inputs; it never fails
/// the loop or another input (its errors are its own, in health).
pub(crate) struct EventContext {
    inputs: Vec<Input>,
    store: Store,
    store_error: Option<&'static str>,
}

fn at_end(setting: Option<&str>) -> Result<bool> {
    match setting {
        None | Some("beginning") => Ok(false),
        Some("end") => Ok(true),
        Some(_) => Err(Error::new("feed_new_path_start_invalid")),
    }
}

impl EventContext {
    /// `None` when the site names neither input: then nothing is opened or created.
    pub(crate) fn open(config: &crate::feeds::Config, state: &Path, now: Timestamp) -> Result<Option<Self>> {
        let named = inputs(config);
        if named.is_empty() {
            return Ok(None);
        }
        let mut list = Vec::with_capacity(named.len());
        for (kind, input) in named {
            list.push(Input {
                kind,
                path: input.path.clone(),
                stale_after_seconds: input.stale_after_seconds,
                new_path_at_end: at_end(input.new_path_start.as_deref())?,
                follower: None,
                follow: FollowStore::open(&state.join("follow.sqlite"), &format!("feed:{}", kind.input()), now.as_f64())?,
                state: "waiting_for_file",
                error: None,
            });
        }
        Ok(Some(EventContext { inputs: list, store: Store::open(state, now.as_f64())?, store_error: None }))
    }

    pub(crate) fn poll(&mut self, now: Timestamp) {
        for input in &mut self.inputs {
            input.error = None;
            match input.poll(&mut self.store, now) {
                Ok(()) => {}
                Err(e) => {
                    input.error = Some(e.code());
                    input.state = "error";
                    if e.code().starts_with("event_context_store") {
                        self.store_error = Some(e.code());
                    }
                }
            }
        }
    }

    /// Each input's health entry under `feeds`, keyed by its name.
    pub(crate) fn health(&self, now: Timestamp, out: &mut serde_json::Map<String, serde_json::Value>) -> Result<()> {
        for input in &self.inputs {
            let counts = input.follow.counters()?;
            let position = input.follow.position()?;
            let meta = std::fs::metadata(&input.path).ok();
            let behind = position
                .as_ref()
                .and_then(|p| meta.as_ref().filter(|m| m.dev() == p.dev && m.ino() == p.ino).map(|m| m.len().saturating_sub(p.offset)));
            let age = meta.as_ref().and(crate::feeds::file_age(&input.path, now));
            let stale = input.state == "following"
                && behind == Some(0)
                && input.stale_after_seconds.is_some_and(|limit| age.is_some_and(|a| a > limit as f64));
            let get = |k: &str| counts.get(k).copied().unwrap_or(0);
            let rejected: BTreeMap<_, _> = counts.iter().filter_map(|(k, v)| k.strip_prefix("rejected_").map(|k| (k, *v))).collect();
            let mut entry = serde_json::json!({
                "path": input.path, "state": if stale { "stale" } else { input.state },
                "schema": input.kind.schema(), "offset": position.map(|p| p.offset).unwrap_or(0),
                "bytes_behind": behind, "file_age_seconds": age,
                "lines_read": get("lines"), "accepted": get("accepted"), "repeated": get("repeated"), "rejected": rejected,
                "over_long_lines": get("oversize_lines"), "gaps": get("gaps"), "last_error": input.error,
                "carries_out": "nothing",
            });
            if let (Some(limit), Some(fields)) = (input.stale_after_seconds, entry.as_object_mut()) {
                fields.insert("stale_after_seconds".into(), limit.into());
                fields.insert("stale".into(), stale.into());
            }
            out.insert(input.kind.input().to_owned(), entry);
        }
        Ok(())
    }

    /// The store, for the health record (`event_context`).
    pub(crate) fn store_health(&self) -> serde_json::Value {
        let mut out = self.store.summary().unwrap_or_else(|e| serde_json::json!({"error": e.code()}));
        if let Some(fields) = out.as_object_mut() {
            fields.insert("store_error".into(), self.store_error.into());
        }
        out
    }
}

impl Input {
    fn poll(&mut self, store: &mut Store, now: Timestamp) -> Result<()> {
        if self.follower.is_none() {
            match std::fs::symlink_metadata(&self.path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    self.state = "waiting_for_file";
                    return Ok(());
                }
                _ => {}
            }
            let history = self.follow.path_history(&self.path)?;
            let at_end = self.new_path_at_end && history == PathHistory::NeverSeen;
            let (f, gaps) = if at_end {
                Follower::open(&self.path, None, Start::End)?
            } else {
                Follower::open(&self.path, self.follow.position()?.as_ref(), Start::Beginning)?
            };
            let f = f.with_max_line(ec::MAX_LINE);
            let mut counts: Vec<(&str, u64)> = Vec::new();
            if at_end {
                counts.push(("started_at_end", 1));
                counts.push(("skipped_bytes_at_start", f.position().offset));
            } else if self.new_path_at_end && history == PathHistory::Unrecorded {
                counts.push(("start_at_end_not_applied", 1));
            }
            self.follow.commit_opened(&self.path, &f.position(), &gaps, &counts, now.as_f64())?;
            self.follower = Some(f);
        }
        self.state = "following";
        let Some(f) = self.follower.as_mut() else { return Ok(()) };
        let batch = f.poll_limited(LINES_PER_POLL)?;
        if batch.is_idle() {
            return Ok(());
        }
        let mut counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut checked = Vec::new();
        for line in &batch.lines {
            let one = match self.kind {
                Kind::Audit => ec::check_audit_context(line).map(Checked::Audit),
                Kind::Gateway => ec::check_gateway_context(line).map(Checked::Gateway),
            };
            match one {
                Ok(c) => checked.push(c),
                Err(e) => *counts.entry(format!("rejected_{}", e.code())).or_default() += 1,
            }
        }
        // The rows before the position (see the module notes).
        let (new, repeated) = store.keep(self.kind, &checked, now.as_f64()).map_err(|_| Error::new("event_context_store"))?;
        *counts.entry("accepted".into()).or_default() += new;
        *counts.entry("repeated".into()).or_default() += repeated;
        let gaps = batch.gaps.clone();
        let lines = batch.lines.len() as u64;
        let oversize = u64::from(batch.oversize_lines);
        let Some(f) = self.follower.as_mut() else { return Ok(()) };
        let position = f.advance(batch)?;
        let extra: Vec<(&str, u64)> = counts.iter().filter(|(_, v)| **v > 0).map(|(k, v)| (k.as_str(), *v)).collect();
        self.follow.commit_with(&position, &gaps, lines, oversize, &extra, now.as_f64())?;
        Ok(())
    }
}

// ------------------------------------------------------------------------------ reading

/// One kept record, as read back (by the console or the brief, read-only).
#[derive(Clone, Debug, PartialEq)]
pub enum Kept {
    Audit(serde_json::Value, Option<String>),
    Gateway(serde_json::Value),
}

fn table_exists(conn: &Connection) -> Result<bool> {
    Ok(conn.query_row("SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name='event_context'", [], |r| r.get(0))?)
}

/// The kept record of `event_id`, if any.
pub fn kept(conn: &Connection, event_id: &str) -> Result<Option<Kept>> {
    if !table_exists(conn)? {
        return Ok(None);
    }
    let row: Option<(String, String, Option<String>)> = conn
        .query_row("SELECT kind,body,audit_kind FROM event_context WHERE event_id=?1", [event_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?;
    let Some((kind, body, akind)) = row else { return Ok(None) };
    let Ok(body) = serde_json::from_str::<serde_json::Value>(&body) else { return Ok(None) };
    Ok(match kind.as_str() {
        "audit" => Some(Kept::Audit(body, akind)),
        "gateway" => Some(Kept::Gateway(body)),
        _ => None,
    })
}

/// A steady rhythm: the interval and the span it holds for, seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rhythm {
    pub every: i64,
    pub since: i64,
    pub events: usize,
}

/// The rhythm of a kind of storage audit event up to `time` (see the module notes): `None` when
/// it is not steady, or there are too few.
pub fn rhythm(conn: &Connection, audit_kind: &str, time: i64) -> Result<Option<Rhythm>> {
    let mut statement =
        conn.prepare("SELECT time FROM event_context WHERE audit_kind=?1 AND time<=?2 ORDER BY time DESC LIMIT ?3")?;
    let times: Vec<i64> =
        statement.query_map(params![audit_kind, time, RHYTHM_EVENTS], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?;
    Ok(steady(&times))
}

/// The steady rhythm of times, newest first (see [`rhythm`]).
pub fn steady(times: &[i64]) -> Option<Rhythm> {
    let gaps: Vec<i64> = times.windows(2).filter_map(|w| Some(w.first()? - w.get(1)?)).collect();
    if gaps.len() < RHYTHM_MIN_RUN {
        return None;
    }
    let mut head: Vec<i64> = gaps.iter().take(8).copied().collect();
    head.sort_unstable();
    let median = *head.get(head.len() / 2)?;
    if median < RHYTHM_MIN_SECONDS {
        return None;
    }
    let tolerance = (median / 10).max(30);
    let run = gaps.iter().take_while(|g| (**g - median).abs() <= tolerance).count();
    if run < RHYTHM_MIN_RUN {
        return None;
    }
    let first = times.first()?;
    let oldest = times.get(run)?;
    Some(Rhythm { every: median, since: first - oldest, events: run + 1 })
}

fn rounded(seconds: i64, unit: i64) -> i64 {
    (seconds + unit / 2) / unit
}

/// "every 60 minutes for the last 39 hours".
pub fn rhythm_words(r: &Rhythm) -> String {
    let every = match r.every {
        s if s >= 86_400 && (s % 86_400 <= s / 10 || 86_400 - s % 86_400 <= s / 10) => {
            let d = rounded(s, 86_400);
            if d == 1 { "every day".to_owned() } else { format!("every {d} days") }
        }
        s if s >= 7_200 => format!("every {} hours", rounded(s, 3_600)),
        s if s >= 120 => format!("every {} minutes", rounded(s, 60)),
        s => format!("every {s} seconds"),
    };
    let span = match r.since {
        s if s >= 3 * 86_400 => format!("{} days", rounded(s, 86_400)),
        s if s >= 7_200 => format!("{} hours", rounded(s, 3_600)),
        s => format!("{} minutes", rounded(s, 60).max(1)),
    };
    format!("the same event has come {every} for the last {span} ({} times)", r.events)
}

/// Device text shown in a line: printable ASCII, at most `max` characters, or `None`.
fn shown(text: Option<&str>, max: usize) -> Option<String> {
    let t = text?;
    (!t.is_empty() && t.len() <= max && t.bytes().all(|b| b.is_ascii_graphic() || b == b' ')).then(|| t.to_owned())
}

/// Why a storage audit event's account is not known, in words.
pub fn state_words(state: &str) -> &'static str {
    match state {
        "not_found" => "the server returned no such row",
        "ambiguous" => "the event stands for several identical rows, so one's account cannot be told from another's",
        "no_audit_id" => "the row has no id to ask for",
        "refused" => "the server refused every set of fields asked for",
        "skipped" => "the receiver's context budget for that poll was spent",
        "failed" => "the receiver's context query failed",
        "invalid" => "the server's answer did not have the asked-for shape",
        _ => "the receiver gave no reason this build knows",
    }
}

/// Who did a storage audit event, in words: "account root (user id 0) ran /usr/sbin/example-task
/// (its arguments are not kept), from 192.0.2.10, session 3", or why it is not known.
pub fn who_words(body: &serde_json::Value) -> String {
    let state = body["state"].as_str().unwrap_or("");
    if state != "ok" {
        return format!("Not known: {}.", state_words(state));
    }
    let mut parts = Vec::new();
    match body["username"].as_str() {
        Some(u) if spud_ai::evidence_v2::clean::looks_like_account(u) && u.len() <= 64 => {
            let id = body["user_id"].as_i64().map_or_else(String::new, |n| format!(" (user id {n})"));
            parts.push(format!("account {u}{id}"));
        }
        Some(u) => parts.push(format!("an account name that does not look like one ({} characters, not shown)", u.chars().count())),
        None => parts.push("no account given".to_owned()),
    }
    let ran = match (shown(body["action"].as_str(), 160), body["action_note"].as_str()) {
        (Some(a), Some("arguments_dropped")) => Some(format!("ran {a} (its arguments are not kept)")),
        (Some(a), _) => Some(format!("ran {a}")),
        (None, Some("refused")) => Some("ran a program whose name could not be kept".to_owned()),
        (None, _) => None,
    };
    if let (Some(ran), Some(who)) = (ran, parts.last_mut()) {
        who.push(' ');
        who.push_str(&ran);
    }
    if let Some(addr) = body["address"].as_str().and_then(|a| a.parse::<std::net::IpAddr>().ok()) {
        parts.push(format!("from {addr}"));
    }
    if let Some(session) = shown(body["session"].as_str(), 32) {
        parts.push(format!("session {session}"));
    }
    let mut out = parts.join(", ");
    if body["success"] == false {
        out.push_str(" (the call failed)");
    }
    out.push_str(". From the storage server's own audit row: data from the device.");
    out
}

/// A direction reason in words.
pub fn reason_words(reason: &str) -> &'static str {
    match reason {
        "well_known_service_port" => "its source port is a well-known service port",
        "site_service_port" => "its source port is one of the site's service ports",
        "ports_missing" => "it has no ports",
        "not_both_private" => "not both ends are our own private addresses",
        "destination_port_low" => "its destination port is a service port",
        "source_port_not_service" => "its source port is not a service port",
        _ => "for a reason this build does not know",
    }
}

/// A gateway event's context in words: the reply shape of a block, and the gateway's own title
/// for a class the decoder does not name.
pub fn gateway_words(body: &serde_json::Value) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    let reason = reason_words(body["direction_reason"].as_str().unwrap_or(""));
    match body["direction"].as_str() {
        Some("reply_like") => out.push((
            "Reply shape",
            format!("Looks like a late reply between two of our own machines ({reason}). It judges a shape, not intent; the block is kept as it was."),
        )),
        Some("not_reply_like") => out.push(("Reply shape", format!("Not shaped like a late reply ({reason})."))),
        _ => {}
    }
    if let Some(title) = shown(body["class_title"].as_str(), 128) {
        out.push(("Gateway title", format!("The gateway's own title for this class: {title} (device text).")));
    }
    out
}

/// The console's lines for case `event_id` (a storage or gateway case): empty when nothing is kept.
pub fn lines_for(conn: &Connection, event_id: &str) -> Result<Vec<(&'static str, String)>> {
    Ok(match kept(conn, event_id)? {
        None => Vec::new(),
        Some(Kept::Gateway(body)) => gateway_words(&body),
        Some(Kept::Audit(body, akind)) => {
            let mut out = vec![("Who", who_words(&body))];
            if let (Some(k), Some(t)) = (akind, body["time"].as_i64())
                && let Some(r) = rhythm(conn, &k, t)?
            {
                let mut words = rhythm_words(&r);
                if let Some(first) = words.get(..1) {
                    words = format!("{}{}", first.to_ascii_uppercase(), words.get(1..).unwrap_or_default());
                }
                out.push(("Repeats", format!("{words}. Shown only; it closes nothing.")));
            }
            out
        }
    })
}

/// The brief's words for a listed storage or gateway case: `who` (or `reply`, `title`) as for the
/// console, and `repeats`. Account names and programs are device text: shown only as
/// [`who_words`] cleans them.
pub fn brief_words(conn: &Connection, event_id: &str) -> Result<Vec<(&'static str, String)>> {
    Ok(match kept(conn, event_id)? {
        None => Vec::new(),
        Some(Kept::Gateway(body)) => {
            let mut out = Vec::new();
            match body["direction"].as_str() {
                Some("reply_like") => out.push((
                    "reply",
                    format!(
                        "looks like a late reply between two of our own machines ({})",
                        reason_words(body["direction_reason"].as_str().unwrap_or(""))
                    ),
                )),
                Some("not_reply_like") => out.push(("reply", "not shaped like a late reply".to_owned())),
                _ => {}
            }
            if let Some(title) = shown(body["class_title"].as_str(), 64) {
                out.push(("title", format!("the gateway calls it \"{title}\"")));
            }
            out
        }
        Some(Kept::Audit(body, akind)) => {
            let who = who_words(&body);
            let who = who.split(". From the storage").next().unwrap_or(&who).trim_end_matches('.').to_owned();
            let mut out = vec![("who", who)];
            if let (Some(k), Some(t)) = (akind, body["time"].as_i64())
                && let Some(r) = rhythm(conn, &k, t)?
            {
                out.push(("repeats", rhythm_words(&r)));
            }
            out
        }
    })
}

/// A day's counts of gateway blocks: all, and those shaped like a late reply, by reason.
/// `None` when the store keeps no counts for the day.
pub fn day_counts(conn: &Connection, day: i64) -> Result<Option<serde_json::Value>> {
    if !conn.query_row("SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name='event_context_days'", [], |r| r.get(0))? {
        return Ok(None);
    }
    let mut statement = conn.prepare("SELECT name,count FROM event_context_days WHERE day=?1 ORDER BY name LIMIT 256")?;
    let rows: Vec<(String, i64)> = statement.query_map([day], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<std::result::Result<_, _>>()?;
    if rows.is_empty() {
        return Ok(None);
    }
    let get = |n: &str| rows.iter().find(|(k, _)| k == n).map_or(0, |(_, v)| *v);
    let by_reason: BTreeMap<&str, i64> = rows
        .iter()
        .filter_map(|(k, v)| k.strip_prefix("block_reason:").and_then(|r| ec::DIRECTION_REASONS.iter().find(|x| **x == r)).map(|r| (*r, *v)))
        .collect();
    let states: BTreeMap<&str, i64> = rows
        .iter()
        .filter_map(|(k, v)| k.strip_prefix("audit_state:").and_then(|s| ec::AUDIT_CONTEXT_STATES.iter().find(|x| **x == s)).map(|s| (*s, *v)))
        .collect();
    Ok(Some(serde_json::json!({
        "blocks": get("blocks"), "reply_like": get("block_reply_like"), "not_reply_like": get("block_not_reply_like"),
        "by_reason": by_reason, "audit_records": get("audit_records"), "audit_by_state": states,
        "gateway_records": get("gateway_records"),
    })))
}

#[cfg(test)]
mod tests;
