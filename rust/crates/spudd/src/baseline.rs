//! What is normal on a machine: the count tables of evidence version 2's `baseline_context`
//! (`LIVE-ARCHITECTURE.md`, "What the reviewer is shown (evidence version 2)", design store
//! item 2, build slice 5).
//!
//! **What is counted.** Every record the deciding step ([`crate::agent_decide`]) hands to the
//! routine classification after a rule named it (typed or native), routine matches included,
//! in `shadow` as in `on`. For each such record, in the deciding step's own batch transaction:
//! - `agent_shape_seen`: one row per machine and shape. The shape is the folding step's repeat
//!   key of the record ([`crate::fold::shape_key`]: kind, machine, rule and the distinguishing
//!   members), kept as a 64-bit digest. Columns: first and last time seen (the record's own
//!   time, unix seconds), times seen, times it matched a routine binding, times it was a case or
//!   a would-be case record, and the hours (UTC) it was seen in as a 24-bit mask.
//! - `agent_part_seen`: one row per machine, part and value digest, for each part the record
//!   carries ([`PARTS`]: account, run-as, program, command, source address, path, folder):
//!   first, last, seen.
//!
//! Digests and counts only: no account, command, path or address is stored, only its digest
//! (and the machine's asset id and the rule id, which the manager itself made).
//!
//! **Bounds.** At most [`MAX_ROWS`] rows each; past the bound the rows seen least recently go
//! first, counted (`baseline_shape_evicted`, `baseline_part_evicted`). An evicted row only makes
//! something look newer (its next record starts it again at one).
//!
//! **A case never counts itself.** The reviewer must not be told that a case's own records are
//! what is normal there. So for every record that is a case or would-be case record, the step
//! keeps, before counting it, what its shape and each of its parts had been seen until then
//! (`agent_seen_before`, at most [`MAX_BEFORE_ROWS`] rows, the lowest record numbers going first,
//! counted). The gatherer shows the case **as of just before its earliest member**: for each key
//! of the naming record, the snapshot of the case's own member that was counted first. Records
//! of the case itself and every record after it are therefore not in what is shown, and the
//! export shows the same, whenever it runs.
//!
//! **A manager that was running before this build.** Its tables start empty and every case
//! would look new. Once, the step counts what is already stored ([`fill_step`]): the decision
//! rows decided before this build first opened the store, in record order, at most
//! [`FILL_PER_POLL`] per poll, each record read from the hot store and made again exactly as
//! the deciding step made it ([`crate::agent_decide::rebuild_record`]); the position is saved in
//! the same transaction as the counts, so a restart continues where it stopped. These counts are
//! kept apart (`filled` = 1) from what is counted live (`filled` = 0) and added when read: every
//! filled record is older than every live one, so a live snapshot plus the filled totals is
//! exactly what was seen before it. Until the fill is complete no `baseline_context` is shown
//! (`not_shown` names it, `not_available`: the library has no code for "still being counted").
//! What it cannot recover: records no longer in the hot store (sealed or expired: only their
//! decision rows are left, and those carry no members), and the snapshots of cases decided
//! before this build are made in record order, which can differ from the deciding step's
//! event-time order within its reorder window.
//!
//! **Someone repeating an action on purpose.** A watched person can repeat an action so that it
//! looks normal. What these layers show then is the plain fact: a count, a first time and the
//! hours. A thousand repetitions within one hour show as a thousand times, first seen an hour ago
//! and in one hour of the day: never a history of months, because the first time is the first
//! record's own time, never earlier than two weeks before the manager stored it ([`counted_at`]:
//! a wrong or forged clock on the machine cannot make it older), and the hours
//! are only those seen. What still holds such a case open is
//! untouched by this module: the never-close list (`spud-cases` `never.rs`), first-appearance
//! handling of the closing step (`manager_first_seen` and `manager_first_parts`, which keep the
//! first case of a rule on a machine, and the first case of a new account, command, source
//! address or path under it, open whatever is counted here), and the rule that a model's answer alone closes
//! nothing it could not close before. The counts are shown to the model and change no decision.
use crate::Result;
use spud_proto::Value;
use spud_store::rusqlite::{Connection, OptionalExtension, params};

/// Rows kept in each count table.
pub const MAX_ROWS: i64 = 65_536;
/// Snapshot rows kept ("what was seen before this case record").
pub const MAX_BEFORE_ROWS: i64 = 131_072;
/// Decision rows the one-time fill reads per poll.
pub const FILL_PER_POLL: usize = 256;
/// Members of a case read for its earliest snapshot.
pub const MAX_CASE_MEMBERS: i64 = 64;
/// The parts counted, in the order `each_part` shows them.
pub const PARTS: [&str; 7] = ["account", "run_as", "program", "command", "source_address", "path", "folder"];
/// The snapshot row of a record's shape.
const SHAPE: &str = "shape";

/// The tables, in the evidence store, outside its numbered migrations (an older build ignores
/// them, as it ignores the folding step's): `agent_shape_seen`, `agent_part_seen`,
/// `agent_seen_before`, `agent_seen_fill`.
const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS agent_shape_seen(machine TEXT NOT NULL, rule TEXT NOT NULL, \
     shape INTEGER NOT NULL, filled INTEGER NOT NULL, first INTEGER NOT NULL, last INTEGER NOT NULL, \
     seen INTEGER NOT NULL, routine INTEGER NOT NULL, cases INTEGER NOT NULL, hours INTEGER NOT NULL, \
     PRIMARY KEY(machine,shape,filled));\
     CREATE INDEX IF NOT EXISTS agent_shape_seen_last ON agent_shape_seen(last);\
     CREATE TABLE IF NOT EXISTS agent_part_seen(machine TEXT NOT NULL, part TEXT NOT NULL, value INTEGER NOT NULL, \
     filled INTEGER NOT NULL, first INTEGER NOT NULL, last INTEGER NOT NULL, seen INTEGER NOT NULL, \
     PRIMARY KEY(machine,part,value,filled));\
     CREATE INDEX IF NOT EXISTS agent_part_seen_last ON agent_part_seen(last);\
     CREATE TABLE IF NOT EXISTS agent_seen_before(record INTEGER NOT NULL, part TEXT NOT NULL, value INTEGER NOT NULL, \
     filled INTEGER NOT NULL, seen INTEGER NOT NULL, first INTEGER, last INTEGER, hours INTEGER NOT NULL, \
     routine INTEGER NOT NULL, PRIMARY KEY(record,part));\
     CREATE TABLE IF NOT EXISTS agent_seen_fill(id INTEGER PRIMARY KEY CHECK(id=1), until INTEGER NOT NULL, \
     before REAL NOT NULL, at INTEGER NOT NULL, done INTEGER NOT NULL, counted INTEGER NOT NULL, \
     skipped INTEGER NOT NULL, started REAL NOT NULL, finished REAL);";

/// A 64-bit digest of `text` under the name `domain`.
pub(crate) fn digest64(domain: &str, text: &str) -> i64 {
    let mut bytes = Vec::with_capacity(domain.len() + 1 + text.len());
    bytes.extend_from_slice(domain.as_bytes());
    bytes.push(b'\n');
    bytes.extend_from_slice(text.as_bytes());
    let hex = spud_proto::digest::sha256_hex(&bytes);
    let head = hex.as_str().get(..16).and_then(|h| u64::from_str_radix(h, 16).ok()).unwrap_or(0);
    i64::from_ne_bytes(head.to_ne_bytes())
}

/// What one record is counted under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Keys {
    /// The machine (asset id).
    pub machine: String,
    /// The rule id as the record's `rule` member names it.
    pub rule: String,
    /// The shape's digest.
    pub shape: i64,
    /// Each part the record carries, with its value's digest, in [`PARTS`] order.
    pub parts: Vec<(&'static str, i64)>,
}

fn text<'a>(value: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut at = value;
    for key in path {
        at = at.get(key)?;
    }
    at.as_str().filter(|s| !s.is_empty())
}

/// The keys of a record as the deciding step hands it to classification (projected, with its
/// `rule` member), on machine `asset`, with what the folding step reads beside it.
pub(crate) fn keys(asset: &str, value: &Value, hint: &crate::fold::Hint) -> Keys {
    let rule = match value.get("rule").and_then(|r| r.get("id")) {
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_canonical_string(),
        None => "unknown".to_owned(),
    };
    let shape = digest64("shape", &crate::fold::shape_key(asset, value, hint));
    let program = text(value, &["predecoder", "program_name"]).or_else(|| text(value, &["data", "audit", "exe"]));
    let decoder = text(value, &["decoder", "name"]);
    let privilege = matches!(program, Some("sudo" | "su" | "pkexec")) || matches!(decoder, Some("sudo" | "su"));
    let data = |key: &str| text(value, &["data", key]);
    let (account, run_as) = if privilege {
        (data("srcuser"), data("dstuser"))
    } else {
        (data("dstuser").or(data("srcuser")).or(data("session_user")), None)
    };
    let path = text(value, &["syscheck", "path"]);
    let folder = path.and_then(|p| {
        hint.root.clone().or_else(|| {
            std::path::Path::new(p).parent().and_then(|f| f.to_str()).filter(|f| !f.is_empty()).map(str::to_owned)
        })
    });
    let mut parts = Vec::new();
    for (part, found) in [
        ("account", account),
        ("run_as", run_as),
        ("program", program),
        ("command", data("command")),
        ("source_address", data("srcip")),
        ("path", path),
        ("folder", folder.as_deref()),
    ] {
        if let Some(v) = found {
            parts.push((part, digest64(part, v)));
        }
    }
    Keys { machine: asset.to_owned(), rule, shape, parts }
}

/// How far before its storing a record may still be counted at its own time: two weeks, longer
/// than any honest backlog (a sensor that was away, a journal read again after a restart).
pub(crate) const MAX_BACKLOG_SECONDS: i64 = 14 * 86_400;

/// The time a record is counted at, unix seconds: its own time, but never earlier than when the
/// manager stored it less [`MAX_BACKLOG_SECONDS`]. A machine whose clock is wrong, or an intruder
/// who sets the time, cannot make a shape or part look first seen months ago (review 2026-11-27,
/// decisions F7). An honest backlog keeps its own times, so a routine's history and its hours of
/// the day stay right.
pub(crate) fn counted_at(observed_ms: i64, stored_s: f64) -> i64 {
    let own = observed_ms.div_euclid(1000);
    let stored = if stored_s.is_finite() { stored_s.floor() as i64 } else { return own };
    own.max(stored.saturating_sub(MAX_BACKLOG_SECONDS))
}

/// One counted record.
#[derive(Clone, Debug)]
pub(crate) struct Seen {
    /// The stored record's number.
    pub record: i64,
    /// Its own time, unix seconds, bounded below by its storing ([`counted_at`]).
    pub at: i64,
    pub keys: Keys,
    /// It matched a routine binding.
    pub routine: bool,
    /// It is a case or would-be case record: its snapshot is kept.
    pub case: bool,
}

/// Seen so far under one key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Count {
    pub seen: u64,
    pub first: Option<i64>,
    pub last: Option<i64>,
    pub hours: u32,
    pub routine: u64,
}

impl Count {
    fn plus(self, other: Count) -> Count {
        let min = |a: Option<i64>, b: Option<i64>| match (a, b) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let max = |a: Option<i64>, b: Option<i64>| match (a, b) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        Count {
            seen: self.seen.saturating_add(other.seen),
            first: min(self.first, other.first),
            last: max(self.last, other.last),
            hours: self.hours | other.hours,
            routine: self.routine.saturating_add(other.routine),
        }
    }

    /// The hours (UTC) of the mask, in order.
    pub(crate) fn hours_utc(self) -> Vec<u8> {
        (0u8..24).filter(|h| self.hours & (1 << h) != 0).collect()
    }
}

fn hour_bit(at: i64) -> i64 {
    1_i64 << at.div_euclid(3600).rem_euclid(24)
}

fn u(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

fn shape_count(conn: &Connection, machine: &str, shape: i64, filled: bool) -> Result<Count> {
    let row: Option<(i64, i64, i64, i64, i64)> = conn
        .prepare_cached(
            "SELECT seen,first,last,hours,routine FROM agent_shape_seen WHERE machine=?1 AND shape=?2 AND filled=?3",
        )?
        .query_row(params![machine, shape, filled], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
        .optional()?;
    Ok(row.map_or_else(Count::default, |(seen, first, last, hours, routine)| Count {
        seen: u(seen),
        first: Some(first),
        last: Some(last),
        hours: u32::try_from(hours & 0xff_ffff).unwrap_or(0),
        routine: u(routine),
    }))
}

fn part_count(conn: &Connection, machine: &str, part: &str, value: i64, filled: bool) -> Result<Count> {
    let row: Option<(i64, i64, i64)> = conn
        .prepare_cached(
            "SELECT seen,first,last FROM agent_part_seen WHERE machine=?1 AND part=?2 AND value=?3 AND filled=?4",
        )?
        .query_row(params![machine, part, value, filled], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?;
    Ok(row.map_or_else(Count::default, |(seen, first, last)| Count {
        seen: u(seen),
        first: Some(first),
        last: Some(last),
        hours: 0,
        routine: 0,
    }))
}

fn add_counter(conn: &Connection, name: &str, n: u64) -> Result<()> {
    if n > 0 {
        conn.execute(
            "INSERT INTO agent_counters(name,value) VALUES(?1,?2) ON CONFLICT(name) DO UPDATE SET value=value+excluded.value",
            params![name, i64::try_from(n).unwrap_or(i64::MAX)],
        )?;
    }
    Ok(())
}

/// Create the tables (idempotent) and, the first time, the fill's state: what was decided before
/// now is counted by the fill; nothing to fill on a store with no decisions.
pub(crate) fn open(conn: &Connection, now: f64) -> Result<()> {
    conn.execute_batch(SCHEMA)?;
    let present: bool = conn.query_row("SELECT count(*)>0 FROM agent_seen_fill", [], |r| r.get(0))?;
    if !present {
        let until: i64 =
            conn.query_row("SELECT coalesce(max(record),0) FROM agent_decisions WHERE decided<?1", [now], |r| r.get(0))?;
        let done = until == 0;
        conn.execute(
            "INSERT INTO agent_seen_fill(id,until,before,at,done,counted,skipped,started,finished) VALUES(1,?1,?2,0,?3,0,0,?2,?4)",
            params![until, now, done, done.then_some(now)],
        )?;
    }
    Ok(())
}

/// Count `seen` (in this order) in the caller's transaction: live counts (`filled` false) or the
/// fill's. Each case record's snapshot is taken before it is counted. Then the bounds.
pub(crate) fn count(conn: &Connection, seen: &[Seen], filled: bool) -> Result<()> {
    for s in seen {
        let k = &s.keys;
        if s.case {
            let mut before = conn.prepare_cached(
                "INSERT OR REPLACE INTO agent_seen_before(record,part,value,filled,seen,first,last,hours,routine) \
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            )?;
            let c = shape_count(conn, &k.machine, k.shape, filled)?;
            before.execute(params![
                s.record,
                SHAPE,
                k.shape,
                filled,
                i64::try_from(c.seen).unwrap_or(i64::MAX),
                c.first,
                c.last,
                i64::from(c.hours),
                i64::try_from(c.routine).unwrap_or(i64::MAX)
            ])?;
            for (part, value) in &k.parts {
                let c = part_count(conn, &k.machine, part, *value, filled)?;
                before.execute(params![
                    s.record,
                    part,
                    value,
                    filled,
                    i64::try_from(c.seen).unwrap_or(i64::MAX),
                    c.first,
                    c.last,
                    0,
                    0
                ])?;
            }
        }
        conn.prepare_cached(
            "INSERT INTO agent_shape_seen(machine,rule,shape,filled,first,last,seen,routine,cases,hours) \
             VALUES(?1,?2,?3,?4,?5,?5,1,?6,?7,?8) ON CONFLICT(machine,shape,filled) DO UPDATE SET \
             first=min(first,excluded.first),last=max(last,excluded.last),seen=seen+1,routine=routine+excluded.routine,\
             cases=cases+excluded.cases,hours=hours|excluded.hours",
        )?
        .execute(params![k.machine, k.rule, k.shape, filled, s.at, s.routine, s.case, hour_bit(s.at)])?;
        for (part, value) in &k.parts {
            conn.prepare_cached(
                "INSERT INTO agent_part_seen(machine,part,value,filled,first,last,seen) VALUES(?1,?2,?3,?4,?5,?5,1) \
                 ON CONFLICT(machine,part,value,filled) DO UPDATE SET first=min(first,excluded.first),\
                 last=max(last,excluded.last),seen=seen+1",
            )?
            .execute(params![k.machine, part, value, filled, s.at])?;
        }
    }
    if !seen.is_empty() {
        keep_within(conn, MAX_ROWS, MAX_ROWS, MAX_BEFORE_ROWS)?;
    }
    Ok(())
}

/// Keep each table within its bound: the count rows seen least recently go first, the
/// snapshots of the lowest record numbers; each counted.
pub(crate) fn keep_within(conn: &Connection, shapes: i64, parts: i64, before: i64) -> Result<()> {
    for (table, max, order, counter) in [
        ("agent_shape_seen", shapes, "last,rowid", "baseline_shape_evicted"),
        ("agent_part_seen", parts, "last,rowid", "baseline_part_evicted"),
        ("agent_seen_before", before, "record,rowid", "baseline_before_evicted"),
    ] {
        let rows: i64 = conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))?;
        let over = rows.saturating_sub(max);
        if over > 0 {
            let n = conn.execute(
                &format!("DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} ORDER BY {order} LIMIT ?1)"),
                [over],
            )?;
            add_counter(conn, counter, n as u64)?;
        }
    }
    Ok(())
}

// ------------------------------------------------------------------------------- the fill

/// The fill's state, as health shows it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Fill {
    pub until: i64,
    pub at: i64,
    pub done: bool,
    pub counted: u64,
    pub skipped: u64,
}

pub(crate) fn fill_state(conn: &Connection) -> Result<Option<Fill>> {
    let present: bool =
        conn.query_row("SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name='agent_seen_fill'", [], |r| r.get(0))?;
    if !present {
        return Ok(None);
    }
    Ok(conn
        .query_row("SELECT until,at,done,counted,skipped FROM agent_seen_fill WHERE id=1", [], |r| {
            Ok(Fill { until: r.get(0)?, at: r.get(1)?, done: r.get(2)?, counted: u(r.get(3)?), skipped: u(r.get(4)?) })
        })
        .optional()?)
}

/// One decision row the fill reads.
struct FillRow {
    record: i64,
    device: String,
    outcome: String,
    rule: Option<(u32, u8)>,
    named_by: Option<String>,
    native_code: Option<String>,
    native_level: Option<u8>,
    routine: bool,
    observed_ms: i64,
    bytes: Option<Vec<u8>>,
    /// When the record was stored (`None` when the record is no longer in the hot store).
    stored: Option<f64>,
}

/// One bounded step of the fill, in one transaction of the evidence store: at most `budget`
/// decision rows after the saved position, each counted as the deciding step would have counted
/// it, and the new position. Nothing once the fill is done.
pub(crate) fn fill_step(db: &mut spud_store::Db, site: &crate::site::SiteConfig, budget: usize, now: f64) -> Result<bool> {
    let tx = db.immediate()?;
    let Some(state) = fill_state(&tx)? else { return Ok(false) };
    if state.done {
        return Ok(false);
    }
    let before: f64 = tx.query_row("SELECT before FROM agent_seen_fill WHERE id=1", [], |r| r.get(0))?;
    let rows: Vec<FillRow> = {
        let mut statement = tx.prepare(
            "SELECT d.record,d.device,d.outcome,d.rule_id,d.rule_level,d.named_by,d.native_code,d.routine,d.observed_ms,r.record,r.stored,d.native_level \
             FROM agent_decisions d LEFT JOIN agent_records r ON r.id=d.record \
             WHERE d.record>?1 AND d.record<=?2 AND d.decided<?3 ORDER BY d.record LIMIT ?4",
        )?;
        let found = statement.query_map(
            params![state.at, state.until, before, i64::try_from(budget).unwrap_or(i64::MAX)],
            |r| {
                let rule: Option<i64> = r.get(3)?;
                let level: Option<i64> = r.get(4)?;
                Ok(FillRow {
                    record: r.get(0)?,
                    device: r.get(1)?,
                    outcome: r.get(2)?,
                    rule: rule.and_then(|id| Some((u32::try_from(id).ok()?, u8::try_from(level.unwrap_or(0)).ok()?))),
                    named_by: r.get(5)?,
                    native_code: r.get(6)?,
                    routine: r.get(7)?,
                    observed_ms: r.get(8)?,
                    bytes: r.get(9)?,
                    stored: r.get(10)?,
                    native_level: r.get::<_, Option<i64>>(11)?.and_then(|n| u8::try_from(n).ok()),
                })
            },
        )?;
        found.collect::<std::result::Result<_, _>>()?
    };
    let mut seen = Vec::new();
    let mut skipped = 0_u64;
    let devices = site.feeds().agents.as_ref().map(|a| &a.devices);
    for row in &rows {
        if !matches!(row.outcome.as_str(), "routine" | "case" | "would_be_case") || row.named_by.is_none() {
            continue;
        }
        let Some(bytes) = &row.bytes else {
            skipped += 1;
            continue;
        };
        let rebuilt = crate::agent_decide::rebuild_record(
            site,
            &row.device,
            bytes,
            row.record,
            row.rule,
            row.named_by.as_deref(),
            row.native_code.as_deref().map(|code| (code, row.native_level)),
            false,
        );
        let Ok(Ok(rebuilt)) = rebuilt else {
            skipped += 1;
            continue;
        };
        let asset = devices
            .and_then(|d| d.get(&row.device))
            .map_or_else(|| crate::agent_decide::unmapped_asset_id(&row.device), |d| d.agent_id.clone());
        seen.push(Seen {
            record: row.record,
            at: row.stored.map_or(row.observed_ms.div_euclid(1000), |stored| counted_at(row.observed_ms, stored)),
            keys: keys(&asset, &rebuilt.value, &rebuilt.hint),
            routine: row.routine,
            case: row.outcome != "routine",
        });
    }
    count(&tx, &seen, true)?;
    let done = rows.len() < budget;
    let at = if done { state.until } else { rows.last().map_or(state.until, |r| r.record) };
    tx.execute(
        "UPDATE agent_seen_fill SET at=?1,done=?2,counted=counted+?3,skipped=skipped+?4,finished=CASE WHEN ?2 THEN ?5 ELSE finished END \
         WHERE id=1",
        params![at, done, seen.len() as i64, i64::try_from(skipped).unwrap_or(i64::MAX), now],
    )?;
    tx.commit()?;
    Ok(true)
}

// ------------------------------------------------------------------------------- reading

/// What a case's `baseline_context` is made of, or why there is none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Read {
    /// The fill is not complete: everything would look new.
    Counting,
    /// No snapshot of the naming record (a case decided before this build and not filled, or one
    /// whose snapshot went past its bound).
    NotKept,
    /// As of just before the case's earliest member.
    Shown { same: Count, parts: Vec<(String, Count)> },
}

fn table(conn: &Connection, name: &str) -> Result<bool> {
    Ok(conn.query_row("SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name=?1", [name], |r| r.get(0))?)
}

/// The records of the case whose naming record is `named` (itself and the members the folding
/// step joined to it, at most [`MAX_CASE_MEMBERS`]).
fn case_records(conn: &Connection, named: i64) -> Result<Vec<i64>> {
    let mut out = vec![named];
    if table(conn, "agent_fold_members")? {
        let mut statement = conn.prepare(
            "SELECT record FROM agent_fold_members WHERE case_record=(SELECT case_record FROM agent_fold_members WHERE record=?1) \
             AND record<>?1 ORDER BY record LIMIT ?2",
        )?;
        for r in statement.query_map(params![named, MAX_CASE_MEMBERS], |r| r.get::<_, i64>(0))? {
            out.push(r?);
        }
    }
    Ok(out)
}

/// A snapshot row: its key and count.
struct Before {
    part: String,
    value: i64,
    filled: bool,
    count: Count,
}

fn befores(conn: &Connection, record: i64) -> Result<Vec<Before>> {
    let mut statement =
        conn.prepare_cached("SELECT part,value,filled,seen,first,last,hours,routine FROM agent_seen_before WHERE record=?1")?;
    let rows = statement.query_map([record], |r| {
        Ok(Before {
            part: r.get(0)?,
            value: r.get(1)?,
            filled: r.get(2)?,
            count: Count {
                seen: u(r.get(3)?),
                first: r.get(4)?,
                last: r.get(5)?,
                hours: u32::try_from(r.get::<_, i64>(6)? & 0xff_ffff).unwrap_or(0),
                routine: u(r.get(7)?),
            },
        })
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// What the naming record `named` of a case on `machine` shows: for its shape and each part, as
/// of just before the case's own member counted first. Read-only.
pub(crate) fn read(conn: &Connection, machine: &str, named: i64) -> Result<Read> {
    match fill_state(conn)? {
        Some(fill) if fill.done => {}
        _ => return Ok(Read::Counting),
    }
    let own = befores(conn, named)?;
    if own.iter().all(|b| b.part != SHAPE) {
        return Ok(Read::NotKept);
    }
    let mut others = Vec::new();
    for record in case_records(conn, named)?.into_iter().skip(1) {
        others.extend(befores(conn, record)?);
    }
    // A live snapshot is what was counted live before it; everything the fill counted is older.
    let effective = |b: &Before| -> Result<Count> {
        if b.filled {
            return Ok(b.count);
        }
        let filled =
            if b.part == SHAPE { shape_count(conn, machine, b.value, true)? } else { part_count(conn, machine, &b.part, b.value, true)? };
        Ok(b.count.plus(filled))
    };
    let mut same = Count::default();
    let mut parts = Vec::new();
    for b in &own {
        let mut least = effective(b)?;
        for o in others.iter().filter(|o| o.part == b.part && o.value == b.value) {
            let c = effective(o)?;
            if c.seen < least.seen {
                least = c;
            }
        }
        if b.part == SHAPE {
            same = least;
        } else {
            parts.push((b.part.clone(), least));
        }
    }
    parts.sort_by_key(|(p, _)| PARTS.iter().position(|x| x == p).unwrap_or(PARTS.len()));
    Ok(Read::Shown { same, parts })
}

/// The shape digest the snapshot of stored record `record` was kept under, when it is kept.
pub(crate) fn shape_of(conn: &Connection, record: i64) -> Result<Option<i64>> {
    if !table(conn, "agent_seen_before")? {
        return Ok(None);
    }
    Ok(conn
        .prepare_cached("SELECT value FROM agent_seen_before WHERE record=?1 AND part='shape'")?
        .query_row([record], |r| r.get(0))
        .optional()?)
}

/// The machine, rule and shape of stored record `record`, when its snapshot and its shape's row
/// are kept (the history fill, [`crate::history::fill_step`]).
pub(crate) fn kind_of(conn: &Connection, record: i64) -> Result<Option<(String, String, i64)>> {
    let Some(shape) = shape_of(conn, record)? else { return Ok(None) };
    let found: Option<(String, String)> = conn
        .prepare_cached("SELECT machine,rule FROM agent_shape_seen WHERE shape=?1 LIMIT 1")?
        .query_row([shape], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    Ok(found.map(|(m, r)| (m, r, shape)))
}

/// The `baseline` object of the deciding step's health: the tables' sizes, what went past the
/// bounds and the fill.
pub(crate) fn health(conn: &Connection) -> Result<serde_json::Value> {
    if !table(conn, "agent_shape_seen")? {
        return Ok(serde_json::json!({"state": "not_open"}));
    }
    let rows = |t: &str| -> Result<i64> { Ok(conn.query_row(&format!("SELECT count(*) FROM {t}"), [], |r| r.get(0))?) };
    let counter = |name: &str| -> Result<i64> {
        Ok(conn
            .query_row("SELECT value FROM agent_counters WHERE name=?1", [name], |r| r.get(0))
            .optional()?
            .unwrap_or(0))
    };
    let fill = fill_state(conn)?.unwrap_or_default();
    Ok(serde_json::json!({
        "shape_rows": rows("agent_shape_seen")?,
        "part_rows": rows("agent_part_seen")?,
        "before_rows": rows("agent_seen_before")?,
        "max_rows": MAX_ROWS,
        "max_before_rows": MAX_BEFORE_ROWS,
        "evicted": {
            "shape": counter("baseline_shape_evicted")?,
            "part": counter("baseline_part_evicted")?,
            "before": counter("baseline_before_evicted")?,
        },
        "fill": {
            "state": if fill.done { "complete" } else { "counting" },
            "position": fill.at,
            "until": fill.until,
            "counted": fill.counted,
            "skipped_not_kept": fill.skipped,
        },
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    fn store() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE agent_decisions(record INTEGER PRIMARY KEY, decided REAL NOT NULL);\
             CREATE TABLE agent_counters(name TEXT PRIMARY KEY, value INTEGER NOT NULL);",
        )
        .unwrap();
        open(&conn, 0.0).unwrap();
        conn
    }

    fn one(record: i64, at: i64, shape: i64, account: i64, case: bool) -> Seen {
        Seen {
            record,
            at,
            keys: Keys { machine: "002".into(), rule: "5402".into(), shape, parts: vec![("account", account), ("command", 7)] },
            routine: false,
            case,
        }
    }

    const DAY: i64 = 86_400;
    const T0: i64 = 1_700_000_000;

    #[test]
    fn a_case_is_shown_as_of_just_before_it_and_never_counts_itself_or_what_came_after() {
        let conn = store();
        // Forty times over forty days at 07:xx and 08:xx UTC, routine once.
        let mut seen: Vec<Seen> = (0..40).map(|n| one(n + 1, T0 + n * DAY + (n % 2) * 3600, 11, 21, false)).collect();
        seen[3].routine = true;
        count(&conn, &seen, false).unwrap();
        // The case, then ten more after it.
        count(&conn, &[one(100, T0 + 41 * DAY, 11, 21, true)], false).unwrap();
        let after: Vec<Seen> = (0..10).map(|n| one(200 + n, T0 + 42 * DAY + n, 11, 21, false)).collect();
        count(&conn, &after, false).unwrap();
        let Read::Shown { same, parts } = read(&conn, "002", 100).unwrap() else { panic!() };
        assert_eq!(same.seen, 40);
        assert_eq!(same.first, Some(T0));
        assert_eq!(same.last, Some(T0 + 39 * DAY + 3600));
        assert_eq!(same.routine, 1);
        let hour = |t: i64| u8::try_from(t.div_euclid(3600).rem_euclid(24)).unwrap();
        assert_eq!(same.hours_utc(), vec![hour(T0), hour(T0 + 3600)]);
        assert_eq!(parts.iter().map(|(p, c)| (p.as_str(), c.seen)).collect::<Vec<_>>(), vec![("account", 40), ("command", 40)]);
        // The table itself has every record.
        assert_eq!(shape_count(&conn, "002", 11, false).unwrap().seen, 51);
    }

    #[test]
    fn a_never_seen_account_shows_zero_and_the_machine_s_other_parts_their_counts() {
        let conn = store();
        let seen: Vec<Seen> = (0..5).map(|n| one(n + 1, T0 + n, 11, 21, false)).collect();
        count(&conn, &seen, false).unwrap();
        count(&conn, &[one(9, T0 + 100, 12, 99, true)], false).unwrap();
        let Read::Shown { same, parts } = read(&conn, "002", 9).unwrap() else { panic!() };
        assert_eq!(same, Count::default());
        assert_eq!(parts, vec![("account".to_owned(), Count::default()), (
            "command".to_owned(),
            Count { seen: 5, first: Some(T0), last: Some(T0 + 4), hours: 0, routine: 0 }
        )]);
    }

    /// Item 8 of the task: an action repeated a thousand times within one hour shows a thousand,
    /// first seen an hour before the case, in one hour of the day: not a history of months.
    #[test]
    fn a_thousand_repetitions_in_an_hour_look_like_an_hour_not_months() {
        let conn = store();
        let start = T0 - T0.rem_euclid(3600) + 10 * 3600;
        let repeated: Vec<Seen> = (0..1000).map(|n| one(n + 1, start + n * 3, 11, 21, false)).collect();
        count(&conn, &repeated, false).unwrap();
        let case_at = start + 3600 + 300;
        count(&conn, &[one(5000, case_at, 11, 21, true)], false).unwrap();
        let Read::Shown { same, .. } = read(&conn, "002", 5000).unwrap() else { panic!() };
        assert_eq!(same.seen, 1000);
        assert_eq!(same.first, Some(start));
        assert!(case_at - same.first.unwrap() <= 3600 + 300, "first seen about an hour ago");
        assert_eq!(same.hours_utc().len(), 1, "one hour of the day");
        assert_eq!(same.last, Some(start + 999 * 3));
    }

    #[test]
    fn the_earliest_member_s_snapshot_is_used_so_members_do_not_count_each_other() {
        let conn = store();
        count(&conn, &(0..3).map(|n| one(n + 1, T0 + n, 11, 21, false)).collect::<Vec<_>>(), false).unwrap();
        // A case of two members of the same account: the second is the one that names it.
        conn.execute_batch(
            "CREATE TABLE agent_fold_members(record INTEGER PRIMARY KEY, case_record INTEGER NOT NULL, role TEXT NOT NULL, \
             kind TEXT NOT NULL, late_of INTEGER, day INTEGER NOT NULL);\
             INSERT INTO agent_fold_members VALUES(10,10,'opened','sudo',NULL,0),(11,10,'member','sudo',NULL,0);",
        )
        .unwrap();
        let mut member = one(10, T0 + 50, 13, 21, true);
        member.keys.parts.truncate(1);
        count(&conn, &[member, one(11, T0 + 51, 11, 21, true)], false).unwrap();
        let Read::Shown { parts, .. } = read(&conn, "002", 11).unwrap() else { panic!() };
        assert_eq!(parts[0].1.seen, 3, "the member counted before the naming record is not counted");
    }

    #[test]
    fn the_bounds_evict_the_least_recent_rows_and_count_them() {
        let conn = store();
        let seen: Vec<Seen> = (0..20).map(|n| one(n + 1, T0 + n, 100 + n, 200 + n, true)).collect();
        count(&conn, &seen, false).unwrap();
        keep_within(&conn, 8, 10, 12).unwrap();
        let rows = |t: &str| conn.query_row(&format!("SELECT count(*) FROM {t}"), [], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!((rows("agent_shape_seen"), rows("agent_part_seen"), rows("agent_seen_before")), (8, 10, 12));
        // The oldest went: shape 100 (seen first) is gone, the newest stays.
        assert_eq!(shape_count(&conn, "002", 100, false).unwrap().seen, 0);
        assert_eq!(shape_count(&conn, "002", 119, false).unwrap().seen, 1);
        let counter = |n: &str| conn.query_row("SELECT value FROM agent_counters WHERE name=?1", [n], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(counter("baseline_shape_evicted"), 12);
        // 21 part rows (20 accounts and one command) less 10.
        assert_eq!(counter("baseline_part_evicted"), 11);
        assert_eq!(counter("baseline_before_evicted"), 60 - 12);
        // A case whose snapshot went is not kept; an evicted row only makes it look newer.
        assert_eq!(read(&conn, "002", 1).unwrap(), Read::NotKept);
        let fresh = one(500, T0 + 900, 100, 200, true);
        count(&conn, &[fresh], false).unwrap();
        let Read::Shown { same, .. } = read(&conn, "002", 500).unwrap() else { panic!() };
        assert_eq!(same.seen, 0, "the evicted shape starts again");
    }

    #[test]
    fn while_the_fill_counts_nothing_is_shown_and_then_live_and_filled_counts_add_up() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE agent_decisions(record INTEGER PRIMARY KEY, decided REAL NOT NULL);\
             CREATE TABLE agent_counters(name TEXT PRIMARY KEY, value INTEGER NOT NULL);\
             INSERT INTO agent_decisions VALUES(1,10.0),(2,11.0);",
        )
        .unwrap();
        open(&conn, 100.0).unwrap();
        assert_eq!(fill_state(&conn).unwrap().unwrap().until, 2);
        count(&conn, &[one(3, T0 + 10, 11, 21, true)], false).unwrap();
        assert_eq!(read(&conn, "002", 3).unwrap(), Read::Counting);
        // The fill counts the two older records, then is done.
        count(&conn, &[one(1, T0, 11, 21, false), one(2, T0 + 1, 11, 21, false)], true).unwrap();
        conn.execute("UPDATE agent_seen_fill SET done=1", []).unwrap();
        let Read::Shown { same, .. } = read(&conn, "002", 3).unwrap() else { panic!() };
        assert_eq!((same.seen, same.first, same.last), (2, Some(T0), Some(T0 + 1)));
    }

    #[test]
    fn keys_digest_every_part_and_hold_no_text() {
        let value: Value = spud_proto::strict::parse(
            br#"{"rule":{"id":"5402"},"predecoder":{"program_name":"sudo"},"decoder":{"name":"sudo"},
                "data":{"srcuser":"user1","dstuser":"root","command":"/usr/bin/id","srcip":"192.0.2.10"}}"#,
            &spud_proto::strict::Limits::EVENT,
        )
        .unwrap();
        let k = keys("002", &value, &crate::fold::Hint::default());
        assert_eq!(k.rule, "5402");
        assert_eq!(k.parts.iter().map(|(p, _)| *p).collect::<Vec<_>>(), vec!["account", "run_as", "program", "command", "source_address"]);
        assert_ne!(k.parts[0].1, k.parts[1].1);
        let again = keys("002", &value, &crate::fold::Hint::default());
        assert_eq!(k, again);
        assert_ne!(keys("003", &value, &crate::fold::Hint::default()).shape, k.shape, "the machine is in the shape");
    }
}
