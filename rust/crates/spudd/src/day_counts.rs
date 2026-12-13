//! Day counts kept while things happen, so the daily brief never has to count a day's rows in a
//! store that may hold millions of them.
//!
//! **Why.** The brief reads each store in short read transactions (one second, so the manager's
//! writers are never kept waiting). Counting one day's rows of a large evidence store does not fit
//! in that, and by the time the brief is written part of the day may already be sealed into parts.
//! So the numbers the brief needs every day are counted here, in the same transaction that stores
//! the thing counted: a stored record, a decision, a case admitted to the hot queue. A rolled-back
//! transaction rolls its counts back with it, so a count is exactly what was committed.
//!
//! **What.** In the agent evidence store: records per day, device and source (a gap record also
//! by its fixed reason code, [`crate::daily_brief::GAP_REASONS`]); decisions per day and device by
//! outcome, the high and critical would-be cases and cases (an announced change is not one, and a
//! removal an announced replacement completes later is taken off again), the lines too long to
//! read, and per rule the would-be cases; and the first [`MAX_LISTED_PER_LEVEL`] high and the first
//! critical ones of each day for the brief's list. In the hot queue: the high and critical cases
//! of the inputs that are not agent records, per day and machine, and the first ones of each day.
//! At most [`KEEP_DAYS`] days are kept.
//!
//! **Whether a day was counted whole.** Each kind of count keeps a span: from when this build
//! began counting, while every write it sees was its own. Before each counting transaction it
//! compares a running total the store keeps anyway (and an older build keeps too) with what it
//! counted: the records' `stored` counter, the decisions' `decide_records` counter, the hot queue's
//! `accepted_events`. If they differ, something else wrote (an older build ran in between): the
//! span is closed at the last count and a new one begins now. A day was counted whole when one span
//! covers it from start to end; the brief reads the same check, so a span an older build broke
//! after the last count is not taken as whole either. A day not counted whole is said so in plain
//! words, and the brief falls back to counting what the stores still hold.
//!
//! **Compatibility.** The tables are created when absent, beside the numbered migrations; an older
//! build never reads them and its writes are noticed as above. Nothing here changes a decision.
use crate::Result;
use spud_store::rusqlite::{Connection, OptionalExtension, params};
use std::collections::BTreeMap;

/// Days of counts kept.
pub const KEEP_DAYS: i64 = 40;
/// High (and, apart, critical) items of one day kept for the brief's list.
pub const MAX_LISTED_PER_LEVEL: i64 = 32;
/// Rules counted apart per day; the rest are counted as `other`.
pub const MAX_RULES_PER_DAY: i64 = 256;
/// Spans kept per kind of count.
const MAX_SPANS: i64 = 16;
/// Machine and rule pairs of high would-be cases counted apart per day (`wb_high:<rule>` per
/// device); the rest are counted under the rule `other`.
pub const MAX_HIGH_PAIRS_PER_DAY: i64 = 256;
/// Groups of high would-be cases listed in health (`agent_cases.high_today`); the rest counted.
pub const MAX_HIGH_GROUPS: usize = 8;
/// The day-count name prefix of a device's high or critical would-be cases by rule.
const HIGH_RULE: &str = "wb_high:";
/// The day-count name prefix of the members ever added to a device's group that day
/// (2026-11-28, Z2): raised with every member, never lowered when one is taken off.
pub(crate) const ADDED_RULE: &str = "wb_added:";
/// Level from which a case is high, and critical (the alert file's mapping).
pub const HIGH_LEVEL: i64 = 10;
pub const CRITICAL_LEVEL: i64 = 13;

/// The tables in the agent evidence store.
pub(crate) const EVIDENCE_TABLES: &str = "CREATE TABLE IF NOT EXISTS agent_record_days(day INTEGER NOT NULL, \
     device TEXT NOT NULL, source TEXT NOT NULL, count INTEGER NOT NULL, PRIMARY KEY(day,device,source)) WITHOUT ROWID;\
     CREATE TABLE IF NOT EXISTS agent_decision_days(day INTEGER NOT NULL, device TEXT NOT NULL, name TEXT NOT NULL, \
     count INTEGER NOT NULL, PRIMARY KEY(day,device,name)) WITHOUT ROWID;\
     CREATE TABLE IF NOT EXISTS agent_high_days(record INTEGER PRIMARY KEY, day INTEGER NOT NULL, decided REAL NOT NULL, \
     device TEXT NOT NULL, rule TEXT, level INTEGER NOT NULL, outcome TEXT NOT NULL);\
     CREATE INDEX IF NOT EXISTS agent_high_days_day ON agent_high_days(day,level);\
     CREATE TABLE IF NOT EXISTS agent_day_counting(name TEXT PRIMARY KEY, since REAL NOT NULL, last_at REAL NOT NULL, \
     base INTEGER NOT NULL, counted INTEGER NOT NULL);\
     CREATE TABLE IF NOT EXISTS agent_day_counting_spans(id INTEGER PRIMARY KEY, name TEXT NOT NULL, since REAL NOT NULL, \
     until REAL NOT NULL);\
     CREATE TABLE IF NOT EXISTS agent_high_group_start(id INTEGER PRIMARY KEY CHECK(id=1), since REAL NOT NULL);\
     CREATE TABLE IF NOT EXISTS agent_high_group_rows(record INTEGER PRIMARY KEY, day INTEGER NOT NULL, \
     device TEXT NOT NULL, name TEXT NOT NULL);\
     CREATE INDEX IF NOT EXISTS agent_high_group_rows_day ON agent_high_group_rows(day);\
     CREATE TABLE IF NOT EXISTS agent_high_group_mark(id INTEGER PRIMARY KEY CHECK(id=1), total INTEGER NOT NULL, \
     last_at REAL NOT NULL);\
     CREATE TABLE IF NOT EXISTS agent_high_group_gaps(id INTEGER PRIMARY KEY, from_at REAL NOT NULL, to_at REAL NOT NULL);\
     CREATE TABLE IF NOT EXISTS agent_group_added_mark(id INTEGER PRIMARY KEY CHECK(id=1), total INTEGER NOT NULL, \
     epoch INTEGER NOT NULL);";

/// The tables in the hot queue (live state only).
pub(crate) const QUEUE_TABLES: &str = "CREATE TABLE IF NOT EXISTS manager_case_days(day INTEGER NOT NULL, \
     machine TEXT NOT NULL, name TEXT NOT NULL, count INTEGER NOT NULL, PRIMARY KEY(day,machine,name)) WITHOUT ROWID;\
     CREATE TABLE IF NOT EXISTS manager_case_high_days(id TEXT PRIMARY KEY, day INTEGER NOT NULL, created REAL NOT NULL, \
     severity TEXT NOT NULL, sid TEXT, machine TEXT NOT NULL, format TEXT);\
     CREATE INDEX IF NOT EXISTS manager_case_high_days_day ON manager_case_high_days(day,severity);\
     CREATE TABLE IF NOT EXISTS manager_day_counting(name TEXT PRIMARY KEY, since REAL NOT NULL, last_at REAL NOT NULL, \
     base INTEGER NOT NULL, counted INTEGER NOT NULL);\
     CREATE TABLE IF NOT EXISTS manager_day_counting_spans(id INTEGER PRIMARY KEY, name TEXT NOT NULL, since REAL NOT NULL, \
     until REAL NOT NULL);";

/// The kinds of count and where their spans are kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Records,
    Decisions,
    Cases,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Records => "records",
            Kind::Decisions => "decisions",
            Kind::Cases => "cases",
        }
    }
    fn tables(self) -> (&'static str, &'static str) {
        match self {
            Kind::Records | Kind::Decisions => ("agent_day_counting", "agent_day_counting_spans"),
            Kind::Cases => ("manager_day_counting", "manager_day_counting_spans"),
        }
    }
    /// The running total the store keeps anyway, and the query that reads it.
    fn total_sql(self) -> &'static str {
        match self {
            Kind::Records => "SELECT coalesce((SELECT value FROM agent_counters WHERE name='stored'),0)",
            Kind::Decisions => "SELECT coalesce((SELECT value FROM agent_counters WHERE name='decide_records'),0)",
            Kind::Cases => "SELECT coalesce((SELECT value FROM counters WHERE name='accepted_events'),0)",
        }
    }
}

/// One UTC day of a time in seconds.
pub fn day_of(secs: f64) -> i64 {
    crate::brief_days::day_of(secs)
}

fn total(conn: &Connection, kind: Kind) -> Result<i64> {
    Ok(conn.query_row(kind.total_sql(), [], |r| r.get(0))?)
}

/// Before a counting transaction writes: check the span of `kind` against the store's running
/// total. `pending` is how many this same transaction already counted that the total does not
/// include yet (the queue's hook is called once per case, before the queue adds the batch to its
/// total), up to `slack`. A new span begins at `now` when the total is not what this build counted.
/// Old days are removed when the day changed.
fn begin(conn: &Connection, kind: Kind, now: f64, slack: i64) -> Result<()> {
    let (meta, spans) = kind.tables();
    let total = total(conn, kind)?;
    let row: Option<(f64, f64, i64, i64)> = conn
        .query_row(&format!("SELECT since,last_at,base,counted FROM {meta} WHERE name=?1"), [kind.name()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .optional()?;
    match row {
        None => {
            conn.execute(
                &format!("INSERT INTO {meta}(name,since,last_at,base,counted) VALUES(?1,?2,?2,?3,0)"),
                params![kind.name(), now, total],
            )?;
        }
        Some((since, last_at, base, counted)) => {
            let ahead = base.saturating_add(counted).saturating_sub(total);
            if !(0..=slack).contains(&ahead) {
                conn.execute(&format!("INSERT INTO {spans}(name,since,until) VALUES(?1,?2,?3)"), params![kind.name(), since, last_at])?;
                conn.execute(
                    &format!("DELETE FROM {spans} WHERE name=?1 AND id NOT IN (SELECT id FROM {spans} WHERE name=?1 ORDER BY id DESC LIMIT ?2)"),
                    params![kind.name(), MAX_SPANS],
                )?;
                conn.execute(
                    &format!("UPDATE {meta} SET since=?2,last_at=?2,base=?3,counted=0 WHERE name=?1"),
                    params![kind.name(), now, total],
                )?;
            } else if day_of(last_at) != day_of(now) {
                prune(conn, kind, day_of(now))?;
            }
        }
    }
    Ok(())
}

/// When this build opens a store: begin (or carry on) the span of `kind` at `now`, so a day is
/// counted from when the manager started, not from its first write. One short transaction.
pub(crate) fn start(db: &mut spud_store::Db, kind: Kind, now: f64) -> Result<()> {
    let tx = db.immediate()?;
    begin(&tx, kind, now, 0)?;
    if kind == Kind::Decisions {
        high_groups_begin(&tx, now)?;
        group_marks_begin(&tx)?;
    }
    tx.commit()?;
    Ok(())
}

/// The high would-be cases by machine and rule (`wb_high:<rule>`, added 2026-11-28) are counted
/// from the first time a build that counts them opened the store: kept once, never moved, so a
/// day before it is not counted and the day it began is counted from then on.
///
/// **Their own continuity check.** An older build keeps the decision counts' span too, so that
/// span cannot tell whether the groups were kept. This counting keeps its own mark
/// (`agent_high_group_mark`): the store's decision total (`decide_records`) as it must be after
/// this build's last batch, and when. Only this build moves the mark ([`decisions_end`]); every
/// build moves the total. When they differ here (at a store's opening and before each batch),
/// another build decided in between: the time from the mark to now is kept as a gap
/// (`agent_high_group_gaps`, at most [`MAX_SPANS`]), no day the gap touches is `whole`, and each
/// removal the other build completed is taken off the group this build counted it in, now.
fn high_groups_begin(conn: &Connection, now: f64) -> Result<()> {
    conn.execute("INSERT OR IGNORE INTO agent_high_group_start(id,since) VALUES(1,?1)", [now])?;
    let total = total(conn, Kind::Decisions)?;
    let mark: Option<(i64, f64)> = conn
        .query_row("SELECT total,last_at FROM agent_high_group_mark WHERE id=1", [], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    match mark {
        None => {
            conn.execute("INSERT INTO agent_high_group_mark(id,total,last_at) VALUES(1,?1,?2)", params![total, now])?;
        }
        Some((expected, last_at)) if expected != total => {
            conn.execute("INSERT INTO agent_high_group_gaps(from_at,to_at) VALUES(?1,?2)", params![last_at, now])?;
            conn.execute(
                "DELETE FROM agent_high_group_gaps WHERE id NOT IN (SELECT id FROM agent_high_group_gaps ORDER BY id DESC LIMIT ?1)",
                [MAX_SPANS],
            )?;
            take_off_completed_elsewhere(conn)?;
            conn.execute("UPDATE agent_high_group_mark SET total=?1,last_at=?2 WHERE id=1", params![total, now])?;
        }
        Some(_) => {}
    }
    Ok(())
}

/// Removals this build counted in a group that an announced replacement completed while another
/// build decided (it took nothing off the group): taken off now, each from its own day.
fn take_off_completed_elsewhere(conn: &Connection) -> Result<()> {
    let present: bool = conn
        .query_row("SELECT count(*)=1 FROM pragma_table_info('agent_announced') WHERE name='completes'", [], |r| r.get(0))?;
    if !present {
        return Ok(());
    }
    let rows: Vec<(i64, i64, String, String)> = {
        let mut statement = conn.prepare(
            "SELECT g.record,g.day,g.device,g.name FROM agent_high_group_rows g WHERE EXISTS \
             (SELECT 1 FROM agent_announced a WHERE a.marker='announced' AND a.completes=g.record)",
        )?;
        let found = statement.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
        found.collect::<std::result::Result<_, _>>()?
    };
    for (record, day, device, name) in rows {
        add_decision_name(conn, day, &device, &name, -1)?;
        conn.execute("DELETE FROM agent_high_group_rows WHERE record=?1", [record])?;
    }
    Ok(())
}

fn prune(conn: &Connection, kind: Kind, today: i64) -> Result<()> {
    let before = today.saturating_sub(KEEP_DAYS);
    match kind {
        Kind::Records => {
            conn.execute("DELETE FROM agent_record_days WHERE day<?1", [before])?;
        }
        Kind::Decisions => {
            conn.execute("DELETE FROM agent_decision_days WHERE day<?1", [before])?;
            conn.execute("DELETE FROM agent_high_days WHERE day<?1", [before])?;
            conn.execute("DELETE FROM agent_high_group_rows WHERE day<?1", [before])?;
            conn.execute("DELETE FROM agent_high_group_gaps WHERE to_at<?1", [(before * 86_400) as f64])?;
        }
        Kind::Cases => {
            conn.execute("DELETE FROM manager_case_days WHERE day<?1", [before])?;
            conn.execute("DELETE FROM manager_case_high_days WHERE day<?1", [before])?;
        }
    }
    Ok(())
}

/// After the counting writes of a transaction: `n` more counted.
fn end(conn: &Connection, kind: Kind, n: i64, now: f64) -> Result<()> {
    let (meta, _) = kind.tables();
    conn.execute(
        &format!("UPDATE {meta} SET counted=counted+?2,last_at=max(last_at,?3) WHERE name=?1"),
        params![kind.name(), n, now],
    )?;
    Ok(())
}

// ----------------------------------------------------------------------------- records

/// Create the evidence store's tables when absent.
pub(crate) fn create_evidence_tables(conn: &Connection) -> Result<()> {
    conn.execute_batch(EVIDENCE_TABLES)?;
    Ok(())
}

/// At the start of a transaction that stores records.
pub(crate) fn records_begin(conn: &Connection, now: f64) -> Result<()> {
    begin(conn, Kind::Records, now, 0)
}

/// One record stored at `now`: its device, its source and, for a gap record, its reason code.
pub(crate) fn record_stored(conn: &Connection, now: f64, device: &str, source: &str, record: &[u8]) -> Result<()> {
    let day = day_of(now);
    let add = |key: &str| -> Result<()> {
        conn.execute(
            "INSERT INTO agent_record_days(day,device,source,count) VALUES(?1,?2,?3,1) \
             ON CONFLICT(day,device,source) DO UPDATE SET count=count+1",
            params![day, device, key],
        )?;
        Ok(())
    };
    add(if crate::daily_brief::source_words(source) == "other" { "other" } else { source })?;
    if source == "gap" {
        add(&format!("gap:{}", crate::daily_brief::gap_code(record)))?;
    }
    Ok(())
}

/// At the end of a transaction that stored `n` records.
pub(crate) fn records_end(conn: &Connection, n: u64, now: f64) -> Result<()> {
    end(conn, Kind::Records, i64::try_from(n).unwrap_or(i64::MAX), now)
}

// ----------------------------------------------------------------------------- decisions

/// What one decision adds to its day's counts.
pub(crate) struct DecisionCount<'a> {
    pub record: i64,
    pub device: &'a str,
    pub outcome: &'a str,
    /// The rule that named it: a native code, or the typed rule's number.
    pub rule: Option<String>,
    /// The level the brief goes by (the native level when the native rules named it).
    pub level: Option<i64>,
    /// An announced change that matched: expected, never high.
    pub expected: bool,
    pub unreadable: bool,
}

/// At the start of a transaction that writes decisions.
pub(crate) fn decisions_begin(conn: &Connection, now: f64) -> Result<()> {
    begin(conn, Kind::Decisions, now, 0)?;
    // Already kept when the store was opened ([`start`]); here only for a store opened otherwise.
    high_groups_begin(conn, now)?;
    group_marks_begin(conn)
}

/// The groups' marks (2026-11-28, Z1, Z2): what a look at a group is recorded against, the
/// members ever added to it that day ([`ADDED_RULE`], raised in the transaction that adds the
/// member, never lowered) and an epoch. This build keeps its own continuity total
/// (`agent_group_added_mark.total`: the store's decision total as it must be after its last batch);
/// any other build moves the store's total but not this one, and adds members without raising
/// their marks, so when the two differ the epoch is raised and every group's mark changes at once
/// (a look recorded before covers nothing after that). The first time, the groups already there,
/// and after another build the groups it began, start from their count then.
fn group_marks_begin(conn: &Connection) -> Result<()> {
    let total = total(conn, Kind::Decisions)?;
    let kept: Option<i64> = conn.query_row("SELECT total FROM agent_group_added_mark WHERE id=1", [], |r| r.get(0)).optional()?;
    // A group this build has not counted (all of them the first time; after another build, those
    // it began) starts from its count now: its mark changes with the epoch anyway.
    let start_missing = || {
        conn.execute(
            "INSERT OR IGNORE INTO agent_decision_days(day,device,name,count) \
             SELECT day,device,?1||substr(name,?2),count FROM agent_decision_days WHERE name GLOB 'wb_high:*'",
            params![ADDED_RULE, i64::try_from(HIGH_RULE.len() + 1).unwrap_or(9)],
        )
    };
    match kept {
        None => {
            start_missing()?;
            conn.execute("INSERT INTO agent_group_added_mark(id,total,epoch) VALUES(1,?1,0)", [total])?;
        }
        Some(expected) if expected != total => {
            start_missing()?;
            conn.execute("UPDATE agent_group_added_mark SET total=?1,epoch=epoch+1 WHERE id=1", [total])?;
        }
        Some(_) => {}
    }
    Ok(())
}

/// The epoch of the groups' marks ([`group_marks_begin`]); 0 before it was kept.
pub(crate) fn group_mark_epoch(conn: &Connection) -> Result<i64> {
    if conn.prepare("SELECT 1 FROM agent_group_added_mark LIMIT 0").is_err() {
        return Ok(0);
    }
    Ok(conn.query_row("SELECT coalesce((SELECT epoch FROM agent_group_added_mark WHERE id=1),0)", [], |r| r.get(0))?)
}

fn add_decision_name(conn: &Connection, day: i64, device: &str, name: &str, n: i64) -> Result<()> {
    conn.execute(
        "INSERT INTO agent_decision_days(day,device,name,count) VALUES(?1,?2,?3,?4) \
         ON CONFLICT(day,device,name) DO UPDATE SET count=max(count+excluded.count,0)",
        params![day, device, name, n],
    )?;
    Ok(())
}

/// One more of a decision of `device` noted under `name` on the day of `decided`, beside the
/// day's other decision counts (a name the daily brief does not read).
pub(crate) fn decision_noted(conn: &Connection, decided: f64, device: &str, name: &str) -> Result<()> {
    add_decision_name(conn, day_of(decided), device, name, 1)
}

/// One decision written (only when its row was new) at `decided`.
pub(crate) fn decision_written(conn: &Connection, decided: f64, d: &DecisionCount<'_>) -> Result<()> {
    let day = day_of(decided);
    let outcome = if crate::daily_brief::outcome_words(d.outcome) == "other" { "other" } else { d.outcome };
    add_decision_name(conn, day, d.device, "total", 1)?;
    add_decision_name(conn, day, d.device, &format!("outcome:{outcome}"), 1)?;
    if d.unreadable {
        add_decision_name(conn, day, d.device, "unreadable", 1)?;
    }
    if !matches!(d.outcome, "would_be_case" | "case") {
        return Ok(());
    }
    let rules: i64 = conn.query_row(
        "SELECT count(*) FROM agent_decision_days WHERE day=?1 AND device='' AND name LIKE 'rule:%'",
        [day],
        |r| r.get(0),
    )?;
    let rule = d.rule.clone().filter(|r| r.len() <= 64).unwrap_or_else(|| "unknown".to_owned());
    let key = format!("rule:{rule}");
    let known: bool = conn
        .query_row("SELECT 1 FROM agent_decision_days WHERE day=?1 AND device='' AND name=?2", params![day, key], |_| Ok(true))
        .optional()?
        .unwrap_or(false);
    let key = if known || rules < MAX_RULES_PER_DAY { key } else { "rule:other".to_owned() };
    add_decision_name(conn, day, "", &key, 1)?;
    let Some(level) = d.level.filter(|l| *l >= HIGH_LEVEL && !d.expected) else { return Ok(()) };
    add_decision_name(conn, day, d.device, "high", 1)?;
    // A high or critical would-be case by its machine and rule, for health (`high_today`): the
    // working store lists each real case, but no would-be case.
    if d.outcome == "would_be_case" {
        let key = format!("{HIGH_RULE}{}", crate::daily_brief::rule_key(d.rule.clone()).unwrap_or_else(|| "unknown".to_owned()));
        let known: bool = conn
            .query_row("SELECT 1 FROM agent_decision_days WHERE day=?1 AND device=?2 AND name=?3", params![day, d.device, key], |_| Ok(true))
            .optional()?
            .unwrap_or(false);
        let pairs: i64 = conn.query_row(
            "SELECT count(*) FROM agent_decision_days WHERE day=?1 AND name GLOB 'wb_high:*'",
            [day],
            |r| r.get(0),
        )?;
        let key = if known || pairs < MAX_HIGH_PAIRS_PER_DAY { key } else { format!("{HIGH_RULE}other") };
        add_decision_name(conn, day, d.device, &key, 1)?;
        // The group's mark: one more member ever added, whatever its record number (Z2).
        let added = format!("{ADDED_RULE}{}", key.strip_prefix(HIGH_RULE).unwrap_or("other"));
        add_decision_name(conn, day, d.device, &added, 1)?;
        // Which group this record was counted in, so a completed removal takes off exactly that.
        conn.execute(
            "INSERT OR IGNORE INTO agent_high_group_rows(record,day,device,name) VALUES(?1,?2,?3,?4)",
            params![d.record, day, d.device, key],
        )?;
    }
    if level >= CRITICAL_LEVEL {
        add_decision_name(conn, day, d.device, "critical", 1)?;
    }
    let critical = level >= CRITICAL_LEVEL;
    let kept: i64 = conn.query_row(
        "SELECT count(*) FROM agent_high_days WHERE day=?1 AND (level>=?2)=?3",
        params![day, CRITICAL_LEVEL, critical],
        |r| r.get(0),
    )?;
    if kept < MAX_LISTED_PER_LEVEL {
        conn.execute(
            "INSERT OR IGNORE INTO agent_high_days(record,day,decided,device,rule,level,outcome) VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![d.record, day, decided, d.device, d.rule, level, d.outcome],
        )?;
    }
    Ok(())
}

/// An announced replacement completed the removal decided as `removal`: that removal is expected
/// after all, so it is taken off its day's high count (only if this build counted it).
pub(crate) fn removal_completed(conn: &Connection, removal: i64) -> Result<()> {
    let row: Option<(String, f64, Option<i64>, String)> = conn
        .query_row(
            &format!(
                "SELECT device,decided,{},outcome FROM agent_decisions WHERE record=?1",
                crate::agent_native::level_sql("")
            ),
            [removal],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((device, decided, Some(level), outcome)) = row else { return Ok(()) };
    if level < HIGH_LEVEL || !matches!(outcome.as_str(), "would_be_case" | "case") {
        return Ok(());
    }
    // Completed once only: a second marker naming the same removal changes nothing.
    let markers: i64 = conn.query_row(
        "SELECT count(*) FROM agent_announced WHERE marker='announced' AND completes=?1",
        [removal],
        |r| r.get(0),
    )?;
    if markers != 1 {
        return Ok(());
    }
    // Its high group: exactly what this build counted for this record, on that record's day, or
    // nothing (a removal counted by an older build, or never counted in a group).
    let group: Option<(i64, String, String)> = conn
        .query_row("SELECT day,device,name FROM agent_high_group_rows WHERE record=?1", [removal], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?;
    if let Some((day, device, name)) = group {
        add_decision_name(conn, day, &device, &name, -1)?;
        conn.execute("DELETE FROM agent_high_group_rows WHERE record=?1", [removal])?;
    }
    let since: Option<f64> =
        conn.query_row("SELECT since FROM agent_day_counting WHERE name='decisions'", [], |r| r.get(0)).optional()?;
    if since.is_none_or(|s| decided < s) {
        return Ok(());
    }
    let day = day_of(decided);
    add_decision_name(conn, day, &device, "high", -1)?;
    if level >= CRITICAL_LEVEL {
        add_decision_name(conn, day, &device, "critical", -1)?;
    }
    conn.execute("DELETE FROM agent_high_days WHERE record=?1", [removal])?;
    Ok(())
}

/// `agent_cases.high_today` of the health record: the high and critical would-be cases of `day`
/// (an announced change is not one; a removal an announced replacement completed is taken off),
/// grouped by machine (`machine` gives the shown name of a device) and rule, most first, at most
/// [`MAX_HIGH_GROUPS`]; `more` cases in `more_groups` groups not listed; `rule_words` the plain
/// name of each listed rule; `counted` how the groups cover the day (`whole`, `part` from
/// `counted_from`, `none`: [`high_cover`]).
pub(crate) fn high_today(conn: &Connection, day: i64, machine: impl Fn(&str) -> String) -> Result<serde_json::Value> {
    let rows: Vec<(String, String, i64)> = {
        let mut statement = conn.prepare(
            "SELECT device,name,count FROM agent_decision_days WHERE day=?1 AND name GLOB 'wb_high:*' AND count>0 \
             ORDER BY device,name LIMIT 1024",
        )?;
        let found = statement.query_map([day], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        found.collect::<std::result::Result<_, _>>()?
    };
    let mut groups: BTreeMap<(String, String), u64> = BTreeMap::new();
    for (device, name, n) in rows {
        let rule = name.strip_prefix(HIGH_RULE).unwrap_or("other").to_owned();
        *groups.entry((machine(&device), rule)).or_default() += u64::try_from(n).unwrap_or(0);
    }
    let mut sorted: Vec<((String, String), u64)> = groups.into_iter().collect();
    sorted.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let count: u64 = sorted.iter().map(|(_, n)| n).sum();
    let more: u64 = sorted.iter().skip(MAX_HIGH_GROUPS).map(|(_, n)| n).sum();
    let counted = high_cover(conn, day)?;
    let listed: Vec<serde_json::Value> =
        sorted.iter().take(MAX_HIGH_GROUPS).map(|((m, rule), n)| serde_json::json!([m, rule, n])).collect();
    let words: serde_json::Map<String, serde_json::Value> = sorted
        .iter()
        .take(MAX_HIGH_GROUPS)
        .map(|((_, rule), _)| {
            let text = match rule.as_str() {
                "unknown" => "A rule this build cannot name.".to_owned(),
                "other" => "Other rules, past the day's bound.".to_owned(),
                key => crate::daily_brief::rule_name(key),
            };
            (rule.clone(), text.into())
        })
        .collect();
    Ok(serde_json::json!({
        "count": count,
        "groups": listed,
        "more": more,
        "more_groups": sorted.len().saturating_sub(MAX_HIGH_GROUPS),
        "rule_words": words,
        "counted": counted.code,
        "counted_from": counted.from,
        // Added in the second fix round: where counting stopped inside the day (another build
        // decided from then); null otherwise.
        "counted_until": counted.until,
    }))
}

/// How the high groups cover `day`: from their own start ([`high_groups_begin`]) and the
/// decision counts' span (an older build that decided in between counted no group). A day before
/// the start is `none`; the day it began is at most `part`.
fn high_cover(conn: &Connection, day: i64) -> Result<HighCover> {
    let since: Option<f64> =
        conn.query_row("SELECT since FROM agent_high_group_start WHERE id=1", [], |r| r.get(0)).optional()?;
    let (start, end) = ((day * 86_400) as f64, ((day + 1) * 86_400) as f64);
    let Some(since) = since.filter(|s| *s < end) else { return Ok(HighCover::NONE) };
    let from = match cover(conn, Kind::Decisions, day)? {
        Cover::None => return Ok(HighCover::NONE),
        Cover::Whole => since.max(start),
        Cover::From(t) => t.max(since).max(start),
    };
    // The gaps another build's decisions left, and one still open: the total moved since this
    // build's last batch and no batch of its own has noticed it yet.
    let mut gaps: Vec<(f64, f64)> = {
        let mut statement = conn.prepare("SELECT from_at,to_at FROM agent_high_group_gaps WHERE from_at<?1 AND to_at>?2")?;
        let found = statement.query_map(params![end, start], |r| Ok((r.get::<_, f64>(0)?, r.get::<_, f64>(1)?)))?;
        found.collect::<std::result::Result<_, _>>()?
    };
    let mark: Option<(i64, f64)> = conn
        .query_row("SELECT total,last_at FROM agent_high_group_mark WHERE id=1", [], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    match mark {
        Some((expected, last_at)) if expected != total(conn, Kind::Decisions)? && last_at < end => gaps.push((last_at, f64::INFINITY)),
        None => return Ok(HighCover::NONE),
        _ => {}
    }
    // Counted without a break from `tail` to the end of the day; before the first gap from `from`.
    let tail = gaps.iter().filter(|(_, b)| *b > from).map(|(_, b)| *b).fold(from, f64::max);
    let until = gaps.iter().filter(|(a, b)| *a < end && *b > from).map(|(a, _)| a.max(from)).fold(f64::INFINITY, f64::min);
    Ok(if tail <= start && until == f64::INFINITY {
        HighCover { code: "whole", from: None, until: None }
    } else if tail >= end && until <= from {
        HighCover::NONE
    } else {
        HighCover {
            code: "part",
            from: (tail < end).then_some(tail).filter(|t| *t > start),
            until: (until < end && until > from).then_some(until),
        }
    })
}

/// How the high groups cover a day: `whole`, `part` (counted from `from` to the day's end and/or
/// from the day's start or the counting's to `until`), or `none`.
#[derive(Clone, Copy, Debug, PartialEq)]
struct HighCover {
    code: &'static str,
    from: Option<f64>,
    until: Option<f64>,
}

impl HighCover {
    const NONE: HighCover = HighCover { code: "none", from: None, until: None };
}

/// At the end of a transaction that wrote decisions: `n` is what it added to `decide_records`.
pub(crate) fn decisions_end(conn: &Connection, n: u64, now: f64) -> Result<()> {
    let n = i64::try_from(n).unwrap_or(i64::MAX);
    end(conn, Kind::Decisions, n, now)?;
    // The groups' marks' own continuity total ([`group_marks_begin`]): only this build moves it.
    conn.execute("UPDATE agent_group_added_mark SET total=total+?1 WHERE id=1", [n])?;
    // The high groups' own mark ([`high_groups_begin`]): only this build moves it.
    conn.execute("UPDATE agent_high_group_mark SET total=total+?1,last_at=max(last_at,?2) WHERE id=1", params![n, now])?;
    Ok(())
}

// ----------------------------------------------------------------------------- cases

/// Create the hot queue's tables when absent (live state only).
pub(crate) fn create_queue_tables(conn: &Connection) -> Result<()> {
    conn.execute_batch(QUEUE_TABLES)?;
    Ok(())
}

/// One case admitted to the hot queue at `now` (inside the queue's transaction, once per new
/// case). Counted: every case, for the span; the high and critical ones of inputs that are not
/// agent records, per machine (the alert's agent claim, `""` when it names none).
pub(crate) fn case_admitted(conn: &Connection, event: &spud_proto::Map, now: f64) -> Result<()> {
    use spud_proto::Value;
    // Up to a whole batch counted in this transaction before the queue adds it to its total.
    begin(conn, Kind::Cases, now, 1000)?;
    end(conn, Kind::Cases, 1, now)?;
    let text = |key: &str| event.get(key).and_then(Value::as_str);
    if text(crate::agent_decide::INPUT_MEMBER) == Some(crate::agent_decide::INPUT_NAME) {
        return Ok(());
    }
    let Some(severity) = text("detector_severity").filter(|s| matches!(*s, "high" | "critical")) else { return Ok(()) };
    let machine = event
        .get("source_metadata")
        .and_then(|m| m.get("agent_id_claim"))
        .and_then(Value::as_str)
        .filter(|a| (3..=8).contains(&a.len()) && a.bytes().all(|b| b.is_ascii_digit()))
        .unwrap_or("");
    let day = day_of(now);
    for name in ["high", severity].iter().take(if severity == "critical" { 2 } else { 1 }) {
        conn.execute(
            "INSERT INTO manager_case_days(day,machine,name,count) VALUES(?1,?2,?3,1) \
             ON CONFLICT(day,machine,name) DO UPDATE SET count=count+1",
            params![day, machine, name],
        )?;
    }
    let kept: i64 = conn.query_row(
        "SELECT count(*) FROM manager_case_high_days WHERE day=?1 AND severity=?2",
        params![day, severity],
        |r| r.get(0),
    )?;
    if kept < MAX_LISTED_PER_LEVEL
        && let Some(id) = text("event_id")
    {
        let sid = text("signature_id").filter(|s| s.len() <= 64);
        let format = text("source_format").filter(|s| s.len() <= 64);
        conn.execute(
            "INSERT OR IGNORE INTO manager_case_high_days(id,day,created,severity,sid,machine,format) VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![id, day, now, severity, sid, machine, format],
        )?;
    }
    Ok(())
}

// ----------------------------------------------------------------------------- reading

/// How far the counts of one kind cover a day.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Cover {
    /// Counted from the day's start to its end.
    Whole,
    /// Counting began (again) inside the day, at this time.
    From(f64),
    /// No count covers any of the day.
    None,
}

impl Cover {
    pub fn code(self) -> &'static str {
        match self {
            Cover::Whole => "whole",
            Cover::From(_) => "part",
            Cover::None => "none",
        }
    }
}

/// How the counts of `kind` cover `day`, read now (the tables may be absent: [`Cover::None`]).
pub fn cover(conn: &Connection, kind: Kind, day: i64) -> Result<Cover> {
    let (meta, spans) = kind.tables();
    let present: bool = conn
        .query_row("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1", [meta], |_| Ok(true))
        .optional()?
        .unwrap_or(false);
    if !present {
        return Ok(Cover::None);
    }
    let (start, end) = ((day * 86_400) as f64, ((day + 1) * 86_400) as f64);
    let row: Option<(f64, f64, i64, i64)> = conn
        .query_row(&format!("SELECT since,last_at,base,counted FROM {meta} WHERE name=?1"), [kind.name()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .optional()?;
    let mut all: Vec<(f64, f64)> = Vec::new();
    if let Some((since, last_at, base, counted)) = row {
        // Still this build's own writes only: the span runs on to now. Else it ended at the last count.
        let until = if base.saturating_add(counted) == total(conn, kind)? { f64::INFINITY } else { last_at };
        all.push((since, until));
    }
    {
        let mut statement = conn.prepare(&format!("SELECT since,until FROM {spans} WHERE name=?1 ORDER BY id DESC LIMIT ?2"))?;
        let rows = statement.query_map(params![kind.name(), MAX_SPANS], |r| Ok((r.get::<_, f64>(0)?, r.get::<_, f64>(1)?)))?;
        for row in rows {
            all.push(row?);
        }
    }
    if all.iter().any(|(s, u)| *s <= start && *u >= end) {
        return Ok(Cover::Whole);
    }
    // The earliest start inside the day of a span that reaches its end: counted from then on.
    let from = all
        .iter()
        .filter(|(s, u)| *s > start && *s < end && *u >= end)
        .map(|(s, _)| *s)
        .fold(None, |a: Option<f64>, s| Some(a.map_or(s, |a| a.min(s))));
    Ok(from.map_or(Cover::None, Cover::From))
}

/// A day's records per device and source (`gap:<code>` for gap reasons).
pub fn record_rows(conn: &Connection, day: i64) -> Result<Vec<(String, String, u64)>> {
    let mut statement =
        conn.prepare("SELECT device,source,count FROM agent_record_days WHERE day=?1 ORDER BY device,source LIMIT 16384")?;
    let rows = statement.query_map([day], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)))?;
    let mut out = Vec::new();
    for row in rows {
        let (device, source, n) = row?;
        out.push((device, source, u64::try_from(n).unwrap_or(0)));
    }
    Ok(out)
}

/// A day's decision counts per device and name (`""` device for the per-rule counts).
pub fn decision_rows(conn: &Connection, day: i64) -> Result<BTreeMap<(String, String), u64>> {
    let mut statement =
        conn.prepare("SELECT device,name,count FROM agent_decision_days WHERE day=?1 ORDER BY device,name LIMIT 16384")?;
    let rows = statement.query_map([day], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)))?;
    let mut out = BTreeMap::new();
    for row in rows {
        let (device, name, n) = row?;
        out.insert((device, name), u64::try_from(n).unwrap_or(0));
    }
    Ok(out)
}

/// A day's first high and critical decisions kept for the list: device, decided, rule, level,
/// outcome; critical first, then by time.
pub type HighRow = (String, f64, Option<String>, i64, String);
pub fn high_rows(conn: &Connection, day: i64, max: usize) -> Result<Vec<HighRow>> {
    Ok(high_rows_keyed(conn, day, max)?.into_iter().map(|(_, row)| row).collect())
}

/// [`high_rows`], each with its record's number.
pub fn high_rows_keyed(conn: &Connection, day: i64, max: usize) -> Result<Vec<(i64, HighRow)>> {
    let mut statement = conn.prepare(
        "SELECT record,device,decided,rule,level,outcome FROM agent_high_days WHERE day=?1 \
         ORDER BY level>=?2 DESC,decided,record LIMIT ?3",
    )?;
    let rows = statement.query_map(params![day, CRITICAL_LEVEL, max as i64], |r| {
        Ok((r.get(0)?, (r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))
    })?;
    Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
}

/// A day's high and critical cases of the other inputs per machine: (machine, high, critical).
pub fn case_rows(conn: &Connection, day: i64) -> Result<Vec<(String, u64, u64)>> {
    let mut statement = conn.prepare(
        "SELECT machine,sum(CASE WHEN name='high' THEN count ELSE 0 END),sum(CASE WHEN name='critical' THEN count ELSE 0 END) \
         FROM manager_case_days WHERE day=?1 GROUP BY machine ORDER BY machine LIMIT 4096",
    )?;
    let rows = statement.query_map([day], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)))?;
    let mut out = Vec::new();
    for row in rows {
        let (machine, high, critical) = row?;
        out.push((machine, u64::try_from(high).unwrap_or(0), u64::try_from(critical).unwrap_or(0)));
    }
    Ok(out)
}

/// A day's first high and critical cases of the other inputs kept for the list: created,
/// severity, signature, machine, format; by time.
pub type CaseRow = (f64, String, Option<String>, String, Option<String>);
pub fn case_high_rows(conn: &Connection, day: i64, max: usize) -> Result<Vec<CaseRow>> {
    let mut statement = conn.prepare(
        "SELECT created,severity,sid,machine,format FROM manager_case_high_days WHERE day=?1 ORDER BY created,id LIMIT ?2",
    )?;
    let rows = statement.query_map(params![day, max as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?;
    Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
}

/// [`case_high_rows`] with each case's id (the event id), in the same order.
pub fn case_high_rows_with_id(conn: &Connection, day: i64, max: usize) -> Result<Vec<(CaseRow, String)>> {
    let mut statement = conn.prepare(
        "SELECT created,severity,sid,machine,format,id FROM manager_case_high_days WHERE day=?1 ORDER BY created,id LIMIT ?2",
    )?;
    let rows = statement
        .query_map(params![day, max as i64], |r| Ok(((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?), r.get(5)?)))?;
    Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    const DAY: f64 = 86_400.0;

    fn evidence() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE agent_counters(name TEXT PRIMARY KEY, value INTEGER NOT NULL);\
             CREATE TABLE agent_decisions(record INTEGER PRIMARY KEY, device TEXT NOT NULL, decided REAL NOT NULL, \
             outcome TEXT NOT NULL, rule_level INTEGER, named_by TEXT, native_level INTEGER, rule_id INTEGER, native_code TEXT);\
             CREATE TABLE agent_announced(record INTEGER PRIMARY KEY, marker TEXT NOT NULL, completes INTEGER);",
        )
        .unwrap();
        conn.execute_batch(EVIDENCE_TABLES).unwrap();
        conn
    }

    fn bump(conn: &Connection, name: &str, n: i64) {
        conn.execute(
            "INSERT INTO agent_counters VALUES(?1,?2) ON CONFLICT(name) DO UPDATE SET value=value+excluded.value",
            params![name, n],
        )
        .unwrap();
    }

    /// One counting transaction of `n` records at `at`, as the agents input writes it.
    fn store(conn: &Connection, n: i64, at: f64) {
        records_begin(conn, at).unwrap();
        for _ in 0..n {
            record_stored(conn, at, "dev-a", "tail", b"{}").unwrap();
        }
        bump(conn, "stored", n);
        records_end(conn, n as u64, at).unwrap();
    }

    #[test]
    fn a_day_is_whole_only_while_every_write_was_counted() {
        let conn = evidence();
        // Counting begins inside day 10: day 10 is counted from then, day 11 whole.
        store(&conn, 3, 10.0 * DAY + 3600.0);
        store(&conn, 2, 11.0 * DAY + 60.0);
        store(&conn, 1, 12.0 * DAY + 60.0);
        assert_eq!(cover(&conn, Kind::Records, 10).unwrap(), Cover::From(10.0 * DAY + 3600.0));
        assert_eq!(cover(&conn, Kind::Records, 11).unwrap(), Cover::Whole);
        assert_eq!(record_rows(&conn, 11).unwrap(), vec![("dev-a".to_owned(), "tail".to_owned(), 2)]);
        // An older build stores records on day 12 without counting them: day 12 is no longer
        // whole, even before this build writes again (the reader checks too); day 11 still is.
        bump(&conn, "stored", 5);
        assert_eq!(cover(&conn, Kind::Records, 12).unwrap(), Cover::None);
        assert_eq!(cover(&conn, Kind::Records, 11).unwrap(), Cover::Whole);
        // This build comes back on day 13: a new span from then.
        store(&conn, 1, 13.0 * DAY + 600.0);
        assert_eq!(cover(&conn, Kind::Records, 11).unwrap(), Cover::Whole);
        assert_eq!(cover(&conn, Kind::Records, 12).unwrap(), Cover::None);
        assert_eq!(cover(&conn, Kind::Records, 13).unwrap(), Cover::From(13.0 * DAY + 600.0));
        assert_eq!(cover(&conn, Kind::Records, 14).unwrap(), Cover::Whole);
        // A gap record is counted by its reason too; anything else is one fixed code.
        records_begin(&conn, 14.0 * DAY).unwrap();
        record_stored(&conn, 14.0 * DAY, "dev-a", "gap", b"not a record").unwrap();
        record_stored(&conn, 14.0 * DAY, "dev-a", "Some Text", b"{}").unwrap();
        let rows = record_rows(&conn, 14).unwrap();
        let sources: Vec<&str> = rows.iter().map(|r| r.1.as_str()).collect();
        assert_eq!(sources, ["gap", "gap:other", "other"]);
    }

    #[test]
    fn a_removal_an_announced_replacement_completes_leaves_the_high_count_once() {
        let conn = evidence();
        decisions_begin(&conn, 5.0 * DAY).unwrap();
        let decide = |record: i64, level: i64, expected: bool| {
            conn.execute(
                "INSERT INTO agent_decisions(record,device,decided,outcome,rule_level) VALUES(?1,'dev-a',?2,'would_be_case',?3)",
                params![record, 5.0 * DAY + 100.0, level],
            )
            .unwrap();
            let d = DecisionCount {
                record,
                device: "dev-a",
                outcome: "would_be_case",
                rule: Some("554".to_owned()),
                level: Some(level),
                expected,
                unreadable: false,
            };
            decision_written(&conn, 5.0 * DAY + 100.0, &d).unwrap();
        };
        decide(1, 13, false); // a removal, critical
        decide(2, 12, true); // the announced replacement: expected
        decide(3, 12, false); // another change, high
        let rows = decision_rows(&conn, 5).unwrap();
        let get = |device: &str, name: &str| rows.get(&(device.to_owned(), name.to_owned())).copied().unwrap_or(0);
        assert_eq!((get("dev-a", "high"), get("dev-a", "critical"), get("", "rule:554")), (2, 1, 3));
        assert_eq!(high_rows(&conn, 5, 10).unwrap().len(), 2);
        // The replacement's marker names the removal it completes.
        conn.execute("INSERT INTO agent_announced VALUES(2,'announced',1)", []).unwrap();
        removal_completed(&conn, 1).unwrap();
        let rows = decision_rows(&conn, 5).unwrap();
        let get = |device: &str, name: &str| rows.get(&(device.to_owned(), name.to_owned())).copied().unwrap_or(0);
        assert_eq!((get("dev-a", "high"), get("dev-a", "critical")), (1, 0));
        let listed = high_rows(&conn, 5, 10).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].3, 12);
        // A second marker naming the same removal changes nothing.
        conn.execute("INSERT INTO agent_announced VALUES(9,'announced',1)", []).unwrap();
        removal_completed(&conn, 1).unwrap();
        assert_eq!(decision_rows(&conn, 5).unwrap()[&("dev-a".to_owned(), "high".to_owned())], 1);
    }

    #[test]
    fn high_would_be_cases_are_grouped_by_machine_and_rule_and_a_completed_removal_leaves_its_group() {
        let conn = evidence();
        decisions_begin(&conn, 5.0 * DAY + 50.0).unwrap();
        let decide = |record: i64, device: &str, outcome: &str, rule: u32, level: i64, expected: bool| {
            conn.execute(
                "INSERT INTO agent_decisions(record,device,decided,outcome,rule_level,named_by,rule_id) VALUES(?1,?2,?3,?4,?5,'typed',?6)",
                params![record, device, 5.0 * DAY + 100.0, outcome, level, rule],
            )
            .unwrap();
            let d = DecisionCount {
                record,
                device,
                outcome,
                rule: Some(rule.to_string()),
                level: Some(level),
                expected,
                unreadable: false,
            };
            decision_written(&conn, 5.0 * DAY + 100.0, &d).unwrap();
        };
        // Three high would-be cases of one rule on dev-a, one critical of another rule on dev-b,
        // and what is not counted: a medium one, an announced change, a real case.
        for record in 1..=3 {
            decide(record, "dev-a", "would_be_case", 5402, 12, false);
        }
        decide(4, "dev-b", "would_be_case", 554, 13, false);
        decide(5, "dev-a", "would_be_case", 5402, 7, false);
        decide(6, "dev-a", "would_be_case", 554, 12, true);
        decide(7, "dev-a", "case", 5402, 12, false);
        let name = |device: &str| if device == "dev-a" { "host-a".to_owned() } else { device.to_owned() };
        let h = high_today(&conn, 5, name).unwrap();
        assert_eq!(h["count"], 4, "{h}");
        assert_eq!(h["groups"], serde_json::json!([["host-a", "5402", 3], ["dev-b", "554", 1]]), "{h}");
        assert_eq!((h["more"].as_u64(), h["more_groups"].as_u64()), (Some(0), Some(0)), "{h}");
        assert!(h["rule_words"]["5402"].is_string() && h["rule_words"]["554"].is_string(), "{h}");
        assert_eq!(h["counted"], "part", "counting began inside the day");
        // An announced replacement completes the critical removal on dev-b: it leaves its group.
        conn.execute("INSERT INTO agent_announced VALUES(8,'announced',4)", []).unwrap();
        removal_completed(&conn, 4).unwrap();
        let h = high_today(&conn, 5, name).unwrap();
        assert_eq!((h["count"].as_u64(), h["groups"].clone()), (Some(3), serde_json::json!([["host-a", "5402", 3]])), "{h}");
        // Another day has none.
        assert_eq!(high_today(&conn, 6, name).unwrap()["count"], 0);
        // Past the listed groups, the rest is counted.
        for (i, device) in ["d1", "d2", "d3", "d4", "d5", "d6", "d7", "d8", "d9"].into_iter().enumerate() {
            decide(100 + i as i64, device, "would_be_case", 5402, 12, false);
        }
        let h = high_today(&conn, 5, name).unwrap();
        assert_eq!(h["groups"].as_array().unwrap().len(), MAX_HIGH_GROUPS, "{h}");
        assert_eq!((h["count"].as_u64(), h["more"].as_u64(), h["more_groups"].as_u64()), (Some(12), Some(2), Some(2)), "{h}");
    }

    /// 2026-11-28 review, findings 1 and 2: the groups say since when they count, and a completed
    /// removal takes off exactly what this build counted for it, or nothing.
    #[test]
    fn a_completed_removal_takes_off_only_what_this_build_counted_and_the_groups_say_since_when() {
        let conn = evidence();
        let decide = |record: i64, at: f64, counted: bool| {
            conn.execute(
                "INSERT INTO agent_decisions(record,device,decided,outcome,rule_level,named_by,rule_id) VALUES(?1,'dev-a',?2,'would_be_case',12,'typed',5402)",
                params![record, at],
            )
            .unwrap();
            if counted {
                let d = DecisionCount {
                    record,
                    device: "dev-a",
                    outcome: "would_be_case",
                    rule: Some("5402".to_owned()),
                    level: Some(12),
                    expected: false,
                    unreadable: false,
                };
                decision_written(&conn, at, &d).unwrap();
            }
        };
        let complete = |by: i64, removal: i64| {
            conn.execute("INSERT INTO agent_announced VALUES(?1,'announced',?2)", params![by, removal]).unwrap();
            removal_completed(&conn, removal).unwrap();
        };
        let group = |day: i64| decision_rows(&conn, day).unwrap().get(&("dev-a".to_owned(), "wb_high:5402".to_owned())).copied().unwrap_or(0);
        // Removal A was decided by an older build (no group row); this build starts at noon of day 5.
        decide(1, 5.0 * DAY + 3_600.0, false);
        decisions_begin(&conn, 5.0 * DAY + 43_200.0).unwrap();
        // An unrelated case B of the same machine and rule, after the start.
        decide(2, 5.0 * DAY + 50_000.0, true);
        assert_eq!(group(5), 1);
        complete(100, 1);
        assert_eq!(group(5), 1, "A was never counted in the group: B stays");
        // The `other` group: the same.
        conn.execute("INSERT INTO agent_decision_days(day,device,name,count) VALUES(5,'dev-a','wb_high:other',1)", []).unwrap();
        decide(3, 5.0 * DAY + 3_700.0, false);
        complete(101, 3);
        assert_eq!(decision_rows(&conn, 5).unwrap()[&("dev-a".to_owned(), "wb_high:other".to_owned())], 1);
        // A removal of the day before, counted by this build: taken off its own day only.
        decide(4, 5.0 * DAY + 60_000.0, true);
        decisions_begin(&conn, 6.0 * DAY + 100.0).unwrap();
        decide(5, 6.0 * DAY + 200.0, true);
        assert_eq!((group(5), group(6)), (2, 1));
        complete(102, 4);
        assert_eq!((group(5), group(6)), (1, 1), "day 5 loses the removal; day 6 keeps its own case");
        complete(103, 4);
        assert_eq!((group(5), group(6)), (1, 1), "a second marker changes nothing");
        // Since when: none before the start, part on its day, whole after.
        let counted = |day: i64| high_today(&conn, day, str::to_owned).unwrap()["counted"].clone();
        assert_eq!((counted(4), counted(5), counted(6)), (serde_json::json!("none"), serde_json::json!("part"), serde_json::json!("whole")));
        assert_eq!(high_today(&conn, 5, str::to_owned).unwrap()["counted_from"], serde_json::json!(5.0 * DAY + 43_200.0));
    }

    /// The older build's own counting writes (`9a5d87f`, `day_counts.rs`), copied exactly: its
    /// `decisions_begin` is `begin` alone, its `decision_written` counts no group, its
    /// `removal_completed` takes nothing off a group.
    mod older_build {
        use super::super::*;
        pub fn decision_written(conn: &Connection, decided: f64, d: &DecisionCount<'_>) -> Result<()> {
            let day = day_of(decided);
            add_decision_name(conn, day, d.device, "total", 1)?;
            add_decision_name(conn, day, d.device, &format!("outcome:{}", d.outcome), 1)?;
            let key = format!("rule:{}", d.rule.clone().unwrap_or_else(|| "unknown".to_owned()));
            add_decision_name(conn, day, "", &key, 1)?;
            let Some(level) = d.level.filter(|l| *l >= HIGH_LEVEL && !d.expected) else { return Ok(()) };
            add_decision_name(conn, day, d.device, "high", 1)?;
            if level >= CRITICAL_LEVEL {
                add_decision_name(conn, day, d.device, "critical", 1)?;
            }
            conn.execute(
                "INSERT OR IGNORE INTO agent_high_days(record,day,decided,device,rule,level,outcome) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![d.record, day, decided, d.device, d.rule, level, d.outcome],
            )?;
            Ok(())
        }
        pub fn removal_completed(conn: &Connection, removal: i64) -> Result<()> {
            let (device, decided, level): (String, f64, i64) = conn
                .query_row("SELECT device,decided,rule_level FROM agent_decisions WHERE record=?1", [removal], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?;
            let markers: i64 = conn.query_row(
                "SELECT count(*) FROM agent_announced WHERE marker='announced' AND completes=?1",
                [removal],
                |r| r.get(0),
            )?;
            let since: Option<f64> =
                conn.query_row("SELECT since FROM agent_day_counting WHERE name='decisions'", [], |r| r.get(0)).optional()?;
            if markers != 1 || since.is_none_or(|s| decided < s) {
                return Ok(());
            }
            let day = day_of(decided);
            add_decision_name(conn, day, &device, "high", -1)?;
            if level >= CRITICAL_LEVEL {
                add_decision_name(conn, day, &device, "critical", -1)?;
            }
            conn.execute("DELETE FROM agent_high_days WHERE record=?1", [removal])?;
            Ok(())
        }
    }

    /// Second fix round, finding 1: new build, then the older build's own writes, then the new
    /// build again. The groups keep their own mark, so the days the older build decided on are not
    /// `whole`, and a removal it completed is taken off the group this build counted it in.
    #[test]
    fn the_groups_notice_an_older_build_deciding_in_between_and_its_completed_removals() {
        let conn = evidence();
        let row = |record: i64, at: f64| {
            conn.execute(
                "INSERT INTO agent_decisions(record,device,decided,outcome,rule_level,named_by,rule_id) VALUES(?1,'dev-a',?2,'would_be_case',12,'typed',5402)",
                params![record, at],
            )
            .unwrap();
        };
        let count = |record: i64| DecisionCount {
            record,
            device: "dev-a",
            outcome: "would_be_case",
            rule: Some("5402".to_owned()),
            level: Some(12),
            expected: false,
            unreadable: false,
        };
        let batch = |at: f64, records: &[i64], older: bool| {
            if older { begin(&conn, Kind::Decisions, at, 0).unwrap() } else { decisions_begin(&conn, at).unwrap() }
            for record in records {
                row(*record, at);
                if older { older_build::decision_written(&conn, at, &count(*record)).unwrap() } else { decision_written(&conn, at, &count(*record)).unwrap() }
            }
            conn.execute(
                "INSERT INTO agent_counters VALUES('decide_records',?1) ON CONFLICT(name) DO UPDATE SET value=value+excluded.value",
                [records.len() as i64],
            )
            .unwrap();
            if older { end(&conn, Kind::Decisions, records.len() as i64, at).unwrap() } else { decisions_end(&conn, records.len() as u64, at).unwrap() }
        };
        let group = |day: i64| decision_rows(&conn, day).unwrap().get(&("dev-a".to_owned(), "wb_high:5402".to_owned())).copied().unwrap_or(0);
        let h = |day: i64| high_today(&conn, day, str::to_owned).unwrap();
        // This build from noon of day 5 (removal A is record 1), then a whole day 6.
        batch(5.0 * DAY + 43_200.0, &[1], false);
        batch(6.0 * DAY + 600.0, &[2], false);
        assert_eq!((h(6)["counted"].as_str(), group(5), group(6)), (Some("whole"), 1, 1));
        // This build's last batch, at 05:50 on day 7 (it decides every few seconds until stopped).
        batch(7.0 * DAY + 21_000.0, &[6], false);
        // Rolled back on day 7 at 06:00: the older build decides high case 3 and completes A.
        batch(7.0 * DAY + 21_600.0, &[3], true);
        conn.execute("INSERT INTO agent_announced VALUES(10,'announced',1)", []).unwrap();
        older_build::removal_completed(&conn, 1).unwrap();
        assert_eq!(group(5), 1, "the older build takes nothing off the group");
        // Before this build decides again, health already says day 7 is not whole.
        assert_eq!(h(7)["counted"], "part", "{}", h(7));
        // This build again at 15:00: the gap is kept and A leaves its group on day 5.
        batch(7.0 * DAY + 54_000.0, &[4], false);
        assert_eq!(group(5), 0, "A completed meanwhile: taken off now");
        let day7 = h(7);
        assert_eq!(
            (day7["counted"].as_str(), day7["counted_until"].as_f64(), day7["counted_from"].as_f64()),
            (Some("part"), Some(7.0 * DAY + 21_000.0), Some(7.0 * DAY + 54_000.0)),
            "{day7}"
        );
        assert_eq!((day7["count"].as_u64(), group(7)), (Some(2), 2), "only this build's cases 6 and 4: the older build's 3 is missing");
        // Day 6 ended before the gap began: still whole. Day 8, after it: whole.
        assert_eq!(h(6)["counted"], "whole", "{}", h(6));
        batch(8.0 * DAY + 600.0, &[5], false);
        assert_eq!(h(8)["counted"], "whole", "{}", h(8));
    }

    #[test]
    fn the_queue_counts_a_whole_batch_before_its_total_moves() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE counters(name TEXT PRIMARY KEY,value INTEGER NOT NULL);").unwrap();
        conn.execute_batch(QUEUE_TABLES).unwrap();
        let event = |n: u32, severity: &str| {
            spud_proto::map_of([
                ("event_id", spud_proto::Value::from(format!("evt-{n}"))),
                ("detector_severity", spud_proto::Value::from(severity)),
                ("source_format", spud_proto::Value::from("wazuh-alert")),
                ("source_metadata", spud_proto::Value::Object(spud_proto::map_of([("agent_id_claim", spud_proto::Value::from("002"))]))),
            ])
        };
        let accept = |batch: &[(u32, &str)], at: f64| {
            for (n, severity) in batch {
                case_admitted(&conn, &event(*n, severity), at).unwrap();
            }
            conn.execute(
                "INSERT INTO counters VALUES('accepted_events',?1) ON CONFLICT(name) DO UPDATE SET value=value+excluded.value",
                [batch.len() as i64],
            )
            .unwrap();
        };
        accept(&[(1, "low")], 7.0 * DAY - 10.0);
        accept(&[(2, "high"), (3, "critical"), (4, "medium")], 7.0 * DAY + 10.0);
        accept(&[(5, "critical")], 7.0 * DAY + 20.0);
        assert_eq!(cover(&conn, Kind::Cases, 7).unwrap(), Cover::Whole);
        assert_eq!(case_rows(&conn, 7).unwrap(), vec![("002".to_owned(), 3, 2)]);
        assert_eq!(case_high_rows(&conn, 7, 64).unwrap().len(), 3);
        // Cases an older build admitted end the span at the last count.
        conn.execute("UPDATE counters SET value=value+4 WHERE name='accepted_events'", []).unwrap();
        assert_eq!(cover(&conn, Kind::Cases, 7).unwrap(), Cover::None);
    }
}
