//! How earlier cases ended: the endings table of evidence version 2's `history_context`
//! (`LIVE-ARCHITECTURE.md`, "What the reviewer is shown (evidence version 2)", design store
//! item 4, build slice 6).
//!
//! **What is kept**, in the hot queue (`shadow-queue.sqlite`), outside any numbered migration
//! (an older build ignores both tables):
//! - `manager_case_endings`: per UTC day, machine, rule, shape (the 64-bit digest the count
//!   tables use, [`crate::baseline`]), ending and whether it is a would-be case: how many cases
//!   ended so. An ending is `stayed_open` or `would_close_<class>`. Written by the closing step in
//!   the transaction that decides the case ([`record`]): at a queue case's end, and for a would-be
//!   case from agent records (`cases = "shadow"`) when it is decided (it has no end of its own),
//!   marked as would-be. Kept [`KEEP_DAYS`] days, at most [`MAX_ENDING_ROWS`] rows (the oldest
//!   days go first, counted).
//! - `manager_case_links`: per case (a 64-bit digest of its id): its machine, rule, shape and
//!   the ending it was counted under, so that a case decided again (a would-be case after its
//!   review, a deferred decision when it falls due) moves its one count from the old ending to
//!   the new one, and so that the owner's sample review and a reopening, which the closing ledger
//!   keeps by case, can be put to a shape. At most [`MAX_LINKS`] rows, kept as long as the
//!   endings (the oldest days go first, counted).
//!
//! **Read** ([`read`]): 90 days, the same machine, rule and shape, never the case itself:
//! `same_kind_here` (every ending: a plain count of earlier cases), `stayed_open` (the cases
//! that stayed open; with the second line's instruction version 2, also those that ended as a
//! would-close, since nothing was closed: register M8, [`shown_in`]);
//! `owner_agreed`, `owner_disagreed` and `reopened` from the closing ledger's rows of linked cases
//! (the ledger keeps 35 days), and in `owner_agreed` and `owner_disagreed` also the owner's
//! answers given in the console ([`crate::owner_checks`], "right" or "wrong", the newest per case,
//! for cases the ledger did not count). The coordinator's checks are never shown as the owner's.
//!
//! **Never shown** (review 2026-11-27, decisions F2): `would_close` and `model` are always empty.
//! The would-close endings are the closing step's own unconfirmed decisions, and the model's
//! dispositions (`manager_reviews`, which gained machine, rule and shape; kept 35 days) are its own
//! earlier answers. Shown to the model deciding the next case of the same kind, both formed a loop
//! that someone repeating one benign-looking action could feed. History shown to a model rests on
//! what a person confirmed and on plain counts only. The counts stay in their tables and in health
//! for people; nothing the closing step reads comes from this module.
//!
//! **A manager that ran before this build** has no endings. Once, [`fill_step`] goes through the
//! review rows an older build wrote (`manager_reviews` without a shape), bounded per poll with a
//! saved position: where the row names the stored record of a would-be case and the count
//! tables kept that record's shape, the row gets its machine, rule and shape (so its model answer
//! counts), and the closing ledger's would-close rows of that case are counted as its ending.
//! What cannot be recovered: the shape of every other earlier case (the ledger keeps the
//! machine and rule but not the shape, and a queue case's naming record is not kept with it
//! after its end), and every earlier case that stayed open (the ledger keeps only would-close
//! outcomes). Until the fill is complete `history_context` is not shown.
use crate::Result;
use spud_store::rusqlite::{Connection, OptionalExtension, params};

/// Days of endings kept and read.
pub const KEEP_DAYS: i64 = 90;
/// Rows of `manager_case_endings` kept.
pub const MAX_ENDING_ROWS: i64 = 20_000;
/// Rows of `manager_case_links` kept.
pub const MAX_LINKS: i64 = 65_536;
/// Review rows the one-time fill reads per poll.
pub const FILL_PER_POLL: i64 = 256;
/// The ending of a case that stayed open.
pub const STAYED_OPEN: &str = "stayed_open";

pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS manager_case_endings(day INTEGER NOT NULL, machine TEXT NOT NULL, \
     rule TEXT NOT NULL, shape INTEGER NOT NULL, ending TEXT NOT NULL, would_be INTEGER NOT NULL, count INTEGER NOT NULL, \
     PRIMARY KEY(machine,rule,shape,ending,would_be,day));\
     CREATE INDEX IF NOT EXISTS manager_case_endings_day ON manager_case_endings(day);\
     CREATE TABLE IF NOT EXISTS manager_case_links(case_key INTEGER PRIMARY KEY, machine TEXT NOT NULL, rule TEXT NOT NULL, \
     shape INTEGER NOT NULL, ending TEXT NOT NULL, would_be INTEGER NOT NULL, day INTEGER NOT NULL);\
     CREATE INDEX IF NOT EXISTS manager_case_links_day ON manager_case_links(day);\
     CREATE TABLE IF NOT EXISTS manager_history_fill(id INTEGER PRIMARY KEY CHECK(id=1), until INTEGER NOT NULL, \
     at INTEGER NOT NULL, done INTEGER NOT NULL, counted INTEGER NOT NULL, no_shape INTEGER NOT NULL, \
     started REAL NOT NULL, finished REAL);";

/// The key of a case id.
pub(crate) fn case_key(case_id: &str) -> i64 {
    crate::baseline::digest64("case", case_id)
}

fn table(conn: &Connection, name: &str) -> Result<bool> {
    Ok(conn.query_row("SELECT count(*)>0 FROM sqlite_master WHERE type IN ('table','view') AND name=?1", [name], |r| r.get(0))?)
}

fn column(conn: &Connection, table: &str, name: &str) -> Result<bool> {
    Ok(conn.query_row("SELECT count(*)>0 FROM pragma_table_info(?1) WHERE name=?2", [table, name], |r| r.get(0))?)
}

/// Create the tables (idempotent) and, the first time, the fill's state: the review rows written
/// before now without a shape are filled; nothing to fill when there are none.
pub(crate) fn open(conn: &Connection, now: f64) -> Result<()> {
    conn.execute_batch(SCHEMA)?;
    let present: bool = conn.query_row("SELECT count(*)>0 FROM manager_history_fill", [], |r| r.get(0))?;
    if !present {
        let until: i64 = if table(conn, "manager_reviews")? && column(conn, "manager_reviews", "shape")? {
            conn.query_row("SELECT coalesce(max(rowid),0) FROM manager_reviews WHERE shape IS NULL", [], |r| r.get(0))?
        } else if table(conn, "manager_reviews")? {
            conn.query_row("SELECT coalesce(max(rowid),0) FROM manager_reviews", [], |r| r.get(0))?
        } else {
            0
        };
        let done = until == 0;
        conn.execute(
            "INSERT INTO manager_history_fill(id,until,at,done,counted,no_shape,started,finished) VALUES(1,?1,0,?2,0,0,?3,?4)",
            params![until, done, now, done.then_some(now)],
        )?;
    }
    Ok(())
}

/// What a case is counted under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Kind<'a> {
    pub machine: &'a str,
    pub rule: &'a str,
    pub shape: i64,
}

fn bump(conn: &Connection, day: i64, kind: &Kind<'_>, ending: &str, would_be: bool, by: i64) -> Result<()> {
    if by < 0 {
        // Only ever a row that is there (one gone past its bound stays gone).
        conn.execute(
            "UPDATE manager_case_endings SET count=max(0,count+?7) WHERE day=?1 AND machine=?2 AND rule=?3 AND shape=?4 \
             AND ending=?5 AND would_be=?6",
            params![day, kind.machine, kind.rule, kind.shape, ending, would_be, by],
        )?;
        return Ok(());
    }
    conn.execute(
        "INSERT INTO manager_case_endings(day,machine,rule,shape,ending,would_be,count) VALUES(?1,?2,?3,?4,?5,?6,?7) \
         ON CONFLICT(machine,rule,shape,ending,would_be,day) DO UPDATE SET count=max(0,count+excluded.count)",
        params![day, kind.machine, kind.rule, kind.shape, ending, would_be, by],
    )?;
    Ok(())
}

/// Count how case `case_id` ended, in the caller's transaction. A case already counted under
/// another ending moves its one count; under the same ending nothing changes (a decision made
/// again after a crash counts nothing twice). Returns whether anything was written.
pub(crate) fn record(conn: &Connection, case_id: &str, kind: &Kind<'_>, ending: &str, would_be: bool, day: i64) -> Result<bool> {
    if !table(conn, "manager_case_endings")? {
        return Ok(false);
    }
    let key = case_key(case_id);
    let before: Option<(String, String, i64, String, bool, i64)> = conn
        .query_row("SELECT machine,rule,shape,ending,would_be,day FROM manager_case_links WHERE case_key=?1", [key], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
        })
        .optional()?;
    if let Some((machine, rule, shape, old, old_would_be, old_day)) = &before {
        if old == ending {
            return Ok(false);
        }
        bump(conn, *old_day, &Kind { machine, rule, shape: *shape }, old, *old_would_be, -1)?;
    }
    let day = before.as_ref().map_or(day, |b| b.5);
    bump(conn, day, kind, ending, would_be, 1)?;
    conn.execute(
        "INSERT INTO manager_case_links(case_key,machine,rule,shape,ending,would_be,day) VALUES(?1,?2,?3,?4,?5,?6,?7) \
         ON CONFLICT(case_key) DO UPDATE SET machine=excluded.machine,rule=excluded.rule,shape=excluded.shape,\
         ending=excluded.ending,would_be=excluded.would_be",
        params![key, kind.machine, kind.rule, kind.shape, ending, would_be, day],
    )?;
    Ok(true)
}

/// The ending a case was last counted under, with what it was counted as.
pub(crate) fn linked(conn: &Connection, case_id: &str) -> Result<Option<(String, String, i64, bool)>> {
    if !table(conn, "manager_case_links")? {
        return Ok(None);
    }
    Ok(conn
        .query_row("SELECT machine,rule,shape,would_be FROM manager_case_links WHERE case_key=?1", [case_key(case_id)], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .optional()?)
}

/// Once a day: drop what is older than [`KEEP_DAYS`] and keep the bounds, the oldest days first;
/// returns how many rows went past a bound.
pub(crate) fn prune(conn: &Connection, today: i64) -> Result<u64> {
    if !table(conn, "manager_case_endings")? {
        return Ok(0);
    }
    let keep = today.saturating_sub(KEEP_DAYS);
    conn.execute("DELETE FROM manager_case_endings WHERE day<?1", [keep])?;
    conn.execute("DELETE FROM manager_case_links WHERE day<?1", [keep])?;
    conn.execute("DELETE FROM manager_case_endings WHERE count<=0", [])?;
    keep_within(conn, MAX_ENDING_ROWS, MAX_LINKS)
}

/// Keep both tables within their bounds, the oldest days first. Returns the rows that went.
pub(crate) fn keep_within(conn: &Connection, endings: i64, links: i64) -> Result<u64> {
    let mut gone = 0;
    for (t, max) in [("manager_case_endings", endings), ("manager_case_links", links)] {
        let rows: i64 = conn.query_row(&format!("SELECT count(*) FROM {t}"), [], |r| r.get(0))?;
        let over = rows.saturating_sub(max);
        if over > 0 {
            gone += conn.execute(
                &format!("DELETE FROM {t} WHERE rowid IN (SELECT rowid FROM {t} ORDER BY day,rowid LIMIT ?1)"),
                [over],
            )? as u64;
        }
    }
    Ok(gone)
}

/// The ending name of a decision of the closing step.
pub(crate) fn ending_of(decision: &spud_cases::autoclose::Decision) -> Option<String> {
    use spud_cases::autoclose::Decision;
    match decision {
        Decision::WouldClose(outcome) => Some(format!("would_close_{}", outcome.class().code())),
        Decision::StaysOpen(_) => Some(STAYED_OPEN.to_owned()),
        // Never applied by this build (every class is held in shadow).
        Decision::Closes(_) => None,
    }
}

// ------------------------------------------------------------------------------- reading

/// What `history_context` is made of, or why there is none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Read {
    /// The tables are not there (the closing step never ran with this build).
    NotKept,
    /// The one-time fill is not complete.
    Counting,
    /// What is shown. `trial`: every ending counted is a trial ending (a would-close decision,
    /// which this build never applies, or the decision on a would-be case, which has no end of
    /// its own), none a real one (a queue case that stayed open), and at least one is counted.
    /// `would_close`: how many of the endings counted are would-closes (never shown as such;
    /// [`shown_in`] adds them to `stayed_open` in instruction version 2).
    Shown { history: spud_ai::evidence_v2::HistoryContext, trial: bool, would_close: u64 },
}

fn fill_done(conn: &Connection) -> Result<Option<bool>> {
    if !table(conn, "manager_history_fill")? {
        return Ok(None);
    }
    Ok(conn.query_row("SELECT done FROM manager_history_fill WHERE id=1", [], |r| r.get(0)).optional()?)
}

/// The rule of a ledger row as the case names it.
fn ledger_rule(rule_id: i64, rule_code: Option<String>) -> String {
    rule_code.unwrap_or_else(|| rule_id.to_string())
}

/// How earlier cases of `kind` ended, over [`KEEP_DAYS`] days up to `today`, never counting the
/// case `case_id` itself. `conn` is the hot queue with the closing ledger attached as `closings`
/// when it is there. Read-only.
pub(crate) fn read(conn: &Connection, kind: &Kind<'_>, case_id: &str, today: i64) -> Result<Read> {
    match fill_done(conn)? {
        None => return Ok(Read::NotKept),
        Some(false) => return Ok(Read::Counting),
        Some(true) => {}
    }
    let since = today.saturating_sub(KEEP_DAYS);
    let mut endings: std::collections::BTreeMap<String, i64> = std::collections::BTreeMap::new();
    // Real endings: queue cases that stayed open (every other ending is a trial ending).
    let mut real = 0_i64;
    {
        let mut statement = conn.prepare_cached(
            "SELECT ending,would_be,sum(count) FROM manager_case_endings WHERE machine=?1 AND rule=?2 AND shape=?3 AND day>=?4 \
             GROUP BY ending,would_be",
        )?;
        for row in statement.query_map(params![kind.machine, kind.rule, kind.shape, since], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))? {
            let (ending, would_be, n): (String, bool, i64) = row?;
            if !would_be && ending == STAYED_OPEN {
                real += n;
            }
            *endings.entry(ending).or_insert(0) += n;
        }
    }
    // The case itself is never counted.
    let own_key = case_key(case_id);
    let own: Option<(String, String, i64, String, bool, i64)> = conn
        .query_row("SELECT machine,rule,shape,ending,would_be,day FROM manager_case_links WHERE case_key=?1", [own_key], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
        })
        .optional()?;
    if let Some((machine, rule, shape, ending, would_be, day)) = own
        && machine == kind.machine
        && rule == kind.rule
        && shape == kind.shape
        && day >= since
        && let Some(n) = endings.get_mut(&ending)
    {
        *n -= 1;
        if !would_be && ending == STAYED_OPEN {
            real -= 1;
        }
    }
    let count = |n: i64| u64::try_from(n).unwrap_or(0);
    let stayed_open = count(endings.get(STAYED_OPEN).copied().unwrap_or(0));
    // The would-close endings, kept apart: [`shown_in`] counts them as stayed open in the second
    // line's instruction version 2 only (register M8, decisions K1 and K2 of 2026-11-29), so a
    // version 1 request stays byte for byte as before.
    let would_close_endings: u64 = endings.iter().filter(|(e, _)| e.starts_with("would_close_")).map(|(_, n)| count(*n)).sum();
    // The system's own would-close decisions are not shown (review 2026-11-27, decisions F2):
    // they are what the closing step decided, not what a person confirmed, and showing them to
    // the model that decides the next case of the kind would feed its answer back to it. They
    // stay counted in `manager_case_endings` and in the closing step's health.
    let would_close: Vec<(String, u64)> = Vec::new();
    let same_kind_here = endings.values().map(|n| count(*n)).sum();
    // The owner's sample review and reopenings, from the ledger, for linked cases of this kind.
    let (mut agreed, mut disagreed, mut reopened) = (0_u64, 0_u64, 0_u64);
    let mut seen = std::collections::BTreeSet::new();
    let attached: bool = conn.query_row("SELECT count(*)>0 FROM pragma_database_list WHERE name='closings'", [], |r| r.get(0))?;
    if attached {
        let code = if column(conn, "auto_outcomes", "rule_code").unwrap_or(false) { "rule_code" } else { "NULL" };
        let mut statement = conn.prepare(&format!(
            "SELECT case_id,rule_id,{code},review,reopened_at IS NOT NULL FROM closings.auto_outcomes \
             WHERE asset_id=?1 AND day>=?2 AND (review IS NOT NULL OR reopened_at IS NOT NULL) ORDER BY seq LIMIT 4096"
        ))?;
        let rows = statement.query_map(params![kind.machine, since], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, Option<String>>(2)?, r.get::<_, Option<String>>(3)?, r.get::<_, bool>(4)?))
        })?;
        for row in rows {
            let (case, rule_id, rule_code, review, was_reopened) = row?;
            if case == case_id || ledger_rule(rule_id, rule_code) != kind.rule || !seen.insert(case.clone()) {
                continue;
            }
            let shape: Option<i64> = conn
                .query_row("SELECT shape FROM manager_case_links WHERE case_key=?1", [case_key(&case)], |r| r.get(0))
                .optional()?;
            if shape != Some(kind.shape) {
                continue;
            }
            match review.as_deref() {
                Some("agree") => agreed += 1,
                Some("disagree") => disagreed += 1,
                _ => {}
            }
            if was_reopened {
                reopened += 1;
            }
        }
    }
    // The owner's answers given in the console (owner's checks, [`crate::owner_checks`]), not
    // counted towards any class going live: the newest per case, for the cases of this kind the
    // ledger's sample review did not count already. "Right" agreed, "wrong" disagreed.
    let (right, wrong) = crate::owner_checks::earlier_answers(conn, kind, case_id, since, &seen)?;
    agreed += right;
    disagreed += wrong;
    // The model's own earlier answers about this kind are not shown either (review 2026-11-27,
    // decisions F2): an answer of "expected" would come back to the next review of the same kind
    // as a growing record of agreement. They stay in `manager_review` rows for people to read.
    let model: Vec<(String, u64)> = Vec::new();
    let trial = same_kind_here > 0 && real <= 0;
    let history = spud_ai::evidence_v2::HistoryContext {
        window_days: u16::try_from(KEEP_DAYS).unwrap_or(90),
        same_kind_here,
        would_close,
        stayed_open,
        owner_agreed: agreed,
        owner_disagreed: disagreed,
        reopened,
        model,
    };
    Ok(Read::Shown { history, trial, would_close: would_close_endings })
}

/// The history as the second line's request in instruction `version` shows it (register M8,
/// decided 2026-11-29; K1, K2): in version 2 a would-close ending counts as stayed open, whatever
/// else is counted (a would-close is the closing step's decision in shadow: nothing was closed,
/// the case in fact stayed open), so `stayed_open` and `same_kind_here` show no gap that would
/// give the hidden would-close count away. In version 1, exactly as before. The would-close counts
/// themselves stay hidden in both (decisions F2).
pub(crate) fn shown_in(
    mut history: spud_ai::evidence_v2::HistoryContext,
    would_close: u64,
    version: spud_ai::evidence_v2::InstructionVersion,
) -> spud_ai::evidence_v2::HistoryContext {
    if version != spud_ai::evidence_v2::InstructionVersion::V1 {
        history.stayed_open = history.stayed_open.saturating_add(would_close);
    }
    history
}

// ------------------------------------------------------------------------------- the fill

/// The fill's state, as health shows it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Fill {
    pub until: i64,
    pub at: i64,
    pub done: bool,
    pub counted: u64,
    pub no_shape: u64,
}

pub(crate) fn fill_state(conn: &Connection) -> Result<Option<Fill>> {
    if !table(conn, "manager_history_fill")? {
        return Ok(None);
    }
    Ok(conn
        .query_row("SELECT until,at,done,counted,no_shape FROM manager_history_fill WHERE id=1", [], |r| {
            Ok(Fill {
                until: r.get(0)?,
                at: r.get(1)?,
                done: r.get(2)?,
                counted: u64::try_from(r.get::<_, i64>(3)?).unwrap_or(0),
                no_shape: u64::try_from(r.get::<_, i64>(4)?).unwrap_or(0),
            })
        })
        .optional()?)
}

/// One bounded step of the fill, in the caller's queue transaction (closing ledger attached when
/// it is there). `shape_of` answers the machine, rule and shape the count tables kept for a stored
/// record, or `None`. Nothing once the fill is done.
pub(crate) fn fill_step(
    conn: &Connection,
    shape_of: &mut dyn FnMut(i64) -> Result<Option<(String, String, i64)>>,
    now: f64,
) -> Result<bool> {
    let Some(state) = fill_state(conn)? else { return Ok(false) };
    if state.done {
        return Ok(false);
    }
    if !table(conn, "manager_reviews")? {
        // Nothing an older build reviewed: nothing to fill.
        conn.execute("UPDATE manager_history_fill SET at=until,done=1,finished=?1 WHERE id=1", [now])?;
        return Ok(true);
    }
    if !column(conn, "manager_reviews", "shape")? {
        // An older build's review table, and no reviewer started yet: this build's columns.
        crate::review_store::prepare(conn)?;
    }
    let rows: Vec<(i64, String, Option<i64>, i64)> = {
        let mut statement = conn.prepare(
            "SELECT rowid,case_id,record,day FROM manager_reviews WHERE rowid>?1 AND rowid<=?2 AND shape IS NULL \
             ORDER BY rowid LIMIT ?3",
        )?;
        let found = statement.query_map(params![state.at, state.until, FILL_PER_POLL], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
        found.collect::<std::result::Result<_, _>>()?
    };
    let ledger: bool = conn.query_row("SELECT count(*)>0 FROM pragma_database_list WHERE name='closings'", [], |r| r.get(0))?;
    let (mut counted, mut no_shape) = (0_i64, 0_i64);
    for (rowid, case_id, stored, day) in &rows {
        let found = match stored {
            Some(r) => shape_of(*r)?,
            None => None,
        };
        let Some((machine, rule, shape)) = found else {
            no_shape += 1;
            continue;
        };
        conn.execute("UPDATE manager_reviews SET machine=?2,rule=?3,shape=?4 WHERE rowid=?1", params![rowid, machine, rule, shape])?;
        counted += 1;
        if ledger {
            let class: Option<String> = conn
                .query_row(
                    "SELECT class FROM closings.auto_outcomes WHERE case_id=?1 AND outcome='would_close' ORDER BY seq LIMIT 1",
                    [case_id],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(class) = class {
                record(conn, case_id, &Kind { machine: &machine, rule: &rule, shape }, &format!("would_close_{class}"), true, *day)?;
            }
        }
    }
    let done = i64::try_from(rows.len()).unwrap_or(i64::MAX) < FILL_PER_POLL;
    let at = if done { state.until } else { rows.last().map_or(state.until, |r| r.0) };
    conn.execute(
        "UPDATE manager_history_fill SET at=?1,done=?2,counted=counted+?3,no_shape=no_shape+?4,\
         finished=CASE WHEN ?2 THEN ?5 ELSE finished END WHERE id=1",
        params![at, done, counted, no_shape, now],
    )?;
    Ok(true)
}

/// The `history` object of the closing step's health: the tables' sizes and the fill.
pub(crate) fn health(conn: &Connection) -> Result<serde_json::Value> {
    if !table(conn, "manager_case_endings")? {
        return Ok(serde_json::json!({"state": "not_open"}));
    }
    let rows = |t: &str| -> Result<i64> { Ok(conn.query_row(&format!("SELECT count(*) FROM {t}"), [], |r| r.get(0))?) };
    let fill = fill_state(conn)?.unwrap_or_default();
    Ok(serde_json::json!({
        "ending_rows": rows("manager_case_endings")?,
        "link_rows": rows("manager_case_links")?,
        "max_ending_rows": MAX_ENDING_ROWS,
        "max_link_rows": MAX_LINKS,
        "keep_days": KEEP_DAYS,
        "fill": {
            "state": if fill.done { "complete" } else { "counting" },
            "position": fill.at,
            "until": fill.until,
            "counted": fill.counted,
            "no_shape": fill.no_shape,
        },
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    fn queue() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        open(&conn, 0.0).unwrap();
        conn
    }

    const K: Kind<'static> = Kind { machine: "002", rule: "5402", shape: 77 };

    #[test]
    fn endings_are_counted_once_moved_when_decided_again_and_never_count_the_case_itself() {
        let conn = queue();
        for n in 0..5 {
            record(&conn, &format!("evt-{n}"), &K, "would_close_repeat_of_closed", true, 100).unwrap();
        }
        record(&conn, "evt-9", &K, STAYED_OPEN, true, 101).unwrap();
        // The same decision again counts nothing; a decision made again moves its count.
        assert!(!record(&conn, "evt-9", &K, STAYED_OPEN, true, 102).unwrap());
        record(&conn, "evt-4", &K, "would_close_unreviewed_after_a_day", true, 103).unwrap();
        record(&conn, "evt-x", &Kind { shape: 78, ..K }, STAYED_OPEN, true, 101).unwrap();
        let Read::Shown { history: h, would_close, .. } = read(&conn, &K, "evt-new", 110).unwrap() else { panic!() };
        assert_eq!(h.same_kind_here, 6);
        // Read as before (version 1); the five would-closes kept apart for version 2 (M8).
        assert_eq!((h.stayed_open, would_close), (1, 5));
        // The system's own would-closes are counted in the table but never shown to a model
        // (review 2026-11-27, decisions F2).
        assert!(h.would_close.is_empty());
        let by: Vec<(String, i64)> = conn
            .prepare("SELECT ending,sum(count) FROM manager_case_endings WHERE shape=77 AND ending LIKE 'would_close_%' GROUP BY ending ORDER BY ending")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(by, vec![("would_close_repeat_of_closed".into(), 4), ("would_close_unreviewed_after_a_day".into(), 1)]);
        // Read for one of those cases: its own ending is left out.
        let Read::Shown { history: h, would_close, .. } = read(&conn, &K, "evt-9", 110).unwrap() else { panic!() };
        assert_eq!((h.same_kind_here, h.stayed_open, would_close), (5, 0, 5));
        // Outside the 90 days nothing is counted.
        let Read::Shown { history: h, .. } = read(&conn, &K, "evt-new", 300).unwrap() else { panic!() };
        assert_eq!(h.same_kind_here, 0);
        assert_eq!(prune(&conn, 300).unwrap(), 0);
        assert_eq!(conn.query_row("SELECT count(*) FROM manager_case_endings", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
    }

    #[test]
    fn the_owner_s_sample_review_and_reopenings_count_for_linked_cases_of_the_same_shape() {
        let conn = queue();
        conn.execute_batch(
            "ATTACH DATABASE ':memory:' AS closings;\
             CREATE TABLE closings.auto_outcomes(seq INTEGER PRIMARY KEY, case_id TEXT, class TEXT, outcome TEXT, asset_id TEXT, \
             rule_id INTEGER, rule_code TEXT, day INTEGER, review TEXT, reopened_at INTEGER);\
             INSERT INTO closings.auto_outcomes VALUES(1,'evt-a','repeat_of_closed','would_close','002',5402,NULL,100,'agree',NULL),\
             (2,'evt-b','repeat_of_closed','would_close','002',5402,NULL,100,'disagree',NULL),\
             (3,'evt-c','repeat_of_closed','would_close','002',5402,NULL,100,NULL,105),\
             (4,'evt-d','repeat_of_closed','would_close','002',5402,NULL,100,'agree',NULL);",
        )
        .unwrap();
        for case in ["evt-a", "evt-b", "evt-c"] {
            record(&conn, case, &K, "would_close_repeat_of_closed", false, 100).unwrap();
        }
        // Another shape: not counted.
        record(&conn, "evt-d", &Kind { shape: 1, ..K }, "would_close_repeat_of_closed", false, 100).unwrap();
        conn.execute_batch(
            "CREATE TABLE manager_reviews(case_id TEXT PRIMARY KEY, record INTEGER, day INTEGER, disposition TEXT, \
             machine TEXT, rule TEXT, shape INTEGER);\
             INSERT INTO manager_reviews VALUES('evt-a',1,100,'expected_activity','002','5402',77),\
             ('evt-b',2,100,'needs_review','002','5402',77),('evt-me',3,100,'suspicious','002','5402',77),\
             ('evt-o',4,100,'suspicious','002','5402',78);",
        )
        .unwrap();
        let Read::Shown { history: h, .. } = read(&conn, &K, "evt-me", 110).unwrap() else { panic!() };
        assert_eq!((h.owner_agreed, h.owner_disagreed, h.reopened), (1, 1, 1));
        // The model's own earlier answers are never shown to it (review 2026-11-27, decisions F2).
        assert!(h.model.is_empty());
    }

    #[test]
    fn the_fill_puts_old_review_rows_to_a_shape_where_the_record_is_kept_and_continues_after_a_stop() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE manager_reviews(case_id TEXT PRIMARY KEY, record INTEGER, day INTEGER, disposition TEXT, \
             machine TEXT, rule TEXT, shape INTEGER);",
        )
        .unwrap();
        for n in 0..300 {
            conn.execute("INSERT INTO manager_reviews(case_id,record,day,disposition) VALUES(?1,?2,100,'needs_review')", params![
                format!("evt-{n}"),
                if n % 10 == 0 { None } else { Some(n) }
            ])
            .unwrap();
        }
        open(&conn, 1.0).unwrap();
        assert_eq!(read(&conn, &K, "x", 110).unwrap(), Read::Counting);
        let mut shape_of = |r: i64| -> Result<Option<(String, String, i64)>> { Ok((r % 2 == 1).then(|| ("002".into(), "5402".into(), 77))) };
        assert!(fill_step(&conn, &mut shape_of, 2.0).unwrap());
        let state = fill_state(&conn).unwrap().unwrap();
        assert_eq!((state.done, state.at), (false, FILL_PER_POLL));
        // A stop and a new start: the saved position is where it goes on.
        assert!(fill_step(&conn, &mut shape_of, 3.0).unwrap());
        assert!(!fill_step(&conn, &mut shape_of, 4.0).unwrap());
        let state = fill_state(&conn).unwrap().unwrap();
        assert!(state.done);
        assert_eq!(state.counted, 150);
        assert_eq!(state.no_shape, 150);
        let Read::Shown { history: h, .. } = read(&conn, &K, "x", 110).unwrap() else { panic!() };
        // Put to their shapes (counted above), and never shown to a model (decisions F2).
        assert!(h.model.is_empty());
        let shaped: i64 = conn.query_row("SELECT count(*) FROM manager_reviews WHERE shape=77", [], |r| r.get(0)).unwrap();
        assert_eq!(shaped, 150);
    }

    /// M8 with decisions K1 and K2 (2026-11-29): four histories, each as version 1 and version 2
    /// show it, as (same_kind_here, stayed_open, trial). Version 1 is the reading before M8;
    /// version 2 counts every would-close ending as stayed open, in a mixed history too; the
    /// would-close counts stay hidden in both.
    #[test]
    fn a_would_close_counts_as_stayed_open_in_version_2_only_in_every_kind_of_history() {
        use spud_ai::evidence_v2::InstructionVersion::{V1, V2};
        let shown = |conn: &Connection, case: &str| {
            let Read::Shown { history, trial, would_close } = read(conn, &K, case, 110).unwrap() else { panic!() };
            assert!(history.would_close.is_empty() && history.model.is_empty());
            let v1 = shown_in(history.clone(), would_close, V1);
            assert_eq!(v1, history, "version 1 is the reading itself");
            let v2 = shown_in(history, would_close, V2);
            assert!(v2.would_close.is_empty());
            ((v1.same_kind_here, v1.stayed_open, trial), (v2.same_kind_here, v2.stayed_open, trial))
        };
        // All trial: a would-close and a would-be case that stayed open.
        let conn = queue();
        record(&conn, "evt-a", &K, "would_close_repeat_of_closed", false, 100).unwrap();
        record(&conn, "evt-b", &K, STAYED_OPEN, true, 100).unwrap();
        assert_eq!(shown(&conn, "evt-new"), ((2, 1, true), (2, 2, true)), "all trial");
        // All real: two queue cases that stayed open; nothing to add.
        let conn = queue();
        record(&conn, "evt-c", &K, STAYED_OPEN, false, 100).unwrap();
        record(&conn, "evt-d", &K, STAYED_OPEN, false, 100).unwrap();
        assert_eq!(shown(&conn, "evt-new"), ((2, 2, false), (2, 2, false)), "all real");
        // Mixed: one real stayed-open and one would-close (the reviewer's example: before 2, 1).
        let conn = queue();
        record(&conn, "evt-r", &K, STAYED_OPEN, false, 100).unwrap();
        record(&conn, "evt-w", &K, "would_close_unreviewed_after_a_day", false, 100).unwrap();
        assert_eq!(shown(&conn, "evt-new"), ((2, 1, false), (2, 2, false)), "mixed");
        // The current case excluded: read for the would-close case, then for the real one.
        assert_eq!(shown(&conn, "evt-w"), ((1, 1, false), (1, 1, false)), "the would-close case itself not counted");
        assert_eq!(shown(&conn, "evt-r"), ((1, 0, true), (1, 1, true)), "the real case itself not counted");
    }

    #[test]
    fn endings_are_marked_trial_only_when_every_one_counted_is_a_trial_ending() {
        let conn = queue();
        // Nothing counted: not marked.
        let Read::Shown { trial, .. } = read(&conn, &K, "evt-new", 110).unwrap() else { panic!() };
        assert!(!trial, "no endings, nothing to mark");
        // Would-close decisions (never applied by this build) and a would-be case that stayed
        // open: every one a trial ending.
        record(&conn, "evt-a", &K, "would_close_repeat_of_closed", false, 100).unwrap();
        record(&conn, "evt-b", &K, STAYED_OPEN, true, 100).unwrap();
        let Read::Shown { history, trial, .. } = read(&conn, &K, "evt-new", 110).unwrap() else { panic!() };
        assert_eq!((history.same_kind_here, trial), (2, true));
        // A queue case that really stayed open: no longer all trial endings.
        record(&conn, "evt-c", &K, STAYED_OPEN, false, 101).unwrap();
        let Read::Shown { history, trial, .. } = read(&conn, &K, "evt-new", 110).unwrap() else { panic!() };
        assert_eq!((history.same_kind_here, trial), (3, false));
        // Read for that case itself, its own ending is not counted: all trial again.
        let Read::Shown { history, trial, .. } = read(&conn, &K, "evt-c", 110).unwrap() else { panic!() };
        assert_eq!((history.same_kind_here, trial), (2, true));
        // A real ending of another shape does not count here.
        record(&conn, "evt-d", &Kind { shape: 78, ..K }, STAYED_OPEN, false, 101).unwrap();
        let Read::Shown { trial, .. } = read(&conn, &K, "evt-c", 110).unwrap() else { panic!() };
        assert!(trial);
    }

    #[test]
    fn the_bounds_drop_the_oldest_days() {
        let conn = queue();
        for n in 0..30 {
            record(&conn, &format!("evt-{n}"), &Kind { shape: n, ..K }, STAYED_OPEN, false, 100 + n).unwrap();
        }
        assert_eq!(keep_within(&conn, 10, 12).unwrap(), 20 + 18);
        let oldest: i64 = conn.query_row("SELECT min(day) FROM manager_case_endings", [], |r| r.get(0)).unwrap();
        assert_eq!(oldest, 120);
    }
}
