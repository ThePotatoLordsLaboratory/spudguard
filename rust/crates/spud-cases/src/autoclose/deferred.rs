//! Deferred decisions: cases that could not be decided yet only because they are not old
//! enough for the class "unreviewed after a day", kept in the ledger file with their facts
//! and decided when they are due.
//!
//! One row per case (table `deferred_decisions`, ledger schema version 2): the case id, when
//! it is due (opened plus the policy's wait), when it was put, and its facts in their stored
//! form ([`super::stored`]). The manager puts a row in the same transaction as the case's own
//! change ([`put_deferred`], only for a decision [`deferrable`] accepts), and later takes the
//! rows that are due ([`take_due`]) and decides each with [`decide_due`], in a transaction of
//! its own on the work queue's connection (ledger attached).
//!
//! What keeps this from ever closing what it should not:
//! - The table is bounded at [`MAX_DEFERRED`] rows. When it is full, the oldest row is
//!   removed and counted (`evicted`), and its case is remembered so that a later put of the
//!   same case is refused: an evicted case is never decided here, so never recorded as "would
//!   close". The memory of evicted cases is itself bounded at [`MAX_EVICTED_KEPT`] (oldest
//!   forgotten first).
//! - [`decide_due`] decides with the full decision ([`decide()`](super::decide::decide)), never a shortcut, and
//!   first refreshes what may have changed since the row was put: whether the case was
//!   reopened, and the earlier case it may follow (looked up again in the ledger for the
//!   repeat class's mode in force). If a case on the same machine, rule and addresses was
//!   disputed (reopened, or a check disagreed) in the meantime, or the earlier case stored
//!   with the facts was, the case stays open and nothing is recorded.
//! - Stored facts that cannot be read back exactly (bad digest, unknown format) are never
//!   guessed at: the row is removed, counted (`unreadable`), and nothing is recorded.
//! - A row decided twice (after a crash, or put again) records nothing twice: ledger rows are
//!   unique per case and outcome, and a put for a case the ledger already holds is refused.
//!
//! Every write takes the connection of a transaction the caller already holds and refuses a
//! connection in autocommit mode; nothing here commits.

use super::ClosingClass;
use super::decide::{Decision, StayReason, Unmet, decide};
use super::facts::CaseFacts;
use super::ledger::{self, Applied, Loc};
use super::policy::{ClassBoard, Policy};
use crate::error::Result;
use crate::sql::reject;
use rusqlite::{Connection, OptionalExtension, params};
use spud_proto::types::Timestamp;

/// Most rows kept in the deferred table.
pub const MAX_DEFERRED: u64 = 50_000;
/// Most evicted case ids remembered (so a later put of one is refused).
pub const MAX_EVICTED_KEPT: u64 = 50_000;
/// Most rows [`take_due`] returns at once.
pub const MAX_TAKE: usize = 1_000;

fn in_tx(conn: &Connection) -> Result<()> {
    if conn.is_autocommit() { Err(reject("ledger_needs_transaction")) } else { Ok(()) }
}

fn p(loc: Loc) -> &'static str {
    match loc {
        Loc::Main => "main.",
        Loc::Attached => "closings.",
    }
}

fn bump(tx: &Connection, loc: Loc, name: &str) -> Result<()> {
    tx.execute(
        &format!(
            "INSERT INTO {}deferred_counts(name,value) VALUES(?1,1) ON CONFLICT(name) DO UPDATE SET value=value+1",
            p(loc)
        ),
        [name],
    )?;
    Ok(())
}

/// True when a decision kept the case open only because it is not old enough yet for the
/// class "unreviewed after a day": no never-list kind, no class matched, and that class's
/// reason is [`Unmet::NotOldEnough`]. Only such a case may be deferred.
pub fn deferrable(d: &Decision) -> bool {
    match d {
        Decision::StaysOpen(s) => {
            s.reason == StayReason::NoClassMatched
                && s.never.is_empty()
                && s.unmet.iter().any(|(c, u)| *c == ClosingClass::UnreviewedAfterADay && *u == Unmet::NotOldEnough)
        }
        _ => false,
    }
}

/// What [`put_deferred`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Put {
    /// A new row. If the table was full, `evicted` is the case whose row was removed to make
    /// room (counted, and never decided here).
    New {
        /// The row.
        seq: i64,
        /// When it is due, whole seconds.
        due_at: i64,
        /// The case removed to make room, if any.
        evicted: Option<String>,
    },
    /// The case already had a row; nothing was written.
    Already {
        /// The existing row.
        seq: i64,
    },
    /// Refused, nothing written: the case was evicted earlier and is not taken back.
    WasEvicted,
    /// Refused, nothing written: the ledger already holds an outcome for this case.
    AlreadyDecided,
}

/// Defer one case: in the caller's transaction, after [`decide()`](super::decide::decide) answered with a
/// decision [`deferrable`] accepts. Due at the case's opening time (whole seconds) plus the
/// policy's wait for unreviewed cases. Idempotent per case.
pub fn put_deferred(tx: &Connection, loc: Loc, facts: &CaseFacts, policy: &Policy, now: Timestamp) -> Result<Put> {
    put_bounded(tx, loc, facts, policy, now, MAX_DEFERRED, MAX_EVICTED_KEPT)
}

pub(crate) fn put_bounded(
    tx: &Connection,
    loc: Loc,
    facts: &CaseFacts,
    policy: &Policy,
    now: Timestamp,
    bound: u64,
    evicted_bound: u64,
) -> Result<Put> {
    in_tx(tx)?;
    let p = p(loc);
    let case_id = facts.case_id.as_str();
    let existing: Option<i64> = tx
        .query_row(&format!("SELECT seq FROM {p}deferred_decisions WHERE case_id=?1"), [case_id], |r| r.get(0))
        .optional()?;
    if let Some(seq) = existing {
        return Ok(Put::Already { seq });
    }
    let evicted_before: Option<i64> = tx
        .query_row(&format!("SELECT seq FROM {p}deferred_evicted WHERE case_id=?1"), [case_id], |r| r.get(0))
        .optional()?;
    if evicted_before.is_some() {
        bump(tx, loc, "refused_evicted")?;
        return Ok(Put::WasEvicted);
    }
    let decided: i64 =
        tx.query_row(&format!("SELECT count(*) FROM {p}auto_outcomes WHERE case_id=?1"), [case_id], |r| r.get(0))?;
    if decided > 0 {
        return Ok(Put::AlreadyDecided);
    }
    let stored = facts.to_stored()?;
    let now_secs = now.as_secs_floor();
    let due_at = facts.opened_at.as_secs_floor().saturating_add(policy.unreviewed_after_secs);
    let mut evicted = None;
    if count_deferred(tx, loc)? >= bound {
        let oldest: Option<(i64, String)> = tx
            .query_row(&format!("SELECT seq,case_id FROM {p}deferred_decisions ORDER BY seq LIMIT 1"), [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        if let Some((seq, old_case)) = oldest {
            tx.execute(&format!("DELETE FROM {p}deferred_decisions WHERE seq=?1"), [seq])?;
            let kept: i64 = tx.query_row(&format!("SELECT count(*) FROM {p}deferred_evicted"), [], |r| r.get(0))?;
            if u64::try_from(kept).unwrap_or(0) >= evicted_bound {
                tx.execute(
                    &format!(
                        "DELETE FROM {p}deferred_evicted WHERE seq=(SELECT seq FROM {p}deferred_evicted ORDER BY seq LIMIT 1)"
                    ),
                    [],
                )?;
            }
            tx.execute(
                &format!("INSERT OR IGNORE INTO {p}deferred_evicted(case_id,evicted_at) VALUES(?1,?2)"),
                params![old_case, now_secs],
            )?;
            bump(tx, loc, "evicted")?;
            evicted = Some(old_case);
        }
    }
    tx.execute(
        &format!("INSERT INTO {p}deferred_decisions(case_id,due_at,put_at,facts) VALUES(?1,?2,?3,?4)"),
        params![case_id, due_at, now_secs, stored],
    )?;
    Ok(Put::New { seq: tx.last_insert_rowid(), due_at, evicted })
}

/// One deferred row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeferredRow {
    /// Row number (put order).
    pub seq: i64,
    /// The case.
    pub case_id: String,
    /// When it is due, whole seconds.
    pub due_at: i64,
    /// When it was put, whole seconds.
    pub put_at: i64,
    /// The facts in their stored form.
    pub stored: String,
}

impl DeferredRow {
    /// The facts read back strictly ([`super::stored::decode`]).
    pub fn facts(&self) -> Result<CaseFacts> {
        CaseFacts::from_stored(&self.stored)
    }
}

const ROW: &str = "seq,case_id,due_at,put_at,facts";

fn read(r: &rusqlite::Row<'_>) -> rusqlite::Result<DeferredRow> {
    Ok(DeferredRow { seq: r.get(0)?, case_id: r.get(1)?, due_at: r.get(2)?, put_at: r.get(3)?, stored: r.get(4)? })
}

/// The rows due at `now` (due time at or before it), earliest due first, at most `limit`
/// (1 to [`MAX_TAKE`]). Reads only: a row stays until [`decide_due`] or [`remove_deferred`]
/// removes it.
pub fn take_due(conn: &Connection, loc: Loc, now: Timestamp, limit: usize) -> Result<Vec<DeferredRow>> {
    if !(1..=MAX_TAKE).contains(&limit) {
        return Err(reject("deferred_take_limit"));
    }
    let sql = format!("SELECT {ROW} FROM {}deferred_decisions WHERE due_at<=?1 ORDER BY due_at,seq LIMIT ?2", p(loc));
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![now.as_secs_floor(), limit as i64], read)?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// The row of one case, if any.
pub fn deferred_row(conn: &Connection, loc: Loc, case_id: &str) -> Result<Option<DeferredRow>> {
    let sql = format!("SELECT {ROW} FROM {}deferred_decisions WHERE case_id=?1", p(loc));
    Ok(conn.query_row(&sql, [case_id], read).optional()?)
}

/// Remove the row of one case (for example when the owner answered the case first). True if
/// there was one.
pub fn remove_deferred(tx: &Connection, loc: Loc, case_id: &str) -> Result<bool> {
    in_tx(tx)?;
    Ok(tx.execute(&format!("DELETE FROM {}deferred_decisions WHERE case_id=?1", p(loc)), [case_id])? > 0)
}

/// Rows in the table.
pub fn count_deferred(conn: &Connection, loc: Loc) -> Result<u64> {
    let n: i64 = conn.query_row(&format!("SELECT count(*) FROM {}deferred_decisions", p(loc)), [], |r| r.get(0))?;
    Ok(u64::try_from(n).unwrap_or(0))
}

/// Counts for the health record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeferredStats {
    /// Rows waiting.
    pub rows: u64,
    /// Rows removed because the table was full (ever).
    pub evicted: u64,
    /// Puts refused because the case had been evicted.
    pub refused_evicted: u64,
    /// Rows removed because their facts could not be read back.
    pub unreadable: u64,
    /// Rows kept open because an earlier case like it was disputed.
    pub held_earlier_disputed: u64,
}

/// Counts for the health record.
pub fn deferred_stats(conn: &Connection, loc: Loc) -> Result<DeferredStats> {
    let get = |name: &str| -> Result<u64> {
        let v: Option<i64> = conn
            .query_row(&format!("SELECT value FROM {}deferred_counts WHERE name=?1", p(loc)), [name], |r| r.get(0))
            .optional()?;
        Ok(u64::try_from(v.unwrap_or(0)).unwrap_or(0))
    };
    Ok(DeferredStats {
        rows: count_deferred(conn, loc)?,
        evicted: get("evicted")?,
        refused_evicted: get("refused_evicted")?,
        unreadable: get("unreadable")?,
        held_earlier_disputed: get("held_earlier_disputed")?,
    })
}

/// Check every deferred row's facts read back exactly (for a backup check). Returns the
/// number of rows; the first unreadable row is refused with its reason.
pub fn verify_deferred(conn: &Connection, loc: Loc) -> Result<u64> {
    let sql = format!("SELECT {ROW} FROM {}deferred_decisions ORDER BY seq", p(loc));
    let mut stmt = conn.prepare(&sql)?;
    let mut q = stmt.query([])?;
    let mut n = 0_u64;
    while let Some(r) = q.next()? {
        read(r)?.facts()?;
        n += 1;
    }
    Ok(n)
}

/// What [`decide_due`] did.
#[derive(Clone, Debug, PartialEq)]
pub enum Due {
    /// Decided and applied through the ledger; the row is removed. `applied` says what was
    /// written (a would-close row, a closing, or nothing for a case that stays open).
    Decided {
        /// The decision.
        decision: Box<Decision>,
        /// What [`ledger::apply`] did.
        applied: Applied,
    },
    /// Not due yet; nothing changed.
    NotDue,
    /// Still not old enough under the policy in force (its wait was lengthened); the row
    /// stays with its new due time.
    Postponed {
        /// New due time, whole seconds.
        due_at: i64,
    },
    /// The row is no longer there (decided, removed or evicted since it was taken), or
    /// differs from the one taken; nothing changed.
    Gone,
    /// The stored facts could not be read back; the row is removed and counted, nothing
    /// recorded.
    Unreadable,
    /// A case on the same machine, rule and addresses was disputed, or the earlier case stored
    /// with the facts was; the case stays open, the row is removed and counted, nothing
    /// recorded.
    HeldEarlierDisputed {
        /// The disputed case.
        earlier_case_id: String,
    },
    /// A live class would close it but the case is no longer open in the work queue, or the
    /// ledger already holds its closing; nothing recorded, the row is removed.
    CaseNotOpen,
}

fn disputed(conn: &Connection, case_id: &str) -> Result<bool> {
    ledger::was_reopened(conn, Loc::Attached, case_id)
}

/// A disputed ledger row of another case on the same machine, rule and addresses, decided
/// no earlier than one repeat window before this case was opened. There is no upper bound: a
/// row dated later than now was decided before the clock was set back, and its dispute counts.
fn disputed_like(conn: &Connection, f: &CaseFacts, policy: &Policy) -> Result<Option<String>> {
    let Some(asset) = f.machine.asset_id() else { return Ok(None) };
    let from = f.opened_at.as_secs_floor().saturating_sub(policy.repeat_window_secs);
    let sql = "SELECT case_id FROM closings.auto_outcomes WHERE asset_id=?1 AND rule_id=?2 AND rule_code IS ?3 \
               AND address_key=?4 AND case_id<>?5 AND decided_at>=?6 \
               AND (reopened_at IS NOT NULL OR review='disagree') ORDER BY seq LIMIT 1";
    Ok(conn
        .query_row(
            sql,
            params![asset, i64::from(f.rule.id()), f.rule.code(), f.addresses.key(), f.case_id.as_str(), from],
            |r| r.get(0),
        )
        .optional()?)
}

/// Decide one due row with the board and time given, and apply the answer through the ledger
/// in the caller's transaction on the work queue's connection (ledger attached). The row is
/// re-read first, so a stale copy changes nothing. Before deciding, the facts are refreshed:
/// `reopened_before` from the ledger, and the earlier case to follow looked up again with
/// [`ledger::find_anchor_in_mode`] for the repeat class's mode in force (when none is found,
/// the stored earlier case is kept, marked disputed if the ledger says so). `board` is the
/// caller's, as for [`decide()`](super::decide::decide) (its `cases_today` counting this case).
pub fn decide_due(tx: &Connection, row: &DeferredRow, policy: &Policy, board: &ClassBoard, now: Timestamp) -> Result<Due> {
    in_tx(tx)?;
    let current = deferred_row(tx, Loc::Attached, &row.case_id)?;
    if current.as_ref() != Some(row) {
        return Ok(Due::Gone);
    }
    let now_secs = now.as_secs_floor();
    if row.due_at > now_secs {
        return Ok(Due::NotDue);
    }
    let Ok(mut f) = row.facts() else {
        tx.execute("DELETE FROM closings.deferred_decisions WHERE seq=?1", [row.seq])?;
        bump(tx, Loc::Attached, "unreadable")?;
        return Ok(Due::Unreadable);
    };
    if f.case_id.as_str() != row.case_id {
        // Facts of another case under this case's id: never decided.
        tx.execute("DELETE FROM closings.deferred_decisions WHERE seq=?1", [row.seq])?;
        bump(tx, Loc::Attached, "unreadable")?;
        return Ok(Due::Unreadable);
    }
    let held = |tx: &Connection, earlier: String| -> Result<Due> {
        tx.execute("DELETE FROM closings.deferred_decisions WHERE seq=?1", [row.seq])?;
        bump(tx, Loc::Attached, "held_earlier_disputed")?;
        Ok(Due::HeldEarlierDisputed { earlier_case_id: earlier })
    };
    if let Some(a) = &f.anchor
        && (a.reopened_or_disagreed || disputed(tx, a.case_id.as_str())?)
    {
        return held(tx, a.case_id.as_str().to_owned());
    }
    if let Some(earlier) = disputed_like(tx, &f, policy)? {
        return held(tx, earlier);
    }
    f.reopened_before = f.reopened_before || disputed(tx, f.case_id.as_str())?;
    if let Some(asset) = f.machine.asset_id() {
        let mode = board.mode(policy, ClosingClass::RepeatOfClosed);
        let fresh = ledger::find_anchor_in_mode(
            tx,
            Loc::Attached,
            asset,
            &f.rule,
            &f.addresses.key(),
            now,
            policy.repeat_window_secs,
            mode,
        )?;
        if fresh.is_some() {
            f.anchor = fresh;
        }
    }
    let decision = decide(&f, policy, board, now);
    if deferrable(&decision) {
        let due_at = f.opened_at.as_secs_floor().saturating_add(policy.unreviewed_after_secs);
        if due_at > now_secs {
            tx.execute("UPDATE closings.deferred_decisions SET due_at=?1 WHERE seq=?2", params![due_at, row.seq])?;
            return Ok(Due::Postponed { due_at });
        }
    }
    let applied = match ledger::apply(tx, &decision, None) {
        Ok(a) => a,
        // `close_case` leaves no row behind when the case is not open, and writes nothing when
        // the ledger already holds its closing.
        Err(e) if matches!(e.code(), "case_not_open" | "case_already_closed_automatically") => {
            tx.execute("DELETE FROM closings.deferred_decisions WHERE seq=?1", [row.seq])?;
            return Ok(Due::CaseNotOpen);
        }
        Err(e) => return Err(e),
    };
    tx.execute("DELETE FROM closings.deferred_decisions WHERE seq=?1", [row.seq])?;
    Ok(Due::Decided { decision: Box::new(decision), applied })
}
