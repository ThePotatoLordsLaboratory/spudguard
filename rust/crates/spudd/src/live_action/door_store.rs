//! What the harness door ([`crate::live_action::door`]) keeps in the hot queue (`shadow-queue.sqlite`,
//! beside line 3's own tables in [`crate::action_store`]).
//!
//! Created only when the site file has `[review.action] driver = "door"` and its
//! `[review.action.door]` section; without them nothing here exists, exactly as before.
//!
//! - `manager_loop_sessions`: one row per session the door handed out. Its case and the line 3
//!   round row it belongs to (`manager_action_rounds.seq`), opened and ended times, how it ended
//!   (`closed`, `gave_up:<reason>`, `refused:<code>`, `expired:<code>`, or
//!   `refused:manager_restarted`), its counters (calls, look-ups, proposals, undo requests,
//!   refusals, and the refusals by code), its wall time, the caller's kernel-given user id (when
//!   the session began through the socket; empty in-process), the driver's name and version and its model's name **as claimed** (never
//!   checked, never used for a decision), the document's fingerprint, the class it proposed, the
//!   action step's decision and the agreement, what an executor would report and the undo, and the
//!   closing statement and uncertainty lines **cleaned and masked** (untrusted, for the owner
//!   only). At most [`MAX_SESSION_ROWS`] rows (the oldest go first, counted).
//! - `manager_loop_calls`: one row per request: its time, the session and `seq` it named, the call,
//!   the SHA-256 of the request's bytes, the reply's code (`ok` or the refusal), whether the stored
//!   reply was given again, and typed members only: a look-up's tool, whether its machine was the
//!   case's, the SHA-256 of its result; a proposal's class and whether its target and undo matched
//!   the manager's. **Never a look-up's result, never free text.** At most [`MAX_CALL_ROWS`] rows
//!   (the oldest go first, counted).
//!
//! Every value is bounded (codes, digests, labels of at most 64 characters, the statement at most
//! 400 characters and 8 lines of at most 200), so the bytes are bounded by the rows. Both tables
//! are kept [`crate::action_store::KEEP_DAYS`] days and pruned with line 3's. The day's counts go
//! into line 3's `manager_action_round_days` under `loop.*` names.
//!
//! Nothing here is read by the closing step, the action step or the reviewer.
use crate::{Result, front_store::CLOCK_SLACK_SECONDS};
use spud_store::rusqlite::{Connection, params};

/// Sessions kept, at most: 35 days at 14 a day (the default `max_rounds_per_day` is 6). Past
/// it the oldest go first, counted (`manager_queue_evicted`); the hot queue's plan has room for
/// no more.
pub const MAX_SESSION_ROWS: i64 = 512;
/// Calls kept, at most: eight a session on average. Past it the oldest go first, counted.
pub const MAX_CALL_ROWS: i64 = 4_096;
/// Largest `refusal_codes` kept: the session's refusals by code as one JSON object.
pub const MAX_REFUSAL_CODES_BYTES: usize = 320;
/// Largest `uncertainty_untrusted` kept: 8 cleaned lines of at most 200 characters, as one JSON
/// array.
pub const MAX_UNCERTAINTY_BYTES: usize = 8 * (spud_ai::door::wire::UNCERTAINTY_LINE_MAX + 3) + 2;

pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS manager_loop_sessions(seq INTEGER PRIMARY KEY, \
     session TEXT NOT NULL, case_id TEXT NOT NULL, round_seq INTEGER, day INTEGER NOT NULL, \
     opened_at REAL NOT NULL, ended_at REAL, end_code TEXT, calls INTEGER NOT NULL DEFAULT 0, \
     looks INTEGER NOT NULL DEFAULT 0, proposals INTEGER NOT NULL DEFAULT 0, undos INTEGER NOT NULL DEFAULT 0, \
     refusals INTEGER NOT NULL DEFAULT 0, refusal_codes TEXT, wall_ms INTEGER, peer_uid INTEGER, \
     driver_claimed TEXT, driver_version_claimed TEXT, model_claimed TEXT, fingerprint TEXT, class TEXT, \
     decision TEXT, agreement TEXT, executor TEXT, undo TEXT, statement_untrusted TEXT, \
     uncertainty_untrusted TEXT, words_cut INTEGER);\
     CREATE TABLE IF NOT EXISTS manager_loop_calls(seq INTEGER PRIMARY KEY, day INTEGER NOT NULL, at REAL NOT NULL, \
     session TEXT, call_seq INTEGER, call TEXT, request_sha256 TEXT NOT NULL, reply TEXT NOT NULL, \
     replayed INTEGER NOT NULL, tool TEXT, device_matched INTEGER, result_sha256 TEXT, class TEXT, \
     target_match TEXT, undo_match TEXT);";

/// Create the tables. Idempotent.
pub(crate) fn prepare(conn: &Connection) -> Result<()> {
    conn.execute_batch(SCHEMA)?;
    Ok(())
}

/// Once a day: drop sessions and calls older than [`crate::action_store::KEEP_DAYS`].
pub(crate) fn prune(conn: &Connection, now: f64) -> Result<()> {
    let keep = crate::action_store::day_of(now).saturating_sub(crate::action_store::KEEP_DAYS);
    conn.execute("DELETE FROM manager_loop_sessions WHERE day<?1", [keep])?;
    conn.execute("DELETE FROM manager_loop_calls WHERE day<?1", [keep])?;
    Ok(())
}

/// Write down a session the door handed out, in the caller's transaction: its row (the oldest
/// row past [`MAX_SESSION_ROWS`] goes, counted). Returns the row's number.
#[allow(clippy::too_many_arguments)]
pub(crate) fn open_session(
    conn: &Connection,
    session: &str,
    case_id: &str,
    round_seq: i64,
    now: f64,
    claims: Option<&spud_ai::door::Claims>,
    fingerprint: &str,
    peer_uid: Option<u32>,
) -> Result<i64> {
    conn.execute(
        "INSERT INTO manager_loop_sessions(session,case_id,round_seq,day,opened_at,driver_claimed,driver_version_claimed,\
         model_claimed,fingerprint,peer_uid) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        params![
            session,
            case_id,
            round_seq,
            crate::action_store::day_of(now),
            now,
            claims.map(|c| c.driver.as_str()),
            claims.map(|c| c.driver_version.as_str()),
            claims.map(|c| c.model_claimed.as_str()),
            fingerprint,
            peer_uid,
        ],
    )?;
    let row = conn.last_insert_rowid();
    crate::queue_budget::trim_rows(conn, "manager_loop_sessions", "manager_loop_sessions", row, MAX_SESSION_ROWS)?;
    Ok(row)
}

/// One call's row: typed members and digests only.
#[derive(Clone, Debug, Default)]
pub(crate) struct CallRow<'a> {
    pub at: f64,
    pub session: Option<&'a str>,
    pub call_seq: Option<u64>,
    pub call: Option<&'static str>,
    pub request_sha256: &'a str,
    pub reply: &'static str,
    pub replayed: bool,
    pub tool: Option<&'a str>,
    pub device_matched: Option<bool>,
    pub result_sha256: Option<&'a str>,
    pub class: Option<&'a str>,
    pub target_match: Option<&'static str>,
    pub undo_match: Option<&'static str>,
}

/// Write down one call, in the caller's transaction (the oldest row past [`MAX_CALL_ROWS`] goes,
/// counted). Text that is not a code or a digest is never kept: a look-up's tool and a proposal's
/// class are kept only as the codes they are, or `other`.
pub(crate) fn record_call(conn: &Connection, row: &CallRow<'_>) -> Result<()> {
    let code = |c: Option<&str>| c.map(|c| if is_code(c) { c.to_owned() } else { "other".to_owned() });
    conn.execute(
        "INSERT INTO manager_loop_calls(day,at,session,call_seq,call,request_sha256,reply,replayed,tool,device_matched,\
         result_sha256,class,target_match,undo_match) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
        params![
            crate::action_store::day_of(row.at),
            row.at,
            row.session,
            row.call_seq.map(|s| i64::try_from(s).unwrap_or(i64::MAX)),
            row.call,
            row.request_sha256,
            row.reply,
            row.replayed,
            code(row.tool),
            row.device_matched,
            row.result_sha256,
            code(row.class),
            row.target_match,
            row.undo_match,
        ],
    )?;
    let last = conn.last_insert_rowid();
    crate::queue_budget::trim_rows(conn, "manager_loop_calls", "manager_loop_calls", last, MAX_CALL_ROWS)?;
    Ok(())
}

/// 1 to 64 of `a-z 0-9 _`: a code that may be kept as it is.
fn is_code(c: &str) -> bool {
    (1..=64).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// How a session ended and what it came to, for its row.
#[derive(Clone, Debug)]
pub(crate) struct SessionEnd<'a> {
    pub ended_at: f64,
    pub end_code: &'a str,
    pub calls: u32,
    pub looks: u32,
    pub proposals: u32,
    pub undos: u32,
    pub refusals: &'a std::collections::BTreeMap<&'static str, u32>,
    pub wall_ms: i64,
    pub claims: Option<&'a spud_ai::door::Claims>,
    pub class: Option<&'a str>,
    pub decision: Option<&'a str>,
    pub agreement: Option<&'a str>,
    pub executor: Option<&'a str>,
    pub undo: Option<&'a str>,
    /// The closing statement and uncertainty lines, already cleaned and masked.
    pub statement: Option<&'a str>,
    pub uncertainty: &'a [String],
    pub words_cut: bool,
}

/// Write down how a session ended, in the caller's transaction. The refusals by code are kept as
/// one object of at most [`MAX_REFUSAL_CODES_BYTES`] (codes past it are counted in `refusals`
/// only); the uncertainty lines as one array of at most [`MAX_UNCERTAINTY_BYTES`].
pub(crate) fn end_session(conn: &Connection, row: i64, end: &SessionEnd<'_>) -> Result<()> {
    let mut codes = serde_json::Map::new();
    for (code, n) in end.refusals {
        let mut next = codes.clone();
        next.insert((*code).to_owned(), (*n).into());
        if serde_json::Value::Object(next.clone()).to_string().len() > MAX_REFUSAL_CODES_BYTES {
            break;
        }
        codes = next;
    }
    let refusals: u64 = end.refusals.values().map(|n| u64::from(*n)).sum();
    let mut lines: Vec<&str> = Vec::new();
    for line in end.uncertainty {
        lines.push(line);
        if serde_json::to_string(&lines).map_or(usize::MAX, |t| t.len()) > MAX_UNCERTAINTY_BYTES {
            lines.pop();
            break;
        }
    }
    let uncertainty = (!lines.is_empty()).then(|| serde_json::to_string(&lines).unwrap_or_default());
    let statement = end.statement.map(|s| s.chars().take(spud_ai::door::wire::STATEMENT_MAX).collect::<String>());
    conn.execute(
        "UPDATE manager_loop_sessions SET ended_at=?2,end_code=?3,calls=?4,looks=?5,proposals=?6,undos=?7,refusals=?8,\
         refusal_codes=?9,wall_ms=?10,driver_claimed=coalesce(?11,driver_claimed),\
         driver_version_claimed=coalesce(?12,driver_version_claimed),model_claimed=coalesce(?13,model_claimed),\
         class=?14,decision=?15,agreement=?16,executor=?17,undo=?18,statement_untrusted=?19,uncertainty_untrusted=?20,\
         words_cut=?21 WHERE seq=?1 AND ended_at IS NULL",
        params![
            row,
            end.ended_at,
            end.end_code,
            end.calls,
            end.looks,
            end.proposals,
            end.undos,
            i64::try_from(refusals).unwrap_or(i64::MAX),
            (!codes.is_empty()).then(|| serde_json::Value::Object(codes).to_string()),
            end.wall_ms,
            end.claims.map(|c| c.driver.as_str()),
            end.claims.map(|c| c.driver_version.as_str()),
            end.claims.map(|c| c.model_claimed.as_str()),
            end.class,
            end.decision,
            end.agreement,
            end.executor,
            end.undo,
            statement,
            uncertainty,
            end.words_cut,
        ],
    )?;
    Ok(())
}

/// Sessions without an end (the manager stopped while they were open): row and round numbers.
pub(crate) fn unended(conn: &Connection) -> Result<Vec<(i64, Option<i64>, f64)>> {
    let mut statement =
        conn.prepare("SELECT seq,round_seq,opened_at FROM manager_loop_sessions WHERE ended_at IS NULL ORDER BY seq LIMIT 64")?;
    let rows = statement.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Sessions opened in the hour before `now`. One dated further ahead of it than
/// [`CLOCK_SLACK_SECONDS`] was opened by a clock since corrected: it uses none of the hour's.
pub(crate) fn sessions_last_hour(conn: &Connection, now: f64) -> Result<u32> {
    let n: i64 = conn.query_row(
        "SELECT count(*) FROM manager_loop_sessions WHERE opened_at BETWEEN ?1 AND ?2",
        [now - 3600.0, now + CLOCK_SLACK_SECONDS],
        |r| r.get(0),
    )?;
    Ok(u32::try_from(n).unwrap_or(u32::MAX))
}

/// The last session's opening time, when there was one.
pub(crate) fn last_session_at(conn: &Connection) -> Result<Option<f64>> {
    Ok(conn.query_row("SELECT max(opened_at) FROM manager_loop_sessions", [], |r| r.get(0))?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const T: f64 = 1_794_560_400.0;

    #[test]
    fn sessions_and_calls_are_kept_35_days_and_pruned() {
        let conn = Connection::open_in_memory().unwrap();
        prepare(&conn).unwrap();
        prepare(&conn).unwrap();
        let day = crate::action_store::day_of(T);
        for (n, d) in [(1, day - 36), (2, day - 35), (3, day)] {
            conn.execute(
                "INSERT INTO manager_loop_sessions(session,case_id,day,opened_at) VALUES(?1,'evt-1',?2,?3)",
                spud_store::rusqlite::params![format!("loop-{n:08}"), d, T - 86_400.0 * (day - d) as f64],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO manager_loop_calls(day,at,request_sha256,reply,replayed) VALUES(?1,?2,'x','ok',0)",
                spud_store::rusqlite::params![d, T],
            )
            .unwrap();
        }
        prune(&conn, T).unwrap();
        let rows = |t: &str| conn.query_row(&format!("SELECT count(*) FROM {t}"), [], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!((rows("manager_loop_sessions"), rows("manager_loop_calls")), (2, 2), "the day 36 days back goes");
        assert_eq!(sessions_last_hour(&conn, T).unwrap(), 1);
        assert_eq!(last_session_at(&conn).unwrap(), Some(T));
    }

    /// Sessions a clock since set back dated ahead leave the hour's limit to the others.
    #[test]
    fn sessions_dated_far_ahead_use_none_of_the_hour() {
        let conn = Connection::open_in_memory().unwrap();
        prepare(&conn).unwrap();
        for at in [T - 3601.0, T, T + CLOCK_SLACK_SECONDS, T + 86_400.0] {
            conn.execute("INSERT INTO manager_loop_sessions(session,case_id,day,opened_at) VALUES('loop-1','evt-1',1,?1)", [at]).unwrap();
        }
        assert_eq!(sessions_last_hour(&conn, T).unwrap(), 2);
    }
}
