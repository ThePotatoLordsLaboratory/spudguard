//! What line 1, the front line ([`crate::live_front`]), keeps in the hot queue
//! (`shadow-queue.sqlite`, beside the reviewer's tables of [`crate::review_store`], which stay
//! exactly as they are).
//!
//! Created only when the site file has `[review.front]` and line 1 can work; without the table
//! nothing here exists and nothing is written, exactly as before.
//!
//! - `manager_front_waiting`: cases the closing step has decided, waiting for line 1. Written by
//!   the closing step in its own savepoint ([`offer`]): a case the rules alone would close, or
//!   of a kind line 1 is not shown, is kept as a small row with that code and no body (line 1
//!   records it as not asked on its next pass); any other case is kept with the exact event, its
//!   record facts and the number of the record that names it, to be asked about. At most
//!   [`MAX_WAITING`] cases wait with a body, and their events take at most [`MAX_WAITING_BYTES`]:
//!   when more come, the oldest is dropped to a row of code `budget` (line 1 could not keep up
//!   within its rate). A case waiting longer than [`WAIT_MAX_SECONDS`] is dropped the same way.
//!   At most [`MAX_WAITING_ROWS`] rows in all: past it the oldest rows with a code go (counted in
//!   `manager_queue_evicted`, [`crate::queue_budget`]).
//! - `manager_front_answers`: one row per case and evidence fingerprint: line 1's answer (every
//!   probability and confidence of both questions, the outcome and reason code, the model, the
//!   thresholds version, the evidence version and fingerprint, the seconds), or the code it was
//!   not asked or was refused under. No model text exists to keep. Kept [`KEEP_DAYS`] days, as
//!   `manager_reviews`, and at most [`MAX_ROWS`] rows (the oldest go first, counted).
//! - `manager_front_sent`: the exact evidence document line 1 was shown (canonical JSON, at most
//!   [`crate::review_store::MAX_SENT_BYTES`]), one row per case and fingerprint, kept only for a
//!   case that has no line 2 document (`manager_review_sent`; keeping one there removes this
//!   case's rows here), so that the console's case page
//!   can show what the front line saw. Written in the transaction that records the answer or the
//!   refusal ([`keep_sent`]); `manager_front_answers` is unchanged. Kept [`KEEP_DAYS`] days, at
//!   most [`MAX_SENT_ROWS`] rows and [`MAX_SENT_PAYLOAD`] bytes of documents (the oldest go
//!   first, counted).
//! - `manager_front_calls`: one row per call started, kept an hour: the hourly budget is counted
//!   from it, so a restart grants no fresh budget. Line 1's budget is its own; it never takes a
//!   place in the reviewer's `live_review_calls`.
//! - `manager_front_days`: counts per UTC day, kept [`KEEP_DAYS`] days.
//! - `manager_front_state`: one row: failures in a row and standing back until.
//!
//! Everything else reads these tables only ([`case_front`], [`day_counts`], [`brief_counts`]).
use crate::Result;
use spud_proto::{Map, Value};
use spud_store::rusqlite::{Connection, OptionalExtension, params};
use std::collections::BTreeMap;

/// Days of answers and day counts kept (as `manager_reviews`).
pub const KEEP_DAYS: i64 = crate::review_store::KEEP_DAYS;
/// Cases waiting with their event to be asked about, at most.
pub const MAX_WAITING: i64 = 1024;
/// Rows of answers kept, at most: the hot queue's budget ([`crate::queue_budget`]). The readers
/// need a day or two: whether a waiting case was asked already (a case waits a day at most),
/// the console's case page, and the daily brief's middle answer time of the day before (a day's
/// count is kept apart, in `manager_front_days`).
pub const MAX_ROWS: i64 = 24_576;
/// Rows waiting at most, with a body or with a code.
pub const MAX_WAITING_ROWS: i64 = 4_096;
/// Bytes of the events of the cases waiting with a body, at most.
pub const MAX_WAITING_BYTES: i64 = crate::queue_budget::WAITING_PAYLOAD_BYTES;
/// Seconds a case may wait to be asked about.
pub const WAIT_MAX_SECONDS: f64 = 86_400.0;
/// How far ahead of now a stored time may be and still be kept to: a small step of the clock
/// back. One further ahead was written by a clock since corrected.
pub(crate) const CLOCK_SLACK_SECONDS: f64 = 300.0;

/// When a line that stands back for at most `longest` seconds may ask again, from the stored
/// `until`: one further ahead was stored by a clock since corrected, and no longer holds.
pub(crate) fn stand_back_until(until: f64, now: f64, longest: f64) -> f64 {
    if until > now + longest + CLOCK_SLACK_SECONDS { now } else { until }
}
/// Documents line 1 was shown, kept at most (for the console's case page and the owner's
/// checks, which read the newest about a case).
pub const MAX_SENT_ROWS: i64 = 1_024;
/// Bytes of documents line 1 was shown, kept at most.
pub const MAX_SENT_PAYLOAD: i64 = crate::queue_budget::WAITING_PAYLOAD_BYTES;

use crate::queue_budget::{Bound, Evict, trim, trim_rows};
/// Events of waiting cases: past the bound the oldest is dropped to code `budget`.
const WAITING_EVENTS: Bound = Bound {
    table: "manager_front_waiting",
    counted_as: "manager_front_waiting.events",
    filter: "pre IS NULL",
    newest_first: "offered DESC, rowid DESC",
    max_rows: MAX_WAITING,
    payload: "coalesce(octet_length(body),0)",
    max_payload: MAX_WAITING_BYTES,
    evict: Evict::Set("pre='budget', body=NULL"),
};
/// Rows with a code: past the bound the oldest go.
const WAITING_CODES: Bound = Bound {
    table: "manager_front_waiting",
    counted_as: "manager_front_waiting",
    filter: "pre IS NOT NULL",
    newest_first: "offered DESC, rowid DESC",
    max_rows: MAX_WAITING_ROWS - MAX_WAITING,
    payload: "0",
    max_payload: i64::MAX,
    evict: Evict::Delete,
};
const SENT: Bound = Bound {
    table: "manager_front_sent",
    counted_as: "manager_front_sent",
    filter: "1",
    newest_first: "seq DESC",
    max_rows: MAX_SENT_ROWS,
    payload: "octet_length(document)",
    max_payload: MAX_SENT_PAYLOAD,
    evict: Evict::Delete,
};

/// Outcomes of a row: an answer that would have cleared the case, one that passed it on, a case
/// not asked, a case whose call was refused.
pub const OUTCOMES: [&str; 4] = ["would_clear", "passed_on", "not_asked", "refused"];
/// Codes a case is not asked under, always reported (with zero) in health.
pub const NOT_ASKED: [&str; 5] = ["rules_closed", "kind_not_built", "state_over_limit", "budget", "permit"];
/// A case whose evidence the builder refused with a code other than `kind_not_built` (rare;
/// reported in health only when it happened).
pub const EVIDENCE_REFUSED: &str = "evidence_refused";
/// Codes a call is refused under: the gate's own names, and `answer_invalid` for an answer
/// refused on our side.
pub const REFUSED: [&str; 9] = [
    "context_budget",
    "request_schema",
    "decision_response",
    "backend_unavailable",
    "inference_deadline",
    "admission_limit",
    "busy",
    "rate_limited",
    "answer_invalid",
];

pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS manager_front_waiting(case_id TEXT PRIMARY KEY, source TEXT NOT NULL, \
     agent INTEGER NOT NULL, level INTEGER NOT NULL, at REAL NOT NULL, observed REAL NOT NULL, opened REAL NOT NULL, \
     offered REAL NOT NULL, body TEXT, facts TEXT NOT NULL, named INTEGER, pre TEXT, tries INTEGER NOT NULL, \
     not_before REAL NOT NULL);\
     CREATE INDEX IF NOT EXISTS manager_front_waiting_offered ON manager_front_waiting(offered);\
     CREATE TABLE IF NOT EXISTS manager_front_answers(case_id TEXT NOT NULL, fingerprint TEXT NOT NULL, \
     day INTEGER NOT NULL, decided_at REAL NOT NULL, asked_at REAL, answered_at REAL, outcome TEXT NOT NULL, \
     code TEXT NOT NULL, model TEXT, thresholds_version TEXT, evidence_version INTEGER, seconds REAL, \
     gate_seconds REAL, tries INTEGER NOT NULL, d_choice TEXT, d_expected_activity REAL, d_needs_review REAL, \
     d_suspicious REAL, d_insufficient_evidence REAL, d_confidence REAL, r_choice TEXT, r_consistent REAL, \
     r_inconsistent REAL, r_not_assessed REAL, r_confidence REAL, profile_sha256 TEXT, PRIMARY KEY(case_id, fingerprint));\
     CREATE INDEX IF NOT EXISTS manager_front_answers_day ON manager_front_answers(day);\
     CREATE INDEX IF NOT EXISTS manager_front_answers_case ON manager_front_answers(case_id, decided_at);\
     CREATE TABLE IF NOT EXISTS manager_front_sent(seq INTEGER PRIMARY KEY, case_id TEXT NOT NULL, \
     fingerprint TEXT NOT NULL, day INTEGER NOT NULL, document TEXT NOT NULL, UNIQUE(case_id, fingerprint));\
     CREATE INDEX IF NOT EXISTS manager_front_sent_day ON manager_front_sent(day);\
     CREATE TABLE IF NOT EXISTS manager_front_calls(at REAL NOT NULL);\
     CREATE TABLE IF NOT EXISTS manager_front_days(day INTEGER NOT NULL, name TEXT NOT NULL, \
     value INTEGER NOT NULL, PRIMARY KEY(day,name));\
     CREATE TABLE IF NOT EXISTS manager_front_state(id INTEGER PRIMARY KEY CHECK(id=1), \
     failures_in_a_row INTEGER NOT NULL, standing_back_until REAL NOT NULL);";

/// Optional columns added idempotently to `manager_front_answers` (backward-compatible with
/// older builds, which read and write by column name).
const ADDED_COLUMNS: [(&str, &str); 6] = [
    ("profile_sha256", "TEXT"),
    ("c_choice", "TEXT"),
    ("c_clean", "REAL"),
    ("c_flagged", "REAL"),
    ("c_confidence", "REAL"),
    ("front_lean", "TEXT"),
];

/// Create the tables. Idempotent.
pub(crate) fn prepare(conn: &Connection) -> Result<()> {
    conn.execute_batch(SCHEMA)?;
    for (name, kind) in ADDED_COLUMNS {
        if !has_column(conn, name)? {
            conn.execute_batch(&format!("ALTER TABLE manager_front_answers ADD COLUMN {name} {kind}"))?;
        }
    }
    Ok(())
}

fn has_column(conn: &Connection, name: &str) -> spud_store::rusqlite::Result<bool> {
    conn.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('manager_front_answers') WHERE name=?1)", [name], |r| r.get(0))
}

pub(crate) fn table_exists(conn: &Connection, table: &str) -> Result<bool> {
    Ok(conn.query_row("SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name=?1", [table], |r| r.get(0))?)
}

pub(crate) fn day_of(secs: f64) -> i64 {
    crate::brief_days::day_of(secs)
}

pub(crate) fn bump(conn: &Connection, day: i64, name: &str, by: u64) -> Result<()> {
    if by > 0 {
        conn.execute(
            "INSERT INTO manager_front_days(day,name,value) VALUES(?1,?2,?3) \
             ON CONFLICT(day,name) DO UPDATE SET value=value+excluded.value",
            params![day, name, i64::try_from(by).unwrap_or(i64::MAX)],
        )?;
    }
    Ok(())
}

// ------------------------------------------------------------------------------ offering

/// What the closing step knows about a case it has decided, for line 1.
pub(crate) struct Offer<'a> {
    pub event: &'a Map,
    /// A would-be case from agent records (`cases = "shadow"`), not in the queue.
    pub would_be: bool,
    /// Its record facts (not supplied for an alert-file case).
    pub facts: crate::closing::RecordFacts,
    /// The number of the stored record that names it.
    pub named: Option<i64>,
    /// When it was made.
    pub opened: f64,
    /// The rules alone (no model's answer) would close it.
    pub rules_closed: bool,
}

/// Keep a decided case for line 1, in the caller's transaction (the closing step runs this in a
/// savepoint of its own, so a failure here never undoes its decision). A case already waiting is
/// replaced by the newer offer.
pub(crate) fn offer(conn: &Connection, offer: &Offer<'_>, now: f64) -> Result<()> {
    let event = offer.event;
    let case_id = event.get("event_id").and_then(Value::as_str).ok_or(crate::Error::new("invalid_event"))?;
    let agent = crate::agent_decide::is_agent_case(event);
    // The order line 2 uses: closed by the rules first; a case neither from our own sensors nor
    // from the flow, gateway or storage inputs (an alert of the old system) is of a kind the
    // evidence builder does not show (line 2 counts it the same way).
    let shown = agent || crate::review_native::Native::of(event).is_some();
    let pre = if offer.rules_closed {
        Some("rules_closed")
    } else if !shown {
        Some(crate::review_gather::KIND_NOT_BUILT)
    } else {
        None
    };
    if pre.is_none() {
        let waiting: i64 =
            conn.query_row("SELECT count(*) FROM manager_front_waiting WHERE pre IS NULL AND case_id<>?1", [case_id], |r| r.get(0))?;
        if waiting >= MAX_WAITING {
            let n = conn.execute(
                "UPDATE manager_front_waiting SET pre='budget', body=NULL WHERE rowid IN (SELECT rowid FROM \
                 manager_front_waiting WHERE pre IS NULL AND case_id<>?2 ORDER BY offered, rowid LIMIT ?1)",
                params![waiting - MAX_WAITING + 1, case_id],
            )?;
            bump(conn, day_of(now), "waiting_evicted", n as u64)?;
            crate::queue_budget::count_evicted(conn, WAITING_EVENTS.counted_as, n as u64)?;
        }
    }
    let level = event.get("detector_severity_raw").and_then(Value::as_i64).unwrap_or(0);
    let observed = event.get("observed_at").and_then(Value::as_number).and_then(spud_proto::Number::to_f64_lossy).unwrap_or(0.0);
    let at = if offer.would_be { offer.opened } else { opened_in_queue(conn, case_id).unwrap_or(offer.opened) };
    let body = pre.is_none().then(|| spud_proto::canonical::to_string(&Value::Object(event.clone())));
    conn.execute(
        "INSERT OR REPLACE INTO manager_front_waiting(case_id,source,agent,level,at,observed,opened,offered,body,facts,named,pre,tries,not_before) \
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,0,0)",
        params![
            case_id,
            if offer.would_be { "would_be" } else { "queue" },
            agent,
            level,
            at,
            observed,
            offer.opened,
            now,
            body,
            offer.facts.to_text(),
            offer.named,
            pre,
        ],
    )?;
    bump(conn, day_of(now), "offered", 1)?;
    let n = trim(conn, &WAITING_EVENTS)?;
    bump(conn, day_of(now), "waiting_evicted", n)?;
    trim(conn, &WAITING_CODES)?;
    Ok(())
}

fn opened_in_queue(conn: &Connection, id: &str) -> Option<f64> {
    conn.query_row("SELECT created FROM events WHERE id=?1", [id], |r| r.get::<_, f64>(0)).ok()
}

/// A case waiting to be asked about.
#[derive(Clone, Debug)]
pub(crate) struct Waiting {
    pub opened: f64,
    pub offered: f64,
    pub event: Map,
    pub facts: crate::closing::RecordFacts,
    pub named: Option<i64>,
    pub tries: i64,
}

/// Rows with a code already set (closed by the rules, a kind not shown, dropped for the budget),
/// at most `limit`: (case id, code, offered).
pub(crate) fn decided(conn: &Connection, limit: u32) -> Result<Vec<(String, String, f64)>> {
    let mut statement =
        conn.prepare("SELECT case_id,pre,offered FROM manager_front_waiting WHERE pre IS NOT NULL ORDER BY offered,case_id LIMIT ?1")?;
    let rows = statement.query_map([limit], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Cases waiting longer than [`WAIT_MAX_SECONDS`]: dropped to a row of code `budget`.
pub(crate) fn expire(conn: &Connection, now: f64) -> Result<u64> {
    let n = conn.execute(
        "UPDATE manager_front_waiting SET pre='budget', body=NULL WHERE pre IS NULL AND offered<?1",
        [now - WAIT_MAX_SECONDS],
    )?;
    Ok(n as u64)
}

/// The cases waiting longer than [`WAIT_MAX_SECONDS`] (case id, offered), oldest first: at most
/// [`MAX_WAITING`], the cases with a body.
pub(crate) fn expiring(conn: &Connection, now: f64) -> Result<Vec<(String, f64)>> {
    let mut statement = conn.prepare(
        "SELECT case_id,offered FROM manager_front_waiting WHERE pre IS NULL AND offered<?1 ORDER BY offered,case_id LIMIT ?2",
    )?;
    let rows = statement.query_map(params![now - WAIT_MAX_SECONDS, MAX_WAITING], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Cases waiting with a body and the oldest offer among them (`None` without the table).
pub(crate) fn waiting_summary(conn: &Connection) -> Result<Option<(i64, f64)>> {
    if !table_exists(conn, "manager_front_waiting")? {
        return Ok(None);
    }
    let (n, oldest): (i64, Option<f64>) =
        conn.query_row("SELECT count(*),min(offered) FROM manager_front_waiting WHERE pre IS NULL", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(Some((n, oldest.unwrap_or(0.0))))
}

/// The ids of cases waiting to be asked about (whatever their retry time), at most `limit`,
/// oldest first.
pub(crate) fn waiting_ids(conn: &Connection, limit: u32) -> Result<Vec<(String, f64)>> {
    let mut statement =
        conn.prepare("SELECT case_id,offered FROM manager_front_waiting WHERE pre IS NULL ORDER BY offered,case_id LIMIT ?1")?;
    let rows = statement.query_map([limit], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// The cases that may be asked about now, in the order line 2 asks (`review_store::candidates`):
/// cases from agent records first, then the rest; within each, highest level first, then newest
/// (stored last, then happened last). Only cases whose retry time has come. At most `limit`.
pub(crate) fn ready(conn: &Connection, now: f64, limit: u32) -> Result<Vec<String>> {
    let mut statement = conn.prepare(
        "SELECT case_id FROM manager_front_waiting WHERE pre IS NULL AND not_before<=?1 \
         ORDER BY agent DESC, level DESC, at DESC, observed DESC, case_id LIMIT ?2",
    )?;
    let rows = statement.query_map(params![now, limit], |r| r.get(0))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// One waiting case, read whole. `None` when it is gone; a body that cannot be read is set to
/// the code `evidence_refused` (recorded on the next pass) and is `None` too.
pub(crate) fn waiting(conn: &Connection, case_id: &str) -> Result<Option<Waiting>> {
    type Raw = (f64, f64, Option<String>, String, Option<i64>, i64);
    let row: Option<Raw> = conn
        .query_row(
            "SELECT opened,offered,body,facts,named,tries FROM manager_front_waiting WHERE case_id=?1 AND pre IS NULL",
            [case_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .optional()?;
    let Some((opened, offered, body, facts, named, tries)) = row else { return Ok(None) };
    let parsed = body.as_deref().map(|b| spud_proto::strict::parse(b.as_bytes(), &spud_proto::strict::Limits::EVENT));
    let Some(Ok(Value::Object(event))) = parsed else {
        conn.execute(
            "UPDATE manager_front_waiting SET pre=?2, body=NULL WHERE case_id=?1 AND offered=?3",
            params![case_id, EVIDENCE_REFUSED, offered],
        )?;
        return Ok(None);
    };
    Ok(Some(Waiting {
        opened,
        offered,
        event,
        facts: crate::closing::RecordFacts::from_text(&facts),
        named,
        tries,
    }))
}

/// One waiting case, read whole and read-only: `None` when it is gone or its body cannot be read
/// (left as it is; [`waiting`] marks it when it is next tried).
pub(crate) fn peek(conn: &Connection, case_id: &str) -> Result<Option<Waiting>> {
    type Raw = (f64, f64, Option<String>, String, Option<i64>, i64);
    let row: Option<Raw> = conn
        .query_row(
            "SELECT opened,offered,body,facts,named,tries FROM manager_front_waiting WHERE case_id=?1 AND pre IS NULL",
            [case_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .optional()?;
    let Some((opened, offered, Some(body), facts, named, tries)) = row else { return Ok(None) };
    let Ok(Value::Object(event)) = spud_proto::strict::parse(body.as_bytes(), &spud_proto::strict::Limits::EVENT) else {
        return Ok(None);
    };
    Ok(Some(Waiting { opened, offered, event, facts: crate::closing::RecordFacts::from_text(&facts), named, tries }))
}

/// Remove a waiting case, only if it is still the offer `offered` (a newer offer stays).
pub(crate) fn remove(conn: &Connection, case_id: &str, offered: f64) -> Result<()> {
    conn.execute("DELETE FROM manager_front_waiting WHERE case_id=?1 AND offered=?2", params![case_id, offered])?;
    Ok(())
}

/// A call starts about a waiting case: one more try, not picked again before `not_before`.
pub(crate) fn start_try(conn: &Connection, case_id: &str, now: f64, not_before: f64) -> Result<()> {
    conn.execute("INSERT INTO manager_front_calls(at) VALUES(?1)", [now])?;
    conn.execute(
        "UPDATE manager_front_waiting SET tries=tries+1, not_before=?2 WHERE case_id=?1 AND pre IS NULL",
        params![case_id, not_before],
    )?;
    Ok(())
}

/// A call's place in line 1's hourly budget, for a call about no waiting case (the daily check
/// cases, [`crate::model_checks`]).
pub(crate) fn count_call(conn: &Connection, now: f64) -> Result<()> {
    conn.execute("INSERT INTO manager_front_calls(at) VALUES(?1)", [now])?;
    Ok(())
}

/// A refused call may be tried again from `not_before`.
pub(crate) fn retry_at(conn: &Connection, case_id: &str, offered: f64, not_before: f64) -> Result<()> {
    conn.execute(
        "UPDATE manager_front_waiting SET not_before=?3 WHERE case_id=?1 AND offered=?2",
        params![case_id, offered, not_before],
    )?;
    Ok(())
}

/// Calls started in the hour before `now`. One dated further ahead than [`CLOCK_SLACK_SECONDS`]
/// was started by a clock since corrected: it uses none of the budget.
pub(crate) fn calls_last_hour(conn: &Connection, now: f64) -> Result<u32> {
    let n: i64 = conn.query_row(
        "SELECT count(*) FROM manager_front_calls WHERE at>?1 AND at<=?2",
        [now - 3600.0, now + CLOCK_SLACK_SECONDS],
        |r| r.get(0),
    )?;
    Ok(u32::try_from(n).unwrap_or(u32::MAX))
}

/// Older managers recorded an absent loaded identity as backend_unavailable. Neither it
/// nor an unsupported attested form supplies a decision for this revision.
pub(super) fn attestation_unavailable(attested: bool, code: &str) -> bool {
    attested && matches!(code, "request_schema" | "loaded_identity_unavailable" | "evidence_helper_unavailable" | "backend_unavailable")
}

pub(crate) fn seen(conn: &Connection, case_id: &str, fingerprint: &str, attested: bool) -> Result<bool> {
    let record: Option<(String, String)> = conn.query_row(
        "SELECT outcome,code FROM manager_front_answers WHERE case_id=?1 AND fingerprint=?2",
        params![case_id, fingerprint],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional()?;
    Ok(record.is_some_and(|(outcome, code)| outcome != "refused" || !attestation_unavailable(attested, &code)))
}

/// Whether the answer kept about this document of a case is that line 1 would clear it.
pub(crate) fn would_clear(conn: &Connection, case_id: &str, fingerprint: &str) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT count(*)>0 FROM manager_front_answers WHERE case_id=?1 AND fingerprint=?2 AND outcome='would_clear'",
        params![case_id, fingerprint],
        |r| r.get(0),
    )?)
}

// -------------------------------------------------------------------------------- records

/// One row of `manager_front_answers`.
#[derive(Clone, Debug, Default)]
pub(crate) struct Row<'a> {
    pub case_id: &'a str,
    /// The evidence document's fingerprint; empty when no document was built.
    pub fingerprint: &'a str,
    /// One of [`OUTCOMES`].
    pub outcome: &'a str,
    /// `Clearing::code()` for an answer; the not-asked or refused code otherwise.
    pub code: &'a str,
    pub asked_at: Option<f64>,
    pub answered_at: Option<f64>,
    pub model: Option<&'a str>,
    pub profile_sha256: Option<&'a str>,
    pub thresholds_version: Option<&'a str>,
    pub evidence_version: Option<i64>,
    /// The call's own time, measured here.
    pub seconds: Option<f64>,
    pub tries: i64,
    pub answer: Option<&'a spud_ai::front_line::FrontLineAnswer>,
}

/// Write a row and count it under the day: `asked` and `would_clear` / `passed_on` /
/// `refused.<code>` for a case asked about, `not_asked.<code>` for one that was not.
pub(crate) fn record(conn: &Connection, row: &Row<'_>, now: f64) -> Result<()> {
    use spud_ai::front_line::FrontLineAnswer;
    let day = day_of(now);
    let a: Option<&FrontLineAnswer> = row.answer;
    let d = a.map(|a| &a.disposition);
    let r = a.map(|a| &a.rule_assessment);
    let c = a.and_then(|a| a.context_anomaly.as_ref());
    let lean = a.map(FrontLineAnswer::front_lean);
    let has_v3_cols = has_column(conn, "c_choice")? && has_column(conn, "front_lean")?;
    if has_v3_cols {
        conn.execute(
            "INSERT OR REPLACE INTO manager_front_answers(case_id,fingerprint,day,decided_at,asked_at,answered_at,outcome,code,model,\
             thresholds_version,evidence_version,seconds,gate_seconds,tries,d_choice,d_expected_activity,d_needs_review,d_suspicious,\
             d_insufficient_evidence,d_confidence,r_choice,r_consistent,r_inconsistent,r_not_assessed,r_confidence,profile_sha256,\
             c_choice,c_clean,c_flagged,c_confidence,front_lean) \
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27,?28,?29,?30,?31)",
            params![
                row.case_id,
                row.fingerprint,
                day,
                now,
                row.asked_at,
                row.answered_at,
                row.outcome,
                row.code,
                row.model,
                row.thresholds_version,
                row.evidence_version,
                row.seconds,
                a.map(|a| a.elapsed_seconds),
                row.tries,
                d.map(|d| disposition_code(d.choice)),
                d.map(|d| d.probabilities.expected_activity),
                d.map(|d| d.probabilities.needs_review),
                d.map(|d| d.probabilities.suspicious),
                d.map(|d| d.probabilities.insufficient_evidence),
                d.map(|d| d.confidence),
                r.map(|r| r.choice.code()),
                r.map(|r| r.probabilities.consistent),
                r.map(|r| r.probabilities.inconsistent),
                r.map(|r| r.probabilities.not_assessed),
                r.map(|r| r.confidence),
                row.profile_sha256,
                c.map(|c| c.choice.code()),
                c.map(|c| c.probabilities.clean),
                c.map(|c| c.probabilities.flagged),
                c.map(|c| c.confidence),
                lean,
            ],
        )?;
    } else {
        conn.execute(
            "INSERT OR REPLACE INTO manager_front_answers(case_id,fingerprint,day,decided_at,asked_at,answered_at,outcome,code,model,\
             thresholds_version,evidence_version,seconds,gate_seconds,tries,d_choice,d_expected_activity,d_needs_review,d_suspicious,\
             d_insufficient_evidence,d_confidence,r_choice,r_consistent,r_inconsistent,r_not_assessed,r_confidence,profile_sha256) \
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26)",
            params![
                row.case_id,
                row.fingerprint,
                day,
                now,
                row.asked_at,
                row.answered_at,
                row.outcome,
                row.code,
                row.model,
                row.thresholds_version,
                row.evidence_version,
                row.seconds,
                a.map(|a| a.elapsed_seconds),
                row.tries,
                d.map(|d| disposition_code(d.choice)),
                d.map(|d| d.probabilities.expected_activity),
                d.map(|d| d.probabilities.needs_review),
                d.map(|d| d.probabilities.suspicious),
                d.map(|d| d.probabilities.insufficient_evidence),
                d.map(|d| d.confidence),
                r.map(|r| r.choice.code()),
                r.map(|r| r.probabilities.consistent),
                r.map(|r| r.probabilities.inconsistent),
                r.map(|r| r.probabilities.not_assessed),
                r.map(|r| r.confidence),
                row.profile_sha256,
            ],
        )?;
    }
    trim_rows(conn, "manager_front_answers", "manager_front_answers", conn.last_insert_rowid(), MAX_ROWS)?;
    match row.outcome {
        "would_clear" | "passed_on" => {
            bump(conn, day, "asked", 1)?;
            bump(conn, day, row.outcome, 1)?;
        }
        "refused" => {
            bump(conn, day, "asked", 1)?;
            bump(conn, day, &format!("refused.{}", row.code), 1)?;
        }
        _ => bump(conn, day, &format!("not_asked.{}", row.code), 1)?,
    }
    Ok(())
}

/// Make the row of a case under `fingerprint`, just recorded, the case's newest: a clock set back
/// may have dated another row of it later, and the newest one decides where line 2 stands
/// (`review_store::classify`). Its day is left as recorded.
pub(crate) fn date_newest(conn: &Connection, case_id: &str, fingerprint: &str) -> Result<()> {
    conn.execute(
        "UPDATE manager_front_answers SET decided_at=(SELECT max(decided_at) FROM manager_front_answers WHERE case_id=?1) \
         WHERE case_id=?1 AND fingerprint=?2",
        params![case_id, fingerprint],
    )?;
    Ok(())
}

/// Keep the document line 1 was shown about a case it asked about, in the caller's transaction:
/// only when no line 2 document is kept for the case, and only up to
/// [`crate::review_store::MAX_SENT_BYTES`]. Bounded to [`MAX_SENT_ROWS`] rows and
/// [`MAX_SENT_PAYLOAD`] bytes of documents: the oldest go first, counted in
/// `manager_queue_evicted`. No other count changes.
pub(crate) fn keep_sent(conn: &Connection, case_id: &str, fingerprint: &str, document: &str, now: f64) -> Result<()> {
    if fingerprint.is_empty() || document.len() > crate::review_store::MAX_SENT_BYTES {
        return Ok(());
    }
    for sent in crate::review_store::SENT_TABLES {
        if table_exists(conn, sent)? {
            let second: bool = conn.query_row(
                &format!("SELECT count(*)>0 FROM {sent} WHERE case_id=?1 AND document IS NOT NULL"),
                [case_id],
                |r| r.get(0),
            )?;
            if second {
                return Ok(());
            }
        }
    }
    conn.execute(
        "INSERT OR REPLACE INTO manager_front_sent(case_id,fingerprint,day,document) VALUES(?1,?2,?3,?4)",
        params![case_id, fingerprint, day_of(now), document],
    )?;
    trim(conn, &SENT)?;
    Ok(())
}

fn disposition_code(d: spud_proto::types::verdict::Disposition) -> &'static str {
    use spud_proto::types::verdict::Disposition;
    match d {
        Disposition::ExpectedActivity => "expected_activity",
        Disposition::NeedsReview => "needs_review",
        Disposition::Suspicious => "suspicious",
        Disposition::InsufficientEvidence => "insufficient_evidence",
    }
}

/// Failures in a row and standing back until, as kept.
pub(crate) fn state(conn: &Connection) -> Result<(u32, f64)> {
    let row: Option<(i64, f64)> = conn
        .query_row("SELECT failures_in_a_row,standing_back_until FROM manager_front_state WHERE id=1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    Ok(row.map_or((0, 0.0), |(f, u)| (u32::try_from(f).unwrap_or(0), u)))
}

pub(crate) fn set_state(conn: &Connection, failures: u32, until: f64) -> Result<()> {
    conn.execute(
        "INSERT INTO manager_front_state(id,failures_in_a_row,standing_back_until) VALUES(1,?1,?2) \
         ON CONFLICT(id) DO UPDATE SET failures_in_a_row=excluded.failures_in_a_row, standing_back_until=excluded.standing_back_until",
        params![failures, until],
    )?;
    Ok(())
}

/// When line 1 last answered (`None` before its first answer, or without the table).
pub(crate) fn last_answer_at(conn: &Connection) -> Result<Option<f64>> {
    if !table_exists(conn, "manager_front_answers")? {
        return Ok(None);
    }
    Ok(conn.query_row(
        "SELECT max(answered_at) FROM manager_front_answers WHERE outcome IN ('would_clear','passed_on')",
        [],
        |r| r.get(0),
    )?)
}

/// Drop calls older than an hour and (once a day) rows and day counts older than [`KEEP_DAYS`].
/// Rows past [`MAX_ROWS`] go as each row is written ([`record`]; a larger table an older build
/// left comes down to the bound at the first).
pub(crate) fn prune(conn: &Connection, now: f64, daily: bool) -> Result<()> {
    conn.execute("DELETE FROM manager_front_calls WHERE at<=?1 OR at>?2", [now - 3600.0, now + CLOCK_SLACK_SECONDS])?;
    // A case offered by a clock since corrected waits from now, not from a time still to come.
    conn.execute(
        "UPDATE manager_front_waiting SET offered=?1, not_before=?1 WHERE offered>?2",
        [now, now + CLOCK_SLACK_SECONDS],
    )?;
    if daily {
        let keep = day_of(now).saturating_sub(KEEP_DAYS);
        conn.execute("DELETE FROM manager_front_answers WHERE day<?1", [keep])?;
        conn.execute("DELETE FROM manager_front_days WHERE day<?1", [keep])?;
        conn.execute("DELETE FROM manager_front_sent WHERE day<?1", [keep])?;
    }
    Ok(())
}

// --------------------------------------------------------------------------------- reading

/// Every day count of `day` (empty when the table does not exist).
pub(crate) fn day_counts(conn: &Connection, day: i64) -> Result<BTreeMap<String, u64>> {
    let mut out = BTreeMap::new();
    if !table_exists(conn, "manager_front_days")? {
        return Ok(out);
    }
    let mut statement = conn.prepare("SELECT name,value FROM manager_front_days WHERE day=?1 ORDER BY name LIMIT 256")?;
    for row in statement.query_map([day], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
        let (name, value) = row?;
        out.insert(name, u64::try_from(value).unwrap_or(0));
    }
    Ok(out)
}

/// The middle time of one answer on `day`, seconds (`None` without answers).
pub(crate) fn median_seconds(conn: &Connection, day: i64) -> Result<Option<f64>> {
    if !table_exists(conn, "manager_front_answers")? {
        return Ok(None);
    }
    let where_ = "day=?1 AND outcome IN ('would_clear','passed_on') AND seconds IS NOT NULL";
    let n: i64 = conn.query_row(&format!("SELECT count(*) FROM manager_front_answers WHERE {where_}"), [day], |r| r.get(0))?;
    if n == 0 {
        return Ok(None);
    }
    let pick = |offset: i64| -> Result<f64> {
        Ok(conn.query_row(
            &format!("SELECT seconds FROM manager_front_answers WHERE {where_} ORDER BY seconds LIMIT 1 OFFSET ?2"),
            params![day, offset],
            |r| r.get(0),
        )?)
    };
    let mid = if n % 2 == 1 { pick(n / 2)? } else { f64::midpoint(pick(n / 2 - 1)?, pick(n / 2)?) };
    Ok(Some(mid))
}

/// The day's counts as one object: `asked`, `would_clear`, `passed_on`, `not_asked` and
/// `refused` by code (each known code present, zero when none; another code only when counted).
pub(crate) fn counts_object(counts: &BTreeMap<String, u64>) -> serde_json::Value {
    let get = |name: &str| counts.get(name).copied().unwrap_or(0);
    let by = |prefix: &str, known: &[&str]| {
        let mut out = serde_json::Map::new();
        for code in known {
            out.insert((*code).to_owned(), get(&format!("{prefix}.{code}")).into());
        }
        for (name, n) in counts {
            if let Some(code) = name.strip_prefix(prefix).and_then(|s| s.strip_prefix('.'))
                && !out.contains_key(code)
            {
                out.insert(code.to_owned(), (*n).into());
            }
        }
        serde_json::Value::Object(out)
    };
    serde_json::json!({
        "asked": get("asked"),
        "would_clear": get("would_clear"),
        "passed_on": get("passed_on"),
        "not_asked": by("not_asked", &NOT_ASKED),
        "refused": by("refused", &REFUSED),
    })
}

/// What the daily brief keeps of `day` (`None` when line 1 never kept anything).
pub(crate) fn brief_counts(conn: &Connection, day: i64) -> Result<Option<serde_json::Value>> {
    if !table_exists(conn, "manager_front_days")? {
        return Ok(None);
    }
    let counts = day_counts(conn, day)?;
    let mut out = counts_object(&counts);
    if let Some(map) = out.as_object_mut() {
        map.insert("median_seconds".into(), serde_json::json!(median_seconds(conn, day)?));
    }
    Ok(Some(out))
}

/// RFC 3339 text (UTC, whole seconds) of seconds since 1970.
fn rfc3339(secs: f64) -> String {
    let whole = if secs.is_finite() { secs.max(0.0).floor() as i64 } else { 0 };
    let (day, rest) = (whole.div_euclid(86_400), whole.rem_euclid(86_400));
    format!("{}T{:02}:{:02}:{:02}Z", crate::brief_days::date(day), rest / 3600, rest % 3600 / 60, rest % 60)
}

/// Line 1's latest record about case `id`, for the console: its answer and what it would have
/// done, or only why it was not asked. `None` when it kept nothing about the case (or the table
/// does not exist). One indexed row, read-only. Errors are the store's own, so a reader can
/// tell a busy or overrun read from a broken one.
pub(crate) fn case_front(conn: &Connection, id: &str) -> spud_store::rusqlite::Result<Option<spud_console::front_line::FrontLineAnswer>> {
    use spud_console::front_line::{FrontLineAnswer, FrontQuestion};
    let present: bool =
        conn.query_row("SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name='manager_front_answers'", [], |r| r.get(0))?;
    if !present {
        return Ok(None);
    }
    struct Raw {
        fingerprint: String,
        outcome: String,
        asked_at: Option<f64>,
        code: String,
        model: Option<String>,
        profile_sha256: Option<String>,
        version: Option<String>,
        seconds: Option<f64>,
        choices: [Option<String>; 2],
        p: [Option<f64>; 9],
        c_choice: Option<String>,
        c_clean: Option<f64>,
        c_flagged: Option<f64>,
        c_confidence: Option<f64>,
        front_lean: Option<String>,
    }
    let col = |name: &str| -> spud_store::rusqlite::Result<&'static str> {
        Ok(if has_column(conn, name)? {
            match name {
                "profile_sha256" => "profile_sha256",
                "c_choice" => "c_choice",
                "c_clean" => "c_clean",
                "c_flagged" => "c_flagged",
                "c_confidence" => "c_confidence",
                "front_lean" => "front_lean",
                _ => "NULL",
            }
        } else {
            "NULL"
        })
    };
    let profile_column = col("profile_sha256")?;
    let c_choice_col = col("c_choice")?;
    let c_clean_col = col("c_clean")?;
    let c_flagged_col = col("c_flagged")?;
    let c_conf_col = col("c_confidence")?;
    let lean_col = col("front_lean")?;
    let sql = format!(
        "SELECT fingerprint,outcome,asked_at,code,model,thresholds_version,seconds,d_choice,r_choice,d_expected_activity,\
         d_needs_review,d_suspicious,d_insufficient_evidence,d_confidence,r_consistent,r_inconsistent,r_not_assessed,\
         r_confidence,{profile_column},{c_choice_col},{c_clean_col},{c_flagged_col},{c_conf_col},{lean_col} \
         FROM manager_front_answers WHERE case_id=?1 ORDER BY decided_at DESC, rowid DESC LIMIT 1"
    );
    let row: Option<Raw> = conn
        .query_row(
            &sql,
            [id],
            |r| {
                Ok(Raw {
                    fingerprint: r.get(0)?,
                    outcome: r.get(1)?,
                    asked_at: r.get(2)?,
                    code: r.get(3)?,
                    model: r.get(4)?,
                    profile_sha256: r.get(18)?,
                    version: r.get(5)?,
                    seconds: r.get(6)?,
                    choices: [r.get(7)?, r.get(8)?],
                    p: [r.get(9)?, r.get(10)?, r.get(11)?, r.get(12)?, r.get(13)?, r.get(14)?, r.get(15)?, r.get(16)?, r.get(17)?],
                    c_choice: r.get(19)?,
                    c_clean: r.get(20)?,
                    c_flagged: r.get(21)?,
                    c_confidence: r.get(22)?,
                    front_lean: r.get(23)?,
                })
            },
        )
        .optional()?;
    let Some(Raw {
        fingerprint,
        outcome,
        asked_at,
        code,
        model,
        profile_sha256,
        version,
        seconds,
        choices: [d_choice, r_choice],
        p,
        c_choice,
        c_clean,
        c_flagged,
        c_confidence,
        front_lean,
    }) = row
    else {
        return Ok(None);
    };
    if outcome == "not_asked" {
        return Ok(Some(FrontLineAnswer { not_asked: Some(code), ..FrontLineAnswer::default() }));
    }
    let question = |choice: Option<String>, labels: &[&str], values: &[Option<f64>], confidence: Option<f64>| FrontQuestion {
        choice: choice.unwrap_or_default(),
        probabilities: labels.iter().zip(values).filter_map(|(l, v)| v.map(|v| ((*l).to_owned(), v))).collect(),
        confidence,
    };
    let [ea, nr, su, ie, dc, co, inc, na, rc] = p;
    let disposition = question(d_choice, &spud_ai::front_line::DISPOSITION_LABELS, &[ea, nr, su, ie], dc);
    let rule_assessment = question(r_choice, &spud_ai::front_line::RULE_LABELS, &[co, inc, na], rc);
    let context_anomaly = c_choice
        .is_some()
        .then(|| question(c_choice, &spud_ai::front_line::CONTEXT_ANOMALY_LABELS, &[c_clean, c_flagged], c_confidence));
    Ok(Some(FrontLineAnswer {
        asked_at: asked_at.map(rfc3339).unwrap_or_default(),
        model: model.unwrap_or_default(),
        profile_sha256,
        thresholds_version: version.unwrap_or_default(),
        outcome,
        reason: code,
        disposition,
        rule_assessment,
        context_anomaly,
        front_lean,
        seconds,
        evidence_sha256: fingerprint,
        not_asked: None,
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn d1_profile_history_survives_an_upgrade_and_distinguishes_replacements() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        let legacy = Row { case_id: "old", fingerprint: "f", outcome: "passed_on", code: "passed_on", model: Some("defense-d1"), ..Default::default() };
        record(&conn, &legacy, 1.0).unwrap();
        conn.execute_batch("ALTER TABLE manager_front_answers DROP COLUMN profile_sha256").unwrap();
        let read = |id| case_front(&conn, id).unwrap().unwrap();
        assert_eq!(read("old").model, "defense-d1");
        assert!(serde_json::to_value(read("old")).unwrap().get("profile_sha256").is_none());
        prepare(&conn).unwrap();
        prepare(&conn).unwrap();
        assert!(read("old").profile_sha256.is_none());
        for (id, outcome, pin) in [("first", "passed_on", "a".repeat(64)), ("second", "refused", "b".repeat(64))] {
            record(&conn, &Row { case_id: id, outcome, profile_sha256: Some(&pin), ..legacy.clone() }, 2.0).unwrap();
            assert_eq!(read(id).profile_sha256.as_deref(), Some(pin.as_str()));
            assert_eq!(read(id).model, "defense-d1");
        }
        assert_ne!(read("first").profile_sha256, read("second").profile_sha256);
    }

    #[test]
    fn what_a_clock_since_set_back_dated_ahead_uses_no_budget_and_holds_nothing_up() {
        let mut db = Connection::open_in_memory().unwrap();
        let tx = db.transaction().unwrap();
        prepare(&tx).unwrap();
        crate::review_store::prepare(&tx).unwrap();
        crate::review_store::prepare_advice(&tx).unwrap();
        crate::action_store::prepare(&tx).unwrap();
        let now = 1_800_000_000.0;
        let ahead = now + 30.0 * 86_400.0;

        // Calls: one now, one a small step ahead, one far ahead.
        for at in [now, now + CLOCK_SLACK_SECONDS, ahead] {
            count_call(&tx, at).unwrap();
            tx.execute("INSERT INTO live_review_calls(at,next_at) VALUES(?1,?1+30)", [at]).unwrap();
            tx.execute("INSERT INTO manager_review_checks(at) VALUES(?1)", [at]).unwrap();
        }
        assert_eq!(calls_last_hour(&tx, now).unwrap(), 2);
        assert_eq!(crate::review_store::calls(&tx, now).unwrap(), (2, now + CLOCK_SLACK_SECONDS + 30.0));

        // Cases waiting: one offered a small step ahead, one far ahead.
        for (id, at) in [("near", now + CLOCK_SLACK_SECONDS), ("far", ahead)] {
            tx.execute(
                "INSERT INTO manager_front_waiting(case_id,source,agent,level,at,observed,opened,offered,body,facts,tries,not_before)
                 VALUES(?1,'queue',0,1,0,0,0,?2,'{}','{}',0,?2)",
                params![id, at],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO manager_review_advice(case_id,source,agent,level,at,observed,opened,offered,body,facts)
                 VALUES(?1,'queue',0,1,0,0,0,?2,'{}','{}')",
                params![id, at],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO manager_action_round_waiting(case_id,offered,from_line2,from_actions,body,facts,authenticated,opened)
                 VALUES(?1,?2,0,1,'{}','{}',0,0)",
                params![id, at],
            )
            .unwrap();
        }
        prune(&tx, now, false).unwrap();
        crate::review_store::prune_advice(&tx, now).unwrap();
        let count = |table: &str| -> i64 { tx.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0)).unwrap() };
        assert_eq!((count("manager_front_calls"), count("manager_review_checks")), (2, 2));
        assert_eq!(ready(&tx, now, 8).unwrap(), ["far"]);
        let offered = |table: &str, id: &str| -> f64 {
            tx.query_row(&format!("SELECT offered FROM {table} WHERE case_id=?1"), [id], |r| r.get(0)).unwrap()
        };
        for table in ["manager_front_waiting", "manager_review_advice"] {
            assert_eq!((offered(table, "far"), offered(table, "near")), (now, now + CLOCK_SLACK_SECONDS), "{table}");
        }
        // Waited for line 2 already, though its offer is ahead.
        tx.execute_batch("CREATE TABLE IF NOT EXISTS manager_reviews(case_id TEXT, outcome TEXT)").unwrap();
        assert_eq!(crate::action_store::ready(&tx, now, 60.0, 8).unwrap(), ["far"]);

        // Standing back.
        for (until, kept) in [(0.0, 0.0), (now + 900.0, now + 900.0), (now + 1200.0, now + 1200.0), (now + 1200.1, now), (ahead, now)] {
            assert_eq!(stand_back_until(until, now, 900.0), kept);
        }
    }

    #[test]
    fn times_are_written_as_rfc_3339_and_counts_keep_every_known_code() {
        assert_eq!(rfc3339(1_794_560_400.7), "2026-11-13T09:00:00Z");
        assert_eq!(rfc3339(0.0), "1970-01-01T00:00:00Z");
        let mut counts = BTreeMap::new();
        counts.insert("not_asked.budget".to_owned(), 2);
        counts.insert("not_asked.evidence_refused".to_owned(), 1);
        counts.insert("refused.busy".to_owned(), 3);
        let out = counts_object(&counts);
        assert_eq!(out["not_asked"]["budget"], 2);
        assert_eq!(out["not_asked"]["rules_closed"], 0);
        assert_eq!(out["not_asked"]["evidence_refused"], 1, "another code only when counted");
        assert_eq!(out["not_asked"].as_object().unwrap().len(), NOT_ASKED.len() + 1);
        assert_eq!(out["refused"].as_object().unwrap().len(), REFUSED.len());
        assert_eq!(out["refused"]["busy"], 3);
    }
}
