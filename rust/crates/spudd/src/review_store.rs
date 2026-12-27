//! What the model reviewer keeps in the hot queue (`shadow-queue.sqlite`, copied by backup v1).
//!
//! Created only when a review budget is set and the reviewer can work
//! ([`crate::live_review`]); with no budget nothing here exists, exactly as before.
//!
//! - `live_review_calls`: one row per call started, kept an hour (and while its spacing runs).
//!   The hourly budget is counted from it, so a restart grants no fresh budget. An older build
//!   wrote and read the same table the same way.
//! - `manager_reviews`: one row per case asked about, written in the transaction that starts
//!   the call, so a case is asked at most once even across a crash. It holds the outcome, and
//!   for a verdict its disposition, confidence band and abstention: no text from the model.
//!   From this build also the verdict contract version asked (`version`) and, for a version 2
//!   verdict, its two answers as codes (`rule_assessment`, `proposed_action`), and the evidence
//!   version shown (`evidence_version`; empty for a case an older build asked, which was shown
//!   version 1). The columns are added to an older table in place ([`prepare`]); an older build
//!   reads and writes the table by column name, so it ignores them and leaves them empty. Kept
//!   [`KEEP_DAYS`] days and at most [`MAX_REVIEW_ROWS`] rows (the oldest go first, counted in
//!   `manager_queue_evicted`, [`crate::queue_budget`]).
//! - `manager_review_would_be`: would-be cases from agent records (`cases = "shadow"`) waiting
//!   to be asked about: the exact event the queue would store, its record facts, and the number
//!   of the stored record that names it (`named`, added in place like the columns above; empty
//!   in a row an older build wrote). At most
//!   [`MAX_WOULD_BE`] rows and [`MAX_WOULD_BE_BYTES`] of events (the oldest goes first,
//!   counted); a row older than a day is dropped
//!   (too old to matter); a row is removed when its case is asked about.
//! - `manager_review_days`: counts per UTC day (calls, outcomes, verdicts by disposition,
//!   answer times, would-be cases decided again, cases not asked because their evidence was
//!   refused or over budget). Kept [`KEEP_DAYS`] days.
//! - `manager_review_state`: one row: failures in a row, standing back until, last call.
//! - `manager_review_contract`: one row: version 2 requests refused as unknown in a row, and the
//!   UTC day on which the reviewer fell back to version 1 (new in this build; an older build
//!   never reads it).
//! - `manager_review_sent`: beside each review row, what the call was shown, for the live
//!   console's case page (new in this build; an older build never reads it): the evidence
//!   fingerprint, the digest of the model profile in use, the evidence version and, for evidence
//!   version 2, the exact document sent (canonical JSON, at most [`MAX_SENT_BYTES`]; a larger one
//!   keeps its fingerprint only). Written in the transaction that writes the review row
//!   ([`keep_sent`]); `manager_reviews` itself is unchanged. Kept as the review rows,
//!   [`KEEP_DAYS`] days, and at most [`MAX_SENT_ROWS`] rows (the oldest go first). The documents
//!   take at most [`MAX_SENT_PAYLOAD`] bytes: past it the oldest documents go and their rows
//!   keep the fingerprint only, as a larger document's do (the console then says the document
//!   was not recorded). Both counted in `manager_queue_evicted`.
//! - `manager_review_sent_v2`: the same, for a call in another instruction version than 1
//!   (`[review] instruction_version = 2`; decision K6 of 2026-11-29), with that version
//!   (`instruction_version`). Version 1's rows stay in `manager_review_sent`, which a build before
//!   this one reads and line 3 there reuses as version 1: a document made for version 2 is never
//!   written there, so a rollback finds no kept document for such a case and gathers afresh with
//!   its own code. A case has its row in one of the two: writing one removes the other's
//!   ([`keep_sent`]). The two share `manager_review_sent`'s bound, so the queue's planned worst
//!   case is what it was: [`KEEP_DAYS`] days each, and together at most [`MAX_SENT_ROWS`] rows and
//!   [`MAX_SENT_PAYLOAD`] bytes of documents, the oldest by place first ([`trim_sent`]; the
//!   places run on across both). While only version 1 is written, every row and every eviction is
//!   exactly as before.
//! - `live_review_calls` is shared with `spudd qualify-model` ([`crate::qualify`]), which keeps
//!   its own two tables here too.
//!
//! **Advice mode** (`[review] mode = "advice"`, [`crate::live_review`]) adds, only when it runs:
//! - two columns of `manager_reviews` (added in place): `advice` (1 for an answer asked in advice
//!   mode: it has no power, and nothing that decides reads it) and `via` (behind line 1: why line
//!   2 took the case, one of [`VIAS`]);
//! - `manager_review_advice`: cases that have ended, kept for line 2 to be asked about after
//!   their end: the exact event, its record facts, the record that names it, the agent record it
//!   came from (a would-be case) and, behind line 1, why line 2 takes it (`via`). Written by the
//!   closing step in a savepoint of its own ([`put_advice`]). At most [`MAX_ADVICE`] rows and
//!   [`MAX_ADVICE_BYTES`] of events (the oldest goes first, counted); a row older than a day is
//!   dropped (counted); a row is removed
//!   when its case is asked about, or when line 1 settled it outside the check sample;
//! - `manager_review_checks`: one row per case taken as line 1's check sample, kept an hour, for
//!   the sample's hourly limit.
use crate::{Error, Result, front_store::CLOCK_SLACK_SECONDS};
use spud_proto::{Map, Value};
use spud_store::rusqlite::{Connection, OptionalExtension, params};

/// Days of review rows and day counts kept.
pub const KEEP_DAYS: i64 = 35;
/// Would-be cases kept waiting to be asked about.
pub const MAX_WOULD_BE: i64 = 2048;
/// Seconds after which a would-be case is too old to matter (the deferred decision's day).
pub const TOO_OLD_SECONDS: f64 = 86_400.0;
/// Largest evidence document kept beside a review (the evidence builder's own limit is 12,000).
pub const MAX_SENT_BYTES: usize = 16_384;
/// An evidence version 2 document as kept: its text and the instruction version it was made for
/// (`None`: version 1, kept in `manager_review_sent`; another, in `manager_review_sent_v2`;
/// decisions K5, K6).
#[derive(Clone, Copy, Debug)]
pub(crate) struct KeptDocument<'a> {
    pub text: &'a str,
    pub instruction_version: Option<i64>,
}

#[cfg(test)]
impl<'a> KeptDocument<'a> {
    /// A document made for instruction version 1.
    pub(crate) fn v1(text: &'a str) -> Self {
        Self { text, instruction_version: None }
    }
}

/// Rows of `manager_review_sent` kept, at most: 35 days at the default budget of 20 calls an
/// hour (a higher budget keeps fewer days).
pub const MAX_SENT_ROWS: i64 = 16_800;
/// Rows of `manager_reviews` kept, at most: as [`MAX_SENT_ROWS`] (35 days at the default budget;
/// a higher budget keeps fewer days).
pub const MAX_REVIEW_ROWS: i64 = MAX_SENT_ROWS;
/// Bytes of the documents kept in `manager_review_sent`, at most (the newest keep theirs).
pub const MAX_SENT_PAYLOAD: i64 = crate::queue_budget::WAITING_PAYLOAD_BYTES;
/// Bytes of the events of would-be cases kept, at most.
pub const MAX_WOULD_BE_BYTES: i64 = crate::queue_budget::WAITING_PAYLOAD_BYTES;
/// Bytes of the events of ended cases kept for advice, at most.
pub const MAX_ADVICE_BYTES: i64 = crate::queue_budget::WAITING_PAYLOAD_BYTES;

use crate::queue_budget::{Bound, Evict, count_evicted, trim, trim_rows};
const SENT_DOCUMENTS: Bound = Bound {
    table: "manager_review_sent",
    counted_as: "manager_review_sent.documents",
    filter: "document IS NOT NULL",
    newest_first: "seq DESC",
    max_rows: i64::MAX,
    payload: "octet_length(document)",
    max_payload: MAX_SENT_PAYLOAD,
    evict: Evict::Set("document=NULL"),
};
/// The tables of documents kept beside a review: version 1's and the other versions' (K6). A
/// reader that shows one looks in this order (a case has its row in one; where an older build
/// wrote version 1's after this build wrote the other's, version 1's is the newer).
pub(crate) const SENT_TABLES: [&str; 2] = ["manager_review_sent", "manager_review_sent_v2"];
const WOULD_BE: Bound = Bound {
    table: "manager_review_would_be",
    counted_as: "manager_review_would_be",
    filter: "1",
    newest_first: "at DESC, rowid DESC",
    max_rows: MAX_WOULD_BE,
    payload: "octet_length(body)",
    max_payload: MAX_WOULD_BE_BYTES,
    evict: Evict::Delete,
};

pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS live_review_calls(at REAL NOT NULL, next_at REAL NOT NULL);\
     CREATE TABLE IF NOT EXISTS manager_reviews(case_id TEXT PRIMARY KEY, kind TEXT NOT NULL, record INTEGER, \
     source_digest TEXT, level INTEGER, asked_at REAL NOT NULL, answered_at REAL, outcome TEXT NOT NULL, \
     disposition TEXT, confidence TEXT, abstained INTEGER, model TEXT, day INTEGER NOT NULL);\
     CREATE INDEX IF NOT EXISTS manager_reviews_record ON manager_reviews(record);\
     CREATE INDEX IF NOT EXISTS manager_reviews_digest ON manager_reviews(source_digest);\
     CREATE INDEX IF NOT EXISTS manager_reviews_day ON manager_reviews(day);\
     CREATE TABLE IF NOT EXISTS manager_review_would_be(case_id TEXT PRIMARY KEY, record INTEGER, \
     level INTEGER NOT NULL, at REAL NOT NULL, observed REAL NOT NULL, body TEXT NOT NULL, facts TEXT NOT NULL);\
     CREATE INDEX IF NOT EXISTS manager_review_would_be_at ON manager_review_would_be(at);\
     CREATE TABLE IF NOT EXISTS manager_review_days(day INTEGER NOT NULL, name TEXT NOT NULL, \
     value INTEGER NOT NULL, PRIMARY KEY(day,name));\
     CREATE TABLE IF NOT EXISTS manager_review_state(id INTEGER PRIMARY KEY CHECK(id=1), \
     failures_in_a_row INTEGER NOT NULL, standing_back_until REAL NOT NULL, last_call_at REAL);\
     CREATE TABLE IF NOT EXISTS manager_review_contract(id INTEGER PRIMARY KEY CHECK(id=1), \
     unsupported_in_a_row INTEGER NOT NULL, fallback_day INTEGER);\
     CREATE TABLE IF NOT EXISTS manager_review_sent(seq INTEGER PRIMARY KEY, case_id TEXT NOT NULL UNIQUE, \
     day INTEGER NOT NULL, evidence_version INTEGER NOT NULL, evidence_sha256 TEXT NOT NULL, profile_sha256 TEXT, \
     document TEXT);\
     CREATE INDEX IF NOT EXISTS manager_review_sent_day ON manager_review_sent(day);\
     CREATE TABLE IF NOT EXISTS manager_review_sent_v2(seq INTEGER PRIMARY KEY, case_id TEXT NOT NULL UNIQUE, \
     day INTEGER NOT NULL, evidence_version INTEGER NOT NULL, evidence_sha256 TEXT NOT NULL, profile_sha256 TEXT, \
     document TEXT, instruction_version INTEGER NOT NULL);\
     CREATE INDEX IF NOT EXISTS manager_review_sent_v2_day ON manager_review_sent_v2(day);";

/// Columns this build adds to an older table (table, name, type).
const ADDED_COLUMNS: [(&str, &str, &str); 9] = [
    ("manager_reviews", "version", "INTEGER"),
    ("manager_reviews", "rule_assessment", "TEXT"),
    ("manager_reviews", "proposed_action", "TEXT"),
    ("manager_reviews", "evidence_version", "INTEGER"),
    ("manager_review_would_be", "named", "INTEGER"),
    // The case's machine, rule and shape (evidence version 2's `history_context`, the model's
    // answers by kind of case).
    ("manager_reviews", "machine", "TEXT"),
    ("manager_reviews", "rule", "TEXT"),
    ("manager_reviews", "shape", "INTEGER"),
    // The model the server named for the answer (`InferenceTransport::served_model`: HTTP, the
    // response's `model`; the gate, the profile id it echoed). A record, not proof of weights.
    ("manager_reviews", "served_model", "TEXT"),
];

/// Outcomes of one call, as counted. `contract_unsupported`: the model service refused a
/// version 2 request as unknown (`inference_contract_unsupported`).
pub const OUTCOMES: [&str; 5] = ["verdict", "invalid_answer", "timeout", "transport_error", "contract_unsupported"];
/// Rule assessments of a version 2 verdict, as counted (`rule.<code>`).
pub const RULE_ASSESSMENTS: [&str; 3] = ["consistent", "inconsistent", "not_assessed"];
/// Proposals of a version 2 verdict, as counted (`proposed.<code>`).
pub const PROPOSALS: [&str; 6] = ["none", "block_address", "restrict_guest", "isolate_guest", "collect_evidence", "exact_undo_fix"];
/// Dispositions of a verdict, as counted.
pub const DISPOSITIONS: [&str; 4] = ["expected_activity", "needs_review", "suspicious", "insufficient_evidence"];

/// Codes a refused evidence is counted under (`evidence_refused.<code>`): a case of a kind
/// evidence version 2 does not show yet (`kind_not_built`), the projector's and the evidence
/// check's usual refusals; any other code is counted as `other`.
pub const EVIDENCE_REFUSALS: [&str; 9] = [
    "kind_not_built",
    "invalid_event_fields",
    "appliance_projector_not_qualified",
    "invalid_event",
    "invalid_timestamp",
    "invalid_severity",
    "event_size_limit",
    "invalid_case_evidence",
    "other",
];

/// The name a refusal code is counted under: itself when in [`EVIDENCE_REFUSALS`], else `other`.
pub(crate) fn refusal_bucket(code: &str) -> &'static str {
    EVIDENCE_REFUSALS.iter().find(|c| **c == code).copied().unwrap_or("other")
}

pub(crate) fn day_of(secs: f64) -> i64 {
    crate::brief_days::day_of(secs)
}

/// Create the tables, and add this build's columns to an older `manager_reviews`. Idempotent.
pub(crate) fn prepare(conn: &Connection) -> Result<()> {
    conn.execute_batch(SCHEMA)?;
    for (table, name, kind) in ADDED_COLUMNS {
        if !has_column(conn, table, name)? {
            conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {name} {kind}"))?;
        }
    }
    conn.execute_batch("CREATE INDEX IF NOT EXISTS manager_reviews_kind ON manager_reviews(machine,rule,shape)")?;
    // On every start, the two tables of kept documents back within their one bound (K7): after a
    // rollback the older build bounded only its own.
    trim_sent(conn)
}

fn has_column(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    Ok(conn.query_row("SELECT count(*)>0 FROM pragma_table_info(?1) WHERE name=?2", [table, column], |r| r.get(0))?)
}

fn table_exists(conn: &Connection, table: &str) -> Result<bool> {
    Ok(conn.query_row("SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name=?1", [table], |r| r.get(0))?)
}

pub(crate) fn bump(conn: &Connection, day: i64, name: &str, by: u64) -> Result<()> {
    if by > 0 {
        conn.execute(
            "INSERT INTO manager_review_days(day,name,value) VALUES(?1,?2,?3) \
             ON CONFLICT(day,name) DO UPDATE SET value=value+excluded.value",
            params![day, name, i64::try_from(by).unwrap_or(i64::MAX)],
        )?;
    }
    Ok(())
}

/// [`bump`] by one, when the day counts exist (the reviewer made them); otherwise nothing.
pub(crate) fn bump_if_kept(conn: &Connection, day: i64, name: &str) -> Result<()> {
    if table_exists(conn, "manager_review_days")? {
        bump(conn, day, name, 1)?;
    }
    Ok(())
}

fn raise(conn: &Connection, day: i64, name: &str, to: u64) -> Result<()> {
    conn.execute(
        "INSERT INTO manager_review_days(day,name,value) VALUES(?1,?2,?3) \
         ON CONFLICT(day,name) DO UPDATE SET value=max(value,excluded.value)",
        params![day, name, i64::try_from(to).unwrap_or(i64::MAX)],
    )?;
    Ok(())
}

/// Every day count of `day` (empty when the table does not exist).
pub(crate) fn day_counts(conn: &Connection, day: i64) -> Result<std::collections::BTreeMap<String, u64>> {
    let mut out = std::collections::BTreeMap::new();
    if !table_exists(conn, "manager_review_days")? {
        return Ok(out);
    }
    let mut statement = conn.prepare("SELECT name,value FROM manager_review_days WHERE day=?1 LIMIT 256")?;
    for row in statement.query_map([day], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
        let (name, value) = row?;
        out.insert(name, u64::try_from(value).unwrap_or(0));
    }
    Ok(out)
}

// ------------------------------------------------------------------------- would-be cases

/// Keep a would-be case to be asked about, in the caller's transaction. Bounded: the oldest row
/// goes first (counted). A case asked about already is not kept again.
pub(crate) fn put_would_be(
    conn: &Connection,
    event: &Map,
    record: Option<i64>,
    named: Option<i64>,
    facts: &str,
    now: f64,
) -> Result<()> {
    let case_id = event.get("event_id").and_then(Value::as_str).ok_or(Error::new("invalid_event"))?;
    let asked: bool =
        conn.query_row("SELECT count(*)>0 FROM manager_reviews WHERE case_id=?1", [case_id], |r| r.get(0))?;
    if asked {
        return Ok(());
    }
    let level = event.get("detector_severity_raw").and_then(Value::as_i64).unwrap_or(0);
    let observed = event.get("observed_at").and_then(Value::as_number).and_then(spud_proto::Number::to_f64_lossy).unwrap_or(0.0);
    let rows: i64 = conn.query_row("SELECT count(*) FROM manager_review_would_be", [], |r| r.get(0))?;
    if rows >= MAX_WOULD_BE {
        let n = conn.execute(
            "DELETE FROM manager_review_would_be WHERE rowid IN (SELECT rowid FROM manager_review_would_be \
             ORDER BY at, rowid LIMIT ?1)",
            [rows - MAX_WOULD_BE + 1],
        )?;
        bump(conn, day_of(now), "would_be_evicted", n as u64)?;
        count_evicted(conn, WOULD_BE.counted_as, n as u64)?;
    }
    let body = spud_proto::canonical::to_string(&Value::Object(event.clone()));
    let n = conn.execute(
        "INSERT OR IGNORE INTO manager_review_would_be(case_id,record,level,at,observed,body,facts,named) \
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![case_id, record, level, now, observed, body, facts, named],
    )?;
    bump(conn, day_of(now), "would_be_kept", n as u64)?;
    let evicted = trim(conn, &WOULD_BE)?;
    bump(conn, day_of(now), "would_be_evicted", evicted)?;
    Ok(())
}

/// Drop would-be cases too old to matter, and (once a day) review rows and day counts older
/// than [`KEEP_DAYS`].
pub(crate) fn prune(conn: &Connection, now: f64, daily: bool) -> Result<()> {
    let n = conn.execute("DELETE FROM manager_review_would_be WHERE at<?1", [now - TOO_OLD_SECONDS])?;
    bump(conn, day_of(now), "would_be_too_old", n as u64)?;
    if daily {
        let keep = day_of(now).saturating_sub(KEEP_DAYS);
        conn.execute("DELETE FROM manager_reviews WHERE day<?1", [keep])?;
        conn.execute("DELETE FROM manager_review_days WHERE day<?1", [keep])?;
        conn.execute("DELETE FROM manager_review_sent WHERE day<?1", [keep])?;
        conn.execute("DELETE FROM manager_review_sent_v2 WHERE day<?1", [keep])?;
        // And the two tables of kept documents within their one bound (K7).
        trim_sent(conn)?;
    }
    Ok(())
}

// ----------------------------------------------------------------------------- candidates

/// Where a case to be asked about waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Source {
    /// A case in the hot queue (from the alert file, or from agent records with `cases = "on"`).
    Queue,
    /// A would-be case from agent records (`cases = "shadow"`).
    WouldBe,
    /// Advice mode: a case that has ended, kept for line 2 (`manager_review_advice`); a would-be
    /// case or a case from the queue.
    Advice { would_be: bool },
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Candidate {
    pub case_id: String,
    pub source: Source,
    /// From agent records (asked about before cases from the alert file).
    pub agent: bool,
    pub level: i64,
    /// When the manager stored it.
    pub at: f64,
    /// When the alert says it happened (orders cases stored together).
    pub observed: f64,
}

/// The cases that may be asked about now, in the order they are asked about: cases and would-be
/// cases from agent records first, then cases from the alert file; within each, highest level
/// first, then newest (stored last, then happened last). At most `limit`. Cases asked about already are left out, and so are
/// would-be cases the closing step has already decided.
pub(crate) fn candidates(conn: &Connection, now: f64, limit: usize) -> Result<Vec<Candidate>> {
    let limit = i64::try_from(limit).unwrap_or(64);
    let mut all = Vec::new();
    {
        let mut statement = conn.prepare(
            "SELECT id, created, \
             coalesce(CAST(CASE WHEN json_valid(body) THEN json_extract(body,'$.detector_severity_raw') END AS INTEGER),0), \
             coalesce(CASE WHEN json_valid(body) THEN json_extract(body,'$.manager_input') END,'')=?3 AS agent, \
             coalesce(CAST(CASE WHEN json_valid(body) THEN json_extract(body,'$.observed_at') END AS REAL),0) AS observed \
             FROM events WHERE (state='pending' OR (state='processing' AND lease_until<=?1)) AND attempts<3 \
             AND NOT EXISTS (SELECT 1 FROM manager_reviews r WHERE r.case_id=events.id) \
             ORDER BY agent DESC, 3 DESC, created DESC, observed DESC, id LIMIT ?2",
        )?;
        // A flow alert ([`crate::flow_alerts`]) is asked about like any other case since Wave
        // 39D: its document carries the record's ports, transport, counts and the peers' offline
        // location (`review_native`).
        let rows = statement.query_map(params![now, limit, crate::agent_decide::INPUT_NAME], |r| {
            Ok(Candidate {
                case_id: r.get(0)?,
                source: Source::Queue,
                at: r.get(1)?,
                level: r.get(2)?,
                agent: r.get(3)?,
                observed: r.get(4)?,
            })
        })?;
        for row in rows {
            all.push(row?);
        }
    }
    let ledger: bool = conn.query_row("SELECT count(*)>0 FROM pragma_database_list WHERE name='closings'", [], |r| r.get(0))?;
    let decided = if ledger {
        "AND NOT EXISTS (SELECT 1 FROM closings.auto_outcomes o WHERE o.case_id=w.case_id)"
    } else {
        ""
    };
    {
        let mut statement = conn.prepare(&format!(
            "SELECT case_id, at, level, observed FROM manager_review_would_be w WHERE at>=?1 \
             AND NOT EXISTS (SELECT 1 FROM manager_reviews r WHERE r.case_id=w.case_id) {decided} \
             ORDER BY level DESC, at DESC, observed DESC, case_id LIMIT ?2"
        ))?;
        let rows = statement.query_map(params![now - TOO_OLD_SECONDS, limit], |r| {
            Ok(Candidate {
                case_id: r.get(0)?,
                source: Source::WouldBe,
                at: r.get(1)?,
                level: r.get(2)?,
                agent: true,
                observed: r.get(3)?,
            })
        })?;
        for row in rows {
            all.push(row?);
        }
    }
    all.sort_by(|a, b| {
        b.agent
            .cmp(&a.agent)
            .then(b.level.cmp(&a.level))
            .then(b.at.partial_cmp(&a.at).unwrap_or(std::cmp::Ordering::Equal))
            .then(b.observed.partial_cmp(&a.observed).unwrap_or(std::cmp::Ordering::Equal))
            .then(a.case_id.cmp(&b.case_id))
    });
    all.truncate(usize::try_from(limit).unwrap_or(0));
    Ok(all)
}

/// A would-be case taken to be asked about: its event, record facts, record, the record that
/// names it (empty in a row an older build wrote) and when it was made.
pub(crate) struct WouldBeRow {
    pub event: Map,
    pub facts: String,
    pub record: Option<i64>,
    pub named: Option<i64>,
    pub at: f64,
}

/// Take a would-be case's row (removing it), in the caller's transaction.
pub(crate) fn take_would_be(conn: &Connection, case_id: &str) -> Result<Option<WouldBeRow>> {
    type Row = (String, String, Option<i64>, f64, Option<i64>);
    let row: Option<Row> = conn
        .query_row(
            "SELECT body,facts,record,at,named FROM manager_review_would_be WHERE case_id=?1",
            [case_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;
    conn.execute("DELETE FROM manager_review_would_be WHERE case_id=?1", [case_id])?;
    let Some((body, facts, record, at, named)) = row else { return Ok(None) };
    let event = would_be_event(&body, case_id)?;
    Ok(Some(WouldBeRow { event, facts, record, named, at }))
}

/// The event a would-be row holds, checked to be the case's own: the event the reviewer is
/// asked about. Also read by `spudd export-review-cases`.
pub(crate) fn would_be_event(body: &str, case_id: &str) -> Result<Map> {
    let Ok(Value::Object(event)) = spud_proto::strict::parse(body.as_bytes(), &spud_proto::strict::Limits::EVENT) else {
        return Err(Error::new("review_would_be_unreadable"));
    };
    if event.get("event_id").and_then(Value::as_str) != Some(case_id) {
        return Err(Error::new("review_would_be_unreadable"));
    }
    Ok(event)
}

// ---------------------------------------------------------------------------------- calls

/// Calls started in the last hour, and the earliest time the next may start. Rows past both
/// the hour and their spacing are removed first, as before, and so is one a clock since corrected
/// dated ahead of now: it uses none of the budget and holds no call up.
pub(crate) fn calls(conn: &Connection, now: f64) -> Result<(u32, f64)> {
    conn.execute(
        "DELETE FROM live_review_calls WHERE (at<=?1 AND next_at<=?2) OR at>?3",
        params![now - 3600.0, now, now + CLOCK_SLACK_SECONDS],
    )?;
    Ok(conn.query_row(
        "SELECT count(*) FILTER (WHERE at>?1), coalesce(max(next_at),0) FROM live_review_calls",
        [now - 3600.0],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?)
}

/// Write down a call being started, in the caller's transaction: its place in the budget, the
/// case asked about (never again), and the day's count.
#[allow(clippy::too_many_arguments)]
pub(crate) fn begin(
    conn: &Connection,
    candidate: &Candidate,
    record: Option<i64>,
    source_digest: Option<&str>,
    now: f64,
    next_at: f64,
    version: u8,
    evidence_version: i64,
    case: Option<(&str, &str, i64)>,
) -> Result<()> {
    conn.execute("INSERT INTO live_review_calls(at,next_at) VALUES(?1,?2)", params![now, next_at])?;
    conn.execute(
        "INSERT INTO manager_reviews(case_id,kind,record,source_digest,level,asked_at,outcome,day,version,evidence_version,\
         machine,rule,shape) VALUES(?1,?2,?3,?4,?5,?6,'asked',?7,?8,?9,?10,?11,?12)",
        params![
            candidate.case_id,
            match candidate.source {
                Source::Queue | Source::Advice { would_be: false } => "queue",
                Source::WouldBe | Source::Advice { would_be: true } => "would_be",
            },
            record,
            source_digest,
            candidate.level,
            now,
            day_of(now),
            version,
            evidence_version,
            case.map(|c| c.0),
            case.map(|c| c.1),
            case.map(|c| c.2)
        ],
    )?;
    trim_rows(conn, "manager_reviews", "manager_reviews", conn.last_insert_rowid(), MAX_REVIEW_ROWS)?;
    bump(conn, day_of(now), "calls", 1)?;
    bump(conn, day_of(now), &format!("asked_v{version}"), 1)?;
    bump(conn, day_of(now), &format!("asked_ev{evidence_version}"), 1)?;
    conn.execute(
        "INSERT INTO manager_review_state(id,failures_in_a_row,standing_back_until,last_call_at) VALUES(1,0,0,?1) \
         ON CONFLICT(id) DO UPDATE SET last_call_at=excluded.last_call_at",
        [now],
    )?;
    Ok(())
}

/// What a call about a case was shown, kept beside its review row ([`begin`]) in the same
/// transaction: the evidence fingerprint, the profile digest, the evidence version and, for
/// evidence version 2, the exact document (`None` for version 1, and kept only up to
/// [`MAX_SENT_BYTES`]). Bounded to [`MAX_SENT_ROWS`] rows and [`MAX_SENT_PAYLOAD`] bytes of
/// documents: the oldest go first (a row past the bytes keeps its fingerprint). A document kept
/// here replaces the front line's copy for the case (`manager_front_sent`), which the console
/// would not show beside it. Nothing else is written; no count changes.
pub(crate) fn keep_sent(
    conn: &Connection,
    case_id: &str,
    now: f64,
    evidence_version: i64,
    evidence_sha256: &str,
    profile_sha256: Option<&str>,
    document: Option<KeptDocument<'_>>,
) -> Result<()> {
    let instruction_version = document.and_then(|d| d.instruction_version);
    let document = document.map(|d| d.text).filter(|d| d.len() <= MAX_SENT_BYTES);
    let others: bool = conn.query_row("SELECT count(*)>0 FROM manager_review_sent_v2", [], |r| r.get(0))?;
    match instruction_version {
        // Version 1: where it always was, exactly as before while nothing else is kept.
        None if !others => {
            conn.execute(
                "INSERT OR REPLACE INTO manager_review_sent(case_id,day,evidence_version,evidence_sha256,profile_sha256,document) \
                 VALUES(?1,?2,?3,?4,?5,?6)",
                params![case_id, day_of(now), evidence_version, evidence_sha256, profile_sha256, document],
            )?;
            trim_rows(conn, "manager_review_sent", "manager_review_sent", conn.last_insert_rowid(), MAX_SENT_ROWS)?;
            trim(conn, &SENT_DOCUMENTS)?;
        }
        // Version 1 beside another version's rows: the next place across both.
        None => {
            conn.execute(
                &format!(
                    "INSERT OR REPLACE INTO manager_review_sent(seq,case_id,day,evidence_version,evidence_sha256,profile_sha256,\
                     document) VALUES(({NEXT_PLACE}),?1,?2,?3,?4,?5,?6)"
                ),
                params![case_id, day_of(now), evidence_version, evidence_sha256, profile_sha256, document],
            )?;
            conn.execute("DELETE FROM manager_review_sent_v2 WHERE case_id=?1", [case_id])?;
            trim_sent(conn)?;
        }
        // Another version: never where an older build reads (K6).
        Some(version) => {
            conn.execute(
                &format!(
                    "INSERT OR REPLACE INTO manager_review_sent_v2(seq,case_id,day,evidence_version,evidence_sha256,profile_sha256,\
                     document,instruction_version) VALUES(({NEXT_PLACE}),?1,?2,?3,?4,?5,?6,?7)"
                ),
                params![case_id, day_of(now), evidence_version, evidence_sha256, profile_sha256, document, version],
            )?;
            conn.execute("DELETE FROM manager_review_sent WHERE case_id=?1", [case_id])?;
            trim_sent(conn)?;
        }
    }
    // The front line's copy for this case is never shown beside this one: it goes.
    let front: bool =
        conn.query_row("SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name='manager_front_sent'", [], |r| r.get(0))?;
    if document.is_some() && front {
        conn.execute("DELETE FROM manager_front_sent WHERE case_id=?1", [case_id])?;
    }
    Ok(())
}

/// The next place across both tables of kept documents.
const NEXT_PLACE: &str =
    "SELECT coalesce(max(seq),0)+1 FROM (SELECT seq FROM manager_review_sent UNION ALL SELECT seq FROM manager_review_sent_v2)";

/// The one bound of both tables of kept documents (decision K6): together at most
/// [`MAX_SENT_ROWS`] rows and [`MAX_SENT_PAYLOAD`] bytes of documents (past it the oldest documents
/// go and their rows keep the fingerprint), each eviction counted under its own table's name, as
/// `manager_review_sent`'s own bound counts them. Held on every write of another version
/// ([`keep_sent`]), on every start ([`prepare`]) and on every daily prune ([`prune`]): after a
/// rollback the older build bounds `manager_review_sent` alone (K7). The oldest go first by the
/// time a row was written, to the day: its `day`, the one time every row of both tables has (an
/// older build writes no other), then by place (`seq`) within a day. An older build numbers its
/// own rows, so within the one day it wrote beside this build the order between the two tables
/// may not be the order of writing; across days it is.
fn trim_sent(conn: &Connection) -> Result<()> {
    const BOTH: &str = "SELECT 'manager_review_sent' AS t, seq, day, document FROM manager_review_sent \
         UNION ALL SELECT 'manager_review_sent_v2', seq, day, document FROM manager_review_sent_v2";
    let (rows, bytes): (i64, i64) = conn.query_row(
        &format!("SELECT count(*), coalesce(sum(octet_length(document)),0) FROM ({BOTH})"),
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if rows <= MAX_SENT_ROWS && bytes <= MAX_SENT_PAYLOAD {
        return Ok(());
    }
    let picked = |sql: &str, bound: i64| -> Result<Vec<(String, i64)>> {
        let mut statement = conn.prepare(sql)?;
        let rows = statement.query_map([bound], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    };
    let rows = picked(
        &format!("SELECT t, seq FROM (SELECT t, seq, row_number() OVER (ORDER BY day DESC, seq DESC, t DESC) AS n FROM ({BOTH})) WHERE n>?1"),
        MAX_SENT_ROWS,
    )?;
    for table in SENT_TABLES {
        let gone: Vec<i64> = rows.iter().filter(|(t, _)| t == table).map(|(_, s)| *s).collect();
        for seq in &gone {
            conn.execute(&format!("DELETE FROM {table} WHERE seq=?1"), [seq])?;
        }
        count_evicted(conn, table, gone.len() as u64)?;
    }
    let documents = picked(
        &format!(
            "SELECT t, seq FROM (SELECT t, seq, sum(octet_length(document)) OVER (ORDER BY day DESC, seq DESC, t DESC ROWS UNBOUNDED PRECEDING) \
             AS kept FROM ({BOTH}) WHERE document IS NOT NULL) WHERE kept>?1"
        ),
        MAX_SENT_PAYLOAD,
    )?;
    for table in SENT_TABLES {
        let emptied: Vec<i64> = documents.iter().filter(|(t, _)| t == table).map(|(_, s)| *s).collect();
        for seq in &emptied {
            conn.execute(&format!("UPDATE {table} SET document=NULL WHERE seq=?1"), [seq])?;
        }
        count_evicted(conn, &format!("{table}.documents"), emptied.len() as u64)?;
    }
    Ok(())
}

/// What a finished call came to.
pub(crate) struct Answer<'a> {
    pub outcome: &'static str,
    pub disposition: Option<&'a str>,
    pub confidence: Option<&'a str>,
    pub abstained: Option<bool>,
    /// A version 2 verdict's two answers, as codes (checked against the closed lists).
    pub rule_assessment: Option<&'a str>,
    pub proposed_action: Option<&'a str>,
    pub model: &'a str,
    /// The model the server named for this answer, when it named one (already a short plain
    /// name: `spud_ai::inference::http::served_model_of`).
    pub served_model: Option<&'a str>,
    pub millis: u64,
}

/// Write down a finished call: the case's row, the call's spacing and the day's counts.
pub(crate) fn finish(conn: &Connection, case_id: &str, asked_at: f64, answer: &Answer<'_>, next_at: f64, now: f64) -> Result<()> {
    let rule = answer.rule_assessment.filter(|r| RULE_ASSESSMENTS.contains(r));
    let proposal = answer.proposed_action.filter(|p| PROPOSALS.contains(p));
    conn.execute(
        "UPDATE manager_reviews SET answered_at=?2,outcome=?3,disposition=?4,confidence=?5,abstained=?6,model=?7,\
         rule_assessment=?8,proposed_action=?9,served_model=?10 WHERE case_id=?1",
        params![
            case_id,
            now,
            answer.outcome,
            answer.disposition,
            answer.confidence,
            answer.abstained,
            answer.model,
            rule,
            proposal,
            answer.served_model.filter(|m| served_name_ok(m))
        ],
    )?;
    conn.execute("UPDATE live_review_calls SET next_at=?1 WHERE at=?2", params![next_at, asked_at])?;
    let day = day_of(now);
    bump(conn, day, &format!("outcome.{}", answer.outcome), 1)?;
    if let Some(d) = answer.disposition.filter(|d| DISPOSITIONS.contains(d)) {
        bump(conn, day, &format!("verdict.{d}"), 1)?;
    }
    if let Some(r) = rule {
        bump(conn, day, &format!("rule.{r}"), 1)?;
    }
    if let Some(p) = proposal {
        bump(conn, day, &format!("proposed.{p}"), 1)?;
    }
    bump(conn, day, "answers", 1)?;
    bump(conn, day, "answer_ms_sum", answer.millis)?;
    raise(conn, day, "answer_ms_max", answer.millis)?;
    Ok(())
}

/// A served model name as kept: 1 to 128 of letters, digits and `. - _ : / @ +` (the library's
/// own rule; checked again here, since it goes to the store and to health).
pub(crate) fn served_name_ok(name: &str) -> bool {
    (1..=spud_ai::inference::http::SERVED_MODEL_MAX).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_:/@+".contains(&b))
}

/// The kept state: failures in a row, standing back until, the last call.
pub(crate) fn state(conn: &Connection) -> Result<(u32, f64, Option<f64>)> {
    Ok(conn
        .query_row("SELECT failures_in_a_row,standing_back_until,last_call_at FROM manager_review_state WHERE id=1", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?
        .unwrap_or((0, 0.0, None)))
}

pub(crate) fn set_failures(conn: &Connection, failures: u32, standing_back_until: f64) -> Result<()> {
    conn.execute(
        "INSERT INTO manager_review_state(id,failures_in_a_row,standing_back_until,last_call_at) VALUES(1,?1,?2,NULL) \
         ON CONFLICT(id) DO UPDATE SET failures_in_a_row=excluded.failures_in_a_row,\
         standing_back_until=excluded.standing_back_until",
        params![failures, standing_back_until],
    )?;
    Ok(())
}

/// The version 2 state: refusals as unknown in a row, and the day of a fallback to version 1.
pub(crate) fn contract_state(conn: &Connection) -> Result<(u32, Option<i64>)> {
    Ok(conn
        .query_row("SELECT unsupported_in_a_row,fallback_day FROM manager_review_contract WHERE id=1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?
        .unwrap_or((0, None)))
}

pub(crate) fn set_contract_state(conn: &Connection, in_a_row: u32, fallback_day: Option<i64>) -> Result<()> {
    conn.execute(
        "INSERT INTO manager_review_contract(id,unsupported_in_a_row,fallback_day) VALUES(1,?1,?2) \
         ON CONFLICT(id) DO UPDATE SET unsupported_in_a_row=excluded.unsupported_in_a_row,fallback_day=excluded.fallback_day",
        params![in_a_row, fallback_day],
    )?;
    Ok(())
}

/// The day counts of the two version 2 answers and of the versions asked, as health and the
/// brief show them.
pub(crate) fn answer_counts(counts: &std::collections::BTreeMap<String, u64>) -> serde_json::Value {
    let get = |name: &str| counts.get(name).copied().unwrap_or(0);
    let named = |prefix: &str, names: &[&str]| -> serde_json::Map<String, serde_json::Value> {
        names.iter().map(|n| ((*n).to_owned(), get(&format!("{prefix}.{n}")).into())).collect()
    };
    serde_json::json!({
        "asked_in_version": {"1": get("asked_v1"), "2": get("asked_v2")},
        "asked_in_evidence_version": {"1": get("asked_ev1"), "2": get("asked_ev2")},
        "rule_assessments": named("rule", &RULE_ASSESSMENTS),
        "proposed_actions": named("proposed", &PROPOSALS),
        "version_2_fallbacks": get("v2_fallback"),
        "qualification_calls": get("qualification_calls"),
    })
}

/// The day counts of cases not asked although a call was possible: evidence refused (by code)
/// and requests over the model's budget. Neither is a call, nor a model failure.
pub(crate) fn not_asked_counts(counts: &std::collections::BTreeMap<String, u64>) -> serde_json::Value {
    let get = |name: &str| counts.get(name).copied().unwrap_or(0);
    let refused: serde_json::Map<String, serde_json::Value> =
        EVIDENCE_REFUSALS.iter().map(|c| ((*c).to_owned(), get(&format!("evidence_refused.{c}")).into())).collect();
    serde_json::json!({"evidence_refused": refused, "evidence_over_budget": get("evidence_over_budget")})
}

/// Would-be cases waiting to be asked about.
pub(crate) fn waiting(conn: &Connection) -> Result<i64> {
    Ok(conn.query_row("SELECT count(*) FROM manager_review_would_be", [], |r| r.get(0))?)
}

// ------------------------------------------------------------------------ brief and export

/// The daily brief's review numbers for `day`, from a read-only connection to the hot queue.
/// `None` when no reviewer ever kept anything here.
pub(crate) fn brief_counts(conn: &Connection, day: i64) -> Result<Option<serde_json::Value>> {
    if !table_exists(conn, "manager_review_days")? {
        return Ok(None);
    }
    let counts = day_counts(conn, day)?;
    let get = |name: &str| counts.get(name).copied().unwrap_or(0);
    let mut outcomes = serde_json::Map::new();
    for o in OUTCOMES {
        outcomes.insert(o.to_owned(), get(&format!("outcome.{o}")).into());
    }
    let mut dispositions = serde_json::Map::new();
    for d in DISPOSITIONS {
        dispositions.insert(d.to_owned(), get(&format!("verdict.{d}")).into());
    }
    let answers = get("answers");
    let mut out = serde_json::json!({
        "calls": get("calls"),
        "by_outcome": outcomes,
        "verdicts_by_disposition": dispositions,
        "answer_ms_mean": get("answer_ms_sum").checked_div(answers),
        "answer_ms_longest": counts.get("answer_ms_max"),
        "would_be_decided_again": get("would_be_decided_again"),
        "not_asked": not_asked_counts(&counts),
    });
    if let (serde_json::Value::Object(map), serde_json::Value::Object(more)) = (&mut out, answer_counts(&counts)) {
        map.extend(more);
    }
    // Only on a state where advice mode ever ran, so a brief of any other is exactly as before.
    if has_advice(conn)?
        && let serde_json::Value::Object(map) = &mut out
    {
        map.insert("advice".into(), advice_counts(&counts));
        if counts.keys().any(|k| k.starts_with("from_front.")) {
            map.insert("from_front".into(), from_front_counts(&counts));
        }
    }
    Ok(Some(out))
}

/// A verdict kept for an agent record (`reviewed` of a decision line): by the record for a
/// would-be case, by the case record's digest for a case.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reviewed {
    /// `expected_activity`, `needs_review`, `suspicious` or `insufficient_evidence`.
    pub disposition: String,
    /// `low`, `medium` or `high`.
    pub confidence: String,
    pub abstained: bool,
    /// A version 2 verdict's rule assessment: `consistent`, `inconsistent` or `not_assessed`.
    /// Absent for a version 1 verdict. Recorded only: it decides nothing in this build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_assessment: Option<String>,
    /// A version 2 verdict's proposal: `none` or a class code. Absent for a version 1 verdict.
    /// Recorded only: it decides nothing in this build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposed_action: Option<String>,
}

impl Reviewed {
    /// Both version 2 answers are present and from the closed lists, or both are absent.
    pub fn answers_valid(&self) -> bool {
        match (&self.rule_assessment, &self.proposed_action) {
            (None, None) => true,
            (Some(r), Some(p)) => RULE_ASSESSMENTS.contains(&r.as_str()) && PROPOSALS.contains(&p.as_str()),
            _ => false,
        }
    }
    /// Carries the version 2 answers (a version 6 decision line).
    pub fn has_answers(&self) -> bool {
        self.rule_assessment.is_some()
    }
}

/// Look up the verdict kept for one agent record. `None` when there is none.
pub(crate) fn reviewed(conn: &Connection, record: i64, digest: Option<&str>) -> Result<Option<Reviewed>> {
    // A table an older build wrote has no answer columns: read them as absent.
    let answers = if has_column(conn, "manager_reviews", "rule_assessment")? {
        "rule_assessment,proposed_action"
    } else {
        "NULL,NULL"
    };
    // An answer asked in advice mode is not a verdict: it is never given out as one.
    let advice = if has_column(conn, "manager_reviews", "advice")? { "AND coalesce(advice,0)=0" } else { "" };
    type Row = (String, String, bool, Option<String>, Option<String>);
    let row: Option<Row> = conn
        .query_row(
            &format!(
                "SELECT disposition,confidence,coalesce(abstained,0),{answers} FROM manager_reviews WHERE outcome='verdict' \
                 AND disposition IS NOT NULL AND confidence IS NOT NULL {advice} \
                 AND ((kind='would_be' AND record=?1) OR (kind='queue' AND source_digest=?2)) LIMIT 1"
            ),
            params![record, digest],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;
    Ok(row.and_then(|(disposition, confidence, abstained, rule_assessment, proposed_action)| {
        // Both answers or neither: a half-written pair is shown as neither.
        let (rule_assessment, proposed_action) = match (rule_assessment, proposed_action) {
            (Some(r), Some(p)) => (Some(r), Some(p)),
            _ => (None, None),
        };
        let found = Reviewed { disposition, confidence, abstained, rule_assessment, proposed_action };
        (DISPOSITIONS.contains(&found.disposition.as_str())
            && matches!(found.confidence.as_str(), "low" | "medium" | "high")
            && found.answers_valid())
        .then_some(found)
    }))
}

/// The hot queue opened read-only for [`reviewed`], when it holds review rows at all.
pub(crate) fn open_reviews(state: &std::path::Path) -> Result<Option<spud_store::Db>> {
    let file = state.join("shadow-queue.sqlite");
    if !file.try_exists()? {
        return Ok(None);
    }
    let options = spud_store::OpenOptions {
        busy_timeout: std::time::Duration::from_millis(500),
        ..spud_store::OpenOptions::read_only()
    };
    let db = spud_store::open_ro(&spud_store::DbPath::new(&file)?, &options)?;
    Ok(table_exists(&db, "manager_reviews")?.then_some(db))
}

// ------------------------------------------------------------------------------ advice mode

const ADVICE_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS manager_review_advice(case_id TEXT PRIMARY KEY, source TEXT NOT NULL, \
     agent INTEGER NOT NULL, level INTEGER NOT NULL, at REAL NOT NULL, observed REAL NOT NULL, opened REAL NOT NULL, \
     offered REAL NOT NULL, body TEXT NOT NULL, facts TEXT NOT NULL, named INTEGER, record INTEGER, via TEXT);\
     CREATE INDEX IF NOT EXISTS manager_review_advice_offered ON manager_review_advice(offered);\
     CREATE TABLE IF NOT EXISTS manager_review_checks(at REAL NOT NULL);";

/// Columns advice mode adds to `manager_reviews` (table, name, type).
const ADVICE_COLUMNS: [(&str, &str, &str); 2] = [("manager_reviews", "advice", "INTEGER"), ("manager_reviews", "via", "TEXT")];

/// Ended cases kept for advice at most.
pub const MAX_ADVICE: i64 = 2048;
const ADVICE: Bound = Bound {
    table: "manager_review_advice",
    counted_as: "manager_review_advice",
    filter: "1",
    newest_first: "offered DESC, rowid DESC",
    max_rows: MAX_ADVICE,
    payload: "octet_length(body)",
    max_payload: MAX_ADVICE_BYTES,
    evict: Evict::Delete,
};
/// Why line 2 takes a case behind line 1: line 1 passed it on; it is the check sample of line
/// 1's would-clear cases; line 1 gave no answer (none within the wait, line 1 in fault or
/// standing back, or line 1 did not ask it for its own reasons).
pub const VIAS: [&str; 3] = ["passed_on", "check_sample", "front_not_answered"];

/// Create advice mode's table and columns. Idempotent; after [`prepare`].
pub(crate) fn prepare_advice(conn: &Connection) -> Result<()> {
    conn.execute_batch(ADVICE_SCHEMA)?;
    for (table, name, kind) in ADVICE_COLUMNS {
        if !has_column(conn, table, name)? {
            conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {name} {kind}"))?;
        }
    }
    Ok(())
}

/// Whether `manager_reviews` marks advice rows (advice mode ever ran on this state).
fn has_advice(conn: &Connection) -> Result<bool> {
    Ok(table_exists(conn, "manager_reviews")? && has_column(conn, "manager_reviews", "advice")?)
}

/// A case that has ended, offered by the closing step for advice.
pub(crate) struct AdviceOffer<'a> {
    pub event: &'a Map,
    /// A would-be case from agent records (`cases = "shadow"`), not in the queue.
    pub would_be: bool,
    /// Its record facts (not supplied for an alert-file case).
    pub facts: crate::closing::RecordFacts,
    /// The number of the stored record that names it.
    pub named: Option<i64>,
    /// The stored agent record a would-be case came from.
    pub record: Option<i64>,
    /// When it was made.
    pub opened: f64,
}

/// Keep an ended case to be asked about in advice mode, in the caller's transaction (the
/// closing step runs this in a savepoint of its own, so a failure here never undoes its
/// decision). Not kept: a case asked about already (a flow alert is kept like any other since
/// Wave 39D). Bounded: the oldest row goes first (counted).
pub(crate) fn put_advice(conn: &Connection, offer: &AdviceOffer<'_>, now: f64) -> Result<()> {
    let event = offer.event;
    let case_id = event.get("event_id").and_then(Value::as_str).ok_or(Error::new("invalid_event"))?;
    let asked: bool = conn.query_row("SELECT count(*)>0 FROM manager_reviews WHERE case_id=?1", [case_id], |r| r.get(0))?;
    if asked {
        return Ok(());
    }
    let rows: i64 = conn.query_row("SELECT count(*) FROM manager_review_advice WHERE case_id<>?1", [case_id], |r| r.get(0))?;
    if rows >= MAX_ADVICE {
        let n = conn.execute(
            "DELETE FROM manager_review_advice WHERE rowid IN (SELECT rowid FROM manager_review_advice WHERE case_id<>?2 \
             ORDER BY offered, rowid LIMIT ?1)",
            params![rows - MAX_ADVICE + 1, case_id],
        )?;
        bump(conn, day_of(now), "advice_evicted", n as u64)?;
        count_evicted(conn, ADVICE.counted_as, n as u64)?;
    }
    let level = event.get("detector_severity_raw").and_then(Value::as_i64).unwrap_or(0);
    let observed = event.get("observed_at").and_then(Value::as_number).and_then(spud_proto::Number::to_f64_lossy).unwrap_or(0.0);
    // When the manager stored it, as line 2 orders cases today: a queue case's own time.
    let at = if offer.would_be {
        offer.opened
    } else {
        conn.query_row("SELECT created FROM events WHERE id=?1", [case_id], |r| r.get::<_, f64>(0)).optional()?.unwrap_or(offer.opened)
    };
    let body = spud_proto::canonical::to_string(&Value::Object(event.clone()));
    conn.execute(
        "INSERT OR REPLACE INTO manager_review_advice(case_id,source,agent,level,at,observed,opened,offered,body,facts,named,record,via) \
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,NULL)",
        params![
            case_id,
            if offer.would_be { "would_be" } else { "queue" },
            crate::agent_decide::is_agent_case(event),
            level,
            at,
            observed,
            offer.opened,
            now,
            body,
            offer.facts.to_text(),
            offer.named,
            offer.record,
        ],
    )?;
    bump(conn, day_of(now), "advice_kept", 1)?;
    let evicted = trim(conn, &ADVICE)?;
    bump(conn, day_of(now), "advice_evicted", evicted)?;
    Ok(())
}

/// Drop ended cases kept for advice longer than a day (counted), and check-sample rows older
/// than an hour.
pub(crate) fn prune_advice(conn: &Connection, now: f64) -> Result<()> {
    let n = conn.execute("DELETE FROM manager_review_advice WHERE offered<?1", [now - TOO_OLD_SECONDS])?;
    bump(conn, day_of(now), "advice_too_old", n as u64)?;
    conn.execute("DELETE FROM manager_review_checks WHERE at<=?1 OR at>?2", [now - 3600.0, now + CLOCK_SLACK_SECONDS])?;
    // A case offered by a clock since corrected waits from now, not from a time still to come.
    conn.execute("UPDATE manager_review_advice SET offered=?1 WHERE offered>?2", [now, now + CLOCK_SLACK_SECONDS])?;
    Ok(())
}

/// Line 2 behind line 1: say why line 2 takes each kept case line 1 has answered, at most
/// `limit` per call, oldest first. From line 1's newest record of the case:
/// - `passed_on`: taken as `passed_on`;
/// - `would_clear`: one in `one_in` (the first of the UTC day, then every `one_in`th) is taken
///   as `check_sample`, while fewer than `max_per_hour / 10` (rounded up, so at least one) were
///   taken so in the last hour; any other is dropped, counted `would_clear_not_checked`;
/// - not asked or refused (line 1's own reasons): taken as `front_not_answered`;
/// - no record yet: waits; taken as `front_not_answered` once it has waited
///   [`crate::live_review::FRONT_WAIT_SECONDS`], or at once while line 1 is not answering
///   (`front_answering` false: in fault or standing back).
///
/// Each case is counted once, under `from_front.<code>`, so that per day line 2's candidates
/// behind line 1 are `passed_on + check_sample + front_not_answered`, and line 1's would-clear
/// cases seen here are `check_sample + would_clear_not_checked` (`from_front.would_clear`).
pub(crate) fn classify(conn: &Connection, now: f64, front_answering: bool, max_per_hour: u32, one_in: u64, limit: u32) -> Result<()> {
    let rows: Vec<(String, f64)> = {
        let mut statement =
            conn.prepare("SELECT case_id,offered FROM manager_review_advice WHERE via IS NULL ORDER BY offered,case_id LIMIT ?1")?;
        let rows = statement.query_map([limit], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect::<std::result::Result<_, _>>()?
    };
    if rows.is_empty() {
        return Ok(());
    }
    let front = table_exists(conn, "manager_front_answers")?;
    let day = day_of(now);
    let cap = i64::from(max_per_hour.div_ceil(10));
    for (case_id, offered) in rows {
        let said: Option<String> = if front {
            conn.query_row(
                "SELECT outcome FROM manager_front_answers WHERE case_id=?1 ORDER BY decided_at DESC, rowid DESC LIMIT 1",
                [&case_id],
                |r| r.get(0),
            )
            .optional()?
        } else {
            None
        };
        let via = match said.as_deref() {
            Some("passed_on") => "passed_on",
            Some("would_clear") => {
                let seen = day_counts_one(conn, day, "from_front.would_clear")?;
                bump(conn, day, "from_front.would_clear", 1)?;
                let checks: i64 = conn.query_row("SELECT count(*) FROM manager_review_checks WHERE at>?1", [now - 3600.0], |r| r.get(0))?;
                if seen % one_in.max(1) == 0 && checks < cap {
                    conn.execute("INSERT INTO manager_review_checks(at) VALUES(?1)", [now])?;
                    "check_sample"
                } else {
                    conn.execute("DELETE FROM manager_review_advice WHERE case_id=?1", [&case_id])?;
                    bump(conn, day, "from_front.would_clear_not_checked", 1)?;
                    continue;
                }
            }
            Some(_) => "front_not_answered",
            None if !front_answering || now - offered >= crate::live_review::FRONT_WAIT_SECONDS => "front_not_answered",
            None => continue,
        };
        conn.execute("UPDATE manager_review_advice SET via=?2 WHERE case_id=?1", params![case_id, via])?;
        bump(conn, day, &format!("from_front.{via}"), 1)?;
    }
    Ok(())
}

fn day_counts_one(conn: &Connection, day: i64, name: &str) -> Result<u64> {
    let v: Option<i64> =
        conn.query_row("SELECT value FROM manager_review_days WHERE day=?1 AND name=?2", params![day, name], |r| r.get(0)).optional()?;
    Ok(v.and_then(|v| u64::try_from(v).ok()).unwrap_or(0))
}

/// The ended cases that may be asked about in advice mode now, in the order line 2 asks today
/// ([`candidates`]: cases from agent records first, highest level, newest). Behind line 1
/// (`behind_front`) only the cases [`classify`] has taken. Left out, as today: cases asked about
/// already, would-be cases the closing step has already decided, rows older than a day.
#[cfg(test)]
pub(crate) fn advice_candidates(conn: &Connection, now: f64, limit: usize, behind_front: bool) -> Result<Vec<Candidate>> {
    advice_candidates_with_settle(conn, now, limit, behind_front, 0)
}

/// Like [`advice_candidates`], optionally holding medium/low non-agent (gateway/flow) cases for
/// `gateway_settle_seconds` so `spud-flowd` can flush its covering conversation slot before Line 2
/// gathers evidence. High/critical (`level >= 10`) and endpoint-sensor cases are never delayed.
pub(crate) fn advice_candidates_with_settle(
    conn: &Connection,
    now: f64,
    limit: usize,
    behind_front: bool,
    gateway_settle_seconds: u32,
) -> Result<Vec<Candidate>> {
    let limit = i64::try_from(limit).unwrap_or(64);
    let ledger: bool = conn.query_row("SELECT count(*)>0 FROM pragma_database_list WHERE name='closings'", [], |r| r.get(0))?;
    let decided = if ledger {
        "AND NOT (a.source='would_be' AND EXISTS (SELECT 1 FROM closings.auto_outcomes o WHERE o.case_id=a.case_id))"
    } else {
        ""
    };
    let via = if behind_front { "AND a.via IS NOT NULL" } else { "" };
    let settle_cutoff = now - f64::from(gateway_settle_seconds);
    let settle = if gateway_settle_seconds > 0 {
        "AND (a.agent = 1 OR a.level >= 10 OR a.observed <= ?3 OR a.offered <= ?3)"
    } else {
        ""
    };
    let front_table = table_exists(conn, "manager_front_answers")?;
    // Behind line 1 (docs/MODEL-LINES.md): line 1's calibrated `suspicious` probability may raise
    // a case's place in line 2's queue, never lower it. A stealth low/medium alert with
    // d_suspicious >= 0.50 is promoted into the high tier (10) so it does not starve behind noisy
    // routine bursts, while critical cases (>= 12) always stay above it.
    let order = if front_table {
        "ORDER BY a.agent DESC, \
         max(a.level, CASE \
             WHEN coalesce((SELECT f.d_suspicious FROM manager_front_answers f WHERE f.case_id=a.case_id AND f.d_suspicious IS NOT NULL ORDER BY f.decided_at DESC, f.rowid DESC LIMIT 1), 0.0) >= 0.50 THEN 10 \
             WHEN coalesce((SELECT f.d_suspicious FROM manager_front_answers f WHERE f.case_id=a.case_id AND f.d_suspicious IS NOT NULL ORDER BY f.decided_at DESC, f.rowid DESC LIMIT 1), 0.0) >= 0.25 THEN 7 \
             ELSE 0 END) DESC, \
         coalesce((SELECT f.d_suspicious FROM manager_front_answers f WHERE f.case_id=a.case_id AND f.d_suspicious IS NOT NULL ORDER BY f.decided_at DESC, f.rowid DESC LIMIT 1), 0.0) DESC, \
         a.at DESC, a.observed DESC, a.case_id"
    } else {
        "ORDER BY a.agent DESC, a.level DESC, a.at DESC, a.observed DESC, a.case_id"
    };
    let mut statement = conn.prepare(&format!(
        "SELECT case_id, source, agent, level, at, observed FROM manager_review_advice a WHERE offered>=?1 {via} \
         AND NOT EXISTS (SELECT 1 FROM manager_reviews r WHERE r.case_id=a.case_id) {decided} {settle} \
         {order} LIMIT ?2"
    ))?;
    let rows = if gateway_settle_seconds > 0 {
        statement
            .query_map(params![now - TOO_OLD_SECONDS, limit, settle_cutoff], |r| {
                Ok(Candidate {
                    case_id: r.get(0)?,
                    source: Source::Advice { would_be: r.get::<_, String>(1)? == "would_be" },
                    agent: r.get(2)?,
                    level: r.get(3)?,
                    at: r.get(4)?,
                    observed: r.get(5)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?
    } else {
        statement
            .query_map(params![now - TOO_OLD_SECONDS, limit], |r| {
                Ok(Candidate {
                    case_id: r.get(0)?,
                    source: Source::Advice { would_be: r.get::<_, String>(1)? == "would_be" },
                    agent: r.get(2)?,
                    level: r.get(3)?,
                    at: r.get(4)?,
                    observed: r.get(5)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?
    };
    Ok(rows)
}

/// An ended case taken to be asked about in advice mode.
pub(crate) struct AdviceRow {
    pub event: Map,
    pub facts: String,
    pub named: Option<i64>,
    pub record: Option<i64>,
    /// When the manager stored it.
    pub at: f64,
    /// Behind line 1: why line 2 took it.
    pub via: Option<String>,
}

/// Take a kept case's row (removing it), in the caller's transaction.
pub(crate) fn take_advice(conn: &Connection, case_id: &str) -> Result<Option<AdviceRow>> {
    type Row = (String, String, Option<i64>, Option<i64>, f64, Option<String>);
    let row: Option<Row> = conn
        .query_row("SELECT body,facts,named,record,at,via FROM manager_review_advice WHERE case_id=?1", [case_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
        })
        .optional()?;
    conn.execute("DELETE FROM manager_review_advice WHERE case_id=?1", [case_id])?;
    let Some((body, facts, named, record, at, via)) = row else { return Ok(None) };
    let event = would_be_event(&body, case_id)?;
    Ok(Some(AdviceRow { event, facts, named, record, at, via }))
}

/// Mark the review row [`begin`] just wrote as advice (and, behind line 1, why it was taken),
/// in the same transaction, and count the call as an advice call.
pub(crate) fn mark_advice(conn: &Connection, case_id: &str, via: Option<&str>, now: f64) -> Result<()> {
    conn.execute("UPDATE manager_reviews SET advice=1, via=?2 WHERE case_id=?1", params![case_id, via])?;
    bump(conn, day_of(now), "advice_calls", 1)?;
    Ok(())
}

/// Ended cases waiting to be asked about in advice mode (0 without the table).
pub(crate) fn advice_waiting(conn: &Connection) -> Result<i64> {
    if !table_exists(conn, "manager_review_advice")? {
        return Ok(0);
    }
    Ok(conn.query_row("SELECT count(*) FROM manager_review_advice", [], |r| r.get(0))?)
}

/// The day counts of advice mode, as health and the brief show them: calls asked as advice,
/// ended cases kept, dropped as too many or too old.
pub(crate) fn advice_counts(counts: &std::collections::BTreeMap<String, u64>) -> serde_json::Value {
    let get = |name: &str| counts.get(name).copied().unwrap_or(0);
    serde_json::json!({
        "calls": get("advice_calls"),
        "kept": get("advice_kept"),
        "evicted": get("advice_evicted"),
        "too_old": get("advice_too_old"),
    })
}

/// The day counts of line 2 behind line 1 ([`classify`]).
pub(crate) fn from_front_counts(counts: &std::collections::BTreeMap<String, u64>) -> serde_json::Value {
    let get = |name: &str| counts.get(name).copied().unwrap_or(0);
    serde_json::json!({
        "passed_on": get("from_front.passed_on"),
        "check_sample": get("from_front.check_sample"),
        "front_not_answered": get("from_front.front_not_answered"),
        "would_clear": get("from_front.would_clear"),
        "would_clear_not_checked": get("from_front.would_clear_not_checked"),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod advice_tests {
    use super::*;

    const T: f64 = 1_800_000_000.0;

    fn store() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        prepare(&conn).unwrap();
        prepare_advice(&conn).unwrap();
        crate::front_store::prepare(&conn).unwrap();
        conn
    }

    /// A kept case `id`, offered at `offered`.
    fn kept(conn: &Connection, id: &str, offered: f64) {
        conn.execute(
            "INSERT INTO manager_review_advice(case_id,source,agent,level,at,observed,opened,offered,body,facts) \
             VALUES(?1,'would_be',1,3,?2,?2,?2,?2,'{}','')",
            params![id, offered],
        )
        .unwrap();
    }

    /// Line 1's record of case `id`.
    fn said(conn: &Connection, id: &str, outcome: &str, code: &str) {
        let row = crate::front_store::Row { case_id: id, fingerprint: "f", outcome, code, ..Default::default() };
        crate::front_store::record(conn, &row, T).unwrap();
    }

    fn vias(conn: &Connection) -> Vec<(String, Option<String>)> {
        let mut s = conn.prepare("SELECT case_id,via FROM manager_review_advice ORDER BY case_id").unwrap();
        s.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(std::result::Result::unwrap).collect()
    }

    fn count(conn: &Connection, name: &str) -> u64 {
        day_counts(conn, day_of(T)).unwrap().get(name).copied().unwrap_or(0)
    }

    #[test]
    fn one_clear_in_ten_is_the_check_sample_within_a_tenth_of_the_budget() {
        let conn = store();
        for n in 0..25 {
            let id = format!("c{n:02}");
            kept(&conn, &id, T + f64::from(n));
            said(&conn, &id, "would_clear", "cleared");
        }
        classify(&conn, T + 100.0, true, 120, 10, 500).unwrap();
        let picked: Vec<String> = vias(&conn).into_iter().filter(|(_, v)| v.as_deref() == Some("check_sample")).map(|(c, _)| c).collect();
        assert_eq!(picked, ["c00", "c10", "c20"], "the first, then every tenth");
        assert_eq!(vias(&conn).len(), 3, "the other clears are left to line 1");
        assert_eq!((count(&conn, "from_front.would_clear"), count(&conn, "from_front.check_sample")), (25, 3));
        assert_eq!(count(&conn, "from_front.would_clear_not_checked"), 22);
        // A budget of 10 an hour allows one check an hour: the later picks are not checked.
        let conn = store();
        for n in 0..25 {
            let id = format!("c{n:02}");
            kept(&conn, &id, T + f64::from(n));
            said(&conn, &id, "would_clear", "cleared");
        }
        classify(&conn, T + 100.0, true, 10, 10, 500).unwrap();
        assert_eq!(vias(&conn), [("c00".to_owned(), Some("check_sample".to_owned()))]);
        assert_eq!(count(&conn, "from_front.would_clear_not_checked"), 24);
    }

    #[test]
    fn a_case_without_line_1_s_answer_waits_ten_minutes_unless_line_1_cannot_answer() {
        let conn = store();
        kept(&conn, "a", T);
        kept(&conn, "b", T);
        kept(&conn, "c", T);
        kept(&conn, "d", T);
        said(&conn, "a", "passed_on", "not_expected");
        said(&conn, "b", "refused", "busy");
        said(&conn, "c", "not_asked", "budget");
        classify(&conn, T + 60.0, true, 20, 10, 500).unwrap();
        let get = |conn: &Connection| vias(conn).into_iter().map(|(_, v)| v).collect::<Vec<_>>();
        let taken = |v: &str| Some(v.to_owned());
        assert_eq!(get(&conn), [taken("passed_on"), taken("front_not_answered"), taken("front_not_answered"), None]);
        classify(&conn, T + 599.0, true, 20, 10, 500).unwrap();
        assert_eq!(get(&conn)[3], None, "still waiting for line 1");
        classify(&conn, T + 600.0, true, 20, 10, 500).unwrap();
        assert_eq!(get(&conn)[3], taken("front_not_answered"), "waited ten minutes");
        // Each case counted once.
        assert_eq!((count(&conn, "from_front.passed_on"), count(&conn, "from_front.front_not_answered")), (1, 3));
        // Line 1 in fault or standing back: taken at once.
        let conn = store();
        kept(&conn, "e", T);
        classify(&conn, T + 1.0, false, 20, 10, 500).unwrap();
        assert_eq!(get(&conn), [taken("front_not_answered")]);
        // Only kept cases behind line 1 are candidates; without it every kept case is one.
        assert_eq!(advice_candidates(&conn, T + 2.0, 10, true).unwrap().len(), 1);
        kept(&conn, "f", T);
        assert_eq!(advice_candidates(&conn, T + 2.0, 10, true).unwrap().len(), 1);
        assert_eq!(advice_candidates(&conn, T + 2.0, 10, false).unwrap().len(), 2);
    }

    #[test]
    fn an_advice_answer_is_never_given_out_as_a_verdict() {
        let conn = store();
        let candidate = Candidate { case_id: "q".into(), source: Source::Advice { would_be: true }, agent: true, level: 3, at: T, observed: T };
        begin(&conn, &candidate, Some(7), None, T, T + 30.0, 2, 2, None).unwrap();
        let answer = Answer {
            outcome: "verdict",
            disposition: Some("expected_activity"),
            confidence: Some("high"),
            abstained: Some(false),
            rule_assessment: Some("consistent"),
            proposed_action: Some("none"),
            model: "m",
            served_model: None,
            millis: 1,
        };
        finish(&conn, "q", T, &answer, T + 30.0, T + 1.0).unwrap();
        assert!(reviewed(&conn, 7, None).unwrap().is_some(), "as a verdict before it is marked");
        mark_advice(&conn, "q", Some("passed_on"), T).unwrap();
        assert!(reviewed(&conn, 7, None).unwrap().is_none(), "advice is not a verdict");
        assert_eq!(count(&conn, "advice_calls"), 1);
    }

    #[test]
    fn line_1_suspicious_probability_raises_line_2_priority_and_never_demotes_critical() {
        let conn = store();
        let insert_case = |id: &str, level: i64, offered: f64| {
            conn.execute(
                "INSERT INTO manager_review_advice(case_id,source,agent,level,at,observed,opened,offered,body,facts,via) \
                 VALUES(?1,'would_be',1,?2,?3,?3,?3,?3,'{}','','passed_on')",
                params![id, level, offered],
            )
            .unwrap();
        };
        let front_prob = |id: &str, susp: f64| {
            let answer = spud_ai::front_line::FrontLineAnswer {
                model: "kev-4b".into(),
                elapsed_seconds: 0.3,
                disposition: spud_ai::front_line::DispositionAnswer {
                    choice: if susp >= 0.5 {
                        spud_proto::types::verdict::Disposition::Suspicious
                    } else {
                        spud_proto::types::verdict::Disposition::NeedsReview
                    },
                    probabilities: spud_ai::front_line::DispositionProbabilities {
                        expected_activity: 1.0 - susp,
                        needs_review: 0.0,
                        suspicious: susp,
                        insufficient_evidence: 0.0,
                    },
                    confidence: susp.max(1.0 - susp),
                },
                rule_assessment: spud_ai::front_line::RuleAnswer {
                    choice: spud_proto::types::verdict::RuleAssessment::Consistent,
                    probabilities: spud_ai::front_line::RuleProbabilities { consistent: 0.95, inconsistent: 0.03, not_assessed: 0.02 },
                    confidence: 0.95,
                },
                context_anomaly: None,
            };
            let row = crate::front_store::Row {
                case_id: id,
                fingerprint: "f",
                outcome: "passed_on",
                code: "passed_on:suspicious_bound",
                answer: Some(&answer),
                ..Default::default()
            };
            crate::front_store::record(&conn, &row, T).unwrap();
        };
        // Noisy newer high file-change burst (level 10, p_susp 0.01)
        insert_case("high_noise", 10, T + 30.0);
        front_prob("high_noise", 0.01);
        // Stealth low-severity attack (level 3, p_susp 0.88) -> boosted to high tier (10) ahead of high_noise!
        insert_case("stealth_low", 3, T + 10.0);
        front_prob("stealth_low", 0.88);
        // Real high-severity attack (level 10, p_susp 0.95) -> ahead of both
        insert_case("high_real", 10, T + 5.0);
        front_prob("high_real", 0.95);
        // Critical alert (level 12) with low Line 1 p_susp (0.01) -> NEVER demoted, stays #1!
        insert_case("crit_unboosted", 12, T + 1.0);
        front_prob("crit_unboosted", 0.01);

        let ordered: Vec<String> = advice_candidates(&conn, T + 60.0, 10, true).unwrap().into_iter().map(|c| c.case_id).collect();
        assert_eq!(ordered, ["crit_unboosted", "high_real", "stealth_low", "high_noise"]);
    }

    #[test]
    fn gateway_settle_seconds_holds_medium_gateway_cases_only() {
        let conn = store();
        let insert = |id: &str, agent: i64, level: i64, at: f64| {
            conn.execute(
                "INSERT INTO manager_review_advice(case_id,source,agent,level,at,observed,opened,offered,body,facts,via) \
                 VALUES(?1,'queue',?2,?3,?4,?4,?4,?4,'{}','','passed_on')",
                params![id, agent, level, at],
            )
            .unwrap();
        };
        insert("gw_medium", 0, 7, T);
        insert("gw_high", 0, 10, T);
        insert("agent_medium", 1, 7, T);

        // At T + 40s with 75s settle: agent_medium & gw_high proceed immediately; gw_medium waits.
        let early: Vec<String> = advice_candidates_with_settle(&conn, T + 40.0, 10, true, 75)
            .unwrap()
            .into_iter()
            .map(|c| c.case_id)
            .collect();
        assert_eq!(early, ["agent_medium", "gw_high"]);

        // At T + 80s (past 75s settle): gw_medium is now eligible too.
        let settled: Vec<String> = advice_candidates_with_settle(&conn, T + 80.0, 10, true, 75)
            .unwrap()
            .into_iter()
            .map(|c| c.case_id)
            .collect();
        assert_eq!(settled, ["agent_medium", "gw_high", "gw_medium"]);
    }
}
