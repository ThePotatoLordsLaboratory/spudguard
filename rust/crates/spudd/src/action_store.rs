//! What line 3, the big model ([`crate::live_action`]), keeps in the hot queue
//! (`shadow-queue.sqlite`, copied by backup v1).
//!
//! Created only when the site file has `[review.action]` and line 3 can work; without it nothing
//! here exists, exactly as before.
//!
//! - `manager_action_round_waiting`: cases with an action on the table, waiting for a round:
//!   offered by line 2 (a `suspicious` verdict with a class) and by the action step (a class's
//!   shadow decision is a would-act or a wait). The exact event, its record facts, the record
//!   that names it and whether that record is authenticated. At most [`MAX_WAITING`] rows and
//!   [`MAX_WAITING_BYTES`] of events (the oldest goes first, counted); a row older than a day is
//!   dropped (counted); a row is removed
//!   when its round starts. A case already in a round is not offered again.
//! - `manager_action_rounds`: one row per case line 3 took: asked and answered times, the model
//!   and its profile digest, the evidence fingerprint and where the document came from (`line2`:
//!   the stored document line 2 was shown; `built`: none was kept, so line 3 built one, kept in
//!   the row), the outcome and its reason code, the answer as codes (disposition, confidence,
//!   abstention, rule assessment, proposal), the model's summary and uncertainties as **untrusted
//!   text for the owner only** (bounded by the verdict contract; nothing that decides reads it),
//!   line 2's answer as codes, the class decided, the action step's decision with its reasons,
//!   the result (`would_act` or `would_not_act`) and the agreement outcome ([`AGREEMENTS`]). A
//!   case line 3 did not ask (its evidence refused or over budget) is a row with outcome
//!   `not_asked`, which is no round. Kept [`KEEP_DAYS`] days.
//! - `manager_action_round_days`: counts per UTC day. Kept [`KEEP_DAYS`] days.
//! - `manager_action_round_state`: one row: failures in a row, standing back until.
//! - `manager_action_round_cases`: for each case the action step decided while line 3 is on,
//!   whether the case's own record (or the record that names it) is authenticated, as the action
//!   step knew it; read when line 2 puts the case on the table. A day, at most
//!   [`MAX_CASES_NOTED`] rows.
//!
//! Nothing here is read by the closing step, the action step or the reviewer.
use crate::{Error, Result, front_store::CLOCK_SLACK_SECONDS};
use spud_proto::{Map, Value};
use spud_store::rusqlite::{Connection, OptionalExtension, params};

/// Days of rounds and day counts kept.
pub const KEEP_DAYS: i64 = 35;
/// Cases kept waiting for a round, at most.
pub const MAX_WAITING: i64 = 256;
/// Bytes of the events of waiting cases, at most ([`crate::queue_budget`]).
pub const MAX_WAITING_BYTES: i64 = crate::queue_budget::WAITING_PAYLOAD_BYTES;
const WAITING: crate::queue_budget::Bound = crate::queue_budget::Bound {
    table: "manager_action_round_waiting",
    counted_as: "manager_action_round_waiting",
    filter: "1",
    newest_first: "offered DESC, rowid DESC",
    max_rows: MAX_WAITING,
    payload: "octet_length(body)",
    max_payload: MAX_WAITING_BYTES,
    evict: crate::queue_budget::Evict::Delete,
};
/// Seconds after which a waiting case is too old to matter.
pub const TOO_OLD_SECONDS: f64 = 86_400.0;
/// Cases whose authentication is noted, at most.
pub const MAX_CASES_NOTED: i64 = 20_000;
/// Largest document kept in a round row: the evidence builder's own limit (12,000 canonical
/// bytes), so every document it makes is kept and the queue's plan counts no more than that.
pub const MAX_DOCUMENT_BYTES: usize = spud_ai::evidence_v2::MAX_DOCUMENT_BYTES;
/// The agreement outcomes, as counted (`agreement.<code>`). `disagreed` and `refused` carry a
/// code after a colon in the row (`disagreed:<why>`, `refused:<code>`).
pub const AGREEMENTS: [&str; 6] = ["agreed", "disagreed", "no_second_line", "advice_only", "timed_out", "refused"];
/// Why lines 2 and 3 did not agree (`disagreed:<why>`).
pub const DISAGREEMENTS: [&str; 10] = [
    "line3_expected",
    "line3_other_class",
    "line3_leans_harmless",
    "line3_not_for_it",
    "line2_expected",
    "line2_other_class",
    "line2_leans_harmless",
    "line2_not_for_it",
    "not_same_evidence",
    "no_class_on_table",
];
/// Outcomes of one call, as line 2 counts them, and `not_asked`.
pub const OUTCOMES: [&str; 6] = ["verdict", "invalid_answer", "timeout", "transport_error", "contract_unsupported", "not_asked"];

pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS manager_action_round_waiting(case_id TEXT PRIMARY KEY, \
     offered REAL NOT NULL, from_line2 INTEGER NOT NULL, from_actions INTEGER NOT NULL, body TEXT NOT NULL, \
     facts TEXT NOT NULL, named INTEGER, authenticated INTEGER NOT NULL, opened REAL NOT NULL);\
     CREATE INDEX IF NOT EXISTS manager_action_round_waiting_offered ON manager_action_round_waiting(offered);\
     CREATE TABLE IF NOT EXISTS manager_action_rounds(seq INTEGER PRIMARY KEY, case_id TEXT NOT NULL, \
     day INTEGER NOT NULL, asked_at REAL NOT NULL, answered_at REAL, triggers TEXT NOT NULL, model TEXT NOT NULL, \
     profile_sha256 TEXT, fingerprint TEXT, document_from TEXT, document TEXT, outcome TEXT NOT NULL, reason TEXT, \
     disposition TEXT, confidence TEXT, abstained INTEGER, rule_assessment TEXT, proposed_action TEXT, \
     summary_untrusted TEXT, uncertainty_untrusted TEXT, millis INTEGER, line2_disposition TEXT, \
     line2_confidence TEXT, line2_proposed TEXT, line2_advice INTEGER, line2_fingerprint TEXT, class TEXT, \
     decision TEXT, reasons TEXT, result TEXT, agreement TEXT);\
     CREATE INDEX IF NOT EXISTS manager_action_rounds_case ON manager_action_rounds(case_id);\
     CREATE INDEX IF NOT EXISTS manager_action_rounds_day ON manager_action_rounds(day);\
     CREATE TABLE IF NOT EXISTS manager_action_round_days(day INTEGER NOT NULL, name TEXT NOT NULL, \
     value INTEGER NOT NULL, PRIMARY KEY(day,name));\
     CREATE TABLE IF NOT EXISTS manager_action_round_state(id INTEGER PRIMARY KEY CHECK(id=1), \
     failures_in_a_row INTEGER NOT NULL, standing_back_until REAL NOT NULL);\
     CREATE TABLE IF NOT EXISTS manager_action_round_cases(case_id TEXT PRIMARY KEY, authenticated INTEGER NOT NULL, \
     at REAL NOT NULL);\
     CREATE INDEX IF NOT EXISTS manager_action_round_cases_at ON manager_action_round_cases(at);";

pub(crate) fn day_of(secs: f64) -> i64 {
    crate::brief_days::day_of(secs)
}

fn table_exists(conn: &Connection, table: &str) -> Result<bool> {
    Ok(conn.query_row("SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name=?1", [table], |r| r.get(0))?)
}

fn has_column(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    Ok(conn.query_row("SELECT count(*)>0 FROM pragma_table_info(?1) WHERE name=?2", [table, column], |r| r.get(0))?)
}

/// Create the tables. Idempotent.
pub(crate) fn prepare(conn: &Connection) -> Result<()> {
    conn.execute_batch(SCHEMA)?;
    Ok(())
}

pub(crate) fn bump(conn: &Connection, day: i64, name: &str, by: u64) -> Result<()> {
    if by > 0 {
        conn.execute(
            "INSERT INTO manager_action_round_days(day,name,value) VALUES(?1,?2,?3) \
             ON CONFLICT(day,name) DO UPDATE SET value=value+excluded.value",
            params![day, name, i64::try_from(by).unwrap_or(i64::MAX)],
        )?;
    }
    Ok(())
}

/// The day's counts, by name (at most 256 names).
pub(crate) fn day_counts(conn: &Connection, day: i64) -> Result<std::collections::BTreeMap<String, u64>> {
    let mut statement = conn.prepare("SELECT name,value FROM manager_action_round_days WHERE day=?1 ORDER BY name LIMIT 256")?;
    let rows = statement.query_map([day], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
    let mut out = std::collections::BTreeMap::new();
    for row in rows {
        let (name, value) = row?;
        out.insert(name, u64::try_from(value).unwrap_or(0));
    }
    Ok(out)
}

// ----------------------------------------------------------------------------------- offers

/// Who put a case on the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Trigger {
    /// Line 2 said `suspicious` with a class.
    Line2,
    /// A class's shadow decision is a would-act or a wait.
    Actions,
}

/// A case offered for a round.
pub(crate) struct Offer<'a> {
    pub event: &'a Map,
    pub facts: crate::closing::RecordFacts,
    pub named: Option<i64>,
    /// The case's own record (or the record that names it) is authenticated
    /// ([`crate::actions::source_authenticated`]).
    pub authenticated: bool,
    pub opened: f64,
    pub trigger: Trigger,
}

/// Keep a case for a round, in the caller's transaction. Nothing happens when line 3's tables do
/// not exist (line 3 is not on), or when the case already had a round. A case offered twice keeps
/// its first offer time, both triggers, and is authenticated only if every offer said so.
/// Bounded: the oldest row goes first (counted).
pub(crate) fn offer(conn: &Connection, offer: &Offer<'_>, now: f64) -> Result<()> {
    if !table_exists(conn, "manager_action_round_waiting")? {
        return Ok(());
    }
    let case_id = offer.event.get("event_id").and_then(Value::as_str).ok_or(Error::new("invalid_event"))?;
    let had: bool = conn.query_row("SELECT count(*)>0 FROM manager_action_rounds WHERE case_id=?1", [case_id], |r| r.get(0))?;
    if had {
        return Ok(());
    }
    let (line2, actions) = match offer.trigger {
        Trigger::Line2 => (1, 0),
        Trigger::Actions => (0, 1),
    };
    let body = spud_proto::canonical::to_string(&Value::Object(offer.event.clone()));
    let fresh: bool =
        conn.query_row("SELECT count(*)=0 FROM manager_action_round_waiting WHERE case_id=?1", [case_id], |r| r.get(0))?;
    conn.execute(
        "INSERT INTO manager_action_round_waiting(case_id,offered,from_line2,from_actions,body,facts,named,authenticated,opened) \
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9) ON CONFLICT(case_id) DO UPDATE SET \
         from_line2=max(from_line2,excluded.from_line2), from_actions=max(from_actions,excluded.from_actions), \
         authenticated=min(authenticated,excluded.authenticated), named=coalesce(named,excluded.named)",
        params![case_id, now, line2, actions, body, offer.facts.to_text(), offer.named, offer.authenticated, offer.opened],
    )?;
    let day = day_of(now);
    bump(conn, day, &format!("offered.{}", if line2 == 1 { "line2" } else { "actions" }), 1)?;
    if fresh {
        let rows: i64 = conn.query_row("SELECT count(*) FROM manager_action_round_waiting", [], |r| r.get(0))?;
        if rows > MAX_WAITING {
            let n = conn.execute(
                "DELETE FROM manager_action_round_waiting WHERE case_id IN (SELECT case_id FROM manager_action_round_waiting \
                 WHERE case_id<>?2 ORDER BY offered, case_id LIMIT ?1)",
                params![rows - MAX_WAITING, case_id],
            )?;
            bump(conn, day, "waiting_dropped", n as u64)?;
            crate::queue_budget::count_evicted(conn, WAITING.counted_as, n as u64)?;
        }
    }
    let n = crate::queue_budget::trim(conn, &WAITING)?;
    bump(conn, day, "waiting_dropped", n)?;
    Ok(())
}

/// Note whether a case the action step decided has an authenticated record, in the caller's
/// transaction. Nothing happens when line 3's tables do not exist. Bounded: the oldest go first.
pub(crate) fn note_case(conn: &Connection, case_id: &str, authenticated: bool, now: f64) -> Result<()> {
    if !table_exists(conn, "manager_action_round_cases")? {
        return Ok(());
    }
    conn.execute(
        "INSERT OR REPLACE INTO manager_action_round_cases(case_id,authenticated,at) VALUES(?1,?2,?3)",
        params![case_id, authenticated, now],
    )?;
    let rows: i64 = conn.query_row("SELECT count(*) FROM manager_action_round_cases", [], |r| r.get(0))?;
    if rows > MAX_CASES_NOTED {
        conn.execute(
            "DELETE FROM manager_action_round_cases WHERE case_id IN (SELECT case_id FROM manager_action_round_cases \
             ORDER BY at, case_id LIMIT ?1)",
            [rows - MAX_CASES_NOTED],
        )?;
    }
    Ok(())
}

/// Whether the action step noted the case's record as authenticated; false when it noted
/// nothing (not decided by it, or too long ago): nothing then acts on a guest for it.
pub(crate) fn case_authenticated(conn: &Connection, case_id: &str) -> Result<bool> {
    if !table_exists(conn, "manager_action_round_cases")? {
        return Ok(false);
    }
    Ok(conn
        .query_row("SELECT authenticated FROM manager_action_round_cases WHERE case_id=?1", [case_id], |r| r.get(0))
        .optional()?
        .unwrap_or(false))
}

/// A case waiting for a round.
pub(crate) struct Waiting {
    pub case_id: String,
    pub event: Map,
    pub facts: crate::closing::RecordFacts,
    pub named: Option<i64>,
    pub authenticated: bool,
    pub opened: f64,
    pub from_line2: bool,
    pub from_actions: bool,
}

impl Waiting {
    /// The triggers as one code: `line2`, `actions` or `line2+actions`.
    pub(crate) fn triggers(&self) -> &'static str {
        match (self.from_line2, self.from_actions) {
            (true, true) => "line2+actions",
            (true, false) => "line2",
            _ => "actions",
        }
    }
}

/// Cases ready for a round at `now`, oldest offer first, at most `limit`: a case line 2 put on the
/// table; a case the action step put there once line 2 has answered about it (any outcome), or
/// once it waited `line2_wait` seconds for line 2 (or was offered by a clock since corrected,
/// ahead of now), or at once when line 2 keeps no answers.
pub(crate) fn ready(conn: &Connection, now: f64, line2_wait: f64, limit: u32) -> Result<Vec<String>> {
    let answered = if table_exists(conn, "manager_reviews")? {
        "OR EXISTS (SELECT 1 FROM manager_reviews r WHERE r.case_id=w.case_id AND r.outcome<>'asked')"
    } else {
        "OR 1=1"
    };
    let mut statement = conn.prepare(&format!(
        "SELECT case_id FROM manager_action_round_waiting w WHERE from_line2=1 OR offered<=?1 OR offered>?3 {answered} \
         ORDER BY offered, case_id LIMIT ?2"
    ))?;
    let rows = statement.query_map(params![now - line2_wait, limit, now + CLOCK_SLACK_SECONDS], |r| r.get(0))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Whether any case waits.
pub(crate) fn waiting_count(conn: &Connection) -> Result<i64> {
    Ok(conn.query_row("SELECT count(*) FROM manager_action_round_waiting", [], |r| r.get(0))?)
}

/// Take a waiting case (the row is removed). `None` when it is gone.
pub(crate) fn take(conn: &Connection, case_id: &str) -> Result<Option<Waiting>> {
    type Row = (f64, bool, bool, String, String, Option<i64>, bool, f64);
    let row: Option<Row> = conn
        .query_row(
            "SELECT offered,from_line2,from_actions,body,facts,named,authenticated,opened FROM manager_action_round_waiting \
             WHERE case_id=?1",
            [case_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?)),
        )
        .optional()?;
    let Some((_, from_line2, from_actions, body, facts, named, authenticated, opened)) = row else { return Ok(None) };
    conn.execute("DELETE FROM manager_action_round_waiting WHERE case_id=?1", [case_id])?;
    let event = crate::review_store::would_be_event(&body, case_id)?;
    Ok(Some(Waiting {
        case_id: case_id.to_owned(),
        event,
        facts: crate::closing::RecordFacts::from_text(&facts),
        named,
        authenticated,
        opened,
        from_line2,
        from_actions,
    }))
}

/// Drop waiting cases too old to matter, and (once a day) rounds and day counts older than
/// [`KEEP_DAYS`].
pub(crate) fn prune(conn: &Connection, now: f64, daily: bool) -> Result<()> {
    let n = conn.execute("DELETE FROM manager_action_round_waiting WHERE offered<?1", [now - TOO_OLD_SECONDS])?;
    bump(conn, day_of(now), "waiting_too_old", n as u64)?;
    conn.execute("DELETE FROM manager_action_round_cases WHERE at<?1", [now - TOO_OLD_SECONDS])?;
    if daily {
        let keep = day_of(now).saturating_sub(KEEP_DAYS);
        conn.execute("DELETE FROM manager_action_rounds WHERE day<?1", [keep])?;
        conn.execute("DELETE FROM manager_action_round_days WHERE day<?1", [keep])?;
    }
    Ok(())
}

// ------------------------------------------------------------------------------- documents

/// The evidence version 2 document line 2 was shown for the case in instruction `version`, with
/// its fingerprint, when one was kept (decisions K5, K6): version 1's from `manager_review_sent`,
/// another version's from `manager_review_sent_v2`. A document kept for another version is not
/// returned: the caller gathers afresh.
pub(crate) fn stored_document(
    conn: &Connection,
    case_id: &str,
    version: spud_ai::evidence_v2::InstructionVersion,
) -> Result<Option<(String, String)>> {
    let (table, sql) = if version == spud_ai::evidence_v2::InstructionVersion::V1 {
        (
            "manager_review_sent",
            "SELECT evidence_sha256,document FROM manager_review_sent WHERE case_id=?1 AND evidence_version=2 \
             AND document IS NOT NULL AND ?2=1",
        )
    } else {
        (
            "manager_review_sent_v2",
            "SELECT evidence_sha256,document FROM manager_review_sent_v2 WHERE case_id=?1 AND evidence_version=2 \
             AND document IS NOT NULL AND instruction_version=?2",
        )
    };
    if !table_exists(conn, table)? {
        return Ok(None);
    }
    Ok(conn.query_row(sql, params![case_id, version.number()], |r| Ok((r.get(0)?, r.get(1)?))).optional()?)
}

/// Line 2's answer about a case, as codes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Line2 {
    pub outcome: String,
    pub disposition: Option<String>,
    pub confidence: Option<String>,
    pub abstained: bool,
    pub proposed_action: Option<String>,
    pub advice: bool,
    pub model: Option<String>,
    /// The fingerprint of the evidence line 2 was shown, and its profile's digest
    /// (`manager_review_sent`), when kept.
    pub fingerprint: Option<String>,
    pub profile_sha256: Option<String>,
    /// The model line 2's server named for its answer (`manager_reviews.served_model`), when kept.
    pub served_model: Option<String>,
}

/// Line 2's row about the case, when it has one, with the fingerprint and profile kept beside the
/// document of instruction `version` (the table line 3's document comes from: [`stored_document`];
/// decision K8).
pub(crate) fn line2(conn: &Connection, case_id: &str, version: spud_ai::evidence_v2::InstructionVersion) -> Result<Option<Line2>> {
    if !table_exists(conn, "manager_reviews")? {
        return Ok(None);
    }
    let proposed = if has_column(conn, "manager_reviews", "proposed_action")? { "proposed_action" } else { "NULL" };
    let advice = if has_column(conn, "manager_reviews", "advice")? { "coalesce(advice,0)" } else { "0" };
    let served = if has_column(conn, "manager_reviews", "served_model")? { "served_model" } else { "NULL" };
    type Row = (String, Option<String>, Option<String>, bool, Option<String>, bool, Option<String>, Option<String>);
    let row: Option<Row> = conn
        .query_row(
            &format!(
                "SELECT outcome,disposition,confidence,coalesce(abstained,0),{proposed},{advice},model,{served} \
                 FROM manager_reviews WHERE case_id=?1"
            ),
            [case_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?)),
        )
        .optional()?;
    let Some((outcome, disposition, confidence, abstained, proposed_action, advice, model, served_model)) = row else {
        return Ok(None);
    };
    let (table, sql) = if version == spud_ai::evidence_v2::InstructionVersion::V1 {
        ("manager_review_sent", "SELECT evidence_sha256,profile_sha256 FROM manager_review_sent WHERE case_id=?1 AND ?2=1")
    } else {
        (
            "manager_review_sent_v2",
            "SELECT evidence_sha256,profile_sha256 FROM manager_review_sent_v2 WHERE case_id=?1 AND instruction_version=?2",
        )
    };
    let sent: Option<(String, Option<String>)> = if table_exists(conn, table)? {
        conn.query_row(sql, params![case_id, version.number()], |r| Ok((r.get(0)?, r.get(1)?))).optional()?
    } else {
        None
    };
    let (fingerprint, profile_sha256) = match sent {
        Some((f, p)) => (Some(f), p),
        None => (None, None),
    };
    let served_model = served_model.filter(|m| crate::review_store::served_name_ok(m));
    Ok(Some(Line2 {
        outcome,
        disposition,
        confidence,
        abstained,
        proposed_action,
        advice,
        model,
        fingerprint,
        profile_sha256,
        served_model,
    }))
}

// ---------------------------------------------------------------------------------- rounds

/// A round as it starts, or a case line 3 did not ask.
pub(crate) struct Begin<'a> {
    pub case_id: &'a str,
    pub triggers: &'a str,
    pub model: &'a str,
    pub profile_sha256: Option<&'a str>,
    pub fingerprint: Option<&'a str>,
    pub document_from: Option<&'a str>,
    /// Kept only for a document line 3 built itself (line 2's is in `manager_review_sent`).
    pub document: Option<&'a str>,
}

/// Write down a round being started: its row, its place in the shared hourly budget
/// (`live_review_calls`, as line 2's calls) and the day's count. Returns the row's number.
pub(crate) fn begin(conn: &Connection, round: &Begin<'_>, now: f64, next_at: f64) -> Result<i64> {
    conn.execute("INSERT INTO live_review_calls(at,next_at) VALUES(?1,?2)", params![now, next_at])?;
    begin_row(conn, round, now)
}

/// The round's row and the day's counts, without a place in the shared hourly budget: the
/// harness door's rounds ([`crate::live_action::door`]), whose driver asks its own model.
pub(crate) fn begin_row(conn: &Connection, round: &Begin<'_>, now: f64) -> Result<i64> {
    let document = round.document.filter(|d| d.len() <= MAX_DOCUMENT_BYTES);
    conn.execute(
        "INSERT INTO manager_action_rounds(case_id,day,asked_at,triggers,model,profile_sha256,fingerprint,document_from,\
         document,outcome) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,'asked')",
        params![
            round.case_id,
            day_of(now),
            now,
            round.triggers,
            round.model,
            round.profile_sha256,
            round.fingerprint,
            round.document_from,
            document
        ],
    )?;
    let seq = conn.last_insert_rowid();
    bump(conn, day_of(now), "rounds", 1)?;
    bump(conn, day_of(now), &format!("document.{}", round.document_from.unwrap_or("none")), 1)?;
    Ok(seq)
}

/// Write down a case line 3 did not ask, with the reason code: a row (no round) and the day's
/// count. No place in the budget is taken.
pub(crate) fn not_asked(conn: &Connection, round: &Begin<'_>, code: &str, now: f64) -> Result<()> {
    conn.execute(
        "INSERT INTO manager_action_rounds(case_id,day,asked_at,answered_at,triggers,model,profile_sha256,outcome,reason) \
         VALUES(?1,?2,?3,?3,?4,?5,?6,'not_asked',?7)",
        params![round.case_id, day_of(now), now, round.triggers, round.model, round.profile_sha256, code],
    )?;
    bump(conn, day_of(now), &format!("not_asked.{code}"), 1)
}

/// Rounds started on the UTC day of `now` (a case not asked is no round).
pub(crate) fn rounds_today(conn: &Connection, now: f64) -> Result<u32> {
    let n: i64 = conn.query_row(
        "SELECT count(*) FROM manager_action_rounds WHERE day=?1 AND outcome<>'not_asked'",
        [day_of(now)],
        |r| r.get(0),
    )?;
    Ok(u32::try_from(n).unwrap_or(u32::MAX))
}

/// What a finished round came to.
#[derive(Clone, Debug, Default)]
pub(crate) struct Answer {
    pub outcome: &'static str,
    pub reason: Option<String>,
    pub disposition: Option<String>,
    pub confidence: Option<String>,
    pub abstained: Option<bool>,
    pub rule_assessment: Option<String>,
    pub proposed_action: Option<String>,
    /// The model's own words: untrusted, for the owner only.
    pub summary: Option<String>,
    pub uncertainty: Option<String>,
    pub millis: u64,
    pub line2: Option<Line2>,
    pub class: Option<&'static str>,
    pub decision: Option<&'static str>,
    pub reasons: Option<String>,
    pub result: Option<&'static str>,
    /// One of [`AGREEMENTS`], with `:<code>` for `disagreed` and `refused`.
    pub agreement: String,
}

/// The agreement's counted name: the part before a colon.
pub(crate) fn agreement_kind(agreement: &str) -> &str {
    agreement.split(':').next().unwrap_or(agreement)
}

/// Write down a finished round: its row, the call's spacing and the day's counts.
pub(crate) fn finish(conn: &Connection, seq: i64, asked_at: f64, answer: &Answer, next_at: f64, now: f64) -> Result<()> {
    finish_row(conn, seq, answer, now)?;
    conn.execute("UPDATE live_review_calls SET next_at=?1 WHERE at=?2", params![next_at, asked_at])?;
    Ok(())
}

/// Write down a finished round's row and the day's counts, for both drivers (the harness door's
/// rounds have no place in the shared schedule).
pub(crate) fn finish_row(conn: &Connection, seq: i64, answer: &Answer, now: f64) -> Result<()> {
    let l2 = answer.line2.clone().unwrap_or_default();
    conn.execute(
        "UPDATE manager_action_rounds SET answered_at=?2,outcome=?3,reason=?4,disposition=?5,confidence=?6,abstained=?7,\
         rule_assessment=?8,proposed_action=?9,summary_untrusted=?10,uncertainty_untrusted=?11,millis=?12,\
         line2_disposition=?13,line2_confidence=?14,line2_proposed=?15,line2_advice=?16,line2_fingerprint=?17,\
         class=?18,decision=?19,reasons=?20,result=?21,agreement=?22 WHERE seq=?1",
        params![
            seq,
            now,
            answer.outcome,
            answer.reason,
            answer.disposition,
            answer.confidence,
            answer.abstained,
            answer.rule_assessment,
            answer.proposed_action,
            answer.summary,
            answer.uncertainty,
            i64::try_from(answer.millis).unwrap_or(i64::MAX),
            answer.line2.as_ref().and(l2.disposition.as_deref()),
            answer.line2.as_ref().and(l2.confidence.as_deref()),
            answer.line2.as_ref().and(l2.proposed_action.as_deref()),
            answer.line2.as_ref().map(|_| l2.advice),
            answer.line2.as_ref().and(l2.fingerprint.as_deref()),
            answer.class,
            answer.decision,
            answer.reasons,
            answer.result,
            answer.agreement,
        ],
    )?;
    let day = day_of(now);
    bump(conn, day, &format!("outcome.{}", answer.outcome), 1)?;
    bump(conn, day, &format!("agreement.{}", agreement_kind(&answer.agreement)), 1)?;
    if let Some((kind, why)) = answer.agreement.split_once(':') {
        bump(conn, day, &format!("{kind}.{why}"), 1)?;
    }
    if let Some(result) = answer.result {
        bump(conn, day, &format!("result.{result}"), 1)?;
    }
    bump(conn, day, "answer_ms_sum", answer.millis)?;
    Ok(())
}

/// Write down a decision made before a round ends (the harness door: a proposal decided while its
/// session stays open): the answer's codes, line 2's, the class, the decision and its reasons.
/// The outcome stays `asked` and nothing is counted until the round ends ([`finish_row`] or
/// [`finish_interrupted`]), so a decision made before a session dies stays in the record.
pub(crate) fn note_decision(conn: &Connection, seq: i64, answer: &Answer) -> Result<()> {
    let l2 = answer.line2.clone().unwrap_or_default();
    conn.execute(
        "UPDATE manager_action_rounds SET disposition=?2,confidence=?3,abstained=?4,rule_assessment=?5,proposed_action=?6,\
         summary_untrusted=?7,uncertainty_untrusted=?8,line2_disposition=?9,line2_confidence=?10,line2_proposed=?11,\
         line2_advice=?12,line2_fingerprint=?13,class=?14,decision=?15,reasons=?16 WHERE seq=?1 AND outcome='asked'",
        params![
            seq,
            answer.disposition,
            answer.confidence,
            answer.abstained,
            answer.rule_assessment,
            answer.proposed_action,
            answer.summary,
            answer.uncertainty,
            answer.line2.as_ref().and(l2.disposition.as_deref()),
            answer.line2.as_ref().and(l2.confidence.as_deref()),
            answer.line2.as_ref().and(l2.proposed_action.as_deref()),
            answer.line2.as_ref().map(|_| l2.advice),
            answer.line2.as_ref().and(l2.fingerprint.as_deref()),
            answer.class,
            answer.decision,
            answer.reasons,
        ],
    )?;
    Ok(())
}

/// Write down a round that ended without line 3's answer (a harness door session that died, or
/// one open when the manager stopped): `outcome` and `reason` codes, the agreement `timed_out` or
/// `refused:<code>`, the result `would_not_act`, and the day's counts. A decision noted earlier
/// ([`note_decision`]) stays in the row. Nothing happens to a round that already ended.
pub(crate) fn finish_interrupted(conn: &Connection, seq: i64, outcome: &'static str, reason: &str, agreement: &str, now: f64) -> Result<()> {
    let n = conn.execute(
        "UPDATE manager_action_rounds SET answered_at=?2,outcome=?3,reason=?4,agreement=?5,result='would_not_act' \
         WHERE seq=?1 AND outcome='asked'",
        params![seq, now, outcome, reason, agreement],
    )?;
    if n == 0 {
        return Ok(());
    }
    let day = day_of(now);
    bump(conn, day, &format!("outcome.{outcome}"), 1)?;
    bump(conn, day, &format!("agreement.{}", agreement_kind(agreement)), 1)?;
    if let Some((kind, why)) = agreement.split_once(':') {
        bump(conn, day, &format!("{kind}.{why}"), 1)?;
    }
    bump(conn, day, "result.would_not_act", 1)
}

/// Keep the place of the round asked at `asked_at` in the shared schedule until at least
/// `until` (never earlier than it was).
pub(crate) fn hold_schedule(conn: &Connection, asked_at: f64, until: f64) -> Result<()> {
    conn.execute("UPDATE live_review_calls SET next_at=max(next_at,?1) WHERE at=?2", params![until, asked_at])?;
    Ok(())
}

/// A round the overall deadline (`[review.action] load_wait_seconds`) passed: `timed_out` now,
/// whatever comes later. The call's place in the budget stays.
pub(crate) fn deadline_passed(conn: &Connection, seq: i64, now: f64) -> Result<()> {
    conn.execute(
        "UPDATE manager_action_rounds SET answered_at=?2,outcome='timeout',reason='round_deadline',agreement='timed_out',\
         result='would_not_act' WHERE seq=?1",
        params![seq, now],
    )?;
    let day = day_of(now);
    bump(conn, day, "outcome.timeout", 1)?;
    bump(conn, day, "agreement.timed_out", 1)?;
    bump(conn, day, "result.would_not_act", 1)
}

/// The kept state: failures in a row, standing back until.
pub(crate) fn state(conn: &Connection) -> Result<(u32, f64)> {
    Ok(conn
        .query_row("SELECT failures_in_a_row,standing_back_until FROM manager_action_round_state WHERE id=1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?
        .unwrap_or((0, 0.0)))
}

pub(crate) fn set_state(conn: &Connection, failures: u32, standing_back_until: f64) -> Result<()> {
    conn.execute(
        "INSERT INTO manager_action_round_state(id,failures_in_a_row,standing_back_until) VALUES(1,?1,?2) \
         ON CONFLICT(id) DO UPDATE SET failures_in_a_row=excluded.failures_in_a_row, \
         standing_back_until=excluded.standing_back_until",
        params![failures, standing_back_until],
    )?;
    Ok(())
}

/// The last round's start, when there was one.
pub(crate) fn last_round_at(conn: &Connection) -> Result<Option<f64>> {
    Ok(conn.query_row("SELECT max(asked_at) FROM manager_action_rounds WHERE outcome<>'not_asked'", [], |r| r.get(0))?)
}

/// The counts of a day as one object: rounds, by agreement, by result, by outcome, not asked,
/// offers. Codes and counts only.
pub(crate) fn counts_object(counts: &std::collections::BTreeMap<String, u64>) -> serde_json::Value {
    let get = |name: &str| counts.get(name).copied().unwrap_or(0);
    let prefixed = |prefix: &str| {
        let mut out = serde_json::Map::new();
        for (name, value) in counts {
            if let Some(rest) = name.strip_prefix(prefix) {
                out.insert(rest.to_owned(), (*value).into());
            }
        }
        serde_json::Value::Object(out)
    };
    let fixed = |prefix: &str, known: &[&str]| {
        let mut out = serde_json::Map::new();
        for code in known {
            out.insert((*code).to_owned(), get(&format!("{prefix}{code}")).into());
        }
        serde_json::Value::Object(out)
    };
    serde_json::json!({
        "rounds": get("rounds"),
        "by_agreement": fixed("agreement.", &AGREEMENTS),
        "disagreed": fixed("disagreed.", &DISAGREEMENTS),
        "refused": prefixed("refused."),
        "results": {"would_act": get("result.would_act"), "would_not_act": get("result.would_not_act")},
        "by_outcome": fixed("outcome.", &OUTCOMES[..5]),
        "not_asked": prefixed("not_asked."),
        "offered": {"line2": get("offered.line2"), "actions": get("offered.actions")},
        "waiting_too_old": get("waiting_too_old"),
        "waiting_dropped": get("waiting_dropped"),
        "late_answers": get("late_answers"),
        "offer_errors": get("offer_errors"),
    })
}

/// The day's counts for the daily brief, only when line 3 ever kept counts.
/// Line 3's newest round about one case, for the console's case page: codes, times and the
/// model's words (untrusted, for the owner only). Read-only; `None` without the table or a round.
pub(crate) fn case_round(conn: &Connection, id: &str) -> spud_store::rusqlite::Result<Option<spud_console::action_round::ActionRound>> {
    use spud_console::action_round::{ActionRound, MAX_UNCERTAINTIES, clean_code, clean_words};
    let present: bool =
        conn.query_row("SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name='manager_action_rounds'", [], |r| r.get(0))?;
    if !present {
        return Ok(None);
    }
    type Raw = (Option<f64>, Option<f64>, String, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>);
    let row: Option<Raw> = conn
        .query_row(
            "SELECT asked_at,answered_at,outcome,reason,model,disposition,confidence,proposed_action,line2_disposition,class,\
             agreement,result,summary_untrusted,uncertainty_untrusted FROM manager_action_rounds WHERE case_id=?1 ORDER BY seq DESC LIMIT 1",
            [id],
            |r| {
                Ok((
                    r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?,
                    r.get(11)?, r.get(12)?, r.get(13)?,
                ))
            },
        )
        .optional()?;
    let Some((asked_at, answered_at, outcome, reason, model, disposition, confidence, proposed, line2, class, agreement, result, summary, unsure)) = row
    else {
        return Ok(None);
    };
    let code = |c: Option<String>| c.as_deref().map(clean_code);
    let uncertainties = unsure
        .and_then(|u| serde_json::from_str::<Vec<String>>(&u).ok())
        .unwrap_or_default()
        .iter()
        .filter_map(|u| clean_words(u))
        .take(MAX_UNCERTAINTIES)
        .collect();
    Ok(Some(ActionRound {
        asked_at,
        answered_at,
        outcome: clean_code(&outcome),
        reason: code(reason),
        model: model.map(|m| m.chars().filter(|c| !c.is_control()).take(64).collect()),
        disposition: code(disposition),
        confidence: code(confidence),
        proposed_action: code(proposed),
        line2_disposition: code(line2),
        class: code(class),
        agreement: code(agreement),
        result: code(result),
        summary: summary.as_deref().and_then(clean_words),
        uncertainties,
    }))
}

pub(crate) fn brief_counts(conn: &Connection, day: i64) -> Result<Option<serde_json::Value>> {
    if !table_exists(conn, "manager_action_round_days")? {
        return Ok(None);
    }
    Ok(Some(counts_object(&day_counts(conn, day)?)))
}
