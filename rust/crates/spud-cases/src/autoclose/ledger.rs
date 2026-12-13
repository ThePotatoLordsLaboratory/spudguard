//! The ledger: one row per automatic outcome (closed or would-close), and each class's mode.
//!
//! The ledger lives in its own database file (the work queue is capped at 32 MiB, and at
//! 14,000 cases a day the ledger would fill it within days). The file is created and migrated
//! with [`prepare_ledger_file`] (spud-store's forward-only migrations), then attached to the
//! work queue's connection with [`attach_ledger`] under the alias [`LEDGER_ALIAS`]. Both files
//! use a DELETE journal, so one transaction on the queue connection covers the case's state
//! change and the ledger row together, as retention already does with the cold archive.
//!
//! Every write takes the connection of a transaction the caller already holds and refuses a
//! connection in autocommit mode. On any error the caller must roll back (drop the
//! transaction); nothing here commits.
//!
//! Schema versions. Version 1 is the outcome rows and the class modes. Version 2
//! ([`MIGRATION_V2`]) adds, without changing any version 1 row: the column `rule_code` (the
//! text code of a rule of the built-in rule set; NULL for a numbered rule, and only beside
//! rule number 0), the column `anchor_shadow` (1 when a repeat followed a shadow anchor, else
//! 0), and the tables of deferred decisions ([`super::deferred`]). Rows written before the
//! migration read back with no rule code and no shadow anchor, which is what they were.
//!
//! What an older build does with a migrated file: a build that knows only version 1 finds a
//! newer schema than its own and refuses the file; it never writes to it. Its
//! `prepare_ledger_file` fails (`schema_too_new` from spud-store), its [`attach_ledger`] and
//! [`verify`] fail (`ledger_schema_version`), so it starts without closing decisions and its
//! backup check refuses a snapshot holding the file. Going back to an older build therefore
//! means starting it without this ledger (the file is left as it is) or restoring a backup
//! taken before the migration. [`verify_known`] lets a newer build accept an older ledger in
//! a backup, which it then migrates when it starts.

use super::decide::{Decision, Outcome};
use super::facts::{Anchor, AnchorBasis, CaseRef, RuleFacts};
use super::policy::{
    ClassBoard, ClassEvidence, ClassMode, ClassStatus, DAY_SECS, ModeChange, TRIPWIRE_HISTORY_DAYS, median_floor,
};
use super::{ClosingClass, Ending};
use crate::error::{CasesError, Result};
use crate::sql::reject;
use rusqlite::{Connection, OptionalExtension, params};
use spud_proto::types::{Severity, Timestamp};
use spud_proto::{Map, Value};
use spud_store::migrate::Migration;
use spud_store::{Create, Db, DbPath, JournalMode, OpenOptions, StoreError};

/// Alias the ledger file is attached under on the work queue's connection.
pub const LEDGER_ALIAS: &str = "closings";
/// Largest facts record stored per row.
pub const MAX_FACTS_BYTES: usize = 8 * 1024;
/// Fewest days of rows [`prune`] keeps (the go-live rule and the tripwire read 14 days; this
/// keeps a month and a margin).
pub const KEEP_DAYS_MIN: i64 = 35;
/// Days [`prune`] keeps a sampled row that no check has answered yet.
pub const SAMPLE_CHECK_KEEP_DAYS: i64 = 365;

/// The ledger's schema, version 1.
pub const MIGRATION_V1: &str = "CREATE TABLE auto_outcomes(
 seq INTEGER PRIMARY KEY,
 case_id TEXT NOT NULL,
 class TEXT NOT NULL CHECK(class IN ('site_binding','repeat_of_closed','model_expected','unreviewed_after_a_day')),
 outcome TEXT NOT NULL CHECK(outcome IN ('closed','would_close')),
 ending TEXT NOT NULL CHECK(ending IN ('clean','incomplete')),
 decided_at INTEGER NOT NULL,
 day INTEGER NOT NULL,
 rule_id INTEGER NOT NULL,
 rule_level INTEGER NOT NULL CHECK(rule_level BETWEEN 0 AND 15),
 severity TEXT NOT NULL CHECK(severity IN ('low','medium','high','critical')),
 asset_id TEXT NOT NULL,
 address_key TEXT NOT NULL,
 verdict_ids TEXT NOT NULL,
 models TEXT NOT NULL,
 evidence_digest TEXT NOT NULL,
 anchor_case_id TEXT,
 held_by_tripwire TEXT,
 facts TEXT NOT NULL,
 facts_sha256 TEXT NOT NULL,
 reopened_at INTEGER,
 reopen_reason TEXT,
 sampled_day INTEGER,
 review TEXT CHECK(review IN ('agree','disagree')),
 reviewed_at INTEGER,
 review_day INTEGER,
 UNIQUE(case_id, outcome));
CREATE INDEX auto_outcomes_day ON auto_outcomes(day, class);
CREATE INDEX auto_outcomes_repeat ON auto_outcomes(asset_id, rule_id, address_key, decided_at);
CREATE INDEX auto_outcomes_sampled ON auto_outcomes(sampled_day);
CREATE TABLE auto_class_modes(
 class TEXT PRIMARY KEY CHECK(class IN ('site_binding','repeat_of_closed','model_expected','unreviewed_after_a_day')),
 mode TEXT NOT NULL CHECK(mode IN ('shadow','live')),
 since_day INTEGER NOT NULL,
 changed_at INTEGER NOT NULL,
 reason TEXT NOT NULL);";

/// The ledger's schema, version 2: rule codes, shadow anchors and deferred decisions.
pub const MIGRATION_V2: &str = "ALTER TABLE auto_outcomes ADD COLUMN rule_code TEXT
 CHECK(rule_code IS NULL OR (rule_id=0 AND length(rule_code) BETWEEN 1 AND 64));
ALTER TABLE auto_outcomes ADD COLUMN anchor_shadow INTEGER NOT NULL DEFAULT 0 CHECK(anchor_shadow IN (0,1));
CREATE TABLE deferred_decisions(
 seq INTEGER PRIMARY KEY,
 case_id TEXT NOT NULL UNIQUE,
 due_at INTEGER NOT NULL,
 put_at INTEGER NOT NULL,
 facts TEXT NOT NULL);
CREATE INDEX deferred_decisions_due ON deferred_decisions(due_at, seq);
CREATE TABLE deferred_evicted(
 seq INTEGER PRIMARY KEY,
 case_id TEXT NOT NULL UNIQUE,
 evicted_at INTEGER NOT NULL);
CREATE TABLE deferred_counts(
 name TEXT PRIMARY KEY,
 value INTEGER NOT NULL);";

/// The ledger's migrations, oldest first.
pub const MIGRATIONS: [Migration; 2] = [
    Migration { version: 1, name: "auto_outcomes", sql: MIGRATION_V1 },
    Migration { version: 2, name: "rule_codes_shadow_anchors_deferred", sql: MIGRATION_V2 },
];

/// Where the ledger tables are on a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Loc {
    /// The connection's main database is the ledger file (read-only summaries, tests).
    Main,
    /// The ledger is attached as [`LEDGER_ALIAS`]; `main` is the work queue.
    Attached,
}

impl Loc {
    fn p(self) -> &'static str {
        match self {
            Loc::Main => "main.",
            Loc::Attached => "closings.",
        }
    }
}

/// Day number (UTC) of a time in whole seconds.
pub fn day_of(secs: i64) -> i64 {
    secs.div_euclid(DAY_SECS)
}

/// Open options for the ledger file: owner-only, DELETE journal (needed for one transaction
/// across the attached files), created if missing.
pub fn ledger_open_options() -> OpenOptions {
    OpenOptions { journal_mode: JournalMode::Delete, create: Create::IfMissing, ..OpenOptions::python_shared() }
}

/// Create the ledger file if missing and apply pending migrations, then close it. Run once
/// at start-up, before [`attach_ledger`]. A file with an edited or newer schema is refused.
pub fn prepare_ledger_file(path: &DbPath, now_secs: f64) -> Result<Vec<u32>> {
    let mut db = spud_store::open_rw(path, &ledger_open_options())?;
    let done = spud_store::migrate::migrate(&mut db, &MIGRATIONS, now_secs)?;
    db.close()?;
    Ok(done)
}

/// Attach a prepared ledger file to the work queue's connection and check its schema.
pub fn attach_ledger(queue: &mut Db, path: &DbPath) -> Result<()> {
    let opts = OpenOptions { create: Create::Never, ..ledger_open_options() };
    if let Err(e) = queue.attach(path, LEDGER_ALIAS, &opts) {
        // An attach that failed at its journal step is still attached. (An alias already in use
        // was not attached here, so it is left alone.)
        if !matches!(e, StoreError::InvalidAlias) {
            let _ = queue.detach(LEDGER_ALIAS);
        }
        return Err(e.into());
    }
    // A file that fails its check does not stay attached: it would be written to under the
    // ledger's name, and would refuse every later attach.
    verify(queue, Loc::Attached).inspect_err(|_| {
        let _ = queue.detach(LEDGER_ALIAS);
    })
}

/// Check that the ledger's recorded migrations are exactly this build's.
pub fn verify(conn: &Connection, loc: Loc) -> Result<()> {
    if verify_known(conn, loc)? != MIGRATIONS.len() as u32 {
        return Err(reject("ledger_schema_version"));
    }
    Ok(())
}

/// Check that the ledger's recorded migrations are this build's first ones, unchanged, and
/// return how many there are (1 for a ledger an older build wrote, [`MIGRATIONS`]`.len()` for
/// one of this build). A newer or edited schema is refused. For a backup check that should
/// accept an older ledger, which [`prepare_ledger_file`] migrates at start; the rows of an
/// older ledger must then be read with that older schema in mind (version 1 has no rule codes
/// and no deferred decisions), so [`rows_for_day`] and the others here need version 2.
pub fn verify_known(conn: &Connection, loc: Loc) -> Result<u32> {
    let sql = format!("SELECT version, name, sha256 FROM {}schema_version ORDER BY version", loc.p());
    let mut stmt = conn.prepare(&sql).map_err(|_| reject("ledger_not_prepared"))?;
    let rows: Vec<(i64, String, String)> =
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<std::result::Result<_, _>>()?;
    if rows.is_empty() || rows.len() > MIGRATIONS.len() {
        return Err(reject("ledger_schema_version"));
    }
    for (row, m) in rows.iter().zip(MIGRATIONS.iter()) {
        if row.0 != i64::from(m.version) || row.1 != m.name || row.2 != m.sha256() {
            return Err(reject("ledger_schema_mismatch"));
        }
    }
    Ok(rows.len() as u32)
}

fn in_tx(conn: &Connection) -> Result<()> {
    if conn.is_autocommit() { Err(reject("ledger_needs_transaction")) } else { Ok(()) }
}

/// Whether a row is a closing or a would-close.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RowOutcome {
    /// The case was closed.
    Closed,
    /// Recorded only.
    WouldClose,
}

impl RowOutcome {
    /// Stable code.
    pub fn as_str(self) -> &'static str {
        match self {
            RowOutcome::Closed => "closed",
            RowOutcome::WouldClose => "would_close",
        }
    }
    fn parse(s: &str) -> Result<Self> {
        match s {
            "closed" => Ok(RowOutcome::Closed),
            "would_close" => Ok(RowOutcome::WouldClose),
            _ => Err(reject("ledger_row_invalid")),
        }
    }
}

/// A check's answer on a sampled outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Review {
    /// The outcome was right.
    Agree,
    /// The outcome was wrong.
    Disagree,
}

impl Review {
    /// Stable code.
    pub fn as_str(self) -> &'static str {
        match self {
            Review::Agree => "agree",
            Review::Disagree => "disagree",
        }
    }
    fn parse(s: &str) -> Result<Self> {
        match s {
            "agree" => Ok(Review::Agree),
            "disagree" => Ok(Review::Disagree),
            _ => Err(reject("ledger_row_invalid")),
        }
    }
}

/// One ledger row as read back.
#[derive(Clone, Debug, PartialEq)]
pub struct LedgerRow {
    /// Row number.
    pub seq: i64,
    /// The case.
    pub case_id: String,
    /// The class.
    pub class: ClosingClass,
    /// Closed or would-close.
    pub outcome: RowOutcome,
    /// Clean or incomplete.
    pub ending: Ending,
    /// Decision time, whole seconds.
    pub decided_at: i64,
    /// Decision day.
    pub day: i64,
    /// Rule id (0 for a rule named by a code).
    pub rule_id: u32,
    /// Rule code, for a rule of the built-in rule set.
    pub rule_code: Option<String>,
    /// Rule level.
    pub rule_level: u8,
    /// Effective severity.
    pub severity: Severity,
    /// Machine.
    pub asset_id: String,
    /// Address key.
    pub address_key: String,
    /// Model verdict ids.
    pub verdict_ids: Vec<String>,
    /// Model names and versions.
    pub models: Vec<String>,
    /// Evidence digest.
    pub evidence_digest: String,
    /// Earlier case, for a repeat.
    pub anchor_case_id: Option<String>,
    /// For a repeat: the earlier case was a shadow anchor (only a would-close).
    pub anchor_shadow: bool,
    /// Tripwire reason, if a live class was stopped.
    pub held_by_tripwire: Option<String>,
    /// The facts and thresholds used (canonical JSON).
    pub facts: String,
    /// sha256 of `facts`.
    pub facts_sha256: String,
    /// When it was reopened.
    pub reopened_at: Option<i64>,
    /// Why it was reopened.
    pub reopen_reason: Option<String>,
    /// The day it was sampled.
    pub sampled_day: Option<i64>,
    /// A check's answer.
    pub review: Option<Review>,
    /// When the check answered.
    pub reviewed_at: Option<i64>,
}

const COLUMNS: &str = "seq,case_id,class,outcome,ending,decided_at,day,rule_id,rule_level,severity,asset_id,\
address_key,verdict_ids,models,evidence_digest,anchor_case_id,held_by_tripwire,facts,facts_sha256,reopened_at,\
reopen_reason,sampled_day,review,reviewed_at,rule_code,anchor_shadow";

fn str_list(raw: &str) -> Result<Vec<String>> {
    let v = crate::sql::strict_json(raw, &spud_proto::strict::Limits::with_max_bytes(MAX_FACTS_BYTES))?;
    let Value::Array(items) = v else { return Err(reject("ledger_row_invalid")) };
    items.into_iter().map(|i| i.as_str().map(str::to_owned).ok_or(reject("ledger_row_invalid"))).collect()
}

fn read_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawRow> {
    Ok(RawRow {
        seq: r.get(0)?,
        case_id: r.get(1)?,
        class: r.get(2)?,
        outcome: r.get(3)?,
        ending: r.get(4)?,
        decided_at: r.get(5)?,
        day: r.get(6)?,
        rule_id: r.get(7)?,
        rule_level: r.get(8)?,
        severity: r.get(9)?,
        asset_id: r.get(10)?,
        address_key: r.get(11)?,
        verdict_ids: r.get(12)?,
        models: r.get(13)?,
        evidence_digest: r.get(14)?,
        anchor_case_id: r.get(15)?,
        held_by_tripwire: r.get(16)?,
        facts: r.get(17)?,
        facts_sha256: r.get(18)?,
        reopened_at: r.get(19)?,
        reopen_reason: r.get(20)?,
        sampled_day: r.get(21)?,
        review: r.get(22)?,
        reviewed_at: r.get(23)?,
        rule_code: r.get(24)?,
        anchor_shadow: r.get(25)?,
    })
}

struct RawRow {
    seq: i64,
    case_id: String,
    class: String,
    outcome: String,
    ending: String,
    decided_at: i64,
    day: i64,
    rule_id: i64,
    rule_level: i64,
    severity: String,
    asset_id: String,
    address_key: String,
    verdict_ids: String,
    models: String,
    evidence_digest: String,
    anchor_case_id: Option<String>,
    held_by_tripwire: Option<String>,
    facts: String,
    facts_sha256: String,
    reopened_at: Option<i64>,
    reopen_reason: Option<String>,
    sampled_day: Option<i64>,
    review: Option<String>,
    reviewed_at: Option<i64>,
    rule_code: Option<String>,
    anchor_shadow: i64,
}

impl RawRow {
    fn check(self) -> Result<LedgerRow> {
        let ending = match self.ending.as_str() {
            "clean" => Ending::Clean,
            "incomplete" => Ending::Incomplete,
            _ => return Err(reject("ledger_row_invalid")),
        };
        // A row whose facts no longer match their digest is refused, not shown.
        if spud_proto::digest::sha256_hex(self.facts.as_bytes()).as_str() != self.facts_sha256 {
            return Err(reject("ledger_row_integrity"));
        }
        Ok(LedgerRow {
            seq: self.seq,
            case_id: self.case_id,
            class: ClosingClass::parse(&self.class)?,
            outcome: RowOutcome::parse(&self.outcome)?,
            ending,
            decided_at: self.decided_at,
            day: self.day,
            rule_id: u32::try_from(self.rule_id).map_err(|_| reject("ledger_row_invalid"))?,
            rule_code: match self.rule_code {
                Some(c) if super::facts::valid_rule_code(&c) && self.rule_id == 0 => Some(c),
                Some(_) => return Err(reject("ledger_row_invalid")),
                None => None,
            },
            anchor_shadow: match self.anchor_shadow {
                0 => false,
                1 => true,
                _ => return Err(reject("ledger_row_invalid")),
            },
            rule_level: u8::try_from(self.rule_level).map_err(|_| reject("ledger_row_invalid"))?,
            severity: Severity::parse(&self.severity).ok_or(reject("ledger_row_invalid"))?,
            asset_id: self.asset_id,
            address_key: self.address_key,
            verdict_ids: str_list(&self.verdict_ids)?,
            models: str_list(&self.models)?,
            evidence_digest: self.evidence_digest,
            anchor_case_id: self.anchor_case_id,
            held_by_tripwire: self.held_by_tripwire,
            facts: self.facts,
            facts_sha256: self.facts_sha256,
            reopened_at: self.reopened_at,
            reopen_reason: self.reopen_reason,
            sampled_day: self.sampled_day,
            review: self.review.as_deref().map(Review::parse).transpose()?,
            reviewed_at: self.reviewed_at,
        })
    }
}

fn rows(conn: &Connection, loc: Loc, filter: &str, p: impl rusqlite::Params, max: usize) -> Result<Vec<LedgerRow>> {
    let sql = format!("SELECT {COLUMNS} FROM {}auto_outcomes {filter}", loc.p());
    let mut stmt = conn.prepare(&sql)?;
    let mut q = stmt.query(p)?;
    let mut out = Vec::new();
    while let Some(r) = q.next()? {
        if out.len() >= max {
            return Err(reject("ledger_read_limit"));
        }
        out.push(read_row(r)?.check()?);
    }
    Ok(out)
}

/// One row by number.
pub fn row(conn: &Connection, loc: Loc, seq: i64) -> Result<Option<LedgerRow>> {
    Ok(rows(conn, loc, "WHERE seq=?1", [seq], 1)?.into_iter().next())
}

/// The rows of one case (at most one would-close and one closed).
pub fn rows_for_case(conn: &Connection, loc: Loc, case_id: &str) -> Result<Vec<LedgerRow>> {
    rows(conn, loc, "WHERE case_id=?1 ORDER BY seq", [case_id], 2)
}

/// Most rows [`rows_for_day`] returns.
pub const MAX_DAY_ROWS: usize = 100_000;

/// Every row of one day, in order.
pub fn rows_for_day(conn: &Connection, loc: Loc, day: i64) -> Result<Vec<LedgerRow>> {
    rows(conn, loc, "WHERE day=?1 ORDER BY seq", [day], MAX_DAY_ROWS)
}

fn json_list<'a>(items: impl Iterator<Item = &'a str>) -> String {
    spud_proto::canonical::to_string(&Value::Array(items.map(Value::from).collect()))
}

/// What [`record`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recorded {
    /// A new row.
    New(i64),
    /// The case already had a row of this kind; nothing was written.
    Already(i64),
}

impl Recorded {
    /// The row number.
    pub fn seq(self) -> i64 {
        match self {
            Recorded::New(s) | Recorded::Already(s) => s,
        }
    }
}

fn insert(conn: &Connection, loc: Loc, o: &Outcome, kind: RowOutcome) -> Result<Recorded> {
    let p = loc.p();
    let existing: Option<i64> = conn
        .query_row(
            &format!("SELECT seq FROM {p}auto_outcomes WHERE case_id=?1 AND outcome=?2"),
            params![o.case_id().as_str(), kind.as_str()],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(seq) = existing {
        return Ok(Recorded::Already(seq));
    }
    let facts = spud_proto::canonical::to_string(o.facts());
    if facts.len() > MAX_FACTS_BYTES {
        return Err(reject("ledger_facts_too_large"));
    }
    let facts_sha = spud_proto::digest::sha256_hex(facts.as_bytes());
    conn.execute(
        &format!(
            "INSERT INTO {p}auto_outcomes(case_id,class,outcome,ending,decided_at,day,rule_id,rule_level,severity,\
             asset_id,address_key,verdict_ids,models,evidence_digest,anchor_case_id,held_by_tripwire,facts,facts_sha256,\
             rule_code,anchor_shadow) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20)"
        ),
        params![
            o.case_id().as_str(),
            o.class().code(),
            kind.as_str(),
            o.ending().as_str(),
            o.decided_at(),
            day_of(o.decided_at()),
            i64::from(o.rule_id()),
            i64::from(o.rule_level()),
            o.severity().as_str(),
            o.asset_id(),
            o.address_key(),
            json_list(o.verdicts().iter().map(|v| v.0.as_str())),
            json_list(o.verdicts().iter().map(|v| v.1.as_str())),
            o.evidence_digest().as_str(),
            o.anchor_case_id().map(CaseRef::as_str),
            o.held_by().map(|t| t.code()),
            facts,
            facts_sha.as_str(),
            o.rule_code(),
            i64::from(o.anchor_shadow()),
        ],
    )?;
    Ok(Recorded::New(conn.last_insert_rowid()))
}

/// Record a would-close outcome. Writes nothing to the case.
pub fn record_would_close(tx: &Connection, loc: Loc, o: &Outcome) -> Result<Recorded> {
    in_tx(tx)?;
    if o.is_closing() {
        return Err(reject("ledger_outcome_is_a_closing"));
    }
    insert(tx, loc, o, RowOutcome::WouldClose)
}

/// The result object written to the case when it is closed automatically.
pub fn closing_result(o: &Outcome, seq: i64) -> Map {
    let mut auto = Map::new();
    auto.insert("class".into(), Value::from(o.class().code()));
    auto.insert("ending".into(), Value::from(o.ending().as_str()));
    auto.insert("ledger_seq".into(), Value::from(seq));
    auto.insert(
        "facts_sha256".into(),
        Value::from(spud_proto::digest::sha256_hex(spud_proto::canonical::to_string(o.facts()).as_bytes()).as_str()),
    );
    let mut m = Map::new();
    m.insert(
        "status".into(),
        Value::from(match o.ending() {
            Ending::Clean => "investigated",
            Ending::Incomplete => "incomplete",
        }),
    );
    m.insert("execution".into(), Value::from("none"));
    m.insert(
        "reason".into(),
        Value::from(match o.ending() {
            Ending::Clean => "closed_automatically",
            Ending::Incomplete => "closed_unreviewed_incomplete",
        }),
    );
    m.insert("source_alert_retained".into(), Value::Bool(true));
    m.insert("automatic_closing".into(), Value::Object(auto));
    m
}

/// Close the case and record the closing, in the caller's transaction on the work queue's
/// connection (ledger attached). The case must be open: `pending`, or `processing` under the
/// caller's lease token. A clean closing is stored as queue state `needs_review` with status
/// `investigated`, an incomplete one as `incomplete` (the work queue has no other finished
/// states; the `automatic_closing` field and the ledger say how it ended).
pub fn close_case(tx: &Connection, o: &Outcome, lease_token: Option<&str>) -> Result<i64> {
    in_tx(tx)?;
    if !o.is_closing() {
        return Err(reject("ledger_outcome_not_a_closing"));
    }
    let seq = match insert(tx, Loc::Attached, o, RowOutcome::Closed)? {
        Recorded::New(s) => s,
        Recorded::Already(_) => return Err(reject("case_already_closed_automatically")),
    };
    let result = closing_result(o, seq);
    let text = spud_proto::canonical::to_string(&Value::Object(result));
    let state = match o.ending() {
        Ending::Clean => "needs_review",
        Ending::Incomplete => "incomplete",
    };
    let n = tx.execute(
        "UPDATE main.events SET state=?1,result=?2,updated=?3,lease_token=NULL,lease_until=NULL \
         WHERE id=?4 AND (state='pending' OR (state='processing' AND lease_token IS ?5 AND ?5 IS NOT NULL))",
        params![state, text, o.decided_at() as f64, o.case_id().as_str(), lease_token],
    )?;
    if n != 1 {
        // Leave nothing behind even if the caller wrongly commits after this error.
        tx.execute("DELETE FROM closings.auto_outcomes WHERE seq=?1", [seq])?;
        return Err(reject("case_not_open"));
    }
    Ok(seq)
}

/// What [`apply`] did and what the caller must do next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Applied {
    /// Nothing written: the case stays open and becomes a card.
    LeftOpen,
    /// A would-close row. If `demote` is set the tripwire stopped a live class: call
    /// [`set_mode`] with shadow for it in the same transaction (or [`apply`] already did).
    WouldClose {
        /// The row.
        recorded: Recorded,
        /// The class put back to shadow by the tripwire, if any.
        demoted: Option<ClosingClass>,
    },
    /// The case was closed and recorded.
    Closed {
        /// The row.
        seq: i64,
    },
}

/// Carry out a decision in the caller's transaction on the work queue's connection (ledger
/// attached): record a would-close, or close and record. A tripwire hold also puts the class
/// back to shadow.
pub fn apply(tx: &Connection, decision: &Decision, lease_token: Option<&str>) -> Result<Applied> {
    in_tx(tx)?;
    match decision {
        Decision::StaysOpen(_) => Ok(Applied::LeftOpen),
        Decision::WouldClose(o) => {
            let recorded = record_would_close(tx, Loc::Attached, o)?;
            let demoted = if o.held_by().is_some() {
                let today = day_of(o.decided_at());
                set_mode(tx, Loc::Attached, o.class(), ClassMode::Shadow, today, o.decided_at(), "back_tripwire")?;
                Some(o.class())
            } else {
                None
            };
            Ok(Applied::WouldClose { recorded, demoted })
        }
        Decision::Closes(o) => Ok(Applied::Closed { seq: close_case(tx, o, lease_token)? }),
    }
}

/// What [`reopen`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reopened {
    /// The case is open again (queue state `pending`) and the row is marked.
    Reopened {
        /// The closing row.
        seq: i64,
    },
    /// The case has left the working store (moved to the archive after the hot hold, or
    /// sealed). The row is marked reopened; the caller must open a new case that points at
    /// the archived one (its id is the row's `case_id`).
    NotInWorkingStore {
        /// The closing row.
        seq: i64,
    },
}

/// Undo an automatic closing: in the caller's transaction on the work queue's connection
/// (ledger attached). The case goes back to `pending` with its result cleared; the closing
/// row is marked reopened; the class goes back to shadow (a reopened closing counts against
/// it). A reopened case can never be closed automatically again: pass
/// [`was_reopened`] as `CaseFacts::reopened_before`.
pub fn reopen(tx: &Connection, case_id: &str, now: Timestamp, reason: &str) -> Result<Reopened> {
    in_tx(tx)?;
    if reason.is_empty() || reason.len() > 128 || !reason.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
        return Err(reject("invalid_reopen_reason"));
    }
    let now = now.as_secs_floor();
    let found: Option<(i64, String, Option<i64>)> = tx
        .query_row(
            "SELECT seq,class,reopened_at FROM closings.auto_outcomes WHERE case_id=?1 AND outcome='closed'",
            [case_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((seq, class, reopened_at)) = found else { return Err(reject("case_not_closed_automatically")) };
    if reopened_at.is_some() {
        return Err(reject("case_already_reopened"));
    }
    let class = ClosingClass::parse(&class)?;
    tx.execute(
        "UPDATE closings.auto_outcomes SET reopened_at=?1,reopen_reason=?2 WHERE seq=?3",
        params![now, reason, seq],
    )?;
    set_mode(tx, Loc::Attached, class, ClassMode::Shadow, day_of(now), now, "back_disagreement")?;
    let n = tx.execute(
        "UPDATE main.events SET state='pending',result=NULL,updated=?1,lease_token=NULL,lease_until=NULL \
         WHERE id=?2 AND state IN ('needs_review','incomplete')",
        params![now as f64, case_id],
    )?;
    if n == 1 {
        return Ok(Reopened::Reopened { seq });
    }
    let present: Option<String> =
        tx.query_row("SELECT state FROM main.events WHERE id=?1", [case_id], |r| r.get(0)).optional()?;
    match present {
        None => Ok(Reopened::NotInWorkingStore { seq }),
        // Present but not finished: someone else already reopened or is working on it.
        // Refuse rather than guess; the caller rolls back.
        Some(_) => Err(reject("case_not_finished")),
    }
}

/// True if an automatic closing of this case was ever reopened, or a check disagreed with an
/// outcome for it.
pub fn was_reopened(conn: &Connection, loc: Loc, case_id: &str) -> Result<bool> {
    let n: i64 = conn.query_row(
        &format!(
            "SELECT count(*) FROM {}auto_outcomes WHERE case_id=?1 AND (reopened_at IS NOT NULL OR review='disagree')",
            loc.p()
        ),
        [case_id],
        |r| r.get(0),
    )?;
    Ok(n > 0)
}

/// The latest live closing that a new case on this machine, rule and address key may be a
/// repeat of: closed by the site-binding or model class within `window_secs` before `now`,
/// never reopened or disagreed with. Repeats and unreviewed closings are never anchors.
/// Only numbered rules: a row of a rule named by a code is never returned (use
/// [`find_anchor_in_mode`], which also takes codes and shadow anchors).
pub fn find_anchor(
    conn: &Connection,
    loc: Loc,
    asset_id: &str,
    rule_id: u32,
    address_key: &str,
    now: Timestamp,
    window_secs: i64,
) -> Result<Option<Anchor>> {
    let now = now.as_secs_floor();
    let sql = format!(
        "SELECT case_id,decided_at,severity,class FROM {}auto_outcomes WHERE asset_id=?1 AND rule_id=?2 \
         AND address_key=?3 AND outcome='closed' AND class IN ('site_binding','model_expected') \
         AND decided_at<=?4 AND decided_at>=?5 AND reopened_at IS NULL AND review IS NOT 'disagree' \
         AND rule_code IS NULL ORDER BY decided_at DESC, seq DESC LIMIT 1",
        loc.p()
    );
    let found: Option<(String, i64, String, String)> = conn
        .query_row(
            &sql,
            params![asset_id, i64::from(rule_id), address_key, now, now.saturating_sub(window_secs)],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((case_id, at, severity, class)) = found else { return Ok(None) };
    Ok(Some(Anchor {
        case_id: CaseRef::parse(&case_id)?,
        closed_at: Timestamp::from_secs(at)?,
        asset_id: asset_id.to_owned(),
        rule_id,
        rule_code: None,
        address_key: address_key.to_owned(),
        severity: Severity::parse(&severity).ok_or(reject("ledger_row_invalid"))?,
        basis: AnchorBasis::ClosedBy(ClosingClass::parse(&class)?),
        reopened_or_disagreed: false,
        shadow: false,
    }))
}

/// What a repeat lookup matches on: machine, rule (number and code) and address key.
struct RepeatKey<'a> {
    asset_id: &'a str,
    rule: &'a RuleFacts,
    address_key: &'a str,
}

fn anchor_row(
    conn: &Connection,
    loc: Loc,
    outcome: RowOutcome,
    key: &RepeatKey<'_>,
    now: i64,
    window_secs: i64,
) -> Result<Option<(String, i64, String, String)>> {
    let p = loc.p();
    // A case with any disputed row (reopened, or a check disagreed) is never an anchor.
    let sql = format!(
        "SELECT case_id,decided_at,severity,class FROM {p}auto_outcomes AS o WHERE asset_id=?1 AND rule_id=?2 \
         AND rule_code IS ?3 AND address_key=?4 AND outcome=?5 AND class IN ('site_binding','model_expected') \
         AND decided_at<=?6 AND decided_at>=?7 AND NOT EXISTS (SELECT 1 FROM {p}auto_outcomes AS d \
         WHERE d.case_id=o.case_id AND (d.reopened_at IS NOT NULL OR d.review='disagree')) \
         ORDER BY decided_at DESC, seq DESC LIMIT 1"
    );
    Ok(conn
        .query_row(
            &sql,
            params![
                key.asset_id,
                i64::from(key.rule.id()),
                key.rule.code(),
                key.address_key,
                outcome.as_str(),
                now,
                now.saturating_sub(window_secs)
            ],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?)
}

/// The earlier case a new case on this machine, rule (number and code) and address key may
/// be a repeat of, given the repeat class's mode in force (`repeat_mode`, for example
/// [`ClassBoard::mode`] for [`ClosingClass::RepeatOfClosed`]).
///
/// - Live: only real closings count, exactly as [`find_anchor`]: the latest closing by the
///   site-binding or model class within `window_secs` before `now`.
/// - Shadow: a real closing still comes first. When there is none, the latest would-close
///   row of the site-binding or model class in the same window is returned as a shadow
///   anchor ([`Anchor::shadow`]), so the repeat class can record its own would-close and earn
///   the evidence it needs. [`decide()`](super::decide::decide) refuses a shadow anchor if the repeat class is
///   live by then, and the ledger row of the repeat records that it followed one.
/// - Off: no anchor.
///
/// In every mode, a case with any reopened or disagreed row is never an anchor, nor is a
/// repeat or an unreviewed closing.
#[allow(clippy::too_many_arguments)]
pub fn find_anchor_in_mode(
    conn: &Connection,
    loc: Loc,
    asset_id: &str,
    rule: &RuleFacts,
    address_key: &str,
    now: Timestamp,
    window_secs: i64,
    repeat_mode: ClassMode,
) -> Result<Option<Anchor>> {
    let now = now.as_secs_floor();
    let key = RepeatKey { asset_id, rule, address_key };
    let mut found = None;
    if repeat_mode != ClassMode::Off {
        found = anchor_row(conn, loc, RowOutcome::Closed, &key, now, window_secs)?.map(|r| (r, false));
    }
    if found.is_none() && repeat_mode == ClassMode::Shadow {
        found = anchor_row(conn, loc, RowOutcome::WouldClose, &key, now, window_secs)?.map(|r| (r, true));
    }
    let Some(((case_id, at, severity, class), shadow)) = found else { return Ok(None) };
    Ok(Some(Anchor {
        case_id: CaseRef::parse(&case_id)?,
        closed_at: Timestamp::from_secs(at)?,
        asset_id: asset_id.to_owned(),
        rule_id: rule.id(),
        rule_code: rule.code().map(str::to_owned),
        address_key: address_key.to_owned(),
        severity: Severity::parse(&severity).ok_or(reject("ledger_row_invalid"))?,
        basis: AnchorBasis::ClosedBy(ClosingClass::parse(&class)?),
        reopened_or_disagreed: false,
        shadow,
    }))
}

/// One line of the daily summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DayCount {
    /// Day.
    pub day: i64,
    /// Class.
    pub class: ClosingClass,
    /// Closed or would-close.
    pub outcome: RowOutcome,
    /// Rows.
    pub count: u64,
    /// Of which reopened.
    pub reopened: u64,
    /// Of which a check agreed with.
    pub agreed: u64,
    /// Of which a check disagreed with.
    pub disagreed: u64,
}

/// Counts per day, class and outcome for days `from_day..=to_day`.
pub fn daily_counts(conn: &Connection, loc: Loc, from_day: i64, to_day: i64) -> Result<Vec<DayCount>> {
    let sql = format!(
        "SELECT day,class,outcome,count(*),count(reopened_at),sum(review='agree'),sum(review='disagree') \
         FROM {}auto_outcomes WHERE day BETWEEN ?1 AND ?2 GROUP BY day,class,outcome ORDER BY day,class,outcome",
        loc.p()
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut q = stmt.query(params![from_day, to_day])?;
    let mut out = Vec::new();
    let n = |v: Option<i64>| u64::try_from(v.unwrap_or(0)).unwrap_or(0);
    while let Some(r) = q.next()? {
        let class: String = r.get(1)?;
        let outcome: String = r.get(2)?;
        out.push(DayCount {
            day: r.get(0)?,
            class: ClosingClass::parse(&class)?,
            outcome: RowOutcome::parse(&outcome)?,
            count: n(r.get(3)?),
            reopened: n(r.get(4)?),
            agreed: n(r.get(5)?),
            disagreed: n(r.get(6)?),
        });
    }
    Ok(out)
}

/// The stored mode of a class and the day it began, if the class has been started.
pub fn class_standing(conn: &Connection, loc: Loc, class: ClosingClass) -> Result<Option<(ClassMode, i64)>> {
    let found: Option<(String, i64)> = conn
        .query_row(
            &format!("SELECT mode,since_day FROM {}auto_class_modes WHERE class=?1", loc.p()),
            [class.code()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match found {
        None => Ok(None),
        Some((m, d)) => Ok(Some((ClassMode::parse(&m)?, d))),
    }
}

/// Give every class that has no stored mode the starting mode, shadow, from `today`.
pub fn start_classes(tx: &Connection, loc: Loc, today: i64, now_secs: i64) -> Result<()> {
    in_tx(tx)?;
    for class in ClosingClass::ALL {
        tx.execute(
            &format!(
                "INSERT OR IGNORE INTO {}auto_class_modes(class,mode,since_day,changed_at,reason) VALUES(?1,'shadow',?2,?3,'start')",
                loc.p()
            ),
            params![class.code(), today, now_secs],
        )?;
    }
    Ok(())
}

/// Store a class's mode from `today`. Only shadow and live are stored; "off" is a site
/// setting and never stored.
pub fn set_mode(tx: &Connection, loc: Loc, class: ClosingClass, mode: ClassMode, today: i64, now_secs: i64, reason: &str) -> Result<()> {
    in_tx(tx)?;
    if mode == ClassMode::Off {
        return Err(reject("class_mode_off_is_a_site_setting"));
    }
    tx.execute(
        &format!(
            "INSERT INTO {}auto_class_modes(class,mode,since_day,changed_at,reason) VALUES(?1,?2,?3,?4,?5) \
             ON CONFLICT(class) DO UPDATE SET mode=excluded.mode,since_day=excluded.since_day,\
             changed_at=excluded.changed_at,reason=excluded.reason",
            loc.p()
        ),
        params![class.code(), mode.as_str(), today, now_secs, reason],
    )?;
    Ok(())
}

/// Store the result of [`super::policy::evaluate_mode`].
pub fn apply_mode_change(tx: &Connection, loc: Loc, class: ClosingClass, change: ModeChange, today: i64, now_secs: i64) -> Result<()> {
    match change {
        ModeChange::Stay(_) => Ok(()),
        ModeChange::GoLive => set_mode(tx, loc, class, ClassMode::Live, today, now_secs, "go_live"),
        ModeChange::BackToShadow(r) | ModeChange::RestartShadow(r) => {
            set_mode(tx, loc, class, ClassMode::Shadow, today, now_secs, r)
        }
    }
}

/// Count a class's ledger evidence since `since_day` (inclusive). `canary_failures` is left at
/// zero: the canary is not in this crate, so the caller adds its own count.
pub fn class_evidence(conn: &Connection, loc: Loc, class: ClosingClass, since_day: i64) -> Result<ClassEvidence> {
    let sql = format!(
        "SELECT sum(outcome='would_close' AND day>=?2), sum(outcome='closed' AND day>=?2), \
         sum(review='agree' AND review_day>=?2), \
         sum((review='disagree' AND review_day>=?2) OR (reopened_at IS NOT NULL AND reopened_at>=?3)) \
         FROM {}auto_outcomes WHERE class=?1",
        loc.p()
    );
    let n = |v: Option<i64>| u64::try_from(v.unwrap_or(0)).unwrap_or(0);
    conn.query_row(&sql, params![class.code(), since_day, since_day.saturating_mul(DAY_SECS)], |r| {
        Ok(ClassEvidence {
            would_close: n(r.get(0)?),
            closed: n(r.get(1)?),
            agreed: n(r.get(2)?),
            disagreed: n(r.get(3)?),
            canary_failures: 0,
        })
    })
    .map_err(CasesError::from)
}

/// Outcomes (closed plus would-close) of a class on each of the 14 days before `today`,
/// oldest first, zeros included.
pub fn daily_volumes(conn: &Connection, loc: Loc, class: ClosingClass, today: i64) -> Result<Vec<u64>> {
    let from = today.saturating_sub(TRIPWIRE_HISTORY_DAYS);
    let sql = format!(
        "SELECT day,count(*) FROM {}auto_outcomes WHERE class=?1 AND day>=?2 AND day<?3 GROUP BY day",
        loc.p()
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut q = stmt.query(params![class.code(), from, today])?;
    let mut out = vec![0_u64; usize::try_from(TRIPWIRE_HISTORY_DAYS).unwrap_or(14)];
    while let Some(r) = q.next()? {
        let day: i64 = r.get(0)?;
        let count: i64 = r.get(1)?;
        if let Some(slot) = usize::try_from(day.saturating_sub(from)).ok().and_then(|i| out.get_mut(i)) {
            *slot = u64::try_from(count).unwrap_or(0);
        }
    }
    Ok(out)
}

/// The board the decision needs: each class's stored mode (shadow if never started), its live
/// closings today, and its 14-day median. `cases_today` is the caller's count of cases
/// decided today, including the one about to be decided.
pub fn load_board(conn: &Connection, loc: Loc, today: i64, cases_today: u64) -> Result<ClassBoard> {
    let mut board = ClassBoard::new(cases_today);
    for class in ClosingClass::ALL {
        let mode = class_standing(conn, loc, class)?.map(|(m, _)| m).unwrap_or(ClassMode::Shadow);
        let closed_today: i64 = conn.query_row(
            &format!("SELECT count(*) FROM {}auto_outcomes WHERE class=?1 AND day=?2 AND outcome='closed'", loc.p()),
            params![class.code(), today],
            |r| r.get(0),
        )?;
        let median = median_floor(&daily_volumes(conn, loc, class, today)?);
        board.set(class, ClassStatus { mode, closed_today: u64::try_from(closed_today).unwrap_or(0), median_14d: median });
    }
    Ok(board)
}

/// Delete outcome rows older than `keep_days` days before `today` (at least
/// [`KEEP_DAYS_MIN`]), keeping what a later decision still reads:
///
/// - The never-again marks. A row that was reopened, or that a check disagreed with, is never
///   deleted: [`was_reopened`] reads only these rows (a reopened case's own result is cleared
///   by [`reopen`], so nothing else remembers it), and the anchor checks and the class evidence
///   count them. The table holds at most one closed and one would-close row per case, so a case
///   keeps at most two rows, each with at most [`MAX_FACTS_BYTES`] of facts.
/// - A sampled row that no check has answered yet, for [`SAMPLE_CHECK_KEEP_DAYS`] after its
///   sample day, so a late check can still disagree.
/// - Everything inside the counting windows: today's closings, the 14 days of the tripwire's
///   median and the repeat window (at most 7 days) all lie inside [`KEEP_DAYS_MIN`].
///
/// Older rows of a class's current shadow period do go: the go-live counts then cover at most
/// `keep_days`, which can only delay going live, never hasten it.
pub fn prune(tx: &Connection, loc: Loc, today: i64, keep_days: i64) -> Result<usize> {
    in_tx(tx)?;
    if keep_days < KEEP_DAYS_MIN {
        return Err(reject("ledger_keep_days_below_floor"));
    }
    Ok(tx.execute(
        &format!(
            "DELETE FROM {}auto_outcomes WHERE day<?1 AND reopened_at IS NULL AND review IS NOT 'disagree' \
             AND NOT (sampled_day IS NOT NULL AND review IS NULL AND sampled_day>=?2)",
            loc.p()
        ),
        params![today.saturating_sub(keep_days), today.saturating_sub(SAMPLE_CHECK_KEEP_DAYS)],
    )?)
}

/// How big the ledger's outcome table is, for a caller's size check.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LedgerSize {
    /// Outcome rows.
    pub rows: u64,
    /// Rows that carry a never-again mark (reopened, or a check disagreed): never pruned.
    pub never_again_rows: u64,
    /// Sampled rows no check has answered yet.
    pub awaiting_check_rows: u64,
    /// Bytes of stored facts, the bulk of a row (at most [`MAX_FACTS_BYTES`] each).
    pub facts_bytes: u64,
}

/// Count the outcome rows and what [`prune`] would always keep.
pub fn size(conn: &Connection, loc: Loc) -> Result<LedgerSize> {
    let n = |v: Option<i64>| u64::try_from(v.unwrap_or(0)).unwrap_or(0);
    conn.query_row(
        &format!(
            "SELECT count(*), sum(reopened_at IS NOT NULL OR review IS 'disagree'), \
             sum(sampled_day IS NOT NULL AND review IS NULL AND reopened_at IS NULL), sum(length(facts)) \
             FROM {}auto_outcomes",
            loc.p()
        ),
        [],
        |r| {
            Ok(LedgerSize {
                rows: n(r.get(0)?),
                never_again_rows: n(r.get(1)?),
                awaiting_check_rows: n(r.get(2)?),
                facts_bytes: n(r.get(3)?),
            })
        },
    )
    .map_err(CasesError::from)
}
