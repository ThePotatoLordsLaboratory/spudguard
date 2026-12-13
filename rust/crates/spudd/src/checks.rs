//! Checks by a person, counted, with who gave them (review 2026-11-27, part B).
//!
//! **Two kinds of person.** The owner answers in the console (its sign-in); those answers come
//! in through [`crate::owner_checks`] (`manager_owner_checks`). The coordinator (the operator
//! who runs this system day to day and labels cases) records checks with `spudd record-check`
//! on the manager's machine into a **separate inbox** of its own format ([`FORMAT`], not the
//! console's), chained like the owner's (each row's hash is `sha256({"body":..,"previous":..})`
//! over the one before, every row's actor is `coordinator`). The manager takes them in
//! ([`CoordinatorIntake`]) into `manager_coordinator_checks`, a table of its own. A check is the
//! coordinator's only when it came from that inbox and the owner's only when it came from the
//! console's: the two files may never be the same (the site file is refused), and neither
//! format can be read as the other. Everywhere a check is shown it says whose it is; the model
//! is never shown the coordinator's checks ([`crate::history`] shows the owner's answers only).
//!
//! **What a check says about a would-close** ([`stance_of`]): "right" agrees with what was
//! decided; "wrong" with "it did not need me" or "the model misread it: it was routine" agrees
//! with closing it; "wrong" with "it needed me", "the model misread it: it was worth a look",
//! "... it was suspicious" or "... it cannot be told from this" disagrees; "the action would
//! have been wrong" says nothing about closing. A check is matched, once, with the case's
//! would-close rows in the closing ledger when it is taken in ([`Checks::pass`]); a check given
//! before its case was decided matches nothing.
//!
//! **Counting** (`[checks]`, every switch off by default):
//! - A check that **disagrees** with a would-close **always counts against**, whoever gave it and
//!   whatever the settings say: it is recorded on the ledger row as the sample review's
//!   "disagree" (`spud_cases::autoclose::sampling::record_review`), which restarts the class's
//!   time in trial, exactly as a disagreeing card does.
//! - A check that **agrees** counts towards a class's agreed samples only when it is about a row
//!   the daily sample drew at random ([`crate::closing_caps`]; a case someone chose to check is not
//!   a random sample), and only with `count_owner` (the owner's) or `count_coordinator` (the
//!   coordinator's) on. The coordinator's count only for the classes `coordinator_classes` names,
//!   which may name only [`COORDINATOR_CLASSES`]: `unreviewed_after_a_day`, the one class that
//!   closes a case only as incomplete, never as clean, after a day nobody looked. The other
//!   classes are refused for the coordinator: `site_binding` (bindings of accounts and
//!   services), `repeat_of_closed` (rests on an earlier closing) and `model_expected` (rests on a
//!   model's answer; the owner settles it). No class can close a case the never-close list holds
//!   (keys, accounts, tasks, services, protected machines and the rest), so neither can a check.
//!   An agreement is kept by the manager (`manager_check_effects`), not written to the ledger, so
//!   the brake below can take the coordinator's out of the count again.
//!
//! **The brake** (only while `count_coordinator` is on): each UTC week (days `7w` to `7w+6`), once
//! it has ended, a random sample of the coordinator's counted checks of that week (at most
//! `brake_sample_per_week`, default 5) is set aside for the owner to confirm in the console
//! (`checks.coordinator.brake.waiting` in health). The owner confirms by answering about that case
//! in the console. An owner's answer that disagrees with a sampled check (one agrees, the other
//! disagrees) puts a brake on the class: from then on none of the coordinator's checks for that
//! class counts, until the owner lifts it in the site file (`coordinator_resumed`, `"class:day"`
//! of that brake). A brake is shown at once in health (`checks.coordinator.brakes_in_force`), and
//! the stall checker sends a message about it.
//!
//! **Nothing leaves trial by itself.** Every closing class is held in trial by this build whatever
//! is counted; a class leaving trial is a separate, explicit decision of the owner, which this
//! build does not offer. Health (`checks.classes`) and the daily brief say how far each class is,
//! in plain words: "3 of 10 confirmed, 1 disagreement, by: owner 1, coordinator 2".
use crate::{Error, Result, runtime::Manager};
use serde::Deserialize;
use serde_json::{Value as Json, json};
use spud_cases::autoclose::{ClosingClass, Policy, ledger, sampling};
use spud_proto::{
    Map, Value,
    digest::{Sha256Hex, operator_audit_hash},
};
use spud_store::{
    DbPath, OpenOptions, StoreError, open_ro, open_rw,
    rusqlite::{Connection, OptionalExtension, params},
};
use std::path::{Path, PathBuf};

/// The `inbox` table's `format` row of the coordinator's inbox.
pub const FORMAT: &str = "spudguard.coordinator-checks.v1";
/// The only actor of the coordinator's inbox.
pub const COORDINATOR: &str = "coordinator";
/// The owner, as checks name who gave them.
pub const OWNER: &str = "owner";
/// Most checks the coordinator's inbox holds.
pub const MAX_INBOX_CHECKS: u64 = 10_000;
/// Byte budget of the coordinator's inbox.
pub const MAX_INBOX_BYTES: u64 = 4096 * 4096;
/// Longest reason, in characters.
pub const REASON_CHARS: usize = 200;
/// Checks taken in per pass.
pub const PER_PASS: usize = 32;
/// The coordinator's checks kept by the manager; past it the oldest go first (counted). Each one's
/// effect on the ledger is kept apart ([`MAX_EFFECTS`]).
pub const MAX_COORDINATOR_CHECKS: i64 = 2_048;
/// Check effects kept by the manager; past it the oldest days go first.
pub const MAX_EFFECTS: i64 = 3_072;
/// Checks matched with the ledger per pass, per kind of person.
pub const MATCH_PER_PASS: i64 = 64;
/// The classes the coordinator's checks may ever count for.
pub const COORDINATOR_CLASSES: [ClosingClass; 1] = [ClosingClass::UnreviewedAfterADay];
/// Default checks set aside for the owner each week.
pub const DEFAULT_BRAKE_SAMPLE: u32 = 5;
/// Most checks set aside for the owner each week.
pub const MAX_BRAKE_SAMPLE: u32 = 20;
/// Weeks of brake draws kept.
pub const KEEP_WEEKS: i64 = 26;
/// The fault of a coordinator inbox whose chain does not hold.
pub const FAULT_CHAIN: &str = "coordinator_inbox_chain_broken";
/// Longest stored body read back.
const MAX_BODY_BYTES: usize = 4096;
/// How long a read waits for the command's write.
const WAIT: std::time::Duration = std::time::Duration::from_millis(200);
const DAY: f64 = 86_400.0;

// ------------------------------------------------------------------------------- settings

/// `[checks]` of the site file. Every switch starts off.
///
/// ```toml
/// [checks]
/// coordinator_inbox = "/var/lib/spudguard-shadow/coordinator/coordinator-checks.sqlite"
/// count_owner = false
/// count_coordinator = false
/// coordinator_classes = []           # only "unreviewed_after_a_day" may be named
/// brake_sample_per_week = 5          # 1 to 20
/// coordinator_resumed = []           # "class:day" of a brake the owner lifted
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChecksSection {
    /// The coordinator's inbox (absolute; `spudd record-check` writes it). Absent: no
    /// coordinator's check is read.
    #[serde(default)]
    pub coordinator_inbox: Option<PathBuf>,
    /// The coordinator's second inbox, of looks at rows that are not cases (absolute; `spudd
    /// record-look` writes it; [`crate::row_looks`]). Absent: no row look is read. An older build
    /// refuses a site file with it.
    #[serde(default)]
    pub coordinator_looks_inbox: Option<PathBuf>,
    /// The owner's checks count towards a class's agreed samples.
    #[serde(default)]
    pub count_owner: bool,
    /// The coordinator's checks count towards the agreed samples of the classes named below.
    #[serde(default)]
    pub count_coordinator: bool,
    /// The classes the coordinator's checks may count for: only [`COORDINATOR_CLASSES`].
    #[serde(default)]
    pub coordinator_classes: Vec<String>,
    /// Checks of the coordinator set aside for the owner each week. Absent: 5.
    #[serde(default)]
    pub brake_sample_per_week: Option<u32>,
    /// Brakes the owner lifted, each `"class:day"` as health names it.
    #[serde(default)]
    pub coordinator_resumed: Vec<String>,
}

impl ChecksSection {
    /// Check the paths, the classes and the bounds.
    pub fn validate(&self) -> std::result::Result<(), String> {
        let bad_path = |p: &Path| {
            !p.is_absolute()
                || p.file_name().is_none()
                || p.components().any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::CurDir))
                || p.to_str().is_none_or(|t| t.len() > 512 || t.chars().any(char::is_control))
        };
        if self.coordinator_inbox.as_deref().is_some_and(bad_path) {
            return Err("checks.coordinator_inbox: not_absolute".into());
        }
        if self.coordinator_looks_inbox.as_deref().is_some_and(bad_path) {
            return Err("checks.coordinator_looks_inbox: not_absolute".into());
        }
        if self.coordinator_looks_inbox.is_some() && self.coordinator_looks_inbox == self.coordinator_inbox {
            return Err("checks.coordinator_looks_inbox: same_as_another_inbox".into());
        }
        if self.coordinator_classes.len() > ClosingClass::ALL.len() {
            return Err("checks.coordinator_classes: too_many".into());
        }
        for class in &self.coordinator_classes {
            let Ok(parsed) = ClosingClass::parse(class) else {
                return Err("checks.coordinator_classes: unknown_class".into());
            };
            if !COORDINATOR_CLASSES.contains(&parsed) {
                return Err("checks.coordinator_classes: class_not_allowed_for_coordinator".into());
            }
        }
        if self.brake_sample_per_week.is_some_and(|n| !(1..=MAX_BRAKE_SAMPLE).contains(&n)) {
            return Err("checks.brake_sample_per_week: out_of_range".into());
        }
        if self.coordinator_resumed.len() > 64 || self.coordinator_resumed.iter().any(|r| parse_resumed(r).is_none()) {
            return Err("checks.coordinator_resumed: invalid".into());
        }
        Ok(())
    }

    /// Checks set aside for the owner each week.
    pub fn brake_sample(&self) -> u32 {
        self.brake_sample_per_week.unwrap_or(DEFAULT_BRAKE_SAMPLE)
    }

    /// Whether the coordinator's checks may count for `class` by the settings (before any brake).
    pub fn coordinator_counts_for(&self, class: ClosingClass) -> bool {
        self.count_coordinator
            && COORDINATOR_CLASSES.contains(&class)
            && self.coordinator_classes.iter().any(|c| c == class.code())
    }
}

fn parse_resumed(text: &str) -> Option<(ClosingClass, i64)> {
    let (class, day) = text.split_once(':')?;
    let class = ClosingClass::parse(class).ok()?;
    let day = day.parse::<i64>().ok().filter(|d| (0..=1_000_000).contains(d))?;
    Some((class, day))
}

// ------------------------------------------------------------------------------- what a check says

/// What a check says about a would-close.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stance {
    /// It agrees with closing the case.
    Agrees,
    /// It disagrees with closing the case.
    Disagrees,
    /// It says nothing about closing.
    Neither,
}

impl Stance {
    fn code(self) -> &'static str {
        match self {
            Stance::Agrees => "agree",
            Stance::Disagrees => "disagree",
            Stance::Neither => "neither",
        }
    }
}

/// What an answer (`right`, or `wrong` with one of the console's codes) says about a would-close.
pub fn stance_of(answer: &str, wrong: Option<&str>) -> Stance {
    use spud_console::answers::Wrong;
    match (answer, wrong.and_then(Wrong::parse)) {
        ("right", None) => Stance::Agrees,
        ("wrong", Some(Wrong::DidNotNeedMe | Wrong::ModelMisreadRoutine)) => Stance::Agrees,
        (
            "wrong",
            Some(Wrong::NeededMe | Wrong::ModelMisreadWorthALook | Wrong::ModelMisreadSuspicious | Wrong::ModelMisreadCannotTell),
        ) => Stance::Disagrees,
        _ => Stance::Neither,
    }
}

// ------------------------------------------------------------------------------- the coordinator's inbox

const INBOX_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS inbox(key TEXT PRIMARY KEY,value TEXT NOT NULL);\
     CREATE TABLE IF NOT EXISTS checks(seq INTEGER PRIMARY KEY,at INTEGER NOT NULL,actor TEXT NOT NULL,case_id TEXT NOT NULL,\
     answer TEXT NOT NULL,wrong TEXT,reason TEXT NOT NULL,body TEXT NOT NULL,previous TEXT NOT NULL,hash TEXT NOT NULL);";

/// A check the coordinator records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewCheck {
    /// The case (`evt-` and 64 lowercase hex).
    pub case_id: String,
    /// `right` or `wrong`.
    pub answer: String,
    /// With `wrong`: one of the console's codes (`spud_console::answers::Wrong`).
    pub wrong: Option<String>,
    /// A short reason, at most [`REASON_CHARS`] characters, no control characters.
    pub reason: String,
}

impl NewCheck {
    fn check(&self) -> Result<()> {
        if !spud_console::answers::is_case_id(&self.case_id) {
            return Err(Error::new("check_case_invalid"));
        }
        check_answer_and_reason(&self.answer, self.wrong.as_deref(), &self.reason)
    }
}

/// An answer (`right`, or `wrong` with one of the console's codes) and a reason (not blank, at
/// most [`REASON_CHARS`] characters, no control characters, no blank ends), as a check of a case
/// and a look at a row both take them.
pub(crate) fn check_answer_and_reason(answer: &str, wrong: Option<&str>, reason: &str) -> Result<()> {
    use spud_console::answers::Wrong;
    let answer_ok = match (answer, wrong) {
        ("right", None) => true,
        ("wrong", Some(code)) => Wrong::parse(code).is_some(),
        _ => false,
    };
    if !answer_ok {
        return Err(Error::new("check_answer_invalid"));
    }
    let trimmed = reason.trim();
    if trimmed.is_empty() || trimmed.chars().count() > REASON_CHARS || trimmed.chars().any(char::is_control) || trimmed != reason {
        return Err(Error::new("check_reason_invalid"));
    }
    Ok(())
}

// ------------------------------------------------------------------------------- a chained inbox

/// A row of one of the coordinator's chained inboxes: the checks' (this module, [`Row`]) and the
/// row looks' ([`crate::row_looks`]). Each inbox is its own file with its own format name (the row
/// `format` of its `inbox` table) and its own table of rows; the chain is the same for both: each
/// row's hash is `sha256({"body":..,"previous":..})` over the one before
/// ([`operator_audit_hash`]), its body the canonical JSON of its columns.
pub(crate) trait InboxRow: Sized {
    /// The inbox's format name.
    const FORMAT: &'static str;
    /// The schema: `inbox(key,value)` and the table of rows.
    const SCHEMA: &'static str;
    /// The table of rows.
    const TABLE: &'static str;
    /// Its columns in order; the last three are `body,previous,hash`.
    const COLUMNS: &'static str;
    /// Most rows the inbox holds.
    const MAX_ROWS: u64;
    /// The code of a full inbox.
    const FULL: &'static str;
    /// Its place in the chain.
    fn seq(&self) -> i64;
    /// Its body, hashed into the chain.
    fn body(&self) -> Value;
    /// Its own members are valid (the person, the answer, what it is about).
    fn valid(&self) -> bool;
    /// The row from the columns of [`InboxRow::COLUMNS`], with its stored body, previous and hash.
    fn read(r: &spud_store::rusqlite::Row<'_>) -> spud_store::rusqlite::Result<(Self, String, String, String)>;
    /// Write the row with its body text, the previous hash and its own.
    fn insert(&self, conn: &Connection, body: &str, previous: &str, hash: &str) -> Result<()>;
}

fn integrity() -> Error {
    Error::new(FAULT_CHAIN)
}

/// Whether a stored row is whole: its body its columns exactly, and its own members valid.
fn whole<R: InboxRow>(row: &R, body: &str) -> bool {
    let built = row.body();
    body.len() <= MAX_BODY_BYTES
        && spud_proto::canonical::to_string(&built) == body
        && spud_proto::strict::parse(body.as_bytes(), &spud_proto::strict::Limits::with_max_bytes(MAX_BODY_BYTES))
            .is_ok_and(|p| p == built)
        && row.valid()
}

fn format_ok<R: InboxRow>(conn: &Connection) -> Result<bool> {
    let format: Option<String> = conn.query_row("SELECT value FROM inbox WHERE key='format'", [], |r| r.get(0)).optional()?;
    Ok(format.as_deref() == Some(R::FORMAT))
}

/// Check every row of an inbox in order. Returns `(rows, head hash)`.
fn verify<R: InboxRow>(conn: &Connection) -> Result<(u64, Sha256Hex)> {
    if !format_ok::<R>(conn)? {
        return Err(integrity());
    }
    let mut statement = conn.prepare(&format!("SELECT {} FROM {} ORDER BY seq", R::COLUMNS, R::TABLE))?;
    let rows = statement.query_map([], R::read)?;
    let mut previous = Sha256Hex::zero();
    let mut n = 0_u64;
    for row in rows {
        let (row, body, prev, hash) = row?;
        n += 1;
        if n > R::MAX_ROWS || u64::try_from(row.seq()).ok() != Some(n) || prev != previous.as_str() || !whole(&row, &body) {
            return Err(integrity());
        }
        let expect = operator_audit_hash(&row.body(), &previous);
        if expect.as_str() != hash {
            return Err(integrity());
        }
        previous = expect;
    }
    Ok((n, previous))
}

/// Append one row, made by `make` from its place, to the inbox at `path` (created owner-only when
/// missing; its folder must be private). The whole chain is checked first; a full inbox refuses.
/// Returns the row's place.
pub(crate) fn append<R: InboxRow>(path: &Path, make: impl FnOnce(i64) -> R) -> Result<u64> {
    let db_path = DbPath::new(path)?;
    let options = OpenOptions { max_bytes: Some(MAX_INBOX_BYTES), ..OpenOptions::python_shared() };
    let mut db = open_rw(&db_path, &options)?;
    db.execute_batch(R::SCHEMA)?;
    let present: bool = db.query_row("SELECT count(*)>0 FROM inbox WHERE key='format'", [], |r| r.get(0))?;
    if !present {
        let rows: i64 = db.query_row(&format!("SELECT count(*) FROM {}", R::TABLE), [], |r| r.get(0))?;
        if rows > 0 {
            return Err(integrity());
        }
        db.execute("INSERT INTO inbox(key,value) VALUES('format',?1)", [R::FORMAT])?;
    }
    let tx = db.immediate()?;
    let (count, previous) = verify::<R>(&tx)?;
    if count >= R::MAX_ROWS {
        return Err(Error::new(R::FULL));
    }
    let row = make(i64::try_from(count + 1).map_err(|_| integrity())?);
    let body = row.body();
    let hash = operator_audit_hash(&body, &previous);
    row.insert(&tx, &spud_proto::canonical::to_string(&body), previous.as_str(), hash.as_str())?;
    tx.commit()?;
    Ok(count + 1)
}

/// The rows read after a place, each with its hash, and the place of the first row that failed.
pub(crate) type RowsAfter<R> = (Vec<(R, Sha256Hex)>, Option<u64>);

/// The rows after `after_seq` (whose hash the reader kept), at most `limit`, each checked by the
/// chain's rule, each with its hash; reading stops at the first row that fails, named in the
/// second member.
pub(crate) fn read_rows_after<R: InboxRow>(
    conn: &Connection,
    after_seq: u64,
    after_hash: &Sha256Hex,
    limit: usize,
) -> Result<RowsAfter<R>> {
    if !format_ok::<R>(conn)? {
        return Err(integrity());
    }
    if after_seq == 0 && !after_hash.is_zero() {
        return Err(integrity());
    }
    let start = i64::try_from(after_seq).map_err(|_| integrity())?;
    let wanted = i64::try_from(limit).unwrap_or(i64::MAX).saturating_add(i64::from(after_seq > 0));
    let mut statement = conn.prepare(&format!("SELECT {} FROM {} WHERE seq>=?1 ORDER BY seq LIMIT ?2", R::COLUMNS, R::TABLE))?;
    let rows = statement.query_map(params![start.max(1), wanted], R::read)?;
    let mut out = Vec::new();
    let mut previous = after_hash.clone();
    let mut expected = after_seq;
    let mut anchored = after_seq == 0;
    for row in rows {
        let (row, body, prev, hash) = row?;
        let ok = whole(&row, &body);
        if !anchored {
            let holds = u64::try_from(row.seq()).ok() == Some(after_seq)
                && ok
                && hash == after_hash.as_str()
                && Sha256Hex::parse(&prev).is_ok_and(|p| operator_audit_hash(&row.body(), &p).as_str() == hash);
            if !holds {
                return Ok((out, Some(after_seq)));
            }
            anchored = true;
            continue;
        }
        expected += 1;
        let next = operator_audit_hash(&row.body(), &previous);
        let holds = expected <= R::MAX_ROWS
            && u64::try_from(row.seq()).ok() == Some(expected)
            && prev == previous.as_str()
            && ok
            && next.as_str() == hash;
        if !holds {
            return Ok((out, Some(expected)));
        }
        previous = next;
        out.push((row, previous.clone()));
    }
    if !anchored {
        return Ok((out, Some(after_seq)));
    }
    Ok((out, None))
}

// ------------------------------------------------------------------------------- the checks' inbox

struct Row {
    seq: i64,
    at: i64,
    actor: String,
    case_id: String,
    answer: String,
    wrong: Option<String>,
    reason: String,
}

const ROW_COLUMNS: &str = "seq,at,actor,case_id,answer,wrong,reason,body,previous,hash";

impl InboxRow for Row {
    const FORMAT: &'static str = FORMAT;
    const SCHEMA: &'static str = INBOX_SCHEMA;
    const TABLE: &'static str = "checks";
    const COLUMNS: &'static str = ROW_COLUMNS;
    const MAX_ROWS: u64 = MAX_INBOX_CHECKS;
    const FULL: &'static str = "coordinator_inbox_full";
    fn seq(&self) -> i64 {
        self.seq
    }
    fn body(&self) -> Value {
        let mut m = Map::new();
        m.insert("seq".into(), Value::from(self.seq));
        m.insert("at".into(), Value::from(self.at));
        m.insert("actor".into(), Value::from(self.actor.as_str()));
        m.insert("case_id".into(), Value::from(self.case_id.as_str()));
        m.insert("answer".into(), Value::from(self.answer.as_str()));
        m.insert("wrong".into(), self.wrong.as_deref().map_or(Value::Null, Value::from));
        m.insert("reason".into(), Value::from(self.reason.as_str()));
        Value::Object(m)
    }
    /// The coordinator's, a known answer, a case id, a reason within its bounds.
    fn valid(&self) -> bool {
        self.actor == COORDINATOR
            && NewCheck { case_id: self.case_id.clone(), answer: self.answer.clone(), wrong: self.wrong.clone(), reason: self.reason.clone() }
                .check()
                .is_ok()
    }
    fn read(r: &spud_store::rusqlite::Row<'_>) -> spud_store::rusqlite::Result<(Self, String, String, String)> {
        Ok((
            Row { seq: r.get(0)?, at: r.get(1)?, actor: r.get(2)?, case_id: r.get(3)?, answer: r.get(4)?, wrong: r.get(5)?, reason: r.get(6)? },
            r.get(7)?,
            r.get(8)?,
            r.get(9)?,
        ))
    }
    fn insert(&self, conn: &Connection, body: &str, previous: &str, hash: &str) -> Result<()> {
        conn.execute(
            &format!("INSERT INTO checks({ROW_COLUMNS}) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)"),
            params![self.seq, self.at, self.actor, self.case_id, self.answer, self.wrong, self.reason, body, previous, hash],
        )?;
        Ok(())
    }
}

/// Record one check of the coordinator at `now` (Unix seconds) in the inbox at `path` (created
/// owner-only when missing; its folder must be private). The whole chain is checked first; a
/// full inbox refuses. Returns the check's place.
pub fn record(path: &Path, check: &NewCheck, now: f64) -> Result<u64> {
    check.check()?;
    append(path, |seq| Row {
        seq,
        at: now.floor() as i64,
        actor: COORDINATOR.to_owned(),
        case_id: check.case_id.clone(),
        answer: check.answer.clone(),
        wrong: check.wrong.clone(),
        reason: check.reason.clone(),
    })
}

/// One check as the manager reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Chained {
    pub seq: u64,
    pub at: i64,
    pub case_id: String,
    pub answer: String,
    pub wrong: Option<String>,
    /// The coordinator's reason, as the row holds it (checked by [`NewCheck::check`]).
    pub reason: String,
    pub hash: Sha256Hex,
}

/// The checks after `after_seq` (whose hash the reader kept), at most `limit`, each checked by the
/// chain's rule; reading stops at the first row that fails, named in the second member.
pub(crate) fn read_after(conn: &Connection, after_seq: u64, after_hash: &Sha256Hex, limit: usize) -> Result<(Vec<Chained>, Option<u64>)> {
    let (rows, broken) = read_rows_after::<Row>(conn, after_seq, after_hash, limit)?;
    let out = rows
        .into_iter()
        .map(|(row, hash)| Chained {
            seq: u64::try_from(row.seq).unwrap_or(0),
            at: row.at,
            case_id: row.case_id,
            answer: row.answer,
            wrong: row.wrong,
            reason: row.reason,
            hash,
        })
        .collect();
    Ok((out, broken))
}

// ------------------------------------------------------------------------------- the manager's tables

pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS manager_coordinator_checks(seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, \
     day INTEGER NOT NULL, taken REAL NOT NULL, case_id TEXT NOT NULL, answer TEXT NOT NULL, wrong TEXT, case_exists INTEGER);\
     CREATE INDEX IF NOT EXISTS manager_coordinator_checks_day ON manager_coordinator_checks(day);\
     CREATE TABLE IF NOT EXISTS manager_coordinator_inbox(id INTEGER PRIMARY KEY CHECK(id=1), seq INTEGER NOT NULL, \
     hash TEXT NOT NULL, at REAL NOT NULL);\
     CREATE TABLE IF NOT EXISTS manager_check_cursor(who TEXT PRIMARY KEY, seq INTEGER NOT NULL);\
     CREATE TABLE IF NOT EXISTS manager_check_effects(who TEXT NOT NULL, check_seq INTEGER NOT NULL, ledger_seq INTEGER NOT NULL, \
     class TEXT NOT NULL, stance TEXT NOT NULL, day INTEGER NOT NULL, at REAL NOT NULL, PRIMARY KEY(who,check_seq,ledger_seq));\
     CREATE INDEX IF NOT EXISTS manager_check_effects_class ON manager_check_effects(class,day);\
     CREATE TABLE IF NOT EXISTS manager_brake_draws(week INTEGER PRIMARY KEY, drawn_at REAL NOT NULL, seed TEXT NOT NULL, \
     candidates INTEGER NOT NULL, chosen INTEGER NOT NULL);\
     CREATE TABLE IF NOT EXISTS manager_brake_sample(week INTEGER NOT NULL, check_seq INTEGER NOT NULL, ledger_seq INTEGER NOT NULL, \
     case_id TEXT NOT NULL, class TEXT NOT NULL, stance TEXT NOT NULL, owner_said TEXT, reason TEXT, \
     PRIMARY KEY(week,check_seq,ledger_seq));\
     CREATE TABLE IF NOT EXISTS manager_coordinator_brakes(class TEXT NOT NULL, day INTEGER NOT NULL, case_id TEXT NOT NULL, \
     at REAL NOT NULL, PRIMARY KEY(class,day));\
     CREATE TABLE IF NOT EXISTS manager_coordinator_reasons(seq INTEGER PRIMARY KEY, reason TEXT NOT NULL);";

fn table(conn: &Connection, name: &str) -> Result<bool> {
    Ok(conn.query_row("SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name=?1", [name], |r| r.get(0))?)
}

fn ledger_attached(conn: &Connection) -> Result<bool> {
    Ok(conn.query_row("SELECT count(*)>0 FROM pragma_database_list WHERE name=?1", [ledger::LEDGER_ALIAS], |r| r.get(0))?)
}

// ------------------------------------------------------------------------------- the coordinator's intake

/// Takes the coordinator's checks in. One per live loop, only with `[checks] coordinator_inbox`.
#[derive(Debug)]
pub struct CoordinatorIntake {
    inbox: PathBuf,
    seen: Option<crate::owner_checks::Seen>,
    fault: Option<&'static str>,
    broken_at: Option<u64>,
    waiting: bool,
    read_failures: u64,
    last_error: Option<&'static str>,
    taken_since_start: u64,
    evicted: u64,
}

impl CoordinatorIntake {
    fn new(inbox: PathBuf) -> Self {
        Self {
            inbox,
            seen: None,
            fault: None,
            broken_at: None,
            waiting: false,
            read_failures: 0,
            last_error: None,
            taken_since_start: 0,
            evicted: 0,
        }
    }

    /// One pass: take in what is new, at most [`PER_PASS`]. Never fails: a failure is counted
    /// and shown in health.
    fn pass(&mut self, manager: &mut Manager, now: f64) {
        let Some(file) = crate::owner_checks::seen(&self.inbox) else {
            self.waiting = true;
            self.seen = None;
            return;
        };
        self.waiting = false;
        if self.seen == Some(file) {
            return;
        }
        match self.read(manager, now) {
            Ok(complete) => {
                self.last_error = None;
                self.seen = if complete { Some(file) } else { None };
            }
            Err(e) => {
                self.read_failures = self.read_failures.saturating_add(1);
                self.last_error = Some(e.code());
                self.seen = None;
            }
        }
    }

    fn read(&mut self, manager: &mut Manager, now: f64) -> Result<bool> {
        let (after_seq, after_hash, kept) = {
            let conn = manager.queue.0.db().conn();
            let anchor: Option<(i64, String)> = conn
                .query_row("SELECT seq,hash FROM manager_coordinator_inbox WHERE id=1", [], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?;
            let kept: i64 = conn.query_row("SELECT count(*) FROM manager_coordinator_checks", [], |r| r.get(0))?;
            match anchor {
                Some((seq, hash)) => (
                    u64::try_from(seq).map_err(|_| Error::new("coordinator_inbox_anchor"))?,
                    Sha256Hex::parse(&hash).map_err(|_| Error::new("coordinator_inbox_anchor"))?,
                    kept,
                ),
                None => (0, Sha256Hex::zero(), kept),
            }
        };
        let limit = PER_PASS;
        let (found, broken) = {
            let path = DbPath::new(&self.inbox)?;
            let db = match open_ro(&path, &OpenOptions { busy_timeout: WAIT, cache_size_kib: Some(256), ..OpenOptions::read_only() }) {
                Ok(db) => db,
                Err(StoreError::Missing) => {
                    self.waiting = true;
                    return Ok(false);
                }
                Err(e) => return Err(e.into()),
            };
            db.execute_batch("BEGIN")?;
            let found = read_after(db.conn(), after_seq, &after_hash, limit);
            let _ = db.execute_batch("ROLLBACK");
            found?
        };
        let mut rows = Vec::with_capacity(found.len());
        for c in found {
            let exists = manager.case_known(&c.case_id).ok();
            rows.push((c, exists));
        }
        let n = rows.len();
        if n > 0 {
            let tx = manager.queue.0.db_mut().immediate()?;
            // Room for them: the oldest go first, counted (their effects are kept apart).
            let over = (kept + n as i64).saturating_sub(MAX_COORDINATOR_CHECKS);
            if over > 0 {
                let gone = tx.execute(
                    "DELETE FROM manager_coordinator_checks WHERE seq IN (SELECT seq FROM manager_coordinator_checks ORDER BY seq LIMIT ?1)",
                    [over],
                )?;
                self.evicted = self.evicted.saturating_add(gone as u64);
                forget_reasons(&tx)?;
            }
            for (c, exists) in &rows {
                tx.execute(
                    "INSERT OR IGNORE INTO manager_coordinator_checks(seq,at,day,taken,case_id,answer,wrong,case_exists) \
                     VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                    params![
                        i64::try_from(c.seq).map_err(|_| Error::new("coordinator_inbox_anchor"))?,
                        c.at,
                        c.at.div_euclid(86_400),
                        now,
                        c.case_id,
                        c.answer,
                        c.wrong,
                        exists
                    ],
                )?;
                // The reason, kept beside the check (decision L4, 2026-11-28): cleaned as shown.
                tx.execute(
                    "INSERT OR IGNORE INTO manager_coordinator_reasons(seq,reason) VALUES(?1,?2)",
                    params![i64::try_from(c.seq).map_err(|_| Error::new("coordinator_inbox_anchor"))?, clean_reason(&c.reason)],
                )?;
            }
            if let Some((last, _)) = rows.last() {
                tx.execute(
                    "INSERT INTO manager_coordinator_inbox(id,seq,hash,at) VALUES(1,?1,?2,?3) \
                     ON CONFLICT(id) DO UPDATE SET seq=excluded.seq,hash=excluded.hash,at=excluded.at",
                    params![i64::try_from(last.seq).map_err(|_| Error::new("coordinator_inbox_anchor"))?, last.hash.as_str(), now],
                )?;
            }
            tx.commit()?;
            self.taken_since_start = self.taken_since_start.saturating_add(n as u64);
        }
        match broken {
            Some(at) => {
                self.fault = Some(FAULT_CHAIN);
                self.broken_at = Some(at);
                Ok(true)
            }
            None => {
                self.fault = None;
                self.broken_at = None;
                Ok(n < limit)
            }
        }
    }
}

// ------------------------------------------------------------------------------- the step

/// Checks by a person in the live manager: the coordinator's intake (when its inbox is set), the
/// matching of new checks with the closing ledger, and the weekly brake.
#[derive(Debug)]
pub struct Checks {
    section: ChecksSection,
    coordinator: Option<CoordinatorIntake>,
    /// The coordinator's looks at rows that are not cases ([`crate::row_looks`]).
    looks: Option<crate::row_looks::Intake>,
    errors: u64,
    last_error: Option<&'static str>,
    applied_since_start: u64,
    disagreements_recorded_since_start: u64,
    brake_day: i64,
}

impl Checks {
    /// For the site, creating this module's tables in the hot queue.
    pub(crate) fn open(manager: &mut Manager, section: &ChecksSection) -> Result<Self> {
        let tx = manager.queue.0.db_mut().immediate()?;
        tx.execute_batch(SCHEMA)?;
        tx.execute_batch(crate::row_looks::SCHEMA)?;
        upgrade_brake_sample(&tx)?;
        // Reasons of checks an older build evicted while it ran (it does not know this table).
        forget_reasons(&tx)?;
        tx.commit()?;
        Ok(Self {
            section: section.clone(),
            coordinator: section.coordinator_inbox.clone().map(CoordinatorIntake::new),
            looks: section.coordinator_looks_inbox.clone().map(crate::row_looks::Intake::new),
            errors: 0,
            last_error: None,
            applied_since_start: 0,
            disagreements_recorded_since_start: 0,
            brake_day: i64::MIN,
        })
    }

    /// One pass in upkeep (outside the pressure pause): take the coordinator's checks in, match
    /// new checks of both kinds with the ledger, and once a day draw and settle the brake. Never
    /// fails: an error is counted and shown in health.
    pub(crate) fn pass(&mut self, manager: &mut Manager, now: f64) {
        if let Some(intake) = &mut self.coordinator {
            intake.pass(manager, now);
        }
        if let Some(looks) = &mut self.looks {
            looks.pass(manager, now);
        }
        if let Err(e) = self.apply(manager, now) {
            self.errors = self.errors.saturating_add(1);
            self.last_error = Some(e.code());
        }
        let today = now.div_euclid(DAY) as i64;
        if self.brake_day != today {
            match self.brake(manager, today, now, &mut random_seed) {
                Ok(()) => self.brake_day = today,
                Err(e) => {
                    self.errors = self.errors.saturating_add(1);
                    self.last_error = Some(e.code());
                }
            }
        }
        if let Err(e) = self.settle_brake(manager, now) {
            self.errors = self.errors.saturating_add(1);
            self.last_error = Some(e.code());
        }
    }

    /// Match the checks taken in since the last pass (each kind of person, at most
    /// [`MATCH_PER_PASS`]) with their case's would-close rows, in one queue transaction.
    pub(crate) fn apply(&mut self, manager: &mut Manager, now: f64) -> Result<()> {
        let tx = manager.queue.0.db_mut().immediate()?;
        if !ledger_attached(&tx)? {
            tx.commit()?;
            return Ok(());
        }
        let today = now.div_euclid(DAY) as i64;
        for (who, source) in [(OWNER, "manager_owner_checks"), (COORDINATOR, "manager_coordinator_checks")] {
            if !table(&tx, source)? {
                continue;
            }
            let cursor: i64 = tx.query_row("SELECT coalesce(max(seq),0) FROM manager_check_cursor WHERE who=?1", [who], |r| r.get(0))?;
            // Line 3's advice is never a person's check (Astra R1 of Wave 33, P1 #1): the intake
            // does not take it in, and should a row of it be here (an earlier build's), it is
            // passed over with the cursor, never matched with the ledger.
            let advisory = if who == OWNER { crate::owner_checks::ADVISORY_ONLY } else { "0" };
            let new: Vec<(i64, String, String, Option<String>, bool)> = {
                let mut s = tx.prepare(&format!(
                    "SELECT seq,case_id,answer,wrong,{advisory} FROM {source} WHERE seq>?1 ORDER BY seq LIMIT ?2"
                ))?;
                let rows = s.query_map(params![cursor, MATCH_PER_PASS], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?;
                rows.collect::<std::result::Result<_, _>>()?
            };
            let mut last = cursor;
            for (seq, case_id, answer, wrong, advice) in new {
                last = seq;
                if advice {
                    continue;
                }
                let stance = stance_of(&answer, wrong.as_deref());
                if stance == Stance::Neither {
                    continue;
                }
                let rows: Vec<(i64, String, Option<String>)> = {
                    let mut s = tx.prepare_cached(
                        "SELECT seq,class,review FROM closings.auto_outcomes WHERE case_id=?1 AND outcome='would_close' ORDER BY seq LIMIT 8",
                    )?;
                    let found = s.query_map([&case_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
                    found.collect::<std::result::Result<_, _>>()?
                };
                for (ledger_seq, class, review) in rows {
                    if stance == Stance::Disagrees && review.is_none() {
                        // Always counts against, whoever gave it and whatever the settings say.
                        tx.execute_batch("SAVEPOINT check_disagree")?;
                        let ts = spud_proto::types::Timestamp::from_secs_f64(now).map_err(|_| Error::new("check_time"))?;
                        match sampling::record_review(&tx, ledger_seq, ledger::Review::Disagree, ts) {
                            Ok(_) => {
                                tx.execute_batch("RELEASE check_disagree")?;
                                self.disagreements_recorded_since_start = self.disagreements_recorded_since_start.saturating_add(1);
                            }
                            Err(e) => {
                                tx.execute_batch("ROLLBACK TO check_disagree; RELEASE check_disagree")?;
                                self.errors = self.errors.saturating_add(1);
                                self.last_error = Some(e.code());
                            }
                        }
                    }
                    keep_effect(&tx, who, seq, ledger_seq, &class, stance, today, now)?;
                    self.applied_since_start = self.applied_since_start.saturating_add(1);
                }
            }
            tx.execute(
                "INSERT INTO manager_check_cursor(who,seq) VALUES(?1,?2) ON CONFLICT(who) DO UPDATE SET seq=max(seq,excluded.seq)",
                params![who, last],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Once a day: draw the brake's sample for the last ended week, if not drawn (only while the
    /// coordinator's checks count), and prune old draws.
    pub(crate) fn brake(&mut self, manager: &mut Manager, today: i64, now: f64, seed: &mut dyn FnMut() -> Option<u64>) -> Result<()> {
        let tx = manager.queue.0.db_mut().immediate()?;
        let this_week = today.div_euclid(7);
        tx.execute("DELETE FROM manager_brake_draws WHERE week<?1", [this_week.saturating_sub(KEEP_WEEKS)])?;
        tx.execute("DELETE FROM manager_brake_sample WHERE week<?1", [this_week.saturating_sub(KEEP_WEEKS)])?;
        if !self.section.count_coordinator || !ledger_attached(&tx)? {
            tx.commit()?;
            return Ok(());
        }
        let week = this_week - 1;
        let drawn: bool = tx.query_row("SELECT count(*)>0 FROM manager_brake_draws WHERE week=?1", [week], |r| r.get(0))?;
        if drawn {
            tx.commit()?;
            return Ok(());
        }
        // The coordinator's counted checks of that week: agreeing with a sampled row of a class
        // they may count for, or disagreeing.
        let candidates: Vec<Candidate> = {
            let mut s = tx.prepare(
                "SELECT e.check_seq,e.ledger_seq,o.case_id,e.class,e.stance FROM manager_check_effects e \
                 JOIN closings.auto_outcomes o ON o.seq=e.ledger_seq \
                 WHERE e.who='coordinator' AND e.day>=?1 AND e.day<?2 AND (e.stance='disagree' OR o.sampled_day IS NOT NULL) \
                 ORDER BY e.check_seq,e.ledger_seq LIMIT 4096",
            )?;
            let rows = s.query_map(params![week * 7, week * 7 + 7], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        let candidates: Vec<_> = candidates
            .into_iter()
            .filter(|(_, _, _, class, stance)| {
                stance == "disagree" || ClosingClass::parse(class).is_ok_and(|c| self.section.coordinator_counts_for(c))
            })
            .collect();
        let n = usize::try_from(self.section.brake_sample()).unwrap_or(0);
        let (seed_text, chosen) = if candidates.is_empty() {
            (String::new(), Vec::new())
        } else {
            let Some(s) = seed() else {
                tx.commit()?;
                return Err(Error::new("brake_no_random"));
            };
            let mut keyed: Vec<(String, Candidate)> = candidates
                .into_iter()
                .map(|c| {
                    let key = spud_proto::digest::sha256_hex(format!("spudguard.brake.v1\n{s}\n{}\n{}", c.0, c.1).as_bytes());
                    (key.as_str().to_owned(), c)
                })
                .collect();
            keyed.sort_by(|a, b| a.0.cmp(&b.0));
            (format!("{s:016x}"), keyed.into_iter().take(n).map(|(_, c)| c).collect::<Vec<_>>())
        };
        // The coordinator's reasons for the chosen checks, for the owner's card: read from its
        // inbox now (at most `brake_sample_per_week` rows; a reason that cannot be read is null).
        let reasons = self.section.coordinator_inbox.as_deref().map(|inbox| inbox_reasons(inbox, chosen.iter().map(|c| c.0)));
        for (check_seq, ledger_seq, case_id, class, stance) in &chosen {
            let reason = reasons.as_ref().and_then(|r| r.get(check_seq)).cloned();
            tx.execute(
                "INSERT OR IGNORE INTO manager_brake_sample(week,check_seq,ledger_seq,case_id,class,stance,owner_said,reason) \
                 VALUES(?1,?2,?3,?4,?5,?6,NULL,?7)",
                params![week, check_seq, ledger_seq, case_id, class, stance, reason],
            )?;
        }
        let total: i64 = tx.query_row(
            "SELECT count(*) FROM manager_check_effects WHERE who='coordinator' AND day>=?1 AND day<?2",
            params![week * 7, week * 7 + 7],
            |r| r.get(0),
        )?;
        tx.execute(
            "INSERT INTO manager_brake_draws(week,drawn_at,seed,candidates,chosen) VALUES(?1,?2,?3,?4,?5)",
            params![week, now, seed_text, total, chosen.len() as i64],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Settle the brake's sampled checks the owner has answered about: the same stance confirms
    /// it; the other stance puts a brake on the class (shown at once). Every pass.
    pub(crate) fn settle_brake(&mut self, manager: &mut Manager, now: f64) -> Result<()> {
        let tx = manager.queue.0.db_mut().immediate()?;
        if !table(&tx, "manager_owner_checks")? {
            tx.commit()?;
            return Ok(());
        }
        let open: Vec<(i64, i64, i64, String, String, String)> = {
            let mut s = tx.prepare(
                "SELECT week,check_seq,ledger_seq,case_id,class,stance FROM manager_brake_sample WHERE owner_said IS NULL \
                 ORDER BY week,check_seq LIMIT 64",
            )?;
            let rows = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        let today = now.div_euclid(DAY) as i64;
        for (week, check_seq, ledger_seq, case_id, class, stance) in open {
            // The owner's newest answer: never Line 3's advice (Astra R1 of Wave 33, P1 #1).
            let owner: Option<(String, Option<String>)> = tx
                .query_row(
                    &format!("SELECT answer,wrong FROM manager_owner_checks WHERE case_id=?1 AND {} ORDER BY seq DESC LIMIT 1", crate::owner_checks::HUMAN_ONLY),
                    [&case_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((answer, wrong)) = owner else { continue };
            let said = stance_of(&answer, wrong.as_deref());
            if said == Stance::Neither {
                continue;
            }
            let verdict = if said.code() == stance { "confirmed" } else { "disagreed" };
            tx.execute(
                "UPDATE manager_brake_sample SET owner_said=?4 WHERE week=?1 AND check_seq=?2 AND ledger_seq=?3",
                params![week, check_seq, ledger_seq, verdict],
            )?;
            if verdict == "disagreed" {
                tx.execute(
                    "INSERT OR IGNORE INTO manager_coordinator_brakes(class,day,case_id,at) VALUES(?1,?2,?3,?4)",
                    params![class, today, case_id, now],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// The `checks` object of the health record. Small and bounded.
    pub(crate) fn health(&self, manager: &Manager, now: f64) -> Json {
        let conn = manager.queue.0.db().conn();
        let mut out = match health_of(conn, &self.section, now) {
            Ok(v) => v,
            Err(e) => json!({"health_error": e.code()}),
        };
        if let Some(map) = out.as_object_mut() {
            map.insert("errors".into(), json!(self.errors));
            map.insert("last_error".into(), json!(self.last_error));
            map.insert("matched_since_start".into(), json!(self.applied_since_start));
            map.insert("disagreements_recorded_since_start".into(), json!(self.disagreements_recorded_since_start));
            if let Some(coordinator) = map.get_mut("coordinator").and_then(Json::as_object_mut) {
                match &self.coordinator {
                    Some(c) => {
                        coordinator.insert(
                            "state".into(),
                            json!(if c.fault.is_some() { "fault" } else if c.waiting { "waiting_for_inbox" } else { "reading" }),
                        );
                        coordinator.insert("fault".into(), json!(c.fault));
                        coordinator.insert("broken_at".into(), json!(c.broken_at));
                        coordinator.insert("since_start".into(), json!(c.taken_since_start));
                        coordinator.insert("read_failures".into(), json!(c.read_failures));
                        coordinator.insert("last_error".into(), json!(c.last_error));
                        coordinator.insert("evicted_since_start".into(), json!(c.evicted));
                    }
                    None => {
                        coordinator.insert("state".into(), json!("off"));
                    }
                }
            }
            // The coordinator's looks at rows that are not cases (added 2026-11-28, R2, R9):
            // its inbox's state, the subjects kept and those forgotten by the bound.
            let row_looks = match &self.looks {
                Some(l) => {
                    let kept: Option<i64> = conn.query_row("SELECT count(*) FROM manager_row_marks", [], |r| r.get(0)).ok();
                    json!({
                        // A read that failed is said as such, not as reading (twelfth reading).
                        "state": if l.fault.is_some() {
                            "fault"
                        } else if l.last_error.is_some() {
                            "read_failing"
                        } else if l.waiting {
                            "waiting_for_inbox"
                        } else {
                            "reading"
                        },
                        "fault": l.fault, "broken_at": l.broken_at, "since_start": l.taken_since_start,
                        "read_failures": l.read_failures, "last_error": l.last_error,
                        "subjects": kept, "subjects_bound": crate::row_looks::MAX_SUBJECTS,
                        "forgotten": crate::row_looks::forgotten(conn),
                    })
                }
                None => json!({"state": "off"}),
            };
            map.insert("row_looks".into(), row_looks);
        }
        out
    }
}

/// One of the coordinator's counted checks the brake may draw: check, ledger row, case, class,
/// stance.
type Candidate = (i64, i64, String, String, String);

/// A reason a person typed, as shown: control characters become spaces, the ends are trimmed,
/// at most [`REASON_CHARS`] characters.
pub(crate) fn clean_reason(text: &str) -> String {
    let spaced: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    spaced.trim().chars().take(REASON_CHARS).collect()
}

/// Drop the reasons of checks no longer kept (`manager_coordinator_reasons`, which an older build
/// neither writes nor trims).
fn forget_reasons(conn: &Connection) -> Result<()> {
    conn.execute("DELETE FROM manager_coordinator_reasons WHERE seq NOT IN (SELECT seq FROM manager_coordinator_checks)", [])?;
    Ok(())
}

/// Add the `reason` column to a brake sample table made by an older build (which names its
/// columns when it writes, so it goes on working with the column).
fn upgrade_brake_sample(conn: &Connection) -> Result<()> {
    if conn.prepare("SELECT reason FROM manager_brake_sample LIMIT 0").is_err() {
        conn.execute_batch("ALTER TABLE manager_brake_sample ADD COLUMN reason TEXT")?;
    }
    Ok(())
}

/// The coordinator's reasons for the checks `seqs`, read from its inbox, cleaned
/// ([`clean_reason`]). A reason that cannot be read (no inbox, a row gone, a reason that breaks the
/// inbox's own rules) is left out. Read-only, bounded by the caller's count.
pub(crate) fn inbox_reasons(inbox: &Path, seqs: impl Iterator<Item = i64>) -> std::collections::BTreeMap<i64, String> {
    let mut out = std::collections::BTreeMap::new();
    let Ok(path) = DbPath::new(inbox) else { return out };
    let Ok(db) = open_ro(&path, &OpenOptions { busy_timeout: WAIT, cache_size_kib: Some(256), ..OpenOptions::read_only() }) else {
        return out;
    };
    let Ok(mut statement) = db.conn().prepare("SELECT reason FROM checks WHERE seq=?1 AND actor=?2") else { return out };
    for seq in seqs {
        let found: Option<String> = statement.query_row(params![seq, COORDINATOR], |r| r.get(0)).optional().ok().flatten();
        if let Some(reason) = found.filter(|r| r.chars().count() <= REASON_CHARS && !r.chars().any(char::is_control)) {
            out.insert(seq, clean_reason(&reason));
        }
    }
    out
}

fn random_seed() -> Option<u64> {
    use std::io::Read;
    let mut bytes = [0_u8; 8];
    let mut file = std::fs::File::open("/dev/urandom").ok()?;
    file.read_exact(&mut bytes).ok()?;
    Some(u64::from_be_bytes(bytes))
}

#[allow(clippy::too_many_arguments)]
fn keep_effect(tx: &Connection, who: &str, check_seq: i64, ledger_seq: i64, class: &str, stance: Stance, day: i64, now: f64) -> Result<()> {
    let present: bool = tx.query_row(
        "SELECT count(*)>0 FROM manager_check_effects WHERE who=?1 AND check_seq=?2 AND ledger_seq=?3",
        params![who, check_seq, ledger_seq],
        |r| r.get(0),
    )?;
    if present {
        return Ok(());
    }
    let rows: i64 = tx.query_row("SELECT count(*) FROM manager_check_effects", [], |r| r.get(0))?;
    if rows >= MAX_EFFECTS {
        tx.execute(
            "DELETE FROM manager_check_effects WHERE rowid IN (SELECT rowid FROM manager_check_effects ORDER BY day,rowid LIMIT ?1)",
            [rows - MAX_EFFECTS + 1],
        )?;
    }
    tx.execute(
        "INSERT INTO manager_check_effects(who,check_seq,ledger_seq,class,stance,day,at) VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![who, check_seq, ledger_seq, class, stance.code(), day, now],
    )?;
    Ok(())
}

/// The brakes in force: `(class, day)` of each brake the owner has not lifted.
fn brakes_in_force(conn: &Connection, section: &ChecksSection) -> Result<Vec<(String, i64)>> {
    if !table(conn, "manager_coordinator_brakes")? {
        return Ok(Vec::new());
    }
    let lifted: Vec<(ClosingClass, i64)> = section.coordinator_resumed.iter().filter_map(|r| parse_resumed(r)).collect();
    let mut s = conn.prepare("SELECT class,day FROM manager_coordinator_brakes ORDER BY day,class LIMIT 64")?;
    let rows = s.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
    let mut out = Vec::new();
    for row in rows {
        let (class, day) = row?;
        let gone = ClosingClass::parse(&class).is_ok_and(|c| lifted.contains(&(c, day)));
        if !gone {
            out.push((class, day));
        }
    }
    Ok(out)
}

/// How far one class is: confirmed agreed samples by who counted, disagreements by who gave
/// them, agreements not counted (switch off, or a brake) by who gave them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Progress {
    pub class: String,
    pub needed: u64,
    pub confirmed_owner: u64,
    pub confirmed_coordinator: u64,
    pub disputed: u64,
    pub disagreed_owner: u64,
    pub disagreed_coordinator: u64,
    pub not_counted_owner: u64,
    pub not_counted_coordinator: u64,
    pub coordinator_braked: bool,
}

/// Each class's progress, since its time in trial last began. Read-only; the closing ledger must
/// be attached as `closings` (otherwise empty).
pub(crate) fn progress(conn: &Connection, section: &ChecksSection, policy: &Policy) -> Result<Vec<Progress>> {
    if !ledger_attached(conn)? || !table(conn, "manager_check_effects")? {
        return Ok(Vec::new());
    }
    let braked: Vec<String> = brakes_in_force(conn, section)?.into_iter().map(|(c, _)| c).collect();
    let mut out = Vec::new();
    for class in ClosingClass::ALL {
        let since = ledger::class_standing(conn, ledger::Loc::Attached, class).map_err(|e| Error::new(e.code()))?.map_or(0, |(_, d)| d);
        let evidence = ledger::class_evidence(conn, ledger::Loc::Attached, class, since).map_err(|e| Error::new(e.code()))?;
        let coordinator_braked = braked.iter().any(|b| b == class.code());
        let coordinator_counts = section.coordinator_counts_for(class) && !coordinator_braked;
        // Agreements with sampled rows, per ledger row: who agreed.
        let mut agreed: std::collections::BTreeMap<i64, (bool, bool)> = std::collections::BTreeMap::new();
        {
            let mut s = conn.prepare_cached(
                "SELECT e.ledger_seq,e.who FROM manager_check_effects e JOIN closings.auto_outcomes o ON o.seq=e.ledger_seq \
                 WHERE e.class=?1 AND e.stance='agree' AND e.day>=?2 AND o.sampled_day IS NOT NULL AND o.reopened_at IS NULL \
                 AND (o.review IS NULL OR o.review='agree') LIMIT 4096",
            )?;
            let rows = s.query_map(params![class.code(), since], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
            for row in rows {
                let (seq, who) = row?;
                let entry = agreed.entry(seq).or_insert((false, false));
                match who.as_str() {
                    OWNER => entry.0 = true,
                    COORDINATOR => entry.1 = true,
                    _ => {}
                }
            }
        }
        let mut p = Progress {
            class: class.code().to_owned(),
            needed: policy.go_live_min_agreed_samples,
            coordinator_braked,
            disputed: evidence.disagreed,
            ..Progress::default()
        };
        for (owner, coordinator) in agreed.values() {
            match (owner, coordinator) {
                (true, _) if section.count_owner => p.confirmed_owner += 1,
                (_, true) if coordinator_counts => p.confirmed_coordinator += 1,
                (true, c) => {
                    p.not_counted_owner += 1;
                    if *c {
                        p.not_counted_coordinator += 1;
                    }
                }
                (false, true) => p.not_counted_coordinator += 1,
                (false, false) => {}
            }
        }
        let (d_owner, d_coordinator): (i64, i64) = conn.query_row(
            "SELECT count(DISTINCT CASE WHEN who='owner' THEN ledger_seq END),count(DISTINCT CASE WHEN who='coordinator' THEN ledger_seq END) \
             FROM manager_check_effects WHERE class=?1 AND stance='disagree' AND day>=?2",
            params![class.code(), since],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        p.disagreed_owner = u64::try_from(d_owner).unwrap_or(0);
        p.disagreed_coordinator = u64::try_from(d_coordinator).unwrap_or(0);
        out.push(p);
    }
    Ok(out)
}

/// The plain words of one class's progress: "3 of 10 confirmed, 1 disagreement, by: owner 1,
/// coordinator 2".
pub(crate) fn progress_words(p: &Progress) -> String {
    let confirmed = p.confirmed_owner + p.confirmed_coordinator;
    let disagreements = if p.disputed == 1 { "1 disagreement".to_owned() } else { format!("{} disagreements", p.disputed) };
    let mut text = format!(
        "{}: {confirmed} of {} confirmed, {disagreements}, by: owner {}, coordinator {}",
        p.class, p.needed, p.confirmed_owner, p.confirmed_coordinator
    );
    if p.not_counted_owner + p.not_counted_coordinator > 0 {
        text.push_str(&format!(
            "; not counted (switch off or held): owner {}, coordinator {}",
            p.not_counted_owner, p.not_counted_coordinator
        ));
    }
    if p.coordinator_braked {
        text.push_str("; the coordinator's checks are held back by your disagreement");
    }
    text
}

fn health_of(conn: &Connection, section: &ChecksSection, now: f64) -> Result<Json> {
    let policy = crate::closing::policy()?;
    let mut classes = serde_json::Map::new();
    for p in progress(conn, section, &policy)? {
        classes.insert(
            p.class.clone(),
            json!({
                "confirmed": p.confirmed_owner + p.confirmed_coordinator,
                "needed": p.needed,
                "by": {"owner": p.confirmed_owner, "coordinator": p.confirmed_coordinator},
                "disagreements": p.disputed,
                "disagreements_by": {"owner": p.disagreed_owner, "coordinator": p.disagreed_coordinator},
                "not_counted": {"owner": p.not_counted_owner, "coordinator": p.not_counted_coordinator},
                "coordinator_braked": p.coordinator_braked,
                "words": progress_words(&p),
            }),
        );
    }
    let today = now.div_euclid(DAY) as i64;
    let (total, day, wrong): (i64, i64, i64) = if table(conn, "manager_coordinator_checks")? {
        conn.query_row(
            "SELECT count(*),coalesce(sum(day=?1),0),coalesce(sum(day=?1 AND answer='wrong'),0) FROM manager_coordinator_checks",
            [today],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?
    } else {
        (0, 0, 0)
    };
    let read: Option<i64> = if table(conn, "manager_coordinator_inbox")? {
        conn.query_row("SELECT seq FROM manager_coordinator_inbox WHERE id=1", [], |r| r.get(0)).optional()?
    } else {
        None
    };
    let brakes: Vec<Json> = brakes_in_force(conn, section)?.into_iter().map(|(class, day)| json!({"class": class, "day": day, "id": format!("{class}:{day}")})).collect();
    let mut waiting = Vec::new();
    if table(conn, "manager_brake_sample")? {
        // The coordinator's own answer beside its stance: `answer`, its fixed "wrong" kind and its
        // reason (null for a row drawn before this build kept reasons, or a check evicted since).
        let reason = if conn.prepare("SELECT reason FROM manager_brake_sample LIMIT 0").is_ok() { "b.reason" } else { "NULL" };
        let (answer, reason) = if table(conn, "manager_coordinator_checks")? {
            ("LEFT JOIN manager_coordinator_checks c ON c.seq=b.check_seq", format!("c.answer,c.wrong,{reason}"))
        } else {
            ("", format!("NULL,NULL,{reason}"))
        };
        let mut s = conn.prepare(&format!(
            "SELECT b.week,b.case_id,b.class,b.stance,{reason} FROM manager_brake_sample b {answer} \
             WHERE b.owner_said IS NULL ORDER BY b.week DESC,b.check_seq LIMIT ?1"
        ))?;
        let rows = s.query_map([i64::from(MAX_BRAKE_SAMPLE)], |r| {
            let answer: Option<String> = r.get(4)?;
            let wrong: Option<String> = r.get(5)?;
            let reason: Option<String> = r.get(6)?;
            Ok(json!({"week": r.get::<_, i64>(0)?, "case_id": r.get::<_, String>(1)?, "class": r.get::<_, String>(2)?,
                      "coordinator_said": r.get::<_, String>(3)?,
                      "answer": answer.filter(|a| matches!(a.as_str(), "right" | "wrong")),
                      "wrong": wrong.and_then(|w| spud_console::answers::Wrong::parse(&w)).map(|w| w.code()),
                      "reason": reason.map(|t| clean_reason(&t))}))
        })?;
        for row in rows {
            waiting.push(row?);
        }
    }
    let last_draw: Option<Json> = if table(conn, "manager_brake_draws")? {
        conn.query_row("SELECT week,drawn_at,candidates,chosen FROM manager_brake_draws ORDER BY week DESC LIMIT 1", [], |r| {
            Ok(json!({"week": r.get::<_, i64>(0)?, "drawn_at": r.get::<_, f64>(1)?, "candidates": r.get::<_, i64>(2)?,
                      "chosen": r.get::<_, i64>(3)?}))
        })
        .optional()?
    } else {
        None
    };
    Ok(json!({
        "count_owner": section.count_owner,
        "count_coordinator": section.count_coordinator,
        "coordinator_classes": section.coordinator_classes,
        "leaves_trial_by_itself": false,
        "classes": classes,
        "coordinator": {
            "total": total,
            "today": day,
            "said_wrong_today": wrong,
            "read_to": read.unwrap_or(0),
            "brake": {
                "on": section.count_coordinator,
                "per_week": section.brake_sample(),
                "last_draw": last_draw,
                "waiting": waiting,
            },
            "brakes_in_force": brakes,
        },
    }))
}

/// The daily brief's `checks` for one UTC day: the coordinator's checks of the day and how far
/// each class is now. `None` when this build never kept checks, so a brief of an older state is
/// exactly as before. Read-only (ledger attached by the brief's reader).
pub(crate) fn brief_counts(conn: &Connection, section: &ChecksSection, day: i64) -> Result<Option<Json>> {
    if !table(conn, "manager_check_cursor")? {
        return Ok(None);
    }
    let (checks, wrong): (i64, i64) = conn.query_row(
        "SELECT count(*),coalesce(sum(answer='wrong'),0) FROM manager_coordinator_checks WHERE day=?1",
        [day],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let policy = crate::closing::policy()?;
    let classes: Vec<Json> = progress(conn, section, &policy)?
        .iter()
        .map(|p| {
            let something = p.confirmed_owner + p.confirmed_coordinator + p.disputed + p.not_counted_owner + p.not_counted_coordinator > 0
                || p.coordinator_braked;
            json!({"class": p.class, "confirmed": p.confirmed_owner + p.confirmed_coordinator, "needed": p.needed,
                   "by": {"owner": p.confirmed_owner, "coordinator": p.confirmed_coordinator}, "disagreements": p.disputed,
                   "not_counted": {"owner": p.not_counted_owner, "coordinator": p.not_counted_coordinator},
                   "coordinator_braked": p.coordinator_braked, "something": something, "words": progress_words(p)})
        })
        .collect();
    let brakes = brakes_in_force(conn, section)?.len();
    Ok(Some(json!({
        "coordinator_checks": checks,
        "coordinator_said_wrong": wrong,
        "count_owner": section.count_owner,
        "count_coordinator": section.count_coordinator,
        "brakes_in_force": brakes,
        "classes": classes,
        "leaves_trial_by_itself": false,
    })))
}

/// The brief's text lines for `checks`: one line for the day's checks and the switches, one line
/// per class that has anything checked, or one line saying none has.
pub(crate) fn brief_lines(section: &Json) -> Vec<String> {
    let n = |v: &Json| v.as_i64().map_or("not available".to_owned(), |n| n.to_string());
    let on_off = |v: &Json| if v.as_bool() == Some(true) { "on" } else { "off" };
    let mut lines = vec![format!(
        "- The coordinator's checks: {}, of them {} said wrong. Counting towards a closing going live: your checks {}, the coordinator's {}. No closing leaves trial by itself.",
        n(&section["coordinator_checks"]),
        n(&section["coordinator_said_wrong"]),
        on_off(&section["count_owner"]),
        on_off(&section["count_coordinator"]),
    )];
    let classes: Vec<&Json> = section["classes"].as_array().into_iter().flatten().collect();
    let mut any = false;
    for class in &classes {
        if class["something"].as_bool() == Some(true)
            && let Some(words) = class["words"].as_str()
        {
            lines.push(format!("- Checked so far, {words}."));
            any = true;
        }
    }
    if !any {
        let needed = classes.first().map_or(Json::Null, |c| c["needed"].clone());
        lines.push(format!("- Checked so far: nothing confirmed or disputed for any closing ({} confirmed needed each).", n(&needed)));
    }
    if section["brakes_in_force"].as_i64().is_some_and(|b| b > 0) {
        lines.push(format!(
            "- You disagreed with a check of the coordinator: the coordinator's checks for {} closing(s) do not count until you lift it.",
            n(&section["brakes_in_force"])
        ));
    }
    lines
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
#[path = "checks_tests.rs"]
mod tests;
