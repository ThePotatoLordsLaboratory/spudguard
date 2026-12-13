//! Looks for the rows of Needs you that are not cases (decisions R1 to R12 of 2026-11-28).
//!
//! **What a row look is.** A person's recorded answer about ONE row of Needs you that is not a
//! case. Three subjects ([`Subject`]): a would-be group of the day (day, machine, rule: one row of
//! `agent_cases.high_today.groups`), one unmatched change (day, machine, path, record: one row of
//! `agent_cases.announcements.unresolved_list`), and a day's row of the stored brief (day and kind:
//! `high_cases` or `announcement_mismatches`). In this step only the coordinator records them,
//! with `spudd record-look`, into the coordinator's own SECOND chained inbox
//! (`[checks] coordinator_looks_inbox`): its own file and format name ([`FORMAT`]); the chain and
//! its checks are the checks' inbox's ([`crate::checks::InboxRow`]). The answers and codes are those
//! of `record-check`; the reason at most 200 characters, cleaned when taken in and when served.
//!
//! **What a look covers (Z1 to Z4), by equality of a mark, never by order or by time.** Every row
//! carries a MARK the manager makes, changed whenever something is ADDED to the row, in the same
//! transaction that adds it ([`row_now`]): for a group `e<epoch>-<added>-<who>`, the members EVER
//! added to it that day (`wb_added:<rule>` of [`crate::day_counts`], never lowered), the epoch
//! that changes all of them at once when another build decided in between, and a digest of which
//! devices contributed how many (Z11: a rename never moves a look); for a change `r<record>`,
//! its own record (one listed change is one row and one subject); for a day's row of the stored
//! brief `b<32 hex>`, the first half of the SHA-256 of the canonical JSON of what the brief says
//! about that kind ([`brief_mark`]). `spudd record-look --show` prints the row's mark now;
//! `--mark M` records a look against M and is refused (`look_row_changed`) when the row's mark now
//! is another. The look keeps M and the row's count then (words only). The manager keeps the day it
//! took each look in: a look about a day's row counts only when taken in on a LATER day than the
//! day it is about. Whether a row is looked at is the console's one rule
//! (`spud_console::looks::decide_row`); the manager sends the evidence beside each row.
//!
//! **What the manager keeps (R9).** The newest look per subject by the sequence of intake, with
//! how many looks there were (`manager_row_marks`, at most [`MAX_SUBJECTS`] subjects; past it the
//! oldest day goes first, counted in `forgotten`). Reads and writes only these tables; nothing
//! here decides, counts or closes anything (R10).
use crate::{
    Error, Result,
    checks::{COORDINATOR, InboxRow, append, clean_reason, read_rows_after},
    runtime::Manager,
};
use spud_proto::{Map, Value, digest::Sha256Hex};
use spud_store::{
    DbPath, OpenOptions, StoreError, open_ro,
    rusqlite::{Connection, OptionalExtension, params},
};
use std::path::{Path, PathBuf};

/// The `inbox` table's `format` row of the coordinator's row looks.
pub const FORMAT: &str = "spudguard.coordinator-row-looks.v2";
/// Most looks the inbox holds.
pub const MAX_INBOX_LOOKS: u64 = 10_000;
/// Subjects whose newest look the manager keeps; past it the oldest day goes first.
pub const MAX_SUBJECTS: i64 = 1_024;
/// Looks taken in per pass.
pub const PER_PASS: usize = 32;
/// The kinds of a day's row of the stored brief a look may be about.
pub const BRIEF_KINDS: [&str; 2] = ["high_cases", "announcement_mismatches"];
/// Longest machine and rule text, and longest path text, in characters.
const MAX_LABEL_CHARS: usize = 64;
const MAX_PATH_CHARS: usize = 128;
/// The code a look about a day's row is refused with when the brief only counts that kind's members
/// and does not list each of them ([`brief_mark`]).
pub const NOT_LISTED: &str = "look_row_not_listed";
/// Latest day accepted (a day number since 1970).
const MAX_DAY: i64 = 1_000_000;
/// Unmatched marks read when the command looks for a change.
const MAX_MARKS_READ: usize = 256;
/// How long a read waits for the manager's write.
const WAIT: std::time::Duration = std::time::Duration::from_millis(200);

// The second form (Z1, 2026-11-28): its own table and format name, so the first form's inbox
// (`looks`, recorded against numbers) is refused as a whole rather than read as covering by marks.
const INBOX_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS inbox(key TEXT PRIMARY KEY,value TEXT NOT NULL);\
     CREATE TABLE IF NOT EXISTS marked_looks(seq INTEGER PRIMARY KEY,at INTEGER NOT NULL,actor TEXT NOT NULL,kind TEXT NOT NULL,\
     day INTEGER NOT NULL,machine TEXT,rule TEXT,path TEXT,record INTEGER,brief_kind TEXT,mark TEXT NOT NULL,count INTEGER NOT NULL,\
     answer TEXT NOT NULL,wrong TEXT,reason TEXT NOT NULL,body TEXT NOT NULL,previous TEXT NOT NULL,hash TEXT NOT NULL);";
const COLUMNS: &str = "seq,at,actor,kind,day,machine,rule,path,record,brief_kind,mark,count,answer,wrong,reason,body,previous,hash";

/// The manager's tables in the hot queue (additive: an older build ignores them). The first
/// form's `manager_row_looks` and `manager_row_look_inbox` are left as they are and no longer read;
/// `manager_row_look_counts` (the subjects forgotten) is kept on.
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS manager_row_marks(subject TEXT PRIMARY KEY, kind TEXT NOT NULL, \
     day INTEGER NOT NULL, machine TEXT, rule TEXT, path TEXT, record INTEGER, brief_kind TEXT, seq INTEGER NOT NULL, \
     at INTEGER NOT NULL, taken REAL NOT NULL, taken_day INTEGER NOT NULL, mark TEXT NOT NULL, count INTEGER NOT NULL, \
     answer TEXT NOT NULL, wrong TEXT, reason TEXT, looks INTEGER NOT NULL);\
     CREATE INDEX IF NOT EXISTS manager_row_marks_day ON manager_row_marks(day);\
     CREATE TABLE IF NOT EXISTS manager_row_mark_inbox(id INTEGER PRIMARY KEY CHECK(id=1), seq INTEGER NOT NULL, \
     hash TEXT NOT NULL, at REAL NOT NULL);\
     CREATE TABLE IF NOT EXISTS manager_row_look_counts(id INTEGER PRIMARY KEY CHECK(id=1), forgotten INTEGER NOT NULL);";

/// What a row look is about (R1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Subject {
    /// A would-be group of a day: the machine as the page names it, the rule key.
    Group { day: i64, machine: String, rule: String },
    /// One unmatched change of a day: the machine as the page names it, the path as the page shows
    /// it, and its own record (Z2: a second change of the same path is another subject).
    Change { day: i64, machine: String, path: String, record: i64 },
    /// A day's row of the stored brief: one of [`BRIEF_KINDS`].
    BriefRow { day: i64, kind: String },
}

/// A subject's members as columns: machine, rule, path, record, brief kind.
type Columns<'a> = (Option<&'a str>, Option<&'a str>, Option<&'a str>, Option<i64>, Option<&'a str>);

fn label_ok(text: &str, max: usize) -> bool {
    let n = text.chars().count();
    (1..=max).contains(&n) && !text.chars().any(char::is_control) && text.trim() == text
}

impl Subject {
    /// Its kind's code: `group`, `change` or `brief_row`.
    pub fn kind(&self) -> &'static str {
        match self {
            Subject::Group { .. } => "group",
            Subject::Change { .. } => "change",
            Subject::BriefRow { .. } => "brief_row",
        }
    }
    pub fn day(&self) -> i64 {
        match self {
            Subject::Group { day, .. } | Subject::Change { day, .. } | Subject::BriefRow { day, .. } => *day,
        }
    }
    /// Its members as the inbox and the manager keep them: machine, rule, path, record, brief kind.
    fn columns(&self) -> Columns<'_> {
        match self {
            Subject::Group { machine, rule, .. } => (Some(machine), Some(rule), None, None, None),
            Subject::Change { machine, path, record, .. } => (Some(machine), None, Some(path), Some(*record), None),
            Subject::BriefRow { kind, .. } => (None, None, None, None, Some(kind)),
        }
    }
    /// The subject from those members, when they are of one kind's shape.
    pub(crate) fn from_columns(
        kind: &str,
        day: i64,
        machine: Option<String>,
        rule: Option<String>,
        path: Option<String>,
        record: Option<i64>,
        brief_kind: Option<String>,
    ) -> Option<Subject> {
        let subject = match (kind, machine, rule, path, record, brief_kind) {
            ("group", Some(machine), Some(rule), None, None, None) => Subject::Group { day, machine, rule },
            ("change", Some(machine), None, Some(path), Some(record), None) => Subject::Change { day, machine, path, record },
            ("brief_row", None, None, None, None, Some(kind)) => Subject::BriefRow { day, kind },
            _ => return None,
        };
        subject.valid().then_some(subject)
    }
    /// Its members are within their bounds: a day, a machine and a rule of the page's form, a path
    /// of at most 128 characters, a known brief kind.
    pub fn valid(&self) -> bool {
        let day = (0..=MAX_DAY).contains(&self.day());
        let members = match self {
            Subject::Group { machine, rule, .. } => {
                label_ok(machine, MAX_LABEL_CHARS)
                    && label_ok(rule, MAX_LABEL_CHARS)
                    && rule.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
            }
            Subject::Change { machine, path, record, .. } => {
                label_ok(machine, MAX_LABEL_CHARS) && label_ok(path, MAX_PATH_CHARS) && *record >= 1
            }
            Subject::BriefRow { kind, .. } => BRIEF_KINDS.contains(&kind.as_str()),
        };
        day && members
    }
    /// One text naming the subject, the manager's key for its newest look: the canonical JSON of
    /// `[kind, day, machine, rule, path, record, brief kind]`.
    pub fn key(&self) -> String {
        let (machine, rule, path, record, brief_kind) = self.columns();
        let text = |t: Option<&str>| t.map_or(Value::Null, Value::from);
        spud_proto::canonical::to_string(&Value::Array(vec![
            Value::from(self.kind()),
            Value::from(self.day()),
            text(machine),
            text(rule),
            text(path),
            record.map_or(Value::Null, Value::from),
            text(brief_kind),
        ]))
    }
}

/// One look as the coordinator records it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewLook {
    pub subject: Subject,
    /// `right` or `wrong`.
    pub answer: String,
    /// With `wrong`: one of the console's codes.
    pub wrong: Option<String>,
    /// A short reason, at most 200 characters, no control characters.
    pub reason: String,
}

impl NewLook {
    fn check(&self) -> Result<()> {
        if !self.subject.valid() {
            return Err(Error::new("look_subject_invalid"));
        }
        // The same answers, codes and reason as a check of a case.
        crate::checks::check_answer_and_reason(&self.answer, self.wrong.as_deref(), &self.reason)
    }
}

/// A row of the row looks' inbox.
struct LookRow {
    seq: i64,
    at: i64,
    actor: String,
    subject: Subject,
    /// The row's mark the look was recorded against (Z3).
    mark: String,
    /// How many the row counted then (Z4: words only).
    count: i64,
    answer: String,
    wrong: Option<String>,
    reason: String,
}

impl InboxRow for LookRow {
    const FORMAT: &'static str = FORMAT;
    const SCHEMA: &'static str = INBOX_SCHEMA;
    const TABLE: &'static str = "marked_looks";
    const COLUMNS: &'static str = COLUMNS;
    const MAX_ROWS: u64 = MAX_INBOX_LOOKS;
    const FULL: &'static str = "coordinator_looks_inbox_full";
    fn seq(&self) -> i64 {
        self.seq
    }
    fn body(&self) -> Value {
        let (machine, rule, path, record, brief_kind) = self.subject.columns();
        let text = |t: Option<&str>| t.map_or(Value::Null, Value::from);
        let mut m = Map::new();
        m.insert("seq".into(), Value::from(self.seq));
        m.insert("at".into(), Value::from(self.at));
        m.insert("actor".into(), Value::from(self.actor.as_str()));
        m.insert("kind".into(), Value::from(self.subject.kind()));
        m.insert("day".into(), Value::from(self.subject.day()));
        m.insert("machine".into(), text(machine));
        m.insert("rule".into(), text(rule));
        m.insert("path".into(), text(path));
        m.insert("record".into(), record.map_or(Value::Null, Value::from));
        m.insert("brief_kind".into(), text(brief_kind));
        m.insert("mark".into(), Value::from(self.mark.as_str()));
        m.insert("count".into(), Value::from(self.count));
        m.insert("answer".into(), Value::from(self.answer.as_str()));
        m.insert("wrong".into(), self.wrong.as_deref().map_or(Value::Null, Value::from));
        m.insert("reason".into(), Value::from(self.reason.as_str()));
        Value::Object(m)
    }
    fn valid(&self) -> bool {
        self.actor == COORDINATOR
            && spud_console::looks::is_mark(&self.mark)
            && self.count >= 0
            && NewLook { subject: self.subject.clone(), answer: self.answer.clone(), wrong: self.wrong.clone(), reason: self.reason.clone() }
                .check()
                .is_ok()
    }
    fn read(r: &spud_store::rusqlite::Row<'_>) -> spud_store::rusqlite::Result<(Self, String, String, String)> {
        let kind: String = r.get(3)?;
        let day: i64 = r.get(4)?;
        // A row whose members are of no kind's shape keeps a subject that is not valid, so the chain
        // refuses it ([`InboxRow::valid`]).
        let subject = Subject::from_columns(&kind, day, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?)
            .unwrap_or(Subject::BriefRow { day: -1, kind: String::new() });
        Ok((
            LookRow {
                seq: r.get(0)?,
                at: r.get(1)?,
                actor: r.get(2)?,
                subject,
                mark: r.get(10)?,
                count: r.get(11)?,
                answer: r.get(12)?,
                wrong: r.get(13)?,
                reason: r.get(14)?,
            },
            r.get(15)?,
            r.get(16)?,
            r.get(17)?,
        ))
    }
    fn insert(&self, conn: &Connection, body: &str, previous: &str, hash: &str) -> Result<()> {
        let (machine, rule, path, record, brief_kind) = self.subject.columns();
        conn.execute(
            &format!("INSERT INTO marked_looks({COLUMNS}) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)"),
            params![
                self.seq,
                self.at,
                self.actor,
                self.subject.kind(),
                self.subject.day(),
                machine,
                rule,
                path,
                record,
                brief_kind,
                self.mark,
                self.count,
                self.answer,
                self.wrong,
                self.reason,
                body,
                previous,
                hash
            ],
        )?;
        Ok(())
    }
}

// ------------------------------------------------------------------------------- the row's mark

/// A row as it is now (Z3): its mark, how many it counts, for a change its record, and the code a
/// look about it would be refused with (a day's row whose members the brief does not list).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowNow {
    pub mark: String,
    pub count: i64,
    pub record: Option<i64>,
    pub refused: Option<&'static str>,
}

impl RowNow {
    /// What `spudd record-look --show` prints: the subject's members, the mark, the count, the
    /// record of a change, and `look_refused` (the code, or null).
    pub fn to_json(&self, subject: &Subject) -> serde_json::Value {
        let (machine, rule, path, _, brief_kind) = subject.columns();
        serde_json::json!({
            "kind": subject.kind(), "day": subject.day(), "machine": machine, "rule": rule, "path": path,
            "brief_kind": brief_kind, "mark": self.mark, "count": self.count, "record": self.record,
            "look_refused": self.refused,
        })
    }
}

/// A change's mark: its own record (Z2).
pub(crate) fn change_mark(record: i64) -> String {
    format!("r{record}")
}

/// Each group's mark (none when nothing was ever added to it as far as this build kept) and count,
/// by machine as health names it and rule key.
pub(crate) type GroupMarks = std::collections::BTreeMap<(String, String), (Option<String>, i64)>;

/// Each would-be group's mark and count on `day` (Z2, Z11), by the machine as health names it
/// (`label`) and the rule key, as `high_today.groups` names the group. The mark is
/// `e<epoch>-<added>-<who>`: the epoch is [`crate::day_counts::group_mark_epoch`]; `added` is how
/// many members were ever added to it that day (`wb_added:<rule>`, summed over the devices that
/// carry that name now); `who` is the first 16 hex digits of the SHA-256 of the canonical JSON of
/// `[[device, added], ...]`, every contributing device by its own key (the evidence store's, not
/// its display name) with its own added count, in the order of the keys. So the mark changes
/// whenever a member is added, and whenever the set of devices behind the name or any one's count
/// changes (a rename, or one device swapped for another with the same count). At most 57
/// characters. The count is what the group holds now (`wb_high:<rule>`). A group with nothing ever
/// added to it as far as this build kept has no mark (`None`).
pub(crate) fn group_marks(
    conn: &Connection,
    day: i64,
    label: impl Fn(&str) -> String,
) -> Result<GroupMarks> {
    type Contributors = std::collections::BTreeMap<String, i64>;
    let epoch = crate::day_counts::group_mark_epoch(conn)?;
    let mut groups: std::collections::BTreeMap<(String, String), (Contributors, i64)> = std::collections::BTreeMap::new();
    let mut statement = conn.prepare(
        "SELECT device,name,count FROM agent_decision_days WHERE day=?1 AND (name GLOB 'wb_added:*' OR name GLOB 'wb_high:*')",
    )?;
    let rows = statement.query_map([day], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)))?;
    for row in rows {
        let (device, name, n) = row?;
        let (rule, added) = match (name.strip_prefix(crate::day_counts::ADDED_RULE), name.strip_prefix("wb_high:")) {
            (Some(rule), _) => (rule, true),
            (None, Some(rule)) => (rule, false),
            (None, None) => continue,
        };
        let slot = groups.entry((label(&device), rule.to_owned())).or_default();
        if added {
            if n > 0 {
                let own = slot.0.entry(device).or_default();
                *own = own.saturating_add(n);
            }
        } else {
            slot.1 = slot.1.saturating_add(n);
        }
    }
    Ok(groups
        .into_iter()
        .map(|(k, (who, count))| {
            let added = who.values().fold(0_i64, |a, n| a.saturating_add(*n));
            (k, ((added > 0).then(|| group_mark(epoch, &who)), count))
        })
        .collect())
}

/// A group's mark from its epoch and its contributors ([`group_marks`]).
fn group_mark(epoch: i64, who: &std::collections::BTreeMap<String, i64>) -> String {
    let added = who.values().fold(0_i64, |a, n| a.saturating_add(*n));
    let pairs: Vec<Value> = who.iter().map(|(device, n)| Value::Array(vec![Value::from(device.as_str()), Value::from(*n)])).collect();
    let digest = spud_proto::digest::sha256_hex(&spud_proto::canonical::to_vec(&Value::Array(pairs)));
    format!("e{epoch}-{added}-{}", digest.as_str().get(..16).unwrap_or_default())
}

/// A day's row of the stored brief (Z2): its mark is `b` and the first 32 hex digits of the
/// SHA-256 of the canonical JSON of `needs_a_person.<kind>` exactly as the brief says it (its
/// count, whether partial, and every member it lists with what it says of each), so it changes
/// whenever the brief is written again with another count or other members, also at the same
/// count, and stays when it says the same about the same. Its count is that kind's count. A look
/// is refused ([`NOT_LISTED`]) where the brief only counts members it does not list, as nothing in
/// the brief could tell other members at the same count: `announcement_mismatches` always (counted
/// by reason only), `high_cases` when partial or when it lists fewer than it counts. `None` when
/// the brief gives no count for the kind.
pub fn brief_mark(brief: &serde_json::Value, kind: &str) -> Option<RowNow> {
    let said = brief.get("needs_a_person").and_then(|n| n.get(kind))?;
    let count = said.get("count").and_then(serde_json::Value::as_u64).and_then(|n| i64::try_from(n).ok())?;
    let bytes = spud_proto::canonical::to_vec_serialize(said).ok()?;
    let mark = format!("b{}", spud_proto::digest::sha256_hex(&bytes).as_str().get(..32)?);
    let listed = said.get("listed").and_then(serde_json::Value::as_array).map(Vec::len);
    let whole = kind == "high_cases"
        && said.get("partial") == Some(&serde_json::Value::Bool(false))
        && listed.and_then(|n| i64::try_from(n).ok()) == Some(count);
    Some(RowNow { mark, count, record: None, refused: (!whole).then_some(NOT_LISTED) })
}

/// The row about `subject` as it is now (Z3), read from the manager's own stores in `state`
/// (read-only): its mark, count and, for a change, record ([`group_marks`], [`change_mark`],
/// [`brief_mark`]). `devices` names the machines as health does. A subject that cannot be found
/// is refused: `look_no_such_group`, `look_no_such_change`, `look_no_stored_brief`,
/// `look_brief_count_unknown`; a group without a mark `look_row_not_whole`; a store that cannot be
/// read: `look_store_unreadable`.
pub fn row_now(
    state: &Path,
    devices: &std::collections::BTreeMap<String, crate::agent_decide::DeviceName>,
    subject: &Subject,
) -> Result<RowNow> {
    match subject {
        Subject::BriefRow { day, kind } => {
            let brief = crate::daily_brief::read_brief(state, *day)
                .map_err(|_| Error::new("look_store_unreadable"))?
                .ok_or_else(|| Error::new("look_no_stored_brief"))?;
            brief_mark(&brief, kind).ok_or_else(|| Error::new("look_brief_count_unknown"))
        }
        Subject::Group { day, machine, rule } => evidence(state, |conn| {
            let marks = group_marks(conn, *day, |device| crate::agent_decide::machine_label(devices, device))?;
            match marks.get(&(machine.clone(), rule.clone())) {
                Some((Some(mark), count)) if *count > 0 => Ok(RowNow { mark: mark.clone(), count: *count, record: None, refused: None }),
                Some((None, count)) if *count > 0 => Err(Error::new("look_row_not_whole")),
                _ => Err(Error::new("look_no_such_group")),
            }
        }),
        Subject::Change { day, machine, path, record } => evidence(state, |conn| {
            for mark in crate::daily_brief::unresolved_marks(conn, *day, MAX_MARKS_READ)? {
                if mark.record == *record
                    && &crate::agent_decide::machine_label(devices, &mark.device) == machine
                    && crate::agent_decide::listed_path(conn, mark.record)?.as_deref() == Some(path.as_str())
                {
                    return Ok(RowNow { mark: change_mark(*record), count: 1, record: Some(*record), refused: None });
                }
            }
            Err(Error::new("look_no_such_change"))
        }),
    }
}

/// One read of the agents' evidence store in `state`, read-only, in one read transaction.
fn evidence<T>(state: &Path, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
    let path = DbPath::new(state.join(crate::agent_feed::EVIDENCE_DB)).map_err(|_| Error::new("look_store_unreadable"))?;
    let db = match open_ro(&path, &OpenOptions { busy_timeout: WAIT, ..OpenOptions::read_only() }) {
        Ok(db) => db,
        Err(StoreError::Missing) => return Err(Error::new("look_store_unreadable")),
        Err(e) => return Err(e.into()),
    };
    db.execute_batch("BEGIN")?;
    let out = f(db.conn());
    let _ = db.execute_batch("ROLLBACK");
    out
}

/// Record one look of the coordinator at `now` (Unix seconds) in the row looks' inbox at `path`,
/// against the mark `seen` (Z3: copied from the row as it was shown). `row` is the row now
/// ([`row_now`]): a look about a row whose mark now is not `seen` is refused (`look_row_changed`:
/// look again), and one about a row whose members are not listed with its own code. The whole
/// chain is checked first; a full inbox refuses. Returns the look's place.
pub fn record(path: &Path, look: &NewLook, seen: &str, row: &RowNow, now: f64) -> Result<u64> {
    look.check()?;
    if !spud_console::looks::is_mark(seen) {
        return Err(Error::new("look_mark_invalid"));
    }
    if let Some(code) = row.refused {
        return Err(Error::new(code));
    }
    if row.mark != seen {
        return Err(Error::new("look_row_changed"));
    }
    append(path, |seq| LookRow {
        seq,
        at: now.floor() as i64,
        actor: COORDINATOR.to_owned(),
        subject: look.subject.clone(),
        mark: row.mark.clone(),
        count: row.count.max(0),
        answer: look.answer.clone(),
        wrong: look.wrong.clone(),
        reason: look.reason.clone(),
    })
}

// ------------------------------------------------------------------------------- the manager's intake

/// Takes the coordinator's row looks in. One per live loop, only with
/// `[checks] coordinator_looks_inbox`.
#[derive(Debug)]
pub struct Intake {
    inbox: PathBuf,
    seen: Option<crate::owner_checks::Seen>,
    pub(crate) fault: Option<&'static str>,
    pub(crate) broken_at: Option<u64>,
    pub(crate) waiting: bool,
    pub(crate) read_failures: u64,
    pub(crate) last_error: Option<&'static str>,
    pub(crate) taken_since_start: u64,
}

impl Intake {
    pub(crate) fn new(inbox: PathBuf) -> Self {
        Self { inbox, seen: None, fault: None, broken_at: None, waiting: false, read_failures: 0, last_error: None, taken_since_start: 0 }
    }

    /// One pass: take in what is new, at most [`PER_PASS`]. Never fails: a failure is counted
    /// and shown in health.
    pub(crate) fn pass(&mut self, manager: &mut Manager, now: f64) {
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
        let (after_seq, after_hash) = {
            let conn = manager.queue.0.db().conn();
            let anchor: Option<(i64, String)> = conn
                .query_row("SELECT seq,hash FROM manager_row_mark_inbox WHERE id=1", [], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?;
            match anchor {
                Some((seq, hash)) => (
                    u64::try_from(seq).map_err(|_| Error::new("row_looks_inbox_anchor"))?,
                    Sha256Hex::parse(&hash).map_err(|_| Error::new("row_looks_inbox_anchor"))?,
                ),
                None => (0, Sha256Hex::zero()),
            }
        };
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
            let found = read_rows_after::<LookRow>(db.conn(), after_seq, &after_hash, PER_PASS);
            let _ = db.execute_batch("ROLLBACK");
            found?
        };
        let n = found.len();
        if n > 0 {
            let tx = manager.queue.0.db_mut().immediate()?;
            for (look, _) in &found {
                take(&tx, look, now)?;
            }
            if let Some((last, hash)) = found.last() {
                tx.execute(
                    "INSERT INTO manager_row_mark_inbox(id,seq,hash,at) VALUES(1,?1,?2,?3) \
                     ON CONFLICT(id) DO UPDATE SET seq=excluded.seq,hash=excluded.hash,at=excluded.at",
                    params![last.seq, hash.as_str(), now],
                )?;
            }
            bound(&tx)?;
            tx.commit()?;
            self.taken_since_start = self.taken_since_start.saturating_add(n as u64);
        }
        match broken {
            Some(at) => {
                self.fault = Some(crate::checks::FAULT_CHAIN);
                self.broken_at = Some(at);
                Ok(true)
            }
            None => {
                self.fault = None;
                self.broken_at = None;
                Ok(n < PER_PASS)
            }
        }
    }
}

/// Keep one look as its subject's newest (it came later in the inbox than any kept), with the day
/// the manager took it in and how many looks there were about the subject.
fn take(conn: &Connection, look: &LookRow, now: f64) -> Result<()> {
    let (machine, rule, path, record, brief_kind) = look.subject.columns();
    conn.execute(
        "INSERT INTO manager_row_marks(subject,kind,day,machine,rule,path,record,brief_kind,seq,at,taken,taken_day,mark,count,answer,\
         wrong,reason,looks) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,1) \
         ON CONFLICT(subject) DO UPDATE SET seq=excluded.seq,at=excluded.at,taken=excluded.taken,taken_day=excluded.taken_day,\
         mark=excluded.mark,count=excluded.count,answer=excluded.answer,wrong=excluded.wrong,reason=excluded.reason,\
         looks=manager_row_marks.looks+1 \
         WHERE excluded.seq>manager_row_marks.seq",
        params![
            look.subject.key(),
            look.subject.kind(),
            look.subject.day(),
            machine,
            rule,
            path,
            record,
            brief_kind,
            look.seq,
            look.at,
            now,
            now.div_euclid(86_400.0) as i64,
            look.mark,
            look.count,
            look.answer,
            look.wrong,
            clean_reason(&look.reason),
        ],
    )?;
    Ok(())
}

/// At most [`MAX_SUBJECTS`]: the oldest day first (then the oldest look), counted in `forgotten`.
fn bound(conn: &Connection) -> Result<()> {
    let n: i64 = conn.query_row("SELECT count(*) FROM manager_row_marks", [], |r| r.get(0))?;
    let over = n.saturating_sub(MAX_SUBJECTS);
    if over > 0 {
        let gone = conn.execute(
            "DELETE FROM manager_row_marks WHERE subject IN (SELECT subject FROM manager_row_marks ORDER BY day,seq LIMIT ?1)",
            [over],
        )?;
        conn.execute(
            "INSERT INTO manager_row_look_counts(id,forgotten) VALUES(1,?1) ON CONFLICT(id) DO UPDATE SET forgotten=forgotten+excluded.forgotten",
            [i64::try_from(gone).unwrap_or(i64::MAX)],
        )?;
    }
    Ok(())
}

/// Subjects forgotten by the bound since row looks began to be kept on this manager (Z8: the count
/// is kept in the hot queue, across restarts and across the first and second forms; null: the
/// table cannot be read).
pub(crate) fn forgotten(conn: &Connection) -> Option<u64> {
    conn.query_row("SELECT coalesce((SELECT forgotten FROM manager_row_look_counts WHERE id=1),0)", [], |r| r.get::<_, i64>(0))
        .ok()
        .and_then(|n| u64::try_from(n).ok())
}

/// The newest look kept about one subject, as stored, and how many looks there were; `None` when
/// none is kept. A row whose members cannot be read as their columns' types is `Err`: one
/// unreadable row.
pub(crate) struct Kept {
    pub at: Option<f64>,
    pub taken_day: Option<i64>,
    pub mark: Option<String>,
    pub count: Option<i64>,
    pub answer: Option<String>,
    pub wrong: Option<String>,
    pub reason: Option<String>,
    pub looks: u64,
}

/// What is kept about `subject` ([`Kept`]): `Ok(None)` without a look, `Err(())` for a row that
/// cannot be read, and the reason cleaned and cut on the way out.
pub(crate) fn kept(conn: &Connection, subject: &Subject) -> Result<std::result::Result<Option<Kept>, ()>> {
    if conn.prepare("SELECT 1 FROM manager_row_marks LIMIT 0").is_err() {
        return Ok(Ok(None));
    }
    let mut statement =
        conn.prepare("SELECT at,taken_day,mark,count,answer,wrong,reason,looks FROM manager_row_marks WHERE subject=?1")?;
    let mut rows = statement.query([subject.key()])?;
    let Some(r) = rows.next()? else { return Ok(Ok(None)) };
    let read = || -> spud_store::rusqlite::Result<Kept> {
        Ok(Kept {
            at: r.get(0)?,
            taken_day: r.get(1)?,
            mark: r.get(2)?,
            count: r.get(3)?,
            answer: r.get(4)?,
            wrong: r.get(5)?,
            reason: r.get::<_, Option<String>>(6)?.map(|t| clean_reason(&t)).filter(|t| !t.is_empty()),
            looks: u64::try_from(r.get::<_, i64>(7)?).unwrap_or(0),
        })
    };
    Ok(read().map(Some).map_err(|_| ()))
}


// ------------------------------------------------------------------------------- the evidence beside the rows

/// Beside today's would-be groups (decisions R6 and Z2; the groups' own shape is unchanged):
/// `group_looks`, one element per group of `high.groups` in its order, with the group's machine,
/// rule and mark ([`group_marks`]); the look about it is added from the hot queue ([`annotate`]).
pub(crate) fn add_group_looks(high: &mut serde_json::Value, marks: &GroupMarks) {
    let Some(object) = high.as_object_mut() else { return };
    let looks: Vec<serde_json::Value> = object
        .get("groups")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .map(|g| {
            let text = |i: usize| g.get(i).and_then(serde_json::Value::as_str).unwrap_or_default();
            let (machine, rule) = (text(0), text(1));
            let mark = marks.get(&(machine.to_owned(), rule.to_owned())).and_then(|(mark, _)| mark.clone());
            serde_json::json!({"machine": machine, "rule": rule, "mark": mark})
        })
        .collect();
    object.insert("group_looks".into(), looks.into());
}

/// One listed change's element of `unresolved_looks` (decisions R6 and Z2): its machine, path,
/// record and mark ([`change_mark`]); the look about it is added from the hot queue ([`annotate`]).
pub(crate) fn change_entry(machine: &str, path: Option<&str>, record: i64) -> serde_json::Value {
    serde_json::json!({"machine": machine, "path": path, "record": record, "mark": change_mark(record)})
}

/// The evidence about one subject as the console reads it (`spud_console::looks::RowEvidence`),
/// with the row's mark now and, for a change, its record: the coordinator's newest look kept about
/// it (with the mark and count it was recorded against), how many looks, and a row that could not
/// be read. A table that cannot be read gives one unreadable row: the row then waits, said as a
/// look that could not be read.
pub(crate) fn evidence_of(
    conn: &Connection,
    subject: Option<&Subject>,
    mark: Option<String>,
    record: Option<u64>,
) -> spud_console::looks::RowEvidence {
    use spud_console::looks::{Look, RowEvidence, RowLook};
    let mut e = RowEvidence { mark, record, day: None, look: None, looks: 0, unreadable: 0 };
    let Some(subject) = subject else { return e };
    match kept(conn, subject) {
        Ok(Ok(Some(k))) => {
            e.looks = k.looks;
            e.look = Some(RowLook {
                look: Look { who: Some(COORDINATOR.to_owned()), at: k.at, answer: k.answer, code: k.wrong, reason: k.reason },
                mark: k.mark,
                count: k.count.and_then(|t| u64::try_from(t).ok()),
                taken_day: k.taken_day.and_then(|t| u64::try_from(t).ok()),
            });
        }
        Ok(Ok(None)) => {}
        Ok(Err(())) | Err(_) => e.unreadable = 1,
    }
    e
}

/// Complete the evidence beside today's would-be groups and unmatched changes in a health record
/// (decision R6): each element of `agent_cases.high_today.group_looks` and
/// `agent_cases.announcements.unresolved_looks` (its machine, rule or path, a change's record, and
/// the row's mark, written by the deciding step) gains the look kept about its subject from the hot queue on
/// `conn`; and `agent_cases.row_looks` says this manager serves row looks, with the subjects
/// forgotten. Without `agent_cases` nothing is added.
pub(crate) fn annotate(health: &mut serde_json::Value, conn: &Connection, now: f64) {
    let day = now.div_euclid(86_400.0) as i64;
    // Only where the deciding step answers (its record has the rows); `{"mode": "off"}` stays as it is.
    let Some(agent_cases) = health
        .get_mut("agent_cases")
        .and_then(serde_json::Value::as_object_mut)
        .filter(|a| a.contains_key("high_today") || a.contains_key("announcements"))
    else {
        return;
    };
    let fill = |list: Option<&mut serde_json::Value>, subject: &dyn Fn(&serde_json::Value) -> Option<Subject>| {
        for entry in list.and_then(serde_json::Value::as_array_mut).into_iter().flatten() {
            let mark = entry.get("mark").and_then(serde_json::Value::as_str).map(str::to_owned);
            let record = entry.get("record").and_then(serde_json::Value::as_u64);
            let evidence = evidence_of(conn, subject(entry).as_ref(), mark, record).to_json();
            if let (Some(object), Some(add)) = (entry.as_object_mut(), evidence.as_object()) {
                for (k, v) in add {
                    object.insert(k.clone(), v.clone());
                }
            }
        }
    };
    let text = |e: &serde_json::Value, k: &str| e.get(k).and_then(serde_json::Value::as_str).map(str::to_owned);
    fill(agent_cases.get_mut("high_today").and_then(|h| h.get_mut("group_looks")), &|e| {
        Some(Subject::Group { day, machine: text(e, "machine")?, rule: text(e, "rule")? })
    });
    fill(agent_cases.get_mut("announcements").and_then(|a| a.get_mut("unresolved_looks")), &|e| {
        Some(Subject::Change {
            day,
            machine: text(e, "machine")?,
            path: text(e, "path")?,
            record: e.get("record").and_then(serde_json::Value::as_i64)?,
        })
    });
    agent_cases.insert("row_looks".into(), serde_json::json!({"forgotten": forgotten(conn)}));
}

/// The evidence beside a stored brief's two day rows (decision R6), for the brief the console is
/// served: `{"day_number", "high_cases", "announcement_mismatches"}`, a kind present when the
/// brief counts it above zero, its mark [`brief_mark`]; `None` when neither is. `conn`
/// is the hot queue, or `None` when it could not be read: then each row has one unreadable row and
/// waits.
pub(crate) fn brief_rows(brief: &serde_json::Value, conn: Option<&Connection>) -> Option<serde_json::Value> {
    let day = brief.get("day_number").and_then(serde_json::Value::as_i64)?;
    let mut out = serde_json::Map::new();
    out.insert("day_number".into(), day.into());
    for kind in BRIEF_KINDS {
        let Some(row) = brief_mark(brief, kind) else { continue };
        if row.count == 0 {
            continue;
        }
        let subject = Subject::BriefRow { day, kind: kind.to_owned() };
        let evidence = match conn {
            Some(conn) => evidence_of(conn, Some(&subject), Some(row.mark), None),
            None => spud_console::looks::RowEvidence { mark: Some(row.mark), unreadable: 1, ..Default::default() },
        };
        out.insert(kind.into(), evidence.to_json());
    }
    // No row to look at: nothing is added, and the brief is served as written.
    (out.len() > 1).then_some(serde_json::Value::Object(out))
}

#[cfg(test)]
#[path = "row_looks_tests.rs"]
mod tests;
