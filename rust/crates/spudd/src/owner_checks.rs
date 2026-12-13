//! The owner's answers from the console, taken in as **owner's checks** (`[owner_answers]` of
//! the site file).
//!
//! The console writes each "this was right" or "this was wrong" into its answer inbox
//! (`owner-answers.sqlite`, layout and codes in `spud-console/UI-DESIGN.md`, "The answer inbox");
//! the manager is its only consumer. In upkeep ([`Intake::pass`]) it:
//!
//! - opens the inbox read-only (never creating or changing it), and only when the file changed
//!   since the last pass;
//! - reads the answers after the last one it took in, in order, at most [`PER_PASS`] a pass, each
//!   checked by the inbox's own chain rule (`spud_console::answers::read_after`), from the place
//!   and hash it kept in its own store (`manager_owner_inbox`);
//! - stops at the first row that breaks the chain (or whose starting row changed), takes nothing
//!   at or after it, and shows a fault in health ([`FAULT_CHAIN`]); it never stops the manager;
//! - writes each answer as one row of `manager_owner_checks` in the hot queue, with the place it
//!   reached, in one transaction: the case, when, what the answer was about, the answer codes, the
//!   digest of what the page showed and the evidence fingerprint kept with the case's review,
//!   `counted = 0`, whether the case still exists anywhere in the manager's stores, and the case's
//!   kind (machine, rule, shape) when the closing step counted its ending.
//!
//! **This module counts nothing itself.** Every row says `counted = 0`: this module never writes
//! the closing ledger and never changes a class's progress. Since the 2026-11-27 review the
//! checks are matched with the closing ledger by [`crate::checks`]: an answer that disagrees with
//! a would-close always counts against its class (recorded on the ledger row as the sample
//! review's "disagree"), and one that agrees counts towards the class's agreed samples only with
//! `[checks] count_owner` on (health's `owner_checks.counted` says which). The checks are also
//! labelled cases: `history_context` shows them as the owner's earlier answers about cases of the
//! same kind ([`crate::history`]), the health record and the daily brief count them.
//!
//! The owner's note is untrusted text; it is not taken in, only whether there was one.
//!
//! **Line 3's advice is never an owner's check** (Astra R1 of Wave 33, P1 #1). An answer whose
//! actor is advisory (`line3:<model>`, [`spud_console::answers::is_advisory_actor`]) is read and
//! checked by the chain's rule like every other, and the place read to moves past it, so the
//! person's answers after it are still taken in; but it is not written to `manager_owner_checks`.
//! It never reaches the closing ledger, the brake's samples, line 1's truth, history, health or
//! the brief. Every reader of the table also leaves such a row out ([`HUMAN_ONLY`]), should one
//! have been taken in by an earlier build.
use crate::{Error, Result, runtime::Manager};
use serde::Deserialize;
use serde_json::{Value as Json, json};
use spud_proto::digest::Sha256Hex;
use spud_store::{
    DbPath, OpenOptions, StoreError, open_ro,
    rusqlite::{Connection, OptionalExtension, params},
};
use std::path::{Path, PathBuf};

/// Answers taken in in one pass at most.
pub const PER_PASS: usize = 32;
/// Owner's checks kept at most (the inbox holds at most 10,000; this leaves room for a second
/// inbox after the first was replaced). Beyond it nothing more is taken in, and health says so.
pub const MAX_CHECKS: i64 = 20_000;
/// The fault of a chain that does not hold.
pub const FAULT_CHAIN: &str = "answer_inbox_chain_broken";
/// The fault of an answer whose chain holds but whose contents this build cannot read.
pub const FAULT_ROW: &str = "answer_inbox_row_unreadable";
/// The fault of a full table of checks.
pub const FAULT_FULL: &str = "owner_checks_full";
/// How long a read waits for the console's write.
const WAIT: std::time::Duration = std::time::Duration::from_millis(200);
/// An SQL condition on `manager_owner_checks` that keeps a person's answers only: never one of
/// Line 3's advisory rows ([`spud_console::answers::ADVISORY_ACTOR_SQL`]).
pub(crate) const HUMAN_ONLY: &str = "NOT (substr(actor,1,6)='line3:')";
/// The opposite of [`HUMAN_ONLY`]: one of Line 3's advisory rows.
pub(crate) const ADVISORY_ONLY: &str = "(substr(actor,1,6)='line3:')";

pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS manager_owner_checks(seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, \
     day INTEGER NOT NULL, taken REAL NOT NULL, actor TEXT NOT NULL, case_id TEXT NOT NULL, about_rules TEXT NOT NULL, \
     about_front TEXT NOT NULL, about_second TEXT NOT NULL, answer TEXT NOT NULL, wrong TEXT, has_note INTEGER NOT NULL, \
     shown_sha256 TEXT NOT NULL, evidence_sha256 TEXT, inbox_hash TEXT NOT NULL, counted INTEGER NOT NULL CHECK(counted=0), \
     case_exists INTEGER, machine TEXT, rule TEXT, shape INTEGER);\
     CREATE INDEX IF NOT EXISTS manager_owner_checks_day ON manager_owner_checks(day);\
     CREATE INDEX IF NOT EXISTS manager_owner_checks_kind ON manager_owner_checks(machine,rule,shape,day);\
     CREATE TABLE IF NOT EXISTS manager_owner_inbox(id INTEGER PRIMARY KEY CHECK(id=1), seq INTEGER NOT NULL, \
     hash TEXT NOT NULL, at REAL NOT NULL);";

/// `[owner_answers]` of the site file.
///
/// ```toml
/// [owner_answers]
/// inbox = "/var/lib/spudguard-shadow/console/owner-answers.sqlite"   # the console's answer_inbox
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerAnswersSection {
    /// The console's answer inbox (absolute), the same file as the console's `answer_inbox`.
    /// Absent: no answers are read, and nothing here is created.
    #[serde(default)]
    pub inbox: Option<PathBuf>,
}

impl OwnerAnswersSection {
    /// An absolute, plain path of at most 512 characters.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if let Some(p) = &self.inbox
            && (!p.is_absolute()
                || p.file_name().is_none()
                || p.components().any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::CurDir))
                || p.to_str().is_none_or(|t| t.len() > 512 || t.chars().any(char::is_control)))
        {
            return Err("owner_answers.inbox: not_absolute".into());
        }
        Ok(())
    }
}

fn table(conn: &Connection, name: &str) -> Result<bool> {
    Ok(conn.query_row("SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name=?1", [name], |r| r.get(0))?)
}

/// What the file looked like when it was last read: a pass skips an inbox that has not changed.
/// SQLite's own change counter (bytes 24 to 27 of the header, raised by every commit of a
/// rollback-journal database) tells a write apart even within one tick of the file's clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Seen {
    dev: u64,
    ino: u64,
    len: u64,
    changes: u32,
}

/// Read before the inbox itself, so a write between the two is seen at the next pass.
pub(crate) fn seen(path: &Path) -> Option<Seen> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let m = std::fs::symlink_metadata(path).ok()?;
    if !m.is_file() {
        return None;
    }
    let mut header = [0u8; 28];
    let mut file = std::fs::OpenOptions::new().read(true).custom_flags(crate::site::O_NOFOLLOW | crate::site::O_NONBLOCK).open(path).ok()?;
    let opened = file.metadata().ok()?;
    if (opened.dev(), opened.ino()) != (m.dev(), m.ino()) {
        return None;
    }
    // A file shorter than a header (being created) has no counter yet.
    let changes = match file.read_exact(&mut header) {
        Ok(()) => {
            let [.., a, b, c, d] = header;
            u32::from_be_bytes([a, b, c, d])
        }
        Err(_) => 0,
    };
    Some(Seen { dev: m.dev(), ino: m.ino(), len: m.len(), changes })
}

/// Takes the owner's answers in. One per live loop, only with `[owner_answers] inbox`.
#[derive(Debug)]
pub struct Intake {
    inbox: PathBuf,
    /// The file as of the last complete read; `None` until then.
    seen: Option<Seen>,
    /// The fault now, if any (the chain, an unreadable row, a full table).
    fault: Option<&'static str>,
    /// Where the chain broke, when it did.
    broken_at: Option<u64>,
    /// The inbox does not exist yet (the console creates it with the first answer).
    waiting: bool,
    /// Reads that failed for another reason (busy, permissions), and the last one's code.
    read_failures: u64,
    last_error: Option<&'static str>,
    taken_since_start: u64,
    last_read_at: Option<f64>,
}

impl Intake {
    /// For the site's inbox, creating this module's tables in the hot queue. `None` without one.
    pub(crate) fn open(manager: &mut Manager, section: &OwnerAnswersSection) -> Result<Option<Self>> {
        let Some(inbox) = section.inbox.clone() else { return Ok(None) };
        let db = manager.queue.0.db_mut();
        let tx = db.immediate()?;
        tx.execute_batch(SCHEMA)?;
        tx.commit()?;
        Ok(Some(Intake {
            inbox,
            seen: None,
            fault: None,
            broken_at: None,
            waiting: false,
            read_failures: 0,
            last_error: None,
            taken_since_start: 0,
            last_read_at: None,
        }))
    }

    /// One pass: take in what is new, at most [`PER_PASS`]. Never fails: a failure is counted
    /// and shown in health, and tried again at the next pass.
    pub(crate) fn pass(&mut self, manager: &mut Manager, now: f64) {
        let Some(file) = seen(&self.inbox) else {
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
                self.last_read_at = Some(now);
                self.last_error = None;
                // Only a read that reached the end may skip an unchanged file next time.
                self.seen = if complete { Some(file) } else { None };
            }
            Err(e) => {
                self.read_failures = self.read_failures.saturating_add(1);
                self.last_error = Some(e.code());
                self.seen = None;
            }
        }
    }

    /// Returns whether everything there was has been read (or a fault stops reading).
    fn read(&mut self, manager: &mut Manager, now: f64) -> Result<bool> {
        let (after_seq, after_hash, kept) = {
            let conn = manager.queue.0.db().conn();
            let anchor: Option<(i64, String)> =
                conn.query_row("SELECT seq,hash FROM manager_owner_inbox WHERE id=1", [], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
            let kept: i64 = conn.query_row("SELECT count(*) FROM manager_owner_checks", [], |r| r.get(0))?;
            match anchor {
                Some((seq, hash)) => (
                    u64::try_from(seq).map_err(|_| Error::new("owner_inbox_anchor"))?,
                    Sha256Hex::parse(&hash).map_err(|_| Error::new("owner_inbox_anchor"))?,
                    kept,
                ),
                None => (0, Sha256Hex::zero(), kept),
            }
        };
        let room = usize::try_from(MAX_CHECKS.saturating_sub(kept)).unwrap_or(0);
        if room == 0 {
            self.fault = Some(FAULT_FULL);
            return Ok(true);
        }
        let limit = PER_PASS.min(room);
        let found = {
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
            let found = spud_console::answers::read_after(db.conn(), after_seq, &after_hash, limit);
            let _ = db.execute_batch("ROLLBACK");
            found.map_err(|e| Error::new(e.code()))?
        };
        // The contents of each answer, as this build reads them; the first it cannot read stops
        // the pass like a break in the chain. Line 3's advice is passed over: its place in the
        // chain was checked, and the place read to moves past it, but it is no owner's check.
        let read = found.answers.len();
        let mut take = Vec::new();
        let mut last_read: Option<(u64, Sha256Hex)> = None;
        let mut stopped = found.broken_at.map(|at| (at, FAULT_CHAIN));
        for a in found.answers {
            if !readable(&a) {
                stopped = Some((a.seq, FAULT_ROW));
                break;
            }
            last_read = Some((a.seq, a.hash.clone()));
            if spud_console::answers::is_advisory_actor(&a.actor) {
                continue;
            }
            take.push(a);
        }
        let mut rows = Vec::with_capacity(take.len());
        for a in take {
            let exists = manager.case_known(&a.case_id).ok();
            let conn = manager.queue.0.db().conn();
            let kind = crate::history::linked(conn, &a.case_id)?;
            let evidence = evidence_of(conn, &a.case_id)?;
            rows.push((a, exists, kind, evidence));
        }
        let n = rows.len();
        if let Some((last_seq, last_hash)) = &last_read {
            let db = manager.queue.0.db_mut();
            let tx = db.immediate()?;
            for (a, exists, kind, evidence) in &rows {
                let day = a.at.div_euclid(86_400);
                tx.execute(
                    "INSERT OR IGNORE INTO manager_owner_checks(seq,at,day,taken,actor,case_id,about_rules,about_front,about_second,\
                     answer,wrong,has_note,shown_sha256,evidence_sha256,inbox_hash,counted,case_exists,machine,rule,shape) \
                     VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,0,?16,?17,?18,?19)",
                    params![
                        i64::try_from(a.seq).map_err(|_| Error::new("owner_inbox_anchor"))?,
                        a.at,
                        day,
                        now,
                        a.actor,
                        a.case_id,
                        a.about.rules,
                        a.about.front,
                        a.about.second,
                        a.answer,
                        a.wrong,
                        a.has_note,
                        a.shown_sha256,
                        evidence,
                        a.hash.as_str(),
                        exists,
                        kind.as_ref().map(|k| k.0.as_str()),
                        kind.as_ref().map(|k| k.1.as_str()),
                        kind.as_ref().map(|k| k.2),
                    ],
                )?;
            }
            // The place read to: the last answer passed, a person's or Line 3's.
            tx.execute(
                "INSERT INTO manager_owner_inbox(id,seq,hash,at) VALUES(1,?1,?2,?3) \
                 ON CONFLICT(id) DO UPDATE SET seq=excluded.seq,hash=excluded.hash,at=excluded.at",
                params![i64::try_from(*last_seq).map_err(|_| Error::new("owner_inbox_anchor"))?, last_hash.as_str(), now],
            )?;
            tx.commit()?;
            self.taken_since_start = self.taken_since_start.saturating_add(n as u64);
        }
        match stopped {
            Some((at, fault)) => {
                self.fault = Some(fault);
                self.broken_at = Some(at);
                Ok(true)
            }
            None => {
                self.fault = None;
                self.broken_at = None;
                Ok(read < limit)
            }
        }
    }

    /// For the health record: what was taken in, today (by the answer's own time) and since this
    /// start, the newest, and any fault. `counted` is always false.
    pub(crate) fn health(&self, manager: &Manager, now: f64) -> Json {
        let conn = manager.queue.0.db().conn();
        let today = now.div_euclid(86_400.0) as i64;
        let counts = (|| -> Result<Json> {
            let (total, newest, gone): (i64, Option<i64>, i64) = conn.query_row(
                &format!("SELECT count(*),max(at),coalesce(sum(case_exists=0),0) FROM manager_owner_checks WHERE {HUMAN_ONLY}"),
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            let (day, wrong): (i64, i64) = conn.query_row(
                &format!("SELECT count(*),coalesce(sum(answer='wrong'),0) FROM manager_owner_checks WHERE day=?1 AND {HUMAN_ONLY}"),
                [today],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let read: Option<i64> = conn.query_row("SELECT seq FROM manager_owner_inbox WHERE id=1", [], |r| r.get(0)).optional()?;
            Ok(json!({"total": total, "today": day, "said_wrong_today": wrong, "newest_at": newest,
                      "case_gone": gone, "read_to": read.unwrap_or(0)}))
        })();
        let mut out = json!({
            "counted": false,
            "state": if self.fault.is_some() { "fault" } else if self.waiting { "waiting_for_inbox" } else { "reading" },
            "fault": self.fault,
            "broken_at": self.broken_at,
            "since_start": self.taken_since_start,
            "read_failures": self.read_failures,
            "last_error": self.last_error,
            "last_read_at": self.last_read_at,
        });
        match (counts, out.as_object_mut()) {
            (Ok(Json::Object(c)), Some(map)) => map.extend(c),
            (Err(e), Some(map)) => {
                map.insert("health_error".into(), json!(e.code()));
            }
            _ => {}
        }
        out
    }
}

/// The codes of an answer as this build reads them: a case id, three about codes, `right` with
/// nothing wrong or `wrong` with one of the inbox's wrong codes, a SHA-256. A `right` carries no
/// note or one its actor may carry ([`spud_console::answers::is_valid_right_note`], checked by
/// the reader before the note's words are left behind): a person's, one of the three 1-tap
/// ruling notes exactly; Line 3's, one of them or one of them followed by its short reason
/// (Wave 34). Any other note on `right` is refused even with its chain whole, as the console's
/// writer refuses it (Astra R2 of Wave 33, P2 #3). Any note, on `right` or `wrong`, must be as
/// the writer keeps every note ([`spud_console::answers::clean_note`]), and the actor as the
/// writer takes it: 1 to [`spud_console::answers::MAX_ACTOR_BYTES`] bytes without a control
/// character (Wave 36A/36C, Astra P2 #2). Every row is held to this, Line 3's advisory rows too,
/// before any is passed over.
fn readable(a: &spud_console::answers::ChainedAnswer) -> bool {
    use spud_console::answers::{MAX_ACTOR_BYTES, Wrong, is_about_code, is_case_id, is_sha256};
    let about = &a.about;
    is_case_id(&a.case_id)
        && [&about.rules, &about.front, &about.second].iter().all(|c| is_about_code(c))
        && is_sha256(&a.shown_sha256)
        && match (a.answer.as_str(), a.wrong.as_deref()) {
            ("right", None) => !a.has_note || a.note_is_quick_ruling,
            ("wrong", Some(code)) => Wrong::parse(code).is_some(),
            _ => false,
        }
        && (!a.has_note || a.note_is_clean)
        && (1..=MAX_ACTOR_BYTES).contains(&a.actor.len())
        && !a.actor.chars().any(char::is_control)
}

/// The evidence fingerprint kept with the case's line 2 review, or else the newest the front
/// line was shown; `None` when neither kept one.
fn evidence_of(conn: &Connection, case_id: &str) -> Result<Option<String>> {
    // Version 1's table first, then the other versions' (K6, `review_store::SENT_TABLES`).
    for sent in crate::review_store::SENT_TABLES {
        if table(conn, sent)? {
            let sha: Option<String> = conn
                .query_row(&format!("SELECT evidence_sha256 FROM {sent} WHERE case_id=?1"), [case_id], |r| r.get(0))
                .optional()?;
            if sha.is_some() {
                return Ok(sha);
            }
        }
    }
    if table(conn, "manager_front_sent")? {
        return Ok(conn
            .query_row("SELECT fingerprint FROM manager_front_sent WHERE case_id=?1 ORDER BY seq DESC LIMIT 1", [case_id], |r| r.get(0))
            .optional()?);
    }
    Ok(None)
}

/// The owner's earlier answers about cases of one kind, for `history_context`: per case, its
/// newest answer, since `since` (a day), never the case `case_id` itself nor the cases in `skip`
/// (counted already from the closing ledger's sample review). `(right, wrong)`. Read-only; zeros
/// without the table.
pub(crate) fn earlier_answers(
    conn: &Connection,
    kind: &crate::history::Kind<'_>,
    case_id: &str,
    since: i64,
    skip: &std::collections::BTreeSet<String>,
) -> Result<(u64, u64)> {
    if !table(conn, "manager_owner_checks")? {
        return Ok((0, 0));
    }
    let mut statement = conn.prepare_cached(&format!(
        "SELECT case_id,answer FROM manager_owner_checks WHERE machine=?1 AND rule=?2 AND shape=?3 AND day>=?4 \
         AND case_id<>?5 AND {HUMAN_ONLY} ORDER BY seq LIMIT 4096"
    ))?;
    let mut newest: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    for row in statement.query_map(params![kind.machine, kind.rule, kind.shape, since, case_id], |r| Ok((r.get(0)?, r.get(1)?)))? {
        let (case, answer): (String, String) = row?;
        if !skip.contains(&case) {
            newest.insert(case, answer);
        }
    }
    let right = newest.values().filter(|a| a.as_str() == "right").count() as u64;
    let wrong = newest.values().filter(|a| a.as_str() == "wrong").count() as u64;
    Ok((right, wrong))
}

/// The daily brief's counts for one UTC day (by the answer's own time): `None` when the manager
/// never took answers in, so a brief of a site without them is exactly as before.
pub(crate) fn brief_counts(conn: &Connection, day: i64) -> Result<Option<Json>> {
    if !table(conn, "manager_owner_checks")? {
        return Ok(None);
    }
    let (answers, wrong, gone): (i64, i64, i64) = conn.query_row(
        &format!("SELECT count(*),coalesce(sum(answer='wrong'),0),coalesce(sum(case_exists=0),0) FROM manager_owner_checks WHERE day=?1 AND {HUMAN_ONLY}"),
        [day],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    Ok(Some(json!({"answers": answers, "said_wrong": wrong, "said_right": answers - wrong, "case_gone": gone, "counted": false})))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
#[path = "owner_checks_tests.rs"]
mod tests;
