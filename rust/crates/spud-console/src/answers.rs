//! The answer inbox, `owner-answers.sqlite`: the owner's "right" or "wrong" about what was
//! decided on a case, written by the console and read, read-only, by the manager.
//!
//! - The console is the only writer, and writes only from a signed-in POST that passed the
//!   session's CSRF token, the `Origin` check and the 14-day sign-in rule ([`crate::phone`]).
//! - Each answer is a row with its own place in a hash chain (`previous`, `hash`, the operator
//!   audit's rule: `sha256({"body":<canonical body>,"previous":"<hex>"})`), verified before each
//!   write. A changed, removed or reordered row breaks the chain.
//! - `request_id` is unique: the same request again returns the first answer and writes nothing;
//!   the same id with other contents is refused (`request_conflict`).
//! - Every answer says `counted = 0`: the owner has not said whether answers given on the phone
//!   count towards a closing going live. The manager reads them as labelled cases.
//! - Bounded: at most [`MAX_ANSWERS`] rows and [`MAX_STORE_BYTES`] bytes; a full inbox refuses
//!   new answers and says so. Nothing here deletes a row.
//!
//! The table layout and the meaning of every code are in `UI-DESIGN.md`, section 3, "The answer
//! inbox", so that the manager's side can be written without opening this file.

use std::path::Path;

use spud_proto::digest::{Sha256Hex, digest_value, operator_audit_hash};
use spud_proto::strict::Limits;
use spud_proto::{Map, Value};
use spud_store::rusqlite::{Connection, OptionalExtension, params};
use spud_store::{DbPath, OpenOptions, StoreError, open_ro, open_rw};

use crate::error::{ConsoleError, Result};
use crate::validate::is_request_id;

/// What the `inbox` table's `format` row holds.
pub const FORMAT: &str = "spudguard.owner-answers.v1";
/// Most answers the inbox holds; above it new answers are refused.
pub const MAX_ANSWERS: u64 = 10_000;
/// Byte budget (`PRAGMA max_page_count=4096` at 4 KiB pages).
pub const MAX_STORE_BYTES: u64 = 4096 * 4096;
/// Longest note, in characters.
pub const NOTE_CHARS: usize = 200;
/// Longest code of what an answer is about.
pub const ABOUT_CHARS: usize = 96;
/// Longest stored body read back.
const MAX_BODY_BYTES: usize = 8 * 1024;
/// Most answers shown for one case.
pub const MAX_SHOWN: usize = 20;

/// The layout. Written once; `CREATE ... IF NOT EXISTS` only, nothing migrates.
pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS inbox(key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS answers(seq INTEGER PRIMARY KEY,at INTEGER NOT NULL,actor TEXT NOT NULL,
  case_id TEXT NOT NULL,about_rules TEXT NOT NULL,about_front TEXT NOT NULL,about_second TEXT NOT NULL,
  answer TEXT NOT NULL,wrong TEXT,note TEXT,shown_sha256 TEXT NOT NULL,request_id TEXT NOT NULL UNIQUE,
  request_sha256 TEXT NOT NULL,counted INTEGER NOT NULL,body TEXT NOT NULL,previous TEXT NOT NULL,
  hash TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS answers_case ON answers(case_id);
";

/// The owner's answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// "This was right".
    Right,
    /// "This was wrong", with what was wrong.
    Wrong(Wrong),
}

/// What was wrong, as the second step's choices say it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wrong {
    /// "It needed me": it should have stayed open for the owner.
    NeededMe,
    /// "It did not need me": it could have closed without the owner.
    DidNotNeedMe,
    /// "The model misread it", and it was routine.
    ModelMisreadRoutine,
    /// "The model misread it", and it was worth a look.
    ModelMisreadWorthALook,
    /// "The model misread it", and it was suspicious.
    ModelMisreadSuspicious,
    /// "The model misread it", and it cannot be told from what was shown.
    ModelMisreadCannotTell,
    /// "The action would have been wrong".
    ActionWrong,
}

impl Wrong {
    /// Every choice, in the second step's order.
    pub const ALL: [Wrong; 7] = [
        Wrong::NeededMe,
        Wrong::DidNotNeedMe,
        Wrong::ModelMisreadRoutine,
        Wrong::ModelMisreadWorthALook,
        Wrong::ModelMisreadSuspicious,
        Wrong::ModelMisreadCannotTell,
        Wrong::ActionWrong,
    ];

    /// The stored code.
    pub const fn code(self) -> &'static str {
        match self {
            Wrong::NeededMe => "needed_me",
            Wrong::DidNotNeedMe => "did_not_need_me",
            Wrong::ModelMisreadRoutine => "model_misread_routine",
            Wrong::ModelMisreadWorthALook => "model_misread_worth_a_look",
            Wrong::ModelMisreadSuspicious => "model_misread_suspicious",
            Wrong::ModelMisreadCannotTell => "model_misread_cannot_tell",
            Wrong::ActionWrong => "action_wrong",
        }
    }

    /// The choice for a stored code.
    pub fn parse(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|w| w.code() == code)
    }

    /// The choice in the owner's words.
    pub const fn words(self) -> &'static str {
        match self {
            Wrong::NeededMe => "It needed me: it should have stayed open for me",
            Wrong::DidNotNeedMe => "It did not need me: it could have closed without me",
            Wrong::ModelMisreadRoutine => "The model misread it: it was routine",
            Wrong::ModelMisreadWorthALook => "The model misread it: it was worth a look",
            Wrong::ModelMisreadSuspicious => "The model misread it: it was suspicious",
            Wrong::ModelMisreadCannotTell => "The model misread it: it cannot be told from this",
            Wrong::ActionWrong => "The action would have been wrong",
        }
    }

    /// A choice about the model's reading.
    pub const fn about_model(self) -> bool {
        matches!(
            self,
            Wrong::ModelMisreadRoutine | Wrong::ModelMisreadWorthALook | Wrong::ModelMisreadSuspicious | Wrong::ModelMisreadCannotTell
        )
    }
}

impl Answer {
    /// The stored `answer` code.
    pub const fn code(self) -> &'static str {
        match self {
            Answer::Right => "right",
            Answer::Wrong(_) => "wrong",
        }
    }

    /// The stored `wrong` code, if any.
    pub const fn wrong(self) -> Option<Wrong> {
        match self {
            Answer::Right => None,
            Answer::Wrong(w) => Some(w),
        }
    }
}

/// What an answer is about: one code for each decision the page showed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct About {
    /// What the rules concluded.
    pub rules: String,
    /// What the front line answered.
    pub front: String,
    /// What the second line (the reviewer) answered.
    pub second: String,
}

/// An about code: `[a-z0-9_:.-]`, 1 to [`ABOUT_CHARS`] characters.
pub fn is_about_code(value: &str) -> bool {
    (1..=ABOUT_CHARS).contains(&value.len())
        && value.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b':' | b'.' | b'-'))
}

/// A lowercase SHA-256 in hex.
pub fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A case id as the live console takes it (`evt-` and 64 lowercase hex).
pub fn is_case_id(value: &str) -> bool {
    value.len() == 68 && value.starts_with("evt-") && spud_proto::types::EventId::parse(value).is_ok()
}

/// The only notes a "this was right" answer may carry: the 1-tap ruling it was made by (Astra R1
/// of Wave 33, P2 #2). They tell "Needs a look" from "Suspicious" where both record "right" (a
/// case kept open without a second line's reading). Any other note on a person's "right" is
/// refused, as before; Line 3's may add its reason ([`is_valid_right_note`], Wave 34). The words are [`crate::owner_answer::QuickRuling::default_note`]'s.
pub const QUICK_RULING_NOTES: [&str; 3] = ["1-tap ruling: Safe / Routine", "1-tap ruling: Needs a look", "1-tap ruling: Suspicious"];

/// Whether `note` is exactly one of the [`QUICK_RULING_NOTES`], the only notes a person's "this was
/// right" answer may carry. Its writer ([`NewAnswer`]) and its reader ([`read_after`], for the
/// manager) both hold a "right" row to it (Astra R2 of Wave 33, P2 #3), through
/// [`is_valid_right_note`].
pub fn is_right_quick_note(note: &str) -> bool {
    QUICK_RULING_NOTES.contains(&note)
}

/// What separates a 1-tap ruling note from Line 3's short reason on Line 3's own rows (Wave 34):
/// `"<quick ruling note> — <why>"`.
pub const QUICK_RULING_WHY_SEP: &str = " \u{2014} ";

/// A note that starts with one of the [`QUICK_RULING_NOTES`]: that note, and the reason after
/// [`QUICK_RULING_WHY_SEP`] when one follows (non-empty, no space around it). `None` for any
/// other note, a bare separator or a blank reason included.
pub fn split_quick_note(note: &str) -> Option<(&'static str, Option<&str>)> {
    QUICK_RULING_NOTES.iter().find_map(|quick| {
        let rest = note.strip_prefix(quick)?;
        if rest.is_empty() {
            return Some((*quick, None));
        }
        let why = rest.strip_prefix(QUICK_RULING_WHY_SEP)?;
        (!why.is_empty() && why.trim() == why).then_some((*quick, Some(why)))
    })
}

/// True for any note allowed on [`Answer::Right`] for `actor` (Wave 34):
/// - a person's: exactly one of the [`QUICK_RULING_NOTES`] ([`is_right_quick_note`]), as before;
/// - an advisory actor's (`line3:*`, [`is_advisory_actor`]): exactly one of them, or
///   `"<quick ruling note> — <reason>"` ([`split_quick_note`]), at most [`NOTE_CHARS`]
///   characters, one line without control characters ([`clean_note`]).
///
/// The writer ([`AnswerInbox::record`], [`AnswerInbox::record_advisory_if_human_unruled`]) and
/// the reader ([`read_after`], for the manager) both hold a "right" row to it.
pub fn is_valid_right_note(actor: &str, note: &str) -> bool {
    if is_right_quick_note(note) {
        return true;
    }
    is_advisory_actor(actor)
        && clean_note(note).is_ok_and(|n| n.as_deref() == Some(note))
        && split_quick_note(note).is_some_and(|(_, why)| why.is_some())
}

/// A note: at most [`NOTE_CHARS`] characters, no control characters but none at all; blank is
/// no note. Untrusted text: stored as typed, shown only fenced.
pub fn clean_note(raw: &str) -> std::result::Result<Option<String>, ConsoleError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > NOTE_CHARS || trimmed.chars().any(char::is_control) {
        return Err(ConsoleError::new(400, "invalid_note"));
    }
    Ok(Some(trimmed.to_owned()))
}

/// A new answer, as the form gave it, checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewAnswer {
    /// The case.
    pub case_id: String,
    /// What it is about.
    pub about: About,
    /// The answer.
    pub answer: Answer,
    /// The owner's note, already through [`clean_note`].
    pub note: Option<String>,
    /// The digest of what the page showed ([`crate::owner_answer`]).
    pub shown_sha256: String,
    /// The form's fresh request id.
    pub request_id: String,
}

impl NewAnswer {
    /// The answer's own checks, and a "right" answer's note for the actor who writes it
    /// ([`is_valid_right_note`]).
    fn check(&self, actor: &str) -> Result<()> {
        let a = &self.about;
        if !is_case_id(&self.case_id)
            || ![&a.rules, &a.front, &a.second].iter().all(|c| is_about_code(c))
            || !is_sha256(&self.shown_sha256)
            || !is_request_id(&self.request_id)
            || self.note.as_deref().is_some_and(|n| clean_note(n) != Ok(Some(n.to_owned())))
            || (self.answer == Answer::Right && self.note.as_deref().is_some_and(|n| !is_valid_right_note(actor, n)))
        {
            return Err(ConsoleError::new(400, "invalid_answer"));
        }
        Ok(())
    }

    /// The digest that tells a replay from a different request with the same id.
    fn request_sha256(&self) -> Sha256Hex {
        digest_value(&obj(vec![
            ("case_id", Value::from(self.case_id.as_str())),
            ("about", about_value(&self.about)),
            ("answer", Value::from(self.answer.code())),
            ("wrong", self.answer.wrong().map_or(Value::Null, |w| Value::from(w.code()))),
            ("note", self.note.as_deref().map_or(Value::Null, Value::from)),
            ("shown_sha256", Value::from(self.shown_sha256.as_str())),
        ]))
    }
}

/// The outcome of [`AnswerInbox::record_advisory_if_human_unruled`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdvisoryRecorded {
    /// Written (or the same request had been, and nothing new was written).
    Recorded(Recorded),
    /// A person has ruled on the case: nothing was written, and the person's ruling stands.
    HumanAlreadyRuled,
}

impl AdvisoryRecorded {
    /// The code of a skipped advisory write.
    pub const HUMAN_ALREADY_RULED: &'static str = "human_already_ruled";
}

/// The outcome of [`AnswerInbox::record`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recorded {
    /// The answer's place in the inbox (its id).
    pub seq: u64,
    /// The request had been recorded before; nothing new was written.
    pub replayed: bool,
}

/// An answer as stored, for the case page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredAnswer {
    /// Its id.
    pub seq: u64,
    /// When (Unix seconds, the console's clock).
    pub at: i64,
    /// `right` or `wrong`.
    pub answer: String,
    /// What was wrong, if it was.
    pub wrong: Option<Wrong>,
    /// The note, untrusted.
    pub note: Option<String>,
    /// Who: `operator` for a person's answer from a session, `line3:<model>` for Line 3's
    /// advisory auto-decision (Wave 33). Read from the row; the layout is unchanged.
    pub actor: String,
    /// What it was about, as recorded.
    pub about: About,
}

/// Whether an answer's actor is Line 3's auto-decision (`line3:<model>`), never a person's.
pub fn is_line3_actor(actor: &str) -> bool {
    actor.strip_prefix("line3:").is_some_and(|m| !m.is_empty())
}

/// Whether an answer is advice, never a person's decision: its actor starts `line3:` (Astra R1 of
/// Wave 33, P1 #1). Wider than [`is_line3_actor`] on purpose: a bare `line3:` is advice too. No
/// advisory row is a person's ruling: the manager takes none in as an owner's check, and a
/// person's ruling on a case always reads before Line 3's ([`ruling_of`]).
pub fn is_advisory_actor(actor: &str) -> bool {
    actor.starts_with(ADVISORY_PREFIX)
}

/// How an advisory actor starts ([`is_advisory_actor`]).
pub const ADVISORY_PREFIX: &str = "line3:";

/// The longest actor an answer is written with, in bytes: what the manager's owner checks read
/// back (`spudd` `owner_checks::readable`), so the console never writes a row they refuse
/// (Wave 36A, Astra P2 #2; 80 before).
pub const MAX_ACTOR_BYTES: usize = 64;

/// [`is_advisory_actor`] as an SQL condition on a table's `actor` column (byte for byte the same
/// test: the first six bytes are `line3:`).
pub const ADVISORY_ACTOR_SQL: &str = "substr(actor,1,6)='line3:'";

/// The ruling that stands on a case among its answers, newest first (as [`for_case`] gives them):
/// the newest person's answer, whatever Line 3 said after it; Line 3's newest only when no person
/// has answered (Astra R1 of Wave 33, P2 #1).
pub fn ruling_of(newest_first: &[StoredAnswer]) -> Option<&StoredAnswer> {
    newest_first.iter().find(|a| !is_advisory_actor(&a.actor)).or_else(|| newest_first.first())
}

fn obj(pairs: Vec<(&str, Value)>) -> Value {
    Value::Object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<Map>())
}

fn about_value(a: &About) -> Value {
    obj(vec![
        ("rules", Value::from(a.rules.as_str())),
        ("front", Value::from(a.front.as_str())),
        ("second", Value::from(a.second.as_str())),
    ])
}

/// One row's columns, the way the chain's body is built from them.
struct Row {
    seq: i64,
    at: i64,
    actor: String,
    case_id: String,
    about: About,
    answer: String,
    wrong: Option<String>,
    note: Option<String>,
    shown_sha256: String,
    request_id: String,
    counted: i64,
}

impl Row {
    fn body(&self) -> Value {
        obj(vec![
            ("seq", Value::from(self.seq)),
            ("at", Value::from(self.at)),
            ("actor", Value::from(self.actor.as_str())),
            ("case_id", Value::from(self.case_id.as_str())),
            ("about", about_value(&self.about)),
            ("answer", Value::from(self.answer.as_str())),
            ("wrong", self.wrong.as_deref().map_or(Value::Null, Value::from)),
            ("note", self.note.as_deref().map_or(Value::Null, Value::from)),
            ("shown_sha256", Value::from(self.shown_sha256.as_str())),
            ("request_id", Value::from(self.request_id.as_str())),
            ("counted", Value::Bool(self.counted != 0)),
        ])
    }
}

fn integrity() -> ConsoleError {
    ConsoleError::new(503, "answer_inbox_integrity")
}

/// Whether an error from this module says the inbox's chain does not hold (rather than that it
/// could not be read just now).
pub fn is_integrity(e: &ConsoleError) -> bool {
    e.code() == "answer_inbox_integrity"
}

/// Check every row, in order: its place, its link to the row before, its body against its
/// columns, its hash, and `counted = 0`. Returns `(answers, head hash)`.
pub fn verify_conn(conn: &Connection) -> Result<(u64, Sha256Hex)> {
    let format: Option<String> =
        conn.query_row("SELECT value FROM inbox WHERE key='format'", [], |r| r.get(0)).optional()?;
    if format.as_deref() != Some(FORMAT) {
        return Err(integrity());
    }
    let mut stmt = conn.prepare(
        "SELECT seq,at,actor,case_id,about_rules,about_front,about_second,answer,wrong,note,shown_sha256,request_id,counted,body,previous,hash FROM answers ORDER BY seq",
    )?;
    let mut rows = stmt.query([])?;
    let mut previous = Sha256Hex::zero();
    let mut n = 0u64;
    while let Some(r) = rows.next()? {
        n += 1;
        let row = Row {
            seq: r.get(0)?,
            at: r.get(1)?,
            actor: r.get(2)?,
            case_id: r.get(3)?,
            about: About { rules: r.get(4)?, front: r.get(5)?, second: r.get(6)? },
            answer: r.get(7)?,
            wrong: r.get(8)?,
            note: r.get(9)?,
            shown_sha256: r.get(10)?,
            request_id: r.get(11)?,
            counted: r.get(12)?,
        };
        let body: String = r.get(13)?;
        let prev: String = r.get(14)?;
        let hash: String = r.get(15)?;
        if n > MAX_ANSWERS || u64::try_from(row.seq).ok() != Some(n) || prev != previous.as_str() || row.counted != 0 {
            return Err(integrity());
        }
        let built = row.body();
        if body.len() > MAX_BODY_BYTES || spud_proto::canonical::to_string(&built) != body {
            return Err(integrity());
        }
        // The stored text must also parse as the same value (no second meaning in its bytes).
        let parsed =
            spud_proto::strict::parse(body.as_bytes(), &Limits::with_max_bytes(MAX_BODY_BYTES)).map_err(|_| integrity())?;
        if parsed != built {
            return Err(integrity());
        }
        let expect = operator_audit_hash(&built, &previous);
        if expect.as_str() != hash {
            return Err(integrity());
        }
        previous = expect;
    }
    Ok((n, previous))
}

/// One answer as its consumer (the manager) reads it, checked by the chain's rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainedAnswer {
    /// Its id (its place in the chain).
    pub seq: u64,
    /// When (Unix seconds, the console's clock).
    pub at: i64,
    /// Who, from the session's ticket.
    pub actor: String,
    /// The case.
    pub case_id: String,
    /// What it was about.
    pub about: About,
    /// `right` or `wrong`.
    pub answer: String,
    /// What was wrong, as its code (`None` for "right").
    pub wrong: Option<String>,
    /// Whether the owner wrote a note (the note itself is untrusted text and not handed on).
    pub has_note: bool,
    /// Whether that note is one a "right" answer may carry for this row's actor
    /// ([`is_valid_right_note`]: exactly one of the [`QUICK_RULING_NOTES`]; for Line 3's rows also
    /// one of them followed by its reason), checked before the note's words are left behind: a
    /// "right" answer may carry no other, and its reader refuses one that does, even with its
    /// chain whole (Astra R2 of Wave 33, P2 #3; Wave 34).
    pub note_is_quick_ruling: bool,
    /// Whether the note, when there is one, is as the writer keeps every note on any answer
    /// ([`clean_note`]: trimmed, one line without control characters, at most [`NOTE_CHARS`]
    /// characters), checked before the note's words are left behind: the manager's reader
    /// refuses a row whose note the writer would have refused, "wrong" ones included, even with
    /// its chain whole (Wave 36C, Astra P2 #2). `true` when there is no note.
    pub note_is_clean: bool,
    /// The digest of what the page showed.
    pub shown_sha256: String,
    /// This row's hash: the next row's `previous`.
    pub hash: Sha256Hex,
}

/// What [`read_after`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadAfter {
    /// The answers after the given one, in order, each checked; at most the limit asked.
    pub answers: Vec<ChainedAnswer>,
    /// The first place where the chain does not hold, if one was met: the row given as the
    /// starting point no longer has its hash (or is gone), or a later row fails the rule.
    /// Nothing at or after it is in `answers`.
    pub broken_at: Option<u64>,
}

/// The answers after answer `after_seq` (0: from the first), whose hash the reader kept as
/// `after_hash` (64 zeros for 0), at most `limit`, read and checked one by one in `seq` order by
/// the rule of [`verify_conn`]: the starting row is whole and still has its hash, each row's place follows the
/// one before, its `previous` is that row's hash, its body is the body of its columns, its hash
/// matches and `counted` is 0. Reading stops at the first row that fails, which is named in
/// [`ReadAfter::broken_at`]. A missing or wrong `format` row is an error. For a consumer that
/// keeps how far it has read, so a long inbox is not hashed again on every pass.
pub fn read_after(conn: &Connection, after_seq: u64, after_hash: &Sha256Hex, limit: usize) -> Result<ReadAfter> {
    let format: Option<String> =
        conn.query_row("SELECT value FROM inbox WHERE key='format'", [], |r| r.get(0)).optional()?;
    if format.as_deref() != Some(FORMAT) {
        return Err(integrity());
    }
    if after_seq == 0 && !after_hash.is_zero() {
        return Err(integrity());
    }
    let mut out = ReadAfter::default();
    let start = i64::try_from(after_seq).map_err(|_| integrity())?;
    // The starting row (when there is one) is read again and checked against its own columns and
    // the hash the reader kept, so a row changed after it was read is found too.
    let wanted = i64::try_from(limit).unwrap_or(i64::MAX).saturating_add(i64::from(after_seq > 0));
    let mut stmt = conn.prepare(
        "SELECT seq,at,actor,case_id,about_rules,about_front,about_second,answer,wrong,note,shown_sha256,request_id,counted,body,previous,hash FROM answers WHERE seq>=? ORDER BY seq LIMIT ?",
    )?;
    let mut rows = stmt.query(params![start.max(1), wanted])?;
    let mut previous = after_hash.clone();
    let mut expected = after_seq;
    let mut anchored = after_seq == 0;
    while let Some(r) = rows.next()? {
        let row = Row {
            seq: r.get(0)?,
            at: r.get(1)?,
            actor: r.get(2)?,
            case_id: r.get(3)?,
            about: About { rules: r.get(4)?, front: r.get(5)?, second: r.get(6)? },
            answer: r.get(7)?,
            wrong: r.get(8)?,
            note: r.get(9)?,
            shown_sha256: r.get(10)?,
            request_id: r.get(11)?,
            counted: r.get(12)?,
        };
        let body: String = r.get(13)?;
        let prev: String = r.get(14)?;
        let hash: String = r.get(15)?;
        let built = row.body();
        let whole = row.counted == 0
            && body.len() <= MAX_BODY_BYTES
            && spud_proto::canonical::to_string(&built) == body
            && spud_proto::strict::parse(body.as_bytes(), &Limits::with_max_bytes(MAX_BODY_BYTES)).is_ok_and(|p| p == built)
            && matches!(row.answer.as_str(), "right" | "wrong");
        if !anchored {
            // The starting row: its place, its columns, and the hash kept for it.
            let own_previous = Sha256Hex::parse(&prev).ok();
            let holds = u64::try_from(row.seq).ok() == Some(after_seq)
                && whole
                && hash == after_hash.as_str()
                && own_previous.is_some_and(|p| operator_audit_hash(&built, &p).as_str() == hash);
            if !holds {
                out.broken_at = Some(after_seq);
                return Ok(out);
            }
            anchored = true;
            continue;
        }
        expected += 1;
        let holds = expected <= MAX_ANSWERS
            && u64::try_from(row.seq).ok() == Some(expected)
            && prev == previous.as_str()
            && whole
            && operator_audit_hash(&built, &previous).as_str() == hash;
        if !holds {
            out.broken_at = Some(expected);
            break;
        }
        previous = operator_audit_hash(&built, &previous);
        let note_is_quick_ruling = row.note.as_deref().is_some_and(|n| is_valid_right_note(&row.actor, n));
        let note_is_clean = row.note.as_deref().is_none_or(|n| clean_note(n).is_ok_and(|c| c.as_deref() == Some(n)));
        out.answers.push(ChainedAnswer {
            seq: expected,
            at: row.at,
            actor: row.actor,
            case_id: row.case_id,
            about: row.about,
            answer: row.answer,
            wrong: row.wrong,
            has_note: row.note.is_some(),
            note_is_quick_ruling,
            note_is_clean,
            shown_sha256: row.shown_sha256,
            hash: previous.clone(),
        });
    }
    if !anchored {
        // The starting row is gone.
        out.broken_at = Some(after_seq);
    }
    Ok(out)
}

/// The inbox, opened for writing. Opened per request and dropped after.
pub struct AnswerInbox {
    db: spud_store::Db,
}

impl AnswerInbox {
    /// Open (creating it owner-only if missing; its folder must be private) the inbox.
    pub fn open(path: &Path) -> Result<Self> {
        let db_path = DbPath::new(path)?;
        // A rollback journal, not a write-ahead log: the manager opens it read-only.
        let opts = OpenOptions { max_bytes: Some(MAX_STORE_BYTES), ..OpenOptions::python_shared() };
        let db = open_rw(&db_path, &opts)?;
        db.execute_batch(SCHEMA)?;
        db.execute("INSERT INTO inbox VALUES('format',?) ON CONFLICT(key) DO NOTHING", [FORMAT])?;
        Ok(AnswerInbox { db })
    }

    /// The raw connection (tests).
    pub fn conn(&self) -> &Connection {
        self.db.conn()
    }

    /// Check the whole chain.
    pub fn verify(&self) -> Result<(u64, Sha256Hex)> {
        verify_conn(self.db.conn())
    }

    /// Whether a request id is recorded already.
    pub fn has_request(&self, request_id: &str) -> Result<bool> {
        let n: i64 = self.db.query_row("SELECT count(*) FROM answers WHERE request_id=?", [request_id], |r| r.get(0))?;
        Ok(n > 0)
    }

    /// Record one answer by `actor` at `now` (Unix seconds). A request id seen before returns
    /// the first answer and writes nothing.
    pub fn record(&mut self, answer: &NewAnswer, actor: &str, now: f64) -> Result<Recorded> {
        self.record_capped(answer, actor, now, MAX_ANSWERS, false).map(|(r, _)| r)
    }

    /// Whether a person (any actor but an advisory one, [`is_advisory_actor`]) has answered about
    /// `case_id`. A quick look before Line 3 is asked; the write itself decides again
    /// ([`Self::record_advisory_if_human_unruled`]).
    pub fn human_ruled(&self, case_id: &str) -> Result<bool> {
        let sql = format!("SELECT count(*)>0 FROM answers WHERE case_id=? AND NOT {ADVISORY_ACTOR_SQL}");
        Ok(self.db.query_row(&sql, [case_id], |r| r.get(0))?)
    }

    /// Record Line 3's advisory ruling (`actor` must be advisory, [`is_advisory_actor`]) unless a
    /// person has answered about the case: in one `BEGIN IMMEDIATE` transaction the chain is
    /// verified, a request id seen before returns the first answer, and then any person's answer
    /// about `answer.case_id` (on this snapshot of the case or any other) means nothing is written
    /// and [`AdvisoryRecorded::HumanAlreadyRuled`] is returned. A person who rules while Line 3 is
    /// being asked is never overwritten by Line 3's late answer (Astra R1 of Wave 33, P2 #1).
    pub fn record_advisory_if_human_unruled(&mut self, answer: &NewAnswer, actor: &str, now: f64) -> Result<AdvisoryRecorded> {
        if !is_advisory_actor(actor) {
            return Err(ConsoleError::new(400, "invalid_answer"));
        }
        let (recorded, human) = self.record_capped(answer, actor, now, MAX_ANSWERS, true)?;
        Ok(if human { AdvisoryRecorded::HumanAlreadyRuled } else { AdvisoryRecorded::Recorded(recorded) })
    }

    /// Returns what was recorded, and (only with `unless_human`) whether nothing was written
    /// because a person has answered about the case.
    fn record_capped(&mut self, answer: &NewAnswer, actor: &str, now: f64, cap: u64, unless_human: bool) -> Result<(Recorded, bool)> {
        answer.check(actor)?;
        if !(1..=MAX_ACTOR_BYTES).contains(&actor.len()) || actor.chars().any(char::is_control) {
            return Err(ConsoleError::new(400, "invalid_answer"));
        }
        let request_sha = answer.request_sha256();
        let tx = self.db.immediate()?;
        let (count, previous) = verify_conn(&tx)?;
        let prior: Option<(i64, String, String)> = tx
            .query_row("SELECT seq,actor,request_sha256 FROM answers WHERE request_id=?", [&answer.request_id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        if let Some((seq, prior_actor, prior_sha)) = prior {
            if prior_actor != actor || prior_sha != request_sha.as_str() {
                return Err(ConsoleError::new(409, "request_conflict"));
            }
            tx.commit()?;
            return Ok((Recorded { seq: u64::try_from(seq).map_err(|_| integrity())?, replayed: true }, false));
        }
        if unless_human {
            let sql = format!("SELECT count(*)>0 FROM answers WHERE case_id=? AND NOT {ADVISORY_ACTOR_SQL}");
            let human: bool = tx.query_row(&sql, [&answer.case_id], |r| r.get(0))?;
            if human {
                // Nothing is written: the transaction ends without a change.
                drop(tx);
                return Ok((Recorded { seq: 0, replayed: false }, true));
            }
        }
        if count >= cap.min(MAX_ANSWERS) {
            return Err(ConsoleError::new(507, "answer_inbox_full"));
        }
        let seq = i64::try_from(count + 1).map_err(|_| integrity())?;
        let row = Row {
            seq,
            at: now.floor() as i64,
            actor: actor.to_owned(),
            case_id: answer.case_id.clone(),
            about: answer.about.clone(),
            answer: answer.answer.code().to_owned(),
            wrong: answer.answer.wrong().map(|w| w.code().to_owned()),
            note: answer.note.clone(),
            shown_sha256: answer.shown_sha256.clone(),
            request_id: answer.request_id.clone(),
            counted: 0,
        };
        let body = row.body();
        let hash = operator_audit_hash(&body, &previous);
        let inserted = tx.execute(
            "INSERT INTO answers VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                row.seq,
                row.at,
                row.actor,
                row.case_id,
                row.about.rules,
                row.about.front,
                row.about.second,
                row.answer,
                row.wrong,
                row.note,
                row.shown_sha256,
                row.request_id,
                request_sha.as_str(),
                row.counted,
                spud_proto::canonical::to_string(&body),
                previous.as_str(),
                hash.as_str(),
            ],
        );
        match inserted {
            Ok(_) => {}
            // The byte budget: the page limit refuses the write.
            Err(spud_store::rusqlite::Error::SqliteFailure(e, _)) if e.code == spud_store::rusqlite::ErrorCode::DiskFull => {
                return Err(ConsoleError::new(507, "answer_inbox_full"));
            }
            Err(e) => return Err(e.into()),
        }
        tx.commit()?;
        Ok((Recorded { seq: count + 1, replayed: false }, false))
    }
}

/// The answers recorded about one case, newest first, at most [`MAX_SHOWN`]: read-only, never
/// creating the file (a missing inbox has none). When none of the newest [`MAX_SHOWN`] is a
/// person's but a person has answered before them, the newest person's answer is read from the
/// whole history and takes the last place (the oldest shown), so [`ruling_of`] still finds the
/// person's ruling behind any number of Line 3's advisory rows (Astra R2 of Wave 33, P2 #2). The whole chain is checked first
/// ([`verify_conn`]); when it does not hold, nothing is returned but the error
/// `answer_inbox_integrity` (see [`is_integrity`]). The chain is not keyed: it finds accidents
/// and changes by someone who did not recompute it, not a change by a process that runs as the
/// console's account and recomputes every hash.
pub fn for_case(path: &Path, case_id: &str) -> Result<Vec<StoredAnswer>> {
    let db_path = DbPath::new(path)?;
    let db = match open_ro(&db_path, &OpenOptions::read_only()) {
        Ok(db) => db,
        Err(StoreError::Missing) => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    verify_conn(&db)?;
    let mut shown = stored_ordered(db.conn(), case_id, "1", "seq DESC", MAX_SHOWN)?;
    if !shown.iter().any(|a| !is_advisory_actor(&a.actor))
        && let Some(person) = newest_human(db.conn(), case_id)?
    {
        // Older than every row shown (all of them advice): it goes last, in the bound.
        shown.truncate(MAX_SHOWN - 1);
        shown.push(person);
    }
    Ok(shown)
}

/// The newest person's answer about one case, from the whole history of a chain already verified
/// (never one of Line 3's, by its SQL and again by [`is_advisory_actor`]).
fn newest_human(db: &Connection, case_id: &str) -> Result<Option<StoredAnswer>> {
    let person = stored_ordered(db, case_id, &format!("NOT {ADVISORY_ACTOR_SQL}"), "seq DESC", 1)?.into_iter().next();
    Ok(person.filter(|a| !is_advisory_actor(&a.actor)))
}

/// The ruling that stands on one case, from a chain already verified: the newest person's answer,
/// else Line 3's newest ([`ruling_of`], read in one query whatever the number of rows).
fn latest_for_case(db: &Connection, case_id: &str) -> Result<Option<StoredAnswer>> {
    Ok(stored_ordered(db, case_id, "1", &format!("{ADVISORY_ACTOR_SQL} ASC, seq DESC"), 1)?.into_iter().next())
}

/// Up to `limit` answers about one case that meet `filter` (a fixed SQL condition), in `order`.
fn stored_ordered(db: &Connection, case_id: &str, filter: &str, order: &str, limit: usize) -> Result<Vec<StoredAnswer>> {
    let mut stmt = db.prepare(&format!(
        "SELECT seq,at,answer,wrong,note,actor,about_rules,about_front,about_second FROM answers WHERE case_id=? AND {filter} ORDER BY {order} LIMIT ?"
    ))?;
    let rows = stmt.query_map(params![case_id, limit as i64], |r| {
        Ok((
            (r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?, r.get::<_, Option<String>>(3)?, r.get::<_, Option<String>>(4)?),
            (r.get::<_, String>(5)?, About { rules: r.get(6)?, front: r.get(7)?, second: r.get(8)? }),
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let ((seq, at, answer, wrong, note), (actor, about)) = row?;
        if !matches!(answer.as_str(), "right" | "wrong") {
            return Err(integrity());
        }
        out.push(StoredAnswer {
            seq: u64::try_from(seq).map_err(|_| integrity())?,
            at,
            answer,
            wrong: wrong.as_deref().and_then(Wrong::parse),
            note,
            actor,
            about,
        });
    }
    Ok(out)
}

/// The ruling that stands about each of `case_ids` the inbox holds an answer about (Wave 33: the
/// rulings on Needs you): the newest person's answer, else Line 3's newest (Astra R1 of Wave 33,
/// P2 #1: a person's ruling is never superseded by Line 3's advice, whatever its place).
/// Read-only and never creating the file (a missing inbox has none); the whole chain is checked
/// first, as [`for_case`] does, and a chain that does not hold is the error
/// `answer_inbox_integrity` (nothing is returned then). At most [`MAX_SHOWN`] ids are looked up;
/// an id that is not a case's is skipped.
pub fn latest_among(path: &Path, case_ids: &[&str]) -> Result<std::collections::BTreeMap<String, StoredAnswer>> {
    let mut out = std::collections::BTreeMap::new();
    let db_path = DbPath::new(path)?;
    let db = match open_ro(&db_path, &OpenOptions::read_only()) {
        Ok(db) => db,
        Err(StoreError::Missing) => return Ok(out),
        Err(e) => return Err(e.into()),
    };
    verify_conn(&db)?;
    for id in case_ids.iter().filter(|id| is_case_id(id)).take(MAX_SHOWN) {
        if let Some(ruling) = latest_for_case(&db, id)? {
            out.insert((*id).to_owned(), ruling);
        }
    }
    Ok(out)
}

/// Which of `case_ids` the inbox holds at least one person's answer about (Today's check cards
/// leave the list once answered). Line 3's advice is no person's answer: a case with only advice
/// keeps its daily-sample and coordinator cards (Astra R2 of Wave 33, P1; [`is_advisory_actor`],
/// by the SQL and again on the actor read). Read-only and never creating the file (a missing inbox has none); the
/// whole chain is checked first, as [`for_case`] does, and a chain that does not hold is the error
/// `answer_inbox_integrity`. At most [`MAX_SHOWN`] ids are looked up; the rest count as not
/// answered.
pub fn answered_among(path: &Path, case_ids: &[&str]) -> Result<std::collections::BTreeSet<String>> {
    let mut out = std::collections::BTreeSet::new();
    let db_path = DbPath::new(path)?;
    let db = match open_ro(&db_path, &OpenOptions::read_only()) {
        Ok(db) => db,
        Err(StoreError::Missing) => return Ok(out),
        Err(e) => return Err(e.into()),
    };
    verify_conn(&db)?;
    let mut stmt = db.prepare(&format!("SELECT actor FROM answers WHERE case_id=? AND NOT {ADVISORY_ACTOR_SQL} ORDER BY seq DESC LIMIT 1"))?;
    for id in case_ids.iter().filter(|id| is_case_id(id)).take(MAX_SHOWN) {
        let person: Option<String> = stmt.query_row([id], |r| r.get(0)).optional()?;
        if person.is_some_and(|actor| !is_advisory_actor(&actor)) {
            out.insert((*id).to_owned());
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn answered_among_finds_the_answered_cases_and_creates_no_file() {
        let d = dir();
        let path = d.path().join("owner-answers.sqlite");
        let other = format!("evt-{}", "c".repeat(64));
        let mine = format!("evt-{}", "a".repeat(64));
        assert!(answered_among(&path, &[&mine]).unwrap().is_empty());
        assert!(!path.exists());
        AnswerInbox::open(&path).unwrap().record(&answer(RID1), "operator", 1000.0).unwrap();
        let found = answered_among(&path, &[&mine, &other, "evt-<b>"]).unwrap();
        assert_eq!(found.into_iter().collect::<Vec<_>>(), vec![mine]);
    }

    /// Astra R2 of Wave 33, P1: Line 3's advice alone is no person's answer, whatever its actor
    /// after `line3:` (a bare `line3:` too); a person's answer after it is.
    #[test]
    fn answered_among_counts_a_person_s_answer_and_never_line3_s_advice() {
        let d = dir();
        let path = d.path().join("owner-answers.sqlite");
        let mine = format!("evt-{}", "a".repeat(64));
        let mut inbox = AnswerInbox::open(&path).unwrap();
        let mut advice = answer(RID1);
        advice.answer = Answer::Wrong(Wrong::DidNotNeedMe);
        advice.note = Some("Line 3 (qwen-big, high): Safe / Routine. made-up".into());
        inbox.record(&advice, "line3:qwen-big", 1000.0).unwrap();
        advice.request_id = RID2.into();
        inbox.record(&advice, "line3:", 1001.0).unwrap();
        assert!(answered_among(&path, &[&mine]).unwrap().is_empty(), "advice alone answers nothing");
        inbox.record(&answer("00000000-0000-4000-8000-000000000003"), "operator", 1002.0).unwrap();
        assert_eq!(answered_among(&path, &[&mine]).unwrap().into_iter().collect::<Vec<_>>(), vec![mine]);
    }

    /// Astra R2 of Wave 33, P2 #2: a person's ruling followed by more of Line 3's advisory rows
    /// than [`MAX_SHOWN`] is still read back as the ruling that stands, from the whole history,
    /// and the list stays within its bound, newest first.
    #[test]
    fn a_person_s_ruling_stands_behind_more_advice_than_is_shown() {
        let d = dir();
        let path = d.path().join("owner-answers.sqlite");
        let mine = format!("evt-{}", "a".repeat(64));
        let mut inbox = AnswerInbox::open(&path).unwrap();
        inbox.record(&answer(RID1), "operator", 1000.0).unwrap();
        let advice_rows = MAX_SHOWN + 1;
        for n in 0..advice_rows {
            let mut advice = answer(&format!("00000000-0000-4000-8000-0000000004{n:02}"));
            advice.answer = Answer::Wrong(Wrong::ModelMisreadSuspicious);
            advice.note = Some("Line 3 (qwen-big, high): Suspicious. made-up".into());
            inbox.record(&advice, "line3:qwen-big", 1001.0 + n as f64).unwrap();
        }
        assert_eq!(inbox.verify().unwrap().0, 1 + advice_rows as u64, "the chain holds");
        let listed = for_case(&path, &mine).unwrap();
        assert_eq!(listed.len(), MAX_SHOWN);
        assert!(listed.windows(2).all(|w| w[0].seq > w[1].seq), "newest first");
        assert_eq!((listed[MAX_SHOWN - 1].seq, listed[MAX_SHOWN - 1].actor.as_str()), (1, "operator"));
        assert!(listed[..MAX_SHOWN - 1].iter().all(|a| is_advisory_actor(&a.actor)));
        let standing = ruling_of(&listed).unwrap();
        assert_eq!((standing.seq, standing.actor.as_str(), standing.answer.as_str()), (1, "operator", "right"));
        assert_eq!(latest_among(&path, &[&mine]).unwrap()[&mine].seq, 1);
        // Advice alone: the newest MAX_SHOWN, as before.
        let other = format!("evt-{}", "c".repeat(64));
        for n in 0..advice_rows {
            let mut advice = answer(&format!("00000000-0000-4000-8000-0000000005{n:02}"));
            advice.case_id.clone_from(&other);
            inbox.record(&advice, "line3:qwen-big", 2000.0 + n as f64).unwrap();
        }
        let alone = for_case(&path, &other).unwrap();
        assert_eq!(alone.len(), MAX_SHOWN);
        assert!(alone.iter().all(|a| is_advisory_actor(&a.actor)));
        assert_eq!(ruling_of(&alone).map(|a| a.seq), alone.first().map(|a| a.seq));
    }

    /// Put `note` on row `seq` (the last row) and keep its chain whole: what a writer that skipped
    /// [`NewAnswer`]'s check could leave.
    fn forge_note(conn: &Connection, seq: i64, note: &str) {
        let (mut row, previous) = conn
            .query_row(
                "SELECT seq,at,actor,case_id,about_rules,about_front,about_second,answer,wrong,shown_sha256,request_id,counted,previous FROM answers WHERE seq=?",
                [seq],
                |r| {
                    Ok((
                        Row {
                            seq: r.get(0)?,
                            at: r.get(1)?,
                            actor: r.get(2)?,
                            case_id: r.get(3)?,
                            about: About { rules: r.get(4)?, front: r.get(5)?, second: r.get(6)? },
                            answer: r.get(7)?,
                            wrong: r.get(8)?,
                            note: None,
                            shown_sha256: r.get(9)?,
                            request_id: r.get(10)?,
                            counted: r.get(11)?,
                        },
                        r.get::<_, String>(12)?,
                    ))
                },
            )
            .unwrap();
        row.note = Some(note.to_owned());
        let body = row.body();
        let hash = operator_audit_hash(&body, &Sha256Hex::parse(&previous).unwrap());
        conn.execute("UPDATE answers SET note=?,body=?,hash=? WHERE seq=?", params![note, spud_proto::canonical::to_string(&body), hash.as_str(), seq])
            .unwrap();
    }

    /// Astra R2 of Wave 33, P2 #3: the manager's reader says whether a note is one of the three
    /// quick-ruling notes before it leaves the note's words behind, so a "right" row with any other
    /// note, its chain whole, can be refused.
    #[test]
    fn read_after_says_whether_a_note_is_a_quick_ruling_note() {
        let d = dir();
        let path = d.path().join("owner-answers.sqlite");
        let mut inbox = AnswerInbox::open(&path).unwrap();
        let mut quick = answer(RID1);
        quick.note = Some(QUICK_RULING_NOTES[2].into());
        inbox.record(&quick, "operator", 1000.0).unwrap();
        inbox.record(&answer(RID2), "operator", 1001.0).unwrap();
        let mut wrong = answer("00000000-0000-4000-8000-000000000003");
        wrong.answer = Answer::Wrong(Wrong::NeededMe);
        wrong.note = Some("made-up note".into());
        inbox.record(&wrong, "operator", 1002.0).unwrap();
        inbox.record(&answer("00000000-0000-4000-8000-000000000004"), "operator", 1003.0).unwrap();
        forge_note(inbox.conn(), 4, "not a quick ruling");
        assert_eq!(inbox.verify().unwrap().0, 4, "the forged row's chain holds");
        let read = read_after(inbox.conn(), 0, &Sha256Hex::zero(), 10).unwrap();
        assert_eq!(read.broken_at, None);
        let flags: Vec<_> = read.answers.iter().map(|a| (a.answer.as_str(), a.has_note, a.note_is_quick_ruling)).collect();
        assert_eq!(flags, [("right", true, true), ("right", false, false), ("wrong", true, false), ("right", true, false)]);
        assert!(is_right_quick_note(QUICK_RULING_NOTES[0]) && !is_right_quick_note("not a quick ruling") && !is_right_quick_note(""));
    }

    fn dir() -> tempfile::TempDir {
        tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
    }

    fn answer(rid: &str) -> NewAnswer {
        NewAnswer {
            case_id: format!("evt-{}", "a".repeat(64)),
            about: About { rules: "would_close:site_binding".into(), front: "would_clear".into(), second: "answered:expected_activity".into() },
            answer: Answer::Right,
            note: None,
            shown_sha256: "b".repeat(64),
            request_id: rid.into(),
        }
    }

    const RID1: &str = "00000000-0000-4000-8000-000000000001";
    const RID2: &str = "00000000-0000-4000-8000-000000000002";

    #[test]
    fn a_replayed_request_returns_the_first_answer_and_writes_nothing() {
        let d = dir();
        let mut inbox = AnswerInbox::open(&d.path().join("owner-answers.sqlite")).unwrap();
        assert_eq!(inbox.record(&answer(RID1), "operator", 1000.0).unwrap(), Recorded { seq: 1, replayed: false });
        let before = inbox.verify().unwrap();
        assert_eq!(inbox.record(&answer(RID1), "operator", 2000.0).unwrap(), Recorded { seq: 1, replayed: true });
        assert_eq!(inbox.verify().unwrap(), before);
        // The same id with other contents, or from another actor, is refused.
        let mut other = answer(RID1);
        other.answer = Answer::Wrong(Wrong::NeededMe);
        assert_eq!(inbox.record(&other, "operator", 2000.0).unwrap_err().code(), "request_conflict");
        assert_eq!(inbox.record(&answer(RID1), "someone", 2000.0).unwrap_err().code(), "request_conflict");
        assert_eq!(inbox.verify().unwrap().0, 1);
    }

    #[test]
    fn the_chain_verifies_and_a_changed_removed_or_counted_row_is_found() {
        let d = dir();
        let path = d.path().join("owner-answers.sqlite");
        let mut inbox = AnswerInbox::open(&path).unwrap();
        inbox.record(&answer(RID1), "operator", 1000.0).unwrap();
        let mut wrong = answer(RID2);
        wrong.answer = Answer::Wrong(Wrong::ModelMisreadSuspicious);
        wrong.note = Some("looked odd <b>to me</b>".into());
        inbox.record(&wrong, "operator", 1001.0).unwrap();
        assert_eq!(inbox.verify().unwrap().0, 2);
        for tamper in [
            "UPDATE answers SET answer='right' WHERE seq=2",
            "UPDATE answers SET note='x' WHERE seq=2",
            "UPDATE answers SET counted=1 WHERE seq=1",
            "UPDATE answers SET body=replace(body,'false','true') WHERE seq=1",
            "DELETE FROM answers WHERE seq=1",
            "UPDATE answers SET hash='0000000000000000000000000000000000000000000000000000000000000000' WHERE seq=2",
        ] {
            let copy = d.path().join("copy.sqlite");
            let _ = std::fs::remove_file(&copy);
            std::fs::copy(&path, &copy).unwrap();
            let c = AnswerInbox::open(&copy).unwrap();
            c.conn().execute(tamper, []).unwrap();
            assert_eq!(c.verify().unwrap_err().code(), "answer_inbox_integrity", "{tamper}");
            drop(c);
            // A tampered inbox takes no new answer.
            let mut c = AnswerInbox::open(&copy).unwrap();
            assert!(c.record(&answer("00000000-0000-4000-8000-000000000003"), "operator", 1002.0).is_err(), "{tamper}");
        }
        let shown = for_case(&path, &format!("evt-{}", "a".repeat(64))).unwrap();
        assert_eq!(shown.iter().map(|a| a.seq).collect::<Vec<_>>(), [2, 1]);
        assert_eq!(shown[0].wrong, Some(Wrong::ModelMisreadSuspicious));
        assert_eq!((shown[0].actor.as_str(), shown[0].about.rules.as_str()), ("operator", "would_close:site_binding"));
    }

    /// Wave 33: the ruling that stands per case, read-only, its actor and what it was about; a
    /// broken chain gives nothing but the integrity error. Astra R1 of Wave 33, P2 #1: Line 3's
    /// advice stands only while no person has answered; a person's answer stands over any of Line
    /// 3's, even one with a higher place (a late one written before this rule, or by another build).
    #[test]
    fn latest_among_gives_each_case_s_standing_ruling_with_its_actor_and_fails_closed() {
        let d = dir();
        let path = d.path().join("owner-answers.sqlite");
        let mine = format!("evt-{}", "a".repeat(64));
        let other = format!("evt-{}", "c".repeat(64));
        assert!(latest_among(&path, &[&mine]).unwrap().is_empty());
        assert!(!path.exists(), "reading never creates the inbox");
        let mut inbox = AnswerInbox::open(&path).unwrap();
        // Line 3 alone: its advice stands.
        let mut advice = answer(RID1);
        advice.answer = Answer::Wrong(Wrong::DidNotNeedMe);
        advice.note = Some("Line 3 (qwen-big, high): Safe / Routine. made-up".into());
        inbox.record(&advice, "line3:qwen-big", 1000.0).unwrap();
        let found = latest_among(&path, &[&mine, &other, "evt-<b>"]).unwrap();
        assert_eq!(found.keys().collect::<Vec<_>>(), [&mine]);
        let newest = &found[&mine];
        assert_eq!((newest.seq, newest.actor.as_str(), newest.wrong), (1, "line3:qwen-big", Some(Wrong::DidNotNeedMe)));
        assert!(is_line3_actor(&newest.actor) && !is_line3_actor("operator") && !is_line3_actor("line3:"));
        // A person overrides it.
        inbox.record(&answer(RID2), "operator", 1001.0).unwrap();
        let ruled = &latest_among(&path, &[&mine]).unwrap()[&mine];
        assert_eq!((ruled.seq, ruled.actor.as_str(), ruled.answer.as_str()), (2, "operator", "right"));
        // Line 3's advice written after the person's (a higher place): the person's still stands,
        // on Needs you and on the case page alike.
        let mut late = answer("00000000-0000-4000-8000-000000000003");
        late.answer = Answer::Wrong(Wrong::ModelMisreadSuspicious);
        late.note = Some("Line 3 (qwen-big, high): Suspicious. made-up".into());
        inbox.record(&late, "line3:qwen-big", 1002.0).unwrap();
        let ruled = &latest_among(&path, &[&mine]).unwrap()[&mine];
        assert_eq!((ruled.seq, ruled.actor.as_str()), (2, "operator"));
        let listed = for_case(&path, &mine).unwrap();
        assert_eq!(listed.iter().map(|a| a.seq).collect::<Vec<_>>(), [3, 2, 1], "every answer is still listed, newest first");
        assert_eq!(ruling_of(&listed).map(|a| (a.seq, a.actor.as_str())), Some((2, "operator")));
        assert_eq!(ruling_of(&listed[2..]).map(|a| a.seq), Some(1), "Line 3's alone");
        assert_eq!(ruling_of(&[]), None);
        assert!(is_advisory_actor("line3:qwen-big") && is_advisory_actor("line3:") && !is_advisory_actor("operator") && !is_advisory_actor("Line3:x"));
        inbox.conn().execute("UPDATE answers SET note='x' WHERE seq=3", []).unwrap();
        assert!(is_integrity(&latest_among(&path, &[&mine]).unwrap_err()));
    }

    /// Astra R1 of Wave 33, P2 #1: Line 3's advice is written only while no person has answered
    /// about the case, decided inside the write's own transaction. A person who ruled while Line 3
    /// was being asked keeps the ruling: the late advice writes nothing at all.
    #[test]
    fn an_advisory_ruling_is_never_written_over_a_person_s() {
        let d = dir();
        let path = d.path().join("owner-answers.sqlite");
        let case = format!("evt-{}", "a".repeat(64));
        let mut inbox = AnswerInbox::open(&path).unwrap();
        let mut advice = answer(RID1);
        advice.answer = Answer::Wrong(Wrong::DidNotNeedMe);
        advice.note = Some("Line 3 (qwen-big, high): Safe / Routine. made-up".into());
        // Only an advisory actor may write this way.
        assert_eq!(inbox.record_advisory_if_human_unruled(&advice, "operator", 1000.0).unwrap_err().code(), "invalid_answer");
        // Wave 36A: an actor longer than the manager's owner checks read back (64 bytes) is never
        // written, advisory or not; 64 bytes is the longest.
        for long in [format!("line3:{}", "m".repeat(59)), "o".repeat(65), format!("line3:{}", "m".repeat(74))] {
            assert_eq!(inbox.record_advisory_if_human_unruled(&advice, &long, 1000.0).unwrap_err().code(), "invalid_answer", "{}", long.len());
        }
        assert_eq!(inbox.record(&answer("00000000-0000-4000-8000-000000000099"), &"o".repeat(65), 1000.0).unwrap_err().code(), "invalid_answer");
        assert_eq!(format!("line3:{}", "m".repeat(58)).len(), MAX_ACTOR_BYTES);
        assert!(!inbox.human_ruled(&case).unwrap());
        // Order 1: Line 3 first, then a person overrides; Line 3 again writes nothing.
        let first = inbox.record_advisory_if_human_unruled(&advice, "line3:qwen-big", 1000.0).unwrap();
        assert_eq!(first, AdvisoryRecorded::Recorded(Recorded { seq: 1, replayed: false }));
        inbox.record(&answer(RID2), "operator", 1001.0).unwrap();
        assert!(inbox.human_ruled(&case).unwrap());
        let before = inbox.verify().unwrap();
        let mut again = advice.clone();
        again.request_id = "00000000-0000-4000-8000-000000000003".into();
        assert_eq!(inbox.record_advisory_if_human_unruled(&again, "line3:qwen-big", 1002.0).unwrap(), AdvisoryRecorded::HumanAlreadyRuled);
        assert_eq!(AdvisoryRecorded::HUMAN_ALREADY_RULED, "human_already_ruled");
        assert_eq!(inbox.verify().unwrap(), before, "nothing written");
        assert!(!inbox.has_request(&again.request_id).unwrap());
        // The first advice sent again is the same request: it returns its first result.
        assert_eq!(inbox.record_advisory_if_human_unruled(&advice, "line3:qwen-big", 1003.0).unwrap(), AdvisoryRecorded::Recorded(Recorded { seq: 1, replayed: true }));
        assert_eq!(inbox.verify().unwrap(), before);
        let ruled = &latest_among(&path, &[&case]).unwrap()[&case];
        assert_eq!((ruled.seq, ruled.actor.as_str()), (2, "operator"));
        // Order 2: a person rules on a case while Line 3 is being asked about it (a person's
        // answer on another snapshot of the case counts too): Line 3's answer writes nothing.
        let other = format!("evt-{}", "c".repeat(64));
        let mut person = answer("00000000-0000-4000-8000-000000000004");
        person.case_id.clone_from(&other);
        person.shown_sha256 = "d".repeat(64);
        inbox.record(&person, "operator", 1004.0).unwrap();
        let before = inbox.verify().unwrap();
        let mut late = advice.clone();
        late.case_id.clone_from(&other);
        late.request_id = "00000000-0000-4000-8000-000000000005".into();
        assert_eq!(inbox.record_advisory_if_human_unruled(&late, "line3:qwen-big", 1005.0).unwrap(), AdvisoryRecorded::HumanAlreadyRuled);
        assert_eq!(inbox.verify().unwrap(), before, "nothing written");
        assert_eq!(latest_among(&path, &[&other]).unwrap()[&other].actor, "operator");
    }

    /// Astra R1 of Wave 33, P2 #2: a "right" answer may carry exactly one of the three 1-tap
    /// ruling notes, which tell "Needs a look" from "Suspicious"; any other note on "right" is
    /// still refused, and the note is part of the chain like any other.
    #[test]
    fn a_right_answer_carries_only_a_quick_ruling_note() {
        let d = dir();
        let path = d.path().join("owner-answers.sqlite");
        let mut inbox = AnswerInbox::open(&path).unwrap();
        for (n, note) in QUICK_RULING_NOTES.iter().enumerate() {
            let mut right = answer(&format!("00000000-0000-4000-8000-00000000030{n}"));
            right.note = Some((*note).to_owned());
            assert!(inbox.record(&right, "operator", 1000.0).is_ok(), "{note}");
        }
        for note in ["a note on a right answer", "1-tap ruling: suspicious", "1-tap ruling: Suspicious ", "1-tap ruling: Suspicious. And more", "Line 3 (m, high): Suspicious."] {
            let mut right = answer("00000000-0000-4000-8000-000000000309");
            right.note = Some(note.to_owned());
            assert_eq!(inbox.record(&right, "operator", 1000.0).unwrap_err().code(), "invalid_answer", "{note}");
        }
        assert_eq!(inbox.verify().unwrap().0, 3);
        let shown = for_case(&path, &format!("evt-{}", "a".repeat(64))).unwrap();
        assert_eq!(shown.iter().map(|a| a.note.as_deref()).collect::<Vec<_>>(), QUICK_RULING_NOTES.iter().rev().map(|n| Some(*n)).collect::<Vec<_>>());
        inbox.conn().execute("UPDATE answers SET note='1-tap ruling: Needs a look' WHERE seq=3", []).unwrap();
        assert!(is_integrity(&inbox.verify().unwrap_err()));
    }

    /// Wave 34: Line 3's "right" may keep its short reason after the 1-tap ruling note
    /// (`"<quick ruling note> — <why>"`); a person's "right" still takes no note but the three,
    /// and the manager's reader holds every row to the same rule, by its actor.
    #[test]
    fn a_right_answer_keeps_line3_s_reason_and_never_a_person_s() {
        let why = format!("{}{}", QUICK_RULING_NOTES[1], QUICK_RULING_WHY_SEP);
        let with_why = format!("{why}High confidence. Login at an odd hour.");
        assert_eq!(split_quick_note(&with_why), Some((QUICK_RULING_NOTES[1], Some("High confidence. Login at an odd hour."))));
        assert_eq!(split_quick_note(QUICK_RULING_NOTES[2]), Some((QUICK_RULING_NOTES[2], None)));
        for actor in ["line3:fxbot", "line3:", "operator"] {
            assert!(is_valid_right_note(actor, QUICK_RULING_NOTES[0]), "{actor}");
            assert_eq!(is_valid_right_note(actor, &with_why), actor.starts_with("line3:"), "{actor}");
        }
        let too_long = format!("{why}{}", "x".repeat(NOTE_CHARS));
        for forged in [
            "not a quick ruling".to_owned(),
            why.clone(),
            format!("{why} "),
            format!("{why} padded"),
            format!("{} - dash", QUICK_RULING_NOTES[0]),
            format!("{}{}x", QUICK_RULING_NOTES[0], "\u{2014}"),
            format!("{why}two\nlines"),
            format!("{why}bell\u{7}"),
            format!("1-tap ruling: suspicious{QUICK_RULING_WHY_SEP}x"),
            format!("Line 3 (m, high): Suspicious.{QUICK_RULING_WHY_SEP}x"),
            too_long,
        ] {
            assert!(!is_valid_right_note("line3:fxbot", &forged), "{forged:?}");
            assert!(!is_valid_right_note("operator", &forged), "{forged:?}");
        }
        let d = dir();
        let path = d.path().join("owner-answers.sqlite");
        let mut inbox = AnswerInbox::open(&path).unwrap();
        let mut right = answer(RID1);
        right.note = Some(with_why.clone());
        // A person's: refused, nothing written. Line 3's: written, on both of its writes.
        assert_eq!(inbox.record(&right, "operator", 1000.0).unwrap_err().code(), "invalid_answer");
        assert_eq!(inbox.verify().unwrap().0, 0);
        assert!(matches!(inbox.record_advisory_if_human_unruled(&right, "line3:fxbot", 1000.0).unwrap(), AdvisoryRecorded::Recorded(_)));
        let mut again = answer(RID2);
        again.note = Some(with_why.clone());
        assert_eq!(inbox.record(&again, "line3:fxbot", 1001.0).unwrap().seq, 2);
        let mut forged = answer("00000000-0000-4000-8000-000000000003");
        forged.note = Some("not a quick ruling".into());
        assert_eq!(inbox.record_advisory_if_human_unruled(&forged, "line3:fxbot", 1002.0).unwrap_err().code(), "invalid_answer");
        assert_eq!(inbox.record(&forged, "line3:fxbot", 1002.0).unwrap_err().code(), "invalid_answer");
        // The reader: Line 3's reason passes; the same note on a person's row, forged with its
        // chain whole, does not.
        inbox.record(&answer("00000000-0000-4000-8000-000000000004"), "operator", 1003.0).unwrap();
        forge_note(inbox.conn(), 3, &with_why);
        assert_eq!(inbox.verify().unwrap().0, 3, "the forged row's chain holds");
        let read = read_after(inbox.conn(), 0, &Sha256Hex::zero(), 10).unwrap();
        let flags: Vec<_> = read.answers.iter().map(|a| (a.actor.as_str(), a.note_is_quick_ruling)).collect();
        assert_eq!(flags, [("line3:fxbot", true), ("line3:fxbot", true), ("operator", false)]);
    }

    #[test]
    fn bad_input_and_a_full_inbox_are_refused() {
        let d = dir();
        let mut inbox = AnswerInbox::open(&d.path().join("owner-answers.sqlite")).unwrap();
        let mut bad = answer(RID1);
        bad.note = Some("x".repeat(NOTE_CHARS + 1));
        bad.answer = Answer::Wrong(Wrong::NeededMe);
        assert_eq!(inbox.record(&bad, "operator", 1.0).unwrap_err().code(), "invalid_answer");
        let mut bad = answer(RID1);
        bad.note = Some("a note on a right answer".into());
        assert!(inbox.record(&bad, "operator", 1.0).is_err());
        for (field, value) in [("rules", "Would Close"), ("shown", "x"), ("case", "evt-1"), ("rid", "not-a-uuid")] {
            let mut bad = answer(RID1);
            match field {
                "rules" => bad.about.rules = value.into(),
                "shown" => bad.shown_sha256 = value.into(),
                "case" => bad.case_id = value.into(),
                _ => bad.request_id = value.into(),
            }
            assert!(inbox.record(&bad, "operator", 1.0).is_err(), "{field}");
        }
        assert_eq!(clean_note("  \n "), Ok(None));
        assert!(clean_note("a\u{7}b").is_err());
        // Full: the cap is checked before the write, and a replay of a recorded answer still works.
        for n in 1..=3u64 {
            let rid = format!("00000000-0000-4000-8000-00000000010{n}");
            assert_eq!(inbox.record_capped(&answer(&rid), "operator", 1.0, 3, false).unwrap().0.seq, n);
        }
        let more = answer("00000000-0000-4000-8000-000000000109");
        assert_eq!(inbox.record_capped(&more, "operator", 1.0, 3, false).unwrap_err().code(), "answer_inbox_full");
        assert!(inbox.record_capped(&answer("00000000-0000-4000-8000-000000000101"), "operator", 1.0, 3, false).unwrap().0.replayed);
        assert_eq!(inbox.verify().unwrap().0, 3);
    }

    #[test]
    fn read_after_hands_on_answers_in_order_from_where_the_reader_stopped_and_stops_at_a_break() {
        let d = dir();
        let path = d.path().join("owner-answers.sqlite");
        let mut inbox = AnswerInbox::open(&path).unwrap();
        for n in 1..=3u64 {
            let mut a = answer(&format!("00000000-0000-4000-8000-00000000020{n}"));
            if n == 2 {
                a.answer = Answer::Wrong(Wrong::NeededMe);
                a.note = Some("made-up note".into());
            }
            inbox.record(&a, "operator", 1000.0 + n as f64).unwrap();
        }
        let all = read_after(inbox.conn(), 0, &Sha256Hex::zero(), 10).unwrap();
        assert_eq!(all.broken_at, None);
        assert_eq!(all.answers.iter().map(|a| a.seq).collect::<Vec<_>>(), [1, 2, 3]);
        assert_eq!(all.answers[1].wrong.as_deref(), Some("needed_me"));
        assert!(all.answers[1].has_note && !all.answers[0].has_note);
        assert_eq!(all.answers[2].hash, verify_conn(inbox.conn()).unwrap().1, "the last hash is the chain's head");
        // From the first: the rest, and at most the limit.
        let rest = read_after(inbox.conn(), 1, &all.answers[0].hash, 1).unwrap();
        assert_eq!((rest.answers.len(), rest.answers[0].seq, rest.broken_at), (1, 2, None));
        assert!(read_after(inbox.conn(), 3, &all.answers[2].hash, 10).unwrap().answers.is_empty());
        // The starting row's hash is not the one kept, or the row was changed after it was read:
        // nothing is read.
        assert_eq!(read_after(inbox.conn(), 1, &all.answers[1].hash, 10).unwrap().broken_at, Some(1));
        inbox.conn().execute("UPDATE answers SET at=at+1 WHERE seq=1", []).unwrap();
        let changed = read_after(inbox.conn(), 1, &all.answers[0].hash, 10).unwrap();
        assert_eq!((changed.answers.len(), changed.broken_at), (0, Some(1)));
        inbox.conn().execute("UPDATE answers SET at=at-1 WHERE seq=1", []).unwrap();
        // A starting row that is not there: a break.
        assert_eq!(read_after(inbox.conn(), 4, &all.answers[2].hash, 10).unwrap().broken_at, Some(4));
        // A changed row: what comes before it is read, nothing at or after it.
        inbox.conn().execute("UPDATE answers SET answer='right' WHERE seq=2", []).unwrap();
        let broken = read_after(inbox.conn(), 0, &Sha256Hex::zero(), 10).unwrap();
        assert_eq!((broken.answers.len(), broken.broken_at), (1, Some(2)));
        // No format row: an error.
        inbox.conn().execute("DELETE FROM inbox", []).unwrap();
        assert!(read_after(inbox.conn(), 0, &Sha256Hex::zero(), 10).is_err());
    }

    #[test]
    fn a_missing_inbox_has_no_answers_and_reading_never_creates_it() {
        let d = dir();
        let path = d.path().join("owner-answers.sqlite");
        assert!(for_case(&path, &format!("evt-{}", "a".repeat(64))).unwrap().is_empty());
        assert!(!path.exists());
    }
}
