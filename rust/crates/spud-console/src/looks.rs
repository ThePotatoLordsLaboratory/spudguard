//! Looks: a person's recorded answer about a case (`NEEDS-YOU-FIX-PLAN.md`, "looked at", L1 to
//! L7). The console asks; the manager answers (`spudd`'s console reader).
//!
//! **What a look is.** The owner's answer in the console, or the coordinator's check (`spudd
//! record-check`, the coordinator's own chained inbox). A model's answer is never a look. A look
//! carries who gave it, when, the answer, the code of a "wrong" answer, and, for the coordinator,
//! the reason (the operator's own text, at most 200 characters, cleaned by the manager).
//!
//! **What the source answers.** [`crate::live::LiveSource::looks_answer`] answers both sides from
//! one snapshot ([`LooksAnswer`]): the high and critical cases of the working store that still
//! wait and those looked at, each with what decides about it ([`CaseLooks`]: the owner's newest
//! answer and the coordinator's newest check by the manager's sequence of intake, their counts,
//! and rows it could not read), and a true total of each side.
//! [`crate::live::LiveSource::case_looks_by_id`] answers one case's [`CaseLooks`]. Their
//! defaults answer [`LOOKS_NOT_SUPPLIED`]: an older manager; then nothing is cleared and nothing is
//! said about looks.
//!
//! **One rule, in one place (V3).** [`decide`] says whether a case is looked at (by whom) or
//! waits (and why). The manager calls it for its split and its totals; the console calls it again
//! on what it receives and reconciles the two.
//!
//! Nothing here records, changes or counts anything: counting stays off (L6).

use crate::live::LiveCaseRow;

/// The people whose answers are looks: the owner and the coordinator.
pub const PEOPLE: [&str; 2] = ["owner", "coordinator"];

/// The answers a look may carry.
pub const ANSWERS: [&str; 2] = ["right", "wrong"];

/// The codes of a "wrong" answer (the console's own, `answers::Wrong`).
pub const WRONG_CODES: [&str; 7] = [
    "needed_me",
    "did_not_need_me",
    "model_misread_routine",
    "model_misread_worth_a_look",
    "model_misread_suspicious",
    "model_misread_cannot_tell",
    "action_wrong",
];

/// The only code with which a coordinator's check clears a case (L2).
pub const CLEARING_CODE: &str = "did_not_need_me";

/// What a source answers when it does not serve looks.
pub const LOOKS_NOT_SUPPLIED: &str = "looks_not_supplied";

/// One look as the source holds it. Every member is as stored, so that the console can judge it:
/// a member the source could not read is `None` (or, for text, the text it found).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Look {
    /// Who gave it, as stored: `owner` or `coordinator`; anything else is not a known person.
    pub who: Option<String>,
    /// When it was given, Unix seconds (manager clock).
    pub at: Option<f64>,
    /// The answer, as stored: `right` or `wrong`.
    pub answer: Option<String>,
    /// The code of a `wrong` answer (one of [`WRONG_CODES`]); `None` for `right`.
    pub code: Option<String>,
    /// The coordinator's reason, the operator's own text as the manager keeps it (at most 200
    /// characters, cleaned). `None` for the owner, or when none was given.
    pub reason: Option<String>,
}

impl Look {
    /// A look is whole (L5): a known person, a known answer, a time, and a known code (a `wrong`
    /// answer with one of [`WRONG_CODES`]; a `right` answer with none).
    pub fn whole(&self) -> bool {
        let person = self.who.as_deref().is_some_and(|w| PEOPLE.contains(&w));
        let time = self.at.is_some_and(|t| t.is_finite() && t > 0.0);
        let answer_and_code = match (self.answer.as_deref(), self.code.as_deref()) {
            (Some("right"), None) => true,
            (Some("wrong"), Some(code)) => WRONG_CODES.contains(&code),
            _ => false,
        };
        person && time && answer_and_code
    }

    /// The owner's.
    pub fn owner(&self) -> bool {
        self.who.as_deref() == Some("owner")
    }

    /// The coordinator's.
    pub fn coordinator(&self) -> bool {
        self.who.as_deref() == Some("coordinator")
    }
}

/// Who gave a whole look, in the console's words.
pub fn person_words(look: &Look) -> &'static str {
    if look.owner() { "you" } else { "the coordinator" }
}

/// A whole look's answer in fixed words, of the owner or of the coordinator alike ("it did not
/// need the owner"). Never the person's own text.
pub fn answer_words(look: &Look) -> &'static str {
    match (look.answer.as_deref(), look.code.as_deref()) {
        (Some("right"), None) => "this was right",
        (Some("wrong"), Some("needed_me")) => "wrong: it needed the owner",
        (Some("wrong"), Some("did_not_need_me")) => "wrong: it did not need the owner",
        (Some("wrong"), Some("model_misread_routine")) => "wrong: the model misread it, it was routine",
        (Some("wrong"), Some("model_misread_worth_a_look")) => "wrong: the model misread it, it was worth a look",
        (Some("wrong"), Some("model_misread_suspicious")) => "wrong: the model misread it, it was suspicious",
        (Some("wrong"), Some("model_misread_cannot_tell")) => "wrong: the model misread it, it cannot be told from this",
        (Some("wrong"), Some("action_wrong")) => "wrong: the action would have been wrong",
        _ => "an answer this console cannot read",
    }
}

// ------------------------------------------------------------ the second form (V1 to V11)
//
// The evidence that decides is sent as such (V2), one rule decides in one place for both crates
// (V3), and both sides come from one snapshot (V4). "Newest" is the manager's sequence of intake
// (V1): the manager picks the owner's and the coordinator's newest look by it; a time is shown,
// never compared, but for the bound below.

/// How far after the time of reading a look's time may lie, in seconds, and the look still be
/// whole (V3).
pub const AHEAD_OF_READING_SECONDS: f64 = 300.0;

impl Look {
    /// Whole at a time of reading (V3): [`Look::whole`], and its time not more than
    /// [`AHEAD_OF_READING_SECONDS`] after `read_at` (which must itself be a time).
    pub fn whole_at(&self, read_at: f64) -> bool {
        self.whole() && read_at.is_finite() && self.at.is_some_and(|t| t <= read_at + AHEAD_OF_READING_SECONDS)
    }
}

/// What decides about one case (V2): the owner's newest answer and the coordinator's newest check
/// by the sequence of intake, members as stored (whole or not), how many of each the manager
/// holds, and how many rows about the case it could not read at all.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CaseLooks {
    /// The owner's newest answer about the case, or none.
    pub owner: Option<Look>,
    /// How many answers of the owner the manager holds about the case.
    pub owner_count: u64,
    /// The coordinator's newest check about the case, or none.
    pub coordinator: Option<Look>,
    /// How many checks of the coordinator the manager holds about the case.
    pub coordinator_count: u64,
    /// Rows about the case the manager could not read at all.
    pub unreadable: u64,
}

/// Who a look is from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Person {
    /// The owner, in the console.
    Owner,
    /// The coordinator (`spudd record-check`).
    Coordinator,
}

/// Why a case still waits (V3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Waits {
    /// A row about the case could not be read at all.
    Unreadable,
    /// The owner's or the coordinator's newest look is present and not whole (or is in the other
    /// person's place).
    NotWhole,
    /// A newest look and its count disagree: a count above zero with no look, or a look with a
    /// count of zero.
    CountsDisagree,
    /// No look about it.
    NoLook,
    /// The coordinator's newest check is whole and does not clear it: shown as the note.
    CoordinatorNote,
}

/// What the rule says about one case (V3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Looked at, by that person: it leaves the waiting list.
    LookedAt(Person),
    /// It still waits, and why.
    Waits(Waits),
}

/// The one rule (V3), used by the manager for its split and its totals and by the console again
/// on what it receives. In this order: any unreadable row about the case: waits. The owner's or
/// the coordinator's look present and not whole at `read_at` (or in the other's place): waits. A
/// look and its count that disagree: waits. The owner's look present: looked at, by the owner (any
/// answer). Else the coordinator's look is `wrong` with [`CLEARING_CODE`]: looked at, by the
/// coordinator. Else waits, with the coordinator's look as a note if there is one.
pub fn decide(looks: &CaseLooks, read_at: f64) -> Decision {
    if looks.unreadable > 0 {
        return Decision::Waits(Waits::Unreadable);
    }
    let owner_bad = looks.owner.as_ref().is_some_and(|l| !l.whole_at(read_at) || !l.owner());
    let coordinator_bad = looks.coordinator.as_ref().is_some_and(|l| !l.whole_at(read_at) || !l.coordinator());
    if owner_bad || coordinator_bad {
        return Decision::Waits(Waits::NotWhole);
    }
    if looks.owner.is_some() != (looks.owner_count > 0) || looks.coordinator.is_some() != (looks.coordinator_count > 0) {
        return Decision::Waits(Waits::CountsDisagree);
    }
    if looks.owner.is_some() {
        return Decision::LookedAt(Person::Owner);
    }
    match &looks.coordinator {
        Some(c) if c.answer.as_deref() == Some("wrong") && c.code.as_deref() == Some(CLEARING_CODE) => Decision::LookedAt(Person::Coordinator),
        Some(_) => Decision::Waits(Waits::CoordinatorNote),
        None => Decision::Waits(Waits::NoLook),
    }
}

/// One high or critical case with what decides about it.
#[derive(Clone, Debug, PartialEq)]
pub struct LooksEntry {
    /// The case, as the case list shows it.
    pub row: LiveCaseRow,
    /// Its looks (V2).
    pub looks: CaseLooks,
}

/// One side of the answer (V4).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LooksSide {
    /// Critical first, then high, newest first; at most as many as asked.
    pub cases: Vec<LooksEntry>,
    /// The true count of this side in the snapshot.
    pub total: u64,
}

/// The answer about looks, both sides from one snapshot (V4).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LooksAnswer {
    /// The high and critical cases of the working store that still wait, by [`decide`].
    pub waiting: LooksSide,
    /// Those looked at, by [`decide`].
    pub looked_at: LooksSide,
    /// How many checks of the coordinator the manager has dropped since it started (its cap,
    /// oldest sequence first), or `None` when it does not say (V7).
    pub forgotten: Option<u64>,
    /// None for a hot-only reader, false while older archives are being indexed.
    pub archive_complete: Option<bool>,
}

// ------------------------------------------------------------ rows that are not cases (R1 to R12, Z1 to Z10)
//
// A row look is the coordinator's recorded answer about ONE row of Needs you that is not a case:
// a would-be group of the trial (day, machine, rule), one change that matched no announcement
// (day, machine, path, record), or a day's row of the stored brief (day and kind). It covers the
// row exactly as the row was when the look was recorded: the manager gives every row a MARK, the
// look keeps the mark it was recorded against, and it covers the row only while the row's mark now
// EQUALS it (Z1). A mark is opaque here: never compared by size, parsed or shown. The evidence
// travels beside the row it is about, in the row's own snapshot (R6); see
// [`RowEvidence::from_json`].

/// The people whose row looks count in this step: the coordinator only (R1; the owner's buttons
/// come later, R12).
pub const ROW_PEOPLE: [&str; 1] = ["coordinator"];

/// The kinds of a day's row a row look may be about (R1 c).
pub const DAY_ROW_KINDS: [&str; 2] = ["high_cases", "announcement_mismatches"];

/// `agent_cases.row_looks` in the health record: `{"forgotten": u64 or null}`. Its presence says
/// the manager serves row looks (R7: without it nothing is cleared and nothing is said);
/// `forgotten` counts the subjects it dropped since row looks began to be kept on this manager
/// (oldest day first, R9, Z8), null when not known.
pub const ROW_LOOKS: &str = "row_looks";

/// `agent_cases.high_today.group_looks`: the evidence beside each would-be group.
pub const GROUP_LOOKS: &str = "group_looks";

/// `agent_cases.announcements.unresolved_looks`: the evidence beside each unmatched change.
pub const UNRESOLVED_LOOKS: &str = "unresolved_looks";

/// `health_shortened.row_looks_cut: true`: the health record's shortening took the two evidence
/// lists out (it does so before it cuts anything else, R7); the rows then wait and the page says
/// why.
pub const ROW_LOOKS_CUT: &str = "row_looks_cut";

/// The longest mark read (Z1): at most 80 characters, each printable ASCII other than the space
/// (`!` to `~`). A mark outside that is not read.
pub const MAX_MARK_CHARS: usize = 80;

/// Whether a text is a mark this console reads: 1 to [`MAX_MARK_CHARS`] characters, each `!` to
/// `~`.
pub fn is_mark(text: &str) -> bool {
    (1..=MAX_MARK_CHARS).contains(&text.len()) && text.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// One row look, as the manager holds it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RowLook {
    /// Who, when, the answer, its code and the coordinator's reason, as for cases.
    pub look: Look,
    /// The row's mark when the look was recorded (Z1, Z3).
    pub mark: Option<String>,
    /// How many the row counted when the look was recorded: information for the page's words
    /// only ("It covered the 3 counted then."), never part of the rule (Z4).
    pub count: Option<u64>,
    /// The day the manager took it in, in whole days since 1970-01-01 (UTC).
    pub taken_day: Option<u64>,
}

impl RowLook {
    /// Whole at a time of reading: the coordinator's (the only person of [`ROW_PEOPLE`]), whole
    /// as a case's look is ([`Look::whole_at`]), with its mark ([`is_mark`]), and with the day it
    /// was taken in when the row is a day's row.
    pub fn whole_at(&self, read_at: f64, day_row: bool) -> bool {
        self.look.whole_at(read_at)
            && self.look.who.as_deref().is_some_and(|w| ROW_PEOPLE.contains(&w))
            && self.mark.as_deref().is_some_and(is_mark)
            && (!day_row || self.taken_day.is_some())
    }
}

/// What decides about one row (R5, Z5): the row's mark now, the day it is about (a day's row
/// only), the coordinator's newest look about it (by the manager's sequence of intake, members as
/// stored, whole or not), how many looks the manager holds about it, and how many rows about it
/// it could not read at all. For a change, also its own record number (for the page's words).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RowEvidence {
    /// The row's mark now (Z1, Z2).
    pub mark: Option<String>,
    /// A change's own record number (`record`); `None` for the other kinds. Words only.
    pub record: Option<u64>,
    /// The day the row is about, in whole days since 1970-01-01: `Some` for a day's row of the
    /// stored brief only.
    pub day: Option<u64>,
    /// The newest look about the row, or none.
    pub look: Option<RowLook>,
    /// How many looks the manager holds about the row.
    pub looks: u64,
    /// Rows about it the manager could not read at all.
    pub unreadable: u64,
}

/// Why a row still waits (R4, Z5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowWaits {
    /// A row about it could not be read at all.
    Unreadable,
    /// The newest look is present and not whole, or the row's mark is missing beside it.
    NotWhole,
    /// The newest look and the count of looks disagree.
    CountsDisagree,
    /// No look about it.
    NoLook,
    /// The newest look is whole and does not clear it: shown as the coordinator's note.
    CoordinatorNote,
    /// The newest look would clear it, but the row's mark is not the look's: the row has
    /// changed since that look.
    Changed,
    /// The newest look would clear a day's row, but was taken in on that same day (or before):
    /// the day was not closed.
    SameDay,
}

/// What the rule says about one row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowDecision {
    /// Looked at, by the coordinator: it leaves the waiting list.
    LookedAt,
    /// It still waits, and why.
    Waits(RowWaits),
}

/// The one rule for rows that are not cases (R4, R5, Z5), used by the manager for anything it
/// counts and by the console again on what it receives. In this order: any unreadable row about
/// it: waits. The newest look present and not whole at `read_at` ([`RowLook::whole_at`]), or the
/// row's mark missing or not a mark beside it: waits. A look and the count of looks that
/// disagree: waits. No look: waits. A look that is not `wrong` with [`CLEARING_CODE`]: waits, as
/// the coordinator's note. The clearing look: looked at only when its mark EQUALS the row's mark
/// (else the row has changed since) and, for a day's row, it was taken in on a later day than the
/// day it is about (else the same day). Marks are compared for equality only.
pub fn decide_row(e: &RowEvidence, read_at: f64) -> RowDecision {
    if e.unreadable > 0 {
        return RowDecision::Waits(RowWaits::Unreadable);
    }
    let day_row = e.day.is_some();
    if let Some(l) = &e.look
        && (!l.whole_at(read_at, day_row) || !e.mark.as_deref().is_some_and(is_mark))
    {
        return RowDecision::Waits(RowWaits::NotWhole);
    }
    if e.look.is_some() != (e.looks > 0) {
        return RowDecision::Waits(RowWaits::CountsDisagree);
    }
    let Some(l) = &e.look else { return RowDecision::Waits(RowWaits::NoLook) };
    if l.look.answer.as_deref() != Some("wrong") || l.look.code.as_deref() != Some(CLEARING_CODE) {
        return RowDecision::Waits(RowWaits::CoordinatorNote);
    }
    if l.mark != e.mark {
        return RowDecision::Waits(RowWaits::Changed);
    }
    if let Some(day) = e.day
        && l.taken_day.is_none_or(|t| t <= day)
    {
        return RowDecision::Waits(RowWaits::SameDay);
    }
    RowDecision::LookedAt
}

impl RowLook {
    /// The look as the manager writes it (R6): `{"who", "at", "answer", "code", "reason", "mark",
    /// "count", "taken_day"}`, every member present, `null` when not known.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "who": self.look.who, "at": self.look.at, "answer": self.look.answer, "code": self.look.code,
            "reason": self.look.reason, "mark": self.mark, "count": self.count, "taken_day": self.taken_day,
        })
    }

    /// Read a look as the manager wrote it. Each member is read strictly: a member absent, null
    /// or of another type is `None` (and the look is then not whole), never a default; a mark
    /// that is not [`is_mark`] is `None`. Anything that is not an object is no look the console
    /// can read: `Err`.
    pub fn from_json(v: &serde_json::Value) -> Result<Self, &'static str> {
        let m = v.as_object().ok_or("row_look_shape")?;
        let text = |k: &str| m.get(k).and_then(serde_json::Value::as_str).map(str::to_owned);
        let count = |k: &str| m.get(k).and_then(serde_json::Value::as_u64);
        Ok(RowLook {
            look: Look { who: text("who"), at: m.get("at").and_then(serde_json::Value::as_f64), answer: text("answer"), code: text("code"), reason: text("reason") },
            mark: text("mark").filter(|t| is_mark(t)),
            count: count("count"),
            taken_day: count("taken_day"),
        })
    }
}

impl RowEvidence {
    /// The evidence as the manager writes it beside a row (R6): `{"mark", "look", "looks",
    /// "unreadable"}` and, for a change, `"record"` (the look `null` when there is none). The
    /// manager adds the row's key members beside these (see [`RowEvidence::from_json`]); `day` is
    /// not written: the console takes it from the stored brief the row comes from.
    pub fn to_json(&self) -> serde_json::Value {
        let mut v = serde_json::json!({
            "mark": self.mark, "look": self.look.as_ref().map(RowLook::to_json), "looks": self.looks, "unreadable": self.unreadable,
        });
        if let (Some(record), Some(map)) = (self.record, v.as_object_mut()) {
            map.insert("record".into(), record.into());
        }
        v
    }

    /// Read the evidence beside a row. `mark` must be a mark ([`is_mark`]), `looks` and
    /// `unreadable` whole numbers, `look` an object or `null`, and `record`, when present, a whole
    /// number; or the evidence is not read at all (`Err`: the row then waits and the page says a
    /// look could not be read). `day` is the day the row is about, `Some` for a day's row of the
    /// stored brief. The key members are checked by the caller against the row
    /// ([`RowEvidence::key_matches`]).
    ///
    /// Where it travels (R6), for the manager's builder:
    /// - would-be groups: `agent_cases.high_today.group_looks`, an array in the same order and of
    ///   the same length as `groups` (at most eight), element `i` about `groups[i]`, with the key
    ///   members `"machine"` and `"rule"`, each exactly as `groups[i][0]` and `groups[i][1]`;
    /// - unmatched changes: `agent_cases.announcements.unresolved_looks`, an array in the same
    ///   order and of the same length as `unresolved_list` (at most twelve), element `i` about
    ///   `unresolved_list[i]`, with the key members `"machine"` and `"path"` (a string, or null
    ///   exactly where the list's path is null), each exactly as `unresolved_list[i][0]` and
    ///   `[1]`, and `"record"`, the change's own record number (the list does not carry it: it is
    ///   matched by position and shown as this change's number);
    /// - yesterday's two rows: `row_looks` at the top of the stored brief's reading (added by the
    ///   reader when it serves the brief, never written into the brief's file): `{"day_number":
    ///   the brief's own day_number, "high_cases": evidence, "announcement_mismatches": evidence}`,
    ///   a kind present only when the brief counts it above zero.
    pub fn from_json(v: &serde_json::Value, day: Option<u64>) -> Result<Self, &'static str> {
        let m = v.as_object().ok_or("row_evidence_shape")?;
        let count = |k: &str| m.get(k).and_then(serde_json::Value::as_u64).ok_or("row_evidence_member");
        let mark = m.get("mark").and_then(serde_json::Value::as_str).filter(|t| is_mark(t)).ok_or("row_evidence_mark")?;
        let record = match m.get("record") {
            None => None,
            Some(r) => Some(r.as_u64().ok_or("row_evidence_member")?),
        };
        let look = match m.get("look") {
            Some(serde_json::Value::Null) => None,
            Some(l) => Some(RowLook::from_json(l)?),
            None => return Err("row_evidence_member"),
        };
        Ok(RowEvidence { mark: Some(mark.to_owned()), record, day, look, looks: count("looks")?, unreadable: count("unreadable")? })
    }

    /// Whether the evidence's key members are exactly the row's: each named member a string equal
    /// to the row's text (or, where the row's text is `None`, a JSON null).
    pub fn key_matches(v: &serde_json::Value, key: &[(&str, Option<&str>)]) -> bool {
        key.iter().all(|(name, want)| match (v.get(*name), want) {
            (Some(serde_json::Value::String(got)), Some(want)) => got == want,
            (Some(serde_json::Value::Null), None) => true,
            _ => false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn look(who: &str, at: f64, answer: &str, code: Option<&str>) -> Look {
        Look { who: Some(who.into()), at: Some(at), answer: Some(answer.into()), code: code.map(Into::into), reason: None }
    }

    #[test]
    fn the_one_rule_decides_in_its_order_on_the_newest_looks_and_their_counts() {
        let at = 1_000.0;
        let owner = look("owner", 900.0, "right", None);
        let clearing = look("coordinator", 950.0, "wrong", Some(CLEARING_CODE));
        let other = look("coordinator", 950.0, "wrong", Some("needed_me"));
        let case = |o: Option<&Look>, c: Option<&Look>| CaseLooks {
            owner: o.cloned(), owner_count: u64::from(o.is_some()), coordinator: c.cloned(), coordinator_count: u64::from(c.is_some()), unreadable: 0,
        };
        assert_eq!(decide(&case(None, None), at), Decision::Waits(Waits::NoLook));
        assert_eq!(decide(&case(Some(&owner), None), at), Decision::LookedAt(Person::Owner));
        assert_eq!(decide(&case(Some(&look("owner", 900.0, "wrong", Some("needed_me"))), Some(&other)), at), Decision::LookedAt(Person::Owner));
        assert_eq!(decide(&case(None, Some(&clearing)), at), Decision::LookedAt(Person::Coordinator));
        assert_eq!(decide(&case(Some(&owner), Some(&clearing)), at), Decision::LookedAt(Person::Owner));
        assert_eq!(decide(&case(None, Some(&other)), at), Decision::Waits(Waits::CoordinatorNote));
        assert_eq!(decide(&case(None, Some(&look("coordinator", 950.0, "right", None))), at), Decision::Waits(Waits::CoordinatorNote));
        // Unreadable first, whatever else is there.
        assert_eq!(decide(&CaseLooks { unreadable: 1, ..case(Some(&owner), Some(&clearing)) }, at), Decision::Waits(Waits::Unreadable));
        // A newest look present and not whole: waits, even beside a whole owner's answer.
        for bad in [
            Look { answer: Some("maybe".into()), ..clearing.clone() },
            Look { code: Some("made_up".into()), ..clearing.clone() },
            Look { at: Some(at + AHEAD_OF_READING_SECONDS + 1.0), ..clearing.clone() },
            Look { at: None, ..clearing.clone() },
            Look { who: Some("owner".into()), ..clearing.clone() },
        ] {
            assert_eq!(decide(&case(Some(&owner), Some(&bad)), at), Decision::Waits(Waits::NotWhole), "{bad:?}");
            assert_eq!(decide(&case(None, Some(&bad)), at), Decision::Waits(Waits::NotWhole), "{bad:?}");
        }
        assert_eq!(decide(&case(Some(&Look { who: Some("coordinator".into()), ..owner.clone() }), None), at), Decision::Waits(Waits::NotWhole));
        // Up to the bound ahead of the reading is whole; a reading that is not a time is not.
        assert_eq!(decide(&case(None, Some(&Look { at: Some(at + AHEAD_OF_READING_SECONDS), ..clearing.clone() })), at), Decision::LookedAt(Person::Coordinator));
        assert_eq!(decide(&case(Some(&owner), None), f64::NAN), Decision::Waits(Waits::NotWhole));
        // A look and its count that disagree.
        assert_eq!(decide(&CaseLooks { owner_count: 2, ..case(None, Some(&clearing)) }, at), Decision::Waits(Waits::CountsDisagree));
        assert_eq!(decide(&CaseLooks { coordinator_count: 0, ..case(None, Some(&clearing)) }, at), Decision::Waits(Waits::CountsDisagree));
        assert_eq!(decide(&CaseLooks { coordinator_count: 9, ..case(Some(&owner), Some(&other)) }, at), Decision::LookedAt(Person::Owner));
    }

    #[test]
    fn the_row_rule_clears_only_on_the_coordinator_s_newest_whole_clearing_look_whose_mark_equals_the_row_s() {
        let at = 1_000.0;
        let mark = |m: &str| Some(m.to_owned());
        let clearing = RowLook { look: look("coordinator", 950.0, "wrong", Some(CLEARING_CODE)), mark: mark("g7"), count: Some(3), taken_day: Some(11) };
        let row = |l: Option<&RowLook>, m: &str, day: Option<u64>| RowEvidence { mark: mark(m), record: None, day, look: l.cloned(), looks: u64::from(l.is_some()), unreadable: 0 };
        assert_eq!(decide_row(&row(None, "g7", None), at), RowDecision::Waits(RowWaits::NoLook));
        // Equal marks clear.
        assert_eq!(decide_row(&row(Some(&clearing), "g7", None), at), RowDecision::LookedAt);
        // Any other mark waits: longer, shorter, "greater", "smaller", another case: never by order.
        for other in ["g70", "g", "g8", "g6", "G7", "7g", "g7!"] {
            assert_eq!(decide_row(&row(Some(&clearing), other, None), at), RowDecision::Waits(RowWaits::Changed), "{other}");
        }
        let numeric = RowLook { mark: mark("812"), ..clearing.clone() };
        for other in ["813", "811", "8120", "0812"] {
            assert_eq!(decide_row(&row(Some(&numeric), other, None), at), RowDecision::Waits(RowWaits::Changed), "{other}");
        }
        // A day's row: only a look taken in on a later day.
        assert_eq!(decide_row(&row(Some(&clearing), "g7", Some(10)), at), RowDecision::LookedAt);
        assert_eq!(decide_row(&row(Some(&clearing), "g7", Some(11)), at), RowDecision::Waits(RowWaits::SameDay));
        assert_eq!(decide_row(&row(Some(&RowLook { taken_day: None, ..clearing.clone() }), "g7", Some(10)), at), RowDecision::Waits(RowWaits::NotWhole));
        // Any other answer: a note, whatever the marks.
        for (answer, code) in [("right", None), ("wrong", Some("needed_me"))] {
            let other = RowLook { look: look("coordinator", 950.0, answer, code), ..clearing.clone() };
            assert_eq!(decide_row(&row(Some(&other), "g7", None), at), RowDecision::Waits(RowWaits::CoordinatorNote), "{answer}");
            assert_eq!(decide_row(&row(Some(&other), "g8", None), at), RowDecision::Waits(RowWaits::CoordinatorNote), "{answer}");
        }
        // Not whole: the owner (not yet a person of rows), a look without a mark or with one that
        // is not a mark, a time ahead, an unknown code; the row's mark missing beside a look.
        for bad in [
            RowLook { look: look("owner", 950.0, "wrong", Some(CLEARING_CODE)), ..clearing.clone() },
            RowLook { mark: None, ..clearing.clone() },
            RowLook { mark: mark(""), ..clearing.clone() },
            RowLook { mark: mark("g 7"), ..clearing.clone() },
            RowLook { mark: Some("g".repeat(MAX_MARK_CHARS + 1)), ..clearing.clone() },
            RowLook { look: look("coordinator", at + AHEAD_OF_READING_SECONDS + 1.0, "wrong", Some(CLEARING_CODE)), ..clearing.clone() },
            RowLook { look: look("coordinator", 950.0, "wrong", Some("made_up")), ..clearing.clone() },
        ] {
            assert_eq!(decide_row(&row(Some(&bad), "g7", None), at), RowDecision::Waits(RowWaits::NotWhole), "{bad:?}");
        }
        assert_eq!(decide_row(&RowEvidence { mark: None, ..row(Some(&clearing), "g7", None) }, at), RowDecision::Waits(RowWaits::NotWhole));
        assert_eq!(decide_row(&RowEvidence { mark: mark("g\u{e9}"), ..row(Some(&clearing), "g7", None) }, at), RowDecision::Waits(RowWaits::NotWhole));
        // The count the look kept is words only: another count changes nothing.
        assert_eq!(decide_row(&row(Some(&RowLook { count: None, ..clearing.clone() }), "g7", None), at), RowDecision::LookedAt);
        assert_eq!(decide_row(&row(Some(&RowLook { count: Some(99), ..clearing.clone() }), "g7", None), at), RowDecision::LookedAt);
        // Unreadable first; counts that disagree.
        assert_eq!(decide_row(&RowEvidence { unreadable: 1, ..row(Some(&clearing), "g7", None) }, at), RowDecision::Waits(RowWaits::Unreadable));
        assert_eq!(decide_row(&RowEvidence { looks: 0, ..row(Some(&clearing), "g7", None) }, at), RowDecision::Waits(RowWaits::CountsDisagree));
        assert_eq!(decide_row(&RowEvidence { looks: 2, ..row(None, "g7", None) }, at), RowDecision::Waits(RowWaits::CountsDisagree));
        assert_eq!(decide_row(&RowEvidence { looks: 3, ..row(Some(&clearing), "g7", None) }, at), RowDecision::LookedAt);
    }

    #[test]
    fn row_evidence_is_read_strictly_and_round_trips_with_its_key() {
        let e = RowEvidence {
            mark: Some("r501".into()), record: Some(501), day: None,
            look: Some(RowLook { look: look("coordinator", 950.0, "wrong", Some(CLEARING_CODE)), mark: Some("r501".into()), count: Some(1), taken_day: Some(3) }),
            looks: 2, unreadable: 0,
        };
        let mut v = e.to_json();
        assert_eq!(RowEvidence::from_json(&v, None), Ok(e.clone()));
        v["machine"] = "host-a".into();
        v["path"] = serde_json::Value::Null;
        assert!(RowEvidence::key_matches(&v, &[("machine", Some("host-a")), ("path", None)]));
        assert!(!RowEvidence::key_matches(&v, &[("machine", Some("host-b")), ("path", None)]));
        assert!(!RowEvidence::key_matches(&v, &[("machine", Some("host-a")), ("path", Some("/x"))]));
        assert!(!RowEvidence::key_matches(&v, &[("rule", Some("r"))]));
        // Evidence without its mark, or with one that is not a mark, is not read; nor members of
        // another type.
        for (k, bad) in [
            ("mark", serde_json::Value::Null), ("mark", serde_json::json!("")), ("mark", serde_json::json!(501)), ("mark", serde_json::json!("a b")),
            ("mark", serde_json::json!("x".repeat(MAX_MARK_CHARS + 1))), ("record", serde_json::json!("501")), ("record", serde_json::json!(-1)),
            ("looks", serde_json::json!(-1)), ("unreadable", serde_json::Value::Null), ("look", serde_json::json!(3)),
        ] {
            let mut w = v.clone();
            w[k] = bad;
            assert!(RowEvidence::from_json(&w, None).is_err(), "{k}");
        }
        for k in ["mark", "look", "looks", "unreadable"] {
            let mut w = v.clone();
            w.as_object_mut().unwrap().remove(k);
            assert!(RowEvidence::from_json(&w, None).is_err(), "{k}");
        }
        // A record absent is a row that is not a change.
        let mut w = v.clone();
        w.as_object_mut().unwrap().remove("record");
        assert_eq!(RowEvidence::from_json(&w, None).map(|e| e.record), Ok(None));
        // A look's mark of another type or not a mark: the look is not whole, never a default.
        for bad in [serde_json::json!(501), serde_json::json!(""), serde_json::Value::Null] {
            let mut w = v.clone();
            w["look"]["mark"] = bad;
            let read = RowEvidence::from_json(&w, None).unwrap();
            assert_eq!(decide_row(&read, 1_000.0), RowDecision::Waits(RowWaits::NotWhole));
        }
    }
}
