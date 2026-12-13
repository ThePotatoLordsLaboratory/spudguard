//! Daily check cases for the model lines (the owner's "canaries", permission of 2026-11-21).
//!
//! **What it is.** A small fixed set of evaluation cases (at most [`MAX_CASES`] a line), asked
//! of a model line once a day, each case once, so that a change in what a model answers (a new
//! serving engine, new weights, a changed prompt) shows within a day. The answers are judged
//! with the library's own judge against each case's expected answer and kept per day, line and
//! case for [`KEEP_DAYS`] days. It never becomes a case: nothing of it reaches the closing step,
//! the action step, the owner's lists, the count of real reviews or any qualification receipt.
//!
//! **Off unless set.** `[review.canary]` (the second line) and `[review.front.canary]` (the front
//! line) each name a set file in the evaluation format (`spudguard.verdict-eval.v1`, evidence
//! version 2; [`spud_ai::verdict_eval`]). Without a section nothing changes anywhere: no table,
//! no call, no health key. A set that cannot be read, is not evidence version 2, has more than
//! [`MAX_CASES`] cases, or (front line) has a case whose state is over the front line's limit, is
//! refused when the manager starts, with a fixed code (`check_set_*`).
//!
//! **Asked as a real case is asked.** The second line asks through its own client with the
//! request builder of a real case (`runtime::ReviewRequest`, the document fitted to the model's
//! budget exactly as a gathered one is); the front line through its own gate with the state of a
//! real case (`spud_ai::front_line`). Nothing in what a real review sends changes.
//!
//! **Inside every guard of the line**: one call at a time and never beside another line's call,
//! the line's hourly budget (the second line's rows in `live_review_calls`, shared with real
//! reviews and with `spudd qualify-model`, and its spacing; the front line's
//! `manager_front_calls`), host pressure, the line's standing back, the gate's pinned files, the
//! call's time limit. **And only while the quiet-host permit grants it** (`[review]
//! permit_file`, required with either section), read fresh before every check call, whatever
//! `quiet_only` says for real reviews: that is the owner's condition for these calls.
//!
//! **Real cases come first.** Before the hour of the day set by `after_hour_utc` (UTC), a check
//! case is asked only when the line has no real case to ask at that moment. From that hour on, a
//! check case may also go ahead of waiting real cases, but never twice in a row: real and check
//! calls take turns, so a busy day neither starves the check nor gives it more than every other
//! call. A day has at most [`MAX_CASES`] × [`MAX_TRIES`] check calls a line.
//!
//! **Not an answer**: a busy or rate-limited reply, or a model that cannot be reached. The case
//! stays open for the day and is tried again [`RETRY_SECONDS`] later, at most [`MAX_TRIES`]
//! times in all. A timeout and an answer the validator refuses are answers (wrong). A check call
//! never changes the line's failures in a row, its standing back, or its version 2 fallback: that
//! state belongs to real reviews.
//!
//! **Kept**: per day, line and case, the answer's fixed code, right or wrong (and what was
//! wrong), the time it took, the set's id ([`spud_ai::qualify::fixture_set_id`]) and the
//! request-shape digest of the build that asked; per day and line, the calls, whether the
//! permit ever granted, and the last reason a check could not start. A day on which the permit
//! never granted says so.
//!
//! **One wrong answer on one day is not an alarm.** A model's answer to the same case moves
//! between runs (review 2026-11-27, register finding M4). Only the same case wrong on two days
//! running, or the cases not asked for two days, reach the phone message.
use crate::{Error, Result, model_permit::PermitSettings};
use serde::Deserialize;
use spud_ai::{
    qualify::{self, Got},
    verdict_eval::{EvalCase, EvalSet, ShownEvidence},
};
use spud_proto::{Map, Value, types::ContractVersion};
use spud_store::rusqlite::{Connection, OptionalExtension, params};
use std::path::PathBuf;

/// Most cases a set may have.
pub const MAX_CASES: usize = 6;
/// Calls of one case in one day, in all, when the model is busy or cannot be reached.
pub const MAX_TRIES: i64 = 3;
/// Seconds before a case turned away is tried again.
pub const RETRY_SECONDS: f64 = 600.0;
/// Default `after_hour_utc`: from 18:00 UTC a check case may go ahead of waiting real cases.
pub const DEFAULT_AFTER_HOUR: u8 = 18;
/// Days kept.
pub const KEEP_DAYS: i64 = crate::review_store::KEEP_DAYS;
/// Largest set file read.
pub const MAX_SET_BYTES: u64 = spud_ai::verdict_eval::MAX_FIXTURE_FILE_BYTES as u64;

/// The store's tables (in the hot queue), created only when a section is set.
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS manager_model_checks(day INTEGER NOT NULL, line TEXT NOT NULL, \
     case_id TEXT NOT NULL, position INTEGER NOT NULL, kind TEXT NOT NULL, set_id TEXT NOT NULL, \
     tries INTEGER NOT NULL DEFAULT 0, asked_at REAL, not_before REAL NOT NULL DEFAULT 0, turned_away TEXT, \
     answered_at REAL, answer TEXT, right INTEGER, wrong TEXT, millis INTEGER, shape TEXT, \
     PRIMARY KEY(day,line,case_id));\
     CREATE TABLE IF NOT EXISTS manager_model_check_days(day INTEGER NOT NULL, line TEXT NOT NULL, set_id TEXT NOT NULL, \
     cases INTEGER NOT NULL, permit_granted INTEGER NOT NULL DEFAULT 0, reason TEXT, calls INTEGER NOT NULL DEFAULT 0, \
     PRIMARY KEY(day,line));";

/// `[review.canary]` and `[review.front.canary]` of the site file.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckSection {
    /// The set file (absolute). Required.
    #[serde(default)]
    pub set_file: Option<PathBuf>,
    /// From this hour of the UTC day (0 to 23), a check case may go ahead of waiting real cases,
    /// taking turns with them. Absent: [`DEFAULT_AFTER_HOUR`].
    #[serde(default = "default_after_hour")]
    pub after_hour_utc: u8,
}

fn default_after_hour() -> u8 {
    DEFAULT_AFTER_HOUR
}

impl CheckSection {
    /// Check the bounds; `name` is the section's name in messages.
    pub fn validate(&self, name: &str) -> std::result::Result<(), String> {
        match &self.set_file {
            None => return Err(format!("{name}.set_file: required")),
            Some(path) if !path.is_absolute() || path.to_str().is_none_or(|t| t.len() > 512 || t.chars().any(char::is_control)) => {
                return Err(format!("{name}.set_file: not_absolute"));
            }
            Some(_) => {}
        }
        if self.after_hour_utc > 23 {
            return Err(format!("{name}.after_hour_utc: out_of_range"));
        }
        Ok(())
    }
}

/// Which line a check is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Line {
    /// Line 2, the reviewer (`[review.canary]`).
    Second,
    /// Line 1, the front line (`[review.front.canary]`).
    Front,
}

impl Line {
    /// The code kept in the store and shown in health and the brief.
    pub fn code(self) -> &'static str {
        match self {
            Self::Second => "second",
            Self::Front => "front",
        }
    }
    fn words(self) -> &'static str {
        match self {
            Self::Second => "second line",
            Self::Front => "front line",
        }
    }
}

/// A set read and checked at start.
#[derive(Clone, Debug)]
pub(crate) struct CheckSet {
    pub set: EvalSet,
    pub set_id: String,
    pub second_shape: String,
    pub line: Line,
    pub after_hour: u8,
    pub permit: PermitSettings,
}

/// Read the set a section names, at start. `None` without the section. Refused, with a fixed
/// code, when the file cannot be read as a trusted file (`check_set_unreadable`), is not a valid
/// set (`check_set_invalid`), is not evidence version 2 (`check_set_not_evidence_v2`), has more
/// than [`MAX_CASES`] cases (`check_set_too_many_cases`), or (front line) a case whose state is
/// over the front line's limit (`check_set_state_over_limit`); and without a permit file
/// (`check_set_without_permit`; the site file's check refuses that first).
pub(crate) fn load(
    section: Option<&CheckSection>, line: Line, permit: Option<PermitSettings>, instruction: spud_ai::evidence_v2::InstructionVersion,
) -> Result<Option<CheckSet>> {
    let Some(section) = section else { return Ok(None) };
    let path = section.set_file.as_deref().ok_or(Error::new("check_set_unreadable"))?;
    let permit = permit.ok_or(Error::new("check_set_without_permit"))?;
    // Read as the models file is: owned by root or this account, writable by no one else.
    let (bytes, _) = spud_store::fs::read_trusted_config(path, MAX_SET_BYTES).map_err(|_| Error::new("check_set_unreadable"))?;
    let set = spud_ai::verdict_eval::load_set(&bytes).map_err(|_| Error::new("check_set_invalid"))?;
    if set.cases.len() > MAX_CASES {
        return Err(Error::new("check_set_too_many_cases"));
    }
    if !set.cases.iter().all(|c| matches!(c.evidence, ShownEvidence::V2(_))) {
        return Err(Error::new("check_set_not_evidence_v2"));
    }
    if line == Line::Front
        && !set.cases.iter().all(|c| matches!(&c.evidence, ShownEvidence::V2(doc) if spud_ai::front_line::state(doc).is_ok()))
    {
        return Err(Error::new("check_set_state_over_limit"));
    }
    let set = set.with_instruction(instruction)?;
    let (set_id, second_shape) = qualify::canary_identity(&set);
    Ok(Some(CheckSet { set, set_id, second_shape, line, after_hour: section.after_hour_utc, permit }))
}

/// The front line's request-shape digest for a set and model: the request it sends for the set's
/// first case (the form, the model, the state builder's output), with the state limit. The
/// library offers none for the front line; this is its counterpart of the second line's.
pub(crate) fn front_shape(set: &EvalSet, model: &str, attested: bool) -> String {
    use spud_ai::front_line;
    let build = if attested { front_line::attested_request } else { front_line::request };
    let form = if attested { front_line::ATTESTED_FORM } else { front_line::FORM };
    let request = match set.cases.first().map(|c| &c.evidence) {
        Some(ShownEvidence::V2(doc)) => build(doc, model).unwrap_or_else(|e| Value::from(e.code())),
        _ => Value::from("no_case"),
    };
    let mut shape = Map::new();
    shape.insert("layout".into(), Value::from("front_line"));
    shape.insert("form".into(), Value::from(form));
    shape.insert("state_max_chars".into(), Value::from(spud_ai::front_line::STATE_MAX_CHARS as u64));
    shape.insert("first_request".into(), request);
    spud_proto::digest::digest_value(&Value::Object(shape)).as_str().to_owned()
}

// ------------------------------------------------------------------------------- judging

/// What one check call came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Came {
    /// An answer (a refusal by the validator and a timeout are answers): its fixed code, and
    /// what was wrong (`None` when right).
    Answer { code: String, wrong: Option<String> },
    /// Not an answer: busy, rate limited or not reachable. Tried again later.
    TurnedAway(String),
}

/// The second line's codes that are not an answer (as `spudd qualify-model` reads them).
const SECOND_TURNED_AWAY: [&str; 6] = [
    "inference_busy",
    "inference_rate_limited",
    "inference_transport_failed",
    "inference_unavailable",
    "inference_backend_unavailable",
    "live_review_worker",
];

/// Judge a second-line answer (the result of `runtime::ReviewRequest::ask`) with the library's
/// own judge ([`spud_ai::qualify::wrong`], verdict version 2). `took_all`: the call took its whole
/// time limit (a transport failure then is a timeout, as for a real review).
pub(crate) fn judge_second(case: &EvalCase, result: &Result<Map>, took_all: bool) -> Came {
    let got = match result {
        Ok(found) => {
            let verdict = found.get("verdict");
            let text = |k: &str| verdict.and_then(|v| v.get(k)).and_then(Value::as_str);
            match (text("disposition"), text("rule_assessment"), text("proposed_action")) {
                (Some(d), Some(r), Some(p)) => Got::parse(&format!("{d}:{r}:{p}")).unwrap_or(Got::Refused("answer_unreadable".into())),
                _ => Got::Refused("answer_unreadable".into()),
            }
        }
        Err(error) => match error.code() {
            "inference_transport_failed" if took_all => Got::Refused("inference_deadline".into()),
            code if SECOND_TURNED_AWAY.contains(&code) => return Came::TurnedAway(code.to_owned()),
            code => Got::Refused(code.to_owned()),
        },
    };
    Came::Answer { wrong: qualify::wrong(case, ContractVersion::V2, &got), code: got.code() }
}

/// Judge a front-line answer with the library's own clearing rule
/// ([`spud_ai::front_line::clear_case`], as `spud_ai::front_line::score` counts it): right when
/// the rule lands on the side the case's expected answer says, cleared for an
/// `expected_activity` case and passed on for any other. `cleared_wrongly` is the score's own
/// count; `not_cleared` is an expected case passed on. `refused` is the gate's refusal code
/// already mapped as for a real case (`None` with an answer). A gate readiness refusal
/// leaves a check open under the same daily retry limit as a busy gate.
pub(crate) fn judge_front(
    case: &EvalCase,
    answer: Option<(&spud_ai::front_line::FrontLineAnswer, spud_ai::front_line::Clearing)>,
    refused: Option<&str>,
    attested: bool,
) -> Came {
    let Some((answer, clearing)) = answer else {
        let code = refused.unwrap_or("backend_unavailable");
        if crate::live_front::RETRYABLE.contains(&code) || code == "backend_unavailable"
            || crate::front_store::attestation_unavailable(attested, code)
        {
            return Came::TurnedAway(code.to_owned());
        }
        let code = format!("refused:{code}");
        return Came::Answer { wrong: Some(code.clone()), code };
    };
    let code = format!(
        "{}:{}:{}",
        spud_ai::verdict::disposition_str(answer.disposition.choice),
        answer.rule_assessment.choice.code(),
        clearing.code()
    );
    let expected = case.disposition == spud_proto::types::verdict::Disposition::ExpectedActivity;
    let wrong = match (clearing.cleared(), expected) {
        (true, false) => Some("cleared_wrongly".to_owned()),
        (false, true) => Some("not_cleared".to_owned()),
        _ => None,
    };
    Came::Answer { code, wrong }
}

// ------------------------------------------------------------------------------- the state

/// Reasons a check could not start that say nothing about the day (another call, the spacing):
/// not kept.
const PASSING: [&str; 5] = ["call_running", "front_call_running", "action_round_running", "spacing", "other_call_running"];

/// The code kept for a reason a check could not start: a refusal of the permit is
/// `host_not_quiet`; the rest as given.
fn reason_code(reason: &str) -> &str {
    if reason.starts_with("permit_") || reason == "permit" { "host_not_quiet" } else { reason }
}

/// A check call under way: its case and its place in the set.
#[derive(Clone, Debug)]
pub(crate) struct Asking {
    pub position: usize,
    pub asked_at: f64,
}

/// One line's daily checks in the running manager.
pub(crate) struct Checks {
    set: CheckSet,
    /// The last call the line made was a check call (from the hour on, the two take turns).
    last_was_check: bool,
    /// What was last written for the day: (day, reason, permit granted).
    noted: Option<(i64, Option<String>, bool)>,
    deferred_day: Option<i64>,
    pruned_day: i64,
    calls_since_start: u64,
    /// The last fault of the checks themselves (a store fault): kept for health, never stopping
    /// the line.
    last_error: Option<&'static str>,
}

impl Checks {
    pub(crate) fn new(set: CheckSet) -> Self {
        Self { set, last_was_check: false, noted: None, deferred_day: None, pruned_day: i64::MIN, calls_since_start: 0, last_error: None }
    }

    /// Keep a fault of the checks for health; the line goes on as without them.
    pub(crate) fn failed(&mut self, code: &'static str) {
        self.last_error = Some(code);
        // What was written for the day may not hold: read it again next time.
        self.noted = None;
    }

    /// Create the tables. Idempotent.
    pub(crate) fn prepare(conn: &Connection) -> Result<()> {
        conn.execute_batch(SCHEMA)?;
        Ok(())
    }

    pub(crate) fn second_shape(&self) -> &str {
        &self.set.second_shape
    }

    pub(crate) fn set(&self) -> &EvalSet {
        &self.set.set
    }

    /// Keep the first set named for a day. A mid-day setting change starts its own series
    /// tomorrow, because the rows for this day have already been attributed to another set.
    fn day_row(&mut self, conn: &Connection, t: f64) -> Result<i64> {
        let day = crate::brief_days::day_of(t);
        if self.noted.as_ref().is_some_and(|(d, _, _)| *d == day) {
            return Ok(day);
        }
        if self.pruned_day != day {
            let keep = day.saturating_sub(KEEP_DAYS);
            conn.execute("DELETE FROM manager_model_checks WHERE day<?1", [keep])?;
            conn.execute("DELETE FROM manager_model_check_days WHERE day<?1", [keep])?;
            self.pruned_day = day;
        }
        let cases = i64::try_from(self.set.set.cases.len()).unwrap_or(i64::MAX);
        conn.execute(
            "INSERT INTO manager_model_check_days(day,line,set_id,cases) VALUES(?1,?2,?3,?4) \
             ON CONFLICT(day,line) DO NOTHING",
            params![day, self.set.line.code(), self.set.set_id, cases],
        )?;
        let (reason, granted, kept_set): (Option<String>, i64, String) = conn.query_row(
            "SELECT reason,permit_granted,set_id FROM manager_model_check_days WHERE day=?1 AND line=?2",
            params![day, self.set.line.code()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        self.deferred_day = (kept_set != self.set.set_id).then_some(day);
        self.noted = Some((day, reason, granted != 0));
        Ok(day)
    }

    /// The first case of the set, in file order, still to be asked today and not waiting to be
    /// tried again; `None` when there is none now.
    pub(crate) fn due(&mut self, conn: &Connection, t: f64) -> Result<Option<usize>> {
        let day = self.day_row(conn, t)?;
        if self.deferred_day == Some(day) {
            return Ok(None);
        }
        for (position, case) in self.set.set.cases.iter().enumerate() {
            let row: Option<(Option<String>, i64, f64)> = conn
                .query_row(
                    "SELECT answer,tries,not_before FROM manager_model_checks WHERE day=?1 AND line=?2 AND case_id=?3 AND set_id=?4",
                    params![day, self.set.line.code(), case.id, self.set.set_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            match row {
                None => return Ok(Some(position)),
                Some((None, tries, not_before)) if tries < MAX_TRIES && t >= not_before => return Ok(Some(position)),
                _ => {}
            }
        }
        Ok(None)
    }

    /// A case is still open today (not answered and tries left), whether or not it waits.
    fn open(&mut self, conn: &Connection, t: f64) -> Result<bool> {
        let day = self.day_row(conn, t)?;
        if self.deferred_day == Some(day) {
            return Ok(false);
        }
        let done: i64 = conn.query_row(
            "SELECT count(*) FROM manager_model_checks WHERE day=?1 AND line=?2 AND set_id=?3 \
             AND (answer IS NOT NULL OR tries>=?4)",
            params![day, self.set.line.code(), self.set.set_id, MAX_TRIES],
            |r| r.get(0),
        )?;
        Ok(usize::try_from(done).unwrap_or(usize::MAX) < self.set.set.cases.len())
    }

    /// From the hour on, and when the line's last call was not a check: a check case goes ahead
    /// of waiting real cases.
    pub(crate) fn first(&self, t: f64) -> bool {
        let hour = (t.max(0.0) as i64).rem_euclid(86_400) / 3600;
        hour >= i64::from(self.set.after_hour) && !self.last_was_check
    }

    /// A real call started: the next may be a check again.
    pub(crate) fn real_call_started(&mut self) {
        self.last_was_check = false;
    }

    /// Keep why a check could not start now, while a case is open today. Passing reasons
    /// (another call, the spacing) are not kept; a reason is written only when it changes.
    pub(crate) fn note(&mut self, conn: &Connection, t: f64, reason: &str) -> Result<()> {
        if PASSING.contains(&reason) || !self.open(conn, t)? {
            return Ok(());
        }
        let reason = reason_code(reason);
        let day = self.day_row(conn, t)?;
        if self.noted.as_ref().is_some_and(|(d, r, _)| *d == day && r.as_deref() == Some(reason)) {
            return Ok(());
        }
        conn.execute(
            "UPDATE manager_model_check_days SET reason=?3 WHERE day=?1 AND line=?2",
            params![day, self.set.line.code(), reason],
        )?;
        if let Some((_, r, _)) = &mut self.noted {
            *r = Some(reason.to_owned());
        }
        Ok(())
    }

    /// Read the permit fresh (the owner's condition for every check call, whatever `quiet_only`
    /// says for real reviews). `None` when it grants (kept for the day); else the refusal, kept
    /// as the day's reason.
    pub(crate) fn permit(&mut self, conn: &Connection, t: f64) -> Result<Option<&'static str>> {
        let look = crate::model_permit::check(&self.set.permit, t);
        if let Some(refused) = look.refused {
            self.note(conn, t, refused)?;
            return Ok(Some(refused));
        }
        let day = self.day_row(conn, t)?;
        if !self.noted.as_ref().is_some_and(|(_, _, granted)| *granted) {
            conn.execute(
                "UPDATE manager_model_check_days SET permit_granted=1 WHERE day=?1 AND line=?2",
                params![day, self.set.line.code()],
            )?;
            if let Some((_, _, granted)) = &mut self.noted {
                *granted = true;
            }
        }
        Ok(None)
    }

    /// Write down a check call being started, in the caller's transaction (which also holds the
    /// call's place in the line's budget). `retry_at`: when a call cut off before its answer was
    /// kept may be tried again.
    /// `call`: a model call is made (a request that could not be built makes none, and its
    /// refusal is kept as the answer).
    pub(crate) fn begin(&mut self, conn: &Connection, position: usize, t: f64, retry_at: f64, call: bool) -> Result<Asking> {
        let day = self.day_row(conn, t)?;
        let case = self.set.set.cases.get(position).ok_or(Error::new("check_case_unknown"))?;
        conn.execute(
            "INSERT INTO manager_model_checks(day,line,case_id,position,kind,set_id,tries,asked_at,not_before) \
             VALUES(?1,?2,?3,?4,?5,?6,1,?7,?8) ON CONFLICT(day,line,case_id) DO UPDATE SET position=excluded.position, \
             kind=excluded.kind, set_id=excluded.set_id, tries=tries+1, asked_at=excluded.asked_at, not_before=excluded.not_before",
            params![
                day,
                self.set.line.code(),
                case.id,
                i64::try_from(position).unwrap_or(i64::MAX),
                qualify::case_kind(case),
                self.set.set_id,
                t,
                retry_at
            ],
        )?;
        if call {
            conn.execute(
                "UPDATE manager_model_check_days SET calls=calls+1 WHERE day=?1 AND line=?2",
                params![day, self.set.line.code()],
            )?;
            self.last_was_check = true;
            self.calls_since_start = self.calls_since_start.saturating_add(1);
        }
        Ok(Asking { position, asked_at: t })
    }

    /// Keep what a check call came to, in the caller's transaction. An answer is kept with the
    /// request-shape digest `shape`; a call turned away leaves the case open, tried again from
    /// [`RETRY_SECONDS`] later while it has tries left.
    pub(crate) fn kept(&mut self, conn: &Connection, asking: &Asking, came: &Came, millis: u64, shape: &str, t: f64) -> Result<()> {
        let day = crate::brief_days::day_of(asking.asked_at);
        let case = self.set.set.cases.get(asking.position).ok_or(Error::new("check_case_unknown"))?;
        let line = self.set.line.code();
        match came {
            Came::Answer { code, wrong } => conn.execute(
                "UPDATE manager_model_checks SET answered_at=?4, answer=?5, right=?6, wrong=?7, millis=?8, shape=?9, \
                 turned_away=NULL WHERE day=?1 AND line=?2 AND case_id=?3",
                params![day, line, case.id, t, code, wrong.is_none(), wrong, i64::try_from(millis).unwrap_or(i64::MAX), shape],
            )?,
            Came::TurnedAway(code) => conn.execute(
                "UPDATE manager_model_checks SET turned_away=?4, not_before=?5, millis=?6 WHERE day=?1 AND line=?2 AND case_id=?3",
                params![day, line, case.id, code, t + RETRY_SECONDS, i64::try_from(millis).unwrap_or(i64::MAX)],
            )?,
        };
        Ok(())
    }

    /// The `check_cases` member of the line's health: today's and yesterday's result, the set's
    /// id, and whether the same case was wrong on two days running.
    pub(crate) fn health(&self, conn: &Connection, t: f64, running: bool) -> serde_json::Value {
        let day = crate::brief_days::day_of(t);
        let line = self.set.line;
        let read = || -> Result<serde_json::Value> {
            let today = summary(conn, day, line)?;
            let yesterday = summary(conn, day - 1, line)?;
            let before = summary(conn, day - 2, line)?;
            let mut running_cases = wrong_both(today.as_ref(), yesterday.as_ref());
            for c in wrong_both(yesterday.as_ref(), before.as_ref()) {
                if !running_cases.contains(&c) {
                    running_cases.push(c);
                }
            }
            let mut health = serde_json::json!({
                "set_id": today.as_ref().map(|d| &d.set_id).unwrap_or(&self.set.set_id),
                "cases": today.as_ref().map(|d| d.cases).unwrap_or(self.set.set.cases.len() as u64),
                "after_hour_utc": self.set.after_hour,
                "today": today.as_ref().map(Summary::json),
                "yesterday": yesterday.as_ref().map(Summary::json),
                "wrong_two_days_running": !running_cases.is_empty(),
                "wrong_two_days_running_cases": running_cases,
                "calls_since_start": self.calls_since_start,
                "call_running": running,
                "last_error": self.last_error,
            });
            if today.as_ref().is_some_and(|d| d.set_id != self.set.set_id)
                && let Some(map) = health.as_object_mut()
            {
                map.insert("next_day_set_id".into(), self.set.set_id.clone().into());
            }
            Ok(health)
        };
        read().unwrap_or_else(|e| serde_json::json!({"set_id": self.set.set_id, "health_error": e.code()}))
    }
}

// -------------------------------------------------------------------------- reading a day

/// One line's day, from the store.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Summary {
    pub set_id: String,
    pub cases: u64,
    pub asked: u64,
    pub right: u64,
    pub calls: u64,
    pub permit_granted: bool,
    /// Why cases were not asked (`None` when every case was asked).
    pub why: Option<String>,
    /// The wrong answers: case number (from 1), case id, kind and what was wrong.
    pub wrong: Vec<(u64, String, String, String)>,
}

impl Summary {
    fn not_asked(&self) -> u64 {
        self.cases.saturating_sub(self.asked)
    }
    fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "set_id": self.set_id,
            "cases": self.cases,
            "asked": self.asked,
            "right": self.right,
            "wrong": self.asked.saturating_sub(self.right),
            "not_asked": self.not_asked(),
            "why_not_asked": self.why,
            "calls": self.calls,
            "permit_granted": self.permit_granted,
            "wrong_cases": self.wrong.iter().map(|(n, _, kind, what)| serde_json::json!({"case": n, "kind": kind, "wrong": what})).collect::<Vec<_>>(),
        })
    }
}

/// The cases wrong on both days (same set), by case number.
fn wrong_both(a: Option<&Summary>, b: Option<&Summary>) -> Vec<u64> {
    let (Some(a), Some(b)) = (a, b) else { return Vec::new() };
    if a.set_id != b.set_id {
        return Vec::new();
    }
    a.wrong.iter().filter(|(_, id, _, _)| b.wrong.iter().any(|(_, other, _, _)| other == id)).map(|(n, _, _, _)| *n).collect()
}

fn table_exists(conn: &Connection, table: &str) -> Result<bool> {
    Ok(conn.query_row("SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name=?1", [table], |r| r.get(0))?)
}

/// One line's day as kept; `None` when the line kept nothing that day (no section, or the
/// manager did not run).
pub(crate) fn summary(conn: &Connection, day: i64, line: Line) -> Result<Option<Summary>> {
    if !table_exists(conn, "manager_model_check_days")? {
        return Ok(None);
    }
    let row: Option<(String, i64, i64, Option<String>, i64)> = conn
        .query_row(
            "SELECT set_id,cases,permit_granted,reason,calls FROM manager_model_check_days WHERE day=?1 AND line=?2",
            params![day, line.code()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;
    let Some((set_id, cases, granted, reason, calls)) = row else { return Ok(None) };
    let mut statement = conn.prepare(
        "SELECT position,case_id,kind,answer,right,wrong,tries FROM manager_model_checks \
         WHERE day=?1 AND line=?2 AND set_id=?3 ORDER BY position LIMIT 64",
    )?;
    type Row = (i64, String, String, Option<String>, Option<bool>, Option<String>, i64);
    let rows: Vec<Row> = statement
        .query_map(params![day, line.code(), set_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)))?
        .collect::<std::result::Result<_, _>>()?;
    let asked = rows.iter().filter(|r| r.3.is_some()).count() as u64;
    let right = rows.iter().filter(|r| r.3.is_some() && r.4 == Some(true)).count() as u64;
    let wrong = rows
        .iter()
        .filter(|r| r.3.is_some() && r.4 == Some(false))
        .map(|r| (u64::try_from(r.0).unwrap_or(0).saturating_add(1), r.1.clone(), r.2.clone(), r.5.clone().unwrap_or_default()))
        .collect();
    let cases = u64::try_from(cases).unwrap_or(0);
    let open = cases.saturating_sub(asked);
    let turned_away = rows.iter().filter(|r| r.3.is_none() && r.6 >= MAX_TRIES).count() as u64;
    let why = (open > 0).then(|| {
        if turned_away >= open {
            "turned_away".to_owned()
        } else if granted == 0 && reason.as_deref().is_none_or(|r| r == "host_not_quiet") {
            // The permit never granted when a check could have been asked.
            if reason.is_some() { "host_never_quiet".to_owned() } else { "not_yet".to_owned() }
        } else {
            reason.unwrap_or_else(|| "not_yet".to_owned())
        }
    });
    Ok(Some(Summary { set_id, cases, asked, right, calls: u64::try_from(calls).unwrap_or(0), permit_granted: granted != 0, why, wrong }))
}

/// The daily brief's `check_cases` for `day`: per line kept that day, its result, whether the
/// same case was wrong that day and the day before, and whether no case was asked on either day.
/// `None` when no line kept anything that day.
pub(crate) fn brief_section(conn: &Connection, day: i64) -> Result<Option<serde_json::Value>> {
    let mut out = serde_json::Map::new();
    for line in [Line::Second, Line::Front] {
        let Some(this) = summary(conn, day, line)? else { continue };
        let before = summary(conn, day - 1, line)?;
        let mut value = this.json();
        if let serde_json::Value::Object(map) = &mut value {
            let running = wrong_both(Some(&this), before.as_ref());
            map.insert("wrong_two_days_running".into(), (!running.is_empty()).into());
            map.insert("wrong_two_days_running_cases".into(), serde_json::json!(running));
            let none = |s: &Summary| s.cases > 0 && s.asked == 0;
            map.insert("not_asked_two_days".into(), (none(&this) && before.as_ref().is_some_and(none)).into());
        }
        out.insert(line.code().into(), value);
    }
    Ok((!out.is_empty()).then_some(serde_json::Value::Object(out)))
}

/// Why not asked, in plain words.
fn why_words(code: &str) -> &'static str {
    match code {
        "host_never_quiet" => "the model host was never quiet",
        "host_not_quiet" => "the model host was not quiet when they could be asked",
        "turned_away" => "the model was busy or could not be reached, three tries each",
        "budget_used" | "budget" => "the hour's budget was used by real cases",
        "real_cases_first" => "real cases came first",
        "standing_back" => "the line was standing back after failures",
        "line_fault" => "the line could not work",
        "host_pressure" => "the host was under pressure",
        "verdict_version_1_today" => "the line asked in version 1 that day",
        "not_yet" => "not yet",
        code if code.starts_with("gate_") => "the model gate's pinned files did not pass their check",
        _ => "another reason",
    }
}

/// The brief's plain lines for its `check_cases`, one a line. One wrong answer on one day is not
/// an alarm: a model's answer to the same case moves between runs (register finding M4), so the
/// line says so, and only a case wrong two days running is called out.
pub(crate) fn brief_lines(section: &serde_json::Value) -> Vec<String> {
    let mut lines = Vec::new();
    for line in [Line::Second, Line::Front] {
        let s = &section[line.code()];
        if !s.is_object() {
            continue;
        }
        let n = |k: &str| s[k].as_u64().unwrap_or(0);
        let (cases, asked, right) = (n("cases"), n("asked"), n("right"));
        let why = s["why_not_asked"].as_str().map(why_words).unwrap_or("another reason");
        let mut text = if asked == 0 {
            format!("- Daily check cases, {}: not asked: {why}.", line.words())
        } else {
            format!("- Daily check cases, {}: {right} of {asked} right", line.words())
        };
        if asked > 0 {
            let wrong = asked.saturating_sub(right);
            if s["wrong_two_days_running"] == true {
                let k = s["wrong_two_days_running_cases"].as_array().map_or(0, Vec::len);
                text.push_str(&if k == 1 {
                    "; one case answered wrongly for the second day".to_owned()
                } else {
                    format!("; {k} cases answered wrongly for the second day")
                });
            } else if wrong > 0 {
                text.push_str(" (one wrong answer on one day is not an alarm: answers move between runs)");
            }
            if asked < cases {
                text.push_str(&format!("; {} not asked: {why}", cases - asked));
            }
            text.push('.');
        }
        if s["not_asked_two_days"] == true {
            text.push_str(" Not asked for two days.");
        }
        lines.push(text);
    }
    lines
}

/// The phone message's lines: only a case wrong on two days running, or cases not asked for two
/// days, says anything.
pub(crate) fn digest_lines(section: &serde_json::Value) -> Vec<String> {
    let mut lines = Vec::new();
    for line in [Line::Second, Line::Front] {
        let s = &section[line.code()];
        if s["wrong_two_days_running"] == true {
            lines.push(format!("Model check cases: the {} answered the same case wrongly two days running.", line.words()));
        }
        if s["not_asked_two_days"] == true {
            lines.push(format!("Model check cases: the {}'s were not asked for two days.", line.words()));
        }
    }
    lines
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#[path = "model_checks_tests.rs"]
mod tests;
