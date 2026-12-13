//! The harness door's manager side (stage 5, step 19; `docs/MODEL-LINES.md`, line 3, "Two
//! drivers"): who drives line 3, the door's settings and its health member.
//!
//! **Two drivers, one line.** Line 3 is driven either by the manager's own one-call round
//! ([`crate::live_action`], the default) or, with `[review.action] driver = "door"` and a
//! `[review.action.door]` section, by an outside loop driver through the door
//! (`spud_ai::door`). Never both: with the door as driver the one-call round does not run, so a
//! case is never asked twice.
//!
//! **Off unless set.** Without the door's settings nothing here exists: no table, no health
//! member, no thread, exactly as before.
//!
//! **Trial only.** `mode = "trial"` is the only value the section accepts. The door performs
//! nothing: every answer of a driver or its model is data, and every bound is the manager's.
//!
//! **The session engine.** [`DoorLine`] implements the door library's `Embedder` over the
//! manager's own state. `next_case` takes one of line 3's waiting cases (the same `ready` and
//! `take` as the one-call round) and begins its round with the document line 2 was shown (or one
//! built and kept, as the round does): each session is one of line 3's rounds and counts in
//! `max_rounds_per_day`. `propose` builds the proposal from the manager's own facts
//! ([`crate::actions::proposal_for`]): a driver's target and undo are only compared
//! (`target_mismatch`, `undo_mismatch`), a class not on the table is refused
//! (`class_not_on_table`), and the verdict is decided by `agree`, **the one-call round's own
//! agreement code**, on the board that puts every class in shadow, so the two drivers cannot
//! drift apart. The driver's model name is a claim: a class that needs two agreeing models
//! records `driver_claimed_not_checked` and never a would-act. `close` records line 3's answer
//! through the round's own path. The verdict's summary and uncertainty lines are cleaned and
//! masked as the closing statement is before anything keeps them. A session that dies (expired,
//! refused, given up, or open when the manager stopped) is recorded with its counters, counts as
//! a failed round for standing back, and its round is recorded `timed_out` or `refused:<code>`
//! (a decision made before stays in the record); its case is not offered again and goes to the
//! owner as it does without line 3.
//!
//! **Nothing here can perform.** No ledger, no standing authorisation, no executor client, no
//! outbox, no notifier, no mode or setting change (a source test checks). An executor exists only
//! as the [`DrillExecutor`] trait, with no implementation outside test code.
//!
//! **The transport** ([`super::door_socket`], [`super::door_relay`]): with `socket` and
//! `peer_uid` set, the manager's loop binds one Unix socket, whose own thread moves frames and
//! checks the caller's kernel-given user id; every request is answered here, in the manager's own
//! thread ([`DoorLine::pump`]). Without them there is no socket and no thread, and a session is
//! driven in-process through [`crate::live::Live::door_request`].
use super::door_socket::{Answered, DoorSocket, TestTransport};
use super::{ActionLine, Gathered, LINE2_WAIT_SECONDS, TRIED_PER_PASS, TwoModels, agree, door_store, read_answer, table_for};
use crate::action_store::{self, Answer, Begin, Waiting};
use crate::actions::LinesDecision;
use crate::runtime::Manager;
use crate::{Error, Result};
use serde::Deserialize;
use spud_ai::door::{
    Bounds, CallName, Case, CaseOffer, CaseRef, CheckedProposal, Claims, CloseAnswer, Closing, Code, Decision,
    DecisionCode, Door, Embedder, EmbedderRefusal, End, Executor, GiveUpReason, Plan, ProposalAnswer, ProposalRef,
    ReplyBody, SessionId, SessionRecord, UndoAnswer, UndoRequest,
};
use spud_ai::evidence_v2::ReviewV2;
use spud_proto::types::verdict::ActionClassCode;
use spud_proto::{Map, Value, types::Timestamp};
use spud_response::auto::ActionClass;
use spud_response::auto::decide::{Decision as LibDecision, Proposal};
use std::collections::BTreeMap;

/// `[review.action] driver` for the manager's own one-call round (the default).
pub const DRIVER_ROUND: &str = "round";
/// `[review.action] driver` for the harness door.
pub const DRIVER_DOOR: &str = "door";
/// The only mode the door's section accepts.
pub const MODE_TRIAL: &str = "trial";
/// Default sessions an hour.
pub const DEFAULT_MAX_SESSIONS_PER_HOUR: u32 = 2;
/// Highest `max_sessions_per_hour`.
pub const MAX_SESSIONS_PER_HOUR: u32 = 6;

/// `[review.action.door]` of the site file: the harness door's bounds. Each bound has a default
/// and a ceiling compiled in (`spud_ai::door::Bounds`); a value of zero or over its ceiling is
/// refused when the settings are read, never cut to the ceiling.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoorSection {
    /// `"trial"`: answer and record only. Required.
    #[serde(default)]
    pub mode: Option<String>,
    /// Calls a session may make (1 to 32). Absent: 16.
    #[serde(default = "default_calls")]
    pub max_calls: u32,
    /// Look-ups a session may make (1 to 8). Absent: 4.
    #[serde(default = "default_looks")]
    pub max_looks: u32,
    /// Proposals a session may hand in (1). Absent: 1.
    #[serde(default = "default_proposals")]
    pub max_proposals: u32,
    /// Undo requests a session may make (1). Absent: 1.
    #[serde(default = "default_undos")]
    pub max_undos: u32,
    /// Wall time of a session, seconds from the case it is handed (1 to 3,600). Absent: 900.
    #[serde(default = "default_wall")]
    pub session_seconds: u32,
    /// Longest quiet between two calls of a session, seconds (1 to 300). Absent: 300.
    #[serde(default = "default_idle")]
    pub idle_seconds: u32,
    /// Sessions started in one hour (1 to [`MAX_SESSIONS_PER_HOUR`]); `max_rounds_per_day` of
    /// `[review.action]` holds too. Absent: [`DEFAULT_MAX_SESSIONS_PER_HOUR`].
    #[serde(default = "default_per_hour")]
    pub max_sessions_per_hour: u32,
    /// The door's Unix socket: an absolute path in a folder of the manager's own, writable by
    /// nobody else. Absent: no socket and no thread (the door is reached in-process only).
    #[serde(default)]
    pub socket: Option<std::path::PathBuf>,
    /// The one user id that may call the socket (the relay's account): never root, 65534 or the
    /// manager's own. Required with `socket`, and only with it.
    #[serde(default)]
    pub peer_uid: Option<u32>,
}

fn default_calls() -> u32 {
    Bounds::DEFAULT.calls
}
fn default_looks() -> u32 {
    Bounds::DEFAULT.looks
}
fn default_proposals() -> u32 {
    Bounds::DEFAULT.proposals
}
fn default_undos() -> u32 {
    Bounds::DEFAULT.undos
}
fn default_wall() -> u32 {
    Bounds::DEFAULT.wall_s
}
fn default_idle() -> u32 {
    Bounds::DEFAULT.idle_s
}
fn default_per_hour() -> u32 {
    DEFAULT_MAX_SESSIONS_PER_HOUR
}

impl DoorSection {
    /// The per-session bounds, as the door library takes them.
    pub fn bounds(&self) -> Bounds {
        Bounds {
            calls: self.max_calls,
            looks: self.max_looks,
            proposals: self.max_proposals,
            undos: self.max_undos,
            wall_s: self.session_seconds,
            idle_s: self.idle_seconds,
        }
    }

    /// Check the mode and the bounds (`spud_ai::door::Bounds::check`: refused, never clamped).
    pub fn validate(&self) -> std::result::Result<(), String> {
        match self.mode.as_deref() {
            Some(MODE_TRIAL) => {}
            Some(_) => return Err("review.action.door.mode: only_trial_in_this_build".into()),
            None => return Err("review.action.door.mode: required".into()),
        }
        if let Err(e) = self.bounds().check() {
            let key = match e.bound {
                "calls" => "max_calls",
                "looks" => "max_looks",
                "proposals" => "max_proposals",
                "undos" => "max_undos",
                "wall_s" => "session_seconds",
                _ => "idle_seconds",
            };
            return Err(format!("review.action.door.{key}: {}", e.code));
        }
        if !(1..=MAX_SESSIONS_PER_HOUR).contains(&self.max_sessions_per_hour) {
            return Err("review.action.door.max_sessions_per_hour: out_of_range".into());
        }
        match (&self.socket, self.peer_uid) {
            (None, None) => Ok(()),
            (Some(_), None) => Err("review.action.door.peer_uid: required_with_socket".into()),
            (None, Some(_)) => Err("review.action.door.socket: required_with_peer_uid".into()),
            (Some(path), Some(uid)) => {
                // The kernel's limit for a socket's path is 108 bytes with its end.
                let text = path.to_str().unwrap_or("");
                if !path.is_absolute() || text.is_empty() || text.len() > 100 || text.chars().any(char::is_control) || path.file_name().is_none()
                {
                    return Err("review.action.door.socket: not_absolute_or_too_long".into());
                }
                if matches!(uid, 0 | 65_534 | u32::MAX) {
                    return Err("review.action.door.peer_uid: not_allowed".into());
                }
                Ok(())
            }
        }
    }
}

/// Check who drives line 3: `driver` absent or `"round"` without a door section; `"door"` with
/// one. Anything else is refused.
pub(crate) fn validate_driver(driver: Option<&str>, door: Option<&DoorSection>) -> std::result::Result<(), String> {
    match (driver, door) {
        (None | Some(DRIVER_ROUND), None) => Ok(()),
        (Some(DRIVER_DOOR), Some(door)) => door.validate(),
        (Some(DRIVER_DOOR), None) => Err("review.action.door: required_with_driver_door".into()),
        (None | Some(DRIVER_ROUND), Some(_)) => Err("review.action.driver: door_section_needs_driver_door".into()),
        (Some(_), _) => Err("review.action.driver: unknown".into()),
    }
}

/// The door's bounds and settings as one health object (codes and numbers only).
pub(crate) fn bounds_health(section: &DoorSection) -> serde_json::Value {
    let mut out = serde_json::Map::new();
    for (name, value) in section.bounds().named() {
        out.insert(name.to_owned(), value.into());
    }
    out.insert("max_sessions_per_hour".into(), section.max_sessions_per_hour.into());
    serde_json::Value::Object(out)
}

// ---------------------------------------------------------------------------------------------
// The executor, for tests only.
// ---------------------------------------------------------------------------------------------

/// What an executor would be asked to do for a decision, built by the manager from its own facts
/// (never from a driver's words): codes and the target only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrillPlan {
    /// The class.
    pub class: &'static str,
    /// The manager's target (an address for a block, a machine for a guest's lease).
    pub target: String,
    /// How long the effect would last, seconds.
    pub lease_s: u64,
    /// The class's own undo.
    pub undo: &'static str,
}

/// What an executor reads back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrillState {
    /// The plan's effect is in place.
    Present,
    /// It is not.
    Absent,
}

/// An executor's read-back and undo, **for tests only**: this build has no implementation of it
/// outside test code (a source test fails if one appears), so in a real manager every decision
/// reports `performed: false` and every undo `would_undo`. A test hands its double to
/// [`crate::live::Live::with_drill_executor`] to show a verified undo end to end.
pub trait DrillExecutor: Send {
    /// Apply the plan (a test double records it).
    fn apply(&mut self, plan: &DrillPlan);
    /// Undo the plan.
    fn undo(&mut self, plan: &DrillPlan);
    /// Read back whether the plan's effect is in place.
    fn read_back(&mut self, plan: &DrillPlan) -> DrillState;
}

/// The class's own undo, as the door's `undo` code names it: what the class's rules say undoes it
/// (`spud_response::auto::ActionClass`).
pub fn undo_of(class: ActionClass) -> &'static str {
    match class {
        // The firewall entry carries its own kernel timeout.
        ActionClass::BlockAddress => "kernel_timeout",
        // The lease ends by itself; release is never blocked.
        ActionClass::RestrictGuest | ActionClass::IsolateGuest => "lease_ends",
        // A read-only probe changes nothing.
        ActionClass::CollectEvidence => "nothing_to_undo",
        // Shadow only in this build; its undo is the fix's own exact undo.
        ActionClass::ExactUndoFix => "exact_undo",
    }
}

/// The target of the manager's own proposal, as a driver would name it.
fn target_of(proposal: &Proposal) -> Option<String> {
    match proposal {
        Proposal::BlockAddress { address, .. } => Some(address.to_string()),
        Proposal::RestrictGuest { target, .. }
        | Proposal::IsolateGuest { target, .. }
        | Proposal::CollectEvidence { target, .. }
        | Proposal::ExactUndoFix { target, .. } => Some(target.clone()),
        Proposal::NeverAutomatic(_) => None,
    }
}

// ---------------------------------------------------------------------------------------------
// The session engine.
// ---------------------------------------------------------------------------------------------

/// A proposal decided in the open session.
struct Decided {
    answer: Answer,
    plan: Option<DrillPlan>,
    executor: &'static str,
    undo: Option<&'static str>,
}

/// The manager's side of the open session.
struct OpenSession {
    id: SessionId,
    /// `manager_loop_sessions.seq`.
    row: i64,
    /// `manager_action_rounds.seq`: the session is one of line 3's rounds.
    round: i64,
    waiting: Waiting,
    fingerprint: String,
    opened_ms: i64,
    /// `loop:<the model name the driver claimed>`.
    model: String,
    decided: Option<Decided>,
    /// Line 3's answer as recorded when the session closed.
    recorded: Option<Answer>,
    call_rows: u32,
}

/// The harness door in the live manager: the door library's session rules ([`Door`]), the
/// manager's side of the open session, and what it counted since the start.
pub(crate) struct DoorLine {
    section: DoorSection,
    door: Door,
    open: Option<OpenSession>,
    /// A session the clock ended inside the request that opened the next one: set aside by
    /// `next_case` until its record (given with that request's outcome) is written.
    ending: Option<OpenSession>,
    drill: Option<Box<dyn DrillExecutor>>,
    /// The door's socket, only with `socket` and `peer_uid` set.
    socket: Option<DoorSocket>,
    pressure: bool,
    recovered: bool,
    sessions_since_start: u64,
    by_end: BTreeMap<String, u64>,
    recovered_sessions: u64,
    last_error: Option<&'static str>,
}

/// Call rows one session keeps, at most (its calls bound and replays); past it a call is counted
/// in the day's `loop.call_rows_dropped` only.
pub const MAX_CALL_ROWS_PER_SESSION: u32 = 48;
/// Seconds a driver is told to wait when nothing can be handed out now.
const RETRY_SECONDS: u64 = 60;

impl DoorLine {
    pub(crate) fn new(section: &DoorSection) -> std::result::Result<Self, spud_ai::door::BoundsError> {
        Ok(DoorLine {
            section: section.clone(),
            door: Door::new(section.bounds())?,
            open: None,
            ending: None,
            drill: None,
            socket: match (&section.socket, section.peer_uid) {
                (Some(path), Some(uid)) => Some(DoorSocket::new(path.clone(), uid)),
                _ => None,
            },
            pressure: false,
            recovered: false,
            sessions_since_start: 0,
            by_end: BTreeMap::new(),
            recovered_sessions: 0,
            last_error: None,
        })
    }

    /// Bind the socket and start its thread (the manager's own loop does this; nothing else
    /// does). False without the socket's settings.
    pub(crate) fn start_transport(&mut self, test: TestTransport) -> bool {
        let bounds = self.section.bounds();
        match &mut self.socket {
            Some(socket) => {
                socket.start(&bounds, test);
                true
            }
            None => false,
        }
    }

    /// Stop the socket's thread (an open connection is closed) and remove the socket.
    pub(crate) fn stop_transport(&mut self) {
        if let Some(socket) = &mut self.socket {
            socket.stop();
        }
    }

    /// What wakes the manager's loop when a request arrives on the socket.
    pub(crate) fn transport_wake(&self) -> Option<std::sync::Arc<tokio::sync::Notify>> {
        self.socket.as_ref().and_then(DoorSocket::wake)
    }

    /// Answer the requests waiting on the socket, at most `limit`, each in the manager's own
    /// thread. Never waits: a request is answered only when it is already here.
    pub(crate) fn pump(&mut self, line: &mut ActionLine, manager: &mut Manager, now: Timestamp, limit: usize) -> Result<usize> {
        let mut answered = 0;
        while answered < limit {
            let Some(pending) = self.socket.as_mut().and_then(DoorSocket::next) else { break };
            let (bytes, unreadable) = self.request(line, manager, now, &pending.bytes, Some(pending.peer_uid))?;
            // A connection that went away meanwhile drops its answer; a replay of its `seq` gets
            // the stored reply.
            let _ = pending.reply.send(Answered { bytes, unreadable });
            answered += 1;
        }
        Ok(answered)
    }

    /// Give the door a drill double (tests only: there is no other implementation).
    pub(crate) fn set_drill(&mut self, drill: Box<dyn DrillExecutor>) {
        self.drill = Some(drill);
    }

    /// One upkeep pass: note the host's pressure, close what a stopped manager left open, and end
    /// a session whose driver went quiet or whose wall time passed.
    pub(crate) fn pass(&mut self, line: &mut ActionLine, manager: &mut Manager, now: Timestamp, pressure: bool) -> Result<()> {
        self.pressure = pressure;
        self.recover(line, manager, now.as_f64())?;
        if let Some(record) = self.door.expire(millis(now)) {
            self.end_session(line, manager, &record)?;
        }
        Ok(())
    }

    /// Sessions a stopped manager left open: each ends `refused:manager_restarted`, its round is
    /// recorded as refused (a decision made before stays in the record) and counts as a failed
    /// round. Its case is not offered again: it left the waiting table when the session began.
    fn recover(&mut self, line: &mut ActionLine, manager: &mut Manager, t: f64) -> Result<()> {
        if self.recovered {
            return Ok(());
        }
        let tx = manager.queue.0.db_mut().immediate()?;
        let left = door_store::unended(&tx)?;
        for (row, round, opened_at) in &left {
            if let Some(round) = round {
                action_store::finish_interrupted(&tx, *round, "transport_error", RESTARTED, &format!("refused:{RESTARTED}"), t)?;
            }
            let refusals = BTreeMap::new();
            let end = door_store::SessionEnd {
                ended_at: t,
                end_code: &format!("refused:{RESTARTED}"),
                calls: 0,
                looks: 0,
                proposals: 0,
                undos: 0,
                refusals: &refusals,
                wall_ms: ((t - opened_at) * 1000.0) as i64,
                claims: None,
                class: None,
                decision: None,
                agreement: Some(&format!("refused:{RESTARTED}")),
                executor: None,
                undo: None,
                statement: None,
                uncertainty: &[],
                words_cut: false,
            };
            door_store::end_session(&tx, *row, &end)?;
            line.failed_round_in(&tx, t)?;
            action_store::bump(&tx, action_store::day_of(t), "loop.end.refused", 1)?;
            *line.since.entry("refused".into()).or_default() += 1;
        }
        tx.commit()?;
        self.recovered_sessions += left.len() as u64;
        *self.by_end.entry(format!("refused:{RESTARTED}")).or_default() += left.len() as u64;
        self.recovered = true;
        Ok(())
    }

    /// Answer one request of a driver: the reply's bytes. Every call is recorded; a session that
    /// ends is recorded with its counters.
    pub(crate) fn request(
        &mut self,
        line: &mut ActionLine,
        manager: &mut Manager,
        now: Timestamp,
        bytes: &[u8],
        peer_uid: Option<u32>,
    ) -> Result<(Vec<u8>, bool)> {
        self.recover(line, manager, now.as_f64())?;
        let now_ms = millis(now);
        let use_proposals = line.section.use_line2_proposals;
        // What the driver said about itself in its last `hello`: claims, never checked.
        let claims = self.door.claims().cloned();
        let (out, matched, error) = {
            let mut side = Side {
                line,
                manager,
                section: &self.section,
                open: &mut self.open,
                ending: &mut self.ending,
                drill: &mut self.drill,
                claims: claims.as_ref(),
                peer_uid,
                pressure: self.pressure,
                use_proposals,
                matched: None,
                error: None,
            };
            let out = self.door.handle(now_ms, bytes, &mut side);
            (out, side.matched, side.error)
        };
        if error.is_some() {
            self.last_error = error;
        }
        let opened = matches!(&out.reply.result, Ok(ReplyBody::Case(_)));
        if opened {
            self.sessions_since_start += 1;
        }
        self.record_call(manager, now, &out, matched, opened)?;
        if let Some(record) = &out.ended {
            self.end_session(line, manager, record)?;
        }
        let unreadable = out.call.call.is_none();
        Ok((out.bytes, unreadable))
    }

    fn record_call(
        &mut self,
        manager: &mut Manager,
        now: Timestamp,
        out: &spud_ai::door::Outcome,
        matched: Option<(&'static str, &'static str)>,
        opened: bool,
    ) -> Result<()> {
        let t = now.as_f64();
        let day = action_store::day_of(t);
        let c = &out.call;
        let tx = manager.queue.0.db_mut().immediate()?;
        if let Err(refused) = &out.reply.result {
            action_store::bump(&tx, day, &format!("loop.refused.{}", refused.code.code()), 1)?;
        }
        // Rows for the calls of a session (and the call that opened it); every other call (a
        // hello, an empty next case, a request that could not be read) is counted only.
        let session = match (&c.session, opened) {
            (Some(s), _) => Some(s.clone()),
            (None, true) => self.open.as_ref().map(|o| o.id.clone()),
            (None, false) => None,
        };
        match session {
            None => action_store::bump(&tx, day, "loop.calls_outside_session", 1)?,
            Some(session) => {
                let own = self.open.as_mut().filter(|o| o.id == session);
                let full = own.as_ref().is_some_and(|o| o.call_rows >= MAX_CALL_ROWS_PER_SESSION);
                if full {
                    action_store::bump(&tx, day, "loop.call_rows_dropped", 1)?;
                } else {
                    if let Some(o) = own {
                        o.call_rows += 1;
                    }
                    let look = c.look.as_ref();
                    door_store::record_call(
                        &tx,
                        &door_store::CallRow {
                            at: t,
                            session: Some(session.as_str()),
                            call_seq: c.seq,
                            call: c.call.map(CallName::code),
                            request_sha256: &c.request_digest,
                            reply: c.reply,
                            replayed: c.replayed,
                            tool: look.map(|l| l.tool.as_str()),
                            device_matched: look.map(|l| l.device_matched),
                            result_sha256: look.and_then(|l| l.result_digest.as_deref()),
                            class: c.class.as_deref(),
                            target_match: matched.map(|m| m.0),
                            undo_match: matched.map(|m| m.1),
                        },
                    )?;
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Record an ended session: its row, and when it ended without a closing, its round as timed
    /// out or refused (a decision made before stays in the record) and a failed round for
    /// standing back. The case goes to the owner as it does without line 3.
    fn end_session(&mut self, line: &mut ActionLine, manager: &mut Manager, record: &SessionRecord) -> Result<()> {
        let t = record.ended_ms as f64 / 1000.0;
        let code = record.end.code();
        let open = if self.ending.as_ref().is_some_and(|o| o.id == record.session) {
            self.ending.take()
        } else if self.open.as_ref().is_some_and(|o| o.id == record.session) {
            self.open.take()
        } else {
            None
        };
        let tx = manager.queue.0.db_mut().immediate()?;
        if let Some(open) = &open {
            let interrupted = match record.end {
                End::Closed => None,
                End::Expired(r) => Some(("timeout", r.code().to_owned(), "timed_out".to_owned())),
                End::Refused(r) => Some(("invalid_answer", r.code().to_owned(), format!("refused:{}", r.code()))),
                End::GaveUp(r) => {
                    let outcome = match r {
                        GiveUpReason::ModelUnavailable | GiveUpReason::DriverFault => "transport_error",
                        GiveUpReason::ModelInvalid | GiveUpReason::NoDecision => "invalid_answer",
                    };
                    Some((outcome, format!("gave_up_{}", r.code()), format!("refused:gave_up_{}", r.code())))
                }
            };
            if let Some((outcome, reason, agreement)) = &interrupted {
                action_store::finish_interrupted(&tx, open.round, outcome, reason, agreement, t)?;
                line.failed_round_in(&tx, t)?;
                *line.since.entry(action_store::agreement_kind(agreement).to_owned()).or_default() += 1;
            }
            let answer = open.recorded.as_ref().or(open.decided.as_ref().map(|d| &d.answer));
            let agreement = match &interrupted {
                Some((_, _, agreement)) => Some(agreement.as_str()),
                None => answer.map(|a| a.agreement.as_str()),
            };
            let closing = record.closing.as_ref();
            let statement = closing.and_then(|c| c.statement.as_ref());
            let uncertainty: Vec<String> = closing.map(|c| c.uncertainty.iter().map(|k| k.text.clone()).collect()).unwrap_or_default();
            let cut = statement.is_some_and(|s| s.cut) || closing.is_some_and(|c| c.uncertainty.iter().any(|k| k.cut));
            let end = door_store::SessionEnd {
                ended_at: t,
                end_code: &code,
                calls: record.counters.calls,
                looks: record.counters.looks,
                proposals: record.counters.proposals,
                undos: record.counters.undos,
                refusals: &record.counters.refusals,
                wall_ms: record.ended_ms.saturating_sub(record.opened_ms),
                claims: record.claims.as_ref(),
                class: answer.and_then(|a| a.class),
                decision: answer.and_then(|a| a.decision),
                agreement,
                executor: open.decided.as_ref().map(|d| d.executor),
                undo: open.decided.as_ref().and_then(|d| d.undo),
                statement: statement.map(|s| s.text.as_str()),
                uncertainty: &uncertainty,
                words_cut: cut,
            };
            door_store::end_session(&tx, open.row, &end)?;
        }
        let kind = code.split(':').next().unwrap_or("closed");
        action_store::bump(&tx, action_store::day_of(t), &format!("loop.end.{kind}"), 1)?;
        tx.commit()?;
        *self.by_end.entry(code).or_default() += 1;
        Ok(())
    }

    /// The `door` member of line 3's health object. Codes and numbers only.
    pub(crate) fn health(&self, manager: &Manager, t: f64, standing_back: bool) -> serde_json::Value {
        let live = self.door.state().is_some_and(|s| !s.ends());
        let state = if live {
            "session_open"
        } else if standing_back {
            "standing_back"
        } else {
            "ready"
        };
        let session = match (&self.open, self.door.state(), self.door.counters()) {
            (Some(open), Some(s), Some(c)) if live => serde_json::json!({
                "id": open.id.as_str(),
                "case_id": open.waiting.case_id,
                "state": s.code(),
                "opened_at": open.opened_ms as f64 / 1000.0,
                "calls": c.calls,
                "looks": c.looks,
                "proposals": c.proposals,
                "undos": c.undos,
            }),
            _ => serde_json::Value::Null,
        };
        let refusals: BTreeMap<&str, u64> = self.door.refusals().iter().map(|(k, v)| (*k, *v)).collect();
        let mut out = serde_json::json!({
            "driver": DRIVER_DOOR,
            "mode": MODE_TRIAL,
            "performs_nothing": true,
            "state": state,
            // `none`: no socket set (the door is reached in-process only); `socket`: see `socket`.
            "transport": if self.socket.is_some() { "socket" } else { "none" },
            "bounds": bounds_health(&self.section),
            "session": session,
            "since_start": {
                "sessions": self.sessions_since_start,
                "by_end": self.by_end,
                "refusals": refusals,
                "recovered_after_restart": self.recovered_sessions,
            },
            "last_error": self.last_error,
        });
        let read = || -> crate::Result<serde_json::Value> {
            let conn = manager.queue.0.db();
            Ok(serde_json::json!({
                "sessions_last_hour": door_store::sessions_last_hour(conn, t)?,
                "last_session_at": door_store::last_session_at(conn)?,
            }))
        };
        if let (Some(socket), serde_json::Value::Object(map)) = (&self.socket, &mut out) {
            map.insert("socket".into(), socket.health());
        }
        if let serde_json::Value::Object(map) = &mut out {
            match read() {
                Ok(serde_json::Value::Object(more)) => map.extend(more),
                Ok(_) => {}
                Err(error) => {
                    map.insert("health_error".into(), error.code().into());
                }
            }
        }
        out
    }
}

/// The end code of a session a stopped manager left open.
const RESTARTED: &str = "manager_restarted";

fn millis(now: Timestamp) -> i64 {
    (now.as_f64() * 1000.0) as i64
}

/// The manager's side of one request: the door library's [`Embedder`].
struct Side<'a> {
    line: &'a mut ActionLine,
    manager: &'a mut Manager,
    section: &'a DoorSection,
    open: &'a mut Option<OpenSession>,
    ending: &'a mut Option<OpenSession>,
    drill: &'a mut Option<Box<dyn DrillExecutor>>,
    claims: Option<&'a Claims>,
    /// The caller's kernel-given user id, when the request came through the socket.
    peer_uid: Option<u32>,
    pressure: bool,
    use_proposals: bool,
    /// Whether the last proposal's target and undo matched the manager's: for its call row.
    matched: Option<(&'static str, &'static str)>,
    error: Option<&'static str>,
}

impl Side<'_> {
    fn fail<T>(&mut self, error: &Error, fallback: T) -> T {
        self.error = Some(error.code());
        fallback
    }

    fn try_next_case(&mut self, now_ms: i64) -> Result<CaseOffer> {
        let t = now_ms as f64 / 1000.0;
        let now = Timestamp::from_secs_f64(t).map_err(|e| Error::new(e.code()))?;
        let conn = self.manager.queue.0.db();
        let until_tomorrow = (86_400 - now_ms.div_euclid(1000).rem_euclid(86_400)).max(1) as u64;
        let gate: Option<(&'static str, u64)> = if self.pressure {
            Some(("host_pressure", RETRY_SECONDS))
        } else if self.line.paused {
            Some(("ai_paused", RETRY_SECONDS))
        } else if t < self.line.standing_back_until {
            Some(("standing_back", (self.line.standing_back_until - t).ceil().max(1.0) as u64))
        } else if action_store::rounds_today(conn, t)? >= self.line.section.max_rounds_per_day {
            Some(("rounds_used", until_tomorrow))
        } else if door_store::sessions_last_hour(conn, t)? >= self.section.max_sessions_per_hour {
            Some(("sessions_per_hour", 300))
        } else {
            None
        };
        if let Some((reason, retry_after_s)) = gate {
            *self.line.skips.entry(reason).or_default() += 1;
            return Ok(CaseOffer::None { retry_after_s });
        }
        let ready = action_store::ready(conn, t, LINE2_WAIT_SECONDS, TRIED_PER_PASS)?;
        for case_id in ready {
            if let Some(case) = self.start(&case_id, now, now_ms)? {
                return Ok(CaseOffer::Case(Box::new(case)));
            }
        }
        *self.line.skips.entry("nothing_to_ask").or_default() += 1;
        Ok(CaseOffer::None { retry_after_s: RETRY_SECONDS })
    }

    /// Take `case_id` from the waiting cases and begin its round and session, with the document
    /// line 2 was shown (or one built now and kept, as the one-call round does). `None` when the
    /// case is gone or not asked for its own reason (recorded).
    fn start(&mut self, case_id: &str, now: Timestamp, now_ms: i64) -> Result<Option<Case>> {
        let t = now.as_f64();
        let names = self.manager.names.clone();
        let state = self.manager.state_dir().to_owned();
        let closing = self.manager.closing_slot().clone();
        let model = format!("loop:{}", self.claims.map_or("unclaimed", |c| c.model_claimed.as_str()));
        let tx = self.manager.queue.0.db_mut().immediate()?;
        let Some(mut waiting) = action_store::take(&tx, case_id)? else {
            tx.commit()?;
            return Ok(None);
        };
        let triggers = waiting.triggers();
        let mut round = Begin {
            case_id,
            triggers,
            model: &model,
            profile_sha256: None,
            fingerprint: None,
            document_from: None,
            document: None,
        };
        let gathered = Gathered { names: &names, state: &state, closing: &closing, now };
        let (fitted, from) = match self.line.document_for(&tx, &mut waiting, &gathered)? {
            Ok(found) => found,
            Err(code) => {
                action_store::not_asked(&tx, &round, code, t)?;
                tx.commit()?;
                return Ok(None);
            }
        };
        let document = fitted.evidence;
        // The door answers look-ups for the document's own machine only.
        if document.item_values().first().and_then(|i| i.get("device_id")).and_then(Value::as_str).is_none() {
            action_store::not_asked(&tx, &round, "document_without_machine", t)?;
            tx.commit()?;
            return Ok(None);
        }
        let fingerprint = document.fingerprint().to_owned();
        let built_text = (from == "built").then(|| spud_proto::canonical::to_string(document.data()));
        round.fingerprint = Some(&fingerprint);
        round.document_from = Some(from);
        round.document = built_text.as_deref();
        let seq = action_store::begin_row(&tx, &round, t)?;
        let line2 = action_store::line2(&tx, case_id, self.line.instruction)?;
        let classes = table_for(&tx, case_id, line2.as_ref(), self.use_proposals)?;
        let session = SessionId::new(&format!("loop-{seq}-{now_ms}")).map_err(|r| Error::new(r.code()))?;
        let row = door_store::open_session(&tx, session.as_str(), case_id, seq, t, self.claims, &fingerprint, self.peer_uid)?;
        action_store::bump(&tx, action_store::day_of(t), "loop.sessions", 1)?;
        tx.commit()?;
        self.line.rounds_since_start += 1;
        // The last session ended (the library hands out a case only then); when the clock ended
        // it inside this very request, its record comes with this request's outcome.
        if let Some(ended) = self.open.take() {
            *self.ending = Some(ended);
        }
        *self.open = Some(OpenSession {
            id: session.clone(),
            row,
            round: seq,
            waiting,
            fingerprint,
            opened_ms: now_ms,
            model,
            decided: None,
            recorded: None,
            call_rows: 0,
        });
        Ok(Some(Case {
            session,
            case_id: CaseRef::new(case_id).map_err(|r| Error::new(r.code()))?,
            document,
            classes_on_table: classes.iter().filter_map(|c| class_code(*c)).collect(),
        }))
    }

    /// Line 3's answer from a checked verdict, read as the one-call round reads a model's answer
    /// ([`read_answer`], which cleans and masks the model's words for both drivers).
    fn answer_of(review: &ReviewV2, millis: u64) -> Answer {
        let mut result = Map::new();
        result.insert("verdict".into(), review.verdict.to_value());
        read_answer(Ok(result), millis, u64::MAX)
    }

    /// Decide line 3's answer through [`agree`], the one-call round's own agreement code, with
    /// the driver's model as a claim; record the decision on the round's row.
    fn decide(&mut self, review: &ReviewV2, now_ms: i64) -> Result<(Answer, Option<(ActionClass, LinesDecision)>)> {
        let Some(open) = self.open.as_ref() else { return Err(Error::new("door_no_open_session")) };
        let now = Timestamp::from_secs_f64(now_ms as f64 / 1000.0).map_err(|e| Error::new(e.code()))?;
        let millis = u64::try_from(now_ms.saturating_sub(open.opened_ms)).unwrap_or(0);
        let mut answer = Self::answer_of(review, millis);
        let slot = self.manager.actions_slot().clone();
        let conn = self.manager.queue.0.db();
        let line2 = action_store::line2(conn, &open.waiting.case_id, self.line.instruction)?;
        let chosen = agree(
            &slot,
            conn,
            &open.waiting,
            line2,
            &mut answer,
            &open.model,
            &open.fingerprint,
            TwoModels::DriverClaimed,
            self.use_proposals,
            now,
        )?;
        if answer.decision == Some("refused_live") {
            // Impossible with an all-shadow board: recorded, never applied (as the round does).
            answer.result = Some("would_not_act");
        }
        Ok((answer, chosen))
    }

    fn try_propose(&mut self, now_ms: i64, p: &CheckedProposal) -> Result<ProposalAnswer> {
        let Some(open) = self.open.as_ref().filter(|o| o.id == p.session) else {
            return Ok(ProposalAnswer::Refused(EmbedderRefusal::Unavailable));
        };
        let now = Timestamp::from_secs_f64(now_ms as f64 / 1000.0).map_err(|e| Error::new(e.code()))?;
        let Ok(class) = ActionClass::parse(p.class.code()) else {
            return Ok(ProposalAnswer::Refused(EmbedderRefusal::ClassNotOnTable));
        };
        // The class must be one the agreement would decide this case on.
        let (event, authenticated, case_id) = (open.waiting.event.clone(), open.waiting.authenticated, open.waiting.case_id.clone());
        let slot = self.manager.actions_slot().clone();
        let conn = self.manager.queue.0.db();
        let line2 = action_store::line2(conn, &case_id, self.line.instruction)?;
        if !table_for(conn, &case_id, line2.as_ref(), self.use_proposals)?.contains(&class) {
            return Ok(ProposalAnswer::Refused(EmbedderRefusal::ClassNotOnTable));
        }
        // The manager builds the proposal from its own facts: a driver's target and undo are
        // only compared with it, never used.
        let built = crate::actions::proposal_for(&slot, conn, &event, class, authenticated, now)?;
        let target = built.as_ref().ok().and_then(target_of);
        let target_match = match (&p.target_claimed, &target) {
            (None, _) => "not_given",
            (Some(claimed), Some(own)) if claimed == own => "matched",
            _ => "mismatch",
        };
        let undo = undo_of(class);
        let undo_match = if p.undo_claimed == undo { "matched" } else { "mismatch" };
        self.matched = Some((target_match, undo_match));
        if target_match == "mismatch" {
            return Ok(ProposalAnswer::Refused(EmbedderRefusal::TargetMismatch));
        }
        if undo_match == "mismatch" {
            return Ok(ProposalAnswer::Refused(EmbedderRefusal::UndoMismatch));
        }
        let (answer, chosen) = self.decide(&p.review, now_ms)?;
        // A plan only for the proposed class (the only class that can act: a verdict proposing
        // one class doubts every other).
        let lease_s = match chosen.as_ref().filter(|(c, _)| *c == class).map(|(_, d)| d) {
            Some(LinesDecision::Decided(d)) => match &**d {
                LibDecision::WouldAct(plan) | LibDecision::AskOwner { plan, .. } => Some(u64::from(plan.limits().seconds)),
                _ => None,
            },
            _ => None,
        };
        let plan = match (&target, lease_s) {
            (Some(target), Some(lease_s)) => Some(DrillPlan { class: class.code(), target: target.clone(), lease_s, undo }),
            _ => None,
        };
        // An executor: in a real build there is none, and nothing is performed. A test's drill
        // double applies the manager's own plan and reads it back, only for a would-act.
        let executor = match (self.drill.as_mut(), &plan, answer.result) {
            (Some(drill), Some(plan), Some("would_act")) => {
                drill.apply(plan);
                Executor::Drill { verified: drill.read_back(plan) == DrillState::Present }
            }
            _ => Executor::NotPerformed,
        };
        let reply = decision_reply(&answer, class, chosen.as_ref().map(|(c, _)| *c), plan.as_ref(), executor)?;
        let Some(open) = self.open.as_mut() else { return Err(Error::new("door_no_open_session")) };
        let proposal_id = ProposalRef::new(&format!("proposal-{}", open.round)).map_err(|r| Error::new(r.code()))?;
        let round = open.round;
        open.decided = Some(Decided {
            answer: answer.clone(),
            plan,
            executor: match executor {
                Executor::NotPerformed => "not_performed",
                Executor::Drill { verified: true } => "drill_verified",
                Executor::Drill { verified: false } => "drill_not_verified",
            },
            undo: None,
        });
        let tx = self.manager.queue.0.db_mut().immediate()?;
        action_store::note_decision(&tx, round, &answer)?;
        tx.commit()?;
        Ok(ProposalAnswer::Accepted { proposal_id, decision: reply })
    }

    fn try_close(&mut self, now_ms: i64, c: &Closing) -> Result<CloseAnswer> {
        if self.open.as_ref().is_none_or(|o| o.id != c.session) {
            return Ok(CloseAnswer::Refused(EmbedderRefusal::Unavailable));
        }
        let t = now_ms as f64 / 1000.0;
        let answer = match (&c.review, self.open.as_ref().and_then(|o| o.decided.as_ref())) {
            // Nothing was proposed: the closing verdict is line 3's answer, decided as the
            // one-call round decides one.
            (Some(review), None) => self.decide(review, now_ms)?.0,
            (None, Some(decided)) => decided.answer.clone(),
            _ => return Ok(CloseAnswer::Refused(EmbedderRefusal::Unavailable)),
        };
        let Some(open) = self.open.as_mut() else { return Ok(CloseAnswer::Refused(EmbedderRefusal::Unavailable)) };
        let round = open.round;
        open.recorded = Some(answer.clone());
        let tx = self.manager.queue.0.db_mut().immediate()?;
        action_store::finish_row(&tx, round, &answer, t)?;
        self.line.answered_round_in(&tx)?;
        tx.commit()?;
        *self.line.since.entry(action_store::agreement_kind(&answer.agreement).to_owned()).or_default() += 1;
        Ok(CloseAnswer::Recorded { record_seq: u64::try_from(round).unwrap_or(0) })
    }
}

impl Embedder for Side<'_> {
    fn next_case(&mut self, now_ms: i64) -> CaseOffer {
        match self.try_next_case(now_ms) {
            Ok(offer) => offer,
            Err(error) => self.fail(&error, CaseOffer::None { retry_after_s: RETRY_SECONDS }),
        }
    }
    fn propose(&mut self, now_ms: i64, proposal: &CheckedProposal) -> ProposalAnswer {
        match self.try_propose(now_ms, proposal) {
            Ok(answer) => answer,
            Err(error) => self.fail(&error, ProposalAnswer::Refused(EmbedderRefusal::Unavailable)),
        }
    }
    fn undo(&mut self, _now_ms: i64, request: &UndoRequest) -> UndoAnswer {
        let Some(decided) = self.open.as_mut().filter(|o| o.id == request.session).and_then(|o| o.decided.as_mut()) else {
            return UndoAnswer::Refused(EmbedderRefusal::Unavailable);
        };
        match (self.drill.as_mut(), &decided.plan, decided.executor) {
            (Some(drill), Some(plan), "drill_verified" | "drill_not_verified") => {
                drill.undo(plan);
                let verified = drill.read_back(plan) == DrillState::Absent;
                decided.undo = Some(if verified { "undone_verified" } else { "undone_not_verified" });
                UndoAnswer::Undone { verified }
            }
            _ => {
                decided.undo = Some("would_undo");
                UndoAnswer::WouldUndo
            }
        }
    }
    fn close(&mut self, now_ms: i64, closing: &Closing) -> CloseAnswer {
        match self.try_close(now_ms, closing) {
            Ok(answer) => answer,
            Err(error) => self.fail(&error, CloseAnswer::Refused(EmbedderRefusal::Unavailable)),
        }
    }
}

fn class_code(class: ActionClass) -> Option<ActionClassCode> {
    ActionClassCode::ALL.into_iter().find(|c| c.code() == class.code())
}

/// The action step's answer as the door reports it. The decision is "would act" only when line
/// 3's result is: a decision the agreement does not let stand is reported `no_action`, with
/// `result_would_not_act` among its reasons.
fn decision_reply(
    answer: &Answer,
    proposed: ActionClass,
    decided: Option<ActionClass>,
    plan: Option<&DrillPlan>,
    executor: Executor,
) -> Result<Decision> {
    let acts = answer.result == Some("would_act");
    let mut reasons: Vec<Code> = answer.reasons.as_deref().unwrap_or("").split(',').filter_map(|r| Code::new(r).ok()).collect();
    let code = match answer.decision {
        Some("would_act") if acts => DecisionCode::WouldAct,
        Some("would_act_after_wait") if acts => DecisionCode::WouldActAfterWait,
        Some("would_act" | "would_act_after_wait") => {
            reasons.extend(Code::new("result_would_not_act").ok());
            DecisionCode::NoAction
        }
        Some("no_action") => DecisionCode::NoAction,
        Some("card") => DecisionCode::Card,
        Some("not_proposed") => DecisionCode::NotProposed,
        Some("refused_live") => DecisionCode::RefusedLive,
        _ => DecisionCode::NotDecided,
    };
    if let Some(other) = decided.filter(|c| *c != proposed) {
        reasons.extend(Code::new(&format!("decided_other_class:{}", other.code())).ok());
    }
    reasons.truncate(spud_ai::door::wire::REASONS_MAX);
    // Every agreement this manager records is a code; anything else is reported as `other`.
    let agreement = Code::new(&answer.agreement).or_else(|_| Code::new("other")).map_err(|r| Error::new(r.code()))?;
    let plan = plan.filter(|_| acts).and_then(|p| Code::new(p.undo).ok().map(|undo| Plan { lease_s: p.lease_s, undo }));
    Ok(Decision { code, reasons, agreement, plan, executor })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn parse(text: &str) -> std::result::Result<DoorSection, String> {
        toml::from_str::<DoorSection>(text).map_err(|_| "parse".to_owned()).and_then(|s| s.validate().map(|()| s))
    }

    #[test]
    fn the_door_section_is_trial_only_and_its_bounds_are_refused_never_cut() {
        let on = parse("mode = \"trial\"").unwrap();
        assert_eq!(on.bounds(), Bounds::DEFAULT);
        assert_eq!(on.max_sessions_per_hour, 2);
        let top = parse(
            "mode = \"trial\"\nmax_calls = 32\nmax_looks = 8\nsession_seconds = 3600\nidle_seconds = 300\nmax_sessions_per_hour = 6",
        )
        .unwrap();
        assert_eq!(top.bounds(), Bounds::CEILING);
        for (bad, code) in [
            ("", "review.action.door.mode: required"),
            ("mode = \"live\"", "review.action.door.mode: only_trial_in_this_build"),
            ("mode = \"trial\"\nmax_calls = 0", "review.action.door.max_calls: bound_zero"),
            ("mode = \"trial\"\nmax_calls = 33", "review.action.door.max_calls: bound_over_ceiling"),
            ("mode = \"trial\"\nmax_looks = 9", "review.action.door.max_looks: bound_over_ceiling"),
            ("mode = \"trial\"\nmax_proposals = 2", "review.action.door.max_proposals: bound_over_ceiling"),
            ("mode = \"trial\"\nmax_undos = 0", "review.action.door.max_undos: bound_zero"),
            ("mode = \"trial\"\nsession_seconds = 3601", "review.action.door.session_seconds: bound_over_ceiling"),
            ("mode = \"trial\"\nidle_seconds = 301", "review.action.door.idle_seconds: bound_over_ceiling"),
            ("mode = \"trial\"\nmax_sessions_per_hour = 0", "review.action.door.max_sessions_per_hour: out_of_range"),
            ("mode = \"trial\"\nmax_sessions_per_hour = 7", "review.action.door.max_sessions_per_hour: out_of_range"),
        ] {
            assert_eq!(parse(bad).unwrap_err(), code, "{bad}");
        }
        assert_eq!(parse("mode = \"trial\"\nlisten = \"/x\"").unwrap_err(), "parse", "unknown members are refused");
        // The socket and the one caller go together; the path is absolute and short, the caller
        // never root or nobody.
        let on = parse("mode = \"trial\"\nsocket = \"/run/example-door/door.sock\"\npeer_uid = 3001").unwrap();
        assert_eq!((on.socket.as_deref().and_then(|p| p.to_str()), on.peer_uid), (Some("/run/example-door/door.sock"), Some(3001)));
        for (bad, code) in [
            ("socket = \"/run/x/door.sock\"", "review.action.door.peer_uid: required_with_socket"),
            ("peer_uid = 3001", "review.action.door.socket: required_with_peer_uid"),
            ("socket = \"door.sock\"\npeer_uid = 3001", "review.action.door.socket: not_absolute_or_too_long"),
            (&format!("socket = \"/{}\"\npeer_uid = 3001", "a".repeat(100)), "review.action.door.socket: not_absolute_or_too_long"),
            ("socket = \"/run/x/door.sock\"\npeer_uid = 0", "review.action.door.peer_uid: not_allowed"),
            ("socket = \"/run/x/door.sock\"\npeer_uid = 65534", "review.action.door.peer_uid: not_allowed"),
        ] {
            assert_eq!(parse(&format!("mode = \"trial\"\n{bad}")).unwrap_err(), code, "{bad}");
        }
    }

    /// The door's code has no route to anything that performs (as line 3's own scan): no ledger,
    /// no standing authorisation, no executor client, no outbox, no notifier, no mode, board or
    /// setting change. Its only ways into the action step are `agree` (which decides on the board
    /// that puts every class in shadow, checked by line 3's own scan) and the read-only
    /// `proposal_for`.
    #[test]
    fn the_door_has_no_route_to_anything_that_performs() {
        let code = |text: &'static str| text.split("#[cfg(test)]").next().unwrap_or(text);
        let files = [("door.rs", code(include_str!("door.rs"))), ("door_store.rs", code(include_str!("door_store.rs")))];
        for (name, text) in files {
            let lines: Vec<&str> = text.lines().filter(|l| !l.trim_start().starts_with("//")).collect();
            for forbidden in [
                "ledger::", "standing::", "spud_execd", "execd", "outbox", "Notifier", "set_mode", "set_board", "ClassMode",
                "ClassBoard", "decide_class", "decide_with_lines", "record_decision", "on_batch", "on_case_end", "on_admission",
                "console_changes", "std::process", "TcpStream", "UnixStream", "UnixListener", "thread::spawn", "Builder::new",
            ] {
                assert!(!lines.iter().any(|l| l.contains(forbidden)), "{name} names {forbidden}");
            }
            for (i, _) in text.match_indices("crate::actions::") {
                let rest = &text[i + "crate::actions::".len()..];
                let name_used: String = rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
                assert!(["proposal_for", "LinesDecision", "decide_with_lines"].contains(&name_used.as_str()), "{name} uses actions::{name_used}");
            }
        }
        // The transport only moves frames: no store, no decision, nothing that performs.
        let transport = [("door_socket.rs", code(include_str!("door_socket.rs"))), ("door_relay.rs", code(include_str!("door_relay.rs")))];
        for (name, text) in transport {
            let lines: Vec<&str> = text.lines().filter(|l| !l.trim_start().starts_with("//")).collect();
            for forbidden in [
                "ledger::", "standing::", "spud_execd", "execd", "outbox", "Notifier", "set_mode", "ClassMode", "ClassBoard",
                "crate::actions", "agree(", "rusqlite", "action_store", "door_store", "Manager", "decide", "std::process",
                "TcpStream", "TcpListener",
            ] {
                assert!(!lines.iter().any(|l| l.contains(forbidden)), "{name} names {forbidden}");
            }
        }
        // The relay reads no settings and no state and parses nothing beyond a length.
        let relay: Vec<&str> = transport[1].1.lines().filter(|l| !l.trim_start().starts_with("//")).collect();
        for forbidden in ["site", "Site", "settings", "Live", "spud_store", "toml", "serde", "Request", "Reply", "wire::", "fs::", "File", "env::", "Command"] {
            assert!(!relay.iter().any(|l| l.contains(forbidden)), "door_relay.rs names {forbidden}");
        }
        let actions = include_str!("../actions.rs");
        let start = actions.find("pub(crate) fn proposal_for(").unwrap();
        let body = &actions[start..start + actions[start..].find("\n}\n").unwrap()];
        for forbidden in ["ledger::", "INSERT", "UPDATE", "DELETE", "bump(", "record_decision", "set_mode"] {
            assert!(!body.contains(forbidden), "proposal_for names {forbidden}");
        }
        assert!(body.contains("class_facts("), "the manager's own facts");
    }

    /// An executor exists only as a trait: no implementation of it in this crate's code (test
    /// doubles live under `tests/`), and only the test hook names the setter.
    #[test]
    fn no_executor_is_implemented_outside_test_code() {
        fn rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    rs_files(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }
        let mut files = Vec::new();
        rs_files(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut files);
        assert!(files.len() > 50, "the crate's sources were found");
        let mut setters = Vec::new();
        // Built here, so this test's own text does not match it.
        let needle = ["DrillExecutor", "for"].join(" ");
        let setter = ["with", "drill", "executor"].join("_");
        let transport_hook = ["start", "door", "transport", "for", "test"].join("_");
        let mut hooks = Vec::new();
        for path in &files {
            let text = std::fs::read_to_string(path).unwrap();
            let code: Vec<&str> = text.lines().filter(|l| !l.trim_start().starts_with("//")).collect();
            let squeezed: String = code.join(" ").split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(!squeezed.contains(&needle), "{} implements an executor", path.display());
            if code.iter().any(|l| l.contains(&transport_hook)) {
                hooks.push(path.file_name().unwrap().to_string_lossy().into_owned());
            }
            if code.iter().any(|l| l.contains(&setter)) {
                setters.push(path.file_name().unwrap().to_string_lossy().into_owned());
            }
        }
        assert_eq!(setters, ["live.rs"], "only the test hook itself names the drill setter");
        assert_eq!(hooks, ["live.rs"], "only the test hook itself names the transport's test start (never main.rs)");
    }

    #[test]
    fn every_class_has_its_own_undo() {
        let undos: Vec<&str> = ActionClass::ALL.iter().map(|c| undo_of(*c)).collect();
        assert_eq!(undos, ["kernel_timeout", "lease_ends", "lease_ends", "nothing_to_undo", "exact_undo"]);
        for c in ActionClass::ALL {
            assert_eq!(class_code(c).map(ActionClassCode::code), Some(c.code()));
        }
    }

    /// The door reports "would act" only when line 3's recorded result is a would-act.
    #[test]
    fn a_decision_the_agreement_does_not_let_stand_is_no_action() {
        let mut answer = Answer {
            decision: Some("would_act"),
            result: Some("would_not_act"),
            agreement: "disagreed:line2_not_for_it".into(),
            ..Answer::default()
        };
        let plan = DrillPlan { class: "block_address", target: "192.0.2.5".into(), lease_s: 900, undo: "kernel_timeout" };
        let d = decision_reply(&answer, ActionClass::BlockAddress, Some(ActionClass::BlockAddress), Some(&plan), Executor::NotPerformed).unwrap();
        assert_eq!(d.code, DecisionCode::NoAction);
        assert_eq!(d.reasons.iter().map(Code::as_str).collect::<Vec<_>>(), ["result_would_not_act"]);
        assert_eq!((d.agreement.as_str(), d.plan.is_none()), ("disagreed:line2_not_for_it", true));
        answer.result = Some("would_act");
        answer.agreement = "agreed".into();
        let d = decision_reply(&answer, ActionClass::BlockAddress, Some(ActionClass::BlockAddress), Some(&plan), Executor::NotPerformed).unwrap();
        assert_eq!((d.code, d.plan.as_ref().map(|p| p.lease_s)), (DecisionCode::WouldAct, Some(900)));
        answer.reasons = Some("contained_not_known,driver_claimed_not_checked".into());
        answer.decision = Some("card");
        answer.result = Some("would_not_act");
        let d = decision_reply(&answer, ActionClass::RestrictGuest, Some(ActionClass::BlockAddress), None, Executor::NotPerformed).unwrap();
        assert_eq!(d.code, DecisionCode::Card);
        assert_eq!(
            d.reasons.iter().map(Code::as_str).collect::<Vec<_>>(),
            ["contained_not_known", "driver_claimed_not_checked", "decided_other_class:block_address"]
        );
    }

    #[test]
    fn the_driver_is_the_round_unless_the_door_is_set_whole() {
        let door = parse("mode = \"trial\"").unwrap();
        assert!(validate_driver(None, None).is_ok());
        assert!(validate_driver(Some("round"), None).is_ok());
        assert!(validate_driver(Some("door"), Some(&door)).is_ok());
        assert_eq!(validate_driver(Some("door"), None).unwrap_err(), "review.action.door: required_with_driver_door");
        assert_eq!(validate_driver(None, Some(&door)).unwrap_err(), "review.action.driver: door_section_needs_driver_door");
        assert_eq!(validate_driver(Some("round"), Some(&door)).unwrap_err(), "review.action.driver: door_section_needs_driver_door");
        assert_eq!(validate_driver(Some("both"), None).unwrap_err(), "review.action.driver: unknown");
    }
}
