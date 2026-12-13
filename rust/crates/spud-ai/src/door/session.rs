//! The door's session: one session, one case, a state machine as a pure step.
//!
//! [`Door::handle`] takes the time and one request's bytes and gives one reply's bytes. What
//! the door cannot answer by itself (a case to hand out, the action step's answer to a proposal,
//! an undo, the record of a closing) it asks its [`Embedder`] for, as typed values. The door does
//! no input or output of its own and has no clock: the embedder passes the time in.

use super::bounds::{Bounds, BoundsError};
use super::wire::{
    CallName, CaseRef, CaseReply, Claims, Close, Decision, DecisionCode, GiveUpReason, LookAnswer, LookReply, Propose,
    ProposalRef, RETRY_AFTER_MAX_S, Refusal, Refused, Reply, ReplyBody, Request, STATEMENT_MAX, SessionCall,
    SessionId, State, UNCERTAINTY_LINE_MAX, UndoDone, VerdictClaim, Code,
};
use crate::evidence::{RELATED_EVENTS_LIMIT, TOOLS};
use crate::evidence_v2::clean::clean;
use crate::evidence_v2::{EvidenceScope, EvidenceV2, ReviewV2, validate_reply};
use crate::util::sha256_hex;
use spud_proto::Value;
use spud_proto::types::verdict::{ActionClassCode, ProposedAction};
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------------------------
// What goes to the embedder and what comes back.
// ---------------------------------------------------------------------------------------------

/// A case the embedder hands out for `next_case`.
#[derive(Clone, Debug, PartialEq)]
pub struct Case {
    /// The new session's id (the embedder makes it; it must differ from the last session's).
    pub session: SessionId,
    /// The case.
    pub case_id: CaseRef,
    /// The stored version 2 document, already cleaned and masked.
    pub document: EvidenceV2,
    /// The classes the action step has on the table for this case.
    pub classes_on_table: Vec<ActionClassCode>,
}

/// The embedder's answer to `next_case`.
#[derive(Clone, Debug, PartialEq)]
pub enum CaseOffer {
    /// Nothing is waiting (or the door must wait); ask again after this many seconds.
    None {
        /// Seconds (at most one day is passed on).
        retry_after_s: u64,
    },
    /// One case.
    Case(Box<Case>),
}

/// A proposal the door checked, for the embedder to decide on.
///
/// Checked: the verdict passed the reviewer-answer check against the session's document and
/// carries its fingerprint, and `class` is the verdict's own `proposed_action`. Not checked, and
/// only claims: `target_claimed` and `undo_claimed` (the embedder compares them with what it
/// builds from its own facts and never uses them), and the driver's `claims`.
#[derive(Clone, Debug, PartialEq)]
pub struct CheckedProposal {
    /// The session.
    pub session: SessionId,
    /// Its case.
    pub case_id: CaseRef,
    /// The document's fingerprint.
    pub fingerprint: String,
    /// The checked verdict, its citations split into the case's own and the others.
    pub review: ReviewV2,
    /// The class.
    pub class: ActionClassCode,
    /// The driver's target, a claim to compare only.
    pub target_claimed: Option<String>,
    /// The driver's undo code, a claim to compare only.
    pub undo_claimed: String,
    /// What the driver said about itself in `hello`, if it did.
    pub claims: Option<Claims>,
}

/// Why the embedder refused a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmbedderRefusal {
    /// The driver's target differs from the one the manager built (`target_mismatch`).
    TargetMismatch,
    /// The driver's undo is not the class's own (`undo_mismatch`).
    UndoMismatch,
    /// The class is not on the table for this case (`class_not_on_table`).
    ClassNotOnTable,
    /// The embedder cannot answer now (`embedder_unavailable`).
    Unavailable,
}

impl EmbedderRefusal {
    fn refusal(self) -> Refusal {
        match self {
            EmbedderRefusal::TargetMismatch => Refusal::TargetMismatch,
            EmbedderRefusal::UndoMismatch => Refusal::UndoMismatch,
            EmbedderRefusal::ClassNotOnTable => Refusal::ClassNotOnTable,
            EmbedderRefusal::Unavailable => Refusal::EmbedderUnavailable,
        }
    }
}

/// The embedder's answer to a checked proposal.
#[derive(Clone, Debug, PartialEq)]
pub enum ProposalAnswer {
    /// Taken; the action step answered.
    Accepted {
        /// The embedder's id of the proposal.
        proposal_id: ProposalRef,
        /// The action step's answer.
        decision: Decision,
    },
    /// Refused; the session stays open.
    Refused(EmbedderRefusal),
}

/// An undo the door asks for (only after `would_act`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UndoRequest {
    /// The session.
    pub session: SessionId,
    /// Its case.
    pub case_id: CaseRef,
    /// The proposal.
    pub proposal_id: ProposalRef,
    /// Its class.
    pub class: ActionClassCode,
}

/// The embedder's answer to an undo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UndoAnswer {
    /// Trial: it would be undone.
    WouldUndo,
    /// A drill double undid it.
    Undone {
        /// It read the undo back and it matched.
        verified: bool,
    },
    /// Refused; the session stays decided.
    Refused(EmbedderRefusal),
}

/// Text from the driver as it is kept: cleaned and masked as the document's own untrusted values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeptText {
    /// Printable ASCII, secrets masked, within its bound.
    pub text: String,
    /// Part of the text was left out (a secret, a long run).
    pub cut: bool,
    /// Non-ASCII characters replaced.
    pub non_ascii: usize,
}

impl KeptText {
    fn of(raw: &str, max: usize) -> Self {
        let c = clean(raw, max);
        KeptText { text: c.text, cut: c.cut, non_ascii: c.non_ascii }
    }
}

/// A closing, for the embedder to record.
#[derive(Clone, Debug, PartialEq)]
pub struct Closing {
    /// The session.
    pub session: SessionId,
    /// Its case.
    pub case_id: CaseRef,
    /// The document's fingerprint.
    pub fingerprint: String,
    /// The checked verdict, when nothing was proposed (it stands as line 3's answer).
    pub review: Option<ReviewV2>,
    /// The proposal taken earlier, if one was.
    pub proposal_id: Option<ProposalRef>,
    /// The closing statement, cleaned and masked.
    pub statement: Option<KeptText>,
    /// The uncertainty lines, cleaned and masked.
    pub uncertainty: Vec<KeptText>,
    /// What the driver said about itself, if it did.
    pub claims: Option<Claims>,
}

/// The embedder's answer to a closing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseAnswer {
    /// Recorded under this number.
    Recorded {
        /// `record_seq` in the reply.
        record_seq: u64,
    },
    /// Refused; the session stays live.
    Refused(EmbedderRefusal),
}

/// What the door needs from the manager. Every method is called at most once per request, with
/// the door's checks already passed, and its answer is used as given. Implementations hold all
/// power; the door holds none.
pub trait Embedder {
    /// `next_case`: take one waiting case, or say when to ask again.
    fn next_case(&mut self, now_ms: i64) -> CaseOffer;
    /// `propose`: decide on a checked proposal through the action step (trial).
    fn propose(&mut self, now_ms: i64, proposal: &CheckedProposal) -> ProposalAnswer;
    /// `request_undo`: answer the decision's undo (trial, or a drill double).
    fn undo(&mut self, now_ms: i64, request: &UndoRequest) -> UndoAnswer;
    /// `close`: record the closing.
    fn close(&mut self, now_ms: i64, closing: &Closing) -> CloseAnswer;
}

// ---------------------------------------------------------------------------------------------
// What the embedder keeps.
// ---------------------------------------------------------------------------------------------

/// A session's counters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// Calls that named the session while it was live (replays not counted).
    pub calls: u32,
    /// Look-ups.
    pub looks: u32,
    /// Proposals.
    pub proposals: u32,
    /// Undo requests.
    pub undos: u32,
    /// Refusals of calls that named the session, by code.
    pub refusals: BTreeMap<&'static str, u32>,
}

/// How a session ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// `close`.
    Closed,
    /// `give_up`.
    GaveUp(GiveUpReason),
    /// The door ended it (`call_limit`).
    Refused(Refusal),
    /// The clock ended it (`deadline_passed` or `idle_limit`).
    Expired(Refusal),
}

impl End {
    /// The state it leaves.
    pub fn state(self) -> State {
        match self {
            End::Closed => State::Closed,
            End::GaveUp(_) => State::GaveUp,
            End::Refused(_) => State::Refused,
            End::Expired(_) => State::Expired,
        }
    }
    /// `closed`, `gave_up:<reason>`, `refused:<code>`, `expired:<code>`.
    pub fn code(self) -> String {
        match self {
            End::Closed => "closed".into(),
            End::GaveUp(r) => format!("gave_up:{}", r.code()),
            End::Refused(r) => format!("refused:{}", r.code()),
            End::Expired(r) => format!("expired:{}", r.code()),
        }
    }
}

/// The proposal a session handed in and what the action step answered.
#[derive(Clone, Debug, PartialEq)]
pub struct ProposalRecord {
    /// The embedder's id.
    pub proposal_id: ProposalRef,
    /// The class.
    pub class: ActionClassCode,
    /// The answer.
    pub decision: Decision,
}

/// An ended session, given once in [`Outcome::ended`] (or by [`Door::expire`]).
#[derive(Clone, Debug, PartialEq)]
pub struct SessionRecord {
    /// The session.
    pub session: SessionId,
    /// Its case.
    pub case_id: CaseRef,
    /// The seed's event id.
    pub seed_event_id: String,
    /// The document's fingerprint.
    pub fingerprint: String,
    /// What the driver claimed in `hello`, if it did.
    pub claims: Option<Claims>,
    /// When `next_case` handed it out, milliseconds.
    pub opened_ms: i64,
    /// When it ended, milliseconds.
    pub ended_ms: i64,
    /// How it ended.
    pub end: End,
    /// Its counters.
    pub counters: Counters,
    /// The proposal taken, if one was.
    pub proposal: Option<ProposalRecord>,
    /// The undo answered, if one was.
    pub undo: Option<UndoDone>,
    /// The closing recorded, if one was.
    pub closing: Option<Closing>,
}

/// The typed fields of a look-up, for the call record (never the result itself).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LookRecord {
    /// The tool named.
    pub tool: String,
    /// The device id was the session's own.
    pub device_matched: bool,
    /// SHA-256 of the canonical result, when one was served.
    pub result_digest: Option<String>,
}

/// One call, for the embedder's call table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallRecord {
    /// When, milliseconds.
    pub at_ms: i64,
    /// The call, when the request could be read.
    pub call: Option<CallName>,
    /// The session it named.
    pub session: Option<SessionId>,
    /// Its `seq`.
    pub seq: Option<u64>,
    /// SHA-256 of the request bytes.
    pub request_digest: String,
    /// `ok` or the refusal code.
    pub reply: &'static str,
    /// The stored reply was given again.
    pub replayed: bool,
    /// For `look`.
    pub look: Option<LookRecord>,
    /// For `propose`: the class named.
    pub class: Option<String>,
}

/// What one request gave.
#[derive(Clone, Debug, PartialEq)]
pub struct Outcome {
    /// The reply.
    pub reply: Reply,
    /// Its canonical bytes, to send in one frame.
    pub bytes: Vec<u8>,
    /// The call, for the record.
    pub call: CallRecord,
    /// A session that ended with this request (also one the clock ended before it).
    pub ended: Option<SessionRecord>,
}

// ---------------------------------------------------------------------------------------------
// The door.
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Stored {
    seq: u64,
    digest: String,
    reply: Reply,
    bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
struct Session {
    id: SessionId,
    case_id: CaseRef,
    document: EvidenceV2,
    scope: EvidenceScope,
    device_id: String,
    claims: Option<Claims>,
    opened_ms: i64,
    last_ms: i64,
    state: State,
    counters: Counters,
    next_seq: u64,
    last: Option<Stored>,
    proposal: Option<ProposalRecord>,
    undo: Option<UndoDone>,
    closing: Option<Closing>,
    end: Option<(End, i64)>,
}

impl Session {
    fn finish(&mut self, end: End, now_ms: i64) {
        self.state = end.state();
        self.end = Some((end, now_ms));
    }
    fn record(&self) -> Option<SessionRecord> {
        let (end, ended_ms) = self.end?;
        Some(SessionRecord {
            session: self.id.clone(),
            case_id: self.case_id.clone(),
            seed_event_id: self.document.seed_id().to_owned(),
            fingerprint: self.document.fingerprint().to_owned(),
            claims: self.claims.clone(),
            opened_ms: self.opened_ms,
            ended_ms,
            end,
            counters: self.counters.clone(),
            proposal: self.proposal.clone(),
            undo: self.undo,
            closing: self.closing.clone(),
        })
    }
    fn due(&self, bounds: &Bounds, now_ms: i64) -> Option<Refusal> {
        if self.state.ends() {
            return None;
        }
        let wall = self.opened_ms.saturating_add(i64::from(bounds.wall_s).saturating_mul(1000));
        let idle = self.last_ms.saturating_add(i64::from(bounds.idle_s).saturating_mul(1000));
        if now_ms > wall {
            Some(Refusal::DeadlinePassed)
        } else if now_ms > idle {
            Some(Refusal::IdleLimit)
        } else {
            None
        }
    }
}

/// Whether `call` is allowed in `state` (design section 2).
///
/// | call | allowed in |
/// |---|---|
/// | `look`, `propose` | `open` |
/// | `read_back` | `decided`, `undone` |
/// | `request_undo` | `decided` (and only after `would_act`) |
/// | `close`, `give_up` | `open`, `decided`, `undone` |
///
/// `hello` is allowed always; `next_case` whenever no session is live.
pub fn allowed(call: CallName, state: State) -> bool {
    match call {
        CallName::Hello => true,
        CallName::NextCase => state.ends(),
        CallName::Look | CallName::Propose => state == State::Open,
        CallName::ReadBack => matches!(state, State::Decided | State::Undone),
        CallName::RequestUndo => state == State::Decided,
        CallName::Close | CallName::GiveUp => !state.ends(),
    }
}

/// The door: its bounds, what the driver claimed, and at most one session (live or the last
/// one ended). The embedder keeps one `Door` and passes every request to [`Door::handle`].
#[derive(Clone, Debug)]
pub struct Door {
    bounds: Bounds,
    claims: Option<Claims>,
    session: Option<Session>,
    refusals: BTreeMap<&'static str, u64>,
}

struct Handled {
    result: Result<ReplyBody, Refused>,
    look: Option<LookRecord>,
}

impl From<Refusal> for Handled {
    fn from(r: Refusal) -> Self {
        Handled { result: Err(r.into()), look: None }
    }
}

impl Door {
    /// A door with these bounds, checked ([`Bounds::check`]).
    pub fn new(bounds: Bounds) -> Result<Door, BoundsError> {
        bounds.check()?;
        Ok(Door { bounds, claims: None, session: None, refusals: BTreeMap::new() })
    }

    /// The bounds in force.
    pub fn bounds(&self) -> &Bounds {
        &self.bounds
    }

    /// What the driver claimed in its last accepted `hello` (claims only, bounded as parsed;
    /// never checked and never used for a decision). `None` before any `hello`.
    pub fn claims(&self) -> Option<&Claims> {
        self.claims.as_ref()
    }

    /// The session's state; `None` when the door never had one.
    pub fn state(&self) -> Option<State> {
        self.session.as_ref().map(|s| s.state)
    }

    /// The session's id, live or ended.
    pub fn session_id(&self) -> Option<&SessionId> {
        self.session.as_ref().map(|s| &s.id)
    }

    /// The session's counters, live or ended.
    pub fn counters(&self) -> Option<&Counters> {
        self.session.as_ref().map(|s| &s.counters)
    }

    /// Refusals since the door was made, by code (also those of requests that could not be read).
    pub fn refusals(&self) -> &BTreeMap<&'static str, u64> {
        &self.refusals
    }

    /// End a live session whose wall deadline passed or whose driver was idle too long. The
    /// embedder calls it from its own timer; [`Door::handle`] calls it first on every request.
    pub fn expire(&mut self, now_ms: i64) -> Option<SessionRecord> {
        let bounds = self.bounds;
        let s = self.session.as_mut()?;
        let code = s.due(&bounds, now_ms)?;
        s.finish(End::Expired(code), now_ms);
        s.record()
    }

    /// Answer one request. Never panics, whatever the bytes.
    pub fn handle<E: Embedder>(&mut self, now_ms: i64, request: &[u8], embedder: &mut E) -> Outcome {
        let digest = sha256_hex(request);
        let expired = self.expire(now_ms);
        let mut call = CallRecord {
            at_ms: now_ms,
            call: None,
            session: None,
            seq: None,
            request_digest: digest.clone(),
            reply: "ok",
            replayed: false,
            look: None,
            class: None,
        };
        let parsed = match Request::parse(request) {
            Ok(r) => r,
            Err(code) => return self.out(Reply::unread(code), call, expired, false),
        };
        call.call = Some(parsed.name());
        match parsed {
            Request::Hello(claims) => {
                self.claims = Some(claims);
                let reply = Reply {
                    call: Some(CallName::Hello),
                    session: None,
                    seq: None,
                    result: Ok(ReplyBody::Hello { door_version: super::wire::DOOR_VERSION, bounds: self.bounds }),
                };
                self.out(reply, call, expired, false)
            }
            Request::NextCase => {
                let result = self.next_case(now_ms, embedder);
                let live = self.session.as_ref().is_some_and(|s| !s.state.ends());
                let to_session = matches!(&result, Err(r) if r.code == Refusal::SessionOpen) && live;
                let reply = Reply { call: Some(CallName::NextCase), session: None, seq: None, result };
                self.out(reply, call, expired, to_session)
            }
            Request::InSession { session, seq, call: sc } => {
                call.session = Some(session.clone());
                call.seq = Some(seq);
                if let SessionCall::Propose(p) = &sc {
                    call.class = Some(p.class.clone());
                }
                self.in_session(now_ms, digest, session, seq, sc, embedder, call, expired)
            }
        }
    }

    fn next_case<E: Embedder>(&mut self, now_ms: i64, embedder: &mut E) -> Result<ReplyBody, Refused> {
        if let Some(s) = &self.session
            && !s.state.ends()
        {
            return Err(Refusal::SessionOpen.into());
        }
        let case = match embedder.next_case(now_ms) {
            CaseOffer::None { retry_after_s } => {
                return Ok(ReplyBody::NoCase { retry_after_s: retry_after_s.min(RETRY_AFTER_MAX_S) });
            }
            CaseOffer::Case(case) => *case,
        };
        let device_id = case.document.item_values().first().and_then(|i| i.get("device_id")).and_then(Value::as_str);
        let reused = self.session.as_ref().is_some_and(|s| s.id == case.session);
        let (Some(device_id), false) = (device_id, reused) else { return Err(Refusal::EmbedderFault.into()) };
        let mut classes: Vec<ActionClassCode> = Vec::new();
        for c in case.classes_on_table {
            if !classes.contains(&c) {
                classes.push(c);
            }
        }
        let wall_ms = i64::from(self.bounds.wall_s).saturating_mul(1000);
        let reply = CaseReply {
            session: case.session.clone(),
            case_id: case.case_id.clone(),
            seed_event_id: case.document.seed_id().to_owned(),
            fingerprint: case.document.fingerprint().to_owned(),
            document: case.document.data().clone(),
            classes_on_table: classes,
            deadline_ms: u64::try_from(now_ms.saturating_add(wall_ms)).unwrap_or(0),
            next_seq: 1,
            bounds: self.bounds,
        };
        self.session = Some(Session {
            id: case.session,
            case_id: case.case_id,
            scope: EvidenceScope::of(&case.document),
            device_id: device_id.to_owned(),
            document: case.document,
            claims: self.claims.clone(),
            opened_ms: now_ms,
            last_ms: now_ms,
            state: State::Open,
            counters: Counters::default(),
            next_seq: 1,
            last: None,
            proposal: None,
            undo: None,
            closing: None,
            end: None,
        });
        Ok(ReplyBody::Case(Box::new(reply)))
    }

    #[allow(clippy::too_many_arguments)]
    fn in_session<E: Embedder>(
        &mut self,
        now_ms: i64,
        digest: String,
        id: SessionId,
        seq: u64,
        sc: SessionCall,
        embedder: &mut E,
        mut call: CallRecord,
        expired: Option<SessionRecord>,
    ) -> Outcome {
        let name = sc.name();
        let reply = |result: Result<ReplyBody, Refused>| Reply {
            call: Some(name),
            session: Some(id.clone()),
            seq: Some(seq),
            result,
        };
        let bounds = self.bounds;
        let Some(s) = self.session.as_mut() else {
            return self.out(reply(Err(Refusal::NoSession.into())), call, expired, false);
        };
        if s.id != id {
            return self.out(reply(Err(Refusal::UnknownSession.into())), call, expired, false);
        }
        // The clock ended this session with this very request: say why (and keep that reply for
        // a replay of this `seq`, as any other).
        if let Some(record) = &expired
            && record.session == id
            && let End::Expired(code) = record.end
        {
            let store = (seq == s.next_seq).then_some((seq, digest));
            return self.session_out(reply(Err(code.into())), call, expired, store, false);
        }
        // The same seq with the same bytes: the stored reply, again.
        if let Some(last) = &s.last
            && last.seq == seq
            && last.digest == digest
        {
            call.replayed = true;
            call.reply = last.reply.code();
            return Outcome { reply: last.reply.clone(), bytes: last.bytes.clone(), call, ended: expired };
        }
        let live = !s.state.ends();
        if live {
            s.counters.calls = s.counters.calls.saturating_add(1);
            s.last_ms = now_ms;
            if s.counters.calls > bounds.calls {
                s.finish(End::Refused(Refusal::CallLimit), now_ms);
                let store = (seq == s.next_seq).then_some((seq, digest));
                return self.session_out(reply(Err(Refusal::CallLimit.into())), call, expired, store, true);
            }
        }
        let seq_fault = match &s.last {
            Some(last) if last.seq == seq => Some(Refusal::SeqReuse),
            _ if seq < s.next_seq => Some(Refusal::SeqStale),
            _ if seq > s.next_seq => Some(Refusal::SeqGap),
            _ => None,
        };
        if let Some(code) = seq_fault {
            return self.out(reply(Err(code.into())), call, expired, true);
        }
        let (handled, ended_now) = if allowed(name, s.state) {
            let h = step(s, &bounds, now_ms, sc, embedder);
            (h, live && s.state.ends())
        } else {
            (Handled::from(Refusal::not_allowed_in(s.state)), false)
        };
        call.look = handled.look;
        self.session_out(reply(handled.result), call, expired, Some((seq, digest)), ended_now)
    }

    /// [`Door::out`] for a call the session takes: keep the reply for a replay of its `seq`, and
    /// give the session's record when the call ended it.
    fn session_out(
        &mut self,
        reply: Reply,
        call: CallRecord,
        expired: Option<SessionRecord>,
        store: Option<(u64, String)>,
        ended_now: bool,
    ) -> Outcome {
        let mut out = self.out(reply, call, expired, true);
        if let Some(s) = self.session.as_mut() {
            if let Some((seq, digest)) = store {
                s.last = Some(Stored { seq, digest, reply: out.reply.clone(), bytes: out.bytes.clone() });
                s.next_seq = seq.saturating_add(1);
            }
            if ended_now && out.ended.is_none() {
                out.ended = s.record();
            }
        }
        out
    }

    /// Encode, count a refusal (in the door, and in the session when the call named it), and
    /// assemble the outcome.
    fn out(&mut self, reply: Reply, mut call: CallRecord, ended: Option<SessionRecord>, to_session: bool) -> Outcome {
        let (reply, bytes) = reply.sealed();
        if let Err(r) = &reply.result {
            *self.refusals.entry(r.code.code()).or_insert(0) += 1;
            if to_session && let Some(s) = self.session.as_mut() {
                *s.counters.refusals.entry(r.code.code()).or_insert(0) += 1;
            }
        }
        call.reply = reply.code();
        Outcome { reply, bytes, call, ended }
    }
}

fn left(bound: u32, used: u32) -> u64 {
    u64::from(bound.saturating_sub(used))
}

fn checked_verdict(s: &Session, claim: &VerdictClaim) -> Result<ReviewV2, Refused> {
    if claim.fingerprint != s.document.fingerprint() {
        return Err(Refusal::FingerprintMismatch.into());
    }
    validate_reply(&claim.verdict, &s.scope)
        .map_err(|e| Refused { code: Refusal::VerdictInvalid, detail: Code::new(e.code()).ok() })
}

/// One allowed call in a session.
fn step<E: Embedder>(s: &mut Session, bounds: &Bounds, now_ms: i64, call: SessionCall, embedder: &mut E) -> Handled {
    match call {
        SessionCall::Look { tool, device_id } => look(s, bounds, tool, device_id),
        SessionCall::Propose(p) => Handled { result: propose(s, bounds, now_ms, p, embedder), look: None },
        SessionCall::ReadBack { proposal_id } => {
            let result = match &s.proposal {
                Some(p) if p.proposal_id == proposal_id => Ok(ReplyBody::ReadBack {
                    proposal_id,
                    class: p.class,
                    decision: p.decision.clone(),
                    undo: s.undo,
                }),
                _ => Err(Refusal::UnknownProposal.into()),
            };
            Handled { result, look: None }
        }
        SessionCall::RequestUndo { proposal_id } => {
            Handled { result: request_undo(s, bounds, now_ms, proposal_id, embedder), look: None }
        }
        SessionCall::Close(c) => Handled { result: close(s, now_ms, c, embedder), look: None },
        SessionCall::GiveUp { reason } => {
            s.finish(End::GaveUp(reason), now_ms);
            Handled { result: Ok(ReplyBody::Closed { record_seq: None }), look: None }
        }
    }
}

fn look(s: &mut Session, bounds: &Bounds, tool: String, device_id: String) -> Handled {
    if s.counters.looks >= bounds.looks {
        return Refusal::LookLimit.into();
    }
    s.counters.looks += 1;
    let device_matched = device_id == s.device_id;
    let mut record = LookRecord { tool: tool.clone(), device_matched, result_digest: None };
    // Arguments are checked before the name, as the investigator's tools do.
    let checked = if !device_matched {
        Err(Refusal::OutsideIncidentScope)
    } else if !TOOLS.contains(&tool.as_str()) {
        Err(Refusal::ToolNotAllowed)
    } else {
        Ok(())
    };
    if let Err(code) = checked {
        return Handled { result: Err(code.into()), look: Some(record) };
    }
    let (answer, delivered, dropped) = match tool.as_str() {
        "get_asset" => (LookAnswer::Served(s.document.machine_value().clone()), 1, 0),
        "related_events" => {
            let items = s.document.item_values().to_vec();
            let total = items.len();
            let kept: Vec<Value> = items.into_iter().take(RELATED_EVENTS_LIMIT).collect();
            let delivered = kept.len();
            (LookAnswer::Served(Value::Array(kept)), delivered, total - delivered)
        }
        _ => (LookAnswer::NotAvailable, 0, 0),
    };
    if let LookAnswer::Served(v) = &answer {
        record.result_digest = Some(crate::util::digest(v));
    }
    let body = LookReply {
        tool,
        answer,
        delivered: delivered as u64,
        dropped: dropped as u64,
        looks_left: left(bounds.looks, s.counters.looks),
        calls_left: left(bounds.calls, s.counters.calls),
    };
    Handled { result: Ok(ReplyBody::Look(body)), look: Some(record) }
}

fn propose<E: Embedder>(
    s: &mut Session,
    bounds: &Bounds,
    now_ms: i64,
    p: Propose,
    embedder: &mut E,
) -> Result<ReplyBody, Refused> {
    if s.counters.proposals >= bounds.proposals {
        return Err(Refusal::ProposalLimit.into());
    }
    s.counters.proposals += 1;
    let class = match ProposedAction::parse(&p.class) {
        Ok(ProposedAction::Class(c)) => c,
        Ok(ProposedAction::None) => return Err(Refusal::ClassNone.into()),
        Err(_) => return Err(Refusal::UnknownClass.into()),
    };
    let review = checked_verdict(s, &p.claim)?;
    if review.verdict.proposed_action != ProposedAction::Class(class) {
        return Err(Refusal::ClassMismatch.into());
    }
    let checked = CheckedProposal {
        session: s.id.clone(),
        case_id: s.case_id.clone(),
        fingerprint: s.document.fingerprint().to_owned(),
        review,
        class,
        target_claimed: p.target,
        undo_claimed: p.undo,
        claims: s.claims.clone(),
    };
    match embedder.propose(now_ms, &checked) {
        ProposalAnswer::Accepted { proposal_id, decision } => {
            s.proposal = Some(ProposalRecord { proposal_id: proposal_id.clone(), class, decision });
            s.state = State::Decided;
            Ok(ReplyBody::Proposed { proposal_id })
        }
        ProposalAnswer::Refused(r) => Err(r.refusal().into()),
    }
}

fn request_undo<E: Embedder>(
    s: &mut Session,
    bounds: &Bounds,
    now_ms: i64,
    proposal_id: ProposalRef,
    embedder: &mut E,
) -> Result<ReplyBody, Refused> {
    let Some(p) = &s.proposal else { return Err(Refusal::UnknownProposal.into()) };
    if p.proposal_id != proposal_id {
        return Err(Refusal::UnknownProposal.into());
    }
    if p.decision.code != DecisionCode::WouldAct {
        return Err(Refusal::UndoWithoutWouldAct.into());
    }
    if s.counters.undos >= bounds.undos {
        return Err(Refusal::UndoLimit.into());
    }
    s.counters.undos += 1;
    let request = UndoRequest { session: s.id.clone(), case_id: s.case_id.clone(), proposal_id: proposal_id.clone(), class: p.class };
    let undo = match embedder.undo(now_ms, &request) {
        UndoAnswer::WouldUndo => UndoDone::WouldUndo,
        UndoAnswer::Undone { verified } => UndoDone::Undone { verified },
        UndoAnswer::Refused(r) => return Err(r.refusal().into()),
    };
    s.undo = Some(undo);
    s.state = State::Undone;
    Ok(ReplyBody::Undo { proposal_id, undo })
}

fn close<E: Embedder>(s: &mut Session, now_ms: i64, c: Close, embedder: &mut E) -> Result<ReplyBody, Refused> {
    let review = match (&s.proposal, &c.claim) {
        (Some(_), Some(_)) => return Err(Refusal::VerdictAlreadyGiven.into()),
        (None, None) => return Err(Refusal::VerdictRequired.into()),
        (Some(_), None) => None,
        (None, Some(claim)) => Some(checked_verdict(s, claim)?),
    };
    let closing = Closing {
        session: s.id.clone(),
        case_id: s.case_id.clone(),
        fingerprint: s.document.fingerprint().to_owned(),
        review,
        proposal_id: s.proposal.as_ref().map(|p| p.proposal_id.clone()),
        statement: c.statement_untrusted.as_deref().map(|t| KeptText::of(t, STATEMENT_MAX)),
        uncertainty: c.uncertainty_untrusted.unwrap_or_default().iter().map(|t| KeptText::of(t, UNCERTAINTY_LINE_MAX)).collect(),
        claims: s.claims.clone(),
    };
    match embedder.close(now_ms, &closing) {
        CloseAnswer::Recorded { record_seq } => {
            s.closing = Some(closing);
            s.finish(End::Closed, now_ms);
            Ok(ReplyBody::Closed { record_seq: Some(record_seq) })
        }
        CloseAnswer::Refused(r) => Err(r.refusal().into()),
    }
}
