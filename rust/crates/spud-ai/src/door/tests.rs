//! Tests of the door: every call in every state, every bound, `seq`, strict parsing, `look`,
//! `propose`, `close`, the clock, and the contract fixtures. All data is made up.

use super::*;
use crate::evidence_v2::EvidenceV2;
use crate::evidence_v2::mask::MASK;
use spud_proto::Value;
use spud_proto::types::verdict::ActionClassCode;

const T0: i64 = 1_793_603_704_000;

fn doc() -> EvidenceV2 {
    crate::testkit::ev2::first_slice_login()
}

fn sid(n: u32) -> SessionId {
    SessionId::new(&format!("session-{n:04}")).unwrap()
}

fn label(s: &str) -> Label {
    Label::new(s).unwrap()
}

fn code(s: &str) -> Code {
    Code::new(s).unwrap()
}

/// A verdict contract version 2 answer citing the seed. `class` "none" gives a routine answer.
fn verdict_for(d: &EvidenceV2, class: &str) -> Value {
    let (disposition, confidence) = if class == "none" { ("expected_activity", "medium") } else { ("suspicious", "high") };
    let text = format!(
        r#"{{"type":"verdict","contract_version":2,"disposition":"{disposition}","confidence":"{confidence}","abstain":false,"rule_assessment":"consistent","proposed_action":"{class}","primary_evidence":["{}"],"context_evidence":[],"uncertainty":[],"summary":"Made-up summary.","execution":"none"}}"#,
        d.seed_id()
    );
    spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap()
}

fn claim(class: &str) -> VerdictClaim {
    let d = doc();
    VerdictClaim { verdict: verdict_for(&d, class), fingerprint: d.fingerprint().to_owned() }
}

fn propose(class: &str) -> SessionCall {
    SessionCall::Propose(Propose { claim: claim(class), class: class.into(), target: None, undo: "kernel_timeout".into() })
}

fn would_act() -> Decision {
    Decision {
        code: DecisionCode::WouldAct,
        reasons: vec![code("two_lines_agree")],
        agreement: code("agree"),
        plan: Some(Plan { lease_s: 900, undo: code("kernel_timeout") }),
        executor: Executor::NotPerformed,
    }
}

/// The embedder's test double: hands out the made-up document, accepts proposals with a
/// configurable decision, and keeps what it was given.
struct Fake {
    cases: bool,
    next_session: u32,
    decision: Decision,
    propose_refusal: Option<EmbedderRefusal>,
    undo_answers: Vec<UndoAnswer>,
    proposals: Vec<CheckedProposal>,
    undos: Vec<UndoRequest>,
    closings: Vec<Closing>,
    reuse_session: bool,
}

impl Default for Fake {
    fn default() -> Self {
        Fake {
            cases: true,
            next_session: 1,
            decision: would_act(),
            propose_refusal: None,
            undo_answers: vec![],
            proposals: vec![],
            undos: vec![],
            closings: vec![],
            reuse_session: false,
        }
    }
}

impl Embedder for Fake {
    fn next_case(&mut self, _now_ms: i64) -> CaseOffer {
        if !self.cases {
            return CaseOffer::None { retry_after_s: 600 };
        }
        let session = sid(self.next_session);
        if !self.reuse_session {
            self.next_session += 1;
        }
        CaseOffer::Case(Box::new(Case {
            session,
            case_id: CaseRef::new("case-0001").unwrap(),
            document: doc(),
            classes_on_table: vec![ActionClassCode::BlockAddress, ActionClassCode::RestrictGuest],
        }))
    }
    fn propose(&mut self, _now_ms: i64, proposal: &CheckedProposal) -> ProposalAnswer {
        self.proposals.push(proposal.clone());
        match self.propose_refusal {
            Some(r) => ProposalAnswer::Refused(r),
            None => ProposalAnswer::Accepted {
                proposal_id: ProposalRef::new(&format!("proposal-{:04}", self.proposals.len())).unwrap(),
                decision: self.decision.clone(),
            },
        }
    }
    fn undo(&mut self, _now_ms: i64, request: &UndoRequest) -> UndoAnswer {
        self.undos.push(request.clone());
        if self.undo_answers.is_empty() { UndoAnswer::WouldUndo } else { self.undo_answers.remove(0) }
    }
    fn close(&mut self, _now_ms: i64, closing: &Closing) -> CloseAnswer {
        self.closings.push(closing.clone());
        CloseAnswer::Recorded { record_seq: 7 }
    }
}

/// A test driver: keeps the session id and the next `seq`.
struct Rig {
    door: Door,
    fake: Fake,
    now: i64,
    session: Option<SessionId>,
    seq: u64,
    ended: Vec<SessionRecord>,
}

impl Rig {
    fn new() -> Self {
        Self::with(Bounds::DEFAULT)
    }
    fn with(bounds: Bounds) -> Self {
        Rig { door: Door::new(bounds).unwrap(), fake: Fake::default(), now: T0, session: None, seq: 0, ended: vec![] }
    }
    fn raw(&mut self, bytes: &[u8]) -> Outcome {
        let out = self.door.handle(self.now, bytes, &mut self.fake);
        assert_eq!(out.bytes, out.reply.encode());
        assert_eq!(Reply::parse(&out.bytes).unwrap(), out.reply, "every reply parses to itself");
        if let Some(r) = &out.ended {
            self.ended.push(r.clone());
        }
        out
    }
    fn send(&mut self, request: &Request) -> Outcome {
        self.raw(&request.encode())
    }
    fn hello(&mut self) -> Outcome {
        self.send(&Request::Hello(Claims {
            driver: label("driver-a"),
            driver_version: label("0.1.0"),
            model_claimed: label("model-a"),
        }))
    }
    fn open(&mut self) -> Outcome {
        let out = self.send(&Request::NextCase);
        if let Ok(ReplyBody::Case(c)) = &out.reply.result {
            self.session = Some(c.session.clone());
            self.seq = 0;
        }
        out
    }
    fn request(&mut self, call: SessionCall) -> Request {
        self.seq += 1;
        Request::InSession { session: self.session.clone().unwrap_or_else(|| sid(1)), seq: self.seq, call }
    }
    fn call(&mut self, call: SessionCall) -> Outcome {
        let r = self.request(call);
        self.send(&r)
    }
    fn look(&mut self, tool: &str) -> Outcome {
        self.call(SessionCall::Look { tool: tool.into(), device_id: "asset-104".into() })
    }
    fn state(&self) -> Option<State> {
        self.door.state()
    }
}

fn refused(out: &Outcome) -> &'static str {
    match &out.reply.result {
        Err(r) => r.code.code(),
        Ok(_) => "ok",
    }
}

fn pid(n: u32) -> ProposalRef {
    ProposalRef::new(&format!("proposal-{n:04}")).unwrap()
}

fn close_with_verdict() -> SessionCall {
    SessionCall::Close(Close { claim: Some(claim("none")), statement_untrusted: Some("Routine.".into()), uncertainty_untrusted: None })
}

fn close_plain() -> SessionCall {
    SessionCall::Close(Close { claim: None, statement_untrusted: Some("Done.".into()), uncertainty_untrusted: Some(vec![]) })
}

// ---------------------------------------------------------------------------------------------
// Every call in every state.
// ---------------------------------------------------------------------------------------------

/// The states a door can be in for the table: no session yet, or the session's state.
#[derive(Clone, Copy, Debug)]
enum At {
    Idle,
    In(State),
}

fn rig_at(at: At) -> Rig {
    let mut rig = Rig::with(Bounds { calls: 4, ..Bounds::DEFAULT });
    let At::In(state) = at else { return rig };
    assert_eq!(refused(&rig.open()), "ok");
    match state {
        State::Open => {}
        State::Decided => assert_eq!(refused(&rig.call(propose("block_address"))), "ok"),
        State::Undone => {
            assert_eq!(refused(&rig.call(propose("block_address"))), "ok");
            assert_eq!(refused(&rig.call(SessionCall::RequestUndo { proposal_id: pid(1) })), "ok");
        }
        State::Closed => assert_eq!(refused(&rig.call(close_with_verdict())), "ok"),
        State::GaveUp => assert_eq!(refused(&rig.call(SessionCall::GiveUp { reason: GiveUpReason::NoDecision })), "ok"),
        State::Refused => {
            for _ in 0..4 {
                rig.look("get_asset");
            }
            assert_eq!(refused(&rig.look("get_asset")), "call_limit");
        }
        State::Expired => {
            rig.now += 301_000;
            assert!(rig.door.expire(rig.now).is_some());
        }
    }
    assert_eq!(rig.state(), Some(state));
    rig
}

fn instance(call: CallName, at: At) -> Option<SessionCall> {
    Some(match call {
        CallName::Hello | CallName::NextCase => return None,
        CallName::Look => SessionCall::Look { tool: "get_asset".into(), device_id: "asset-104".into() },
        CallName::Propose => propose("block_address"),
        CallName::ReadBack => SessionCall::ReadBack { proposal_id: pid(1) },
        CallName::RequestUndo => SessionCall::RequestUndo { proposal_id: pid(1) },
        CallName::Close => match at {
            At::In(State::Decided | State::Undone) => close_plain(),
            _ => close_with_verdict(),
        },
        CallName::GiveUp => SessionCall::GiveUp { reason: GiveUpReason::DriverFault },
    })
}

#[test]
fn every_call_in_every_state_is_allowed_or_refused_with_the_right_code() {
    use CallName as C;
    let ats = [
        At::Idle,
        At::In(State::Open),
        At::In(State::Decided),
        At::In(State::Undone),
        At::In(State::Closed),
        At::In(State::GaveUp),
        At::In(State::Refused),
        At::In(State::Expired),
    ];
    let expected = |at: At, call: CallName| -> &'static str {
        let s = match at {
            At::Idle => {
                return match call {
                    C::Hello | C::NextCase => "ok",
                    _ => "no_session",
                };
            }
            At::In(s) => s,
        };
        match call {
            C::Hello => "ok",
            C::NextCase if s.ends() => "ok",
            C::NextCase => "session_open",
            c if allowed(c, s) => "ok",
            _ => Refusal::not_allowed_in(s).code(),
        }
    };
    let mut checked = 0;
    for at in ats {
        for call in CallName::ALL.iter().copied() {
            let mut rig = rig_at(at);
            let before = rig.door.refusals().values().sum::<u64>();
            let out = match call {
                C::Hello => rig.hello(),
                C::NextCase => rig.open(),
                _ => {
                    let c = instance(call, at).unwrap();
                    rig.call(c)
                }
            };
            let want = expected(at, call);
            assert_eq!(refused(&out), want, "{call:?} in {at:?}");
            let after = rig.door.refusals().values().sum::<u64>();
            assert_eq!(after - before, u64::from(want != "ok"), "the refusal is counted: {call:?} in {at:?}");
            if want.starts_with("call_not_allowed_in_") || want == "session_open" {
                // Counted in the session's own counters too.
                assert!(rig.door.counters().unwrap().refusals.get(want).copied().unwrap_or(0) >= 1);
            }
            checked += 1;
        }
    }
    assert_eq!(checked, 64);
}

#[test]
fn the_table_of_allowed_calls_is_the_designs() {
    use CallName as C;
    use State as S;
    let live = [S::Open, S::Decided, S::Undone];
    for s in State::ALL {
        assert_eq!(s.ends(), !live.contains(&s));
        assert!(allowed(C::Hello, s));
        assert_eq!(allowed(C::NextCase, s), s.ends());
        assert_eq!(allowed(C::Look, s), s == S::Open);
        assert_eq!(allowed(C::Propose, s), s == S::Open);
        assert_eq!(allowed(C::ReadBack, s), matches!(s, S::Decided | S::Undone));
        assert_eq!(allowed(C::RequestUndo, s), s == S::Decided);
        assert_eq!(allowed(C::Close, s), live.contains(&s));
        assert_eq!(allowed(C::GiveUp, s), live.contains(&s));
    }
}

// ---------------------------------------------------------------------------------------------
// Bounds.
// ---------------------------------------------------------------------------------------------

#[test]
fn bounds_have_defaults_and_ceilings_and_are_refused_over_them_never_clamped() {
    assert_eq!(Bounds::default(), Bounds { calls: 16, looks: 4, proposals: 1, undos: 1, wall_s: 900, idle_s: 300 });
    assert!(Bounds::DEFAULT.check().is_ok());
    assert!(Bounds::CEILING.check().is_ok());
    let names = ["calls", "looks", "proposals", "undos", "wall_s", "idle_s"];
    for (i, name) in names.iter().enumerate() {
        let mut over = Bounds::CEILING;
        let mut zero = Bounds::DEFAULT;
        for (j, (b, z)) in [
            (&mut over.calls, &mut zero.calls),
            (&mut over.looks, &mut zero.looks),
            (&mut over.proposals, &mut zero.proposals),
            (&mut over.undos, &mut zero.undos),
            (&mut over.wall_s, &mut zero.wall_s),
            (&mut over.idle_s, &mut zero.idle_s),
        ]
        .into_iter()
        .enumerate()
        {
            if i == j {
                *b += 1;
                *z = 0;
            }
        }
        assert_eq!(Door::new(over).unwrap_err(), BoundsError { bound: name, code: "bound_over_ceiling" });
        assert_eq!(zero.check().unwrap_err(), BoundsError { bound: name, code: "bound_zero" });
    }
    assert_eq!(MAX_REQUEST_BYTES, 65_536);
    assert_eq!(MAX_REPLY_BYTES, 262_144);
}

#[test]
fn the_calls_bound_the_last_call_passes_and_the_next_ends_the_session_refused() {
    let mut rig = Rig::with(Bounds { calls: 3, ..Bounds::DEFAULT });
    rig.open();
    for _ in 0..3 {
        assert_eq!(refused(&rig.look("get_asset")), "ok");
    }
    let out = rig.look("get_asset");
    assert_eq!(refused(&out), "call_limit");
    assert_eq!(rig.state(), Some(State::Refused));
    let record = out.ended.unwrap();
    assert_eq!(record.end, End::Refused(Refusal::CallLimit));
    assert_eq!(record.end.code(), "refused:call_limit");
    assert_eq!(record.counters.calls, 4);
    assert_eq!(record.counters.refusals.get("call_limit"), Some(&1));
    // The same request again is the stored reply; nothing more is counted.
    let again = Request::InSession {
        session: sid(1),
        seq: 4,
        call: SessionCall::Look { tool: "get_asset".into(), device_id: "asset-104".into() },
    };
    let replay = rig.send(&again);
    assert!(replay.call.replayed);
    assert_eq!(refused(&replay), "call_limit");
    assert_eq!(rig.ended.len(), 1, "the record is given once");
}

#[test]
fn the_looks_bound_refuses_the_next_look_and_the_session_stays_open() {
    let mut rig = Rig::new();
    rig.open();
    for n in 0..4u64 {
        let out = rig.look("related_events");
        let Ok(ReplyBody::Look(l)) = &out.reply.result else { panic!("{out:?}") };
        assert_eq!(l.looks_left, 3 - n);
    }
    assert_eq!(refused(&rig.look("get_asset")), "look_limit");
    assert_eq!(rig.state(), Some(State::Open));
    assert_eq!(refused(&rig.call(propose("block_address"))), "ok");
}

#[test]
fn the_proposals_bound_a_second_proposal_is_refused() {
    let mut rig = Rig::new();
    rig.open();
    // The first is refused by the check (class not the verdict's), and uses the one proposal.
    let mut p = propose("block_address");
    if let SessionCall::Propose(x) = &mut p {
        x.class = "restrict_guest".into();
    }
    assert_eq!(refused(&rig.call(p)), "class_mismatch");
    assert_eq!(refused(&rig.call(propose("block_address"))), "proposal_limit");
    assert_eq!(rig.state(), Some(State::Open));
    assert!(rig.fake.proposals.is_empty(), "nothing reached the embedder");
}

#[test]
fn the_undos_bound_a_second_undo_is_refused() {
    let mut rig = Rig::new();
    rig.fake.undo_answers = vec![UndoAnswer::Refused(EmbedderRefusal::Unavailable)];
    rig.open();
    rig.call(propose("block_address"));
    assert_eq!(refused(&rig.call(SessionCall::RequestUndo { proposal_id: pid(1) })), "embedder_unavailable");
    assert_eq!(rig.state(), Some(State::Decided));
    assert_eq!(refused(&rig.call(SessionCall::RequestUndo { proposal_id: pid(1) })), "undo_limit");
    assert_eq!(rig.fake.undos.len(), 1);
}

#[test]
fn the_wall_deadline_the_last_moment_passes_and_the_next_expires_the_session() {
    let mut rig = Rig::new();
    let out = rig.open();
    let Ok(ReplyBody::Case(c)) = &out.reply.result else { panic!() };
    assert_eq!(c.deadline_ms, (T0 + 900_000) as u64);
    // Keep the driver busy (never idle 300 s) up to the deadline.
    for step in [250_000, 250_000, 250_000, 150_000] {
        rig.now += step;
        assert_eq!(refused(&rig.call(SessionCall::ReadBack { proposal_id: pid(1) })), "call_not_allowed_in_open");
    }
    assert_eq!(rig.now, T0 + 900_000);
    rig.now += 1;
    let out = rig.look("get_asset");
    assert_eq!(refused(&out), "deadline_passed");
    assert_eq!(out.ended.as_ref().unwrap().end, End::Expired(Refusal::DeadlinePassed));
    assert_eq!(rig.state(), Some(State::Expired));
    // The same request again: the same reply. The next one: the state's refusal.
    let again = Request::InSession { session: sid(1), seq: rig.seq, call: SessionCall::Look { tool: "get_asset".into(), device_id: "asset-104".into() } };
    assert_eq!(rig.send(&again).bytes, out.bytes);
    assert_eq!(refused(&rig.look("get_asset")), "call_not_allowed_in_expired");
    assert_eq!(rig.ended.len(), 1);
}

#[test]
fn the_idle_limit_the_last_moment_passes_and_the_next_expires_the_session() {
    let mut rig = Rig::new();
    rig.open();
    rig.now += 300_000;
    assert_eq!(refused(&rig.look("get_asset")), "ok");
    rig.now += 300_001;
    let out = rig.look("get_asset");
    assert_eq!(refused(&out), "idle_limit");
    assert_eq!(out.ended.unwrap().end.code(), "expired:idle_limit");
}

#[test]
fn expire_from_the_embedders_timer_ends_a_session_once_and_next_case_then_opens_a_new_one() {
    let mut rig = Rig::new();
    rig.open();
    assert!(rig.door.expire(T0 + 300_000).is_none());
    let record = rig.door.expire(T0 + 300_001).unwrap();
    assert_eq!(record.end, End::Expired(Refusal::IdleLimit));
    assert!(rig.door.expire(T0 + 400_000).is_none(), "given once");
    rig.now = T0 + 400_000;
    let out = rig.open();
    assert_eq!(refused(&out), "ok");
    assert_eq!(rig.session, Some(sid(2)));
}

#[test]
fn next_case_after_a_session_died_unseen_ends_it_and_hands_out_the_next() {
    let mut rig = Rig::new();
    rig.open();
    rig.now += 1_000_000;
    let out = rig.open();
    assert_eq!(refused(&out), "ok");
    assert_eq!(out.ended.unwrap().end, End::Expired(Refusal::DeadlinePassed));
    assert_eq!(rig.state(), Some(State::Open));
}

#[test]
fn a_frame_and_texts_at_their_bound_pass_and_over_it_are_refused() {
    let mut rig = Rig::new();
    rig.open();
    // A request of exactly the frame bound passes; one byte more is refused.
    let r = rig.request(SessionCall::Look { tool: "get_asset".into(), device_id: "asset-104".into() });
    let mut bytes = r.encode();
    bytes.resize(MAX_REQUEST_BYTES, b' ');
    assert_eq!(refused(&rig.raw(&bytes)), "ok");
    bytes.push(b' ');
    assert_eq!(Request::parse(&bytes).unwrap_err(), Refusal::FrameTooLarge);
    assert_eq!(refused(&rig.raw(&bytes)), "frame_too_large");
    // The statement and the uncertainty lines.
    let mut close = Close {
        claim: Some(claim("none")),
        statement_untrusted: Some("s".repeat(400)),
        uncertainty_untrusted: Some(vec!["u".repeat(200); 8]),
    };
    let at = |c: &Close| {
        Request::InSession { session: sid(1), seq: 2, call: SessionCall::Close(c.clone()) }.encode()
    };
    assert!(Request::parse(&at(&close)).is_ok());
    close.statement_untrusted = Some("s".repeat(401));
    assert_eq!(Request::parse(&at(&close)).unwrap_err(), Refusal::TextTooLong);
    close.statement_untrusted = Some("\u{e9}".repeat(400));
    assert!(Request::parse(&at(&close)).is_ok(), "characters, not bytes");
    close.uncertainty_untrusted = Some(vec!["u".repeat(201)]);
    assert_eq!(Request::parse(&at(&close)).unwrap_err(), Refusal::TextTooLong);
    close.uncertainty_untrusted = Some(vec!["u".into(); 9]);
    assert_eq!(Request::parse(&at(&close)).unwrap_err(), Refusal::TooManyItems);
    // A label over 64 characters.
    let hello = |s: &str| {
        let mut v = Request::Hello(Claims { driver: label("a"), driver_version: label("1"), model_claimed: label("m") }).to_value();
        if let Value::Object(m) = &mut v {
            m.insert("model_claimed".into(), Value::from(s));
        }
        spud_proto::canonical::to_vec(&v)
    };
    assert!(Request::parse(&hello(&"m".repeat(64))).is_ok());
    assert_eq!(Request::parse(&hello(&"m".repeat(65))).unwrap_err(), Refusal::TextTooLong);
    assert_eq!(Request::parse(&hello("model a")).unwrap_err(), Refusal::BadValue);
}

// ---------------------------------------------------------------------------------------------
// seq.
// ---------------------------------------------------------------------------------------------

#[test]
fn seq_the_same_bytes_again_give_the_stored_reply_other_bytes_are_refused() {
    let mut rig = Rig::new();
    rig.open();
    let first = rig.request(SessionCall::Look { tool: "get_asset".into(), device_id: "asset-104".into() });
    let a = rig.send(&first);
    let b = rig.send(&first);
    assert_eq!(a.bytes, b.bytes);
    assert!(!a.call.replayed);
    assert!(b.call.replayed);
    assert_eq!(rig.door.counters().unwrap().calls, 1, "a replay is not counted");
    assert_eq!(rig.door.counters().unwrap().looks, 1);
    // The same seq with other bytes.
    let other = Request::InSession {
        session: sid(1),
        seq: 1,
        call: SessionCall::Look { tool: "related_events".into(), device_id: "asset-104".into() },
    };
    assert_eq!(refused(&rig.send(&other)), "seq_reuse");
    // A gap.
    let gap = Request::InSession { session: sid(1), seq: 3, call: SessionCall::GiveUp { reason: GiveUpReason::DriverFault } };
    assert_eq!(refused(&rig.send(&gap)), "seq_gap");
    assert_eq!(rig.state(), Some(State::Open), "a refused seq changes nothing");
    // The next seq is still 2.
    let second = Request::InSession {
        session: sid(1),
        seq: 2,
        call: SessionCall::Look { tool: "related_events".into(), device_id: "asset-104".into() },
    };
    assert_eq!(refused(&rig.send(&second)), "ok");
    // A step back: seq 1 again, even with its first bytes, is no longer the last.
    assert_eq!(refused(&rig.send(&first)), "seq_stale");
    let counters = rig.door.counters().unwrap();
    assert_eq!(counters.refusals.get("seq_reuse"), Some(&1));
    assert_eq!(counters.refusals.get("seq_gap"), Some(&1));
    assert_eq!(counters.refusals.get("seq_stale"), Some(&1));
    assert_eq!(counters.looks, 2);
}

#[test]
fn seq_zero_another_session_and_no_session_are_refused() {
    let mut rig = Rig::new();
    let look = |session: SessionId, seq| Request::InSession {
        session,
        seq,
        call: SessionCall::Look { tool: "get_asset".into(), device_id: "asset-104".into() },
    };
    assert_eq!(refused(&rig.send(&look(sid(1), 1))), "no_session");
    rig.open();
    assert_eq!(refused(&rig.send(&look(sid(9), 1))), "unknown_session");
    let mut zero = look(sid(1), 1).to_value();
    if let Value::Object(m) = &mut zero {
        m.insert("seq".into(), Value::from(0));
    }
    assert_eq!(refused(&rig.raw(&spud_proto::canonical::to_vec(&zero))), "bad_value");
    assert_eq!(refused(&rig.send(&look(sid(1), 1))), "ok");
}

// ---------------------------------------------------------------------------------------------
// Parsing.
// ---------------------------------------------------------------------------------------------

fn with_member(request: &Request, key: &str, value: Value) -> Vec<u8> {
    let mut v = request.to_value();
    if let Value::Object(m) = &mut v {
        m.insert(key.into(), value);
    }
    spud_proto::canonical::to_vec(&v)
}

#[test]
fn parsing_refuses_each_fault_with_its_fixed_code() {
    let look = Request::InSession {
        session: sid(1),
        seq: 1,
        call: SessionCall::Look { tool: "get_asset".into(), device_id: "asset-104".into() },
    };
    let p = |b: &[u8]| Request::parse(b).unwrap_err().code();
    assert_eq!(p(&with_member(&look, "extra", Value::from(1))), "unknown_member");
    assert_eq!(p(&with_member(&Request::NextCase, "session", Value::from("session-0001"))), "unknown_member");
    assert_eq!(p(&with_member(&look, "args", Value::Object(Default::default()))), "missing_member");
    assert_eq!(p(&with_member(&look, "seq", Value::from("1"))), "bad_type");
    assert_eq!(p(&with_member(&look, "schema", Value::from("spudguard.door.v2"))), "wrong_schema");
    assert_eq!(p(&with_member(&look, "call", Value::from("shell"))), "unknown_call");
    assert_eq!(p(br#"{"call":"next_case","schema":"spudguard.door.v1","call":"hello"}"#), "duplicate_key");
    assert_eq!(p(br#"{"call":"next_case","schema":"spudguard.door.v1","x":NaN}"#), "not_finite");
    assert_eq!(p(br#"{"call":"next_case","schema":"spudguard.door.v1","x":1.5}"#), "float_not_allowed");
    assert_eq!(p(br#"{"call":"next_case"}"#), "schema_missing");
    assert_eq!(p(b"not json"), "bad_json");
    assert_eq!(p(b""), "bad_json");
    let deep = format!(r#"{{"schema":"spudguard.door.v1","call":"next_case","x":{}1{}}}"#, "[".repeat(20), "]".repeat(20));
    assert_eq!(p(deep.as_bytes()), "too_deep");
    let mut propose_request = Request::InSession { session: sid(1), seq: 1, call: propose("block_address") };
    assert_eq!(p(&with_member(&propose_request, "target", Value::from("192.0.2.1 ; x"))), "bad_value");
    assert_eq!(p(&with_member(&propose_request, "target", Value::from("t".repeat(65)))), "text_too_long");
    assert_eq!(p(&with_member(&propose_request, "fingerprint", Value::from("ab"))), "bad_value");
    if let Request::InSession { call: SessionCall::Propose(x), .. } = &mut propose_request {
        x.target = Some("192.0.2.7".into());
    }
    assert!(Request::parse(&propose_request.encode()).is_ok());
    // A refusal of an unreadable request names no call and keeps nothing of it.
    let mut rig = Rig::new();
    let out = rig.raw(br#"{"call":"next_case","schema":"spudguard.door.v1","secret":"hunter2"}"#);
    assert_eq!(out.reply, Reply::unread(Refusal::UnknownMember));
    assert!(!String::from_utf8_lossy(&out.bytes).contains("hunter2"));
    assert_eq!(out.call.call, None);
}

#[test]
fn every_reply_says_trial_and_performs_nothing() {
    let mut rig = Rig::new();
    for out in [rig.hello(), rig.open(), rig.look("get_asset"), rig.raw(b"{}")] {
        let v = spud_proto::strict::parse(&out.bytes, &spud_proto::strict::Limits::default()).unwrap();
        assert_eq!(v.get("mode").and_then(Value::as_str), Some("trial"));
        assert_eq!(v.get("performs_nothing").and_then(Value::as_bool), Some(true));
        assert_eq!(v.get("schema").and_then(Value::as_str), Some(SCHEMA));
        assert!(v.get("ok").is_some() != v.get("refused").is_some());
    }
}

#[test]
fn every_refusal_code_is_fixed_and_round_trips() {
    for r in Refusal::ALL {
        assert_eq!(Refusal::parse(r.code()), Some(*r));
        assert!(r.code().bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
        let reply = Reply { call: Some(CallName::Look), session: Some(sid(1)), seq: Some(3), result: Err((*r).into()) };
        assert_eq!(Reply::parse(&reply.encode()).unwrap(), reply);
    }
    for s in State::ALL {
        assert_eq!(Refusal::not_allowed_in(s).code(), format!("call_not_allowed_in_{}", s.code()));
    }
}

mod props {
    use super::*;
    use proptest::prelude::*;

    fn word(re: &'static str) -> impl Strategy<Value = String> {
        proptest::string::string_regex(re).unwrap()
    }

    fn session_call() -> impl Strategy<Value = SessionCall> {
        prop_oneof![
            (word("[a-z_]{1,20}"), word("[A-Za-z0-9_.:-]{1,40}"))
                .prop_map(|(tool, device_id)| SessionCall::Look { tool, device_id }),
            (word("[a-z_]{1,20}"), proptest::option::of(word("[A-Za-z0-9.:/_-]{1,64}")), word("[a-z0-9_]{1,30}"), any::<bool>())
                .prop_map(|(class, target, undo, none)| {
                    let mut c = claim(if none { "none" } else { "block_address" });
                    c.fingerprint = "a".repeat(64);
                    SessionCall::Propose(Propose { claim: c, class, target, undo })
                }),
            word("[A-Za-z0-9_-]{1,64}").prop_map(|p| SessionCall::ReadBack { proposal_id: ProposalRef::new(&p).unwrap() }),
            word("[A-Za-z0-9_-]{1,64}").prop_map(|p| SessionCall::RequestUndo { proposal_id: ProposalRef::new(&p).unwrap() }),
            (
                any::<bool>(),
                proptest::option::of(".{0,400}"),
                proptest::option::of(proptest::collection::vec(".{0,200}", 0..=8))
            )
                .prop_map(|(v, statement_untrusted, uncertainty_untrusted)| SessionCall::Close(Close {
                    claim: v.then(|| claim("none")),
                    statement_untrusted,
                    uncertainty_untrusted,
                })),
            (0..4usize).prop_map(|i| SessionCall::GiveUp { reason: GiveUpReason::ALL[i] }),
        ]
    }

    fn request() -> impl Strategy<Value = Request> {
        prop_oneof![
            Just(Request::NextCase),
            (word("[A-Za-z0-9._:/@+-]{1,64}"), word("[A-Za-z0-9._:/@+-]{1,64}"), word("[A-Za-z0-9._:/@+-]{1,64}"))
                .prop_map(|(a, b, c)| Request::Hello(Claims { driver: label(&a), driver_version: label(&b), model_claimed: label(&c) })),
            (word("[A-Za-z0-9_-]{8,64}"), 1..=i64::MAX as u64, session_call())
                .prop_map(|(s, seq, call)| Request::InSession { session: SessionId::new(&s).unwrap(), seq, call }),
        ]
    }

    fn reply() -> impl Strategy<Value = Reply> {
        let body = prop_oneof![
            (0..=86_400u64).prop_map(|retry_after_s| (CallName::NextCase, ReplyBody::NoCase { retry_after_s })),
            word("[A-Za-z0-9_-]{1,64}").prop_map(|p| (CallName::Propose, ReplyBody::Proposed { proposal_id: ProposalRef::new(&p).unwrap() })),
            proptest::option::of(any::<u32>()).prop_map(|n| match n {
                Some(n) => (CallName::Close, ReplyBody::Closed { record_seq: Some(u64::from(n)) }),
                None => (CallName::GiveUp, ReplyBody::Closed { record_seq: None }),
            }),
            (any::<bool>(), any::<bool>()).prop_map(|(drill, verified)| {
                let mut d = would_act();
                if drill {
                    d.executor = Executor::Drill { verified };
                    d.plan = None;
                }
                let undo = drill.then_some(UndoDone::Undone { verified });
                (CallName::ReadBack, ReplyBody::ReadBack { proposal_id: pid(1), class: ActionClassCode::IsolateGuest, decision: d, undo })
            }),
        ];
        prop_oneof![
            body.prop_map(|(call, b)| Reply { call: Some(call), session: Some(sid(2)), seq: Some(5), result: Ok(b) }),
            (0..Refusal::ALL.len(), proptest::option::of(word("[a-z0-9_.:-]{1,64}"))).prop_map(|(i, d)| Reply {
                call: None,
                session: None,
                seq: None,
                result: Err(Refused { code: Refusal::ALL[i], detail: d.map(|d| code(&d)) }),
            }),
        ]
    }

    proptest! {
        #[test]
        fn no_panic_on_arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
            let _ = Request::parse(&bytes);
            let _ = Reply::parse(&bytes);
            let mut rig = Rig::new();
            rig.open();
            let out = rig.door.handle(T0, &bytes, &mut rig.fake);
            prop_assert!(Reply::parse(&out.bytes).is_ok());
        }

        #[test]
        fn no_panic_on_json_shaped_bytes(text in r#"\{("[a-z_]{1,12}":("[a-z0-9_ -]{0,12}"|[0-9]{1,3}|\[\]|\{\}|true|null),?){0,8}\}"#) {
            let _ = Request::parse(text.as_bytes());
            let mut rig = Rig::new();
            rig.open();
            let _ = rig.door.handle(T0, text.as_bytes(), &mut rig.fake);
        }

        #[test]
        fn every_valid_request_parses_to_itself_when_encoded_again(r in request()) {
            let bytes = r.encode();
            let back = Request::parse(&bytes).unwrap();
            prop_assert_eq!(&back, &r);
            prop_assert_eq!(back.encode(), bytes);
        }

        #[test]
        fn every_valid_reply_parses_to_itself_when_encoded_again(r in reply()) {
            let bytes = r.encode();
            let back = Reply::parse(&bytes).unwrap();
            prop_assert_eq!(&back, &r);
            prop_assert_eq!(back.encode(), bytes);
        }

        #[test]
        fn a_driver_that_sends_anything_never_passes_a_bound(calls in proptest::collection::vec(session_call(), 0..60)) {
            let mut rig = Rig::new();
            rig.open();
            for c in calls {
                rig.now += 1_000;
                let _ = rig.call(c);
            }
            if let Some(c) = rig.door.counters() {
                let b = Bounds::DEFAULT;
                prop_assert!(c.calls <= b.calls + 1);
                prop_assert!(c.looks <= b.looks);
                prop_assert!(c.proposals <= b.proposals);
                prop_assert!(c.undos <= b.undos);
            }
            prop_assert!(rig.ended.len() <= 1);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// look.
// ---------------------------------------------------------------------------------------------

#[test]
fn look_answers_only_from_the_stored_version_2_document() {
    let d = doc();
    let mut rig = Rig::new();
    rig.open();
    let served = |out: &Outcome| match &out.reply.result {
        Ok(ReplyBody::Look(LookReply { answer: LookAnswer::Served(v), .. })) => v.clone(),
        other => panic!("{other:?}"),
    };
    let asset = rig.look("get_asset");
    assert_eq!(served(&asset), *d.data().get("machine").unwrap());
    assert_eq!(asset.call.look.as_ref().unwrap().result_digest, Some(crate::util::digest(d.data().get("machine").unwrap())));
    let events = rig.look("related_events");
    assert_eq!(served(&events), *d.data().get("items").unwrap());
    let Ok(ReplyBody::Look(l)) = &events.reply.result else { panic!() };
    assert_eq!((l.delivered, l.dropped), (d.items().len() as u64, 0));
    // The result goes out under a member named untrusted.
    let v = spud_proto::strict::parse(&events.bytes, &spud_proto::strict::Limits::default()).unwrap();
    assert_eq!(v.get("ok").and_then(|o| o.get("untrusted_result")), d.data().get("items"));
    for tool in ["artifact_evidence", "reference_knowledge"] {
        let out = rig.look(tool);
        let Ok(ReplyBody::Look(l)) = &out.reply.result else { panic!() };
        assert_eq!(l.answer, LookAnswer::NotAvailable);
        assert_eq!(l.delivered, 0);
    }
    assert_eq!(refused(&rig.look("get_asset")), "look_limit");
}

#[test]
fn look_for_another_machine_or_an_unknown_tool_is_refused_and_uses_a_look() {
    let mut rig = Rig::new();
    rig.open();
    let other = rig.call(SessionCall::Look { tool: "get_asset".into(), device_id: "asset-105".into() });
    assert_eq!(refused(&other), "outside_incident_scope");
    assert!(!other.call.look.unwrap().device_matched);
    let shell = rig.call(SessionCall::Look { tool: "shell".into(), device_id: "asset-104".into() });
    assert_eq!(refused(&shell), "tool_not_allowed");
    assert_eq!(rig.door.counters().unwrap().looks, 2);
    assert_eq!(rig.state(), Some(State::Open));
}

// ---------------------------------------------------------------------------------------------
// propose.
// ---------------------------------------------------------------------------------------------

fn propose_with(edit: impl FnOnce(&mut Propose)) -> SessionCall {
    let mut call = propose("block_address");
    if let SessionCall::Propose(p) = &mut call {
        edit(p);
    }
    call
}

#[test]
fn propose_refuses_a_verdict_or_class_that_does_not_hold() {
    let unseen = || {
        propose_with(|p| {
            if let Value::Object(m) = &mut p.claim.verdict {
                m.insert("primary_evidence".into(), Value::Array(vec![Value::from(doc().seed_id()), Value::from("evt-unseen")]));
            }
        })
    };
    // The detail of `verdict_invalid` is the existing check's own code.
    let SessionCall::Propose(p) = unseen() else { panic!() };
    let existing = crate::evidence_v2::validate_reply(&p.claim.verdict, &crate::evidence_v2::EvidenceScope::of(&doc())).unwrap_err();
    let cases: Vec<(SessionCall, &str, Option<&str>)> = vec![
        (unseen(), "verdict_invalid", Some(existing.code())),
        (propose_with(|p| p.claim.fingerprint = "b".repeat(64)), "fingerprint_mismatch", None),
        (propose_with(|p| p.class = "restrict_guest".into()), "class_mismatch", None),
        (propose_with(|p| p.class = "delete_everything".into()), "unknown_class", None),
        (propose_with(|p| p.class = "none".into()), "class_none", None),
    ];
    for (call, want, detail) in cases {
        let mut rig = Rig::new();
        rig.open();
        let out = rig.call(call);
        assert_eq!(refused(&out), want);
        let Err(r) = &out.reply.result else { panic!() };
        assert_eq!(r.detail.as_ref().map(Code::as_str), detail, "{want}");
        assert!(rig.fake.proposals.is_empty());
        assert_eq!(rig.state(), Some(State::Open));
    }
}

#[test]
fn propose_hands_the_embedder_a_checked_proposal_with_claims_only_as_claims() {
    let mut rig = Rig::new();
    rig.hello();
    rig.open();
    let out = rig.call(propose_with(|p| {
        p.target = Some("192.0.2.77".into());
        p.undo = "some_undo".into();
    }));
    assert_eq!(out.reply.result, Ok(ReplyBody::Proposed { proposal_id: pid(1) }));
    let p = &rig.fake.proposals[0];
    assert_eq!(p.class, ActionClassCode::BlockAddress);
    assert_eq!(p.target_claimed.as_deref(), Some("192.0.2.77"));
    assert_eq!(p.undo_claimed, "some_undo");
    assert_eq!(p.fingerprint, doc().fingerprint());
    assert_eq!(p.review.own_ids, vec![doc().seed_id().to_owned()]);
    assert_eq!(p.claims.as_ref().unwrap().model_claimed, label("model-a"));
    assert_eq!(rig.state(), Some(State::Decided));
    // read_back gives back what the embedder answered, executor not performed.
    let rb = rig.call(SessionCall::ReadBack { proposal_id: pid(1) });
    let Ok(ReplyBody::ReadBack { decision, class, undo, .. }) = &rb.reply.result else { panic!() };
    assert_eq!((decision, *class, *undo), (&would_act(), ActionClassCode::BlockAddress, None));
    let v = spud_proto::strict::parse(&rb.bytes, &spud_proto::strict::Limits::default()).unwrap();
    assert_eq!(v.get("ok").and_then(|o| o.get("executor")).and_then(|e| e.get("performed")), Some(&Value::Bool(false)));
    assert_eq!(refused(&rig.call(SessionCall::ReadBack { proposal_id: pid(2) })), "unknown_proposal");
}

#[test]
fn the_embedders_refusals_come_back_with_their_codes() {
    for (r, want) in [
        (EmbedderRefusal::TargetMismatch, "target_mismatch"),
        (EmbedderRefusal::UndoMismatch, "undo_mismatch"),
        (EmbedderRefusal::ClassNotOnTable, "class_not_on_table"),
        (EmbedderRefusal::Unavailable, "embedder_unavailable"),
    ] {
        let mut rig = Rig::new();
        rig.fake.propose_refusal = Some(r);
        rig.open();
        assert_eq!(refused(&rig.call(propose("block_address"))), want);
        assert_eq!(rig.state(), Some(State::Open));
    }
}

#[test]
fn undo_only_after_would_act_and_only_once() {
    // Before a decision that would act.
    let mut rig = Rig::new();
    rig.fake.decision = Decision { code: DecisionCode::NoAction, plan: None, ..would_act() };
    rig.open();
    rig.call(propose("block_address"));
    assert_eq!(refused(&rig.call(SessionCall::RequestUndo { proposal_id: pid(1) })), "undo_without_would_act");
    assert!(rig.fake.undos.is_empty());
    // After would_act: once, then the state refuses a second.
    let mut rig = Rig::new();
    rig.fake.undo_answers = vec![UndoAnswer::Undone { verified: true }];
    rig.open();
    rig.call(propose("block_address"));
    assert_eq!(refused(&rig.call(SessionCall::RequestUndo { proposal_id: pid(2) })), "unknown_proposal");
    let out = rig.call(SessionCall::RequestUndo { proposal_id: pid(1) });
    assert_eq!(out.reply.result, Ok(ReplyBody::Undo { proposal_id: pid(1), undo: UndoDone::Undone { verified: true } }));
    assert_eq!(refused(&rig.call(SessionCall::RequestUndo { proposal_id: pid(1) })), "call_not_allowed_in_undone");
    let rb = rig.call(SessionCall::ReadBack { proposal_id: pid(1) });
    let Ok(ReplyBody::ReadBack { undo, .. }) = rb.reply.result else { panic!() };
    assert_eq!(undo, Some(UndoDone::Undone { verified: true }));
    assert_eq!(rig.fake.undos.len(), 1);
}

#[test]
fn the_executor_says_performed_only_when_the_embedder_says_a_drill_double_did() {
    let mut rig = Rig::new();
    rig.fake.decision = Decision { executor: Executor::Drill { verified: true }, ..would_act() };
    rig.open();
    rig.call(propose("block_address"));
    let rb = rig.call(SessionCall::ReadBack { proposal_id: pid(1) });
    let v = spud_proto::strict::parse(&rb.bytes, &spud_proto::strict::Limits::default()).unwrap();
    let e = v.get("ok").and_then(|o| o.get("executor")).unwrap();
    assert_eq!(e.get("performed"), Some(&Value::Bool(true)));
    assert_eq!(e.get("by").and_then(Value::as_str), Some("drill_double"));
}

// ---------------------------------------------------------------------------------------------
// close and give_up.
// ---------------------------------------------------------------------------------------------

#[test]
fn close_keeps_the_drivers_words_cleaned_and_masked() {
    let mut rig = Rig::new();
    rig.open();
    let out = rig.call(SessionCall::Close(Close {
        claim: Some(claim("none")),
        statement_untrusted: Some("The log said login user=robin password=hunter2 ok, so it is routine.".into()),
        uncertainty_untrusted: Some(vec!["Authorization: Bearer abcdef123456 next".into(), "Plain line\u{e9}.".into()]),
    }));
    assert_eq!(out.reply.result, Ok(ReplyBody::Closed { record_seq: Some(7) }));
    let closing = &rig.fake.closings[0];
    let statement = closing.statement.as_ref().unwrap();
    assert_eq!(statement.text, format!("The log said login user=robin password={MASK} ok, so it is routine."));
    assert!(statement.cut);
    assert!(!statement.text.contains("hunter2"));
    assert_eq!(closing.uncertainty[0].text, format!("Authorization: Bearer {MASK} next"));
    assert_eq!(closing.uncertainty[1].text, "Plain line?.");
    assert_eq!(closing.uncertainty[1].non_ascii, 1);
    assert!(closing.review.is_some());
    let record = out.ended.unwrap();
    assert_eq!(record.end, End::Closed);
    assert_eq!(record.closing.as_ref(), Some(closing));
    assert!(!format!("{record:?}").contains("hunter2"));
}

#[test]
fn close_needs_a_verdict_only_when_nothing_was_proposed() {
    let mut rig = Rig::new();
    rig.open();
    assert_eq!(refused(&rig.call(close_plain())), "verdict_required");
    let mut wrong = claim("none");
    wrong.fingerprint = "c".repeat(64);
    let c = SessionCall::Close(Close { claim: Some(wrong), ..Close::default() });
    assert_eq!(refused(&rig.call(c)), "fingerprint_mismatch");
    rig.call(propose("block_address"));
    assert_eq!(refused(&rig.call(close_with_verdict())), "verdict_already_given");
    assert_eq!(refused(&rig.call(close_plain())), "ok");
    let closing = &rig.fake.closings[0];
    assert_eq!((closing.review.is_none(), closing.proposal_id.clone()), (true, Some(pid(1))));
}

#[test]
fn give_up_ends_the_session_with_its_reason() {
    let mut rig = Rig::new();
    rig.open();
    let out = rig.call(SessionCall::GiveUp { reason: GiveUpReason::ModelUnavailable });
    assert_eq!(out.reply.result, Ok(ReplyBody::Closed { record_seq: None }));
    assert_eq!(out.ended.unwrap().end.code(), "gave_up:model_unavailable");
}

// ---------------------------------------------------------------------------------------------
// next_case and hello.
// ---------------------------------------------------------------------------------------------

#[test]
fn next_case_hands_out_the_stored_document_or_says_when_to_ask_again() {
    let mut rig = Rig::new();
    rig.fake.cases = false;
    let out = rig.open();
    assert_eq!(out.reply.result, Ok(ReplyBody::NoCase { retry_after_s: 600 }));
    rig.fake.cases = true;
    let out = rig.open();
    let Ok(ReplyBody::Case(c)) = &out.reply.result else { panic!() };
    assert_eq!(&c.document, doc().data());
    assert_eq!(c.fingerprint, doc().fingerprint());
    assert_eq!(c.seed_event_id, doc().seed_id());
    assert_eq!(c.next_seq, 1);
    assert_eq!(c.classes_on_table, vec![ActionClassCode::BlockAddress, ActionClassCode::RestrictGuest]);
    assert_eq!(refused(&rig.open()), "session_open");
}

#[test]
fn an_embedder_that_reuses_a_session_id_is_refused() {
    let mut rig = Rig::new();
    rig.fake.reuse_session = true;
    rig.open();
    rig.call(SessionCall::GiveUp { reason: GiveUpReason::DriverFault });
    assert_eq!(refused(&rig.open()), "embedder_fault");
}

#[test]
fn hello_records_the_claims_and_answers_bounds_and_catalogue() {
    let mut rig = Rig::new();
    let out = rig.hello();
    assert_eq!(out.reply.result, Ok(ReplyBody::Hello { door_version: 1, bounds: Bounds::DEFAULT }));
    let v = spud_proto::strict::parse(&out.bytes, &spud_proto::strict::Limits::default()).unwrap();
    let catalogue = v.get("ok").and_then(|o| o.get("catalogue")).unwrap();
    let want: Vec<Value> = crate::verdict_v2::proposal_codes().into_iter().filter(|c| *c != "none").map(Value::from).collect();
    assert_eq!(catalogue, &Value::Array(want));
    rig.open();
    rig.call(SessionCall::GiveUp { reason: GiveUpReason::NoDecision });
    assert_eq!(rig.ended[0].claims.as_ref().unwrap().driver, label("driver-a"));
}

// ---------------------------------------------------------------------------------------------
// The contract fixtures.
// ---------------------------------------------------------------------------------------------

/// The fixtures: one exchange per file pair, made by this encoder from a scripted run.
fn fixture_run() -> Vec<(String, Vec<u8>, Vec<u8>)> {
    let mut rig = Rig::new();
    let mut out: Vec<(String, Vec<u8>, Vec<u8>)> = Vec::new();
    let mut push = |name: &str, request: Vec<u8>, rig: &mut Rig| {
        let reply = rig.raw(&request).bytes;
        out.push((name.to_owned(), request, reply));
    };
    rig.fake.cases = false;
    push("01-hello", Request::Hello(Claims { driver: label("driver-a"), driver_version: label("0.1.0"), model_claimed: label("model-a") }).encode(), &mut rig);
    push("02-next-case-none", Request::NextCase.encode(), &mut rig);
    rig.fake.cases = true;
    rig.now += 60_000;
    push("03-next-case", Request::NextCase.encode(), &mut rig);
    rig.session = Some(sid(1));
    let r = rig.request(SessionCall::Look { tool: "get_asset".into(), device_id: "asset-104".into() });
    push("04-look-get-asset", r.encode(), &mut rig);
    let r = rig.request(SessionCall::Look { tool: "related_events".into(), device_id: "asset-104".into() });
    push("05-look-related-events", r.encode(), &mut rig);
    let r = rig.request(SessionCall::Look { tool: "artifact_evidence".into(), device_id: "asset-104".into() });
    push("06-look-not-available", r.encode(), &mut rig);
    let r = rig.request(SessionCall::Look { tool: "get_asset".into(), device_id: "asset-105".into() });
    push("07-refused-outside-incident-scope", r.encode(), &mut rig);
    let r = rig.request(SessionCall::ReadBack { proposal_id: pid(1) });
    push("08-refused-call-not-allowed-in-open", r.encode(), &mut rig);
    let r = rig.request(propose_with(|p| p.target = Some("192.0.2.77".into())));
    push("09-propose", r.encode(), &mut rig);
    let reuse = Request::InSession { session: sid(1), seq: rig.seq, call: SessionCall::ReadBack { proposal_id: pid(1) } };
    push("10-refused-seq-reuse", reuse.encode(), &mut rig);
    let r = rig.request(SessionCall::ReadBack { proposal_id: pid(1) });
    push("11-read-back", r.encode(), &mut rig);
    let r = rig.request(SessionCall::RequestUndo { proposal_id: pid(1) });
    push("12-request-undo", r.encode(), &mut rig);
    let r = rig.request(SessionCall::Close(Close {
        claim: None,
        statement_untrusted: Some("Made-up closing statement.".into()),
        uncertainty_untrusted: Some(vec!["Made-up uncertainty.".into()]),
    }));
    push("13-close", r.encode(), &mut rig);
    let unknown = with_member(&Request::NextCase, "extra", Value::from(1));
    push("14-refused-unknown-member", unknown, &mut rig);
    push("15-refused-duplicate-key", br#"{"call":"next_case","call":"hello","schema":"spudguard.door.v1"}"#.to_vec(), &mut rig);
    rig.now += 60_000;
    push("16-next-case-second", Request::NextCase.encode(), &mut rig);
    rig.session = Some(sid(2));
    rig.seq = 0;
    let r = rig.request(SessionCall::GiveUp { reason: GiveUpReason::NoDecision });
    push("17-give-up", r.encode(), &mut rig);
    out
}

#[test]
fn the_contract_fixtures_are_this_encoders_and_read_back() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/door-contract");
    let write = std::env::var("SPUD_DOOR_FIXTURES").as_deref() == Ok("write");
    let run = fixture_run();
    let mut names = Vec::new();
    for (name, request, reply) in &run {
        let req_path = dir.join(format!("{name}.request.json"));
        let rep_path = dir.join(format!("{name}.reply.json"));
        if write {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&req_path, request).unwrap();
            std::fs::write(&rep_path, reply).unwrap();
        }
        let req_file = std::fs::read(&req_path).unwrap();
        let rep_file = std::fs::read(&rep_path).unwrap();
        assert_eq!(&req_file, request, "{name}: regenerate with SPUD_DOOR_FIXTURES=write");
        assert_eq!(&rep_file, reply, "{name}: regenerate with SPUD_DOOR_FIXTURES=write");
        // Read back: the reply parses to itself; a readable request too.
        let parsed = Reply::parse(&rep_file).unwrap();
        assert_eq!(parsed.encode(), rep_file);
        match Request::parse(&req_file) {
            Ok(r) => assert_eq!(r.encode(), req_file, "{name}"),
            Err(code) => assert_eq!(parsed.result.as_ref().unwrap_err().code, code, "{name}"),
        }
        names.push(format!("{name}.request.json"));
        names.push(format!("{name}.reply.json"));
    }
    // No stray file.
    let mut on_disk: Vec<String> =
        std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    on_disk.sort();
    names.sort();
    assert_eq!(on_disk, names);
}

// ---------------------------------------------------------------------------------------------
// The door holds no power.
// ---------------------------------------------------------------------------------------------

#[test]
fn the_door_source_reaches_nothing_that_performs() {
    let files = [include_str!("../door.rs"), include_str!("session.rs"), include_str!("wire.rs"), include_str!("bounds.rs")];
    for text in files {
        for word in [
            "std::fs", "std::net", "std::process", "std::thread", "tokio", "reqwest", "rusqlite", "spud_store", "SystemTime",
            "Instant", "ledger", "outbox", "execd", "set_mode", "unsafe",
        ] {
            assert!(!text.contains(word), "the door must not use {word}");
        }
        // Nothing of the version 1 projection.
        assert!(!text.contains("CaseEvidence"));
        assert!(!text.contains("projector"));
    }
}

// ---------------------------------------------------------------------------------------------
// Accessors for the embedder.
// ---------------------------------------------------------------------------------------------

#[test]
fn door_claims_gives_what_the_last_accepted_hello_claimed() {
    let mut rig = Rig::new();
    assert_eq!(rig.door.claims(), None);
    rig.hello();
    let first = Claims { driver: label("driver-a"), driver_version: label("0.1.0"), model_claimed: label("model-a") };
    assert_eq!(rig.door.claims(), Some(&first));
    // A refused hello (a label outside its characters) leaves the claims as they were.
    let mut bad = Request::Hello(first.clone()).to_value();
    if let Value::Object(m) = &mut bad {
        m.insert("model_claimed".into(), Value::from("model b"));
    }
    assert_eq!(refused(&rig.raw(&spud_proto::canonical::to_vec(&bad))), "bad_value");
    assert_eq!(rig.door.claims(), Some(&first));
    // A later hello replaces them.
    let second = Claims { driver: label("driver-b"), driver_version: label("2"), model_claimed: label("model-b") };
    rig.send(&Request::Hello(second.clone()));
    assert_eq!(rig.door.claims(), Some(&second));
}

#[test]
fn the_documents_accessors_give_exactly_what_look_serves() {
    let d = doc();
    assert_eq!(d.machine_value(), d.data().get("machine").unwrap());
    assert_eq!(d.item_values(), d.data().get("items").and_then(Value::as_array).unwrap().as_slice());
    assert!(d.item_values().iter().all(|i| i.get("device_id").and_then(Value::as_str) == Some("asset-104")));
    let mut rig = Rig::new();
    rig.open();
    for (tool, want) in [("get_asset", d.machine_value().clone()), ("related_events", Value::Array(d.item_values().to_vec()))] {
        let out = rig.look(tool);
        let Ok(ReplyBody::Look(LookReply { answer: LookAnswer::Served(v), .. })) = &out.reply.result else { panic!() };
        assert_eq!(v, &want, "{tool}");
    }
}

#[test]
fn the_undo_codes_are_the_managers_set_and_a_proposal_still_carries_any_code_as_a_claim() {
    let codes: Vec<&str> = UndoCode::ALL.iter().map(|c| c.code()).collect();
    assert_eq!(codes, ["kernel_timeout", "lease_ends", "nothing_to_undo", "exact_undo"]);
    for c in UndoCode::ALL {
        assert_eq!(UndoCode::parse(c.code()), Some(*c));
    }
    assert_eq!(UndoCode::parse("rollback"), None);
    let r = Request::InSession { session: sid(1), seq: 1, call: propose_with(|p| p.undo = "rollback".into()) };
    assert_eq!(Request::parse(&r.encode()).unwrap(), r, "the library takes no decision on the code");
}
