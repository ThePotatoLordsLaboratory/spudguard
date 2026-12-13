//! The door's messages: every request and reply, strict parsing and one canonical encoding.
//!
//! A message is canonical JSON version 2 (`spud_proto::canonical::v2`: integers only, depth at
//! most 16, a `schema` member) and is carried in one frame by the transport, which is not in this
//! crate. Parsing is strict: a duplicate key, a number that is not finite, a float, an unknown
//! member, a missing member, a member of the wrong type, text over its bound and a message over
//! its frame bound are each refused with a fixed [`Refusal`] code. Encoding is the canonical form,
//! so a valid message parses to itself when encoded again, byte for byte.

use super::bounds::{Bounds, MAX_REPLY_BYTES, MAX_REQUEST_BYTES};
use crate::evidence_v2::EvidenceV2;
use crate::util::char_len;
use spud_proto::canonical::v2::{self, V2Error, V2Limits};
use spud_proto::types::verdict::ActionClassCode;
use spud_proto::{Map, Value};

/// `schema` of every request and every reply.
pub const SCHEMA: &str = "spudguard.door.v1";
/// `door_version` in the reply to `hello`.
pub const DOOR_VERSION: i64 = 1;
/// `mode` of every reply. The door has no other mode.
pub const MODE: &str = "trial";

/// Most characters of a label the driver claims (`driver`, `driver_version`, `model_claimed`).
pub const LABEL_MAX: usize = 64;
/// Most characters of the closing statement (`statement_untrusted`).
pub const STATEMENT_MAX: usize = 400;
/// Most uncertainty lines (`uncertainty_untrusted`).
pub const UNCERTAINTY_LINES_MAX: usize = 8;
/// Most characters of one uncertainty line.
pub const UNCERTAINTY_LINE_MAX: usize = 200;
/// Most characters of a target the driver claims.
pub const TARGET_MAX: usize = 64;
/// Most characters of a code (a tool name, a class, an undo code, a reason).
pub const CODE_MAX: usize = 64;
/// Most characters of a device id, a case id or an event id in a message.
pub const ID_MAX: usize = 128;
/// Most reasons in a decision.
pub const REASONS_MAX: usize = 16;
/// Longest `retry_after_s` the door passes on (one day).
pub const RETRY_AFTER_MAX_S: u64 = 86_400;

fn request_limits() -> V2Limits {
    V2Limits {
        max_bytes: MAX_REQUEST_BYTES,
        max_depth: v2::MAX_DEPTH,
        max_object_fields: 64,
        max_array_len: 64,
        max_string_bytes: MAX_REQUEST_BYTES,
    }
}

fn reply_limits() -> V2Limits {
    V2Limits {
        max_bytes: MAX_REPLY_BYTES,
        max_depth: v2::MAX_DEPTH,
        max_object_fields: 64,
        max_array_len: 64,
        max_string_bytes: MAX_REPLY_BYTES,
    }
}

// ---------------------------------------------------------------------------------------------
// Codes.
// ---------------------------------------------------------------------------------------------

/// A session's state. `Open`, `Decided` and `Undone` are live; the other four end a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum State {
    /// A case is handed out; look-ups and one proposal are allowed.
    Open,
    /// The proposal was taken and the action step answered.
    Decided,
    /// An undo was answered.
    Undone,
    /// Ended by `close`.
    Closed,
    /// Ended by `give_up`.
    GaveUp,
    /// Ended by the door: the calls bound was reached.
    Refused,
    /// Ended by the clock: the wall deadline passed or the driver was idle too long.
    Expired,
}

impl State {
    /// Every state.
    pub const ALL: [State; 7] =
        [State::Open, State::Decided, State::Undone, State::Closed, State::GaveUp, State::Refused, State::Expired];
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            State::Open => "open",
            State::Decided => "decided",
            State::Undone => "undone",
            State::Closed => "closed",
            State::GaveUp => "gave_up",
            State::Refused => "refused",
            State::Expired => "expired",
        }
    }
    /// From the code.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|x| x.code() == s)
    }
    /// The session is over: no call but a replay of the last one changes anything.
    pub fn ends(self) -> bool {
        !matches!(self, State::Open | State::Decided | State::Undone)
    }
}

macro_rules! codes {
    ($(#[$m:meta])* $name:ident { $($(#[$vm:meta])* $v:ident = $c:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum $name { $($(#[$vm])* $v),+ }
        impl $name {
            /// Every value, in a fixed order.
            pub const ALL: &'static [$name] = &[$($name::$v),+];
            /// Stable code.
            pub fn code(self) -> &'static str {
                match self { $($name::$v => $c),+ }
            }
            /// From the code.
            pub fn parse(s: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|x| x.code() == s)
            }
        }
    };
}

codes!(
    /// Why a request was refused. Every code is fixed; none carries text from the request.
    Refusal {
        /// The request is longer than [`MAX_REQUEST_BYTES`].
        FrameTooLarge = "frame_too_large",
        /// Not JSON, not UTF-8, trailing data, an integer out of range, a lone surrogate.
        BadJson = "bad_json",
        /// A key appears twice in one object.
        DuplicateKey = "duplicate_key",
        /// `NaN`, `Infinity` or a number that overflows.
        NotFinite = "not_finite",
        /// A number with a fraction or an exponent (messages carry integers only).
        FloatNotAllowed = "float_not_allowed",
        /// Nested deeper than 16.
        TooDeep = "too_deep",
        /// Too many members, elements or string bytes in one container.
        OverBudget = "over_budget",
        /// No `schema` string at the top.
        SchemaMissing = "schema_missing",
        /// `schema` is not `spudguard.door.v1`.
        WrongSchema = "wrong_schema",
        /// `call` is not one of the eight calls.
        UnknownCall = "unknown_call",
        /// A required member is missing.
        MissingMember = "missing_member",
        /// A member this call does not have.
        UnknownMember = "unknown_member",
        /// A member of the wrong type.
        BadType = "bad_type",
        /// Text over its bound (refused, never cut).
        TextTooLong = "text_too_long",
        /// A value outside its form or its list.
        BadValue = "bad_value",
        /// A list over its bound.
        TooManyItems = "too_many_items",
        /// A session call when the door has no session at all.
        NoSession = "no_session",
        /// A session id that is not the door's session.
        UnknownSession = "unknown_session",
        /// `next_case` while a session is live.
        SessionOpen = "session_open",
        /// The last `seq` again with other bytes.
        SeqReuse = "seq_reuse",
        /// A `seq` before the last one.
        SeqStale = "seq_stale",
        /// A `seq` past the next one.
        SeqGap = "seq_gap",
        /// The call is not allowed in state `open`.
        NotAllowedInOpen = "call_not_allowed_in_open",
        /// The call is not allowed in state `decided`.
        NotAllowedInDecided = "call_not_allowed_in_decided",
        /// The call is not allowed in state `undone`.
        NotAllowedInUndone = "call_not_allowed_in_undone",
        /// The session was closed.
        NotAllowedInClosed = "call_not_allowed_in_closed",
        /// The driver gave up.
        NotAllowedInGaveUp = "call_not_allowed_in_gave_up",
        /// The door ended the session.
        NotAllowedInRefused = "call_not_allowed_in_refused",
        /// The session expired.
        NotAllowedInExpired = "call_not_allowed_in_expired",
        /// The calls bound is reached; the session ends `refused`.
        CallLimit = "call_limit",
        /// The look-ups bound is reached.
        LookLimit = "look_limit",
        /// The proposals bound is reached.
        ProposalLimit = "proposal_limit",
        /// The undo requests bound is reached.
        UndoLimit = "undo_limit",
        /// The wall deadline passed; the session ends `expired`.
        DeadlinePassed = "deadline_passed",
        /// The driver was idle too long; the session ends `expired`.
        IdleLimit = "idle_limit",
        /// `look` with a tool that is not one of the four.
        ToolNotAllowed = "tool_not_allowed",
        /// `look` for a machine other than the session's own.
        OutsideIncidentScope = "outside_incident_scope",
        /// The verdict fails the reviewer-answer check; `detail` has the check's code.
        VerdictInvalid = "verdict_invalid",
        /// The verdict names another document's fingerprint.
        FingerprintMismatch = "fingerprint_mismatch",
        /// `class` is not one of the verdict contract's proposal codes.
        UnknownClass = "unknown_class",
        /// `class` is `none`: there is nothing to propose (close with the verdict instead).
        ClassNone = "class_none",
        /// `class` is not the verdict's own `proposed_action`.
        ClassMismatch = "class_mismatch",
        /// `close` with nothing proposed and no verdict.
        VerdictRequired = "verdict_required",
        /// `close` with a verdict after a proposal was taken.
        VerdictAlreadyGiven = "verdict_already_given",
        /// A `proposal_id` that is not the session's proposal.
        UnknownProposal = "unknown_proposal",
        /// `request_undo` when the action step did not answer `would_act`.
        UndoWithoutWouldAct = "undo_without_would_act",
        /// The embedder: the driver's target is not the one the manager built.
        TargetMismatch = "target_mismatch",
        /// The embedder: the undo is not the class's own.
        UndoMismatch = "undo_mismatch",
        /// The embedder: the class is not on the table for this case.
        ClassNotOnTable = "class_not_on_table",
        /// The embedder could not answer now.
        EmbedderUnavailable = "embedder_unavailable",
        /// The embedder answered something the door cannot use.
        EmbedderFault = "embedder_fault",
        /// The reply would be over [`MAX_REPLY_BYTES`].
        ReplyTooLarge = "reply_too_large",
    }
);

impl Refusal {
    /// `call_not_allowed_in_<state>`.
    pub fn not_allowed_in(state: State) -> Self {
        match state {
            State::Open => Refusal::NotAllowedInOpen,
            State::Decided => Refusal::NotAllowedInDecided,
            State::Undone => Refusal::NotAllowedInUndone,
            State::Closed => Refusal::NotAllowedInClosed,
            State::GaveUp => Refusal::NotAllowedInGaveUp,
            State::Refused => Refusal::NotAllowedInRefused,
            State::Expired => Refusal::NotAllowedInExpired,
        }
    }

    fn from_v2(e: &V2Error) -> Self {
        match e.code() {
            "v2_too_large" | "json_too_large" => Refusal::FrameTooLarge,
            "duplicate_json_key" => Refusal::DuplicateKey,
            "nonfinite_json" => Refusal::NotFinite,
            "json_float_not_allowed" | "v2_float_not_allowed" => Refusal::FloatNotAllowed,
            "json_too_deep" | "v2_too_deep" => Refusal::TooDeep,
            "json_budget" | "v2_budget" => Refusal::OverBudget,
            "v2_schema_required" => Refusal::SchemaMissing,
            _ => Refusal::BadJson,
        }
    }
}

codes!(
    /// The eight calls.
    CallName {
        /// Say who the driver claims to be; learn the bounds and the catalogue.
        Hello = "hello",
        /// Take one waiting case, or learn when to ask again.
        NextCase = "next_case",
        /// One look-up over the session's document.
        Look = "look",
        /// Hand in a verdict and the class it proposes.
        Propose = "propose",
        /// Read what the action step answered.
        ReadBack = "read_back",
        /// Ask for the decision's undo.
        RequestUndo = "request_undo",
        /// End the session with a statement.
        Close = "close",
        /// End the session without one.
        GiveUp = "give_up",
    }
);

impl CallName {
    /// The call carries `session` and `seq`.
    pub fn in_session(self) -> bool {
        !matches!(self, CallName::Hello | CallName::NextCase)
    }
}

codes!(
    /// Why a driver gave up.
    GiveUpReason {
        /// Its model did not answer.
        ModelUnavailable = "model_unavailable",
        /// Its model answered something unusable.
        ModelInvalid = "model_invalid",
        /// The driver itself failed.
        DriverFault = "driver_fault",
        /// The model reached no decision.
        NoDecision = "no_decision",
    }
);

codes!(
    /// What the action step answered (design section 2).
    DecisionCode {
        /// It would act now.
        WouldAct = "would_act",
        /// It would act after its wait.
        WouldActAfterWait = "would_act_after_wait",
        /// It would not act.
        NoAction = "no_action",
        /// It would show the owner a card.
        Card = "card",
        /// It did not decide.
        NotDecided = "not_decided",
        /// The manager built no proposal from its facts.
        NotProposed = "not_proposed",
        /// It refused because the class is live.
        RefusedLive = "refused_live",
    }
);

codes!(
    /// The undo codes a driver may send with a proposal (`undo`). Which class has which is the
    /// manager's, and the manager checks it (`undo_mismatch`); this library only names the set.
    /// `Propose::undo` stays a code string, so an unknown code still reaches the manager as a
    /// claim and is refused there.
    UndoCode {
        /// A block that ends by itself (the kernel's timeout).
        KernelTimeout = "kernel_timeout",
        /// A restriction or isolation that ends with its lease.
        LeaseEnds = "lease_ends",
        /// Read-only collection: nothing to undo.
        NothingToUndo = "nothing_to_undo",
        /// A fix with an exact, tested undo.
        ExactUndo = "exact_undo",
    }
);

// ---------------------------------------------------------------------------------------------
// Bounded words.
// ---------------------------------------------------------------------------------------------

fn label_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'@' | b'+' | b'-')
}
fn code_char(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b':' | b'-')
}
fn id_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-')
}
fn token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}
fn target_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'/' | b'_' | b'-')
}

fn word(s: &str, min: usize, max: usize, ok: fn(u8) -> bool) -> Result<(), Refusal> {
    if s.len() > max {
        return Err(Refusal::TextTooLong);
    }
    if s.len() < min || !s.bytes().all(ok) {
        return Err(Refusal::BadValue);
    }
    Ok(())
}

macro_rules! bounded {
    ($(#[$m:meta])* $name:ident, $min:expr, $max:expr, $ok:path) => {
        $(#[$m])*
        #[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(String);
        impl $name {
            /// Checked: refused when empty, too long or outside its characters.
            pub fn new(s: &str) -> Result<Self, Refusal> {
                word(s, $min, $max, $ok).map(|()| $name(s.to_owned()))
            }
            /// The text.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
    };
}

bounded!(
    /// A label the driver claims: 1 to 64 of `[A-Za-z0-9._:/@+-]`. Never used for a decision.
    Label, 1, LABEL_MAX, label_char
);
bounded!(
    /// A fixed code from the embedder (a reason, an agreement, an undo): 1 to 64 of `[a-z0-9_.:-]`.
    Code, 1, CODE_MAX, code_char
);
bounded!(
    /// A session id, made by the embedder: 8 to 64 of `[A-Za-z0-9_-]`.
    SessionId, 8, 64, token_char
);
bounded!(
    /// A proposal id, made by the embedder: 1 to 64 of `[A-Za-z0-9_-]`.
    ProposalRef, 1, 64, token_char
);
bounded!(
    /// A case id as the manager names it: 1 to 128 of `[A-Za-z0-9_.:-]`.
    CaseRef, 1, ID_MAX, id_char
);

/// What the driver says about itself and its model, from `hello`. Claims only: the door records
/// them and decides nothing with them (coordinator's decision 6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claims {
    /// `driver`.
    pub driver: Label,
    /// `driver_version`.
    pub driver_version: Label,
    /// `model_claimed`.
    pub model_claimed: Label,
}

// ---------------------------------------------------------------------------------------------
// A strict member reader.
// ---------------------------------------------------------------------------------------------

struct Members<'a> {
    map: &'a Map,
    taken: usize,
}

impl<'a> Members<'a> {
    fn of(value: &'a Value) -> Result<Self, Refusal> {
        Ok(Members { map: value.as_object().ok_or(Refusal::BadType)?, taken: 0 })
    }
    fn opt(&mut self, key: &str) -> Option<&'a Value> {
        let v = self.map.get(key);
        if v.is_some() {
            self.taken += 1;
        }
        v
    }
    fn req(&mut self, key: &str) -> Result<&'a Value, Refusal> {
        self.opt(key).ok_or(Refusal::MissingMember)
    }
    fn finish(self) -> Result<(), Refusal> {
        if self.taken == self.map.len() { Ok(()) } else { Err(Refusal::UnknownMember) }
    }
    fn str(&mut self, key: &str) -> Result<&'a str, Refusal> {
        self.req(key)?.as_str().ok_or(Refusal::BadType)
    }
    fn opt_str(&mut self, key: &str) -> Result<Option<&'a str>, Refusal> {
        self.opt(key).map(|v| v.as_str().ok_or(Refusal::BadType)).transpose()
    }
    fn uint(&mut self, key: &str) -> Result<u64, Refusal> {
        uint(self.req(key)?)
    }
    fn bool(&mut self, key: &str) -> Result<bool, Refusal> {
        self.req(key)?.as_bool().ok_or(Refusal::BadType)
    }
    fn array(&mut self, key: &str, max: usize) -> Result<&'a [Value], Refusal> {
        array(self.req(key)?, max)
    }
    fn object(&mut self, key: &str) -> Result<&'a Value, Refusal> {
        let v = self.req(key)?;
        if v.as_object().is_some() { Ok(v) } else { Err(Refusal::BadType) }
    }
}

fn uint(v: &Value) -> Result<u64, Refusal> {
    let n = v.as_i64().ok_or(Refusal::BadType)?;
    u64::try_from(n).map_err(|_| Refusal::BadValue)
}
fn array(v: &Value, max: usize) -> Result<&[Value], Refusal> {
    let a = v.as_array().ok_or(Refusal::BadType)?;
    if a.len() > max { Err(Refusal::TooManyItems) } else { Ok(a.as_slice()) }
}
fn int(n: u64) -> Value {
    Value::from(i64::try_from(n).unwrap_or(i64::MAX))
}
fn text_within(s: &str, max: usize) -> Result<(), Refusal> {
    if char_len(s) > max { Err(Refusal::TextTooLong) } else { Ok(()) }
}
fn obj(pairs: Vec<(&str, Value)>) -> Value {
    Value::Object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}
fn codes_value<I: IntoIterator<Item = &'static str>>(codes: I) -> Value {
    Value::Array(codes.into_iter().map(Value::from).collect())
}
fn classes_from(values: &[Value]) -> Result<Vec<ActionClassCode>, Refusal> {
    let mut out: Vec<ActionClassCode> = Vec::new();
    for v in values {
        let c = ActionClassCode::parse(v.as_str().ok_or(Refusal::BadType)?).map_err(|_| Refusal::BadValue)?;
        if out.contains(&c) {
            return Err(Refusal::BadValue);
        }
        out.push(c);
    }
    Ok(out)
}
fn hex64(s: &str) -> Result<(), Refusal> {
    if crate::util::is_lower_hex(s, 64) { Ok(()) } else { Err(Refusal::BadValue) }
}

// ---------------------------------------------------------------------------------------------
// Requests.
// ---------------------------------------------------------------------------------------------

/// A verdict and the fingerprint of the document it answers.
#[derive(Clone, Debug, PartialEq)]
pub struct VerdictClaim {
    /// `verdict`: a verdict contract version 2 object, checked by the door against the session.
    pub verdict: Value,
    /// `fingerprint`: the session document's fingerprint, 64 lower-case hex digits.
    pub fingerprint: String,
}

/// `propose`.
#[derive(Clone, Debug, PartialEq)]
pub struct Propose {
    /// The verdict and its fingerprint.
    pub claim: VerdictClaim,
    /// `class`: 1 to 64 of `[a-z0-9_.:-]`; the door checks it against the contract's codes.
    pub class: String,
    /// `target`: the driver's target, a claim the embedder only compares (decision 5).
    pub target: Option<String>,
    /// `undo`: the class's undo code as the driver claims it; the embedder compares it.
    pub undo: String,
}

/// `close`.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Close {
    /// `verdict` and `fingerprint`: required when nothing was proposed, refused after.
    pub claim: Option<VerdictClaim>,
    /// `statement_untrusted`: at most 400 characters; cleaned and masked before it is kept.
    pub statement_untrusted: Option<String>,
    /// `uncertainty_untrusted`: at most 8 lines of at most 200 characters; cleaned and masked.
    pub uncertainty_untrusted: Option<Vec<String>>,
}

/// A call inside a session (it carries `session` and `seq`).
#[derive(Clone, Debug, PartialEq)]
pub enum SessionCall {
    /// `look {tool, args: {device_id}}`.
    Look {
        /// One of the four tool names (checked by the door, `tool_not_allowed`).
        tool: String,
        /// Must be the session's own machine (`outside_incident_scope`).
        device_id: String,
    },
    /// `propose`.
    Propose(Propose),
    /// `read_back {proposal_id}`.
    ReadBack {
        /// The session's proposal.
        proposal_id: ProposalRef,
    },
    /// `request_undo {proposal_id}`.
    RequestUndo {
        /// The session's proposal.
        proposal_id: ProposalRef,
    },
    /// `close`.
    Close(Close),
    /// `give_up {reason}`.
    GiveUp {
        /// One of the four fixed reasons.
        reason: GiveUpReason,
    },
}

impl SessionCall {
    /// Its call name.
    pub fn name(&self) -> CallName {
        match self {
            SessionCall::Look { .. } => CallName::Look,
            SessionCall::Propose(_) => CallName::Propose,
            SessionCall::ReadBack { .. } => CallName::ReadBack,
            SessionCall::RequestUndo { .. } => CallName::RequestUndo,
            SessionCall::Close(_) => CallName::Close,
            SessionCall::GiveUp { .. } => CallName::GiveUp,
        }
    }
}

/// One request.
#[derive(Clone, Debug, PartialEq)]
pub enum Request {
    /// `hello {driver, driver_version, model_claimed}`.
    Hello(Claims),
    /// `next_case`, no members.
    NextCase,
    /// A call after `next_case`.
    InSession {
        /// `session`.
        session: SessionId,
        /// `seq`: 1 for the first call after `next_case`, then one more each call.
        seq: u64,
        /// The call.
        call: SessionCall,
    },
}

fn claim_from(m: &mut Members<'_>) -> Result<VerdictClaim, Refusal> {
    let verdict = m.object("verdict")?.clone();
    let fingerprint = m.str("fingerprint")?;
    hex64(fingerprint)?;
    Ok(VerdictClaim { verdict, fingerprint: fingerprint.to_owned() })
}

impl Request {
    /// Its call name.
    pub fn name(&self) -> CallName {
        match self {
            Request::Hello(_) => CallName::Hello,
            Request::NextCase => CallName::NextCase,
            Request::InSession { call, .. } => call.name(),
        }
    }

    /// Parse one request strictly. Refused with a fixed code; nothing of the input is kept.
    pub fn parse(bytes: &[u8]) -> Result<Request, Refusal> {
        if bytes.len() > MAX_REQUEST_BYTES {
            return Err(Refusal::FrameTooLarge);
        }
        let value = v2::parse(bytes, &request_limits()).map_err(|e| Refusal::from_v2(&e))?;
        Self::from_value(&value)
    }

    /// Check a parsed value (the members of [`Request::parse`]).
    pub fn from_value(value: &Value) -> Result<Request, Refusal> {
        let mut m = Members::of(value)?;
        if m.str("schema").map_err(|_| Refusal::SchemaMissing)? != SCHEMA {
            return Err(Refusal::WrongSchema);
        }
        let name = CallName::parse(m.str("call")?).ok_or(Refusal::UnknownCall)?;
        let request = if name.in_session() {
            let session = SessionId::new(m.str("session")?)?;
            let seq = m.uint("seq")?;
            if seq == 0 {
                return Err(Refusal::BadValue);
            }
            let call = match name {
                CallName::Look => {
                    let tool = m.str("tool")?;
                    word(tool, 1, CODE_MAX, code_char)?;
                    let mut args = Members::of(m.req("args")?)?;
                    let device_id = args.str("device_id")?;
                    word(device_id, 1, ID_MAX, id_char)?;
                    args.finish()?;
                    SessionCall::Look { tool: tool.to_owned(), device_id: device_id.to_owned() }
                }
                CallName::Propose => {
                    let claim = claim_from(&mut m)?;
                    let class = m.str("class")?;
                    word(class, 1, CODE_MAX, code_char)?;
                    let target = m.opt_str("target")?;
                    if let Some(t) = target {
                        word(t, 1, TARGET_MAX, target_char)?;
                    }
                    let undo = m.str("undo")?;
                    word(undo, 1, CODE_MAX, code_char)?;
                    SessionCall::Propose(Propose {
                        claim,
                        class: class.to_owned(),
                        target: target.map(str::to_owned),
                        undo: undo.to_owned(),
                    })
                }
                CallName::ReadBack => SessionCall::ReadBack { proposal_id: ProposalRef::new(m.str("proposal_id")?)? },
                CallName::RequestUndo => SessionCall::RequestUndo { proposal_id: ProposalRef::new(m.str("proposal_id")?)? },
                CallName::Close => {
                    let claim = if m.map.contains_key("verdict") || m.map.contains_key("fingerprint") {
                        Some(claim_from(&mut m)?)
                    } else {
                        None
                    };
                    let statement = m.opt_str("statement_untrusted")?;
                    if let Some(s) = statement {
                        text_within(s, STATEMENT_MAX)?;
                    }
                    let uncertainty = match m.opt("uncertainty_untrusted") {
                        None => None,
                        Some(v) => {
                            let lines = array(v, UNCERTAINTY_LINES_MAX)?;
                            let mut out = Vec::with_capacity(lines.len());
                            for line in lines {
                                let s = line.as_str().ok_or(Refusal::BadType)?;
                                text_within(s, UNCERTAINTY_LINE_MAX)?;
                                out.push(s.to_owned());
                            }
                            Some(out)
                        }
                    };
                    SessionCall::Close(Close {
                        claim,
                        statement_untrusted: statement.map(str::to_owned),
                        uncertainty_untrusted: uncertainty,
                    })
                }
                CallName::GiveUp => {
                    SessionCall::GiveUp { reason: GiveUpReason::parse(m.str("reason")?).ok_or(Refusal::BadValue)? }
                }
                CallName::Hello | CallName::NextCase => return Err(Refusal::UnknownCall),
            };
            Request::InSession { session, seq, call }
        } else if name == CallName::Hello {
            Request::Hello(Claims {
                driver: Label::new(m.str("driver")?)?,
                driver_version: Label::new(m.str("driver_version")?)?,
                model_claimed: Label::new(m.str("model_claimed")?)?,
            })
        } else {
            Request::NextCase
        };
        m.finish()?;
        Ok(request)
    }

    /// The request as a value.
    pub fn to_value(&self) -> Value {
        let mut pairs: Vec<(&str, Value)> = vec![("schema", Value::from(SCHEMA)), ("call", Value::from(self.name().code()))];
        match self {
            Request::Hello(c) => {
                pairs.push(("driver", Value::from(c.driver.as_str())));
                pairs.push(("driver_version", Value::from(c.driver_version.as_str())));
                pairs.push(("model_claimed", Value::from(c.model_claimed.as_str())));
            }
            Request::NextCase => {}
            Request::InSession { session, seq, call } => {
                pairs.push(("session", Value::from(session.as_str())));
                pairs.push(("seq", int(*seq)));
                let claim = |pairs: &mut Vec<(&str, Value)>, c: &VerdictClaim| {
                    pairs.push(("verdict", c.verdict.clone()));
                    pairs.push(("fingerprint", Value::from(c.fingerprint.as_str())));
                };
                match call {
                    SessionCall::Look { tool, device_id } => {
                        pairs.push(("tool", Value::from(tool.as_str())));
                        pairs.push(("args", obj(vec![("device_id", Value::from(device_id.as_str()))])));
                    }
                    SessionCall::Propose(p) => {
                        claim(&mut pairs, &p.claim);
                        pairs.push(("class", Value::from(p.class.as_str())));
                        if let Some(t) = &p.target {
                            pairs.push(("target", Value::from(t.as_str())));
                        }
                        pairs.push(("undo", Value::from(p.undo.as_str())));
                    }
                    SessionCall::ReadBack { proposal_id } | SessionCall::RequestUndo { proposal_id } => {
                        pairs.push(("proposal_id", Value::from(proposal_id.as_str())));
                    }
                    SessionCall::Close(c) => {
                        if let Some(cl) = &c.claim {
                            claim(&mut pairs, cl);
                        }
                        if let Some(s) = &c.statement_untrusted {
                            pairs.push(("statement_untrusted", Value::from(s.as_str())));
                        }
                        if let Some(lines) = &c.uncertainty_untrusted {
                            pairs.push((
                                "uncertainty_untrusted",
                                Value::Array(lines.iter().map(|l| Value::from(l.as_str())).collect()),
                            ));
                        }
                    }
                    SessionCall::GiveUp { reason } => pairs.push(("reason", Value::from(reason.code()))),
                }
            }
        }
        obj(pairs)
    }

    /// The canonical bytes (what a driver sends in one frame).
    pub fn encode(&self) -> Vec<u8> {
        spud_proto::canonical::to_vec(&self.to_value())
    }
}

// ---------------------------------------------------------------------------------------------
// Replies.
// ---------------------------------------------------------------------------------------------

/// What an executor reports. In a live build it is always `NotPerformed`; only a drill double in
/// a test deployment reports `Drill`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Executor {
    /// `{performed: false, verified: "not_performed"}`.
    NotPerformed,
    /// `{performed: true, by: "drill_double", verified: "verified" | "not_verified"}`.
    Drill {
        /// The drill double read back what it did and it matched.
        verified: bool,
    },
}

impl Executor {
    fn to_value(self) -> Value {
        match self {
            Executor::NotPerformed => obj(vec![("performed", Value::Bool(false)), ("verified", Value::from("not_performed"))]),
            Executor::Drill { verified } => obj(vec![
                ("performed", Value::Bool(true)),
                ("by", Value::from("drill_double")),
                ("verified", Value::from(if verified { "verified" } else { "not_verified" })),
            ]),
        }
    }
    fn from_value(v: &Value) -> Result<Self, Refusal> {
        let mut m = Members::of(v)?;
        let out = if m.bool("performed")? {
            if m.str("by")? != "drill_double" {
                return Err(Refusal::BadValue);
            }
            match m.str("verified")? {
                "verified" => Executor::Drill { verified: true },
                "not_verified" => Executor::Drill { verified: false },
                _ => return Err(Refusal::BadValue),
            }
        } else {
            if m.str("verified")? != "not_performed" {
                return Err(Refusal::BadValue);
            }
            Executor::NotPerformed
        };
        m.finish()?;
        Ok(out)
    }
}

/// A decision's plan: how long a lease would hold and its undo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// `lease_s`.
    pub lease_s: u64,
    /// `undo`: the class's undo code.
    pub undo: Code,
}

/// What the action step answered, as the embedder reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    /// `decision`.
    pub code: DecisionCode,
    /// `reasons`: at most 16 codes.
    pub reasons: Vec<Code>,
    /// `agreement`: the agreement code's answer, as a code.
    pub agreement: Code,
    /// `plan`, when the action step made one.
    pub plan: Option<Plan>,
    /// `executor`.
    pub executor: Executor,
}

impl Decision {
    fn push_members(&self, pairs: &mut Vec<(&str, Value)>) {
        pairs.push(("decision", Value::from(self.code.code())));
        pairs.push(("reasons", Value::Array(self.reasons.iter().map(|r| Value::from(r.as_str())).collect())));
        pairs.push(("agreement", Value::from(self.agreement.as_str())));
        if let Some(p) = &self.plan {
            pairs.push(("plan", obj(vec![("lease_s", int(p.lease_s)), ("undo", Value::from(p.undo.as_str()))])));
        }
        pairs.push(("executor", self.executor.to_value()));
    }
    fn from_members(m: &mut Members<'_>) -> Result<Self, Refusal> {
        let code = DecisionCode::parse(m.str("decision")?).ok_or(Refusal::BadValue)?;
        let reasons = m
            .array("reasons", REASONS_MAX)?
            .iter()
            .map(|r| Code::new(r.as_str().ok_or(Refusal::BadType)?))
            .collect::<Result<Vec<_>, _>>()?;
        let agreement = Code::new(m.str("agreement")?)?;
        let plan = match m.opt("plan") {
            None => None,
            Some(p) => {
                let mut pm = Members::of(p)?;
                let plan = Plan { lease_s: pm.uint("lease_s")?, undo: Code::new(pm.str("undo")?)? };
                pm.finish()?;
                Some(plan)
            }
        };
        let executor = Executor::from_value(m.req("executor")?)?;
        Ok(Decision { code, reasons, agreement, plan, executor })
    }
}

/// What an undo request gave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UndoDone {
    /// Trial: the undo would be done. `{undo: "would_undo"}`.
    WouldUndo,
    /// A drill double undid it. `{undo: "undone", verified}`.
    Undone {
        /// The drill double read back the undo and it matched.
        verified: bool,
    },
}

impl UndoDone {
    fn push_members(self, pairs: &mut Vec<(&str, Value)>) {
        match self {
            UndoDone::WouldUndo => pairs.push(("undo", Value::from("would_undo"))),
            UndoDone::Undone { verified } => {
                pairs.push(("undo", Value::from("undone")));
                pairs.push(("verified", Value::Bool(verified)));
            }
        }
    }
    fn from_members(m: &mut Members<'_>) -> Result<Self, Refusal> {
        match m.str("undo")? {
            "would_undo" => Ok(UndoDone::WouldUndo),
            "undone" => Ok(UndoDone::Undone { verified: m.bool("verified")? }),
            _ => Err(Refusal::BadValue),
        }
    }
}

/// The answer of a look-up.
#[derive(Clone, Debug, PartialEq)]
pub enum LookAnswer {
    /// `answer: "served"`, the value under `untrusted_result`.
    Served(Value),
    /// `answer: "not_available"`: the door has no store for this tool.
    NotAvailable,
}

/// The reply to `look`.
#[derive(Clone, Debug, PartialEq)]
pub struct LookReply {
    /// `tool`.
    pub tool: String,
    /// The answer.
    pub answer: LookAnswer,
    /// `delivered`: how many records the result holds.
    pub delivered: u64,
    /// `dropped`: how many were left out for a bound.
    pub dropped: u64,
    /// `looks_left`: look-ups the session still has.
    pub looks_left: u64,
    /// `calls_left`: calls the session still has.
    pub calls_left: u64,
}

/// The reply to `next_case` when a case is handed out.
#[derive(Clone, Debug, PartialEq)]
pub struct CaseReply {
    /// `session`.
    pub session: SessionId,
    /// `case_id`.
    pub case_id: CaseRef,
    /// `seed_event_id`: the document's seed.
    pub seed_event_id: String,
    /// `fingerprint`: the document's.
    pub fingerprint: String,
    /// `document`: the stored version 2 document, exactly.
    pub document: Value,
    /// `classes_on_table`.
    pub classes_on_table: Vec<ActionClassCode>,
    /// `deadline_ms`: the wall deadline, milliseconds since the epoch.
    pub deadline_ms: u64,
    /// `next_seq`: always 1.
    pub next_seq: u64,
    /// `bounds`.
    pub bounds: Bounds,
}

/// What an accepted call answers (under `ok`).
#[derive(Clone, Debug, PartialEq)]
pub enum ReplyBody {
    /// `hello`: `{door_version, bounds, catalogue, tools}`.
    Hello {
        /// [`DOOR_VERSION`].
        door_version: i64,
        /// The bounds in force.
        bounds: Bounds,
    },
    /// `next_case` with nothing waiting: `{none: true, retry_after_s}`.
    NoCase {
        /// Seconds to wait before asking again.
        retry_after_s: u64,
    },
    /// `next_case` with a case.
    Case(Box<CaseReply>),
    /// `look`.
    Look(LookReply),
    /// `propose`: `{proposal_id}`.
    Proposed {
        /// The embedder's id of the proposal.
        proposal_id: ProposalRef,
    },
    /// `read_back`: `{proposal_id, class, decision, reasons, agreement, plan?, executor, undo?}`.
    ReadBack {
        /// The proposal.
        proposal_id: ProposalRef,
        /// Its class.
        class: ActionClassCode,
        /// The decision.
        decision: Decision,
        /// The undo, once one was answered.
        undo: Option<UndoDone>,
    },
    /// `request_undo`: `{proposal_id, undo, verified?}`.
    Undo {
        /// The proposal.
        proposal_id: ProposalRef,
        /// What the undo gave.
        undo: UndoDone,
    },
    /// `close` (`record_seq` set) and `give_up` (none): `{closed: true, record_seq?}`.
    Closed {
        /// The embedder's record number of the closing.
        record_seq: Option<u64>,
    },
}

/// A refusal in a reply: `refused` and, for some codes, a `detail` code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    /// `refused`.
    pub code: Refusal,
    /// `detail`: the reviewer-answer check's code for `verdict_invalid`, the bound for a limit.
    pub detail: Option<Code>,
}

impl From<Refusal> for Refused {
    fn from(code: Refusal) -> Self {
        Refused { code, detail: None }
    }
}

/// One reply. Every reply says `mode: "trial"` and `performs_nothing: true`.
#[derive(Clone, Debug, PartialEq)]
pub struct Reply {
    /// `call`: absent when the request could not be read.
    pub call: Option<CallName>,
    /// `session`: the session the call named, for a session call that got that far.
    pub session: Option<SessionId>,
    /// `seq`: the call's `seq`, likewise.
    pub seq: Option<u64>,
    /// `ok: {...}` or `refused: code`.
    pub result: Result<ReplyBody, Refused>,
}

impl Reply {
    /// A refusal of a request that could not be read.
    pub fn unread(code: Refusal) -> Self {
        Reply { call: None, session: None, seq: None, result: Err(code.into()) }
    }

    /// `"ok"` or the refusal code: what the call record keeps.
    pub fn code(&self) -> &'static str {
        match &self.result {
            Ok(_) => "ok",
            Err(r) => r.code.code(),
        }
    }

    /// The reply as a value.
    pub fn to_value(&self) -> Value {
        let mut pairs: Vec<(&str, Value)> = vec![
            ("schema", Value::from(SCHEMA)),
            ("mode", Value::from(MODE)),
            ("performs_nothing", Value::Bool(true)),
        ];
        if let Some(c) = self.call {
            pairs.push(("call", Value::from(c.code())));
        }
        if let Some(s) = &self.session {
            pairs.push(("session", Value::from(s.as_str())));
        }
        if let Some(n) = self.seq {
            pairs.push(("seq", int(n)));
        }
        match &self.result {
            Err(r) => {
                pairs.push(("refused", Value::from(r.code.code())));
                if let Some(d) = &r.detail {
                    pairs.push(("detail", Value::from(d.as_str())));
                }
            }
            Ok(body) => pairs.push(("ok", body_value(body))),
        }
        obj(pairs)
    }

    /// The canonical bytes. A reply over [`MAX_REPLY_BYTES`] becomes `reply_too_large`.
    pub fn encode(&self) -> Vec<u8> {
        self.clone().sealed().1
    }

    /// The reply as sent and its bytes: itself, or `reply_too_large` when it is over the bound.
    pub(crate) fn sealed(self) -> (Reply, Vec<u8>) {
        match v2::to_vec(&self.to_value(), &reply_limits()) {
            Ok(bytes) => (self, bytes),
            Err(_) => {
                let small = Reply { result: Err(Refusal::ReplyTooLarge.into()), ..self };
                let bytes = spud_proto::canonical::to_vec(&small.to_value());
                (small, bytes)
            }
        }
    }

    /// Parse one reply strictly (for a driver, and the contract fixtures).
    pub fn parse(bytes: &[u8]) -> Result<Reply, Refusal> {
        if bytes.len() > MAX_REPLY_BYTES {
            return Err(Refusal::FrameTooLarge);
        }
        let value = v2::parse(bytes, &reply_limits()).map_err(|e| Refusal::from_v2(&e))?;
        Self::from_value(&value)
    }

    /// Check a parsed reply.
    pub fn from_value(value: &Value) -> Result<Reply, Refusal> {
        let mut m = Members::of(value)?;
        if m.str("schema").map_err(|_| Refusal::SchemaMissing)? != SCHEMA {
            return Err(Refusal::WrongSchema);
        }
        if m.str("mode")? != MODE || !m.bool("performs_nothing")? {
            return Err(Refusal::BadValue);
        }
        let call = m.opt_str("call")?.map(|c| CallName::parse(c).ok_or(Refusal::UnknownCall)).transpose()?;
        let session = m.opt_str("session")?.map(SessionId::new).transpose()?;
        let seq = m.opt("seq").map(uint).transpose()?;
        let result = match (m.opt("ok"), m.opt_str("refused")?) {
            (Some(body), None) => {
                let call = call.ok_or(Refusal::MissingMember)?;
                Ok(body_from(call, body)?)
            }
            (None, Some(code)) => {
                let code = Refusal::parse(code).ok_or(Refusal::BadValue)?;
                let detail = m.opt_str("detail")?.map(Code::new).transpose()?;
                Err(Refused { code, detail })
            }
            (None, None) => return Err(Refusal::MissingMember),
            (Some(_), Some(_)) => return Err(Refusal::UnknownMember),
        };
        m.finish()?;
        Ok(Reply { call, session, seq, result })
    }
}

fn tools_value() -> Value {
    codes_value(crate::evidence::TOOLS)
}

fn body_value(body: &ReplyBody) -> Value {
    let mut pairs: Vec<(&str, Value)> = Vec::new();
    match body {
        ReplyBody::Hello { door_version, bounds } => {
            pairs.push(("door_version", Value::from(*door_version)));
            pairs.push(("bounds", bounds.to_value()));
            pairs.push(("catalogue", codes_value(ActionClassCode::ALL.iter().map(|c| c.code()))));
            pairs.push(("tools", tools_value()));
        }
        ReplyBody::NoCase { retry_after_s } => {
            pairs.push(("none", Value::Bool(true)));
            pairs.push(("retry_after_s", int(*retry_after_s)));
        }
        ReplyBody::Case(c) => {
            pairs.push(("session", Value::from(c.session.as_str())));
            pairs.push(("case_id", Value::from(c.case_id.as_str())));
            pairs.push(("seed_event_id", Value::from(c.seed_event_id.as_str())));
            pairs.push(("fingerprint", Value::from(c.fingerprint.as_str())));
            pairs.push(("document", c.document.clone()));
            pairs.push(("classes_on_table", codes_value(c.classes_on_table.iter().map(|x| x.code()))));
            pairs.push(("tools", tools_value()));
            pairs.push(("deadline_ms", int(c.deadline_ms)));
            pairs.push(("next_seq", int(c.next_seq)));
            pairs.push(("bounds", c.bounds.to_value()));
        }
        ReplyBody::Look(l) => {
            pairs.push(("tool", Value::from(l.tool.as_str())));
            match &l.answer {
                LookAnswer::Served(v) => {
                    pairs.push(("answer", Value::from("served")));
                    pairs.push(("untrusted_result", v.clone()));
                }
                LookAnswer::NotAvailable => pairs.push(("answer", Value::from("not_available"))),
            }
            pairs.push(("delivered", int(l.delivered)));
            pairs.push(("dropped", int(l.dropped)));
            pairs.push(("looks_left", int(l.looks_left)));
            pairs.push(("calls_left", int(l.calls_left)));
        }
        ReplyBody::Proposed { proposal_id } => pairs.push(("proposal_id", Value::from(proposal_id.as_str()))),
        ReplyBody::ReadBack { proposal_id, class, decision, undo } => {
            pairs.push(("proposal_id", Value::from(proposal_id.as_str())));
            pairs.push(("class", Value::from(class.code())));
            decision.push_members(&mut pairs);
            if let Some(u) = undo {
                pairs.push(("undone", {
                    let mut inner = Vec::new();
                    u.push_members(&mut inner);
                    obj(inner)
                }));
            }
        }
        ReplyBody::Undo { proposal_id, undo } => {
            pairs.push(("proposal_id", Value::from(proposal_id.as_str())));
            undo.push_members(&mut pairs);
        }
        ReplyBody::Closed { record_seq } => {
            pairs.push(("closed", Value::Bool(true)));
            if let Some(n) = record_seq {
                pairs.push(("record_seq", int(*n)));
            }
        }
    }
    obj(pairs)
}

fn expect_codes(v: &Value, want: &[&str]) -> Result<(), Refusal> {
    let a = array(v, want.len())?;
    let ok = a.len() == want.len() && a.iter().zip(want).all(|(x, w)| x.as_str() == Some(*w));
    if ok { Ok(()) } else { Err(Refusal::BadValue) }
}

fn body_from(call: CallName, value: &Value) -> Result<ReplyBody, Refusal> {
    let mut m = Members::of(value)?;
    let body = match call {
        CallName::Hello => {
            let door_version = m.req("door_version")?.as_i64().ok_or(Refusal::BadType)?;
            let bounds = Bounds::from_value(m.req("bounds")?)?;
            let catalogue: Vec<&str> = ActionClassCode::ALL.iter().map(|c| c.code()).collect();
            expect_codes(m.req("catalogue")?, &catalogue)?;
            expect_codes(m.req("tools")?, &crate::evidence::TOOLS)?;
            ReplyBody::Hello { door_version, bounds }
        }
        CallName::NextCase if m.map.contains_key("none") => {
            if !m.bool("none")? {
                return Err(Refusal::BadValue);
            }
            ReplyBody::NoCase { retry_after_s: m.uint("retry_after_s")? }
        }
        CallName::NextCase => {
            let document = m.object("document")?;
            let doc = EvidenceV2::from_value(document).map_err(|_| Refusal::BadValue)?;
            let seed_event_id = m.str("seed_event_id")?;
            let fingerprint = m.str("fingerprint")?;
            if seed_event_id != doc.seed_id() || fingerprint != doc.fingerprint() {
                return Err(Refusal::BadValue);
            }
            expect_codes(m.req("tools")?, &crate::evidence::TOOLS)?;
            ReplyBody::Case(Box::new(CaseReply {
                session: SessionId::new(m.str("session")?)?,
                case_id: CaseRef::new(m.str("case_id")?)?,
                seed_event_id: seed_event_id.to_owned(),
                fingerprint: fingerprint.to_owned(),
                document: document.clone(),
                classes_on_table: classes_from(m.array("classes_on_table", ActionClassCode::ALL.len())?)?,
                deadline_ms: m.uint("deadline_ms")?,
                next_seq: m.uint("next_seq")?,
                bounds: Bounds::from_value(m.req("bounds")?)?,
            }))
        }
        CallName::Look => {
            let tool = m.str("tool")?;
            word(tool, 1, CODE_MAX, code_char)?;
            let answer = match m.str("answer")? {
                "served" => LookAnswer::Served(m.req("untrusted_result")?.clone()),
                "not_available" => LookAnswer::NotAvailable,
                _ => return Err(Refusal::BadValue),
            };
            ReplyBody::Look(LookReply {
                tool: tool.to_owned(),
                answer,
                delivered: m.uint("delivered")?,
                dropped: m.uint("dropped")?,
                looks_left: m.uint("looks_left")?,
                calls_left: m.uint("calls_left")?,
            })
        }
        CallName::Propose => ReplyBody::Proposed { proposal_id: ProposalRef::new(m.str("proposal_id")?)? },
        CallName::ReadBack => {
            let proposal_id = ProposalRef::new(m.str("proposal_id")?)?;
            let class = ActionClassCode::parse(m.str("class")?).map_err(|_| Refusal::BadValue)?;
            let decision = Decision::from_members(&mut m)?;
            let undo = match m.opt("undone") {
                None => None,
                Some(u) => {
                    let mut um = Members::of(u)?;
                    let done = UndoDone::from_members(&mut um)?;
                    um.finish()?;
                    Some(done)
                }
            };
            ReplyBody::ReadBack { proposal_id, class, decision, undo }
        }
        CallName::RequestUndo => ReplyBody::Undo {
            proposal_id: ProposalRef::new(m.str("proposal_id")?)?,
            undo: UndoDone::from_members(&mut m)?,
        },
        CallName::Close | CallName::GiveUp => {
            if !m.bool("closed")? {
                return Err(Refusal::BadValue);
            }
            let record_seq = m.opt("record_seq").map(uint).transpose()?;
            if (call == CallName::Close) != record_seq.is_some() {
                return Err(Refusal::BadValue);
            }
            ReplyBody::Closed { record_seq }
        }
    };
    m.finish()?;
    Ok(body)
}

impl Bounds {
    /// `{calls, looks, proposals, undos, wall_s, idle_s, request_bytes, reply_bytes}`.
    pub fn to_value(&self) -> Value {
        obj(vec![
            ("calls", Value::from(i64::from(self.calls))),
            ("looks", Value::from(i64::from(self.looks))),
            ("proposals", Value::from(i64::from(self.proposals))),
            ("undos", Value::from(i64::from(self.undos))),
            ("wall_s", Value::from(i64::from(self.wall_s))),
            ("idle_s", Value::from(i64::from(self.idle_s))),
            ("request_bytes", int(MAX_REQUEST_BYTES as u64)),
            ("reply_bytes", int(MAX_REPLY_BYTES as u64)),
        ])
    }
    /// Strict read of [`Bounds::to_value`], checked against the ceilings.
    pub fn from_value(v: &Value) -> Result<Self, Refusal> {
        let mut m = Members::of(v)?;
        let mut small = |k: &str| m.uint(k).and_then(|n| u32::try_from(n).map_err(|_| Refusal::BadValue));
        let bounds = Bounds {
            calls: small("calls")?,
            looks: small("looks")?,
            proposals: small("proposals")?,
            undos: small("undos")?,
            wall_s: small("wall_s")?,
            idle_s: small("idle_s")?,
        };
        if m.uint("request_bytes")? != MAX_REQUEST_BYTES as u64 || m.uint("reply_bytes")? != MAX_REPLY_BYTES as u64 {
            return Err(Refusal::BadValue);
        }
        m.finish()?;
        bounds.check().map_err(|_| Refusal::BadValue)?;
        Ok(bounds)
    }
}
