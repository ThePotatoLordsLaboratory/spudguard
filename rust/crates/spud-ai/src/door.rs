//! The harness door: the contract and session rules of the narrow door through which an outside
//! loop driver drives a big model against SpudGuard (stage 5, step 19; `DOOR.md` in this crate).
//!
//! Everything here is trial. The door performs nothing and holds no power: every answer a driver
//! or its model gives is data, every bound is enforced here, and anything that touches the case
//! store or the action step is asked of the [`Embedder`] (the manager) as a typed value. This
//! module is a pure library: no socket, no file, no clock, no thread, no store, no model call. The
//! transport and the manager's side are built in other crates on top of it.
//!
//! How an embedder drives it:
//!
//! 1. Make one [`Door`] with [`Bounds`] from its settings ([`Door::new`] refuses a bound of zero
//!    or over its ceiling).
//! 2. For every request frame, call [`Door::handle`] with the time in milliseconds, the frame's
//!    payload and itself as the [`Embedder`]. Send [`Outcome::bytes`] back in one frame, keep
//!    [`Outcome::call`] in its call table, and when [`Outcome::ended`] is set, keep that
//!    [`SessionRecord`] (it is given exactly once).
//! 3. From a timer, call [`Door::expire`] so a session whose driver went away ends on time.
//!
//! What a driver sends and receives is in [`wire`]: [`Request`] and [`Reply`], each with strict
//! parsing and one canonical encoding. The contract fixtures in `tests/fixtures/door-contract/`
//! are made by that encoder (see `DOOR.md`, "Fixtures").

pub mod bounds;
mod session;
pub mod wire;

pub use bounds::{Bounds, BoundsError, MAX_REPLY_BYTES, MAX_REQUEST_BYTES};
pub use session::{
    CallRecord, Case, CaseOffer, CheckedProposal, CloseAnswer, Closing, Counters, Door, Embedder, EmbedderRefusal, End,
    KeptText, LookRecord, Outcome, ProposalAnswer, ProposalRecord, SessionRecord, UndoAnswer, UndoRequest, allowed,
};
pub use wire::{
    CallName, CaseRef, CaseReply, Claims, Close, Code, Decision, DecisionCode, Executor, GiveUpReason, Label, LookAnswer,
    LookReply, Plan, ProposalRef, Propose, Refusal, Refused, Reply, ReplyBody, Request, SCHEMA, SessionCall, SessionId,
    State, UndoCode, UndoDone, VerdictClaim,
};

#[cfg(test)]
mod tests;
