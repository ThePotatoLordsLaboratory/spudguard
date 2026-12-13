//! Bounded, read-only delivery and backlog projection of the notification outbox.
//!
//! Every outbox record is put in exactly one of six states that are never merged:
//!
//! | [`DeliveryState`] | Meaning |
//! |---|---|
//! | `queued` | waiting to be sent, or waiting to be sent again |
//! | `provider_accepted` | the provider answered HTTP 200; says nothing about the phone |
//! | `acceptance_unproven` | recorded as published and no provider is on record as having taken it: a dry run (publication off), or a record older than [`PROVIDER_ACCEPTED`] |
//! | `failed` | retries spent, or never sent by policy (`held_stale`) |
//! | `uncertain` | nobody can say: a lost or running attempt, or a record that contradicts itself |
//! | `handset_acknowledged` | the phone sent back the one-time code of this notification |
//!
//! Rules:
//! - Nothing in the outbox can produce `handset_acknowledged`. It takes a [`HandsetReceipt`] that
//!   matches an [`AckChallenge`] the caller issued for that very event. Without challenges (today:
//!   no worker issues any) the state is unreachable.
//! - An acknowledgement is telemetry, never an approval and never authority: the code travels
//!   through the provider, so it shows that somebody holding the message answered.
//! - Reading only: one `SELECT` pass in one read transaction. No write, no network, no clock (the
//!   caller passes `now`), no case or lease change. Lease tokens and batch IDs are not returned.
//! - Stored text is never echoed. States, severities and errors are compared with fixed lists and
//!   only the fixed code is shown; an unknown error becomes `error_detail_withheld`. So a token,
//!   topic, URL or address that ever reached `last_error` cannot reach the projection.
//! - Ages are `unknown`, with a reason, whenever the clock or the record cannot support one.
//! - Memory is bounded by [`MAX_RECENT`] records, [`MAX_RECEIPTS`] receipts and
//!   [`MAX_CHALLENGES`] challenges; the scan by [`MAX_ROWS`] rows.
//!
//! What the outbox itself cannot say: it stores `publication_failed` for a timeout and for a
//! refusal alike, and a later attempt overwrites an earlier `delivery_uncertain_after_restart`.
//! So `failed` does not prove that nothing arrived ([`LIMITATIONS`]).

use crate::error::{NotifyError, Result};
use crate::message::{case_ref, is_event_reference};
use crate::outbox::{LEASE_SECONDS, MAX_ATTEMPTS, PROVIDER_ACCEPTED};
use crate::schema::has_column;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, params};
use spud_proto::digest::{Sha256Hasher, Sha256Hex};
use spud_proto::types::EventId;
use spud_proto::{Rejected, Value};
use std::collections::BTreeMap;
use std::fmt;
use zeroize::Zeroizing;

/// The `schema` of the JSON summary.
pub const BACKLOG_SCHEMA: &str = "spudguard.notification-backlog.v1";
/// Most records listed; the rest are counted in `truncated`.
pub const MAX_RECENT: usize = 64;
/// Most outbox rows examined; the rest are counted in `unexamined`.
pub const MAX_ROWS: usize = 20_000;
/// Most acknowledgement receipts examined in one projection; the rest are only counted.
pub const MAX_RECEIPTS: usize = 256;
/// Most challenges one projection accepts.
pub const MAX_CHALLENGES: usize = 256;
/// Largest canonical summary in bytes (checked by the tests for the widest possible summary).
pub const MAX_SUMMARY_BYTES: usize = 32 * 1024;
/// How far a stored time may lie after `now` (the reader and the writer are two processes).
pub const CLOCK_TOLERANCE_SECONDS: f64 = 5.0;
/// An age above this is a clock fault, not an age.
pub const MAX_PLAUSIBLE_AGE_SECONDS: f64 = 366.0 * 86_400.0;
/// Most records `spud-console`'s offline notification panel accepts.
pub const MAX_OFFLINE_PANEL_RECORDS: u64 = 1000;

/// Fixed statements the summary always carries.
pub const LIMITATIONS: [&str; 6] = [
    "provider_acceptance_is_not_handset_delivery",
    "handset_acknowledgement_is_telemetry_not_authority",
    "missing_acknowledgement_is_not_proof_of_non_delivery",
    "failed_is_not_proof_of_non_delivery",
    "counts_do_not_authenticate_records",
    "no_retry_eligibility_or_response_authority",
];

// ------------------------------------------------------------------- states

/// Where one notification stands. The six states never overlap.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeliveryState {
    /// Waiting to be sent, or waiting to be sent again.
    Queued,
    /// The provider accepted the message. **Not** a handset acknowledgement.
    ProviderAccepted,
    /// Recorded as published, and no provider is on record as having taken it: a dry run, which
    /// sends nothing, or a record from before acceptance was written down.
    AcceptanceUnproven,
    /// Retries spent, or never sent by policy.
    Failed,
    /// The outcome is not known.
    Uncertain,
    /// An independent receipt from the phone names this notification.
    HandsetAcknowledged,
}

impl DeliveryState {
    /// Every state, in display order.
    pub const ALL: [DeliveryState; 6] = [
        DeliveryState::Queued,
        DeliveryState::ProviderAccepted,
        DeliveryState::AcceptanceUnproven,
        DeliveryState::Failed,
        DeliveryState::Uncertain,
        DeliveryState::HandsetAcknowledged,
    ];

    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            DeliveryState::Queued => "queued",
            DeliveryState::ProviderAccepted => "provider_accepted",
            DeliveryState::AcceptanceUnproven => "acceptance_unproven",
            DeliveryState::Failed => "failed",
            DeliveryState::Uncertain => "uncertain",
            DeliveryState::HandsetAcknowledged => "handset_acknowledged",
        }
    }
}

/// Why a record is in its state. A closed set: never stored text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// Queued, never attempted.
    Waiting,
    /// Queued again after a failed attempt.
    RetryBackoff,
    /// The provider answered HTTP 200.
    HttpAccepted,
    /// Recorded as published with no provider's acceptance: a dry run, or an older record.
    NoAcceptanceRecord,
    /// All attempts failed.
    RetryExhausted,
    /// Held as too old or too far in the future; never sent.
    HeldStale,
    /// An attempt holds its lease right now; its outcome is not recorded yet.
    AttemptInFlight,
    /// An attempt's lease ran out with no outcome recorded.
    LeaseExpired,
    /// An attempt is recorded and the clock cannot say whether its lease still holds.
    AttemptStateUnknown,
    /// The manager stopped during an attempt.
    UncertainAfterRestart,
    /// The connection failed or the answer was cut off; the provider may have the message.
    TransportOutcomeUnknown,
    /// An error this version does not know; its text is not shown.
    ErrorDetailWithheld,
    /// A record whose own time lies in the future.
    RecordTimeInFuture,
    /// A record whose fields contradict each other.
    RecordInconsistent,
    /// A record that cannot be read.
    RecordUnreadable,
    /// A valid receipt from the phone.
    HandsetReceipt,
}

impl Reason {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            Reason::Waiting => "waiting",
            Reason::RetryBackoff => "retry_backoff",
            Reason::HttpAccepted => "http_accepted",
            Reason::NoAcceptanceRecord => "no_acceptance_record",
            Reason::RetryExhausted => "retry_exhausted",
            Reason::HeldStale => "held_stale",
            Reason::AttemptInFlight => "attempt_in_flight",
            Reason::LeaseExpired => "lease_expired",
            Reason::AttemptStateUnknown => "attempt_state_unknown",
            Reason::UncertainAfterRestart => "uncertain_after_restart",
            Reason::TransportOutcomeUnknown => "transport_outcome_unknown",
            Reason::ErrorDetailWithheld => "error_detail_withheld",
            Reason::RecordTimeInFuture => "record_time_in_future",
            Reason::RecordInconsistent => "record_inconsistent",
            Reason::RecordUnreadable => "record_unreadable",
            Reason::HandsetReceipt => "handset_receipt",
        }
    }

    /// Whether the record shows at least one attempt to send it and nothing against it, so that a
    /// receipt from the phone can be about it.
    fn can_be_acknowledged(self) -> bool {
        !matches!(
            self,
            Reason::Waiting
                | Reason::NoAcceptanceRecord
                | Reason::HeldStale
                | Reason::RecordTimeInFuture
                | Reason::RecordInconsistent
                | Reason::RecordUnreadable
        )
    }
}

/// The outbox's own five states (`notifications.state`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum OutboxState {
    /// `pending`
    Pending,
    /// `held_stale`
    HeldStale,
    /// `publishing`
    Publishing,
    /// `published`
    Published,
    /// `failed`
    Failed,
}

impl OutboxState {
    /// Every state, in the order the console lists them.
    pub const ALL: [OutboxState; 5] = [
        OutboxState::Pending,
        OutboxState::HeldStale,
        OutboxState::Publishing,
        OutboxState::Published,
        OutboxState::Failed,
    ];

    /// The stored text.
    pub fn code(self) -> &'static str {
        match self {
            OutboxState::Pending => "pending",
            OutboxState::HeldStale => "held_stale",
            OutboxState::Publishing => "publishing",
            OutboxState::Published => "published",
            OutboxState::Failed => "failed",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.code() == text)
    }
}

// -------------------------------------------------------------------- clock

/// Why no age can be given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgeUnknown {
    /// `now` is not a time.
    ClockInvalid,
    /// `now` lies before times the outbox already recorded.
    ClockBehindRecords,
    /// The age would exceed [`MAX_PLAUSIBLE_AGE_SECONDS`].
    AgeImplausible,
    /// A waiting record has no readable time.
    RecordTimeUnreadable,
    /// Not every record was examined, so an older one may exist.
    RecordsNotExamined,
}

impl AgeUnknown {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            AgeUnknown::ClockInvalid => "clock_invalid",
            AgeUnknown::ClockBehindRecords => "clock_behind_records",
            AgeUnknown::AgeImplausible => "age_implausible",
            AgeUnknown::RecordTimeUnreadable => "record_time_unreadable",
            AgeUnknown::RecordsNotExamined => "records_not_examined",
        }
    }
}

/// Age of the oldest record still waiting to be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OldestPending {
    /// Nothing is waiting.
    None,
    /// Whole seconds since it was queued.
    Known(u64),
    /// Something is (or may be) waiting and its age cannot be given.
    Unknown(AgeUnknown),
}

#[derive(Clone, Copy)]
struct Clock {
    /// `now`, when it is a time at all.
    now: Option<f64>,
    fault: Option<AgeUnknown>,
}

impl Clock {
    fn new(now: f64, latest_recorded: Option<f64>) -> Self {
        if !now.is_finite() || now < 0.0 {
            return Clock { now: None, fault: Some(AgeUnknown::ClockInvalid) };
        }
        let behind = latest_recorded.is_some_and(|t| t > now + CLOCK_TOLERANCE_SECONDS);
        Clock { now: Some(now), fault: behind.then_some(AgeUnknown::ClockBehindRecords) }
    }

    /// `now`, when ages can be computed from it.
    fn usable(&self) -> Result<f64, AgeUnknown> {
        match (self.now, self.fault) {
            (_, Some(fault)) => Err(fault),
            (Some(now), None) => Ok(now),
            (None, None) => Err(AgeUnknown::ClockInvalid),
        }
    }

    fn age(&self, created: Option<f64>) -> Result<u64, AgeUnknown> {
        let now = self.usable()?;
        let age = (now - created.ok_or(AgeUnknown::RecordTimeUnreadable)?).max(0.0);
        // Below the bound (about 3e7) the cast is exact on whole seconds.
        if age <= MAX_PLAUSIBLE_AGE_SECONDS { Ok(age as u64) } else { Err(AgeUnknown::AgeImplausible) }
    }

    fn in_future(&self, t: Option<f64>) -> bool {
        matches!((self.now, t), (Some(now), Some(t)) if t > now + CLOCK_TOLERANCE_SECONDS)
    }
}

// --------------------------------------------------------- acknowledgements

/// A one-time acknowledgement code (`[A-Za-z0-9_-]{8,64}`). `Debug` never prints it; memory is
/// zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct AckCode(Zeroizing<String>);

impl AckCode {
    /// Validate a code.
    pub fn new(text: &str) -> std::result::Result<Self, Rejected> {
        let ok =
            (8..=64).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        if ok {
            Ok(AckCode(Zeroizing::new(text.to_owned())))
        } else {
            Err(Rejected::new("notification_ack_code_format"))
        }
    }

    /// The code itself, for the one message that carries it. Never log, store or echo it.
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }

    /// Binds the code to one event: the same code under another event gives another digest.
    fn commitment(&self, event_id: &str) -> Sha256Hex {
        let mut h = Sha256Hasher::new();
        for part in ["spudguard.handset-ack.v1", event_id, self.0.as_str()] {
            // No part can contain a NUL, so the split is unambiguous.
            h.update(part.as_bytes());
            h.update(&[0]);
        }
        h.finish()
    }
}

impl fmt::Debug for AckCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AckCode(<redacted>)")
    }
}

/// What the manager keeps of a code it sent with one notification: the digest, not the code.
#[derive(Clone, PartialEq)]
pub struct AckChallenge {
    event_id: String,
    commitment: Sha256Hex,
    issued_at: f64,
}

impl AckChallenge {
    /// Record that `code` was sent with the notification of `event_id` at `issued_at`.
    pub fn issue(event_id: &EventId, code: &AckCode, issued_at: f64) -> Result<Self> {
        if !issued_at.is_finite() || issued_at < 0.0 {
            return Err(NotifyError::rejected("invalid_notification_time"));
        }
        let event_id = event_id.as_str().to_owned();
        Ok(AckChallenge { commitment: code.commitment(&event_id), event_id, issued_at })
    }
}

impl fmt::Debug for AckChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A short code could be guessed back from its digest, so the digest is not printed.
        f.debug_struct("AckChallenge").field("event_id", &self.event_id).finish_non_exhaustive()
    }
}

/// Who a receipt came from, as the caller that fetched it knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiptSource {
    /// Published by the phone on the separate acknowledgement channel.
    Handset,
    /// Anything the publishing side returned (status, message ID, delivery report).
    Provider,
}

/// One acknowledgement received. The fields are untrusted until matched.
#[derive(Clone, Debug, PartialEq)]
pub struct HandsetReceipt {
    /// Where the caller got it.
    pub source: ReceiptSource,
    /// The event it claims to be about (`evt-` and 64 hex digits).
    pub event_id: String,
    /// The code it carries.
    pub code: AckCode,
    /// When the caller received it (the manager's clock, never the phone's).
    pub received_at: f64,
}

/// Why a receipt does not count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AckRefusal {
    /// It did not come from the phone.
    NotIndependent,
    /// No challenge was issued for the event it names.
    NoChallenge,
    /// The code is not the one issued for that event.
    CodeMismatch,
    /// Its time is not a time, or lies before the challenge, before the attempt or in the future.
    TimeInvalid,
    /// The projection's clock cannot place it in time.
    ClockUnusable,
    /// The outbox (or the examined part of it) has no such record.
    UnknownNotification,
    /// The record was never sent, or contradicts itself.
    RecordNotAcknowledgeable,
    /// The same notification was already acknowledged.
    Duplicate,
}

impl AckRefusal {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            AckRefusal::NotIndependent => "not_independent",
            AckRefusal::NoChallenge => "no_challenge",
            AckRefusal::CodeMismatch => "code_mismatch",
            AckRefusal::TimeInvalid => "time_invalid",
            AckRefusal::ClockUnusable => "clock_unusable",
            AckRefusal::UnknownNotification => "unknown_notification",
            AckRefusal::RecordNotAcknowledgeable => "record_not_acknowledgeable",
            AckRefusal::Duplicate => "duplicate",
        }
    }
}

/// The acknowledgement evidence of one projection.
#[derive(Clone, Copy, Debug, Default)]
pub struct AckEvidence<'a> {
    /// Codes this manager sent (at most [`MAX_CHALLENGES`]).
    pub challenges: &'a [AckChallenge],
    /// Receipts that came back. Only the first [`MAX_RECEIPTS`] are examined: the channel may be
    /// writable by strangers, so too many must not hide the backlog.
    pub receipts: &'a [HandsetReceipt],
}

#[derive(Clone, Copy)]
struct Candidate {
    issued_at: f64,
    received_at: f64,
}

/// Counts of the receipts given to one projection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AckSummary {
    /// Receipts that acknowledged a record (one per record).
    pub accepted: u64,
    /// Refused receipts by [`AckRefusal::code`].
    pub refused: BTreeMap<&'static str, u64>,
    /// Receipts over [`MAX_RECEIPTS`], not looked at.
    pub unexamined: u64,
}

impl AckSummary {
    fn refuse(&mut self, why: AckRefusal) {
        *self.refused.entry(why.code()).or_default() += 1;
    }
}

fn match_receipt(r: &HandsetReceipt, challenges: &[AckChallenge], clock: &Clock) -> Result<Candidate, AckRefusal> {
    if r.source != ReceiptSource::Handset {
        return Err(AckRefusal::NotIndependent);
    }
    let mut issued = challenges.iter().filter(|c| c.event_id == r.event_id).peekable();
    if issued.peek().is_none() {
        return Err(AckRefusal::NoChallenge);
    }
    let got = r.code.commitment(&r.event_id);
    let challenge = issued.find(|c| c.commitment == got).ok_or(AckRefusal::CodeMismatch)?;
    let now = clock.usable().map_err(|_| AckRefusal::ClockUnusable)?;
    // NaN fails the range test; infinities lie outside it.
    if !(challenge.issued_at..=now + CLOCK_TOLERANCE_SECONDS).contains(&r.received_at) {
        return Err(AckRefusal::TimeInvalid);
    }
    Ok(Candidate { issued_at: challenge.issued_at, received_at: r.received_at })
}

// --------------------------------------------------------------- the records

/// One outbox record, as shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryRecord {
    /// Opaque 16-hex case reference (`None`: the stored reference is not one).
    pub case_ref: Option<String>,
    /// `high` or `critical` (`None`: the stored severity is neither).
    pub severity: Option<&'static str>,
    /// Where it stands.
    pub state: DeliveryState,
    /// Why.
    pub reason: Reason,
    /// The outbox's own state (`None`: not one of the five).
    pub outbox_state: Option<OutboxState>,
    /// The outbox still means to send it (`pending` or `publishing`), whatever `state` says.
    pub awaiting_send: bool,
    /// Attempts so far (`None`: unreadable).
    pub attempts: Option<u64>,
    /// Whole seconds since it was queued (`None`: unknown).
    pub age_seconds: Option<u64>,
    /// A controlled canary (`None`: unreadable).
    pub test_event: Option<bool>,
}

/// Records per [`DeliveryState`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StateCounts {
    /// [`DeliveryState::Queued`]
    pub queued: u64,
    /// [`DeliveryState::ProviderAccepted`]
    pub provider_accepted: u64,
    /// [`DeliveryState::AcceptanceUnproven`]
    pub acceptance_unproven: u64,
    /// [`DeliveryState::Failed`]
    pub failed: u64,
    /// [`DeliveryState::Uncertain`]
    pub uncertain: u64,
    /// [`DeliveryState::HandsetAcknowledged`]
    pub handset_acknowledged: u64,
}

impl StateCounts {
    /// The count of one state.
    pub fn get(&self, state: DeliveryState) -> u64 {
        match state {
            DeliveryState::Queued => self.queued,
            DeliveryState::ProviderAccepted => self.provider_accepted,
            DeliveryState::AcceptanceUnproven => self.acceptance_unproven,
            DeliveryState::Failed => self.failed,
            DeliveryState::Uncertain => self.uncertain,
            DeliveryState::HandsetAcknowledged => self.handset_acknowledged,
        }
    }

    fn add(&mut self, state: DeliveryState) {
        match state {
            DeliveryState::Queued => self.queued += 1,
            DeliveryState::ProviderAccepted => self.provider_accepted += 1,
            DeliveryState::AcceptanceUnproven => self.acceptance_unproven += 1,
            DeliveryState::Failed => self.failed += 1,
            DeliveryState::Uncertain => self.uncertain += 1,
            DeliveryState::HandsetAcknowledged => self.handset_acknowledged += 1,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StoredError {
    None,
    /// The message was not published.
    Definite,
    AfterRestart,
    /// The provider may have accepted the message.
    Ambiguous,
    Unknown,
}

impl StoredError {
    /// A fixed list, not a pattern: text that is not on it is never shown.
    fn parse(v: ValueRef<'_>) -> Self {
        match v {
            ValueRef::Null => StoredError::None,
            v => match text(v) {
                Some(
                    "publication_failed"
                    | "notification_http_status"
                    | "notification_rate_limited"
                    | "notification_body_limit",
                ) => StoredError::Definite,
                Some("delivery_uncertain_after_restart") => StoredError::AfterRestart,
                // Each covers an answer lost after the request went out.
                Some("notification_transport_failed" | "notification_response_budget" | "notify_worker") => {
                    StoredError::Ambiguous
                }
                _ => StoredError::Unknown,
            },
        }
    }

    /// The uncertainty this error stands for, if any.
    fn uncertain(self) -> Option<Reason> {
        match self {
            StoredError::None | StoredError::Definite => None,
            StoredError::AfterRestart => Some(Reason::UncertainAfterRestart),
            StoredError::Ambiguous => Some(Reason::TransportOutcomeUnknown),
            StoredError::Unknown => Some(Reason::ErrorDetailWithheld),
        }
    }
}

struct Row {
    event_id: Option<String>,
    severity: Option<&'static str>,
    state: Option<OutboxState>,
    /// `None`: no readable time.
    created: Option<f64>,
    attempts: Option<i64>,
    attempted: Option<f64>,
    leased: bool,
    lease_until: Option<f64>,
    published: Option<f64>,
    error: StoredError,
    test_event: Option<bool>,
    /// The batch it was last sent in is one a provider took.
    accepted: bool,
    /// Every column holds what the outbox would store there.
    readable: bool,
}

fn text(v: ValueRef<'_>) -> Option<&str> {
    match v {
        ValueRef::Text(b) => std::str::from_utf8(b).ok(),
        _ => None,
    }
}

fn time(v: ValueRef<'_>) -> Option<f64> {
    match v {
        ValueRef::Real(f) if f.is_finite() && f >= 0.0 => Some(f),
        ValueRef::Integer(i) if i >= 0 => Some(i as f64),
        _ => None,
    }
}

impl Row {
    fn read(r: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        let optional = |i: usize| -> rusqlite::Result<(Option<f64>, bool)> {
            let v = r.get_ref(i)?;
            let t = time(v);
            Ok((t, t.is_some() || matches!(v, ValueRef::Null)))
        };
        let event_id = text(r.get_ref(0)?).filter(|s| is_event_reference(s)).map(str::to_owned);
        let severity = match text(r.get_ref(1)?) {
            Some("high") => Some("high"),
            Some("critical") => Some("critical"),
            _ => None,
        };
        let state = text(r.get_ref(2)?).and_then(OutboxState::parse);
        let created = time(r.get_ref(3)?);
        let attempts = match r.get_ref(4)? {
            ValueRef::Integer(i) if i >= 0 => Some(i),
            _ => None,
        };
        let (attempted, attempted_ok) = optional(5)?;
        let leased = matches!(r.get_ref(6)?, ValueRef::Integer(1));
        let (lease_until, lease_ok) = optional(7)?;
        let (published, published_ok) = optional(8)?;
        let error = StoredError::parse(r.get_ref(9)?);
        let test_event = match r.get_ref(10)? {
            ValueRef::Integer(0) => Some(false),
            ValueRef::Integer(1) => Some(true),
            _ => None,
        };
        let accepted = matches!(r.get_ref(11)?, ValueRef::Integer(1));
        let readable = event_id.is_some()
            && severity.is_some()
            && state.is_some()
            && created.is_some()
            && attempts.is_some()
            && test_event.is_some()
            && attempted_ok
            && lease_ok
            && published_ok;
        Ok(Row {
            event_id,
            severity,
            state,
            created,
            attempts,
            attempted,
            leased,
            lease_until,
            published,
            error,
            test_event,
            accepted,
            readable,
        })
    }

    /// Whether the fields agree the way [`crate::outbox`] writes them.
    fn consistent(&self, state: OutboxState, attempts: i64) -> bool {
        let publishing = state == OutboxState::Publishing;
        let errored = self.error != StoredError::None;
        (attempts == 0) == self.attempted.is_none()
            && publishing == self.leased
            && publishing == self.lease_until.is_some()
            && (state == OutboxState::Published) == self.published.is_some()
            && match state {
                OutboxState::Pending => attempts < MAX_ATTEMPTS && errored == (attempts > 0),
                OutboxState::HeldStale => attempts == 0 && !errored,
                OutboxState::Publishing => (1..=MAX_ATTEMPTS).contains(&attempts),
                // An outcome is recorded only under a live lease.
                OutboxState::Published => {
                    (1..=MAX_ATTEMPTS).contains(&attempts)
                        && !errored
                        && self.published.zip(self.attempted).is_some_and(|(done, start)| {
                            done >= start - CLOCK_TOLERANCE_SECONDS && done < start + LEASE_SECONDS
                        })
                }
                OutboxState::Failed => attempts == MAX_ATTEMPTS && errored,
            }
    }

    /// The state and reason the outbox alone supports: never `HandsetAcknowledged`.
    fn classify(&self, clock: &Clock) -> (DeliveryState, Reason) {
        let (Some(state), Some(attempts), true) = (self.state, self.attempts, self.readable) else {
            return (DeliveryState::Uncertain, Reason::RecordUnreadable);
        };
        if !self.consistent(state, attempts) {
            return (DeliveryState::Uncertain, Reason::RecordInconsistent);
        }
        match state {
            OutboxState::Pending if attempts == 0 => (DeliveryState::Queued, Reason::Waiting),
            OutboxState::Pending => match self.error.uncertain() {
                Some(why) => (DeliveryState::Uncertain, why),
                None => (DeliveryState::Queued, Reason::RetryBackoff),
            },
            OutboxState::HeldStale => (DeliveryState::Failed, Reason::HeldStale),
            OutboxState::Publishing => (DeliveryState::Uncertain, self.attempt_reason(clock)),
            OutboxState::Published if clock.in_future(self.published) => {
                (DeliveryState::Uncertain, Reason::RecordTimeInFuture)
            }
            OutboxState::Published if !self.accepted => (DeliveryState::AcceptanceUnproven, Reason::NoAcceptanceRecord),
            OutboxState::Published => (DeliveryState::ProviderAccepted, Reason::HttpAccepted),
            OutboxState::Failed => match self.error.uncertain() {
                Some(why) => (DeliveryState::Uncertain, why),
                None => (DeliveryState::Failed, Reason::RetryExhausted),
            },
        }
    }

    fn attempt_reason(&self, clock: &Clock) -> Reason {
        match (clock.usable(), self.lease_until) {
            (Ok(now), Some(until)) if until <= now => Reason::LeaseExpired,
            (Ok(now), Some(until)) if until <= now + LEASE_SECONDS + CLOCK_TOLERANCE_SECONDS => Reason::AttemptInFlight,
            _ => Reason::AttemptStateUnknown,
        }
    }

    /// Whether a matched receipt can be about this record.
    fn admits(&self, c: Candidate, reason: Reason) -> Result<(), AckRefusal> {
        if !reason.can_be_acknowledged() {
            return Err(AckRefusal::RecordNotAcknowledgeable);
        }
        // The code is issued after the record is queued. With one attempt made, its answer
        // cannot come before that attempt; of several, only the last one's time is stored.
        let issued_after = self.created.is_some_and(|t| c.issued_at >= t - CLOCK_TOLERANCE_SECONDS);
        let after_attempt =
            self.attempts != Some(1) || self.attempted.is_some_and(|t| c.received_at >= t - CLOCK_TOLERANCE_SECONDS);
        if issued_after && after_attempt { Ok(()) } else { Err(AckRefusal::TimeInvalid) }
    }
}

// ------------------------------------------------------------ the projection

/// The bounded summary. See the module documentation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Backlog {
    /// Whole seconds of the caller's clock (`None`: not a time).
    pub observed_at: Option<u64>,
    /// Why ages are unknown everywhere, if the clock is at fault.
    pub clock_fault: Option<AgeUnknown>,
    /// Examined records by state.
    pub counts: StateCounts,
    /// Examined records by [`Reason::code`].
    pub reasons: BTreeMap<&'static str, u64>,
    /// Examined records by the outbox's own state.
    pub outbox_states: BTreeMap<OutboxState, u64>,
    /// Examined records whose own state is none of the five.
    pub outbox_unrecognized: u64,
    /// Records in the outbox.
    pub total: u64,
    /// Records over [`MAX_ROWS`], not looked at (the counts leave them out).
    pub unexamined: u64,
    /// Examined records still waiting to be sent.
    pub awaiting_send: u64,
    /// Age of the oldest of them.
    pub oldest_pending: OldestPending,
    /// The newest records, at most [`MAX_RECENT`].
    pub recent: Vec<DeliveryRecord>,
    /// Records in the outbox that `recent` leaves out.
    pub truncated: u64,
    /// What became of the receipts.
    pub acknowledgements: AckSummary,
}

// `typeof` keeps a stray text or blob from winning `max()`.
const STATS: &str = "SELECT count(*),\
    max(max(coalesce(CASE WHEN typeof(created) IN ('real','integer') THEN created END,-1),\
            coalesce(CASE WHEN typeof(attempted) IN ('real','integer') THEN attempted END,-1),\
            coalesce(CASE WHEN typeof(published) IN ('real','integer') THEN published END,-1))),\
    (SELECT max(attempted) FROM notification_attempts WHERE typeof(attempted) IN ('real','integer')) FROM notifications";

// Stored text is cut one past the longest value the projection knows. The lease token and the
// batch ID are not selected.
const COLUMNS: &str = "substr(event_id,1,69),substr(severity,1,9),substr(state,1,11),created,attempts,attempted,\
    lease_token IS NOT NULL,lease_until,published,substr(last_error,1,65),test_event";

/// Whether a provider is on record as having taken the record's batch, as SQL. An outbox without
/// batches proves no acceptance.
fn accepted_sql(conn: &Connection) -> Result<String> {
    let batches = has_column(conn, "notifications", "batch_id")? && has_column(conn, "notification_batches", "state")?;
    Ok(if batches {
        format!(
            "EXISTS(SELECT 1 FROM notification_batches b WHERE b.id=notifications.batch_id \
             AND b.state='{PROVIDER_ACCEPTED}')"
        )
    } else {
        "0".to_owned()
    })
}

/// Summarize the outbox. Reads only; works on a read-only connection.
///
/// `now` is the caller's wall clock in seconds; a clock that cannot be used makes ages unknown, it
/// is not an error. Errors: storage failures, and `notification_ack_budget` for more than
/// [`MAX_CHALLENGES`] challenges. A caller that gets an error has **no** counts to show.
pub fn project(conn: &Connection, acks: &AckEvidence<'_>, now: f64) -> Result<Backlog> {
    if acks.challenges.len() > MAX_CHALLENGES {
        return Err(NotifyError::rejected("notification_ack_budget"));
    }
    // One snapshot for both statements. A caller inside a transaction already has one.
    let _snapshot = if conn.is_autocommit() { Some(conn.unchecked_transaction()?) } else { None };
    project_rows(conn, acks, now, MAX_ROWS)
}

fn project_rows(conn: &Connection, acks: &AckEvidence<'_>, now: f64, max_rows: usize) -> Result<Backlog> {
    let (total, latest) = conn.query_row(STATS, [], |r| {
        let recorded = |i: usize| r.get::<_, Option<f64>>(i).map(|t| t.unwrap_or(-1.0));
        Ok((r.get::<_, i64>(0)?, recorded(1)?.max(recorded(2)?)))
    })?;
    let total = u64::try_from(total).unwrap_or(0);
    let clock = Clock::new(now, Some(latest));

    let mut acknowledgements =
        AckSummary { unexamined: acks.receipts.len().saturating_sub(MAX_RECEIPTS) as u64, ..AckSummary::default() };
    let mut candidates: BTreeMap<&str, Vec<Candidate>> = BTreeMap::new();
    for receipt in acks.receipts.iter().take(MAX_RECEIPTS) {
        match match_receipt(receipt, acks.challenges, &clock) {
            Ok(c) => candidates.entry(receipt.event_id.as_str()).or_default().push(c),
            Err(why) => acknowledgements.refuse(why),
        }
    }

    let mut out = Backlog {
        observed_at: clock.now.map(|t| t as u64),
        clock_fault: clock.fault,
        counts: StateCounts::default(),
        reasons: BTreeMap::new(),
        outbox_states: BTreeMap::new(),
        outbox_unrecognized: 0,
        total,
        unexamined: 0,
        awaiting_send: 0,
        oldest_pending: OldestPending::None,
        recent: Vec::new(),
        truncated: 0,
        acknowledgements,
    };
    let mut examined = 0u64;
    let mut oldest: Option<Result<u64, AgeUnknown>> = None;
    let accepted = accepted_sql(conn)?;
    let mut stmt = conn
        .prepare(&format!("SELECT {COLUMNS},{accepted} FROM notifications ORDER BY created DESC,event_id LIMIT ?1"))?;
    let mut rows = stmt.query(params![i64::try_from(max_rows).unwrap_or(i64::MAX)])?;
    while let Some(r) = rows.next()? {
        let row = Row::read(r)?;
        examined += 1;
        let (mut state, mut reason) = row.classify(&clock);
        for c in row.event_id.as_deref().and_then(|id| candidates.remove(id)).unwrap_or_default() {
            match row.admits(c, reason) {
                _ if state == DeliveryState::HandsetAcknowledged => {
                    out.acknowledgements.refuse(AckRefusal::Duplicate);
                }
                Ok(()) => {
                    (state, reason) = (DeliveryState::HandsetAcknowledged, Reason::HandsetReceipt);
                    out.acknowledgements.accepted += 1;
                }
                Err(why) => out.acknowledgements.refuse(why),
            }
        }
        out.counts.add(state);
        *out.reasons.entry(reason.code()).or_default() += 1;
        match row.state {
            Some(s) => *out.outbox_states.entry(s).or_default() += 1,
            None => out.outbox_unrecognized += 1,
        }
        let age = clock.age(row.created);
        let awaiting_send = matches!(row.state, Some(OutboxState::Pending | OutboxState::Publishing));
        if awaiting_send {
            out.awaiting_send += 1;
            oldest = Some(match (oldest, age) {
                (Some(Ok(a)), Ok(b)) => Ok(a.max(b)),
                (Some(Err(why)), _) | (_, Err(why)) => Err(why),
                (None, Ok(b)) => Ok(b),
            });
        }
        if out.recent.len() < MAX_RECENT {
            out.recent.push(DeliveryRecord {
                case_ref: row.event_id.as_deref().and_then(case_ref).map(str::to_owned),
                severity: row.severity,
                state,
                reason,
                outbox_state: row.state,
                awaiting_send,
                attempts: row.attempts.and_then(|n| u64::try_from(n).ok()),
                age_seconds: age.ok(),
                test_event: row.test_event,
            });
        }
    }
    for _ in candidates.values().flatten() {
        out.acknowledgements.refuse(AckRefusal::UnknownNotification);
    }
    out.unexamined = total.saturating_sub(examined);
    out.truncated = total.saturating_sub(out.recent.len() as u64);
    out.oldest_pending = match oldest {
        _ if out.unexamined > 0 => OldestPending::Unknown(AgeUnknown::RecordsNotExamined),
        None => OldestPending::None,
        Some(Ok(seconds)) => OldestPending::Known(seconds),
        Some(Err(why)) => OldestPending::Unknown(why),
    };
    Ok(out)
}

// --------------------------------------------------------------------- JSON

fn counted<K: Into<String>>(pairs: impl IntoIterator<Item = (K, u64)>) -> Value {
    Value::Object(pairs.into_iter().map(|(k, n)| (k.into(), Value::from(n))).collect())
}

impl OldestPending {
    fn to_value(self) -> Value {
        let (status, seconds, reason) = match self {
            OldestPending::None => ("none", None, None),
            OldestPending::Known(s) => ("known", Some(s), None),
            OldestPending::Unknown(why) => ("unknown", None, Some(why.code())),
        };
        Value::Object(spud_proto::value::map_of([
            ("status", Value::from(status)),
            ("age_seconds", Value::from(seconds)),
            ("reason", Value::from(reason)),
        ]))
    }
}

impl DeliveryRecord {
    fn to_value(&self) -> Value {
        Value::Object(spud_proto::value::map_of([
            ("case_ref", Value::from(self.case_ref.clone())),
            ("severity", Value::from(self.severity)),
            ("state", Value::from(self.state.code())),
            ("reason", Value::from(self.reason.code())),
            ("outbox_state", Value::from(self.outbox_state.map(OutboxState::code))),
            ("awaiting_send", Value::from(self.awaiting_send)),
            ("attempts", Value::from(self.attempts)),
            ("age_seconds", Value::from(self.age_seconds)),
            ("test_event", Value::from(self.test_event)),
        ]))
    }
}

impl Backlog {
    fn outbox_counts(&self) -> Value {
        counted(OutboxState::ALL.map(|s| (s.code(), self.outbox_states.get(&s).copied().unwrap_or(0))))
    }

    /// The summary as JSON ([`BACKLOG_SCHEMA`]). Integers only; every count is always present, so
    /// a missing member never reads as zero.
    ///
    /// `real_publication_verified` and `phone_delivery_verified` are always false: no count here
    /// verifies either, and `handset_acknowledged` is reported beside them, not through them.
    pub fn to_value(&self) -> Value {
        let clock = spud_proto::value::map_of([
            ("status", Value::from(if self.clock_fault.is_none() { "usable" } else { "unusable" })),
            ("reason", Value::from(self.clock_fault.map(AgeUnknown::code))),
        ]);
        let acks = spud_proto::value::map_of([
            ("accepted", Value::from(self.acknowledgements.accepted)),
            ("refused", counted(self.acknowledgements.refused.iter().map(|(k, n)| (*k, *n)))),
            ("unexamined", Value::from(self.acknowledgements.unexamined)),
        ]);
        Value::Object(spud_proto::value::map_of([
            ("schema", Value::from(BACKLOG_SCHEMA)),
            ("authority", Value::from("none")),
            ("read_only", Value::from(true)),
            ("real_publication_verified", Value::from(false)),
            ("phone_delivery_verified", Value::from(false)),
            ("observed_at", Value::from(self.observed_at)),
            ("clock", Value::Object(clock)),
            ("counts", counted(DeliveryState::ALL.map(|s| (s.code(), self.counts.get(s))))),
            ("reasons", counted(self.reasons.iter().map(|(k, n)| (*k, *n)))),
            ("outbox_states", self.outbox_counts()),
            ("outbox_unrecognized", Value::from(self.outbox_unrecognized)),
            ("total", Value::from(self.total)),
            ("unexamined", Value::from(self.unexamined)),
            ("awaiting_send", Value::from(self.awaiting_send)),
            ("oldest_pending", self.oldest_pending.to_value()),
            ("recent", Value::Array(self.recent.iter().map(DeliveryRecord::to_value).collect())),
            ("truncated", Value::from(self.truncated)),
            ("acknowledgements", Value::Object(acks)),
            ("limitations", Value::Array(LIMITATIONS.into_iter().map(Value::from).collect())),
        ]))
    }

    /// [`Backlog::to_value`] as canonical JSON (at most [`MAX_SUMMARY_BYTES`]).
    pub fn canonical(&self) -> String {
        self.to_value().to_canonical_string()
    }

    /// The `notifications` member `spud-console`'s offline notification panel reads: the outbox's
    /// own five counts, their total and the two fixed false claims. Only for an offline snapshot;
    /// the caller owns the envelope around it.
    ///
    /// `None` when the panel's rules cannot be met honestly: records not examined, a stored state
    /// the panel has no count for, or more than [`MAX_OFFLINE_PANEL_RECORDS`] records.
    pub fn offline_panel_member(&self) -> Option<Value> {
        if self.unexamined > 0 || self.outbox_unrecognized > 0 || self.total > MAX_OFFLINE_PANEL_RECORDS {
            return None;
        }
        Some(Value::Object(spud_proto::value::map_of([
            ("status", Value::from("offline_snapshot")),
            ("counts", self.outbox_counts()),
            ("total", Value::from(self.total)),
            ("real_publication_verified", Value::from(false)),
            ("phone_delivery_verified", Value::from(false)),
        ])))
    }
}

#[cfg(test)]
mod tests;
