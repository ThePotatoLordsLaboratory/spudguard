//! The notification delivery and backlog page: a read-only view of the summary
//! `spud-notify`'s `backlog` projection writes (`spudguard.notification-backlog.v1`).
//!
//! This crate does not depend on `spud-notify`, so the schema is written out again here, as
//! strictly as its writer keeps it.
//!
//! Rules:
//! - Pure: bytes in, markup out. No I/O, clocks, readers or counters; the caller supplies the bytes.
//! - **Provider accepted is not handset acknowledged.** The six states are never merged, and
//!   provider accepted is never drawn as a success.
//! - **A dry run is not provider accepted.** It is counted apart (`acceptance_unproven`). A summary
//!   from before that count existed is still read, and its `provider_accepted` is then shown as what
//!   it is: perhaps a dry run.
//! - Fail closed: canonical bytes only, unknown or absent members refused, every closed code
//!   checked against its list, and every count checked against the others. A summary that claims
//!   authority, publication or phone delivery, or that contradicts itself, is refused whole.
//! - Nothing in the file is drawn as text but counts, times and a 16-hex case reference: every word
//!   on the page is fixed here. So no stored error, address or token can reach it.

use std::collections::BTreeMap;

use maud::{Markup, html};
use serde::Deserialize;
use spud_proto::strict::Limits;

use crate::bounded_json::{nullable, parse_canonical};
use crate::logic::{Tone, format_duration, format_time};
use crate::views::{badge, card, kv, notice};

/// The schema the summary names.
pub const BACKLOG_SCHEMA: &str = "spudguard.notification-backlog.v1";
/// Largest summary read, in bytes (the writer's own bound).
pub const MAX_BACKLOG_JSON_BYTES: usize = 32 * 1024;
/// Strict JSON limits for the summary.
pub const BACKLOG_JSON_LIMITS: Limits = Limits {
    max_bytes: MAX_BACKLOG_JSON_BYTES,
    max_depth: 3,
    max_string_bytes: 64,
    max_container_items: MAX_RECENT,
    max_total_values: 1024,
    allow_floats: false,
};
/// Most records listed.
pub const MAX_RECENT: usize = 64;
/// Most records the writer examines.
const MAX_ROWS: u64 = 20_000;
/// Most receipts the writer examines.
const MAX_RECEIPTS: u128 = 256;
/// An age above this is a clock fault, not an age.
const MAX_AGE_SECONDS: u64 = 366 * 86_400;

/// The statements the summary always carries, with what each says.
pub const LIMITATIONS: [(&str, &str); 6] = [
    ("provider_acceptance_is_not_handset_delivery", "The provider accepting a message does not mean a phone received it."),
    ("handset_acknowledgement_is_telemetry_not_authority", "A handset acknowledgement is a reading. It approves nothing."),
    ("missing_acknowledgement_is_not_proof_of_non_delivery", "No acknowledgement does not prove that nothing arrived."),
    ("failed_is_not_proof_of_non_delivery", "A failed message may still have arrived."),
    ("counts_do_not_authenticate_records", "The counts do not show who wrote the records."),
    ("no_retry_eligibility_or_response_authority", "Nothing here says what may be sent again or done."),
];

/// The statement the page leads with.
pub const NOT_DELIVERY: &str = "Provider accepted is not phone received.";

/// Not canonical JSON of this schema's shape, or over a bound.
const FORMAT: &str = "notification_backlog_format";
/// Another schema or version, or other limitations.
const UNSUPPORTED: &str = "notification_backlog_unsupported";
/// It claims authority, publication or phone delivery.
const AUTHORITY: &str = "notification_backlog_claims_authority";
/// Its members contradict each other.
const CONTRADICTION: &str = "notification_backlog_contradiction";

type Result<T> = std::result::Result<T, &'static str>;

// ------------------------------------------------------------------ codes

/// Where a notification stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Queued,
    ProviderAccepted,
    AcceptanceUnproven,
    Failed,
    Uncertain,
    HandsetAcknowledged,
}

impl State {
    const ALL: [State; 6] = [
        State::Queued,
        State::ProviderAccepted,
        State::AcceptanceUnproven,
        State::Failed,
        State::Uncertain,
        State::HandsetAcknowledged,
    ];

    /// Its name, its colour and what it means. Provider accepted is information, never a success.
    /// `dry_runs_apart`: the summary counts dry runs apart ([`Backlog::dry_runs_apart`]).
    const fn words(self, dry_runs_apart: bool) -> (&'static str, Tone, &'static str) {
        match self {
            State::ProviderAccepted if !dry_runs_apart => (
                "Provider accepted or dry run",
                Tone::Unknown,
                "This older summary does not say whether the push provider took it or it was a dry run, which sends nothing.",
            ),
            State::AcceptanceUnproven => (
                "Dry run or unproven",
                Tone::Unknown,
                "No provider is on record as having taken it: a dry run, which sends nothing, or a record from before this was written down.",
            ),
            State::Queued => ("Queued", Tone::Info, "Waiting to be sent, or to be sent again."),
            State::ProviderAccepted => {
                ("Provider accepted", Tone::Unknown, "The push provider took it. Whether a phone received it is not known.")
            }
            State::Failed => ("Failed", Tone::Bad, "Every attempt failed, or it was held back as too old."),
            State::Uncertain => ("Uncertain", Tone::Warn, "Nobody can say what became of it."),
            State::HandsetAcknowledged => (
                "Handset acknowledged",
                Tone::Ok,
                "Independent receipt: the phone sent back this notification's one-time code.",
            ),
        }
    }
}

/// Why a record is in its state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Reason {
    Waiting,
    RetryBackoff,
    HttpAccepted,
    NoAcceptanceRecord,
    RetryExhausted,
    HeldStale,
    AttemptInFlight,
    LeaseExpired,
    AttemptStateUnknown,
    UncertainAfterRestart,
    TransportOutcomeUnknown,
    ErrorDetailWithheld,
    RecordTimeInFuture,
    RecordInconsistent,
    RecordUnreadable,
    HandsetReceipt,
}

impl Reason {
    /// The one state it belongs to.
    const fn state(self) -> State {
        match self {
            Reason::Waiting | Reason::RetryBackoff => State::Queued,
            Reason::HttpAccepted => State::ProviderAccepted,
            Reason::NoAcceptanceRecord => State::AcceptanceUnproven,
            Reason::RetryExhausted | Reason::HeldStale => State::Failed,
            Reason::HandsetReceipt => State::HandsetAcknowledged,
            Reason::AttemptInFlight
            | Reason::LeaseExpired
            | Reason::AttemptStateUnknown
            | Reason::UncertainAfterRestart
            | Reason::TransportOutcomeUnknown
            | Reason::ErrorDetailWithheld
            | Reason::RecordTimeInFuture
            | Reason::RecordInconsistent
            | Reason::RecordUnreadable => State::Uncertain,
        }
    }

    /// Whether the outbox can hold a record in this state with this reason.
    fn allows(self, outbox: Option<Outbox>) -> bool {
        match self {
            Reason::Waiting | Reason::RetryBackoff => outbox == Some(Outbox::Pending),
            Reason::HttpAccepted | Reason::NoAcceptanceRecord | Reason::RecordTimeInFuture => outbox == Some(Outbox::Published),
            Reason::RetryExhausted => outbox == Some(Outbox::Failed),
            Reason::HeldStale => outbox == Some(Outbox::HeldStale),
            Reason::AttemptInFlight | Reason::LeaseExpired | Reason::AttemptStateUnknown => outbox == Some(Outbox::Publishing),
            Reason::UncertainAfterRestart | Reason::TransportOutcomeUnknown | Reason::ErrorDetailWithheld => {
                matches!(outbox, Some(Outbox::Pending | Outbox::Failed))
            }
            Reason::RecordInconsistent => outbox.is_some(),
            Reason::RecordUnreadable => true,
            // Never one that was not attempted.
            Reason::HandsetReceipt => outbox.is_some_and(|o| o != Outbox::HeldStale),
        }
    }

    const fn words(self, dry_runs_apart: bool) -> &'static str {
        match self {
            Reason::HttpAccepted if !dry_runs_apart => "recorded as published; whether it was sent is not said",
            Reason::NoAcceptanceRecord => "a dry run, or no record that a provider took it",
            Reason::Waiting => "not attempted yet",
            Reason::RetryBackoff => "waiting to try again",
            Reason::HttpAccepted => "the provider accepted it; no word from a phone",
            Reason::RetryExhausted => "every attempt failed",
            Reason::HeldStale => "held back as too old; never sent",
            Reason::AttemptInFlight => "an attempt is running",
            Reason::LeaseExpired => "an attempt ran out of time with no outcome recorded",
            Reason::AttemptStateUnknown => "an attempt is recorded; whether it still runs is not known",
            Reason::UncertainAfterRestart => "the manager stopped during an attempt",
            Reason::TransportOutcomeUnknown => "the answer was lost; the provider may have it",
            Reason::ErrorDetailWithheld => "an unknown error; its text is withheld",
            Reason::RecordTimeInFuture => "the record is dated in the future",
            Reason::RecordInconsistent => "the record contradicts itself",
            Reason::RecordUnreadable => "the record cannot be read",
            Reason::HandsetReceipt => "a valid receipt from the phone",
        }
    }
}

/// The outbox's own state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Outbox {
    Pending,
    HeldStale,
    Publishing,
    Published,
    Failed,
}

impl Outbox {
    /// It still means to send the record.
    const fn awaits(self) -> bool {
        matches!(self, Outbox::Pending | Outbox::Publishing)
    }
}

/// Why no age can be given.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum AgeUnknown {
    ClockInvalid,
    ClockBehindRecords,
    AgeImplausible,
    RecordTimeUnreadable,
    RecordsNotExamined,
}

impl AgeUnknown {
    const fn words(self) -> &'static str {
        match self {
            AgeUnknown::ClockInvalid => "The manager's clock could not be read.",
            AgeUnknown::ClockBehindRecords => "The manager's clock is behind times it already recorded.",
            AgeUnknown::AgeImplausible => "The age would be longer than any real one.",
            AgeUnknown::RecordTimeUnreadable => "A waiting record has no readable time.",
            AgeUnknown::RecordsNotExamined => "Not every record was examined, so an older one may exist.",
        }
    }

    const fn code(self) -> &'static str {
        match self {
            AgeUnknown::ClockInvalid => "clock_invalid",
            AgeUnknown::ClockBehindRecords => "clock_behind_records",
            AgeUnknown::AgeImplausible => "age_implausible",
            AgeUnknown::RecordTimeUnreadable => "record_time_unreadable",
            AgeUnknown::RecordsNotExamined => "records_not_examined",
        }
    }
}

/// Why a receipt does not count.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
enum AckRefusal {
    NotIndependent,
    NoChallenge,
    CodeMismatch,
    TimeInvalid,
    ClockUnusable,
    UnknownNotification,
    RecordNotAcknowledgeable,
    Duplicate,
}

impl AckRefusal {
    const fn words(self) -> &'static str {
        match self {
            AckRefusal::NotIndependent => "did not come from the phone",
            AckRefusal::NoChallenge => "no code was issued for the notification it names",
            AckRefusal::CodeMismatch => "carries the wrong code",
            AckRefusal::TimeInvalid => "its time does not fit",
            AckRefusal::ClockUnusable => "the manager's clock could not place it",
            AckRefusal::UnknownNotification => "names no notification examined",
            AckRefusal::RecordNotAcknowledgeable => "names one that was never sent, or contradicts itself",
            AckRefusal::Duplicate => "names one already acknowledged",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Severity {
    High,
    Critical,
}

// ------------------------------------------------------------------ schema

/// The summary, as the manager wrote it. Unknown members are refused, and one that is absent is
/// refused too, so nothing missing reads as zero or as "none".
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backlog {
    schema: String,
    authority: String,
    read_only: bool,
    real_publication_verified: bool,
    phone_delivery_verified: bool,
    #[serde(deserialize_with = "nullable")]
    observed_at: Option<u64>,
    clock: Clock,
    counts: Counts,
    reasons: BTreeMap<Reason, u64>,
    outbox_states: OutboxCounts,
    outbox_unrecognized: u64,
    total: u64,
    unexamined: u64,
    awaiting_send: u64,
    oldest_pending: Oldest,
    recent: Vec<Record>,
    truncated: u64,
    acknowledgements: Acks,
    limitations: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ClockStatus {
    Usable,
    Unusable,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Clock {
    status: ClockStatus,
    #[serde(deserialize_with = "nullable")]
    reason: Option<AgeUnknown>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Counts {
    queued: u64,
    provider_accepted: u64,
    /// `None`: a summary from before dry runs were counted apart.
    #[serde(default, deserialize_with = "present")]
    acceptance_unproven: Option<u64>,
    failed: u64,
    uncertain: u64,
    handset_acknowledged: u64,
}

/// For a member that may be absent but never null.
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<u64>, D::Error> {
    u64::deserialize(d).map(Some)
}

impl Counts {
    const fn get(&self, state: State) -> u64 {
        match state {
            State::Queued => self.queued,
            State::ProviderAccepted => self.provider_accepted,
            State::AcceptanceUnproven => match self.acceptance_unproven {
                Some(n) => n,
                None => 0,
            },
            State::Failed => self.failed,
            State::Uncertain => self.uncertain,
            State::HandsetAcknowledged => self.handset_acknowledged,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct OutboxCounts {
    pending: u64,
    held_stale: u64,
    publishing: u64,
    published: u64,
    failed: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum OldestStatus {
    None,
    Known,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Oldest {
    status: OldestStatus,
    #[serde(deserialize_with = "nullable")]
    age_seconds: Option<u64>,
    #[serde(deserialize_with = "nullable")]
    reason: Option<AgeUnknown>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    #[serde(deserialize_with = "nullable")]
    case_ref: Option<String>,
    #[serde(deserialize_with = "nullable")]
    severity: Option<Severity>,
    state: State,
    reason: Reason,
    #[serde(deserialize_with = "nullable")]
    outbox_state: Option<Outbox>,
    awaiting_send: bool,
    #[serde(deserialize_with = "nullable")]
    attempts: Option<u64>,
    #[serde(deserialize_with = "nullable")]
    age_seconds: Option<u64>,
    #[serde(deserialize_with = "nullable")]
    test_event: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Acks {
    accepted: u64,
    refused: BTreeMap<AckRefusal, u64>,
    unexamined: u64,
}

// ------------------------------------------------------------------ checks

fn sum(values: impl IntoIterator<Item = u64>) -> u128 {
    values.into_iter().map(u128::from).sum()
}

impl Record {
    fn consistent(&self, clock_usable: bool) -> bool {
        self.state == self.reason.state()
            && self.reason.allows(self.outbox_state)
            && self.awaiting_send == self.outbox_state.is_some_and(Outbox::awaits)
            && self.case_ref.as_deref().is_none_or(|r| r.len() == 16 && r.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
            && self.age_seconds.is_none_or(|age| clock_usable && age <= MAX_AGE_SECONDS)
            // Only a record that cannot be read may leave these out.
            && (self.reason == Reason::RecordUnreadable
                || (self.case_ref.is_some() && self.severity.is_some() && self.attempts.is_some() && self.test_event.is_some()))
    }
}

impl Backlog {
    /// Every rule of the page, or the first refusal.
    fn check(&self) -> Result<()> {
        if self.schema != BACKLOG_SCHEMA {
            return Err(UNSUPPORTED);
        }
        if self.authority != "none" || !self.read_only || self.real_publication_verified || self.phone_delivery_verified {
            return Err(AUTHORITY);
        }
        if !self.limitations.iter().map(String::as_str).eq(LIMITATIONS.iter().map(|(code, _)| *code)) {
            return Err(UNSUPPORTED);
        }
        if self.recent.len() > MAX_RECENT {
            return Err(FORMAT);
        }
        let examined = self.total.checked_sub(self.unexamined).ok_or(CONTRADICTION)?;
        if self.clock_consistent() && self.counts_consistent(examined) && self.oldest_consistent() && self.recent_consistent(examined) {
            Ok(())
        } else {
            Err(CONTRADICTION)
        }
    }

    fn clock_usable(&self) -> bool {
        self.clock.status == ClockStatus::Usable
    }

    fn clock_consistent(&self) -> bool {
        let unusable = match self.clock.reason {
            None => return self.clock_usable() && self.observed_at.is_some(),
            Some(AgeUnknown::ClockInvalid) => self.observed_at.is_none(),
            Some(AgeUnknown::ClockBehindRecords) => self.observed_at.is_some(),
            Some(_) => false,
        };
        unusable && !self.clock_usable()
    }

    fn counts_consistent(&self, examined: u64) -> bool {
        let whole = u128::from(examined);
        let o = &self.outbox_states;
        let reasons_of = |state| sum(self.reasons.iter().filter(|(r, _)| r.state() == state).map(|(_, n)| *n));
        let refused = sum(self.acknowledgements.refused.values().copied());
        examined <= MAX_ROWS
            && sum(State::ALL.map(|s| self.counts.get(s))) == whole
            // So nothing is acknowledged without a receipt recorded as the reason.
            && State::ALL.into_iter().all(|s| reasons_of(s) == u128::from(self.counts.get(s)))
            && self.reasons.values().chain(self.acknowledgements.refused.values()).all(|n| *n > 0)
            && sum([o.pending, o.held_stale, o.publishing, o.published, o.failed, self.outbox_unrecognized]) == whole
            && sum([o.pending, o.publishing]) == u128::from(self.awaiting_send)
            && self.acknowledgements.accepted == self.counts.handset_acknowledged
            && u128::from(self.acknowledgements.accepted) + refused <= MAX_RECEIPTS
    }

    fn oldest_consistent(&self) -> bool {
        let o = &self.oldest_pending;
        match (o.status, o.age_seconds, o.reason) {
            (OldestStatus::None, None, None) => self.awaiting_send == 0 && self.unexamined == 0,
            (OldestStatus::Known, Some(age), None) => {
                age <= MAX_AGE_SECONDS
                    && self.clock_usable()
                    && self.awaiting_send > 0
                    && self.unexamined == 0
                    && self.recent.iter().filter(|r| r.awaiting_send).all(|r| r.age_seconds.is_some_and(|a| a <= age))
            }
            (OldestStatus::Unknown, None, Some(why)) => match why {
                AgeUnknown::RecordsNotExamined => self.unexamined > 0,
                _ if self.unexamined > 0 || self.awaiting_send == 0 => false,
                AgeUnknown::ClockInvalid | AgeUnknown::ClockBehindRecords => self.clock.reason == Some(why),
                AgeUnknown::AgeImplausible | AgeUnknown::RecordTimeUnreadable => self.clock_usable(),
            },
            _ => false,
        }
    }

    fn recent_consistent(&self, examined: u64) -> bool {
        let listed = self.recent.len() as u64;
        let of = |state| self.recent.iter().filter(|r| r.state == state).count() as u64;
        listed == examined.min(MAX_RECENT as u64)
            && self.truncated == self.total.saturating_sub(listed)
            && self.recent.iter().all(|r| r.consistent(self.clock_usable()))
            && State::ALL.into_iter().all(|s| if listed == examined { of(s) == self.counts.get(s) } else { of(s) <= self.counts.get(s) })
    }

    /// Whether the summary counts dry runs apart. An older one counts them as provider accepted.
    const fn dry_runs_apart(&self) -> bool {
        self.counts.acceptance_unproven.is_some()
    }

    /// When the manager made it (Unix seconds); `None` when its clock could not be read.
    pub fn observed_at(&self) -> Option<u64> {
        self.observed_at
    }
}

/// Strictly parse and check a summary.
pub fn parse(bytes: &[u8]) -> Result<Backlog> {
    let value = parse_canonical(bytes, &BACKLOG_JSON_LIMITS).ok_or(FORMAT)?;
    let backlog = Backlog::deserialize(value).map_err(|_| FORMAT)?;
    backlog.check()?;
    Ok(backlog)
}

// ------------------------------------------------------------------ render

fn count(n: u64) -> Markup {
    html! { data.num value=(n) { (n) } }
}

fn unknown(why: &str) -> Markup {
    html! { (badge(Tone::Unknown, "unknown")) " " (why) }
}

/// The page, from a checked summary.
pub fn render(b: &Backlog) -> Markup {
    let (accepted, acknowledged) = (b.counts.provider_accepted, b.counts.handset_acknowledged);
    let said = match b.counts.acceptance_unproven {
        None => format!(
            "{accepted} recorded as published. This older summary does not say whether a provider took them or they were dry runs, which send nothing. {acknowledged} acknowledged by a handset. Only that is a sign that a phone has it."
        ),
        Some(unproven) => {
            let sent = format!(
                "{accepted} accepted by the provider with no word from a phone. {acknowledged} acknowledged by a handset. Only the second is a sign that a phone has it."
            );
            if unproven > 0 { format!("{sent} {unproven} more not shown to have been sent at all (dry run or unproven).") } else { sent }
        }
    };
    let warn = accepted > 0 || b.counts.get(State::AcceptanceUnproven) > 0;
    html! {
        (notice(if warn { Tone::Warn } else { Tone::Info }, NOT_DELIVERY, &said))
        @if let Some(why) = b.clock.reason {
            (notice(Tone::Unknown, "Ages are not known.", why.words()))
        }
        (states_card(b))
        (waiting_card(b))
        (acks_card(&b.acknowledgements))
        (recent_card(b))
        (card("What this cannot tell", Some("The limits the summary states"), html! {
            ul { @for (code, words) in LIMITATIONS { li { (words) " " code.wrap { (code) } } } }
            p.fine { "Read-only. The console does not authenticate who wrote the summary, and nothing on this page sends or repeats a message." }
        }))
    }
}

fn states_card(b: &Backlog) -> Markup {
    let apart = b.dry_runs_apart();
    card("Delivery states", Some("Every notification examined is in exactly one of these"), html! {
        dl.kv {
            @for state in State::ALL.into_iter().filter(|s| apart || *s != State::AcceptanceUnproven) {
                @let (name, tone, meaning) = state.words(apart);
                @let n = b.counts.get(state);
                div.kv-row {
                    // A state nothing is in has no colour.
                    dt { (badge(if n > 0 { tone } else { Tone::Info }, name)) }
                    dd { (count(n)) " · " (meaning) }
                }
            }
        }
        @if !b.reasons.is_empty() {
            h3 { "Why" }
            ul { @for (reason, n) in &b.reasons { li { (reason.state().words(apart).0) ": " (reason.words(apart)) " · " (count(*n)) } } }
        }
        p.fine {
            (b.total) " in the outbox."
            @if b.unexamined > 0 { " " strong { (b.unexamined) " were not examined, and the counts leave them out." } }
            @if b.outbox_unrecognized > 0 { " " (b.outbox_unrecognized) " hold a state this version does not know." }
        }
    })
}

fn waiting_card(b: &Backlog) -> Markup {
    let o = &b.oldest_pending;
    let age = match (o.age_seconds, o.reason) {
        (Some(age), _) => html! { (format_duration(Some(age as f64))) " when the summary was made" },
        (None, Some(why)) => html! { (unknown(why.words())) " " code.wrap { (why.code()) } },
        (None, None) => html! { "nothing is waiting" },
    };
    let made = match b.observed_at {
        Some(at) => html! { (format_time(Some(at as f64))) },
        None => unknown(AgeUnknown::ClockInvalid.words()),
    };
    card("Waiting to be sent", None, kv(vec![
        ("Still to be sent", count(b.awaiting_send)),
        ("Oldest waiting", age),
        ("Summary made", made),
    ]))
}

fn acks_card(a: &Acks) -> Markup {
    card("Handset acknowledgements", Some("Receipts checked against the one-time codes sent"), html! {
        (kv(vec![
            ("Accepted", count(a.accepted)),
            ("Refused", html! { data.num value=(sum(a.refused.values().copied())) { (sum(a.refused.values().copied())) } }),
            ("Not examined", count(a.unexamined)),
        ]))
        @if !a.refused.is_empty() {
            h3 { "Why receipts were refused" }
            ul { @for (why, n) in &a.refused { li { (why.words()) " · " (count(*n)) } } }
        }
    })
}

fn recent_card(b: &Backlog) -> Markup {
    card("Newest notifications", Some("By case reference only: no message text, error text or address is shown"), html! {
        @if b.recent.is_empty() {
            p { "None." }
        } @else {
            table.stack {
                thead { tr {
                    th scope="col" { "Case" } th scope="col" { "State" } th scope="col" { "Severity" }
                    th scope="col" { "Attempts" } th scope="col" { "Age" }
                } }
                tbody { @for r in &b.recent {
                    @let (name, tone, _) = r.state.words(b.dry_runs_apart());
                    tr {
                        td data-label="Case" {
                            @match &r.case_ref { Some(id) => code { (id) }, None => (unknown("")) }
                            @if r.test_event == Some(true) { " (test)" }
                        }
                        td data-label="State" { (badge(tone, name)) ": " (r.reason.words(b.dry_runs_apart())) @if r.awaiting_send { " · still to be sent" } }
                        td data-label="Severity" { (match r.severity { Some(Severity::Critical) => "Critical", Some(Severity::High) => "High", None => "unknown" }) }
                        td data-label="Attempts" { @match r.attempts { Some(n) => (n), None => "unknown" } }
                        td data-label="Age" { @match r.age_seconds { Some(age) => (format_duration(Some(age as f64))), None => "unknown" } }
                    }
                } }
            }
        }
        @if b.truncated > 0 { p.fine { (b.truncated) " more are not listed." } }
    })
}

#[cfg(test)]
#[path = "notification_backlog_tests.rs"]
pub(crate) mod tests;
