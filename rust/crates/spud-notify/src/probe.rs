//! The handset probe (TEST-PROGRAM I-13): send one labelled message with a one-time code, and see
//! whether the phone sends the code back on a channel of its own.
//!
//! ```text
//! run_handset_probe ── issue ──▶ handset_ack ledger
//!        ├── publish once ──▶ Transport (topic_file) ──▶ provider ──▶ phone
//!        │                                                              │ the code
//!        └── poll ◀── AckChannel (ack_topic_file) ◀─────────────────────┘
//! ```
//!
//! Rules:
//! - **The provider accepting the message verifies nothing.** Only
//!   [`crate::handset_ack::record_handset_receipt`] can make a probe [`ProbeOutcome::Verified`],
//!   and only from a frame the phone put on the acknowledgement channel.
//! - The acknowledgement topic must differ from the publication topic: whoever reads the message
//!   must not thereby know where to answer it.
//! - A probe is telemetry ([`Authority::None`]): never an approval, never an action, and
//!   [`crate::outbox::NotificationHealth::PHONE_DELIVERY_VERIFIED`] stays false.
//! - The message holds the code and a fixed label. Neither the code nor a topic appears in an
//!   outcome, an error or `Debug`, and the code is gone before the first answer is read.
//! - No network, clock or waiting here: the caller supplies all three. [`FileAckChannel`] is the
//!   production channel.
//!
//! The probe publishes outside the outbox: the request is not in the outbox's persisted request
//! budget. It also wants a ledger of its own, because its events are not in the outbox (see
//! [`crate::snapshot::project_from_databases`]).

use crate::backlog::{AckCode, HandsetReceipt, MAX_CHALLENGES, ReceiptSource};
use crate::config::{NotifyConfig, Topic, read_topic};
use crate::error::{NotifyError, Result};
use crate::handset_ack::{Authority, ChallengeLedger, ReceiptVerdict, record_handset_receipt};
use crate::message::OutgoingMessage;
use crate::outbox::{PublishOutcome, Transport};
use rusqlite::Connection;
use spud_proto::digest::sha256_hex;
use spud_proto::types::EventId;
use std::collections::BTreeMap;
use zeroize::Zeroize;

mod file_channel;
pub use file_channel::{FileAckChannel, MAX_POLL_WAIT, MAX_RECEIPT_BYTES, MIN_POLL_WAIT, RECEIPT_SCHEMA};

/// Most frames examined from one poll; the rest are only counted. The channel may be writable by
/// strangers.
pub const MAX_PROBE_POLL_FRAMES: usize = 32;
/// Longest frame looked at (a code is at most 64 bytes).
pub const MAX_PROBE_FRAME_BYTES: usize = 256;
/// Most polls of one probe.
pub const MAX_PROBE_POLLS: u32 = 1_440;

const TITLE: &str = "TEST: Handset probe";
const LABEL: &str = "[TEST] Handset probe. Not an alert. To confirm this reached your phone, publish the next line, \
                     and nothing else, to your acknowledgement topic.\n";

// ---------------------------------------------------------------- channel

/// One message read from the acknowledgement channel. Holds a code or nothing: what a stranger
/// wrote there is not kept. `Debug` does not print the code.
#[derive(Clone, Debug, PartialEq)]
pub struct AckFrame {
    source: ReceiptSource,
    code: Option<AckCode>,
}

impl AckFrame {
    /// `source` is what the backend knows about where it read `payload`, never what the payload
    /// says. White space around the code is dropped.
    pub fn new(source: ReceiptSource, payload: &[u8]) -> Self {
        let bounded = Some(payload).filter(|p| p.len() <= MAX_PROBE_FRAME_BYTES);
        let text = bounded.and_then(|p| std::str::from_utf8(p.trim_ascii()).ok());
        AckFrame { source, code: text.and_then(|t| AckCode::new(t).ok()) }
    }
}

/// A poll that did not work. `code` is static and log-safe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{code}")]
pub struct AckChannelError {
    /// Stable code.
    pub code: &'static str,
}

/// Where the phone's answers are read: outbound polling in production, a fake in tests.
pub trait AckChannel {
    /// Read what is on `topic`, at most `max_frames` frames. The backend bounds its request, and
    /// does the waiting between polls: [`run_handset_probe`] asks again at once.
    fn poll(&mut self, topic: &Topic, max_frames: usize) -> Result<Vec<AckFrame>, AckChannelError>;
}

impl<F: FnMut(&Topic, usize) -> Result<Vec<AckFrame>, AckChannelError>> AckChannel for F {
    fn poll(&mut self, topic: &Topic, max_frames: usize) -> Result<Vec<AckFrame>, AckChannelError> {
        self(topic, max_frames)
    }
}

// ---------------------------------------------------------------- outcome

/// One probe to run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeRequest {
    /// New for every probe ([`new_probe_event_id`]): an answered one is refused.
    pub event_id: EventId,
    /// Life of the code ([`ChallengeLedger::new`] bounds it), and so of the probe.
    pub ttl_seconds: u32,
    /// Polls at most, within 1..=[`MAX_PROBE_POLLS`].
    pub max_polls: u32,
}

/// An event ID for one probe. It names nothing: no host, no case.
pub fn new_probe_event_id() -> EventId {
    let mut seed = b"spudguard.handset-probe.v1\0".to_vec();
    seed.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    EventId::from_digest(&sha256_hex(&seed))
}

/// What the polls of one probe saw. Counts and fixed codes only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PollCounts {
    /// Polls that worked.
    pub polls: u64,
    /// Polls that did not: with no working poll, the phone may have answered unseen.
    pub failed_polls: u64,
    /// The code of the last one.
    pub poll_error: Option<&'static str>,
    /// Frames that held no code.
    pub malformed: u64,
    /// Frames over [`MAX_PROBE_POLL_FRAMES`], not looked at.
    pub unexamined: u64,
    /// Codes that did not count, by [`crate::handset_ack::ReceiptRefusal::code`].
    pub refused: BTreeMap<&'static str, u64>,
}

/// How a probe ended.
#[derive(Clone, Debug, PartialEq)]
pub enum ProbeOutcome {
    /// No acknowledgement topic is configured; nothing was sent or stored.
    NotConfigured,
    /// The provider did not accept the message. The phone may still have it, if the answer was
    /// lost on the way back.
    ProviderRejected {
        /// The event.
        event_id: EventId,
        /// Static, log-safe code.
        code: &'static str,
    },
    /// The provider accepted the message and no valid answer came: **not** verified.
    TimedOut {
        /// The event.
        event_id: EventId,
        /// When the code was issued.
        issued_at: f64,
        /// What came instead.
        seen: PollCounts,
        /// Always [`Authority::None`].
        authority: Authority,
    },
    /// The phone sent the code back.
    Verified {
        /// The event.
        event_id: EventId,
        /// When the code was issued.
        issued_at: f64,
        /// When the answer was read (the caller's clock).
        received_at: f64,
        /// Whole seconds between the two.
        latency_seconds: u64,
        /// Always [`Authority::None`].
        authority: Authority,
    },
}

impl ProbeOutcome {
    /// Stable code.
    pub fn code(&self) -> &'static str {
        match self {
            ProbeOutcome::NotConfigured => "not_configured",
            ProbeOutcome::ProviderRejected { .. } => "provider_rejected",
            ProbeOutcome::TimedOut { .. } => "provider_accepted_handset_unverified",
            ProbeOutcome::Verified { .. } => "handset_verified",
        }
    }

    /// The provider accepted the message. Says nothing about the phone.
    pub fn provider_accepted(&self) -> bool {
        matches!(self, ProbeOutcome::TimedOut { .. } | ProbeOutcome::Verified { .. })
    }

    /// The phone answered this probe.
    pub fn handset_verified(&self) -> bool {
        matches!(self, ProbeOutcome::Verified { .. })
    }
}

// -------------------------------------------------------------- the probe

/// The acknowledgement topic, `None` when none is configured.
fn independent_ack_topic(config: &NotifyConfig) -> Result<Option<Topic>> {
    let Some(ack_topic_file) = &config.ack_topic_file else {
        return Ok(None);
    };
    config.validate()?;
    let (publish, ack) = (read_topic(&config.topic_file)?, read_topic(ack_topic_file)?);
    if publish.expose().eq_ignore_ascii_case(ack.expose()) {
        return Err(NotifyError::rejected("handset_probe_topic_not_independent"));
    }
    Ok(Some(ack))
}

fn message(code: &AckCode) -> OutgoingMessage {
    let body = [LABEL.as_bytes(), code.expose().as_bytes()].concat();
    OutgoingMessage { title: TITLE, priority: "default", tags: None, body }
}

/// Run one probe: issue a code, publish it once, and poll until the phone answers, the code
/// expires or the polls are used up. Blocks for as long as `channel` does.
///
/// `config` gives the two topics; `transport` must be the one that publishes to its `topic_file`.
/// `clock` is asked once when the code is issued and once after every poll.
///
/// Errors: the configuration and credential codes, `handset_probe_topic_not_independent`,
/// `handset_probe_policy`, what [`ChallengeLedger::issue_challenge`] refuses, storage failures.
/// Whatever the configuration got wrong, nothing was sent or stored.
pub fn run_handset_probe(
    config: &NotifyConfig,
    ack_conn: &mut Connection,
    request: &ProbeRequest,
    transport: &dyn Transport,
    channel: &mut dyn AckChannel,
    clock: &mut dyn FnMut() -> f64,
) -> Result<ProbeOutcome> {
    let Some(ack_topic) = independent_ack_topic(config)? else {
        return Ok(ProbeOutcome::NotConfigured);
    };
    let ledger = ChallengeLedger::new(request.ttl_seconds, MAX_CHALLENGES)?;
    if !(1..=MAX_PROBE_POLLS).contains(&request.max_polls) {
        return Err(NotifyError::rejected("handset_probe_policy"));
    }
    let event_id = request.event_id.clone();

    let (issued_at, expires_at, published) = {
        let challenge = ledger.issue_challenge(ack_conn, &event_id, clock())?;
        let mut message = message(&challenge.code);
        let published = transport.publish(&message);
        message.body.zeroize();
        (challenge.issued_at, challenge.expires_at, published)
    };
    match published {
        PublishOutcome::Accepted { .. } => {}
        PublishOutcome::RateLimited { .. } => {
            return Ok(ProbeOutcome::ProviderRejected { event_id, code: "notification_rate_limited" });
        }
        PublishOutcome::Failed { code } => return Ok(ProbeOutcome::ProviderRejected { event_id, code }),
    }

    let mut seen = PollCounts::default();
    for _ in 0..request.max_polls {
        let polled = channel.poll(&ack_topic, MAX_PROBE_POLL_FRAMES);
        let now = clock();
        match polled {
            Ok(frames) => {
                seen.polls += 1;
                seen.unexamined += frames.len().saturating_sub(MAX_PROBE_POLL_FRAMES) as u64;
                for frame in frames.into_iter().take(MAX_PROBE_POLL_FRAMES) {
                    let Some(code) = frame.code else {
                        seen.malformed += 1;
                        continue;
                    };
                    let receipt = HandsetReceipt {
                        source: frame.source,
                        event_id: event_id.as_str().to_owned(),
                        code,
                        received_at: now,
                    };
                    match record_handset_receipt(ack_conn, &receipt, now)? {
                        ReceiptVerdict::Acknowledged { latency_seconds } => {
                            return Ok(ProbeOutcome::Verified {
                                event_id,
                                issued_at,
                                received_at: now,
                                latency_seconds,
                                authority: Authority::None,
                            });
                        }
                        ReceiptVerdict::Refused(why) => *seen.refused.entry(why.code()).or_default() += 1,
                    }
                }
            }
            Err(e) => {
                seen.failed_polls += 1;
                seen.poll_error = Some(e.code);
            }
        }
        // A clock that gives no time ends the probe too.
        if now.is_nan() || now >= expires_at {
            break;
        }
    }
    Ok(ProbeOutcome::TimedOut { event_id, issued_at, seen, authority: Authority::None })
}

#[cfg(test)]
mod tests;
