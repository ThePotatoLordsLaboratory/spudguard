//! Protocol constants and negotiated session limits.
//!
//! Values follow the U01 "Agent-to-manager protocol proposal" and capabilities
//! 3–4 (`docs/rea/AGENT-REA-ANALYSIS.md`): 256 KiB frames, at most 64 events or
//! 128 KiB per batch, 16 KiB events, depth 16, at most 4 batches / 512 KiB in
//! flight, 10 s health interval, 30 s idle and ACK deadlines, 1–60 s reconnect
//! with full jitter.

use crate::error::{WireError, ensure};
use serde::{Deserialize, Serialize};

/// The first protocol version: one connection carries a HELLO and a few batches, then closes.
pub const PROTOCOL_VERSION: i64 = 1;
/// Version 2, the kept session: the same messages, but a connection carries batches for as
/// long as the agent has them, within the manager's budgets, and either side ends it with
/// GOAWAY and a [`crate::msg::goaway`] code. An agent offers `[1, 2]`; a manager that knows 2
/// answers 2, an older one answers 1, and both sides then keep the version-1 rules.
pub const SESSION_VERSION: i64 = 2;
/// Version 3, kept session plus optional scoped black-box pull descriptor on `HELLO_ACK`.
/// An agent offers `[1, 2, 3]` only when locally configured with `blackbox.allow_pull = true`.
pub const PULL_VERSION: i64 = 3;
/// Version 4, with an optional signed clear v2 carrier on HELLO_ACK.
pub const CLEAR_DELIVERY_VERSION: i64 = 4;
/// Maximum time window requested in a single black-box pull (24 hours).
pub const MAX_PULL_WINDOW_MS: i64 = 24 * 60 * 60 * 1000;
/// Maximum records requested in a single black-box pull.
pub const MAX_PULL_RECORDS: i64 = 8_192;
/// Minimum compressed/raw byte ceiling accepted on a pull descriptor.
pub const MIN_PULL_BYTES: i64 = 16 * 1024;
/// Maximum byte ceiling requested in a single black-box pull (16 MiB).
pub const MAX_PULL_BYTES: i64 = 16 * 1024 * 1024;
/// Maximum source tokens listed in a black-box pull request.
pub const MAX_PULL_SOURCES: usize = 8;
/// Fixed source names allowed in a black-box pull request (matches local black-box sources).
pub const PULL_ALLOWED_SOURCES: [&str; 6] = ["journal", "audit", "fim", "tail", "inventory", "net"];
/// Maximum frame payload (hard cap, checked before allocation).
pub const MAX_FRAME_BYTES: usize = spud_proto::frame::MAX_FRAME_BYTES;
/// Maximum canonical size of one event record.
pub const MAX_EVENT_BYTES: usize = 16 * 1024;
/// Maximum events in one DATA batch.
pub const MAX_BATCH_EVENTS: usize = 64;
/// Maximum encoded DATA frame size.
pub const MAX_BATCH_BYTES: usize = 128 * 1024;
/// Maximum unacknowledged batches.
pub const MAX_INFLIGHT_BATCHES: usize = 4;
/// Maximum unacknowledged encoded bytes.
pub const MAX_INFLIGHT_BYTES: usize = 512 * 1024;
/// Maximum distinct streams per device session.
pub const MAX_STREAMS: usize = 16;
/// Maximum loss intervals in one HEALTH message.
pub const MAX_HEALTH_LOSSES: usize = 16;
/// Maximum nesting of an event body. A DATA frame nests the body at depth 5
/// (frame, events, event, record, body); v2 caps the whole frame at 16.
pub const MAX_EVENT_BODY_DEPTH: usize = 12;
/// Maximum bytes of a source cursor reference.
pub const MAX_CURSOR_BYTES: usize = 512;
/// Largest sequence number (JavaScript/Python-safe integer bound, as in `protocol_store`).
pub const MAX_SEQUENCE: i64 = (1_i64 << 53) - 1;

/// Health interval (HEARTBEAT when nothing else was sent).
pub const HEARTBEAT_INTERVAL_MS: i64 = 10_000;
/// Idle deadline: nothing received for this long ends the connection.
pub const IDLE_TIMEOUT_MS: i64 = 30_000;
/// ACK deadline for the oldest in-flight batch.
pub const ACK_TIMEOUT_MS: i64 = 30_000;
/// TCP connect deadline.
pub const CONNECT_TIMEOUT_MS: u64 = 10_000;
/// TLS handshake deadline.
pub const HANDSHAKE_TIMEOUT_MS: u64 = 10_000;
/// HELLO / HELLO_ACK deadline.
pub const HELLO_TIMEOUT_MS: u64 = 10_000;
/// Deadline for writing one frame.
pub const WRITE_TIMEOUT_MS: u64 = 10_000;
/// Minimum reconnect delay.
pub const BACKOFF_MIN_MS: u64 = 1_000;
/// Maximum reconnect delay.
pub const BACKOFF_MAX_MS: u64 = 60_000;
/// Longest allowed enrollment grant lifetime ("short-lived").
pub const MAX_GRANT_LIFETIME_MS: i64 = 24 * 60 * 60 * 1000;
/// Tolerated clock skew for grant issue times.
pub const GRANT_CLOCK_SKEW_MS: i64 = 5 * 60 * 1000;

/// ALPN for the telemetry protocol.
pub const ALPN_WIRE: &[u8] = b"spudguard-wire/1";
/// ALPN for the separate enrollment exchange.
pub const ALPN_ENROLL: &[u8] = b"spudguard-enroll/1";

/// Limits one side offers; the session uses the field-wise minimum of both.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionLimits {
    /// Events per DATA batch.
    pub max_batch_events: i64,
    /// Encoded bytes per DATA frame.
    pub max_batch_bytes: i64,
    /// Canonical bytes per event record.
    pub max_event_bytes: i64,
    /// Unacknowledged batches.
    pub max_inflight_batches: i64,
    /// Unacknowledged encoded bytes.
    pub max_inflight_bytes: i64,
    /// Heartbeat interval.
    pub heartbeat_ms: i64,
    /// Idle deadline.
    pub idle_timeout_ms: i64,
    /// ACK deadline.
    pub ack_timeout_ms: i64,
}

impl Default for SessionLimits {
    fn default() -> Self {
        Self::PROTOCOL_MAX
    }
}

fn as_i64(v: usize) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

impl SessionLimits {
    /// The protocol ceilings (also the defaults).
    pub const PROTOCOL_MAX: SessionLimits = SessionLimits {
        max_batch_events: MAX_BATCH_EVENTS as i64,
        max_batch_bytes: MAX_BATCH_BYTES as i64,
        max_event_bytes: MAX_EVENT_BYTES as i64,
        max_inflight_batches: MAX_INFLIGHT_BATCHES as i64,
        max_inflight_bytes: MAX_INFLIGHT_BYTES as i64,
        heartbeat_ms: HEARTBEAT_INTERVAL_MS,
        idle_timeout_ms: IDLE_TIMEOUT_MS,
        ack_timeout_ms: ACK_TIMEOUT_MS,
    };

    /// Check every field is positive and within the protocol ceilings, and
    /// that heartbeats are sent well inside the idle deadline.
    pub fn validate(&self) -> Result<(), WireError> {
        let max = Self::PROTOCOL_MAX;
        let within = |v: i64, hi: i64| (1..=hi).contains(&v);
        ensure(
            within(self.max_batch_events, max.max_batch_events)
                && within(self.max_batch_bytes, max.max_batch_bytes)
                && within(self.max_event_bytes, max.max_event_bytes)
                && within(self.max_inflight_batches, max.max_inflight_batches)
                && within(self.max_inflight_bytes, max.max_inflight_bytes)
                && self.max_event_bytes < self.max_batch_bytes
                && self.max_batch_bytes <= self.max_inflight_bytes,
            "session_limits",
        )?;
        ensure(
            (100..=max.idle_timeout_ms).contains(&self.idle_timeout_ms)
                && (50..=max.ack_timeout_ms).contains(&self.ack_timeout_ms)
                && self.heartbeat_ms >= 10
                && self.heartbeat_ms.saturating_mul(2) <= self.idle_timeout_ms,
            "session_timers",
        )
    }

    /// Field-wise minimum (the effective session limits).
    pub fn intersect(&self, other: &SessionLimits) -> SessionLimits {
        SessionLimits {
            max_batch_events: self.max_batch_events.min(other.max_batch_events),
            max_batch_bytes: self.max_batch_bytes.min(other.max_batch_bytes),
            max_event_bytes: self.max_event_bytes.min(other.max_event_bytes),
            max_inflight_batches: self.max_inflight_batches.min(other.max_inflight_batches),
            max_inflight_bytes: self.max_inflight_bytes.min(other.max_inflight_bytes),
            heartbeat_ms: self.heartbeat_ms.min(other.heartbeat_ms),
            idle_timeout_ms: self.idle_timeout_ms.min(other.idle_timeout_ms),
            ack_timeout_ms: self.ack_timeout_ms.min(other.ack_timeout_ms),
        }
    }

    /// `max_batch_events` as usize (validated limits are positive).
    pub fn batch_events(&self) -> usize {
        usize::try_from(self.max_batch_events).unwrap_or(0)
    }
    /// `max_batch_bytes` as usize.
    pub fn batch_bytes(&self) -> usize {
        usize::try_from(self.max_batch_bytes).unwrap_or(0)
    }
    /// `max_event_bytes` as usize.
    pub fn event_bytes(&self) -> usize {
        usize::try_from(self.max_event_bytes).unwrap_or(0)
    }
    /// `max_inflight_batches` as usize.
    pub fn inflight_batches(&self) -> usize {
        usize::try_from(self.max_inflight_batches).unwrap_or(0)
    }
    /// `max_inflight_bytes` as usize.
    pub fn inflight_bytes(&self) -> usize {
        usize::try_from(self.max_inflight_bytes).unwrap_or(0)
    }

    /// Small timers for tests and local loopback (everything else at the maximum).
    pub fn with_timers(mut self, heartbeat_ms: i64, idle_timeout_ms: i64, ack_timeout_ms: i64) -> Self {
        self.heartbeat_ms = heartbeat_ms;
        self.idle_timeout_ms = idle_timeout_ms;
        self.ack_timeout_ms = ack_timeout_ms;
        self
    }

    /// Smaller batch and window sizes (for constrained devices and tests).
    pub fn with_window(mut self, batch_events: usize, inflight_batches: usize) -> Self {
        self.max_batch_events = as_i64(batch_events);
        self.max_inflight_batches = as_i64(inflight_batches);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_max_is_valid_and_matches_proposal() {
        SessionLimits::PROTOCOL_MAX.validate().unwrap();
        assert_eq!(MAX_FRAME_BYTES, 256 * 1024);
        assert_eq!(SessionLimits::PROTOCOL_MAX.max_batch_events, 64);
        assert_eq!(SessionLimits::PROTOCOL_MAX.max_inflight_bytes, 512 * 1024);
    }

    #[test]
    fn invalid_limits_rejected() {
        let mut l = SessionLimits::PROTOCOL_MAX;
        l.max_batch_events = 65;
        assert_eq!(l.validate().unwrap_err().code(), "session_limits");
        let mut l = SessionLimits::PROTOCOL_MAX;
        l.max_inflight_batches = 0;
        assert_eq!(l.validate().unwrap_err().code(), "session_limits");
        let mut l = SessionLimits::PROTOCOL_MAX;
        l.heartbeat_ms = l.idle_timeout_ms;
        assert_eq!(l.validate().unwrap_err().code(), "session_timers");
        let l = SessionLimits::PROTOCOL_MAX.with_timers(10, 100, 100);
        l.validate().unwrap();
    }

    #[test]
    fn intersect_is_fieldwise_min() {
        let a = SessionLimits::PROTOCOL_MAX.with_window(8, 2);
        let b = SessionLimits::PROTOCOL_MAX.with_timers(100, 1000, 900);
        let c = a.intersect(&b);
        assert_eq!(c.max_batch_events, 8);
        assert_eq!(c.max_inflight_batches, 2);
        assert_eq!(c.heartbeat_ms, 100);
        assert_eq!(c.ack_timeout_ms, 900);
        c.validate().unwrap();
    }
}
