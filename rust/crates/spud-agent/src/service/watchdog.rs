//! When the service may tell systemd's watchdog that it works.
//!
//! The service used to send `WATCHDOG=1` after every turn of its loop, so a loop that only
//! spun (a state database locked turn after turn, an uplink thread that never came back) kept
//! a wedged sensor alive. Now each turn's outcome is told to a [`LivenessTracker`], and the
//! ping is sent only while every stream below shows something within its stall window:
//!
//! | Stream | Alive when | Stall window |
//! |---|---|---|
//! | [`TURNS`] | a turn ran to its end (not one skipped on a busy database, cut short, or too early to run) | [`TURN_STALL_MS`], at least 3 turns |
//! | `source:…`, one a source ([`stream_label`]) | such a turn read it, or it was not due; not one that was due and not reached | [`SOURCE_STALL_MS`], at least one turn a source and two more |
//! | [`UPLINK`], with an uplink only | the worker finished an attempt, whatever came of it, or had nothing in hand when the turn began | [`UPLINK_STALL_MS`], at least 3 turns |
//!
//! A sensor with nothing to read or send, a source that fails (its status is in the health
//! record; a restart would only take the working sources down with it) and a manager that is
//! down (each attempt ends, at the latest at its 30 s deadline) are all alive. A slow turn
//! that ends is too: the question is asked after it.
//!
//! A withheld ping is said once an episode, `watchdog_stalled` (error) with the silent
//! streams, and counted in `service_watchdog_stalls`; `watchdog_recovered` (info) says it is
//! over. The unit's `WatchdogSec` runs from the last ping sent, so systemd restarts the
//! sensor that long after its window ran out. Nothing is configured here, no heartbeat is
//! sent, and there is no thread, descriptor or clock read of its own.

#[cfg(test)]
mod tests;

use super::{Turn, UplinkTurn};
use crate::{
    error::AgentError,
    liveness::{At, Identity, Label, LivenessTracker, STREAM_BYTES, WatchdogDecision},
    supervisor::SourceTurn,
};
use spud_proto::digest::{Sha256Hex, sha256_hex};

/// The stream of the supervisor's turns.
pub(crate) const TURNS: &str = "turns";
/// The stream of the uplink worker.
pub(crate) const UPLINK: &str = "uplink";
/// Longest the loop may go without a turn that ran to its end.
pub(crate) const TURN_STALL_MS: u64 = 30_000;
/// Longest one upload attempt may stay out: its own deadline is 30 s.
pub(crate) const UPLINK_STALL_MS: u64 = 120_000;
/// Longest a source may stay due and unreached. The scheduler reaches one in the next turn,
/// or (several legacy audit sources) in a later one; an overloaded sensor is not a hung one.
pub(crate) const SOURCE_STALL_MS: u64 = 600_000;

/// Most sources a configuration has (`Config::validate_global`).
const MAX_SOURCES: usize = 16;
// All the memory there is, checked when this compiles.
const _: () = assert!(
    size_of::<Watchdog>() + MAX_SOURCES * size_of::<Label>() + (MAX_SOURCES + 2) * STREAM_BYTES <= 12 * 1024
);

/// The stream label of a source id: the same id always gives the same label, and different
/// ids different ones. An id is up to 48 characters of any text; a label is not. `source:`
/// and the id, each byte outside `A-Z a-z 0-9 . _ : -` as `+` and two hex digits; an id too
/// long for that (of many accents) is `source-sha256:` and 200 bits of its SHA-256.
pub(crate) fn stream_label(id: &str) -> Result<Label, AgentError> {
    let mut text = String::from("source:");
    for b in id.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-') {
            text.push(char::from(b));
        } else {
            text.push_str(&format!("+{b:02x}"));
        }
    }
    Label::new(&text).or_else(|_| {
        let digest = sha256_hex(id.as_bytes());
        Label::new(&format!("source-sha256:{}", digest.as_str().get(..50).unwrap_or_default()))
    })
}

/// What to do about the ping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ping {
    Send,
    /// `began`: the first time since the last one sent.
    Withhold { began: bool },
}

/// See the module text.
pub(crate) struct Watchdog {
    tracker: LivenessTracker,
    /// The streams of the sources, in the configuration's order.
    sources: Vec<Label>,
    /// Turns that ran to their end.
    turns: u64,
    /// Turns that found the uplink with nothing in hand.
    uplink_idle: u64,
    stalled: bool,
}

/// Both readings are the service's own clock: monotonic, from the wall time it started at.
fn at(now: i64) -> At {
    At { wall_ms: now, mono_ms: u64::try_from(now).unwrap_or(0) }
}

impl Watchdog {
    /// Watch the turns, these sources (the configuration's order) and, with `uplink`, the
    /// uplink, from `now` on.
    pub(crate) fn new<'a>(
        sources: impl Iterator<Item = &'a str>,
        uplink: bool,
        tick_ms: i64,
        now: i64,
    ) -> Result<Self, AgentError> {
        // The names a heartbeat would carry; none is taken.
        let mut tracker = LivenessTracker::new(Identity {
            boot_id: Label::new("unread")?,
            instance_id: Label::new("service")?,
            config_digest: Sha256Hex::zero(),
            build_digest: Sha256Hex::zero(),
        });
        let labels = sources.map(stream_label).collect::<Result<Box<[Label]>, _>>()?;
        let tick = u64::try_from(tick_ms).unwrap_or(0);
        let round = u64::try_from(labels.len()).unwrap_or(0).saturating_add(2);
        tracker.enroll(TURNS, TURN_STALL_MS.max(tick.saturating_mul(3)), at(now))?;
        if uplink {
            tracker.enroll(UPLINK, UPLINK_STALL_MS.max(tick.saturating_mul(3)), at(now))?;
        }
        for label in &labels {
            tracker.enroll(label.as_str(), SOURCE_STALL_MS.max(tick.saturating_mul(round)), at(now))?;
        }
        Ok(Self { tracker, sources: labels.into_vec(), turns: 0, uplink_idle: 0, stalled: false })
    }

    /// What one turn of the loop showed, by `now`.
    pub(crate) fn note(&mut self, turn: &Turn, now: i64) -> Result<(), AgentError> {
        let at = at(now);
        if let Some(t) = turn.collected.as_ref().filter(|t| t.completed) {
            self.turns = self.turns.saturating_add(1);
            if t.progress {
                self.tracker.note_progress(TURNS, self.turns, at)?;
            } else {
                self.tracker.note_idle(TURNS, self.turns, 0, at)?;
            }
            for (label, source) in self.sources.iter().zip(&t.sources) {
                match source {
                    SourceTurn::Progress => {
                        self.tracker.note_progress(label.as_str(), self.turns, at)?;
                    }
                    SourceTurn::Quiet => {
                        self.tracker.note_idle(label.as_str(), self.turns, 0, at)?;
                    }
                    SourceTurn::Unreached => {}
                }
            }
        }
        match turn.uplink {
            UplinkTurn::Completed(attempts) => {
                self.tracker.note_progress(UPLINK, attempts, at)?;
            }
            UplinkTurn::Idle => {
                self.uplink_idle = self.uplink_idle.saturating_add(1);
                self.tracker.note_idle(UPLINK, self.uplink_idle, 0, at)?;
            }
            UplinkTurn::None | UplinkTurn::Waiting => {}
        }
        Ok(())
    }

    /// Whether the ping may be sent `now`; says when that changes.
    pub(crate) fn ask(&mut self, now: i64) -> Ping {
        match self.tracker.watchdog_may_ping(at(now)) {
            WatchdogDecision::PingAllowed => {
                if std::mem::take(&mut self.stalled) {
                    tracing::info!("watchdog_recovered");
                }
                Ping::Send
            }
            WatchdogDecision::Stalled { stalled_streams } => {
                let began = !std::mem::replace(&mut self.stalled, true);
                if began {
                    let names: Vec<&str> = stalled_streams.iter().map(Label::as_str).collect();
                    tracing::error!(streams = %names.join(","), "watchdog_stalled");
                }
                Ping::Withhold { began }
            }
        }
    }
}
