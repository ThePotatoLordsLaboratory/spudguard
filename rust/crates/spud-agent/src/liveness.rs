//! Source liveness: what a sensor says about its own collectors, when its watchdog may be pinged, and what one heartbeat proves after another.
//!
//! Nothing here runs by itself: no thread, no descriptor, no clock read, no I/O. A
//! [`LivenessTracker`] that is never made costs nothing. The service makes one for its watchdog
//! (`crate::service`) and takes no heartbeat from it; configuration and the wire format are as
//! they were.
//!
//! # The sensor's side: [`LivenessTracker`]
//!
//! One tracker per running sensor (an *instance*), holding at most [`MAX_STREAMS`] collector
//! streams in fixed-size entries. The boot, instance, sequence and the two digests belong to
//! the instance; progress, gaps and counters belong to each stream.
//!
//! * **Progress** is the collector's own count going up ([`LivenessTracker::note_progress`]),
//!   or a completed poll that found nothing waiting ([`LivenessTracker::note_idle`]). Saying
//!   the same number again proves nothing, so a timer cannot stand in for a collector.
//! * **The watchdog** ([`LivenessTracker::watchdog_may_ping`]) may be pinged only when every
//!   watched stream showed one of these within its own stall window, on the monotonic clock.
//! * **Gaps** stay latched until a named reviewer clears exactly the count they reviewed
//!   ([`LivenessTracker::clear_gap`]). A clear never lowers a count: the count and how far it
//!   was cleared are both kept, and each clear's receipt names the one before it.
//! * **Counters** saturate at [`COUNTER_MAX`] and never go down while the sensor runs.
//!   [`LivenessTracker::resume`] carries them, and the gaps, over a restart.
//!
//! # The reader's side: [`verify_transition`]
//!
//! Compares the next [`Heartbeat`] with the [`History`] of one sensor, with no clock of its
//! own: the same two inputs always give the same answer. History is only ever added to: a
//! restart, a duplicate, a late heartbeat or a clock stepped back never lowers a total or
//! forgets a gap.
//!
//! # What this does not prove
//!
//! A heartbeat is the sensor's own word. A compromised endpoint can send a well-formed one
//! that lies, so every record carries [`LIMITATION`] and [`Authority::None`]: it is evidence
//! to corroborate, and no action may rest on it.

#[cfg(test)]
mod tests;

use crate::error::{AgentError, reject};
use crate::event::{int, uint};
use spud_proto::canonical::v2::{self, V2Limits};
use spud_proto::digest::{Sha256Hex, digest_value};
use spud_proto::{Map, Value};
use std::collections::VecDeque;

/// The heartbeat record.
pub const SCHEMA: &str = "spudguard.sensor-liveness.v1";
/// The receipt of one cleared gap.
pub const CLEAR_SCHEMA: &str = "spudguard.sensor-liveness-clear.v1";
/// Every record says what it is not.
pub const LIMITATION: &str = "self_reported_endpoint_heartbeat_not_remote_attestation";
/// Most streams of a sensor, and most streams a [`History`] keeps. One more is refused.
pub const MAX_STREAMS: usize = 32;
/// Longest label (stream, boot, instance, reviewer, review reference).
pub const MAX_LABEL: usize = 64;
/// Shortest stall window a stream may have.
pub const MIN_STALL_MS: u64 = 1_000;
/// Longest stall window a stream may have: one hour.
pub const MAX_STALL_MS: u64 = 3_600_000;
/// Where every counter and sequence stops: canonical v2 integers are i64.
pub const COUNTER_MAX: u64 = i64::MAX as u64;
/// Largest encoded heartbeat (every stream, every gap, every number at its longest fits).
pub const MAX_HEARTBEAT_BYTES: usize = 60 * 1024;
/// A wall clock that fell behind the monotonic one by less than this, plus a thousandth of
/// the time between, is ordinary clock discipline, not a step.
pub const CLOCK_SLACK_MS: u64 = 1_000;
/// Instances a [`History`] remembers as ended, so a late heartbeat of one is not a restart.
pub const MAX_ENDED: usize = 8;

// The bounds above hold the memory: checked when this compiles.
const _: () = assert!(size_of::<StreamState>() <= 400);
const _: () = assert!(size_of::<LivenessTracker>() <= 800);
/// What one enrolled stream takes.
pub(crate) const STREAM_BYTES: usize = size_of::<StreamState>();

/// What a heartbeat may cause. There is exactly one answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authority {
    /// Nothing: evidence only.
    None,
}
impl Authority {
    /// Wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Authority::None => "none",
        }
    }
}

/// A label kept in place: 1 to [`MAX_LABEL`] bytes of the wire's label alphabet.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Label {
    /// Zero-filled, so the order is the text's.
    bytes: [u8; MAX_LABEL],
    len: u8,
}
impl Label {
    /// Refused: empty, too long, or a byte outside the alphabet.
    pub fn new(text: &str) -> Result<Self, AgentError> {
        if !spud_wire::ids::is_label(text, MAX_LABEL) {
            return Err(reject("liveness_label"));
        }
        let mut bytes = [0; MAX_LABEL];
        for (to, from) in bytes.iter_mut().zip(text.bytes()) {
            *to = from;
        }
        Ok(Label { bytes, len: u8::try_from(text.len()).map_err(|_| reject("liveness_label"))? })
    }

    /// The text.
    pub fn as_str(&self) -> &str {
        self.bytes.get(..usize::from(self.len)).and_then(|b| std::str::from_utf8(b).ok()).unwrap_or("")
    }
}
impl std::fmt::Debug for Label {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self.as_str(), f)
    }
}

/// One reading of both clocks: the wall for what people read, the monotonic for every wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct At {
    /// Milliseconds since the Unix epoch.
    pub wall_ms: i64,
    /// Milliseconds of the monotonic clock, which one instance reads from one origin.
    pub mono_ms: u64,
}
impl At {
    /// Read a clock.
    pub fn read(clock: &dyn crate::clock::Clock) -> Self {
        At { wall_ms: clock.now_ms(), mono_ms: u64::try_from(clock.monotonic_ms()).unwrap_or(0) }
    }
}

/// A kind of loss or fault a sensor admits to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GapCode {
    /// The kernel dropped file events.
    InotifyOverflow,
    /// The journal could not be resumed where it was left.
    JournalCursorGap,
    /// The kernel or the audit log lost audit records.
    AuditLost,
    /// Records were dropped from a full queue.
    QueueDrop,
    /// The wall clock went back.
    ClockStepBack,
    /// A collector showed no progress within its stall window.
    WatchdogStalled,
    /// A new configuration was refused; the old one is still running.
    ConfigReloadFailed,
}
impl GapCode {
    /// Every code, in the order gaps are kept and written.
    pub const ALL: [GapCode; 7] = [
        GapCode::InotifyOverflow,
        GapCode::JournalCursorGap,
        GapCode::AuditLost,
        GapCode::QueueDrop,
        GapCode::ClockStepBack,
        GapCode::WatchdogStalled,
        GapCode::ConfigReloadFailed,
    ];

    /// Wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            GapCode::InotifyOverflow => "inotify_overflow",
            GapCode::JournalCursorGap => "journal_cursor_gap",
            GapCode::AuditLost => "audit_lost",
            GapCode::QueueDrop => "queue_drop",
            GapCode::ClockStepBack => "clock_step_back",
            GapCode::WatchdogStalled => "watchdog_stalled",
            GapCode::ConfigReloadFailed => "config_reload_failed",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == text)
    }
}

/// One kind of gap: how often, how much of that a reviewer cleared, and when.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Gap {
    /// Times seen. Never goes down.
    pub count: u64,
    /// The count a reviewer last cleared; `count` above it is latched.
    pub cleared_through: u64,
    /// Wall time first seen.
    pub first_ms: i64,
    /// Wall time last seen (the latest, when the clock went back).
    pub last_ms: i64,
}
impl Gap {
    /// Seen since it was last cleared.
    pub fn latched(&self) -> bool {
        self.count > self.cleared_through
    }
}

/// One [`Gap`] of each kind, in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Gaps([Gap; GapCode::ALL.len()]);
impl Gaps {
    /// Every kind seen at least once.
    pub fn iter(&self) -> impl Iterator<Item = (GapCode, &Gap)> {
        GapCode::ALL.into_iter().zip(&self.0).filter(|(_, g)| g.count > 0)
    }

    /// The gap of one kind (a zero count when never seen).
    pub fn get(&self, code: GapCode) -> Gap {
        self.0.get(code as usize).copied().unwrap_or_default()
    }

    /// The kinds latched now.
    pub fn latched(&self) -> GapSet {
        self.iter().filter(|(_, g)| g.latched()).map(|(c, _)| c).collect()
    }

    /// The kinds ever seen.
    pub fn seen(&self) -> GapSet {
        self.iter().map(|(c, _)| c).collect()
    }

    fn note(&mut self, code: GapCode, wall_ms: i64) {
        let wall_ms = wall_ms.max(0);
        if let Some(g) = self.0.get_mut(code as usize) {
            if g.count == 0 {
                g.first_ms = wall_ms;
            }
            g.first_ms = g.first_ms.min(wall_ms);
            g.last_ms = g.last_ms.max(wall_ms);
            g.count = add(g.count, 1);
        }
    }
}

/// A set of [`GapCode`]s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GapSet(u8);
impl GapSet {
    /// Whether `code` is in the set.
    pub fn has(self, code: GapCode) -> bool {
        self.0 & (1 << code as u8) != 0
    }

    /// Nothing in it.
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    fn join(&mut self, other: GapSet) {
        self.0 |= other.0;
    }
}
impl FromIterator<GapCode> for GapSet {
    fn from_iter<I: IntoIterator<Item = GapCode>>(codes: I) -> Self {
        GapSet(codes.into_iter().fold(0, |set, c| set | 1 << c as u8))
    }
}

/// Saturating at [`COUNTER_MAX`].
fn add(a: u64, b: u64) -> u64 {
    a.saturating_add(b).min(COUNTER_MAX)
}

/// How far the wall clock went back between two readings: below the first, or (with `elapsed`,
/// the monotonic time between them) clearly less far forward than the time that passed.
fn stepped_back(wall: i64, next_wall: i64, elapsed: Option<u64>) -> Option<u64> {
    if next_wall < wall {
        return Some(next_wall.abs_diff(wall));
    }
    let elapsed = elapsed?;
    let behind = elapsed.saturating_sub(next_wall.abs_diff(wall));
    (behind > CLOCK_SLACK_MS.saturating_add(elapsed / 1_000)).then_some(behind)
}

/// Who is speaking: fixed for an instance, but for the configuration digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// The kernel's boot.
    pub boot_id: Label,
    /// This run of the sensor: new at every start.
    pub instance_id: Label,
    /// SHA-256 of the configuration in use.
    pub config_digest: Sha256Hex,
    /// SHA-256 of the program.
    pub build_digest: Sha256Hex,
}

/// What a stream was doing when its heartbeat was taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamStatus {
    /// Watched, and last heard of making progress (or just enrolled).
    Active,
    /// Watched, and last heard of finishing a poll with nothing waiting.
    Idle,
    /// Watched, and silent for longer than its stall window.
    Stalled,
    /// Not watched: retired, or carried over a restart and not enrolled again.
    NotWatched,
}
impl StreamStatus {
    const ALL: [StreamStatus; 4] =
        [StreamStatus::Active, StreamStatus::Idle, StreamStatus::Stalled, StreamStatus::NotWatched];

    /// Wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            StreamStatus::Active => "active",
            StreamStatus::Idle => "idle",
            StreamStatus::Stalled => "stalled",
            StreamStatus::NotWatched => "not_watched",
        }
    }
}

/// One stream of a [`LivenessTracker`]: fixed size, no heap.
#[derive(Debug, Clone, Copy)]
struct StreamState {
    record: StreamRecord,
    /// Monotonic time of the last proof of life (progress, a clean poll, or enrollment).
    alive_mono_ms: u64,
}
impl StreamState {
    fn watched(&self) -> bool {
        self.record.status != StreamStatus::NotWatched
    }

    /// Latch a stall once per episode. A monotonic time before the last proof of life is a
    /// broken clock: it is measured as a distance, so it cannot keep a stream alive.
    fn judge(&mut self, at: At) {
        let silent = at.mono_ms.abs_diff(self.alive_mono_ms);
        if self.watched() && self.record.status != StreamStatus::Stalled && silent > self.record.stall_window_ms {
            self.record.status = StreamStatus::Stalled;
            self.record.gaps.note(GapCode::WatchdogStalled, at.wall_ms);
        }
    }
}

/// The answer of [`LivenessTracker::watchdog_may_ping`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchdogDecision {
    /// Every watched stream showed progress, or a clean poll, within its window.
    PingAllowed,
    /// Do not ping.
    Stalled {
        /// The silent streams, by name. Empty when no stream is watched at all: then nothing
        /// proves the sensor works, and a timer alone must not say it does.
        stalled_streams: Vec<Label>,
    },
}

/// A reviewer's request to clear one latched gap.
#[derive(Debug, Clone, Copy)]
pub struct ClearRequest<'a> {
    /// The stream, or `None` for the sensor's own gaps.
    pub stream: Option<&'a str>,
    pub code: GapCode,
    /// The count the reviewer saw. Refused when it has happened again since.
    pub reviewed_count: u64,
    /// Who reviewed it: a label the caller vouches for, not checked here.
    pub reviewer: &'a str,
    /// Where the review is written down.
    pub review_ref: &'a str,
}

/// One cleared gap, for the audit log. Its digest is the next heartbeat's
/// `last_clear_receipt`, and it names the receipt before it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct ClearReceipt {
    /// The sensor's clears so far, this one included.
    pub clear_sequence: u64,
    pub boot_id: Label,
    pub instance_id: Label,
    pub stream: Option<Label>,
    pub code: GapCode,
    /// The gap as it was cleared (`cleared_through` equals `count`).
    pub gap: Gap,
    pub reviewer: Label,
    pub review_ref: Label,
    pub cleared_ms: i64,
    /// The digest of the receipt before this one (zero for the first).
    pub previous: Sha256Hex,
}
impl ClearReceipt {
    /// The record, for canonical encoding.
    pub fn to_value(&self) -> Value {
        Value::Object(Map::from([
            ("authority".into(), Value::from(Authority::None.as_str())),
            ("boot_id".into(), Value::from(self.boot_id.as_str())),
            ("clear_sequence".into(), uint(self.clear_sequence)),
            ("cleared_ms".into(), int(self.cleared_ms)),
            ("gap".into(), gap_value(self.code, &self.gap)),
            ("instance_id".into(), Value::from(self.instance_id.as_str())),
            ("limitations".into(), limitations()),
            ("previous".into(), Value::from(self.previous.as_str())),
            ("review_ref".into(), Value::from(self.review_ref.as_str())),
            ("reviewer".into(), Value::from(self.reviewer.as_str())),
            ("schema".into(), Value::from(CLEAR_SCHEMA)),
            ("stream".into(), label_value(self.stream)),
        ]))
    }

    /// SHA-256 of the canonical record.
    pub fn digest(&self) -> Sha256Hex {
        digest_value(&self.to_value())
    }
}

/// The liveness of one running sensor. See the module text.
#[derive(Debug)]
pub struct LivenessTracker {
    identity: Identity,
    previous_instance: Option<Label>,
    sequence: u64,
    /// The last clock reading of a heartbeat or a watchdog question; the monotonic part is
    /// absent until this instance made one.
    last_wall_ms: Option<i64>,
    last_mono_ms: Option<u64>,
    gaps: Gaps,
    clears_total: u64,
    last_clear: Sha256Hex,
    /// At most [`MAX_STREAMS`].
    streams: Vec<StreamState>,
}
impl LivenessTracker {
    /// A new sensor with no history.
    pub fn new(identity: Identity) -> Self {
        LivenessTracker {
            identity,
            previous_instance: None,
            sequence: 0,
            last_wall_ms: None,
            last_mono_ms: None,
            gaps: Gaps::default(),
            clears_total: 0,
            last_clear: Sha256Hex::zero(),
            streams: Vec::new(),
        }
    }

    /// A restarted sensor that kept its last heartbeat: gaps, clears and cumulative counters
    /// go on from there; the sequence and progress start again, and no stream is watched
    /// until it is enrolled. The wall clock is checked against that heartbeat's.
    pub fn resume(identity: Identity, last: &Heartbeat) -> Result<Self, AgentError> {
        if identity.instance_id == last.instance_id {
            return Err(reject("liveness_instance_reused"));
        }
        let carried = |r: &StreamRecord| StreamState {
            record: StreamRecord {
                status: StreamStatus::NotWatched,
                progress_seq: 0,
                polls: 0,
                last_progress_ms: None,
                ..*r
            },
            alive_mono_ms: 0,
        };
        Ok(LivenessTracker {
            previous_instance: Some(last.instance_id),
            last_wall_ms: Some(last.wall_ms),
            gaps: last.gaps,
            clears_total: last.clears_total,
            last_clear: last.last_clear_receipt.clone(),
            streams: last.streams.iter().take(MAX_STREAMS).map(carried).collect(),
            ..Self::new(identity)
        })
    }

    /// Watch a stream: new, retired, or carried over a restart. One already watched is
    /// refused, so enrolling again cannot stand in for progress. It has one stall window to
    /// show something. A name that is no [`Label`] is refused (a configured source id may be
    /// one, with spaces or accents: whoever enrolls it picks the label).
    pub fn enroll(&mut self, stream: &str, stall_window_ms: u64, at: At) -> Result<(), AgentError> {
        let id = Label::new(stream)?;
        if !(MIN_STALL_MS..=MAX_STALL_MS).contains(&stall_window_ms) {
            return Err(reject("liveness_stall_window"));
        }
        if let Some(s) = self.streams.iter_mut().find(|s| s.record.id == id) {
            if s.watched() {
                return Err(reject("liveness_stream_enrolled"));
            }
            s.record.status = StreamStatus::Active;
            s.record.stall_window_ms = stall_window_ms;
            s.alive_mono_ms = at.mono_ms;
            return Ok(());
        }
        if self.streams.len() >= MAX_STREAMS {
            return Err(reject("liveness_stream_cap"));
        }
        let record = StreamRecord {
            id,
            status: StreamStatus::Active,
            progress_seq: 0,
            polls: 0,
            last_progress_ms: None,
            stall_window_ms,
            dropped_total: 0,
            rejected_total: 0,
            gaps: Gaps::default(),
        };
        // Few and once: room for exactly the streams there are.
        self.streams.reserve_exact(1);
        self.streams.push(StreamState { record, alive_mono_ms: at.mono_ms });
        Ok(())
    }

    /// Stop watching a stream the configuration no longer runs. Its gaps and counters stay
    /// in every heartbeat, and it keeps its place under the cap. A stream already silent past
    /// its window is latched first.
    pub fn retire(&mut self, stream: &str, at: At) -> Result<(), AgentError> {
        let s = self.stream(stream)?;
        s.judge(at);
        s.record.status = StreamStatus::NotWatched;
        Ok(())
    }

    /// The collector's own count of what it has done. Only a higher one is progress (`true`);
    /// the same one changes nothing, a lower one is refused.
    pub fn note_progress(&mut self, stream: &str, progress_seq: u64, at: At) -> Result<bool, AgentError> {
        let s = self.watched(stream)?;
        if progress_seq < s.record.progress_seq || progress_seq > COUNTER_MAX {
            return Err(reject("liveness_progress_regression"));
        }
        if progress_seq == s.record.progress_seq {
            return Ok(false);
        }
        s.judge(at);
        s.record.progress_seq = progress_seq;
        s.record.last_progress_ms = Some(at.wall_ms.max(0));
        s.record.status = StreamStatus::Active;
        s.alive_mono_ms = at.mono_ms;
        Ok(true)
    }

    /// The collector finished its `polls`th poll and found nothing waiting. Refused when
    /// something was (`pending`): that is not idle. As with progress, only a higher count of
    /// polls is proof of life (`true`).
    pub fn note_idle(&mut self, stream: &str, polls: u64, pending: u64, at: At) -> Result<bool, AgentError> {
        let s = self.watched(stream)?;
        if pending > 0 {
            return Err(reject("liveness_idle_pending"));
        }
        if polls < s.record.polls || polls > COUNTER_MAX {
            return Err(reject("liveness_progress_regression"));
        }
        if polls == s.record.polls {
            return Ok(false);
        }
        s.judge(at);
        s.record.polls = polls;
        s.record.status = StreamStatus::Idle;
        s.alive_mono_ms = at.mono_ms;
        Ok(true)
    }

    /// Latch a gap on a stream, or with `None` on the sensor itself.
    pub fn latch_gap(&mut self, stream: Option<&str>, code: GapCode, at: At) -> Result<(), AgentError> {
        match stream {
            Some(id) => self.stream(id)?.record.gaps.note(code, at.wall_ms),
            None => self.gaps.note(code, at.wall_ms),
        }
        Ok(())
    }

    /// Records lost from a full queue: counted, and latched as [`GapCode::QueueDrop`].
    pub fn note_dropped(&mut self, stream: &str, records: u64, at: At) -> Result<(), AgentError> {
        let s = self.stream(stream)?;
        if records > 0 {
            s.record.dropped_total = add(s.record.dropped_total, records);
            s.record.gaps.note(GapCode::QueueDrop, at.wall_ms);
        }
        Ok(())
    }

    /// Records refused as malformed: counted. No gap: nothing was lost unseen.
    pub fn note_rejected(&mut self, stream: &str, records: u64) -> Result<(), AgentError> {
        let s = self.stream(stream)?;
        s.record.rejected_total = add(s.record.rejected_total, records);
        Ok(())
    }

    /// A new configuration is in use.
    pub fn set_config_digest(&mut self, digest: Sha256Hex) {
        self.identity.config_digest = digest;
    }

    /// Clear one latched gap that a person reviewed. The count stays; what is refused
    /// changes nothing.
    pub fn clear_gap(&mut self, request: ClearRequest<'_>, at: At) -> Result<ClearReceipt, AgentError> {
        let (reviewer, review_ref) = (Label::new(request.reviewer)?, Label::new(request.review_ref)?);
        let stream = request.stream.map(Label::new).transpose()?;
        let gaps = match request.stream {
            Some(id) => &mut self.stream(id)?.record.gaps,
            None => &mut self.gaps,
        };
        let Some(gap) = gaps.0.get_mut(request.code as usize).filter(|g| g.latched()) else {
            return Err(reject("liveness_gap_not_latched"));
        };
        if gap.count != request.reviewed_count {
            return Err(reject("liveness_gap_changed"));
        }
        // A count that can go no higher could never latch again.
        if gap.count == COUNTER_MAX {
            return Err(reject("liveness_gap_saturated"));
        }
        gap.cleared_through = gap.count;
        let gap = *gap;
        self.clears_total = add(self.clears_total, 1);
        let receipt = ClearReceipt {
            clear_sequence: self.clears_total,
            boot_id: self.identity.boot_id,
            instance_id: self.identity.instance_id,
            stream,
            code: request.code,
            gap,
            reviewer,
            review_ref,
            cleared_ms: at.wall_ms.max(0),
            previous: self.last_clear.clone(),
        };
        self.last_clear = receipt.digest();
        Ok(receipt)
    }

    /// Whether the service may tell its watchdog that it works. Asking is not progress: ask
    /// as often as you like, a hung collector still runs out of its window.
    pub fn watchdog_may_ping(&mut self, at: At) -> WatchdogDecision {
        self.look(at);
        let mut stalled: Vec<Label> =
            self.streams.iter().filter(|s| s.record.status == StreamStatus::Stalled).map(|s| s.record.id).collect();
        stalled.sort_unstable();
        if stalled.is_empty() && self.streams.iter().any(StreamState::watched) {
            WatchdogDecision::PingAllowed
        } else {
            WatchdogDecision::Stalled { stalled_streams: stalled }
        }
    }

    /// The next heartbeat. It says what is so, stalls included: taking one is not progress.
    pub fn beat(&mut self, at: At) -> Result<Heartbeat, AgentError> {
        let sequence = self.sequence.checked_add(1).filter(|n| *n <= COUNTER_MAX);
        let sequence = sequence.ok_or_else(|| reject("sequence_overflow"))?;
        self.look(at);
        self.sequence = sequence;
        let mut streams: Vec<StreamRecord> = self.streams.iter().map(|s| s.record).collect();
        streams.sort_unstable_by_key(|s| s.id);
        Ok(Heartbeat {
            boot_id: self.identity.boot_id,
            instance_id: self.identity.instance_id,
            previous_instance: self.previous_instance,
            sequence,
            config_digest: self.identity.config_digest.clone(),
            build_digest: self.identity.build_digest.clone(),
            wall_ms: at.wall_ms.max(0),
            mono_ms: at.mono_ms.min(COUNTER_MAX),
            clears_total: self.clears_total,
            last_clear_receipt: self.last_clear.clone(),
            gaps: self.gaps,
            streams,
        })
    }

    /// Streams held (watched or not).
    pub fn stream_count(&self) -> usize {
        self.streams.len()
    }

    /// Latch a clock that went back and every stream that went silent.
    fn look(&mut self, at: At) {
        let elapsed = self.last_mono_ms.map(|m| at.mono_ms.saturating_sub(m));
        if self.last_wall_ms.is_some_and(|w| stepped_back(w, at.wall_ms, elapsed).is_some()) {
            self.gaps.note(GapCode::ClockStepBack, at.wall_ms);
        }
        self.last_wall_ms = Some(at.wall_ms);
        self.last_mono_ms = Some(at.mono_ms);
        for s in &mut self.streams {
            s.judge(at);
        }
    }

    fn stream(&mut self, stream: &str) -> Result<&mut StreamState, AgentError> {
        let found = self.streams.iter_mut().find(|s| s.record.id.as_str() == stream);
        found.ok_or_else(|| reject("liveness_stream_unknown"))
    }

    fn watched(&mut self, stream: &str) -> Result<&mut StreamState, AgentError> {
        let s = self.stream(stream)?;
        if s.watched() { Ok(s) } else { Err(reject("liveness_stream_not_watched")) }
    }
}

/// One stream in a [`Heartbeat`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamRecord {
    pub id: Label,
    pub status: StreamStatus,
    /// The collector's own count (0: none yet in this instance).
    pub progress_seq: u64,
    /// Completed polls that found nothing waiting.
    pub polls: u64,
    /// Wall time of the last progress in this instance.
    pub last_progress_ms: Option<i64>,
    pub stall_window_ms: u64,
    pub dropped_total: u64,
    pub rejected_total: u64,
    pub gaps: Gaps,
}

/// `spudguard.sensor-liveness.v1`: one heartbeat, from [`LivenessTracker::beat`] or
/// [`Heartbeat::from_canonical`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Heartbeat {
    pub boot_id: Label,
    pub instance_id: Label,
    /// The instance whose gaps and counters this one carries on from.
    pub previous_instance: Option<Label>,
    /// 1, 2, 3… within an instance.
    pub sequence: u64,
    pub config_digest: Sha256Hex,
    pub build_digest: Sha256Hex,
    pub wall_ms: i64,
    /// Comparable only within an instance.
    pub mono_ms: u64,
    /// Reviewed clears so far, and the digest of the last one's receipt (zero: none).
    pub clears_total: u64,
    pub last_clear_receipt: Sha256Hex,
    /// The sensor's own gaps.
    pub gaps: Gaps,
    /// By id, each once, at most [`MAX_STREAMS`].
    pub streams: Vec<StreamRecord>,
}

fn label_value(label: Option<Label>) -> Value {
    label.map_or(Value::Null, |l| Value::from(l.as_str()))
}
fn limitations() -> Value {
    Value::Array(vec![Value::from(LIMITATION)])
}
fn gap_value(code: GapCode, gap: &Gap) -> Value {
    Value::Object(Map::from([
        ("cleared_through".into(), uint(gap.cleared_through)),
        ("code".into(), Value::from(code.as_str())),
        ("count".into(), uint(gap.count)),
        ("first_ms".into(), int(gap.first_ms)),
        ("last_ms".into(), int(gap.last_ms)),
    ]))
}
/// The gaps latched now, or the ones cleared in full.
fn gap_values(gaps: &Gaps, latched: bool) -> Value {
    Value::Array(gaps.iter().filter(|(_, g)| g.latched() == latched).map(|(c, g)| gap_value(c, g)).collect())
}
fn limits() -> V2Limits {
    V2Limits { max_bytes: MAX_HEARTBEAT_BYTES, max_array_len: MAX_STREAMS, ..Default::default() }
}

impl StreamRecord {
    fn to_value(self) -> Value {
        Value::Object(Map::from([
            ("cleared_gaps".into(), gap_values(&self.gaps, false)),
            ("clean_polls".into(), uint(self.polls)),
            ("collector_progress_seq".into(), uint(self.progress_seq)),
            ("dropped_total".into(), uint(self.dropped_total)),
            ("id".into(), Value::from(self.id.as_str())),
            ("last_progress_at".into(), self.last_progress_ms.map_or(Value::Null, int)),
            ("latched_gaps".into(), gap_values(&self.gaps, true)),
            ("rejected_total".into(), uint(self.rejected_total)),
            ("stall_window_ms".into(), uint(self.stall_window_ms)),
            ("status".into(), Value::from(self.status.as_str())),
        ]))
    }
}

impl Heartbeat {
    /// The stream of that name.
    pub fn stream(&self, id: &str) -> Option<&StreamRecord> {
        self.streams.iter().find(|s| s.id.as_str() == id)
    }

    /// The record, for canonical encoding.
    pub fn to_value(&self) -> Value {
        Value::Object(Map::from([
            ("authority".into(), Value::from(Authority::None.as_str())),
            ("boot_id".into(), Value::from(self.boot_id.as_str())),
            ("build_digest".into(), Value::from(self.build_digest.as_str())),
            ("cleared_gaps".into(), gap_values(&self.gaps, false)),
            ("clears_total".into(), uint(self.clears_total)),
            ("config_digest".into(), Value::from(self.config_digest.as_str())),
            ("instance_id".into(), Value::from(self.instance_id.as_str())),
            ("last_clear_receipt".into(), Value::from(self.last_clear_receipt.as_str())),
            ("latched_gaps".into(), gap_values(&self.gaps, true)),
            ("limitations".into(), limitations()),
            ("mono_ms".into(), uint(self.mono_ms)),
            ("previous_instance".into(), label_value(self.previous_instance)),
            ("schema".into(), Value::from(SCHEMA)),
            ("sequence".into(), uint(self.sequence)),
            ("streams".into(), Value::Array(self.streams.iter().map(|s| s.to_value()).collect())),
            ("wall_ms".into(), int(self.wall_ms)),
        ]))
    }

    /// Canonical v2 bytes, at most [`MAX_HEARTBEAT_BYTES`]: the same heartbeat always gives
    /// the same bytes.
    pub fn to_canonical(&self) -> Result<Vec<u8>, AgentError> {
        Ok(v2::to_vec(&self.to_value(), &limits())?)
    }

    /// Read a record. Anything but the exact bytes [`Heartbeat::to_canonical`] writes is
    /// refused: another schema, authority or limitation, a field missing or unknown, another
    /// order or spelling, or numbers that contradict each other.
    pub fn from_canonical(bytes: &[u8]) -> Result<Self, AgentError> {
        let value = v2::parse(bytes, &limits())?;
        let beat = read_heartbeat(&value).ok_or_else(|| reject("liveness_malformed"))?;
        if beat.to_canonical()? != bytes {
            return Err(reject("liveness_not_canonical"));
        }
        Ok(beat)
    }
}

fn read_count(v: &Value, key: &str) -> Option<u64> {
    v.get(key)?.as_u64().filter(|n| *n <= COUNTER_MAX)
}
fn read_ms(v: &Value, key: &str) -> Option<i64> {
    v.get(key)?.as_i64().filter(|n| *n >= 0)
}
fn read_label(v: &Value, key: &str) -> Option<Label> {
    Label::new(v.get(key)?.as_str()?).ok()
}
fn read_digest(v: &Value, key: &str) -> Option<Sha256Hex> {
    Sha256Hex::parse(v.get(key)?.as_str()?).ok()
}
fn read_gaps(v: &Value) -> Option<Gaps> {
    let mut out = Gaps::default();
    for key in ["latched_gaps", "cleared_gaps"] {
        for g in v.get(key)?.as_array()? {
            let code = GapCode::parse(g.get("code")?.as_str()?)?;
            let gap = Gap {
                count: read_count(g, "count")?,
                cleared_through: read_count(g, "cleared_through")?,
                first_ms: read_ms(g, "first_ms")?,
                last_ms: read_ms(g, "last_ms")?,
            };
            let slot = out.0.get_mut(code as usize)?;
            if slot.count > 0 || gap.count == 0 || gap.cleared_through > gap.count || gap.first_ms > gap.last_ms {
                return None;
            }
            *slot = gap;
        }
    }
    Some(out)
}
fn read_stream(v: &Value) -> Option<StreamRecord> {
    let status = v.get("status")?.as_str()?;
    let record = StreamRecord {
        id: read_label(v, "id")?,
        status: StreamStatus::ALL.into_iter().find(|s| s.as_str() == status)?,
        progress_seq: read_count(v, "collector_progress_seq")?,
        polls: read_count(v, "clean_polls")?,
        last_progress_ms: match v.get("last_progress_at")? {
            Value::Null => None,
            _ => Some(read_ms(v, "last_progress_at")?),
        },
        stall_window_ms: read_count(v, "stall_window_ms").filter(|w| (MIN_STALL_MS..=MAX_STALL_MS).contains(w))?,
        dropped_total: read_count(v, "dropped_total")?,
        rejected_total: read_count(v, "rejected_total")?,
        gaps: read_gaps(v)?,
    };
    // A progress count and a time of progress come together.
    ((record.progress_seq > 0) == record.last_progress_ms.is_some()).then_some(record)
}
fn read_heartbeat(v: &Value) -> Option<Heartbeat> {
    let streams = v.get("streams")?.as_array()?;
    let streams: Vec<StreamRecord> = streams.iter().map(read_stream).collect::<Option<_>>()?;
    let in_order = streams.iter().zip(streams.iter().skip(1)).all(|(a, b)| a.id < b.id);
    let beat = Heartbeat {
        boot_id: read_label(v, "boot_id")?,
        instance_id: read_label(v, "instance_id")?,
        previous_instance: match v.get("previous_instance")? {
            Value::Null => None,
            _ => Some(read_label(v, "previous_instance")?),
        },
        sequence: read_count(v, "sequence").filter(|n| *n > 0)?,
        config_digest: read_digest(v, "config_digest")?,
        build_digest: read_digest(v, "build_digest")?,
        wall_ms: read_ms(v, "wall_ms")?,
        mono_ms: read_count(v, "mono_ms")?,
        clears_total: read_count(v, "clears_total")?,
        last_clear_receipt: read_digest(v, "last_clear_receipt")?,
        gaps: read_gaps(v)?,
        streams,
    };
    let one_clear_one_receipt = (beat.clears_total == 0) == beat.last_clear_receipt.is_zero();
    (in_order && one_clear_one_receipt && beat.previous_instance != Some(beat.instance_id)).then_some(beat)
}

/// What [`verify_transition`] noticed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FindingCode {
    /// Another instance on the same boot.
    Restarted,
    /// Another boot.
    Rebooted,
    /// Another boot, yet the same instance id.
    InstanceReused,
    /// The new instance does not carry on from the last one: its counters started again, so
    /// the earlier totals were added to them here.
    HistoryNotCarried,
    /// Heartbeats never received: `amount` of them.
    SequenceGap,
    /// An instance's earlier sequence, after a later one.
    SequenceRegression,
    /// The same sequence again with other contents.
    SequenceReused,
    /// A heartbeat of an instance already replaced by another.
    EndedInstance,
    ConfigDigestChanged,
    BuildDigestChanged,
    /// The wall clock went back by `amount` milliseconds.
    ClockStepBack,
    /// The monotonic clock of one instance went back by `amount` milliseconds.
    MonotonicRegression,
    /// A stream of an earlier heartbeat is not in this one.
    StreamMissing,
    /// A stream's progress went back by `amount`.
    ProgressRegression,
    /// A cumulative count went back by `amount`; the higher one is kept.
    CounterRegression,
    /// A latched gap was cleared, and a review receipt stands for it.
    GapCleared,
    /// A latched gap, or part of its count, disappeared with no review.
    GapEvidenceLost,
    /// More than [`MAX_STREAMS`] streams were named over time: `amount` are not tracked.
    StreamsUntracked,
}
impl FindingCode {
    /// Stable name.
    pub fn as_str(self) -> &'static str {
        match self {
            FindingCode::Restarted => "restarted",
            FindingCode::Rebooted => "rebooted",
            FindingCode::InstanceReused => "instance_reused",
            FindingCode::HistoryNotCarried => "history_not_carried",
            FindingCode::SequenceGap => "sequence_gap",
            FindingCode::SequenceRegression => "sequence_regression",
            FindingCode::SequenceReused => "sequence_reused",
            FindingCode::EndedInstance => "ended_instance",
            FindingCode::ConfigDigestChanged => "config_digest_changed",
            FindingCode::BuildDigestChanged => "build_digest_changed",
            FindingCode::ClockStepBack => "clock_step_back",
            FindingCode::MonotonicRegression => "monotonic_regression",
            FindingCode::StreamMissing => "stream_missing",
            FindingCode::ProgressRegression => "progress_regression",
            FindingCode::CounterRegression => "counter_regression",
            FindingCode::GapCleared => "gap_cleared",
            FindingCode::GapEvidenceLost => "gap_evidence_lost",
            FindingCode::StreamsUntracked => "streams_untracked",
        }
    }
}

/// One thing noticed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finding {
    pub code: FindingCode,
    /// The stream it is about; `None` for the sensor.
    pub stream: Option<Label>,
    /// The gap it is about.
    pub gap: Option<GapCode>,
    /// How many, or how long, where the code says so; otherwise 0.
    pub amount: u64,
}

/// What a heartbeat was, next to the ones before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionKind {
    /// The same instance, further on.
    Advance,
    /// A new instance.
    Restart,
    /// The last heartbeat again, byte for byte.
    Duplicate,
    /// Late: an earlier sequence, or an instance already ended.
    OutOfOrder,
    /// The last sequence with other contents: one of the two is not true.
    Conflict,
}

/// One stream over every heartbeat seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamHistory {
    pub id: Label,
    /// Every kind of gap this stream ever reported. Never forgotten here, cleared or not.
    pub gaps_seen: GapSet,
    progress_seq: u64,
    dropped: Total,
    rejected: Total,
}
impl StreamHistory {
    /// Records dropped over every instance.
    pub fn dropped_total(&self) -> u64 {
        add(self.dropped.before, self.dropped.high)
    }
    /// Records rejected over every instance.
    pub fn rejected_total(&self) -> u64 {
        add(self.rejected.before, self.rejected.high)
    }
}

/// A cumulative count across restarts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Total {
    /// From instances whose counters were not carried on.
    before: u64,
    /// The highest reported since.
    high: u64,
}
impl Total {
    /// The counter starts again from zero.
    fn begin_again(&mut self) {
        *self = Total { before: add(self.before, self.high), high: 0 };
    }

    /// Keep the higher; how far below it `reported` was, if it was.
    fn report(&mut self, reported: u64) -> Option<u64> {
        let short = self.high.saturating_sub(reported);
        self.high = self.high.max(reported);
        (short > 0).then_some(short)
    }
}

/// Everything kept about one sensor: its newest heartbeat, and what must not be forgotten.
/// Bounded: [`MAX_STREAMS`] streams and [`MAX_ENDED`] ended instances.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct History {
    last: Heartbeat,
    streams: Vec<StreamHistory>,
    gaps_seen: GapSet,
    ended: VecDeque<(Label, Label)>,
    restarts: u64,
    missed: u64,
    duplicates: u64,
    out_of_order: u64,
    conflicts: u64,
}
impl History {
    /// Begin with the first heartbeat of a sensor.
    pub fn begin(first: &Heartbeat) -> Self {
        let mut h = History {
            last: first.clone(),
            streams: Vec::new(),
            gaps_seen: GapSet::default(),
            ended: VecDeque::new(),
            restarts: 0,
            missed: 0,
            duplicates: 0,
            out_of_order: 0,
            conflicts: 0,
        };
        h.keep_gaps(first);
        for r in &first.streams {
            h.count(r);
        }
        h
    }

    /// The newest heartbeat.
    pub fn last(&self) -> &Heartbeat {
        &self.last
    }
    /// The stream of that name.
    pub fn stream(&self, id: &str) -> Option<&StreamHistory> {
        self.streams.iter().find(|s| s.id.as_str() == id)
    }
    /// Every stream, in the order first seen.
    pub fn streams(&self) -> &[StreamHistory] {
        &self.streams
    }
    /// Every kind of gap the sensor itself ever reported.
    pub fn gaps_seen(&self) -> GapSet {
        self.gaps_seen
    }
    /// Instances after the first.
    pub fn restarts(&self) -> u64 {
        self.restarts
    }
    /// Heartbeats skipped. One that arrives late is not taken off again.
    pub fn missed(&self) -> u64 {
        self.missed
    }
    pub fn duplicates(&self) -> u64 {
        self.duplicates
    }
    pub fn out_of_order(&self) -> u64 {
        self.out_of_order
    }
    pub fn conflicts(&self) -> u64 {
        self.conflicts
    }

    fn entry(&mut self, id: Label) -> Option<&mut StreamHistory> {
        let place = match self.streams.iter().position(|s| s.id == id) {
            Some(i) => i,
            None if self.streams.len() >= MAX_STREAMS => return None,
            None => {
                self.streams.push(StreamHistory {
                    id,
                    gaps_seen: GapSet::default(),
                    progress_seq: 0,
                    dropped: Total::default(),
                    rejected: Total::default(),
                });
                self.streams.len().saturating_sub(1)
            }
        };
        self.streams.get_mut(place)
    }

    /// Remember every kind of gap a heartbeat names.
    fn keep_gaps(&mut self, beat: &Heartbeat) {
        self.gaps_seen.join(beat.gaps.seen());
        for r in &beat.streams {
            if let Some(s) = self.entry(r.id) {
                s.gaps_seen.join(r.gaps.seen());
            }
        }
    }

    /// Take a stream's counters; how far each went back (progress, dropped, rejected).
    fn count(&mut self, r: &StreamRecord) -> [Option<u64>; 3] {
        let Some(s) = self.entry(r.id) else { return [None; 3] };
        let back = s.progress_seq.checked_sub(r.progress_seq).filter(|n| *n > 0);
        s.progress_seq = s.progress_seq.max(r.progress_seq);
        [back, s.dropped.report(r.dropped_total), s.rejected.report(r.rejected_total)]
    }
}

/// The answer of [`verify_transition`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transition {
    pub kind: TransitionKind,
    /// In a fixed order: the sensor's, then each stream's.
    pub findings: Vec<Finding>,
    /// Keep this in place of the history that was given.
    pub history: History,
}
impl Transition {
    /// Whether `code` was found.
    pub fn found(&self, code: FindingCode) -> bool {
        self.findings.iter().any(|f| f.code == code)
    }
}

/// Compare a sensor's next heartbeat with its history.
///
/// Only an advance or a restart moves `history.last` on. A heartbeat that is late or
/// contradicts the last one still adds the gaps it admits to, and (of the same instance) any
/// higher counter; the counters of a late heartbeat of an *ended* instance are not added,
/// because they may be in the totals already.
///
/// A restart whose heartbeat says it carries on from the last instance is held to that
/// instance's counters. Otherwise its counters start at zero, and the earlier totals are kept
/// beside them: a sensor that says nothing of what it carried can be counted twice
/// ([`FindingCode::HistoryNotCarried`] says so), never forgotten.
pub fn verify_transition(history: &History, next: &Heartbeat) -> Transition {
    let last = &history.last;
    let mut h = history.clone();
    let mut findings = Vec::new();
    let mut find = |code, stream, gap, amount| findings.push(Finding { code, stream, gap, amount });
    let id = (next.boot_id, next.instance_id);
    let last_id = (last.boot_id, last.instance_id);
    let same = id == last_id;

    // Not newer than what is already known.
    let stale = if same && next.sequence == last.sequence {
        if next == last {
            h.duplicates = add(h.duplicates, 1);
            return Transition { kind: TransitionKind::Duplicate, findings, history: h };
        }
        h.conflicts = add(h.conflicts, 1);
        find(FindingCode::SequenceReused, None, None, 0);
        Some(TransitionKind::Conflict)
    } else if same && next.sequence < last.sequence {
        h.out_of_order = add(h.out_of_order, 1);
        find(FindingCode::SequenceRegression, None, None, last.sequence.saturating_sub(next.sequence));
        Some(TransitionKind::OutOfOrder)
    } else if !same && h.ended.contains(&id) {
        h.out_of_order = add(h.out_of_order, 1);
        find(FindingCode::EndedInstance, None, None, 0);
        Some(TransitionKind::OutOfOrder)
    } else {
        None
    };
    if let Some(kind) = stale {
        h.keep_gaps(next);
        if same {
            for r in &next.streams {
                h.count(r);
            }
        }
        return Transition { kind, findings, history: h };
    }

    // A later heartbeat of the same instance, or the first seen of a new one.
    let carried = same || next.previous_instance == Some(last.instance_id);
    if !same {
        let rebooted = next.boot_id != last.boot_id;
        find(if rebooted { FindingCode::Rebooted } else { FindingCode::Restarted }, None, None, 0);
        if next.instance_id == last.instance_id {
            find(FindingCode::InstanceReused, None, None, 0);
        }
        if !carried {
            find(FindingCode::HistoryNotCarried, None, None, 0);
        }
        h.restarts = add(h.restarts, 1);
        if h.ended.len() >= MAX_ENDED {
            h.ended.pop_front();
        }
        h.ended.push_back(last_id);
        for s in &mut h.streams {
            s.progress_seq = 0;
            if !carried {
                s.dropped.begin_again();
                s.rejected.begin_again();
            }
        }
    }
    let before = if same { last.sequence } else { 0 };
    let missed = next.sequence.saturating_sub(before).saturating_sub(1);
    if missed > 0 {
        h.missed = add(h.missed, missed);
        find(FindingCode::SequenceGap, None, None, missed);
    }
    if next.config_digest != last.config_digest {
        find(FindingCode::ConfigDigestChanged, None, None, 0);
    }
    if next.build_digest != last.build_digest {
        find(FindingCode::BuildDigestChanged, None, None, 0);
    }
    let elapsed = same.then(|| next.mono_ms.saturating_sub(last.mono_ms));
    if let Some(ms) = stepped_back(last.wall_ms, next.wall_ms, elapsed) {
        find(FindingCode::ClockStepBack, None, None, ms);
    }
    if same && next.mono_ms < last.mono_ms {
        find(FindingCode::MonotonicRegression, None, None, last.mono_ms.saturating_sub(next.mono_ms));
    }
    if carried && next.clears_total < last.clears_total {
        find(FindingCode::CounterRegression, None, None, last.clears_total.saturating_sub(next.clears_total));
    }

    // Gaps: each one that closed needs a clear of its own, and a new receipt.
    let mut clears = match next.clears_total.checked_sub(last.clears_total) {
        Some(n) if carried && next.last_clear_receipt != last.last_clear_receipt => n,
        _ => 0,
    };
    let mut compare_gaps = |stream, was: &Gaps, now: &Gaps| {
        for (code, w) in was.iter() {
            let n = now.get(code);
            let shrank = carried && (n.count < w.count || n.cleared_through < w.cleared_through);
            let closed = w.latched() && !n.latched();
            if shrank || (closed && clears == 0) {
                find(FindingCode::GapEvidenceLost, stream, Some(code), 0);
            } else if closed {
                clears = clears.saturating_sub(1);
                find(FindingCode::GapCleared, stream, Some(code), 0);
            }
        }
    };
    compare_gaps(None, &last.gaps, &next.gaps);
    for r in &last.streams {
        if let Some(n) = next.streams.iter().find(|n| n.id == r.id) {
            compare_gaps(Some(r.id), &r.gaps, &n.gaps);
        }
    }
    h.keep_gaps(next);

    let missing: Vec<Label> =
        h.streams.iter().map(|s| s.id).filter(|id| !next.streams.iter().any(|r| r.id == *id)).collect();
    for id in missing {
        find(FindingCode::StreamMissing, Some(id), None, 0);
    }
    let mut untracked = 0u64;
    for r in &next.streams {
        if !h.streams.iter().any(|s| s.id == r.id) {
            untracked = add(untracked, 1);
        }
        let [progress, dropped, rejected] = h.count(r);
        for (code, back) in [
            (FindingCode::ProgressRegression, progress),
            (FindingCode::CounterRegression, dropped),
            (FindingCode::CounterRegression, rejected),
        ] {
            if let Some(amount) = back {
                find(code, Some(r.id), None, amount);
            }
        }
    }
    if untracked > 0 {
        find(FindingCode::StreamsUntracked, None, None, untracked);
    }
    h.last = next.clone();
    let kind = if same { TransitionKind::Advance } else { TransitionKind::Restart };
    Transition { kind, findings, history: h }
}
