//! Manager monotonic time is injected, in seconds. A successful heartbeat proves
//! responsiveness only. A compromised peer can lie about its own cursor/drops.
//! Persist snapshots and epoch grants before acknowledging them in the parent;
//! constructing a fresh evaluator is not a restart/persistence implementation.
use crate::{Counters, Delivery, Error, Event, Id, MAX_GAPS, MAX_STREAMS, Peer, increment};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gap {
    pub first: u64,
    pub last: u64,
}
impl Gap {
    fn count(self) -> u64 {
        self.last.saturating_sub(self.first).saturating_add(1)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoricalGap {
    pub epoch: u64,
    pub gap: Gap,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Health {
    Unknown,
    Alive,
    Degraded,
    Missing,
    AliveButStalled,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Sequence {
    Contiguous,
    Reordered,
    Late,
    Replay,
    Exhausted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub sequence: Sequence,
    pub complete: bool,
    pub accepted: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct LivenessSnapshot {
    pub peer: Peer,
    pub epoch: u64,
    pub boot: Id,
    pub contiguous: u64,
    pub highest: u64,
    pub gaps: [Gap; MAX_GAPS],
    pub gap_count: usize,
    pub historical_gaps: [HistoricalGap; MAX_GAPS],
    pub historical_gap_count: usize,
    /// Ever observed loss/incompleteness, latched across epochs and gap repairs.
    pub historical_loss: bool,
    pub counters: Counters,
    pub health: Health,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Core {
    #[serde(with = "crate::types::PeerState")]
    peer: Peer,
    initial_epoch: u64,
    epoch: u64,
    boot: Id,
    contiguous: u64,
    highest: u64,
    last_live: u64,
    cursor: u64,
    stimulus_cursor: u64,
    stimulus_deadline: u64,
    watermark: u64,
    reported_drops: u64,
    counters: Counters,
    live_known: bool,
    stimulated: bool,
    historical_loss: bool,
}
const _: () = assert!(std::mem::size_of::<Core>() <= 256);
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stream {
    core: Core,
    gaps: [Gap; MAX_GAPS],
    gap_count: usize,
    historical_gaps: [HistoricalGap; MAX_GAPS],
    historical_gap_count: usize,
}

#[derive(Clone)]
pub struct Liveness {
    streams: Vec<Stream>,
    now: u64,
    degraded_after: u64,
    missing_after: u64,
    pub unknown_refusals: u64,
    pub clock_refusals: u64,
}
impl Liveness {
    pub fn new(degraded_after: u64, missing_after: u64) -> Result<Self, Error> {
        if degraded_after == 0 || missing_after <= degraded_after {
            return Err(Error::InvalidLimits);
        }
        let mut streams = Vec::new();
        streams.try_reserve_exact(MAX_STREAMS).map_err(|_| Error::Capacity)?;
        Ok(Self { streams, now: 0, degraded_after, missing_after, unknown_refusals: 0, clock_refusals: 0 })
    }
    pub(crate) const fn maximum_reserved_bytes() -> usize {
        std::mem::size_of::<Self>() + MAX_STREAMS * std::mem::size_of::<Stream>()
    }
    pub fn reserved_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.streams.capacity() * std::mem::size_of::<Stream>()
    }
    pub fn enrolled(&self) -> usize {
        self.streams.len()
    }
    fn tick(&mut self, now: u64) -> Result<(), Error> {
        if now < self.now {
            increment(&mut self.clock_refusals, 1);
            return Err(Error::MonotonicRegression);
        }
        self.now = now;
        Ok(())
    }
    fn position(&mut self, peer: Peer) -> Result<usize, Error> {
        self.streams.iter().position(|s| s.core.peer == peer).ok_or_else(|| {
            increment(&mut self.unknown_refusals, 1);
            Error::UnknownPeer
        })
    }
    /// Trusted control plane only. One device/stream binding per enrollment;
    /// a second enrolled device claiming the same payload identity cannot merge.
    /// Re-enrollment must not be used to reset counters: no remove/reset API exists.
    pub fn enroll(
        &mut self,
        device: Id,
        stream: u16,
        enrollment: Id,
        epoch: u64,
        boot: Id,
        now: u64,
    ) -> Result<Peer, Error> {
        self.tick(now)?;
        if self.streams.iter().any(|s| {
            s.core.peer.enrollment == enrollment || (s.core.peer.device == device && s.core.peer.stream == stream)
        }) {
            return Err(Error::EnrollmentConflict);
        }
        if self.streams.len() >= MAX_STREAMS {
            return Err(Error::Capacity);
        }
        let peer = Peer { device, stream, enrollment };
        self.streams.push(Stream {
            core: Core {
                peer,
                initial_epoch: epoch,
                epoch,
                boot,
                contiguous: 0,
                highest: 0,
                last_live: 0,
                cursor: 0,
                stimulus_cursor: 0,
                stimulus_deadline: 0,
                watermark: 0,
                reported_drops: 0,
                counters: Counters::default(),
                live_known: false,
                stimulated: false,
                historical_loss: false,
            },
            gaps: [Gap::default(); MAX_GAPS],
            gap_count: 0,
            historical_gaps: [HistoricalGap::default(); MAX_GAPS],
            historical_gap_count: 0,
        });
        Ok(peer)
    }
    /// An authenticated, durably authorized new epoch, never a payload reset.
    /// Old gaps become counted permanent abandoned loss, not silently repaired.
    pub fn begin_epoch(&mut self, peer: Peer, epoch: u64, boot: Id, now: u64) -> Result<(), Error> {
        self.tick(now)?;
        let index = self.position(peer)?;
        let s = self.streams.get_mut(index).ok_or(Error::UnknownPeer)?;
        if epoch <= s.core.epoch || boot == s.core.boot {
            increment(&mut s.core.counters.rejected, 1);
            return Err(Error::Epoch);
        }
        if s.historical_gap_count + s.gap_count > MAX_GAPS {
            increment(&mut s.core.counters.gap_exhaustions, 1);
            increment(&mut s.core.counters.rejected, 1);
            s.core.historical_loss = true;
            return Err(Error::Capacity);
        }
        for gap in s.gaps.iter().take(s.gap_count).copied() {
            let historical = s.historical_gaps.get_mut(s.historical_gap_count).ok_or(Error::Capacity)?;
            *historical = HistoricalGap { epoch: s.core.epoch, gap };
            s.historical_gap_count += 1;
        }
        let missing = s.gaps.iter().take(s.gap_count).fold(0u64, |sum, g| sum.saturating_add(g.count()));
        increment(&mut s.core.counters.abandoned_missing, missing);
        increment(&mut s.core.counters.restarts, 1);
        s.core.epoch = epoch;
        s.core.boot = boot;
        s.core.highest = 0;
        s.core.contiguous = 0;
        s.core.cursor = 0;
        s.core.reported_drops = 0;
        s.core.watermark = 0;
        s.core.live_known = false;
        s.core.stimulated = false;
        s.gap_count = 0;
        s.gaps = [Gap::default(); MAX_GAPS];
        Ok(())
    }
    /// A parent-known stimulus. Idle streams have no stall deadline. This is
    /// not a scheduler and never stimulates a remote host itself.
    pub fn expect_progress(&mut self, peer: Peer, now: u64, deadline: u64) -> Result<(), Error> {
        self.tick(now)?;
        if deadline <= now {
            return Err(Error::InvalidLimits);
        }
        let index = self.position(peer)?;
        let s = self.streams.get_mut(index).ok_or(Error::UnknownPeer)?;
        s.core.stimulated = true;
        s.core.stimulus_cursor = s.core.cursor;
        s.core.stimulus_deadline = deadline;
        Ok(())
    }
    pub fn observe(&mut self, peer: Peer, event: &Event, now: u64) -> Result<Observation, Error> {
        let index = self.position(peer)?;
        if let Err(e) = self.tick(now) {
            if let Some(s) = self.streams.get_mut(index) {
                increment(&mut s.core.counters.clock_regressions, 1);
                increment(&mut s.core.counters.rejected, 1);
            }
            return Err(e);
        }
        let s = self.streams.get_mut(index).ok_or(Error::UnknownPeer)?;
        if let Err(error) = crate::boundary::validate_event(event) {
            increment(&mut s.core.counters.rejected, 1);
            return Err(error);
        }
        if event.epoch != s.core.epoch || event.boot != s.core.boot {
            increment(&mut s.core.counters.rejected, 1);
            return Err(Error::Epoch);
        }
        let sequence = match update_gaps(s, event.sequence) {
            Ok(value) => value,
            Err(()) => {
                increment(&mut s.core.counters.gap_exhaustions, 1);
                increment(&mut s.core.counters.rejected, 1);
                s.core.historical_loss = true;
                return Ok(Observation { sequence: Sequence::Exhausted, complete: false, accepted: false });
            }
        };
        if sequence == Sequence::Replay {
            increment(&mut s.core.counters.duplicates, 1);
            return Ok(Observation {
                sequence,
                complete: !s.core.historical_loss && s.gap_count == 0,
                accepted: false,
            });
        }
        increment(&mut s.core.counters.accepted, 1);
        // Never move progress backwards on reordered/spooled records.
        if event.delivery == Delivery::Live {
            s.core.cursor = s.core.cursor.max(event.cursor);
            if s.core.stimulated && s.core.cursor > s.core.stimulus_cursor {
                s.core.stimulated = false;
            }
        }
        if event.dropped > s.core.reported_drops {
            increment(&mut s.core.counters.source_drops, event.dropped - s.core.reported_drops);
            s.core.reported_drops = event.dropped;
            s.core.historical_loss = true;
        }
        if let crate::Fact::SourceLoss { missed } = event.fact {
            increment(&mut s.core.counters.source_loss, missed);
            s.core.historical_loss |= missed > 0;
        }
        if event.delivery == Delivery::Live {
            s.core.last_live = now;
            s.core.live_known = true;
        }
        let late = event.delivery == Delivery::Spooled || event.event_seconds.saturating_add(30) < s.core.watermark;
        s.core.watermark = s.core.watermark.max(event.event_seconds);
        if late {
            increment(&mut s.core.counters.late, 1);
        }
        Ok(Observation {
            sequence: if late { Sequence::Late } else { sequence },
            complete: !s.core.historical_loss && s.gap_count == 0,
            accepted: true,
        })
    }
    pub fn snapshot(&mut self, peer: Peer, now: u64) -> Result<LivenessSnapshot, Error> {
        self.tick(now)?;
        let index = self.position(peer)?;
        let s = self.streams.get(index).ok_or(Error::UnknownPeer)?;
        let c = &s.core;
        let age = now.saturating_sub(c.last_live);
        let health = if !c.live_known {
            Health::Unknown
        } else if age >= self.missing_after {
            Health::Missing
        } else if age >= self.degraded_after {
            Health::Degraded
        } else if c.stimulated && now >= c.stimulus_deadline {
            Health::AliveButStalled
        } else {
            Health::Alive
        };
        Ok(LivenessSnapshot {
            peer,
            epoch: c.epoch,
            boot: c.boot,
            contiguous: c.contiguous,
            highest: c.highest,
            gaps: s.gaps,
            gap_count: s.gap_count,
            historical_gaps: s.historical_gaps,
            historical_gap_count: s.historical_gap_count,
            historical_loss: c.historical_loss,
            counters: c.counters,
            health,
        })
    }
}

fn push_gap(gaps: &mut [Gap; MAX_GAPS], count: &mut usize, gap: Gap) -> Result<(), ()> {
    let slot = gaps.get_mut(*count).ok_or(())?;
    *slot = gap;
    *count += 1;
    Ok(())
}
fn update_gaps(s: &mut Stream, sequence: u64) -> Result<Sequence, ()> {
    let c = &mut s.core;
    if sequence <= c.highest && !s.gaps.iter().take(s.gap_count).any(|g| sequence >= g.first && sequence <= g.last) {
        return Ok(Sequence::Replay);
    }
    let mut next = [Gap::default(); MAX_GAPS];
    let mut count = 0;
    for gap in s.gaps.iter().take(s.gap_count).copied() {
        if sequence < gap.first || sequence > gap.last {
            push_gap(&mut next, &mut count, gap)?;
        } else {
            if sequence > gap.first {
                push_gap(&mut next, &mut count, Gap { first: gap.first, last: sequence - 1 })?;
            }
            if sequence < gap.last {
                push_gap(&mut next, &mut count, Gap { first: sequence + 1, last: gap.last })?;
            }
        }
    }
    let outcome = if sequence > c.highest {
        if sequence - c.highest > 1 {
            let gap = Gap { first: c.highest + 1, last: sequence - 1 };
            // Even refused unrepresentable jumps retain observation counters.
            increment(&mut c.counters.gaps_observed, 1);
            increment(&mut c.counters.missing_observed, gap.count());
            c.historical_loss = true;
            push_gap(&mut next, &mut count, gap)?;
        }
        Sequence::Contiguous
    } else {
        Sequence::Reordered
    };
    c.highest = c.highest.max(sequence);
    c.contiguous = next.first().filter(|_| count > 0).map_or(c.highest, |gap| gap.first - 1);
    s.gaps = next;
    s.gap_count = count;
    Ok(outcome)
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "Liveness", deny_unknown_fields)]
pub(crate) struct LivenessState {
    streams: Vec<Stream>,
    now: u64,
    degraded_after: u64,
    missing_after: u64,
    pub unknown_refusals: u64,
    pub clock_refusals: u64,
}

impl Liveness {
    pub(crate) fn restore_validate(&mut self, now: u64) -> Result<(), Error> {
        if self.streams.len() > MAX_STREAMS || self.now > now || self.degraded_after != 180 || self.missing_after != 300
        {
            return Err(Error::Boundary);
        }
        for (i, s) in self.streams.iter().enumerate() {
            if s.gap_count > MAX_GAPS
                || s.historical_gap_count > MAX_GAPS
                || s.core.contiguous > s.core.highest
                || s.core.initial_epoch > s.core.epoch
                || s.core.last_live > self.now
                || s.core.watermark > i64::MAX as u64
                || self.streams.iter().take(i).any(|other| {
                    other.core.peer.enrollment == s.core.peer.enrollment
                        || (other.core.peer.device == s.core.peer.device
                            && other.core.peer.stream == s.core.peer.stream)
                })
            {
                return Err(Error::Boundary);
            }
            if (s.gap_count == 0 && s.core.contiguous != s.core.highest)
                || (s.gap_count > 0 && s.gaps.first().is_none_or(|g| s.core.contiguous.checked_add(1) != Some(g.first)))
                || s.gaps.iter().skip(s.gap_count).any(|g| *g != Gap::default())
                || s.historical_gaps.iter().skip(s.historical_gap_count).any(|g| *g != HistoricalGap::default())
            {
                return Err(Error::Boundary);
            }
            let mut previous: Option<u64> = None;
            let mut current_missing = 0u64;
            for g in s.gaps.iter().take(s.gap_count) {
                if g.first == 0
                    || previous.is_some_and(|last| g.first <= last.saturating_add(1))
                    || g.last < g.first
                    || g.last >= s.core.highest
                {
                    return Err(Error::Boundary);
                }
                previous = Some(g.last);
                current_missing = current_missing.saturating_add(g.count());
            }
            let mut previous_history: Option<HistoricalGap> = None;
            let mut abandoned_missing = 0u64;
            let mut abandoned_epochs = 0u64;
            for g in s.historical_gaps.iter().take(s.historical_gap_count) {
                if g.epoch < s.core.initial_epoch
                    || g.epoch >= s.core.epoch
                    || g.gap.first == 0
                    || g.gap.last < g.gap.first
                    || previous_history.is_some_and(|previous| {
                        g.epoch < previous.epoch
                            || (g.epoch == previous.epoch && g.gap.first <= previous.gap.last.saturating_add(1))
                    })
                {
                    return Err(Error::Boundary);
                }
                if previous_history.is_none_or(|previous| previous.epoch != g.epoch) {
                    abandoned_epochs += 1;
                }
                abandoned_missing = abandoned_missing.saturating_add(g.gap.count());
                previous_history = Some(*g);
            }
            let c = &s.core;
            let counters = c.counters;
            let loss_observed = counters.gaps_observed > 0
                || counters.missing_observed > 0
                || counters.abandoned_missing > 0
                || counters.source_drops > 0
                || counters.source_loss > 0
                || counters.gap_exhaustions > 0;
            if (loss_observed && !c.historical_loss)
                || counters.abandoned_missing != abandoned_missing
                || counters.missing_observed < abandoned_missing.saturating_add(current_missing)
                || (counters.missing_observed > 0 && counters.gaps_observed == 0)
                || counters.source_drops < c.reported_drops
                || counters.accepted < c.highest.saturating_sub(current_missing)
                || counters.late > counters.accepted
                || counters.restarts < abandoned_epochs
                || counters.restarts > c.epoch - c.initial_epoch
                || (counters.restarts == 0) != (c.epoch == c.initial_epoch)
                || counters.gap_exhaustions > counters.rejected
                || counters.clock_regressions > counters.rejected
                || (c.live_known && (c.highest == 0 || counters.accepted == 0))
                || (c.highest == 0 && (c.cursor != 0 || c.watermark != 0 || c.reported_drops != 0))
                || (c.stimulated && (c.stimulus_cursor != c.cursor || c.stimulus_deadline == 0))
            {
                return Err(Error::Boundary);
            }
        }
        self.now = now;
        self.streams.try_reserve_exact(MAX_STREAMS.saturating_sub(self.streams.len())).map_err(|_| Error::Capacity)?;
        Ok(())
    }
    pub(crate) fn peers(&self) -> impl Iterator<Item = Peer> + '_ {
        self.streams.iter().map(|s| s.core.peer)
    }
    pub(crate) fn restore_bounds(&self, peer: Peer) -> Option<(u64, u64, u64, u64, u64)> {
        self.streams.iter().find(|s| s.core.peer == peer).map(|s| {
            (s.core.initial_epoch, s.core.epoch, s.core.watermark, s.core.counters.accepted, s.core.counters.restarts)
        })
    }
    pub(crate) fn historical_epochs(&self, peer: Peer) -> impl Iterator<Item = u64> + '_ {
        self.streams
            .iter()
            .find(|s| s.core.peer == peer)
            .into_iter()
            .flat_map(|s| s.historical_gaps.iter().take(s.historical_gap_count).map(|g| g.epoch))
    }
    pub(crate) fn invalidate_clock(&mut self) {
        for s in &mut self.streams {
            s.core.live_known = false;
        }
    }
}

/// Wall-clock comparison for an authenticated, fresh exchange only. The caller
/// supplies manager wall times bracketing the exchange, separately from the
/// monotonic liveness clock. A spool timestamp is never a skew measurement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockSkew {
    Unknown,
    WithinLimit,
    ExceedsLimit,
}
pub fn check_clock_skew(
    delivery: Delivery,
    source_ms: i64,
    sent_ms: i64,
    received_ms: i64,
    max_delay_ms: u64,
    max_skew_ms: u64,
) -> ClockSkew {
    let delay = i128::from(received_ms) - i128::from(sent_ms);
    if delivery != Delivery::Live || delay < 0 || delay > i128::from(max_delay_ms) {
        return ClockSkew::Unknown;
    }
    let source = i128::from(source_ms);
    let skew = i128::from(max_skew_ms);
    if source < i128::from(sent_ms) - skew || source > i128::from(received_ms) + skew {
        ClockSkew::ExceedsLimit
    } else {
        ClockSkew::WithinLimit
    }
}
