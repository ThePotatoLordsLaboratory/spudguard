//! Sequence-number accounting. Loss is recorded, never hidden.
//!
//! IPFIX counts **Data Records** (Options Data included, template definitions excluded); NetFlow v9
//! counts **export packets**. Arithmetic is modulo 2^32. A single far-ahead number never rebaselines
//! the tracker: it takes [`Limits::rebaseline_streak`] mutually continuous, fully countable messages.
//! Cumulative gap counters are monotonic; a late arrival that fills a gap increments
//! `recovered_late` instead of decrementing history.

use crate::config::Limits;
use std::collections::VecDeque;

const HALF: u32 = 1 << 31;

/// How many sequence units a message consumed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Units {
    /// Exactly this many (zero for a template-only IPFIX message).
    Known(u32),
    /// The count could not be determined (for example an unknown-template Data Set).
    Unknown,
}

/// Tracker state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// No message seen.
    Uninitialized,
    /// Baseline established; `expected` is trusted.
    Tracking,
    /// Continuity cannot be established; waiting for a continuous run.
    Uncertain,
}

/// What a single observation concluded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeqEvent {
    /// First message: baseline set.
    Baseline,
    /// In order.
    Continuous,
    /// A forward gap of this many units opened (pending the reorder allowance).
    GapOpened(u32),
    /// An old message filled (part of) a pending gap.
    RecoveredLate(u32),
    /// An old message that filled nothing and carried no units (reordered template-only packet).
    Reordered,
    /// Entered or stayed in the uncertain state.
    Uncertain(UncertainWhy),
    /// Left the uncertain state after a continuous run.
    Rebaselined,
}

/// Why the tracker is uncertain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UncertainWhy {
    /// The first message had an unknown unit count.
    UnknownFirstCount,
    /// A message's unit count was unknown.
    UnknownCount,
    /// Forward jump beyond the allowed gap.
    JumpTooLarge,
    /// Exactly half the sequence space away.
    Ambiguous,
    /// Old, non-identical overlap that matches no pending gap.
    Overlap,
    /// Too many pending gaps.
    GapOverflow,
    /// A drop upstream of the parser (queue or socket).
    LocalDrop,
    /// Waiting for a continuous run of countable messages before rebaselining.
    Settling,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Gap {
    start: u32,
    len: u32,
    opened_ms: u64,
}

/// Monotonic loss/continuity counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeqStats {
    /// Gaps opened.
    pub gaps_opened: u64,
    /// Units reported as suspected missing after the reorder allowance.
    pub suspected_missing: u64,
    /// Units that arrived late and filled a pending gap.
    pub recovered_late: u64,
    /// Old messages that filled nothing.
    pub reordered: u64,
    /// Times the tracker became uncertain.
    pub uncertain_entries: u64,
    /// Times it rebaselined.
    pub rebaselines: u64,
    /// Units whose fate was dropped when pending detail overflowed or went uncertain.
    pub unresolved_units: u64,
}

/// Per-stream tracker.
#[derive(Clone, Debug)]
pub struct SequenceTracker {
    state: State,
    expected: u32,
    streak: u32,
    streak_next: u32,
    pending: Vec<Gap>,
    stats: SeqStats,
    recent: VecDeque<u32>,
}

impl Default for SequenceTracker {
    fn default() -> Self {
        SequenceTracker {
            state: State::Uninitialized,
            expected: 0,
            streak: 0,
            streak_next: 0,
            pending: Vec::new(),
            stats: SeqStats::default(),
            recent: VecDeque::new(),
        }
    }
}

impl SequenceTracker {
    /// Current state.
    pub fn state(&self) -> State {
        self.state
    }

    /// Next expected sequence (meaningful while tracking).
    pub fn expected(&self) -> u32 {
        self.expected
    }

    /// Cumulative counters.
    pub fn stats(&self) -> SeqStats {
        self.stats
    }

    /// Pending (not yet timed out) gap units.
    pub fn pending_units(&self) -> u64 {
        self.pending.iter().map(|g| u64::from(g.len)).sum()
    }

    /// Number of pending gap intervals.
    pub fn pending_gaps(&self) -> usize {
        self.pending.len()
    }

    fn enter_uncertain(&mut self, why: UncertainWhy) -> SeqEvent {
        if self.state != State::Uncertain {
            self.stats.uncertain_entries += 1;
        }
        let lost: u64 = self.pending.iter().map(|g| u64::from(g.len)).sum();
        self.stats.unresolved_units = self.stats.unresolved_units.saturating_add(lost);
        self.pending.clear();
        self.state = State::Uncertain;
        self.streak = 0;
        SeqEvent::Uncertain(why)
    }

    /// An attributed or unattributed drop upstream of the parser: continuity is unknown.
    pub fn mark_uncertain_local_drop(&mut self) -> SeqEvent {
        if self.state == State::Uninitialized {
            self.state = State::Uncertain;
            self.stats.uncertain_entries += 1;
            return SeqEvent::Uncertain(UncertainWhy::LocalDrop);
        }
        self.enter_uncertain(UncertainWhy::LocalDrop)
    }

    /// Time out pending gaps older than the reorder allowance. Returns units newly reported missing.
    pub fn expire(&mut self, now_ms: u64, limits: &Limits) -> u64 {
        let mut newly = 0u64;
        let allowance = limits.reorder_allowance_ms;
        self.pending.retain(|g| {
            if now_ms.saturating_sub(g.opened_ms) >= allowance {
                newly = newly.saturating_add(u64::from(g.len));
                false
            } else {
                true
            }
        });
        self.stats.suspected_missing = self.stats.suspected_missing.saturating_add(newly);
        newly
    }

    /// Remember a message fingerprint (the collector keeps the digests; this keeps the last few
    /// sequence values for diagnostics bound by `recent_messages`).
    fn note_recent(&mut self, seq: u32, limits: &Limits) {
        self.recent.push_back(seq);
        while self.recent.len() > limits.recent_messages {
            self.recent.pop_front();
        }
    }

    /// Recently seen sequence values (bounded).
    pub fn recent(&self) -> impl Iterator<Item = u32> + '_ {
        self.recent.iter().copied()
    }

    /// Account one message.
    pub fn observe(&mut self, seq: u32, units: Units, now_ms: u64, limits: &Limits) -> SeqEvent {
        self.expire(now_ms, limits);
        self.note_recent(seq, limits);
        match self.state {
            State::Uninitialized => match units {
                Units::Known(n) => {
                    self.expected = seq.wrapping_add(n);
                    self.state = State::Tracking;
                    SeqEvent::Baseline
                }
                Units::Unknown => {
                    self.state = State::Uncertain;
                    self.stats.uncertain_entries += 1;
                    self.streak = 0;
                    SeqEvent::Uncertain(UncertainWhy::UnknownFirstCount)
                }
            },
            State::Uncertain => self.observe_uncertain(seq, units, limits),
            State::Tracking => self.observe_tracking(seq, units, now_ms, limits),
        }
    }

    fn observe_uncertain(&mut self, seq: u32, units: Units, limits: &Limits) -> SeqEvent {
        let Units::Known(n) = units else {
            self.streak = 0;
            return SeqEvent::Uncertain(UncertainWhy::UnknownCount);
        };
        if self.streak > 0 && seq == self.streak_next {
            self.streak += 1;
        } else {
            self.streak = 1;
        }
        self.streak_next = seq.wrapping_add(n);
        if self.streak >= limits.rebaseline_streak {
            self.state = State::Tracking;
            self.expected = self.streak_next;
            self.streak = 0;
            self.stats.rebaselines += 1;
            SeqEvent::Rebaselined
        } else {
            SeqEvent::Uncertain(UncertainWhy::Settling)
        }
    }

    fn observe_tracking(&mut self, seq: u32, units: Units, now_ms: u64, limits: &Limits) -> SeqEvent {
        let d = seq.wrapping_sub(self.expected);
        if d == HALF {
            return self.enter_uncertain(UncertainWhy::Ambiguous);
        }
        if d == 0 {
            return match units {
                Units::Known(n) => {
                    self.expected = seq.wrapping_add(n);
                    SeqEvent::Continuous
                }
                Units::Unknown => self.enter_uncertain(UncertainWhy::UnknownCount),
            };
        }
        if d < HALF {
            // Forward distance.
            if d > limits.max_forward_gap {
                self.enter_uncertain(UncertainWhy::JumpTooLarge);
                // This message is the first of a potential continuous run.
                if let Units::Known(n) = units {
                    self.streak = 1;
                    self.streak_next = seq.wrapping_add(n);
                }
                return SeqEvent::Uncertain(UncertainWhy::JumpTooLarge);
            }
            if self.pending.len() >= limits.pending_gaps {
                return self.enter_uncertain(UncertainWhy::GapOverflow);
            }
            self.pending.push(Gap { start: self.expected, len: d, opened_ms: now_ms });
            self.stats.gaps_opened += 1;
            return match units {
                Units::Known(n) => {
                    self.expected = seq.wrapping_add(n);
                    SeqEvent::GapOpened(d)
                }
                Units::Unknown => {
                    self.enter_uncertain(UncertainWhy::UnknownCount);
                    SeqEvent::Uncertain(UncertainWhy::UnknownCount)
                }
            };
        }
        // Reverse distance: old or reordered.
        match units {
            Units::Known(0) => {
                self.stats.reordered += 1;
                SeqEvent::Reordered
            }
            Units::Known(n) => match self.fill(seq, n) {
                Some(filled) => {
                    self.stats.recovered_late = self.stats.recovered_late.saturating_add(u64::from(filled));
                    if self.pending.len() > limits.pending_gaps {
                        return self.enter_uncertain(UncertainWhy::GapOverflow);
                    }
                    SeqEvent::RecoveredLate(filled)
                }
                None => self.enter_uncertain(UncertainWhy::Overlap),
            },
            Units::Unknown => self.enter_uncertain(UncertainWhy::UnknownCount),
        }
    }

    /// Remove `[seq, seq+n)` from the pending gaps if it lies wholly inside one. Modular, wrap-safe.
    fn fill(&mut self, seq: u32, n: u32) -> Option<u32> {
        let idx = self.pending.iter().position(|g| {
            let off = seq.wrapping_sub(g.start);
            off < g.len && u64::from(off) + u64::from(n) <= u64::from(g.len)
        })?;
        let g = self.pending.swap_remove(idx);
        let off = seq.wrapping_sub(g.start);
        let before = off;
        let after = g.len - off - n;
        if before > 0 {
            self.pending.push(Gap { start: g.start, len: before, opened_ms: g.opened_ms });
        }
        if after > 0 {
            self.pending.push(Gap { start: seq.wrapping_add(n), len: after, opened_ms: g.opened_ms });
        }
        Some(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lim() -> Limits {
        Limits::default()
    }

    #[test]
    fn continuous_then_gap_then_timeout() {
        let l = lim();
        let mut t = SequenceTracker::default();
        assert_eq!(t.observe(100, Units::Known(5), 0, &l), SeqEvent::Baseline);
        assert_eq!(t.observe(105, Units::Known(5), 10, &l), SeqEvent::Continuous);
        assert_eq!(t.observe(115, Units::Known(1), 20, &l), SeqEvent::GapOpened(5));
        assert_eq!(t.pending_units(), 5);
        assert_eq!(t.stats().suspected_missing, 0, "inside the reorder allowance");
        assert_eq!(t.expire(20 + 2000, &l), 5);
        assert_eq!(t.stats().suspected_missing, 5);
        assert_eq!(t.pending_units(), 0);
    }

    #[test]
    fn late_arrival_splits_gap_and_never_decrements_history() {
        let l = lim();
        let mut t = SequenceTracker::default();
        t.observe(0, Units::Known(10), 0, &l);
        t.observe(20, Units::Known(1), 1, &l); // gap [10,20)
        assert_eq!(t.observe(13, Units::Known(3), 2, &l), SeqEvent::RecoveredLate(3));
        assert_eq!(t.pending_units(), 7);
        assert_eq!(t.pending_gaps(), 2);
        assert_eq!(t.stats().recovered_late, 3);
        t.expire(5000, &l);
        assert_eq!(t.stats().suspected_missing, 7);
        assert_eq!(t.stats().gaps_opened, 1);
    }

    #[test]
    fn wrap_behaves_like_unbounded_model() {
        let l = lim();
        let mut t = SequenceTracker::default();
        t.observe(u32::MAX - 2, Units::Known(2), 0, &l);
        assert_eq!(t.observe(u32::MAX, Units::Known(3), 1, &l), SeqEvent::Continuous);
        assert_eq!(t.expected(), 2);
        assert_eq!(t.observe(5, Units::Known(1), 2, &l), SeqEvent::GapOpened(3));
        // fill across the wrap point
        let mut w = SequenceTracker::default();
        w.observe(u32::MAX - 1, Units::Known(1), 0, &l);
        w.observe(4, Units::Known(1), 1, &l); // gap [MAX, 4): 5 units
        assert_eq!(w.pending_units(), 5);
        assert_eq!(w.observe(0, Units::Known(2), 2, &l), SeqEvent::RecoveredLate(2));
        assert_eq!(w.pending_units(), 3);
    }

    #[test]
    fn template_only_messages_repeat_sequence_without_gap() {
        let l = lim();
        let mut t = SequenceTracker::default();
        t.observe(50, Units::Known(0), 0, &l);
        assert_eq!(t.observe(50, Units::Known(0), 1, &l), SeqEvent::Continuous);
        assert_eq!(t.observe(50, Units::Known(4), 2, &l), SeqEvent::Continuous);
        assert_eq!(t.expected(), 54);
    }

    #[test]
    fn far_jump_needs_a_continuous_run_to_rebaseline() {
        let l = lim();
        let mut t = SequenceTracker::default();
        t.observe(0, Units::Known(1), 0, &l);
        assert_eq!(t.observe(900_000_000, Units::Known(1), 1, &l), SeqEvent::Uncertain(UncertainWhy::JumpTooLarge));
        assert_eq!(t.state(), State::Uncertain);
        assert_eq!(t.stats().suspected_missing, 0, "a far jump is not a quantified loss");
        assert!(matches!(t.observe(900_000_001, Units::Known(1), 2, &l), SeqEvent::Uncertain(_)));
        assert_eq!(t.observe(900_000_002, Units::Known(1), 3, &l), SeqEvent::Rebaselined);
        assert_eq!(t.state(), State::Tracking);
        assert_eq!(t.expected(), 900_000_003);
        assert_eq!(t.stats().rebaselines, 1);
    }

    #[test]
    fn broken_run_restarts_the_streak() {
        let l = lim();
        let mut t = SequenceTracker::default();
        t.observe(0, Units::Known(1), 0, &l);
        t.observe(2_000_000_000, Units::Known(1), 1, &l);
        t.observe(2_000_000_001, Units::Known(1), 2, &l);
        t.observe(5, Units::Known(1), 3, &l); // breaks the run
        assert_eq!(t.state(), State::Uncertain);
        t.observe(6, Units::Known(1), 4, &l);
        assert_eq!(t.observe(7, Units::Known(1), 5, &l), SeqEvent::Rebaselined);
    }

    #[test]
    fn unknown_count_makes_stream_uncertain() {
        let l = lim();
        let mut t = SequenceTracker::default();
        t.observe(0, Units::Known(3), 0, &l);
        assert_eq!(t.observe(3, Units::Unknown, 1, &l), SeqEvent::Uncertain(UncertainWhy::UnknownCount));
        assert_eq!(t.observe(10, Units::Known(1), 2, &l), SeqEvent::Uncertain(UncertainWhy::Settling));
        assert_eq!(t.observe(11, Units::Known(1), 3, &l), SeqEvent::Uncertain(UncertainWhy::Settling));
        assert_eq!(t.observe(12, Units::Known(1), 4, &l), SeqEvent::Rebaselined);
    }

    #[test]
    fn half_space_is_ambiguous_and_overlap_is_uncertain() {
        let l = lim();
        let mut t = SequenceTracker::default();
        t.observe(0, Units::Known(1), 0, &l);
        assert_eq!(t.observe(1u32.wrapping_add(HALF), Units::Known(1), 1, &l), SeqEvent::Uncertain(UncertainWhy::Ambiguous));
        let mut o = SequenceTracker::default();
        o.observe(100, Units::Known(10), 0, &l);
        assert_eq!(o.observe(105, Units::Known(2), 1, &l), SeqEvent::Uncertain(UncertainWhy::Overlap));
    }

    #[test]
    fn pending_gap_cap_marks_uncertain() {
        let l = Limits { pending_gaps: 2, ..lim() };
        let mut t = SequenceTracker::default();
        t.observe(0, Units::Known(1), 0, &l);
        t.observe(3, Units::Known(1), 1, &l);
        t.observe(6, Units::Known(1), 2, &l);
        assert_eq!(t.observe(9, Units::Known(1), 3, &l), SeqEvent::Uncertain(UncertainWhy::GapOverflow));
        assert_eq!(t.pending_gaps(), 0);
        assert_eq!(t.stats().unresolved_units, 4);
    }

    #[test]
    fn local_drop_marks_uncertain() {
        let l = lim();
        let mut t = SequenceTracker::default();
        t.observe(0, Units::Known(1), 0, &l);
        assert_eq!(t.mark_uncertain_local_drop(), SeqEvent::Uncertain(UncertainWhy::LocalDrop));
        assert_eq!(t.state(), State::Uncertain);
    }

    #[test]
    fn late_gap_splits_respect_cap_and_retain_unresolved_loss() {
        let l = Limits { pending_gaps: 2, ..lim() };
        let mut t = SequenceTracker::default();
        t.observe(0, Units::Known(1), 0, &l);
        t.observe(20, Units::Known(1), 1, &l);
        assert_eq!(t.observe(5, Units::Known(1), 2, &l), SeqEvent::RecoveredLate(1));
        assert_eq!(t.pending_gaps(), 2);
        assert_eq!(t.observe(10, Units::Known(1), 3, &l), SeqEvent::Uncertain(UncertainWhy::GapOverflow));
        assert_eq!(t.pending_gaps(), 0);
        assert_eq!(t.stats().recovered_late, 2);
        assert_eq!(t.stats().unresolved_units, 17);
    }

    #[test]
    fn recent_values_are_bounded() {
        let l = Limits { recent_messages: 4, ..lim() };
        let mut t = SequenceTracker::default();
        for i in 0..20u32 {
            t.observe(i, Units::Known(1), 0, &l);
        }
        assert_eq!(t.recent().count(), 4);
    }
}
