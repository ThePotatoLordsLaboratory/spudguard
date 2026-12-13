//! Mirrored-packet duplicate filter with fixed memory.
//!
//! A SPAN/mirror session can deliver the same frame twice (ingress and egress copies, or two
//! mirror sessions). Counting both would double every size and packet counter. This filter drops
//! a frame that is byte-for-byte identical to one already seen on the **same link scope** within a
//! short window.
//!
//! Interpretation chosen here (the specification leaves the window to qualification):
//!
//! * Identity is the whole captured frame plus the link label (SHA-256, truncated to 128 bits), so
//!   a differing TTL, MAC, VLAN tag or checksum makes frames distinct: a copy altered in transit is
//!   **not** recognised. Failing to collapse a duplicate is the safe direction; merging two real
//!   packets is not.
//! * Only the same link scope collapses. The same bytes on two different links are two packets.
//! * The window is short (default 1 ms): genuine retransmissions are far apart. A sender that emits
//!   byte-identical datagrams back to back inside the window would be undercounted, which is why
//!   the filter is **off by default** and every drop is counted.
//! * Memory is `capacity` fingerprints plus their order queue; nothing else grows. When the table is
//!   full the oldest entry is evicted, and an eviction of an entry still inside the window is
//!   counted because a duplicate of that frame could then pass undetected.

use crate::error::SensorError;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};

/// Largest filter table accepted.
pub const MAX_CAPACITY: usize = 65_536;
/// Longest duplicate window accepted (nanoseconds).
pub const MAX_WINDOW_NS: u64 = 100_000_000;
/// Window used by [`MirrorDedupConfig::new`] (nanoseconds).
pub const DEFAULT_WINDOW_NS: u64 = 1_000_000;
/// Table size used by [`MirrorDedupConfig::new`].
pub const DEFAULT_CAPACITY: usize = 4_096;

type Fingerprint = [u8; 16];

/// Duplicate-filter settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MirrorDedupConfig {
    /// Frames identical within this many nanoseconds are duplicates.
    pub window_ns: u64,
    /// Fingerprints kept.
    pub capacity: usize,
}

impl MirrorDedupConfig {
    /// Default window and capacity.
    pub fn new() -> Self {
        MirrorDedupConfig { window_ns: DEFAULT_WINDOW_NS, capacity: DEFAULT_CAPACITY }
    }

    /// Reject a zero or oversized window or table.
    pub fn validate(&self) -> Result<(), SensorError> {
        if self.window_ns == 0 || self.window_ns > MAX_WINDOW_NS || self.capacity == 0 || self.capacity > MAX_CAPACITY {
            return Err(SensorError::ConfigInvalid);
        }
        Ok(())
    }
}

impl Default for MirrorDedupConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// What the filter decided about one frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    /// The frame repeats one seen inside the window on the same link.
    pub duplicate: bool,
    /// An entry still inside the window was evicted to make room.
    pub evicted_live: bool,
}

/// The filter.
#[derive(Debug)]
pub struct MirrorDedup {
    cfg: MirrorDedupConfig,
    seen: HashMap<Fingerprint, u64>,
    order: VecDeque<(u64, Fingerprint)>,
    /// Network time of the newest frame judged (see the clock-step rule in [`MirrorDedup::check`]).
    latest: Option<u64>,
}

fn fingerprint(link: u32, frame: &[u8]) -> Fingerprint {
    let mut hasher = Sha256::new();
    hasher.update(link.to_le_bytes());
    hasher.update(frame);
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    for (slot, byte) in out.iter_mut().zip(digest.iter()) {
        *slot = *byte;
    }
    out
}

impl MirrorDedup {
    /// Build a filter; the configuration must validate.
    pub fn new(cfg: MirrorDedupConfig) -> Result<Self, SensorError> {
        cfg.validate()?;
        Ok(MirrorDedup {
            cfg,
            seen: HashMap::with_capacity(cfg.capacity),
            order: VecDeque::with_capacity(cfg.capacity),
            latest: None,
        })
    }

    /// Fingerprints currently held (never above the configured capacity).
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Judge one frame at network time `ts_ns` on link label `link`.
    ///
    /// Time going backwards (the sensor passes a wall-clock step back through unchanged) empties
    /// the table first. Entries stamped by the old clock would otherwise lie in the new clock's
    /// future: every later copy of their bytes looked "inside the window" (a real packet dropped as
    /// a duplicate, the unsafe direction), and they blocked the age-out walk so the order queue
    /// grew past `capacity`. Forgetting them is the safe direction: a
    /// mirror copy straddling the step is counted twice, and the step itself is already counted
    /// (`clock_steps_back`).
    pub fn check(&mut self, ts_ns: u64, link: u32, frame: &[u8]) -> Verdict {
        if self.latest.is_some_and(|latest| ts_ns < latest) {
            self.seen.clear();
            self.order.clear();
        }
        self.latest = Some(ts_ns);
        // Drop entries that aged out of the window.
        while let Some(&(t, fp)) = self.order.front() {
            if ts_ns.saturating_sub(t) <= self.cfg.window_ns {
                break;
            }
            self.order.pop_front();
            if self.seen.get(&fp) == Some(&t) {
                self.seen.remove(&fp);
            }
        }
        let fp = fingerprint(link, frame);
        if let Some(&first) = self.seen.get(&fp)
            && ts_ns.saturating_sub(first) <= self.cfg.window_ns
        {
            // The first copy keeps anchoring the window, so a third copy is also a duplicate.
            return Verdict { duplicate: true, evicted_live: false };
        }
        let mut evicted_live = false;
        while self.seen.len() >= self.cfg.capacity {
            let Some((t, old)) = self.order.pop_front() else { break };
            if self.seen.get(&old) == Some(&t) {
                self.seen.remove(&old);
                evicted_live = true;
            }
        }
        self.seen.insert(fp, ts_ns);
        self.order.push_back((ts_ns, fp));
        Verdict { duplicate: false, evicted_live }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(window_ns: u64, capacity: usize) -> MirrorDedup {
        MirrorDedup::new(MirrorDedupConfig { window_ns, capacity }).unwrap()
    }

    #[test]
    fn identical_frame_inside_the_window_is_a_duplicate() {
        let mut f = filter(1_000, 16);
        assert!(!f.check(100, 1, b"frame").duplicate);
        assert!(f.check(600, 1, b"frame").duplicate);
        assert!(f.check(1_100, 1, b"frame").duplicate, "window is anchored on the first copy");
        assert!(!f.check(1_101, 1, b"frame").duplicate, "after the window the frame is new again");
    }

    #[test]
    fn different_bytes_or_different_link_are_not_duplicates() {
        let mut f = filter(1_000, 16);
        assert!(!f.check(0, 1, b"frame-a").duplicate);
        assert!(!f.check(1, 1, b"frame-b").duplicate);
        assert!(!f.check(2, 2, b"frame-a").duplicate, "same bytes on another link are another packet");
        assert!(f.check(3, 1, b"frame-a").duplicate);
    }

    #[test]
    fn memory_is_bounded_and_live_evictions_are_reported() {
        let mut f = filter(1_000_000, 4);
        let mut live = 0;
        for i in 0u32..100 {
            let v = f.check(u64::from(i), 1, &i.to_le_bytes());
            live += u32::from(v.evicted_live);
            assert!(f.len() <= 4 && f.order.len() <= 4 + 1);
        }
        assert_eq!(f.len(), 4);
        assert_eq!(live, 96, "every insert past capacity evicted an entry still inside the window");
        // The oldest frames were forgotten: their repeat is not recognised (and that was counted).
        assert!(!f.check(100, 1, &0u32.to_le_bytes()).duplicate);
    }

    #[test]
    fn aged_entries_leave_without_counting_as_live_evictions() {
        let mut f = filter(10, 2);
        f.check(0, 1, b"a");
        f.check(1, 1, b"b");
        let v = f.check(1_000, 1, b"c");
        assert!(!v.duplicate && !v.evicted_live);
        assert_eq!(f.len(), 1);
    }

    #[test]
    fn a_clock_step_back_never_makes_a_later_frame_a_duplicate() {
        let mut f = filter(1_000, 16);
        assert!(!f.check(10_000_000, 1, b"frame").duplicate);
        // The wall clock stepped back: the next copy of these bytes is a new packet, not a mirror copy.
        assert!(!f.check(5_000, 1, b"frame").duplicate, "an entry from the old clock's future matched");
        assert!(f.check(5_500, 1, b"frame").duplicate, "duplicates inside the new clock's window still collapse");
        assert!(!f.check(7_000, 1, b"frame").duplicate);
    }

    #[test]
    fn the_order_queue_stays_bounded_across_a_clock_step_back() {
        let mut f = filter(10, 4);
        f.check(1_000_000, 1, b"before the step");
        for i in 0u64..100 {
            f.check(i * 20, 1, b"after the step");
            assert!(f.order.len() <= 4 && f.len() <= 4, "order queue {} entries for capacity 4", f.order.len());
        }
    }

    #[test]
    fn config_is_validated() {
        for (window_ns, capacity) in [(0, 8), (MAX_WINDOW_NS + 1, 8), (1, 0), (1, MAX_CAPACITY + 1)] {
            assert!(MirrorDedup::new(MirrorDedupConfig { window_ns, capacity }).is_err());
        }
        assert!(MirrorDedup::new(MirrorDedupConfig::new()).is_ok());
    }
}
