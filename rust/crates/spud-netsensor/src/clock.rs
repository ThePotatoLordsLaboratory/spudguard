//! Injected clocks. The core never reads a clock itself: wall time stamps `recorded_at`,
//! monotonic milliseconds drive capture watchdogs, and network time comes from packets.

use std::cell::Cell;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Wall and monotonic time source.
pub trait Clock {
    /// Wall-clock seconds since the Unix epoch (used for `recorded_at`).
    fn wall_secs(&self) -> f64;
    /// Monotonic milliseconds (used for capture heartbeat deadlines).
    fn mono_ms(&self) -> u64;
}

/// The system clock.
#[derive(Debug)]
pub struct SystemClock {
    start: Instant,
}

impl SystemClock {
    /// Start a monotonic reference now.
    pub fn new() -> Self {
        SystemClock { start: Instant::now() }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn wall_secs(&self) -> f64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64())
    }

    fn mono_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// A clock a test sets by hand, so nothing sleeps.
#[derive(Debug, Default)]
pub struct ManualClock {
    wall: Cell<f64>,
    mono: Cell<u64>,
}

impl ManualClock {
    /// Start at the given wall time and monotonic zero.
    pub fn new(wall: f64) -> Self {
        ManualClock { wall: Cell::new(wall), mono: Cell::new(0) }
    }

    /// Set wall seconds.
    pub fn set_wall(&self, wall: f64) {
        self.wall.set(wall);
    }

    /// Set monotonic milliseconds.
    pub fn set_mono(&self, ms: u64) {
        self.mono.set(ms);
    }
}

impl Clock for ManualClock {
    fn wall_secs(&self) -> f64 {
        self.wall.get()
    }

    fn mono_ms(&self) -> u64 {
        self.mono.get()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_clock_is_hand_set() {
        let clock = ManualClock::new(1_700_000_000.0);
        assert_eq!(clock.wall_secs(), 1_700_000_000.0);
        clock.set_wall(5.0);
        clock.set_mono(77);
        assert_eq!((clock.wall_secs(), clock.mono_ms()), (5.0, 77));
    }

    #[test]
    fn system_clock_is_sane() {
        let clock = SystemClock::new();
        assert!(clock.wall_secs() > 1_600_000_000.0);
        let a = clock.mono_ms();
        assert!(clock.mono_ms() >= a);
    }
}
