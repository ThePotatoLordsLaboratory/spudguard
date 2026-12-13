//! Injected clocks and deadlines (Python `time.monotonic()` deadlines,
//! `budget(deadline)` checks and SQLite progress handlers).

use crate::error::{BackupError, Result};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// Time source. Production uses [`SystemClock`]; tests inject their own.
pub trait Clock: Send + Sync + 'static {
    /// Monotonic time since an arbitrary fixed origin.
    fn monotonic(&self) -> Duration;
    /// Wall-clock seconds since the Unix epoch (Python `time.time()`).
    fn wall(&self) -> f64;
}

/// The real clocks.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

static ORIGIN: OnceLock<Instant> = OnceLock::new();

impl Clock for SystemClock {
    fn monotonic(&self) -> Duration {
        ORIGIN.get_or_init(Instant::now).elapsed()
    }

    fn wall(&self) -> f64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
    }
}

/// A clock plus an optional monotonic deadline.
#[derive(Clone)]
pub struct Budget {
    clock: Arc<dyn Clock>,
    deadline: Option<Duration>,
}

impl std::fmt::Debug for Budget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Budget").field("deadline", &self.deadline).finish()
    }
}

impl Default for Budget {
    fn default() -> Self {
        Budget::unbounded(Arc::new(SystemClock))
    }
}

impl Budget {
    /// No deadline.
    pub fn unbounded(clock: Arc<dyn Clock>) -> Self {
        Budget { clock, deadline: None }
    }

    /// Deadline at an absolute monotonic instant of `clock`.
    pub fn until(clock: Arc<dyn Clock>, deadline: Duration) -> Self {
        Budget { clock, deadline: Some(deadline) }
    }

    /// Deadline `timeout` from now.
    pub fn after(clock: Arc<dyn Clock>, timeout: Duration) -> Self {
        let deadline = clock.monotonic().saturating_add(timeout);
        Budget { clock, deadline: Some(deadline) }
    }

    /// A deadline that has already passed.
    pub fn expired(clock: Arc<dyn Clock>) -> Self {
        Budget { clock, deadline: Some(Duration::ZERO) }
    }

    /// The same clock with the earlier of this deadline and `timeout` from now
    /// (Python `min(time.monotonic()+timeout, deadline)`).
    pub fn tightened(&self, timeout: Duration) -> Budget {
        let candidate = self.clock.monotonic().saturating_add(timeout);
        let deadline = match self.deadline {
            Some(d) => d.min(candidate),
            None => candidate,
        };
        Budget { clock: Arc::clone(&self.clock), deadline: Some(deadline) }
    }

    /// The clock.
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// The deadline, if any.
    pub fn deadline(&self) -> Option<Duration> {
        self.deadline
    }

    /// Wall-clock seconds (Python `time.time()`).
    pub fn wall(&self) -> f64 {
        self.clock.wall()
    }

    /// True once the deadline has passed.
    pub fn is_expired(&self) -> bool {
        self.deadline.is_some_and(|d| self.clock.monotonic() >= d)
    }

    /// Time left; `None` without a deadline.
    pub fn remaining(&self) -> Option<Duration> {
        self.deadline.map(|d| d.saturating_sub(self.clock.monotonic()))
    }

    /// Python `budget(deadline)`: reject with `code` once expired.
    pub fn check(&self, code: &'static str) -> Result<()> {
        if self.is_expired() { Err(BackupError::rejected(code)) } else { Ok(()) }
    }

    /// Install the deadline on a SQLite connection: a progress handler that
    /// interrupts statements (every 1000 VM steps) and a busy timeout no longer
    /// than the remaining time (Python `read_connection`).
    pub fn install(&self, conn: &mut rusqlite::Connection) -> Result<()> {
        let Some(deadline) = self.deadline else { return Ok(()) };
        let remaining = self.remaining().unwrap_or(Duration::ZERO);
        conn.busy_timeout(remaining.min(Duration::from_secs(3)))?;
        let clock = Arc::clone(&self.clock);
        conn.progress_handler(1000, Some(move || clock.monotonic() >= deadline))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Manual(AtomicU64);
    impl Clock for Manual {
        fn monotonic(&self) -> Duration {
            Duration::from_millis(self.0.load(Ordering::SeqCst))
        }
        fn wall(&self) -> f64 {
            1_800_000_000.0
        }
    }

    #[test]
    fn deadline_checks_and_tightening() {
        let clock = Arc::new(Manual(AtomicU64::new(1000)));
        let b = Budget::after(clock.clone(), Duration::from_millis(500));
        assert!(b.check("x_deadline").is_ok());
        clock.0.store(1500, Ordering::SeqCst);
        assert_eq!(b.check("x_deadline").unwrap_err().code(), "x_deadline");
        let t = Budget::unbounded(clock.clone()).tightened(Duration::from_millis(10));
        assert_eq!(t.deadline(), Some(Duration::from_millis(1510)));
        assert!(Budget::expired(clock).is_expired());
    }
}
