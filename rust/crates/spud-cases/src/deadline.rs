//! Monotonic deadlines (Python `archive_segments.budget` and `bounded_writer`).
//!
//! A deadline bounds both Rust-side loops ([`Deadline::check`]) and SQLite work:
//! [`with_bounds`] installs a progress handler that interrupts statements past
//! the deadline and lowers the busy timeout to the remaining budget, restoring
//! both afterwards. The clock is injectable so tests never sleep.

use crate::error::Result;
use rusqlite::Connection;
use spud_proto::Rejected;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The rejection code for an exhausted budget.
pub const DEADLINE_CODE: &str = "segment_query_deadline";

/// Monotonic clock source.
pub type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

/// A point on a monotonic clock after which work must stop.
#[derive(Clone)]
pub struct Deadline {
    at: Instant,
    clock: Clock,
}

impl std::fmt::Debug for Deadline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Deadline").field("remaining", &self.remaining()).finish()
    }
}

impl Deadline {
    /// `now + budget` on the real monotonic clock.
    pub fn after(budget: Duration) -> Self {
        let now = Instant::now();
        Deadline { at: now.checked_add(budget).unwrap_or(now), clock: Arc::new(Instant::now) }
    }

    /// A deadline at `at` on the real monotonic clock.
    pub fn at(at: Instant) -> Self {
        Deadline { at, clock: Arc::new(Instant::now) }
    }

    /// A deadline on an injected clock (tests).
    pub fn with_clock(at: Instant, clock: Clock) -> Self {
        Deadline { at, clock }
    }

    /// Already expired (Python `deadline=time.monotonic()-1`).
    pub fn expired_now() -> Self {
        let now = Instant::now();
        Deadline { at: now, clock: Arc::new(move || now.checked_add(Duration::from_secs(1)).unwrap_or(now)) }
    }

    /// True once the clock has reached the deadline.
    pub fn is_expired(&self) -> bool {
        (self.clock)() >= self.at
    }

    /// Remaining budget (zero once expired).
    pub fn remaining(&self) -> Duration {
        self.at.saturating_duration_since((self.clock)())
    }

    /// `Err(segment_query_deadline)` once expired.
    pub fn check(&self) -> std::result::Result<(), Rejected> {
        if self.is_expired() { Err(Rejected::new(DEADLINE_CODE)) } else { Ok(()) }
    }
}

/// Python `budget(deadline)`.
pub fn budget(deadline: Option<&Deadline>) -> std::result::Result<(), Rejected> {
    deadline.map_or(Ok(()), Deadline::check)
}

/// Current `PRAGMA busy_timeout` in milliseconds.
pub fn busy_timeout_ms(conn: &Connection) -> Result<i64> {
    Ok(conn.query_row("PRAGMA busy_timeout", [], |r| r.get::<_, i64>(0))?)
}

fn set_busy_ms(conn: &Connection, ms: i64) -> Result<()> {
    let ms = u64::try_from(ms.max(0)).unwrap_or(0);
    conn.busy_timeout(Duration::from_millis(ms))?;
    Ok(())
}

/// Install a progress handler that interrupts statements past `deadline`.
pub fn install_progress(conn: &mut Connection, deadline: &Deadline) -> Result<()> {
    let d = deadline.clone();
    conn.progress_handler(1000, Some(move || d.is_expired()))?;
    Ok(())
}

/// Remove any progress handler.
pub fn remove_progress(conn: &mut Connection) -> Result<()> {
    conn.progress_handler(0, None::<fn() -> bool>)?;
    Ok(())
}

/// Python `bounded_writer`: check the budget, then run `f` with the busy timeout
/// lowered to `min(previous, remaining)` and a deadline progress handler, and
/// restore both afterwards (also on error).
pub fn with_bounds<C, T>(conn: &mut C, deadline: Option<&Deadline>, f: impl FnOnce(&mut C) -> Result<T>) -> Result<T>
where
    C: std::ops::DerefMut<Target = Connection>,
{
    budget(deadline)?;
    let Some(d) = deadline else { return f(conn) };
    let previous = busy_timeout_ms(conn)?;
    let remaining = i64::try_from(d.remaining().as_millis()).unwrap_or(i64::MAX);
    install_progress(conn, d)?;
    let result = set_busy_ms(conn, previous.min(remaining)).and_then(|()| f(conn));
    let restore_progress = remove_progress(conn);
    let restore_busy = set_busy_ms(conn, previous);
    let value = result?;
    restore_progress?;
    restore_busy?;
    Ok(value)
}
