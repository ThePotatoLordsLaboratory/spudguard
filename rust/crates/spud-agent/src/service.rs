//! Continuous supervised service mode (`--supervise --service`).
//!
//! Runs paced supervisor turns until SIGTERM or SIGINT. A signal is observed
//! only between turns, and every turn commits admission and cursor movement in
//! the same transactions as the finite modes, so stopping never splits a
//! record from its cursor. Shutdown order: stop scheduling, cancel and join the
//! uplink worker (an in-flight batch stays in the spool and is resent with the
//! same sequence), record the stop, drop the supervisor (closing SQLite, which
//! checkpoints its WAL, and finalizing the box). Restart resumes from the durable cursors.
//!
//! Pacing: one turn per `tick_ms` (>= 1 s) on a monotonic interval with missed
//! ticks skipped, so a slow or failing manager cannot cause a busy loop; the
//! uplink worker has its own durable 1 s..60 s exponential backoff.
//!
//! A turn that fails only because the state database stayed locked past its
//! busy timeout (another connection, such as the uplink worker, holding the
//! write lock through a slow disk sync) is retried on the next turn, logged
//! and counted (`service_busy_turns`); every cursor and admission commits in
//! its own transaction, so a failed turn leaves nothing half-done.
//! [`MAX_BUSY_TURNS`] consecutive busy turns end the loop with the error. The
//! uplink worker's own scheduling write is treated the same way
//! (`uplink_busy_ticks`), and so is its attempt bookkeeping, inside the worker
//! (`uplink_accounting_busy`, [`crate::worker::MAX_BUSY_ACCOUNTING`]).
//!
//! systemd: when `NOTIFY_SOCKET` is set the service sends `READY=1` after the
//! first turn, `WATCHDOG=1` after every turn while the collectors and the uplink
//! show that they work ([`watchdog`]) and `STOPPING=1` on
//! shutdown. Without it nothing is sent. No other socket is opened here.
mod watchdog;

use crate::{
    error::{AgentError, reject},
    supervisor::{Cancellation, Supervisor, Tick},
    worker::{Worker, WorkerClock},
};
use std::{future::Future, time::Duration};
use watchdog::{Ping, Watchdog};

/// Why the loop stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// A stop signal (or the caller's stop future) ended the loop.
    Stopped,
    /// The optional turn limit was reached (tests and measurement only).
    TurnLimit,
}

/// Consecutive busy-only turn failures tolerated before the loop stops.
pub const MAX_BUSY_TURNS: u32 = 10;

/// True when an error is SQLite busy/locked and nothing else.
pub fn retryable_busy(e: &AgentError) -> bool {
    matches!(e, AgentError::Store(s) if s.is_busy())
}

/// Add the two uplink events that are visible under the default log filter.
pub fn log_filter(mut filter: tracing_subscriber::EnvFilter) -> tracing_subscriber::EnvFilter {
    for spec in ["spud_agent::upload_once=warn", "spud_agent::uplink_deferral=info"] {
        if let Ok(directive) = spec.parse() {
            filter = filter.add_directive(directive);
        }
    }
    filter
}

/// Service report for logs and tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    pub exit: Exit,
    pub turns: u64,
}

/// Best-effort systemd notification over `$NOTIFY_SOCKET` (datagram).
pub fn sd_notify(state: &str) {
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else { return };
    let Ok(sock) = std::os::unix::net::UnixDatagram::unbound() else { return };
    let bytes = path.as_encoded_bytes();
    if let Some(name) = bytes.strip_prefix(b"@") {
        use std::os::linux::net::SocketAddrExt;
        if let Ok(addr) = std::os::unix::net::SocketAddr::from_abstract_name(name) {
            let _ = sock.send_to_addr(state.as_bytes(), &addr);
        }
    } else if bytes.first() == Some(&b'/') {
        let _ = sock.send_to(state.as_bytes(), std::path::Path::new(&path));
    }
}

fn wall_ms() -> Result<i64, AgentError> {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| reject("clock_reversed"))?;
    i64::try_from(n.as_millis()).map_err(|_| reject("clock_range"))
}

/// Install SIGTERM/SIGINT handlers now (inside a runtime); the returned
/// future resolves on the first of either.
pub fn termination_handlers() -> Result<impl Future<Output = Result<(), AgentError>>, AgentError> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! {
            _ = term.recv() => {},
            _ = int.recv() => {},
        }
        Ok(())
    })
}

/// Run until `stop` resolves (or `max_turns`, when given). Must be called
/// from a current-thread runtime's `block_on`. Turn errors end the loop with
/// that error after the same orderly shutdown.
pub async fn run(
    s: &mut Supervisor,
    mut worker: Option<Worker>,
    stop: impl Future<Output = Result<(), AgentError>>,
    max_turns: Option<u64>,
) -> Result<Report, AgentError> {
    let start = wall_ms()?;
    let clock = WorkerClock::new(start, std::time::Instant::now());
    let cancel = Cancellation::default();
    let period = Duration::from_millis(u64::try_from(s.tick_ms()).map_err(|_| reject("supervisor_config"))?);
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tokio::pin!(stop);
    let mut turns = 0u64;
    let mut ready = false;
    let mut busy_turns = 0u32;
    let mut busy_ticks = 0u32;
    let mut watchdog = Watchdog::new(s.source_ids(), worker.is_some(), s.tick_ms(), start)?;
    let result: Result<Exit, AgentError> = async {
        loop {
            if max_turns.is_some_and(|m| turns >= m) {
                return Ok(Exit::TurnLimit);
            }
            tokio::select! { biased;
                r = &mut stop => { r?; cancel.cancel(); return Ok(Exit::Stopped); }
                _ = interval.tick() => {}
            }
            let ping =
                watched_tick(s, worker.as_mut(), &clock, &cancel, &mut busy_turns, &mut busy_ticks, &mut watchdog)?;
            turns = turns.saturating_add(1);
            if !ready {
                sd_notify("READY=1");
                ready = true;
            }
            if ping {
                sd_notify("WATCHDOG=1");
            }
        }
    }
    .await;
    sd_notify("STOPPING=1");
    // Repeated audit commands counted so far are summarized before the stop.
    if let Ok(now) = wall_ms()
        && let Err(e) = s.flush_coalesced(now)
    {
        tracing::warn!(code = e.code(), "audit_coalesce_stop_deferred");
    }
    // Join the uplink first: cancellation leaves unacknowledged rows intact.
    let stopped = worker.map(Worker::stop).transpose();
    // A counter, not a latch: an orderly stop is not a fault condition.
    let recorded = crate::state::bump(s.db(), "service_stops", 1);
    if let Some(ring) = s.blackbox_mut() {
        ring.log_proof_close_on_drop();
    }
    let exit = result?;
    stopped?;
    recorded?;
    Ok(Report { exit, turns })
}

/// What one turn of the loop showed, for the watchdog.
#[derive(Debug, Default)]
pub(crate) struct Turn {
    /// The supervisor's turn; `None` when it was skipped on a busy database.
    collected: Option<Tick>,
    uplink: UplinkTurn,
}

/// What a turn of the loop showed of the uplink worker.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum UplinkTurn {
    /// There is no uplink.
    #[default]
    None,
    /// It had nothing in hand when the turn began.
    Idle,
    /// It came back from an attempt: how many so far.
    Completed(u64),
    /// An attempt is out, or the turn could not look.
    Waiting,
}

/// One turn, and whether the watchdog may be pinged after it.
fn watched_tick(
    s: &mut Supervisor,
    worker: Option<&mut Worker>,
    clock: &WorkerClock,
    cancel: &Cancellation,
    busy_turns: &mut u32,
    busy_ticks: &mut u32,
    watchdog: &mut Watchdog,
) -> Result<bool, AgentError> {
    let turn = tick(s, worker, clock, cancel, busy_turns, busy_ticks)?;
    let now = clock.now();
    watchdog.note(&turn, now)?;
    Ok(match watchdog.ask(now) {
        Ping::Send => true,
        Ping::Withhold { began } => {
            if began {
                // Best effort: the database may be what is stuck.
                let _ = crate::state::bump(s.db(), "service_watchdog_stalls", 1);
            }
            false
        }
    })
}

pub(crate) fn tick(
    s: &mut Supervisor,
    worker: Option<&mut Worker>,
    clock: &WorkerClock,
    cancel: &Cancellation,
    busy_turns: &mut u32,
    busy_ticks: &mut u32,
) -> Result<Turn, AgentError> {
    let now = clock.now();
    let mut turn = Turn::default();
    match s.tick(now, cancel) {
        Ok(collected) => {
            *busy_turns = 0;
            turn.collected = Some(collected);
        }
        Err(e) if retryable_busy(&e) && *busy_turns < MAX_BUSY_TURNS => {
            *busy_turns += 1;
            tracing::warn!(code = e.code(), busy_turns = *busy_turns, "turn_busy_retry");
            // Best effort: the database may still be locked.
            let _ = crate::state::bump(s.db(), "service_busy_turns", 1);
        }
        Err(e) => return Err(e),
    }
    if let Some(w) = worker {
        let (idle, before) = (!w.in_flight(), w.completions());
        let looked = w.tick_with_clock(now, clock);
        turn.uplink = if w.completions() > before {
            UplinkTurn::Completed(w.completions())
        } else if idle && looked.is_ok() {
            UplinkTurn::Idle
        } else {
            UplinkTurn::Waiting
        };
        match looked {
            Ok(()) => *busy_ticks = 0,
            Err(e) if retryable_busy(&e) && *busy_ticks < MAX_BUSY_TURNS => {
                *busy_ticks += 1;
                tracing::warn!(code = e.code(), busy_ticks = *busy_ticks, "uplink_tick_busy_retry");
                let _ = crate::state::bump(s.db(), "uplink_busy_ticks", 1);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(turn)
}

/// When `<state_dir>/enrollment.json` exists, the configured device and epoch
/// must match it; a service never runs under an identity other than the one
/// it enrolled with. Absent record: unchanged behaviour (pre-enrolled installs).
pub fn check_enrollment(state_dir: &std::path::Path, device: &str, epoch: i64) -> Result<(), AgentError> {
    let Some(e) = crate::enroll::Enrollment::load(state_dir)? else { return Ok(()) };
    let parse = |d: &str| spud_wire::ids::DeviceId::parse(d).map_err(|_| reject("enrollment_mismatch"));
    if parse(&e.device)? == parse(device)? && e.epoch == epoch {
        Ok(())
    } else {
        Err(reject("enrollment_mismatch"))
    }
}
