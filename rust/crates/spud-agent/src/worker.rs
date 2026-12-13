//! One joined worker, one queued attempt, one completion. No locks around
//! network I/O, no thread per retry, no detached shutdown or infinite retry.
//!
//! When to connect: never for an empty spool; at once when a full batch (64 records) waits;
//! otherwise once the first waiting record has waited [`UploadAttempt::batch_wait_ms`]. So a
//! quiet agent connects about once a minute (its heartbeat record), not every few seconds,
//! and a busy one sends a few seconds' records per session. Failures still back off 1–60 s.
//! Both threads keep one state connection each instead of opening the database per step.
use crate::{AgentError, error::reject, state, uplink::MANAGER_BUSY};
use spud_store::rusqlite::{Connection, OptionalExtension, params};
use std::{
    path::PathBuf,
    sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
    thread::JoinHandle,
    time::Instant,
};
pub trait UploadAttempt: Send + 'static {
    fn attempt(&mut self, now: i64, cancel: tokio_util::sync::CancellationToken) -> Result<usize, AgentError>;
    /// `Some(ms)`: attempt only while the spool holds records, and only once a full batch
    /// waits or the first record has waited `ms`. `None` (the default): every due tick.
    fn batch_wait_ms(&self) -> Option<i64> {
        None
    }
}
/// Records that make a full batch: sent without waiting.
const FULL_BATCH: i64 = 64;
/// Attempts in a row whose bookkeeping found the state database busy (locked past its
/// busy timeout by another connection, such as the supervisor through a slow disk sync)
/// before the uplink is failed as `uplink_state_failed`. Each is counted in
/// `uplink_accounting_busy`; the spool is untouched by it, so the next attempt resends.
pub const MAX_BUSY_ACCOUNTING: u32 = 10;
const MAX_DEFERRAL_RUN_MS: i64 = 900_000;

/// The supervisor and worker share a monotonic clock projected onto the startup wall time.
#[derive(Clone)]
pub struct WorkerClock {
    start_ms: i64,
    begun: Option<Instant>,
    #[cfg(test)]
    manual: Option<std::sync::Arc<std::sync::atomic::AtomicI64>>,
}

impl WorkerClock {
    pub fn new(start_ms: i64, begun: Instant) -> Self {
        Self {
            start_ms,
            begun: Some(begun),
            #[cfg(test)]
            manual: None,
        }
    }

    /// A clock the test moves.
    #[cfg(test)]
    pub(crate) fn manual(time: std::sync::Arc<std::sync::atomic::AtomicI64>) -> Self {
        Self { start_ms: 0, begun: None, manual: Some(time) }
    }

    pub fn now(&self) -> i64 {
        #[cfg(test)]
        if let Some(manual) = &self.manual {
            return manual.load(std::sync::atomic::Ordering::Relaxed);
        }
        let elapsed = self.begun.map_or(0, |begun| i64::try_from(begun.elapsed().as_millis()).unwrap_or(i64::MAX));
        self.start_ms.saturating_add(elapsed)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct RetryDeadlines {
    failure: i64,
    deferral: i64,
}

impl RetryDeadlines {
    fn next(self) -> i64 {
        // Dispatch at the later of the independent failure and deferral deadlines.
        self.failure.max(self.deferral)
    }

    fn rebase(self, sample_ms: i64, now: i64) -> Self {
        let rebase = |deadline: i64| now.saturating_add(deadline.saturating_sub(sample_ms).max(0));
        Self { failure: rebase(self.failure), deferral: rebase(self.deferral) }
    }
}

/// Only installed on the first deferral. Ordinary failures leave the episode intact.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Deferral {
    start_run_ms: i64,
    delay_ms: i64,
    successes: i64,
    deadlines: RetryDeadlines,
    sample_ms: i64,
}

impl Deferral {
    fn load(db: &Connection) -> Result<Option<Self>, AgentError> {
        // Ignore the unpublished shape whose deadlines have no sample.
        if !state::table_exists(db, "endpoint_uplink_deferral_schedule")?
            || !state::has_column(db, "endpoint_uplink_deferral_schedule", "sample_ms")?
        {
            return Ok(None);
        }
        let episode = db.query_row(
            "SELECT start_run_ms,delay_ms,successes,failure_ms,deferral_ms,sample_ms
             FROM endpoint_uplink_deferral_schedule WHERE id=1",
            [],
            |r| Ok(Self {
                start_run_ms: r.get(0)?,
                delay_ms: r.get(1)?,
                successes: r.get(2)?,
                deadlines: RetryDeadlines { failure: r.get(3)?, deferral: r.get(4)? },
                sample_ms: r.get(5)?,
            }),
        ).optional()?;
        // This detects successes recorded by the worker counter. Older one-shot
        // deliveries and successes after counter saturation are outside this check.
        let successes = Self::successes(db)?;
        Ok(episode.filter(|episode| episode.successes == successes))
    }

    fn successes(db: &Connection) -> Result<i64, AgentError> {
        Ok(i64::try_from(state::counter(db, "uplink_attempt_success")?).unwrap_or(i64::MAX))
    }

    fn record(
        db: &Connection,
        now: i64,
        previous: Option<Self>,
        failure_floor: i64,
    ) -> Result<Option<Self>, AgentError> {
        let run = i64::try_from(state::counter(db, state::RUN_MS)?).unwrap_or(i64::MAX);
        let start_run_ms = previous.map_or(run, |episode| episode.start_run_ms);
        if run.saturating_sub(start_run_ms) > MAX_DEFERRAL_RUN_MS {
            return Ok(None);
        }
        let delay_ms = previous.map_or(5000, |episode| (episode.delay_ms * 2).min(60_000));
        let successes = match previous {
            Some(episode) => episode.successes,
            None => {
                Self::create_table(db)?;
                Self::successes(db)?
            }
        };
        let mut deadlines = previous.map_or(RetryDeadlines { failure: 0, deferral: 0 }, |episode| episode.deadlines);
        deadlines.failure = deadlines.failure.max(failure_floor);
        deadlines.deferral = deadlines.deferral.max(now.saturating_add(delay_ms));
        let episode = Self { start_run_ms, delay_ms, successes, deadlines, sample_ms: now };
        episode.save(db)?;
        state::bump(db, "uplink_deferrals", 1)?;
        Ok(Some(episode))
    }

    fn create_table(db: &Connection) -> Result<(), AgentError> {
        if state::table_exists(db, "endpoint_uplink_deferral_schedule")?
            && !state::has_column(db, "endpoint_uplink_deferral_schedule", "sample_ms")?
        {
            // Replace the unpublished shape only when committing a fresh episode.
            db.execute_batch("DROP TABLE endpoint_uplink_deferral_schedule;")?;
        }
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS endpoint_uplink_deferral_schedule(
                id INTEGER PRIMARY KEY CHECK(id=1), start_run_ms INTEGER NOT NULL CHECK(start_run_ms>=0),
                delay_ms INTEGER NOT NULL CHECK(delay_ms BETWEEN 5000 AND 60000),
                successes INTEGER NOT NULL CHECK(successes>=0), failure_ms INTEGER NOT NULL CHECK(failure_ms>=0),
                deferral_ms INTEGER NOT NULL CHECK(deferral_ms>=0),
                sample_ms INTEGER NOT NULL CHECK(sample_ms>=0));",
        )?;
        Ok(())
    }

    fn save(self, db: &Connection) -> Result<(), AgentError> {
        db.execute(
            "INSERT OR REPLACE INTO endpoint_uplink_deferral_schedule VALUES(1,?1,?2,?3,?4,?5,?6)",
            params![
                self.start_run_ms,
                self.delay_ms,
                self.successes,
                self.deadlines.failure,
                self.deadlines.deferral,
                self.sample_ms
            ],
        )?;
        Ok(())
    }

    fn save_deadlines(self, db: &Connection) -> Result<(), AgentError> {
        db.execute(
            "UPDATE endpoint_uplink_deferral_schedule SET failure_ms=?1,deferral_ms=?2,sample_ms=?3 WHERE id=1",
            params![self.deadlines.failure, self.deadlines.deferral, self.sample_ms],
        )?;
        Ok(())
    }
}

struct Request {
    turn_ms: i64,
    clock: WorkerClock,
    deferral: Option<Deferral>,
}

#[derive(Debug, PartialEq)]
enum Completion {
    Recorded(Result<usize, &'static str>),
    Deferred {
        received: i64,
        episode: Deferral,
    },
    Scheduled {
        result: Result<usize, &'static str>,
        next: i64,
        backoff: i64,
        deferral: Option<Deferral>,
    },
    /// The attempt ran, but its bookkeeping could not commit: the database stayed busy.
    AccountingBusy,
    AccountingFailed,
}
impl UploadAttempt for crate::runtime::UploadSettings {
    fn attempt(&mut self, now: i64, cancel: tokio_util::sync::CancellationToken) -> Result<usize, AgentError> {
        crate::runtime::upload_cached(self, now, cancel)
    }
    fn batch_wait_ms(&self) -> Option<i64> {
        Some(i64::try_from(self.uplink.batch_wait_ms).unwrap_or(60_000))
    }
}
pub struct Worker {
    tx: Option<SyncSender<Request>>,
    rx: Receiver<Completion>,
    join: Option<JoinHandle<()>>,
    cancel: tokio_util::sync::CancellationToken,
    busy: bool,
    next: i64,
    backoff: i64,
    shared_sample_ms: i64,
    deferral: Option<Deferral>,
    receipt_schedule: bool,
    last_tick: Option<i64>,
    state_failed: bool,
    db: spud_store::Db,
    batch_wait: Option<i64>,
    /// When the spool was first seen holding records since the last successful attempt.
    waiting_since: Option<i64>,
    /// Busy bookkeeping in a row, and busy ones not yet counted in the state.
    busy_accounting: u32,
    busy_uncounted: u64,
    /// Attempts the worker came back from.
    completions: u64,
}
impl Worker {
    pub fn start(adapter: impl UploadAttempt, state: PathBuf) -> Result<Self, AgentError> {
        crate::blackbox::require_ordinary_store(&state)?;
        Self::start_admitted(adapter, state)
    }

    pub(crate) fn start_supervised(adapter: crate::runtime::UploadSettings, state: PathBuf) -> Result<Self, AgentError> {
        Self::start_admitted(adapter, state)
    }

    fn start_admitted(mut adapter: impl UploadAttempt, state: PathBuf) -> Result<Self, AgentError> {
        let db = state::open_uplink_state(&state, 0)?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS endpoint_uplink(id INTEGER PRIMARY KEY CHECK(id=1), next_ms INTEGER NOT NULL, backoff_ms INTEGER NOT NULL); INSERT OR IGNORE INTO endpoint_uplink VALUES(1,0,1000); CREATE TABLE IF NOT EXISTS endpoint_uplink_clock(id INTEGER PRIMARY KEY CHECK(id=1),last_ms INTEGER NOT NULL);")?;
        let (next, backoff): (i64, i64) =
            db.query_row("SELECT next_ms,backoff_ms FROM endpoint_uplink WHERE id=1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
        if next < 0 || !(1000..=60000).contains(&backoff) {
            return Err(reject("uplink_state_invalid"));
        }
        // Old state encoded the dispatch/completion sample as next-backoff.
        // Adopt it once; future evidence/attempt counters are never rewritten.
        db.execute("INSERT OR IGNORE INTO endpoint_uplink_clock VALUES(1,?1)", [next.saturating_sub(backoff).max(-1)])?;
        let shared_sample_ms: i64 =
            db.query_row("SELECT last_ms FROM endpoint_uplink_clock WHERE id=1", [], |r| r.get(0))?;
        if shared_sample_ms < -1 {
            return Err(reject("uplink_state_invalid"));
        }
        let deferral = Deferral::load(&db)?;
        let batch_wait = adapter.batch_wait_ms();
        let (tx, requests) = mpsc::sync_channel::<Request>(1);
        let (done, rx) = mpsc::sync_channel(1);
        let cancel = tokio_util::sync::CancellationToken::new();
        let child = cancel.clone();
        let worker_state = state.clone();
        let join = std::thread::Builder::new().name("spud-uplink".into()).spawn(move || {
            let mut accounting: Option<spud_store::Db> = None;
            while let Ok(Request { turn_ms: now, clock, mut deferral }) = requests.recv() {
                if child.is_cancelled() {
                    break;
                }
                let result = adapter.attempt(now, child.clone()).map_err(|e| e.code());
                let received = clock.now();
                let persisted = (|| {
                    if accounting.is_none() {
                        accounting = Some(state::open_uplink_state(&worker_state, now)?);
                    }
                    let db = accounting.as_mut().ok_or_else(|| reject("uplink_state_failed"))?;
                    let db = db.immediate()?;
                    state::bump(&db, "uplink_attempts", 1)?;
                    let (reserved, previous): (i64, i64) =
                        db.query_row("SELECT next_ms,backoff_ms FROM endpoint_uplink WHERE id=1", [], |r| {
                            Ok((r.get(0)?, r.get(1)?))
                        })?;
                    if !(1000..=60000).contains(&previous) {
                        return Err(reject("uplink_state_invalid"));
                    }
                    let failure_delay = (previous * 2).min(60_000);
                    if result == Err(MANAGER_BUSY) {
                        // Wait until at least receipt plus the full ordinary failure delay and
                        // preserve any pending failure deadline. This keeps pressure on a busy
                        // manager bounded by the failure delay. A plain failure can be observed
                        // one supervisor turn later. Matching its observation time would add
                        // a second durable gate and restart case for that one turn.
                        let floor = received.saturating_add(failure_delay);
                        let floor = if deferral.is_none() { floor.max(reserved) } else { floor };
                        if let Some(episode) = Deferral::record(&db, received, deferral, floor)? {
                            db.execute("UPDATE endpoint_uplink SET next_ms=?1 WHERE id=1", [episode.deadlines.next()])?;
                            db.execute("UPDATE endpoint_uplink_clock SET last_ms=?1 WHERE id=1", [received])?;
                            db.commit()?;
                            tracing::info!(
                                target: "spud_agent::uplink_deferral",
                                code = MANAGER_BUSY,
                                retry_ms = episode.deadlines.next() - received,
                                "uplink_deferred"
                            );
                            return Ok(Completion::Deferred { received, episode });
                        }
                    }
                    state::bump(
                        &db,
                        if result.is_ok() { "uplink_attempt_success" } else { "uplink_attempt_failures" },
                        1,
                    )?;
                    // An attempt the stop cancelled is neither a failure nor a success: it keeps
                    // the delay as it was (the batch it carried stays in the spool).
                    let cancelled = result.is_err() && child.is_cancelled();
                    // Delivery has failed when two attempts in a row failed: the first failure
                    // after a success is retried after one second's wait (2 s) and only says so.
                    let failed = result.is_err() && !cancelled && previous > 1000;
                    if failed {
                        let known: bool = db.query_row(
                            "SELECT EXISTS(SELECT 1 FROM latches WHERE name='uplink_incomplete')",
                            [],
                            |r| r.get(0),
                        )?;
                        state::latch(&db, "uplink_incomplete", now)?;
                        if !known {
                            state::bump(&db, "fault_transitions", 1)?;
                        }
                    }
                    let backoff = match &result {
                        Ok(_) => 1000,
                        Err(_) if cancelled => previous,
                        Err(_) => failure_delay,
                    };
                    // One line when delivery stops working and one when it works again. Without
                    // them a refused agent is silent: on the first real install it queued records
                    // for forty minutes and its log said nothing. The code is one of the agent's
                    // own fixed codes, never content. A single failed attempt that the next one
                    // follows is not a failure of delivery (every agent start met one: see
                    // `crate::uplink`), so it is said at info level (`uplink_retry`), and
                    // `uplink_failed` (error) is written when the attempt after it fails too.
                    match (result.as_ref().err(), previous) {
                        (Some(_), _) if cancelled => tracing::info!("uplink_cancelled"),
                        (Some(code), 1000) => tracing::info!(code = *code, retry_ms = backoff, "uplink_retry"),
                        (Some(code), 2000) => tracing::error!(code = *code, "uplink_failed"),
                        (None, p) if p > 2000 => tracing::info!("uplink_recovered"),
                        (None, 2000) => tracing::info!("uplink_retry_succeeded"),
                        _ => {}
                    }
                    let (completion, sample) = if let Some(mut episode) = deferral {
                        let mut next = received.saturating_add(backoff);
                        if result.is_ok() {
                            db.execute("DELETE FROM endpoint_uplink_deferral_schedule WHERE id=1", [])?;
                            deferral = None;
                        } else {
                            episode.deadlines.failure = episode.deadlines.failure.max(next);
                            episode.sample_ms = received;
                            episode.save_deadlines(&db)?;
                            next = episode.deadlines.next();
                            deferral = Some(episode);
                        }
                        db.execute(
                            "UPDATE endpoint_uplink SET backoff_ms=?1,next_ms=?2 WHERE id=1",
                            params![backoff, next],
                        )?;
                        (Completion::Scheduled { result, next, backoff, deferral }, received)
                    } else {
                        db.execute(
                            "UPDATE endpoint_uplink SET backoff_ms=?1,next_ms=max(next_ms,?2) WHERE id=1",
                            params![backoff, now.saturating_add(backoff)],
                        )?;
                        (Completion::Recorded(result), now)
                    };
                    db.execute("UPDATE endpoint_uplink_clock SET last_ms=?1 WHERE id=1", [sample])?;
                    if child.is_cancelled() {
                        state::bump(&db, "uplink_cancelled_attempts", 1)?;
                    }
                    db.commit()?;
                    Ok::<_, AgentError>(completion)
                })();
                if persisted.is_err() {
                    // Reopen next time rather than keep a connection in an unknown state.
                    accounting = None;
                }
                let result = match persisted {
                    Ok(recorded) => recorded,
                    Err(e) if crate::service::retryable_busy(&e) => Completion::AccountingBusy,
                    Err(_) => Completion::AccountingFailed,
                };
                if done.send(result).is_err() {
                    break;
                }
            }
        })?;
        Ok(Self {
            tx: Some(tx),
            rx,
            join: Some(join),
            cancel,
            busy: false,
            next,
            backoff,
            shared_sample_ms,
            deferral,
            receipt_schedule: deferral.is_some(),
            last_tick: None,
            state_failed: false,
            db,
            batch_wait,
            waiting_since: None,
            busy_accounting: 0,
            busy_uncounted: 0,
            completions: 0,
        })
    }
    /// Whether an attempt is out: handed to the worker, its outcome not yet taken back.
    pub(crate) fn in_flight(&self) -> bool {
        self.busy
    }
    /// Attempts the worker came back from since it started, whatever came of them.
    pub(crate) fn completions(&self) -> u64 {
        self.completions
    }
    /// Whether there is something to send now (see the module documentation).
    fn worth_sending(&mut self, now: i64) -> Result<bool, AgentError> {
        let Some(wait) = self.batch_wait else { return Ok(true) };
        let waiting: i64 = self.db.query_row("SELECT count(*) FROM spool", [], |r| r.get(0))?;
        if waiting == 0 {
            self.waiting_since = None;
            return Ok(false);
        }
        let since = *self.waiting_since.get_or_insert(now);
        Ok(waiting >= FULL_BATCH || now.saturating_sub(since) >= wait)
    }
    /// Called once per paced supervisor turn; never waits for network completion.
    pub fn tick(&mut self, now: i64) -> Result<(), AgentError> {
        self.tick_with_clock(
            now,
            &WorkerClock {
                start_ms: now,
                begun: None,
                #[cfg(test)]
                manual: None,
            },
        )
    }

    pub fn tick_with_clock(&mut self, now: i64, clock: &WorkerClock) -> Result<(), AgentError> {
        if self.state_failed {
            return Err(reject("uplink_state_failed"));
        }
        if now < 0 || self.last_tick.is_some_and(|old| now < old) {
            return Err(reject("clock_reversed"));
        }
        let current = if self.receipt_schedule { clock.now() } else { now };
        if self.last_tick.is_none() {
            self.restore_schedule(current)?;
        }
        self.last_tick = Some(now);
        if self.busy_uncounted > 0 && state::bump(&self.db, "uplink_accounting_busy", self.busy_uncounted).is_ok() {
            self.busy_uncounted = 0;
        }
        match self.rx.try_recv() {
            Ok(result) => {
                self.completions = self.completions.saturating_add(1);
                self.complete(result, if self.receipt_schedule { clock.now() } else { now })?;
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => return Err(reject("uplink_worker_failed")),
        }
        let current = if self.receipt_schedule { clock.now() } else { now };
        if !self.busy && current >= self.next && self.worth_sending(now)? {
            let db = self.db.immediate()?;
            let dispatch_ms = clock.now();
            let reserve_at = if self.receipt_schedule { dispatch_ms } else { now };
            let mut next = reserve_at.saturating_add(self.backoff);
            let mut deferral = self.deferral;
            if let Some(episode) = &mut deferral {
                episode.deadlines.failure = episode.deadlines.failure.max(next);
                episode.sample_ms = reserve_at;
                episode.save_deadlines(&db)?;
                next = episode.deadlines.next();
            }
            db.execute("UPDATE endpoint_uplink SET next_ms=?1 WHERE id=1", [next])?;
            db.execute("UPDATE endpoint_uplink_clock SET last_ms=?1 WHERE id=1", [reserve_at])?;
            db.commit()?;
            let request = Request { turn_ms: now, clock: clock.clone(), deferral };
            match self.tx.as_ref().ok_or_else(|| reject("uplink_worker_stopped"))?.try_send(request) {
                Ok(()) => {
                    self.busy = true;
                    self.deferral = deferral;
                }
                Err(TrySendError::Full(_)) => {}
                Err(TrySendError::Disconnected(_)) => return Err(reject("uplink_worker_failed")),
            }
        }
        Ok(())
    }
    fn restore_schedule(&mut self, current: i64) -> Result<(), AgentError> {
        let shared_rebased = current < self.shared_sample_ms;
        let shared_next = if !shared_rebased {
            self.next
        } else if self.deferral.is_some() {
            current.saturating_add(self.next.saturating_sub(self.shared_sample_ms).max(0))
        } else {
            current.saturating_add(self.backoff)
        };

        let mut deferral = self.deferral;
        let mut next = shared_next;
        if let Some(episode) = &mut deferral {
            if current < episode.sample_ms {
                // A later ordinary reservation can show that both waits elapsed, but
                // only if the shared clock has stayed in the episode's domain.
                let expired = shared_rebased
                    && self.next > episode.deadlines.next()
                    && self.shared_sample_ms >= episode.deadlines.next()
                    && self.shared_clock_stayed_in_domain(*episode)?;
                episode.deadlines = if expired {
                    RetryDeadlines { failure: current, deferral: current }
                } else {
                    episode.deadlines.rebase(episode.sample_ms, current)
                };
                episode.sample_ms = current;
            }
            if shared_next > episode.deadlines.next() {
                episode.deadlines.failure = shared_next;
                episode.sample_ms = current;
            }
            next = episode.deadlines.next();
        }

        let episode_changed = deferral != self.deferral;
        if shared_rebased || episode_changed {
            let tx = self.db.immediate()?;
            if let Some(episode) = deferral.filter(|_| episode_changed) {
                episode.save_deadlines(&tx)?;
            }
            tx.execute("UPDATE endpoint_uplink SET next_ms=?1 WHERE id=1", [next])?;
            tx.execute("UPDATE endpoint_uplink_clock SET last_ms=?1 WHERE id=1", [current])?;
            if shared_rebased {
                state::bump(&tx, "uplink_clock_rebases", 1)?;
                let known: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM latches WHERE name='scheduling_clock_uncertain')",
                    [],
                    |r| r.get(0),
                )?;
                state::latch(&tx, "scheduling_clock_uncertain", current)?;
                if !known {
                    state::bump(&tx, "fault_transitions", 1)?;
                }
            }
            tx.commit()?;
        }
        self.next = next;
        self.deferral = deferral;
        Ok(())
    }
    fn shared_clock_stayed_in_domain(&self, episode: Deferral) -> Result<bool, AgentError> {
        if state::counter(&self.db, "uplink_clock_rebases")? == 0 {
            return Ok(true);
        }
        // Older workers mark their rebases with durable running time. A missing
        // or equal mark cannot rule out a rebase since the episode began.
        let before_episode = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM latches
                WHERE name='scheduling_clock_uncertain' AND last_run_ms < ?1)",
            [episode.start_run_ms],
            |r| r.get(0),
        )?;
        Ok(before_episode)
    }
    /// Apply the committed receipt schedule, or the original observation schedule for ordinary uplink.
    fn complete(&mut self, result: Completion, now: i64) -> Result<(), AgentError> {
        self.busy = false;
        if result == Completion::AccountingBusy && self.busy_accounting < MAX_BUSY_ACCOUNTING {
            // Retried at the old delay; counted in the state at the next tick that can write.
            self.busy_accounting += 1;
            self.busy_uncounted = self.busy_uncounted.saturating_add(1);
            tracing::warn!(busy = self.busy_accounting, "uplink_accounting_busy");
            self.next = now.saturating_add(self.backoff);
            if let Some(episode) = self.deferral {
                self.next = self.next.max(episode.deadlines.next());
            }
            return Ok(());
        }
        if let Completion::Deferred { episode, .. } = result {
            self.busy_accounting = 0;
            self.deferral = Some(episode);
            self.receipt_schedule = true;
            self.next = episode.deadlines.next();
            return Ok(());
        }
        if let Completion::Scheduled { result, next, backoff, deferral } = result {
            self.busy_accounting = 0;
            self.deferral = deferral;
            self.backoff = backoff;
            self.next = next;
            if result.is_ok() {
                self.waiting_since = None;
            }
            return Ok(());
        }
        let Completion::Recorded(adapter_result) = result else {
            self.state_failed = true;
            return Err(reject("uplink_state_failed"));
        };
        self.busy_accounting = 0;
        self.receipt_schedule = false;
        self.backoff = self.db.query_row("SELECT backoff_ms FROM endpoint_uplink WHERE id=1", [], |r| r.get(0))?;
        if !(1000..=60000).contains(&self.backoff) {
            return Err(reject("uplink_state_invalid"));
        }
        self.next = now.saturating_add(self.backoff);
        if adapter_result.is_ok() {
            self.waiting_since = None;
        }
        Ok(())
    }
    pub fn stop(mut self) -> Result<(), AgentError> {
        self.shutdown()
    }
    fn shutdown(&mut self) -> Result<(), AgentError> {
        self.cancel.cancel();
        self.tx.take();
        // At most one result exists because another request is never queued
        // while busy; freeing it also prevents a blocked completion send.
        self.state_failed |= matches!(self.rx.try_recv(), Ok(Completion::AccountingFailed));
        // Busy bookkeeping not yet counted: one last try (the stop must not lose the count).
        if self.busy_uncounted > 0 {
            let _ = state::bump(&self.db, "uplink_accounting_busy", self.busy_uncounted);
        }
        if let Some(j) = self.join.take() {
            j.join().map_err(|_| reject("uplink_worker_failed"))?;
        }
        // A result can arrive while join waits for the in-flight attempt's
        // accounting. Observe it after cleanup as well as before the join.
        self.state_failed |= matches!(self.rx.try_recv(), Ok(Completion::AccountingFailed));
        if self.state_failed {
            return Err(reject("uplink_state_failed"));
        }
        Ok(())
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Failed;
    impl UploadAttempt for Failed {
        fn attempt(&mut self, _: i64, _: tokio_util::sync::CancellationToken) -> Result<usize, AgentError> {
            Err(reject("fixture_failure"))
        }
    }
    #[test]
    fn failed_worker_backoff_and_counters_survive_restart_without_retry_storm() {
        let dir = crate::state::testutil::tmpdir();
        let mut w = Worker::start(Failed, dir.path().into()).unwrap();
        w.tick(0).unwrap();
        let r = w.rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
        assert!(matches!(r, Completion::Recorded(Err(_))));
        w.complete(r, 0).unwrap();
        assert_eq!(w.next, 2000);
        w.stop().unwrap();
        let mut w = Worker::start(Failed, dir.path().into()).unwrap();
        assert_eq!(w.backoff, 2000);
        w.tick(1999).unwrap();
        assert!(!w.busy);
        w.tick(2000).unwrap();
        let r = w.rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
        w.complete(r, 2000).unwrap();
        assert_eq!(w.next, 6000);
        w.stop().unwrap();
        let db = state::open_state(dir.path(), 6000).unwrap();
        assert_eq!(state::counter(&db, "uplink_attempt_failures").unwrap(), 2);
        assert!(!state::table_exists(&db, "endpoint_uplink_deferral").unwrap());
        assert!(!state::table_exists(&db, "endpoint_uplink_deferral_schedule").unwrap());
    }

    /// Fails the first `n` attempts, then succeeds.
    struct FailFirst(u32);
    impl UploadAttempt for FailFirst {
        fn attempt(&mut self, _: i64, _: tokio_util::sync::CancellationToken) -> Result<usize, AgentError> {
            if self.0 > 0 {
                self.0 -= 1;
                return Err(reject("hello_closed"));
            }
            Ok(1)
        }
    }
    fn run_once(w: &mut Worker, now: i64) {
        w.tick(now).unwrap();
        let r = w.rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
        w.complete(r, now).unwrap();
    }

    struct Scripted(Result<usize, &'static str>);
    impl UploadAttempt for Scripted {
        fn attempt(&mut self, _: i64, _: tokio_util::sync::CancellationToken) -> Result<usize, AgentError> {
            self.0.map_err(reject)
        }
    }

    fn run_restarted(path: &std::path::Path, result: Result<usize, &'static str>, deferred: bool, delay: i64) -> i64 {
        let mut w = Worker::start(Scripted(result), path.into()).unwrap();
        let now = w.next;
        if now > 0 {
            w.tick(now - 1).unwrap();
            assert!(!w.busy, "retry dispatched before its durable deadline");
        }
        w.tick(now).unwrap();
        let recorded = w.rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
        let (next, sample): (i64, i64) =
            w.db.query_row("SELECT next_ms,last_ms FROM endpoint_uplink,endpoint_uplink_clock", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert!(sample >= now);
        assert_eq!(next - sample, delay);
        if deferred {
            let Completion::Deferred { received, episode } = recorded else { panic!("{recorded:?}") };
            assert_eq!(received, sample);
            assert_eq!(episode.sample_ms, sample);
            assert_eq!(episode.delay_ms, delay);
        } else {
            match (&recorded, w.deferral.is_some()) {
                (Completion::Recorded(actual), false) | (Completion::Scheduled { result: actual, .. }, true) => {
                    assert_eq!(*actual, result);
                }
                _ => panic!("{recorded:?}"),
            }
        }
        w.complete(recorded, now).unwrap();
        assert_eq!(w.next, next);
        w.stop().unwrap();
        now
    }

    #[test]
    fn manager_busy_delay_and_failure_streak_survive_restart() {
        let busy = Err(MANAGER_BUSY);
        let failure = Err("ack_closed");
        let dir = state::testutil::tmpdir();
        let path = dir.path();
        let db = state::open_state(path, 0).unwrap();
        run_restarted(path, busy, true, 5000);
        run_restarted(path, busy, true, 10_000);
        assert!(state::latches(&db).unwrap().is_empty());
        assert_eq!(state::counter(&db, "uplink_deferrals").unwrap(), 2);
        assert_eq!(state::counter(&db, "uplink_attempt_success").unwrap(), 0);
        assert_eq!(state::counter(&db, "uplink_attempt_failures").unwrap(), 0);
        run_restarted(path, failure, false, 2000);
        assert!(state::latches(&db).unwrap().is_empty());
        run_restarted(path, Ok(1), false, 1000);
        assert!(Deferral::load(&db).unwrap().is_none());
        run_restarted(path, failure, false, 2000);
        run_restarted(path, busy, true, 5000);
        assert!(state::latches(&db).unwrap().is_empty());
        let latched_at = run_restarted(path, failure, false, 4000);
        let latch = state::latch_rows(&db, 1).unwrap().pop().unwrap();
        assert_eq!(latch.name, "uplink_incomplete");
        assert_eq!((latch.first_ms, latch.last_ms, latch.count), (latched_at, latched_at, 1));
        run_restarted(path, busy, true, 10_000);
        run_restarted(path, Ok(1), false, 1000);
        let latch = state::latch_rows(&db, 1).unwrap().pop().unwrap();
        assert_eq!(latch.name, "uplink_incomplete");
        assert_eq!((latch.first_ms, latch.last_ms, latch.count), (latched_at, latched_at, 1));
        assert_eq!(state::counter(&db, "uplink_attempts").unwrap(), 9);
        assert_eq!(state::counter(&db, "uplink_deferrals").unwrap(), 4);
        assert_eq!(state::counter(&db, "uplink_attempt_failures").unwrap(), 3);
        assert_eq!(state::counter(&db, "uplink_attempt_success").unwrap(), 2);
    }

    #[test]
    fn manager_busy_uses_running_time_and_stops_deferring_until_success() {
        let busy = Err(MANAGER_BUSY);
        let dir = state::testutil::tmpdir();
        let path = dir.path();
        let db = state::open_state(path, 0).unwrap();
        state::add_run_time(&db, 100_000).unwrap();
        run_restarted(path, busy, true, 5000);
        let now = 86_400_000;
        // The restart's wall time advanced a day, but the agent did not run.
        let mut w = Worker::start(Scripted(busy), path.into()).unwrap();
        run_once(&mut w, now);
        assert!(w.next >= now + 10_000);
        w.stop().unwrap();
        for delay in [20_000, 40_000, 60_000] {
            run_restarted(path, busy, true, delay);
        }
        state::add_run_time(&db, 900_000).unwrap();
        run_restarted(path, busy, true, 60_000);
        assert!(state::latches(&db).unwrap().is_empty());
        state::add_run_time(&db, 1).unwrap();
        run_restarted(path, busy, false, 2000);
        assert!(state::latches(&db).unwrap().is_empty());
        run_restarted(path, busy, false, 4000);
        assert_eq!(state::latches(&db).unwrap(), ["uplink_incomplete"]);
        run_restarted(path, Ok(1), false, 1000);
        run_restarted(path, busy, true, 5000);
        assert_eq!(state::counter(&db, "uplink_deferrals").unwrap(), 7);
        assert_eq!(state::counter(&db, "uplink_attempt_failures").unwrap(), 2);
    }

    #[test]
    fn manager_busy_health_bytes_do_not_change() {
        fn health_bytes(db: &Connection, rich: bool) -> Vec<u8> {
            let mut sink = crate::event::MemorySink::with_capacity(8192);
            db.execute_batch("BEGIN").unwrap();
            crate::health::runtime_report(db, &mut sink, 1000, rich, &"03".repeat(32)).unwrap();
            db.execute_batch("ROLLBACK").unwrap();
            sink.events.pop().unwrap().encoded().to_vec()
        }
        let dir = state::testutil::tmpdir();
        let db = state::open_state(dir.path(), 0).unwrap();
        db.execute_batch(
            "CREATE TABLE endpoint_sources(id TEXT PRIMARY KEY,binding TEXT NOT NULL,status TEXT NOT NULL,progress INTEGER NOT NULL);",
        ).unwrap();
        let mut w = Worker::start(Scripted(Err(MANAGER_BUSY)), dir.path().into()).unwrap();
        let before = [health_bytes(&db, false), health_bytes(&db, true)];
        run_once(&mut w, 0);
        assert_eq!(state::counter(&db, "uplink_deferrals").unwrap(), 1);
        assert_eq!([health_bytes(&db, false), health_bytes(&db, true)], before);
        w.stop().unwrap();
    }

    #[test]
    fn manager_busy_durable_delay_starts_at_receipt() {
        let dir = state::testutil::tmpdir();
        let w = Worker::start(Scripted(Err(MANAGER_BUSY)), dir.path().into()).unwrap();
        let dispatched = Instant::now() - std::time::Duration::from_secs(10);
        w.tx.as_ref()
            .unwrap()
            .send(Request { turn_ms: 0, clock: WorkerClock::new(0, dispatched), deferral: None })
            .unwrap();
        let recorded = w.rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
        let Completion::Deferred { received, episode } = recorded else { panic!("{recorded:?}") };
        assert!(received >= 10_000);
        assert_eq!(episode.delay_ms, 5000);
        // A stop before the supervisor notices the completion still preserves the deadline.
        w.stop().unwrap();
        let mut w = Worker::start(Scripted(Err(MANAGER_BUSY)), dir.path().into()).unwrap();
        assert_eq!(w.next, received + 5000);
        w.tick(received + 4999).unwrap();
        assert!(!w.busy);
        w.stop().unwrap();
    }

    fn expect_due(w: &mut Worker, due: i64) {
        w.tick(due - 1).unwrap();
        assert!(!w.busy, "dispatched before {due}");
        w.tick(due).unwrap();
        assert!(w.busy, "did not dispatch at {due}");
    }

    #[test]
    fn manager_busy_preserves_saturated_legacy_failure_wait() {
        let dir = state::testutil::tmpdir();
        let db = state::open_state(dir.path(), 100_000).unwrap();
        // Parent build after a failure at 100000 with the backoff saturated.
        db.execute_batch(
            "CREATE TABLE endpoint_uplink(id INTEGER PRIMARY KEY CHECK(id=1),next_ms INTEGER NOT NULL,backoff_ms INTEGER NOT NULL);
             INSERT INTO endpoint_uplink VALUES(1,160000,60000);
             CREATE TABLE endpoint_uplink_clock(id INTEGER PRIMARY KEY CHECK(id=1),last_ms INTEGER NOT NULL);
             INSERT INTO endpoint_uplink_clock VALUES(1,100000);",
        ).unwrap();
        let mut w = Worker::start(Scripted(Err(MANAGER_BUSY)), dir.path().into()).unwrap();
        expect_due(&mut w, 160_000);
        let outcome = w.rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
        w.complete(outcome, 160_000).unwrap();
        expect_due(&mut w, 220_000);
        w.stop().unwrap();
    }

    #[test]
    fn manager_busy_accounting_preserves_a_pending_wait_above_the_saturated_floor() {
        let dir = state::testutil::tmpdir();
        let w = Worker::start(Scripted(Err(MANAGER_BUSY)), dir.path().into()).unwrap();
        w.db.execute("UPDATE endpoint_uplink SET next_ms=180000,backoff_ms=60000 WHERE id=1", []).unwrap();

        // Isolate receipt accounting from the dispatch gate so the pending
        // reservation (180 s) exceeds the saturated receipt floor (160 s).
        w.tx.as_ref()
            .unwrap()
            .send(Request {
                turn_ms: 100_000,
                clock: WorkerClock { start_ms: 100_000, begun: None, manual: None },
                deferral: None,
            })
            .unwrap();
        let outcome = w.rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
        let Completion::Deferred { received, episode } = outcome else { panic!("{outcome:?}") };
        assert_eq!(received, 100_000);
        assert_eq!(episode.sample_ms, 100_000);
        assert_eq!(episode.deadlines, RetryDeadlines { failure: 180_000, deferral: 105_000 });
        assert_eq!(episode.deadlines.next(), 180_000);
        w.stop().unwrap();
    }

    #[test]
    fn manager_busy_after_two_failures_preserves_both_waits_on_backward_restart() {
        let dir = state::testutil::tmpdir();
        let path = dir.path();
        let mut w = Worker::start(Failed, path.into()).unwrap();
        run_once(&mut w, 100_000);
        expect_due(&mut w, 102_000);
        let outcome = w.rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
        w.complete(outcome, 102_000).unwrap();
        w.stop().unwrap();

        let mut w = Worker::start(Scripted(Err(MANAGER_BUSY)), path.into()).unwrap();
        expect_due(&mut w, 106_000);
        let outcome = w.rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
        w.complete(outcome, 106_000).unwrap();
        assert_eq!(w.next, 114_000);
        w.stop().unwrap();

        let mut w = Worker::start(Scripted(Ok(1)), path.into()).unwrap();
        w.tick(1000).unwrap();
        let episode = Deferral::load(&w.db).unwrap().unwrap();
        assert_eq!(episode.deadlines, RetryDeadlines { failure: 9000, deferral: 6000 });
        expect_due(&mut w, 9000);
        w.stop().unwrap();
    }

    #[test]
    fn manager_busy_receipt_schedule_is_independent_of_turn_and_observation() {
        use std::sync::{
            Arc,
            atomic::{AtomicI64, Ordering},
        };
        struct Reply(Arc<AtomicI64>);
        impl UploadAttempt for Reply {
            fn attempt(&mut self, _: i64, _: tokio_util::sync::CancellationToken) -> Result<usize, AgentError> {
                let _ = self.0.compare_exchange(102_000, 103_000, Ordering::Relaxed, Ordering::Relaxed);
                Err(reject(MANAGER_BUSY))
            }
        }

        for (observe, restart) in [(true, false), (false, true), (true, true)] {
            let dir = state::testutil::tmpdir();
            let time = Arc::new(AtomicI64::new(102_000));
            let clock = WorkerClock { start_ms: 0, begun: None, manual: Some(time.clone()) };
            let mut w = Worker::start(Reply(time.clone()), dir.path().into()).unwrap();
            w.tick_with_clock(100_000, &clock).unwrap(); // Two seconds of supervisor work already elapsed.
            let outcome = w.rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
            let Completion::Deferred { received, .. } = outcome else { panic!("{outcome:?}") };
            assert_eq!(received, 103_000); // One second on the wire.
            if observe {
                w.complete(outcome, 107_000).unwrap(); // Observed four seconds after receipt.
            }
            if restart {
                w.stop().unwrap();
                w = Worker::start(Reply(time), dir.path().into()).unwrap();
            }
            expect_due(&mut w, 108_000);
            w.stop().unwrap();
        }
    }

    #[test]
    fn manager_busy_backward_restart_preserves_an_older_builds_failure_reservation() {
        let dir = state::testutil::tmpdir();
        let path = dir.path();
        let mut w = Worker::start(Scripted(Err(MANAGER_BUSY)), path.into()).unwrap();
        run_once(&mut w, 100_000);
        assert_eq!(w.deferral.unwrap().deadlines, RetryDeadlines { failure: 102_000, deferral: 105_000 });
        w.stop().unwrap();

        // An older worker fails at 105 s, changing only the shared schedule.
        let mut db = state::open_state(path, 105_000).unwrap();
        let old_failure = db.immediate().unwrap();
        state::bump(&old_failure, "uplink_attempt_failures", 1).unwrap();
        old_failure
            .execute_batch(
                "UPDATE endpoint_uplink SET next_ms=107000,backoff_ms=2000 WHERE id=1;
                 UPDATE endpoint_uplink_clock SET last_ms=105000 WHERE id=1;",
            )
            .unwrap();
        old_failure.commit().unwrap();

        let mut w = Worker::start(Failed, path.into()).unwrap();
        w.tick(1000).unwrap();
        assert!(!w.busy);
        assert_eq!(Deferral::load(&db).unwrap().unwrap().deadlines, RetryDeadlines { failure: 3000, deferral: 1000 });
        expect_due(&mut w, 3000);
        w.stop().unwrap();
    }

    #[test]
    fn manager_busy_reanchors_after_an_older_build_rebased_the_shared_clock() {
        for (busy_at, old_sample, old_next) in [
            (100_000, 1000, 2000),
            (86_401_000, 1000, 2000),
            (100_000, 105_000, 107_000),
        ] {
            let dir = state::testutil::tmpdir();
            let path = dir.path();
            let mut w = Worker::start(Scripted(Err(MANAGER_BUSY)), path.into()).unwrap();
            run_once(&mut w, busy_at);
            let episode = Deferral::load(&w.db).unwrap().unwrap();
            assert_eq!(episode.sample_ms, busy_at);
            assert_eq!(episode.deadlines, RetryDeadlines { failure: busy_at + 2000, deferral: busy_at + 5000 });
            w.stop().unwrap();

            // The older worker rebases and stops before dispatch. The last case
            // gives its new domain the same numbers as the ordinary failure fixture.
            let mut db = state::open_state(path, old_sample).unwrap();
            let old_rebase = db.immediate().unwrap();
            old_rebase
                .execute(
                    "UPDATE endpoint_uplink SET next_ms=?1,backoff_ms=?2 WHERE id=1",
                    [old_next, old_next - old_sample],
                )
                .unwrap();
            old_rebase.execute("UPDATE endpoint_uplink_clock SET last_ms=?1 WHERE id=1", [old_sample]).unwrap();
            state::latch(&old_rebase, "scheduling_clock_uncertain", old_sample).unwrap();
            state::bump(&old_rebase, "uplink_clock_rebases", 1).unwrap();
            old_rebase.commit().unwrap();

            let mut w = Worker::start(Failed, path.into()).unwrap();
            w.tick(1001).unwrap();
            assert!(!w.busy);
            assert_eq!(w.next, 6001);
            let rebased = Deferral::load(&db).unwrap().unwrap();
            assert_eq!(rebased.sample_ms, 1001);
            assert_eq!(rebased.deadlines, RetryDeadlines { failure: 3001, deferral: 6001 });
            assert_eq!(rebased.successes, episode.successes);
            let rebases = if old_sample > 1001 { 2 } else { 1 };
            assert_eq!(state::counter(&db, "uplink_clock_rebases").unwrap(), rebases);
            expect_due(&mut w, 6001);
            w.stop().unwrap();
        }
    }

    #[test]
    fn manager_busy_forward_restart_preserves_the_episode_sample_and_deadlines() {
        let dir = state::testutil::tmpdir();
        let path = dir.path();
        let mut w = Worker::start(Scripted(Err(MANAGER_BUSY)), path.into()).unwrap();
        run_once(&mut w, 100_000);
        let episode = Deferral::load(&w.db).unwrap().unwrap();
        assert_eq!(episode.sample_ms, 100_000);
        w.stop().unwrap();

        let mut w = Worker::start(Failed, path.into()).unwrap();
        w.tick(103_000).unwrap();
        assert!(!w.busy);
        assert_eq!(w.next, 105_000);
        assert_eq!(Deferral::load(&w.db).unwrap(), Some(episode));
        expect_due(&mut w, 105_000);
        w.stop().unwrap();
    }

    #[test]
    fn manager_busy_ignores_an_unpublished_schedule_without_a_sample() {
        let dir = state::testutil::tmpdir();
        let path = dir.path();
        let w = Worker::start(Failed, path.into()).unwrap();
        w.db.execute_batch(
            "CREATE TABLE endpoint_uplink_deferral_schedule(id INTEGER PRIMARY KEY,
                start_run_ms INTEGER,delay_ms INTEGER,successes INTEGER,failure_ms INTEGER,deferral_ms INTEGER);
             INSERT INTO endpoint_uplink_deferral_schedule VALUES(1,0,60000,0,260000,280000);
             UPDATE endpoint_uplink SET next_ms=102000,backoff_ms=2000 WHERE id=1;
             UPDATE endpoint_uplink_clock SET last_ms=100000 WHERE id=1;",
        ).unwrap();
        w.stop().unwrap();

        let mut w = Worker::start(Scripted(Err(MANAGER_BUSY)), path.into()).unwrap();
        assert!(w.deferral.is_none());
        w.tick(1000).unwrap();
        assert!(!w.busy);
        assert_eq!(w.next, 3000);
        assert!(!state::has_column(&w.db, "endpoint_uplink_deferral_schedule", "sample_ms").unwrap());
        expect_due(&mut w, 3000);
        let outcome = w.rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
        let Completion::Deferred { episode, .. } = outcome else { panic!("{outcome:?}") };
        assert_eq!(episode.sample_ms, 3000);
        assert_eq!(episode.delay_ms, 5000);
        assert_eq!(episode.deadlines, RetryDeadlines { failure: 7000, deferral: 8000 });
        assert_eq!(Deferral::load(&w.db).unwrap(), Some(episode));
        w.stop().unwrap();
    }

    #[test]
    fn manager_busy_older_build_success_discards_the_episode() {
        let dir = state::testutil::tmpdir();
        let path = dir.path();
        let mut w = Worker::start(Scripted(Err(MANAGER_BUSY)), path.into()).unwrap();
        run_once(&mut w, 100_000);
        w.stop().unwrap();

        let db = state::open_state(path, 105_000).unwrap();
        let old_success = db.unchecked_transaction().unwrap();
        state::bump(&old_success, "uplink_attempt_success", 1).unwrap();
        old_success
            .execute_batch(
                "UPDATE endpoint_uplink SET next_ms=106000,backoff_ms=1000 WHERE id=1;
             UPDATE endpoint_uplink_clock SET last_ms=105000 WHERE id=1;",
            )
            .unwrap();
        old_success.commit().unwrap();

        state::add_run_time(&db, 900_001).unwrap();
        let mut w = Worker::start(Scripted(Err(MANAGER_BUSY)), path.into()).unwrap();
        expect_due(&mut w, 106_000);
        let outcome = w.rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
        let Completion::Deferred { episode, .. } = outcome else { panic!("{outcome:?}") };
        assert_eq!(episode.delay_ms, 5000);
        assert_eq!(episode.start_run_ms, 900_001);
        assert_eq!(episode.successes, 1);
        w.complete(outcome, 106_000).unwrap();
        expect_due(&mut w, 111_000);
        w.stop().unwrap();
    }

    #[test]
    fn manager_busy_service_tick_preserves_the_receipt_floor_at_saturated_backoff() {
        use crate::supervisor::{Cancellation, Config, Supervisor};
        use std::{
            os::unix::fs::PermissionsExt,
            sync::{
                Arc,
                atomic::{AtomicI64, Ordering},
            },
            time::Duration,
        };

        struct Reply {
            time: Arc<AtomicI64>,
            result: Result<usize, &'static str>,
        }

        impl UploadAttempt for Reply {
            fn attempt(&mut self, now: i64, _: tokio_util::sync::CancellationToken) -> Result<usize, AgentError> {
                assert_eq!(now, 102_000);
                self.time.store(103_000, Ordering::Relaxed); // Receipt at 103 s.
                self.result.map_err(reject)
            }
        }

        for (result, due) in [(Err(MANAGER_BUSY), 163_000), (Err("ack_closed"), 167_000)] {
            let dir = state::testutil::tmpdir();
            let path = dir.path();
            let data = state::testutil::tmpdir();
            let input = data.path().join("fixture.log");
            std::fs::write(&input, b"fixture\n").unwrap();
            std::fs::set_permissions(&input, std::fs::Permissions::from_mode(0o600)).unwrap();
            let mut config: Config = toml::from_str(&format!(
                "state_dir={path:?}\ndevice='{}'\npolicy_digest='{}'\nepoch=1\n\
                 [[sources]]\nid='fixture'\nkind='tail'\npath={input:?}\nexpected_uid={}\nfrom_start=true\n",
                "01".repeat(32),
                "02".repeat(32),
                spud_store::fs::current_uid(),
            ))
            .unwrap();
            config.config_sha256 = "03".repeat(32);
            let mut supervisor = Supervisor::open(config, 100_000, Default::default()).unwrap();
            supervisor
                .db()
                .execute_batch(
                    "CREATE TABLE endpoint_uplink(id INTEGER PRIMARY KEY CHECK(id=1),next_ms INTEGER NOT NULL,backoff_ms INTEGER NOT NULL);
                     INSERT INTO endpoint_uplink VALUES(1,102000,60000);
                     CREATE TABLE endpoint_uplink_clock(id INTEGER PRIMARY KEY CHECK(id=1),last_ms INTEGER NOT NULL);
                     INSERT INTO endpoint_uplink_clock VALUES(1,42000);",
                )
                .unwrap();

            let time = Arc::new(AtomicI64::new(102_000));
            let clock = WorkerClock { start_ms: 0, begun: None, manual: Some(time.clone()) };
            let mut w = Worker::start(Reply { time: time.clone(), result }, path.into()).unwrap();
            let cancel = Cancellation::default();
            let (mut busy_turns, mut busy_ticks) = (0, 0);
            let mut turn = |w: &mut Worker| {
                crate::service::tick(&mut supervisor, Some(w), &clock, &cancel, &mut busy_turns, &mut busy_ticks)
                    .unwrap();
            };
            turn(&mut w);
            assert!(w.busy);

            // Wait until accounting has captured the receipt before advancing the clock.
            let limit = Instant::now() + Duration::from_secs(3);
            while state::counter(&w.db, "uplink_attempts").unwrap() == 0 {
                assert!(Instant::now() < limit, "attempt did not commit");
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(clock.now(), 103_000);
            time.store(107_000, Ordering::Relaxed); // Service observes the outcome at 107 s.
            while w.busy {
                assert!(Instant::now() < limit, "service did not observe the attempt");
                turn(&mut w);
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(w.next, due);
            assert_eq!(w.receipt_schedule, result == Err(MANAGER_BUSY));
            if result == Err(MANAGER_BUSY) {
                let (next, received) =
                    w.db.query_row("SELECT next_ms,last_ms FROM endpoint_uplink,endpoint_uplink_clock", [], |r| {
                        Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
                    })
                    .unwrap();
                assert_eq!((next, received), (163_000, 103_000));
                assert_eq!(Deferral::load(&w.db).unwrap().unwrap().sample_ms, 103_000);
                w.stop().unwrap();
                w = Worker::start(Failed, path.into()).unwrap();
                expect_due(&mut w, 163_000);
            }
            w.stop().unwrap();
        }
    }

    #[test]
    fn manager_busy_logs_once_at_info() {
        use std::sync::{Arc, Mutex};
        use tracing_subscriber::{
            EnvFilter,
            filter::dynamic_filter_fn,
            fmt::{MakeWriter, writer::MutexGuardWriter},
            prelude::*,
            reload,
        };

        #[derive(Clone, Default)]
        struct LogBuffer(Arc<Mutex<Vec<u8>>>);
        impl<'a> MakeWriter<'a> for LogBuffer {
            type Writer = MutexGuardWriter<'a, Vec<u8>>;

            fn make_writer(&'a self) -> Self::Writer {
                self.0.make_writer()
            }
        }

        struct Outcomes(std::vec::IntoIter<Result<usize, &'static str>>);
        impl UploadAttempt for Outcomes {
            fn attempt(&mut self, _: i64, _: tokio_util::sync::CancellationToken) -> Result<usize, AgentError> {
                self.0.next().unwrap().map_err(reject)
            }
        }

        let buffer = LogBuffer::default();
        let worker_thread = Arc::new(Mutex::new(None));
        let selected_thread = worker_thread.clone();
        let (filter, filter_handle) = reload::Layer::new(EnvFilter::new(""));
        let subscriber = tracing_subscriber::registry().with(filter).with(
            tracing_subscriber::fmt::layer().json().without_time().with_writer(buffer.clone()).with_filter(
                dynamic_filter_fn(move |_, _| *selected_thread.lock().unwrap() == Some(std::thread::current().id())),
            ),
        );
        tracing::subscriber::set_global_default(subscriber).unwrap();

        let logs = |filter, outcomes: Vec<Result<usize, &'static str>>| {
            filter_handle.reload(filter).unwrap();
            let dir = state::testutil::tmpdir();
            let count = outcomes.len();
            let mut w = Worker::start(Outcomes(outcomes.into_iter()), dir.path().into()).unwrap();
            *worker_thread.lock().unwrap() = Some(w.join.as_ref().unwrap().thread().id());
            for now in [100_000, 102_000, 106_000].into_iter().take(count) {
                run_once(&mut w, now);
            }
            w.stop().unwrap();
            *worker_thread.lock().unwrap() = None;
            let bytes = std::mem::take(&mut *buffer.0.lock().unwrap());
            String::from_utf8(bytes)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect::<Vec<serde_json::Value>>()
        };

        let old_default = EnvFilter::new("").add_directive("spud_agent::upload_once=warn".parse().unwrap());
        let failure = Err("ack_closed");
        let ordinary = logs(old_default, vec![failure, failure, Ok(1)]);
        assert_eq!(ordinary.len(), 1);
        assert_eq!(ordinary[0]["level"], "ERROR");
        assert_eq!(ordinary[0]["fields"]["message"], "uplink_failed");

        let default_filter = || crate::service::log_filter(EnvFilter::new(""));
        assert_eq!(logs(default_filter(), vec![failure, failure, Ok(1)]), ordinary);
        let with_deferral = logs(default_filter(), vec![failure, failure, Err(MANAGER_BUSY)]);
        assert_eq!(with_deferral.len(), ordinary.len() + 1);
        assert_eq!(with_deferral[..ordinary.len()], ordinary);
        let unfiltered = logs(EnvFilter::new("trace"), vec![Err(MANAGER_BUSY)]);
        assert_eq!(unfiltered.len(), 1);
        for line in [&with_deferral[ordinary.len()], &unfiltered[0]] {
            assert_eq!(line["level"], "INFO");
            assert_eq!(line["target"], "spud_agent::uplink_deferral");
            assert_eq!(line["fields"]["message"], "uplink_deferred");
            assert_eq!(line["fields"]["code"], MANAGER_BUSY);
        }
    }

    /// One failed attempt that the next one follows (as at every start) is retried after
    /// 2 s and latches nothing; two in a row are a failure of delivery: `uplink_incomplete`.
    /// Every failed attempt is still counted.
    #[test]
    fn one_failed_attempt_is_a_retry_and_two_in_a_row_a_failure() {
        let dir = crate::state::testutil::tmpdir();
        let mut w = Worker::start(FailFirst(1), dir.path().into()).unwrap();
        run_once(&mut w, 0);
        assert_eq!(w.next, 2000);
        run_once(&mut w, 2000);
        assert_eq!(w.next, 3000);
        w.stop().unwrap();
        let db = state::open_state(dir.path(), 3000).unwrap();
        assert_eq!(state::counter(&db, "uplink_attempt_failures").unwrap(), 1);
        assert!(state::latches(&db).unwrap().is_empty());
        drop(db);
        let dir = crate::state::testutil::tmpdir();
        let mut w = Worker::start(FailFirst(2), dir.path().into()).unwrap();
        run_once(&mut w, 0);
        run_once(&mut w, 2000);
        assert_eq!(w.next, 6000);
        w.stop().unwrap();
        let db = state::open_state(dir.path(), 6000).unwrap();
        assert_eq!(state::latches(&db).unwrap(), vec!["uplink_incomplete".to_owned()]);
        assert_eq!(state::counter(&db, "uplink_attempt_failures").unwrap(), 2);
    }

    #[test]
    fn rollback_rebases_once_with_bounded_retry_and_preserved_attempt_counts() {
        let dir = crate::state::testutil::tmpdir();
        let mut w = Worker::start(Failed, dir.path().into()).unwrap();
        w.tick(3_600_000).unwrap();
        let r = w.rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
        w.complete(r, 3_600_000).unwrap();
        w.stop().unwrap();
        let mut w = Worker::start(Failed, dir.path().into()).unwrap();
        w.tick(0).unwrap();
        assert!(!w.busy);
        assert_eq!(w.next, 2000);
        w.stop().unwrap();
        let mut w = Worker::start(Failed, dir.path().into()).unwrap();
        w.tick(1000).unwrap();
        assert!(!w.busy);
        assert_eq!(w.next, 2000);
        w.tick(1999).unwrap();
        assert!(!w.busy);
        w.tick(2000).unwrap();
        let r = w.rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
        w.complete(r, 2000).unwrap();
        assert_eq!(w.next, 6000);
        assert!(w.tick(1999).is_err());
        w.stop().unwrap();
        let db = state::open_state(dir.path(), 2000).unwrap();
        assert_eq!(state::counter(&db, "uplink_clock_rebases").unwrap(), 1);
        assert_eq!(state::counter(&db, "uplink_attempts").unwrap(), 2);
        assert_eq!(state::counter(&db, "uplink_attempt_failures").unwrap(), 2);
    }
}

#[cfg(test)]
mod busy_accounting {
    use super::*;
    use std::time::Duration;

    /// Says when it is inside an attempt, then waits to be let go.
    struct Held(SyncSender<()>, Receiver<()>);
    impl UploadAttempt for Held {
        fn attempt(&mut self, _: i64, _: tokio_util::sync::CancellationToken) -> Result<usize, AgentError> {
            self.0.send(()).unwrap();
            let _ = self.1.recv();
            Ok(1)
        }
    }

    /// The supervisor holding the state database's write lock past the busy
    /// timeout while an attempt finishes is retried and counted; it does not end the sensor.
    #[test]
    fn a_busy_state_database_during_bookkeeping_is_retried_and_counted() {
        let dir = state::testutil::tmpdir();
        let (entered, entered_rx) = mpsc::sync_channel(1);
        let (go, go_rx) = mpsc::sync_channel(1);
        let mut w = Worker::start(Held(entered, go_rx), dir.path().into()).unwrap();
        let holder = state::open_state(dir.path(), 0).unwrap();
        w.tick(0).unwrap();
        entered_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        holder.execute_batch("BEGIN IMMEDIATE").unwrap();
        go.send(()).unwrap();
        let r = w.rx.recv_timeout(Duration::from_secs(30)).unwrap();
        assert_eq!(r, Completion::AccountingBusy);
        w.complete(r, 0).unwrap();
        holder.execute_batch("ROLLBACK").unwrap();
        // The next tick counts it and the next attempt runs as usual.
        w.tick(1000).unwrap();
        assert!(w.busy, "the retry was sent");
        entered_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        go.send(()).unwrap();
        let r = w.rx.recv_timeout(Duration::from_secs(30)).unwrap();
        assert!(matches!(r, Completion::Recorded(Ok(1))));
        w.complete(r, 1000).unwrap();
        w.stop().unwrap();
        let db = state::open_state(dir.path(), 1000).unwrap();
        assert_eq!(state::counter(&db, "uplink_accounting_busy").unwrap(), 1);
        assert_eq!(state::counter(&db, "uplink_attempts").unwrap(), 1);
    }

    /// Busy bookkeeping is retried a bounded number of times in a row, then it is a failure.
    #[test]
    fn busy_bookkeeping_is_bounded() {
        let dir = state::testutil::tmpdir();
        let (entered, _entered_rx) = mpsc::sync_channel(1);
        let (_go, go_rx) = mpsc::sync_channel(1);
        let mut w = Worker::start(Held(entered, go_rx), dir.path().into()).unwrap();
        for k in 0..MAX_BUSY_ACCOUNTING {
            w.complete(Completion::AccountingBusy, i64::from(k)).unwrap();
        }
        assert_eq!(w.complete(Completion::AccountingBusy, 99).unwrap_err().code(), "uplink_state_failed");
        // One success in between starts the count again.
        let dir = state::testutil::tmpdir();
        let (entered, _entered_rx) = mpsc::sync_channel(1);
        let (_go, go_rx) = mpsc::sync_channel(1);
        let mut w = Worker::start(Held(entered, go_rx), dir.path().into()).unwrap();
        for k in 0..MAX_BUSY_ACCOUNTING {
            w.complete(Completion::AccountingBusy, i64::from(k)).unwrap();
        }
        w.complete(Completion::Recorded(Ok(1)), 50).unwrap();
        w.complete(Completion::AccountingBusy, 51).unwrap();
    }
}

#[cfg(test)]
mod rollback_diagnostic_probes {
    use super::*;
    use std::time::{Duration, Instant};

    struct Entered(SyncSender<()>);
    impl UploadAttempt for Entered {
        fn attempt(&mut self, _: i64, _: tokio_util::sync::CancellationToken) -> Result<usize, AgentError> {
            self.0.send(()).unwrap();
            Err(reject("diagnostic_adapter_failure"))
        }
    }
    fn refuse_persistence(path: &std::path::Path) {
        let db = state::open_state(path, 0).unwrap();
        db.execute_batch("CREATE TRIGGER diagnostic_refuse_attempt BEFORE INSERT ON counters WHEN NEW.name='uplink_attempts' BEGIN SELECT RAISE(ABORT,'diagnostic_refusal'); END").unwrap();
    }
    fn observer(path: &std::path::Path) -> spud_store::Db {
        spud_store::open_ro(
            &spud_store::DbPath::new(path.join(state::STATE_DB_NAME)).unwrap(),
            &spud_store::OpenOptions::read_only(),
        )
        .unwrap()
    }
    fn wait_durable(db: &spud_store::Db, expected: u64) {
        let until = Instant::now() + Duration::from_secs(3);
        while state::counter(db, "uplink_attempts").unwrap() < expected {
            assert!(Instant::now() < until, "entered upload did not become durable");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn rollback_diag_complete_must_surface_accounting_refusal() {
        let dir = state::testutil::tmpdir();
        let (tx, rx) = mpsc::sync_channel(1);
        let mut w = Worker::start(Entered(tx), dir.path().into()).unwrap();
        refuse_persistence(dir.path());
        w.tick(0).unwrap();
        rx.recv_timeout(Duration::from_secs(3)).unwrap();
        let result = w.rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(result, Completion::AccountingFailed);
        let completed = w.complete(result, 0);
        let stopped = w.stop();
        let db = state::open_state(dir.path(), 0).unwrap();
        let attempts = state::counter(&db, "uplink_attempts").unwrap();
        println!("DIAG complete={completed:?} stop={stopped:?} accounting_attempts={attempts}");
        assert!(completed.is_err(), "a durable accounting refusal must be observable from completion");
    }

    #[test]
    fn rollback_diag_shutdown_must_surface_queued_accounting_refusal() {
        let dir = state::testutil::tmpdir();
        let (tx, rx) = mpsc::sync_channel(1);
        let mut w = Worker::start(Entered(tx), dir.path().into()).unwrap();
        refuse_persistence(dir.path());
        w.tick(0).unwrap();
        rx.recv_timeout(Duration::from_secs(3)).unwrap();
        // Close the request channel and join exactly this worker without taking
        // its result. Its one completion remains queued for public stop().
        w.tx.take();
        w.join.take().unwrap().join().unwrap();
        let stopped = w.stop();
        let db = state::open_state(dir.path(), 0).unwrap();
        let attempts = state::counter(&db, "uplink_attempts").unwrap();
        println!("DIAG queued_completion_stop={stopped:?} accounting_attempts={attempts}");
        assert!(stopped.is_err(), "a queued durable accounting refusal must be observable from shutdown");
    }

    #[test]
    fn rollback_diag_durable_barriers_preserve_original_rollback_contract() {
        let dir = state::testutil::tmpdir();
        let (tx, rx) = mpsc::sync_channel(1);
        let mut w = Worker::start(Entered(tx.clone()), dir.path().into()).unwrap();
        let db = observer(dir.path());
        w.tick(3_600_000).unwrap();
        rx.recv_timeout(Duration::from_secs(3)).unwrap();
        wait_durable(&db, 1);
        drop(db);
        w.stop().unwrap();
        let mut w = Worker::start(Entered(tx), dir.path().into()).unwrap();
        let db = observer(dir.path());
        w.tick(0).unwrap();
        w.tick(60_000).unwrap();
        rx.recv_timeout(Duration::from_secs(3)).unwrap();
        wait_durable(&db, 2);
        w.tick(120_000).unwrap();
        drop(db);
        w.stop().unwrap();
        let db = state::open_state(dir.path(), 120_000).unwrap();
        let attempts = state::counter(&db, "uplink_attempts").unwrap();
        println!("DIAG barrier_attempts_after_rollback_120s={attempts}");
        assert!(attempts > 1, "future-wall deadline must not suppress retries after rollback");
        assert_eq!(attempts, 2);
        assert_eq!(state::counter(&db, "uplink_clock_rebases").unwrap(), 1);
    }

    #[test]
    fn accounting_failure_surfaces_through_tick_and_fences_later_dispatch_after_store_recovers() {
        let dir = state::testutil::tmpdir();
        let (tx, rx) = mpsc::sync_channel(1);
        let mut w = Worker::start(Entered(tx), dir.path().into()).unwrap();
        refuse_persistence(dir.path());
        w.tick(0).unwrap();
        rx.recv_timeout(Duration::from_secs(3)).unwrap();
        w.tx.take();
        w.join.take().unwrap().join().unwrap();
        assert_eq!(w.tick(1000).unwrap_err().code(), "uplink_state_failed");
        let db = state::open_state(dir.path(), 0).unwrap();
        db.execute_batch("DROP TRIGGER diagnostic_refuse_attempt").unwrap();
        assert_eq!(w.tick(2000).unwrap_err().code(), "uplink_state_failed");
        assert_eq!(state::counter(&db, "uplink_attempts").unwrap(), 0);
        assert!(rx.try_recv().is_err());
        assert_eq!(w.stop().unwrap_err().code(), "uplink_state_failed");
    }

    #[test]
    fn recorded_adapter_error_cannot_impersonate_an_accounting_failure() {
        struct SameCode;
        impl UploadAttempt for SameCode {
            fn attempt(&mut self, _: i64, _: tokio_util::sync::CancellationToken) -> Result<usize, AgentError> {
                Err(reject("uplink_state_failed"))
            }
        }
        let dir = state::testutil::tmpdir();
        let mut w = Worker::start(SameCode, dir.path().into()).unwrap();
        w.tick(0).unwrap();
        let result = w.rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(result, Completion::Recorded(Err("uplink_state_failed")));
        w.complete(result, 0).unwrap();
        assert!(!w.state_failed);
        w.stop().unwrap();
        let db = state::open_state(dir.path(), 0).unwrap();
        assert_eq!(state::counter(&db, "uplink_attempts").unwrap(), 1);
        assert_eq!(state::counter(&db, "uplink_attempt_failures").unwrap(), 1);
    }
}

#[cfg(test)]
mod schedule_tests {
    use super::*;
    use crate::event::{AgentEvent, EventSink, Route, Source};
    use std::time::Duration;

    struct Counted(SyncSender<()>);
    impl UploadAttempt for Counted {
        fn attempt(&mut self, _: i64, _: tokio_util::sync::CancellationToken) -> Result<usize, AgentError> {
            self.0.send(()).unwrap();
            Ok(1)
        }
        fn batch_wait_ms(&self) -> Option<i64> {
            Some(5000)
        }
    }
    fn admit(dir: &std::path::Path, from: i64, n: i64) {
        let db = state::open_state(dir, 0).unwrap();
        let mut spool = crate::spool::SpoolSink::new(
            &db,
            spud_wire::ids::DeviceId::from_bytes([5; 32]),
            1,
            spud_proto::digest::sha256_hex(b"p"),
            Default::default(),
        )
        .unwrap();
        let events: Vec<AgentEvent> = (from..from + n)
            .map(|i| {
                let data = std::collections::BTreeMap::from([("n".to_owned(), spud_proto::Value::from(i))]);
                AgentEvent::build(Source::Tail, Route::RetainOnly, i, data).unwrap()
            })
            .collect();
        spool.admit(&events).unwrap();
    }

    /// An empty spool never connects; a few records wait for the batch window; a full batch
    /// goes at once.
    #[test]
    fn connects_only_for_records_and_waits_for_a_batch() {
        let dir = state::testutil::tmpdir();
        let (tx, rx) = mpsc::sync_channel(4);
        let mut w = Worker::start(Counted(tx), dir.path().into()).unwrap();
        for t in [0, 1000, 2000, 30_000] {
            w.tick(t).unwrap();
        }
        assert!(rx.recv_timeout(Duration::from_millis(200)).is_err(), "empty spool: no attempt");
        admit(dir.path(), 1, 3);
        w.tick(31_000).unwrap();
        w.tick(35_000).unwrap();
        assert!(rx.recv_timeout(Duration::from_millis(200)).is_err(), "three records wait for the window");
        w.tick(36_000).unwrap();
        rx.recv_timeout(Duration::from_secs(3)).unwrap();
        let done = w.rx.recv_timeout(Duration::from_secs(3)).unwrap();
        w.complete(done, 36_000).unwrap();
        admit(dir.path(), 4, 64);
        w.tick(37_000).unwrap();
        rx.recv_timeout(Duration::from_secs(3)).unwrap();
        w.stop().unwrap();
    }
}
