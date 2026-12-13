//! The optional outputs' writer thread: the conversation summary ([`crate::conversation`]) and the
//! door table with its file and its alert file ([`crate::doors`]).
//!
//! **The rule.** No optional output may do unbounded work, a sort, an allocation that grows with a
//! cap, a file write, a rotation or an fsync on the receive thread; none may stop the collector
//! from starting or running, or delay or prevent the existing outputs for the record that fed it.
//!
//! **The design.** One bounded hand-off. For each record, after the detector and the record file
//! (the existing outputs) are done with it, the receive thread copies the few values the optional
//! outputs read into a fixed-size [`HandoffFlow`] and offers it to a channel of
//! [`HANDOFF_CAPACITY`] items with `try_send`. That is the whole of its optional work: no
//! allocation (the channel's slots are allocated once, when it is made), no lock, no wait. When the
//! channel is full the item is dropped and counted; the next item that gets through carries the
//! number dropped just before it, so the summary marks the slot those records fell in. Once a
//! second the receive thread also offers a clock reading (wall time, the collector's running loss
//! count), so slots close on time when traffic is quiet; a dropped reading is counted and harmless.
//!
//! One writer thread owns everything else: the summary table, slot encoding, file writes and
//! rotations, the door table with its evictions, the door-table file (built, encoded, written and
//! synced there, on the detector-state interval and at shutdown) and the door alert file. Its
//! failures are counted in its own health objects and switch only that output off; they never set
//! the collector's top-level `last_error`. Its files are opened by the writer thread, so a file that
//! cannot be opened never delays or stops start-up.
//!
//! **Bounds.** Receive thread per record: one copy of about a hundred bytes and one `try_send`.
//! Channel: [`HANDOFF_CAPACITY`] items, allocated once. Writer thread: the summary's slot table
//! (its key cap) and one held slot, the door tables (their caps, checked against
//! [`crate::doors::MAX_DOOR_TABLE_MEMORY_BYTES`]), one encoded block or door-table file at a time.
//!
//! **Shutdown.** The receive loop stops, the existing outputs are flushed and the detector state is
//! saved first; then the channel is closed, the writer drains what is queued, writes the held and
//! the open slot, saves the door table and ends. The collector waits for it at most [`STOP_WAIT`]
//! after writing required final health, then refreshes just the optional facts.

use crate::conversation::{BlockSink, ConversationSummary, KernelPollBounds, LossWindow, SummaryConfig, SummaryFacts, SummaryFlow, WholeLineFile};
use crate::doors::{
    DOOR_ALERT_FILE_BYTES, DoorFlow, DoorLoad, DoorSettings, DoorTable, DoorTableFacts, InsideNets, load_door_state_with_cap,
    save_door_state, start_state,
};
use crate::model::FlowRecord;
use crate::paths::{PathName, PrivateParent, mutable_file};
use crate::state_file::StateLoaded;
use crate::vantage::GatewayVantage;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::time::{Duration, Instant};

/// Items the channel holds. At about a hundred bytes each this is about 400 KiB, allocated once.
pub const HANDOFF_CAPACITY: usize = 4_096;
/// How often the receive thread offers a clock reading, in monotonic milliseconds.
pub const CLOCK_EVERY_MS: u64 = 1_000;
/// How long the collector waits for the writer at shutdown.
pub const STOP_WAIT: Duration = Duration::from_secs(10);
/// How long the writer waits for an item before it looks again (it has no clock of its own).
const WRITER_POLL: Duration = Duration::from_millis(500);
const START_WAIT: Duration = Duration::from_secs(5);
const STARTING: u8 = 0;
const STARTED: u8 = 1;
const START_TIMED_OUT: u8 = 2;
const STALL_AFTER: Duration = Duration::from_secs(5);

/// What the optional outputs read from one record: a fixed-size copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandoffFlow {
    /// The summary's values (key, receipt time, counts, sampling).
    pub summary: SummaryFlow,
    /// Source port (the door rule needs both ports).
    pub src_port: u16,
}

impl From<&FlowRecord> for HandoffFlow {
    fn from(rec: &FlowRecord) -> Self {
        HandoffFlow { summary: SummaryFlow::from(rec), src_port: rec.src_port }
    }
}

impl HandoffFlow {
    fn door(&self) -> DoorFlow {
        let k = &self.summary.key;
        DoorFlow { src: k.src, dst: k.dst, src_port: self.src_port, dst_port: k.dst_port, proto: k.proto, bytes: self.summary.bytes }
    }
}

impl KernelPollBounds {
    fn apply(self, summary: &mut ConversationSummary, loss: LossWindow, backward_peak: u64) {
        // Catch-up may itself write a held slot. Do not witness during catch-up before
        // all the newly delivered gaps have been marked.
        if loss.present() || backward_peak != 0 { summary.kernel_observations(u64::MAX, 0); }
        summary.source_loss(loss);
        summary.source_reversal(backward_peak);
        summary.kernel_observations(self.from_ns, self.through_ns);
    }
}

#[derive(Clone, Copy)]
struct KernelSample { started_ns: u64, finished_ns: u64, drops: u64 }

enum Item {
    Flow { flow: HandoffFlow, drops_before: u64, backward_peak: u64, loss: LossWindow, kernel: KernelPollBounds },
    Clock { wall_ns: u64, mono_ms: u64, drops_before: u64, backward_peak: u64, loss: LossWindow, kernel: KernelPollBounds },
}

/// A refused hand-off without the item it hands back. The item is a fixed-size value the caller drops
/// either way, and keeping it would make every send result as large as the item.
fn without_item(refused: TrySendError<Item>) -> TrySendError<()> {
    match refused {
        TrySendError::Full(_) => TrySendError::Full(()),
        TrySendError::Disconnected(_) => TrySendError::Disconnected(()),
    }
}

/// Estimated channel allocation at its fixed capacity.
pub fn handoff_memory_estimate_bytes() -> u64 {
    (HANDOFF_CAPACITY * (std::mem::size_of::<Item>() + std::mem::size_of::<usize>())) as u64
}

/// The door part of the optional outputs, as the service configured it.
#[derive(Clone, Debug)]
pub struct DoorPlan {
    /// The section's settings.
    pub settings: DoorSettings,
    /// The site's named networks.
    pub nets: InsideNets,
    /// Snapshot age limit (the detector state's).
    pub max_age_secs: u64,
    /// Bound on silent relearning after a refused file (the detector state's).
    pub rejected_learn_secs: u64,
    /// Interval between door-table writes (the detector state's).
    pub save_interval_ms: u64,
    /// The door-table file may not be used (its path is another output's file); the table runs in
    /// memory only and health says so.
    pub state_refused: Option<&'static str>,
    /// The alert file may not be used (its path is another output's file); no alert is written.
    pub alert_refused: Option<&'static str>,
}

/// What the writer thread is given at start.
#[derive(Clone, Debug, Default)]
pub struct OptionalPlan {
    pub(crate) admission: Option<crate::service::ServiceConfig>,
    /// Configured maximum disk footprint, including rotated files and state temporaries.
    pub disk_bound_bytes: u64,
    /// The conversation summary, with its vantage; or the code that keeps it off.
    pub summary: Option<(SummaryConfig, GatewayVantage, Option<&'static str>)>,
    /// The door table.
    pub doors: Option<DoorPlan>,
}

impl OptionalPlan {
    /// True when there is anything to run.
    pub fn is_empty(&self) -> bool {
        self.summary.is_none() && self.doors.is_none()
    }
}

/// The `doors` object of the health file: counts, flags and file metadata, never an address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DoorHealth {
    /// The table's counters.
    #[serde(flatten)]
    pub table: DoorTableFacts,
    /// `starting` until the writer has read the file, then `running`.
    pub state: &'static str,
    /// `new_inbound_service` lines written to the door alert file.
    pub alerts_written: u64,
    /// Alerts produced but not written (the file was off or a write failed).
    pub alerts_dropped: u64,
    /// `not_configured`, `writing` or `off` (then `alert_file_error` says why).
    pub alert_file: &'static str,
    /// Why the alert file is off.
    pub alert_file_error: Option<&'static str>,
    /// True when `doors.state` names a file it may use.
    pub state_configured: bool,
    /// How the door-table file was restored (`starting`, `none`, `loaded`, `rejected`).
    pub state_loaded: &'static str,
    /// When refused, the fixed reason code.
    pub state_reject_reason: Option<&'static str>,
    /// A refused file could not be set aside.
    pub state_quarantine_failed: bool,
    /// When refused: the Unix time the shortened silent relearning ends.
    pub state_relearn_until_unix: Option<u64>,
    /// Unix time of the last successful write (or the save time of the file read at start).
    pub state_saved_at_unix: Option<u64>,
    /// Successful writes since start.
    pub state_saves: u64,
    /// Failed writes since start.
    pub state_save_failures: u64,
    /// Size of the file after the last write (or as read at start).
    pub state_bytes: Option<u64>,
    /// Last door error code (`null` when none). Kept here, never in the collector's `last_error`.
    pub last_error: Option<&'static str>,
}

/// The `optional_outputs` object of the health file: the hand-off and the writer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct HandoffFacts {
    /// Channel slots.
    pub queue_capacity: u64,
    /// Records handed to the writer.
    pub flows_handed_off: u64,
    /// Records refused because the queue was full.
    pub flows_dropped: u64,
    /// Clock readings refused, including when the writer was unavailable.
    pub clock_readings_dropped: u64,
    /// Accepted flows whose handling finished.
    pub flows_processed: u64,
    /// Accepted clock readings whose handling finished.
    pub clocks_processed: u64,
    /// Accepted flows unfinished when the writer was lost or the stop deadline elapsed.
    pub flows_abandoned: u64,
    /// Accepted clock readings unfinished when the writer was lost or the deadline elapsed.
    pub clocks_abandoned: u64,
    /// Flow offers refused because the writer was unavailable.
    pub flows_writer_unavailable: u64,
    /// Seconds without progress before pending work marks a writer stalled.
    pub stall_after_secs: u64,
    /// Maximum logical bytes for optional output files.
    pub disk_bound_bytes: u64,
    /// `running`, `stopped`, `not_started` (the thread could not be made), `gone` (it ended early)
    /// or `did_not_stop` (it was still busy after the shutdown wait).
    pub writer: &'static str,
}

#[derive(Clone, Debug, Default)]
struct WorkerFacts {
    summary: Option<SummaryFacts>,
    doors: Option<DoorHealth>,
}

#[derive(Default)]
struct Shared {
    facts: Mutex<WorkerFacts>,
    summary_rotating: Arc<AtomicBool>,
    final_backward_peak: AtomicU64,
    final_drops: AtomicU64,
    final_kernel_from: AtomicU64,
    final_kernel_through: AtomicU64,
    final_loss_first: AtomicU64,
    final_loss_last: AtomicU64,
    flows_processed: AtomicU64,
    clocks_processed: AtomicU64,
    progress_ms: AtomicU64,
    abandoned: AtomicBool,
    gone: AtomicBool,
    startup: AtomicU8,
}

impl Shared {
    fn startup_status(&self, epoch: Instant) -> u8 {
        if epoch.elapsed() >= START_WAIT {
            let _ = self.startup.compare_exchange(STARTING, START_TIMED_OUT, Ordering::AcqRel, Ordering::Acquire);
        }
        self.startup.load(Ordering::Acquire)
    }
}

/// The receive thread's end of the hand-off.
pub struct Handoff {
    tx: Option<SyncSender<Item>>,
    shared: Arc<Shared>,
    done: Option<Receiver<()>>,
    join: Option<std::thread::JoinHandle<()>>,
    pending_drops: u64,
    pending_backward_peak: u64,
    last_source_wall: u64,
    previous_loss_sample_ns: u64,
    kernel_baseline: Option<KernelSample>,
    // Wall-time extrema since the last counted poll, including both ends of that poll.
    kernel_observed: LossWindow,
    kernel_gap: bool,
    kernel_support: KernelPollBounds,
    started_wall_ns: u64,
    loss_seen: u64,
    pending_loss: LossWindow,
    handed: u64,
    dropped: u64,
    clocks_dropped: u64,
    last_clock_ms: Option<u64>,
    clocks_handed: u64,
    unavailable: u64,
    epoch: Instant,
    pending_since: u64,
    disk_bound_bytes: u64,
    stopped_progress: Option<(u64, u64)>,
    writer: &'static str,
    cache: std::cell::RefCell<WorkerFacts>,
}

fn starting_summary(cfg: &SummaryConfig) -> SummaryFacts {
    SummaryFacts {
        enabled: true,
        state: "starting",
        previous_tail: None,
        slot_secs: cfg.slot_secs,
        keys_cap: u64::try_from(cfg.max_keys_per_slot).unwrap_or(u64::MAX),
        slots_written: 0,
        slots_incomplete: 0,
        last_slot_start_unix: None,
        open_slot_keys: 0,
        lines_written: 0,
        bytes_written: 0,
        file_bytes_current: 0,
        rotations: 0,
        blocks_cut_back: 0,
        flows_folded: 0,
        slots_with_overflow: 0,
        late_records: 0,
        slots_lost: 0,
        last_error: None,
    }
}

fn starting_doors(plan: &DoorPlan) -> DoorHealth {
    DoorHealth {
        table: DoorTableFacts { alert_enabled: plan.settings.alert_enabled(), ..DoorTableFacts::default() },
        state: "starting",
        alerts_written: 0,
        alerts_dropped: 0,
        alert_file: if plan.settings.alert_enabled() { "starting" } else { "not_configured" },
        alert_file_error: None,
        state_configured: plan.settings.state.is_some() && plan.state_refused.is_none(),
        state_loaded: "starting",
        state_reject_reason: None,
        state_quarantine_failed: false,
        state_relearn_until_unix: None,
        state_saved_at_unix: None,
        state_saves: 0,
        state_save_failures: 0,
        state_bytes: None,
        last_error: plan.state_refused,
    }
}

impl Handoff {
    /// Start the writer thread for `plan` (nothing when the plan is empty). `start_wall_ns` is the
    /// collector's start time. Never fails: a thread that cannot be made leaves the optional
    /// outputs off, and health says `not_started`.
    pub fn start(plan: OptionalPlan, start_wall_ns: u64) -> Option<Handoff> {
        Self::start_worker(plan, start_wall_ns, writer_main)
    }

    #[cfg(test)]
    pub(crate) fn start_with_close_hook(
        plan: OptionalPlan,
        start_wall_ns: u64,
        at_close: impl FnOnce() + Send + std::panic::UnwindSafe + 'static,
    ) -> Option<Handoff> {
        Self::start_worker(plan, start_wall_ns, move |rx, _, _, _, _| {
            while rx.recv().is_ok() {}
            at_close();
        })
    }

    fn start_worker(
        plan: OptionalPlan,
        start_wall_ns: u64,
        run: impl FnOnce(Receiver<Item>, OptionalPlan, &Shared, Instant, u64) + Send + std::panic::UnwindSafe + 'static,
    ) -> Option<Handoff> {
        if plan.is_empty() {
            return None;
        }
        let initial = WorkerFacts {
            summary: plan.summary.as_ref().map(|(cfg, _, _)| starting_summary(cfg)),
            doors: plan.doors.as_ref().map(starting_doors),
        };
        let shared = Arc::new(Shared {
            facts: Mutex::new(initial.clone()),
            final_loss_first: AtomicU64::new(u64::MAX),
            final_kernel_from: AtomicU64::new(u64::MAX),
            startup: AtomicU8::new(if plan.admission.is_some() { STARTING } else { STARTED }),
            ..Shared::default()
        });
        let (tx, rx) = std::sync::mpsc::sync_channel(HANDOFF_CAPACITY);
        let (done_tx, done_rx) = std::sync::mpsc::sync_channel(1);
        let worker_shared = Arc::clone(&shared);
        let epoch = Instant::now();
        let disk_bound_bytes = plan.disk_bound_bytes;
        let spawned = std::thread::Builder::new()
            .name("spud-flow-optional".to_owned())
            .spawn(move || {
                let done = std::panic::catch_unwind(|| run(rx, plan, &worker_shared, epoch, start_wall_ns));
                if let Err(panic) = done {
                    worker_shared.gone.store(true, Ordering::Release);
                    std::panic::resume_unwind(panic);
                }
                let _ = done_tx.send(());
            });
        let (tx, done, join, writer) = match spawned {
            Ok(join) => (Some(tx), Some(done_rx), Some(join), "running"),
            Err(_) => (None, None, None, "not_started"),
        };
        Some(Handoff {
            tx,
            shared,
            done,
            join,
            pending_drops: 0,
            pending_backward_peak: 0,
            last_source_wall: start_wall_ns,
            previous_loss_sample_ns: start_wall_ns,
            kernel_baseline: None,
            kernel_observed: LossWindow { first_ns: start_wall_ns, last_ns: start_wall_ns },
            kernel_gap: true,
            kernel_support: KernelPollBounds::default(),
            started_wall_ns: start_wall_ns,
            loss_seen: 0,
            pending_loss: LossWindow::default(),
            handed: 0,
            dropped: 0,
            clocks_dropped: 0,
            last_clock_ms: None,
            clocks_handed: 0,
            unavailable: 0,
            epoch,
            pending_since: 0,
            disk_bound_bytes,
            stopped_progress: None,
            writer,
            cache: std::cell::RefCell::new(initial),
        })
    }

    /// Offer one record. Never waits, never allocates: a full channel drops it, counted.
    pub fn flow(&mut self, rec: &FlowRecord) {
        let idle = !self.has_pending();
        self.observe_wall(rec.received_ns);
        let item = Item::Flow { flow: HandoffFlow::from(rec), drops_before: self.pending_drops, backward_peak: self.pending_backward_peak, loss: self.pending_loss, kernel: self.kernel_support };
        match self.tx.as_ref().filter(|_| self.shared.startup_status(self.epoch) != START_TIMED_OUT).map(|tx| tx.try_send(item).map_err(without_item)) {
            Some(Ok(())) => {
                self.pending_drops = 0;
                self.pending_backward_peak = 0;
                self.pending_loss = LossWindow::default();
                self.handed = self.handed.saturating_add(1);
                if idle {
                    self.pending_since = elapsed_ms(self.epoch);
                }
            }
            Some(Err(TrySendError::Full(_))) => {
                self.pending_drops = self.pending_drops.saturating_add(1);
                self.dropped = self.dropped.saturating_add(1);
            }
            Some(Err(TrySendError::Disconnected(_))) | None => {
                if self.writer == "running" && self.shared.startup_status(self.epoch) != START_TIMED_OUT {
                    self.writer = "gone";
                }
                self.pending_drops = self.pending_drops.saturating_add(1);
                self.unavailable = self.unavailable.saturating_add(1);
            }
        }
    }

    pub(crate) fn observe_wall(&mut self, wall_ns: u64) {
        self.kernel_observed.include(wall_ns, wall_ns);
        let previous = std::mem::replace(&mut self.last_source_wall, wall_ns);
        if wall_ns < previous {
            self.kernel_gap = true;
            self.kernel_support = KernelPollBounds::default();
            self.pending_backward_peak = self.pending_backward_peak.max(previous);
        }
    }

    /// Actual socket-counter samples never derive their times from a cached aggregate.
    pub(crate) fn kernel_polled(&mut self, started_ns: u64, finished_ns: u64, reading: crate::ingress::KernelDrops) {
        self.observe_wall(started_ns);
        self.observe_wall(finished_ns);
        let crate::ingress::KernelDrops::Counted { drops, .. } = reading else {
            self.kernel_gap = true;
            return;
        };
        let sample = KernelSample { started_ns, finished_ns, drops };
        let prior = self.kernel_baseline.replace(sample);
        if drops > prior.map_or(0, |p| p.drops) {
            self.pending_loss.include(self.kernel_observed.first_ns, self.kernel_observed.last_ns);
        }
        self.kernel_observed = LossWindow::default();
        self.kernel_observed.include(started_ns, finished_ns);
        // A reset/wrap, an unsupported poll, or non-monotonic brackets break continuity.
        // A fresh counter is a baseline; the next valid observation can bound a clean interval.
        let timely = started_ns >= self.started_wall_ns && finished_ns >= started_ns
            && finished_ns - started_ns <= crate::conversation::UPSTREAM_SETTLE_NS;
        let broken = self.kernel_gap || !timely || prior.is_none_or(|p| {
            drops < p.drops || started_ns < p.finished_ns
                || started_ns.saturating_sub(p.started_ns) > crate::conversation::UPSTREAM_SETTLE_NS
        });
        if broken { self.kernel_support.from_ns = finished_ns; }
        self.kernel_support.through_ns = if timely { started_ns } else { 0 };
        self.kernel_gap = !timely;
    }

    /// Compare the exporter's running sequence-loss counter, before throttling or trying the bounded queue.
    pub(crate) fn observe_loss(&mut self, wall_ns: u64, total: u64) {
        self.observe_wall(wall_ns);
        if total > self.loss_seen {
            // Keep the existing exporter-loss settle allowance as well as the observed interval.
            let earliest = self.previous_loss_sample_ns.min(wall_ns).saturating_sub(crate::conversation::UPSTREAM_SETTLE_NS);
            self.pending_loss.include(earliest, self.previous_loss_sample_ns.max(wall_ns));
            self.loss_seen = total;
        }
        self.previous_loss_sample_ns = wall_ns;
    }

    /// Offer a clock reading once per [`CLOCK_EVERY_MS`], or immediately after a reversal. `upstream_loss` is the
    /// collector's running count of missing exporter sequence numbers. Socket drop polls arrive separately.
    pub fn clock(&mut self, mono_ms: u64, wall_ns: u64, upstream_loss: u64) {
        self.observe_loss(wall_ns, upstream_loss);
        if !self.pending_loss.present() && self.pending_backward_peak == 0 && self.last_clock_ms.is_some_and(|last| mono_ms.saturating_sub(last) < CLOCK_EVERY_MS) {
            return;
        }
        self.last_clock_ms = Some(mono_ms);
        let idle = !self.has_pending();
        let item = Item::Clock { wall_ns, mono_ms, drops_before: self.pending_drops, backward_peak: self.pending_backward_peak, loss: self.pending_loss, kernel: self.kernel_support };
        match self.tx.as_ref().filter(|_| self.shared.startup_status(self.epoch) != START_TIMED_OUT).map(|tx| tx.try_send(item).map_err(without_item)) {
            Some(Ok(())) => {
                self.pending_drops = 0;
                self.pending_backward_peak = 0;
                self.pending_loss = LossWindow::default();
                self.clocks_handed = self.clocks_handed.saturating_add(1);
                if idle {
                    self.pending_since = elapsed_ms(self.epoch);
                }
            }
            Some(Err(TrySendError::Full(_))) => self.clocks_dropped = self.clocks_dropped.saturating_add(1),
            Some(Err(TrySendError::Disconnected(_))) | None => {
                self.clocks_dropped = self.clocks_dropped.saturating_add(1);
                if self.writer == "running" && self.shared.startup_status(self.epoch) != START_TIMED_OUT {
                    self.writer = "gone";
                }
            }
        }
    }

    /// Close the channel and wait for the writer, including file teardown.
    pub fn stop(&mut self, upstream_loss: u64) {
        self.stop_with_deadline(upstream_loss, STOP_WAIT);
    }

    fn stop_with_deadline(&mut self, upstream_loss: u64, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        self.shared.final_backward_peak.store(self.pending_backward_peak, Ordering::Release);
        self.shared.final_drops.store(self.pending_drops, Ordering::Release);
        self.observe_loss(self.last_source_wall, upstream_loss);
        self.shared.final_kernel_from.store(self.kernel_support.from_ns, Ordering::Release);
        self.shared.final_kernel_through.store(self.kernel_support.through_ns, Ordering::Release);
        self.shared.final_loss_first.store(self.pending_loss.first_ns, Ordering::Release);
        self.shared.final_loss_last.store(self.pending_loss.last_ns, Ordering::Release);
        drop(self.tx.take());
        let Some(done) = self.done.take() else { return };
        self.writer = match done.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(()) if self.shared.startup_status(self.epoch) == START_TIMED_OUT => "off",
            Ok(()) => "stopped",
            Err(RecvTimeoutError::Timeout) => {
                self.shared.abandoned.store(true, Ordering::Release);
                "did_not_stop"
            }
            Err(RecvTimeoutError::Disconnected) => "gone",
        };
        self.stopped_progress = Some(self.progress());
        // Acknowledgment follows all I/O and file destruction. Dropping the handle never waits.
        drop(self.join.take());
    }

    fn progress(&self) -> (u64, u64) {
        self.stopped_progress.unwrap_or_else(|| (
            self.shared.flows_processed.load(Ordering::Acquire),
            self.shared.clocks_processed.load(Ordering::Acquire),
        ))
    }

    fn has_pending(&self) -> bool {
        self.progress() != (self.handed, self.clocks_handed)
    }

    fn status(&self) -> &'static str {
        if self.writer != "running" {
            self.writer
        } else if self.shared.startup_status(self.epoch) == START_TIMED_OUT {
            "off"
        } else if self.shared.gone.load(Ordering::Acquire)
            || self.join.as_ref().is_some_and(std::thread::JoinHandle::is_finished)
        {
            "gone"
        } else if self.has_pending()
            && elapsed_ms(self.epoch).saturating_sub(
                self.pending_since.max(self.shared.progress_ms.load(Ordering::Acquire))
            ) >= STALL_AFTER.as_secs() * 1_000
        {
            "stalled"
        } else {
            "running"
        }
    }

    fn latest(&self) -> WorkerFacts {
        // Never wait for the writer: when it holds the lock, the previous copy is used.
        if let Ok(f) = self.shared.facts.try_lock() {
            *self.cache.borrow_mut() = f.clone();
        }
        self.cache.borrow().clone()
    }

    /// The summary's health object (`None` when it is not configured).
    pub fn summary_facts(&self) -> Option<SummaryFacts> {
        self.latest().summary.map(|mut facts| {
            if let Some(error) = self.worker_error() {
                facts.state = "off";
                facts.last_error = facts.last_error.or(Some(error));
            } else if facts.state == "writing" && self.shared.summary_rotating.load(Ordering::Acquire) {
                facts.state = "rotating";
            }
            facts
        })
    }

    /// The doors' health object (`None` when the section is absent).
    pub fn door_health(&self) -> Option<DoorHealth> {
        self.latest().doors.map(|mut health| {
            if let Some(error) = self.worker_error() {
                health.state = "off";
                health.last_error = health.last_error.or(Some(error));
                if health.alert_file != "not_configured" {
                    health.alert_file = "off";
                    health.alert_file_error = health.alert_file_error.or(Some(error));
                }
            }
            health
        })
    }

    fn worker_error(&self) -> Option<&'static str> {
        if self.shared.startup_status(self.epoch) == START_TIMED_OUT {
            return Some("optional_start_timeout");
        }
        match self.status() {
            "off" => Some("optional_start_timeout"),
            "gone" => Some("optional_writer_gone"),
            "not_started" => Some("optional_writer_not_started"),
            "did_not_stop" => Some("optional_writer_did_not_stop"),
            _ => None,
        }
    }

    /// The hand-off's health object.
    pub fn facts(&self) -> HandoffFacts {
        let writer = self.status();
        let (flows_processed, clocks_processed) = self.progress();
        let lost = matches!(writer, "gone" | "did_not_stop" | "off");
        HandoffFacts {
            queue_capacity: u64::try_from(HANDOFF_CAPACITY).unwrap_or(u64::MAX),
            flows_handed_off: self.handed,
            flows_dropped: self.dropped,
            clock_readings_dropped: self.clocks_dropped,
            flows_processed,
            clocks_processed,
            flows_abandoned: if lost { self.handed.saturating_sub(flows_processed) } else { 0 },
            clocks_abandoned: if lost { self.clocks_handed.saturating_sub(clocks_processed) } else { 0 },
            flows_writer_unavailable: self.unavailable,
            stall_after_secs: STALL_AFTER.as_secs(),
            disk_bound_bytes: self.disk_bound_bytes,
            writer,
        }
    }
}


struct DoorStateFile {
    path: PathBuf,
    parent: PrivateParent,
    inode: Option<(u64, u64)>,
}

impl DoorStateFile {
    fn open(path: &Path) -> Result<Self, &'static str> {
        use std::os::unix::fs::MetadataExt;
        let code = "doors_state_name_unsafe";
        let parent = PrivateParent::capture(path).map_err(|_| code)?;
        let dir = path.parent().ok_or(code)?;
        let uid = spud_store::fs::check_private_dir(dir).map_err(|_| code)?.uid();
        let limit = crate::doors::MAX_DOOR_FILE_BYTES;
        let quarantine = PathName::Quarantine(path.to_path_buf());
        let temporary = PathName::Temporary(path.to_path_buf());
        let mut quarantines = 0;
        for (index, entry) in std::fs::read_dir(dir).map_err(|_| code)?.enumerate() {
            if index >= 10_000 {
                return Err(code);
            }
            let entry = entry.map_err(|_| code)?.path();
            if temporary.matches(&entry) || crate::paths::door_temporary(path).as_ref() == Some(&entry) {
                return Err("doors_state_stale_temporary");
            }
            if quarantine.matches(&entry) {
                let meta = std::fs::symlink_metadata(&entry).map_err(|_| code)?;
                if !(meta.is_file() || meta.is_symlink()) || meta.nlink() != 1 || meta.uid() != uid || meta.len() > limit {
                    return Err(code);
                }
                quarantines += 1;
            }
        }
        if quarantines > crate::state_file::MAX_REJECTED_KEPT {
            return Err("doors_state_quarantine_cap");
        }
        match std::fs::symlink_metadata(path) {
            Ok(m) if (m.is_file() || m.is_symlink()) && m.nlink() == 1 && m.uid() == uid && m.len() <= limit => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err(code),
        }
        Ok(Self { path: path.to_path_buf(), parent, inode: None })
    }

    fn current_inode(&self) -> std::io::Result<Option<(u64, u64)>> {
        self.parent.check()?;
        Ok(mutable_file(&self.path)?.map(|(dev, ino, _)| (dev, ino)))
    }

    fn refresh(&mut self) -> std::io::Result<()> {
        self.inode = self.current_inode()?;
        Ok(())
    }

    fn check(&self) -> std::io::Result<()> {
        if self.current_inode()? != self.inode {
            return Err(std::io::Error::other("door state name changed"));
        }
        Ok(())
    }
}

struct DoorWriter {
    table: DoorTable,
    nets: InsideNets,
    state_file: Option<DoorStateFile>,
    save_interval_ms: u64,
    last_save_ms: Option<u64>,
    alert_file: Option<WholeLineFile>,
    health: DoorHealth,
    now: f64,
}

impl DoorWriter {
    fn start(plan: DoorPlan, start_unix: u64, allowed: &dyn Fn() -> bool) -> Self {
        let mut health = starting_doors(&plan);
        let mut refused = plan.state_refused;
        let mut state_file = plan.settings.state.as_ref().filter(|_| refused.is_none()).and_then(|path| {
            match DoorStateFile::open(path) {
                Ok(file) => Some(file),
                Err(code) => {
                    refused = Some(code);
                    None
                }
            }
        });
        let mut load = match &state_file {
            Some(file) if allowed() => load_door_state_with_cap(&file.path, plan.max_age_secs, start_unix, plan.settings.max_doors, allowed),
            Some(_) => DoorLoad::fresh(),
            None => DoorLoad::fresh(),
        };
        if load.quarantine_failed {
            refused = Some("doors_state_quarantine_failed");
            state_file = None;
        }
        if let Some(file) = &mut state_file
            && file.refresh().is_err()
        {
            refused = Some("doors_state_name_unsafe");
            state_file = None;
        }
        health.state_configured = state_file.is_some();
        health.last_error = refused;
        let now = start_unix as f64;
        let start = start_state(&mut load, &plan.settings, now, plan.rejected_learn_secs);
        health.state = "running";
        health.state_loaded = load.loaded.label();
        // A state file that would name another input or output is never read or written: say why.
        health.state_reject_reason = load.reject_reason.or(refused);
        health.state_quarantine_failed = load.quarantine_failed;
        health.state_saved_at_unix = load.saved_at_unix;
        health.state_bytes = load.bytes;
        health.state_relearn_until_unix = (load.loaded == StateLoaded::Rejected)
            .then(|| start_unix.saturating_add(plan.rejected_learn_secs.min(plan.settings.learn_secs)));
        let alert_refused = plan.alert_refused.or_else(|| (!allowed()).then_some("optional_start_timeout"));
        let alert_file = match (&plan.settings.alert_file, alert_refused) {
            (Some(_), Some(code)) => {
                health.alert_file = "off";
                health.alert_file_error = Some(code);
                None
            }
            (Some(path), None) => match WholeLineFile::open_lines(path, DOOR_ALERT_FILE_BYTES) {
                Ok(f) => {
                    health.alert_file = "writing";
                    Some(f)
                }
                Err(_) => {
                    health.alert_file = "off";
                    health.alert_file_error = Some("doors_alert_open_failed");
                    None
                }
            },
            (None, _) => None,
        };
        DoorWriter {
            table: DoorTable::new(plan.settings, now, start),
            nets: plan.nets,
            state_file,
            save_interval_ms: plan.save_interval_ms,
            last_save_ms: None,
            alert_file,
            health,
            now,
        }
    }

    fn flow(&mut self, f: &HandoffFlow) {
        let now = f.summary.received_ns as f64 / 1e9;
        self.now = self.now.max(now);
        let Some(alert) = self.table.observe(&f.door(), now, &self.nets) else { return };
        let written = match self.alert_file.as_mut().filter(|file| !file.is_off()) {
            Some(file) => alert.to_json_line().map_err(|_| "doors_alert_encode_failed")
                .and_then(|line| file.append(&line).map(|_| ())),
            None => Err("doors_alert_file_off"),
        };
        match written {
            Ok(()) => self.health.alerts_written = self.health.alerts_written.saturating_add(1),
            Err(code) => {
                self.health.alerts_dropped = self.health.alerts_dropped.saturating_add(1);
                if self.health.alert_file == "writing" && self.alert_file.as_ref().is_some_and(WholeLineFile::is_off) {
                    self.health.alert_file = "off";
                    self.health.alert_file_error = Some(code);
                }
                if self.health.alert_file_error.is_none() {
                    self.health.last_error = Some(code);
                }
            }
        }
    }

    fn save(&mut self, wall_unix: u64, mono_ms: u64) {
        let Some(file) = &mut self.state_file else { return };
        self.last_save_ms = Some(mono_ms);
        if file.check().is_err() {
            self.health.state_save_failures = self.health.state_save_failures.saturating_add(1);
            self.health.last_error = Some("doors_state_name_unsafe");
            self.health.state_configured = false;
            self.state_file = None;
            return;
        }
        match save_door_state(&file.path, self.table.snapshot(), wall_unix) {
            Ok(bytes) => {
                self.health.state_saves = self.health.state_saves.saturating_add(1);
                self.health.state_saved_at_unix = Some(wall_unix);
                self.health.state_bytes = Some(bytes);
                if file.refresh().is_err() {
                    self.health.last_error = Some("doors_state_name_unsafe");
                    self.health.state_configured = false;
                    self.state_file = None;
                    return;
                }
                if self.health.last_error == Some("doors_state_save_failed") {
                    self.health.last_error = None;
                }
            }
            Err(_) => {
                self.health.state_save_failures = self.health.state_save_failures.saturating_add(1);
                self.health.last_error = Some("doors_state_save_failed");
            }
        }
    }

    fn clock(&mut self, wall_ns: u64, mono_ms: u64) {
        self.now = self.now.max(wall_ns as f64 / 1e9);
        if self.last_save_ms.is_none_or(|last| mono_ms.saturating_sub(last) >= self.save_interval_ms) {
            self.save(wall_ns / 1_000_000_000, mono_ms);
        }
    }

    fn facts(&mut self) -> DoorHealth {
        self.health.table = self.table.facts(self.now);
        self.health.clone()
    }
}

struct UnwindFlag<'a>(&'a Shared);

impl Drop for UnwindFlag<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.gone.store(true, Ordering::Release);
        }
    }
}

struct Writer {
    summary: Option<ConversationSummary>,
    doors: Option<DoorWriter>,
    last_wall_ns: u64,
    last_mono_ms: u64,
}

fn elapsed_ms(epoch: Instant) -> u64 {
    u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn admit_plan(plan: &mut OptionalPlan, check: impl FnOnce() -> Result<[Option<&'static str>; 3], crate::error::FlowError>) {
    let [summary, state, alerts] = check().unwrap_or([Some("optional_path_admission_failed"); 3]);
    if let Some((_, _, refused)) = &mut plan.summary {
        *refused = summary;
    }
    if let Some(doors) = &mut plan.doors {
        doors.state_refused = state;
        doors.alert_refused = alerts;
    }
}

fn writer_main(rx: Receiver<Item>, mut plan: OptionalPlan, shared: &Shared, epoch: Instant, start_wall_ns: u64) {
    let allowed = || shared.startup_status(epoch) != START_TIMED_OUT && !shared.abandoned.load(Ordering::Acquire);
    if let Some(config) = plan.admission.take() {
        admit_plan(&mut plan, || config.path_admission(false));
    }
    if !allowed() {
        return;
    }
    let summary = plan.summary.map(|(cfg, vantage, refused)| match refused {
        Some(code) => ConversationSummary::refused(&cfg, vantage, code, start_wall_ns),
        None => ConversationSummary::start_checked(&cfg, vantage, start_wall_ns, &allowed, Some(Arc::clone(&shared.summary_rotating))),
    });
    if !allowed() {
        return;
    }
    let doors = plan.doors.map(|d| DoorWriter::start(d, start_wall_ns / 1_000_000_000, &allowed));
    if !allowed() || shared.startup.compare_exchange(STARTING, STARTED, Ordering::AcqRel, Ordering::Acquire) == Err(START_TIMED_OUT) {
        return;
    }
    let mut w = Writer { summary, doors, last_wall_ns: start_wall_ns, last_mono_ms: 0 };
    let _unwind = UnwindFlag(shared);
    w.publish(shared);
    while !shared.abandoned.load(Ordering::Acquire) {
        match rx.recv_timeout(WRITER_POLL) {
            Ok(Item::Flow { flow, drops_before, backward_peak, loss, kernel }) => {
                let mut latched = false;
                if let Some(s) = w.summary.as_mut() {
                    let was_on = s.is_on();
                    kernel.apply(s, loss, backward_peak);
                    s.flow(&flow.summary, drops_before);
                    latched = was_on && !s.is_on();
                }
                if let Some(d) = w.doors.as_mut() {
                    let was_on = d.health.alert_file == "writing";
                    d.flow(&flow);
                    latched |= was_on && d.health.alert_file == "off";
                }
                if latched {
                    w.publish(shared);
                }
                shared.progress_ms.store(elapsed_ms(epoch), Ordering::Release);
                shared.flows_processed.fetch_add(1, Ordering::Release);
            }
            Ok(Item::Clock { wall_ns, mono_ms, drops_before, backward_peak, loss, kernel }) => {
                w.last_wall_ns = wall_ns;
                w.last_mono_ms = mono_ms;
                if let Some(s) = w.summary.as_mut() {
                    kernel.apply(s, loss, backward_peak);
                    s.observe_clock_step(wall_ns, mono_ms);
                    s.clock(wall_ns, drops_before, 0);
                }
                w.publish(shared);
                if let Some(d) = w.doors.as_mut() {
                    d.clock(wall_ns, mono_ms);
                }
                w.publish(shared);
                shared.progress_ms.store(elapsed_ms(epoch), Ordering::Release);
                shared.clocks_processed.fetch_add(1, Ordering::Release);
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    if shared.abandoned.load(Ordering::Acquire) { return; }
    let drops = shared.final_drops.load(Ordering::Acquire);
    if let Some(s) = w.summary.as_mut() {
        let loss = LossWindow {
            first_ns: shared.final_loss_first.load(Ordering::Acquire),
            last_ns: shared.final_loss_last.load(Ordering::Acquire),
        };
        let kernel = KernelPollBounds { from_ns: shared.final_kernel_from.load(Ordering::Acquire),
            through_ns: shared.final_kernel_through.load(Ordering::Acquire) };
        kernel.apply(s, loss, shared.final_backward_peak.load(Ordering::Acquire));
        s.finish(drops, 0);
    }
    if let Some(d) = w.doors.as_mut() {
        d.save(w.last_wall_ns / 1_000_000_000, w.last_mono_ms);
    }
    w.publish(shared);
    drop(w);
}

impl Writer {
    fn publish(&mut self, shared: &Shared) {
        let facts = WorkerFacts {
            summary: self.summary.as_ref().map(ConversationSummary::facts),
            doors: self.doors.as_mut().map(DoorWriter::facts),
        };
        if let Ok(mut f) = shared.facts.lock() {
            *f = facts;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    fn plan() -> OptionalPlan {
        OptionalPlan {
            summary: Some((SummaryConfig {
                path: "/unused/summary.jsonl".into(),
                slot_secs: 300,
                max_keys_per_slot: 16,
                max_file_bytes: 1_048_576,
            }, GatewayVantage::none(), None)),
            ..OptionalPlan::default()
        }
    }

    fn record() -> FlowRecord {
        crate::output::tests_support::record()
    }

    #[test]
    fn kernel_poll_reversal_keeps_loss_extrema_and_recovers_after_startup() {
        const NS: u64 = 1_000_000_000;
        let mut handoff = Handoff::start_worker(plan(), 298 * NS, |rx, _, _, _, _| {
            for _ in rx {}
        }).unwrap();
        let counted = |drops| crate::ingress::KernelDrops::Counted { drops, queued_bytes: 0 };
        handoff.kernel_polled(298 * NS, 298 * NS, counted(0));
        handoff.kernel_polled(303 * NS, 299 * NS, counted(1));
        assert_eq!((handoff.pending_loss.first_ns, handoff.pending_loss.last_ns), (298 * NS, 303 * NS));

        // The next positive delta also covers observed extremes between the actual polls.
        handoff.clock(10_000, 306 * NS, 0);
        handoff.observe_wall(290 * NS);
        handoff.kernel_polled(291 * NS, 291 * NS, counted(2));
        assert_eq!((handoff.pending_loss.first_ns, handoff.pending_loss.last_ns), (290 * NS, 306 * NS));

        // Polls cross segment startup again without another discontinuity.
        assert!(!handoff.kernel_support.covers(300, 60));
        for second in 292..=360 {
            handoff.kernel_polled(second * NS, second * NS, counted(2));
        }
        assert!(handoff.kernel_support.from_ns >= 298 * NS && handoff.kernel_support.covers(300, 60));

        handoff.clock(80_000, 361 * NS, 0);
        handoff.observe_loss(359 * NS, 0); // final service callback, after the final counted poll
        handoff.stop(0);
        assert_eq!(handoff.shared.final_backward_peak.load(Ordering::Acquire), 361 * NS);
    }

    fn file_plan(path: &Path) -> OptionalPlan {
        let mut plan = plan();
        plan.summary.as_mut().unwrap().0.path = path.to_owned();
        plan
    }

    #[test]
    fn observed_reversal_survives_throttling_a_full_queue_and_shutdown() {
        use crate::conversation::{Gaps, SummaryLine, parse_summary_line};
        use std::os::unix::fs::PermissionsExt;
        // Two cases: immediate delivery and channel-full until shutdown. Both go through writer_main.
        for full in [false, true] {
            let directory = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
            let path = directory.path().join("summary");
            let start = 1_800_000_000u64 * 1_000_000_000;
            let boundary = start + 300 * 1_000_000_000;
            let (release, blocked) = std::sync::mpsc::channel();
            let mut h = Handoff::start_worker(file_plan(&path), start, move |rx, plan, shared, epoch, wall| {
                blocked.recv_timeout(Duration::from_secs(3)).unwrap();
                writer_main(rx, plan, shared, epoch, wall);
            }).unwrap();
            h.clock(299_900, boundary - 100_000_000, 0);
            if full {
                let mut r = record();
                r.received_ns = boundary - 100_000_000;
                for _ in 1..HANDOFF_CAPACITY { h.flow(&r); }
            }
            h.clock(300_005, boundary + 5_000_000, 0); // Throttled before the worker sees the boundary.
            h.clock(300_015, boundary - 5_000_000, 0); // Less than the normal one-second delivery interval.
            h.clock(300_030, boundary + 30_000_000, 0); // Wall time recovered before the next ordinary tick.
            assert_eq!(h.clocks_dropped, if full { 2 } else { 0 });
            release.send(()).unwrap();
            h.stop(0);
            assert_eq!(h.facts().writer, "stopped");
            let bytes = std::fs::read(path).unwrap();
            let slots: Vec<_> = bytes.split(|b| *b == b'\n').filter_map(|line| match parse_summary_line(line) {
                Ok(SummaryLine::Slot(slot)) => Some(slot),
                _ => None,
            }).collect();
            assert_eq!(slots.len(), 2);
            assert!(slots.iter().all(|slot| slot.gaps.contains(Gaps::CLOCK_STEP_BACKWARD)));
        }
    }

    #[test]
    fn source_loss_at_boundary_survives_full_queue_and_marks_both_written_slots() {
        use crate::conversation::{Gaps, SummaryLine, parse_summary_line};
        use std::os::unix::fs::PermissionsExt;
        // The loss clock goes straight through, is followed by a successful flow, or only
        // survives in the shutdown mailbox. All three exercise the real file writer.
        for delivery in ["clock", "flow", "stop"] {
            let directory = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
            let path = directory.path().join("slots");
            let start = 1_800_000_000u64 * 1_000_000_000;
            let boundary = start + 300 * 1_000_000_000;
            let (release, blocked) = std::sync::mpsc::channel();
            let mut h = Handoff::start_worker(file_plan(&path), start, move |rx, plan, shared, epoch, wall| {
                blocked.recv_timeout(Duration::from_secs(3)).unwrap();
                writer_main(rx, plan, shared, epoch, wall);
            }).unwrap();
            for second in 0..300 { h.clock(second * 1_000, start + second * 1_000_000_000, 0); }
            let mut record = record();
            record.received_ns = boundary - 1_000_000_000;
            if delivery != "clock" {
                for _ in 300..HANDOFF_CAPACITY { h.flow(&record); }
            }
            h.clock(300_000, boundary, 1);
            assert_eq!(h.clocks_dropped, u64::from(delivery != "clock"));
            release.send(()).unwrap();
            if delivery == "flow" {
                let deadline = Instant::now() + Duration::from_secs(3);
                while h.has_pending() && Instant::now() < deadline { std::thread::sleep(Duration::from_millis(5)); }
                assert!(!h.has_pending());
                record.received_ns = boundary + 1_000_000_000;
                h.flow(&record);
                assert!(!h.pending_loss.present());
            }
            h.stop(1);
            assert_eq!(h.facts().writer, "stopped");
            let bytes = std::fs::read(&path).unwrap();
            let slots: Vec<_> = bytes.split(|b| *b == b'\n').filter_map(|line| match parse_summary_line(line) {
                Ok(SummaryLine::Slot(slot)) => Some(slot),
                _ => None,
            }).collect();
            assert_eq!(slots.len(), 2, "{delivery}");
            assert!(slots.iter().all(|s| !s.complete && s.gaps.contains(Gaps::UPSTREAM_LOSS)), "{delivery}");
        }
    }

    #[test]
    fn actual_rotation_hides_writing_while_the_descriptor_is_closed() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let path = directory.path().join("summary");
        let (entered, waiting) = std::sync::mpsc::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let mut h = Handoff::start_worker(file_plan(&path), 0, move |rx, plan, shared, _, _| {
            let (cfg, vantage, _) = plan.summary.unwrap();
            let summary = ConversationSummary::start_checked(&cfg, vantage, 0, &|| true, Some(Arc::clone(&shared.summary_rotating)));
            let mut writer = Writer { summary: Some(summary), doors: None, last_wall_ns: 0, last_mono_ms: 0 };
            writer.publish(shared);
            let _clock = rx.recv().unwrap();
            writer.summary.as_mut().unwrap().sink_mut().unwrap().rotate_with_sync(|dir| {
                entered.send(()).unwrap();
                blocked.recv_timeout(Duration::from_secs(3)).unwrap();
                spud_store::fs::sync_dir(dir)
            }).unwrap();
        }).unwrap();
        h.clock(0, 0, 0);
        waiting.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(!path.exists() && path.with_extension("1").is_file());
        assert_eq!(h.summary_facts().unwrap().state, "rotating");
        h.epoch = Instant::now() - STALL_AFTER;
        h.pending_since = 0;
        assert_eq!(h.facts().writer, "stalled");
        assert_eq!(h.summary_facts().unwrap().state, "rotating");
        release.send(()).unwrap();
        h.stop(0);
        assert!(path.is_file());
    }

    #[test]
    fn stalled_path_admission_times_out_without_blocking_offers() {
        let directory = tempfile::tempdir().unwrap();
        let mut plan = plan();
        plan.admission = Some(serde_json::from_value(serde_json::json!({
            "flow": {"bind": "127.0.0.1:0", "listener_id": 1}, "site": {"network": [], "admins": []},
            "alerts": directory.path().join("alerts"), "health": directory.path().join("health"),
        })).unwrap());
        let (entered, entry) = std::sync::mpsc::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let (completed, completion) = std::sync::mpsc::channel();
        let mut handoff = Handoff::start_worker(plan, 0, move |_, mut plan, shared, epoch, _| {
            admit_plan(&mut plan, || {
                entered.send(()).unwrap();
                blocked.recv().unwrap();
                Ok([None; 3])
            });
            completed.send(shared.startup_status(epoch)).unwrap();
        }).unwrap();
        entry.recv_timeout(Duration::from_secs(2)).unwrap();
        handoff.flow(&record());
        handoff.epoch = Instant::now() - START_WAIT;
        let summary = handoff.summary_facts().unwrap();
        assert_eq!((summary.state, summary.last_error), ("off", Some("optional_start_timeout")));
        handoff.flow(&record());
        assert_eq!(handoff.facts().flows_writer_unavailable, 1);
        assert_eq!(handoff.facts().flows_abandoned, 1);
        assert!(completion.try_recv().is_err());
        release.send(()).unwrap();
        assert_eq!(completion.recv_timeout(Duration::from_secs(2)).unwrap(), START_TIMED_OUT);
    }

    #[test]
    fn a_writer_blocked_in_io_reports_queue_drops_stall_and_abandonment() {
        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        let (entered, entered_rx) = std::sync::mpsc::channel();
        let (leaving, leaving_rx) = std::sync::mpsc::channel();
        let mut handoff = Handoff::start_worker(plan(), 0, move |rx, _, _, _, _| {
            assert!(matches!(rx.recv().unwrap(), Item::Flow { .. }));
            entered.send(()).unwrap();
            reader.read_exact(&mut [0]).unwrap();
            leaving.send(()).unwrap();
        }).unwrap();
        handoff.flow(&record());
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        for _ in 0..HANDOFF_CAPACITY + 1 {
            handoff.flow(&record());
        }
        handoff.clock(0, 0, 0);
        handoff.epoch = Instant::now() - STALL_AFTER;
        handoff.pending_since = 0;
        let facts = handoff.facts();
        assert_eq!(facts.writer, "stalled");
        assert_eq!((facts.flows_handed_off, facts.flows_dropped, facts.clock_readings_dropped),
            (HANDOFF_CAPACITY as u64 + 1, 1, 1));
        assert_eq!(facts.flows_abandoned, 0);
        handoff.stop_with_deadline(0, Duration::from_millis(30));
        let facts = handoff.facts();
        assert_eq!(facts.writer, "did_not_stop");
        assert_eq!(facts.flows_abandoned, HANDOFF_CAPACITY as u64 + 1);
        assert_eq!(handoff.summary_facts().unwrap().state, "off");
        writer.write_all(b"x").unwrap();
        leaving_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    }

    #[test]
    fn a_panicking_writer_reports_already_accepted_work_as_abandoned() {
        let (trigger, receive_trigger) = std::sync::mpsc::channel();
        let mut handoff = Handoff::start_worker(plan(), 0, move |rx, _, _, _, _| {
            receive_trigger.recv().unwrap();
            assert!(matches!(rx.recv().unwrap(), Item::Flow { .. }));
            panic!("test writer panic");
        }).unwrap();
        handoff.flow(&record());
        handoff.flow(&record());
        handoff.clock(0, 0, 0);
        trigger.send(()).unwrap();
        handoff.stop_with_deadline(0, Duration::from_secs(2));
        let facts = handoff.facts();
        assert_eq!(facts.writer, "gone");
        assert_eq!((facts.flows_processed, facts.flows_abandoned, facts.clocks_abandoned), (0, 2, 1));
        assert_eq!((facts.flows_dropped, facts.clock_readings_dropped), (0, 0));
    }

    struct SlowClose(UnixStream, std::sync::mpsc::Sender<()>);

    impl Drop for SlowClose {
        fn drop(&mut self) {
            self.0.read_exact(&mut [0]).unwrap();
            self.1.send(()).unwrap();
        }
    }

    #[test]
    fn the_stop_deadline_covers_a_blocked_destructor() {
        let (reader, mut writer) = UnixStream::pair().unwrap();
        let (closed, closed_rx) = std::sync::mpsc::channel();
        let close = SlowClose(reader, closed);
        let mut handoff = Handoff::start_worker(plan(), 0, move |rx, _, _, _, _| {
            let _close = close;
            assert!(rx.recv().is_err(), "stop closes the offers");
        }).unwrap();
        handoff.stop_with_deadline(0, Duration::from_millis(50));
        assert_eq!(handoff.facts().writer, "did_not_stop");
        assert!(closed_rx.try_recv().is_err());
        writer.write_all(b"x").unwrap();
        closed_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    }
}
