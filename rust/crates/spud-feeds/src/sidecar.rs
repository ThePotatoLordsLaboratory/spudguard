//! Bounded asynchronous writing for the receiver's optional outputs.
//!
//! The device file and raw archive each own a bounded queue and a writer thread.
//! The receiver only offers records. All opens, appends, syncs and maintenance
//! happen outside the receiver. Health distinguishes rejected offers from
//! accepted records whose writes failed or whose durability was unconfirmed
//! when shutdown reached its deadline.

use crate::output::{Appender, OutputCounts};
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Most lines waiting for the thread.
pub const QUEUE_LINES: usize = 1024;
/// Most lines the thread writes before it syncs.
pub const BATCH_LINES: usize = 256;
/// Seconds between attempts to open the file again after a failure.
pub const REOPEN_SECS: u64 = 30;

/// Where the lines go. The real one is an [`Appender`]; tests put a failing one in its place.
pub trait Sink: Send {
    fn append(&mut self, line: &[u8]) -> Result<(), &'static str>;
    fn sync(&mut self) -> Result<(), &'static str>;
    fn counts(&self) -> OutputCounts;
    fn maintain(&mut self) -> Result<(), &'static str> {
        Ok(())
    }
}

impl Sink for Appender {
    fn append(&mut self, line: &[u8]) -> Result<(), &'static str> {
        Appender::append(self, line)
    }
    fn sync(&mut self) -> Result<(), &'static str> {
        Appender::sync(self)
    }
    fn counts(&self) -> OutputCounts {
        Appender::counts(self)
    }
}

/// Opens the sink; called again after each failure.
pub type SinkFactory = Box<dyn FnMut() -> Result<Box<dyn Sink>, &'static str> + Send>;

/// One optional writer's part of the health record.
#[derive(Clone, Debug, Default, Serialize)]
pub struct DeviceOutputHealth {
    pub file: String,
    /// Reported lifecycle: starting, active, off or exited. Fault reasons are in last_error.
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_retained_bytes: Option<u64>,
    pub queued: u64,
    pub appended: u64,
    pub synced: u64,
    pub dropped_queue_full: u64,
    pub refused_unavailable: u64,
    pub dropped_write_failed: u64,
    pub dropped_shutdown: u64,
    pub errors: BTreeMap<&'static str, u64>,
    pub last_error: Option<&'static str>,
    /// Lifetime counters, with bytes_current supplied by the latest open sink.
    pub counts: OutputCounts,
}

impl DeviceOutputHealth {
    fn error(&mut self, code: &'static str) {
        let n = self.errors.entry(code).or_default();
        *n = n.saturating_add(1);
        self.last_error = Some(code);
    }

    fn outstanding(&self) -> u64 {
        self.queued - self.synced - self.dropped_write_failed - self.dropped_shutdown
    }

    fn update_counts(&mut self, before: OutputCounts, after: OutputCounts) {
        self.counts.bytes_current = after.bytes_current;
        self.counts.lines += after.lines.saturating_sub(before.lines);
        self.counts.rotations += after.rotations.saturating_sub(before.rotations);
        self.counts.syncs += after.syncs.saturating_sub(before.syncs);
        self.counts.unfinished_tail_removed += after.unfinished_tail_removed.saturating_sub(before.unfinished_tail_removed);
    }
}

/// The handle the receiver holds. The stats lock never covers sink operations.
pub struct Sidecar {
    tx: Option<SyncSender<Vec<u8>>>,
    health: Arc<Mutex<DeviceOutputHealth>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

fn run(rx: Receiver<Vec<u8>>, mut open: SinkFactory, health: &Mutex<DeviceOutputHealth>, batch_limit: usize, retry: bool) {
    let mut sink = None;
    let mut previous_counts = OutputCounts::default();
    let mut failed_at: Option<Instant> = None;
    loop {
        if health.lock().unwrap_or_else(std::sync::PoisonError::into_inner).state == "timed_out" {
            return;
        }
        if sink.is_none() && failed_at.is_none_or(|t| t.elapsed() >= Duration::from_secs(REOPEN_SECS)) {
            let opened = open();
            let counts = opened.as_ref().ok().map(|s| s.counts());
            let mut h = health.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if h.state == "timed_out" {
                return;
            }
            match opened {
                Ok(s) => {
                    previous_counts = counts.unwrap_or_default();
                    h.update_counts(OutputCounts::default(), previous_counts);
                    h.state = "active";
                    h.last_error = None;
                    sink = Some(s);
                }
                Err(code) => {
                    failed_at = Some(Instant::now());
                    h.state = "off";
                    h.error(code);
                    if !retry {
                        return;
                    }
                }
            }
        }
        let first = match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(line) => line,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if let Some(s) = sink.as_mut() {
                    let maintained = s.maintain();
                    let counts = s.counts();
                    let mut h = health.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    if h.state == "timed_out" {
                        return;
                    }
                    h.update_counts(previous_counts, counts);
                    previous_counts = counts;
                    if let Err(code) = maintained {
                        h.error(code);
                        h.state = "off";
                        if !retry {
                            return;
                        }
                        drop(h);
                        failed_at = Some(Instant::now());
                        sink = None;
                    }
                }
                continue;
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
        };
        let mut batch = vec![first];
        batch.extend(rx.try_iter().take(batch_limit - 1));
        let total = batch.len() as u64;
        let Some(s) = sink.as_mut() else {
            let mut h = health.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if h.state != "timed_out" {
                h.dropped_write_failed += total;
            }
            continue;
        };
        let mut appended = 0;
        let mut append_error = None;
        for line in &batch {
            if health.lock().unwrap_or_else(std::sync::PoisonError::into_inner).state == "timed_out" {
                return;
            }
            match s.append(line) {
                Ok(()) => {
                    let mut h = health.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    if h.state == "timed_out" {
                        return;
                    }
                    h.appended += 1;
                    appended += 1;
                }
                Err(code) => {
                    append_error = Some(code);
                    break;
                }
            }
        }
        if health.lock().unwrap_or_else(std::sync::PoisonError::into_inner).state == "timed_out" {
            return;
        }
        let sync_error = if appended > 0 { s.sync().err() } else { None };
        let counts = s.counts();
        let mut h = health.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if h.state == "timed_out" {
            return;
        }
        let synced = if sync_error.is_none() { appended } else { 0 };
        h.synced += synced;
        h.dropped_write_failed += total - synced;
        h.update_counts(previous_counts, counts);
        previous_counts = counts;
        if append_error.is_some() || sync_error.is_some() {
            for code in append_error.into_iter().chain(sync_error) {
                h.error(code);
            }
            h.state = "off";
            if !retry {
                return;
            }
            drop(h);
            failed_at = Some(Instant::now());
            sink = None;
        }
    }
}

impl Sidecar {
    pub fn start(file: &str, open: SinkFactory) -> Self {
        Self::start_worker(file, QUEUE_LINES, None, open)
    }

    pub(crate) fn start_archive(file: &str, capacity: usize, bound: u64, open: SinkFactory) -> Self {
        Self::start_worker(file, capacity, Some(bound), open)
    }

    pub(crate) fn off(file: &str, code: &'static str, max_retained_bytes: Option<u64>) -> Self {
        let mut health = DeviceOutputHealth {
            file: file.to_owned(), state: "off", max_retained_bytes, ..Default::default()
        };
        health.error(code);
        Self { tx: None, health: Arc::new(Mutex::new(health)), handle: None }
    }

    fn start_worker(file: &str, capacity: usize, max_retained_bytes: Option<u64>, open: SinkFactory) -> Self {
        let retry = max_retained_bytes.is_none();
        let health = Arc::new(Mutex::new(DeviceOutputHealth {
            file: file.to_owned(), state: "starting", max_retained_bytes, ..Default::default()
        }));
        let (tx, rx) = sync_channel(capacity);
        let worker_health = Arc::clone(&health);
        let spawned = std::thread::Builder::new().name("feedsd-side-output".to_owned()).spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(rx, open, &worker_health, capacity.clamp(1, BATCH_LINES), retry)));
            let mut h = worker_health.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if h.state != "timed_out" {
                h.dropped_write_failed += h.outstanding();
                if result.is_err() {
                    h.error("side_output_thread_panicked");
                    h.state = "panicked";
                } else if h.state != "off" {
                    h.state = "exited";
                }
            }
        });
        match spawned {
            Ok(handle) => Self { tx: Some(tx), health, handle: Some(handle) },
            Err(_) => {
                let mut h = health.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                h.error("side_output_thread_failed");
                h.state = "off";
                drop(h);
                Self { tx: None, health, handle: None }
            }
        }
    }

    /// Offer without waiting for the sink. Keep admissions and settlement in one health snapshot.
    pub fn offer(&self, line: Vec<u8>) -> bool {
        let mut h = self.health.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match self.tx.as_ref().map(|tx| tx.try_send(line)) {
            Some(Ok(())) => {
                h.queued += 1;
                true
            }
            Some(Err(TrySendError::Full(_))) => {
                h.dropped_queue_full += 1;
                false
            }
            _ => {
                h.refused_unavailable += 1;
                false
            }
        }
    }

    /// Test and operator helper. The receive loop does not wait for the writer.
    pub fn settle(&self, limit: Duration) -> bool {
        let started = Instant::now();
        loop {
            if self.health.lock().unwrap_or_else(std::sync::PoisonError::into_inner).outstanding() == 0 {
                return true;
            }
            if started.elapsed() >= limit {
                return false;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// Close the queue and wait up to one deadline. Any in-flight I/O after that
    /// deadline has unknown durability and cannot change the settled counts.
    pub fn finish(&mut self, limit: Duration) {
        self.tx = None;
        let started = Instant::now();
        let Some(handle) = self.handle.take() else { return };
        while !handle.is_finished() && started.elapsed() < limit {
            std::thread::sleep(Duration::from_millis(2));
        }
        let mut h = self.health.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if !handle.is_finished() && !matches!(h.state, "exited" | "panicked") {
            h.dropped_shutdown += h.outstanding();
            h.state = "timed_out";
            h.error("side_output_shutdown_timeout");
        }
    }

    pub fn health(&self) -> DeviceOutputHealth {
        let mut health = self.health.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        if matches!(health.state, "panicked" | "timed_out") {
            health.state = "off";
        }
        health
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// A sink that fails in the way its mode says, after `after` good appends.
    struct Faulty {
        mode: &'static str,
        after: usize,
        n: usize,
    }

    impl Sink for Faulty {
        fn append(&mut self, _line: &[u8]) -> Result<(), &'static str> {
            self.n += 1;
            if self.n > self.after && self.mode != "sync" {
                return Err(match self.mode {
                    "rotate" => "output_rotate_failed",
                    _ => "output_write_failed",
                });
            }
            Ok(())
        }
        fn sync(&mut self) -> Result<(), &'static str> {
            if self.mode == "sync" { Err("output_sync_failed") } else { Ok(()) }
        }
        fn counts(&self) -> OutputCounts {
            OutputCounts::default()
        }
    }

    #[test]
    fn append_rotation_and_sync_failures_are_counted_and_never_reach_the_caller() {
        for (mode, code) in [("append", "output_write_failed"), ("rotate", "output_rotate_failed"), ("sync", "output_sync_failed")] {
            let opens = Arc::new(AtomicUsize::new(0));
            let o = Arc::clone(&opens);
            let (release, waiting) = std::sync::mpsc::channel();
            let mode_c = mode;
            let mut sc = Sidecar::start(
                "device.jsonl",
                Box::new(move || {
                    o.fetch_add(1, Ordering::Relaxed);
                    waiting.recv().unwrap();
                    Ok(Box::new(Faulty { mode: mode_c, after: 1, n: 0 }) as Box<dyn Sink>)
                }),
            );
            for _ in 0..5 {
                assert!(sc.offer(b"{}\n".to_vec()));
            }
            release.send(()).unwrap();
            assert!(sc.settle(Duration::from_secs(5)), "{mode}");
            let h = sc.health();
            assert_eq!(h.queued, 5, "{mode}");
            assert_eq!(h.appended, if mode == "sync" { 5 } else { 1 }, "{mode}");
            assert_eq!(h.synced, u64::from(mode != "sync"), "{mode}");
            assert_eq!(h.synced + h.dropped_write_failed, 5, "{mode}");
            assert!(h.errors.get(code).is_some_and(|n| *n >= 1), "{mode}: {:?}", h.errors);
            assert_eq!((h.state, h.last_error), ("off", Some(code)), "{mode}");
            // The failing sink is not opened again before the retry interval.
            assert_eq!(opens.load(Ordering::Relaxed), 1);
            sc.finish(Duration::from_secs(2));
        }
    }

    #[test]
    fn a_file_that_cannot_be_opened_disables_the_sidecar_and_drops_lines_counted() {
        let mut sc = Sidecar::start("device.jsonl", Box::new(|| Err("output_open_failed")));
        std::thread::sleep(Duration::from_millis(50));
        assert!(sc.offer(b"{}\n".to_vec()));
        assert!(sc.settle(Duration::from_secs(5)));
        let h = sc.health();
        assert_eq!((h.state, h.appended, h.dropped_write_failed), ("off", 0, 1));
        assert_eq!(h.errors.get("output_open_failed"), Some(&1));
        sc.finish(Duration::from_secs(2));
    }

    #[test]
    fn panic_settles_accepted_work_and_refuses_later_offers() {
        struct Panics;
        impl Sink for Panics {
            fn append(&mut self, _: &[u8]) -> Result<(), &'static str> {
                panic!("synthetic writer panic");
            }
            fn sync(&mut self) -> Result<(), &'static str> { Ok(()) }
            fn counts(&self) -> OutputCounts { OutputCounts::default() }
        }
        let (release, waiting) = std::sync::mpsc::channel();
        let mut sc = Sidecar::start("device.jsonl", Box::new(move || {
            waiting.recv().unwrap();
            Ok(Box::new(Panics))
        }));
        assert!(sc.offer(b"one\n".to_vec()));
        assert!(sc.offer(b"two\n".to_vec()));
        release.send(()).unwrap();
        assert!(sc.settle(Duration::from_secs(5)));
        assert!(!sc.offer(b"three\n".to_vec()));
        sc.finish(Duration::from_secs(1));
        let h = sc.health();
        assert_eq!((h.state, h.queued, h.synced, h.dropped_write_failed, h.refused_unavailable), ("off", 2, 0, 2, 1));
        assert_eq!(h.errors.get("side_output_thread_panicked"), Some(&1));
        assert_eq!(h.last_error, Some("side_output_thread_panicked"));
    }

    #[test]
    fn a_stalled_write_holds_only_the_thread_and_a_full_queue_drops_counted() {
        struct Stalls(Arc<AtomicBool>);
        impl Sink for Stalls {
            fn append(&mut self, _l: &[u8]) -> Result<(), &'static str> {
                while !self.0.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Ok(())
            }
            fn sync(&mut self) -> Result<(), &'static str> {
                Ok(())
            }
            fn counts(&self) -> OutputCounts {
                OutputCounts::default()
            }
        }
        let release = Arc::new(AtomicBool::new(false));
        let r = Arc::clone(&release);
        let mut sc = Sidecar::start("device.jsonl", Box::new(move || Ok(Box::new(Stalls(Arc::clone(&r))) as Box<dyn Sink>)));
        let started = Instant::now();
        let mut accepted = 0u64;
        for _ in 0..(QUEUE_LINES + BATCH_LINES + 500) {
            accepted += u64::from(sc.offer(b"{}\n".to_vec()));
        }
        // The caller was never held up, and what did not fit was counted.
        assert!(started.elapsed() < Duration::from_secs(2));
        let h = sc.health();
        assert_eq!(h.queued, accepted);
        assert!(h.dropped_queue_full >= 500 - BATCH_LINES as u64 && h.dropped_queue_full + accepted == (QUEUE_LINES + BATCH_LINES + 500) as u64);
        release.store(true, Ordering::Relaxed);
        assert!(sc.settle(Duration::from_secs(5)));
        assert_eq!(sc.health().synced, accepted);
        sc.finish(Duration::from_secs(2));
    }
}
