//! A journal source that reads nothing while the journal is written.
//!
//! On containers with systemd 252 and the unit's `ProtectProc=invisible`,
//! `journalctl --follow` starts, opens the journal files and never prints a new
//! entry, with no error. The helper reader then delivered nothing for a week:
//! with no cursor ever saved, every lifetime recycle (ten minutes) started it
//! again "from now", and the source said `ok` throughout. A reader of any kind
//! can end up there, so this check sits around the reader the source uses
//! (journalctl helper or native) and knows nothing of either.
//!
//! How the sensor knows the journal was written, without running a program:
//! every [`CHECK_MS`] it reads the header of each active journal file
//! ([`crate::journal_files::activity`]: device, inode and tail entry sequence
//! number of each file with at least one entry; at most 64 files, one 272-byte
//! read each, nothing mapped). journald updates that header with every entry
//! it writes. The source reads every entry of those files (records the
//! allowlist does not keep still move its cursor), so any new entry in them
//! should, within a turn or two, move the reader's durable cursor.
//!
//! The rule: a check that finds an entry not seen at the previous check, when
//! the reader moved nothing since that check, marks the time; the mark goes
//! whenever the reader delivers or its cursor moves. The source is failing
//! with [`SILENT`] once the mark is [`SILENT_AFTER_MS`] old: entries were
//! written at least that long ago and nothing at all has been read since. A
//! quiet machine that writes no entry never changes a header and is never
//! marked; a machine whose files this account cannot open is not checked
//! (the reader cannot read them either). The facts go in the source's detail
//! ([`NativeJournalReader::last_words`]): how long, how many reader starts
//! since the last delivery, and whether a durable cursor exists. The check
//! clears by itself with the first record read. All of it is held in memory:
//! after a sensor restart it starts again from nothing.

use crate::{
    clock::Clock,
    journal::{NativeBatch, NativeJournalReader, NativeRead},
    journal_files::FileSelection,
};
use std::sync::Arc;

/// The failing status of a silent journal source.
pub const SILENT: &str = "journal_source_silent";
/// How often the active files' headers are read.
pub const CHECK_MS: i64 = 60_000;
/// How long written entries may stay unread before the source is failing:
/// three helper lifetimes, and many reads at the slowest poll interval (60 s).
pub const SILENT_AFTER_MS: i64 = 30 * 60 * 1000;

/// The silence check's state, apart from the reader.
#[derive(Debug, Default)]
pub struct Watch {
    seen: Option<Vec<(u64, u64, u64)>>,
    next_check_ms: i64,
    /// The reader delivered or its cursor moved since the last check.
    read_since_check: bool,
    /// When a check first found an entry written and nothing read.
    unread_since: Option<i64>,
    /// Reader starts since the last delivery.
    starts: u64,
    silent: bool,
}

impl Watch {
    /// Note one read at `now`: whether it `delivered` (records handed out, or the
    /// durable cursor moved since the last read) and whether the reader `started`.
    /// `activity` is called only when a check is due. Returns whether the source
    /// is silent now.
    pub fn observe(
        &mut self,
        now: i64,
        delivered: bool,
        started: bool,
        activity: impl FnOnce() -> Option<Vec<(u64, u64, u64)>>,
    ) -> bool {
        if delivered {
            self.read_since_check = true;
            self.unread_since = None;
            self.starts = 0;
        }
        if started {
            self.starts = self.starts.saturating_add(1);
        }
        if now >= self.next_check_ms {
            self.next_check_ms = now.saturating_add(CHECK_MS);
            // A listing that fails proves nothing either way: the state stays.
            if let Some(now_seen) = activity() {
                let written = self.seen.as_ref().is_some_and(|old| now_seen.iter().any(|e| !old.contains(e)));
                if written && !self.read_since_check {
                    self.unread_since.get_or_insert(now);
                }
                self.seen = Some(now_seen);
                self.read_since_check = false;
            }
        }
        self.silent = self.unread_since.is_some_and(|t| now.saturating_sub(t) >= SILENT_AFTER_MS);
        self.silent
    }

    /// The facts of a silent source, for its detail; `None` when it is not silent.
    pub fn facts(&self, now: i64, cursor: bool) -> Option<String> {
        let since = self.unread_since.filter(|_| self.silent)?;
        Some(format!(
            "{SILENT}: journal written, nothing read for {} s; reader starts {}; cursor {}",
            now.saturating_sub(since).max(0) / 1000,
            self.starts,
            if cursor { "yes" } else { "none" }
        ))
    }
}

/// A journal reader with the silence check around it.
pub struct Watched {
    inner: Box<dyn NativeJournalReader>,
    sel: FileSelection,
    clock: Arc<dyn Clock>,
    watch: Watch,
    last_after: Option<Option<String>>,
    /// The facts, while silent; given out as the source's detail.
    facts: Option<String>,
    was_silent: bool,
}

impl Watched {
    /// Watch `inner`, reading the active files of `sel`.
    pub fn new(inner: Box<dyn NativeJournalReader>, sel: FileSelection, clock: Arc<dyn Clock>) -> Self {
        Self { inner, sel, clock, watch: Watch::default(), last_after: None, facts: None, was_silent: false }
    }
}

impl NativeJournalReader for Watched {
    fn last_words(&mut self) -> Option<String> {
        // The reader's own words first (journalctl's standard error); the facts otherwise.
        self.inner.last_words().or_else(|| self.facts.clone())
    }
    fn helper_pid(&self) -> Option<u32> {
        self.inner.helper_pid()
    }
    fn read(&mut self, after: Option<&str>, max_bytes: usize) -> Result<NativeRead, crate::AgentError> {
        let mut batch = self.read_batch(after, max_bytes, 1)?;
        if let Some(g) = batch.gap.take() {
            return Ok(NativeRead::Discontinuity(g));
        }
        Ok(match batch.items.into_iter().next() {
            Some(crate::journal::NativeItem::Event(b)) => NativeRead::Record(b),
            _ => NativeRead::Idle,
        })
    }
    fn read_batch(
        &mut self,
        after: Option<&str>,
        max_bytes: usize,
        max_records: usize,
    ) -> Result<NativeBatch, crate::AgentError> {
        let moved = self.last_after.as_ref().is_some_and(|a| a.as_deref() != after);
        self.last_after = Some(after.map(str::to_owned));
        let result = self.inner.read_batch(after, max_bytes, max_records);
        let now = self.clock.now_ms();
        let (delivered, started) = match &result {
            Ok(b) => (!b.items.is_empty(), b.resume.is_some() && b.gap.is_none()),
            Err(_) => (false, false),
        };
        let sel = &self.sel;
        let silent = self.watch.observe(now, delivered || moved, started, || crate::journal_files::activity(sel));
        self.facts = self.watch.facts(now, after.is_some());
        let was = std::mem::replace(&mut self.was_silent, silent);
        let mut batch = result?;
        if silent && !was {
            batch.counters.push((SILENT, 1));
        }
        if silent && batch.fault.is_none() {
            batch.fault = Some(SILENT);
        }
        Ok(batch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        clock::ManualClock,
        journal::{NativeItem, Resume, ResumeMode},
    };
    use std::sync::Mutex;

    const MIN: i64 = 60_000;

    #[test]
    fn written_and_unread_for_thirty_minutes_is_silent_and_a_read_clears_it() {
        let mut w = Watch::default();
        let mut tail = 10u64;
        let mut at = |w: &mut Watch, now: i64, delivered: bool, write: bool| {
            if write {
                tail += 1;
            }
            let t = tail;
            w.observe(now, delivered, false, || Some(vec![(1, 2, t)]))
        };
        assert!(!at(&mut w, 0, false, false), "the first check only notes what is there");
        assert!(!at(&mut w, MIN, false, true), "written, unread: marked");
        assert!(!at(&mut w, 30 * MIN, false, true), "29 minutes");
        assert!(at(&mut w, 31 * MIN, false, false), "30 minutes since the mark");
        assert!(w.facts(31 * MIN, false).unwrap().contains("nothing read for 1800 s"));
        // One record read clears it at once.
        assert!(!at(&mut w, 31 * MIN + 1, true, false));
        assert_eq!(w.facts(31 * MIN + 1, false), None);
    }

    #[test]
    fn a_quiet_journal_is_never_silent() {
        let mut w = Watch::default();
        for m in 0..24 * 60 {
            assert!(!w.observe(m * MIN, false, m % 10 == 0, || Some(vec![(1, 2, 10)])));
        }
        // Nor one whose files cannot be listed.
        let mut w = Watch::default();
        for m in 0..120 {
            assert!(!w.observe(m * MIN, false, false, || None));
        }
    }

    #[test]
    fn an_entry_read_before_the_check_is_not_counted_as_unread() {
        let mut w = Watch::default();
        w.observe(0, false, false, || Some(vec![(1, 2, 10)]));
        // Written and read between two checks; then quiet for hours.
        w.observe(30_000, true, false, || unreachable!("not due"));
        assert!(!w.observe(MIN, false, false, || Some(vec![(1, 2, 11)])));
        for m in 2..300 {
            assert!(!w.observe(m * MIN, false, false, || Some(vec![(1, 2, 11)])));
        }
    }

    /// A reader that never delivers and starts again every ten minutes (the field case).
    struct Stuck {
        clock: Arc<ManualClock>,
        last_start: Mutex<Option<i64>>,
        records: bool,
    }
    impl NativeJournalReader for Stuck {
        fn read(&mut self, _: Option<&str>, _: usize) -> Result<NativeRead, crate::AgentError> {
            Ok(NativeRead::Idle)
        }
        fn read_batch(&mut self, _: Option<&str>, _: usize, _: usize) -> Result<NativeBatch, crate::AgentError> {
            let now = self.clock.now_ms();
            let mut last = self.last_start.lock().unwrap();
            let mut b = NativeBatch::default();
            if last.is_none_or(|t| now - t >= 10 * MIN) {
                *last = Some(now);
                b.resume = Some(Resume { mode: ResumeMode::Now, since_s: None });
            }
            if self.records {
                let line = br#"{"__CURSOR":"c","_BOOT_ID":"b","__REALTIME_TIMESTAMP":"1"}"#;
                b.items.push(NativeItem::Skip(line.to_vec()));
            }
            Ok(b)
        }
    }

    fn header(tail: u64) -> Vec<u8> {
        let mut b = vec![0u8; 272];
        b[..8].copy_from_slice(b"LPKSHHRH");
        b[12..16].copy_from_slice(&0x1cu32.to_le_bytes());
        b[16] = 1;
        b[88..96].copy_from_slice(&272u64.to_le_bytes());
        b[152..160].copy_from_slice(&tail.to_le_bytes());
        b[160..168].copy_from_slice(&tail.to_le_bytes());
        b
    }

    #[test]
    fn a_stuck_reader_over_a_written_journal_fails_with_the_facts_and_recovers() {
        let dir = tempfile::tempdir().unwrap();
        let mid = "0123456789abcdef0123456789abcdef";
        let jd = dir.path().join("var").join(mid);
        std::fs::create_dir_all(&jd).unwrap();
        std::fs::write(dir.path().join("machine-id"), format!("{mid}\n")).unwrap();
        let sel = FileSelection {
            roots: vec![dir.path().join("var")],
            machine_id: dir.path().join("machine-id"),
            rescan_ms: 1000,
        };
        let journal = jd.join("system.journal");
        std::fs::write(&journal, header(5)).unwrap();
        let clock = Arc::new(ManualClock::new(1_000_000));
        let stuck = Stuck { clock: Arc::clone(&clock), last_start: Mutex::new(None), records: false };
        let mut r = Watched::new(Box::new(stuck), sel, clock.clone());
        let mut faults = Vec::new();
        let mut counted = 0;
        for m in 0..=60 {
            // journald writes an entry every minute.
            std::fs::write(&journal, header(5 + m as u64)).unwrap();
            let b = r.read_batch(None, 65536, 64).unwrap();
            counted += b.counters.iter().filter(|(n, _)| *n == SILENT).count();
            faults.push(b.fault);
            clock.advance(MIN);
        }
        assert_eq!(faults[30], None);
        assert_eq!(counted, 1, "counted once, on the way in");
        assert_eq!(faults[31], Some(SILENT), "marked at minute 1, failing 30 minutes later");
        assert_eq!(faults[60], Some(SILENT));
        let words = r.last_words().unwrap();
        assert!(words.starts_with("journal_source_silent: journal written, nothing read for 3540 s"), "{words}");
        assert!(words.contains("reader starts 7"), "{words}");
        assert!(words.ends_with("cursor none"), "{words}");
        // Records flow again: the fault and the facts go.
        let mut r = r;
        let stuck = Stuck { clock: Arc::clone(&clock), last_start: Mutex::new(None), records: true };
        r.inner = Box::new(stuck);
        let b = r.read_batch(None, 65536, 64).unwrap();
        assert_eq!(b.fault, None);
        assert_eq!(r.last_words(), None);
    }

    #[test]
    fn a_moving_cursor_alone_counts_as_reading() {
        let mut r = Watched::new(
            Box::new(Stuck { clock: Arc::new(ManualClock::new(0)), last_start: Mutex::new(None), records: false }),
            FileSelection::production(),
            Arc::new(ManualClock::new(0)),
        );
        r.watch.unread_since = Some(-SILENT_AFTER_MS);
        r.watch.next_check_ms = i64::MAX;
        r.read_batch(Some("a"), 65536, 64).unwrap();
        assert_eq!(r.read_batch(Some("b"), 65536, 64).unwrap().fault, None);
        assert_eq!(r.watch.unread_since, None);
    }
}
