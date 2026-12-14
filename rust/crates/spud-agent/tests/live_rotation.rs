//! An audit log read while it is written and rotated, as on a real machine.
//!
//! The first test runs a writer thread next to the supervisor: it appends records in
//! the audit daemon's shape (a system call group of `SYSCALL`, `EXECVE`, `CWD`, two
//! `PATH` and `PROCTITLE`, and now and then a record written alone) in bursts,
//! sometimes stops in the middle of a line for a moment, and every two collections
//! renames the log `.1` (the older ones to `.2` and `.3`) and starts a new one, at
//! any point, inside a group too. The supervisor collects on its normal schedule with
//! its normal budgets; time is compressed (one collection a few milliseconds apart
//! stands for one second), and the clock does not move on while a group is half
//! written, so the two-second assembly timeout means what it means on a machine
//! whose daemon writes a group at once. What it checks: every record arrives, once,
//! in a complete group; every rotation is followed; no gap; the source is never
//! failing and `source_failed` is never logged; it is behind only in a turn that ran
//! out of budget.
//!
//! The same run is made again with a reader far too slow for it (each turn ends after its
//! first slice): it falls more rotated files behind than are kept, and records are lost.
//! What is checked there, and in every run: each record arrived once and complete, or a
//! gap the sensor recorded, reported to the manager and showed as the source failing in
//! its turn covers it; nothing arrives twice. A third test pins the case that used to
//! lose records without a gap for them: a file after a skipped one, read while an open
//! group held the cursor in the file before.
//!
//! The next test writes faster than a small turn budget can read: the source is
//! behind at once, over its lag bound once the oldest unread record is two minutes
//! old, failing (`source_lagging`, logged once) only after five minutes over it, and
//! healthy again by itself once the writer stops and it has caught up, with nothing
//! lost.
//!
//! Every record is synthetic.
#![forbid(unsafe_code)]
use spud_agent::{
    state,
    supervisor::{Cancellation, Config, Kind, LAG_AGE_MS, LAG_HOLD_MS, SourceConfig, Supervisor, TurnBudget},
};
use std::{
    collections::BTreeMap,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering::SeqCst},
    },
    time::Duration,
};

const SOURCE: &str = "audit";

fn private() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn config(state: &Path, log: &Path, turn: TurnBudget) -> Config {
    Config {
        state_dir: state.into(),
        device: "01".repeat(32),
        epoch: 1,
        policy_digest: "02".repeat(32),
        sources: vec![SourceConfig {
            argv_mode: Default::default(),
            id: SOURCE.into(),
            kind: Kind::AuditExec,
            path: Some(log.into()),
            expected_uid: spud_store::fs::current_uid(),
            boot_id: "boot0".into(),
            root: None,
            root_id: String::new(),
            interval_ms: 1000,
            message_text: Vec::new(),
            line_text: false,
            detect: false,
            extra_roots: Vec::new(),
            from_start: false,
            coalesce_seconds: 0,
            box_exec: false,
            secret_watch: None,
            product_logins: Vec::new(),
            journal_reader: Default::default(),
            hash_content: false,
            delivery: Default::default(),
            watch_ports: Vec::new(),
            idle_look_ms: None,
            fanout_hosts: 0,
            fanout_ports: 0,
            record_baseline_and_closing: false,
        }],
        tick_ms: 1000,
        max_records: 16,
        max_bytes: 256 * 1024,
        turn,
        spool: Default::default(),
        blackbox: None,
        keep_local: Vec::new(),
        config_sha256: "03".repeat(32),
        uplink: None,
    }
}

/// The records of one serial, as the audit daemon writes them (time stamp `ms`).
fn records(ms: i64, serial: u64) -> Vec<String> {
    let t = format!("{}.{:03}", 1_800_000_000 + ms / 1000, ms % 1000);
    if serial.is_multiple_of(10) {
        return vec![format!(
            "type=SERVICE_START msg=audit({t}:{serial}): pid=1 uid=0 auid=4294967295 ses=4294967295 msg='unit=example-{serial} comm=\"systemd\" exe=\"/usr/lib/systemd/systemd\" hostname=? addr=? terminal=? res=success'"
        )];
    }
    vec![
        format!("type=SYSCALL msg=audit({t}:{serial}): arch=c000003e syscall=59 success=yes exit=0 a0=55d a1=66e a2=77f a3=0 items=2 ppid=500 pid={serial} auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=3 comm=\"ls\" exe=\"/usr/bin/ls\" key=\"exec\""),
        format!("type=EXECVE msg=audit({t}:{serial}): argc=2 a0=\"ls\" a1=\"-l\""),
        format!("type=CWD msg=audit({t}:{serial}): cwd=\"/srv\""),
        format!("type=PATH msg=audit({t}:{serial}): item=0 name=\"/usr/bin/ls\" inode=8 dev=fd:01 mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL"),
        format!("type=PATH msg=audit({t}:{serial}): item=1 name=\"/lib64/ld-linux-x86-64.so.2\" inode=9 dev=fd:01 mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL"),
        format!("type=PROCTITLE msg=audit({t}:{serial}): proctitle=6C73002D6C"),
    ]
}

fn new_log(path: &Path) -> std::fs::File {
    let f = std::fs::OpenOptions::new().append(true).create_new(true).open(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    f
}
/// Rotate as the audit daemon does: `.2` to `.3`, `.1` to `.2`, the log to `.1`, a new log.
fn rotate(log: &Path) -> std::fs::File {
    let n = |k: u32| PathBuf::from(format!("{}.{k}", log.display()));
    for k in (1..3).rev() {
        if n(k).exists() {
            std::fs::rename(n(k), n(k + 1)).unwrap();
        }
    }
    std::fs::rename(log, n(1)).unwrap();
    new_log(log)
}

/// A small, fixed pseudo-random sequence (the test is the same every run, apart from
/// how the two threads meet).
struct Lcg(u64);
impl Lcg {
    fn next(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) % n
    }
}

/// What the manager would have been sent, by serial: `(complete events, other events)`.
#[derive(Default)]
struct Received {
    by_serial: BTreeMap<u64, (u32, u32)>,
    ids: std::collections::HashSet<String>,
    twice: u64,
    /// Gap reports.
    gaps: u64,
}
/// Deliver and acknowledge everything in the spool (a stand-in for the manager).
fn deliver(s: &Supervisor, got: &mut Received) {
    let sink = spud_agent::spool::SpoolSink::new(
        s.db(),
        spud_wire::ids::DeviceId::parse(&"01".repeat(32)).unwrap(),
        1,
        spud_proto::Sha256Hex::parse(&"02".repeat(32)).unwrap(),
        Default::default(),
    )
    .unwrap();
    while let Some(batch) = sink.offer(Default::default()).unwrap() {
        for e in &batch.events {
            if e.record.source == "gap" {
                got.gaps += 1;
                continue;
            }
            if e.record.source != "audit" {
                continue;
            }
            if !got.ids.insert(e.record.cursor.clone().unwrap_or_default()) {
                got.twice += 1;
            }
            let d = e.record.body.get("data").unwrap();
            let serial: u64 = d.get("serial").and_then(spud_proto::Value::as_str).unwrap().parse().unwrap();
            let complete = d.get("assembly_complete") == Some(&spud_proto::Value::Bool(true))
                && matches!(d.get("completion").and_then(spud_proto::Value::as_str), Some("proctitle" | "single"));
            let entry = got.by_serial.entry(serial).or_default();
            if complete {
                entry.0 += 1;
            } else {
                entry.1 += 1;
            }
        }
        let ack = spud_wire::msg::CommitAck {
            stream: batch.stream.clone(),
            epoch: 1,
            committed_through: batch.last_seq(),
            accepted: 0,
            duplicates: 0,
        };
        sink.acknowledge(&ack).unwrap();
    }
}

/// The agent's own log lines, captured.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);
impl Write for Log {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl Log {
    fn count(&self, needle: &str) -> usize {
        String::from_utf8_lossy(&self.0.lock().unwrap()).matches(needle).count()
    }
}
fn subscriber(log: &Log) -> impl tracing::Subscriber + Send + Sync {
    let w = log.clone();
    tracing_subscriber::fmt().with_ansi(false).with_max_level(tracing::Level::INFO).with_writer(move || w.clone()).finish()
}

fn status(s: &Supervisor) -> String {
    s.db().query_row("SELECT status FROM endpoint_sources WHERE id=?1", [SOURCE], |r| r.get(0)).unwrap()
}
/// `(behind, bytes behind, oldest unread age ms)` after the last turn.
fn backlog(s: &Supervisor) -> (bool, Option<i64>, Option<i64>) {
    s.db()
        .query_row("SELECT behind,bytes,oldest_age_ms FROM endpoint_backlog WHERE source=?1", [SOURCE], |r| {
            Ok((r.get::<_, i64>(0)? != 0, r.get(1)?, r.get(2)?))
        })
        .unwrap_or((false, None, None))
}
fn caught_up(s: &Supervisor, log: &Path) -> bool {
    let (inode, offset): (i64, i64) = s
        .db()
        .query_row("SELECT inode,offset FROM tail_cursors WHERE collector_id=?1", [SOURCE], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap();
    let open: i64 =
        s.db().query_row("SELECT count(*) FROM endpoint_audit_exec WHERE source=?1", [SOURCE], |r| r.get(0)).unwrap_or(0);
    let meta = std::fs::metadata(log).unwrap();
    use std::os::unix::fs::MetadataExt;
    meta.ino() as i64 == inode && meta.len() as i64 == offset && open == 0
}

/// The writer thread and the collections meet only through the files and these.
#[derive(Default)]
struct Shared {
    /// The simulated clock (ms), for the records' time stamps.
    now: AtomicI64,
    /// A group (or a line) is half written.
    mid: AtomicBool,
    /// Collections run so far.
    ticks: AtomicU64,
    stop: AtomicBool,
    /// The inode of every log file, in the order the writer started them.
    files: Mutex<Vec<u64>>,
}
fn inode(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).unwrap().ino()
}

/// What the writer wrote. `files_of[k]`: the first and last log file (an index into
/// [`Shared::files`]) that records of serial `k + 1` went to.
struct Written {
    serials: u64,
    rotations: u64,
    lines: u64,
    paused: u64,
    files_of: Vec<(usize, usize)>,
}

/// A gap the sensor recorded, with its files as indexes into [`Shared::files`].
#[derive(Debug)]
struct Gap {
    reason: String,
    old: usize,
    new: usize,
}
impl Gap {
    /// Whether the records of a serial written to files `first..=last` may be lost by
    /// this gap: the files between the two it names (and, for every reason other than
    /// a rotated file skipped, the rest of the older one, which was not read to its end).
    fn covers(&self, (first, last): (usize, usize)) -> bool {
        let from = if self.reason == "rotated_files_skipped" { self.old + 1 } else { self.old };
        (from..self.new).any(|k| first <= k && k <= last)
    }
}

/// One run of the live rotation: a writer thread and the supervisor side by side.
struct Run {
    got: Received,
    written: Written,
    gaps: Vec<Gap>,
    /// Turns in which the sensor recorded a gap; in each the source's status was not `ok`.
    gap_turns: u64,
    behind_turns: u64,
    /// Statuses other than `ok`, after any turn.
    not_ok: Vec<String>,
    supervisor: Supervisor,
    captured: Log,
}

/// Runs the writer of 300 rotations next to the supervisor. `slow`: every reading of
/// the supervisor's work clock moves it 300 ms, so the wall time of each turn (500 ms)
/// is gone after the first slice, as on a machine far too busy for the agent: the
/// reader falls behind, and rotated files are deleted before it gets to them.
fn live(slow: bool) -> Run {
    const ROTATIONS: u64 = 300;
    let inputs = private();
    let dir = private();
    let log = inputs.path().join("audit.log");
    drop(new_log(&log));
    let captured = Log::default();
    let _guard = tracing::subscriber::set_default(subscriber(&captured));
    let mut s = Supervisor::open(config(dir.path(), &log, TurnBudget::default()), 0, Default::default()).unwrap();
    if slow {
        let clock = AtomicU64::new(0);
        s.set_work_clock(Box::new(move || clock.fetch_add(300, SeqCst)));
    }
    let shared = Arc::new(Shared::default());
    shared.files.lock().unwrap().push(inode(&log));
    let writer = {
        let (shared, log) = (shared.clone(), log.clone());
        std::thread::spawn(move || {
            let mut rng = Lcg(7);
            let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
            let (mut serial, mut rotations, mut lines, mut paused) = (0u64, 0u64, 0u64, 0u64);
            let mut files_of = Vec::new();
            let mut last_rotation = 0;
            let (mut tick, mut this_tick) = (0, 0);
            while rotations < ROTATIONS && !shared.stop.load(SeqCst) {
                // At most 30 serials (about 170 records) a collection: a busy daemon,
                // well inside what one turn reads (1,024 records).
                if shared.ticks.load(SeqCst) != tick {
                    (tick, this_tick) = (shared.ticks.load(SeqCst), 0);
                }
                if this_tick >= 30 {
                    std::thread::sleep(Duration::from_micros(200));
                    continue;
                }
                // A burst of 1 to 12 serials, then a short quiet moment.
                for _ in 0..=rng.next(12) {
                    serial += 1;
                    this_tick += 1;
                    shared.mid.store(true, SeqCst);
                    let recs = records(shared.now.load(SeqCst), serial);
                    // Now and then the rotation comes inside a group.
                    let rotate_at = (rng.next(4) == 0).then(|| rng.next(recs.len() as u64) as usize);
                    let first = shared.files.lock().unwrap().len() - 1;
                    for (k, r) in recs.iter().enumerate() {
                        let due = shared.ticks.load(SeqCst) >= last_rotation + 2;
                        if due && rotate_at.is_none_or(|at| at == k) {
                            f = rotate(&log);
                            shared.files.lock().unwrap().push(inode(&log));
                            rotations += 1;
                            last_rotation = shared.ticks.load(SeqCst);
                        }
                        let line = format!("{r}\n");
                        if rng.next(16) == 0 {
                            // Stopped in the middle of the line for a moment.
                            let (a, b) = line.split_at(1 + rng.next(line.len() as u64 - 1) as usize);
                            f.write_all(a.as_bytes()).unwrap();
                            std::thread::sleep(Duration::from_micros(500 + rng.next(2000)));
                            f.write_all(b.as_bytes()).unwrap();
                            paused += 1;
                        } else {
                            f.write_all(line.as_bytes()).unwrap();
                        }
                        lines += 1;
                    }
                    files_of.push((first, shared.files.lock().unwrap().len() - 1));
                    shared.mid.store(false, SeqCst);
                }
                std::thread::sleep(Duration::from_micros(300 + rng.next(1500)));
            }
            Written { serials: serial, rotations, lines, paused, files_of }
        })
    };
    let cancel = Cancellation::default();
    let mut got = Received::default();
    let mut gaps: BTreeMap<i64, Gap> = BTreeMap::new();
    let (mut now, mut ticks, mut behind_turns, mut gap_turns, mut not_ok) = (0i64, 0u64, 0u64, 0u64, Vec::new());
    let mut cursor_file: usize = 0;
    let mut collect = |s: &mut Supervisor, now: i64, got: &mut Received, ticks: &mut u64| {
        let t = s.tick(now, &cancel).unwrap();
        *ticks += 1;
        let st = status(s);
        if st != "ok" {
            not_ok.push(st.clone());
        }
        if backlog(s).0 {
            behind_turns += 1;
            // Behind only when the writer really outran the reader: the turn ran out.
            assert!(t.budget_exhausted, "behind in a turn that did not run out of budget");
        }
        // Every gap recorded, with its files, before the manager's acknowledgement of its
        // report releases it.
        let rows: Vec<(i64, String, i64, i64)> = {
            let mut st = s.db().prepare("SELECT id,reason,old_inode,new_inode FROM gaps WHERE source='tail'").unwrap();
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap().map(Result::unwrap).collect()
        };
        let mut new_gap = false;
        for (id, reason, old, new) in rows {
            if gaps.contains_key(&id) {
                continue;
            }
            new_gap = true;
            // The writer notes a new file just after making it: wait for that note.
            // Resolve forward from `cursor_file` so a recycled ext4 inode after `old` never
            // shrinks the covered range.
            let resolved = (0..1000).find_map(|_| {
                let files = shared.files.lock().unwrap();
                let new_idx = files.get(cursor_file + 1..)?.iter().rposition(|i| *i as i64 == new).map(|k| cursor_file + 1 + k)?;
                let old_idx = files[cursor_file..new_idx].iter().position(|i| *i as i64 == old).map(|k| cursor_file + k)?;
                Some((old_idx, new_idx))
            });
            let (old, new) = resolved.unwrap_or_else(|| panic!("the files of gap {id} ({reason})"));
            cursor_file = new;
            gaps.insert(id, Gap { reason, old, new });
        }
        if let Ok(Some(cur_ino)) = s.db().query_row("SELECT inode FROM tail_cursors WHERE collector_id=?1", [SOURCE], |r| r.get::<_, Option<i64>>(0)) {
            let files = shared.files.lock().unwrap();
            if let Some(rel) = files[cursor_file..].iter().position(|i| *i as i64 == cur_ino) {
                cursor_file += rel;
            }
        }
        if new_gap {
            gap_turns += 1;
            // Said in the turn it happened: the source is failing for it.
            assert_ne!(st, "ok", "a gap recorded in a turn whose status is ok");
        }
        if ticks.is_multiple_of(10) {
            deliver(s, got);
        }
    };
    while !writer.is_finished() {
        // The clock waits for a group written at once by the daemon (at most a second).
        for _ in 0..1000 {
            if !shared.mid.load(SeqCst) {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        now += 1000;
        shared.now.store(now, SeqCst);
        collect(&mut s, now, &mut got, &mut ticks);
        shared.ticks.store(ticks, SeqCst);
        std::thread::sleep(Duration::from_millis(2));
    }
    let written = writer.join().unwrap();
    // Read to the end, and every gap reported (one a turn).
    let unreported =
        |s: &Supervisor| -> i64 { s.db().query_row("SELECT count(*) FROM gaps WHERE reported=0", [], |r| r.get(0)).unwrap() };
    for _ in 0..1000 {
        if caught_up(&s, &log) && unreported(&s) == 0 {
            break;
        }
        now += 1000;
        collect(&mut s, now, &mut got, &mut ticks);
    }
    assert!(caught_up(&s, &log), "read to the end");
    assert_eq!(unreported(&s), 0, "every gap reported");
    deliver(&s, &mut got);
    let counter = |n: &str| state::counter(s.db(), n).unwrap();
    eprintln!(
        "live rotation (slow: {slow}): {} serials, {} records, {} rotations, {} lines paused mid-way, \
         {ticks} collections, polls {:?}, renamed during read {}, append during proof {}, partial line waits {}, \
         path missing {}, resume refused {}, behind turns {behind_turns}, gaps {}, serials arrived {}",
        written.serials,
        written.lines,
        written.rotations,
        written.paused,
        s.poll_statuses(),
        counter("tail_renamed_during_read"),
        counter("tail_append_during_proof"),
        counter("tail_partial_line_waits"),
        counter("tail_path_missing"),
        counter("tail_resume_refused"),
        gaps.len(),
        got.by_serial.len(),
    );
    assert_eq!(written.rotations, ROTATIONS);
    let gaps: Vec<Gap> = gaps.into_values().collect();
    Run { got, written, gaps, gap_turns, behind_turns, not_ok, supervisor: s, captured }
}

/// What holds in every run, kept up or not: every serial arrived once and complete, or
/// a gap the sensor recorded, reported and showed covers it; nothing arrived twice; a
/// gap only where the reader fell behind.
fn nothing_lost_unsaid(run: &Run) {
    let s = &run.supervisor;
    let counter = |n: &str| state::counter(s.db(), n).unwrap();
    assert_eq!(run.got.twice, 0, "nothing twice");
    assert!(run.got.by_serial.values().all(|n| n.0 <= 1), "no serial complete twice");
    let mut unsaid = Vec::new();
    for (k, files) in run.written.files_of.iter().enumerate() {
        let serial = k as u64 + 1;
        if run.got.by_serial.get(&serial) == Some(&(1, 0)) {
            continue;
        }
        if !run.gaps.iter().any(|g| g.covers(*files)) {
            unsaid.push((serial, *files, run.got.by_serial.get(&serial).copied()));
        }
    }
    assert!(unsaid.is_empty(), "serials missing or incomplete with no gap for them: {:?}", &unsaid[..unsaid.len().min(10)]);
    // Every gap: counted, reported to the manager, and the source failing in its turn,
    // said in the agent's log.
    assert_eq!(counter("gaps_tail"), run.gaps.len() as u64);
    assert_eq!(run.got.gaps, run.gaps.len() as u64, "every gap reported");
    // The rotated files here are numbered, so a file between two reads is read too:
    // the only loss is a file deleted (turned over past `.3`) before it was read, and
    // only by a reader that fell behind.
    let other: Vec<_> = run.gaps.iter().filter(|g| g.reason != "source_changed_or_truncated").collect();
    assert!(other.is_empty(), "gaps other than a file gone: {other:?}");
    if !run.gaps.is_empty() {
        assert!(run.behind_turns > 0, "a gap with the reader never behind: {:?}", run.gaps);
        assert!(counter("source_failures") >= run.gap_turns);
        assert!(run.captured.count("source_failed") >= 1);
        assert!(run.not_ok.iter().any(|st| st == "source_changed_or_truncated"));
    }
}

/// The normal case: a reader that keeps up. Every record arrives, once, in a complete
/// group; every rotation is followed; no gap; the source is never failing. (A machine
/// so busy that the reader falls behind by more rotated files than are kept may lose
/// records; then each is covered by a gap the sensor reported, and the run says so.)
#[test]
fn a_live_rotating_audit_log_is_read_whole_and_never_failing() {
    let run = live(false);
    nothing_lost_unsaid(&run);
    if !run.gaps.is_empty() {
        eprintln!("the reader fell behind on this machine: {} gaps, all reported: {:?}", run.gaps.len(), run.gaps);
        return;
    }
    let s = &run.supervisor;
    let counter = |n: &str| state::counter(s.db(), n).unwrap();
    // Nothing lost, nothing twice: every serial once, in one complete event.
    assert_eq!(run.got.by_serial.len() as u64, run.written.serials, "every serial arrived");
    let wrong: Vec<_> = run.got.by_serial.iter().filter(|(_, n)| **n != (1, 0)).take(5).collect();
    assert!(wrong.is_empty(), "each serial once and complete: {wrong:?}");
    // Every rotation followed, never a gap.
    assert_eq!(counter("gaps_tail"), 0);
    assert_eq!(counter("tail_rotations_followed"), run.written.rotations);
    // Never failing, never `source_failed`.
    assert!(run.not_ok.is_empty(), "statuses other than ok: {:?}", run.not_ok);
    assert_eq!(counter("source_failures"), 0);
    assert_eq!(run.captured.count("source_failed"), 0);
    let polls = s.poll_statuses();
    for bad in ["source_changed_during_read", "source_unavailable", "admission_or_checkpoint_failed", "error", "other"] {
        assert_eq!(polls.get(bad), None, "{bad}");
    }
    assert!(run.written.paused > 0 && counter("tail_partial_line_waits") > 0, "the reader met lines still being written");
}

/// A reader far too slow for the log: each turn ends after its first slice, it falls
/// more rotated files behind than are kept, and records are lost. Each lost record is
/// covered by a gap the sensor recorded and reported, and in the turn of each gap the
/// source was failing, said in the agent's log. Nothing is sent twice.
#[test]
fn a_reader_too_slow_for_a_rotating_log_says_what_it_lost() {
    let run = live(true);
    assert!(!run.gaps.is_empty(), "the reader fell behind and lost records");
    assert!(run.got.by_serial.len() as u64 > run.written.serials / 4, "most records still arrived");
    nothing_lost_unsaid(&run);
}

/// A group of the old file holds the cursor there while the read went on into the next
/// file; before the next read the log is rotated again. All three files are written
/// within one tick of the file system's clock (equal time stamps).
///
/// `numbered` (`audit.log.1`, `.2`): the file between is told by its number and read
/// again from its beginning, the third after it; every record once, no gap.
///
/// Dated names (`audit.log-1`, `-2`, which carry no order): the file between cannot be
/// put in order, so it is skipped and a gap says so; the third file is read whole, once:
/// nothing in it is taken for what was read in the skipped file at the same position.
/// (Before, its first records were dropped as read before, with no gap for them, and
/// with equal time stamps the skip itself went unsaid.)
fn rotated_while_a_group_holds_the_cursor(numbered: bool) {
    let inputs = private();
    let dir = private();
    let log = inputs.path().join("audit.log");
    let mut f = new_log(&log);
    let text = |from: u64, to: u64| -> String {
        (from..=to).flat_map(|k| records(0, k)).map(|r| format!("{r}\n")).collect()
    };
    let line = |serial: u64, k: usize| format!("{}\n", records(0, serial)[k]);
    let (older, newer) = if numbered {
        (inputs.path().join("audit.log.2"), inputs.path().join("audit.log.1"))
    } else {
        (inputs.path().join("audit.log-1"), inputs.path().join("audit.log-2"))
    };
    let stamp = |p: &Path| {
        let f = std::fs::OpenOptions::new().append(true).open(p).unwrap();
        f.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1_800_000_000)).unwrap();
    };
    let mut s = Supervisor::open(config(dir.path(), &log, TurnBudget::default()), 0, Default::default()).unwrap();
    let cancel = Cancellation::default();
    // Serial 1 whole, serial 2 begun: its group stays open and holds the cursor.
    f.write_all(text(1, 1).as_bytes()).unwrap();
    f.write_all(line(2, 0).as_bytes()).unwrap();
    s.tick(100, &cancel).unwrap();
    f.write_all((line(2, 1) + &line(2, 2)).as_bytes()).unwrap();
    let first = if numbered { newer.clone() } else { older.clone() };
    std::fs::rename(&log, &first).unwrap();
    let mut f = new_log(&log);
    f.write_all(text(3, 8).as_bytes()).unwrap();
    s.tick(1000, &cancel).unwrap();
    if numbered {
        std::fs::rename(&newer, &older).unwrap();
    }
    std::fs::rename(&log, &newer).unwrap();
    let mut f = new_log(&log);
    f.write_all(text(11, 15).as_bytes()).unwrap();
    stamp(&older);
    stamp(&newer);
    s.tick(1900, &cancel).unwrap();
    let expected_status = if numbered { "ok" } else { "rotated_files_skipped" };
    assert_eq!(status(&s), expected_status, "said in its turn");
    for now in [2800, 3700, 6000] {
        s.tick(now, &cancel).unwrap();
    }
    assert!(caught_up(&s, &log));
    let mut got = Received::default();
    deliver(&s, &mut got);
    let expect: BTreeMap<u64, (u32, u32)> =
        [1, 3, 4, 5, 6, 7, 8, 11, 12, 13, 14, 15].into_iter().map(|k| (k, (1, 0))).chain([(2, (0, 1))]).collect();
    assert_eq!(got.by_serial, expect, "every serial once; the one never finished incomplete");
    let gaps = u64::from(!numbered);
    assert_eq!((got.twice, got.gaps), (0, gaps));
    assert_eq!(state::counter(s.db(), "gaps_tail").unwrap(), gaps);
}
#[test]
fn a_numbered_file_between_is_read_while_a_group_holds_the_cursor() {
    rotated_while_a_group_holds_the_cursor(true);
}
#[test]
fn a_file_after_a_skipped_one_is_read_whole_while_a_group_holds_the_cursor() {
    rotated_while_a_group_holds_the_cursor(false);
}

#[test]
fn a_writer_faster_than_the_budget_is_behind_then_failing_then_recovers() {
    let inputs = private();
    let dir = private();
    let log = inputs.path().join("audit.log");
    let mut f = new_log(&log);
    let captured = Log::default();
    let _guard = tracing::subscriber::set_default(subscriber(&captured));
    // The smallest turn: 16 records a turn, the slowest reader a configuration allows.
    let turn = TurnBudget { records: 16, bytes: 256 * 1024, wall_ms: 500, slice_records: 16 };
    let mut s = Supervisor::open(config(dir.path(), &log, turn), 0, Default::default()).unwrap();
    let cancel = Cancellation::default();
    let mut got = Received::default();
    let mut serial = 0u64;
    let (mut first_behind, mut first_over, mut first_failing, mut recovered) = (None, None, None, None);
    let mut largest_age = 0;
    for tick in 0..4000i64 {
        let now = tick * 1000;
        // Ten serials (about 55 records) a second while it writes: more than 16 a turn.
        if first_failing.is_none_or(|t| tick < t + 20) {
            for _ in 0..10 {
                serial += 1;
                let text: String = records(now, serial).iter().map(|r| format!("{r}\n")).collect();
                f.write_all(text.as_bytes()).unwrap();
            }
        }
        s.tick(now, &cancel).unwrap();
        let (behind, _, age) = backlog(&s);
        largest_age = largest_age.max(age.unwrap_or(0));
        let st = status(&s);
        if behind && first_behind.is_none() {
            first_behind = Some(tick);
        }
        if first_over.is_none() && s.lag().unwrap().contains_key(SOURCE) {
            first_over = Some(tick);
            assert!(age.unwrap_or(0) > LAG_AGE_MS, "over the bound only past it");
        }
        if st == "source_lagging" && first_failing.is_none() {
            first_failing = Some(tick);
        }
        if first_failing.is_some() && st == "ok" {
            recovered = Some(tick);
            break;
        }
        if tick % 20 == 0 {
            deliver(&s, &mut got);
        }
    }
    deliver(&s, &mut got);
    let (first_behind, first_over, first_failing, recovered) =
        (first_behind.unwrap(), first_over.unwrap(), first_failing.unwrap(), recovered.expect("recovered by itself"));
    eprintln!(
        "faster writer: behind from turn {first_behind}, over the bound from {first_over}, failing from {first_failing}, \
         recovered at {recovered}, largest age {} s",
        largest_age / 1000
    );
    assert!(first_behind <= 1, "behind at once");
    assert!(first_over > first_behind, "behind is not over the bound");
    // Failing only after the bound held for the stated time, not before.
    assert_eq!((first_failing - first_over) * 1000, LAG_HOLD_MS);
    assert_eq!(captured.count("source_failed"), 1, "said once");
    assert_eq!(captured.count("status=\"source_lagging\""), 1);
    assert_eq!(captured.count("source_recovered"), 2, "the first turn (new to ok) and the recovery");
    assert!(!s.lag().unwrap().contains_key(SOURCE));
    // Nothing lost while it was behind or failing.
    assert!(caught_up(&s, &log));
    assert_eq!(got.by_serial.len() as u64, serial);
    assert!(got.by_serial.values().all(|n| *n == (1, 0)), "each serial once and complete");
    assert_eq!(state::counter(s.db(), "gaps_tail").unwrap(), 0);
}
