//! Processor time and memory of the extended file watch (`fim_watch::FimPack`)
//! on a synthetic tree shaped like a real machine's watched folders.
//!
//! Everything happens in a fresh private temporary directory (`TMPDIR` chooses
//! where; use a real disk). Nothing outside it is watched or read. The clock
//! given to the watch is simulated (one step per simulated second, as the
//! supervisor's one-second turn), so hours of quiet cost only their steps.
//! Processor time is the process's own (`CLOCK_PROCESS_CPUTIME_ID`), counted
//! only inside the watch's `step` calls; file writing by this harness is not
//! counted. Memory is the process's resident set (`/proc/self/status`).
//!
//! Workload:
//! 1. baseline: 30 folders of 100 small files (200 to 2,000 bytes; 3,000
//!    files) and one folder holding a 15 MB program, all hashed once;
//! 2. quiet: 600 steps with nothing changing (ten simulated minutes);
//! 3. the program replaced the way an installer does it (written beside, renamed
//!    onto it), stepped until its record arrives;
//! 4. a package upgrade: fifty small files replaced at once (written beside,
//!    renamed onto them), stepped until fifty records arrive;
//! 5. only with `SPUD_FIM_MEASURE_BIG=1`: a 200 MB file replaced the same way;
//! 6. only with `SPUD_FIM_MEASURE_RESTART=1`: a start. The 200 MB file is put in place
//!    (and hashed) if stage 5 did not, then a new watch is made on the same state, as a
//!    restarted agent makes it, and stepped until its first scan of every root is over and
//!    no hash is in progress. Reported: processor time and bytes hashed by that start.
//!
//! Usage: `SPUD_FIM_MEASURE=1 cargo run --release --locked -p spud-agent --example fim_measure`.
//! Without `SPUD_FIM_MEASURE` it prints a one-line note and exits (so a plain
//! build of the examples never writes 15 MB).
#![forbid(unsafe_code)]
use spud_agent::{
    event::{Admission, AgentEvent, EventSink, SinkError},
    fim_watch::{FimPack, PackConfig, RootKind, RootSpec},
    state,
};
use spud_proto::Value;
use std::{io::Write, path::Path};

thread_local! {
    static HASHED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Keeps counts only, so memory does not grow with the number of records.
#[derive(Default)]
struct Counting {
    total: usize,
    last: Vec<Value>,
}
impl EventSink for Counting {
    fn admit(&mut self, batch: &[AgentEvent]) -> Result<Admission, SinkError> {
        self.total += batch.len();
        self.last = batch.iter().filter_map(|e| e.to_value().ok()).collect();
        Ok(Admission { accepted: batch.len(), duplicates: 0 })
    }
}

fn cpu_ns() -> u64 {
    let t = nix::time::clock_gettime(nix::time::ClockId::CLOCK_PROCESS_CPUTIME_ID).unwrap();
    u64::try_from(t.tv_sec()).unwrap() * 1_000_000_000 + u64::try_from(t.tv_nsec()).unwrap()
}
fn status_kib(field: &str) -> u64 {
    let text = std::fs::read_to_string("/proc/self/status").unwrap();
    text.lines()
        .find(|l| l.starts_with(field))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

/// Deterministic filler (xorshift), written in 1 MiB pieces so this harness
/// never holds a whole large file in memory.
fn write_big(path: &Path, bytes: u64, seed: u64) {
    let mut f = std::fs::File::create(path).unwrap();
    let mut x = seed | 1;
    let mut chunk = vec![0u8; 1 << 20];
    let mut left = bytes;
    while left > 0 {
        for b in chunk.iter_mut() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
        let n = usize::try_from(left.min(chunk.len() as u64)).unwrap();
        f.write_all(&chunk[..n]).unwrap();
        left -= n as u64;
    }
    f.sync_all().unwrap();
}

struct Run {
    db: spud_store::Db,
    pack: FimPack,
    sink: Counting,
    now: i64,
    cpu: u64,
    steps: u64,
    /// Hashes in progress after the last step.
    hashing: usize,
}
impl Run {
    fn step(&mut self) {
        let t = cpu_ns();
        self.hashing = self.pack.step(&self.db, &mut self.sink, self.now).unwrap().hashing;
        let spent = cpu_ns() - t;
        HASHED.with(|h| h.set(state::counter(&self.db, "fim_hashed_bytes").unwrap_or(0)));
        if std::env::var_os("SPUD_FIM_MEASURE_STEPS").is_some() && spent > 500_000 {
            println!("    step {} {:.2} ms, {} records so far", self.steps, spent as f64 / 1e6, self.sink.total);
        }
        self.cpu += spent;
        self.steps += 1;
        self.now += 1000;
    }
    /// Step until `done` holds (checked after each step) or `max` steps.
    fn until(&mut self, max: u64, mut done: impl FnMut(&Counting) -> bool) -> (u64, u64, bool) {
        let (c0, s0) = (self.cpu, self.steps);
        let mut ok = false;
        for _ in 0..max {
            self.step();
            if done(&self.sink) {
                ok = true;
                break;
            }
        }
        (self.cpu - c0, self.steps - s0, ok)
    }
}

fn report(name: &str, cpu: u64, steps: u64, ok: bool) {
    if std::env::var_os("SPUD_FIM_MEASURE_STEPS").is_some() {
        println!("    hashed so far: {} bytes", HASHED.with(|h| h.get()));
    }
    println!(
        "{name:<34} {:>9.1} ms processor  {steps:>5} steps  {:>7.3} ms/step  rss {} KiB  peak {} KiB{}",
        cpu as f64 / 1e6,
        cpu as f64 / 1e6 / steps.max(1) as f64,
        status_kib("VmRSS:"),
        status_kib("VmHWM:"),
        if ok { "" } else { "  (did not finish)" }
    );
}

fn record_for<'a>(records: &'a [Value], name: &str) -> Option<&'a Value> {
    records.iter().find(|d| {
        d.get("data")
            .and_then(|x| x.get("path"))
            .and_then(|p| p.get("value"))
            .and_then(Value::as_str)
            .is_some_and(|v| v == name)
    })
}
fn describe(rec: Option<&Value>) -> String {
    let Some(d) = rec.and_then(|r| r.get("data")) else { return "no record".into() };
    let get = |k: &str| d.get(k).map(spud_proto::canonical::to_string).unwrap_or_else(|| "-".into());
    let new = d.get("new");
    let status = new.and_then(|n| n.get("hash_status")).and_then(Value::as_str).unwrap_or("-");
    let sha = new.and_then(|n| n.get("sha256")).and_then(Value::as_str).map_or("none", |s| &s[..12]);
    format!("change {} status {status} new sha {sha} settled {} replaces {}", get("change"), get("settled"), get("replaces"))
}

fn main() {
    if std::env::var_os("SPUD_FIM_MEASURE").is_none() {
        println!("set SPUD_FIM_MEASURE=1 to run (writes about 20 MB, or 220 MB with SPUD_FIM_MEASURE_BIG=1, in TMPDIR)");
        return;
    }
    let private = || {
        use std::os::unix::fs::PermissionsExt;
        tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
    };
    let state_dir = private();
    let tree = private();
    let etc = tree.path().join("etc");
    let bin = tree.path().join("bin");
    std::fs::create_dir(&etc).unwrap();
    std::fs::create_dir(&bin).unwrap();
    for d in 0..30 {
        let dir = etc.join(format!("d{d:02}"));
        std::fs::create_dir(&dir).unwrap();
        for f in 0..100 {
            let size = 200 + (d * 100 + f) * 37 % 1800;
            std::fs::write(dir.join(format!("f{f:03}.conf")), vec![b'a' + (f % 26) as u8; size]).unwrap();
        }
    }
    write_big(&bin.join("program"), 15_000_000, 1);
    println!("tree ready; rss {} KiB, peak {} KiB", status_kib("VmRSS:"), status_kib("VmHWM:"));

    let db = state::open_state(state_dir.path(), 0).unwrap();
    let roots = vec![
        RootSpec { id: "etc".into(), group: "custom", path: etc.clone(), kind: RootKind::Dir { max_depth: 2 }, hash: true, account: false },
        RootSpec { id: "bin".into(), group: "custom", path: bin.clone(), kind: RootKind::Dir { max_depth: 1 }, hash: true, account: false },
    ];
    let pack = FimPack::new(PackConfig::new(&"ab".repeat(32)), roots).unwrap();
    let mut run = Run { db, pack, sink: Counting::default(), now: 1_000_000, cpu: 0, steps: 0, hashing: 0 };

    // 1. Baseline: until every file has a record and the scans are over.
    let want = 30 * 100 + 30 + 1 + 1 + 1; // files, folders, two roots, the program
    let mut seen = 0usize;
    let (cpu, steps, ok) = run.until(20_000, |s| {
        seen = s.total;
        s.total >= want
    });
    report("1 baseline (3,000 files + 15 MB)", cpu, steps, ok);
    println!("  records {seen}");
    // Let the scans finish (they may still be checking for removals).
    let (cpu, steps, _) = run.until(200, |_| false);
    report("  scan tail", cpu, steps, true);

    // 2. Quiet.
    let (cpu, steps, _) = run.until(600, |_| false);
    report("2 quiet, 600 steps", cpu, steps, true);

    // 3. The program replaced.
    let before = run.sink.total;
    write_big(&bin.join("program.new"), 15_000_000, 2);
    std::fs::rename(bin.join("program.new"), bin.join("program")).unwrap();
    let mut found = None;
    let (cpu, steps, ok) = run.until(600, |s| {
        if s.total > before && let Some(r) = record_for(&s.last, "program") {
            found = Some(r.clone());
        }
        found.is_some()
    });
    report("3 15 MB program replaced", cpu, steps, ok);
    println!("  {}", describe(found.as_ref()));

    // 4. Fifty files replaced at once.
    let before = run.sink.total;
    for f in 0..50 {
        let dir = etc.join(format!("d{:02}", f % 5));
        let name = format!("f{f:03}.conf");
        std::fs::write(dir.join(format!("{name}.dpkg-new")), format!("upgraded {f}\n").repeat(20)).unwrap();
        std::fs::rename(dir.join(format!("{name}.dpkg-new")), dir.join(&name)).unwrap();
    }
    let (cpu, steps, ok) = run.until(600, |s| s.total >= before + 50);
    report("4 fifty files replaced", cpu, steps, ok);
    let (cpu, steps, _) = run.until(30, |_| false);
    report("  after the burst, 30 steps", cpu, steps, true);

    // 5. Optional: 200 MB.
    if std::env::var_os("SPUD_FIM_MEASURE_BIG").is_some() {
        write_big(&bin.join("large"), 200_000_000, 3);
        let before = run.sink.total;
        let mut found = None;
        let (cpu, steps, ok) = run.until(3600, |s| {
            if s.total > before && let Some(r) = record_for(&s.last, "large") {
                found = Some(r.clone());
            }
            found.is_some()
        });
        report("5 200 MB file appears", cpu, steps, ok);
        println!("  {}", describe(found.as_ref()));
        let before = run.sink.total;
        write_big(&bin.join("large.new"), 200_000_000, 4);
        std::fs::rename(bin.join("large.new"), bin.join("large")).unwrap();
        let mut found = None;
        let (cpu, steps, ok) = run.until(3600, |s| {
            if s.total > before && let Some(r) = record_for(&s.last, "large") {
                found = Some(r.clone());
            }
            found.is_some()
        });
        report("5 200 MB file replaced", cpu, steps, ok);
        println!("  {}", describe(found.as_ref()));
    }
    // 6. Optional: a start on the same state (3,000 small files, 15 MB and 200 MB).
    if std::env::var_os("SPUD_FIM_MEASURE_RESTART").is_some() {
        if !bin.join("large").exists() {
            write_big(&bin.join("large"), 200_000_000, 3);
            let before = run.sink.total;
            let (cpu, steps, ok) = run.until(3600, |s| s.total > before && record_for(&s.last, "large").is_some());
            report("6 200 MB file put in place", cpu, steps, ok);
        }
        // Let every scan finish before the stop.
        let _ = run.until(400, |_| false);
        let fresh = FimPack::new(
            PackConfig::new(&"ab".repeat(32)),
            vec![
                RootSpec { id: "etc".into(), group: "custom", path: etc.clone(), kind: RootKind::Dir { max_depth: 2 }, hash: true, account: false },
                RootSpec { id: "bin".into(), group: "custom", path: bin.clone(), kind: RootKind::Dir { max_depth: 1 }, hash: true, account: false },
            ],
        )
        .unwrap();
        run.pack = fresh;
        let started = run.now;
        let hashed_before = state::counter(&run.db, "fim_hashed_bytes").unwrap_or(0);
        let records_before = run.sink.total;
        let scanned = |db: &spud_store::Db| -> bool {
            let n: i64 = db
                .query_row("SELECT count(*) FROM fim_roots WHERE root_id IN ('etc','bin') AND last_scan_ms>=?1", [started], |r| {
                    r.get(0)
                })
                .unwrap();
            n == 2
        };
        let (c0, s0) = (run.cpu, run.steps);
        let mut ok = false;
        for _ in 0..7200 {
            run.step();
            if run.hashing == 0 && scanned(&run.db) {
                ok = true;
                break;
            }
        }
        report("6 start (3,000 files, 15 MB, 200 MB)", run.cpu - c0, run.steps - s0, ok);
        println!(
            "  hashed {} bytes, {} records, {} simulated seconds",
            state::counter(&run.db, "fim_hashed_bytes").unwrap_or(0) - hashed_before,
            run.sink.total - records_before,
            (run.now - started) / 1000
        );
    }
    println!("total {} records, {} steps, {:.1} ms processor in steps", run.sink.total, run.steps, run.cpu as f64 / 1e6);
    for name in ["fim_hashed_bytes", "fim_hash_restarts", "fim_hash_deferred", "fim_time_only_changes"] {
        println!("counter {name} = {}", state::counter(&run.db, name).unwrap_or(0));
    }
}
