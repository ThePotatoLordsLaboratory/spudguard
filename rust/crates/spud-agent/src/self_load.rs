//! The sensor's own load, for its health record: the resident memory (`VmRSS`) of this
//! process and of the helper processes it started itself, and the processor time they used
//! since the previous reading, as an average in cores.
//!
//! Read from `/proc/<pid>/status` and `/proc/<pid>/stat` of this process and of the helper
//! process ids the caller names (at most [`MAX_HELPERS`]); no other process is looked at and
//! nothing is written. The clock tick rate comes from `AT_CLKTCK` in `/proc/self/auxv`
//! ([`DEFAULT_CLK_TCK`] when it cannot be read).
//!
//! The processor figure is an average over the time since the previous reading. The first
//! reading, one taken less than [`MIN_INTERVAL_SECS`] after it, and one in which this
//! process's time went backwards have none. A helper first seen in a reading started after
//! the previous one, so all of its time is counted; a helper that exited between readings is
//! not counted for its last part. A helper is told from a later process with the same id by
//! its start time.
//!
//! In the health record ([`crate::health::runtime_report_with_load`]) the figures are whole
//! numbers: `rss_bytes` in bytes and `cpu_millicores` in thousandths of a core
//! ([`SelfLoad::cpu_millicores`]). The record carries no fractions: the v2 event encoding
//! and the manager's decoder refuse them.
use std::{
    path::{Path, PathBuf},
    time::Instant,
};

/// The auxiliary vector's tag for the clock tick rate.
pub const AT_CLKTCK: usize = 17;
/// The tick rate assumed when `AT_CLKTCK` cannot be read (the Linux `USER_HZ`).
pub const DEFAULT_CLK_TCK: u64 = 100;
/// A reading closer than this to the previous one has no processor figure.
pub const MIN_INTERVAL_SECS: f64 = 0.1;
/// The largest processor figure reported, in cores.
pub const MAX_CORES: f64 = 4096.0;
/// The most helper processes read beside this one.
pub const MAX_HELPERS: usize = 16;

/// One reading of the sensor's load.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct SelfLoad {
    /// Resident memory of this process and its named helpers together, in bytes; `None`
    /// when this process's own could not be read.
    pub rss_bytes: Option<u64>,
    /// Average processor use since the previous reading, in cores (three decimals).
    pub cpu_cores: Option<f64>,
}

impl SelfLoad {
    /// [`SelfLoad::cpu_cores`] in thousandths of a core, rounded; `None` unless it is a
    /// finite number from 0 to [`MAX_CORES`].
    pub fn cpu_millicores(&self) -> Option<u64> {
        let cores = self.cpu_cores?;
        (cores.is_finite() && (0.0..=MAX_CORES).contains(&cores)).then(|| (cores * 1000.0).round() as u64)
    }
}

/// `VmRSS` of a `/proc/<pid>/status` text, in bytes (`VmRSS: <n> kB`).
pub fn parse_status_vm_rss_bytes(status: &str) -> Option<u64> {
    let line = status.lines().find_map(|l| l.strip_prefix("VmRSS:"))?;
    let kb: u64 = line.trim().strip_suffix("kB")?.trim().parse().ok()?;
    kb.checked_mul(1024)
}

/// The processor time and start time of one `/proc/<pid>/stat` line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuTicks {
    /// `utime + stime`, in clock ticks.
    pub ticks: u64,
    /// `starttime`: when the process started, in clock ticks after boot.
    pub start: u64,
}

/// `utime + stime` and `starttime` of a `/proc/<pid>/stat` line. The command name (the
/// second field) is in parentheses and may itself hold spaces and parentheses, so the fields
/// are counted from the LAST `)`.
pub fn parse_proc_stat_cpu_ticks(stat: &str) -> Option<CpuTicks> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    if close < open {
        return None;
    }
    stat.get(..open)?.trim().parse::<u32>().ok()?;
    // After the name: state (field 3) is the first, so utime (14) is the 12th, stime (15) the
    // 13th and starttime (22) the 20th.
    let mut fields = stat.get(close + 1..)?.split_ascii_whitespace();
    let utime: u64 = fields.nth(11)?.parse().ok()?;
    let stime: u64 = fields.next()?.parse().ok()?;
    let start: u64 = fields.nth(6)?.parse().ok()?;
    Some(CpuTicks { ticks: utime.checked_add(stime)?, start })
}

/// `AT_CLKTCK` of an auxiliary vector (`/proc/self/auxv`: pairs of native-endian words,
/// ended by `AT_NULL`); `None` when it is absent, zero or the vector is cut short before it.
pub fn parse_auxv_clk_tck(auxv: &[u8]) -> Option<u64> {
    const W: usize = std::mem::size_of::<usize>();
    for pair in auxv.as_chunks::<{ 2 * W }>().0 {
        let (key, value) = pair.split_at(W);
        let key = usize::from_ne_bytes(key.try_into().ok()?);
        let value = usize::from_ne_bytes(value.try_into().ok()?);
        match key {
            0 => return None,
            AT_CLKTCK => return u64::try_from(value).ok().filter(|v| *v > 0),
            _ => {}
        }
    }
    None
}

/// This process's clock tick rate ([`DEFAULT_CLK_TCK`] when `/proc/self/auxv` does not say).
pub fn clk_tck() -> u64 {
    std::fs::read("/proc/self/auxv").ok().and_then(|b| parse_auxv_clk_tck(&b)).unwrap_or(DEFAULT_CLK_TCK)
}

/// Average cores used between two readings of a cumulative tick count `elapsed_secs` apart,
/// rounded to three decimals and at most [`MAX_CORES`]. `None` without a previous reading,
/// when the ticks went backwards, when the interval is under [`MIN_INTERVAL_SECS`] (or not a
/// number), or when the tick rate is zero.
pub fn compute_cpu_cores(prev_ticks: Option<u64>, cur_ticks: u64, elapsed_secs: f64, clk_tck: u64) -> Option<f64> {
    let delta = cur_ticks.checked_sub(prev_ticks?)?;
    if clk_tck == 0 || !elapsed_secs.is_finite() || elapsed_secs < MIN_INTERVAL_SECS {
        return None;
    }
    let cores = delta as f64 / (elapsed_secs * clk_tck as f64);
    if !cores.is_finite() || cores < 0.0 {
        return None;
    }
    Some(((cores * 1000.0).round() / 1000.0).min(MAX_CORES))
}

/// One process of a reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Proc {
    pid: u32,
    cpu: CpuTicks,
}

/// The tick totals over the processes of two readings that can be compared: `(previous,
/// current)`. Each process of `cur` counts from where it was in `prev` (the same id and
/// start time), or from zero when it is not in `prev`. `None` when the first process (this
/// one) is not in both, or a process's time went backwards.
fn interval_ticks(prev: &[Proc], cur: &[Proc]) -> Option<(u64, u64)> {
    let (me, first) = (cur.first()?, prev.first()?);
    if (me.pid, me.cpu.start) != (first.pid, first.cpu.start) {
        return None;
    }
    let (mut before, mut now) = (0u64, 0u64);
    for c in cur {
        if let Some(p) = prev.iter().find(|p| p.pid == c.pid && p.cpu.start == c.cpu.start) {
            if c.cpu.ticks < p.cpu.ticks {
                return None;
            }
            before = before.checked_add(p.cpu.ticks)?;
        }
        now = now.checked_add(c.cpu.ticks)?;
    }
    Some((before, now))
}

/// Takes readings of the sensor's load, each against the previous one.
#[derive(Debug)]
pub struct LoadSampler {
    proc_root: PathBuf,
    clk_tck: u64,
    last: Option<(Instant, Vec<Proc>)>,
}

impl Default for LoadSampler {
    fn default() -> Self {
        Self::new()
    }
}

impl LoadSampler {
    /// A sampler of the real `/proc`, with this process's tick rate.
    pub fn new() -> Self {
        Self::with_root(PathBuf::from("/proc"), clk_tck())
    }

    /// A sampler that reads `<proc_root>/<pid>/status` and `stat` (for tests).
    pub fn with_root(proc_root: PathBuf, clk_tck: u64) -> Self {
        Self { proc_root, clk_tck, last: None }
    }

    /// The tick rate in use.
    pub fn clk_tck(&self) -> u64 {
        self.clk_tck
    }

    /// Read this process and the `helpers` named (other ids than this one's, the first
    /// [`MAX_HELPERS`]) now.
    pub fn sample(&mut self, helpers: &[u32]) -> SelfLoad {
        self.sample_at(Instant::now(), std::process::id(), helpers)
    }

    /// [`LoadSampler::sample`] at `at`, as process `me`.
    pub fn sample_at(&mut self, at: Instant, me: u32, helpers: &[u32]) -> SelfLoad {
        let mut pids = vec![me];
        for &h in helpers {
            if pids.len() > MAX_HELPERS {
                break;
            }
            if !pids.contains(&h) {
                pids.push(h);
            }
        }
        let (mut rss, mut own_rss, mut own_stat) = (0u64, false, true);
        let mut procs = Vec::with_capacity(pids.len());
        for (i, &pid) in pids.iter().enumerate() {
            let dir = self.proc_root.join(pid.to_string());
            if let Some(b) = read(&dir, "status").as_deref().and_then(parse_status_vm_rss_bytes) {
                rss = rss.saturating_add(b);
                own_rss |= i == 0;
            }
            match read(&dir, "stat").as_deref().and_then(parse_proc_stat_cpu_ticks) {
                Some(cpu) => procs.push(Proc { pid, cpu }),
                None => own_stat &= i != 0,
            }
        }
        // Without this process's own figure there is none.
        let rss_bytes = own_rss.then_some(rss);
        if !own_stat {
            // Without this process's own time there is no figure, and no baseline.
            self.last = None;
            return SelfLoad { rss_bytes, cpu_cores: None };
        }
        let cpu_cores = match &self.last {
            Some((prev_at, prev)) => {
                let elapsed = at.saturating_duration_since(*prev_at).as_secs_f64();
                if elapsed < MIN_INTERVAL_SECS {
                    // Too soon to say: the earlier baseline stays for the next reading.
                    return SelfLoad { rss_bytes, cpu_cores: None };
                }
                interval_ticks(prev, &procs)
                    .and_then(|(before, now)| compute_cpu_cores(Some(before), now, elapsed, self.clk_tck))
            }
            None => None,
        };
        self.last = Some((at, procs));
        SelfLoad { rss_bytes, cpu_cores }
    }
}

fn read(dir: &Path, name: &str) -> Option<String> {
    // Linux process names may contain arbitrary bytes. Only the numeric fields matter here.
    let bytes = std::fs::read(dir.join(name)).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn stat_line(pid: u32, comm: &str, utime: u64, stime: u64, start: u64) -> String {
        // pid (comm) state ppid pgrp session tty tpgid flags minflt cminflt majflt cmajflt
        // utime stime cutime cstime priority nice threads itreal starttime vsize rss ...
        format!("{pid} ({comm}) S 1 1 1 0 -1 4194560 100 0 0 0 {utime} {stime} 7 8 20 0 3 0 {start} 1000000 250 18446744073709551615")
    }

    #[test]
    fn vm_rss_is_parsed_in_bytes_and_malformed_text_is_none() {
        let s = "Name:\tspud-agent\nVmPeak:\t  9000 kB\nVmRSS:\t    5120 kB\nThreads:\t3\n";
        assert_eq!(parse_status_vm_rss_bytes(s), Some(5120 * 1024));
        assert_eq!(parse_status_vm_rss_bytes("VmRSS: 0 kB"), Some(0));
        for bad in ["", "Name: x\n", "VmRSS:\t5120\n", "VmRSS:\t5120 MB\n", "VmRSS:\t-1 kB\n", "VmRSS:\tx kB\n", "vmrss: 1 kB"] {
            assert_eq!(parse_status_vm_rss_bytes(bad), None, "{bad:?}");
        }
        assert_eq!(parse_status_vm_rss_bytes(&format!("VmRSS: {} kB", u64::MAX / 1024 + 1)), None, "overflow");
    }

    #[test]
    fn stat_fields_are_counted_from_the_last_parenthesis() {
        let plain = stat_line(42, "spud-agent", 300, 45, 9_000);
        assert_eq!(parse_proc_stat_cpu_ticks(&plain), Some(CpuTicks { ticks: 345, start: 9_000 }));
        // A name with spaces and parentheses of its own, the case a first-`)` split gets wrong.
        let odd = stat_line(42, "(spud) (agent)", 300, 45, 9_000);
        assert_eq!(parse_proc_stat_cpu_ticks(&odd), Some(CpuTicks { ticks: 345, start: 9_000 }));
        let odder = stat_line(42, ") 1 2 3 4 5 6 7 8 9 10 11 12 13 (", 17, 4, 5);
        assert_eq!(parse_proc_stat_cpu_ticks(&odder), Some(CpuTicks { ticks: 21, start: 5 }));
        for bad in [
            String::new(),
            "42 spud-agent S 1".into(),
            "42 )spud( S 1 1 1 0 -1 0 0 0 0 0 1 2 0 0 20 0 1 0 5".into(),
            "x (a) S 1 1 1 0 -1 0 0 0 0 0 1 2 0 0 20 0 1 0 5".into(),
            "42 (a) S 1 1 1 0 -1 0 0 0 0 0 1".into(),
            "42 (a) S 1 1 1 0 -1 0 0 0 0 0 1 2 0 0 20 0 1 0".into(),
            "42 (a) S 1 1 1 0 -1 0 0 0 0 0 -1 2 0 0 20 0 1 0 5".into(),
            stat_line(42, "a", u64::MAX, 1, 5),
        ] {
            assert_eq!(parse_proc_stat_cpu_ticks(&bad), None, "{bad:?}");
        }
    }

    fn auxv(pairs: &[(usize, usize)]) -> Vec<u8> {
        pairs.iter().flat_map(|(k, v)| k.to_ne_bytes().into_iter().chain(v.to_ne_bytes())).collect()
    }

    #[test]
    fn clock_ticks_come_from_at_clktck_and_fall_back_to_100() {
        assert_eq!(parse_auxv_clk_tck(&auxv(&[(33, 7), (6, 4096), (AT_CLKTCK, 250), (0, 0)])), Some(250));
        assert_eq!(parse_auxv_clk_tck(&auxv(&[(6, 4096), (0, 0), (AT_CLKTCK, 250)])), None, "after AT_NULL");
        assert_eq!(parse_auxv_clk_tck(&auxv(&[(6, 4096)])), None, "missing");
        assert_eq!(parse_auxv_clk_tck(&auxv(&[(AT_CLKTCK, 0), (0, 0)])), None, "zero");
        assert_eq!(parse_auxv_clk_tck(&[]), None);
        let full = auxv(&[(6, 4096), (AT_CLKTCK, 250)]);
        let w = std::mem::size_of::<usize>();
        assert_eq!(parse_auxv_clk_tck(&full[..full.len() - 1]), None, "cut short inside the pair");
        assert_eq!(parse_auxv_clk_tck(&full[..3 * w]), None, "cut short after the tag");
        assert_eq!(parse_auxv_clk_tck(&full), Some(250));
        // This process's own: Linux reports USER_HZ, which is 100 on x86_64 and aarch64.
        assert_eq!(clk_tck(), 100);
        assert_eq!(LoadSampler::with_root(PathBuf::from("/nonexistent"), clk_tck()).clk_tck(), 100);
    }

    #[test]
    fn cpu_cores_need_a_baseline_an_interval_and_forward_ticks() {
        assert_eq!(compute_cpu_cores(None, 500, 10.0, 100), None, "first reading");
        assert_eq!(compute_cpu_cores(Some(600), 500, 10.0, 100), None, "backwards");
        assert_eq!(compute_cpu_cores(Some(0), 500, 0.0, 100), None, "no time");
        assert_eq!(compute_cpu_cores(Some(0), 500, 0.099, 100), None, "too short");
        assert_eq!(compute_cpu_cores(Some(0), 500, f64::NAN, 100), None);
        assert_eq!(compute_cpu_cores(Some(0), 500, f64::INFINITY, 100), None);
        assert_eq!(compute_cpu_cores(Some(0), 500, 10.0, 0), None, "no tick rate");
        assert_eq!(compute_cpu_cores(Some(100), 100, 60.0, 100), Some(0.0), "idle");
        assert_eq!(compute_cpu_cores(Some(1_000), 1_250, 60.0, 100), Some(0.042), "2.5 s in a minute");
        assert_eq!(compute_cpu_cores(Some(0), 50, 0.1, 100), Some(5.0), "exactly the shortest interval");
        assert_eq!(compute_cpu_cores(Some(0), 4 * 6_000, 60.0, 100), Some(4.0), "four busy cores");
        assert_eq!(compute_cpu_cores(Some(0), u64::MAX, 0.1, 1), Some(MAX_CORES), "capped");
        assert_eq!(SelfLoad { rss_bytes: None, cpu_cores: Some(0.042) }.cpu_millicores(), Some(42));
        assert_eq!(SelfLoad { rss_bytes: None, cpu_cores: Some(0.0) }.cpu_millicores(), Some(0));
        assert_eq!(SelfLoad { rss_bytes: None, cpu_cores: Some(MAX_CORES) }.cpu_millicores(), Some(4_096_000));
        for bad in [
            None, Some(-0.001), Some(-0.0001), Some(f64::NAN), Some(f64::INFINITY),
            Some(MAX_CORES + 0.0001), Some(MAX_CORES + 1.0),
        ] {
            assert_eq!(SelfLoad { rss_bytes: None, cpu_cores: bad }.cpu_millicores(), None, "{bad:?}");
        }
    }

    struct FakeProc(tempfile::TempDir);
    impl FakeProc {
        fn new() -> Self {
            Self(tempfile::tempdir().unwrap())
        }
        fn set(&self, pid: u32, rss_kb: Option<u64>, ticks: Option<(u64, u64)>) {
            let dir = self.0.path().join(pid.to_string());
            std::fs::create_dir_all(&dir).unwrap();
            let status = rss_kb.map_or("Name:\tx\n".into(), |kb| format!("Name:\tx\nVmRSS:\t{kb} kB\n"));
            std::fs::write(dir.join("status"), status).unwrap();
            match ticks {
                Some((t, start)) => std::fs::write(dir.join("stat"), stat_line(pid, "spud (agent)", t, 0, start)).unwrap(),
                None => {
                    let _ = std::fs::remove_file(dir.join("stat"));
                }
            }
        }
        fn sampler(&self) -> LoadSampler {
            LoadSampler::with_root(self.0.path().to_path_buf(), 100)
        }
    }

    #[test]
    fn non_utf8_process_names_preserve_both_readings() {
        let p = FakeProc::new();
        let now = Instant::now();
        p.set(10, Some(1), Some((100, 5)));
        let mut sampler = p.sampler();
        sampler.sample_at(now, 10, &[]);
        let dir = p.0.path().join("10");
        std::fs::write(dir.join("status"), b"Name:\t\xff\nVmRSS:\t512 kB\n").unwrap();
        let mut stat = stat_line(10, "x", 125, 0, 5).into_bytes();
        stat[4] = 0xff;
        std::fs::write(dir.join("stat"), stat).unwrap();
        assert_eq!(
            sampler.sample_at(now + Duration::from_secs(1), 10, &[]),
            SelfLoad { rss_bytes: Some(512 * 1024), cpu_cores: Some(0.25) }
        );
    }

    #[test]
    fn readings_follow_this_process_and_its_named_helpers_only() {
        let p = FakeProc::new();
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_millis(s);
        p.set(10, Some(8_000), Some((1_000, 5)));
        p.set(20, Some(2_000), Some((300, 50)));
        p.set(30, Some(99_999), Some((9_999, 60)));
        let mut s = p.sampler();
        // First reading: memory of this process and the helper named, never of process 30.
        let first = s.sample_at(at(0), 10, &[20, 10]);
        assert_eq!(first, SelfLoad { rss_bytes: Some(10_000 * 1024), cpu_cores: None });
        // A minute later: 3 s of this process and 1.2 s of the helper in 60 s.
        p.set(10, Some(8_100), Some((1_300, 5)));
        p.set(20, Some(2_000), Some((420, 50)));
        let normal = s.sample_at(at(60_000), 10, &[20]);
        assert_eq!(normal, SelfLoad { rss_bytes: Some(10_100 * 1024), cpu_cores: Some(0.07) });
        assert_eq!(normal.cpu_millicores(), Some(70));
        // Too soon after: no processor figure, and the baseline stays.
        assert_eq!(s.sample_at(at(60_050), 10, &[20]).cpu_cores, None);
        // Heavy: 2 cores of this process over 10 s; the helper was replaced by a new one
        // with the same id (a later start time), all of whose 1 s counts.
        p.set(10, Some(8_100), Some((3_300, 5)));
        p.set(20, Some(1_000), Some((100, 900)));
        let heavy = s.sample_at(at(70_000), 10, &[20]);
        assert_eq!(heavy, SelfLoad { rss_bytes: Some(9_100 * 1024), cpu_cores: Some(2.1) });
        // The helper gone (no files): this process alone.
        std::fs::remove_dir_all(p.0.path().join("20")).unwrap();
        p.set(10, Some(8_000), Some((3_400, 5)));
        assert_eq!(s.sample_at(at(80_000), 10, &[20]), SelfLoad { rss_bytes: Some(8_000 * 1024), cpu_cores: Some(0.1) });
    }

    #[test]
    fn backwards_or_unreadable_time_gives_no_figure_rather_than_a_wrong_one() {
        let p = FakeProc::new();
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        p.set(10, Some(4_000), Some((1_000, 5)));
        let mut s = p.sampler();
        assert_eq!(s.sample_at(at(0), 10, &[]).cpu_cores, None);
        // This process's time went backwards: none, and that reading becomes the baseline.
        p.set(10, Some(4_000), Some((900, 5)));
        assert_eq!(s.sample_at(at(60), 10, &[]).cpu_cores, None);
        p.set(10, Some(4_000), Some((1_500, 5)));
        assert_eq!(s.sample_at(at(120), 10, &[]).cpu_cores, Some(0.1));
        // A helper's time going backwards under the same start: none, even though the total
        // of the two still went forward.
        p.set(20, Some(1_000), Some((500, 7)));
        s.sample_at(at(180), 10, &[20]);
        p.set(10, Some(4_000), Some((1_800, 5)));
        p.set(20, Some(1_000), Some((400, 7)));
        assert_eq!(s.sample_at(at(240), 10, &[20]).cpu_cores, None);
        // This process's stat unreadable: no figure, no baseline, memory still read.
        p.set(10, Some(4_000), None);
        assert_eq!(s.sample_at(at(300), 10, &[]), SelfLoad { rss_bytes: Some(4_000 * 1024), cpu_cores: None });
        p.set(10, Some(4_000), Some((2_000, 5)));
        assert_eq!(s.sample_at(at(360), 10, &[]).cpu_cores, None, "a new first reading");
        assert_eq!(s.sample_at(at(420), 10, &[]).cpu_cores, Some(0.0));
        // This process's memory unreadable: no memory figure even with a helper's.
        p.set(10, None, Some((2_000, 5)));
        assert_eq!(s.sample_at(at(480), 10, &[20]).rss_bytes, None);
        // Nothing at all.
        assert_eq!(p.sampler().sample_at(at(0), 77, &[]), SelfLoad::default());
    }

    #[test]
    fn at_most_sixteen_helpers_are_read() {
        let p = FakeProc::new();
        p.set(1, Some(1), Some((0, 0)));
        for pid in 2..40 {
            p.set(pid, Some(1), Some((0, 0)));
        }
        let helpers: Vec<u32> = (2..40).collect();
        let r = p.sampler().sample_at(Instant::now(), 1, &helpers);
        assert_eq!(r.rss_bytes, Some((1 + MAX_HELPERS as u64) * 1024));
    }

    #[test]
    fn this_process_reads_plausibly_from_the_real_proc() {
        let mut s = LoadSampler::new();
        let first = s.sample(&[]);
        let rss = first.rss_bytes.unwrap();
        assert!(rss > 100_000 && rss.is_multiple_of(1024), "{rss}");
        assert_eq!(first.cpu_cores, None);
        let own = std::fs::read_to_string("/proc/self/stat").unwrap();
        assert!(parse_proc_stat_cpu_ticks(&own).is_some(), "{own}");
        // Some work, then a reading at least the shortest interval later has a figure.
        let until = Instant::now() + Duration::from_millis(150);
        let mut spin = 0u64;
        while Instant::now() < until {
            spin = spin.wrapping_add(1);
        }
        assert!(spin > 0);
        let second = s.sample(&[]);
        let cores = second.cpu_cores.unwrap();
        assert!(cores.is_finite() && (0.0..=MAX_CORES).contains(&cores), "{cores}");
    }
}
