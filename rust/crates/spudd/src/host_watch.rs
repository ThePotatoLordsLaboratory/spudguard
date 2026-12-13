//! The host under the manager: free space of the file systems its state and its backups live on,
//! and whether a backup is running. Read-only and bounded; nothing here changes a decision.
//!
//! **Where the backups are.** The manager learns its backup destination from the site file's
//! declared jobs: a `[[freshness.job]]` whose file is the backup's marker, `last-backup.json`
//! ([`crate::live_backup::LAST_BACKUP_FILE`]), names the destination it lives in. Declaring that
//! job is also what makes a backup that stopped running visible. Without it, only the state's file
//! system is watched and nothing is known about backups (as before).
//!
//! **Is a backup running.** `spudd backup-live` holds an exclusive lock on the destination's
//! `backup.lock` while it runs. The manager never takes that lock (a backup starting while it held
//! one would give up as busy); it reads the kernel's list of locks, `/proc/locks` (at most
//! [`MAX_LOCKS_BYTES`]), for a lock on that file. A backup that finished is seen by the marker's
//! change time. Both go into health as `backup` ([`HostWatch::backup_health`]).
//!
//! **Free space.** At most every [`DISK_CHECK_SECONDS`], one background thread runs `df` (the
//! program at [`DF`], fixed arguments, no shell, no environment, its output bounded and the run
//! stopped after [`DF_SECONDS`]) once per watched file system, and the upkeep that follows takes
//! the result. The loop never waits for it. Health shows each place's free bytes, size and state:
//! `ok`, `warning` (under [`WARN_FREE_PERCENT`] free), `low` (under [`LOW_FREE_PERCENT`]) or
//! `unknown`. The day log keeps the least free each day; the brief says it under the warning mark;
//! the stall checker sends a message when a place is `low` on two checks in a row.
use serde_json::{Value as Json, json};
use std::{
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// Seconds between two looks at free space.
pub const DISK_CHECK_SECONDS: f64 = 600.0;
/// Free space under which a file system is a warning, and low (percent of its size).
pub const WARN_FREE_PERCENT: f64 = 15.0;
pub const LOW_FREE_PERCENT: f64 = 5.0;
/// A backup that finished at most this long ago has "just finished".
pub const BACKUP_SETTLE_SECONDS: u64 = 900;
/// The program that reports a file system's size and free space.
pub const DF: &str = "/usr/bin/df";
/// Longest one run of [`DF`] may take.
pub const DF_SECONDS: u64 = 10;
/// Largest `/proc/locks` read.
pub const MAX_LOCKS_BYTES: u64 = 256 * 1024;
const MAX_DF_BYTES: u64 = 4096;
const LOCK_FILE: &str = "backup.lock";

/// One file system as `df` last saw it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Space {
    pub free_bytes: u64,
    pub size_bytes: u64,
}

impl Space {
    pub fn free_percent(&self) -> f64 {
        if self.size_bytes == 0 { 0.0 } else { self.free_bytes as f64 * 100.0 / self.size_bytes as f64 }
    }
    pub fn state(&self) -> &'static str {
        let free = self.free_percent();
        if free < LOW_FREE_PERCENT {
            "low"
        } else if free < WARN_FREE_PERCENT {
            "warning"
        } else {
            "ok"
        }
    }
}

type Looked = Vec<(&'static str, Result<Space, &'static str>)>;

/// What the live loop keeps.
pub struct HostWatch {
    places: Vec<(&'static str, PathBuf)>,
    backups: Option<PathBuf>,
    df: PathBuf,
    job: Option<std::thread::JoinHandle<Looked>>,
    next_at: f64,
    last: Looked,
    checked_at: Option<f64>,
    failures: u64,
}

/// The backup destination a declared job names: the folder of a job's file named
/// `last-backup.json`.
pub fn backup_destination(jobs: &[crate::freshness::Job]) -> Option<PathBuf> {
    jobs.iter()
        .find(|j| j.path.file_name().is_some_and(|n| n == crate::live_backup::LAST_BACKUP_FILE))
        .and_then(|j| j.path.parent().map(Path::to_path_buf))
}

/// The size and free space in one `df -P -B1` output: the first line after the header with three
/// whole numbers and a percentage in a row (size, used, available, capacity).
pub fn parse_df(output: &[u8]) -> Option<Space> {
    let text = std::str::from_utf8(output).ok()?;
    let line = text.lines().nth(1)?;
    let words: Vec<&str> = line.split_whitespace().collect();
    let number = |w: &str| w.parse::<u64>().ok();
    for at in 0..words.len() {
        let window = words.get(at..at + 4)?;
        if let [size, used, avail, cap] = window
            && let (Some(size), Some(_), Some(avail)) = (number(size), number(used), number(avail))
            && cap.strip_suffix('%').is_some_and(|c| c.parse::<u64>().is_ok() || c == "-")
        {
            return Some(Space { free_bytes: avail.min(size), size_bytes: size });
        }
    }
    None
}

/// One run of `df` for `path`, bounded in time and output.
fn run_df(df: &Path, path: &Path) -> Result<Space, &'static str> {
    let mut child = Command::new(df)
        .arg("-P")
        .arg("-B1")
        .arg("--")
        .arg(path)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "disk_check_start")?;
    let deadline = Instant::now() + Duration::from_secs(DF_SECONDS);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("disk_check_timeout");
            }
        }
    };
    let mut out = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        stdout.take(MAX_DF_BYTES).read_to_end(&mut out).map_err(|_| "disk_check_output")?;
    }
    if !status.success() {
        return Err("disk_check_failed");
    }
    parse_df(&out).ok_or("disk_check_output")
}

/// Linux's major and minor numbers of a device number.
fn major_minor(dev: u64) -> (u64, u64) {
    (((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff), (dev & 0xff) | ((dev >> 12) & !0xff))
}

/// Whether `/proc/locks` (its text) holds a lock on the file with device `dev` and inode `ino`.
pub fn locked_in(locks: &str, dev: u64, ino: u64) -> bool {
    let (major, minor) = major_minor(dev);
    locks.lines().any(|line| {
        // `1: FLOCK  ADVISORY  WRITE 1234 fd:01:5678 0 EOF`; a waiter's line starts with `->`.
        if line.contains("->") {
            return false;
        }
        line.split_whitespace().any(|w| {
            let mut parts = w.split(':');
            let (Some(a), Some(b), Some(c), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
                return false;
            };
            u64::from_str_radix(a, 16).ok() == Some(major)
                && u64::from_str_radix(b, 16).ok() == Some(minor)
                && c.parse::<u64>().ok() == Some(ino)
        })
    })
}

/// Whether a backup holds its destination's lock now. `None` when it cannot be told.
fn backup_running(dir: &Path) -> Option<bool> {
    let meta = std::fs::symlink_metadata(dir.join(LOCK_FILE)).ok().filter(std::fs::Metadata::is_file);
    let Some(meta) = meta else {
        // No lock file: no backup has ever run there, so none runs now.
        return std::fs::symlink_metadata(dir).ok().map(|_| false);
    };
    let mut text = String::new();
    std::fs::File::open("/proc/locks").ok()?.take(MAX_LOCKS_BYTES).read_to_string(&mut text).ok()?;
    Some(locked_in(&text, meta.dev(), meta.ino()))
}

impl HostWatch {
    /// Watch the state directory and, when a declared job names it, the backup destination.
    pub fn new(state: &Path, jobs: &[crate::freshness::Job]) -> Self {
        let backups = backup_destination(jobs);
        let mut places = vec![("state", state.to_path_buf())];
        if let Some(dir) = &backups {
            places.push(("backups", dir.clone()));
        }
        HostWatch { places, backups, df: PathBuf::from(DF), job: None, next_at: 0.0, last: Vec::new(), checked_at: None, failures: 0 }
    }

    /// For tests: the program run instead of [`DF`].
    #[doc(hidden)]
    pub fn with_df(mut self, df: &Path) -> Self {
        self.df = df.to_path_buf();
        self
    }

    /// Once per upkeep: take a finished look, start the next when it is due. Never waits.
    pub fn tick(&mut self, now: f64) {
        if self.job.as_ref().is_some_and(std::thread::JoinHandle::is_finished)
            && let Some(job) = self.job.take()
        {
            match job.join() {
                Ok(looked) => {
                    self.failures = self.failures.saturating_add(looked.iter().filter(|(_, r)| r.is_err()).count() as u64);
                    self.last = looked;
                    self.checked_at = Some(now);
                }
                Err(_) => self.failures = self.failures.saturating_add(1),
            }
        }
        if self.job.is_some() || now < self.next_at {
            return;
        }
        self.next_at = now + DISK_CHECK_SECONDS;
        let (places, df) = (self.places.clone(), self.df.clone());
        let spawned = std::thread::Builder::new()
            .name("spudd-disk".into())
            .spawn(move || places.iter().map(|(name, path)| (*name, run_df(&df, path))).collect::<Looked>());
        match spawned {
            Ok(handle) => self.job = Some(handle),
            Err(_) => self.failures = self.failures.saturating_add(1),
        }
    }

    /// Wait for a look that is running (for tests and close).
    pub fn finish(&mut self, now: f64) {
        if let Some(job) = self.job.take()
            && let Ok(looked) = job.join()
        {
            self.last = looked;
            self.checked_at = Some(now);
        }
    }

    /// The `disk` object of the health record, once a look has finished: when it was, the places
    /// under the warning mark or not known (a place with room enough is left out, so the record
    /// stays small: a site with many sensors fills it close to what the checker reads), and the
    /// looks that failed. The marks are [`WARN_FREE_PERCENT`] and [`LOW_FREE_PERCENT`].
    pub fn disk_health(&self) -> Option<Json> {
        let checked_at = self.checked_at?;
        let mut places = serde_json::Map::new();
        for (name, result) in &self.last {
            let entry = match result {
                Ok(space) if space.state() == "ok" => continue,
                Ok(space) => json!({
                    "free_bytes": space.free_bytes,
                    "size_bytes": space.size_bytes,
                    "free_percent": (space.free_percent() * 10.0).floor() / 10.0,
                    "state": space.state(),
                }),
                Err(code) => json!({"state": "unknown", "error": code}),
            };
            places.insert((*name).to_owned(), entry);
        }
        Some(json!({"checked_at": checked_at, "places": places, "failures": self.failures}))
    }

    /// The `backup` object of the health record: whether a backup holds its destination's lock now,
    /// and how long ago the last one finished (its marker changed). `None` (no member) when no
    /// destination is known.
    pub fn backup_health(&self, now: f64) -> Option<Json> {
        let dir = self.backups.as_ref()?;
        let finished = std::fs::symlink_metadata(dir.join(crate::live_backup::LAST_BACKUP_FILE))
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            // A marker dated ahead of now counts by how far ahead it is: not as just finished.
            .map(|d| (now - d.as_secs_f64()).abs().floor() as u64);
        Some(json!({"known": true, "running": backup_running(dir), "finished_seconds_ago": finished}))
    }
}

/// Whether a health record says a backup is running or has just finished.
pub fn backup_busy(health: &Json) -> bool {
    let backup = &health["backup"];
    backup["running"] == true || backup["finished_seconds_ago"].as_u64().is_some_and(|s| s <= BACKUP_SETTLE_SECONDS)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn df_output_is_read_by_its_numbers_whatever_the_names() {
        let out = b"Filesystem     1-blocks      Used Available Capacity Mounted on\n/dev/vda1 16000000000 14000000000 2000000000 88% /var/lib\n";
        assert_eq!(parse_df(out), Some(Space { free_bytes: 2_000_000_000, size_bytes: 16_000_000_000 }));
        let spaced = b"Filesystem 1-blocks Used Available Capacity Mounted on\nmy disk 1000 990 10 99% /mnt/a b\n";
        let space = parse_df(spaced).unwrap();
        assert_eq!((space.free_bytes, space.state()), (10, "low"));
        assert_eq!(Space { free_bytes: 120, size_bytes: 1000 }.state(), "warning");
        assert_eq!(Space { free_bytes: 500, size_bytes: 1000 }.state(), "ok");
        for bad in [&b""[..], b"header only\n", b"h\nnot numbers at all\n", b"h\n/dev/x 10 a 5 50% /\n"] {
            assert_eq!(parse_df(bad), None);
        }
    }

    #[test]
    fn a_lock_is_found_by_device_and_inode_and_a_waiter_is_not_a_holder() {
        let dev = (253u64 << 8) | 1; // 253:1 in Linux's old encoding (fd:01)
        let locks = "1: POSIX  ADVISORY  WRITE 99 08:02:1234 0 EOF\n2: FLOCK  ADVISORY  WRITE 4321 fd:01:5678 0 EOF\n";
        assert!(locked_in(locks, dev, 5678));
        assert!(!locked_in(locks, dev, 1234));
        assert!(!locked_in("2: -> FLOCK  ADVISORY  WRITE 4321 fd:01:5678 0 EOF\n", dev, 5678));
        assert!(!locked_in("", dev, 5678));
    }

    #[test]
    fn the_backup_destination_is_the_folder_of_the_declared_marker_job() {
        let job = |path: &str| crate::freshness::Job { name: "backup".into(), path: path.into(), period_seconds: 86_400, grace_seconds: None };
        assert_eq!(backup_destination(&[job("/srv/other/receipt.json")]), None);
        assert_eq!(
            backup_destination(&[job("/srv/other/receipt.json"), job("/srv/backup/live/last-backup.json")]),
            Some(PathBuf::from("/srv/backup/live"))
        );
    }

    #[test]
    fn a_backup_marker_dated_ahead_of_now_is_not_just_finished() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join(crate::live_backup::LAST_BACKUP_FILE);
        let file = std::fs::File::create(&marker).unwrap();
        let now = 1_800_000_000.0;
        let jobs = [crate::freshness::Job { name: "backup".into(), path: marker, period_seconds: 86_400, grace_seconds: None }];
        let watch = HostWatch::new(dir.path(), &jobs);
        for (ahead, busy) in [(-5.0, true), (5.0, true), (-86_400.0, false), (86_400.0, false)] {
            file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs_f64(now + ahead)).unwrap();
            assert_eq!(backup_busy(&serde_json::json!({"backup": watch.backup_health(now)})), busy, "{ahead}");
        }
    }

    #[test]
    fn free_space_is_read_in_the_background_and_a_failure_is_a_state_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut watch = HostWatch::new(dir.path(), &[]);
        if !Path::new(DF).exists() {
            return;
        }
        watch.tick(1000.0);
        watch.finish(1000.0);
        let health = watch.disk_health().unwrap();
        assert_eq!(health["checked_at"], 1000.0);
        // A place with room enough is left out; one under the warning mark is shown.
        let state = &health["places"]["state"];
        assert!(state.is_null() || ["warning", "low"].contains(&state["state"].as_str().unwrap()), "{health}");
        // Not again before its time.
        watch.tick(1100.0);
        assert!(watch.job.is_none());
        // A program that is not there: the place's state is unknown, counted, never an error.
        let mut broken = HostWatch::new(dir.path(), &[]).with_df(Path::new("/nonexistent/df"));
        broken.tick(0.0);
        broken.finish(0.0);
        assert_eq!(broken.disk_health().unwrap()["places"]["state"]["state"], "unknown");
        assert_eq!(broken.backup_health(0.0), None);
        assert_eq!(HostWatch::new(dir.path(), &[]).disk_health(), None, "nothing before the first look");
    }
}
