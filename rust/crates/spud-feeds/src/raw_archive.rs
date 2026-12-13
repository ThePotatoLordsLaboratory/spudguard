//! Owner-only retention for live datagrams from the configured gateway sources.
//! All filesystem work, including expiry when no messages arrive, belongs to
//! the archive writer thread.

use crate::claims::DirIdentity;
use crate::output::OutputCounts;
use crate::sidecar::Sink;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const DIRECTORY: &str = "gateway-raw";
pub(crate) const QUEUE_LINES: usize = 128;
const MIB: u64 = 1024 * 1024;
const MAX_SEGMENT_BYTES: u64 = 16 * MIB;
const MAX_SEGMENTS: usize = 1024;
const DAY: u64 = 24 * 60 * 60;

fn default_max_bytes() -> u64 {
    512 * MIB
}

fn default_max_age_days() -> u32 {
    30
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawArchiveConfig {
    #[serde(default = "default_max_bytes")]
    pub max_bytes: u64,
    #[serde(default = "default_max_age_days")]
    pub max_age_days: u32,
    #[serde(default = "default_max_bytes")]
    pub ceiling_bytes: u64,
}

impl RawArchiveConfig {
    pub fn max_retained_bytes(&self) -> u64 {
        self.max_bytes.min(MAX_SEGMENT_BYTES * MAX_SEGMENTS as u64)
    }

    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if !(MIB..=16 * 1024 * MIB).contains(&self.max_bytes) || !(1..=365).contains(&self.max_age_days) {
            return Err("config_raw_archive_limit_out_of_range");
        }
        if self.max_retained_bytes() > self.ceiling_bytes {
            return Err("config_raw_archive_ceiling_exceeded");
        }
        Ok(())
    }
}

/// The archive needs a provisioned filesystem of its own. Check every required
/// pathname, including its nearest existing parent for files yet to be created.
pub(crate) fn check_storage<'a>(
    path: &Path,
    required: impl Iterator<Item = &'a Path>,
) -> Result<DirIdentity, &'static str> {
    let meta = fs::symlink_metadata(path).map_err(|_| "config_raw_archive_directory_unavailable")?;
    if !meta.is_dir() || meta.mode() & 0o7777 != 0o700 || meta.uid() != spud_store::fs::current_uid() {
        return Err("raw_archive_directory_unsafe");
    }
    for other in required {
        let resolved = crate::claims::resolve(other);
        let device = if let Ok(m) = fs::metadata(other) {
            m.dev()
        } else {
            resolved.ancestors().skip(1).find_map(|parent| fs::metadata(parent).ok())
                .ok_or("config_raw_archive_required_filesystem_unknown")?.dev()
        };
        if device == meta.dev() {
            return Err("config_raw_archive_shared_filesystem");
        }
    }
    Ok(DirIdentity::of(&meta))
}

#[derive(Serialize)]
struct RawLine {
    received_at: String,
    source_ip: IpAddr,
    raw_b64: String,
    truncated: bool,
}

pub(crate) fn encode(received_at: String, peer: IpAddr, data: &[u8]) -> Vec<u8> {
    let len = data.len().min(crate::unifi::MAX_RAW_BYTES);
    let row = RawLine {
        received_at,
        source_ip: peer,
        raw_b64: base64::engine::general_purpose::STANDARD.encode(data.get(..len).unwrap_or_default()),
        truncated: len < data.len(),
    };
    // RawLine has only infallibly serializable fields.
    let mut line = serde_json::to_vec(&row).unwrap_or_default();
    line.push(b'\n');
    line
}

/// Largest wall-clock step back that retires nothing: a segment started further ahead than this
/// is retired.
const CLOCK_STEP_SECS: u64 = 3600;

#[derive(Clone, Copy)]
struct Segment {
    id: u64,
    started: u64,
    bytes: u64,
}

impl Segment {
    fn name(self) -> String {
        format!("gateway-{:020}-{:020}.jsonl", self.id, self.started)
    }

    fn from_entry(entry: fs::DirEntry) -> Result<Self, &'static str> {
        let name = entry.file_name();
        let (id, started) = name.to_str()
            .and_then(|n| n.strip_prefix("gateway-")?.strip_suffix(".jsonl")?.split_once('-'))
            .ok_or("raw_archive_file_unsafe")?;
        let path = entry.path();
        let meta = spud_store::fs::check_private_file(&path, spud_store::fs::ModeRule::ExactlyOwnerRw)
            .map_err(|_| "raw_archive_file_unsafe")?;
        let segment = Self {
            id: id.parse().map_err(|_| "raw_archive_file_unsafe")?,
            started: started.parse().map_err(|_| "raw_archive_file_unsafe")?,
            bytes: meta.len(),
        };
        if name != std::ffi::OsStr::new(&segment.name()) {
            return Err("raw_archive_file_unsafe");
        }
        Ok(segment)
    }
}

pub(crate) struct Archive {
    dir: File,
    published_dir: PathBuf,
    dir_identity: DirIdentity,
    segments: VecDeque<Segment>,
    active: Option<File>,
    max_bytes: u64,
    max_age: u64,
    next_id: u64,
    total_bytes: u64,
    counts: OutputCounts,
    dirty: bool,
    dir_dirty: bool,
}

fn unix_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

impl Archive {
    pub(crate) fn open(path: &Path, identity: DirIdentity, cfg: &RawArchiveConfig) -> Result<Self, &'static str> {
        Self::open_at(path, cfg.max_retained_bytes(), u64::from(cfg.max_age_days) * DAY, unix_secs(), Some(identity))
    }

    fn open_at(
        path: &Path,
        max_bytes: u64,
        max_age: u64,
        now: u64,
        expected: Option<DirIdentity>,
    ) -> Result<Self, &'static str> {
        let dir = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(path).map_err(|_| "raw_archive_open_failed")?;
        let meta = dir.metadata().map_err(|_| "raw_archive_open_failed")?;
        if meta.mode() & 0o7777 != 0o700 || meta.uid() != spud_store::fs::current_uid() {
            return Err("raw_archive_directory_unsafe");
        }
        let dir_identity = DirIdentity::of(&meta);
        if expected.is_some_and(|identity| identity != dir_identity) {
            return Err("raw_archive_directory_lost");
        }
        dir.try_lock().map_err(|_| "raw_archive_already_open")?;
        let mut segments = Vec::new();
        for entry in fs::read_dir(Self::descriptor_path(&dir)).map_err(|_| "raw_archive_open_failed")? {
            if segments.len() >= MAX_SEGMENTS {
                return Err("raw_archive_file_count");
            }
            segments.push(Segment::from_entry(entry.map_err(|_| "raw_archive_open_failed")?)?);
        }
        segments.sort_unstable_by_key(|s| s.id);
        if segments.iter().zip(segments.iter().skip(1)).any(|(a, b)| a.id == b.id || a.started > b.started) {
            return Err("raw_archive_file_unsafe");
        }
        let next_id = segments.last().map_or(Some(1), |s| s.id.checked_add(1)).ok_or("raw_archive_id_exhausted")?;
        let total_bytes = segments.iter().map(|s| s.bytes).try_fold(0u64, u64::checked_add).ok_or("raw_archive_file_unsafe")?;
        let mut archive = Self {
            dir, published_dir: path.to_owned(), dir_identity, segments: segments.into(), active: None, max_bytes, max_age, next_id, total_bytes,
            counts: OutputCounts { bytes_current: total_bytes, ..Default::default() },
            dirty: false, dir_dirty: false,
        };
        archive.verify_names()?;
        archive.prune(now, 0, false)?;
        if let Some(last) = archive.segments.back().copied() {
            let path = archive.path(last);
            if crate::output::repair_tail(&path)? {
                archive.counts.unfinished_tail_removed += 1;
                let bytes = fs::metadata(path).map_err(|_| "raw_archive_open_failed")?.len();
                archive.total_bytes -= last.bytes - bytes;
                archive.counts.bytes_current = archive.total_bytes;
                if let Some(last) = archive.segments.back_mut() {
                    last.bytes = bytes;
                }
            }
        }
        archive.sync()?;
        Ok(archive)
    }

    fn descriptor_path(dir: &File) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
    }

    fn path(&self, segment: Segment) -> PathBuf {
        Self::descriptor_path(&self.dir).join(segment.name())
    }

    fn verify_names(&self) -> Result<(), &'static str> {
        if !fs::symlink_metadata(&self.published_dir)
            .is_ok_and(|meta| meta.is_dir() && DirIdentity::of(&meta) == self.dir_identity)
        {
            return Err("raw_archive_directory_lost");
        }
        if let Some(file) = &self.active {
            let segment = self.segments.back().ok_or("raw_archive_segment_lost")?;
            let live = file.metadata().map_err(|_| "raw_archive_segment_lost")?;
            if live.nlink() != 1 || !fs::symlink_metadata(self.path(*segment))
                .is_ok_and(|meta| meta.is_file() && DirIdentity::of(&meta) == DirIdentity::of(&live))
            {
                return Err("raw_archive_segment_lost");
            }
        }
        Ok(())
    }

    fn prune(&mut self, now: u64, incoming: u64, rotate: bool) -> Result<(), &'static str> {
        // A segment timestamp far in the future indicates wall-clock rollback. Retire that segment
        // conservatively since its age can no longer be established. Start times never decrease,
        // so these are the last ones, and the ones before them keep their known ages. They go
        // first: the room they took never costs an older segment. A small step back (time
        // synchronisation) leaves every age known to within the step, so nothing is retired.
        let latest = now.saturating_add(CLOCK_STEP_SECS);
        while let Some(back) = self.segments.back().copied().filter(|s| s.started > latest) {
            self.remove_file(back)?;
            self.segments.pop_back();
        }
        while let Some(front) = self.segments.front().copied() {
            let expired = now.saturating_sub(front.started) >= self.max_age;
            if !expired && self.total_bytes <= self.max_bytes.saturating_sub(incoming) && !(rotate && self.segments.len() >= MAX_SEGMENTS) {
                break;
            }
            self.remove_file(front)?;
            self.segments.pop_front();
        }
        Ok(())
    }

    /// Remove a segment's file (closing it first when it is the active one, which is always the
    /// last). The caller then drops its entry.
    fn remove_file(&mut self, segment: Segment) -> Result<(), &'static str> {
        if self.active.is_some() && self.segments.back().is_some_and(|s| s.id == segment.id) {
            self.sync()?;
            self.active = None;
        }
        fs::remove_file(self.path(segment)).map_err(|_| "raw_archive_prune_failed")?;
        self.total_bytes -= segment.bytes;
        self.counts.bytes_current = self.total_bytes;
        self.dir_dirty = true;
        Ok(())
    }

    fn append_at(&mut self, line: &[u8], now: u64) -> Result<(), &'static str> {
        self.verify_names()?;
        let len = line.len() as u64;
        let segment_max = MAX_SEGMENT_BYTES.min(self.max_bytes);
        if len > segment_max {
            return Err("raw_archive_line_too_large");
        }
        self.prune(now, 0, false)?;
        let rotate = self.active.is_none()
            || self.segments.back().is_none_or(|s| s.bytes > segment_max - len);
        if rotate {
            self.sync()?;
            self.active = None;
        }
        self.prune(now, len, rotate)?;
        if self.active.is_none() {
            let id = self.next_id;
            self.next_id = id.checked_add(1).ok_or("raw_archive_id_exhausted")?;
            // Never earlier than the segment before it (the clock may have stepped back a little).
            let started = self.segments.back().map_or(now, |s| s.started.max(now));
            let segment = Segment { id, started, bytes: 0 };
            let file = OpenOptions::new().append(true).create_new(true).mode(0o600)
                .open(self.path(segment)).map_err(|_| "raw_archive_open_failed")?;
            // Set the exact mode even with an unusually restrictive umask.
            file.set_permissions(fs::Permissions::from_mode(0o600)).map_err(|_| "raw_archive_file_unsafe")?;
            self.active = Some(file);
            self.segments.push_back(segment);
            self.dir_dirty = true;
            self.counts.rotations += u64::from(id > 1);
        }
        let (Some(file), Some(segment)) = (self.active.as_mut(), self.segments.back_mut()) else {
            return Err("raw_archive_write_failed");
        };
        file.write_all(line).map_err(|_| "raw_archive_write_failed")?;
        self.dirty = true;
        segment.bytes += len;
        self.total_bytes += len;
        self.counts.lines += 1;
        self.counts.bytes_current = self.total_bytes;
        Ok(())
    }
}

impl Sink for Archive {
    fn append(&mut self, line: &[u8]) -> Result<(), &'static str> {
        self.append_at(line, unix_secs())
    }

    fn sync(&mut self) -> Result<(), &'static str> {
        self.verify_names()?;
        if self.dirty && let Some(file) = &self.active {
            file.sync_data().map_err(|_| "raw_archive_sync_failed")?;
        }
        if self.dir_dirty {
            self.dir.sync_all().map_err(|_| "raw_archive_dir_sync_failed")?;
        }
        self.verify_names()?;
        self.counts.syncs += u64::from(self.dirty);
        self.dirty = false;
        self.dir_dirty = false;
        Ok(())
    }

    fn counts(&self) -> OutputCounts {
        self.counts
    }

    fn maintain(&mut self) -> Result<(), &'static str> {
        self.verify_names()?;
        self.prune(unix_secs(), 0, false)?;
        self.sync()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn directory() -> tempfile::TempDir {
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        temp
    }

    #[test]
    fn round4_archive_cannot_confirm_an_unlinked_active_segment() {
        let root = directory();
        let mut archive = Archive::open_at(root.path(), 1024, 30, 100, None).unwrap();
        archive.append_at(b"first\n", 100).unwrap();
        archive.sync().unwrap();
        archive.append_at(b"second\n", 101).unwrap();
        fs::remove_file(archive.path(*archive.segments.back().unwrap())).unwrap();
        assert_eq!(archive.sync(), Err("raw_archive_segment_lost"));
        assert_eq!(archive.counts().syncs, 1);
    }

    #[test]
    fn round4_archive_latches_off_after_unlink_and_keeps_the_last_confirmed_count() {
        let root = directory();
        let dir = root.path().to_owned();
        let id = DirIdentity::of(&fs::metadata(&dir).unwrap());
        let cfg = serde_json::from_str("{}").unwrap();
        let mut output = crate::sidecar::Sidecar::start_archive(DIRECTORY, QUEUE_LINES, MAX_SEGMENT_BYTES,
            Box::new(move || Archive::open(&dir, id, &cfg).map(|a| Box::new(a) as Box<dyn Sink>)));
        let wait = std::time::Duration::from_secs(3);
        assert!(output.offer(b"first\n".to_vec()));
        assert!(output.settle(wait));
        assert_eq!(output.health().synced, 1);

        fs::remove_file(fs::read_dir(root.path()).unwrap().next().unwrap().unwrap().path()).unwrap();
        let _ = output.offer(b"second\n".to_vec());
        output.finish(wait);
        let h = output.health();
        assert_eq!((h.state, h.last_error, h.synced), ("off", Some("raw_archive_segment_lost"), 1));
        assert_eq!(h.dropped_write_failed + h.refused_unavailable, 1);
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
    }

    #[test]
    fn raw_archive_defaults_and_truncation_keep_exact_message_bytes() {
        let cfg: RawArchiveConfig = serde_json::from_str("{}").unwrap();
        assert_eq!((cfg.max_bytes, cfg.max_age_days), (512 * MIB, 30));
        let mut data = vec![0xff; crate::unifi::MAX_RAW_BYTES + 1];
        data[1] = b'\n';
        let line = encode("2026-01-01T00:00:00Z".into(), "192.0.2.10".parse().unwrap(), &data);
        assert_eq!(line.iter().filter(|&&b| b == b'\n').count(), 1);
        let row: serde_json::Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(row["received_at"], "2026-01-01T00:00:00Z");
        assert_eq!(row["source_ip"], "192.0.2.10");
        assert_eq!(row["truncated"], true);
        assert_eq!(crate::record::decode_raw(row["raw_b64"].as_str().unwrap()).unwrap(), data[..crate::unifi::MAX_RAW_BYTES]);
    }

    #[test]
    fn raw_archive_retires_the_oldest_files_before_exceeding_budget_and_expires_after_reopen() {
        let root = directory();
        let mut a = Archive::open_at(root.path(), 14, 30, 100, None).unwrap();
        a.append_at(b"abcdefg\n", 100).unwrap();
        let first = a.path(*a.segments.front().unwrap());
        assert!(first.exists());
        a.append_at(b"hijklmn\n", 110).unwrap();
        assert!(!first.exists());
        a.sync().unwrap();
        let second = a.path(*a.segments.front().unwrap());
        assert_eq!(fs::read(&second).unwrap(), b"hijklmn\n");
        assert_eq!(fs::metadata(&second).unwrap().mode() & 0o7777, 0o600);
        assert_eq!(a.total_bytes, 8);
        drop(a);
        let mut a = Archive::open_at(root.path(), 14, 30, 139, None).unwrap();
        assert_eq!(a.total_bytes, 8);
        a.prune(140, 0, false).unwrap();
        assert_eq!(a.total_bytes, 0);
        assert!(!second.exists());
        assert!(a.segments.is_empty());
    }

    /// Wave 15E: the clock being corrected by a little must not delete the whole archive.
    #[test]
    fn wave15e_a_small_clock_step_back_retires_nothing() {
        let root = directory();
        let mut a = Archive::open_at(root.path(), 16, 10_000, 4000, None).unwrap();
        a.append_at(b"first..\n", 4000).unwrap();
        a.sync().unwrap();
        drop(a);
        let mut a = Archive::open_at(root.path(), 16, 10_000, 5000, None).unwrap();
        a.append_at(b"second.\n", 5000).unwrap();
        a.prune(4999, 0, false).unwrap();
        assert_eq!((a.segments.len(), a.total_bytes), (2, 16));
        a.sync().unwrap();
        drop(a);
        // Reopened and written to while the clock is still behind: in order, so it opens again.
        let mut a = Archive::open_at(root.path(), 64, 10_000, 4990, None).unwrap();
        a.append_at(b"third..\n", 4990).unwrap();
        a.append_at(b"fourth.\n", 4990).unwrap();
        a.sync().unwrap();
        drop(a);
        let mut a = Archive::open_at(root.path(), 64, 10_000, 4991, None).unwrap();
        assert_eq!((a.segments.len(), a.total_bytes), (3, 32));
        // A step back of just over an hour from the last two: only those are retired. The first
        // one is still within the hour.
        a.prune(5000 - CLOCK_STEP_SECS - 1, 0, false).unwrap();
        assert_eq!((a.segments.len(), a.total_bytes), (1, 8));
    }

    /// An archive with one 8-byte segment started at each of `times` (the last one still active).
    fn with_segments(path: &Path, max_bytes: u64, max_age: u64, times: &[u64]) -> Archive {
        let mut archive = None;
        for &now in times {
            // Dropped first: the next open takes the same lock.
            drop(archive.take());
            let mut a = Archive::open_at(path, max_bytes, max_age, now, None).unwrap();
            a.append_at(b"segment\n", now).unwrap();
            a.sync().unwrap();
            archive = Some(a);
        }
        archive.unwrap()
    }

    fn started(a: &Archive) -> Vec<u64> {
        // What is listed is what is on disk.
        assert_eq!(fs::read_dir(&a.published_dir).unwrap().count(), a.segments.len());
        assert!(a.segments.iter().all(|s| fs::read(a.path(*s)).unwrap().len() as u64 == s.bytes));
        assert_eq!(a.total_bytes, a.segments.iter().map(|s| s.bytes).sum::<u64>());
        assert_eq!(a.counts.bytes_current, a.total_bytes);
        a.segments.iter().map(|s| s.started).collect()
    }

    /// Wave 15E pass 2: one segment started while the clock was far ahead must not take the ones
    /// dated in the past with it.
    #[test]
    fn wave15e_only_segments_dated_far_ahead_are_retired() {
        const NOW: u64 = 1_000_000;
        const AHEAD: u64 = NOW + CLOCK_STEP_SECS + 1;
        let times = [NOW - 300, NOW - 200, NOW - 100, AHEAD];
        let valid = vec![NOW - 300, NOW - 200, NOW - 100];
        // While it is open and being written to.
        let root = directory();
        let mut a = with_segments(root.path(), 1024, 100_000, &times);
        a.prune(NOW, 0, false).unwrap();
        assert_eq!(started(&a), valid);
        a.sync().unwrap();
        a.append_at(b"segment\n", NOW).unwrap();
        a.sync().unwrap();
        assert_eq!(started(&a), [valid.clone(), vec![NOW]].concat());
        drop(a);
        let a = Archive::open_at(root.path(), 1024, 100_000, NOW, None).unwrap();
        assert_eq!(started(&a).len(), 4);
        // On a restart.
        let root = directory();
        drop(with_segments(root.path(), 1024, 100_000, &times));
        let a = Archive::open_at(root.path(), 1024, 100_000, NOW, None).unwrap();
        assert_eq!(started(&a), valid);
        // Exactly an hour ahead is within the grace.
        let root = directory();
        let mut a = with_segments(root.path(), 1024, 100_000, &[NOW - 300, NOW + CLOCK_STEP_SECS]);
        a.prune(NOW, 0, false).unwrap();
        assert_eq!(started(&a), [NOW - 300, NOW + CLOCK_STEP_SECS]);
        // Several of them; the age limit at the front still holds.
        let root = directory();
        let mut a = with_segments(root.path(), 1024, 10_000, &[NOW - 9_000, NOW - 100, AHEAD, AHEAD + 1]);
        assert_eq!(started(&a).len(), 3, "the clock ahead expired the oldest one itself");
        a.prune(NOW, 0, false).unwrap();
        assert_eq!(started(&a), [NOW - 100]);
        a.prune(NOW + 9_900, 0, false).unwrap();
        assert!(started(&a).is_empty());
        // The room it took costs no older segment.
        let root = directory();
        let mut a = with_segments(root.path(), 32, 100_000, &times);
        a.prune(NOW, 8, false).unwrap();
        assert_eq!(started(&a), valid);
        a.prune(NOW, 16, false).unwrap();
        assert_eq!(started(&a), valid[1..]);
    }
}
