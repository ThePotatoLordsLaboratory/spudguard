//! Output files: JSON-lines the manager follows, and whole-file snapshots.
//!
//! **Lines.** Each event is one canonical JSON line, written with a single `write` on an
//! `O_APPEND` descriptor, so a reader sees whole lines or an unfinished tail, never a mix.
//! **Sync policy:** after each batch (at most 256 lines or 1 MiB, or one poll interval of
//! datagrams) the file is synced with `fdatasync` before the reading place is saved, so a saved
//! place never runs ahead of the events on disk. A crash can leave an unfinished last line; it is
//! cut back to the last newline when the file is next opened (the manager's follower never
//! passes an unfinished line, so it has not read it) and counted.
//!
//! **Rotation.** When the next line would take the file past its size limit, it is synced and
//! renamed to `NAME.1` (older ones shift up to `NAME.KEEP`, the oldest is removed), then a new
//! file is started. The manager's follower keeps reading a renamed file to its end before it moves
//! to the new one, so nothing is lost as long as the manager is less than one whole file behind.
//!
//! Files are created `0640` (group-readable for the manager's account through the directory's
//! group), never followed through a symbolic link, and must be regular, single-link files owned by
//! this account.

use std::fs::File;
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub const MIN_MAX_FILE_BYTES: u64 = 1024 * 1024;
pub const MAX_MAX_FILE_BYTES: u64 = 1024 * 1024 * 1024;
pub const DEFAULT_MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_KEEP: usize = 8;
pub const DEFAULT_KEEP: usize = 4;
const MODE: u32 = 0o640;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct OutputCounts {
    pub lines: u64,
    pub bytes_current: u64,
    pub rotations: u64,
    pub syncs: u64,
    pub unfinished_tail_removed: u64,
}

fn io(code: &'static str) -> impl Fn(std::io::Error) -> &'static str {
    move |_| code
}

fn check_owned_regular(meta: &std::fs::Metadata) -> Result<(), &'static str> {
    if !meta.is_file() || meta.nlink() != 1 || meta.uid() != spud_store::fs::current_uid() {
        return Err("output_file_unsafe");
    }
    Ok(())
}

fn open_append(path: &Path) -> Result<File, &'static str> {
    let file = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(MODE)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(io("output_open_failed"))?;
    check_owned_regular(&file.metadata().map_err(io("output_open_failed"))?)?;
    Ok(file)
}

/// Cut an unfinished last line back to the last newline. Returns true when something was cut.
pub(crate) fn repair_tail(path: &Path) -> Result<bool, &'static str> {
    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err("output_open_failed"),
    };
    let meta = file.metadata().map_err(io("output_open_failed"))?;
    check_owned_regular(&meta)?;
    let len = meta.len();
    if len == 0 {
        return Ok(false);
    }
    // Look back at most one maximum line for the last newline.
    let back = len.min(1024 * 1024);
    file.seek(SeekFrom::Start(len - back)).map_err(io("output_repair_failed"))?;
    let mut tail = Vec::with_capacity(back as usize);
    (&mut file).take(back).read_to_end(&mut tail).map_err(io("output_repair_failed"))?;
    if tail.last() == Some(&b'\n') {
        return Ok(false);
    }
    let keep = match tail.iter().rposition(|b| *b == b'\n') {
        Some(i) => len - back + i as u64 + 1,
        None if back == len => 0,
        None => return Err("output_tail_unrecoverable"),
    };
    file.set_len(keep).map_err(io("output_repair_failed"))?;
    file.sync_all().map_err(io("output_repair_failed"))?;
    Ok(true)
}

fn sync_dir(dir: &Path) -> Result<(), &'static str> {
    File::open(dir).and_then(|d| d.sync_all()).map_err(io("output_dir_sync_failed"))
}

fn rotated(path: &Path, index: usize) -> Result<PathBuf, &'static str> {
    let mut name = path.file_name().ok_or("output_path_invalid")?.to_os_string();
    name.push(format!(".{index}"));
    Ok(path.with_file_name(name))
}

/// One JSON-lines output with size-bounded rotation.
pub struct Appender {
    path: PathBuf,
    max_bytes: u64,
    keep: usize,
    file: File,
    counts: OutputCounts,
    dirty: bool,
    require_rotation_publication: bool,
    rotation_unconfirmed: bool,
    /// True after the live path has been renamed to `.1` and before the successor live file is
    /// opened: any subsequent append must complete rotation rather than writing into `.1`, and
    /// `sync` must refuse until the successor exists (Wave 6V Pass 2).
    rotation_pending: bool,
    /// After a write that failed part way through a line: the length the current file must be cut
    /// back to before anything else is written or synced (the cut itself failed when this is set).
    torn: Option<u64>,
}

/// Write all of `line` with as many `write` calls as it takes. On failure, the number of bytes
/// that did reach the file (so the caller can cut them off again).
fn write_whole(write: &mut impl FnMut(&[u8]) -> std::io::Result<usize>, line: &[u8]) -> Result<(), usize> {
    let mut done = 0usize;
    while let Some(rest) = line.get(done..).filter(|r| !r.is_empty()) {
        match write(rest) {
            Ok(0) => return Err(done),
            Ok(n) => done = done.saturating_add(n.min(rest.len())),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return Err(done),
        }
    }
    Ok(())
}

impl Appender {
    pub fn open(path: &Path, max_bytes: u64, keep: usize) -> Result<Self, &'static str> {
        if !(MIN_MAX_FILE_BYTES..=MAX_MAX_FILE_BYTES).contains(&max_bytes) || !(1..=MAX_KEEP).contains(&keep) {
            return Err("output_limit_out_of_range");
        }
        let mut counts = OutputCounts::default();
        if repair_tail(path)? {
            counts.unfinished_tail_removed += 1;
        }
        let file = open_append(path)?;
        counts.bytes_current = file.metadata().map_err(io("output_open_failed"))?.len();
        Ok(Appender { path: path.to_owned(), max_bytes, keep, file, counts, dirty: false,
            require_rotation_publication: false, rotation_unconfirmed: false, rotation_pending: false, torn: None,
        })
    }

    pub(crate) fn open_device(path: &Path, max_bytes: u64, keep: usize) -> Result<Self, &'static str> {
        let mut appender = Self::open(path, max_bytes, keep)?;
        appender.require_rotation_publication = true;
        Ok(appender)
    }

    pub fn counts(&self) -> OutputCounts {
        self.counts
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn rotate(&mut self) -> Result<(), &'static str> {
        self.rotate_with(sync_dir)
    }

    fn rotate_with(&mut self, publish: impl FnOnce(&Path) -> Result<(), &'static str>) -> Result<(), &'static str> {
        self.rotate_with_opener(open_append, publish)
    }

    fn rotate_with_opener(
        &mut self,
        open: impl FnOnce(&Path) -> Result<File, &'static str>,
        publish: impl FnOnce(&Path) -> Result<(), &'static str>,
    ) -> Result<(), &'static str> {
        self.file.sync_data().map_err(io("output_sync_failed"))?;
        let dir = self.path.parent().ok_or("output_path_invalid")?;
        // A previous rotation that renamed the live file but could not open its successor left no
        // live file: shifting again would push every kept file up once more and remove the oldest
        // on each retry, so only the new file is opened (Wave 6V F2).
        let live = match std::fs::symlink_metadata(&self.path) {
            Ok(meta) => {
                check_owned_regular(&meta).map_err(|_| "output_rotate_failed")?;
                true
            }
            Err(e) if e.kind() == ErrorKind::NotFound => false,
            Err(_) => return Err("output_rotate_failed"),
        };
        if !self.rotation_pending && live {
            match std::fs::remove_file(rotated(&self.path, self.keep)?) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(_) => return Err("output_rotate_failed"),
            }
            for i in (1..self.keep).rev() {
                match std::fs::rename(rotated(&self.path, i)?, rotated(&self.path, i + 1)?) {
                    Ok(()) => {}
                    Err(e) if e.kind() == ErrorKind::NotFound => {}
                    Err(_) => return Err("output_rotate_failed"),
                }
            }
            std::fs::rename(&self.path, rotated(&self.path, 1)?).map_err(io("output_rotate_failed"))?;
            self.rotation_pending = true;
            self.rotation_unconfirmed = self.require_rotation_publication;
        }
        self.file = open(&self.path)?;
        self.rotation_pending = false;
        // Record the newly opened successor's actual length (0 for a fresh file) before directory
        // sync so a failed dir sync never rotates this fresh file over kept archives (Wave 6V F2).
        self.counts.bytes_current = self.file.metadata().map_err(io("output_open_failed"))?.len();
        self.torn = None;
        publish(dir)?;
        self.rotation_unconfirmed = false;
        self.counts.rotations += 1;
        Ok(())
    }

    /// Append one line (`line` must end with a newline and contain no other).
    pub fn append(&mut self, line: &[u8]) -> Result<(), &'static str> {
        self.append_with(line, |file, bytes| file.write(bytes))
    }

    /// [`Appender::append`] through `write` (the file's own `write`; a test can make it fail part
    /// way). A line that only partly reached the file is cut off again at once, so the next line
    /// never joins its unfinished start (Wave 6V F1); when that cut fails, it is retried before
    /// the next write or sync, and until it succeeds nothing more is written.
    fn append_with(
        &mut self,
        line: &[u8],
        mut write: impl FnMut(&mut File, &[u8]) -> std::io::Result<usize>,
    ) -> Result<(), &'static str> {
        let len = line.len() as u64;
        if line.last() != Some(&b'\n') || line.iter().filter(|b| **b == b'\n').count() != 1 || len > self.max_bytes {
            return Err("output_line_invalid");
        }
        self.cut_torn_tail()?;
        if self.rotation_pending
            || (self.counts.bytes_current > 0 && self.counts.bytes_current.saturating_add(len) > self.max_bytes)
        {
            self.rotate()?;
        }
        let file = &mut self.file;
        let written = write_whole(&mut |bytes| write(file, bytes), line);
        if let Err(done) = written {
            if done > 0 {
                self.roll_back(done);
            }
            return Err("output_write_failed");
        }
        self.counts.bytes_current = self.counts.bytes_current.saturating_add(len);
        self.counts.lines += 1;
        self.dirty = true;
        Ok(())
    }

    /// Cut off the `done` bytes of a line that failed part way. The file is this program's own
    /// and appended only here, so its length less `done` is where the line began.
    fn roll_back(&mut self, done: usize) {
        let start = self
            .file
            .metadata()
            .ok()
            .and_then(|m| m.len().checked_sub(done as u64))
            .unwrap_or(self.counts.bytes_current);
        self.torn = Some(start);
        let _ = self.cut_torn_tail();
    }

    fn cut_torn_tail(&mut self) -> Result<(), &'static str> {
        if let Some(start) = self.torn {
            self.file.set_len(start).map_err(io("output_write_failed"))?;
            self.torn = None;
            self.dirty = true;
        }
        Ok(())
    }

    /// Make every appended line durable.
    pub fn sync(&mut self) -> Result<(), &'static str> {
        if self.rotation_pending {
            return Err("output_rotate_failed");
        }
        // After rename, syncing the open descriptor cannot confirm the old prefix's name.
        if self.rotation_unconfirmed {
            return Err("output_dir_sync_failed");
        }
        // Never make an unfinished line durable as if it were whole.
        self.cut_torn_tail()?;
        if self.dirty {
            self.file.sync_data().map_err(io("output_sync_failed"))?;
            self.counts.syncs += 1;
            self.dirty = false;
        }
        Ok(())
    }
}

/// Replace a whole snapshot file: a fresh `0640` temporary in the same directory, fsync, rename,
/// fsync of the directory. A reader sees the old snapshot or the new one, never a mix.
pub fn write_snapshot(path: &Path, bytes: &[u8]) -> Result<(), &'static str> {
    let dir = path.parent().ok_or("snapshot_path_invalid")?;
    let name = path.file_name().ok_or("snapshot_path_invalid")?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) => check_owned_regular(&meta).map_err(|_| "snapshot_file_unsafe")?,
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(_) => return Err("snapshot_write_failed"),
    }
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(".new");
    let tmp = dir.join(tmp_name);
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(_) => return Err("snapshot_write_failed"),
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(MODE)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)
        .map_err(io("snapshot_write_failed"))?;
    file.write_all(bytes).and_then(|()| file.sync_all()).map_err(io("snapshot_write_failed"))?;
    drop(file);
    std::fs::rename(&tmp, path).map_err(io("snapshot_write_failed"))?;
    sync_dir(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_off_required_rotation_sync_recovers_as_head() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("required.jsonl");
        let mut out = Appender::open(&path, MIN_MAX_FILE_BYTES, 2).unwrap();
        out.append(b"prefix\n").unwrap();
        assert_eq!(out.rotate_with(|_| Err("output_dir_sync_failed")), Err("output_dir_sync_failed"));
        assert_eq!(std::fs::read(dir.path().join("required.jsonl.1")).unwrap(), b"prefix\n");
        assert_eq!(std::fs::read(&path).unwrap(), b"");

        assert_eq!(out.sync(), Ok(()));
        assert_eq!(out.counts().syncs, 1);
        out.append(b"next\n").unwrap();
        assert_eq!(out.sync(), Ok(()));
        assert_eq!(out.counts().syncs, 2);
        assert_eq!(std::fs::read(&path).unwrap(), b"next\n");
    }

    #[test]
    fn rotation_keeps_whole_lines_and_bounded_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out.jsonl");
        let mut a = Appender::open(&path, MIN_MAX_FILE_BYTES, 2).unwrap();
        let line = [vec![b'x'; 1023], vec![b'\n']].concat();
        for _ in 0..(3 * 1024 + 10) {
            a.append(&line).unwrap();
        }
        a.sync().unwrap();
        assert_eq!(a.counts().rotations, 3);
        for p in [path.clone(), rotated(&path, 1).unwrap(), rotated(&path, 2).unwrap()] {
            let data = std::fs::read(&p).unwrap();
            assert!(data.len() as u64 <= MIN_MAX_FILE_BYTES && data.ends_with(b"\n"));
        }
        assert!(!rotated(&path, 3).unwrap().exists());
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o640);
        assert_eq!(a.append(b"no newline").unwrap_err(), "output_line_invalid");
        assert_eq!(a.append(b"two\nlines\n").unwrap_err(), "output_line_invalid");
    }

    #[test]
    fn unfinished_tail_is_cut_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out.jsonl");
        std::fs::write(&path, b"{\"a\":1}\n{\"b\"").unwrap();
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o640)).unwrap();
        let a = Appender::open(&path, MIN_MAX_FILE_BYTES, 2).unwrap();
        assert_eq!(a.counts().unfinished_tail_removed, 1);
        assert_eq!(std::fs::read(&path).unwrap(), b"{\"a\":1}\n");
    }

    #[test]
    fn symlinks_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, b"").unwrap();
        let link = dir.path().join("out.jsonl");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(Appender::open(&link, MIN_MAX_FILE_BYTES, 2).is_err());
        assert!(write_snapshot(&link, b"{}").is_err());
        let snap = dir.path().join("snap.json");
        write_snapshot(&snap, b"{}").unwrap();
        write_snapshot(&snap, b"{\"x\":1}").unwrap();
        assert_eq!(std::fs::read(&snap).unwrap(), b"{\"x\":1}");
    }

    #[test]
    fn round4_failed_rotation_publication_leaves_prefix_unconfirmed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device.jsonl");
        let mut out = Appender::open_device(&path, MIN_MAX_FILE_BYTES, 2).unwrap();
        out.append(b"prefix\n").unwrap();
        assert_eq!(out.rotate_with(|_| Err("output_dir_sync_failed")), Err("output_dir_sync_failed"));
        assert_eq!(std::fs::read(dir.path().join("device.jsonl.1")).unwrap(), b"prefix\n");
        assert!(path.is_file());
        assert_eq!(out.sync(), Err("output_dir_sync_failed"));
        assert_eq!(out.counts.syncs, 0);
    }

    /// Wave 6V F1: a write that fails part way through a line (no space, an I/O error) must not
    /// leave the line's start in the file, where the next line on the same appender (the shared
    /// storage-server output keeps its appender after a failed write) would join it into one
    /// broken line.
    #[test]
    fn wave6v_a_partly_written_line_is_cut_off_and_the_next_line_is_whole() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shared.jsonl");
        let mut out = Appender::open(&path, MIN_MAX_FILE_BYTES, 2).unwrap();
        out.append(b"{\"a\":1}\n").unwrap();
        let before = out.counts();
        // Three bytes reach the file, then the device is full.
        let mut calls = 0;
        let failed = out.append_with(b"{\"b\":2}\n", |file, bytes| {
            calls += 1;
            if calls == 1 {
                file.write(bytes.get(..3).unwrap())
            } else {
                Err(std::io::Error::other("no space"))
            }
        });
        assert_eq!(failed, Err("output_write_failed"));
        assert_eq!(std::fs::read(&path).unwrap(), b"{\"a\":1}\n", "the unfinished start is cut off");
        assert_eq!(out.torn, None);
        assert_eq!(out.counts(), before, "nothing is counted for a line that did not reach the file");
        out.append(b"{\"c\":3}\n").unwrap();
        out.sync().unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"{\"a\":1}\n{\"c\":3}\n");
        assert_eq!(out.counts().bytes_current, 16);
        // A short write that is then completed is one whole line, and an interrupted write is retried.
        let mut calls = 0;
        out.append_with(b"{\"d\":4}\n", |file, bytes| {
            calls += 1;
            match calls {
                1 => file.write(bytes.get(..2).unwrap()),
                2 => Err(std::io::Error::from(ErrorKind::Interrupted)),
                _ => file.write(bytes),
            }
        })
        .unwrap();
        // A write that accepts nothing fails without leaving anything.
        assert_eq!(out.append_with(b"{\"e\":5}\n", |_, _| Ok(0)), Err("output_write_failed"));
        assert_eq!(std::fs::read(&path).unwrap(), b"{\"a\":1}\n{\"c\":3}\n{\"d\":4}\n");
    }

    /// Wave 6V F1: when the cut itself could not be made, it is made before the next write or
    /// sync, and nothing is written after an unfinished line.
    #[test]
    fn wave6v_a_pending_cut_is_made_before_the_next_write_or_sync() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shared.jsonl");
        let mut out = Appender::open(&path, MIN_MAX_FILE_BYTES, 2).unwrap();
        out.append(b"{\"a\":1}\n").unwrap();
        out.sync().unwrap();
        let syncs_before = out.counts().syncs;
        // As if the line's start reached the file and the cut back to 8 bytes failed after a clean sync.
        out.file.write_all(b"{\"b\"").unwrap();
        out.torn = Some(8);
        assert!(!out.dirty);
        out.sync().unwrap();
        assert_eq!(out.counts().syncs, syncs_before + 1, "deferred cut marks dirty so sync persists truncation");
        assert_eq!(std::fs::read(&path).unwrap(), b"{\"a\":1}\n");
        out.file.write_all(b"{\"b\"").unwrap();
        out.torn = Some(8);
        out.append(b"{\"c\":3}\n").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"{\"a\":1}\n{\"c\":3}\n");
        assert_eq!(out.torn, None);
    }

    /// Wave 6V Pass 2 (#1 HIGH): if rotation renames the live file to `.1` and then `open_append`
    /// fails, a subsequent smaller line must NOT append to `.1`, and `sync` must refuse until the
    /// successor live file is opened.
    #[test]
    fn wave6v_pending_rotation_forces_new_live_file_even_for_small_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out.jsonl");
        let mut out = Appender::open(&path, MIN_MAX_FILE_BYTES, 2).unwrap();
        let near_full = [vec![b'a'; usize::try_from(MIN_MAX_FILE_BYTES).unwrap() - 100], vec![b'\n']].concat();
        out.append(&near_full).unwrap();
        assert_eq!(
            out.rotate_with_opener(|_| Err("output_open_failed"), |_| Ok(())),
            Err("output_open_failed"),
        );
        assert!(out.rotation_pending);
        assert!(!path.exists());
        assert_eq!(std::fs::read(rotated(&path, 1).unwrap()).unwrap(), near_full);
        assert_eq!(out.sync(), Err("output_rotate_failed"));
        // A tiny line that fits within the old `max_bytes - bytes_current` budget must still
        // finish rotation and land in the fresh live file, leaving `.1` untouched.
        out.append(b"tiny\n").unwrap();
        assert!(!out.rotation_pending);
        out.sync().unwrap();
        assert_eq!(std::fs::read(rotated(&path, 1).unwrap()).unwrap(), near_full);
        assert_eq!(std::fs::read(&path).unwrap(), b"tiny\n");
    }

    /// Wave 6V Pass 2 (#5 LOW): rotation refuses to rename a live path replaced by a symlink.
    #[test]
    fn wave6v_rotate_refuses_symlink_live_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out.jsonl");
        let decoy = dir.path().join("decoy");
        std::fs::write(&decoy, b"x").unwrap();
        let mut out = Appender::open(&path, MIN_MAX_FILE_BYTES, 2).unwrap();
        out.append(b"first\n").unwrap();
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&decoy, &path).unwrap();
        assert_eq!(out.rotate_with(|_| Ok(())), Err("output_rotate_failed"));
        assert!(!rotated(&path, 1).unwrap().exists());
    }

    /// Wave 6V F2: a rotation that renamed the live file but could not open its successor is
    /// retried by opening the new file only; the earlier retry shifted every kept file up once
    /// more and removed the oldest on each attempt.
    #[test]
    fn wave6v_a_retried_rotation_does_not_shift_or_remove_kept_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out.jsonl");
        let mut out = Appender::open(&path, MIN_MAX_FILE_BYTES, 2).unwrap();
        out.append(b"first\n").unwrap();
        out.rotate_with(|_| Ok(())).unwrap();
        out.append(b"second\n").unwrap();
        // The state an attempt leaves when it renamed everything and then failed to open the
        // new live file: `.1` is the live data (the appender still holds it), no live file.
        std::fs::rename(rotated(&path, 1).unwrap(), rotated(&path, 2).unwrap()).unwrap();
        std::fs::rename(&path, rotated(&path, 1).unwrap()).unwrap();
        out.rotate_with(|_| Ok(())).unwrap();
        assert_eq!(std::fs::read(rotated(&path, 2).unwrap()).unwrap(), b"first\n", "the oldest kept file stays");
        assert_eq!(std::fs::read(rotated(&path, 1).unwrap()).unwrap(), b"second\n");
        assert_eq!(std::fs::read(&path).unwrap(), b"");
        out.append(b"third\n").unwrap();
        out.sync().unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"third\n");
        assert_eq!(out.counts().rotations, 2);
    }

    /// Wave 6V F2: after a rotation whose directory sync failed, the new file is empty and is not
    /// rotated again by the next line (which pushed the real data down and removed the oldest).
    #[test]
    fn wave6v_a_failed_rotation_sync_does_not_rotate_the_fresh_file_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out.jsonl");
        let mut out = Appender::open(&path, MIN_MAX_FILE_BYTES, 2).unwrap();
        let big = [vec![b'x'; usize::try_from(MIN_MAX_FILE_BYTES).unwrap() - 64], vec![b'\n']].concat();
        out.append(b"older\n").unwrap();
        out.rotate_with(|_| Ok(())).unwrap();
        out.append(&big).unwrap();
        assert_eq!(out.rotate_with(|_| Err("output_dir_sync_failed")), Err("output_dir_sync_failed"));
        assert_eq!(out.counts().bytes_current, 0);
        out.append(&[vec![b'y'; 99], vec![b'\n']].concat()).unwrap();
        out.sync().unwrap();
        assert_eq!(std::fs::read(rotated(&path, 2).unwrap()).unwrap(), b"older\n", "the oldest kept file stays");
        assert_eq!(std::fs::read(rotated(&path, 1).unwrap()).unwrap(), big);
        assert_eq!(std::fs::read(&path).unwrap().len(), 100);
    }

    #[test]
    fn wave6v_write_whole_reports_what_reached_the_file() {
        let mut sink = Vec::new();
        let mut step = 0;
        let r = write_whole(
            &mut |b: &[u8]| {
                step += 1;
                if step < 3 {
                    sink.extend_from_slice(b.get(..1).unwrap());
                    Ok(1)
                } else {
                    Err(std::io::Error::other("fail"))
                }
            },
            b"abcd\n",
        );
        assert_eq!(r, Err(2));
        assert_eq!(sink, b"ab");
    }
}
