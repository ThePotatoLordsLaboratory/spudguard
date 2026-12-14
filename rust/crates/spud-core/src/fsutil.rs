//! Small filesystem and SQLite-budget helpers shared by the queue, ledger and
//! recovery modules (Python `archive_segments.{private,budget,bounded_writer,
//! sync_directory}` and `ledger_history.signature`).
//!
//! Lock rule: nothing here opens a descriptor on a database path. Existing
//! files are inspected with `lstat` only; lock handles retain raw-file leases.

use crate::error::{CoreError, CoreResult, reject};
use spud_store::rusqlite::Connection;
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

/// `(st_dev, st_ino, st_size, st_mtime_ns, st_ctime_ns)` (Python `signature`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileSignature {
    /// Device.
    pub dev: u64,
    /// Inode.
    pub ino: u64,
    /// Size in bytes.
    pub size: u64,
    /// Modification time, nanoseconds.
    pub mtime_ns: i128,
    /// Status change time, nanoseconds.
    pub ctime_ns: i128,
}

impl FileSignature {
    /// From metadata.
    pub fn of(meta: &Metadata) -> Self {
        FileSignature {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.size(),
            mtime_ns: i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec()),
            ctime_ns: i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec()),
        }
    }
}

fn lstat(path: &Path) -> CoreResult<Metadata> {
    Ok(std::fs::symlink_metadata(path)?)
}

/// Python `archive_segments.private`: lstat (never follow), regular file or
/// directory as requested, owned by the current user, no group/other bits.
/// Failure code `segment_permissions`; a missing path is [`CoreError::NotFound`].
pub fn private(path: &Path, directory: bool) -> CoreResult<Metadata> {
    let info = lstat(path)?;
    let valid = if directory { info.file_type().is_dir() } else { info.file_type().is_file() };
    if !valid || info.uid() != spud_store::fs::current_uid() || info.mode() & 0o077 != 0 {
        return reject("segment_permissions");
    }
    Ok(info)
}

/// Python `ledger_history.signature`: private parent directory and private file.
pub fn signature(path: &Path) -> CoreResult<FileSignature> {
    let parent = path.parent().ok_or(CoreError::NotFound)?;
    private(parent, true)?;
    Ok(FileSignature::of(&private(path, false)?))
}

/// fsync a directory (Python `sync_directory`).
pub fn sync_directory(path: &Path) -> CoreResult<()> {
    spud_store::fs::sync_dir(path).map_err(CoreError::from)
}

/// A monotonic deadline (Python `deadline=time.monotonic()+…`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Deadline(Option<Instant>);

impl Deadline {
    /// No deadline.
    pub const NONE: Deadline = Deadline(None);

    /// A deadline at `instant`.
    pub fn at(instant: Instant) -> Self {
        Deadline(Some(instant))
    }

    /// A deadline `after` from now.
    pub fn after(after: Duration) -> Self {
        Deadline(Instant::now().checked_add(after))
    }

    /// An already-expired deadline (tests).
    pub fn expired() -> Self {
        Deadline(Some(Instant::now()))
    }

    /// The instant, if any.
    pub fn instant(&self) -> Option<Instant> {
        self.0
    }

    /// True if the deadline has passed.
    pub fn passed(&self) -> bool {
        self.0.is_some_and(|d| Instant::now() >= d)
    }

    /// Python `budget(deadline)`: `Rejected('segment_query_deadline')` once passed.
    pub fn check(&self) -> CoreResult<()> {
        if self.passed() { reject("segment_query_deadline") } else { Ok(()) }
    }

    /// Remaining time in whole milliseconds (0 if passed), if a deadline is set.
    pub fn remaining_ms(&self) -> Option<u64> {
        self.0.map(|d| u64::try_from(d.saturating_duration_since(Instant::now()).as_millis()).unwrap_or(u64::MAX))
    }
}

/// Install the deadline as a SQLite progress handler and cap the busy timeout
/// (read connections: Python `read_connection`).
pub fn apply_read_deadline(conn: &mut Connection, deadline: Deadline) -> CoreResult<()> {
    if let (Some(at), Some(ms)) = (deadline.instant(), deadline.remaining_ms()) {
        conn.busy_timeout(Duration::from_millis(ms))?;
        conn.progress_handler(1000, Some(move || Instant::now() >= at))?;
    }
    Ok(())
}

/// Python `bounded_writer(db, deadline)`: bound SQL work and lock waits on a
/// maintenance-owned connection for the duration of `f`, then restore.
pub fn bounded_writer<T>(
    conn: &mut Connection,
    deadline: Deadline,
    f: impl FnOnce(&mut Connection) -> CoreResult<T>,
) -> CoreResult<T> {
    deadline.check()?;
    if !conn.is_autocommit() {
        return reject("segment_transaction_active");
    }
    let previous: i64 = conn.query_row("PRAGMA busy_timeout", [], |r| r.get(0))?;
    if let (Some(at), Some(ms)) = (deadline.instant(), deadline.remaining_ms()) {
        conn.progress_handler(1000, Some(move || Instant::now() >= at))?;
        let capped = i64::try_from(ms).unwrap_or(i64::MAX).min(previous).max(0);
        conn.pragma_update(None, "busy_timeout", capped)?;
    }
    let result = f(conn);
    if deadline.instant().is_some() {
        conn.progress_handler(0, None::<fn() -> bool>)?;
        conn.pragma_update(None, "busy_timeout", previous)?;
    }
    result
}

/// An exclusive, non-blocking `flock` on an owner-only lock file (never a
/// database). Released explicitly via `flock(LOCK_UN)` on drop.
pub struct FileLock {
    lock: spud_store::fs::PrivateAppend,
}

impl Drop for FileLock {
    fn drop(&mut self) {
        // Explicit `LOCK_UN` releases the flock even if a concurrently forked child still holds
        // a pre-exec `O_CLOEXEC` duplicate of this open file description.
        let _ = self.lock.unlock();
    }
}

impl std::fmt::Debug for FileLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FileLock")
    }
}

impl FileLock {
    /// Python: `os.open(path, O_RDWR|O_CREAT|O_NOFOLLOW|O_NONBLOCK, 0o600)`,
    /// `private(path)`, `flock(LOCK_EX|LOCK_NB)`. Contention is `busy_code`.
    pub fn acquire(path: &Path, busy_code: &'static str) -> CoreResult<FileLock> {
        let file = spud_store::fs::open_private_append(path)?;
        match file.try_lock() {
            Ok(()) => Ok(FileLock { lock: file }),
            Err(std::fs::TryLockError::WouldBlock) => reject(busy_code),
            Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
        }
    }
}

/// Random lowercase name characters (Python `tempfile._RandomNameSequence`).
const NAME_CHARS: &[u8; 37] = b"abcdefghijklmnopqrstuvwxyz0123456789_";

/// `n` random characters from Python's temporary-name alphabet.
pub fn random_name(n: usize) -> CoreResult<String> {
    let mut raw = vec![0u8; n];
    getrandom::getrandom(&mut raw).map_err(|_| CoreError::Io(std::io::Error::other("getrandom")))?;
    Ok(raw
        .iter()
        .map(|b| char::from(NAME_CHARS.get(usize::from(*b) % NAME_CHARS.len()).copied().unwrap_or(b'a')))
        .collect())
}

/// A random 32-character lowercase hex token (Python `uuid.uuid4().hex`).
pub fn uuid4_hex() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

#[cfg(test)]
mod tests {
    mod lifetime_probe {
        include!("../../spud-store/tests/support/consumer_lifetimes.rs");
    }

    use super::*;

    #[test]
    fn file_lock_excludes_sqlite_until_actual_close_and_preserves_contention() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let path = d.path().join("lock.sqlite");
        lifetime_probe::initialize(&path);
        let p = path.clone();
        lifetime_probe::boundary(&path, move |ready, close| {
            let lock = FileLock::acquire(&p, "test_busy").unwrap();
            assert_eq!(FileLock::acquire(&p, "test_busy").unwrap_err().code(), "test_busy");
            ready.send(()).unwrap();
            close.recv_timeout(Duration::from_secs(10)).unwrap();
            drop(lock);
        });
        drop(FileLock::acquire(&path, "test_busy").unwrap());
    }

    #[test]
    fn file_lock_drop_unlocks_even_with_duplicate_fd() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let path = d.path().join("writer.lock");
        let lock = FileLock::acquire(&path, "test_busy").unwrap();
        assert_eq!(FileLock::acquire(&path, "test_busy").unwrap_err().code(), "test_busy");
        let inherited = lock.lock.try_clone().unwrap();
        drop(lock);
        let again = FileLock::acquire(&path, "test_busy").unwrap();
        drop(again);
        drop(inherited);
    }
    #[test]
    fn random_names_use_python_alphabet() {
        for _ in 0..50 {
            let n = random_name(8).unwrap();
            assert_eq!(n.len(), 8);
            assert!(n.bytes().all(|b| NAME_CHARS.contains(&b)));
        }
        let t = uuid4_hex();
        assert_eq!(t.len(), 32);
        assert!(t.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    }

    #[test]
    fn deadline_budget() {
        assert!(Deadline::NONE.check().is_ok());
        assert_eq!(Deadline::expired().check().unwrap_err().code(), "segment_query_deadline");
        assert!(Deadline::after(Duration::from_secs(60)).check().is_ok());
    }
}
