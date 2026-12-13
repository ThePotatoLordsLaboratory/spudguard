//! Owner-only file checks, identity-checked copies, private staging
//! directories and the no-replace rename.
//!
//! Python parity: `archive_segments.private`, `archive_backup.copy_checked`
//! and `signature`, `archive_segments.file_digest`, `backup_bundle._fsync_directory`
//! and `_rename_noreplace`, `tempfile.mkdtemp`.
//!
//! Raw descriptors are only opened on files that are **not** open as a
//! SQLite database in this process (`spud_store::registry`), so closing them
//! can never drop a live connection's POSIX locks.

use crate::budget::Budget;
use crate::error::{BackupError, Result, ensure};
use sha2::{Digest, Sha256};
use spud_store::fs::LeasedFile;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::{self, Metadata};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Size and sha256 of a file (Python `{'size': n, 'sha256': hex}`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileFact {
    /// Bytes.
    pub size: u64,
    /// Lowercase hex sha256.
    pub sha256: String,
}

impl FileFact {
    /// Python `{'size': size, 'sha256': sha256}`.
    pub fn to_value(&self) -> spud_proto::Value {
        let mut map = spud_proto::Map::new();
        map.insert("sha256".into(), self.sha256.clone().into());
        map.insert("size".into(), self.size.into());
        spud_proto::Value::Object(map)
    }
}

/// The current real user ID.
pub fn uid() -> u32 {
    spud_store::fs::current_uid()
}

/// `lstat`.
pub fn lstat(path: &Path) -> Result<Metadata> {
    Ok(fs::symlink_metadata(path)?)
}

/// Python `os.path.lexists`.
pub fn lexists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Like Python `archive_segments.private(path, directory)`: `lstat`, require a
/// real directory or regular file owned by the current user with no group or
/// other permission bits. A regular file must also have only one name.
/// A missing path is an I/O `NotFound` error (Python
/// `FileNotFoundError`); any other violation is `Rejected(code)`.
pub fn private(path: &Path, directory: bool, code: &'static str) -> Result<Metadata> {
    let meta = lstat(path)?;
    let kind = if directory { meta.is_dir() } else { meta.is_file() && meta.nlink() == 1 };
    ensure(kind && meta.uid() == uid() && meta.mode() & 0o077 == 0, code)?;
    Ok(meta)
}

/// Check every directory component, including a final link hidden by a trailing slash.
/// Do this before staging, listing or publishing under a caller-supplied root.
pub(crate) fn private_root(path: &Path, code: &'static str) -> Result<()> {
    private(path, true, code)?;
    ensure(fs::canonicalize(path)? == absolute(path)?, code)
}

/// Direct callers supply a private, unused stage. Never overwrite a manifest or mix
/// newly received stores with a previous snapshot or SQLite companion.
pub(crate) fn empty_stage(stage: &Path) -> Result<()> {
    private_root(stage, "snapshot_permissions")?;
    list_names(stage, 0, "snapshot_stage_not_empty")?;
    Ok(())
}

/// `(dev, ino, size, mtime_ns, ctime_ns)` (Python `archive_backup.signature`).
pub type Signature = (u64, u64, u64, i128, i128);

/// The identity-and-content signature of metadata.
pub fn signature(meta: &Metadata) -> Signature {
    let ns = |s: i64, n: i64| i128::from(s) * 1_000_000_000 + i128::from(n);
    (meta.dev(), meta.ino(), meta.size(), ns(meta.mtime(), meta.mtime_nsec()), ns(meta.ctime(), meta.ctime_nsec()))
}

/// Rejection codes used by [`copy_checked`] (they differ per Python call site).
#[derive(Clone, Copy, Debug)]
pub struct CopyCodes {
    /// Deadline expired.
    pub deadline: &'static str,
    /// Parent or file is not owner-private.
    pub permissions: &'static str,
    /// File larger than the limit.
    pub limit: &'static str,
    /// Identity or content changed while copying.
    pub changed: &'static str,
}

/// Codes of `archive_backup.copy_checked`.
pub const SNAPSHOT_COPY: CopyCodes = CopyCodes {
    deadline: "segment_query_deadline",
    permissions: "segment_permissions",
    limit: "snapshot_file_limit",
    changed: "snapshot_file_changed",
};

/// Codes of `archive_segments.file_digest`.
pub const SEGMENT_DIGEST: CopyCodes = CopyCodes {
    deadline: "segment_query_deadline",
    permissions: "segment_permissions",
    limit: "segment_size_limit",
    changed: "segment_changed",
};

/// Open a leased streaming reader; caller metadata/content rules remain intact.
pub(crate) fn open_checked(path: &Path, before: &Metadata, changed: &'static str) -> Result<LeasedFile> {
    let path = absolute(path)?;
    let parent = path.parent().ok_or(BackupError::rejected(changed))?;
    let name = path.file_name().ok_or(BackupError::rejected(changed))?;
    let directory = spud_store::fs::ReaderDirectory::open_without_links(parent)?;
    let file = directory.member(Path::new(name))?;
    let opened = file.metadata()?;
    ensure(signature(&opened) == signature(before), changed)?;
    Ok(file)
}

/// Python `copy_checked(path, output, limit, deadline)`: copy one
/// owner-private file while checking its identity and bytes, returning its
/// size and sha256. The parent must be a private directory. `output` may be
/// `None` to only hash.
pub fn copy_checked(
    path: &Path,
    mut output: Option<&mut dyn Write>,
    limit: u64,
    budget: &Budget,
    codes: CopyCodes,
) -> Result<FileFact> {
    budget.check(codes.deadline)?;
    let parent = path.parent().ok_or(BackupError::rejected(codes.permissions))?;
    private(parent, true, codes.permissions)?;
    let before = private(path, false, codes.permissions)?;
    ensure(before.size() <= limit, codes.limit)?;
    let mut file = open_checked(path, &before, codes.changed)?;
    let mut hasher = Sha256::new();
    let mut size: u64 = 0;
    let mut block = vec![0u8; 65536];
    loop {
        budget.check(codes.deadline)?;
        let n = match file.read(&mut block) {
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        if n == 0 {
            break;
        }
        let chunk = block.get(..n).ok_or(BackupError::rejected(codes.changed))?;
        size = size.saturating_add(n as u64);
        ensure(size <= limit, codes.limit)?;
        hasher.update(chunk);
        if let Some(out) = output.as_mut() {
            out.write_all(chunk)?;
        }
    }
    let after = file.metadata()?;
    ensure(size == before.size() && signature(&after) == signature(&before), codes.changed)?;
    drop(file);
    let again = private(path, false, codes.permissions)?;
    ensure(signature(&again) == signature(&before), codes.changed)?;
    Ok(FileFact { size, sha256: hex::encode(hasher.finalize()) })
}

/// Read the first 100 bytes of an untrusted SQLite file and require a
/// rollback-journal (legacy) header. A WAL-format header would make SQLite
/// create `-wal`/`-shm` companions inside a staging directory, so it is
/// refused (pre-registered divergence: Python opened such files `immutable`).
pub(crate) fn require_rollback_header(path: &Path, code: &'static str) -> Result<()> {
    let before = lstat(path)?;
    ensure(before.file_type().is_file(), code)?;
    let mut file = open_checked(path, &before, code)?;
    let mut header = [0u8; 100];
    match file.read_exact(&mut header) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Err(BackupError::rejected(code)),
        Err(e) => return Err(e.into()),
    }
    let magic_ok = header.get(..16) == Some(b"SQLite format 3\0".as_slice());
    let legacy = header.get(18..20) == Some([1u8, 1u8].as_slice());
    ensure(magic_ok && legacy, code)?;
    // A valid SQLite prefix can have trailing bytes the engine never reads. Require
    // a whole number of pages, and the precise declared length when authoritative
    // (SQLite file format, §§1.3.2 and 1.3.7). Older writers can leave a stale count.
    let page = match header.get(16..18) {
        Some([0, 1]) => 65_536,
        Some([hi, lo]) => u64::from(u16::from_be_bytes([*hi, *lo])),
        _ => return Err(BackupError::rejected(code)),
    };
    ensure(page >= 512 && page.is_power_of_two() && before.len().is_multiple_of(page), code)?;
    let Some([a, b, c, d]) = header.get(28..32) else { return Err(BackupError::rejected(code)) };
    let pages = u64::from(u32::from_be_bytes([*a, *b, *c, *d]));
    if pages != 0 && header.get(24..28) == header.get(92..96) {
        ensure(pages * page == before.len(), code)?;
    }
    ensure(signature(&file.metadata()?) == signature(&before), code)
}

/// fsync a directory.
pub fn fsync_directory(path: &Path) -> Result<()> {
    spud_store::fs::sync_dir(path)?;
    Ok(())
}

/// Python `_rename_noreplace`: `renameat2(RENAME_NOREPLACE)`; an existing
/// destination is `Rejected("snapshot_exists")`.
pub fn rename_noreplace(source: &Path, destination: &Path) -> Result<()> {
    use nix::fcntl::{AT_FDCWD, RenameFlags, renameat2};
    match renameat2(AT_FDCWD, source, AT_FDCWD, destination, RenameFlags::RENAME_NOREPLACE) {
        Ok(()) => Ok(()),
        Err(nix::errno::Errno::EEXIST) => Err(BackupError::rejected("snapshot_exists")),
        Err(e) => Err(e.into()),
    }
}

/// Sync and verification can outlast a deadline. Check again at the actual
/// publication boundary, while the caller can still discard its stage.
pub(crate) fn publish_before_deadline(
    source: &Path,
    destination: &Path,
    budget: &Budget,
    code: &'static str,
) -> Result<()> {
    budget.check(code)?;
    rename_noreplace(source, destination)
}

/// Refuse a restore/publication `parent` that is `tree` itself or lies inside
/// it (compared after resolving both), so a restore never writes its staging
/// directory or its result into the snapshot it reads.
pub(crate) fn ensure_outside(parent: &Path, tree: &Path, code: &'static str) -> Result<()> {
    let parent = fs::canonicalize(parent)?;
    let tree = fs::canonicalize(tree)?;
    ensure(!parent.starts_with(&tree), code)
}

/// `count` characters from `[a-z0-9_]` (Python `tempfile` name alphabet).
pub(crate) fn random_name(count: usize) -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_";
    let mut out = String::with_capacity(count);
    while out.len() < count {
        for byte in uuid::Uuid::new_v4().as_bytes() {
            if out.len() >= count {
                break;
            }
            // 252 = 7 * 36 + 0 is not a multiple of 37; reject the biased tail.
            if *byte < 222 {
                let idx = usize::from(*byte) % ALPHABET.len();
                if let Some(c) = ALPHABET.get(idx) {
                    out.push(char::from(*c));
                }
            }
        }
    }
    out
}

/// Random lowercase hex (Python `uuid.uuid4().hex` / `secrets.token_hex(16)`).
pub(crate) fn random_hex() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// Create a new `0700` directory (not recursive).
pub fn make_private_dir(path: &Path) -> Result<()> {
    fs::DirBuilder::new().mode(0o700).create(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Create `path` as a `0700` directory if missing (Python `mkdir(mode=0o700, exist_ok=True)`).
pub fn ensure_dir(path: &Path) -> Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Python `tempfile.mkdtemp(prefix=prefix, dir=parent)`: a new `0700`
/// directory with 8 random `[a-z0-9_]` characters after `prefix`.
pub fn mkdtemp(parent: &Path, prefix: &str) -> Result<PathBuf> {
    for _ in 0..100 {
        let candidate = parent.join(format!("{prefix}{}", random_name(8)));
        match make_private_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(BackupError::Io(e)) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(BackupError::Io(std::io::Error::from(ErrorKind::AlreadyExists)))
}

/// Create a new owner-only (`0600`) file with `O_EXCL|O_NOFOLLOW`.
pub fn create_new_private(path: &Path) -> Result<LeasedFile> {
    Ok(spud_store::fs::create_new_leased(path)?)
}

/// An anonymous leased read/write temporary file, created exclusively then
/// unlinked. The original name and inode stay reserved until every clone closes.
pub fn anonymous_file(directory: &Path) -> Result<LeasedFile> {
    for _ in 0..100 {
        let path = directory.join(format!(".tmp-{}", random_hex()));
        match spud_store::fs::create_new_leased(&path) {
            Ok(file) => {
                fs::remove_file(&path)?;
                return Ok(file);
            }
            Err(spud_store::StoreError::Io(e)) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(BackupError::Io(std::io::Error::from(ErrorKind::AlreadyExists)))
}

/// Remove a directory tree (symlink-attack safe in std on Linux).
pub fn remove_tree(path: &Path) -> Result<()> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Names in a directory, refusing more than `max` entries.
pub fn list_names(directory: &Path, max: usize, code: &'static str) -> Result<BTreeSet<OsString>> {
    let mut names = BTreeSet::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        names.insert(entry.file_name());
        ensure(names.len() <= max, code)?;
    }
    Ok(names)
}

/// A private temporary directory removed on drop (Python `TemporaryDirectory`).
#[derive(Debug)]
pub struct TempDir {
    path: Option<PathBuf>,
}

impl TempDir {
    /// Create under `parent` (or the system temporary directory).
    pub fn new(parent: Option<&Path>, prefix: &str) -> Result<TempDir> {
        let base = match parent {
            Some(p) => p.to_path_buf(),
            None => std::env::temp_dir(),
        };
        let base = std::path::absolute(base)?;
        Ok(TempDir { path: Some(mkdtemp(&base, prefix)?) })
    }

    /// The directory.
    pub fn path(&self) -> &Path {
        self.path.as_deref().unwrap_or(Path::new("/nonexistent"))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_dir_all(path);
        }
    }
}

/// Make `path` absolute without resolving symlinks (Python `Path.absolute()`).
pub fn absolute(path: &Path) -> Result<PathBuf> {
    Ok(std::path::absolute(path)?)
}

#[cfg(test)]
mod tests {
    mod lifetime_probe {
        include!("../../spud-store/tests/support/consumer_lifetimes.rs");
    }

    use super::*;

    fn tmp() -> tempfile::TempDir {
        tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
    }

    /// Ported from test_backup_bundle.py::test_negative_timestamp_and_atomic_no_replace (rename half).

    #[test]
    fn backup_streaming_and_returned_handles_exclude_sqlite_through_close() {
        for kind in 0..3 {
            let d = tmp();
            let path = d.path().join("input.sqlite");
            if kind != 2 {
                lifetime_probe::initialize(&path);
            }
            let p = path.clone();
            lifetime_probe::boundary(&path, move |ready, close| {
                if kind == 0 {
                    struct Paused {
                        ready: std::sync::mpsc::Sender<()>,
                        close: std::sync::mpsc::Receiver<()>,
                        paused: bool,
                    }
                    impl Write for Paused {
                        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                            if !self.paused {
                                self.paused = true;
                                self.ready.send(()).unwrap();
                                self.close.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
                            }
                            Ok(bytes.len())
                        }
                        fn flush(&mut self) -> std::io::Result<()> {
                            Ok(())
                        }
                    }
                    let mut out = Paused { ready, close, paused: false };
                    copy_checked(&p, Some(&mut out), 1024 * 1024, &Budget::default(), SNAPSHOT_COPY).unwrap();
                } else {
                    let file = if kind == 1 {
                        open_checked(&p, &lstat(&p).unwrap(), "changed").unwrap()
                    } else {
                        create_new_private(&p).unwrap()
                    };
                    let clone = file.try_clone().unwrap();
                    drop(file);
                    ready.send(()).unwrap();
                    close.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
                    drop(clone);
                }
            });
        }
    }
    #[test]
    fn test_negative_timestamp_and_atomic_no_replace() {
        let dir = tmp();
        let source = dir.path().join("source");
        let target = dir.path().join("target");
        make_private_dir(&source).unwrap();
        make_private_dir(&target).unwrap();
        let err = rename_noreplace(&source, &target).unwrap_err();
        assert_eq!(err.code(), "snapshot_exists");
        assert!(source.is_dir() && target.is_dir());
        let fresh = dir.path().join("fresh");
        rename_noreplace(&source, &fresh).unwrap();
        assert!(fresh.is_dir() && !source.exists());
    }

    #[test]
    fn expired_publication_leaves_the_stage_unpublished() {
        let dir = tmp();
        let source = dir.path().join("stage");
        let target = dir.path().join("final");
        make_private_dir(&source).unwrap();
        let expired = Budget::expired(std::sync::Arc::new(crate::SystemClock));
        let err = publish_before_deadline(&source, &target, &expired, "backup_deadline").unwrap_err();
        assert_eq!(err.code(), "backup_deadline");
        assert!(source.is_dir() && !target.exists());
    }

    #[test]
    fn copy_checked_hashes_and_bounds() {
        let dir = tmp();
        let path = dir.path().join("f");
        let mut f = create_new_private(&path).unwrap();
        f.write_all(b"hello").unwrap();
        drop(f);
        let budget = Budget::default();
        let mut out = Vec::new();
        let fact = copy_checked(&path, Some(&mut out), 5, &budget, SNAPSHOT_COPY).unwrap();
        assert_eq!(fact.size, 5);
        assert_eq!(fact.sha256, spud_proto::digest::sha256_hex(b"hello").as_str());
        assert_eq!(out, b"hello");
        assert_eq!(copy_checked(&path, None, 4, &budget, SNAPSHOT_COPY).unwrap_err().code(), "snapshot_file_limit");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(copy_checked(&path, None, 5, &budget, SNAPSHOT_COPY).unwrap_err().code(), "segment_permissions");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert_eq!(copy_checked(&link, None, 5, &budget, SNAPSHOT_COPY).unwrap_err().code(), "segment_permissions");
    }

    #[test]
    fn a_leased_read_refuses_a_link_in_an_ancestor() {
        let root = tmp();
        let actual = root.path().join("actual");
        make_private_dir(&actual).unwrap();
        make_private_dir(&actual.join("vault")).unwrap();
        let path = actual.join("vault/manifest.json");
        create_new_private(&path).unwrap().write_all(b"data").unwrap();
        let link = root.path().join("alias");
        std::os::unix::fs::symlink(&actual, &link).unwrap();
        let mut out = Vec::new();
        assert!(
            copy_checked(&link.join("vault/manifest.json"), Some(&mut out), 4, &Budget::default(), SNAPSHOT_COPY)
                .is_err()
        );
        assert!(out.is_empty());
        copy_checked(&path, Some(&mut out), 4, &Budget::default(), SNAPSHOT_COPY).unwrap();
        assert_eq!(out, b"data");
    }

    #[test]
    fn rollback_header_accepts_large_pages_and_respects_legacy_counts() {
        let d = tmp();
        let path = d.path().join("image");
        let write = |page: u16, count: u32, version: u32, len: usize| {
            let mut bytes = vec![0; len];
            bytes[..16].copy_from_slice(b"SQLite format 3\0");
            bytes[16..18].copy_from_slice(&page.to_be_bytes());
            bytes[18..20].fill(1);
            bytes[24..28].copy_from_slice(&10_u32.to_be_bytes());
            bytes[28..32].copy_from_slice(&count.to_be_bytes());
            bytes[92..96].copy_from_slice(&version.to_be_bytes());
            spud_store::fs::write_private_file_atomic(&path, &bytes).unwrap();
            require_rollback_header(&path, "sqlite_integrity")
        };
        write(1, 1, 10, 65_536).unwrap();
        write(512, 1, 9, 1024).unwrap();
        write(512, 0, 10, 1024).unwrap();
        for (page, count, version, len) in [
            (1, 1, 10, 512),
            (512, 1, 10, 1024),
            (512, 2, 10, 512),
            (512, 0, 9, 513),
            (768, 2, 10, 1536),
            (256, 2, 10, 512),
        ] {
            assert_eq!(write(page, count, version, len).unwrap_err().code(), "sqlite_integrity");
        }
    }

    #[test]
    fn mkdtemp_names_and_modes() {
        let dir = tmp();
        let a = mkdtemp(dir.path(), ".backup-v2-").unwrap();
        let name = a.file_name().unwrap().to_str().unwrap().to_owned();
        let suffix = name.strip_prefix(".backup-v2-").unwrap();
        assert_eq!(suffix.len(), 8);
        assert!(suffix.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'));
        assert_eq!(lstat(&a).unwrap().mode() & 0o777, 0o700);
    }
}
