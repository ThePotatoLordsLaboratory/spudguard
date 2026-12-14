//! Private-file helpers: metadata checks (lstat only), `O_EXCL` creation,
//! atomic replace, directory fsync and bounded reads.
//!
//! Rules (Python parity: `intake.py:301-313`, `defense.py:191-203`,
//! `archive_segments.private`, and the fix for `retention.private_file`):
//! - existing files are checked with `lstat` only: no descriptor is opened;
//! - new files are created with `O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC`, mode 0600;
//! - helpers serialize their full descriptor lifetime with SQLite opening;
//!   returned append handles retain raw-file leases. Database and companion
//!   names/inodes are excluded in both directions ([`crate::registry`]).

use crate::error::StoreError;
use crate::registry::{self, Inode};
use nix::libc;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Permission bits, without file type.
pub fn perm_bits(meta: &Metadata) -> u32 {
    meta.mode() & 0o7777
}

/// The real user ID (Python `os.getuid()`).
pub fn current_uid() -> u32 {
    nix::unistd::getuid().as_raw()
}

/// `(st_dev, st_ino)` of metadata.
pub fn inode_of(meta: &Metadata) -> Inode {
    (meta.dev(), meta.ino())
}

/// What a private file's permission bits may be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModeRule {
    /// Exactly `0600` (read-write databases and state files).
    ExactlyOwnerRw,
    /// Owner-readable, no group/other bits, no setuid/setgid/sticky (`0600` or `0400`).
    OwnerOnly,
}

/// An lstat that lands while its target is being unlinked or replaced by a rename (SQLite
/// deleting a `-journal`, another process's atomic write) reports the outgoing inode, with
/// zero links. The name already means something else: look again, so that a file on its way
/// out is never judged (as hard linked) in place of the one that is there, nor called missing.
/// The wait (about 50 ms at most) is for an unlinking thread the scheduler stopped half way.
fn lstat(path: &Path) -> Result<Metadata, StoreError> {
    for look in 0..64 {
        match fs::symlink_metadata(path) {
            Ok(m) if m.nlink() == 0 && look < 16 => std::thread::yield_now(),
            Ok(m) if m.nlink() == 0 => std::thread::sleep(std::time::Duration::from_millis(1)),
            Ok(m) => return Ok(m),
            Err(e) if e.kind() == ErrorKind::NotFound => return Err(StoreError::Missing),
            Err(e) => return Err(StoreError::Io(e)),
        }
    }
    Err(StoreError::PathChanged)
}

/// lstat a directory and require: real directory (not a symlink), owned by
/// the current user, no group/other permission bits.
pub fn check_private_dir(path: &Path) -> Result<Metadata, StoreError> {
    let meta = lstat(path)?;
    if meta.file_type().is_symlink() {
        return Err(StoreError::Symlink);
    }
    if !meta.is_dir() || meta.uid() != current_uid() || perm_bits(&meta) & 0o077 != 0 {
        return Err(StoreError::ParentDirectory);
    }
    Ok(meta)
}

/// Create `path` (and missing ancestors) as `0700` directories if needed,
/// then [`check_private_dir`] it.
pub fn ensure_private_dir(path: &Path) -> Result<Metadata, StoreError> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::DirBuilder::new().recursive(true).mode(0o700).create(path)?;
        }
        Err(e) => return Err(StoreError::Io(e)),
    }
    check_private_dir(path)
}

/// Validate existing-file metadata (from lstat) against the private-file rules.
pub fn check_private_meta(meta: &Metadata, rule: ModeRule) -> Result<(), StoreError> {
    if meta.file_type().is_symlink() {
        return Err(StoreError::Symlink);
    }
    if !meta.is_file() {
        return Err(StoreError::NotRegular);
    }
    if meta.uid() != current_uid() {
        return Err(StoreError::WrongOwner);
    }
    let bits = perm_bits(meta);
    let ok = match rule {
        ModeRule::ExactlyOwnerRw => bits == 0o600,
        ModeRule::OwnerOnly => bits & 0o7077 == 0 && bits & 0o400 != 0,
    };
    if !ok {
        return Err(StoreError::BadMode);
    }
    if meta.nlink() != 1 {
        return Err(StoreError::HardLinked);
    }
    Ok(())
}

/// lstat-only check of an existing private file. Never opens a descriptor.
///
/// Invariant: here [`StoreError::PathChanged`] means one thing only, that every look the
/// private `lstat` allows saw `nlink == 0` at this name: a file on its way out. It never stands
/// for a file that is there but was replaced, mislinked or otherwise unsafe; each of those has
/// its own code. `db::check_companions` and `capacity::usage_at` rely on it to count a companion
/// as [`StoreError::Missing`], so a new reason to refuse a file here needs a different code.
pub fn check_private_file(path: &Path, rule: ModeRule) -> Result<Metadata, StoreError> {
    let meta = lstat(path)?;
    check_private_meta(&meta, rule)?;
    Ok(meta)
}

/// Create a new, empty, owner-only (`0600`) file with
/// `O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC`, then close it. Returns its inode.
/// Fails with `ErrorKind::AlreadyExists` (as [`StoreError::Io`]) if anything
/// exists at `path`; it never opens an existing file. Reserved database and
/// companion names instead return [`StoreError::OpenDbInode`].
pub fn create_private_file_excl(path: &Path) -> Result<Inode, StoreError> {
    let op = registry::operation();
    create_private_file_excl_with(path, &op)
}

pub(crate) fn create_private_file_excl_with(path: &Path, op: &registry::Operation) -> Result<Inode, StoreError> {
    op.raw_check(path, None)?;
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    #[cfg(test)]
    crate::concurrency_tests::hook("raw_open");
    #[cfg(test)]
    crate::concurrency_tests::raw_fault()?;
    let meta = file.metadata()?;
    if perm_bits(&meta) != 0o600 {
        // A restrictive umask may have removed bits; set exactly 0600.
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    let meta = file.metadata()?;
    check_private_meta(&meta, ModeRule::ExactlyOwnerRw)?;
    let inode = inode_of(&meta);
    drop(file);
    // A one-component relative name has an empty parent: sync the working
    // directory (as the registry names it) rather than fail after creation.
    if let Some(parent) = path.parent() {
        sync_dir(if parent.as_os_str().is_empty() { Path::new(".") } else { parent })?;
    }
    Ok(inode)
}

/// fsync a directory (after create/rename). Opens the directory itself, never a file.
pub fn sync_dir(path: &Path) -> Result<(), StoreError> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    dir.sync_all()?;
    Ok(())
}

/// Read a private file of at most `max_bytes`. Refuses symlinks, foreign or
/// wide-mode files, hard links, files open as a database in this process, and
/// files that change identity between lstat and open.
pub fn read_private_file_bounded(path: &Path, max_bytes: u64, rule: ModeRule) -> Result<Vec<u8>, StoreError> {
    let op = registry::operation();
    let before = check_private_file(path, rule)?;
    op.raw_check(path, Some(inode_of(&before)))?;
    if before.len() > max_bytes {
        return Err(StoreError::TooLarge);
    }
    #[cfg(test)]
    crate::concurrency_tests::hook("raw_checked");
    let file =
        OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC).open(path)?;
    let (file, opened) = validate_opened(file, &op, path)?;
    #[cfg(test)]
    crate::concurrency_tests::hook("raw_open");
    #[cfg(test)]
    crate::concurrency_tests::raw_fault()?;
    if inode_of(&opened) != inode_of(&before) {
        return Err(StoreError::PathChanged);
    }
    let mut out = Vec::new();
    file.take(max_bytes.saturating_add(1)).read_to_end(&mut out)?;
    if out.len() as u64 > max_bytes {
        return Err(StoreError::TooLarge);
    }
    Ok(out)
}

/// Read a trusted configuration file (e.g. `/etc/spudguard/*.toml|json`) of at
/// most `max_bytes`: regular file (no symlink), owned by root or the current
/// user, not group- or world-writable, single link, its parent directory
/// owned by root or the current user and not group/world-writable, identity
/// unchanged between lstat and open. Returns the bytes and their sha256 hex
/// (record it in cases/receipts, RUST-AND-REA-PROGRAM.md 3.6.6).
pub fn read_trusted_config(path: &Path, max_bytes: u64) -> Result<(Vec<u8>, String), StoreError> {
    use sha2::{Digest, Sha256};
    let op = registry::operation();
    let me = current_uid();
    let trusted_owner = |uid: u32| uid == 0 || uid == me;
    let parent = path.parent().ok_or(StoreError::InvalidPath)?;
    let pmeta = lstat(parent)?;
    if pmeta.file_type().is_symlink() {
        return Err(StoreError::Symlink);
    }
    if !pmeta.is_dir() || !trusted_owner(pmeta.uid()) || perm_bits(&pmeta) & 0o022 != 0 {
        return Err(StoreError::ParentDirectory);
    }
    let before = lstat(path)?;
    if before.file_type().is_symlink() {
        return Err(StoreError::Symlink);
    }
    if !before.is_file() {
        return Err(StoreError::NotRegular);
    }
    if !trusted_owner(before.uid()) {
        return Err(StoreError::WrongOwner);
    }
    if perm_bits(&before) & 0o7022 != 0 {
        return Err(StoreError::BadMode);
    }
    if before.nlink() != 1 {
        return Err(StoreError::HardLinked);
    }
    op.raw_check(path, Some(inode_of(&before)))?;
    if before.len() > max_bytes {
        return Err(StoreError::TooLarge);
    }
    #[cfg(test)]
    crate::concurrency_tests::hook("raw_checked");
    let file =
        OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC).open(path)?;
    let (file, opened) = validate_opened(file, &op, path)?;
    #[cfg(test)]
    crate::concurrency_tests::hook("raw_open");
    #[cfg(test)]
    crate::concurrency_tests::raw_fault()?;
    if inode_of(&opened) != inode_of(&before) {
        return Err(StoreError::PathChanged);
    }
    let mut out = Vec::new();
    file.take(max_bytes.saturating_add(1)).read_to_end(&mut out)?;
    if out.len() as u64 > max_bytes {
        return Err(StoreError::TooLarge);
    }
    let digest = hex::encode(Sha256::digest(&out));
    Ok((out, digest))
}

/// Atomically replace (or create) a private `0600` file: write a fresh
/// `O_EXCL` temporary in the same directory, fsync, rename over `path`,
/// fsync the directory. Refuses if `path` is currently open as a database
/// in this process or is not a private regular file.
pub fn write_private_file_atomic(path: &Path, data: &[u8]) -> Result<(), StoreError> {
    let parent = path.parent().ok_or(StoreError::InvalidPath)?;
    write_private_file_atomic_in(parent, path, data)
}

fn write_private_file_atomic_in(parent: &Path, path: &Path, data: &[u8]) -> Result<(), StoreError> {
    let op = registry::operation();
    let name = path.file_name().ok_or(StoreError::InvalidPath)?;
    check_private_dir(parent)?;
    match check_private_file(path, ModeRule::OwnerOnly) {
        Ok(meta) => op.raw_check(path, Some(inode_of(&meta)))?,
        Err(StoreError::Missing) => op.raw_check(path, None)?,
        Err(e) => return Err(e),
    }
    #[cfg(test)]
    crate::concurrency_tests::hook("atomic_checked");
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    let suffix = unique_suffix();
    #[cfg(test)]
    let suffix = crate::concurrency_tests::ATOMIC_TEMP_SUFFIX.with(|next| next.take().unwrap_or(suffix));
    tmp_name.push(format!(".tmp-{}-{suffix}", std::process::id()));
    let tmp: PathBuf = parent.join(tmp_name);
    let mut created = false;
    let result = (|| -> Result<(), StoreError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)?;
        created = true;
        #[cfg(test)]
        crate::concurrency_tests::raw_fault()?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        sync_dir(parent)
    })();
    if created && result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn unique_suffix() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::from(d.subsec_nanos()))
        .unwrap_or(0);
    nanos ^ COUNTER.fetch_add(1, Ordering::Relaxed).rotate_left(32)
}

/// Open a file for append-only writing (e.g. a nonce ledger), creating it
/// `0600` with `O_EXCL` if missing. Refuses database inodes and unsafe files.
/// The returned lease blocks SQLite open/attach with [`StoreError::RawFileInUse`]
/// until it and every clone are dropped.
pub fn open_private_append(path: &Path) -> Result<PrivateAppend, StoreError> {
    let op = registry::operation();
    let parent = path.parent().ok_or(StoreError::InvalidPath)?;
    check_private_dir(parent)?;
    let before = match check_private_file(path, ModeRule::ExactlyOwnerRw) {
        Ok(meta) => {
            op.raw_check(path, Some(inode_of(&meta)))?;
            inode_of(&meta)
        }
        Err(StoreError::Missing) => create_private_file_excl_with(path, &op)?,
        Err(e) => return Err(e),
    };
    let lease = Arc::new(op.raw_lease(path, before)?);
    #[cfg(test)]
    crate::concurrency_tests::hook("raw_checked");
    let file = OpenOptions::new().append(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path)?;
    let (file, opened) = validate_opened(file, &op, path)?;
    #[cfg(test)]
    crate::concurrency_tests::hook("raw_open");
    #[cfg(test)]
    crate::concurrency_tests::raw_fault()?;
    if inode_of(&opened) != before {
        return Err(StoreError::PathChanged);
    }
    Ok(LeasedFile { file: Some(file), lease: Some(lease) })
}

/// Compatibility name for append-only handles returned by [`open_private_append`].
/// The descriptor access mode remains append-only.
pub type PrivateAppend = LeasedFile;

/// A streaming descriptor with a raw-file lease. Access mode is fixed by its opener. SQLite open/attach refuses its
/// inode and name until **every clone** closes. The file closes before the
/// lease is released, including unwind/error paths. No conversion to `File`,
/// `OwnedFd`, or borrowed file is exposed because that would escape the lease.
///
/// ```compile_fail
/// use std::os::fd::AsRawFd;
/// let file = spud_store::fs::open_regular_reader(std::path::Path::new("input")).unwrap();
/// let fd = file.as_raw_fd(); // escaping descriptors cannot retain the lease
/// ```
/// ```compile_fail
/// let file = spud_store::fs::open_private_append(std::path::Path::new("state")).unwrap();
/// let raw: std::fs::File = file.into();
/// ```
#[derive(Debug)]
pub struct LeasedFile {
    file: Option<File>,
    lease: Option<Arc<registry::RawGuard>>,
}

impl Drop for LeasedFile {
    fn drop(&mut self) {
        let _closing = registry::closing_raw();
        drop(self.file.take());
        #[cfg(test)]
        crate::concurrency_tests::hook("raw_closed_before_lease");
        drop(self.lease.take());
    }
}

impl LeasedFile {
    #[expect(clippy::expect_used, reason = "file is taken only by Drop")]
    fn file(&self) -> &File {
        self.file.as_ref().expect("live LeasedFile")
    }
    #[expect(clippy::expect_used, reason = "file is taken only by Drop")]
    fn file_mut(&mut self) -> &mut File {
        self.file.as_mut().expect("live LeasedFile")
    }
    #[expect(clippy::expect_used, reason = "lease is taken only by Drop")]
    fn lease(&self) -> &Arc<registry::RawGuard> {
        self.lease.as_ref().expect("live LeasedFile")
    }
    /// Duplicate the descriptor, retaining its lease.
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self { file: Some(self.file().try_clone()?), lease: Some(self.lease().clone()) })
    }
    /// File metadata.
    pub fn metadata(&self) -> io::Result<Metadata> {
        self.file().metadata()
    }
    /// Flush data and metadata to disk.
    pub fn sync_all(&self) -> io::Result<()> {
        self.file().sync_all()
    }
    /// Flush file data to disk.
    pub fn sync_data(&self) -> io::Result<()> {
        self.file().sync_data()
    }
    /// Resize the file (the same semantics as `File::set_len`).
    pub fn set_len(&self, size: u64) -> io::Result<()> {
        self.file().set_len(size)
    }
    /// Set file permissions.
    pub fn set_permissions(&self, perm: fs::Permissions) -> io::Result<()> {
        self.file().set_permissions(perm)
    }
    /// Take a blocking exclusive file lock.
    pub fn lock(&self) -> io::Result<()> {
        self.file().lock()
    }
    /// Try an exclusive file lock without blocking.
    pub fn try_lock(&self) -> Result<(), fs::TryLockError> {
        self.file().try_lock()
    }
    /// Take a blocking shared file lock.
    pub fn lock_shared(&self) -> io::Result<()> {
        self.file().lock_shared()
    }
    /// Try a shared file lock without blocking.
    pub fn try_lock_shared(&self) -> Result<(), fs::TryLockError> {
        self.file().try_lock_shared()
    }
    /// Release a file lock.
    pub fn unlock(&self) -> io::Result<()> {
        self.file().unlock()
    }
}

impl Read for LeasedFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.file_mut().read(buf)
    }
    fn read_vectored(&mut self, bufs: &mut [io::IoSliceMut<'_>]) -> io::Result<usize> {
        self.file_mut().read_vectored(bufs)
    }
}
impl Write for LeasedFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file_mut().write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file_mut().flush()
    }
    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        self.file_mut().write_vectored(bufs)
    }
}
impl Seek for LeasedFile {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.file_mut().seek(pos)
    }
}
impl Read for &LeasedFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.file().read(buf)
    }
}
impl Write for &LeasedFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file().write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file().flush()
    }
}
impl Seek for &LeasedFile {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.file().seek(pos)
    }
}
impl std::os::unix::fs::FileExt for LeasedFile {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        std::os::unix::fs::FileExt::read_at(self.file(), buf, offset)
    }
    fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<usize> {
        std::os::unix::fs::FileExt::write_at(self.file(), buf, offset)
    }
}

/// Open a regular file for streaming reads, without imposing private-file modes.
/// Callers must retain their own permission/content validations. This helper
/// rejects symlinks and identity changes and excludes SQLite for the entire
/// returned handle/clone lifetime. Memory usage does not depend on file size.
pub fn open_regular_reader(path: &Path) -> Result<LeasedFile, StoreError> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let name = path.file_name().ok_or(StoreError::InvalidPath)?;
    // Directory descriptors cannot release SQLite regular-file locks. Holding
    // the parent also binds registry names to the same directory used by openat.
    let dir = nix::fcntl::open(
        parent,
        nix::fcntl::OFlag::O_PATH | nix::fcntl::OFlag::O_DIRECTORY | nix::fcntl::OFlag::O_CLOEXEC,
        nix::sys::stat::Mode::empty(),
    )
    .map_err(errno_io)?;
    open_regular_reader_at(std::os::fd::AsFd::as_fd(&dir), name)
}

/// An explicitly selected directory for reading a release's relative members. Every
/// child directory stays bound to an open descriptor while opening its successor.
pub struct ReaderDirectory(std::os::fd::OwnedFd);

impl ReaderDirectory {
    fn flags() -> nix::fcntl::OFlag {
        use nix::fcntl::OFlag;
        OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW
    }

    /// Pin the selected directory. Its final component must be a directory itself.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        nix::fcntl::open(path, Self::flags(), nix::sys::stat::Mode::empty()).map(Self).map_err(errno_io)
    }

    /// Pin the directory at an absolute path. A symlink is refused in every component, not
    /// only the last: each is opened relative to the descriptor of the one before it.
    pub fn open_without_links(path: &Path) -> Result<Self, StoreError> {
        use nix::errno::Errno;
        use std::path::Component;
        let mut components = path.components();
        if components.next() != Some(Component::RootDir) {
            return Err(StoreError::InvalidPath);
        }
        let mut directory = Self::open(Path::new("/"))?;
        for component in components {
            let Component::Normal(name) = component else { return Err(StoreError::InvalidPath) };
            let opened = nix::fcntl::openat(&directory.0, name, Self::flags(), nix::sys::stat::Mode::empty());
            directory = Self(opened.map_err(|e| match e {
                Errno::ENOENT => StoreError::Missing,
                // A symlink, or no directory.
                Errno::ENOTDIR | Errno::ELOOP => StoreError::ParentDirectory,
                e => errno_io(e),
            })?);
        }
        Ok(directory)
    }

    /// `fstat` of the pinned directory itself.
    pub fn metadata(&self) -> Result<Metadata, StoreError> {
        Ok(File::from(self.0.try_clone()?).metadata()?)
    }

    /// The names in the pinned directory, in no order. [`StoreError::TooLarge`] if there are
    /// more than `max`.
    pub fn names(&self, max: usize) -> Result<Vec<std::ffi::OsString>, StoreError> {
        let mut names = Vec::new();
        for entry in fs::read_dir(self.pinned_path())? {
            let entry = entry?;
            if names.len() >= max {
                return Err(StoreError::TooLarge);
            }
            names.push(entry.file_name());
        }
        Ok(names)
    }

    /// lstat of one name in the pinned directory. Opens nothing, so it proves nothing about what
    /// [`ReaderDirectory::member`] opens under that name later.
    pub fn member_lstat(&self, name: &std::ffi::OsStr) -> Result<Metadata, StoreError> {
        let mut components = Path::new(name).components();
        match (components.next(), components.next()) {
            (Some(std::path::Component::Normal(only)), None) => lstat(&self.pinned_path().join(only)),
            _ => Err(StoreError::InvalidPath),
        }
    }

    /// Names the open descriptor, wherever its directory has been moved meanwhile: std lists and
    /// looks at a pathname only.
    fn pinned_path(&self) -> PathBuf {
        use std::os::fd::AsRawFd;
        PathBuf::from(format!("/proc/self/fd/{}", self.0.as_raw_fd()))
    }

    /// Walk normal components only. Symlinks are refused at each level. The
    /// final regular file uses the same SQLite exclusions as an explicit file.
    pub fn member(&self, path: &Path) -> Result<LeasedFile, StoreError> {
        use std::os::fd::AsFd;
        let mut components = path.components().peekable();
        let mut directory = None;
        while let Some(component) = components.next() {
            let std::path::Component::Normal(name) = component else { return Err(StoreError::InvalidPath) };
            let parent = directory.as_ref().unwrap_or(&self.0).as_fd();
            if components.peek().is_none() {
                return open_regular_reader_at(parent, name);
            }
            directory = Some(nix::fcntl::openat(parent, name, Self::flags(), nix::sys::stat::Mode::empty()).map_err(errno_io)?);
        }
        Err(StoreError::InvalidPath)
    }
}

/// Keep the checked parent alive throughout a private read or replacement.
/// No caller-supplied directory is re-resolved after the walk.
pub(crate) struct PinnedPrivateFile<'a> {
    dir: ReaderDirectory,
    name: &'a std::ffi::OsStr,
}

impl<'a> PinnedPrivateFile<'a> {
    pub(crate) fn at(path: &'a Path) -> Result<Self, StoreError> {
        let name = path.file_name().ok_or(StoreError::InvalidPath)?;
        // Apply the same raw-segment checks as other private state paths.
        let absolute = if path.is_absolute() { path.to_owned() } else { std::env::current_dir()?.join(path) };
        let checked = crate::DbPath::new(absolute)?;
        let dir = ReaderDirectory::open_without_links(checked.parent())?;
        Ok(Self { dir, name })
    }

    // Keep the final dot explicit. lstat and directory fsync with O_NOFOLLOW
    // must operate on the directory, not the procfs descriptor link itself.
    fn parent(&self) -> PathBuf {
        self.dir.pinned_path().join(".")
    }

    // Lock the pinned directory, never a file that could be replaced by rename.
    // Opening "." relative to the checked directory cannot touch a database inode.
    // The directory must be private before its lock is taken, as before a read: a lock on a
    // folder others can write in would guard nothing.
    pub(crate) fn try_lock_parent(&self) -> Result<File, StoreError> {
        use nix::fcntl::{OFlag, openat};
        check_private_dir(&self.parent()).map_err(|e| match e {
            // An unavailable descriptor path is not evidence of an absent file.
            StoreError::Missing => StoreError::ParentDirectory,
            other => other,
        })?;
        let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        let dir = File::from(openat(&self.dir.0, ".", flags, nix::sys::stat::Mode::empty()).map_err(errno_io)?);
        dir.try_lock().map_err(|err| match err {
            fs::TryLockError::WouldBlock => StoreError::Busy,
            fs::TryLockError::Error(err) => StoreError::Io(err),
        })?;
        Ok(dir)
    }

    pub(crate) fn read_bounded(&self, max_bytes: u64) -> Result<Vec<u8>, StoreError> {
        let parent = self.parent();
        check_private_dir(&parent).map_err(|e| match e {
            // An unavailable descriptor path is not evidence of an absent file.
            StoreError::Missing => StoreError::ParentDirectory,
            other => other,
        })?;
        read_private_file_bounded(&parent.join(self.name), max_bytes, ModeRule::OwnerOnly)
    }

    pub(crate) fn write_atomic(&self, data: &[u8]) -> Result<(), StoreError> {
        let parent = self.parent();
        write_private_file_atomic_in(&parent, &parent.join(self.name), data)
    }
}

/// Descriptor-relative variant of [`open_regular_reader`]. `name` must be one
/// normal component. Does not reopen the parent through a pathname, and works
/// with search-only directories. No descriptor can escape its lifetime lease.
pub fn open_regular_reader_at(
    dir: std::os::fd::BorrowedFd<'_>,
    name: &std::ffi::OsStr,
) -> Result<LeasedFile, StoreError> {
    use nix::fcntl::{AtFlags, OFlag, openat};
    use nix::sys::stat::{Mode, fstat, fstatat};
    if !matches!(Path::new(name).components().next(), Some(std::path::Component::Normal(_)))
        || Path::new(name).components().count() != 1
    {
        return Err(StoreError::InvalidPath);
    }
    let op = registry::operation();
    let parent = fstat(dir).map_err(errno_io)?;
    let parent_inode = (parent.st_dev, parent.st_ino);
    let before = fstatat(dir, name, AtFlags::AT_SYMLINK_NOFOLLOW).map_err(errno_io)?;
    if before.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(StoreError::NotRegular);
    }
    let inode = (before.st_dev, before.st_ino);
    op.raw_check_at(parent_inode, name, Some(inode))?;
    #[cfg(test)]
    crate::concurrency_tests::hook("reader_checked");
    let fd = openat(
        dir,
        name,
        OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC | OFlag::O_NOCTTY,
        Mode::empty(),
    )
    .map_err(errno_io)?;
    let file = File::from(fd);
    // Before ANY fallible validation or callback, establish that closing this
    // actual descriptor is safe. A swapped name may have opened a pre-existing
    // live database. On that exceptional path retain the fd until process exit;
    // returning an error and dropping it would release the database's locks.
    let opened = match file.metadata() {
        Ok(m) => m,
        Err(e) => {
            std::mem::forget(file);
            return Err(e.into());
        }
    };
    if let Err(e) = op.raw_check_at(parent_inode, name, Some(inode_of(&opened))) {
        std::mem::forget(file);
        return Err(e);
    }
    if inode_of(&opened) != inode || !opened.is_file() {
        return Err(StoreError::PathChanged);
    }
    let lease = Arc::new(op.raw_lease_at(parent_inode, name, inode)?);
    #[cfg(test)]
    crate::concurrency_tests::hook("reader_open");
    #[cfg(test)]
    crate::concurrency_tests::raw_fault()?;
    Ok(LeasedFile { file: Some(file), lease: Some(lease) })
}

fn errno_io(e: nix::errno::Errno) -> StoreError {
    io::Error::from_raw_os_error(e as i32).into()
}

/// Create a fresh regular file with read/write access, `O_EXCL|O_NOFOLLOW`,
/// initially mode `0600`. Refuses reserved database/companion names, including
/// absent companions. The returned handle reserves its name and inode until
/// every clone closes, even if the file is subsequently renamed or unlinked.
/// Parent permissions remain the caller's policy.
pub fn create_new_leased(path: &Path) -> Result<LeasedFile, StoreError> {
    let op = registry::operation();
    op.raw_check(path, None)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let inode = match file.metadata() {
        Ok(m) => inode_of(&m),
        Err(e) => {
            std::mem::forget(file);
            return Err(e.into());
        }
    };
    let lease = Arc::new(op.raw_lease(path, inode)?);
    #[cfg(test)]
    crate::concurrency_tests::hook("leased_create");
    #[cfg(test)]
    crate::concurrency_tests::raw_fault()?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(LeasedFile { file: Some(file), lease: Some(lease) })
}

// A path may have been replaced with a live database after its pre-open check.
// Never close such a descriptor, even on metadata failure. Retention until
// process exit is deliberate fail-closed behavior on exceptional replacement.
fn validate_opened(file: File, op: &registry::Operation, path: &Path) -> Result<(File, Metadata), StoreError> {
    let opened = match file.metadata() {
        Ok(m) => m,
        Err(e) => {
            std::mem::forget(file);
            return Err(e.into());
        }
    };
    if let Err(e) = op.raw_check(path, Some(inode_of(&opened))) {
        std::mem::forget(file);
        return Err(e);
    }
    Ok((file, opened))
}
