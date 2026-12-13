//! Descriptor-relative, no-follow filesystem access (safe nix APIs only).
//!
//! Ported from `collector._open`: walk each path component with
//! `O_PATH|O_DIRECTORY|O_NOFOLLOW` directory descriptors, so a swapped ancestor
//! or a symlink cannot redirect the open, and search-only (`--x`) parents work.
//!
//! Lock rule (CONVENTIONS §5): before a descriptor is opened on a file, its
//! identity is taken with `fstatat(AT_SYMLINK_NOFOLLOW)` and refused if it is
//! open as a database in this process. Streaming handles retain a spud-store
//! lifetime lease that excludes SQLite open/attach through actual close, because
//! closing *any* descriptor on that inode would drop SQLite's POSIX locks.

use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag, openat};
use nix::sys::stat::{Mode, fstatat};
use spud_store::fs::LeasedFile;
use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

/// Check the configured state's ancestry as written, starting at `/`.
pub(crate) fn state_path_trusted(state_dir: &Path) -> std::io::Result<bool> {
    check_state_ancestry(state_dir, Path::new("/"), nix::unistd::geteuid().as_raw())
}

#[cfg(test)]
pub(crate) fn state_path_trusted_from(state_dir: &Path, start: &Path) -> std::io::Result<bool> {
    check_state_ancestry(state_dir, start, nix::unistd::geteuid().as_raw())
}

fn check_state_ancestry(state_dir: &Path, start: &Path, uid: u32) -> std::io::Result<bool> {
    check_state_ancestry_with(state_dir, start, uid, |_, meta| meta.uid())
}

fn check_state_ancestry_with(
    state_dir: &Path,
    start: &Path,
    uid: u32,
    owner_of: impl Fn(&Path, &std::fs::Metadata) -> u32,
) -> std::io::Result<bool> {
    // Path::components normalizes interior `.` components, so inspect the spelling first.
    if !state_dir.is_absolute()
        || state_dir.as_os_str().as_bytes().split(|&byte| byte == b'/').any(|part| part == b"." || part == b"..")
    {
        return Ok(false);
    }
    let Ok(relative) = state_dir.strip_prefix(start) else { return Ok(false) };
    let mut entries = relative.iter().peekable();
    if entries.peek().is_none() {
        return Ok(true);
    }

    let mut dir = start.to_path_buf();
    loop {
        let meta = std::fs::symlink_metadata(&dir)?;
        let owner = owner_of(&dir, &meta);
        if !meta.is_dir() || (owner != 0 && owner != uid) {
            return Ok(false);
        }
        let writable = meta.mode() & 0o022 != 0;
        let Some(entry) = entries.next() else {
            return Ok(!writable);
        };
        // A sticky writable parent is allowed only with a trusted child owner,
        // which the next iteration checks along with the child's type and mode.
        if writable && meta.mode() & 0o1000 == 0 {
            return Ok(false);
        }
        dir.push(entry);
    }
}

/// Maximum path length handled (bytes).
pub const MAX_PATH_BYTES: usize = 4096;
/// Maximum number of path components walked.
pub const MAX_COMPONENTS: usize = 64;

/// What a directory entry is (from lstat semantics; links are never followed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileKind {
    /// Regular file.
    Regular,
    /// Directory.
    Directory,
    /// Symbolic link (never followed).
    Symlink,
    /// FIFO, socket, block or character device (never opened).
    Other,
}

impl FileKind {
    /// Storage/wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            FileKind::Regular => "file",
            FileKind::Directory => "dir",
            FileKind::Symlink => "symlink",
            FileKind::Other => "other",
        }
    }

    /// Parse the storage name.
    pub fn parse(s: &str) -> Option<FileKind> {
        match s {
            "file" => Some(FileKind::Regular),
            "dir" => Some(FileKind::Directory),
            "symlink" => Some(FileKind::Symlink),
            "other" => Some(FileKind::Other),
            _ => None,
        }
    }

    fn from_mode(mode: u32) -> FileKind {
        match mode & 0o170000 {
            0o100000 => FileKind::Regular,
            0o040000 => FileKind::Directory,
            0o120000 => FileKind::Symlink,
            _ => FileKind::Other,
        }
    }
}

/// The metadata the agent records (never content).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    /// `st_dev`.
    pub dev: u64,
    /// `st_ino`.
    pub ino: u64,
    /// Full `st_mode` (type and permission bits).
    pub mode: u32,
    /// Link count.
    pub nlink: u64,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
    /// Size in bytes.
    pub size: u64,
    /// Modification time in nanoseconds.
    pub mtime_ns: i64,
    /// Status-change time in nanoseconds.
    pub ctime_ns: i64,
}

fn ns(secs: i64, nanos: i64) -> i64 {
    secs.saturating_mul(1_000_000_000).saturating_add(nanos)
}

impl Stat {
    /// From a raw `stat` (nix `FileStat`).
    pub fn from_raw(st: &nix::sys::stat::FileStat) -> Stat {
        #[allow(clippy::unnecessary_cast)]
        Stat {
            dev: st.st_dev as u64,
            ino: st.st_ino as u64,
            mode: st.st_mode as u32,
            nlink: st.st_nlink as u64,
            uid: st.st_uid,
            gid: st.st_gid,
            size: u64::try_from(st.st_size).unwrap_or(0),
            mtime_ns: ns(st.st_mtime as i64, st.st_mtime_nsec as i64),
            ctime_ns: ns(st.st_ctime as i64, st.st_ctime_nsec as i64),
        }
    }

    /// From std metadata (of an open descriptor).
    pub fn from_meta(m: &std::fs::Metadata) -> Stat {
        Stat {
            dev: m.dev(),
            ino: m.ino(),
            mode: m.mode(),
            nlink: m.nlink(),
            uid: m.uid(),
            gid: m.gid(),
            size: m.size(),
            mtime_ns: ns(m.mtime(), m.mtime_nsec()),
            ctime_ns: ns(m.ctime(), m.ctime_nsec()),
        }
    }

    /// Entry kind.
    pub fn kind(&self) -> FileKind {
        FileKind::from_mode(self.mode)
    }

    /// Permission bits only.
    pub fn perm(&self) -> u32 {
        self.mode & 0o7777
    }

    /// `(dev, ino)`.
    pub fn identity(&self) -> (u64, u64) {
        (self.dev, self.ino)
    }

    /// `(size, mtime_ns, ctime_ns)`: the Python mutation triple.
    pub fn mutation_triple(&self) -> (u64, i64, i64) {
        (self.size, self.mtime_ns, self.ctime_ns)
    }
}

/// Why a file could not be opened safely.
#[derive(Debug, PartialEq, Eq)]
pub enum OpenError {
    /// OS error (missing, permission, symlink refused with `ELOOP`/`ENOTDIR`, …).
    Os(Errno),
    /// The path is not absolute, has `..`, is too long, or has no file name.
    InvalidPath,
    /// The inode is open as a SQLite database in this process.
    DatabaseInode,
    /// The entry changed identity between `fstatat` and `openat`.
    Changed,
    /// Not the expected kind of entry.
    WrongKind,
}

impl OpenError {
    /// Stable code.
    pub fn code(&self) -> &'static str {
        match self {
            OpenError::Os(Errno::ENOENT) => "missing",
            OpenError::Os(Errno::EACCES) | OpenError::Os(Errno::EPERM) => "permission_denied",
            OpenError::Os(Errno::ELOOP) | OpenError::Os(Errno::ENOTDIR) => "symbolic_path_refused",
            OpenError::Os(_) => "os_error",
            OpenError::InvalidPath => "invalid_path",
            OpenError::DatabaseInode => "open_database_inode",
            OpenError::Changed => "path_changed",
            OpenError::WrongKind => "wrong_kind",
        }
    }
}

impl From<Errno> for OpenError {
    fn from(e: Errno) -> Self {
        OpenError::Os(e)
    }
}

fn dir_flags() -> OFlag {
    OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC
}

/// Split an absolute, normalized path into its components. Refuses `..`,
/// relative paths, overlong paths and NUL bytes.
pub fn components(path: &Path) -> Result<Vec<&OsStr>, OpenError> {
    let bytes = path.as_os_str().as_bytes();
    if !path.is_absolute() || bytes.len() > MAX_PATH_BYTES || bytes.contains(&0) {
        return Err(OpenError::InvalidPath);
    }
    let mut out = Vec::new();
    for c in path.components() {
        match c {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(p) => out.push(p),
            Component::ParentDir | Component::Prefix(_) => return Err(OpenError::InvalidPath),
        }
    }
    if out.len() > MAX_COMPONENTS {
        return Err(OpenError::InvalidPath);
    }
    Ok(out)
}

/// Open a directory by absolute path, walking every component with no-follow
/// `O_PATH` descriptors.
pub fn open_dir_path(path: &Path) -> Result<OwnedFd, OpenError> {
    let parts = components(path)?;
    let mut fd = nix::fcntl::open("/", dir_flags(), Mode::empty())?;
    for part in parts {
        fd = openat(fd.as_fd(), part, dir_flags(), Mode::empty())?;
    }
    Ok(fd)
}

/// Open the parent directory of `path` and return it with the final name.
pub fn open_parent(path: &Path) -> Result<(OwnedFd, OsString), OpenError> {
    walk_parent(path, |_| Ok(()))
}

/// The walk of [`open_parent`]: `inspect` sees every `O_PATH` directory descriptor,
/// `/` first and the parent last, as it is held (so what it sees is exactly the
/// directory the walk went through, whatever is renamed after).
fn walk_parent(
    path: &Path,
    mut inspect: impl FnMut(BorrowedFd<'_>) -> Result<(), OpenError>,
) -> Result<(OwnedFd, OsString), OpenError> {
    let mut parts = components(path)?;
    let name = parts.pop().ok_or(OpenError::InvalidPath)?.to_owned();
    let mut fd = nix::fcntl::open("/", dir_flags(), Mode::empty())?;
    inspect(fd.as_fd())?;
    for part in parts {
        fd = openat(fd.as_fd(), part, dir_flags(), Mode::empty())?;
        inspect(fd.as_fd())?;
    }
    Ok((fd, name))
}

/// Whether only root could have put the directories of a path where they are: the
/// custody of every ancestor of a root-custody source (an `audit_exec` source with
/// `expected_uid = 0`), from `/` to the file's parent, as [`open_parent_custody`]
/// read them through the descriptors it walked.
///
/// "Verified" means no account other than root can rename, remove or replace any
/// directory on the path, or the file in its parent, so a forged log cannot be put
/// at the path. The file itself is checked by its opener (owner 0, `mode & 0o022 == 0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ancestry {
    /// Every directory is owned by root and neither group- nor world-writable, or,
    /// above the parent only, is group-writable with the sticky bit (its members cannot
    /// rename or remove the root-owned entry the path goes through). The file's parent
    /// is never group-writable, sticky or not: a member could still create entries in
    /// it.
    RootOnly,
    /// As [`Ancestry::RootOnly`], except exactly one directory **above** the parent is
    /// group-writable without the sticky bit: stock Ubuntu's `/var/log`
    /// (`root:syslog 0775`, as Ubuntu 24.04 ships it). Taken
    /// only when every one of these holds:
    /// - that directory is owned by root and not world-writable;
    /// - it is not the file's parent: the parent (`/var/log/audit`, `root:adm 0750`)
    ///   is root-only, so nobody else can add, rename or replace the log in it;
    /// - its group is a system group (gid below [`FIRST_USER_GID`]);
    /// - `/proc/sys/fs/protected_hardlinks` is `1`, so the group cannot hard-link a
    ///   root-owned file it cannot write.
    ///
    /// What the group can then still do: rename the root-owned directories under it
    /// (swap `/var/log/audit` for another root-owned, root-only directory on the same
    /// file system that it can move). It cannot create a root-owned directory or file,
    /// so the walk can only end in a root-owned, root-only file that root wrote; the
    /// swap itself shows as a changed inode (a gap or a followed rotation). Counted
    /// apart (`tail_origin_group_writable_ancestor`) so a reader sees which
    /// rule a machine is trusted under.
    RootGroupWritableAbove,
    /// Not verified; the code says why (`ancestor_not_root`, `ancestor_world_writable`,
    /// `parent_group_writable`, `ancestor_group_writable_user_group`,
    /// `ancestor_group_writable_hardlinks_unprotected`, `ancestor_group_writable_twice`,
    /// `ancestor_not_directory`, `ancestor_unreadable`).
    Untrusted(&'static str),
}

/// The first gid of an ordinary (non-system) group on Debian, Ubuntu and Arch.
pub const FIRST_USER_GID: u32 = 1000;

impl Ancestry {
    /// Only root could have placed the path's directories.
    pub fn verified(self) -> bool {
        matches!(self, Ancestry::RootOnly | Ancestry::RootGroupWritableAbove)
    }

    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            Ancestry::RootOnly => "root_only",
            Ancestry::RootGroupWritableAbove => "group_writable_ancestor",
            Ancestry::Untrusted(code) => code,
        }
    }
}

/// Classify the directories of a path, `/` first and the parent last (see
/// [`Ancestry`]). `hardlinks_protected` is asked only when the one allowed exception
/// is about to be taken.
pub fn classify_ancestry(dirs: &[Stat], hardlinks_protected: impl FnOnce() -> bool) -> Ancestry {
    let Some(last) = dirs.len().checked_sub(1) else { return Ancestry::Untrusted("ancestor_unreadable") };
    let mut exception: Option<usize> = None;
    for (at, st) in dirs.iter().enumerate() {
        if st.kind() != FileKind::Directory {
            return Ancestry::Untrusted("ancestor_not_directory");
        }
        if st.uid != 0 {
            return Ancestry::Untrusted("ancestor_not_root");
        }
        if st.mode & 0o002 != 0 {
            return Ancestry::Untrusted("ancestor_world_writable");
        }
        // The parent is never group-writable, sticky or not: the sticky bit stops a
        // member renaming root's entry, not creating its own next to it.
        if at == last && st.mode & 0o020 != 0 {
            return Ancestry::Untrusted("parent_group_writable");
        }
        if st.mode & 0o020 == 0 || st.mode & 0o1000 != 0 {
            continue;
        }
        // Group-writable without the sticky bit: its group can rename what is in it.
        if st.gid >= FIRST_USER_GID {
            return Ancestry::Untrusted("ancestor_group_writable_user_group");
        }
        if exception.is_some() {
            return Ancestry::Untrusted("ancestor_group_writable_twice");
        }
        exception = Some(at);
    }
    match exception {
        None => Ancestry::RootOnly,
        Some(_) if hardlinks_protected() => Ancestry::RootGroupWritableAbove,
        Some(_) => Ancestry::Untrusted("ancestor_group_writable_hardlinks_unprotected"),
    }
}

/// `/proc/sys/fs/protected_hardlinks` reads `1` (unreadable: not protected).
pub fn hardlinks_protected() -> bool {
    std::fs::read("/proc/sys/fs/protected_hardlinks").is_ok_and(|v| v.trim_ascii() == b"1")
}

/// [`open_parent`] that also `fstat`s every directory descriptor it walks (`/`
/// included) and classifies them ([`classify_ancestry`]). An `fstat` that fails gives
/// [`Ancestry::Untrusted`] (`ancestor_unreadable`), never an open error: the file is
/// still read, only not trusted.
pub fn open_parent_custody(path: &Path) -> Result<(OwnedFd, OsString, Ancestry), OpenError> {
    let mut dirs: Vec<Stat> = Vec::new();
    let mut unreadable = false;
    let (fd, name) = walk_parent(path, |dir| {
        match fstat_fd(dir) {
            Ok(st) => dirs.push(st),
            Err(_) => unreadable = true,
        }
        Ok(())
    })?;
    let ancestry =
        if unreadable { Ancestry::Untrusted("ancestor_unreadable") } else { classify_ancestry(&dirs, hardlinks_protected) };
    Ok((fd, name, ancestry))
}

/// [`open_regular_path`] with the custody of the path's directories
/// ([`open_parent_custody`]).
pub fn open_regular_path_custody(path: &Path) -> Result<(LeasedFile, Stat, Ancestry), OpenError> {
    let (dir, name, ancestry) = open_parent_custody(path)?;
    let (file, info) = open_regular_at(dir.as_fd(), &name)?;
    Ok((file, info, ancestry))
}

/// `fstatat(dirfd, name, AT_SYMLINK_NOFOLLOW)`.
pub fn stat_at(dir: BorrowedFd<'_>, name: &OsStr) -> Result<Stat, OpenError> {
    let st = fstatat(dir, name, AtFlags::AT_SYMLINK_NOFOLLOW)?;
    Ok(Stat::from_raw(&st))
}

/// Open a regular file for reading relative to `dir`, refusing symlinks,
/// non-regular entries, database inodes and identity changes. Returns the open
/// file and its fstat.
pub fn open_regular_at(dir: BorrowedFd<'_>, name: &OsStr) -> Result<(LeasedFile, Stat), OpenError> {
    let before = stat_at(dir, name)?;
    if before.kind() != FileKind::Regular {
        return Err(OpenError::WrongKind);
    }
    let file = spud_store::fs::open_regular_reader_at(dir, name).map_err(|e| match e {
        spud_store::StoreError::OpenDbInode => OpenError::DatabaseInode,
        spud_store::StoreError::PathChanged => OpenError::Changed,
        spud_store::StoreError::NotRegular => OpenError::WrongKind,
        spud_store::StoreError::InvalidPath => OpenError::InvalidPath,
        spud_store::StoreError::Io(e) => OpenError::Os(io_errno(&e)),
        _ => OpenError::Os(Errno::EIO),
    })?;
    let after = Stat::from_meta(&file.metadata().map_err(|e| OpenError::Os(io_errno(&e)))?);
    if after.identity() != before.identity() || after.kind() != FileKind::Regular {
        return Err(OpenError::Changed);
    }
    Ok((file, after))
}

/// Open a regular file by absolute path (component walk + [`open_regular_at`]).
pub fn open_regular_path(path: &Path) -> Result<(LeasedFile, Stat), OpenError> {
    let (dir, name) = open_parent(path)?;
    open_regular_at(dir.as_fd(), &name)
}

/// Open a child directory relative to `dir` (no-follow, `O_PATH`).
pub fn open_dir_at(dir: BorrowedFd<'_>, name: &OsStr) -> Result<OwnedFd, OpenError> {
    Ok(openat(dir, name, dir_flags(), Mode::empty())?)
}

/// fstat of an open descriptor.
pub fn fstat_fd(fd: BorrowedFd<'_>) -> Result<Stat, OpenError> {
    Ok(Stat::from_raw(&nix::sys::stat::fstat(fd)?))
}

/// The `/proc/self/fd/N` path for a descriptor. Re-opening through it binds to
/// exactly the inode we hold (used for directory listing and inotify watches).
pub fn proc_fd_path(fd: BorrowedFd<'_>) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

/// List a directory we hold a descriptor for. Returns at most `max` names and
/// whether more existed. Never follows a name; `.`/`..` are skipped.
pub fn list_dir(dir: BorrowedFd<'_>, max: usize) -> Result<(Vec<OsString>, bool), OpenError> {
    let rd = std::fs::read_dir(proc_fd_path(dir)).map_err(|e| OpenError::Os(io_errno(&e)))?;
    let mut out = Vec::new();
    for entry in rd {
        let entry = entry.map_err(|e| OpenError::Os(io_errno(&e)))?;
        if out.len() >= max {
            return Ok((out, true));
        }
        out.push(entry.file_name());
    }
    out.sort();
    Ok((out, false))
}

/// Read a symlink's target bytes relative to `dir` (bounded by PATH_MAX).
pub fn readlink_at(dir: BorrowedFd<'_>, name: &OsStr) -> Result<OsString, OpenError> {
    Ok(nix::fcntl::readlinkat(dir, name)?)
}

/// Filesystem type magic of an open descriptor.
pub fn fs_type(fd: BorrowedFd<'_>) -> Result<i64, OpenError> {
    let st = nix::sys::statfs::fstatfs(fd)?;
    #[allow(clippy::unnecessary_cast)]
    Ok(st.filesystem_type().0 as i64)
}

/// Pseudo, kernel and network filesystems FIM never descends into
/// (AGENT-REA §9: exclude proc/sys/dev/network mounts).
pub const EXCLUDED_FS_MAGIC: &[i64] = &[
    0x9fa0,      // proc
    0x6265_6572, // sysfs
    0x1cd1,      // devpts
    0x0027_e0eb, // cgroup
    0x6367_7270, // cgroup2
    0x6462_6720, // debugfs
    0x7472_6163, // tracefs
    0x7363_6673, // securityfs
    0xcafe_4a11, // bpf
    0x6969,      // nfs
    0x517b,      // smb
    0xff53_4d42, // cifs
    0xfe53_4d42, // smb2
    0x6573_5546, // fuse
    0x0187,      // autofs
    0x9584_58f6, // hugetlbfs
    0x1980_0202, // mqueue
    0x6165_676c, // pstore
];

/// Whether a filesystem magic is excluded. tmpfs is deliberately **allowed**
/// (`/run`-style configuration and test roots).
pub fn fs_excluded(magic: i64) -> bool {
    EXCLUDED_FS_MAGIC.contains(&magic)
}

/// Map an `io::Error` to an errno.
pub fn io_errno(e: &std::io::Error) -> Errno {
    e.raw_os_error().map_or(Errno::EIO, Errno::from_raw)
}

/// Read up to `buf.len()` bytes at `offset` (loops over short reads).
pub fn pread_full(file: &LeasedFile, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
    use std::os::unix::fs::FileExt;
    let mut done = 0usize;
    while done < buf.len() {
        let Some(rest) = buf.get_mut(done..) else { break };
        let n = file.read_at(rest, offset.saturating_add(done as u64))?;
        if n == 0 {
            break;
        }
        done = done.saturating_add(n);
    }
    Ok(done)
}

#[cfg(test)]
pub(crate) use tests::lifetime_probe::blocked as independent_writer_blocked;

#[cfg(test)]
mod tests {
    #[test]
    fn trusted_state_path_walk() {
        use super::*;
        use std::fs;
        use std::os::unix::fs::{PermissionsExt, symlink};

        let root = crate::state::testutil::tmpdir();
        let ancestor = root.path().join("ancestor");
        let parent = ancestor.join("parent");
        let state = parent.join("state");
        fs::create_dir_all(&state).unwrap();
        let trusted = |path: &Path| state_path_trusted_from(path, root.path());
        for (mode, expected) in [(0o700, true), (0o770, false), (0o707, false), (0o1777, true)] {
            fs::set_permissions(&ancestor, fs::Permissions::from_mode(mode)).unwrap();
            fs::set_permissions(&parent, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(trusted(&state).unwrap(), expected, "mode {mode:o}");
        }

        let linked = root.path().join("link");
        symlink(&ancestor, &linked).unwrap();
        assert!(!trusted(&linked.join("parent/state")).unwrap());
        let file = root.path().join("file");
        fs::write(&file, b"fixture").unwrap();
        assert!(!trusted(&file.join("state")).unwrap());
        assert_eq!(trusted(&root.path().join("missing/state")).unwrap_err().kind(), std::io::ErrorKind::NotFound);
        assert!(!trusted(Path::new("ancestor/parent/state")).unwrap());
        assert!(!trusted(&ancestor.join("./parent/state")).unwrap());
        assert!(!trusted(&parent.join("../parent/state")).unwrap());
    }

    #[test]
    fn trusted_state_path_walk_rejects_writable_terminal_directory() {
        let root = crate::state::testutil::tmpdir();
        let state = root.path().join("state");
        std::fs::create_dir(&state).unwrap();
        for mode in [0o770, 0o1770] {
            std::fs::set_permissions(&state, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(!state_path_trusted_from(&state, root.path()).unwrap());
        }
    }

    #[test]
    fn trusted_state_path_walk_rejects_foreign_child_of_sticky_parent() {
        let root = crate::state::testutil::tmpdir();
        let state = root.path().join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o1777)).unwrap();
        // The build sandbox gives both entries the same UID. Supply the UID of a
        // root-owned sticky parent and use the real child's UID when unprivileged.
        let foreign = nix::unistd::geteuid().as_raw().max(1);
        let owner_of = |path: &Path, meta: &std::fs::Metadata| if path == root.path() { 0 } else { meta.uid().max(1) };
        assert!(check_state_ancestry_with(&state, root.path(), foreign, owner_of).unwrap());
        assert!(!check_state_ancestry_with(&state, root.path(), foreign + 1, owner_of).unwrap());
    }

    pub(super) mod lifetime_probe {
        include!("../../spud-store/tests/support/consumer_lifetimes.rs");
    }

    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn tmp() -> tempfile::TempDir {
        tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
    }

    #[test]
    fn walk_refuses_symlinked_ancestor_and_final_symlink() {
        let t = tmp();
        let real = t.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("f"), b"x").unwrap();
        std::os::unix::fs::symlink(&real, t.path().join("link")).unwrap();
        std::os::unix::fs::symlink(real.join("f"), real.join("fl")).unwrap();
        assert!(open_regular_path(&real.join("f")).is_ok());
        assert_eq!(open_regular_path(&t.path().join("link/f")).unwrap_err().code(), "symbolic_path_refused");
        assert_eq!(open_regular_path(&real.join("fl")).unwrap_err(), OpenError::WrongKind);
        assert_eq!(components(Path::new("/a/../b")).unwrap_err(), OpenError::InvalidPath);
        assert_eq!(components(Path::new("rel")).unwrap_err(), OpenError::InvalidPath);
    }

    #[test]
    fn list_dir_through_proc_fd_is_bounded() {
        let t = tmp();
        for i in 0..5 {
            std::fs::write(t.path().join(format!("f{i}")), b"").unwrap();
        }
        let fd = open_dir_path(t.path()).unwrap();
        let (names, more) = list_dir(fd.as_fd(), 10).unwrap();
        assert_eq!((names.len(), more), (5, false));
        let (names, more) = list_dir(fd.as_fd(), 3).unwrap();
        assert_eq!((names.len(), more), (3, true));
    }

    #[test]
    fn refuses_open_database_inode() {
        let t = tmp();
        let path = t.path().join("x.sqlite");
        let db = spud_store::open_rw(&spud_store::DbPath::new(&path).unwrap(), &spud_store::OpenOptions::rust_owned())
            .unwrap();
        assert_eq!(open_regular_path(&path).unwrap_err(), OpenError::DatabaseInode);
        drop(db);
        assert!(open_regular_path(&path).is_ok());
    }
}

#[cfg(test)]
mod lifetime_tests {
    use super::tests::lifetime_probe;
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn public_modes_root_relative_readers_and_clones_hold_the_lifetime() {
        for relative in [false, true] {
            let d = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
            let path = d.path().join("input.sqlite");
            lifetime_probe::initialize(&path);
            let p = path.clone();
            lifetime_probe::boundary(&path, move |ready, close| {
                let file = if relative {
                    let dir = open_dir_path(p.parent().unwrap()).unwrap();
                    open_regular_at(dir.as_fd(), p.file_name().unwrap()).unwrap().0
                } else {
                    open_regular_path(&p).unwrap().0
                };
                let clone = file.try_clone().unwrap();
                drop(file);
                ready.send(()).unwrap();
                close.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
                drop(clone);
            });
            // FIM accepts public files/parents, including search-only parents.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o711)).unwrap();
            let (mut file, _) = open_regular_path(&path).unwrap();
            let mut head = [0u8; 16];
            std::io::Read::read_exact(&mut file, &mut head).unwrap();
            assert_eq!(&head, b"SQLite format 3\0");
            drop(file);
            std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
}

/// Watches for a sibling process to publish a durable notice by atomic rename.
/// Open before checking whether the notice already exists, to cover a concurrent publish.
pub struct FileNotice {
    watcher: Option<inotify::Inotify>,
    path: std::path::PathBuf,
}

impl FileNotice {
    pub fn open(path: &std::path::Path) -> Self {
        let watcher = (|| {
            let parent = path.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
            let watcher = inotify::Inotify::init()?;
            watcher.watches().add(parent, inotify::WatchMask::MOVED_TO)?;
            Ok::<_, std::io::Error>(watcher)
        })().ok();
        Self { watcher, path: path.to_owned() }
    }

    pub fn uses_path_check(&self) -> bool {
        self.watcher.is_none()
    }

    /// A nonblocking notification read. Fall back to path checks if the watch
    /// is lost, including when its directory is removed and recreated.
    pub fn published(&mut self) -> std::io::Result<bool> {
        let Some(watcher) = &mut self.watcher else { return self.path.try_exists() };
        let mut buffer = [0; 4096];
        match watcher.read_events(&mut buffer) {
            Ok(events) => {
                let mut overflow = false;
                for event in events {
                    if event.mask.contains(inotify::EventMask::IGNORED) {
                        self.watcher = None;
                        return self.path.try_exists();
                    }
                    overflow |= event.mask.contains(inotify::EventMask::Q_OVERFLOW);
                    if event.name == self.path.file_name() {
                        return Ok(true);
                    }
                }
                if overflow { self.path.try_exists() } else { Ok(false) }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(false),
            Err(_) => {
                self.watcher = None;
                self.path.try_exists()
            }
        }
    }
}

#[cfg(test)]
mod file_notice_tests {
    use super::FileNotice;

    #[test]
    fn an_ignored_watch_polls_the_path_after_the_parent_returns() {
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().join("watch");
        let marker = parent.join("notice");
        let mut setup_fallback = FileNotice::open(&marker);
        assert!(setup_fallback.uses_path_check());
        assert!(!setup_fallback.published().unwrap());
        std::fs::create_dir(&parent).unwrap();
        let mut notice = FileNotice::open(&marker);
        assert!(!notice.uses_path_check());
        std::fs::remove_dir(&parent).unwrap();
        assert!(!notice.published().unwrap());
        assert!(notice.uses_path_check());
        std::fs::create_dir(&parent).unwrap();
        std::fs::write(&marker, b"1").unwrap();
        assert!(notice.published().unwrap());
        assert!(setup_fallback.published().unwrap());
    }
}

#[cfg(test)]
mod ancestry_tests {
    use super::*;

    fn dir(uid: u32, gid: u32, perm: u32) -> Stat {
        Stat { dev: 1, ino: 2, mode: 0o040000 | perm, nlink: 2, uid, gid, size: 0, mtime_ns: 0, ctime_ns: 0 }
    }
    /// `/`, `/var`, `/var/log`, `/var/log/audit` as stock Ubuntu 24.04 with auditd has them:
    /// `/var/log` is `root:syslog 0775`, `/var/log/audit` `root:adm 0750`.
    fn ubuntu() -> Vec<Stat> {
        vec![dir(0, 0, 0o755), dir(0, 0, 0o755), dir(0, 102, 0o775), dir(0, 4, 0o750)]
    }

    #[test]
    fn root_only_paths_are_verified() {
        // An Arch install: `/` 0555, `/var` and `/var/log` 0755, `/var/log/audit` 0700.
        let arch = [dir(0, 0, 0o555), dir(0, 0, 0o755), dir(0, 0, 0o755), dir(0, 0, 0o700)];
        assert_eq!(classify_ancestry(&arch, || panic!("not asked")), Ancestry::RootOnly);
        // A group-writable directory with the sticky bit: its members cannot move root's entry.
        let sticky = [dir(0, 0, 0o755), dir(0, 102, 0o1775), dir(0, 4, 0o750)];
        assert_eq!(classify_ancestry(&sticky, || panic!("not asked")), Ancestry::RootOnly);
        assert!(Ancestry::RootOnly.verified());
    }

    #[test]
    fn ubuntu_var_log_is_the_one_named_exception() {
        assert_eq!(classify_ancestry(&ubuntu(), || true), Ancestry::RootGroupWritableAbove);
        assert!(Ancestry::RootGroupWritableAbove.verified());
        assert_eq!(Ancestry::RootGroupWritableAbove.code(), "group_writable_ancestor");
        // Without protected hard links the group could link a root-owned file in.
        assert_eq!(classify_ancestry(&ubuntu(), || false), Ancestry::Untrusted("ancestor_group_writable_hardlinks_unprotected"));
    }

    #[test]
    fn writable_or_foreign_ancestors_are_refused() {
        let cases: [(Vec<Stat>, &str); 9] = [
            // `/var/log/audit` itself group-writable: the group could swap the log.
            (vec![dir(0, 0, 0o755), dir(0, 102, 0o775), dir(0, 4, 0o770)], "parent_group_writable"),
            // ... and with the sticky bit too: the parent is never group-writable.
            (vec![dir(0, 0, 0o755), dir(0, 0, 0o755), dir(0, 4, 0o1770)], "parent_group_writable"),
            (vec![dir(0, 0, 0o755), dir(0, 4, 0o1770)], "parent_group_writable"),
            // A parent the group can write even with no exception above.
            (vec![dir(0, 0, 0o755), dir(0, 4, 0o770)], "parent_group_writable"),
            (vec![dir(0, 0, 0o755), dir(1000, 1000, 0o755), dir(0, 4, 0o750)], "ancestor_not_root"),
            (vec![dir(0, 0, 0o755), dir(0, 0, 0o757), dir(0, 4, 0o750)], "ancestor_world_writable"),
            // World-writable even with the sticky bit (no audit log lives under /tmp).
            (vec![dir(0, 0, 0o1777), dir(0, 0, 0o755), dir(0, 4, 0o750)], "ancestor_world_writable"),
            (vec![dir(0, 0, 0o755), dir(0, 1000, 0o775), dir(0, 4, 0o750)], "ancestor_group_writable_user_group"),
            (vec![dir(0, 0, 0o775), dir(0, 102, 0o775), dir(0, 4, 0o750)], "ancestor_group_writable_twice"),
        ];
        for (dirs, code) in cases {
            let got = classify_ancestry(&dirs, || true);
            assert_eq!(got, Ancestry::Untrusted(code), "{dirs:?}");
            assert!(!got.verified());
            assert_eq!(got.code(), code);
        }
        let mut file = ubuntu();
        file[1].mode = 0o100755;
        assert_eq!(classify_ancestry(&file, || true), Ancestry::Untrusted("ancestor_not_directory"));
        assert_eq!(classify_ancestry(&[], || true), Ancestry::Untrusted("ancestor_unreadable"));
    }

    #[test]
    fn the_custody_walk_reads_every_directory_it_holds() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let sub = t.path().join("audit");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join("audit.log"), b"x\n").unwrap();
        let (_, name, ancestry) = open_parent_custody(&sub.join("audit.log")).unwrap();
        assert_eq!(name, OsStr::new("audit.log"));
        // A temporary directory is never root-only: the test's own (not root's) or under a
        // world-writable `/tmp`. Either way the walk read it and refused it.
        assert!(!ancestry.verified());
        assert!(matches!(ancestry.code(), "ancestor_not_root" | "ancestor_world_writable"), "{ancestry:?}");
        let (_, info, again) = open_regular_path_custody(&sub.join("audit.log")).unwrap();
        assert_eq!((info.size, again), (2, ancestry));
        // The plain walk is unchanged: it opens the same parent and checks nothing.
        assert!(open_parent(&sub.join("audit.log")).is_ok());
        assert_eq!(open_regular_path_custody(&t.path().join("link/f")).unwrap_err().code(), "missing");
    }
}
