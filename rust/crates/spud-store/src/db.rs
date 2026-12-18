//! POSIX-lock-safe SQLite opening.
//!
//! **The hazard** (SQLite "How to corrupt", 2.2): POSIX advisory locks belong
//! to the (process, inode) pair, and closing *any* descriptor on the inode
//! releases all of the process's locks on it. Python's old openers did
//! `os.open(path, O_CREAT|...)` + `os.close(fd)` on an *existing* database
//! while another connection in the same process held a write lock, silently
//! admitting a concurrent writer (the 2026-11-02 ledger corruption class;
//! fixed in deployed Python retention R4, SHA256
//! `8b7869e9b17a9de97fee4b0a072af4d3c6deac35699602d82dab9ab8e901e7b6`).
//!
//! **The rule here:**
//! 1. Existing database files (and `-wal`/`-shm`/`-journal` companions) are
//!    checked with `lstat` only. No descriptor is ever opened on them by this
//!    crate; only SQLite opens them.
//! 2. A missing file is created with `O_CREAT|O_EXCL|O_NOFOLLOW` mode 0600
//!    *before* any SQLite connection to that path exists in this process, then
//!    closed, then opened by SQLite. `O_EXCL` guarantees we never open an
//!    existing inode by accident.
//! 3. SQLite opens with `SQLITE_OPEN_NOFOLLOW`, without `SQLITE_OPEN_CREATE`
//!    and without URI interpretation (paths must be absolute), then the path's
//!    `(dev, ino)` is re-checked against the pre-open identity.
//! 4. A process-wide lifecycle gate spans creation/close, SQLite opening and
//!    registration. Inode and companion-name leases precede SQLite open and
//!    outlive connection close. Returned raw-file leases block database opening.
//!    [`crate::fs`] finite helpers hold the gate until their raw descriptors close.
//!
//! These guarantees cover supported spud-store callers, not hostile same-UID
//! replacement, direct SQLite APIs or external unsafe descriptor manipulation.

use crate::error::StoreError;
use crate::fs::{self as pfs, ModeRule};
use crate::registry::{Inode, InodeGuard};
use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use std::ffi::OsString;
use std::ops::{Deref, DerefMut};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Validated database path: absolute, normalized (no `.`/`..`), no NUL,
/// has a file name. The only way to name a database for spud-store.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DbPath(PathBuf);

impl DbPath {
    /// Validate a path.
    pub fn new(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref();
        let bytes = path.as_os_str().as_bytes();
        if !path.is_absolute() || bytes.contains(&0) || bytes.ends_with(b"/") || bytes.len() > 4096 {
            return Err(StoreError::InvalidPath);
        }
        // Check raw segments: `Path::components` silently drops interior `.` and `//`.
        let mut segments = bytes.split(|b| *b == b'/');
        segments.next(); // empty segment before the leading '/'
        if segments.any(|s| s.is_empty() || s == b"." || s == b"..") {
            return Err(StoreError::InvalidPath);
        }
        if path.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
            return Err(StoreError::InvalidPath);
        }
        if path.file_name().is_none() || path.parent().is_none() {
            return Err(StoreError::InvalidPath);
        }
        Ok(DbPath(path.to_path_buf()))
    }

    /// The path.
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// Parent directory.
    pub fn parent(&self) -> &Path {
        self.0.parent().unwrap_or(Path::new("/"))
    }

    /// `<path><suffix>` (e.g. `-wal`).
    pub fn companion(&self, suffix: &str) -> PathBuf {
        let mut s = OsString::from(self.0.as_os_str());
        s.push(suffix);
        PathBuf::from(s)
    }
}

impl AsRef<Path> for DbPath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

/// Companion files SQLite may create next to a database.
pub const COMPANION_SUFFIXES: [&str; 3] = ["-wal", "-shm", "-journal"];

/// Journal mode to enforce on open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalMode {
    /// Write-ahead log (Rust-owned databases).
    Wal,
    /// Rollback journal (every Python-shared database; required by Python
    /// retention's attached-database transactions).
    Delete,
    /// Leave whatever the file already uses.
    Preserve,
}

/// `PRAGMA synchronous`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Synchronous {
    /// NORMAL (only sensible with WAL when a crash may lose the last commit).
    Normal,
    /// FULL (default; Python uses FULL everywhere).
    Full,
    /// EXTRA.
    Extra,
}

/// Whether a missing database file may be created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Create {
    /// Fail with [`StoreError::Missing`].
    Never,
    /// Create with `O_CREAT|O_EXCL|O_NOFOLLOW`, mode 0600.
    IfMissing,
}

/// Open options. Start from a profile: [`OpenOptions::rust_owned`],
/// [`OpenOptions::python_shared`] or [`OpenOptions::read_only`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenOptions {
    /// Journal mode to enforce (read-write only).
    pub journal_mode: JournalMode,
    /// Synchronous level (read-write only).
    pub synchronous: Synchronous,
    /// Busy timeout.
    pub busy_timeout: Duration,
    /// `PRAGMA foreign_keys`.
    pub foreign_keys: bool,
    /// Byte budget enforced with `PRAGMA max_page_count` (and refused if already exceeded).
    pub max_bytes: Option<u64>,
    /// `PRAGMA cache_size = -N` (KiB).
    pub cache_size_kib: Option<u32>,
    /// Missing-file policy (read-write only; read-only never creates).
    pub create: Create,
    /// Create missing parent directories as 0700.
    pub create_parent_dirs: bool,
}

impl Default for OpenOptions {
    fn default() -> Self {
        Self::rust_owned()
    }
}

impl OpenOptions {
    /// Rust-owned database: WAL, synchronous FULL, foreign keys ON, 3 s busy timeout.
    pub fn rust_owned() -> Self {
        OpenOptions {
            journal_mode: JournalMode::Wal,
            synchronous: Synchronous::Full,
            busy_timeout: Duration::from_secs(3),
            foreign_keys: true,
            max_bytes: None,
            cache_size_kib: None,
            create: Create::IfMissing,
            create_parent_dirs: false,
        }
    }

    /// A database Python also writes during the transition: rollback (DELETE)
    /// journal, synchronous FULL, foreign keys OFF (Python's sqlite3 default),
    /// 3 s busy timeout (`WorkQueue(timeout=3)`). Never run migrations on these.
    pub fn python_shared() -> Self {
        OpenOptions {
            journal_mode: JournalMode::Delete,
            synchronous: Synchronous::Full,
            busy_timeout: Duration::from_secs(3),
            foreign_keys: false,
            max_bytes: None,
            cache_size_kib: None,
            create: Create::IfMissing,
            create_parent_dirs: false,
        }
    }

    /// Read-only reader (`query_only`, never creates, journal untouched).
    pub fn read_only() -> Self {
        OpenOptions {
            journal_mode: JournalMode::Preserve,
            synchronous: Synchronous::Full,
            busy_timeout: Duration::from_secs(3),
            foreign_keys: false,
            max_bytes: None,
            cache_size_kib: Some(256),
            create: Create::Never,
            create_parent_dirs: false,
        }
    }
}

/// An open database. Derefs to [`rusqlite::Connection`]. Dropping it closes
/// the connection (SQLite defers its own descriptor closes while any
/// connection in the process still holds locks).
pub struct Db {
    // close_inner runs before lease field destruction. A failed SQLite close
    // retains both the connection and leases permanently (fail closed).
    conn: Option<Connection>,
    attached: Vec<(&'static str, InodeGuard)>,
    guard: Option<Arc<InodeGuard>>,
    inode: Inode,
    path: DbPath,
    read_only: bool,
}

impl std::fmt::Debug for Db {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Db").field("path", &self.path).field("read_only", &self.read_only).finish()
    }
}

impl Deref for Db {
    type Target = Connection;
    #[expect(clippy::expect_used, reason = "connection is taken only by owned close/drop")]
    fn deref(&self) -> &Connection {
        self.conn.as_ref().expect("live Db connection")
    }
}

impl DerefMut for Db {
    #[expect(clippy::expect_used, reason = "connection is taken only by owned close/drop")]
    fn deref_mut(&mut self) -> &mut Connection {
        self.conn.as_mut().expect("live Db connection")
    }
}

pub(crate) fn check_companions(path: &DbPath) -> Result<(), StoreError> {
    for suffix in COMPANION_SUFFIXES {
        match pfs::check_private_file(&path.companion(suffix), ModeRule::OwnerOnly) {
            // SQLite removes the WAL when the last connection closes and a rollback journal
            // when its transaction ends: one seen only mid-unlink is absent (`PathChanged`).
            // A real extra link still refuses. `check_private_file` documents that invariant.
            Ok(_) | Err(StoreError::Missing | StoreError::PathChanged) => {}
            Err(_) => return Err(StoreError::Companion),
        }
    }
    Ok(())
}

fn prepare_parent(path: &DbPath, opts: &OpenOptions) -> Result<(), StoreError> {
    if opts.create_parent_dirs {
        pfs::ensure_private_dir(path.parent())?;
    } else {
        pfs::check_private_dir(path.parent())?;
    }
    Ok(())
}

/// Whether any of these companions holds bytes.
fn holds_data(path: &DbPath, suffixes: &[&str]) -> bool {
    suffixes.iter().any(|s| std::fs::symlink_metadata(path.companion(s)).is_ok_and(|m| m.len() > 0))
}

/// Resolve the identity of the database file without opening a descriptor on
/// an existing file. Creates it (O_EXCL) only if missing and allowed.
///
/// SQLite silently deletes a log or journal it finds beside an empty main file. A main file
/// that is gone (or left empty) while its `-wal` holds data is a lost store whose last committed
/// rows may exist only there, so it is refused, not recreated over them. An empty main file
/// beside a `-journal` is an interrupted first transaction, which SQLite rightly discards.
fn resolve_identity(
    path: &DbPath,
    rule: ModeRule,
    create: Create,
    op: &crate::registry::Operation,
) -> Result<Inode, StoreError> {
    let meta = match pfs::check_private_file(path.as_path(), rule) {
        Err(StoreError::Missing) if create == Create::IfMissing => {
            if holds_data(path, &["-wal", "-journal"]) {
                // Another process may have created the store (and its log) since the first look.
                pfs::check_private_file(path.as_path(), rule).map_err(|e| match e {
                    StoreError::Missing => StoreError::Companion,
                    e => e,
                })?
            } else {
                match pfs::create_private_file_excl_with(path.as_path(), op) {
                    Ok(inode) => return Ok(inode),
                    // Lost a creation race: treat as existing, lstat-only.
                    Err(StoreError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        pfs::check_private_file(path.as_path(), rule)?
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        other => other?,
    };
    // The first page is in the main file before a log can have frames, so an existing log is
    // looked at first and the main file's size again after it.
    if meta.len() == 0
        && holds_data(path, &["-wal"])
        && std::fs::symlink_metadata(path.as_path()).map_or(0, |m| m.len()) == 0
    {
        return Err(StoreError::Companion);
    }
    Ok(pfs::inode_of(&meta))
}

fn verify_identity(path: &DbPath, expected: Inode) -> Result<(), StoreError> {
    let meta = std::fs::symlink_metadata(path.as_path()).map_err(|_| StoreError::PathChanged)?;
    if meta.file_type().is_symlink() || pfs::inode_of(&meta) != expected {
        return Err(StoreError::PathChanged);
    }
    Ok(())
}

/// SQLite takes the busy timeout as `int` milliseconds and rusqlite panics
/// above that; saturate instead (about 24.8 days already means "wait").
fn busy_timeout_bounded(timeout: Duration) -> Duration {
    const MAX: Duration = Duration::from_millis(2_147_483_647); // i32::MAX
    timeout.min(MAX)
}

fn harden(conn: &Connection, opts: &OpenOptions) -> Result<(), StoreError> {
    conn.busy_timeout(busy_timeout_bounded(opts.busy_timeout))?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DQS_DML, false)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DQS_DDL, false)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_ATTACH_CREATE, false)?;
    conn.pragma_update(None, "foreign_keys", opts.foreign_keys)?;
    conn.pragma_update(None, "mmap_size", 0)?;
    if let Some(kib) = opts.cache_size_kib {
        conn.pragma_update(None, "cache_size", -i64::from(kib))?;
    }
    Ok(())
}

fn apply_journal_mode(conn: &Connection, mode: JournalMode) -> Result<(), StoreError> {
    let want = match mode {
        JournalMode::Preserve => return Ok(()),
        JournalMode::Wal => "wal",
        JournalMode::Delete => "delete",
    };
    let current: String = conn.pragma_query_value(None, "journal_mode", |r| r.get(0))?;
    if current.eq_ignore_ascii_case(want) {
        return Ok(());
    }
    let set: String = conn.pragma_update_and_check(None, "journal_mode", want, |r| r.get(0))?;
    if set.eq_ignore_ascii_case(want) { Ok(()) } else { Err(StoreError::JournalMode) }
}

fn apply_budget(conn: &Connection, max_bytes: Option<u64>) -> Result<(), StoreError> {
    let Some(max) = max_bytes else { return Ok(()) };
    let page: i64 = conn.pragma_query_value(None, "page_size", |r| r.get(0))?;
    let page = u64::try_from(page).map_err(|_| StoreError::Budget)?;
    if page == 0 || max < page.saturating_mul(8) {
        return Err(StoreError::Budget);
    }
    let cap = max / page;
    let count: i64 = conn.pragma_query_value(None, "page_count", |r| r.get(0))?;
    if u64::try_from(count).map_err(|_| StoreError::Budget)? > cap {
        return Err(StoreError::Capacity);
    }
    let cap = i64::try_from(cap).map_err(|_| StoreError::Budget)?;
    conn.pragma_update(None, "max_page_count", cap)?;
    Ok(())
}

/// Open (creating if allowed) a read-write database. See the module docs for
/// the lock-safety rules this enforces.
pub fn open_rw(path: &DbPath, opts: &OpenOptions) -> Result<Db, StoreError> {
    let op = crate::registry::operation();
    prepare_parent(path, opts)?;
    let identity = resolve_identity(path, ModeRule::ExactlyOwnerRw, opts.create, &op)?;
    check_companions(path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    // Declare the lease first: on every error/unwind, conn closes before it.
    let mut guard = op.database(path, identity)?;
    #[cfg(test)]
    crate::concurrency_tests::hook("db_checked");
    let conn = Connection::open_with_flags(path.as_path(), flags)?;
    #[cfg(test)]
    crate::concurrency_tests::hook("db_open");
    verify_identity(path, identity)?;
    // SQLite retries a refused read-write open as read-only and reports success (a file system
    // remounted read-only, for example). On such a connection BEGIN IMMEDIATE takes no lock.
    if conn.is_readonly(rusqlite::MAIN_DB)? {
        return Err(StoreError::ReadOnly);
    }
    harden(&conn, opts)?;
    apply_journal_mode(&conn, opts.journal_mode)?;
    if opts.journal_mode == JournalMode::Delete {
        guard.release_shm_if_absent(path);
    }
    let sync = match opts.synchronous {
        Synchronous::Normal => "NORMAL",
        Synchronous::Full => "FULL",
        Synchronous::Extra => "EXTRA",
    };
    conn.pragma_update(None, "synchronous", sync)?;
    apply_budget(&conn, opts.max_bytes)?;
    let guard = Arc::new(guard);
    Ok(Db {
        conn: Some(conn),
        attached: Vec::new(),
        inode: guard.inode(),
        guard: Some(guard),
        path: path.clone(),
        read_only: false,
    })
}

/// Open an existing database read-only (`query_only=ON`). Never creates and
/// never changes the journal mode. Accepts `0600` or `0400` files.
pub fn open_ro(path: &DbPath, opts: &OpenOptions) -> Result<Db, StoreError> {
    let op = crate::registry::operation();
    pfs::check_private_dir(path.parent())?;
    let identity = resolve_identity(path, ModeRule::OwnerOnly, Create::Never, &op)?;
    check_companions(path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    // Declare the lease first: on every error/unwind, conn closes before it.
    let guard = Arc::new(op.database(path, identity)?);
    let conn = Connection::open_with_flags(path.as_path(), flags)?;
    #[cfg(test)]
    crate::concurrency_tests::hook("db_open");
    verify_identity(path, identity)?;
    harden(&conn, opts)?;
    conn.pragma_update(None, "query_only", true)?;
    Ok(Db {
        conn: Some(conn),
        attached: Vec::new(),
        inode: guard.inode(),
        guard: Some(guard),
        path: path.clone(),
        read_only: true,
    })
}

fn valid_alias(alias: &str) -> bool {
    !alias.is_empty()
        && alias.len() <= 32
        && alias.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        && !matches!(alias, "main" | "temp")
}

impl Db {
    /// The database path.
    pub fn path(&self) -> &DbPath {
        &self.path
    }

    /// True for [`open_ro`] handles.
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// The main file's `(dev, ino)`.
    pub fn inode(&self) -> Inode {
        self.inode
    }

    /// The underlying connection.
    pub fn conn(&self) -> &Connection {
        self
    }

    /// The underlying connection, mutably (transactions).
    pub fn conn_mut(&mut self) -> &mut Connection {
        self
    }

    /// `BEGIN IMMEDIATE` transaction (the Python writer pattern).
    pub fn immediate(&mut self) -> Result<rusqlite::Transaction<'_>, StoreError> {
        Ok(self.conn_mut().transaction_with_behavior(TransactionBehavior::Immediate)?)
    }

    /// Attach another database under a constant `alias` (`[a-z_]{1,32}`),
    /// applying the same lock-safe metadata rules (and O_EXCL creation if
    /// allowed). This replaces Python `retention.private_file`, which opened
    /// and closed a descriptor on the existing cold database.
    ///
    /// On a read-write handle, a file SQLite could only attach read-only is refused with
    /// [`StoreError::ReadOnly`], whatever the journal mode asked for.
    pub fn attach(&mut self, path: &DbPath, alias: &'static str, opts: &OpenOptions) -> Result<(), StoreError> {
        let op = crate::registry::operation();
        if !valid_alias(alias) || self.attached.iter().any(|(a, _)| *a == alias) {
            return Err(StoreError::InvalidAlias);
        }
        let (rule, create) =
            if self.read_only { (ModeRule::OwnerOnly, Create::Never) } else { (ModeRule::ExactlyOwnerRw, opts.create) };
        prepare_parent(path, opts)?;
        let identity = resolve_identity(path, rule, create, &op)?;
        check_companions(path)?;
        let target = path.as_path().to_str().ok_or(StoreError::InvalidPath)?;
        let guard = op.database(path, identity)?;
        #[cfg(test)]
        crate::concurrency_tests::hook("db_checked");
        self.conn().execute(&format!("ATTACH DATABASE ?1 AS {alias}"), [target])?;
        // Retain even on later errors: DETACH can fail inside a transaction.
        self.attached.push((alias, guard));
        #[cfg(test)]
        crate::concurrency_tests::hook("db_open");
        let admitted = verify_identity(path, identity).and_then(|()| {
            // ATTACH falls back to a read-only open as silently as the main open does
            // ([`open_rw`]); a file already in the mode asked for would not show it below.
            if !self.read_only && self.conn().is_readonly(alias)? {
                return Err(StoreError::ReadOnly);
            }
            Ok(())
        });
        if let Err(e) = admitted {
            if self.conn().execute(&format!("DETACH DATABASE {alias}"), []).is_ok() {
                self.attached.pop();
            }
            return Err(e);
        }
        if !self.read_only {
            let mode = match opts.journal_mode {
                JournalMode::Wal => Some("wal"),
                JournalMode::Delete => Some("delete"),
                JournalMode::Preserve => None,
            };
            if let Some(mode) = mode {
                let set: String =
                    self.conn().query_row(&format!("PRAGMA {alias}.journal_mode={mode}"), [], |r| r.get(0))?;
                if !set.eq_ignore_ascii_case(mode) {
                    return Err(StoreError::JournalMode);
                }
                if opts.journal_mode == JournalMode::Delete
                    && let Some((_, guard)) = self.attached.last_mut()
                {
                    guard.release_shm_if_absent(path);
                }
            }
        }
        Ok(())
    }

    /// Detach an alias attached with [`Db::attach`].
    pub fn detach(&mut self, alias: &'static str) -> Result<(), StoreError> {
        let idx = self.attached.iter().position(|(a, _)| *a == alias).ok_or(StoreError::InvalidAlias)?;
        let _closing = crate::registry::closing_db();
        self.conn().execute(&format!("DETACH DATABASE {alias}"), [])?;
        self.attached.remove(idx);
        Ok(())
    }

    /// Close explicitly, reporting errors (drop also closes). If SQLite cannot
    /// close (for example a caller forgot a statement), retain the connection
    /// and reservations permanently rather than authorize unsafe raw I/O.
    pub fn close(mut self) -> Result<(), StoreError> {
        self.close_inner()
    }

    fn close_inner(&mut self) -> Result<(), StoreError> {
        let Some(conn) = self.conn.take() else { return Ok(()) };
        let _closing = crate::registry::closing_db();
        match conn.close() {
            Ok(()) => {
                #[cfg(test)]
                crate::concurrency_tests::hook("db_closed_before_guard");
                self.attached.clear();
                self.guard = None;
                Ok(())
            }
            Err((conn, error)) => {
                // sqlite3_close can fail even in safe Rust if a statement was
                // mem::forgotten. No safe retry owner remains after this API
                // consumes Db. Fail closed: neither descriptors nor leases may
                // escape. This exceptional leak lasts until process exit.
                std::mem::forget(conn);
                if let Some(guard) = self.guard.take() {
                    std::mem::forget(guard);
                }
                for (_, guard) in self.attached.drain(..) {
                    std::mem::forget(guard);
                }
                Err(error.into())
            }
        }
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        let _ = self.close_inner();
    }
}
