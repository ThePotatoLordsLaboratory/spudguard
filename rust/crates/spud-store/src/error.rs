//! Store errors with stable codes.

/// Any spud-store failure. Log [`StoreError::code`]; `Display` never contains file contents.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// Path is not absolute, has `..`, NUL, or no file name.
    #[error("invalid_db_path")]
    InvalidPath,
    /// File (or parent directory) does not exist and creation was not allowed.
    #[error("db_missing")]
    Missing,
    /// A path component checked with lstat is a symbolic link.
    #[error("symbolic_path_refused")]
    Symlink,
    /// Not a regular file (or not a directory, for parents).
    #[error("not_regular_file")]
    NotRegular,
    /// Owner is not the current user.
    #[error("file_owner")]
    WrongOwner,
    /// Permission bits are not owner-only (`0600` for read-write databases).
    #[error("file_permissions")]
    BadMode,
    /// More than one hard link.
    #[error("file_hard_linked")]
    HardLinked,
    /// Parent directory is not a private (owner-only) directory of this user.
    #[error("directory_permissions")]
    ParentDirectory,
    /// A `-wal`/`-shm`/`-journal` companion is unsafe (symlink, foreign owner, wide mode, links),
    /// or holds data beside a missing or empty database, which opening would destroy.
    #[error("companion_file_permissions")]
    Companion,
    /// The path changed identity between the metadata check and use.
    #[error("path_changed")]
    PathChanged,
    /// Refused to open/close a raw descriptor on an inode that is open as a
    /// database in this process (it would release that connection's POSIX locks).
    #[error("open_database_inode")]
    OpenDbInode,
    /// A returned private-file handle still owns a raw descriptor on this
    /// database or a companion. Close every clone before opening SQLite.
    #[error("raw_file_in_use")]
    RawFileInUse,
    /// File larger than the caller's bound.
    #[error("file_too_large")]
    TooLarge,
    /// Invalid host resource plan. Only a static rejection code is retained.
    #[error("{0}")]
    HostResources(spud_proto::host_resources::HostResourceError),
    /// Database larger than the configured byte budget.
    #[error("store_capacity")]
    Capacity,
    /// Disk exhausted or reserved disk headroom unavailable.
    #[error("store_disk_full")]
    DiskFull,
    /// Invalid byte budget.
    #[error("store_budget")]
    Budget,
    /// Journal mode could not be set to the requested value.
    #[error("journal_mode")]
    JournalMode,
    /// Operation needs a read-write connection.
    #[error("read_only_connection")]
    ReadOnly,
    /// Invalid attach alias.
    #[error("invalid_alias")]
    InvalidAlias,
    /// Migration list or recorded history is inconsistent.
    #[error("{0}")]
    Migration(&'static str),
    /// Database schema is newer than this binary knows.
    #[error("schema_too_new")]
    SchemaTooNew,
    /// SQLite reported busy/locked.
    #[error("database_busy")]
    Busy,
    /// Other SQLite error.
    #[error("sqlite_error: {0}")]
    Sqlite(rusqlite::Error),
    /// Other I/O error.
    #[error("io_error: {0}")]
    Io(std::io::Error),
}

impl StoreError {
    /// Stable, log-safe code.
    pub fn code(&self) -> &'static str {
        match self {
            StoreError::InvalidPath => "invalid_db_path",
            StoreError::Missing => "db_missing",
            StoreError::Symlink => "symbolic_path_refused",
            StoreError::NotRegular => "not_regular_file",
            StoreError::WrongOwner => "file_owner",
            StoreError::BadMode => "file_permissions",
            StoreError::HardLinked => "file_hard_linked",
            StoreError::ParentDirectory => "directory_permissions",
            StoreError::Companion => "companion_file_permissions",
            StoreError::PathChanged => "path_changed",
            StoreError::OpenDbInode => "open_database_inode",
            StoreError::RawFileInUse => "raw_file_in_use",
            StoreError::TooLarge => "file_too_large",
            StoreError::HostResources(error) => error.code(),
            StoreError::Capacity => "store_capacity",
            StoreError::DiskFull => "store_disk_full",
            StoreError::Budget => "store_budget",
            StoreError::JournalMode => "journal_mode",
            StoreError::ReadOnly => "read_only_connection",
            StoreError::InvalidAlias => "invalid_alias",
            StoreError::Migration(code) => code,
            StoreError::SchemaTooNew => "schema_too_new",
            StoreError::Busy => "database_busy",
            StoreError::Sqlite(_) => "sqlite_error",
            StoreError::Io(_) => "io_error",
        }
    }

    /// True for SQLite busy/locked (retryable).
    pub fn is_busy(&self) -> bool {
        matches!(self, StoreError::Busy)
    }
}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        match e.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => StoreError::Busy,
            Some(rusqlite::ErrorCode::DiskFull) => StoreError::DiskFull,
            _ => StoreError::Sqlite(e),
        }
    }
}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        if e.raw_os_error() == Some(nix::libc::ENOSPC) { Self::DiskFull } else { Self::Io(e) }
    }
}
