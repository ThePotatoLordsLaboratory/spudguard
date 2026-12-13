//! spud-core errors with stable, log-safe codes.

use spud_proto::Rejected;
use spud_store::StoreError;
use spud_store::rusqlite;

/// Any spud-core failure. Log [`CoreError::code`]; `Display` never contains
/// file contents, event bodies or SQL text.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    /// A validation failure with the Python `Rejected("…")` code.
    #[error(transparent)]
    Rejected(#[from] Rejected),
    /// Storage failure (open rules, SQLite errors, busy).
    #[error(transparent)]
    Store(#[from] StoreError),
    /// A file that must exist (for example a sealed ledger prefix) is missing.
    /// Python raised `FileNotFoundError` here.
    #[error("file_not_found")]
    NotFound,
    /// Other I/O failure (Python `OSError`).
    #[error("io_error")]
    Io(std::io::Error),
}

impl CoreError {
    /// Stable, log-safe code.
    pub fn code(&self) -> &'static str {
        match self {
            CoreError::Rejected(r) => r.code(),
            CoreError::Store(e) => e.code(),
            CoreError::NotFound => "file_not_found",
            CoreError::Io(_) => "io_error",
        }
    }

    /// The `Rejected` code if this is a validation failure (Python `isinstance(exc, Rejected)`).
    pub fn rejected(&self) -> Option<&'static str> {
        match self {
            CoreError::Rejected(r) => Some(r.code()),
            _ => None,
        }
    }

    /// True for SQLite busy/locked (retryable).
    pub fn is_busy(&self) -> bool {
        matches!(self, CoreError::Store(e) if e.is_busy())
    }

    /// True if there is no room left to store: SQLite reported a full database (`max_page_count`
    /// reached or disk full), or the system a full disk. `StoreError`'s own conversions make both
    /// [`StoreError::DiskFull`]; an error wrapped without them counts the same.
    pub fn is_storage_full(&self) -> bool {
        match self {
            CoreError::Store(StoreError::DiskFull) => true,
            CoreError::Store(StoreError::Sqlite(e)) => e.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull),
            CoreError::Store(StoreError::Io(e)) | CoreError::Io(e) => e.kind() == std::io::ErrorKind::StorageFull,
            _ => false,
        }
    }
}

impl From<rusqlite::Error> for CoreError {
    fn from(e: rusqlite::Error) -> Self {
        CoreError::Store(StoreError::from(e))
    }
}

impl From<std::io::Error> for CoreError {
    fn from(e: std::io::Error) -> Self {
        if e.kind() == std::io::ErrorKind::NotFound { CoreError::NotFound } else { CoreError::Io(e) }
    }
}

impl From<nix::errno::Errno> for CoreError {
    fn from(e: nix::errno::Errno) -> Self {
        CoreError::from(std::io::Error::from(e))
    }
}

/// Shorthand for `Err(CoreError::Rejected(Rejected::new(code)))`.
pub(crate) fn reject<T>(code: &'static str) -> Result<T, CoreError> {
    Err(CoreError::Rejected(Rejected::new(code)))
}

/// Result alias.
pub type CoreResult<T> = Result<T, CoreError>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error as IoError, ErrorKind};

    #[test]
    fn every_way_of_running_out_of_room_is_storage_full() {
        let sqlite = |code| rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(code), None);
        // A real full database, as a caller of the store sees it.
        let full = rusqlite::Connection::open_in_memory()
            .and_then(|db| db.execute_batch("PRAGMA max_page_count=1; CREATE TABLE t(a); CREATE TABLE u(a)"))
            .map_err(CoreError::from);
        assert!(full.as_ref().is_err_and(CoreError::is_storage_full), "{full:?}");
        for error in [
            CoreError::from(sqlite(rusqlite::ffi::SQLITE_FULL)),
            CoreError::Store(StoreError::DiskFull),
            CoreError::Store(StoreError::Sqlite(sqlite(rusqlite::ffi::SQLITE_FULL))),
            CoreError::Store(StoreError::from(IoError::from(ErrorKind::StorageFull))),
            CoreError::Store(StoreError::Io(IoError::from(ErrorKind::StorageFull))),
            CoreError::from(IoError::from(ErrorKind::StorageFull)),
        ] {
            assert!(error.is_storage_full(), "{error:?}");
        }
        for error in [
            CoreError::from(sqlite(rusqlite::ffi::SQLITE_BUSY)),
            CoreError::from(sqlite(rusqlite::ffi::SQLITE_CONSTRAINT)),
            CoreError::Store(StoreError::Capacity),
            CoreError::from(IoError::from(ErrorKind::PermissionDenied)),
            CoreError::NotFound,
            CoreError::Rejected(Rejected::new("queue_capacity_no_events_accepted")),
        ] {
            assert!(!error.is_storage_full(), "{error:?}");
        }
    }
}
