//! One error type for the crate, with stable log-safe codes.
//!
//! `Display` never contains file contents, secrets or untrusted text: only a
//! code (Python `Rejected("code")` strings are kept verbatim).

use spud_proto::Rejected;
use spud_store::StoreError;

/// Any spud-backup failure. Log [`BackupError::code`] only.
#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    /// A validation rejection with a stable code (Python `Rejected`).
    #[error("{0}")]
    Rejected(Rejected),
    /// spud-store refused or failed.
    #[error("{}", .0.code())]
    Store(StoreError),
    /// SQLite failure outside spud-store (interrupts map to `sqlite_interrupted`).
    #[error("{}", sqlite_code(.0))]
    Sqlite(rusqlite::Error),
    /// Operating-system I/O failure (Python `OSError`).
    #[error("io_error")]
    Io(std::io::Error),
}

fn sqlite_code(e: &rusqlite::Error) -> &'static str {
    match e.sqlite_error_code() {
        Some(rusqlite::ErrorCode::OperationInterrupted) => "sqlite_interrupted",
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => "database_busy",
        Some(rusqlite::ErrorCode::ConstraintViolation) => "sqlite_constraint",
        _ => "sqlite_error",
    }
}

impl BackupError {
    /// A rejection with a static code.
    pub const fn rejected(code: &'static str) -> Self {
        BackupError::Rejected(Rejected::new(code))
    }

    /// Stable, log-safe code.
    pub fn code(&self) -> &'static str {
        match self {
            BackupError::Rejected(r) => r.code(),
            BackupError::Store(StoreError::Sqlite(e)) => sqlite_code(e),
            BackupError::Store(e) => e.code(),
            BackupError::Sqlite(e) => sqlite_code(e),
            BackupError::Io(_) => "io_error",
        }
    }

    /// True for a missing file or directory (Python `FileNotFoundError`).
    pub fn is_not_found(&self) -> bool {
        match self {
            BackupError::Io(e) => e.kind() == std::io::ErrorKind::NotFound,
            BackupError::Store(StoreError::Missing) => true,
            BackupError::Store(StoreError::Io(e)) => e.kind() == std::io::ErrorKind::NotFound,
            _ => false,
        }
    }

    /// True if a SQLite statement was interrupted by a deadline.
    pub fn is_interrupted(&self) -> bool {
        self.code() == "sqlite_interrupted"
    }

    /// The rejection code, if this is a validation rejection.
    pub fn rejection(&self) -> Option<&'static str> {
        match self {
            BackupError::Rejected(r) => Some(r.code()),
            _ => None,
        }
    }
}

impl From<Rejected> for BackupError {
    fn from(r: Rejected) -> Self {
        BackupError::Rejected(r)
    }
}

impl From<StoreError> for BackupError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Io(io) => BackupError::from(io),
            other => BackupError::Store(other),
        }
    }
}

impl From<rusqlite::Error> for BackupError {
    fn from(e: rusqlite::Error) -> Self {
        BackupError::Sqlite(e)
    }
}

impl From<std::io::Error> for BackupError {
    /// I/O errors that wrap a [`Rejected`] (raised inside `Read`/`Write`
    /// adapters) are unwrapped back into the rejection.
    fn from(e: std::io::Error) -> Self {
        if let Some(r) = e.get_ref().and_then(|inner| inner.downcast_ref::<Rejected>()) {
            return BackupError::Rejected(*r);
        }
        BackupError::Io(e)
    }
}

impl From<nix::errno::Errno> for BackupError {
    fn from(e: nix::errno::Errno) -> Self {
        BackupError::Io(std::io::Error::from(e))
    }
}

/// Wrap a rejection in an `io::Error` (for `Read`/`Write` adapters); the
/// [`From<std::io::Error>`] conversion unwraps it again.
pub(crate) fn reject_io(code: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, Rejected::new(code))
}

/// Shorthand.
pub(crate) type Result<T, E = BackupError> = std::result::Result<T, E>;

/// `Err(Rejected(code))` unless `cond`.
pub(crate) fn ensure(cond: bool, code: &'static str) -> Result<()> {
    if cond { Ok(()) } else { Err(BackupError::rejected(code)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_wrapped_rejection_round_trips() {
        let e = BackupError::from(reject_io("snapshot_stream_limit"));
        assert_eq!(e.code(), "snapshot_stream_limit");
        assert_eq!(e.rejection(), Some("snapshot_stream_limit"));
        let plain = BackupError::from(std::io::Error::from(std::io::ErrorKind::NotFound));
        assert!(plain.is_not_found());
        assert_eq!(plain.code(), "io_error");
    }
}
