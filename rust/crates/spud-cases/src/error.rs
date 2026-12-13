//! Crate error with stable, log-safe codes.
//!
//! The variants mirror the Python exception classes that callers branch on:
//! `Rejected`/`ValueError` (integrity or format: [`CasesError::Rejected`]),
//! `sqlite3.Error` and `OSError` (storage: [`CasesError::Store`]), and
//! `BlockingIOError` from a non-blocking `flock` ([`CasesError::Busy`]).

use spud_proto::Rejected;
use spud_store::StoreError;

/// Any spud-cases failure. Log [`CasesError::code`] only.
#[derive(Debug, thiserror::Error)]
pub enum CasesError {
    /// Validation or integrity failure (Python `Rejected`, a `ValueError`).
    #[error("{0}")]
    Rejected(#[from] Rejected),
    /// Storage failure from spud-store or SQLite (Python `sqlite3.Error` / `OSError`).
    #[error("{}", .0.code())]
    Store(#[from] StoreError),
    /// A non-blocking writer lock is held elsewhere (Python `BlockingIOError`).
    #[error("lock_busy")]
    Busy,
}

impl CasesError {
    /// Stable, log-safe code.
    pub fn code(&self) -> &'static str {
        match self {
            CasesError::Rejected(r) => r.code(),
            CasesError::Store(e) => e.code(),
            CasesError::Busy => "lock_busy",
        }
    }

    /// Shorthand for `CasesError::Rejected(Rejected::new(code))`.
    pub fn rejected(code: &'static str) -> Self {
        CasesError::Rejected(Rejected::new(code))
    }

    /// True for the Python `ValueError` family (integrity/format), which read
    /// paths may degrade on. Storage errors are never degraded silently.
    pub fn is_integrity(&self) -> bool {
        matches!(self, CasesError::Rejected(_))
    }

    /// The rejection code, if this is a rejection.
    pub fn rejection(&self) -> Option<&'static str> {
        match self {
            CasesError::Rejected(r) => Some(r.code()),
            _ => None,
        }
    }

    /// True for SQLite errors (Python `sqlite3.Error`), including busy/locked
    /// and interrupted statements.
    pub fn is_database(&self) -> bool {
        matches!(self, CasesError::Store(StoreError::Sqlite(_) | StoreError::Busy))
    }

    /// True for missing files (Python `FileNotFoundError`).
    pub fn is_not_found(&self) -> bool {
        match self {
            CasesError::Store(StoreError::Missing) => true,
            CasesError::Store(StoreError::Io(e)) => e.kind() == std::io::ErrorKind::NotFound,
            _ => false,
        }
    }
}

impl From<rusqlite::Error> for CasesError {
    fn from(e: rusqlite::Error) -> Self {
        CasesError::Store(StoreError::from(e))
    }
}

impl From<std::io::Error> for CasesError {
    fn from(e: std::io::Error) -> Self {
        CasesError::Store(StoreError::Io(e))
    }
}

impl From<spud_proto::strict::ParseError> for CasesError {
    fn from(e: spud_proto::strict::ParseError) -> Self {
        CasesError::Rejected(Rejected::new(e.code()))
    }
}

/// Crate result alias.
pub type Result<T, E = CasesError> = std::result::Result<T, E>;
