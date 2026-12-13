//! Crate error type with stable, log-safe codes.

use spud_proto::Rejected;
use spud_store::StoreError;

/// Any spud-ingest failure. Log [`IngestError::code`] only.
#[derive(Debug, thiserror::Error)]
pub enum IngestError {
    /// A validation rejection (the Python `Rejected("code")`).
    #[error("{0}")]
    Rejected(Rejected),
    /// Storage layer refusal or failure.
    #[error("{}", .0.code())]
    Store(#[from] StoreError),
    /// SQLite error on an open connection.
    #[error("sqlite_error")]
    Sqlite(#[from] spud_store::rusqlite::Error),
    /// File-system error.
    #[error("io_error")]
    Io(#[from] std::io::Error),
}

impl IngestError {
    /// Stable snake_case code.
    pub fn code(&self) -> &'static str {
        match self {
            IngestError::Rejected(r) => r.code(),
            IngestError::Store(e) => e.code(),
            IngestError::Sqlite(e) => match e.sqlite_error_code() {
                Some(spud_store::rusqlite::ErrorCode::DiskFull) => "sqlite_full",
                Some(
                    spud_store::rusqlite::ErrorCode::DatabaseBusy | spud_store::rusqlite::ErrorCode::DatabaseLocked,
                ) => "database_busy",
                _ => "sqlite_error",
            },
            IngestError::Io(_) => "io_error",
        }
    }

    /// The rejection, if this is one.
    pub fn rejected(&self) -> Option<Rejected> {
        match self {
            IngestError::Rejected(r) => Some(*r),
            _ => None,
        }
    }
}

impl From<Rejected> for IngestError {
    fn from(r: Rejected) -> Self {
        IngestError::Rejected(r)
    }
}

/// Shorthand.
pub type Result<T, E = IngestError> = std::result::Result<T, E>;

/// `Err(Rejected::new(code).into())`.
pub fn reject<T>(code: &'static str) -> Result<T> {
    Err(IngestError::Rejected(Rejected::new(code)))
}
