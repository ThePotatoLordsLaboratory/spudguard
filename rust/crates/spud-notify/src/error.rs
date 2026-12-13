//! The crate error type with stable, log-safe codes.

use spud_proto::Rejected;
use spud_store::StoreError;

/// Any spud-notify failure. Log [`NotifyError::code`]; `Display` never carries
/// untrusted text, topics, tokens or response bodies.
#[derive(Debug, thiserror::Error)]
pub enum NotifyError {
    /// A validation failure with a Python-compatible `Rejected("code")`.
    #[error("{0}")]
    Rejected(Rejected),
    /// Storage failure (open, permissions, busy, SQLite).
    #[error("{}", .0.code())]
    Store(StoreError),
    /// Configuration failure (static code).
    #[error("{0}")]
    Config(&'static str),
    /// HTTP client construction or transport setup failure (static code).
    #[error("{0}")]
    Transport(&'static str),
}

impl NotifyError {
    /// Stable snake_case code.
    pub fn code(&self) -> &'static str {
        match self {
            NotifyError::Rejected(r) => r.code(),
            NotifyError::Store(e) => e.code(),
            NotifyError::Config(c) | NotifyError::Transport(c) => c,
        }
    }

    /// True when the underlying SQLite reported busy/locked (retryable).
    pub fn is_busy(&self) -> bool {
        matches!(self, NotifyError::Store(e) if e.is_busy())
    }

    /// Shorthand for a rejection.
    pub const fn rejected(code: &'static str) -> Self {
        NotifyError::Rejected(Rejected::new(code))
    }
}

impl From<Rejected> for NotifyError {
    fn from(r: Rejected) -> Self {
        NotifyError::Rejected(r)
    }
}

impl From<StoreError> for NotifyError {
    fn from(e: StoreError) -> Self {
        NotifyError::Store(e)
    }
}

impl From<rusqlite::Error> for NotifyError {
    fn from(e: rusqlite::Error) -> Self {
        NotifyError::Store(StoreError::from(e))
    }
}

/// Crate result alias.
pub type Result<T, E = NotifyError> = std::result::Result<T, E>;
