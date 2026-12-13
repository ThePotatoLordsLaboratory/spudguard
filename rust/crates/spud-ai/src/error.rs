//! The crate error type. Every variant has a stable snake_case code; untrusted
//! text never reaches an error (log `.code()` only).

use spud_proto::Rejected;

/// spud-ai error.
#[derive(Debug, thiserror::Error)]
pub enum AiError {
    /// A validation or policy rejection carrying the Python `Rejected("code")` string.
    #[error("{0}")]
    Rejected(Rejected),
    /// The prompt does not fit the token/character budget (AI-1). Its own code,
    /// never reported as `backend_unavailable`: retrying cannot fix it.
    #[error("inference_context_overflow")]
    ContextOverflow {
        /// Estimated tokens the required prompt needs.
        needed: usize,
        /// Tokens available for the prompt.
        available: usize,
    },
    /// SQLite failure (no message text is retained in codes).
    #[error("ai_store_failure")]
    Sql(#[from] spud_store::rusqlite::Error),
    /// spud-store open/permission failure.
    #[error("ai_store_failure")]
    Store(#[from] spud_store::StoreError),
    /// I/O failure.
    #[error("ai_io_failure")]
    Io(#[from] std::io::Error),
}

impl AiError {
    /// Stable code for logs, receipts and case results.
    pub fn code(&self) -> &'static str {
        match self {
            AiError::Rejected(r) => r.code(),
            AiError::ContextOverflow { .. } => "inference_context_overflow",
            AiError::Sql(_) | AiError::Store(_) => "ai_store_failure",
            AiError::Io(_) => "ai_io_failure",
        }
    }

    /// Construct a rejection.
    pub const fn rejected(code: &'static str) -> Self {
        AiError::Rejected(Rejected::new(code))
    }

    /// True when this is a rejection with exactly `code`.
    pub fn is(&self, code: &str) -> bool {
        self.code() == code
    }
}

impl From<Rejected> for AiError {
    fn from(r: Rejected) -> Self {
        AiError::Rejected(r)
    }
}

impl From<spud_proto::ser::SerError> for AiError {
    fn from(_: spud_proto::ser::SerError) -> Self {
        AiError::rejected("serialization_failed")
    }
}

impl From<spud_proto::strict::ParseError> for AiError {
    fn from(e: spud_proto::strict::ParseError) -> Self {
        AiError::Rejected(Rejected::new(e.code()))
    }
}

/// Shorthand result.
pub type AiResult<T> = Result<T, AiError>;

/// `Err(AiError::rejected(code))`.
pub fn reject<T>(code: &'static str) -> AiResult<T> {
    Err(AiError::rejected(code))
}

/// `Err` unless `cond`.
pub fn ensure(cond: bool, code: &'static str) -> AiResult<()> {
    if cond { Ok(()) } else { reject(code) }
}
