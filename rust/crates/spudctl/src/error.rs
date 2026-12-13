//! The crate error type. Every variant has a stable snake_case [`CtlError::code`];
//! `Display` never contains file contents or command output.

use spud_proto::Rejected;
use spud_store::StoreError;

/// Any spudctl failure.
#[derive(Debug, thiserror::Error)]
pub enum CtlError {
    /// Validation or gate refusal with a stable code.
    #[error("{0}")]
    Rejected(#[from] Rejected),
    /// Private-file or state failure.
    #[error("{}", .0.code())]
    Store(#[from] StoreError),
    /// Strict JSON / canonical encoding failure.
    #[error("{}", .0.code())]
    Proto(#[from] spud_proto::Error),
    /// Other I/O failure.
    #[error("io_error")]
    Io(#[from] std::io::Error),
}

impl CtlError {
    /// Stable, log-safe code.
    pub fn code(&self) -> &'static str {
        match self {
            CtlError::Rejected(r) => r.code(),
            CtlError::Store(e) => e.code(),
            CtlError::Proto(e) => e.code(),
            CtlError::Io(_) => "io_error",
        }
    }
}

impl From<spud_proto::ser::SerError> for CtlError {
    fn from(e: spud_proto::ser::SerError) -> Self {
        CtlError::Proto(spud_proto::Error::Ser(e))
    }
}

impl From<spud_proto::strict::ParseError> for CtlError {
    fn from(e: spud_proto::strict::ParseError) -> Self {
        CtlError::Proto(spud_proto::Error::Parse(e))
    }
}

impl From<spud_proto::de::DeError> for CtlError {
    fn from(e: spud_proto::de::DeError) -> Self {
        CtlError::Proto(spud_proto::Error::De(e))
    }
}

/// Shorthand for a coded refusal.
pub fn rej(code: &'static str) -> CtlError {
    CtlError::Rejected(Rejected::new(code))
}

/// Result alias.
pub type Result<T, E = CtlError> = std::result::Result<T, E>;

/// Fail with `code` unless `cond` holds.
pub fn ensure(cond: bool, code: &'static str) -> Result<()> {
    if cond { Ok(()) } else { Err(rej(code)) }
}
