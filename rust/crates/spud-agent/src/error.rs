//! The crate error type. Log [`AgentError::code`] only; `Display` never contains
//! untrusted text, file contents or secrets.

use crate::event::SinkError;
use spud_proto::Rejected;
use spud_proto::canonical::v2::V2Error;
use spud_store::StoreError;

/// Any spud-agent failure.
#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    /// A validation rejection with a stable code (Python `Rejected("code")`).
    #[error("{0}")]
    Rejected(#[from] Rejected),
    /// Storage failure (spud-store / SQLite).
    #[error("{}", .0.code())]
    Store(#[from] StoreError),
    /// I/O failure outside the store.
    #[error("io_error")]
    Io(#[from] std::io::Error),
    /// OS call failure (nix).
    #[error("os_error")]
    Os(#[from] nix::errno::Errno),
    /// The event sink refused or failed.
    #[error("{}", .0.code())]
    Sink(#[from] SinkError),
    /// An event could not be encoded as canonical v2.
    #[error("{}", .0.code())]
    Encode(#[from] V2Error),
    /// Configuration is invalid (code names the problem).
    #[error("{0}")]
    Config(&'static str),
}

impl From<spud_store::rusqlite::Error> for AgentError {
    fn from(e: spud_store::rusqlite::Error) -> Self {
        AgentError::Store(StoreError::from(e))
    }
}

impl AgentError {
    /// Stable, log-safe code.
    pub fn code(&self) -> &'static str {
        match self {
            AgentError::Rejected(r) => r.code(),
            AgentError::Store(e) => e.code(),
            AgentError::Io(_) => "io_error",
            AgentError::Os(_) => "os_error",
            AgentError::Sink(e) => e.code(),
            AgentError::Encode(e) => e.code(),
            AgentError::Config(code) => code,
        }
    }
}

/// Shorthand for a rejection error.
pub fn reject(code: &'static str) -> AgentError {
    AgentError::Rejected(Rejected::new(code))
}
