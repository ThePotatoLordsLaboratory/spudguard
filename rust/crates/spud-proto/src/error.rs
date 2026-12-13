//! Crate-level error that unifies the module errors.

use crate::canonical::v2::V2Error;
use crate::de::DeError;
use crate::digest::InvalidDigest;
use crate::frame::FrameError;
use crate::reject::Rejected;
use crate::ser::SerError;
use crate::strict::ParseError;

/// Any spud-proto failure. Log [`Error::code`], never `Display` of untrusted data.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Strict JSON parse failure.
    #[error(transparent)]
    Parse(#[from] ParseError),
    /// Typed decoding failure.
    #[error(transparent)]
    De(#[from] DeError),
    /// Serialization failure.
    #[error(transparent)]
    Ser(#[from] SerError),
    /// Canonical v2 failure.
    #[error(transparent)]
    V2(#[from] V2Error),
    /// Frame failure.
    #[error(transparent)]
    Frame(#[from] FrameError),
    /// Invalid digest text.
    #[error(transparent)]
    Digest(#[from] InvalidDigest),
    /// Domain validation failure.
    #[error(transparent)]
    Rejected(#[from] Rejected),
}

impl Error {
    /// Stable, log-safe code.
    pub fn code(&self) -> &'static str {
        match self {
            Error::Parse(e) => e.code(),
            Error::De(e) => e.code(),
            Error::Ser(e) => e.code(),
            Error::V2(e) => e.code(),
            Error::Frame(e) => e.code(),
            Error::Digest(_) => "invalid_sha256",
            Error::Rejected(r) => r.code(),
        }
    }
}
