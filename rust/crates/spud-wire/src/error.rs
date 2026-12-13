//! The crate error type. Every variant has a stable, log-safe snake_case code.
//!
//! `Display` never contains untrusted text: peer-supplied GOAWAY codes are
//! validated tokens and are only exposed through [`WireError::peer_code`].

use spud_proto::canonical::v2::V2Error;
use spud_proto::frame::FrameError;

/// Any spud-wire failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    /// Frame header or size violation (checked before buffering).
    #[error("{}", .0.code())]
    Frame(FrameError),
    /// Canonical v2 encode/decode failure (strict parser, depth, budget, floats, schema).
    #[error("{0}")]
    Codec(&'static str),
    /// A message, batch or state transition was rejected (Python `Rejected("code")`).
    #[error("{0}")]
    Rejected(&'static str),
    /// TLS configuration, handshake or identity failure.
    #[error("{0}")]
    Tls(&'static str),
    /// Socket I/O failure (kind only; no OS text).
    #[error("io_error")]
    Io(std::io::ErrorKind),
    /// A deadline expired.
    #[error("{0}")]
    Timeout(&'static str),
    /// The peer closed the connection.
    #[error("connection_closed")]
    Closed,
    /// The peer sent GOAWAY with a (validated) token code.
    #[error("peer_goaway")]
    PeerGoAway(String),
    /// Storage failure (spool or commit store).
    #[error("{0}")]
    Store(&'static str),
    /// Signature, key or grant verification failure.
    #[error("{0}")]
    Crypto(&'static str),
}

impl WireError {
    /// Stable, log-safe code.
    pub fn code(&self) -> &'static str {
        match self {
            WireError::Frame(e) => e.code(),
            WireError::Codec(c)
            | WireError::Rejected(c)
            | WireError::Tls(c)
            | WireError::Timeout(c)
            | WireError::Store(c)
            | WireError::Crypto(c) => c,
            WireError::Io(_) => "io_error",
            WireError::Closed => "connection_closed",
            WireError::PeerGoAway(_) => "peer_goaway",
        }
    }

    /// The validated token code the peer sent with GOAWAY, if any.
    pub fn peer_code(&self) -> Option<&str> {
        match self {
            WireError::PeerGoAway(c) => Some(c),
            _ => None,
        }
    }

    /// Whether this error is a protocol/safety rejection (as opposed to transport trouble).
    /// Rejections must not be retried blindly; they need operator attention.
    pub fn is_rejection(&self) -> bool {
        matches!(self, WireError::Rejected(_) | WireError::Crypto(_) | WireError::Codec(_) | WireError::Frame(_))
    }

    /// Code to send to the peer in a GOAWAY for this local error.
    pub fn goaway_code(&self) -> &'static str {
        match self {
            WireError::Io(_) | WireError::Closed | WireError::PeerGoAway(_) => "transport",
            WireError::Store(_) => "manager_unavailable",
            other => other.code(),
        }
    }
}

impl From<FrameError> for WireError {
    fn from(e: FrameError) -> Self {
        WireError::Frame(e)
    }
}

impl From<V2Error> for WireError {
    fn from(e: V2Error) -> Self {
        WireError::Codec(e.code())
    }
}

impl From<spud_proto::Rejected> for WireError {
    fn from(e: spud_proto::Rejected) -> Self {
        WireError::Rejected(e.code())
    }
}

impl From<std::io::Error> for WireError {
    fn from(e: std::io::Error) -> Self {
        WireError::Io(e.kind())
    }
}

impl From<spud_proto::ser::SerError> for WireError {
    fn from(e: spud_proto::ser::SerError) -> Self {
        WireError::Codec(e.code())
    }
}

impl From<spud_proto::de::DeError> for WireError {
    fn from(e: spud_proto::de::DeError) -> Self {
        // Never use `.message()`: it can quote input.
        WireError::Codec(e.code())
    }
}

impl From<spud_proto::strict::ParseError> for WireError {
    fn from(e: spud_proto::strict::ParseError) -> Self {
        WireError::Codec(e.code())
    }
}

impl From<tokio::time::error::Elapsed> for WireError {
    fn from(_: tokio::time::error::Elapsed) -> Self {
        WireError::Timeout("io_timeout")
    }
}

/// Shorthand for a rejection.
pub(crate) const fn rejected(code: &'static str) -> WireError {
    WireError::Rejected(code)
}

/// Shorthand: `Ok(())` if `cond`, else the rejection.
pub(crate) fn ensure(cond: bool, code: &'static str) -> Result<(), WireError> {
    if cond { Ok(()) } else { Err(rejected(code)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_static_snake_case() {
        let errors = [
            WireError::Frame(FrameError::TooLarge),
            WireError::Codec("duplicate_json_key"),
            WireError::Rejected("replay_conflict"),
            WireError::Tls("pin_mismatch"),
            WireError::Io(std::io::ErrorKind::BrokenPipe),
            WireError::Timeout("ack_timeout"),
            WireError::Closed,
            WireError::PeerGoAway("shutdown".into()),
            WireError::Store("spool_full"),
            WireError::Crypto("grant_signature"),
        ];
        for e in errors {
            assert!(spud_proto::Rejected::is_valid_code(e.code()), "{}", e.code());
            assert_eq!(e.to_string(), e.code());
        }
    }
}
