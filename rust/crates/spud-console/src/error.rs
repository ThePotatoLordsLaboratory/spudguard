//! The console error: an HTTP status plus a stable, log-safe reason code
//! (Python `ApiError` and `OperatorError`). Reasons are static strings; no
//! request text, path or storage message ever reaches a response.

use spud_store::StoreError;

/// `(status, reason)` exactly as the Python console reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{reason}")]
pub struct ConsoleError {
    /// HTTP status code.
    pub status: u16,
    /// Stable snake_case reason code.
    pub reason: &'static str,
}

impl ConsoleError {
    /// New error.
    pub const fn new(status: u16, reason: &'static str) -> Self {
        ConsoleError { status, reason }
    }

    /// Stable code (the reason).
    pub const fn code(&self) -> &'static str {
        self.reason
    }

    /// 400 `invalid_query`.
    pub const fn invalid_query() -> Self {
        ConsoleError::new(400, "invalid_query")
    }

    /// 401 `authentication_required`.
    pub const fn unauthenticated() -> Self {
        ConsoleError::new(401, "authentication_required")
    }

    /// 403 `csrf_required`.
    pub const fn csrf() -> Self {
        ConsoleError::new(403, "csrf_required")
    }

    /// 503 `operator_unavailable` (Python's catch-all for store failures).
    pub const fn operator_unavailable() -> Self {
        ConsoleError::new(503, "operator_unavailable")
    }
}

impl From<StoreError> for ConsoleError {
    fn from(_: StoreError) -> Self {
        ConsoleError::operator_unavailable()
    }
}

impl From<spud_store::rusqlite::Error> for ConsoleError {
    fn from(_: spud_store::rusqlite::Error) -> Self {
        ConsoleError::operator_unavailable()
    }
}

/// Result alias.
pub type Result<T, E = ConsoleError> = std::result::Result<T, E>;
