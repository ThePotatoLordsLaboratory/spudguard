//! The crate error. Every variant has a stable snake_case [`ResponseError::code`]
//! and an HTTP-like [`ResponseError::status`] (the Python `OperatorError(status, reason)`).

use spud_proto::Rejected;

/// Any spud-response failure. Log [`ResponseError::code`], never `Display` of inputs.
#[derive(Debug, thiserror::Error)]
pub enum ResponseError {
    /// Validation failure with a stable code (status 400 unless mapped).
    #[error("{0}")]
    Rejected(#[from] Rejected),
    /// Protocol (parse/encode) failure.
    #[error("{}", .0.code())]
    Proto(#[from] spud_proto::Error),
    /// Python `OperatorError(status, reason)` parity (desk and operator paths).
    #[error("{reason}")]
    Operator {
        /// HTTP-like status (400, 401, 403, 404, 409, 429, 503).
        status: u16,
        /// Stable reason code (kept from the Python code).
        reason: &'static str,
    },
    /// Storage failure (desk only).
    #[cfg(feature = "desk")]
    #[error("{}", .0.code())]
    Store(#[from] spud_store::StoreError),
    /// SQLite failure (desk only). The message is never shown to clients.
    #[cfg(feature = "desk")]
    #[error("response_store_error")]
    Sqlite(#[from] rusqlite::Error),
}

impl ResponseError {
    /// Python-style operator error.
    pub const fn operator(status: u16, reason: &'static str) -> Self {
        ResponseError::Operator { status, reason }
    }

    /// Stable, log-safe code.
    pub fn code(&self) -> &'static str {
        match self {
            ResponseError::Rejected(r) => r.code(),
            ResponseError::Proto(e) => e.code(),
            ResponseError::Operator { reason, .. } => reason,
            #[cfg(feature = "desk")]
            ResponseError::Store(e) => e.code(),
            #[cfg(feature = "desk")]
            ResponseError::Sqlite(e) => {
                if matches!(
                    e.sqlite_error_code(),
                    Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
                ) {
                    "database_busy"
                } else {
                    "response_store_error"
                }
            }
        }
    }

    /// HTTP-like status.
    pub fn status(&self) -> u16 {
        match self {
            ResponseError::Rejected(_) | ResponseError::Proto(_) => 400,
            ResponseError::Operator { status, .. } => *status,
            #[cfg(feature = "desk")]
            ResponseError::Store(_) | ResponseError::Sqlite(_) => 503,
        }
    }

    /// The operator reason when this is an operator error.
    pub fn reason(&self) -> &'static str {
        self.code()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_well_formed() {
        crate::denylist::enable_test_site();
        let errors = [
            ResponseError::from(Rejected::new("protected_asset")),
            ResponseError::operator(409, "request_conflict"),
            ResponseError::from(spud_proto::Error::from(Rejected::new("manifest_schema"))),
        ];
        for e in &errors {
            assert!(Rejected::is_valid_code(e.code()), "{}", e.code());
        }
        assert_eq!(errors[1].status(), 409);
        assert_eq!(errors[0].status(), 400);
    }
}
