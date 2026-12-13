//! The crate error. Every variant has a stable snake_case [`ExecError::code`];
//! logs carry codes only, never untrusted text (CONVENTIONS.md §3).

use spud_proto::Rejected;

/// Any spud-execd failure.
#[derive(Debug, thiserror::Error)]
pub enum ExecError {
    /// A decision or validation failure with a stable code.
    #[error("{0}")]
    Rejected(#[from] Rejected),
    /// Protocol (strict parse / encode) failure.
    #[error("{}", .0.code())]
    Proto(#[from] spud_proto::Error),
    /// I/O failure. `code` names the operation; the source is never logged.
    #[error("{code}")]
    Io {
        /// Stable operation code (for example `state_write`).
        code: &'static str,
        /// The underlying error (diagnostics only).
        #[source]
        source: std::io::Error,
    },
}

impl ExecError {
    /// An I/O failure with an operation code.
    pub fn io(code: &'static str, source: std::io::Error) -> Self {
        ExecError::Io { code, source }
    }

    /// Stable, log-safe code.
    pub fn code(&self) -> &'static str {
        match self {
            ExecError::Rejected(r) => r.code(),
            ExecError::Proto(e) => e.code(),
            ExecError::Io { code, .. } => code,
        }
    }

    /// Collapse into a [`Rejected`] with the same code.
    pub fn rejected(&self) -> Rejected {
        Rejected::new(self.code())
    }
}

impl From<ExecError> for Rejected {
    fn from(e: ExecError) -> Self {
        e.rejected()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_well_formed() {
        spud_response::denylist::enable_test_site();
        let errors = [
            ExecError::from(Rejected::new("invalid_signature")),
            ExecError::io("state_write", std::io::Error::other("x")),
            ExecError::from(spud_proto::Error::from(Rejected::new("manifest_schema"))),
        ];
        for e in &errors {
            assert!(Rejected::is_valid_code(e.code()), "{}", e.code());
            assert_eq!(e.rejected().code(), e.code());
        }
    }
}
