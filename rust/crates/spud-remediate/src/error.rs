//! Crate error with stable, log-safe codes.

use spud_proto::Rejected;

/// Any spud-remediate failure. Log [`RemediateError::code`], never untrusted text.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RemediateError {
    /// Strict parse, typed decode or encoding failure from spud-proto.
    #[error(transparent)]
    Proto(#[from] spud_proto::Error),
    /// Domain validation failure (keeps the Python `Rejected("code")` pattern).
    #[error(transparent)]
    Rejected(#[from] Rejected),
    /// The policy engine refused (the first refusal code is carried).
    #[error("policy_refused")]
    PolicyRefused {
        /// First refusal code (stable snake_case).
        first: &'static str,
    },
    /// Trusted configuration could not be read (store feature only).
    #[error("config_unreadable")]
    Config,
}

impl RemediateError {
    /// Stable, log-safe code.
    pub fn code(&self) -> &'static str {
        match self {
            RemediateError::Proto(e) => e.code(),
            RemediateError::Rejected(r) => r.code(),
            RemediateError::PolicyRefused { first } => first,
            RemediateError::Config => "config_unreadable",
        }
    }
}

impl From<spud_proto::ser::SerError> for RemediateError {
    fn from(e: spud_proto::ser::SerError) -> Self {
        RemediateError::Proto(spud_proto::Error::Ser(e))
    }
}

impl From<spud_proto::de::DeError> for RemediateError {
    fn from(e: spud_proto::de::DeError) -> Self {
        RemediateError::Proto(spud_proto::Error::De(e))
    }
}

/// Shorthand for `Err(Rejected::new(code))`.
pub(crate) fn reject<T>(code: &'static str) -> Result<T, Rejected> {
    Err(Rejected::new(code))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_stable_snake_case() {
        let errors = [
            RemediateError::Rejected(Rejected::new("unexpected_fields")),
            RemediateError::PolicyRefused { first: "target_not_in_registry" },
            RemediateError::Config,
        ];
        for e in errors {
            assert!(Rejected::is_valid_code(e.code()), "{}", e.code());
        }
    }
}
