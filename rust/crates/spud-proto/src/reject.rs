//! Stable rejection codes (the Python `Rejected("code")` pattern).
//!
//! A [`Rejected`] carries only a `&'static str` code, so untrusted text can
//! never reach logs through it (D0.5). Codes are snake_case ASCII
//! (`[a-z0-9_]{1,64}`); keep the Python code string when porting a check so
//! that receipts, metrics and tests keep matching.

use std::fmt;

/// A rejection with a stable, static code.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rejected {
    code: &'static str,
}

impl Rejected {
    /// Create a rejection. Use a snake_case literal, e.g. `Rejected::new("unexpected_fields")`.
    pub const fn new(code: &'static str) -> Self {
        Rejected { code }
    }

    /// The code.
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// Whether a code is well formed (`[a-z0-9_]{1,64}`). Tests should assert
    /// this for every code a crate defines.
    pub fn is_valid_code(code: &str) -> bool {
        !code.is_empty() && code.len() <= 64 && code.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
    }
}

impl fmt::Display for Rejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code)
    }
}

impl fmt::Debug for Rejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Rejected({})", self.code)
    }
}

impl std::error::Error for Rejected {}

/// Return `Err(Rejected::new(code))` unless `cond` holds.
#[inline]
pub fn ensure(cond: bool, code: &'static str) -> Result<(), Rejected> {
    if cond { Ok(()) } else { Err(Rejected::new(code)) }
}
