//! Offline BN-01/02/07 admission plus a census-tracked typed compatibility replay engine.
//!
//! No transport, storage opener, scheduler, model invocation, notification sender or
//! enforcement exists here. The parent authenticates enrollment/epochs, persists
//! snapshots and commits evidence through [`EvidenceSink`]. Never create a peer
//! from a payload device claim or UDP exporter field. See module contracts.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

mod admission;
mod boundary;
mod native;
pub use native::{
    CollectorInput, NOBODY_UID, NativeFinding, NativeRecord, PRIV_TOOLS, PrivilegeDenied, PrivilegeDeniedTrigger,
    UNREADABLE_LINE_CODE, UNREADABLE_LINE_INTERVAL_SECONDS, UNREADABLE_LINE_TRACKED, UnreadableLineFinding,
    UnreadableLineLimiter, UnreadableLineRecord, collector_fact, native_finding, privilege_denied,
    unreadable_line_finding,
};
mod liveness;
mod rules;
mod types;
mod engine;
mod corpus;
pub mod agentic;
pub mod canary;
pub mod chain;
pub mod routine;
pub mod shell_ast;
pub mod site;
pub use engine::*;
pub use corpus::baseline_rules;
mod labels;
pub use labels::{RuleLabel, native_label, rule_label};

pub use admission::*;
pub use boundary::*;
pub use liveness::*;
pub use rules::*;
pub use types::*;

pub const CRATE: &str = env!("CARGO_PKG_NAME");

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid_limits")]
    InvalidLimits,
    #[error("capacity_exhausted")]
    Capacity,
    #[error("unknown_peer")]
    UnknownPeer,
    #[error("enrollment_conflict")]
    EnrollmentConflict,
    #[error("invalid_epoch")]
    Epoch,
    #[error("monotonic_regression")]
    MonotonicRegression,
    #[error("invalid_boundary")]
    Boundary,
    #[error("invalid_event")]
    Event,
}
impl Error {
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidLimits => "invalid_limits",
            Self::Capacity => "capacity_exhausted",
            Self::UnknownPeer => "unknown_peer",
            Self::EnrollmentConflict => "enrollment_conflict",
            Self::Epoch => "invalid_epoch",
            Self::MonotonicRegression => "monotonic_regression",
            Self::Boundary => "invalid_boundary",
            Self::Event => "invalid_event",
        }
    }
}
