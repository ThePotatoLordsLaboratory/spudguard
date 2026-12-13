//! # spud-cases
//!
//! SpudGuard cases: the case state machine, bounded read-only case views, same-source
//! correlation, hot-to-cold retention, immutable archive segments, coherent archive
//! queries, bounded storage maintenance, operator-initiated retrospective links across a
//! small selected case set ([`retrospective`]), a read-only custody and completeness audit
//! ([`custody_audit`]) and both reports as owner-only files ([`snapshot`]).
//!
//! Ported from the production Python modules (sha256 of the exact sources are in
//! `PORTED_FROM`): `cases.py`, `correlation.py`, `retention.py`, `archive_segments.py`,
//! `archive_query.py`, `case_query.py` and `storage_maintenance.py`.
//!
//! ## Lock rule
//! Every database is opened by `spud-store` (`open_rw`, `open_ro`, `Db::attach`). This
//! crate never opens or closes a raw descriptor on a database path. That removes the
//! `retention.private_file` and `ReadOnlyQueue` hazard class (closing any descriptor on
//! a database inode drops the process's POSIX locks; the Nov 2 ledger corruption).
//! Segment parts are hashed with `spud_store::fs::read_private_file_bounded`, which
//! refuses inodes that are open as a database in this process.
//!
//! ## Boundaries
//! The hot work queue belongs to spud-core. This crate reaches it through
//! [`queue::HotQueue`]. Storage-maintenance reaches the ledger through
//! [`maintenance::LedgerSegments`] and the filesystem free-space probe through
//! [`maintenance::FreeSpace`]. DNS context validation is injected through
//! [`case_query::NetworkContextValidator`].
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

pub mod archive_query;
pub mod autoclose;
pub mod case_query;
pub mod cases;
pub mod community_share;
pub mod correlation;
pub mod custody_audit;
pub mod deadline;
pub mod error;
pub mod maintenance;
pub mod queue;
pub mod retention;
pub mod retrospective;
pub mod sanitized_export;
pub mod segments;
pub mod snapshot;
pub mod sql;
pub mod state;

#[cfg(test)]
mod custody_audit_tests;
#[cfg(test)]
mod testkit;
#[cfg(test)]
mod tests;

pub use cases::{Case, CaseSource};
pub use deadline::Deadline;
pub use error::CasesError;
pub use queue::{HotQueue, ReadOnlyQueue};
pub use segments::{SegmentReader, SegmentStore};

/// Crate name, for diagnostics and receipts.
pub const CRATE: &str = env!("CARGO_PKG_NAME");

/// The Python sources this crate was ported from, with their sha256 at port time
/// (`defense-protocol-v1/current`, 2026-11-02).
pub const PORTED_FROM: [(&str, &str); 7] = [
    ("cases.py", "6fa2e1fce673d885eaec02d6d937ed7a366863b535000efb14612f8eeec2fae4"),
    ("correlation.py", "ef397010e8c10d77dad28874888a51006e0c0cf6cd89f0d49694055a78f6ef44"),
    ("retention.py", "126079e64610dc0468c34f9e02526353a05ab0afc1cb8b9b2403af007147892b"),
    ("archive_segments.py", "ee47b67cb359f734101032aebf187378b518d212b6b5a322226c2c6ceec2dbd6"),
    ("archive_query.py", "5c4b78ef2bfdd0ecf376f43132ab58cc59e09e0b42e95b3b189ad4312b4c9ee1"),
    ("case_query.py", "4e48c0cd08bd72df22a097bd5b0f7362aab4defd1a9afb40dbe65d85b6649836"),
    ("storage_maintenance.py", "148b4199e76c79a63ede0d94669f8af9cb8e8582d37504823552297a94a3ccdf"),
];
