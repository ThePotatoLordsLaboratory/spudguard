//! SpudGuard core: durable work queue, hash-chained audit ledger with sealed
//! prefix history, and bounded operator recovery replay.
//!
//! Day-1 scope (ported from the production Python; hashes in each module doc):
//! - [`queue`]: `intake.WorkQueue` (leases, capacity with the urgent reserve,
//!   priorities, dedupe, notification admission hook) and `intake.priority`;
//! - [`ledger`]: `defense.Ledger` and `ledger_history` (append-only chain,
//!   sealed prefixes, verification, crash-safe prepare/seal);
//! - [`recovery`]: `recovery.replay` (bounded, hash-pinned re-admission).
//!
//! Storage goes only through `spud-store` (the POSIX-lock-safe opener). The
//! databases keep Python's exact schema so Rust and Python can share them
//! during the transition; nothing here migrates a Python-shared database.
//!
//! Not yet ported here (other spud-core areas): cases/evidence, retention,
//! archive segments, outbox, registry, health, metrics.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

pub mod error;
pub mod fsutil;
pub mod ledger;
pub mod queue;
pub mod recovery;

#[cfg(test)]
pub(crate) mod testutil;

pub use error::{CoreError, CoreResult};
pub use ledger::{Ledger, LedgerArchive, LedgerSink};
pub use queue::WorkQueue;

/// Crate name, for diagnostics and receipts.
pub const CRATE: &str = env!("CARGO_PKG_NAME");
