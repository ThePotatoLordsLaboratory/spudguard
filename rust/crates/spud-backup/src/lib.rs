//! Coherent v1 SQLite backup/export/restore, strict bounded gzip/USTAR,
//! read-only semantic validation, immutable object cache, and transport traits.
//!
//! v1 refuses segmented archives and ledger prefixes. Incremental v2/v3 envelopes
//! require the mandatory snapshot verifier trait to be wired to core/cases by
//! the coordinator. Production SSH/provider adapters remain unqualified.
//! No scheduler, host connection, or production publisher is installed here.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

pub mod archive;
pub mod budget;
pub mod bundle;
pub mod client;
pub mod confidence;
pub mod error;
pub mod export;
pub mod files;
pub mod gate;
pub mod incremental;
pub mod posture;
pub mod posture_writer;
pub mod provider;
pub mod request;
pub mod restore_drill;
pub mod service;
pub mod snapshot;
mod sqlite;
pub mod verify;
pub mod wire;

pub use budget::{Budget, Clock, SystemClock};
pub use error::BackupError;
pub use files::FileFact;

/// Crate name, for diagnostics and receipts.
pub const CRATE: &str = env!("CARGO_PKG_NAME");
pub mod manager_snapshot;
