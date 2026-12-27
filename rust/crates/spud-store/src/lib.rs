//! # spud-store
//!
//! The **only** code in SpudGuard that opens SQLite databases or private state
//! files. Owned by the foundation step; crate agents must not modify it (see
//! `CONVENTIONS.md`).
//!
//! - [`db`]: [`DbPath`], [`OpenOptions`] profiles, [`open_rw`] / [`open_ro`],
//!   and [`Db`] (derefs to `rusqlite::Connection`, supports lock-safe `attach`).
//! - [`migrate`]: forward-only migrations with a `schema_version` table.
//! - [`fs`]: lstat-only checks, `O_EXCL` creation, atomic replace, directory
//!   fsync, bounded reads that refuse live database inodes.
//! - [host_resources]: strictly validated, private resource plans.
//!
//! Re-exports `rusqlite` so callers use the exact same version.
//!
//! ```no_run
//! use spud_store::{DbPath, OpenOptions, open_rw, migrate::{migrate, Migration}};
//! # fn main() -> Result<(), spud_store::StoreError> {
//! let path = DbPath::new("/var/lib/spudguard/desk.sqlite")?;
//! let mut db = open_rw(&path, &OpenOptions::rust_owned())?;
//! const M: &[Migration] = &[Migration { version: 1, name: "init", sql: "CREATE TABLE t(x INTEGER);" }];
//! migrate(&mut db, M, 0.0)?;
//! db.execute("INSERT INTO t VALUES (1)", [])?;
//! # Ok(()) }
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

pub mod atomic_redo;
pub mod capacity;
pub mod db;
pub mod error;
pub mod fs;
pub mod host_resources;
pub mod migrate;
pub mod registry;

pub use db::{Create, Db, DbPath, JournalMode, OpenOptions, Synchronous, open_ro, open_rw};
pub use error::StoreError;
pub use host_resources::{
    HOST_RESOURCES_FILENAME, MAX_HOST_RESOURCES_FILE_BYTES, load_host_resources, load_host_resources_or_default,
    save_host_resources,
};
pub use rusqlite;

#[cfg(test)]
mod concurrency_tests;
