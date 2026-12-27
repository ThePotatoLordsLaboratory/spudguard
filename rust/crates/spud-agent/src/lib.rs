//! Bounded explicit endpoint collection, durable cursors, metadata audit
//! assembly and finite/cancellable scheduling. No native adapter or deployment
//! parity is qualified by this library.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

pub mod agent_harness;
pub mod arp_watch;
pub mod audit;
pub mod audit_coalesce;
pub mod audit_exec;
pub mod audit_groups;
pub mod blackbox;
pub mod canary;
pub mod clock;
pub mod collectors;
pub mod enroll;
pub mod enroll_request;
pub mod error;
pub mod event;
pub mod fim;
pub mod fim_hash;
pub mod fim_reader;
pub mod fim_store;
pub mod fim_watch;
pub mod fsutil;
pub mod health;
pub mod inventory;
pub mod inventory_source;
pub mod journal;
pub mod journal_decompress;
pub mod journal_files;
pub mod journal_format;
pub mod journal_helper;
pub mod journal_native;
pub mod journal_silence;
pub mod keep_local;
pub mod liveness;
pub mod md5sum;
pub mod net_conn;
pub mod package_log;
pub mod package_owner;
pub mod persistence_watch;
pub mod policy;
pub mod proc_watch;
pub mod product_login;
pub mod recovery;
pub mod rootwatch;
pub mod rootwatch_format;
pub mod rootwatch_proc;
pub mod runtime;
pub mod secret_watch;
pub mod self_load;
pub mod service;
pub mod spool;
pub mod state;
pub mod supervisor;
pub mod tail;
pub mod text_mask;
pub mod uplink;
pub mod worker;

pub use error::AgentError;
pub use event::{Admission, AgentEvent, EventSink, Lane, Route, SinkError, Source};

/// Crate name, for diagnostics and receipts.
pub const CRATE: &str = env!("CARGO_PKG_NAME");
