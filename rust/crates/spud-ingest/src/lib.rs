//! SpudGuard ingest implementation.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

pub mod agent_alert;
pub mod binding_id;
pub mod error;
pub mod event_context;
pub mod feed_records;
pub mod intake;
pub mod isotime;
pub mod netaddr;
pub mod native;
pub mod py;
pub mod rollup;
pub mod routine;
pub mod site;
pub mod source;

pub const CRATE: &str = env!("CARGO_PKG_NAME");
