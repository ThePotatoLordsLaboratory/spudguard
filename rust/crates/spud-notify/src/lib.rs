//! SpudGuard notify implementation.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

pub mod backlog;
pub mod brief;
pub mod config;
pub mod error;
pub mod handset_ack;
pub mod hosts;
pub mod message;
pub mod metrics;
pub mod outbox;
pub mod probe;
pub mod publish;
pub mod quiet_hours;
pub mod redact;
pub mod schema;
pub mod snapshot;
pub mod test_notification;

pub const CRATE: &str = env!("CARGO_PKG_NAME");
