//! SpudGuard wire implementation.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

pub mod backoff;
pub mod clear;
pub mod clear_v2;
pub mod codec;
pub mod commit;
pub mod enroll;
pub mod error;
pub mod ids;
pub mod inventory;
pub mod limits;
pub mod meter;
pub mod msg;
pub mod tls;

pub const CRATE: &str = env!("CARGO_PKG_NAME");
