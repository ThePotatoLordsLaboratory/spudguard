//! SpudGuard ai implementation.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

pub mod audit;
pub mod audit_sample;
pub mod budget;
pub mod case_review;
pub mod d1;
pub mod door;
pub mod error;
pub mod escalation;
pub mod evidence;
pub mod evidence_v2;
pub mod front_line;
pub mod inference;
pub mod investigate;
pub mod line1_guard;
pub mod line2_checklist;
pub mod line3_critic;
mod line_text;
pub mod oauth;
mod outbound;
pub mod playbook_action;
pub mod provider_catalog;
pub mod projector;
pub mod registry;
pub mod profiles;
pub mod qualify;
pub mod quarantine_http;
pub mod quarantine_repair;
pub mod triage;
pub mod util;
pub mod verdict;
pub mod verdict_eval;
pub mod verdict_v2;

pub const CRATE: &str = env!("CARGO_PKG_NAME");
#[cfg(test)]
mod testkit;
