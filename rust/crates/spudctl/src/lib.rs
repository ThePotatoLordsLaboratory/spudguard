//! Local operator tools. Release commands default to simulation and require
//! explicit configuration. Other production verbs remain refused.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]
mod capability_review;
pub mod case_bundle;
pub mod cli;
pub mod config;
pub mod der;
pub mod error;
pub mod fleet;
pub mod fleet_checks;
pub mod fleet_list;
pub mod fleet_remote;
pub mod fsops;
pub mod inventory;
pub mod node_install;
pub mod operator_check;
pub mod ops_cli;
pub mod pki;
pub mod qualify;
pub mod receipts;
pub mod remediation;
pub mod release;
pub mod release_keys;
pub mod release_cli;
pub mod resources;
pub mod rules_test;
pub mod runner;
pub mod sensor_wizard;
pub mod sim;
pub mod site_edit;
pub mod storage_adapters;
pub mod text;
pub mod update;
pub const CRATE: &str = env!("CARGO_PKG_NAME");

pub mod release_approval;
