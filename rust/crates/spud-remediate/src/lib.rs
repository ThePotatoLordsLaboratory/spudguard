//! # spud-remediate
//!
//! SpudGuard post-quarantine remediation (QUARANTINE-AND-REMEDIATION.md §6.4-§6.5,
//! §7.3, §8, §9). **No running-system adapter.** The execution module offers a confined offline
//! filesystem adapter and a recording fake; optional trusted-config and proposal
//! persistence remain behind the `store` feature.
//!
//! The crate is linked into both the desk (`sg-desk`) and the hypervisor executor
//! (`spudguard-execd-hv`), so the executor re-runs *identical* policy code (Q&R §8.5).
//! Without the `store` feature it depends only on `spud-proto` and small pure crates
//! (no SQLite, tokio, HTTP or serde_json), as the executor rule requires.
//!
//! Modules:
//! - [`facts`]: typed facts F1..Fn with content-derived `fact_id`s; strings that fail
//!   their fixed validators become `unparseable` facts (hash only).
//! - [`catalogue`]: the fixed action catalogue (no free shell) and typed parameters.
//! - [`paths`]: PR6 path rules (canonical form, allowed roots, denied prefixes).
//! - [`playbook`]: deterministic, rule-keyed playbooks that turn facts into candidates.
//! - [`threat`]: the deterministic threat classifier used by PR17.
//! - [`producer`]: offline retained case + independently supplied context → policy-stamped proposal.
//! - [`proposal`]: `spudguard.remediation_proposal/v2` (typed, versioned, self-digest).
//! - [`policy`]: the policy engine PR1-PR18.
//! - [`state`]: the remediation state machine RS0-RS14 (+ side states) and caps.
//! - [`rehearsal`]: rehearsal plans and receipts (RH-0/RH-1), range-check, V1 diff.
//! - [`recovery`]: post-recovery checklist: host release and credential rotation verified apart;
//!   what each attack scenario owes; its owner-only snapshot file.
//! - [`manifest`]: `remediate_apply`/`revert_S1` manifest binding and executor checks.
//! - [`handoff`]: `handoff.v1` (quarantine to remediation).
//! - [`ai`]: validation of the advisory AI selection (it cannot add anything).
//! - [`runbook`]: owner runbook rendering for non-VM targets (fixed templates).
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

pub mod ai;
pub mod catalogue;
pub mod decision_card;
pub mod error;
pub mod execution;
pub mod exact_undo;
#[cfg(feature = "store")]
pub use exact_undo::apply as exact_undo_fix;
pub mod confined;
pub mod facts;
pub mod file_binding;
pub mod handoff;
pub mod manifest;
pub mod paths;
pub mod playbook;
pub mod policy;
pub mod proposal;
pub mod producer;
pub mod recovery;
pub mod rehearsal;
pub mod runbook;
pub mod state;
#[cfg(feature = "store")]
pub mod store;
pub mod text;
pub mod threat;

pub use catalogue::{ApplyMode, ParamValue, TypedAction, Verb, VerbSpec};
pub use error::RemediateError;
pub use facts::{Assurance, Fact, FactAlias, FactBody, FactSet, FactType};
pub use policy::{PolicyConfig, PolicyInput, PolicyOutcome, Rule, Stage};
pub use proposal::RemediationProposal;
pub use state::{RemediationRecord, RemediationState};

/// Crate name, for diagnostics and receipts.
pub const CRATE: &str = env!("CARGO_PKG_NAME");

pub mod unit_transaction;
