//! # spud-response
//!
//! SpudGuard's response desk and containment model (QUARANTINE-AND-REMEDIATION.md
//! §3–§7, SPUDGUARD-PLAN.md §3.4–§3.6). **No host-side effects:** nothing in this
//! crate runs `nft`, `qm`, SSH or any network call. Host effects are injected
//! through small traits ([`engine::LayerDriver`], [`intent::IntentStore`],
//! [`admission::NonceLedger`], [`admission::LiveIdentity`],
//! [`approval::SignatureVerifier`]) that `spud-execd` implements.
//!
//! The default build is **executor-safe** (no SQLite, tokio, HTTP or
//! serde_json; RUST-AND-REA-PROGRAM.md §3.4). Feature `desk` adds the
//! SQLite-backed candidate desk ([`desk`]). The Python session/exchange and lease-mirror
//! API is not yet ported; the candidate desk is not a production replacement.
//!
//! | Module | Owns |
//! |---|---|
//! | [`denylist`] | compiled protected-asset denylist (Q&R §3.3, PLAN §3.4) |
//! | [`registry`] | signed target registry and policy (Q&R §3.2, §5.3) |
//! | [`allowance`] | compiled allowance classes and per-level resolution (Q&R §4.1, §4.3) |
//! | [`caps`] | concurrency, duty-cycle, incident, rate caps (Q&R §5.7) |
//! | [`containment`] | lease/hold state machine and release authority (Q&R §4.2, §5.6, §6.1) |
//! | [`intent`] | persisted intent before action (v1 `State`) |
//! | [`engine`] | intent-first apply/undo driver over injected layers (v1 `Engine`) |
//! | [`manifest`] | candidate manifests, namespaces, canonical bytes (Q&R §5.4) |
//! | [`approval`] | key classes, signature verification seam, approval binding |
//! | [`admission`] | executor admission pipeline (Q&R §5.5) |
//! | [`receipt`] | receipt chain and sealed segments (Q&R §5.9) |
//! | [`linkage`] | case → recommendation → plan → approval → lease (Q&R §7.1–§7.2) |
//! | [`handoff`] | `handoff.v1` to remediation (Q&R §7.3) |
//! | [`auto`] | acting without the owner: closed action classes, the decision, the wait, standing authorisations, shadow and promotion |
//! | [`preflight`] | dependency-aware response preflight: hold on unknown management, telemetry, recovery or protected-service dependencies; narrows only |
//! | [`readiness`] | pre-action gate: preflight plus proposal deadline and clock; at most "may be put to the owner"; its owner-only snapshot file |
//! | [`network_host`] | network hosts (UniFi, Proxmox, OPNsense, pfSense, RouterOS, OpenWrt, nftables, signed webhook) that can quarantine a machine; validated config, no secrets |
//! | [`allowlist`] | Trial / Learning / Live modes, the empty-by-default per-host action allowlist, the hard infrastructure denylist and the quarantine circuit breaker |
//! | [`action_playbooks`] | deterministic action playbooks, bounded Line 3 quarantine tool verbs and the pure playbook decision |
//! | [`scenario_playbooks`] | per incident kind, what model lines 2, 3 and 4 may propose or do; policy data and a fail-closed check, no authority |
//! | [`desk`] | (feature `desk`) Rust-owned candidate desk (partial Python invariant port) |
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

pub mod action_playbooks;
pub mod admission;
pub mod allowance;
pub mod allowlist;
pub mod approval;
pub mod auto;
pub mod caps;
pub mod composition_gate;
pub mod containment;
pub mod deadline;
pub mod denylist;
pub mod engine;
pub mod error;
pub mod gateway_block;
pub mod handoff;
pub mod intent;
pub mod linkage;
pub mod manifest;
pub mod network_host;
pub mod preflight;
pub mod readiness;
pub mod receipt;
pub mod registry;
pub mod rpz;
pub mod scenario_playbooks;

#[cfg(feature = "desk")]
pub mod desk;

pub use error::ResponseError;

/// Crate name, for diagnostics and receipts.
pub const CRATE: &str = env!("CARGO_PKG_NAME");

/// Signing namespaces (SSHSIG `-n`, and the domain separator for every verifier).
pub mod namespace {
    /// Action manifests (Q&R §5.4).
    pub const MANIFEST: &str = "manifest@spudguard";
    /// Registry and policy (Q&R §5.3).
    pub const REGISTRY: &str = "registry@spudguard";
    /// Code and data releases (Q&R §5.11).
    pub const CODE: &str = "code@spudguard";
    /// Release manifests (SPUDGUARD-PLAN.md §3.5).
    pub const RELEASE: &str = "release@spudguard";
    /// Executor receipts (Q&R §5.9).
    pub const RECEIPT: &str = "receipt@spudguard";

    /// Every namespace this crate knows.
    pub const ALL: [&str; 5] = [MANIFEST, REGISTRY, CODE, RELEASE, RECEIPT];
}

/// Seconds in a day.
pub(crate) const DAY_SECS: i64 = 86_400;

pub mod approval_methods;

/// Public-only verification core for the unavailable two-code method.
pub mod two_codes;
