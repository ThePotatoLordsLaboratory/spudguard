//! # spud-execd
//!
//! **Qualification status:** the role table below describes the intended deployment.
//! CLI check/preflight modes refuse activation. Root operator-session cleanup can
//! invoke the fixed bounded nft backend after local qualification checks.
//! Shared bridge lease (Q1, Q2) dispatch includes durable caps/custody and replay. nft 1.1.7
//! captured meter/readback forms are decoded; nft 1.1.3 captures remain unqualified.
//! The explicit local second-verifier adapter is fixture-tested only; service
//! custody remains unqualified. No ready marker is emitted.
//!
//! SpudGuard node executors (QUARANTINE-AND-REMEDIATION.md §3.4, §5.4–§5.12,
//! §6.1–§6.3; SPUDGUARD-PLAN.md §4.16; RUST-AND-REA-PROGRAM.md §6.6):
//!
//! | Binary | Privilege | Does |
//! |---|---|---|
//! | `sg-verify` | none (`DynamicUser`, `PrivateNetwork`) | Q&R §5.5 admission: bounded strict parse, vetted SSHSIG framing + in-process FIDO verify (UP+UV), `ssh-keygen -Y verify` as the second verifier, nonce ledger, time, compiled registry minus compiled denylist, live identity, caps. Emits a fixed 40-byte [`record::AdmittedRecord`] and nothing else. |
//! | `sg-apply` | `CAP_NET_ADMIN` only | Builds an nft batch for the target's tap port **from compiled templates only** ([`bridge`]), lints it, applies it with `/usr/sbin/nft -f -`, reads back with `nft -j list table bridge spudguard_contain` (strict parser, ≤ 1 MiB) and commits or rolls back ([`engine`]). |
//! | `sg-guardian` | `CAP_NET_ADMIN`, read `/etc/pve` | Independent expiry / identity-drift checker. Releases on wall, monotonic or boot-ID expiry and on drift, with no network, UniFi or workstation dependency ([`guardian`]). |
//!
//! Everything that touches the host goes through a trait ([`bridge::NftRunner`],
//! [`pve::PveSource`], [`admission::SecondVerifier`], [`engine::StateStore`],
//! [`clock::Clock`], [`clock::TimeTrust`]), so the whole decision path is tested
//! without root. The explicit namespace harness runs real nft only in its isolated namespace.
//!
//! Executor rule (RUST-AND-REA-PROGRAM.md §3.4): no SQLite, tokio, HTTP or
//! serde_json in this crate. JSON is read with `spud_proto::strict` and written
//! with `spud_proto::canonical`.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

pub mod admission;
mod one_key;
pub mod approver;
pub mod two_codes;
pub mod passkey;
pub mod allowed_signers;
pub mod breaker_gate;
pub mod bridge;
pub mod capacity;
pub mod caps;
pub mod circuit_breaker;
pub mod clock;
pub mod cmd;
pub mod config;
pub mod custody;
pub mod custody_ipc;
pub mod dispatch;
pub mod completion;
pub mod durable;
pub mod engine;
pub mod error;
pub mod evidence;
pub use dispatch::flow::stage_a4;
pub mod guardian;
pub mod blockapply;
pub mod blockdrill;
pub mod hostblock;
pub mod journal;
pub mod local;
pub mod nft;
pub mod notify;
pub mod operation;
pub mod privfile;
pub mod process;
mod qr;
pub mod pve;
pub mod qualification;
pub mod quarantine_host;
pub mod reconcile;
pub mod record;
pub mod recovery;
pub mod printed_recovery;
pub mod registry;
pub mod sshkeygen;
pub mod sshsig;
mod service_identity;
pub mod state_custody;
pub mod supervision;
pub mod util;
pub(crate) mod wire;

pub use error::ExecError;

/// Crate name, for diagnostics and receipts.
pub const CRATE: &str = env!("CARGO_PKG_NAME");

/// SSHSIG namespace for action manifests (Q&R §5.4 step 1: `ssh-keygen -Y sign -n manifest@spudguard`).
pub const NAMESPACE_MANIFEST: &str = "manifest@spudguard";

/// Fixed production paths. Binaries use these; the library takes paths as arguments.
pub mod paths {
    /// Pinned allowed-signers file (root-owned, Q&R §5.4 AM-A step 2).
    pub const ALLOWED_SIGNERS: &str = "/etc/spudguard/allowed_signers";
    /// Optional global revocation list (one `sha256:<hex>` full-key digest per line).
    pub const REVOKED_KEYS: &str = "/etc/spudguard/revoked_keys";
    /// Time-sync marker written by the timesync check unit (Q&R §5.5 step 4).
    pub const TIMESYNC_MARKER: &str = "/run/spudguard/timesync.json";
    /// Executor-local freeze marker (Q&R §5.5 step 10, §5.10).
    pub const FREEZE_MARKER: &str = "/var/lib/spudguard/freeze";
    /// sg-verify state (nonce ledger / admission journal).
    pub const VERIFY_STATE: &str = "/var/lib/spudguard/verify";
    /// sg-verify scratch directory for the second verifier.
    pub const VERIFY_WORK: &str = "/run/sg-verify";
    /// sg-apply / guardian state (lease intent, audit chain, readiness marker).
    pub const EXEC_STATE: &str = "/var/lib/spudguard/exec";
    /// Boot persistence file loaded by `spudguard-holds-boot.service` (Q&R §6.2).
    pub const HOLDS_BOOT: &str = "/var/lib/spudguard/holds.boot.nft";
    /// pmxcfs mount.
    pub const PVE_ROOT: &str = "/etc/pve";
    /// The nft binary (exec'd by sg-apply/guardian only; never in tests).
    pub const NFT: &str = "/usr/sbin/nft";
    /// ssh-keygen (the second verifier; landlock-allowed for sg-verify).
    pub const SSH_KEYGEN: &str = "/usr/bin/ssh-keygen";
    /// systemctl (guardian readiness probe only).
    pub const SYSTEMCTL: &str = "/usr/bin/systemctl";
    /// Kernel boot ID.
    pub const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";
    /// Kernel host name.
    pub const HOSTNAME: &str = "/proc/sys/kernel/hostname";
    /// dpkg status database: installed pve-manager, qemu-server and systemd versions.
    pub const DPKG_STATUS: &str = "/var/lib/dpkg/status";
}

pub mod totp;

#[cfg(debug_assertions)]
mod failure;

pub mod plain_sshsig;
pub mod plain_signers;
pub mod plain_sshkeygen;
mod ssh_key;

mod replacement;

#[cfg(test)]
mod crash_recovery_tests;
