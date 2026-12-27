//! # spud-intel
//!
//! Central **offline** intelligence and inventory matching for SpudGuard
//! (`docs/BUILD-NOW.md` BN-08 and BN-09).
//!
//! * **BN-09 intelligence** — per-feed [`manifest`], strict bounded parsers for IP/CIDR
//!   lists ([`iplist`]) and CISA-KEV-style JSON ([`kev`]), last-known-good generations in
//!   the [`engine`], confidence-scored IP/CIDR matches, and typed [`context`] that flow
//!   and detect consume through the [`context::IntelLookup`] trait.
//! * **Threat briefs** — offline KEV / advisory / early-signal bundles ([`threat_brief`]) that
//!   add bounded context to a local alert. Unverified signals stay tagged unverified.
//!   [`bundle_writer`] packs records into the private file pair; [`reload`] takes a newer pair
//!   up when asked, without rebuilding the engine.
//! * **BN-08 inventory** — bounded package [`inventory`] rows, correct dpkg/RPM
//!   [`version`] ordering (epochs, revisions, backports), offline [`advisory`] data, a
//!   [`matcher`] that ranks KEV + exact affected version + reachable service highest, and
//!   up to eight owner-authored [`posture`] checks over declared metadata.
//! * **Posture pack** — one host's owner-declared listeners, config hashes and container
//!   allowances compared with an offline snapshot ([`posture_pack`]). Secret-bearing input is
//!   refused whole; missing or old evidence is reported as unknown.
//!
//! ## Hard rules
//!
//! * **Off by default.** [`manifest::IntelConfig::default`] is disabled; a disabled engine
//!   refuses every snapshot and matches nothing.
//! * **Detection and advice only.** Every output carries [`context::Authority::None`]. No
//!   code here blocks, patches, quarantines or changes anything, and a match never
//!   grants authority.
//! * **No network, no listener, no scheduler.** Feeds are local files already in memory;
//!   retrieval is a later, separately approved fetcher. [`store`] reads and writes only
//!   private files under a caller-chosen root through `spud-store`.
//! * **All feed content is untrusted.** Strict bounded parsing, whole-feed rejection on
//!   any malformed line, no free text retained from KEV, no URL ever followed.
//! * **Stale or bad feeds are reported, never silently trusted.** See
//!   [`engine::IntelEngine::status`].
//! * **Unknown stays unknown.** No record, unsupported ecosystem, unparseable version, a
//!   different release ([`distro`]) or a fixed version that is only an upstream number are
//!   counted as unknown; the matcher has no "fully patched" output. A container image known only
//!   by a tag is unknown too ([`image`]).
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

pub mod advisory;
pub mod alert_summary;
pub mod bundle_writer;
pub mod context;
pub mod distro;
pub mod engine;
pub mod error;
pub mod image;
pub mod inventory;
pub mod iplist;
pub mod kev;
pub mod limits;
pub mod manifest;
pub mod matcher;
pub mod posture;
pub mod posture_pack;
pub mod reload;
pub mod store;
pub mod text;
pub mod threat_brief;
pub mod version;

pub use context::{IntelLookup, KevContext, MatchContext, NoIntel, Observation};
pub use engine::IntelEngine;
pub use error::{IntelError, Result};
pub use manifest::{FeedAdmission, FeedManifest, IntelConfig};
pub use reload::ReloadableIntel;
pub use threat_brief::{AdvisoryContext, AdvisoryLookup, AlertContext};

#[cfg(test)]
mod bundle_writer_tests;
#[cfg(test)]
mod engine_tests;
#[cfg(test)]
mod image_tests;
#[cfg(test)]
mod matcher_tests;
#[cfg(test)]
mod posture_pack_tests;
#[cfg(test)]
mod reload_tests;
#[cfg(test)]
mod store_tests;
#[cfg(test)]
mod threat_brief_tests;
