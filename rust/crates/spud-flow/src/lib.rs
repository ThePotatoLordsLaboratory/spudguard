//! # spud-flow
//!
//! SpudGuard's flow collector: an independent Rust implementation of IPFIX (RFC 7011/7012) and
//! NetFlow v9 (RFC 3954) parsing, plus ports of the `flow_watch.py` detections. It replaces GoFlow2 and
//! the Python flow detector. Behaviour follows an unpublished behaviour specification; no
//! upstream code was read or copied.
//!
//! Layers (each testable without a socket):
//!
//! | Module | Role |
//! |---|---|
//! | [`cursor`], [`template`], [`decode`], [`message`] | pure, panic-free wire parsing; nothing mutates state |
//! | [`collector`] | admission (allowlist, rate limits), template cache with limits and expiry per exporter and observation domain, options and sampling, sequence accounting, normalisation |
//! | [`sequence`] | loss accounting that records gaps and never hides them |
//! | [`sampling`], [`timeconv`] | sampling metadata (counters are never scaled) and checked time conversion |
//! | [`output`] | exact detector JSON lines, bounded queue, line sink trait |
//! | [`detector`] | the `flow_watch.py` detections with bounded state |
//! | [`ingress`] | receive loop behind [`ingress::DatagramSource`]; UDP socket bound only from configuration |
//! | [`intel_feed`] | the optional threat-list file: strict reads, reload on an interval, what health says about it |
//! | [`service`] | the `spud-flowd` assembly: one JSON configuration file, private outputs, the health record and the driven loop |
//! | [`conversation`] | the optional per-slot conversation summary: bounded, private, canonical lines with vantage marks, and a strict reader |
//! | [`vantage`] | gateway vantage coverage: same-subnet pairs are reported as not covered, never as nothing seen |
//! | [`doors`] | the optional, bounded table of inside services that outside addresses reach (a stable-port observation), and its off-by-default `new_inbound_service` alert file |
//! | [`optional`] | the bounded hand-off from the receive thread to the one writer thread of the optional outputs (summary, doors) |
//! | [`paths`] | whether two paths name the same file (spelling, resolved parent, the file itself) |
//! | [`network_summary`] | the daily network summary document, built file-only from the conversation summary and optional files |
//! | [`device_profile`] | bounded per-device behaviour profiles (personality cards) and explainable deviations for every inside device, with an atomic state file and hourly DNS rows |
//! | [`geoip`] | offline country and ASN enrichment from local MaxMind DB files (a bounded, panic-free reader), with special-purpose and inside addresses always local |
//!
//! Nothing starts on import. There is no default listener: [`config::FlowConfig::bind`] is `None` and the
//! exporter allowlist is empty until the operator configures them. All input is untrusted.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

pub mod collector;
pub mod config;
pub mod conversation;
pub mod cursor;
pub mod decode;
pub mod detector;
pub mod device_profile;
pub mod doors;
pub mod error;
pub mod geoip;
pub mod import;
pub mod ingress;
pub mod intel_feed;
pub mod message;
pub mod model;
pub mod network_summary;
pub mod optional;
pub mod output;
pub mod paths;
pub mod regime_shift;
pub mod sampling;
pub mod sequence;
pub mod service;
pub mod site;
pub mod state_file;
pub mod template;
pub mod timeconv;
pub mod traffic;
pub mod vantage;

pub use collector::{Collector, Event, EventKind, Outcome, Stats};
pub use config::{FlowConfig, Limits};
pub use error::{FlowError, ParseError, ParseErrorKind, Reason};
pub use model::{Counter, Datagram, ExporterId, FlowDirection, FlowRecord, StreamKey, Version};

/// Crate name, for diagnostics and receipts.
pub const CRATE: &str = env!("CARGO_PKG_NAME");
