//! SpudGuard network sensor: the pure, live-traffic core that replaces the Zeek metadata pilot.
//!
//! The crate turns untrusted captured frames into privacy-typed `conn`, `dns`, `tls` and
//! `http` records in the projected protocol-v1 shape ([`projected`] validates them). It
//! keeps capture I/O behind a small safe system boundary:
//!
//! * [`source`]: the [`source::PacketSource`] trait, a pcap-file reader and an in-memory
//!   source and a live AF_PACKET source backed by the isolated `spud-sys` crate.
//! * [`decode`]: Ethernet/IPv4/IPv6/TCP/UDP/ICMP decoding with the own-MAC scope filter.
//!   Explicit offline supplied-capture replay also accepts SLL/SLL2, RAW, IPv4/IPv6 and
//!   NULL/LOOP, retaining an unverified vantage instead of inventing Ethernet ownership.
//! * [`dedup`]: optional bounded filter for mirrored-packet duplicates (off by default).
//! * [`flow`]: connection tracking, TCP state/history, sizes, timeouts, final `conn` rows.
//! * [`dns`], [`tls`], [`http`]: metadata-only parsers (type/status flags, version/cipher/
//!   established, method/status/body lengths). Names, SNI, certificates, URLs, headers,
//!   cookies and payload are never retained.
//! * [`record`]: closed output types; native start time and emission time stay separate.
//! * [`health`]: counters that make drops, gaps and failures visible. Nothing is reset.
//! * [`sensor`]: the engine tying the above together behind injected clocks and sinks.
//!
//! Interpretations this crate chose where the specification leaves behaviour to range
//! qualification are written next to the code (see [`flow`], [`http`], [`tls`], [`dns`]).
//!
//! # Known gaps (not implemented here)
//!
//! * Hardware timestamps and VLAN/offload capture parity are not qualified. Up to two VLAN
//!   tags are decoded and kept in the flow-key scope; deeper stacks are counted, not decoded.
//! * IP fragment reassembly (fragments are counted as `decode_fragments`), jumbograms cut by the
//!   capture, ESP and Mobility payloads (`decode_unsupported_protocol`), and TCP
//!   out-of-order reassembly (a hole is a parser gap; only ACKed holes become `missed_bytes`).
//! * HTTP `Content-Encoding` decompression (no inflate dependency): lengths are encoded
//!   lengths and are counted in `http_encoded_body_not_decoded`.
//! * DTLS, QUIC, SSLv2, VLAN stacks deeper than two (counted), ICMP error inner-flow association.
//! * DNS answer/authority/additional parsing, EDNS and the internal AA/TC/RD/RA bits.
//! * [`service`] (the `spud-netsensord` binary) writes records to a local rotating JSON-lines file
//!   and its counters to a local `health.json`, replaced atomically, whose `stopped` is `true`
//!   only after a clean stop. Not implemented: a durable-store (database) adapter, a relay that
//!   carries records off this host, publishing health anywhere but that local file, and any
//!   record of an unclean stop beyond a health file left with `stopped: false`.
//! * Differential parity against the upstream pilot (needs the isolated range).
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

pub mod clock;
pub mod decode;
pub mod dedup;
pub mod dns;
pub mod error;
pub mod fixtures;
pub mod flow;
pub mod health;
pub mod http;
mod ipv6ext;
pub mod l2_anomaly;
pub mod projected;
pub mod quic;
pub mod record;
pub mod sensor;
pub mod service;
pub mod source;
pub mod tls;
pub mod uid;
mod util;

pub use error::SensorError;
pub use util::Budget;

/// Crate name, for diagnostics and receipts.
pub const CRATE: &str = env!("CARGO_PKG_NAME");
