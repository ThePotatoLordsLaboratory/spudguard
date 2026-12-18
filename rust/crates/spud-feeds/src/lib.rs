//! # spud-feeds
//!
//! SpudGuard's own receivers for three sources the manager reads as extra inputs: the network
//! gateway's event messages (Common Event Format over UDP), the storage server's audit metadata and
//! health summary, and the DNS server's read-only statistics summary. They replace the old
//! system's receivers and its exporter, so the new system no longer depends on the old one for
//! these sources.
//!
//! | Module | Role |
//! |---|---|
//! | [`cef`] | bounded CEF payload parser |
//! | [`unifi`] | one received gateway message to the manager's `unifi-cef-v1` event |
//! | [`nas`] | the storage server's admission and health documents to `truenas-audit-v1` events and the health snapshot |
//! | [`dns`] | the DNS server's summary document to its snapshot |
//! | [`dns_fetch`] | the producer of that document: fetches the DNS server's export over pinned SSH, keeps a bounded store, writes recorded documents (`spud-dns-fetch`) |
//! | [`dns_counters`] | the DNS counters made on the DNS machine (`spud-dns-counters`): per address and hour, long names, parent zones, text lookups, list matches by id; never a name |
//! | [`gateway_settings`] | optional, for the fetcher: the gateway's forwards, UPnP, WAN IPv6, intrusion mode and remote management, read daily, with change records |
//! | [`controller`] | optional, for the fetcher: the network controller's client inventory over pinned TLS, GET only, fixed paths |
//! | [`inventory`] | the kept inventory snapshots and the time-bracketed device claims made from them |
//! | [`claims`] | optional, for the fetcher: a small bounded file of who held which address, and when, made from the controller's inventory reads |
//! | [`record`] | the recorded-line formats (one received message per line, with its receive time) |
//! | [`input`] | the read-only follower of a recorded file |
//! | [`udp`] | the configured UDP listener: allowlist, per-source rate limit, size limit |
//! | [`output`] | whole-line appends with rotation, and atomic snapshots |
//! | [`state`] | the durable reading places and reserved sequence numbers |
//! | [`sidecar`] | the optional device record output, on a thread of its own so it can never stop or delay the receiver |
//! | [`service`] | the `spud-feedsd` loop, write order and health record |
//! | [`collect`] | the collector that fetches the storage server's audit rows itself: windows, place, gaps |
//! | [`nas_api`] | the storage server's management interface: verified TLS, JSON-RPC, login and audit query |
//! | [`ws`] | the small WebSocket client under it |
//! | [`credential`] | the API credential file: checks, expiry, handling |
//! | [`device_text`] | the one rule for device-chosen text in records: bounded, invisible characters replaced and counted |
//! | [`nas_extra`] | optional: the storage server's hourly inventory and its `MIDDLEWARE` audit (sign-ins and a closed list of methods) |
//!
//! Each parser is a port of the earlier Python adapter (named in its module) and produces, for the
//! same received message, the same canonical bytes and event id as the old adapter and exporter.
//! Every event is checked with the manager's own validator before it is written. All input is
//! untrusted; nothing here authenticates a source, and no field of a message is used for identity.
//! Nothing starts on import, and there is no default listener. The collector is the one part that
//! connects out, only to the configured servers' addresses, and only when configured; the DNS
//! fetcher runs the configured `ssh` to the configured DNS server, once per call, and, only when
//! configured, reads the network controller's client list from its configured address.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

pub mod audit_context;
pub mod cef;
pub mod claims;
pub mod collect;
pub mod controller;
pub mod credential;
pub mod device_text;
pub mod dns;
pub mod dns_counters;
pub mod dns_fetch;
pub mod firewall_log;
pub mod gateway_settings;
pub mod input;
pub mod inventory;
pub mod nas;
pub mod nas_api;
pub mod nas_extra;
pub mod otlp;
pub mod otlp_server;
pub mod output;
mod paths;
pub mod raw_archive;
pub mod record;
pub mod service;
pub mod sidecar;
pub mod state;
pub mod udp;
pub mod unifi;
pub mod ws;
