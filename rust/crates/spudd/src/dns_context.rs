//! `[feeds.dns]`: the DNS server's summary snapshot, read as context only.
//!
//! The DNS receiver (`spud-feeds`, `dns.rs`) checks each summary the DNS server's producer sends
//! and writes the last good one whole to `dns-context.json`: per-address query counts for the
//! last fifteen minutes and the controller's claims (never proof) of which device held each
//! address. No names asked and no answers are in it. This module reads that file:
//!
//! - **When.** At start, at each upkeep, and when a case's evidence is built; the file is read
//!   again only when it changed (device, inode, size or modification time), so an unchanged
//!   snapshot costs one `stat`.
//! - **Bounds.** At most [`MAX_SNAPSHOT_BYTES`] (the receiver's own document limit); a larger
//!   file, a file that is not a regular file, or text that is not exactly the summary's shape is
//!   refused and named in health; nothing of it is used. At most [`MAX_DEVICES`] addresses.
//! - **Never in the way.** Nothing here returns an error to the loop: a missing, stale or
//!   refused snapshot is only this input's own state in health (`feeds.dns.state`), and the case
//!   evidence then names `dns_context` as not available. It never enters the queue, never makes
//!   a case and never decides one.
//!
//! **Health** (`feeds.dns`): `state` is `following` (read, and no older than
//! `stale_after_seconds`), `stale` (read, but older), `missing` (no file yet) or `invalid` (the
//! last read was refused: `last_error` names why); `generated_at`, `age_seconds`, `devices`,
//! `summary_status`, `reads` and `refusals`.
//!
//! **Evidence** ([`DnsSource::context`]): for a case whose machine has an address in the site
//! file (`[feeds.agents.devices] address`), the `dns_context` layer of evidence version 2: that
//! address's counts and the summary's claim of which device held it, the summary's window
//! relative to the case, and whether the summary was stale when the document was made.
use crate::{Error, Result};
use serde::Deserialize;
use spud_ai::evidence_v2::{DnsContext, DnsCounts, DnsHolder, Why};
use spud_proto::{Map, Value};
use std::collections::BTreeMap;
use std::io::Read as _;
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// Largest snapshot read, in bytes: the DNS receiver's own document limit.
pub const MAX_SNAPSHOT_BYTES: u64 = 131_072;
/// Most addresses in a summary (the receiver's limit).
pub const MAX_DEVICES: usize = 64;
/// `[feeds.dns] stale_after_seconds` by default: twenty minutes (the producer writes every few
/// minutes; its window is fifteen).
pub const DEFAULT_STALE_AFTER_SECONDS: u64 = 1_200;
/// Smallest and largest `stale_after_seconds` accepted.
pub const MIN_STALE_AFTER_SECONDS: u64 = 60;
pub const MAX_STALE_AFTER_SECONDS: u64 = 86_400;
/// The summary's window, seconds (a constant of the summary).
const WINDOW_SECONDS: i64 = 900;
/// A summary dated further ahead of the manager's clock than this is refused.
const FUTURE_SECONDS: f64 = 300.0;
/// Largest count of one address in a window (the receiver's bound).
const MAX_COUNT: u64 = 10_000;

const SUMMARY_KEYS: [&str; 23] = [
    "schema_version",
    "generated_at",
    "status",
    "last_success",
    "inventory_status",
    "inventory_last_success",
    "source",
    "source_transport",
    "timestamp_basis",
    "endpoint_authenticated",
    "response_enabled",
    "domains_collected",
    "answers_collected",
    "retained_records",
    "database_bytes",
    "counters",
    "window_seconds",
    "window_records",
    "window_limit",
    "window_truncated",
    "devices",
    "devices_truncated",
    "identity_meaning",
];
const DEVICE_KEYS: [&str; 12] = [
    "ip",
    "asset_id",
    "mac_claim",
    "identity_assurance",
    "endpoint_authenticated",
    "containment_eligible",
    "queries",
    "nxdomain",
    "servfail",
    "missing_question",
    "first_at",
    "last_at",
];

/// `[feeds.dns]` in the site file. An older build refuses a site file that has it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsInput {
    /// The DNS receiver's snapshot (`dns-context.json` in `spud-feedsd`'s output folder).
    pub snapshot: PathBuf,
    /// A snapshot older than this is `stale` in health and marked stale in the evidence.
    #[serde(default = "default_stale")]
    pub stale_after_seconds: u64,
}

fn default_stale() -> u64 {
    DEFAULT_STALE_AFTER_SECONDS
}

impl DnsInput {
    /// An absolute path and a staleness limit from one minute to one day.
    pub fn validate(&self) -> Result<()> {
        if !self.snapshot.is_absolute() || self.snapshot.as_os_str().len() > 4096 {
            return Err(Error::new("feed_absolute_path_required"));
        }
        if !(MIN_STALE_AFTER_SECONDS..=MAX_STALE_AFTER_SECONDS).contains(&self.stale_after_seconds) {
            return Err(Error::new("feed_dns_stale_after"));
        }
        Ok(())
    }
}

/// One address of the summary.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Row {
    counts: DnsCounts,
    /// The claimed hardware address; `None` when the summary has no claim.
    mac: Option<String>,
}

/// A summary that passed the checks.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Snapshot {
    generated_at: f64,
    status: &'static str,
    devices_truncated: bool,
    rows: BTreeMap<IpAddr, Row>,
    /// Devices in the summary, scoped addresses included.
    listed: usize,
}

fn bad(code: &'static str) -> Error {
    Error::new(code)
}

fn exact(m: &Map, keys: &[&str]) -> bool {
    m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k))
}

fn number(v: Option<&Value>) -> Option<f64> {
    v.and_then(Value::as_number).and_then(spud_proto::Number::to_f64_lossy).filter(|n| n.is_finite())
}

fn count(v: Option<&Value>) -> Option<u64> {
    v.and_then(Value::as_u64).filter(|n| *n <= MAX_COUNT)
}

/// Lowercase colon form, unicast, not all zero: the receiver's own check of `mac_claim`.
fn mac_ok(s: &str) -> bool {
    let b = s.as_bytes();
    let shape = b.len() == 17
        && b.iter().enumerate().all(|(i, c)| if i % 3 == 2 { *c == b':' } else { c.is_ascii_digit() || (b'a'..=b'f').contains(c) });
    shape && s.get(..2).and_then(|h| u8::from_str_radix(h, 16).ok()).is_some_and(|f| f & 1 == 0) && s != "00:00:00:00:00:00"
}

/// The checks of a snapshot's bytes: exactly the summary's shape, its fixed promises (no names,
/// no answers, no identity authority, a fifteen-minute window), and each device row's shape.
pub(crate) fn parse(bytes: &[u8]) -> Result<Snapshot> {
    if bytes.len() as u64 > MAX_SNAPSHOT_BYTES {
        return Err(bad("dns_snapshot_oversize"));
    }
    let limits = spud_proto::strict::Limits::with_max_bytes(MAX_SNAPSHOT_BYTES as usize);
    let value = spud_proto::strict::parse(bytes, &limits).map_err(|_| bad("dns_snapshot_json"))?;
    let m = value.as_object().filter(|m| exact(m, &SUMMARY_KEYS)).ok_or(bad("dns_snapshot_schema"))?;
    let is = |k: &str, want: &Value| m.get(k) == Some(want);
    let promises = m.get("schema_version").and_then(Value::as_i64) == Some(1)
        && m.get("window_seconds").and_then(Value::as_i64) == Some(WINDOW_SECONDS)
        && ["endpoint_authenticated", "response_enabled", "domains_collected", "answers_collected"]
            .iter()
            .all(|k| is(k, &Value::Bool(false)));
    if !promises {
        return Err(bad("dns_snapshot_constants"));
    }
    let generated_at =
        number(m.get("generated_at")).filter(|t| (0.0..=4_102_444_800.0).contains(t)).ok_or(bad("dns_snapshot_time"))?;
    let status = match m.get("status").and_then(Value::as_str) {
        Some("current") => "current",
        Some("unavailable") => "unavailable",
        _ => return Err(bad("dns_snapshot_status")),
    };
    let devices_truncated = m.get("devices_truncated").and_then(Value::as_bool).ok_or(bad("dns_snapshot_schema"))?;
    let devices =
        m.get("devices").and_then(Value::as_array).filter(|d| d.len() <= MAX_DEVICES).ok_or(bad("dns_snapshot_devices"))?;
    // The producer lists an address once per holder it saw in the window (the old system's
    // order: address, then asset, none first), so one address may come as an unresolved row and
    // a claimed row, or under two claimed devices. The rows of one address are added together;
    // the address is claimed only when every claim names the same device. The same address and
    // holder twice is refused.
    let mut merged: BTreeMap<IpAddr, (DnsCounts, std::collections::BTreeSet<String>)> = BTreeMap::new();
    let mut seen = std::collections::BTreeSet::new();
    for d in devices {
        let d = d.as_object().filter(|d| exact(d, &DEVICE_KEYS)).ok_or(bad("dns_snapshot_device"))?;
        let ip = d.get("ip").and_then(Value::as_str).filter(|s| s.len() <= 50).ok_or(bad("dns_snapshot_device"))?;
        let [queries, nxdomain, servfail] =
            ["queries", "nxdomain", "servfail"].map(|k| count(d.get(k)));
        let (Some(queries), Some(nxdomain), Some(servfail)) = (queries, nxdomain, servfail) else {
            return Err(bad("dns_snapshot_device"));
        };
        if nxdomain > queries || servfail > queries {
            return Err(bad("dns_snapshot_device"));
        }
        let mac = match (d.get("identity_assurance").and_then(Value::as_str), d.get("mac_claim")) {
            (Some("controller_time_bracketed_claim"), Some(Value::String(mac))) if mac_ok(mac) => Some(mac.clone()),
            (Some("unresolved"), Some(Value::Null)) => None,
            _ => return Err(bad("dns_snapshot_device")),
        };
        // An address with an IPv6 scope names no machine of the site file: counted, not kept.
        if ip.contains('%') {
            continue;
        }
        let address = ip.parse::<IpAddr>().ok().filter(|a| a.to_string() == ip).ok_or(bad("dns_snapshot_device"))?;
        if !seen.insert((address, mac.clone())) {
            return Err(bad("dns_snapshot_device"));
        }
        let (sum, claims) = merged.entry(address).or_default();
        sum.queries = sum.queries.saturating_add(queries);
        sum.nxdomain = sum.nxdomain.saturating_add(nxdomain);
        sum.servfail = sum.servfail.saturating_add(servfail);
        claims.extend(mac);
    }
    let rows = merged
        .into_iter()
        .map(|(address, (counts, claims))| {
            let mac = if claims.len() == 1 { claims.into_iter().next() } else { None };
            (address, Row { counts, mac })
        })
        .collect();
    Ok(Snapshot { generated_at, status, devices_truncated, rows, listed: devices.len() })
}

/// What identifies one version of the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileKey {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: i64,
    mtime_nsec: i64,
}

#[derive(Debug, Default)]
struct Cache {
    key: Option<FileKey>,
    /// The last read: `None` before any or when the file is missing.
    last: Option<std::result::Result<Arc<Snapshot>, &'static str>>,
    reads: u64,
    refusals: u64,
}

/// The snapshot as last read, shared by health and the evidence of cases.
#[derive(Debug)]
pub(crate) struct DnsSource {
    input: DnsInput,
    cache: Mutex<Cache>,
}

impl PartialEq for DnsSource {
    fn eq(&self, other: &Self) -> bool {
        self.input == other.input
    }
}
impl Eq for DnsSource {}

/// Where a snapshot stands.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Reading {
    Missing,
    Invalid(&'static str),
    Read(Arc<Snapshot>),
}

impl DnsSource {
    pub(crate) fn new(input: &DnsInput) -> Self {
        Self { input: input.clone(), cache: Mutex::new(Cache::default()) }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Read the file again when it changed. Never fails: what went wrong is the state.
    pub(crate) fn refresh(&self) {
        let mut cache = self.lock();
        // The name itself, not what a link points to: a link is not a snapshot.
        let meta = match std::fs::symlink_metadata(&self.input.snapshot) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                cache.key = None;
                cache.last = None;
                return;
            }
            Err(_) => {
                cache.key = None;
                if cache.last.as_ref().is_none_or(|last| last.is_ok()) {
                    cache.refusals = cache.refusals.saturating_add(1);
                }
                cache.last = Some(Err("dns_snapshot_unreadable"));
                return;
            }
        };
        let key = FileKey { dev: meta.dev(), ino: meta.ino(), len: meta.len(), mtime: meta.mtime(), mtime_nsec: meta.mtime_nsec() };
        if cache.key == Some(key) && cache.last.is_some() {
            return;
        }
        cache.key = Some(key);
        cache.reads = cache.reads.saturating_add(1);
        let read = if !meta.is_file() {
            Err(bad("dns_snapshot_not_file"))
        } else if meta.len() > MAX_SNAPSHOT_BYTES {
            Err(bad("dns_snapshot_oversize"))
        } else {
            read_examined(&self.input.snapshot, &meta).and_then(|bytes| parse(&bytes))
        };
        cache.last = Some(match read {
            Ok(snapshot) => Ok(Arc::new(snapshot)),
            Err(e) => {
                cache.refusals = cache.refusals.saturating_add(1);
                Err(e.code())
            }
        });
    }

    /// The last reading, without touching the file.
    pub(crate) fn reading(&self) -> Reading {
        let cache = self.lock();
        match &cache.last {
            None => Reading::Missing,
            Some(Err(code)) => Reading::Invalid(code),
            Some(Ok(s)) => Reading::Read(s.clone()),
        }
    }

    /// `feeds.dns` in the health record.
    pub(crate) fn health(&self, now: f64) -> serde_json::Value {
        let (reads, refusals) = {
            let cache = self.lock();
            (cache.reads, cache.refusals)
        };
        let stale_after = self.input.stale_after_seconds as f64;
        let (state, error, snapshot) = match self.reading() {
            Reading::Missing => ("missing", None, None),
            Reading::Invalid(code) => ("invalid", Some(code), None),
            Reading::Read(s) if s.generated_at > now + FUTURE_SECONDS => ("invalid", Some("dns_snapshot_future"), None),
            Reading::Read(s) if now - s.generated_at > stale_after => ("stale", None, Some(s)),
            Reading::Read(s) => ("following", None, Some(s)),
        };
        serde_json::json!({
            "path": self.input.snapshot,
            "state": state,
            "last_error": error,
            "generated_at": snapshot.as_ref().map(|s| s.generated_at),
            "age_seconds": snapshot.as_ref().map(|s| (now - s.generated_at).max(0.0).floor()),
            "devices": snapshot.as_ref().map(|s| s.listed),
            "summary_status": snapshot.as_ref().map(|s| s.status),
            "stale_after_seconds": self.input.stale_after_seconds,
            "reads": reads,
            "refusals": refusals,
        })
    }

    /// The `dns_context` layer of a case whose machine's address is `address` and whose seed is
    /// at `seed` (seconds), made at `now`; or why it is not shown. The file is read again first
    /// only when it changed.
    pub(crate) fn context(&self, address: IpAddr, seed: f64, now: f64) -> std::result::Result<DnsContext, Why> {
        self.refresh();
        let Reading::Read(s) = self.reading() else { return Err(Why::NotAvailable) };
        // A summary whose producer could not read the DNS server says nothing of this address.
        if s.status != "current" || s.generated_at > now + FUTURE_SECONDS || !seed.is_finite() {
            return Err(Why::NotAvailable);
        }
        // A summary made long after the case (an old case looked at again) says nothing of the
        // case's time: its window must start no more than the staleness limit after the seed.
        let stale_after = self.input.stale_after_seconds as f64;
        if s.generated_at - WINDOW_SECONDS as f64 - stale_after > seed {
            return Err(Why::NotAvailable);
        }
        let end = (s.generated_at - seed).floor() as i64;
        let (holder, counts) = match s.rows.get(&address) {
            Some(row) => {
                let holder = row.mac.clone().map_or(DnsHolder::Unresolved, DnsHolder::Claimed);
                (holder, Some(row.counts))
            }
            None if s.devices_truncated => (DnsHolder::Unknown, None),
            None => (DnsHolder::NotListed, Some(DnsCounts::default())),
        };
        Ok(DnsContext {
            address,
            window: (end.saturating_sub(WINDOW_SECONDS), end),
            stale: now - s.generated_at > stale_after,
            holder,
            counts,
            devices_truncated: s.devices_truncated,
        })
    }
}

/// Read the snapshot the caller examined (`examined`, from `symlink_metadata`), as the crate's
/// other external-file readers do: no link followed, no wait on a FIFO swapped in after the look,
/// and only a regular file with the same device and inode as the one examined.
fn read_examined(path: &std::path::Path, examined: &std::fs::Metadata) -> Result<Vec<u8>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(crate::site::O_NOFOLLOW | crate::site::O_NONBLOCK)
        .open(path)
        .map_err(|_| bad("dns_snapshot_unreadable"))?;
    let opened = file.metadata().map_err(|_| bad("dns_snapshot_unreadable"))?;
    if !opened.is_file() {
        return Err(bad("dns_snapshot_not_file"));
    }
    if (opened.dev(), opened.ino()) != (examined.dev(), examined.ino()) {
        return Err(bad("dns_snapshot_changed"));
    }
    if opened.len() > MAX_SNAPSHOT_BYTES {
        return Err(bad("dns_snapshot_oversize"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_SNAPSHOT_BYTES + 1).read_to_end(&mut bytes).map_err(|_| bad("dns_snapshot_unreadable"))?;
    if bytes.len() as u64 > MAX_SNAPSHOT_BYTES {
        return Err(bad("dns_snapshot_oversize"));
    }
    Ok(bytes)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
#[path = "dns_context_tests.rs"]
mod tests;
