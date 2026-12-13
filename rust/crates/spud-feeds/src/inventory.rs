//! Device claims for the DNS fetcher: the network controller's client inventory as snapshots,
//! and which device (MAC) held a query's client address, as a time-bracketed claim.
//!
//! A port of the earlier Python `network_identity` (`snapshot`, `_validate_snapshot`, `associate`) and of
//! how `dns_store` kept and looked up snapshots (`inventory`, `_associate`). The rules are the old
//! ones:
//!
//! - **Snapshot.** A complete inventory (all pages, see [`crate::controller`]) is sanitised to
//!   claims of `{client_id, ip, mac, connected_at}`; a client lacking any of the three values is
//!   only counted (`omitted_count`). A supplied value that is malformed, a connection time in the
//!   future, or one client id with two different identities refuses the whole snapshot.
//! - **Bracket.** For a query at source time `t`, the snapshot before is the newest observed at or
//!   before `t`, the one after the oldest observed after `t`. Without both, or when the export's
//!   clock was more than five seconds off, or the query lies more than five seconds in the
//!   future, there is no claim (`not_bracketed`, `clock_uncertain`).
//! - **Claim.** Only when both snapshots are of the same site, at most 150 seconds apart, the
//!   later one no more than 300 seconds old (and not from the future), and each holds exactly one
//!   claim for the address, with the same MAC, the same client id and the same connection time,
//!   connected before the earlier snapshot. Otherwise the reason is recorded and counted:
//!   `site_mismatch`, `invalid_span`, `future_snapshot`, `stale_snapshot`, `ambiguous_ip`,
//!   `missing_mapping`, `reassigned_ip`, `connection_changed`, `invalid_ip`.
//!
//! The claim is decided once, when the query row is admitted (as the old store did), and kept
//! with the row. It is a claim by the controller, never authenticated endpoint identity
//! ([`crate::dns::MEANING`]); nothing here can grant response authority.
//!
//! **Kept snapshots.** The newest `keep_snapshots` (2 to 64, default 8; a bracket is at most 150
//! seconds wide and at most 300 seconds old, so a minute timer needs about eight) are kept in
//! `inventory.json` in the fetcher's private state directory, written whole and atomically, at
//! most [`MAX_FILE_BYTES`] (oldest snapshots are dropped until it fits). A file that cannot be
//! read back is replaced by an empty one; an unsafe one (a link, another owner, group or other
//! access) is refused and the run continues without claims.

use serde::{Deserialize, Serialize};
use spud_ingest::{isotime, py};
use spud_proto::{Map, Number, Value, canonical, digest::sha256_hex};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;

/// Largest bracket, seconds (`associate`'s `max_span`).
pub const MAX_SPAN_SECS: f64 = 150.0;
/// Oldest usable later snapshot, seconds (`associate`'s `max_age`).
pub const MAX_AGE_SECS: f64 = 300.0;
/// Most clients in one snapshot (claims and omitted together).
pub const MAX_CLIENTS: usize = 2000;
/// Largest `inventory.json`.
pub const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub const FILE: &str = "inventory.json";
pub const FORMAT: &str = "spudguard.dns-fetch-inventory";
pub const VERSION: u32 = 1;
pub const DEFAULT_KEEP: usize = 8;
pub const MAX_KEEP: usize = 64;

/// The result recorded for an associated row.
pub const ASSOCIATED: &str = "time_bracketed";
/// Every reason a row can stay unresolved.
pub const REASONS: [&str; 11] = [
    "clock_uncertain",
    "not_bracketed",
    "invalid_ip",
    "site_mismatch",
    "invalid_span",
    "future_snapshot",
    "stale_snapshot",
    "ambiguous_ip",
    "missing_mapping",
    "reassigned_ip",
    "connection_changed",
];

/// Refusal codes of [`snapshot`] and of the file.
pub const CODES: &[&str] = &[
    "inventory_site_invalid",
    "inventory_clock_invalid",
    "inventory_client_limit",
    "inventory_client_invalid",
    "inventory_client_id_invalid",
    "inventory_client_ip_invalid",
    "inventory_client_mac_invalid",
    "inventory_connected_at_invalid",
    "inventory_future_connection",
    "inventory_conflicting_client",
    "inventory_file_unsafe",
    "inventory_save_failed",
];

/// One claim of a snapshot.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub client_id: String,
    pub ip: String,
    pub mac: String,
    pub connected_at: f64,
}

/// One sanitised, complete inventory.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub schema_version: u32,
    pub site_id: String,
    pub observed_at: f64,
    pub complete: bool,
    pub claims: Vec<Claim>,
    pub omitted_count: u64,
    pub snapshot_id: String,
}

fn epoch(x: f64) -> Option<f64> {
    (x.is_finite() && (0.0..=4_102_444_800.0).contains(&x)).then_some(x)
}

fn num(x: f64) -> Value {
    Number::from_f64(x).map_or(Value::Null, Value::Number)
}

/// `_uuid`, restricted to the hyphenated form: 36 characters, lowercased.
pub fn uuid(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let shape = b.len() == 36
        && b.iter()
            .enumerate()
            .all(|(i, c)| if matches!(i, 8 | 13 | 18 | 23) { *c == b'-' } else { c.is_ascii_hexdigit() });
    shape.then(|| s.to_ascii_lowercase())
}

/// `_ip`: an address without a scope, in its canonical text.
pub fn ip(s: &str) -> Option<String> {
    if s.contains('%') {
        return None;
    }
    s.parse::<IpAddr>().ok().map(|a| a.to_string())
}

/// `_mac`: six colon-separated hex pairs, lowercased; not multicast, not all zero.
pub fn mac(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let shape =
        b.len() == 17 && b.iter().enumerate().all(|(i, c)| if i % 3 == 2 { *c == b':' } else { c.is_ascii_hexdigit() });
    if !shape {
        return None;
    }
    let m = s.to_ascii_lowercase();
    let first = u8::from_str_radix(m.get(..2)?, 16).ok()?;
    (first & 1 == 0 && m != "00:00:00:00:00:00").then_some(m)
}

/// `_connected`: an ISO 8601 time with an offset (`Z` allowed), or a number of seconds.
fn connected(v: &Value) -> Option<f64> {
    match v {
        Value::String(s) => {
            if s.chars().count() > 64 {
                return None;
            }
            match isotime::fromisoformat(&s.replace('Z', "+00:00"))? {
                stamp @ isotime::IsoDateTime::Aware(_) => epoch(stamp.timestamp()?),
                isotime::IsoDateTime::Naive => None,
            }
        }
        Value::Number(_) => epoch(py::num_f64(v)?),
        _ => None,
    }
}

/// A present, non-empty text value (`client.get(k) not in (None, '')`).
fn given<'a>(m: &'a Map, key: &str) -> Option<&'a Value> {
    match m.get(key) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.is_empty() => None,
        v => v,
    }
}

impl Snapshot {
    fn body(&self) -> Value {
        let claims = self
            .claims
            .iter()
            .map(|c| {
                let mut m = Map::new();
                m.insert("client_id".into(), c.client_id.as_str().into());
                m.insert("ip".into(), c.ip.as_str().into());
                m.insert("mac".into(), c.mac.as_str().into());
                m.insert("connected_at".into(), num(c.connected_at));
                Value::Object(m)
            })
            .collect();
        let mut m = Map::new();
        m.insert("schema_version".into(), Value::from(self.schema_version));
        m.insert("site_id".into(), self.site_id.as_str().into());
        m.insert("observed_at".into(), num(self.observed_at));
        m.insert("complete".into(), Value::Bool(self.complete));
        m.insert("claims".into(), Value::Array(claims));
        m.insert("omitted_count".into(), Value::from(self.omitted_count));
        Value::Object(m)
    }

    fn digest(&self) -> String {
        format!("inv-{}", sha256_hex(&canonical::to_vec(&self.body())))
    }

    /// `_validate_snapshot`: a kept snapshot read back must be exactly what [`snapshot`] made.
    pub fn is_valid(&self) -> bool {
        let Some(observed) = epoch(self.observed_at) else { return false };
        let mut seen: BTreeMap<&str, (&str, &str, u64)> = BTreeMap::new();
        let claims_ok = self.claims.iter().all(|c| {
            let canonical_values = uuid(&c.client_id).as_deref() == Some(c.client_id.as_str())
                && ip(&c.ip).as_deref() == Some(c.ip.as_str())
                && mac(&c.mac).as_deref() == Some(c.mac.as_str())
                && epoch(c.connected_at).is_some_and(|t| t <= observed + 5.0);
            let identity = (c.ip.as_str(), c.mac.as_str(), c.connected_at.to_bits());
            canonical_values && *seen.entry(c.client_id.as_str()).or_insert(identity) == identity
        });
        self.schema_version == 1
            && self.complete
            && uuid(&self.site_id).as_deref() == Some(self.site_id.as_str())
            && self.omitted_count.saturating_add(self.claims.len() as u64) <= MAX_CLIENTS as u64
            && claims_ok
            && self.snapshot_id == self.digest()
    }
}

/// `network_identity.snapshot`: sanitise the clients of a complete inventory (all pages, in
/// order) of controller site `site` observed at `observed_at`.
pub fn snapshot(clients: &[Value], site: &str, observed_at: f64) -> Result<Snapshot, &'static str> {
    let site = uuid(site).ok_or("inventory_site_invalid")?;
    let observed = epoch(observed_at).ok_or("inventory_clock_invalid")?;
    if clients.len() > MAX_CLIENTS {
        return Err("inventory_client_limit");
    }
    let mut claims = Vec::new();
    // Client id -> (address, MAC, connection time bits), each as supplied.
    type Identity = (Option<String>, Option<String>, Option<u64>);
    let mut seen: BTreeMap<String, Identity> = BTreeMap::new();
    let mut omitted = 0u64;
    for client in clients {
        let m = client.as_object().ok_or("inventory_client_invalid")?;
        let id = m.get("id").and_then(Value::as_str).and_then(uuid).ok_or("inventory_client_id_invalid")?;
        // Every supplied value is checked, even when another is missing.
        let address = match given(m, "ipAddress") {
            None => None,
            Some(v) => Some(v.as_str().and_then(ip).ok_or("inventory_client_ip_invalid")?),
        };
        let hardware = match given(m, "macAddress") {
            None => None,
            Some(v) => Some(v.as_str().and_then(mac).ok_or("inventory_client_mac_invalid")?),
        };
        let since = match m.get("connectedAt") {
            None | Some(Value::Null) => None,
            Some(v) => Some(connected(v).ok_or("inventory_connected_at_invalid")?),
        };
        if since.is_some_and(|t| t > observed + 5.0) {
            return Err("inventory_future_connection");
        }
        let identity = (address.clone(), hardware.clone(), since.map(f64::to_bits));
        if seen.get(&id).is_some_and(|prior| *prior != identity) {
            return Err("inventory_conflicting_client");
        }
        seen.insert(id.clone(), identity);
        match (address, hardware, since) {
            (Some(ip), Some(mac), Some(connected_at)) => claims.push(Claim { client_id: id, ip, mac, connected_at }),
            _ => omitted += 1,
        }
    }
    let mut s = Snapshot {
        schema_version: 1,
        site_id: site,
        observed_at: observed,
        complete: true,
        claims,
        omitted_count: omitted,
        snapshot_id: String::new(),
    };
    s.snapshot_id = s.digest();
    Ok(s)
}

/// Addresses named by rows that the base snapshot had to omit. Called only after
/// the snapshot validated every supplied address, MAC and connection time.
pub(crate) fn incomplete_addresses(clients: &[Value]) -> std::collections::BTreeSet<String> {
    clients.iter().filter_map(|client| {
        let m = client.as_object()?;
        let incomplete = given(m, "macAddress").is_none()
            || matches!(m.get("connectedAt"), None | Some(Value::Null));
        if incomplete { given(m, "ipAddress")?.as_str().and_then(ip) } else { None }
    }).collect()
}

/// How a client reaches the network, as the controller names its type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Link {
    Wired,
    Wireless,
    /// Any other type the controller names (VPN, for example), or none.
    Other,
}

impl Link {
    fn from_type(t: Option<&str>) -> Link {
        match t {
            Some(t) if t.eq_ignore_ascii_case("WIRED") => Link::Wired,
            Some(t) if t.eq_ignore_ascii_case("WIRELESS") => Link::Wireless,
            _ => Link::Other,
        }
    }
}

/// Longest client name kept, in characters.
pub const MAX_NAME_CHARS: usize = 64;

/// What the controller shows for a client besides its claim: the name and how it connects. Kept
/// out of [`Snapshot`] (whose digest and file are unchanged); read from the same answer, so it
/// costs no further call. The name is untrusted text: bounded and cleaned by
/// [`crate::device_text::clean`], never interpreted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Label {
    pub name: Option<String>,
    pub link: Link,
    /// Two rows of the inventory gave this client id different names or types: neither is trusted
    /// (the name is dropped and the type is `other`), and the claim for its address is ambiguous.
    pub conflict: bool,
}

/// The labels of an inventory's clients, by canonical client id. A client without a valid id is
/// skipped (such an inventory is refused by [`snapshot`] anyway); a name that is not text, is empty
/// or is only blanks is no name.
pub fn labels(clients: &[Value]) -> BTreeMap<String, Label> {
    let mut out: BTreeMap<String, Label> = BTreeMap::new();
    for client in clients.iter().take(MAX_CLIENTS) {
        let Some(m) = client.as_object() else { continue };
        let Some(id) = m.get("id").and_then(Value::as_str).and_then(uuid) else { continue };
        let name = m
            .get("name")
            .and_then(Value::as_str)
            .filter(|n| !n.trim().is_empty())
            .map(|n| crate::device_text::clean(n, MAX_NAME_CHARS));
        let link = Link::from_type(m.get("type").and_then(Value::as_str));
        let label = Label { name, link, conflict: false };
        // The same client id twice with different labels is a conflict, whatever the order of the rows.
        let merged = match out.remove(&id) {
            Some(prior) if prior != label || prior.conflict => Label { name: None, link: Link::Other, conflict: true },
            _ => label,
        };
        out.insert(id, merged);
    }
    out
}

/// `network_identity.associate` with its default limits: the MAC claimed for `ip` at `event_at`,
/// or why there is none. `ip` must already be in canonical form (see [`ip`]).
pub fn associate(
    ip: &str,
    event_at: f64,
    before: &Snapshot,
    after: &Snapshot,
    now: f64,
) -> Result<String, &'static str> {
    if before.site_id != after.site_id {
        return Err("site_mismatch");
    }
    let (start, end) = (before.observed_at, after.observed_at);
    if !(start <= event_at && event_at <= end) {
        return Err("not_bracketed");
    }
    if !(0.0 < end - start && end - start <= MAX_SPAN_SECS) {
        return Err("invalid_span");
    }
    if now < end - 5.0 {
        return Err("future_snapshot");
    }
    if now - end > MAX_AGE_SECS {
        return Err("stale_snapshot");
    }
    let left: Vec<&Claim> = before.claims.iter().filter(|c| c.ip == ip).collect();
    let right: Vec<&Claim> = after.claims.iter().filter(|c| c.ip == ip).collect();
    let (a, b) = match (left.as_slice(), right.as_slice()) {
        ([a], [b]) => (*a, *b),
        (l, r) if l.len() > 1 || r.len() > 1 => return Err("ambiguous_ip"),
        _ => return Err("missing_mapping"),
    };
    if a.mac != b.mac || a.client_id != b.client_id {
        return Err("reassigned_ip");
    }
    if a.connected_at != b.connected_at || a.connected_at > start {
        return Err("connection_changed");
    }
    Ok(a.mac.clone())
}

/// One failure kept in the file.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LastError {
    pub reason: String,
    pub at: f64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimsPoll {
    sequence: u64,
    confirmed: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Disk {
    format: String,
    version: u32,
    snapshots: Vec<Snapshot>,
    last_success: Option<f64>,
    last_error: Option<LastError>,
    failures: u64,
    /// Rows per result over the file's life: [`ASSOCIATED`] and each of [`REASONS`].
    results: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    claims_poll: Option<ClaimsPoll>,
}

/// How the inventory file was opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opened {
    New,
    Loaded,
    Replaced,
}

impl Opened {
    pub fn label(self) -> &'static str {
        match self {
            Opened::New => "new",
            Opened::Loaded => "loaded",
            Opened::Replaced => "replaced_unreadable",
        }
    }
}

/// The kept snapshots and the controller's running counts.
#[derive(Clone, Debug, PartialEq)]
pub struct Inventory {
    disk: Disk,
}

impl Default for Inventory {
    fn default() -> Self {
        Self::new()
    }
}

/// Results of the rows of one run: [`ASSOCIATED`] or a reason from [`REASONS`], with counts.
pub type Tally = BTreeMap<&'static str, u64>;

impl Inventory {
    pub fn new() -> Self {
        Inventory {
            disk: Disk {
                format: FORMAT.into(),
                version: VERSION,
                snapshots: Vec::new(),
                last_success: None,
                last_error: None,
                failures: 0,
                results: BTreeMap::new(),
                claims_poll: None,
            },
        }
    }

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let disk: Disk = serde_json::from_slice(bytes).ok()?;
        let known = |k: &String| k == ASSOCIATED || REASONS.contains(&k.as_str());
        let sound = disk.format == FORMAT
            && disk.version == VERSION
            && disk.snapshots.len() <= MAX_KEEP
            && disk.snapshots.iter().all(Snapshot::is_valid)
            && disk.snapshots.windows(2).all(|w| matches!(w, [a, b] if a.observed_at <= b.observed_at))
            && disk.results.keys().all(known);
        sound.then_some(Inventory { disk })
    }

    /// Open the file; a missing one is new, a damaged one replaced, an unsafe one refused.
    pub fn open(path: &Path) -> Result<(Self, Opened), &'static str> {
        use spud_store::error::StoreError;
        match spud_store::fs::read_private_file_bounded(path, MAX_FILE_BYTES, spud_store::fs::ModeRule::OwnerOnly) {
            Ok(bytes) => Ok(Self::from_bytes(&bytes).map_or((Self::new(), Opened::Replaced), |i| (i, Opened::Loaded))),
            Err(StoreError::Missing) => Ok((Self::new(), Opened::New)),
            Err(StoreError::TooLarge) => Ok((Self::new(), Opened::Replaced)),
            Err(_) => Err("inventory_file_unsafe"),
        }
    }

    /// Write the file whole and atomically (`0600`), dropping the oldest snapshots until it fits.
    pub fn save(&mut self, path: &Path) -> Result<u64, &'static str> {
        loop {
            let bytes = serde_json::to_vec(&self.disk).map_err(|_| "inventory_save_failed")?;
            if bytes.len() as u64 <= MAX_FILE_BYTES || self.disk.snapshots.is_empty() {
                spud_store::fs::write_private_file_atomic(path, &bytes).map_err(|_| "inventory_save_failed")?;
                return Ok(bytes.len() as u64);
            }
            self.disk.snapshots.remove(0);
        }
    }

    /// The fetch lock's consumed witness gates the previous poll's confirmation.
    /// Reserve locally after the base read. The new confirmation is saved only
    /// after the optional output has itself been published.
    pub(crate) fn begin_claims_poll(&mut self, witnessed: bool) -> Result<crate::claims::Support, &'static str> {
        let previous = self.disk.claims_poll;
        let sequence = previous.map_or(Some(1), |p| p.sequence.checked_add(1)).ok_or("device_claims_checkpoint_failed")?;
        self.disk.claims_poll = Some(ClaimsPoll { sequence, confirmed: false });
        Ok(crate::claims::Support {
            prev_success: self.last_success(),
            failures_total: self.failures(),
            sequence: Some(sequence),
            prior_confirmed: witnessed && previous.is_some_and(|p| p.confirmed),
        })
    }

    pub(crate) fn confirm_claims_poll(&mut self) {
        if let Some(p) = self.disk.claims_poll.as_mut() {
            p.confirmed = true;
        }
    }

    pub(crate) fn reset_claims_poll(&mut self) {
        self.disk.claims_poll = None;
    }

    /// Keep a new snapshot (one with the same id is kept once), the newest `keep` in time order.
    /// Kept ones observed after it are dropped (the clock was set back): being the newest, they
    /// would otherwise push out every new one until real time caught up.
    pub fn add(&mut self, s: Snapshot, keep: usize) {
        let observed = s.observed_at;
        self.disk.snapshots.retain(|k| k.observed_at <= observed + 5.0);
        self.disk.last_success = self.disk.last_success.filter(|l| *l <= observed + 5.0);
        if !self.disk.snapshots.iter().any(|k| k.snapshot_id == s.snapshot_id) {
            self.disk.snapshots.push(s);
            self.disk
                .snapshots
                .sort_by(|a, b| a.observed_at.total_cmp(&b.observed_at).then(a.snapshot_id.cmp(&b.snapshot_id)));
        }
        let extra = self.disk.snapshots.len().saturating_sub(keep.clamp(2, MAX_KEEP));
        self.disk.snapshots.drain(..extra);
        self.disk.last_success = Some(self.disk.last_success.map_or(observed, |l| l.max(observed)));
    }

    pub fn failure(&mut self, code: &'static str, now: f64) {
        self.disk.failures = self.disk.failures.saturating_add(1);
        self.disk.last_error = Some(LastError { reason: code.into(), at: now });
    }

    pub fn record(&mut self, tally: &Tally) {
        for (k, v) in tally {
            let slot = self.disk.results.entry((*k).to_owned()).or_insert(0);
            *slot = slot.saturating_add(*v);
        }
    }

    pub fn snapshots(&self) -> &[Snapshot] {
        &self.disk.snapshots
    }
    pub fn last_success(&self) -> Option<f64> {
        self.disk.last_success
    }
    pub fn failures(&self) -> u64 {
        self.disk.failures
    }
    pub fn results(&self) -> &BTreeMap<String, u64> {
        &self.disk.results
    }

    /// `dns_store._associate`: the claim for a row with address `row_ip` and source time `stamp`,
    /// admitted at `now` from a page whose clock was (or was not) within five seconds.
    pub fn claim(&self, row_ip: &str, stamp: f64, now: f64, clock_ok: bool) -> Result<String, &'static str> {
        let unresolved = if clock_ok { "not_bracketed" } else { "clock_uncertain" };
        if !clock_ok || stamp > now + 5.0 {
            return Err(unresolved);
        }
        let left = self.disk.snapshots.iter().rev().find(|s| s.observed_at <= stamp);
        let right = self.disk.snapshots.iter().find(|s| s.observed_at > stamp);
        let (Some(left), Some(right)) = (left, right) else { return Err(unresolved) };
        let address = ip(row_ip).ok_or("invalid_ip")?;
        associate(&address, stamp, left, right, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spud_proto::strict;

    const SITE: &str = "00000000-0000-4000-8000-000000000001";
    const C1: &str = "00000000-0000-4000-8000-0000000000c1";
    const C2: &str = "00000000-0000-4000-8000-0000000000c2";

    fn client(id: &str, ip: &str, mac: &str, connected: &str) -> Value {
        let text = format!(
            r#"{{"id":"{id}","ipAddress":"{ip}","macAddress":"{mac}","connectedAt":"{connected}","name":"x"}}"#
        );
        strict::parse(text.as_bytes(), &strict::Limits::with_max_bytes(4096)).unwrap()
    }

    fn snap(clients: &[Value], at: f64) -> Snapshot {
        snapshot(clients, SITE, at).unwrap()
    }

    const EARLY: &str = "1970-01-01T00:00:10Z";

    #[test]
    fn a_stable_client_is_claimed_and_everything_else_is_not() {
        let a = snap(&[client(C1, "192.0.2.21", "02:00:00:00:00:01", EARLY)], 1000.0);
        let b = snap(&[client(C1, "192.0.2.21", "02:00:00:00:00:01", EARLY)], 1060.0);
        assert!(a.is_valid() && b.is_valid());
        assert_eq!(associate("192.0.2.21", 1030.0, &a, &b, 1060.0).as_deref(), Ok("02:00:00:00:00:01"));
        assert_eq!(associate("192.0.2.99", 1030.0, &a, &b, 1060.0), Err("missing_mapping"));
        assert_eq!(associate("192.0.2.21", 1070.0, &a, &b, 1080.0), Err("not_bracketed"));
        assert_eq!(associate("192.0.2.21", 1030.0, &a, &b, 1400.0), Err("stale_snapshot"));
        assert_eq!(associate("192.0.2.21", 1030.0, &a, &b, 1000.0), Err("future_snapshot"));
        let far = snap(&[client(C1, "192.0.2.21", "02:00:00:00:00:01", EARLY)], 1200.0);
        assert_eq!(associate("192.0.2.21", 1030.0, &a, &far, 1200.0), Err("invalid_span"));
        // Another device holds the address in the later snapshot.
        let moved = snap(&[client(C2, "192.0.2.21", "02:00:00:00:00:02", EARLY)], 1060.0);
        assert_eq!(associate("192.0.2.21", 1030.0, &a, &moved, 1060.0), Err("reassigned_ip"));
        // The same device reconnected in between.
        let again = snap(&[client(C1, "192.0.2.21", "02:00:00:00:00:01", "1970-01-01T00:16:50Z")], 1060.0);
        assert_eq!(associate("192.0.2.21", 1030.0, &a, &again, 1060.0), Err("connection_changed"));
        // Two clients claim the address.
        let two = snap(
            &[
                client(C1, "192.0.2.21", "02:00:00:00:00:01", EARLY),
                client(C2, "192.0.2.21", "02:00:00:00:00:02", EARLY),
            ],
            1060.0,
        );
        assert_eq!(associate("192.0.2.21", 1030.0, &a, &two, 1060.0), Err("ambiguous_ip"));
    }

    #[test]
    fn snapshots_refuse_bad_values_and_count_incomplete_clients() {
        let incomplete: Value = strict::parse(
            br#"{"id":"00000000-0000-4000-8000-0000000000c2","ipAddress":""}"#,
            &strict::Limits::with_max_bytes(512),
        )
        .unwrap();
        let s = snap(&[client(C1, "2001:DB8::1", "02:00:00:00:00:0A", EARLY), incomplete], 1000.0);
        assert_eq!((s.claims.len(), s.omitted_count), (1, 1));
        assert_eq!((s.claims[0].ip.as_str(), s.claims[0].mac.as_str()), ("2001:db8::1", "02:00:00:00:00:0a"));
        assert!(s.snapshot_id.starts_with("inv-") && s.is_valid());
        for (c, code) in [
            (client("nope", "192.0.2.1", "02:00:00:00:00:01", EARLY), "inventory_client_id_invalid"),
            (client(C1, "192.0.2.1%2", "02:00:00:00:00:01", EARLY), "inventory_client_ip_invalid"),
            (client(C1, "192.0.2.1", "ff:ff:ff:ff:ff:ff", EARLY), "inventory_client_mac_invalid"),
            (client(C1, "192.0.2.1", "02:00:00:00:00:01", "1970-01-01T00:00:10"), "inventory_connected_at_invalid"),
            (client(C1, "192.0.2.1", "02:00:00:00:00:01", "2100-01-01T00:00:00Z"), "inventory_future_connection"),
        ] {
            assert_eq!(snapshot(&[c], SITE, 1_767_225_600.0).unwrap_err(), code);
        }
        let conflict =
            [client(C1, "192.0.2.1", "02:00:00:00:00:01", EARLY), client(C1, "192.0.2.2", "02:00:00:00:00:01", EARLY)];
        assert_eq!(snapshot(&conflict, SITE, 1_767_225_600.0).unwrap_err(), "inventory_conflicting_client");
        let mut tampered = s.clone();
        tampered.claims[0].mac = "02:00:00:00:00:0b".into();
        assert!(!tampered.is_valid());
    }

    #[test]
    fn the_kept_set_brackets_rows_and_stays_bounded() {
        let mut inv = Inventory::new();
        for i in 0..12 {
            inv.add(snap(&[client(C1, "192.0.2.21", "02:00:00:00:00:01", EARLY)], 1000.0 + 60.0 * f64::from(i)), 8);
        }
        assert_eq!(inv.snapshots().len(), 8);
        assert_eq!(inv.last_success(), Some(1660.0));
        assert_eq!(inv.claim("192.0.2.21", 1630.0, 1660.0, true).as_deref(), Ok("02:00:00:00:00:01"));
        assert_eq!(inv.claim("192.0.2.21", 1630.0, 1660.0, false), Err("clock_uncertain"));
        assert_eq!(inv.claim("192.0.2.21", 1665.0, 1666.0, true), Err("not_bracketed"));
        assert_eq!(inv.claim("192.0.2.21", 1000.0, 1660.0, true), Err("not_bracketed"));
        assert_eq!(inv.claim("fe80::1%2", 1630.0, 1660.0, true), Err("invalid_ip"));
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let path = dir.path().join(FILE);
        inv.save(&path).unwrap();
        assert_eq!(Inventory::open(&path).unwrap(), (inv.clone(), Opened::Loaded));
        std::fs::write(&path, b"{").unwrap();
        assert_eq!(Inventory::open(&path).unwrap().1, Opened::Replaced);
    }

    /// Wave 15E: snapshots dated ahead (the clock was set back) must not push out every new one.
    #[test]
    fn wave15e_snapshots_from_a_clock_that_was_ahead_do_not_block_new_ones() {
        let mut inv = Inventory::new();
        let one = |at: f64| snap(&[client(C1, "192.0.2.21", "02:00:00:00:00:01", EARLY)], at);
        for i in 0..8 {
            inv.add(one(900_000.0 + 60.0 * f64::from(i)), 8);
        }
        inv.add(one(1000.0), 8);
        inv.add(one(1060.0), 8);
        assert_eq!(inv.claim("192.0.2.21", 1030.0, 1060.0, true).as_deref(), Ok("02:00:00:00:00:01"));
        assert_eq!((inv.snapshots().len(), inv.last_success()), (2, Some(1060.0)));
    }

    /// Wave 6V Pass 2 (#2 MEDIUM): a damaged `inventory.json` with `omitted_count == u64::MAX`
    /// and a claim must not overflow-panic in `Snapshot::is_valid`; `Inventory::open` replaces it.
    #[test]
    fn wave6v_overflowing_omitted_count_replaces_damaged_inventory() {
        let mut s = snap(&[client(C1, "192.0.2.21", "02:00:00:00:00:01", EARLY)], 1000.0);
        s.omitted_count = u64::MAX;
        assert!(!s.is_valid());
        let mut inv = Inventory::new();
        inv.add(snap(&[client(C1, "192.0.2.21", "02:00:00:00:00:01", EARLY)], 1000.0), 8);
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let path = dir.path().join(FILE);
        inv.save(&path).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        let damaged = raw.replacen("\"omitted_count\":0", &format!("\"omitted_count\":{}", u64::MAX), 1);
        assert_ne!(damaged, raw);
        std::fs::write(&path, damaged).unwrap();
        assert_eq!(Inventory::open(&path).unwrap().1, Opened::Replaced);
    }
}
