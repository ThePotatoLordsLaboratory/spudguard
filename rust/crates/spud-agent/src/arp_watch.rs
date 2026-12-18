//! Lightweight, zero-privilege `/proc/net/arp` MAC-flip monitor for Linux endpoints.
//!
//! Reads `/proc/net/arp` (and optionally `/proc/net/route` to discover default gateway IPv4
//! addresses) under strict byte and row caps (`<= 64 KiB`, `<= 1,024` entries, `< 128 KB` RSS
//! footprint). When a resolved neighbor IP changes its hardware MAC address within its TTL,
//! emits a `Source::Net` / `Route::Alert` event (`kind = "arp_mac_flip"`).

use crate::{
    error::{AgentError, reject},
    event::{AgentEvent, EventSink, Route, SinkError, Source},
};
use serde::Deserialize;
use spud_proto::{Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs::OpenOptions,
    io::{ErrorKind, Read},
    net::Ipv4Addr,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

/// Default Linux procfs network directory.
pub const DEFAULT_PROC_NET_DIR: &str = "/proc/net";
/// Maximum bytes read from `/proc/net/arp`.
const MAX_ARP_FILE_BYTES: u64 = 64 * 1024;
/// Maximum bytes read from `/proc/net/route`.
const MAX_ROUTE_FILE_BYTES: u64 = 32 * 1024;
/// Maximum tracked `(ipv4, device)` entries.
pub const MAX_ARP_ENTRIES: usize = 1_024;
/// Maximum cooldown keys retained.
const MAX_COOLDOWNS: usize = 256;
/// Default neighbor entry TTL (1 hour).
pub const DEFAULT_ENTRY_TTL_MS: i64 = 3_600_000;
/// Default alert cooldown per `(ip, iface, new_mac)` (5 minutes).
pub const DEFAULT_COOLDOWN_MS: i64 = 300_000;
/// Default poll interval for `[arp_watch]` in supervisor mode (15 seconds).
pub const DEFAULT_ARP_INTERVAL_MS: i64 = 15_000;
/// Maximum explicit gateway IPv4 addresses in `[arp_watch]`.
pub const MAX_CONFIGURED_GATEWAYS: usize = 32;

fn default_arp_collector_id() -> String {
    "arp_watch".to_owned()
}
fn default_arp_interval_ms() -> i64 {
    DEFAULT_ARP_INTERVAL_MS
}
fn default_entry_ttl_ms() -> i64 {
    DEFAULT_ENTRY_TTL_MS
}
fn default_cooldown_ms() -> i64 {
    DEFAULT_COOLDOWN_MS
}

/// Opt-in `[arp_watch]` section of `sensor.toml`. Off by default (`enabled = false`).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ArpWatchSectionConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_arp_collector_id")]
    pub collector_id: String,
    #[serde(default = "default_arp_interval_ms")]
    pub interval_ms: i64,
    #[serde(default)]
    pub gateway_ips: Vec<String>,
    #[serde(default = "default_entry_ttl_ms")]
    pub entry_ttl_ms: i64,
    #[serde(default = "default_cooldown_ms")]
    pub cooldown_ms: i64,
}

impl ArpWatchSectionConfig {
    /// True only when explicitly enabled.
    pub fn active(&self) -> bool {
        self.enabled
    }

    /// Strictly validate every setting and build the runtime [`ArpWatchConfig`].
    pub fn validate(&self) -> Result<ArpWatchConfig, AgentError> {
        if self.collector_id.is_empty()
            || self.collector_id.len() > 64
            || !self.collector_id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(reject("arp_watch_config"));
        }
        if !(1_000..=3_600_000).contains(&self.interval_ms)
            || !(60_000..=86_400_000).contains(&self.entry_ttl_ms)
            || self.entry_ttl_ms < self.interval_ms.saturating_mul(2)
            || !(1_000..=86_400_000).contains(&self.cooldown_ms)
            || self.gateway_ips.len() > MAX_CONFIGURED_GATEWAYS
        {
            return Err(reject("arp_watch_config"));
        }
        let mut gateways = BTreeSet::new();
        for raw in &self.gateway_ips {
            let ip: Ipv4Addr = raw.parse().map_err(|_| reject("arp_watch_config"))?;
            if ip.to_string() != *raw || ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
                return Err(reject("arp_watch_config"));
            }
            gateways.insert(ip);
        }
        Ok(ArpWatchConfig {
            id: self.collector_id.clone(),
            proc_net_dir: PathBuf::from(DEFAULT_PROC_NET_DIR),
            gateway_ips: gateways,
            entry_ttl_ms: self.entry_ttl_ms,
            cooldown_ms: self.cooldown_ms,
        })
    }
}

/// Configuration for [`ArpWatchCollector`].
#[derive(Clone, Debug)]
pub struct ArpWatchConfig {
    pub id: String,
    pub proc_net_dir: PathBuf,
    /// Optional explicit gateway IPs (in addition to default gateways parsed from `/proc/net/route`).
    pub gateway_ips: BTreeSet<Ipv4Addr>,
    /// Neighbor TTL in milliseconds.
    pub entry_ttl_ms: i64,
    /// Duplicate-alert cooldown in milliseconds.
    pub cooldown_ms: i64,
}

impl ArpWatchConfig {
    pub fn production(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            proc_net_dir: PathBuf::from(DEFAULT_PROC_NET_DIR),
            gateway_ips: BTreeSet::new(),
            entry_ttl_ms: DEFAULT_ENTRY_TTL_MS,
            cooldown_ms: DEFAULT_COOLDOWN_MS,
        }
    }
}

/// One parsed complete neighbor entry from `/proc/net/arp`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArpEntry {
    pub ip: Ipv4Addr,
    pub mac: [u8; 6],
    pub iface: String,
}

const MAX_PENDING_FLIPS: usize = MAX_ARP_ENTRIES;

type ArpKey = (Ipv4Addr, String);
type CooldownKey = (Ipv4Addr, String, [u8; 6]);

struct PendingFlip {
    key: ArpKey,
    mac: [u8; 6],
    cd_key: CooldownKey,
    observed_ms: i64,
    event: AgentEvent,
}

/// Outcome of one bounded [`ArpWatchCollector::step_bounded`] call.
///
/// Always carries any committed prefix (`accepted`, `bytes`) alongside a deferred sink/IO `error`,
/// so callers never lose turn accounting or spool ordering runs when a later chunk fails.
#[derive(Debug, Default)]
pub struct ArpStepResult {
    pub accepted: usize,
    /// Source bytes read from `/proc/net/{arp,route}` plus encoded event bytes admitted.
    pub bytes: usize,
    pub more: bool,
    pub error: Option<AgentError>,
}

/// Zero-privilege bounded `/proc/net/arp` MAC-flip monitor.
pub struct ArpWatchCollector {
    cfg: ArpWatchConfig,
    baselined: bool,
    table: BTreeMap<(Ipv4Addr, String), ([u8; 6], i64)>,
    cooldowns: BTreeMap<(Ipv4Addr, String, [u8; 6]), i64>,
    pending_flips: VecDeque<PendingFlip>,
    next_observation_seq: u64,
    pub flips_detected: u64,
}

impl ArpWatchCollector {
    pub fn new(cfg: ArpWatchConfig) -> Self {
        Self {
            cfg,
            baselined: false,
            table: BTreeMap::new(),
            cooldowns: BTreeMap::new(),
            pending_flips: VecDeque::new(),
            next_observation_seq: 1,
            flips_detected: 0,
        }
    }

    pub fn entry_count(&self) -> usize {
        self.table.len()
    }

    /// Configured collector identifier.
    pub fn id(&self) -> &str {
        &self.cfg.id
    }

    /// Number of queued MAC-flip alerts awaiting spool admission.
    pub fn pending_count(&self) -> usize {
        self.pending_flips.len()
    }

    /// Override `/proc/net` directory (for hermetic tests).
    pub fn set_proc_net_dir(&mut self, dir: impl Into<PathBuf>) {
        self.cfg.proc_net_dir = dir.into();
    }

    fn insert_table_bounded(
        &mut self,
        key: (Ipv4Addr, String),
        mac: [u8; 6],
        now_ms: i64,
        protected: &BTreeSet<(Ipv4Addr, String)>,
    ) {
        if !self.table.contains_key(&key) && self.table.len() >= MAX_ARP_ENTRIES {
            let ttl = self.cfg.entry_ttl_ms;
            self.table.retain(|k, (_, seen)| protected.contains(k) || now_ms.saturating_sub(*seen) <= ttl);
            if self.table.len() >= MAX_ARP_ENTRIES {
                let oldest = self
                    .table
                    .iter()
                    .filter(|(k, _)| !protected.contains(*k))
                    .min_by_key(|(_, (_, seen))| *seen)
                    .map(|(k, _)| k.clone());
                if let Some(victim) = oldest {
                    self.table.remove(&victim);
                } else {
                    return;
                }
            }
        }
        self.table.insert(key, (mac, now_ms));
    }

    fn drain_pending(
        &mut self,
        sink: &mut dyn EventSink,
        now_ms: i64,
        max_records: usize,
        max_bytes: usize,
        should_stop: &impl Fn() -> bool,
    ) -> ArpStepResult {
        const ADMIT_CHUNK: usize = 64;
        let mut out = ArpStepResult::default();
        while !self.pending_flips.is_empty() {
            if should_stop() {
                out.more = true;
                break;
            }
            let rem_records = max_records.saturating_sub(out.accepted);
            let rem_bytes = max_bytes.saturating_sub(out.bytes);
            if rem_records == 0 {
                out.more = true;
                break;
            }
            let cap = self.pending_flips.len().min(ADMIT_CHUNK).min(rem_records);
            let mut events: Vec<AgentEvent> = Vec::with_capacity(cap);
            let mut chunk_bytes = 0usize;
            for item in self.pending_flips.iter().take(cap) {
                let sz = item.event.encoded().len();
                if !events.is_empty() && chunk_bytes.saturating_add(sz) > rem_bytes {
                    break;
                }
                if events.is_empty() && sz > rem_bytes {
                    out.more = true;
                    break;
                }
                chunk_bytes = chunk_bytes.saturating_add(sz);
                events.push(item.event.clone());
            }
            if events.is_empty() {
                out.more = !self.pending_flips.is_empty();
                break;
            }
            let count = events.len();
            match sink.admit(&events) {
                Ok(ack) => {
                    out.accepted = out.accepted.saturating_add(ack.accepted);
                    out.bytes = out.bytes.saturating_add(chunk_bytes);
                    self.flips_detected = self.flips_detected.saturating_add(count as u64);
                    let committed: Vec<PendingFlip> = self.pending_flips.drain(..count).collect();
                    let remaining_keys: BTreeSet<(Ipv4Addr, String)> =
                        self.pending_flips.iter().map(|p| p.key.clone()).collect();
                    for item in committed {
                        self.insert_table_bounded(item.key, item.mac, item.observed_ms, &remaining_keys);
                        if self.cooldowns.len() >= MAX_COOLDOWNS {
                            let cd = self.cfg.cooldown_ms;
                            self.cooldowns.retain(|_, t| now_ms.saturating_sub(*t) < cd);
                            if self.cooldowns.len() >= MAX_COOLDOWNS
                                && let Some(first) = self.cooldowns.keys().next().cloned()
                            {
                                self.cooldowns.remove(&first);
                            }
                        }
                        self.cooldowns.insert(item.cd_key, item.observed_ms);
                    }
                }
                Err(SinkError::Full) => {
                    out.error = Some(crate::error::reject("spool_full"));
                    break;
                }
                Err(e) => {
                    out.error = Some(e.into());
                    break;
                }
            }
        }
        out.more |= !self.pending_flips.is_empty();
        out
    }

    /// Take one bounded snapshot of `/proc/net/arp` and emit any MAC-flip alerts to `sink`.
    pub fn step(&mut self, sink: &mut dyn EventSink, now_ms: i64) -> Result<usize, AgentError> {
        let res = self.step_bounded(sink, now_ms, usize::MAX, usize::MAX, || false);
        match res.error {
            Some(err) => Err(err),
            None => Ok(res.accepted),
        }
    }

    /// Take one turn-budgeted snapshot of `/proc/net/arp`, draining pending flips first and
    /// respecting remaining record/byte allowances and cancellation.
    ///
    /// Always returns an [`ArpStepResult`] carrying any committed prefix alongside any deferred
    /// error so supervisor turn accounting and spool ordering remain exact.
    pub fn step_bounded(
        &mut self,
        sink: &mut dyn EventSink,
        now_ms: i64,
        max_records: usize,
        max_bytes: usize,
        should_stop: impl Fn() -> bool,
    ) -> ArpStepResult {
        // Retry any previously failed/deferred flip chunks first before reading a new snapshot.
        let mut total = self.drain_pending(sink, now_ms, max_records, max_bytes, &should_stop);
        if total.error.is_some() || total.more || should_stop() {
            return total;
        }
        let max_snapshot_bytes =
            usize::try_from(MAX_ARP_FILE_BYTES.saturating_add(MAX_ROUTE_FILE_BYTES)).unwrap_or(usize::MAX);
        if max_bytes.saturating_sub(total.bytes) < max_snapshot_bytes {
            total.more = true;
            return total;
        }

        let arp_path = self.cfg.proc_net_dir.join("arp");
        let text = match read_bounded_proc_file(&arp_path, MAX_ARP_FILE_BYTES) {
            Ok(Some((text, raw_bytes))) => {
                total.bytes = total.bytes.saturating_add(raw_bytes);
                text
            }
            Ok(None) => return total,
            Err(err) => {
                total.error = Some(err);
                return total;
            }
        };
        let entries = parse_proc_net_arp(&text);
        let auto_gateways = match read_bounded_proc_file(&self.cfg.proc_net_dir.join("route"), MAX_ROUTE_FILE_BYTES) {
            Ok(Some((route_text, raw_bytes))) => {
                total.bytes = total.bytes.saturating_add(raw_bytes);
                parse_default_gateways_by_iface(&route_text)
            }
            _ => BTreeSet::new(),
        };

        // Pass 1: Detect flips against the unmodified baseline table so new neighbors in the same
        // snapshot cannot evict an existing baseline entry before comparison.
        let mut new_flips: Vec<PendingFlip> = Vec::new();
        let mut non_flip_updates: Vec<(ArpKey, [u8; 6])> = Vec::new();
        let mut seen_cooldowns: BTreeSet<CooldownKey> = BTreeSet::new();
        for entry in entries {
            let key = (entry.ip, entry.iface.clone());
            if let Some(&(prev_mac, last_seen)) = self.table.get(&key) {
                let fresh = now_ms.saturating_sub(last_seen) <= self.cfg.entry_ttl_ms;
                if self.baselined && fresh && prev_mac != entry.mac {
                    let cd_key = (entry.ip, entry.iface.clone(), entry.mac);
                    let in_cd =
                        self.cooldowns.get(&cd_key).is_some_and(|&t| now_ms.saturating_sub(t) < self.cfg.cooldown_ms)
                            || seen_cooldowns.contains(&cd_key);
                    if !in_cd {
                        seen_cooldowns.insert(cd_key.clone());
                        let is_gateway = self.cfg.gateway_ips.contains(&entry.ip)
                            || auto_gateways.contains(&(entry.iface.clone(), entry.ip));
                        let obs_seq = self.next_observation_seq;
                        self.next_observation_seq = self.next_observation_seq.saturating_add(1);
                        let data = Map::from([
                            ("collector_id".into(), Value::from(self.cfg.id.as_str())),
                            ("kind".into(), Value::from("arp_mac_flip")),
                            ("ip".into(), Value::from(entry.ip.to_string())),
                            ("iface".into(), Value::from(entry.iface.as_str())),
                            ("prev_mac".into(), Value::from(format_mac(prev_mac))),
                            ("new_mac".into(), Value::from(format_mac(entry.mac))),
                            ("is_gateway".into(), Value::from(is_gateway)),
                            ("observed_ms".into(), Value::from(now_ms)),
                            ("observation_seq".into(), Value::from(obs_seq)),
                        ]);
                        match AgentEvent::build(Source::Net, Route::Alert, now_ms, data) {
                            Ok(event) => {
                                new_flips.push(PendingFlip { key, mac: entry.mac, cd_key, observed_ms: now_ms, event })
                            }
                            Err(err) => {
                                total.error = Some(err);
                                return total;
                            }
                        }
                    } else {
                        non_flip_updates.push((key, entry.mac));
                    }
                } else {
                    non_flip_updates.push((key, entry.mac));
                }
            } else {
                non_flip_updates.push((key, entry.mac));
            }
        }

        // Pass 2: Apply non-flip table updates while protecting all pending-flip keys from eviction.
        let mut protected: BTreeSet<(Ipv4Addr, String)> = self.pending_flips.iter().map(|p| p.key.clone()).collect();
        for f in &new_flips {
            protected.insert(f.key.clone());
        }
        for (key, mac) in non_flip_updates {
            self.insert_table_bounded(key, mac, now_ms, &protected);
        }

        // Pass 3: Enqueue new flips (bounded at `MAX_PENDING_FLIPS`) and admit within remaining turn budget.
        for flip in new_flips {
            if self.pending_flips.len() < MAX_PENDING_FLIPS {
                self.pending_flips.push_back(flip);
            }
        }
        self.baselined = true;
        let rem_records = max_records.saturating_sub(total.accepted);
        let rem_bytes = max_bytes.saturating_sub(total.bytes);
        let flushed = self.drain_pending(sink, now_ms, rem_records, rem_bytes, &should_stop);
        total.accepted = total.accepted.saturating_add(flushed.accepted);
        total.bytes = total.bytes.saturating_add(flushed.bytes);
        total.more = flushed.more;
        total.error = flushed.error;
        total
    }
}

fn read_bounded_proc_file(path: &Path, max_bytes: u64) -> Result<Option<(String, usize)>, AgentError> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let mut buf = Vec::new();
    file.take(max_bytes).read_to_end(&mut buf)?;
    let raw_bytes = buf.len();
    Ok(Some((String::from_utf8_lossy(&buf).into_owned(), raw_bytes)))
}

fn iface_ok(iface: &str) -> bool {
    !iface.is_empty()
        && iface.len() <= 32
        && iface.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Parse complete entries from Linux `/proc/net/arp` text.
pub fn parse_proc_net_arp(text: &str) -> Vec<ArpEntry> {
    let mut out = Vec::new();
    for line in text.lines().skip(1).take(MAX_ARP_ENTRIES) {
        let mut parts = line.split_whitespace();
        let (Some(ip_s), Some(_hw_type), Some(flags_s), Some(mac_s), Some(_mask), Some(iface)) =
            (parts.next(), parts.next(), parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let Ok(ip) = ip_s.parse::<Ipv4Addr>() else { continue };
        if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
            continue;
        }
        let flags_hex = flags_s.strip_prefix("0x").or_else(|| flags_s.strip_prefix("0X")).unwrap_or(flags_s);
        let Ok(flags) = u32::from_str_radix(flags_hex, 16) else { continue };
        // ATF_COM = 0x02 (complete ARP entry)
        if (flags & 0x02) == 0 {
            continue;
        }
        let Some(mac) = parse_mac(mac_s) else { continue };
        if mac == [0; 6] || mac.first().is_some_and(|b| (b & 1) != 0) {
            continue;
        }
        if !iface_ok(iface) {
            continue;
        }
        out.push(ArpEntry { ip, mac, iface: iface.to_owned() });
    }
    out
}

/// Parse default IPv4 gateways (`Destination == 00000000`, `Mask == 00000000`, `RTF_UP | RTF_GATEWAY`)
/// keyed by interface name from `/proc/net/route`.
pub fn parse_default_gateways_by_iface(text: &str) -> BTreeSet<(String, Ipv4Addr)> {
    let mut out = BTreeSet::new();
    for line in text.lines().skip(1).take(256) {
        let mut parts = line.split_whitespace();
        let (
            Some(iface),
            Some(dest_s),
            Some(gw_s),
            Some(flags_s),
            Some(_refcnt),
            Some(_use),
            Some(_metric),
            Some(mask_s),
        ) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        )
        else {
            continue;
        };
        if !iface_ok(iface) || dest_s != "00000000" || mask_s != "00000000" {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(flags_s, 16) else { continue };
        // RTF_UP (0x1) | RTF_GATEWAY (0x2)
        if (flags & 0x3) != 0x3 {
            continue;
        }
        if let Ok(raw) = u32::from_str_radix(gw_s, 16) {
            let ip = Ipv4Addr::from(raw.to_ne_bytes());
            if !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast() {
                out.insert((iface.to_owned(), ip));
            }
        }
    }
    out
}

/// Parse default IPv4 gateway addresses (`Destination == 00000000`, `Mask == 00000000`, `RTF_UP | RTF_GATEWAY`).
pub fn parse_default_gateways(text: &str) -> BTreeSet<Ipv4Addr> {
    parse_default_gateways_by_iface(text).into_iter().map(|(_, ip)| ip).collect()
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut bytes = [0u8; 6];
    let mut count = 0usize;
    for part in s.split(':') {
        if count >= 6 || part.len() != 2 {
            return None;
        }
        let val = u8::from_str_radix(part, 16).ok()?;
        if let Some(slot) = bytes.get_mut(count) {
            *slot = val;
        }
        count += 1;
    }
    (count == 6).then_some(bytes)
}

fn format_mac(mac: [u8; 6]) -> String {
    let [a, b, c, d, e, f] = mac;
    format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Admission;

    #[derive(Default)]
    struct MemSink(Vec<AgentEvent>);
    impl EventSink for MemSink {
        fn admit(&mut self, events: &[AgentEvent]) -> Result<Admission, SinkError> {
            self.0.extend_from_slice(events);
            Ok(Admission { accepted: events.len(), duplicates: 0 })
        }
    }

    #[test]
    fn detects_gateway_arp_mac_flip_and_ignores_incomplete_and_cooldown() {
        let dir = tempfile::TempDir::new().unwrap();
        let gw_ip = Ipv4Addr::new(192, 0, 2, 1);
        let gw_hex = format!("{:08X}", u32::from_ne_bytes(gw_ip.octets()));
        std::fs::write(
            dir.path().join("route"),
            format!("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\neth0\t00000000\t{gw_hex}\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"),
        )
        .unwrap();
        let arp_path = dir.path().join("arp");
        std::fs::write(
            &arp_path,
            "IP address       HW type     Flags       HW address            Mask     Device\n\
             192.0.2.1        0x1         0x2         02:00:00:00:00:01     *        eth0\n\
             192.0.2.99       0x1         0x0         00:00:00:00:00:00     *        eth0\n",
        )
        .unwrap();

        let mut cfg = ArpWatchConfig::production("arp-watch");
        cfg.proc_net_dir = dir.path().to_path_buf();
        let mut watch = ArpWatchCollector::new(cfg);
        let mut sink = MemSink::default();

        // First read baselines silently; incomplete row skipped.
        assert_eq!(watch.step(&mut sink, 1_000_000).unwrap(), 0);
        assert_eq!(watch.entry_count(), 1);

        // Gateway MAC flips -> Alert emitted with is_gateway = true.
        std::fs::write(
            &arp_path,
            "IP address       HW type     Flags       HW address            Mask     Device\n\
             192.0.2.1        0x1         0x2         02:00:00:00:00:99     *        eth0\n",
        )
        .unwrap();
        assert_eq!(watch.step(&mut sink, 1_010_000).unwrap(), 1);
        assert_eq!(watch.flips_detected, 1);
        let ev: serde_json::Value = serde_json::from_slice(sink.0[0].encoded()).unwrap();
        assert_eq!(ev["data"]["kind"], "arp_mac_flip");
        assert_eq!(ev["data"]["is_gateway"], true);
        assert_eq!(ev["data"]["prev_mac"], "02:00:00:00:00:01");
        assert_eq!(ev["data"]["new_mac"], "02:00:00:00:00:99");

        // Flip back and forth quickly -> duplicate to 02:00:00:00:00:99 suppressed by cooldown.
        std::fs::write(
            &arp_path,
            "IP address       HW type     Flags       HW address            Mask     Device\n\
             192.0.2.1        0x1         0x2         02:00:00:00:00:01     *        eth0\n",
        )
        .unwrap();
        assert_eq!(watch.step(&mut sink, 1_015_000).unwrap(), 1);
        std::fs::write(
            &arp_path,
            "IP address       HW type     Flags       HW address            Mask     Device\n\
             192.0.2.1        0x1         0x2         02:00:00:00:00:99     *        eth0\n",
        )
        .unwrap();
        assert_eq!(watch.step(&mut sink, 1_020_000).unwrap(), 0);
    }

    #[test]
    fn large_257_flip_snapshot_and_partial_retry_preserve_every_flip_and_observed_timestamp() {
        let dir = tempfile::tempdir().unwrap();
        let arp_path = dir.path().join("arp");
        let make_arp = |count: usize, mac_hi: u8| {
            let mut s =
                String::from("IP address       HW type     Flags       HW address            Mask     Device\n");
            for i in 0..count {
                let (ip, a, b) = if i < 250 {
                    (format!("192.0.2.{}", i + 1), 1usize, i + 1)
                } else {
                    (format!("198.51.100.{}", i - 249), 2usize, i - 249)
                };
                s.push_str(&format!("{ip}  0x1  0x2  02:{mac_hi:02x}:00:00:{a:02x}:{b:02x}  *  eth0\n"));
            }
            s
        };
        std::fs::write(&arp_path, make_arp(257, 0x01)).unwrap();
        let mut cfg = ArpWatchConfig::production("arp-watch-257");
        cfg.proc_net_dir = dir.path().to_path_buf();
        let mut watch = ArpWatchCollector::new(cfg);

        struct FlakySink {
            fail_on_call: usize,
            calls: usize,
            accepted: usize,
        }
        impl EventSink for FlakySink {
            fn admit(&mut self, events: &[AgentEvent]) -> Result<Admission, SinkError> {
                self.calls += 1;
                if self.calls == self.fail_on_call {
                    return Err(SinkError::Full);
                }
                self.accepted += events.len();
                Ok(Admission { accepted: events.len(), duplicates: 0 })
            }
        }
        let mut sink = FlakySink { fail_on_call: 2, calls: 0, accepted: 0 };
        assert_eq!(watch.step(&mut sink, 1_000_000).unwrap(), 0);

        // All 257 entries flip simultaneously at t = 1_010_000; chunk 1 (64) succeeds, chunk 2 fails.
        std::fs::write(&arp_path, make_arp(257, 0x99)).unwrap();
        assert!(watch.step(&mut sink, 1_010_000).is_err());
        assert_eq!(sink.accepted, 64);

        // Even if /proc/net/arp is now empty and retry happens much later (t = 1_500_000), the
        // remaining 193 pending flips STILL flush cleanly AND preserve original observed_ms (1_010_000).
        std::fs::write(&arp_path, "IP address       HW type     Flags       HW address            Mask     Device\n")
            .unwrap();
        let flushed = watch.step(&mut sink, 1_500_000).unwrap();
        assert_eq!(flushed, 193);
        assert_eq!(sink.accepted, 257);
        assert_eq!(watch.flips_detected, 257);
        let key_last = (Ipv4Addr::new(198, 51, 100, 7), "eth0".to_owned());
        assert_eq!(watch.table.get(&key_last).map(|(_, ts)| *ts), Some(1_010_000));
    }

    #[test]
    fn recurring_arp_flips_get_distinct_event_ids_and_route_checks_mask_and_iface() {
        let dir = tempfile::tempdir().unwrap();
        let gw_ip = Ipv4Addr::new(192, 0, 2, 1);
        let gw_hex = format!("{:08X}", u32::from_ne_bytes(gw_ip.octets()));
        // Non-zero mask on eth0 must NOT match default route; real default route is on eth1 only.
        std::fs::write(
            dir.path().join("route"),
            format!(
                "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
                 eth0\t00000000\t{gw_hex}\t0003\t0\t0\t100\t00FFFFFF\t0\t0\t0\n\
                 eth1\t00000000\t{gw_hex}\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
            ),
        )
        .unwrap();
        let arp_path = dir.path().join("arp");
        let write_mac = |mac: &str| {
            std::fs::write(
                &arp_path,
                format!(
                    "IP address       HW type     Flags       HW address            Mask     Device\n\
                     192.0.2.1        0x1         0x2         {mac}     *        eth0\n\
                     192.0.2.5        0x1         0x2         02:00:00:00:00:05     *        eth0:bad\n"
                ),
            )
            .unwrap();
        };

        let mut cfg = ArpWatchConfig::production("arp-id-test");
        cfg.proc_net_dir = dir.path().to_path_buf();
        cfg.cooldown_ms = 5_000;
        let mut watch = ArpWatchCollector::new(cfg);
        let mut sink = MemSink::default();

        // Baseline: eth0:bad must be ignored; eth0 has MAC A.
        write_mac("02:00:00:00:00:01");
        assert_eq!(watch.step(&mut sink, 1_000_000).unwrap(), 0);
        assert_eq!(watch.entry_count(), 1);

        // Flip A -> B at t=1_010_000 (not gateway on eth0 because route mask was non-zero on eth0).
        write_mac("02:00:00:00:00:02");
        assert_eq!(watch.step(&mut sink, 1_010_000).unwrap(), 1);
        let ev1: serde_json::Value = serde_json::from_slice(sink.0[0].encoded()).unwrap();
        assert_eq!(ev1["data"]["is_gateway"], false);

        // Flip B -> A at t=1_020_000, then A -> B again at t=1_030_000 (after 5s cooldown).
        write_mac("02:00:00:00:00:01");
        assert_eq!(watch.step(&mut sink, 1_020_000).unwrap(), 1);
        write_mac("02:00:00:00:00:02");
        assert_eq!(watch.step(&mut sink, 1_030_000).unwrap(), 1);

        // First and third events have identical (ip, iface, prev_mac, new_mac) yet MUST have distinct EventIds.
        assert_ne!(sink.0[0].id(), sink.0[2].id());

        // TTL < 2 * interval_ms must be refused by section config validation.
        let bad_cfg = ArpWatchSectionConfig {
            enabled: true,
            collector_id: "arp".into(),
            interval_ms: 60_000,
            gateway_ips: Vec::new(),
            entry_ttl_ms: 60_000,
            cooldown_ms: 60_000,
        };
        assert!(bad_cfg.validate().is_err());
    }
}
