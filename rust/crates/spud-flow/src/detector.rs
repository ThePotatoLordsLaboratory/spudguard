//! Port of `defense-flow/flow_watch.py` (sha256 74561b405f9541b9e1d2fdd4890aacb662dead6e87c452cec24fd86f8fe4a2df).
//!
//! Same detections, thresholds, windows and suppression as the Python detector, but as a library
//! with **bounded state**: every map has a hard cap, entries are pruned by age, and the oldest are
//! evicted when a cap is still reached (counted in [`DetectorHealth::evictions`]). Time is an argument
//! (`now`, Unix seconds as `f64`, as in Python); the detector never reads a clock and never uses
//! exporter timestamps. Nothing here blocks traffic or touches the filesystem.

use crate::error::FlowError;
use crate::model::{
    Counter, FlowRecord, SamplingMeta, ScopedRate, format_mac, ip_protocol_name, normalize_ip, parse_mac,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

/// Largest threat-list file accepted (bytes).
pub const MAX_INTEL_BYTES: usize = 32 * 1024 * 1024;
/// Longest accepted JSON flow line (characters in Python; bytes here).
pub const MAX_LINE_BYTES: usize = 65_536;
/// Threat IPs read from a list (Python slices `[:200000]`).
pub const MAX_INTEL_IPS: usize = 200_000;
/// Threat networks read from a list (Python slices `[:50000]`).
pub const MAX_INTEL_NETS: usize = 50_000;
/// Cap on persisted learned MACs / admin paths (Python `snapshot` slices to 20000).
pub const MAX_LEARNED: usize = 20_000;
/// Distinct entries kept per inner scan map (ports per destination, destinations per port).
pub const MAX_INNER: usize = 1024;
/// Time slots per upload window (the upload and missing-count rings).
pub const UPLOAD_SLOTS: usize = 60;
/// Sources listed by [`Detector::upload_gaps`].
pub const MAX_GAP_LISTED: usize = 20;

/// Tunables. [`Default`] reproduces the Python policy constants; site facts are separate.
#[derive(Clone, Debug, PartialEq)]
pub struct DetectorConfig {
    /// `(cidr, network name)`; first match wins.
    pub networks: Vec<(IpNet, String)>,
    /// Names of untrusted networks.
    pub untrusted: HashSet<String>,
    /// Names of networks where a new device is "sensitive".
    pub sensitive_new_device: HashSet<String>,
    /// Network of VPN clients (treated like an untrusted network for admin ports).
    pub vpn_network: String,
    /// Networks whose hosts may use mail/relay ports (`suspicious_outbound_port` exempt).
    pub server_networks: HashSet<String>,
    /// Approved admin workstations.
    pub admins: HashSet<IpAddr>,
    /// Admin and file-sharing ports.
    pub admin_ports: HashSet<u16>,
    /// Gateway MAC prefix (five octets) excluded from new-device learning.
    pub gateway_mac_prefix: Vec<u8>,
    /// Gateway addresses the site names. Flows from exactly these sources are not evaluated. Empty
    /// (the default) leaves this exclusion off. An address is never taken for a gateway by its form.
    pub gateways: HashSet<IpAddr>,
    /// Ports an untrusted network must never use outbound.
    pub botnet_ports: HashSet<u16>,
    /// Ports no ordinary client should use outbound.
    pub suspicious_ports: HashSet<u16>,
    /// Scan window, seconds.
    pub window: f64,
    /// Upload window, seconds.
    pub upload_window: f64,
    /// Upload threshold, bytes (strictly greater alerts).
    pub upload_bytes: u64,
    /// Distinct ports to one host that make a vertical scan.
    pub vertical_ports: usize,
    /// Distinct hosts on one port that make a horizontal scan.
    pub horizontal_hosts: usize,
    /// Admin-path learning period, seconds.
    pub learn_seconds: f64,
    /// New-device learning period, seconds.
    pub device_learn_seconds: f64,
    /// Per `(type, source, key)` alert suppression, seconds.
    pub rate_seconds: f64,
    /// Cap on tracked keys in every map.
    pub max_tracked: usize,
    /// Approved internal DNS resolver addresses allowed to query upstream DNS / DoT / DoH.
    /// Empty disables `rogue_dns_bypass`.
    pub dns_servers: HashSet<IpAddr>,
    /// Detect direct DoH (`443` to known public resolvers), DoT (`853`), and rogue external `53`
    /// traffic bypassing local DNS servers (off by default for legacy parity).
    pub detect_doh_dot_bypass: bool,
    /// Detect low-and-slow periodic external C2 beaconing (off by default for legacy parity).
    pub detect_c2_beaconing: bool,
    /// Minimum consecutive regular inter-arrival intervals required before alerting `c2_beaconing`.
    pub beacon_min_samples: usize,
    /// Minimum inter-arrival interval (seconds) considered a periodic beacon.
    pub beacon_min_interval_secs: f64,
    /// Maximum inter-arrival interval (seconds) considered a periodic beacon.
    pub beacon_max_interval_secs: f64,
    /// Maximum coefficient of variation (`stddev / mean`) allowed for a periodic beacon (e.g. `0.12`).
    pub beacon_max_cv: f64,
}

impl DetectorConfig {
    /// Enable the Wave 51 network-hardening flow rules (`doh_dot_bypass`, `rogue_dns_bypass`, and
    /// `c2_beaconing`) without altering any legacy thresholds.
    pub fn with_network_hardening(mut self) -> Self {
        self.detect_doh_dot_bypass = true;
        self.detect_c2_beaconing = true;
        self
    }
}

impl Default for DetectorConfig {
    /// Generic policy (ports, windows, thresholds) with **no site facts**: no networks,
    /// no administrators, no gateway prefix. Site facts come from [`crate::site::FlowSite`].
    fn default() -> Self {
        DetectorConfig {
            networks: Vec::new(),
            untrusted: HashSet::new(),
            sensitive_new_device: HashSet::new(),
            vpn_network: String::new(),
            server_networks: HashSet::new(),
            admins: HashSet::new(),
            admin_ports: [22, 23, 135, 139, 445, 2222, 3128, 3389, 5900, 5985, 5986, 8006, 8007, 9443]
                .into_iter()
                .collect(),
            gateway_mac_prefix: Vec::new(),
            gateways: HashSet::new(),
            botnet_ports: [22, 23, 2323, 445, 3389, 5900, 6667, 6697, 25].into_iter().collect(),
            suspicious_ports: [23, 2323, 6667, 6697, 25].into_iter().collect(),
            window: 300.0,
            upload_window: 3600.0,
            upload_bytes: 3 * 1024 * 1024 * 1024,
            vertical_ports: 40,
            horizontal_hosts: 20,
            learn_seconds: 86_400.0,
            device_learn_seconds: 3600.0,
            rate_seconds: 3600.0,
            max_tracked: 4096,
            dns_servers: HashSet::new(),
            detect_doh_dot_bypass: false,
            detect_c2_beaconing: false,
            beacon_min_samples: 6,
            beacon_min_interval_secs: 15.0,
            beacon_max_interval_secs: 3600.0,
            beacon_max_cv: 0.12,
        }
    }
}

/// Transport protocol as the detector sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowProto {
    /// `TCP`.
    Tcp,
    /// `UDP`.
    Udp,
    /// Anything else.
    Other,
}

/// The six values `observe` reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DetectorFlow {
    /// Source address.
    pub src: IpAddr,
    /// Destination address.
    pub dst: IpAddr,
    /// Destination port (0 when absent).
    pub dst_port: u16,
    /// Exported byte count, unscaled.
    pub bytes: u64,
    /// Protocol.
    pub proto: FlowProto,
    /// Source MAC (all-zero when absent).
    pub src_mac: [u8; 6],
    /// One packet in this many was sampled by the exporter (`1`: unsampled, or no rate stated). Only
    /// the upload rule uses it, to estimate the real byte count; records are never scaled.
    pub sampling_rate: u32,
}

/// The rate the upload rule scales a flow's bytes by: the flow's own scoped interval when one
/// applies, else the exporter's legacy scalar when it states sampling (2 or more), else 1. Both are
/// bounded where they are decoded (`u32`, scoped intervals at most one million).
pub fn upload_scale(m: &SamplingMeta) -> u32 {
    match m.scoped {
        ScopedRate::OneIn(n) if n >= 1 => n,
        _ if m.compat_rate >= 2 => m.compat_rate,
        _ => 1,
    }
}

impl From<&FlowRecord> for DetectorFlow {
    fn from(r: &FlowRecord) -> Self {
        // IPv4-mapped IPv6 addresses are read as IPv4, so networks, lists and gateways match them
        // (review F14).
        DetectorFlow {
            src: normalize_ip(r.src_addr),
            dst: normalize_ip(r.dst_addr),
            dst_port: r.dst_port,
            bytes: r.bytes,
            proto: match r.proto {
                6 => FlowProto::Tcp,
                17 => FlowProto::Udp,
                _ => FlowProto::Other,
            },
            src_mac: r.src_mac,
            sampling_rate: upload_scale(&r.sampling),
        }
    }
}

fn json_uint(v: Option<&serde_json::Value>) -> Option<u64> {
    match v {
        None | Some(serde_json::Value::Null) => Some(0),
        Some(serde_json::Value::Number(n)) => n.as_u64().or_else(|| n.as_i64().map(|_| 0)),
        Some(serde_json::Value::String(s)) => s.trim().parse::<u64>().ok(),
        Some(serde_json::Value::Bool(b)) => Some(u64::from(*b)),
        _ => None,
    }
}

impl DetectorFlow {
    /// Parse one GoFlow2-style JSON line with the Python field defaults and strict JSON admission.
    /// Lines over 64 KiB, duplicate keys, invalid JSON, non-objects, invalid addresses or unusable
    /// numeric fields yield `None`.
    pub fn parse_json_line(line: &[u8]) -> Option<DetectorFlow> {
        if line.len() > MAX_LINE_BYTES {
            return None;
        }
        let v: serde_json::Value =
            spud_proto::strict::from_slice(line, &spud_proto::strict::Limits::with_max_bytes(MAX_LINE_BYTES)).ok()?;
        let o = v.as_object()?;
        let src: IpAddr = normalize_ip(o.get("src_addr")?.as_str()?.parse().ok()?);
        let dst: IpAddr = normalize_ip(o.get("dst_addr")?.as_str()?.parse().ok()?);
        let dst_port = u16::try_from(json_uint(o.get("dst_port"))?).ok()?;
        let bytes = json_uint(o.get("bytes"))?;
        let proto = match o.get("proto").and_then(|p| p.as_str()) {
            Some("TCP") => FlowProto::Tcp,
            Some("UDP") => FlowProto::Udp,
            _ => FlowProto::Other,
        };
        let src_mac = o.get("src_mac").and_then(|m| m.as_str()).and_then(parse_mac).unwrap_or([0; 6]);
        // GoFlow2 states `sampling_rate` (0 or absent: unsampled); an unusable value refuses the line
        // like any other unusable number.
        let sampling_rate = u32::try_from(json_uint(o.get("sampling_rate"))?).ok()?.max(1);
        Some(DetectorFlow { src, dst, dst_port, bytes, proto, src_mac, sampling_rate })
    }
}

/// A compact, sorted Python-compatible alert, with optional telemetry from the triggering record.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Alert {
    /// Unscaled bytes in the triggering flow, independent of the upload window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    /// `large_upload` only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_last_hour: Option<u64>,
    /// Alert type.
    pub defense_flow_type: &'static str,
    /// Exporter-reported ingress or egress, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    /// Horizontal scans.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distinct_hosts: Option<usize>,
    /// Vertical scans.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distinct_ports: Option<usize>,
    /// Destination network name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_network: Option<String>,
    /// Destination address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dstip: Option<String>,
    /// Destination port.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dstport: Option<u16>,
    /// Input interface index.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_if: Option<u32>,
    /// `c2_ip` or `drop_network`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub list: Option<&'static str>,
    /// New device MAC.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    /// Detector time, rounded to milliseconds.
    pub observed_at: f64,
    /// Output interface index.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out_if: Option<u32>,
    /// Unscaled packets in the triggering flow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packets: Option<u64>,
    /// Lowercase protocol name, or the decimal number for an unnamed protocol.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto: Option<String>,
    /// IP protocol number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto_num: Option<u8>,
    /// `large_upload` only, and only when some of the bytes came from a sampled exporter: the
    /// largest sampling rate the figure was scaled by, so the figure is an estimate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sampling_rate: Option<u32>,
    /// Source network name or `external`.
    pub src_network: String,
    /// Source address.
    pub srcip: String,
    /// Source port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srcport: Option<u16>,
    /// The eight low TCP control bits, only for TCP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_flags: Option<u8>,
}

/// Explicit name for the detector alert written to `alerts.jsonl`.
pub use Alert as FlowAlert;

impl Alert {
    fn attach_record(&mut self, rec: &FlowRecord) {
        // Aggregate rules may only name one end of the flow or one port. Complete the tuple
        // from the record that crossed the threshold, preserving any rule-supplied values.
        self.dstip.get_or_insert_with(|| normalize_ip(rec.dst_addr).to_string());
        if rec.dst_port != 0 {
            self.dstport.get_or_insert(rec.dst_port);
        }
        self.srcport = (rec.src_port != 0).then_some(rec.src_port);
        self.proto_num = (rec.proto != 0).then_some(rec.proto);
        self.proto = self.proto_num.map(|n| match n {
            58 => "icmpv6".to_owned(),
            _ => ip_protocol_name(n).map_or_else(|| n.to_string(), str::to_ascii_lowercase),
        });
        self.packets = (rec.packets != 0).then_some(rec.packets);
        self.bytes = (rec.bytes != 0).then_some(rec.bytes);
        self.direction = rec.direction.is_known().then(|| rec.direction.label().to_owned());
        let flags = rec.tcp_flags as u8;
        self.tcp_flags = (rec.proto == 6 && flags != 0).then_some(flags);
        self.in_if = (rec.in_if != 0).then_some(rec.in_if);
        self.out_if = (rec.out_if != 0).then_some(rec.out_if);
    }

    /// One compact JSON line with a trailing newline (Python `sort_keys`, `(',', ':')`).
    pub fn to_json_line(&self) -> Result<Vec<u8>, FlowError> {
        let mut v = serde_json::to_vec(self).map_err(|_| FlowError::Encode("alert_encode_failed"))?;
        v.push(b'\n');
        Ok(v)
    }
}

/// Persisted learning state (same JSON shape as the Python `state.json`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DetectorState {
    /// Start of admin-path learning.
    pub started: f64,
    /// Start of new-device learning.
    pub device_started: f64,
    /// Learned MACs, sorted.
    pub known_macs: Vec<String>,
    /// Learned `(src, dst, port)` admin paths, sorted.
    pub admin_paths: Vec<(String, String, u16)>,
}

/// Threat lists (`abuse.ch` Feodo C2 IPs, Spamhaus DROP networks).
#[derive(Clone, Debug, Default)]
pub struct IntelLists {
    ips: HashSet<IpAddr>,
    nets: Vec<IpNet>,
    fetched_at: Option<String>,
}

#[derive(Deserialize)]
struct IntelFile {
    #[serde(default)]
    ips: Vec<serde_json::Value>,
    #[serde(default)]
    networks: Vec<serde_json::Value>,
    #[serde(default)]
    fetched_at: Option<serde_json::Value>,
}

impl IntelLists {
    /// Parse a threat-list document. Any invalid entry rejects the whole list (as Python does), and the
    /// caller keeps the previous lists.
    pub fn from_json(bytes: &[u8]) -> Result<IntelLists, FlowError> {
        if bytes.len() > MAX_INTEL_BYTES {
            return Err(FlowError::Config("intel_too_large"));
        }
        let limits = spud_proto::strict::Limits {
            max_container_items: MAX_INTEL_IPS,
            ..spud_proto::strict::Limits::with_max_bytes(MAX_INTEL_BYTES)
        };
        let f: IntelFile =
            spud_proto::strict::from_slice(bytes, &limits).map_err(|_| FlowError::Config("intel_invalid"))?;
        let mut ips = HashSet::new();
        for v in f.ips.iter().take(MAX_INTEL_IPS) {
            let ip: IpAddr = v.as_str().and_then(|s| s.parse().ok()).ok_or(FlowError::Config("intel_bad_ip"))?;
            ips.insert(ip);
        }
        let mut nets = Vec::new();
        for v in f.networks.iter().take(MAX_INTEL_NETS) {
            let n: IpNet = v.as_str().and_then(|s| s.parse().ok()).ok_or(FlowError::Config("intel_bad_network"))?;
            if n.addr() != n.network() {
                return Err(FlowError::Config("intel_host_bits_set"));
            }
            nets.push(n);
        }
        Ok(IntelLists { ips, nets, fetched_at: f.fetched_at.map(|v| v.to_string()) })
    }

    /// Which list `addr` is on, if any.
    pub fn listed(&self, addr: IpAddr) -> Option<&'static str> {
        if self.ips.contains(&addr) {
            return Some("c2_ip");
        }
        self.nets.iter().any(|n| n.contains(&addr)).then_some("drop_network")
    }

    /// The list's own fetch time as JSON text (a number or a string), when the file states one.
    pub fn fetched_at(&self) -> Option<&str> {
        self.fetched_at.as_deref()
    }

    /// Number of threat IPs.
    pub fn ip_count(&self) -> usize {
        self.ips.len()
    }

    /// Number of threat networks.
    pub fn net_count(&self) -> usize {
        self.nets.len()
    }
}

/// Source dispositions for finite-time flows presented to this detector since startup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct RuleFlowCounts {
    /// Inside-source flows that continued past the ordinary rules' source exclusions.
    pub reached_rules: u64,
    /// Sources outside all site networks, including any named gateway outside those networks.
    pub excluded_outside_site: u64,
    /// Named gateway sources inside a site network.
    pub excluded_named_gateway: u64,
}

/// Counters for a health file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectorHealth {
    /// Flows presented with finite detector time, including external and named-gateway sources excluded from rules.
    pub flows: u64,
    /// Present only if the service requested source dispositions at startup.
    pub rule_flow_counts: Option<RuleFlowCounts>,
    /// Alerts emitted.
    pub alerts: u64,
    /// Learned MACs.
    pub known_macs: usize,
    /// Learned admin paths.
    pub admin_paths: usize,
    /// Threat IPs loaded.
    pub intel_ips: usize,
    /// Threat networks loaded.
    pub intel_networks: usize,
    /// Threat list `fetched_at` as JSON text.
    pub intel_fetched_at: Option<String>,
    /// Flow counts per `src -> dst` network-name pair, busiest first. The pair map holds at most 256
    /// keys, and its keys are configured network names plus `internet`, so this is bounded.
    pub network_pairs: Vec<(String, u64)>,
    /// Entries evicted because a bound was reached.
    pub evictions: u64,
    /// Learned entries refused because a learning cap was reached.
    pub learn_refused: u64,
    /// True while admin-path learning is still running.
    pub learning_admin_paths: bool,
    /// True while new-device learning is still running (no new-device alert can fire yet).
    pub learning_new_devices: bool,
    /// False until the longest counting window (scan or upload) has passed since this detector was
    /// made: scan and upload counts are not persisted and restart with the process.
    pub windows_complete: bool,
    /// Alerts emitted since start, by alert type, sorted by type. Only types that fired appear.
    pub alerts_by_kind: Vec<(&'static str, u64)>,
    /// Sources with at least one flow to an external address whose byte count was unavailable inside
    /// the upload window. Their upload totals are lower bounds.
    pub upload_gap_sources: usize,
    /// Flows with an unavailable byte count seen since start (all sources, saturating).
    pub upload_gap_flows: u64,
    /// Sources whose missing-count evidence was evicted because a bound was reached. While this is
    /// non-zero, a source without evidence is not proven complete.
    pub upload_gap_evidence_dropped: u64,
    /// Flows whose bytes the upload rule scaled by a sampling rate above 1 (since start).
    pub sampled_flows: u64,
}

/// What the large-upload rule can say about one source's total, beyond the number itself.
///
/// The rule sums `bytes` of flows to external addresses. A flow whose byte count is
/// [`Counter::Unavailable`] adds nothing, so a source with missing counts can look like it uploaded
/// little. This records that, per source and within bounds, so a view can call the figure a lower
/// bound. It raises no alert and says nothing about flows the detector never saw.
#[derive(Clone, Debug, PartialEq)]
pub struct UploadEvidence {
    /// Bytes summed inside the upload window (saturating at `u64::MAX`).
    pub bytes_in_window: u64,
    /// Flows to external addresses with an unavailable byte count inside the window.
    pub unavailable_flows: u64,
    /// Detector time of the latest such flow still inside the window.
    pub last_unavailable_at: Option<f64>,
    /// Sources whose evidence was evicted (see [`DetectorHealth::upload_gap_evidence_dropped`]).
    pub gap_evidence_dropped: u64,
}

impl UploadEvidence {
    /// True when `bytes_in_window` may be below the real figure: counts were missing, or evidence
    /// about missing counts was dropped. When false the sum covers every flow the detector counted;
    /// it still is not proof that nothing else was uploaded.
    pub fn is_lower_bound(&self) -> bool {
        self.unavailable_flows > 0 || self.gap_evidence_dropped > 0
    }
}

struct Track<K> {
    last: f64,
    items: HashMap<K, f64>,
}

impl<K> Default for Track<K> {
    fn default() -> Self {
        Track { last: 0.0, items: HashMap::new() }
    }
}

/// Slots one ring holds: the window's [`UPLOAD_SLOTS`] plus the slot the window's start falls in.
const RING: usize = UPLOAD_SLOTS + 1;

/// Width of one slot, seconds: the upload window over [`UPLOAD_SLOTS`]. A window that is not a
/// positive finite number (only a library caller can set one) gets one-minute slots.
fn slot_width(window: f64) -> f64 {
    let w = window / UPLOAD_SLOTS as f64;
    if w.is_finite() && w > 0.0 { w } else { 60.0 }
}

/// The slot `t` falls in. The cast saturates; it never panics.
fn slot_of(t: f64, width: f64) -> i64 {
    (t / width).floor() as i64
}

/// Per-source counts in fixed time slots: `slots[i]` holds the count for slot `newest - i`.
///
/// Fixed size, so memory per source does not depend on how many flows it makes, and nothing is
/// merged: a slot leaves the window when the clock has moved [`RING`] slots past it. A count is
/// therefore counted for at least the whole window and at most one slot longer, never less.
///
/// Clocks: the detector time is the receive time, so flows are not late in it. If the clock steps
/// forward by more than the ring, the next add clears it (everything held is older than the window).
/// If it steps back, the next add re-anchors the ring at the new slot and keeps what it holds: those
/// counts age from the new clock, so nothing is dropped early and nothing is kept longer than one
/// window plus a slot after the step. Until such an add, a read at an earlier time counts the whole
/// ring.
struct SlotRing {
    newest: i64,
    last: f64,
    slots: Box<[u64; RING]>,
}

impl SlotRing {
    fn new(slot: i64, now: f64) -> Self {
        SlotRing { newest: slot, last: now, slots: Box::new([0; RING]) }
    }

    fn add(&mut self, slot: i64, now: f64, n: u64) {
        if slot > self.newest {
            let k = usize::try_from(slot.saturating_sub(self.newest)).unwrap_or(usize::MAX);
            if k >= RING {
                self.slots.fill(0);
            } else {
                self.slots.rotate_right(k);
                self.slots.iter_mut().take(k).for_each(|s| *s = 0);
            }
        }
        // Equal: same slot. Earlier: the clock stepped back; re-anchor, keep the counts (see above).
        self.newest = slot;
        self.last = now;
        if let Some(s) = self.slots.first_mut() {
            *s = s.saturating_add(n);
        }
    }

    /// Slots of the ring still inside the window at slot `slot`.
    fn live_slots(&self, slot: i64) -> usize {
        match usize::try_from(slot.saturating_sub(self.newest)) {
            Ok(age) => RING.saturating_sub(age),
            Err(_) => RING, // read before the newest slot: the clock stepped back, count everything
        }
    }

    fn sum(&self, slot: i64) -> u128 {
        self.slots.iter().take(self.live_slots(slot)).fold(0u128, |a, n| a.saturating_add(u128::from(*n)))
    }

    fn live(&self, slot: i64) -> bool {
        self.slots.iter().take(self.live_slots(slot)).any(|n| *n > 0)
    }
}

/// Bytes after scaling for one source, in slots, plus the largest sampling rate seen for it and the
/// time of its latest scaled flow (so the alert can say the figure is an estimate).
struct Uploads {
    ring: SlotRing,
    max_rate: u32,
    last_scaled_at: Option<f64>,
}

/// Fixed-size ring of recent inter-arrival intervals for periodic C2 beacon detection (zero
/// per-sample heap allocation).
const BEACON_RING_CAP: usize = 10;

#[derive(Clone, Copy, Debug)]
struct BeaconRing {
    last: f64,
    intervals: [f64; BEACON_RING_CAP],
    count: usize,
    head: usize,
}

impl BeaconRing {
    fn new(now: f64) -> Self {
        Self { last: now, intervals: [0.0; BEACON_RING_CAP], count: 0, head: 0 }
    }

    fn push(&mut self, now: f64, min_gap: f64, max_gap: f64) {
        let gap = now - self.last;
        self.last = now;
        if !(gap.is_finite() && gap >= min_gap && gap <= max_gap) {
            if gap > max_gap || gap < 0.0 {
                self.count = 0;
                self.head = 0;
            }
            return;
        }
        if let Some(slot) = self.intervals.get_mut(self.head) {
            *slot = gap;
        }
        self.head = (self.head + 1) % BEACON_RING_CAP;
        self.count = (self.count + 1).min(BEACON_RING_CAP);
    }

    /// True when at least `min_samples` recent gaps show tight periodicity (`stddev / mean <= max_cv`).
    fn is_periodic(&self, min_samples: usize, max_cv: f64) -> bool {
        let needed = min_samples.clamp(3, BEACON_RING_CAP);
        if self.count < needed {
            return false;
        }
        let n = self.count as f64;
        let sum: f64 = self.intervals.iter().take(self.count).copied().sum();
        let mean = sum / n;
        if !mean.is_finite() || mean <= 0.0 {
            return false;
        }
        let var: f64 = self.intervals.iter().take(self.count).map(|&x| (x - mean) * (x - mean)).sum::<f64>() / n;
        let cv = var.sqrt() / mean;
        cv.is_finite() && cv <= max_cv
    }
}

/// True for well-known public DNS-over-HTTPS / DNS-over-TLS resolver IPs (Cloudflare, Google,
/// Quad9, OpenDNS, AdGuard, NextDNS).
pub fn is_known_public_doh_dot_ip(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            matches!(
                o,
                [1, 1, 1, 1]
                    | [1, 0, 0, 1]
                    | [8, 8, 8, 8]
                    | [8, 8, 4, 4]
                    | [9, 9, 9, 9]
                    | [149, 112, 112, 112]
                    | [208, 67, 222, 222]
                    | [208, 67, 220, 220]
                    | [94, 140, 14, 14]
                    | [94, 140, 15, 15]
                    | [45, 90, 28, _]
                    | [45, 90, 30, _]
            )
        }
        IpAddr::V6(v6) => matches!(
            v6.segments(),
            [0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111 | 0x1001]
                | [0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888 | 0x8844]
                | [0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x00fe | 0x0009]
                | [0x2620, 0x0119, 0x0035 | 0x0053, 0, 0, 0, 0, 0x0035 | 0x0053]
                | [0x2a10, 0x50c0, 0, 0, 0, 0, 0, 0x0ad1 | 0x0ad2]
        ),
    }
}

/// Flows with an unavailable byte count for one source, in slots.
struct UploadGaps {
    ring: SlotRing,
}

impl UploadGaps {
    fn last(&self) -> f64 {
        self.ring.last
    }
}

/// Seconds between a mark and `now`, whichever way the clock stepped in between. The detector's time
/// is the wall clock: after a step back, marks made before it lie in the future, and a plain
/// `now - t` would keep them "recent" until the clock caught up again (an alert suppressed, or a
/// port counted, for as long as the clock had been ahead).
fn apart(now: f64, t: f64) -> f64 {
    (now - t).abs()
}

/// Remove `n` entries with the smallest `last` value.
fn evict_oldest<K: Clone + std::hash::Hash + Eq, V>(
    map: &mut HashMap<K, V>,
    n: usize,
    last: impl Fn(&V) -> f64,
) -> u64 {
    if n == 0 || map.is_empty() {
        return 0;
    }
    let mut keys: Vec<(f64, K)> = map.iter().map(|(k, v)| (last(v), k.clone())).collect();
    keys.sort_by(|a, b| a.0.total_cmp(&b.0));
    let mut removed = 0;
    for (_, k) in keys.into_iter().take(n) {
        if map.remove(&k).is_some() {
            removed += 1;
        }
    }
    removed
}

/// Entries to evict from a map that holds (or is about to hold) `len` entries of at most `cap`: an
/// eighth of the cap at once. Finding the oldest looks at every entry, so evicting only the entry
/// too many would cost a whole pass for each new key of a flood, at the sender's choosing.
fn eviction_batch(len: usize, cap: usize) -> usize {
    len.saturating_sub(cap).max(cap / 8)
}

/// Set the time of `k`, after making room for it when it is new to a full map. Room is made before
/// the insert, so that `k` itself is never what makes room: among equal times (a burst inside one
/// clock reading) which entry is the oldest is arbitrary. A `cap` of 0 still holds one entry.
fn insert_bounded<K: Clone + std::hash::Hash + Eq>(
    items: &mut HashMap<K, f64>,
    k: K,
    now: f64,
    cap: usize,
    window: f64,
    evictions: &mut u64,
) {
    if !items.contains_key(&k) && items.len() >= cap {
        items.retain(|_, t| apart(now, *t) <= window);
        if items.len() >= cap {
            *evictions += evict_oldest(items, eviction_batch(items.len() + 1, cap), |t| *t);
        }
    }
    items.insert(k, now);
}

type Mark = (&'static str, IpAddr, String);

/// The detector.
pub struct Detector {
    cfg: DetectorConfig,
    net_ids: Vec<(IpNet, usize)>,
    net_names: Vec<String>,
    untrusted: Vec<bool>,
    sensitive: Vec<bool>,
    servers: Vec<bool>,
    vpn: Option<usize>,
    created: f64,
    started: f64,
    device_started: f64,
    known_macs: HashSet<[u8; 6]>,
    admin_paths: HashSet<(IpAddr, IpAddr, u16)>,
    last_alert: HashMap<Mark, f64>,
    vertical: HashMap<(IpAddr, IpAddr), Track<u16>>,
    horizontal: HashMap<(IpAddr, u16), Track<IpAddr>>,
    uploads: HashMap<IpAddr, Uploads>,
    upload_gaps: HashMap<IpAddr, UploadGaps>,
    beacons: HashMap<(IpAddr, IpAddr, u16), BeaconRing>,
    upload_gap_flows: u64,
    upload_gap_dropped: u64,
    intel: IntelLists,
    intel_loaded: f64,
    flows: u64,
    rule_flow_counts: Option<RuleFlowCounts>,
    alerts: u64,
    alerts_by_kind: HashMap<&'static str, u64>,
    pairs: HashMap<(Option<usize>, Option<usize>), u64>,
    evictions: u64,
    learn_refused: u64,
    sampled_flows: u64,
}

impl Detector {
    /// Build a detector. `known_macs` are lowercase colon MACs (UniFi history); `state` restores
    /// learning from a snapshot; `now` seeds the learning clocks when there is no snapshot.
    pub fn new<'a>(
        cfg: DetectorConfig,
        known_macs: impl IntoIterator<Item = &'a str>,
        now: f64,
        state: Option<DetectorState>,
    ) -> Detector {
        let now = if now.is_finite() { now } else { 0.0 };
        let mut net_names: Vec<String> = Vec::new();
        let mut net_ids = Vec::new();
        for (net, name) in &cfg.networks {
            let id = match net_names.iter().position(|n| n == name) {
                Some(i) => i,
                None => {
                    net_names.push(name.clone());
                    net_names.len() - 1
                }
            };
            net_ids.push((*net, id));
        }
        let flag = |set: &HashSet<String>| net_names.iter().map(|n| set.contains(n)).collect::<Vec<bool>>();
        let untrusted = flag(&cfg.untrusted);
        let sensitive = flag(&cfg.sensitive_new_device);
        let servers = flag(&cfg.server_networks);
        let vpn = net_names.iter().position(|n| *n == cfg.vpn_network);
        let st = state.unwrap_or(DetectorState { started: now, device_started: now, ..Default::default() });
        let mut macs: HashSet<[u8; 6]> = st.known_macs.iter().filter_map(|m| parse_mac(m)).collect();
        macs.extend(known_macs.into_iter().filter_map(parse_mac));
        let admin_paths =
            st.admin_paths.iter().filter_map(|(s, d, p)| Some((s.parse().ok()?, d.parse().ok()?, *p))).collect();
        Detector {
            cfg,
            net_ids,
            net_names,
            untrusted,
            sensitive,
            servers,
            vpn,
            created: now,
            // A learning start ahead of `now` was saved while the clock was ahead. Kept, it would
            // hold learning open (and its alerts silent) until that time; learning starts now.
            started: if st.started.is_finite() { st.started.min(now) } else { now },
            device_started: if st.device_started.is_finite() { st.device_started.min(now) } else { now },
            known_macs: macs,
            admin_paths,
            last_alert: HashMap::new(),
            vertical: HashMap::new(),
            horizontal: HashMap::new(),
            uploads: HashMap::new(),
            upload_gaps: HashMap::new(),
            beacons: HashMap::new(),
            upload_gap_flows: 0,
            upload_gap_dropped: 0,
            intel: IntelLists::default(),
            intel_loaded: 0.0,
            flows: 0,
            rule_flow_counts: None,
            alerts: 0,
            alerts_by_kind: HashMap::new(),
            pairs: HashMap::new(),
            evictions: 0,
            learn_refused: 0,
            sampled_flows: 0,
        }
    }

    /// Override the new-device learning start (tests and operators that persist it separately).
    pub fn set_device_started(&mut self, t: f64) {
        if t.is_finite() {
            self.device_started = t;
        }
    }

    /// Install threat lists from JSON. On failure the previous lists stay and `false` is returned.
    /// `intel_loaded` is updated either way, as in Python, so a broken file is retried on the reload
    /// interval rather than on every flow.
    pub fn load_intel(&mut self, bytes: &[u8], now: f64) -> bool {
        self.intel_loaded = now;
        match IntelLists::from_json(bytes) {
            Ok(l) => {
                self.intel = l;
                true
            }
            Err(_) => false,
        }
    }

    /// Replace the threat lists with already-parsed ones; `now` is when they were loaded.
    pub fn set_intel(&mut self, lists: IntelLists, now: f64) {
        self.intel = lists;
        self.intel_loaded = now;
    }

    /// When the threat lists were last (re)loaded or attempted.
    pub fn intel_loaded_at(&self) -> f64 {
        self.intel_loaded
    }

    /// Learning state for persistence (sorted, capped).
    pub fn snapshot(&self) -> DetectorState {
        let mut macs: Vec<String> = self.known_macs.iter().map(format_mac).collect();
        macs.sort();
        macs.truncate(MAX_LEARNED);
        let mut paths: Vec<(String, String, u16)> =
            self.admin_paths.iter().map(|(s, d, p)| (s.to_string(), d.to_string(), *p)).collect();
        paths.sort();
        paths.truncate(MAX_LEARNED);
        DetectorState {
            started: self.started,
            device_started: self.device_started,
            known_macs: macs,
            admin_paths: paths,
        }
    }

    /// Select the health projection when assembling a new detector, before its first observation.
    pub(crate) fn with_rule_flow_counts(mut self, enabled: bool) -> Self {
        self.rule_flow_counts = enabled.then(RuleFlowCounts::default);
        self
    }

    /// Health counters.
    pub fn health(&self, now: f64) -> DetectorHealth {
        let name = |i: Option<usize>| match i {
            Some(i) => self.net_names.get(i).cloned().unwrap_or_default(),
            None => "internet".to_owned(),
        };
        let mut pairs: Vec<(String, u64)> =
            self.pairs.iter().map(|((a, b), n)| (format!("{} -> {}", name(*a), name(*b)), *n)).collect();
        pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        DetectorHealth {
            flows: self.flows,
            rule_flow_counts: self.rule_flow_counts,
            alerts: self.alerts,
            known_macs: self.known_macs.len(),
            admin_paths: self.admin_paths.len(),
            intel_ips: self.intel.ip_count(),
            intel_networks: self.intel.net_count(),
            intel_fetched_at: self.intel.fetched_at.clone(),
            network_pairs: pairs,
            evictions: self.evictions,
            learn_refused: self.learn_refused,
            learning_admin_paths: now - self.started < self.cfg.learn_seconds,
            learning_new_devices: now - self.device_started < self.cfg.device_learn_seconds,
            windows_complete: now - self.created >= self.cfg.window.max(self.cfg.upload_window),
            alerts_by_kind: {
                let mut kinds: Vec<(&'static str, u64)> = self.alerts_by_kind.iter().map(|(k, n)| (*k, *n)).collect();
                kinds.sort_unstable();
                kinds
            },
            upload_gap_sources: self.upload_gaps.values().filter(|g| self.gap_flows(g, now) > 0).count(),
            upload_gap_flows: self.upload_gap_flows,
            upload_gap_evidence_dropped: self.upload_gap_dropped,
            sampled_flows: self.sampled_flows,
        }
    }

    fn gap_flows(&self, g: &UploadGaps, now: f64) -> u64 {
        let slot = slot_of(now, slot_width(self.cfg.upload_window));
        u64::try_from(g.ring.sum(slot)).unwrap_or(u64::MAX)
    }

    /// What the upload figure for `src` can and cannot claim at detector time `now`. The sum is
    /// recomputed over the window's slots, so it does not keep counting bytes that have aged out
    /// (resolution: one slot, a sixtieth of the window; see [`UPLOAD_SLOTS`]).
    pub fn upload_evidence(&self, src: IpAddr, now: f64) -> UploadEvidence {
        let slot = slot_of(now, slot_width(self.cfg.upload_window));
        let bytes = self.uploads.get(&src).map_or(0u128, |u| u.ring.sum(slot));
        let (flows, last) = self.upload_gaps.get(&src).map_or((0, None), |g| {
            let flows = self.gap_flows(g, now);
            // The latest such flow, while any of them is still counted.
            (flows, (flows > 0).then_some(g.last()))
        });
        UploadEvidence {
            bytes_in_window: u64::try_from(bytes).unwrap_or(u64::MAX),
            unavailable_flows: flows,
            last_unavailable_at: last,
            gap_evidence_dropped: self.upload_gap_dropped,
        }
    }

    /// Sources whose upload figure is currently a lower bound because counts were missing, most
    /// missing flows first (at most [`MAX_GAP_LISTED`]).
    pub fn upload_gaps(&self, now: f64) -> Vec<(IpAddr, UploadEvidence)> {
        let mut rows: Vec<(IpAddr, UploadEvidence)> = self
            .upload_gaps
            .keys()
            .map(|ip| (*ip, self.upload_evidence(*ip, now)))
            .filter(|(_, e)| e.unavailable_flows > 0)
            .collect();
        rows.sort_by(|a, b| b.1.unavailable_flows.cmp(&a.1.unavailable_flows).then_with(|| a.0.cmp(&b.0)));
        rows.truncate(MAX_GAP_LISTED);
        rows
    }

    /// Entries currently held in the scan, upload and suppression maps (for bound checks).
    pub fn tracked(&self) -> (usize, usize, usize, usize) {
        (self.vertical.len(), self.horizontal.len(), self.uploads.len(), self.last_alert.len())
    }

    fn network(&self, ip: IpAddr) -> Option<usize> {
        self.net_ids.iter().find(|(n, _)| n.contains(&ip)).map(|(_, id)| *id)
    }

    fn net_name(&self, id: Option<usize>) -> String {
        id.and_then(|i| self.net_names.get(i)).cloned().unwrap_or_else(|| "external".to_owned())
    }

    /// Only an address the site names is a gateway. (The older detector took every internal IPv4
    /// address ending in `.1`, which left any host on such an address unwatched.)
    fn is_gateway(&self, ip: IpAddr) -> bool {
        self.cfg.gateways.contains(&ip)
    }

    fn flag(v: &[bool], id: Option<usize>) -> bool {
        id.and_then(|i| v.get(i)).copied().unwrap_or(false)
    }

    #[allow(clippy::too_many_arguments)]
    fn emit(
        &mut self,
        now: f64,
        kind: &'static str,
        src: IpAddr,
        key: String,
        out: &mut Vec<Alert>,
        fill: impl FnOnce(&mut Alert),
    ) {
        let mark: Mark = (kind, src, key);
        let rate = self.cfg.rate_seconds;
        if let Some(t) = self.last_alert.get(&mark)
            && apart(now, *t) < rate
        {
            return;
        }
        insert_bounded(&mut self.last_alert, mark, now, self.cfg.max_tracked, rate, &mut self.evictions);
        self.alerts += 1;
        *self.alerts_by_kind.entry(kind).or_insert(0) += 1;
        let mut a = Alert {
            bytes: None,
            bytes_last_hour: None,
            defense_flow_type: kind,
            direction: None,
            distinct_hosts: None,
            distinct_ports: None,
            dst_network: None,
            dstip: None,
            dstport: None,
            in_if: None,
            list: None,
            mac: None,
            observed_at: (now * 1000.0).round() / 1000.0,
            out_if: None,
            packets: None,
            proto: None,
            proto_num: None,
            sampling_rate: None,
            src_network: self.net_name(self.network(src)),
            srcip: src.to_string(),
            srcport: None,
            tcp_flags: None,
        };
        fill(&mut a);
        out.push(a);
    }

    /// Run the same rules and suppression as the detector projection, then enrich only emitted
    /// alerts. The extra fields never enter detector state or affect rule decisions.
    pub fn observe_record(&mut self, rec: &FlowRecord, now: f64) -> Vec<FlowAlert> {
        let mut alerts = self.observe_with_counter(&DetectorFlow::from(rec), rec.byte_count, now);
        for alert in &mut alerts {
            alert.attach_record(rec);
        }
        alerts
    }

    /// Evaluate one flow at detector time `now`. The flow's byte count is taken as available; use
    /// [`Detector::observe_with_counter`] when the source can say it was missing.
    pub fn observe(&mut self, flow: &DetectorFlow, now: f64) -> Vec<Alert> {
        self.observe_inner(flow, true, now)
    }

    /// Like [`Detector::observe`], but `bytes` says where the byte count came from. An unavailable
    /// count adds nothing to the upload total (as before) and is recorded as per-source evidence
    /// that the total is a lower bound (see [`Detector::upload_evidence`]). It raises no alert.
    pub fn observe_with_counter(&mut self, flow: &DetectorFlow, bytes: Counter, now: f64) -> Vec<Alert> {
        self.observe_inner(flow, bytes.is_available(), now)
    }

    fn observe_inner(&mut self, flow: &DetectorFlow, bytes_available: bool, now: f64) -> Vec<Alert> {
        let mut out = Vec::new();
        if !now.is_finite() {
            return out;
        }
        // A start ahead of `now` was read from a clock that has since been set back. Kept, it would
        // hold learning open (and its alerts silent) until the clock reached it again.
        self.created = self.created.min(now);
        self.started = self.started.min(now);
        self.device_started = self.device_started.min(now);
        let (src, dst) = (flow.src, flow.dst);
        // Count presentation and the network pair before the source exclusions below.
        self.flows += 1;
        let src_net = self.network(src);
        let dst_net = self.network(dst);
        let pair = (src_net, dst_net);
        if self.pairs.len() < 256 || self.pairs.contains_key(&pair) {
            *self.pairs.entry(pair).or_insert(0) += 1;
        }
        if src_net.is_none() {
            if let Some(counts) = &mut self.rule_flow_counts {
                counts.excluded_outside_site += 1;
            }
            return out;
        }
        if self.is_gateway(src) {
            if let Some(counts) = &mut self.rule_flow_counts {
                counts.excluded_named_gateway += 1;
            }
            return out;
        }
        if let Some(counts) = &mut self.rule_flow_counts {
            counts.reached_rules += 1;
        }
        let dport = flow.dst_port;
        let size = flow.bytes;
        let mac = flow.src_mac;
        let admin_src = self.cfg.admins.contains(&src);

        // New device: first traffic from a MAC outside UniFi history and the learning set.
        // No gateway prefix configured leaves no device out. (An empty prefix is a prefix of every
        // address: without this check an install that names no gateway would never learn or report
        // a device, and say nothing about it.)
        let gateway = !self.cfg.gateway_mac_prefix.is_empty() && mac.starts_with(&self.cfg.gateway_mac_prefix);
        if mac != [0u8; 6] && !gateway && !self.known_macs.contains(&mac) {
            if self.known_macs.len() < MAX_LEARNED {
                self.known_macs.insert(mac);
            } else {
                self.learn_refused += 1;
            }
            if now - self.device_started >= self.cfg.device_learn_seconds {
                let kind = if Self::flag(&self.sensitive, src_net) { "new_device_sensitive" } else { "new_device" };
                let m = format_mac(&mac);
                self.emit(now, kind, src, m.clone(), &mut out, |a| a.mac = Some(m));
            }
        }

        let tcp_udp = matches!(flow.proto, FlowProto::Tcp | FlowProto::Udp);
        if dst_net.is_some() && tcp_udp && dport != 0 {
            let dst_name = self.net_name(dst_net);
            let window = self.cfg.window;
            let cap = self.cfg.max_tracked;
            if !self.vertical.contains_key(&(src, dst)) && self.vertical.len() >= cap {
                make_room(&mut self.vertical, now, window, &mut self.evictions);
            }
            let v = self.vertical.entry((src, dst)).or_default();
            v.last = now;
            insert_bounded(&mut v.items, dport, now, MAX_INNER, window, &mut self.evictions);
            let recent_ports = v.items.values().filter(|t| apart(now, **t) <= window).count();
            if !self.horizontal.contains_key(&(src, dport)) && self.horizontal.len() >= cap {
                make_room(&mut self.horizontal, now, window, &mut self.evictions);
            }
            let h = self.horizontal.entry((src, dport)).or_default();
            h.last = now;
            insert_bounded(&mut h.items, dst, now, MAX_INNER, window, &mut self.evictions);
            let recent_hosts = h.items.values().filter(|t| apart(now, **t) <= window).count();

            if recent_ports >= self.cfg.vertical_ports {
                let kind = if admin_src { "admin_sweep" } else { "vertical_scan" };
                let (d, n) = (dst.to_string(), dst_name.clone());
                self.emit(now, kind, src, dst.to_string(), &mut out, |a| {
                    a.dstip = Some(d);
                    a.dst_network = Some(n);
                    a.distinct_ports = Some(recent_ports);
                });
            }
            if recent_hosts >= self.cfg.horizontal_hosts {
                let kind = if admin_src { "admin_sweep" } else { "horizontal_scan" };
                self.emit(now, kind, src, dport.to_string(), &mut out, |a| {
                    a.dstport = Some(dport);
                    a.distinct_hosts = Some(recent_hosts);
                });
            }
            // Admin / file-sharing ports across networks.
            if self.cfg.admin_ports.contains(&dport) && src_net != dst_net && !admin_src {
                let key = format!("{dst}:{dport}");
                if Self::flag(&self.untrusted, src_net) || (self.vpn.is_some() && src_net == self.vpn) {
                    let (d, n) = (dst.to_string(), dst_name);
                    self.emit(now, "untrusted_admin_attempt", src, key, &mut out, |a| {
                        a.dstip = Some(d);
                        a.dst_network = Some(n);
                        a.dstport = Some(dport);
                    });
                } else {
                    let path = (src, dst, dport);
                    if !self.admin_paths.contains(&path) {
                        if self.admin_paths.len() < MAX_LEARNED {
                            self.admin_paths.insert(path);
                        } else {
                            self.learn_refused += 1;
                        }
                        if now - self.started >= self.cfg.learn_seconds {
                            let (d, n) = (dst.to_string(), dst_name);
                            self.emit(now, "new_admin_path", src, key, &mut out, |a| {
                                a.dstip = Some(d);
                                a.dst_network = Some(n);
                                a.dstport = Some(dport);
                            });
                        }
                    }
                }
            }
        } else if dst_net.is_none() {
            if let Some(list) = self.intel.listed(dst) {
                let d = dst.to_string();
                self.emit(now, "threat_intel_contact", src, dst.to_string(), &mut out, |a| {
                    a.dstip = Some(d);
                    a.dstport = Some(dport);
                    a.list = Some(list);
                });
            }
            let tcp = flow.proto == FlowProto::Tcp;
            if tcp && self.cfg.botnet_ports.contains(&dport) && Self::flag(&self.untrusted, src_net) {
                let d = dst.to_string();
                self.emit(now, "untrusted_outbound_port", src, dport.to_string(), &mut out, |a| {
                    a.dstip = Some(d);
                    a.dstport = Some(dport);
                });
            } else if tcp && self.cfg.suspicious_ports.contains(&dport) && !Self::flag(&self.servers, src_net) {
                let d = dst.to_string();
                self.emit(now, "suspicious_outbound_port", src, dport.to_string(), &mut out, |a| {
                    a.dstip = Some(d);
                    a.dstport = Some(dport);
                });
            }
            if self.cfg.detect_doh_dot_bypass && tcp_udp && !self.cfg.dns_servers.contains(&src) {
                if dport == 853 || (dport == 443 && is_known_public_doh_dot_ip(dst)) {
                    let d = dst.to_string();
                    self.emit(now, "doh_dot_bypass", src, format!("{dst}:{dport}"), &mut out, |a| {
                        a.dstip = Some(d);
                        a.dstport = Some(dport);
                    });
                } else if dport == 53 && !self.cfg.dns_servers.is_empty() {
                    let d = dst.to_string();
                    self.emit(now, "rogue_dns_bypass", src, format!("{dst}:53"), &mut out, |a| {
                        a.dstip = Some(d);
                        a.dstport = Some(53);
                    });
                }
            }
            if self.cfg.detect_c2_beaconing
                && tcp_udp
                && dport != 0
                && dport != 53
                && dport != 123
                && !self.cfg.dns_servers.contains(&src)
            {
                self.record_beacon(src, dst, dport, now, &mut out);
            }
            if !bytes_available {
                self.record_upload_gap(src, now);
            }
            if size == 0 {
                return out;
            }
            self.record_upload(src, now, size, flow.sampling_rate.max(1), &mut out);
        }
        out
    }

    /// Note that one flow from `src` to an external address had no byte count. Bounded like every
    /// other map: counts per source sit in a fixed ring of slots, sources evict oldest first and the
    /// loss is counted.
    fn record_upload_gap(&mut self, src: IpAddr, now: f64) {
        self.upload_gap_flows = self.upload_gap_flows.saturating_add(1);
        let window = self.cfg.upload_window;
        let cap = self.cfg.max_tracked;
        if !self.upload_gaps.contains_key(&src) && self.upload_gaps.len() >= cap {
            let slot = slot_of(now, slot_width(window));
            self.upload_gaps.retain(|_, g| g.ring.live(slot));
            if self.upload_gaps.len() >= cap {
                let n = eviction_batch(self.upload_gaps.len() + 1, cap);
                let n = evict_oldest(&mut self.upload_gaps, n, UploadGaps::last);
                self.evictions += n;
                self.upload_gap_dropped = self.upload_gap_dropped.saturating_add(n);
            }
        }
        let slot = slot_of(now, slot_width(window));
        self.upload_gaps
            .entry(src)
            .or_insert_with(|| UploadGaps { ring: SlotRing::new(slot, now) })
            .ring
            .add(slot, now, 1);
    }

    /// Add `size` bytes, scaled by `rate` (review F8: a 1-in-N exporter shows about 1/N of the bytes).
    fn record_upload(&mut self, src: IpAddr, now: f64, size: u64, rate: u32, out: &mut Vec<Alert>) {
        if rate > 1 {
            self.sampled_flows = self.sampled_flows.saturating_add(1);
        }
        let scaled = u128::from(size).saturating_mul(u128::from(rate));
        let window = self.cfg.upload_window;
        let width = slot_width(window);
        let slot = slot_of(now, width);
        let cap = self.cfg.max_tracked;
        if !self.uploads.contains_key(&src) && self.uploads.len() >= cap {
            self.uploads.retain(|_, u| u.ring.live(slot));
            if self.uploads.len() >= cap {
                let extra = (self.uploads.len() + 1 - cap).max(cap / 8);
                self.evictions += evict_smallest_uploads(&mut self.uploads, slot, extra);
            }
        }
        let u = self.uploads.entry(src).or_insert_with(|| Uploads {
            ring: SlotRing::new(slot, now),
            max_rate: 0,
            last_scaled_at: None,
        });
        // A slot holds a u64; a sum past u64::MAX saturates, which the alert's u64 figure does anyway.
        u.ring.add(slot, now, u64::try_from(scaled).unwrap_or(u64::MAX));
        if rate > 1 {
            u.max_rate = u.max_rate.max(rate);
            u.last_scaled_at = Some(now);
        }
        let total = u.ring.sum(slot);
        // The largest rate seen for this source, while a scaled flow may still be counted (the window
        // plus one slot, the ring's resolution).
        let scaled_rate =
            u.last_scaled_at.filter(|t| now - *t <= window + width).map(|_| u.max_rate).filter(|r| *r > 1);
        if total > u128::from(self.cfg.upload_bytes) {
            let total = u64::try_from(total).unwrap_or(u64::MAX);
            self.emit(now, "large_upload", src, "hour".to_owned(), out, |a| {
                a.bytes_last_hour = Some(total);
                a.sampling_rate = scaled_rate;
            });
        }
    }

    fn record_beacon(&mut self, src: IpAddr, dst: IpAddr, dport: u16, now: f64, out: &mut Vec<Alert>) {
        let key = (src, dst, dport);
        let cap = self.cfg.max_tracked;
        let max_gap = self.cfg.beacon_max_interval_secs.max(1.0);
        if !self.beacons.contains_key(&key) && self.beacons.len() >= cap {
            self.beacons.retain(|_, b| apart(now, b.last) <= max_gap * 2.0);
            if self.beacons.len() >= cap {
                let n = eviction_batch(self.beacons.len() + 1, cap);
                self.evictions += evict_oldest(&mut self.beacons, n, |b| b.last);
            }
        }
        let min_gap = self.cfg.beacon_min_interval_secs;
        let min_samples = self.cfg.beacon_min_samples;
        let max_cv = self.cfg.beacon_max_cv;
        let triggered = match self.beacons.get_mut(&key) {
            Some(ring) => {
                ring.push(now, min_gap, max_gap);
                ring.is_periodic(min_samples, max_cv)
            }
            None => {
                self.beacons.insert(key, BeaconRing::new(now));
                false
            }
        };
        if triggered {
            let d = dst.to_string();
            self.emit(now, "c2_beaconing", src, format!("{dst}:{dport}"), out, |a| {
                a.dstip = Some(d);
                a.dstport = Some(dport);
            });
        }
    }
}

/// Remove the `n` upload sources with the smallest total still in the window (oldest first on a
/// tie). A full table gives up the counts least likely to reach the threshold, so a flood of new
/// sources cannot push out a large upload that is still being counted. Called with an eighth of the
/// table, so the sort is paid once per that many new sources.
fn evict_smallest_uploads(map: &mut HashMap<IpAddr, Uploads>, slot: i64, n: usize) -> u64 {
    let mut keys: Vec<(u128, f64, IpAddr)> = map.iter().map(|(k, u)| (u.ring.sum(slot), u.ring.last, *k)).collect();
    keys.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.total_cmp(&b.1)).then_with(|| a.2.cmp(&b.2)));
    let mut removed = 0;
    for (_, _, k) in keys.into_iter().take(n) {
        if map.remove(&k).is_some() {
            removed += 1;
        }
    }
    removed
}

/// Free space in a scan map keyed by `(source, …)`: drop everything stale first. If the map is still
/// full, the source holding the most entries gives up the oldest eighth of its own entries, so a
/// noisy source pays for its own noise and cannot flush another source's partial count (review F13).
/// When no source holds more than [`SHARE_FLOOR`] entries (many sources, one entry each), the oldest
/// eighth of the whole map goes, as before. Work is bounded by the map's cap.
fn make_room<K2: Clone + std::hash::Hash + Eq, T>(
    map: &mut HashMap<(IpAddr, K2), Track<T>>,
    now: f64,
    window: f64,
    evictions: &mut u64,
) {
    let cap = map.len();
    map.retain(|_, t| apart(now, t.last) <= window);
    if map.len() < cap {
        return;
    }
    let mut held: HashMap<IpAddr, usize> = HashMap::new();
    for (src, _) in map.keys() {
        *held.entry(*src).or_insert(0) += 1;
    }
    let top = held.into_iter().max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)));
    match top {
        Some((src, n)) if n > SHARE_FLOOR => {
            let mut own: Vec<(f64, (IpAddr, K2))> =
                map.iter().filter(|(k, _)| k.0 == src).map(|(k, t)| (t.last, k.clone())).collect();
            own.sort_by(|a, b| a.0.total_cmp(&b.0));
            for (_, k) in own.into_iter().take((n / 8).max(1)) {
                if map.remove(&k).is_some() {
                    *evictions += 1;
                }
            }
        }
        _ => *evictions += evict_oldest(map, (cap / 8).max(1), |t| t.last),
    }
}

/// Below this many entries a source is not singled out by [`make_room`].
const SHARE_FLOOR: usize = 8;

#[cfg(test)]
mod tests {
    use super::*;

    const T0: f64 = 1_793_580_000.0;

    fn flow(src: &str, dst: &str, dport: u16, size: u64, mac: &str, proto: FlowProto) -> DetectorFlow {
        DetectorFlow {
            src: src.parse().unwrap(),
            dst: dst.parse().unwrap(),
            dst_port: dport,
            bytes: size,
            proto,
            src_mac: parse_mac(mac).unwrap(),
            sampling_rate: 1,
        }
    }

    fn f(src: &str, dst: &str, dport: u16) -> DetectorFlow {
        flow(src, dst, dport, 100, "aa:bb:cc:00:00:01", FlowProto::Tcp)
    }

    fn det() -> Detector {
        let cfg = crate::site::testing::detector_config();
        let mut d = Detector::new(cfg.clone(), ["aa:bb:cc:00:00:01"], T0 - cfg.learn_seconds - 10.0, None);
        d.set_device_started(T0 - cfg.device_learn_seconds - 10.0);
        d
    }

    fn kinds(d: &mut Detector, flows: &[DetectorFlow], start: f64, step: f64) -> (Vec<&'static str>, Vec<Alert>) {
        let mut out = Vec::new();
        for (i, fl) in flows.iter().enumerate() {
            out.extend(d.observe(fl, start + i as f64 * step));
        }
        (out.iter().map(|a| a.defense_flow_type).collect(), out)
    }

    /// Ported from test_flow_watch.py::FlowTests.test_vertical_scan_alerts_once
    #[test]
    fn test_vertical_scan_alerts_once() {
        let mut d = det();
        let flows: Vec<_> = (1..200).map(|p| f("192.0.2.178", "198.51.100.11", p)).collect();
        let (k, out) = kinds(&mut d, &flows, T0, 0.1);
        assert_eq!(k.iter().filter(|x| **x == "vertical_scan").count(), 1);
        let i = k.iter().position(|x| *x == "vertical_scan").unwrap();
        assert_eq!(out[i].srcip, "192.0.2.178");
        assert_eq!(out[i].distinct_ports, Some(40), "fires exactly at the threshold");
    }

    /// Ported from test_flow_watch.py::FlowTests.test_horizontal_scan_and_admin_sweep
    #[test]
    fn test_horizontal_scan_and_admin_sweep() {
        let mut d = det();
        let flows: Vec<_> = (2..40).map(|i| f("198.51.100.30", &format!("203.0.113.{i}"), 80)).collect();
        let (k, _) = kinds(&mut d, &flows, T0, 0.1);
        assert!(k.contains(&"horizontal_scan"));
        let mut d = det();
        let flows: Vec<_> = (2..40).map(|i| f("192.0.2.10", &format!("198.51.100.{i}"), 22)).collect();
        let (k, _) = kinds(&mut d, &flows, T0, 0.1);
        assert!(k.contains(&"admin_sweep"));
        assert!(!k.contains(&"horizontal_scan"));
    }

    /// Ported from test_flow_watch.py::FlowTests.test_untrusted_device_admin_port
    #[test]
    fn test_untrusted_device_admin_port() {
        let mut d = det();
        let (k, out) =
            kinds(&mut d, &[f("192.0.2.148", "198.51.100.11", 22), f("192.0.2.148", "198.51.100.11", 22)], T0, 0.1);
        assert_eq!(k, vec!["untrusted_admin_attempt"]); // rate limited
        assert_eq!(out[0].dstport, Some(22));
        assert_eq!(out[0].src_network, "IoT");
        assert_eq!(out[0].dst_network.as_deref(), Some("Servers"));
    }

    /// Ported from test_flow_watch.py::FlowTests.test_admin_paths_learned_then_new_path_alerts
    #[test]
    fn test_admin_paths_learned_then_new_path_alerts() {
        let cfg = crate::site::testing::detector_config();
        let mut d = Detector::new(cfg.clone(), ["aa:bb:cc:00:00:01"], T0, None);
        d.set_device_started(T0 - 99_999.0);
        let (k, _) = kinds(&mut d, &[f("198.51.100.84", "203.0.113.22", 445)], T0, 0.1);
        assert!(k.is_empty(), "learning");
        let later = T0 + cfg.learn_seconds + 5.0;
        let (k, _) = kinds(&mut d, &[f("198.51.100.84", "203.0.113.22", 445)], later, 0.1);
        assert!(k.is_empty(), "learned path");
        let (k, _) = kinds(&mut d, &[f("198.51.100.84", "192.0.2.245", 22)], later + 1.0, 0.1);
        assert_eq!(k, vec!["new_admin_path"]);
    }

    /// Ported from test_flow_watch.py::FlowTests.test_admin_workstations_and_same_network_are_quiet
    #[test]
    fn test_admin_workstations_and_same_network_are_quiet() {
        let mut d = det();
        let (k, _) =
            kinds(&mut d, &[f("192.0.2.10", "198.51.100.11", 8006), f("198.51.100.11", "198.51.100.13", 22)], T0, 0.1);
        assert!(k.is_empty());
    }

    /// Ported from test_flow_watch.py::FlowTests.test_large_upload
    #[test]
    fn test_large_upload() {
        let mut d = det();
        let chunk = 512 * 1024 * 1024;
        let flows: Vec<_> =
            (0..8).map(|_| flow("192.0.2.50", "8.8.8.8", 443, chunk, "aa:bb:cc:00:00:01", FlowProto::Tcp)).collect();
        let (k, out) = kinds(&mut d, &flows, T0, 0.1);
        assert_eq!(k, vec!["large_upload"]);
        assert!(out[0].bytes_last_hour.unwrap() > crate::site::testing::detector_config().upload_bytes);
    }

    /// Exact boundary: strictly greater than 3 GiB alerts; exactly 3 GiB does not.
    #[test]
    fn test_upload_threshold_is_strictly_greater() {
        let mut d = det();
        let gib3 = 3 * 1024 * 1024 * 1024;
        let (k, _) =
            kinds(&mut d, &[flow("192.0.2.50", "8.8.8.8", 443, gib3, "aa:bb:cc:00:00:01", FlowProto::Tcp)], T0, 0.1);
        assert!(k.is_empty());
        let (k, _) =
            kinds(&mut d, &[flow("192.0.2.50", "8.8.8.8", 443, 1, "aa:bb:cc:00:00:01", FlowProto::Tcp)], T0 + 1.0, 0.1);
        assert_eq!(k, vec!["large_upload"]);
        // outside the hour window the old bytes no longer count: they leave within one slot (a
        // sixtieth of the window) after the window, never before it
        let mut d = det();
        d.observe(&flow("192.0.2.50", "8.8.8.8", 443, gib3, "aa:bb:cc:00:00:01", FlowProto::Tcp), T0);
        let a =
            d.observe(&flow("192.0.2.50", "8.8.8.8", 443, 1, "aa:bb:cc:00:00:01", FlowProto::Tcp), T0 + 3600.0 + 60.0);
        assert!(a.is_empty());
        // at exactly the window edge the old entry is still retained (`>` comparison)
        let mut d = det();
        d.observe(&flow("192.0.2.50", "8.8.8.8", 443, gib3, "aa:bb:cc:00:00:01", FlowProto::Tcp), T0);
        let a = d.observe(&flow("192.0.2.50", "8.8.8.8", 443, 1, "aa:bb:cc:00:00:01", FlowProto::Tcp), T0 + 3600.0);
        assert_eq!(a.len(), 1);
    }

    /// Ported from test_flow_watch.py::FlowTests.test_new_device_after_learning_and_sensitive_network
    #[test]
    fn test_new_device_after_learning_and_sensitive_network() {
        let mut d = det();
        let m1 = "de:ad:be:ef:00:01";
        let (k, out) = kinds(&mut d, &[flow("192.0.2.77", "1.1.1.1", 443, 100, m1, FlowProto::Tcp)], T0, 0.1);
        assert_eq!(k, vec!["new_device"]);
        assert_eq!(out[0].mac.as_deref(), Some(m1));
        let (k, _) = kinds(
            &mut d,
            &[flow("198.51.100.100", "1.1.1.1", 443, 100, "de:ad:be:ef:00:02", FlowProto::Tcp)],
            T0 + 10.0,
            0.1,
        );
        assert_eq!(k, vec!["new_device_sensitive"]);
        let (k, _) = kinds(&mut d, &[flow("192.0.2.77", "1.1.1.1", 443, 100, m1, FlowProto::Tcp)], T0 + 20.0, 0.1);
        assert!(k.is_empty(), "now known");
    }

    /// Ported from test_flow_watch.py::FlowTests.test_new_devices_during_learning_are_absorbed
    #[test]
    fn test_new_devices_during_learning_are_absorbed() {
        let mut d = Detector::new(crate::site::testing::detector_config(), [], T0, None);
        let (k, _) =
            kinds(&mut d, &[flow("192.0.2.77", "1.1.1.1", 443, 100, "de:ad:be:ef:00:09", FlowProto::Tcp)], T0, 0.1);
        assert!(k.is_empty());
        assert!(d.snapshot().known_macs.contains(&"de:ad:be:ef:00:09".to_owned()));
    }

    /// Not in the older detector: with no gateway prefix configured, no device is left out. An empty
    /// prefix is a prefix of every address, and such an install used to learn and report nothing.
    #[test]
    fn a_site_without_a_gateway_prefix_still_reports_and_learns_devices() {
        let mut cfg = crate::site::testing::detector_config();
        cfg.gateway_mac_prefix = Vec::new();
        let mut d = Detector::new(cfg.clone(), ["aa:bb:cc:00:00:01"], T0 - cfg.learn_seconds - 10.0, None);
        d.set_device_started(T0 - cfg.device_learn_seconds - 10.0);
        let m = "de:ad:be:ef:00:03";
        let (k, out) = kinds(&mut d, &[flow("192.0.2.77", "1.1.1.1", 443, 100, m, FlowProto::Tcp)], T0, 0.1);
        assert_eq!(k, vec!["new_device"]);
        assert_eq!(out[0].mac.as_deref(), Some(m));
        assert!(d.snapshot().known_macs.contains(&m.to_owned()));
        let (k, _) = kinds(&mut d, &[flow("192.0.2.77", "1.1.1.1", 443, 100, m, FlowProto::Tcp)], T0 + 20.0, 0.1);
        assert!(k.is_empty(), "now known");
        // a device already known from the controller's list stays unreported
        let (k, _) = kinds(
            &mut d,
            &[flow("192.0.2.78", "1.1.1.1", 443, 100, "aa:bb:cc:00:00:01", FlowProto::Tcp)],
            T0 + 30.0,
            0.1,
        );
        assert!(k.is_empty(), "known from the list");
    }

    /// Ported from test_flow_watch.py::FlowTests.test_gateway_external_and_malformed_ignored
    #[test]
    fn test_gateway_external_and_malformed_ignored() {
        let mut d = det();
        assert!(
            d.observe(&flow("192.0.2.1", "198.51.100.11", 22, 100, "02:00:5e:00:53:c8", FlowProto::Tcp), T0).is_empty()
        );
        assert!(d.observe(&f("104.18.32.47", "192.0.2.10", 443), T0).is_empty());
        // gateway exclusion is by the site's exact list, not by the last octet or a string suffix
        let a = d.observe(&f("192.0.2.139", "198.51.100.11", 22), T0);
        assert_eq!(a.len(), 1);
        // malformed lines never reach observe: they are refused by the typed parser
        for bad in [
            &b"{\"src_addr\":null}"[..],
            b"not json",
            b"[1]",
            br#"{"src_addr":"192.0.2.130","dst_addr":"198.51.100.11","dst_port":"x"}"#,
        ] {
            assert!(DetectorFlow::parse_json_line(bad).is_none());
        }
    }

    /// Review F3: an address ending in `.1` is not a gateway unless the site names it. A scan from such
    /// an address inside a configured network must alert.
    #[test]
    fn a_dot_one_address_the_site_does_not_name_is_evaluated() {
        let mut d = det();
        let flows: Vec<_> = (1..60).map(|p| f("198.51.100.1", "192.0.2.20", p)).collect();
        let (k, _) = kinds(&mut d, &flows, T0, 0.1);
        assert!(k.contains(&"vertical_scan"), "{k:?}");
        // With no gateway named at all, the example site's own gateway address is evaluated too.
        let mut cfg = crate::site::testing::detector_config();
        cfg.gateways.clear();
        let mut d = Detector::new(cfg.clone(), ["aa:bb:cc:00:00:01"], T0 - cfg.learn_seconds - 10.0, None);
        let flows: Vec<_> = (1..60).map(|p| f("192.0.2.1", "198.51.100.20", p)).collect();
        let (k, _) = kinds(&mut d, &flows, T0, 0.1);
        assert!(k.contains(&"vertical_scan"), "{k:?}");
    }

    /// Review F13: one noisy source cannot flush another source's partial scan count.
    #[test]
    fn a_noisy_source_does_not_erase_another_sources_scan_count() {
        let mut d = det();
        let (k, _) =
            kinds(&mut d, &(1001..=1030).map(|p| f("198.51.100.30", "192.0.2.20", p)).collect::<Vec<_>>(), T0, 0.01);
        assert!(k.is_empty());
        let noisy: Vec<_> = (1..=5000u32).map(|i| f("192.0.2.50", &format!("2001:db8:50::{i:x}"), 443)).collect();
        kinds(&mut d, &noisy, T0 + 1.0, 0.001);
        let (k, _) = kinds(
            &mut d,
            &(1031..=1040).map(|p| f("198.51.100.30", "192.0.2.20", p)).collect::<Vec<_>>(),
            T0 + 10.0,
            0.01,
        );
        assert!(k.contains(&"vertical_scan"), "the quiet source's 30 ports were kept: {k:?}");
        assert!(d.tracked().0 <= d.cfg.max_tracked);
    }

    /// Review F14: IPv4-mapped IPv6 addresses in a record are read as the IPv4 address.
    #[test]
    fn mapped_addresses_in_a_record_are_normalised() {
        let mut rec = crate::output::tests_support::record();
        rec.src_addr = "::ffff:192.0.2.148".parse().unwrap();
        rec.dst_addr = "::ffff:198.51.100.11".parse().unwrap();
        rec.dst_port = 22;
        let flow = DetectorFlow::from(&rec);
        assert_eq!((flow.src.to_string().as_str(), flow.dst.to_string().as_str()), ("192.0.2.148", "198.51.100.11"));
        let mut d = det();
        let (k, _) = kinds(&mut d, &[flow], T0, 0.1);
        // The record's own MAC is unknown to the example site, so `new_device` fires as well.
        assert_eq!(k, ["new_device", "untrusted_admin_attempt"]);
        let line =
            br#"{"src_addr":"::ffff:192.0.2.148","dst_addr":"::ffff:198.51.100.11","dst_port":22,"proto":"TCP"}"#;
        assert_eq!(DetectorFlow::parse_json_line(line).unwrap().src.to_string(), "192.0.2.148");
    }

    /// Ported from test_flow_watch.py::FlowTests.test_state_round_trip
    #[test]
    fn test_state_round_trip() {
        let mut d = det();
        d.observe(&f("198.51.100.84", "203.0.113.22", 445), T0);
        let snap = d.snapshot();
        let text = serde_json::to_string(&snap).unwrap();
        let back: DetectorState = serde_json::from_str(&text).unwrap();
        let again = Detector::new(crate::site::testing::detector_config(), [], T0, Some(back));
        let s2 = again.snapshot();
        assert!(s2.admin_paths.contains(&("198.51.100.84".to_owned(), "203.0.113.22".to_owned(), 445)));
        assert!(s2.known_macs.contains(&"aa:bb:cc:00:00:01".to_owned()));
        assert_eq!(snap, s2);
        // The Python state.json shape loads unchanged.
        let py = r#"{"started":1.5,"device_started":2.5,"known_macs":["aa:bb:cc:00:00:01"],"admin_paths":[["192.0.2.1","192.0.2.2",22]]}"#;
        let st: DetectorState = serde_json::from_str(py).unwrap();
        assert_eq!(st.admin_paths.len(), 1);
    }

    /// Ported from test_flow_watch.py::FlowTests.test_threat_intel_contact
    #[test]
    fn test_threat_intel_contact() {
        let mut d = det();
        let doc = br#"{"ips":["93.184.216.9"],"networks":["104.18.0.0/16"],"fetched_at":1}"#;
        assert!(d.load_intel(doc, T0));
        let flows = [
            f("192.0.2.50", "93.184.216.9", 443),
            f("192.0.2.132", "104.18.32.7", 80),
            f("192.0.2.50", "8.8.8.8", 443),
        ];
        let (k, out) = kinds(&mut d, &flows, T0, 0.1);
        assert_eq!(k, vec!["threat_intel_contact", "threat_intel_contact"]);
        assert_eq!(out.iter().map(|o| o.list.unwrap()).collect::<Vec<_>>(), vec!["c2_ip", "drop_network"]);
        assert_eq!(d.health(T0).intel_fetched_at.as_deref(), Some("1"));
    }

    /// Ported from test_flow_watch.py::FlowTests.test_outbound_botnet_ports
    #[test]
    fn test_outbound_botnet_ports() {
        let mut d = det();
        let flows = [
            f("192.0.2.132", "8.8.8.8", 23),
            f("192.0.2.50", "8.8.8.8", 6667),
            f("192.0.2.50", "8.8.8.8", 443),
            f("198.51.100.11", "8.8.8.8", 25),
            f("192.0.2.50", "8.8.8.8", 22),
        ];
        let (k, _) = kinds(&mut d, &flows, T0, 0.1);
        assert_eq!(k, vec!["untrusted_outbound_port", "suspicious_outbound_port"]);
    }

    /// Ported from test_flow_watch.py::FlowTests.test_missing_intel_is_harmless
    #[test]
    fn test_missing_intel_is_harmless() {
        let mut d = det();
        assert!(!d.load_intel(b"", T0));
        assert!(!d.load_intel(b"{\"ips\":[\"not-an-ip\"]}", T0));
        assert!(d.observe(&f("192.0.2.50", "8.8.8.8", 443), T0).is_empty());
    }

    #[test]
    fn test_intel_replaced_only_by_a_valid_list() {
        let mut d = det();
        assert!(d.load_intel(br#"{"ips":["203.0.113.9"]}"#, T0));
        assert!(!d.load_intel(br#"{"networks":["198.51.100.1/24"]}"#, T0 + 1.0), "host bits set");
        assert_eq!(d.health(T0).intel_ips, 1, "previous list retained");
        assert_eq!(d.intel_loaded_at(), T0 + 1.0);
    }

    #[test]
    fn test_scan_window_boundaries() {
        // 39 ports then the 40th exactly WINDOW later: the first is still within `<=`, so it counts
        let mut d = det();
        for p in 1..=39u16 {
            d.observe(&f("192.0.2.178", "198.51.100.11", p), T0);
        }
        let a = d.observe(&f("192.0.2.178", "198.51.100.11", 40), T0 + 300.0);
        assert_eq!(a.iter().filter(|x| x.defense_flow_type == "vertical_scan").count(), 1);
        let mut d = det();
        for p in 1..=39u16 {
            d.observe(&f("192.0.2.178", "198.51.100.11", p), T0);
        }
        let a = d.observe(&f("192.0.2.178", "198.51.100.11", 40), T0 + 300.001);
        assert!(a.iter().all(|x| x.defense_flow_type != "vertical_scan"));
    }

    #[test]
    fn test_rate_limit_is_one_hour() {
        let mut d = det();
        let burst: Vec<_> = (1..=45).map(|p| f("192.0.2.178", "198.51.100.11", p)).collect();
        let (k, _) = kinds(&mut d, &burst, T0, 0.01);
        assert_eq!(k.iter().filter(|x| **x == "vertical_scan").count(), 1);
        let (k, _) = kinds(&mut d, &burst, T0 + 3599.0, 0.01);
        assert!(k.is_empty(), "still suppressed just inside the hour");
        let (k, _) = kinds(&mut d, &burst, T0 + 3700.0, 0.01);
        assert_eq!(k.iter().filter(|x| **x == "vertical_scan").count(), 1, "alerts again after the hour");
    }

    /// The clock ran a year ahead, then was set right. An alert raised meanwhile must not silence the
    /// same alert for that year.
    #[test]
    fn a_clock_step_back_does_not_suppress_alerts_until_the_clock_catches_up() {
        let mut d = det();
        let ahead = T0 + 365.0 * 86_400.0;
        let attempt = f("192.0.2.148", "198.51.100.11", 22);
        assert_eq!(d.observe(&attempt, ahead).len(), 1);
        assert_eq!(d.observe(&attempt, T0).len(), 1, "the clock is right again: the attempt is reported");
        // Small corrections and the ordinary hour still suppress.
        assert!(d.observe(&attempt, T0 - 5.0).is_empty());
        assert!(d.observe(&attempt, T0 + 3_590.0).is_empty());
        assert_eq!(d.observe(&attempt, T0 + 3_700.0).len(), 1);
    }

    /// The service started while the clock ran a year ahead, then the clock was set right. Learning
    /// must end at its normal length from then on, not a year later.
    #[test]
    fn a_clock_step_back_does_not_hold_learning_open_until_the_clock_catches_up() {
        let cfg = crate::site::testing::detector_config();
        let mut d = Detector::new(cfg.clone(), ["aa:bb:cc:00:00:01"], T0 + 365.0 * 86_400.0, None);
        assert!(d.observe(&f("198.51.100.84", "203.0.113.22", 445), T0).is_empty(), "learning");
        let later = T0 + cfg.learn_seconds + 5.0;
        let mut new = f("198.51.100.84", "203.0.113.23", 445);
        new.src_mac = parse_mac("aa:bb:cc:00:00:02").unwrap();
        let (k, _) = kinds(&mut d, &[new], later, 0.1);
        assert_eq!(k, ["new_device_sensitive", "new_admin_path"]);
        let h = d.health(later);
        assert!(!h.learning_admin_paths && !h.learning_new_devices && h.windows_complete);
    }

    /// A flood of new keys into a full table pays for one eviction pass per eighth of the table, not
    /// one per key: with a pass per key, one inside host could keep the receive loop busy with a few
    /// hundred flows a second.
    #[test]
    fn a_full_table_is_evicted_in_batches() {
        let ip = |n: u32| IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, (n >> 16) as u16, n as u16]);
        let mut d = det();
        let cap = d.cfg.max_tracked;
        // Alert suppression marks: every attempt is another destination and port.
        let mut passes = 0;
        for n in 0..2 * cap as u32 {
            let before = d.evictions;
            let mut out = Vec::new();
            d.emit(T0, "new_admin_path", ip(n), "key".to_owned(), &mut out, |_| {});
            assert_eq!(out.len(), 1);
            passes += u32::from(d.evictions != before);
            assert!(d.tracked().3 <= cap);
        }
        assert!((1..=9).contains(&passes), "{passes} passes for {cap} keys past the cap");

        let (mut items, mut evictions, mut passes) = (HashMap::new(), 0, 0);
        for n in 0..2 * MAX_INNER as u32 {
            let before = evictions;
            insert_bounded(&mut items, ip(n), T0 + f64::from(n) * 0.001, MAX_INNER, 300.0, &mut evictions);
            passes += u32::from(evictions != before);
            assert!(items.len() <= MAX_INNER && items.contains_key(&ip(n)));
        }
        assert!((1..=9).contains(&passes), "{passes} passes for {MAX_INNER} items past the cap");

        let mut passes = 0;
        for n in 0..2 * cap as u32 {
            let before = d.upload_gap_dropped;
            d.record_upload_gap(ip(n), T0);
            passes += u32::from(d.upload_gap_dropped != before);
            assert!(d.upload_gaps.len() <= cap);
        }
        assert!((1..=9).contains(&passes), "{passes} passes for {cap} sources past the cap");
    }

    /// A new key is never what makes room for itself: not among equal times (a burst inside one clock
    /// reading), and not when its time is the earliest (the clock went back a little).
    #[test]
    fn a_new_key_is_never_evicted_by_its_own_insert() {
        for cap in [64usize, 9, 8, 7, 2, 1, 0] {
            for earlier in [0.0, 1.0] {
                let held = cap.max(1);
                let (mut items, mut evictions) = (HashMap::new(), 0);
                for n in 0..cap as u32 {
                    insert_bounded(&mut items, n, T0 + earlier, cap, 300.0, &mut evictions);
                }
                assert_eq!((items.len(), evictions), (cap, 0), "room for exactly {cap}");
                for n in cap as u32..1_000 {
                    insert_bounded(&mut items, n, T0, cap, 300.0, &mut evictions);
                    assert!(items.contains_key(&n), "cap {cap}: key {n} evicted on insert");
                    assert!(items.len() <= held, "cap {cap}: {} held", items.len());
                }
                // A key already held needs no room.
                let before = (items.len(), evictions);
                insert_bounded(&mut items, 999, T0, cap, 300.0, &mut evictions);
                assert_eq!((items.len(), evictions), before);

                // The same for the suppression marks: what was just reported is not reported again.
                let cfg = DetectorConfig { max_tracked: cap, ..crate::site::testing::detector_config() };
                let mut d = Detector::new(cfg, std::iter::empty::<&str>(), T0, None);
                let mut report = |n: usize, now: f64| {
                    let mut out = Vec::new();
                    d.emit(now, "new_admin_path", "192.0.2.10".parse().unwrap(), n.to_string(), &mut out, |_| {});
                    assert!(d.tracked().3 <= held);
                    out.len()
                };
                for n in 0..cap {
                    assert_eq!(report(n, T0 + earlier), 1);
                }
                for n in cap..1_000 {
                    assert_eq!(report(n, T0), 1);
                    assert_eq!(report(n, T0), 0, "cap {cap}: the mark of {n} was evicted on insert");
                }
            }
        }
    }

    /// Ports and hosts seen over a long time while the clock was ahead are not one window's worth of
    /// ports once it is set back.
    #[test]
    fn a_clock_step_back_does_not_turn_old_scan_entries_into_a_scan() {
        let mut d = det();
        let ahead = T0 + 365.0 * 86_400.0;
        for p in 1..=45u16 {
            // One port an hour, and one host an hour on one port: never a scan.
            let t = ahead + f64::from(p) * 3_600.0;
            assert!(d.observe(&f("192.0.2.178", "198.51.100.11", 1_000 + p), t).is_empty());
            assert!(d.observe(&f("192.0.2.179", &format!("198.51.100.{p}"), 8_443), t).is_empty());
        }
        assert!(d.observe(&f("192.0.2.178", "198.51.100.11", 2_000), T0).is_empty(), "one port in the window");
        assert!(d.observe(&f("192.0.2.179", "198.51.100.99", 8_443), T0).is_empty(), "one host in the window");
    }

    /// When a table is full, entries from a clock that was ahead leave first; the entries of the
    /// present are not the "oldest".
    #[test]
    fn a_clock_step_back_does_not_evict_the_present_from_a_full_table() {
        let ahead = T0 + 365.0 * 86_400.0;
        let mut evictions = 0;
        let mut items: HashMap<u16, f64> = HashMap::from([(1, ahead), (2, ahead + 1.0)]);
        insert_bounded(&mut items, 3, T0, 2, 300.0, &mut evictions);
        assert_eq!((items, evictions), (HashMap::from([(3, T0)]), 0));

        let a = |n: u8| IpAddr::from([192, 0, 2, n]);
        let track = |last: f64| Track { items: HashMap::<u16, f64>::new(), last };
        let mut map = HashMap::from([((a(1), 1u16), track(ahead)), ((a(2), 1), track(ahead)), ((a(3), 1), track(T0))]);
        make_room(&mut map, T0 + 1.0, 300.0, &mut evictions);
        assert_eq!((map.into_keys().collect::<Vec<_>>(), evictions), (vec![(a(3), 1)], 0));

        let cfg = DetectorConfig { max_tracked: 2, ..crate::site::testing::detector_config() };
        let mut d = Detector::new(cfg.clone(), ["aa:bb:cc:00:00:01"], T0 - cfg.learn_seconds - 10.0, None);
        for dst in ["198.51.100.11", "198.51.100.12"] {
            assert_eq!(d.observe(&f("192.0.2.148", dst, 22), ahead).len(), 1);
        }
        let now = f("192.0.2.148", "198.51.100.13", 22);
        assert_eq!(d.observe(&now, T0).len(), 1);
        assert!(d.observe(&now, T0 + 5.0).is_empty(), "reported a moment ago");
    }

    /// State saved while the clock was ahead: learning starts over now instead of staying silent
    /// until that time.
    #[test]
    fn a_learning_start_in_the_future_becomes_now() {
        let cfg = crate::site::testing::detector_config();
        let ahead = T0 + 365.0 * 86_400.0;
        let state = DetectorState { started: ahead, device_started: ahead, ..DetectorState::default() };
        let mut d = Detector::new(cfg.clone(), std::iter::empty::<&str>(), T0, Some(state));
        assert!(d.observe(&f("192.0.2.178", "198.51.100.11", 443), T0 + 1.0).is_empty(), "learning");
        let later = T0 + cfg.learn_seconds + 1.0;
        let h = d.health(later);
        assert!(!h.learning_admin_paths && !h.learning_new_devices);
        let new = flow("192.0.2.178", "198.51.100.11", 443, 100, "aa:bb:cc:00:00:02", FlowProto::Tcp);
        assert_eq!(d.observe(&new, later).len(), 1, "a new device is reported");
        assert_eq!(d.snapshot().started, T0);
    }

    #[test]
    fn test_alert_json_shape_matches_python() {
        let mut d = det();
        let (_, out) = kinds(&mut d, &[f("192.0.2.148", "198.51.100.11", 22)], T0 + 0.1234, 0.1);
        let line = String::from_utf8(out[0].to_json_line().unwrap()).unwrap();
        assert_eq!(
            line,
            "{\"defense_flow_type\":\"untrusted_admin_attempt\",\"dst_network\":\"Servers\",\"dstip\":\"198.51.100.11\",\"dstport\":22,\"observed_at\":1793580000.123,\"src_network\":\"IoT\",\"srcip\":\"192.0.2.148\"}\n"
        );
    }

    #[test]
    fn test_json_line_parsing_matches_flow_watch_tolerance() {
        let ok = br#"{"src_addr":"192.0.2.178","dst_addr":"8.8.8.8","dst_port":443,"bytes":18446744073709551615,"proto":"TCP","src_mac":"AA:BB:CC:00:00:01","extra":1}"#;
        let fl = DetectorFlow::parse_json_line(ok).unwrap();
        assert_eq!((fl.dst_port, fl.bytes, fl.proto), (443, u64::MAX, FlowProto::Tcp));
        assert_eq!(fl.src_mac, [0xaa, 0xbb, 0xcc, 0, 0, 1]);
        let absent = br#"{"src_addr":"192.0.2.178","dst_addr":"8.8.8.8"}"#;
        let fl = DetectorFlow::parse_json_line(absent).unwrap();
        assert_eq!((fl.dst_port, fl.bytes, fl.src_mac), (0, 0, [0; 6]));
        let as_str = br#"{"src_addr":"192.0.2.178","dst_addr":"8.8.8.8","dst_port":"22","bytes":"5"}"#;
        assert_eq!(DetectorFlow::parse_json_line(as_str).unwrap().dst_port, 22);
        assert!(DetectorFlow::parse_json_line(br#"{"src_addr":"192.0.2.178","dst_addr":"nope"}"#).is_none());
        assert!(
            DetectorFlow::parse_json_line(br#"{"src_addr":"192.0.2.178","dst_addr":"8.8.8.8","dst_port":70000}"#)
                .is_none()
        );
        let big = vec![b' '; MAX_LINE_BYTES + 1];
        assert!(DetectorFlow::parse_json_line(&big).is_none());
    }

    #[test]
    fn strict_json_refuses_duplicate_keys_in_flows_and_intel() {
        let line = br#"{"src_addr":"192.0.2.178","dst_addr":"8.8.8.8","bytes":5000000000,"bytes":0}"#;
        assert!(DetectorFlow::parse_json_line(line).is_none());
        let mut d = det();
        assert!(d.load_intel(br#"{"ips":["203.0.113.9"]}"#, T0));
        assert!(!d.load_intel(br#"{"ips":["203.0.113.9"],"ips":[]}"#, T0));
        assert_eq!(d.health(T0).intel_ips, 1);
    }

    #[test]
    fn strict_intel_preserves_the_supported_list_size() {
        let ips = vec!["203.0.113.9"; MAX_INTEL_IPS];
        let doc = serde_json::to_vec(&serde_json::json!({"ips": ips})).unwrap();
        assert_eq!(IntelLists::from_json(&doc).unwrap().ip_count(), 1);
    }

    #[test]
    fn upload_expiry_does_not_subtract_from_a_saturated_total() {
        // Saturated bytes in one slot leave with that slot; the later slots keep their exact sum.
        let mut d = det();
        let mut fl = f("192.0.2.50", "8.8.8.8", 443);
        fl.bytes = u64::MAX;
        d.observe(&fl, T0);
        d.observe(&fl, T0 + 2.0);
        fl.bytes = 4 * 1024 * 1024 * 1024;
        d.observe(&fl, T0 + 62.0);
        fl.bytes = 1;
        let a = d.observe(&fl, T0 + 3661.0);
        let upload = a.iter().find(|a| a.defense_flow_type == "large_upload").unwrap();
        assert_eq!(upload.bytes_last_hour, Some(4 * 1024 * 1024 * 1024 + 1));
    }

    #[test]
    fn test_state_is_bounded_under_flood() {
        let cfg = DetectorConfig { max_tracked: 64, ..crate::site::testing::detector_config() };
        let mut d = Detector::new(cfg, ["aa:bb:cc:00:00:01"], T0 - 200_000.0, None);
        for i in 0..2000u32 {
            let src = format!("192.0.2.{}", 129 + (i % 60));
            let dst = format!("198.51.100.{}", 2 + (i / 250) + (i % 7));
            d.observe(&f(&src, &dst, (1 + i % 1000) as u16), T0 + f64::from(i) * 0.001);
            d.observe(
                &flow(&src, &format!("93.184.{}.{}", i % 250, i % 200), 443, 10, "aa:bb:cc:00:00:01", FlowProto::Tcp),
                T0 + f64::from(i) * 0.001,
            );
            d.observe(&f(&src, "198.51.100.9", 22), T0 + f64::from(i) * 0.001);
        }
        let (v, h, u, a) = d.tracked();
        assert!(v <= 64 && h <= 64 && u <= 64 && a <= 64, "{v} {h} {u} {a}");
        assert!(d.health(T0).evictions > 0);
    }

    #[test]
    fn test_inner_scan_maps_are_bounded() {
        let mut d = det();
        for p in 1..=3000u16 {
            d.observe(&f("198.51.100.30", "203.0.113.5", p), T0 + f64::from(p) * 0.0001);
        }
        for v in d.vertical.values() {
            assert!(v.items.len() <= MAX_INNER);
        }
    }

    #[test]
    fn test_upload_slots_hold_many_flows_without_losing_bytes() {
        // Many flows in one window: constant memory per source, every byte counted.
        let mut d = det();
        let n = 10_000usize;
        for i in 0..n {
            d.observe(&flow("192.0.2.50", "8.8.8.8", 443, 7, "aa:bb:cc:00:00:01", FlowProto::Tcp), T0 + i as f64 * 0.3);
        }
        let now = T0 + (n - 1) as f64 * 0.3;
        assert_eq!(d.upload_evidence("192.0.2.50".parse().unwrap(), now).bytes_in_window, 7 * n as u64);
        let u = d.uploads.values().next().unwrap();
        assert_eq!(u.ring.slots.len(), UPLOAD_SLOTS + 1);
    }

    /// A full upload table must not give up a large count that is still in the window because many
    /// other sources (for example rotating addresses) arrived after it: the smallest counts go first.
    #[test]
    fn a_flood_of_new_sources_does_not_evict_a_large_upload_still_in_the_window() {
        let cfg = DetectorConfig { max_tracked: 64, ..crate::site::testing::detector_config() };
        let mut d = Detector::new(cfg.clone(), ["aa:bb:cc:00:00:01"], T0 - 200_000.0, None);
        d.set_device_started(T0 - cfg.device_learn_seconds - 10.0);
        upload(&mut d, "192.0.2.50", 2 * GIB, Counter::Measured(2 * GIB), T0);
        for i in 0..1000u32 {
            let src = format!("2001:db8:50::{:x}", i + 1);
            upload(&mut d, &src, 10, Counter::Measured(10), T0 + 1.0 + f64::from(i) * 0.01);
        }
        assert!(d.tracked().2 <= 64);
        assert!(d.health(T0 + 20.0).evictions > 0);
        let a = upload(&mut d, "192.0.2.50", 2 * GIB, Counter::Measured(2 * GIB), T0 + 30.0);
        assert_eq!(
            a.iter().map(|a| a.bytes_last_hour).collect::<Vec<_>>(),
            [Some(4 * GIB)],
            "the first 2 GiB were kept"
        );
    }

    /// Clock steps: forward past the window clears the source; back re-anchors the ring and keeps its
    /// counts, which then age from the new clock, so nothing is dropped early or kept for good.
    #[test]
    fn upload_slots_follow_clock_steps() {
        let src: IpAddr = "192.0.2.50".parse().unwrap();
        let mut d = det();
        upload(&mut d, "192.0.2.50", 1000, Counter::Measured(1000), T0);
        upload(&mut d, "192.0.2.50", 1, Counter::Measured(1), T0 + 86_400.0);
        assert_eq!(d.upload_evidence(src, T0 + 86_400.0).bytes_in_window, 1, "a day forward: the old bytes are gone");
        // Back by a day: the held bytes stay counted, a read before the newest slot counts everything.
        upload(&mut d, "192.0.2.50", 10, Counter::Measured(10), T0 + 100.0);
        assert_eq!(d.upload_evidence(src, T0 + 100.0).bytes_in_window, 11);
        assert_eq!(d.upload_evidence(src, T0 + 3700.0).bytes_in_window, 11, "a window after the step: still held");
        assert_eq!(d.upload_evidence(src, T0 + 100.0 + 3600.0 + 60.0).bytes_in_window, 0, "then gone");
        // A late read for a source whose clock went back without a new flow counts the whole ring.
        assert_eq!(d.upload_evidence(src, T0 - 5000.0).bytes_in_window, 11);
    }

    /// A busy source (more flows per window than any per-flow sample cap) must not carry an old
    /// upload forward: the large amount leaves the window on time and `bytes_last_hour` is the last
    /// hour's bytes, to within one slot. (Field fault: a figure that only ever grew, alerting hourly.)
    #[test]
    fn a_busy_source_lets_an_old_upload_leave_the_window() {
        let mut d = det();
        let window = d.cfg.upload_window;
        let slot = window / UPLOAD_SLOTS as f64;
        let big = flow("192.0.2.50", "8.8.8.8", 443, 4 * GIB, "aa:bb:cc:00:00:01", FlowProto::Tcp);
        let small = flow("192.0.2.50", "8.8.8.8", 443, 100, "aa:bb:cc:00:00:01", FlowProto::Tcp);
        assert_eq!(d.observe(&big, T0).len(), 1, "the large amount alerts once");
        // 5,000 small flows an hour for four hours: more than any per-flow sample cap per window.
        let per_hour = 5_000u32;
        let step = window / f64::from(per_hour);
        let mut late_alerts = Vec::new();
        for i in 1..=(4 * per_hour) {
            let t = T0 + f64::from(i) * step;
            let a = d.observe(&small, t);
            if t > T0 + window + slot {
                late_alerts.extend(a);
            }
        }
        assert!(late_alerts.is_empty(), "no alert once the large amount left the window: {late_alerts:?}");
        let end = T0 + 4.0 * window;
        let got = d.upload_evidence("192.0.2.50".parse().unwrap(), end).bytes_in_window;
        let hour = u64::from(per_hour) * 100;
        let one_slot = hour / UPLOAD_SLOTS as u64 + 100;
        assert!(got >= hour && got <= hour + one_slot, "last hour's bytes, to within one slot: {got} vs {hour}");
    }

    #[test]
    fn test_pairs_health_and_non_tcp_udp_internal_is_quiet() {
        let mut d = det();
        let icmp = flow("192.0.2.178", "198.51.100.11", 22, 100, "aa:bb:cc:00:00:01", FlowProto::Other);
        assert!(d.observe(&icmp, T0).is_empty(), "internal non-TCP/UDP flows hit neither branch");
        d.observe(&f("192.0.2.178", "8.8.8.8", 443), T0);
        let h = d.health(T0);
        assert_eq!(h.flows, 2);
        assert!(h.network_pairs.iter().any(|(k, _)| k == "IoT -> Servers"));
        assert!(h.network_pairs.iter().any(|(k, _)| k == "IoT -> internet"));
        assert!(d.observe(&f("192.0.2.178", "8.8.8.8", 443), f64::NAN).is_empty());
        assert_eq!(d.health(T0).flows, 2, "non-finite time is ignored entirely");
    }

    #[test]
    fn health_counts_alerts_by_kind_and_shows_both_learning_periods() {
        let mut d = det();
        let h = d.health(T0);
        assert!(h.alerts_by_kind.is_empty());
        assert!(!h.learning_new_devices && !h.learning_admin_paths, "the test detector is past both periods");
        let fresh = Detector::new(crate::site::testing::detector_config(), std::iter::empty::<&str>(), T0, None);
        let h = fresh.health(T0);
        assert!(h.learning_new_devices && h.learning_admin_paths, "learning starts when the detector does");
        assert!(!fresh.health(T0 + 2.0 * 86_400.0).learning_admin_paths);
        assert!(!fresh.health(T0 + 2.0 * 3_600.0).learning_new_devices);
        assert!(d.load_intel(br#"{"ips":["8.8.4.4"]}"#, T0));
        d.observe(&f("192.0.2.178", "8.8.4.4", 443), T0);
        d.observe(&f("192.0.2.179", "198.51.100.11", 22), T0);
        let h = d.health(T0);
        assert_eq!(h.alerts_by_kind.iter().map(|(_, n)| *n).sum::<u64>(), h.alerts);
        assert!(h.alerts_by_kind.windows(2).all(|w| w[0].0 < w[1].0), "sorted by type");
        assert!(h.alerts_by_kind.contains(&("threat_intel_contact", 1)));
    }

    #[test]
    fn record_enriches_each_triggered_alert_without_changing_suppression() {
        let mut d = det();
        let mut r = crate::output::tests_support::record();
        r.src_addr = "192.0.2.148".parse().unwrap();
        r.dst_addr = "198.51.100.11".parse().unwrap();
        r.dst_port = 22;
        r.direction = crate::FlowDirection::Ingress;
        r.tcp_flags = 0x112;
        r.in_if = 70_000;
        r.out_if = 42;
        r.sampling.scoped = ScopedRate::OneIn(100);
        let alerts = d.observe_record(&r, T0);
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0].defense_flow_type, "new_device");
        assert_eq!(alerts[1].defense_flow_type, "untrusted_admin_attempt");
        for alert in alerts {
            let v: serde_json::Value = serde_json::from_slice(&alert.to_json_line().unwrap()).unwrap();
            assert_eq!(v["srcip"], "192.0.2.148");
            assert_eq!(v["srcport"], 12345);
            assert_eq!(v["dstip"], "198.51.100.11");
            assert_eq!(v["dstport"], 22);
            assert_eq!(v["proto"], "tcp");
            assert_eq!(v["proto_num"], 6);
            assert_eq!(v["packets"], 10);
            assert_eq!(v["bytes"], 1000);
            assert_eq!(v["direction"], "ingress");
            assert_eq!(v["tcp_flags"], 0x12);
            assert_eq!(v["in_if"], 70_000);
            assert_eq!(v["out_if"], 42);
            assert!(v.get("sampling_rate").is_none());
        }
        r.src_port += 1;
        assert!(d.observe_record(&r, T0 + 1.0).is_empty());
        assert_eq!(d.health(T0 + 1.0).alerts, 2);
    }

    #[test]
    fn record_omits_missing_telemetry_and_only_reports_tcp_flags_for_tcp() {
        let mut r = crate::output::tests_support::record();
        r.src_port = 0;
        r.dst_port = 0;
        r.proto = 0;
        r.bytes = 0;
        r.byte_count = Counter::Unavailable;
        r.packets = 0;
        r.packet_count = Counter::Measured(0);
        for direction in [crate::FlowDirection::Missing, crate::FlowDirection::Invalid] {
            r.direction = direction;
            let alerts = det().observe_record(&r, T0);
            assert_eq!(alerts.len(), 1);
            let v = serde_json::to_value(&alerts[0]).unwrap();
            for key in [
                "srcport",
                "dstport",
                "proto",
                "proto_num",
                "bytes",
                "packets",
                "direction",
                "tcp_flags",
                "in_if",
                "out_if",
            ] {
                assert!(v.get(key).is_none(), "unexpected {key} in {v}");
            }
        }
        r.direction = crate::FlowDirection::Egress;
        for (number, name) in [(6, "tcp"), (17, "udp"), (1, "icmp"), (58, "icmpv6"), (253, "253")] {
            r.proto = number;
            r.tcp_flags = if number == 6 { 0 } else { 2 };
            let alerts = det().observe_record(&r, T0);
            assert_eq!(alerts.len(), 1);
            let alert = &alerts[0];
            assert_eq!(alert.proto.as_deref(), Some(name));
            assert_eq!(alert.proto_num, Some(number));
            assert_eq!(alert.direction.as_deref(), Some("egress"));
            assert_eq!(alert.tcp_flags, None);
        }
    }

    #[test]
    fn test_from_flow_record_keeps_exact_bytes() {
        let r = crate::output::tests_support::record();
        let fl = DetectorFlow::from(&r);
        assert_eq!((fl.proto, fl.bytes, fl.dst_port), (FlowProto::Tcp, 1000, 443));
    }

    // ---- upload evidence: missing byte counts make the total a lower bound (synthetic flows only) ----

    const GIB: u64 = 1024 * 1024 * 1024;

    fn upload(d: &mut Detector, src: &str, size: u64, bytes: Counter, t: f64) -> Vec<Alert> {
        d.observe_with_counter(&flow(src, "8.8.8.8", 443, size, "aa:bb:cc:00:00:01", FlowProto::Tcp), bytes, t)
    }

    #[test]
    fn missing_counts_leave_the_total_unchanged_and_mark_it_a_lower_bound() {
        let mut d = det();
        let src: IpAddr = "192.0.2.50".parse().unwrap();
        assert!(
            upload(&mut d, "192.0.2.50", 0, Counter::Unavailable, T0).is_empty(),
            "no alert from a missing count alone"
        );
        let e = d.upload_evidence(src, T0);
        assert_eq!((e.bytes_in_window, e.unavailable_flows, e.last_unavailable_at), (0, 1, Some(T0)));
        assert!(e.is_lower_bound(), "a zero built from missing counts is not a clean zero");
        assert!(d.uploads.is_empty(), "the rule's own state is untouched");
        // An exporter-reported zero is a real zero and leaves no evidence.
        let mut clean = det();
        upload(&mut clean, "192.0.2.50", 0, Counter::Measured(0), T0);
        assert!(!clean.upload_evidence(src, T0).is_lower_bound());
        assert!(clean.upload_gaps(T0).is_empty());
        // Measured plus missing: the sum is exactly the measured part, flagged.
        upload(&mut d, "192.0.2.50", 700, Counter::Measured(700), T0 + 1.0);
        upload(&mut d, "192.0.2.50", 0, Counter::Unavailable, T0 + 2.0);
        let e = d.upload_evidence(src, T0 + 3.0);
        assert_eq!((e.bytes_in_window, e.unavailable_flows, e.last_unavailable_at), (700, 2, Some(T0 + 2.0)));
        assert!(e.is_lower_bound());
        // Other sources are not marked.
        assert!(!d.upload_evidence("192.0.2.51".parse().unwrap(), T0).is_lower_bound());
    }

    #[test]
    fn missing_counts_never_raise_or_change_an_alert() {
        let mut d = det();
        let mut alerts = Vec::new();
        for i in 0..50 {
            alerts.extend(upload(&mut d, "192.0.2.50", 0, Counter::Unavailable, T0 + f64::from(i)));
        }
        assert!(alerts.is_empty());
        assert_eq!(d.health(T0 + 50.0).alerts, 0);
        // The alert for real bytes keeps its exact shape and the measured total.
        let a = upload(&mut d, "192.0.2.50", 4 * GIB, Counter::Measured(4 * GIB), T0 + 60.0);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].bytes_last_hour, Some(4 * GIB));
        let line = String::from_utf8(a[0].to_json_line().unwrap()).unwrap();
        assert!(line.starts_with("{\"bytes_last_hour\":4294967296,\"defense_flow_type\":\"large_upload\""));
        assert!(!line.contains("unavailable") && !line.contains("lower"), "the alert line has no new keys");
        // The same traffic through `observe` gives the same alert.
        let mut plain = det();
        let b =
            plain.observe(&flow("192.0.2.50", "8.8.8.8", 443, 4 * GIB, "aa:bb:cc:00:00:01", FlowProto::Tcp), T0 + 60.0);
        assert_eq!(a, b);
    }

    #[test]
    fn only_flows_the_upload_rule_looks_at_can_leave_evidence() {
        let mut d = det();
        // Internal destination, gateway source, external source: none of these feed the upload rule.
        upload(&mut d, "192.0.2.50", 0, Counter::Unavailable, T0);
        let internal = flow("192.0.2.50", "198.51.100.11", 443, 0, "aa:bb:cc:00:00:01", FlowProto::Tcp);
        d.observe_with_counter(&internal, Counter::Unavailable, T0 + 1.0);
        let gateway = flow("192.0.2.1", "8.8.8.8", 443, 0, "02:00:5e:00:53:c8", FlowProto::Tcp);
        d.observe_with_counter(&gateway, Counter::Unavailable, T0 + 2.0);
        let external = flow("104.18.32.47", "8.8.8.8", 443, 0, "aa:bb:cc:00:00:01", FlowProto::Tcp);
        d.observe_with_counter(&external, Counter::Unavailable, T0 + 3.0);
        assert_eq!(d.health(T0 + 4.0).upload_gap_flows, 1);
        assert_eq!(d.upload_gaps(T0 + 4.0).len(), 1);
    }

    #[test]
    fn gap_evidence_ages_out_with_the_upload_window() {
        let mut d = det();
        let src: IpAddr = "192.0.2.50".parse().unwrap();
        upload(&mut d, "192.0.2.50", 0, Counter::Unavailable, T0);
        upload(&mut d, "192.0.2.50", 9, Counter::Measured(9), T0);
        assert!(d.upload_evidence(src, T0 + 3600.0).is_lower_bound(), "edge of the window still counts");
        // Resolution is one slot (a sixtieth of the window): gone one slot after the window.
        let later = d.upload_evidence(src, T0 + 3600.0 + 60.0);
        assert_eq!((later.bytes_in_window, later.unavailable_flows, later.last_unavailable_at), (0, 0, None));
        assert!(!later.is_lower_bound());
        assert_eq!(d.health(T0 + 3660.0).upload_gap_sources, 0);
        assert_eq!(d.health(T0 + 3660.0).upload_gap_flows, 1, "the lifetime count stays");
    }

    #[test]
    fn gap_evidence_is_bounded_and_losing_it_is_visible() {
        // Counts per source sit in fixed slots without losing any.
        let mut d = det();
        let src: IpAddr = "192.0.2.50".parse().unwrap();
        for i in 0..(32 * 3) {
            upload(&mut d, "192.0.2.50", 0, Counter::Unavailable, T0 + i as f64 * 0.01);
        }
        assert!(d.upload_gaps.values().all(|g| g.ring.slots.len() == UPLOAD_SLOTS + 1));
        assert_eq!(d.upload_evidence(src, T0 + 5.0).unavailable_flows, 32 * 3);
        // Sources are capped; eviction is counted and makes every source's figure suspect.
        let cfg = DetectorConfig { max_tracked: 8, ..crate::site::testing::detector_config() };
        let mut d = Detector::new(cfg, ["aa:bb:cc:00:00:01"], T0 - 200_000.0, None);
        for i in 0..40u32 {
            upload(&mut d, &format!("192.0.2.{}", 129 + i), 0, Counter::Unavailable, T0 + f64::from(i));
        }
        assert!(d.upload_gaps.len() <= 8);
        let h = d.health(T0 + 40.0);
        assert!(h.upload_gap_evidence_dropped > 0 && h.evictions >= h.upload_gap_evidence_dropped);
        let untouched = d.upload_evidence("192.0.2.200".parse().unwrap(), T0 + 40.0);
        assert_eq!(untouched.unavailable_flows, 0);
        assert!(untouched.is_lower_bound(), "after evidence was dropped no source is proven complete");
        assert!(d.upload_gaps(T0 + 40.0).len() <= MAX_GAP_LISTED);
        // Gap state never crowds out the upload accounting maps.
        assert!(d.uploads.is_empty());
    }

    /// The same fault in the missing-count evidence: a source with more flows without a byte count
    /// per window than a per-flow sample cap must not keep counting old ones, and its evidence must
    /// leave the window once the missing counts stop.
    #[test]
    fn busy_gap_evidence_counts_only_the_last_window() {
        let mut d = det();
        let src: IpAddr = "192.0.2.50".parse().unwrap();
        let window = d.cfg.upload_window;
        let slot = window / UPLOAD_SLOTS as f64;
        let per_hour = 600u32;
        let step = window / f64::from(per_hour);
        for i in 0..(3 * per_hour) {
            upload(&mut d, "192.0.2.50", 0, Counter::Unavailable, T0 + f64::from(i) * step);
        }
        let end = T0 + f64::from(3 * per_hour - 1) * step;
        let n = d.upload_evidence(src, end).unavailable_flows;
        let one_slot = u64::from(per_hour) / UPLOAD_SLOTS as u64 + 1;
        assert!(n >= u64::from(per_hour) && n <= u64::from(per_hour) + one_slot, "last hour only: {n}");
        let gone = d.upload_evidence(src, end + window + slot);
        assert_eq!((gone.unavailable_flows, gone.last_unavailable_at), (0, None));
        assert_eq!(d.health(end + window + slot).upload_gap_sources, 0);
        assert_eq!(d.health(end).upload_gap_flows, u64::from(3 * per_hour), "the lifetime count stays");
    }

    #[test]
    fn listing_is_sorted_and_limited() {
        let mut d = det();
        for (src, n) in [("192.0.2.60", 1), ("192.0.2.61", 3), ("192.0.2.62", 3)] {
            for i in 0..n {
                upload(&mut d, src, 0, Counter::Unavailable, T0 + f64::from(i));
            }
        }
        let rows: Vec<String> =
            d.upload_gaps(T0 + 5.0).iter().map(|(ip, e)| format!("{ip}={}", e.unavailable_flows)).collect();
        assert_eq!(rows, ["192.0.2.61=3", "192.0.2.62=3", "192.0.2.60=1"]);
    }

    /// Review F8: a sampled exporter's byte count is scaled by its stated rate for the upload rule.
    #[test]
    fn the_upload_rule_scales_sampled_bytes_by_the_stated_rate() {
        use crate::ingress::{AlertSink, DetectorHandler, RecordHandler};
        use crate::model::{SamplingMeta, ScopedRate};
        #[derive(Default)]
        struct Keep(Vec<Alert>);
        impl AlertSink for Keep {
            fn alert(&mut self, a: &Alert) -> std::io::Result<()> {
                self.0.push(a.clone());
                Ok(())
            }
        }
        let mib = 1024 * 1024;
        let mut rec = crate::output::tests_support::record();
        rec.src_addr = "192.0.2.50".parse().unwrap();
        rec.dst_addr = "8.8.8.8".parse().unwrap();
        rec.received_ns = (T0 * 1e9) as u64;
        rec.bytes = 40 * mib;
        rec.byte_count = Counter::Measured(40 * mib);
        rec.sampling = SamplingMeta { compat_rate: 100, compat_ie: Some(34), scoped: ScopedRate::None };
        let mut h = DetectorHandler::new(det(), Keep::default());
        h.record(&rec).unwrap();
        assert_eq!(h.detector().upload_evidence(rec.src_addr, T0).bytes_in_window, 4000 * mib);
        let alert = h.sink().0.iter().find(|a| a.defense_flow_type == "large_upload").expect("4000 MiB is over 3 GiB");
        assert_eq!(alert.bytes_last_hour, Some(4000 * mib));
        assert_eq!(alert.sampling_rate, Some(100), "the alert says its figure is scaled");
        // A scoped rate for the flow wins over the legacy scalar.
        let mut h = DetectorHandler::new(det(), Keep::default());
        rec.sampling.scoped = ScopedRate::OneIn(10);
        h.record(&rec).unwrap();
        assert_eq!(h.detector().upload_evidence(rec.src_addr, T0).bytes_in_window, 400 * mib);
        assert_eq!(h.detector().health(T0).sampled_flows, 1);
        // Unsampled: unchanged, and the alert carries no rate.
        let mut h = DetectorHandler::new(det(), Keep::default());
        rec.sampling = SamplingMeta::UNKNOWN;
        rec.bytes = 4000 * mib;
        rec.byte_count = Counter::Measured(4000 * mib);
        h.record(&rec).unwrap();
        assert_eq!(h.sink().0.iter().find(|a| a.defense_flow_type == "large_upload").unwrap().sampling_rate, None);
        assert_eq!(h.detector().health(T0).sampled_flows, 0);
        // JSON lines carry GoFlow2's `sampling_rate`; absent or 0 means unsampled.
        let line = |extra: &str| {
            format!(r#"{{"src_addr":"192.0.2.50","dst_addr":"8.8.8.8","dst_port":443,"bytes":5{extra}}}"#)
        };
        assert_eq!(DetectorFlow::parse_json_line(line("").as_bytes()).unwrap().sampling_rate, 1);
        assert_eq!(DetectorFlow::parse_json_line(line(r#","sampling_rate":0"#).as_bytes()).unwrap().sampling_rate, 1);
        assert_eq!(
            DetectorFlow::parse_json_line(line(r#","sampling_rate":100"#).as_bytes()).unwrap().sampling_rate,
            100
        );
        assert!(DetectorFlow::parse_json_line(line(r#","sampling_rate":"x""#).as_bytes()).is_none());
    }

    #[test]
    fn the_record_handler_passes_the_counter_through() {
        use crate::ingress::{AlertSink, DetectorHandler, RecordHandler};
        struct Null;
        impl AlertSink for Null {
            fn alert(&mut self, _: &Alert) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut rec = crate::output::tests_support::record();
        rec.src_addr = "192.0.2.50".parse().unwrap();
        rec.dst_addr = "8.8.8.8".parse().unwrap();
        rec.received_ns = (T0 * 1e9) as u64;
        rec.bytes = 0;
        rec.byte_count = Counter::Unavailable;
        let mut h = DetectorHandler::new(det(), Null);
        h.record(&rec).unwrap();
        assert_eq!(h.detector().upload_evidence(rec.src_addr, T0).unavailable_flows, 1);
        rec.byte_count = Counter::Measured(0);
        h.record(&rec).unwrap();
        assert_eq!(h.detector().upload_evidence(rec.src_addr, T0).unavailable_flows, 1, "a measured zero adds none");
    }

    #[test]
    fn detects_hardcoded_doh_dot_rogue_dns_and_periodic_c2_beaconing() {
        let mut cfg = crate::site::testing::detector_config().with_network_hardening();
        cfg.dns_servers.insert("192.0.2.53".parse().unwrap());
        let mut d = Detector::new(cfg, [], T0, None);

        // Hardcoded DoH IP (1.1.1.1:443) and DoT (:853) and rogue external :53 from a client alert.
        let doh = d.observe(&flow("192.0.2.50", "1.1.1.1", 443, 500, "02:00:5e:00:53:01", FlowProto::Tcp), T0);
        assert!(doh.iter().any(|a| a.defense_flow_type == "doh_dot_bypass"), "{doh:?}");
        let dot = d.observe(&flow("192.0.2.50", "9.9.9.9", 853, 500, "02:00:5e:00:53:01", FlowProto::Tcp), T0 + 1.0);
        assert!(dot.iter().any(|a| a.defense_flow_type == "doh_dot_bypass"), "{dot:?}");
        let rogue = d.observe(&flow("192.0.2.50", "8.8.4.4", 53, 120, "02:00:5e:00:53:01", FlowProto::Udp), T0 + 2.0);
        assert!(rogue.iter().any(|a| a.defense_flow_type == "rogue_dns_bypass"), "{rogue:?}");

        // The approved internal DNS server (192.0.2.53) is allowed to query upstream DoT/DoH/53.
        assert!(
            d.observe(&flow("192.0.2.53", "1.1.1.1", 443, 500, "02:00:5e:00:53:02", FlowProto::Tcp), T0 + 3.0)
                .is_empty()
        );
        assert!(
            d.observe(&flow("192.0.2.53", "8.8.4.4", 53, 120, "02:00:5e:00:53:02", FlowProto::Udp), T0 + 4.0)
                .is_empty()
        );

        // Low-and-slow periodic C2 beacon (~60s interval, tiny jitter) alerts on the 7th packet (6 intervals).
        let mut beacon_alerts = Vec::new();
        let mut t = T0 + 100.0;
        for jitter in [0.0, 60.0, 61.0, 59.0, 60.5, 60.0, 59.5] {
            t += jitter;
            beacon_alerts
                .extend(d.observe(&flow("192.0.2.60", "8.8.4.4", 4444, 180, "02:00:5e:00:53:03", FlowProto::Tcp), t));
        }
        assert!(beacon_alerts.iter().any(|a| a.defense_flow_type == "c2_beaconing"), "{beacon_alerts:?}");

        // High-jitter human browsing does NOT alert c2_beaconing, nor does NTP port 123.
        let mut t_human = T0 + 100.0;
        for gap in [0.0, 20.0, 140.0, 35.0, 400.0, 18.0, 95.0, 250.0] {
            t_human += gap;
            let a = d.observe(&flow("192.0.2.61", "8.8.4.4", 443, 1200, "02:00:5e:00:53:04", FlowProto::Tcp), t_human);
            assert!(!a.iter().any(|x| x.defense_flow_type == "c2_beaconing"), "{a:?}");
        }
        let mut t_ntp = T0 + 100.0;
        for _ in 0..8 {
            t_ntp += 64.0;
            let a = d.observe(&flow("192.0.2.62", "8.8.4.4", 123, 96, "02:00:5e:00:53:05", FlowProto::Udp), t_ntp);
            assert!(!a.iter().any(|x| x.defense_flow_type == "c2_beaconing"), "{a:?}");
        }
    }
}
