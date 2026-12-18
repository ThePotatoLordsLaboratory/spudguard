//! Service assembly for `spud-netsensord`: one configuration file, a bounded rotating record
//! file, a small atomically replaced health file, and the driven own-host capture loop.
//!
//! The configuration is JSON, parsed with the workspace's strict parser (duplicate and unknown
//! keys are refused) and read through `spud_store::fs::read_trusted_config`, exactly as the flow
//! service does. There is no default interface, no default output path and no "any".
//!
//! Everything below the binary takes an already-built [`PacketSource`] and a [`Clock`], so the
//! tests drive the same assembly the binary uses with an in-memory source, an injected clock and
//! a fixed UID source: no test needs `CAP_NET_RAW` or a real interface. Only [`run_live`] opens a
//! capture socket.
//!
//! The loop performs the same sequence of engine calls [`Sensor::run`] performs (scope and link
//! check, capture monitor, per-frame stats poll, idle tick, liveness check, `finish`), because the
//! health file must be rewritten on its own interval while capture continues. Decoding, tracking,
//! timers and parsers are untouched: the loop only calls the engine's existing entry points.
//!
//! Privacy: the record file holds exactly the bytes the engine hands its sink, and the health file
//! holds counts, codes, the configured interface *name* and fixed fault codes. No address, name,
//! URL, header, certificate or payload is logged, stored or printed by this module.

use crate::clock::{Clock, SystemClock};
use crate::decode::MacAddr;
use crate::health::FaultCode;
use crate::l2_anomaly::{
    AuthorizedDhcpServer, AuthorizedIpv6Router, DEFAULT_ARP_TTL_SECS, DEFAULT_COOLDOWN_SECS, L2Config,
};
use crate::record::Record;
use crate::sensor::{RecordSink, Sensor, SensorConfig, SinkError};
use crate::source::{AfPacketSource, CaptureScope, LinkType, PacketSource, interface_label};
use crate::uid::{OsUidSource, UidSource};
use crate::SensorError;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Default interval between health rewrites, in seconds.
pub const DEFAULT_HEALTH_INTERVAL_SECS: u64 = 30;
/// Shortest accepted health interval, in seconds.
pub const MIN_HEALTH_INTERVAL_SECS: u64 = 1;
/// Longest accepted health interval, in seconds.
pub const MAX_HEALTH_INTERVAL_SECS: u64 = 3_600;
/// Default cap on one record file, in bytes (64 MiB).
pub const DEFAULT_MAX_RECORD_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Smallest accepted cap on one record file, in bytes (1 MiB).
pub const MIN_MAX_RECORD_FILE_BYTES: u64 = 1024 * 1024;
/// Largest accepted cap on one record file, in bytes (4 GiB).
pub const MAX_MAX_RECORD_FILE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Default number of rotated files kept beside the current one.
pub const DEFAULT_KEEP_ROTATED_FILES: usize = 4;
/// Largest accepted number of rotated files kept.
pub const MAX_KEEP_ROTATED_FILES: usize = 16;
/// Largest configuration file accepted, in bytes.
pub const MAX_CONFIG_BYTES: u64 = 64 * 1024;
/// Longest interface name accepted (`IFNAMSIZ` minus the terminating NUL).
pub const MAX_INTERFACE_NAME: usize = 15;
/// The fixed line printed by `--check`.
pub const CONFIG_OK: &str = "config_ok";
/// Loss is "recent" (health `capture_loss_recent`, a degraded state) for this long after the last
/// report in which the kernel's drop count rose, in monotonic milliseconds.
pub const LOSS_RECENT_MS: u64 = 300_000;
/// At most one capture-loss line goes to the log per this many monotonic milliseconds.
pub const LOSS_LOG_EVERY_MS: u64 = 600_000;

/// File name of the status record, written beside the record file (same directory, same access).
pub const STATUS_FILE_NAME: &str = "netsensor-status.json";
/// The status record's schema name.
pub const STATUS_SCHEMA: &str = "spudguard.netsensor-status.v1";
/// Default for `quiet_after_secs`: no frame for this long while capture is otherwise fine is `quiet`.
pub const DEFAULT_QUIET_AFTER_SECS: u64 = 300;
/// Shortest accepted `quiet_after_secs`.
pub const MIN_QUIET_AFTER_SECS: u64 = 10;
/// Longest accepted `quiet_after_secs`.
pub const MAX_QUIET_AFTER_SECS: u64 = 86_400;
/// Most bytes read from the interface's `operstate` file.
const MAX_OPERSTATE_BYTES: u64 = 32;

/// The status record's path for a record file: [`STATUS_FILE_NAME`] in the same directory.
pub fn status_path(records: &Path) -> PathBuf {
    records.with_file_name(STATUS_FILE_NAME)
}

/// The interface's link state as the kernel reports it (`/sys/class/net/<name>/operstate`), mapped
/// to fixed labels. The file's text is never copied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkState {
    /// `up`.
    Up,
    /// `down`.
    Down,
    /// `dormant`.
    Dormant,
    /// `lowerlayerdown`.
    LowerLayerDown,
    /// `notpresent`.
    NotPresent,
    /// `testing`.
    Testing,
    /// `unknown` (common for virtual interfaces; not a fault).
    Unknown,
    /// Some other text.
    Unrecognized,
    /// The file could not be read.
    Unreadable,
    /// No probe (in-memory or replay sources).
    NotChecked,
}

impl LinkState {
    /// Map `operstate` text to a state.
    pub fn from_operstate(text: &str) -> LinkState {
        match text.trim() {
            "up" => LinkState::Up,
            "down" => LinkState::Down,
            "dormant" => LinkState::Dormant,
            "lowerlayerdown" => LinkState::LowerLayerDown,
            "notpresent" => LinkState::NotPresent,
            "testing" => LinkState::Testing,
            "unknown" => LinkState::Unknown,
            _ => LinkState::Unrecognized,
        }
    }

    /// Fixed label.
    pub fn label(self) -> &'static str {
        match self {
            LinkState::Up => "up",
            LinkState::Down => "down",
            LinkState::Dormant => "dormant",
            LinkState::LowerLayerDown => "lowerlayerdown",
            LinkState::NotPresent => "notpresent",
            LinkState::Testing => "testing",
            LinkState::Unknown => "unknown",
            LinkState::Unrecognized => "unrecognized",
            LinkState::Unreadable => "unreadable",
            LinkState::NotChecked => "not_checked",
        }
    }

    /// True when the link cannot carry traffic, so capture sees nothing whatever the host does.
    pub fn is_blind(self) -> bool {
        matches!(self, LinkState::Down | LinkState::Dormant | LinkState::LowerLayerDown | LinkState::NotPresent | LinkState::Testing)
    }
}

/// Tells the driver the capture link's state.
pub trait LinkProbe {
    /// The current state. Called once per health interval.
    fn link_state(&self) -> LinkState;
}

/// Reads `/sys/class/net/<interface>/operstate` (at most 32 bytes). The interface name is already
/// validated as a plain name, so the path cannot leave that directory.
#[derive(Clone, Debug)]
pub struct SysfsLinkProbe {
    path: PathBuf,
}

impl SysfsLinkProbe {
    /// Probe for a validated interface name.
    pub fn new(interface: &str) -> Result<Self, SensorError> {
        validate_interface(interface)?;
        Ok(SysfsLinkProbe { path: Path::new("/sys/class/net").join(interface).join("operstate") })
    }
}

impl LinkProbe for SysfsLinkProbe {
    fn link_state(&self) -> LinkState {
        use std::io::Read;
        let mut text = String::new();
        match std::fs::File::open(&self.path).and_then(|f| f.take(MAX_OPERSTATE_BYTES).read_to_string(&mut text)) {
            Ok(_) => LinkState::from_operstate(&text),
            Err(_) => LinkState::Unreadable,
        }
    }
}

/// What [`capture_state`] decides from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaptureFacts {
    /// The run has ended.
    pub stopped: bool,
    /// The engine raised a sticky fault.
    pub faulted: bool,
    /// The link cannot carry traffic ([`LinkState::is_blind`]).
    pub link_blind: bool,
    /// Kernel loss within [`LOSS_RECENT_MS`].
    pub loss_recent: bool,
    /// No frame for `quiet_after_secs` (since start when none was seen).
    pub quiet: bool,
}

/// One word for a watcher, in this order of precedence: `faulted` (a sticky fault, during or at
/// the end), `stopped` (a clean end), `blind` (the link is down: nothing can be seen), `degraded`
/// (capture runs but the kernel dropped packets recently), `quiet` (capture runs, the link is not
/// down, but no frame arrived for `quiet_after_secs`), else `running`. A watcher tells `dead` from
/// these by the status record's age: it is rewritten every `interval_secs`.
pub fn capture_state(f: &CaptureFacts) -> &'static str {
    if f.faulted {
        "faulted"
    } else if f.stopped {
        "stopped"
    } else if f.link_blind {
        "blind"
    } else if f.loss_recent {
        "degraded"
    } else if f.quiet {
        "quiet"
    } else {
        "running"
    }
}

fn default_quiet_after() -> u64 {
    DEFAULT_QUIET_AFTER_SECS
}

/// Decides when a capture-loss line may go to the log: only after new loss, and at most once per
/// [`LOSS_LOG_EVERY_MS`] (so at most 144 lines a day however often the kernel drops). The line
/// holds counts only.
#[derive(Clone, Debug, Default)]
pub struct LossLog {
    last_line_ms: Option<u64>,
    events_logged: u64,
    lines: u64,
}

impl LossLog {
    /// The line to log now, if one is due: `loss_events` is the engine's running count.
    pub fn line(&mut self, now_ms: u64, loss_events: u64, dropped_total: u64) -> Option<String> {
        if loss_events <= self.events_logged {
            return None;
        }
        if self.last_line_ms.is_some_and(|last| now_ms.saturating_sub(last) < LOSS_LOG_EVERY_MS) {
            return None;
        }
        self.last_line_ms = Some(now_ms);
        self.events_logged = loss_events;
        self.lines = self.lines.saturating_add(1);
        Some(format!("netsensord_capture_loss dropped_total={dropped_total} loss_events={loss_events} capture=continuing"))
    }

    /// Lines produced so far.
    pub fn lines(&self) -> u64 {
        self.lines
    }
}

fn default_health_interval() -> u64 {
    DEFAULT_HEALTH_INTERVAL_SECS
}

fn default_max_record_file_bytes() -> u64 {
    DEFAULT_MAX_RECORD_FILE_BYTES
}

fn default_keep_rotated_files() -> usize {
    DEFAULT_KEEP_ROTATED_FILES
}

fn default_l2_arp_ttl_secs() -> u64 {
    DEFAULT_ARP_TTL_SECS
}

fn default_l2_cooldown_secs() -> u64 {
    DEFAULT_COOLDOWN_SECS
}

const MAX_L2_GATEWAY_IPS: usize = 32;
const MAX_L2_AUTHORIZED_SERVERS: usize = 16;

/// Configured authorized DHCPv4 server entry (`ip` canonical IPv4; optional lowercase `mac`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizedDhcpServiceEntry {
    /// Canonical IPv4 address of the authorized DHCP server.
    pub ip: String,
    /// Optional lowercase `aa:bb:cc:dd:ee:ff` MAC address that must match as well.
    #[serde(default)]
    pub mac: Option<String>,
}

/// Configured authorized IPv6 Router Advertisement sender (`ip` canonical IPv6; optional `mac`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizedIpv6RouterServiceEntry {
    /// Canonical IPv6 address (typically link-local `fe80::...`) of the authorized router.
    pub ip: String,
    /// Optional lowercase `aa:bb:cc:dd:ee:ff` MAC address that must match as well.
    #[serde(default)]
    pub mac: Option<String>,
}

/// Opt-in passive L2 anomaly detector configuration (`l2_anomaly` section).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct L2ServiceConfig {
    /// Gateway IPv4 addresses whose ARP MAC flips carry `is_gateway = true` (at most 32).
    #[serde(default)]
    pub gateway_ips: Vec<String>,
    /// Authorized DHCPv4 servers (empty disables rogue-DHCP detection; at most 16).
    #[serde(default)]
    pub authorized_dhcp_servers: Vec<AuthorizedDhcpServiceEntry>,
    /// Authorized IPv6 routers (empty disables rogue-RA detection; at most 16).
    #[serde(default)]
    pub authorized_ipv6_routers: Vec<AuthorizedIpv6RouterServiceEntry>,
    /// Passive ARP binding TTL in seconds (`60..=86400`, default 3600).
    #[serde(default = "default_l2_arp_ttl_secs")]
    pub arp_ttl_secs: u64,
    /// Per-alert cooldown in seconds (`1..=86400`, default 300).
    #[serde(default = "default_l2_cooldown_secs")]
    pub cooldown_secs: u64,
}

fn parse_mac_strict(text: &str) -> Option<[u8; 6]> {
    if text.len() != 17 {
        return None;
    }
    let mut out = [0u8; 6];
    let mut count = 0usize;
    for part in text.split(':') {
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return None;
        }
        let slot = out.get_mut(count)?;
        *slot = u8::from_str_radix(part, 16).ok()?;
        count += 1;
    }
    (count == 6).then_some(out)
}

impl L2ServiceConfig {
    /// Validate and convert into an engine [`L2Config`].
    pub fn to_l2_config(&self) -> Result<L2Config, SensorError> {
        if self.gateway_ips.len() > MAX_L2_GATEWAY_IPS {
            return Err(error("l2_gateway_ips_too_many"));
        }
        if self.authorized_dhcp_servers.len() > MAX_L2_AUTHORIZED_SERVERS {
            return Err(error("l2_dhcp_servers_too_many"));
        }
        if self.authorized_ipv6_routers.len() > MAX_L2_AUTHORIZED_SERVERS {
            return Err(error("l2_ipv6_routers_too_many"));
        }
        if !(60..=86_400).contains(&self.arp_ttl_secs) {
            return Err(error("l2_arp_ttl_out_of_range"));
        }
        if !(1..=86_400).contains(&self.cooldown_secs) {
            return Err(error("l2_cooldown_out_of_range"));
        }
        let mut gateway_ips = BTreeSet::new();
        for raw in &self.gateway_ips {
            let ip: Ipv4Addr = raw.parse().map_err(|_| error("l2_gateway_ip_invalid"))?;
            if ip.to_string() != *raw {
                return Err(error("l2_gateway_ip_invalid"));
            }
            gateway_ips.insert(ip);
        }
        let mut authorized_dhcp_servers = Vec::with_capacity(self.authorized_dhcp_servers.len());
        for entry in &self.authorized_dhcp_servers {
            let ip: Ipv4Addr = entry.ip.parse().map_err(|_| error("l2_dhcp_ip_invalid"))?;
            if ip.to_string() != entry.ip {
                return Err(error("l2_dhcp_ip_invalid"));
            }
            let mac = match &entry.mac {
                Some(m) => Some(parse_mac_strict(m).ok_or_else(|| error("l2_mac_invalid"))?),
                None => None,
            };
            authorized_dhcp_servers.push(AuthorizedDhcpServer { ip, mac });
        }
        let mut authorized_ipv6_routers = Vec::with_capacity(self.authorized_ipv6_routers.len());
        for entry in &self.authorized_ipv6_routers {
            let ip: Ipv6Addr = entry.ip.parse().map_err(|_| error("l2_router_ip_invalid"))?;
            if ip.to_string() != entry.ip {
                return Err(error("l2_router_ip_invalid"));
            }
            let mac = match &entry.mac {
                Some(m) => Some(parse_mac_strict(m).ok_or_else(|| error("l2_mac_invalid"))?),
                None => None,
            };
            authorized_ipv6_routers.push(AuthorizedIpv6Router { ip, mac });
        }
        Ok(L2Config {
            gateway_ips,
            authorized_dhcp_servers,
            authorized_ipv6_routers,
            arp_ttl_secs: self.arp_ttl_secs,
            cooldown_secs: self.cooldown_secs,
        })
    }
}

fn error(code: &'static str) -> SensorError {
    SensorError::Service(code)
}

/// The whole configuration file.
///
/// `interface` and the two output paths are required; every limit has a default and a range. The
/// optional engine settings are the [`SensorConfig`] fields an operator can meaningfully choose;
/// each keeps the engine's own rule (it must be at least one). Flow timers and the mirrored-capture
/// duplicate filter keep their engine defaults: they have no existing bounds, and changing them
/// would change what a record means rather than how much the service holds.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfig {
    /// Plain interface name to capture on (1 to 15 bytes of letters, digits, `-`, `_`, `.`).
    pub interface: String,
    /// JSON-lines record file: one line per record exactly as the engine emits it.
    pub records: PathBuf,
    /// Small JSON health file, replaced atomically.
    pub health: PathBuf,
    /// Health rewrite interval in seconds (`1..=3600`).
    #[serde(default = "default_health_interval")]
    pub health_interval_secs: u64,
    /// Cap on one record file in bytes (`1 MiB..=4 GiB`); the current file is rotated before it
    /// would be exceeded.
    #[serde(default = "default_max_record_file_bytes")]
    pub max_record_file_bytes: u64,
    /// Rotated files kept beside the current one (`1..=16`).
    #[serde(default = "default_keep_rotated_files")]
    pub keep_rotated_files: usize,
    /// Maximum tracked flows (engine default when absent).
    #[serde(default)]
    pub max_flows: Option<usize>,
    /// Bytes of transient parser buffers across all flows (engine default when absent).
    #[serde(default)]
    pub parser_budget_bytes: Option<usize>,
    /// Pending DNS/HTTP halves before the touched flow is flushed (engine default when absent).
    #[serde(default)]
    pub max_pending_app: Option<usize>,
    /// No frame for this many seconds, with the link not down and no recent loss, is the `quiet`
    /// state in health and status (`10..=86400`, default 300). A warning, never a stop.
    #[serde(default = "default_quiet_after")]
    pub quiet_after_secs: u64,
    /// Optional directory for the files a manager on this host reads (`records` and its rotated
    /// files). Absent: every file is owner-only, exactly as before. Present: `records` must be
    /// directly in it; it must exist, belong to this account, carry the manager's group and have
    /// mode exactly `2750`, and the record files are `0640` with that group. `health` stays
    /// owner-only and may not be in it.
    #[serde(default)]
    pub shared_output_dir: Option<PathBuf>,
    /// Optional rotating JSON-lines sidecar for opt-in extended metadata
    /// (`spudguard.netsensor-extended.v1`): TLS JA4 + TLS 1.2 cert flags, QUIC Initial metadata,
    /// and passive L2 anomalies. Off when absent.
    #[serde(default)]
    pub extended_records: Option<PathBuf>,
    /// Opt-in: emit TLS JA4 fingerprints and TLS 1.2 structural certificate flags into
    /// `extended_records`. Requires `extended_records` to be set.
    #[serde(default)]
    pub emit_tls_ja4: bool,
    /// Opt-in: emit QUIC Long Header Initial metadata into `extended_records`. Requires
    /// `extended_records` to be set.
    #[serde(default)]
    pub emit_quic: bool,
    /// Opt-in: passive L2 anomaly detection (ARP spoof, rogue DHCPv4, rogue IPv6 RA) written to
    /// `extended_records`. Requires `extended_records` to be set and installs the opt-in L2 BPF
    /// filter in `run_live`.
    #[serde(default)]
    pub l2_anomaly: Option<L2ServiceConfig>,
}

/// A plain absolute directory path validated on raw OS bytes: starts with `/`, not `/` itself,
/// no NUL byte, and no empty (`//`), `.`, or `..` segments (including interior `.` segments that
/// `Path::components()` would otherwise normalize away).
fn plain_absolute_dir(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.len() <= 1 || bytes.first() != Some(&b'/') || bytes.contains(&0) {
        return false;
    }
    bytes
        .get(1..)
        .is_some_and(|rest| rest.split(|&b| b == b'/').all(|c| !c.is_empty() && c != b"." && c != b".."))
}

/// A plain absolute file path: no `..` or `.` component, non-empty filename, not `/`.
fn plain_absolute_file(path: &Path) -> bool {
    plain_absolute_dir(path) && path.file_name().is_some()
}

/// Resolved `(dev, ino)` of an existing directory (following symlinks on intermediate components).
fn resolved_dir_id(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

/// True when `a` and `b` are lexically equal or resolve to the same parent directory inode + basename.
fn paths_match_or_alias(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    let (Some(an), Some(bn), Some(ap), Some(bp)) = (a.file_name(), b.file_name(), a.parent(), b.parent()) else {
        return false;
    };
    an == bn && resolved_dir_id(ap).is_some_and(|aid| resolved_dir_id(bp) == Some(aid))
}

impl ServiceConfig {
    /// Refuse anything the sensor or the outputs cannot honour.
    pub fn validate(&self) -> Result<(), SensorError> {
        validate_interface(&self.interface)?;
        if !self.records.is_absolute() || !self.health.is_absolute() {
            return Err(error("output_path_not_absolute"));
        }
        if self.records.file_name().is_none() || self.health.file_name().is_none() {
            return Err(error("output_path_invalid"));
        }
        if self.records == self.health {
            return Err(error("output_paths_not_distinct"));
        }
        let status = status_path(&self.records);
        if status == self.records || status == self.health {
            return Err(error("output_paths_not_distinct"));
        }
        if !(MIN_QUIET_AFTER_SECS..=MAX_QUIET_AFTER_SECS).contains(&self.quiet_after_secs) {
            return Err(error("quiet_after_out_of_range"));
        }
        if !(MIN_HEALTH_INTERVAL_SECS..=MAX_HEALTH_INTERVAL_SECS).contains(&self.health_interval_secs) {
            return Err(error("health_interval_out_of_range"));
        }
        if !(MIN_MAX_RECORD_FILE_BYTES..=MAX_MAX_RECORD_FILE_BYTES).contains(&self.max_record_file_bytes) {
            return Err(error("record_file_limit_out_of_range"));
        }
        if !(1..=MAX_KEEP_ROTATED_FILES).contains(&self.keep_rotated_files) {
            return Err(error("keep_rotated_files_out_of_range"));
        }
        for value in [self.max_flows, self.parser_budget_bytes, self.max_pending_app].into_iter().flatten() {
            if value == 0 {
                return Err(error("engine_limit_out_of_range"));
            }
        }
        let any_extended = self.emit_tls_ja4 || self.emit_quic || self.l2_anomaly.is_some();
        if any_extended && self.extended_records.is_none() {
            return Err(error("extended_records_required"));
        }
        if let Some(l2) = &self.l2_anomaly {
            l2.to_l2_config()?;
        }
        if let Some(ext) = &self.extended_records {
            if !ext.is_absolute() {
                return Err(error("output_path_not_absolute"));
            }
            if !plain_absolute_file(ext) {
                return Err(error("output_path_invalid"));
            }
            let status_tmp = status.file_name().map(|name| {
                let mut tmp = std::ffi::OsString::from(".");
                tmp.push(name);
                tmp.push(".tmp");
                status.with_file_name(tmp)
            });
            let health_tmp_prefix = self.health.file_name().map(|name| {
                let mut tmp = std::ffi::OsString::from(".");
                tmp.push(name);
                tmp.push(".tmp");
                tmp
            });
            let collides_reserved = |candidate: &Path| -> bool {
                if paths_match_or_alias(candidate, &self.records)
                    || paths_match_or_alias(candidate, &self.health)
                    || paths_match_or_alias(candidate, &status)
                {
                    return true;
                }
                if status_tmp.as_deref().is_some_and(|st| paths_match_or_alias(candidate, st)) {
                    return true;
                }
                if let (Some(hp), Some(cp), Some(prefix), Some(cname)) = (
                    self.health.parent(),
                    candidate.parent(),
                    health_tmp_prefix.as_deref(),
                    candidate.file_name(),
                ) {
                    let same_dir =
                        hp == cp || resolved_dir_id(hp).is_some_and(|hid| resolved_dir_id(cp) == Some(hid));
                    if same_dir && cname.as_encoded_bytes().starts_with(prefix.as_encoded_bytes()) {
                        return true;
                    }
                }
                false
            };
            if collides_reserved(ext) {
                return Err(error("output_paths_not_distinct"));
            }
            for index in 1..=self.keep_rotated_files {
                let rec_rot = rotated_path(&self.records, index)?;
                let ext_rot = rotated_path(ext, index)?;
                if paths_match_or_alias(ext, &rec_rot) || collides_reserved(&ext_rot) {
                    return Err(error("output_paths_not_distinct"));
                }
                for other_idx in 1..=self.keep_rotated_files {
                    let other_rec_rot = rotated_path(&self.records, other_idx)?;
                    if paths_match_or_alias(&ext_rot, &other_rec_rot) {
                        return Err(error("output_paths_not_distinct"));
                    }
                }
            }
        }
        if let Some(shared) = &self.shared_output_dir {
            if !plain_absolute_dir(shared) {
                return Err(error("shared_output_dir_invalid"));
            }
            if self.records.parent() != Some(shared.as_path()) {
                return Err(error("records_not_in_shared_output_dir"));
            }
            // Extended records stay strictly private (0600, O_NOFOLLOW) outside the shared group-readable dir.
            if let Some(ext) = &self.extended_records
                && ext.starts_with(shared)
            {
                return Err(error("extended_records_in_shared_output_dir"));
            }
            if let Some(private) = self.health.parent() {
                if private.starts_with(shared) {
                    return Err(error("private_file_in_shared_output_dir"));
                }
                if shared.starts_with(private) {
                    return Err(error("shared_output_dir_inside_state_dir"));
                }
            }
        }
        Ok(())
    }

    /// With `shared_output_dir` set: check the directory (owner, mode `2750`, not a symbolic link,
    /// not the health file's directory or inside it) and the record files already in it (current
    /// and rotated: `0640`, the directory's group). `Ok(None)` when the setting is absent; nothing
    /// is opened or created either way.
    pub fn check_shared_output(&self) -> Result<Option<SharedOutputDir>, SensorError> {
        let Some(path) = &self.shared_output_dir else {
            return Ok(None);
        };
        let dir = check_shared_output_dir(path)?;
        let mut private: Vec<&Path> = self.health.parent().into_iter().collect();
        if let Some(ext_parent) = self.extended_records.as_deref().and_then(Path::parent) {
            private.push(ext_parent);
        }
        dir.check_outside(&private)?;
        dir.check_existing(&self.records)?;
        for index in 1..=self.keep_rotated_files {
            dir.check_existing(&rotated_path(&self.records, index)?)?;
        }
        Ok(Some(dir))
    }

    /// Read and validate one configuration file. The path must be absolute; the file must be
    /// regular, owned by root or the current user, and not group- or world-writable.
    pub fn load(path: &Path) -> Result<Self, SensorError> {
        if !path.is_absolute() {
            return Err(error("config_path_not_absolute"));
        }
        let (bytes, _digest) = spud_store::fs::read_trusted_config(path, MAX_CONFIG_BYTES)
            .map_err(|_| error("config_read_failed"))?;
        let cfg: ServiceConfig = spud_proto::from_slice(&bytes, &spud_proto::strict::Limits::EVENT)
            .map_err(|_| error("config_parse_failed"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// The engine configuration this file describes for the given own-host MAC.
    pub fn sensor_config(&self, own_mac: MacAddr) -> SensorConfig {
        let mut cfg = SensorConfig::new(own_mac);
        if let Some(value) = self.max_flows {
            cfg.max_flows = value;
        }
        if let Some(value) = self.parser_budget_bytes {
            cfg.parser_budget_bytes = value;
        }
        if let Some(value) = self.max_pending_app {
            cfg.max_pending_app = value;
        }
        cfg.interface = interface_label(&self.interface);
        cfg.emit_tls_ja4 = self.emit_tls_ja4;
        cfg.emit_quic = self.emit_quic;
        cfg.l2_anomaly = self.l2_anomaly.as_ref().and_then(|l2| l2.to_l2_config().ok());
        cfg
    }
}

/// A plain interface name: no path, no wildcard, no "any".
fn validate_interface(name: &str) -> Result<(), SensorError> {
    let plain = !name.is_empty()
        && name.len() <= MAX_INTERFACE_NAME
        && name != "any"
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
    if plain { Ok(()) } else { Err(error("interface_invalid")) }
}

/// What a stopped loop ended with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndReason {
    /// The stop handle was set (SIGTERM or SIGINT for the service).
    Stopped,
    /// The source reported a clean end of input.
    SourceClosed,
    /// The packet source failed; the sensor faults and the run is a failure.
    SourceFailed,
    /// The record sink failed; the sensor faults and the run is a failure.
    SinkFailed,
    /// The health file could not be written; the run is a failure.
    HealthFailed,
}

/// Mode the shared output directory must have, exactly: set-group-id, owner `rwx`, group `r-x`,
/// nothing for others (the same arrangement as `spud-feedsd`'s output directory).
pub const SHARED_OUTPUT_DIR_MODE: u32 = 0o2750;
/// Mode every file this service writes in the shared output directory has, exactly.
pub const SHARED_OUTPUT_FILE_MODE: u32 = 0o640;

/// What [`check_shared_output_dir`] found: a real directory owned by this account, mode exactly
/// [`SHARED_OUTPUT_DIR_MODE`]. `gid` is the group the installer gave it (the manager's group); this
/// service never chooses, creates or looks up that group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedOutputDir {
    /// The configured directory.
    pub path: PathBuf,
    /// Owner (always this account).
    pub uid: u32,
    /// The directory's group; files created in it get this group from the set-group-id bit.
    pub gid: u32,
    /// Permission bits, including the set-group-id bit (always [`SHARED_OUTPUT_DIR_MODE`]).
    pub mode: u32,
    dev: u64,
    ino: u64,
}

/// Check the shared output directory with `lstat` only: it must exist, not be a symbolic link,
/// be a directory owned by this account, and have mode exactly `2750`. Each refusal has its own
/// code.
pub fn check_shared_output_dir(path: &Path) -> Result<SharedOutputDir, SensorError> {
    use std::os::unix::fs::MetadataExt;
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => {
            return Err(error("shared_output_dir_missing"));
        }
        Err(_) => return Err(error("shared_output_dir_unreadable")),
    };
    if meta.file_type().is_symlink() {
        return Err(error("shared_output_dir_symlink"));
    }
    if !meta.is_dir() {
        return Err(error("shared_output_dir_not_directory"));
    }
    if meta.uid() != spud_store::fs::current_uid() {
        return Err(error("shared_output_dir_wrong_owner"));
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o022 != 0 {
        return Err(error("shared_output_dir_group_writable"));
    }
    if mode != SHARED_OUTPUT_DIR_MODE {
        return Err(error("shared_output_dir_mode"));
    }
    Ok(SharedOutputDir { path: path.to_path_buf(), uid: meta.uid(), gid: meta.gid(), mode, dev: meta.dev(), ino: meta.ino() })
}

impl SharedOutputDir {
    /// Refuse when this directory is one of `private_dirs`, lies inside one of them, OR contains
    /// any of `private_dirs` (including through symlinks or alternate path spellings), compared by
    /// resolved device and inode in both ancestor directions.
    pub fn check_outside(&self, private_dirs: &[&Path]) -> Result<(), SensorError> {
        use std::os::unix::fs::MetadataExt;
        let mut private = Vec::new();
        for dir in private_dirs {
            if let Ok(meta) = std::fs::metadata(dir) {
                private.push((meta.dev(), meta.ino()));
            }
        }
        if private.contains(&(self.dev, self.ino)) {
            return Err(error("shared_output_dir_inside_state_dir"));
        }
        for ancestor in self.path.ancestors().skip(1) {
            if let Ok(meta) = std::fs::metadata(ancestor)
                && private.contains(&(meta.dev(), meta.ino()))
            {
                return Err(error("shared_output_dir_inside_state_dir"));
            }
        }
        if let Ok(canon_shared) = std::fs::canonicalize(&self.path) {
            for ancestor in canon_shared.ancestors().skip(1) {
                if let Ok(meta) = std::fs::metadata(ancestor)
                    && private.contains(&(meta.dev(), meta.ino()))
                {
                    return Err(error("shared_output_dir_inside_state_dir"));
                }
            }
        }
        // Reverse direction: refuse if any private directory resolves inside `self` (directly or
        // via an ancestor symlink / alternate spelling).
        for dir in private_dirs {
            for ancestor in dir.ancestors() {
                if let Ok(meta) = std::fs::metadata(ancestor)
                    && (meta.dev(), meta.ino()) == (self.dev, self.ino)
                {
                    return Err(error("private_file_in_shared_output_dir"));
                }
            }
            if let Ok(canon) = std::fs::canonicalize(dir) {
                for ancestor in canon.ancestors() {
                    if let Ok(meta) = std::fs::metadata(ancestor)
                        && (meta.dev(), meta.ino()) == (self.dev, self.ino)
                    {
                        return Err(error("private_file_in_shared_output_dir"));
                    }
                }
            }
        }
        Ok(())
    }

    /// Check one existing file in this directory (from `lstat`): a single-link regular file owned
    /// by this account, with this directory's group and mode exactly `0640`.
    pub fn check_file(&self, meta: &std::fs::Metadata) -> Result<(), SensorError> {
        use std::os::unix::fs::MetadataExt;
        if meta.file_type().is_symlink() || !meta.is_file() || meta.nlink() != 1 {
            return Err(error("shared_output_file_unsafe"));
        }
        if meta.uid() != self.uid {
            return Err(error("shared_output_file_wrong_owner"));
        }
        let mode = meta.mode() & 0o7777;
        if mode & 0o022 != 0 {
            return Err(error("shared_output_file_group_writable"));
        }
        if mode != SHARED_OUTPUT_FILE_MODE {
            return Err(error("shared_output_file_mode"));
        }
        if meta.gid() != self.gid {
            return Err(error("shared_output_file_wrong_group"));
        }
        Ok(())
    }

    /// Check `path` if it exists (`lstat` only). `Ok(false)` when there is nothing there.
    pub fn check_existing(&self, path: &Path) -> Result<bool, SensorError> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => self.check_file(&meta).map(|()| true),
            Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err(error("shared_output_file_unsafe")),
        }
    }

    /// Replace `path` (a file directly in this directory) with `bytes` atomically: a fresh temporary
    /// `.<name>.tmp` beside it is created with `O_CREAT|O_EXCL` (never following a link), set to
    /// exactly `0640`, checked like every file here (owner, group from the set-group-id bit),
    /// written, synced, then renamed over `path`, and the directory is synced. A stale temporary
    /// from an interrupted write is removed first.
    pub fn replace_file(&self, path: &Path, bytes: &[u8]) -> Result<(), SensorError> {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        if path.parent() != Some(self.path.as_path()) {
            return Err(error("shared_output_file_outside_dir"));
        }
        let name = path.file_name().ok_or_else(|| error("status_write_failed"))?;
        let mut tmp_name = std::ffi::OsString::from(".");
        tmp_name.push(name);
        tmp_name.push(".tmp");
        let tmp = self.path.join(tmp_name);
        match std::fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(error("status_write_failed")),
        }
        let written = (|| {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(SHARED_OUTPUT_FILE_MODE)
                .open(&tmp)
                .map_err(|_| error("status_write_failed"))?;
            file.set_permissions(std::fs::Permissions::from_mode(SHARED_OUTPUT_FILE_MODE))
                .map_err(|_| error("status_write_failed"))?;
            self.check_file(&file.metadata().map_err(|_| error("status_write_failed"))?)?;
            file.write_all(bytes).map_err(|_| error("status_write_failed"))?;
            file.sync_all().map_err(|_| error("status_write_failed"))?;
            drop(file);
            std::fs::rename(&tmp, path).map_err(|_| error("status_write_failed"))?;
            spud_store::fs::sync_dir(&self.path).map_err(|_| error("status_write_failed"))
        })();
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        written
    }

    /// Open `path` (a file directly in this directory) for appending. An existing file must pass
    /// [`Self::check_file`] and still be the same inode once open. A missing file is created with
    /// `O_CREAT|O_EXCL` (which never follows a symbolic link), then set to exactly `0640` whatever
    /// the umask; its group comes from the directory's set-group-id bit and is checked, never
    /// changed. The directory is synced after a create.
    pub fn open_append(&self, path: &Path) -> Result<std::fs::File, SensorError> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        if path.parent() != Some(self.path.as_path()) {
            return Err(error("shared_output_file_outside_dir"));
        }
        let file = match std::fs::symlink_metadata(path) {
            Ok(before) => {
                self.check_file(&before)?;
                let file = std::fs::OpenOptions::new()
                    .append(true)
                    .open(path)
                    .map_err(|_| error("record_file_open_failed"))?;
                let opened = file.metadata().map_err(|_| error("record_file_open_failed"))?;
                if (opened.dev(), opened.ino()) != (before.dev(), before.ino()) {
                    return Err(error("shared_output_file_unsafe"));
                }
                file
            }
            Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => {
                let file = std::fs::OpenOptions::new()
                    .append(true)
                    .create_new(true)
                    .mode(SHARED_OUTPUT_FILE_MODE)
                    .open(path)
                    .map_err(|_| error("record_file_open_failed"))?;
                file.set_permissions(std::fs::Permissions::from_mode(SHARED_OUTPUT_FILE_MODE))
                    .map_err(|_| error("record_file_open_failed"))?;
                spud_store::fs::sync_dir(&self.path).map_err(|_| error("record_file_open_failed"))?;
                file
            }
            Err(_) => return Err(error("record_file_open_failed")),
        };
        self.check_file(&file.metadata().map_err(|_| error("record_file_open_failed"))?)?;
        Ok(file)
    }
}

/// An append-only output descriptor: the owner-only kind (`0600`, through `spud-store`) or the
/// group-readable kind in a [`SharedOutputDir`] (`0640`).
#[derive(Debug)]
pub enum OutputFile {
    /// Owner-only file in a private directory.
    Private(spud_store::fs::PrivateAppend),
    /// Group-readable file in the shared output directory.
    Shared(std::fs::File),
}

impl OutputFile {
    /// Ask the kernel to persist what was written.
    pub fn sync_all(&self) -> std::io::Result<()> {
        match self {
            OutputFile::Private(file) => file.sync_all(),
            OutputFile::Shared(file) => file.sync_all(),
        }
    }
}

impl std::io::Write for OutputFile {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            OutputFile::Private(file) => file.write(buf),
            OutputFile::Shared(file) => file.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            OutputFile::Private(file) => file.flush(),
            OutputFile::Shared(file) => file.flush(),
        }
    }
}

/// What rotation removed since start. Rotation does not know how far the reader got, so these are
/// records that may not have been read; the reader compares them with its own position.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RemovedRecords {
    /// Rotated files removed.
    pub files: u64,
    /// Lines (records) in those files.
    pub records: u64,
    /// Bytes in those files.
    pub bytes: u64,
    /// Removed files whose lines could not be counted (their bytes are still in `bytes`).
    pub uncounted_files: u64,
}

/// Most bytes read to count the lines of a removed file written before this process started.
const MAX_COUNT_BYTES: u64 = MAX_MAX_RECORD_FILE_BYTES;

/// Lines in a file, read in 64 KiB pieces, at most [`MAX_COUNT_BYTES`]. `None` when it cannot be read.
fn count_lines(path: &Path) -> Option<u64> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?.take(MAX_COUNT_BYTES);
    let mut buf = vec![0u8; 64 * 1024];
    let mut lines = 0u64;
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            return Some(lines);
        }
        let read = buf.get(..n)?;
        lines = lines.saturating_add(read.iter().filter(|b| **b == b'\n').count() as u64);
    }
}

/// Destination for opt-in canonical `spudguard.netsensor-extended.v1` JSON lines.
pub trait ExtendedSink {
    /// Append one canonical JSON object line (without trailing newline).
    fn append_extended(&mut self, canonical_json: &[u8]) -> Result<(), SinkError>;
    /// Ask the kernel to persist what was written; called once when a run ends.
    fn sync_extended(&mut self) -> Result<(), SinkError> {
        Ok(())
    }
}

impl ExtendedSink for RotatingRecordFile {
    fn append_extended(&mut self, canonical_json: &[u8]) -> Result<(), SinkError> {
        self.append_line(canonical_json)
    }

    fn sync_extended(&mut self) -> Result<(), SinkError> {
        <Self as RecordOutput>::sync_output(self)
    }
}

/// What the health file needs from the record output.
pub trait RecordOutput: RecordSink {
    /// Record lines written since start.
    fn lines_written(&self) -> u64 {
        0
    }
    /// Bytes in the file currently being appended to.
    fn bytes_current(&self) -> u64 {
        0
    }
    /// Rotations performed since start.
    fn rotations(&self) -> u64 {
        0
    }
    /// Ask the kernel to persist what was written; called once when a run ends.
    fn sync_output(&mut self) -> Result<(), SinkError> {
        Ok(())
    }
    /// What rotation removed since start.
    fn removed(&self) -> RemovedRecords {
        RemovedRecords::default()
    }
}

/// Bounded, rotating JSON-lines record file: owner-only (`0600`, [`RotatingRecordFile::open`]) or,
/// in a shared output directory, `0640` with the directory's group
/// ([`RotatingRecordFile::open_shared`]).
///
/// A line is appended whole: `max_bytes` is checked before each line, so a record is never split
/// across two files. When the next line would not fit, the current file is renamed to `<name>.1`
/// (older ones shift to `.2` … and the oldest beyond `keep` is removed), the directory is synced,
/// and a fresh file of the same kind is started. The cap plus the keep count is the hard disk bound: at
/// most `max_bytes * (keep + 1)` bytes of records exist at any time.
#[derive(Debug)]
pub struct RotatingRecordFile {
    path: PathBuf,
    max_bytes: u64,
    keep: usize,
    file: Option<OutputFile>,
    shared: Option<SharedOutputDir>,
    bytes: u64,
    lines: u64,
    rotations: u64,
    failed: bool,
    /// Lines in the current file (index 0) and in `.1` to `.keep`, when this process knows them
    /// all; `None` for a file that holds lines from before start. Exactly `keep + 1` entries.
    file_lines: std::collections::VecDeque<Option<u64>>,
    removed: RemovedRecords,
}

impl RotatingRecordFile {
    fn known_lines(keep: usize, current_bytes: u64) -> std::collections::VecDeque<Option<u64>> {
        let mut lines = std::collections::VecDeque::with_capacity(keep.saturating_add(1));
        lines.push_back((current_bytes == 0).then_some(0));
        for _ in 0..keep {
            lines.push_back(None);
        }
        lines
    }
    /// Open (or create) the record file `0600` in an owner-only directory. Symlinks and unsafe
    /// parents are refused by `spud-store`. `max_bytes` and `keep` must already be in range.
    pub fn open(path: &Path, max_bytes: u64, keep: usize) -> Result<Self, SensorError> {
        if !(MIN_MAX_RECORD_FILE_BYTES..=MAX_MAX_RECORD_FILE_BYTES).contains(&max_bytes)
            || !(1..=MAX_KEEP_ROTATED_FILES).contains(&keep)
        {
            return Err(error("record_file_limit_out_of_range"));
        }
        let file = spud_store::fs::open_private_append(path).map_err(|_| error("record_file_open_failed"))?;
        let meta = file.metadata().map_err(|_| error("record_file_open_failed"))?;
        let mut file = OutputFile::Private(file);
        let bytes = end_torn_line(path, &mut file, &meta)?;
        Ok(RotatingRecordFile {
            path: path.to_path_buf(),
            max_bytes,
            keep,
            file: Some(file),
            shared: None,
            bytes,
            lines: 0,
            rotations: 0,
            failed: false,
            file_lines: Self::known_lines(keep, bytes),
            removed: RemovedRecords::default(),
        })
    }

    /// Open (or create) the record file `0640` directly in the checked shared output directory.
    /// The current file and every rotated file already there (`.1` to `.keep`) must pass
    /// [`SharedOutputDir::check_file`]; each file created later, at start or after a rotation,
    /// is `0640` with the directory's group. Rotation renames, so a rotated file keeps its inode,
    /// mode and group: the manager's follower finds it by identity and can still read it.
    pub fn open_shared(path: &Path, max_bytes: u64, keep: usize, dir: &SharedOutputDir) -> Result<Self, SensorError> {
        if !(MIN_MAX_RECORD_FILE_BYTES..=MAX_MAX_RECORD_FILE_BYTES).contains(&max_bytes)
            || !(1..=MAX_KEEP_ROTATED_FILES).contains(&keep)
        {
            return Err(error("record_file_limit_out_of_range"));
        }
        for index in 1..=keep {
            dir.check_existing(&rotated_path(path, index)?)?;
        }
        let file = dir.open_append(path)?;
        let meta = file.metadata().map_err(|_| error("record_file_open_failed"))?;
        let mut file = OutputFile::Shared(file);
        let bytes = end_torn_line(path, &mut file, &meta)?;
        Ok(RotatingRecordFile {
            path: path.to_path_buf(),
            max_bytes,
            keep,
            file: Some(file),
            shared: Some(dir.clone()),
            bytes,
            lines: 0,
            rotations: 0,
            failed: false,
            file_lines: Self::known_lines(keep, bytes),
            removed: RemovedRecords::default(),
        })
    }

    /// Append one already-encoded line (no trailing newline) without splitting it.
    pub fn append_line(&mut self, bytes: &[u8]) -> Result<(), SinkError> {
        if self.failed {
            return Err(SinkError::Failed);
        }
        let mut line = Vec::with_capacity(bytes.len() + 1);
        line.extend_from_slice(bytes);
        line.push(b'\n');
        let len = u64::try_from(line.len()).map_err(|_| SinkError::Failed)?;
        if len > self.max_bytes {
            // A single record larger than the whole file budget cannot be written whole, and a
            // split line would be unreadable: refuse the record and fail the sink.
            self.failed = true;
            return Err(SinkError::Failed);
        }
        if self.bytes > 0 && self.bytes.saturating_add(len) > self.max_bytes {
            let rotated = self.rotate();
            if rotated.is_err() {
                self.failed = true;
                return Err(SinkError::Failed);
            }
        }
        let Some(file) = self.file.as_mut() else {
            self.failed = true;
            return Err(SinkError::Failed);
        };
        if file.write_all(&line).is_err() {
            self.failed = true;
            return Err(SinkError::Failed);
        }
        self.bytes = self.bytes.saturating_add(len);
        self.lines = self.lines.saturating_add(1);
        if let Some(Some(current)) = self.file_lines.front_mut() {
            *current = current.saturating_add(1);
        }
        Ok(())
    }

    /// What rotation removed since start.
    pub fn removed(&self) -> RemovedRecords {
        self.removed
    }

    /// Rotations performed since start.
    pub fn rotations(&self) -> u64 {
        self.rotations
    }

    /// The configured path of the file currently being appended to.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn rotate(&mut self) -> Result<(), SensorError> {
        // Close our descriptor first so the rename never leaves two writers on one inode.
        self.file = None;
        let dir = self.path.parent().ok_or_else(|| error("record_file_rotate_failed"))?;
        let oldest = rotated_path(&self.path, self.keep)?;
        // Count what is about to be removed: rotation cannot know whether it was read.
        let oldest_size = std::fs::symlink_metadata(&oldest).ok().filter(std::fs::Metadata::is_file).map(|m| m.len());
        let oldest_lines = match (oldest_size, self.file_lines.back().copied().flatten()) {
            (None, _) => None,
            (Some(_), Some(known)) => Some(known),
            (Some(_), None) => count_lines(&oldest),
        };
        match std::fs::remove_file(&oldest) {
            Ok(()) => {
                if let Some(size) = oldest_size {
                    let removed = &mut self.removed;
                    removed.files = removed.files.saturating_add(1);
                    removed.bytes = removed.bytes.saturating_add(size);
                    match oldest_lines {
                        Some(lines) => removed.records = removed.records.saturating_add(lines),
                        None => removed.uncounted_files = removed.uncounted_files.saturating_add(1),
                    }
                }
            }
            Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(error("record_file_rotate_failed")),
        }
        for index in (1..self.keep).rev() {
            let from = rotated_path(&self.path, index)?;
            let to = rotated_path(&self.path, index + 1)?;
            match std::fs::rename(&from, &to) {
                // A missing older file is not a failure: it only means fewer rotations happened.
                Ok(()) => {}
                Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(error("record_file_rotate_failed")),
            }
        }
        let first = rotated_path(&self.path, 1)?;
        std::fs::rename(&self.path, &first).map_err(|_| error("record_file_rotate_failed"))?;
        spud_store::fs::sync_dir(dir).map_err(|_| error("record_file_rotate_failed"))?;
        let file = match &self.shared {
            Some(shared) => {
                OutputFile::Shared(shared.open_append(&self.path).map_err(|_| error("record_file_reopen_failed"))?)
            }
            None => OutputFile::Private(
                spud_store::fs::open_private_append(&self.path).map_err(|_| error("record_file_reopen_failed"))?,
            ),
        };
        self.file = Some(file);
        self.bytes = 0;
        self.rotations = self.rotations.saturating_add(1);
        // `.keep` is gone, every other file moved up one, and the new current file is empty.
        self.file_lines.pop_back();
        self.file_lines.push_front(Some(0));
        Ok(())
    }
}

/// End a line an earlier run left cut short at the end of the record file, and return the file's
/// length. A full disk or a crash can stop a run in the middle of a line; appended to as it was,
/// the next run's first record was glued to the fragment, and the reader, which refuses a line that
/// is not one whole record, lost that record too. `meta` is the opened file's: the file read here
/// must be the same one.
fn end_torn_line(path: &Path, file: &mut OutputFile, meta: &std::fs::Metadata) -> Result<u64, SensorError> {
    use std::os::unix::fs::{FileExt, MetadataExt};
    let failed = || error("record_file_open_failed");
    let len = meta.len();
    let Some(last_at) = len.checked_sub(1) else { return Ok(0) };
    let reader = spud_store::fs::open_regular_reader(path).map_err(|_| failed())?;
    let seen = reader.metadata().map_err(|_| failed())?;
    if (seen.dev(), seen.ino()) != (meta.dev(), meta.ino()) {
        return Err(failed());
    }
    let mut last = [0u8];
    reader.read_exact_at(&mut last, last_at).map_err(|_| failed())?;
    if last == *b"\n" {
        return Ok(len);
    }
    file.write_all(b"\n").map_err(|_| failed())?;
    Ok(len.saturating_add(1))
}

/// `<name>.<index>`, the rotated sibling of `path`.
fn rotated_path(path: &Path, index: usize) -> Result<PathBuf, SensorError> {
    let name = path.file_name().ok_or_else(|| error("record_file_rotate_failed"))?;
    let mut rotated = name.to_os_string();
    rotated.push(format!(".{index}"));
    Ok(path.with_file_name(rotated))
}

impl Drop for RotatingRecordFile {
    fn drop(&mut self) {
        // The descriptor is unbuffered; this only asks the kernel to persist what was written.
        if let Some(file) = &self.file {
            let _ = file.sync_all();
        }
    }
}

impl RecordSink for RotatingRecordFile {
    fn accept(&mut self, _record: &Record, canonical_json: &[u8]) -> Result<(), SinkError> {
        self.append_line(canonical_json)
    }
}

impl RecordOutput for RotatingRecordFile {
    fn lines_written(&self) -> u64 {
        self.lines
    }

    fn bytes_current(&self) -> u64 {
        self.bytes
    }

    fn rotations(&self) -> u64 {
        self.rotations
    }

    fn sync_output(&mut self) -> Result<(), SinkError> {
        match self.file.as_ref() {
            Some(file) => file.sync_all().map_err(|_| SinkError::Failed),
            None => Err(SinkError::Failed),
        }
    }

    fn removed(&self) -> RemovedRecords {
        self.removed
    }
}

/// The health record. Replaced as a whole, never appended. Counts, codes and the configured
/// interface name only: no address, host name, URL, header, certificate or payload.
#[derive(Clone, Debug, Serialize)]
pub struct HealthRecord {
    /// Generation time (Unix seconds).
    pub generated_at_unix: u64,
    /// Process start time (Unix seconds).
    pub started_at_unix: u64,
    /// Process id.
    pub pid: u32,
    /// The configured interface name.
    pub interface: String,
    /// True in the final record written at shutdown.
    pub stopped: bool,
    /// Frames the engine read from the source.
    pub frames_seen: u64,
    /// Connection records emitted.
    pub records_conn: u64,
    /// DNS records emitted.
    pub records_dns: u64,
    /// TLS records emitted.
    pub records_tls: u64,
    /// HTTP records emitted.
    pub records_http: u64,
    /// Records emitted in total.
    pub records_emitted: u64,
    /// Whether the source reports kernel loss at all; `false` means loss is not observable, not
    /// that there was none.
    pub capture_loss_observable: bool,
    /// Kernel-reported dropped packets (meaningful only when observable).
    pub capture_dropped_total: u64,
    /// Statistics reports in which the kernel's drop count rose (each is one loss event).
    pub capture_loss_events: u64,
    /// Wall time (Unix seconds) at which the last loss event was seen (`null` before any).
    pub last_capture_loss_at_unix: Option<u64>,
    /// True while the last loss event is less than five minutes old: capture runs but is degraded.
    pub capture_loss_recent: bool,
    /// Capture-loss lines written to the log (at most one per ten minutes).
    pub capture_loss_log_lines: u64,
    /// Every loss indicator the engine exposes, including zeros.
    pub loss_indicators: BTreeMap<&'static str, u64>,
    /// True when any loss indicator is nonzero.
    pub degraded: bool,
    /// The engine's sticky fault code, if any.
    pub fault: Option<&'static str>,
    /// Seconds since the last frame read (`null` before the first one).
    pub seconds_since_last_frame: Option<u64>,
    /// Record lines written across the current and rotated files.
    pub record_lines_written: u64,
    /// Bytes in the current record file.
    pub record_bytes_current: u64,
    /// Record-file rotations performed.
    pub rotations: u64,
    /// Last error code, if any. Never contains addresses, names or file content.
    pub last_error: Option<&'static str>,
    /// One word for a watcher (see [`capture_state`]): `running`, `degraded`, `quiet`, `blind`,
    /// `stopped` or `faulted`.
    pub capture_state: &'static str,
    /// The capture link's state (see [`LinkState`]); `not_checked` without a probe.
    pub link_state: &'static str,
    /// Seconds since the capture statistics were last read (`null` before the first read).
    pub seconds_since_capture_stats: Option<u64>,
    /// Failed writes of the status record (it is retried at the next interval; capture goes on).
    pub status_write_failures: u64,
    /// Wire bytes of IP fragments, which are counted (`loss_indicators.decode_fragments`) but not
    /// reassembled, so their traffic is in no record.
    pub fragment_bytes: u64,
    /// Decoded frames with an IPv4-mapped IPv6 address, kept as IPv6 (information, not loss).
    pub ipv4_mapped_frames: u64,
    /// Rotated record files removed since start (rotation does not know whether they were read).
    pub rotated_files_removed: u64,
    /// Records (lines) in those files.
    pub rotated_records_removed: u64,
    /// Bytes in those files.
    pub rotated_bytes_removed: u64,
    /// Opt-in extended sidecar sink counters (`None` and omitted when `extended_records` is off).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extended: Option<ExtendedHealth>,
}

/// Opt-in health counters for the private `spudguard.netsensor-extended.v1` sidecar sink.
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct ExtendedHealth {
    /// Extended records successfully appended to the private sidecar file.
    pub written: u64,
    /// Extended records dropped before sink handoff because `extended_outbox` hit its cap.
    pub dropped: u64,
    /// Append errors encountered by the extended sidecar sink.
    pub write_failures: u64,
    /// Flush/sync errors encountered by the extended sidecar sink.
    pub sync_failures: u64,
    /// True when any extended record was dropped or failed to write/sync.
    pub degraded: bool,
}

/// The status record (`netsensor-status.json` beside the record file, same access). Rewritten
/// atomically every `interval_secs` and once at the end. Counts, codes and the interface name only.
#[derive(Clone, Debug, Serialize)]
pub struct StatusRecord {
    /// Always [`STATUS_SCHEMA`].
    pub schema: &'static str,
    /// Generation time (Unix seconds). Older than a few `interval_secs`: the sensor is dead.
    pub generated_at_unix: u64,
    /// Process start time (Unix seconds).
    pub started_at_unix: u64,
    /// How often this record is rewritten, in seconds.
    pub interval_secs: u64,
    /// The configured interface name.
    pub interface: String,
    /// See [`capture_state`].
    pub state: &'static str,
    /// See [`LinkState`].
    pub link_state: &'static str,
    /// Frames read since start.
    pub frames_seen: u64,
    /// Wall time of the last frame read (`null` before the first one).
    pub last_frame_at_unix: Option<u64>,
    /// Seconds since the last frame (`null` before the first one).
    pub seconds_since_last_frame: Option<u64>,
    /// The configured quiet threshold, in seconds.
    pub quiet_after_secs: u64,
    /// Whether the source reports kernel loss at all.
    pub capture_loss_observable: bool,
    /// Seconds since the capture statistics were last read (`null` before the first read).
    pub seconds_since_capture_stats: Option<u64>,
    /// Kernel-reported dropped packets since start.
    pub capture_dropped_total: u64,
    /// Statistics reads in which the drop count rose.
    pub capture_loss_events: u64,
    /// Wall time of the last loss event (`null` before any).
    pub last_capture_loss_at_unix: Option<u64>,
    /// True while the last loss event is less than five minutes old.
    pub capture_loss_recent: bool,
    /// The engine's sticky fault code, if any.
    pub fault: Option<&'static str>,
    /// Rotated record files removed since start: the reader compares this with its own position.
    pub rotated_files_removed: u64,
    /// Records (lines) in those files.
    pub rotated_records_removed: u64,
    /// Removed files whose lines could not be counted.
    pub rotated_files_uncounted: u64,
    /// Times the wall clock was seen to step back (open flows were finalized and time resynced).
    pub clock_steps_back: u64,
    /// IP fragments seen since start. They are not reassembled: their traffic is in no flow.
    pub fragments_seen: u64,
    /// Wire bytes of those fragments.
    pub fragment_bytes: u64,
    /// Wall time at which new fragments were last noticed (at health-interval resolution).
    pub last_fragment_at_unix: Option<u64>,
}

/// Writes the status record: owner-only beside private records, or `0640` with the directory's
/// group beside shared ones.
#[derive(Debug)]
pub struct StatusWriter {
    path: PathBuf,
    shared: Option<SharedOutputDir>,
}

impl StatusWriter {
    /// The writer for this configuration's record file.
    pub fn new(records: &Path, shared: Option<SharedOutputDir>) -> Self {
        StatusWriter { path: status_path(records), shared }
    }

    /// Replace the status file with this record.
    pub fn write(&self, status: &StatusRecord) -> Result<(), SensorError> {
        let bytes = serde_json::to_vec(status).map_err(|_| error("status_encode_failed"))?;
        match &self.shared {
            Some(dir) => dir.replace_file(&self.path, &bytes),
            None => {
                spud_store::fs::write_private_file_atomic(&self.path, &bytes).map_err(|_| error("status_write_failed"))
            }
        }
    }
}

/// Writes the health file: a fresh `0600` temporary in the same directory, fsync, rename, fsync of
/// the directory (through `spud_store::fs::write_private_file_atomic`).
#[derive(Debug)]
pub struct HealthWriter {
    path: PathBuf,
    started_at_unix: u64,
    interface: String,
}

impl HealthWriter {
    /// Bind the writer to one absolute path.
    pub fn new(path: PathBuf, started_at_unix: u64, interface: String) -> Self {
        HealthWriter { path, started_at_unix, interface }
    }

    /// The health file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Replace the health file with this record.
    pub fn write(&self, health: &HealthRecord) -> Result<(), SensorError> {
        let bytes = serde_json::to_vec(health).map_err(|_| error("health_encode_failed"))?;
        spud_store::fs::write_private_file_atomic(&self.path, &bytes).map_err(|_| error("health_write_failed"))
    }
}

/// A cooperative stop request, polled by the loop (the live source also watches its own handle).
pub trait StopSignal {
    /// True once a stop was requested.
    fn should_stop(&self) -> bool;
}

impl StopSignal for AtomicBool {
    fn should_stop(&self) -> bool {
        self.load(Ordering::Relaxed)
    }
}

/// What a run ended with.
#[derive(Clone, Debug)]
pub struct RunOutcome {
    /// Frames read from the source.
    pub frames: u64,
    /// Records the sink accepted.
    pub records: u64,
    /// Record lines written.
    pub record_lines_written: u64,
    /// Record-file rotations performed.
    pub rotations: u64,
    /// Why the loop ended.
    pub ended: EndReason,
    /// Last error code, by the same rules as the health file.
    pub last_error: Option<&'static str>,
}

impl RunOutcome {
    /// True when the loop ended because the stop handle fired or the source closed, with no
    /// failure and no record lost.
    pub fn ok(&self) -> bool {
        matches!(self.ended, EndReason::Stopped | EndReason::SourceClosed) && self.last_error.is_none()
    }
}

/// Drives the sensor over one source and rewrites the health file (and the status record) on a
/// fixed interval.
pub struct Driver<'a> {
    health: HealthWriter,
    interval_ms: u64,
    last_health_ms: Option<u64>,
    last_frame_wall_ns: Option<u64>,
    last_error: Option<&'static str>,
    loss_events_seen: u64,
    last_loss_wall_ns: Option<u64>,
    loss_log: LossLog,
    status: Option<StatusWriter>,
    status_write_failures: u64,
    link_probe: Option<&'a dyn LinkProbe>,
    link_state: LinkState,
    quiet_after_ms: u64,
    started_mono_ms: Option<u64>,
    last_frame_mono_ms: Option<u64>,
    fragments_noted: u64,
    last_fragment_wall_ns: Option<u64>,
    extended_sink: Option<&'a mut dyn ExtendedSink>,
    extended_written: u64,
    extended_write_failures: u64,
    extended_sync_failures: u64,
}

fn write_extended_batch(
    sink: &mut Option<&mut dyn ExtendedSink>,
    written: &mut u64,
    write_failures: &mut u64,
    records: Vec<spud_proto::Value>,
) {
    let Some(sink) = sink.as_deref_mut() else {
        return;
    };
    for value in records {
        let bytes = spud_proto::canonical::to_vec(&value);
        if sink.append_extended(&bytes).is_ok() {
            *written = written.saturating_add(1);
        } else {
            *write_failures = write_failures.saturating_add(1);
        }
    }
}

impl<'a> Driver<'a> {
    /// `health` names the file; `interval` is the rewrite period.
    pub fn new(health: HealthWriter, interval: Duration) -> Self {
        Driver {
            health,
            interval_ms: u64::try_from(interval.as_millis()).unwrap_or(u64::MAX),
            last_health_ms: None,
            last_frame_wall_ns: None,
            last_error: None,
            loss_events_seen: 0,
            last_loss_wall_ns: None,
            loss_log: LossLog::default(),
            status: None,
            status_write_failures: 0,
            link_probe: None,
            link_state: LinkState::NotChecked,
            quiet_after_ms: DEFAULT_QUIET_AFTER_SECS.saturating_mul(1000),
            started_mono_ms: None,
            last_frame_mono_ms: None,
            fragments_noted: 0,
            last_fragment_wall_ns: None,
            extended_sink: None,
            extended_written: 0,
            extended_write_failures: 0,
            extended_sync_failures: 0,
        }
    }

    /// Also write opt-in `spudguard.netsensor-extended.v1` sidecar records to `sink`.
    #[must_use]
    pub fn with_extended_sink(mut self, sink: &'a mut dyn ExtendedSink) -> Self {
        self.extended_sink = Some(sink);
        self
    }

    fn drain_extended(&mut self, sensor: &mut Sensor) {
        let records = sensor.take_extended_records();
        write_extended_batch(
            &mut self.extended_sink,
            &mut self.extended_written,
            &mut self.extended_write_failures,
            records,
        );
    }

    /// Also write the status record on every health interval and at the end.
    #[must_use]
    pub fn with_status(mut self, status: StatusWriter) -> Self {
        self.status = Some(status);
        self
    }

    /// Ask this probe for the link state on every health interval.
    #[must_use]
    pub fn with_link_probe(mut self, probe: &'a dyn LinkProbe) -> Self {
        self.link_probe = Some(probe);
        self
    }

    /// The quiet threshold (see [`ServiceConfig::quiet_after_secs`]).
    #[must_use]
    pub fn with_quiet_after(mut self, secs: u64) -> Self {
        self.quiet_after_ms = secs.saturating_mul(1000);
        self
    }

    fn facts(&self, sensor: &Sensor, clock: &dyn Clock, stopped: bool) -> CaptureFacts {
        let now = clock.mono_ms();
        let since = self.last_frame_mono_ms.or(self.started_mono_ms).unwrap_or(now);
        CaptureFacts {
            stopped,
            faulted: sensor.loss_report().fault.is_some(),
            link_blind: self.link_state.is_blind(),
            loss_recent: self.loss_recent(sensor, clock),
            quiet: now.saturating_sub(since) >= self.quiet_after_ms,
        }
    }

    fn loss_recent(&self, sensor: &Sensor, clock: &dyn Clock) -> bool {
        sensor
            .capture_monitor()
            .and_then(|m| m.last_loss_ms())
            .is_some_and(|at| clock.mono_ms().saturating_sub(at) < LOSS_RECENT_MS)
    }

    fn stats_age(sensor: &Sensor, clock: &dyn Clock) -> Option<u64> {
        sensor.capture_monitor().and_then(|m| m.last_stats_ms()).map(|at| clock.mono_ms().saturating_sub(at) / 1000)
    }

    fn write_status(&mut self, sensor: &Sensor, removed: RemovedRecords, clock: &dyn Clock, stopped: bool) {
        let now_ns = wall_ns(clock);
        let fragments = sensor.health().decode_fragments;
        if fragments > self.fragments_noted {
            self.fragments_noted = fragments;
            self.last_fragment_wall_ns = Some(now_ns);
        }
        let Some(writer) = &self.status else { return };
        let loss = sensor.loss_report();
        let record = StatusRecord {
            schema: STATUS_SCHEMA,
            generated_at_unix: now_ns / 1_000_000_000,
            started_at_unix: self.health.started_at_unix,
            interval_secs: self.interval_ms / 1000,
            interface: self.health.interface.clone(),
            state: capture_state(&self.facts(sensor, clock, stopped)),
            link_state: self.link_state.label(),
            frames_seen: sensor.health().frames_seen,
            last_frame_at_unix: self.last_frame_wall_ns.map(|ns| ns / 1_000_000_000),
            seconds_since_last_frame: self.last_frame_wall_ns.map(|last| now_ns.saturating_sub(last) / 1_000_000_000),
            quiet_after_secs: self.quiet_after_ms / 1000,
            capture_loss_observable: loss.loss_observable,
            seconds_since_capture_stats: Self::stats_age(sensor, clock),
            capture_dropped_total: loss.capture_dropped_total,
            capture_loss_events: loss.capture_loss_events,
            last_capture_loss_at_unix: self.last_loss_wall_ns.map(|ns| ns / 1_000_000_000),
            capture_loss_recent: self.loss_recent(sensor, clock),
            fault: loss.fault.map(FaultCode::as_str),
            rotated_files_removed: removed.files,
            rotated_records_removed: removed.records,
            rotated_files_uncounted: removed.uncounted_files,
            clock_steps_back: sensor.health().clock_steps_back,
            fragments_seen: sensor.health().decode_fragments,
            fragment_bytes: sensor.health().decode_fragment_bytes,
            last_fragment_at_unix: self.last_fragment_wall_ns.map(|ns| ns / 1_000_000_000),
        };
        if writer.write(&record).is_err() {
            self.status_write_failures = self.status_write_failures.saturating_add(1);
        }
    }

    /// After a statistics poll: note the wall time of new loss and log one bounded line when due.
    fn track_loss(&mut self, sensor: &Sensor, clock: &dyn Clock) {
        let Some(monitor) = sensor.capture_monitor() else { return };
        let events = monitor.loss_events();
        if events > self.loss_events_seen {
            self.loss_events_seen = events;
            self.last_loss_wall_ns = Some(wall_ns(clock));
        }
        if let Some(line) = self.loss_log.line(clock.mono_ms(), events, monitor.dropped_total()) {
            eprintln!("{line}");
        }
    }

    fn due(&self, mono_ms: u64) -> bool {
        self.last_health_ms.is_none_or(|last| mono_ms.saturating_sub(last) >= self.interval_ms)
    }

    /// Keep the first error only: it is the one that ended the run.
    fn note_error(&mut self, sensor: &Sensor, cause: &SensorError) {
        if self.last_error.is_none() {
            let fault = sensor.loss_report().fault.map(FaultCode::as_str);
            self.last_error = fault.or(Some(cause.code()));
        }
    }

    fn note_health(
        &mut self,
        sensor: &Sensor,
        sink: &dyn RecordOutput,
        clock: &dyn Clock,
        stopped: bool,
    ) -> bool {
        self.last_health_ms = Some(clock.mono_ms());
        if let Some(probe) = self.link_probe {
            self.link_state = probe.link_state();
        }
        let record = self.snapshot(sensor, sink, clock, stopped);
        if self.health.write(&record).is_err() {
            let _ = self.last_error.get_or_insert("health_write_failed");
            return false;
        }
        self.write_status(sensor, sink.removed(), clock, stopped);
        true
    }

    fn snapshot(&self, sensor: &Sensor, sink: &dyn RecordOutput, clock: &dyn Clock, stopped: bool) -> HealthRecord {
        let now_ns = wall_ns(clock);
        let health = sensor.health();
        let loss = sensor.loss_report();
        let age = self.last_frame_wall_ns.map(|last| now_ns.saturating_sub(last) / 1_000_000_000);
        let mut indicators = BTreeMap::new();
        for (name, count) in loss.indicators.iter().map(|(name, count)| (*name, *count)) {
            indicators.insert(name, count);
        }
        let extended = self.extended_sink.as_ref().map(|_| {
            let dropped = sensor.extended_dropped();
            let degraded = dropped > 0 || self.extended_write_failures > 0 || self.extended_sync_failures > 0;
            ExtendedHealth {
                written: self.extended_written,
                dropped,
                write_failures: self.extended_write_failures,
                sync_failures: self.extended_sync_failures,
                degraded,
            }
        });
        let ext_degraded = extended.as_ref().is_some_and(|e| e.degraded);
        HealthRecord {
            generated_at_unix: now_ns / 1_000_000_000,
            started_at_unix: self.health.started_at_unix,
            pid: std::process::id(),
            interface: self.health.interface.clone(),
            stopped,
            frames_seen: health.frames_seen,
            records_conn: health.records_conn,
            records_dns: health.records_dns,
            records_tls: health.records_tls,
            records_http: health.records_http,
            records_emitted: health.records_emitted(),
            capture_loss_observable: loss.loss_observable,
            capture_dropped_total: loss.capture_dropped_total,
            capture_loss_events: loss.capture_loss_events,
            last_capture_loss_at_unix: self.last_loss_wall_ns.map(|ns| ns / 1_000_000_000),
            capture_loss_recent: self.loss_recent(sensor, clock),
            capture_loss_log_lines: self.loss_log.lines(),
            loss_indicators: indicators,
            degraded: health.is_degraded() || ext_degraded,
            fault: loss.fault.map(FaultCode::as_str),
            seconds_since_last_frame: age,
            record_lines_written: sink.lines_written(),
            record_bytes_current: sink.bytes_current(),
            rotations: sink.rotations(),
            last_error: self.last_error,
            capture_state: capture_state(&self.facts(sensor, clock, stopped)),
            link_state: self.link_state.label(),
            seconds_since_capture_stats: Self::stats_age(sensor, clock),
            status_write_failures: self.status_write_failures,
            fragment_bytes: health.decode_fragment_bytes,
            ipv4_mapped_frames: health.ipv4_mapped_frames,
            rotated_files_removed: sink.removed().files,
            rotated_records_removed: sink.removed().records,
            rotated_bytes_removed: sink.removed().bytes,
            extended,
        }
    }

    /// Drive the source until the stop handle fires, the source closes, or a failure is seen;
    /// then finalize flows, flush, and write a final health record with `stopped: true`.
    ///
    /// `link_fallback` is the engine's configured interface label, used when a source cannot
    /// label the link itself.
    pub fn run<S, C>(
        &mut self,
        sensor: &mut Sensor,
        source: &mut S,
        sink: &mut dyn RecordOutput,
        clock: &C,
        stop: &dyn StopSignal,
        link_fallback: u32,
    ) -> RunOutcome
    where
        S: PacketSource,
        C: Clock,
    {
        if source.stats().is_some() {
            sensor.enable_capture_monitor(clock.mono_ms());
        }
        self.started_mono_ms = Some(clock.mono_ms());
        let mut ended: Option<EndReason> = None;
        let mut buf = Vec::new();
        if !self.note_health(sensor, sink, clock, false) {
            ended = Some(EndReason::HealthFailed);
        }
        while ended.is_none() {
            if stop.should_stop() {
                ended = Some(EndReason::Stopped);
                break;
            }
            if self.due(clock.mono_ms()) && !self.note_health(sensor, sink, clock, false) {
                ended = Some(EndReason::HealthFailed);
                break;
            }
            let meta = match source.next_frame(&mut buf) {
                Ok(Some(meta)) => meta,
                Ok(None) if source.idle() => {
                    if let Err(cause) = self.poll_source(sensor, source, clock) {
                        self.note_error(sensor, &cause);
                        ended = Some(EndReason::SourceFailed);
                        break;
                    }
                    if let Err(cause) = sensor.check_liveness(clock.mono_ms()) {
                        self.note_error(sensor, &cause);
                        ended = Some(EndReason::SourceFailed);
                        break;
                    }
                    let net_ns = wall_ns(clock);
                    let ticked = {
                        let ext_sink = &mut self.extended_sink;
                        let written = &mut self.extended_written;
                        let write_failures = &mut self.extended_write_failures;
                        let mut cb = |records| write_extended_batch(ext_sink, written, write_failures, records);
                        sensor.tick_with_extended(net_ns, clock.wall_secs(), sink, &mut cb)
                    };
                    if let Err(cause) = ticked {
                        self.note_error(sensor, &cause);
                        ended = Some(EndReason::SinkFailed);
                        break;
                    }
                    self.drain_extended(sensor);
                    continue;
                }
                Ok(None) => {
                    ended = Some(EndReason::SourceClosed);
                    break;
                }
                Err(cause) => {
                    buf.fill(0);
                    buf.clear();
                    // Preserve the latest loss report even when this read also failed.
                    let _ = self.poll_source(sensor, source, clock);
                    sensor.fault(FaultCode::SourceFailure);
                    self.note_error(sensor, &cause);
                    ended = Some(EndReason::SourceFailed);
                    break;
                }
            };
            // A live read refreshed reset-on-read counters: check before admission.
            if source.poll_each_frame()
                && let Err(cause) = self.poll_source(sensor, source, clock)
            {
                buf.fill(0);
                buf.clear();
                self.note_error(sensor, &cause);
                ended = Some(EndReason::SourceFailed);
                break;
            }
            let link = source.link_label().unwrap_or(link_fallback);
            let admitted = {
                let ext_sink = &mut self.extended_sink;
                let written = &mut self.extended_written;
                let write_failures = &mut self.extended_write_failures;
                let mut cb = |records| write_extended_batch(ext_sink, written, write_failures, records);
                sensor.ingest_on_with_extended(&meta, &buf, link, clock.wall_secs(), sink, &mut cb)
            };
            buf.fill(0);
            buf.clear();
            if let Err(cause) = admitted {
                self.note_error(sensor, &cause);
                ended = Some(EndReason::SinkFailed);
                break;
            }
            self.drain_extended(sensor);
            self.last_frame_wall_ns = Some(wall_ns(clock));
            self.last_frame_mono_ms = Some(clock.mono_ms());
            // Sources that cannot refresh counters per frame are polled every 256 accepted frames,
            // exactly as the engine's own loop does.
            if !source.poll_each_frame()
                && sensor.health().frames_seen.is_multiple_of(256)
                && let Err(cause) = self.poll_source(sensor, source, clock)
            {
                self.note_error(sensor, &cause);
                ended = Some(EndReason::SourceFailed);
                break;
            }
        }
        let mut ended = ended.unwrap_or(EndReason::Stopped);
        // This loop mirrors the engine's own (`Sensor::run`), which cannot stop on request or
        // report between frames. Keep the two in step. Like the engine, read the loss counters
        // one last time, so drops since the previous poll are not missed at the end.
        if matches!(ended, EndReason::Stopped | EndReason::SourceClosed)
            && let Err(cause) = self.poll_source(sensor, source, clock)
        {
            self.note_error(sensor, &cause);
            ended = EndReason::SourceFailed;
        }

        // Whatever stopped the loop, end admission cleanly: finalize flows and flush.
        let clean_exit = matches!(ended, EndReason::Stopped | EndReason::SourceClosed);
        let finished = {
            let ext_sink = &mut self.extended_sink;
            let written = &mut self.extended_written;
            let write_failures = &mut self.extended_write_failures;
            let mut cb = |records| write_extended_batch(ext_sink, written, write_failures, records);
            sensor.finish_with_extended(clock.wall_secs(), sink, &mut cb)
        };
        if let Err(cause) = finished {
            self.note_error(sensor, &cause);
            if clean_exit {
                ended = EndReason::SinkFailed;
            }
        }
        self.drain_extended(sensor);
        if let Some(ext) = self.extended_sink.as_deref_mut()
            && ext.sync_extended().is_err()
        {
            self.extended_sync_failures = self.extended_sync_failures.saturating_add(1);
        }
        if sink.sync_output().is_err() {
            let _ = self.last_error.get_or_insert("record_file_sync_failed");
            if clean_exit {
                ended = EndReason::SinkFailed;
            }
        }
        let final_record = self.snapshot(sensor, sink, clock, true);
        if self.health.write(&final_record).is_err() {
            let _ = self.last_error.get_or_insert("health_write_failed");
        }
        self.write_status(sensor, sink.removed(), clock, true);
        let health = sensor.health();
        RunOutcome {
            frames: health.frames_seen,
            records: health.records_emitted(),
            record_lines_written: sink.lines_written(),
            rotations: sink.rotations(),
            ended,
            last_error: self.last_error,
        }
    }

    fn poll_source<S: PacketSource>(&mut self, sensor: &mut Sensor, source: &S, clock: &dyn Clock) -> Result<(), SensorError> {
        if let Some(stats) = source.stats() {
            let observed = sensor.observe_source_stats(stats, clock.mono_ms());
            self.track_loss(sensor, clock);
            observed?;
        }
        Ok(())
    }
}

fn wall_ns(clock: &dyn Clock) -> u64 {
    (clock.wall_secs() * 1_000_000_000.0) as u64
}

/// Open the configured record file and drive one run over an already-built source. This is the
/// function the binary and the tests share.
pub fn run_with<S: PacketSource, C: Clock>(
    cfg: &ServiceConfig,
    source: &mut S,
    own_mac: MacAddr,
    uid: Box<dyn UidSource + Send>,
    clock: &C,
    stop: &dyn StopSignal,
) -> Result<RunOutcome, SensorError> {
    run_with_probe(cfg, source, own_mac, uid, clock, stop, None)
}

/// Like [`run_with`], and ask `probe` (when given) for the capture link's state on every health
/// interval. The live service passes a [`SysfsLinkProbe`].
pub fn run_with_probe<S: PacketSource, C: Clock>(
    cfg: &ServiceConfig,
    source: &mut S,
    own_mac: MacAddr,
    uid: Box<dyn UidSource + Send>,
    clock: &C,
    stop: &dyn StopSignal,
    probe: Option<&dyn LinkProbe>,
) -> Result<RunOutcome, SensorError> {
    let mut sink = match cfg.check_shared_output()? {
        Some(dir) => RotatingRecordFile::open_shared(&cfg.records, cfg.max_record_file_bytes, cfg.keep_rotated_files, &dir)?,
        None => RotatingRecordFile::open(&cfg.records, cfg.max_record_file_bytes, cfg.keep_rotated_files)?,
    };
    run_inner(cfg, source, own_mac, uid, clock, stop, &mut sink, None, probe)
}

/// Like [`run_with`] but with a caller-supplied record output, so a test can fail the sink.
pub fn run_with_sink<S: PacketSource, C: Clock>(
    cfg: &ServiceConfig,
    source: &mut S,
    own_mac: MacAddr,
    uid: Box<dyn UidSource + Send>,
    clock: &C,
    stop: &dyn StopSignal,
    sink: &mut dyn RecordOutput,
) -> Result<RunOutcome, SensorError> {
    run_inner(cfg, source, own_mac, uid, clock, stop, sink, None, None)
}

/// Like [`run_with_sink`] with an optional caller-supplied extended sidecar sink (for failure/batch tests).
#[allow(clippy::too_many_arguments)]
pub fn run_with_sinks<S: PacketSource, C: Clock>(
    cfg: &ServiceConfig,
    source: &mut S,
    own_mac: MacAddr,
    uid: Box<dyn UidSource + Send>,
    clock: &C,
    stop: &dyn StopSignal,
    sink: &mut dyn RecordOutput,
    extended_sink: Option<&mut dyn ExtendedSink>,
) -> Result<RunOutcome, SensorError> {
    run_inner(cfg, source, own_mac, uid, clock, stop, sink, extended_sink, None)
}

#[allow(clippy::too_many_arguments)]
fn run_inner<S: PacketSource, C: Clock>(
    cfg: &ServiceConfig,
    source: &mut S,
    own_mac: MacAddr,
    uid: Box<dyn UidSource + Send>,
    clock: &C,
    stop: &dyn StopSignal,
    sink: &mut dyn RecordOutput,
    extended_override: Option<&mut dyn ExtendedSink>,
    probe: Option<&dyn LinkProbe>,
) -> Result<RunOutcome, SensorError> {
    cfg.validate()?;
    // This service only ever captures the host's own Ethernet traffic. Supplied offline captures
    // have unverified vantage and must never be published through it.
    if source.capture_scope() != CaptureScope::OwnMac || source.link_type() != LinkType::Ethernet {
        return Err(error("capture_scope_unsupported"));
    }
    let mut sensor = Sensor::new(cfg.sensor_config(own_mac), uid)?;
    let writer = HealthWriter::new(cfg.health.clone(), wall_ns(clock) / 1_000_000_000, cfg.interface.clone());
    let shared = cfg.check_shared_output()?;
    // Extended sidecar records stay strictly private (0600, O_NOFOLLOW) outside any shared directory.
    let mut extended_file = match (&cfg.extended_records, &extended_override) {
        (_, Some(_)) => None,
        (Some(path), None) => {
            Some(RotatingRecordFile::open(path, cfg.max_record_file_bytes, cfg.keep_rotated_files)?)
        }
        (None, None) => None,
    };
    let status = StatusWriter::new(&cfg.records, shared);
    let mut driver = Driver::new(writer, Duration::from_secs(cfg.health_interval_secs))
        .with_status(status)
        .with_quiet_after(cfg.quiet_after_secs);
    if let Some(ext) = extended_override {
        driver = driver.with_extended_sink(ext);
    } else if let Some(ext) = extended_file.as_mut() {
        driver = driver.with_extended_sink(ext);
    }
    if let Some(probe) = probe {
        driver = driver.with_link_probe(probe);
    }
    Ok(driver.run(&mut sensor, source, sink, clock, stop, interface_label(&cfg.interface)))
}

/// The line `--check` prints, before `config_ok`, for a configured shared output directory: the
/// configured path, then numbers only.
pub fn shared_output_report(dir: &SharedOutputDir) -> String {
    format!("shared_output_dir path={} owner_uid={} group_gid={} mode={:04o}", dir.path.display(), dir.uid, dir.gid, dir.mode)
}

/// Open the configured interface and run the service. The only function here that opens a capture
/// socket; it needs `CAP_NET_RAW` and nothing else, and no other privilege after the open.
pub fn run_live(cfg: &ServiceConfig) -> Result<RunOutcome, SensorError> {
    cfg.validate()?;
    let mut source = if cfg.l2_anomaly.is_some() {
        AfPacketSource::open_with_l2(&cfg.interface)?
    } else {
        AfPacketSource::open(&cfg.interface)?
    };
    let own_mac = source.own_mac();
    let stop = source.stop_handle();
    stop_signal_handlers(Arc::clone(&stop))?;
    let uid = Box::new(OsUidSource::new()?);
    let probe = SysfsLinkProbe::new(&cfg.interface)?;
    run_with_probe(cfg, &mut source, own_mac, uid, &SystemClock::new(), stop.as_ref(), Some(&probe))
}

/// Relay SIGTERM and SIGINT into the source's cooperative stop handle. The source admits no more
/// frames within one 100 ms poll, then the engine finalizes the flows it accepted.
pub fn stop_signal_handlers(stop: Arc<AtomicBool>) -> Result<(), SensorError> {
    let mut signals = nix::sys::signal::SigSet::empty();
    signals.add(nix::sys::signal::Signal::SIGTERM);
    signals.add(nix::sys::signal::Signal::SIGINT);
    // Block in this thread first, so the waiting thread inherits the mask and is the only one
    // that can receive them.
    signals.thread_block().map_err(|_| error("netsensord_signal_setup_failed"))?;
    std::thread::Builder::new()
        .name("netsensord-signals".to_owned())
        .spawn(move || {
            // One wait is enough: the first stop signal ends capture. A failed wait also sets the
            // flag, so a broken signal path never leaves the service running unsupervised.
            let _ = signals.wait();
            stop.store(true, Ordering::Release);
        })
        .map_err(|_| error("netsensord_signal_setup_failed"))?;
    Ok(())
}
