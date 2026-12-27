//! `spud-feedsd`: configuration, the receive loop, the order of writes and the health record.
//!
//! **One loop, one thread** (plus the signal thread in the binary). Each step: receive datagrams
//! (at most 256, waiting at most one poll interval for the first), read each recorded input (at
//! most 256 lines or 1 MiB), turn what arrived into events, then flush.
//!
//! **Order of writes in a flush:** append the lines to each output file, `fdatasync` each one,
//! replace the snapshots, then save the state file (reading places and reserved numbers). So a
//! saved place never runs ahead of the events on disk. After a crash the lines after the last
//! saved place are read again and give the same events byte for byte (same numbers), which the
//! manager treats as duplicates. Datagram numbers are reserved in blocks of
//! [`crate::state::RESERVE_BLOCK`] and the reservation is saved before a number is used, so a
//! number is never given to two datagrams; a crash leaves an unused gap.
//!
//! **Health:** `health.json` in the private state directory, and with each write of it the small
//! [`RECEIVER_HEALTH_FILE`] in the output directory for the manager's account ([`ReceiverHealth`]).
//!
//! **Bounded:** see [`MEMORY_BOUND_BYTES`]. Nothing grows with traffic: the batch is capped, the
//! repeat filter holds at most [`RECENT_IDS`] ids per output, refusal codes are a fixed set, the
//! rate-limit table has one entry per configured source, output files rotate at a size limit.

use crate::collect::{CollectConfig, Collector, NetworkConnector, ServerHealth, SharedSink};
use crate::firewall_log::{self, FirewallAction, MAX_LINE_BYTES as MAX_FIREWALL_LINE};
use crate::input::{Line, Position, Reader, ReaderCounts};
use crate::otlp_server::{OtlpConfig, OtlpHealth, OtlpServer};
use crate::output::{Appender, OutputCounts, write_snapshot};
use crate::paths::{Owner, Paths};
use crate::raw_archive::{self, Archive, RawArchiveConfig};
use crate::record::{self, Shape};
use crate::sidecar::{DeviceOutputHealth, Sidecar, SinkFactory};
use crate::state::{RESERVE_BLOCK, State, UdpTimes};
use crate::udp::{self, Admission, Receiver, UdpCounts, Verdict};
use crate::{dns, nas, unifi};
use serde::{Deserialize, Serialize};
use spud_proto::{Map, Value, canonical, digest::sha256_hex, strict};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const CONFIG_OK: &str = "config_ok";
pub const MAX_CONFIG_BYTES: u64 = 64 * 1024;
/// The small health file published in the output directory for the manager's account (see
/// [`ReceiverHealth`]). No configured output may take this name.
pub const RECEIVER_HEALTH_FILE: &str = "receiver-health.json";
/// Most lines or datagrams handled in one step, per input.
pub const BATCH_LINES: usize = 256;
/// Most bytes read from one recorded input in one step.
pub const BATCH_BYTES: usize = 1024 * 1024;
/// Event ids remembered per output to avoid writing the same event twice in one run.
pub const RECENT_IDS: usize = 4096;
/// Largest event line (the manager's line and event limits).
pub const MAX_EVENT_LINE: usize = 65536;
/// Stated upper bound for this program's own heap, for planning (see the install note).
pub const MEMORY_BOUND_BYTES: u64 = 24 * 1024 * 1024;
const MAX_INPUTS_PER_SOURCE: usize = 8;
/// Distinct unnamed gateway class numbers counted per input in health.
pub const MAX_COUNTED_CLASSES: usize = 32;
const MAX_ALLOWED_SOURCES: usize = 16;
const STATE_FILES: &[&str] =
    &["state.json", "health.json", "collector.json", crate::state::TIMES_FILE, crate::nas_extra::STATE_FILE];

fn default_max_file() -> u64 {
    crate::output::DEFAULT_MAX_FILE_BYTES
}
fn default_keep() -> usize {
    crate::output::DEFAULT_KEEP
}
fn default_health() -> u64 {
    30
}
fn default_poll() -> u64 {
    500
}
fn default_unifi_output() -> String {
    "unifi.jsonl".into()
}
fn default_mapping_version() -> u8 {
    2
}
fn default_nas_output() -> String {
    "truenas.jsonl".into()
}
fn default_nas_snapshot() -> String {
    "nas-health.json".into()
}
fn default_dns_snapshot() -> String {
    "dns-context.json".into()
}
fn default_firewall_output() -> String {
    "firewall.jsonl".into()
}
fn default_rate() -> u32 {
    50
}
fn default_burst() -> u32 {
    200
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Private directory (`0700`) for `state.json` and `health.json`.
    pub state_dir: PathBuf,
    /// Directory of the output files the manager reads (group-readable).
    pub output_dir: PathBuf,
    #[serde(default = "default_max_file")]
    pub max_output_file_bytes: u64,
    #[serde(default = "default_keep")]
    pub keep_rotated_files: usize,
    #[serde(default = "default_health")]
    pub health_interval_secs: u64,
    #[serde(default = "default_poll")]
    pub poll_interval_ms: u64,
    pub unifi: Option<UnifiConfig>,
    pub truenas: Option<NasConfig>,
    pub dns: Option<DnsConfig>,
    /// Optional loopback-only OTLP/HTTP JSON log receiver (`POST /v1/logs`). Off when absent.
    #[serde(default)]
    pub otlp: Option<OtlpConfig>,
    /// Optional multi-vendor firewall log tailer (OPNsense/pfSense, MikroTik, Linux netfilter). Off when absent.
    #[serde(default)]
    pub firewall: Option<FirewallConfig>,
    #[serde(skip)]
    config_path: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallVendorMode {
    #[default]
    Auto,
    OpnsensePfsense,
    Mikrotik,
    LinuxNetfilter,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallConfig {
    #[serde(default = "default_firewall_output")]
    pub output: String,
    #[serde(default)]
    pub vendor: FirewallVendorMode,
    #[serde(default)]
    pub files: Vec<FileInput>,
    /// Write `pass` events in addition to `block`/`reject` (off by default to keep noise low).
    #[serde(default)]
    pub write_pass_events: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnifiConfig {
    #[serde(default = "default_unifi_output")]
    pub output: String,
    /// Addresses gateway messages may come from (in canonical text form).
    pub allowed_sources: Vec<String>,
    /// Also write retention-only classes (the old system kept them out of its queue).
    #[serde(default)]
    pub write_retention_only: bool,
    /// Gateway event mapping written: 2 (the default) names the gateway's known classes and carries
    /// the bounded class-200 details; 1 writes today's records byte for byte, for a manager built
    /// before mapping version 2 (such a manager refuses version 2 records as `invalid_schema`).
    #[serde(default = "default_mapping_version")]
    pub mapping_version: u8,
    #[serde(default)]
    pub files: Vec<UnifiFile>,
    pub udp: Option<UdpConfig>,
    /// The gateway event context file (`spudguard.gateway-event-context.v1`): a firewall block's
    /// direction and an unnamed class's title. Off when absent.
    #[serde(default)]
    pub context_output: Option<String>,
    /// Site service ports above 1023 whose blocked replies count as `reply_like` (at most 64).
    #[serde(default)]
    pub service_ports: Vec<u16>,
    /// The gateway device record file (`spudguard.gateway-device-context.v1`): for an event whose
    /// message names the client's hardware address or where it was attached, one record beside the
    /// event with those facts. The manager does not read it today (its event and context checks
    /// refuse any further key), so events are never changed. It is written by a thread of its own
    /// and can never stop or delay the receiver (see [`crate::sidecar`]). Its name must not equal or
    /// overlap any other output's name or rotation names. Off when absent.
    #[serde(default)]
    pub device_output: Option<String>,
    /// Owner-only archive of live messages from configured gateway addresses.
    #[serde(default)]
    pub raw_archive: Option<RawArchiveConfig>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnifiFile {
    pub name: String,
    pub path: PathBuf,
    pub shape: Shape,
    /// Receiver stream id (32 lowercase hex). For `receiver_row`, the old receiver's own stream id.
    pub stream: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UdpConfig {
    pub bind: SocketAddr,
    pub stream: String,
    #[serde(default = "default_rate")]
    pub rate_per_second: u32,
    #[serde(default = "default_burst")]
    pub burst: u32,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileInput {
    pub name: String,
    pub path: PathBuf,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NasConfig {
    #[serde(default = "default_nas_output")]
    pub output: String,
    #[serde(default = "default_nas_snapshot")]
    pub health_snapshot: String,
    /// Storage-server endpoint names accepted in pushed (recorded) documents (site configuration).
    /// May be empty when only the collector is configured.
    #[serde(default)]
    pub endpoints: Vec<String>,
    #[serde(default)]
    pub files: Vec<FileInput>,
    /// The collector that fetches from the servers themselves (see `collect`).
    pub collect: Option<CollectConfig>,
}

impl NasConfig {
    /// The collector's health summary file name.
    pub fn collector_snapshot(&self) -> Option<&str> {
        self.collect.as_ref().map(|c| c.health_snapshot.as_deref().unwrap_or(&self.health_snapshot))
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    /// The site id the producer binds device claims to (site configuration).
    pub site_id: String,
    /// The fixed `source` value the producer writes in its summary (site configuration).
    pub source_label: String,
    #[serde(default = "default_dns_snapshot")]
    pub snapshot: String,
    #[serde(default)]
    pub files: Vec<FileInput>,
}

fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn is_file_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('.')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

fn is_stream(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn is_label(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_graphic())
}

impl Config {
    pub fn validate(&self) -> Result<(), &'static str> {
        self.validate_fields()?;
        if let Some(paths) = self.optional_paths() {
            self.check_device(&paths)?;
            self.check_archive(&paths)?;
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), &'static str> {
        let abs = |p: &Path| p.is_absolute() && p.as_os_str().len() <= 4096;
        if !abs(&self.state_dir) || !abs(&self.output_dir) {
            return Err("config_path_not_absolute");
        }
        if self.state_dir == self.output_dir {
            return Err("config_state_and_output_dir_same");
        }
        if !(crate::output::MIN_MAX_FILE_BYTES..=crate::output::MAX_MAX_FILE_BYTES)
            .contains(&self.max_output_file_bytes)
            || !(1..=crate::output::MAX_KEEP).contains(&self.keep_rotated_files)
        {
            return Err("config_output_limit_out_of_range");
        }
        if !(5..=600).contains(&self.health_interval_secs) || !(50..=5000).contains(&self.poll_interval_ms) {
            return Err("config_interval_out_of_range");
        }
        let mut streams: Vec<&str> = Vec::new();
        let mut any_input = false;
        let names = |list: &mut Vec<String>, name: &str| -> Result<(), &'static str> {
            if !is_name(name) {
                return Err("config_input_name_invalid");
            }
            if list.iter().any(|n| n == name) {
                return Err("config_input_name_repeated");
            }
            list.push(name.to_owned());
            Ok(())
        };
        if let Some(u) = &self.unifi {
            if unifi::Mapping::from_version(u.mapping_version).is_none() {
                return Err("config_mapping_version_invalid");
            }
            if u.allowed_sources.is_empty() || u.allowed_sources.len() > MAX_ALLOWED_SOURCES {
                return Err("config_allowed_sources_count");
            }
            for s in &u.allowed_sources {
                if spud_ingest::netaddr::normalize_ip(s).as_deref() != Some(s.as_str()) {
                    return Err("config_allowed_source_invalid");
                }
            }
            if u.service_ports.len() > spud_ingest::event_context::MAX_SITE_SERVICE_PORTS
                || u.service_ports.contains(&0)
            {
                return Err("config_service_ports_invalid");
            }
            if u.files.len() > MAX_INPUTS_PER_SOURCE {
                return Err("config_too_many_inputs");
            }
            let mut seen = Vec::new();
            for f in &u.files {
                names(&mut seen, &f.name)?;
                if !abs(&f.path) {
                    return Err("config_path_not_absolute");
                }
                streams.push(&f.stream);
                any_input = true;
            }
            if let Some(udp) = &u.udp {
                streams.push(&udp.stream);
                if !(1..=10_000).contains(&udp.rate_per_second) || !(1..=100_000).contains(&udp.burst) {
                    return Err("config_rate_out_of_range");
                }
                any_input = true;
            }
        }
        if let Some(n) = &self.truenas {
            let pushed = !n.files.is_empty();
            let endpoints_needed = pushed || n.collect.is_none();
            if (endpoints_needed && n.endpoints.is_empty())
                || n.endpoints.len() > 4
                || !n.endpoints.iter().all(|e| is_label(e))
            {
                return Err("config_endpoints_invalid");
            }
            if let Some(c) = &n.collect {
                c.validate()?;
                if pushed && c.servers.iter().any(|s| n.endpoints.contains(&s.name)) {
                    return Err("config_server_also_pushed");
                }
                let snapshot = n.collector_snapshot().unwrap_or_default();
                if pushed && snapshot == n.health_snapshot {
                    return Err("config_health_snapshot_shared");
                }
                any_input = true;
            }
            if n.files.len() > MAX_INPUTS_PER_SOURCE {
                return Err("config_too_many_inputs");
            }
            let mut seen = Vec::new();
            for f in &n.files {
                names(&mut seen, &f.name)?;
                if !abs(&f.path) {
                    return Err("config_path_not_absolute");
                }
                any_input = true;
            }
        }
        if let Some(d) = &self.dns {
            if !is_label(&d.site_id) {
                return Err("config_site_id_invalid");
            }
            if !is_label(&d.source_label) {
                return Err("config_source_label_invalid");
            }
            if d.files.len() > MAX_INPUTS_PER_SOURCE {
                return Err("config_too_many_inputs");
            }
            let mut seen = Vec::new();
            for f in &d.files {
                names(&mut seen, &f.name)?;
                if !abs(&f.path) {
                    return Err("config_path_not_absolute");
                }
                any_input = true;
            }
        }
        if let Some(o) = &self.otlp {
            o.validate()?;
            any_input = true;
        }
        if let Some(fw) = &self.firewall {
            if fw.files.is_empty() {
                return Err("config_firewall_no_files");
            }
            if fw.files.len() > MAX_INPUTS_PER_SOURCE {
                return Err("config_too_many_inputs");
            }
            let mut seen = Vec::new();
            for f in &fw.files {
                names(&mut seen, &f.name)?;
                if !abs(&f.path) {
                    return Err("config_path_not_absolute");
                }
                any_input = true;
            }
        }
        let mut outputs: Vec<_> = self.required_outputs().into_iter().map(|(name, _)| name).collect();
        if !outputs.iter().all(|o| is_file_name(o)) {
            return Err("config_output_name_invalid");
        }
        outputs.sort_unstable();
        if outputs.windows(2).any(|pair| matches!(pair, [a, b] if a == b)) {
            return Err("config_output_name_repeated");
        }
        if self.otlp.is_some() || self.firewall.is_some() {
            let paths = self.required_paths();
            let req_count = self.required_outputs().len() + STATE_FILES.len();
            for i in 0..req_count {
                if paths.conflicts_with(Owner::Required(i)) {
                    return Err("config_output_name_overlaps");
                }
            }
        }
        if !streams.iter().all(|s| is_stream(s)) {
            return Err("config_stream_invalid");
        }
        let mut sorted = streams.clone();
        sorted.sort_unstable();
        sorted.dedup();
        if sorted.len() != streams.len() {
            return Err("config_stream_repeated");
        }
        if !any_input {
            return Err("config_no_inputs");
        }
        Ok(())
    }

    fn configured_inputs(&self) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        if let Some(u) = &self.unifi {
            paths.extend(u.files.iter().map(|f| f.path.clone()));
        }
        if let Some(n) = &self.truenas {
            paths.extend(n.files.iter().map(|f| f.path.clone()));
            if let Some(c) = &n.collect {
                for server in &c.servers {
                    paths.push(server.credential_file.clone());
                    paths.extend(server.ca_file.clone());
                }
            }
        }
        if let Some(d) = &self.dns {
            paths.extend(d.files.iter().map(|f| f.path.clone()));
        }
        if let Some(o) = &self.otlp {
            paths.extend(o.bearer_token_file.clone());
        }
        if let Some(fw) = &self.firewall {
            paths.extend(fw.files.iter().map(|f| f.path.clone()));
        }
        paths
    }

    fn required_outputs(&self) -> Vec<(&str, bool)> {
        let mut outputs = vec![(RECEIVER_HEALTH_FILE, false)];
        if let Some(u) = &self.unifi {
            outputs.push((u.output.as_str(), true));
            outputs.extend(u.context_output.as_deref().map(|name| (name, true)));
        }
        if let Some(n) = &self.truenas {
            outputs.push((&n.output, true));
            if !n.files.is_empty() || n.collect.is_none() {
                outputs.push((&n.health_snapshot, false));
            }
            if let Some(c) = &n.collect {
                if let Some(snapshot) = n.collector_snapshot() {
                    outputs.push((snapshot, false));
                }
                outputs.extend(c.inventory.as_ref().map(|i| (i.output.as_str(), true)));
                outputs.extend(c.middleware.as_ref().map(|m| (m.output.as_str(), true)));
                outputs.extend(c.context.as_ref().map(|x| (x.output.as_str(), true)));
                if c.inventory.is_some() || c.middleware.is_some() {
                    outputs.push((crate::nas_extra::STATUS_FILE, false));
                }
            }
        }
        outputs.extend(self.dns.as_ref().map(|d| (d.snapshot.as_str(), false)));
        outputs.extend(self.otlp.as_ref().map(|o| (o.output.as_str(), true)));
        outputs.extend(self.firewall.as_ref().map(|fw| (fw.output.as_str(), true)));
        outputs
    }

    fn optional_paths(&self) -> Option<Paths> {
        let gateway = self.unifi.as_ref()?;
        if gateway.device_output.is_none() && gateway.raw_archive.is_none() {
            return None;
        }
        Some(self.paths())
    }

    fn required_paths(&self) -> Paths {
        let mut paths = Paths::default();
        let outputs = self.required_outputs();
        let output_count = outputs.len();
        for (index, (name, rotates)) in outputs.into_iter().enumerate() {
            let path = self.output_dir.join(name);
            let owner = Owner::Required(index);
            // Snapshot rotation slots have historically been reserved from the device writer.
            paths.rotations(owner, &path);
            if !rotates {
                paths.snapshot(owner, &path);
            }
        }
        for (index, name) in STATE_FILES.iter().enumerate() {
            paths.private_atomic(Owner::Required(output_count + index), &self.state_dir.join(name));
        }
        for input in self.configured_inputs().iter().chain(self.config_path.iter()) {
            paths.file(Owner::Input, input);
        }
        paths
    }

    fn paths(&self) -> Paths {
        let mut paths = self.required_paths();
        if let Some(u) = &self.unifi {
            if let Some(name) = u.device_output.as_deref().filter(|n| is_file_name(n)) {
                paths.rotations(Owner::Device, &self.output_dir.join(name));
            }
            if u.raw_archive.is_some() {
                paths.directory(Owner::Archive, &self.state_dir.join(raw_archive::DIRECTORY));
            }
        }
        paths
    }

    fn check_device(&self, paths: &Paths) -> Result<(), &'static str> {
        let Some(name) = self.unifi.as_ref().and_then(|u| u.device_output.as_deref()) else { return Ok(()) };
        if !is_file_name(name) {
            return Err("config_output_name_invalid");
        }
        if self.required_outputs().iter().any(|(n, _)| *n == name) {
            return Err("config_output_name_repeated");
        }
        // Preserve reservations of state basenames in the receiver's output directory.
        let state_basename = STATE_FILES
            .iter()
            .any(|base| name == *base || (1..=crate::output::MAX_KEEP).any(|i| name == format!("{base}.{i}")));
        if state_basename || paths.conflicts_with(Owner::Device) {
            return Err("config_output_name_overlaps");
        }
        Ok(())
    }

    pub fn raw_archive_max_retained_bytes(&self) -> Option<u64> {
        self.unifi.as_ref()?.raw_archive.as_ref().map(RawArchiveConfig::max_retained_bytes)
    }

    fn check_archive(&self, paths: &Paths) -> Result<Option<crate::claims::DirIdentity>, &'static str> {
        let Some(u) = &self.unifi else { return Ok(None) };
        let Some(cfg) = &u.raw_archive else { return Ok(None) };
        cfg.validate()?;
        if u.udp.is_none() {
            return Err("config_raw_archive_needs_udp");
        }
        if paths.conflicts_with(Owner::Archive) {
            return Err("config_raw_archive_path_conflict");
        }
        raw_archive::check_storage(
            &self.state_dir.join(raw_archive::DIRECTORY),
            paths.required_paths().chain([self.state_dir.as_path(), self.output_dir.as_path()]),
        )
        .map(Some)
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        let cfg: Config = serde_json::from_slice(bytes).map_err(|_| "config_invalid")?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// `--check` beyond the configuration itself: each collector credential file's ownership, mode
    /// and form, and each certificate file, without connecting and without showing their contents.
    /// Returns the server's name and a fixed code.
    pub fn check_files(&self) -> Result<(), (String, &'static str)> {
        let now = i64::try_from(unix_now().as_secs()).unwrap_or(i64::MAX);
        if let Some(c) = self.truenas.as_ref().and_then(|n| n.collect.as_ref()) {
            crate::collect::check(c, now)?;
        }
        if let Some(o) = &self.otlp {
            o.check_token_file().map_err(|code| ("otlp".to_owned(), code))?;
        }
        Ok(())
    }

    /// Read a trusted configuration file (owned by root or this account, not writable by others).
    pub fn load(path: &Path) -> Result<Self, &'static str> {
        let cfg = Self::load_for_start(path)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Runtime validates the required configuration and reports optional refusals in health.
    pub fn load_for_start(path: &Path) -> Result<Self, &'static str> {
        let (bytes, _) =
            spud_store::fs::read_trusted_config(path, MAX_CONFIG_BYTES).map_err(|_| "config_unreadable")?;
        let mut cfg: Self = serde_json::from_slice(&bytes).map_err(|_| "config_invalid")?;
        cfg.config_path = Some(path.to_owned());
        cfg.validate_fields()?;
        Ok(cfg)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Unifi { shape: Shape },
    Nas,
    Dns,
    Firewall { vendor: FirewallVendorMode },
}

/// Counters for one input. Refusal codes are `&'static str` from fixed lists, so the map is bounded.
#[derive(Clone, Debug, Default, Serialize)]
pub struct InputCounts {
    pub lines: u64,
    pub lines_too_long: u64,
    pub events_written: u64,
    pub retention_only_not_written: u64,
    pub repeats_not_written: u64,
    /// Class-200 details (signature id or name, policy name, risk) present but refused by their
    /// bounds and so written as null (mapping version 2 only).
    pub ips_values_dropped: u64,
    /// Written gateway events of a class the decoder does not name, by class number (at most
    /// [`MAX_COUNTED_CLASSES`] numbers; the rest in `unclassified_classes_other`).
    pub unclassified_classes: BTreeMap<String, u64>,
    pub unclassified_classes_other: u64,
    /// An unnamed class's title present but refused by its rule (not written).
    pub class_titles_dropped: u64,
    /// Written firewall blocks shaped like a late reply between site machines.
    pub reply_like_blocks: u64,
    /// Gateway context records queued (`unifi.context_output`).
    pub context_records: u64,
    /// Gateway device records prepared for the device output (`unifi.device_output`; shown only when
    /// not zero). What became of them is in the health record's `device_output`.
    #[serde(skip_serializing_if = "is_zero")]
    pub device_records: u64,
    /// Device values kept with invisible characters replaced or cut.
    #[serde(skip_serializing_if = "is_zero")]
    pub device_values_cleaned: u64,
    /// Events of a class the device map does not cover (their keys were not looked for).
    #[serde(skip_serializing_if = "is_zero")]
    pub device_class_unmapped: u64,
    /// Per extension key looked for: how often it was present, absent, or present with a value that
    /// was refused. A key whose name is wrong shows as never present. Only with `device_output`.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub device_keys: BTreeMap<&'static str, KeyCounts>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub device_classes: BTreeMap<String, BTreeMap<&'static str, KeyCounts>>,
    pub documents_accepted: u64,
    pub snapshots: u64,
    pub dns_cases_not_bound: u64,
    pub refused: BTreeMap<&'static str, u64>,
}

/// What became of one device key over many messages.
#[derive(Clone, Copy, Debug, Default, Serialize, PartialEq, Eq)]
pub struct KeyCounts {
    pub present: u64,
    pub absent: u64,
    pub refused: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl InputCounts {
    fn refuse(&mut self, code: &'static str) {
        *self.refused.entry(code).or_insert(0) += 1;
    }
}

struct FileIn {
    key: String,
    path: PathBuf,
    kind: Kind,
    stream: String,
    reader: Reader,
    committed: Position,
    counts: InputCounts,
}

struct UdpIn {
    stream: String,
    bind: SocketAddr,
    receiver: Receiver,
    admission: Admission,
    next: i64,
    reserved: i64,
    counts: InputCounts,
    /// An event of this input was queued and is not yet synced to the event file.
    event_pending: bool,
    /// Seconds since 1970 of the last flush that synced an event of this input.
    last_event_written_at: Option<u64>,
    /// The times as last saved in [`crate::state::TIMES_FILE`] (or loaded from it).
    saved_times: UdpTimes,
    times_path: PathBuf,
    saved_times_in_future: u64,
    saved_times_invalid: u64,
    saved_times_write_errors: u64,
}

impl UdpIn {
    fn times(&self) -> UdpTimes {
        UdpTimes {
            last_datagram_at: self.admission.last_accepted_at,
            last_event_written_at: self.last_event_written_at,
        }
    }

    /// Save the two times when they changed since the last save. They only ride along with a
    /// state save (and the clean stop), never once per datagram. A failure is counted, not fatal:
    /// the times are advice, and the older saved value stays.
    fn save_times(&mut self) {
        let now = self.times();
        save_times_to(now, &mut self.saved_times, &mut self.saved_times_write_errors, &self.times_path, &self.stream);
    }
}

/// [`UdpIn::save_times`] by its fields, for the receive loop, where the datagram still borrows the
/// receiver.
fn save_times_to(now: UdpTimes, saved: &mut UdpTimes, errors: &mut u64, path: &Path, stream: &str) {
    if now == *saved {
        return;
    }
    if now.save(path, stream).is_ok() {
        *saved = now;
    } else {
        *errors += 1;
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Out {
    Unifi,
    /// Written after the events of the same flush, so a context record never precedes its event.
    UnifiContext,
    Nas,
    /// Appended by the collector's thread only.
    NasContext,
    /// Scrubbed OTLP/HTTP JSON agent telemetry events (`spudguard.otlp-agent-event.v1`).
    Otlp,
    /// Multi-vendor normalized firewall log events (`spudguard.firewall-log.v1`).
    Firewall,
}

struct Recent {
    set: HashSet<String>,
    order: VecDeque<String>,
}

impl Recent {
    fn new() -> Self {
        Recent { set: HashSet::new(), order: VecDeque::new() }
    }
    /// True when the id was not seen recently (and remembers it).
    fn insert(&mut self, id: &str) -> bool {
        if self.set.contains(id) {
            return false;
        }
        if self.order.len() >= RECENT_IDS
            && let Some(old) = self.order.pop_front()
        {
            self.set.remove(&old);
        }
        self.set.insert(id.to_owned());
        self.order.push_back(id.to_owned());
        true
    }
}

struct Output {
    /// Shared with the collector's thread, which appends to the storage-server output.
    appender: Arc<Mutex<Appender>>,
    pending: Vec<Vec<u8>>,
    pending_devices: Vec<Vec<u8>>,
    pending_bytes: usize,
    recent: Recent,
}

impl Output {
    fn batch_full(&self) -> bool {
        self.pending.len() >= BATCH_LINES
            || self.pending_devices.len() >= BATCH_LINES
            || self.pending_bytes >= BATCH_BYTES
    }
}

/// The health record, rewritten whole at each interval and at shutdown.
#[derive(Serialize)]
pub struct Health {
    pub schema: &'static str,
    pub version: u32,
    pub pid: u32,
    pub started_at_unix: u64,
    pub written_at_unix: u64,
    /// `running`, `stopped` (clean shutdown) or `failed`.
    pub state: &'static str,
    pub last_error: Option<&'static str>,
    pub memory_bound_bytes: u64,
    pub inputs: BTreeMap<String, InputHealth>,
    pub udp: Option<UdpHealth>,
    pub outputs: BTreeMap<String, OutputCounts>,
    pub snapshots: BTreeMap<String, u64>,
    pub state_saves: u64,
    /// The storage-server collector, per server (empty when not configured).
    pub collectors: BTreeMap<String, ServerHealth>,
    /// The worker threads (`collector`, `storage_extras`), when configured: `running`, or
    /// `ended` when one stopped before the service asked it to (review F12).
    pub threads: BTreeMap<&'static str, &'static str>,
    /// Failed publications of [`RECEIVER_HEALTH_FILE`] since start (each one is retried at the
    /// next health write; none stops the service).
    pub receiver_health_errors: u64,
    /// The optional device output (`unifi.device_output`); absent when it is not configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_output: Option<DeviceOutputHealth>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_archive: Option<DeviceOutputHealth>,
    /// The optional loopback OTLP/HTTP JSON receiver (`otlp`); absent when not configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub otlp: Option<OtlpHealth>,
}

/// `receiver-health.json` in the output directory: what the manager's account needs to tell a
/// quiet receiver from a stopped one, and nothing else (no pid, counts, names, addresses or
/// collector detail). Rewritten whole with each health record, with the same state word and
/// times; `udp` is null without a datagram input, and each time is null until it is known.
#[derive(Serialize)]
pub struct ReceiverHealth {
    pub schema: &'static str,
    pub version: u32,
    pub written_at_unix: u64,
    pub started_at_unix: u64,
    pub state: &'static str,
    pub udp: Option<ReceiverUdp>,
}

#[derive(Serialize)]
pub struct ReceiverUdp {
    pub last_datagram_at: Option<u64>,
    pub last_event_written_at: Option<u64>,
}

impl ReceiverHealth {
    pub fn from_health(h: &Health) -> Self {
        ReceiverHealth {
            schema: "spudguard.feeds-receiver-health",
            version: 1,
            written_at_unix: h.written_at_unix,
            started_at_unix: h.started_at_unix,
            state: h.state,
            udp: h.udp.as_ref().map(|u| ReceiverUdp {
                last_datagram_at: u.last_datagram_at,
                last_event_written_at: u.last_event_written_at,
            }),
        }
    }
}

#[derive(Serialize)]
pub struct InputHealth {
    pub path: PathBuf,
    /// `waiting_for_file` or `following`.
    pub state: &'static str,
    pub offset: u64,
    pub lines_total: u64,
    pub reader: ReaderCounts,
    #[serde(flatten)]
    pub counts: InputCounts,
}

#[derive(Serialize)]
pub struct UdpHealth {
    pub bind: String,
    pub next_sequence: i64,
    pub sequence_reserved_through: i64,
    #[serde(flatten)]
    pub receive: UdpCounts,
    /// `limit_state` and the last minute's drops (review F5).
    #[serde(flatten)]
    pub recent: udp::Recent,
    #[serde(flatten)]
    pub counts: InputCounts,
    /// Seconds since 1970 of the last datagram accepted from an allowed source (the moment
    /// `accepted` last went up), whatever became of it: written, retained only or a repeat.
    /// Absent until known: kept across a restart in `udp-times.json` (see the install note), so
    /// it may be from before `started_at_unix`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_datagram_at: Option<u64>,
    /// Seconds since 1970 of the last time an event from this input was written and synced to
    /// the event file. Absent until known; kept across a restart as above.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_event_written_at: Option<u64>,
    /// Saved times found after the present at the start: dropped, not trusted.
    pub saved_times_in_future: u64,
    /// A saved-times file present but unreadable or of another stream (1), or each saved time
    /// that is not a whole number of seconds.
    pub saved_times_invalid: u64,
    /// Failed saves of the two times (the older saved value stays).
    pub saved_times_write_errors: u64,
}

/// The assembled service.
pub struct Service {
    cfg: Config,
    state_path: PathBuf,
    health_path: PathBuf,
    state: State,
    files: Vec<FileIn>,
    udp: Option<UdpIn>,
    outputs: BTreeMap<Out, Output>,
    snapshots: BTreeMap<String, Vec<u8>>,
    snapshot_counts: BTreeMap<String, u64>,
    started_at: u64,
    started: Instant,
    last_health: Option<Instant>,
    state_saves: u64,
    last_error: Option<&'static str>,
    collector: Option<Collector>,
    collector_health: Arc<Mutex<BTreeMap<String, ServerHealth>>>,
    /// The storage inventory and `MIDDLEWARE` audit (`truenas.collect.inventory`/`middleware`).
    extras: Option<crate::nas_extra::Extras>,
    threads: BTreeMap<&'static str, &'static str>,
    receiver_health_errors: u64,
    /// The device record file's own thread, when `unifi.device_output` is set.
    sidecar: Option<Sidecar>,
    raw_archive: Option<Sidecar>,
    /// The optional loopback OTLP/HTTP JSON receiver, when `otlp` is set.
    otlp: Option<OtlpServer>,
}

/// One worker thread and whether it is still running.
struct Worker {
    name: &'static str,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Worker {
    /// Whether the thread has ended on its own; it is joined then (a panic is also an end).
    fn ended(&mut self) -> bool {
        if !self.handle.as_ref().is_some_and(std::thread::JoinHandle::is_finished) {
            return false;
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        true
    }

    /// Ask-and-wait at shutdown: whether it failed (panicked).
    fn join(&mut self) -> bool {
        self.handle.take().is_some_and(|h| h.join().is_err())
    }
}

/// A collector thread that ended while the service runs leaves its last health behind: mark
/// every server as failed so the health record does not keep saying `ok`.
fn mark_collector_failed(health: &Mutex<BTreeMap<String, ServerHealth>>) {
    if let Ok(mut h) = health.lock() {
        for server in h.values_mut() {
            server.state = "failed";
            server.last_error = Some("collector_thread_failed");
        }
    }
}

fn unix_now() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default()
}

/// Canonical bytes of an event, checked as the manager will read them, with its newline.
pub fn event_line(event: &Map) -> Result<Vec<u8>, &'static str> {
    let mut bytes = canonical::to_vec(&Value::Object(event.clone()));
    if bytes.len() > MAX_EVENT_LINE {
        return Err("event_too_large_for_manager");
    }
    let back = strict::parse(&bytes, &strict::Limits::EVENT).map_err(|_| "output_self_check_failed")?;
    if canonical::to_vec(&back) != bytes {
        return Err("output_self_check_failed");
    }
    bytes.push(b'\n');
    Ok(bytes)
}

impl Service {
    pub fn open(cfg: Config) -> Result<Self, &'static str> {
        Self::open_with(cfg, None)
    }

    /// [`Service::open`], with the device output's file opener replaced (tests put a failing one in).
    pub(crate) fn open_with(cfg: Config, device_sink: Option<SinkFactory>) -> Result<Self, &'static str> {
        Self::open_with_archive_check(cfg, device_sink, Config::check_archive)
    }

    fn open_with_archive_check(
        cfg: Config,
        device_sink: Option<SinkFactory>,
        check_archive: impl FnOnce(&Config, &Paths) -> Result<Option<crate::claims::DirIdentity>, &'static str>,
    ) -> Result<Self, &'static str> {
        cfg.validate_fields()?;
        let (device_check, archive_check) = cfg
            .optional_paths()
            .map_or((Ok(()), Ok(None)), |paths| (cfg.check_device(&paths), check_archive(&cfg, &paths)));
        spud_store::fs::check_private_dir(&cfg.state_dir).map_err(|_| "state_dir_not_private")?;
        let out_meta = std::fs::symlink_metadata(&cfg.output_dir).map_err(|_| "output_dir_missing")?;
        if !out_meta.is_dir() {
            return Err("output_dir_missing");
        }
        let state_path = cfg.state_dir.join("state.json");
        let health_path = cfg.state_dir.join("health.json");
        let state = State::load(&state_path)?;
        let mut files = Vec::new();
        let mut outputs = BTreeMap::new();
        let open_out = |name: &str| -> Result<Output, &'static str> {
            Ok(Output {
                appender: Arc::new(Mutex::new(Appender::open(
                    &cfg.output_dir.join(name),
                    cfg.max_output_file_bytes,
                    cfg.keep_rotated_files,
                )?)),
                pending: Vec::new(),
                pending_devices: Vec::new(),
                pending_bytes: 0,
                recent: Recent::new(),
            })
        };
        let mut add = |key: String, path: &Path, kind: Kind, stream: String, max: usize| {
            let saved = state.inputs.get(&key).copied();
            files.push(FileIn {
                reader: Reader::new(path, max, saved),
                committed: saved.unwrap_or_default(),
                key,
                path: path.to_owned(),
                kind,
                stream,
                counts: InputCounts::default(),
            });
        };
        let mut udp = None;
        if let Some(u) = &cfg.unifi {
            outputs.insert(Out::Unifi, open_out(&u.output)?);
            if let Some(c) = &u.context_output {
                outputs.insert(Out::UnifiContext, open_out(c)?);
            }
            for f in &u.files {
                add(
                    format!("unifi:{}", f.name),
                    &f.path,
                    Kind::Unifi { shape: f.shape },
                    f.stream.clone(),
                    record::MAX_UNIFI_LINE,
                );
            }
            if let Some(c) = &u.udp {
                let allowed: Vec<IpAddr> = u.allowed_sources.iter().filter_map(|s| s.parse().ok()).collect();
                let wait = Duration::from_millis(cfg.poll_interval_ms);
                let receiver = Receiver::bind(c.bind, wait).map_err(|_| "udp_bind_failed")?;
                let reserved = state.reserved.get(&c.stream).copied().unwrap_or(0);
                let times_path = cfg.state_dir.join(crate::state::TIMES_FILE);
                let loaded = UdpTimes::load(&times_path, &c.stream, unix_now().as_secs());
                let mut admission =
                    Admission::new(&allowed, &udp::Limits { rate_per_second: c.rate_per_second, burst: c.burst });
                admission.last_accepted_at = loaded.times.last_datagram_at;
                udp = Some(UdpIn {
                    stream: c.stream.clone(),
                    bind: receiver.local_addr().map_err(|_| "udp_bind_failed")?,
                    receiver,
                    admission,
                    next: reserved + 1,
                    reserved,
                    counts: InputCounts::default(),
                    event_pending: false,
                    last_event_written_at: loaded.times.last_event_written_at,
                    saved_times: loaded.times,
                    times_path,
                    saved_times_in_future: loaded.in_future,
                    saved_times_invalid: loaded.invalid,
                    saved_times_write_errors: 0,
                });
            }
        }
        if let Some(n) = &cfg.truenas {
            outputs.insert(Out::Nas, open_out(&n.output)?);
            for f in &n.files {
                add(format!("truenas:{}", f.name), &f.path, Kind::Nas, String::new(), record::MAX_NAS_LINE);
            }
        }
        if let Some(d) = &cfg.dns {
            for f in &d.files {
                add(format!("dns:{}", f.name), &f.path, Kind::Dns, String::new(), record::MAX_DNS_LINE);
            }
        }
        let mut otlp = None;
        if let Some(o) = &cfg.otlp {
            outputs.insert(Out::Otlp, open_out(&o.output)?);
            otlp = Some(OtlpServer::start(o)?);
        }
        if let Some(fw) = &cfg.firewall {
            outputs.insert(Out::Firewall, open_out(&fw.output)?);
            for f in &fw.files {
                add(
                    format!("firewall:{}", f.name),
                    &f.path,
                    Kind::Firewall { vendor: fw.vendor },
                    String::new(),
                    MAX_FIREWALL_LINE,
                );
            }
        }
        let mut collector = None;
        let mut context_out = None;
        let collector_health = Arc::new(Mutex::new(BTreeMap::new()));
        if let (Some(n), Some(o)) = (&cfg.truenas, outputs.get(&Out::Nas))
            && let (Some(c), Some(snapshot)) = (&n.collect, n.collector_snapshot())
        {
            let sink = Box::new(SharedSink(Arc::clone(&o.appender)));
            let connector = Box::new(NetworkConnector::new(c)?);
            let mut col = Collector::open(c, snapshot, &cfg.state_dir, &cfg.output_dir, sink, connector)?;
            if let Some(x) = &c.context {
                let out = open_out(&x.output)?;
                col.set_context_sink(Box::new(SharedSink(Arc::clone(&out.appender))));
                context_out = Some(out);
            }
            let now = i64::try_from(unix_now().as_secs()).unwrap_or(i64::MAX);
            if let Ok(mut h) = collector_health.lock() {
                *h = col.health(now);
            }
            collector = Some(col);
        }
        if let Some(out) = context_out {
            outputs.insert(Out::NasContext, out);
        }
        let mut extras = None;
        if let Some(c) = cfg.truenas.as_ref().and_then(|n| n.collect.as_ref())
            && (c.inventory.is_some() || c.middleware.is_some())
        {
            let connector = Box::new(crate::nas_extra::NetworkExtraConnector::new(c)?);
            extras = crate::nas_extra::Extras::open(
                c,
                &cfg.state_dir,
                &cfg.output_dir,
                cfg.max_output_file_bytes,
                cfg.keep_rotated_files,
                connector,
            )?;
        }
        // The device output starts last, after everything that must work has opened, and its own
        // failures are never errors here.
        let sidecar = cfg.unifi.as_ref().and_then(|u| u.device_output.as_ref()).map(|name| {
            if let Err(code) = device_check {
                return Sidecar::off(name, code, None);
            }
            let factory = device_sink.unwrap_or_else(|| {
                let (path, max, keep) = (cfg.output_dir.join(name), cfg.max_output_file_bytes, cfg.keep_rotated_files);
                Box::new(move || {
                    Appender::open_device(&path, max, keep).map(|a| Box::new(a) as Box<dyn crate::sidecar::Sink>)
                })
            });
            Sidecar::start(name, factory)
        });
        let started = Instant::now();
        let raw_archive = cfg.unifi.as_ref().and_then(|u| u.raw_archive.clone()).map(|archive| {
            let file = raw_archive::DIRECTORY;
            let bound = archive.max_retained_bytes();
            let identity = match archive_check {
                Ok(Some(identity)) => identity,
                Ok(None) => return Sidecar::off(file, "config_raw_archive_directory_unavailable", Some(bound)),
                Err(code) => return Sidecar::off(file, code, Some(bound)),
            };
            let path = cfg.state_dir.join(file);
            Sidecar::start_archive(
                file,
                raw_archive::QUEUE_LINES,
                bound,
                Box::new(move || {
                    Archive::open(&path, identity, &archive).map(|a| Box::new(a) as Box<dyn crate::sidecar::Sink>)
                }),
            )
        });
        Ok(Service {
            extras,
            collector,
            collector_health,
            state_path,
            health_path,
            state,
            files,
            udp,
            outputs,
            snapshots: BTreeMap::new(),
            snapshot_counts: BTreeMap::new(),
            started_at: unix_now().as_secs(),
            started,
            last_health: None,
            state_saves: 0,
            last_error: None,
            threads: BTreeMap::new(),
            receiver_health_errors: 0,
            sidecar,
            raw_archive,
            otlp,
            cfg,
        })
    }

    /// The bound UDP address, when a listener is configured.
    pub fn udp_addr(&self) -> Option<SocketAddr> {
        self.udp.as_ref().map(|u| u.bind)
    }

    /// The bound loopback OTLP/HTTP address, when the optional OTLP receiver is configured.
    pub fn otlp_addr(&self) -> Option<SocketAddr> {
        self.otlp.as_ref().map(OtlpServer::local_addr)
    }

    /// Queue an event line; true when it was queued (not refused, not a recent repeat).
    fn queue(
        outputs: &mut BTreeMap<Out, Output>,
        out: Out,
        event: &Map,
        counts: &mut InputCounts,
    ) -> Result<bool, &'static str> {
        let Some(o) = outputs.get_mut(&out) else { return Err("output_not_configured") };
        let line = match event_line(event) {
            Ok(l) => l,
            Err(code) => {
                counts.refuse(code);
                return Ok(false);
            }
        };
        let id = event.get("event_id").and_then(Value::as_str).unwrap_or("");
        if !o.recent.insert(id) {
            counts.repeats_not_written += 1;
            return Ok(false);
        }
        o.pending_bytes += line.len();
        o.pending.push(line);
        counts.events_written += 1;
        Ok(true)
    }

    /// Count what a written gateway event says and queue its context record, when the context
    /// file is configured. A record that fails the manager's own check is refused and counted
    /// (`context_record_invalid`); the event is already queued either way.
    fn gateway_context(
        u: &UnifiConfig,
        outputs: &mut BTreeMap<Out, Output>,
        counts: &mut InputCounts,
        event: &Map,
        unnamed: Option<&unifi::UnnamedClass>,
    ) {
        let class = event.get("signature_id").and_then(Value::as_str).unwrap_or("");
        if let Some(n) = unnamed {
            if let Some(c) = counts.unclassified_classes.get_mut(class) {
                *c += 1;
            } else if counts.unclassified_classes.len() < MAX_COUNTED_CLASSES {
                counts.unclassified_classes.insert(class.to_owned(), 1);
            } else {
                counts.unclassified_classes_other += 1;
            }
            counts.class_titles_dropped += u64::from(n.title_dropped);
        }
        let Some(record) = unifi::context_record(event, unnamed, &u.service_ports) else { return };
        if record.get("direction").and_then(Value::as_str) == Some("reply_like") {
            counts.reply_like_blocks += 1;
        }
        let Some(o) = outputs.get_mut(&Out::UnifiContext) else { return };
        let mut line = canonical::to_vec(&Value::Object(record));
        if spud_ingest::event_context::check_gateway_context(&line).is_err() {
            counts.refuse("context_record_invalid");
            return;
        }
        line.push(b'\n');
        o.pending_bytes += line.len();
        o.pending.push(line);
        counts.context_records += 1;
    }

    /// Project device records alongside the base batch for submission after commit.
    fn gateway_device(counts: &mut InputCounts, event: &Map, device: &unifi::DeviceReading) -> Option<Vec<u8>> {
        if !device.mapped {
            counts.device_class_unmapped += 1;
            return None;
        }
        let class = event.get("signature_id").and_then(Value::as_str)?;
        let keys = counts.device_classes.entry(class.to_owned()).or_default();
        for (key, outcome) in &device.keys {
            for k in [counts.device_keys.entry(key).or_default(), keys.entry(key).or_default()] {
                match outcome {
                    unifi::KeyOutcome::Present => k.present += 1,
                    unifi::KeyOutcome::Absent => k.absent += 1,
                    unifi::KeyOutcome::Refused => k.refused += 1,
                }
            }
        }
        counts.device_values_cleaned += device.cleaned;
        let record = unifi::device_record(event, &device.identity)?;
        if !unifi::device_record_ok(&record) {
            counts.refuse("device_record_invalid");
            return None;
        }
        let mut line = canonical::to_vec(&Value::Object(record));
        line.push(b'\n');
        counts.device_records += 1;
        Some(line)
    }

    fn gateway(
        cfg: &Config,
        outputs: &mut BTreeMap<Out, Output>,
        counts: &mut InputCounts,
        row: &unifi::Received<'_>,
        stream: &str,
    ) -> Result<(), &'static str> {
        let Some(u) = &cfg.unifi else { return Err("output_not_configured") };
        let site = unifi::Site { stream, allowed_sources: &u.allowed_sources };
        let mapping = unifi::Mapping::from_version(u.mapping_version).unwrap_or(unifi::Mapping::DEFAULT);
        // The device facts are read only when the device output is configured.
        let options = unifi::Options { device: u.device_output.is_some() };
        match unifi::project_with(row, &site, mapping, options) {
            Err(e) => counts.refuse(e.code()),
            Ok(unifi::Projected { event, ips_dropped, unnamed, device, ips_enforcement: _ }) => {
                counts.ips_values_dropped += ips_dropped.count();
                let sid = event.get("signature_id").and_then(Value::as_str).unwrap_or("");
                let emit_device = if unifi::retention_only(sid) && !u.write_retention_only {
                    counts.retention_only_not_written += 1;
                    true
                } else if Self::queue(outputs, Out::Unifi, &event, counts)? {
                    Self::gateway_context(u, outputs, counts, &event, unnamed.as_ref());
                    true
                } else {
                    false
                };
                if emit_device
                    && options.device
                    && let Some(line) = Self::gateway_device(counts, &event, &device)
                {
                    outputs.get_mut(&Out::Unifi).ok_or("output_not_configured")?.pending_devices.push(line);
                }
            }
        }
        Ok(())
    }

    /// `number` is the line's place in the input, from 1 (every returned line, long or not, counts).
    fn handle_line(&mut self, index: usize, number: u64, line: Line) -> Result<(), &'static str> {
        let Some(f) = self.files.get_mut(index) else { return Ok(()) };
        f.counts.lines += 1;
        let text = match line {
            Line::TooLong => {
                f.counts.lines_too_long += 1;
                return Ok(());
            }
            Line::Text(t) => t,
        };
        match f.kind {
            Kind::Unifi { shape } => match record::gateway(&text, shape) {
                Err(e) => f.counts.refuse(e.code()),
                Ok(g) => {
                    // A recorded line is numbered by its place in the input; a receiver row carries its own.
                    let sequence = g.sequence.unwrap_or(i64::try_from(number).unwrap_or(0));
                    Self::gateway(&self.cfg, &mut self.outputs, &mut f.counts, &g.received(sequence), &f.stream)?;
                }
            },
            Kind::Nas => {
                let Some(n) = &self.cfg.truenas else { return Ok(()) };
                let parsed = record::document(&text, record::MAX_NAS_LINE)
                    .and_then(|(now, doc)| nas::document(&doc, &n.endpoints, now));
                match parsed {
                    Err(e) => f.counts.refuse(e.code()),
                    Ok(nas::Document::Events(events)) => {
                        f.counts.documents_accepted += 1;
                        for e in &events {
                            Self::queue(&mut self.outputs, Out::Nas, e, &mut f.counts)?;
                        }
                    }
                    Ok(nas::Document::Health(bytes)) => {
                        f.counts.documents_accepted += 1;
                        f.counts.snapshots += 1;
                        self.snapshots.insert(n.health_snapshot.clone(), bytes);
                    }
                }
            }
            Kind::Dns => {
                let Some(d) = &self.cfg.dns else { return Ok(()) };
                let parsed = record::document(&text, record::MAX_DNS_LINE)
                    .and_then(|(now, doc)| dns::publish(&doc, &d.site_id, &d.source_label, now));
                match parsed {
                    Err(e) => f.counts.refuse(e.code()),
                    Ok(p) => {
                        f.counts.documents_accepted += 1;
                        f.counts.snapshots += 1;
                        f.counts.dns_cases_not_bound += p.cases as u64;
                        self.snapshots.insert(d.snapshot.clone(), p.snapshot);
                    }
                }
            }
            Kind::Firewall { vendor } => {
                let Some(fw) = &self.cfg.firewall else { return Ok(()) };
                let raw = text.strip_suffix(b"\r").unwrap_or(&text);
                let Ok(line_str) = std::str::from_utf8(raw) else {
                    f.counts.refuse("firewall_log_utf8");
                    return Ok(());
                };
                let parsed = match vendor {
                    FirewallVendorMode::Auto => firewall_log::parse_firewall_log_line(line_str),
                    FirewallVendorMode::OpnsensePfsense => firewall_log::parse_filterlog(line_str),
                    FirewallVendorMode::Mikrotik => firewall_log::parse_mikrotik_firewall(line_str),
                    FirewallVendorMode::LinuxNetfilter => firewall_log::parse_linux_netfilter(line_str),
                };
                match parsed {
                    Err(e) => f.counts.refuse(e.code()),
                    Ok(ev) => {
                        if ev.action == FirewallAction::Pass && !fw.write_pass_events {
                            f.counts.retention_only_not_written += 1;
                            return Ok(());
                        }
                        if let Value::Object(mut map) = ev.to_value() {
                            map.insert("input".into(), Value::from(f.key.as_str()));
                            map.insert("line_number".into(), Value::from(number));
                            let mut hash_buf = Vec::new();
                            hash_buf.extend_from_slice(f.key.as_bytes());
                            hash_buf.push(b'\n');
                            hash_buf.extend_from_slice(number.to_string().as_bytes());
                            hash_buf.push(b'\n');
                            hash_buf.extend_from_slice(&canonical::to_vec(&Value::Object(map.clone())));
                            map.insert("event_id".into(), Value::from(format!("fw-{}", sha256_hex(&hash_buf))));
                            Self::queue(&mut self.outputs, Out::Firewall, &map, &mut f.counts)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn pending_full(&self) -> bool {
        self.outputs.values().any(Output::batch_full)
    }

    fn save_state(&mut self) -> Result<(), &'static str> {
        let mut st = State::fresh();
        // Inputs no longer configured keep their saved places, so adding them back resumes.
        st.inputs = self.state.inputs.clone();
        for f in &self.files {
            st.inputs.insert(f.key.clone(), f.committed);
        }
        st.reserved = self.state.reserved.clone();
        if let Some(u) = &self.udp {
            st.reserved.insert(u.stream.clone(), u.reserved);
        }
        if st != self.state {
            st.save(&self.state_path)?;
            self.state_saves += 1;
            self.state = st;
            if let Some(u) = self.udp.as_mut() {
                u.save_times();
            }
        }
        Ok(())
    }

    /// Append, sync, snapshot, then save the reading places. See the module comment.
    pub fn flush(&mut self) -> Result<(), &'static str> {
        let device_lines = self.outputs.get_mut(&Out::Unifi).map(|o| std::mem::take(&mut o.pending_devices));
        for o in self.outputs.values_mut() {
            let mut appender = o.appender.lock().map_err(|_| "output_lock_failed")?;
            for line in o.pending.drain(..) {
                appender.append(&line)?;
            }
            o.pending_bytes = 0;
            appender.sync()?;
        }
        if let Some(u) = self.udp.as_mut()
            && u.event_pending
        {
            u.event_pending = false;
            u.last_event_written_at = Some(unix_now().as_secs());
        }
        for (name, bytes) in std::mem::take(&mut self.snapshots) {
            write_snapshot(&self.cfg.output_dir.join(&name), &bytes)?;
            *self.snapshot_counts.entry(name).or_insert(0) += 1;
        }
        for f in &mut self.files {
            f.committed = f.reader.position();
        }
        self.save_state()?;
        if let (Some(sidecar), Some(lines)) = (&self.sidecar, device_lines) {
            for line in lines {
                sidecar.offer(line);
            }
        }
        Ok(())
    }

    fn receive(&mut self, wait: Duration) -> Result<bool, &'static str> {
        let Some(u) = self.udp.as_mut() else { return Ok(false) };
        u.receiver.set_wait(wait).map_err(|_| "udp_receive_failed")?;
        let mut any = false;
        for n in 0..BATCH_LINES {
            if n == 1 {
                // After the first datagram the rest of this batch does not wait, whatever became
                // of it: dropped ones must not let their sender hold the loop for a poll each.
                u.receiver.set_wait(Duration::from_millis(1)).map_err(|_| "udp_receive_failed")?;
            }
            let got = match u.receiver.recv() {
                Ok(g) => g,
                Err(_) => {
                    u.admission.counts.receive_errors += 1;
                    break;
                }
            };
            let Some((peer, data)) = got else { break };
            any = true;
            let peer = udp::canonical_ip(peer);
            if let Some(archive) = &self.raw_archive
                && u.admission.allowed(peer)
            {
                let micros = i64::try_from(unix_now().as_micros()).unwrap_or(i64::MAX);
                archive.offer(raw_archive::encode(unifi::format_received_at(micros), peer, data));
            }
            let mono = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
            if u.admission.admit_at(peer, data.len(), mono, unix_now().as_secs()) == Verdict::Drop {
                continue;
            }
            if u.next > u.reserved {
                // Reserve before use, so no number is ever given to two datagrams.
                u.reserved = u.next.saturating_add(RESERVE_BLOCK - 1);
                let mut st = self.state.clone();
                st.reserved.insert(u.stream.clone(), u.reserved);
                st.save(&self.state_path)?;
                self.state = st;
                self.state_saves += 1;
                let now = UdpTimes {
                    last_datagram_at: u.admission.last_accepted_at,
                    last_event_written_at: u.last_event_written_at,
                };
                save_times_to(now, &mut u.saved_times, &mut u.saved_times_write_errors, &u.times_path, &u.stream);
            }
            let sequence = u.next;
            u.next += 1;
            let micros = i64::try_from(unix_now().as_micros()).unwrap_or(i64::MAX);
            let received_at = unifi::format_received_at(micros);
            let source = peer.to_string();
            let row = unifi::Received {
                sequence,
                received_at: &received_at,
                source_ip: &source,
                raw: data,
                sha256: None,
                canonical_json: None,
            };
            let written_before = u.counts.events_written;
            Self::gateway(&self.cfg, &mut self.outputs, &mut u.counts, &row, &u.stream)?;
            u.event_pending |= u.counts.events_written > written_before;
            if self.outputs.values().any(Output::batch_full) {
                break;
            }
        }
        Ok(any)
    }

    fn drain_otlp(&mut self) -> Result<bool, &'static str> {
        let Some(server) = &self.otlp else { return Ok(false) };
        let lines = server.drain(BATCH_LINES);
        if lines.is_empty() {
            return Ok(false);
        }
        let Some(out) = self.outputs.get_mut(&Out::Otlp) else {
            return Err("output_not_configured");
        };
        for line in lines {
            let vec = line.into_vec();
            out.pending_bytes += vec.len();
            out.pending.push(vec);
        }
        Ok(true)
    }

    /// One step of the loop. Returns true when anything arrived.
    pub fn step(&mut self) -> Result<bool, &'static str> {
        let poll = Duration::from_millis(self.cfg.poll_interval_ms);
        let mut busy = false;
        for i in 0..self.files.len() {
            let lines = match self.files.get_mut(i) {
                Some(f) => f.reader.poll(BATCH_LINES, BATCH_BYTES).map_err(|_| "input_read_failed")?,
                None => break,
            };
            busy |= !lines.is_empty();
            let after = self.files.get(i).map_or(0, |f| f.reader.position().lines);
            let first = after.saturating_sub(lines.len() as u64) + 1;
            for (n, line) in (first..).zip(lines) {
                self.handle_line(i, n, line)?;
            }
            if self.pending_full() {
                self.flush()?;
            }
        }
        busy |= self.drain_otlp()?;
        let wait = if busy { Duration::from_millis(1) } else { poll };
        if self.udp.is_some() {
            busy |= self.receive(wait)?;
        } else if !busy {
            std::thread::sleep(poll);
            busy |= self.drain_otlp()?;
        }
        self.flush()?;
        Ok(busy)
    }

    pub fn health(&self, state: &'static str) -> Health {
        let inputs = self
            .files
            .iter()
            .map(|f| {
                let pos = f.reader.position();
                (
                    f.key.clone(),
                    InputHealth {
                        path: f.path.clone(),
                        state: if f.reader.is_open() { "following" } else { "waiting_for_file" },
                        offset: pos.offset,
                        lines_total: pos.lines,
                        reader: f.reader.counts(),
                        counts: f.counts.clone(),
                    },
                )
            })
            .collect();
        let udp = self.udp.as_ref().map(|u| UdpHealth {
            bind: u.bind.to_string(),
            next_sequence: u.next,
            sequence_reserved_through: u.reserved,
            receive: u.admission.counts,
            recent: u.admission.recent(u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)),
            counts: u.counts.clone(),
            last_datagram_at: u.admission.last_accepted_at,
            last_event_written_at: u.last_event_written_at,
            saved_times_in_future: u.saved_times_in_future,
            saved_times_invalid: u.saved_times_invalid,
            saved_times_write_errors: u.saved_times_write_errors,
        });
        let outputs = self
            .outputs
            .values()
            .filter_map(|o| {
                let a = o.appender.lock().ok()?;
                let name = a.path().file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                Some((name, a.counts()))
            })
            .collect();
        let collectors = self.collector_health.lock().map(|h| h.clone()).unwrap_or_default();
        Health {
            schema: "spudguard.feeds-health",
            version: 1,
            pid: std::process::id(),
            started_at_unix: self.started_at,
            written_at_unix: unix_now().as_secs(),
            state,
            last_error: self.last_error,
            memory_bound_bytes: MEMORY_BOUND_BYTES,
            inputs,
            udp,
            outputs,
            snapshots: self.snapshot_counts.clone(),
            state_saves: self.state_saves,
            collectors,
            threads: self.threads.clone(),
            receiver_health_errors: self.receiver_health_errors,
            device_output: self.sidecar.as_ref().map(Sidecar::health),
            raw_archive: self.raw_archive.as_ref().map(Sidecar::health),
            otlp: self.otlp.as_ref().map(OtlpServer::health),
        }
    }

    /// Wait (at most `limit`) until every device record handed to the device output has been
    /// written or counted as lost. For tests and shutdown; the receiver's loop never waits.
    pub fn settle_device_output(&self, limit: Duration) -> bool {
        self.sidecar.as_ref().is_none_or(|s| s.settle(limit))
    }

    /// Write the private health record, after publishing [`RECEIVER_HEALTH_FILE`] from the same
    /// record (so a publish failure is already counted in it). A publish failure never fails this.
    pub fn write_health(&mut self, state: &'static str) -> Result<(), &'static str> {
        self.write_health_record(self.health(state))
    }

    fn write_health_record(&mut self, mut health: Health) -> Result<(), &'static str> {
        let public = serde_json::to_vec(&ReceiverHealth::from_health(&health)).map_err(|_| "health_encode_failed");
        if public.and_then(|b| write_snapshot(&self.cfg.output_dir.join(RECEIVER_HEALTH_FILE), &b)).is_err() {
            self.receiver_health_errors += 1;
            health.receiver_health_errors = self.receiver_health_errors;
        }
        let bytes = serde_json::to_vec(&health).map_err(|_| "health_encode_failed")?;
        spud_store::fs::write_private_file_atomic(&self.health_path, &bytes).map_err(|_| "health_write_failed")?;
        self.last_health = Some(Instant::now());
        Ok(())
    }

    /// Start the collector on its own thread (it polls on its own schedule and appends to the
    /// shared storage-server output). Returns the thread, which ends when `stop` is set.
    fn start_collector(&mut self, stop: &Arc<AtomicBool>) -> Result<Option<std::thread::JoinHandle<()>>, &'static str> {
        let Some(mut collector) = self.collector.take() else { return Ok(None) };
        let stop = Arc::clone(stop);
        let health = Arc::clone(&self.collector_health);
        let handle = std::thread::Builder::new()
            .name("feedsd-collect".to_owned())
            .spawn(move || {
                let clock = || i64::try_from(unix_now().as_secs()).unwrap_or(i64::MAX);
                collector.run(&stop, &health, &clock);
                if let Ok(mut h) = health.lock() {
                    *h = collector.health(clock());
                }
            })
            .map_err(|_| "collector_start_failed")?;
        Ok(Some(handle))
    }

    /// Start the storage inventory and `MIDDLEWARE` audit on their own thread, when configured.
    fn start_extras(&mut self, stop: &Arc<AtomicBool>) -> Result<Option<std::thread::JoinHandle<()>>, &'static str> {
        let Some(mut extras) = self.extras.take() else { return Ok(None) };
        let stop = Arc::clone(stop);
        let handle = std::thread::Builder::new()
            .name("feedsd-nas-extra".to_owned())
            .spawn(move || {
                let clock = || i64::try_from(unix_now().as_secs()).unwrap_or(i64::MAX);
                extras.run(&stop, &clock);
            })
            .map_err(|_| "collector_start_failed")?;
        Ok(Some(handle))
    }

    /// Run until `stop` is set. Flushes and writes a final health record either way.
    pub fn run(&mut self, stop: &AtomicBool) -> Result<(), &'static str> {
        let interval = Duration::from_secs(self.cfg.health_interval_secs);
        self.write_health("running")?;
        let collector_stop = Arc::new(AtomicBool::new(false));
        let mut workers: Vec<Worker> = Vec::new();
        if let Some(handle) = self.start_collector(&collector_stop)? {
            workers.push(Worker { name: "collector", handle: Some(handle) });
        }
        if let Some(handle) = self.start_extras(&collector_stop)? {
            workers.push(Worker { name: "storage_extras", handle: Some(handle) });
        }
        for w in &workers {
            self.threads.insert(w.name, "running");
        }
        let result = loop {
            if stop.load(Ordering::Relaxed) {
                break Ok(());
            }
            if let Err(e) = self.step() {
                break Err(e);
            }
            // A worker that ended before it was asked to (a panic, a poisoned lock) is a fault:
            // shown at once in health; the gateway and file inputs keep running (review F12).
            let mut ended = false;
            for w in &mut workers {
                if w.ended() {
                    ended = true;
                    self.threads.insert(w.name, "ended");
                    self.last_error = Some("collector_thread_failed");
                    if w.name == "collector" {
                        mark_collector_failed(&self.collector_health);
                    }
                }
            }
            if (ended || self.last_health.is_none_or(|t| t.elapsed() >= interval))
                && let Err(e) = self.write_health("running")
            {
                break Err(e);
            }
        };
        collector_stop.store(true, Ordering::Relaxed);
        if let Some(otlp) = self.otlp.as_mut() {
            otlp.stop();
        }
        for w in &mut workers {
            if w.join() && result.is_ok() {
                self.last_error = Some("collector_thread_failed");
            }
        }
        let result = result.and_then(|()| {
            while self.drain_otlp()? {
                self.flush()?;
            }
            self.flush()
        });
        if result.is_ok()
            && let Some(u) = self.udp.as_mut()
        {
            u.save_times();
        }
        self.last_error = result.as_ref().err().copied().or(self.last_error);
        let state = if result.is_ok() { "stopped" } else { "failed" };
        let persisted = self.write_health(state);
        if self.sidecar.is_some() || self.raw_archive.is_some() {
            let deadline = Instant::now() + Duration::from_secs(2);
            for output in [&mut self.sidecar, &mut self.raw_archive].into_iter().flatten() {
                output.finish(deadline.saturating_duration_since(Instant::now()));
            }
            // Essential health is already on disk. Refresh it with the writers' terminal states.
            if persisted.is_ok() {
                let _ = self.write_health(state);
            }
        }
        result.and(persisted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review F12: a worker thread that ends on its own is seen, and the collector's servers stop
    /// saying `ok`.
    #[test]
    fn a_worker_that_ends_is_seen_and_its_servers_marked_failed() {
        let gate = Arc::new(AtomicBool::new(false));
        let g = Arc::clone(&gate);
        let mut w = Worker {
            name: "collector",
            handle: Some(std::thread::spawn(move || {
                while !g.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                panic!("worker failed");
            })),
        };
        assert!(!w.ended(), "still running");
        gate.store(true, Ordering::Relaxed);
        let started = Instant::now();
        while !w.ended() {
            assert!(started.elapsed() < Duration::from_secs(10));
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(w.handle.is_none() && !w.join(), "joined once");
        let health = Mutex::new(BTreeMap::from([(
            "store-a".to_owned(),
            ServerHealth { state: "ok", ..ServerHealth::default() },
        )]));
        mark_collector_failed(&health);
        let h = health.lock().unwrap();
        assert_eq!((h["store-a"].state, h["store-a"].last_error), ("failed", Some("collector_thread_failed")));
    }

    // ----- the device output can never hurt the base path -----

    use crate::sidecar::Sink;

    struct Rig {
        _root: tempfile::TempDir,
        state: PathBuf,
        out: PathBuf,
        input: PathBuf,
    }

    fn rig() -> Rig {
        let root = tempfile::tempdir().unwrap();
        let (state, out, input) = (root.path().join("state"), root.path().join("out"), root.path().join("in"));
        for d in [&state, &out, &input] {
            std::fs::create_dir(d).unwrap();
        }
        std::fs::set_permissions(&state, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        Rig { _root: root, state, out, input }
    }

    const STREAM: &str = "11111111111111111111111111111111";

    fn lines(n: usize) -> Vec<u8> {
        let mut data = Vec::new();
        for i in 0..n {
            let raw = format!(
                "CEF:0|Ubiquiti|UniFi Network|1|203|Firewall Blocked|5|UNIFIsrcClientMac=02:00:00:00:{:02x}:01 src=192.0.2.{}",
                i % 250,
                i % 250 + 1
            );
            data.extend_from_slice(&record::encode_recorded(
                &format!("2026-01-01T00:00:{:02}+00:00", i % 60),
                "192.0.2.10",
                raw.as_bytes(),
            ));
            data.push(b'\n');
        }
        data
    }

    fn golden_403_line() -> Vec<u8> {
        let raw = "CEF:0|Ubiquiti|UniFi Network|1|403|Wired Client Connected|5|UNIFIclientMac=02:00:00:00:00:01 UNIFIconnectedToDeviceName=Switch-A src=192.0.2.1";
        let mut data = record::encode_recorded("2026-01-01T00:00:00+00:00", "192.0.2.10", raw.as_bytes());
        data.push(b'\n');
        data
    }

    fn config(r: &Rig, device: bool, max_bytes: u64) -> Config {
        let device = if device { r#""device_output": "device.jsonl", "# } else { "" };
        let text = format!(
            r#"{{"state_dir": "{}", "output_dir": "{}", "max_output_file_bytes": {max_bytes}, "keep_rotated_files": 2, "health_interval_secs": 5, "poll_interval_ms": 50,
                "unifi": {{{device}"allowed_sources": ["192.0.2.10"], "files": [{{"name": "recorded", "path": "{}", "shape": "recorded", "stream": "{STREAM}"}}]}}}}"#,
            r.state.display(),
            r.out.display(),
            r.input.join("unifi.rec").display()
        );
        Config::parse(text.as_bytes()).unwrap()
    }

    fn drain(svc: &mut Service) {
        for _ in 0..200 {
            if !svc.step().unwrap() {
                return;
            }
        }
        panic!("never drained");
    }

    /// The base events and the committed reading place after `n` input lines, as they must be whatever
    /// the device output does.
    fn assert_base_intact(r: &Rig, n: usize) {
        let events = std::fs::read(r.out.join("unifi.jsonl")).unwrap();
        assert_eq!(events.iter().filter(|b| **b == b'\n').count(), n);
        let st = State::load(&r.state.join("state.json")).unwrap();
        assert_eq!(st.inputs.get("unifi:recorded").map(|p| p.lines), Some(n as u64));
    }

    #[test]
    fn round4_device_ancestor_is_refused_at_check_and_keeps_base_running() {
        for name in ["device.jsonl", "device.jsonl.2"] {
            let r = rig();
            let mut cfg = config(&r, true, 1_048_576);
            let alias = r.input.join("alias");
            std::os::unix::fs::symlink(&r.out, &alias).unwrap();
            let u = cfg.unifi.as_mut().unwrap();
            u.files.push(UnifiFile {
                name: "missing".into(),
                path: alias.join(name).join("feed"),
                shape: Shape::Recorded,
                stream: "22222222222222222222222222222222".into(),
            });
            assert_eq!(cfg.validate(), Err("config_output_name_overlaps"));
            std::fs::write(r.input.join("unifi.rec"), lines(1)).unwrap();
            let mut svc = Service::open(cfg).unwrap();
            drain(&mut svc);
            assert_base_intact(&r, 1);
            let health = svc.health("running").device_output.unwrap();
            assert_eq!((health.state, health.last_error), ("off", Some("config_output_name_overlaps")));
            assert!(!r.out.join(name).exists());
        }
    }

    #[test]
    fn round4_archive_shared_filesystem_is_refused_and_keeps_base_running() {
        let r = rig();
        let mut cfg = config(&r, false, 1_048_576);
        let u = cfg.unifi.as_mut().unwrap();
        u.udp = Some(UdpConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            stream: "22222222222222222222222222222222".into(),
            rate_per_second: 1,
            burst: 2,
        });
        u.raw_archive = Some(serde_json::from_str("{}").unwrap());
        let directory = r.state.join(raw_archive::DIRECTORY);
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        assert_eq!(cfg.validate(), Err("config_raw_archive_shared_filesystem"));
        std::fs::write(r.input.join("unifi.rec"), lines(1)).unwrap();
        let mut svc = Service::open(cfg).unwrap();
        drain(&mut svc);
        assert_base_intact(&r, 1);
        let h = svc.health("running").raw_archive.unwrap();
        assert_eq!((h.state, h.last_error), ("off", Some("config_raw_archive_shared_filesystem")));
        assert_eq!(std::fs::read_dir(directory).unwrap().count(), 0);
    }

    #[test]
    fn round4_archive_refuses_required_paths_and_reports_an_over_ceiling_bound() {
        let r = rig();
        let mut cfg = config(&r, false, 1_048_576);
        let u = cfg.unifi.as_mut().unwrap();
        u.udp = Some(UdpConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            stream: "22222222222222222222222222222222".into(),
            rate_per_second: 1,
            burst: 2,
        });
        u.raw_archive = Some(serde_json::from_str("{}").unwrap());
        std::fs::write(r.input.join("unifi.rec"), lines(1)).unwrap();
        let archive_dir = r.state.join(raw_archive::DIRECTORY);
        std::fs::create_dir(&archive_dir).unwrap();
        cfg.output_dir = archive_dir.clone();
        assert_eq!(cfg.validate(), Err("config_raw_archive_path_conflict"));
        let mut svc = Service::open(cfg.clone()).unwrap();
        drain(&mut svc);
        assert_eq!(std::fs::read(archive_dir.join("unifi.jsonl")).unwrap().iter().filter(|&&b| b == b'\n').count(), 1);
        let h = svc.health("running").raw_archive.unwrap();
        assert_eq!((h.state, h.last_error), ("off", Some("config_raw_archive_path_conflict")));
        drop(svc);

        cfg.output_dir = r.out.clone();
        let archive = cfg.unifi.as_mut().unwrap().raw_archive.as_mut().unwrap();
        archive.max_bytes = 8 * 1024 * 1024;
        archive.ceiling_bytes = 2 * 1024 * 1024;
        assert_eq!(cfg.validate(), Err("config_raw_archive_ceiling_exceeded"));
        assert_eq!(cfg.raw_archive_max_retained_bytes(), Some(8 * 1024 * 1024));
        let svc = Service::open(cfg).unwrap();
        let h = svc.health("running").raw_archive.unwrap();
        assert_eq!(
            (h.state, h.last_error, h.max_retained_bytes),
            ("off", Some("config_raw_archive_ceiling_exceeded"), Some(8 * 1024 * 1024))
        );
    }

    struct Faulty(&'static str);
    impl Sink for Faulty {
        fn append(&mut self, _l: &[u8]) -> Result<(), &'static str> {
            match self.0 {
                "append" => Err("output_write_failed"),
                "rotate" => Err("output_rotate_failed"),
                "panic" => panic!("synthetic writer panic"),
                _ => Ok(()),
            }
        }
        fn sync(&mut self) -> Result<(), &'static str> {
            if self.0 == "sync" { Err("output_sync_failed") } else { Ok(()) }
        }
        fn counts(&self) -> OutputCounts {
            OutputCounts::default()
        }
    }

    #[test]
    fn a_device_output_that_cannot_open_append_rotate_or_sync_never_hurts_the_base_path() {
        for (mode, code) in [
            ("append", "output_write_failed"),
            ("rotate", "output_rotate_failed"),
            ("sync", "output_sync_failed"),
            ("open", "output_open_failed"),
        ] {
            let r = rig();
            std::fs::write(r.input.join("unifi.rec"), lines(30)).unwrap();
            let factory: SinkFactory = if mode == "open" {
                Box::new(|| Err("output_open_failed"))
            } else {
                Box::new(move || Ok(Box::new(Faulty(mode)) as Box<dyn Sink>))
            };
            // Startup is not stopped, the base events are written and the reading place committed.
            let mut cfg = config(&r, true, 1_048_576);
            cfg.truenas = Some(
                serde_json::from_value(serde_json::json!({
                    "collect": { "servers": [{
                        "name": "store-a", "address": "192.0.2.20", "sha256": "ab".repeat(32),
                        "credential_file": r.input.join("missing.json")
                    }]}
                }))
                .unwrap(),
            );
            let mut svc = Service::open_with(cfg, Some(factory)).unwrap();
            drain(&mut svc);
            assert!(svc.settle_device_output(std::time::Duration::from_secs(5)), "{mode}");
            assert_base_intact(&r, 30);
            // The loss is counted by its code, in health.
            let h = svc.health("running");
            let d = h.device_output.as_ref().unwrap();
            assert_eq!((d.state, d.last_error), ("off", Some(code)), "{mode}");
            assert!(d.errors.get(code).is_some_and(|n| *n >= 1), "{mode}");
            assert_eq!(d.synced + d.dropped_write_failed + d.dropped_queue_full, 30, "{mode}: {d:?}");
            assert!(h.inputs["unifi:recorded"].counts.refused.is_empty());
            // The whole `run` loop ends cleanly when asked, with the final state `stopped` (so no
            // worker is ever signalled to stop by the device output's fault).
            let stop = Arc::new(AtomicBool::new(false));
            let s2 = Arc::clone(&stop);
            // Stop only after the first collector poll has published its snapshot. The
            // initial health sync can take longer than a fixed startup sleep on a busy disk.
            let snapshot = r.out.join("nas-health.json");
            let t = std::thread::spawn(move || {
                let start = Instant::now();
                while !snapshot.is_file() && start.elapsed() < Duration::from_secs(5) {
                    std::thread::park_timeout(Duration::from_millis(5));
                }
                let published = snapshot.is_file();
                s2.store(true, Ordering::Relaxed);
                published
            });
            assert_eq!(svc.run(&stop), Ok(()), "{mode}");
            assert!(t.join().unwrap(), "{mode}: collector did not publish before stop");
            let health = std::fs::read(r.state.join("health.json")).unwrap();
            let health: serde_json::Value = serde_json::from_slice(&health).unwrap();
            assert_eq!(health["state"], "stopped", "{mode}");
            assert_eq!(health["threads"]["collector"], "running", "{mode}");
            assert!(r.out.join("nas-health.json").exists(), "{mode}");
        }
    }

    #[test]
    fn a_symbolic_link_at_the_device_file_disables_it_and_never_stops_startup() {
        let r = rig();
        std::fs::write(r.input.join("unifi.rec"), lines(10)).unwrap();
        let target = r.out.join("elsewhere");
        std::fs::write(&target, b"keep\n").unwrap();
        std::os::unix::fs::symlink(&target, r.out.join("device.jsonl")).unwrap();
        let mut svc = Service::open(config(&r, true, 1_048_576)).unwrap();
        drain(&mut svc);
        assert!(svc.settle_device_output(Duration::from_secs(5)));
        assert_base_intact(&r, 10);
        let d = svc.health("running").device_output.unwrap();
        assert_eq!(d.state, "off");
        assert!(d.errors.values().sum::<u64>() >= 1 && d.appended == 0);
        // The link's target is untouched.
        assert_eq!(std::fs::read(&target).unwrap(), b"keep\n");
    }

    #[test]
    fn a_real_rotation_failure_of_the_device_file_leaves_the_base_path_alone() {
        let r = rig();
        // A device file already full to its limit, so its next append must rotate.
        let line = [vec![b'x'; 1023], vec![b'\n']].concat();
        let full: Vec<u8> = (0..1024).flat_map(|_| line.clone()).collect();
        let dev = r.out.join("device.jsonl");
        std::fs::write(&dev, &full).unwrap();
        std::fs::set_permissions(&dev, std::os::unix::fs::PermissionsExt::from_mode(0o640)).unwrap();
        std::fs::write(r.input.join("unifi.rec"), lines(5)).unwrap();
        let mut svc = Service::open(config(&r, true, 1_048_576)).unwrap();
        // The oldest rotation slot is a directory, which remove_file cannot remove.
        let blocked = r.out.join("device.jsonl.2");
        std::fs::create_dir(&blocked).unwrap();
        drain(&mut svc);
        assert!(svc.settle_device_output(Duration::from_secs(5)));
        assert_base_intact(&r, 5);
        let d = svc.health("running").device_output.unwrap();
        assert!(d.errors.contains_key("output_rotate_failed"), "{d:?}");
        assert_eq!(std::fs::read(&dev).unwrap(), full);
        assert!(blocked.is_dir());
    }

    #[test]
    fn device_writer_panic_is_in_final_health_and_leaves_the_base_cursor_committed() {
        let r = rig();
        std::fs::write(r.input.join("unifi.rec"), lines(10)).unwrap();
        let (release, waiting) = std::sync::mpsc::channel();
        let factory: SinkFactory = Box::new(move || {
            waiting.recv().unwrap();
            Ok(Box::new(Faulty("panic")))
        });
        let mut svc = Service::open_with(config(&r, true, 1_048_576), Some(factory)).unwrap();
        drain(&mut svc);
        release.send(()).unwrap();
        assert_eq!(svc.run(&AtomicBool::new(true)), Ok(()));
        assert_base_intact(&r, 10);
        let h: serde_json::Value =
            serde_json::from_slice(&std::fs::read(r.state.join("health.json")).unwrap()).unwrap();
        assert_eq!(h["state"], "stopped");
        assert_eq!(h["device_output"]["state"], "off");
        assert_eq!(h["device_output"]["last_error"], "side_output_thread_panicked");
        assert_eq!(h["device_output"]["dropped_write_failed"], 10);
        assert_eq!(h["device_output"]["errors"]["side_output_thread_panicked"], 1);
    }

    struct Stalls {
        entered: std::sync::mpsc::Sender<()>,
        release: std::sync::mpsc::Receiver<()>,
    }

    impl Sink for Stalls {
        fn append(&mut self, _l: &[u8]) -> Result<(), &'static str> {
            self.entered.send(()).unwrap();
            self.release.recv().unwrap();
            Ok(())
        }
        fn sync(&mut self) -> Result<(), &'static str> {
            Ok(())
        }
        fn counts(&self) -> OutputCounts {
            OutputCounts::default()
        }
    }

    #[test]
    fn a_stalled_device_write_neither_delays_the_base_flush_nor_the_commit_of_the_reading_place() {
        let r = rig();
        std::fs::write(r.input.join("unifi.rec"), lines(40)).unwrap();
        let (entered, appending) = std::sync::mpsc::channel();
        let (release, waiting) = std::sync::mpsc::channel();
        let mut sink = Some(Stalls { entered, release: waiting });
        let mut svc =
            Service::open_with(config(&r, true, 1_048_576), Some(Box::new(move || Ok(Box::new(sink.take().unwrap())))))
                .unwrap();
        let started = Instant::now();
        drain(&mut svc);
        appending.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_base_intact(&r, 40);
        let d = svc.health("running").device_output.unwrap();
        assert!(d.queued == 40 && d.appended == 0, "{d:?}");

        // Read essential health while shutdown is still waiting for the sink.
        let state = r.state.clone();
        let shutdown = std::thread::spawn(move || svc.run(&AtomicBool::new(true)));
        loop {
            let bytes = std::fs::read(state.join("health.json")).ok();
            if let Some(h) = bytes.as_deref().and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok())
                && h["state"] == "stopped"
            {
                assert_eq!(h["device_output"]["state"], "active");
                break;
            }
            assert!(!shutdown.is_finished(), "essential health must precede the writer deadline");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(shutdown.join().unwrap(), Ok(()));
        assert_base_intact(&r, 40);
        let h: serde_json::Value =
            serde_json::from_slice(&std::fs::read(r.state.join("health.json")).unwrap()).unwrap();
        assert_eq!(h["device_output"]["state"], "off");
        assert_eq!(h["device_output"]["last_error"], "side_output_shutdown_timeout");
        assert_eq!(h["device_output"]["dropped_shutdown"], 40);
        assert_eq!(h["device_output"]["dropped_queue_full"], 0);
        release.send(()).unwrap();
    }

    #[test]
    fn device_records_are_never_offered_if_the_cursor_commit_fails() {
        let r = rig();
        std::fs::write(r.input.join("unifi.rec"), lines(3)).unwrap();
        let mut svc = Service::open(config(&r, true, 1_048_576)).unwrap();
        std::fs::create_dir(r.state.join("state.json")).unwrap();
        assert!(svc.step().is_err());
        assert_eq!(svc.health("failed").device_output.unwrap().queued, 0);
        assert_eq!(std::fs::read(r.out.join("unifi.jsonl")).unwrap().split_inclusive(|b| *b == b'\n').count(), 3);
    }

    #[test]
    fn raw_archive_keeps_malformed_and_rate_limited_messages_without_changing_base_admission() {
        let malformed = b"host A: invalid CEF\n\xff";
        let valid = b"CEF:0|Ubiquiti|UniFi Network|1|203|Firewall Blocked|5|src=192.0.2.80";
        for blocked in [false, true] {
            let r = rig();
            let mut cfg = config(&r, false, 1_048_576);
            let u = cfg.unifi.as_mut().unwrap();
            u.files.clear();
            u.allowed_sources = vec!["127.0.0.1".into()];
            u.udp = Some(UdpConfig {
                bind: "127.0.0.1:0".parse().unwrap(),
                stream: STREAM.to_owned(),
                rate_per_second: 1,
                burst: 2,
            });
            u.raw_archive = Some(serde_json::from_str("{}").unwrap());
            let dir = r.state.join(raw_archive::DIRECTORY);
            if blocked {
                std::os::unix::fs::symlink(&r.input, &dir).unwrap();
            } else {
                std::fs::create_dir(&dir).unwrap();
                std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
            }
            // This fixture exercises UDP and the writer in the sandbox's temporary filesystem.
            // The independent startup fixture uses the real storage qualification check.
            let identity =
                crate::claims::DirIdentity::of(&std::fs::metadata(if blocked { &r.input } else { &dir }).unwrap());
            let mut svc = Service::open_with_archive_check(cfg, None, |_, _| Ok(Some(identity))).unwrap();
            let addr = svc.udp.as_ref().unwrap().receiver.local_addr().unwrap();
            let tx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            for data in [malformed.as_slice(), valid.as_slice(), b"rate limited"] {
                tx.send_to(data, addr).unwrap();
            }
            svc.step().unwrap();
            let archive = svc.raw_archive.as_ref().unwrap();
            assert!(archive.settle(Duration::from_secs(5)));
            let h = svc.health("running");
            let udp = h.udp.unwrap();
            assert_eq!((udp.receive.datagrams, udp.receive.rate_limited, udp.counts.events_written), (3, 1, 1));
            assert_eq!(std::fs::read(r.out.join("unifi.jsonl")).unwrap().iter().filter(|&&b| b == b'\n').count(), 1);
            let archive = h.raw_archive.unwrap();
            if blocked {
                assert_eq!((archive.state, archive.synced), ("off", 0));
                assert_eq!(archive.dropped_write_failed + archive.refused_unavailable, 3);
                assert_eq!(archive.errors.get("raw_archive_open_failed"), Some(&1));
                assert_eq!(std::fs::read_dir(&r.input).unwrap().count(), 0);
            } else {
                assert_eq!((archive.state, archive.queued, archive.synced), ("active", 3, 3));
                assert_eq!(
                    std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&dir).unwrap().permissions()) & 0o7777,
                    0o700
                );
                let file = std::fs::read_dir(&dir).unwrap().next().unwrap().unwrap().path();
                let bytes = std::fs::read(file).unwrap();
                let raw: Vec<_> = bytes
                    .split(|&b| b == b'\n')
                    .filter(|l| !l.is_empty())
                    .map(|line| {
                        let row: serde_json::Value = serde_json::from_slice(line).unwrap();
                        assert_eq!(row["source_ip"], "127.0.0.1");
                        assert_eq!(row["truncated"], false);
                        assert!(unifi::received_time(row["received_at"].as_str().unwrap()).is_ok());
                        record::decode_raw(row["raw_b64"].as_str().unwrap()).unwrap()
                    })
                    .collect();
                assert_eq!(raw, [malformed.as_slice(), valid.as_slice(), b"rate limited"]);
            }
        }
    }

    #[test]
    fn default_off_startup_keeps_head_validation_and_defers_input_open() {
        for input_under_output in [false, true] {
            let r = rig();
            std::fs::write(r.input.join("unifi.rec"), lines(1)).unwrap();
            let mut cfg = config(&r, false, 1_048_576);
            let gateway = cfg.unifi.as_mut().unwrap();
            gateway.output = "receiver-health.json.8".into();
            let path = r.out.join(&gateway.output);
            if input_under_output {
                gateway.files.first_mut().unwrap().path = path.join("recorded");
            }
            assert_eq!(cfg.validate(), Ok(()));
            let mut svc = Service::open(cfg).unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), b"");
            if input_under_output {
                assert_eq!(svc.step(), Err("input_read_failed"));
            } else {
                drain(&mut svc);
                assert_eq!(std::fs::read(&path).unwrap().iter().filter(|&&b| b == b'\n').count(), 1);
            }
        }
    }

    #[test]
    fn default_off_gateway_files_match_head_bytes() {
        // Default (`write_retention_only = false`): class 403 is retention-only and omitted from
        // `unifi.jsonl`, while `receiver-health.json` stays byte-identical.
        let r = rig();
        std::fs::write(r.input.join("unifi.rec"), golden_403_line()).unwrap();
        let mut svc = Service::open(config(&r, false, 1_048_576)).unwrap();
        drain(&mut svc);
        assert!(!r.state.join(raw_archive::DIRECTORY).exists());
        assert_eq!(std::fs::read(r.out.join("unifi.jsonl")).unwrap(), b"");

        let mut health = svc.health("running");
        assert_eq!(health.inputs["unifi:recorded"].counts.events_written, 0);
        assert_eq!(health.inputs["unifi:recorded"].counts.retention_only_not_written, 1);
        health.pid = 7;
        health.started_at_unix = 1_767_225_600;
        health.written_at_unix = 1_767_225_601;
        health.inputs.get_mut("unifi:recorded").unwrap().path = PathBuf::from("/in/unifi.rec");
        svc.write_health_record(health).unwrap();
        assert_eq!(
            std::fs::read(r.out.join("receiver-health.json")).unwrap(),
            &include_bytes!("../tests/golden/default_off/receiver-health.json")[..]
        );

        // Opt-in `write_retention_only = true`: the written 403 event and health match the
        // pre-retention-only golden files byte for byte.
        let r = rig();
        std::fs::write(r.input.join("unifi.rec"), golden_403_line()).unwrap();
        let mut cfg = config(&r, false, 1_048_576);
        cfg.unifi.as_mut().unwrap().write_retention_only = true;
        let mut svc = Service::open(cfg).unwrap();
        drain(&mut svc);
        assert!(!r.state.join(raw_archive::DIRECTORY).exists());

        let mut health = svc.health("running");
        health.pid = 7;
        health.started_at_unix = 1_767_225_600;
        health.written_at_unix = 1_767_225_601;
        health.inputs.get_mut("unifi:recorded").unwrap().path = PathBuf::from("/in/unifi.rec");
        svc.write_health_record(health).unwrap();

        for (path, expected) in [
            (r.out.join("unifi.jsonl"), &include_bytes!("../tests/golden/default_off/unifi.jsonl")[..]),
            (
                r.out.join("receiver-health.json"),
                &include_bytes!("../tests/golden/default_off/receiver-health.json")[..],
            ),
            (r.state.join("health.json"), &include_bytes!("../tests/golden/default_off/health.json")[..]),
        ] {
            let actual = std::fs::read(&path).unwrap();
            assert!(
                actual == expected,
                "{} differs\nactual: {}\nexpected: {}",
                path.display(),
                String::from_utf8_lossy(&actual),
                String::from_utf8_lossy(expected)
            );
        }
    }

    #[test]
    fn retention_only_lifecycle_records_wait_for_cursor_commit_before_offering_devices() {
        let r = rig();
        std::fs::write(r.input.join("unifi.rec"), golden_403_line()).unwrap();
        let mut svc = Service::open(config(&r, true, 1_048_576)).unwrap();
        std::fs::create_dir(r.state.join("state.json")).unwrap();
        assert!(svc.step().is_err());
        assert_eq!(svc.health("failed").device_output.unwrap().queued, 0);
        assert_eq!(std::fs::read(r.out.join("unifi.jsonl")).unwrap(), b"");
    }

    #[test]
    fn with_both_settings_absent_the_health_and_the_outputs_are_what_they_were() {
        // Health, with every value fixed, serialises to exactly the bytes the pre-change structure
        // gave (the new members are all skipped when unset).
        let health = Health {
            schema: "spudguard.feeds-health",
            version: 1,
            pid: 7,
            started_at_unix: 1,
            written_at_unix: 2,
            state: "running",
            last_error: None,
            memory_bound_bytes: MEMORY_BOUND_BYTES,
            inputs: BTreeMap::from([(
                "unifi:recorded".to_owned(),
                InputHealth {
                    path: PathBuf::from("/in/unifi.rec"),
                    state: "following",
                    offset: 10,
                    lines_total: 1,
                    reader: crate::input::ReaderCounts::default(),
                    counts: InputCounts::default(),
                },
            )]),
            udp: None,
            outputs: BTreeMap::from([("unifi.jsonl".to_owned(), OutputCounts::default())]),
            snapshots: BTreeMap::new(),
            state_saves: 0,
            collectors: BTreeMap::new(),
            threads: BTreeMap::new(),
            receiver_health_errors: 0,
            device_output: None,
            raw_archive: None,
            otlp: None,
        };
        let json = String::from_utf8(serde_json::to_vec(&health).unwrap()).unwrap();
        let expected = concat!(
            r#"{"schema":"spudguard.feeds-health","version":1,"pid":7,"started_at_unix":1,"written_at_unix":2,"state":"running","last_error":null,"memory_bound_bytes":25165824,"#,
            r#""inputs":{"unifi:recorded":{"path":"/in/unifi.rec","state":"following","offset":10,"lines_total":1,"reader":{"#,
            "READER",
            r#"},"lines":0,"lines_too_long":0,"events_written":0,"retention_only_not_written":0,"repeats_not_written":0,"ips_values_dropped":0,"unclassified_classes":{},"unclassified_classes_other":0,"class_titles_dropped":0,"reply_like_blocks":0,"context_records":0,"documents_accepted":0,"snapshots":0,"dns_cases_not_bound":0,"refused":{}}},"#,
            r#""udp":null,"outputs":{"unifi.jsonl":{"lines":0,"bytes_current":0,"rotations":0,"syncs":0,"unfinished_tail_removed":0}},"snapshots":{},"state_saves":0,"collectors":{},"threads":{},"receiver_health_errors":0}"#,
        );
        let reader = serde_json::to_string(&crate::input::ReaderCounts::default()).unwrap();
        let reader = reader.trim_start_matches('{').trim_end_matches('}');
        assert_eq!(json, expected.replace("READER", reader));
    }

    /// Wave 15E: datagrams from anyone, sent just inside each poll interval and all dropped, must
    /// not hold one step (and so the flush, health, stop and recorded inputs) for a poll each.
    #[test]
    fn wave15e_dropped_datagrams_do_not_hold_a_step() {
        let r = rig();
        let mut cfg = config(&r, false, 1_048_576);
        cfg.poll_interval_ms = 1000;
        let u = cfg.unifi.as_mut().unwrap();
        u.files.clear();
        u.udp = Some(UdpConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            stream: STREAM.to_owned(),
            rate_per_second: 1,
            burst: 2,
        });
        let mut svc = Service::open(cfg).unwrap();
        let addr = svc.udp.as_ref().unwrap().receiver.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let sender = std::thread::spawn(move || {
            let tx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            for _ in 0..40 {
                if stopped.load(Ordering::Relaxed) {
                    break;
                }
                tx.send_to(b"x", addr).unwrap();
                std::thread::sleep(Duration::from_millis(200));
            }
        });
        let started = Instant::now();
        svc.step().unwrap();
        let took = started.elapsed();
        stop.store(true, Ordering::Relaxed);
        sender.join().unwrap();
        assert!(took < Duration::from_secs(4), "one step took {took:?}");
        let udp = svc.health("running").udp.unwrap();
        assert!(udp.receive.datagrams >= 1);
        assert_eq!(udp.counts.events_written, 0);
    }
}
