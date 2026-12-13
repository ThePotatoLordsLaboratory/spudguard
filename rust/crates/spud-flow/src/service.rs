//! Service assembly for `spud-flowd`: one configuration file, private output files, the health
//! record, and the driven receive loop.
//!
//! Everything here takes an already-built [`DatagramSource`] and a [`Clock`], so the tests drive the
//! same assembly the binary does without touching a socket. Only [`run_udp`] binds a listener, and
//! only from an explicit `flow.bind`; there is no default address, no default allowlist and no
//! default output path.
//!
//! The configuration file is JSON. This crate does not depend on a TOML parser (and adding one is
//! forbidden), so the documented format is JSON, parsed with the same strict parser the rest of the
//! workspace uses for untrusted JSON (duplicate keys and unknown keys are refused).

use crate::collector::Collector;
use crate::config::FlowConfig;
use crate::conversation::{SummaryConfig, SummaryFacts};
use crate::detector::{Alert, Detector, DetectorHealth, IntelLists, RuleFlowCounts};
use crate::doors::{DoorSettings, InsideNets};
use crate::optional::{DoorHealth, DoorPlan, Handoff, HandoffFacts, OptionalPlan};
use crate::error::FlowError;
use crate::intel_feed::{
    self, IntelCheck, IntelFacts, IntelSettings, IntelTracker, DEFAULT_INTEL_MAX_AGE_SECS, DEFAULT_INTEL_RELOAD_SECS,
    MAX_INTEL_MAX_AGE_SECS, MAX_INTEL_RELOAD_SECS, MIN_INTEL_MAX_AGE_SECS, MIN_INTEL_RELOAD_SECS,
};
use crate::ingress::{
    AlertSink, Clock, DatagramSource, DetectorHandler, EndReason, JsonLineHandler, RecordHandler, ReceiveLoop,
    StopSignal, SystemClock, UdpSource,
};
use crate::detector::DetectorState;
use crate::output::{
    DEFAULT_KEEP_ROTATED_FILES, DEFAULT_MAX_RECORD_FILE_BYTES, LineSink, MAX_KEEP_ROTATED_FILES,
    MAX_MAX_RECORD_FILE_BYTES, MIN_MAX_RECORD_FILE_BYTES, OutputFile, RecordSinkMeta, RotatingRecordFile,
    SharedOutputDir, WriteSink, check_shared_output_dir, ends_mid_line, line_after,
};
use crate::site::FlowSite;
use crate::paths::{OutputNames, PathName};
use crate::state_file::{self, StateLoadOutcome, StateLoaded};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Default interval between health rewrites, in seconds.
pub const DEFAULT_HEALTH_INTERVAL_SECS: u64 = 30;
/// Shortest accepted health interval, in seconds.
pub const MIN_HEALTH_INTERVAL_SECS: u64 = 1;
/// Longest accepted health interval, in seconds.
pub const MAX_HEALTH_INTERVAL_SECS: u64 = 3_600;
/// Largest configuration file accepted (bytes).
pub const MAX_CONFIG_BYTES: u64 = 64 * 1024;
/// Default interval between detector-state writes, in seconds.
pub const DEFAULT_STATE_INTERVAL_SECS: u64 = 300;
/// Shortest accepted detector-state interval, in seconds.
pub const MIN_STATE_INTERVAL_SECS: u64 = 30;
/// Longest accepted detector-state interval, in seconds.
pub const MAX_STATE_INTERVAL_SECS: u64 = 86_400;
/// Default oldest accepted snapshot age, in seconds (seven days).
pub const DEFAULT_STATE_MAX_AGE_SECS: u64 = 7 * 86_400;
/// Shortest accepted snapshot age bound, in seconds (one hour).
pub const MIN_STATE_MAX_AGE_SECS: u64 = 3_600;
/// Longest accepted snapshot age bound, in seconds (ninety days).
pub const MAX_STATE_MAX_AGE_SECS: u64 = 90 * 86_400;
/// Default bound, in seconds, on the learning periods that follow a rejected state file.
pub const DEFAULT_STATE_REJECTED_LEARN_SECS: u64 = 3_600;
/// Largest accepted bound on relearning after a rejected state file (one day, the normal
/// administration-path learning period).
pub const MAX_STATE_REJECTED_LEARN_SECS: u64 = 86_400;
/// Socket read timeout: the longest the loop can take to notice a stop request.
pub const SOCKET_POLL: Duration = Duration::from_millis(200);
/// The fixed line printed by `--check`.
pub const CONFIG_OK: &str = "config_ok";

fn default_health_interval() -> u64 {
    DEFAULT_HEALTH_INTERVAL_SECS
}

fn default_state_interval() -> u64 {
    DEFAULT_STATE_INTERVAL_SECS
}

fn default_state_max_age() -> u64 {
    DEFAULT_STATE_MAX_AGE_SECS
}

fn default_state_rejected_learn() -> u64 {
    DEFAULT_STATE_REJECTED_LEARN_SECS
}

fn default_max_record_file_bytes() -> u64 {
    DEFAULT_MAX_RECORD_FILE_BYTES
}

fn default_keep_rotated_files() -> usize {
    DEFAULT_KEEP_ROTATED_FILES
}

/// The whole configuration file.
///
/// `flow` is the existing [`FlowConfig`] (bind address, exporter allowlist, listener id, limits),
/// `site` is the existing [`FlowSite`] (flow-detector facts), and the paths name outputs in an
/// owner-only directory, except `alerts` when `shared_output_dir` is set. Unknown keys are refused
/// at every level.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfig {
    /// Collector and listener configuration. `bind` must be present for the service.
    pub flow: FlowConfig,
    /// Flow-detector site facts.
    pub site: FlowSite,
    /// JSON-lines alert file (appended, `0600`).
    pub alerts: PathBuf,
    /// Optional JSON-lines record file (appended, `0600`).
    #[serde(default)]
    pub records: Option<PathBuf>,
    /// Health file, rewritten atomically (`0600`).
    pub health: PathBuf,
    /// Health rewrite interval in seconds (`1..=3600`).
    #[serde(default = "default_health_interval")]
    pub health_interval_secs: u64,
    /// Include per-source disposition counts in detector health. Absent or false keeps the previous health bytes.
    #[serde(default)]
    pub health_rule_flow_counts: bool,
    /// Detector learning-state file, replaced atomically (`0600`). Holds device addresses.
    #[serde(default)]
    pub state: Option<PathBuf>,
    /// Interval between detector-state rewrites in seconds (`30..=86400`).
    #[serde(default = "default_state_interval")]
    pub state_interval_secs: u64,
    /// Refuse snapshots older than this many seconds (`1 hour..=90 days`).
    #[serde(default = "default_state_max_age")]
    pub state_max_age_secs: u64,
    /// When the state file is refused at start, learn new devices and administration paths silently
    /// for at most this many seconds (`0..=86400`, default 3600; `0`: report everything at once). A
    /// first start with no file keeps the normal learning periods.
    #[serde(default = "default_state_rejected_learn")]
    pub state_rejected_learn_secs: u64,
    /// Cap on one record file in bytes (`1 MiB..=4 GiB`); used when `records` is set.
    #[serde(default = "default_max_record_file_bytes")]
    pub max_record_file_bytes: u64,
    /// Rotated record files kept beside the current one (`1..=16`).
    #[serde(default = "default_keep_rotated_files")]
    pub keep_rotated_files: usize,
    /// Optional directory for the file a manager on this host reads (`alerts`). Absent: every
    /// file is owner-only, exactly as before. Present: `alerts` must be directly in it; it must
    /// exist, belong to this account, carry the manager's group and have mode exactly `2750`, and
    /// the alert file is `0640` with that group. `records`, `health` and `state` stay owner-only and
    /// may not be in it. The manager reads only `alerts.jsonl` (`[feeds.flow]`), so only that file
    /// moves.
    #[serde(default)]
    pub shared_output_dir: Option<PathBuf>,
    /// Optional absolute path of the threat-list file (JSON, written by another program). Absent: no
    /// list is read, exactly as before. See [`crate::intel_feed`] for what the file must be.
    #[serde(default)]
    pub intel: Option<PathBuf>,
    /// Seconds between looks at the threat-list file (`60..=86400`, default 600). Needs `intel`.
    #[serde(default)]
    pub intel_reload_secs: Option<u64>,
    /// A loaded list older than this many seconds is flagged `stale` in health (`1 hour..=90 days`,
    /// default three days). The list stays in force. Needs `intel`.
    #[serde(default)]
    pub intel_max_age_secs: Option<u64>,
    /// Optional per-slot conversation summary (see [`crate::conversation`]). Absent: nothing is
    /// counted or written, and the health file is exactly as before. Its file is owner-only and may
    /// not be in `shared_output_dir`.
    #[serde(default)]
    pub conversation_summary: Option<SummaryConfig>,
    /// Optional door table: inside services that outside addresses reach (see [`crate::doors`]).
    /// Absent: no door work, and the alert, record, state and health files are exactly as before.
    /// Present: the table learns on the optional outputs' writer thread and appears in health; its
    /// `new_inbound_service` alert is written only to its own `alert_file`, when that is set. Its
    /// files are owner-only and may not be in `shared_output_dir`.
    #[serde(default)]
    pub doors: Option<DoorSettings>,
    /// Ceiling on aggregate optional file bytes, including rotations, quarantine and temporary writes.
    #[serde(default = "default_optional_disk_ceiling_bytes")]
    pub optional_disk_ceiling_bytes: u64,
    /// The file this configuration was read from (set by [`ServiceConfig::load`]); optional
    /// outputs may never be it.
    #[serde(skip)]
    pub loaded_from: Option<PathBuf>,
}

/// Default maximum for all optional files on disk.
pub const DEFAULT_OPTIONAL_DISK_CEILING_BYTES: u64 = 256 * 1024 * 1024;
/// Collector cap estimate, leaving room for baseline RSS and runtime overhead.
pub const MAX_OPTIONAL_MEMORY_ESTIMATE_BYTES: u64 = 24_000_000;

fn default_optional_disk_ceiling_bytes() -> u64 {
    DEFAULT_OPTIONAL_DISK_CEILING_BYTES
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OutputOwner {
    Alerts,
    Records,
    Health,
    DetectorState,
    Config,
    Intel,
    Summary,
    DoorState,
    DoorAlerts,
}

impl OutputOwner {
    fn conflict(self) -> Option<&'static str> {
        match self {
            Self::Summary => Some("summary_path_conflict"),
            Self::DoorState => Some("doors_state_path_conflict"),
            Self::DoorAlerts => Some("doors_alert_path_conflict"),
            _ => None,
        }
    }

    fn required_output(self) -> bool {
        matches!(self, Self::Alerts | Self::Records | Self::Health | Self::DetectorState)
    }
}

/// A plain absolute directory path: no `.` or `..` component and not `/`.
fn plain_absolute_dir(path: &Path) -> bool {
    use std::path::Component;
    path.is_absolute()
        && path.parent().is_some()
        && path.components().all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

impl ServiceConfig {
    /// Refuse anything the collector, the detector or the outputs cannot honour.
    pub fn validate(&self) -> Result<(), FlowError> {
        self.flow.validate()?;
        self.site.validate().map_err(|e| FlowError::Config(e.reason))?;
        if self.flow.bind.is_none() {
            return Err(FlowError::Config("no_bind_configured"));
        }
        if !(MIN_HEALTH_INTERVAL_SECS..=MAX_HEALTH_INTERVAL_SECS).contains(&self.health_interval_secs) {
            return Err(FlowError::Config("health_interval_out_of_range"));
        }
        if !(MIN_STATE_INTERVAL_SECS..=MAX_STATE_INTERVAL_SECS).contains(&self.state_interval_secs) {
            return Err(FlowError::Config("state_interval_out_of_range"));
        }
        if !(MIN_STATE_MAX_AGE_SECS..=MAX_STATE_MAX_AGE_SECS).contains(&self.state_max_age_secs) {
            return Err(FlowError::Config("state_max_age_out_of_range"));
        }
        if self.state_rejected_learn_secs > MAX_STATE_REJECTED_LEARN_SECS {
            return Err(FlowError::Config("state_rejected_learn_out_of_range"));
        }
        if !(MIN_MAX_RECORD_FILE_BYTES..=MAX_MAX_RECORD_FILE_BYTES).contains(&self.max_record_file_bytes) {
            return Err(FlowError::Config("record_file_limit_out_of_range"));
        }
        if !(1..=MAX_KEEP_ROTATED_FILES).contains(&self.keep_rotated_files) {
            return Err(FlowError::Config("keep_rotated_files_out_of_range"));
        }
        if let Some(reload) = self.intel_reload_secs
            && !(MIN_INTEL_RELOAD_SECS..=MAX_INTEL_RELOAD_SECS).contains(&reload)
        {
            return Err(FlowError::Config("intel_reload_out_of_range"));
        }
        if let Some(age) = self.intel_max_age_secs
            && !(MIN_INTEL_MAX_AGE_SECS..=MAX_INTEL_MAX_AGE_SECS).contains(&age)
        {
            return Err(FlowError::Config("intel_max_age_out_of_range"));
        }
        match &self.intel {
            Some(path) if !intel_feed::plain_absolute_file(path) => {
                return Err(FlowError::Config("intel_path_invalid"));
            }
            None if self.intel_reload_secs.is_some() || self.intel_max_age_secs.is_some() => {
                return Err(FlowError::Config("intel_setting_without_intel"));
            }
            _ => {}
        }
        if !self.alerts.is_absolute() || !self.health.is_absolute() {
            return Err(FlowError::Config("output_path_not_absolute"));
        }
        if let Some(records) = &self.records
            && !records.is_absolute()
        {
            return Err(FlowError::Config("output_path_not_absolute"));
        }
        if let Some(state) = &self.state
            && !state.is_absolute()
        {
            return Err(FlowError::Config("output_path_not_absolute"));
        }
        let required = [Some(&self.alerts), Some(&self.health), self.records.as_ref(), self.state.as_ref(), self.intel.as_ref()];
        for (index, path) in required.iter().enumerate() {
            if let Some(path) = path
                && required.iter().skip(index + 1).any(|other| *other == Some(path))
            {
                return Err(FlowError::Config("output_paths_not_distinct"));
            }
        }
        if let Some(summary) = &self.conversation_summary {
            summary.validate()?;
        }
        if let Some(doors) = &self.doors {
            doors.validate()?;
        }
        if self.optional_disk_bound_bytes() > self.optional_disk_ceiling_bytes {
            return Err(FlowError::Config("optional_disk_ceiling_exceeded"));
        }
        if self.optional_memory_estimate_bytes() > MAX_OPTIONAL_MEMORY_ESTIMATE_BYTES {
            return Err(FlowError::Config("optional_memory_estimate_exceeds_24000000_estimate_is_not_measurement"));
        }
        if let Some(shared) = &self.shared_output_dir {
            if !plain_absolute_dir(shared) {
                return Err(FlowError::Config("shared_output_dir_invalid"));
            }
            if self.alerts.parent() != Some(shared.as_path()) {
                return Err(FlowError::Config("alerts_not_in_shared_output_dir"));
            }
            for private in self.private_dirs() {
                if private.starts_with(shared) {
                    return Err(FlowError::Config("private_file_in_shared_output_dir"));
                }
                if shared.starts_with(private) {
                    return Err(FlowError::Config("shared_output_dir_inside_state_dir"));
                }
            }
        }
        Ok(())
    }

    /// Private directories for the required outputs.
    pub fn private_dirs(&self) -> Vec<&Path> {
        let mut dirs = Vec::new();
        for path in [Some(&self.health), self.records.as_ref(), self.state.as_ref()].into_iter().flatten() {
            if let Some(parent) = path.parent()
                && !dirs.contains(&parent)
            {
                dirs.push(parent);
            }
        }
        dirs
    }

    /// With `shared_output_dir` set: check the directory (owner, mode `2750`, not a symbolic link,
    /// not inside a private directory) and an existing alert file in it (`0640`, the directory's
    /// group). `Ok(None)` when the setting is absent; nothing is opened or created either way.
    pub fn check_shared_output(&self) -> Result<Option<SharedOutputDir>, FlowError> {
        let Some(path) = &self.shared_output_dir else {
            return Ok(None);
        };
        let dir = check_shared_output_dir(path)?;
        dir.check_outside(&self.private_dirs())?;
        dir.check_existing(&self.alerts)?;
        Ok(Some(dir))
    }

    /// The threat-list settings with their defaults; `None` when `intel` is absent.
    pub fn intel_settings(&self) -> Option<IntelSettings> {
        self.intel.as_ref().map(|path| IntelSettings {
            path: path.clone(),
            reload_secs: self.intel_reload_secs.unwrap_or(DEFAULT_INTEL_RELOAD_SECS),
            max_age_secs: self.intel_max_age_secs.unwrap_or(DEFAULT_INTEL_MAX_AGE_SECS),
        })
    }

    /// With `intel` set: would the service accept the file now? A missing file is fine (the service
    /// starts with empty lists and says so in health); a refused or unparsable one is an error with
    /// its fixed code. `None` when `intel` is absent. Nothing from the file is returned.
    pub fn check_intel(&self) -> Result<Option<IntelCheck>, FlowError> {
        match &self.intel {
            Some(path) => intel_feed::check_intel_file(path).map(Some),
            None => Ok(None),
        }
    }

    /// Configured byte bound including two summary and alert files, four quarantines and
    /// one concurrent atomic state temporary.
    pub fn optional_disk_bound_bytes(&self) -> u64 {
        let summary = self.conversation_summary.as_ref().map_or(0, |s| s.max_file_bytes.saturating_mul(2));
        let doors = self.doors.as_ref().map_or(0, |d| {
            let alerts = if d.alert_enabled() { 2 * crate::doors::DOOR_ALERT_FILE_BYTES } else { 0 };
            let state = if d.state.is_some() {
                (2 + state_file::MAX_REJECTED_KEPT as u64) * crate::doors::MAX_DOOR_FILE_BYTES
            } else { 0 };
            alerts + state
        });
        summary.saturating_add(doors)
    }

    /// Estimated peak allocations from configured optional caps. This is not a measurement.
    pub fn optional_memory_estimate_bytes(&self) -> u64 {
        if self.conversation_summary.is_none() && self.doors.is_none() {
            return 0;
        }
        let queue = crate::optional::handoff_memory_estimate_bytes();
        let summary_tables = self.conversation_summary.as_ref().map_or(0, SummaryConfig::table_estimate_bytes);
        let summary_peak = self.conversation_summary.as_ref().map_or(0, SummaryConfig::memory_estimate_bytes);
        let Some(doors) = &self.doors else { return queue.saturating_add(summary_peak) };
        let door_tables = doors.memory_bound_bytes();
        let candidate_sort = (doors.max_candidates as u64).saturating_mul(64);
        let mut peak = summary_peak.max(summary_tables.saturating_add(candidate_sort)).saturating_add(door_tables);
        if doors.state.is_some() {
            let state = crate::doors::checkpoint_read_cap(doors.max_doors);
            // The decoder's bounded value tree runs before either writer builds tables.
            // Checkpoint encoding overlaps the live tables, but not summary encoding.
            let restore = state.saturating_mul(20);
            let checkpoint = state.saturating_mul(10).saturating_add(door_tables).saturating_add(summary_tables);
            peak = peak.max(restore).max(checkpoint);
        }
        queue.saturating_add(peak)
    }

    fn output_names(&self) -> Vec<(OutputOwner, OutputNames)> {
        use OutputOwner::*;
        let mut names = vec![
            (Alerts, OutputNames::new(&self.alerts)),
            (Health, OutputNames::new(&self.health).atomic()),
        ];
        if let Some(path) = &self.records {
            names.push((Records, OutputNames::new(path).rotating(self.keep_rotated_files)));
        }
        if let Some(path) = &self.state {
            names.push((DetectorState, OutputNames::new(path).atomic().quarantine()));
        }
        if let Some(path) = &self.loaded_from {
            names.push((Config, OutputNames::new(path)));
        }
        if let Some(path) = &self.intel {
            names.push((Intel, OutputNames::new(path)));
        }
        if let Some(summary) = &self.conversation_summary {
            names.push((Summary, OutputNames::new(&summary.path).rotating(1)));
        }
        if let Some(doors) = &self.doors {
            if let Some(path) = &doors.state {
                names.push((DoorState, OutputNames::new(path).door_atomic().quarantine()));
            }
            if let Some(path) = &doors.alert_file {
                names.push((DoorAlerts, OutputNames::new(path).rotating(1)));
            }
        }
        names
    }

    /// Every concrete collector path, for the daily report's input protection.
    pub fn all_paths(&self) -> Vec<PathBuf> {
        self.output_names().into_iter().flat_map(|(_, names)| names.paths).filter_map(|name| match name {
            PathName::Exact(path) => Some(path),
            _ => None,
        }).collect()
    }

    /// Whether a report destination names any collector file or reserved name.
    pub fn protects_path(&self, path: &Path) -> bool {
        let candidate = OutputNames::new(path);
        self.output_names().iter().any(|(_, names)| names.clash(&candidate))
    }

    pub(crate) fn path_admission(&self, strict: bool) -> Result<[Option<&'static str>; 3], FlowError> {
        use OutputOwner::*;
        let names = self.output_names();
        let optional = [Summary, DoorState, DoorAlerts];
        let mut refused = [None; 3];
        for (i, (left, left_names)) in names.iter().enumerate() {
            for (right, right_names) in names.iter().skip(i + 1) {
                if (strict || left.conflict().is_some() || right.conflict().is_some()) && left_names.clash(right_names) {
                    let mut optional_conflict = false;
                    for owner in [left, right] {
                        if let Some((_, result)) = optional.iter().zip(&mut refused).find(|(candidate, _)| *candidate == owner) {
                            optional_conflict = true;
                            *result = owner.conflict();
                        }
                    }
                    if !optional_conflict {
                        return Err(FlowError::Config("output_paths_not_distinct"));
                    }
                }
            }
        }
        for (owner, result) in optional.iter().zip(&mut refused) {
            if result.is_none()
                && let Some((_, output)) = names.iter().find(|(role, _)| role == owner)
            {
                *result = output.filesystem().map_or(Some("optional_filesystem_unavailable"), |device| {
                    for (_, required) in names.iter().filter(|(role, _)| role.required_output()) {
                        match required.on_device(device) {
                            Ok(true) => return Some("optional_output_on_required_filesystem"),
                            Ok(false) => (),
                            Err(_) => return Some("optional_filesystem_unavailable"),
                        }
                    }
                    None
                });
            }
            if strict && let Some(code) = *result {
                return Err(FlowError::Config(code));
            }
        }
        Ok(refused)
    }

    /// Read-only name and directory admission used by `--check`.
    pub fn check_optional_paths(&self) -> Result<(), FlowError> {
        self.path_admission(true).map(|_| ())
    }

    /// Read and validate one configuration file. The path must be absolute and the file must be a
    /// regular file with no group or world write bits (see `spud_store::fs::read_trusted_config`).
    pub fn load(path: &Path) -> Result<Self, FlowError> {
        if !path.is_absolute() {
            return Err(FlowError::Config("config_path_not_absolute"));
        }
        let (bytes, _digest) = spud_store::fs::read_trusted_config(path, MAX_CONFIG_BYTES)
            .map_err(|_| FlowError::Config("config_read_failed"))?;
        let mut cfg: ServiceConfig = spud_proto::from_slice(&bytes, &spud_proto::strict::Limits::EVENT)
            .map_err(|_| FlowError::Config("config_parse_failed"))?;
        cfg.validate()?;
        cfg.loaded_from = Some(path.to_path_buf());
        Ok(cfg)
    }
}

/// The health record. Rewritten as a whole, never appended.
#[derive(Clone, Debug, Serialize)]
pub struct Health {
    /// Generation time (Unix seconds).
    pub generated_at_unix: u64,
    /// Process start time (Unix seconds).
    pub started_at_unix: u64,
    /// Process id.
    pub pid: u32,
    /// The configured listener address.
    pub listener: String,
    /// True in the final record written at shutdown.
    pub stopped: bool,
    /// Datagrams offered to the collector.
    pub datagrams: u64,
    /// Datagrams that parsed and committed.
    pub datagrams_accepted: u64,
    /// Datagrams refused (offered minus accepted).
    pub datagrams_refused: u64,
    /// Traffic records emitted.
    pub records: u64,
    /// Templates installed for the first time.
    pub templates_installed: u64,
    /// Identical template refreshes.
    pub templates_refreshed: u64,
    /// Suspected missing sequence units.
    pub suspected_missing: u64,
    /// Gap units discarded on uncertainty or eviction.
    pub unresolved_units: u64,
    /// Sequence-continuity failures.
    pub sequence_uncertain: u64,
    /// Datagrams the kernel dropped on the listening socket (its receive buffer was full), as read
    /// from the socket's own counter. Only meaningful when `socket_drops_status` is `counted`.
    pub socket_drops: u64,
    /// In-process queue drops. There is no in-process queue in front of the parser, so this stays
    /// zero; lines dropped on the way to the records file are `record_lines_dropped`.
    pub queue_drops: u64,
    /// `counted` when the last look at the kernel's drop counter worked, `unknown` when it could not
    /// be read (then `socket_drops` is a lower bound and may be zero only because nothing is seen).
    pub socket_drops_status: &'static str,
    /// Bytes waiting in the socket's receive queue at the last look (`null` when unknown).
    pub socket_receive_queue_bytes: Option<u64>,
    /// The socket's receive buffer, the kernel default `net.core.rmem_default` read at bind (`null`
    /// when unknown). The service cannot size it itself.
    pub socket_receive_buffer_bytes: Option<u64>,
    /// Output failures.
    pub output_failures: u64,
    /// Exporter entries replaced to admit a new source port or exporter (forged source ports from an
    /// allowed address show up here). Each replacement drops that entry's templates.
    pub exporters_evicted: u64,
    /// Seconds since the last accepted datagram (`null` before the first one): an idle exporter is
    /// visible here.
    pub seconds_since_last_accepted: Option<u64>,
    /// Alerts the detector emitted; each one is written immediately, and a write failure ends the run.
    pub alerts_written: u64,
    /// Record lines written (`0` when the records file is not configured).
    pub record_lines_written: u64,
    /// Record lines dropped because the output queue was full.
    pub record_lines_dropped: u64,
    /// Last error code, if any. Never contains addresses, names or file content.
    pub last_error: Option<&'static str>,
    /// How persisted detector state was restored at start (`none`, `loaded`, `rejected`).
    pub state_loaded: &'static str,
    /// When `state_loaded` is `rejected`, the fixed reason code.
    pub state_reject_reason: Option<&'static str>,
    /// When `state_loaded` is `rejected`: the Unix time at which the shortened learning that follows
    /// ends (`state_rejected_learn_secs` after start). Until then new devices and administration paths
    /// are learned without an alert. `null` otherwise.
    pub state_relearn_until_unix: Option<u64>,
    /// Unix time of the last successful state write (`null` before the first save).
    pub state_saved_at_unix: Option<u64>,
    /// Successful detector-state writes since start.
    pub state_saves: u64,
    /// Failed detector-state writes since start.
    pub state_save_failures: u64,
    /// Size of the on-disk state file after the last successful write (`null` before the first save).
    pub state_bytes: Option<u64>,
    /// Bytes in the current record file (`0` when records are not configured).
    pub record_bytes_current: u64,
    /// Record-file rotations since start.
    pub record_rotations: u64,
    /// What the detector knows, by counts only. No address, MAC or path appears.
    pub detector: DetectorFacts,
    /// The threat list: whether one is configured and loaded, its size and age, and what went wrong.
    pub intel: IntelFacts,
    /// Flows per `source network -> destination network` name pair (`internet` for an address in none),
    /// as the older detector's health has them. Bounded: names are configured, and the detector
    /// keeps at most 256 pairs.
    pub network_pairs: BTreeMap<String, u64>,
    /// The conversation summary's counters. The key is absent when the summary is not configured,
    /// so an existing configuration produces exactly the same health file as before.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conversation_summary: Option<SummaryFacts>,
    /// The door table's counters and its files. The key is absent when `doors` is not configured,
    /// so an existing configuration produces exactly the same health file as before.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doors: Option<DoorHealth>,
    /// The hand-off to the optional outputs' writer thread. Absent when no optional output is
    /// configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub optional_outputs: Option<HandoffFacts>,
}

/// The `detector` object of the health file: counts and flags only.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct DetectorFacts {
    /// Flows presented at a finite detector time, before the external-source and named-gateway exclusions.
    pub flows: u64,
    /// Optional cumulative partition of the flows above. Absence means the breakdown is unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_flow_counts: Option<RuleFlowCounts>,
    /// Devices (MACs) known, learned or restored.
    pub known_devices: usize,
    /// Administration paths known.
    pub admin_paths: usize,
    /// True while administration-path learning is running (no new-path alert yet).
    pub learning_admin_paths: bool,
    /// True while new-device learning is running (no new-device alert yet).
    pub learning_new_devices: bool,
    /// Entries evicted because a bound was reached.
    pub evictions: u64,
    /// Learned entries refused because a learning cap was reached.
    pub learn_refused: u64,
    /// False until the scan and upload windows (up to an hour) have run since start: their counts
    /// are not kept across a restart.
    pub windows_complete: bool,
    /// Alerts since start, by alert type (only types that fired).
    pub alerts_by_kind: BTreeMap<&'static str, u64>,
    /// Flows whose bytes the upload rule scaled by the exporter's sampling rate (since start).
    pub sampled_flows: u64,
}

impl DetectorFacts {
    /// Pick the health facts out of the detector's counters.
    pub fn from_health(h: &DetectorHealth) -> Self {
        DetectorFacts {
            flows: h.flows,
            rule_flow_counts: h.rule_flow_counts,
            known_devices: h.known_macs,
            admin_paths: h.admin_paths,
            learning_admin_paths: h.learning_admin_paths,
            learning_new_devices: h.learning_new_devices,
            evictions: h.evictions,
            learn_refused: h.learn_refused,
            windows_complete: h.windows_complete,
            alerts_by_kind: h.alerts_by_kind.iter().copied().collect(),
            sampled_flows: h.sampled_flows,
        }
    }
}

/// Writes the health file: a fresh `0600` temporary in the same directory, fsync, rename, fsync of
/// the directory (through `spud_store::fs::write_private_file_atomic`).
pub struct HealthWriter {
    path: PathBuf,
    started_at_unix: u64,
    listener: String,
}

impl HealthWriter {
    /// Bind the writer to one absolute path.
    pub fn new(path: PathBuf, started_at_unix: u64, listener: String) -> Self {
        HealthWriter { path, started_at_unix, listener }
    }

    /// The health file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Replace the health file with this record.
    pub fn write(&self, health: &Health) -> Result<(), FlowError> {
        let bytes = serde_json::to_vec(health).map_err(|_| FlowError::Encode("health_encode_failed"))?;
        spud_store::fs::write_private_file_atomic(&self.path, &bytes)
            .map_err(|_| FlowError::Output("health_write_failed"))
    }

    // A failure from the store's atomic writer can come after its rename. Keep a durable,
    // owner-only preimage during the optional refresh. A failed refresh never discards the
    // required shutdown record, even when a second filesystem fault prevents restoration.
    fn refresh_stopped(&self, first: &Health, last: &Health) -> Result<(), &'static str> {
        let (Ok(first), Ok(last)) = (serde_json::to_vec(first), serde_json::to_vec(last)) else { return Ok(()) };
        self.refresh_bytes(&first, &last, spud_store::fs::write_private_file_atomic)
    }

    fn refresh_bytes(
        &self, first: &[u8], last: &[u8],
        mut write: impl FnMut(&Path, &[u8]) -> Result<(), spud_store::StoreError>,
    ) -> Result<(), &'static str> {
        use spud_store::fs::{ModeRule, check_private_dir, read_private_file_bounded, sync_dir};
        use std::io::Write;
        let Some(dir) = self.path.parent() else { return Ok(()) };
        let bound = first.len().max(last.len()) as u64;
        let read = || read_private_file_bounded(&self.path, bound, ModeRule::ExactlyOwnerRw);
        if check_private_dir(dir).is_err() || read().as_deref().ok() != Some(first) { return Ok(()) }
        let Ok(mut backup) = tempfile::Builder::new().prefix(".spud-flow-stopped-").tempfile_in(dir) else { return Ok(()) };
        if backup.write_all(first).and_then(|()| backup.as_file().sync_all()).is_err() || sync_dir(dir).is_err() {
            return Ok(());
        }
        if write(&self.path, last).is_ok() { return Ok(()) }
        match read().as_deref() {
            Ok(bytes) if bytes == first => return Ok(()),
            Ok(bytes) if bytes == last && write(&self.path, first).is_ok() => return Ok(()),
            _ => {}
        }
        // A failed rollback may have renamed too. Preserve the already-synced preimage if
        // either the canonical contents or their crash durability cannot be confirmed.
        let _ = backup.keep().map_err(|_| "health_refresh_recovery_failed")?;
        Err("health_refresh_recovery_uncertain")
    }

}

/// An [`AlertSink`] over the existing private append helper: one JSON line per alert.
pub struct AlertFile {
    sink: WriteSink<OutputFile>,
    written: u64,
    /// The file ends inside a line an earlier run was cut off in: the next alert must not join it.
    torn: bool,
}

impl AlertFile {
    /// Open (or create) the alert file `0600`. Symlinks and unsafe parents are refused.
    pub fn open(path: &Path) -> Result<Self, FlowError> {
        let file = spud_store::fs::open_private_append(path).map_err(|_| FlowError::Config("output_open_failed"))?;
        let meta = file.metadata().map_err(|_| FlowError::Config("output_open_failed"))?;
        Ok(AlertFile { sink: WriteSink(OutputFile::Private(file)), written: 0, torn: ends_mid_line(path, &meta) })
    }

    /// Open (or create) the alert file `0640` in the checked shared output directory; it gets the
    /// directory's group (see [`SharedOutputDir::open_append`]).
    pub fn open_shared(path: &Path, dir: &SharedOutputDir) -> Result<Self, FlowError> {
        let file = dir.open_append(path)?;
        let meta = file.metadata().map_err(|_| FlowError::Config("output_open_failed"))?;
        Ok(AlertFile { sink: WriteSink(OutputFile::Shared(file)), written: 0, torn: ends_mid_line(path, &meta) })
    }

    /// Alert lines written.
    pub fn written(&self) -> u64 {
        self.written
    }
}

impl AlertSink for AlertFile {
    fn alert(&mut self, a: &Alert) -> io::Result<()> {
        let line = a.to_json_line().map_err(|_| io::Error::other("alert_encode_failed"))?;
        self.sink.write_line(&line_after(self.torn, &line))?;
        self.torn = false;
        self.written = self.written.saturating_add(1);
        Ok(())
    }
}

impl Drop for AlertFile {
    fn drop(&mut self) {
        // The descriptor is unbuffered, so this only asks the kernel to persist what was written.
        let _ = self.sink.0.sync_all();
    }
}

/// A record handler that reports what the health file needs.
pub trait ServiceHandler: RecordHandler {
    /// Alerts the detector emitted for the records seen so far.
    fn alerts_written(&self, now_secs: f64) -> u64;
    /// Record lines written to the records file (`0` when it is not configured).
    fn record_lines_written(&self) -> u64;
    /// Detector learning state for persistence.
    fn detector_snapshot(&self) -> DetectorState;
    /// Bytes in the active record file.
    fn record_bytes_current(&self) -> u64;
    /// Record-file rotations since start.
    fn record_rotations(&self) -> u64;
    /// The detector's counters at detector time `now_secs`.
    fn detector_health(&self, now_secs: f64) -> DetectorHealth;
    /// Put already-parsed threat lists in force, loaded at `now_secs`.
    fn install_intel(&mut self, lists: IntelLists, now_secs: f64);
    /// Offer the optional outputs a clock reading (at most once a second; never waits).
    fn optional_clock(&mut self, _mono_ms: u64, _wall_ns: u64, _upstream_loss: u64) {}
    /// Observe the required final kernel-drop poll before the bounded drain.
    fn optional_final_loss(&mut self, _wall_ns: u64, _upstream_loss: u64) {}
    /// Close the hand-off and let the optional outputs write what they hold (bounded wait).
    fn optional_stop(&mut self, _upstream_loss: u64) {}
    /// The conversation summary's health counters (`None` when it is not configured).
    fn summary_facts(&self) -> Option<SummaryFacts> {
        None
    }
    /// The door table's health object (`None` when it is off).
    fn door_health(&self) -> Option<DoorHealth> {
        None
    }
    /// The hand-off's health object (`None` when no optional output is configured).
    fn handoff_facts(&self) -> Option<HandoffFacts> {
        None
    }
}

/// The detector handler plus, optionally, the detector-line handler and the hand-off to the
/// optional outputs. The first two are the existing outputs and get each record first; the
/// hand-off only copies the record into a bounded channel ([`crate::optional`]).
pub struct Composed<A: AlertSink, K: LineSink> {
    detector: DetectorHandler<A>,
    records: Option<JsonLineHandler<K>>,
    optional: Option<Handoff>,
}

impl<A: AlertSink, K: LineSink> Composed<A, K> {
    /// Compose a detector handler with an optional record-line handler.
    pub fn new(detector: DetectorHandler<A>, records: Option<JsonLineHandler<K>>) -> Self {
        Composed { detector, records, optional: None }
    }

    /// Also hand every record to the optional outputs, after the existing outputs. Nothing they do
    /// can end the run or delay the existing outputs.
    #[must_use]
    pub fn with_optional(mut self, optional: Option<Handoff>) -> Self {
        self.optional = optional;
        self
    }

    /// The detector handler (state, health).
    pub fn detector(&self) -> &DetectorHandler<A> {
        &self.detector
    }
}

impl<A: AlertSink, K: LineSink> RecordHandler for Composed<A, K> {
    fn observes_kernel_polls(&self) -> bool { self.optional.is_some() }

    fn kernel_polled(&mut self, started_ns: u64, finished_ns: u64, reading: crate::ingress::KernelDrops) {
        if let Some(optional) = &mut self.optional { optional.kernel_polled(started_ns, finished_ns, reading); }
    }

    fn datagram_receipt(&mut self, wall_ns: u64, collector: &Collector) {
        if let Some(optional) = &mut self.optional {
            optional.observe_wall(wall_ns);
            optional.observe_loss(wall_ns, collector.stats().suspected_missing);
        }
    }

    fn record(&mut self, rec: &crate::model::FlowRecord) -> Result<(), FlowError> {
        self.detector.record(rec)?;
        if let Some(records) = self.records.as_mut() {
            records.record(rec)?;
        }
        if let Some(optional) = self.optional.as_mut() {
            optional.flow(rec);
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<(), FlowError> {
        self.detector.finish()?;
        if let Some(records) = self.records.as_mut() {
            records.finish()?;
        }
        Ok(())
    }

    fn dropped(&self) -> u64 {
        self.records.as_ref().map_or(0, |r| r.dropped())
    }
}

impl<A: AlertSink, K: LineSink + RecordSinkMeta> ServiceHandler for Composed<A, K> {
    fn alerts_written(&self, now_secs: f64) -> u64 {
        // Alerts are emitted by the detector and handed to the sink in the same call. A failing sink
        // ends the loop, and the final health record carries the error code.
        self.detector.detector().health(now_secs).alerts
    }

    fn record_lines_written(&self) -> u64 {
        self.records.as_ref().map_or(0, |r| r.written())
    }

    fn detector_snapshot(&self) -> DetectorState {
        self.detector.detector().snapshot()
    }

    fn record_bytes_current(&self) -> u64 {
        self.records.as_ref().map_or(0, |r| r.record_bytes_current())
    }

    fn record_rotations(&self) -> u64 {
        self.records.as_ref().map_or(0, |r| r.record_rotations())
    }

    fn detector_health(&self, now_secs: f64) -> DetectorHealth {
        self.detector.detector().health(now_secs)
    }

    fn install_intel(&mut self, lists: IntelLists, now_secs: f64) {
        self.detector.detector_mut().set_intel(lists, now_secs);
    }

    fn optional_clock(&mut self, mono_ms: u64, wall_ns: u64, upstream_loss: u64) {
        if let Some(optional) = self.optional.as_mut() {
            optional.clock(mono_ms, wall_ns, upstream_loss);
        }
    }

    fn optional_final_loss(&mut self, wall_ns: u64, total: u64) {
        if let Some(optional) = &mut self.optional { optional.observe_loss(wall_ns, total); }
    }

    fn optional_stop(&mut self, upstream_loss: u64) {
        if let Some(optional) = self.optional.as_mut() {
            optional.stop(upstream_loss);
        }
    }

    fn summary_facts(&self) -> Option<SummaryFacts> {
        self.optional.as_ref().and_then(Handoff::summary_facts)
    }

    fn door_health(&self) -> Option<DoorHealth> {
        self.optional.as_ref().and_then(Handoff::door_health)
    }

    fn handoff_facts(&self) -> Option<HandoffFacts> {
        self.optional.as_ref().map(Handoff::facts)
    }
}

/// What a run ended with.
#[derive(Clone, Debug)]
pub struct RunOutcome {
    /// Datagrams offered to the collector.
    pub received: u64,
    /// Traffic records emitted.
    pub records: u64,
    /// Why the loop ended.
    pub ended: EndReason,
    /// Last error code, by the same rules as the health file.
    pub last_error: Option<&'static str>,
    /// Alerts written.
    pub alerts_written: u64,
    /// Record lines written.
    pub record_lines_written: u64,
    /// Record lines dropped.
    pub record_lines_dropped: u64,
}

impl RunOutcome {
    /// True when the loop ended because the stop signal fired or the source closed, with no failure.
    pub fn ok(&self) -> bool {
        matches!(self.ended, EndReason::Stopped | EndReason::SourceClosed) && self.last_error.is_none()
    }
}

/// Detector-state persistence for one run.
pub struct StateTracker {
    path: PathBuf,
    interval_ms: u64,
    last_save_ms: Option<u64>,
    load: StateLoadOutcome,
    configured: bool,
    saves: u64,
    save_failures: u64,
    saved_at_unix: Option<u64>,
    state_bytes: Option<u64>,
    relearn_until_unix: Option<u64>,
}

impl StateTracker {
    fn new(path: PathBuf, interval: Duration, load: StateLoadOutcome) -> Self {
        let saved_at_unix = load.saved_at_unix;
        let state_bytes = load.bytes;
        StateTracker {
            path,
            interval_ms: u64::try_from(interval.as_millis()).unwrap_or(u64::MAX),
            last_save_ms: None,
            load,
            configured: true,
            saves: 0,
            save_failures: 0,
            saved_at_unix,
            state_bytes,
            relearn_until_unix: None,
        }
    }

    /// Placeholder when no `state` path is configured.
    pub fn absent() -> Self {
        StateTracker {
            path: PathBuf::new(),
            interval_ms: 0,
            last_save_ms: None,
            load: StateLoadOutcome::fresh(),
            configured: false,
            saves: 0,
            save_failures: 0,
            saved_at_unix: None,
            state_bytes: None,
            relearn_until_unix: None,
        }
    }

    fn due_save(&self, mono_ms: u64) -> bool {
        self.configured
            && self.last_save_ms.is_none_or(|last| mono_ms.saturating_sub(last) >= self.interval_ms)
    }

    fn try_save<H: ServiceHandler>(&mut self, lp: &ReceiveLoop<impl DatagramSource, impl Clock, H>, mono_ms: u64) {
        let now_unix = lp.clock().wall_ns() / 1_000_000_000;
        let snapshot = lp.handler().detector_snapshot();
        match state_file::save_state(&self.path, &snapshot, now_unix) {
            Ok(bytes) => {
                self.saves = self.saves.saturating_add(1);
                self.saved_at_unix = Some(now_unix);
                self.state_bytes = Some(bytes);
                self.last_save_ms = Some(mono_ms);
            }
            Err(_) => {
                self.save_failures = self.save_failures.saturating_add(1);
                // Try again at the next interval, not on every turn of the loop.
                self.last_save_ms = Some(mono_ms);
            }
        }
    }
}

/// Drives a [`ReceiveLoop`] and rewrites the health file on a fixed interval.
pub struct Driver {
    health: HealthWriter,
    interval_ms: u64,
    last_health_ms: Option<u64>,
    last_accepted_wall_ns: Option<u64>,
    accepted_seen: u64,
    last_error: Option<&'static str>,
    state: StateTracker,
    intel: IntelTracker,
}

impl Driver {
    /// `health` names the file; `interval` is the rewrite period; `state` tracks optional learning persistence.
    pub fn new(health: HealthWriter, interval: Duration, state: StateTracker) -> Self {
        Driver {
            health,
            interval_ms: u64::try_from(interval.as_millis()).unwrap_or(u64::MAX),
            last_health_ms: None,
            last_accepted_wall_ns: None,
            accepted_seen: 0,
            last_error: None,
            state,
            intel: IntelTracker::absent(),
        }
    }

    /// Read a threat list at start and look at it again on its interval. Without this no list is read.
    #[must_use]
    pub fn with_intel(mut self, intel: IntelTracker) -> Self {
        self.intel = intel;
        self
    }

    /// Run until the stop signal, the source closing, or a failure; flush, then write a final health
    /// record with `stopped: true`.
    pub fn run<S, C, H>(&mut self, lp: &mut ReceiveLoop<S, C, H>, stop: &dyn StopSignal) -> RunOutcome
    where
        S: DatagramSource,
        C: Clock,
        H: ServiceHandler,
    {
        self.run_after_initial_health(lp, stop, |_| {})
    }

    fn run_after_initial_health<S: DatagramSource, C: Clock, H: ServiceHandler>(
        &mut self,
        lp: &mut ReceiveLoop<S, C, H>,
        stop: &dyn StopSignal,
        start_optional: impl FnOnce(&mut H),
    ) -> RunOutcome {
        self.intel_start(lp);
        let ended = if self.note_health(lp, false) {
            start_optional(lp.handler_mut());
            loop {
                if stop.should_stop() {
                    break EndReason::Stopped;
                }
                if self.due(lp.clock().mono_ms()) && !self.note_health(lp, false) {
                    break EndReason::HandlerFailed;
                }
                match lp.step() {
                    Ok(None) => {}
                    Ok(Some(reason)) => break reason,
                    Err(_) => break EndReason::HandlerFailed,
                }
                self.track_accepted(lp);
                self.intel_poll(lp);
                let (mono, wall, loss) = (lp.clock().mono_ms(), lp.clock().wall_ns(), lp.collector().stats().suspected_missing);
                lp.handler_mut().optional_clock(mono, wall, loss);
                if self.state.due_save(lp.clock().mono_ms()) {
                    let before_failures = self.state.save_failures;
                    self.state.try_save(lp, lp.clock().mono_ms());
                    if self.state.save_failures > before_failures {
                        let _ = self.last_error.get_or_insert("state_save_failed");
                    } else if self.last_error == Some("state_save_failed") {
                        // The next save worked: the failure is counted, but it is over.
                        self.last_error = None;
                    }
                }
            }
        } else {
            // The health file is a required output: without it the service must not run blind.
            EndReason::HandlerFailed
        };
        match ended {
            EndReason::HandlerFailed => {
                if self.last_error.is_none() {
                    self.last_error = Some("output_failed");
                }
            }
            EndReason::ReceiveFailed => {
                if self.last_error.is_none() {
                    self.last_error = Some("receive_failed");
                }
            }
            EndReason::Stopped | EndReason::SourceClosed => {}
        }
        if lp.handler_mut().finish().is_err() {
            lp.collector_mut().note_output_failure(1);
            let _ = self.last_error.get_or_insert("output_failed");
        }
        if self.state.configured {
            let before_failures = self.state.save_failures;
            self.state.try_save(lp, lp.clock().mono_ms());
            if self.state.save_failures > before_failures {
                let _ = self.last_error.get_or_insert("state_save_failed");
            } else if self.last_error == Some("state_save_failed") {
                self.last_error = None;
            }
        }
        // Publish all required final facts before handing shutdown to the optional writer.
        lp.poll_kernel_drops();
        let loss = lp.collector().stats().suspected_missing;
        let mut health = self.snapshot(lp, true);
        if let Some(writer) = &mut health.optional_outputs {
            let wall = lp.clock().wall_ns();
            lp.handler_mut().optional_final_loss(wall, loss);
            writer.writer = "stopping";
            mark_optional_closed(&mut health, "stopping");
        } else {
            lp.handler_mut().optional_stop(loss);
        }
        let final_write = self.health.write(&health);
        if final_write.is_err() {
            let _ = self.last_error.get_or_insert("health_write_failed");
        }
        if health.optional_outputs.is_some() {
            let first = final_write.is_ok().then(|| health.clone());
            lp.handler_mut().optional_stop(loss);
            health.conversation_summary = lp.handler().summary_facts();
            health.doors = lp.handler().door_health();
            health.optional_outputs = lp.handler().handoff_facts();
            if let Some(writer) = &mut health.optional_outputs
                && matches!(writer.writer, "gone" | "not_started")
            {
                writer.writer = "off";
            }
            mark_optional_closed(&mut health, "off");
            if let Some(first) = first
                && let Err(error) = self.health.refresh_stopped(&first, &health)
            {
                let _ = self.last_error.get_or_insert(error);
            }
        }
        RunOutcome {
            received: health.datagrams,
            records: health.records,
            ended,
            last_error: self.last_error,
            alerts_written: health.alerts_written,
            record_lines_written: health.record_lines_written,
            record_lines_dropped: health.record_lines_dropped,
        }
    }

    /// The start-up look at the threat list. A missing or refused file is not fatal.
    fn intel_start<S, C, H>(&mut self, lp: &mut ReceiveLoop<S, C, H>)
    where
        S: DatagramSource,
        C: Clock,
        H: ServiceHandler,
    {
        let (mono, now_unix) = (lp.clock().mono_ms(), lp.clock().wall_ns() / 1_000_000_000);
        let handler = lp.handler_mut();
        self.intel.start(mono, now_unix, &mut |lists| handler.install_intel(lists, unix_secs(now_unix)));
    }

    /// The periodic look: bounded (one small read at most, never more than once per interval) and
    /// run between datagrams, on the loop's own thread.
    fn intel_poll<S, C, H>(&mut self, lp: &mut ReceiveLoop<S, C, H>)
    where
        S: DatagramSource,
        C: Clock,
        H: ServiceHandler,
    {
        let mono = lp.clock().mono_ms();
        if !self.intel.due(mono) {
            return;
        }
        let now_unix = lp.clock().wall_ns() / 1_000_000_000;
        let handler = lp.handler_mut();
        self.intel.poll(mono, now_unix, &mut |lists| handler.install_intel(lists, unix_secs(now_unix)));
    }

    fn due(&self, mono_ms: u64) -> bool {
        self.last_health_ms.is_none_or(|last| mono_ms.saturating_sub(last) >= self.interval_ms)
    }

    fn track_accepted<S, C, H>(&mut self, lp: &ReceiveLoop<S, C, H>)
    where
        S: DatagramSource,
        C: Clock,
        H: ServiceHandler,
    {
        let accepted = lp.collector().stats().accepted;
        if accepted > self.accepted_seen {
            self.accepted_seen = accepted;
            self.last_accepted_wall_ns = Some(lp.clock().wall_ns());
        }
    }

    fn note_health<S, C, H>(&mut self, lp: &ReceiveLoop<S, C, H>, stopped: bool) -> bool
    where
        S: DatagramSource,
        C: Clock,
        H: ServiceHandler,
    {
        self.last_health_ms = Some(lp.clock().mono_ms());
        let health = self.snapshot(lp, stopped);
        if self.health.write(&health).is_err() {
            let _ = self.last_error.get_or_insert("health_write_failed");
            return false;
        }
        true
    }

    fn snapshot<S, C, H>(&self, lp: &ReceiveLoop<S, C, H>, stopped: bool) -> Health
    where
        S: DatagramSource,
        C: Clock,
        H: ServiceHandler,
    {
        let stats = lp.collector().stats();
        let now_wall_ns = lp.clock().wall_ns();
        let now_unix = now_wall_ns / 1_000_000_000;
        let detector = lp.handler().detector_health(unix_secs(now_unix));
        let intel = self.intel.facts(now_unix, detector.intel_ips, detector.intel_networks);
        let age = self.last_accepted_wall_ns.map(|last| now_wall_ns.saturating_sub(last) / 1_000_000_000);
        Health {
            generated_at_unix: now_unix,
            started_at_unix: self.health.started_at_unix,
            pid: std::process::id(),
            listener: self.health.listener.clone(),
            stopped,
            datagrams: stats.datagrams,
            datagrams_accepted: stats.accepted,
            datagrams_refused: stats.datagrams.saturating_sub(stats.accepted),
            records: stats.records,
            templates_installed: stats.templates_installed,
            templates_refreshed: stats.templates_refreshed,
            suspected_missing: stats.suspected_missing,
            unresolved_units: stats.unresolved_units,
            sequence_uncertain: stats.count(crate::error::Reason::SequenceUncertain),
            socket_drops: stats.count(crate::error::Reason::SocketDrop),
            queue_drops: stats.count(crate::error::Reason::QueueDrop),
            socket_drops_status: lp.kernel_drops().label(),
            socket_receive_queue_bytes: match lp.kernel_drops() {
                crate::ingress::KernelDrops::Counted { queued_bytes, .. } => Some(queued_bytes),
                crate::ingress::KernelDrops::Unknown => None,
            },
            socket_receive_buffer_bytes: lp.source().receive_buffer_bytes(),
            output_failures: stats.count(crate::error::Reason::OutputFailed),
            exporters_evicted: stats.exporters_evicted,
            seconds_since_last_accepted: age,
            alerts_written: lp.handler().alerts_written(unix_secs(now_unix)),
            record_lines_written: lp.handler().record_lines_written(),
            record_lines_dropped: lp.handler().dropped(),
            last_error: self.last_error,
            state_loaded: self.state.load.loaded.label(),
            state_reject_reason: self.state.load.reject_reason,
            state_relearn_until_unix: self.state.relearn_until_unix,
            state_saved_at_unix: self.state.saved_at_unix,
            state_saves: self.state.saves,
            state_save_failures: self.state.save_failures,
            state_bytes: self.state.state_bytes,
            record_bytes_current: lp.handler().record_bytes_current(),
            record_rotations: lp.handler().record_rotations(),
            detector: DetectorFacts::from_health(&detector),
            intel,
            network_pairs: detector.network_pairs.into_iter().collect(),
            conversation_summary: lp.handler().summary_facts(),
            doors: lp.handler().door_health(),
            optional_outputs: lp.handler().handoff_facts(),
        }
    }
}

fn mark_optional_closed(health: &mut Health, state: &'static str) {
    if let Some(summary) = &mut health.conversation_summary
        && summary.state != "off"
    {
        summary.state = state;
    }
    if let Some(doors) = &mut health.doors {
        if doors.state != "off" {
            doors.state = state;
        }
        if matches!(doors.alert_file, "writing" | "starting") {
            doors.alert_file = state;
        }
    }
}

fn unix_secs(secs: u64) -> f64 {
    // Detector time is Unix seconds as `f64`, as in the Python detector.
    secs as f64
}

/// The listener label for health: the configured bind address, never a default.
pub fn listener_label(cfg: &ServiceConfig) -> String {
    cfg.flow.bind.map(|a| a.to_string()).unwrap_or_else(|| "unbound".to_owned())
}

/// Open the outputs, build the collector and detector, and drive one run over an already-built
/// source. This is the function the binary and the tests share.
pub fn run_with<S: DatagramSource, C: Clock>(
    cfg: &ServiceConfig,
    source: S,
    clock: C,
    stop: &dyn StopSignal,
) -> Result<RunOutcome, FlowError> {
    run_with_writer(cfg, source, clock, stop, Handoff::start)
}

fn run_with_writer<S: DatagramSource, C: Clock>(
    cfg: &ServiceConfig,
    source: S,
    clock: C,
    stop: &dyn StopSignal,
    start_writer: impl FnOnce(OptionalPlan, u64) -> Option<Handoff>,
) -> Result<RunOutcome, FlowError> {
    cfg.validate()?;
    let start_wall_ns = clock.wall_ns();
    let start_unix = start_wall_ns / 1_000_000_000;
    let state_load = match &cfg.state {
        Some(path) => state_file::load_state(path, cfg.state_max_age_secs, start_unix),
        None => StateLoadOutcome::fresh(),
    };
    let detector_cfg = cfg.site.detector_config().map_err(|e| FlowError::Config(e.reason))?;
    let (snapshot, relearn_until_unix) = match state_load.loaded {
        StateLoaded::Rejected => {
            let (mut snap, until) = relearn_after_rejection(&detector_cfg, start_unix, cfg.state_rejected_learn_secs);
            // A file refused only for its age keeps its learned devices and paths (validated by
            // the loader); its learning start times are not used.
            if let Some(kept) = &state_load.snapshot {
                snap.known_macs = kept.known_macs.clone();
                snap.admin_paths = kept.admin_paths.clone();
            }
            (Some(snap), Some(until))
        }
        StateLoaded::Loaded | StateLoaded::None => (state_load.snapshot.clone(), None),
    };
    let optional = optional_plan(cfg, &detector_cfg.networks);
    let detector = Detector::new(detector_cfg, std::iter::empty::<&str>(), unix_secs(start_unix), snapshot)
        .with_rule_flow_counts(cfg.health_rule_flow_counts);
    let alerts = match cfg.check_shared_output()? {
        Some(dir) => AlertFile::open_shared(&cfg.alerts, &dir)?,
        None => AlertFile::open(&cfg.alerts)?,
    };
    let records = match &cfg.records {
        Some(path) => {
            let sink = RotatingRecordFile::open(path, cfg.max_record_file_bytes, cfg.keep_rotated_files)?;
            Some(JsonLineHandler::new(&cfg.flow, sink, false))
        }
        None => None,
    };
    let handler = Composed::new(DetectorHandler::new(detector, alerts), records);
    let collector = Collector::new(cfg.flow.clone())?;
    let mut lp = ReceiveLoop::new(source, clock, handler, collector, &cfg.flow);
    let health = HealthWriter::new(cfg.health.clone(), start_unix, listener_label(cfg));
    let mut state_tracker = match &cfg.state {
        Some(path) => StateTracker::new(path.clone(), Duration::from_secs(cfg.state_interval_secs), state_load),
        None => StateTracker::absent(),
    };
    state_tracker.relearn_until_unix = relearn_until_unix;
    let intel_tracker = cfg.intel_settings().map_or_else(IntelTracker::absent, IntelTracker::new);
    let mut driver =
        Driver::new(health, Duration::from_secs(cfg.health_interval_secs), state_tracker).with_intel(intel_tracker);
    Ok(driver.run_after_initial_health(&mut lp, stop, |handler| {
        // No optional thread or filesystem work exists before the required startup record commits.
        handler.optional = start_writer(optional, start_wall_ns);
    }))
}

/// What the optional outputs' writer gets: the summary and the door table as configured, each
/// output whose file would name another input or output switched off with its code. Read-only.
fn optional_plan(
    cfg: &ServiceConfig,
    networks: &[(ipnet::IpNet, String)],
) -> OptionalPlan {
    let summary = cfg.conversation_summary.as_ref().map(|s| {
        // A site without gateway subnets classifies every pair as unknown coverage.
        let vantage = cfg.site.gateway_vantage().unwrap_or_else(|_| crate::vantage::GatewayVantage::none());
        (s.clone(), vantage, None)
    });
    let doors = cfg.doors.as_ref().map(|settings| DoorPlan {
        settings: settings.clone(),
        nets: InsideNets::new(networks),
        max_age_secs: cfg.state_max_age_secs,
        rejected_learn_secs: cfg.state_rejected_learn_secs,
        save_interval_ms: cfg.state_interval_secs.saturating_mul(1_000),
        state_refused: None,
        alert_refused: None,
    });
    let admission = (summary.is_some() || doors.is_some()).then(|| cfg.clone());
    OptionalPlan { summary, doors, disk_bound_bytes: cfg.optional_disk_bound_bytes(), admission }
}

/// The learning state that follows a rejected state file: nothing learned, and both learning
/// periods set to end `bound_secs` after `start_unix` (never later than their normal length). A
/// rejected file is no reason for a fresh day of silent learning (review F10). Returns the snapshot
/// and the Unix time at which the later of the two periods ends.
pub fn relearn_after_rejection(
    cfg: &crate::detector::DetectorConfig,
    start_unix: u64,
    bound_secs: u64,
) -> (DetectorState, u64) {
    let now = unix_secs(start_unix);
    let bound = unix_secs(bound_secs.min(MAX_STATE_REJECTED_LEARN_SECS));
    let admin = bound.min(cfg.learn_seconds.max(0.0));
    let device = bound.min(cfg.device_learn_seconds.max(0.0));
    let snap = DetectorState {
        started: now - cfg.learn_seconds + admin,
        device_started: now - cfg.device_learn_seconds + device,
        known_macs: Vec::new(),
        admin_paths: Vec::new(),
    };
    let until = start_unix.saturating_add(admin.max(device) as u64);
    (snap, until)
}

/// The line `--check` prints, before `config_ok`, for a configured shared output directory: the
/// configured path, then numbers only.
pub fn shared_output_report(dir: &SharedOutputDir) -> String {
    format!("shared_output_dir path={} owner_uid={} group_gid={} mode={:04o}", dir.path.display(), dir.uid, dir.gid, dir.mode)
}

/// Bind `flow.bind` and run the service on it. The only place in this module that opens a socket.
pub fn run_udp(cfg: &ServiceConfig, stop: &dyn StopSignal) -> Result<RunOutcome, FlowError> {
    cfg.validate()?;
    let source = UdpSource::bind(&cfg.flow, SOCKET_POLL)?;
    run_with(cfg, source, SystemClock::new(), stop)
}


#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::AtomicBool;

    #[test]
    fn required_final_files_are_written_before_a_writer_stalls_on_close() {
        let directory = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let root = directory.path();
        let optional = root.join("optional");
        spud_store::fs::ensure_private_dir(&optional).unwrap();
        let config = serde_json::from_value::<ServiceConfig>(json!({
            "flow": {"bind": "127.0.0.1:0", "allowed_exporters": ["192.0.2.0/24"], "listener_id": 1},
            "site": {"network": [], "admins": []},
            "alerts": root.join("alerts.jsonl"),
            "records": root.join("records.jsonl"),
            "state": root.join("state.json"),
            "health": root.join("health.json"),
            "conversation_summary": {"path": optional.join("summary.jsonl")},
        })).unwrap();
        let clock = crate::ingress::ManualClock::default();
        clock.wall.set(1_800_000_000_000_000_000);
        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        let (checked, confirmation) = std::sync::mpsc::channel();
        let (left, finished) = std::sync::mpsc::channel();
        let base = root.to_path_buf();
        let start = std::time::Instant::now();
        let source = crate::ingress::ScriptedSource::new(std::iter::empty::<(Vec<u8>, std::net::SocketAddr)>());
        let report = run_with_writer(&config, source, clock, &AtomicBool::new(false), |plan, wall| {
            Handoff::start_with_close_hook(plan, wall, move || {
                let health: Value = serde_json::from_slice(&std::fs::read(base.join("health.json")).unwrap()).unwrap();
                assert_eq!(health["stopped"], true);
                assert_eq!(health["optional_outputs"]["writer"], "stopping");
                assert_eq!(health["conversation_summary"]["state"], "stopping");
                assert_eq!(health["state_saves"], 1);
                for name in ["alerts.jsonl", "records.jsonl", "state.json"] {
                    assert!(base.join(name).is_file(), "{name} exists before optional close");
                }
                checked.send(()).unwrap();
                reader.read_exact(&mut [0]).unwrap();
                left.send(()).unwrap();
            })
        }).unwrap();
        assert!(report.ok());
        confirmation.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(start.elapsed() >= crate::optional::STOP_WAIT);
        let health: Value = serde_json::from_slice(&std::fs::read(root.join("health.json")).unwrap()).unwrap();
        assert_eq!(health["optional_outputs"]["writer"], "did_not_stop");
        assert_eq!(health["state_saves"], 1);
        assert!(finished.try_recv().is_err());
        writer.write_all(b"x").unwrap();
        finished.recv_timeout(Duration::from_secs(2)).unwrap();
    }
    #[test]
    fn failed_initial_health_never_starts_the_optional_writer() {
        let directory = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let root = directory.path();
        let health = root.join("health.json");
        std::fs::create_dir(&health).unwrap();
        let config = serde_json::from_value::<ServiceConfig>(json!({
            "flow": {"bind": "127.0.0.1:0", "allowed_exporters": ["192.0.2.0/24"], "listener_id": 1},
            "site": {"network": [], "admins": []},
            "alerts": root.join("alerts.jsonl"), "health": health,
            "conversation_summary": {"path": root.join("summary.jsonl")},
        })).unwrap();
        let source = crate::ingress::ScriptedSource::new(std::iter::empty::<(Vec<u8>, std::net::SocketAddr)>());
        let result = run_with_writer(&config, source, crate::ingress::ManualClock::default(), &AtomicBool::new(false),
            |_, _| panic!("optional writer started before required health")).unwrap();
        assert_eq!(result.ended, EndReason::HandlerFailed);
        assert!(!root.join("summary.jsonl").exists());
    }

    #[test]
    fn post_rename_health_failure_restores_required_bytes_or_keeps_a_durable_preimage() {
        use spud_store::fs::write_private_file_atomic;
        let directory = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let root = directory.path();
        let path = root.join("health");
        let writer = HealthWriter::new(path.clone(), 0, "fixture".into());
        let first = br#"{"stopped":true,"writer":"stopping","count":7}"#;
        let last = br#"{"stopped":true,"writer":"stopped","count":7}"#;
        for rollback_fails in [false, true] {
            write_private_file_atomic(&path, first).unwrap();
            let mut calls = 0;
            let result = writer.refresh_bytes(first, last, |p, bytes| {
                calls += 1;
                if calls == 2 && rollback_fails { return Err(spud_store::StoreError::PathChanged); }
                write_private_file_atomic(p, bytes)?;
                if calls == 1 {
                    assert_eq!(std::fs::read(p).unwrap(), last); // The actual replacement is visible.
                    return Err(spud_store::StoreError::Io(io::Error::other("fixture directory sync failed")));
                }
                Ok(())
            });
            assert_eq!(calls, 2);
            let backups: Vec<_> = std::fs::read_dir(root).unwrap().map(|e| e.unwrap().path()).filter(|p| p != &path).collect();
            if rollback_fails {
                assert_eq!(result, Err("health_refresh_recovery_uncertain"));
                assert_eq!(backups.len(), 1);
                assert_eq!(std::fs::read(&backups[0]).unwrap(), first);
                assert_eq!(std::fs::metadata(&backups[0]).unwrap().permissions().mode() & 0o777, 0o600);
            } else {
                assert_eq!(result, Ok(()));
                assert!(backups.is_empty());
                assert_eq!(std::fs::read(&path).unwrap(), first);
            }
        }
    }

    #[test]
    fn failed_optional_health_refresh_preserves_the_first_final_record() {
        use std::os::unix::fs::MetadataExt;
        let directory = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let root = directory.path();
        if std::fs::metadata(root).unwrap().uid() == 0 {
            return;
        }
        let config = serde_json::from_value::<ServiceConfig>(json!({
            "flow": {"bind": "127.0.0.1:0", "allowed_exporters": ["192.0.2.0/24"], "listener_id": 1},
            "site": {"network": [], "admins": []},
            "alerts": root.join("alerts.jsonl"), "health": root.join("health.json"),
            "conversation_summary": {"path": root.join("summary.jsonl")},
        })).unwrap();
        let base = root.to_path_buf();
        let clock = crate::ingress::ManualClock::default();
        let source = crate::ingress::ScriptedSource::new(std::iter::empty::<(Vec<u8>, std::net::SocketAddr)>());
        let report = run_with_writer(&config, source, clock, &AtomicBool::new(false), |plan, wall| {
            Handoff::start_with_close_hook(plan, wall, move || {
                std::fs::set_permissions(base, std::fs::Permissions::from_mode(0o500)).unwrap();
            })
        });
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(report.unwrap().ok());
        let health: Value = serde_json::from_slice(&std::fs::read(root.join("health.json")).unwrap()).unwrap();
        assert_eq!(health["stopped"], true);
        assert_eq!(health["optional_outputs"]["writer"], "stopping");
        assert_eq!(health["conversation_summary"]["state"], "stopping");
    }

}
