//! Explicit, bounded, restartable collection scheduling. No source discovery,
//! native command spawning, remote policy expansion, or default live service.
//!
//! # The order of a turn
//!
//! A slow step never costs another source its turn. Sources are of two classes:
//! loss-sensitive (`tail`, `journal_import`, `audit`, `audit_exec`, `native_journal`:
//! text that can be gone tomorrow, rotated away or vacuumed) and repeatable (`fim`,
//! `fim_extended`, the inventory kinds: file content hashes, scans and censuses that
//! can be done again later with nothing lost). Each turn serves its due sources in
//! three phases, each in durable least-recently-served order:
//!
//! 1. the first slice of every loss-sensitive source. The turn's wall time never
//!    stops one (a slow journal read does not cost a tailed file its slice); the
//!    turn's records and bytes do, except for a source not reached in the last turn;
//! 2. catch-up slices for the streaming sources still behind, round-robin, while the
//!    turn's records, bytes and wall time ([`TurnBudget`]) last;
//! 3. the repeatable steps, each bounded by its own limits (bytes hashed a step and
//!    a minute, entries a scan step), started while the wall time lasts.
//!
//! A due source not reached in a turn is served in the next one whatever is left of
//! that turn (counted `turn_sources_deferred`), so no source is skipped two turns
//! running. One exception is kept from before: at most one legacy grouped `audit`
//! source is served a turn (its summary budget), so with three or more of them one
//! can wait longer. The wall time is checked between slices and steps; a single step
//! is not cut short (its own limits bound it).
use crate::{
    error::{AgentError, reject},
    event::{AgentEvent, EventSink, Route, Source},
    state, tail,
};
use serde::Deserialize;
use spud_proto::{Map, Value};
use spud_store::{
    Db,
    rusqlite::{OptionalExtension, params},
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum Kind {
    Tail,
    JournalImport,
    Audit,
    /// Assembled, redacted execution/audit evidence.
    AuditExec,
    Fim,
    /// inotify + scheduled extended-root FIM pack; needs a registered [`crate::fim_watch::FimPack`].
    FimExtended,
    NativeJournal,
    /// Package inventory from an approved Debian-style export file
    /// (`path`). Off unless configured; `interval_ms` is the census period.
    InventoryDeb,
    /// Package inventory from an approved RPM-style export file.
    InventoryRpm,
    /// Listener metadata from an approved export file. `root_id`, when
    /// set, is the explicit kernel-namespace/container label of that export
    /// (otherwise `unknown`); nothing enumerates sockets or containers.
    Listeners,
    /// dpkg's package log (`/var/log/dpkg.log`, Debian and Ubuntu), tailed: one
    /// `package_activity` record per run of package actions ([`crate::package_log`]).
    /// A file that is not there is `absent`, not a fault.
    DpkgLog,
    /// pacman's package log (`/var/log/pacman.log`, Arch), as [`Kind::DpkgLog`].
    PacmanLog,
    /// Lightweight `/proc/net/{tcp,tcp6,udp,udp6}` socket-diff and scan/watch-port detector.
    NetConn,
}
impl Kind {
    /// Inventory kinds and their wire ecosystem.
    pub fn inventory_ecosystem(&self) -> Option<&'static str> {
        match self {
            Kind::InventoryDeb => Some("deb"),
            Kind::InventoryRpm => Some("rpm"),
            Kind::Listeners => Some("listeners"),
            _ => None,
        }
    }
    /// Package log kinds and their manager.
    pub fn package_manager(&self) -> Option<crate::package_log::Manager> {
        match self {
            Kind::DpkgLog => Some(crate::package_log::Manager::Dpkg),
            Kind::PacmanLog => Some(crate::package_log::Manager::Pacman),
            _ => None,
        }
    }
}
/// Minimum census period for inventory kinds (listener snapshots are limited
/// to one per five minutes by the collector itself).
pub const INVENTORY_MIN_INTERVAL_MS: i64 = 300_000;
/// Binding of a source registered while its configuration was refused.
const UNCONFIGURED: &str = "unconfigured";
/// Most sources the registry (`endpoint_sources`) holds, removed ones included.
pub const MAX_REGISTERED_SOURCES: i64 = 16;
/// What the source registry records for a source: file, root, boot and kind when its
/// configuration passes its checks, otherwise a placeholder (kind only) that its corrected
/// configuration later replaces.
pub(crate) fn registry_binding(s: &SourceConfig, valid: bool) -> String {
    if valid {
        format!("{:?}|{:?}|{}|{}|{:?}|{}", s.kind, s.path, s.expected_uid, s.boot_binding(), s.root, s.root_id)
    } else {
        format!("{:?}|{UNCONFIGURED}", s.kind)
    }
}
/// A source id reused for a different file, root, boot or kind (`source_identity_conflict`):
/// the recorded binding is a real one and differs from what the configuration now says.
pub(crate) fn identity_conflict(recorded: &str, binding: &str, valid: bool) -> bool {
    valid && recorded != binding && !recorded.ends_with(UNCONFIGURED)
}
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SourceConfig {
    /// `audit_exec` only: the argument policy. `strict` (the default) keeps
    /// only flags and path-like arguments; `pattern` keeps every argument
    /// except the ones that look like secrets. Also accepted as `argv`.
    #[serde(default, alias = "argv")]
    pub argv_mode: crate::audit_exec::ArgvMode,
    pub id: String,
    pub kind: Kind,
    /// Opt-in content hashing for explicit non-sensitive FIM files only.
    #[serde(default)]
    pub hash_content: bool,
    #[serde(default)]
    pub path: Option<PathBuf>,
    #[serde(default)]
    pub expected_uid: u32,
    /// `audit` and `audit_exec`: the boot label of their records. `"auto"`, or absent
    /// (the default), is the kernel's own boot id (`/proc/sys/kernel/random/boot_id`),
    /// read when the source starts and followed across a restart of the host (see
    /// [`crate::audit_exec::AuditExecConsumer::load_auto`]). Any other value is a fixed
    /// label, used as it is (as before `"auto"` existed); it is never inferred from the
    /// log's text. Inventory kinds take an optional fixed label; other kinds none.
    #[serde(default)]
    pub boot_id: String,
    /// Stable root identity; the explicit file path must be beneath this root.
    #[serde(default)]
    pub root: Option<PathBuf>,
    #[serde(default)]
    pub root_id: String,
    #[serde(default = "interval")]
    pub interval_ms: i64,
    /// `net_conn` only. Maximum ordinary gap between looks. Defaults to 15 s
    /// with `delivery = "blackbox"` (at least one tick) and 60 s otherwise.
    #[serde(default)]
    pub idle_look_ms: Option<i64>,
    /// `native_journal` only. Journal profiles (`sshd`, `sudo`, `su`, `cron`,
    /// `logind`, ...) whose verified records also carry the bounded message
    /// text and host name. Empty (the default) sends no text at all.
    #[serde(default)]
    pub message_text: Vec<String>,
    /// `tail` only. Carry each complete line as bounded text (or base64 when
    /// it is not UTF-8) instead of sending metadata about it. Off by default:
    /// a tailed line never leaves the host unless this is set.
    #[serde(default)]
    pub line_text: bool,
    /// `native_journal`, `audit_exec` and `fim_extended` only. Mark the records
    /// meant for detection as alert-eligible instead of retain-only. Off by
    /// default: then every record is exactly what it was without this option.
    #[serde(default)]
    pub detect: bool,
    /// `fim_extended` only. Up to [`crate::fim_watch::MAX_EXTRA_ROOTS`] roots of the
    /// operator's own, watched in addition to the fixed table (`[[sources.extra_roots]]`).
    /// Empty (the default) leaves the watched set and every record as it was.
    #[serde(default)]
    pub extra_roots: Vec<crate::fim_watch::ExtraRoot>,
    /// `tail`, `dpkg_log` and `pacman_log` only. A new source (no saved position) reads
    /// the file from its beginning, as before this option existed. Off by default: a new
    /// source starts after the last complete line already in the file and sends one
    /// marker event saying where (see [`crate::tail::StartAt::End`]).
    #[serde(default)]
    pub from_start: bool,
    /// `audit_exec` only. 0 (the default) sends every assembled command, as before.
    /// 60 to 3600: the first plain command of each identity in a window of this many
    /// seconds is sent in full, its repeats in that window are counted, and one
    /// summary per identity with repeats is sent when the window ends
    /// ([`crate::audit_coalesce`]).
    #[serde(default)]
    pub coalesce_seconds: u32,
    /// Held until program-start copies have their own storage.
    /// A program start taken by the secret watcher is never copied to the box.
    #[serde(default)]
    pub box_exec: bool,
    /// `audit_exec` only. Secret-path read watches (`[sources.secret_watch]`, see
    /// [`crate::secret_watch`]): record groups carrying its audit key are counted (a
    /// declared reader) or sent as `secret_path_touch` / `uid_change` events. The
    /// rules themselves are installed by deployment. Absent (the default): as before.
    #[serde(default)]
    pub secret_watch: Option<crate::secret_watch::SecretWatchConfig>,
    /// `native_journal` only. Product sign-in selectors (`[[sources.product_logins]]`,
    /// see [`crate::product_login`]): matching lines become typed `product_login`
    /// records. Empty (the default): nothing changes.
    #[serde(default)]
    pub product_logins: Vec<crate::product_login::LoginSelectorConfig>,
    /// `native_journal` only. Which program reads the journal files: `journalctl`
    /// (the default: the journalctl helper, [`crate::journal_helper`]) or `native`
    /// (this sensor reads them itself, [`crate::journal_native`]; anything it does
    /// not support switches the source to the journalctl helper). Both deliver the
    /// same records with the same cursors, so a source can switch either way.
    #[serde(default)]
    pub journal_reader: JournalReader,
    /// How routine (`retain_only`) telemetry from this source is delivered (`stream`,
    /// `alert_only`, or `blackbox`). Alerts and control records still go to the spool.
    #[serde(default)]
    pub delivery: DeliveryMode,
    /// `net_conn` only. Destination or local ports that raise `net_watch_port` alerts
    /// when `detect = true`.
    #[serde(default)]
    pub watch_ports: Vec<u16>,
    /// `net_conn` only. Unique-remote-host fan-out threshold within 60 s (`detect = true`).
    #[serde(default)]
    pub fanout_hosts: u16,
    /// `net_conn` only. Unique-port fan-out per remote threshold within 60 s (`detect = true`).
    #[serde(default)]
    pub fanout_ports: u16,
    /// `net_conn` only. Also record (`net_conn_new`, retain-only) the connections already
    /// open at the first look and TCP connections first seen closing (`TIME_WAIT`,
    /// `FIN_WAIT*`, ...) in every delivery mode, not only `blackbox`. Off by default:
    /// then every record is exactly what it was without this option.
    #[serde(default)]
    pub record_baseline_and_closing: bool,
}

/// How routine (`retain_only`) events from a configured source are delivered.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryMode {
    /// Forward all records upstream (default, preserving historical behavior).
    #[default]
    Stream,
    /// Forward only alerts and control records upstream; write `retain_only` to the
    /// local black box if enabled, otherwise drop locally.
    AlertOnly,
    /// Write `retain_only` records to the local black box ring (requires `[blackbox].enabled`),
    /// while forwarding alerts and control records upstream.
    Blackbox,
}

/// The program that reads a `native_journal` source's journal files.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum JournalReader {
    /// The journalctl helper process (the default).
    #[default]
    Journalctl,
    /// The sensor's own reader, in-process.
    Native,
}
fn interval() -> i64 {
    1000
}
/// The `boot_id` value that asks for the kernel's boot id (also the meaning of none).
pub const BOOT_AUTO: &str = "auto";
/// Where the kernel's boot id and boot time are read (see [`Supervisor::set_boot_files`]).
pub const KERNEL_BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";
pub const KERNEL_STAT: &str = "/proc/stat";
impl SourceConfig {
    fn records_connections(&self) -> bool {
        self.kind == Kind::NetConn && self.delivery == DeliveryMode::Blackbox
    }

    fn idle_look_limit(&self, tick_ms: i64) -> i64 {
        self.idle_look_ms.unwrap_or(if self.records_connections() { 15_000.max(tick_ms) } else { 60_000 })
    }

    /// An audit source whose boot label is the kernel's own (`boot_id` absent or `"auto"`).
    pub fn boot_auto(&self) -> bool {
        matches!(self.kind, Kind::Audit | Kind::AuditExec) && (self.boot_id.is_empty() || self.boot_id == BOOT_AUTO)
    }
    /// The boot part of the source's binding: `auto`, or the fixed label.
    fn boot_binding(&self) -> &str {
        if self.boot_auto() { BOOT_AUTO } else { &self.boot_id }
    }
}
fn records() -> usize {
    16
}
fn bytes() -> usize {
    256 * 1024
}
/// Per-turn work budget shared by every due source (catch-up).
///
/// Each turn offers every due loss-sensitive source a first slice of at most
/// `max_records` / `max_bytes`, in durable least-recently-served order, then gives
/// further slices of at most `slice_records` round-robin only to sources that
/// stopped on their slice budget, until this turn budget (records, bytes read, wall
/// time) is spent, and then starts the repeatable steps while the wall time lasts
/// (see the module comment for the order and what is never cut). A source still
/// behind is due again next turn; nothing is skipped.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct TurnBudget {
    /// Records (lines, journal entries, or one unit per non-stream source).
    pub records: usize,
    /// Source bytes read.
    pub bytes: usize,
    /// Wall time for collection inside one turn, checked between slices.
    /// Mostly spent waiting on durable commits, not CPU; it stays below the
    /// shortest turn period (1 s) so health and pacing are never starved.
    pub wall_ms: u64,
    /// Records per catch-up slice (rounds after each source's first slice of
    /// `max_records`). At most 64, the spool's per-transaction batch cap:
    /// larger slices mean fewer durable commits for a busy source.
    pub slice_records: usize,
}
pub const TURN_RECORDS_MAX: usize = 4096;
pub const TURN_BYTES_MIN: usize = 256 * 1024;
pub const TURN_BYTES_MAX: usize = 8 * 1024 * 1024;
pub const TURN_WALL_MS_MIN: u64 = 10;
pub const TURN_WALL_MS_MAX: u64 = 750;
pub const SLICE_RECORDS_MAX: usize = 64;
/// Upper bound on slice rounds in one turn, independent of the budget.
const MAX_ROUNDS: usize = 512;
/// Smallest byte allowance a tail poll accepts (one maximum-size line).
const MIN_SLICE_BYTES: usize = tail::MAX_LINE + 1;
/// How long the file of a tail-kind source may be missing at its path (after it had
/// one) before the source is failing (`source_unavailable`). A rotation renames the
/// file and the writer makes the new one at once; 30 seconds is many polls longer
/// than that, and short enough that a log that really went away is reported within a
/// minute.
pub const MISSING_GRACE_MS: i64 = 30_000;
/// A source is over its lag bound when, at the end of a turn, it stopped on its
/// budget with more waiting and is more than [`LAG_BYTES`] or [`LAG_AGE_MS`] behind
/// (bytes not yet read; age of the oldest unread record, a lower bound). It is failing
/// (`source_lagging`) once it has stayed over the bound for [`LAG_HOLD_MS`].
///
/// 4 MiB: an audit log at 50 records a second grows about 15 KiB a second, so this is
/// more than four minutes of it; a turn reads up to 2 MiB, so the agent clears it in a
/// few turns once it gets the time. 120 seconds: above the longest retry delay (60 s),
/// so a source waiting out a delay never counts, and detection that late matters to the
/// owner. Five minutes: longer than any burst the agent catches up from on its own, so
/// only a reader that does not keep up on average is reported failing.
pub const LAG_BYTES: i64 = 4 * 1024 * 1024;
pub const LAG_AGE_MS: i64 = 120_000;
pub const LAG_HOLD_MS: i64 = 300_000;
/// Polls of one collection of a tail-kind source: the first, and again (with the
/// consumer loaded afresh from the state) after `resume_refused` or
/// `source_changed_during_read`.
const POLL_ATTEMPTS: usize = 3;
/// Snapshots of one `fim` file in one collection while it changes under the reader.
const FIM_ATTEMPTS: usize = 4;
/// Every status a poll of a tail-kind source can end with (see [`tail`]); any other
/// is counted as `other`. What each one means for the source is in
/// [`Supervisor::poll_statuses`].
pub const POLL_STATUSES: [&str; 10] = [
    "ok",
    "malformed_record",
    tail::SOURCE_MISSING,
    tail::RESUME_REFUSED,
    "source_changed_during_read",
    "source_unavailable",
    "oversized_line_stalled",
    "quarantine_capacity",
    "gap_record_capacity",
    "admission_or_checkpoint_failed",
];
impl Default for TurnBudget {
    fn default() -> Self {
        Self { records: 1024, bytes: 2 * 1024 * 1024, wall_ms: 500, slice_records: SLICE_RECORDS_MAX }
    }
}
/// Spool ceilings. Defaults are the historical (and maximum) values; a
/// configuration may only lower them, within bounds that keep room for a
/// full admission batch and for the control lane.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct SpoolConfig {
    pub max_bytes: u64,
    pub max_records: u64,
    pub control_reserve_percent: u8,
}
pub const SPOOL_BYTES_MIN: u64 = 4 * 1024 * 1024;
pub const SPOOL_RECORDS_MIN: u64 = 256;
pub const SPOOL_RESERVE_PERCENT_MIN: u8 = 5;
pub const SPOOL_RESERVE_PERCENT_MAX: u8 = 50;
impl Default for SpoolConfig {
    fn default() -> Self {
        let l = crate::spool::Limits::default();
        Self { max_bytes: l.bytes, max_records: l.records, control_reserve_percent: l.control_reserve_percent }
    }
}
impl SpoolConfig {
    pub fn validate(&self) -> Result<(), AgentError> {
        let max = crate::spool::Limits::default();
        if !(SPOOL_BYTES_MIN..=max.bytes).contains(&self.max_bytes)
            || !(SPOOL_RECORDS_MIN..=max.records).contains(&self.max_records)
            || !(SPOOL_RESERVE_PERCENT_MIN..=SPOOL_RESERVE_PERCENT_MAX).contains(&self.control_reserve_percent)
        {
            return Err(reject("spool_config"));
        }
        Ok(())
    }
    pub fn limits(&self) -> crate::spool::Limits {
        crate::spool::Limits {
            bytes: self.max_bytes,
            records: self.max_records,
            control_reserve_percent: self.control_reserve_percent,
        }
    }
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub state_dir: PathBuf,
    pub device: String,
    pub epoch: i64,
    pub policy_digest: String,
    pub sources: Vec<SourceConfig>,
    #[serde(default)]
    pub uplink: Option<crate::runtime::UplinkConfig>,
    #[serde(default = "interval")]
    pub tick_ms: i64,
    #[serde(default = "records")]
    pub max_records: usize,
    #[serde(default = "bytes")]
    pub max_bytes: usize,
    /// Shared per-turn budget (`[turn]`).
    #[serde(default)]
    pub turn: TurnBudget,
    /// Spool ceilings (`[spool]`).
    #[serde(default)]
    pub spool: SpoolConfig,
    /// Optional local sensor black-box ring and bounded pull policy (`[blackbox]`).
    #[serde(default)]
    pub blackbox: Option<crate::blackbox::BlackboxConfig>,
    /// `[[keep_local]]` rules (D1): matching data records are tagged, still sent as before.
    #[serde(default)]
    pub keep_local: Vec<crate::keep_local::KeepLocalRule>,
    #[serde(skip)]
    pub config_sha256: String,
}
fn default_posture_interval_secs() -> u64 {
    300
}
fn default_posture_ttl_secs() -> u64 {
    3_600
}

/// Opt-in `[posture_export]` section of `sensor.toml`. Off by default (`enabled = false`).
/// Periodically writes a canonical `spudguard.posture-pack.snapshot.v1` JSON document of
/// local listening sockets (owner-only `0600`, atomic, refusing symlinks).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PostureExportConfig {
    #[serde(default)]
    pub enabled: bool,
    pub output_path: PathBuf,
    pub host_id: String,
    #[serde(default = "default_posture_interval_secs")]
    pub interval_secs: u64,
    #[serde(default = "default_posture_ttl_secs")]
    pub ttl_secs: u64,
}

impl PostureExportConfig {
    /// True only when explicitly enabled.
    pub fn active(&self) -> bool {
        self.enabled
    }

    /// Strictly validate paths, host id, and refresh/TTL window.
    pub fn validate(&self, state_dir: &Path) -> Result<(), AgentError> {
        crate::fsutil::components(&self.output_path).map_err(|_| reject("posture_export_config"))?;
        if self.output_path.file_name().is_none()
            || self.output_path.starts_with(state_dir)
            || state_dir.starts_with(&self.output_path)
        {
            return Err(reject("posture_export_config"));
        }
        if self.host_id.is_empty()
            || self.host_id.len() > 64
            || !self.host_id.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
            || !self.host_id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(reject("posture_export_config"));
        }
        if !(60..=86_400).contains(&self.interval_secs)
            || !(60..=31_536_000).contains(&self.ttl_secs)
            || self.ttl_secs < self.interval_secs
        {
            return Err(reject("posture_export_config"));
        }
        Ok(())
    }
}

/// What the agent's configuration file holds: the [`Config`], and the optional sections kept
/// beside it (so that everything that builds a `Config` itself is unchanged).
#[derive(Debug)]
pub struct ConfigFile {
    pub config: Config,
    /// `[canary]` ([`crate::canary`]): absent or not `enabled` (the default), nothing runs.
    /// Given to the supervisor with [`Supervisor::with_canary`].
    pub canary: Option<crate::canary::CanaryConfig>,
    /// `[arp_watch]` ([`crate::arp_watch`]): absent or not `enabled` (the default), nothing runs.
    /// Given to the supervisor with [`Supervisor::with_arp_watch`].
    pub arp_watch: Option<crate::arp_watch::ArpWatchSectionConfig>,
    /// `[posture_export]` ([`PostureExportConfig`]): absent or not `enabled` (the default),
    /// nothing runs. Given to the supervisor with [`Supervisor::with_posture_export`].
    pub posture_export: Option<PostureExportConfig>,
    /// `[proc_watch]` ([`crate::proc_watch`]): absent or not `enabled` (the default), nothing runs.
    /// Given to the supervisor with [`Supervisor::with_proc_watch`].
    pub proc_watch: Option<crate::proc_watch::ProcWatchSectionConfig>,
    /// `[persistence_watch]` ([`crate::persistence_watch`]): absent or not `enabled` (the default),
    /// nothing runs. Given to the supervisor with [`Supervisor::with_persistence_watch`].
    pub persistence_watch: Option<crate::persistence_watch::PersistenceWatchSectionConfig>,
}
impl ConfigFile {
    /// Read, parse and check the file as [`Config::parse`] does, with its optional sections.
    pub fn parse(path: &Path) -> Result<Self, AgentError> {
        /// Finds the optional top-level sections; everything else is for [`Config`] to judge.
        #[derive(Deserialize)]
        struct Sections {
            canary: Option<toml::Table>,
            arp_watch: Option<toml::Table>,
            posture_export: Option<toml::Table>,
            proc_watch: Option<toml::Table>,
            persistence_watch: Option<toml::Table>,
        }
        let bad = || reject("supervisor_config");
        let (b, h) = spud_store::fs::read_trusted_config(path, 65536)?;
        let text = std::str::from_utf8(&b).map_err(|_| bad())?;
        let sections: Sections = toml::from_str(text).map_err(|_| bad())?;
        let mut config: Config = if sections.canary.is_none()
            && sections.arp_watch.is_none()
            && sections.posture_export.is_none()
            && sections.proc_watch.is_none()
            && sections.persistence_watch.is_none()
        {
            toml::from_str(text).map_err(|_| bad())?
        } else {
            let mut rest: toml::Table = toml::from_str(text).map_err(|_| bad())?;
            rest.remove("canary");
            rest.remove("arp_watch");
            rest.remove("posture_export");
            rest.remove("proc_watch");
            rest.remove("persistence_watch");
            rest.try_into().map_err(|_| bad())?
        };
        config.config_sha256 = h;
        config.validate_global()?;
        let canary: Option<crate::canary::CanaryConfig> =
            sections.canary.map(toml::Table::try_into).transpose().map_err(|_| reject("canary_config"))?;
        if let Some(c) = &canary {
            config.validate_canary(c)?;
        }
        let arp_watch: Option<crate::arp_watch::ArpWatchSectionConfig> =
            sections.arp_watch.map(toml::Table::try_into).transpose().map_err(|_| reject("arp_watch_config"))?;
        if let Some(a) = &arp_watch {
            a.validate()?;
        }
        let posture_export: Option<PostureExportConfig> = sections
            .posture_export
            .map(toml::Table::try_into)
            .transpose()
            .map_err(|_| reject("posture_export_config"))?;
        if let Some(p) = &posture_export {
            p.validate(&config.state_dir)?;
        }
        let proc_watch: Option<crate::proc_watch::ProcWatchSectionConfig> =
            sections.proc_watch.map(toml::Table::try_into).transpose().map_err(|_| reject("proc_watch_config"))?;
        if let Some(pw) = &proc_watch {
            pw.validate()?;
        }
        let persistence_watch: Option<crate::persistence_watch::PersistenceWatchSectionConfig> = sections
            .persistence_watch
            .map(toml::Table::try_into)
            .transpose()
            .map_err(|_| reject("persistence_watch_config"))?;
        if let Some(per) = &persistence_watch {
            per.validate()?;
        }
        Ok(Self { config, canary, arp_watch, posture_export, proc_watch, persistence_watch })
    }
}
impl Config {
    pub fn load(path: &Path) -> Result<Self, AgentError> {
        let c = Self::parse(path)?;
        c.validate()?;
        Ok(c)
    }
    /// Read and parse the configuration and run the checks that concern the whole
    /// agent ([`Config::validate_global`]). Per-source checks are left to the caller:
    /// start reports a source that fails them as failing and runs the others
    /// ([`crate::collectors::prepare`]), `--check` refuses it ([`crate::collectors::check`]).
    /// A `[canary]` section is checked too, and left to [`ConfigFile::parse`].
    pub fn parse(path: &Path) -> Result<Self, AgentError> {
        ConfigFile::parse(path).map(|f| f.config)
    }
    /// The pure checks of a `[canary]` section beside this configuration.
    pub fn validate_canary(&self, c: &crate::canary::CanaryConfig) -> Result<(), AgentError> {
        c.validate(&self.state_dir)?;
        if self.sources.iter().any(|s| s.secret_watch.as_ref().is_some_and(|w| w.key == c.audit_key)) {
            return Err(reject("canary_audit_key"));
        }
        Ok(())
    }
    /// Pure validation: no stat/open of sources, state, keys or endpoints.
    /// Everything [`Config::validate_global`] and [`Config::validate_source`] check.
    pub fn validate(&self) -> Result<(), AgentError> {
        self.validate_global()?;
        for s in &self.sources {
            self.validate_source(s)?;
        }
        Ok(())
    }
    /// The checks whose failure stops the agent: state directory, identity,
    /// uplink, budgets, and the source list itself (count, ids unique and usable
    /// as state keys). Pure.
    pub fn validate_global(&self) -> Result<(), AgentError> {
        crate::fsutil::components(&self.state_dir).map_err(|_| reject("source_path"))?;
        if self.sources.is_empty()
            || self.sources.len() > 16
            || !(1000..=60000).contains(&self.tick_ms)
            || !(1..=16).contains(&self.max_records)
            || !(65537..=256 * 1024).contains(&self.max_bytes)
            || self.epoch < 1
        {
            return Err(reject("supervisor_config"));
        }
        // A turn always fits at least one full slice; wall time stays
        // inside the turn period (tick_ms >= 1 s > TURN_WALL_MS_MAX).
        if !(self.max_records..=TURN_RECORDS_MAX).contains(&self.turn.records)
            || !(TURN_BYTES_MIN.max(self.max_bytes)..=TURN_BYTES_MAX).contains(&self.turn.bytes)
            || !(TURN_WALL_MS_MIN..=TURN_WALL_MS_MAX).contains(&self.turn.wall_ms)
            || !(self.max_records..=SLICE_RECORDS_MAX).contains(&self.turn.slice_records)
        {
            return Err(reject("turn_budget_config"));
        }
        self.spool.validate()?;
        if let Some(bb) = &self.blackbox {
            bb.validate()?;
        }
        crate::keep_local::validate(&self.keep_local)?;
        if self.keep_local.iter().any(|r| {
            r.compare_collector.is_some() && !self.sources.iter().any(|s| crate::keep_local::scoped_source(r, s))
        }) {
            return Err(reject("keep_local_collector"));
        }
        spud_wire::ids::DeviceId::parse(&self.device).map_err(|_| reject("supervisor_config"))?;
        spud_proto::Sha256Hex::parse(&self.policy_digest).map_err(|_| reject("supervisor_config"))?;
        if let Some(u) = &self.uplink {
            u.validate()?;
        }
        let mut ids = BTreeSet::new();
        for s in &self.sources {
            // Only unit fixtures can exercise the shared-ring projection.
            #[cfg(not(test))]
            if s.box_exec {
                return Err(reject("box_exec_held"));
            }
            spud_proto::types::text::label(&s.id, 48).map_err(|_| reject("source_id"))?;
            if !ids.insert(&s.id) {
                return Err(reject("source_id"));
            }
        }
        Ok(())
    }
    /// The pure checks of one source. A source that fails them is reported as
    /// failing with the returned code; it never stops the other sources. The code
    /// names the member at fault (`source_<member>`, such as `source_boot_id`), or
    /// the kind's own rule (`fim_root_bounds`, `fim_extra_root`, `inventory_config`).
    pub fn validate_source(&self, s: &SourceConfig) -> Result<(), AgentError> {
        if !(1000..=86400000).contains(&s.interval_ms) {
            return Err(reject("source_interval_ms"));
        }
        if s.idle_look_ms.is_some_and(|ms| {
            s.kind != Kind::NetConn
                || !(1000..=86400000).contains(&ms)
                || (s.records_connections() && ms < self.tick_ms)
        }) {
            return Err(reject("source_idle_look_ms"));
        }
        if s.argv_mode != crate::audit_exec::ArgvMode::Strict && s.kind != Kind::AuditExec {
            return Err(reject("source_argv_mode"));
        }
        if s.coalesce_seconds != 0
            && (s.kind != Kind::AuditExec
                || !(crate::audit_coalesce::MIN_SECONDS..=crate::audit_coalesce::MAX_SECONDS)
                    .contains(&s.coalesce_seconds))
        {
            return Err(reject("source_coalesce_seconds"));
        }
        if s.box_exec && (s.kind != Kind::AuditExec || !self.blackbox.as_ref().is_some_and(|b| b.enabled)) {
            return Err(reject("source_box_exec"));
        }
        if let Some(w) = &s.secret_watch {
            if s.kind != Kind::AuditExec {
                return Err(reject("source_secret_watch"));
            }
            w.validate()?;
        }
        if s.journal_reader != JournalReader::Journalctl && s.kind != Kind::NativeJournal {
            return Err(reject("source_journal_reader"));
        }
        if !s.product_logins.is_empty() {
            if s.kind != Kind::NativeJournal {
                return Err(reject("source_product_logins"));
            }
            crate::product_login::validate(&s.product_logins)?;
        }
        if s.hash_content && s.kind != Kind::Fim {
            return Err(reject("source_hash_content"));
        }
        if s.line_text && s.kind != Kind::Tail {
            return Err(reject("source_line_text"));
        }
        if s.from_start && !matches!(s.kind, Kind::Tail | Kind::DpkgLog | Kind::PacmanLog) {
            return Err(reject("source_from_start"));
        }
        if s.detect && !matches!(s.kind, Kind::NativeJournal | Kind::AuditExec | Kind::FimExtended | Kind::NetConn) {
            return Err(reject("source_detect"));
        }
        if (!s.watch_ports.is_empty() || s.fanout_hosts != 0 || s.fanout_ports != 0 || s.record_baseline_and_closing)
            && s.kind != Kind::NetConn
        {
            return Err(reject("source_net_conn"));
        }
        if s.kind == Kind::NetConn && (s.watch_ports.len() > 64 || s.watch_ports.contains(&0)) {
            return Err(reject("source_net_conn"));
        }
        if s.delivery == DeliveryMode::Blackbox && !self.blackbox.as_ref().is_some_and(|b| b.enabled) {
            return Err(reject("blackbox_required"));
        }
        if !s.extra_roots.is_empty() {
            if s.kind != Kind::FimExtended || s.extra_roots.len() > crate::fim_watch::MAX_EXTRA_ROOTS {
                return Err(reject("source_extra_roots"));
            }
            for (i, e) in s.extra_roots.iter().enumerate() {
                e.validate(&self.state_dir)?;
                if s.extra_roots.iter().take(i).any(|o| o.path == e.path) {
                    return Err(reject("fim_extra_root"));
                }
            }
        }
        let text_ok = s.message_text.is_empty()
            || (s.kind == Kind::NativeJournal
                && s.message_text.len() <= crate::journal_helper::PROFILE_NAMES.len()
                && s.message_text.iter().enumerate().all(|(i, n)| {
                    crate::journal_helper::profile_name(n).is_some() && !s.message_text.iter().take(i).any(|o| o == n)
                }));
        if !text_ok {
            return Err(reject("source_message_text"));
        }
        // Members a kind does not take.
        let unused = |set: bool, member: &'static str| if set { Err(reject(member)) } else { Ok(()) };
        if matches!(s.kind, Kind::NativeJournal | Kind::FimExtended | Kind::NetConn) {
            unused(s.path.is_some(), "source_path")?;
            unused(s.root.is_some(), "source_root")?;
            unused(!s.boot_id.is_empty(), "source_boot_id")?;
            unused(!s.root_id.is_empty(), "source_root_id")?;
        } else {
            let path = s.path.as_ref().ok_or_else(|| reject("source_path_required"))?;
            tail::TailSource::new(&s.id, path, s.expected_uid)?;
            if path.starts_with(&self.state_dir) {
                return Err(reject("source_state_overlap"));
            }
            if s.kind.inventory_ecosystem().is_some() {
                if s.interval_ms < INVENTORY_MIN_INTERVAL_MS {
                    return Err(reject("inventory_config"));
                }
                unused(s.root.is_some(), "source_root")?;
                if !s.root_id.is_empty() && (s.kind != Kind::Listeners || !spud_wire::ids::is_label(&s.root_id, 64)) {
                    return Err(reject("source_root_id"));
                }
                if !s.boot_id.is_empty() && !spud_wire::ids::is_label(&s.boot_id, 64) {
                    return Err(reject("source_boot_id"));
                }
                return Ok(());
            }
            if s.kind == Kind::Fim {
                let root = s.root.as_ref().ok_or_else(|| reject("fim_root_required"))?;
                crate::fsutil::components(root).map_err(|_| reject("source_root"))?;
                spud_proto::types::text::label(&s.root_id, 48).map_err(|_| reject("source_root_id"))?;
                if !path.starts_with(root) || path == root || s.interval_ms < 60000 {
                    return Err(reject("fim_root_bounds"));
                }
            } else {
                unused(s.root.is_some(), "source_root")?;
                unused(!s.root_id.is_empty(), "source_root_id")?;
            }
            if matches!(s.kind, Kind::Audit | Kind::AuditExec) {
                if !s.boot_auto() {
                    spud_proto::types::text::label(&s.boot_id, 64).map_err(|_| reject("source_boot_id"))?;
                }
            } else {
                unused(!s.boot_id.is_empty(), "source_boot_id")?;
            }
        }
        Ok(())
    }
    /// A policy candidate may remove sources or lower work ceilings only.
    pub fn narrow(&self, c: &Self) -> Result<(), AgentError> {
        self.validate()?;
        c.validate()?;
        if c.uplink.is_some() {
            return Err(reject("policy_escalation"));
        }
        if self.state_dir != c.state_dir
            || self.device != c.device
            || self.epoch != c.epoch
            || self.policy_digest != c.policy_digest
            || c.max_records > self.max_records
            || c.max_bytes > self.max_bytes
            || c.turn.records > self.turn.records
            || c.turn.bytes > self.turn.bytes
            || c.turn.wall_ms > self.turn.wall_ms
            || c.turn.slice_records > self.turn.slice_records
            || c.spool.max_bytes > self.spool.max_bytes
            || c.spool.max_records > self.spool.max_records
            || c.spool.control_reserve_percent != self.spool.control_reserve_percent
            || c.tick_ms < self.tick_ms
            || c.sources.iter().any(|s| !self.sources.iter().any(|old| old == s))
            || c.keep_local != self.keep_local
        {
            return Err(reject("policy_escalation"));
        }
        match (&self.blackbox, &c.blackbox) {
            (None, Some(_)) => return Err(reject("policy_escalation")),
            (Some(old), Some(new)) => old.narrow(new)?,
            (_, None) => {}
        }
        Ok(())
    }
}
#[derive(Clone, Default)]
pub struct Cancellation(Arc<AtomicBool>);
impl Cancellation {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }
    pub fn cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}
pub type Readers = BTreeMap<String, Box<dyn crate::journal::NativeJournalReader>>;
/// Tries again to build what a failing source needs ([`crate::collectors::build_one`]).
pub type Rebuild =
    Box<dyn FnMut(&Config, &SourceConfig) -> Result<crate::collectors::Built, crate::collectors::SourceFailure> + Send>;
struct ArpWatchRunner {
    collector: crate::arp_watch::ArpWatchCollector,
    interval_ms: i64,
    next_ms: i64,
}

struct PostureExportRunner {
    cfg: PostureExportConfig,
    collector: crate::net_conn::NetConnCollector,
    next_ms: i64,
    writes_ok: u64,
    writes_failed: u64,
}

struct ProcWatchRunner {
    collector: crate::proc_watch::ProcWatchCollector,
    interval_ms: i64,
    next_ms: i64,
}

struct PersistenceWatchRunner {
    collector: crate::persistence_watch::PersistenceWatchCollector,
    interval_ms: i64,
    next_ms: i64,
}

pub struct Supervisor {
    config: Config,
    db: Db,
    spool_db: Db,
    readers: Readers,
    packs: BTreeMap<String, crate::fim_watch::FimPack>,
    inventories: crate::inventory_source::Runners,
    net_conns: BTreeMap<String, crate::net_conn::NetConnCollector>,
    blackbox: Option<Box<crate::blackbox::Blackbox>>,
    /// Internal canaries and their settings; neither unless `[canary]` is switched on
    /// ([`Supervisor::with_canary`]).
    canary: Option<Box<crate::canary::Canary>>,
    canary_config: Option<crate::canary::CanaryConfig>,
    /// Opt-in `/proc/net/arp` MAC-flip monitor (`[arp_watch]`); `None` unless enabled.
    arp_watch: Option<ArpWatchRunner>,
    /// Opt-in periodic listener posture snapshot exporter (`[posture_export]`); `None` unless enabled.
    posture_export: Option<PostureExportRunner>,
    /// Opt-in fileless process, `ld.so.preload`, and kernel module monitor (`[proc_watch]`); `None` unless enabled.
    proc_watch: Option<ProcWatchRunner>,
    /// Opt-in Linux persistence baseline & diff monitor (`[persistence_watch]`); `None` unless enabled.
    persistence_watch: Option<PersistenceWatchRunner>,
    box_spool: crate::spool::BoxSpool,
    box_exec: Option<BoxExecAccounting>,
    last_tick: Option<i64>,
    limits: crate::spool::Limits,
    /// Monotonic milliseconds for the per-turn wall budget (injectable).
    work_clock: Box<dyn Fn() -> u64 + Send>,
    /// Monotonic time for recorder deadlines and snapshot cost.
    recording_clock: Box<dyn Fn() -> std::time::Duration + Send>,
    /// Per-source file-size observations for backlog age (bounded, in memory).
    marks: BTreeMap<String, Marks>,
    /// Turns not yet added to `supervisor_ticks`, and when `endpoint_schedule.last_ms` was
    /// last saved. Both are advisory (a counter, and the mark a restart compares its clock
    /// with); they are saved with a turn's bookkeeping, at least every [`CLOCK_SAVE_MS`], not
    /// in two commits of their own every turn.
    unsaved_ticks: u64,
    clock_saved_ms: i64,
    /// Running time not yet added to [`state::RUN_MS`] (saved with the turn's bookkeeping).
    unsaved_run_ms: u64,
    /// Sources that could not start, by id. Each is reported as failing with its code
    /// (its status in the health record) while every other source runs.
    failed: BTreeMap<String, crate::collectors::SourceFailure>,
    /// How a failing source whose failure may go away is tried again (set by start).
    rebuild: Option<Rebuild>,
    /// The assembling consumer of each `audit_exec` source as its last collection
    /// committed it (its open groups and coalescing table), so the next one reads on
    /// from where it stopped instead of reading the held window and the table again
    /// (in memory only: a start loads both from the state file).
    consumers: BTreeMap<String, crate::audit_exec::AuditExecConsumer>,
    /// Where the kernel's boot id and boot time are read ([`Supervisor::set_boot_files`]).
    boot_files: (PathBuf, PathBuf),
    /// Since when the file of each tail-kind source has been missing at its path
    /// (in memory: a start begins the grace again).
    missing: BTreeMap<String, i64>,
    /// Polls of tail-kind sources by their status since this start (in memory).
    polls: BTreeMap<&'static str, u64>,
    /// Sources due in the last turn and not reached (in memory: a start serves every
    /// source in its durable order). Each is served in this turn whatever is left of it.
    deferred: BTreeSet<String>,
    /// The kernel's boot id and boot time (ms), per audit source with `boot_id = "auto"`,
    /// read when the source starts (its first collection in this process).
    boots: BTreeMap<String, (String, i64)>,
    /// What each package log source last saved to `package_log_state` (state, origin),
    /// so the row is written only when it changes (in memory: a start writes it again).
    package_states: BTreeMap<String, (&'static str, &'static str)>,
    /// The sensor's own memory and processor use, read for each health record it sends
    /// ([`crate::self_load`]); behind a lock because health records are built from `&self`.
    /// `None`: not read ([`Supervisor::set_self_load`]).
    load: std::sync::Mutex<Option<crate::self_load::LoadSampler>>,
}
/// The kernel's boot id (`boot_id`, the 36-character form) and the time this boot
/// started (`btime` in `stat`, as milliseconds since the epoch). Each fails with its own
/// code: `source_boot_id_unreadable`, `source_boot_time_unreadable`.
pub fn kernel_boot(boot_id: &Path, stat: &Path) -> Result<(String, i64), AgentError> {
    use std::io::Read;
    let read = |p: &Path, max: u64| -> std::io::Result<String> {
        let mut out = String::new();
        std::fs::File::open(p)?.take(max).read_to_string(&mut out)?;
        Ok(out)
    };
    let text = read(boot_id, 128).map_err(|_| reject("source_boot_id_unreadable"))?;
    let id = text.trim_end_matches('\n');
    if id.len() != 36 || !id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return Err(reject("source_boot_id_unreadable"));
    }
    let text = read(stat, 1 << 20).map_err(|_| reject("source_boot_time_unreadable"))?;
    let secs = text
        .lines()
        .find_map(|l| l.strip_prefix("btime "))
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|v| *v > 0)
        .ok_or_else(|| reject("source_boot_time_unreadable"))?;
    Ok((id.to_owned(), secs.saturating_mul(1000)))
}
/// The owner a package log must have for its lines to count as root's
/// ([`crate::package_log::origin`]): root. The source's `expected_uid` (0 by default) is
/// what the tail reader requires; a log of another owner is read and marked `unverified`.
pub const PACKAGE_LOG_OWNER: u32 = 0;
/// Longest time between two saves of the turn clock mark and tick counter.
pub const CLOCK_SAVE_MS: i64 = 10_000;
/// Size observations of a tailed file: `(size, observed_ms)`, oldest first.
/// The first mark whose size exceeds the cursor shows the oldest unread byte
/// was already present at that time, so `now - mark` is a lower bound on its
/// age (resolution: one turn). Restart starts the marks afresh.
#[derive(Default)]
struct Marks {
    identity: (Option<u64>, Option<u64>),
    marks: VecDeque<(u64, i64)>,
}
const MAX_MARKS: usize = 64;
impl Marks {
    /// Update with the committed offset and observed size; returns the age.
    fn observe(&mut self, identity: (Option<u64>, Option<u64>), offset: u64, size: u64, now: i64) -> Option<i64> {
        if identity != self.identity || self.marks.back().is_some_and(|m| m.0 > size) {
            self.marks.clear();
            self.identity = identity;
        }
        if size <= offset {
            self.marks.clear();
            return None;
        }
        if self.marks.back().is_none_or(|m| size > m.0) {
            if self.marks.len() >= MAX_MARKS {
                // Replacing the newest keeps every reported age a lower bound.
                self.marks.pop_back();
            }
            self.marks.push_back((size, now));
        }
        while self.marks.front().is_some_and(|m| m.0 <= offset) {
            self.marks.pop_front();
        }
        self.marks.front().map(|m| now.saturating_sub(m.1).max(0))
    }
}
/// What a turn that ran to its end did about one source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceTurn {
    /// Not due, or read with nothing new (a failure of its own included: it has a status).
    Quiet,
    /// Read, with something new.
    Progress,
    /// Due and not reached: owed a turn.
    Unreached,
}
#[derive(Debug, Default)]
pub struct Tick {
    /// The turn ran to its end: not cancelled, and not called too soon after the last one.
    pub completed: bool,
    /// Every configured source, in the configuration's order (empty unless `completed`).
    pub sources: Vec<SourceTurn>,
    /// Distinct sources served this turn.
    pub attempted: usize,
    pub progress: bool,
    pub incomplete: bool,
    pub cancelled: bool,
    /// Collection slices run this turn (a source can get several).
    pub slices: usize,
    /// Records and source bytes charged to the turn budget.
    pub records: usize,
    pub bytes: u64,
    /// The turn budget ran out while work was waiting.
    pub budget_exhausted: bool,
    /// Sources still behind (or due but not reached) at the end of the turn.
    pub behind: usize,
}
/// What one collection slice did.
#[derive(Debug, Default, Clone, Copy)]
struct Slice {
    progress: bool,
    records: usize,
    bytes: u64,
    /// Stopped on its own slice budget with more data waiting.
    more: bool,
    /// The reason of a gap the slice recorded (lines lost).
    lost: Option<&'static str>,
    /// The file is missing at its path for now (within [`MISSING_GRACE_MS`]).
    missing: bool,
}
/// Per-source state within one turn.
struct Work {
    source: SourceConfig,
    backoff: i64,
    recorder_due: bool,
    old: String,
    served: bool,
    progress: bool,
    more: bool,
    error: Option<&'static str>,
    /// Scrubbed last words of a failed journal helper (see `NativeJournalReader::last_words`).
    detail: Option<String>,
    records: usize,
    bytes: u64,
    lost: Option<&'static str>,
    missing: bool,
}
/// The assembling consumer of an `audit_exec` source, loaded from the state. `boot`:
/// the label, and the boot time when it is the kernel's ([`Supervisor::boot_of`]).
fn load_exec(
    db: &spud_store::Db,
    s: &SourceConfig,
    boot: &(String, Option<i64>),
    now: i64,
    canary: Option<&crate::canary::CanaryConfig>,
) -> Result<crate::audit_exec::AuditExecConsumer, AgentError> {
    Ok(match boot {
        (label, Some(at)) => crate::audit_exec::AuditExecConsumer::load_auto(db, &s.id, label, *at)?,
        (label, None) => crate::audit_exec::AuditExecConsumer::load(db, &s.id, label)?,
    }
    .with_argv_mode(s.argv_mode)
    .with_detect(s.detect)
    .with_coalesce(db, s.coalesce_seconds, now)?
    .with_secret_watch(db, s.secret_watch.as_ref())?
    .with_canary(canary, now))
}

/// What is left of a turn's records and source bytes.
struct Left {
    records: usize,
    bytes: usize,
}
#[derive(Default)]
struct BoxExecAccounting {
    turn: crate::audit_exec::BoxExecBatch,
    unsaved_drops: u64,
    counter_failures: u64,
    storage_failures: u64,
}

/// Sources whose text can be gone tomorrow (a log rotated away, a journal vacuumed):
/// read first in every turn. The others (file content hashes, scans, inventory) can
/// be done again later with nothing lost.
fn loss_sensitive(kind: &Kind) -> bool {
    matches!(
        kind,
        Kind::Tail
            | Kind::JournalImport
            | Kind::Audit
            | Kind::AuditExec
            | Kind::NativeJournal
            | Kind::DpkgLog
            | Kind::PacmanLog
    )
}
fn streaming(kind: &Kind) -> bool {
    matches!(
        kind,
        Kind::Tail | Kind::JournalImport | Kind::AuditExec | Kind::NativeJournal | Kind::DpkgLog | Kind::PacmanLog
    )
}
impl Supervisor {
    pub fn open(config: Config, now: i64, readers: Readers) -> Result<Self, AgentError> {
        config.spool.validate()?;
        let limits = config.spool.limits();
        Self::open_with_limits(config, now, readers, limits)
    }
    /// Limits can only narrow the existing spool ceilings (validated by SpoolSink).
    /// Every source must pass its configuration checks (the strict form).
    pub fn open_with_limits(
        config: Config,
        now: i64,
        readers: Readers,
        limits: crate::spool::Limits,
    ) -> Result<Self, AgentError> {
        config.validate()?;
        let prepared = crate::collectors::Prepared { readers, ..Default::default() };
        Self::open_inner(config, now, prepared, limits)
    }
    /// Start with what [`crate::collectors::prepare`] found: every source that can
    /// start runs; each one in `prepared.failures` (and any other that fails its
    /// configuration checks or its state binding here) is reported as failing with
    /// its code and logged once. Refused only for the agent-wide problems
    /// ([`Config::validate_global`], the state database, a full source registry, a
    /// reader or pack wired to a source that is not configured for it) and when no
    /// source at all can start (`no_source_started`).
    pub fn open_prepared(config: Config, now: i64, prepared: crate::collectors::Prepared) -> Result<Self, AgentError> {
        config.spool.validate()?;
        let limits = config.spool.limits();
        Self::open_inner(config, now, prepared, limits)
    }
    /// How a failing source whose cause may go away is tried again, at the source's
    /// usual retry times (doubling from its interval up to 60 s).
    pub fn with_rebuild(mut self, rebuild: Rebuild) -> Self {
        self.rebuild = Some(rebuild);
        self
    }
    /// Sources that could not start, with their codes.
    pub fn failed_sources(&self) -> &BTreeMap<String, crate::collectors::SourceFailure> {
        &self.failed
    }
    fn open_inner(
        config: Config,
        now: i64,
        prepared: crate::collectors::Prepared,
        limits: crate::spool::Limits,
    ) -> Result<Self, AgentError> {
        config.validate_global()?;
        if now < 0 {
            return Err(reject("clock_reversed"));
        }
        let crate::collectors::Prepared { readers, packs: prepared_packs, failures } = prepared;
        let mut failed = failures;
        failed.retain(|id, _| config.sources.iter().any(|s| s.id == *id));
        for s in &config.sources {
            if !failed.contains_key(&s.id)
                && let Err(e) = config.validate_source(s)
            {
                failed.insert(s.id.clone(), crate::collectors::SourceFailure::config(e.code()));
            }
        }
        let wanted = |s: &SourceConfig, kind: Kind| s.kind == kind && !failed.contains_key(&s.id);
        if config.sources.iter().any(|s| wanted(s, Kind::NativeJournal) && !readers.contains_key(&s.id))
            || readers.keys().any(|id| !config.sources.iter().any(|s| s.id == *id && wanted(s, Kind::NativeJournal)))
        {
            return Err(reject("native_adapter_missing"));
        }
        let mut packs = BTreeMap::new();
        for (id, pack) in prepared_packs {
            let Some(s) = config.sources.iter().find(|s| s.id == id && wanted(s, Kind::FimExtended)) else {
                return Err(reject("fim_pack_unconfigured"));
            };
            let detect = s.detect;
            packs.insert(id, pack.with_detect(detect));
        }
        // Take the ring's startup fence before housekeeping or state DB writes.
        let ring_owner =
            crate::blackbox::Blackbox::prepare_supervisor_owner(&config.state_dir, config.blackbox.as_ref())?;
        let mut db = state::open_admitted_state(&config.state_dir, now)?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS endpoint_sources(id TEXT PRIMARY KEY,binding TEXT NOT NULL,next_ms INTEGER NOT NULL DEFAULT 0,backoff_ms INTEGER NOT NULL DEFAULT 1000,status TEXT NOT NULL DEFAULT 'new',progress INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS endpoint_audit(source TEXT NOT NULL,serial TEXT NOT NULL,epoch INTEGER NOT NULL,first_ms INTEGER NOT NULL,records INTEGER NOT NULL,start_offset INTEGER NOT NULL,tainted INTEGER NOT NULL,facts BLOB NOT NULL,PRIMARY KEY(source,serial)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS endpoint_audit_time(source TEXT NOT NULL,serial TEXT NOT NULL,epoch INTEGER NOT NULL,start_offset INTEGER NOT NULL,audit_ms INTEGER NOT NULL,PRIMARY KEY(source,serial)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS endpoint_audit_done(source TEXT PRIMARY KEY, serial TEXT NOT NULL, epoch INTEGER NOT NULL) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS endpoint_audit_state(source TEXT PRIMARY KEY,boot TEXT,taint_epoch INTEGER CHECK(taint_epoch IS NULL OR taint_epoch>=0)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS endpoint_source_fair(source TEXT PRIMARY KEY,turn INTEGER NOT NULL CHECK(turn>=0)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS endpoint_schedule(id INTEGER PRIMARY KEY CHECK(id=1),turn INTEGER NOT NULL CHECK(turn>=0),last_ms INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS endpoint_health_schedule(id INTEGER PRIMARY KEY CHECK(id=1),heartbeat_due_ms INTEGER NOT NULL,rich_due_ms INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS endpoint_meta(id INTEGER PRIMARY KEY CHECK(id=1),heartbeat_ms INTEGER NOT NULL DEFAULT -1,rich_ms INTEGER NOT NULL DEFAULT -1,fault INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS endpoint_source_detail(source TEXT PRIMARY KEY,detail TEXT NOT NULL,updated_ms INTEGER NOT NULL) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS endpoint_backlog(source TEXT PRIMARY KEY,behind INTEGER NOT NULL,bytes INTEGER,oldest_age_ms INTEGER,updated_ms INTEGER NOT NULL) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS endpoint_lag(source TEXT PRIMARY KEY,since_ms INTEGER NOT NULL) WITHOUT ROWID;
            INSERT OR IGNORE INTO endpoint_meta(id) VALUES(1);")?;
        let total: i64 = db.query_row("SELECT count(*) FROM endpoint_sources", [], |r| r.get(0))?;
        let mut additions = 0;
        for s in &config.sources {
            // Binding includes file/root/boot/kind; reusing an id for a new path makes that
            // source fail (`source_identity_conflict`) and leaves its recorded binding as it was.
            // A source whose configuration is refused is registered under a placeholder
            // binding (kind only), which its corrected configuration later replaces.
            let valid = config.validate_source(s).is_ok();
            let binding = registry_binding(s, valid);
            let old: Option<String> =
                db.query_row("SELECT binding FROM endpoint_sources WHERE id=?1", [&s.id], |r| r.get(0)).optional()?;
            match &old {
                Some(b) if valid && b != &binding && b.ends_with(UNCONFIGURED) => {
                    db.execute("UPDATE endpoint_sources SET binding=?2 WHERE id=?1", params![s.id, binding])?;
                }
                Some(b) if identity_conflict(b, &binding, valid) => {
                    failed
                        .entry(s.id.clone())
                        .or_insert(crate::collectors::SourceFailure::config("source_identity_conflict"));
                }
                _ => {}
            }
            if old.is_none() {
                additions += 1;
            }
            if total + additions > MAX_REGISTERED_SOURCES {
                return Err(reject("source_registry_full"));
            }
            db.execute("INSERT OR IGNORE INTO endpoint_sources(id,binding) VALUES(?1,?2)", params![s.id, binding])?;
            // A source that learns its boot registers it at its first collection.
            if s.kind == Kind::Audit && !s.boot_auto() && !failed.contains_key(&s.id) {
                crate::audit_groups::AuditGroups::register_source(&db, &s.id, &s.boot_id)?;
            }
        }
        if config.sources.iter().all(|s| failed.contains_key(&s.id)) {
            for (id, f) in &failed {
                tracing::error!(source = %id, status = f.code, "source_failed");
            }
            return Err(reject("no_source_started"));
        }
        // Scheduling epochs are independent of retained evidence timestamps.
        // Legacy inference is performed only once; historical future evidence
        // must not trigger a fresh rebase on every subsequent short restart.
        let saved: Option<i64> =
            db.query_row("SELECT last_ms FROM endpoint_schedule WHERE id=1", [], |r| r.get(0)).optional()?;
        let prior = match saved {
            Some(ms) => ms,
            None => db.query_row("SELECT coalesce(max(ms),-1) FROM (SELECT heartbeat_ms AS ms FROM endpoint_meta UNION ALL SELECT rich_ms FROM endpoint_meta UNION ALL SELECT last_poll_ms FROM tail_cursors UNION ALL SELECT last_scan_ms FROM fim_roots UNION ALL SELECT updated_ms FROM journal_state)",[],|r|r.get(0))?,
        };
        let tx = db.immediate()?;
        tx.execute("INSERT OR IGNORE INTO endpoint_schedule VALUES(1,0,?1)", [now])?;
        let health_due: bool =
            tx.query_row("SELECT EXISTS(SELECT 1 FROM endpoint_health_schedule WHERE id=1)", [], |r| r.get(0))?;
        if !health_due {
            let (heartbeat, rich): (i64, i64) =
                tx.query_row("SELECT heartbeat_ms,rich_ms FROM endpoint_meta WHERE id=1", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?;
            tx.execute(
                "INSERT INTO endpoint_health_schedule VALUES(1,?1,?2)",
                params![
                    if heartbeat < 0 { now } else { heartbeat.saturating_add(60000) },
                    if rich < 0 { now } else { rich.saturating_add(900000) }
                ],
            )?;
        }
        for s in &config.sources {
            tx.execute("INSERT OR IGNORE INTO endpoint_source_fair VALUES(?1,0)", [&s.id])?;
        }
        let registered = {
            let mut st = tx.prepare("SELECT id FROM endpoint_sources ORDER BY id LIMIT 17")?;
            let rows = st.query_map([], |r| r.get::<_, String>(0))?;
            let mut all = Vec::new();
            for row in rows {
                all.push(row?);
            }
            all
        };
        if registered.len() > 16 {
            return Err(reject("source_registry_full"));
        }
        for id in registered {
            if !config.sources.iter().any(|s| s.id == id) {
                // Keep the identity/history, but never report a removed source
                // as currently healthy merely because its last poll succeeded.
                tx.execute("UPDATE endpoint_sources SET status='retired' WHERE id=?1", [id])?;
            }
        }
        // A fix shows at once: a source that was failing, and so waiting out a retry delay saved
        // by the previous run, is due now. Its saved delay (`backoff_ms`) is kept, so if it fails
        // again the wait grows from there as usual. Healthy sources keep their schedule. This is
        // one attempt per start, so a persistent fault is still bounded by the unit's own restart
        // limits (StartLimitBurst, RestartSec) and, within a run, by the delay. A clock that went
        // backwards (below) overrides this.
        tx.execute(
            "UPDATE endpoint_sources SET next_ms=?1 WHERE next_ms>?1 AND status NOT IN ('ok','new','retired')",
            [now],
        )?;
        if now < prior {
            let sources = {
                let mut st = tx.prepare("SELECT id,backoff_ms FROM endpoint_sources ORDER BY id LIMIT 17")?;
                let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
                let mut all = Vec::new();
                for row in rows {
                    all.push(row?);
                }
                all
            };
            if sources.len() > 16 {
                return Err(reject("source_registry_full"));
            }
            for (id, backoff) in sources {
                tx.execute(
                    "UPDATE endpoint_sources SET next_ms=?2 WHERE id=?1",
                    params![id, now.saturating_add(backoff.clamp(1000, 86400000))],
                )?;
            }
            // Last-success timestamps are evidence. Rebase only separate due
            // times; a full spool cannot fabricate a newly emitted heartbeat.
            tx.execute(
                "UPDATE endpoint_health_schedule SET heartbeat_due_ms=?1,rich_due_ms=?2 WHERE id=1",
                params![now.saturating_add(60000), now.saturating_add(900000)],
            )?;
            state::bump(&tx, "supervisor_clock_rebases", 1)?;
            let known: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM latches WHERE name='scheduling_clock_uncertain')",
                [],
                |r| r.get(0),
            )?;
            state::latch(&tx, "scheduling_clock_uncertain", now)?;
            if !known {
                state::bump(&tx, "fault_transitions", 1)?;
            }
        }
        tx.execute("UPDATE endpoint_schedule SET last_ms=?1 WHERE id=1", [now])?;
        // A source that cannot start is shown failing from the start, and said once in
        // the agent's log. Its status is set here so the first turn does not say it again.
        for s in &config.sources {
            let Some(f) = failed.get(&s.id) else { continue };
            let old: String = tx.query_row("SELECT status FROM endpoint_sources WHERE id=?1", [&s.id], |r| r.get(0))?;
            if old != f.code {
                tx.execute("UPDATE endpoint_sources SET status=?2 WHERE id=?1", params![s.id, f.code])?;
                state::bump(&tx, "fault_transitions", 1)?;
                state::bump(&tx, "source_start_failures", 1)?;
            }
            tracing::error!(source = %s.id, status = f.code, retry = f.retry, "source_failed");
        }
        tx.commit()?;
        let proof_start = if config.blackbox.as_ref().is_some_and(|bb| bb.enabled && bb.proof_reports) {
            // Identify this start in the same committed transaction as its increment.
            let tx = db.immediate()?;
            state::bump(&tx, state::SUPERVISOR_STARTS, 1)?;
            let start = state::counter(&tx, state::SUPERVISOR_STARTS).ok();
            tx.commit()?;
            start
        } else {
            state::bump(&db, state::SUPERVISOR_STARTS, 1)?;
            None
        };
        let spool_db = state::open_admitted_state(&config.state_dir, now)?;
        let inventories = inventory_runners(&config, &failed)?;
        let mut net_conns = BTreeMap::new();
        for s in &config.sources {
            if s.kind == Kind::NetConn && !failed.contains_key(&s.id) {
                let mut collector = crate::net_conn::NetConnCollector::new(crate::net_conn::NetConnConfig::production(
                    s.id.clone(),
                    s.detect,
                    &s.watch_ports,
                    s.fanout_hosts,
                    s.fanout_ports,
                ));
                if s.records_connections() {
                    collector.enable_recording(s.idle_look_limit(config.tick_ms), s.interval_ms, config.tick_ms);
                }
                collector.set_record_baseline_and_closing(s.record_baseline_and_closing);
                net_conns.insert(s.id.clone(), collector);
            }
        }
        let mut proof_transport = None;
        let mut blackbox = match config.blackbox.as_ref().filter(|bb| bb.enabled) {
            // Pull progress lives beside the spool, so it commits with the copies it admits (B1).
            Some(bb) => {
                let device =
                    spud_wire::ids::DeviceId::parse(&config.device).map_err(|_| reject("supervisor_config"))?;
                let policy =
                    spud_proto::Sha256Hex::parse(&config.policy_digest).map_err(|_| reject("supervisor_config"))?;
                let spool =
                    || crate::spool::SpoolSink::for_proof_root(&spool_db, device, config.epoch, policy.clone(), limits);
                let supervised = crate::blackbox::SupervisedOwner { owner: ring_owner, device, recovery_spool: &spool };
                Some(Box::new(crate::blackbox::Blackbox::open_supervised(
                    &config.state_dir,
                    bb.clone(),
                    &spool_db,
                    proof_start,
                    supervised,
                    |ring| {
                        proof_transport = ring.proof_transport();
                        ring.start_proof(spool, now);
                    },
                )?))
            }
            _ => None,
        };
        let box_exec = blackbox
            .as_mut()
            .filter(|_| config.sources.iter().any(|s| s.box_exec && s.kind == Kind::AuditExec))
            .map(|bb| {
                bb.enable_projections();
                BoxExecAccounting::default()
            });
        let mut box_spool = crate::spool::BoxSpool::load(&spool_db, Some(blackbox.is_some()))?;
        // W6 uses the authenticated uploader's last negotiated record/frame ceilings,
        // also on a streamed source with no local black box. No HELLO_ACK yet: pass through.
        box_spool.proof_transport = proof_transport
            .or_else(|| config.keep_local.iter().any(|r| r.compare_collector.is_some()).then(Default::default));
        let origin = std::time::Instant::now();
        let work_clock: Box<dyn Fn() -> u64 + Send> =
            Box::new(move || u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX));
        let result = Self {
            config,
            db,
            spool_db,
            readers,
            packs,
            inventories,
            net_conns,
            blackbox,
            canary: None,
            canary_config: None,
            arp_watch: None,
            posture_export: None,
            proc_watch: None,
            persistence_watch: None,
            box_spool,
            box_exec,
            last_tick: None,
            limits,
            work_clock,
            recording_clock: Box::new(move || origin.elapsed()),
            marks: BTreeMap::new(),
            unsaved_ticks: 0,
            clock_saved_ms: now,
            unsaved_run_ms: 0,
            failed,
            rebuild: None,
            consumers: BTreeMap::new(),
            boot_files: (PathBuf::from(KERNEL_BOOT_ID), PathBuf::from(KERNEL_STAT)),
            boots: BTreeMap::new(),
            missing: BTreeMap::new(),
            polls: BTreeMap::new(),
            deferred: BTreeSet::new(),
            package_states: BTreeMap::new(),
            load: std::sync::Mutex::new(Some(crate::self_load::LoadSampler::new())),
        };
        result.spool()?;
        // Package log rows of sources no longer configured go (the health record lists the rest).
        {
            let mut st = result.db.prepare("SELECT source FROM package_log_state")?;
            let ids: Vec<String> = st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
            for id in ids {
                if !result.config.sources.iter().any(|s| s.id == id && s.kind.package_manager().is_some()) {
                    result.db.execute("DELETE FROM package_log_state WHERE source=?1", [&id])?;
                }
            }
        }
        // Counts left by an audit_exec source that is no longer configured are sent now
        // (best effort: what does not fit the spool stays and is tried at the next start).
        let configured: BTreeSet<&str> =
            result.config.sources.iter().filter(|s| s.kind == Kind::AuditExec).map(|s| s.id.as_str()).collect();
        for id in crate::audit_coalesce::sources_with_rows(&result.db)? {
            if configured.contains(id.as_str()) {
                continue;
            }
            let mut sink = result.spool()?;
            if let Err(e) = crate::audit_coalesce::drain(&result.db, &mut sink, &id, "unknown", now) {
                tracing::warn!(source = %id, code = e.code(), "audit_coalesce_drain_deferred");
            }
        }
        Ok(result)
    }
    /// A clean stop: send the summary of every coalescing window that has repeats
    /// (`coalesce_seconds`). Returns the summaries admitted. What the spool cannot
    /// take now stays sealed and is sent first by the next collection.
    pub fn flush_coalesced(&mut self, now: i64) -> Result<usize, AgentError> {
        // The stop seals and deletes rows: a kept table no longer matches.
        self.consumers.clear();
        let mut total = 0;
        for s in &self.config.sources {
            if s.kind != Kind::AuditExec || self.failed.contains_key(&s.id) {
                continue;
            }
            // Each summary carries the boot of its rows; this is only a fallback.
            let boot = match self.boots.get(&s.id) {
                Some((id, _)) => id.as_str(),
                None if s.boot_auto() => "unknown",
                None => s.boot_id.as_str(),
            };
            let mut sink = self.spool()?;
            total += crate::audit_coalesce::drain(&self.db, &mut sink, &s.id, boot, now)?;
        }
        Ok(total)
    }
    /// Register the extended-FIM collector for a configured `fim_extended` source.
    /// Nothing watches or hashes anything unless this is called (default off).
    pub fn with_fim_pack(mut self, id: &str, pack: crate::fim_watch::FimPack) -> Result<Self, AgentError> {
        if !self.config.sources.iter().any(|s| s.id == id && s.kind == Kind::FimExtended) {
            return Err(reject("fim_pack_unconfigured"));
        }
        let detect = self.config.sources.iter().any(|s| s.id == id && s.detect);
        self.packs.insert(id.to_owned(), pack.with_detect(detect));
        self.failed.remove(id);
        Ok(self)
    }
    fn spool(&self) -> Result<crate::spool::SpoolSink<'_>, AgentError> {
        crate::spool::SpoolSink::with_box_spool(
            &self.spool_db,
            spud_wire::ids::DeviceId::parse(&self.config.device).map_err(|_| reject("supervisor_config"))?,
            self.config.epoch,
            spud_proto::Sha256Hex::parse(&self.config.policy_digest).map_err(|_| reject("supervisor_config"))?,
            self.limits,
            self.box_spool.clone(),
        )
    }
    pub fn upload_settings(&self) -> Option<crate::runtime::UploadSettings> {
        // Version 3 carries the manager's statement that it stores box records (B-4), pull
        // requests and clear tickets: offered whenever the box is on. A pull sent to a box
        // without `allow_pull` is refused (`pull_disabled`).
        let offer_pull = self.config.blackbox.as_ref().is_some_and(|b| b.enabled);
        self.config.uplink.clone().map(|uplink| crate::runtime::UploadSettings {
            state_dir: self.config.state_dir.clone(),
            device: self.config.device.clone(),
            epoch: self.config.epoch,
            policy_digest: self.config.policy_digest.clone(),
            uplink,
            offer_pull,
            cache: crate::runtime::UplinkCache::with_box_spool(self.box_spool.clone(), self.config.state_dir.clone()),
        })
    }
    /// Start the uploader for the state already admitted by this supervisor.
    pub fn start_upload_worker(&self) -> Result<Option<crate::worker::Worker>, AgentError> {
        self.upload_settings()
            .map(|settings| crate::worker::Worker::start_supervised(settings, self.config.state_dir.clone()))
            .transpose()
    }

    /// Direct handle to the local black-box ring when `[blackbox]` is configured and enabled.
    pub fn blackbox_mut(&mut self) -> Option<&mut crate::blackbox::Blackbox> {
        self.blackbox.as_deref_mut()
    }
    /// Switch on the canaries of the configuration file's `[canary]` section, before the first
    /// turn. Without one, or with one that is not `enabled`, nothing is made or kept.
    pub fn with_canary(mut self, cfg: Option<crate::canary::CanaryConfig>, now: i64) -> Result<Self, AgentError> {
        if let Some(c) = cfg.filter(crate::canary::CanaryConfig::active) {
            self.config.validate_canary(&c)?;
            self.consumers.clear();
            self.canary = crate::canary::Canary::start(Some(&c), now);
            self.canary_config = Some(c);
        }
        Ok(self)
    }
    /// The running canaries: none unless `[canary]` is switched on.
    pub fn canary(&self) -> Option<&crate::canary::Canary> {
        self.canary.as_deref()
    }
    /// What the canaries saw since the last turn goes to the spool (the control lane, outside
    /// the sources' turn budget; bounded by [`crate::canary`]'s own limits). What the spool
    /// does not take waits, bounded, for the next turn: a canary never stops collection.
    fn serve_canary(&mut self, now: i64) {
        let Some(mut canary) = self.canary.take() else { return };
        canary.collect(now);
        let admitted = if canary.pending().is_empty() {
            Ok(())
        } else {
            self.spool().and_then(|mut sink| sink.admit(canary.pending()).map(|_| ()).map_err(AgentError::from))
        };
        match admitted {
            Ok(()) => canary.admitted(),
            Err(e) => tracing::warn!(code = e.code(), "canary_admission_deferred"),
        }
        if let Err(e) = canary.report(&self.db, now) {
            tracing::warn!(code = e.code(), "canary_report_deferred");
        }
        self.canary = Some(canary);
    }

    /// Enable the opt-in `[arp_watch]` monitor before the first turn. Off when `None` or `enabled = false`.
    pub fn with_arp_watch(mut self, cfg: Option<crate::arp_watch::ArpWatchSectionConfig>) -> Result<Self, AgentError> {
        if let Some(section) = cfg.filter(crate::arp_watch::ArpWatchSectionConfig::active) {
            let runtime_cfg = section.validate()?;
            self.arp_watch = Some(ArpWatchRunner {
                collector: crate::arp_watch::ArpWatchCollector::new(runtime_cfg),
                interval_ms: section.interval_ms,
                next_ms: i64::MIN,
            });
        }
        Ok(self)
    }

    /// Override `/proc/net` directory for `[arp_watch]` (hermetic tests).
    pub fn set_arp_watch_proc_dir(&mut self, dir: PathBuf) -> Result<(), AgentError> {
        let r = self.arp_watch.as_mut().ok_or_else(|| reject("arp_watch_disabled"))?;
        r.collector.set_proc_net_dir(dir);
        Ok(())
    }

    /// Cumulative MAC flips detected by `[arp_watch]` (0 when disabled).
    pub fn arp_watch_flips(&self) -> u64 {
        self.arp_watch.as_ref().map_or(0, |r| r.collector.flips_detected)
    }

    /// Enable the opt-in `[posture_export]` listener snapshot writer before the first turn.
    pub fn with_posture_export(mut self, cfg: Option<PostureExportConfig>) -> Result<Self, AgentError> {
        if let Some(c) = cfg.filter(PostureExportConfig::active) {
            c.validate(&self.config.state_dir)?;
            let collector = crate::net_conn::NetConnCollector::new(crate::net_conn::NetConnConfig::production(
                "posture_export",
                false,
                &[],
                0,
                0,
            ));
            self.posture_export =
                Some(PostureExportRunner { cfg: c, collector, next_ms: i64::MIN, writes_ok: 0, writes_failed: 0 });
        }
        Ok(self)
    }

    /// Override `/proc/net` directory for `[posture_export]` (hermetic tests).
    pub fn set_posture_export_proc_dir(&mut self, dir: PathBuf) -> Result<(), AgentError> {
        let r = self.posture_export.as_mut().ok_or_else(|| reject("posture_export_disabled"))?;
        r.collector.set_proc_net_dir(dir);
        Ok(())
    }

    /// `(writes_ok, writes_failed)` for `[posture_export]`.
    pub fn posture_export_counts(&self) -> (u64, u64) {
        self.posture_export.as_ref().map_or((0, 0), |r| (r.writes_ok, r.writes_failed))
    }

    /// Enable the opt-in `[proc_watch]` fileless / `ld.so.preload` / module monitor before the first turn.
    pub fn with_proc_watch(
        mut self,
        cfg: Option<crate::proc_watch::ProcWatchSectionConfig>,
    ) -> Result<Self, AgentError> {
        if let Some(section) = cfg.filter(crate::proc_watch::ProcWatchSectionConfig::active) {
            let runtime_cfg = section.validate()?;
            self.proc_watch = Some(ProcWatchRunner {
                collector: crate::proc_watch::ProcWatchCollector::new(runtime_cfg),
                interval_ms: section.interval_ms,
                next_ms: i64::MIN,
            });
        }
        Ok(self)
    }

    /// Override `/proc` and `/etc/ld.so.preload` paths for `[proc_watch]` (hermetic tests).
    pub fn set_proc_watch_test_paths(
        &mut self,
        proc_root: PathBuf,
        ld_preload_path: PathBuf,
    ) -> Result<(), AgentError> {
        let r = self.proc_watch.as_mut().ok_or_else(|| reject("proc_watch_disabled"))?;
        r.collector.set_test_paths(proc_root, ld_preload_path);
        Ok(())
    }

    /// Cumulative alerts emitted by `[proc_watch]` (0 when disabled).
    pub fn proc_watch_alerts(&self) -> u64 {
        self.proc_watch.as_ref().map_or(0, |r| r.collector.alerts_emitted)
    }

    /// Enable the opt-in `[persistence_watch]` monitor before the first turn.
    pub fn with_persistence_watch(
        mut self,
        cfg: Option<crate::persistence_watch::PersistenceWatchSectionConfig>,
    ) -> Result<Self, AgentError> {
        if let Some(section) = cfg.filter(crate::persistence_watch::PersistenceWatchSectionConfig::active) {
            let runtime_cfg = section.validate()?;
            self.persistence_watch = Some(PersistenceWatchRunner {
                collector: crate::persistence_watch::PersistenceWatchCollector::new(runtime_cfg),
                interval_ms: section.interval_ms,
                next_ms: i64::MIN,
            });
        }
        Ok(self)
    }

    /// Override watched targets for `[persistence_watch]` (hermetic tests).
    pub fn set_persistence_watch_targets(
        &mut self,
        targets: Vec<crate::persistence_watch::PersistenceTarget>,
    ) -> Result<(), AgentError> {
        let r = self.persistence_watch.as_mut().ok_or_else(|| reject("persistence_watch_disabled"))?;
        r.collector.set_targets(targets);
        Ok(())
    }

    /// Cumulative persistence changes detected by `[persistence_watch]` (0 when disabled).
    pub fn persistence_watch_changes(&self) -> u64 {
        self.persistence_watch.as_ref().map_or(0, |r| r.collector.changes_detected)
    }

    fn serve_proc_watch(
        &mut self,
        now: i64,
        deadline: u64,
        cancel: &Cancellation,
        left: &mut Left,
        runs: &mut Vec<crate::spool::Run>,
        out: &mut Tick,
    ) {
        let Some(mut runner) = self.proc_watch.take() else { return };
        if !cancel.cancelled() && (now >= runner.next_ms || runner.collector.pending_count() > 0) {
            if left.records == 0 || left.bytes < MIN_SLICE_BYTES || (self.work_clock)() >= deadline {
                out.budget_exhausted = true;
            } else {
                let first = state::sequence(&self.spool_db, "uplink").ok();
                match self.spool() {
                    Ok(mut sink) => {
                        let work_clock = &self.work_clock;
                        let res = runner.collector.step_bounded(&mut sink, now, left.records, left.bytes, || {
                            cancel.cancelled() || work_clock() >= deadline
                        });
                        if let (Some(first), Ok(last)) = (first, state::sequence(&self.spool_db, "uplink"))
                            && last > first
                        {
                            let seq = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
                            runs.push(crate::spool::Run {
                                source: runner.collector.id().to_owned(),
                                from: seq(first) + 1,
                                to: seq(last),
                            });
                        }
                        left.records = left.records.saturating_sub(res.accepted);
                        left.bytes = left.bytes.saturating_sub(res.bytes);
                        out.records = out.records.saturating_add(res.accepted);
                        out.bytes = out.bytes.saturating_add(u64::try_from(res.bytes).unwrap_or(u64::MAX));
                        if res.accepted > 0 {
                            out.progress = true;
                        }
                        if let Some(e) = res.error {
                            tracing::warn!(code = e.code(), accepted = res.accepted, "proc_watch_step_deferred");
                            if res.more {
                                out.budget_exhausted = true;
                            }
                            if runner.collector.pending_count() == 0 {
                                runner.next_ms = now.saturating_add(runner.interval_ms);
                            }
                        } else if res.more {
                            out.budget_exhausted = true;
                        } else {
                            runner.next_ms = now.saturating_add(runner.interval_ms);
                        }
                    }
                    Err(e) => {
                        tracing::warn!(code = e.code(), "proc_watch_spool_deferred");
                    }
                }
            }
        }
        self.proc_watch = Some(runner);
    }

    fn serve_persistence_watch(
        &mut self,
        now: i64,
        deadline: u64,
        cancel: &Cancellation,
        left: &mut Left,
        runs: &mut Vec<crate::spool::Run>,
        out: &mut Tick,
    ) {
        let Some(mut runner) = self.persistence_watch.take() else { return };
        if !cancel.cancelled() && (now >= runner.next_ms || runner.collector.pending_count() > 0) {
            if left.records == 0 || left.bytes < MIN_SLICE_BYTES || (self.work_clock)() >= deadline {
                out.budget_exhausted = true;
            } else {
                let first = state::sequence(&self.spool_db, "uplink").ok();
                match self.spool() {
                    Ok(mut sink) => {
                        let work_clock = &self.work_clock;
                        let res = runner.collector.step_bounded(&mut sink, now, left.records, left.bytes, || {
                            cancel.cancelled() || work_clock() >= deadline
                        });
                        if let (Some(first), Ok(last)) = (first, state::sequence(&self.spool_db, "uplink"))
                            && last > first
                        {
                            let seq = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
                            runs.push(crate::spool::Run {
                                source: runner.collector.id().to_owned(),
                                from: seq(first) + 1,
                                to: seq(last),
                            });
                        }
                        left.records = left.records.saturating_sub(res.accepted);
                        left.bytes = left.bytes.saturating_sub(res.bytes);
                        out.records = out.records.saturating_add(res.accepted);
                        out.bytes = out.bytes.saturating_add(u64::try_from(res.bytes).unwrap_or(u64::MAX));
                        if res.accepted > 0 {
                            out.progress = true;
                        }
                        if let Some(e) = res.error {
                            tracing::warn!(code = e.code(), accepted = res.accepted, "persistence_watch_step_deferred");
                            if res.more {
                                out.budget_exhausted = true;
                            }
                            if runner.collector.pending_count() == 0 {
                                runner.next_ms = now.saturating_add(runner.interval_ms);
                            }
                        } else if res.more {
                            out.budget_exhausted = true;
                        } else {
                            runner.next_ms = now.saturating_add(runner.interval_ms);
                        }
                    }
                    Err(e) => {
                        tracing::warn!(code = e.code(), "persistence_watch_spool_deferred");
                    }
                }
            }
        }
        self.persistence_watch = Some(runner);
    }

    fn serve_arp_watch(
        &mut self,
        now: i64,
        deadline: u64,
        cancel: &Cancellation,
        left: &mut Left,
        runs: &mut Vec<crate::spool::Run>,
        out: &mut Tick,
    ) {
        let Some(mut runner) = self.arp_watch.take() else { return };
        if !cancel.cancelled() && (now >= runner.next_ms || runner.collector.pending_count() > 0) {
            if left.records == 0 || left.bytes < MIN_SLICE_BYTES || (self.work_clock)() >= deadline {
                out.budget_exhausted = true;
            } else {
                let first = state::sequence(&self.spool_db, "uplink").ok();
                match self.spool() {
                    Ok(mut sink) => {
                        let work_clock = &self.work_clock;
                        let res = runner.collector.step_bounded(&mut sink, now, left.records, left.bytes, || {
                            cancel.cancelled() || work_clock() >= deadline
                        });
                        // Always record spool ordering runs and turn budget accounting for any
                        // committed prefix, even when a later chunk encounters a sink/IO error.
                        if let (Some(first), Ok(last)) = (first, state::sequence(&self.spool_db, "uplink"))
                            && last > first
                        {
                            let seq = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
                            runs.push(crate::spool::Run {
                                source: runner.collector.id().to_owned(),
                                from: seq(first) + 1,
                                to: seq(last),
                            });
                        }
                        left.records = left.records.saturating_sub(res.accepted);
                        left.bytes = left.bytes.saturating_sub(res.bytes);
                        out.records = out.records.saturating_add(res.accepted);
                        out.bytes = out.bytes.saturating_add(u64::try_from(res.bytes).unwrap_or(u64::MAX));
                        if res.accepted > 0 {
                            out.progress = true;
                        }
                        if let Some(e) = res.error {
                            tracing::warn!(code = e.code(), accepted = res.accepted, "arp_watch_step_deferred");
                            if res.more {
                                out.budget_exhausted = true;
                            }
                            if runner.collector.pending_count() == 0 {
                                runner.next_ms = now.saturating_add(runner.interval_ms);
                            }
                        } else if res.more {
                            out.budget_exhausted = true;
                        } else {
                            runner.next_ms = now.saturating_add(runner.interval_ms);
                        }
                    }
                    Err(e) => {
                        tracing::warn!(code = e.code(), "arp_watch_spool_deferred");
                    }
                }
            }
        }
        self.arp_watch = Some(runner);
    }

    fn serve_posture_export(&mut self, now: i64, deadline: u64, cancel: &Cancellation) {
        let Some(mut runner) = self.posture_export.take() else { return };
        if !cancel.cancelled() && now >= runner.next_ms && (self.work_clock)() < deadline {
            let now_secs = now / 1_000;
            let write_res = runner
                .collector
                .export_posture_snapshot(&runner.cfg.host_id, now_secs, runner.cfg.ttl_secs)
                .and_then(|doc| {
                    let bytes = spud_proto::canonical::to_vec(&doc);
                    spud_store::fs::write_private_file_atomic(&runner.cfg.output_path, &bytes).map_err(AgentError::from)
                });
            match write_res {
                Ok(()) => runner.writes_ok = runner.writes_ok.saturating_add(1),
                Err(e) => {
                    runner.writes_failed = runner.writes_failed.saturating_add(1);
                    tracing::warn!(code = e.code(), "posture_export_write_failed");
                }
            }
            let step_ms = i64::try_from(runner.cfg.interval_secs.saturating_mul(1_000)).unwrap_or(i64::MAX);
            runner.next_ms = now.saturating_add(step_ms);
        }
        self.posture_export = Some(runner);
    }
    /// Override `/proc/net` source directory for a configured `net_conn` source (hermetic tests).
    pub fn set_net_conn_proc_dir(&mut self, id: &str, dir: PathBuf) -> Result<(), AgentError> {
        let c = self.net_conns.get_mut(id).ok_or_else(|| reject("net_conn_missing"))?;
        c.set_proc_net_dir(dir);
        Ok(())
    }
    /// Override the `/proc` root a `net_conn` source reads socket owners from (hermetic tests).
    pub fn set_net_conn_proc_root(&mut self, id: &str, dir: PathBuf) -> Result<(), AgentError> {
        let c = self.net_conns.get_mut(id).ok_or_else(|| reject("net_conn_missing"))?;
        c.set_proc_root(dir);
        Ok(())
    }
    pub fn state_dir(&self) -> &Path {
        &self.config.state_dir
    }
    pub fn db(&self) -> &Db {
        &self.db
    }
    pub fn tick_ms(&self) -> i64 {
        self.config.tick_ms
    }
    /// The configured sources, in the configuration's order (that of [`Tick::sources`]).
    pub(crate) fn source_ids(&self) -> impl Iterator<Item = &str> {
        self.config.sources.iter().map(|s| s.id.as_str())
    }
    /// Read the kernel's boot id and boot time from these files instead of
    /// [`KERNEL_BOOT_ID`] and [`KERNEL_STAT`] (tests). Sources already started keep
    /// what they read.
    pub fn set_boot_files(&mut self, boot_id: PathBuf, stat: PathBuf) {
        self.boot_files = (boot_id, stat);
    }
    /// The boot label of an audit source: the fixed one, or the kernel's boot id with
    /// the boot time (`boot_id = "auto"`), read once per source and process.
    fn boot_of(&mut self, s: &SourceConfig) -> Result<(String, Option<i64>), AgentError> {
        if !s.boot_auto() {
            return Ok((s.boot_id.clone(), None));
        }
        if let Some((id, at)) = self.boots.get(&s.id) {
            return Ok((id.clone(), Some(*at)));
        }
        let (id, at) = kernel_boot(&self.boot_files.0, &self.boot_files.1)?;
        self.boots.insert(s.id.clone(), (id.clone(), at));
        Ok((id, Some(at)))
    }
    /// Replace the monotonic millisecond clock used for the per-turn wall
    /// budget (tests; the default is `Instant`-based).
    pub fn set_work_clock(&mut self, clock: Box<dyn Fn() -> u64 + Send>) {
        self.work_clock = clock;
    }
    /// Replace the reader of the sensor's own memory and processor use for its health
    /// records (the default reads `/proc`). `None` reads nothing, so the records carry neither
    /// `rss_bytes` nor `cpu_millicores`: for a fixture whose records must be the same bytes
    /// on every run.
    pub fn set_self_load(&mut self, sampler: Option<crate::self_load::LoadSampler>) {
        match self.load.get_mut() {
            Ok(slot) => *slot = sampler,
            Err(poisoned) => *poisoned.into_inner() = sampler,
        }
    }
    /// Set the monotonic recorder clock before the first turn of a fixture or replay.
    pub fn set_recording_clock(&mut self, clock: Box<dyn Fn() -> std::time::Duration + Send>) {
        self.recording_clock = clock;
    }
    /// Scheduling tolerance: a turn timer firing a few milliseconds early
    /// must not cost a whole turn (at most a tenth of the period).
    fn slack(&self) -> i64 {
        self.config.tick_ms / 10
    }
    pub fn tick(&mut self, now: i64, cancel: &Cancellation) -> Result<Tick, AgentError> {
        if cancel.cancelled() {
            return Ok(Tick { cancelled: true, ..Default::default() });
        }
        if now < 0 || self.last_tick.is_some_and(|t| now < t) {
            return Err(reject("clock_reversed"));
        }
        if self.last_tick.is_some_and(|t| now.saturating_sub(t) < self.config.tick_ms - self.slack()) {
            return Ok(Tick::default());
        }
        if let Some(bb) = self.blackbox.as_mut() {
            bb.sample_proof_clock(now);
        }
        let recording_turn_start = (self.recording_clock)();
        // Running time: the time since the last turn, at most a minute (a stopped or
        // suspended agent is not running). It retires quiet latched conditions.
        if let Some(t) = self.last_tick {
            let step = now.saturating_sub(t).clamp(0, state::MAX_RUN_STEP_MS);
            self.unsaved_run_ms = self.unsaved_run_ms.saturating_add(u64::try_from(step).unwrap_or(0));
        }
        self.last_tick = Some(now);
        self.unsaved_ticks = self.unsaved_ticks.saturating_add(1);
        self.serve_canary(now);
        let mut out = Tick::default();
        // Where this turn begins in the order of faults and evidence (`state::ORDER`): a saved
        // turn is evidence for the faults latched before it began ([`crate::recovery`]).
        let turn_ord = state::order_now(&self.db)?;
        let mut audit_budget = crate::audit_groups::MAX_TURN_SUMMARIES;
        let active_audit = self.config.sources.iter().filter(|s| s.kind == Kind::Audit).map(|s| s.id.clone()).collect();
        let retirement = {
            let sink = self.spool()?;
            crate::audit_groups::AuditGroups::retire(&self.db, &sink, &active_audit, now)
        };
        match retirement {
            Ok(n) => {
                out.progress = n > 0;
                audit_budget = audit_budget.saturating_sub(n);
            }
            Err(_) => {
                // Retirement can have committed a bounded prefix before refusal.
                // Its exact remaining count is unknown, so defer audit collection.
                audit_budget = 0;
                out.incomplete = true;
                state::bump(&self.db, "audit_retirement_failures", 1)?;
                let known: bool = self.db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM latches WHERE name='audit_retirement_incomplete')",
                    [],
                    |r| r.get(0),
                )?;
                state::latch(&self.db, "audit_retirement_incomplete", now)?;
                if !known {
                    state::bump(&self.db, "fault_transitions", 1)?;
                }
            }
        }
        // Every due source, in durable least-recently-served order (a turn
        // counter, not a process-local index or wall-clock ordering).
        let mut due_sources: Vec<(i64, Work)> = Vec::new();
        for s in &self.config.sources {
            let (due, backoff, old, turn): (i64, i64, String, i64) = self.db.query_row(
                "SELECT s.next_ms,s.backoff_ms,s.status,f.turn FROM endpoint_sources s JOIN endpoint_source_fair f ON f.source=s.id WHERE s.id=?1",
                [&s.id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;
            if turn < 0 {
                return Err(reject("supervisor_state"));
            }
            let recorder_due = s.records_connections()
                && self.net_conns.get(&s.id).is_some_and(|collector| collector.recording_due((self.recording_clock)()));
            if !recorder_due && now.saturating_add(self.slack()) < due {
                continue;
            }
            if s.kind == Kind::Audit {
                if audit_budget < 2 {
                    continue;
                }
                // Global retirement has a strict16-group turn budget. Do not
                // evade it by flushing more expired groups during this poll.
                let pending: bool = self.db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM endpoint_audit WHERE source=?1 AND (first_ms>?2 OR first_ms<=?3))",
                    params![s.id, now, now.saturating_sub(2000)],
                    |r| r.get(0),
                )?;
                if pending {
                    continue;
                }
            }
            let work = Work {
                source: s.clone(),
                backoff,
                recorder_due,
                old,
                served: false,
                progress: false,
                more: false,
                error: None,
                detail: None,
                records: 0,
                bytes: 0,
                lost: None,
                missing: false,
            };
            due_sources.push((turn, work));
        }
        // Loss-sensitive sources first, then the repeatable ones; within each, least
        // recently served first (see `Supervisor::tick`).
        due_sources.sort_by(|a, b| {
            (!loss_sensitive(&a.1.source.kind), a.0, &a.1.source.id).cmp(&(
                !loss_sensitive(&b.1.source.kind),
                b.0,
                &b.1.source.id,
            ))
        });
        let mut work: Vec<Work> = due_sources.into_iter().map(|(_, w)| w).collect();
        let deadline = (self.work_clock)().saturating_add(self.config.turn.wall_ms);
        let mut turn_left = Left { records: self.config.turn.records, bytes: self.config.turn.bytes };
        if let Some(projection) = &mut self.box_exec {
            projection.turn = Default::default();
        }
        // The legacy grouped-audit collector keeps its one-poll-per-turn
        // summary budget: at most one such source is served per turn.
        let mut audit_served = false;
        // What each slice admitted (spool sequences), so the turn's records leave in the
        // order they happened (`spool::order_turn`, with the turn's bookkeeping).
        let mut runs: Vec<crate::spool::Run> = Vec::new();
        let owed = std::mem::take(&mut self.deferred);
        'phases: {
            // 1. The first slice of every loss-sensitive source. The wall time never
            //    stops one; the records and bytes of the turn do, except for a source
            //    not served in the last turn, which is served now whatever is left.
            for w in work.iter_mut().filter(|w| loss_sensitive(&w.source.kind)) {
                if cancel.cancelled() {
                    break 'phases;
                }
                let owed = owed.contains(&w.source.id);
                if !owed && (turn_left.records == 0 || turn_left.bytes < MIN_SLICE_BYTES) {
                    out.budget_exhausted = true;
                    continue;
                }
                if w.source.kind == Kind::Audit {
                    if audit_served {
                        continue;
                    }
                    audit_served = true;
                }
                self.serve(w, 0, now, audit_budget, &mut turn_left, &mut runs, &mut out)?;
            }
            // 1b. Opt-in ARP MAC-flip monitor, after loss-sensitive first slices so ARP bursts
            //     cannot starve security logs, and charged to this turn's record/byte/wall budget.
            self.serve_arp_watch(now, deadline, cancel, &mut turn_left, &mut runs, &mut out);
            if cancel.cancelled() {
                break 'phases;
            }
            // 1c. Opt-in Linux fileless execution & persistence monitors, also turn-budgeted.
            self.serve_proc_watch(now, deadline, cancel, &mut turn_left, &mut runs, &mut out);
            if cancel.cancelled() {
                break 'phases;
            }
            self.serve_persistence_watch(now, deadline, cancel, &mut turn_left, &mut runs, &mut out);
            if cancel.cancelled() {
                break 'phases;
            }
            // 2. Catch-up slices, round-robin, for the streaming sources that stopped on
            //    their slice budget with more waiting, while the turn's records, bytes
            //    and wall time last.
            'rounds: for round in 1..MAX_ROUNDS {
                let mut ran = false;
                for w in work.iter_mut().filter(|w| w.more) {
                    if cancel.cancelled() {
                        break 'phases;
                    }
                    if turn_left.records == 0 || turn_left.bytes < MIN_SLICE_BYTES || (self.work_clock)() >= deadline {
                        out.budget_exhausted = true;
                        break 'rounds;
                    }
                    ran = true;
                    self.serve(w, round, now, audit_budget, &mut turn_left, &mut runs, &mut out)?;
                }
                if !ran {
                    break;
                }
            }
            // 3. The repeatable work (file content hashes, scans, inventory), each step
            //    bounded by its own limits, started while the turn's wall time lasts; a
            //    source not served in the last turn is started now whatever is left.
            //    Box-delivered socket recorders share one overdue slice instead.
            let mut overdue_recorder = None;
            for (index, w) in work.iter_mut().enumerate().filter(|(_, w)| !loss_sensitive(&w.source.kind)) {
                if cancel.cancelled() {
                    break 'phases;
                }
                let recorder = w.source.records_connections();
                if (recorder || !owed.contains(&w.source.id)) && (self.work_clock)() >= deadline {
                    out.budget_exhausted = true;
                    // At most one recorder over the wall target, after ordinary
                    // collection. The existing least-recently-served order rotates it.
                    if w.recorder_due && overdue_recorder.is_none() {
                        overdue_recorder = Some(index);
                    }
                    continue;
                }
                self.serve(w, 0, now, audit_budget, &mut turn_left, &mut runs, &mut out)?;
            }
            if let Some(index) = overdue_recorder
                && !cancel.cancelled()
            {
                let w = work.get_mut(index).ok_or_else(|| reject("recorder_work_index"))?;
                self.serve(w, 0, now, audit_budget, &mut turn_left, &mut runs, &mut out)?;
            }
            // 3b. Opt-in listener posture snapshot export (repeatable snapshot work within wall budget).
            self.serve_posture_export(now, deadline, cancel);
        }
        // Due and not reached: owed a turn, served first and whatever is left next turn.
        self.deferred = work.iter().filter(|w| !w.served).map(|w| w.source.id.clone()).collect();
        let sources: Vec<SourceTurn> = self
            .config
            .sources
            .iter()
            .map(|s| match work.iter().find(|w| w.source.id == s.id) {
                Some(w) if !w.served => SourceTurn::Unreached,
                Some(w) if w.progress => SourceTurn::Progress,
                _ => SourceTurn::Quiet,
            })
            .collect();
        // Bookkeeping for the turn in one transaction: fairness order, status,
        // backoff and backlog. Served sources move behind unserved ones. A turn in which no
        // source was due writes nothing, unless the clock mark is due.
        let clock_due = now.saturating_sub(self.clock_saved_ms) >= CLOCK_SAVE_MS || now < self.clock_saved_ms;
        if work.is_empty() && runs.is_empty() && !out.budget_exhausted && !clock_due {
            if cancel.cancelled() {
                out.cancelled = true;
                return Ok(out);
            }
            self.finish_turn(now)?;
            (out.completed, out.sources) = (true, sources);
            return Ok(out);
        }
        let tx = self.db.immediate()?;
        tx.execute("UPDATE endpoint_schedule SET last_ms=?1 WHERE id=1", [now])?;
        state::bump(&tx, "supervisor_ticks", self.unsaved_ticks)?;
        // Records of different sources in the order they happened, not in a block per source.
        let moved = crate::spool::order_turn(&tx, &runs)?;
        state::bump(&tx, "turn_records_reordered", moved)?;
        let mut turn: i64 = tx.query_row("SELECT turn FROM endpoint_schedule WHERE id=1", [], |r| r.get(0))?;
        for w in &work {
            let s = &w.source;
            if !w.served {
                // Due but not reached: stays due (and first) for the next turn.
                out.behind += 1;
                state::bump(&tx, "turn_sources_deferred", 1)?;
                continue;
            }
            out.attempted += 1;
            turn = turn.checked_add(1).ok_or_else(|| reject("supervisor_turn_exhausted"))?;
            tx.execute("UPDATE endpoint_source_fair SET turn=?2 WHERE source=?1", params![s.id, turn])?;
            // Behind, and for how long over the lag bound (see `LAG_BYTES`).
            let behind = w.more && w.error.is_none();
            let (behind_bytes, age) = backlog(&tx, &mut self.marks, s, w.more, now)?;
            let over = behind && (behind_bytes.is_some_and(|b| b > LAG_BYTES) || age.is_some_and(|a| a > LAG_AGE_MS));
            let over_since: Option<i64> =
                tx.query_row("SELECT since_ms FROM endpoint_lag WHERE source=?1", [&s.id], |r| r.get(0)).optional()?;
            let over_since = match (over, over_since) {
                // A source failing for its own reason is not measured this turn.
                (_, kept) if w.error.is_some() => kept,
                (true, Some(t)) => Some(t),
                (true, None) => {
                    tx.execute("INSERT INTO endpoint_lag VALUES(?1,?2)", params![s.id, now])?;
                    tracing::info!(source = %s.id, bytes = behind_bytes.unwrap_or(0), age_s = age.unwrap_or(0) / 1000, "source_behind");
                    Some(now)
                }
                (false, Some(_)) => {
                    tx.execute("DELETE FROM endpoint_lag WHERE source=?1", [&s.id])?;
                    tracing::info!(source = %s.id, "source_caught_up");
                    None
                }
                (false, None) => None,
            };
            let lagging = over_since.is_some_and(|t| now.saturating_sub(t) >= LAG_HOLD_MS);
            // Failing: the source's own failure, lines lost in this turn, or lagging too
            // long. Behind is not failing, and neither is anything a reader of a live,
            // rotating log runs into (see `Supervisor::poll_statuses`).
            let (status, incomplete) = match (w.error, w.lost) {
                (Some(code), _) => (code, true),
                (None, Some(reason)) => (reason, true),
                (None, None) if lagging => ("source_lagging", true),
                (None, None) => ("ok", false),
            };
            out.progress |= w.progress;
            out.incomplete |= incomplete;
            if incomplete {
                state::bump(&tx, "source_failures", 1)?;
                state::latch(&tx, "source_incomplete", now)?;
            }
            if status == "spool_full" {
                // Backpressure, not loss: cursors did not advance. Counted so
                // health can report a full spool honestly.
                state::bump(&tx, "spool_full_refusals", 1)?;
            }
            if behind {
                out.behind += 1;
                state::bump(&tx, "turn_sources_behind", 1)?;
            }
            let census_open = self.inventories.get(&s.id).is_some_and(|r| r.active());
            let wait = if census_open || behind {
                // A census in progress, or a source behind (lagging too), is serviced
                // every turn, bounded per turn.
                self.config.tick_ms
            } else if w.progress || w.missing || (w.source.kind == Kind::NetConn && w.source.detect) {
                // A file missing for a moment (a rotation) or active `/proc/net` detector is polled again soon.
                s.interval_ms
            } else {
                let idle = if s.kind == Kind::NetConn { s.idle_look_limit(self.config.tick_ms) } else { 60_000 };
                w.backoff.saturating_mul(2).clamp(s.interval_ms, idle.max(s.interval_ms))
            };
            let wait = if s.records_connections() {
                self.net_conns.get(&s.id).map_or(wait, |collector| collector.recording_wait(recording_turn_start, wait))
            } else {
                wait
            };
            tx.execute(
                "UPDATE endpoint_sources SET next_ms=?2,backoff_ms=?3,status=?4,progress=progress+?5 WHERE id=?1",
                params![s.id, now.saturating_add(wait), wait, status, i64::from(w.progress)],
            )?;
            if w.old != status {
                state::bump(&tx, "fault_transitions", 1)?;
                // Say it where an operator looks first. Without this line the only record of
                // why a source stopped is a status code inside the state database. The status
                // is one of the agent's own fixed codes, never content.
                if status == "ok" {
                    tracing::info!(source = %s.id, "source_recovered");
                } else if let Some(detail) = &w.detail {
                    // `detail` is the scrubbed tail of the journal tool's own standard error:
                    // printable ASCII, at most 240 bytes, untrusted text shown and never parsed.
                    tracing::error!(source = %s.id, status, detail = %detail, "source_failed");
                } else {
                    tracing::error!(source = %s.id, status, "source_failed");
                }
            }
            // The last words stay with the source for the rich health record for as long as
            // it keeps failing, and go when it is healthy again. A failure with no words
            // keeps the earlier ones only if the status has not changed.
            match (&w.detail, status) {
                (_, "ok") => {
                    tx.execute("DELETE FROM endpoint_source_detail WHERE source=?1", [&s.id])?;
                }
                (Some(detail), _) => {
                    tx.execute(
                        "INSERT INTO endpoint_source_detail VALUES(?1,?2,?3) ON CONFLICT(source) DO UPDATE SET detail=excluded.detail,updated_ms=excluded.updated_ms",
                        params![s.id, detail, now],
                    )?;
                }
                (None, _) if w.old != status => {
                    tx.execute("DELETE FROM endpoint_source_detail WHERE source=?1", [&s.id])?;
                }
                (None, _) => {}
            }
            // Behind means stopped on its budget with more waiting; the bytes and age are
            // kept for every served file source, behind or not.
            tx.execute(
                "INSERT INTO endpoint_backlog VALUES(?1,?2,?3,?4,?5) ON CONFLICT(source) DO UPDATE SET behind=excluded.behind,bytes=excluded.bytes,oldest_age_ms=excluded.oldest_age_ms,updated_ms=excluded.updated_ms",
                params![s.id, i64::from(behind), behind_bytes, age, now],
            )?;
        }
        if out.budget_exhausted {
            state::bump(&tx, "turn_budget_exhausted", 1)?;
        }
        tx.execute("UPDATE endpoint_schedule SET turn=?1 WHERE id=1", [turn])?;
        state::note_evidence(&tx, "evidence_turn", turn_ord)?;
        state::add_run_time(&tx, self.unsaved_run_ms)?;
        let retired = state::retire_quiet_latches(&tx, now)?;
        tx.commit()?;
        self.unsaved_ticks = 0;
        self.unsaved_run_ms = 0;
        self.clock_saved_ms = now;
        for code in &retired {
            // One of the agent's own fixed condition codes, never content.
            tracing::info!(code = %code, "fault_retired");
        }
        if let Some(projection) = &mut self.box_exec {
            let bb = self.blackbox.as_mut().ok_or_else(|| reject("blackbox_state"))?;
            projection.stage_starts(bb);
        }
        if cancel.cancelled() {
            out.cancelled = true;
            return Ok(out);
        }
        self.finish_turn(now)?;
        (out.completed, out.sources) = (true, sources);
        Ok(out)
    }
    /// One collection slice of `w` (round 0: its first slice of `max_records`; later
    /// rounds: a catch-up slice of `slice_records`), charged to what is `left` of the
    /// turn. A slice owed past the turn's records or bytes reads within its own
    /// slice limits.
    #[allow(clippy::too_many_arguments)]
    fn serve(
        &mut self,
        w: &mut Work,
        round: usize,
        now: i64,
        audit_budget: usize,
        left: &mut Left,
        runs: &mut Vec<crate::spool::Run>,
        out: &mut Tick,
    ) -> Result<(), AgentError> {
        w.served = true;
        w.more = false;
        out.slices += 1;
        let began = (self.work_clock)();
        let cap = if round == 0 { self.config.max_records } else { self.config.turn.slice_records };
        let records = if left.records == 0 { cap } else { left.records };
        let bytes = if left.bytes < MIN_SLICE_BYTES { self.config.max_bytes } else { left.bytes };
        let first = state::sequence(&self.spool_db, "uplink")?;
        let slice = self.collect(&w.source, now, audit_budget, cap, records, bytes);
        let last = state::sequence(&self.spool_db, "uplink")?;
        if last > first {
            let seq = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
            runs.push(crate::spool::Run { source: w.source.id.clone(), from: seq(first) + 1, to: seq(last) });
        }
        tracing::debug!(
            source = %w.source.id,
            round,
            records = slice.as_ref().map_or(0, |r| r.records),
            bytes = slice.as_ref().map_or(0, |r| r.bytes),
            more = slice.as_ref().is_ok_and(|r| r.more),
            ms = (self.work_clock)().saturating_sub(began),
            "collect_slice"
        );
        match slice {
            Ok(r) => {
                w.progress |= r.progress;
                w.lost = w.lost.or(r.lost);
                w.missing = r.missing;
                w.more = r.more && streaming(&w.source.kind);
                w.records = w.records.saturating_add(r.records);
                w.bytes = w.bytes.saturating_add(r.bytes);
                left.records = left.records.saturating_sub(r.records);
                left.bytes = left.bytes.saturating_sub(usize::try_from(r.bytes).unwrap_or(usize::MAX));
                out.records = out.records.saturating_add(r.records);
                out.bytes = out.bytes.saturating_add(r.bytes);
            }
            // Collectors map a refused admission to their own codes; name
            // backpressure explicitly when the data lane is at capacity.
            // The file watch cannot vouch for its database connection any more (a rollback of
            // its own failed): the service ends with this error; a start reads its state fresh.
            Err(e) if e.code() == crate::fim_watch::DB_STATE_UNCERTAIN => return Err(e),
            Err(_) if self.data_lane_full()? => w.error = Some("spool_full"),
            Err(e) => {
                w.error = Some(e.code());
                if w.source.kind == Kind::NativeJournal {
                    w.detail = self.readers.get_mut(&w.source.id).and_then(|r| r.last_words());
                }
            }
        }
        Ok(())
    }
    /// True when one more admission batch (up to 64 events, the spool's
    /// per-transaction cap) or one maximum-size data event would not fit the
    /// spool's data lane (the control reserve stays for health and gaps).
    fn data_lane_full(&self) -> Result<bool, AgentError> {
        let (bytes, count): (i64, i64) =
            self.db
                .query_row("SELECT coalesce(sum(bytes),0),count(*) FROM spool", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let percent = 100 - u64::from(self.limits.control_reserve_percent);
        Ok(count as u64 + 64 > self.limits.records * percent / 100
            || (bytes as u64).saturating_add(crate::event::MAX_EVENT_BYTES as u64) > self.limits.bytes * percent / 100)
    }
    /// One bounded collection slice of at most `cap` records (lines; a
    /// journal batch keeps its fixed 64-entry cap). `records` and `bytes` are
    /// what is left of the turn budget (`bytes >= MIN_SLICE_BYTES`,
    /// `records >= 1`); the slice never exceeds either.
    fn collect(
        &mut self,
        s: &SourceConfig,
        now: i64,
        audit_budget: usize,
        cap: usize,
        records: usize,
        bytes: usize,
    ) -> Result<Slice, AgentError> {
        let one = |progress: bool| Slice { progress, records: 1, bytes: 0, more: false, lost: None, missing: false };
        if let Some(f) = self.failed.get(&s.id).copied() {
            // A source that could not start: try again where that can help, otherwise
            // report the same code (cheap, and keeps its status and backoff current).
            let Some(rebuild) = self.rebuild.as_mut().filter(|_| f.retry) else {
                return Err(reject(f.code));
            };
            match rebuild(&self.config, s) {
                Ok(crate::collectors::Built::Reader(r)) if s.kind == Kind::NativeJournal => {
                    self.readers.insert(s.id.clone(), r);
                }
                Ok(crate::collectors::Built::Pack(p)) if s.kind == Kind::FimExtended => {
                    self.packs.insert(s.id.clone(), (*p).with_detect(s.detect));
                }
                Ok(crate::collectors::Built::Nothing) if !matches!(s.kind, Kind::NativeJournal | Kind::FimExtended) => {
                }
                Ok(_) => return Err(reject("source_rebuild_mismatch")),
                Err(again) => {
                    self.failed.insert(s.id.clone(), again);
                    return Err(reject(again.code));
                }
            }
            self.failed.remove(&s.id);
            tracing::info!(source = %s.id, "source_started");
        }
        // An audit source reads the kernel's boot id when it starts (`boot_id = "auto"`);
        // if it cannot, this source fails with that code and is tried again later.
        let boot = if matches!(s.kind, Kind::Audit | Kind::AuditExec) { self.boot_of(s)? } else { Default::default() };
        let device = spud_wire::ids::DeviceId::parse(&self.config.device).map_err(|_| reject("supervisor_config"))?;
        let policy =
            spud_proto::Sha256Hex::parse(&self.config.policy_digest).map_err(|_| reject("supervisor_config"))?;
        let mut spool = crate::spool::SpoolSink::with_box_spool(
            &self.spool_db,
            device,
            self.config.epoch,
            policy,
            self.limits,
            self.box_spool.clone(),
        )?;
        spool.configure_compare(s, &self.config.keep_local);
        let mut routing;
        let legacy = self.config.keep_local.iter().any(|r| r.compare_collector.is_none());
        let sink: &mut dyn EventSink = if s.delivery == DeliveryMode::Stream && !legacy {
            &mut spool
        } else {
            routing = RoutingSink {
                spool: &mut spool,
                blackbox: self.blackbox.as_deref_mut(),
                mode: s.delivery,
                now_ms: now,
                keep_local: if legacy { &self.config.keep_local } else { &[] },
            };
            &mut routing
        };
        if s.kind == Kind::NativeJournal {
            let cursor: Option<String> = self
                .db
                .query_row("SELECT cursor FROM journal_state WHERE stream=?1", [&s.id], |r| r.get(0))
                .optional()?;
            let max_items = crate::journal_helper::MAX_BATCH_EVENTS.min(records);
            let batch = self.readers.get_mut(&s.id).ok_or_else(|| reject("native_adapter_missing"))?.read_batch(
                cursor.as_deref(),
                self.config.max_bytes.min(65536).min(bytes),
                max_items,
            )?;
            let items = batch.items.len();
            let read: u64 = batch
                .items
                .iter()
                .map(|i| match i {
                    crate::journal::NativeItem::Event(b) | crate::journal::NativeItem::Skip(b) => b.len() as u64,
                })
                .sum();
            let progress = native(&self.db, sink, s, batch, now)?;
            // A full batch that moved the cursor suggests more is waiting.
            return Ok(Slice {
                progress,
                records: items,
                bytes: read,
                more: progress && items >= max_items,
                lost: None,
                missing: false,
            });
        }
        if s.kind.inventory_ecosystem().is_some() {
            let runner = self.inventories.get_mut(&s.id).ok_or_else(|| reject("inventory_missing"))?;
            return Ok(one(runner.step(&self.db, sink, now)? != crate::inventory_source::Step::NotDue));
        }
        if s.kind == Kind::FimExtended {
            let pack = self.packs.get_mut(&s.id).ok_or_else(|| reject("fim_pack_missing"))?;
            pack.step(&self.db, sink, now)?;
            // Realtime collection must stay serviced at the base interval (the
            // debounce window is one second), so an active pack is never "idle".
            return Ok(one(true));
        }
        if s.kind == Kind::NetConn {
            let collector = self.net_conns.get_mut(&s.id).ok_or_else(|| reject("net_conn_missing"))?;
            // H4: the turn's record and byte allowances hold here too.
            let step =
                collector.step_with_clock(sink, now, records.min(cap.max(1)), bytes as u64, &self.recording_clock)?;
            return Ok(Slice {
                progress: step.admitted > 0,
                records: step.admitted,
                bytes: step.bytes,
                more: step.more,
                lost: None,
                missing: false,
            });
        }
        let path = s.path.as_ref().ok_or_else(|| reject("source_path_required"))?;
        if s.kind == Kind::Fim {
            // A file changed (or replaced) while it is read is read again at once; only
            // one that keeps changing, or is not there, is a failure.
            let mut attempt = 0;
            let snapshot = loop {
                attempt += 1;
                let taken = if s.hash_content {
                    crate::fim::snapshot(path, self.config.max_bytes as u64)
                } else {
                    crate::fim::metadata_snapshot(path)
                };
                match taken {
                    Err(e)
                        if attempt < FIM_ATTEMPTS
                            && matches!(e.code(), "fim_source_changed" | "fim_source_unavailable") =>
                    {
                        state::bump(&self.db, "fim_read_again", 1)?;
                        if e.code() == "fim_source_unavailable" {
                            // Between an unlink and the new file: give the writer a moment.
                            std::thread::sleep(std::time::Duration::from_millis(2));
                        }
                    }
                    taken => break taken?,
                }
            };
            if snapshot.stat.uid != s.expected_uid || snapshot.stat.nlink != 1 {
                return Err(reject("fim_identity"));
            }
            let root = s.root.as_ref().ok_or_else(|| reject("fim_root_required"))?;
            self.db.execute(
                "INSERT OR IGNORE INTO fim_roots(root_id,path,established_ms) VALUES(?1,?2,?3)",
                params![s.root_id, root.to_str().ok_or_else(|| reject("fim_path"))?, now],
            )?;
            let old: String =
                self.db.query_row("SELECT path FROM fim_roots WHERE root_id=?1", [&s.root_id], |r| r.get(0))?;
            if old != root.to_string_lossy() {
                return Err(reject("fim_root_identity_conflict"));
            }
            let changed = crate::fim_store::observe_scoped(&self.db, sink, &s.id, Some(&s.root_id), &snapshot, now)?;
            self.db.execute("UPDATE fim_roots SET last_scan_ms=?2 WHERE root_id=?1", params![s.root_id, now])?;
            return Ok(one(changed));
        }
        if let Some(manager) = s.kind.package_manager() {
            // A package log that is not there (another distribution's, or not written yet
            // since a rotation) is absent: nothing to read, not a fault. Its cursor stays, so
            // a file that comes back is read on (a followed rotation) or from its start.
            if std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
                self.missing.remove(&s.id);
                state::bump(&self.db, "package_log_absent_polls", 1)?;
                self.package_state(s, manager, "absent", "unverified", now)?;
                return Ok(Slice { progress: false, records: 0, bytes: 0, more: false, lost: None, missing: false });
            }
        }
        let mut src = tail::TailSource::new(&s.id, path, s.expected_uid)?;
        if s.kind == Kind::AuditExec && s.expected_uid == 0 {
            // A root-owned audit log: held in root custody, so its groups can carry
            // `native_origin_verified` (the file must also not be group-writable; its
            // directories decide whether the flag is set). Other kinds keep their checks.
            src = src.with_root_custody()?;
        }
        let mut exec = None;
        let mut cap = cap;
        if s.kind == Kind::AuditExec {
            // Taken out first: if anything below fails, the state is read again.
            let kept = self.consumers.remove(&s.id).filter(|c| {
                c.reusable(&s.id, &boot.0, s.argv_mode, s.detect, s.coalesce_seconds)
                    && c.secret_matches(s.secret_watch.as_ref())
            });
            exec = Some(match kept {
                Some(mut c) => {
                    c.begin(&self.db, now)?;
                    c
                }
                None => load_exec(&self.db, s, &boot, now, self.canary_config.as_ref())?,
            });
            // A consumer loaded with a held cursor starts by reading a window already
            // read once: give it a catch-up slice, so that a group spread over more
            // lines than a first slice holds can still be read to its end.
            if exec.as_ref().is_some_and(crate::audit_exec::AuditExecConsumer::holding) {
                cap = cap.max(self.config.turn.slice_records);
            }
        }
        let mut other = line_consumer(&self.db, s, &boot, audit_budget)?;
        let before = tail::health(&self.db, &s.id)?.offset;
        // Only a `tail` or package log source starts at the end of its file; the audit and
        // journal import kinds keep reading a new file from its beginning. A package log that
        // was absent when its source started is read from its beginning when it appears:
        // its first lines are the first package run, after the source began.
        let was_absent = s.kind.package_manager().is_some()
            && self
                .db
                .query_row("SELECT state='absent' FROM package_log_state WHERE source=?1", [&s.id], |r| {
                    r.get::<_, bool>(0)
                })
                .optional()?
                .unwrap_or(false);
        let at_end = matches!(s.kind, Kind::Tail | Kind::DpkgLog | Kind::PacmanLog) && !s.from_start && !was_absent;
        let start = if at_end { tail::StartAt::End } else { tail::StartAt::Beginning };
        let mut result = Err(reject("source_poll_incomplete"));
        let mut lost = None;
        for attempt in 0..POLL_ATTEMPTS {
            let consumer: &mut dyn tail::LineConsumer = match exec.as_mut() {
                Some(e) => {
                    // Starts handled by the secret watcher are excluded at audit close.
                    if s.box_exec {
                        e.stage_box_exec(&self.box_exec.as_ref().ok_or_else(|| reject("blackbox_state"))?.turn);
                    }
                    e
                }
                None => &mut *other,
            };
            result = tail::poll_bounded_from(
                &mut self.db,
                &src,
                consumer,
                sink,
                now,
                // Assembly needs whole serials per poll; still bounded by bytes and by
                // the consumer's own per-turn event budget. Both stay inside the turn.
                if s.kind == Kind::AuditExec { cap.saturating_mul(8) } else { cap }.min(records).max(1),
                self.config.max_bytes.min(bytes).max(MIN_SLICE_BYTES),
                start,
            );
            let status = match &result {
                Ok(r) => {
                    lost = lost.or(r.lost);
                    POLL_STATUSES.iter().copied().find(|c| *c == r.status).unwrap_or("other")
                }
                Err(_) => "error",
            };
            *self.polls.entry(status).or_default() += 1;
            // The kept consumer does not fit the file any more (rotated, truncated,
            // rewritten): nothing was read. Or the file changed in what was read (most
            // often truncated by a copy-and-truncate rotation): nothing was committed and
            // the consumer holds what it read. Either way, load one from the state and
            // read again: the rotation is then followed, or the loss recorded.
            let again = match status {
                tail::RESUME_REFUSED => "tail_resume_refused",
                "source_changed_during_read" if attempt + 1 < POLL_ATTEMPTS => "tail_changed_during_read_again",
                _ => break,
            };
            state::bump(&self.db, again, 1)?;
            if s.kind == Kind::AuditExec {
                exec = Some(load_exec(&self.db, s, &boot, now, self.canary_config.as_ref())?);
                if exec.as_ref().is_some_and(crate::audit_exec::AuditExecConsumer::holding) {
                    cap = cap.max(self.config.turn.slice_records);
                }
            } else {
                other = line_consumer(&self.db, s, &boot, audit_budget)?;
            }
        }
        if s.box_exec
            && result.is_ok()
            && let Some(c) = exec.as_mut()
        {
            c.take_box_exec(&mut self.box_exec.as_mut().ok_or_else(|| reject("blackbox_state"))?.turn);
        }
        // Kept only when this collection committed what it read.
        if result.is_ok()
            && let Some(c) = exec.take().filter(crate::audit_exec::AuditExecConsumer::just_committed)
        {
            self.consumers.insert(s.id.clone(), c);
        }
        let result = result?;
        match result.status.as_str() {
            // A line the consumer refused is quarantined (metadata only, counted) and
            // the read went on past it: the source works.
            "ok" | "malformed_record" => {
                self.missing.remove(&s.id);
                if let Some(manager) = s.kind.package_manager() {
                    let worth = crate::package_log::origin(path, PACKAGE_LOG_OWNER).1;
                    self.package_state(s, manager, "reading", worth, now)?;
                }
            }
            tail::SOURCE_MISSING => {
                let since = *self.missing.entry(s.id.clone()).or_insert(now);
                state::bump(&self.db, "tail_path_missing", 1)?;
                if now.saturating_sub(since) > MISSING_GRACE_MS {
                    return Err(reject("source_unavailable"));
                }
                return Ok(Slice { progress: false, records: 0, bytes: 0, more: false, lost, missing: true });
            }
            status => {
                self.missing.remove(&s.id);
                // The poll's own code: why the source is failing.
                let code = POLL_STATUSES.iter().copied().find(|c| *c == status).unwrap_or("source_poll_incomplete");
                return Err(reject(code));
            }
        }
        let mut progress = result.health.offset != before || result.accepted > 0;
        if s.kind == Kind::AuditExec {
            // A held (still-assembling) group is work in flight, not an idle
            // source: poll again at the base interval, inside its 2 s timeout.
            let open: i64 =
                self.db.query_row("SELECT count(*) FROM endpoint_audit_exec WHERE source=?1", [&s.id], |r| r.get(0))?;
            progress |= open > 0;
        }
        Ok(Slice {
            progress,
            records: result.records_read,
            bytes: result.bytes_read,
            more: result.more,
            lost,
            missing: false,
        })
    }
    /// Save what a package log source found (`package_log_state`, read by the health
    /// record), when it changed.
    fn package_state(
        &mut self,
        s: &SourceConfig,
        manager: crate::package_log::Manager,
        found: &'static str,
        origin: &'static str,
        now: i64,
    ) -> Result<(), AgentError> {
        if self.package_states.get(&s.id) == Some(&(found, origin)) {
            return Ok(());
        }
        self.db.execute(
            "INSERT INTO package_log_state VALUES(?1,?2,?3,?4,?5) ON CONFLICT(source) DO UPDATE SET
             manager=excluded.manager,state=excluded.state,origin=excluded.origin,updated_ms=excluded.updated_ms",
            params![s.id, manager.as_str(), found, origin, now],
        )?;
        self.package_states.insert(s.id.clone(), (found, origin));
        Ok(())
    }
    /// Polls of tail-kind sources since this start, by the status each ended with
    /// (`error` for one that could not run at all, `other` for a status not in
    /// [`POLL_STATUSES`]). A collection polls more than once after `resume_refused` or
    /// `source_changed_during_read`. What each status is for the source:
    ///
    /// | status | what happened | the source is |
    /// |---|---|---|
    /// | `ok` | read to the end, to a last line still being written, or to its budget; a rotation followed; a rename or an append during the read proven harmless | normal (behind when it stopped on its budget with more waiting) |
    /// | `malformed_record` | a line the consumer refused was quarantined (metadata only) and the read went on | normal, counted |
    /// | `source_missing` | the file was renamed away and the new one not made yet | normal for [`MISSING_GRACE_MS`], then failing (`source_unavailable`) |
    /// | `resume_refused` | the consumer kept in memory no longer fits the file (rotated) | normal: polled again at once with one loaded from the state |
    /// | `source_changed_during_read` | the file was truncated or rewritten under the read | polled again at once (a copy-and-truncate rotation is then followed); failing if it keeps happening |
    /// | `source_unavailable` | the file cannot be opened, is not the expected owner's, or is writable by anyone | failing |
    /// | `quarantine_capacity`, `gap_record_capacity` | the source cannot get past a record | failing |
    /// | `oversized_line_stalled` | no longer produced: an over-long line is skipped, a `oversized_line_skipped` gap | — |
    /// | `admission_or_checkpoint_failed` | the spool refused the events | failing (`spool_full` when the spool is full) |
    ///
    /// A poll that recorded a gap (lines lost) makes the source failing for that turn,
    /// with the gap's reason as its status.
    pub fn poll_statuses(&self) -> &BTreeMap<&'static str, u64> {
        &self.polls
    }
    /// Since when each source has been over its lag bound (see [`LAG_BYTES`]).
    pub fn lag(&self) -> Result<BTreeMap<String, i64>, AgentError> {
        let mut st = self.db.prepare("SELECT source,since_ms FROM endpoint_lag ORDER BY source LIMIT 16")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
        let mut out = BTreeMap::new();
        for row in rows {
            let (id, since) = row?;
            out.insert(id, since);
        }
        Ok(out)
    }
    fn finish_turn(&mut self, now: i64) -> Result<(), AgentError> {
        let Some(bb) = self.blackbox.as_mut() else {
            return self.health(now).map(|_| ());
        };
        let device = spud_wire::ids::DeviceId::parse(&self.config.device).map_err(|_| reject("supervisor_config"))?;
        let policy =
            spud_proto::Sha256Hex::parse(&self.config.policy_digest).map_err(|_| reject("supervisor_config"))?;
        let spool = crate::spool::SpoolSink::with_box_spool(
            &self.spool_db,
            device,
            self.config.epoch,
            policy,
            self.limits,
            self.box_spool.clone(),
        )?;
        // B-4: what the latest session's manager said about box records.
        bb.set_peer(crate::blackbox::peer_supported(&self.spool_db)?);
        // D6: refuse unsigned requests, then check the manager's clear ticket.
        if let Err(e) = bb.refuse_local_clear() {
            tracing::warn!(code = e.code(), "blackbox_local_clear_error");
        }
        if let Err(e) = bb.accept_clear(&self.spool_db, &spool, &device, now) {
            tracing::warn!(code = e.code(), "blackbox_clear_error");
        }
        if let Err(e) = bb.accept_inbox(&self.spool_db, &spool, now) {
            tracing::warn!(code = e.code(), "blackbox_pull_inbox_error");
        }
        if let Err(e) = bb.step_pull(&self.spool_db, &spool, now) {
            tracing::warn!(code = e.code(), "blackbox_pull_step_error");
        }
        bb.observe_proof_losses();
        if let Err(error) = bb.tick(now) {
            bb.report_custody_health();
            return Err(error);
        }
        let critical = bb.report_critical(&spool, now);
        bb.report_custody_health();
        if let Err(e) = &critical {
            tracing::warn!(code = e.code(), "blackbox_report_error");
        }
        if let Some(accounting) = &mut self.box_exec {
            accounting.after_upkeep(&self.db, bb);
        }
        if bb.proof_enabled() {
            let drained = bb.proof_after_critical(matches!(critical, Ok(true)));
            let health_admitted = self.health(now)?;
            self.blackbox.as_mut().ok_or_else(|| reject("blackbox_state"))?.report_proof(
                &spool,
                now,
                drained && health_admitted,
            );
            return Ok(());
        }
        self.health(now).map(|_| ())
    }
    /// One reading of the sensor's own load: this process and the journal helper processes
    /// its readers run now. A poisoned lock (a panic while reading) gives no reading.
    fn self_load(&self) -> crate::self_load::SelfLoad {
        let helpers: Vec<u32> = self.readers.values().filter_map(|r| r.helper_pid()).collect();
        match self.load.lock() {
            Ok(mut sampler) => sampler.as_mut().map(|s| s.sample(&helpers)).unwrap_or_default(),
            Err(_) => crate::self_load::SelfLoad::default(),
        }
    }
    fn health(&self, now: i64) -> Result<bool, AgentError> {
        let fault: i64 = self.db.query_row("SELECT fault FROM endpoint_meta WHERE id=1", [], |r| r.get(0))?;
        let (hb, rich): (i64, i64) = self.db.query_row(
            "SELECT heartbeat_due_ms,rich_due_ms FROM endpoint_health_schedule WHERE id=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let faults = state::counter(&self.db, "fault_transitions")? as i64;
        // B-4: the box's heartbeat goes only to a manager that said it stores box records.
        let bb_summary = match self.blackbox.as_ref() {
            Some(b) if crate::blackbox::peer_supported(&self.spool_db)? => Some(b.summary()),
            _ => None,
        };
        // The sensor's own load, read once for the records this turn sends (none: none read).
        let load = (now >= hb || now >= rich || faults != fault).then(|| self.self_load());
        let mut sink = self.spool()?;
        let result = (|| {
            if now >= hb {
                crate::health::runtime_report_with_load(
                    &self.db,
                    &mut sink,
                    now,
                    false,
                    &self.config.config_sha256,
                    bb_summary.as_ref(),
                    None,
                    load.as_ref(),
                )?;
                let tx = spud_store::rusqlite::Transaction::new_unchecked(
                    &self.db,
                    spud_store::rusqlite::TransactionBehavior::Immediate,
                )?;
                tx.execute("UPDATE endpoint_meta SET heartbeat_ms=?1 WHERE id=1", [now])?;
                tx.execute(
                    "UPDATE endpoint_health_schedule SET heartbeat_due_ms=?1 WHERE id=1",
                    [now.saturating_add(60000)],
                )?;
                tx.commit()?;
            }
            if now >= rich || faults != fault {
                crate::health::runtime_report_with_load(
                    &self.db,
                    &mut sink,
                    now,
                    true,
                    &self.config.config_sha256,
                    bb_summary.as_ref(),
                    self.box_exec.as_ref().map(|p| (p.counter_failures, p.storage_failures)),
                    load.as_ref(),
                )?;
                let tx = spud_store::rusqlite::Transaction::new_unchecked(
                    &self.db,
                    spud_store::rusqlite::TransactionBehavior::Immediate,
                )?;
                tx.execute("UPDATE endpoint_meta SET rich_ms=?1,fault=?2 WHERE id=1", params![now, faults])?;
                tx.execute(
                    "UPDATE endpoint_health_schedule SET rich_due_ms=?1 WHERE id=1",
                    [now.saturating_add(900000)],
                )?;
                tx.commit()?;
            }
            crate::health::report_gaps(&self.db, &mut sink, 1)?;
            Ok::<_, AgentError>(())
        })();
        if result.is_err() {
            state::bump(&self.db, "health_admission_failures", 1)?;
            state::latch(&self.db, "health_incomplete", now)?;
            return Ok(false);
        }
        Ok(true)
    }
}
impl BoxExecAccounting {
    /// The ordinary checkpoint and bookkeeping have committed. Buffer starts
    /// for the ring's next write opportunity without doing storage I/O here.
    fn stage_starts(&mut self, bb: &mut crate::blackbox::Blackbox) {
        let batch = std::mem::take(&mut self.turn);
        let mut dropped = batch.dropped;
        for start in batch.starts {
            match start.encode() {
                Ok(event) => bb.buffer_projection(&event),
                Err(_) => dropped = dropped.saturating_add(1),
            }
        }
        self.unsaved_drops = self.unsaved_drops.saturating_add(dropped);
    }

    fn after_upkeep(&mut self, db: &spud_store::rusqlite::Connection, bb: &mut crate::blackbox::Blackbox) {
        let (dropped, storage_failures) = bb.projection_counts();
        self.storage_failures = storage_failures;
        self.unsaved_drops = self.unsaved_drops.saturating_add(dropped);
        if self.unsaved_drops == 0 {
            return;
        }
        match state::bump(db, crate::audit_exec::BOX_EXEC_DROPPED, self.unsaved_drops) {
            Ok(()) => self.unsaved_drops = 0,
            Err(e) => {
                if self.counter_failures == 0 {
                    tracing::warn!(code = e.code(), "blackbox_exec_accounting_error");
                }
                self.counter_failures = self.counter_failures.saturating_add(1);
            }
        }
    }
}

struct RoutingSink<'a, 'db> {
    spool: &'a mut crate::spool::SpoolSink<'db>,
    blackbox: Option<&'a mut crate::blackbox::Blackbox>,
    mode: DeliveryMode,
    now_ms: i64,
    keep_local: &'a [crate::keep_local::KeepLocalRule],
}
impl crate::event::EventSink for RoutingSink<'_, '_> {
    fn admit(&mut self, events: &[AgentEvent]) -> Result<crate::event::Admission, crate::event::SinkError> {
        if events.is_empty() {
            return Ok(crate::event::Admission::default());
        }
        // D1: with rules present, matching data records are tagged; without, untouched.
        let tagged;
        let events = if self.keep_local.is_empty() {
            events
        } else {
            let mut out = Vec::with_capacity(events.len());
            for ev in events {
                if self.spool.compare_match(ev).map_err(|e| crate::event::SinkError::Store(e.code()))? {
                    out.push(ev.clone());
                    continue;
                }
                match crate::keep_local::tag(self.keep_local, ev) {
                    Ok(Some(t)) => out.push(t),
                    Ok(None) => out.push(ev.clone()),
                    Err(e) => return Err(crate::event::SinkError::Store(e.code())),
                }
            }
            tagged = out;
            &tagged[..]
        };
        if self.mode == DeliveryMode::Stream {
            return self.spool.admit(events);
        }
        let mut to_spool = Vec::new();
        let mut to_blackbox = Vec::new();
        for ev in events {
            if ev.lane() == crate::event::Lane::Control || ev.route() == Route::Alert {
                to_spool.push(ev.clone());
            } else {
                to_blackbox.push(ev.clone());
            }
        }
        let mut out =
            if to_spool.is_empty() { crate::event::Admission::default() } else { self.spool.admit(&to_spool)? };
        if !to_blackbox.is_empty() {
            if let Some(bb) = self.blackbox.as_deref_mut() {
                bb.observe_proof_losses();
                bb.append(&to_blackbox, self.now_ms).map_err(|e| crate::event::SinkError::Store(e.code()))?;
                out.accepted = out.accepted.saturating_add(to_blackbox.len());
            } else if self.mode == DeliveryMode::Blackbox {
                return Err(crate::event::SinkError::Unavailable);
            } else {
                out.accepted = out.accepted.saturating_add(to_blackbox.len());
            }
        }
        Ok(out)
    }
}
/// The line consumer of a tail-kind source other than `audit_exec`, loaded from the state.
fn line_consumer(
    db: &Db,
    s: &SourceConfig,
    boot: &(String, Option<i64>),
    audit_budget: usize,
) -> Result<Box<dyn tail::LineConsumer>, AgentError> {
    Ok(match s.kind {
        Kind::JournalImport => Box::new(crate::journal::JournalConsumer),
        Kind::Audit => Box::new(
            match boot {
                (label, Some(_)) => crate::audit_groups::AuditGroups::load_auto(db, &s.id, label)?,
                (label, None) => crate::audit_groups::AuditGroups::load(db, &s.id, label)?,
            }
            .with_summary_budget(audit_budget)?,
        ),
        Kind::AuditExec => Box::new(MetadataLines),
        // A tail source that may carry its lines uses the same public
        // consumer as the local `collect` path; without `line_text` it keeps
        // the metadata-only profile, so nothing about the content leaves.
        Kind::Tail if s.line_text => Box::new(tail::LinesConsumer::new(Route::Alert)),
        Kind::DpkgLog | Kind::PacmanLog => {
            let path = s.path.as_deref().ok_or_else(|| reject("source_path_required"))?;
            let manager = s.kind.package_manager().ok_or_else(|| reject("source_kind"))?;
            let checked = crate::package_log::origin(path, PACKAGE_LOG_OWNER);
            Box::new(crate::package_log::PackageLines::new(manager, &s.id, path, checked))
        }
        _ => Box::new(MetadataLines),
    })
}
/// Backlog of one served source: `(bytes behind, oldest unread age ms)`.
/// Files: bytes from the last observed size of the same inode, age a lower
/// bound from [`Marks`]. Native journal: bytes unknown; when the last batch
/// was full, the age of the newest *consumed* entry, an upper bound for the
/// oldest unread one. Other kinds have no stream backlog.
fn backlog(
    db: &spud_store::rusqlite::Connection,
    marks: &mut BTreeMap<String, Marks>,
    s: &SourceConfig,
    more: bool,
    now: i64,
) -> Result<(Option<i64>, Option<i64>), AgentError> {
    match s.kind {
        Kind::Tail | Kind::JournalImport | Kind::Audit | Kind::AuditExec | Kind::DpkgLog | Kind::PacmanLog => {
            // Same rule as `tail::health`: size counts only for the cursor's inode.
            let row: Option<(i64, i64, i64, i64)> = db
                .query_row(
                    "SELECT c.device,c.inode,c.offset,z.bytes FROM tail_cursors c JOIN tail_sizes z ON z.collector_id=c.collector_id AND z.device=c.device AND z.inode=c.inode WHERE c.collector_id=?1",
                    [&s.id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            let Some((device, inode, offset, size)) = row else {
                marks.remove(&s.id);
                return Ok((None, None));
            };
            let (offset, size) = (u64::try_from(offset).unwrap_or(0), u64::try_from(size).unwrap_or(0));
            let identity = (u64::try_from(device).ok(), u64::try_from(inode).ok());
            let age = marks.entry(s.id.clone()).or_default().observe(identity, offset, size, now);
            Ok((Some(i64::try_from(size.saturating_sub(offset)).unwrap_or(i64::MAX)), age))
        }
        Kind::NativeJournal if more => {
            let realtime: Option<i64> = db
                .query_row("SELECT realtime_us FROM journal_state WHERE stream=?1", [&s.id], |r| r.get(0))
                .optional()?;
            Ok((None, realtime.map(|us| now.saturating_sub(us / 1000).max(0))))
        }
        _ => Ok((None, None)),
    }
}
fn inventory_runners(
    config: &Config,
    failed: &BTreeMap<String, crate::collectors::SourceFailure>,
) -> Result<crate::inventory_source::Runners, AgentError> {
    let mut out = crate::inventory_source::Runners::new();
    for s in &config.sources {
        let Some(ecosystem) = s.kind.inventory_ecosystem() else { continue };
        if failed.contains_key(&s.id) {
            continue;
        }
        let label = |v: &str| if v.is_empty() { "unknown".to_owned() } else { v.to_owned() };
        let spec = crate::inventory_source::InventorySpec {
            id: s.id.clone(),
            ecosystem,
            path: s.path.clone().ok_or_else(|| reject("source_path_required"))?,
            expected_uid: s.expected_uid,
            device: spud_wire::ids::DeviceId::parse(&config.device).map_err(|_| reject("supervisor_config"))?,
            policy_digest: config.policy_digest.clone(),
            boot_id: label(&s.boot_id),
            namespace: label(&s.root_id),
        };
        out.insert(s.id.clone(), crate::inventory_source::InventoryRunner::new(spec));
    }
    Ok(out)
}
/// Privacy-minimal tail profile, used unless the source sets `line_text`: line
/// bytes never leave the source.
struct MetadataLines;
impl tail::LineConsumer for MetadataLines {
    /// Every `tail` source follows a rotation (see [`tail::LineConsumer::follows_rotation`]).
    fn follows_rotation(&self) -> bool {
        true
    }
    fn consume(&mut self, c: &tail::LineContext<'_>, line: &[u8]) -> Result<Vec<AgentEvent>, spud_proto::Rejected> {
        let data = Map::from([
            ("collector_id".into(), Value::from(c.collector_id)),
            ("device".into(), crate::event::uint(c.device)),
            ("inode".into(), crate::event::uint(c.inode)),
            ("epoch".into(), Value::from(c.epoch)),
            ("offset".into(), crate::event::uint(c.start_offset)),
            ("bytes".into(), Value::from(line.len())),
            ("path".into(), tail::path_value(c.path)),
            ("content_collected".into(), Value::Bool(false)),
        ]);
        Ok(vec![
            AgentEvent::build(Source::Tail, Route::RetainOnly, c.now_ms, data)
                .map_err(|_| spud_proto::Rejected::new("event_encoding"))?,
        ])
    }
}
fn native(
    db: &Db,
    sink: &mut dyn EventSink,
    s: &SourceConfig,
    batch: crate::journal::NativeBatch,
    now: i64,
) -> Result<bool, AgentError> {
    use crate::journal::NativeItem;
    for (name, n) in &batch.counters {
        state::bump(db, name, *n)?;
    }
    // Record loss first: a refused admission below must not lose the gap, and a
    // redelivered batch never carries it again.
    if let Some(g) = batch.gap {
        // Count every reported discontinuity, with bounded summaries and no deletion.
        state::bump(db, g.code(), 1)?;
        state::latch(db, "journal_loss", now)?;
        let count: i64 =
            db.query_row("SELECT count(*) FROM gaps WHERE source='journal' AND collector_id=?1", [&s.id], |r| {
                r.get(0)
            })?;
        if count < 1000 {
            // `new_ref`: where the reader resumes after this gap (`mode` or `mode@seconds`).
            let resume = batch.resume.map(crate::journal::Resume::to_ref);
            state::record_gap(
                db,
                "journal",
                &s.id,
                g.code(),
                (None, None, None),
                (None, None),
                (None, resume.as_deref()),
                now,
            )?;
        } else {
            state::bump(db, "journal_gap_summary_full", 1)?;
        }
    }
    if let Some(r) = batch.resume {
        state::note_journal_resume(db, &s.id, r, batch.gap.is_some(), now)?;
    }
    let mut progress = false;
    if !batch.items.is_empty() {
        let stored: Option<String> =
            db.query_row("SELECT cursor FROM journal_state WHERE stream=?1", [&s.id], |r| r.get(0)).optional()?;
        let mut events = Vec::new();
        let mut last = None;
        let mut skipped = 0u64;
        for item in &batch.items {
            let (bytes, is_event) = match item {
                NativeItem::Event(b) => (b, true),
                NativeItem::Skip(b) => (b, false),
            };
            if bytes.len() > 65536 {
                return Err(reject("native_input_limit"));
            }
            if is_event {
                let e = crate::journal::project_native(bytes, &s.id, now, s.detect)?;
                // A replayed record at the durable cursor is not re-admitted.
                let v = e.to_value()?;
                let c = v.get("data").and_then(|d| d.get("cursor")).and_then(Value::as_str);
                if c.is_none() || c != stored.as_deref() {
                    events.push(e);
                }
            } else {
                skipped += 1;
            }
            last = Some(crate::journal::header(bytes)?);
        }
        if let Some((c, boot, realtime)) = last {
            if !events.is_empty() {
                sink.admit(&events)?;
            }
            if stored.as_deref() != Some(c.as_str()) {
                db.execute("INSERT INTO journal_state(stream,cursor,boot_id,realtime_us,updated_ms) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(stream) DO UPDATE SET cursor=excluded.cursor,boot_id=excluded.boot_id,realtime_us=excluded.realtime_us,updated_ms=excluded.updated_ms",params![s.id,c,boot,realtime,now])?;
                progress = true;
            }
            state::bump(db, "native_journal_accepted", events.len() as u64)?;
            state::bump(db, "native_journal_skipped", skipped)?;
        }
    }
    if let Some(g) = batch.gap {
        return Err(reject(g.code()));
    }
    if let Some(f) = batch.fault {
        return Err(reject(f));
    }
    Ok(progress)
}
#[cfg(test)]
mod metadata_lines_tests {
    use super::MetadataLines;
    use crate::{
        event::{AgentEvent, MemorySink, Route, Source},
        state::open_state,
        tail::{self, TailSource},
    };
    use spud_proto::{Map, Value};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    /// A tail source without `line_text` sends exactly this record: the
    /// metadata profile, pinned byte for byte, with no line content at all.
    #[test]
    fn default_tail_record_is_byte_for_byte_the_metadata_record() {
        let dir = crate::state::testutil::tmpdir();
        let path = dir.path().join("host1.log");
        std::fs::write(&path, b"user1 GET /index 200\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let line = b"user1 GET /index 200";
        let mut db = open_state(dir.path(), 0).unwrap();
        let src = TailSource::new("tail", &path, spud_store::fs::current_uid()).unwrap();
        let mut sink = MemorySink::with_capacity(4);
        let mut consumer = MetadataLines;
        assert_eq!(tail::poll(&mut db, &src, &mut consumer, &mut sink, 1000, 4).unwrap().accepted, 1);
        let stat = std::fs::metadata(&path).unwrap();
        let data = Map::from([
            ("collector_id".into(), Value::from("tail")),
            ("device".into(), crate::event::uint(stat.dev())),
            ("inode".into(), crate::event::uint(stat.ino())),
            ("epoch".into(), crate::event::int(0)),
            ("offset".into(), crate::event::uint(0)),
            ("bytes".into(), Value::from(line.len())),
            ("path".into(), tail::path_value(&path)),
            ("content_collected".into(), Value::Bool(false)),
        ]);
        let want = AgentEvent::build(Source::Tail, Route::RetainOnly, 1000, data).unwrap();
        assert_eq!(sink.events.len(), 1);
        assert_eq!(sink.events[0].encoded(), want.encoded());
        assert!(!String::from_utf8_lossy(sink.events[0].encoded()).contains("user1"));
    }
}
#[cfg(test)]
mod marks_tests {
    use super::Marks;
    #[test]
    fn oldest_unread_age_is_a_bounded_lower_bound() {
        let mut m = Marks::default();
        let id = (Some(1), Some(2));
        // Nothing unread: no age.
        assert_eq!(m.observe(id, 100, 100, 0), None);
        // 100..200 unread, first seen at 1000.
        assert_eq!(m.observe(id, 100, 200, 1000), Some(0));
        assert_eq!(m.observe(id, 150, 300, 2000), Some(1000));
        // Bytes first seen at 1000 consumed: age now from the 2000 mark.
        assert_eq!(m.observe(id, 200, 300, 3000), Some(1000));
        // Rotation (new inode) starts afresh.
        assert_eq!(m.observe((Some(1), Some(3)), 0, 50, 4000), Some(0));
        // The mark list stays bounded; ages stay lower bounds.
        for n in 0..1000u64 {
            m.observe((Some(1), Some(3)), 0, 51 + n, 5000 + n as i64);
        }
        assert!(m.marks.len() <= super::MAX_MARKS);
        assert_eq!(m.observe((Some(1), Some(3)), 0, 2000, 10_000), Some(6000));
    }
}
