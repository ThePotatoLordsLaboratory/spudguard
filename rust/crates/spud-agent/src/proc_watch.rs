//! Lightweight, zero-privilege Linux fileless execution, `ld.so.preload`, and kernel module monitor.
//!
//! Periodically sweeps three bounded Linux surfaces under explicit byte, wall-time, and
//! cardinality limits (zero `unsafe`, `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`):
//!
//! 1. `/proc/<pid>/exe` (`read_link` only, never reads `/proc/<pid>/environ` or `cmdline`):
//!    flags `memfd:` fileless binaries, unlinked `(deleted)` executables, and execution from
//!    `/dev/shm/`, `/tmp/`, or `/var/tmp/`.
//! 2. `/etc/ld.so.preload`: flags presence, symlink tampering (never follows symlinks), or SHA-256
//!    content changes without ever transmitting file contents.
//! 3. `/proc/modules`: takes a silent baseline on sweep 1, reconciles unloaded modules (and their
//!    cooldowns) on complete subsequent sweeps, and flags any newly loaded or reloaded kernel module.
//!
//! Bounded simultaneous working-set accounting (logical caps; live combined sensor RSS must still
//! be measured on a release binary against the endpoint memory budget):
//! - Pending alert buffer: at most `MAX_PENDING_ALERTS` (512) queued `AgentEvent` items enforced
//!   before event construction (with explicit `overflow_count`), plus at most 64 cloned events per
//!   `EventSink::admit` batch during drain.
//! - Cooldown map: at most `MAX_COOLDOWNS` (512) keys with expiry + oldest-entry eviction.
//! - Kernel module state: at most `MAX_TRACKED_MODULES` (2,048) baseline names (`<= 64` bytes each)
//!   plus at most one in-flight streaming `/proc/modules` scan (stack 4 KiB chunk buffer, `<= 512`
//!   byte line accumulator, and at most `MAX_TRACKED_MODULES` names in the active scan or its
//!   resumable diff queue — never both at once). Unloaded-module and cooldown reconciliation run
//!   in place via `BTreeSet::retain` / `BTreeMap::retain` with zero temporary name clones.
//! - PID sweep working set: resumable `ReadDir` + bounded max-heap / sorted `Vec<u32>` of at most
//!   `max_pids_per_sweep` PIDs (default 2,048 = 8 KiB; hard config ceiling 8,192 = 32 KiB) + at
//!   most one resumable `ActivePidMeta` holding one open FD (`comm` `<= 64` B or `status` `<= 4` KiB
//!   raw byte buffer, parsed directly without copying a decoded `String`) and one 1 KiB stack read
//!   buffer.
//! - `/etc/ld.so.preload` digest stored as fixed `[u8; 32]`; streamed in 1 KiB chunks up to 16 KiB.
//!
//! Emits `Source::Audit` / `Route::Alert` typed records (`proc_memfd_exec`, `proc_deleted_exe`,
//! `proc_tmp_exec`, `proc_ld_preload`, `proc_kernel_module_new`). State and cooldowns commit only
//! after `EventSink::admit` succeeds, so a full spool never drops a detection.

use crate::{
    error::{AgentError, reject},
    event::{AgentEvent, EventSink, Route, SinkError, Source},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use spud_proto::{Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque},
    fs::{File, OpenOptions, ReadDir},
    io::{ErrorKind, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

/// Default Linux procfs root.
pub const DEFAULT_PROC_ROOT: &str = "/proc";
/// Default dynamic linker preload file path.
pub const DEFAULT_LD_PRELOAD_PATH: &str = "/etc/ld.so.preload";
/// Default poll interval for `[proc_watch]` (15 seconds).
pub const DEFAULT_PROC_INTERVAL_MS: i64 = 15_000;
/// Default duplicate-alert cooldown (5 minutes).
pub const DEFAULT_PROC_COOLDOWN_MS: i64 = 300_000;
/// Default cap on PID directories inspected per sweep.
pub const DEFAULT_MAX_PIDS_PER_SWEEP: usize = 2_048;
/// Hard ceiling on configured `max_pids_per_sweep`.
pub const MAX_CONFIGURED_PIDS_PER_SWEEP: usize = 8_192;
/// Maximum bytes read from `/etc/ld.so.preload`.
const MAX_LD_PRELOAD_BYTES: u64 = 16 * 1024;
/// Maximum bytes stream-read from `/proc/modules`.
const MAX_MODULES_BYTES: u64 = 256 * 1024;
/// Maximum tracked kernel modules in the baseline set.
const MAX_TRACKED_MODULES: usize = 2_048;
/// Maximum bytes read from `/proc/<pid>/comm`.
const MAX_COMM_BYTES: u64 = 64;
/// Maximum bytes read from `/proc/<pid>/status`.
const MAX_STATUS_BYTES: u64 = 4 * 1024;
/// Maximum sanitized `exe` string bytes retained in an alert.
const MAX_EXE_LEN: usize = 256;
/// Maximum pending alerts buffered awaiting spool admission.
const MAX_PENDING_ALERTS: usize = 512;
/// Maximum cooldown entries retained.
const MAX_COOLDOWNS: usize = 512;
/// Maximum single line bytes retained when streaming `/proc/modules`.
const MAX_MODULE_LINE_BYTES: usize = 512;

fn default_collector_id() -> String {
    "proc_watch".to_owned()
}
fn default_interval_ms() -> i64 {
    DEFAULT_PROC_INTERVAL_MS
}
fn default_cooldown_ms() -> i64 {
    DEFAULT_PROC_COOLDOWN_MS
}
fn default_max_pids() -> usize {
    DEFAULT_MAX_PIDS_PER_SWEEP
}
fn default_true() -> bool {
    true
}

/// Opt-in `[proc_watch]` section of `sensor.toml`. Off by default (`enabled = false`).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProcWatchSectionConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_collector_id")]
    pub collector_id: String,
    #[serde(default = "default_interval_ms")]
    pub interval_ms: i64,
    #[serde(default = "default_cooldown_ms")]
    pub cooldown_ms: i64,
    #[serde(default = "default_max_pids")]
    pub max_pids_per_sweep: usize,
    #[serde(default = "default_true")]
    pub watch_deleted_exe: bool,
    #[serde(default = "default_true")]
    pub watch_tmp_exec: bool,
    #[serde(default = "default_true")]
    pub watch_ld_preload: bool,
    #[serde(default = "default_true")]
    pub watch_kernel_modules: bool,
    /// Opt-in: read cross-user `/proc/<pid>/exe` findings published by `spud-rootwatch`
    /// (`/run/spud-rootwatch/proc.v1`) while keeping `spud-agent` under `ProtectProc=invisible`.
    #[serde(default)]
    pub use_rootwatch_proc: bool,
}

impl ProcWatchSectionConfig {
    /// True only when explicitly enabled.
    pub fn active(&self) -> bool {
        self.enabled
    }

    /// Strictly validate every setting and construct runtime [`ProcWatchConfig`].
    pub fn validate(&self) -> Result<ProcWatchConfig, AgentError> {
        if self.collector_id.is_empty()
            || self.collector_id.len() > 64
            || !self.collector_id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(reject("proc_watch_config"));
        }
        if !(1_000..=3_600_000).contains(&self.interval_ms)
            || !(1_000..=86_400_000).contains(&self.cooldown_ms)
            || !(64..=MAX_CONFIGURED_PIDS_PER_SWEEP).contains(&self.max_pids_per_sweep)
        {
            return Err(reject("proc_watch_config"));
        }
        Ok(ProcWatchConfig {
            id: self.collector_id.clone(),
            proc_root: PathBuf::from(DEFAULT_PROC_ROOT),
            ld_preload_path: PathBuf::from(DEFAULT_LD_PRELOAD_PATH),
            cooldown_ms: self.cooldown_ms,
            max_pids_per_sweep: self.max_pids_per_sweep,
            watch_deleted_exe: self.watch_deleted_exe,
            watch_tmp_exec: self.watch_tmp_exec,
            watch_ld_preload: self.watch_ld_preload,
            watch_kernel_modules: self.watch_kernel_modules,
            rootwatch_proc_dir: self
                .use_rootwatch_proc
                .then(|| PathBuf::from(crate::fim_reader::READER_DIR)),
            rootwatch_owner: 0,
        })
    }
}

/// Runtime configuration for [`ProcWatchCollector`].
#[derive(Clone, Debug)]
pub struct ProcWatchConfig {
    pub id: String,
    pub proc_root: PathBuf,
    pub ld_preload_path: PathBuf,
    pub cooldown_ms: i64,
    pub max_pids_per_sweep: usize,
    pub watch_deleted_exe: bool,
    pub watch_tmp_exec: bool,
    pub watch_ld_preload: bool,
    pub watch_kernel_modules: bool,
    /// Optional runtime directory holding `spud-rootwatch`'s `proc.v1` file.
    pub rootwatch_proc_dir: Option<PathBuf>,
    /// Required file/directory owner UID for `proc.v1` (0 = root in production).
    pub rootwatch_owner: u32,
}

impl ProcWatchConfig {
    pub fn production(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            proc_root: PathBuf::from(DEFAULT_PROC_ROOT),
            ld_preload_path: PathBuf::from(DEFAULT_LD_PRELOAD_PATH),
            cooldown_ms: DEFAULT_PROC_COOLDOWN_MS,
            max_pids_per_sweep: DEFAULT_MAX_PIDS_PER_SWEEP,
            watch_deleted_exe: true,
            watch_tmp_exec: true,
            watch_ld_preload: true,
            watch_kernel_modules: true,
            rootwatch_proc_dir: None,
            rootwatch_owner: 0,
        }
    }
}

/// Outcome of one bounded [`ProcWatchCollector::step_bounded`] call.
#[derive(Debug, Default)]
pub struct ProcStepResult {
    pub accepted: usize,
    pub bytes: usize,
    pub more: bool,
    pub error: Option<AgentError>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum LdPreloadState {
    Symlink,
    Regular { sha256: [u8; 32], size_bytes: u64 },
    Oversize { size_bytes: u64 },
    Unreadable,
}

#[derive(Clone, Debug)]
enum CommitAction {
    Cooldown(String),
    LdPreload { cd_key: String, state: LdPreloadState },
    Module { cd_key: String, name: String },
}

impl CommitAction {
    fn cd_key(&self) -> &str {
        match self {
            Self::Cooldown(k) | Self::LdPreload { cd_key: k, .. } | Self::Module { cd_key: k, .. } => k.as_str(),
        }
    }
}

struct PendingAlert {
    action: CommitAction,
    observed_ms: i64,
    event: AgentEvent,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum SweepStage {
    #[default]
    Pids,
    RootwatchProc,
    LdPreload,
    Modules,
}

enum PidMetaPhase {
    StartComm,
    Comm { file: File, buf: Vec<u8> },
    StartStatus,
    Status { file: File, buf: Vec<u8> },
    Ready,
}

struct ActivePidMeta {
    pid: u32,
    pid_dir: PathBuf,
    dir_dev: u64,
    dir_ino: u64,
    raw_exe: PathBuf,
    observed_ms: i64,
    kind: &'static str,
    exe_clean: String,
    cd_key: String,
    comm: Option<String>,
    uid: Option<u32>,
    phase: PidMetaPhase,
}

struct ActivePidsScan {
    read_dir: Option<ReadDir>,
    heap: BinaryHeap<u32>,
    saw_more: bool,
    sorted_pids: Option<Vec<u32>>,
    idx: usize,
    active_meta: Option<ActivePidMeta>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LineEntryState {
    Start,
    Comment,
    Counted,
}

struct ActiveLdPreload {
    file: File,
    hasher: Sha256,
    bytes_read: u64,
    entry_count: usize,
    line_state: LineEntryState,
}

struct ActiveModulesScan {
    file: Option<File>,
    partial_line: Vec<u8>,
    skipping_long_line: bool,
    modules: BTreeSet<String>,
    bytes_read: u64,
    truncated: bool,
    reconciled: bool,
    pending_new: VecDeque<String>,
}

#[derive(Default)]
struct SweepCursor {
    stage: SweepStage,
    pids: Option<ActivePidsScan>,
    ld_preload: Option<ActiveLdPreload>,
    modules: Option<ActiveModulesScan>,
}

/// Bounded Linux fileless execution, `ld.so.preload`, and kernel module monitor.
pub struct ProcWatchCollector {
    cfg: ProcWatchConfig,
    modules_baselined: bool,
    known_modules: BTreeSet<String>,
    last_ld_preload: Option<LdPreloadState>,
    cooldowns: BTreeMap<String, i64>,
    pending: VecDeque<PendingAlert>,
    sweep: SweepCursor,
    last_rootwatch_ident: Option<crate::rootwatch_proc::FileIdent>,
    next_observation_seq: u64,
    pub alerts_emitted: u64,
    /// Number of times sweep queuing paused because `pending` reached `MAX_PENDING_ALERTS`.
    pub overflow_count: u64,
    /// Number of sweeps with incomplete coverage (PID cap reached or `/proc/modules` truncated).
    pub incomplete_sweeps: u64,
}

impl ProcWatchCollector {
    pub fn new(cfg: ProcWatchConfig) -> Self {
        Self {
            cfg,
            modules_baselined: false,
            known_modules: BTreeSet::new(),
            last_ld_preload: None,
            cooldowns: BTreeMap::new(),
            pending: VecDeque::new(),
            sweep: SweepCursor::default(),
            last_rootwatch_ident: None,
            next_observation_seq: 1,
            alerts_emitted: 0,
            overflow_count: 0,
            incomplete_sweeps: 0,
        }
    }

    /// Configured collector identifier.
    pub fn id(&self) -> &str {
        &self.cfg.id
    }

    /// Number of queued alerts awaiting spool admission.
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Number of kernel modules currently in the tracked baseline.
    pub fn known_module_count(&self) -> usize {
        self.known_modules.len()
    }

    /// Override `/proc` and `/etc/ld.so.preload` paths (hermetic tests).
    pub fn set_test_paths(&mut self, proc_root: PathBuf, ld_preload_path: PathBuf) {
        self.cfg.proc_root = proc_root;
        self.cfg.ld_preload_path = ld_preload_path;
        self.sweep = SweepCursor::default();
    }

    fn in_cooldown(&self, key: &str, now_ms: i64) -> bool {
        self.cooldowns.get(key).is_some_and(|&t| now_ms.saturating_sub(t) < self.cfg.cooldown_ms)
    }

    fn has_pending_cd(&self, key: &str) -> bool {
        self.pending.iter().any(|p| p.action.cd_key() == key)
    }

    fn record_cooldown(&mut self, key: String, observed_ms: i64, now_ms: i64) {
        if !self.cooldowns.contains_key(&key) && self.cooldowns.len() >= MAX_COOLDOWNS {
            let cd = self.cfg.cooldown_ms;
            self.cooldowns.retain(|_, t| now_ms.saturating_sub(*t) < cd);
            if self.cooldowns.len() >= MAX_COOLDOWNS
                && let Some(oldest) =
                    self.cooldowns.iter().min_by(|a, b| a.1.cmp(b.1).then_with(|| a.0.cmp(b.0))).map(|(k, _)| k.clone())
            {
                self.cooldowns.remove(&oldest);
            }
        }
        self.cooldowns.insert(key, observed_ms);
    }

    fn drain_pending(
        &mut self,
        sink: &mut dyn EventSink,
        now_ms: i64,
        max_records: usize,
        max_bytes: usize,
        should_stop: &impl Fn() -> bool,
    ) -> ProcStepResult {
        const ADMIT_CHUNK: usize = 64;
        let mut out = ProcStepResult::default();
        while !self.pending.is_empty() {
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
            let cap = self.pending.len().min(ADMIT_CHUNK).min(rem_records);
            let mut events: Vec<AgentEvent> = Vec::with_capacity(cap);
            let mut chunk_bytes = 0usize;
            for item in self.pending.iter().take(cap) {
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
                out.more = !self.pending.is_empty();
                break;
            }
            let count = events.len();
            match sink.admit(&events) {
                Ok(ack) => {
                    out.accepted = out.accepted.saturating_add(ack.accepted);
                    out.bytes = out.bytes.saturating_add(chunk_bytes);
                    self.alerts_emitted = self.alerts_emitted.saturating_add(count as u64);
                    let committed: Vec<PendingAlert> = self.pending.drain(..count).collect();
                    for item in committed {
                        match item.action {
                            CommitAction::Cooldown(cd_key) => {
                                self.record_cooldown(cd_key, item.observed_ms, now_ms);
                            }
                            CommitAction::LdPreload { cd_key, state } => {
                                self.last_ld_preload = Some(state);
                                self.record_cooldown(cd_key, item.observed_ms, now_ms);
                            }
                            CommitAction::Module { cd_key, name } => {
                                if self.known_modules.len() < MAX_TRACKED_MODULES {
                                    self.known_modules.insert(name);
                                }
                                self.record_cooldown(cd_key, item.observed_ms, now_ms);
                            }
                        }
                    }
                }
                Err(SinkError::Full) => {
                    out.error = Some(reject("spool_full"));
                    break;
                }
                Err(e) => {
                    out.error = Some(e.into());
                    break;
                }
            }
        }
        out.more |= !self.pending.is_empty();
        out
    }

    /// Take one sweep and admit all triggered alerts to `sink` (convenience wrapper for tests).
    pub fn step(&mut self, sink: &mut dyn EventSink, now_ms: i64) -> Result<usize, AgentError> {
        let res = self.step_bounded(sink, now_ms, usize::MAX, usize::MAX, || false);
        if let Some(e) = res.error {
            return Err(e);
        }
        Ok(res.accepted)
    }

    /// Bounded sweep respecting supervisor record, byte, and wall-time budgets, with resumable
    /// cursor state across all three stages and pre-allocation `MAX_PENDING_ALERTS` enforcement.
    pub fn step_bounded(
        &mut self,
        sink: &mut dyn EventSink,
        now_ms: i64,
        max_records: usize,
        max_bytes: usize,
        should_stop: impl Fn() -> bool,
    ) -> ProcStepResult {
        let mut total = ProcStepResult::default();
        if !self.pending.is_empty() {
            let drained = self.drain_pending(sink, now_ms, max_records, max_bytes, &should_stop);
            total.accepted = drained.accepted;
            total.bytes = drained.bytes;
            total.more = drained.more;
            total.error = drained.error;
            if total.more || total.error.is_some() {
                return total;
            }
            if total.accepted >= max_records || total.bytes >= max_bytes {
                total.more = true;
                return total;
            }
        }
        if should_stop() {
            total.more = true;
            return total;
        }

        let mut sweep_more = false;

        // Stage 1: Resumable bounded /proc/<pid>/exe sweep (enumeration + inspection).
        if self.sweep.stage == SweepStage::Pids {
            match self.step_pids_stage(now_ms, max_bytes, &mut total, &should_stop) {
                StageProgress::Done => {
                    self.sweep.pids = None;
                    self.sweep.stage = SweepStage::RootwatchProc;
                }
                StageProgress::Paused => {
                    sweep_more = true;
                }
                StageProgress::Error(e) => {
                    total.error = Some(e);
                    return total;
                }
            }
        }

        // Stage 1b: Optional root-reader `/run/spud-rootwatch/proc.v1` cross-user findings.
        if !sweep_more && self.sweep.stage == SweepStage::RootwatchProc {
            match self.step_rootwatch_proc_stage(now_ms) {
                StageProgress::Done => {
                    self.sweep.stage = SweepStage::LdPreload;
                }
                StageProgress::Paused => {
                    sweep_more = true;
                }
                StageProgress::Error(e) => {
                    total.error = Some(e);
                    return total;
                }
            }
        }

        // Stage 2: Streaming /etc/ld.so.preload presence, symlink, or SHA-256 change.
        if !sweep_more && self.sweep.stage == SweepStage::LdPreload {
            match self.step_ld_preload_stage(now_ms, max_bytes, &mut total, &should_stop) {
                StageProgress::Done => {
                    self.sweep.ld_preload = None;
                    self.sweep.stage = SweepStage::Modules;
                }
                StageProgress::Paused => {
                    sweep_more = true;
                }
                StageProgress::Error(e) => {
                    total.error = Some(e);
                    return total;
                }
            }
        }

        // Stage 3: Streaming /proc/modules baseline, unloaded-module + cooldown reconciliation, & resumable diff.
        if !sweep_more && self.sweep.stage == SweepStage::Modules {
            match self.step_modules_stage(now_ms, max_bytes, &mut total, &should_stop) {
                StageProgress::Done => {
                    self.sweep = SweepCursor::default();
                }
                StageProgress::Paused => {
                    sweep_more = true;
                }
                StageProgress::Error(e) => {
                    total.error = Some(e);
                    return total;
                }
            }
        }

        let rem_records = max_records.saturating_sub(total.accepted);
        let rem_bytes = max_bytes.saturating_sub(total.bytes);
        let flushed = self.drain_pending(sink, now_ms, rem_records, rem_bytes, &should_stop);
        total.accepted = total.accepted.saturating_add(flushed.accepted);
        total.bytes = total.bytes.saturating_add(flushed.bytes);
        total.more = sweep_more || flushed.more;
        total.error = flushed.error;
        total
    }

    fn step_pids_stage(
        &mut self,
        now_ms: i64,
        max_bytes: usize,
        total: &mut ProcStepResult,
        should_stop: &impl Fn() -> bool,
    ) -> StageProgress {
        let mut active = match self.sweep.pids.take() {
            Some(a) => a,
            None => {
                let Ok(rd) = std::fs::read_dir(&self.cfg.proc_root) else {
                    return StageProgress::Done;
                };
                ActivePidsScan {
                    read_dir: Some(rd),
                    heap: BinaryHeap::new(),
                    saw_more: false,
                    sorted_pids: None,
                    idx: 0,
                    active_meta: None,
                }
            }
        };

        // 1a. Resumable bounded directory enumeration keeping the lowest `max_pids_per_sweep` numeric PIDs.
        if let Some(mut rd) = active.read_dir.take() {
            let cap = self.cfg.max_pids_per_sweep;
            let mut dir_scanned = 0usize;
            loop {
                if dir_scanned > 0 && dir_scanned.is_multiple_of(64) && should_stop() {
                    active.read_dir = Some(rd);
                    self.sweep.pids = Some(active);
                    return StageProgress::Paused;
                }
                let Some(entry_res) = rd.next() else {
                    break;
                };
                dir_scanned = dir_scanned.saturating_add(1);
                let Ok(entry) = entry_res else { continue };
                let file_name = entry.file_name();
                let Some(name_str) = file_name.to_str() else { continue };
                if name_str.is_empty() || !name_str.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                let Ok(pid) = name_str.parse::<u32>() else { continue };
                if active.heap.len() < cap {
                    active.heap.push(pid);
                } else if active.heap.peek().is_some_and(|&max_kept| pid < max_kept) {
                    let _ = active.heap.pop();
                    active.heap.push(pid);
                    active.saw_more = true;
                } else {
                    active.saw_more = true;
                }
            }
            active.sorted_pids = Some(std::mem::take(&mut active.heap).into_sorted_vec());
            active.idx = 0;
        }

        // 1b. Resumable PID inspection over sorted PIDs (preserving in-flight metadata continuation).
        loop {
            if let Some(mut meta) = active.active_meta.take() {
                if !step_pid_meta(&mut meta, max_bytes, &mut total.bytes, should_stop) {
                    active.active_meta = Some(meta);
                    self.sweep.pids = Some(active);
                    return StageProgress::Paused;
                }
                if self.pending.len() >= MAX_PENDING_ALERTS {
                    self.overflow_count = self.overflow_count.saturating_add(1);
                    active.active_meta = Some(meta);
                    self.sweep.pids = Some(active);
                    return StageProgress::Paused;
                }
                let obs_seq = self.next_observation_seq;
                self.next_observation_seq = self.next_observation_seq.saturating_add(1);
                let mut data = Map::from([
                    ("collector_id".into(), Value::from(self.cfg.id.as_str())),
                    ("kind".into(), Value::from(meta.kind)),
                    ("pid".into(), Value::from(u64::from(meta.pid))),
                    ("exe".into(), Value::from(meta.exe_clean)),
                    ("observed_ms".into(), Value::from(meta.observed_ms)),
                    ("observation_seq".into(), Value::from(obs_seq)),
                ]);
                if let Some(c) = meta.comm {
                    data.insert("comm".into(), Value::from(c));
                }
                if let Some(u) = meta.uid {
                    data.insert("uid".into(), Value::from(u64::from(u)));
                }
                match AgentEvent::build(Source::Audit, Route::Alert, meta.observed_ms, data) {
                    Ok(event) => {
                        self.pending.push_back(PendingAlert {
                            action: CommitAction::Cooldown(meta.cd_key),
                            observed_ms: meta.observed_ms,
                            event,
                        });
                        active.idx = active.idx.saturating_add(1);
                    }
                    Err(e) => return StageProgress::Error(e),
                }
                continue;
            }

            let Some(&pid) = active.sorted_pids.as_deref().and_then(|s| s.get(active.idx)) else {
                break;
            };
            if should_stop() {
                self.sweep.pids = Some(active);
                return StageProgress::Paused;
            }
            let pid_dir = self.cfg.proc_root.join(pid.to_string());
            let Ok(dir_before) = std::fs::symlink_metadata(&pid_dir) else {
                active.idx = active.idx.saturating_add(1);
                continue;
            };
            if !dir_before.is_dir() || dir_before.file_type().is_symlink() {
                active.idx = active.idx.saturating_add(1);
                continue;
            }
            let dir_dev = dir_before.dev();
            let dir_ino = dir_before.ino();
            let Ok(target_path) = std::fs::read_link(pid_dir.join("exe")) else {
                active.idx = active.idx.saturating_add(1);
                continue;
            };
            let target_lossy = target_path.to_string_lossy();
            let Some(kind) =
                classify_exe_target(target_lossy.as_ref(), self.cfg.watch_deleted_exe, self.cfg.watch_tmp_exec)
            else {
                active.idx = active.idx.saturating_add(1);
                continue;
            };
            let exe_clean = sanitize_path_text(target_lossy.as_ref(), MAX_EXE_LEN);
            let cd_key = format!("{kind}:{pid}:{exe_clean}");
            if self.in_cooldown(&cd_key, now_ms) || self.has_pending_cd(&cd_key) {
                active.idx = active.idx.saturating_add(1);
                continue;
            }
            // Enforce pending cap BEFORE reading metadata files or constructing an AgentEvent.
            if self.pending.len() >= MAX_PENDING_ALERTS {
                self.overflow_count = self.overflow_count.saturating_add(1);
                self.sweep.pids = Some(active);
                return StageProgress::Paused;
            }
            let identity_stable = std::fs::symlink_metadata(&pid_dir)
                .ok()
                .is_some_and(|m| m.is_dir() && !m.file_type().is_symlink() && m.dev() == dir_dev && m.ino() == dir_ino);
            active.active_meta = Some(ActivePidMeta {
                pid,
                pid_dir,
                dir_dev,
                dir_ino,
                raw_exe: target_path,
                observed_ms: now_ms,
                kind,
                exe_clean,
                cd_key,
                comm: None,
                uid: None,
                phase: if identity_stable { PidMetaPhase::StartComm } else { PidMetaPhase::Ready },
            });
        }
        if active.saw_more {
            self.incomplete_sweeps = self.incomplete_sweeps.saturating_add(1);
        }
        StageProgress::Done
    }

    fn step_ld_preload_stage(
        &mut self,
        now_ms: i64,
        max_bytes: usize,
        total: &mut ProcStepResult,
        should_stop: &impl Fn() -> bool,
    ) -> StageProgress {
        if !self.cfg.watch_ld_preload {
            return StageProgress::Done;
        }
        if should_stop() {
            return StageProgress::Paused;
        }
        if self.pending.len() >= MAX_PENDING_ALERTS {
            self.overflow_count = self.overflow_count.saturating_add(1);
            return StageProgress::Paused;
        }

        let observed: (LdPreloadState, usize) = if let Some(mut active) = self.sweep.ld_preload.take() {
            match continue_ld_preload(&mut active, max_bytes, &mut total.bytes, should_stop) {
                LdStreamProgress::Paused => {
                    self.sweep.ld_preload = Some(active);
                    return StageProgress::Paused;
                }
                LdStreamProgress::Done { state, entry_count } => (state, entry_count),
            }
        } else {
            let rem_bytes = max_bytes.saturating_sub(total.bytes);
            match start_ld_preload(&self.cfg.ld_preload_path, rem_bytes) {
                LdStart::Absent => {
                    self.last_ld_preload = None;
                    return StageProgress::Done;
                }
                LdStart::BudgetPause => return StageProgress::Paused,
                LdStart::Immediate(state) => (state, 0),
                LdStart::Streaming(mut active) => {
                    match continue_ld_preload(&mut active, max_bytes, &mut total.bytes, should_stop) {
                        LdStreamProgress::Paused => {
                            self.sweep.ld_preload = Some(active);
                            return StageProgress::Paused;
                        }
                        LdStreamProgress::Done { state, entry_count } => (state, entry_count),
                    }
                }
            }
        };

        let (state, entry_count) = observed;
        let changed = self.last_ld_preload.as_ref() != Some(&state);
        let (state_tag, state_id, sha_hex) = match &state {
            LdPreloadState::Symlink => ("symlink", "symlink".to_owned(), None),
            LdPreloadState::Regular { sha256, .. } => {
                let full = hex::encode(sha256);
                let prefix = full.get(..16).unwrap_or(full.as_str()).to_owned();
                ("present", prefix, Some(full))
            }
            LdPreloadState::Oversize { .. } => ("oversize", "oversize".to_owned(), None),
            LdPreloadState::Unreadable => ("unreadable", "unreadable".to_owned(), None),
        };
        let cd_key = format!("proc_ld_preload:{state_tag}:{state_id}");
        if changed && !self.in_cooldown(&cd_key, now_ms) && !self.has_pending_cd(&cd_key) {
            let obs_seq = self.next_observation_seq;
            self.next_observation_seq = self.next_observation_seq.saturating_add(1);
            let mut data = Map::from([
                ("collector_id".into(), Value::from(self.cfg.id.as_str())),
                ("kind".into(), Value::from("proc_ld_preload")),
                ("state".into(), Value::from(state_tag)),
                ("observed_ms".into(), Value::from(now_ms)),
                ("observation_seq".into(), Value::from(obs_seq)),
            ]);
            match &state {
                LdPreloadState::Regular { size_bytes, .. } => {
                    if let Some(full) = sha_hex {
                        data.insert("sha256".into(), Value::from(full));
                    }
                    data.insert("size_bytes".into(), Value::from(*size_bytes));
                    data.insert("entry_count".into(), Value::from(entry_count as u64));
                }
                LdPreloadState::Oversize { size_bytes } => {
                    data.insert("size_bytes".into(), Value::from(*size_bytes));
                }
                LdPreloadState::Symlink | LdPreloadState::Unreadable => {}
            }
            match AgentEvent::build(Source::Audit, Route::Alert, now_ms, data) {
                Ok(event) => {
                    self.pending.push_back(PendingAlert {
                        action: CommitAction::LdPreload { cd_key, state },
                        observed_ms: now_ms,
                        event,
                    });
                }
                Err(e) => return StageProgress::Error(e),
            }
        }
        StageProgress::Done
    }

    fn step_modules_stage(
        &mut self,
        now_ms: i64,
        max_bytes: usize,
        total: &mut ProcStepResult,
        should_stop: &impl Fn() -> bool,
    ) -> StageProgress {
        if !self.cfg.watch_kernel_modules {
            return StageProgress::Done;
        }
        if should_stop() {
            return StageProgress::Paused;
        }

        let mut active = match self.sweep.modules.take() {
            Some(a) => a,
            None => {
                if total.bytes >= max_bytes {
                    return StageProgress::Paused;
                }
                let modules_path = self.cfg.proc_root.join("modules");
                let file = match OpenOptions::new()
                    .read(true)
                    .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC)
                    .open(&modules_path)
                {
                    Ok(f) => f,
                    Err(_) => return StageProgress::Done,
                };
                if !file.metadata().is_ok_and(|m| m.is_file()) {
                    return StageProgress::Done;
                }
                ActiveModulesScan {
                    file: Some(file),
                    partial_line: Vec::with_capacity(128),
                    skipping_long_line: false,
                    modules: BTreeSet::new(),
                    bytes_read: 0,
                    truncated: false,
                    reconciled: false,
                    pending_new: VecDeque::new(),
                }
            }
        };

        // 3a. Stream-read `/proc/modules` directly in bounded chunks charging every actual byte read.
        if active.file.is_some() {
            let mut buf = [0u8; 4 * 1024];
            loop {
                if should_stop() {
                    self.sweep.modules = Some(active);
                    return StageProgress::Paused;
                }
                let rem_turn = max_bytes.saturating_sub(total.bytes);
                if rem_turn == 0 {
                    self.sweep.modules = Some(active);
                    return StageProgress::Paused;
                }
                let rem_cap = MAX_MODULES_BYTES.saturating_add(1).saturating_sub(active.bytes_read);
                let want = buf.len().min(rem_turn).min(rem_cap as usize);
                let Some(slice) = buf.get_mut(..want) else {
                    return StageProgress::Done;
                };
                let read_res = match active.file.as_mut() {
                    Some(f) => f.read(slice),
                    None => break,
                };
                match read_res {
                    Ok(0) => {
                        if !active.partial_line.is_empty() {
                            record_module_line(&active.partial_line, &mut active.modules, &mut active.truncated);
                            active.partial_line.clear();
                        }
                        active.file = None;
                        break;
                    }
                    Ok(n) => {
                        total.bytes = total.bytes.saturating_add(n);
                        let prev_bytes = active.bytes_read;
                        active.bytes_read = active.bytes_read.saturating_add(n as u64);
                        // Always process the in-cap prefix so observations are independent of
                        // chunk/budget boundaries, then drop any unfinished trailing line on cap.
                        let eligible = MAX_MODULES_BYTES.saturating_sub(prev_bytes).min(n as u64) as usize;
                        if eligible > 0
                            && let Some(chunk) = buf.get(..eligible)
                        {
                            feed_module_bytes(chunk, &mut active);
                        }
                        if active.bytes_read > MAX_MODULES_BYTES {
                            active.truncated = true;
                            active.partial_line.clear();
                            active.file = None;
                            break;
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => {
                        // All bytes read before the IO error remain charged in `total.bytes`.
                        return StageProgress::Done;
                    }
                }
            }
        }

        // 3b. Reconcile baseline + unloaded modules (and their cooldowns) once per completed read.
        if !active.reconciled {
            active.reconciled = true;
            if active.truncated {
                self.incomplete_sweeps = self.incomplete_sweeps.saturating_add(1);
            }
            if !self.modules_baselined {
                self.known_modules = std::mem::take(&mut active.modules);
                self.modules_baselined = true;
                return StageProgress::Done;
            }
            if !active.truncated {
                let pending_ref = &self.pending;
                let observed_ref = &active.modules;
                self.known_modules.retain(|name| {
                    observed_ref.contains(name)
                        || pending_ref
                            .iter()
                            .any(|p| matches!(&p.action, CommitAction::Module { name: pn, .. } if pn == name))
                });
                // Reconcile ALL module cooldown keys independently of `known_modules`, so a module
                // that alerted while `known_modules` was full (or after a truncated snapshot) never
                // leaves an orphaned cooldown once a complete snapshot proves it is unloaded.
                self.cooldowns.retain(|key, _| {
                    let Some(name) = key.strip_prefix("proc_kernel_module_new:") else {
                        return true;
                    };
                    observed_ref.contains(name)
                        || pending_ref
                            .iter()
                            .any(|p| matches!(&p.action, CommitAction::Module { name: pn, .. } if pn == name))
                });
            }
            let observed = std::mem::take(&mut active.modules);
            for module in observed {
                if !self.known_modules.contains(&module) {
                    active.pending_new.push_back(module);
                }
            }
        }

        // 3c. Resumable emission of remaining new-module alerts under `MAX_PENDING_ALERTS` and `should_stop`.
        while let Some(front) = active.pending_new.front() {
            if should_stop() {
                self.sweep.modules = Some(active);
                return StageProgress::Paused;
            }
            let cd_key = format!("proc_kernel_module_new:{front}");
            if self.in_cooldown(&cd_key, now_ms) || self.has_pending_cd(&cd_key) {
                let _ = active.pending_new.pop_front();
                continue;
            }
            if self.pending.len() >= MAX_PENDING_ALERTS {
                self.overflow_count = self.overflow_count.saturating_add(1);
                self.sweep.modules = Some(active);
                return StageProgress::Paused;
            }
            let Some(module) = active.pending_new.pop_front() else {
                break;
            };
            let obs_seq = self.next_observation_seq;
            self.next_observation_seq = self.next_observation_seq.saturating_add(1);
            let data = Map::from([
                ("collector_id".into(), Value::from(self.cfg.id.as_str())),
                ("kind".into(), Value::from("proc_kernel_module_new")),
                ("module".into(), Value::from(module.as_str())),
                ("observed_ms".into(), Value::from(now_ms)),
                ("observation_seq".into(), Value::from(obs_seq)),
            ]);
            match AgentEvent::build(Source::Audit, Route::Alert, now_ms, data) {
                Ok(event) => {
                    self.pending.push_back(PendingAlert {
                        action: CommitAction::Module { cd_key, name: module },
                        observed_ms: now_ms,
                        event,
                    });
                }
                Err(e) => return StageProgress::Error(e),
            }
        }
        StageProgress::Done
    }

    fn step_rootwatch_proc_stage(&mut self, now_ms: i64) -> StageProgress {
        let Some(dir) = self.cfg.rootwatch_proc_dir.clone() else {
            return StageProgress::Done;
        };
        let owner = self.cfg.rootwatch_owner;
        let Ok(Some(ident)) = crate::rootwatch_proc::stat_trusted_proc(&dir, owner) else {
            return StageProgress::Done;
        };
        if self.last_rootwatch_ident == Some(ident) {
            return StageProgress::Done;
        }
        let Ok(Some((state, actual_ident))) = crate::rootwatch_proc::read_trusted_proc(&dir, owner) else {
            return StageProgress::Done;
        };
        let age = now_ms.saturating_sub(state.written_ms);
        if !(-crate::fim_reader::AHEAD_MS..=crate::fim_reader::STALE_MS).contains(&age) {
            return StageProgress::Done;
        }
        for finding in state.findings {
            if (finding.kind == "proc_deleted_exe" && !self.cfg.watch_deleted_exe)
                || (finding.kind == "proc_tmp_exec" && !self.cfg.watch_tmp_exec)
            {
                continue;
            }
            let exe_clean = sanitize_path_text(&finding.exe, MAX_EXE_LEN);
            let cd_key = format!("{}:{}:{exe_clean}", finding.kind, finding.pid);
            if self.in_cooldown(&cd_key, now_ms) || self.has_pending_cd(&cd_key) {
                continue;
            }
            if self.pending.len() >= MAX_PENDING_ALERTS {
                self.overflow_count = self.overflow_count.saturating_add(1);
                return StageProgress::Paused;
            }
            let obs_seq = self.next_observation_seq;
            self.next_observation_seq = self.next_observation_seq.saturating_add(1);
            let mut data = Map::from([
                ("collector_id".into(), Value::from(self.cfg.id.as_str())),
                ("kind".into(), Value::from(finding.kind)),
                ("pid".into(), Value::from(u64::from(finding.pid))),
                ("exe".into(), Value::from(exe_clean)),
                ("observed_ms".into(), Value::from(state.written_ms)),
                ("observation_seq".into(), Value::from(obs_seq)),
                ("source_origin".into(), Value::from("rootwatch")),
            ]);
            if let Some(c) = finding.comm {
                data.insert("comm".into(), Value::from(c));
            }
            if let Some(u) = finding.uid {
                data.insert("uid".into(), Value::from(u64::from(u)));
            }
            if let Some(ppid) = finding.ppid {
                data.insert("ppid".into(), Value::from(u64::from(ppid)));
            }
            match AgentEvent::build(Source::Audit, Route::Alert, state.written_ms, data) {
                Ok(event) => {
                    self.pending.push_back(PendingAlert {
                        action: CommitAction::Cooldown(cd_key),
                        observed_ms: state.written_ms,
                        event,
                    });
                }
                Err(e) => return StageProgress::Error(e),
            }
        }
        self.last_rootwatch_ident = Some(actual_ident);
        StageProgress::Done
    }
}

enum StageProgress {
    Done,
    Paused,
    Error(AgentError),
}

enum LdStart {
    Absent,
    BudgetPause,
    Immediate(LdPreloadState),
    Streaming(ActiveLdPreload),
}

enum LdStreamProgress {
    Paused,
    Done { state: LdPreloadState, entry_count: usize },
}

/// Classify a `/proc/<pid>/exe` target string into a closed rule kind.
pub fn classify_exe_target(target: &str, watch_deleted: bool, watch_tmp: bool) -> Option<&'static str> {
    if target.starts_with("/memfd:") || target.starts_with("memfd:") {
        return Some("proc_memfd_exec");
    }
    if watch_deleted && target.ends_with(" (deleted)") {
        return Some("proc_deleted_exe");
    }
    if watch_tmp && (target.starts_with("/dev/shm/") || target.starts_with("/tmp/") || target.starts_with("/var/tmp/"))
    {
        return Some("proc_tmp_exec");
    }
    None
}

fn sanitize_path_text(raw: &str, max_len: usize) -> String {
    raw.chars().map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' }).take(max_len).collect()
}

fn open_regular_nofollow(path: &Path) -> Option<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    file.metadata().ok().is_some_and(|m| m.is_file()).then_some(file)
}

fn pid_identity_matches(meta: &ActivePidMeta) -> bool {
    let Ok(dir_meta) = std::fs::symlink_metadata(&meta.pid_dir) else {
        return false;
    };
    if !dir_meta.is_dir()
        || dir_meta.file_type().is_symlink()
        || dir_meta.dev() != meta.dir_dev
        || dir_meta.ino() != meta.dir_ino
    {
        return false;
    }
    std::fs::read_link(meta.pid_dir.join("exe")).ok().is_some_and(|p| p == meta.raw_exe)
}

fn parse_comm_bytes(raw: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(raw);
    let s: String = text.trim().chars().filter(|c| c.is_ascii_graphic() || *c == ' ').take(64).collect();
    (!s.is_empty()).then_some(s)
}

fn parse_uid_bytes(raw: &[u8], complete_eof: bool) -> Option<u32> {
    let scan = if complete_eof {
        raw
    } else {
        // When `MAX_STATUS_BYTES` was reached before EOF, scan only complete `\n`-terminated lines
        // so a numeric UID split across the byte cap is never misparsed.
        let last_nl = raw.iter().rposition(|&b| b == b'\n')?;
        raw.get(..=last_nl)?
    };
    for line in scan.split(|&b| b == b'\n') {
        if let Some(rest) = line.strip_prefix(b"Uid:") {
            let token = rest.split(|b| b.is_ascii_whitespace()).find(|s| !s.is_empty())?;
            return std::str::from_utf8(token).ok()?.parse::<u32>().ok();
        }
    }
    None
}

/// Resumable chunked reader for `/proc/<pid>/comm` and `/proc/<pid>/status`.
/// Verifies process directory identity `(dev, ino)` and `exe` target before and after opening each
/// metadata file so PID reuse or `execve` across a pause can never attribute replacement-process
/// metadata to the original observation. Non-interrupted read errors discard incomplete buffers
/// while preserving every byte charged to `bytes_used`. Returns `true` when ready to emit.
fn step_pid_meta(
    meta: &mut ActivePidMeta,
    max_bytes: usize,
    bytes_used: &mut usize,
    should_stop: &impl Fn() -> bool,
) -> bool {
    let mut chunk_buf = [0u8; 1024];
    loop {
        if matches!(meta.phase, PidMetaPhase::Ready) {
            return true;
        }
        if should_stop() {
            return false;
        }
        let rem_turn = max_bytes.saturating_sub(*bytes_used);
        if rem_turn == 0 {
            return false;
        }
        let phase = std::mem::replace(&mut meta.phase, PidMetaPhase::Ready);
        match phase {
            PidMetaPhase::StartComm => {
                if !pid_identity_matches(meta) {
                    meta.phase = PidMetaPhase::Ready;
                    return true;
                }
                match open_regular_nofollow(&meta.pid_dir.join("comm")) {
                    Some(file) if pid_identity_matches(meta) => {
                        meta.phase = PidMetaPhase::Comm { file, buf: Vec::new() };
                    }
                    Some(_) => {
                        // Process exited or PID was reused while opening `comm`; omit remaining metadata.
                        meta.phase = PidMetaPhase::Ready;
                        return true;
                    }
                    None => {
                        meta.phase = PidMetaPhase::StartStatus;
                    }
                }
            }
            PidMetaPhase::Comm { mut file, mut buf } => {
                let rem_cap = (MAX_COMM_BYTES as usize).saturating_sub(buf.len());
                if rem_cap == 0 {
                    meta.comm = parse_comm_bytes(&buf);
                    meta.phase = PidMetaPhase::StartStatus;
                    continue;
                }
                let want = chunk_buf.len().min(rem_turn).min(rem_cap);
                let Some(slice) = chunk_buf.get_mut(..want) else {
                    meta.phase = PidMetaPhase::StartStatus;
                    continue;
                };
                match file.read(slice) {
                    Ok(0) => {
                        meta.comm = parse_comm_bytes(&buf);
                        meta.phase = PidMetaPhase::StartStatus;
                    }
                    Ok(n) => {
                        *bytes_used = bytes_used.saturating_add(n);
                        if let Some(chunk) = chunk_buf.get(..n) {
                            buf.extend_from_slice(chunk);
                        }
                        if buf.len() >= MAX_COMM_BYTES as usize {
                            meta.comm = parse_comm_bytes(&buf);
                            meta.phase = PidMetaPhase::StartStatus;
                        } else {
                            meta.phase = PidMetaPhase::Comm { file, buf };
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => {
                        meta.phase = PidMetaPhase::Comm { file, buf };
                    }
                    Err(_) => {
                        // Discard incomplete `comm` bytes on read error while keeping charged bytes.
                        meta.comm = None;
                        meta.phase = PidMetaPhase::StartStatus;
                    }
                }
            }
            PidMetaPhase::StartStatus => {
                if !pid_identity_matches(meta) {
                    meta.phase = PidMetaPhase::Ready;
                    return true;
                }
                match open_regular_nofollow(&meta.pid_dir.join("status")) {
                    Some(file) if pid_identity_matches(meta) => {
                        meta.phase = PidMetaPhase::Status { file, buf: Vec::new() };
                    }
                    _ => {
                        meta.phase = PidMetaPhase::Ready;
                        return true;
                    }
                }
            }
            PidMetaPhase::Status { mut file, mut buf } => {
                let rem_cap = (MAX_STATUS_BYTES as usize).saturating_sub(buf.len());
                if rem_cap == 0 {
                    meta.uid = parse_uid_bytes(&buf, false);
                    meta.phase = PidMetaPhase::Ready;
                    return true;
                }
                let want = chunk_buf.len().min(rem_turn).min(rem_cap);
                let Some(slice) = chunk_buf.get_mut(..want) else {
                    meta.phase = PidMetaPhase::Ready;
                    return true;
                };
                match file.read(slice) {
                    Ok(0) => {
                        meta.uid = parse_uid_bytes(&buf, true);
                        meta.phase = PidMetaPhase::Ready;
                        return true;
                    }
                    Ok(n) => {
                        *bytes_used = bytes_used.saturating_add(n);
                        if let Some(chunk) = chunk_buf.get(..n) {
                            buf.extend_from_slice(chunk);
                        }
                        if buf.len() >= MAX_STATUS_BYTES as usize {
                            meta.uid = parse_uid_bytes(&buf, false);
                            meta.phase = PidMetaPhase::Ready;
                            return true;
                        }
                        meta.phase = PidMetaPhase::Status { file, buf };
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => {
                        meta.phase = PidMetaPhase::Status { file, buf };
                    }
                    Err(_) => {
                        // Discard incomplete `status` bytes on read error while keeping charged bytes.
                        meta.uid = None;
                        meta.phase = PidMetaPhase::Ready;
                        return true;
                    }
                }
            }
            PidMetaPhase::Ready => return true,
        }
    }
}

fn start_ld_preload(path: &Path, rem_bytes: usize) -> LdStart {
    let examined = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return LdStart::Absent,
        Err(_) => return LdStart::Immediate(LdPreloadState::Unreadable),
    };
    if examined.file_type().is_symlink() {
        return LdStart::Immediate(LdPreloadState::Symlink);
    }
    if !examined.is_file() {
        return LdStart::Immediate(LdPreloadState::Unreadable);
    }
    if examined.len() > MAX_LD_PRELOAD_BYTES {
        return LdStart::Immediate(LdPreloadState::Oversize { size_bytes: examined.len() });
    }
    if rem_bytes == 0 {
        return LdStart::BudgetPause;
    }
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(_) => return LdStart::Immediate(LdPreloadState::Unreadable),
    };
    let Ok(opened) = file.metadata() else {
        return LdStart::Immediate(LdPreloadState::Unreadable);
    };
    if !opened.is_file() || (opened.dev(), opened.ino()) != (examined.dev(), examined.ino()) {
        return LdStart::Immediate(LdPreloadState::Unreadable);
    }
    LdStart::Streaming(ActiveLdPreload {
        file,
        hasher: Sha256::new(),
        bytes_read: 0,
        entry_count: 0,
        line_state: LineEntryState::Start,
    })
}

fn continue_ld_preload(
    active: &mut ActiveLdPreload,
    max_bytes: usize,
    bytes_used: &mut usize,
    should_stop: &impl Fn() -> bool,
) -> LdStreamProgress {
    let mut buf = [0u8; 1024];
    loop {
        if should_stop() {
            return LdStreamProgress::Paused;
        }
        let rem_turn = max_bytes.saturating_sub(*bytes_used);
        if rem_turn == 0 {
            return LdStreamProgress::Paused;
        }
        let rem_cap = MAX_LD_PRELOAD_BYTES.saturating_add(1).saturating_sub(active.bytes_read);
        let want = buf.len().min(rem_turn).min(rem_cap as usize);
        let Some(slice) = buf.get_mut(..want) else {
            return LdStreamProgress::Done { state: LdPreloadState::Unreadable, entry_count: 0 };
        };
        match active.file.read(slice) {
            Ok(0) => {
                let digest = active.hasher.clone().finalize();
                let mut sha256 = [0u8; 32];
                sha256.copy_from_slice(&digest);
                return LdStreamProgress::Done {
                    state: LdPreloadState::Regular { sha256, size_bytes: active.bytes_read },
                    entry_count: active.entry_count,
                };
            }
            Ok(n) => {
                *bytes_used = bytes_used.saturating_add(n);
                active.bytes_read = active.bytes_read.saturating_add(n as u64);
                if active.bytes_read > MAX_LD_PRELOAD_BYTES {
                    return LdStreamProgress::Done {
                        state: LdPreloadState::Oversize { size_bytes: active.bytes_read },
                        entry_count: 0,
                    };
                }
                if let Some(chunk) = buf.get(..n) {
                    active.hasher.update(chunk);
                    for &b in chunk {
                        if b == b'\n' {
                            active.line_state = LineEntryState::Start;
                        } else if active.line_state == LineEntryState::Start {
                            if b.is_ascii_whitespace() {
                                continue;
                            } else if b == b'#' {
                                active.line_state = LineEntryState::Comment;
                            } else {
                                active.entry_count = active.entry_count.saturating_add(1);
                                active.line_state = LineEntryState::Counted;
                            }
                        }
                    }
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => {
                return LdStreamProgress::Done { state: LdPreloadState::Unreadable, entry_count: 0 };
            }
        }
    }
}

fn valid_module_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn feed_module_bytes(chunk: &[u8], active: &mut ActiveModulesScan) {
    for &b in chunk {
        if b == b'\n' {
            record_module_line(&active.partial_line, &mut active.modules, &mut active.truncated);
            active.partial_line.clear();
            active.skipping_long_line = false;
        } else if !active.skipping_long_line {
            if active.partial_line.len() < MAX_MODULE_LINE_BYTES {
                active.partial_line.push(b);
            } else {
                active.skipping_long_line = true;
            }
        }
    }
}

fn record_module_line(line: &[u8], modules: &mut BTreeSet<String>, truncated: &mut bool) {
    if let Ok(text) = std::str::from_utf8(line)
        && let Some(name) = text.split_whitespace().next()
        && valid_module_name(name)
    {
        if modules.len() < MAX_TRACKED_MODULES {
            modules.insert(name.to_owned());
        } else if !modules.contains(name) {
            *truncated = true;
        }
    }
}

/// Parse bounded kernel module names from Linux `/proc/modules` text.
pub fn parse_proc_modules(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        if out.len() >= MAX_TRACKED_MODULES {
            break;
        }
        let Some(name) = line.split_whitespace().next() else { continue };
        if valid_module_name(name) {
            out.push(name.to_owned());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Admission;
    use std::os::unix::fs::symlink;

    #[derive(Default)]
    struct MemSink {
        events: Vec<AgentEvent>,
        full: bool,
    }
    impl EventSink for MemSink {
        fn admit(&mut self, events: &[AgentEvent]) -> Result<Admission, SinkError> {
            if self.full {
                return Err(SinkError::Full);
            }
            self.events.extend(events.iter().cloned());
            Ok(Admission { accepted: events.len(), duplicates: 0 })
        }
    }

    fn parse_data(e: &AgentEvent) -> Value {
        spud_proto::strict::parse(e.encoded(), &spud_proto::strict::Limits::EVENT).unwrap().get("data").unwrap().clone()
    }

    #[test]
    fn config_defaults_off_and_rejects_bad_ranges() {
        let off: ProcWatchSectionConfig = toml::from_str("").unwrap();
        assert!(!off.active());
        assert!(off.validate().is_ok());

        let bad_pids: ProcWatchSectionConfig = toml::from_str("enabled = true\nmax_pids_per_sweep = 99999\n").unwrap();
        assert!(bad_pids.validate().is_err());

        let bad_id: ProcWatchSectionConfig = toml::from_str("enabled = true\ncollector_id = '../bad'\n").unwrap();
        assert!(bad_id.validate().is_err());
    }

    #[test]
    fn detects_memfd_deleted_tmp_ld_preload_and_new_kernel_module_with_spool_retry() {
        let dir = tempfile::tempdir().unwrap();
        let proc_root = dir.path().join("proc");
        let ld_preload = dir.path().join("ld.so.preload");
        std::fs::create_dir_all(proc_root.join("1001")).unwrap();
        std::fs::create_dir_all(proc_root.join("1002")).unwrap();
        std::fs::create_dir_all(proc_root.join("1003")).unwrap();
        std::fs::create_dir_all(proc_root.join("1004")).unwrap();

        // Synthetic /proc/<pid>/exe links (memfd, deleted, /dev/shm, benign).
        symlink("/memfd:payload (deleted)", proc_root.join("1001/exe")).unwrap();
        std::fs::write(proc_root.join("1001/comm"), "python3\n").unwrap();
        std::fs::write(proc_root.join("1001/status"), "Name:\tpython3\nUid:\t1000\t1000\t1000\t1000\n").unwrap();

        symlink("/usr/local/bin/dropper (deleted)", proc_root.join("1002/exe")).unwrap();
        symlink("/dev/shm/miner", proc_root.join("1003/exe")).unwrap();
        symlink("/usr/bin/sshd", proc_root.join("1004/exe")).unwrap();

        // Initial /proc/modules baseline (must NOT alert on sweep 1).
        std::fs::write(proc_root.join("modules"), "ext4 1024 1 - Live 0x0\noverlay 2048 0 - Live 0x0\n").unwrap();

        // /etc/ld.so.preload regular file present on sweep 1.
        std::fs::write(&ld_preload, "# comment\n/tmp/libevil.so\n").unwrap();

        let mut cfg = ProcWatchConfig::production("proc_watch");
        cfg.proc_root = proc_root.clone();
        cfg.ld_preload_path = ld_preload.clone();
        let mut col = ProcWatchCollector::new(cfg);

        // Sweep 1 with full spool: alerts queue without losing ld_preload state, and comm/status bytes are charged.
        let mut sink = MemSink { events: Vec::new(), full: true };
        let res = col.step_bounded(&mut sink, 1_000_000, 64, 65536, || false);
        assert!(res.error.is_some());
        assert_eq!(col.pending_count(), 4, "expected memfd + deleted + tmp + ld_preload queued");
        assert!(res.bytes > 0, "comm, status, ld.so.preload, and /proc/modules bytes must be charged");
        assert!(sink.events.is_empty());

        // Drain once spool recovers.
        sink.full = false;
        let accepted = col.step(&mut sink, 1_005_000).unwrap();
        assert_eq!(accepted, 4);
        assert_eq!(col.pending_count(), 0);
        let parsed1: Vec<Value> = sink.events.iter().map(parse_data).collect();
        let kinds: Vec<&str> = parsed1.iter().filter_map(|d| d.get("kind").and_then(Value::as_str)).collect();
        assert!(kinds.contains(&"proc_memfd_exec"));
        assert!(kinds.contains(&"proc_deleted_exe"));
        assert!(kinds.contains(&"proc_tmp_exec"));
        assert!(kinds.contains(&"proc_ld_preload"));
        // Verify /etc/ld.so.preload content is NEVER leaked into the alert and entry_count excludes comments.
        let (ld_idx, ld_data) = parsed1
            .iter()
            .enumerate()
            .find(|(_, d)| d.get("kind").and_then(Value::as_str) == Some("proc_ld_preload"))
            .unwrap();
        let encoded = String::from_utf8_lossy(sink.events[ld_idx].encoded());
        assert!(!encoded.contains("libevil.so"), "ld.so.preload raw contents must never leave host");
        assert!(ld_data.get("sha256").and_then(Value::as_str).is_some_and(|h| h.len() == 64));
        assert_eq!(ld_data.get("entry_count").and_then(Value::as_u64), Some(1));

        // Sweep 2 immediately inside cooldown with no new modules -> 0 new alerts.
        sink.events.clear();
        assert_eq!(col.step(&mut sink, 1_010_000).unwrap(), 0);

        // Load a new kernel module + replace ld.so.preload with a symlink -> 2 new alerts!
        std::fs::write(
            proc_root.join("modules"),
            "ext4 1024 1 - Live 0x0\noverlay 2048 0 - Live 0x0\nrootkit_lkm 4096 0 - Live 0x0\n",
        )
        .unwrap();
        std::fs::remove_file(&ld_preload).unwrap();
        symlink("/tmp/hijack.so", &ld_preload).unwrap();

        let accepted2 = col.step(&mut sink, 1_020_000).unwrap();
        assert_eq!(accepted2, 2);
        let parsed2: Vec<Value> = sink.events.iter().map(parse_data).collect();
        let kinds2: Vec<&str> = parsed2.iter().filter_map(|d| d.get("kind").and_then(Value::as_str)).collect();
        assert!(kinds2.contains(&"proc_kernel_module_new"));
        assert!(kinds2.contains(&"proc_ld_preload"));
        let mod_data =
            parsed2.iter().find(|d| d.get("kind").and_then(Value::as_str) == Some("proc_kernel_module_new")).unwrap();
        assert_eq!(mod_data.get("module").and_then(Value::as_str), Some("rootkit_lkm"));
    }

    #[test]
    fn reconciles_unloaded_modules_and_cooldowns_so_admitted_reload_within_cooldown_alerts() {
        let dir = tempfile::tempdir().unwrap();
        let proc_root = dir.path().join("proc");
        let ld_preload = dir.path().join("ld.so.preload");
        std::fs::create_dir_all(&proc_root).unwrap();
        std::fs::write(proc_root.join("modules"), "ext4 1024 1 - Live 0x0\n").unwrap();

        let mut cfg = ProcWatchConfig::production("proc_watch");
        cfg.proc_root = proc_root.clone();
        cfg.ld_preload_path = ld_preload;
        cfg.watch_ld_preload = false;
        cfg.cooldown_ms = 300_000;
        let mut col = ProcWatchCollector::new(cfg);
        let mut sink = MemSink::default();

        // Sweep 1: silent baseline with ext4.
        assert_eq!(col.step(&mut sink, 1_000_000).unwrap(), 0);
        assert_eq!(col.known_module_count(), 1);

        // Sweep 2: load transient_lkm -> admits alert AND records cooldown!
        std::fs::write(proc_root.join("modules"), "ext4 1024 1 - Live 0x0\ntransient_lkm 2048 0 - Live 0x0\n").unwrap();
        assert_eq!(col.step(&mut sink, 1_010_000).unwrap(), 1);
        assert_eq!(col.known_module_count(), 2);

        // Sweep 3 (10s later, well inside 300s cooldown): unload transient_lkm -> clears known + cooldown!
        std::fs::write(proc_root.join("modules"), "ext4 1024 1 - Live 0x0\n").unwrap();
        assert_eq!(col.step(&mut sink, 1_020_000).unwrap(), 0);
        assert_eq!(col.known_module_count(), 1);

        // Sweep 4 (20s after initial alert, STILL inside 300s cooldown): reload transient_lkm -> MUST alert again!
        sink.events.clear();
        std::fs::write(proc_root.join("modules"), "ext4 1024 1 - Live 0x0\ntransient_lkm 2048 0 - Live 0x0\n").unwrap();
        assert_eq!(col.step(&mut sink, 1_030_000).unwrap(), 1, "reloaded admitted module must alert within cooldown");
        assert_eq!(parse_data(&sink.events[0]).get("module").and_then(Value::as_str), Some("transient_lkm"));
    }

    #[test]
    fn enforces_pre_allocation_pending_cap_and_resumes_pids_and_small_budget_streams() {
        let dir = tempfile::tempdir().unwrap();
        let proc_root = dir.path().join("proc");
        let ld_preload = dir.path().join("ld.so.preload");
        std::fs::create_dir_all(&proc_root).unwrap();

        // Create 520 suspicious PIDs (> MAX_PENDING_ALERTS = 512).
        for pid in 2000..2520u32 {
            let pdir = proc_root.join(pid.to_string());
            std::fs::create_dir_all(&pdir).unwrap();
            symlink(format!("/memfd:stage_{pid} (deleted)"), pdir.join("exe")).unwrap();
        }

        let mut cfg = ProcWatchConfig::production("proc_watch");
        cfg.proc_root = proc_root.clone();
        cfg.ld_preload_path = ld_preload.clone();
        cfg.watch_ld_preload = false;
        cfg.watch_kernel_modules = false;
        let mut col = ProcWatchCollector::new(cfg);

        // With full spool, pending stops at exactly MAX_PENDING_ALERTS (512), records overflow, and sets more = true.
        let mut sink = MemSink { events: Vec::new(), full: true };
        let res1 = col.step_bounded(&mut sink, 1_000_000, 1024, 2 * 1024 * 1024, || false);
        assert_eq!(col.pending_count(), MAX_PENDING_ALERTS);
        assert_eq!(col.overflow_count, 1);
        assert!(res1.more);

        // Recover spool: next step drains 512 AND resumes from PID 2512..2520 so all 520 alert with zero drops!
        sink.full = false;
        let res2 = col.step_bounded(&mut sink, 1_005_000, 1024, 2 * 1024 * 1024, || false);
        assert!(res2.error.is_none());
        assert!(!res2.more);
        assert_eq!(col.pending_count(), 0);
        assert_eq!(sink.events.len(), 520, "resumed sweep must deliver all 520 distinct PIDs without silent drops");

        // Verify streaming /etc/ld.so.preload and /proc/modules complete cleanly under tiny repeated byte budgets.
        let dir2 = tempfile::tempdir().unwrap();
        let proc2 = dir2.path().join("proc");
        let ld2 = dir2.path().join("ld.so.preload");
        std::fs::create_dir_all(&proc2).unwrap();
        let mut mods = String::new();
        for i in 0..40u32 {
            mods.push_str(&format!("mod_{i:02} 4096 0 - Live 0x00000000\n"));
        }
        std::fs::write(proc2.join("modules"), &mods).unwrap();
        std::fs::write(&ld2, "/lib/a.so\n/lib/b.so\n/lib/c.so\n/lib/d.so\n/lib/e.so\n/lib/f.so\n").unwrap();

        let mut cfg2 = ProcWatchConfig::production("proc_watch");
        cfg2.proc_root = proc2;
        cfg2.ld_preload_path = ld2;
        let mut col2 = ProcWatchCollector::new(cfg2);
        let mut sink2 = MemSink::default();
        let mut turns = 0usize;
        loop {
            turns += 1;
            assert!(turns <= 64, "small-budget streaming must converge cleanly");
            // 512 bytes per turn is smaller than /proc/modules (~1.2 KiB) yet large enough to admit one event.
            let r = col2.step_bounded(&mut sink2, 2_000_000 + turns as i64 * 100, 8, 512, || false);
            assert!(r.error.is_none());
            assert!(r.bytes <= 512, "turn {turns} exceeded 512B budget: {}", r.bytes);
            if !r.more {
                break;
            }
        }
        assert!(turns >= 4, "expected multi-turn streaming across 512B budgets, took {turns}");
        assert_eq!(col2.known_module_count(), 40);
        assert_eq!(sink2.events.len(), 1, "ld.so.preload alert emitted cleanly under small turn budgets");
    }

    #[test]
    fn pid_metadata_continuation_module_cap_alignment_and_full_baseline_cooldown_reconcile() {
        // 1. Repeated short deadlines interrupting a multi-chunk `/proc/<pid>/status` read (plus
        //    process exit mid-pause) MUST converge and deliver the original observation once.
        let dir = tempfile::tempdir().unwrap();
        let proc_root = dir.path().join("proc");
        let pdir = proc_root.join("4242");
        std::fs::create_dir_all(&pdir).unwrap();
        symlink("/memfd:transient_stage (deleted)", pdir.join("exe")).unwrap();
        std::fs::write(pdir.join("comm"), "stealth\n").unwrap();
        let mut status = "Name:\tstealth\n".to_owned();
        for i in 0..80u32 {
            status.push_str(&format!("Padding{i:02}:\t{}\n", "x".repeat(24)));
        }
        status.push_str("Uid:\t1337\t1337\t1337\t1337\n");
        assert!(status.len() > 2500 && status.len() < MAX_STATUS_BYTES as usize);
        std::fs::write(pdir.join("status"), &status).unwrap();

        let mut cfg = ProcWatchConfig::production("proc_watch");
        cfg.proc_root = proc_root.clone();
        cfg.ld_preload_path = dir.path().join("ld.so.preload");
        cfg.watch_ld_preload = false;
        cfg.watch_kernel_modules = false;
        let mut col = ProcWatchCollector::new(cfg);
        let mut sink = MemSink::default();

        // Interrupt after every 3 `should_stop` checks (forcing multiple pauses inside `status`!).
        let mut turns = 0usize;
        let mut removed_exe = false;
        loop {
            turns += 1;
            assert!(turns <= 32, "repeated short deadlines must still converge");
            let checks = std::cell::Cell::new(0usize);
            let r = col.step_bounded(&mut sink, 1_000_000 + turns as i64 * 50, 8, 1024, || {
                let n = checks.get() + 1;
                checks.set(n);
                n >= 4
            });
            assert!(r.error.is_none());
            assert!(r.bytes <= 1024);
            // Simulate the process exiting mid-`status` read once `status` has been verified and opened!
            if !removed_exe
                && col.sweep.pids.as_ref().is_some_and(|p| {
                    matches!(p.active_meta.as_ref().map(|m| &m.phase), Some(PidMetaPhase::Status { .. }))
                })
            {
                std::fs::remove_file(pdir.join("exe")).unwrap();
                removed_exe = true;
            }
            if !r.more {
                break;
            }
        }
        assert!(removed_exe, "expected pause mid-metadata read before process exit");
        assert!(turns >= 3, "multi-chunk status under 1 KiB cap should span >=3 turns, took {turns}");
        assert_eq!(sink.events.len(), 1, "original classified observation must be delivered exactly once");
        let ev = parse_data(&sink.events[0]);
        assert_eq!(ev.get("pid").and_then(Value::as_u64), Some(4242));
        assert_eq!(
            ev.get("observed_ms").and_then(Value::as_i64),
            Some(1_000_050),
            "must preserve original observed_ms"
        );
        assert_eq!(ev.get("comm").and_then(Value::as_str), Some("stealth"));
        assert_eq!(ev.get("uid").and_then(Value::as_u64), Some(1337));

        // 1b. PID directory replacement (PID reuse) during a pause BEFORE `StartComm` or BEFORE
        //     `StartStatus` MUST deliver exactly one original observation with original
        //     `observed_ms` and ZERO replacement-process metadata.
        let dir_reuse = tempfile::tempdir().unwrap();
        let proc_reuse = dir_reuse.path().join("proc");
        let p5151 = proc_reuse.join("5151");
        std::fs::create_dir_all(&p5151).unwrap();
        symlink("/memfd:orig_5151 (deleted)", p5151.join("exe")).unwrap();
        std::fs::write(p5151.join("comm"), "orig_5151\n").unwrap();
        std::fs::write(p5151.join("status"), "Uid:\t1001\t1001\t1001\t1001\n").unwrap();

        let mut cfg_r1 = ProcWatchConfig::production("proc_watch");
        cfg_r1.proc_root = proc_reuse.clone();
        cfg_r1.ld_preload_path = dir_reuse.path().join("ld.so.preload");
        cfg_r1.watch_ld_preload = false;
        cfg_r1.watch_kernel_modules = false;
        let mut col_r1 = ProcWatchCollector::new(cfg_r1);
        let mut sink_r1 = MemSink::default();

        // Pause at `StartComm` (0-byte budget classifies `exe`, parks before opening `comm`).
        let rr1 = col_r1.step_bounded(&mut sink_r1, 5_000_000, 8, 0, || false);
        assert!(rr1.more);
        assert!(matches!(
            col_r1.sweep.pids.as_ref().and_then(|p| p.active_meta.as_ref()).map(|m| &m.phase),
            Some(PidMetaPhase::StartComm)
        ));
        // Replace `/proc/5151` directory (keep old dir renamed away so the new dir gets a fresh inode).
        std::fs::rename(&p5151, dir_reuse.path().join("retired_5151")).unwrap();
        std::fs::create_dir_all(&p5151).unwrap();
        symlink("/usr/bin/sleep", p5151.join("exe")).unwrap();
        std::fs::write(p5151.join("comm"), "innocent_worker\n").unwrap();
        std::fs::write(p5151.join("status"), "Uid:\t0\t0\t0\t0\n").unwrap();

        let rr2 = col_r1.step_bounded(&mut sink_r1, 5_050_000, 8, 8192, || false);
        assert!(rr2.error.is_none());
        assert!(!rr2.more);
        assert_eq!(sink_r1.events.len(), 1);
        let ev_r1 = parse_data(&sink_r1.events[0]);
        assert_eq!(ev_r1.get("pid").and_then(Value::as_u64), Some(5151));
        assert_eq!(ev_r1.get("exe").and_then(Value::as_str), Some("/memfd:orig_5151 (deleted)"));
        assert_eq!(ev_r1.get("observed_ms").and_then(Value::as_i64), Some(5_000_000));
        assert!(ev_r1.get("comm").is_none(), "replacement comm must not attach after PID reuse");
        assert!(ev_r1.get("uid").is_none(), "replacement uid must not attach after PID reuse");

        // Subcase 1b-ii: Pause after verified `comm` finishes, right before `StartStatus` opens `status`.
        let dir_reuse2 = tempfile::tempdir().unwrap();
        let proc_reuse2 = dir_reuse2.path().join("proc");
        let p5252 = proc_reuse2.join("5252");
        std::fs::create_dir_all(&p5252).unwrap();
        symlink("/memfd:orig_5252 (deleted)", p5252.join("exe")).unwrap();
        std::fs::write(p5252.join("comm"), "orig_proc\n").unwrap(); // 10 bytes
        std::fs::write(p5252.join("status"), "Uid:\t2002\t2002\t2002\t2002\n").unwrap();

        let mut cfg_r2 = ProcWatchConfig::production("proc_watch");
        cfg_r2.proc_root = proc_reuse2.clone();
        cfg_r2.ld_preload_path = dir_reuse2.path().join("ld.so.preload");
        cfg_r2.watch_ld_preload = false;
        cfg_r2.watch_kernel_modules = false;
        let mut col_r2 = ProcWatchCollector::new(cfg_r2);
        let mut sink_r2 = MemSink::default();

        // 10-byte budget reads all 10 bytes of `comm` from the verified original FD, then pauses
        // before EOF/`StartStatus` (`rem_turn == 0`).
        let rs1 = col_r2.step_bounded(&mut sink_r2, 6_000_000, 8, 10, || false);
        assert!(rs1.more);
        assert!(matches!(
            col_r2.sweep.pids.as_ref().and_then(|p| p.active_meta.as_ref()).map(|m| &m.phase),
            Some(PidMetaPhase::Comm { .. })
        ));
        std::fs::rename(&p5252, dir_reuse2.path().join("retired_5252")).unwrap();
        std::fs::create_dir_all(&p5252).unwrap();
        symlink("/usr/sbin/cron", p5252.join("exe")).unwrap();
        std::fs::write(p5252.join("comm"), "cron\n").unwrap();
        std::fs::write(p5252.join("status"), "Uid:\t0\t0\t0\t0\n").unwrap();

        let rs2 = col_r2.step_bounded(&mut sink_r2, 6_050_000, 8, 8192, || false);
        assert!(rs2.error.is_none());
        assert!(!rs2.more);
        assert_eq!(sink_r2.events.len(), 1);
        let ev_r2 = parse_data(&sink_r2.events[0]);
        assert_eq!(ev_r2.get("pid").and_then(Value::as_u64), Some(5252));
        assert_eq!(ev_r2.get("observed_ms").and_then(Value::as_i64), Some(6_000_000));
        assert_eq!(ev_r2.get("comm").and_then(Value::as_str), Some("orig_proc"));
        assert!(ev_r2.get("uid").is_none(), "replacement uid must not attach after PID reuse");

        // Subcase 1b-iii: Cap-truncated `Uid:` line must not parse partial digits.
        assert_eq!(parse_uid_bytes(b"Name:\tx\nUid:\t10", false), None);
        assert_eq!(parse_uid_bytes(b"Name:\tx\nUid:\t10\n", false), Some(10));
        assert_eq!(parse_uid_bytes(b"Name:\tx\nUid:\t10", true), Some(10));

        // 2. Module byte-cap crossing must produce identical in-cap observations across arbitrary
        //    supervisor byte budgets (no chunk-alignment data loss).
        let dir2 = tempfile::tempdir().unwrap();
        let proc2 = dir2.path().join("proc");
        std::fs::create_dir_all(&proc2).unwrap();
        let mut big_mods = String::new();
        let mut idx = 0u32;
        while big_mods.len() <= MAX_MODULES_BYTES as usize + 512 {
            // 135-byte lines so >262 KiB spans ~1950 modules (< MAX_TRACKED_MODULES = 2048).
            big_mods.push_str(&format!("capmod_{idx:04} 4096 0 - Live 0x00000000 {}\n", "a".repeat(95)));
            idx += 1;
        }
        std::fs::write(proc2.join("modules"), &big_mods).unwrap();

        let make_col = || {
            let mut c = ProcWatchConfig::production("proc_watch");
            c.proc_root = proc2.clone();
            c.ld_preload_path = dir2.path().join("ld.so.preload");
            c.watch_ld_preload = false;
            ProcWatchCollector::new(c)
        };
        let mut col_full = make_col();
        let mut sink_full = MemSink::default();
        assert_eq!(col_full.step(&mut sink_full, 2_000_000).unwrap(), 0);
        assert_eq!(col_full.incomplete_sweeps, 1);

        let mut col_chunked = make_col();
        let mut sink_chunked = MemSink::default();
        let mut cturns = 0usize;
        loop {
            cturns += 1;
            assert!(cturns <= 600);
            let r = col_chunked.step_bounded(&mut sink_chunked, 2_000_000, 16, 777, || false);
            assert!(r.error.is_none());
            assert!(r.bytes <= 777);
            if !r.more {
                break;
            }
        }
        assert_eq!(col_chunked.incomplete_sweeps, 1);
        assert_eq!(
            col_chunked.known_modules, col_full.known_modules,
            "in-cap module observations must match identically across misaligned chunk boundaries"
        );
        assert!(col_full.known_modules.len() > 1_800);

        // 3. Full baseline (2,048 modules) + truncated snapshot alerting new module (not inserted
        //    into baseline) + complete unload + reload within cooldown MUST alert again!
        let dir3 = tempfile::tempdir().unwrap();
        let proc3 = dir3.path().join("proc");
        std::fs::create_dir_all(&proc3).unwrap();
        let mut base_mods = String::new();
        for i in 0..MAX_TRACKED_MODULES {
            base_mods.push_str(&format!("base_{i:04} 4096 0 - Live 0x0\n"));
        }
        std::fs::write(proc3.join("modules"), &base_mods).unwrap();
        let mut cfg3 = ProcWatchConfig::production("proc_watch");
        cfg3.proc_root = proc3.clone();
        cfg3.ld_preload_path = dir3.path().join("ld.so.preload");
        cfg3.watch_ld_preload = false;
        cfg3.cooldown_ms = 300_000;
        let mut col3 = ProcWatchCollector::new(cfg3);
        let mut sink3 = MemSink::default();

        // Sweep 1: fill baseline to exact capacity (2,048).
        assert_eq!(col3.step(&mut sink3, 3_000_000).unwrap(), 0);
        assert_eq!(col3.known_module_count(), MAX_TRACKED_MODULES);

        // Sweep 2: truncated snapshot containing `orphan_lkm` at the top -> alerts and records
        // cooldown even though `known_modules` is full (so `orphan_lkm` is NOT in `known_modules`).
        let mut trunc_mods = "orphan_lkm 4096 0 - Live 0x0\n".to_owned();
        trunc_mods.push_str(&base_mods);
        while trunc_mods.len() <= MAX_MODULES_BYTES as usize + 128 {
            trunc_mods.push_str("pad_tail 4096 0 - Live 0x00000000000000000000000000000000\n");
        }
        std::fs::write(proc3.join("modules"), &trunc_mods).unwrap();
        assert_eq!(col3.step(&mut sink3, 3_010_000).unwrap(), 1);
        assert!(!col3.known_modules.contains("orphan_lkm"));
        assert!(col3.cooldowns.contains_key("proc_kernel_module_new:orphan_lkm"));

        // Sweep 3 (10s later, inside 300s cooldown): complete snapshot proving `orphan_lkm` unloaded
        // MUST clear the orphaned cooldown!
        std::fs::write(proc3.join("modules"), "base_0000 4096 0 - Live 0x0\n").unwrap();
        assert_eq!(col3.step(&mut sink3, 3_020_000).unwrap(), 0);
        assert!(!col3.cooldowns.contains_key("proc_kernel_module_new:orphan_lkm"));

        // Sweep 4 (20s later, STILL inside 300s cooldown): reload `orphan_lkm` -> MUST alert again!
        sink3.events.clear();
        std::fs::write(proc3.join("modules"), "base_0000 4096 0 - Live 0x0\norphan_lkm 4096 0 - Live 0x0\n").unwrap();
        assert_eq!(col3.step(&mut sink3, 3_030_000).unwrap(), 1);
        assert_eq!(parse_data(&sink3.events[0]).get("module").and_then(Value::as_str), Some("orphan_lkm"));
    }

    #[test]
    fn rootwatch_proc_handoff_ingests_deduplicates_and_refuses_stale_or_untrusted() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o750)).tempdir().unwrap();
        let empty_proc = dir.path().join("proc");
        let run_dir = dir.path().join("run");
        std::fs::create_dir_all(&empty_proc).unwrap();
        std::fs::create_dir_all(&run_dir).unwrap();
        std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o750)).unwrap();

        let uid = nix::unistd::geteuid().as_raw();
        let st = crate::rootwatch_proc::ProcState {
            written_ms: 5_000_000,
            run_us: 250,
            scanned: 12,
            unreadable: 0,
            omitted: 0,
            findings: vec![crate::rootwatch_proc::ProcFinding {
                pid: 4242,
                ppid: Some(1),
                uid: Some(0),
                kind: "proc_memfd_exec",
                comm: Some("stealth".into()),
                exe: "/memfd:stealth (deleted)".into(),
            }],
        };
        crate::rootwatch_proc::write_proc_state(&run_dir, &st, uid).unwrap();

        let mut cfg = ProcWatchConfig::production("proc_watch");
        cfg.proc_root = empty_proc;
        cfg.ld_preload_path = dir.path().join("ld.so.preload");
        cfg.watch_ld_preload = false;
        cfg.watch_kernel_modules = false;
        cfg.rootwatch_proc_dir = Some(run_dir.clone());
        cfg.rootwatch_owner = uid;

        let mut col = ProcWatchCollector::new(cfg.clone());
        let mut sink = MemSink::default();

        // Stale snapshot (> 15 min old) must be ignored cleanly.
        assert_eq!(col.step(&mut sink, 5_000_000 + crate::fim_reader::STALE_MS + 1).unwrap(), 0);

        // Fresh snapshot emits the cross-user finding with source_origin="rootwatch".
        assert_eq!(col.step(&mut sink, 5_005_000).unwrap(), 1);
        let d = parse_data(&sink.events[0]);
        assert_eq!(d.get("kind").and_then(Value::as_str), Some("proc_memfd_exec"));
        assert_eq!(d.get("pid").and_then(Value::as_u64), Some(4242));
        assert_eq!(d.get("uid").and_then(Value::as_u64), Some(0));
        assert_eq!(d.get("ppid").and_then(Value::as_u64), Some(1));
        assert_eq!(d.get("source_origin").and_then(Value::as_str), Some("rootwatch"));

        // Second step on identical stat ident emits 0 (stat-cached & cooldown deduplicated).
        sink.events.clear();
        assert_eq!(col.step(&mut sink, 5_010_000).unwrap(), 0);

        // Group-writable run dir must be refused fail-closed on a fresh collector.
        std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o770)).unwrap();
        let mut col2 = ProcWatchCollector::new(cfg);
        assert_eq!(col2.step(&mut sink, 5_005_000).unwrap(), 0);
    }
}
