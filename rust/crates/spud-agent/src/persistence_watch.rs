//! Lightweight, zero-privilege Linux persistence baseline and diff monitor.
//!
//! Periodically hashes a curated set of high-value Linux persistence targets (systemd units and
//! generators, cron, sudoers, PAM, sshd configuration, `/etc/profile.d`, `/etc/rc.local`, and
//! explicitly listed `authorized_keys` paths) under explicit depth, entry, byte, and wall-time
//! caps (zero `unsafe`, `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`).
//!
//! Bounded state accounting (logical caps; live combined sensor RSS must still be measured on a
//! release binary against the endpoint memory budget):
//! - Baseline map: at most `max_entries` (default 1,024; hard config ceiling 4,096) entries,
//!   storing SHA-256 digests as fixed `[u8; 32]` arrays (hex-formatted only when serializing alerts).
//! - Incremental scan state: resumable across supervisor turns — at most one snapshot `entries`
//!   map (`<= max_entries`), one active directory enumeration buffer (`<= (max_entries * 2)` clamped
//!   to `256..=4,096`), `indeterminate_paths` strictly bounded to existing `baseline` keys
//!   (`<= max_entries`), and at most one open file descriptor hashed in 8 KiB chunks respecting
//!   remaining byte and wall-time budgets.
//! - Deferred diff & silent-update queues: at most `2 * max_entries` pending diff ops plus at most
//!   `max_entries` cooldown-suppressed removals and `max_entries` cooldown-suppressed upserts for
//!   the active diff.
//! - Pending alert buffer: at most `MAX_PENDING_ALERTS` (512) queued `AgentEvent` items (+ at most
//!   64 cloned events per admission chunk), enforced before event construction with an explicit
//!   `overflow_count` counter and resumable diff queue.
//! - Cooldown map: at most `MAX_COOLDOWNS` (512) full `(PersistenceAction, PathBuf)` keys with
//!   expiry + oldest-entry eviction (never keyed on truncated display strings).
//!
//! Sweep 1 builds a silent baseline; subsequent sweeps emit `Source::Fim` / `Route::Alert`
//! events (`kind = "persistence_change"`) when an entry is `added`, `modified`, or `removed`,
//! carrying only metadata and SHA-256 digests — never file contents. Indeterminate observations
//! (`PermissionDenied`, IO error, TOCTOU `NotFound`/inode race, symlinked root, or truncated scan)
//! preserve baseline entries and suppress false removal alerts. Baseline updates commit only after
//! `EventSink::admit` succeeds; unrelated cooldown-suppressed updates wait until the full diff
//! finishes admitting (popping at most one suppressed removal slot if a committed addition needs
//! room at `max_entries` capacity).

use crate::{
    error::{AgentError, reject},
    event::{AgentEvent, EventSink, Route, SinkError, Source},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use spud_proto::{Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs::{File, OpenOptions, ReadDir},
    io::{ErrorKind, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
};

/// Default poll interval for `[persistence_watch]` (30 seconds).
pub const DEFAULT_PERSISTENCE_INTERVAL_MS: i64 = 30_000;
/// Default duplicate-alert cooldown per `(action, path)` (5 minutes).
pub const DEFAULT_PERSISTENCE_COOLDOWN_MS: i64 = 300_000;
/// Default cap on tracked persistence entries.
pub const DEFAULT_MAX_PERSISTENCE_ENTRIES: usize = 1_024;
/// Hard ceiling on configured `max_entries`.
pub const MAX_CONFIGURED_PERSISTENCE_ENTRIES: usize = 4_096;
/// Maximum explicit `authorized_keys_paths` entries accepted in config.
pub const MAX_AUTHORIZED_KEYS_PATHS: usize = 32;
/// Maximum regular file size stream-hashed for SHA-256 comparison (256 KiB).
const MAX_HASH_BYTES: u64 = 256 * 1024;
/// Chunk size used for incremental file hashing between budget/deadline checks (8 KiB).
const HASH_CHUNK_BYTES: usize = 8 * 1024;
/// Maximum pending alerts buffered awaiting spool admission.
const MAX_PENDING_ALERTS: usize = 512;
/// Maximum cooldown keys retained.
const MAX_COOLDOWNS: usize = 512;
/// Maximum sanitized path bytes retained in an alert payload.
const MAX_PATH_LEN: usize = 256;

/// Closed persistence categories recognized by `spud-ingest` and `spudd`.
pub const CATEGORIES: [&str; 8] =
    ["systemd_generator", "systemd_unit", "cron", "sudoers", "pam", "ssh_config", "shell_profile", "authorized_keys"];

fn default_collector_id() -> String {
    "persistence_watch".to_owned()
}
fn default_interval_ms() -> i64 {
    DEFAULT_PERSISTENCE_INTERVAL_MS
}
fn default_cooldown_ms() -> i64 {
    DEFAULT_PERSISTENCE_COOLDOWN_MS
}
fn default_max_entries() -> usize {
    DEFAULT_MAX_PERSISTENCE_ENTRIES
}

/// Opt-in `[persistence_watch]` section of `sensor.toml`. Off by default (`enabled = false`).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PersistenceWatchSectionConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_collector_id")]
    pub collector_id: String,
    #[serde(default = "default_interval_ms")]
    pub interval_ms: i64,
    #[serde(default = "default_cooldown_ms")]
    pub cooldown_ms: i64,
    #[serde(default = "default_max_entries")]
    pub max_entries: usize,
    /// Explicit absolute paths to `authorized_keys` files (e.g., `/root/.ssh/authorized_keys`).
    /// Up to 32 paths; never blindly crawls `/home`.
    #[serde(default)]
    pub authorized_keys_paths: Vec<PathBuf>,
}

fn plain_abs_path(p: &Path) -> bool {
    p.is_absolute()
        && p.as_os_str().len() <= 512
        && p.file_name().is_some()
        && p.components().all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

impl PersistenceWatchSectionConfig {
    /// True only when explicitly enabled.
    pub fn active(&self) -> bool {
        self.enabled
    }

    /// Strictly validate every setting and build the runtime [`PersistenceWatchConfig`].
    pub fn validate(&self) -> Result<PersistenceWatchConfig, AgentError> {
        if self.collector_id.is_empty()
            || self.collector_id.len() > 64
            || !self.collector_id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(reject("persistence_watch_config"));
        }
        if !(5_000..=3_600_000).contains(&self.interval_ms)
            || !(1_000..=86_400_000).contains(&self.cooldown_ms)
            || !(64..=MAX_CONFIGURED_PERSISTENCE_ENTRIES).contains(&self.max_entries)
            || self.authorized_keys_paths.len() > MAX_AUTHORIZED_KEYS_PATHS
        {
            return Err(reject("persistence_watch_config"));
        }
        let mut targets = default_targets();
        let mut seen = BTreeSet::new();
        for p in &self.authorized_keys_paths {
            if !plain_abs_path(p) || !seen.insert(p.clone()) {
                return Err(reject("persistence_watch_config"));
            }
            targets.push(PersistenceTarget { category: "authorized_keys", path: p.clone(), is_dir: false });
        }
        Ok(PersistenceWatchConfig {
            id: self.collector_id.clone(),
            targets,
            cooldown_ms: self.cooldown_ms,
            max_entries: self.max_entries,
        })
    }
}

/// One curated file or depth-1 directory root monitored by [`PersistenceWatchCollector`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistenceTarget {
    pub category: &'static str,
    pub path: PathBuf,
    pub is_dir: bool,
}

impl PersistenceTarget {
    fn covers(&self, entry_path: &Path) -> bool {
        if self.is_dir { entry_path.parent() == Some(self.path.as_path()) } else { entry_path == self.path.as_path() }
    }
}

/// Default curated Linux persistence targets (depth-1 directories and explicit config files).
pub fn default_targets() -> Vec<PersistenceTarget> {
    vec![
        PersistenceTarget {
            category: "systemd_generator",
            path: PathBuf::from("/etc/systemd/system-generators"),
            is_dir: true,
        },
        PersistenceTarget { category: "systemd_unit", path: PathBuf::from("/etc/systemd/system"), is_dir: true },
        PersistenceTarget { category: "cron", path: PathBuf::from("/etc/cron.d"), is_dir: true },
        PersistenceTarget { category: "cron", path: PathBuf::from("/etc/crontab"), is_dir: false },
        PersistenceTarget { category: "sudoers", path: PathBuf::from("/etc/sudoers"), is_dir: false },
        PersistenceTarget { category: "sudoers", path: PathBuf::from("/etc/sudoers.d"), is_dir: true },
        PersistenceTarget { category: "pam", path: PathBuf::from("/etc/pam.d"), is_dir: true },
        PersistenceTarget { category: "ssh_config", path: PathBuf::from("/etc/ssh/sshd_config"), is_dir: false },
        PersistenceTarget { category: "ssh_config", path: PathBuf::from("/etc/ssh/sshd_config.d"), is_dir: true },
        PersistenceTarget { category: "shell_profile", path: PathBuf::from("/etc/profile.d"), is_dir: true },
        PersistenceTarget { category: "shell_profile", path: PathBuf::from("/etc/rc.local"), is_dir: false },
    ]
}

/// Runtime configuration for [`PersistenceWatchCollector`].
#[derive(Clone, Debug)]
pub struct PersistenceWatchConfig {
    pub id: String,
    pub targets: Vec<PersistenceTarget>,
    pub cooldown_ms: i64,
    pub max_entries: usize,
}

impl PersistenceWatchConfig {
    pub fn production(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            targets: default_targets(),
            cooldown_ms: DEFAULT_PERSISTENCE_COOLDOWN_MS,
            max_entries: DEFAULT_MAX_PERSISTENCE_ENTRIES,
        }
    }
}

/// Outcome of one bounded [`PersistenceWatchCollector::step_bounded`] call.
#[derive(Debug, Default)]
pub struct PersistenceStepResult {
    pub accepted: usize,
    pub bytes: usize,
    pub more: bool,
    pub error: Option<AgentError>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PersistenceAction {
    Removed,
    Modified,
    Added,
}

impl PersistenceAction {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Modified => "modified",
            Self::Removed => "removed",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum EntryState {
    File { sha256: [u8; 32], size_bytes: u64, mode: u32, uid: u32 },
    Symlink { target_sha256: [u8; 32], uid: u32 },
    Oversize { size_bytes: u64, mtime: i64, mode: u32, uid: u32 },
}

impl EntryState {
    fn entry_type(&self) -> &'static str {
        match self {
            Self::File { .. } => "file",
            Self::Symlink { .. } => "symlink",
            Self::Oversize { .. } => "oversize_file",
        }
    }

    fn sha256_hex(&self) -> Option<String> {
        match self {
            Self::File { sha256, .. } => Some(hex::encode(sha256)),
            Self::Symlink { target_sha256, .. } => Some(hex::encode(target_sha256)),
            Self::Oversize { .. } => None,
        }
    }

    fn mode(&self) -> Option<u32> {
        match self {
            Self::File { mode, .. } | Self::Oversize { mode, .. } => Some(*mode),
            Self::Symlink { .. } => None,
        }
    }

    fn uid(&self) -> u32 {
        match self {
            Self::File { uid, .. } | Self::Symlink { uid, .. } | Self::Oversize { uid, .. } => *uid,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct EntryRecord {
    category: &'static str,
    state: EntryState,
}

#[derive(Clone, Debug)]
enum BaselineUpdate {
    Upsert(PathBuf, EntryRecord),
    Remove(PathBuf),
}

struct PendingChange {
    cd_key: (PersistenceAction, PathBuf),
    update: BaselineUpdate,
    observed_ms: i64,
    event: AgentEvent,
}

struct DeferredDiffOp {
    action: PersistenceAction,
    path: PathBuf,
    category: &'static str,
    prev: Option<EntryState>,
    curr: Option<EntryState>,
}

struct ActiveFileHash {
    path: PathBuf,
    category: &'static str,
    file: File,
    mode: u32,
    uid: u32,
    mtime: i64,
    hasher: Sha256,
    bytes_hashed: u64,
}

struct ActiveDirScan {
    read_dir: ReadDir,
    children: Vec<PathBuf>,
    saw_dir_error: bool,
}

#[derive(Default)]
struct InProgressScan {
    target_idx: usize,
    dir_scan: Option<ActiveDirScan>,
    dir_children: Option<Vec<PathBuf>>,
    child_idx: usize,
    active_file: Option<ActiveFileHash>,
    entries: BTreeMap<PathBuf, EntryRecord>,
    incomplete_targets: BTreeSet<usize>,
    /// Subset of `baseline` keys that observed an indeterminate state during this scan
    /// (strictly bounded to `<= baseline.len() <= max_entries`).
    indeterminate_paths: BTreeSet<PathBuf>,
    saw_indeterminate: bool,
    hit_entry_cap: bool,
}

impl InProgressScan {
    fn mark_indeterminate(&mut self, path: PathBuf, baseline: &BTreeMap<PathBuf, EntryRecord>) {
        self.saw_indeterminate = true;
        if baseline.contains_key(&path) {
            self.indeterminate_paths.insert(path);
        }
    }
}

/// Bounded Linux persistence baseline and diff monitor.
pub struct PersistenceWatchCollector {
    cfg: PersistenceWatchConfig,
    baselined: bool,
    baseline: BTreeMap<PathBuf, EntryRecord>,
    cooldowns: BTreeMap<(PersistenceAction, PathBuf), i64>,
    pending: VecDeque<PendingChange>,
    /// Deferred diff operations awaiting room in `pending` (`MAX_PENDING_ALERTS`).
    pending_diffs: VecDeque<DeferredDiffOp>,
    /// Cooldown-suppressed baseline updates held until pending alerts commit cleanly.
    silent_removals: Vec<PathBuf>,
    silent_upserts: Vec<(PathBuf, EntryRecord)>,
    /// Resumable incremental scan state preserved across byte- or deadline-bounded turns.
    scan: Option<InProgressScan>,
    next_observation_seq: u64,
    pub changes_detected: u64,
    /// Number of times alert queuing paused because `pending` reached `MAX_PENDING_ALERTS`.
    pub overflow_count: u64,
    /// Number of scans with incomplete coverage (indeterminate path, unreadable/symlinked target, or cap).
    pub incomplete_scans: u64,
}

impl PersistenceWatchCollector {
    pub fn new(cfg: PersistenceWatchConfig) -> Self {
        Self {
            cfg,
            baselined: false,
            baseline: BTreeMap::new(),
            cooldowns: BTreeMap::new(),
            pending: VecDeque::new(),
            pending_diffs: VecDeque::new(),
            silent_removals: Vec::new(),
            silent_upserts: Vec::new(),
            scan: None,
            next_observation_seq: 1,
            changes_detected: 0,
            overflow_count: 0,
            incomplete_scans: 0,
        }
    }

    /// Configured collector identifier.
    pub fn id(&self) -> &str {
        &self.cfg.id
    }

    /// Number of tracked baseline entries.
    pub fn entry_count(&self) -> usize {
        self.baseline.len()
    }

    /// Number of queued alerts awaiting spool admission.
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Override watched targets (hermetic tests).
    pub fn set_targets(&mut self, targets: Vec<PersistenceTarget>) {
        self.cfg.targets = targets;
        self.scan = None;
    }

    fn in_cooldown(&self, key: &(PersistenceAction, PathBuf), now_ms: i64) -> bool {
        self.cooldowns.get(key).is_some_and(|&t| now_ms.saturating_sub(t) < self.cfg.cooldown_ms)
    }

    fn record_cooldown(&mut self, key: (PersistenceAction, PathBuf), observed_ms: i64, now_ms: i64) {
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

    fn apply_silent_removals(&mut self) {
        for path in self.silent_removals.drain(..) {
            self.baseline.remove(&path);
        }
    }

    fn apply_silent_upserts(&mut self) {
        for (path, rec) in self.silent_upserts.drain(..) {
            if self.baseline.contains_key(&path) || self.baseline.len() < self.cfg.max_entries {
                self.baseline.insert(path, rec);
            }
        }
    }

    fn drain_pending(
        &mut self,
        sink: &mut dyn EventSink,
        now_ms: i64,
        max_records: usize,
        max_bytes: usize,
        should_stop: &impl Fn() -> bool,
    ) -> PersistenceStepResult {
        const ADMIT_CHUNK: usize = 64;
        let mut out = PersistenceStepResult::default();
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
                    self.changes_detected = self.changes_detected.saturating_add(count as u64);
                    let committed: Vec<PendingChange> = self.pending.drain(..count).collect();
                    for item in committed {
                        match item.update {
                            BaselineUpdate::Remove(path) => {
                                self.baseline.remove(&path);
                            }
                            BaselineUpdate::Upsert(path, rec) => {
                                // Only free a single cooldown-suppressed removal slot when this
                                // committed addition actually needs room at `max_entries` capacity.
                                // Unrelated silent removals wait until the entire diff commits.
                                if !self.baseline.contains_key(&path) && self.baseline.len() >= self.cfg.max_entries {
                                    while let Some(removed_path) = self.silent_removals.pop() {
                                        if self.baseline.remove(&removed_path).is_some() {
                                            break;
                                        }
                                    }
                                }
                                if self.baseline.contains_key(&path) || self.baseline.len() < self.cfg.max_entries {
                                    self.baseline.insert(path, rec);
                                }
                            }
                        }
                        self.record_cooldown(item.cd_key, item.observed_ms, now_ms);
                    }
                    if self.pending.is_empty() && self.pending_diffs.is_empty() {
                        self.apply_silent_removals();
                        self.apply_silent_upserts();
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

    /// Bounded sweep respecting supervisor record, byte, and wall-time budgets with resumable
    /// incremental scanning and pre-allocation `MAX_PENDING_ALERTS` enforcement.
    pub fn step_bounded(
        &mut self,
        sink: &mut dyn EventSink,
        now_ms: i64,
        max_records: usize,
        max_bytes: usize,
        should_stop: impl Fn() -> bool,
    ) -> PersistenceStepResult {
        let mut total = PersistenceStepResult::default();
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

        // First drain any deferred diff ops left over from a previous pending-cap pause.
        let mut work_more = false;
        if !self.pending_diffs.is_empty() {
            match self.materialize_pending_diffs(now_ms, &should_stop) {
                Ok(done) => {
                    if !done {
                        work_more = true;
                    }
                }
                Err(e) => {
                    total.error = Some(e);
                    return total;
                }
            }
        }

        if !work_more && self.pending.is_empty() && self.pending_diffs.is_empty() {
            let mut scan = self.scan.take().unwrap_or_default();
            let scan_done = advance_scan(
                &self.cfg.targets,
                &self.baseline,
                self.cfg.max_entries,
                max_bytes,
                &mut total.bytes,
                &should_stop,
                &mut scan,
            );
            if !scan_done {
                self.scan = Some(scan);
                total.more = true;
                return total;
            }

            let incomplete = scan.hit_entry_cap || scan.saw_indeterminate || !scan.incomplete_targets.is_empty();
            if incomplete {
                self.incomplete_scans = self.incomplete_scans.saturating_add(1);
            }

            if !self.baselined {
                self.baseline = scan.entries;
                self.baselined = true;
                return total;
            }

            self.plan_diff(scan, now_ms);
            match self.materialize_pending_diffs(now_ms, &should_stop) {
                Ok(done) => {
                    if !done {
                        work_more = true;
                    }
                }
                Err(e) => {
                    total.error = Some(e);
                    return total;
                }
            }
        }

        // If no alerts need spool admission, commit cooldown-suppressed baseline updates cleanly now.
        if self.pending.is_empty() && self.pending_diffs.is_empty() {
            self.apply_silent_removals();
            self.apply_silent_upserts();
        }

        let rem_records = max_records.saturating_sub(total.accepted);
        let rem_bytes = max_bytes.saturating_sub(total.bytes);
        let flushed = self.drain_pending(sink, now_ms, rem_records, rem_bytes, &should_stop);
        total.accepted = total.accepted.saturating_add(flushed.accepted);
        total.bytes = total.bytes.saturating_add(flushed.bytes);
        total.more = work_more || flushed.more || !self.pending_diffs.is_empty();
        total.error = flushed.error;
        total
    }

    fn plan_diff(&mut self, scan: InProgressScan, now_ms: i64) {
        let mut planned_removals: usize = 0;

        // 1. Confirmed removals FIRST so replacing a file at `max_entries` capacity frees its slot
        // before additions are evaluated and committed. Never remove an entry whose path was
        // indeterminate or belongs to an incomplete/truncated target.
        if !scan.hit_entry_cap {
            for (path, old) in &self.baseline {
                if scan.entries.contains_key(path) {
                    continue;
                }
                if scan.indeterminate_paths.contains(path) {
                    continue;
                }
                let under_incomplete_target = scan
                    .incomplete_targets
                    .iter()
                    .any(|&idx| self.cfg.targets.get(idx).is_some_and(|t| t.covers(path)));
                if under_incomplete_target {
                    continue;
                }
                planned_removals = planned_removals.saturating_add(1);
                let cd_key = (PersistenceAction::Removed, path.clone());
                if self.in_cooldown(&cd_key, now_ms) {
                    self.silent_removals.push(path.clone());
                } else {
                    self.pending_diffs.push_back(DeferredDiffOp {
                        action: PersistenceAction::Removed,
                        path: path.clone(),
                        category: old.category,
                        prev: Some(old.state.clone()),
                        curr: None,
                    });
                }
            }
        }

        // 2. Modifications (in-place, zero net baseline cardinality increase).
        for (path, rec) in &scan.entries {
            if let Some(old) = self.baseline.get(path)
                && old.state != rec.state
            {
                let cd_key = (PersistenceAction::Modified, path.clone());
                if self.in_cooldown(&cd_key, now_ms) {
                    self.silent_upserts.push((path.clone(), rec.clone()));
                } else {
                    self.pending_diffs.push_back(DeferredDiffOp {
                        action: PersistenceAction::Modified,
                        path: path.clone(),
                        category: rec.category,
                        prev: Some(old.state.clone()),
                        curr: Some(rec.state.clone()),
                    });
                }
            }
        }

        // 3. Additions (only up to remaining post-removal baseline capacity so admitted evidence
        // never diverges from acknowledged baseline state).
        let mut projected_len = self.baseline.len().saturating_sub(planned_removals);
        let mut capacity_blocked = false;
        for (path, rec) in scan.entries {
            if self.baseline.contains_key(&path) {
                continue;
            }
            if projected_len >= self.cfg.max_entries {
                capacity_blocked = true;
                break;
            }
            projected_len = projected_len.saturating_add(1);
            let cd_key = (PersistenceAction::Added, path.clone());
            if self.in_cooldown(&cd_key, now_ms) {
                self.silent_upserts.push((path, rec));
            } else {
                self.pending_diffs.push_back(DeferredDiffOp {
                    action: PersistenceAction::Added,
                    path,
                    category: rec.category,
                    prev: None,
                    curr: Some(rec.state),
                });
            }
        }
        if capacity_blocked {
            self.incomplete_scans = self.incomplete_scans.saturating_add(1);
        }
    }

    fn materialize_pending_diffs(&mut self, now_ms: i64, should_stop: &impl Fn() -> bool) -> Result<bool, AgentError> {
        while !self.pending_diffs.is_empty() {
            if should_stop() {
                return Ok(false);
            }
            // Enforce pending cap BEFORE popping/building an AgentEvent.
            if self.pending.len() >= MAX_PENDING_ALERTS {
                self.overflow_count = self.overflow_count.saturating_add(1);
                return Ok(false);
            }
            let Some(op) = self.pending_diffs.pop_front() else {
                break;
            };
            let clean_path = sanitize_path_text(&op.path.to_string_lossy(), MAX_PATH_LEN);
            let obs_seq = self.next_observation_seq;
            self.next_observation_seq = self.next_observation_seq.saturating_add(1);
            let event = build_change_event(
                &self.cfg.id,
                op.category,
                op.action.as_str(),
                &clean_path,
                op.prev.as_ref(),
                op.curr.as_ref(),
                now_ms,
                obs_seq,
            )?;
            let update = match op.curr {
                Some(state) => BaselineUpdate::Upsert(op.path.clone(), EntryRecord { category: op.category, state }),
                None => BaselineUpdate::Remove(op.path.clone()),
            };
            self.pending.push_back(PendingChange { cd_key: (op.action, op.path), update, observed_ms: now_ms, event });
        }
        Ok(true)
    }
}

#[allow(clippy::too_many_arguments)]
fn build_change_event(
    collector_id: &str,
    category: &'static str,
    action: &'static str,
    path: &str,
    prev: Option<&EntryState>,
    curr: Option<&EntryState>,
    now_ms: i64,
    obs_seq: u64,
) -> Result<AgentEvent, AgentError> {
    let entry_type = curr.or(prev).map_or("file", EntryState::entry_type);
    let mut data = Map::from([
        ("collector_id".into(), Value::from(collector_id)),
        ("kind".into(), Value::from("persistence_change")),
        ("category".into(), Value::from(category)),
        ("action".into(), Value::from(action)),
        ("path".into(), Value::from(path)),
        ("entry_type".into(), Value::from(entry_type)),
        ("observed_ms".into(), Value::from(now_ms)),
        ("observation_seq".into(), Value::from(obs_seq)),
    ]);
    if let Some(h) = prev.and_then(EntryState::sha256_hex) {
        data.insert("prev_sha256".into(), Value::from(h));
    }
    if let Some(h) = curr.and_then(EntryState::sha256_hex) {
        data.insert("new_sha256".into(), Value::from(h));
    }
    if let Some(mode) = curr.or(prev).and_then(EntryState::mode) {
        data.insert("mode".into(), Value::from(format!("{mode:04o}")));
    }
    if let Some(st) = curr.or(prev) {
        data.insert("uid".into(), Value::from(u64::from(st.uid())));
    }
    AgentEvent::build(Source::Fim, Route::Alert, now_ms, data)
}

fn sanitize_path_text(raw: &str, max_len: usize) -> String {
    raw.chars().map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' }).take(max_len).collect()
}

/// Advance `scan` incrementally within `max_bytes` and `should_stop`. Returns `true` when the full
/// scan finishes, or `false` when paused (preserving exact continuation state inside `scan`).
fn advance_scan(
    targets: &[PersistenceTarget],
    baseline: &BTreeMap<PathBuf, EntryRecord>,
    max_entries: usize,
    max_bytes: usize,
    bytes_used: &mut usize,
    should_stop: &impl Fn() -> bool,
    scan: &mut InProgressScan,
) -> bool {
    loop {
        // 1. Resume any in-flight chunked file hash first.
        if let Some(mut active) = scan.active_file.take() {
            match continue_file_hash(&mut active, max_bytes, bytes_used, should_stop) {
                HashProgress::Paused => {
                    scan.active_file = Some(active);
                    return false;
                }
                HashProgress::Done(state) => {
                    scan.entries.insert(active.path, EntryRecord { category: active.category, state });
                    advance_cursor_after_item(targets, scan);
                }
                HashProgress::Indeterminate => {
                    scan.mark_indeterminate(active.path, baseline);
                    advance_cursor_after_item(targets, scan);
                }
            }
        }

        if should_stop() {
            return false;
        }
        if scan.target_idx >= targets.len() {
            return true;
        }

        let Some(target) = targets.get(scan.target_idx) else {
            return true;
        };

        if target.is_dir {
            // Populate sorted child list incrementally per directory target, preserving the
            // open `ReadDir` iterator and collected entries across deadline pauses.
            if scan.dir_children.is_none() {
                if scan.dir_scan.is_none() {
                    match std::fs::symlink_metadata(&target.path) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() || !meta.is_dir() {
                                scan.incomplete_targets.insert(scan.target_idx);
                                scan.target_idx = scan.target_idx.saturating_add(1);
                                continue;
                            }
                        }
                        Err(e) if e.kind() == ErrorKind::NotFound => {
                            // Confirmed absent directory target.
                            scan.target_idx = scan.target_idx.saturating_add(1);
                            continue;
                        }
                        Err(_) => {
                            scan.incomplete_targets.insert(scan.target_idx);
                            scan.target_idx = scan.target_idx.saturating_add(1);
                            continue;
                        }
                    }
                    // `symlink_metadata` just observed a real directory, so ANY `read_dir` error
                    // (including `NotFound` from a concurrent swap/delete race) is indeterminate.
                    let read_dir = match std::fs::read_dir(&target.path) {
                        Ok(rd) => rd,
                        Err(_) => {
                            scan.incomplete_targets.insert(scan.target_idx);
                            scan.target_idx = scan.target_idx.saturating_add(1);
                            continue;
                        }
                    };
                    scan.dir_scan = Some(ActiveDirScan { read_dir, children: Vec::new(), saw_dir_error: false });
                }

                if let Some(mut active_dir) = scan.dir_scan.take() {
                    let dir_cap = max_entries.saturating_mul(2).clamp(256, MAX_CONFIGURED_PERSISTENCE_ENTRIES);
                    let mut enumerated = 0usize;
                    loop {
                        if enumerated > 0 && enumerated.is_multiple_of(64) && should_stop() {
                            scan.dir_scan = Some(active_dir);
                            return false;
                        }
                        let Some(entry_res) = active_dir.read_dir.next() else {
                            break;
                        };
                        enumerated = enumerated.saturating_add(1);
                        match entry_res {
                            Ok(entry) => {
                                if active_dir.children.len() >= dir_cap {
                                    active_dir.saw_dir_error = true;
                                    break;
                                }
                                active_dir.children.push(entry.path());
                            }
                            Err(_) => {
                                active_dir.saw_dir_error = true;
                            }
                        }
                    }
                    if active_dir.saw_dir_error {
                        scan.incomplete_targets.insert(scan.target_idx);
                    }
                    active_dir.children.sort();
                    scan.dir_children = Some(active_dir.children);
                    scan.child_idx = 0;
                }
            }

            let next_child = scan.dir_children.as_ref().and_then(|c| c.get(scan.child_idx)).cloned();
            let Some(child_path) = next_child else {
                scan.dir_children = None;
                scan.child_idx = 0;
                scan.target_idx = scan.target_idx.saturating_add(1);
                continue;
            };

            match start_inspect_entry(&child_path, target.category, max_bytes, *bytes_used) {
                StartOutcome::BudgetPause => return false,
                StartOutcome::Present(state) => {
                    if !scan.entries.contains_key(&child_path) && scan.entries.len() >= max_entries {
                        scan.hit_entry_cap = true;
                        for idx in scan.target_idx..targets.len() {
                            scan.incomplete_targets.insert(idx);
                        }
                        return true;
                    }
                    scan.entries.insert(child_path, EntryRecord { category: target.category, state });
                    scan.child_idx = scan.child_idx.saturating_add(1);
                }
                StartOutcome::Hashing(active) => {
                    if !scan.entries.contains_key(&active.path) && scan.entries.len() >= max_entries {
                        scan.hit_entry_cap = true;
                        for idx in scan.target_idx..targets.len() {
                            scan.incomplete_targets.insert(idx);
                        }
                        return true;
                    }
                    scan.active_file = Some(active);
                }
                StartOutcome::ConfirmedAbsent | StartOutcome::NonTrackedDir => {
                    scan.child_idx = scan.child_idx.saturating_add(1);
                }
                StartOutcome::Indeterminate => {
                    scan.mark_indeterminate(child_path, baseline);
                    scan.child_idx = scan.child_idx.saturating_add(1);
                }
            }
        } else {
            match start_inspect_entry(&target.path, target.category, max_bytes, *bytes_used) {
                StartOutcome::BudgetPause => return false,
                StartOutcome::Present(state) => {
                    if !scan.entries.contains_key(&target.path) && scan.entries.len() >= max_entries {
                        scan.hit_entry_cap = true;
                        for idx in scan.target_idx..targets.len() {
                            scan.incomplete_targets.insert(idx);
                        }
                        return true;
                    }
                    scan.entries.insert(target.path.clone(), EntryRecord { category: target.category, state });
                    scan.target_idx = scan.target_idx.saturating_add(1);
                }
                StartOutcome::Hashing(active) => {
                    if !scan.entries.contains_key(&active.path) && scan.entries.len() >= max_entries {
                        scan.hit_entry_cap = true;
                        for idx in scan.target_idx..targets.len() {
                            scan.incomplete_targets.insert(idx);
                        }
                        return true;
                    }
                    scan.active_file = Some(active);
                }
                StartOutcome::ConfirmedAbsent => {
                    scan.target_idx = scan.target_idx.saturating_add(1);
                }
                StartOutcome::NonTrackedDir | StartOutcome::Indeterminate => {
                    scan.mark_indeterminate(target.path.clone(), baseline);
                    scan.target_idx = scan.target_idx.saturating_add(1);
                }
            }
        }
    }
}

fn advance_cursor_after_item(targets: &[PersistenceTarget], scan: &mut InProgressScan) {
    if targets.get(scan.target_idx).is_some_and(|t| t.is_dir) {
        scan.child_idx = scan.child_idx.saturating_add(1);
    } else {
        scan.target_idx = scan.target_idx.saturating_add(1);
    }
}

enum StartOutcome {
    BudgetPause,
    Present(EntryState),
    Hashing(ActiveFileHash),
    ConfirmedAbsent,
    NonTrackedDir,
    Indeterminate,
}

enum HashProgress {
    Paused,
    Done(EntryState),
    Indeterminate,
}

fn start_inspect_entry(path: &Path, category: &'static str, max_bytes: usize, bytes_used: usize) -> StartOutcome {
    let examined = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return StartOutcome::ConfirmedAbsent,
        Err(_) => return StartOutcome::Indeterminate,
    };
    if examined.file_type().is_symlink() {
        let Ok(target) = std::fs::read_link(path) else {
            return StartOutcome::Indeterminate;
        };
        let digest = Sha256::digest(target.to_string_lossy().as_bytes());
        let mut target_sha256 = [0u8; 32];
        target_sha256.copy_from_slice(&digest);
        return StartOutcome::Present(EntryState::Symlink { target_sha256, uid: examined.uid() });
    }
    if examined.is_dir() {
        return StartOutcome::NonTrackedDir;
    }
    if !examined.is_file() {
        return StartOutcome::Indeterminate;
    }
    let mode = examined.mode() & 0o7777;
    if examined.len() > MAX_HASH_BYTES {
        return StartOutcome::Present(EntryState::Oversize {
            size_bytes: examined.len(),
            mtime: examined.mtime(),
            mode,
            uid: examined.uid(),
        });
    }
    if bytes_used >= max_bytes {
        return StartOutcome::BudgetPause;
    }
    // `symlink_metadata` just observed a regular file, so ANY `open` error (including `NotFound`
    // from a concurrent unlink/swap race) is treated as indeterminate rather than confirmed absent.
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(_) => return StartOutcome::Indeterminate,
    };
    let Ok(opened) = file.metadata() else {
        return StartOutcome::Indeterminate;
    };
    if !opened.is_file() || (opened.dev(), opened.ino()) != (examined.dev(), examined.ino()) {
        return StartOutcome::Indeterminate;
    }
    StartOutcome::Hashing(ActiveFileHash {
        path: path.to_path_buf(),
        category,
        file,
        mode: opened.mode() & 0o7777,
        uid: opened.uid(),
        mtime: opened.mtime(),
        hasher: Sha256::new(),
        bytes_hashed: 0,
    })
}

fn continue_file_hash(
    active: &mut ActiveFileHash,
    max_bytes: usize,
    bytes_used: &mut usize,
    should_stop: &impl Fn() -> bool,
) -> HashProgress {
    let mut buf = [0u8; HASH_CHUNK_BYTES];
    loop {
        if should_stop() {
            return HashProgress::Paused;
        }
        let rem_turn = max_bytes.saturating_sub(*bytes_used);
        if rem_turn == 0 {
            return HashProgress::Paused;
        }
        let rem_file_cap = MAX_HASH_BYTES.saturating_add(1).saturating_sub(active.bytes_hashed);
        let want = HASH_CHUNK_BYTES.min(rem_turn).min(rem_file_cap as usize);
        let Some(slice) = buf.get_mut(..want) else {
            return HashProgress::Indeterminate;
        };
        let n = match active.file.read(slice) {
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return HashProgress::Indeterminate,
        };
        if n == 0 {
            let digest = active.hasher.clone().finalize();
            let mut sha256 = [0u8; 32];
            sha256.copy_from_slice(&digest);
            return HashProgress::Done(EntryState::File {
                sha256,
                size_bytes: active.bytes_hashed,
                mode: active.mode,
                uid: active.uid,
            });
        }
        *bytes_used = bytes_used.saturating_add(n);
        active.bytes_hashed = active.bytes_hashed.saturating_add(n as u64);
        if active.bytes_hashed > MAX_HASH_BYTES {
            return HashProgress::Done(EntryState::Oversize {
                size_bytes: active.bytes_hashed,
                mtime: active.mtime,
                mode: active.mode,
                uid: active.uid,
            });
        }
        if let Some(chunk) = buf.get(..n) {
            active.hasher.update(chunk);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Admission;
    use std::os::unix::fs::{PermissionsExt, symlink};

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
    fn config_defaults_off_and_rejects_relative_or_duplicate_authorized_keys() {
        let off: PersistenceWatchSectionConfig = toml::from_str("").unwrap();
        assert!(!off.active());
        assert!(off.validate().is_ok());

        let rel: PersistenceWatchSectionConfig =
            toml::from_str("enabled = true\nauthorized_keys_paths = [\"relative/authorized_keys\"]\n").unwrap();
        assert!(rel.validate().is_err());

        let dup: PersistenceWatchSectionConfig = toml::from_str(
            "enabled = true\nauthorized_keys_paths = [\"/root/.ssh/authorized_keys\", \"/root/.ssh/authorized_keys\"]\n",
        )
        .unwrap();
        assert!(dup.validate().is_err());
    }

    #[test]
    fn silent_baseline_then_detects_added_modified_removed_and_symlink_with_spool_retry() {
        let dir = tempfile::tempdir().unwrap();
        let units = dir.path().join("systemd");
        let cron = dir.path().join("cron.d");
        let auth_keys = dir.path().join("authorized_keys");
        std::fs::create_dir_all(&units).unwrap();
        std::fs::create_dir_all(&cron).unwrap();
        let existing_unit = units.join("app.service");
        std::fs::write(&existing_unit, "[Unit]\nDescription=Original\n").unwrap();
        std::fs::write(&auth_keys, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey user@host\n").unwrap();

        let cfg = PersistenceWatchConfig {
            id: "persistence_watch".into(),
            targets: vec![
                PersistenceTarget { category: "systemd_unit", path: units.clone(), is_dir: true },
                PersistenceTarget { category: "cron", path: cron.clone(), is_dir: true },
                PersistenceTarget { category: "authorized_keys", path: auth_keys.clone(), is_dir: false },
            ],
            cooldown_ms: 300_000,
            max_entries: 256,
        };
        let mut col = PersistenceWatchCollector::new(cfg);
        let mut sink = MemSink::default();

        // Sweep 1: silent baseline.
        assert_eq!(col.step(&mut sink, 1_000_000).unwrap(), 0);
        assert_eq!(col.entry_count(), 2);

        // Make 3 changes: add cron job, modify authorized_keys, add symlink in systemd.
        let bad_cron = cron.join("backdoor");
        std::fs::write(&bad_cron, "* * * * * root /tmp/beacon\n").unwrap();
        std::fs::write(&auth_keys, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAddedKey attacker@evil\n").unwrap();
        symlink("/tmp/evil.service", units.join("persist.service")).unwrap();

        // Full spool queues changes without corrupting baseline.
        sink.full = true;
        let res = col.step_bounded(&mut sink, 1_010_000, 64, 65536, || false);
        assert!(res.error.is_some());
        assert_eq!(col.pending_count(), 3);
        assert_eq!(col.entry_count(), 2, "baseline must not mutate before spool admission succeeds");

        // Recover spool and drain.
        sink.full = false;
        assert_eq!(col.step(&mut sink, 1_020_000).unwrap(), 3);
        assert_eq!(col.pending_count(), 0);
        assert_eq!(col.entry_count(), 4);

        let parsed: Vec<Value> = sink.events.iter().map(parse_data).collect();
        let actions: Vec<(&str, &str)> = parsed
            .iter()
            .map(|d| {
                (d.get("category").and_then(Value::as_str).unwrap(), d.get("action").and_then(Value::as_str).unwrap())
            })
            .collect();
        assert!(actions.contains(&("cron", "added")));
        assert!(actions.contains(&("authorized_keys", "modified")));
        assert!(actions.contains(&("systemd_unit", "added")));

        // Verify file contents NEVER leave host.
        for ev in &sink.events {
            let enc = String::from_utf8_lossy(ev.encoded());
            assert!(!enc.contains("attacker@evil"), "SSH key content must never leave host");
            assert!(!enc.contains("/tmp/beacon"), "cron content must never leave host");
        }

        // Remove original service -> emits removed event!
        sink.events.clear();
        std::fs::remove_file(&existing_unit).unwrap();
        assert_eq!(col.step(&mut sink, 1_030_000).unwrap(), 1);
        let rem = parse_data(&sink.events[0]);
        assert_eq!(rem.get("action").and_then(Value::as_str), Some("removed"));
        assert_eq!(rem.get("category").and_then(Value::as_str), Some("systemd_unit"));
    }

    #[test]
    fn suppresses_false_removal_on_permission_denied_and_incomplete_target() {
        let dir = tempfile::tempdir().unwrap();
        let units = dir.path().join("systemd");
        std::fs::create_dir_all(&units).unwrap();
        let unit = units.join("guard.service");
        std::fs::write(&unit, "[Unit]\nDescription=Guard\n").unwrap();

        let cfg = PersistenceWatchConfig {
            id: "persistence_watch".into(),
            targets: vec![PersistenceTarget { category: "systemd_unit", path: units.clone(), is_dir: true }],
            cooldown_ms: 300_000,
            max_entries: 64,
        };
        let mut col = PersistenceWatchCollector::new(cfg);
        let mut sink = MemSink::default();

        assert_eq!(col.step(&mut sink, 1_000_000).unwrap(), 0);
        assert_eq!(col.entry_count(), 1);

        // Make file unreadable (skip only if running with root/CAP_DAC_OVERRIDE where 000 still opens).
        let orig_perms = std::fs::metadata(&unit).unwrap().permissions();
        std::fs::set_permissions(&unit, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&unit).is_err() {
            assert_eq!(col.step(&mut sink, 1_010_000).unwrap(), 0, "unreadable file must never trigger false removed");
            assert_eq!(col.entry_count(), 1);
            assert!(col.incomplete_scans >= 1);
        }
        std::fs::set_permissions(&unit, orig_perms).unwrap();
        assert_eq!(col.step(&mut sink, 1_020_000).unwrap(), 0);

        // Replace directory with symlink -> incomplete target must also suppress false removal!
        let moved = dir.path().join("systemd_moved");
        std::fs::rename(&units, &moved).unwrap();
        symlink(&moved, &units).unwrap();
        assert_eq!(col.step(&mut sink, 1_030_000).unwrap(), 0, "symlinked root must suppress false removal");
        assert_eq!(col.entry_count(), 1);

        // Restore real directory and delete file -> genuine removal now fires.
        std::fs::remove_file(&units).unwrap();
        std::fs::rename(&moved, &units).unwrap();
        std::fs::remove_file(&unit).unwrap();
        assert_eq!(col.step(&mut sink, 1_040_000).unwrap(), 1);
        assert_eq!(parse_data(&sink.events[0]).get("action").and_then(Value::as_str), Some("removed"));
    }

    #[test]
    fn incremental_scan_honors_byte_budget_and_resumes_across_turns() {
        let dir = tempfile::tempdir().unwrap();
        let cron = dir.path().join("cron.d");
        std::fs::create_dir_all(&cron).unwrap();
        for i in 0..3 {
            std::fs::write(cron.join(format!("job{i}")), vec![b'A' + i as u8; 20 * 1024]).unwrap();
        }
        let cfg = PersistenceWatchConfig {
            id: "persistence_watch".into(),
            targets: vec![PersistenceTarget { category: "cron", path: cron, is_dir: true }],
            cooldown_ms: 300_000,
            max_entries: 64,
        };
        let mut col = PersistenceWatchCollector::new(cfg);
        let mut sink = MemSink::default();

        // 60 KiB total under a 16 KiB per-turn byte budget MUST complete cleanly across multiple turns
        // without exceeding 16 KiB on any turn or losing progress.
        let mut turns = 0usize;
        loop {
            turns += 1;
            assert!(turns <= 16, "resumable scan must finish in bounded turns");
            let res = col.step_bounded(&mut sink, 1_000_000 + turns as i64 * 1_000, 64, 16 * 1024, || false);
            assert!(res.error.is_none());
            assert!(res.bytes <= 16 * 1024, "turn {turns} exceeded byte budget: {}", res.bytes);
            if !res.more {
                break;
            }
        }
        assert!(turns >= 4, "60 KiB under 16 KiB budget should span at least 4 turns, took {turns}");
        assert_eq!(col.entry_count(), 3);
    }

    #[test]
    fn capacity_replacement_and_full_path_cooldown_identity_stay_consistent() {
        let dir = tempfile::tempdir().unwrap();
        let cron = dir.path().join("cron.d");
        std::fs::create_dir_all(&cron).unwrap();
        let f1 = cron.join("a_job");
        let f2 = cron.join("b_job");
        std::fs::write(&f1, "one\n").unwrap();
        std::fs::write(&f2, "two\n").unwrap();

        let cfg = PersistenceWatchConfig {
            id: "persistence_watch".into(),
            targets: vec![PersistenceTarget { category: "cron", path: cron.clone(), is_dir: true }],
            cooldown_ms: 300_000,
            max_entries: 2,
        };
        let mut col = PersistenceWatchCollector::new(cfg);
        let mut sink = MemSink::default();
        assert_eq!(col.step(&mut sink, 1_000_000).unwrap(), 0);
        assert_eq!(col.entry_count(), 2);

        // Replace f1 with f3 at exact max_entries = 2 capacity: removal commits before addition!
        std::fs::remove_file(&f1).unwrap();
        let f3 = cron.join("c_job");
        std::fs::write(&f3, "three\n").unwrap();
        assert_eq!(col.step(&mut sink, 1_010_000).unwrap(), 2);
        assert_eq!(col.entry_count(), 2);
        // Subsequent poll must see 0 changes (proving f3 entered the baseline!).
        sink.events.clear();
        assert_eq!(col.step(&mut sink, 1_020_000).unwrap(), 0);

        // Distinct long paths sharing identical >256-char prefix must have distinct cooldown keys.
        let long_dir = dir.path().join("d".repeat(80)).join("e".repeat(80)).join("f".repeat(80)).join("g".repeat(40));
        std::fs::create_dir_all(&long_dir).unwrap();
        let lp1 = long_dir.join("alpha");
        let lp2 = long_dir.join("beta");
        std::fs::write(&lp1, "v1\n").unwrap();
        std::fs::write(&lp2, "v1\n").unwrap();
        let cfg2 = PersistenceWatchConfig {
            id: "persistence_watch".into(),
            targets: vec![
                PersistenceTarget { category: "authorized_keys", path: lp1.clone(), is_dir: false },
                PersistenceTarget { category: "authorized_keys", path: lp2.clone(), is_dir: false },
            ],
            cooldown_ms: 300_000,
            max_entries: 8,
        };
        let mut col2 = PersistenceWatchCollector::new(cfg2);
        assert_eq!(col2.step(&mut sink, 1_000_000).unwrap(), 0);
        std::fs::write(&lp1, "v2\n").unwrap();
        std::fs::write(&lp2, "v2\n").unwrap();
        assert_eq!(col2.step(&mut sink, 1_010_000).unwrap(), 2, "distinct long paths must not collide in cooldowns");
    }

    #[test]
    fn enforces_pre_allocation_pending_cap_and_resumes_deferred_diffs() {
        let dir = tempfile::tempdir().unwrap();
        let cron = dir.path().join("cron.d");
        std::fs::create_dir_all(&cron).unwrap();
        let cfg = PersistenceWatchConfig {
            id: "persistence_watch".into(),
            targets: vec![PersistenceTarget { category: "cron", path: cron.clone(), is_dir: true }],
            cooldown_ms: 300_000,
            max_entries: 600,
        };
        let mut col = PersistenceWatchCollector::new(cfg);
        let mut sink = MemSink::default();
        // Sweep 1: empty baseline.
        assert_eq!(col.step(&mut sink, 1_000_000).unwrap(), 0);

        // Add 520 files (> MAX_PENDING_ALERTS = 512).
        for i in 0..520u32 {
            std::fs::write(cron.join(format!("job_{i:04}")), "x\n").unwrap();
        }
        sink.full = true;
        let res1 = col.step_bounded(&mut sink, 1_010_000, 1024, 2 * 1024 * 1024, || false);
        assert_eq!(col.pending_count(), MAX_PENDING_ALERTS);
        assert_eq!(col.overflow_count, 1);
        assert!(res1.more);
        assert_eq!(col.entry_count(), 0, "baseline must not advance while spool is full");

        // Recover spool: drains 512 and resumes remaining 8 deferred diffs cleanly!
        sink.full = false;
        let res2 = col.step_bounded(&mut sink, 1_020_000, 1024, 2 * 1024 * 1024, || false);
        assert!(res2.error.is_none());
        assert!(!res2.more);
        assert_eq!(col.pending_count(), 0);
        assert_eq!(sink.events.len(), 520);
        assert_eq!(col.entry_count(), 520);
    }

    #[test]
    fn partial_chunk_admission_defers_unrelated_silent_removals_and_upserts() {
        let dir = tempfile::tempdir().unwrap();
        let cron = dir.path().join("cron.d");
        std::fs::create_dir_all(&cron).unwrap();
        let a = cron.join("a_job");
        let b = cron.join("b_job");
        let c = cron.join("c_job");
        let d = cron.join("d_job");
        std::fs::write(&a, "a1\n").unwrap();
        std::fs::write(&b, "b1\n").unwrap();
        std::fs::write(&c, "c1\n").unwrap();
        std::fs::write(&d, "d1\n").unwrap();

        let cfg = PersistenceWatchConfig {
            id: "persistence_watch".into(),
            targets: vec![PersistenceTarget { category: "cron", path: cron.clone(), is_dir: true }],
            cooldown_ms: 300_000,
            max_entries: 64,
        };
        let mut col = PersistenceWatchCollector::new(cfg);
        let mut sink = MemSink::default();

        // Sweep 1: silent baseline with [a, b, c, d].
        assert_eq!(col.step(&mut sink, 1_000_000).unwrap(), 0);
        assert_eq!(col.entry_count(), 4);

        // Put Removed(a) and Modified(b) into cooldown, then re-add `a`.
        std::fs::remove_file(&a).unwrap();
        std::fs::write(&b, "b2\n").unwrap();
        assert_eq!(col.step(&mut sink, 1_010_000).unwrap(), 2);
        std::fs::write(&a, "a2\n").unwrap();
        assert_eq!(col.step(&mut sink, 1_020_000).unwrap(), 1);
        let b_before = col.baseline.get(&b).cloned().unwrap();

        // Simultaneously remove `a` (silent removal), modify `b` (silent upsert), and modify `c`+`d`
        // (two visible alerts).
        std::fs::remove_file(&a).unwrap();
        std::fs::write(&b, "b3\n").unwrap();
        std::fs::write(&c, "c2\n").unwrap();
        std::fs::write(&d, "d2\n").unwrap();

        // Admit ONLY 1 of 2 visible alerts: unrelated silent removal (`a`) and silent upsert (`b`)
        // MUST stay deferred while chunk 2 is still pending.
        let r1 = col.step_bounded(&mut sink, 1_030_000, 1, 65_536, || false);
        assert_eq!(r1.accepted, 1);
        assert!(r1.more);
        assert_eq!(col.pending_count(), 1);
        assert!(col.baseline.contains_key(&a), "unrelated silent removal must not commit on partial chunk");
        assert_eq!(col.baseline.get(&b), Some(&b_before), "silent upsert must wait for full diff admission");

        // Chunk 2 hits spool full -> still deferred.
        sink.full = true;
        let r2 = col.step_bounded(&mut sink, 1_040_000, 1, 65_536, || false);
        assert!(r2.error.is_some());
        assert!(col.baseline.contains_key(&a));
        assert_eq!(col.baseline.get(&b), Some(&b_before));

        // Recover spool -> final chunk commits and applies deferred silent removal & upsert.
        sink.full = false;
        let r3 = col.step_bounded(&mut sink, 1_050_000, 64, 65_536, || false);
        assert!(r3.error.is_none());
        assert!(!r3.more);
        assert_eq!(r3.accepted, 1);
        assert!(!col.baseline.contains_key(&a));
        assert_ne!(col.baseline.get(&b), Some(&b_before));
        assert_eq!(col.entry_count(), 3);
        // After cooldown expires, steady-state sweep sees 0 changes.
        assert_eq!(col.step(&mut sink, 1_500_000).unwrap(), 0);
    }

    #[test]
    fn resumable_read_dir_preserves_progress_across_stop_and_bounds_indeterminate_set() {
        let dir = tempfile::tempdir().unwrap();
        let cron = dir.path().join("cron.d");
        std::fs::create_dir_all(&cron).unwrap();
        for i in 0..130u32 {
            std::fs::write(cron.join(format!("job_{i:04}")), "x\n").unwrap();
        }
        let cfg = PersistenceWatchConfig {
            id: "persistence_watch".into(),
            targets: vec![PersistenceTarget { category: "cron", path: cron.clone(), is_dir: true }],
            cooldown_ms: 300_000,
            max_entries: 256,
        };
        let mut col = PersistenceWatchCollector::new(cfg);
        let mut sink = MemSink::default();

        // Pause inside read_dir after the first 64-entry chunk (call 1 = outer step_bounded check,
        // call 2 = advance_scan top check, call 3 = read_dir 64-entry check).
        let checks = std::cell::Cell::new(0usize);
        let r1 = col.step_bounded(&mut sink, 1_000_000, 64, 2 * 1024 * 1024, || {
            let n = checks.get() + 1;
            checks.set(n);
            n >= 3
        });
        assert!(r1.more);
        let paused_scan = col.scan.as_ref().expect("scan state preserved");
        let active_dir = paused_scan.dir_scan.as_ref().expect("open ReadDir preserved across pause");
        assert_eq!(active_dir.children.len(), 64, "enumeration progress must not be discarded");

        // Resume cleanly to completion.
        let r2 = col.step_bounded(&mut sink, 1_001_000, 64, 2 * 1024 * 1024, || false);
        assert!(r2.error.is_none());
        assert!(!r2.more);
        assert_eq!(col.entry_count(), 130);

        // Indeterminate observations for non-baseline paths set `saw_indeterminate` without growing
        // `indeterminate_paths` beyond baseline cardinality.
        let mut s = InProgressScan::default();
        s.mark_indeterminate(cron.join("never_baselined"), &col.baseline);
        assert!(s.saw_indeterminate);
        assert!(s.indeterminate_paths.is_empty());
        s.mark_indeterminate(cron.join("job_0000"), &col.baseline);
        assert_eq!(s.indeterminate_paths.len(), 1);
    }
}
