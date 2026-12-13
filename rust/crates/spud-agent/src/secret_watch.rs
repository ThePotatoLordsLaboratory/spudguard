//! Secret-path read watches: who opened a key or other secret file.
//!
//! The kernel does the watching. Deployment installs one keyed read watch per listed
//! path (`-w <path> -p r -k <key>`, see `docs/SECRET-WATCH.md`); the sensor never adds,
//! changes or removes an audit rule. The `audit_exec` source reads the audit log as
//! before, and a record group whose `SYSCALL` carries the watch key is decided here
//! instead of being sent as an ordinary assembled command:
//!
//! * a **declared reader** (its `exe=` equals a reader's program, and its effective uid
//!   equals the reader's uid when one is given) is **counted**, never sent one by one.
//!   The counts are cumulative state counters, and a `secret_path_reads` summary event
//!   carries them at most once per `summary_seconds` when they changed;
//! * any other program opening a listed path is sent as a `secret_path_touch` event
//!   (`reason = "undeclared_reader"`);
//! * a **decoy** (a path nothing should ever read; it has no readers) is sent as a
//!   `secret_path_touch` for every opener, root and the sensor's own account included
//!   (`reason = "decoy"`);
//! * a keyed group whose path cannot be matched to a listed entry is sent as a
//!   `secret_path_touch` with `reason = "unresolved_path"` (never counted: what cannot be
//!   placed is not taken as declared);
//! * a declared reader whose effective uid differs from its login uid (or from its real
//!   uid) is sent as a `uid_change` event: the program is expected, the identity switch
//!   is not. Every `secret_path_touch` also carries `uid_change` as a member.
//!
//! Bounds: at most [`MAX_PATHS`] paths and [`MAX_READERS`] readers each; every text
//! member is bounded by its escaped length; at most [`REPORTS_PER_WINDOW`] events per
//! `(path, program, effective uid)` in [`REPORT_WINDOW_MS`], the rest counted
//! (`suppressed` in the summary, and `suppressed_before` on the next event of that
//! identity); the limiter holds at most [`MAX_LIMITER_KEYS`] identities. The
//! consumer's per-collection event budget applies as to every audit event.
//!
//! Matching a path: each `PATH` record's name, made absolute with the group's `CWD`
//! when relative, then cleaned lexically (`.`, `..`, repeated `/`); a file entry
//! matches its own path, a folder entry its path and anything below it. A file entry
//! also matches by device and inode (refreshed by `stat` at most once a minute; `stat`
//! is not a read the watch reports), which places a name opened relative to another
//! directory descriptor.

use crate::error::{AgentError, reject};
use crate::event::{AgentEvent, Route, Source, bounded_text, uint};
use serde::Deserialize;
use spud_proto::{Map, Value};
use std::collections::BTreeMap;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

/// The key the deployment's rules carry when the settings name none.
pub const DEFAULT_KEY: &str = "spud_secret";
/// Most listed paths.
pub const MAX_PATHS: usize = 16;
/// Most declared readers per path.
pub const MAX_READERS: usize = 16;
/// Events per `(path, program, effective uid)` in one window; the rest are counted.
pub const REPORTS_PER_WINDOW: u32 = 5;
/// The limiter's window.
pub const REPORT_WINDOW_MS: i64 = 10 * 60 * 1000;
/// Most identities the limiter remembers (the oldest window is dropped first).
pub const MAX_LIMITER_KEYS: usize = 256;
/// How often the declared-reader stat refresh runs at most.
const STAT_REFRESH_MS: i64 = 60_000;
const AUID_UNSET: u32 = u32::MAX;

fn default_key() -> String {
    DEFAULT_KEY.to_owned()
}
fn default_summary() -> u32 {
    3600
}

/// `[sources.secret_watch]` of an `audit_exec` source.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SecretWatchConfig {
    /// The audit key the deployment's watch rules carry (`-k`).
    #[serde(default = "default_key")]
    pub key: String,
    /// Least seconds between two `secret_path_reads` summaries (60 to 86400).
    #[serde(default = "default_summary")]
    pub summary_seconds: u32,
    /// `[[sources.secret_watch.paths]]`.
    pub paths: Vec<SecretPathConfig>,
}

/// One watched path.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SecretPathConfig {
    /// Short name used in events and counters (letters, digits, `_`, `-`; at most 32).
    pub label: String,
    /// Absolute path, no `..`.
    pub path: PathBuf,
    /// The path is a folder: anything below it matches too.
    #[serde(default)]
    pub folder: bool,
    /// Nothing should ever open it: every open is sent. Takes no readers.
    #[serde(default)]
    pub decoy: bool,
    /// The programs expected to open it (`[[...readers]]`).
    #[serde(default)]
    pub readers: Vec<ReaderConfig>,
}

/// A declared reader: the program, and optionally the effective uid it runs as.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReaderConfig {
    /// Absolute program path as the kernel reports it (`exe=`).
    pub exe: PathBuf,
    /// When set, only this effective uid counts as the declared reader.
    #[serde(default)]
    pub uid: Option<u32>,
}

fn label_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

impl SecretWatchConfig {
    /// Pure checks (no file access).
    pub fn validate(&self) -> Result<(), AgentError> {
        let bad = || reject("source_secret_watch");
        if !label_ok(&self.key, 31) || !(60..=86_400).contains(&self.summary_seconds) {
            return Err(bad());
        }
        if self.paths.is_empty() || self.paths.len() > MAX_PATHS {
            return Err(bad());
        }
        for (i, p) in self.paths.iter().enumerate() {
            crate::fsutil::components(&p.path).map_err(|_| bad())?;
            if !label_ok(&p.label, 32)
                || p.path.as_os_str().as_bytes() == b"/"
                || p.readers.len() > MAX_READERS
                || (p.decoy && (!p.readers.is_empty() || p.folder))
                || self.paths.iter().take(i).any(|o| o.label == p.label || o.path == p.path)
            {
                return Err(bad());
            }
            for (j, r) in p.readers.iter().enumerate() {
                crate::fsutil::components(&r.exe).map_err(|_| bad())?;
                if p.readers.iter().take(j).any(|o| o == r) {
                    return Err(bad());
                }
            }
        }
        Ok(())
    }
}

/// What one keyed record group says, taken from its records.
#[derive(Debug, Default)]
pub struct Touch {
    /// The audit time stamp text and serial.
    pub audit_time: String,
    pub serial: String,
    /// Every `PATH` name (raw, as written), with its device and inode.
    pub paths: Vec<(Vec<u8>, Option<String>, Option<u64>)>,
    pub cwd: Option<Vec<u8>>,
    pub exe: Option<Vec<u8>>,
    pub comm: Option<Vec<u8>>,
    pub ids: BTreeMap<&'static str, u32>,
    pub arch: Option<String>,
    pub syscall: Option<u32>,
    pub success: Option<bool>,
    pub exit: Option<i64>,
    pub tty: Option<String>,
}

/// Lexically cleaned absolute form of `name` (relative to `cwd`). `None` when it cannot
/// be made absolute.
pub fn absolute(name: &[u8], cwd: Option<&[u8]>) -> Option<Vec<u8>> {
    if name.is_empty() {
        return None;
    }
    let joined: Vec<u8> = if name.first() == Some(&b'/') {
        name.to_vec()
    } else {
        let cwd = cwd.filter(|c| c.first() == Some(&b'/'))?;
        let mut j = cwd.to_vec();
        j.push(b'/');
        j.extend_from_slice(name);
        j
    };
    let mut parts: Vec<&[u8]> = Vec::new();
    for c in joined.split(|b| *b == b'/') {
        match c {
            b"" | b"." => {}
            b".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    let mut out = Vec::with_capacity(joined.len());
    for p in parts {
        out.push(b'/');
        out.extend_from_slice(p);
    }
    if out.is_empty() {
        out.push(b'/');
    }
    Some(out)
}

/// The kernel's `dev=` text (`%02x:%02x`, major and minor) of a `stat` device number.
pub fn dev_text(dev: u64) -> String {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
    format!("{major:02x}:{minor:02x}")
}

/// How a group was decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// A declared reader with no identity switch: counted.
    Counted { watch: usize, reader: usize },
    /// Sent as `kind` for `reason`.
    Report { kind: &'static str, reason: &'static str, watch: Option<usize>, matched_by: &'static str },
}

#[derive(Debug)]
struct Window {
    start_ms: i64,
    sent: u32,
    suppressed: u64,
}

/// The configured watch and what it has counted (one per `audit_exec` source).
#[derive(Debug)]
pub struct SecretWatch {
    cfg: SecretWatchConfig,
    source: String,
    /// `(dev text, inode)` of each file entry, from the last refresh.
    inodes: Vec<Option<(String, u64)>>,
    stat_ms: Option<i64>,
    /// Cumulative counts: per watch, per reader (declared reads), and suppressed reports.
    reads: Vec<Vec<u64>>,
    suppressed: Vec<u64>,
    /// Counts not yet written to the state (written by [`Self::checkpoint`]).
    pending_reads: Vec<Vec<u64>>,
    pending_suppressed: Vec<u64>,
    pending_other: BTreeMap<&'static str, u64>,
    /// The cumulative counts of the last summary sent, and when.
    summarized: Option<(i64, Vec<Vec<u64>>, Vec<u64>)>,
    limiter: BTreeMap<LimitKey, Window>,
}

/// `(watched entry, program, effective uid)`.
type LimitKey = (Option<usize>, Vec<u8>, Option<u32>);

fn reader_counter(source: &str, label: &str, r: &ReaderConfig) -> String {
    let mut basis = r.exe.as_os_str().as_bytes().to_vec();
    basis.push(0);
    basis.extend_from_slice(r.uid.map(|u| u.to_string()).unwrap_or_default().as_bytes());
    let digest = spud_proto::digest::sha256_hex(&basis);
    format!("audit_secret_{source}_{label}_r{}", digest.as_str().get(..12).unwrap_or_default())
}
fn suppressed_counter(source: &str, label: &str) -> String {
    format!("audit_secret_{source}_{label}_suppressed")
}

impl SecretWatch {
    /// The watch of source `source`, with its cumulative counts read from the state.
    pub fn load(db: &spud_store::rusqlite::Connection, source: &str, cfg: SecretWatchConfig) -> Result<Self, AgentError> {
        cfg.validate()?;
        let mut reads = Vec::with_capacity(cfg.paths.len());
        let mut suppressed = Vec::with_capacity(cfg.paths.len());
        for p in &cfg.paths {
            let mut row = Vec::with_capacity(p.readers.len());
            for r in &p.readers {
                row.push(crate::state::counter(db, &reader_counter(source, &p.label, r))?);
            }
            reads.push(row);
            suppressed.push(crate::state::counter(db, &suppressed_counter(source, &p.label))?);
        }
        let pending_reads = reads.iter().map(|r| vec![0; r.len()]).collect();
        let n = cfg.paths.len();
        Ok(Self {
            source: source.to_owned(),
            inodes: vec![None; n],
            stat_ms: None,
            reads,
            suppressed,
            pending_reads,
            pending_suppressed: vec![0; n],
            pending_other: BTreeMap::new(),
            summarized: None,
            limiter: BTreeMap::new(),
            cfg,
        })
    }

    /// Whether this watch was built from `cfg` for `source` (a kept consumer is reused only then).
    pub fn same(&self, source: &str, cfg: &SecretWatchConfig) -> bool {
        self.source == source && self.cfg == *cfg
    }

    /// The audit key of the rules.
    pub fn key(&self) -> &str {
        &self.cfg.key
    }

    /// Refresh the device and inode of each file entry (no more than once a minute).
    pub fn refresh(&mut self, now_ms: i64) {
        if self.stat_ms.is_some_and(|t| now_ms >= t && now_ms - t < STAT_REFRESH_MS) {
            return;
        }
        self.stat_ms = Some(now_ms);
        for (slot, p) in self.inodes.iter_mut().zip(&self.cfg.paths) {
            *slot = if p.folder {
                None
            } else {
                use std::os::unix::fs::MetadataExt;
                std::fs::symlink_metadata(&p.path).ok().map(|m| (dev_text(m.dev()), m.ino()))
            };
        }
    }

    /// Set the device and inode of entry `i` (tests).
    pub fn set_inode(&mut self, i: usize, dev: &str, inode: u64) {
        if let Some(s) = self.inodes.get_mut(i) {
            *s = Some((dev.to_owned(), inode));
        }
        self.stat_ms = Some(i64::MAX);
    }

    /// Which entry the group touched, and how it was placed.
    fn place(&self, t: &Touch) -> Option<(usize, &'static str)> {
        for (name, dev, inode) in &t.paths {
            if let Some(abs) = absolute(name, t.cwd.as_deref()) {
                for (i, p) in self.cfg.paths.iter().enumerate() {
                    let want = p.path.as_os_str().as_bytes();
                    let below = p.folder && abs.len() > want.len() && abs.starts_with(want) && abs.get(want.len()) == Some(&b'/');
                    if abs == want || below {
                        return Some((i, "name"));
                    }
                }
            }
            if let (Some(dev), Some(inode)) = (dev, inode) {
                for (i, slot) in self.inodes.iter().enumerate() {
                    if slot.as_ref().is_some_and(|(d, n)| d == dev && n == inode) {
                        return Some((i, "inode"));
                    }
                }
            }
        }
        None
    }

    /// Decide one keyed group.
    pub fn decide(&self, t: &Touch) -> Decision {
        let Some((i, how)) = self.place(t) else {
            return Decision::Report {
                kind: "secret_path_touch",
                reason: "unresolved_path",
                watch: None,
                matched_by: "none",
            };
        };
        let Some(p) = self.cfg.paths.get(i) else {
            return Decision::Report { kind: "secret_path_touch", reason: "unresolved_path", watch: None, matched_by: "none" };
        };
        if p.decoy {
            return Decision::Report { kind: "secret_path_touch", reason: "decoy", watch: Some(i), matched_by: how };
        }
        let euid = t.ids.get("euid").copied();
        let declared = t.exe.as_deref().and_then(|exe| {
            p.readers.iter().position(|r| r.exe.as_os_str().as_bytes() == exe && r.uid.is_none_or(|u| Some(u) == euid))
        });
        match declared {
            Some(_) if uid_change(&t.ids) => {
                Decision::Report { kind: "uid_change", reason: "declared_reader", watch: Some(i), matched_by: how }
            }
            Some(r) => Decision::Counted { watch: i, reader: r },
            None => Decision::Report {
                kind: "secret_path_touch",
                reason: "undeclared_reader",
                watch: Some(i),
                matched_by: how,
            },
        }
    }

    /// Decide and act on one keyed group: count it, or build its event (`None` when it is
    /// counted or held back by the limiter).
    pub fn handle(
        &mut self,
        t: &Touch,
        boot: &str,
        route: Route,
        audit_ms: Option<i64>,
        now_ms: i64,
    ) -> Result<Option<AgentEvent>, AgentError> {
        match self.decide(t) {
            Decision::Counted { watch, reader } => {
                if let Some(c) = self.pending_reads.get_mut(watch).and_then(|r| r.get_mut(reader)) {
                    *c = c.saturating_add(1);
                }
                if let Some(c) = self.reads.get_mut(watch).and_then(|r| r.get_mut(reader)) {
                    *c = c.saturating_add(1);
                }
                *self.pending_other.entry("audit_secret_declared").or_default() += 1;
                Ok(None)
            }
            Decision::Report { kind, reason, watch, matched_by } => {
                let at = audit_ms.unwrap_or(now_ms);
                let key = (watch, t.exe.clone().unwrap_or_default(), t.ids.get("euid").copied());
                if !self.limiter.contains_key(&key) && self.limiter.len() >= MAX_LIMITER_KEYS {
                    let oldest = self.limiter.iter().min_by_key(|(_, w)| w.start_ms).map(|(k, _)| k.clone());
                    if let Some(k) = oldest {
                        self.limiter.remove(&k);
                    }
                }
                let w = self.limiter.entry(key).or_insert(Window { start_ms: at, sent: 0, suppressed: 0 });
                if at < w.start_ms || at - w.start_ms >= REPORT_WINDOW_MS {
                    w.start_ms = at;
                    w.sent = 0;
                }
                if w.sent >= REPORTS_PER_WINDOW {
                    w.suppressed = w.suppressed.saturating_add(1);
                    if let Some(i) = watch {
                        if let Some(c) = self.pending_suppressed.get_mut(i) {
                            *c = c.saturating_add(1);
                        }
                        if let Some(c) = self.suppressed.get_mut(i) {
                            *c = c.saturating_add(1);
                        }
                    }
                    *self.pending_other.entry("audit_secret_suppressed").or_default() += 1;
                    return Ok(None);
                }
                w.sent = w.sent.saturating_add(1);
                let before = std::mem::take(&mut w.suppressed);
                *self.pending_other.entry(if kind == "uid_change" { "audit_secret_uid_change" } else { "audit_secret_reported" }).or_default() += 1;
                let data = self.render(t, boot, kind, reason, watch, matched_by, before);
                AgentEvent::build_at(Source::Audit, route, audit_ms, now_ms, data).map(Some)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render(
        &self,
        t: &Touch,
        boot: &str,
        kind: &str,
        reason: &str,
        watch: Option<usize>,
        matched_by: &str,
        suppressed_before: u64,
    ) -> Map {
        let text = |b: &[u8], max: usize| Value::from(bounded_text(&String::from_utf8_lossy(b), max).0);
        let mut process = Map::new();
        if let Some(e) = &t.exe {
            process.insert("exe".into(), text(e, 256));
        }
        if let Some(c) = &t.comm {
            process.insert("comm".into(), text(c, 32));
        }
        for (k, v) in &t.ids {
            process.insert((*k).into(), Value::from(*v));
        }
        if let Some(tty) = &t.tty {
            process.insert("tty".into(), Value::from(tty.as_str()));
        }
        let watch_value = watch.and_then(|i| self.cfg.paths.get(i)).map_or(Value::Null, |p| {
            Value::Object(Map::from([
                ("label".into(), Value::from(p.label.as_str())),
                ("path".into(), text(p.path.as_os_str().as_bytes(), 512)),
                ("folder".into(), Value::Bool(p.folder)),
                ("decoy".into(), Value::Bool(p.decoy)),
            ]))
        });
        // The name the program used, only when it was not placed (what was opened then).
        let mut data = Map::from([
            ("kind".into(), Value::from(kind)),
            ("reason".into(), Value::from(reason)),
            ("source_id".into(), Value::from(self.source.as_str())),
            ("boot_id".into(), Value::from(boot)),
            ("serial".into(), Value::from(t.serial.as_str())),
            ("audit_time".into(), Value::from(t.audit_time.as_str())),
            ("audit_key".into(), Value::from(self.cfg.key.as_str())),
            ("watch".into(), watch_value),
            ("matched_by".into(), Value::from(matched_by)),
            ("process".into(), Value::Object(process)),
            ("uid_change".into(), Value::Bool(uid_change(&t.ids))),
            ("suppressed_before".into(), uint(suppressed_before)),
        ]);
        if watch.is_none() {
            let names: Vec<Value> = t.paths.iter().take(4).map(|(n, _, _)| text(n, 256)).collect();
            data.insert("names".into(), Value::Array(names));
        }
        if let Some(a) = &t.arch {
            data.insert("arch".into(), Value::from(a.as_str()));
        }
        if let Some(n) = t.syscall {
            data.insert("syscall".into(), Value::from(n));
        }
        if let Some(s) = t.success {
            data.insert("success".into(), Value::Bool(s));
        }
        if let Some(e) = t.exit {
            data.insert("exit".into(), crate::event::int(e));
        }
        data
    }

    /// A `secret_path_reads` summary when the counts changed and the last summary is
    /// at least `summary_seconds` old (or none was sent by this process).
    pub fn summary(&mut self, route_boot: &str, now_ms: i64) -> Result<Option<AgentEvent>, AgentError> {
        let due = match &self.summarized {
            None => true,
            Some((t, _, _)) => now_ms < *t || now_ms - t >= i64::from(self.cfg.summary_seconds) * 1000,
        };
        let changed = match &self.summarized {
            None => self.reads.iter().flatten().any(|n| *n > 0) || self.suppressed.iter().any(|n| *n > 0),
            Some((_, r, s)) => *r != self.reads || *s != self.suppressed,
        };
        if !due || !changed {
            return Ok(None);
        }
        let mut watches = Vec::new();
        for ((p, reads), suppressed) in self.cfg.paths.iter().zip(&self.reads).zip(&self.suppressed) {
            let readers: Vec<Value> = p
                .readers
                .iter()
                .zip(reads)
                .map(|(r, n)| {
                    let mut m = Map::from([
                        ("exe".into(), Value::from(bounded_text(&r.exe.to_string_lossy(), 256).0)),
                        ("reads".into(), uint(*n)),
                    ]);
                    m.insert("uid".into(), r.uid.map_or(Value::Null, Value::from));
                    Value::Object(m)
                })
                .collect();
            watches.push(Value::Object(Map::from([
                ("label".into(), Value::from(p.label.as_str())),
                ("decoy".into(), Value::Bool(p.decoy)),
                ("declared_reads".into(), uint(reads.iter().fold(0u64, |a, n| a.saturating_add(*n)))),
                ("readers".into(), Value::Array(readers)),
                ("suppressed".into(), uint(*suppressed)),
            ])));
        }
        let data = Map::from([
            ("kind".into(), Value::from("secret_path_reads")),
            ("source_id".into(), Value::from(self.source.as_str())),
            ("boot_id".into(), Value::from(route_boot)),
            ("cumulative".into(), Value::Bool(true)),
            ("watches".into(), Value::Array(watches)),
        ]);
        let e = AgentEvent::build(Source::Audit, Route::RetainOnly, now_ms, data)?;
        self.summarized = Some((now_ms, self.reads.clone(), self.suppressed.clone()));
        Ok(Some(e))
    }

    /// Write the counts gathered since the last checkpoint.
    pub fn checkpoint(&mut self, db: &spud_store::rusqlite::Connection) -> Result<(), AgentError> {
        for (p, row) in self.cfg.paths.iter().zip(self.pending_reads.iter_mut()) {
            for (r, n) in p.readers.iter().zip(row.iter_mut()) {
                crate::state::bump(db, &reader_counter(&self.source, &p.label, r), std::mem::take(n))?;
            }
        }
        for (p, n) in self.cfg.paths.iter().zip(self.pending_suppressed.iter_mut()) {
            crate::state::bump(db, &suppressed_counter(&self.source, &p.label), std::mem::take(n))?;
        }
        for (name, n) in std::mem::take(&mut self.pending_other) {
            crate::state::bump(db, name, n)?;
        }
        Ok(())
    }
}

/// The record shows an identity switch: the effective uid is not the login uid (when a
/// login uid is set) or not the real uid.
pub fn uid_change(ids: &BTreeMap<&'static str, u32>) -> bool {
    let (uid, euid, auid) = (ids.get("uid"), ids.get("euid"), ids.get("auid"));
    match euid {
        None => false,
        Some(e) => auid.is_some_and(|a| *a != AUID_UNSET && a != e) || uid.is_some_and(|u| u != e),
    }
}

/// The audit rule lines deployment installs for `cfg` (for `--check` output and docs).
pub fn rule_lines(cfg: &SecretWatchConfig) -> Vec<String> {
    cfg.paths.iter().map(|p| format!("-w {} -p r -k {}", p.path.display(), cfg.key)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> SecretWatchConfig {
        SecretWatchConfig {
            key: DEFAULT_KEY.into(),
            summary_seconds: 60,
            paths: vec![
                SecretPathConfig {
                    label: "admin_key".into(),
                    path: "/home/example/.ssh/id_ed25519".into(),
                    folder: false,
                    decoy: false,
                    readers: vec![
                        ReaderConfig { exe: "/usr/bin/ssh".into(), uid: Some(1000) },
                        ReaderConfig { exe: "/usr/bin/ssh-add".into(), uid: None },
                    ],
                },
                SecretPathConfig {
                    label: "decoy_key".into(),
                    path: "/home/example/.ssh/id_rsa_old".into(),
                    folder: false,
                    decoy: true,
                    readers: vec![],
                },
                SecretPathConfig {
                    label: "tokens".into(),
                    path: "/srv/example/tokens".into(),
                    folder: true,
                    decoy: false,
                    readers: vec![ReaderConfig { exe: "/usr/local/bin/example-app".into(), uid: None }],
                },
            ],
        }
    }

    fn db() -> spud_store::rusqlite::Connection {
        let db = spud_store::rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE counters (name TEXT PRIMARY KEY, value INTEGER NOT NULL CHECK (value >= 0)) WITHOUT ROWID;")
            .unwrap();
        db
    }

    fn touch(name: &str, exe: &str, uid: u32, euid: u32, auid: u32) -> Touch {
        Touch {
            audit_time: "1700000000.000".into(),
            serial: "7".into(),
            paths: vec![(name.as_bytes().to_vec(), Some("fd:01".into()), Some(42))],
            cwd: Some(b"/home/example".to_vec()),
            exe: Some(exe.as_bytes().to_vec()),
            comm: Some(b"x".to_vec()),
            ids: BTreeMap::from([("uid", uid), ("euid", euid), ("auid", auid)]),
            arch: Some("c000003e".into()),
            syscall: Some(257),
            success: Some(true),
            exit: Some(3),
            tty: None,
        }
    }

    fn kind(e: &AgentEvent) -> (String, String) {
        let v = e.to_value().unwrap();
        let d = v.get("data").unwrap();
        (d.get("kind").and_then(Value::as_str).unwrap().into(), d.get("reason").and_then(Value::as_str).unwrap_or("").into())
    }

    #[test]
    fn a_declared_reader_is_counted_not_sent() {
        let db = db();
        let mut w = SecretWatch::load(&db, "audit", cfg()).unwrap();
        let t = touch("/home/example/.ssh/id_ed25519", "/usr/bin/ssh", 1000, 1000, 1000);
        assert_eq!(w.handle(&t, "b", Route::Alert, Some(1), 2).unwrap(), None);
        // Relative name, made absolute with the working directory.
        let t = touch(".ssh/id_ed25519", "/usr/bin/ssh-add", 1000, 1000, 1000);
        assert_eq!(w.handle(&t, "b", Route::Alert, Some(1), 2).unwrap(), None);
        w.checkpoint(&db).unwrap();
        assert_eq!(crate::state::counter(&db, "audit_secret_declared").unwrap(), 2);
        let s = w.summary("b", 10).unwrap().unwrap();
        let v = s.to_value().unwrap();
        let watches = v.get("data").and_then(|d| d.get("watches")).and_then(Value::as_array).unwrap();
        let first = watches.first().unwrap();
        assert_eq!(first.get("declared_reads").and_then(Value::as_u64), Some(2));
        // Nothing changed: no second summary.
        assert_eq!(w.summary("b", 100_000).unwrap(), None);
        // Counts come back after a restart.
        let w2 = SecretWatch::load(&db, "audit", cfg()).unwrap();
        assert_eq!(w2.reads, vec![vec![1, 1], vec![], vec![0]]);
    }

    #[test]
    fn an_undeclared_reader_is_sent() {
        let db = db();
        let mut w = SecretWatch::load(&db, "audit", cfg()).unwrap();
        // The declared program as another uid, and another program, are both undeclared.
        for (exe, uid) in [("/usr/bin/ssh", 1001), ("/usr/bin/cat", 1000)] {
            let t = touch("/home/example/.ssh/id_ed25519", exe, uid, uid, uid);
            let e = w.handle(&t, "b", Route::Alert, Some(1), 2).unwrap().unwrap();
            assert_eq!(kind(&e), ("secret_path_touch".into(), "undeclared_reader".into()));
            assert_eq!(e.route(), Route::Alert);
        }
        // Below a folder entry.
        let t = touch("/srv/example/tokens/a/b", "/usr/bin/cat", 0, 0, 1000);
        let e = w.handle(&t, "b", Route::Alert, Some(1), 2).unwrap().unwrap();
        let v = e.to_value().unwrap();
        let d = v.get("data").unwrap();
        assert_eq!(d.get("watch").and_then(|w| w.get("label")).and_then(Value::as_str), Some("tokens"));
        assert_eq!(d.get("uid_change").and_then(Value::as_bool), Some(true));
        // A look-alike beside the folder is not below it: unresolved, still sent.
        let t = touch("/srv/example/tokens2", "/usr/bin/cat", 0, 0, 0);
        let e = w.handle(&t, "b", Route::Alert, Some(1), 2).unwrap().unwrap();
        assert_eq!(kind(&e), ("secret_path_touch".into(), "unresolved_path".into()));
    }

    #[test]
    fn the_decoy_is_sent_for_anyone() {
        let db = db();
        let mut w = SecretWatch::load(&db, "audit", cfg()).unwrap();
        for (exe, uid) in [("/usr/bin/ssh", 1000), ("/usr/sbin/backup", 0), ("/usr/local/bin/example-app", 0)] {
            let t = touch("/home/example/.ssh/id_rsa_old", exe, uid, uid, AUID_UNSET);
            let e = w.handle(&t, "b", Route::RetainOnly, Some(1), 2).unwrap().unwrap();
            assert_eq!(kind(&e), ("secret_path_touch".into(), "decoy".into()));
        }
    }

    #[test]
    fn inode_places_a_name_relative_to_another_directory() {
        let db = db();
        let mut w = SecretWatch::load(&db, "audit", cfg()).unwrap();
        w.set_inode(1, "fd:01", 42);
        let mut t = touch("id_rsa_old", "/usr/bin/ssh", 1000, 1000, 1000);
        t.cwd = Some(b"/tmp".to_vec());
        let e = w.handle(&t, "b", Route::Alert, Some(1), 2).unwrap().unwrap();
        assert_eq!(kind(&e), ("secret_path_touch".into(), "decoy".into()));
    }

    #[test]
    fn a_declared_reader_switching_identity_is_a_uid_change() {
        let db = db();
        let mut w = SecretWatch::load(&db, "audit", cfg()).unwrap();
        let t = touch("/home/example/.ssh/id_ed25519", "/usr/bin/ssh-add", 0, 0, 1000);
        let e = w.handle(&t, "b", Route::Alert, Some(1), 2).unwrap().unwrap();
        assert_eq!(kind(&e), ("uid_change".into(), "declared_reader".into()));
        // No login uid (a service) and the same real and effective uid: no switch.
        let mut ids = BTreeMap::from([("uid", 0), ("euid", 0), ("auid", AUID_UNSET)]);
        assert!(!uid_change(&ids));
        ids.insert("uid", 1000);
        assert!(uid_change(&ids));
    }

    #[test]
    fn repeats_past_the_window_limit_are_counted() {
        let db = db();
        let mut w = SecretWatch::load(&db, "audit", cfg()).unwrap();
        let t = touch("/home/example/.ssh/id_ed25519", "/usr/bin/cat", 1000, 1000, 1000);
        let mut sent = 0;
        for i in 0..20 {
            if w.handle(&t, "b", Route::Alert, Some(1000 + i), 2000).unwrap().is_some() {
                sent += 1;
            }
        }
        assert_eq!(sent, REPORTS_PER_WINDOW);
        // The next window sends again, carrying what was held back.
        let e = w.handle(&t, "b", Route::Alert, Some(1000 + REPORT_WINDOW_MS), REPORT_WINDOW_MS + 2000).unwrap().unwrap();
        let v = e.to_value().unwrap();
        assert_eq!(v.get("data").and_then(|d| d.get("suppressed_before")).and_then(Value::as_u64), Some(15));
        w.checkpoint(&db).unwrap();
        assert_eq!(crate::state::counter(&db, "audit_secret_suppressed").unwrap(), 15);
        assert_eq!(crate::state::counter(&db, "audit_secret_audit_admin_key_suppressed").unwrap(), 15);
    }

    #[test]
    fn settings_are_bounded() {
        assert!(cfg().validate().is_ok());
        let mut c = cfg();
        c.paths[1].readers.push(ReaderConfig { exe: "/usr/bin/ssh".into(), uid: None });
        assert!(c.validate().is_err(), "a decoy takes no readers");
        let mut c = cfg();
        c.paths[0].path = "/home/example/../etc/shadow".into();
        assert!(c.validate().is_err());
        let mut c = cfg();
        c.key = "bad key".into();
        assert!(c.validate().is_err());
        let mut c = cfg();
        c.paths[2].label = "admin_key".into();
        assert!(c.validate().is_err());
        assert_eq!(rule_lines(&cfg())[0], "-w /home/example/.ssh/id_ed25519 -p r -k spud_secret");
    }

    #[test]
    fn absolute_cleans_lexically() {
        assert_eq!(absolute(b"a/./b/../c", Some(b"/x//y")).unwrap(), b"/x/y/a/c".to_vec());
        assert_eq!(absolute(b"rel", None), None);
        assert_eq!(absolute(b"/../..", None).unwrap(), b"/".to_vec());
        assert_eq!(dev_text((253 << 8) | 1), "fd:01");
    }
}
