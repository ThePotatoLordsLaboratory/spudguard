//! Internal canaries (`[canary]`, default off; see `docs/CANARY.md`): inert honeyfiles and
//! connect-only decoy ports on an internal address.
//!
//! Without `[canary]`, with `enabled = false`, or with both lists empty, nothing here runs:
//! no thread, no socket, no inotify descriptor, no allocation kept ([`Canary::start`] gives
//! `None`).
//!
//! # Honeyfiles
//!
//! A honeyfile is an ordinary file the operator put there; it holds nothing real and nothing
//! should open it. The sensor never creates, opens, reads, hashes or changes one. Two
//! observers report touches:
//!
//! * **audit** (reads, with the program that did it): deployment installs a keyed watch
//!   (`-w <path> -p rwa -k <audit_key>`); an `audit_exec` source's record group carrying the
//!   key and naming a honeyfile is decided here ([`AuditCanary`]);
//! * **inotify** (changes only): write, metadata change, removal, rename. inotify names no
//!   program, so it is never asked about reads: a backup or a scan would be
//!   indistinguishable from an intruder.
//!
//! A read by a declared benign program ([`ExclusionConfig`]: a backup, an indexer, an
//! antivirus), or by SpudGuard itself, is sent `benign_excluded`, retain-only. Only a read can
//! be excluded: nothing declared benign has a reason to change a honeyfile. A metadata change
//! seen by inotify alone is sent retain-only too, because programs that restore access times
//! make one.
//!
//! # Decoy ports
//!
//! See [`decoy`].
//!
//! Every event is bounded, rate limited ([`Limiter`]) and names the canary by its
//! configured id and label: never a path, never content.

pub mod decoy;

use crate::error::{AgentError, reject};
use crate::event::{AgentEvent, Route, Source, uint};
use crate::fsutil::{self, FileKind, OpenError, Stat};
use inotify::{EventMask, Inotify, WatchDescriptor, WatchMask};
use serde::Deserialize;
use spud_proto::{Map, Value};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Most honeyfiles.
pub const MAX_HONEYFILES: usize = 32;
/// Most benign-program rules.
pub const MAX_EXCLUSIONS: usize = 16;
/// Most decoy ports.
pub const MAX_DECOYS: usize = 8;
/// Most known peers.
pub const MAX_KNOWN_PEERS: usize = 16;
/// Largest honeyfile: an inert file has no reason to be bigger.
pub const MAX_HONEYFILE_BYTES: u64 = 64 * 1024;
/// The audit key the deployment's rules carry when the settings name none.
pub const DEFAULT_AUDIT_KEY: &str = "spud_canary";
/// How often a canary that is not armed is tried again, and an armed honeyfile checked.
pub const RECHECK_MS: i64 = 60_000;
/// Events waiting for the spool; the rest are counted as dropped.
pub const MAX_PENDING: usize = 64;
/// The latch while a configured canary is not armed or an event was dropped.
pub const LATCH: &str = "canary_incomplete";

/// Why a program or peer is expected to touch a canary.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BenignClass {
    Backup,
    Indexer,
    Antivirus,
    /// Inventory, monitoring or vulnerability scanning.
    Monitoring,
    Maintenance,
    /// The sensor itself (built in; also configurable for another install path).
    SpudAgent,
    /// The root reader (built in; also configurable for another install path).
    SpudRootwatch,
}
impl BenignClass {
    /// Wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            BenignClass::Backup => "backup",
            BenignClass::Indexer => "indexer",
            BenignClass::Antivirus => "antivirus",
            BenignClass::Monitoring => "monitoring",
            BenignClass::Maintenance => "maintenance",
            BenignClass::SpudAgent => "spud_agent",
            BenignClass::SpudRootwatch => "spud_rootwatch",
        }
    }
}

/// `[canary]`. Absent or `enabled = false`: nothing runs.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct CanaryConfig {
    pub enabled: bool,
    /// The audit key of the deployment's honeyfile rules; not a secret watch's key.
    pub audit_key: String,
    /// `[[canary.honeyfiles]]`.
    pub honeyfiles: Vec<HoneyfileConfig>,
    /// `[[canary.exclusions]]`: programs expected to read a honeyfile.
    pub exclusions: Vec<ExclusionConfig>,
    /// `[[canary.decoys]]`.
    pub decoys: Vec<DecoyConfig>,
    /// `[[canary.known_peers]]`: addresses expected to connect to a decoy port.
    pub known_peers: Vec<KnownPeerConfig>,
}
impl Default for CanaryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            audit_key: DEFAULT_AUDIT_KEY.to_owned(),
            honeyfiles: Vec::new(),
            exclusions: Vec::new(),
            decoys: Vec::new(),
            known_peers: Vec::new(),
        }
    }
}

/// One honeyfile.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HoneyfileConfig {
    /// Canonical canary id (letters, digits, `_`, `-`; at most 48), unique among all canaries.
    pub id: String,
    /// What to call it in events, in place of its path (same characters; at most 32).
    pub label: String,
    /// Absolute path: no `..`, not in a protected place (system programs, credentials and
    /// settings, SpudGuard's own files), no symbolic link anywhere on it (checked when it is
    /// armed).
    pub path: PathBuf,
}

/// A program expected to read a honeyfile. Every member given must match. A program path is
/// required: a process chooses its own `comm`, so a name alone would let anyone claim to be
/// the backup.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExclusionConfig {
    pub class: BenignClass,
    /// Exact program path, as the kernel reports it (`exe=`).
    #[serde(default)]
    pub exe: Option<PathBuf>,
    /// Or a folder of programs, ending in `/`, at least two folders deep.
    #[serde(default)]
    pub exe_prefix: Option<String>,
    /// Also this process name.
    #[serde(default)]
    pub comm: Option<String>,
    /// Also this effective uid.
    #[serde(default)]
    pub uid: Option<u32>,
}

/// One decoy port.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DecoyConfig {
    pub id: String,
    pub label: String,
    /// `address:port`: an explicit loopback or internal address ([`decoy::bind_address`]).
    pub bind: String,
}

/// An address expected to connect to a decoy port (a vulnerability scanner, say).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KnownPeerConfig {
    pub class: BenignClass,
    pub ip: std::net::IpAddr,
}

fn label_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Places anyone may put a program in: never an excluded program's folder.
const OPEN_FOLDERS: [&str; 6] = ["/tmp", "/var/tmp", "/dev", "/home", "/run", "/proc"];
/// Where a honeyfile never belongs: places that hold no ordinary file, the system's programs,
/// its credentials (with their backups), login, library loading, audit, service and timed job
/// settings, and SpudGuard's own state. What opens these is the system at work, so a canary
/// there says nothing, and deployment would put its audit rule on them.
const PROTECTED_PLACES: [&str; 45] = [
    "/proc",
    "/sys",
    "/dev",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/boot",
    "/run/systemd",
    "/var/run/systemd",
    "/etc/systemd",
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/passwd",
    "/etc/group",
    "/etc/shadow-",
    "/etc/gshadow-",
    "/etc/passwd-",
    "/etc/group-",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/pam.d",
    "/etc/pam.conf",
    "/etc/security",
    "/etc/ssh",
    "/root/.ssh",
    "/etc/ld.so.preload",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/ld.so.cache",
    "/etc/audit",
    "/var/log/audit",
    "/etc/anacrontab",
    "/etc/crontab",
    "/etc/cron.d",
    "/etc/cron.hourly",
    "/etc/cron.daily",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
    "/var/spool/cron",
    "/run/spudguard",
    "/var/run/spudguard",
    "/var/lib/spudguard",
    "/var/lib/spudguard-vault",
];

/// A honeyfile may not be at `path` (`parts` are its components): it is at, under or above one
/// of the [`PROTECTED_PLACES`] or the state directory, or it is under SpudGuard's settings
/// (`/etc/spud*`) or an account's systemd units (`.config/systemd`), or it is the `.config`
/// folder that holds those.
fn protected(path: &Path, parts: &[&OsStr], state_dir: &Path) -> bool {
    let clash = |place: &Path| path.starts_with(place) || place.starts_with(path);
    clash(state_dir)
        || PROTECTED_PLACES.iter().any(|p| clash(Path::new(p)))
        || matches!(parts, [etc, name, ..] if *etc == "etc" && name.as_bytes().starts_with(b"spud"))
        || parts.windows(2).any(|w| matches!(w, [a, b] if *a == ".config" && *b == "systemd"))
        || parts.last().is_some_and(|p| *p == ".config")
}

impl ExclusionConfig {
    fn validate(&self) -> Result<(), AgentError> {
        let bad = || reject("canary_exclusion");
        let place = match (&self.exe, &self.exe_prefix) {
            (Some(p), None) => p.as_path(),
            (None, Some(p)) if p.ends_with('/') => Path::new(p),
            _ => return Err(bad()),
        };
        let depth = fsutil::components(place).map_err(|_| bad())?.len();
        if depth < 2
            || OPEN_FOLDERS.iter().any(|f| place.starts_with(f))
            || self.comm.as_ref().is_some_and(|c| c.is_empty() || c.len() > 15)
        {
            return Err(bad());
        }
        Ok(())
    }
    fn matches(&self, a: &Actor) -> bool {
        let Some(exe) = a.exe.as_deref() else { return false };
        let program = match (&self.exe, &self.exe_prefix) {
            (Some(p), _) => p.as_os_str().as_bytes() == exe,
            // `/..` never appears in a kernel-reported path; refused all the same.
            (None, Some(p)) => exe.starts_with(p.as_bytes()) && !exe.windows(3).any(|w| w == b"/.."),
            (None, None) => false,
        };
        program
            && self.comm.as_ref().is_none_or(|c| a.comm.as_deref() == Some(c.as_bytes()))
            && self.uid.is_none_or(|u| a.euid() == Some(u))
    }
}

impl CanaryConfig {
    /// Something is configured and switched on.
    pub fn active(&self) -> bool {
        self.enabled && !(self.honeyfiles.is_empty() && self.decoys.is_empty())
    }

    /// Pure checks (no file or socket), whether or not it is switched on: a wildcard or public
    /// address, or a path with `..` or in a protected place, is never accepted in a configuration.
    pub fn validate(&self, state_dir: &Path) -> Result<(), AgentError> {
        if !label_ok(&self.audit_key, 31) {
            return Err(reject("canary_audit_key"));
        }
        if self.honeyfiles.len() > MAX_HONEYFILES
            || self.exclusions.len() > MAX_EXCLUSIONS
            || self.decoys.len() > MAX_DECOYS
            || self.known_peers.len() > MAX_KNOWN_PEERS
        {
            return Err(reject("canary_limit"));
        }
        let mut ids = std::collections::BTreeSet::new();
        let names = self.honeyfiles.iter().map(|h| (&h.id, &h.label)).chain(self.decoys.iter().map(|d| (&d.id, &d.label)));
        for (id, label) in names {
            if !label_ok(id, 48) || !label_ok(label, 32) || !ids.insert(id) {
                return Err(reject("canary_id"));
            }
        }
        for (i, h) in self.honeyfiles.iter().enumerate() {
            let parts = fsutil::components(&h.path).map_err(|_| reject("canary_path"))?;
            if parts.is_empty()
                || h.path.as_os_str().as_bytes().ends_with(b"/")
                || protected(&h.path, &parts, state_dir)
                || self.honeyfiles.iter().take(i).any(|o| o.path == h.path)
            {
                return Err(reject("canary_path"));
            }
        }
        for e in &self.exclusions {
            e.validate()?;
        }
        let mut binds = Vec::new();
        for d in &self.decoys {
            let bind = decoy::bind_address(&d.bind)?;
            if binds.contains(&bind) {
                return Err(reject("canary_decoy_bind"));
            }
            binds.push(bind);
        }
        // Not multihomed: every port beyond loopback is on one and the same address, so a
        // sensor with a leg in two networks cannot offer a decoy in both.
        let mut outside = binds.iter().map(|b| b.ip()).filter(|ip| !ip.is_loopback());
        if let Some(first) = outside.next()
            && outside.any(|ip| ip != first)
        {
            return Err(reject("canary_decoy_multihomed"));
        }
        for (i, p) in self.known_peers.iter().enumerate() {
            if !decoy::internal(p.ip) || self.known_peers.iter().take(i).any(|o| o.ip == p.ip) {
                return Err(reject("canary_known_peer"));
            }
        }
        Ok(())
    }

    /// The audit rule lines deployment installs (docs and tests; the sensor installs none).
    pub fn rule_lines(&self) -> Vec<String> {
        self.honeyfiles.iter().map(|h| format!("-w {} -p rwa -k {}", h.path.display(), self.audit_key)).collect()
    }
}

/// Who touched a honeyfile, from its audit records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Actor {
    pub exe: Option<Vec<u8>>,
    pub comm: Option<Vec<u8>>,
    pub ids: BTreeMap<&'static str, u32>,
}
impl Actor {
    fn euid(&self) -> Option<u32> {
        self.ids.get("euid").copied()
    }
    /// Text the program chose, made printable ASCII: it can neither break the manager's checks
    /// (and so hide the event) nor carry control or direction characters.
    fn value(&self) -> Value {
        let text = |b: &[u8], max: usize| -> Value {
            let s: String =
                b.iter().take(max).map(|c| if c.is_ascii_graphic() || *c == b' ' { char::from(*c) } else { '?' }).collect();
            if s.is_empty() { Value::Null } else { Value::from(s) }
        };
        let mut m = Map::from([
            ("exe".to_owned(), text(self.exe.as_deref().unwrap_or_default(), 256)),
            ("comm".to_owned(), text(self.comm.as_deref().unwrap_or_default(), 32)),
        ]);
        for k in ["pid", "uid", "euid", "auid"] {
            m.insert(k.into(), self.ids.get(k).map_or(Value::Null, |v| Value::from(*v)));
        }
        Value::Object(m)
    }
}

/// What was done to a honeyfile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Touch {
    /// Metadata changed (owner, mode, times).
    Attrib,
    /// Opened or its attributes read. Reported by audit only.
    Open,
    /// An audited call this build does not name.
    Other,
    /// Written, or opened for writing.
    Modify,
    Rename,
    /// Another file is at its path.
    Replaced,
    Unlink,
}
impl Touch {
    /// Wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Touch::Attrib => "attrib",
            Touch::Open => "open",
            Touch::Other => "other",
            Touch::Modify => "modify",
            Touch::Rename => "rename",
            Touch::Replaced => "replaced",
            Touch::Unlink => "unlink",
        }
    }
}

/// The touch of an audited call: its architecture and number, and whether the honeyfile's
/// `PATH` record says the name was deleted. Anything not listed is [`Touch::Other`].
pub fn audit_touch(arch: Option<&str>, syscall: Option<u32>, deleted: bool) -> Touch {
    let by_call = match (arch, syscall) {
        (Some("c000003e"), Some(n)) => match n {
            2 | 89 | 191..=196 | 257 | 267 | 437 => Touch::Open,
            76 | 77 | 85 => Touch::Modify,
            87 | 263 => Touch::Unlink,
            82 | 264 | 316 => Touch::Rename,
            90..=94 | 188..=190 | 197..=199 | 260 | 268 | 452 => Touch::Attrib,
            _ => Touch::Other,
        },
        (Some("c00000b7"), Some(n)) => match n {
            8..=13 | 56 | 78 | 437 => Touch::Open,
            45 | 46 => Touch::Modify,
            35 => Touch::Unlink,
            38 | 276 => Touch::Rename,
            5..=7 | 14..=16 | 52..=55 | 452 => Touch::Attrib,
            _ => Touch::Other,
        },
        _ => Touch::Other,
    };
    if deleted && by_call != Touch::Rename { Touch::Unlink } else { by_call }
}

/// The programs whose reads are benign: the configured ones, and SpudGuard's own.
#[derive(Debug, Clone)]
pub struct Benign {
    rules: Vec<ExclusionConfig>,
    /// This process: its program and pid. Both must match.
    own: Option<(Vec<u8>, u32)>,
    /// The root reader installed beside it (run as root).
    rootwatch: Option<Vec<u8>>,
}
impl Benign {
    pub fn new(rules: &[ExclusionConfig]) -> Self {
        Self::with_own(rules, std::env::current_exe().ok().as_deref(), std::process::id())
    }
    /// [`Self::new`] for the program `own` running as `pid`.
    pub fn with_own(rules: &[ExclusionConfig], own: Option<&Path>, pid: u32) -> Self {
        let bytes = |p: &Path| p.as_os_str().as_bytes().to_vec();
        Self {
            rules: rules.to_vec(),
            own: own.map(|p| (bytes(p), pid)),
            rootwatch: own.and_then(Path::parent).map(|d| bytes(&d.join("spud-rootwatch"))),
        }
    }
    /// The class that makes this touch benign. Only a read ever is.
    pub fn class(&self, touch: Touch, actor: &Actor) -> Option<BenignClass> {
        if touch != Touch::Open {
            return None;
        }
        let exe = actor.exe.as_deref()?;
        if self.own.as_ref().is_some_and(|(own, pid)| own == exe && actor.ids.get("pid") == Some(pid)) {
            return Some(BenignClass::SpudAgent);
        }
        if self.rootwatch.as_deref() == Some(exe) && actor.euid() == Some(0) {
            return Some(BenignClass::SpudRootwatch);
        }
        self.rules.iter().find(|r| r.matches(actor)).map(|r| r.class)
    }
}

/// The bounds of a [`Limiter`].
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub window_ms: i64,
    /// Events per identity in a window; a benign identity gets one.
    pub per_key: u32,
    /// Events in a window, over all identities: alerts and benign ones each have this much,
    /// so benign noise never takes an alert's place.
    pub total: u32,
    /// Identities remembered.
    pub keys: usize,
}
/// Honeyfile touches.
pub const HONEYFILE_LIMITS: Limits = Limits { window_ms: 600_000, per_key: 5, total: 60, keys: 256 };
/// Decoy connections.
pub const DECOY_LIMITS: Limits = Limits { window_ms: 60_000, per_key: 1, total: 30, keys: 256 };

#[derive(Debug, Default)]
struct Window {
    start_ms: i64,
    sent: u32,
    suppressed: u64,
}
/// Bounded deduplication: what may be sent now, and how much was held back before.
#[derive(Debug)]
pub struct Limiter<K> {
    limits: Limits,
    windows: BTreeMap<K, Window>,
    totals: [Window; 2],
    /// Held back for identities no longer remembered; told with the next event sent.
    forgotten: u64,
}
impl<K: Ord + Clone> Limiter<K> {
    pub fn new(limits: Limits) -> Self {
        Self { limits, windows: BTreeMap::new(), totals: Default::default(), forgotten: 0 }
    }
    /// `Some(held back before)`: send it. `None`: hold it back (`n` occurrences counted).
    pub fn admit(&mut self, key: K, benign: bool, n: u64, now: i64) -> Option<u64> {
        let Limits { window_ms, per_key, total, keys } = self.limits;
        let fresh = |w: &mut Window| {
            if now < w.start_ms || now.saturating_sub(w.start_ms) >= window_ms {
                w.start_ms = now;
                w.sent = 0;
            }
        };
        if !self.windows.contains_key(&key) && self.windows.len() >= keys {
            let oldest = self.windows.iter().min_by_key(|(_, w)| w.start_ms).map(|(k, _)| k.clone());
            if let Some(w) = oldest.and_then(|k| self.windows.remove(&k)) {
                self.forgotten = self.forgotten.saturating_add(w.suppressed);
            }
        }
        let w = self.windows.entry(key).or_insert(Window { start_ms: now, ..Default::default() });
        fresh(w);
        let [alerts, quiet] = &mut self.totals;
        let all = if benign { quiet } else { alerts };
        fresh(all);
        if w.sent >= if benign { 1 } else { per_key } || all.sent >= total {
            w.suppressed = w.suppressed.saturating_add(n);
            return None;
        }
        w.sent = w.sent.saturating_add(1);
        all.sent = all.sent.saturating_add(1);
        Some(std::mem::take(&mut w.suppressed).saturating_add(std::mem::take(&mut self.forgotten)))
    }
    /// Identities remembered.
    pub fn len(&self) -> usize {
        self.windows.len()
    }
    pub fn is_empty(&self) -> bool {
        self.windows.is_empty()
    }
}

/// Counters not yet saved.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub alerts: u64,
    pub benign: u64,
    pub unattributed: u64,
    pub suppressed: u64,
    pub dropped: u64,
}
impl Counts {
    /// Save and clear them.
    pub fn save(&mut self, db: &spud_store::rusqlite::Connection) -> Result<(), AgentError> {
        let c = std::mem::take(self);
        for (name, n) in [
            ("canary_alerts", c.alerts),
            ("canary_benign_excluded", c.benign),
            ("canary_unattributed", c.unattributed),
            ("canary_suppressed", c.suppressed),
            ("canary_dropped", c.dropped),
        ] {
            crate::state::bump(db, name, n)?;
        }
        Ok(())
    }
}

/// One honeyfile touch, before it is rendered.
struct Report<'a> {
    file: &'a HoneyfileConfig,
    touch: Touch,
    /// Audit: who and whether the call succeeded. inotify: nobody.
    actor: Option<(&'a Actor, Option<bool>)>,
    class: Option<BenignClass>,
    occurrence: String,
    suppressed_before: u64,
}
impl Report<'_> {
    /// Alert-eligible, unless it is benign, or a metadata change nobody is named for.
    fn route(&self) -> Route {
        if self.class.is_some() || (self.actor.is_none() && self.touch == Touch::Attrib) {
            Route::RetainOnly
        } else {
            Route::Alert
        }
    }
    fn event(&self, own_ms: Option<i64>, now: i64) -> Result<AgentEvent, AgentError> {
        let success = self.actor.and_then(|(_, s)| s);
        let data = Map::from([
            ("canary_kind".into(), Value::from("honeyfile_touch")),
            ("canary_id".into(), Value::from(self.file.id.as_str())),
            ("label".into(), Value::from(self.file.label.as_str())),
            ("touch".into(), Value::from(self.touch.as_str())),
            ("observer".into(), Value::from(if self.actor.is_some() { "audit" } else { "inotify" })),
            ("actor".into(), self.actor.map_or(Value::Null, |(a, _)| a.value())),
            ("success".into(), success.map_or(Value::Null, Value::Bool)),
            ("benign_excluded".into(), Value::Bool(self.class.is_some())),
            ("exclusion".into(), self.class.map_or(Value::Null, |c| Value::from(c.as_str()))),
            ("suppressed_before".into(), uint(self.suppressed_before)),
            ("occurrence".into(), Value::from(self.occurrence.as_str())),
        ]);
        AgentEvent::build_at(Source::Canary, self.route(), own_ms, now, data)
    }
}

/// One `PATH` record of a group.
#[derive(Debug, Default)]
pub struct AuditPath {
    pub name: Vec<u8>,
    pub dev: Option<String>,
    pub inode: Option<u64>,
    /// The call removed this name.
    pub deleted: bool,
}

/// What a record group carrying the canary key says.
#[derive(Debug, Default)]
pub struct AuditGroup {
    /// The group's identity: boot, audit time, serial.
    pub occurrence: String,
    pub audit_ms: Option<i64>,
    pub paths: Vec<AuditPath>,
    pub cwd: Option<Vec<u8>>,
    pub actor: Actor,
    pub arch: Option<String>,
    pub syscall: Option<u32>,
    pub success: Option<bool>,
}

/// A honeyfile touch's identity for the limiter: file, touch, program, effective uid.
type TouchKey = (usize, Touch, Vec<u8>, Option<u32>);

/// Honeyfile touches from audit record groups (one per `audit_exec` source).
#[derive(Debug)]
pub struct AuditCanary {
    key: String,
    files: Vec<HoneyfileConfig>,
    benign: Benign,
    /// Device and inode of each file, from the last refresh.
    inodes: Vec<Option<(String, u64)>>,
    stat_ms: Option<i64>,
    limiter: Limiter<TouchKey>,
    counts: Counts,
}
impl AuditCanary {
    /// `None` when no honeyfile is switched on.
    pub fn new(cfg: Option<&CanaryConfig>) -> Option<Self> {
        let cfg = cfg.filter(|c| c.enabled && !c.honeyfiles.is_empty())?;
        Some(Self {
            key: cfg.audit_key.clone(),
            files: cfg.honeyfiles.clone(),
            benign: Benign::new(&cfg.exclusions),
            inodes: vec![None; cfg.honeyfiles.len()],
            stat_ms: None,
            limiter: Limiter::new(HONEYFILE_LIMITS),
            counts: Counts::default(),
        })
    }
    /// The audit key of the rules.
    pub fn key(&self) -> &str {
        &self.key
    }
    /// Replace the benign programs (tests).
    pub fn set_benign(&mut self, benign: Benign) {
        self.benign = benign;
    }
    /// Refresh each file's device and inode, at most once a minute (`stat`: not a read).
    pub fn refresh(&mut self, now: i64) {
        use std::os::unix::fs::MetadataExt;
        if self.stat_ms.is_some_and(|t| now >= t && now - t < RECHECK_MS) {
            return;
        }
        self.stat_ms = Some(now);
        for (slot, f) in self.inodes.iter_mut().zip(&self.files) {
            *slot = std::fs::symlink_metadata(&f.path).ok().map(|m| (crate::secret_watch::dev_text(m.dev()), m.ino()));
        }
    }
    /// The file the group named, by path or by inode, and whether its name was deleted.
    fn place(&self, g: &AuditGroup) -> Option<(usize, bool)> {
        g.paths.iter().find_map(|p| {
            let abs = crate::secret_watch::absolute(&p.name, g.cwd.as_deref());
            let by_name =
                || abs.as_deref().and_then(|a| self.files.iter().position(|f| f.path.as_os_str().as_bytes() == a));
            let by_inode = || {
                let (dev, inode) = (p.dev.as_ref()?, p.inode.as_ref()?);
                self.inodes.iter().position(|s| s.as_ref().is_some_and(|(d, n)| d == dev && n == inode))
            };
            by_name().or_else(by_inode).map(|i| (i, p.deleted))
        })
    }
    /// The group names no honeyfile: `None`, and it stays an ordinary audit group. Otherwise
    /// its event, or `Some(None)` when the limiter held it back (counted).
    pub fn handle(&mut self, g: &AuditGroup, now: i64) -> Option<Result<Option<AgentEvent>, AgentError>> {
        let (index, deleted) = self.place(g)?;
        let file = self.files.get(index)?;
        let touch = audit_touch(g.arch.as_deref(), g.syscall, deleted);
        let class = self.benign.class(touch, &g.actor);
        let key = (index, touch, g.actor.exe.clone().unwrap_or_default(), g.actor.euid());
        let Some(suppressed_before) = self.limiter.admit(key, class.is_some(), 1, now) else {
            self.counts.suppressed += 1;
            return Some(Ok(None));
        };
        let report = Report {
            file,
            touch,
            actor: Some((&g.actor, g.success)),
            class,
            occurrence: g.occurrence.clone(),
            suppressed_before,
        };
        if class.is_some() {
            self.counts.benign += 1;
        } else {
            self.counts.alerts += 1;
        }
        Some(report.event(g.audit_ms, now).map(Some))
    }
    /// Save the counts gathered since the last checkpoint.
    pub fn checkpoint(&mut self, db: &spud_store::rusqlite::Connection) -> Result<(), AgentError> {
        self.counts.save(db)
    }
}

/// Check a honeyfile without opening it: a regular file with one name, no symbolic link on its
/// path, at most [`MAX_HONEYFILE_BYTES`], that only root or the sensor's own account could
/// have put there or can change.
pub fn check_honeyfile(path: &Path) -> Result<Stat, &'static str> {
    let code = |e: OpenError| match e.code() {
        "missing" => "canary_missing",
        "symbolic_path_refused" => "canary_symlink",
        "permission_denied" => "canary_unreadable",
        _ => "canary_path",
    };
    let own = nix::unistd::geteuid().as_raw();
    let trusted = |st: &Stat| st.uid == 0 || st.uid == own;
    for (above, dir) in path.ancestors().skip(1).enumerate() {
        let fd = fsutil::open_dir_path(dir).map_err(code)?;
        let st = fsutil::fstat_fd(fd.as_fd()).map_err(code)?;
        // Above the parent, the sticky bit keeps others from moving what is not theirs (/tmp).
        let closed = st.mode & 0o022 == 0 || (above > 0 && st.mode & 0o1000 != 0);
        if !trusted(&st) || !closed {
            return Err("canary_custody");
        }
    }
    let (dir, name) = fsutil::open_parent(path).map_err(code)?;
    let st = fsutil::stat_at(dir.as_fd(), &name).map_err(code)?;
    match st.kind() {
        FileKind::Regular => {}
        FileKind::Symlink => return Err("canary_symlink"),
        _ => return Err("canary_not_regular"),
    }
    if st.nlink != 1 {
        return Err("canary_links");
    }
    if !trusted(&st) || st.mode & 0o022 != 0 {
        return Err("canary_custody");
    }
    if st.size > MAX_HONEYFILE_BYTES {
        return Err("canary_size");
    }
    Ok(st)
}

/// One honeyfile as watched.
struct Watched {
    file: HoneyfileConfig,
    /// Its watch and the identity it was made for.
    armed: Option<(WatchDescriptor, (u64, u64))>,
    /// Why it is not armed.
    fault: Option<&'static str>,
}

/// What inotify is asked: changes only, never opens or reads.
fn change_mask() -> WatchMask {
    WatchMask::MODIFY
        | WatchMask::CLOSE_WRITE
        | WatchMask::ATTRIB
        | WatchMask::DELETE_SELF
        | WatchMask::MOVE_SELF
        | WatchMask::DONT_FOLLOW
}

/// The running canaries of one supervisor.
pub struct Canary {
    files: Vec<Watched>,
    inotify: Option<Inotify>,
    limiter: Limiter<(usize, Touch)>,
    checked_ms: i64,
    decoys: Option<decoy::Decoys>,
    decoy_names: Vec<(String, String)>,
    known_peers: Vec<KnownPeerConfig>,
    decoy_limiter: Limiter<(usize, std::net::IpAddr)>,
    /// This start's token and event number: what makes each occurrence distinct.
    run: String,
    events: u64,
    pending: Vec<AgentEvent>,
    counts: Counts,
    /// The faults last logged.
    said: Vec<(String, &'static str)>,
    latched_ms: Option<i64>,
}

impl Canary {
    /// Arm what is configured. `None` (and nothing made) unless it is switched on.
    pub fn start(cfg: Option<&CanaryConfig>, now: i64) -> Option<Box<Self>> {
        let cfg = cfg.filter(|c| c.active())?;
        let mut out = Box::new(Self {
            files: cfg
                .honeyfiles
                .iter()
                .map(|f| Watched { file: f.clone(), armed: None, fault: None })
                .collect(),
            inotify: None,
            limiter: Limiter::new(HONEYFILE_LIMITS),
            checked_ms: now,
            decoys: decoy::Decoys::start(&cfg.decoys),
            decoy_names: cfg.decoys.iter().map(|d| (d.id.clone(), d.label.clone())).collect(),
            known_peers: cfg.known_peers.clone(),
            decoy_limiter: Limiter::new(DECOY_LIMITS),
            run: uuid::Uuid::new_v4().simple().to_string(),
            events: 0,
            pending: Vec::new(),
            counts: Counts::default(),
            said: Vec::new(),
            latched_ms: None,
        });
        if !out.files.is_empty() {
            out.inotify = Inotify::init().ok();
        }
        for i in 0..out.files.len() {
            out.arm(i);
        }
        Some(out)
    }

    /// Check honeyfile `i` and watch it.
    fn arm(&mut self, i: usize) {
        let Some(w) = self.files.get_mut(i) else { return };
        let armed = (|| {
            let ino = self.inotify.as_mut().ok_or("canary_inotify")?;
            let before = check_honeyfile(&w.file.path)?;
            let wd = ino.watches().add(&w.file.path, change_mask()).map_err(|_| "canary_unwatchable")?;
            // The file checked is the file watched.
            match check_honeyfile(&w.file.path) {
                Ok(after) if after.identity() == before.identity() => Ok((wd, before.identity())),
                _ => {
                    let _ = ino.watches().remove(wd);
                    Err("canary_changed")
                }
            }
        })();
        match armed {
            Ok(a) => (w.armed, w.fault) = (Some(a), None),
            Err(code) => (w.armed, w.fault) = (None, Some(code)),
        }
    }

    /// Every canary not armed now, by id, with the sensor's own code.
    pub fn faults(&self) -> Vec<(String, &'static str)> {
        let files = self.files.iter().filter_map(|w| w.fault.map(|f| (w.file.id.clone(), f)));
        let ports = self.decoys.iter().flat_map(decoy::Decoys::faults).filter_map(|(i, f)| {
            self.decoy_names.get(i).map(|(id, _)| (id.clone(), f))
        });
        files.chain(ports).collect()
    }

    /// Take what happened since the last call into [`Self::pending`].
    pub fn collect(&mut self, now: i64) {
        self.honeyfiles(now);
        self.connections(now);
    }

    fn push(&mut self, e: Result<AgentEvent, AgentError>) {
        match e {
            Ok(e) if self.pending.len() < MAX_PENDING => self.pending.push(e),
            _ => self.counts.dropped = self.counts.dropped.saturating_add(1),
        }
    }

    fn occurrence(&mut self) -> String {
        self.events = self.events.saturating_add(1);
        format!("{}:{}", self.run, self.events)
    }

    fn honeyfiles(&mut self, now: i64) {
        let Some(mut ino) = self.inotify.take() else { return };
        let mut seen: BTreeMap<usize, Touch> = BTreeMap::new();
        let mut lost = false;
        // Watches the kernel dropped by itself: made again.
        let mut dead = std::collections::BTreeSet::new();
        let mut buf = [0u8; 4096];
        for _ in 0..16 {
            let Ok(events) = ino.read_events(&mut buf) else { break };
            let mut any = false;
            for e in events {
                any = true;
                lost |= e.mask.contains(EventMask::Q_OVERFLOW);
                let Some(i) = self.files.iter().position(|w| w.armed.as_ref().is_some_and(|(wd, _)| *wd == e.wd)) else {
                    continue;
                };
                let touch = if e.mask.contains(EventMask::DELETE_SELF) {
                    Touch::Unlink
                } else if e.mask.contains(EventMask::MOVE_SELF) {
                    Touch::Rename
                } else if e.mask.intersects(EventMask::MODIFY | EventMask::CLOSE_WRITE) {
                    Touch::Modify
                } else if e.mask.contains(EventMask::ATTRIB) {
                    Touch::Attrib
                } else {
                    // Unmounted, or the watch dropped by the kernel: checked below.
                    lost = true;
                    dead.insert(i);
                    continue;
                };
                let t = seen.entry(i).or_insert(touch);
                *t = (*t).max(touch);
            }
            if !any {
                break;
            }
        }
        let whole = lost || now < self.checked_ms || now.saturating_sub(self.checked_ms) >= RECHECK_MS;
        if whole {
            self.checked_ms = now;
        }
        let mut again = Vec::new();
        for (i, w) in self.files.iter_mut().enumerate() {
            let touched = seen.contains_key(&i);
            let Some((wd, identity)) = w.armed.take() else {
                if whole {
                    again.push(i);
                }
                continue;
            };
            if !touched && !whole {
                w.armed = Some((wd, identity));
                continue;
            }
            // What is at the path now: the last link going shows first as a metadata change,
            // and a queue that overflowed may have lost the rest.
            let state = check_honeyfile(&w.file.path);
            let moved = match state {
                Ok(st) if st.identity() == identity => None,
                Ok(_) => Some(Touch::Replaced),
                Err("canary_missing") => Some(Touch::Unlink),
                // Still there, but its custody is no longer what it was.
                Err(_) => None,
            };
            if let Some(m) = moved
                && seen.get(&i).is_none_or(|t| *t == Touch::Attrib)
            {
                seen.insert(i, m);
            }
            if moved.is_none() && state.is_ok() && !dead.contains(&i) && seen.get(&i).is_none_or(|t| *t <= Touch::Modify) {
                w.armed = Some((wd, identity));
            } else {
                let _ = ino.watches().remove(wd);
                again.push(i);
            }
        }
        self.inotify = Some(ino);
        for (i, touch) in seen {
            let occurrence = self.occurrence();
            let Some(suppressed_before) = self.limiter.admit((i, touch), touch == Touch::Attrib, 1, now) else {
                self.counts.suppressed += 1;
                continue;
            };
            let Some(w) = self.files.get(i) else { continue };
            let report = Report { file: &w.file, touch, actor: None, class: None, occurrence, suppressed_before };
            if report.route() == Route::Alert {
                self.counts.alerts += 1;
            } else {
                self.counts.unattributed += 1;
            }
            let e = report.event(None, now);
            self.push(e);
        }
        for i in again {
            self.arm(i);
        }
    }

    fn connections(&mut self, now: i64) {
        let Some((conns, lost)) = self.decoys.as_ref().map(decoy::Decoys::take) else { return };
        self.counts.dropped = self.counts.dropped.saturating_add(lost);
        // One event per port and peer, however often it connected this turn.
        let mut groups: BTreeMap<(usize, std::net::IpAddr), (decoy::Conn, u64)> = BTreeMap::new();
        for c in conns {
            groups.entry((c.index, c.peer.ip())).or_insert((c, 0)).1 += 1;
        }
        for ((index, ip), (c, n)) in groups {
            let class = self.known_peers.iter().find(|p| p.ip == ip).map(|p| p.class);
            let Some(suppressed_before) = self.decoy_limiter.admit((index, ip), class.is_some(), n, now) else {
                self.counts.suppressed = self.counts.suppressed.saturating_add(n);
                continue;
            };
            let occurrence = self.occurrence();
            let Some((id, label)) = self.decoy_names.get(index) else { continue };
            let data = Map::from([
                ("canary_kind".into(), Value::from("decoy_port_connect")),
                ("canary_id".into(), Value::from(id.as_str())),
                ("label".into(), Value::from(label.as_str())),
                ("srcip".into(), Value::from(ip.to_string())),
                ("srcport".into(), Value::from(u32::from(c.peer.port()))),
                ("dstip".into(), Value::from(c.local.ip().to_string())),
                ("dstport".into(), Value::from(u32::from(c.local.port()))),
                ("connections".into(), uint(n)),
                ("benign_excluded".into(), Value::Bool(class.is_some())),
                ("exclusion".into(), class.map_or(Value::Null, |c| Value::from(c.as_str()))),
                ("suppressed_before".into(), uint(suppressed_before)),
                ("occurrence".into(), Value::from(occurrence)),
            ]);
            let route = if class.is_some() {
                self.counts.benign += 1;
                Route::RetainOnly
            } else {
                self.counts.alerts += 1;
                Route::Alert
            };
            let e = AgentEvent::build_at(Source::Canary, route, Some(c.at_ms), now, data);
            self.push(e);
        }
    }

    /// Events not yet in the spool.
    pub fn pending(&self) -> &[AgentEvent] {
        &self.pending
    }
    /// The spool took every pending event.
    pub fn admitted(&mut self) {
        self.pending.clear();
    }
    /// The decoy addresses listened on now (tests).
    pub fn listening(&self) -> Vec<std::net::SocketAddr> {
        self.decoys.as_ref().map(decoy::Decoys::listening).unwrap_or_default()
    }

    /// Save the counters; log and latch what is not armed (the latch again each minute while
    /// it lasts).
    pub fn report(&mut self, db: &spud_store::rusqlite::Connection, now: i64) -> Result<(), AgentError> {
        let dropped = self.counts.dropped > 0;
        if self.counts != Counts::default() {
            // A failed write keeps the counts for the next turn.
            let mut counts = self.counts;
            counts.save(db)?;
            self.counts = Counts::default();
        }
        let faults = self.faults();
        if faults != self.said {
            for (id, code) in faults.iter().filter(|f| !self.said.contains(f)) {
                tracing::error!(canary = %id, code, "canary_not_armed");
            }
            for (id, _) in self.said.iter().filter(|(id, _)| !faults.iter().any(|(f, _)| f == id)) {
                tracing::info!(canary = %id, "canary_armed");
            }
            self.said = faults;
        }
        let due = self.latched_ms.is_none_or(|t| now < t || now.saturating_sub(t) >= RECHECK_MS);
        if dropped || (!self.said.is_empty() && due) {
            crate::state::latch(db, LATCH, now)?;
            self.latched_ms = Some(now);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
