//! The threat-list file of `spud-flowd`: how it is read, when it is read again, and what health says
//! about it.
//!
//! The file is public data written by another program (a fetcher under another account), so it is
//! not owner-only. What this module guarantees instead:
//!
//! * the file is a regular file, not a symbolic link, with one link, not writable by group or
//!   others, no larger than [`MAX_INTEL_BYTES`], and readable by the service; its folder is a real
//!   folder not writable by group or others;
//! * at most `MAX_INTEL_BYTES + 1` bytes are ever read, and the bytes go to the detector's own
//!   loader ([`IntelLists::from_json`]), which bounds the counts;
//! * a refused or unparsable file never empties the lists in force: the last good lists stay, the
//!   failure is counted and a fixed error code is kept;
//! * nothing here fetches anything, opens a socket or writes a file.
//!
//! Time is an argument everywhere (the service passes its injectable clock), so tests need no sleeps.

use crate::detector::{IntelLists, MAX_INTEL_BYTES};
use crate::error::FlowError;
use serde::Serialize;
use spud_store::StoreError;
use std::fs::Metadata;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

/// Default seconds between looks at the file.
pub const DEFAULT_INTEL_RELOAD_SECS: u64 = 600;
/// Shortest accepted reload interval.
pub const MIN_INTEL_RELOAD_SECS: u64 = 60;
/// Longest accepted reload interval (one day).
pub const MAX_INTEL_RELOAD_SECS: u64 = 86_400;
/// Default age after which a loaded list is flagged `stale` (three days).
pub const DEFAULT_INTEL_MAX_AGE_SECS: u64 = 3 * 86_400;
/// Shortest accepted staleness bound (one hour).
pub const MIN_INTEL_MAX_AGE_SECS: u64 = 3_600;
/// Longest accepted staleness bound (ninety days).
pub const MAX_INTEL_MAX_AGE_SECS: u64 = 90 * 86_400;
/// Longest fetch-time text health will repeat.
const MAX_FETCHED_TEXT: usize = 64;

/// The two settings and the path, as validated from the service configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntelSettings {
    /// Absolute path of the list file.
    pub path: PathBuf,
    /// Seconds between looks at the file.
    pub reload_secs: u64,
    /// Age after which a loaded list is flagged stale.
    pub max_age_secs: u64,
}

/// A plain absolute file path: no `.` or `..` component.
pub fn plain_absolute_file(path: &Path) -> bool {
    path.is_absolute()
        && path.file_name().is_some()
        && path.components().all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

/// What identifies one state of the file while it is being read: if it differs before and after the
/// read, the file moved under the reader and the read is refused. (Whether the content changed since
/// the last look is decided by a digest of the content, never by times alone.)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileId {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl FileId {
    fn of(m: &Metadata) -> FileId {
        FileId {
            dev: m.dev(),
            ino: m.ino(),
            size: m.len(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
        }
    }
}

/// A file that passed every check, read within the bound.
#[derive(Debug)]
pub struct IntelBytes {
    /// The content (at most [`MAX_INTEL_BYTES`]).
    pub bytes: Vec<u8>,
    /// The file's modification time (Unix seconds), if it is not before 1970.
    pub modified_unix: Option<u64>,
}

fn check_dir(m: &Metadata) -> Result<(), &'static str> {
    if m.file_type().is_symlink() || !m.is_dir() || m.mode() & 0o022 != 0 {
        return Err("intel_dir_unsafe");
    }
    Ok(())
}

fn check_file(m: &Metadata) -> Result<(), &'static str> {
    if m.file_type().is_symlink() {
        return Err("intel_symlink");
    }
    if !m.is_file() {
        return Err("intel_not_regular");
    }
    if m.nlink() != 1 {
        return Err("intel_hard_linked");
    }
    if m.mode() & 0o022 != 0 {
        return Err("intel_mode_unsafe");
    }
    if m.len() > MAX_INTEL_BYTES as u64 {
        return Err("intel_too_large");
    }
    Ok(())
}

/// Check the folder and the file and read it with a bounded read. Every refusal is a fixed code:
/// `intel_missing`, `intel_dir_unsafe`, `intel_symlink`, `intel_not_regular`, `intel_hard_linked`,
/// `intel_mode_unsafe`, `intel_too_large`, `intel_unreadable`, `intel_changed_while_reading`.
pub fn read_intel_file(path: &Path) -> Result<IntelBytes, &'static str> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).ok_or("intel_path_invalid")?;
    let dir = std::fs::symlink_metadata(parent).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => "intel_missing",
        _ => "intel_unreadable",
    })?;
    check_dir(&dir)?;
    let before = std::fs::symlink_metadata(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => "intel_missing",
        _ => "intel_unreadable",
    })?;
    check_file(&before)?;
    let mut file = spud_store::fs::open_regular_reader(path).map_err(|e| match e {
        StoreError::NotRegular | StoreError::Symlink => "intel_not_regular",
        _ => "intel_unreadable",
    })?;
    let opened = file.metadata().map_err(|_| "intel_unreadable")?;
    if opened.dev() != before.dev() || opened.ino() != before.ino() {
        return Err("intel_changed_while_reading");
    }
    // The opened descriptor is the one that counts: check it again, not only the name.
    check_file(&opened)?;
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_INTEL_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "intel_unreadable")?;
    if bytes.len() > MAX_INTEL_BYTES {
        return Err("intel_too_large");
    }
    let after = file.metadata().map_err(|_| "intel_unreadable")?;
    if FileId::of(&after) != FileId::of(&opened) {
        return Err("intel_changed_while_reading");
    }
    let modified_unix = u64::try_from(opened.mtime()).ok();
    Ok(IntelBytes { bytes, modified_unix })
}

/// What `--check` found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntelCheck {
    /// No file there yet: the service would start with empty lists and say so in health.
    Absent,
    /// The file would be accepted.
    Accepted,
}

impl IntelCheck {
    /// The fixed line `--check` prints for this outcome.
    pub fn line(self) -> &'static str {
        match self {
            IntelCheck::Absent => "intel_file absent",
            IntelCheck::Accepted => "intel_file accepted",
        }
    }
}

/// Would the service accept the file? A missing file is fine; any other refusal or a file the loader
/// rejects is an error with its fixed code. Nothing from the file is returned.
pub fn check_intel_file(path: &Path) -> Result<IntelCheck, FlowError> {
    match read_intel_file(path) {
        Err("intel_missing") => Ok(IntelCheck::Absent),
        Err(code) => Err(FlowError::Config(code)),
        Ok(file) => IntelLists::from_json(&file.bytes).map(|_| IntelCheck::Accepted),
    }
}

/// A digest of the content (SipHash with its fixed zero keys, so it is the same in every process).
/// It only decides "same bytes as last time"; it is no security boundary, the bytes are parsed
/// strictly either way.
fn content_hash(bytes: &[u8]) -> u64 {
    use std::hash::Hasher;
    let mut h = std::collections::hash_map::DefaultHasher::new();
    h.write(bytes);
    h.finish()
}

/// The fetch time a list states, as Unix seconds: a JSON number, or an RFC 3339 string.
fn fetched_unix(text: &str) -> Option<u64> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    match value {
        serde_json::Value::Number(n) => {
            let secs = n.as_f64()?;
            (0.0..1e12).contains(&secs).then_some(secs as u64)
        }
        serde_json::Value::String(s) => {
            let t = time::OffsetDateTime::parse(&s, &time::format_description::well_known::Rfc3339).ok()?;
            u64::try_from(t.unix_timestamp()).ok()
        }
        _ => None,
    }
}

/// The fetch time as text for health: bounded, plain characters only, else nothing.
fn fetched_text(text: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let plain = match value {
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::String(s) => s,
        _ => return None,
    };
    let ok = !plain.is_empty()
        && plain.len() <= MAX_FETCHED_TEXT
        && plain.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '+' | '-' | ' ' | '/'));
    ok.then_some(plain)
}

/// The `intel` object of the health file. No address or network from the list appears in it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct IntelFacts {
    /// True when the `intel` setting names a file.
    pub configured: bool,
    /// True when a list is in force.
    pub loaded: bool,
    /// Threat addresses in force.
    pub addresses: usize,
    /// Threat networks in force.
    pub networks: usize,
    /// The list's own fetch time as it states it (a number or a date text), if it states one.
    pub fetched_at: Option<String>,
    /// Unix time the list in force was loaded (`null` when none is).
    pub loaded_at_unix: Option<u64>,
    /// Seconds since the fetch time, or since the file's modification time when it states none.
    pub age_secs: Option<u64>,
    /// What `age_secs` counts from: `fetched_at`, `file_time` or `null`.
    pub age_basis: Option<&'static str>,
    /// Successful loads made by the reload timer after the start-up attempt.
    pub reloads: u64,
    /// Attempts refused or unparsable (start-up included). A file that is refused is counted at every
    /// look; a readable file that does not parse is counted once, until it changes.
    pub failures: u64,
    /// The code of the last failure, until a load succeeds. Fixed codes only.
    pub last_error: Option<&'static str>,
    /// True when the list in force is older than `max_age_secs`. It stays in force; this is for the reader.
    pub stale: bool,
    /// The configured reload interval (`null` when not configured).
    pub reload_interval_secs: Option<u64>,
    /// The configured staleness bound (`null` when not configured).
    pub max_age_secs: Option<u64>,
}

/// Looks at the file at start and every `reload_secs`, and keeps what health reports.
#[derive(Debug)]
pub struct IntelTracker {
    settings: Option<IntelSettings>,
    last_look_ms: Option<u64>,
    last_content: Option<(usize, u64)>,
    loaded_at_unix: Option<u64>,
    age_from: Option<(u64, &'static str)>,
    fetched_at: Option<String>,
    reloads: u64,
    failures: u64,
    last_error: Option<&'static str>,
    started: bool,
}

impl IntelTracker {
    /// No list configured: nothing is ever read.
    pub fn absent() -> Self {
        IntelTracker {
            settings: None,
            last_look_ms: None,
            last_content: None,
            loaded_at_unix: None,
            age_from: None,
            fetched_at: None,
            reloads: 0,
            failures: 0,
            last_error: None,
            started: false,
        }
    }

    /// A list is configured; call [`IntelTracker::start`] once before the loop.
    pub fn new(settings: IntelSettings) -> Self {
        IntelTracker { settings: Some(settings), ..IntelTracker::absent() }
    }

    /// True when a list is configured.
    pub fn configured(&self) -> bool {
        self.settings.is_some()
    }

    /// The start-up look. A missing or refused file is not fatal: the lists stay empty and health says so.
    pub fn start(&mut self, mono_ms: u64, now_unix: u64, install: &mut dyn FnMut(IntelLists)) {
        if self.settings.is_some() {
            self.look(mono_ms, now_unix, false, install);
        }
    }

    /// True when the reload interval has passed since the last look.
    pub fn due(&self, mono_ms: u64) -> bool {
        match (&self.settings, self.last_look_ms) {
            (Some(s), Some(last)) => mono_ms.saturating_sub(last) >= s.reload_secs.saturating_mul(1000),
            (Some(_), None) => !self.started,
            (None, _) => false,
        }
    }

    /// The periodic look; does nothing before the interval has passed.
    pub fn poll(&mut self, mono_ms: u64, now_unix: u64, install: &mut dyn FnMut(IntelLists)) {
        if self.due(mono_ms) {
            self.look(mono_ms, now_unix, true, install);
        }
    }

    fn look(&mut self, mono_ms: u64, now_unix: u64, reload: bool, install: &mut dyn FnMut(IntelLists)) {
        self.started = true;
        self.last_look_ms = Some(mono_ms);
        let Some(settings) = &self.settings else { return };
        let file = match read_intel_file(&settings.path) {
            Ok(f) => f,
            Err(code) => {
                // Refused at this look; the next look starts from scratch.
                self.last_content = None;
                self.fail(code);
                return;
            }
        };
        let content = (file.bytes.len(), content_hash(&file.bytes));
        if self.last_content == Some(content) {
            return; // the same bytes as at the last look: nothing to load, nothing to count again
        }
        self.last_content = Some(content);
        match IntelLists::from_json(&file.bytes) {
            Ok(lists) => {
                self.fetched_at = lists.fetched_at().and_then(fetched_text);
                self.age_from = match lists.fetched_at().and_then(fetched_unix) {
                    Some(t) => Some((t, "fetched_at")),
                    None => file.modified_unix.map(|t| (t, "file_time")),
                };
                install(lists);
                self.loaded_at_unix = Some(now_unix);
                self.last_error = None;
                if reload {
                    self.reloads = self.reloads.saturating_add(1);
                }
            }
            Err(e) => self.fail(e.code()),
        }
    }

    fn fail(&mut self, code: &'static str) {
        self.failures = self.failures.saturating_add(1);
        self.last_error = Some(code);
    }

    /// The `intel` object for health at wall time `now_unix`; `addresses` and `networks` are what the
    /// detector actually holds.
    pub fn facts(&self, now_unix: u64, addresses: usize, networks: usize) -> IntelFacts {
        let loaded = self.loaded_at_unix.is_some();
        let age_secs = self.age_from.filter(|_| loaded).map(|(t, _)| now_unix.saturating_sub(t));
        let max_age = self.settings.as_ref().map(|s| s.max_age_secs);
        IntelFacts {
            configured: self.settings.is_some(),
            loaded,
            addresses,
            networks,
            fetched_at: self.fetched_at.clone().filter(|_| loaded),
            loaded_at_unix: self.loaded_at_unix,
            age_secs,
            age_basis: self.age_from.filter(|_| loaded).map(|(_, b)| b),
            reloads: self.reloads,
            failures: self.failures,
            last_error: self.last_error,
            stale: matches!((age_secs, max_age), (Some(a), Some(m)) if a > m),
            reload_interval_secs: self.settings.as_ref().map(|s| s.reload_secs),
            max_age_secs: max_age,
        }
    }
}
