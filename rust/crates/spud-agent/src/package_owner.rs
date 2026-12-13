//! Which Debian package owns a watched file, and the checksum dpkg recorded for it
//! (`docs/PACKAGE-ACTIVITY.md`), for the file watch's records ([`crate::fim_watch`]).
//!
//! A small index, built lazily for the watched roots only, from dpkg's own world-readable
//! database:
//!
//! - `/var/lib/dpkg/status` and `/var/lib/dpkg/updates/*`: each installed package's
//!   `Conffiles:` (path and MD5 of the configuration files it ships). Almost every packaged
//!   file under `/etc` is a conffile, and `*.md5sums` does not list conffiles, so this is
//!   where their checksum is;
//! - `/var/lib/dpkg/info/*.list`: the paths each package installed (ownership of the
//!   other files);
//! - `/var/lib/dpkg/info/*.md5sums`: the MD5 of those other files.
//!
//! Only paths inside a watched root (within its depth) are kept. Bounds, all hard:
//! [`MAX_ENTRIES`] paths and [`MAX_STORED_BYTES`] of names kept (an index that reaches one
//! is `partial`: a path it does not hold is then not "unowned" but unknown);
//! [`MAX_INFO_NAMES`] names listed in the info folder; [`MAX_LINE`] bytes per line (a
//! longer line is skipped); [`STEP_READ_BYTES`] read and [`STEP_FILES`] files opened per
//! step, and [`STEP_MS`] of wall time per step (a build goes on over several steps);
//! [`MAX_BUILD_READ_BYTES`] read and [`MAX_BUILD_MS`] for a whole build (then it ends
//! `partial`). The database is looked at every [`CHECK_MS`] (two `stat`s) and rebuilt when
//! the status file or the updates folder changed, at most once every [`REBUILD_MIN_MS`];
//! the last finished index answers meanwhile, marked stale.
//!
//! The database is used only when the status file, the updates folder and the info folder
//! belong to the trusted owner (root) and nobody else may write them; otherwise the index
//! is `refused` and nothing is said about ownership. A machine without
//! `/var/lib/dpkg/status` is not a dpkg machine: the index is `absent` and the file
//! watch's records carry none of these fields. Nothing here is ever sent but a package
//! name checked against a fixed character set.
use crate::fsutil::{self, FileKind, OpenError};
use nix::errno::Errno;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::{BufRead, BufReader, Read};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

/// Paths kept in the index.
pub const MAX_ENTRIES: usize = 4096;
/// Bytes of paths and package names kept (each entry also counts [`ENTRY_OVERHEAD`]).
pub const MAX_STORED_BYTES: usize = 1 << 20;
/// What one entry is counted as beyond its path and names (map node, vectors).
pub const ENTRY_OVERHEAD: usize = 96;
/// Owners kept per path (a path several packages list, such as a shared folder).
pub const MAX_OWNERS: usize = 4;
/// Names listed in the info folder (a larger folder makes the index `partial`). A desktop
/// with 3,000 packages has about 15,000; only the `.list` and `.md5sums` names are kept.
pub const MAX_INFO_NAMES: usize = 32_768;
/// Longest line read; a longer one is skipped through its newline.
pub const MAX_LINE: usize = 4096;
/// Largest status file read; a larger one is refused (`status_too_large`).
pub const MAX_STATUS_BYTES: u64 = 32 * 1024 * 1024;
/// Files read from the updates folder (more: `partial`), and bytes of each.
pub const MAX_UPDATES: usize = 64;
pub const MAX_UPDATE_BYTES: u64 = 1024 * 1024;
/// Bytes read and files opened in one step, and its wall time.
pub const STEP_READ_BYTES: u64 = 2 * 1024 * 1024;
pub const STEP_FILES: usize = 256;
pub const STEP_MS: u64 = 50;
/// Bytes read and wall time for a whole build.
pub const MAX_BUILD_READ_BYTES: u64 = 128 * 1024 * 1024;
pub const MAX_BUILD_MS: i64 = 120_000;
/// How often the database is looked at, and the least time between two builds.
pub const CHECK_MS: i64 = 5_000;
pub const REBUILD_MIN_MS: i64 = 10_000;

/// Where dpkg's database is and who must own it.
#[derive(Clone, Debug)]
pub struct OwnerConfig {
    pub status: PathBuf,
    pub updates: PathBuf,
    pub info: PathBuf,
    /// The owner the database must have: root (0). Tests name their own id.
    pub owner: u32,
}
impl OwnerConfig {
    pub fn production() -> Self {
        OwnerConfig {
            status: PathBuf::from("/var/lib/dpkg/status"),
            updates: PathBuf::from("/var/lib/dpkg/updates"),
            info: PathBuf::from("/var/lib/dpkg/info"),
            owner: 0,
        }
    }
}

/// A watched place: an exact file, or a folder and the depth below it.
#[derive(Clone, Debug)]
pub struct Place {
    pub path: Vec<u8>,
    /// `None`: the file itself; `Some(d)`: a folder and `d` levels below it.
    pub depth: Option<u8>,
}
impl Place {
    fn holds(&self, path: &[u8]) -> bool {
        match self.depth {
            None => path == self.path.as_slice(),
            Some(d) => {
                path == self.path.as_slice()
                    || path.strip_prefix(self.path.as_slice()).and_then(|r| r.strip_prefix(b"/")).is_some_and(|r| {
                        !r.is_empty() && r.iter().filter(|b| **b == b'/').count() < usize::from(d)
                    })
            }
        }
    }
}

/// What dpkg's database says about one path.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Owned {
    /// Packages whose list or conffiles name it (at most [`MAX_OWNERS`], sorted).
    owners: Vec<String>,
    /// The recorded MD5, when one is.
    md5: Option<[u8; 16]>,
    /// A conffile dpkg no longer ships (`obsolete`), or one marked `remove-on-upgrade`.
    obsolete: bool,
    /// Named by a package's `Conffiles:`.
    conffile: bool,
}

type Generation = ((u64, u64, u64, i64, i64), (i64, i64));

#[derive(Clone, Debug, Default)]
struct Built {
    entries: BTreeMap<Vec<u8>, Owned>,
    bytes: usize,
    complete: bool,
    generation: Option<Generation>,
}
impl Built {
    /// Note `owner` (and maybe a checksum) for `path`, within the bounds.
    fn note(&mut self, path: &[u8], owner: &str, md5: Option<[u8; 16]>, conffile: bool, obsolete: bool) {
        let cost = if self.entries.contains_key(path) { 0 } else { path.len().saturating_add(ENTRY_OVERHEAD) };
        let added = if self.entries.get(path).is_some_and(|o| o.owners.iter().any(|n| n == owner)) { 0 } else { owner.len() };
        if cost > 0 && self.entries.len() >= MAX_ENTRIES
            || self.bytes.saturating_add(cost).saturating_add(added) > MAX_STORED_BYTES
        {
            self.complete = false;
            return;
        }
        let e = self.entries.entry(path.to_vec()).or_default();
        if added > 0 {
            if e.owners.len() >= MAX_OWNERS {
                self.bytes = self.bytes.saturating_add(cost);
                return;
            }
            // Nearly every path has one owner; a first push would otherwise make room for four.
            e.owners.reserve_exact(1);
            e.owners.push(owner.to_owned());
            e.owners.sort();
        }
        self.bytes = self.bytes.saturating_add(cost).saturating_add(added);
        if conffile {
            e.conffile = true;
            e.md5 = md5;
            e.obsolete = obsolete;
        } else if e.md5.is_none() && !e.conffile {
            e.md5 = md5;
        }
    }
}

/// Lines of one file, read within a byte budget and resumable: a line cut by the budget
/// is finished at the next call, and a line longer than [`MAX_LINE`] is skipped through
/// its newline whatever the budget, over as many calls as it takes.
struct Lines {
    r: BufReader<std::io::Take<spud_store::fs::LeasedFile>>,
    line: Vec<u8>,
    skipping: bool,
}
/// What [`Lines::next`] reached.
#[derive(Debug, PartialEq, Eq)]
enum Got {
    /// A whole line is in `line` (without its newline).
    Line,
    /// A line over [`MAX_LINE`] was skipped.
    Long,
    /// The end of the file (a last line without a newline is dropped).
    End,
    /// The budget ran out; call again.
    Out,
}
impl Lines {
    fn new(f: spud_store::fs::LeasedFile, max: u64) -> Self {
        Lines { r: BufReader::with_capacity(16 * 1024, f.take(max)), line: Vec::new(), skipping: false }
    }
    fn next(&mut self, budget: &mut u64) -> Result<Got, &'static str> {
        if !self.skipping && self.line.last() == Some(&b'\n') {
            self.line.clear();
        }
        loop {
            if *budget == 0 {
                return Ok(Got::Out);
            }
            let buf = self.r.fill_buf().map_err(|_| "db_unreadable")?;
            if buf.is_empty() {
                self.line.clear();
                self.skipping = false;
                return Ok(Got::End);
            }
            let room = usize::try_from(*budget).unwrap_or(usize::MAX);
            let (take, ended) = match buf.iter().position(|b| *b == b'\n') {
                Some(p) if p < room => (p + 1, true),
                _ => (buf.len().min(room), false),
            };
            let chunk = buf.get(..take).unwrap_or_default();
            if !self.skipping {
                if self.line.len().saturating_add(chunk.len()) > MAX_LINE + 1 {
                    self.skipping = true;
                    self.line.clear();
                } else {
                    self.line.extend_from_slice(chunk);
                }
            }
            self.r.consume(take);
            *budget = budget.saturating_sub(take as u64);
            if ended {
                if std::mem::replace(&mut self.skipping, false) {
                    self.line.clear();
                    return Ok(Got::Long);
                }
                // Keep the newline as the "whole line" mark; `text` leaves it out.
                return Ok(Got::Line);
            }
        }
    }
    fn text(&self) -> &[u8] {
        self.line.strip_suffix(b"\n").unwrap_or(&self.line)
    }
}

/// The phases of a build, each resumable at the next step.
enum Phase {
    /// Reading the status file.
    Status(Option<Lines>, Stanza),
    /// The updates folder's files, by name, and the next one.
    Updates(Vec<OsString>, usize),
    /// The info folder's `.list` and `.md5sums` names, the next one, and the `.list` being
    /// read with its package.
    Lists(Vec<OsString>, usize, Option<(Lines, String)>),
    /// The same names, the next one, and the `.md5sums` being read with its package.
    Sums(Vec<OsString>, usize, Option<(Lines, String)>),
}

/// The stanza being read (status and updates files).
#[derive(Default)]
struct Stanza {
    package: Option<String>,
    installed: bool,
    conffiles: Vec<(Vec<u8>, Option<[u8; 16]>, bool)>,
    in_conffiles: bool,
}

struct Job {
    built: Built,
    phase: Phase,
    started_ms: i64,
    read: u64,
}

/// Whether the index can be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexState {
    /// No status file: not a dpkg machine (or not looked at yet).
    Absent,
    /// A check of the database's owner or mode failed (the code says which).
    Refused(&'static str),
    /// No index finished yet.
    Building,
    /// An index is there (`partial` when it reached a bound).
    Ready,
}
impl IndexState {
    pub fn as_str(self) -> &'static str {
        match self {
            IndexState::Absent => "absent",
            IndexState::Refused(_) => "refused",
            IndexState::Building => "building",
            IndexState::Ready => "ready",
        }
    }
}

/// What the index says about one path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup {
    /// Not a dpkg machine: say nothing.
    NotDpkg,
    /// Nothing can be said now; the code says why (`index_building`, `index_refused`).
    Unknown(&'static str),
    Found {
        /// The packages that list the path (empty: none does).
        owners: Vec<String>,
        md5: Option<[u8; 16]>,
        obsolete: bool,
        conffile: bool,
        /// The index was built from the database as it is now.
        fresh: bool,
        /// The index reached no bound (otherwise an unlisted path is unknown, not unowned).
        complete: bool,
    },
}

/// Counts of one step, for the caller's counters.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StepNotes {
    pub builds_started: u64,
    pub builds_done: u64,
    pub builds_partial: u64,
    pub refused: u64,
    pub bytes_read: u64,
}

/// The index and its builder.
pub struct PackageOwners {
    cfg: OwnerConfig,
    places: Vec<Place>,
    current: Option<Built>,
    job: Option<Job>,
    state: IndexState,
    latest: Option<Generation>,
    next_check_ms: i64,
    last_build_ms: Option<i64>,
}

fn package_ok(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= crate::package_log::MAX_PACKAGE
        && !p.starts_with(['-', '.'])
        && p.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.'))
}

/// The package of an info file name (`name.list`, `name:arch.md5sums`), when well formed.
fn info_package<'a>(name: &'a OsStr, suffix: &str) -> Option<&'a str> {
    let stem = name.to_str()?.strip_suffix(suffix)?;
    let package = stem.split_once(':').map_or(stem, |(p, _)| p);
    package_ok(package).then_some(package)
}

/// A file of the database opened without following links, owned by `owner`, writable by
/// nobody else, one link.
fn open_trusted(dir: &std::path::Path, name: &OsStr, owner: u32) -> Result<(spud_store::fs::LeasedFile, fsutil::Stat), &'static str> {
    let fd = fsutil::open_dir_path(dir).map_err(|_| "db_unreadable")?;
    let (f, st) = fsutil::open_regular_at(fd.as_fd(), name).map_err(|_| "db_unreadable")?;
    if st.uid != owner || st.mode & 0o022 != 0 || st.nlink != 1 {
        return Err("db_file_unsafe");
    }
    Ok((f, st))
}

impl PackageOwners {
    pub fn new(cfg: OwnerConfig, places: Vec<Place>) -> Self {
        PackageOwners {
            cfg,
            places,
            current: None,
            job: None,
            state: IndexState::Absent,
            latest: None,
            next_check_ms: 0,
            last_build_ms: None,
        }
    }
    pub fn state(&self) -> IndexState {
        self.state
    }
    /// Entries, bytes counted and whether the last finished index is complete and fresh.
    pub fn summary(&self) -> (usize, usize, bool, bool) {
        match &self.current {
            Some(b) => (b.entries.len(), b.bytes, b.complete, b.generation == self.latest),
            None => (0, 0, false, false),
        }
    }
    fn holds(&self, path: &[u8]) -> bool {
        self.places.iter().any(|p| p.holds(path))
    }

    /// Look at the database (every [`CHECK_MS`]) and its generation: `None` when it is not
    /// there or not trusted (the state says which).
    fn look(&mut self) -> Option<Generation> {
        let (Some(dir), Some(name)) = (self.cfg.status.parent(), self.cfg.status.file_name()) else {
            self.state = IndexState::Refused("db_path");
            return None;
        };
        let fd = match fsutil::open_dir_path(dir) {
            Ok(fd) => fd,
            Err(OpenError::Os(Errno::ENOENT)) => {
                self.state = IndexState::Absent;
                return None;
            }
            Err(_) => {
                self.state = IndexState::Refused("db_dir_unsafe");
                return None;
            }
        };
        let st = match fsutil::stat_at(fd.as_fd(), name) {
            Ok(st) => st,
            Err(OpenError::Os(Errno::ENOENT)) => {
                self.state = IndexState::Absent;
                return None;
            }
            Err(_) => {
                self.state = IndexState::Refused("db_file_unsafe");
                return None;
            }
        };
        if st.kind() != FileKind::Regular || st.uid != self.cfg.owner || st.mode & 0o022 != 0 || st.nlink != 1 {
            self.state = IndexState::Refused("db_file_unsafe");
            return None;
        }
        if st.size > MAX_STATUS_BYTES {
            self.state = IndexState::Refused("status_too_large");
            return None;
        }
        let dir_ok = |p: &std::path::Path| match fsutil::open_dir_path(p).and_then(|fd| fsutil::fstat_fd(fd.as_fd())) {
            Ok(d) => (d.uid == self.cfg.owner && d.mode & 0o022 == 0).then_some((d.mtime_ns, d.ctime_ns)).ok_or("db_dir_unsafe"),
            // No updates folder is no update pending.
            Err(OpenError::Os(Errno::ENOENT)) => Ok((0, 0)),
            Err(_) => Err("db_dir_unsafe"),
        };
        let updates = match (dir_ok(&self.cfg.updates), dir_ok(&self.cfg.info)) {
            (Ok(u), Ok(_)) => u,
            (Err(code), _) | (_, Err(code)) => {
                self.state = IndexState::Refused(code);
                return None;
            }
        };
        Some(((st.dev, st.ino, st.size, st.mtime_ns, st.ctime_ns), updates))
    }

    /// One bounded step: look at the database when due, start a build when it changed, and
    /// go on with the build in progress.
    pub fn step(&mut self, now: i64) -> StepNotes {
        let mut notes = StepNotes::default();
        if now >= self.next_check_ms {
            self.next_check_ms = now.saturating_add(CHECK_MS);
            let before = self.state;
            let seen = self.look();
            if seen.is_none() {
                if matches!(self.state, IndexState::Refused(_)) && before != self.state {
                    notes.refused += 1;
                }
                // Not there or not trusted: nothing the old index said holds any more.
                self.current = None;
                self.job = None;
                self.latest = None;
                return notes;
            }
            self.latest = seen;
            if !matches!(self.state, IndexState::Ready) {
                self.state = if self.current.is_some() { IndexState::Ready } else { IndexState::Building };
            }
        }
        if self.latest.is_none() {
            return notes;
        }
        let changed = self.current.as_ref().is_none_or(|b| b.generation != self.latest);
        let rested = self.last_build_ms.is_none_or(|t| now.saturating_sub(t) >= REBUILD_MIN_MS);
        if self.job.is_none() && changed && rested {
            self.last_build_ms = Some(now);
            notes.builds_started += 1;
            let built = Built { complete: true, generation: self.latest, ..Built::default() };
            self.job = Some(Job { built, phase: Phase::Status(None, Stanza::default()), started_ms: now, read: 0 });
        }
        let Some(mut job) = self.job.take() else { return notes };
        let began = std::time::Instant::now();
        let mut budget = Budget { bytes: STEP_READ_BYTES, files: STEP_FILES, began, wall: true };
        let done = self.advance(&mut job, &mut budget);
        let read = STEP_READ_BYTES.saturating_sub(budget.bytes);
        notes.bytes_read = read;
        job.read = job.read.saturating_add(read);
        let over = job.read >= MAX_BUILD_READ_BYTES || now.saturating_sub(job.started_ms) >= MAX_BUILD_MS;
        match done {
            Ok(true) => self.finish(job, &mut notes),
            Ok(false) if over => {
                job.built.complete = false;
                self.finish(job, &mut notes);
            }
            Ok(false) => self.job = Some(job),
            Err(code) => {
                // The database could not be read as trusted: refused until it can.
                notes.refused += 1;
                self.state = IndexState::Refused(code);
                self.current = None;
                self.latest = None;
            }
        }
        notes
    }

    fn finish(&mut self, job: Job, notes: &mut StepNotes) {
        notes.builds_done += 1;
        if !job.built.complete {
            notes.builds_partial += 1;
        }
        self.current = Some(job.built);
        self.state = IndexState::Ready;
    }

    /// Advance `job` within `budget`; `Ok(true)` when the build is finished.
    fn advance(&self, job: &mut Job, budget: &mut Budget) -> Result<bool, &'static str> {
        loop {
            if budget.spent() {
                return Ok(false);
            }
            match &mut job.phase {
                Phase::Status(file, stanza) => {
                    if file.is_none() {
                        let dir = self.cfg.status.parent().ok_or("db_path")?;
                        let name = self.cfg.status.file_name().ok_or("db_path")?;
                        let (f, _) = open_trusted(dir, name, self.cfg.owner)?;
                        budget.files = budget.files.saturating_sub(1);
                        *file = Some(Lines::new(f, MAX_STATUS_BYTES));
                    }
                    let Some(lines) = file.as_mut() else { return Err("db_unreadable") };
                    if !self.read_stanzas(lines, stanza, &mut job.built, budget)? {
                        return Ok(false);
                    }
                    let names = match fsutil::open_dir_path(&self.cfg.updates) {
                        Ok(fd) => {
                            let (names, more) = fsutil::list_dir(fd.as_fd(), MAX_UPDATES).map_err(|_| "db_unreadable")?;
                            if more {
                                job.built.complete = false;
                            }
                            names.into_iter().filter(|n| !n.is_empty() && n.as_bytes().iter().all(u8::is_ascii_digit)).collect()
                        }
                        Err(_) => Vec::new(),
                    };
                    job.phase = Phase::Updates(names, 0);
                }
                Phase::Updates(names, next) => {
                    let Some(name) = names.get(*next).cloned() else {
                        let fd = fsutil::open_dir_path(&self.cfg.info).map_err(|_| "db_unreadable")?;
                        let (all, more) = fsutil::list_dir(fd.as_fd(), MAX_INFO_NAMES).map_err(|_| "db_unreadable")?;
                        if more {
                            job.built.complete = false;
                        }
                        let kept: Vec<OsString> = all
                            .into_iter()
                            .filter(|n| info_package(n, ".list").is_some() || info_package(n, ".md5sums").is_some())
                            .collect();
                        job.phase = Phase::Lists(kept, 0, None);
                        continue;
                    };
                    *next += 1;
                    let (f, _) = open_trusted(&self.cfg.updates, &name, self.cfg.owner)?;
                    budget.files = budget.files.saturating_sub(1);
                    // An update file is one package's record: read whole, at most 1 MiB.
                    let mut lines = Lines::new(f, MAX_UPDATE_BYTES);
                    let mut stanza = Stanza::default();
                    let mut whole = Budget { bytes: MAX_UPDATE_BYTES, files: usize::MAX, began: budget.began, wall: false };
                    let ended = self.read_stanzas(&mut lines, &mut stanza, &mut job.built, &mut whole)?;
                    budget.bytes = budget.bytes.saturating_sub(MAX_UPDATE_BYTES.saturating_sub(whole.bytes));
                    if !ended {
                        job.built.complete = false;
                    }
                }
                Phase::Lists(names, next, open) => {
                    if open.is_none() {
                        let Some(name) = names.get(*next).cloned() else {
                            job.phase = Phase::Sums(std::mem::take(names), 0, None);
                            continue;
                        };
                        *next += 1;
                        let Some(package) = info_package(&name, ".list") else { continue };
                        let (f, _) = open_trusted(&self.cfg.info, &name, self.cfg.owner)?;
                        budget.files = budget.files.saturating_sub(1);
                        *open = Some((Lines::new(f, u64::MAX), package.to_owned()));
                    }
                    let Some((lines, package)) = open.as_mut() else { continue };
                    loop {
                        if budget.spent() {
                            // The open file is read on at the next step.
                            return Ok(false);
                        }
                        match lines.next(&mut budget.bytes)? {
                            Got::Line => {
                                if self.holds(lines.text()) {
                                    job.built.note(lines.text(), package, None, false, false);
                                }
                            }
                            Got::Long => {}
                            Got::End => break,
                            Got::Out => return Ok(false),
                        }
                    }
                    *open = None;
                }
                Phase::Sums(names, next, open) => {
                    if open.is_none() {
                        let Some(name) = names.get(*next).cloned() else { return Ok(true) };
                        *next += 1;
                        let Some(package) = info_package(&name, ".md5sums") else { continue };
                        // Only for a package that owns a watched file with no checksum yet.
                        let wanted = job
                            .built
                            .entries
                            .values()
                            .any(|o| o.md5.is_none() && !o.conffile && o.owners.iter().any(|n| n == package));
                        if !wanted {
                            continue;
                        }
                        let (f, _) = open_trusted(&self.cfg.info, &name, self.cfg.owner)?;
                        budget.files = budget.files.saturating_sub(1);
                        *open = Some((Lines::new(f, u64::MAX), package.to_owned()));
                    }
                    let Some((lines, package)) = open.as_mut() else { continue };
                    loop {
                        if budget.spent() {
                            // The open file is read on at the next step.
                            return Ok(false);
                        }
                        match lines.next(&mut budget.bytes)? {
                            Got::Line => {
                                // `<32 hex>  <path without its leading slash>`.
                                let line = lines.text();
                                if let (Some(hex), Some(rel)) = (line.get(..32), line.get(34..))
                                    && line.get(32..34) == Some(b"  ")
                                    && let Some(md5) = crate::md5sum::parse_hex(hex)
                                {
                                    let mut path = Vec::with_capacity(rel.len() + 1);
                                    path.push(b'/');
                                    path.extend_from_slice(rel);
                                    if let Some(e) = job.built.entries.get_mut(&path)
                                        && !e.conffile
                                        && e.owners.iter().any(|n| n == package)
                                    {
                                        e.md5 = Some(md5);
                                    }
                                }
                            }
                            Got::Long => {}
                            Got::End => break,
                            Got::Out => return Ok(false),
                        }
                    }
                    *open = None;
                }
            }
        }
    }

    /// Read stanzas (status or update file) within the budget; `true` at the end of the file.
    fn read_stanzas(&self, lines: &mut Lines, s: &mut Stanza, built: &mut Built, budget: &mut Budget) -> Result<bool, &'static str> {
        loop {
            if budget.spent() {
                return Ok(false);
            }
            match lines.next(&mut budget.bytes)? {
                Got::End => {
                    self.end_stanza(s, built);
                    return Ok(true);
                }
                Got::Out => return Ok(false),
                Got::Long => {
                    s.in_conffiles = false;
                    continue;
                }
                Got::Line => {}
            }
            let line = lines.text();
            if line.is_empty() {
                self.end_stanza(s, built);
                continue;
            }
            if let Some(rest) = line.strip_prefix(b" ") {
                if s.in_conffiles {
                    // ` /path md5 [obsolete|remove-on-upgrade]`
                    let mut parts = rest.split(|b| *b == b' ').filter(|p| !p.is_empty());
                    if let (Some(path), Some(sum)) = (parts.next(), parts.next())
                        && path.starts_with(b"/")
                        && self.holds(path)
                        && s.conffiles.len() < MAX_ENTRIES
                    {
                        let flag = parts.next();
                        let obsolete = matches!(flag, Some(b"obsolete" | b"remove-on-upgrade"));
                        s.conffiles.push((path.to_vec(), crate::md5sum::parse_hex(sum), obsolete));
                    }
                }
                continue;
            }
            s.in_conffiles = false;
            if let Some(v) = line.strip_prefix(b"Package: ") {
                s.package = std::str::from_utf8(v).ok().filter(|p| package_ok(p)).map(str::to_owned);
            } else if let Some(v) = line.strip_prefix(b"Status: ") {
                // `want flag status`: anything but not-installed has files on disk.
                s.installed = v.rsplit(|b| *b == b' ').next().is_some_and(|w| w != b"not-installed");
            } else if line == b"Conffiles:" {
                s.in_conffiles = true;
            }
        }
    }

    fn end_stanza(&self, s: &mut Stanza, built: &mut Built) {
        let stanza = std::mem::take(s);
        let Some(package) = stanza.package else { return };
        if !stanza.installed {
            return;
        }
        for (path, md5, obsolete) in stanza.conffiles {
            built.note(&path, &package, md5, true, obsolete);
        }
    }

    /// What the last finished index says about `path` (absolute).
    pub fn lookup(&self, path: &[u8]) -> Lookup {
        match self.state {
            IndexState::Absent => return Lookup::NotDpkg,
            IndexState::Refused(_) => return Lookup::Unknown("index_refused"),
            IndexState::Building | IndexState::Ready => {}
        }
        let Some(built) = self.current.as_ref() else { return Lookup::Unknown("index_building") };
        let fresh = built.generation.is_some() && built.generation == self.latest;
        match built.entries.get(path) {
            Some(o) => Lookup::Found {
                owners: o.owners.clone(),
                md5: o.md5,
                obsolete: o.obsolete,
                conffile: o.conffile,
                fresh,
                complete: built.complete,
            },
            None => Lookup::Found { owners: Vec::new(), md5: None, obsolete: false, conffile: false, fresh, complete: built.complete },
        }
    }
}

/// What one step may still spend.
struct Budget {
    bytes: u64,
    files: usize,
    began: std::time::Instant,
    /// The step's wall time counts ([`STEP_MS`]).
    wall: bool,
}
impl Budget {
    fn spent(&self) -> bool {
        self.bytes == 0 || self.files == 0 || (self.wall && self.began.elapsed().as_millis() >= u128::from(STEP_MS))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An entry holds what it needs: room for its one owner, not for [`MAX_OWNERS`]; more
    /// owners are still kept, sorted and bounded.
    #[test]
    fn an_entry_keeps_room_for_the_owners_it_has() {
        let mut built = Built { complete: true, ..Built::default() };
        built.note(b"/etc/one.conf", "example-one", None, true, false);
        let one = built.entries.get(b"/etc/one.conf".as_slice()).unwrap();
        assert_eq!((one.owners.len(), one.owners.capacity()), (1, 1));
        for owner in ["e", "c", "a", "d", "b", "a"] {
            built.note(b"/etc/shared", owner, None, false, false);
        }
        let shared = built.entries.get(b"/etc/shared".as_slice()).unwrap();
        assert_eq!(shared.owners, ["a", "c", "d", "e"]);
        assert_eq!(shared.owners.capacity(), MAX_OWNERS);
    }
}
