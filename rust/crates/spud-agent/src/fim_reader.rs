//! The sensor's side of the root reader (`spud-rootwatch`, `docs/ROOT-READER.md`): find,
//! check and read its state file, and say whether it can be used.
//!
//! The state file is data from another program. It is used only when its folder and the
//! file itself belong to the expected owner (root) and nobody else may write them, the
//! file is a regular file of one link (opened without following links), at most
//! [`fmt::MAX_FILE_BYTES`], parses in full ([`fmt::parse`]: every field bounded and
//! checked, the closing digest matching) and is fresh. Anything else is a [`Status`]
//! other than `Ok`, and the places it would cover are holes again
//! ([`crate::fim_watch`]).
//!
//! The sensor never writes to the reader, never starts it and never names a place to
//! it: the reader reads its own compiled table.
use crate::fsutil::{self, FileKind, OpenError};
use crate::rootwatch_format as fmt;
use nix::errno::Errno;
use std::ffi::OsStr;
use std::io::Read;
use std::os::fd::AsFd;
use std::path::PathBuf;

/// Where the reader writes (its systemd runtime folder).
pub const READER_DIR: &str = "/run/spud-rootwatch";
/// A state file written longer ago than this is stale: three missed timer runs.
pub const STALE_MS: i64 = 15 * 60 * 1000;
/// A state file stamped further ahead than this is refused (`reader_time_ahead`).
pub const AHEAD_MS: i64 = 5 * 60 * 1000;
/// How often the folder is looked at (a `stat`; the file is read only when it changed).
pub const CHECK_MS: i64 = 5_000;
/// How long a reader that was in use may be missing, stale or refused before the
/// `fim_reader` latch (a reboot empties its runtime folder until the timer's first run).
pub const GRACE_MS: i64 = 15 * 60 * 1000;

/// Where and how the sensor looks for the reader's state.
#[derive(Clone, Debug)]
pub struct ReaderConfig {
    pub dir: PathBuf,
    /// The owner the folder and file must have: root (0). Tests name their own id.
    pub owner: u32,
    pub stale_ms: i64,
    pub grace_ms: i64,
}
impl ReaderConfig {
    pub fn production() -> Self {
        ReaderConfig { dir: PathBuf::from(READER_DIR), owner: 0, stale_ms: STALE_MS, grace_ms: GRACE_MS }
    }
}

/// Whether the reader's state can be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// No runtime folder and never used here: the reader is not installed. The sensor
    /// works as without it.
    NotInstalled,
    Ok,
    /// The folder or the file is not there although the reader was used here before (or
    /// the folder is there and the file is not).
    Missing,
    /// Written longer ago than [`ReaderConfig::stale_ms`].
    Stale,
    /// A check failed (the code says which); the file is not used at all.
    Refused(&'static str),
}
impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::NotInstalled => "not_installed",
            Status::Ok => "ok",
            Status::Missing => "missing",
            Status::Stale => "stale",
            Status::Refused(_) => "refused",
        }
    }
    /// The hole reason of a place the reader would cover, while it cannot.
    pub fn hole_reason(self) -> Option<&'static str> {
        match self {
            Status::Missing => Some("reader_missing"),
            Status::Stale => Some("reader_stale"),
            Status::Refused(_) => Some("reader_refused"),
            Status::NotInstalled | Status::Ok => None,
        }
    }
}

/// The last state read, and what the last look found.
#[derive(Debug)]
pub struct Reader {
    cfg: ReaderConfig,
    /// `(dev, ino, size, mtime_ns, ctime_ns)` of the file `state` came from.
    ident: Option<(u64, u64, u64, i64, i64)>,
    state: Option<fmt::State>,
    status: Status,
}

impl Reader {
    pub fn new(cfg: ReaderConfig) -> Self {
        Reader { cfg, ident: None, state: None, status: Status::NotInstalled }
    }
    pub fn config(&self) -> &ReaderConfig {
        &self.cfg
    }
    pub fn status(&self) -> Status {
        self.status
    }
    /// The state, only while it can be used.
    pub fn state(&self) -> Option<&fmt::State> {
        self.state.as_ref().filter(|_| self.status == Status::Ok)
    }
    /// Look again. `used_before`: the reader's state was used on this machine before (a
    /// missing folder is then `Missing`, not `NotInstalled`). Returns whether a new file
    /// was read and accepted.
    pub fn refresh(&mut self, now_ms: i64, used_before: bool) -> bool {
        let (status, fresh) = self.look(now_ms, used_before);
        if !matches!(status, Status::Ok | Status::Stale) {
            self.state = None;
            self.ident = None;
        }
        self.status = status;
        fresh
    }

    fn look(&mut self, now_ms: i64, used_before: bool) -> (Status, bool) {
        let owner = self.cfg.owner;
        let dir = match fsutil::open_dir_path(&self.cfg.dir) {
            Ok(fd) => fd,
            Err(OpenError::Os(Errno::ENOENT)) => {
                return (if used_before { Status::Missing } else { Status::NotInstalled }, false);
            }
            Err(_) => return (Status::Refused("reader_dir_unsafe"), false),
        };
        match fsutil::fstat_fd(dir.as_fd()) {
            Ok(d) if d.kind() == FileKind::Directory && d.uid == owner && d.mode & 0o022 == 0 => {}
            _ => return (Status::Refused("reader_dir_unsafe"), false),
        }
        let name = OsStr::new(fmt::FILE_NAME);
        let st = match fsutil::stat_at(dir.as_fd(), name) {
            Ok(st) => st,
            Err(OpenError::Os(Errno::ENOENT)) => return (Status::Missing, false),
            Err(_) => return (Status::Refused("reader_file_unsafe"), false),
        };
        if st.kind() != FileKind::Regular || st.uid != owner || st.mode & 0o022 != 0 || st.nlink != 1 {
            return (Status::Refused("reader_file_unsafe"), false);
        }
        if st.size > fmt::MAX_FILE_BYTES as u64 {
            return (Status::Refused("reader_state_size"), false);
        }
        let ident = (st.dev, st.ino, st.size, st.mtime_ns, st.ctime_ns);
        let mut fresh = false;
        if self.ident != Some(ident) || self.state.is_none() {
            self.state = None;
            self.ident = None;
            let (file, opened) = match fsutil::open_regular_at(dir.as_fd(), name) {
                Ok(v) => v,
                Err(_) => return (Status::Refused("reader_file_unsafe"), false),
            };
            if opened.identity() != st.identity() || opened.uid != owner || opened.mode & 0o022 != 0 || opened.nlink != 1 {
                return (Status::Refused("reader_file_unsafe"), false);
            }
            let mut bytes = Vec::new();
            if file.take(fmt::MAX_FILE_BYTES as u64 + 1).read_to_end(&mut bytes).is_err() {
                return (Status::Refused("reader_file_unsafe"), false);
            }
            match fmt::parse(&bytes) {
                Ok(s) => {
                    self.state = Some(s);
                    self.ident = Some(ident);
                    fresh = true;
                }
                Err(code) => return (Status::Refused(code), false),
            }
        }
        let written = self.state.as_ref().map_or(i64::MIN, |s| s.written_ms);
        if written > now_ms.saturating_add(AHEAD_MS) {
            return (Status::Refused("reader_time_ahead"), false);
        }
        if now_ms.saturating_sub(written) > self.cfg.stale_ms {
            return (Status::Stale, fresh);
        }
        (Status::Ok, fresh)
    }
}

/// A digest of one root as the reader wrote it: a change means the root is read again.
pub fn root_digest(root: &fmt::Root) -> String {
    let one = fmt::State {
        written_ms: 0,
        run_us: 0,
        accounts: fmt::Accounts::None,
        roots: vec![root.clone()],
        totals: fmt::Totals::default(),
    };
    fmt::hex_digest(&fmt::encode(&one))
}
