//! `spud-rootwatch`: the small root-run reader of the places the sensor cannot open
//! (`docs/ROOT-READER.md`). It is compiled into its own program (`src/rootwatch_main.rs`)
//! and into the library only so that tests can run it against a temporary tree.
//!
//! What it does, once per start, and nothing else:
//! - reads a FIXED table of places ([`fixed_places`]): `/root/.ssh`, `/var/spool/cron`,
//!   `/etc/sudoers`, `/etc/sudoers.d`, the product's settings folder `/etc/spudguard`, and
//!   for the accounts named in a root-owned file ([`ACCOUNTS_FILE`]) their `.ssh` and
//!   `.config/systemd/user`. It takes no argument, name or request from anyone: the
//!   sensor cannot make it read anything;
//! - lists them without following any symbolic link (`O_NOFOLLOW` descriptor walks); the
//!   only link it follows is `authorized_keys`/`authorized_keys2` in `/root/.ssh`, when
//!   the link and its folder belong to root, one level, to a regular file;
//! - hashes (SHA-256) only regular files of one link whose names are on a short list,
//!   never a name that may hold a secret nor anything in a `private` or `secrets` folder
//!   ([`fmt::never_open`]): those are never opened; in the settings folder it opens no file
//!   at all ([`Rule::MetadataOnly`]: names and metadata only);
//! - writes names, metadata and digests to one state file, atomically
//!   ([`write_state`]). No file content leaves it, in the file, a message or an error.
//!
//! Every amount is bounded ([`Limits`]); what does not fit is counted in the state file.
//! It uses the standard library, `sha2` (through [`crate::rootwatch_format`]) and `nix`
//! descriptor calls only.
use crate::rootwatch_format::{self as fmt, Accounts, Entry, Kind, Root, RootKind, RootState, State, Status, Totals};
use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag, openat, readlinkat};
use nix::sys::stat::{FileStat, Mode, fstat, fstatat};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The root-owned list of approved accounts (one name per line, `#` comments).
pub const ACCOUNTS_FILE: &str = "/etc/spudguard/rootwatch.accounts";
/// The account database the names are resolved in.
pub const PASSWD_FILE: &str = "/etc/passwd";
/// The runtime folder the state file is written to (made by systemd, root-owned).
pub const OUT_DIR: &str = "/run/spud-rootwatch";
/// Most approved accounts (as the sensor's own table).
pub const MAX_ACCOUNTS: usize = 8;
/// Largest account file and account database read.
const MAX_ACCOUNTS_BYTES: u64 = 4096;
const MAX_PASSWD_BYTES: u64 = 1 << 20;
/// Runs closer together than this wait for the rest (bounds the rate a busy folder causes).
pub const MIN_SPACING: Duration = Duration::from_secs(10);
const READ_BUFFER: usize = 64 * 1024;
/// Names counted past a folder's listing bound before counting stops.
const MAX_COUNTED: u64 = 100_000;
/// Room kept in the state file for everything but its entries (the roots' lines, the totals
/// and the digest: far less than this).
const STATE_RESERVE: usize = 64 * 1024;
/// The share of the entries' bytes one place may take: a quarter, as `root_entries` is of
/// `total_entries`. One account's folder then cannot take the room of every other place.
const ROOT_BYTES_DIVISOR: usize = 4;

/// The bounds of one run.
#[derive(Clone, Debug)]
pub struct Limits {
    pub root_entries: usize,
    pub total_entries: usize,
    pub dir_entries: usize,
    /// Most bytes of the state file the entries may take; those past it are `omitted`. A
    /// state over [`fmt::MAX_FILE_BYTES`] could not be written at all, and whoever owns a
    /// watched folder chooses how long its names and link targets are.
    pub state_bytes: usize,
    /// Largest file hashed; a larger one is `oversize`.
    pub file_bytes: u64,
    /// Most bytes hashed in one run; files past it are `deferred`.
    pub run_bytes: u64,
    /// Longest run; the roots not finished are `partial`.
    pub time: Duration,
    /// The system's own account (root, 0): only a link it owns, in a folder it owns
    /// that nobody else may write, is followed. Tests, which cannot own files as root,
    /// name their own id.
    pub owner: u32,
}
impl Default for Limits {
    fn default() -> Self {
        Limits {
            root_entries: fmt::MAX_ROOT_ENTRIES,
            total_entries: fmt::MAX_ENTRIES,
            dir_entries: 1024,
            state_bytes: fmt::MAX_FILE_BYTES - STATE_RESERVE,
            file_bytes: 1 << 20,
            run_bytes: 16 << 20,
            time: Duration::from_secs(15),
            owner: 0,
        }
    }
}

/// Which names in a place are hashed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    /// An `.ssh` folder: `authorized_keys*`, `known_hosts*`, `config` and `*.pub` only;
    /// with `follow_keys`, an `authorized_keys*` link owned by root is followed one level.
    Ssh { follow_keys: bool },
    /// Crontabs, sudoers and unit files: every regular file not named like a secret.
    All,
    /// The product's settings folder: every entry listed with its metadata, no file opened.
    /// Settings may hold low-entropy secrets, and nothing downstream needs their hashes.
    MetadataOnly,
}

/// One fixed place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    pub id: String,
    pub path: PathBuf,
    pub kind: RootKind,
    pub depth: u8,
    pub rule: Rule,
}

/// An approved account: name, id and home.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub home: PathBuf,
}

fn place(id: &str, path: &str, kind: RootKind, depth: u8, rule: Rule) -> Place {
    Place { id: id.into(), path: PathBuf::from(path), kind, depth, rule }
}

/// The product's settings folder, the sensor's root `defender-config`.
pub const SETTINGS_DIR: &str = "/etc/spudguard";
/// How deep the settings folder is listed: one level more than the sensor's own root (2),
/// because the sensor watches the folders at its deepest level and so sees the names in
/// them (`gateway-registry/private/<name>`). The sensor matches this place at its root's
/// depth plus one (`fim_watch::reader_depth`). No file in it is opened ([`Rule::MetadataOnly`]).
pub const SETTINGS_DEPTH: u8 = 3;

/// The compiled table. The ids and paths are the sensor's own (`fim_watch::standard_roots`):
/// the sensor matches a place to its root by path.
pub fn fixed_places(accounts: &[Account]) -> Vec<Place> {
    let mut v = vec![
        place("root-ssh", "/root/.ssh", RootKind::Dir, 1, Rule::Ssh { follow_keys: true }),
        place("cron-spool", "/var/spool/cron", RootKind::Dir, 2, Rule::All),
        place("sudoers", "/etc/sudoers", RootKind::File, 0, Rule::All),
        place("sudoers-d", "/etc/sudoers.d", RootKind::Dir, 1, Rule::All),
        place("defender-config", SETTINGS_DIR, RootKind::Dir, SETTINGS_DEPTH, Rule::MetadataOnly),
    ];
    for (n, a) in accounts.iter().enumerate().take(MAX_ACCOUNTS) {
        v.push(Place {
            id: format!("user{n}-ssh"),
            path: a.home.join(".ssh"),
            kind: RootKind::Dir,
            depth: 1,
            rule: Rule::Ssh { follow_keys: false },
        });
        v.push(Place {
            id: format!("user{n}-units"),
            path: a.home.join(".config/systemd/user"),
            kind: RootKind::Dir,
            depth: 3,
            rule: Rule::All,
        });
    }
    v
}

/// Opens a file's content. The only way the reader opens anything for reading, so a
/// test can prove which names were opened.
pub trait Opener {
    fn open(&mut self, dir: BorrowedFd<'_>, name: &OsStr) -> Result<File, Errno>;
    /// Called after each read of a file's content with the bytes read so far in that attempt
    /// (tests: change the file between reads). The program's opener does nothing.
    fn after_read(&mut self, _name: &OsStr, _read: u64) {}
}

/// `openat(O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY|O_CLOEXEC)`: no link is followed, a
/// FIFO swapped in does not block, no terminal is taken.
pub struct SystemOpener;
impl Opener for SystemOpener {
    fn open(&mut self, dir: BorrowedFd<'_>, name: &OsStr) -> Result<File, Errno> {
        let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_NOCTTY | OFlag::O_CLOEXEC;
        Ok(File::from(openat(dir, name, flags, Mode::empty())?))
    }
}

fn dir_flags() -> OFlag {
    OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC
}

/// The normal components of an absolute path (no `.`, `..`, NUL; bounded).
fn components(path: &Path) -> Option<Vec<&OsStr>> {
    let b = path.as_os_str().as_bytes();
    if !fmt::root_path_ok(b) {
        return None;
    }
    Some(b.get(1..)?.split(|c| *c == b'/').map(OsStr::from_bytes).collect())
}

/// Walk to a folder with no-follow `O_PATH` descriptors.
fn open_dir(path: &Path) -> Result<OwnedFd, Errno> {
    let parts = components(path).ok_or(Errno::EINVAL)?;
    let mut fd = nix::fcntl::open("/", dir_flags(), Mode::empty())?;
    for p in parts {
        fd = openat(fd.as_fd(), p, dir_flags(), Mode::empty())?;
    }
    Ok(fd)
}

/// The parent folder of a path (no-follow walk) and the last name.
fn open_parent(path: &Path) -> Result<(OwnedFd, OsString), Errno> {
    let mut parts = components(path).ok_or(Errno::EINVAL)?;
    let name = parts.pop().ok_or(Errno::EINVAL)?.to_owned();
    let mut fd = nix::fcntl::open("/", dir_flags(), Mode::empty())?;
    for p in parts {
        fd = openat(fd.as_fd(), p, dir_flags(), Mode::empty())?;
    }
    Ok((fd, name))
}

fn lstat_at(dir: BorrowedFd<'_>, name: &OsStr) -> Result<FileStat, Errno> {
    fstatat(dir, name, AtFlags::AT_SYMLINK_NOFOLLOW)
}

#[allow(clippy::unnecessary_cast)]
fn ns(s: i64, n: i64) -> i64 {
    s.saturating_mul(1_000_000_000).saturating_add(n)
}

/// An entry's metadata, with no content status yet.
#[allow(clippy::unnecessary_cast)]
fn meta(st: &FileStat) -> Entry {
    let mode = st.st_mode as u32;
    Entry {
        kind: Kind::of_mode(mode),
        mode: mode & 0o177777,
        uid: st.st_uid,
        gid: st.st_gid,
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        nlink: st.st_nlink as u64,
        size: u64::try_from(st.st_size).unwrap_or(0),
        mtime_ns: ns(st.st_mtime as i64, st.st_mtime_nsec as i64),
        ctime_ns: ns(st.st_ctime as i64, st.st_ctime_nsec as i64),
        status: Status::MetadataOnly,
        sha256: None,
        link_sha256: None,
        link_text: None,
    }
}

/// Whether the entry `rel` (its name relative to the place) of `rule`'s place may be
/// opened and hashed: never one [`fmt::never_open`] names (a secret's name, or anything in
/// a `private` or `secrets` folder), in any place, and nothing in a [`Rule::MetadataOnly`] place.
pub fn hash_allowed(rule: Rule, rel: &[u8]) -> bool {
    if fmt::never_open(rel) {
        return false;
    }
    let name = rel.rsplit(|b| *b == b'/').next().unwrap_or_default();
    match rule {
        Rule::All => true,
        Rule::MetadataOnly => false,
        Rule::Ssh { .. } => {
            matches!(name, b"authorized_keys" | b"authorized_keys2" | b"known_hosts" | b"known_hosts2" | b"config")
                || name.ends_with(b".pub")
        }
    }
}

fn root_list_name(dir: BorrowedFd<'_>) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
}

/// One folder's names, at most `max`, and how many more there were (counted, bounded).
fn list(dir: BorrowedFd<'_>, max: usize) -> Result<(Vec<OsString>, u64), Errno> {
    let rd = std::fs::read_dir(root_list_name(dir)).map_err(|e| e.raw_os_error().map_or(Errno::EIO, Errno::from_raw))?;
    let mut names = Vec::new();
    let mut more = 0u64;
    for e in rd {
        let e = e.map_err(|e| e.raw_os_error().map_or(Errno::EIO, Errno::from_raw))?;
        if names.len() < max {
            names.push(e.file_name());
        } else {
            more = more.saturating_add(1);
            if more >= MAX_COUNTED {
                break;
            }
        }
    }
    names.sort();
    Ok((names, more))
}

struct Walk<'a> {
    limits: &'a Limits,
    opener: &'a mut dyn Opener,
    buf: Vec<u8>,
    totals: Totals,
    deadline: Instant,
    total: usize,
    /// Bytes of the state file taken by the entries kept, and by those of the place being read.
    state_bytes: usize,
    root_bytes: usize,
    /// The previous run's hashes ([`Previous`]); empty without a usable previous state file.
    previous: Previous,
    /// Hashes taken from the previous run in this run (not read again, no budget spent).
    reused: u64,
    /// The kept hashes chosen to be read again in full in this run ([`select_verify`]), by key
    /// ([`verify_key`]), and the bytes set aside for them out of the run's budget.
    verify_now: BTreeSet<String>,
    verify_bytes: u64,
    /// Bytes read in this run for those, and for everything else.
    verify_used: u64,
    /// The run in which each kept hash was last read in full (the previous run's side file,
    /// believed whole), and what this run writes back ([`VERIFIED_FILE_NAME`], [`Ages`]).
    verified_prev: BTreeMap<String, i64>,
    verified_out: BTreeMap<String, i64>,
    /// This run's number ([`Ages::run`]).
    run_no: i64,
}

/// The reader's own side file beside its state file ([`Ages`]). Only the reader reads it; the
/// sensor reads only the state file (whose shape is unchanged) and wakes only on that file's name.
pub const VERIFIED_FILE_NAME: &str = "verified.v1";

/// The share of a run's budget that verifies kept hashes by a full read again, the one read
/// longest ago (in runs) first: a quarter (4 MiB of 16 MiB). It is set aside only as far as
/// this run needs it, so changed files always have at least the other three quarters, and kept
/// hashes are verified at that rate, whatever changes.
pub const VERIFY_SHARE_DIVISOR: u64 = 4;

/// The largest run number a side file may carry ([`parse_ages`]): a header at or above it (a
/// number that could no longer be added to) voids the whole file, so nothing is reused and the
/// count starts again at 1. 2^40 runs: at the reader's fastest, 6 runs a minute, over 300,000
/// years; only a damaged or planted file reaches it.
pub const MAX_RUN: i64 = 1 << 40;

/// The key of a place's entry in the side file: the digest of its place path and name.
pub fn verify_key(place: &[u8], rel: &[u8]) -> String {
    let mut b = Vec::with_capacity(place.len() + rel.len() + 1);
    b.extend_from_slice(place);
    b.push(0);
    b.extend_from_slice(rel);
    fmt::hex_digest(&b)
}

/// When each kept hash was last read in full, counted in RUNS, not by any clock: `run` is the
/// number of the run that wrote the side file (one more each run), and each line the number of
/// the run that last read that hash. `state_end` is the `end` digest of the state file written in
/// the same run: the side file belongs to that state and to no other.
///
/// The file: `run <number> <state end digest>` first, then `<key> <number>` per line, at most
/// [`fmt::MAX_ENTRIES`] lines. It is believed only whole ([`parse_ages`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ages {
    pub run: i64,
    pub state_end: String,
    pub ages: BTreeMap<String, i64>,
}

impl Ages {
    pub fn encode(&self) -> String {
        let mut out = format!("run {} {}\n", self.run, self.state_end);
        for (k, n) in &self.ages {
            out.push_str(&format!("{k} {n}\n"));
        }
        out
    }
}

fn hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parse a side file, believed only as a whole: `None` (void) unless its header names
/// `state_end` (the previous state's own `end` digest), every line is well formed, there are
/// at most [`fmt::MAX_ENTRIES`] lines, no line's number is above the header's or below 0, and
/// the header's number is below [`MAX_RUN`] (one that cannot be added to voids the file).
pub fn parse_ages(bytes: &[u8], state_end: &str) -> Option<Ages> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut lines = text.lines();
    let mut head = lines.next()?.split(' ');
    let (Some("run"), Some(run), Some(end), None) = (head.next(), head.next(), head.next(), head.next()) else {
        return None;
    };
    let run = run.parse::<i64>().ok().filter(|r| (1..MAX_RUN).contains(r))?;
    if !hex64(end) || end != state_end {
        return None;
    }
    let mut ages = BTreeMap::new();
    for (i, line) in lines.enumerate() {
        if i >= fmt::MAX_ENTRIES {
            return None;
        }
        let mut parts = line.split(' ');
        let (Some(k), Some(n), None) = (parts.next(), parts.next(), parts.next()) else { return None };
        let n = n.parse::<i64>().ok().filter(|n| (0..=run).contains(n))?;
        if !hex64(k) || ages.insert(k.to_owned(), n).is_some() {
            return None;
        }
    }
    Some(Ages { run, state_end: end.to_owned(), ages })
}

/// The `end` digest of an encoded state file (its last line).
pub fn state_end(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let d = text.strip_suffix('\n')?.rsplit('\n').next()?.strip_prefix("end ")?;
    hex64(d).then(|| d.to_owned())
}

/// The kept hashes to read again in this run: the one read longest ago (lowest run number)
/// first, ties by key, taken while they fit in `share` bytes, stopping at the first that does
/// not fit (so the oldest is never passed over for a younger one). A file larger than the share
/// is no candidate at all: it is never reused ([`Walk::entry`] reads it as changed), so it does
/// not stop the others. Each candidate is at most the share, so a run verifies at least
/// `share - file_bytes` bytes while any is due (with `file_bytes` below the share).
pub fn select_verify(previous: &Previous, ages: &BTreeMap<String, i64>, share: u64) -> (BTreeSet<String>, u64) {
    let mut cands: Vec<(i64, String, u64)> = previous
        .iter()
        .filter(|(_, (_, _, size, ..))| size.saturating_add(1) <= share)
        .filter_map(|((place, rel), (_, _, size, ..))| {
            let key = verify_key(place, rel);
            ages.get(&key).map(|n| (*n, key, *size))
        })
        .collect();
    cands.sort();
    let (mut set, mut bytes) = (BTreeSet::new(), 0u64);
    for (_, key, size) in cands {
        // A full read costs the file and one growth probe byte.
        let cost = size.saturating_add(1);
        if bytes.saturating_add(cost) > share {
            break;
        }
        bytes = bytes.saturating_add(cost);
        set.insert(key);
    }
    (set, bytes)
}

/// The hashes the previous run wrote, by place path and relative name, with the identity they
/// were taken for: `(dev, ino, size, mtime ns, ctime ns, sha256)`. A file with the same
/// identity, size and both times has not been written since (the change time is set by the
/// kernel on every write and cannot be set by a program), so its hash is used again and it
/// spends none of the run's budget: only what changed is read. That makes the budget fair:
/// a place over it is hashed in full over a bounded number of runs (below).
pub type Previous = BTreeMap<(Vec<u8>, Vec<u8>), (u64, u64, u64, i64, i64, String)>;

/// The previous run's hashed entries of `state` ([`Previous`]): only `hashed` ones of a
/// regular file of one link.
pub fn previous_hashes(state: &State) -> Previous {
    let mut out = BTreeMap::new();
    for root in &state.roots {
        for (rel, e) in &root.entries {
            if let (Status::Hashed, Kind::File, Some(sha)) = (e.status, e.kind, &e.sha256)
                && e.nlink == 1
            {
                out.insert(
                    (root.path.clone(), rel.clone()),
                    (e.dev, e.ino, e.size, e.mtime_ns, e.ctime_ns, sha.clone()),
                );
            }
        }
    }
    out
}

enum Hash {
    Done(String),
    Unreadable,
    Unstable,
    Deferred,
    Oversize,
    /// Not a regular file of one link once opened: not hashed.
    NotPlain,
}

impl Walk<'_> {
    fn late(&mut self) -> bool {
        if Instant::now() >= self.deadline {
            self.totals.timed_out = true;
        }
        self.totals.timed_out
    }

    /// Hash `name` under `dir`, which `lstat` said is `before`. Read twice at most.
    fn hash(&mut self, dir: BorrowedFd<'_>, name: &OsStr, before: &Entry) -> Hash {
        self.hash_from(dir, name, before, false)
    }

    /// [`Walk::hash`], charged to the verification share (`verify`) or to the rest of the run's
    /// budget (everything else: the run's budget less what verification set aside).
    fn hash_from(&mut self, dir: BorrowedFd<'_>, name: &OsStr, before: &Entry, verify: bool) -> Hash {
        if before.size > self.limits.file_bytes {
            return Hash::Oversize;
        }
        let (used, limit) = if verify {
            (self.verify_used, self.verify_bytes)
        } else {
            (
                self.totals.hashed_bytes.saturating_sub(self.verify_used),
                self.limits.run_bytes.saturating_sub(self.verify_bytes),
            )
        };
        let left = limit.saturating_sub(used);
        // Admitted only when the file and its growth probe fit what is left.
        let out = if before.size.saturating_add(1) > left {
            Hash::Deferred
        } else {
            let (out, read) = self.hash_inner(dir, name, before, left);
            // Every byte read is charged, every attempt and every probe.
            self.totals.hashed_bytes = self.totals.hashed_bytes.saturating_add(read);
            if verify {
                self.verify_used = self.verify_used.saturating_add(read);
            }
            out
        };
        if matches!(out, Hash::Deferred) && !verify {
            self.totals.deferred = self.totals.deferred.saturating_add(1);
        }
        out
    }

    /// Read and hash, at most two attempts, never more than `budget` bytes in all (both
    /// attempts and their growth probes): a read that would go past it stops, and the file is
    /// put off (`Deferred`) with no partial hash kept. Returns the outcome and the bytes read.
    fn hash_inner(&mut self, dir: BorrowedFd<'_>, name: &OsStr, before: &Entry, budget: u64) -> (Hash, u64) {
        let mut spent = 0u64;
        for _ in 0..2 {
            let Ok(mut file) = self.opener.open(dir, name) else { return (Hash::Unreadable, spent) };
            let Ok(st) = fstat(file.as_fd()) else { return (Hash::Unreadable, spent) };
            let opened = meta(&st);
            if opened.kind != Kind::File || opened.nlink != 1 || (opened.dev, opened.ino) != (before.dev, before.ino) {
                return (Hash::NotPlain, spent);
            }
            if opened.size > self.limits.file_bytes {
                return (Hash::Oversize, spent);
            }
            let mut h = Sha256::new();
            let mut read = 0u64;
            let cap = opened.size.saturating_add(1);
            let mut failed = false;
            let mut interrupted = 0u8;
            while read < cap {
                let room = budget.saturating_sub(spent);
                if room == 0 {
                    return (Hash::Deferred, spent);
                }
                let want = usize::try_from((cap - read).min(READ_BUFFER as u64).min(room)).unwrap_or(READ_BUFFER);
                let Some(slot) = self.buf.get_mut(..want) else { break };
                match file.read(slot) {
                    Ok(0) => break,
                    Ok(n) => {
                        h.update(slot.get(..n).unwrap_or_default());
                        read = read.saturating_add(n as u64);
                        spent = spent.saturating_add(n as u64);
                        interrupted = 0;
                    }
                    // Interrupted by a signal: tried again, at most 3 times in a row.
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted && interrupted < 3 => interrupted += 1,
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
                self.opener.after_read(name, read);
            }
            if failed {
                return (Hash::Unreadable, spent);
            }
            let after = fstat(file.as_fd()).map(|s| meta(&s));
            let same = after.as_ref().is_ok_and(|a| {
                (a.size, a.mtime_ns, a.ctime_ns, a.ino) == (opened.size, opened.mtime_ns, opened.ctime_ns, opened.ino)
            });
            if same && read == opened.size {
                return (Hash::Done(hex(&h.finalize())), spent);
            }
        }
        (Hash::Unstable, spent)
    }

    /// Follow a root-owned `authorized_keys*` link in a root-owned folder one level to a
    /// regular file of one link, not named like a secret, and hash it. `None`: not followed.
    fn follow(&mut self, holder: &Path, target: &[u8]) -> Option<String> {
        let abs: Vec<u8> = if target.first() == Some(&b'/') {
            target.to_vec()
        } else {
            let mut p = holder.as_os_str().as_bytes().to_vec();
            p.push(b'/');
            p.extend_from_slice(target);
            p
        };
        let (dir, name) = open_parent(Path::new(OsStr::from_bytes(&abs))).ok()?;
        if fmt::secret_name(name.as_bytes()) {
            return None;
        }
        let st = meta(&lstat_at(dir.as_fd(), &name).ok()?);
        if st.kind != Kind::File || st.nlink != 1 {
            return None;
        }
        match self.hash(dir.as_fd(), &name, &st) {
            Hash::Done(sha) => Some(sha),
            _ => None,
        }
    }

    /// The entry for `name` in `dir` (a folder at `holder` whose metadata is `dir_meta`);
    /// `rel` is its name relative to the place.
    fn entry(
        &mut self,
        p: &Place,
        dir: BorrowedFd<'_>,
        dir_meta: &Entry,
        holder: &Path,
        name: &OsStr,
        rel: &[u8],
    ) -> Option<Entry> {
        let mut e = meta(&lstat_at(dir, name).ok()?);
        let n = name.as_bytes();
        match e.kind {
            Kind::Dir => e.status = Status::Dir,
            Kind::Other => {}
            Kind::Symlink => {
                let target = readlinkat(dir, name).map(OsStringExt::into_vec).unwrap_or_default();
                e.status = Status::Link;
                e.link_sha256 = Some(fmt::hex_digest(&target));
                e.link_text = Some(target.get(..fmt::MAX_LINK_TEXT).unwrap_or(&target).to_vec());
                let follow = matches!(p.rule, Rule::Ssh { follow_keys: true })
                    && matches!(n, b"authorized_keys" | b"authorized_keys2")
                    && e.uid == self.limits.owner
                    && dir_meta.uid == self.limits.owner
                    && dir_meta.mode & 0o022 == 0;
                if follow && let Some(sha) = self.follow(holder, &target) {
                    e.status = Status::TargetHashed;
                    e.sha256 = Some(sha);
                }
            }
            Kind::File => {
                let place = p.path.as_os_str().as_bytes();
                let key = verify_key(place, rel);
                // A kept hash: the previous run's, for a file whose compared fields are unchanged,
                // with a run number in a believed side file (no valid age, no reuse) and no larger
                // than the verification share (a larger one is never reused: read as changed).
                let share = self.limits.run_bytes / VERIFY_SHARE_DIVISOR;
                let kept = self
                    .previous
                    .get(&(place.to_vec(), rel.to_vec()))
                    .filter(|(dev, ino, size, mtime, ctime, _)| {
                        (*dev, *ino, *size, *mtime, *ctime) == (e.dev, e.ino, e.size, e.mtime_ns, e.ctime_ns)
                            && size.saturating_add(1) <= share
                    })
                    .map(|(.., sha)| sha.clone())
                    .filter(|_| self.verified_prev.contains_key(&key));
                // Kept and due for its full read again: read from the verification share.
                let verify = kept.is_some() && self.verify_now.contains(&key);
                if hash_allowed(p.rule, rel) && e.nlink == 1 && kept.is_some() && !verify {
                    e.sha256 = kept;
                    e.status = Status::Hashed;
                    self.reused = self.reused.saturating_add(1);
                    let at = self.verified_prev.get(&key).copied().unwrap_or(0);
                    self.verified_out.insert(key, at);
                } else if hash_allowed(p.rule, rel) && e.nlink == 1 {
                    e.status = match self.hash_from(dir, name, &e, verify) {
                        Hash::Done(sha) => {
                            e.sha256 = Some(sha);
                            self.verified_out.insert(key, self.run_no);
                            Status::Hashed
                        }
                        // A verification that could not be finished in its share: the kept hash
                        // stays with its old number, so it is first again next run.
                        Hash::Deferred if verify => {
                            e.sha256 = kept;
                            let at = self.verified_prev.get(&key).copied().unwrap_or(0);
                            self.verified_out.insert(key, at);
                            Status::Hashed
                        }
                        Hash::Unreadable => Status::Unreadable,
                        Hash::Unstable => Status::Unstable,
                        Hash::Deferred => Status::Deferred,
                        Hash::Oversize => Status::Oversize,
                        Hash::NotPlain => Status::MetadataOnly,
                    };
                }
            }
        }
        Some(e)
    }

    fn room(&mut self, root: &mut Root) -> bool {
        if root.entries.len() >= self.limits.root_entries || self.total >= self.limits.total_entries {
            self.omit(root);
            return false;
        }
        true
    }

    fn omit(&mut self, root: &mut Root) {
        root.omitted = root.omitted.saturating_add(1);
        self.totals.omitted = self.totals.omitted.saturating_add(1);
        root.state = RootState::Partial;
    }

    /// Keep an entry there is [`Walk::room`] for. One whose line would not fit in the state
    /// file is omitted instead: `false`.
    fn keep(&mut self, root: &mut Root, rel: Vec<u8>, e: Entry) -> bool {
        let len = fmt::entry_bytes(&rel, &e);
        let (all, here) = (self.state_bytes.saturating_add(len), self.root_bytes.saturating_add(len));
        if all > self.limits.state_bytes || here > self.limits.state_bytes / ROOT_BYTES_DIVISOR {
            self.omit(root);
            // Its hash is not in the state, so its age is not kept either.
            self.verified_out.remove(&verify_key(&root.path, &rel));
            return false;
        }
        (self.state_bytes, self.root_bytes) = (all, here);
        self.total += 1;
        self.totals.entries = self.totals.entries.saturating_add(1);
        root.entries.insert(rel, e);
        true
    }

    fn root(&mut self, p: &Place) -> Root {
        self.root_bytes = 0;
        let mut root = Root {
            id: p.id.clone(),
            path: p.path.as_os_str().as_bytes().to_vec(),
            kind: p.kind,
            depth: p.depth,
            state: RootState::Ok,
            omitted: 0,
            entries: BTreeMap::new(),
        };
        let gone = |e: Errno| match e {
            Errno::ENOENT => RootState::Absent,
            Errno::ELOOP | Errno::ENOTDIR | Errno::EINVAL => RootState::Refused,
            _ => RootState::Error,
        };
        if self.late() {
            root.state = RootState::Partial;
            return root;
        }
        match p.kind {
            RootKind::File => {
                let (dir, name) = match open_parent(&p.path) {
                    Ok(v) => v,
                    Err(e) => {
                        root.state = gone(e);
                        return root;
                    }
                };
                let Ok(dir_meta) = fstat(dir.as_fd()).map(|s| meta(&s)) else {
                    root.state = RootState::Error;
                    return root;
                };
                let holder = p.path.parent().map(Path::to_path_buf).unwrap_or_default();
                if let Err(e) = lstat_at(dir.as_fd(), &name) {
                    root.state = gone(e);
                    return root;
                }
                // The places before this one may have taken every entry the file may hold.
                if !self.room(&mut root) {
                    return root;
                }
                match self.entry(p, dir.as_fd(), &dir_meta, &holder, &name, name.as_bytes()) {
                    Some(e) => {
                        self.keep(&mut root, name.as_bytes().to_vec(), e);
                    }
                    None => root.state = RootState::Error,
                }
            }
            RootKind::Dir => {
                let top = match open_dir(&p.path) {
                    Ok(fd) => fd,
                    Err(e) => {
                        root.state = gone(e);
                        return root;
                    }
                };
                let Ok(top_meta) = fstat(top.as_fd()).map(|s| meta(&s)) else {
                    root.state = RootState::Error;
                    return root;
                };
                let mut me = top_meta.clone();
                me.status = Status::Dir;
                // As for a file place: the folder's own entry needs room like any other.
                if !self.room(&mut root) || !self.keep(&mut root, Vec::new(), me) {
                    return root;
                }
                let mut queue: VecDeque<Vec<u8>> = VecDeque::from([Vec::new()]);
                while let Some(rel) = queue.pop_front() {
                    if self.late() {
                        root.state = RootState::Partial;
                        break;
                    }
                    let mut fd = match top.try_clone() {
                        Ok(fd) => fd,
                        Err(_) => {
                            root.state = RootState::Partial;
                            continue;
                        }
                    };
                    let mut ok = true;
                    for c in rel.split(|b| *b == b'/').filter(|c| !c.is_empty()) {
                        match openat(fd.as_fd(), OsStr::from_bytes(c), dir_flags(), Mode::empty()) {
                            Ok(next) => fd = next,
                            Err(_) => {
                                ok = false;
                                break;
                            }
                        }
                    }
                    let here = fstat(fd.as_fd()).map(|s| meta(&s));
                    let (Ok(here), true) = (here, ok) else {
                        root.state = RootState::Partial;
                        continue;
                    };
                    let (names, more) = match list(fd.as_fd(), self.limits.dir_entries) {
                        Ok(v) => v,
                        Err(_) => {
                            root.state = RootState::Partial;
                            continue;
                        }
                    };
                    if more > 0 {
                        root.omitted = root.omitted.saturating_add(more);
                        self.totals.omitted = self.totals.omitted.saturating_add(more);
                        root.state = RootState::Partial;
                    }
                    let mut holder = p.path.clone();
                    if !rel.is_empty() {
                        holder.push(OsStr::from_bytes(&rel));
                    }
                    for name in names {
                        if self.late() {
                            root.state = RootState::Partial;
                            break;
                        }
                        let child = if rel.is_empty() {
                            name.as_bytes().to_vec()
                        } else {
                            [rel.as_slice(), b"/", name.as_bytes()].concat()
                        };
                        if !fmt::rel_ok(&child) {
                            root.omitted = root.omitted.saturating_add(1);
                            self.totals.omitted = self.totals.omitted.saturating_add(1);
                            root.state = RootState::Partial;
                            continue;
                        }
                        if !self.room(&mut root) {
                            continue;
                        }
                        let Some(e) = self.entry(p, fd.as_fd(), &here, &holder, &name, &child) else { continue };
                        let descend = e.kind == Kind::Dir && rel_depth(&child) < usize::from(p.depth);
                        let same_dev = e.dev == top_meta.dev;
                        if !self.keep(&mut root, child.clone(), e) || !descend {
                            continue;
                        }
                        if same_dev {
                            queue.push_back(child);
                        } else {
                            self.totals.other_dev = self.totals.other_dev.saturating_add(1);
                        }
                    }
                }
            }
        }
        root
    }
}

fn rel_depth(rel: &[u8]) -> usize {
    if rel.is_empty() { 0 } else { rel.iter().filter(|b| **b == b'/').count() + 1 }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Read every place once. `written_ms` is the time the state is stamped with.
pub fn read_places(places: &[Place], limits: &Limits, opener: &mut dyn Opener, accounts: Accounts, written_ms: i64) -> State {
    read_places_with(places, limits, opener, accounts, written_ms, None).state
}

/// What one run read, with its bookkeeping: how many hashes were used again, and the ages to
/// write beside the state (`state_end` still to be filled in by the run that writes it).
pub struct Run {
    pub state: State,
    pub reused: u64,
    pub ages: Ages,
}

/// [`read_places`], keeping the hashes of the previous run (`kept`: its state and its side
/// file, believed whole) for files not written since ([`Previous`]), except those due for a
/// full read again ([`select_verify`]). Without `kept` nothing is reused: every file is read
/// within the budget and what does not fit is deferred, as on a first run.
pub fn read_places_with(
    places: &[Place],
    limits: &Limits,
    opener: &mut dyn Opener,
    accounts: Accounts,
    written_ms: i64,
    kept: Option<(&State, &Ages)>,
) -> Run {
    let started = Instant::now();
    // Side files are believed only below MAX_RUN ([`parse_ages`]); one handed in otherwise
    // counts as none: nothing kept, the count starts again at 1.
    let kept = kept.filter(|(_, ages)| (0..MAX_RUN).contains(&ages.run));
    let (previous, verified, run_no) = match kept {
        Some((state, ages)) => (previous_hashes(state), ages.ages.clone(), ages.run + 1),
        None => (Previous::new(), BTreeMap::new(), 1),
    };
    let (verify_now, verify_bytes) = select_verify(&previous, &verified, limits.run_bytes / VERIFY_SHARE_DIVISOR);
    let mut w = Walk {
        limits,
        opener,
        buf: vec![0u8; READ_BUFFER],
        totals: Totals::default(),
        deadline: started + limits.time,
        total: 0,
        state_bytes: 0,
        root_bytes: 0,
        previous,
        reused: 0,
        verify_now,
        verify_bytes,
        verify_used: 0,
        verified_prev: verified,
        verified_out: BTreeMap::new(),
        run_no,
    };
    let roots: Vec<Root> = places.iter().take(fmt::MAX_ROOTS).map(|p| w.root(p)).collect();
    let run_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    let ages = Ages { run: run_no, state_end: String::new(), ages: w.verified_out };
    Run { state: State { written_ms, run_us, accounts, roots, totals: w.totals }, reused: w.reused, ages }
}

/// Read a small root-owned file: its folder and the file belong to `owner` and nobody
/// else may write them; one link; regular; at most `max` bytes. `Ok(None)`: not there.
pub fn read_trusted(path: &Path, max: u64, owner: u32) -> Result<Option<Vec<u8>>, &'static str> {
    let (dir, name) = match open_parent(path) {
        Ok(v) => v,
        Err(Errno::ENOENT) => return Ok(None),
        Err(_) => return Err("trusted_file_path"),
    };
    let d = fstat(dir.as_fd()).map(|s| meta(&s)).map_err(|_| "trusted_file_path")?;
    if d.uid != owner || d.mode & 0o022 != 0 {
        return Err("trusted_file_folder");
    }
    let st = match lstat_at(dir.as_fd(), &name) {
        Ok(s) => meta(&s),
        Err(Errno::ENOENT) => return Ok(None),
        Err(_) => return Err("trusted_file_path"),
    };
    if st.kind != Kind::File || st.uid != owner || st.mode & 0o022 != 0 || st.nlink != 1 || st.size > max {
        return Err("trusted_file_owner");
    }
    let mut f = SystemOpener.open(dir.as_fd(), &name).map_err(|_| "trusted_file_open")?;
    let again = fstat(f.as_fd()).map(|s| meta(&s)).map_err(|_| "trusted_file_open")?;
    if (again.dev, again.ino) != (st.dev, st.ino) || again.kind != Kind::File {
        return Err("trusted_file_changed");
    }
    let mut out = Vec::new();
    (&mut f).take(max.saturating_add(1)).read_to_end(&mut out).map_err(|_| "trusted_file_read")?;
    if out.len() as u64 > max {
        return Err("trusted_file_owner");
    }
    Ok(Some(out))
}

fn name_ok(n: &str) -> bool {
    !n.is_empty() && n.len() <= 32 && n.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// The approved accounts: names from `file` resolved in `passwd`, all or nothing. No
/// account file: none. A file or a name that fails a check: refused, none.
pub fn load_accounts(file: &Path, passwd: &Path, owner: u32) -> (Accounts, Vec<Account>) {
    match accounts_inner(file, passwd, owner) {
        Ok(None) => (Accounts::None, Vec::new()),
        Ok(Some(v)) => (Accounts::Ok, v),
        Err(_) => (Accounts::Refused, Vec::new()),
    }
}

fn accounts_inner(file: &Path, passwd: &Path, owner: u32) -> Result<Option<Vec<Account>>, &'static str> {
    let Some(list) = read_trusted(file, MAX_ACCOUNTS_BYTES, owner)? else { return Ok(None) };
    let list = std::str::from_utf8(&list).map_err(|_| "accounts_encoding")?;
    let names: Vec<&str> = list.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
    if names.len() > MAX_ACCOUNTS || names.iter().any(|n| !name_ok(n)) {
        return Err("accounts_names");
    }
    let db = read_trusted(passwd, MAX_PASSWD_BYTES, owner)?.ok_or("accounts_passwd")?;
    let db = std::str::from_utf8(&db).map_err(|_| "accounts_passwd")?;
    let mut out: Vec<Account> = Vec::new();
    for name in names {
        let line = db.lines().take(100_000).find(|l| l.split(':').next() == Some(name)).ok_or("accounts_unknown")?;
        let f: Vec<&str> = line.split(':').collect();
        let uid: u32 = f.get(2).and_then(|u| u.parse().ok()).ok_or("accounts_passwd")?;
        let home = f.get(5).copied().unwrap_or_default();
        let home_ok = fmt::root_path_ok(home.as_bytes())
            && home.len() <= 200
            && home.bytes().all(|b| b.is_ascii_graphic())
            && home != "/root";
        if uid == 0 || !home_ok || out.iter().any(|a| a.name == name || a.uid == uid || a.home.as_os_str() == home) {
            return Err("accounts_home");
        }
        out.push(Account { name: name.to_owned(), uid, home: PathBuf::from(home) });
    }
    Ok(Some(out))
}

/// Write `bytes` as the state file in `dir`, atomically: a temporary file made new
/// (`O_EXCL`, no-follow, 0640), written, synced, renamed over the old one, and the folder
/// synced. The folder must belong to `owner` and be writable by nobody else.
pub fn write_state(dir: &Path, bytes: &[u8], owner: u32) -> Result<(), &'static str> {
    write_named(dir, fmt::FILE_NAME, bytes, owner)
}

/// Write `name` in the reader's folder atomically ([`write_state`]'s rules).
pub fn write_named(dir: &Path, name: &str, bytes: &[u8], owner: u32) -> Result<(), &'static str> {
    let m = std::fs::symlink_metadata(dir).map_err(|_| "out_dir_missing")?;
    if !m.is_dir() || m.uid() != owner || m.mode() & 0o022 != 0 {
        return Err("out_dir_unsafe");
    }
    let tmp = dir.join(format!("{name}.tmp"));
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("out_tmp_remove"),
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .custom_flags((OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC).bits())
        .open(&tmp)
        .map_err(|_| "out_tmp_create")?;
    f.write_all(bytes).map_err(|_| "out_write")?;
    f.sync_all().map_err(|_| "out_sync")?;
    drop(f);
    std::fs::rename(&tmp, dir.join(name)).map_err(|_| "out_rename")?;
    File::open(dir).and_then(|d| d.sync_all()).map_err(|_| "out_dir_sync")?;
    Ok(())
}

/// Where one run reads its account list and writes its state (fixed in the program;
/// tests point it at a temporary tree).
#[derive(Clone, Debug)]
pub struct RunConfig {
    pub out_dir: PathBuf,
    pub accounts_file: PathBuf,
    pub passwd: PathBuf,
    /// The owner every trusted input and the output folder must have (root: 0).
    pub owner: u32,
    pub limits: Limits,
}
impl RunConfig {
    /// The program's only configuration.
    pub fn production() -> Self {
        RunConfig {
            out_dir: PathBuf::from(OUT_DIR),
            accounts_file: PathBuf::from(ACCOUNTS_FILE),
            passwd: PathBuf::from(PASSWD_FILE),
            owner: 0,
            limits: Limits::default(),
        }
    }
}

/// One run with `places` (the fixed table, or a test's): read, encode, write. Returns the
/// state written (for the summary line: counts only).
pub fn run_with(cfg: &RunConfig, places: &[Place], accounts: Accounts, opener: &mut dyn Opener, now_ms: i64) -> Result<State, &'static str> {
    run_with_report(cfg, places, accounts, opener, now_ms).map(|(state, _)| state)
}

/// What a run says about its kept hashes, for its log line ([`summary_with`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RunReport {
    /// The previous state and its side file were believed: kept hashes could be used again.
    pub kept: bool,
    /// Hashes used again in this run.
    pub reused: u64,
    /// The side file was saved. When not: said in the log line, and the next run finds no side
    /// file that belongs to its previous state, so it keeps nothing and reads everything again
    /// within its budget (deferring what does not fit) until a side file is saved.
    pub side_saved: bool,
}

/// [`run_with`], with what it says about its kept hashes.
pub fn run_with_report(
    cfg: &RunConfig,
    places: &[Place],
    accounts: Accounts,
    opener: &mut dyn Opener,
    now_ms: i64,
) -> Result<(State, RunReport), &'static str> {
    // The previous run's state file, read as the sensor reads it (owner, mode, one link, size,
    // strict format), and its side file, believed only whole and only when it names that
    // state's own `end` digest (no valid age, no reuse). Otherwise nothing is kept.
    let previous_bytes = read_trusted(&cfg.out_dir.join(fmt::FILE_NAME), fmt::MAX_FILE_BYTES as u64, cfg.owner).ok().flatten();
    let previous = previous_bytes.as_deref().and_then(|b| fmt::parse(b).ok().map(|s| (s, state_end(b))));
    let ages = match &previous {
        Some((_, Some(end))) => read_trusted(&cfg.out_dir.join(VERIFIED_FILE_NAME), 1 << 20, cfg.owner)
            .ok()
            .flatten()
            .and_then(|b| parse_ages(&b, end)),
        _ => None,
    };
    let kept = match (&previous, &ages) {
        (Some((state, _)), Some(ages)) => Some((state, ages)),
        _ => None,
    };
    let Run { state, reused, mut ages } = read_places_with(places, &cfg.limits, opener, accounts, now_ms, kept);
    let bytes = fmt::encode(&state);
    if bytes.len() > fmt::MAX_FILE_BYTES {
        return Err("state_too_large");
    }
    // The state first: reporting changes is the reader's first duty.
    write_state(&cfg.out_dir, &bytes, cfg.owner)?;
    ages.state_end = state_end(&bytes).unwrap_or_default();
    let side_saved = write_named(&cfg.out_dir, VERIFIED_FILE_NAME, ages.encode().as_bytes(), cfg.owner).is_ok();
    Ok((state, RunReport { kept: kept.is_some(), reused, side_saved }))
}

/// [`summary`] with what the run says about its kept hashes: `kept` (yes: the previous run's
/// hashes could be used again), `reused`, and `side` (`saved`, or `not_saved`: the next run keeps
/// nothing and reads everything again within its budget).
pub fn summary_with(state: &State, report: &RunReport) -> String {
    format!(
        "{} kept={} reused={} side={}",
        summary(state),
        if report.kept { "yes" } else { "no" },
        report.reused,
        if report.side_saved { "saved" } else { "not_saved" }
    )
}

/// The production run: the accounts, the fixed table, the system opener.
pub fn run(cfg: &RunConfig, now_ms: i64) -> Result<(State, RunReport), &'static str> {
    let (accounts, list) = load_accounts(&cfg.accounts_file, &cfg.passwd, cfg.owner);
    run_with_report(cfg, &fixed_places(&list), accounts, &mut SystemOpener, now_ms)
}

/// How long to wait before reading, so that runs are at least [`MIN_SPACING`] apart
/// (from the last state file's modification time; nothing else is kept between runs).
pub fn spacing_wait(out_dir: &Path, now: std::time::SystemTime) -> Duration {
    let Ok(m) = std::fs::symlink_metadata(out_dir.join(fmt::FILE_NAME)) else { return Duration::ZERO };
    let Ok(at) = m.modified() else { return Duration::ZERO };
    match now.duration_since(at) {
        Ok(age) if age < MIN_SPACING => MIN_SPACING - age,
        Ok(_) => Duration::ZERO,
        // Written "in the future" (clock set back): wait the whole spacing once.
        Err(_) => MIN_SPACING,
    }
}

/// The one line the program prints: codes and counts, never a name or content.
pub fn summary(state: &State) -> String {
    let t = &state.totals;
    let state_of = |s: RootState| state.roots.iter().filter(|r| r.state == s).count();
    format!(
        "spud-rootwatch: wrote roots={} ok={} absent={} partial={} refused={} error={} entries={} hashed_bytes={} deferred={} omitted={} other_dev={} timed_out={} accounts={} run_us={}",
        state.roots.len(),
        state_of(RootState::Ok),
        state_of(RootState::Absent),
        state_of(RootState::Partial),
        state_of(RootState::Refused),
        state_of(RootState::Error),
        t.entries,
        t.hashed_bytes,
        t.deferred,
        t.omitted,
        t.other_dev,
        u8::from(t.timed_out),
        state.accounts.as_str(),
        state.run_us
    )
}
