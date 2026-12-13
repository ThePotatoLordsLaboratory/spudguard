//! The root reader's state file: one format, written by `spud-rootwatch` (run as root,
//! [`crate::rootwatch`]) and read by the sensor's file watch ([`crate::fim_reader`]).
//! See `docs/ROOT-READER.md`.
//!
//! Standard library and `sha2` only: this file is compiled into the small root-run
//! program too, which must not link the sensor's storage, network or configuration code.
//!
//! The file is ASCII text, one record per line, fields separated by one space:
//!
//! ```text
//! spud-rootwatch-state 1
//! t <written_ms> <run_us> <accounts: none|ok|refused>
//! r <index> <id> <file|dir> <depth> <ok|absent|partial|refused|error> <omitted> <path>
//! e <root index> <rel> <kind> <mode, octal> <uid> <gid> <dev> <ino> <nlink> <size> <mtime_ns> <ctime_ns> <status> <sha256|-> <link_sha256|-> <link text|->
//! s <entries> <hashed_bytes> <deferred> <omitted> <other_dev> <timed_out 0|1>
//! end <sha256 of every byte before this line>
//! ```
//!
//! Names and paths are bytes: `A-Z a-z 0-9 . _ - + , : = @ ~` stand for themselves, `/`
//! only as the separator of a path, every other byte is `%XX` (upper-case hex). The
//! empty relative name (the root folder itself) is written `.`. Nothing in the file is
//! file content: names, metadata and SHA-256 digests only.
//!
//! The parser trusts nothing: the size, every line, every count, every name and number
//! is bounded and checked, and the closing digest must match.
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// First line of the file.
pub const MAGIC: &str = "spud-rootwatch-state 1";
/// The state file's name in the reader's runtime folder.
pub const FILE_NAME: &str = "state.v1";
/// Largest state file read or written.
pub const MAX_FILE_BYTES: usize = 2 * 1024 * 1024;
/// Longest line.
pub const MAX_LINE: usize = 2048;
/// Most roots in one file.
pub const MAX_ROOTS: usize = 24;
/// Most entries in one file.
pub const MAX_ENTRIES: usize = 4096;
/// Most entries of one root.
pub const MAX_ROOT_ENTRIES: usize = 1024;
/// Longest relative name (decoded bytes), as the sensor's own file watch.
pub const MAX_REL: usize = 255;
/// Longest root path (decoded bytes).
pub const MAX_ROOT_PATH: usize = 512;
/// Link target text kept (decoded bytes); a longer target is cut here, its digest is whole.
pub const MAX_LINK_TEXT: usize = 255;
/// Deepest root.
pub const MAX_DEPTH: u8 = 4;

/// What an entry is (never followed, from `lstat`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    Other,
}
impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::File => "file",
            Kind::Dir => "dir",
            Kind::Symlink => "symlink",
            Kind::Other => "other",
        }
    }
    fn parse(s: &str) -> Option<Kind> {
        Some(match s {
            "file" => Kind::File,
            "dir" => Kind::Dir,
            "symlink" => Kind::Symlink,
            "other" => Kind::Other,
            _ => return None,
        })
    }
    /// The kind a full `st_mode` says.
    pub fn of_mode(mode: u32) -> Kind {
        match mode & 0o170000 {
            0o100000 => Kind::File,
            0o040000 => Kind::Dir,
            0o120000 => Kind::Symlink,
            _ => Kind::Other,
        }
    }
}

/// What the reader did with an entry's content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// A regular file, hashed (`sha256`).
    Hashed,
    /// Not opened: a private-key name, a name not on the hash list, more than one link.
    MetadataOnly,
    /// A folder.
    Dir,
    /// A symbolic link, not followed (`link_sha256` and the target text).
    Link,
    /// `authorized_keys*` link followed one level to a regular file: `sha256` is that file's.
    TargetHashed,
    /// Larger than the reader hashes.
    Oversize,
    /// Opening or reading failed.
    Unreadable,
    /// Changed under every read.
    Unstable,
    /// The run's hashing budget was spent first: no hash this run.
    Deferred,
}
impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Hashed => "hashed",
            Status::MetadataOnly => "metadata_only",
            Status::Dir => "dir",
            Status::Link => "link",
            Status::TargetHashed => "target_hashed",
            Status::Oversize => "oversize",
            Status::Unreadable => "unreadable",
            Status::Unstable => "unstable",
            Status::Deferred => "deferred",
        }
    }
    fn parse(s: &str) -> Option<Status> {
        Some(match s {
            "hashed" => Status::Hashed,
            "metadata_only" => Status::MetadataOnly,
            "dir" => Status::Dir,
            "link" => Status::Link,
            "target_hashed" => Status::TargetHashed,
            "oversize" => Status::Oversize,
            "unreadable" => Status::Unreadable,
            "unstable" => Status::Unstable,
            "deferred" => Status::Deferred,
            _ => return None,
        })
    }
}

/// How the reader saw a root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootState {
    /// Listed in full.
    Ok,
    /// Not there.
    Absent,
    /// Listed, but not in full (a bound, the time limit, a folder it could not list):
    /// what is not listed proves nothing.
    Partial,
    /// A symbolic link or non-folder in the root's path: not followed, not read.
    Refused,
    /// Could not be opened for another reason.
    Error,
}
impl RootState {
    pub fn as_str(self) -> &'static str {
        match self {
            RootState::Ok => "ok",
            RootState::Absent => "absent",
            RootState::Partial => "partial",
            RootState::Refused => "refused",
            RootState::Error => "error",
        }
    }
    fn parse(s: &str) -> Option<RootState> {
        Some(match s {
            "ok" => RootState::Ok,
            "absent" => RootState::Absent,
            "partial" => RootState::Partial,
            "refused" => RootState::Refused,
            "error" => RootState::Error,
            _ => return None,
        })
    }
}

/// Whether the reader's account list was usable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accounts {
    /// No account file: system places only.
    None,
    Ok,
    /// The account file (or the account database) failed a check: system places only.
    Refused,
}
impl Accounts {
    pub fn as_str(self) -> &'static str {
        match self {
            Accounts::None => "none",
            Accounts::Ok => "ok",
            Accounts::Refused => "refused",
        }
    }
    fn parse(s: &str) -> Option<Accounts> {
        Some(match s {
            "none" => Accounts::None,
            "ok" => Accounts::Ok,
            "refused" => Accounts::Refused,
            _ => return None,
        })
    }
}

/// One entry below a root (or, with an empty name, the root itself).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub kind: Kind,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub dev: u64,
    pub ino: u64,
    pub nlink: u64,
    pub size: u64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub status: Status,
    /// Lower-case hex.
    pub sha256: Option<String>,
    /// Digest of the whole link target (symbolic links only).
    pub link_sha256: Option<String>,
    /// The link target, at most [`MAX_LINK_TEXT`] bytes (symbolic links only).
    pub link_text: Option<Vec<u8>>,
}

/// Whether a root is one file or a folder tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootKind {
    File,
    Dir,
}

/// One fixed place the reader read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Root {
    pub id: String,
    /// Absolute, no `.`/`..`, at most [`MAX_ROOT_PATH`] bytes.
    pub path: Vec<u8>,
    pub kind: RootKind,
    /// Levels below a folder root (1 to [`MAX_DEPTH`]); 0 for a file root.
    pub depth: u8,
    pub state: RootState,
    /// Entries seen and not listed (a bound).
    pub omitted: u64,
    /// By relative name (`a/b`); a file root holds at most its own name.
    pub entries: BTreeMap<Vec<u8>, Entry>,
}

/// Run totals.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Totals {
    pub entries: u64,
    pub hashed_bytes: u64,
    /// Files left without a hash because the run's budget was spent.
    pub deferred: u64,
    /// Entries not listed because of a bound.
    pub omitted: u64,
    /// Folders on another file system, listed and not descended.
    pub other_dev: u64,
    pub timed_out: bool,
}

/// The whole file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub written_ms: i64,
    pub run_us: u64,
    pub accounts: Accounts,
    pub roots: Vec<Root>,
    pub totals: Totals,
}

fn plain(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b',' | b':' | b'=' | b'@' | b'~')
}

/// Escape bytes; `/` stays itself only when `slash`.
pub fn escape(bytes: &[u8], slash: bool) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if plain(b) || (slash && b == b'/') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Undo [`escape`], refusing anything [`escape`] would not have written (so one name
/// has one spelling).
pub fn unescape(text: &str, slash: bool) -> Option<Vec<u8>> {
    let b = text.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while let Some(&c) = b.get(i) {
        if c == b'%' {
            let hex = |o: usize| b.get(i + o).and_then(|h| char::from(*h).to_digit(16).filter(|_| !h.is_ascii_lowercase()));
            let v = u8::try_from(hex(1)? * 16 + hex(2)?).ok()?;
            if plain(v) || (slash && v == b'/') {
                return None;
            }
            out.push(v);
            i += 3;
        } else if plain(c) || (slash && c == b'/') {
            out.push(c);
            i += 1;
        } else {
            return None;
        }
    }
    Some(out)
}

/// A relative name the sensor may use: components of at most 255 bytes, none empty,
/// `.` or `..`, no NUL, joined by single `/`, at most [`MAX_REL`] bytes.
pub fn rel_ok(rel: &[u8]) -> bool {
    rel.len() <= MAX_REL
        && !rel.contains(&0)
        && (rel.is_empty() || rel.split(|b| *b == b'/').all(|c| !c.is_empty() && c != b"." && c != b".."))
}

/// An absolute root path: starts with `/`, components as [`rel_ok`], at most
/// [`MAX_ROOT_PATH`] bytes, not `/` itself.
pub fn root_path_ok(path: &[u8]) -> bool {
    path.len() <= MAX_ROOT_PATH
        && path.len() > 1
        && path.first() == Some(&b'/')
        && !path.contains(&0)
        && path.get(1..).is_some_and(|p| p.split(|b| *b == b'/').all(|c| !c.is_empty() && c != b"." && c != b".."))
}

fn depth_of(rel: &[u8]) -> usize {
    if rel.is_empty() { 0 } else { rel.iter().filter(|b| **b == b'/').count() + 1 }
}

/// A name whose file may hold a secret: never opened by the reader, never hashed
/// (the sensor's own rule for its watched roots, `fim_watch::metadata_only`, plus `*.p12`).
pub fn private_name(name: &[u8]) -> bool {
    let n = String::from_utf8_lossy(name);
    (n.starts_with("ssh_host_") && n.ends_with("_key"))
        || (n.starts_with("id_") && !n.ends_with(".pub"))
        || n.starts_with("shadow")
        || n.starts_with("gshadow")
        || n.ends_with(".key")
        || n.ends_with(".pem")
        || n.ends_with(".p12")
        || n.ends_with('-')
}

/// Words that mark a name as a secret's when they follow a `.`: `x.secret`, `x.hmac`,
/// `x.token`, `x.seed`, `x.password`, `x.pw`. The word may end the name or be followed by
/// `.`, `-`, `_` or `~`, so a temporary or pending copy (`x.secret-pending`,
/// `x.hmac.tmp`, `x.token~`) is a secret's too.
pub const SECRET_WORDS: [&[u8]; 6] = [b"secret", b"hmac", b"token", b"seed", b"password", b"pw"];
/// Folders whose every entry, at any depth below them, may hold a secret.
pub const SECRET_FOLDERS: [&[u8]; 2] = [b"private", b"secrets"];

/// A name whose file may hold a secret: [`private_name`], a [`SECRET_WORDS`] word after a
/// `.`, or an SSH identity (`identity`, `*-identity`, `*_identity`, `*.identity`). Never
/// opened by the reader. Letters are compared without case.
pub fn secret_name(name: &[u8]) -> bool {
    if private_name(name) {
        return true;
    }
    let n = name.to_ascii_lowercase();
    let word_after_dot = SECRET_WORDS.iter().any(|w| {
        n.windows(w.len() + 1).enumerate().any(|(i, win)| {
            win.first() == Some(&b'.')
                && win.get(1..) == Some(*w)
                && matches!(n.get(i + 1 + w.len()), None | Some(b'.' | b'-' | b'_' | b'~'))
        })
    });
    let identity = n == b"identity" || [&b"-identity"[..], b"_identity", b".identity"].iter().any(|s| n.ends_with(s));
    word_after_dot || identity
}

/// An entry (by its name relative to its place) that is never opened: its own name is a
/// [`secret_name`], or a folder on its way below the place is one of [`SECRET_FOLDERS`].
/// Such an entry is listed with its metadata only.
pub fn never_open(rel: &[u8]) -> bool {
    let mut parts: Vec<&[u8]> = rel.split(|b| *b == b'/').collect();
    let name = parts.pop().unwrap_or_default();
    secret_name(name) || parts.iter().any(|p| SECRET_FOLDERS.iter().any(|f| p.eq_ignore_ascii_case(f)))
}

fn hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn opt(s: &Option<String>) -> &str {
    s.as_deref().unwrap_or("-")
}

/// One entry's line, with its line break.
fn put_entry(s: &mut String, root: usize, rel: &[u8], e: &Entry) {
    let rel = if rel.is_empty() { ".".to_owned() } else { escape(rel, true) };
    let link = e.link_text.as_deref().map_or_else(|| "-".to_owned(), |t| escape(t, true));
    let _ = writeln!(
        s,
        "e {root} {rel} {} {:o} {} {} {} {} {} {} {} {} {} {} {} {link}",
        e.kind.as_str(),
        e.mode,
        e.uid,
        e.gid,
        e.dev,
        e.ino,
        e.nlink,
        e.size,
        e.mtime_ns,
        e.ctime_ns,
        e.status.as_str(),
        opt(&e.sha256),
        opt(&e.link_sha256),
    );
}

/// The bytes one entry takes in the file, at most: its line under the highest root number.
pub fn entry_bytes(rel: &[u8], e: &Entry) -> usize {
    let mut s = String::new();
    put_entry(&mut s, MAX_ROOTS, rel, e);
    s.len()
}

/// Write the file. The writer bounds what it puts in [`State`]; this only formats.
pub fn encode(state: &State) -> Vec<u8> {
    let mut s = String::new();
    let _ = writeln!(s, "{MAGIC}");
    let _ = writeln!(s, "t {} {} {}", state.written_ms, state.run_us, state.accounts.as_str());
    for (i, r) in state.roots.iter().enumerate() {
        let kind = match r.kind {
            RootKind::File => "file",
            RootKind::Dir => "dir",
        };
        let _ = writeln!(
            s,
            "r {i} {} {kind} {} {} {} {}",
            escape(r.id.as_bytes(), false),
            r.depth,
            r.state.as_str(),
            r.omitted,
            escape(&r.path, true)
        );
    }
    for (i, r) in state.roots.iter().enumerate() {
        for (rel, e) in &r.entries {
            put_entry(&mut s, i, rel, e);
        }
    }
    let t = &state.totals;
    let _ = writeln!(
        s,
        "s {} {} {} {} {} {}",
        t.entries,
        t.hashed_bytes,
        t.deferred,
        t.omitted,
        t.other_dev,
        u8::from(t.timed_out)
    );
    let digest = hex_digest(s.as_bytes());
    let _ = writeln!(s, "end {digest}");
    s.into_bytes()
}

/// Lower-case hex SHA-256.
pub fn hex_digest(bytes: &[u8]) -> String {
    let d = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in d {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Why a state file was refused (a stable code).
pub type Refusal = &'static str;

fn num<T: std::str::FromStr>(s: Option<&str>) -> Result<T, Refusal> {
    let s = s.ok_or("reader_state_short_line")?;
    // Plain decimal only: no sign on unsigned numbers, no leading `+`, no spaces.
    if s.is_empty() || s.len() > 20 || s.starts_with('+') {
        return Err("reader_state_number");
    }
    s.parse().map_err(|_| "reader_state_number")
}

fn sha_field(s: Option<&str>) -> Result<Option<String>, Refusal> {
    match s.ok_or("reader_state_short_line")? {
        "-" => Ok(None),
        h if hex64(h) => Ok(Some(h.to_owned())),
        _ => Err("reader_state_digest"),
    }
}

/// Parse and check a state file. Everything is bounded; any doubt refuses the whole file.
pub fn parse(bytes: &[u8]) -> Result<State, Refusal> {
    if bytes.len() > MAX_FILE_BYTES {
        return Err("reader_state_size");
    }
    if !bytes.is_ascii() {
        return Err("reader_state_encoding");
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "reader_state_encoding")?;
    let body = text.strip_suffix('\n').ok_or("reader_state_truncated")?;
    let (head, last) = match body.rfind('\n') {
        Some(p) => (text.get(..=p).ok_or("reader_state_truncated")?, body.get(p + 1..).ok_or("reader_state_truncated")?),
        None => return Err("reader_state_truncated"),
    };
    let digest = last.strip_prefix("end ").ok_or("reader_state_truncated")?;
    if !hex64(digest) || hex_digest(head.as_bytes()) != digest {
        return Err("reader_state_digest_mismatch");
    }
    let mut lines = head.split('\n');
    if lines.next() != Some(MAGIC) {
        return Err("reader_state_version");
    }
    let mut state: Option<State> = None;
    let mut totals: Option<Totals> = None;
    let mut entries = 0usize;
    for line in lines {
        if line.is_empty() {
            // Only the split after the last newline of `head`.
            continue;
        }
        if line.len() > MAX_LINE {
            return Err("reader_state_long_line");
        }
        if totals.is_some() {
            return Err("reader_state_order");
        }
        let mut f = line.split(' ');
        match f.next() {
            Some("t") if state.is_none() => {
                let written_ms = num::<i64>(f.next())?;
                let run_us = num::<u64>(f.next())?;
                let accounts = f.next().and_then(Accounts::parse).ok_or("reader_state_field")?;
                state = Some(State { written_ms, run_us, accounts, roots: Vec::new(), totals: Totals::default() });
            }
            Some("r") => {
                let st = state.as_mut().ok_or("reader_state_order")?;
                if entries > 0 {
                    return Err("reader_state_order");
                }
                if num::<usize>(f.next())? != st.roots.len() || st.roots.len() >= MAX_ROOTS {
                    return Err("reader_state_root_index");
                }
                let id = f.next().ok_or("reader_state_short_line")?;
                let id_ok = !id.is_empty()
                    && id.len() <= 24
                    && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
                let kind = match f.next() {
                    Some("file") => RootKind::File,
                    Some("dir") => RootKind::Dir,
                    _ => return Err("reader_state_field"),
                };
                let depth = num::<u8>(f.next())?;
                let rstate = f.next().and_then(RootState::parse).ok_or("reader_state_field")?;
                let omitted = num::<u64>(f.next())?;
                let path = f.next().and_then(|p| unescape(p, true)).ok_or("reader_state_name")?;
                let depth_ok = match kind {
                    RootKind::File => depth == 0,
                    RootKind::Dir => (1..=MAX_DEPTH).contains(&depth),
                };
                if !id_ok || !depth_ok || !root_path_ok(&path) || f.next().is_some() {
                    return Err("reader_state_root");
                }
                if st.roots.iter().any(|r| r.id == id || r.path == path) {
                    return Err("reader_state_duplicate");
                }
                st.roots.push(Root {
                    id: id.to_owned(),
                    path,
                    kind,
                    depth,
                    state: rstate,
                    omitted,
                    entries: BTreeMap::new(),
                });
            }
            Some("e") => {
                let st = state.as_mut().ok_or("reader_state_order")?;
                entries += 1;
                if entries > MAX_ENTRIES {
                    return Err("reader_state_entries");
                }
                let ri = num::<usize>(f.next())?;
                let rel_text = f.next().ok_or("reader_state_short_line")?;
                let rel = if rel_text == "." { Vec::new() } else { unescape(rel_text, true).ok_or("reader_state_name")? };
                let entry = parse_entry(&mut f)?;
                if f.next().is_some() {
                    return Err("reader_state_long_line");
                }
                let root = st.roots.get_mut(ri).ok_or("reader_state_root_index")?;
                if !rel_ok(&rel) || !entry_fits(root, &rel, &entry) {
                    return Err("reader_state_name");
                }
                if root.entries.len() >= MAX_ROOT_ENTRIES {
                    return Err("reader_state_entries");
                }
                if root.entries.insert(rel, entry).is_some() {
                    return Err("reader_state_duplicate");
                }
            }
            Some("s") => {
                if state.is_none() {
                    return Err("reader_state_order");
                }
                let t = Totals {
                    entries: num(f.next())?,
                    hashed_bytes: num(f.next())?,
                    deferred: num(f.next())?,
                    omitted: num(f.next())?,
                    other_dev: num(f.next())?,
                    timed_out: match f.next() {
                        Some("0") => false,
                        Some("1") => true,
                        _ => return Err("reader_state_field"),
                    },
                };
                if f.next().is_some() {
                    return Err("reader_state_long_line");
                }
                totals = Some(t);
            }
            _ => return Err("reader_state_line"),
        }
    }
    let mut state = state.ok_or("reader_state_truncated")?;
    state.totals = totals.ok_or("reader_state_truncated")?;
    if state.totals.entries != entries as u64 {
        return Err("reader_state_count");
    }
    Ok(state)
}

fn parse_entry<'a>(f: &mut impl Iterator<Item = &'a str>) -> Result<Entry, Refusal> {
    let kind = f.next().and_then(Kind::parse).ok_or("reader_state_field")?;
    let mode_text = f.next().ok_or("reader_state_short_line")?;
    if mode_text.is_empty() || mode_text.len() > 6 {
        return Err("reader_state_number");
    }
    let mode = u32::from_str_radix(mode_text, 8).map_err(|_| "reader_state_number")?;
    let e = Entry {
        kind,
        mode,
        uid: num(f.next())?,
        gid: num(f.next())?,
        dev: num(f.next())?,
        ino: num(f.next())?,
        nlink: num(f.next())?,
        size: num(f.next())?,
        mtime_ns: num(f.next())?,
        ctime_ns: num(f.next())?,
        status: f.next().and_then(Status::parse).ok_or("reader_state_field")?,
        sha256: sha_field(f.next())?,
        link_sha256: sha_field(f.next())?,
        link_text: match f.next().ok_or("reader_state_short_line")? {
            "-" => None,
            t => Some(unescape(t, true).filter(|t| t.len() <= MAX_LINK_TEXT).ok_or("reader_state_name")?),
        },
    };
    if Kind::of_mode(mode) != kind {
        return Err("reader_state_field");
    }
    Ok(e)
}

/// The entry is where its root allows and says what its kind allows.
fn entry_fits(root: &Root, rel: &[u8], e: &Entry) -> bool {
    let place_ok = match root.kind {
        // A file root holds its own name only.
        RootKind::File => root.path.rsplit(|b| *b == b'/').next() == Some(rel),
        RootKind::Dir => depth_of(rel) <= usize::from(root.depth),
    };
    let name = rel.rsplit(|b| *b == b'/').next().unwrap_or_default();
    let hashed = matches!(e.status, Status::Hashed | Status::TargetHashed);
    let status_ok = match e.kind {
        Kind::File => !matches!(e.status, Status::Dir | Status::Link | Status::TargetHashed),
        Kind::Dir => e.status == Status::Dir,
        Kind::Symlink => matches!(e.status, Status::Link | Status::TargetHashed),
        Kind::Other => e.status == Status::MetadataOnly,
    };
    let link_ok = (e.kind == Kind::Symlink) == e.link_sha256.is_some()
        && (e.kind == Kind::Symlink || e.link_text.is_none());
    // A hash only where one is allowed: never for a secret-bearing name, and a
    // followed link only for `authorized_keys` and `authorized_keys2`.
    let follow_ok = e.status != Status::TargetHashed || matches!(name, b"authorized_keys" | b"authorized_keys2");
    place_ok && status_ok && link_ok && follow_ok && hashed == e.sha256.is_some() && !(hashed && private_name(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(kind: Kind, status: Status) -> Entry {
        let mode = match kind {
            Kind::File => 0o100600,
            Kind::Dir => 0o040700,
            Kind::Symlink => 0o120777,
            Kind::Other => 0o010600,
        };
        Entry {
            kind,
            mode,
            uid: 0,
            gid: 0,
            dev: 1,
            ino: 2,
            nlink: 1,
            size: 3,
            mtime_ns: 4,
            ctime_ns: -5,
            status,
            sha256: matches!(status, Status::Hashed | Status::TargetHashed).then(|| "a".repeat(64)),
            link_sha256: (kind == Kind::Symlink).then(|| "b".repeat(64)),
            link_text: (kind == Kind::Symlink).then(|| b"/etc/x y".to_vec()),
        }
    }

    pub(crate) fn sample() -> State {
        let mut entries = BTreeMap::new();
        entries.insert(Vec::new(), entry(Kind::Dir, Status::Dir));
        entries.insert(b"authorized_keys".to_vec(), entry(Kind::Symlink, Status::TargetHashed));
        entries.insert(b"id_ed25519".to_vec(), entry(Kind::File, Status::MetadataOnly));
        entries.insert("caf\u{e9} %".as_bytes().to_vec(), entry(Kind::File, Status::Hashed));
        State {
            written_ms: 1_700_000_000_000,
            run_us: 1234,
            accounts: Accounts::Ok,
            roots: vec![
                Root {
                    id: "root-ssh".into(),
                    path: b"/root/.ssh".to_vec(),
                    kind: RootKind::Dir,
                    depth: 1,
                    state: RootState::Ok,
                    omitted: 0,
                    entries,
                },
                Root {
                    id: "sudoers".into(),
                    path: b"/etc/sudoers".to_vec(),
                    kind: RootKind::File,
                    depth: 0,
                    state: RootState::Absent,
                    omitted: 0,
                    entries: BTreeMap::new(),
                },
            ],
            totals: Totals { entries: 4, hashed_bytes: 3, deferred: 0, omitted: 0, other_dev: 0, timed_out: false },
        }
    }

    #[test]
    fn round_trip_and_escaping() {
        let s = sample();
        let bytes = encode(&s);
        assert!(bytes.is_ascii());
        assert_eq!(parse(&bytes).unwrap(), s);
        assert_eq!(escape(b"a b/c", false), "a%20b%2Fc");
        assert_eq!(unescape("a%20b%2Fc", false).unwrap(), b"a b/c");
        // One spelling per name: an escaped plain byte, a lower-case escape, a raw slash
        // where none is allowed are all refused.
        assert!(unescape("%41", false).is_none());
        assert!(unescape("%2f", false).is_none());
        assert!(unescape("a/b", false).is_none());
        assert!(unescape("%2", false).is_none());
    }

    /// Rewrite the body and re-seal it, as a hostile writer could.
    fn sealed(body: &str) -> Vec<u8> {
        format!("{body}end {}\n", hex_digest(body.as_bytes())).into_bytes()
    }
    fn body_of(s: &State) -> String {
        let text = String::from_utf8(encode(s)).unwrap();
        let p = text.rfind("end ").unwrap();
        text[..p].to_owned()
    }

    #[test]
    fn hostile_files_are_refused() {
        let good = body_of(&sample());
        assert!(parse(&sealed(&good)).is_ok());
        // Not sealed, or sealed wrong.
        assert_eq!(parse(good.as_bytes()), Err("reader_state_truncated"));
        let mut bad_seal = encode(&sample());
        let n = bad_seal.len();
        bad_seal[n - 2] = if bad_seal[n - 2] == b'0' { b'1' } else { b'0' };
        assert_eq!(parse(&bad_seal), Err("reader_state_digest_mismatch"));
        // Too big, not text.
        assert_eq!(parse(&vec![b'a'; MAX_FILE_BYTES + 1]), Err("reader_state_size"));
        assert_eq!(parse("é".as_bytes()), Err("reader_state_encoding"));
        let cases: Vec<(String, &str)> = vec![
            // A name climbing out of its root, an absolute name, an escaped separator inside a name.
            (good.replace("e 0 id_ed25519", "e 0 ../../etc/shadow"), "reader_state_name"),
            (good.replace("e 0 id_ed25519", "e 0 /etc/shadow"), "reader_state_name"),
            (good.replace("e 0 id_ed25519", "e 0 a%2Fb"), "reader_state_name"),
            (good.replace("e 0 id_ed25519", "e 0 a//b"), "reader_state_name"),
            (good.replace("e 0 id_ed25519", "e 0 a%00b"), "reader_state_name"),
            // Deeper than the root allows.
            (good.replace("e 0 id_ed25519", "e 0 x/id_ed25519"), "reader_state_name"),
            // An entry of a root that does not exist; a root out of order.
            (good.replace("e 0 id_ed25519", "e 9 id_ed25519"), "reader_state_root_index"),
            (good.replace("r 1 sudoers", "r 5 sudoers"), "reader_state_root_index"),
            // A root that is not absolute, or is `/`, or climbs.
            (good.replace("/root/.ssh", "root/.ssh"), "reader_state_root"),
            (good.replace("/root/.ssh", "/"), "reader_state_root"),
            (good.replace("/root/.ssh", "/root/../etc"), "reader_state_root"),
            // Counts that do not add up, numbers that are not numbers.
            (good.replace("s 4 ", "s 400000000 "), "reader_state_count"),
            (good.replace("s 4 ", "s -4 "), "reader_state_number"),
            (good.replace("s 4 ", "s 99999999999999999999999 "), "reader_state_number"),
            (good.replace("t 1700000000000", "t +1700000000000"), "reader_state_number"),
            // A hash where none may be: a private key name, a followed link of another name.
            (good.replace("e 0 id_ed25519 file 100600 0 0 1 2 1 3 4 -5 metadata_only -", &format!("e 0 id_ed25519 file 100600 0 0 1 2 1 3 4 -5 hashed {}", "a".repeat(64))), "reader_state_name"),
            (good.replace("e 0 authorized_keys ", "e 0 other_link "), "reader_state_name"),
            // A kind its mode denies; an unknown word.
            (good.replace("e 0 id_ed25519 file 100600", "e 0 id_ed25519 file 40700"), "reader_state_field"),
            (good.replace("metadata_only", "everything"), "reader_state_field"),
            (good.replace("r 0 root-ssh", "r 0 root/ssh"), "reader_state_root"),
            (good.replace("spud-rootwatch-state 1", "spud-rootwatch-state 2"), "reader_state_version"),
            (format!("{good}x\n"), "reader_state_order"),
        ];
        for (body, code) in cases {
            assert_eq!(parse(&sealed(&body)), Err(code), "{body}");
        }
        // A duplicate entry, a duplicate root path.
        let dup = good.replace("s 4 ", "s 5 ");
        let line = good.lines().find(|l| l.starts_with("e 0 id_ed25519")).unwrap();
        let dup = dup.replacen(line, &format!("{line}\n{line}"), 1);
        assert_eq!(parse(&sealed(&dup)), Err("reader_state_duplicate"));
        let dup_root = good.replace("/etc/sudoers", "/root/.ssh");
        assert_eq!(parse(&sealed(&dup_root)), Err("reader_state_duplicate"));
        // Huge counts of lines: refused at the bound, not allocated.
        let mut many = good.replace("s 4 ", &format!("s {} ", MAX_ENTRIES + 1));
        let mut extra = String::new();
        for i in 0..=MAX_ENTRIES {
            extra.push_str(&format!("e 0 f{i} file 100600 0 0 1 2 1 3 4 5 metadata_only - - -\n"));
        }
        many = many.replacen("\ns ", &format!("\n{extra}s "), 1);
        assert_eq!(parse(&sealed(&many)), Err("reader_state_entries"));
    }

    #[test]
    fn secret_names_and_folders_are_never_opened() {
        for rel in [
            "totp.secret",
            "notify.hmac",
            "notify.token",
            "receipt.seed",
            "db.password",
            "admin.pw",
            "TOTP.SECRET",
            ".enrollment/totp.secret-pending",
            "notify.hmac.tmp",
            "x.token~",
            "x.seed_old",
            "example-gate-identity",
            "identity",
            "gateway-registry/private/enrolled-1.json",
            "private/anything",
            "a/secrets/b",
            "Private/x",
            "id_ed25519",
            "tls.pem",
        ] {
            assert!(never_open(rel.as_bytes()), "{rel}");
        }
        for rel in [
            "policy.json",
            "notify.json",
            "secret",
            "secretary.json",
            "x.pwd",
            "tokens.json",
            "x.secretive",
            "gateway-registry/index.json",
            "gateway-registry/private",
            "private",
            "privately/x",
            "identity.json",
            "rootwatch.accounts",
        ] {
            assert!(!never_open(rel.as_bytes()), "{rel}");
        }
    }
}
