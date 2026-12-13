//! Journal file selection for the journal helper.
//!
//! journalctl maps every journal file it opens, and on a host with a large
//! retained journal those mapped pages were most of the helper's resident
//! memory: 20.9 MB of the helper's 28.9 MB, as measured once, were journal
//! files, which put sensor plus helper over the 32,000,000-byte budget. Each
//! open file costs at least its header and index pages (130–200 KB) and
//! the files around the start point cost about 1 MB each. Very few of those
//! files can hold a record the reader still needs.
//!
//! This module reads the fixed header of each journal file with `pread`
//! (`read_at`, 272 bytes, no mapping) and names to journalctl, with `--file=`,
//! only the files that can hold a record after the start point:
//!
//! - every **active** file (a name without `@`: `system.journal`,
//!   `user-<uid>.journal`). Only these are ever written again; journald
//!   renames a file to an `@` name when it archives or sets it aside;
//! - for a start **after a cursor**: every archived file whose header does not
//!   prove that all its entries are before the cursor. The proof is the one
//!   journald's own merge uses first: the same sequence-number id as the cursor
//!   and a tail sequence number below the cursor's. Entries of one file have
//!   increasing sequence numbers, and journalctl compares an entry with a
//!   cursor of the same sequence-number id by sequence number first, so such a
//!   file has no entry after the cursor. A file whose tail is the cursor's own
//!   number is kept, so the continuity probe still finds the cursor's entry.
//!   Files of any other sequence-number id are always kept;
//! - a file journald did not close as an archive (a set-aside `.journal~`,
//!   found online after a crash or damaged, or any file not in the archived
//!   state) is judged the same way, but by the last entry journalctl can read
//!   in it in place of its header's tail fields, which were written back at no
//!   particular moment, ahead of or behind the entries ([`last_entry`]).
//!   When no such entry is found, the file is kept and no
//!   [`Window`] is offered;
//! - for a start **at a time** (`--since`, after a lost cursor): every archived
//!   file whose last entry is less than one day before that time. journalctl
//!   finds the first entry at or after the time by bisection, which assumes
//!   time order; the day of margin keeps files whose clock stepped back;
//! - for a start **from now** (`--lines=0`): the active files only. New records
//!   are written only to active files.
//!
//! The start from the beginning of retained history opens all files, as before.
//!
//! The files are found where journalctl looks without `--directory`, `--file`
//! or `--merge`: the journal files directly in `/run/log/journal` and
//! `/var/log/journal`, and in the subdirectory named by this machine's id.
//! Every `*.journal` and `*.journal~` there is a candidate, as for journalctl.
//!
//! An explicit `--file` list fails as a whole when any one file cannot be
//! opened (checked on systemd 262: a missing, unreadable, truncated or
//! malformed file ends journalctl with an error), whereas without it journalctl
//! skips such files. So anything this module does not fully understand (an
//! unreadable machine id, a name outside the expected characters, a header it
//! cannot read or does not recognise, an unknown incompatible flag, more files
//! than [`MAX_FILES`]) returns no selection, and the helper falls back to
//! journalctl's own directory scan. A file this account may not open is left
//! out, as journalctl leaves it out.
//!
//! With an explicit list journalctl does not pick up new files and drops a file
//! once it is renamed (checked on systemd 262: the process stays alive with no
//! file open). The helper therefore re-lists the active files at most every
//! [`FileSelection::rescan_ms`] and restarts from the durable cursor when that
//! list (names and inode numbers) changed: a rotation or a new user's file.

use std::{
    fs::File,
    os::unix::fs::{FileExt, MetadataExt},
    path::{Path, PathBuf},
};

/// Most files named to one journalctl (bounds the argument list).
pub const MAX_FILES: usize = 1024;
/// Header bytes read from each file (the systemd 254+ header size).
const HEADER_READ: usize = 272;
/// The smallest header journalctl accepts (systemd's `HEADER_SIZE_MIN`).
const HEADER_SIZE_MIN: u64 = 208;
const SIGNATURE: &[u8; 8] = b"LPKSHHRH";
/// Incompatible flags journalctl 262 knows: xz, lz4, keyed hash, zstd, compact.
const KNOWN_INCOMPATIBLE: u32 = 0x1f;
/// Margin for a start at a time: one day, in microseconds.
const SINCE_MARGIN_US: u64 = 24 * 60 * 60 * 1_000_000;
/// Header state of a file journald closed as an archive.
const STATE_ARCHIVED: u8 = 2;
/// Incompatible flag: entry array items are 32-bit offsets.
const INCOMPATIBLE_COMPACT: u32 = 0x10;
/// Object types (systemd `journal-def.h`).
const OBJECT_ENTRY: u8 = 3;
const OBJECT_ENTRY_ARRAY: u8 = 6;
/// An object header is 16 bytes; an entry array's items start at 24; an entry
/// object with its fixed fields is 64 bytes.
const OBJECT_HEADER: u64 = 16;
const ENTRY_ARRAY_ITEMS: u64 = 24;
const ENTRY_MIN: u64 = 64;
/// Most entry arrays walked for one file (journald doubles each array, so a
/// file needs a few dozen at most).
const MAX_ARRAYS: usize = 4096;
/// Most unreadable items stepped back over at the end of a file before it counts
/// as unproven (a crash leaves a few pages of them).
const MAX_BACK: u64 = 1024;

/// Where to look and how often to re-list the active files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileSelection {
    /// Journal roots, in the order journalctl uses.
    pub roots: Vec<PathBuf>,
    /// File holding this machine's id (32 lowercase hex characters).
    pub machine_id: PathBuf,
    /// Milliseconds between re-listings of the active files while a helper runs.
    pub rescan_ms: i64,
}

impl FileSelection {
    /// `/run/log/journal`, `/var/log/journal`, `/etc/machine-id`, every second.
    pub fn production() -> Self {
        Self {
            roots: vec![PathBuf::from("/run/log/journal"), PathBuf::from("/var/log/journal")],
            machine_id: PathBuf::from("/etc/machine-id"),
            rescan_ms: 1000,
        }
    }
}

/// Where the helper starts reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start<'a> {
    /// After (follow) or at (probe) this journald cursor.
    Cursor(&'a str),
    /// At this time, in seconds since the epoch.
    Since(i64),
    /// New records only.
    Now,
}

/// Active files as found: path, device and inode, sorted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fingerprint(Vec<(PathBuf, u64, u64)>);

/// The files to name to journalctl, and the active files they were chosen with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selected {
    pub files: Vec<PathBuf>,
    /// Candidate files found (kept and left out).
    pub candidates: usize,
    pub fingerprint: Fingerprint,
    /// A smaller list that is exact up to a sequence number ([`Window`]), for a
    /// cursor start far behind the newest archive.
    pub window: Option<Window>,
}

/// The first stretch of a catch-up.
///
/// At a cursor start journalctl seeks into every file it is given, and each
/// archive after the cursor cost about 1.2 MB of mapped pages before the first
/// record (systemd 262: 16.2 MB for eight files, 9.8 MB for two). A cursor a
/// week old therefore started the helper above its memory bound.
///
/// When every kept file has the cursor's sequence-number id, journalctl merges
/// them by sequence number alone. `last` is the lowest tail sequence number
/// above the cursor's among the kept archives, and `files` are the kept files
/// whose head is at or below it (the archive at the cursor among them). Every
/// entry numbered from the cursor up to `last` lies in those files, so over
/// them journalctl delivers exactly the records the whole list would, in the
/// same order, up to `last`. The helper stops there, and at the first record
/// numbered above it, and restarts from the durable cursor with the next
/// window. Each window holds the entry numbered `last` (an archive's tail), so
/// each one moves the cursor forward.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Window {
    pub files: Vec<PathBuf>,
    pub seqnum_id: [u8; 16],
    /// The highest sequence number this window delivers.
    pub last: u64,
}

/// The fields of a journal file header this module uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// 0 offline, 1 online (journald was still writing it), 2 archived.
    pub state: u8,
    pub compact: bool,
    pub seqnum_id: [u8; 16],
    pub n_entries: u64,
    pub tail_entry_seqnum: u64,
    pub head_entry_seqnum: u64,
    pub tail_entry_realtime: u64,
    /// The first entry array: the chain journalctl walks for this file's entries.
    pub entry_array_offset: u64,
    pub header_size: u64,
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    let s: [u8; 8] = b.get(at..at + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(s))
}

/// Parse a header read from the start of a file of `file_len` bytes; `None`
/// for anything journalctl might refuse or this module does not recognise.
pub fn parse_header(b: &[u8], file_len: u64) -> Option<Header> {
    if b.get(..8)? != SIGNATURE {
        return None;
    }
    let incompatible = u32::from_le_bytes(b.get(12..16)?.try_into().ok()?);
    if incompatible & !KNOWN_INCOMPATIBLE != 0 {
        return None;
    }
    // OFFLINE, ONLINE, ARCHIVED.
    if *b.get(16)? > 2 {
        return None;
    }
    let header_size = le64(b, 88)?;
    if header_size < HEADER_SIZE_MIN || file_len < header_size || (b.len() as u64) < HEADER_SIZE_MIN {
        return None;
    }
    Some(Header {
        state: *b.get(16)?,
        compact: incompatible & INCOMPATIBLE_COMPACT != 0,
        seqnum_id: b.get(72..88)?.try_into().ok()?,
        n_entries: le64(b, 152)?,
        tail_entry_seqnum: le64(b, 160)?,
        head_entry_seqnum: le64(b, 168)?,
        tail_entry_realtime: le64(b, 192)?,
        entry_array_offset: le64(b, 176)?,
        header_size,
    })
}

fn read_exact_at(f: &File, buf: &mut [u8], at: u64) -> Option<()> {
    let mut got = 0;
    while got < buf.len() {
        let pos = at.checked_add(got as u64)?;
        match f.read_at(buf.get_mut(got..)?, pos) {
            Ok(0) => return None,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    Some(())
}

/// Type and size of the object at `at`, checked to lie inside a file of `len` bytes.
fn object_at(f: &File, len: u64, at: u64, header_size: u64, min: u64) -> Option<(u8, u64)> {
    if !at.is_multiple_of(8) || at < header_size {
        return None;
    }
    let mut b = [0u8; OBJECT_HEADER as usize];
    read_exact_at(f, &mut b, at)?;
    let size = le64(&b, 8)?;
    (size >= min && at.checked_add(size)? <= len).then_some((b[0], size))
}

/// The sequence number and time of the last entry journalctl can read in this
/// file, by `pread` alone; `(0, 0)` when the header counts none; `None` when the
/// chain cannot be followed or no readable entry is found near its end.
///
/// journalctl reads a file's entries through the entry array chain that starts at
/// the header's `entry_array_offset`, bounded by the header's `n_entries`
/// (systemd's `generic_array_get`; checked on systemd 262 by lowering `n_entries`
/// in a copy: journalctl then returned exactly that many). An item whose object is
/// not a readable entry is skipped: after a crash the header and the array items
/// can reach the disk before the entry objects they point to (seen in
/// set-aside files: the last 7 and 18 items point at zeroed objects, and
/// journalctl returns the entries before them). So the last readable item is the
/// last entry journalctl returns. Entries of one file are appended in
/// sequence-number order, the order journalctl's own bisection assumes, so that
/// entry has the file's highest readable sequence number. The check here is no
/// stricter than journalctl's (type, size, place, a sequence number), so it never
/// stops before an entry journalctl would return.
pub fn last_entry(f: &File, len: u64, h: &Header) -> Option<(u64, u64)> {
    if h.n_entries == 0 {
        return Some((0, 0));
    }
    let item = if h.compact { 4 } else { 8 };
    // The arrays holding the first `n_entries` items: (offset, items in it).
    let mut arrays = Vec::new();
    let (mut a, mut seen) = (h.entry_array_offset, 0u64);
    while seen < h.n_entries {
        if arrays.len() >= MAX_ARRAYS {
            return None;
        }
        let (kind, size) = object_at(f, len, a, h.header_size, ENTRY_ARRAY_ITEMS)?;
        let k = (size - ENTRY_ARRAY_ITEMS) / item;
        if kind != OBJECT_ENTRY_ARRAY || k == 0 {
            return None;
        }
        arrays.push((a, k.min(h.n_entries - seen)));
        seen += k;
        let mut next = [0u8; 8];
        read_exact_at(f, &mut next, a + OBJECT_HEADER)?;
        a = u64::from_le_bytes(next);
    }
    // Back from the last counted item to the first readable entry.
    let mut left = MAX_BACK;
    for &(a, k) in arrays.iter().rev() {
        let take = k.min(left);
        let mut raw = vec![0u8; usize::try_from(take * item).ok()?];
        read_exact_at(f, &mut raw, a + ENTRY_ARRAY_ITEMS + (k - take) * item)?;
        for slot in raw.chunks_exact(item as usize).rev() {
            let mut b = [0u8; 8];
            b.get_mut(..slot.len())?.copy_from_slice(slot);
            let p = u64::from_le_bytes(b);
            if let Some((OBJECT_ENTRY, _)) = object_at(f, len, p, h.header_size, ENTRY_MIN) {
                let mut e = [0u8; 16];
                read_exact_at(f, &mut e, p + OBJECT_HEADER)?;
                let seqnum = le64(&e, 0)?;
                if seqnum > 0 {
                    return Some((seqnum, le64(&e, 8)?));
                }
            }
        }
        left -= take;
        if left == 0 {
            return None;
        }
    }
    None
}

/// The header to judge a file by, or `None` when it cannot be judged (keep it).
///
/// An archive (state archived, an `@` name without `~`) was closed by journald
/// with its header written last, so its header is taken as it is. A file that was
/// set aside (`.journal~`: found online after a crash, or damaged) or left online
/// had its header written back at no particular moment, before or after its last
/// entries. journalctl returns only the entries it can read, so such a file is
/// judged by its last readable entry ([`last_entry`]) in place of the header's tail
/// fields, in either direction. When that entry cannot be found, nothing about the
/// file is proven.
fn judged(f: &File, len: u64, name: &str, h: Header) -> Option<Header> {
    if h.state == STATE_ARCHIVED && !name.ends_with('~') {
        return Some(h);
    }
    let (seqnum, realtime) = last_entry(f, len, &h)?;
    Some(Header { tail_entry_seqnum: seqnum, tail_entry_realtime: realtime, ..h })
}

/// The sequence-number id and sequence number (`s=`, `i=`) of a journald cursor.
pub fn cursor_seqnum(c: &str) -> Option<([u8; 16], u64)> {
    let (mut id, mut num) = (None, None);
    for part in c.split(';') {
        if let Some(v) = part.strip_prefix("s=") {
            if v.len() != 32 {
                return None;
            }
            let mut out = [0u8; 16];
            for (i, o) in out.iter_mut().enumerate() {
                *o = u8::from_str_radix(v.get(2 * i..2 * i + 2)?, 16).ok()?;
            }
            id = Some(out);
        } else if let Some(v) = part.strip_prefix("i=") {
            num = Some(u64::from_str_radix(v, 16).ok()?);
        }
    }
    Some((id?, num?))
}

/// Can an archived file with this header hold an entry at or after `start`?
/// `true` unless the header proves it cannot.
pub fn may_hold(h: &Header, start: Start<'_>) -> bool {
    match start {
        Start::Now => false,
        Start::Cursor(c) => match cursor_seqnum(c) {
            Some((id, num)) if id == h.seqnum_id => h.tail_entry_seqnum >= num,
            _ => true,
        },
        Start::Since(s) => {
            let since_us = u64::try_from(s).unwrap_or(0).saturating_mul(1_000_000);
            h.tail_entry_realtime.saturating_add(SINCE_MARGIN_US) >= since_us
        }
    }
}

fn name_ok(name: &str) -> bool {
    name.len() <= 255
        && !name.starts_with('.')
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'@' | b'-' | b'_' | b'.' | b'~'))
}

fn machine_id(path: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(path).ok()?;
    let id = raw.trim_end_matches('\n');
    (id.len() == 32 && id.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))).then(|| id.to_owned())
}

struct Candidate {
    path: PathBuf,
    active: bool,
}

/// Every candidate journal file, or `None` when the layout is not understood.
fn candidates(sel: &FileSelection) -> Option<Vec<Candidate>> {
    let mid = machine_id(&sel.machine_id)?;
    let mut out = Vec::new();
    for root in &sel.roots {
        for dir in [root.clone(), root.join(&mid)] {
            let entries = match std::fs::read_dir(&dir) {
                Ok(e) => e,
                Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied) => {
                    continue;
                }
                Err(_) => return None,
            };
            for entry in entries {
                let entry = entry.ok()?;
                let name = entry.file_name();
                let Some(name) = name.to_str() else {
                    // journalctl would consider a non-UTF-8 name ending in .journal.
                    let raw = std::os::unix::ffi::OsStrExt::as_bytes(name.as_os_str());
                    if raw.ends_with(b".journal") || raw.ends_with(b".journal~") {
                        return None;
                    }
                    continue;
                };
                if !(name.ends_with(".journal") || name.ends_with(".journal~")) {
                    continue;
                }
                if !name_ok(name) {
                    return None;
                }
                out.push(Candidate { path: dir.join(name), active: !name.contains('@') });
                if out.len() > 4 * MAX_FILES {
                    return None;
                }
            }
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Some(out)
}

/// Every candidate journal file (path, and whether it is an active file), in
/// the order journalctl would list them; `None` when the layout is not understood.
/// The native reader opens these itself ([`crate::journal_native`]).
pub fn candidate_paths(sel: &FileSelection) -> Option<Vec<(PathBuf, bool)>> {
    Some(candidates(sel)?.into_iter().map(|c| (c.path, c.active)).collect())
}

/// What opening one candidate showed.
enum Opened {
    /// journalctl could not open it either (permission, gone, not a file).
    Skip,
    /// Some other failure: journalctl might still open it.
    Unknown,
    File { dev: u64, ino: u64, header: Option<Header>, file: File, len: u64 },
}

fn open(path: &Path) -> Opened {
    let f = match File::open(path) {
        Ok(f) => f,
        Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied) => {
            return Opened::Skip;
        }
        Err(_) => return Opened::Unknown,
    };
    let Ok(meta) = f.metadata() else { return Opened::Unknown };
    if !meta.is_file() {
        return Opened::Skip;
    }
    let mut buf = [0u8; HEADER_READ];
    let mut got = 0;
    while got < HEADER_READ {
        match buf.get_mut(got..).map(|rest| f.read_at(rest, got as u64)) {
            Some(Ok(0)) | None => break,
            Some(Ok(n)) => got += n,
            Some(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Some(Err(_)) => break,
        }
    }
    let header = buf.get(..got).and_then(|b| parse_header(b, meta.len()));
    Opened::File { dev: meta.dev(), ino: meta.ino(), header, file: f, len: meta.len() }
}

/// The files journalctl needs for `start`, or `None` to let journalctl scan
/// the directories itself.
pub fn select(sel: &FileSelection, start: Start<'_>) -> Option<Selected> {
    // A cursor this module cannot read proves nothing about any file.
    if let Start::Cursor(c) = start
        && cursor_seqnum(c).is_none()
    {
        return None;
    }
    let found = candidates(sel)?;
    let mut files = Vec::new();
    let mut kept = Vec::new();
    let mut active = Vec::new();
    for c in &found {
        let (dev, ino, header, file, len) = match open(&c.path) {
            Opened::Skip => continue,
            Opened::Unknown => return None,
            Opened::File { dev, ino, header, file, len } => (dev, ino, header, file, len),
        };
        // journalctl refuses the whole list for one file it cannot read.
        let header = header?;
        if c.active {
            active.push((c.path.clone(), dev, ino));
            files.push(c.path.clone());
            kept.push(Kept { header, active: true, proven: true });
            continue;
        }
        // No archive or set-aside file is ever written again: a start from now needs none.
        if start == Start::Now {
            continue;
        }
        let name = c.path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        match judged(&file, len, name, header) {
            Some(h) if !may_hold(&h, start) => {}
            Some(h) => {
                files.push(c.path.clone());
                kept.push(Kept { header: h, active: false, proven: true });
            }
            None => {
                files.push(c.path.clone());
                kept.push(Kept { header, active: false, proven: false });
            }
        }
    }
    if files.is_empty() || files.len() > MAX_FILES {
        return None;
    }
    let window = match start {
        Start::Cursor(c) => cursor_seqnum(c).and_then(|cur| window(&files, &kept, cur)),
        _ => None,
    };
    Some(Selected { files, candidates: found.len(), fingerprint: Fingerprint(active), window })
}

/// A file named to journalctl, as [`select`] judged it.
#[derive(Clone, Copy, Debug)]
struct Kept {
    header: Header,
    active: bool,
    /// Its tail fields are proven (an archive's header, or a set-aside file's last
    /// readable entry); `false` for a set-aside file kept only because nothing about
    /// it could be proven.
    proven: bool,
}

/// The [`Window`] of `files` (with how each was kept) after the cursor `(id, num)`;
/// `None` when it would not be smaller or is not exact.
fn window(files: &[PathBuf], kept: &[Kept], (id, num): ([u8; 16], u64)) -> Option<Window> {
    // Another sequence-number id is merged by time, not number; a file nothing was proven
    // about has no reliable head or tail: no window.
    if kept.iter().any(|k| k.header.seqnum_id != id || !k.proven) {
        return None;
    }
    // Tails strictly above the cursor: the archive ending at the cursor is kept for the
    // probe but delivers nothing more, so it never bounds a window.
    let last = kept
        .iter()
        .filter(|k| !k.active && k.header.tail_entry_seqnum > num)
        .map(|k| k.header.tail_entry_seqnum)
        .min()?;
    // An active file with no entry yet gets numbers above every existing one (`last` included).
    let inside = |h: &Header| h.n_entries > 0 && h.head_entry_seqnum <= last;
    let picked: Vec<PathBuf> = files.iter().zip(kept).filter(|(_, k)| inside(&k.header)).map(|(p, _)| p.clone()).collect();
    (picked.len() < files.len()).then_some(Window { files: picked, seqnum_id: id, last })
}

/// The active files as they are now; `None` when they cannot be listed.
pub fn fingerprint(sel: &FileSelection) -> Option<Fingerprint> {
    let mut active = Vec::new();
    for c in candidates(sel)?.into_iter().filter(|c| c.active) {
        // As in `select`: a file this account cannot open is not part of the set.
        match File::open(&c.path) {
            Ok(f) => match f.metadata() {
                Ok(meta) if meta.is_file() => active.push((c.path, meta.dev(), meta.ino())),
                Ok(_) => {}
                Err(_) => return None,
            },
            Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied) => {}
            Err(_) => return None,
        }
    }
    Some(Fingerprint(active))
}

/// Most active files [`activity`] reports: the system file and one per user.
pub const MAX_ACTIVE: usize = 64;

/// What journald has written to the active files, for the silence check
/// ([`crate::journal_silence`]): `(device, inode, tail entry sequence number)`
/// of each active file this account can open whose header counts at least one
/// entry, in path order, at most [`MAX_ACTIVE`] (any further file is not
/// looked at). journald updates the header of the file it writes with every
/// entry, so a new entry changes its tail number, and a rotation brings a new
/// inode. A new active file with no entry yet is not counted. Each file costs
/// one 272-byte `pread` of its header; nothing is mapped. `None` when the
/// layout is not understood (as for [`select`]).
pub fn activity(sel: &FileSelection) -> Option<Vec<(u64, u64, u64)>> {
    let mut out = Vec::new();
    for c in candidates(sel)?.into_iter().filter(|c| c.active) {
        if out.len() >= MAX_ACTIVE {
            break;
        }
        if let Opened::File { dev, ino, header: Some(h), .. } = open(&c.path)
            && h.n_entries > 0
        {
            out.push((dev, ino, h.tail_entry_seqnum));
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A header journald would write: signature, flags, state, seqnum id, sizes.
    pub(crate) fn header_bytes(state: u8, seqnum_id: [u8; 16], tail_seq: u64, tail_rt: u64) -> Vec<u8> {
        let mut b = vec![0u8; 272];
        b[..8].copy_from_slice(SIGNATURE);
        b[12..16].copy_from_slice(&0x1cu32.to_le_bytes());
        b[16] = state;
        b[72..88].copy_from_slice(&seqnum_id);
        b[88..96].copy_from_slice(&272u64.to_le_bytes());
        b[152..160].copy_from_slice(&10u64.to_le_bytes());
        b[160..168].copy_from_slice(&tail_seq.to_le_bytes());
        b[192..200].copy_from_slice(&tail_rt.to_le_bytes());
        b
    }
    const ID: [u8; 16] = [0x11, 0x11, 0x11, 0x11, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    const CUR: &str = "s=111111110102030405060708090a0b0c;i=100;b=22222222222222222222222222222222;m=1;t=6000000000001;x=1";

    #[test]
    fn header_parse_accepts_journald_headers_and_refuses_anything_unrecognised() {
        let good = header_bytes(2, ID, 0x99, 5);
        let h = parse_header(&good, 4096).unwrap();
        assert_eq!((h.seqnum_id, h.n_entries, h.tail_entry_seqnum, h.tail_entry_realtime), (ID, 10, 0x99, 5));
        // A 208-byte (oldest accepted) header still parses.
        let mut old = good.clone();
        old[88..96].copy_from_slice(&208u64.to_le_bytes());
        assert!(parse_header(&old[..208], 4096).is_some());
        let mut bad = good.clone();
        bad[0] = b'X';
        assert!(parse_header(&bad, 4096).is_none(), "signature");
        let mut bad = good.clone();
        bad[12..16].copy_from_slice(&0x3cu32.to_le_bytes());
        assert!(parse_header(&bad, 4096).is_none(), "unknown incompatible flag");
        let mut bad = good.clone();
        bad[16] = 3;
        assert!(parse_header(&bad, 4096).is_none(), "unknown state");
        let mut bad = good.clone();
        bad[88..96].copy_from_slice(&100u64.to_le_bytes());
        assert!(parse_header(&bad, 4096).is_none(), "header too small");
        assert!(parse_header(&good, 100).is_none(), "file shorter than its header");
        assert!(parse_header(&good[..200], 4096).is_none(), "short read");
        assert!(parse_header(&[], 4096).is_none());
    }

    #[test]
    fn cursor_sequence_number_is_the_hex_s_and_i_fields() {
        assert_eq!(cursor_seqnum(CUR), Some((ID, 0x100)));
        assert_eq!(cursor_seqnum("s=fake;i=5;b=1;m=1;t=1;x=1"), None);
        assert_eq!(cursor_seqnum("s=111111110102030405060708090a0b0c;b=1"), None);
        assert_eq!(cursor_seqnum("s=111111110102030405060708090a0b0c;i=zz"), None);
        assert_eq!(cursor_seqnum(""), None);
    }

    #[test]
    fn an_archive_is_left_out_only_when_its_header_proves_every_entry_is_before_the_start() {
        let h = |id, tail_seq, tail_rt| parse_header(&header_bytes(2, id, tail_seq, tail_rt), 4096).unwrap();
        // Same sequence-number id: the tail decides; the cursor's own number is kept for the probe.
        assert!(!may_hold(&h(ID, 0xff, u64::MAX), Start::Cursor(CUR)));
        assert!(may_hold(&h(ID, 0x100, 0), Start::Cursor(CUR)));
        assert!(may_hold(&h(ID, 0x101, 0), Start::Cursor(CUR)));
        // Another sequence-number id, or a cursor this module cannot read: always kept.
        let other = [7u8; 16];
        assert!(may_hold(&h(other, 0, 0), Start::Cursor(CUR)));
        assert!(may_hold(&h(ID, 0, 0), Start::Cursor("s=fake;i=5")));
        // A time: kept unless its last entry is more than a day before it.
        let day = 86_400i64;
        let since = 10 * day;
        let at = |s: i64| u64::try_from(s).unwrap() * 1_000_000;
        assert!(may_hold(&h(ID, 0, at(since - day)), Start::Since(since)));
        assert!(!may_hold(&h(ID, 0, at(since - day) - 1), Start::Since(since)));
        assert!(may_hold(&h(ID, 0, at(since + 5)), Start::Since(since)));
        // From now: archives are never written again.
        assert!(!may_hold(&h(ID, u64::MAX, u64::MAX), Start::Now));
    }

    #[test]
    fn anything_not_understood_leaves_the_choice_to_journalctl() {
        let dir = tempfile::tempdir().unwrap();
        let mid = "0123456789abcdef0123456789abcdef";
        let var = dir.path().join("var");
        std::fs::create_dir_all(var.join(mid)).unwrap();
        let sel = FileSelection {
            roots: vec![dir.path().join("run"), var.clone()],
            machine_id: dir.path().join("machine-id"),
            rescan_ms: 1000,
        };
        let active = var.join(mid).join("system.journal");
        std::fs::write(&active, header_bytes(1, ID, 0x200, 0)).unwrap();
        // No machine id: no selection.
        assert!(select(&sel, Start::Now).is_none());
        std::fs::write(&sel.machine_id, "not-an-id\n").unwrap();
        assert!(select(&sel, Start::Now).is_none());
        std::fs::write(&sel.machine_id, format!("{mid}\n")).unwrap();
        let got = select(&sel, Start::Now).unwrap();
        assert_eq!(got.files, std::slice::from_ref(&active));
        assert_eq!(fingerprint(&sel), Some(got.fingerprint.clone()));
        // A cursor this module cannot read, an odd name, or a header it does not know: none.
        assert!(select(&sel, Start::Cursor("s=fake;i=1")).is_none());
        let odd = var.join(mid).join("odd name.journal");
        std::fs::write(&odd, header_bytes(2, ID, 1, 0)).unwrap();
        assert!(select(&sel, Start::Cursor(CUR)).is_none());
        std::fs::remove_file(&odd).unwrap();
        let bad = var.join(mid).join("system@x.journal");
        std::fs::write(&bad, b"LPKSHHRH").unwrap();
        assert!(select(&sel, Start::Cursor(CUR)).is_none());
        std::fs::remove_file(&bad).unwrap();
        // Files directly in a root, beside the machine's own directory, are candidates too;
        // other machines' directories are not read.
        std::fs::write(var.join("system.journal"), header_bytes(1, ID, 0, 0)).unwrap();
        let other = var.join("fedcba9876543210fedcba9876543210");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("system.journal"), header_bytes(1, ID, 0, 0)).unwrap();
        let got = select(&sel, Start::Cursor(CUR)).unwrap();
        assert_eq!(got.files, [var.join(mid).join("system.journal"), var.join("system.journal")]);
        // Replacing an active file changes the fingerprint.
        std::fs::rename(&active, var.join(mid).join("system@a-b.journal")).unwrap();
        std::fs::write(&active, header_bytes(1, ID, 0, 0)).unwrap();
        assert_ne!(fingerprint(&sel), Some(got.fingerprint));
    }

    #[test]
    fn a_window_is_the_stretch_up_to_the_next_archive_tail_and_only_when_it_is_exact_and_smaller() {
        let h = |head: u64, tail: u64, n: u64| {
            let mut b = header_bytes(2, ID, tail, 0);
            b[152..160].copy_from_slice(&n.to_le_bytes());
            b[168..176].copy_from_slice(&head.to_le_bytes());
            parse_header(&b, 4096).unwrap()
        };
        let p = |n: &str| PathBuf::from(n);
        // Two system archives, one user archive spanning both, the active system file and an
        // active user file with no entry yet.
        let all = [
            (p("sa"), h(1, 3, 3), false),
            (p("ua"), h(2, 5, 2), false),
            (p("sb"), h(4, 6, 3), false),
            (p("system.journal"), h(7, 9, 3), true),
            (p("user.journal"), h(0, 0, 0), true),
        ];
        let win = |from: usize, num: u64| {
            let files: Vec<PathBuf> = all[from..].iter().map(|f| f.0.clone()).collect();
            let kept: Vec<Kept> = all[from..].iter().map(|f| Kept { header: f.1, active: f.2, proven: true }).collect();
            window(&files, &kept, (ID, num)).map(|w| (w.files, w.last))
        };
        assert_eq!(win(0, 1), Some((vec![p("sa"), p("ua")], 3)));
        // The archive ending at the cursor is kept (probe) but does not bound the window.
        assert_eq!(win(0, 3), Some((vec![p("sa"), p("ua"), p("sb")], 5)));
        assert_eq!(win(1, 5), Some((vec![p("ua"), p("sb")], 6)));
        // No archive ends after the cursor: the whole list.
        assert_eq!(win(2, 6), None);
        // Not smaller than the whole list: no window.
        let files = [p("sa"), p("ua")];
        let k = |h: Header| Kept { header: h, active: false, proven: true };
        assert!(window(&files, &[k(all[0].1), k(all[1].1)], (ID, 1)).is_none());
        // A file of another sequence-number id is merged by time: no window.
        let mut other = h(1, 3, 3);
        other.seqnum_id = [7; 16];
        let files: Vec<PathBuf> = all.iter().map(|f| f.0.clone()).chain([p("x")]).collect();
        let mut kept: Vec<Kept> = all.iter().map(|f| Kept { header: f.1, active: f.2, proven: true }).collect();
        kept.push(k(other));
        assert!(window(&files, &kept, (ID, 1)).is_none());
        // A set-aside file nothing was proven about: no window either.
        kept.pop();
        kept.push(Kept { header: h(1, 3, 3), active: false, proven: false });
        assert!(window(&files, &kept, (ID, 1)).is_none());
        // The header's head sequence number is read.
        assert_eq!(h(4, 6, 3).head_entry_seqnum, 4);
    }

    /// A journal file as journald lays one out, as far as this module reads it: the
    /// header, `entries` (sequence number, time) as entry objects, and entry arrays
    /// of the given capacities chained in order. The header counts `n` entries and
    /// says `tail` / `tail_rt`, which a crash can leave different from the entries;
    /// entries listed in `zeroed` were never written back (zero bytes).
    struct Fixture {
        state: u8,
        compact: bool,
        entries: Vec<(u64, u64)>,
        arrays: Vec<u64>,
        n: u64,
        tail: u64,
        tail_rt: u64,
        zeroed: Vec<usize>,
    }

    impl Fixture {
        /// A file found online after a crash whose header matches its entries.
        fn online(entries: &[(u64, u64)]) -> Self {
            let (tail, tail_rt) = entries.last().copied().unwrap_or((0, 0));
            Fixture {
                state: 1,
                compact: true,
                entries: entries.to_vec(),
                arrays: vec![4, 8, 16, 32],
                n: entries.len() as u64,
                tail,
                tail_rt,
                zeroed: Vec::new(),
            }
        }

        fn bytes(&self) -> Vec<u8> {
            let mut b = header_bytes(self.state, ID, self.tail, self.tail_rt);
            let flags: u32 = if self.compact { 0x1c } else { 0x0c };
            b[12..16].copy_from_slice(&flags.to_le_bytes());
            b[152..160].copy_from_slice(&self.n.to_le_bytes());
            let head = self.entries.first().map_or(0, |e| e.0);
            b[168..176].copy_from_slice(&head.to_le_bytes());
            let mut offsets = Vec::new();
            for (i, &(seq, rt)) in self.entries.iter().enumerate() {
                offsets.push(b.len() as u64);
                let mut o = vec![0u8; 64];
                if !self.zeroed.contains(&i) {
                    o[0] = OBJECT_ENTRY;
                    o[8..16].copy_from_slice(&64u64.to_le_bytes());
                    o[16..24].copy_from_slice(&seq.to_le_bytes());
                    o[24..32].copy_from_slice(&rt.to_le_bytes());
                }
                b.extend_from_slice(&o);
            }
            let item = if self.compact { 4 } else { 8 };
            let starts: Vec<u64> = {
                let mut at = b.len() as u64;
                self.arrays
                    .iter()
                    .map(|cap| {
                        let s = at;
                        at += 24 + cap * item;
                        s
                    })
                    .collect()
            };
            if let Some(first) = starts.first() {
                b[176..184].copy_from_slice(&first.to_le_bytes());
            }
            let mut idx = 0;
            for (j, cap) in self.arrays.iter().enumerate() {
                let mut o = vec![0u8; usize::try_from(24 + cap * item).unwrap()];
                o[0] = OBJECT_ENTRY_ARRAY;
                o[8..16].copy_from_slice(&(24 + cap * item).to_le_bytes());
                let next = starts.get(j + 1).copied().unwrap_or(0);
                o[16..24].copy_from_slice(&next.to_le_bytes());
                for slot in 0..*cap as usize {
                    let Some(&off) = offsets.get(idx) else { break };
                    let at = 24 + slot * item as usize;
                    if self.compact {
                        o[at..at + 4].copy_from_slice(&u32::try_from(off).unwrap().to_le_bytes());
                    } else {
                        o[at..at + 8].copy_from_slice(&off.to_le_bytes());
                    }
                    idx += 1;
                }
                b.extend_from_slice(&o);
            }
            b
        }
    }

    /// A directory laid out as journald's, with this machine's id.
    fn journal_dir() -> (tempfile::TempDir, FileSelection, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let mid = "0123456789abcdef0123456789abcdef";
        let var = dir.path().join("var");
        let jd = var.join(mid);
        std::fs::create_dir_all(&jd).unwrap();
        std::fs::write(dir.path().join("machine-id"), format!("{mid}\n")).unwrap();
        let sel = FileSelection { roots: vec![var], machine_id: dir.path().join("machine-id"), rescan_ms: 1000 };
        (dir, sel, jd)
    }

    fn last_of(fx: &Fixture) -> Option<(u64, u64)> {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f.journal~");
        std::fs::write(&p, fx.bytes()).unwrap();
        let f = File::open(&p).unwrap();
        let len = f.metadata().unwrap().len();
        let h = parse_header(&fx.bytes()[..272], len).unwrap();
        last_entry(&f, len, &h)
    }

    /// Entries `from..=to`, one a second from a fixed time.
    fn run(from: u64, to: u64) -> Vec<(u64, u64)> {
        (from..=to).map(|s| (s, 1_700_000_000_000_000 + s * 1_000_000)).collect()
    }

    #[test]
    fn the_last_entry_is_the_last_one_journalctl_can_read_whatever_the_header_says() {
        // Over a chain of arrays, both item sizes.
        let fx = Fixture::online(&run(0xf0, 0x105));
        assert_eq!(last_of(&fx), Some(run(0x105, 0x105)[0]));
        assert_eq!(last_of(&Fixture { compact: false, ..Fixture::online(&run(0xf0, 0x105)) }), Some(run(0x105, 0x105)[0]));
        // A header written back before the last entries: journalctl reads the counted ones.
        let fx = Fixture { n: 18, tail: 0x101, ..Fixture::online(&run(0xf0, 0x105)) };
        assert_eq!(last_of(&fx), Some(run(0x101, 0x101)[0]));
        // Items written back before their entries (as happens in set-aside files): the last readable entry, before the zeroed ones.
        let fx = Fixture { zeroed: vec![19, 20, 21], ..Fixture::online(&run(0xf0, 0x105)) };
        assert_eq!(last_of(&fx), Some(run(0x102, 0x102)[0]));
        // A header whose tail fields lag its count: the entry, not the header, decides.
        let fx = Fixture { tail: 0xf0, tail_rt: 0, ..Fixture::online(&run(0xf0, 0x105)) };
        assert_eq!(last_of(&fx), Some(run(0x105, 0x105)[0]));
        // Counted none: holds none.
        assert_eq!(last_of(&Fixture { n: 0, ..Fixture::online(&run(1, 3)) }), Some((0, 0)));
        // Not provable: a count beyond the chain, a broken chain, nothing readable.
        assert_eq!(last_of(&Fixture { n: 70, ..Fixture::online(&run(1, 3)) }), None);
        assert_eq!(last_of(&Fixture { arrays: vec![], ..Fixture::online(&run(1, 3)) }), None);
        assert_eq!(last_of(&Fixture { zeroed: vec![0, 1, 2], ..Fixture::online(&run(1, 3)) }), None);
    }

    #[test]
    fn set_aside_files_are_left_out_only_when_their_last_readable_entry_is_before_the_start() {
        let (_dir, sel, jd) = journal_dir();
        let active = jd.join("system.journal");
        std::fs::write(&active, Fixture::online(&run(0x200, 0x210)).bytes()).unwrap();
        let put = |name: &str, fx: Fixture| {
            let p = jd.join(name);
            std::fs::write(&p, fx.bytes()).unwrap();
            p
        };
        let kept = |start| select(&sel, start).unwrap().files;
        // CUR is at 0x100. Wholly before it, online and offline: left out.
        put("system@0000000000000001-0000000000000001.journal~", Fixture::online(&run(0x10, 0x30)));
        put("system@0000000000000002-0000000000000002.journal~", Fixture { state: 0, ..Fixture::online(&run(0x40, 0x60)) });
        // Empty: left out.
        put("system@0000000000000003-0000000000000003.journal~", Fixture { n: 0, tail: 0x60, ..Fixture::online(&[]) });
        // Its header tail above the cursor, its readable entries below: left out.
        put(
            "system@0000000000000004-0000000000000004.journal~",
            Fixture { tail: 0x120, zeroed: vec![32, 33, 34], ..Fixture::online(&run(0xe0, 0x102)) },
        );
        assert_eq!(kept(Start::Cursor(CUR)), std::slice::from_ref(&active));
        // A stale header (tail below the cursor) over entries after it: kept, and the window
        // offered starts from what the entries show.
        let stale = put(
            "system@0000000000000005-0000000000000005.journal~",
            Fixture { tail: 0xf8, tail_rt: 0, ..Fixture::online(&run(0xf0, 0x108)) },
        );
        let got = select(&sel, Start::Cursor(CUR)).unwrap();
        assert_eq!(got.files, [active.clone(), stale.clone()]);
        assert_eq!(got.window.as_ref().map(|w| (w.files.clone(), w.last)), Some((vec![stale.clone()], 0x108)));
        // The same file at a time: judged by its last readable entry's time too.
        let since = i64::try_from(run(0x108, 0x108)[0].1 / 1_000_000).unwrap() + 86_400;
        assert_eq!(kept(Start::Since(since)), [active.clone(), stale.clone()]);
        assert_eq!(kept(Start::Since(since + 1)), std::slice::from_ref(&active));
        std::fs::remove_file(&stale).unwrap();
        // Nothing provable: kept, with no window; from now, never needed.
        let broken = put("system@0000000000000006-0000000000000006.journal~", Fixture { arrays: vec![], ..Fixture::online(&run(0x10, 0x30)) });
        let got = select(&sel, Start::Cursor(CUR)).unwrap();
        assert_eq!((got.files, got.window), (vec![active.clone(), broken], None));
        assert_eq!(kept(Start::Now), std::slice::from_ref(&active));
        // An archive keeps being judged by its header, as before.
        std::fs::remove_file(jd.join("system@0000000000000006-0000000000000006.journal~")).unwrap();
        let arch = put(
            "system@111111110102030405060708090a0b0c-00000000000000f0-0000000000000001.journal",
            Fixture { state: 2, tail: 0x100, arrays: vec![], ..Fixture::online(&run(0xf0, 0x100)) },
        );
        assert_eq!(kept(Start::Cursor(CUR)), [active, arch]);
    }

    #[test]
    fn held_host_shape_twelve_set_aside_files_before_a_week_old_cursor_are_left_out() {
        // A long-running host: 58 archives of one sequence-number id, 12 set-aside
        // `system@<time>-<random>.journal~` files of the same id (11 online, the last
        // offline), and the active file; a durable cursor inside a recent archive.
        let (_dir, sel, jd) = journal_dir();
        let id = "111111110102030405060708090a0b0c";
        let mut next = 1u64;
        for i in 0..12u64 {
            let fx = Fixture { state: u8::from(i < 11), zeroed: vec![9], ..Fixture::online(&run(next, next + 9)) };
            std::fs::write(jd.join(format!("system@{:016x}-{:016x}.journal~", 0x6000000000000 + i, i)), fx.bytes()).unwrap();
            next += 100;
        }
        // Archives up to 0xf0, one across the cursor (0x100), one after; then the active file.
        let mut names = Vec::new();
        for (from, to) in [(0x800, 0x8ff), (0x900, 0x9ff), (0xa00, 0xaff)] {
            let name = jd.join(format!("system@{id}-{from:016x}-{from:016x}.journal"));
            std::fs::write(&name, Fixture { state: 2, ..Fixture::online(&run(from, to)) }.bytes()).unwrap();
            names.push(name);
        }
        let active = jd.join("system.journal");
        std::fs::write(&active, Fixture::online(&run(0xb00, 0xb10)).bytes()).unwrap();
        let cur = "s=111111110102030405060708090a0b0c;i=980;b=22222222222222222222222222222222;m=1;t=1;x=1";
        let got = select(&sel, Start::Cursor(cur)).unwrap();
        assert_eq!(got.candidates, 16);
        assert_eq!(got.files, [active, names[1].clone(), names[2].clone()]);
        assert_eq!(got.window.map(|w| (w.files, w.last)), Some((vec![names[1].clone()], 0x9ff)));
    }

    #[test]
    fn names_outside_the_expected_characters_are_not_guessed_at() {
        assert!(name_ok("system@11111111111111111111111111111111-0000000000000001-0006000000000001.journal"));
        assert!(name_ok("user-1000@0006000000000002-3333333333333333.journal~"));
        assert!(!name_ok("a b.journal"));
        assert!(!name_ok("a\n.journal"));
        assert!(!name_ok(".hidden.journal"));
    }
}
