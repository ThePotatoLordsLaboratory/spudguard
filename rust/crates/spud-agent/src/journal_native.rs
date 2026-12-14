//! The native journal reader (opt-in): systemd journal files read
//! in-process, without journalctl.
//!
//! **Why.** journalctl costs about 8 MB of program and maps the journal pages it
//! reads; on a host with 58 archives of about 48 MB each it reached 17 to
//! 21 MB, and sensor plus helper 33.4 MB, above the 32,000,000-byte budget, in
//! spite of file selection, windows and restart bounds ([`crate::journal_helper`]).
//! This reader keeps no helper process and maps nothing: it reads with `pread`
//! through a 128 KiB page cache of bytes that can no longer change
//! ([`crate::journal_format`]), and decodes compressed fields only as far as the
//! output it needs ([`crate::journal_decompress`]).
//!
//! **What it delivers.** Exactly what the journalctl helper delivers: each entry
//! becomes the field map journalctl's JSON output would give for the same
//! `--output-fields` ([`crate::journal_helper::output_fields`]: a `null` for a
//! payload of 4,096 bytes or more, a string for printable UTF-8, an array of byte
//! values otherwise, an array for a field given more than once, `_BOOT_ID` from
//! the entry header), and goes through the helper's own parser
//! ([`crate::journal_helper::parse_doc`]). Cursors are journald's
//! (`s=;i=;b=;m=;t=;x=`, lowercase hex), so a durable cursor written by either
//! reader resumes in the other.
//!
//! **Order and positions.** Files are merged as sd-journal merges them: each file
//! keeps a candidate entry beyond the current location, and the next entry is the
//! least candidate by journald's comparison (sequence number within one
//! sequence-number id, else monotonic time within one boot, else realtime, else
//! the contents hash); an entry equal to the location found in another file (the
//! same entry twice) is skipped. A file is positioned as journald positions it:
//! by bisection on sequence number when it has the location's sequence-number id,
//! else on monotonic time within the location's boot (through that boot's
//! `_BOOT_ID=` data object), else on realtime. Starts are journalctl's: a cursor
//! start seeks the cursor, takes the first entry and, when it is the cursor's
//! own, the next (`--cursor-file`); the continuity probe is the same seek
//! (`--cursor`); a time start seeks the realtime (`--since`); a start from now is
//! after the newest entry of any file (`--lines=0`); a retained start is the head.
//!
//! **Following.** Headers of files journald may still write are read again on
//! every call, and the directories are listed again every
//! [`crate::journal_files::FileSelection::rescan_ms`]. A rotated file is the same
//! inode under an `@` name, so its unread tail is still read; a new active file
//! (after rotation, or a new user's) is positioned at the current location, so
//! nothing is read twice and no restart is needed. A file removed while it still
//! held unread entries is read to its end through the open descriptor (journalctl
//! drops it at once: here those entries are delivered rather than lost).
//!
//! **What falls back.** Anything this reader does not implement (an incompatible
//! flag it does not know, an entry of more than 4,096 fields, a directory layout
//! the file selection does not understand) is [`Fault::Unsupported`]: the source
//! switches to the journalctl helper ([`JournalAuto`], `journal_native_fallback`)
//! from the durable cursor, with its continuity probe; nothing is lost.
//! Unreadable objects are skipped as journalctl skips them, and an archived file
//! whose header or entry-array chain cannot be read is left out from then on
//! (`journal_native_files_broken`), as journalctl drops it. A live file that looks
//! damaged is re-checked with a back-off instead ([`LIVE_RETRIES`]). An entry is
//! bounded while it is read ([`Journal::fields`]).
//!
//! **Known differences from journalctl.** journalctl positions a file by its own
//! bisection, whose result for a file whose entries are not in time order (a
//! clock stepped back) depends on its probe points; this reader's bisection takes
//! the first entry of a monotone run it finds, which equals journalctl's whenever
//! the file is in order. An archive removed while being read is finished here.

use crate::{
    clock::Clock,
    error::{AgentError, reject},
    journal::{JournalGap, NativeBatch, NativeItem, NativeJournalReader, NativeRead, Resume, ResumeMode},
    journal_files::{FileSelection, candidate_paths},
    journal_decompress::Inflate,
    journal_format::{
        BootSeek, Fault, FieldRead, JFile, JSON_THRESHOLD, Meta, NameCache, Pager, R, STATE_ARCHIVED, hex, printable,
    },
    journal_helper::{
        Bucket, HelperConfig, JournalHelper, JournalScope, MAX_BATCH_EVENTS, MAX_JOURNAL_LINE, ParseOptions, cursor_ok,
        initial_start, output_fields, parse_doc, resume_after_loss,
    },
};
use spud_proto::{Map, Value};
use std::{cmp::Ordering, os::unix::fs::MetadataExt, sync::Arc};

/// Most values of one field name kept for one entry; an entry with more is
/// treated as an over-long line ([`Journal::fields`]). journalctl prints a
/// repeated field as an array, which the helper's parser never reads as text.
pub const MAX_FIELD_VALUES: usize = 64;
/// Most wanted fields kept for one entry (journald accepts about 1,024 fields
/// from one client entry); an entry with more is treated as an over-long line.
pub const MAX_KEPT_FIELDS: usize = 1024;
/// Most value bytes of one entry turned into arrays of byte values (the shape
/// journalctl prints for a value that is not printable text): one value of the
/// largest size journalctl prints. Each such byte costs a whole JSON value in
/// memory; an entry with more is treated as an over-long line.
pub const MAX_BINARY_BYTES: usize = JSON_THRESHOLD;
/// Re-checks of a live file (a name without `@`) that looked damaged before it is
/// reported set aside. A file journald is writing can look damaged for
/// a moment; it is re-opened after 1, 2, 4, 8, 16 and 32 s, and then every
/// [`RETRY_MAX_MS`] while it is reported as set aside.
pub const LIVE_RETRIES: u32 = 6;
const RETRY_FIRST_MS: i64 = 1000;
/// The longest wait between re-checks of a live file.
pub const RETRY_MAX_MS: i64 = 300_000;

/// Most journal files the native reader keeps open (one descriptor each). The
/// service's descriptor limit is 1,024 and the sensor needs descriptors for its
/// state, spool, uplink and tailed files too, so a host with more journal files is
/// read by journalctl instead (`journal_native_too_many_files`).
pub const MAX_NATIVE_FILES: usize = 256;

/// The fields every record carries from the entry header.
const HEADER_FIELDS: [&str; 6] =
    ["__CURSOR", "__REALTIME_TIMESTAMP", "__MONOTONIC_TIMESTAMP", "_BOOT_ID", "__SEQNUM", "__SEQNUM_ID"];

/// The fields of a journal location (sd-journal's `Location`): any may be unset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fields {
    pub seqnum: Option<([u8; 16], u64)>,
    pub boot_monotonic: Option<([u8; 16], u64)>,
    pub realtime: Option<u64>,
    pub xor: Option<u64>,
}

impl Fields {
    fn of(m: &Meta, seqnum_id: [u8; 16]) -> Self {
        Self {
            seqnum: Some((seqnum_id, m.seqnum)),
            boot_monotonic: Some((m.boot, m.monotonic)),
            realtime: Some(m.realtime),
            xor: Some(m.xor),
        }
    }
}

fn id_from_hex(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// The fields of a journald cursor, as `sd_journal_seek_cursor` reads them:
/// `k=v` words separated by `;`, unknown keys ignored, and at least one of a
/// sequence number with its id, a monotonic time with its boot, or a realtime.
pub fn parse_cursor(c: &str) -> Option<Fields> {
    let (mut sid, mut seq, mut boot, mut mono, mut f) = (None, None, None, None, Fields::default());
    for word in c.split(';') {
        let (k, v) = word.split_once('=')?;
        if k.len() != 1 {
            return None;
        }
        let hex64 = |v: &str| if v.is_empty() || v.len() > 16 { None } else { u64::from_str_radix(v, 16).ok() };
        match k {
            "s" => sid = Some(id_from_hex(v)?),
            "i" => seq = Some(hex64(v)?),
            "b" => boot = Some(id_from_hex(v)?),
            "m" => mono = Some(hex64(v)?),
            "t" => f.realtime = Some(hex64(v)?),
            "x" => f.xor = Some(hex64(v)?),
            _ => {}
        }
    }
    f.seqnum = sid.zip(seq);
    f.boot_monotonic = boot.zip(mono);
    (f.seqnum.is_some() || f.boot_monotonic.is_some() || f.realtime.is_some()).then_some(f)
}

/// journald's cursor of an entry of a file with sequence-number id `id`.
pub fn cursor_of(m: &Meta, id: &[u8; 16]) -> String {
    format!(
        "s={};i={:x};b={};m={:x};t={:x};x={:x}",
        hex(id),
        m.seqnum,
        hex(&m.boot),
        m.monotonic,
        m.realtime,
        m.xor
    )
}

/// journald's order of two files' current entries (`journal_file_compare_locations`).
fn compare_entries(a: &Meta, a_id: &[u8; 16], b: &Meta, b_id: &[u8; 16]) -> Ordering {
    if a_id == b_id {
        let r = a.seqnum.cmp(&b.seqnum);
        if r != Ordering::Equal {
            return r;
        }
    }
    if a.boot == b.boot {
        let r = a.monotonic.cmp(&b.monotonic);
        if r != Ordering::Equal {
            return r;
        }
    }
    a.realtime.cmp(&b.realtime).then(a.xor.cmp(&b.xor))
}

/// A file's entry against the location (sd-journal's `compare_with_location`).
/// The same entry in another file than the location's compares equal.
fn compare_with(m: &Meta, id: &[u8; 16], l: &Fields, other_file: bool) -> Ordering {
    if other_file
        && l.seqnum == Some((*id, m.seqnum))
        && l.boot_monotonic.is_some_and(|(b, _)| b == m.boot)
        && l.realtime == Some(m.realtime)
        && l.xor == Some(m.xor)
    {
        return Ordering::Equal;
    }
    if let Some((sid, s)) = l.seqnum
        && sid == *id
    {
        let r = m.seqnum.cmp(&s);
        if r != Ordering::Equal {
            return r;
        }
    }
    if let Some((b, mono)) = l.boot_monotonic
        && b == m.boot
    {
        let r = m.monotonic.cmp(&mono);
        if r != Ordering::Equal {
            return r;
        }
    }
    if let Some(rt) = l.realtime {
        let r = m.realtime.cmp(&rt);
        if r != Ordering::Equal {
            return r;
        }
    }
    l.xor.map_or(Ordering::Equal, |x| m.xor.cmp(&x))
}

/// The location of the merged journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Loc {
    Head,
    Tail,
    /// A seek not yet resolved to an entry: every file's first candidate is taken as positioned.
    Seek(Fields),
    /// The entry last taken, and the serial of its file.
    Discrete(Fields, u64),
}

struct Track {
    f: JFile,
    /// Its name has no `@`: journald may still write it.
    active: bool,
    listed: bool,
    positioned: bool,
    /// `pos` is the location itself (taken); the next call moves past it.
    consumed: bool,
    pos: u64,
    cur: Option<Meta>,
    /// Reached the end with this many entries; looked at again once it has more.
    eof_n: Option<u64>,
    broken: bool,
    /// Failed re-checks in a row of a live file that looked damaged.
    attempts: u32,
    /// When the live file is re-opened; until then it is not read.
    retry_at: Option<i64>,
    /// The live file failed [`LIVE_RETRIES`] re-checks: reported as set aside.
    aside: bool,
}

impl Track {
    fn reset(&mut self) {
        self.positioned = false;
        self.consumed = false;
        self.cur = None;
        self.eof_n = None;
    }
}

struct SkippedFile {
    dev: u64,
    ino: u64,
    tried: (u64, i64, i64),
    path: std::path::PathBuf,
    active: bool,
}

impl SkippedFile {
    /// Same unreadable file across rescans: identical `(dev, ino)` at the same path, or a live
    /// file (`active == true`) rotated by `journald` into an archived name (`active == false`).
    /// An archived file removed and followed by another file at a different path can reuse
    /// `(dev, ino)` on ext4/tmpfs because no open descriptor pins the inode; that is a new file.
    fn same_entry(&self, dev: u64, ino: u64, path: &std::path::Path, active: bool) -> bool {
        (self.dev, self.ino) == (dev, ino) && (self.path == path || (self.active && !active))
    }
}

/// Every journal file of the selection, merged.
pub struct Journal {
    sel: FileSelection,
    system_only: bool,
    tracks: Vec<Track>,
    loc: Loc,
    pg: Pager,
    z: Inflate,
    names: NameCache,
    next_serial: u64,
    /// The first listing is done: files opened later are new (a rotation, a new user).
    listed_once: bool,
    /// Files left out as unreadable (device, inode, path, live flag, and size/ctime when
    /// tried): counted once per file, tried again when the size or change time moves
    /// (a file journald was still creating, a permission fixed), forgotten once no
    /// longer listed.
    skipped: Vec<SkippedFile>,
    items: Vec<u64>,
    raw: Vec<u8>,
    val: Vec<u8>,
    /// Accounting increments since last taken.
    pub counters: Vec<(&'static str, u64)>,
    /// The caller's clock, for the re-checks of live files ([`Self::set_now`]).
    now_ms: i64,
}

fn bump(c: &mut Vec<(&'static str, u64)>, name: &'static str) {
    match c.iter_mut().find(|(n, _)| *n == name) {
        Some((_, v)) => *v += 1,
        None => c.push((name, 1)),
    }
}

/// A read of file `t` failed as damage. An archived file is left out from then on
/// (`journal_native_files_broken`). A live file may only have changed under the
/// reader: it is re-opened later, with a growing wait
/// (`journal_native_files_retried`), and after [`LIVE_RETRIES`] failures in a row
/// it is reported as set aside (`journal_native_files_broken` and
/// `journal_native_live_set_aside`, once) while the re-checks go on.
fn damaged(t: &mut Track, c: &mut Vec<(&'static str, u64)>, now: i64) {
    if !t.active {
        t.broken = true;
        bump(c, "journal_native_files_broken");
        return;
    }
    t.attempts = t.attempts.saturating_add(1);
    let wait = RETRY_FIRST_MS.saturating_mul(1i64 << t.attempts.saturating_sub(1).min(20)).min(RETRY_MAX_MS);
    t.retry_at = Some(now.saturating_add(wait));
    bump(c, "journal_native_files_retried");
    if t.attempts > LIVE_RETRIES && !t.aside {
        t.aside = true;
        bump(c, "journal_native_files_broken");
        bump(c, "journal_native_live_set_aside");
    }
}

impl Journal {
    pub fn new(sel: FileSelection, system_only: bool) -> Self {
        Self {
            sel,
            system_only,
            tracks: Vec::new(),
            loc: Loc::Head,
            pg: Pager::default(),
            z: Inflate::default(),
            names: NameCache::default(),
            next_serial: 1,
            listed_once: false,
            skipped: Vec::new(),
            items: Vec::new(),
            raw: Vec::new(),
            val: Vec::new(),
            counters: Vec::new(),
            now_ms: 0,
        }
    }

    /// The time (milliseconds) the re-checks of live files are timed by.
    pub fn set_now(&mut self, now_ms: i64) {
        self.now_ms = now_ms;
    }

    /// Files that can still be read: neither left out nor waiting for a re-check.
    pub fn readable_files(&self) -> usize {
        self.tracks.iter().filter(|t| !t.broken && t.retry_at.is_none()).count()
    }

    /// A live file of the selection is set aside after failing its re-checks.
    pub fn live_set_aside(&self) -> bool {
        self.tracks.iter().any(|t| t.active && t.listed && t.aside)
    }

    /// Files currently left out as unreadable.
    pub fn skipped_files(&self) -> usize {
        self.skipped.len()
    }

    /// Open files (`path` order), for tests and tools.
    pub fn files(&self) -> Vec<std::path::PathBuf> {
        self.tracks.iter().map(|t| t.f.path.clone()).collect()
    }

    /// List the journal files again: open new ones, follow renamed ones (same
    /// inode), and let go of files no longer listed once they are read to the end.
    pub fn rescan(&mut self) -> R<()> {
        let found = candidate_paths(&self.sel).ok_or(Fault::Unsupported("journal_native_layout"))?;
        for t in &mut self.tracks {
            t.listed = false;
        }
        let mut listed = Vec::new();
        for (path, active) in found {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if self.system_only && !(name == "system.journal" || name.starts_with("system@")) {
                continue;
            }
            let Ok(meta) = std::fs::metadata(&path) else { continue };
            if !meta.is_file() {
                continue;
            }
            let key = (meta.dev(), meta.ino());
            listed.push((key.0, key.1, path.clone()));
            if let Some(t) = self.tracks.iter_mut().find(|t| (t.f.dev, t.f.ino) == key) {
                t.listed = true;
                t.active = active;
                t.f.path = path;
                continue;
            }
            if self.tracks.len() >= MAX_NATIVE_FILES {
                return Err(Fault::Unsupported("journal_native_too_many_files"));
            }
            let tried = (meta.len(), meta.ctime(), meta.ctime_nsec());
            let seen = self.skipped.iter().position(|s| s.same_entry(key.0, key.1, &path, active));
            if let Some(s) = seen.and_then(|k| self.skipped.get_mut(k))
                && s.tried == tried
            {
                s.path = path;
                s.active = active;
                continue;
            }
            let serial = self.next_serial;
            self.next_serial += 1;
            match JFile::open(&path, serial) {
                Ok(f) => {
                    self.skipped.retain(|s| (s.dev, s.ino) != key);
                    self.tracks.push(Track {
                        f,
                        active,
                        listed: true,
                        positioned: false,
                        consumed: false,
                        pos: 0,
                        cur: None,
                        eof_n: None,
                        broken: false,
                        attempts: 0,
                        retry_at: None,
                        aside: false,
                    });
                    if self.listed_once {
                        bump(&mut self.counters, "journal_native_files_opened");
                    }
                }
                Err(Fault::Unsupported(why)) => return Err(Fault::Unsupported(why)),
                // journalctl leaves out a file it cannot open or read.
                Err(_) => match seen.and_then(|k| self.skipped.get_mut(k)) {
                    Some(s) => {
                        s.tried = tried;
                        s.path = path;
                        s.active = active;
                    }
                    None => {
                        self.skipped.push(SkippedFile { dev: key.0, ino: key.1, tried, path, active });
                        bump(&mut self.counters, "journal_native_files_skipped");
                    }
                },
            }
        }
        listed.sort_unstable_by(|a, b| (a.0, a.1, a.2.as_path()).cmp(&(b.0, b.1, b.2.as_path())));
        self.skipped.retain(|s| {
            listed.binary_search_by(|(d, i, p)| (*d, *i, p.as_path()).cmp(&(s.dev, s.ino, s.path.as_path()))).is_ok()
        });
        // A file gone from the directories is kept while it may hold unread entries.
        self.tracks.retain(|t| t.listed || (!t.broken && t.eof_n != Some(t.f.head.n_entries)));
        self.tracks.sort_by(|a, b| a.f.path.cmp(&b.f.path));
        self.listed_once = true;
        Ok(())
    }

    /// Read again the headers of files journald may still write, and re-open the
    /// live files whose re-check is due.
    pub fn refresh(&mut self) -> R<()> {
        let now = self.now_ms;
        let Self { tracks, counters, next_serial, .. } = self;
        for t in tracks.iter_mut() {
            if t.broken {
                continue;
            }
            if let Some(at) = t.retry_at {
                if now < at {
                    continue;
                }
                // Re-open: fresh caches (a new serial), and positioned again from the location.
                let serial = *next_serial;
                *next_serial += 1;
                match JFile::open(&t.f.path, serial) {
                    Ok(f) if (f.dev, f.ino) == (t.f.dev, t.f.ino) && f.head.file_id == t.f.head.file_id => {
                        t.f = f;
                        t.reset();
                        t.retry_at = None;
                    }
                    Err(Fault::Unsupported(w)) => return Err(Fault::Unsupported(w)),
                    _ => damaged(t, counters, now),
                }
                continue;
            }
            if t.f.head.state == STATE_ARCHIVED && !t.active {
                continue;
            }
            match t.f.refresh() {
                Ok(_) => {}
                Err(Fault::Unsupported(w)) => return Err(Fault::Unsupported(w)),
                Err(_) => damaged(t, counters, now),
            }
        }
        Ok(())
    }

    pub fn seek(&mut self, loc: Loc) {
        self.loc = loc;
        for t in &mut self.tracks {
            t.reset();
        }
    }

    /// After the newest entry of any file (journalctl `--lines=0`).
    pub fn seek_tail(&mut self) -> R<()> {
        self.seek(Loc::Tail);
        let mut best: Option<(Meta, [u8; 16], u64)> = None;
        let now = self.now_ms;
        let Self { tracks, pg, counters, .. } = self;
        for t in tracks.iter_mut().filter(|t| !t.broken && t.retry_at.is_none()) {
            match t.f.last_readable(pg) {
                Ok(Some((_, m))) => {
                    let id = t.f.head.seqnum_id;
                    if best.is_none_or(|(b, bid, _)| compare_entries(&m, &id, &b, &bid) == Ordering::Greater) {
                        best = Some((m, id, t.f.serial));
                    }
                }
                Ok(None) => {}
                Err(Fault::Unsupported(w)) => return Err(Fault::Unsupported(w)),
                Err(_) => damaged(t, counters, now),
            }
        }
        if let Some((m, id, serial)) = best {
            self.loc = Loc::Discrete(Fields::of(&m, id), serial);
        }
        Ok(())
    }

    /// The file holding the next entry after the location, without taking it.
    pub fn peek(&mut self) -> R<Option<usize>> {
        let now = self.now_ms;
        let Self { tracks, pg, z, loc, counters, .. } = self;
        let mut best: Option<(usize, Meta, [u8; 16])> = None;
        for (i, t) in tracks.iter_mut().enumerate() {
            if t.broken || t.retry_at.is_some() {
                continue;
            }
            match next_beyond(t, pg, z, loc) {
                Ok(None) => {
                    (t.attempts, t.aside) = (0, false);
                }
                Ok(Some(m)) => {
                    (t.attempts, t.aside) = (0, false);
                    let id = t.f.head.seqnum_id;
                    if best.is_none_or(|(_, b, bid)| compare_entries(&m, &id, &b, &bid) == Ordering::Less) {
                        best = Some((i, m, id));
                    }
                }
                Err(Fault::Unsupported(w)) => return Err(Fault::Unsupported(w)),
                Err(_) => damaged(t, counters, now),
            }
        }
        Ok(best.map(|(i, _, _)| i))
    }

    /// Take the entry [`Self::peek`] found in file `i`: it becomes the location.
    pub fn consume(&mut self, i: usize) {
        if let Some(t) = self.tracks.get_mut(i)
            && let Some(m) = t.cur
        {
            self.loc = Loc::Discrete(Fields::of(&m, t.f.head.seqnum_id), t.f.serial);
            t.consumed = true;
        }
    }

    /// The cursor of file `i`'s current entry.
    pub fn cursor(&self, i: usize) -> Option<String> {
        let t = self.tracks.get(i)?;
        Some(cursor_of(t.cur.as_ref()?, &t.f.head.seqnum_id))
    }

    /// The field map of file `i`'s current entry as journalctl's JSON prints it for
    /// `--output-fields=<wanted>` (every field when `wanted` is `None`), into `doc`;
    /// returns the record's approximate JSON length.
    ///
    /// The work is bounded while the entry is read, not after: each value's JSON length is counted before the value is built,
    /// and the read stops as soon as the running length passes
    /// [`MAX_JOURNAL_LINE`], a field name has more than [`MAX_FIELD_VALUES`] values,
    /// more than [`MAX_KEPT_FIELDS`] fields are kept, or more than
    /// [`MAX_BINARY_BYTES`] bytes would become arrays of byte values. A length above
    /// [`MAX_JOURNAL_LINE`] is returned then, and `doc` holds the six header
    /// fields only: the caller treats the entry as an over-long line.
    pub fn fields(&mut self, i: usize, wanted: Option<&[&str]>, doc: &mut Map) -> R<usize> {
        doc.clear();
        let Self { tracks, pg, z, names, items, raw, val, counters, .. } = self;
        let t = tracks.get_mut(i).ok_or(Fault::Corrupt)?;
        let m = t.cur.ok_or(Fault::Corrupt)?;
        let id = t.f.head.seqnum_id;
        let mut len = 2usize;
        for (k, v) in [
            ("__CURSOR", cursor_of(&m, &id)),
            ("__REALTIME_TIMESTAMP", m.realtime.to_string()),
            ("__MONOTONIC_TIMESTAMP", m.monotonic.to_string()),
            ("_BOOT_ID", hex(&m.boot)),
            ("__SEQNUM", m.seqnum.to_string()),
            ("__SEQNUM_ID", hex(&id)),
        ] {
            len += k.len() + v.len() + 6;
            doc.insert(k.into(), Value::String(v));
        }
        match t.f.items(pg, &m, items, raw) {
            Ok(()) => {}
            Err(Fault::Corrupt) => {
                bump(counters, "journal_native_bad_entries");
                return Ok(len);
            }
            Err(e) => return Err(e),
        }
        let want = |n: &[u8]| match wanted {
            Some(w) => w.iter().any(|x| x.as_bytes() == n),
            None => !n.is_empty() && n != b"_BOOT_ID",
        };
        let over = MAX_JOURNAL_LINE + 1;
        let (mut kept, mut binary) = (0usize, 0usize);
        // Fields in item order; a field given more than once becomes an array of its values.
        let mut acc: Vec<(String, Vec<Value>)> = Vec::new();
        for &off in items.iter() {
            match t.f.field(pg, z, names, off, &want, val)? {
                FieldRead::Bad => bump(counters, "journal_native_bad_fields"),
                FieldRead::Unwanted => {}
                FieldRead::Wanted { name_len, too_large } => {
                    let Some(name) = val.get(..name_len).and_then(|n| std::str::from_utf8(n).ok()) else { continue };
                    // journalctl prints the boot id of the entry header, never the data field.
                    if name == "_BOOT_ID" {
                        continue;
                    }
                    kept += 1;
                    let slot = acc.iter().position(|(n, _)| n == name);
                    if kept > MAX_KEPT_FIELDS
                        || slot.and_then(|k| acc.get(k)).is_some_and(|(_, vs)| vs.len() >= MAX_FIELD_VALUES)
                    {
                        doc.retain(|k, _| HEADER_FIELDS.contains(&k.as_str()));
                        return Ok(over);
                    }
                    let v = val.get(name_len + 1..).unwrap_or(&[]);
                    // The value's JSON length, counted before anything is built from it.
                    let text = !too_large && printable(v);
                    let cost = if too_large {
                        4
                    } else if text {
                        v.len() + 2 + v.iter().filter(|b| matches!(b, b'"' | b'\\') || **b < 0x20).count() * 5
                    } else {
                        binary = binary.saturating_add(v.len());
                        v.len().saturating_mul(4) + 2
                    };
                    len = len.saturating_add(cost).saturating_add(name.len() + 4);
                    if len > MAX_JOURNAL_LINE || binary > MAX_BINARY_BYTES {
                        doc.retain(|k, _| HEADER_FIELDS.contains(&k.as_str()));
                        return Ok(len.max(over));
                    }
                    let value = if too_large {
                        Value::Null
                    } else if text {
                        Value::String(String::from_utf8_lossy(v).into_owned())
                    } else {
                        Value::Array(v.iter().map(|b| Value::from(u64::from(*b))).collect())
                    };
                    match slot.and_then(|k| acc.get_mut(k)) {
                        Some((_, vs)) => vs.push(value),
                        None => acc.push((name.to_owned(), vec![value])),
                    }
                }
            }
        }
        for (name, mut vs) in acc {
            let v = if vs.len() == 1 { vs.pop().unwrap_or_default() } else { Value::Array(vs) };
            doc.insert(name, v);
        }
        Ok(len)
    }

    /// File `i` could not be read: left out, or re-checked later if it is live.
    fn break_file(&mut self, i: usize) {
        if let Some(t) = self.tracks.get_mut(i) {
            damaged(t, &mut self.counters, self.now_ms);
        }
    }
}

/// Where file `t` is first positioned for the location `loc` (sd-journal's
/// `find_location_with_matches` without matches, going forward).
fn find(t: &mut Track, pg: &mut Pager, z: &mut Inflate, loc: &Loc) -> R<Option<(u64, Meta)>> {
    match loc {
        Loc::Head => t.f.next_readable(pg, 0),
        // journald takes the last entry of each file for a forward step from the tail.
        Loc::Tail => t.f.last_readable(pg),
        Loc::Seek(l) | Loc::Discrete(l, _) => {
            if let Some((id, s)) = l.seqnum
                && id == t.f.head.seqnum_id
            {
                return t.f.bisect(pg, |m| m.seqnum >= s);
            }
            if let Some((boot, mono)) = l.boot_monotonic {
                match t.f.boot_seek(pg, z, boot, mono)? {
                    BootSeek::NoBoot => {}
                    BootSeek::NoneAfter => return Ok(None),
                    BootSeek::At(i, m) => return Ok(Some((i, m))),
                }
            }
            if let Some(rt) = l.realtime {
                return t.f.bisect(pg, |m| m.realtime >= rt);
            }
            t.f.next_readable(pg, 0)
        }
    }
}

/// File `t`'s first entry beyond the location (sd-journal's `next_beyond_location`).
fn next_beyond(t: &mut Track, pg: &mut Pager, z: &mut Inflate, loc: &Loc) -> R<Option<Meta>> {
    let n = t.f.head.n_entries;
    if t.eof_n == Some(n) {
        return Ok(None);
    }
    t.eof_n = None;
    if !t.positioned {
        match find(t, pg, z, loc)? {
            None => {
                t.eof_n = Some(n);
                return Ok(None);
            }
            Some((i, m)) => {
                (t.positioned, t.consumed, t.pos, t.cur) = (true, false, i, Some(m));
            }
        }
    } else if t.consumed {
        match t.f.next_readable(pg, t.pos.saturating_add(1))? {
            None => {
                t.eof_n = Some(n);
                return Ok(None);
            }
            Some((i, m)) => {
                (t.consumed, t.pos, t.cur) = (false, i, Some(m));
            }
        }
    }
    loop {
        let Some(m) = t.cur else { return Ok(None) };
        let found = match loc {
            Loc::Discrete(l, serial) => compare_with(&m, &t.f.head.seqnum_id, l, t.f.serial != *serial) == Ordering::Greater,
            _ => true,
        };
        if found {
            return Ok(Some(m));
        }
        match t.f.next_readable(pg, t.pos.saturating_add(1))? {
            None => {
                t.eof_n = Some(n);
                return Ok(None);
            }
            Some((i, m)) => {
                (t.pos, t.cur) = (i, Some(m));
            }
        }
    }
}

// --------------------------------------------------------------- the reader

/// The native [`NativeJournalReader`], with the journalctl helper's batch,
/// cursor, gap and resume semantics (see [`crate::journal_helper`]).
pub struct JournalNative {
    cfg: HelperConfig,
    clock: Arc<dyn Clock>,
    opts: ParseOptions,
    wanted: Vec<&'static str>,
    j: Journal,
    streaming: bool,
    unacked: Vec<NativeItem>,
    last_delivered: Option<String>,
    prev_committed: Option<String>,
    boundary_after: Option<Option<String>>,
    boundary_from: Option<Resume>,
    started: Option<Resume>,
    bucket: Bucket,
    failures: u32,
    next_start_ms: i64,
    next_rescan_ms: i64,
    carry: Vec<(&'static str, u64)>,
    doc: Map,
    /// Why the last call failed as unsupported (the source falls back).
    pub unsupported: Option<&'static str>,
}

impl JournalNative {
    pub fn new(cfg: HelperConfig, id: &str, clock: Arc<dyn Clock>) -> Result<Self, AgentError> {
        cfg.validate()?;
        spud_proto::types::text::label(id, 48)?;
        let now = clock.now_ms();
        let sel = cfg.files.clone().unwrap_or_else(FileSelection::production);
        let system_only = cfg.scope == JournalScope::System;
        Ok(Self {
            opts: ParseOptions::of(&cfg),
            wanted: output_fields(&cfg),
            bucket: Bucket { milli: u64::from(cfg.live_burst) * 1000, last_ms: now },
            cfg,
            clock,
            j: Journal::new(sel, system_only),
            streaming: false,
            unacked: Vec::new(),
            last_delivered: None,
            prev_committed: None,
            boundary_after: None,
            boundary_from: None,
            started: None,
            failures: 0,
            next_start_ms: 0,
            next_rescan_ms: 0,
            carry: Vec::new(),
            doc: Map::new(),
            unsupported: None,
        })
    }

    /// Records held beyond the files (the one unacknowledged batch): what bound tests check.
    pub fn buffered(&self) -> (usize, usize) {
        let bytes = self.unacked.iter().map(|i| match i {
            NativeItem::Event(b) | NativeItem::Skip(b) => b.len(),
        });
        (self.unacked.len(), bytes.sum())
    }

    fn stream_start(&self, resume_cursor: bool) -> Resume {
        if resume_cursor {
            Resume { mode: ResumeMode::Cursor, since_s: None }
        } else if self.boundary_after.is_some() {
            self.boundary_from.unwrap_or_else(|| initial_start(&self.cfg))
        } else {
            initial_start(&self.cfg)
        }
    }

    fn fault(&mut self, f: Fault, now: i64) -> AgentError {
        match f {
            Fault::Unsupported(why) => {
                self.unsupported = Some(why);
                reject("journal_native_unsupported")
            }
            Fault::NoFiles => {
                self.failures = self.failures.saturating_add(1);
                let shift = self.failures.saturating_sub(1).min(16);
                let wait = self.cfg.min_backoff_ms.saturating_mul(1i64 << shift).min(self.cfg.max_backoff_ms);
                self.next_start_ms = now.saturating_add(wait);
                self.next_rescan_ms = 0;
                self.streaming = false;
                reject("journal_native_no_files")
            }
            _ => {
                self.failures = self.failures.saturating_add(1);
                let shift = self.failures.saturating_sub(1).min(16);
                let wait = self.cfg.min_backoff_ms.saturating_mul(1i64 << shift).min(self.cfg.max_backoff_ms);
                self.next_start_ms = now.saturating_add(wait);
                self.streaming = false;
                reject("journal_native_unavailable")
            }
        }
    }

    fn rescan_due(&mut self, now: i64) -> R<()> {
        self.j.set_now(now);
        if now >= self.next_rescan_ms {
            self.j.rescan()?;
            self.next_rescan_ms = now.saturating_add(self.cfg.files.as_ref().map_or(1000, |f| f.rescan_ms));
        }
        self.j.refresh()?;
        // Nothing to read from: no file listed, or every one left out. A live
        // file waiting for its re-check still counts as there.
        if self.j.tracks.iter().all(|t| t.broken) {
            return Err(Fault::NoFiles);
        }
        Ok(())
    }

    /// Start a stream from `after` unless one runs. `Ok(Some(gap))`: the cursor was lost.
    fn ensure(&mut self, after: Option<&str>, now: i64) -> R<Option<JournalGap>> {
        if let Some(b) = &self.boundary_after
            && b.as_deref() != after
        {
            self.boundary_after = None;
            self.boundary_from = None;
        }
        if self.streaming || now < self.next_start_ms {
            return Ok(None);
        }
        let resume = if self.boundary_after.is_some() { None } else { after };
        let lost = |s: &mut Self, g: JournalGap| {
            s.boundary_after = Some(after.map(str::to_owned));
            s.boundary_from = Some(resume_after_loss(&s.cfg, after, now));
            s.last_delivered = None;
            Ok(Some(g))
        };
        if let Some(c) = resume
            && !cursor_ok(c)
        {
            return lost(self, JournalGap::MissingCursor);
        }
        self.next_rescan_ms = 0;
        self.rescan_due(now)?;
        if let Some(c) = resume {
            // The continuity probe: the first entry at the cursor must be the cursor's own.
            let Some(fields) = parse_cursor(c) else { return lost(self, JournalGap::MissingCursor) };
            self.j.seek(Loc::Seek(fields));
            match self.j.peek()? {
                Some(i) if self.j.cursor(i).as_deref() == Some(c) => self.j.consume(i),
                Some(_) => return lost(self, JournalGap::Vacuum),
                None => return lost(self, JournalGap::MissingCursor),
            }
        } else {
            match self.stream_start(false) {
                Resume {
                    mode: ResumeMode::SinceLastDelivered | ResumeMode::MaxLookback | ResumeMode::SinceRecycle,
                    since_s: Some(s),
                } => {
                    let us = u64::try_from(s).unwrap_or(0).saturating_mul(1_000_000);
                    self.j.seek(Loc::Seek(Fields { realtime: Some(us), ..Fields::default() }));
                }
                Resume { mode: ResumeMode::Now, .. } => self.j.seek_tail()?,
                _ => self.j.seek(Loc::Head),
            }
        }
        self.streaming = true;
        self.started = Some(self.stream_start(resume.is_some()));
        self.last_delivered = resume.map(str::to_owned);
        bump(&mut self.carry, "journal_native_starts");
        Ok(None)
    }
}

impl NativeJournalReader for JournalNative {
    fn read(&mut self, after: Option<&str>, max_bytes: usize) -> Result<NativeRead, AgentError> {
        single(self.read_batch(after, max_bytes, 1)?)
    }

    fn read_batch(&mut self, after: Option<&str>, max_bytes: usize, max_records: usize) -> Result<NativeBatch, AgentError> {
        let now = self.clock.now_ms();
        self.unsupported = None;
        let mut out = NativeBatch::default();
        if self.streaming || !self.unacked.is_empty() {
            if after == self.last_delivered.as_deref() {
                self.unacked.clear();
                self.prev_committed = after.map(str::to_owned);
            } else if after == self.prev_committed.as_deref() && !self.unacked.is_empty() {
                out.items = self.unacked.clone();
                out.counters.append(&mut self.carry);
                out.counters.push(("journal_batch_redelivered", 1));
                return Ok(out);
            } else {
                self.streaming = false;
                self.unacked.clear();
                self.last_delivered = None;
                self.prev_committed = None;
                bump(&mut self.carry, "journal_native_resyncs");
            }
        }
        let started = self.ensure(after, now);
        out.counters.append(&mut self.carry);
        out.counters.append(&mut self.j.counters);
        match started {
            Ok(Some(gap)) => {
                out.gap = Some(gap);
                out.resume = self.boundary_from;
                return Ok(out);
            }
            Ok(None) => {}
            Err(f) => return Err(self.fault(f, now)),
        }
        out.resume = self.started.take();
        if !self.streaming {
            return Ok(out);
        }
        if let Err(f) = self.rescan_due(now) {
            return Err(self.fault(f, now));
        }
        let max_events = max_records.clamp(1, MAX_BATCH_EVENTS);
        let max_b = max_bytes.min(self.cfg.max_bytes);
        let now_us = now.saturating_mul(1000);
        let live_us = self.cfg.live_window_ms.saturating_mul(1000);
        let (mut events, mut scanned, mut bytes) = (0usize, 0usize, 0usize);
        let (mut filtered, mut unverified, mut deferred, mut masked) = (0u64, 0u64, 0u64, 0u64);
        loop {
            if events >= max_events || scanned >= self.cfg.max_scan_records {
                break;
            }
            let i = match self.j.peek() {
                Ok(Some(i)) => i,
                Ok(None) => break,
                Err(f) => return Err(self.fault(f, now)),
            };
            let raw_len = match self.j.fields(i, Some(&self.wanted), &mut self.doc) {
                Ok(n) => n,
                Err(Fault::Unsupported(w)) => return Err(self.fault(Fault::Unsupported(w), now)),
                Err(_) => {
                    self.j.break_file(i);
                    continue;
                }
            };
            if raw_len > MAX_JOURNAL_LINE {
                // journalctl's line would exceed the helper's line bound: the same loss. The
                // entry's header goes out as a skip, so the durable cursor moves past it and a
                // restart does not meet it again (the helper cannot do this: it never sees the
                // cursor of a line it discards).
                self.j.consume(i);
                out.counters.push(("journal_oversize_lines", 1));
                out.gap = Some(JournalGap::Truncated);
                self.doc.retain(|k, _| HEADER_FIELDS.contains(&k.as_str()));
                if let Some(p) = parse_doc(&self.doc, 0, &self.opts)
                    && !p.keep
                {
                    self.last_delivered = Some(p.cursor);
                    out.items.push(NativeItem::Skip(p.bytes));
                }
                break;
            }
            let Some(p) = parse_doc(&self.doc, raw_len, &self.opts) else {
                self.j.consume(i);
                out.counters.push(("journal_malformed_lines", 1));
                out.gap = Some(JournalGap::Truncated);
                break;
            };
            if bytes > 0 && bytes.saturating_add(p.raw_len) > max_b {
                break;
            }
            let live = now_us.saturating_sub(p.realtime_us) <= live_us;
            if p.keep && live && !self.bucket.take(now, self.cfg.live_records_per_sec, self.cfg.live_burst) {
                deferred += 1;
                break;
            }
            self.j.consume(i);
            bytes = bytes.saturating_add(p.raw_len);
            scanned += 1;
            self.last_delivered = Some(p.cursor);
            if p.keep {
                events += 1;
                unverified += u64::from(p.unverified);
                masked += u64::from(p.masked);
                out.items.push(NativeItem::Event(p.bytes));
            } else {
                filtered += 1;
                out.items.push(NativeItem::Skip(p.bytes));
            }
        }
        out.counters.append(&mut self.j.counters);
        if !out.items.is_empty() {
            self.prev_committed = after.map(str::to_owned);
            self.unacked = out.items.clone();
            self.failures = 0;
        }
        for (name, n) in [
            ("journal_filtered", filtered),
            ("journal_identity_unverified", unverified),
            ("journal_rate_deferred", deferred),
            ("journal_text_masked", masked),
        ] {
            if n > 0 {
                out.counters.push((name, n));
            }
        }
        if self.j.live_set_aside() {
            out.fault = Some("journal_native_live_set_aside");
        }
        Ok(out)
    }
}

fn single(mut batch: NativeBatch) -> Result<NativeRead, AgentError> {
    if let Some(g) = batch.gap.take() {
        return Ok(NativeRead::Discontinuity(g));
    }
    Ok(match batch.items.into_iter().next() {
        Some(NativeItem::Event(b)) => NativeRead::Record(b),
        _ => NativeRead::Idle,
    })
}

/// The configured journal source with the native reader selected: the native
/// reader, and the journalctl helper from the durable cursor once the native
/// reader meets something it does not support (`journal_native_fallback`, and
/// the reason as its own counter). The helper is kept for the life of the process.
pub struct JournalAuto {
    native: Option<JournalNative>,
    helper: Option<JournalHelper>,
    cfg: HelperConfig,
    id: String,
    clock: Arc<dyn Clock>,
    pending: Vec<(&'static str, u64)>,
}

impl JournalAuto {
    pub fn new(cfg: HelperConfig, id: &str, clock: Arc<dyn Clock>) -> Result<Self, AgentError> {
        let native = JournalNative::new(cfg.clone(), id, Arc::clone(&clock))?;
        Ok(Self { native: Some(native), helper: None, cfg, id: id.to_owned(), clock, pending: Vec::new() })
    }
    /// Which reader serves now: `native` or `journalctl`.
    pub fn reader(&self) -> &'static str {
        if self.native.is_some() { "native" } else { "journalctl" }
    }
}

impl NativeJournalReader for JournalAuto {
    fn last_words(&mut self) -> Option<String> {
        self.helper.as_mut().and_then(NativeJournalReader::last_words)
    }
    fn helper_pid(&self) -> Option<u32> {
        self.helper.as_ref().and_then(NativeJournalReader::helper_pid)
    }
    fn read(&mut self, after: Option<&str>, max_bytes: usize) -> Result<NativeRead, AgentError> {
        single(self.read_batch(after, max_bytes, 1)?)
    }
    fn read_batch(&mut self, after: Option<&str>, max_bytes: usize, max_records: usize) -> Result<NativeBatch, AgentError> {
        if let Some(n) = self.native.as_mut() {
            match n.read_batch(after, max_bytes, max_records) {
                Err(_) if n.unsupported.is_some() => {
                    let why = n.unsupported.take().unwrap_or("journal_native_unsupported");
                    self.native = None;
                    self.pending.push(("journal_native_fallback", 1));
                    self.pending.push((why, 1));
                    self.helper = Some(JournalHelper::new(self.cfg.clone(), &self.id, Arc::clone(&self.clock))?);
                }
                r => return r,
            }
        }
        let h = self.helper.as_mut().ok_or_else(|| reject("journal_native_unavailable"))?;
        let mut b = h.read_batch(after, max_bytes, max_records)?;
        b.counters.append(&mut self.pending);
        Ok(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const C: &str = "s=11111111111111111111111111111111;i=1234;b=22222222222222222222222222222222;m=1000000000;t=6000000000000;x=aaaaaaaaaaaaaaaa";

    #[test]
    fn cursors_round_trip_in_journald_form() {
        let f = parse_cursor(C).unwrap();
        let (sid, seq) = f.seqnum.unwrap();
        let (boot, mono) = f.boot_monotonic.unwrap();
        let m = Meta { off: 0, size: 0, seqnum: seq, realtime: f.realtime.unwrap(), monotonic: mono, boot, xor: f.xor.unwrap() };
        assert_eq!(cursor_of(&m, &sid), C);
        // Partial cursors seek by what they have; nothing usable, or a bad value, is refused.
        assert!(parse_cursor("t=5").is_some_and(|f| f.realtime == Some(5) && f.seqnum.is_none()));
        assert!(parse_cursor("s=11111111111111111111111111111111").is_none());
        assert!(parse_cursor("i=zz;t=1").is_none());
        assert!(parse_cursor("t=1;q=whatever").is_some());
        assert!(parse_cursor("").is_none());
        assert!(parse_cursor("t").is_none());
    }

    #[test]
    fn order_is_journalds() {
        let id_a = [1u8; 16];
        let id_b = [2u8; 16];
        let e = |seq, boot: u8, mono, rt| Meta { off: 0, size: 0, seqnum: seq, realtime: rt, monotonic: mono, boot: [boot; 16], xor: 0 };
        // Same sequence-number id: the sequence number decides, whatever the clocks say.
        assert_eq!(compare_entries(&e(5, 1, 9, 9), &id_a, &e(6, 1, 1, 1), &id_a), Ordering::Less);
        // Another id, same boot: monotonic time.
        assert_eq!(compare_entries(&e(5, 1, 9, 1), &id_a, &e(1, 1, 10, 0), &id_b), Ordering::Less);
        // Another id and boot: realtime.
        assert_eq!(compare_entries(&e(5, 1, 9, 1), &id_a, &e(1, 2, 0, 2), &id_b), Ordering::Less);
        // The same entry found in a second file is not beyond the location.
        let l = Fields::of(&e(5, 1, 9, 9), id_a);
        assert_eq!(compare_with(&e(5, 1, 9, 9), &id_a, &l, true), Ordering::Equal);
        assert_eq!(compare_with(&e(6, 1, 9, 9), &id_a, &l, true), Ordering::Greater);
    }

    #[test]
    fn skipped_entry_distinguishes_reused_inode_archived_files() {
        let live = SkippedFile {
            dev: 2049,
            ino: 55555,
            tried: (20, 100, 0),
            path: std::path::PathBuf::from("/var/log/journal/x/user-1000.journal"),
            active: true,
        };
        // Same growing live file is the same skipped entry.
        assert!(live.same_entry(2049, 55555, std::path::Path::new("/var/log/journal/x/user-1000.journal"), true));
        // Live file rotated by journald into an archived name keeps the same entry.
        assert!(live.same_entry(
            2049,
            55555,
            std::path::Path::new("/var/log/journal/x/user-1000@5eed-0001.journal"),
            false
        ));

        let archived = SkippedFile {
            dev: 2049,
            ino: 55555,
            tried: (25, 100, 0),
            path: std::path::PathBuf::from("/var/log/journal/x/user-1000@5eed-0000.journal"),
            active: false,
        };
        // Same archived file stays deduplicated.
        assert!(archived.same_entry(
            2049,
            55555,
            std::path::Path::new("/var/log/journal/x/user-1000@5eed-0000.journal"),
            false
        ));
        // A different archived file that reused the freed inode is a distinct skipped file.
        assert!(!archived.same_entry(
            2049,
            55555,
            std::path::Path::new("/var/log/journal/x/user-1000@5eed-0001.journal"),
            false
        ));
        // A new live file that reused an archived file's freed inode is also distinct.
        assert!(!archived.same_entry(
            2049,
            55555,
            std::path::Path::new("/var/log/journal/x/user-1000.journal"),
            true
        ));
    }
}
