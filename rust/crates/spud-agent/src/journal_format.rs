//! The systemd journal file format, read with `pread` (native reader).
//!
//! Implemented from systemd's public "Journal File Format" description and
//! checked against files journald and `systemd-journal-remote` wrote; no systemd
//! code is used or copied. Nothing is mapped: every read is a `pread` into a
//! small buffer, and the only cache is a fixed set of [`PAGE`]-byte pages
//! ([`Pager`]) holding bytes that can no longer change.
//!
//! A file is a header, then 8-byte-aligned objects, each with a 16-byte object
//! header (type, flags, size). The reader uses four kinds:
//! - **entry arrays**, a chain starting at the header's `entry_array_offset`,
//!   whose items are the offsets of the file's entries in order. Only the first
//!   `n_entries` items count. Items are 64-bit, or 32-bit in compact files.
//! - **entries**: sequence number, realtime, monotonic time, boot id, a hash of
//!   the contents (`xor_hash`), and items naming their data objects (offset and
//!   hash; the offset alone, 32-bit, in compact files).
//! - **data** objects, one per distinct `NAME=value` payload, compressed
//!   (xz, lz4, zstd: [`crate::journal_decompress`]) above journald's threshold.
//! - the **data hash table**, used only to find the `_BOOT_ID=` object of a
//!   boot (a seek by monotonic time, as journald seeks a cursor of another
//!   sequence-number id). Its hash is Jenkins' lookup3, or SipHash-2-4 keyed by
//!   the file id in files with the keyed-hash flag.
//!
//! What a check refuses mirrors what journalctl refuses: an object of the wrong
//! type, outside the arena, misaligned, or of an impossible size is unreadable,
//! and an array item pointing at one is skipped, as journalctl skips it.

use crate::journal_decompress::{self, Inflate, Src};
use std::{
    fs::File,
    os::unix::fs::{FileExt, MetadataExt},
    path::{Path, PathBuf},
};

/// Header bytes read (the systemd 254+ header).
pub const HEADER_READ: usize = 272;
/// The smallest header journalctl accepts.
const HEADER_SIZE_MIN: u64 = 208;
const SIGNATURE: &[u8; 8] = b"LPKSHHRH";
pub const INCOMPAT_XZ: u32 = 1;
pub const INCOMPAT_LZ4: u32 = 1 << 1;
pub const INCOMPAT_KEYED_HASH: u32 = 1 << 2;
pub const INCOMPAT_ZSTD: u32 = 1 << 3;
pub const INCOMPAT_COMPACT: u32 = 1 << 4;
/// Every incompatible flag this reader implements. A file with any other is
/// refused as [`Fault::Unsupported`], and the journalctl helper reads instead.
pub const KNOWN_INCOMPAT: u32 = 0x1f;
pub const STATE_ONLINE: u8 = 1;
pub const STATE_ARCHIVED: u8 = 2;
const OBJECT_DATA: u8 = 1;
const OBJECT_ENTRY: u8 = 3;
const OBJECT_ENTRY_ARRAY: u8 = 6;
const OBJ_XZ: u8 = 1;
const OBJ_LZ4: u8 = 1 << 1;
const OBJ_ZSTD: u8 = 1 << 2;
const OBJECT_HEADER: u64 = 16;
const ENTRY_ITEMS_AT: u64 = 64;
const ARRAY_ITEMS_AT: u64 = 24;
/// Most items of one entry read (journald writes at most 1,024 fields). An entry
/// with more is [`Fault::Unsupported`].
pub const MAX_ENTRY_ITEMS: usize = 4096;
/// Most entry arrays in one chain (journald grows each array, so a few dozen).
const MAX_ARRAYS: usize = 4096;
/// Most data objects walked on one hash chain.
const MAX_CHAIN: usize = 100_000;
/// journalctl's JSON output prints a field whose `NAME=value` payload is this
/// long or longer as `null` (without `--all`).
pub const JSON_THRESHOLD: usize = 4096;
/// Longest field name journald writes.
pub const FIELD_NAME_MAX: usize = 64;
/// Realtime and monotonic values journalctl accepts are below 2^55.
const VALID_US: u64 = 1 << 55;
/// Cache page size and count (128 KiB in all).
pub const PAGE: usize = 4096;
const PAGES: usize = 32;
/// Entry-array items read at a time.
const CHUNK_ITEMS: usize = 64;
/// Compressed data objects remembered as not wanted (direct-mapped).
const NAME_CACHE: usize = 512;

/// Why a read did not give what was asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Not readable as journald writes it: skipped, as journalctl skips it.
    Corrupt,
    /// The file could not be read.
    Io,
    /// A format feature this reader does not implement: the journalctl helper reads instead.
    Unsupported(&'static str),
    /// No journal file of the selection can be read: the source fails
    /// with this code and is tried again, rather than reporting `ok` with nothing read.
    NoFiles,
}
pub type R<T> = Result<T, Fault>;

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}
fn id128(b: &[u8], at: usize) -> Option<[u8; 16]> {
    b.get(at..at + 16)?.try_into().ok()
}
fn valid64(x: u64) -> bool {
    x & 7 == 0
}

/// The header fields the reader uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    pub state: u8,
    pub incompatible: u32,
    pub file_id: [u8; 16],
    pub seqnum_id: [u8; 16],
    pub header_size: u64,
    pub arena_size: u64,
    pub data_hash_table_offset: u64,
    pub data_hash_table_size: u64,
    pub tail_object_offset: u64,
    pub n_entries: u64,
    pub entry_array_offset: u64,
}

impl Head {
    pub fn compact(&self) -> bool {
        self.incompatible & INCOMPAT_COMPACT != 0
    }
    fn end(&self) -> u64 {
        self.header_size.saturating_add(self.arena_size)
    }
}

/// Parse a header read from the start of a file of `len` bytes, refusing what
/// journalctl refuses (as [`Fault::Corrupt`]) and what this reader does not know.
pub fn parse_head(b: &[u8], len: u64) -> R<Head> {
    if b.get(..8) != Some(&SIGNATURE[..]) || b.len() < HEADER_SIZE_MIN as usize {
        return Err(Fault::Corrupt);
    }
    let c = |o: Option<u64>| o.ok_or(Fault::Corrupt);
    let incompatible = le32(b, 12).ok_or(Fault::Corrupt)?;
    if incompatible & !KNOWN_INCOMPAT != 0 {
        return Err(Fault::Unsupported("journal_native_incompatible_flag"));
    }
    let state = *b.get(16).ok_or(Fault::Corrupt)?;
    let header_size = c(le64(b, 88))?;
    let arena_size = c(le64(b, 96))?;
    let h = Head {
        state,
        incompatible,
        file_id: id128(b, 24).ok_or(Fault::Corrupt)?,
        seqnum_id: id128(b, 72).ok_or(Fault::Corrupt)?,
        header_size,
        arena_size,
        data_hash_table_offset: c(le64(b, 104))?,
        data_hash_table_size: c(le64(b, 112))?,
        tail_object_offset: c(le64(b, 136))?,
        n_entries: c(le64(b, 152))?,
        entry_array_offset: c(le64(b, 176))?,
    };
    let field_hash_table_offset = c(le64(b, 120))?;
    // Every entry is an entry object of at least one item plus its entry-array item: a
    // count the arena cannot hold is damage, and would make the reader step
    // through indexes that hold nothing.
    let per_entry = if incompatible & INCOMPAT_COMPACT != 0 { ENTRY_ITEMS_AT + 4 + 4 } else { ENTRY_ITEMS_AT + 16 + 8 };
    if state > STATE_ARCHIVED
        || h.n_entries > arena_size / per_entry
        || header_size < HEADER_SIZE_MIN
        || header_size.checked_add(arena_size).is_none_or(|e| e > len)
        || h.tail_object_offset > h.end()
        || ![h.data_hash_table_offset, field_hash_table_offset, h.tail_object_offset, h.entry_array_offset]
            .into_iter()
            .all(valid64)
    {
        return Err(Fault::Corrupt);
    }
    Ok(h)
}

/// The position fields of an entry (its header).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Meta {
    pub off: u64,
    pub size: u64,
    pub seqnum: u64,
    pub realtime: u64,
    pub monotonic: u64,
    pub boot: [u8; 16],
    pub xor: u64,
}

/// One array of the entry-array chain: where it is, the index of its first item, its capacity.
#[derive(Clone, Copy, Debug)]
struct Arr {
    off: u64,
    first: u64,
    cap: u64,
}

/// What one data object of an entry gave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldRead {
    /// Unreadable: journalctl skips such an item.
    Bad,
    /// A field that was not asked for, or a payload with no `=`.
    Unwanted,
    /// A wanted field: the payload (`NAME=value`) is in the buffer, `name_len`
    /// bytes of name; `too_large` when the payload reaches [`JSON_THRESHOLD`]
    /// (only its prefix is in the buffer).
    Wanted { name_len: usize, too_large: bool },
}

/// One open journal file.
pub struct JFile {
    pub path: PathBuf,
    file: File,
    pub dev: u64,
    pub ino: u64,
    /// Never reused within one reader: the key of this file's cached pages.
    pub serial: u64,
    pub head: Head,
    pub len: u64,
    dir: Vec<Arr>,
    /// The next array of the chain not yet in `dir` (0: none seen yet).
    dir_next: u64,
    chunk_first: u64,
    chunk: Vec<u64>,
}

impl JFile {
    /// Open and check a journal file. `Err(Io)` for a file that cannot be opened.
    pub fn open(path: &Path, serial: u64) -> R<Self> {
        // Out of descriptors is not this file's fault: the source falls back to journalctl
        // (its own process) rather than leave a file out.
        let file = File::open(path).map_err(|e| match e.raw_os_error() {
            Some(23 | 24) => Fault::Unsupported("journal_native_too_many_files"),
            _ => Fault::Io,
        })?;
        let meta = file.metadata().map_err(|_| Fault::Io)?;
        if !meta.is_file() {
            return Err(Fault::Io);
        }
        let (head, len) = read_head(&file)?;
        Ok(Self {
            path: path.to_owned(),
            file,
            dev: meta.dev(),
            ino: meta.ino(),
            serial,
            dir_next: head.entry_array_offset,
            head,
            len,
            dir: Vec::new(),
            chunk_first: 0,
            chunk: Vec::new(),
        })
    }

    /// Read the header again (a file journald may still write). `Ok(true)` when
    /// the number of entries changed.
    pub fn refresh(&mut self) -> R<bool> {
        let (head, len) = read_head(&self.file)?;
        if head.seqnum_id != self.head.seqnum_id || head.file_id != self.head.file_id || head.n_entries < self.head.n_entries
        {
            return Err(Fault::Corrupt);
        }
        if self.dir.is_empty() && self.dir_next == 0 {
            self.dir_next = head.entry_array_offset;
        }
        let changed = head.n_entries != self.head.n_entries;
        self.head = head;
        self.len = len;
        Ok(changed)
    }

    /// Bytes of one entry-array item.
    fn item_size(&self) -> u64 {
        if self.head.compact() { 4 } else { 8 }
    }
    /// Bytes of one item of an entry.
    fn entry_item_size(&self) -> u64 {
        if self.head.compact() { 4 } else { 16 }
    }

    /// Bytes from here on may still be written: never cached.
    fn stable_end(&self) -> u64 {
        if self.head.state == STATE_ARCHIVED { self.head.end() } else { self.head.tail_object_offset.min(self.head.end()) }
    }

    fn read_exact(&self, buf: &mut [u8], at: u64) -> R<()> {
        if at.checked_add(buf.len() as u64).is_none_or(|e| e > self.head.end()) {
            return Err(Fault::Corrupt);
        }
        read_exact_at(&self.file, buf, at)
    }

    /// Is an object of at least `min` bytes allowed to start at `at`?
    fn place_ok(&self, at: u64, min: u64) -> bool {
        valid64(at) && at >= self.head.header_size && at.checked_add(min).is_some_and(|e| e <= self.head.end())
    }

    /// The array holding item `idx`, extending the chain as far as needed.
    fn array_for(&mut self, idx: u64) -> R<Option<Arr>> {
        loop {
            if let Some(a) = self.dir.last()
                && idx < a.first.saturating_add(a.cap)
            {
                let k = self.dir.partition_point(|x| x.first <= idx);
                return Ok(k.checked_sub(1).and_then(|k| self.dir.get(k)).copied());
            }
            if self.dir_next == 0 {
                // The last array's link may have been written since it was read.
                let Some(last) = self.dir.last().copied() else { return Ok(None) };
                let mut b = [0u8; 8];
                self.read_exact(&mut b, last.off.checked_add(OBJECT_HEADER).ok_or(Fault::Corrupt)?)?;
                let next = u64::from_le_bytes(b);
                if next == 0 {
                    return Ok(None);
                }
                if !valid64(next) || next <= last.off {
                    return Err(Fault::Corrupt);
                }
                self.dir_next = next;
            }
            if self.dir.len() >= MAX_ARRAYS {
                return Err(Fault::Corrupt);
            }
            let at = self.dir_next;
            let isz = self.item_size();
            if !self.place_ok(at, ARRAY_ITEMS_AT + isz) {
                return Err(Fault::Corrupt);
            }
            let mut b = [0u8; ARRAY_ITEMS_AT as usize];
            self.read_exact(&mut b, at)?;
            let size = le64(&b, 8).ok_or(Fault::Corrupt)?;
            let next = le64(&b, 16).ok_or(Fault::Corrupt)?;
            if b.first() != Some(&OBJECT_ENTRY_ARRAY)
                || size < ARRAY_ITEMS_AT + isz
                || !(size - ARRAY_ITEMS_AT).is_multiple_of(isz)
                || at.checked_add(size).is_none_or(|e| e > self.head.end())
                || !valid64(next)
                || (next != 0 && next <= at)
            {
                return Err(Fault::Corrupt);
            }
            let first = match self.dir.last() {
                Some(a) => a.first.checked_add(a.cap).ok_or(Fault::Corrupt)?,
                None => 0,
            };
            self.dir.push(Arr { off: at, first, cap: (size - ARRAY_ITEMS_AT) / isz });
            self.dir_next = next;
        }
    }

    /// The offset in item `idx` of the entry array chain (`idx < n_entries`); 0 when there is none.
    pub fn item_at(&mut self, idx: u64) -> R<u64> {
        if idx >= self.head.n_entries {
            return Ok(0);
        }
        if let Some(v) = idx.checked_sub(self.chunk_first).and_then(|k| self.chunk.get(k as usize)) {
            return Ok(*v);
        }
        let Some(a) = self.array_for(idx)? else { return Ok(0) };
        let k = idx.checked_sub(a.first).ok_or(Fault::Corrupt)?;
        let n = a.cap.saturating_sub(k).min(self.head.n_entries - idx).min(CHUNK_ITEMS as u64);
        let isz = self.item_size();
        let mut raw = [0u8; CHUNK_ITEMS * 8];
        let raw = raw.get_mut(..(n * isz) as usize).ok_or(Fault::Corrupt)?;
        let at = k.checked_mul(isz).and_then(|o| o.checked_add(a.off)).and_then(|o| o.checked_add(ARRAY_ITEMS_AT));
        self.read_exact(raw, at.ok_or(Fault::Corrupt)?)?;
        self.chunk.clear();
        self.chunk.extend(raw.chunks_exact(isz as usize).map(|c| {
            let mut b = [0u8; 8];
            if let Some(d) = b.get_mut(..c.len()) {
                d.copy_from_slice(c);
            }
            u64::from_le_bytes(b)
        }));
        self.chunk_first = idx;
        Ok(self.chunk.first().copied().unwrap_or(0))
    }

    /// The entry at `at`, or `None` when it is not a readable entry.
    pub fn meta(&self, pg: &mut Pager, at: u64) -> R<Option<Meta>> {
        let isz = self.entry_item_size();
        if at == 0 || !self.place_ok(at, ENTRY_ITEMS_AT + isz) {
            return Ok(None);
        }
        let mut b = [0u8; ENTRY_ITEMS_AT as usize];
        match pg.read(self, at, &mut b) {
            Ok(()) => {}
            Err(Fault::Corrupt) => return Ok(None),
            Err(e) => return Err(e),
        }
        let size = le64(&b, 8).unwrap_or(0);
        let m = Meta {
            off: at,
            size,
            seqnum: le64(&b, 16).unwrap_or(0),
            realtime: le64(&b, 24).unwrap_or(0),
            monotonic: le64(&b, 32).unwrap_or(u64::MAX),
            boot: id128(&b, 40).unwrap_or([0; 16]),
            xor: le64(&b, 56).unwrap_or(0),
        };
        let ok = b.first() == Some(&OBJECT_ENTRY)
            && size >= ENTRY_ITEMS_AT + isz
            && (size - ENTRY_ITEMS_AT).is_multiple_of(isz)
            && at.checked_add(size).is_some_and(|e| e <= self.head.end())
            && m.seqnum > 0
            && m.realtime > 0
            && m.realtime < VALID_US
            && m.monotonic < VALID_US
            && m.boot != [0; 16];
        Ok(ok.then_some(m))
    }

    /// The readable entry at index `idx`, if there is one.
    pub fn entry(&mut self, pg: &mut Pager, idx: u64) -> R<Option<Meta>> {
        let at = self.item_at(idx)?;
        self.meta(pg, at)
    }

    /// Indexes the entry-array chain really holds (extending it to its end): an
    /// index at or beyond this is past the file's last entry, whatever the header's
    /// count says (journalctl stops there too).
    pub fn chain_len(&mut self) -> R<u64> {
        self.array_for(u64::MAX)?;
        Ok(self.dir.last().map_or(0, |a| a.first.saturating_add(a.cap)))
    }

    /// The first readable entry at or after index `from`. Stops at the end of the
    /// entry-array chain: a header count beyond it is not stepped through.
    pub fn next_readable(&mut self, pg: &mut Pager, from: u64) -> R<Option<(u64, Meta)>> {
        let mut i = from;
        while i < self.head.n_entries {
            if let Some(m) = self.entry(pg, i)? {
                return Ok(Some((i, m)));
            }
            if self.array_for(i)?.is_none() {
                return Ok(None);
            }
            i += 1;
        }
        Ok(None)
    }

    /// The last readable entry (within the entry-array chain).
    pub fn last_readable(&mut self, pg: &mut Pager) -> R<Option<(u64, Meta)>> {
        let mut i = self.head.n_entries.min(self.chain_len()?);
        while i > 0 {
            i -= 1;
            if let Some(m) = self.entry(pg, i)? {
                return Ok(Some((i, m)));
            }
        }
        Ok(None)
    }

    /// The entry a forward seek lands on, found as journald's own bisection
    /// (`generic_array_bisect`) finds it: along the entry-array chain, the first
    /// array whose last counted item satisfies `ge`, and in it, by bisection, the
    /// first item that does. On a file in order that is the first entry for which
    /// `ge` holds; on one whose clock stepped back it is the entry journalctl
    /// lands on. An unreadable item cuts the search short there, as in journald.
    pub fn bisect(&mut self, pg: &mut Pager, ge: impl Fn(&Meta) -> bool) -> R<Option<(u64, Meta)>> {
        let mut n = self.head.n_entries;
        let mut base = 0u64;
        while n > 0 {
            let Some(a) = self.array_for(base)? else { return Ok(None) };
            let mut right = a.cap.min(n);
            let lastp = loop {
                if right == 0 {
                    return Ok(None);
                }
                match self.entry(pg, base.saturating_add(right - 1))? {
                    Some(m) => break m,
                    // journald: "cutting algorithm short".
                    None => {
                        n = right - 1;
                        right -= 1;
                    }
                }
            };
            if ge(&lastp) {
                let (mut left, mut right) = (0u64, right - 1);
                while left < right {
                    let i = left + (right - left) / 2;
                    match self.entry(pg, base.saturating_add(i))? {
                        Some(m) if ge(&m) => right = i,
                        Some(_) => left = i + 1,
                        None => right = i,
                    }
                }
                let at = base.saturating_add(left);
                return Ok(self.entry(pg, at)?.map(|m| (at, m)));
            }
            if a.cap >= n {
                return Ok(None);
            }
            n -= a.cap;
            base = base.checked_add(a.cap).ok_or(Fault::Corrupt)?;
        }
        Ok(None)
    }

    /// The index of the entry at offset `off` in the entry array chain.
    fn index_of(&mut self, off: u64) -> R<Option<u64>> {
        let (mut lo, mut hi) = (0u64, self.head.n_entries);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let v = self.item_at(mid)?;
            if v == off {
                return Ok(Some(mid));
            }
            if v != 0 && v < off {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        Ok(None)
    }

    /// The data-object offsets of an entry.
    pub fn items(&self, pg: &mut Pager, m: &Meta, out: &mut Vec<u64>, raw: &mut Vec<u8>) -> R<()> {
        let esz = self.entry_item_size();
        let n = m.size.checked_sub(ENTRY_ITEMS_AT).ok_or(Fault::Corrupt)? / esz;
        if n > MAX_ENTRY_ITEMS as u64 {
            return Err(Fault::Unsupported("journal_native_entry_items"));
        }
        raw.clear();
        raw.resize((n * esz) as usize, 0);
        pg.read(self, m.off.checked_add(ENTRY_ITEMS_AT).ok_or(Fault::Corrupt)?, raw)?;
        out.clear();
        // A regular item is (offset, hash), 16 bytes; a compact one a 32-bit offset.
        if self.head.compact() {
            out.extend(raw.as_chunks::<4>().0.iter().map(|c| u64::from(u32::from_le_bytes(*c))));
        } else {
            out.extend(raw.as_chunks::<16>().0.iter().map(|c| le64(c, 0).unwrap_or(0)));
        }
        Ok(())
    }

    /// The data object at `at`: its field name decides whether `want` asks for it.
    pub fn field(
        &self,
        pg: &mut Pager,
        z: &mut Inflate,
        names: &mut NameCache,
        at: u64,
        want: &dyn Fn(&[u8]) -> bool,
        buf: &mut Vec<u8>,
    ) -> R<FieldRead> {
        let pay = if self.head.compact() { 72 } else { 64 };
        if !self.place_ok(at, pay + 1) {
            return Ok(FieldRead::Bad);
        }
        let mut h = [0u8; 72];
        let h = h.get_mut(..pay as usize).ok_or(Fault::Corrupt)?;
        match pg.read(self, at, h) {
            Ok(()) => {}
            Err(Fault::Corrupt) => return Ok(FieldRead::Bad),
            Err(e) => return Err(e),
        }
        let size = le64(h, 8).unwrap_or(0);
        let flags = h.get(1).copied().unwrap_or(0xff);
        let (next_hash, next_field, entry_off, entry_arr, n_entries) =
            (le64(h, 24).unwrap_or(1), le64(h, 32).unwrap_or(1), le64(h, 40).unwrap_or(1), le64(h, 48).unwrap_or(1), le64(h, 56).unwrap_or(0));
        if h.first() != Some(&OBJECT_DATA)
            || size <= pay
            || at.checked_add(size).is_none_or(|e| e > self.head.end())
            || (flags & !(OBJ_XZ | OBJ_LZ4 | OBJ_ZSTD)) != 0
            || flags.count_ones() > 1
            || ((entry_off == 0) != (n_entries == 0))
            || ![next_hash, next_field, entry_off, entry_arr].into_iter().all(valid64)
        {
            return Ok(FieldRead::Bad);
        }
        let plen = size - pay;
        let pat = at + pay;
        if flags == 0 {
            // The name is within the first FIELD_NAME_MAX + 1 bytes, or it is not a name we ask for.
            let head_len = plen.min(FIELD_NAME_MAX as u64 + 1) as usize;
            buf.clear();
            buf.resize(head_len, 0);
            pg.read(self, pat, buf)?;
            let Some(eq) = buf.iter().position(|b| *b == b'=') else { return Ok(FieldRead::Unwanted) };
            if !buf.get(..eq).is_some_and(want) {
                return Ok(FieldRead::Unwanted);
            }
            if plen >= JSON_THRESHOLD as u64 {
                return Ok(FieldRead::Wanted { name_len: eq, too_large: true });
            }
            buf.resize(plen as usize, 0);
            pg.read(self, pat, buf)?;
            return Ok(FieldRead::Wanted { name_len: eq, too_large: false });
        }
        if names.unwanted(self.serial, at) {
            return Ok(FieldRead::Unwanted);
        }
        let mut chunk = std::mem::take(&mut z.chunk);
        let got = {
            let mut src = Src::new(&self.file, pat, plen, &mut chunk);
            if flags == OBJ_LZ4 {
                journal_decompress::lz4(&mut src, JSON_THRESHOLD, buf).map(|_| ())
            } else if flags == OBJ_XZ {
                journal_decompress::xz(&mut src, z, JSON_THRESHOLD, buf)
            } else {
                journal_decompress::zstd(src, z, JSON_THRESHOLD, buf)
            }
        };
        z.chunk = chunk;
        match got {
            Ok(()) => {}
            Err(journal_decompress::Bad::Io) => return Err(Fault::Io),
            Err(journal_decompress::Bad::Data) => return Ok(FieldRead::Bad),
        }
        let Some(eq) = buf.iter().take(FIELD_NAME_MAX + 1).position(|b| *b == b'=') else {
            names.remember(self.serial, at);
            return Ok(FieldRead::Unwanted);
        };
        if !buf.get(..eq).is_some_and(want) {
            names.remember(self.serial, at);
            return Ok(FieldRead::Unwanted);
        }
        Ok(FieldRead::Wanted { name_len: eq, too_large: buf.len() >= JSON_THRESHOLD })
    }

    /// Where a seek by monotonic time lands in this file, as journald seeks: the
    /// first entry of boot `boot` at or after `mono`, found through that boot's
    /// `_BOOT_ID=` data object and its own entry list.
    pub fn boot_seek(&mut self, pg: &mut Pager, z: &mut Inflate, boot: [u8; 16], mono: u64) -> R<BootSeek> {
        let Some((first, arrays, n)) = self.boot_data(pg, z, boot)? else { return Ok(BootSeek::NoBoot) };
        let ge = |m: &Meta| m.monotonic >= mono;
        // The first entry is kept in the data object itself.
        if let Some(m) = self.meta(pg, first)?
            && ge(&m)
        {
            return self.at_offset(pg, m.off);
        }
        let isz = self.item_size();
        let mut left = n.saturating_sub(1);
        let mut a = arrays;
        let mut walked = 0usize;
        while left > 0 && a != 0 {
            walked += 1;
            if walked > MAX_ARRAYS || !self.place_ok(a, ARRAY_ITEMS_AT + isz) {
                return Err(Fault::Corrupt);
            }
            let mut b = [0u8; ARRAY_ITEMS_AT as usize];
            self.read_exact(&mut b, a)?;
            let size = le64(&b, 8).ok_or(Fault::Corrupt)?;
            let next = le64(&b, 16).ok_or(Fault::Corrupt)?;
            // As `array_for` checks a chain array: the whole array inside the file.
            if b.first() != Some(&OBJECT_ENTRY_ARRAY)
                || size < ARRAY_ITEMS_AT + isz
                || !(size - ARRAY_ITEMS_AT).is_multiple_of(isz)
                || a.checked_add(size).is_none_or(|e| e > self.head.end())
                || !valid64(next)
                || (next != 0 && next <= a)
            {
                return Err(Fault::Corrupt);
            }
            let k = ((size - ARRAY_ITEMS_AT) / isz).min(left);
            let item = |s: &Self, i: u64| -> R<u64> {
                let mut v = [0u8; 8];
                let v = v.get_mut(..isz as usize).ok_or(Fault::Corrupt)?;
                let at = i.checked_mul(isz).and_then(|o| o.checked_add(a)).and_then(|o| o.checked_add(ARRAY_ITEMS_AT));
                s.read_exact(v, at.ok_or(Fault::Corrupt)?)?;
                let mut w = [0u8; 8];
                if let Some(d) = w.get_mut(..v.len()) {
                    d.copy_from_slice(v);
                }
                Ok(u64::from_le_bytes(w))
            };
            let last = item(self, k - 1)?;
            if self.meta(pg, last)?.is_some_and(|m| ge(&m)) {
                // Bisect inside this array.
                let (mut lo, mut hi) = (0u64, k - 1);
                while lo < hi {
                    let mid = lo + (hi - lo) / 2;
                    match self.meta(pg, item(self, mid)?)? {
                        Some(m) if ge(&m) => hi = mid,
                        _ => lo = mid + 1,
                    }
                }
                return self.at_offset(pg, item(self, lo)?);
            }
            left -= k;
            a = next;
        }
        Ok(BootSeek::NoneAfter)
    }

    fn at_offset(&mut self, pg: &mut Pager, off: u64) -> R<BootSeek> {
        let Some(idx) = self.index_of(off)? else { return Ok(BootSeek::NoneAfter) };
        Ok(match self.entry(pg, idx)? {
            Some(m) => BootSeek::At(idx, m),
            None => BootSeek::NoneAfter,
        })
    }

    /// The `_BOOT_ID=<boot>` data object: (first entry, its entry arrays, entry count).
    fn boot_data(&self, pg: &mut Pager, z: &mut Inflate, boot: [u8; 16]) -> R<Option<(u64, u64, u64)>> {
        let mut payload = b"_BOOT_ID=".to_vec();
        payload.extend_from_slice(hex(&boot).as_bytes());
        let hash = if self.head.incompatible & INCOMPAT_KEYED_HASH != 0 {
            siphash24(&payload, &self.head.file_id)
        } else {
            jenkins_hash64(&payload)
        };
        let buckets = self.head.data_hash_table_size / 16;
        if buckets == 0 || !self.place_ok(self.head.data_hash_table_offset, buckets * 16) {
            return Ok(None);
        }
        let mut b = [0u8; 8];
        // `buckets * 16` fits in the file (checked just above), so this cannot overflow.
        self.read_exact(&mut b, self.head.data_hash_table_offset + (hash % buckets) * 16)?;
        let mut p = u64::from_le_bytes(b);
        let pay = if self.head.compact() { 72 } else { 64 };
        let mut names = NameCache::default();
        let mut buf = Vec::new();
        for _ in 0..MAX_CHAIN {
            if p == 0 {
                return Ok(None);
            }
            if !self.place_ok(p, pay + 1) {
                return Err(Fault::Corrupt);
            }
            let mut h = [0u8; 64];
            self.read_exact(&mut h, p)?;
            let next = le64(&h, 24).ok_or(Fault::Corrupt)?;
            if le64(&h, 16) == Some(hash) {
                let want = |n: &[u8]| n == b"_BOOT_ID";
                if let FieldRead::Wanted { too_large: false, .. } = self.field(pg, z, &mut names, p, &want, &mut buf)?
                    && buf == payload
                {
                    let (first, arrays, n) = (le64(&h, 40).unwrap_or(0), le64(&h, 48).unwrap_or(0), le64(&h, 56).unwrap_or(0));
                    return Ok((n > 0).then_some((first, arrays, n)));
                }
            }
            if next != 0 && next <= p {
                return Err(Fault::Corrupt);
            }
            p = next;
        }
        Err(Fault::Corrupt)
    }
}

/// Where a seek by monotonic time landed in one file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootSeek {
    /// The file has no entry of that boot.
    NoBoot,
    /// It has, but none at or after the time.
    NoneAfter,
    At(u64, Meta),
}

fn read_exact_at(f: &File, buf: &mut [u8], at: u64) -> R<()> {
    let mut got = 0;
    while got < buf.len() {
        let rest = buf.get_mut(got..).ok_or(Fault::Corrupt)?;
        match f.read_at(rest, at.saturating_add(got as u64)) {
            Ok(0) => return Err(Fault::Corrupt),
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(Fault::Io),
        }
    }
    Ok(())
}

/// The header and the file's length, read in that order. journald extends a file
/// before it writes the larger arena size into the header, so a length read after
/// the header always covers the arena that header names (read the
/// other way round, a growth between the two reads looked like damage).
fn read_head(file: &File) -> R<(Head, u64)> {
    let mut b = [0u8; HEADER_READ];
    let mut got = 0;
    while got < HEADER_READ {
        let Some(rest) = b.get_mut(got..) else { break };
        match file.read_at(rest, got as u64) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(Fault::Io),
        }
    }
    let len = file.metadata().map_err(|_| Fault::Io)?.len();
    Ok((parse_head(b.get(..got).unwrap_or(&[]), len)?, len))
}

/// Lowercase hex of an id, as journald prints it.
pub fn hex(id: &[u8; 16]) -> String {
    let mut s = String::with_capacity(32);
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for b in id {
        for n in [b >> 4, b & 15] {
            s.push(char::from(DIGITS.get(usize::from(n)).copied().unwrap_or(b'0')));
        }
    }
    s
}

/// A fixed set of cached pages of bytes that can no longer change.
#[derive(Default)]
pub struct Pager {
    slots: Vec<Slot>,
    tick: u64,
}
struct Slot {
    serial: u64,
    page: u64,
    /// Bytes of the page that were stable when it was read.
    valid: usize,
    used: u64,
    data: Box<[u8; PAGE]>,
}

impl Pager {
    /// Read `out.len()` bytes at `at` of `f`, through the cache where they are stable.
    pub fn read(&mut self, f: &JFile, at: u64, out: &mut [u8]) -> R<()> {
        let end = at.checked_add(out.len() as u64).ok_or(Fault::Corrupt)?;
        if end > f.head.end() {
            return Err(Fault::Corrupt);
        }
        let stable = f.stable_end();
        if end > stable || out.len() > 2 * PAGE {
            return f.read_exact(out, at);
        }
        let mut done = 0usize;
        while done < out.len() {
            let pos = at + done as u64;
            let page = pos / PAGE as u64;
            let within = (pos % PAGE as u64) as usize;
            let need = (out.len() - done).min(PAGE - within);
            let slot = self.slot(f, page, within + need, stable)?;
            let src = slot.data.get(within..within + need).ok_or(Fault::Corrupt)?;
            out.get_mut(done..done + need).ok_or(Fault::Corrupt)?.copy_from_slice(src);
            done += need;
        }
        Ok(())
    }

    fn slot(&mut self, f: &JFile, page: u64, upto: usize, stable: u64) -> R<&Slot> {
        self.tick += 1;
        let tick = self.tick;
        if let Some(k) = self.slots.iter().position(|s| s.serial == f.serial && s.page == page && s.valid >= upto) {
            let s = self.slots.get_mut(k).ok_or(Fault::Corrupt)?;
            s.used = tick;
            return Ok(s);
        }
        let start = page * PAGE as u64;
        let valid = stable.min(f.head.end()).saturating_sub(start).min(PAGE as u64) as usize;
        let k = match self.slots.iter().position(|s| s.serial == f.serial && s.page == page) {
            Some(k) => k,
            None if self.slots.len() < PAGES => {
                self.slots.push(Slot { serial: 0, page: 0, valid: 0, used: 0, data: Box::new([0u8; PAGE]) });
                self.slots.len() - 1
            }
            None => self.slots.iter().enumerate().min_by_key(|(_, s)| s.used).map_or(0, |(k, _)| k),
        };
        let s = self.slots.get_mut(k).ok_or(Fault::Corrupt)?;
        s.serial = u64::MAX;
        f.read_exact(s.data.get_mut(..valid).ok_or(Fault::Corrupt)?, start)?;
        (s.serial, s.page, s.valid, s.used) = (f.serial, page, valid, tick);
        Ok(s)
    }
}

/// Compressed data objects already found not to be wanted (so not decoded again).
#[derive(Default)]
pub struct NameCache {
    slots: Vec<(u64, u64)>,
}
impl NameCache {
    fn index(serial: u64, at: u64) -> usize {
        ((at >> 3) ^ serial.wrapping_mul(0x9e37_79b9_7f4a_7c15)) as usize % NAME_CACHE
    }
    fn unwanted(&self, serial: u64, at: u64) -> bool {
        self.slots.get(Self::index(serial, at)) == Some(&(serial, at))
    }
    fn remember(&mut self, serial: u64, at: u64) {
        if self.slots.is_empty() {
            self.slots.resize(NAME_CACHE, (u64::MAX, 0));
        }
        if let Some(s) = self.slots.get_mut(Self::index(serial, at)) {
            *s = (serial, at);
        }
    }
}

// ---------------------------------------------------------------- hashes

/// Bob Jenkins' lookup3 `hashlittle2` (public domain), as a 64-bit value: the
/// primary result in the high half. journald's hash of a payload in files without
/// the keyed-hash flag.
pub fn jenkins_hash64(data: &[u8]) -> u64 {
    let rot = |x: u32, k: u32| x.rotate_left(k);
    let mut a: u32 = 0xdead_beef_u32.wrapping_add(data.len() as u32);
    let mut b = a;
    let mut c = a;
    let word = |k: &[u8], at: usize| -> u32 {
        let mut w = 0u32;
        for i in 0..4 {
            w |= u32::from(k.get(at + i).copied().unwrap_or(0)) << (8 * i);
        }
        w
    };
    let mut k = data;
    while k.len() > 12 {
        a = a.wrapping_add(word(k, 0));
        b = b.wrapping_add(word(k, 4));
        c = c.wrapping_add(word(k, 8));
        a = a.wrapping_sub(c);
        a ^= rot(c, 4);
        c = c.wrapping_add(b);
        b = b.wrapping_sub(a);
        b ^= rot(a, 6);
        a = a.wrapping_add(c);
        c = c.wrapping_sub(b);
        c ^= rot(b, 8);
        b = b.wrapping_add(a);
        a = a.wrapping_sub(c);
        a ^= rot(c, 16);
        c = c.wrapping_add(b);
        b = b.wrapping_sub(a);
        b ^= rot(a, 19);
        a = a.wrapping_add(c);
        c = c.wrapping_sub(b);
        c ^= rot(b, 4);
        b = b.wrapping_add(a);
        k = k.get(12..).unwrap_or(&[]);
    }
    if k.is_empty() {
        return (u64::from(c) << 32) | u64::from(b);
    }
    // The last 1–12 bytes, zero-padded (the byte-wise tail of lookup3).
    a = a.wrapping_add(word(k, 0));
    b = b.wrapping_add(word(k, 4));
    c = c.wrapping_add(word(k, 8));
    c ^= b;
    c = c.wrapping_sub(rot(b, 14));
    a ^= c;
    a = a.wrapping_sub(rot(c, 11));
    b ^= a;
    b = b.wrapping_sub(rot(a, 25));
    c ^= b;
    c = c.wrapping_sub(rot(b, 16));
    a ^= c;
    a = a.wrapping_sub(rot(c, 4));
    b ^= a;
    b = b.wrapping_sub(rot(a, 14));
    c ^= b;
    c = c.wrapping_sub(rot(b, 24));
    (u64::from(c) << 32) | u64::from(b)
}

/// SipHash-2-4 with a 128-bit key (the reference algorithm). journald's hash of
/// a payload in files with the keyed-hash flag, keyed by the file id.
pub fn siphash24(data: &[u8], key: &[u8; 16]) -> u64 {
    let k0 = le64(key, 0).unwrap_or(0);
    let k1 = le64(key, 8).unwrap_or(0);
    let mut v = [k0 ^ 0x736f_6d65_7073_6575, k1 ^ 0x646f_7261_6e64_6f6d, k0 ^ 0x6c79_6765_6e65_7261, k1 ^ 0x7465_6462_7974_6573];
    let round = |v: &mut [u64; 4]| {
        v[0] = v[0].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(13);
        v[1] ^= v[0];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(16);
        v[3] ^= v[2];
        v[0] = v[0].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(21);
        v[3] ^= v[0];
        v[2] = v[2].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(17);
        v[1] ^= v[2];
        v[2] = v[2].rotate_left(32);
    };
    let (chunks, rest) = data.as_chunks::<8>();
    for c in chunks {
        let m = u64::from_le_bytes(*c);
        v[3] ^= m;
        round(&mut v);
        round(&mut v);
        v[0] ^= m;
    }
    let mut last = (data.len() as u64) << 56;
    for (i, b) in rest.iter().enumerate() {
        last |= u64::from(*b) << (8 * i);
    }
    v[3] ^= last;
    round(&mut v);
    round(&mut v);
    v[0] ^= last;
    v[2] ^= 0xff;
    for _ in 0..4 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

/// journalctl's test for printing a value as a JSON string (valid UTF-8 with no
/// control character but tab and newline, no C1 control, no noncharacter); any
/// other value is printed as an array of byte values.
pub fn printable(b: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(b) else { return false };
    s.chars().all(|c| {
        let u = u32::from(c);
        let control = (u < 0x20 && c != '\t' && c != '\n') || (0x7f..=0x9f).contains(&u);
        let nonchar = (0xfdd0..=0xfdef).contains(&u) || (u & 0xfffe) == 0xfffe;
        !control && !nonchar
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn siphash_matches_the_reference_vector() {
        // The SipHash paper's vector: key 00..0f, message 00..0e.
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let msg: Vec<u8> = (0..15u8).collect();
        assert_eq!(siphash24(&msg, &key), 0xa129_ca61_49be_45e5);
        assert_eq!(siphash24(&[], &key), 0x726f_db47_dd0e_0e31);
    }

    #[test]
    fn printable_follows_journalctl() {
        assert!(printable(b"plain text\twith tab\nand newline"));
        assert!(printable("ünïcode".as_bytes()));
        assert!(!printable(b"nul\0byte"));
        assert!(!printable(b"del\x7f"));
        assert!(!printable("c1\u{85}".as_bytes()));
        assert!(!printable("non\u{fffe}".as_bytes()));
        assert!(!printable("non\u{fdd0}".as_bytes()));
        assert!(!printable(b"\xff"));
        assert!(printable(b""));
    }
}
