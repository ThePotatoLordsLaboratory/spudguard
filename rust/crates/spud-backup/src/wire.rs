//! Bounded streams, a strict gzip reader and a strict USTAR reader/writer.
//!
//! Python parity: `backup_bundle._BoundedReader`/`_OutputBound`/`_StrictTarInfo`,
//! `archive_backup.BoundedReader`/`BoundedWriter`, `tarfile` stream mode
//! (`r|`, `w|gz`, `USTAR_FORMAT`) and `gzip.GzipFile`.
//!
//! Pre-registered divergences (all rejections of inputs Python's readers
//! tolerate; our writers never produce them): a missing end-of-archive block,
//! a trailing partial header block, numeric fields in base-256 or with
//! non-octal characters, GNU sparse members, a second gzip member, reserved
//! gzip flag bits and gzip file names or comments over 1 KiB. Header CRCs, when
//! present, must match. USTAR fields and block boundaries must be unambiguous.

use crate::budget::Budget;
use crate::error::{BackupError, Result, ensure, reject_io};
use flate2::bufread::DeflateDecoder;
use std::io::{self, BufRead, Read, Write};

/// Tar block size.
pub const BLOCK: usize = 512;
/// Python `tarfile.RECORDSIZE`.
pub const RECORD: u64 = 20 * 512;

/// Counts bytes read and rejects past `limit` (reads at most one byte past it,
/// so trailing input is counted), checking an optional deadline per read.
pub struct BoundedReader<R> {
    inner: R,
    limit: u64,
    count: u64,
    code: &'static str,
    budget: Option<(Budget, &'static str)>,
}

impl<R: Read> BoundedReader<R> {
    /// Wrap `inner`.
    pub fn new(inner: R, limit: u64, code: &'static str) -> Self {
        BoundedReader { inner, limit, count: 0, code, budget: None }
    }

    /// Also check `budget` (rejecting with `code`) before every read.
    pub fn with_budget(mut self, budget: Budget, code: &'static str) -> Self {
        self.budget = Some((budget, code));
        self
    }

    /// Bytes read so far.
    pub fn count(&self) -> u64 {
        self.count
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some((budget, code)) = &self.budget
            && budget.is_expired()
        {
            return Err(reject_io(code));
        }
        let remaining = self.limit.saturating_sub(self.count).saturating_add(1);
        let want = usize::try_from(remaining).unwrap_or(usize::MAX).min(buf.len());
        let slot = buf.get_mut(..want).ok_or_else(|| reject_io(self.code))?;
        let n = self.inner.read(slot)?;
        self.count = self.count.saturating_add(n as u64);
        if self.count > self.limit {
            return Err(reject_io(self.code));
        }
        Ok(n)
    }
}

/// Python `archive_backup.BoundedWriter`: accepts at most `limit` bytes and
/// checks the deadline per write. A violation is remembered so the caller can
/// report it even if a fetcher swallowed the write error.
pub struct BoundedWriter<'a> {
    target: &'a mut dyn Write,
    limit: u64,
    count: u64,
    budget: Budget,
    violation: Option<&'static str>,
}

impl<'a> BoundedWriter<'a> {
    /// Wrap `target`.
    pub fn new(target: &'a mut dyn Write, limit: u64, budget: Budget) -> Self {
        BoundedWriter { target, limit, count: 0, budget, violation: None }
    }

    /// Bytes accepted.
    pub fn count(&self) -> u64 {
        self.count
    }

    /// The first violation, if any.
    pub fn violation(&self) -> Option<&'static str> {
        self.violation
    }
}

impl Write for BoundedWriter<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if let Some(code) = self.violation {
            return Err(reject_io(code));
        }
        if self.budget.is_expired() {
            self.violation = Some("segment_query_deadline");
            return Err(reject_io("segment_query_deadline"));
        }
        if self.count.saturating_add(data.len() as u64) > self.limit {
            self.violation = Some("snapshot_part_stream_limit");
            return Err(reject_io("snapshot_part_stream_limit"));
        }
        self.target.write_all(data)?;
        self.count = self.count.saturating_add(data.len() as u64);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.target.flush()
    }
}

// ---------------------------------------------------------------------------
// gzip
// ---------------------------------------------------------------------------

const FTEXT: u8 = 1;
const FHCRC: u8 = 2;
const FEXTRA: u8 = 4;
const FNAME: u8 = 8;
const FCOMMENT: u8 = 16;
const MAX_HEADER_STRING: usize = 1024;

/// One `read`, tried again if a signal interrupted it.
pub(crate) fn read_some(source: &mut dyn Read, buf: &mut [u8], budget: &Budget) -> Result<usize> {
    loop {
        match source.read(buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => budget.check("backup_deadline")?,
            done => return Ok(done?),
        }
    }
}

fn read_byte<R: BufRead>(r: &mut R) -> Result<u8> {
    let mut b = [0u8; 1];
    read_exact_or(r, &mut b, "gzip_truncated")?;
    Ok(b.first().copied().unwrap_or(0))
}

fn read_exact_or<R: Read>(r: &mut R, buf: &mut [u8], code: &'static str) -> Result<()> {
    match r.read_exact(buf) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Err(BackupError::rejected(code)),
        Err(e) => Err(e.into()),
    }
}

fn skip_cstring<R: BufRead>(r: &mut R, crc: &mut crc32fast::Hasher) -> Result<()> {
    for _ in 0..=MAX_HEADER_STRING {
        let byte = read_byte(r)?;
        crc.update(&[byte]);
        if byte == 0 {
            return Ok(());
        }
    }
    Err(BackupError::rejected("gzip_header_limit"))
}

enum GzState<R> {
    Body { decoder: DeflateDecoder<R>, crc: crc32fast::Hasher, size: u32 },
    Done,
    Failed,
}

/// Strict single-member gzip reader over a `BufRead`. Verifies the CRC-32 and
/// ISIZE trailer and accepts only zero padding after it (Python parity for
/// padding). Errors carry `Rejected` codes through `io::Error`.
pub struct GzipReader<R: BufRead> {
    state: GzState<R>,
}

impl<R: BufRead> GzipReader<R> {
    /// Parse the gzip header.
    pub fn new(mut inner: R) -> Result<Self> {
        let mut fixed = [0u8; 10];
        read_exact_or(&mut inner, &mut fixed, "invalid_gzip")?;
        let [m1, m2, method, flags, ..] = fixed;
        ensure(m1 == 0x1f && m2 == 0x8b && method == 8, "invalid_gzip")?;
        ensure(flags & !(FTEXT | FHCRC | FEXTRA | FNAME | FCOMMENT) == 0, "invalid_gzip")?;
        let mut header_crc = crc32fast::Hasher::new();
        header_crc.update(&fixed);
        if flags & FEXTRA != 0 {
            let mut len = [0u8; 2];
            read_exact_or(&mut inner, &mut len, "gzip_truncated")?;
            let mut extra = vec![0u8; usize::from(u16::from_le_bytes(len))];
            read_exact_or(&mut inner, &mut extra, "gzip_truncated")?;
            header_crc.update(&len);
            header_crc.update(&extra);
        }
        if flags & FNAME != 0 {
            skip_cstring(&mut inner, &mut header_crc)?;
        }
        if flags & FCOMMENT != 0 {
            skip_cstring(&mut inner, &mut header_crc)?;
        }
        if flags & FHCRC != 0 {
            let mut crc16 = [0u8; 2];
            read_exact_or(&mut inner, &mut crc16, "gzip_truncated")?;
            // RFC 1952 §2.3.1 includes each optional field and its terminator.
            ensure(u16::from_le_bytes(crc16) == header_crc.finalize() as u16, "gzip_header_crc")?;
        }
        Ok(GzipReader {
            state: GzState::Body { decoder: DeflateDecoder::new(inner), crc: crc32fast::Hasher::new(), size: 0 },
        })
    }

    fn finish_member(decoder: DeflateDecoder<R>, crc: crc32fast::Hasher, size: u32) -> io::Result<()> {
        let mut inner = decoder.into_inner();
        let mut trailer = [0u8; 8];
        match inner.read_exact(&mut trailer) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Err(reject_io("gzip_truncated")),
            Err(e) => return Err(e),
        }
        let [c0, c1, c2, c3, s0, s1, s2, s3] = trailer;
        if u32::from_le_bytes([c0, c1, c2, c3]) != crc.finalize() {
            return Err(reject_io("gzip_crc"));
        }
        if u32::from_le_bytes([s0, s1, s2, s3]) != size {
            return Err(reject_io("gzip_size"));
        }
        loop {
            let available = match inner.fill_buf() {
                Ok(available) => available,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            if available.is_empty() {
                return Ok(());
            }
            if available.iter().any(|b| *b != 0) {
                return Err(reject_io("gzip_trailing_data"));
            }
            let n = available.len();
            inner.consume(n);
        }
    }
}

impl<R: BufRead> Read for GzipReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match std::mem::replace(&mut self.state, GzState::Failed) {
            GzState::Body { mut decoder, mut crc, size } => {
                let n = match decoder.read(buf) {
                    Ok(n) => n,
                    // Nothing was lost: callers read again.
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                        self.state = GzState::Body { decoder, crc, size };
                        return Err(e);
                    }
                    Err(e) => {
                        let carries_rejection = e.get_ref().is_some_and(|i| i.is::<spud_proto::Rejected>());
                        if !carries_rejection
                            && matches!(e.kind(), io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData)
                        {
                            return Err(reject_io("invalid_gzip"));
                        }
                        return Err(e);
                    }
                };
                if n == 0 {
                    Self::finish_member(decoder, crc, size)?;
                    self.state = GzState::Done;
                    return Ok(0);
                }
                let chunk = buf.get(..n).ok_or_else(|| reject_io("invalid_gzip"))?;
                crc.update(chunk);
                let size = size.wrapping_add(n as u32);
                self.state = GzState::Body { decoder, crc, size };
                Ok(n)
            }
            GzState::Done => {
                self.state = GzState::Done;
                Ok(0)
            }
            GzState::Failed => Err(reject_io("invalid_gzip")),
        }
    }
}

// ---------------------------------------------------------------------------
// tar (USTAR)
// ---------------------------------------------------------------------------

/// What kind of member a header describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberKind {
    /// Regular file (`'0'` or NUL type flag).
    Regular,
    /// Anything else (links, directories, devices, sparse, unknown).
    Other,
}

/// A parsed member header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberHeader {
    /// Name bytes (USTAR `prefix/name` if a prefix is present).
    pub name: Vec<u8>,
    /// Declared data size.
    pub size: u64,
    /// Member kind.
    pub kind: MemberKind,
}

impl MemberHeader {
    /// The name if it is UTF-8.
    pub fn name_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.name).ok()
    }
}

fn nul_terminated(field: &[u8], numeric: bool) -> Result<&[u8]> {
    let Some(i) = field.iter().position(|b| *b == 0) else { return Ok(field) };
    let (text, padding) = field.split_at(i);
    ensure(padding.iter().all(|b| *b == 0 || (numeric && *b == b' ')), "tar_header")?;
    Ok(text)
}

/// Octal numeric field (Python `nti` for the ASCII form only).
fn parse_octal(field: &[u8]) -> Result<u64> {
    let text = nul_terminated(field, true)?;
    ensure(text.iter().all(|b| b.is_ascii_digit() || *b == b' '), "tar_header")?;
    let trimmed = text.trim_ascii();
    ensure(!trimmed.is_empty(), "tar_header")?;
    let mut value: u64 = 0;
    for b in trimmed {
        ensure((b'0'..=b'7').contains(b), "tar_header")?;
        value = value
            .checked_mul(8)
            .and_then(|v| v.checked_add(u64::from(b - b'0')))
            .ok_or(BackupError::rejected("tar_header"))?;
    }
    Ok(value)
}

fn checksums(block: &[u8; BLOCK]) -> (i64, i64) {
    let mut unsigned: i64 = 0;
    let mut signed: i64 = 0;
    for (i, b) in block.iter().enumerate() {
        let b = if (148..156).contains(&i) { b' ' } else { *b };
        unsigned += i64::from(b);
        signed += i64::from(b as i8);
    }
    (unsigned, signed)
}

/// Parse one 512-byte header block. `Ok(None)` for an all-zero block.
pub fn parse_header(block: &[u8; BLOCK]) -> Result<Option<MemberHeader>> {
    if block.iter().all(|b| *b == 0) {
        return Ok(None);
    }
    let field = |a: usize, b: usize| block.get(a..b).unwrap_or(&[]);
    let stored = parse_octal(field(148, 156))?;
    let (unsigned, signed) = checksums(block);
    let stored = i64::try_from(stored).map_err(|_| BackupError::rejected("tar_header_checksum"))?;
    ensure(stored == unsigned || stored == signed, "tar_header_checksum")?;
    let typeflag = block.get(156).copied().ok_or(BackupError::rejected("tar_header"))?;
    // Python _StrictTarInfo: PAX and GNU long-name pseudo-members are refused.
    ensure(!matches!(typeflag, b'x' | b'g' | b'X' | b'L' | b'K'), "tar_metadata_not_allowed")?;
    ensure(field(257, 263) == b"ustar\0" && field(263, 265) == b"00", "tar_header")?;
    let mut name = nul_terminated(field(0, 100), false)?.to_vec();
    let prefix = nul_terminated(field(345, 500), false)?;
    if !prefix.is_empty() {
        let mut full = prefix.to_vec();
        full.push(b'/');
        full.extend_from_slice(&name);
        name = full;
    }
    let size = parse_octal(field(124, 136))?;
    let kind = if typeflag == b'0' || typeflag == 0 { MemberKind::Regular } else { MemberKind::Other };
    if kind == MemberKind::Regular {
        ensure(field(157, 257).iter().all(|b| *b == 0), "tar_header")?;
    }
    Ok(Some(MemberHeader { name, size, kind }))
}

/// Streaming strict tar reader (Python `tarfile.open(mode='r|')`).
pub struct TarReader<R> {
    inner: R,
    remaining: u64,
    padding: u64,
    ended: bool,
}

impl<R: Read> TarReader<R> {
    /// Wrap the expanded stream.
    pub fn new(inner: R) -> Self {
        TarReader { inner, remaining: 0, padding: 0, ended: false }
    }

    fn skip(&mut self, mut count: u64) -> Result<()> {
        let mut scratch = [0u8; BLOCK];
        while count > 0 {
            let take = usize::try_from(count.min(BLOCK as u64)).unwrap_or(BLOCK);
            let slot = scratch.get_mut(..take).ok_or(BackupError::rejected("tar_truncated"))?;
            read_exact_or(&mut self.inner, slot, "tar_truncated")?;
            count -= take as u64;
        }
        Ok(())
    }

    /// The next member header, or `None` at the end-of-archive block. Any
    /// unread data of the previous member is skipped first. A non-regular
    /// member is returned as such; callers reject it.
    pub fn next_member(&mut self) -> Result<Option<MemberHeader>> {
        if self.ended {
            return Ok(None);
        }
        self.skip(self.remaining)?;
        self.remaining = 0;
        let mut block = [0u8; BLOCK];
        let padding = block.get_mut(..self.padding as usize).ok_or(BackupError::rejected("tar_truncated"))?;
        read_exact_or(&mut self.inner, padding, "tar_truncated")?;
        ensure(padding.iter().all(|b| *b == 0), "tar_member_padding")?;
        self.padding = 0;
        read_exact_or(&mut self.inner, &mut block, "tar_truncated")?;
        match parse_header(&block)? {
            None => {
                self.ended = true;
                Ok(None)
            }
            Some(header) => {
                if header.kind == MemberKind::Regular {
                    self.remaining = header.size;
                    self.padding = (BLOCK as u64 - header.size % BLOCK as u64) % BLOCK as u64;
                }
                Ok(Some(header))
            }
        }
    }

    /// Read the current member's data; `Ok(0)` at its end. A short stream is
    /// `Rejected("tar_truncated")`.
    pub fn read_data(&mut self, buf: &mut [u8]) -> Result<usize> {
        if self.remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let want = usize::try_from(self.remaining).unwrap_or(usize::MAX).min(buf.len());
        let slot = buf.get_mut(..want).ok_or(BackupError::rejected("tar_truncated"))?;
        loop {
            match self.inner.read(slot) {
                Ok(0) => return Err(BackupError::rejected("tar_truncated")),
                Ok(n) => {
                    self.remaining -= n as u64;
                    return Ok(n);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// After the end-of-archive block: drain the rest of the expanded stream
    /// (which also verifies the gzip trailer) and require only zero bytes.
    pub fn drain_trailer(mut self, code: &'static str) -> Result<R> {
        ensure(self.ended, code)?;
        let mut trailing = 0_u64;
        let mut block = vec![0u8; 65536];
        loop {
            let n = match self.inner.read(&mut block) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            if n == 0 {
                // next_member consumed the first end block. Require the second
                // and allow additional complete zero blocks for record padding.
                ensure(trailing >= BLOCK as u64 && trailing.is_multiple_of(BLOCK as u64), code)?;
                return Ok(self.inner);
            }
            trailing = trailing.saturating_add(n as u64);
            let chunk = block.get(..n).unwrap_or(&[]);
            ensure(chunk.iter().all(|b| *b == 0), code)?;
        }
    }
}

fn put(block: &mut [u8; BLOCK], at: usize, bytes: &[u8]) {
    for (i, b) in bytes.iter().enumerate() {
        if let Some(slot) = block.get_mut(at + i) {
            *slot = *b;
        }
    }
}

/// One USTAR header exactly as Python `tarfile` writes it with
/// `format=USTAR_FORMAT`, mode `0600`, uid/gid 0, mtime 0.
pub fn ustar_header(name: &str, size: u64) -> Result<[u8; BLOCK]> {
    ensure(!name.is_empty() && name.len() <= 100 && !name.as_bytes().contains(&0), "tar_member_name")?;
    ensure(size < (1u64 << 33), "tar_member_size")?;
    let mut block = [0u8; BLOCK];
    put(&mut block, 0, name.as_bytes());
    put(&mut block, 100, b"0000600\0");
    put(&mut block, 108, b"0000000\0");
    put(&mut block, 116, b"0000000\0");
    put(&mut block, 124, format!("{size:011o}\0").as_bytes());
    put(&mut block, 136, b"00000000000\0");
    put(&mut block, 148, b"        ");
    put(&mut block, 156, b"0");
    put(&mut block, 257, b"ustar\0");
    put(&mut block, 263, b"00");
    let (sum, _) = checksums(&block);
    put(&mut block, 148, format!("{sum:06o}\0").as_bytes());
    Ok(block)
}

/// Streaming USTAR writer (Python `tarfile.open(mode='w|gz', format=USTAR_FORMAT)`
/// over a gzip encoder supplied by the caller).
pub struct TarWriter<W: Write> {
    out: W,
    offset: u64,
}

impl<W: Write> TarWriter<W> {
    /// Wrap `out`.
    pub fn new(out: W) -> Self {
        TarWriter { out, offset: 0 }
    }

    fn write(&mut self, data: &[u8]) -> Result<()> {
        self.out.write_all(data)?;
        self.offset = self.offset.saturating_add(data.len() as u64);
        Ok(())
    }

    /// Append one member, copying exactly `size` bytes from `source`.
    pub fn append(&mut self, name: &str, size: u64, source: &mut dyn Read, budget: &Budget) -> Result<()> {
        let header = ustar_header(name, size)?;
        self.write(&header)?;
        let mut remaining = size;
        let mut block = vec![0u8; 65536];
        while remaining > 0 {
            budget.check("segment_query_deadline")?;
            let want = usize::try_from(remaining).unwrap_or(usize::MAX).min(block.len());
            let slot = block.get_mut(..want).ok_or(BackupError::rejected("snapshot_file_changed"))?;
            let n = match source.read(slot) {
                Ok(0) => return Err(BackupError::rejected("snapshot_file_changed")),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            let chunk = block.get(..n).unwrap_or(&[]);
            self.out.write_all(chunk)?;
            self.offset = self.offset.saturating_add(n as u64);
            remaining -= n as u64;
        }
        // The source must not have grown.
        let mut probe = [0u8; 1];
        ensure(read_some(source, &mut probe, budget)? == 0, "snapshot_file_changed")?;
        let pad = (BLOCK as u64 - size % BLOCK as u64) % BLOCK as u64;
        self.write(&vec![0u8; usize::try_from(pad).unwrap_or(0)])?;
        Ok(())
    }

    /// Append an in-memory member.
    pub fn append_bytes(&mut self, name: &str, data: &[u8], budget: &Budget) -> Result<()> {
        let mut reader = data;
        self.append(name, data.len() as u64, &mut reader, budget)
    }

    /// Two end-of-archive blocks and padding to a full record (Python
    /// `TarFile.close`). Returns the underlying writer.
    pub fn finish(mut self) -> Result<W> {
        self.write(&[0u8; 2 * BLOCK])?;
        let remainder = self.offset % RECORD;
        if remainder > 0 {
            let pad = usize::try_from(RECORD - remainder).unwrap_or(0);
            self.write(&vec![0u8; pad])?;
        }
        self.out.flush()?;
        Ok(self.out)
    }
}

/// gzip encoder for snapshot streams.
pub fn gzip_writer<W: Write>(out: W) -> flate2::write::GzEncoder<W> {
    flate2::write::GzEncoder::new(out, flate2::Compression::new(6))
}

/// Build the standard reading stack: bounded compressed input -> gzip ->
/// bounded expanded output -> tar.
pub type ReadStack<R> = TarReader<BoundedReader<GzipReader<io::BufReader<BoundedReader<R>>>>>;

/// Limits for a receive stack.
#[derive(Clone, Copy, Debug)]
pub struct StackLimits {
    /// Compressed byte limit.
    pub input: u64,
    /// Expanded byte limit.
    pub output: u64,
    /// Code for a compressed overflow.
    pub input_code: &'static str,
    /// Code for an expanded overflow.
    pub output_code: &'static str,
}

/// Open the reading stack over `source`.
pub fn read_stack<R: Read>(source: R, limits: StackLimits, budget: Option<&Budget>) -> Result<ReadStack<R>> {
    let mut compressed = BoundedReader::new(source, limits.input, limits.input_code);
    if let Some(b) = budget {
        compressed = compressed.with_budget(b.clone(), "segment_query_deadline");
    }
    let gz = GzipReader::new(io::BufReader::with_capacity(65536, compressed))?;
    let mut expanded = BoundedReader::new(gz, limits.output, limits.output_code);
    if let Some(b) = budget {
        expanded = expanded.with_budget(b.clone(), "segment_query_deadline");
    }
    Ok(TarReader::new(expanded))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn build(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut gz = gzip_writer(Vec::new());
        {
            let mut tar = TarWriter::new(&mut gz);
            for (name, data) in members {
                tar.append_bytes(name, data, &Budget::default()).unwrap();
            }
            tar.finish().unwrap();
        }
        gz.finish().unwrap()
    }

    const LIMITS: StackLimits =
        StackLimits { input: 1 << 20, output: 1 << 20, input_code: "in_limit", output_code: "out_limit" };

    fn read_all(raw: &[u8], limits: StackLimits) -> Result<Vec<(String, Vec<u8>)>> {
        let mut tar = read_stack(raw, limits, None)?;
        let mut out = Vec::new();
        while let Some(h) = tar.next_member()? {
            ensure(h.kind == MemberKind::Regular, "not_regular")?;
            let mut data = Vec::new();
            let mut buf = [0u8; 7];
            loop {
                let n = tar.read_data(&mut buf)?;
                if n == 0 {
                    break;
                }
                data.extend_from_slice(&buf[..n]);
            }
            out.push((h.name_str().unwrap_or("?").to_owned(), data));
        }
        tar.drain_trailer("nonzero_tar_trailer")?;
        Ok(out)
    }

    #[test]
    fn round_trip_and_python_header_layout() {
        let raw = build(&[("manifest.json", b"{}"), ("queue.sqlite", &[7u8; 1500])]);
        let members = read_all(&raw, LIMITS).unwrap();
        assert_eq!(members.len(), 2);
        assert_eq!(members[0], ("manifest.json".to_owned(), b"{}".to_vec()));
        assert_eq!(members[1].1.len(), 1500);
        let header = ustar_header("manifest.json", 2).unwrap();
        // Python: tarfile.TarInfo('manifest.json'); size=2; mode=0o600; USTAR.
        assert_eq!(&header[148..156], b"010426\0 ");
    }

    #[test]
    fn truncation_limits_and_trailers_rejected() {
        let raw = build(&[("a", b"hello")]);
        assert!(read_all(&raw[..raw.len() - 8], LIMITS).is_err());
        assert_eq!(read_all(&raw, StackLimits { input: 10, ..LIMITS }).unwrap_err().code(), "in_limit");
        assert_eq!(read_all(&raw, StackLimits { output: 600, ..LIMITS }).unwrap_err().code(), "out_limit");
        let mut padded = raw.clone();
        padded.extend_from_slice(&[0u8; 32]);
        assert!(read_all(&padded, LIMITS).is_ok());
        let mut trailing = raw.clone();
        trailing.push(1);
        assert_eq!(read_all(&trailing, LIMITS).unwrap_err().code(), "gzip_trailing_data");
        let mut second = raw.clone();
        second.extend_from_slice(&raw);
        assert_eq!(read_all(&second, LIMITS).unwrap_err().code(), "gzip_trailing_data");
    }

    #[test]
    fn crc_mismatch_rejected() {
        let mut raw = build(&[("a", b"hello")]);
        let n = raw.len();
        raw[n - 8] ^= 0xff;
        assert_eq!(read_all(&raw, LIMITS).unwrap_err().code(), "gzip_crc");
    }

    fn raw_tar(blocks: Vec<[u8; BLOCK]>, tail: &[u8]) -> Vec<u8> {
        let mut plain = Vec::new();
        for b in blocks {
            plain.extend_from_slice(&b);
        }
        plain.extend_from_slice(tail);
        let mut gz = gzip_writer(Vec::new());
        gz.write_all(&plain).unwrap();
        gz.finish().unwrap()
    }

    fn with_type(name: &str, typeflag: u8) -> [u8; BLOCK] {
        let mut h = ustar_header(name, 0).unwrap();
        h[156] = typeflag;
        put(&mut h, 148, b"        ");
        let (sum, _) = checksums(&h);
        put(&mut h, 148, format!("{sum:06o}\0").as_bytes());
        h
    }

    #[test]
    fn metadata_members_and_bad_checksums_rejected() {
        for flag in *b"xgLK" {
            let raw = raw_tar(vec![with_type("a", flag), [0u8; BLOCK], [0u8; BLOCK]], &[]);
            assert_eq!(read_all(&raw, LIMITS).unwrap_err().code(), "tar_metadata_not_allowed");
        }
        let raw = raw_tar(vec![with_type("a", b'2'), [0u8; BLOCK], [0u8; BLOCK]], &[]);
        assert_eq!(read_all(&raw, LIMITS).unwrap_err().code(), "not_regular");
        let mut bad = ustar_header("a", 0).unwrap();
        bad[0] = b'b';
        let raw = raw_tar(vec![bad, [0u8; BLOCK]], &[]);
        assert_eq!(read_all(&raw, LIMITS).unwrap_err().code(), "tar_header_checksum");
        let raw = raw_tar(vec![ustar_header("a", 0).unwrap()], &[]);
        assert_eq!(read_all(&raw, LIMITS).unwrap_err().code(), "tar_truncated");
        let raw = raw_tar(vec![ustar_header("a", 0).unwrap(), [0u8; BLOCK]], b"\x01");
        assert_eq!(read_all(&raw, LIMITS).unwrap_err().code(), "nonzero_tar_trailer");
    }

    #[test]
    fn gzip_bomb_stops_at_the_expanded_limit() {
        // 8 MiB of zeros in one member compresses to a few KiB; reading must
        // stop one byte past the 1 MiB expanded limit, not inflate everything.
        let zeros = vec![0u8; 8 * 1024 * 1024];
        let raw = build(&[("a", &zeros)]);
        assert!(raw.len() < 64 * 1024, "fixture ratio: {} compressed bytes", raw.len());
        let limits = StackLimits { input: 1 << 20, output: 1 << 20, ..LIMITS };
        let mut tar = read_stack(raw.as_slice(), limits, None).unwrap();
        let header = tar.next_member().unwrap().unwrap();
        assert_eq!(header.size, zeros.len() as u64);
        let mut buf = vec![0u8; 65536];
        let mut seen = 0u64;
        let err = loop {
            match tar.read_data(&mut buf) {
                Ok(0) => panic!("bomb fully inflated"),
                Ok(n) => seen += n as u64,
                Err(e) => break e,
            }
        };
        assert_eq!(err.code(), "out_limit");
        assert!(seen <= 1 << 20, "expanded bytes delivered past the limit: {seen}");
    }

    fn reseal(mut h: [u8; BLOCK]) -> [u8; BLOCK] {
        put(&mut h, 148, b"        ");
        let (sum, _) = checksums(&h);
        put(&mut h, 148, format!("{sum:06o}\0").as_bytes());
        h
    }

    #[test]
    fn base256_and_non_octal_numeric_fields_rejected() {
        let mut h = ustar_header("a", 0).unwrap();
        h[124] = 0o200; // GNU base-256 size
        assert_eq!(parse_header(&reseal(h)).unwrap_err().code(), "tar_header");
        let mut h = ustar_header("a", 0).unwrap();
        h[124] = 0o377; // negative base-256 size
        assert_eq!(parse_header(&reseal(h)).unwrap_err().code(), "tar_header");
        let mut h = ustar_header("a", 0).unwrap();
        put(&mut h, 124, b"0000000009\0");
        assert_eq!(parse_header(&reseal(h)).unwrap_err().code(), "tar_header");
        let mut h = ustar_header("a", 0).unwrap();
        put(&mut h, 124, b"00000 0001\0");
        assert_eq!(parse_header(&reseal(h)).unwrap_err().code(), "tar_header");
        // A checksum that only matches when the stored field is ignored.
        let mut h = ustar_header("a", 0).unwrap();
        put(&mut h, 148, b"0000000\0");
        assert_eq!(parse_header(&h).unwrap_err().code(), "tar_header_checksum");
    }

    #[test]
    fn link_device_directory_and_sparse_members_are_not_regular() {
        for flag in *b"1234567S" {
            let parsed = parse_header(&with_type("queue.sqlite", flag)).unwrap().unwrap();
            assert_eq!(parsed.kind, MemberKind::Other, "type flag {}", flag as char);
        }
        for flag in [b'0', 0u8] {
            assert_eq!(parse_header(&with_type("a", flag)).unwrap().unwrap().kind, MemberKind::Regular);
        }
        // USTAR prefix is joined, so a whitelisted name under a prefix never matches.
        let mut h = ustar_header("queue.sqlite", 0).unwrap();
        put(&mut h, 345, b"..");
        assert_eq!(parse_header(&reseal(h)).unwrap().unwrap().name_str(), Some("../queue.sqlite"));
    }

    #[test]
    fn gzip_header_flags_method_and_name_bounds() {
        let good = build(&[("a", b"x")]);
        let mut reserved = good.clone();
        reserved[3] |= 0x20;
        assert_eq!(read_all(&reserved, LIMITS).unwrap_err().code(), "invalid_gzip");
        let mut method = good.clone();
        method[2] = 7;
        assert_eq!(read_all(&method, LIMITS).unwrap_err().code(), "invalid_gzip");
        // FNAME longer than 1 KiB.
        let mut long = good[..10].to_vec();
        long[3] |= FNAME;
        long.extend(std::iter::repeat_n(b'n', MAX_HEADER_STRING + 1));
        long.push(0);
        long.extend_from_slice(&good[10..]);
        assert_eq!(read_all(&long, LIMITS).unwrap_err().code(), "gzip_header_limit");
        // A name of exactly 1 KiB is accepted.
        let mut ok = good[..10].to_vec();
        ok[3] |= FNAME;
        ok.extend(std::iter::repeat_n(b'n', MAX_HEADER_STRING));
        ok.push(0);
        ok.extend_from_slice(&good[10..]);
        assert_eq!(read_all(&ok, LIMITS).unwrap().len(), 1);
        assert_eq!(read_all(&good[..5], LIMITS).unwrap_err().code(), "invalid_gzip");
    }

    #[test]
    fn gzip_header_checksum_covers_optional_fields() {
        let raw = build(&[("a", b"x")]);
        let mut header = raw[..10].to_vec();
        header[3] |= FHCRC | FEXTRA | FNAME | FCOMMENT;
        header.extend_from_slice(b"\x02\x00abname\0comment\0");
        let mut crc = crc32fast::Hasher::new();
        crc.update(&header);
        let end = header.len();
        header.extend_from_slice(&(crc.finalize() as u16).to_le_bytes());
        header.extend_from_slice(&raw[10..]);
        assert_eq!(read_all(&header, LIMITS).unwrap().len(), 1);
        for index in [4, 12, 14, 19, end] {
            let mut damaged = header.clone();
            damaged[index] ^= 1;
            assert_eq!(read_all(&damaged, LIMITS).unwrap_err().code(), "gzip_header_crc", "{index}");
        }
    }

    #[test]
    fn regular_ustar_members_have_unambiguous_names_sizes_and_types() {
        for (at, change) in [(20, b'a'), (350, b'b'), (157, b'c'), (257, b'd'), (263, b'1'), (125, 0), (124, b'\t')] {
            let mut h = ustar_header("queue.sqlite", 1).unwrap();
            h[at] = change;
            assert_eq!(parse_header(&reseal(h)).unwrap_err().code(), "tar_header", "{at}");
        }
    }

    #[test]
    fn tar_requires_zero_member_padding_and_complete_end_blocks() {
        let h = ustar_header("queue.sqlite", 1).unwrap();
        let mut data = [0_u8; BLOCK];
        data[0] = 7;
        let end = [0_u8; BLOCK];
        let read = |blocks: Vec<_>, tail: &[u8]| read_all(&raw_tar(blocks, tail), LIMITS);
        assert_eq!(read(vec![h, data, end, end], &[]).unwrap()[0].1, [7]);
        assert_eq!(read(vec![h, data, end], &[]).unwrap_err().code(), "nonzero_tar_trailer");
        assert_eq!(read(vec![h, data, end, end], &[0]).unwrap_err().code(), "nonzero_tar_trailer");
        data[BLOCK - 1] = 1;
        assert_eq!(read(vec![h, data, end, end], &[]).unwrap_err().code(), "tar_member_padding");
    }

    #[test]
    fn interrupted_stream_checks_deadline_before_retry() {
        struct Interrupted(bool);
        impl Read for Interrupted {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                if std::mem::take(&mut self.0) { Err(io::ErrorKind::Interrupted.into()) } else { Ok(0) }
            }
        }
        let expired = Budget::expired(std::sync::Arc::new(crate::SystemClock));
        assert_eq!(read_some(&mut Interrupted(true), &mut [0], &expired).unwrap_err().code(), "backup_deadline");
        assert_eq!(read_some(&mut Interrupted(true), &mut [0], &Budget::default()).unwrap(), 0);
    }

    #[test]
    fn bounded_writer_rejects_overflow_and_remembers() {
        let mut target = Vec::new();
        let mut w = BoundedWriter::new(&mut target, 3, Budget::default());
        assert!(w.write_all(b"abcd").is_err());
        assert_eq!(w.violation(), Some("snapshot_part_stream_limit"));
        assert_eq!(w.count(), 0);
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..4096)) {
            let _ = read_all(&data, LIMITS);
        }

        #[test]
        fn arbitrary_header_blocks_never_panic(data in proptest::collection::vec(any::<u8>(), BLOCK)) {
            let mut block = [0u8; BLOCK];
            block.copy_from_slice(&data);
            let _ = parse_header(&block);
        }

        #[test]
        fn round_trip_arbitrary_members(
            members in proptest::collection::vec(("[a-z]{1,20}", proptest::collection::vec(any::<u8>(), 0..2000)), 0..5)
        ) {
            let refs: Vec<(&str, &[u8])> = members.iter().map(|(n, d)| (n.as_str(), d.as_slice())).collect();
            let raw = build(&refs);
            let back = read_all(&raw, LIMITS).unwrap();
            let expected: Vec<(String, Vec<u8>)> = members.clone();
            prop_assert_eq!(back, expected);
        }
    }
}
