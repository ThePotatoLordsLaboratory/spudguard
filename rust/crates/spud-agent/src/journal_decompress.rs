//! Decoders for the compressed `DATA` objects of journal files (native reader).
//!
//! journald compresses a field's payload (`NAME=value`) above its threshold with
//! one of three algorithms, marked in the object's flags. The native reader
//! never needs more than the first [`crate::journal_format::JSON_THRESHOLD`]
//! bytes of a payload (journalctl prints a longer field as `null`), so every
//! decoder here stops once it has produced `limit` bytes. Memory is that output
//! plus a small fixed state; nothing is sized by what the object claims, except
//! the Zstandard window, which is capped at [`ZSTD_MAX_WINDOW`].
//!
//! - **LZ4** (journald's own framing: a little-endian 64-bit length, then one
//!   LZ4 block): decoded here.
//! - **XZ** (an `.xz` stream with one LZMA2 filter): decoded here. Every
//!   back-reference points into the output already produced, which is all kept,
//!   so no dictionary beyond `limit` is ever allocated.
//! - **Zstandard**: decoded with `ruzstd` (pure Rust, MIT), read through its
//!   streaming decoder. That decoder hands bytes out only once the frame's window
//!   is full or the frame ends, so it may decode one window and one block to
//!   return `limit` bytes; a frame with a larger window is refused unread.
//!
//! The formats are implemented from their public specifications (the LZ4 block
//! format, the `.xz` file format and the LZMA SDK's description of LZMA); no code
//! was copied. Input is pulled from the file through [`Src`] in small chunks.

use std::{fs::File, io::Read, os::unix::fs::FileExt};

/// Bytes read from the file at a time.
const CHUNK: usize = 4096;

/// The largest Zstandard window accepted, and so the most a frame can make the
/// decoder hold (besides one block). journald compresses at the library's default
/// level, whose window is never above 2 MiB; `ruzstd` itself would allow 128 MiB,
/// several times the sensor's whole memory budget.
pub const ZSTD_MAX_WINDOW: u64 = 2 * 1024 * 1024;

/// Why a payload could not be decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bad {
    /// The bytes are not a valid stream of the algorithm (or end too early).
    Data,
    /// Reading the file failed.
    Io,
}

/// The payload of one object, pulled from the file with `pread` in chunks.
pub struct Src<'a> {
    file: &'a File,
    at: u64,
    left: u64,
    buf: &'a mut Vec<u8>,
    pos: usize,
    len: usize,
    io_error: bool,
    /// Bytes handed out so far.
    consumed: u64,
}

impl<'a> Src<'a> {
    pub fn new(file: &'a File, at: u64, len: u64, buf: &'a mut Vec<u8>) -> Self {
        Self { file, at, left: len, buf, pos: 0, len: 0, io_error: false, consumed: 0 }
    }
    fn refill(&mut self) -> bool {
        if self.left == 0 || self.io_error {
            return false;
        }
        let n = usize::try_from(self.left).unwrap_or(CHUNK).min(CHUNK);
        self.buf.resize(CHUNK, 0);
        let Some(dst) = self.buf.get_mut(..n) else { return false };
        let mut got = 0;
        while got < n {
            let Some(rest) = dst.get_mut(got..) else { return false };
            match self.file.read_at(rest, self.at.saturating_add(got as u64)) {
                Ok(0) => break,
                Ok(k) => got += k,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => {
                    self.io_error = true;
                    return false;
                }
            }
        }
        if got == 0 {
            // The object claims more bytes than the file holds.
            self.left = 0;
            return false;
        }
        self.at = self.at.saturating_add(got as u64);
        self.left = self.left.saturating_sub(got as u64);
        self.pos = 0;
        self.len = got;
        true
    }
    pub fn byte(&mut self) -> Option<u8> {
        if self.pos >= self.len && !self.refill() {
            return None;
        }
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        self.consumed += 1;
        Some(b)
    }
    fn need(&mut self) -> Result<u8, Bad> {
        self.byte().ok_or(if self.io_error { Bad::Io } else { Bad::Data })
    }
    fn err(&self) -> Bad {
        if self.io_error { Bad::Io } else { Bad::Data }
    }
}

impl Read for Src<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.len && !self.refill() {
            return if self.io_error { Err(std::io::Error::other("journal read")) } else { Ok(0) };
        }
        let have = self.buf.get(self.pos..self.len).unwrap_or(&[]);
        let n = have.len().min(out.len());
        if let (Some(d), Some(s)) = (out.get_mut(..n), have.get(..n)) {
            d.copy_from_slice(s);
        }
        self.pos += n;
        self.consumed += n as u64;
        Ok(n)
    }
}

/// Reusable decoder state (the Zstandard frame decoder and the LZMA tables).
#[derive(Default)]
pub struct Inflate {
    zstd: Option<ruzstd::decoding::FrameDecoder>,
    lzma: Option<Box<Lzma>>,
    /// Input chunk buffer handed to [`Src`].
    pub chunk: Vec<u8>,
}

// ------------------------------------------------------------------------- LZ4

/// journald's LZ4 payload: the uncompressed length (64-bit little-endian), then
/// one LZ4 block. Decodes at most `limit` bytes into `out` and returns the
/// uncompressed length the payload declares.
pub fn lz4(src: &mut Src<'_>, limit: usize, out: &mut Vec<u8>) -> Result<u64, Bad> {
    out.clear();
    let mut size = [0u8; 8];
    for b in &mut size {
        *b = src.need()?;
    }
    let total = u64::from_le_bytes(size);
    let want = usize::try_from(total).unwrap_or(usize::MAX).min(limit);
    let ext = |src: &mut Src<'_>, mut n: usize| -> Result<usize, Bad> {
        loop {
            let b = src.need()?;
            n = n.checked_add(usize::from(b)).ok_or(Bad::Data)?;
            if b != 255 {
                return Ok(n);
            }
        }
    };
    while out.len() < want {
        let token = src.need()?;
        let mut lit = usize::from(token >> 4);
        if lit == 15 {
            lit = ext(src, lit)?;
        }
        for _ in 0..lit {
            if out.len() >= want {
                break;
            }
            out.push(src.need()?);
        }
        if out.len() >= want {
            break;
        }
        // The last sequence of a block is literals only: the block ends here.
        let Some(lo) = src.byte() else { break };
        let hi = src.need()?;
        let off = usize::from(u16::from_le_bytes([lo, hi]));
        if off == 0 || off > out.len() {
            return Err(Bad::Data);
        }
        let mut ml = usize::from(token & 15);
        if ml == 15 {
            ml = ext(src, ml)?;
        }
        for _ in 0..ml.saturating_add(4) {
            if out.len() >= want {
                break;
            }
            let b = *out.get(out.len() - off).ok_or(Bad::Data)?;
            out.push(b);
        }
    }
    if out.len() < want {
        return Err(src.err());
    }
    Ok(total)
}

// ------------------------------------------------------------------------ Zstd

/// Decode at most `limit` bytes of one Zstandard frame.
pub fn zstd(src: Src<'_>, z: &mut Inflate, limit: usize, out: &mut Vec<u8>) -> Result<(), Bad> {
    out.clear();
    let fd = z.zstd.get_or_insert_with(|| {
        let mut fd = ruzstd::decoding::FrameDecoder::new();
        fd.set_max_window_size(ZSTD_MAX_WINDOW);
        fd
    });
    // A decoder bug must not take the sensor down: a panic is a bad payload, and the
    // decoder is rebuilt.
    let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<Vec<u8>, Bad> {
        let mut dec = ruzstd::decoding::StreamingDecoder::new_with_decoder(src, &mut *fd).map_err(|_| Bad::Data)?;
        let mut got = vec![0u8; limit];
        let mut n = 0;
        while n < limit {
            let Some(dst) = got.get_mut(n..) else { break };
            match dec.read(dst) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return Err(Bad::Data),
            }
        }
        got.truncate(n);
        Ok(got)
    }));
    match run {
        Ok(Ok(v)) => {
            *out = v;
            Ok(())
        }
        Ok(Err(e)) => Err(e),
        Err(_) => {
            z.zstd = None;
            Err(Bad::Data)
        }
    }
}

// -------------------------------------------------------------------------- XZ

const XZ_MAGIC: [u8; 6] = [0xfd, b'7', b'z', b'X', b'Z', 0];
const LZMA2_FILTER: u64 = 0x21;

/// Decode at most `limit` bytes of an `.xz` stream whose blocks each use one LZMA2 filter.
pub fn xz(src: &mut Src<'_>, z: &mut Inflate, limit: usize, out: &mut Vec<u8>) -> Result<(), Bad> {
    out.clear();
    let mut head = [0u8; 12];
    for b in &mut head {
        *b = src.need()?;
    }
    if head.get(..6) != Some(&XZ_MAGIC[..]) {
        return Err(Bad::Data);
    }
    let flags = [head[6], head[7]];
    let crc = u32::from_le_bytes([head[8], head[9], head[10], head[11]]);
    if flags[0] != 0 || flags[1] & 0xf0 != 0 || crc32fast::hash(&flags) != crc {
        return Err(Bad::Data);
    }
    let check_len: u64 = match flags[1] & 0x0f {
        0 => 0,
        1 => 4,
        4 => 8,
        10 => 32,
        _ => return Err(Bad::Data),
    };
    let lz = z.lzma.get_or_insert_with(|| Box::new(Lzma::new()));
    loop {
        if out.len() >= limit {
            return Ok(());
        }
        let size_byte = src.need()?;
        if size_byte == 0 {
            // The index: no more blocks.
            return Ok(());
        }
        let hsize = (usize::from(size_byte) + 1) * 4;
        let mut hdr = vec![size_byte];
        for _ in 1..hsize {
            hdr.push(src.need()?);
        }
        let body = hdr.get(..hsize - 4).ok_or(Bad::Data)?;
        let want = u32::from_le_bytes(hdr.get(hsize - 4..hsize).ok_or(Bad::Data)?.try_into().map_err(|_| Bad::Data)?);
        if crc32fast::hash(body) != want {
            return Err(Bad::Data);
        }
        let bflags = *body.get(1).ok_or(Bad::Data)?;
        if bflags & 0x3c != 0 || bflags & 3 != 0 {
            // Reserved bits, or more than one filter (journald uses LZMA2 alone).
            return Err(Bad::Data);
        }
        let mut at = 2;
        let varint = |at: &mut usize| -> Result<u64, Bad> {
            let mut v = 0u64;
            for i in 0..9 {
                let b = *body.get(*at).ok_or(Bad::Data)?;
                *at += 1;
                v |= u64::from(b & 0x7f) << (7 * i);
                if b & 0x80 == 0 {
                    return Ok(v);
                }
            }
            Err(Bad::Data)
        };
        if bflags & 0x40 != 0 {
            varint(&mut at)?;
        }
        if bflags & 0x80 != 0 {
            varint(&mut at)?;
        }
        if varint(&mut at)? != LZMA2_FILTER || varint(&mut at)? != 1 {
            return Err(Bad::Data);
        }
        let dict = *body.get(at).ok_or(Bad::Data)?;
        if dict > 40 {
            return Err(Bad::Data);
        }
        let start = src.consumed;
        lz.lzma2(src, out, limit)?;
        if out.len() >= limit {
            return Ok(());
        }
        // Block padding to a multiple of four, then the check.
        let used = src.consumed - start;
        let pad = (4 - used % 4) % 4;
        for _ in 0..pad + check_len {
            src.need()?;
        }
    }
}

const PROB_INIT: u16 = 1024;
const LIT_SIZE: usize = 0x300;

struct Rc {
    range: u32,
    code: u32,
}

/// The input of one LZMA2 chunk: exactly `left` bytes of `src`.
struct Lim<'s, 'a> {
    src: &'s mut Src<'a>,
    left: usize,
}
impl Lim<'_, '_> {
    fn byte(&mut self) -> Result<u8, Bad> {
        if self.left == 0 {
            return Err(Bad::Data);
        }
        self.left -= 1;
        self.src.need()
    }
}

impl Rc {
    fn init(i: &mut Lim<'_, '_>) -> Result<Self, Bad> {
        if i.byte()? != 0 {
            return Err(Bad::Data);
        }
        let mut code = 0u32;
        for _ in 0..4 {
            code = (code << 8) | u32::from(i.byte()?);
        }
        Ok(Self { range: u32::MAX, code })
    }
    fn norm(&mut self, i: &mut Lim<'_, '_>) -> Result<(), Bad> {
        if self.range < (1 << 24) {
            self.range <<= 8;
            self.code = (self.code << 8) | u32::from(i.byte()?);
        }
        Ok(())
    }
    fn bit(&mut self, p: &mut u16, i: &mut Lim<'_, '_>) -> Result<usize, Bad> {
        self.norm(i)?;
        let bound = (self.range >> 11).wrapping_mul(u32::from(*p));
        if self.code < bound {
            self.range = bound;
            *p += (2048 - *p) >> 5;
            Ok(0)
        } else {
            self.range -= bound;
            self.code -= bound;
            *p -= *p >> 5;
            Ok(1)
        }
    }
    fn direct(&mut self, n: u32, i: &mut Lim<'_, '_>) -> Result<u32, Bad> {
        let mut r = 0u32;
        for _ in 0..n {
            self.norm(i)?;
            self.range >>= 1;
            let b = if self.code >= self.range {
                self.code -= self.range;
                1
            } else {
                0
            };
            r = (r << 1) | b;
        }
        Ok(r)
    }
    /// A bit tree of `bits` levels over `probs` (index 1 is the root).
    fn tree(&mut self, probs: &mut [u16], bits: u32, i: &mut Lim<'_, '_>) -> Result<usize, Bad> {
        let mut m = 1usize;
        for _ in 0..bits {
            let p = probs.get_mut(m).ok_or(Bad::Data)?;
            m = (m << 1) | self.bit(p, i)?;
        }
        Ok(m - (1 << bits))
    }
    /// A reverse bit tree; the root's probability is `probs[base]`.
    fn rtree(&mut self, probs: &mut [u16], base: usize, bits: u32, i: &mut Lim<'_, '_>) -> Result<u32, Bad> {
        let (mut m, mut sym) = (1usize, 0u32);
        for k in 0..bits {
            let p = probs.get_mut(base + m - 1).ok_or(Bad::Data)?;
            let b = self.bit(p, i)?;
            m = (m << 1) | b;
            sym |= (b as u32) << k;
        }
        Ok(sym)
    }
}

struct LenDec {
    choice: u16,
    choice2: u16,
    low: [u16; 128],
    mid: [u16; 128],
    high: [u16; 256],
}
impl LenDec {
    fn new() -> Self {
        Self { choice: PROB_INIT, choice2: PROB_INIT, low: [PROB_INIT; 128], mid: [PROB_INIT; 128], high: [PROB_INIT; 256] }
    }
    fn decode(&mut self, rc: &mut Rc, ps: usize, i: &mut Lim<'_, '_>) -> Result<usize, Bad> {
        let at = ps * 8;
        if rc.bit(&mut self.choice, i)? == 0 {
            return rc.tree(self.low.get_mut(at..at + 8).ok_or(Bad::Data)?, 3, i);
        }
        if rc.bit(&mut self.choice2, i)? == 0 {
            return Ok(8 + rc.tree(self.mid.get_mut(at..at + 8).ok_or(Bad::Data)?, 3, i)?);
        }
        Ok(16 + rc.tree(&mut self.high, 8, i)?)
    }
}

struct Lzma {
    lc: u32,
    lp: u32,
    pb: u32,
    literal: Vec<u16>,
    is_match: [u16; 192],
    is_rep: [u16; 12],
    is_rep0: [u16; 12],
    is_rep1: [u16; 12],
    is_rep2: [u16; 12],
    is_rep0_long: [u16; 192],
    dist_slot: [u16; 256],
    dist_special: [u16; 114],
    dist_align: [u16; 16],
    len: LenDec,
    rep_len: LenDec,
    state: usize,
    rep: [u32; 4],
    /// Where the dictionary was last reset, in the output.
    dict_start: usize,
    /// A dictionary reset and properties were seen (the first chunk must have both).
    ready: bool,
}

impl Lzma {
    fn new() -> Self {
        Self {
            lc: 0,
            lp: 0,
            pb: 0,
            literal: Vec::new(),
            is_match: [PROB_INIT; 192],
            is_rep: [PROB_INIT; 12],
            is_rep0: [PROB_INIT; 12],
            is_rep1: [PROB_INIT; 12],
            is_rep2: [PROB_INIT; 12],
            is_rep0_long: [PROB_INIT; 192],
            dist_slot: [PROB_INIT; 256],
            dist_special: [PROB_INIT; 114],
            dist_align: [PROB_INIT; 16],
            len: LenDec::new(),
            rep_len: LenDec::new(),
            state: 0,
            rep: [0; 4],
            dict_start: 0,
            ready: false,
        }
    }

    fn props(&mut self, d: u8) -> Result<(), Bad> {
        let d = u32::from(d);
        if d >= 9 * 5 * 5 {
            return Err(Bad::Data);
        }
        let (lc, lp, pb) = (d % 9, (d / 9) % 5, d / 45);
        if lc + lp > 4 {
            return Err(Bad::Data);
        }
        (self.lc, self.lp, self.pb) = (lc, lp, pb);
        Ok(())
    }

    fn reset_state(&mut self) {
        let n = LIT_SIZE << (self.lc + self.lp);
        self.literal.clear();
        self.literal.resize(n, PROB_INIT);
        for p in self
            .is_match
            .iter_mut()
            .chain(&mut self.is_rep)
            .chain(&mut self.is_rep0)
            .chain(&mut self.is_rep1)
            .chain(&mut self.is_rep2)
            .chain(&mut self.is_rep0_long)
            .chain(&mut self.dist_slot)
            .chain(&mut self.dist_special)
            .chain(&mut self.dist_align)
        {
            *p = PROB_INIT;
        }
        self.len = LenDec::new();
        self.rep_len = LenDec::new();
        self.state = 0;
        self.rep = [0; 4];
    }

    /// One LZMA2 stream (up to its end marker), appending to `out` until `limit`.
    fn lzma2(&mut self, src: &mut Src<'_>, out: &mut Vec<u8>, limit: usize) -> Result<(), Bad> {
        self.ready = false;
        // The first chunk must reset the dictionary.
        let mut need_dict = true;
        loop {
            if out.len() >= limit {
                return Ok(());
            }
            let control = src.need()?;
            match control {
                0x00 => return Ok(()),
                0x01 | 0x02 => {
                    if control == 0x01 {
                        self.dict_start = out.len();
                        need_dict = false;
                    } else if need_dict {
                        return Err(Bad::Data);
                    }
                    let size = (usize::from(src.need()?) << 8 | usize::from(src.need()?)) + 1;
                    for _ in 0..size {
                        if out.len() >= limit {
                            return Ok(());
                        }
                        out.push(src.need()?);
                    }
                }
                0x80..=0xff => {
                    let unpacked = (usize::from(control & 0x1f) << 16
                        | usize::from(src.need()?) << 8
                        | usize::from(src.need()?))
                        + 1;
                    let packed = (usize::from(src.need()?) << 8 | usize::from(src.need()?)) + 1;
                    let reset = (control >> 5) & 3;
                    if reset == 3 {
                        self.dict_start = out.len();
                        need_dict = false;
                    } else if need_dict {
                        return Err(Bad::Data);
                    }
                    if reset >= 2 {
                        self.props(src.need()?)?;
                        self.ready = true;
                    } else if !self.ready {
                        return Err(Bad::Data);
                    }
                    if reset >= 1 {
                        self.reset_state();
                    }
                    let mut lim = Lim { src, left: packed };
                    let mut rc = Rc::init(&mut lim)?;
                    let end = out.len().saturating_add(unpacked);
                    self.chunk(&mut rc, &mut lim, out, end, limit)?;
                    if out.len() >= limit {
                        return Ok(());
                    }
                    // Whatever the range decoder did not need of this chunk.
                    for _ in 0..lim.left {
                        lim.src.need()?;
                    }
                }
                _ => return Err(Bad::Data),
            }
        }
    }

    fn chunk(&mut self, rc: &mut Rc, i: &mut Lim<'_, '_>, out: &mut Vec<u8>, end: usize, limit: usize) -> Result<(), Bad> {
        let pb_mask = (1usize << self.pb) - 1;
        let lp_mask = (1usize << self.lp) - 1;
        while out.len() < end {
            if out.len() >= limit {
                return Ok(());
            }
            let pos = out.len() - self.dict_start;
            let ps = pos & pb_mask;
            let st = self.state;
            let at = st * 16 + ps;
            if rc.bit(self.is_match.get_mut(at).ok_or(Bad::Data)?, i)? == 0 {
                let prev = if pos > 0 { out.last().copied().unwrap_or(0) } else { 0 };
                let ls = ((pos & lp_mask) << self.lc) + (usize::from(prev) >> (8 - self.lc));
                let base = LIT_SIZE * ls;
                let probs = self.literal.get_mut(base..base + LIT_SIZE).ok_or(Bad::Data)?;
                let mut sym = 1usize;
                if st >= 7 {
                    let d = self.rep[0] as usize + 1;
                    if d > pos {
                        return Err(Bad::Data);
                    }
                    let mut mb = usize::from(*out.get(out.len() - d).ok_or(Bad::Data)?);
                    while sym < 0x100 {
                        let mbit = (mb >> 7) & 1;
                        mb <<= 1;
                        let b = rc.bit(probs.get_mut(0x100 + (mbit << 8) + sym).ok_or(Bad::Data)?, i)?;
                        sym = (sym << 1) | b;
                        if mbit != b {
                            break;
                        }
                    }
                }
                while sym < 0x100 {
                    sym = (sym << 1) | rc.bit(probs.get_mut(sym).ok_or(Bad::Data)?, i)?;
                }
                out.push((sym - 0x100) as u8);
                self.state = if st < 4 {
                    0
                } else if st < 10 {
                    st - 3
                } else {
                    st - 6
                };
                continue;
            }
            let len;
            if rc.bit(self.is_rep.get_mut(st).ok_or(Bad::Data)?, i)? == 0 {
                len = self.len.decode(rc, ps, i)?;
                self.state = if st < 7 { 7 } else { 10 };
                let dist = self.distance(rc, len, i)?;
                if dist == u32::MAX {
                    // An end marker: not used inside LZMA2.
                    return Err(Bad::Data);
                }
                self.rep = [dist, self.rep[0], self.rep[1], self.rep[2]];
            } else {
                if rc.bit(self.is_rep0.get_mut(st).ok_or(Bad::Data)?, i)? == 0 {
                    if rc.bit(self.is_rep0_long.get_mut(at).ok_or(Bad::Data)?, i)? == 0 {
                        // One byte at the last distance.
                        self.state = if st < 7 { 9 } else { 11 };
                        let d = self.rep[0] as usize + 1;
                        if d > pos {
                            return Err(Bad::Data);
                        }
                        let b = *out.get(out.len() - d).ok_or(Bad::Data)?;
                        out.push(b);
                        continue;
                    }
                } else {
                    let dist;
                    if rc.bit(self.is_rep1.get_mut(st).ok_or(Bad::Data)?, i)? == 0 {
                        dist = self.rep[1];
                    } else {
                        if rc.bit(self.is_rep2.get_mut(st).ok_or(Bad::Data)?, i)? == 0 {
                            dist = self.rep[2];
                        } else {
                            dist = self.rep[3];
                            self.rep[3] = self.rep[2];
                        }
                        self.rep[2] = self.rep[1];
                    }
                    self.rep[1] = self.rep[0];
                    self.rep[0] = dist;
                }
                len = self.rep_len.decode(rc, ps, i)?;
                self.state = if st < 7 { 8 } else { 11 };
            }
            let d = self.rep[0] as usize + 1;
            if d > pos {
                return Err(Bad::Data);
            }
            let n = len + 2;
            if out.len().saturating_add(n) > end {
                return Err(Bad::Data);
            }
            for _ in 0..n {
                if out.len() >= limit {
                    return Ok(());
                }
                let b = *out.get(out.len() - d).ok_or(Bad::Data)?;
                out.push(b);
            }
        }
        Ok(())
    }

    fn distance(&mut self, rc: &mut Rc, len: usize, i: &mut Lim<'_, '_>) -> Result<u32, Bad> {
        let ls = len.min(3) * 64;
        let slot = rc.tree(self.dist_slot.get_mut(ls..ls + 64).ok_or(Bad::Data)?, 6, i)? as u32;
        if slot < 4 {
            return Ok(slot);
        }
        let nd = (slot >> 1) - 1;
        let mut dist = (2 | (slot & 1)) << nd;
        if slot < 14 {
            let base = (dist - slot) as usize;
            dist += rc.rtree(&mut self.dist_special, base, nd, i)?;
        } else {
            dist = dist.wrapping_add(rc.direct(nd - 4, i)? << 4);
            dist = dist.wrapping_add(rc.rtree(&mut self.dist_align, 1, 4, i)?);
        }
        Ok(dist)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn file_with(bytes: &[u8]) -> File {
        let mut f = tempfile::tempfile().unwrap();
        f.write_all(bytes).unwrap();
        f
    }

    /// LZ4 block of `data` with literals and one overlapping match.
    #[test]
    fn lz4_decodes_literals_and_overlapping_matches_and_stops_at_the_limit() {
        // "abcabcabcabcX": literals "abc", match offset 3 length 9, then literal "X".
        let mut p = 13u64.to_le_bytes().to_vec();
        p.push((3 << 4) | (9 - 4));
        p.extend_from_slice(b"abc");
        p.extend_from_slice(&3u16.to_le_bytes());
        p.push(1 << 4);
        p.push(b'X');
        let f = file_with(&p);
        let mut buf = Vec::new();
        let mut out = Vec::new();
        assert_eq!(lz4(&mut Src::new(&f, 0, p.len() as u64, &mut buf), 4096, &mut out), Ok(13));
        assert_eq!(out, b"abcabcabcabcX");
        assert_eq!(lz4(&mut Src::new(&f, 0, p.len() as u64, &mut buf), 5, &mut out), Ok(13));
        assert_eq!(out, b"abcab");
        // A length that the block does not reach, and an offset before the start.
        let mut short = p.clone();
        short[..8].copy_from_slice(&20u64.to_le_bytes());
        let g = file_with(&short);
        assert!(lz4(&mut Src::new(&g, 0, short.len() as u64, &mut buf), 4096, &mut out).is_err());
        let mut far = p.clone();
        far[12..14].copy_from_slice(&9u16.to_le_bytes());
        let h = file_with(&far);
        assert!(lz4(&mut Src::new(&h, 0, far.len() as u64, &mut buf), 4096, &mut out).is_err());
    }

    /// An `.xz` stream (LZMA2, no check) holding only uncompressed chunks.
    #[test]
    fn xz_reads_stored_chunks_and_refuses_a_bad_header() {
        let mut s = XZ_MAGIC.to_vec();
        let flags = [0u8, 0u8];
        s.extend_from_slice(&flags);
        s.extend_from_slice(&crc32fast::hash(&flags).to_le_bytes());
        let mut hdr = vec![0x02u8, 0x00, 0x21, 0x01, 0x16, 0, 0, 0];
        hdr[0] = (hdr.len() as u8 + 4) / 4 - 1;
        let crc = crc32fast::hash(&hdr);
        s.extend_from_slice(&hdr);
        s.extend_from_slice(&crc.to_le_bytes());
        s.extend_from_slice(&[0x01, 0x00, 0x04]);
        s.extend_from_slice(b"hello");
        s.extend_from_slice(&[0x02, 0x00, 0x01]);
        s.extend_from_slice(b"!!");
        s.push(0x00);
        // Block padding to four bytes, then the index.
        s.extend_from_slice(&[0, 0, 0]);
        let f = file_with(&s);
        let mut z = Inflate::default();
        let mut buf = Vec::new();
        let mut out = Vec::new();
        xz(&mut Src::new(&f, 0, s.len() as u64, &mut buf), &mut z, 4096, &mut out).unwrap();
        assert_eq!(out, b"hello!!");
        let mut bad = s.clone();
        bad[16] ^= 1;
        let g = file_with(&bad);
        assert!(xz(&mut Src::new(&g, 0, bad.len() as u64, &mut buf), &mut z, 4096, &mut out).is_err());
    }

    /// A Zstandard frame: `header` (after the magic number), then `blocks`.
    fn zstd_frame(header: &[u8], blocks: &[&[u8]]) -> Vec<u8> {
        let mut f = vec![0x28, 0xb5, 0x2f, 0xfd];
        f.extend_from_slice(header);
        for b in blocks {
            f.extend_from_slice(b);
        }
        f
    }

    fn zstd_block(kind: u32, last: bool, size: usize, body: &[u8]) -> Vec<u8> {
        let h = u32::from(last) | kind << 1 | u32::try_from(size).unwrap() << 3;
        let mut b = h.to_le_bytes()[..3].to_vec();
        b.extend_from_slice(body);
        b
    }

    /// The first 4096 bytes of `frame`, as how many of them are `byte`.
    fn unzstd(z: &mut Inflate, frame: &[u8], byte: u8) -> Result<usize, Bad> {
        let f = file_with(frame);
        let (mut buf, mut out) = (Vec::new(), Vec::new());
        zstd(Src::new(&f, 0, frame.len() as u64, &mut buf), z, 4096, &mut out)?;
        assert!(out.len() <= 4096);
        Ok(out.iter().filter(|b| **b == byte).count())
    }

    /// RUSTSEC-2026-0344: a compressed block that expands beyond the format's
    /// 128 KiB block limit is refused, not decoded.
    #[test]
    fn zstd_refuses_a_block_that_expands_past_the_block_limit() {
        // The last block of a frame with a 128 KiB window: `n` sequences, each one
        // literal `A` and a match of 65,539 bytes (131,074 with `fill` 0xff).
        let frame = |n: u8, fill: u8| {
            let lit = (u16::from(n) << 4 | 1 << 2 | 1).to_le_bytes();
            let mut b = vec![lit[0], lit[1], b'A'];
            // All three tables are one repeated code: literal length 1, the last offset, the longest match.
            b.extend_from_slice(&[n, 0x54, 1, 0, 52]);
            b.extend(std::iter::repeat_n(fill, usize::from(n) * 2));
            b.push(1);
            zstd_frame(&[0, 7 << 3], &[&zstd_block(2, true, b.len(), &b)])
        };
        let mut z = Inflate::default();
        // One short sequence is a good block: what is refused below is the size alone.
        assert_eq!(unzstd(&mut z, &frame(1, 0), b'A'), Ok(4096));
        // 131,080 and 131,075 bytes, then 8 MiB from under 150 bytes.
        assert_eq!(unzstd(&mut z, &frame(2, 0), b'A'), Err(Bad::Data));
        assert_eq!(unzstd(&mut z, &frame(1, 0xff), b'A'), Err(Bad::Data));
        assert_eq!(unzstd(&mut z, &frame(64, 0xff), b'A'), Err(Bad::Data));
        assert_eq!(unzstd(&mut z, &frame(1, 0), b'A'), Ok(4096));
    }

    /// The window, which the frame's header chooses, is what the decoder has to hold.
    #[test]
    fn zstd_holds_at_most_the_largest_window_and_refuses_a_larger_one() {
        // 2 MiB and one block, as 128 KiB blocks of one repeated byte. `whole` ends
        // there: a good frame whatever its window. `open` goes on with a block of the
        // reserved type, an error if the decoder ever reads past what it needs.
        let run = zstd_block(1, false, 128 * 1024, b"B");
        let last = zstd_block(1, true, 128 * 1024, b"B");
        let reserved = zstd_block(3, true, 0, b"");
        let mut whole: Vec<&[u8]> = vec![&run; 16];
        let mut open = whole.clone();
        whole.push(&last);
        open.extend([run.as_slice(), reserved.as_slice()]);
        // A single-segment frame's window is its declared length.
        let sized = |n: u64| {
            let mut h = vec![0xa0];
            h.extend_from_slice(&u32::try_from(n).unwrap().to_le_bytes());
            h
        };
        let held = [vec![0, 11 << 3], sized(ZSTD_MAX_WINDOW)];
        // 2.25 MiB, 64 MiB, 128 MiB, one byte too many, 4 GiB.
        let refused = [
            vec![0, 11 << 3 | 1],
            vec![0, 16 << 3],
            vec![0, 17 << 3],
            sized(ZSTD_MAX_WINDOW + 1),
            sized(u64::from(u32::MAX)),
        ];
        let mut used = Inflate::default();
        for h in &held {
            assert_eq!(unzstd(&mut used, &zstd_frame(h, &whole), b'B'), Ok(4096), "{h:?}");
            assert_eq!(unzstd(&mut used, &zstd_frame(h, &open), b'B'), Ok(4096), "{h:?}");
        }
        for h in &refused {
            // On a new decoder, and on one that has decoded a good frame.
            for z in [&mut Inflate::default(), &mut used] {
                assert_eq!(unzstd(z, &zstd_frame(h, &whole), b'B'), Err(Bad::Data), "{h:?}");
            }
            assert_eq!(unzstd(&mut used, &zstd_frame(&held[0], &whole), b'B'), Ok(4096), "{h:?}");
        }
    }
}
