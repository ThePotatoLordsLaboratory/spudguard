//! Checked byte cursor. Every read is bounds-checked; nothing is ever clipped.

use crate::error::{ParseError, ParseErrorKind};

/// A forward-only reader over a borrowed slice. `base` is the offset of the slice start within
/// the datagram so errors report datagram offsets.
#[derive(Clone, Copy, Debug)]
pub struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
    base: usize,
}

impl<'a> Cursor<'a> {
    /// Cursor over `buf`, whose first byte sits at datagram offset `base`.
    pub fn new(buf: &'a [u8], base: usize) -> Self {
        Cursor { buf, pos: 0, base }
    }

    /// Bytes not yet consumed.
    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Datagram offset of the next byte.
    pub fn offset(&self) -> usize {
        self.base.saturating_add(self.pos)
    }

    /// Error at the current offset.
    pub fn err(&self, kind: ParseErrorKind) -> ParseError {
        ParseError::new(kind, self.offset())
    }

    /// Take exactly `n` bytes or fail without consuming.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], ParseError> {
        let end = self.pos.checked_add(n).ok_or_else(|| self.err(ParseErrorKind::Truncated))?;
        let out = self.buf.get(self.pos..end).ok_or_else(|| self.err(ParseErrorKind::Truncated))?;
        self.pos = end;
        Ok(out)
    }

    /// Take a sub-cursor of exactly `n` bytes and advance past it.
    pub fn sub(&mut self, n: usize) -> Result<Cursor<'a>, ParseError> {
        let off = self.offset();
        let bytes = self.take(n)?;
        Ok(Cursor::new(bytes, off))
    }

    /// Skip `n` bytes.
    pub fn skip(&mut self, n: usize) -> Result<(), ParseError> {
        self.take(n).map(|_| ())
    }

    /// One byte.
    pub fn u8(&mut self) -> Result<u8, ParseError> {
        let b = self.take(1)?;
        b.first().copied().ok_or_else(|| self.err(ParseErrorKind::Truncated))
    }

    /// Big-endian u16.
    pub fn u16(&mut self) -> Result<u16, ParseError> {
        let b = self.take(2)?;
        let a: [u8; 2] = b.try_into().map_err(|_| self.err(ParseErrorKind::Truncated))?;
        Ok(u16::from_be_bytes(a))
    }

    /// Big-endian u32.
    pub fn u32(&mut self) -> Result<u32, ParseError> {
        let b = self.take(4)?;
        let a: [u8; 4] = b.try_into().map_err(|_| self.err(ParseErrorKind::Truncated))?;
        Ok(u32::from_be_bytes(a))
    }

    /// Everything left (consumes it).
    pub fn rest(&mut self) -> &'a [u8] {
        let out = self.buf.get(self.pos..).unwrap_or(&[]);
        self.pos = self.buf.len();
        out
    }

    /// Peek the unread tail without consuming.
    pub fn peek_rest(&self) -> &'a [u8] {
        self.buf.get(self.pos..).unwrap_or(&[])
    }
}

/// Big-endian unsigned integer of 1..=8 bytes (reduced-size encoding); `None` otherwise.
pub fn be_uint(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 8 {
        return None;
    }
    Some(bytes.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn take_never_clips() {
        let mut c = Cursor::new(&[1, 2, 3], 10);
        assert!(c.take(4).is_err());
        assert_eq!(c.remaining(), 3, "failed take does not consume");
        assert_eq!(c.u16().unwrap(), 0x0102);
        assert_eq!(c.offset(), 12);
        assert!(c.u16().is_err());
        assert_eq!(c.u8().unwrap(), 3);
        assert!(c.u8().is_err());
    }

    #[test]
    fn huge_take_does_not_overflow() {
        let mut c = Cursor::new(&[1], 0);
        assert!(c.take(usize::MAX).is_err());
    }

    #[test]
    fn be_uint_widths() {
        assert_eq!(be_uint(&[]), None);
        assert_eq!(be_uint(&[1, 2, 3]), Some(0x010203));
        assert_eq!(be_uint(&[0xff; 8]), Some(u64::MAX));
        assert_eq!(be_uint(&[0; 9]), None);
    }
}
