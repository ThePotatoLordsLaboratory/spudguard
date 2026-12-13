//! Bounded SSH wire-format reader/writer (RFC 4251 `uint32` / `string`).
//!
//! Every length is checked against both the remaining buffer and an explicit
//! per-field maximum **before** any slice is taken. Nothing allocates from a
//! length field. Fixed nesting only; no recursive decoder.

use spud_proto::Rejected;

/// Cursor over an immutable byte buffer.
pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Reader { rest: buf }
    }

    /// Exactly `n` raw bytes.
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], Rejected> {
        let (head, tail) = self.rest.split_at_checked(n).ok_or(Rejected::new("malformed_wire"))?;
        self.rest = tail;
        Ok(head)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Rejected> {
        let b = self.take(1)?;
        b.first().copied().ok_or(Rejected::new("malformed_wire"))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, Rejected> {
        let b: [u8; 4] = self.take(4)?.try_into().map_err(|_| Rejected::new("malformed_wire"))?;
        Ok(u32::from_be_bytes(b))
    }

    /// `string`: a `uint32` length then that many bytes, at most `max`.
    pub(crate) fn string(&mut self, max: usize) -> Result<&'a [u8], Rejected> {
        let len = usize::try_from(self.u32()?).map_err(|_| Rejected::new("malformed_wire"))?;
        if len > max {
            return Err(Rejected::new("field_too_large"));
        }
        self.take(len)
    }

    /// Require the buffer to be fully consumed.
    pub(crate) fn finish(self) -> Result<(), Rejected> {
        if self.rest.is_empty() { Ok(()) } else { Err(Rejected::new("trailing_bytes")) }
    }
}

/// Append an SSH `string`. Callers only pass bounded data (< 4 GiB).
pub(crate) fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    let len = u32::try_from(s.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(s);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_reads() {
        spud_response::denylist::enable_test_site();
        let mut buf = Vec::new();
        put_string(&mut buf, b"abc");
        buf.push(7);
        let mut r = Reader::new(&buf);
        assert_eq!(r.string(3).unwrap(), b"abc");
        assert_eq!(r.u8().unwrap(), 7);
        r.finish().unwrap();

        let mut r = Reader::new(&buf);
        assert_eq!(r.string(2).unwrap_err().code(), "field_too_large");
        let mut r = Reader::new(&[0, 0, 0, 9, 1]);
        assert_eq!(r.string(100).unwrap_err().code(), "malformed_wire");
        let mut r = Reader::new(&[0, 0]);
        assert_eq!(r.u32().unwrap_err().code(), "malformed_wire");
        let r = Reader::new(&[1]);
        assert_eq!(r.finish().unwrap_err().code(), "trailing_bytes");
        // A huge length never allocates or panics.
        let mut r = Reader::new(&[0xff, 0xff, 0xff, 0xff]);
        assert_eq!(r.string(usize::MAX).unwrap_err().code(), "malformed_wire");
    }
}
