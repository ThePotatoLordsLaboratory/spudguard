//! Stream codec: 4-byte big-endian length + v2 message, length checked
//! **before** any payload is buffered (RUST-AND-REA-PROGRAM.md §3.6.4).
//!
//! The decoder never reserves more than `HEADER + cap` bytes, rejects zero and
//! oversized lengths as soon as the header is complete, and is poisoned after
//! the first error (the connection must be dropped).

use crate::error::WireError;
use crate::msg::Message;
use bytes::{Buf, BufMut, BytesMut};
use spud_proto::frame::{FrameError, HEADER_BYTES, MAX_FRAME_BYTES, decode_header};
use tokio_util::codec::{Decoder, Encoder};

/// Length-prefixed v2 message codec.
#[derive(Debug)]
pub struct WireCodec {
    cap: usize,
    poisoned: Option<WireError>,
}

impl Default for WireCodec {
    fn default() -> Self {
        Self::new(MAX_FRAME_BYTES)
    }
}

impl WireCodec {
    /// Codec with a payload cap (clamped to the 256 KiB protocol maximum).
    pub fn new(cap: usize) -> Self {
        WireCodec { cap: cap.min(MAX_FRAME_BYTES), poisoned: None }
    }

    fn fail(&mut self, e: WireError) -> WireError {
        self.poisoned = Some(e.clone());
        e
    }

    /// Decode the next frame from a buffer without decoding the message
    /// (returns the raw payload). Exposed for gateways that forward frames.
    pub fn decode_payload(&mut self, src: &mut BytesMut) -> Result<Option<BytesMut>, WireError> {
        if let Some(e) = &self.poisoned {
            return Err(e.clone());
        }
        let Some(h) = src.get(..HEADER_BYTES) else {
            src.reserve(HEADER_BYTES);
            return Ok(None);
        };
        let mut header = [0u8; HEADER_BYTES];
        header.copy_from_slice(h);
        let len = decode_header(header, self.cap).map_err(|e| self.fail(WireError::Frame(e)))?;
        let total = HEADER_BYTES.saturating_add(len);
        if src.len() < total {
            // Bounded: total <= HEADER + cap.
            src.reserve(total.saturating_sub(src.len()));
            return Ok(None);
        }
        let mut frame = src.split_to(total);
        frame.advance(HEADER_BYTES);
        Ok(Some(frame))
    }
}

impl Decoder for WireCodec {
    type Item = Message;
    type Error = WireError;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Message>, WireError> {
        match self.decode_payload(src)? {
            None => Ok(None),
            Some(payload) => Message::decode(&payload).map(Some).map_err(|e| self.fail(e)),
        }
    }

    fn decode_eof(&mut self, src: &mut BytesMut) -> Result<Option<Message>, WireError> {
        match self.decode(src)? {
            Some(m) => Ok(Some(m)),
            None if src.is_empty() => Ok(None),
            // Truncated frame at EOF.
            None => Err(self.fail(WireError::Rejected("frame_truncated"))),
        }
    }
}

impl Encoder<&Message> for WireCodec {
    type Error = WireError;

    fn encode(&mut self, item: &Message, dst: &mut BytesMut) -> Result<(), WireError> {
        let payload = item.encode()?;
        if payload.len() > self.cap {
            return Err(WireError::Frame(FrameError::TooLarge));
        }
        let len = u32::try_from(payload.len()).map_err(|_| WireError::Frame(FrameError::TooLarge))?;
        dst.reserve(payload.len().saturating_add(HEADER_BYTES));
        dst.put_u32(len);
        dst.put_slice(&payload);
        Ok(())
    }
}

impl Encoder<Message> for WireCodec {
    type Error = WireError;

    fn encode(&mut self, item: Message, dst: &mut BytesMut) -> Result<(), WireError> {
        <Self as Encoder<&Message>>::encode(self, &item, dst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msg::tests::batch;
    use crate::msg::{Heartbeat, Message};
    use proptest::prelude::*;

    fn frames(msgs: &[Message]) -> Vec<u8> {
        let mut out = BytesMut::new();
        let mut c = WireCodec::default();
        for m in msgs {
            c.encode(m, &mut out).unwrap();
        }
        out.to_vec()
    }

    fn drain(c: &mut WireCodec, buf: &mut BytesMut, out: &mut Vec<Message>) -> Result<(), WireError> {
        while let Some(m) = c.decode(buf)? {
            out.push(m);
        }
        Ok(())
    }

    #[test]
    fn oversized_and_empty_headers_rejected_before_buffering() {
        let mut c = WireCodec::default();
        let mut buf = BytesMut::from(&((MAX_FRAME_BYTES as u32) + 1).to_be_bytes()[..]);
        assert_eq!(c.decode(&mut buf).unwrap_err().code(), "frame_too_large");
        // Poisoned afterwards, even for valid input.
        let mut ok = BytesMut::from(&frames(&[Message::Heartbeat(Heartbeat { at_ms: 1 })])[..]);
        assert!(c.decode(&mut ok).is_err());
        let mut c = WireCodec::default();
        let mut buf = BytesMut::from(&[0u8, 0, 0, 0][..]);
        assert_eq!(c.decode(&mut buf).unwrap_err().code(), "frame_empty");
        // A smaller negotiated cap applies.
        let mut c = WireCodec::new(16);
        let mut buf = BytesMut::from(&frames(&[Message::Data(batch(1, 1))])[..]);
        assert_eq!(c.decode(&mut buf).unwrap_err().code(), "frame_too_large");
    }

    #[test]
    fn truncated_frame_at_eof_is_an_error() {
        let bytes = frames(&[Message::Heartbeat(Heartbeat { at_ms: 1 })]);
        let mut c = WireCodec::default();
        let mut buf = BytesMut::from(&bytes[..bytes.len() - 1]);
        assert_eq!(c.decode_eof(&mut buf).unwrap_err().code(), "frame_truncated");
        let mut c = WireCodec::default();
        let mut buf = BytesMut::new();
        assert_eq!(c.decode_eof(&mut buf).unwrap(), None);
    }

    #[test]
    fn invalid_payload_poisons() {
        let mut bytes = 5u32.to_be_bytes().to_vec();
        bytes.extend_from_slice(b"{\"a\"");
        bytes.push(b'}');
        let mut c = WireCodec::default();
        let mut buf = BytesMut::from(&bytes[..]);
        assert!(c.decode(&mut buf).is_err());
        assert!(c.decode(&mut BytesMut::new()).is_err());
    }

    proptest! {
        /// Fragmentation and coalescing: any split of a frame stream decodes to the same messages.
        #[test]
        fn fragmentation_and_coalescing_roundtrip(n in 1usize..6, cuts in proptest::collection::vec(any::<u16>(), 0..12)) {
            let msgs: Vec<Message> = (0..n).map(|i| {
                if i % 2 == 0 { Message::Data(batch(1 + i as i64, 1 + (i as i64 % 3))) } else { Message::Heartbeat(Heartbeat { at_ms: i as i64 }) }
            }).collect();
            let bytes = frames(&msgs);
            let mut points: Vec<usize> = cuts.iter().map(|c| *c as usize % (bytes.len() + 1)).collect();
            points.sort_unstable();
            let mut c = WireCodec::default();
            let mut buf = BytesMut::new();
            let mut out = Vec::new();
            let mut last = 0;
            for p in points.into_iter().chain(std::iter::once(bytes.len())) {
                buf.extend_from_slice(&bytes[last..p]);
                last = p;
                drain(&mut c, &mut buf, &mut out).unwrap();
                // Never more than one frame of payload buffered.
                prop_assert!(buf.len() <= HEADER_BYTES + MAX_FRAME_BYTES);
            }
            prop_assert_eq!(out, msgs);
            prop_assert!(buf.is_empty());
        }

        #[test]
        fn arbitrary_streams_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..4096), chunk in 1usize..512) {
            let mut c = WireCodec::default();
            let mut buf = BytesMut::new();
            let mut out = Vec::new();
            for part in bytes.chunks(chunk) {
                buf.extend_from_slice(part);
                if drain(&mut c, &mut buf, &mut out).is_err() {
                    break;
                }
            }
        }
    }
}
