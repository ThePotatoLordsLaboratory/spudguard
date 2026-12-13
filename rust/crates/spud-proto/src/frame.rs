//! Length-prefixed frames (pure; no I/O).
//!
//! A frame is a 4-byte big-endian payload length followed by the payload
//! (RUST-AND-REA-PROGRAM.md 3.6.4). The length is validated against the cap
//! **before** any payload is buffered. Zero-length frames are rejected.

/// Default and maximum frame payload size: 256 KiB.
pub const MAX_FRAME_BYTES: usize = 256 * 1024;
/// Header size.
pub const HEADER_BYTES: usize = 4;

/// Frame errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// Declared or actual payload larger than the cap.
    #[error("frame_too_large")]
    TooLarge,
    /// Zero-length payload.
    #[error("frame_empty")]
    Empty,
    /// Buffered bytes would exceed the decoder's bound (caller must drain frames).
    #[error("frame_buffer_full")]
    BufferFull,
}

impl FrameError {
    /// Stable, log-safe code.
    pub fn code(self) -> &'static str {
        match self {
            FrameError::TooLarge => "frame_too_large",
            FrameError::Empty => "frame_empty",
            FrameError::BufferFull => "frame_buffer_full",
        }
    }
}

/// Encode one frame with the given cap (at most [`MAX_FRAME_BYTES`]).
pub fn encode_with_cap(payload: &[u8], cap: usize) -> Result<Vec<u8>, FrameError> {
    let cap = cap.min(MAX_FRAME_BYTES);
    if payload.is_empty() {
        return Err(FrameError::Empty);
    }
    if payload.len() > cap {
        return Err(FrameError::TooLarge);
    }
    let len = u32::try_from(payload.len()).map_err(|_| FrameError::TooLarge)?;
    let mut out = Vec::with_capacity(payload.len().saturating_add(HEADER_BYTES));
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Encode one frame with the default cap.
pub fn encode(payload: &[u8]) -> Result<Vec<u8>, FrameError> {
    encode_with_cap(payload, MAX_FRAME_BYTES)
}

/// Decode and validate a header; returns the payload length.
pub fn decode_header(header: [u8; HEADER_BYTES], cap: usize) -> Result<usize, FrameError> {
    let len = usize::try_from(u32::from_be_bytes(header)).map_err(|_| FrameError::TooLarge)?;
    if len == 0 {
        return Err(FrameError::Empty);
    }
    if len > cap.min(MAX_FRAME_BYTES) {
        return Err(FrameError::TooLarge);
    }
    Ok(len)
}

/// Incremental decoder for stream transports. Buffers at most
/// `2 * (cap + HEADER_BYTES)` bytes; callers push reads of at most `cap` bytes
/// and drain with [`FrameDecoder::next_frame`] after every push.
/// After any error the decoder is poisoned (the stream must be dropped).
#[derive(Debug)]
pub struct FrameDecoder {
    buf: Vec<u8>,
    cap: usize,
    poisoned: Option<FrameError>,
}

impl FrameDecoder {
    /// New decoder with a payload cap (clamped to [`MAX_FRAME_BYTES`]).
    pub fn new(cap: usize) -> Self {
        FrameDecoder { buf: Vec::new(), cap: cap.min(MAX_FRAME_BYTES), poisoned: None }
    }

    fn bound(&self) -> usize {
        self.cap.saturating_add(HEADER_BYTES).saturating_mul(2)
    }

    /// Append received bytes.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), FrameError> {
        if let Some(e) = self.poisoned {
            return Err(e);
        }
        if self.buf.len().saturating_add(bytes.len()) > self.bound() {
            self.poisoned = Some(FrameError::BufferFull);
            return Err(FrameError::BufferFull);
        }
        self.buf.extend_from_slice(bytes);
        // Validate a complete header as soon as it is present.
        if let Some(h) = self.header()
            && let Err(e) = decode_header(h, self.cap) {
                self.poisoned = Some(e);
                return Err(e);
            }
        Ok(())
    }

    fn header(&self) -> Option<[u8; HEADER_BYTES]> {
        let h = self.buf.get(..HEADER_BYTES)?;
        let mut out = [0u8; HEADER_BYTES];
        out.copy_from_slice(h);
        Some(out)
    }

    /// Take the next complete frame payload, if any.
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, FrameError> {
        if let Some(e) = self.poisoned {
            return Err(e);
        }
        let Some(h) = self.header() else { return Ok(None) };
        let len = match decode_header(h, self.cap) {
            Ok(len) => len,
            Err(e) => {
                self.poisoned = Some(e);
                return Err(e);
            }
        };
        let end = HEADER_BYTES.saturating_add(len);
        if self.buf.len() < end {
            return Ok(None);
        }
        let payload = self.buf.get(HEADER_BYTES..end).map(<[u8]>::to_vec).unwrap_or_default();
        self.buf.drain(..end);
        // Validate the following header, if already buffered.
        if let Some(h) = self.header()
            && let Err(e) = decode_header(h, self.cap) {
                self.poisoned = Some(e);
            }
        Ok(Some(payload))
    }

    /// Bytes currently buffered.
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }
}
