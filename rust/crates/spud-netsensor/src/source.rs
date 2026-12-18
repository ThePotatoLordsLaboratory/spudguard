//! Packet sources: the [`PacketSource`] trait, a classic-pcap file reader for tests and
//! offline replay, an in-memory source, and the live Linux AF_PACKET backend.
//!
//! Every source hands out untrusted frames into a caller-owned buffer, bounded by
//! [`MAX_FRAME_BYTES`]. A source that cannot report kernel loss returns `None` from
//! [`PacketSource::stats`]; that is "loss not observable", never "zero loss".
//! Link encodings follow the public [LinkType descriptions](https://www.tcpdump.org/linktypes.html).

use crate::error::SensorError;
use crate::util::{be16, be32};
use std::collections::VecDeque;
use std::io::Read;

/// Upper bound on one captured frame. The packaged live snap length is 65,600 bytes;
/// the bound is wider so GRO/jumbo frames in saved files do not abort a replay.
pub const MAX_FRAME_BYTES: usize = 262_144;

const PCAP_GLOBAL_HEADER: usize = 24;
const PCAP_RECORD_HEADER: usize = 16;

/// Supported classic-pcap link encodings. These describe bytes, never a host identity.
/// Numeric values are the PCAP LinkType registry values, not platform-specific DLT aliases.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LinkType {
    /// Ethernet II, subject to the sensor's configured own-MAC filter.
    #[default]
    Ethernet,
    /// Linux cooked capture, 16-byte SLL header.
    LinuxSll,
    /// Linux cooked capture, 20-byte SLL2 header.
    LinuxSll2,
    /// IPv4 or IPv6, distinguished by the IP version nibble.
    RawIp,
    /// IPv4 without a link header.
    Ipv4,
    /// IPv6 without a link header.
    Ipv6,
    /// BSD NULL: the family word uses the capture file's byte order.
    Null { big_endian: bool },
    /// BSD LOOP: the family word is always big-endian.
    Loop,
}

impl LinkType {
    fn from_pcap(value: u32, big_endian: bool) -> Result<Self, SensorError> {
        match value {
            0 => Ok(Self::Null { big_endian }),
            1 => Ok(Self::Ethernet),
            101 => Ok(Self::RawIp),
            108 => Ok(Self::Loop),
            113 => Ok(Self::LinuxSll),
            228 => Ok(Self::Ipv4),
            229 => Ok(Self::Ipv6),
            276 => Ok(Self::LinuxSll2),
            _ => Err(SensorError::PcapUnsupportedLink),
        }
    }
}

/// Admission scope declared by the caller, separately from the link's byte encoding.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CaptureScope {
    /// Strict Ethernet own-MAC admission (the existing and live default).
    #[default]
    OwnMac,
    /// An explicitly supplied offline capture. Non-Ethernet headers cannot prove host
    /// ownership; their packet direction, addresses and interface indices are unverified.
    /// Ethernet frames still pass the own-MAC filter in this mode.
    SuppliedCaptureUnverified,
}

/// Metadata for one frame handed out by a [`PacketSource`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameMeta {
    /// Capture timestamp, nanoseconds since the Unix epoch.
    pub ts_ns: u64,
    /// Length on the wire (may exceed the captured length).
    pub orig_len: u32,
    /// Captured length (the number of bytes written into the caller's buffer).
    pub cap_len: u32,
}

/// Cumulative per-capture-session counters reported by a live source.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SourceStats {
    /// Packets delivered by the source.
    pub received: u64,
    /// Packets the system reports as dropped.
    pub dropped: u64,
    /// Source-dependent link accounting.
    pub link: u64,
}

/// A source of captured frames. Existing sources default to strict Ethernet admission.
pub trait PacketSource {
    /// Read the next frame into `buf` (cleared first). `Ok(None)` is a clean end of input unless [`Self::idle`] is true.
    fn next_frame(&mut self, buf: &mut Vec<u8>) -> Result<Option<FrameMeta>, SensorError>;

    /// Live sources request immediate loss checks; replay retains batched checks.
    fn poll_each_frame(&self) -> bool { false }

    /// True only when the last empty read was a live timeout, rather than EOF.
    fn idle(&self) -> bool { false }

    /// Encoding for this source's frames. Saved-file values are never inferred from bytes.
    fn link_type(&self) -> LinkType { LinkType::Ethernet }

    /// Explicit admission scope. Only caller-supplied offline sources should opt into
    /// [`CaptureScope::SuppliedCaptureUnverified`]; live capture keeps the strict default.
    fn capture_scope(&self) -> CaptureScope { CaptureScope::OwnMac }

    /// Opaque non-zero label of the link the **last returned frame** was captured on, or `None`
    /// when the source cannot say. This is a separation label, never verified identity.
    /// Strict Ethernet sources fall back to the configured interface; supplied captures
    /// without a label use zero and count link-local flows as unscoped.
    fn link_label(&self) -> Option<u32> { None }

    /// Cumulative loss counters, or `None` when this source cannot observe loss
    /// (for example a save file). Callers must not treat `None` as zero.
    fn stats(&self) -> Option<SourceStats> {
        None
    }
}

/// Classic pcap reader (micro- and nanosecond, both byte orders). [`Self::new`] retains
/// strict Ethernet-only admission; other encodings require [`Self::new_supplied_capture`].
pub struct PcapReader<R: Read> {
    reader: R,
    big_endian: bool,
    nanos: bool,
    frames: u64,
    link_type: LinkType,
    scope: CaptureScope,
    current_link: Option<u32>,
    snaplen: u32,
}

impl<R: Read> std::fmt::Debug for PcapReader<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PcapReader").field("frames", &self.frames).finish_non_exhaustive()
    }
}

impl<R: Read> PcapReader<R> {
    /// Parse the 24-byte global header.
    pub fn new(reader: R) -> Result<Self, SensorError> {
        Self::with_scope(reader, CaptureScope::OwnMac)
    }

    /// Explicitly admit a caller-supplied offline capture. Supports Ethernet, SLL/SLL2,
    /// RAW, IPv4, IPv6, NULL and LOOP; unknown types are rejected. This does not establish
    /// own-host coverage, authenticate recorded interface indices, or observe capture loss.
    /// Use [`crate::sensor::Sensor::run`] on a fresh sensor and retain its
    /// [`crate::sensor::Sensor::capture_scope`] alongside the projected records.
    pub fn new_supplied_capture(reader: R) -> Result<Self, SensorError> {
        Self::with_scope(reader, CaptureScope::SuppliedCaptureUnverified)
    }

    fn with_scope(mut reader: R, scope: CaptureScope) -> Result<Self, SensorError> {
        let mut header = [0u8; PCAP_GLOBAL_HEADER];
        read_exact_or(&mut reader, &mut header, SensorError::PcapBadHeader)?;
        // `be32` reads big-endian; a little-endian read is the same bytes byte-swapped.
        let magic = be32(&header, 0).map(u32::swap_bytes).ok_or(SensorError::PcapBadHeader)?;
        let (big_endian, nanos) = match magic {
            0xa1b2_c3d4 => (false, false),
            0xd4c3_b2a1 => (true, false),
            0xa1b2_3c4d => (false, true),
            0x4d3c_b2a1 => (true, true),
            _ => return Err(SensorError::PcapBadHeader),
        };
        let short_word = |offset| {
            be16(&header, offset).map(|raw| if big_endian { raw } else { raw.swap_bytes() })
        };
        if short_word(4) != Some(2) || short_word(6) != Some(4) {
            return Err(SensorError::PcapBadHeader);
        }
        let snap_raw = be32(&header, 16).ok_or(SensorError::PcapBadHeader)?;
        let snaplen = if big_endian { snap_raw } else { snap_raw.swap_bytes() };
        if snaplen == 0 {
            return Err(SensorError::PcapBadHeader);
        }
        let link_raw = be32(&header, 20).ok_or(SensorError::PcapBadHeader)?;
        let link = if big_endian { link_raw } else { link_raw.swap_bytes() };
        // The low 16 bits are LinkType. Bits 16..25 and bit 27 are reserved; bit 26
        // marks the high four-bit FCS length as present. IP decoding bounds its payload
        // by the declared IP/transport lengths, excluding trailing padding/FCS bytes.
        if link & 0x0bff_0000 != 0 {
            return Err(SensorError::PcapBadHeader);
        }
        let link_type = LinkType::from_pcap(link & 0x0000_ffff, big_endian)?;
        if scope == CaptureScope::OwnMac && link_type != LinkType::Ethernet {
            return Err(SensorError::PcapUnsupportedLink);
        }
        Ok(PcapReader { reader, big_endian, nanos, frames: 0, link_type, scope, current_link: None, snaplen })
    }

    /// Number of frames returned so far.
    pub fn frames_read(&self) -> u64 {
        self.frames
    }

    fn word(&self, bytes: [u8; 4]) -> u32 {
        if self.big_endian { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) }
    }
}

/// Read exactly `buf.len()` bytes, mapping a short read to `short`.
fn read_exact_or<R: Read>(reader: &mut R, buf: &mut [u8], short: SensorError) -> Result<(), SensorError> {
    match reader.read_exact(buf) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Err(short),
        Err(error) => Err(SensorError::PcapIo(error.kind())),
    }
}

impl<R: Read> PacketSource for PcapReader<R> {
    fn next_frame(&mut self, buf: &mut Vec<u8>) -> Result<Option<FrameMeta>, SensorError> {
        buf.clear();
        self.current_link = None;
        // Distinguish a clean EOF (zero bytes of the next header) from a torn record.
        let mut header = [0u8; PCAP_RECORD_HEADER];
        let mut filled = 0usize;
        while filled < PCAP_RECORD_HEADER {
            let Some(rest) = header.get_mut(filled..) else {
                return Err(SensorError::PcapBadRecord);
            };
            match self.reader.read(rest) {
                Ok(0) if filled == 0 => return Ok(None),
                Ok(0) => return Err(SensorError::PcapTruncated),
                Ok(n) => filled = filled.saturating_add(n),
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(SensorError::PcapIo(error.kind())),
            }
        }
        let [a0, a1, a2, a3, b0, b1, b2, b3, c0, c1, c2, c3, d0, d1, d2, d3] = header;
        let secs = self.word([a0, a1, a2, a3]);
        let frac = self.word([b0, b1, b2, b3]);
        let cap_len = self.word([c0, c1, c2, c3]);
        let orig_len = self.word([d0, d1, d2, d3]);

        let frac_limit = if self.nanos { 1_000_000_000 } else { 1_000_000 };
        if frac >= frac_limit || cap_len > orig_len || cap_len > self.snaplen
            || usize::try_from(cap_len).map_or(true, |len| len > MAX_FRAME_BYTES)
        {
            return Err(SensorError::PcapBadRecord);
        }
        let frac_ns = if self.nanos { u64::from(frac) } else { u64::from(frac).saturating_mul(1_000) };
        let ts_ns = u64::from(secs).saturating_mul(1_000_000_000).saturating_add(frac_ns);

        buf.resize(cap_len as usize, 0);
        read_exact_or(&mut self.reader, buf, SensorError::PcapTruncated)?;
        if self.link_type == LinkType::LinuxSll2 && buf.len() >= 20 {
            // The recorded index only separates flows inside this unverified replay.
            self.current_link = be32(buf, 4).filter(|index| *index != 0);
        }
        self.frames = self.frames.saturating_add(1);
        Ok(Some(FrameMeta { ts_ns, orig_len, cap_len }))
    }

    fn link_type(&self) -> LinkType { self.link_type }

    fn capture_scope(&self) -> CaptureScope { self.scope }

    fn link_label(&self) -> Option<u32> { self.current_link }
}

/// An in-memory source used by tests and fixtures. It reports `stats` only when given some.
#[derive(Default)]
pub struct MemorySource {
    frames: VecDeque<(FrameMeta, Vec<u8>, Option<u32>)>,
    stats: Option<SourceStats>,
    current_link: Option<u32>,
}

impl std::fmt::Debug for MemorySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemorySource").field("frames", &self.frames.len()).finish_non_exhaustive()
    }
}

impl MemorySource {
    /// Empty source.
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue one frame with the given timestamp; the captured length is the data length.
    pub fn push(&mut self, ts_ns: u64, data: Vec<u8>) {
        self.push_inner(ts_ns, data, None);
    }

    /// Queue one frame captured on the link labelled `link` (non-zero).
    pub fn push_on_link(&mut self, ts_ns: u64, link: u32, data: Vec<u8>) {
        self.push_inner(ts_ns, data, Some(link).filter(|l| *l != 0));
    }

    fn push_inner(&mut self, ts_ns: u64, data: Vec<u8>, link: Option<u32>) {
        let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
        self.frames.push_back((FrameMeta { ts_ns, orig_len: len, cap_len: len }, data, link));
    }

    /// Set the counters this source will report.
    pub fn set_stats(&mut self, stats: SourceStats) {
        self.stats = Some(stats);
    }
}

impl PacketSource for MemorySource {
    fn next_frame(&mut self, buf: &mut Vec<u8>) -> Result<Option<FrameMeta>, SensorError> {
        buf.clear();
        self.current_link = None;
        match self.frames.pop_front() {
            None => Ok(None),
            Some((meta, data, link)) => {
                self.current_link = link;
                if data.len() > MAX_FRAME_BYTES {
                    return Err(SensorError::PcapBadRecord);
                }
                buf.extend_from_slice(&data);
                Ok(Some(meta))
            }
        }
    }

    fn stats(&self) -> Option<SourceStats> {
        self.stats
    }

    fn link_label(&self) -> Option<u32> {
        self.current_link
    }
}

/// Live Linux capture, bound to one Ethernet interface with own-MAC/IP classic BPF.
/// Uses a 65,600-byte snaplen (a whole receive-offload frame) and the kernel default receive buffer
/// (no promiscuity).
/// PACKET_STATISTICS reset deltas accumulate into checked u64 session counters.
/// VLAN/offload and hardware timestamp parity remain unqualified; timestamps are
/// userspace receive time. A timeout is idle, and the pipeline still drives timers.
/// Request stop from a signal-waiting thread via [`Self::stop_handle`]; admission
/// ends within one 100 ms poll, then the pipeline finalizes accepted flows.
/// Each read goes into one snaplen-sized scratch buffer, zeroed once at open; the frame's bytes
/// are copied out and only those bytes are wiped. (Resizing the caller's buffer to the snaplen
/// zeroed 64 KiB on every read, and wiping it again after an idle poll.) The scratch
/// buffer is the one fixed 65,600-byte allocation this adds; the caller's buffer grows only to the
/// largest frame seen.
const STATS_POLL_STRIDE: u32 = 64;

#[derive(Debug)]
pub struct AfPacketSource {
    capture: spud_sys::Capture,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    idle: bool,
    stats: SourceStats,
    frames_since_stats: u32,
    link: u32,
    scratch: Scratch,
}

/// The read buffer. Its `Debug` shows the length only, never the bytes.
struct Scratch(Vec<u8>);

impl std::fmt::Debug for Scratch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Scratch({} bytes)", self.0.len())
    }
}

/// Copy the first `wire.min(scratch.len())` bytes of `scratch` into `buf` (cleared first), then
/// wipe exactly those bytes in `scratch`. Returns the number copied.
fn take_frame(scratch: &mut [u8], wire: usize, buf: &mut Vec<u8>) -> usize {
    buf.clear();
    let n = wire.min(scratch.len());
    if let Some(used) = scratch.get_mut(..n) {
        buf.extend_from_slice(used);
        used.fill(0);
    }
    n
}

/// Stable non-zero link label for an interface name (FNV-1a). It is an opaque scope label, not
/// an interface index and not an identity; a collision is possible but needs two names that hash alike.
pub fn interface_label(name: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in name.bytes() {
        hash = (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193);
    }
    hash.max(1)
}

impl AfPacketSource {
    /// Open only the named interface. Requires CAP_NET_RAW, never NET_ADMIN.
    pub fn open(interface: &str) -> Result<Self, SensorError> {
        Self::open_inner(interface, false)
    }
    /// Open only the named interface with the opt-in L2 anomaly BPF filter (ARP, broadcast IPv4
    /// DHCP replies, and multicast IPv6 Router Advertisements in addition to own-MAC IPv4/IPv6).
    /// Still requires CAP_NET_RAW only, never promiscuous mode or NET_ADMIN.
    pub fn open_with_l2(interface: &str) -> Result<Self, SensorError> {
        Self::open_inner(interface, true)
    }
    fn open_inner(interface: &str, include_l2: bool) -> Result<Self, SensorError> {
        let capture = if include_l2 {
            spud_sys::Capture::open_with_l2(interface)
        } else {
            spud_sys::Capture::open(interface)
        }
        .map_err(|_| SensorError::LiveCapture)?;
        Ok(Self {
            capture,
            stop: Default::default(),
            idle: false,
            stats: SourceStats::default(),
            frames_since_stats: STATS_POLL_STRIDE,
            link: interface_label(interface),
            scratch: Scratch(vec![0; spud_sys::SNAPLEN]),
        })
    }
    /// Effective kernel socket buffer accounting limit, without changing system limits.
    pub fn receive_buffer_bytes(&self) -> Result<u32, SensorError> {
        self.capture.receive_buffer_bytes().map_err(|_| SensorError::LiveCapture)
    }
    /// MAC snapshot used by both the socket filter and the pipeline configuration.
    pub fn own_mac(&self) -> crate::decode::MacAddr { crate::decode::MacAddr(self.capture.mac()) }
    /// Set true to stop; a stop is permanent for this capture session.
    pub fn stop_handle(&self) -> std::sync::Arc<std::sync::atomic::AtomicBool> { self.stop.clone() }
}
impl PacketSource for AfPacketSource {
    fn next_frame(&mut self, buf: &mut Vec<u8>) -> Result<Option<FrameMeta>, SensorError> {
        use std::sync::atomic::Ordering;
        buf.fill(0);
        buf.clear();
        self.idle = false;
        let stopping = self.stop.load(Ordering::Acquire);
        let result = if stopping {
            Ok(None)
        } else {
            self.capture.read_with_timestamp(&mut self.scratch.0, 100)
        };
        let need_stats = stopping
            || result.is_err()
            || matches!(result, Ok(None))
            || self.frames_since_stats >= STATS_POLL_STRIDE;
        if need_stats {
            let Ok(stats) = self.capture.statistics() else {
                // Whatever the read left in the buffer is wiped before the error goes up.
                self.scratch.0.fill(0);
                return Err(SensorError::LiveCapture);
            };
            self.stats = SourceStats { received: stats.received, dropped: stats.dropped, link: stats.received };
            self.frames_since_stats = 0;
        }
        let read = match result {
            Ok(read) => read,
            Err(_) => {
                // A failed read may have written part of a frame: wipe the whole buffer once.
                self.scratch.0.fill(0);
                return Err(SensorError::LiveCapture);
            }
        };
        if self.stop.load(Ordering::Acquire) {
            if let Some((wire, _)) = read {
                take_frame(&mut self.scratch.0, wire, buf);
            }
            buf.fill(0);
            buf.clear();
            return Ok(None);
        }
        match read {
            None => {
                self.idle = true;
                Ok(None)
            }
            Some((wire, kernel_ts_ns)) => {
                self.frames_since_stats = self.frames_since_stats.saturating_add(1);
                take_frame(&mut self.scratch.0, wire, buf);
                let ts_ns = match kernel_ts_ns {
                    Some(ts) => ts,
                    None => {
                        let ts = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map_err(|_| SensorError::LiveCapture)?;
                        u64::try_from(ts.as_nanos()).map_err(|_| SensorError::LiveCapture)?
                    }
                };
                Ok(Some(FrameMeta {
                    ts_ns,
                    orig_len: u32::try_from(wire).map_err(|_| SensorError::LiveCapture)?,
                    cap_len: buf.len() as u32,
                }))
            }
        }
    }
    fn poll_each_frame(&self) -> bool { true }
    fn idle(&self) -> bool { self.idle }
    fn stats(&self) -> Option<SourceStats> { Some(self.stats) }
    fn link_label(&self) -> Option<u32> { Some(self.link) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn pcap(magic: u32, big: bool, link: u32, records: &[(u32, u32, Vec<u8>, u32)]) -> Vec<u8> {
        let w = |v: u32| if big { v.to_be_bytes() } else { v.to_le_bytes() };
        let mut out = Vec::new();
        out.extend_from_slice(&magic.to_le_bytes());
        out.extend_from_slice(&if big { 2u16.to_be_bytes() } else { 2u16.to_le_bytes() });
        out.extend_from_slice(&if big { 4u16.to_be_bytes() } else { 4u16.to_le_bytes() });
        out.extend_from_slice(&w(0));
        out.extend_from_slice(&w(0));
        out.extend_from_slice(&w(65_535));
        out.extend_from_slice(&w(link));
        for (s, f, data, orig) in records {
            out.extend_from_slice(&w(*s));
            out.extend_from_slice(&w(*f));
            out.extend_from_slice(&w(data.len() as u32));
            out.extend_from_slice(&w(*orig));
            out.extend_from_slice(data);
        }
        out
    }

    #[test]
    fn reads_all_four_magics() {
        for (magic, big, nanos) in [
            (0xa1b2_c3d4u32, false, false),
            (0xd4c3_b2a1, true, false),
            (0xa1b2_3c4d, false, true),
            (0x4d3c_b2a1, true, true),
        ] {
            let bytes = pcap(magic, big, 1, &[(10, 7, vec![1, 2, 3], 9)]);
            let mut reader = PcapReader::new(&bytes[..]).unwrap();
            let mut buf = Vec::new();
            let meta = reader.next_frame(&mut buf).unwrap().unwrap();
            assert_eq!(buf, vec![1, 2, 3]);
            assert_eq!(meta.orig_len, 9);
            assert_eq!(meta.cap_len, 3);
            let expected = 10_000_000_000u64 + if nanos { 7 } else { 7_000 };
            assert_eq!(meta.ts_ns, expected);
            assert!(reader.next_frame(&mut buf).unwrap().is_none());
            assert_eq!(reader.frames_read(), 1);
        }
    }

    #[test]
    fn rejects_bad_headers_and_records() {
        assert_eq!(PcapReader::new(&[0u8; 10][..]).unwrap_err(), SensorError::PcapBadHeader);
        assert_eq!(PcapReader::new(&[0u8; 24][..]).unwrap_err(), SensorError::PcapBadHeader);
        let linux_sll = pcap(0xa1b2_c3d4, false, 113, &[]);
        assert_eq!(PcapReader::new(&linux_sll[..]).unwrap_err(), SensorError::PcapUnsupportedLink);

        let bad_frac = pcap(0xa1b2_c3d4, false, 1, &[(1, 1_000_000, vec![0], 1)]);
        let mut reader = PcapReader::new(&bad_frac[..]).unwrap();
        assert_eq!(reader.next_frame(&mut Vec::new()).unwrap_err(), SensorError::PcapBadRecord);

        let mut huge = pcap(0xa1b2_c3d4, false, 1, &[(1, 0, vec![], 0)]);
        let off = 24 + 8;
        huge[off..off + 4].copy_from_slice(&(MAX_FRAME_BYTES as u32 + 1).to_le_bytes());
        let mut reader = PcapReader::new(&huge[..]).unwrap();
        assert_eq!(reader.next_frame(&mut Vec::new()).unwrap_err(), SensorError::PcapBadRecord);
    }

    #[test]
    fn torn_records_differ_from_clean_eof() {
        let full = pcap(0xa1b2_c3d4, false, 1, &[(1, 0, vec![9; 20], 20)]);
        for cut in [24 + 5, 24 + 16 + 3] {
            let mut reader = PcapReader::new(&full[..cut]).unwrap();
            assert_eq!(reader.next_frame(&mut Vec::new()).unwrap_err(), SensorError::PcapTruncated);
        }
        let mut reader = PcapReader::new(&full[..24]).unwrap();
        assert!(reader.next_frame(&mut Vec::new()).unwrap().is_none());
    }

    #[test]
    fn stats_absent_means_unobservable() {
        let bytes = pcap(0xa1b2_c3d4, false, 1, &[]);
        let reader = PcapReader::new(&bytes[..]).unwrap();
        assert!(reader.stats().is_none());
        let mut memory = MemorySource::new();
        assert!(memory.stats().is_none());
        memory.set_stats(SourceStats { received: 5, dropped: 1, link: 5 });
        assert_eq!(memory.stats().unwrap().dropped, 1);
    }

    /// The frame is copied out and only its bytes are wiped in the read buffer.
    #[test]
    fn take_frame_copies_and_wipes_only_the_used_bytes() {
        let mut scratch = vec![0u8; 16];
        scratch[..5].copy_from_slice(b"hello");
        let mut buf = vec![9u8; 3];
        assert_eq!(take_frame(&mut scratch, 5, &mut buf), 5);
        assert_eq!(buf, b"hello");
        assert!(scratch.iter().all(|b| *b == 0), "the used bytes are wiped");
        // A wire length past the buffer (MSG_TRUNC) copies only what was captured.
        scratch.fill(7);
        assert_eq!(take_frame(&mut scratch, 100, &mut buf), 16);
        assert_eq!(buf.len(), 16);
        assert!(scratch.iter().all(|b| *b == 0));
        assert_eq!(format!("{:?}", Scratch(vec![1, 2, 3])), "Scratch(3 bytes)");
    }

    #[test]
    fn live_backend_rejects_invalid_interface_without_opening_socket() {
        assert_eq!(AfPacketSource::open("").unwrap_err().code(), "live_capture_failure");
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            if let Ok(mut reader) = PcapReader::new(&bytes[..]) {
                let mut buf = Vec::new();
                for _ in 0..8 {
                    match reader.next_frame(&mut buf) {
                        Ok(Some(meta)) => prop_assert_eq!(buf.len(), meta.cap_len as usize),
                        _ => break,
                    }
                }
            }
        }

        #[test]
        fn valid_files_round_trip(frames in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..64), 0..6)) {
            let records: Vec<(u32, u32, Vec<u8>, u32)> =
                frames.iter().enumerate().map(|(i, f)| (i as u32, 5, f.clone(), f.len() as u32)).collect();
            let bytes = pcap(0xa1b2_3c4d, false, 1, &records);
            let mut reader = PcapReader::new(&bytes[..]).unwrap();
            let mut buf = Vec::new();
            for frame in &frames {
                prop_assert!(reader.next_frame(&mut buf).unwrap().is_some());
                prop_assert_eq!(&buf, frame);
            }
            prop_assert!(reader.next_frame(&mut buf).unwrap().is_none());
        }
    }
}
