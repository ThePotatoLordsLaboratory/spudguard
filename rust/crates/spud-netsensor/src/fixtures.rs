//! Hand-built packet fixtures (test and range-qualification support).
//!
//! Frames are assembled byte by byte from documentation-only addresses and synthetic MACs,
//! independently of the decoder under test. Checksums are written as zero: the sensor does
//! not verify them (the pilot ran with `-C`). Nothing here reads a clock or the network.

use crate::decode::MacAddr;

/// A synthetic peer MAC (locally administered).
pub const PEER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x99];

/// Ethernet addressing for one frame.
#[derive(Clone, Copy, Debug)]
pub struct Eth {
    src: [u8; 6],
    dst: [u8; 6],
}

impl Eth {
    /// A frame addressed to `mac` (from the synthetic peer).
    pub fn to(mac: MacAddr) -> Eth {
        Eth { src: PEER_MAC, dst: mac.0 }
    }

    /// A frame sent from `mac` (to the synthetic peer).
    pub fn from(mac: MacAddr) -> Eth {
        Eth { src: mac.0, dst: PEER_MAC }
    }

    /// Explicit addressing.
    pub fn between(src: [u8; 6], dst: [u8; 6]) -> Eth {
        Eth { src, dst }
    }
}

/// TCP header fields.
#[derive(Clone, Copy, Debug)]
#[allow(missing_docs)]
pub struct Tcp {
    pub sport: u16,
    pub dport: u16,
    pub seq: u32,
    pub ack_no: u32,
    pub window: u16,
    pub syn: bool,
    pub ack: bool,
    pub fin: bool,
    pub rst: bool,
}

impl Tcp {
    /// A pure SYN.
    pub fn syn(sport: u16, dport: u16, seq: u32) -> Tcp {
        Tcp { sport, dport, seq, ack_no: 0, window: 64_240, syn: true, ack: false, fin: false, rst: false }
    }

    /// Build from flag letters `S`, `A`, `F`, `R`.
    pub fn new(sport: u16, dport: u16, seq: u32, ack_no: u32, flags: &str) -> Tcp {
        Tcp {
            sport,
            dport,
            seq,
            ack_no,
            window: 64_240,
            syn: flags.contains('S'),
            ack: flags.contains('A'),
            fin: flags.contains('F'),
            rst: flags.contains('R'),
        }
    }

    fn header(&self) -> Vec<u8> {
        let mut h = Vec::with_capacity(20);
        h.extend_from_slice(&self.sport.to_be_bytes());
        h.extend_from_slice(&self.dport.to_be_bytes());
        h.extend_from_slice(&self.seq.to_be_bytes());
        h.extend_from_slice(&self.ack_no.to_be_bytes());
        h.push(0x50); // data offset 5 words
        let flags = u8::from(self.fin) | (u8::from(self.syn) << 1) | (u8::from(self.rst) << 2) | (u8::from(self.ack) << 4);
        h.push(flags);
        h.extend_from_slice(&self.window.to_be_bytes());
        h.extend_from_slice(&[0, 0, 0, 0]); // checksum, urgent pointer
        h
    }
}

#[derive(Clone, Debug)]
enum Net {
    V4 { src: [u8; 4], dst: [u8; 4] },
    V6 { src: [u8; 16], dst: [u8; 16], exts: Vec<(u8, u8)> },
}

#[derive(Clone, Debug)]
enum Transport {
    Tcp(Tcp),
    Udp { sport: u16, dport: u16 },
    Icmp { icmp_type: u8, code: u8, v6: bool },
}

/// One frame under construction.
#[derive(Clone, Debug)]
pub struct Pkt {
    eth: Eth,
    net: Net,
    transport: Transport,
    payload: Vec<u8>,
    raw_l4: Option<Vec<u8>>,
    vlan_tags: Vec<(u16, u16)>,
}

impl Pkt {
    fn new(eth: Eth, net: Net, transport: Transport) -> Pkt {
        Pkt { eth, net, transport, payload: Vec::new(), raw_l4: None, vlan_tags: Vec::new() }
    }

    /// IPv4 + TCP.
    pub fn tcp_v4(eth: Eth, src: [u8; 4], dst: [u8; 4], tcp: Tcp) -> Pkt {
        Pkt::new(eth, Net::V4 { src, dst }, Transport::Tcp(tcp))
    }

    /// IPv6 + TCP.
    pub fn tcp_v6(eth: Eth, src: [u8; 16], dst: [u8; 16], tcp: Tcp) -> Pkt {
        Pkt::new(eth, Net::V6 { src, dst, exts: Vec::new() }, Transport::Tcp(tcp))
    }

    /// IPv6 + extension headers (`(type, hdr_ext_len)` pairs; each is `(len + 1) * 8` bytes) + TCP.
    pub fn tcp_v6_exts(eth: Eth, src: [u8; 16], dst: [u8; 16], tcp: Tcp, exts: &[(u8, u8)]) -> Pkt {
        Pkt::new(eth, Net::V6 { src, dst, exts: exts.to_vec() }, Transport::Tcp(tcp))
    }

    /// IPv4 + UDP.
    pub fn udp_v4(eth: Eth, src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Pkt {
        Pkt::new(eth, Net::V4 { src, dst }, Transport::Udp { sport, dport })
    }

    /// IPv6 + UDP.
    pub fn udp_v6(eth: Eth, src: [u8; 16], dst: [u8; 16], sport: u16, dport: u16) -> Pkt {
        Pkt::new(eth, Net::V6 { src, dst, exts: Vec::new() }, Transport::Udp { sport, dport })
    }

    /// IPv4 + ICMP.
    pub fn icmp_v4(eth: Eth, src: [u8; 4], dst: [u8; 4], icmp_type: u8, code: u8) -> Pkt {
        Pkt::new(eth, Net::V4 { src, dst }, Transport::Icmp { icmp_type, code, v6: false })
    }

    /// IPv6 + ICMPv6.
    pub fn icmp_v6(eth: Eth, src: [u8; 16], dst: [u8; 16], icmp_type: u8, code: u8) -> Pkt {
        Pkt::new(eth, Net::V6 { src, dst, exts: Vec::new() }, Transport::Icmp { icmp_type, code, v6: true })
    }

    /// Insert VLAN tags after the MAC addresses, outermost first, as `(TPID, VLAN id)` pairs
    /// (for example `(0x8100, 10)`, or `(0x88a8, 20), (0x8100, 10)` for QinQ).
    #[must_use]
    pub fn tagged(mut self, tags: &[(u16, u16)]) -> Pkt {
        self.vlan_tags = tags.to_vec();
        self
    }

    /// One 802.1Q tag.
    #[must_use]
    pub fn vlan(self, id: u16) -> Pkt {
        self.tagged(&[(0x8100, id)])
    }

    /// Set the transport payload.
    #[must_use]
    pub fn payload(mut self, payload: &[u8]) -> Pkt {
        self.payload = payload.to_vec();
        self
    }

    /// Replace the whole transport segment with raw bytes (to build malformed packets).
    #[must_use]
    pub fn raw_l4(mut self, bytes: &[u8]) -> Pkt {
        self.raw_l4 = Some(bytes.to_vec());
        self
    }

    fn l4_bytes(&self) -> Vec<u8> {
        if let Some(raw) = &self.raw_l4 {
            return raw.clone();
        }
        let mut out = match &self.transport {
            Transport::Tcp(tcp) => tcp.header(),
            Transport::Udp { sport, dport } => {
                let mut h = Vec::with_capacity(8);
                h.extend_from_slice(&sport.to_be_bytes());
                h.extend_from_slice(&dport.to_be_bytes());
                let len = u16::try_from(8 + self.payload.len()).unwrap_or(u16::MAX);
                h.extend_from_slice(&len.to_be_bytes());
                h.extend_from_slice(&[0, 0]);
                h
            }
            Transport::Icmp { icmp_type, code, .. } => vec![*icmp_type, *code, 0, 0, 0, 0, 0, 0],
        };
        out.extend_from_slice(&self.payload);
        out
    }

    fn proto_number(&self) -> u8 {
        match &self.transport {
            Transport::Tcp(_) => 6,
            Transport::Udp { .. } => 17,
            Transport::Icmp { v6: false, .. } => 1,
            Transport::Icmp { v6: true, .. } => 58,
        }
    }

    /// Assemble the frame.
    pub fn build(&self) -> Vec<u8> {
        let l4 = self.l4_bytes();
        let proto = self.proto_number();
        let mut frame = Vec::with_capacity(64 + l4.len());
        frame.extend_from_slice(&self.eth.dst);
        frame.extend_from_slice(&self.eth.src);
        for (tpid, id) in &self.vlan_tags {
            frame.extend_from_slice(&tpid.to_be_bytes());
            frame.extend_from_slice(&(id & 0x0fff).to_be_bytes());
        }
        match &self.net {
            Net::V4 { src, dst } => {
                frame.extend_from_slice(&[0x08, 0x00]);
                let total = u16::try_from(20 + l4.len()).unwrap_or(u16::MAX);
                frame.extend_from_slice(&[0x45, 0]);
                frame.extend_from_slice(&total.to_be_bytes());
                frame.extend_from_slice(&[0, 0, 0, 0, 64, proto, 0, 0]);
                frame.extend_from_slice(src);
                frame.extend_from_slice(dst);
            }
            Net::V6 { src, dst, exts } => {
                frame.extend_from_slice(&[0x86, 0xdd]);
                let ext_bytes: usize = exts.iter().map(|(_, len)| (usize::from(*len) + 1) * 8).sum();
                let payload_len = u16::try_from(ext_bytes + l4.len()).unwrap_or(u16::MAX);
                let first = exts.first().map_or(proto, |(t, _)| *t);
                frame.extend_from_slice(&[0x60, 0, 0, 0]);
                frame.extend_from_slice(&payload_len.to_be_bytes());
                frame.extend_from_slice(&[first, 64]);
                frame.extend_from_slice(src);
                frame.extend_from_slice(dst);
                for (i, (_, len)) in exts.iter().enumerate() {
                    let next = exts.get(i + 1).map_or(proto, |(t, _)| *t);
                    frame.extend_from_slice(&[next, *len]);
                    frame.resize(frame.len() + (usize::from(*len) + 1) * 8 - 2, 0);
                }
            }
        }
        frame.extend_from_slice(&l4);
        frame
    }
}

/// Serialize frames as a classic nanosecond-resolution little-endian pcap file image.
pub fn pcap_nanos(frames: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0xa1b2_3c4du32.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&65_535u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    for (ts_ns, data) in frames {
        let secs = u32::try_from(ts_ns / 1_000_000_000).unwrap_or(u32::MAX);
        let nanos = u32::try_from(ts_ns % 1_000_000_000).unwrap_or(0);
        let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&secs.to_le_bytes());
        out.extend_from_slice(&nanos.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(data);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::SlicedPacket;

    const OWN: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x01]);

    #[test]
    fn fixtures_agree_with_an_independent_parser() {
        // Cross-check the hand-built bytes against etherparse's strict slicer.
        let v4 = Pkt::tcp_v4(Eth::to(OWN), [192, 0, 2, 9], [192, 0, 2, 1], Tcp::new(1234, 80, 7, 9, "SA")).payload(b"hi").build();
        let parsed = SlicedPacket::from_ethernet(&v4).unwrap();
        assert!(parsed.net.as_ref().is_some_and(|n| n.is_ipv4()));
        assert!(matches!(parsed.transport, Some(etherparse::TransportSlice::Tcp(ref t)) if t.syn() && t.ack() && t.payload() == b"hi"));

        let v6 = Pkt::udp_v6(Eth::to(OWN), [1; 16], [2; 16], 5, 6).payload(b"abc").build();
        let parsed = SlicedPacket::from_ethernet(&v6).unwrap();
        assert!(matches!(parsed.transport, Some(etherparse::TransportSlice::Udp(ref u)) if u.payload() == b"abc"));

        let echo = Pkt::icmp_v6(Eth::to(OWN), [1; 16], [2; 16], 128, 0).payload(&[0; 8]).build();
        assert!(SlicedPacket::from_ethernet(&echo).is_ok());

        let exts = Pkt::tcp_v6_exts(Eth::to(OWN), [1; 16], [2; 16], Tcp::syn(1, 2, 3), &[(0, 0), (60, 2)]).build();
        let parsed = SlicedPacket::from_ethernet(&exts).unwrap();
        assert!(matches!(parsed.transport, Some(etherparse::TransportSlice::Tcp(_))));
    }

    #[test]
    fn pcap_image_round_trips_through_the_reader() {
        use crate::source::{PacketSource, PcapReader};
        let frames = vec![(1_700_000_000_123_456_789u64, vec![1, 2, 3]), (1_700_000_001_000_000_000, vec![])];
        let bytes = pcap_nanos(&frames);
        let mut reader = PcapReader::new(&bytes[..]).unwrap();
        let mut buf = Vec::new();
        for (ts, data) in &frames {
            let meta = reader.next_frame(&mut buf).unwrap().unwrap();
            assert_eq!((meta.ts_ns, &buf), (*ts, data));
        }
        assert!(reader.next_frame(&mut buf).unwrap().is_none());
    }
}
