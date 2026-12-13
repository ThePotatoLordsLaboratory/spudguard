//! Ethernet / IPv4 / IPv6 / TCP / UDP / ICMP decoding with the own-MAC scope filter.
//!
//! Every frame is untrusted. Work per frame is bounded by the frame length (itself bounded
//! by [`crate::source::MAX_FRAME_BYTES`]). An IPv6 extension-header chain is first walked by this
//! crate's own checked code, limited to 16 headers / 2,048 bytes; only an intact, unfragmented
//! chain goes on to `etherparse`'s lax slicers (never to its extension-header iterator, which
//! reads out of range on a chain that did not validate). Nothing is allocated and no payload
//! byte is copied.
//!
//! Fragments are refused before anything after the IP header is read, so fragment bytes are never
//! taken for ports. ICMP belongs to IPv4 and ICMPv6 to IPv6; the other pairing is unsupported. An
//! IPv4-mapped IPv6 address (`::ffff:0:0/96`) on the wire stays IPv6: it is never rewritten to,
//! or merged with, the IPv4 address it embeds.
//!
//! Scope mirrors the pilot's capture filter `ether host <MAC> and (ip or ip6)`: Ethernet
//! source *or* destination equals the configured MAC and the outer EtherType is IPv4 or
//! IPv6. The pilot's filter does not match VLAN-tagged frames without a `vlan` qualifier;
//! this decoder goes further and decodes up to two tags (802.1Q / 802.1ad / 0x9100) so that
//! tagged traffic is not silently missing, and returns the VLAN ids in [`Decoded::vlan`] so the
//! flow key can keep different VLANs apart. A tagged frame that cannot be decoded (more than two
//! tags, or an inner EtherType that is not IPv4/IPv6) is still counted as [`Skip::VlanTagged`].
//! Checksums are never verified (the pilot ran with `-C`).

use crate::error::SensorError;
use crate::ipv6ext;
use crate::source::LinkType;
use crate::util::{be16, be32};
use etherparse::err::Layer;
use etherparse::{
    EtherType, Ethernet2HeaderSlice, LaxNetSlice, LaxSlicedPacket, TransportSlice, ip_number,
};
use std::net::IpAddr;

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86dd;
const ETHERTYPES_VLAN: [u16; 3] = [0x8100, 0x88a8, 0x9100];
const ETHERNET_HEADER: usize = 14;
const VLAN_TAG_BYTES: usize = 4;
const UDP_HEADER: usize = 8;
/// Most stacked VLAN tags decoded (802.1ad outer plus 802.1Q inner).
pub const MAX_VLAN_TAGS: usize = 2;
/// Maximum IPv6 extension-header bytes and header count accepted (Rust design limits).
pub const MAX_EXT_BYTES: usize = 2_048;
/// Maximum IPv6 extension headers accepted.
pub const MAX_EXT_HEADERS: usize = 16;

/// The host interface's MAC address (observation scope, never an authenticated identity).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    /// Parse the pilot's exact form: six lowercase hex octets separated by colons.
    pub fn parse(text: &str) -> Result<MacAddr, SensorError> {
        let mut out = [0u8; 6];
        let mut parts = text.split(':');
        for slot in &mut out {
            let part = parts.next().ok_or(SensorError::InvalidMac)?;
            if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
                return Err(SensorError::InvalidMac);
            }
            *slot = u8::from_str_radix(part, 16).map_err(|_| SensorError::InvalidMac)?;
        }
        if parts.next().is_some() {
            return Err(SensorError::InvalidMac);
        }
        Ok(MacAddr(out))
    }
}

/// Why a frame produced no packet. Each reason has its own health counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Skip {
    /// Neither Ethernet source nor destination is the configured MAC (out of scope).
    NotOwnMac,
    /// The EtherType is not IPv4/IPv6 (out of scope).
    NotIpEthertype,
    /// 802.1Q / 802.1ad tagged and not decodable: more than two tags, or the inner EtherType is
    /// not IPv4/IPv6. Decodable tagged frames are decoded and counted as `vlan_decoded`.
    VlanTagged,
    /// Frame shorter than its declared link header (capture damage).
    TruncatedFrame,
    /// Link header has invalid reserved fields or packet type.
    MalformedLink,
    /// IP header invalid or truncated.
    MalformedIp,
    /// IPv6 extension chain exceeded the 16-header / 2,048-byte limit.
    ExtensionLimit,
    /// IPv6 extension chain runs past the end of the packet (cut by the capture or by a length
    /// field that lies).
    ExtensionTruncated,
    /// Fragmented datagram: reassembly is not implemented, so this is a coverage gap.
    Fragment,
    /// Transport the sensor does not track (for example GRE, ESP, IGMP), IPv6 "no next header",
    /// an IPv6 extension header it does not walk (Mobility, HIP, Shim6), or ICMP of the other IP
    /// family. None of these has ports here, and none is ever given any.
    UnsupportedProtocol,
    /// Transport header cut off by the capture.
    TruncatedTransport,
    /// Transport header invalid.
    MalformedTransport,
}

/// TCP flag bits that matter to the state machine.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct TcpFlags {
    pub syn: bool,
    pub ack: bool,
    pub fin: bool,
    pub rst: bool,
}

/// A decoded TCP segment (payload borrowed from the frame).
#[derive(Clone, Copy)]
pub struct TcpSeg<'a> {
    /// Source port.
    pub sport: u16,
    /// Destination port.
    pub dport: u16,
    /// Sequence number.
    pub seq: u32,
    /// Acknowledgment number (meaningful only with `flags.ack`).
    pub ack: u32,
    /// Flags.
    pub flags: TcpFlags,
    /// Advertised window.
    pub window: u16,
    /// Captured payload bytes.
    pub payload: &'a [u8],
    /// Declared payload bytes missing from the capture (snap truncation).
    pub missing: usize,
}

/// A decoded UDP datagram.
#[derive(Clone, Copy)]
pub struct UdpDgram<'a> {
    /// Source port.
    pub sport: u16,
    /// Destination port.
    pub dport: u16,
    /// Captured payload bytes (bounded by the UDP length field).
    pub payload: &'a [u8],
    /// Declared payload bytes missing from the capture.
    pub missing: usize,
}

impl std::fmt::Debug for TcpSeg<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpSeg").field("payload_len", &self.payload.len()).finish_non_exhaustive()
    }
}

impl std::fmt::Debug for UdpDgram<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpDgram").field("payload_len", &self.payload.len()).finish_non_exhaustive()
    }
}

/// A decoded ICMP / ICMPv6 message (header fields only; nothing of the body is kept).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IcmpMsg {
    /// True for ICMPv6.
    pub v6: bool,
    /// Type byte.
    pub icmp_type: u8,
    /// Code byte.
    pub code: u8,
    /// IP payload length (declared) minus the eight-byte ICMP header, saturating.
    pub body_len: usize,
}

/// Transport layer of a decoded packet.
#[derive(Clone, Copy, Debug)]
pub enum L4<'a> {
    /// TCP segment.
    Tcp(TcpSeg<'a>),
    /// UDP datagram.
    Udp(UdpDgram<'a>),
    /// ICMP / ICMPv6 message.
    Icmp(IcmpMsg),
}

/// VLAN ids carried by a frame, outermost first. `None` means no tag at that depth; a tag with
/// id 0 (priority-tagged) is `Some(0)` and stays distinct from untagged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VlanIds {
    /// Outer tag id (12 bits).
    pub outer: Option<u16>,
    /// Inner tag id (12 bits) for double-tagged frames.
    pub inner: Option<u16>,
}

impl VlanIds {
    /// No tag.
    pub const UNTAGGED: VlanIds = VlanIds { outer: None, inner: None };

    /// True when at least one tag was present.
    pub fn is_tagged(&self) -> bool {
        self.outer.is_some()
    }
}

/// An in-scope, fully decoded packet.
#[derive(Clone, Copy, Debug)]
pub struct Decoded<'a> {
    /// VLAN tags the frame carried.
    pub vlan: VlanIds,
    /// Source IP.
    pub src: IpAddr,
    /// Destination IP.
    pub dst: IpAddr,
    /// Transport.
    pub l4: L4<'a>,
}

fn is_ip_layer(layer: Layer) -> bool {
    !matches!(
        layer,
        Layer::UdpHeader
            | Layer::UdpPayload
            | Layer::TcpHeader
            | Layer::Icmpv4
            | Layer::Icmpv4Timestamp
            | Layer::Icmpv4TimestampReply
            | Layer::Icmpv6
            | Layer::Igmp
    )
}

/// Decode one frame. `Ok` means in scope and fully decoded to the transport header.
pub fn decode<'a>(frame: &'a [u8], own: MacAddr) -> Result<Decoded<'a>, Skip> {
    let eth = Ethernet2HeaderSlice::from_slice(frame).map_err(|_| Skip::TruncatedFrame)?;
    if eth.source() != own.0 && eth.destination() != own.0 {
        return Err(Skip::NotOwnMac);
    }
    decode_ether_payload(frame, ETHERNET_HEADER, eth.ether_type().0)
}

/// Decode only explicitly supplied non-Ethernet captures. The caller must retain their
/// unverified vantage; none of these headers establishes own-host MAC ownership.
/// Layouts follow the public tcpdump LinkType format descriptions, independently of any
/// upstream implementation. Cooked sender addresses and direction are never identities.
pub(crate) fn decode_supplied(frame: &[u8], link_type: LinkType) -> Result<Decoded<'_>, Skip> {
    match link_type {
        LinkType::Ethernet => Err(Skip::MalformedLink), // Requires the own-MAC path above.
        LinkType::LinuxSll => {
            if frame.len() < 16 {
                return Err(Skip::TruncatedFrame);
            }
            let packet_type = be16(frame, 0).ok_or(Skip::TruncatedFrame)?;
            let hardware_type = be16(frame, 2).ok_or(Skip::TruncatedFrame)?;
            let protocol = be16(frame, 14).ok_or(Skip::TruncatedFrame)?;
            decode_cooked(frame, 16, packet_type, hardware_type, protocol)
        }
        LinkType::LinuxSll2 => {
            if frame.len() < 20 {
                return Err(Skip::TruncatedFrame);
            }
            if be16(frame, 2) != Some(0) {
                return Err(Skip::MalformedLink);
            }
            let packet_type = u16::from(*frame.get(10).ok_or(Skip::TruncatedFrame)?);
            let hardware_type = be16(frame, 8).ok_or(Skip::TruncatedFrame)?;
            let protocol = be16(frame, 0).ok_or(Skip::TruncatedFrame)?;
            decode_cooked(frame, 20, packet_type, hardware_type, protocol)
        }
        LinkType::RawIp => {
            let version = frame.first().ok_or(Skip::TruncatedFrame)? >> 4;
            let protocol = match version {
                4 => ETHERTYPE_IPV4,
                6 => ETHERTYPE_IPV6,
                _ => return Err(Skip::MalformedIp),
            };
            decode_ip(frame, protocol, VlanIds::UNTAGGED)
        }
        LinkType::Ipv4 => decode_ip(frame, ETHERTYPE_IPV4, VlanIds::UNTAGGED),
        LinkType::Ipv6 => decode_ip(frame, ETHERTYPE_IPV6, VlanIds::UNTAGGED),
        LinkType::Null { big_endian } => {
            let raw = be32(frame, 0).ok_or(Skip::TruncatedFrame)?;
            decode_loopback(frame, if big_endian { raw } else { raw.swap_bytes() })
        }
        LinkType::Loop => decode_loopback(frame, be32(frame, 0).ok_or(Skip::TruncatedFrame)?),
    }
}

fn decode_loopback(frame: &[u8], family: u32) -> Result<Decoded<'_>, Skip> {
    let protocol = match family {
        2 => ETHERTYPE_IPV4,
        24 | 28 | 30 => ETHERTYPE_IPV6,
        _ => return Err(Skip::NotIpEthertype),
    };
    decode_ip(frame.get(4..).ok_or(Skip::TruncatedFrame)?, protocol, VlanIds::UNTAGGED)
}

fn decode_cooked(frame: &[u8], offset: usize, packet_type: u16, hardware_type: u16, protocol: u16) -> Result<Decoded<'_>, Skip> {
    if packet_type > 4 {
        return Err(Skip::MalformedLink);
    }
    // For these hardware types the protocol field does not designate an IP EtherType.
    // Do not misread a coincidentally matching value as an IP packet.
    if matches!(hardware_type, 770 | 803 | 824) {
        return Err(Skip::UnsupportedProtocol);
    }
    // The sender address may be absent or longer than the fixed eight-byte field; it is
    // deliberately unused. Never invent an Ethernet destination or apply own-MAC scope.
    decode_ether_payload(frame, offset, protocol)
}

fn decode_ether_payload(frame: &[u8], mut offset: usize, mut ether_type: u16) -> Result<Decoded<'_>, Skip> {
    let mut vlan = VlanIds::UNTAGGED;
    let mut tags = 0usize;
    while ETHERTYPES_VLAN.contains(&ether_type) {
        if tags == MAX_VLAN_TAGS {
            return Err(Skip::VlanTagged);
        }
        let Some(&[t0, t1, e0, e1]) = frame.get(offset..offset.saturating_add(VLAN_TAG_BYTES)).and_then(|s| <&[u8; 4]>::try_from(s).ok())
        else {
            return Err(Skip::TruncatedFrame);
        };
        let id = u16::from_be_bytes([t0, t1]) & 0x0fff;
        if tags == 0 { vlan.outer = Some(id) } else { vlan.inner = Some(id) }
        ether_type = u16::from_be_bytes([e0, e1]);
        offset = offset.saturating_add(VLAN_TAG_BYTES);
        tags += 1;
    }
    if ether_type != ETHERTYPE_IPV4 && ether_type != ETHERTYPE_IPV6 {
        return Err(if tags > 0 { Skip::VlanTagged } else { Skip::NotIpEthertype });
    }

    decode_ip(frame.get(offset..).ok_or(Skip::TruncatedFrame)?, ether_type, vlan)
}

fn decode_ip(inner: &[u8], ether_type: u16, vlan: VlanIds) -> Result<Decoded<'_>, Skip> {
    let version = inner.first().ok_or(Skip::MalformedIp)? >> 4;
    if !matches!((ether_type, version), (ETHERTYPE_IPV4, 4) | (ETHERTYPE_IPV6, 6)) {
        return Err(Skip::MalformedIp);
    }
    if ether_type == ETHERTYPE_IPV6 {
        ipv6ext::walk(inner)?;
    }
    let packet = LaxSlicedPacket::from_ether_type(EtherType(ether_type), inner);
    let ip_captured = inner.len();
    let (src, dst, payload, declared_ip_total) = match &packet.net {
        Some(LaxNetSlice::Ipv4(ip)) => {
            let header = ip.header();
            (
                IpAddr::V4(header.source_addr()),
                IpAddr::V4(header.destination_addr()),
                ip.payload(),
                usize::from(header.total_len()),
            )
        }
        Some(LaxNetSlice::Ipv6(ip)) => {
            let header = ip.header();
            (
                IpAddr::V6(header.source_addr()),
                IpAddr::V6(header.destination_addr()),
                ip.payload(),
                40usize.saturating_add(usize::from(header.payload_length())),
            )
        }
        _ => return Err(Skip::MalformedIp),
    };
    // Before the header errors: an IPv4 fragment's bytes can fail to parse as the AH it names.
    if payload.fragmented {
        return Err(Skip::Fragment);
    }
    if let Some((_, layer)) = &packet.stop_err
        && is_ip_layer(*layer)
    {
        return Err(Skip::MalformedIp);
    }
    // Declared bytes the capture cut off (never negative; Ethernet padding is not payload).
    let ip_missing = declared_ip_total.saturating_sub(ip_captured);

    let l4 = match payload.ip_number {
        n if n == ip_number::TCP => match &packet.transport {
            Some(TransportSlice::Tcp(tcp)) => L4::Tcp(TcpSeg {
                sport: tcp.source_port(),
                dport: tcp.destination_port(),
                seq: tcp.sequence_number(),
                ack: tcp.acknowledgment_number(),
                flags: TcpFlags { syn: tcp.syn(), ack: tcp.ack(), fin: tcp.fin(), rst: tcp.rst() },
                window: tcp.window_size(),
                payload: tcp.payload(),
                missing: ip_missing,
            }),
            _ => return Err(transport_failure(&packet)),
        },
        n if n == ip_number::UDP => match &packet.transport {
            Some(TransportSlice::Udp(udp)) => {
                let captured = udp.payload();
                let declared = usize::from(udp.length());
                // The datagram must fit the IP payload. Otherwise its length is a claim nothing
                // supports, and counting it would invent up to 64 KiB for a packet of any size.
                let ip_payload = payload.payload.len().saturating_add(ip_missing);
                if declared > ip_payload || (declared < UDP_HEADER && ip_payload <= usize::from(u16::MAX)) {
                    return Err(Skip::MalformedTransport);
                }
                L4::Udp(UdpDgram {
                    sport: udp.source_port(),
                    dport: udp.destination_port(),
                    payload: captured,
                    missing: declared.saturating_sub(UDP_HEADER).saturating_sub(captured.len()),
                })
            }
            _ => return Err(transport_failure(&packet)),
        },
        n if n == if src.is_ipv6() { ip_number::IPV6_ICMP } else { ip_number::ICMP } => {
            // Read type/code from the raw IP payload so truncated or exotic ICMP bodies
            // still classify; the pilot requires at least eight header bytes.
            let raw = payload.payload;
            let (Some(icmp_type), Some(code)) = (raw.first().copied(), raw.get(1).copied()) else {
                return Err(Skip::TruncatedTransport);
            };
            if raw.len() < 8 {
                return Err(Skip::TruncatedTransport);
            }
            L4::Icmp(IcmpMsg {
                v6: n == ip_number::IPV6_ICMP,
                icmp_type,
                code,
                body_len: raw.len().saturating_add(ip_missing).saturating_sub(8),
            })
        }
        _ => return Err(Skip::UnsupportedProtocol),
    };
    Ok(Decoded { vlan, src, dst, l4 })
}

fn transport_failure(packet: &LaxSlicedPacket<'_>) -> Skip {
    use etherparse::err::packet::SliceError;
    match &packet.stop_err {
        Some((SliceError::Len(_), _)) => Skip::TruncatedTransport,
        Some(_) => Skip::MalformedTransport,
        None => Skip::MalformedTransport,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{Eth, Pkt, Tcp};
    use proptest::prelude::*;

    const OWN: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x01]);

    #[test]
    fn mac_parse_is_strict() {
        assert_eq!(MacAddr::parse("02:00:00:00:00:01").unwrap(), OWN);
        for bad in ["", "02:00:00:00:00", "02:00:00:00:00:01:02", "02:00:00:00:00:0G", "02:00:00:00:00:A1", "0200.0000.0001"]
        {
            assert_eq!(MacAddr::parse(bad), Err(SensorError::InvalidMac), "{bad}");
        }
    }

    #[test]
    fn scope_filter_matches_source_or_destination_mac_only() {
        let to_own = Pkt::tcp_v4(Eth::to(OWN), [192, 0, 2, 9], [192, 0, 2, 1], Tcp::syn(1234, 80, 1)).build();
        let from_own = Pkt::tcp_v4(Eth::from(OWN), [192, 0, 2, 1], [192, 0, 2, 9], Tcp::syn(1234, 80, 1)).build();
        let neither = Pkt::tcp_v4(Eth::between([2, 2, 2, 2, 2, 2], [3, 3, 3, 3, 3, 3]), [1, 1, 1, 1], [2, 2, 2, 2], Tcp::syn(1, 2, 3))
            .build();
        assert!(decode(&to_own, OWN).is_ok());
        assert!(decode(&from_own, OWN).is_ok());
        assert_eq!(decode(&neither, OWN).unwrap_err(), Skip::NotOwnMac);
    }

    #[test]
    fn broadcast_arp_and_vlan_are_out_of_scope() {
        let mut arp = Pkt::tcp_v4(Eth::to(OWN), [1, 1, 1, 1], [2, 2, 2, 2], Tcp::syn(1, 2, 3)).build();
        arp[12] = 0x08;
        arp[13] = 0x06;
        assert_eq!(decode(&arp, OWN).unwrap_err(), Skip::NotIpEthertype);
        let mut vlan = Pkt::tcp_v4(Eth::to(OWN), [1, 1, 1, 1], [2, 2, 2, 2], Tcp::syn(1, 2, 3)).build();
        vlan[12] = 0x81;
        vlan[13] = 0x00;
        assert_eq!(decode(&vlan, OWN).unwrap_err(), Skip::VlanTagged);
        let broadcast = Pkt::tcp_v4(Eth::between([2, 2, 2, 2, 2, 2], [0xff; 6]), [1, 1, 1, 1], [2, 2, 2, 2], Tcp::syn(1, 2, 3)).build();
        assert_eq!(decode(&broadcast, OWN).unwrap_err(), Skip::NotOwnMac);
    }

    #[test]
    fn vlan_tags_decode_with_ids_and_the_inner_packet_is_intact() {
        let plain = Pkt::tcp_v4(Eth::to(OWN), [192, 0, 2, 9], [192, 0, 2, 1], Tcp::syn(1234, 80, 9)).payload(b"hi");
        let f0 = plain.build();
        let untagged = decode(&f0, OWN).unwrap();
        assert_eq!(untagged.vlan, VlanIds::UNTAGGED);
        assert!(!untagged.vlan.is_tagged());

        let f1 = plain.clone().vlan(0x0abc).build();
        let one = decode(&f1, OWN).unwrap();
        assert_eq!(one.vlan, VlanIds { outer: Some(0xabc), inner: None });
        let L4::Tcp(seg) = one.l4 else { panic!("not tcp") };
        assert_eq!((seg.sport, seg.dport, seg.seq, seg.payload, seg.missing), (1234, 80, 9, &b"hi"[..], 0));

        let f2 = plain.clone().tagged(&[(0x88a8, 7), (0x8100, 4094)]).build();
        let two = decode(&f2, OWN).unwrap();
        assert_eq!(two.vlan, VlanIds { outer: Some(7), inner: Some(4094) });

        let f3 = plain.vlan(0).build();
        let zero = decode(&f3, OWN).unwrap();
        assert_eq!(zero.vlan.outer, Some(0), "priority-tagged is tagged");
        assert_ne!(zero.vlan, VlanIds::UNTAGGED);
    }

    #[test]
    fn vlan_truncation_is_missing_bytes_not_a_mislabel() {
        let full = Pkt::tcp_v4(Eth::to(OWN), [1, 1, 1, 1], [2, 2, 2, 2], Tcp::syn(1, 2, 3)).payload(&[7u8; 100]).vlan(5).build();
        let cut = full.get(..full.len() - 60).unwrap();
        let L4::Tcp(seg) = decode(cut, OWN).unwrap().l4 else { panic!("not tcp") };
        assert_eq!((seg.payload.len(), seg.missing), (40, 60), "the tag bytes are not counted as IP bytes");
    }

    #[test]
    fn deep_or_non_ip_tagged_frames_stay_vlan_skips() {
        let base = Pkt::udp_v4(Eth::to(OWN), [1, 1, 1, 1], [2, 2, 2, 2], 1, 2);
        let three = base.clone().tagged(&[(0x88a8, 1), (0x8100, 2), (0x8100, 3)]).build();
        assert_eq!(decode(&three, OWN).unwrap_err(), Skip::VlanTagged);
        let mut arp = base.clone().vlan(5).build();
        arp[16] = 0x08;
        arp[17] = 0x06;
        assert_eq!(decode(&arp, OWN).unwrap_err(), Skip::VlanTagged);
        let mut cut = base.vlan(5).build();
        cut.truncate(15);
        assert_eq!(decode(&cut, OWN).unwrap_err(), Skip::TruncatedFrame);
    }

    #[test]
    fn tcp_fields_decode_and_checksums_are_not_verified() {
        let mut tcp = Tcp::syn(40000, 443, 0xdead_beef);
        tcp.ack = true;
        tcp.ack_no = 7;
        tcp.window = 0;
        let mut frame = Pkt::tcp_v4(Eth::to(OWN), [192, 0, 2, 9], [192, 0, 2, 1], tcp).payload(b"abc").build();
        // Corrupt the TCP checksum and IP header checksum: the pilot ran with -C.
        let len = frame.len();
        frame[len - 7] ^= 0xff;
        frame[24] ^= 0xff;
        let decoded = decode(&frame, OWN).unwrap();
        let L4::Tcp(seg) = decoded.l4 else { panic!("not tcp") };
        assert_eq!((seg.sport, seg.dport, seg.seq, seg.ack), (40000, 443, 0xdead_beef, 7));
        assert!(seg.flags.syn && seg.flags.ack && !seg.flags.fin && !seg.flags.rst);
        assert_eq!(seg.window, 0);
        assert_eq!(seg.payload, b"abc");
        assert_eq!(seg.missing, 0);
    }

    #[test]
    fn ethernet_padding_is_not_payload() {
        let mut frame = Pkt::udp_v4(Eth::to(OWN), [1, 1, 1, 1], [2, 2, 2, 2], 5000, 53).payload(b"xy").build();
        frame.extend_from_slice(&[0u8; 20]);
        let L4::Udp(udp) = decode(&frame, OWN).unwrap().l4 else { panic!("not udp") };
        assert_eq!(udp.payload, b"xy");
        assert_eq!(udp.missing, 0);
    }

    #[test]
    fn truncated_capture_reports_missing_bytes() {
        let full = Pkt::tcp_v4(Eth::to(OWN), [1, 1, 1, 1], [2, 2, 2, 2], Tcp::syn(1, 2, 3)).payload(&[7u8; 100]).build();
        let cut = full.get(..full.len() - 60).unwrap();
        let L4::Tcp(seg) = decode(cut, OWN).unwrap().l4 else { panic!("not tcp") };
        assert_eq!(seg.payload.len(), 40);
        assert_eq!(seg.missing, 60);
    }

    #[test]
    fn icmp_needs_eight_header_bytes() {
        let ok = Pkt::icmp_v4(Eth::to(OWN), [1, 1, 1, 1], [2, 2, 2, 2], 8, 0).payload(&[0u8; 4]).build();
        let L4::Icmp(msg) = decode(&ok, OWN).unwrap().l4 else { panic!("not icmp") };
        assert_eq!((msg.v6, msg.icmp_type, msg.code, msg.body_len), (false, 8, 0, 4));
        let short = Pkt::icmp_v4(Eth::to(OWN), [1, 1, 1, 1], [2, 2, 2, 2], 8, 0).raw_l4(&[8, 0, 0, 0]).build();
        assert_eq!(decode(&short, OWN).unwrap_err(), Skip::TruncatedTransport);
        let v6 = Pkt::icmp_v6(Eth::to(OWN), [1; 16], [2; 16], 128, 0).payload(&[1u8; 16]).build();
        let L4::Icmp(msg6) = decode(&v6, OWN).unwrap().l4 else { panic!("not icmp6") };
        assert_eq!((msg6.v6, msg6.icmp_type, msg6.body_len), (true, 128, 16));
    }

    #[test]
    fn ipv4_fragments_are_a_counted_gap_not_a_decode() {
        let mut frame = Pkt::udp_v4(Eth::to(OWN), [1, 1, 1, 1], [2, 2, 2, 2], 1, 2).payload(b"zz").build();
        frame[20] = 0x20; // more-fragments flag
        assert_eq!(decode(&frame, OWN).unwrap_err(), Skip::Fragment);
    }

    #[test]
    fn unknown_protocol_and_bad_ihl() {
        let mut frame = Pkt::udp_v4(Eth::to(OWN), [1, 1, 1, 1], [2, 2, 2, 2], 1, 2).build();
        frame[23] = 47; // GRE
        assert_eq!(decode(&frame, OWN).unwrap_err(), Skip::UnsupportedProtocol);
        let mut bad = Pkt::udp_v4(Eth::to(OWN), [1, 1, 1, 1], [2, 2, 2, 2], 1, 2).build();
        bad[14] = 0x42; // IHL 2
        assert_eq!(decode(&bad, OWN).unwrap_err(), Skip::MalformedIp);
    }

    #[test]
    fn ipv6_extension_chain_is_bounded() {
        let ok = Pkt::tcp_v6_exts(Eth::to(OWN), [1; 16], [2; 16], Tcp::syn(1, 2, 3), &[(0, 0), (60, 1)]).build();
        assert!(decode(&ok, OWN).is_ok());
        // Two maximum-size extension headers (2,048 bytes each) exceed the 2,048-byte limit.
        let big = Pkt::tcp_v6_exts(Eth::to(OWN), [1; 16], [2; 16], Tcp::syn(1, 2, 3), &[(0, 255), (60, 255)]).build();
        assert_eq!(decode(&big, OWN).unwrap_err(), Skip::ExtensionLimit);
    }

    #[test]
    fn ipv6_decodes_and_keeps_family() {
        let v6 = Pkt::tcp_v6(Eth::to(OWN), [1; 16], [2; 16], Tcp::syn(1, 2, 3)).build();
        let decoded = decode(&v6, OWN).unwrap();
        assert!(decoded.src.is_ipv6() && decoded.dst.is_ipv6());
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ = decode(&bytes, OWN);
        }

        #[test]
        fn arbitrary_bytes_after_a_valid_ethernet_header_never_panic(
            tail in proptest::collection::vec(any::<u8>(), 0..2048), v6 in any::<bool>(),
        ) {
            let mut frame = vec![0, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 1];
            if v6 { frame.extend_from_slice(&[0x86, 0xdd]); } else { frame.extend_from_slice(&[0x08, 0x00]); }
            frame.extend_from_slice(&tail);
            let _ = decode(&frame, OWN);
        }

        #[test]
        fn tagged_frames_with_arbitrary_tails_never_panic(
            tail in proptest::collection::vec(any::<u8>(), 0..512), tpid in 0usize..3, depth in 1usize..4,
        ) {
            let mut frame = vec![0, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 1];
            for _ in 0..depth { frame.extend_from_slice(&[[0x81u8, 0x00], [0x88, 0xa8], [0x91, 0x00]][tpid]); frame.extend_from_slice(&[0, 5]); }
            frame.extend_from_slice(&[0x08, 0x00]);
            frame.extend_from_slice(&tail);
            let _ = decode(&frame, OWN);
        }

        #[test]
        fn mutated_valid_packets_never_panic(flips in proptest::collection::vec((0usize..120, any::<u8>()), 0..8), cut in 0usize..140) {
            let mut frame = Pkt::tcp_v4(Eth::to(OWN), [1, 1, 1, 1], [2, 2, 2, 2], Tcp::syn(1, 2, 3)).payload(&[1u8; 40]).build();
            for (index, value) in flips {
                if let Some(byte) = frame.get_mut(index) { *byte = value; }
            }
            frame.truncate(cut.max(1));
            let _ = decode(&frame, OWN);
        }
    }
}
