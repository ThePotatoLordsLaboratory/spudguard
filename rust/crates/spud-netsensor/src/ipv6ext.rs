//! Bounded, checked walk of an IPv6 extension-header chain, run before any other IPv6 parsing.
//!
//! The walk reads through checked slices only, allocates nothing and stops at the first of:
//! [`MAX_EXT_HEADERS`] headers, [`MAX_EXT_BYTES`] bytes, the end of the declared (or captured)
//! payload, a fragment header that really fragments, or a next header that is not an extension
//! header it knows. Every step advances by at least eight bytes, so no chain can loop.
//!
//! Why it exists: `etherparse`'s extension-header *iterator* trusts that the whole chain already
//! validated, but its lax slicer hands back the valid prefix of a chain that did not. Iterating
//! such a prefix read past the slice and panicked, so one frame (for example two Hop-by-Hop
//! headers) stopped capture. Nothing in this crate uses that iterator any more: a chain that does
//! not pass here never reaches `etherparse`.
//!
//! It also stops *at* a fragmenting Fragment header (RFC 8200 section 4.5). What follows one at a
//! nonzero offset is the middle of some datagram, so reading it as further headers or as ports
//! would be reading payload. A Fragment header with offset 0 and no more fragments (an "atomic"
//! fragment, RFC 6946) carries a whole datagram and is walked like any other header.

use crate::decode::{MAX_EXT_BYTES, MAX_EXT_HEADERS, Skip};
use crate::util::{be16, byte_at};

const IPV6_HEADER: usize = 40;
/// Largest payload the 16-bit length field can declare.
const MAX_DECLARED_PAYLOAD: usize = 65_535;

const HOP_BY_HOP: u8 = 0;
const ICMP: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;
const ROUTING: u8 = 43;
const FRAGMENT: u8 = 44;
const AUTH: u8 = 51;
const ICMPV6: u8 = 58;
const DEST_OPTIONS: u8 = 60;

/// Offset (top 13 bits) or more-fragments bit of a Fragment header: either one set means that the
/// packet is one piece of a larger datagram. The two reserved bits are ignored.
const FRAGMENTING_BITS: u16 = 0xfff9;

/// Walk the chain of an IPv6 packet (`packet` starts at the IPv6 header). `Ok` is the protocol
/// number after the last extension header of an intact, unfragmented packet.
pub(crate) fn walk(packet: &[u8]) -> Result<u8, Skip> {
    let captured = packet.get(IPV6_HEADER..).ok_or(Skip::MalformedIp)?;
    let declared = usize::from(be16(packet, 4).ok_or(Skip::MalformedIp)?);
    let mut next = byte_at(packet, 6).ok_or(Skip::MalformedIp)?;
    // A zero length is real only for a payload too large for the field (a jumbogram, or one large
    // offload buffer). On anything smaller it declares that nothing follows the header, and what
    // the frame holds after it is link padding, never a transport header.
    let nothing_declared = declared == 0 && captured.len() <= MAX_DECLARED_PAYLOAD;
    let body = if declared == 0 && !nothing_declared { captured } else { captured.get(..declared).unwrap_or(captured) };

    let (mut offset, mut headers) = (0usize, 0usize);
    while matches!(next, HOP_BY_HOP | ROUTING | FRAGMENT | AUTH | DEST_OPTIONS) {
        if next == HOP_BY_HOP && headers > 0 {
            return Err(Skip::MalformedIp); // RFC 8200: only immediately after the IPv6 header.
        }
        if headers == MAX_EXT_HEADERS {
            return Err(Skip::ExtensionLimit);
        }
        let rest = body.get(offset..).ok_or(Skip::ExtensionTruncated)?;
        let length_byte = usize::from(byte_at(rest, 1).ok_or(Skip::ExtensionTruncated)?);
        let len = match next {
            FRAGMENT => 8,
            // AH counts four-byte words less two; its fixed fields alone need a length of one.
            AUTH if length_byte == 0 => return Err(Skip::MalformedIp),
            AUTH => (length_byte + 2) * 4,
            _ => (length_byte + 1) * 8,
        };
        let header = rest.get(..len).ok_or(Skip::ExtensionTruncated)?;
        offset += len;
        if offset > MAX_EXT_BYTES {
            return Err(Skip::ExtensionLimit);
        }
        if next == FRAGMENT && be16(header, 2).ok_or(Skip::ExtensionTruncated)? & FRAGMENTING_BITS != 0 {
            return Err(Skip::Fragment);
        }
        next = byte_at(header, 0).ok_or(Skip::ExtensionTruncated)?;
        headers += 1;
    }
    if nothing_declared && matches!(next, ICMP | TCP | UDP | ICMPV6) {
        return Err(Skip::MalformedIp);
    }
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::{IpNumber, Ipv6ExtensionsSlice};
    use proptest::prelude::*;

    fn packet(next: u8, declared: usize, body: &[u8]) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0];
        p.extend_from_slice(&u16::try_from(declared).unwrap().to_be_bytes());
        p.extend_from_slice(&[next, 64]);
        for last in [1u8, 2] {
            p.extend_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last]);
        }
        p.extend_from_slice(body);
        p
    }

    fn whole(next: u8, body: &[u8]) -> Result<u8, Skip> {
        walk(&packet(next, body.len(), body))
    }

    /// `count` eight-byte Destination Options headers, then TCP.
    fn options(count: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for i in 1..=count {
            out.extend_from_slice(&[if i == count { TCP } else { DEST_OPTIONS }, 0, 1, 4, 0, 0, 0, 0]);
        }
        out
    }

    #[test]
    fn header_count_and_byte_limits_are_exact() {
        assert_eq!(whole(DEST_OPTIONS, &options(MAX_EXT_HEADERS)), Ok(TCP));
        assert_eq!(whole(DEST_OPTIONS, &options(MAX_EXT_HEADERS + 1)), Err(Skip::ExtensionLimit));
        // One header of exactly the byte limit passes; eight more bytes do not.
        let mut big = vec![0u8; MAX_EXT_BYTES];
        big[0] = DEST_OPTIONS;
        big[1] = 255;
        let mut last = vec![0u8; 8];
        last[0] = UDP;
        big.extend_from_slice(&last);
        assert_eq!(whole(HOP_BY_HOP, &big), Err(Skip::ExtensionLimit));
        big[0] = UDP;
        assert_eq!(whole(HOP_BY_HOP, &big), Ok(UDP));
    }

    #[test]
    fn a_chain_that_runs_past_the_packet_is_truncated_wherever_it_is_cut() {
        for next in [HOP_BY_HOP, ROUTING, FRAGMENT, AUTH, DEST_OPTIONS] {
            let mut body = vec![0u8; 16];
            body[0] = TCP;
            body[1] = 1; // 16 bytes (12 for AH; the byte is reserved in a Fragment header).
            let len = match next { FRAGMENT => 8, AUTH => 12, _ => 16 };
            for cut in 0..len {
                // Cut by the declared length, by the capture, and by both.
                assert_eq!(walk(&packet(next, cut, &body)), Err(Skip::ExtensionTruncated), "declared {next} {cut}");
                assert_eq!(walk(&packet(next, 16, &body[..cut])), Err(Skip::ExtensionTruncated), "captured {next} {cut}");
                assert_eq!(whole(next, &body[..cut]), Err(Skip::ExtensionTruncated), "both {next} {cut}");
            }
            assert_eq!(whole(next, &body), Ok(TCP), "{next}");
        }
    }

    #[test]
    fn misplaced_hop_by_hop_and_zero_length_ah_are_malformed() {
        assert_eq!(whole(HOP_BY_HOP, &[0u8; 24]), Err(Skip::MalformedIp));
        assert_eq!(whole(DEST_OPTIONS, &[0u8; 24]), Err(Skip::MalformedIp));
        assert_eq!(whole(AUTH, &[0u8; 24]), Err(Skip::MalformedIp));
    }

    #[test]
    fn a_fragment_stops_the_walk_before_its_payload_is_read_as_headers() {
        // The bytes after the Fragment header claim to be a 2,048-byte options header.
        for bits in [0x0008u16, 0x0001, 0xfff8, 0xfff9, 0x0009] {
            let [a, b] = bits.to_be_bytes();
            assert_eq!(whole(FRAGMENT, &[DEST_OPTIONS, 0, a, b, 0, 0, 0, 1, 60, 255, 0, 0, 0, 0, 0, 0]), Err(Skip::Fragment), "{bits:#x}");
        }
        // Atomic (reserved bits set or not): the walk goes on.
        for bits in [0x0000u16, 0x0006] {
            let [a, b] = bits.to_be_bytes();
            assert_eq!(whole(FRAGMENT, &[DEST_OPTIONS, 0, a, b, 0, 0, 0, 1, UDP, 0, 0, 0, 0, 0, 0, 0]), Ok(UDP), "{bits:#x}");
        }
    }

    #[test]
    fn unknown_next_headers_end_the_walk_unread() {
        // ESP, Mobility, HIP, Shim6, the experimental numbers and No Next Header.
        for next in [50u8, 135, 139, 140, 253, 254, 59] {
            assert_eq!(whole(next, &[]), Ok(next));
            assert_eq!(whole(DEST_OPTIONS, &[next, 0, 0, 0, 0, 0, 0, 0]), Ok(next));
        }
    }

    #[test]
    fn a_zero_length_packet_has_no_transport_unless_the_field_could_not_hold_the_length() {
        for next in [ICMP, TCP, UDP, ICMPV6] {
            assert_eq!(walk(&packet(next, 0, &[7; 64])), Err(Skip::MalformedIp), "{next}");
            assert_eq!(walk(&packet(next, 0, &vec![7; MAX_DECLARED_PAYLOAD])), Err(Skip::MalformedIp), "{next}");
            assert_eq!(walk(&packet(next, 0, &vec![7; MAX_DECLARED_PAYLOAD + 1])), Ok(next), "{next}");
        }
        assert_eq!(walk(&packet(DEST_OPTIONS, 0, &options(1))), Err(Skip::ExtensionTruncated));
        assert_eq!(walk(&packet(59, 0, &[7; 6])), Ok(59));
    }

    proptest! {
        #[test]
        fn arbitrary_packets_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = walk(&bytes);
        }

        /// Chains made of plausible headers, checked against `etherparse`'s strict slicer (its
        /// slicer, not its iterator): whatever passes here is intact there too, and whatever is
        /// refused here for damage is refused there.
        #[test]
        fn agrees_with_the_strict_slicer(
            first in prop::sample::select(vec![0u8, 43, 44, 51, 60, 6, 17, 58, 50, 135]),
            links in proptest::collection::vec(
                (prop::sample::select(vec![0u8, 43, 44, 51, 60, 6, 17, 58, 59]), 0u8..4, prop::sample::select(vec![0u8, 1, 8])), 0..24),
            declared in 0usize..700, cut in 0usize..700,
        ) {
            let mut body = Vec::new();
            for (next, len, frag) in &links {
                let start = body.len();
                body.resize(start + (usize::from(*len) + 1) * 8, 0);
                body[start] = *next;
                body[start + 1] = *len;
                body[start + 3] = *frag;
            }
            body.resize(body.len().max(declared), 0);
            body.truncate(cut);
            let p = packet(first, declared, &body);
            let window = body.get(..declared).unwrap_or(&body);
            let strict = Ipv6ExtensionsSlice::from_slice(IpNumber(first), window);
            match walk(&p) {
                Ok(next) => {
                    let (exts, upper, _) = strict.unwrap();
                    prop_assert_eq!(upper.0, next);
                    prop_assert!(!exts.is_fragmenting_payload());
                }
                Err(Skip::ExtensionTruncated) => prop_assert!(strict.is_err()),
                Err(Skip::MalformedIp) => prop_assert!(strict.is_err() || declared == 0),
                Err(skip) => prop_assert!(matches!(skip, Skip::Fragment | Skip::ExtensionLimit), "{:?}", skip),
            }
        }
    }
}
