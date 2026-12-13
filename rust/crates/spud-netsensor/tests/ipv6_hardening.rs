//! IPv6 hardening: extension-header chains, fragments, ICMPv6, protocols without ports,
//! IPv4-mapped and link-local addresses, and capture that keeps going through hostile input.
//!
//! Every frame is built here byte by byte from documentation addresses (RFC 3849, RFC 5737).

use proptest::prelude::*;
use spud_netsensor::clock::ManualClock;
use spud_netsensor::decode::{Decoded, L4, MacAddr, Skip, decode};
use spud_netsensor::fixtures::{Eth, Pkt, Tcp};
use spud_netsensor::flow::{is_ipv4_mapped, is_link_scoped};
use spud_netsensor::health::Health;
use spud_netsensor::record::{Body, ConnState, Transport};
use spud_netsensor::sensor::{Sensor, SensorConfig, Status, VecSink};
use spud_netsensor::source::{FrameMeta, MemorySource, SourceStats};
use spud_netsensor::uid::SequentialUidSource;

const OWN: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x01]);
const WALL: f64 = 1_700_000_900.0;
const T0: u64 = 1_700_000_000 * 1_000_000_000;
const MS: u64 = 1_000_000;
const SEC: u64 = 1_000_000_000;
const CLIENT: [u8; 4] = [192, 0, 2, 10];
const SERVER: [u8; 4] = [192, 0, 2, 1];
const CLIENT6: [u8; 16] = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
const SERVER6: [u8; 16] = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const LL_A: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a];
const LL_B: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0b];
const ALL_NODES: [u8; 16] = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

const HBH: u8 = 0;
const TCP: u8 = 6;
const UDP: u8 = 17;
const ROUTING: u8 = 43;
const FRAG: u8 = 44;
const ESP: u8 = 50;
const AUTH: u8 = 51;
const ICMPV6: u8 = 58;
const NO_NEXT: u8 = 59;
const DEST: u8 = 60;

/// A frame to the own host: IPv6 header with an explicit next header and declared length.
fn v6_declaring(next: u8, declared: u16, body: &[u8]) -> Vec<u8> {
    let mut f = vec![2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 0x99, 0x86, 0xdd, 0x60, 0, 0, 0];
    f.extend_from_slice(&declared.to_be_bytes());
    f.extend_from_slice(&[next, 64]);
    f.extend_from_slice(&CLIENT6);
    f.extend_from_slice(&SERVER6);
    f.extend_from_slice(body);
    f
}

fn v6(next: u8, body: &[u8]) -> Vec<u8> {
    v6_declaring(next, u16::try_from(body.len()).unwrap(), body)
}

/// An options or routing header of `(len + 1) * 8` bytes.
fn ext(next: u8, len: u8) -> Vec<u8> {
    let mut h = vec![0u8; (usize::from(len) + 1) * 8];
    h[0] = next;
    h[1] = len;
    h
}

fn frag_header(next: u8, offset_units: u16, more: bool) -> Vec<u8> {
    let [a, b] = ((offset_units << 3) | u16::from(more)).to_be_bytes();
    vec![next, 0, a, b, 0xde, 0xad, 0xbe, 0xef]
}

/// UDP header (with a true length) and payload.
fn udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for n in [sport, dport, u16::try_from(8 + payload.len()).unwrap(), 0] {
        out.extend_from_slice(&n.to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn skip(frame: &[u8]) -> Skip {
    decode(frame, OWN).unwrap_err()
}

fn udp_ports(d: &Decoded<'_>) -> (u16, u16) {
    let L4::Udp(u) = d.l4 else { panic!("not udp: {d:?}") };
    (u.sport, u.dport)
}

fn mapped(v4: [u8; 4]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[10] = 0xff;
    out[11] = 0xff;
    out[12..].copy_from_slice(&v4);
    out
}

fn sensor() -> Sensor {
    Sensor::new(SensorConfig::new(OWN), Box::new(SequentialUidSource::new())).unwrap()
}

fn feed_on(s: &mut Sensor, sink: &mut VecSink, ts: u64, link: u32, frame: &[u8]) {
    let len = u32::try_from(frame.len()).unwrap();
    s.ingest_on(&FrameMeta { ts_ns: ts, orig_len: len, cap_len: len }, frame, link, WALL, sink).unwrap();
}

fn feed(s: &mut Sensor, sink: &mut VecSink, ts: u64, frame: &[u8]) {
    feed_on(s, sink, ts, 0, frame);
}

/// Frames that made the decoder read past the extension chain and abort before this was fixed.
fn chains_that_used_to_stop_capture() -> Vec<(&'static str, Vec<u8>, Skip)> {
    vec![
        ("two hop-by-hop headers", v6(HBH, &cat(&[&ext(HBH, 0), &ext(TCP, 0), &[7; 8]])), Skip::MalformedIp),
        ("hop-by-hop after options", v6(DEST, &cat(&[&ext(HBH, 0), &ext(TCP, 0)])), Skip::MalformedIp),
        ("second options header cut", v6(DEST, &cat(&[&ext(DEST, 0), &[TCP, 9, 0, 0, 0, 0, 0, 0]])), Skip::ExtensionTruncated),
        ("routing header cut", v6(HBH, &cat(&[&ext(ROUTING, 0), &[TCP, 9, 0, 0, 0, 0, 0, 0]])), Skip::ExtensionTruncated),
        ("fragment header absent", v6(DEST, &ext(FRAG, 0)), Skip::ExtensionTruncated),
        ("fragment header cut", v6(DEST, &cat(&[&ext(FRAG, 0), &[TCP, 0, 0]])), Skip::ExtensionTruncated),
        ("AH of length zero", v6(DEST, &cat(&[&ext(AUTH, 0), &[0; 16]])), Skip::MalformedIp),
        ("AH cut", v6(DEST, &cat(&[&ext(AUTH, 0), &[TCP, 4, 0, 0, 0, 0, 0, 0]])), Skip::ExtensionTruncated),
        ("later fragment whose payload names options", v6(FRAG, &cat(&[&frag_header(DEST, 1, false), &[DEST, 200, 0, 0, 0, 0, 0, 0]])), Skip::Fragment),
        ("declared length ends inside the chain", v6_declaring(DEST, 8, &cat(&[&ext(DEST, 0), &ext(TCP, 0)])), Skip::ExtensionTruncated),
    ]
}

/// One of each kind of hostile or undecodable IPv6 frame, with the skip it must produce.
fn hostile() -> Vec<(&'static str, Vec<u8>, Skip)> {
    let mut deep = Vec::new();
    for _ in 0..40 {
        deep.extend_from_slice(&ext(DEST, 0));
    }
    let mut out = chains_that_used_to_stop_capture();
    out.extend([
        ("40 headers", v6(DEST, &deep), Skip::ExtensionLimit),
        ("4 KiB of headers", v6(HBH, &cat(&[&ext(DEST, 255), &ext(TCP, 255)])), Skip::ExtensionLimit),
        ("first fragment", v6(FRAG, &cat(&[&frag_header(UDP, 0, true), &udp(53, 53, &[0; 16])])), Skip::Fragment),
        ("last fragment", v6(FRAG, &cat(&[&frag_header(UDP, 185, false), &[0xaa; 24]])), Skip::Fragment),
        ("ESP", v6(ESP, &[0x55; 32]), Skip::UnsupportedProtocol),
        ("no next header", v6(NO_NEXT, &[]), Skip::UnsupportedProtocol),
        ("length zero with trailing bytes", v6_declaring(UDP, 0, &udp(5000, 53, b"x")), Skip::MalformedIp),
        ("UDP length the packet cannot hold", v6(UDP, &[0x13, 0x88, 0, 53, 0xff, 0xff, 0, 0]), Skip::MalformedTransport),
        ("TCP header cut", v6(TCP, &[0; 10]), Skip::TruncatedTransport),
        ("ICMPv6 of four bytes", v6(ICMPV6, &[128, 0, 0, 0]), Skip::TruncatedTransport),
        ("header only, cut", v6(UDP, &[]).get(..40).unwrap().to_vec(), Skip::MalformedIp),
    ]);
    out
}

/// The counters `hostile()` must move, one per frame.
fn expect_counts(h: &Health, rounds: u64) {
    let mut want = std::collections::BTreeMap::new();
    for (_, _, skip) in hostile() {
        *want.entry(format!("{skip:?}")).or_insert(0u64) += rounds;
    }
    for (name, got) in [
        ("MalformedIp", h.decode_malformed_ip),
        ("ExtensionLimit", h.decode_extension_limit),
        ("ExtensionTruncated", h.decode_extension_truncated),
        ("Fragment", h.decode_fragments),
        ("UnsupportedProtocol", h.decode_unsupported_protocol),
        ("MalformedTransport", h.decode_malformed_transport),
        ("TruncatedTransport", h.decode_truncated_transport),
    ] {
        assert_eq!(Some(&got), want.get(name), "{name}");
    }
    assert_eq!(want.values().sum::<u64>(), rounds * hostile().len() as u64);
}

/// A whole TCP connection over IPv6, peer to own host: handshake, data, both FINs.
fn conversation(cport: u16) -> Vec<Vec<u8>> {
    let c = |seq, ack, flags: &str, data: &[u8]| {
        Pkt::tcp_v6(Eth::to(OWN), CLIENT6, SERVER6, Tcp::new(cport, 8443, seq, ack, flags)).payload(data).build()
    };
    let s = |seq, ack, flags: &str, data: &[u8]| {
        Pkt::tcp_v6(Eth::from(OWN), SERVER6, CLIENT6, Tcp::new(8443, cport, seq, ack, flags)).payload(data).build()
    };
    vec![
        c(100, 0, "S", b""),
        s(900, 101, "SA", b""),
        c(101, 901, "A", b""),
        c(101, 901, "A", b"hello"),
        s(901, 106, "A", b"world!"),
        c(106, 907, "FA", b""),
        s(907, 107, "FA", b""),
        c(107, 908, "A", b""),
    ]
}

// ---- extension-header chains ---------------------------------------------------------------------

#[test]
fn chains_that_do_not_validate_are_refused_instead_of_stopping_capture() {
    for (name, frame, want) in chains_that_used_to_stop_capture() {
        assert_eq!(skip(&frame), want, "{name}");
    }
}

#[test]
fn every_hostile_frame_has_its_own_reason_and_counter() {
    let mut s = sensor();
    let mut sink = VecSink::new();
    for (i, (name, frame, want)) in hostile().into_iter().enumerate() {
        assert_eq!(skip(&frame), want, "{name}");
        feed(&mut s, &mut sink, T0 + i as u64, &frame);
    }
    expect_counts(s.health(), 1);
    assert!(s.health().loss_indicators().contains(&("decode_extension_truncated", s.health().decode_extension_truncated)));
    assert_eq!((s.flow_count(), s.status()), (0, Status::Running));
}

#[test]
fn every_prefix_of_a_long_chain_is_refused_or_complete_and_never_panics() {
    let chain = cat(&[
        &ext(ROUTING, 1),
        &ext(DEST, 2),
        &ext(AUTH, 0),
        &[FRAG, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], // AH, 12 bytes
        &frag_header(DEST, 0, false),
        &ext(UDP, 0),
        &udp(5000, 5001, b"abcd"),
    ]);
    let full = v6(HBH, &chain);
    let decoded = decode(&full, OWN).unwrap();
    assert_eq!(udp_ports(&decoded), (5000, 5001));
    let l4 = full.len() - 12;
    for cut in 0..full.len() {
        let captured = full.get(..cut).unwrap();
        let shortened = v6_declaring(HBH, u16::try_from(cut.saturating_sub(54)).unwrap(), &chain);
        match cut {
            0..14 => assert_eq!(skip(captured), Skip::TruncatedFrame),
            14..54 => assert_eq!(skip(captured), Skip::MalformedIp),
            _ if cut < l4 => {
                assert_eq!(skip(captured), Skip::ExtensionTruncated, "captured {cut}");
                assert_eq!(skip(&shortened), Skip::ExtensionTruncated, "declared {cut}");
            }
            _ if cut < l4 + 8 => {
                assert_eq!(skip(captured), Skip::TruncatedTransport, "captured {cut}");
                assert_eq!(skip(&shortened), Skip::TruncatedTransport, "declared {cut}");
            }
            _ => {
                // The capture lost payload: still a decode, and the loss is said.
                let L4::Udp(u) = decode(captured, OWN).unwrap().l4 else { panic!("not udp") };
                assert_eq!((u.payload.len(), u.missing), (cut - l4 - 8, full.len() - cut));
                // The packet itself is too short for its datagram: not a decode.
                assert_eq!(skip(&shortened), Skip::MalformedTransport, "declared {cut}");
            }
        }
    }
}

// ---- fragments -----------------------------------------------------------------------------------

#[test]
fn fragment_bytes_are_never_ports_headers_or_state() {
    let mut s = sensor();
    let mut sink = VecSink::new();
    let mut wire = 0u64;
    // Fragments that look like DNS, TCP, ICMPv6 and further headers, thousands of identifications.
    for n in 0..4_000u32 {
        let (next, body) = match n % 4 {
            0 => (UDP, udp(53, 53, &[0; 12])),
            1 => (TCP, vec![0x50; 20]),
            2 => (ICMPV6, vec![128, 0, 0, 0, 0, 0, 0, 0]),
            _ => (AUTH, vec![0; 24]),
        };
        let mut header = frag_header(next, if n % 8 < 4 { 0 } else { 1 + (n as u16 & 0xfff) }, n % 8 < 4);
        header[4..].copy_from_slice(&n.to_be_bytes());
        let frame = v6(FRAG, &cat(&[&header, &body]));
        assert_eq!(skip(&frame), Skip::Fragment, "{n}");
        wire += frame.len() as u64;
        feed(&mut s, &mut sink, T0 + u64::from(n), &frame);
    }
    let h = s.health();
    assert_eq!((h.decode_fragments, h.decode_fragment_bytes), (4_000, wire));
    assert_eq!((h.flows_created, s.flow_count(), s.parser_bytes_reserved(), sink.items.len()), (0, 0, 0, 0));
}

#[test]
fn an_atomic_fragment_is_a_whole_datagram() {
    let frame = v6(FRAG, &cat(&[&frag_header(UDP, 0, false), &udp(5353, 53, b"whole")]));
    let d = decode(&frame, OWN).unwrap();
    let L4::Udp(u) = d.l4 else { panic!("not udp") };
    assert_eq!((u.sport, u.dport, u.payload, u.missing), (5353, 53, &b"whole"[..], 0));
    // A second, fragmenting, header behind it is still a fragment.
    let nested = v6(FRAG, &cat(&[&frag_header(FRAG, 0, false), &frag_header(UDP, 3, false), &udp(1, 2, b"")]));
    assert_eq!(skip(&nested), Skip::Fragment);
}

#[test]
fn an_ipv4_fragment_naming_ah_is_a_fragment_and_not_a_header_error() {
    let mut frame = Pkt::udp_v4(Eth::to(OWN), CLIENT, SERVER, 1, 2).payload(&[0; 16]).build();
    frame[20..22].copy_from_slice(&[0x00, 0x10]); // offset 128, last fragment
    frame[23] = AUTH;
    assert_eq!(skip(&frame), Skip::Fragment);
}

// ---- ICMPv6 and protocols without ports ----------------------------------------------------------

#[test]
fn icmpv6_is_tracked_without_ports() {
    let mut s = sensor();
    let mut sink = VecSink::new();
    let icmp = |eth, src, dst, t, code| Pkt::icmp_v6(eth, src, dst, t, code).payload(&[0; 16]).build();
    // Echo request and its reply are one flow.
    feed(&mut s, &mut sink, T0, &icmp(Eth::to(OWN), CLIENT6, SERVER6, 128, 0));
    feed(&mut s, &mut sink, T0 + MS, &icmp(Eth::from(OWN), SERVER6, CLIENT6, 129, 0));
    // Neighbor solicitation and advertisement between link-local neighbors: one flow.
    feed_on(&mut s, &mut sink, T0 + 2 * MS, 7, &icmp(Eth::to(OWN), LL_A, LL_B, 135, 0));
    feed_on(&mut s, &mut sink, T0 + 3 * MS, 7, &icmp(Eth::from(OWN), LL_B, LL_A, 136, 0));
    // Router advertisement to all nodes, and an unreachable error (one-way).
    feed_on(&mut s, &mut sink, T0 + 4 * MS, 7, &icmp(Eth::from(OWN), LL_A, ALL_NODES, 134, 0));
    feed(&mut s, &mut sink, T0 + 5 * MS, &icmp(Eth::to(OWN), CLIENT6, SERVER6, 1, 4));
    assert_eq!((s.flow_count(), s.health().link_local_unscoped), (4, 0));
    s.finish(WALL, &mut sink).unwrap();

    let rows = sink.of_kind("conn");
    let mut pkts: Vec<_> = rows
        .iter()
        .map(|r| {
            assert_eq!((r.transport, r.transport_ports()), (Transport::Icmp, None));
            assert!(r.orig_h.is_ipv6() && r.resp_h.is_ipv6());
            let Body::Conn(c) = &r.body else { panic!("not conn") };
            assert_eq!(c.conn_state, Some(ConnState::OTH));
            (c.orig_pkts.unwrap(), c.resp_pkts.unwrap())
        })
        .collect();
    pkts.sort_unstable();
    assert_eq!(pkts, vec![(1, 0), (1, 0), (1, 1), (1, 1)]);

    // TCP and UDP rows do have ports.
    let mut s = sensor();
    let mut sink = VecSink::new();
    feed(&mut s, &mut sink, T0, &v6(UDP, &udp(5000, 5001, b"x")));
    s.finish(WALL, &mut sink).unwrap();
    assert_eq!(sink.of_kind("conn")[0].transport_ports(), Some((5000, 5001)));
}

#[test]
fn icmpv6_behind_extension_headers_still_classifies() {
    // Multicast listener report: Hop-by-Hop (router alert), then ICMPv6 type 143.
    let frame = v6(HBH, &cat(&[&ext(ICMPV6, 0), &[143, 0, 0, 0, 0, 0, 0, 1]]));
    let L4::Icmp(m) = decode(&frame, OWN).unwrap().l4 else { panic!("not icmp") };
    assert_eq!((m.v6, m.icmp_type, m.code, m.body_len), (true, 143, 0, 0));
}

#[test]
fn protocols_without_ports_make_no_flow_and_icmp_must_match_its_family() {
    let mut s = sensor();
    let mut sink = VecSink::new();
    // ESP, no next header, Mobility, HIP, Shim6, SCTP, GRE, IPv4-in-IPv6, IPv6-in-IPv6, 254; and
    // IPv4's ICMP inside IPv6. Their bytes look like a UDP header.
    let nexts = [ESP, NO_NEXT, 135, 139, 140, 132, 47, 4, 41, 254, 1];
    for (i, next) in nexts.into_iter().enumerate() {
        for frame in [v6(next, &udp(53, 53, &[0; 16])), v6(DEST, &cat(&[&ext(next, 0), &udp(53, 53, &[0; 16])]))] {
            assert_eq!(skip(&frame), Skip::UnsupportedProtocol, "{next}");
            feed(&mut s, &mut sink, T0 + i as u64, &frame);
        }
    }
    // ICMPv6 inside IPv4.
    let mut frame = Pkt::icmp_v4(Eth::to(OWN), CLIENT, SERVER, 128, 0).build();
    frame[23] = ICMPV6;
    feed(&mut s, &mut sink, T0 + SEC, &frame);
    assert_eq!(s.health().decode_unsupported_protocol, 2 * nexts.len() as u64 + 1);
    s.finish(WALL, &mut sink).unwrap();
    assert!(sink.items.is_empty());
}

#[test]
fn link_padding_is_not_a_transport_header() {
    // "Nothing follows" plus trailing bytes that look like a DNS query.
    let frame = v6_declaring(UDP, 0, &udp(5000, 53, &[1; 24]));
    assert_eq!(skip(&frame), Skip::MalformedIp);
    // An empty "no next header" packet padded to the Ethernet minimum.
    assert_eq!(skip(&v6_declaring(NO_NEXT, 0, &[0; 6])), Skip::UnsupportedProtocol);
    // A large offload buffer really cannot say its length, and still decodes.
    let mut big = udp(5000, 5001, &[]);
    big[4..6].copy_from_slice(&[0, 0]);
    big.resize(70_000, 0);
    assert_eq!(udp_ports(&decode(&v6_declaring(UDP, 0, &big), OWN).unwrap()), (5000, 5001));
}

#[test]
fn a_udp_length_the_packet_cannot_hold_adds_no_bytes() {
    let mut s = sensor();
    let mut sink = VecSink::new();
    for (i, claim) in [0u16, 7, 13, 0xffff].into_iter().enumerate() {
        let mut body = udp(5000, 5001, b"abcd");
        body[4..6].copy_from_slice(&claim.to_be_bytes());
        feed(&mut s, &mut sink, T0 + i as u64, &v6(UDP, &body));
        let mut v4 = Pkt::udp_v4(Eth::to(OWN), CLIENT, SERVER, 5000, 5001).payload(b"abcd").build();
        v4[38..40].copy_from_slice(&claim.to_be_bytes());
        feed(&mut s, &mut sink, T0 + i as u64, &v4);
    }
    assert_eq!((s.health().decode_malformed_transport, s.flow_count()), (8, 0));
    // A datagram shorter than its packet is whole even when the capture cut what follows it.
    let mut body = udp(5000, 5001, b"abcd");
    body.resize(400, 0xee);
    let frame = v6(UDP, &body);
    let L4::Udp(u) = decode(frame.get(..100).unwrap(), OWN).unwrap().l4 else { panic!("not udp") };
    assert_eq!((u.payload, u.missing), (&b"abcd"[..], 0));
}

// ---- address families and scope ------------------------------------------------------------------

#[test]
fn ipv4_mapped_addresses_stay_ipv6_and_never_merge_with_ipv4() {
    let mut s = sensor();
    let mut sink = VecSink::new();
    let four = Pkt::udp_v4(Eth::to(OWN), CLIENT, SERVER, 5000, 5001).payload(b"four").build();
    let six = Pkt::udp_v6(Eth::to(OWN), mapped(CLIENT), mapped(SERVER), 5000, 5001).payload(b"six").build();
    let mixed = Pkt::udp_v6(Eth::to(OWN), CLIENT6, mapped(SERVER), 5000, 5001).payload(b"mix").build();
    let d = decode(&six, OWN).unwrap();
    assert!(is_ipv4_mapped(&d.src) && d.src.is_ipv6() && is_ipv4_mapped(&d.dst) && d.dst.is_ipv6());
    for round in 0..2u64 {
        for (i, f) in [&four, &six, &mixed].into_iter().enumerate() {
            feed(&mut s, &mut sink, T0 + round * SEC + i as u64, f);
        }
    }
    assert_eq!((s.flow_count(), s.health().ipv4_mapped_frames), (3, 4));
    assert!(!s.health().is_degraded(), "a mapped address is reported, not a loss");
    s.finish(WALL, &mut sink).unwrap();
    assert_eq!(s.health().records_projection_rejected, 0);
    let mut seen: Vec<_> = sink.of_kind("conn").iter().map(|r| (r.orig_h.to_string(), r.resp_h.to_string())).collect();
    seen.sort();
    assert_eq!(
        seen,
        [
            ("192.0.2.10", "192.0.2.1"),
            ("2001:db8::10", "::ffff:192.0.2.1"),
            ("::ffff:192.0.2.10", "::ffff:192.0.2.1"),
        ]
        .map(|(a, b)| (a.to_string(), b.to_string()))
    );
    for (_, bytes) in &sink.items {
        spud_netsensor::projected::parse_projected_record(bytes, None).unwrap();
    }
}

#[test]
fn address_classes_are_exact_at_their_edges() {
    let link = |t: &str| is_link_scoped(&t.parse().unwrap());
    for yes in ["fe80::1", "febf:ffff::1", "ff02::1", "ff12::1", "ff01::1", "169.254.0.1", "::ffff:169.254.0.1"] {
        assert!(link(yes), "{yes}");
    }
    for no in ["fe7f::1", "fec0::1", "ff05::1", "ff0e::1", "2001:db8::1", "::1", "::", "192.0.2.1", "::ffff:192.0.2.1", "::169.254.0.1"] {
        assert!(!link(no), "{no}");
    }
    let map = |t: &str| is_ipv4_mapped(&t.parse().unwrap());
    assert!(map("::ffff:0.0.0.0") && map("::ffff:255.255.255.255"));
    // IPv4, the old compatible form, a neighbor of the prefix, NAT64, unspecified and loopback.
    for no in ["192.0.2.1", "::192.0.2.1", "::fffe:c000:201", "::1:ffff:c000:201", "64:ff9b::c000:201", "::", "::1"] {
        assert!(!map(no), "{no}");
    }
}

#[test]
fn link_local_neighbors_on_two_links_stay_apart_and_unscoped_ones_are_said() {
    let ns = Pkt::icmp_v6(Eth::to(OWN), LL_A, LL_B, 135, 0).payload(&[0; 16]).build();
    let udp6 = Pkt::udp_v6(Eth::to(OWN), LL_A, LL_B, 5000, 5001).build();
    let mut s = sensor();
    let mut sink = VecSink::new();
    for link in [11, 12] {
        feed_on(&mut s, &mut sink, T0, link, &ns);
        feed_on(&mut s, &mut sink, T0, link, &udp6);
    }
    assert_eq!((s.flow_count(), s.health().link_local_unscoped), (4, 0));
    feed(&mut s, &mut sink, T0, &ns);
    let mapped_ll = Pkt::udp_v6(Eth::to(OWN), mapped([169, 254, 0, 1]), SERVER6, 1, 2).build();
    feed(&mut s, &mut sink, T0, &mapped_ll);
    assert_eq!((s.flow_count(), s.health().link_local_unscoped), (6, 2));
}

// ---- capture goes on -----------------------------------------------------------------------------

#[test]
fn a_malformed_burst_costs_its_own_frames_and_nothing_else() {
    const ROUNDS: u64 = 100;
    let mut source = MemorySource::new();
    let mut t = T0;
    // Every step of a live IPv6 connection is followed by a burst of every hostile frame.
    let steps = conversation(40_000);
    for (i, step) in steps.iter().enumerate() {
        t += MS;
        source.push(t, step.clone());
        if i == 0 || i == 3 {
            for _ in 0..ROUNDS / 2 {
                for (_, frame, _) in hostile() {
                    t += 1;
                    source.push(t, frame);
                }
            }
        }
    }
    // New IPv4 and IPv6 traffic after the burst.
    source.push(t + SEC, Pkt::udp_v4(Eth::to(OWN), CLIENT, SERVER, 5000, 5001).payload(b"v4").build());
    source.push(t + SEC + 1, Pkt::udp_v6(Eth::to(OWN), CLIENT6, SERVER6, 5000, 5001).payload(b"v6").build());

    let mut s = sensor();
    let mut sink = VecSink::new();
    let summary = s.run(&mut source, &ManualClock::new(WALL), &mut sink).unwrap();
    assert_eq!(summary.status, Status::Stopped);
    expect_counts(s.health(), ROUNDS);
    let h = s.health();
    assert_eq!(h.frames_seen, ROUNDS * hostile().len() as u64 + steps.len() as u64 + 2);
    assert_eq!(h.frames_in_scope, steps.len() as u64 + 2);
    assert_eq!((h.flows_created, h.flows_evicted, h.tcp_content_gaps), (3, 0, 0));
    assert!(h.is_degraded());

    let conns = sink.of_kind("conn");
    assert_eq!(conns.len(), 3);
    let tcp = conns.iter().find(|r| r.transport == Transport::Tcp).unwrap();
    let Body::Conn(c) = &tcp.body else { panic!("not conn") };
    assert_eq!(c.conn_state, Some(ConnState::SF), "the connection under the burst is whole");
    assert_eq!((c.orig_bytes, c.resp_bytes, c.missed_bytes), (Some(5), Some(6), Some(0)));
}

#[test]
fn a_capture_gap_is_counted_and_both_families_keep_decoding_after_it() {
    let mut s = sensor();
    let mut sink = VecSink::new();
    s.observe_source_stats(SourceStats { received: 4, dropped: 0, link: 4 }, 1_000).unwrap();
    for (i, f) in conversation(40_001).iter().take(4).enumerate() {
        feed(&mut s, &mut sink, T0 + i as u64 * MS, f);
    }
    // The kernel drops packets (the own host's answer among them), then malformed frames arrive.
    s.observe_source_stats(SourceStats { received: 50, dropped: 46, link: 50 }, 2_000).unwrap();
    for (_, f, _) in hostile() {
        feed(&mut s, &mut sink, T0 + SEC, &f);
    }
    // The peer's next segment acknowledges 100 answer bytes that were never captured.
    let after = Pkt::tcp_v6(Eth::to(OWN), CLIENT6, SERVER6, Tcp::new(40_001, 8443, 106, 1_001, "A")).payload(b"next").build();
    feed(&mut s, &mut sink, T0 + 2 * SEC, &after);
    assert_eq!((s.health().tcp_content_gaps, s.health().tcp_missed_bytes), (1, 100));

    // Ten minutes of nothing: idle flows end, then both families start afresh.
    let later = T0 + 600 * SEC;
    s.tick(later, WALL, &mut sink).unwrap();
    assert_eq!((s.flow_count(), sink.of_kind("conn").len()), (0, 1));
    feed(&mut s, &mut sink, later, &Pkt::udp_v4(Eth::to(OWN), CLIENT, SERVER, 5000, 5001).payload(b"v4").build());
    for (i, f) in conversation(40_002).iter().enumerate() {
        feed(&mut s, &mut sink, later + i as u64 * MS, f);
    }
    expect_counts(s.health(), 1);
    let report = s.loss_report();
    assert_eq!((report.capture_dropped_total, report.capture_loss_events, report.fault), (46, 1, None));
    assert_eq!(s.status(), Status::Running);
    s.finish(WALL, &mut sink).unwrap();
    assert_eq!(sink.of_kind("conn").len(), 3);
}

proptest! {
    /// Any mix of plausible headers, lengths and cuts, then a whole connection: no panic, no flow
    /// invented by a frame that did not decode, and the connection is complete.
    #[test]
    fn hostile_chains_never_stop_capture(
        frames in proptest::collection::vec((
            prop::sample::select(vec![HBH, ROUTING, FRAG, ESP, AUTH, DEST, NO_NEXT, TCP, UDP, ICMPV6, 1, 135]),
            proptest::collection::vec(
                (prop::sample::select(vec![HBH, ROUTING, FRAG, AUTH, DEST, TCP, UDP, ICMPV6]), 0u8..3, any::<u8>()), 0..20),
            proptest::collection::vec(any::<u8>(), 0..40), any::<Option<u16>>(), 0usize..700,
        ), 0..20),
    ) {
        let mut s = sensor();
        let mut sink = VecSink::new();
        for (i, (first, links, tail, declared, cut)) in frames.iter().enumerate() {
            let mut body = Vec::new();
            for (next, len, noise) in links {
                let mut h = ext(*next, *len);
                h[3] = *noise & 1; // the more-fragments bit, when this is read as a Fragment header
                body.extend_from_slice(&h);
            }
            body.extend_from_slice(tail);
            let mut frame = match declared { Some(d) => v6_declaring(*first, *d, &body), None => v6(*first, &body) };
            frame.truncate((*cut).max(1));
            let flows = s.flow_count();
            let decodes = decode(&frame, OWN).is_ok();
            feed(&mut s, &mut sink, T0 + i as u64, &frame);
            prop_assert!(decodes || s.flow_count() == flows);
        }
        let before = s.health().frames_in_scope;
        let steps = conversation(50_000);
        for (i, f) in steps.iter().enumerate() {
            feed(&mut s, &mut sink, T0 + SEC + i as u64 * MS, f);
        }
        prop_assert_eq!(s.health().frames_in_scope, before + steps.len() as u64);
        s.finish(WALL, &mut sink).unwrap();
        prop_assert_eq!(s.status(), Status::Stopped);
        prop_assert!(sink.of_kind("conn").iter().any(|r| r.transport_ports() == Some((50_000, 8443))
            && matches!(&r.body, Body::Conn(c) if c.conn_state == Some(ConnState::SF))));
    }
}
