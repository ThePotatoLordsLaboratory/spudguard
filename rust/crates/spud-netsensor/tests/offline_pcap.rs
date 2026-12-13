//! Independently constructed classic-pcap fixtures from public LinkType layouts.
//! No capture files or packet data come from upstream projects or live interfaces.

use proptest::prelude::*;
use spud_netsensor::SensorError;
use spud_netsensor::clock::ManualClock;
use spud_netsensor::decode::MacAddr;
use spud_netsensor::fixtures::{Eth, Pkt, Tcp};
use spud_netsensor::health::FaultCode;
use spud_netsensor::record::Body;
use spud_netsensor::sensor::{Sensor, SensorConfig, Status, VecSink};
use spud_netsensor::source::{
    CaptureScope, FrameMeta, LinkType, MAX_FRAME_BYTES, PacketSource, PcapReader, SourceStats,
};
use spud_netsensor::uid::SequentialUidSource;

const OWN: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x01]);
const CLIENT: [u8; 4] = [192, 0, 2, 10];
const SERVER: [u8; 4] = [198, 51, 100, 20];
const CLIENT6: [u8; 16] = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const SERVER6: [u8; 16] = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
const SECS: u32 = 1_700_000_000;
const WALL: f64 = 1_700_000_100.0;
const TYPES: [u32; 7] = [0, 101, 108, 113, 228, 229, 276];

fn word(value: u32, big: bool) -> [u8; 4] {
    if big { value.to_be_bytes() } else { value.to_le_bytes() }
}

fn pcap(big: bool, nanos: bool, link: u32, records: &[(Vec<u8>, u32)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    let magic: u32 = if nanos { 0xa1b2_3c4d } else { 0xa1b2_c3d4 };
    bytes.extend_from_slice(&word(magic, big));
    bytes.extend_from_slice(&if big { 2u16.to_be_bytes() } else { 2u16.to_le_bytes() });
    bytes.extend_from_slice(&if big { 4u16.to_be_bytes() } else { 4u16.to_le_bytes() });
    for value in [0, 0, MAX_FRAME_BYTES as u32, link] {
        bytes.extend_from_slice(&word(value, big));
    }
    for (i, (data, orig_len)) in records.iter().enumerate() {
        for value in [SECS, 7 + i as u32, data.len() as u32, *orig_len] {
            bytes.extend_from_slice(&word(value, big));
        }
        bytes.extend_from_slice(data);
    }
    bytes
}

fn one_file(link: u32, data: Vec<u8>) -> Vec<u8> {
    let orig_len = data.len() as u32;
    pcap(false, true, link, &[(data, orig_len)])
}

fn raw(v6: bool) -> Vec<u8> {
    let packet = if v6 {
        Pkt::tcp_v6(Eth::to(OWN), CLIENT6, SERVER6, Tcp::syn(41000, 80, 10))
    } else {
        Pkt::tcp_v4(Eth::to(OWN), CLIENT, SERVER, Tcp::syn(41000, 80, 10))
    };
    packet.build()[14..].to_vec()
}

fn encapsulate(link: u32, big: bool, ip: &[u8], protocol: u16) -> Vec<u8> {
    let mut bytes = Vec::new();
    match link {
        0 | 108 => {
            let family = if protocol == 0x86dd { 28 } else { 2 };
            bytes.extend_from_slice(&word(family, link == 108 || big));
        }
        113 => {
            bytes.extend_from_slice(&0u16.to_be_bytes()); // Incoming unicast (unverified).
            bytes.extend_from_slice(&1u16.to_be_bytes()); // Ethernet hardware, not ownership.
            bytes.extend_from_slice(&6u16.to_be_bytes());
            bytes.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x77, 0, 0]);
            bytes.extend_from_slice(&protocol.to_be_bytes());
        }
        276 => {
            bytes.extend_from_slice(&protocol.to_be_bytes());
            bytes.extend_from_slice(&0u16.to_be_bytes()); // Reserved, must be zero.
            bytes.extend_from_slice(&17u32.to_be_bytes()); // Recorded index, never live identity.
            bytes.extend_from_slice(&1u16.to_be_bytes());
            bytes.extend_from_slice(&[4, 6]); // Outgoing (unverified), six sender-address bytes.
            bytes.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x77, 0, 0]);
        }
        101 | 228 | 229 => {}
        _ => panic!("fixture link not supported"),
    }
    bytes.extend_from_slice(ip);
    bytes
}

fn sensor() -> Sensor {
    let mut cfg = SensorConfig::new(OWN);
    cfg.interface = 93; // Must never become the interface for an unlabeled supplied file.
    Sensor::new(cfg, Box::new(SequentialUidSource::new())).unwrap()
}

fn replay(bytes: &[u8]) -> (Sensor, VecSink) {
    let mut reader = PcapReader::new_supplied_capture(bytes).unwrap();
    let mut sensor = sensor();
    let mut sink = VecSink::new();
    let summary = sensor.run(&mut reader, &ManualClock::new(WALL), &mut sink).unwrap();
    assert_eq!(summary.status, Status::Stopped);
    assert_eq!(sensor.capture_scope(), CaptureScope::SuppliedCaptureUnverified);
    assert!(!sensor.loss_report().loss_observable);
    assert!(sensor.capture_stats(WALL).is_none());
    (sensor, sink)
}

#[test]
fn offline_pcap_formats_replay_through_sensor_in_all_timestamp_encodings() {
    for big in [false, true] {
        for nanos in [false, true] {
            for link in TYPES {
                for v6 in [false, true] {
                    if (link == 228 && v6) || (link == 229 && !v6) {
                        continue;
                    }
                    let frame = encapsulate(link, big, &raw(v6), if v6 { 0x86dd } else { 0x0800 });
                    let bytes = pcap(big, nanos, link, &[(frame.clone(), frame.len() as u32)]);
                    assert_eq!(PcapReader::new(bytes.as_slice()).unwrap_err(), SensorError::PcapUnsupportedLink);
                    let (sensor, sink) = replay(&bytes);
                    assert_eq!((sensor.health().frames_seen, sensor.health().frames_in_scope), (1, 1));
                    assert_eq!(sink.items.len(), 1, "link {link}, v6 {v6}, big {big}, nanos {nanos}");
                    let record = &sink.items[0].0;
                    assert_eq!(record.kind(), "conn");
                    assert_eq!((record.orig_p, record.resp_p), (41000, 80));
                    assert_eq!(record.orig_h.is_ipv6(), v6);
                    assert_eq!(record.ts_ns, u64::from(SECS) * 1_000_000_000 + if nanos { 7 } else { 7_000 });
                    assert!(!sensor.health().is_degraded());
                }
            }
        }
    }
}

#[test]
fn offline_pcap_loopback_families_are_explicit_and_do_not_sniff_ip_versions() {
    for link in [0, 108] {
        for big in [false, true] {
            for family in [24, 28, 30] {
                let mut frame = word(family, big || link == 108).to_vec();
                frame.extend_from_slice(&raw(true));
                let bytes = pcap(big, true, link, &[(frame.clone(), frame.len() as u32)]);
                assert_eq!(replay(&bytes).1.of_kind("conn").len(), 1);
            }
        }
    }
    let mut wrong_family = 2u32.to_le_bytes().to_vec();
    wrong_family.extend_from_slice(&raw(true));
    let (sensor, sink) = replay(&one_file(0, wrong_family));
    assert!(sink.items.is_empty());
    assert_eq!(sensor.health().decode_malformed_ip, 1);

    let mut unknown_family = 7u32.to_be_bytes().to_vec();
    unknown_family.extend_from_slice(&raw(false));
    let (sensor, sink) = replay(&one_file(108, unknown_family));
    assert!(sink.items.is_empty());
    assert_eq!(sensor.health().out_of_scope_ethertype, 1);

    // A big-endian family word in a little-endian NULL file is not guessed or repaired.
    let mut wrong_order = 2u32.to_be_bytes().to_vec();
    wrong_order.extend_from_slice(&raw(false));
    assert!(replay(&one_file(0, wrong_order)).1.items.is_empty());
}

#[test]
fn offline_pcap_wrong_ip_discriminator_and_malformed_cooked_headers_are_counted() {
    for (link, v6) in [(228, true), (229, false)] {
        let (sensor, sink) = replay(&one_file(link, raw(v6)));
        assert!(sink.items.is_empty());
        assert_eq!(sensor.health().decode_malformed_ip, 1);
    }
    let (sensor, sink) = replay(&one_file(101, vec![0xf0; 40]));
    assert!(sink.items.is_empty());
    assert_eq!(sensor.health().decode_malformed_ip, 1);

    let mut reserved = encapsulate(276, false, &raw(false), 0x0800);
    reserved[2] = 1;
    let mut bad_packet_type = encapsulate(113, false, &raw(false), 0x0800);
    bad_packet_type[1] = 5;
    for (link, frame) in [(276, reserved), (113, bad_packet_type)] {
        let (sensor, sink) = replay(&one_file(link, frame));
        assert!(sink.items.is_empty());
        assert_eq!(sensor.health().decode_malformed_link, 1);
        assert!(sensor.loss_report().degraded_or_unknown());
    }
    for hardware in [770u16, 803, 824] {
        let mut special = encapsulate(113, false, &raw(false), 0x0800);
        special[2..4].copy_from_slice(&hardware.to_be_bytes());
        let (sensor, sink) = replay(&one_file(113, special));
        assert!(sink.items.is_empty());
        assert_eq!(sensor.health().decode_unsupported_protocol, 1);
    }
}

#[test]
fn offline_pcap_unknown_link_never_falls_back_to_ethernet() {
    let ethernet = Pkt::tcp_v4(Eth::to(OWN), CLIENT, SERVER, Tcp::syn(41000, 80, 10)).build();
    for link in [12, 105, 147, 65_535] {
        let bytes = one_file(link, ethernet.clone());
        assert_eq!(PcapReader::new(bytes.as_slice()).unwrap_err(), SensorError::PcapUnsupportedLink);
        assert_eq!(PcapReader::new_supplied_capture(bytes.as_slice()).unwrap_err(), SensorError::PcapUnsupportedLink);
    }
}

#[test]
fn offline_pcap_ethernet_keeps_own_mac_scope_in_both_reader_modes() {
    for supplied in [false, true] {
        let frame =
            Pkt::tcp_v4(Eth::between([2, 0, 0, 0, 0, 2], [2, 0, 0, 0, 0, 3]), CLIENT, SERVER, Tcp::syn(1, 2, 3))
                .build();
        let bytes = one_file(1, frame);
        let mut source = if supplied {
            PcapReader::new_supplied_capture(bytes.as_slice())
        } else {
            PcapReader::new(bytes.as_slice())
        }
        .unwrap();
        let mut sensor = sensor();
        let mut sink = VecSink::new();
        sensor.run(&mut source, &ManualClock::new(WALL), &mut sink).unwrap();
        assert!(sink.items.is_empty());
        assert_eq!(sensor.health().out_of_scope_mac, 1);
    }
}

#[test]
fn offline_pcap_truncation_preserves_caplen_origlen_and_transport_gap() {
    let ethernet = Pkt::tcp_v4(Eth::to(OWN), CLIENT, SERVER, Tcp::syn(41000, 80, 10)).payload(&[7; 100]).build();
    for link in TYPES.into_iter().filter(|link| *link != 229) {
        let mut frame = encapsulate(link, false, &ethernet[14..], 0x0800);
        let orig_len = frame.len() as u32;
        frame.truncate(frame.len() - 60);
        let bytes = pcap(false, true, link, &[(frame.clone(), orig_len)]);
        let mut source = PcapReader::new_supplied_capture(bytes.as_slice()).unwrap();
        let mut captured = Vec::new();
        let meta = source.next_frame(&mut captured).unwrap().unwrap();
        assert_eq!((meta.cap_len, meta.orig_len), (frame.len() as u32, orig_len));
        assert_eq!(captured, frame);
        let (sensor, sink) = replay(&bytes);
        assert_eq!(sensor.health().capture_truncated, 1);
        assert_eq!(sensor.health().tcp_payload_truncated, 1);
        let Body::Conn(conn) = &sink.items[0].0.body else { panic!("not conn") };
        assert_eq!(conn.missed_bytes, Some(60));
    }
    // Wire truncation is evidence even if the full declared IP packet remains captured.
    let frame = raw(false);
    let bytes = pcap(false, true, 101, &[(frame.clone(), frame.len() as u32 + 12)]);
    let (sensor, _) = replay(&bytes);
    assert_eq!(sensor.health().capture_truncated, 1);
    assert_eq!(sensor.health().tcp_payload_truncated, 0);
    assert!(sensor.health().is_degraded());
}

#[test]
fn offline_pcap_short_link_headers_and_torn_records_have_distinct_evidence() {
    for (link, len) in [(0, 3), (108, 3), (113, 15), (276, 19), (101, 0)] {
        let (sensor, sink) = replay(&one_file(link, vec![0; len]));
        assert!(sink.items.is_empty());
        assert_eq!(sensor.health().decode_truncated_frame, 1);
    }
    let frame = encapsulate(113, false, &raw(false), 0x0800);
    let complete = one_file(113, frame);
    for cut in [29, complete.len() - 1] {
        let mut source = PcapReader::new_supplied_capture(&complete[..cut]).unwrap();
        let mut sensor = sensor();
        let mut sink = VecSink::new();
        assert_eq!(sensor.run(&mut source, &ManualClock::new(WALL), &mut sink), Err(SensorError::PcapTruncated));
        assert_eq!(sensor.status(), Status::Fault(FaultCode::SourceFailure));
        assert_eq!(sensor.health().frames_seen, 0);
    }
}

#[test]
fn offline_pcap_sll2_indices_only_separate_replay_flows_and_missing_scope_is_counted() {
    let ip = raw(true);
    let first = encapsulate(276, false, &ip, 0x86dd);
    let mut second = first.clone();
    second[4..8].copy_from_slice(&19u32.to_be_bytes());
    let bytes = pcap(false, true, 276, &[(first.clone(), first.len() as u32), (second.clone(), second.len() as u32)]);
    let (sensor, sink) = replay(&bytes);
    assert_eq!(sink.of_kind("conn").len(), 2);
    assert_eq!(sensor.capture_scope(), CaptureScope::SuppliedCaptureUnverified);

    // A configured live label must not fill missing interface evidence in a supplied file.
    let mut link_local_ip = raw(true);
    link_local_ip[8..24].copy_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let (sensor, _) = replay(&one_file(101, link_local_ip.clone()));
    assert_eq!(sensor.health().link_local_unscoped, 1);
    let mut zero_index = encapsulate(276, false, &link_local_ip, 0x86dd);
    zero_index[4..8].fill(0);
    let (sensor, _) = replay(&one_file(276, zero_index));
    assert_eq!(sensor.health().link_local_unscoped, 1);
}

#[test]
fn offline_pcap_cooked_vlan_tags_keep_the_existing_stack_budget() {
    for link in [113, 276] {
        let ip = raw(false);
        let mut inner = Vec::new();
        inner.extend_from_slice(&5u16.to_be_bytes());
        inner.extend_from_slice(&0x0800u16.to_be_bytes());
        inner.extend_from_slice(&ip);
        let frame = encapsulate(link, false, &inner, 0x8100);
        let (sensor, sink) = replay(&one_file(link, frame));
        assert_eq!(sink.of_kind("conn").len(), 1);
        assert_eq!(sensor.health().vlan_decoded, 1);
        let mut deep = Vec::new();
        for _ in 0..3 {
            deep.extend_from_slice(&5u16.to_be_bytes());
            deep.extend_from_slice(&0x8100u16.to_be_bytes());
        }
        deep.extend_from_slice(&ip);
        let frame = encapsulate(link, false, &deep, 0x8100);
        assert_eq!(replay(&one_file(link, frame)).0.health().out_of_scope_vlan, 1);
    }
}

#[test]
fn offline_pcap_shared_decoder_preserves_fragments_extensions_and_transport_limits() {
    let mut fragmented = raw(false);
    fragmented[6] = 0x20; // IPv4 MF flag.
    let (sensor, sink) = replay(&one_file(101, fragmented));
    assert!(sink.items.is_empty());
    assert_eq!(sensor.health().decode_fragments, 1);

    let mut transport_cut = raw(false);
    transport_cut.truncate(25); // Complete IPv4 header, incomplete TCP header.
    let (sensor, sink) = replay(&one_file(101, transport_cut));
    assert!(sink.items.is_empty());
    assert_eq!(sensor.health().decode_truncated_transport, 1);

    let ethernet =
        Pkt::tcp_v6_exts(Eth::to(OWN), CLIENT6, SERVER6, Tcp::syn(41000, 80, 10), &[(0, 255), (60, 1)]).build();
    let frame = encapsulate(276, false, &ethernet[14..], 0x86dd);
    let (sensor, sink) = replay(&one_file(276, frame));
    assert!(sink.items.is_empty());
    assert_eq!(sensor.health().decode_extension_limit, 1);

    // UDP and ICMP use the same transport path as Ethernet, without synthesized MACs.
    for ethernet in [
        Pkt::udp_v4(Eth::to(OWN), CLIENT, SERVER, 41001, 9000).payload(b"fixture").build(),
        Pkt::icmp_v6(Eth::to(OWN), CLIENT6, SERVER6, 128, 0).payload(&[0; 8]).build(),
    ] {
        let (_, sink) = replay(&one_file(101, ethernet[14..].to_vec()));
        assert_eq!(sink.of_kind("conn").len(), 1);
    }
}

#[test]
fn offline_pcap_inconsistent_or_oversized_record_is_rejected_before_allocating() {
    let mut bytes = one_file(101, raw(false));
    bytes[36..40].copy_from_slice(&0u32.to_le_bytes()); // original < captured
    let mut source = PcapReader::new_supplied_capture(bytes.as_slice()).unwrap();
    assert_eq!(source.next_frame(&mut Vec::new()), Err(SensorError::PcapBadRecord));

    bytes[32..36].copy_from_slice(&(MAX_FRAME_BYTES as u32 + 1).to_le_bytes());
    bytes[36..40].copy_from_slice(&(MAX_FRAME_BYTES as u32 + 1).to_le_bytes());
    let mut source = PcapReader::new_supplied_capture(bytes.as_slice()).unwrap();
    let mut buffer = Vec::new();
    assert_eq!(source.next_frame(&mut buffer), Err(SensorError::PcapBadRecord));
    assert_eq!(buffer.capacity(), 0);
}

#[test]
fn offline_pcap_global_header_is_validated_and_defined_fcs_flags_are_not_link_types() {
    for (offset, value) in [(4, 0u32), (16, 0), (20, 0x0001_0001), (20, 0x0800_0001)] {
        let mut bytes = one_file(1, vec![]);
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        assert_eq!(PcapReader::new_supplied_capture(bytes.as_slice()).unwrap_err(), SensorError::PcapBadHeader);
    }
    let frame = Pkt::tcp_v4(Eth::to(OWN), CLIENT, SERVER, Tcp::syn(41000, 80, 10)).build();
    // P=1, FCS length=2 16-bit words. The IP parser must ignore the four trailer bytes.
    let mut with_fcs = frame;
    with_fcs.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    let bytes = one_file(0x2400_0001, with_fcs);
    let mut source = PcapReader::new(bytes.as_slice()).unwrap();
    assert_eq!(source.link_type(), LinkType::Ethernet);
    let mut sensor = sensor();
    let mut sink = VecSink::new();
    sensor.run(&mut source, &ManualClock::new(WALL), &mut sink).unwrap();
    assert_eq!(sink.of_kind("conn").len(), 1);
    assert_eq!(sensor.health().tcp_payload_truncated, 0);

    let mut low_snaplen = one_file(101, raw(false));
    low_snaplen[16..20].copy_from_slice(&1u32.to_le_bytes());
    let mut source = PcapReader::new_supplied_capture(low_snaplen.as_slice()).unwrap();
    assert_eq!(source.next_frame(&mut Vec::new()), Err(SensorError::PcapBadRecord));
}

#[test]
fn offline_pcap_sensor_rejects_implicit_scope_and_mixing_existing_own_host_input() {
    struct ImplicitRaw;
    impl PacketSource for ImplicitRaw {
        fn next_frame(&mut self, _: &mut Vec<u8>) -> Result<Option<FrameMeta>, SensorError> {
            panic!("must reject scope before reading")
        }
        fn link_type(&self) -> LinkType {
            LinkType::RawIp
        }
    }
    let mut implicit = sensor();
    assert_eq!(
        implicit.run(&mut ImplicitRaw, &ManualClock::new(WALL), &mut VecSink::new()),
        Err(SensorError::CaptureScopeInvalid)
    );
    assert_eq!(implicit.status(), Status::Fault(FaultCode::SourceFailure));

    let mut mixed = sensor();
    let frame = Pkt::tcp_v4(Eth::to(OWN), CLIENT, SERVER, Tcp::syn(2, 3, 4)).build();
    let meta =
        FrameMeta { ts_ns: u64::from(SECS) * 1_000_000_000, cap_len: frame.len() as u32, orig_len: frame.len() as u32 };
    let mut sink = VecSink::new();
    mixed.ingest(&meta, &frame, WALL, &mut sink).unwrap();
    let bytes = one_file(101, raw(false));
    let mut source = PcapReader::new_supplied_capture(bytes.as_slice()).unwrap();
    assert_eq!(mixed.run(&mut source, &ManualClock::new(WALL), &mut sink), Err(SensorError::CaptureScopeInvalid));
    assert_eq!(mixed.capture_scope(), CaptureScope::OwnMac);
    assert_eq!(source.frames_read(), 0);
    assert_eq!(sink.of_kind("conn").len(), 1, "existing accepted flow still finalizes");

    let mut prior_stats = sensor();
    prior_stats.observe_source_stats(SourceStats { received: 1, dropped: 0, link: 1 }, 0).unwrap();
    let mut source = PcapReader::new_supplied_capture(bytes.as_slice()).unwrap();
    assert_eq!(
        prior_stats.run(&mut source, &ManualClock::new(WALL), &mut VecSink::new()),
        Err(SensorError::CaptureScopeInvalid)
    );
    assert_eq!(source.frames_read(), 0, "another source's counters cannot make replay loss observable");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn offline_pcap_arbitrary_link_bytes_do_not_panic_or_escape_limits(
        link in prop::sample::select(TYPES.to_vec()),
        big in any::<bool>(),
        bytes in proptest::collection::vec(any::<u8>(), 0..256),
    ) {
        let file = pcap(big, true, link, &[(bytes.clone(), bytes.len() as u32)]);
        let (sensor, sink) = replay(&file);
        prop_assert_eq!(sensor.health().frames_seen, 1);
        prop_assert_eq!(sensor.flow_count(), 0);
        prop_assert_eq!(sensor.parser_bytes_reserved(), 0);
        prop_assert!(sink.items.len() <= 32);
        prop_assert_eq!(sensor.health().records_projection_rejected, 0);
    }
}
