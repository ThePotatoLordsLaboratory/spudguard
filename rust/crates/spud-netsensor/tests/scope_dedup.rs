//! Link scope, VLAN decoding, mirrored duplicates and byte-count basis.
//!
//! Every frame is hand-built from documentation addresses and synthetic MACs. These fixtures
//! prove parsing and keying logic only; they say nothing about what a live switch, mirror
//! session or NIC offload delivers.

use spud_netsensor::clock::ManualClock;
use spud_netsensor::decode::MacAddr;
use spud_netsensor::dedup::MirrorDedupConfig;
use spud_netsensor::fixtures::{Eth, Pkt, pcap_nanos};
use spud_netsensor::record::{Body, ByteCount, ConnBody, Record};
use spud_netsensor::sensor::{Sensor, SensorConfig, VecSink};
use spud_netsensor::source::{FrameMeta, MemorySource, PcapReader};
use spud_netsensor::uid::SequentialUidSource;

const OWN: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x01]);
const WALL: f64 = 1_700_000_500.0;
const T0: u64 = 1_700_000_000 * 1_000_000_000;
const MS: u64 = 1_000_000;
const US: u64 = 1_000;
const CLIENT: [u8; 4] = [192, 0, 2, 10];
const SERVER: [u8; 4] = [192, 0, 2, 1];

fn sensor_with(cfg: SensorConfig) -> Sensor {
    Sensor::new(cfg, Box::new(SequentialUidSource::new())).unwrap()
}

fn sensor() -> Sensor {
    sensor_with(SensorConfig::new(OWN))
}

fn dedup_sensor() -> Sensor {
    let mut cfg = SensorConfig::new(OWN);
    cfg.mirror_dedup = Some(MirrorDedupConfig::new());
    sensor_with(cfg)
}

fn meta(ts_ns: u64, frame: &[u8]) -> FrameMeta {
    FrameMeta { ts_ns, orig_len: frame.len() as u32, cap_len: frame.len() as u32 }
}

fn feed(s: &mut Sensor, sink: &mut VecSink, ts: u64, frame: &[u8]) {
    s.ingest(&meta(ts, frame), frame, WALL, sink).unwrap();
}

fn feed_on(s: &mut Sensor, sink: &mut VecSink, ts: u64, link: u32, frame: &[u8]) {
    s.ingest_on(&meta(ts, frame), frame, link, WALL, sink).unwrap();
}

fn conns(sink: &VecSink) -> Vec<&ConnBody> {
    sink.of_kind("conn")
        .into_iter()
        .map(|r: &Record| match &r.body {
            Body::Conn(c) => c,
            other => panic!("not conn: {other:?}"),
        })
        .collect()
}

fn pkts(sink: &VecSink) -> Vec<u64> {
    let mut v: Vec<u64> = conns(sink).iter().map(|c| c.orig_pkts.unwrap_or(0) + c.resp_pkts.unwrap_or(0)).collect();
    v.sort_unstable();
    v
}

fn udp(payload: &[u8]) -> Pkt {
    Pkt::udp_v4(Eth::to(OWN), CLIENT, SERVER, 40000, 9999).payload(payload)
}

fn ll6(last: u8) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[0] = 0xfe;
    a[1] = 0x80;
    a[15] = last;
    a
}

fn ll_frame() -> Vec<u8> {
    Pkt::udp_v6(Eth::to(OWN), ll6(1), ll6(2), 5353, 5353).payload(b"x").build()
}

// ---- VLAN -------------------------------------------------------------------------------------

#[test]
fn vlan_tagged_frames_are_decoded_and_different_vlans_never_merge() {
    let mut s = sensor();
    let mut sink = VecSink::new();
    feed(&mut s, &mut sink, T0, &udp(b"a").vlan(10).build());
    feed(&mut s, &mut sink, T0 + MS, &udp(b"a").vlan(10).build());
    feed(&mut s, &mut sink, T0 + 2 * MS, &udp(b"a").vlan(20).build());
    feed(&mut s, &mut sink, T0 + 3 * MS, &udp(b"a").build());
    s.finish(WALL, &mut sink).unwrap();
    assert_eq!(s.health().vlan_decoded, 3);
    assert_eq!(s.health().out_of_scope_vlan, 0);
    assert_eq!(s.health().frames_in_scope, 4);
    assert_eq!(pkts(&sink), vec![1, 1, 2], "VLAN 10, VLAN 20 and untagged are three flows");
}

#[test]
fn vlan_id_zero_is_not_untagged_and_qinq_keeps_both_ids() {
    let mut s = sensor();
    let mut sink = VecSink::new();
    feed(&mut s, &mut sink, T0, &udp(b"a").vlan(0).build());
    feed(&mut s, &mut sink, T0 + MS, &udp(b"a").build());
    s.finish(WALL, &mut sink).unwrap();
    assert_eq!(pkts(&sink), vec![1, 1]);

    let mut s = sensor();
    let mut sink = VecSink::new();
    let qinq = |outer: u16, inner: u16| udp(b"a").tagged(&[(0x88a8, outer), (0x8100, inner)]).build();
    feed(&mut s, &mut sink, T0, &qinq(20, 10));
    feed(&mut s, &mut sink, T0 + MS, &qinq(20, 10));
    feed(&mut s, &mut sink, T0 + 2 * MS, &qinq(20, 11));
    feed(&mut s, &mut sink, T0 + 3 * MS, &qinq(21, 10));
    s.finish(WALL, &mut sink).unwrap();
    assert_eq!(pkts(&sink), vec![1, 1, 2]);
    assert_eq!(s.health().vlan_decoded, 4);
}

#[test]
fn tagged_ipv6_and_tcp_decode_through_the_tag() {
    let mut s = sensor();
    let mut sink = VecSink::new();
    feed(&mut s, &mut sink, T0, &ll_frame_tagged(7));
    assert_eq!((s.health().frames_in_scope, s.health().vlan_decoded, s.flow_count()), (1, 1, 1));
    let syn = Pkt::tcp_v4(Eth::to(OWN), CLIENT, SERVER, spud_netsensor::fixtures::Tcp::syn(1234, 80, 1)).vlan(30).build();
    feed(&mut s, &mut sink, T0 + MS, &syn);
    assert_eq!((s.health().vlan_decoded, s.flow_count()), (2, 2));
}

fn ll_frame_tagged(id: u16) -> Vec<u8> {
    Pkt::udp_v6(Eth::to(OWN), ll6(1), ll6(2), 5353, 5353).payload(b"x").vlan(id).build()
}

#[test]
fn undecodable_tagged_frames_keep_the_honest_skip_count() {
    let mut s = sensor();
    let mut sink = VecSink::new();
    // Three stacked tags exceed the two decoded.
    feed(&mut s, &mut sink, T0, &udp(b"a").tagged(&[(0x88a8, 1), (0x8100, 2), (0x8100, 3)]).build());
    // A tagged frame whose inner EtherType is ARP.
    let mut arp = udp(b"a").vlan(5).build();
    arp[16] = 0x08;
    arp[17] = 0x06;
    feed(&mut s, &mut sink, T0 + 1, &arp);
    assert_eq!(s.health().out_of_scope_vlan, 2);
    assert_eq!(s.health().vlan_decoded, 0);
    assert_eq!(s.flow_count(), 0);
    // A tag cut off by the capture is capture damage, not scope.
    let mut cut = udp(b"a").vlan(5).build();
    cut.truncate(16);
    feed(&mut s, &mut sink, T0 + 2, &cut);
    assert_eq!(s.health().decode_truncated_frame, 1);
    assert!(s.health().is_degraded());
}

// ---- interface scope ----------------------------------------------------------------------------

#[test]
fn link_local_traffic_on_different_links_never_merges() {
    let mut s = sensor();
    let mut sink = VecSink::new();
    let f = ll_frame();
    feed_on(&mut s, &mut sink, T0, 11, &f);
    feed_on(&mut s, &mut sink, T0 + MS, 12, &f);
    feed_on(&mut s, &mut sink, T0 + 2 * MS, 11, &f);
    s.finish(WALL, &mut sink).unwrap();
    assert_eq!(pkts(&sink), vec![1, 2], "link 11 saw two packets, link 12 one");
    assert_eq!(s.health().link_local_unscoped, 0, "scoped link-local traffic is not a gap");
}

#[test]
fn ipv4_link_local_and_global_addresses_are_scoped_too() {
    let mut s = sensor();
    let mut sink = VecSink::new();
    let ll4 = Pkt::udp_v4(Eth::to(OWN), [169, 254, 1, 1], [169, 254, 1, 2], 5000, 5001).build();
    for (i, link) in [21u32, 22].into_iter().enumerate() {
        feed_on(&mut s, &mut sink, T0 + i as u64 * MS, link, &ll4);
        feed_on(&mut s, &mut sink, T0 + 10 * MS + i as u64 * MS, link, &udp(b"g").build());
    }
    s.finish(WALL, &mut sink).unwrap();
    assert_eq!(pkts(&sink), vec![1, 1, 1, 1], "same addresses on two links are four flows, not two");
}

#[test]
fn unidentified_interface_with_link_local_traffic_is_a_visible_gap() {
    let mut s = sensor();
    let mut sink = VecSink::new();
    feed(&mut s, &mut sink, T0, &ll_frame());
    assert_eq!(s.health().link_local_unscoped, 1);
    assert!(s.health().is_degraded(), "a possible cross-link merge must not read as clean");
    assert!(s.loss_report().indicators.iter().any(|(n, v)| *n == "link_local_unscoped" && *v == 1));
    // Ordinary global traffic without an interface label is not flagged.
    let mut s = sensor();
    feed(&mut s, &mut sink, T0, &udp(b"g").build());
    assert_eq!(s.health().link_local_unscoped, 0);
}

#[test]
fn configured_interface_scopes_a_pcap_replay_and_a_source_label_overrides_it() {
    let frames = vec![(T0, ll_frame()), (T0 + MS, ll_frame())];
    let image = pcap_nanos(&frames);

    let mut cfg = SensorConfig::new(OWN);
    cfg.interface = 7;
    let mut s = sensor_with(cfg);
    let mut sink = VecSink::new();
    s.run(&mut PcapReader::new(&image[..]).unwrap(), &ManualClock::new(WALL), &mut sink).unwrap();
    assert_eq!(s.health().link_local_unscoped, 0);
    assert_eq!(pkts(&sink), vec![2]);

    // A pcap file names no interface and none is configured: the gap is counted.
    let mut s = sensor();
    let mut sink = VecSink::new();
    s.run(&mut PcapReader::new(&image[..]).unwrap(), &ManualClock::new(WALL), &mut sink).unwrap();
    assert_eq!(s.health().link_local_unscoped, 1);

    // A source that labels each frame separates the links.
    let mut memory = MemorySource::new();
    memory.push_on_link(T0, 31, ll_frame());
    memory.push_on_link(T0 + MS, 32, ll_frame());
    let mut s = sensor();
    let mut sink = VecSink::new();
    s.run(&mut memory, &ManualClock::new(WALL), &mut sink).unwrap();
    assert_eq!(pkts(&sink), vec![1, 1]);
    assert_eq!(s.health().link_local_unscoped, 0);
}

// ---- mirrored duplicates ---------------------------------------------------------------------------

#[test]
fn duplicates_are_kept_when_the_filter_is_off_and_dropped_when_on() {
    let f = udp(b"payload").build();
    let mut s = sensor();
    let mut sink = VecSink::new();
    feed(&mut s, &mut sink, T0, &f);
    feed(&mut s, &mut sink, T0 + 100 * US, &f);
    s.finish(WALL, &mut sink).unwrap();
    assert_eq!(pkts(&sink), vec![2]);
    assert_eq!(s.health().mirror_duplicates, 0);

    let mut s = dedup_sensor();
    let mut sink = VecSink::new();
    feed(&mut s, &mut sink, T0, &f);
    feed(&mut s, &mut sink, T0 + 100 * US, &f);
    feed(&mut s, &mut sink, T0 + 200 * US, &f);
    s.finish(WALL, &mut sink).unwrap();
    assert_eq!(pkts(&sink), vec![1], "one packet, not three");
    assert_eq!(s.health().mirror_duplicates, 2);
    assert_eq!(s.health().frames_in_scope, 3);
    assert!(!s.health().is_degraded(), "a counted, deliberate duplicate drop is information, not loss");
}

#[test]
fn only_exact_copies_inside_the_window_on_the_same_link_are_duplicates() {
    let mut s = dedup_sensor();
    let mut sink = VecSink::new();
    let f = udp(b"payload").build();
    feed_on(&mut s, &mut sink, T0, 1, &f);
    feed_on(&mut s, &mut sink, T0 + US, 2, &f); // same bytes, other link
    let mut other_ttl = f.clone();
    other_ttl[22] = 63; // TTL differs: a routed copy, not a mirror copy
    feed_on(&mut s, &mut sink, T0 + 2 * US, 1, &other_ttl);
    feed_on(&mut s, &mut sink, T0 + 5 * MS, 1, &f); // outside the 1 ms window
    assert_eq!(s.health().mirror_duplicates, 0);
    assert_eq!(s.health().frames_in_scope, 4);
}

#[test]
fn duplicate_filter_memory_is_bounded_and_live_evictions_are_visible() {
    let mut cfg = SensorConfig::new(OWN);
    cfg.mirror_dedup = Some(MirrorDedupConfig { window_ns: 50 * MS, capacity: 8 });
    let mut s = sensor_with(cfg);
    let mut sink = VecSink::new();
    for i in 0u32..1000 {
        feed(&mut s, &mut sink, T0 + u64::from(i) * US, &udp(&i.to_le_bytes()).build());
    }
    assert_eq!(s.health().mirror_duplicates, 0);
    assert_eq!(s.health().mirror_dedup_evictions, 992, "1000 distinct frames through an 8-entry table");
    assert!(s.health().is_degraded(), "evictions inside the window mean a duplicate could pass unseen");
    // An early frame was forgotten, so its copy is (visibly) not recognised.
    feed(&mut s, &mut sink, T0 + 2 * MS, &udp(&0u32.to_le_bytes()).build());
    assert_eq!(s.health().mirror_duplicates, 0);
}

#[test]
fn a_packet_after_a_clock_step_back_is_not_dropped_as_a_mirror_copy() {
    let mut s = dedup_sensor();
    let mut sink = VecSink::new();
    let f = udp(b"payload").build();
    feed(&mut s, &mut sink, T0 + 10_000 * MS, &f);
    // The wall clock steps back ten seconds; the same bytes arrive again as a new packet.
    feed(&mut s, &mut sink, T0, &f);
    s.finish(WALL, &mut sink).unwrap();
    assert_eq!(s.health().clock_steps_back, 1);
    assert_eq!(s.health().mirror_duplicates, 0, "a real packet was dropped as a duplicate");
    assert_eq!(pkts(&sink), vec![1, 1], "the step split the flow; each side keeps its own packet");
}

#[test]
fn invalid_duplicate_filter_settings_are_refused() {
    for (window_ns, capacity) in [(0, 8), (1_000_000_000, 8), (1, 0), (1, 1 << 20)] {
        let mut cfg = SensorConfig::new(OWN);
        cfg.mirror_dedup = Some(MirrorDedupConfig { window_ns, capacity });
        assert!(Sensor::new(cfg, Box::new(SequentialUidSource::new())).is_err());
    }
}

// ---- byte basis --------------------------------------------------------------------------------------

#[test]
fn conn_sizes_are_parsed_or_unavailable_never_a_stand_in_zero() {
    let mut s = sensor();
    let mut sink = VecSink::new();
    feed(&mut s, &mut sink, T0, &udp(b"abc").build());
    s.finish(WALL, &mut sink).unwrap();
    let c = conns(&sink);
    assert_eq!(c[0].orig_byte_count(), ByteCount::Unavailable, "no duration, so no size was emitted");
    assert_eq!(c[0].orig_byte_count().value(), None);
    assert_ne!(c[0].orig_byte_count(), ByteCount::Parsed(0));
    assert_eq!(c[0].orig_pkts, Some(1), "packet counts are still real");

    let mut s = sensor();
    let mut sink = VecSink::new();
    feed(&mut s, &mut sink, T0, &udp(b"abc").build());
    feed(&mut s, &mut sink, T0 + MS, &udp(b"de").build());
    s.finish(WALL, &mut sink).unwrap();
    let c = conns(&sink);
    assert_eq!(c[0].orig_byte_count(), ByteCount::Parsed(5));
    assert_eq!(c[0].resp_byte_count(), ByteCount::Parsed(0), "a parsed zero is a real zero");
}
