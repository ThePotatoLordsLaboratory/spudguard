use super::*;
use crate::conversation::{BlockIdentity, ConversationKey, OverflowLine, Segment, TailState, encode_line};
use crate::doors::DoorRecord;
use crate::model::SamplingMeta;
use crate::site::NetworkSite;

const DAY: u64 = 1_800_057_600; // a UTC midnight
const SLOT: u64 = 300;
const PLAIN: SamplingFact = SamplingFact::Uniform(SamplingMeta::UNKNOWN);

fn site(topology: bool) -> FlowSite {
    let net = |cidr: &str, name: &str| NetworkSite { cidr: cidr.into(), name: name.into(), ..NetworkSite::default() };
    FlowSite {
        network: vec![net("192.0.2.0/25", "LAN"), net("192.0.2.128/25", "IoT"), net("198.51.100.0/24", "Servers")],
        gateway_subnets: if topology {
            vec!["192.0.2.0/25".into(), "192.0.2.128/25".into(), "198.51.100.0/24".into()]
        } else {
            Vec::new()
        },
        ..FlowSite::default()
    }
}

fn counts(flows: u64, bytes: u64) -> SlotCounts {
    SlotCounts { flows, bytes, packets: flows, ..SlotCounts::default() }
}

fn pl(slot: u64, src: &str, dst: &str, port: u16, proto: u8, bytes: u64, sampling: SamplingFact) -> PairLine {
    let (src, dst): (IpAddr, IpAddr) = (src.parse().unwrap(), dst.parse().unwrap());
    PairLine {
        slot_start_unix: slot,
        slot_secs: SLOT,
        key: ConversationKey { src, dst, dst_port: port, proto },
        counts: counts(1, bytes),
        sampling,
        vantage: GatewayVantage::none().classify(src, dst),
    }
}

fn enc(l: SummaryLine) -> Vec<u8> {
    encode_line(&l).unwrap()
}

fn trailer(slot: u64, slot_secs: u64, pair_lines: u64, flows: u64, folded: u64, gaps: Gaps) -> Vec<u8> {
    enc(SummaryLine::Slot(SlotLine {
        finality: SlotFinality::Legacy,
        kernel_poll_bounds: None,
        block: None,
        slot_start_unix: slot,
        slot_secs,
        complete: gaps.is_empty(),
        gaps,
        keys_cap: 4_096,
        pair_lines,
        flows,
        flows_folded: folded,
        late_records: 0,
    }))
}

/// A whole block: the pair lines, an overflow line when `folded` is given, and an agreeing trailer.
fn block_full(slot: u64, mut pairs: Vec<PairLine>, folded: Option<SlotCounts>, gaps: Gaps) -> Vec<Vec<u8>> {
    pairs.sort_unstable_by_key(|p| p.key);
    let flows = pairs.iter().fold(0u64, |a, p| a.saturating_add(p.counts.flows));
    let n = pairs.len() as u64;
    let mut out: Vec<Vec<u8>> = pairs.into_iter().map(|p| enc(SummaryLine::Pair(p))).collect();
    let f = folded.map_or(0, |c| c.flows);
    if let Some(c) = folded {
        out.push(enc(SummaryLine::Overflow(OverflowLine { slot_start_unix: slot, slot_secs: SLOT, keys_cap: n, counts: c })));
    }
    let mut close = parse_summary_line(&trailer(slot, SLOT, n, flows.saturating_add(f), f, gaps)).unwrap();
    if let SummaryLine::Slot(trailer) = &mut close
        && folded.is_some()
    {
        trailer.keys_cap = n;
    }
    out.push(enc(close));
    out
}

fn block(slot: u64, pairs: Vec<PairLine>) -> Vec<Vec<u8>> {
    block_full(slot, pairs, None, Gaps::NONE)
}

fn identify(lines: &mut [Vec<u8>], segment: Segment, sequence: u64) {
    let raw = lines.last_mut().unwrap();
    let SummaryLine::Slot(mut trailer) = parse_summary_line(raw).unwrap() else { panic!("expected trailer") };
    trailer.block = Some(BlockIdentity { segment, sequence });
    *raw = enc(SummaryLine::Slot(trailer));
}

fn start(slot: u64, tail: TailState, previous: Option<u64>) -> Vec<u8> {
    enc(SummaryLine::Start(StartLine {
        segment: None,
        slot_start_unix: slot,
        slot_secs: SLOT,
        keys_cap: 4_096,
        started_unix: slot + 7,
        previous_tail: tail,
        previous_last_slot_start_unix: previous,
    }))
}

fn builder(topology: bool, period: Period) -> Builder {
    Builder::new(&site(topology), Options::new(period)).unwrap()
}

/// Both passes over the same files, each given as raw bytes.
fn run_files(mut b: Builder, files: &[Vec<u8>]) -> NetworkSummary {
    let read = |b: &mut Builder| {
        for f in files {
            for_each_line_end(&mut &f[..], crate::conversation::MAX_SUMMARY_LINE_BYTES, &mut |l| b.summary_line(l)).unwrap();
            b.end_of_file();
        }
    };
    read(&mut b);
    if b.restart_if_conflicted() { read(&mut b); }
    b.start_second_pass();
    read(&mut b);
    b.finish(DAY + 2 * 86_400).unwrap()
}

fn file(lines: &[Vec<u8>]) -> Vec<u8> {
    let mut f = Vec::new();
    for l in lines {
        f.extend_from_slice(l);
        f.push(b'\n');
    }
    f
}

fn build(lines: &[Vec<u8>], topology: bool, period: Period) -> NetworkSummary {
    run_files(builder(topology, period), &[file(lines)])
}

fn day() -> Period {
    Period::last_whole_day(DAY + 86_400 + 5)
}

#[test]
fn a_slot_without_a_checked_block_has_no_verified_coverage_and_is_never_quiet() {
    // Every slot of the day has a block except the hour from 06:00; the first one names a gap.
    let mut lines = Vec::new();
    let mut previous = None;
    let mut sequence = 0;
    for i in 0..=288u64 {
        let t = DAY + i * SLOT;
        if (72..84).contains(&i) {
            continue;
        }
        let gaps = if i == 0 { Gaps::STARTED_MID_SLOT } else { Gaps::NONE };
        let mut block = block_full(t, vec![pl(t, "192.0.2.10", "203.0.113.5", 443, 6, 1_000, PLAIN)], None, gaps);
        sequence += 1;
        identify(&mut block, Segment { started_unix_ns: DAY * 1_000_000_000, pid: 1 }, sequence);
        let raw = block.last_mut().unwrap();
        let SummaryLine::Slot(mut trailer) = parse_summary_line(raw).unwrap() else { panic!() };
        trailer.finality = previous.map_or(SlotFinality::Provisional, SlotFinality::FinalizesPrevious);
        trailer.kernel_poll_bounds = previous.map(|t| crate::conversation::KernelPollBounds {
            from_ns: t * 1_000_000_000, through_ns: (t + SLOT) * 1_000_000_000,
        });
        *raw = enc(SummaryLine::Slot(trailer));
        previous = Some(t);
        lines.extend(block);
    }
    let s = build(&lines, true, day());
    let c = &s.coverage;
    assert_eq!((c.slots_expected, c.slots_complete, c.slots_partial, c.slots_without_verified_coverage), (288, 275, 1, 12));
    assert_eq!(c.partial_reasons, BTreeMap::from([("started_mid_slot", 1)]));
    assert_eq!(
        c.no_verified_coverage_ranges,
        vec![MissingRange { from_unix: DAY + 72 * SLOT, to_unix: DAY + 84 * SLOT, slots: 12, place: "between_checked_slots" }]
    );
    assert!(c.no_verified_coverage_means.contains("never quiet"));
    assert_eq!((c.keyed.flows, c.trailer_flows), (276, 276));
    // nothing at all in the files: no slot has verified coverage, none is quiet
    let s = build(&[], true, day());
    assert_eq!((s.coverage.slots_without_verified_coverage, s.coverage.slots_complete), (288, 0));
    assert_eq!(s.coverage.no_verified_coverage_ranges.first().map(|r| r.place), Some("no_checked_slot"));
}

#[test]
fn only_checked_blocks_count_and_every_other_block_stays_visible() {
    let (a, b, c, d, e, f) = (DAY, DAY + SLOT, DAY + 2 * SLOT, DAY + 3 * SLOT, DAY + 4 * SLOT, DAY + 5 * SLOT);
    let p = |t: u64, bytes: u64| pl(t, "192.0.2.10", "203.0.113.5", 443, 6, bytes, PLAIN);
    let mut lines = vec![start(a, TailState::NewFile, None)];
    lines.extend(block(a, vec![p(a, 1)]));
    // b: cut short by the next slot's line
    lines.push(enc(SummaryLine::Pair(p(b, 10))));
    // c: its trailer disagrees with what was read (two pair lines named, one read)
    lines.push(enc(SummaryLine::Pair(p(c, 100))));
    lines.push(trailer(c, SLOT, 2, 2, 0, Gaps::NONE));
    // d: an unreadable line inside, the trailer otherwise agrees
    lines.push(enc(SummaryLine::Pair(p(d, 1_000))));
    lines.push(b"garbage".to_vec());
    lines.push(trailer(d, SLOT, 1, 1, 0, Gaps::NONE));
    // e: a whole block, the same block again from the same writer, then a restart inside e
    lines.extend(block_full(e, vec![p(e, 10_000)], None, Gaps::STOPPED_MID_SLOT));
    lines.extend(block_full(e, vec![p(e, 10_000)], None, Gaps::STOPPED_MID_SLOT));
    lines.push(start(e, TailState::AfterTrailer, Some(e)));
    lines.extend(block_full(e, vec![p(e, 100_000)], None, Gaps::STARTED_MID_SLOT));
    // f: still being written at the end of the file
    lines.push(enc(SummaryLine::Pair(p(f, 1_000_000))));
    let s = build(&lines, false, day());
    let i = &s.inputs;
    assert_eq!(i.blocks_checked, 3);
    assert_eq!(
        i.blocks_not_counted,
        BTreeMap::from([("damaged", 1), ("mismatched", 1), ("repeated", 1), ("unclosed", 2)])
    );
    assert_eq!(i.summary_lines_refused, BTreeMap::from([("summary_line_malformed", 1)]));
    assert_eq!((i.writer_starts, i.writer_starts_found.get("after_trailer").copied()), (2, Some(1)));
    let c = &s.coverage;
    // only a and the two writers' blocks of e add anything
    assert_eq!(c.keyed.bytes_no_sampling_stated, 1 + 10_000 + 100_000);
    assert_eq!((c.keyed.flows, c.trailer_flows), (3, 3));
    assert_eq!((c.slots_complete, c.slots_partial, i.blocks_unidentified), (0, 2, 3));
    assert_eq!(c.slots_without_verified_coverage, 288 - 2);
    assert_eq!((c.slots_with_restart_segments, c.slots_with_blocks_not_counted), (1, 5));
    assert_eq!(
        c.partial_reasons,
        BTreeMap::from([("block_not_counted", 1), ("restart_segments", 1), ("started_mid_slot", 1), ("stopped_mid_slot", 1), ("unidentified_block", 2)])
    );
    assert_eq!(c.no_verified_coverage_ranges.first().map(|r| (r.from_unix, r.slots, r.place)), Some((b, 3, "between_checked_slots")));
}

#[test]
fn a_torn_tail_counts_as_an_unclosed_block_and_a_rotated_file_continues_its_writer() {
    let p = |t: u64| pl(t, "192.0.2.10", "203.0.113.5", 443, 6, 5, PLAIN);
    let rotated = file(&block(DAY, vec![p(DAY)]));
    let mut current = file(&block(DAY + SLOT, vec![p(DAY + SLOT)]));
    let cut = enc(SummaryLine::Pair(p(DAY + 2 * SLOT)));
    current.extend_from_slice(&cut[..cut.len() / 2]);
    let s = run_files(builder(false, day()), &[rotated, current]);
    assert_eq!(s.inputs.blocks_checked, 2);
    assert_eq!(s.inputs.summary_lines_refused, BTreeMap::from([("summary_line_unterminated", 1)]));
    assert_eq!((s.coverage.slots_complete, s.coverage.slots_partial), (0, 2));
    assert_eq!(s.inputs.blocks_not_counted.get("unclosed"), Some(&1));
    // a block that ends with one file and goes on in the next is cut short (the writer never splits one)
    let first = file(&[enc(SummaryLine::Pair(p(DAY)))]);
    let second = file(&[trailer(DAY, SLOT, 1, 1, 0, Gaps::NONE)]);
    let s = run_files(builder(false, day()), &[first, second]);
    assert_eq!((s.inputs.blocks_checked, s.inputs.blocks_not_counted.get("unclosed").copied()), (0, Some(1)));
    assert_eq!(s.coverage.slots_complete, 0);
}

#[test]
fn the_configured_slot_length_wins_and_other_lengths_are_counted() {
    let mut other = pl(DAY, "192.0.2.10", "203.0.113.5", 443, 6, 5, PLAIN);
    other.slot_secs = 60;
    let lines = vec![enc(SummaryLine::Pair(other)), trailer(DAY, 60, 1, 1, 0, Gaps::NONE)];
    let s = build(&lines, false, day());
    assert_eq!((s.inputs.blocks_checked, s.inputs.blocks_other_slot_length), (1, 1));
    assert_eq!((s.coverage.slot_secs, s.coverage.slots_complete, s.coverage.keyed.flows), (SLOT, 0, 0));
    let mut o = Options::new(day());
    o.slot_secs = 7;
    assert_eq!(Builder::new(&site(false), o).err(), Some("network_summary_slot_secs_invalid"));
    let mut o = Options::new(Period::new(DAY + 60, DAY + 86_400).unwrap());
    o.slot_secs = 300;
    assert_eq!(Builder::new(&site(false), o).err(), Some("network_summary_period_not_whole_slots"));
}

#[test]
fn near_limit_counters_saturate_visibly_and_folded_bytes_stay_apart() {
    let big = u64::MAX - 1;
    let mut lines = Vec::new();
    for i in 0..2u64 {
        let t = DAY + i * SLOT;
        let mut p = pl(t, "192.0.2.10", "203.0.113.5", 443, 6, big, PLAIN);
        p.counts = counts(big, big);
        lines.extend(block(t, vec![p]));
    }
    let s = build(&lines, false, day());
    let c = &s.coverage;
    assert_eq!((c.flows_by_vantage.get("unknown_no_topology").copied(), c.flows_by_vantage_saturated), (Some(u64::MAX), true));
    assert_eq!((c.trailer_flows, c.trailer_flows_saturated), (u64::MAX, true));
    assert!(c.keyed.saturated && c.keyed.flows == u64::MAX && c.keyed.bytes_no_sampling_stated == u64::MAX);
    let lan = s.networks.iter().find(|n| n.name == "LAN").unwrap();
    assert!(lan.to_internet.saturated);
    // one slot with stated-none, sampled, mixed and folded totals: each part is kept apart
    let sampled = SamplingFact::Uniform(SamplingMeta { compat_rate: 100, compat_ie: Some(34), scoped: ScopedRate::None });
    let pairs = vec![
        pl(DAY, "192.0.2.10", "203.0.113.5", 443, 6, 1, PLAIN),
        pl(DAY, "192.0.2.10", "203.0.113.6", 443, 6, 20, sampled),
        pl(DAY, "192.0.2.10", "203.0.113.7", 443, 6, 300, SamplingFact::Mixed),
    ];
    let s = build(&block_full(DAY, pairs, Some(counts(2, 4_000)), Gaps::NONE), false, day());
    let c = &s.coverage;
    assert_eq!((c.keyed.bytes_no_sampling_stated, c.keyed.bytes_sampled, c.keyed.bytes_sampling_mixed), (1, 20, 300));
    assert_eq!((c.folded.flows, c.folded.bytes_sampling_unknown, c.folded.saturated), (2, 4_000, false));
    assert_eq!((c.keyed.flows, c.trailer_flows, c.slots_with_overflow), (3, 5, 1));
    let lan = s.networks.iter().find(|n| n.name == "LAN").unwrap();
    assert_eq!(lan.to_internet.bytes_no_sampling_stated + lan.to_internet.bytes_sampled + lan.to_internet.bytes_sampling_mixed, 321);
}

#[test]
fn pairs_between_inside_networks_are_named_within_the_checked_slots() {
    let lines = block(
        DAY,
        vec![pl(DAY, "192.0.2.10", "198.51.100.7", 445, 6, 5_000, PLAIN), pl(DAY, "192.0.2.10", "203.0.113.9", 443, 6, 7_000, PLAIN)],
    );
    let s = build(&lines, true, day());
    let io = &s.coverage.inside_to_inside;
    assert!(io.seen);
    assert_eq!(io.slots_checked, 1);
    assert_eq!(io.pairs_seen.len(), 1);
    assert_eq!((io.pairs_seen[0].src_network.as_str(), io.pairs_seen[0].dst_network.as_str()), ("LAN", "Servers"));
    let word = |io: &InsideToInside, a: &str, b: &str| io.pairs_not_seen.iter().find(|p| p.src_network == a && p.dst_network == b).map(|p| p.word);
    assert_eq!(word(io, "LAN", "LAN"), Some("not_covered"), "same subnet: the gateway cannot see it");
    assert_eq!(word(io, "IoT", "Servers"), Some("no_retained_pair_evidence"));
    assert_eq!(word(io, "LAN", "Servers"), None, "seen");
    // with no checked slot nothing is never-seen
    let s = build(&lines[..1], true, day());
    let io = &s.coverage.inside_to_inside;
    assert_eq!(word(io, "IoT", "Servers"), Some("no_verified_coverage"));
    assert!(io.statement.starts_with("No slot of this period has verified coverage"));
    // without topology nothing is claimed either way
    let s = build(&block(DAY, vec![pl(DAY, "192.0.2.10", "203.0.113.9", 443, 6, 7_000, PLAIN)]), false, day());
    let io = &s.coverage.inside_to_inside;
    assert!(!io.seen);
    assert_eq!(io.statement, "No retained record identifies traffic between two inside networks in the 1 checked slots.");
    assert!(io.pairs_not_seen.iter().all(|p| p.word == "unknown_coverage"));
    assert_eq!(io.pairs_not_seen.len(), 9);
}

#[test]
fn networks_devices_uploads_protocols_and_sampling_stay_apart() {
    let sampled = SamplingFact::Uniform(SamplingMeta { compat_rate: 100, compat_ie: Some(34), scoped: ScopedRate::None });
    let mut lines = block(
        DAY,
        vec![
            pl(DAY, "192.0.2.10", "203.0.113.9", 443, 6, 7_000, PLAIN),
            pl(DAY, "192.0.2.10", "203.0.113.9", 444, 6, 3_000, sampled),
            pl(DAY, "203.0.113.9", "192.0.2.10", 51_000, 6, 900, PLAIN),
            pl(DAY, "192.0.2.130", "203.0.113.50", 0, 47, u64::MAX - 5, PLAIN),
            pl(DAY, "203.0.113.1", "203.0.113.2", 53, 17, 50, PLAIN),
            pl(DAY, "192.0.2.131", "203.0.113.51", 5_000, 136, 7, PLAIN),
            pl(DAY, "192.0.2.131", "203.0.113.51", 0, 253, 7, PLAIN),
        ],
    );
    let next = DAY + SLOT;
    lines.extend(block(next, vec![pl(next, "192.0.2.130", "203.0.113.50", 0, 47, 10, PLAIN)]));
    let s = build(&lines, false, day());
    let lan = s.networks.iter().find(|n| n.name == "LAN").unwrap();
    assert_eq!((lan.to_internet.bytes_no_sampling_stated, lan.to_internet.bytes_sampled, lan.to_internet.flows), (7_000, 3_000, 2));
    assert_eq!(lan.from_internet.bytes_no_sampling_stated, 900);
    assert_eq!(lan.devices_seen, 1);
    let iot = s.networks.iter().find(|n| n.name == "IoT").unwrap();
    assert!(iot.to_internet.saturated, "an exact sum that would overflow says so");
    assert_eq!(s.outside_to_outside.flows, 1);
    assert_eq!(s.devices_top[0].address, "192.0.2.130");
    let name = |n: u8| s.protocols.iter().find(|p| p.number == n).unwrap().name;
    assert_eq!((name(47), name(136), name(253)), (Some("GRE"), Some("UDPLite"), None));
    assert_eq!(s.upload_destinations_top[0].outside, "203.0.113.50");
    let text = String::from_utf8(encode(&s).unwrap()).unwrap();
    assert!(text.starts_with("{\"schema\":\"spudguard.network_summary/v1\""));
    assert!(text.contains("{\"number\":253,\"name\":null,"), "an unnamed protocol is shown as a number with a null name");
}

fn door_lines() -> Vec<Vec<u8>> {
    let mut lines = Vec::new();
    // a service: three outside addresses reach 192.0.2.20:25565 within the hour; it replies
    for (i, peer) in ["203.0.113.5", "203.0.113.6", "203.0.113.7"].iter().enumerate() {
        let t = DAY + 600 + i as u64 * SLOT;
        let mut pairs = vec![
            pl(t, peer, "192.0.2.20", 25_565, 6, 1_000, PLAIN),
            pl(t, "192.0.2.20", peer, 40_000 + i as u16, 6, 4_000, PLAIN),
        ];
        if i == 0 {
            // a client: replies from 30 servers, each to its own reply port
            for j in 0..30u16 {
                pairs.push(pl(t, &format!("203.0.113.{}", 100 + j), "192.0.2.30", 50_000 + j, 6, 10, PLAIN));
            }
        }
        lines.extend(block(t, pairs));
    }
    // three peers on one port but far apart in time: not a door
    for i in 0..3u64 {
        let t = DAY + 7_200 + i * 7_200;
        lines.extend(block(t, vec![pl(t, &format!("203.0.113.{}", 200 + i), "192.0.2.40", 51_820, 17, 10, PLAIN)]));
    }
    lines
}

#[test]
fn doors_from_checked_blocks_name_the_exact_addresses_summed() {
    let s = build(&door_lines(), false, day());
    assert!(s.inputs.summary_lines_refused.is_empty(), "{:?}", s.inputs.summary_lines_refused);
    assert_eq!(s.doors.found, 1);
    let d = &s.doors.items[0];
    assert_eq!((d.inside.as_str(), d.proto, d.proto_name, d.port), ("192.0.2.20", 6, Some("TCP"), 25_565));
    assert_eq!((d.outside_count, d.outside_count_at_least), (3, false));
    assert_eq!(d.outside_addresses, ["203.0.113.5", "203.0.113.6", "203.0.113.7"]);
    assert_eq!(d.from_outside.bytes_no_sampling_stated, 3_000);
    assert_eq!(d.inside_to_listed_addresses_any_port.bytes_no_sampling_stated, 12_000);
    assert_eq!((d.first_slot_unix, d.last_slot_unix), (Some(DAY + 600), Some(DAY + 1_200)));
    assert_eq!(d.met_rule_slot_unix, Some(DAY + 1_200));
    assert_eq!(d.new_in_period, None, "no table: unknown");
    assert!(d.door_table.is_none() && !s.doors.door_table_read && s.doors.table_inventory.is_none());

    // an unrelated checked block the day before does not make absent history "new"
    let before = DAY - 86_400;
    let mut lines = block(before, vec![pl(before, "192.0.2.10", "203.0.113.5", 443, 6, 1, PLAIN)]);
    lines.extend(door_lines());
    let s = build(&lines, false, day());
    assert_eq!((s.doors.items[0].seen_before_period_in_files, s.doors.items[0].new_in_period), (false, None));
    // the door itself the day before: seen before
    let mut lines = block(before, vec![pl(before, "203.0.113.9", "192.0.2.20", 25_565, 6, 1, PLAIN)]);
    lines.extend(door_lines());
    let s = build(&lines, false, day());
    assert_eq!((s.doors.items[0].seen_before_period_in_files, s.doors.items[0].new_in_period), (true, Some(false)));
}

fn record(inside: &str, port: u16, first_seen: f64, learned: bool) -> DoorRecord {
    DoorRecord {
        inside: inside.into(),
        proto: 6,
        port,
        first_seen,
        last_seen: first_seen + 10.0,
        outside: vec!["203.0.113.9".into()],
        outside_at_least: false,
        bytes_from_outside: Some(1),
        bytes_to_outside: Some(2),
        flows_without_bytes: 0,
        learned,
    }
}

#[test]
fn the_door_table_gives_novelty_and_lists_learned_doors_without_file_evidence() {
    let run = |table: DoorState| {
        let mut b = builder(false, day());
        b.door_table(table);
        run_files(b, &[file(&door_lines())])
    };
    let mid = (DAY + 3_600) as f64;
    // the table first saw the door in the period, and holds a learned door the files never show
    let s = run(DoorState { started: 0.0, doors: vec![record("192.0.2.20", 25_565, mid, false), record("192.0.2.99", 8_443, 5.0, true)] });
    assert_eq!(s.doors.items[0].new_in_period, Some(true));
    let inv = s.doors.table_inventory.as_ref().unwrap();
    assert_eq!((inv.doors, inv.learned), (2, 1));
    assert_eq!((inv.items[0].inside.as_str(), inv.items[0].port, inv.items[0].learned, inv.items[0].met_rule_in_period), ("192.0.2.99", 8_443, true, false));
    assert_eq!((inv.items[1].inside.as_str(), inv.items[1].met_rule_in_period), ("192.0.2.20", true));
    assert!(inv.means.contains("confers no trust"));
    // first seen before the period: not new; after the period's end: unknown
    let s = run(DoorState { started: 0.0, doors: vec![record("192.0.2.20", 25_565, 5.0, false)] });
    assert_eq!(s.doors.items[0].new_in_period, Some(false));
    let s = run(DoorState { started: 0.0, doors: vec![record("192.0.2.20", 25_565, (DAY + 2 * 86_400) as f64, false)] });
    assert_eq!(s.doors.items[0].new_in_period, None);
}

#[test]
fn door_windows_hold_in_either_order_and_a_later_cluster_still_qualifies() {
    let ip = |i: u32| IpAddr::V4(std::net::Ipv4Addr::from(0xCB00_7100 + i)); // 203.0.113.i
    // three addresses, one far later: not a door in either order
    for order in [[0u64, 10_000, 100], [10_000, 0, 100]] {
        let mut acc = DoorAcc::new();
        for (i, t) in order.iter().enumerate() {
            acc.see(ip(i as u32 + 1), *t, 3, 3_600);
        }
        assert_eq!(acc.qualified_at, None, "{order:?}");
    }
    // in either order, three within the window: a door
    for order in [[0u64, 600, 1_200], [1_200, 0, 600]] {
        let mut acc = DoorAcc::new();
        for (i, t) in order.iter().enumerate() {
            acc.see(ip(i as u32 + 1), *t, 3, 3_600);
        }
        assert!(acc.qualified_at.is_some(), "{order:?}");
    }
    // sixteen lone addresses fill the list; a later cluster of three still qualifies
    let mut acc = DoorAcc::new();
    for i in 0..16u32 {
        acc.see(ip(i + 1), u64::from(i) * 7_200, 3, 3_600);
    }
    assert_eq!((acc.qualified_at, acc.distinct, acc.at_least), (None, 16, false));
    for i in 0..3u32 {
        acc.see(ip(100 + i), 200_000 + u64::from(i) * 300, 3, 3_600);
    }
    assert_eq!((acc.qualified_at, acc.distinct, acc.at_least, acc.peers.len()), (Some(200_600), 16, true, 16));
    assert!(acc.peers.iter().any(|(a, _)| *a == ip(102)));
}

#[test]
fn gateway_events_and_alerts_read_only_their_keys() {
    let mut b = builder(false, day());
    let t = DAY as f64 + 100.0;
    let ev = [
        format!(r#"{{"observed_at":{t},"category":"ips_detection","action":"detected","signature":"Gateway IPS signature detected","signature_id":"200","src_ip":"203.0.113.9","dst_ip":"192.0.2.10","dst_port":22,"transport":"tcp","other":1}}"#),
        format!(r#"{{"observed_at":{t},"category":"firewall_policy","action":"blocked","src_ip":"203.0.113.9","dst_ip":"192.0.2.10","dst_port":23}}"#),
        format!(r#"{{"observed_at":{},"category":"firewall_policy","action":"blocked","src_ip":"203.0.113.9","dst_ip":"192.0.2.10","dst_port":23}}"#, t + 5.0),
        format!(r#"{{"observed_at":{t},"category":"firewall_policy","action":"blocked","src_ip":"192.0.2.10","dst_ip":"203.0.113.9","dst_port":23}}"#),
        r#"{"observed_at":"2027-01-16T00:01:40Z","category":"admin_access","action":"observed","src_ip":"192.0.2.11"}"#.to_owned(),
        format!(r#"{{"observed_at":{t},"category":"admin_access","src_ip":"not an address"}}"#),
        r#"{"category":"admin_access"}"#.to_owned(),
        r#"{"observed_at":1,"category":"x","category":"y"}"#.to_owned(),
    ];
    for l in &ev {
        b.gateway_line(Some(l.as_bytes()));
    }
    let alert = format!(r#"{{"defense_flow_type":"new_inbound_service","dst_network":"LAN","observed_at":{t},"src_network":"external","srcip":"203.0.113.9"}}"#);
    b.alert_line(Some(alert.as_bytes()));
    b.alert_line(Some(b"not json"));
    b.start_second_pass();
    let s = b.finish(DAY + 2 * 86_400).unwrap();
    let g = s.gateway_events.unwrap();
    assert_eq!((g.lines, g.lines_refused, g.without_time), (8, 1, 1));
    assert_eq!(g.signatures[0].inside_addresses, ["192.0.2.10"]);
    let b0 = &g.blocks[0];
    assert_eq!(
        (b0.count, b0.src.as_deref(), b0.dst.as_deref(), b0.dst_port, b0.direction),
        (2, Some("203.0.113.9"), Some("192.0.2.10"), Some(23), "inbound")
    );
    assert_eq!((g.blocks[1].direction, g.blocks[1].dst.as_deref()), ("outbound", Some("203.0.113.9")));
    assert_eq!(g.admin_signins.len(), 1);
    assert_eq!((g.admin_signins[0].source.as_str(), g.admin_signins[0].network.as_str()), ("192.0.2.11", "LAN"));
    assert_eq!(g.admin_signins_without_address, 1);
    let a = s.alerts.unwrap();
    assert_eq!(a.by_kind_and_network, vec![("new_inbound_service".to_owned(), "LAN".to_owned(), 1)]);
    assert_eq!(a.lines_refused, 1);
}

#[test]
fn the_line_reader_is_bounded_and_tells_long_and_unterminated_lines_apart() {
    let data = b"short\n0123456789abcdef\nend";
    let mut got = Vec::new();
    for_each_line_end(&mut std::io::BufReader::with_capacity(4, &data[..]), 8, &mut |l| {
        got.push(match l {
            Line::Whole(b) => format!("whole {}", String::from_utf8_lossy(b)),
            Line::TooLong => "too long".to_owned(),
            Line::Unterminated(b) => format!("unterminated {}", String::from_utf8_lossy(b)),
        })
    })
    .unwrap();
    assert_eq!(got, ["whole short", "too long", "unterminated end"]);
    let mut plain = Vec::new();
    for_each_line(&mut &data[..], 8, &mut |l| plain.push(l.map(<[u8]>::to_vec))).unwrap();
    assert_eq!(plain, vec![Some(b"short".to_vec()), None, Some(b"end".to_vec())]);
}

#[test]
fn replayed_segments_and_rotated_blocks_are_counted_once() {
    let segment = Segment { started_unix_ns: (DAY + 7) * 1_000_000_000, pid: 42 };
    let SummaryLine::Start(mut header) = parse_summary_line(&start(DAY, TailState::NewFile, None)).unwrap() else { panic!() };
    header.segment = Some(segment);
    let mut original = vec![enc(SummaryLine::Start(header))];
    let mut counted = block(DAY, vec![pl(DAY, "192.0.2.10", "203.0.113.5", 443, 6, 5, PLAIN)]);
    identify(&mut counted, segment, 1);
    original.extend(counted.clone());
    let mut replay = original.clone();
    replay.extend(counted);
    let report = run_files(builder(true, day()), &[file(&original), file(&replay)]);
    assert_eq!(report.inputs.blocks_checked, 1);
    assert_eq!(report.inputs.blocks_not_counted.get("replayed_identity"), Some(&2));
    assert_eq!((report.coverage.slots_complete, report.coverage.slots_partial), (0, 1));
    assert_eq!(report.coverage.partial_reasons.get("finality_unconfirmed"), Some(&1));
    assert_eq!(report.coverage.keyed.bytes_no_sampling_stated, 5);
}

#[test]
fn an_unreadable_line_cannot_certify_an_empty_block_or_disappear_at_eof() {
    let invalid = b"torn".to_vec();
    let s = build(&[invalid.clone(), trailer(DAY, SLOT, 0, 0, 0, Gaps::NONE)], true, day());
    assert_eq!(s.inputs.blocks_checked, 0);
    assert_eq!(s.inputs.blocks_not_counted.get("damaged"), Some(&1));
    let s = run_files(builder(true, day()), &[invalid]);
    assert_eq!(s.inputs.blocks_not_counted.get("unclosed"), Some(&1));
}

#[test]
fn one_blocks_keyed_and_folded_flows_can_saturate_its_trailer() {
    let mut pair = pl(DAY, "192.0.2.10", "203.0.113.5", 443, 6, 5, PLAIN);
    pair.counts = counts(u64::MAX - 1, 5);
    let report = build(&block_full(DAY, vec![pair], Some(counts(2, 7)), Gaps::NONE), true, day());
    assert_eq!((report.coverage.trailer_flows, report.coverage.trailer_flows_saturated), (u64::MAX, true));
    assert_eq!(report.inputs.blocks_checked, 1);
}

#[test]
fn three_peers_centered_on_a_slot_can_still_span_two_windows() {
    let mut door = DoorAcc::new();
    let addresses = ["203.0.113.1", "203.0.113.2", "203.0.113.3"];
    for (address, offset) in addresses.into_iter().zip([0, 600, 300]) {
        door.see(address.parse().unwrap(), DAY + offset, 3, 300);
    }
    assert_eq!(door.qualified_at, None);
    door.see("203.0.113.1".parse().unwrap(), DAY + 450, 3, 300);
    assert_eq!(door.qualified_at, Some(DAY + 450));
}

#[test]
fn replayed_legacy_start_and_block_are_counted_once() {
    let mut original = vec![start(DAY, TailState::NewFile, None)];
    original.extend(block(DAY, vec![pl(DAY, "192.0.2.10", "203.0.113.5", 443, 6, 5, PLAIN)]));
    let data = file(&original);
    let report = run_files(builder(true, day()), &[data.clone(), data]);
    assert_eq!(report.inputs.blocks_unidentified, 1);
    assert_eq!(report.inputs.blocks_not_counted.get("replayed_identity"), Some(&1));
    assert_eq!(report.coverage.slots_complete, 0);
    assert_eq!(report.coverage.slots_partial, 1);
    assert_eq!(report.coverage.keyed.bytes_no_sampling_stated, 5);
}

#[test]
fn a_v3_witness_cannot_certify_a_legacy_trailer_even_with_matching_identity() {
    let seg = Segment { started_unix_ns: DAY * 1_000_000_000, pid: 1 };
    let mut old = block(DAY, vec![pl(DAY, "192.0.2.10", "203.0.113.5", 443, 6, 100, PLAIN)]);
    identify(&mut old, seg, 1);
    let mut next = block(DAY + SLOT, vec![]);
    identify(&mut next, seg, 2);
    let raw = next.last_mut().unwrap();
    let SummaryLine::Slot(mut trailer) = parse_summary_line(raw).unwrap() else { panic!() };
    trailer.finality = SlotFinality::FinalizesPrevious(DAY);
    trailer.kernel_poll_bounds = Some(crate::conversation::KernelPollBounds {
        from_ns: DAY * 1_000_000_000, through_ns: (DAY + SLOT) * 1_000_000_000,
    });
    *raw = enc(SummaryLine::Slot(trailer));
    old.extend(next);
    let output = build(&old, true, day());
    assert_eq!((output.coverage.slots_complete, output.coverage.slots_partial), (0, 2));
    assert_eq!(output.coverage.keyed.bytes_no_sampling_stated, 100);
}

#[test]
fn actual_writer_amends_settled_slot_when_the_source_loss_interval_overlaps_it() {
    use crate::conversation::{ConversationSummary, LossWindow, SummaryConfig};
    use crate::vantage::GatewayVantage;
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let path = directory.path().join("slots");
    let cfg: SummaryConfig = serde_json::from_value(serde_json::json!({"path":path})).unwrap();
    let at = |second| (DAY + second) * 1_000_000_000u64;
    let mut writer = ConversationSummary::start(&cfg, GatewayVantage::none(), at(0));
    for second in 1..=307 { writer.tick(at(second)); }
    assert_eq!(writer.facts().slots_written, 1);
    writer.source_loss(LossWindow { first_ns: at(299), last_ns: at(307) });
    for second in 308..=607 { writer.tick(at(second)); }
    let report = run_files(builder(false, day()), &[std::fs::read(path).unwrap()]);
    assert_eq!((report.coverage.slots_complete, report.coverage.slots_partial), (0, 2));
    assert_eq!(report.coverage.partial_reasons.get("upstream_loss"), Some(&2));
}

#[test]
fn clock_amendment_marks_an_already_written_slot_partial() {
    let segment = Segment { started_unix_ns: DAY * 1_000_000_000, pid: 1 };
    let mut lines = block(DAY, Vec::new());
    identify(&mut lines, segment, 1);
    lines.push(enc(SummaryLine::ClockGap { slot_start_unix: DAY, slot_secs: SLOT }));
    let report = build(&lines, true, day());
    assert_eq!(report.inputs.blocks_checked, 1);
    assert_eq!((report.coverage.slots_complete, report.coverage.slots_partial), (0, 1));
    assert_eq!(report.coverage.partial_reasons.get("clock_step_backward"), Some(&1));
}

#[test]
fn summary_builder_rechecks_period_bounds_for_direct_callers() {
    let site = site(false);
    let accept = |p| Builder::new(&site, Options::new(p)).map(|_| ());
    for p in [
        Period::last_whole_day(0),
        Period { from_unix: DAY, to_unix: DAY },
        Period { from_unix: DAY, to_unix: DAY - SLOT },
        Period { from_unix: DAY, to_unix: DAY + MAX_PERIOD_SECS + SLOT },
    ] {
        assert_eq!(accept(p), Err("network_summary_period_invalid"));
    }
    assert_eq!(accept(Period { from_unix: DAY, to_unix: DAY + MAX_PERIOD_SECS }), Ok(()));
}

#[test]
fn summary_size_limit_includes_the_newline_and_preserves_compact_json() {
    let mut doc = build(&[], false, day());
    let mut expected = serde_json::to_vec(&doc).unwrap();
    expected.push(b'\n');
    assert_eq!(encode(&doc).unwrap(), expected);

    // Pad one field with single-byte characters so the complete line fits exactly.
    let name = &mut doc.networks.first_mut().unwrap().name;
    name.extend(std::iter::repeat_n('x', MAX_SUMMARY_BYTES - expected.len()));
    assert_eq!(encode(&doc).unwrap().len(), MAX_SUMMARY_BYTES);
    doc.networks.first_mut().unwrap().name.push('x');
    assert_eq!(encode(&doc).unwrap_err(), "network_summary_too_large");
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config {
        cases: 64, failure_persistence: None, ..Default::default()
    })]

    #[test]
    fn summary_slots_and_json_round_trip_near_clock_boundaries(
        end in proptest::prop_oneof![0u64..=DAY_SECS, proptest::prelude::any::<u64>(), (u64::MAX - DAY_SECS)..=u64::MAX],
        slots in 1u64..=24,
    ) {
        let span = slots * SLOT;
        let to_unix = (end - end % SLOT).max(span);
        let p = Period::new(to_unix - span, to_unix).unwrap();
        let doc = build(&[], false, p);
        proptest::prop_assert_eq!(doc.coverage.slots_expected, slots);
        proptest::prop_assert_eq!(doc.coverage.slots_without_verified_coverage, slots);
        let bytes = encode(&doc).unwrap();
        proptest::prop_assert_eq!(bytes.last(), Some(&b'\n'));
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        proptest::prop_assert_eq!(json.get("period"), Some(&serde_json::to_value(p).unwrap()));
    }
}
