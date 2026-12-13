//! Property tests: parser totality, round trips, state-machine models and bounds.

mod support;

use proptest::prelude::*;
use spud_flow::config::Limits;
use spud_flow::cursor::Cursor;
use spud_flow::detector::{Detector, DetectorConfig, DetectorFlow, FlowProto};
use spud_flow::message::{NoTemplates, parse_datagram};
use spud_flow::model::TimeQuality;
use spud_flow::output::detector_line;
use spud_flow::sequence::{SequenceTracker, State, Units};
use spud_flow::{ParseError, ParseErrorKind, Reason};
use std::collections::HashMap;
use support::*;

fn config() -> ProptestConfig {
    ProptestConfig { cases: 128, failure_persistence: None, ..ProptestConfig::default() }
}

fn warm_rig() -> Rig {
    let mut rig = Rig::new();
    rig.go(&canonical_message(0));
    rig
}

proptest! {
    #![proptest_config(config())]

    /// Arbitrary bytes never panic; a refused datagram never changes cached state or emits records.
    #[test]
    fn arbitrary_bytes_never_panic_or_mutate_on_refusal(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let mut rig = warm_rig();
        let (templates, streams) = (rig.c.template_count(), rig.c.stream_count());
        let out = rig.go(&data);
        if out.dropped.is_some() {
            prop_assert!(out.records.is_empty());
            prop_assert_eq!((rig.c.template_count(), rig.c.stream_count()), (templates, streams));
        }
    }

    /// Mutating a valid IPFIX/v9 message anywhere (including length fields) is always handled.
    #[test]
    fn mutated_valid_messages_are_total(muts in proptest::collection::vec((0usize..120, any::<u8>()), 1..6), v9mode in any::<bool>()) {
        let mut msg = if v9mode {
            v9(2, 100, EXPORT_SECS, 0, 7, &[v9_tpl_set(256, &canonical_fields()), set(256, &spec_record())])
        } else {
            canonical_message(0)
        };
        for (i, b) in muts {
            if let Some(slot) = msg.get_mut(i) {
                *slot = b;
            }
        }
        let mut rig = Rig::new();
        let out = rig.go(&msg);
        if out.dropped.is_some() {
            prop_assert_eq!((rig.c.template_count(), rig.c.stream_count()), (0, 0));
            prop_assert!(out.records.is_empty());
        }
    }

    /// Strict prefixes of a valid message are never accepted.
    #[test]
    fn strict_prefixes_never_accepted(n_records in 1usize..6, cut in 0usize..400) {
        let recs: Vec<Vec<u8>> = (0..n_records).map(|_| spec_record()).collect();
        let msg = ipfix(0, 1, &[ipfix_tpl_set(256, &canonical_fields()), set(256, &recs.concat())]);
        let cut = cut % msg.len();
        let mut rig = Rig::new();
        let out = rig.go(msg.get(..cut).unwrap());
        prop_assert!(out.dropped.is_some());
        prop_assert_eq!(rig.c.template_count(), 0);
    }

    /// parse_datagram is pure and deterministic.
    #[test]
    fn parser_is_deterministic(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let l = Limits::default();
        let a = parse_datagram(&data, &NoTemplates, &l);
        let b = parse_datagram(&data, &NoTemplates, &l);
        match (a, b) {
            (Ok(x), Ok(y)) => {
                prop_assert_eq!((x.data_records, x.staged.len(), x.flows.len()), (y.data_records, y.staged.len(), y.flows.len()));
            }
            (Err(x), Err(y)) => prop_assert_eq!(x, y),
            _ => prop_assert!(false, "non-deterministic result"),
        }
    }

    /// Both wire formats honour the caller's byte cap, including at exact equality.
    /// A shortened Set with a complete outer header reports the original Set offset.
    #[test]
    fn datagram_and_set_boundaries_agree(
        count in 1u16..=8,
        domain in any::<u32>(),
        missing in 1usize..=35,
    ) {
        let records = spec_record().repeat(usize::from(count));
        let mut data = set(300, &records);
        let messages = |s: &[u8]| [
            ipfix(0, domain, &[ipfix_tpl_set(300, &canonical_fields()), s.to_vec()]),
            v9(count + 1, 0, EXPORT_SECS, 0, domain, &[v9_tpl_set(300, &canonical_fields()), s.to_vec()]),
        ];
        let parse = |msg: &[u8], cap: usize| {
            let limits = Limits { max_datagram: cap, ..Limits::default() };
            parse_datagram(msg, &NoTemplates, &limits).map(|p| (p.data_records, p.count_mismatch))
        };
        for msg in messages(&data) {
            prop_assert_eq!(parse(&msg, msg.len()), Ok((u32::from(count), false)));
            let cap = msg.len() - 1;
            prop_assert_eq!(parse(&msg, cap), Err(ParseError::new(ParseErrorKind::Oversized, cap)));
            let mut cfg = cfg();
            cfg.limits.max_datagram = cap;
            prop_assert_eq!(Rig::with(cfg).go(&msg).dropped, Some(Reason::Oversized));
        }
        data.truncate(data.len() - missing);
        for msg in messages(&data) {
            let at = msg.len() - data.len();
            prop_assert_eq!(parse(&msg, msg.len()), Err(ParseError::new(ParseErrorKind::BadSetLength, at)));
            let mut rig = Rig::new();
            let out = rig.go(&msg);
            prop_assert_eq!(out.dropped, Some(Reason::Malformed));
            prop_assert!(out.records.is_empty());
            prop_assert_eq!((rig.c.template_count(), rig.c.stream_count()), (0, 0));
        }
    }

    /// The global bucket is charged first. Each admitted exporter starts with a
    /// full individual bucket and consumes a token for its very first message.
    #[test]
    fn global_and_exporter_charges_match_continuous_refill(
        per_rate in 1u32..=10, per_burst in 1u32..=4,
        global_rate in 1u32..=20, global_burst in 1u32..=8,
        timeline in proptest::collection::vec((any::<bool>(), 0u16..=250), 8..48),
    ) {
        let mut config = cfg();
        config.limits.exporter_rate = per_rate;
        config.limits.exporter_burst = per_burst;
        config.limits.global_rate = global_rate;
        config.limits.global_burst = global_burst;
        let mut rig = Rig::with(config);
        let (mut left, mut right) = (per_burst * 1_000, per_burst * 1_000);
        let mut global = global_burst * 1_000;
        let mut limited = 0u64;
        for (seq, (from_left, dt)) in (0u32..).zip(timeline) {
            rig.advance(u64::from(dt));
            // Model a continuous refill of both exporters, even while one is idle.
            left = (left + u32::from(dt) * per_rate).min(per_burst * 1_000);
            right = (right + u32::from(dt) * per_rate).min(per_burst * 1_000);
            global = (global + u32::from(dt) * global_rate).min(global_burst * 1_000);
            let (peer, credit) = if from_left {
                (addr("192.0.2.10:2055"), &mut left)
            } else {
                (addr("192.0.2.11:2055"), &mut right)
            };
            let spend = |tokens: &mut u32| {
                let Some(after) = tokens.checked_sub(1_000) else { return false };
                *tokens = after;
                true
            };
            let accepted = spend(&mut global) && spend(credit);
            let out = rig.send(peer, &ipfix(seq, 1, &[]));
            limited += u64::from(!accepted);
            prop_assert_eq!(out.dropped, (!accepted).then_some(Reason::RateLimited));
            prop_assert_eq!(rig.c.stats().count(Reason::RateLimited), limited);
        }
    }

    /// A short or extended IPFIX value consumes exactly its bytes, even at the prefix transition.
    #[test]
    fn variable_length_alignment_and_limit(
        len in prop_oneof![Just(0u16), Just(254), Just(255), Just(256), Just(4096), 0u16..=4096],
        extended in any::<bool>(),
        fill in any::<u8>(),
        counter in any::<u64>(),
    ) {
        let fields = [f(8, 4), f(12, 4), f(82, u16::MAX), f(1, 8)];
        let mut record = vec![192, 0, 2, 1, 192, 0, 2, 2];
        let [hi, lo] = len.to_be_bytes();
        if extended || len >= 255 {
            record.extend_from_slice(&[255, hi, lo]);
        } else {
            record.push(lo);
        }
        let size = usize::from(len);
        record.extend(std::iter::repeat_n(fill, size));
        record.extend_from_slice(&counter.to_be_bytes());
        let msg = ipfix(0, 1, &[ipfix_tpl_set(300, &fields), set(300, &record)]);
        let mut cfg = cfg();
        cfg.limits.max_value_bytes = size.max(8);
        let out = Rig::with(cfg.clone()).go(&msg);
        prop_assert_eq!(out.dropped, None);
        prop_assert_eq!(out.records.len(), 1);
        prop_assert_eq!(out.records.first().map(|r| r.bytes), Some(counter));
        if size > 8 {
            cfg.limits.max_value_bytes = size - 1;
            let mut rig = Rig::with(cfg);
            let out = rig.go(&msg);
            prop_assert_eq!(out.dropped, Some(Reason::LimitExceeded));
            prop_assert!(out.records.is_empty());
            prop_assert_eq!(rig.c.template_count(), 0);
        }
    }

    /// IPFIX delta microseconds and v9 uptime milliseconds retain their distinct units.
    #[test]
    fn relative_export_times_obey_age_and_epoch(
        export in prop_oneof![Just(0u32), Just(u32::MAX), any::<u32>()],
        uptime in prop_oneof![Just(0u32), any::<u32>()],
        elapsed in prop_oneof![Just(0u32), Just(1), Just(u32::MAX), any::<u32>(), 0u32..100_000],
        age in prop_oneof![Just(0u64), Just(86_400), 1u64..1000],
    ) {
        let record = |value| {
            let mut bytes = vec![192, 0, 2, 1, 192, 0, 2, 2];
            bytes.extend(be32(value));
            set(300, &bytes)
        };
        let fields = |ie| [f(8, 4), f(12, 4), f(ie, 4)];
        let ipfix_msg = ipfix_at(export, 0, 1, &[ipfix_tpl_set(300, &fields(158)), record(elapsed)]);
        let switched = uptime.wrapping_sub(elapsed);
        let v9_msg = v9(2, uptime, export, 0, 1, &[v9_tpl_set(300, &fields(22)), record(switched)]);
        let export_ns = u64::from(export) * 1_000_000_000;
        for (msg, unit) in [(ipfix_msg, 1_000u64), (v9_msg, 1_000_000)] {
            let mut cfg = cfg();
            cfg.limits.max_flow_age_secs = age;
            let mut rig = Rig::with(cfg);
            let out = rig.go(&msg);
            let delta = u64::from(elapsed) * unit;
            let expected = if delta <= age * 1_000_000_000 && delta <= export_ns {
                (export_ns - delta, TimeQuality::Exporter)
            } else {
                (export_ns, TimeQuality::Fallback)
            };
            prop_assert_eq!(out.records.len(), 1);
            prop_assert_eq!(
                out.records.first().map(|r| (r.start_ns, r.end_ns, r.time_quality)),
                Some((expected.0, expected.0, expected.1))
            );
            prop_assert_eq!(rig.c.stats().count(Reason::TimeUncertain), u64::from(expected.1 == TimeQuality::Fallback));
        }
    }

    /// Round trip: every generated record comes back field for field; splitting the records over
    /// several Sets preserves order and multiplicity; padding of 0..=3 zero bytes is accepted.
    #[test]
    fn record_round_trip_and_set_splitting(
        recs in proptest::collection::vec((any::<[u8;4]>(), any::<[u8;4]>(), any::<u16>(), any::<u16>(), any::<u8>(), any::<u64>(), any::<u64>(), any::<[u8;6]>()), 1..12),
        split in 0usize..12,
        pad in 0usize..4,
    ) {
        let encoded: Vec<Vec<u8>> = recs.iter().map(|(s, d, sp, dp, pr, b, p, m)| canonical_record(*s, *d, *sp, *dp, *pr, *b, *p, *m)).collect();
        let cut = split.min(encoded.len());
        let (a, b) = encoded.split_at(cut);
        let mut sets = vec![ipfix_tpl_set(256, &canonical_fields())];
        for chunk in [a, b] {
            if !chunk.is_empty() {
                let mut body = chunk.concat();
                body.extend(std::iter::repeat_n(0u8, pad));
                sets.push(set(256, &body));
            }
        }
        let mut rig = Rig::new();
        let out = rig.go(&ipfix(0, 1, &sets));
        prop_assert!(out.dropped.is_none());
        prop_assert_eq!(out.records.len(), recs.len());
        for (r, (s, d, sp, dp, pr, by, pk, m)) in out.records.iter().zip(recs.iter()) {
            prop_assert_eq!(r.src_addr, std::net::IpAddr::from(*s));
            prop_assert_eq!(r.dst_addr, std::net::IpAddr::from(*d));
            prop_assert_eq!((r.src_port, r.dst_port, r.proto, r.bytes, r.packets, r.src_mac), (*sp, *dp, *pr, *by, *pk, *m));
        }
        // sequence advanced by exactly the number of data records
        prop_assert_eq!(rig.c.stream_health()[0].expected as usize, recs.len());
    }

    /// Reduced-size encoding: any width 1..=8 holds exactly what fits; sampling never changes it.
    #[test]
    fn reduced_width_counters(width in 1usize..=8, raw in any::<u64>(), rate in 1u32..100_000) {
        let value = if width == 8 { raw } else { raw & ((1u64 << (8 * width)) - 1) };
        let mut rig = Rig::new();
        let w = width as u16;
        let tpl = ipfix_tpl_set(300, &[f(8, 4), f(12, 4), f(1, w)]);
        let otpl = ipfix_opt_tpl_set(400, &[f(149, 4)], &[f(34, 4)]);
        let mut orec = be32(1);
        orec.extend(be32(rate));
        let mut rec = vec![192, 0, 2, 1, 192, 0, 2, 2];
        rec.extend_from_slice(value.to_be_bytes().get(8 - width..).unwrap());
        let out = rig.go(&ipfix(0, 1, &[tpl, otpl, set(400, &orec), set(300, &rec)]));
        prop_assert_eq!(out.records.len(), 1);
        prop_assert_eq!(out.records[0].bytes, value);
        prop_assert_eq!(out.records[0].sampling.compat_rate, rate);
    }

    /// Exact u64 counters survive JSON encoding and the detector's own line parser.
    #[test]
    fn json_u64_round_trip(bytes in any::<u64>(), port in any::<u16>(), mac in any::<[u8;6]>()) {
        let mut rig = Rig::new();
        rig.go(&ipfix(0, 1, &[ipfix_tpl_set(256, &canonical_fields())]));
        let rec = canonical_record([192, 0, 2, 1], [8, 8, 8, 8], 1, port, 6, bytes, 1, mac);
        let out = rig.go(&ipfix(0, 1, &[set(256, &rec)]));
        let line = detector_line(&out.records[0], 16384).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&line).unwrap();
        prop_assert_eq!(v["bytes"].as_u64(), Some(bytes));
        let flow = DetectorFlow::parse_json_line(&line).unwrap();
        prop_assert_eq!((flow.bytes, flow.dst_port, flow.src_mac, flow.proto), (bytes, port, mac, FlowProto::Tcp));
    }

    /// Cursor reads stay in bounds for any buffer and any read plan.
    #[test]
    fn cursor_is_bounds_safe(buf in proptest::collection::vec(any::<u8>(), 0..64), plan in proptest::collection::vec(0usize..80, 0..20)) {
        let mut c = Cursor::new(&buf, 0);
        let mut consumed = 0usize;
        for n in plan {
            let before = c.remaining();
            match c.take(n) {
                Ok(s) => { prop_assert_eq!(s.len(), n); consumed += n; }
                Err(_) => prop_assert_eq!(c.remaining(), before),
            }
        }
        prop_assert!(consumed <= buf.len());
        prop_assert_eq!(c.remaining(), buf.len() - consumed);
    }
}

#[derive(Clone, Debug)]
enum Op {
    Define { port: u8, domain: u8, id: u8 },
    Data { port: u8, domain: u8, id: u8 },
    Advance(u64),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        (0u8..2, 0u8..2, 0u8..2).prop_map(|(port, domain, id)| Op::Define { port, domain, id }),
        (0u8..2, 0u8..2, 0u8..2).prop_map(|(port, domain, id)| Op::Data { port, domain, id }),
        prop_oneof![Just(1u64), Just(1_000), Just(600_000), Just(1_800_000)].prop_map(Op::Advance),
    ]
}

proptest! {
    #![proptest_config(config())]

    /// A small reference model of the template cache: identity is (exporter port, domain, id);
    /// a definition sets a 1800 s deadline; data never refreshes it; expired layouts cannot decode.
    #[test]
    fn template_cache_matches_reference_model(ops in proptest::collection::vec(op(), 1..60)) {
        let mut rig = Rig::new();
        let mut model: HashMap<(u8, u8, u8), u64> = HashMap::new();
        let mut seq = 0u32;
        for o in ops {
            seq += 1;
            match o {
                Op::Define { port, domain, id } => {
                    let from = addr(&format!("192.0.2.10:{}", 2000 + u16::from(port)));
                    let msg = ipfix(seq, u32::from(domain), &[ipfix_tpl_set(256 + u16::from(id), &canonical_fields())]);
                    let out = rig.send(from, &msg);
                    prop_assert!(out.dropped.is_none());
                    model.insert((port, domain, id), rig.now + 1_800_000);
                }
                Op::Data { port, domain, id } => {
                    let from = addr(&format!("192.0.2.10:{}", 2000 + u16::from(port)));
                    let msg = ipfix(seq, u32::from(domain), &[set(256 + u16::from(id), &spec_record())]);
                    let out = rig.send(from, &msg);
                    let alive = model.get(&(port, domain, id)).is_some_and(|d| *d > rig.now);
                    prop_assert_eq!(out.records.len(), usize::from(alive), "decode iff live in the model");
                }
                Op::Advance(ms) => rig.advance(ms),
            }
        }
        rig.c.tick(rig.now);
        let live = model.values().filter(|d| **d > rig.now).count();
        prop_assert_eq!(rig.c.template_count(), live, "expired templates are gone and memory is returned");
    }

    /// Repeated definitions refresh existing entries at capacity. New ones consume a slot
    /// only when both the stream and global tables have room.
    #[test]
    fn template_admission_obeys_both_caps(
        per_stream in 1usize..=4,
        global in 1usize..=8,
        defs in proptest::collection::vec((0u32..3, 256u16..264), 8..32),
    ) {
        let mut cfg = cfg();
        cfg.limits.max_templates_per_stream = per_stream;
        cfg.limits.max_templates_global = global;
        let mut rig = Rig::with(cfg);
        let mut live = Vec::new();
        let (mut refused, mut refreshed) = (0u64, 0u64);
        for (seq, (domain, id)) in (0u32..).zip(defs) {
            let msg = ipfix(seq, domain, &[ipfix_tpl_set(id, &canonical_fields())]);
            prop_assert_eq!(rig.go(&msg).dropped, None);
            if live.contains(&(domain, id)) {
                refreshed += 1;
            } else if live.len() < global && live.iter().filter(|(d, _)| *d == domain).count() < per_stream {
                live.push((domain, id));
            } else {
                refused += 1;
            }
            prop_assert_eq!(rig.c.template_count(), live.len());
            prop_assert_eq!(rig.c.stats().count(Reason::LimitExceeded), refused);
            prop_assert_eq!(rig.c.stats().templates_refreshed, refreshed);
        }
        for (domain, id) in live {
            let out = rig.go(&ipfix(32, domain, &[set(id, &spec_record())]));
            prop_assert_eq!(out.records.len(), 1);
        }
    }

    /// Sequence tracker against an unbounded integer model: in-order messages never open a gap, a
    /// skip of k units opens exactly k, across the u32 wrap.
    #[test]
    fn sequence_matches_unbounded_model(start in any::<u32>(), units in proptest::collection::vec(0u32..50, 1..40), skip_at in 0usize..40, skip in 1u32..1000) {
        let l = Limits::default();
        let mut t = SequenceTracker::default();
        let mut seq = u64::from(start);
        let mut now = 0u64;
        let mut skipped = 0u64;
        for (i, n) in units.iter().enumerate() {
            if i == skip_at {
                seq += u64::from(skip);
                skipped += u64::from(skip);
            }
            t.observe((seq & 0xffff_ffff) as u32, Units::Known(*n), now, &l);
            seq += u64::from(*n);
            now += 1;
        }
        let expect = if skip_at < units.len() && skip_at > 0 { skipped } else { 0 };
        prop_assert_eq!(t.state(), State::Tracking);
        prop_assert_eq!(t.pending_units(), expect);
        t.expire(now + 10_000, &l);
        prop_assert_eq!(t.stats().suspected_missing, expect);
        prop_assert_eq!(t.expected(), (seq & 0xffff_ffff) as u32);
    }

    /// Arbitrary sequence input: never panics, pending detail stays bounded, history is monotonic.
    #[test]
    fn sequence_tracker_is_total_and_monotonic(steps in proptest::collection::vec((any::<u32>(), 0u32..20, any::<bool>(), 0u64..5000), 1..200)) {
        let l = Limits::default();
        let mut t = SequenceTracker::default();
        let mut now = 0u64;
        let mut last = 0u64;
        for (seq, n, unknown, dt) in steps {
            now += dt;
            t.observe(seq, if unknown { Units::Unknown } else { Units::Known(n) }, now, &l);
            prop_assert!(t.pending_gaps() <= l.pending_gaps);
            prop_assert!(t.recent().count() <= l.recent_messages);
            let s = t.stats();
            prop_assert!(s.suspected_missing >= last);
            last = s.suspected_missing;
        }
    }

    /// Detector state stays within its caps whatever the traffic.
    #[test]
    fn detector_state_is_bounded(flows in proptest::collection::vec((0u8..=255, 0u8..=255, 1u16..2000, any::<u32>(), 0u8..3), 1..300)) {
        let cfg = DetectorConfig { max_tracked: 16, ..spud_flow::site::testing::detector_config() };
        let mut d = Detector::new(cfg, [], 0.0, None);
        for (i, (a, b, port, bytes, proto)) in flows.into_iter().enumerate() {
            let flow = DetectorFlow {
                src: std::net::IpAddr::from([192, 0, 2, 128 | (a & 63)]),
                dst: if b % 2 == 0 { std::net::IpAddr::from([198, 51, 100, b]) } else { std::net::IpAddr::from([93, 184, b, a]) },
                dst_port: port,
                bytes: u64::from(bytes),
                proto: match proto { 0 => FlowProto::Tcp, 1 => FlowProto::Udp, _ => FlowProto::Other },
                src_mac: [2, 0, 0, 0, a, b],
                sampling_rate: 1,
            };
            d.observe(&flow, 1_000_000.0 + i as f64 * 0.01);
            let (v, h, u, al) = d.tracked();
            prop_assert!(v <= 16 && h <= 16 && u <= 16 && al <= 16, "{v} {h} {u} {al}");
        }
    }

    /// Every refusal reason is reachable only through counters: counters never decrease.
    #[test]
    fn counters_are_monotonic(data in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..200), 1..30)) {
        let mut rig = Rig::new();
        let mut prev: Vec<u64> = Reason::ALL.iter().map(|r| rig.c.stats().count(*r)).collect();
        for d in data {
            rig.go(&d);
            rig.advance(10);
            let cur: Vec<u64> = Reason::ALL.iter().map(|r| rig.c.stats().count(*r)).collect();
            prop_assert!(cur.iter().zip(prev.iter()).all(|(c, p)| c >= p));
            prev = cur;
        }
    }
}
