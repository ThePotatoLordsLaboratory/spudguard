//! NetFlow v9 parsing, options scopes and packet-based sequence accounting.

mod support;

use spud_flow::model::{ScopedRate, TimeQuality};
use spud_flow::{Reason, Version};
use support::*;

fn v9_fields() -> Vec<Fld> {
    vec![f(8, 4), f(12, 4), f(7, 2), f(11, 2), f(4, 1), f(1, 4), f(2, 4), f(22, 4), f(21, 4), f(56, 6)]
}

fn v9_rec(bytes: u32, first: u32, last: u32) -> Vec<u8> {
    let mut r = vec![198, 51, 100, 10, 203, 0, 113, 20];
    r.extend(be16(12345));
    r.extend(be16(443));
    r.push(6);
    r.extend(be32(bytes));
    r.extend(be32(10));
    r.extend(be32(first));
    r.extend(be32(last));
    r.extend_from_slice(&[2, 0, 0, 0, 0, 1]);
    r
}

fn v9_msg(seq: u32, uptime: u32, sets: &[Vec<u8>], count: u16) -> Vec<u8> {
    v9(count, uptime, EXPORT_SECS, seq, 7, sets)
}

#[test]
fn v9_template_and_data_with_uptime_relative_times() {
    let mut rig = Rig::new();
    let msg = v9_msg(0, 600_000, &[v9_tpl_set(300, &v9_fields()), set(300, &v9_rec(1000, 590_000, 599_000))], 2);
    let out = rig.go(&msg);
    assert_eq!(out.dropped, None);
    let r = &out.records[0];
    assert_eq!((r.src_addr.to_string(), r.dst_port, r.bytes, r.packets), ("198.51.100.10".into(), 443, 1000, 10));
    assert_eq!((r.version, r.observation_domain_id), (Version::NetflowV9, 7));
    let export_ns = u64::from(EXPORT_SECS) * 1_000_000_000;
    assert_eq!(r.start_ns, export_ns - 10_000 * 1_000_000);
    assert_eq!(r.end_ns, export_ns - 1_000 * 1_000_000);
    assert_eq!(r.time_quality, TimeQuality::Exporter);
    assert_eq!(rig.c.stats().count(Reason::CountMismatch), 0);
}

#[test]
fn v9_uptime_wrap_uses_modular_elapsed_time() {
    let mut rig = Rig::new();
    let msg = v9_msg(0, 5, &[v9_tpl_set(300, &v9_fields()), set(300, &v9_rec(1, u32::MAX - 994, u32::MAX - 4))], 2);
    let r = &rig.go(&msg).records[0].clone();
    let export_ns = u64::from(EXPORT_SECS) * 1_000_000_000;
    assert_eq!(r.start_ns, export_ns - 1_000 * 1_000_000);
    assert_eq!(r.end_ns, export_ns - 10 * 1_000_000);
}

#[test]
fn v9_header_count_is_records_not_bytes_and_a_mismatch_is_counted() {
    let mut rig = Rig::new();
    let sets = [v9_tpl_set(300, &v9_fields()), set(300, &v9_rec(1, 1, 2))];
    let out = rig.go(&v9_msg(0, 100, &sets, 99));
    assert_eq!(out.records.len(), 1, "parsing is driven by the datagram boundary, not Count");
    assert_eq!(rig.c.stats().count(Reason::CountMismatch), 1);
}

#[test]
fn v9_enterprise_bit_is_not_special() {
    let mut rig = Rig::new();
    // 0x8008 is an unknown v9 type, not "enterprise IE 8": it must not feed src_addr
    let fields = [f(0x8008, 4), f(8, 4), f(12, 4)];
    let rec = vec![9, 9, 9, 9, 192, 0, 2, 1, 192, 0, 2, 2];
    let out = rig.go(&v9_msg(0, 100, &[v9_tpl_set(300, &fields), set(300, &rec)], 2));
    assert_eq!(out.records[0].src_addr.to_string(), "192.0.2.1");
}

#[test]
fn v9_variable_length_marker_is_refused() {
    let mut rig = Rig::new();
    let out = rig.go(&v9_msg(0, 100, &[v9_tpl_set(300, &[f(8, 4), f(82, 0xffff)])], 1));
    assert_eq!(out.dropped, Some(Reason::Malformed));
}

#[test]
fn v9_sequence_counts_export_packets_including_template_only_packets() {
    let mut rig = Rig::new();
    rig.go(&v9_msg(0, 100, &[v9_tpl_set(300, &v9_fields())], 1));
    let h = rig.c.stream_health();
    assert_eq!(h.len(), 1);
    assert_eq!(h[0].expected, 1, "a template-only packet still counts as one packet");
    let many: Vec<u8> = (0..3).flat_map(|_| v9_rec(1, 1, 2)).collect();
    rig.go(&v9_msg(1, 200, &[set(300, &many)], 3));
    assert_eq!(rig.c.stream_health()[0].expected, 2, "three records, one packet");
    // skipping a packet is a gap of exactly one export packet
    rig.go(&v9_msg(3, 300, &[set(300, &v9_rec(1, 1, 2))], 1));
    assert_eq!(rig.c.stream_health()[0].seq_stats.gaps_opened, 1);
    rig.advance(3000);
    rig.c.tick(rig.now);
    assert_eq!(rig.c.stream_health()[0].seq_stats.suspected_missing, 1);
}

#[test]
fn v9_options_template_scope_and_sampling_join() {
    let mut rig = Rig::new();
    // scope: system (type 1, len 4); options: SAMPLING_INTERVAL (34) len 4
    let ot = v9_opt_tpl_set(400, &[(1, 4)], &[(34, 4)]);
    let mut orec = be32(0);
    orec.extend(be32(100));
    let sets = [v9_tpl_set(300, &v9_fields()), ot, set(400, &orec), set(300, &v9_rec(1000, 1, 2))];
    let out = rig.go(&v9_msg(0, 100, &sets, 4));
    assert_eq!(out.dropped, None);
    assert_eq!(out.records.len(), 1, "options data never becomes a traffic record");
    let r = &out.records[0];
    assert_eq!(r.sampling.scoped, ScopedRate::OneIn(100));
    assert_eq!((r.sampling.compat_rate, r.sampling.compat_ie), (100, Some(34)));
    assert_eq!(r.bytes, 1000, "counters are never scaled");
    assert_eq!(rig.c.sampling_count(), 1);
}

#[test]
fn v9_options_data_in_a_later_wire_position_still_applies_to_the_datagram() {
    let mut rig = Rig::new();
    let ot = v9_opt_tpl_set(400, &[(1, 4)], &[(34, 4)]);
    rig.go(&v9_msg(0, 100, &[v9_tpl_set(300, &v9_fields()), ot], 2));
    let mut orec = be32(0);
    orec.extend(be32(64));
    // data first, options data after it
    let out = rig.go(&v9_msg(1, 100, &[set(300, &v9_rec(5, 1, 2)), set(400, &orec)], 2));
    assert_eq!(out.records[0].sampling.compat_rate, 64);
}

#[test]
fn v9_interface_scope_resolves_only_for_matching_flows() {
    let mut rig = Rig::new();
    let fields = [f(8, 4), f(12, 4), f(10, 4), f(1, 4)];
    let ot = v9_opt_tpl_set(400, &[(2, 4)], &[(34, 4)]);
    let mut orec = be32(5);
    orec.extend(be32(10));
    rig.go(&v9_msg(0, 1, &[v9_tpl_set(300, &fields), ot, set(400, &orec)], 3));
    let mk = |ifidx: u32| {
        let mut r = vec![192, 0, 2, 1, 192, 0, 2, 2];
        r.extend(be32(ifidx));
        r.extend(be32(77));
        r
    };
    let out = rig.go(&v9_msg(1, 1, &[set(300, &[mk(5), mk(6)].concat())], 2));
    assert_eq!(out.records[0].sampling.scoped, ScopedRate::OneIn(10));
    assert_eq!(out.records[1].sampling.scoped, ScopedRate::None, "another interface is not covered");
}

#[test]
fn v9_scope_type_numbers_do_not_alias_ipfix_information_elements() {
    let mut rig = Rig::new();
    // v9 scope type 3 (line card) is unresolved: it must not become a domain-wide rate
    let ot = v9_opt_tpl_set(400, &[(3, 4)], &[(34, 4)]);
    let mut orec = be32(1);
    orec.extend(be32(10));
    let out = rig.go(&v9_msg(0, 1, &[v9_tpl_set(300, &v9_fields()), ot, set(400, &orec), set(300, &v9_rec(1, 1, 2))], 4));
    assert_eq!(out.records[0].sampling.scoped, ScopedRate::None);
    assert_eq!(rig.c.stats().count(Reason::ScopeUnresolved), 1);
    assert_eq!(rig.c.sampling_count(), 0);
    assert_eq!(out.records[0].sampling.compat_rate, 10, "the legacy scalar still mirrors the old pipeline");
}

#[test]
fn v9_malformed_options_templates_are_refused_atomically() {
    let mut rig = Rig::new();
    // option descriptor length not a multiple of four
    let mut r = be16(400);
    r.extend(be16(4));
    r.extend(be16(5));
    r.extend_from_slice(&[0, 1, 0, 4, 0, 34, 0, 4, 0]);
    let out = rig.go(&v9_msg(0, 1, &[v9_tpl_set(300, &v9_fields()), set(1, &r)], 2));
    assert_eq!(out.dropped, Some(Reason::Malformed));
    assert_eq!(rig.c.template_count(), 0);
    assert_eq!(rig.c.stream_health().len(), 0);
}
