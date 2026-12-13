//! IPFIX parsing and normalisation through the collector.

mod support;

use spud_flow::model::TimeQuality;
use spud_flow::output::detector_line;
use spud_flow::{Reason, Version};
use support::*;

#[test]
fn canonical_fixture_projects_to_the_six_detector_fields() {
    let msg = canonical_message(0);
    assert_eq!(msg.len(), 96, "16 header + 40 template set + 40 data set (one zero pad byte)");
    let mut rig = Rig::new();
    let out = rig.go(&msg);
    assert_eq!(out.dropped, None);
    assert_eq!(out.records.len(), 1);
    let r = &out.records[0];
    assert_eq!(r.src_addr.to_string(), "198.51.100.10");
    assert_eq!(r.dst_addr.to_string(), "203.0.113.20");
    assert_eq!((r.src_port, r.dst_port, r.proto, r.bytes, r.packets), (12345, 443, 6, 1000, 10));
    assert_eq!(r.src_mac, [2, 0, 0, 0, 0, 1]);
    assert_eq!((r.sequence_num, r.observation_domain_id, r.version), (0, 1, Version::Ipfix));
    assert_eq!(r.time_quality, TimeQuality::ExportTime);
    let line = String::from_utf8(detector_line(r, 16384).unwrap()).unwrap();
    let v: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(
        v,
        serde_json::json!({"src_addr":"198.51.100.10","dst_addr":"203.0.113.20","dst_port":443,"bytes":1000,"proto":"TCP","src_mac":"02:00:00:00:00:01"})
    );
    assert_eq!(rig.c.template_count(), 1);
    assert_eq!(rig.c.stats().count(Reason::SamplingUnknown), 1, "no sampling descriptor: reported, not guessed");
}

/// Every strict prefix is refused, never panics and never mutates state.
#[test]
fn every_strict_prefix_of_the_canonical_message_is_refused() {
    let msg = canonical_message(0);
    for n in 0..msg.len() {
        let mut rig = Rig::new();
        let out = rig.go(msg.get(..n).unwrap());
        assert!(out.dropped.is_some(), "prefix {n} was accepted");
        assert!(out.records.is_empty());
        assert_eq!((rig.c.template_count(), rig.c.stream_count()), (0, 0), "prefix {n} changed state");
    }
}

#[test]
fn message_length_must_equal_datagram_length() {
    let mut rig = Rig::new();
    let mut longer = canonical_message(0);
    longer.push(0);
    assert_eq!(rig.go(&longer).dropped, Some(Reason::Malformed));
    let mut wrong = canonical_message(0);
    if let Some(b) = wrong.get_mut(3) {
        *b = 95;
    }
    assert_eq!(rig.go(&wrong).dropped, Some(Reason::Malformed));
    assert_eq!(rig.c.template_count(), 0);
}

#[test]
fn unsupported_version_and_garbage_are_counted_not_fatal() {
    let mut rig = Rig::new();
    assert_eq!(rig.go(&[0, 5, 0, 0, 0, 0]).dropped, Some(Reason::UnsupportedVersion));
    assert_eq!(rig.go(&[]).dropped, Some(Reason::Empty));
    assert_eq!(rig.go(&[0xff; 64]).dropped, Some(Reason::UnsupportedVersion));
    assert_eq!(rig.c.stats().count(Reason::UnsupportedVersion), 2);
}

#[test]
fn padding_policy() {
    let mut rig = Rig::new();
    let t = ipfix_tpl_set(256, &canonical_fields());
    rig.go(&ipfix(0, 1, &[t]));
    // three zero bytes of padding: accepted
    let mut rec = spec_record();
    rec.extend_from_slice(&[0, 0, 0]);
    assert_eq!(rig.go(&ipfix(0, 1, &[set(256, &rec)])).records.len(), 1);
    // four zero bytes: more than the 3-byte padding allowance
    let mut rec = spec_record();
    rec.extend_from_slice(&[0, 0, 0, 0]);
    assert_eq!(rig.go(&ipfix(1, 1, &[set(256, &rec)])).dropped, Some(Reason::Malformed));
    // non-zero residue
    let mut rec = spec_record();
    rec.push(7);
    assert_eq!(rig.go(&ipfix(1, 1, &[set(256, &rec)])).dropped, Some(Reason::Malformed));
    // truncated second record
    let mut rec = spec_record();
    rec.extend_from_slice(spec_record().get(..20).unwrap());
    assert_eq!(rig.go(&ipfix(1, 1, &[set(256, &rec)])).dropped, Some(Reason::Malformed));
}

#[test]
fn zero_valued_record_is_a_record_not_padding() {
    let mut rig = Rig::new();
    rig.go(&ipfix(0, 1, &[ipfix_tpl_set(256, &canonical_fields())]));
    let out = rig.go(&ipfix(0, 1, &[set(256, &[0u8; 35])]));
    assert_eq!(out.records.len(), 1);
    assert_eq!(out.records[0].src_addr.to_string(), "0.0.0.0");
    assert_eq!(out.records[0].bytes, 0);
}

#[test]
fn bytes_beyond_two_pow_53_are_exact() {
    let mut rig = Rig::new();
    rig.go(&ipfix(0, 1, &[ipfix_tpl_set(256, &canonical_fields())]));
    let big = (1u64 << 53) + 1;
    let rec = canonical_record([192, 0, 2, 1], [192, 0, 2, 2], 1, 2, 17, big, u64::MAX, [0; 6]);
    let out = rig.go(&ipfix(0, 1, &[set(256, &rec)]));
    let r = &out.records[0];
    assert_eq!((r.bytes, r.packets), (big, u64::MAX));
    let line = String::from_utf8(detector_line(r, 16384).unwrap()).unwrap();
    assert!(line.contains(&big.to_string()));
    assert_eq!(r.proto_name(), "UDP");
}

#[test]
fn reduced_size_integers_and_unknown_fields() {
    let mut rig = Rig::new();
    let fields = [f(8, 4), f(12, 4), f(7, 1), f(11, 2), f(4, 1), f(1, 3), f(2, 5), fe(999, 4, 0), f(9999, 2), f(56, 6)];
    rig.go(&ipfix(0, 1, &[ipfix_tpl_set(300, &fields)]));
    let mut rec = vec![192, 0, 2, 1, 192, 0, 2, 2, 200, 0x1f, 0x90, 6, 0x01, 0x00, 0x00, 0, 0, 0, 0, 9];
    rec.extend_from_slice(&[1, 2, 3, 4, 5, 6, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    let out = rig.go(&ipfix(0, 1, &[set(300, &rec)]));
    let r = &out.records[0];
    assert_eq!((r.src_port, r.dst_port, r.bytes, r.packets), (200, 8080, 65536, 9));
    assert_eq!(r.src_mac, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff], "unknown fields consumed their bytes only");
}

#[test]
fn enterprise_field_with_standard_number_is_not_a_standard_field() {
    let mut rig = Rig::new();
    // enterprise IE 1 (octetDeltaCount's number) with PEN 0 must NOT feed `bytes`.
    let fields = [f(8, 4), f(12, 4), f(1, 8), fe(1, 8, 0)];
    rig.go(&ipfix(0, 1, &[ipfix_tpl_set(300, &fields)]));
    let mut rec = vec![192, 0, 2, 1, 192, 0, 2, 2];
    rec.extend_from_slice(&5u64.to_be_bytes());
    rec.extend_from_slice(&999u64.to_be_bytes());
    let out = rig.go(&ipfix(0, 1, &[set(300, &rec)]));
    assert_eq!(out.records[0].bytes, 5);
}

#[test]
fn in_out_aliases_last_encountered_wins_in_both_orders() {
    let mut rig = Rig::new();
    rig.go(&ipfix(0, 1, &[ipfix_tpl_set(300, &[f(8, 4), f(12, 4), f(1, 4), f(23, 4), f(2, 4), f(24, 4), f(56, 6), f(81, 6)])]));
    let mut rec = vec![192, 0, 2, 1, 192, 0, 2, 2];
    rec.extend(be32(100));
    rec.extend(be32(200));
    rec.extend(be32(7));
    rec.extend(be32(8));
    rec.extend_from_slice(&[1; 6]);
    rec.extend_from_slice(&[2; 6]);
    let r = &rig.go(&ipfix(0, 1, &[set(300, &rec)])).records[0].clone();
    assert_eq!((r.bytes, r.packets, r.src_mac), (200, 8, [2; 6]), "not summed, last wins");
    rig.go(&ipfix(0, 1, &[ipfix_tpl_set(301, &[f(8, 4), f(12, 4), f(23, 4), f(1, 4)])]));
    let mut rec = vec![192, 0, 2, 1, 192, 0, 2, 2];
    rec.extend(be32(100));
    rec.extend(be32(200));
    let r = &rig.go(&ipfix(0, 1, &[set(301, &rec)])).records[0].clone();
    assert_eq!(r.bytes, 200);
    rig.go(&ipfix(0, 1, &[ipfix_tpl_set(302, &[f(8, 4), f(12, 4), f(1, 4), f(23, 4)])]));
    let r = &rig.go(&ipfix(0, 1, &[set(302, &rec)])).records[0].clone();
    assert_eq!(r.bytes, 200, "IE 1 then IE 23: the later 23 wins");
}

#[test]
fn ipv6_flow_and_address_replacement_policy() {
    let mut rig = Rig::new();
    rig.go(&ipfix(0, 1, &[ipfix_tpl_set(300, &[f(27, 16), f(28, 16), f(4, 1), f(1, 8)])]));
    let mut rec = Vec::new();
    rec.extend_from_slice(&"2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
    rec.extend_from_slice(&"2001:db8::2".parse::<std::net::Ipv6Addr>().unwrap().octets());
    rec.push(58);
    rec.extend_from_slice(&77u64.to_be_bytes());
    let r = &rig.go(&ipfix(0, 1, &[set(300, &rec)])).records[0].clone();
    assert_eq!(r.src_addr.to_string(), "2001:db8::1");
    assert_eq!(r.proto_name(), "IPv6-ICMP");
    // zero v4 first, real v6 second, zero v4 third: the real address survives
    rig.go(&ipfix(1, 1, &[ipfix_tpl_set(301, &[f(8, 4), f(27, 16), f(8, 4), f(12, 4), f(28, 16)])]));
    let mut rec = vec![0, 0, 0, 0];
    rec.extend_from_slice(&"2001:db8::9".parse::<std::net::Ipv6Addr>().unwrap().octets());
    rec.extend_from_slice(&[0, 0, 0, 0]);
    rec.extend_from_slice(&[0, 0, 0, 0]);
    rec.extend_from_slice(&"2001:db8::a".parse::<std::net::Ipv6Addr>().unwrap().octets());
    let out = rig.go(&ipfix(1, 1, &[set(301, &rec)]));
    assert_eq!(out.records[0].src_addr.to_string(), "2001:db8::9");
}

#[test]
fn family_conflict_and_incomplete_records_are_withheld_and_counted() {
    let mut rig = Rig::new();
    rig.go(&ipfix(0, 1, &[ipfix_tpl_set(300, &[f(8, 4), f(28, 16)]), ipfix_tpl_set(301, &[f(8, 4), f(1, 8)])]));
    let mut rec = vec![192, 0, 2, 1];
    rec.extend_from_slice(&[0; 16]);
    let out = rig.go(&ipfix(0, 1, &[set(300, &rec)]));
    assert!(out.records.is_empty());
    assert_eq!(rig.c.stats().count(Reason::FamilyConflict), 1);
    let mut rec = vec![192, 0, 2, 1];
    rec.extend_from_slice(&5u64.to_be_bytes());
    let out = rig.go(&ipfix(1, 1, &[set(301, &rec)]));
    assert!(out.records.is_empty());
    assert_eq!(rig.c.stats().count(Reason::IncompleteRecord), 1);
}

#[test]
fn invalid_known_widths_withhold_only_that_record() {
    let mut rig = Rig::new();
    // IE 11 declared 4 wide: a port may be 1 or 2 bytes
    rig.go(&ipfix(0, 1, &[ipfix_tpl_set(300, &[f(8, 4), f(12, 4), f(11, 4)]), ipfix_tpl_set(301, &[f(8, 4), f(12, 4), f(1, 9)])]));
    let rec = vec![192, 0, 2, 1, 192, 0, 2, 2, 0, 0, 1, 187];
    let out = rig.go(&ipfix(0, 1, &[set(300, &rec)]));
    assert!(out.records.is_empty());
    assert_eq!(rig.c.stats().count(Reason::MappingError), 1);
    assert_eq!(rig.c.template_count(), 2, "mapping errors do not undo template state");
    let mut rec = vec![192, 0, 2, 1, 192, 0, 2, 2];
    rec.extend_from_slice(&[0; 9]);
    assert!(rig.go(&ipfix(1, 1, &[set(301, &rec)])).records.is_empty(), "9-byte counter is wider than u64");
    assert_eq!(rig.c.stats().count(Reason::MappingError), 2);
}

#[test]
fn variable_length_fields_in_data_records() {
    let mut rig = Rig::new();
    rig.go(&ipfix(0, 1, &[ipfix_tpl_set(300, &[f(8, 4), f(82, 0xffff), f(12, 4), f(1, 8)])]));
    let mut rec = vec![192, 0, 2, 1];
    rec.push(4);
    rec.extend_from_slice(b"eth0");
    rec.extend_from_slice(&[192, 0, 2, 2]);
    rec.extend_from_slice(&42u64.to_be_bytes());
    let mut rec2 = vec![192, 0, 2, 3];
    rec2.extend_from_slice(&[255, 0, 2, b'a', b'b']);
    rec2.extend_from_slice(&[192, 0, 2, 4]);
    rec2.extend_from_slice(&43u64.to_be_bytes());
    let mut rec3 = vec![192, 0, 2, 5, 0];
    rec3.extend_from_slice(&[192, 0, 2, 6]);
    rec3.extend_from_slice(&44u64.to_be_bytes());
    let out = rig.go(&ipfix(0, 1, &[set(300, &[rec, rec2, rec3].concat())]));
    assert_eq!(out.records.iter().map(|r| r.bytes).collect::<Vec<_>>(), vec![42, 43, 44]);
    // prefix promises 200 bytes, only 3 exist
    let mut bad = vec![192, 0, 2, 1, 200];
    bad.extend_from_slice(&[1, 2, 3]);
    assert_eq!(rig.go(&ipfix(3, 1, &[set(300, &bad)])).dropped, Some(Reason::Malformed));
    // a value longer than the opaque-value cap is a limit, not a panic
    let mut huge = vec![192, 0, 2, 1, 255, 0x20, 0x00];
    huge.extend(vec![0u8; 8192]);
    assert_eq!(rig.go(&ipfix(3, 1, &[set(300, &huge)])).dropped, Some(Reason::LimitExceeded));
}

#[test]
fn later_malformed_set_rolls_back_the_whole_datagram() {
    let mut rig = Rig::new();
    let bad = set(256, &[1, 2, 3]); // shorter than one record and non-zero
    let out = rig.go(&ipfix(0, 1, &[ipfix_tpl_set(256, &canonical_fields()), bad]));
    assert_eq!(out.dropped, Some(Reason::Malformed));
    assert_eq!(rig.c.template_count(), 0, "no template from a failed datagram");
    assert_eq!(rig.c.stream_count(), 0);
}

#[test]
fn unknown_template_set_is_recoverable_and_other_sets_commit() {
    let mut rig = Rig::new();
    let mut rec = spec_record();
    rec.push(0);
    let out = rig.go(&ipfix(0, 1, &[set(999, &[0; 12]), ipfix_tpl_set(256, &canonical_fields()), set(256, &rec)]));
    assert_eq!(out.dropped, None);
    assert_eq!(out.records.len(), 1, "valid independent records survive");
    assert_eq!(rig.c.template_count(), 1, "valid staged definition committed");
    assert_eq!(rig.c.stats().count(Reason::UnknownTemplate), 1);
}

#[test]
fn data_set_before_its_template_in_one_datagram_is_not_revisited() {
    let mut rig = Rig::new();
    let mut rec = spec_record();
    rec.push(0);
    let out = rig.go(&ipfix(0, 1, &[set(256, &rec), ipfix_tpl_set(256, &canonical_fields())]));
    assert!(out.records.is_empty());
    assert_eq!(rig.c.template_count(), 1);
}

#[test]
fn reserved_set_ids_are_skipped_and_counted() {
    let mut rig = Rig::new();
    let out = rig.go(&ipfix(0, 1, &[set(7, &[1, 2, 3, 4]), set(0, &[0; 4]), set(1, &[0; 4])]));
    assert_eq!(out.dropped, None);
    assert_eq!(rig.c.stats().count(Reason::UnsupportedSet), 3);
}

#[test]
fn template_ids_below_256_and_zero_progress_layouts_are_refused() {
    let mut rig = Rig::new();
    assert_eq!(rig.go(&ipfix(0, 1, &[set(2, &ipfix_tpl_record(255, &[f(8, 4)]))])).dropped, Some(Reason::Malformed));
    assert_eq!(rig.go(&ipfix(0, 1, &[ipfix_tpl_set(256, &[f(8, 0)])])).dropped, Some(Reason::Malformed));
    assert_eq!(rig.c.template_count(), 0);
}

#[test]
fn template_withdrawal_is_ignored_and_never_becomes_an_empty_layout() {
    let mut rig = Rig::new();
    rig.go(&canonical_message(0));
    assert_eq!(rig.c.template_count(), 1);
    rig.go(&ipfix(1, 1, &[set(2, &be16(256).into_iter().chain(be16(0)).collect::<Vec<u8>>())]));
    assert_eq!(rig.c.template_count(), 1);
    assert_eq!(rig.c.stats().count(Reason::TemplateWithdrawalIgnored), 1);
    let out = rig.go(&canonical_data(1, &[spec_record()]));
    assert_eq!(out.records.len(), 1, "layout still decodes data");
}

#[test]
fn flow_timestamps_are_checked_integers() {
    let mut rig = Rig::new();
    rig.go(&ipfix(0, 1, &[ipfix_tpl_set(300, &[f(8, 4), f(12, 4), f(152, 8), f(153, 8)])]));
    let start = u64::from(EXPORT_SECS - 10) * 1000 + 250;
    let end = u64::from(EXPORT_SECS - 1) * 1000;
    let mut rec = vec![192, 0, 2, 1, 192, 0, 2, 2];
    rec.extend_from_slice(&start.to_be_bytes());
    rec.extend_from_slice(&end.to_be_bytes());
    let r = &rig.go(&ipfix(0, 1, &[set(300, &rec)])).records[0].clone();
    assert_eq!((r.start_ns, r.end_ns, r.time_quality), (start * 1_000_000, end * 1_000_000, TimeQuality::Exporter));
    // a flow from the year 1970 is implausible: fall back to export time and say so
    let mut rec = vec![192, 0, 2, 1, 192, 0, 2, 2];
    rec.extend_from_slice(&1000u64.to_be_bytes());
    rec.extend_from_slice(&2000u64.to_be_bytes());
    let r = &rig.go(&ipfix(1, 1, &[set(300, &rec)])).records[0].clone();
    assert_eq!((r.start_ns, r.time_quality), (u64::from(EXPORT_SECS) * 1_000_000_000, TimeQuality::Fallback));
    assert_eq!(rig.c.stats().count(Reason::TimeUncertain), 1);
}

#[test]
fn exact_duplicate_datagrams_are_suppressed_inside_the_window_only() {
    let mut rig = Rig::new();
    let m = canonical_message(0);
    assert_eq!(rig.go(&m).records.len(), 1);
    rig.advance(500);
    let out = rig.go(&m);
    assert_eq!((out.dropped, out.records.len()), (Some(Reason::Duplicate), 0));
    assert_eq!(rig.c.stats().count(Reason::Duplicate), 1);
    rig.advance(2500);
    assert_ne!(rig.go(&m).dropped, Some(Reason::Duplicate), "outside the 2 s window it is processed again");
    // a different packet with the same sequence number is not a duplicate
    let other = canonical_data(1, &[spec_record()]);
    assert!(rig.go(&other).dropped.is_none());
}

#[test]
fn record_budget_per_datagram_drops_atomically() {
    let mut cfg = cfg();
    cfg.limits.max_records = 3;
    let mut rig = Rig::with(cfg);
    let recs: Vec<Vec<u8>> = (0..4).map(|_| spec_record()).collect();
    let out = rig.go(&ipfix(0, 1, &[ipfix_tpl_set(256, &canonical_fields()), set(256, &recs.concat())]));
    assert_eq!(out.dropped, Some(Reason::LimitExceeded));
    assert_eq!(rig.c.template_count(), 0);
}
