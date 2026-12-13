//! The independent golden vectors in `tests/common/vectors.rs` (written without reference to the
//! parser) driven through the collector. That file is another agent's; it is included as-is.

// Lints are silenced here, not in the shared file, which this crate does not edit.
#[path = "common/vectors.rs"]
#[allow(clippy::duplicated_attributes, clippy::too_many_arguments)]
mod vectors;
mod support;

use spud_flow::collector::EventKind;
use spud_flow::model::TimeQuality;
use spud_flow::sequence::SeqEvent;
use spud_flow::{Reason, Version};
use support::*;
use vectors as v;

const EXPORT_NS: u64 = 1_700_000_000 * 1_000_000_000;

#[test]
fn ipfix_ipv4_vector() {
    let mut rig = Rig::new();
    let out = rig.go(&v::ipfix_ipv4_flow_message(5));
    assert_eq!(out.dropped, None);
    let r = &out.records[0];
    assert_eq!(r.src_addr.to_string(), "192.0.2.1");
    assert_eq!(r.dst_addr.to_string(), "198.51.100.2");
    assert_eq!((r.src_port, r.dst_port, r.proto, r.bytes, r.packets), (49_152, 443, 6, 1_500, 3));
    assert_eq!((r.sequence_num, r.observation_domain_id, r.version), (5, 1, Version::Ipfix));
    assert_eq!((r.start_ns, r.end_ns, r.time_quality), (1_700_000_000_000 * 1_000_000, 1_700_000_001_500 * 1_000_000, TimeQuality::Exporter));
    assert_eq!(r.src_mac, [0; 6], "absent MAC renders as all-zero");
    assert_eq!(rig.c.stream_health()[0].expected, 6);
}

#[test]
fn ipfix_ipv6_vector() {
    let mut rig = Rig::new();
    let out = rig.go(&v::ipfix_ipv6_flow_message(0));
    let r = &out.records[0];
    assert_eq!((r.src_addr.to_string(), r.dst_addr.to_string()), ("2001:db8::1".into(), "2001:db8::2".into()));
    assert_eq!((r.src_port, r.dst_port, r.proto_name(), r.bytes, r.packets), (51_000, 8443, "UDP", 2_400, 4));
    assert_eq!(r.end_ns - r.start_ns, 2_000_000_000);
}

#[test]
fn netflow9_vector() {
    let mut rig = Rig::new();
    let out = rig.go(&v::netflow9_ipv4_flow_message(9));
    assert_eq!(out.dropped, None);
    let r = &out.records[0];
    assert_eq!(r.src_addr.to_string(), "192.0.2.10");
    assert_eq!(r.dst_addr.to_string(), "203.0.113.20");
    assert_eq!((r.src_port, r.dst_port, r.proto, r.bytes, r.packets), (12_345, 80, 6, 9_000, 12));
    assert_eq!((r.version, r.observation_domain_id, r.sequence_num), (Version::NetflowV9, 1, 9));
    // uptime 123_456 ms; FIRST_SWITCHED 1_000, LAST_SWITCHED 2_000
    assert_eq!(r.start_ns, EXPORT_NS - 122_456 * 1_000_000);
    assert_eq!(r.end_ns, EXPORT_NS - 121_456 * 1_000_000);
    assert_eq!(rig.c.stats().count(Reason::CountMismatch), 0, "Count 2 = one template + one data record");
    assert_eq!(rig.c.stream_health()[0].expected, 10);
}

#[test]
fn structurally_malformed_vectors_are_refused() {
    let cases: Vec<(&str, Vec<u8>, Reason)> = vec![
        ("length shorter than header", v::ipfix_malformed_length_shorter_than_header(), Reason::Malformed),
        ("set length past end", v::ipfix_malformed_set_length_past_end(), Reason::Malformed),
        ("set length zero", v::ipfix_malformed_set_length_zero(), Reason::Malformed),
        ("wrong version", v::ipfix_malformed_wrong_version(), Reason::UnsupportedVersion),
        ("variable length truncated", v::ipfix_malformed_varlen_truncated(), Reason::Malformed),
    ];
    for (name, bytes, reason) in cases {
        let mut rig = Rig::new();
        let out = rig.go(&bytes);
        assert_eq!(out.dropped, Some(reason), "{name}");
        assert!(out.records.is_empty(), "{name}");
        assert_eq!((rig.c.template_count(), rig.c.stream_count()), (0, 0), "{name}: no state change");
    }
}

#[test]
fn unknown_template_vector_is_recoverable_and_counted() {
    let mut rig = Rig::new();
    let out = rig.go(&v::ipfix_malformed_unknown_template());
    assert_eq!(out.dropped, None, "a missing template is an absence, not a malformed datagram");
    assert!(out.records.is_empty());
    assert_eq!(rig.c.stats().count(Reason::UnknownTemplate), 1);
}

#[test]
fn zero_field_template_is_a_withdrawal_that_is_ignored() {
    let mut rig = Rig::new();
    rig.go(&v::ipfix_ipv4_flow_message(0));
    assert_eq!(rig.c.template_count(), 1);
    let out = rig.go(&v::ipfix_malformed_template_zero_fields());
    assert_eq!(out.dropped, None);
    assert_eq!(rig.c.template_count(), 1, "UDP withdrawals are ignored (RFC 7011 §8.4)");
    assert_eq!(rig.c.stats().count(Reason::TemplateWithdrawalIgnored), 1);
}

#[test]
fn sequence_gap_vector_reports_nine_missing_data_records() {
    let (first, second) = v::ipfix_sequence_gap_pair();
    let mut rig = Rig::new();
    assert_eq!(rig.go(&first).records.len(), 1);
    let out = rig.go(&second);
    assert_eq!(out.records.len(), 1);
    assert!(out.events.iter().any(|e| matches!(e.kind, EventKind::Sequence(SeqEvent::GapOpened(9)))));
    rig.advance(2_000);
    let ev = rig.c.tick(rig.now);
    assert!(ev.iter().any(|e| matches!(e.kind, EventKind::SuspectedMissing { units: 9 })));
    assert_eq!(rig.c.stream_health()[0].seq_stats.suspected_missing, 9);
}

#[test]
fn enterprise_vectors() {
    let mut rig = Rig::new();
    let out = rig.go(&v::ipfix_enterprise_field_template());
    assert_eq!(out.dropped, None, "an enterprise field is valid IPFIX");
    assert_eq!(rig.c.template_count(), 1);
    let mut v9rig = Rig::new();
    let out = v9rig.go(&v::netflow9_malformed_enterprise_bit_field());
    assert_eq!(out.dropped, None, "in v9 bit 15 is just part of an unknown type");
    assert_eq!(v9rig.c.template_count(), 1);
}

#[test]
fn options_template_vector_is_accepted_and_options_data_never_becomes_traffic() {
    let mut rig = Rig::new();
    let msg = v::ipfix_message(1_700_000_000, 0, 1, &[v::ipfix_options_template_sample()]);
    assert_eq!(rig.go(&msg).dropped, None);
    assert_eq!(rig.c.template_count(), 1);
    let mut rec = 1u32.to_be_bytes().to_vec();
    rec.extend_from_slice(&123u64.to_be_bytes());
    let data = v::ipfix_message(1_700_000_000, 0, 1, &[v::ipfix_data_set(v::IPFIX_TEMPLATE_ID_OPTIONS, &[rec])]);
    let out = rig.go(&data);
    assert_eq!((out.dropped, out.records.len()), (None, 0));
    assert_eq!(rig.c.stream_health()[0].expected, 1, "an Options Data record is one sequence unit");
}
