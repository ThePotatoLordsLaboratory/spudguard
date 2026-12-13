//! BN-06 byte-counter semantics and flow direction, through the collector.
//!
//! Synthetic fixtures only. They show parsing behaviour, not what a live exporter sends.

mod support;

use spud_flow::model::{Counter, FlowDirection};
use spud_flow::output::{counted_line, detector_line};
use spud_flow::Reason;
use support::*;

/// Template 300: src, dst, ports, proto only: no counters, no direction.
fn bare_message(seq: u32) -> Vec<u8> {
    let fields = [f(8, 4), f(12, 4), f(7, 2), f(11, 2), f(4, 1)];
    let mut rec = vec![198, 51, 100, 10, 203, 0, 113, 20];
    rec.extend(be16(12345));
    rec.extend(be16(443));
    rec.push(6);
    rec.push(0); // alignment pad
    ipfix(seq, 1, &[ipfix_tpl_set(300, &fields), set(300, &rec)])
}

#[test]
fn missing_byte_and_packet_counts_are_unavailable_not_zero() {
    let mut rig = Rig::new();
    let out = rig.go(&bare_message(0));
    assert_eq!(out.records.len(), 1);
    let r = &out.records[0];
    assert_eq!(r.byte_count, Counter::Unavailable);
    assert_eq!(r.packet_count, Counter::Unavailable);
    assert_eq!(r.byte_count.value(), None);
    assert_eq!(r.bytes, 0, "legacy field keeps its compatibility zero");
    assert_ne!(r.byte_count, Counter::Measured(0));
    let st = rig.c.stats();
    assert_eq!((st.bytes_unavailable, st.packets_unavailable), (1, 1));
}

#[test]
fn exporter_reported_zero_is_a_measured_zero() {
    let mut rig = Rig::new();
    let rec = canonical_record([198, 51, 100, 10], [203, 0, 113, 20], 1, 2, 17, 0, 0, [0; 6]);
    let mut padded = rec.clone();
    padded.push(0);
    let msg = ipfix(0, 1, &[ipfix_tpl_set(256, &canonical_fields()), set(256, &padded)]);
    let out = rig.go(&msg);
    let r = &out.records[0];
    assert_eq!(r.byte_count, Counter::Measured(0));
    assert_eq!(r.packet_count, Counter::Measured(0));
    assert_eq!(rig.c.stats().bytes_unavailable, 0);
}

#[test]
fn measured_counters_pass_through_unscaled() {
    let mut rig = Rig::new();
    let out = rig.go(&canonical_message(0));
    let r = &out.records[0];
    assert_eq!((r.byte_count, r.packet_count), (Counter::Measured(1000), Counter::Measured(10)));
    assert_eq!((r.bytes, r.packets), (1000, 10));
}

#[test]
fn counted_line_shows_null_for_unavailable_and_basis_for_every_count() {
    let mut rig = Rig::new();
    let bare = rig.go(&bare_message(0));
    let v: serde_json::Value = serde_json::from_slice(&counted_line(&bare.records[0], 16384).unwrap()).unwrap();
    assert!(v["bytes"].is_null() && v["packets"].is_null());
    assert_eq!((v["bytes_basis"].as_str(), v["packets_basis"].as_str()), (Some("unavailable"), Some("unavailable")));
    assert_eq!(v["direction"], "missing");

    let mut rig = Rig::new();
    let full = rig.go(&canonical_message(0));
    let v: serde_json::Value = serde_json::from_slice(&counted_line(&full.records[0], 16384).unwrap()).unwrap();
    assert_eq!((v["bytes"].as_u64(), v["bytes_basis"].as_str()), (Some(1000), Some("measured")));
    // The legacy detector line is unchanged: still six keys with a numeric bytes value.
    let legacy: serde_json::Value = serde_json::from_slice(&detector_line(&full.records[0], 16384).unwrap()).unwrap();
    assert_eq!(legacy.as_object().unwrap().len(), 6);
}

fn directed_message(seq: u32, dir: &[u8], width: u16) -> Vec<u8> {
    let fields = [f(8, 4), f(12, 4), f(4, 1), f(61, width)];
    let mut rec = vec![198, 51, 100, 10, 203, 0, 113, 20, 6];
    rec.extend_from_slice(dir);
    while rec.len() % 4 != 0 {
        rec.push(0);
    }
    ipfix(seq, 1, &[ipfix_tpl_set(310, &fields), set(310, &rec)])
}

#[test]
fn direction_is_explicit_when_present_and_missing_when_not() {
    let mut rig = Rig::new();
    assert_eq!(rig.go(&bare_message(0)).records[0].direction, FlowDirection::Missing);
    assert_eq!(rig.c.stats().direction_missing, 1);

    let mut rig = Rig::new();
    assert_eq!(rig.go(&directed_message(0, &[0], 1)).records[0].direction, FlowDirection::Ingress);
    let mut rig = Rig::new();
    assert_eq!(rig.go(&directed_message(0, &[1], 1)).records[0].direction, FlowDirection::Egress);
    assert_eq!(rig.c.stats().direction_missing, 0);
}

#[test]
fn bad_direction_values_are_invalid_not_ingress() {
    let mut rig = Rig::new();
    let out = rig.go(&directed_message(0, &[7], 1));
    assert_eq!(out.records[0].direction, FlowDirection::Invalid);
    assert_eq!(rig.c.stats().direction_invalid, 1);
    // A two-byte direction field is not a valid flowDirection either; the flow is kept.
    let mut rig = Rig::new();
    let out = rig.go(&directed_message(0, &[0, 0], 2));
    assert_eq!(out.records[0].direction, FlowDirection::Invalid);
    assert_eq!(out.dropped, None);
    assert_eq!(rig.c.stats().count(Reason::MappingError), 0);
}
