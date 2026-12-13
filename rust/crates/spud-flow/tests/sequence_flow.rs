//! Sequence accounting through the collector: loss is recorded, never hidden.

mod support;

use spud_flow::collector::EventKind;
use spud_flow::sequence::{SeqEvent, State};
use spud_flow::Reason;
use support::*;

fn opts_tpl() -> Vec<u8> {
    ipfix_opt_tpl_set(400, &[f(149, 4)], &[f(34, 4)])
}

fn opts_rec(domain: u32, interval: u32) -> Vec<u8> {
    let mut r = be32(domain);
    r.extend(be32(interval));
    r
}

fn expected(rig: &Rig) -> u32 {
    rig.c.stream_health()[0].expected
}

#[test]
fn options_data_records_advance_ipfix_sequence_by_two_template_only_by_zero() {
    let mut rig = Rig::new();
    // message 0: templates only (flow + options): advances by zero
    rig.go(&ipfix(0, 1, &[ipfix_tpl_set(256, &canonical_fields()), opts_tpl()]));
    assert_eq!(expected(&rig), 0);
    // message 1 (seq 0): one data record + one Options Data record: advances by two, not one
    let out = rig.go(&ipfix(0, 1, &[set(256, &spec_record()), set(400, &opts_rec(1, 100))]));
    assert_eq!(out.records.len(), 1, "options data is not a traffic record");
    assert_eq!(expected(&rig), 2);
    // a further template-only message repeats the sequence number without a gap
    let out = rig.go(&ipfix(2, 1, &[ipfix_tpl_set(257, &[f(8, 4)])]));
    assert!(!out.events.iter().any(|e| matches!(e.kind, EventKind::Sequence(SeqEvent::GapOpened(_)))));
    assert_eq!(expected(&rig), 2);
    rig.go(&ipfix(2, 1, &[set(256, &spec_record())]));
    assert_eq!(expected(&rig), 3);
    let h = rig.c.stream_health()[0];
    assert_eq!((h.seq_stats.gaps_opened, h.seq_state), (0, State::Tracking));
}

#[test]
fn records_that_fail_mapping_still_count_as_sequence_units() {
    let mut rig = Rig::new();
    rig.go(&ipfix(0, 1, &[ipfix_tpl_set(300, &[f(8, 4), f(11, 4)])]));
    // two records, both with an invalid 4-byte port: withheld, but the exporter did consume 2 units
    let rec = vec![192, 0, 2, 1, 0, 0, 0, 80];
    rig.go(&ipfix(0, 1, &[set(300, &[rec.clone(), rec].concat())]));
    assert_eq!(expected(&rig), 2);
    assert_eq!(rig.c.stats().count(Reason::MappingError), 2);
}

#[test]
fn a_gap_is_recorded_and_reported_after_the_reorder_allowance() {
    let mut rig = Rig::new();
    rig.go(&canonical_message(100)); // one data record: next 101
    let out = rig.go(&canonical_data(110, &[spec_record()]));
    assert!(out.events.iter().any(|e| matches!(e.kind, EventKind::Sequence(SeqEvent::GapOpened(9)))));
    assert_eq!(rig.c.stream_health()[0].pending_units, 9);
    assert_eq!(rig.c.stream_health()[0].seq_stats.suspected_missing, 0, "within the 2 s allowance");
    rig.advance(2_000);
    let ev = rig.c.tick(rig.now);
    assert!(ev.iter().any(|e| matches!(e.kind, EventKind::SuspectedMissing { units: 9 })));
    let h = rig.c.stream_health()[0];
    assert_eq!((h.seq_stats.suspected_missing, h.pending_units), (9, 0));
    // cumulative counters never go down even if the data shows up afterwards
    let late = rig.go(&canonical_data(101, &[spec_record()]));
    assert!(late.dropped.is_none());
    assert_eq!(rig.c.stream_health()[0].seq_stats.suspected_missing, 9);
}

#[test]
fn a_late_packet_fills_a_pending_gap_and_counts_as_recovered() {
    let mut rig = Rig::new();
    rig.go(&canonical_message(0));
    rig.go(&canonical_data(3, &[spec_record()])); // gap [1,3)
    rig.advance(100);
    rig.go(&canonical_data(1, &[spec_record(), spec_record()]));
    let h = rig.c.stream_health()[0];
    assert_eq!((h.seq_stats.recovered_late, h.pending_units), (2, 0));
    rig.advance(5_000);
    rig.c.tick(rig.now);
    assert_eq!(rig.c.stream_health()[0].seq_stats.suspected_missing, 0);
}

#[test]
fn sequence_wrap_is_continuous() {
    let mut rig = Rig::new();
    rig.go(&canonical_message(u32::MAX));
    assert_eq!(expected(&rig), 0);
    let out = rig.go(&canonical_data(0, &[spec_record()]));
    assert!(!out.events.iter().any(|e| matches!(e.kind, EventKind::Sequence(_))));
    assert_eq!(expected(&rig), 1);
}

#[test]
fn unknown_template_makes_the_count_unknown_and_needs_a_continuous_run_to_recover() {
    let mut rig = Rig::new();
    rig.go(&canonical_message(0));
    assert_eq!(expected(&rig), 1);
    let out = rig.go(&ipfix(1, 1, &[set(999, &[0; 16]), set(256, &spec_record())]));
    assert_eq!(out.records.len(), 1);
    assert!(out.events.iter().any(|e| matches!(e.kind, EventKind::Sequence(SeqEvent::Uncertain(_)))));
    assert_eq!(rig.c.stream_health()[0].seq_state, State::Uncertain);
    assert_eq!(rig.c.stats().count(Reason::SequenceUncertain), 1);
    // three mutually continuous, fully countable messages rebaseline
    rig.go(&canonical_data(50, &[spec_record()]));
    rig.go(&canonical_data(51, &[spec_record()]));
    let out = rig.go(&canonical_data(52, &[spec_record()]));
    assert!(out.events.iter().any(|e| matches!(e.kind, EventKind::Sequence(SeqEvent::Rebaselined))));
    let h = rig.c.stream_health()[0];
    assert_eq!((h.seq_state, h.expected, h.seq_stats.rebaselines), (State::Tracking, 53, 1));
}

#[test]
fn a_single_forged_far_ahead_sequence_does_not_reset_the_baseline() {
    let mut rig = Rig::new();
    rig.go(&canonical_message(0));
    rig.go(&canonical_data(1, &[spec_record()]));
    let out = rig.go(&canonical_data(1_900_000_000, &[spec_record()]));
    assert!(out.events.iter().any(|e| matches!(e.kind, EventKind::Sequence(SeqEvent::Uncertain(_)))));
    assert_eq!(rig.c.stream_health()[0].seq_state, State::Uncertain);
    assert_eq!(rig.c.stream_health()[0].seq_stats.suspected_missing, 0, "not a quantified loss");
    // the real stream resumes: it is not continuous with the forgery, so it never rebaselines on it
    rig.go(&canonical_data(2, &[spec_record()]));
    rig.go(&canonical_data(3, &[spec_record()]));
    let out = rig.go(&canonical_data(4, &[spec_record()]));
    assert!(out.events.iter().any(|e| matches!(e.kind, EventKind::Sequence(SeqEvent::Rebaselined))));
    assert_eq!(expected(&rig), 5);
}

#[test]
fn queue_and_socket_drops_make_streams_uncertain_and_are_counted() {
    let mut rig = Rig::new();
    rig.go(&canonical_message(0));
    rig.c.note_queue_drop(peer(), 3);
    assert_eq!(rig.c.stream_health()[0].seq_state, State::Uncertain);
    assert_eq!(rig.c.stats().count(Reason::QueueDrop), 3);
    let mut rig2 = Rig::new();
    rig2.go(&canonical_message(0));
    // a drop attributed to a different exporter leaves this stream alone
    rig2.c.note_queue_drop(addr("192.0.2.99:1"), 1);
    assert_eq!(rig2.c.stream_health()[0].seq_state, State::Tracking);
    rig2.c.note_socket_drop(7);
    assert_eq!(rig2.c.stream_health()[0].seq_state, State::Uncertain);
    assert_eq!(rig2.c.stats().count(Reason::SocketDrop), 7);
    // output failures do not touch received continuity
    let mut rig3 = Rig::new();
    rig3.go(&canonical_message(0));
    rig3.c.note_output_failure(2);
    assert_eq!(rig3.c.stream_health()[0].seq_state, State::Tracking);
    assert_eq!(rig3.c.stats().count(Reason::OutputFailed), 2);
}

#[test]
fn malformed_datagrams_do_not_advance_or_poison_the_baseline() {
    let mut rig = Rig::new();
    rig.go(&canonical_message(0));
    let mut bad = canonical_data(500, &[spec_record()]);
    bad.push(7); // length no longer matches
    assert!(rig.go(&bad).dropped.is_some());
    assert_eq!(expected(&rig), 1);
    assert_eq!(rig.c.stream_health()[0].seq_state, State::Tracking);
}

#[test]
fn nonidentical_overlap_is_uncertainty_not_a_new_record_identity() {
    let mut rig = Rig::new();
    rig.go(&canonical_message(0)); // consumed unit 0; next 1
    rig.go(&canonical_data(1, &[spec_record(), spec_record()])); // next 3
    // a different packet claiming units 1..3 again overlaps what was already accounted
    let mut other = spec_record();
    if let Some(b) = other.get_mut(30) {
        *b = 9;
    }
    rig.go(&canonical_data(1, &[other, spec_record()]));
    assert_eq!(rig.c.stream_health()[0].seq_state, State::Uncertain);
}

#[test]
fn cumulative_loss_survives_stream_eviction_and_local_uncertainty() {
    let mut rig = Rig::new();
    rig.go(&canonical_message(0));
    rig.go(&canonical_data(10, &[spec_record()]));
    rig.advance(2000);
    rig.c.tick(rig.now);
    assert_eq!(rig.c.stats().suspected_missing, 9);
    rig.go(&canonical_data(20, &[spec_record()]));
    rig.c.note_socket_drop(1);
    assert_eq!(rig.c.stats().unresolved_units, 9);
    // Let this uncertain stream rebaseline, then leave another pending gap at eviction.
    for seq in 21..24 {
        rig.go(&canonical_data(seq, &[spec_record()]));
    }
    rig.go(&canonical_data(30, &[spec_record()]));
    rig.advance(3_600_000);
    rig.c.tick(rig.now);
    assert_eq!(rig.c.stream_count(), 0);
    assert_eq!(rig.c.stats().suspected_missing, 9);
    assert_eq!(rig.c.stats().unresolved_units, 15);
}
