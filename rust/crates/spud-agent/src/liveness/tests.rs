use super::*;
use FindingCode as F;
use TransitionKind as K;

const WALL: i64 = 1_800_000_000_000;
const WINDOW: u64 = 60_000;

/// Both clocks, `ms` after the start.
fn at(ms: u64) -> At {
    At { wall_ms: WALL + i64::try_from(ms).unwrap(), mono_ms: 5_000 + ms }
}
fn digest(byte: u8) -> Sha256Hex {
    Sha256Hex::from_bytes([byte; 32])
}
fn label(text: &str) -> Label {
    Label::new(text).unwrap()
}
fn identity(boot: &str, instance: &str) -> Identity {
    Identity { boot_id: label(boot), instance_id: label(instance), config_digest: digest(1), build_digest: digest(2) }
}
/// A sensor with the streams `journal` and `fim`, enrolled at the start.
fn tracker() -> LivenessTracker {
    let mut t = LivenessTracker::new(identity("boot-1", "run-1"));
    t.enroll("journal", WINDOW, at(0)).unwrap();
    t.enroll("fim", WINDOW, at(0)).unwrap();
    t
}
fn stalled(names: &[&str]) -> WatchdogDecision {
    WatchdogDecision::Stalled { stalled_streams: names.iter().map(|n| label(n)).collect() }
}
fn review(stream: Option<&'static str>, code: GapCode, reviewed_count: u64) -> ClearRequest<'static> {
    ClearRequest { stream, code, reviewed_count, reviewer: "operator-1", review_ref: "case-7" }
}
fn code<T: std::fmt::Debug>(r: Result<T, AgentError>) -> &'static str {
    r.unwrap_err().code()
}
fn codes(t: &Transition) -> Vec<FindingCode> {
    t.findings.iter().map(|f| f.code).collect()
}
fn gap(t: &LivenessTracker, stream: &str, code: GapCode) -> Gap {
    t.streams.iter().find(|s| s.record.id.as_str() == stream).unwrap().record.gaps.get(code)
}

// ----- the sensor's side -----

#[test]
fn heartbeats_count_up_and_carry_the_sensor_s_state() {
    let mut t = tracker();
    assert!(t.note_progress("journal", 10, at(500)).unwrap());
    t.note_rejected("fim", 3).unwrap();
    let a = t.beat(at(1_000)).unwrap();
    let b = t.beat(at(2_000)).unwrap();
    assert_eq!((a.sequence, b.sequence), (1, 2));
    assert_eq!(a.streams.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(), ["fim", "journal"], "by id");
    let j = b.stream("journal").unwrap();
    assert_eq!((j.progress_seq, j.last_progress_ms, j.status), (10, Some(WALL + 500), StreamStatus::Active));
    let f = b.stream("fim").unwrap();
    assert_eq!((f.progress_seq, f.last_progress_ms, f.rejected_total), (0, None, 3));
    assert!(b.gaps.seen().is_empty() && f.gaps.seen().is_empty(), "a rejection is counted, not a gap");
}

#[test]
fn the_sequence_never_wraps() {
    let mut t = tracker();
    t.sequence = COUNTER_MAX - 1;
    assert_eq!(t.beat(at(0)).unwrap().sequence, COUNTER_MAX);
    assert_eq!(code(t.beat(at(1))), "sequence_overflow");
    assert_eq!(t.sequence, COUNTER_MAX);
}

#[test]
fn a_hung_collector_stops_the_watchdog_though_the_timer_still_runs() {
    let mut t = tracker();
    for s in 1..=60 {
        t.note_progress("journal", s, at(s * 1_000)).unwrap();
        t.note_progress("fim", s, at(s * 1_000)).unwrap();
        assert_eq!(t.watchdog_may_ping(at(s * 1_000)), WatchdogDecision::PingAllowed);
    }
    // `fim` hangs at 60 s; the loop goes on asking, beating, and saying fim's old number.
    for s in 61..=120 {
        t.note_progress("journal", s, at(s * 1_000)).unwrap();
        assert!(!t.note_progress("fim", 60, at(s * 1_000)).unwrap(), "the same number is not progress");
        t.beat(at(s * 1_000)).unwrap();
        assert_eq!(t.watchdog_may_ping(at(s * 1_000)), WatchdogDecision::PingAllowed, "within the window");
    }
    for s in 121..=125 {
        t.note_progress("journal", s, at(s * 1_000)).unwrap();
        assert_eq!(t.watchdog_may_ping(at(s * 1_000)), stalled(&["fim"]));
    }
    assert_eq!(gap(&t, "fim", GapCode::WatchdogStalled).count, 1, "one stall, however often asked");
    assert_eq!(t.beat(at(126_000)).unwrap().stream("fim").unwrap().status, StreamStatus::Stalled);
    // Both, in order of name.
    assert_eq!(t.watchdog_may_ping(at(300_000)), stalled(&["fim", "journal"]));
    // Progress ends the stall; the latch stays, and the next stall is another.
    t.note_progress("fim", 61, at(300_001)).unwrap();
    t.note_progress("journal", 126, at(300_001)).unwrap();
    assert_eq!(t.watchdog_may_ping(at(300_002)), WatchdogDecision::PingAllowed);
    assert!(gap(&t, "fim", GapCode::WatchdogStalled).latched());
    assert_eq!(t.watchdog_may_ping(at(400_000)), stalled(&["fim", "journal"]));
    assert_eq!(gap(&t, "fim", GapCode::WatchdogStalled).count, 2);
}

#[test]
fn a_heartbeat_alone_shows_and_latches_a_stall() {
    let mut t = tracker();
    let b = t.beat(at(WINDOW + 1)).unwrap();
    for id in ["fim", "journal"] {
        let s = b.stream(id).unwrap();
        assert!(s.status == StreamStatus::Stalled && s.gaps.latched().has(GapCode::WatchdogStalled), "{id}");
    }
}

#[test]
fn a_stall_nobody_asked_about_is_latched_when_the_collector_comes_back() {
    let mut t = tracker();
    t.note_progress("fim", 1, at(WINDOW + 1)).unwrap();
    assert!(gap(&t, "fim", GapCode::WatchdogStalled).latched());
    t.note_idle("journal", 1, 0, at(WINDOW + 1)).unwrap();
    assert!(gap(&t, "journal", GapCode::WatchdogStalled).latched());
    assert_eq!(t.watchdog_may_ping(at(WINDOW + 2)), WatchdogDecision::PingAllowed);
}

#[test]
fn the_stall_window_is_exact_and_each_stream_s_own() {
    let mut t = LivenessTracker::new(identity("b", "i"));
    t.enroll("quick", MIN_STALL_MS, at(0)).unwrap();
    t.enroll("slow", MAX_STALL_MS, at(0)).unwrap();
    assert_eq!(t.watchdog_may_ping(at(MIN_STALL_MS)), WatchdogDecision::PingAllowed);
    assert_eq!(t.watchdog_may_ping(at(MIN_STALL_MS + 1)), stalled(&["quick"]));
    assert_eq!(t.watchdog_may_ping(at(MAX_STALL_MS)), stalled(&["quick"]));
    assert_eq!(t.watchdog_may_ping(at(MAX_STALL_MS + 1)), stalled(&["quick", "slow"]));
}

#[test]
fn only_a_finished_poll_with_nothing_waiting_is_idle() {
    let mut t = LivenessTracker::new(identity("b", "i"));
    t.enroll("fim", WINDOW, at(0)).unwrap();
    assert!(t.note_idle("fim", 1, 0, at(50_000)).unwrap());
    assert_eq!(t.watchdog_may_ping(at(110_000)), WatchdogDecision::PingAllowed, "idle counts from its poll");
    assert_eq!(t.beat(at(110_000)).unwrap().stream("fim").unwrap().status, StreamStatus::Idle);
    // The same poll again, a poll with work waiting, and an earlier poll prove nothing.
    assert!(!t.note_idle("fim", 1, 0, at(110_000)).unwrap());
    assert_eq!(code(t.note_idle("fim", 2, 4, at(110_000))), "liveness_idle_pending");
    assert_eq!(code(t.note_idle("fim", 0, 0, at(110_000))), "liveness_progress_regression");
    assert_eq!(t.watchdog_may_ping(at(110_001)), stalled(&["fim"]), "idle runs out too");
    assert!(t.note_idle("fim", 2, 0, at(110_002)).unwrap());
    assert_eq!(t.watchdog_may_ping(at(110_003)), WatchdogDecision::PingAllowed);
}

#[test]
fn progress_never_goes_back() {
    let mut t = tracker();
    t.note_progress("fim", 9, at(1)).unwrap();
    assert_eq!(code(t.note_progress("fim", 8, at(2))), "liveness_progress_regression");
    assert_eq!(code(t.note_progress("fim", COUNTER_MAX + 1, at(2))), "liveness_progress_regression");
    assert_eq!(t.beat(at(3)).unwrap().stream("fim").unwrap().progress_seq, 9);
    assert_eq!(code(t.note_progress("nobody", 1, at(2))), "liveness_stream_unknown");
}

#[test]
fn nothing_watched_proves_nothing() {
    let mut t = LivenessTracker::new(identity("b", "i"));
    assert_eq!(t.watchdog_may_ping(at(0)), stalled(&[]));
    t.enroll("fim", WINDOW, at(0)).unwrap();
    assert_eq!(t.watchdog_may_ping(at(1)), WatchdogDecision::PingAllowed);
    t.retire("fim", at(2)).unwrap();
    assert_eq!(t.watchdog_may_ping(at(3)), stalled(&[]));
}

#[test]
fn a_retired_stream_is_not_watched_and_keeps_its_evidence() {
    let mut t = tracker();
    t.note_dropped("fim", 5, at(1)).unwrap();
    t.retire("fim", at(WINDOW + 1)).unwrap();
    assert!(gap(&t, "fim", GapCode::WatchdogStalled).latched(), "retiring does not hide a stall");
    t.note_progress("journal", 1, at(WINDOW)).unwrap();
    assert_eq!(t.watchdog_may_ping(at(WINDOW + 2)), WatchdogDecision::PingAllowed);
    assert_eq!(code(t.note_progress("fim", 1, at(0))), "liveness_stream_not_watched");
    let f = *t.beat(at(WINDOW + 3)).unwrap().stream("fim").unwrap();
    assert_eq!((f.status, f.dropped_total), (StreamStatus::NotWatched, 5));
    t.enroll("fim", WINDOW, at(WINDOW + 4)).unwrap();
    assert_eq!(t.beat(at(WINDOW + 5)).unwrap().stream("fim").unwrap().dropped_total, 5);
}

#[test]
fn a_broken_monotonic_clock_does_not_keep_a_collector_alive() {
    let mut t = LivenessTracker::new(identity("b", "i"));
    let now = At { wall_ms: WALL, mono_ms: 10_000_000 };
    t.enroll("fim", WINDOW, now).unwrap();
    assert_eq!(t.watchdog_may_ping(At { mono_ms: 10_000_000 - 1, ..now }), WatchdogDecision::PingAllowed);
    assert_eq!(t.watchdog_may_ping(At { mono_ms: 1, ..now }), stalled(&["fim"]));
    // A collector that says it is from the future does not live until then.
    t.note_progress("fim", 1, At { mono_ms: u64::MAX, ..now }).unwrap();
    assert_eq!(t.watchdog_may_ping(now), stalled(&["fim"]));
}

#[test]
fn a_wall_clock_step_is_latched_and_moves_neither_the_stall_window_nor_the_sequence() {
    let mut t = tracker();
    t.note_progress("fim", 1, at(1_000)).unwrap();
    t.note_progress("journal", 1, at(1_000)).unwrap();
    let a = t.beat(at(2_000)).unwrap();
    assert!(a.gaps.seen().is_empty());
    // An hour back on the wall; two seconds on the monotonic clock.
    let stepped = |ms| At { wall_ms: at(ms).wall_ms - 3_600_000, ..at(ms) };
    let b = t.beat(stepped(4_000)).unwrap();
    assert_eq!(b.sequence, 2);
    assert_eq!(b.gaps.get(GapCode::ClockStepBack).count, 1);
    assert_eq!(b.stream("fim").unwrap().progress_seq, 1);
    assert_eq!(t.watchdog_may_ping(stepped(61_000)), WatchdogDecision::PingAllowed);
    assert_eq!(t.watchdog_may_ping(stepped(61_001)), stalled(&["fim", "journal"]));
    assert_eq!(t.gaps.get(GapCode::ClockStepBack).count, 1, "one step, one gap");
    // A step smaller than the time since the last look is seen too.
    let c = At { wall_ms: stepped(61_001).wall_ms + 10_000, mono_ms: at(61_001).mono_ms + 60_000 };
    t.watchdog_may_ping(c);
    assert_eq!(t.gaps.get(GapCode::ClockStepBack).count, 2);
    // Forward is not back, and neither is a slow clock being corrected.
    t.watchdog_may_ping(At { wall_ms: c.wall_ms + 9_000_000, mono_ms: c.mono_ms + 10 });
    t.watchdog_may_ping(At { wall_ms: c.wall_ms + 9_000_000 + 59_100, mono_ms: c.mono_ms + 60_010 });
    assert_eq!(t.gaps.get(GapCode::ClockStepBack).count, 2);
}

#[test]
fn every_gap_stays_latched_until_a_reviewed_clear() {
    let mut t = tracker();
    for c in GapCode::ALL {
        t.latch_gap(Some("fim"), c, at(1_000)).unwrap();
        t.latch_gap(None, c, at(1_000)).unwrap();
    }
    for s in 2..=60 {
        t.note_progress("fim", s, at(s * 1_000)).unwrap();
        t.note_progress("journal", s, at(s * 1_000)).unwrap();
        let b = t.beat(at(s * 1_000)).unwrap();
        assert!(GapCode::ALL.iter().all(|c| b.gaps.latched().has(*c)));
        assert!(GapCode::ALL.iter().all(|c| b.stream("fim").unwrap().gaps.latched().has(*c)));
        assert!(b.stream("journal").unwrap().gaps.seen().is_empty());
    }
    let r = t.clear_gap(review(Some("fim"), GapCode::AuditLost, 1), at(61_000)).unwrap();
    assert_eq!((r.clear_sequence, r.stream, r.gap.count, r.cleared_ms), (1, Some(label("fim")), 1, WALL + 61_000));
    let b = t.beat(at(62_000)).unwrap();
    let now = b.stream("fim").unwrap().gaps;
    assert!(!now.latched().has(GapCode::AuditLost) && now.seen().has(GapCode::AuditLost), "cleared, not forgotten");
    assert!(now.latched().has(GapCode::JournalCursorGap) && b.gaps.latched().has(GapCode::AuditLost), "only that one");
    // It happens again: latched again, with its whole count.
    t.latch_gap(Some("fim"), GapCode::AuditLost, at(63_000)).unwrap();
    let g = gap(&t, "fim", GapCode::AuditLost);
    assert_eq!((g.count, g.cleared_through, g.first_ms, g.last_ms), (2, 1, WALL + 1_000, WALL + 63_000));
    assert!(g.latched());
}

#[test]
fn a_clear_is_refused_unless_it_is_what_was_reviewed() {
    let mut t = tracker();
    t.latch_gap(Some("fim"), GapCode::InotifyOverflow, at(1)).unwrap();
    t.latch_gap(Some("fim"), GapCode::InotifyOverflow, at(2)).unwrap();
    let ask = review(Some("fim"), GapCode::InotifyOverflow, 2);
    for (want, request) in [
        ("liveness_gap_changed", ClearRequest { reviewed_count: 1, ..ask }),
        ("liveness_gap_not_latched", ClearRequest { code: GapCode::AuditLost, ..ask }),
        ("liveness_gap_not_latched", ClearRequest { stream: None, ..ask }),
        ("liveness_stream_unknown", ClearRequest { stream: Some("nobody"), ..ask }),
        ("liveness_label", ClearRequest { reviewer: "", ..ask }),
        ("liveness_label", ClearRequest { review_ref: "two words", ..ask }),
    ] {
        assert_eq!(code(t.clear_gap(request, at(3))), want);
    }
    assert!(gap(&t, "fim", GapCode::InotifyOverflow).latched() && t.clears_total == 0);
    let _ = t.clear_gap(ask, at(4)).unwrap();
    assert_eq!(code(t.clear_gap(ask, at(5))), "liveness_gap_not_latched", "once");
    // A gap whose count can go no higher could not latch again.
    t.gaps.0[GapCode::AuditLost as usize] = Gap { count: COUNTER_MAX, cleared_through: 4, first_ms: 1, last_ms: 2 };
    assert_eq!(code(t.clear_gap(review(None, GapCode::AuditLost, COUNTER_MAX), at(6))), "liveness_gap_saturated");
}

#[test]
fn clear_receipts_are_a_chain_the_heartbeat_names() {
    let mut t = tracker();
    assert!(t.beat(at(0)).unwrap().last_clear_receipt.is_zero());
    t.latch_gap(None, GapCode::ConfigReloadFailed, at(1)).unwrap();
    t.note_dropped("fim", 1, at(1)).unwrap();
    let a = t.clear_gap(review(None, GapCode::ConfigReloadFailed, 1), at(2)).unwrap();
    let b = t.clear_gap(review(Some("fim"), GapCode::QueueDrop, 1), at(3)).unwrap();
    assert!(a.previous.is_zero());
    assert_eq!(b.previous, a.digest());
    let beat = t.beat(at(4)).unwrap();
    assert_eq!((beat.clears_total, &beat.last_clear_receipt), (2, &b.digest()));
    assert_eq!(
        spud_proto::canonical::to_string(&a.to_value()),
        concat!(
            r#"{"authority":"none","boot_id":"boot-1","clear_sequence":1,"cleared_ms":1800000000002,"#,
            r#""gap":{"cleared_through":1,"code":"config_reload_failed","count":1,"first_ms":1800000000001,"#,
            r#""last_ms":1800000000001},"instance_id":"run-1","#,
            r#""limitations":["self_reported_endpoint_heartbeat_not_remote_attestation"],"#,
            r#""previous":"0000000000000000000000000000000000000000000000000000000000000000","#,
            r#""review_ref":"case-7","reviewer":"operator-1","#,
            r#""schema":"spudguard.sensor-liveness-clear.v1","stream":null}"#
        )
    );
}

#[test]
fn counters_add_up_saturate_and_never_reset() {
    let mut t = tracker();
    t.note_dropped("fim", 0, at(1)).unwrap();
    assert!(!gap(&t, "fim", GapCode::QueueDrop).latched(), "nothing dropped, nothing latched");
    t.note_dropped("fim", 7, at(1)).unwrap();
    t.note_dropped("fim", 5, at(2)).unwrap();
    t.note_rejected("fim", 2).unwrap();
    let _ = t.clear_gap(review(Some("fim"), GapCode::QueueDrop, 2), at(3)).unwrap();
    t.retire("fim", at(4)).unwrap();
    t.enroll("fim", WINDOW, at(5)).unwrap();
    t.set_config_digest(digest(9));
    let f = *t.beat(at(6)).unwrap().stream("fim").unwrap();
    assert_eq!((f.dropped_total, f.rejected_total), (12, 2), "not by a clear, a retirement or a reload");
    for _ in 0..2 {
        t.note_dropped("fim", u64::MAX, at(7)).unwrap();
        t.note_rejected("fim", u64::MAX).unwrap();
    }
    let f = *t.beat(at(8)).unwrap().stream("fim").unwrap();
    assert_eq!((f.dropped_total, f.rejected_total), (COUNTER_MAX, COUNTER_MAX));
}

#[test]
fn the_caps_hold() {
    let mut t = LivenessTracker::new(identity("b", "i"));
    for i in 0..MAX_STREAMS {
        t.enroll(&format!("s{i}"), WINDOW, at(0)).unwrap();
    }
    assert_eq!(code(t.enroll("one-more", WINDOW, at(0))), "liveness_stream_cap");
    assert_eq!(code(t.enroll("s3", WINDOW, at(59_000))), "liveness_stream_enrolled", "enrolling is not progress");
    t.retire("s0", at(0)).unwrap();
    assert_eq!(code(t.enroll("one-more", WINDOW, at(0))), "liveness_stream_cap", "evidence keeps its place");
    t.enroll("s0", WINDOW, at(0)).unwrap();
    assert_eq!((t.stream_count(), t.streams.capacity()), (MAX_STREAMS, MAX_STREAMS));
    assert_eq!(t.beat(at(1)).unwrap().streams.len(), MAX_STREAMS);

    let mut t = LivenessTracker::new(identity("b", "i"));
    for bad in ["", "two words", "ünï", "-x", "a/b", &"x".repeat(MAX_LABEL + 1)] {
        assert_eq!(code(t.enroll(bad, WINDOW, at(0))), "liveness_label", "{bad:?}");
    }
    for bad in [0, MIN_STALL_MS - 1, MAX_STALL_MS + 1, u64::MAX] {
        assert_eq!(code(t.enroll("fim", bad, at(0))), "liveness_stall_window");
    }
    t.enroll(&"x".repeat(MAX_LABEL), WINDOW, at(0)).unwrap();
    assert_eq!(t.stream_count(), 1);
}

#[test]
fn memory_is_small_and_an_unused_tracker_holds_no_streams() {
    let full = size_of::<LivenessTracker>() + MAX_STREAMS * size_of::<StreamState>();
    println!("stream {} B, tracker {} B, full {full} B", size_of::<StreamState>(), size_of::<LivenessTracker>());
    println!(
        "history {} B + {} x ({} + {}) B",
        size_of::<History>(),
        MAX_STREAMS,
        size_of::<StreamRecord>(),
        size_of::<StreamHistory>()
    );
    assert!(full <= 14 * 1024, "{full}");
    assert_eq!(LivenessTracker::new(identity("b", "i")).streams.capacity(), 0);
}

#[test]
fn a_resumed_sensor_carries_its_history_and_starts_its_own_sequence() {
    let mut t = tracker();
    t.note_progress("fim", 40, at(1)).unwrap();
    t.note_dropped("fim", 3, at(1)).unwrap();
    t.note_rejected("journal", 2).unwrap();
    t.latch_gap(None, GapCode::ConfigReloadFailed, at(1)).unwrap();
    let _ = t.clear_gap(review(None, GapCode::ConfigReloadFailed, 1), at(2)).unwrap();
    let last = t.beat(at(3)).unwrap();
    assert_eq!(code(LivenessTracker::resume(identity("boot-2", "run-1"), &last)), "liveness_instance_reused");

    let mut r = LivenessTracker::resume(identity("boot-2", "run-2"), &last).unwrap();
    assert_eq!(r.watchdog_may_ping(at(4)), stalled(&[]), "carried, not watched yet");
    r.enroll("fim", WINDOW, at(5)).unwrap();
    assert!(r.note_progress("fim", 1, at(6)).unwrap(), "the new collector counts from its own start");
    let b = r.beat(at(7)).unwrap();
    assert_eq!((b.sequence, b.previous_instance), (1, Some(label("run-1"))));
    assert_eq!((b.clears_total, &b.last_clear_receipt, b.gaps), (1, &last.last_clear_receipt, last.gaps));
    let (f, j) = (b.stream("fim").unwrap(), b.stream("journal").unwrap());
    assert_eq!((f.dropped_total, f.gaps.latched().has(GapCode::QueueDrop), f.progress_seq), (3, true, 1));
    assert_eq!((j.rejected_total, j.status), (2, StreamStatus::NotWatched));
    // A clock that went back while the sensor was down.
    let mut r = LivenessTracker::resume(identity("boot-2", "run-2"), &last).unwrap();
    assert!(r.beat(At { wall_ms: WALL - 1, mono_ms: 0 }).unwrap().gaps.latched().has(GapCode::ClockStepBack));
}

// ----- the reader's side -----

/// The history after these heartbeats.
fn after(beats: &[&Heartbeat]) -> History {
    let (first, rest) = beats.split_first().unwrap();
    rest.iter().fold(History::begin(first), |h, b| verify_transition(&h, b).history)
}
/// A sensor that dropped 10 and rejected 4 on `fim`, and lost audit records.
fn troubled() -> LivenessTracker {
    let mut t = tracker();
    t.note_progress("fim", 100, at(1)).unwrap();
    t.note_dropped("fim", 10, at(1)).unwrap();
    t.note_rejected("fim", 4).unwrap();
    t.latch_gap(None, GapCode::AuditLost, at(1)).unwrap();
    t
}
fn fim_totals(h: &History) -> (u64, u64) {
    let f = h.stream("fim").unwrap();
    (f.dropped_total(), f.rejected_total())
}

#[test]
fn an_ordinary_advance_finds_nothing() {
    let mut t = troubled();
    let mut h = History::begin(&t.beat(at(1_000)).unwrap());
    for s in 2..50 {
        t.note_progress("fim", 100 + s, at(s * 1_000)).unwrap();
        t.note_progress("journal", s, at(s * 1_000)).unwrap();
        let step = verify_transition(&h, &t.beat(at(s * 1_000)).unwrap());
        assert_eq!((step.kind, step.findings.as_slice()), (K::Advance, [].as_slice()));
        h = step.history;
    }
    assert_eq!((h.last().sequence, h.restarts(), h.missed()), (49, 0, 0));
    assert_eq!(fim_totals(&h), (10, 4));
}

#[test]
fn heartbeats_that_never_came_are_counted() {
    let mut t = tracker();
    let a = t.beat(at(1_000)).unwrap();
    for s in 2..=4 {
        t.beat(at(s * 1_000)).unwrap();
    }
    let e = t.beat(at(5_000)).unwrap();
    let step = verify_transition(&History::begin(&a), &e);
    assert_eq!(step.findings, [Finding { code: F::SequenceGap, stream: None, gap: None, amount: 3 }]);
    assert_eq!((step.kind, step.history.missed()), (K::Advance, 3));
}

#[test]
fn a_duplicate_changes_nothing_but_its_count() {
    let mut t = troubled();
    let a = t.beat(at(1_000)).unwrap();
    let h = History::begin(&a);
    let step = verify_transition(&h, &a.clone());
    assert_eq!((step.kind, step.findings.len()), (K::Duplicate, 0));
    assert_eq!(step.history, History { duplicates: 1, ..h });
}

#[test]
fn the_same_sequence_with_other_contents_is_a_conflict_that_hides_nothing() {
    let mut t = troubled();
    let a = t.beat(at(1_000)).unwrap();
    let mut forged = a.clone();
    forged.streams[0].dropped_total = 0;
    forged.streams[0].gaps = Gaps::default();
    forged.gaps.note(GapCode::ConfigReloadFailed, WALL);
    let step = verify_transition(&History::begin(&a), &forged);
    assert_eq!((step.kind, codes(&step)), (K::Conflict, vec![F::SequenceReused]));
    let h = step.history;
    assert_eq!((h.last(), h.conflicts(), fim_totals(&h)), (&a, 1, (10, 4)));
    assert!(h.gaps_seen().has(GapCode::AuditLost) && h.gaps_seen().has(GapCode::ConfigReloadFailed));
}

#[test]
fn a_late_heartbeat_does_not_turn_anything_back() {
    let mut t = tracker();
    let a = t.beat(at(1_000)).unwrap();
    t.latch_gap(Some("fim"), GapCode::InotifyOverflow, at(1_500)).unwrap();
    let b = t.beat(at(2_000)).unwrap();
    t.note_dropped("fim", 6, at(2_500)).unwrap();
    let _ = t.clear_gap(review(Some("fim"), GapCode::InotifyOverflow, 1), at(2_600)).unwrap();
    let c = t.beat(at(3_000)).unwrap();
    let h = after(&[&a, &c]);
    let step = verify_transition(&h, &b);
    assert_eq!((step.kind, codes(&step)), (K::OutOfOrder, vec![F::SequenceRegression]));
    assert_eq!(step.history, History { out_of_order: 1, ..h });
    assert_eq!(fim_totals(&step.history), (6, 0));
}

#[test]
fn a_restart_that_carries_its_history_is_held_to_it() {
    let mut t = troubled();
    let a = t.beat(at(1_000)).unwrap();
    for (boot, want) in [("boot-1", F::Restarted), ("boot-2", F::Rebooted)] {
        let mut r = LivenessTracker::resume(identity(boot, "run-2"), &a).unwrap();
        r.enroll("fim", WINDOW, at(2_000)).unwrap();
        r.note_dropped("fim", 1, at(2_000)).unwrap();
        r.note_progress("fim", 1, at(2_000)).unwrap();
        let step = verify_transition(&History::begin(&a), &r.beat(at(3_000)).unwrap());
        assert_eq!((step.kind, codes(&step)), (K::Restart, vec![want]));
        assert_eq!((fim_totals(&step.history), step.history.restarts()), ((11, 4), 1));
        // One that says it carries on, and does not.
        let mut lie = LivenessTracker::new(identity(boot, "run-2"));
        lie.previous_instance = Some(label("run-1"));
        lie.enroll("fim", WINDOW, at(2_000)).unwrap();
        let step = verify_transition(&History::begin(&a), &lie.beat(at(3_000)).unwrap());
        let lost =
            [F::GapEvidenceLost, F::GapEvidenceLost, F::StreamMissing, F::CounterRegression, F::CounterRegression];
        assert_eq!(codes(&step), [[want].as_slice(), &lost].concat());
        assert_eq!(fim_totals(&step.history), (10, 4));
    }
}

#[test]
fn a_restart_that_starts_clean_does_not_look_clean() {
    let a = troubled().beat(at(1_000)).unwrap();
    let mut r = LivenessTracker::new(identity("boot-2", "run-2"));
    r.enroll("fim", WINDOW, at(2_000)).unwrap();
    r.enroll("journal", WINDOW, at(2_000)).unwrap();
    let step = verify_transition(&History::begin(&a), &r.beat(at(3_000)).unwrap());
    assert_eq!(codes(&step), [F::Rebooted, F::HistoryNotCarried, F::GapEvidenceLost, F::GapEvidenceLost]);
    let gaps: Vec<_> = step.findings.iter().filter_map(|f| Some((f.stream, f.gap?))).collect();
    assert_eq!(gaps, [(None, GapCode::AuditLost), (Some(label("fim")), GapCode::QueueDrop)]);
    let h = step.history;
    assert_eq!(fim_totals(&h), (10, 4), "the earlier losses");
    assert!(h.gaps_seen().has(GapCode::AuditLost));
    assert!(h.stream("fim").unwrap().gaps_seen.has(GapCode::QueueDrop));
    // What the new instance loses is added, once, however many heartbeats say it.
    r.note_dropped("fim", 2, at(4_000)).unwrap();
    let h = verify_transition(&h, &r.beat(at(4_000)).unwrap()).history;
    let h = verify_transition(&h, &r.beat(at(5_000)).unwrap()).history;
    assert_eq!(fim_totals(&h), (12, 4));
    // Its first heartbeats lost: they are missed ones too.
    for s in 6..9 {
        r.beat(at(s * 1_000)).unwrap();
    }
    let step = verify_transition(&History::begin(&a), &r.beat(at(9_000)).unwrap());
    assert_eq!(step.history.missed(), 6);
}

#[test]
fn a_late_heartbeat_of_an_ended_instance_is_not_another_restart() {
    let mut t = troubled();
    let a = t.beat(at(1_000)).unwrap();
    t.latch_gap(Some("fim"), GapCode::InotifyOverflow, at(1_100)).unwrap();
    let late = t.beat(at(1_200)).unwrap();
    let mut r = LivenessTracker::new(identity("boot-1", "run-2"));
    r.enroll("fim", WINDOW, at(2_000)).unwrap();
    let h = after(&[&a, &r.beat(at(2_000)).unwrap()]);
    let step = verify_transition(&h, &late);
    assert_eq!((step.kind, codes(&step)), (K::OutOfOrder, vec![F::EndedInstance]));
    let h2 = step.history;
    assert_eq!((h2.last(), h2.restarts(), fim_totals(&h2)), (h.last(), 1, (10, 4)));
    assert!(h2.stream("fim").unwrap().gaps_seen.has(GapCode::InotifyOverflow), "its gap is kept");
    let step = verify_transition(&h2, &r.beat(at(3_000)).unwrap());
    assert_eq!(step.kind, K::Advance);
    // The list of ended instances is bounded.
    let mut h = h2;
    for i in 0..20 {
        let mut r = LivenessTracker::new(identity("boot-1", &format!("again-{i}")));
        h = verify_transition(&h, &r.beat(at(4_000)).unwrap()).history;
    }
    assert_eq!((h.ended.len(), h.restarts()), (MAX_ENDED, 21));
    assert_eq!(fim_totals(&h), (10, 4));
}

#[test]
fn one_instance_on_two_boots_is_said_so() {
    let a = tracker().beat(at(1_000)).unwrap();
    let mut b = a.clone();
    b.boot_id = label("boot-2");
    let step = verify_transition(&History::begin(&a), &b);
    assert_eq!((step.kind, codes(&step)), (K::Restart, vec![F::Rebooted, F::InstanceReused, F::HistoryNotCarried]));
}

#[test]
fn changed_digests_are_found_within_an_instance_and_over_a_restart() {
    let mut t = tracker();
    let a = t.beat(at(1_000)).unwrap();
    t.set_config_digest(digest(8));
    let b = t.beat(at(2_000)).unwrap();
    let step = verify_transition(&History::begin(&a), &b);
    assert_eq!(codes(&step), [F::ConfigDigestChanged]);
    assert!(step.found(F::ConfigDigestChanged) && !step.found(F::BuildDigestChanged));
    assert!(verify_transition(&step.history, &t.beat(at(3_000)).unwrap()).findings.is_empty(), "said once");
    let changed = Identity { build_digest: digest(7), ..identity("boot-1", "run-2") };
    let mut r = LivenessTracker::resume(changed, &b).unwrap();
    let step = verify_transition(&after(&[&a, &b]), &r.beat(at(4_000)).unwrap());
    assert_eq!(codes(&step), [F::Restarted, F::ConfigDigestChanged, F::BuildDigestChanged]);
}

#[test]
fn a_clock_step_is_found_and_the_sequence_still_advances() {
    let mut t = troubled();
    let a = t.beat(at(60_000)).unwrap();
    let h = History::begin(&a);
    // Below the last heartbeat's wall time.
    let b = t.beat(At { wall_ms: a.wall_ms - 5_000, mono_ms: a.mono_ms + 1_000 }).unwrap();
    let step = verify_transition(&h, &b);
    assert_eq!((step.kind, codes(&step), step.findings[0].amount), (K::Advance, vec![F::ClockStepBack], 5_000));
    assert_eq!((step.history.last().sequence, fim_totals(&step.history)), (2, (10, 4)));
    assert!(step.history.gaps_seen().has(GapCode::AuditLost) && step.history.gaps_seen().has(GapCode::ClockStepBack));
    // Forward, but by less than the time that passed.
    let mut b = a.clone();
    (b.sequence, b.wall_ms, b.mono_ms) = (2, a.wall_ms + 20_000, a.mono_ms + 60_000);
    let step = verify_transition(&h, &b);
    assert_eq!((codes(&step), step.findings[0].amount), (vec![F::ClockStepBack], 40_000));
    // Clock discipline, a suspend (the monotonic clock stands still), a jump forward: not back.
    for (wall, mono) in [(59_000, 60_000), (3_600_000, 1_000), (60_000, 60_000)] {
        (b.wall_ms, b.mono_ms) = (a.wall_ms + wall, a.mono_ms + mono);
        assert!(verify_transition(&h, &b).findings.is_empty(), "{wall} {mono}");
    }
    // Across a restart only the wall clock can be compared.
    let mut r = LivenessTracker::resume(identity("boot-2", "run-2"), &a).unwrap();
    let c = r.beat(At { wall_ms: a.wall_ms + 1, mono_ms: 3 }).unwrap();
    assert_eq!(codes(&verify_transition(&h, &c)), [F::Rebooted]);
    let c = r.beat(At { wall_ms: a.wall_ms - 1, mono_ms: 4 }).unwrap();
    assert!(verify_transition(&h, &c).found(F::ClockStepBack));
    // The monotonic clock of one instance does not go back.
    (b.wall_ms, b.mono_ms) = (a.wall_ms + 1, a.mono_ms - 1);
    assert_eq!(codes(&verify_transition(&h, &b)), [F::MonotonicRegression]);
}

#[test]
fn lost_streams_progress_and_counters_are_found_and_the_higher_kept() {
    let mut t = troubled();
    let a = t.beat(at(1_000)).unwrap();
    let mut b = t.beat(at(2_000)).unwrap();
    b.streams.retain(|s| s.id.as_str() == "fim");
    (b.streams[0].progress_seq, b.streams[0].dropped_total, b.streams[0].rejected_total) = (90, 3, 1);
    let step = verify_transition(&History::begin(&a), &b);
    let found: Vec<_> =
        step.findings.iter().map(|f| (f.code, f.stream.unwrap().as_str().to_owned(), f.amount)).collect();
    assert_eq!(
        found,
        [
            (F::StreamMissing, "journal".to_owned(), 0),
            (F::ProgressRegression, "fim".to_owned(), 10),
            (F::CounterRegression, "fim".to_owned(), 7),
            (F::CounterRegression, "fim".to_owned(), 3),
        ]
    );
    assert_eq!(fim_totals(&step.history), (10, 4));
    assert!(step.history.stream("journal").is_some(), "a stream that vanished is not forgotten");
}

#[test]
fn a_gap_may_close_only_by_a_clear_with_a_receipt() {
    let mut t = troubled();
    let a = t.beat(at(1_000)).unwrap();
    let h = History::begin(&a);
    let receipt = t.clear_gap(review(None, GapCode::AuditLost, 1), at(1_500)).unwrap();
    let b = t.beat(at(2_000)).unwrap();
    assert_eq!(b.last_clear_receipt, receipt.digest());
    let step = verify_transition(&h, &b);
    let want = Finding { code: F::GapCleared, stream: None, gap: Some(GapCode::AuditLost), amount: 0 };
    assert_eq!(step.findings, [want]);
    assert!(step.history.gaps_seen().has(GapCode::AuditLost), "cleared, not forgotten");
    // Closed with no clear counted, with the old receipt, or more closed than cleared.
    let mut quiet = b.clone();
    quiet.clears_total = 0;
    assert_eq!(codes(&verify_transition(&h, &quiet)), [F::GapEvidenceLost]);
    let mut quiet = b.clone();
    quiet.last_clear_receipt = a.last_clear_receipt.clone();
    assert_eq!(codes(&verify_transition(&h, &quiet)), [F::GapEvidenceLost]);
    let mut quiet = b.clone();
    let fim = &mut quiet.streams[0].gaps.0[GapCode::QueueDrop as usize];
    fim.cleared_through = fim.count;
    assert_eq!(codes(&verify_transition(&h, &quiet)), [F::GapCleared, F::GapEvidenceLost]);
    // Erased outright, and counts taken back.
    let mut erased = b.clone();
    erased.gaps = Gaps::default();
    assert_eq!(codes(&verify_transition(&h, &erased)), [F::GapEvidenceLost]);
    let mut unclear = t.beat(at(3_000)).unwrap();
    unclear.gaps = a.gaps;
    unclear.clears_total = 0;
    assert_eq!(codes(&verify_transition(&step.history, &unclear)), [F::CounterRegression, F::GapEvidenceLost]);
    // Cleared, then seen again before the next heartbeat: still latched, nothing lost.
    t.latch_gap(None, GapCode::AuditLost, at(3_500)).unwrap();
    let c = t.beat(at(4_000)).unwrap();
    assert_eq!(codes(&verify_transition(&h, &c)), [F::SequenceGap]);
}

#[test]
fn history_keeps_its_first_streams_and_says_when_it_is_full() {
    let mut h = History::begin(&troubled().beat(at(0)).unwrap());
    for round in 0..10u64 {
        let mut t = LivenessTracker::new(identity("boot-1", &format!("r{round}")));
        for i in 0..MAX_STREAMS {
            t.enroll(&format!("r{round}-s{i}"), WINDOW, at(0)).unwrap();
        }
        let step = verify_transition(&h, &t.beat(at(round + 1)).unwrap());
        assert!(step.found(F::StreamsUntracked), "{round}");
        h = step.history;
    }
    assert_eq!(h.streams().len(), MAX_STREAMS);
    assert_eq!(fim_totals(&h), (10, 4), "new names push nothing out");
}

#[test]
fn the_answer_depends_on_nothing_else() {
    let mut t = troubled();
    let a = t.beat(at(1_000)).unwrap();
    let mut r = LivenessTracker::new(identity("boot-2", "run-2"));
    let b = r.beat(at(500)).unwrap();
    let h = History::begin(&a);
    assert_eq!(verify_transition(&h, &b), verify_transition(&h, &b));
    // The record as read back gives the same answer as the record as made.
    let read = Heartbeat::from_canonical(&b.to_canonical().unwrap()).unwrap();
    assert_eq!(verify_transition(&h, &b), verify_transition(&h, &read));
    let names: std::collections::BTreeSet<_> = codes(&verify_transition(&h, &b)).iter().map(|c| c.as_str()).collect();
    assert!(names.contains("history_not_carried") && names.contains("clock_step_back"));
}

// ----- the record -----

#[test]
fn the_canonical_record_is_exact() {
    let mut t = LivenessTracker::new(identity("boot-1", "run-1"));
    t.enroll("fim", WINDOW, at(0)).unwrap();
    t.note_progress("fim", 7, at(10)).unwrap();
    t.note_dropped("fim", 2, at(20)).unwrap();
    t.latch_gap(None, GapCode::ConfigReloadFailed, at(30)).unwrap();
    let r = t.clear_gap(review(None, GapCode::ConfigReloadFailed, 1), at(40)).unwrap();
    let bytes = t.beat(at(1_000)).unwrap().to_canonical().unwrap();
    let want = [
        r#"{"authority":"none","boot_id":"boot-1","build_digest":""#,
        &"02".repeat(32),
        r#"","cleared_gaps":[{"cleared_through":1,"code":"config_reload_failed","count":1,"first_ms":1800000000030,"#,
        r#""last_ms":1800000000030}],"clears_total":1,"config_digest":""#,
        &"01".repeat(32),
        r#"","instance_id":"run-1","last_clear_receipt":""#,
        r.digest().as_str(),
        r#"","latched_gaps":[],"limitations":["self_reported_endpoint_heartbeat_not_remote_attestation"],"#,
        r#""mono_ms":6000,"previous_instance":null,"schema":"spudguard.sensor-liveness.v1","sequence":1,"#,
        r#""streams":[{"clean_polls":0,"cleared_gaps":[],"collector_progress_seq":7,"dropped_total":2,"id":"fim","#,
        r#""last_progress_at":1800000000010,"latched_gaps":[{"cleared_through":0,"code":"queue_drop","count":1,"#,
        r#""first_ms":1800000000020,"last_ms":1800000000020}],"rejected_total":0,"stall_window_ms":60000,"#,
        r#""status":"active"}],"wall_ms":1800000001000}"#,
    ]
    .concat();
    assert_eq!(String::from_utf8(bytes).unwrap(), want);
}

#[test]
fn every_record_reads_back_as_it_was() {
    let mut t = troubled();
    t.note_idle("journal", 3, 0, at(2)).unwrap();
    let _ = t.clear_gap(review(Some("fim"), GapCode::QueueDrop, 1), at(3)).unwrap();
    let a = t.beat(at(1_000)).unwrap();
    let stall = t.beat(at(1_000_000)).unwrap();
    let mut r = LivenessTracker::resume(identity("boot-2", "run-2"), &stall).unwrap();
    let resumed = r.beat(At { wall_ms: -5, mono_ms: u64::MAX }).unwrap();
    let empty = LivenessTracker::new(identity("b", "i")).beat(at(0)).unwrap();
    for b in [a, stall, resumed, empty] {
        let bytes = b.to_canonical().unwrap();
        let read = Heartbeat::from_canonical(&bytes).unwrap();
        assert_eq!(read, b);
        assert_eq!(read.to_canonical().unwrap(), bytes);
    }
}

#[test]
fn the_largest_record_fits() {
    let long = |i: usize| format!("{i:0>MAX_LABEL$}");
    let mut t = LivenessTracker::new(identity(&long(1), &long(2)));
    t.previous_instance = Some(label(&long(3)));
    let gaps = Gaps(
        [Gap { count: COUNTER_MAX, cleared_through: COUNTER_MAX - 1, first_ms: i64::MAX - 1, last_ms: i64::MAX };
            GapCode::ALL.len()],
    );
    for i in 0..MAX_STREAMS {
        t.enroll(&long(i), MAX_STALL_MS, at(0)).unwrap();
        let record = &mut t.streams[i].record;
        (record.progress_seq, record.polls, record.last_progress_ms) = (COUNTER_MAX, COUNTER_MAX, Some(i64::MAX));
        (record.dropped_total, record.rejected_total) = (COUNTER_MAX, COUNTER_MAX);
        (record.gaps, record.status) = (gaps, StreamStatus::NotWatched);
    }
    (t.gaps, t.sequence, t.clears_total, t.last_clear) = (gaps, COUNTER_MAX - 1, COUNTER_MAX, digest(3));
    let b = t.beat(At { wall_ms: i64::MAX, mono_ms: u64::MAX }).unwrap();
    let bytes = b.to_canonical().unwrap();
    println!("largest heartbeat {} B", bytes.len());
    assert_eq!(Heartbeat::from_canonical(&bytes).unwrap(), b);
}

#[test]
fn anything_but_the_exact_record_is_refused() {
    let mut t = troubled();
    let good = String::from_utf8(t.beat(at(1_000)).unwrap().to_canonical().unwrap()).unwrap();
    let read = |text: &str| Heartbeat::from_canonical(text.as_bytes());
    assert!(read(&good).is_ok());
    let gap = r#"{"cleared_through":0,"code":"audit_lost","count":1,"first_ms":1800000000001,"last_ms":1800000000001}"#;
    assert!(good.contains(&format!(r#""latched_gaps":[{gap}],"limitations""#)));
    for (from, to) in [
        // Not what it must say of itself.
        (r#""authority":"none""#, r#""authority":"contain""#),
        (r#"["self_reported_endpoint_heartbeat_not_remote_attestation"]"#, "[]"),
        ("sensor-liveness.v1", "sensor-liveness.v2"),
        // Another shape or spelling.
        (r#""sequence":1"#, r#""sequence": 1"#),
        (r#""sequence":1,"#, ""),
        (r#""sequence":1"#, r#""sequence":1,"z":2"#),
        (r#""sequence":1"#, r#""sequence":1,"sequence":1"#),
        (r#""sequence":1"#, r#""sequence":1.0"#),
        (r#""boot-1""#, r#""boot 1""#),
        (r#""boot-1""#, r#""""#),
        (r#""status":"active""#, r#""status":"fine""#),
        ("audit_lost", "coffee_break"),
        (r#""previous_instance":null,"#, ""),
        (r#""previous_instance":null"#, r#""previous_instance":7"#),
        ("0101", "0A01"),
        // Numbers out of range, or that contradict each other.
        (r#""sequence":1"#, r#""sequence":0"#),
        (r#""sequence":1"#, r#""sequence":9223372036854775808"#),
        (r#""wall_ms":18"#, r#""wall_ms":-18"#),
        (r#""stall_window_ms":60000"#, r#""stall_window_ms":0"#),
        (r#""collector_progress_seq":100"#, r#""collector_progress_seq":0"#),
        (r#""previous_instance":null"#, r#""previous_instance":"run-1""#),
        (r#""clears_total":0"#, r#""clears_total":1"#),
        (gap, &gap.replace(r#""count":1"#, r#""count":0"#)),
        (gap, &gap.replace(r#""cleared_through":0"#, r#""cleared_through":1"#)),
        (gap, &gap.replace(r#""cleared_through":0"#, r#""cleared_through":2"#)),
        (gap, &gap.replace(r#""last_ms":18"#, r#""last_ms":17"#)),
        (gap, &format!("{gap},{gap}")),
        // Streams out of order, or twice.
        (r#""id":"journal""#, r#""id":"fim""#),
        (r#""id":"journal""#, r#""id":"aaa""#),
    ] {
        assert!(good.contains(from), "{from}");
        assert!(read(&good.replacen(from, to, 1)).is_err(), "{from} -> {to}");
    }
    for bad in ["", "{}", "[]", "null", &good[..good.len() - 1], &format!("{good} "), &format!(" {good}")] {
        assert!(read(bad).is_err(), "{bad}");
    }
    // One stream too many.
    let mut b = LivenessTracker::new(identity("b", "i")).beat(at(0)).unwrap();
    let one = *tracker().beat(at(0)).unwrap().stream("fim").unwrap();
    b.streams = (0..=MAX_STREAMS).map(|i| StreamRecord { id: label(&format!("s{i:02}")), ..one }).collect();
    assert_eq!(code(b.to_canonical()), "v2_budget");
}

#[test]
fn the_tracker_reads_the_agent_s_clock() {
    let clock = crate::clock::ManualClock::new(42);
    assert_eq!(At::read(&clock), At { wall_ms: 42, mono_ms: 42 });
    assert_eq!(Authority::None.as_str(), "none");
}
