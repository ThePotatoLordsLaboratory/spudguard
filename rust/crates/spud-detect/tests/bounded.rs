use spud_detect::*;

fn id(n: u8) -> Id {
    Id([n; 16])
}
fn event(sequence: u64, fact: Fact) -> Event {
    Event {
        epoch: 1,
        boot: id(2),
        sequence,
        event_id: id((sequence % 255) as u8),
        event_seconds: 100 + sequence,
        cursor: sequence,
        dropped: 0,
        delivery: Delivery::Live,
        target: id(3),
        vantage: id(4),
        severity: Level::Low,
        native_context_verified: true,
        fact,
    }
}
fn enrolled() -> (Liveness, Peer) {
    let mut l = Liveness::new(180, 300).unwrap();
    let p = l.enroll(id(1), 0, id(10), 1, id(2), 0).unwrap();
    (l, p)
}
struct Sink {
    outcome: EvidenceAdmission,
    seen: usize,
    last: Option<Evidence>,
}
impl Sink {
    fn good() -> Self {
        Self { outcome: EvidenceAdmission::Retained, seen: 0, last: None }
    }
}
impl EvidenceSink for Sink {
    fn retain(&mut self, e: &Evidence) -> EvidenceAdmission {
        self.seen += 1;
        self.last = Some(*e);
        self.outcome
    }
}
fn config() -> Config {
    Config { rules_enabled: true, ..Config::default() }
}
fn detector(c: Config) -> (Detector, Peer, Sink) {
    let mut d = Detector::new(c).unwrap();
    let p = d.enroll(id(1), 0, id(10), 1, id(2), 0).unwrap();
    (d, p, Sink::good())
}
fn ai_config() -> Config {
    Config {
        model_per_hour: 10,
        model_per_day: 100,
        model_per_source_hour: 10,
        pages_per_rule_source_15min: 3,
        qualified_model: [true; RULE_COUNT],
        qualified_page: [true; RULE_COUNT],
        ..config()
    }
}

#[test]
fn fake_clock_missing_recovery_idle_and_stimulated_stall() {
    let (mut l, p) = enrolled();
    assert_eq!(l.snapshot(p, 0).unwrap().health, Health::Unknown);
    l.observe(p, &event(1, Fact::Heartbeat), 1).unwrap();
    assert_eq!(l.snapshot(p, 180).unwrap().health, Health::Alive);
    assert_eq!(l.snapshot(p, 181).unwrap().health, Health::Degraded);
    assert_eq!(l.snapshot(p, 301).unwrap().health, Health::Missing);
    let mut e = event(2, Fact::Heartbeat);
    e.cursor = 1;
    l.observe(p, &e, 302).unwrap();
    assert_eq!(l.snapshot(p, 302).unwrap().health, Health::Alive);
    l.expect_progress(p, 303, 310).unwrap();
    e.sequence = 3;
    l.observe(p, &e, 310).unwrap();
    assert_eq!(l.snapshot(p, 310).unwrap().health, Health::AliveButStalled);
    e.sequence = 4;
    e.cursor = 2;
    l.observe(p, &e, 311).unwrap();
    assert_eq!(l.snapshot(p, 311).unwrap().health, Health::Alive);
}

#[test]
fn spooled_records_never_make_a_source_live_or_satisfy_stimulus() {
    let (mut l, p) = enrolled();
    let mut e = event(1, Fact::Heartbeat);
    e.delivery = Delivery::Spooled;
    assert_eq!(l.observe(p, &e, 1).unwrap().sequence, Sequence::Late);
    assert_eq!(l.snapshot(p, 1).unwrap().health, Health::Unknown);
    e.sequence = 2;
    e.delivery = Delivery::Live;
    l.observe(p, &e, 2).unwrap();
    l.expect_progress(p, 2, 5).unwrap();
    e.sequence = 3;
    e.cursor = 999;
    e.delivery = Delivery::Spooled;
    l.observe(p, &e, 5).unwrap();
    assert_eq!(l.snapshot(p, 5).unwrap().health, Health::AliveButStalled);
}

#[test]
fn reorder_duplicates_and_replay_preserve_contiguous_and_history() {
    let (mut l, p) = enrolled();
    l.observe(p, &event(3, Fact::Context), 1).unwrap();
    let s = l.snapshot(p, 1).unwrap();
    assert_eq!(s.contiguous, 0);
    assert_eq!(s.gaps[0], Gap { first: 1, last: 2 });
    assert_eq!(l.observe(p, &event(1, Fact::Context), 2).unwrap().sequence, Sequence::Reordered);
    assert_eq!(l.snapshot(p, 2).unwrap().contiguous, 1);
    assert_eq!(l.observe(p, &event(1, Fact::Context), 3).unwrap().sequence, Sequence::Replay);
    l.observe(p, &event(2, Fact::Context), 4).unwrap();
    let s = l.snapshot(p, 4).unwrap();
    assert_eq!(s.contiguous, 3);
    assert_eq!(s.gap_count, 0);
    assert_eq!(s.counters.duplicates, 1);
    assert_eq!(s.counters.accepted, 3);
    assert!(s.historical_loss);
    assert_eq!(s.counters.missing_observed, 2);
}

#[test]
fn restart_needs_control_grant_and_never_clears_loss_or_failure_counters() {
    let (mut l, p) = enrolled();
    let mut e = event(5, Fact::SourceLoss { missed: 7 });
    e.dropped = 4;
    l.observe(p, &e, 1).unwrap();
    e.sequence = 1;
    e.boot = id(8);
    assert_eq!(l.observe(p, &e, 2), Err(Error::Epoch));
    assert_eq!(l.begin_epoch(p, 1, id(8), 2), Err(Error::Epoch));
    l.begin_epoch(p, 2, id(8), 3).unwrap();
    e.epoch = 2;
    e.dropped = 2;
    l.observe(p, &e, 4).unwrap();
    assert_eq!(l.observe(p, &event(6, Fact::Context), 5), Err(Error::Epoch));
    let s = l.snapshot(p, 5).unwrap();
    assert_eq!(s.contiguous, 1);
    assert_eq!(s.counters.abandoned_missing, 4);
    assert_eq!(s.counters.source_drops, 6);
    assert_eq!(s.counters.source_loss, 14);
    assert_eq!(s.counters.restarts, 1);
    assert_eq!(s.counters.rejected, 3);
    assert!(s.historical_loss);
}

#[test]
fn exhaustion_does_not_advance_or_evict_gap_ranges() {
    let (mut l, p) = enrolled();
    for n in 1..=MAX_GAPS as u64 {
        l.observe(p, &event(n * 2, Fact::Context), n).unwrap();
    }
    let before = l.snapshot(p, 16).unwrap();
    let o = l.observe(p, &event(34, Fact::Context), 17).unwrap();
    assert_eq!(o.sequence, Sequence::Exhausted);
    assert!(!o.accepted);
    let after = l.snapshot(p, 17).unwrap();
    assert_eq!(before.gaps, after.gaps);
    assert_eq!(before.highest, after.highest);
    assert_eq!(after.counters.gap_exhaustions, 1);
    assert!(after.historical_loss);
    // Repairs of already represented gaps remain possible after exhaustion.
    l.observe(p, &event(1, Fact::Context), 18).unwrap();
    assert_eq!(l.snapshot(p, 18).unwrap().contiguous, 2);
}

#[test]
fn split_gap_exhaustion_is_transactional() {
    let (mut l, p) = enrolled();
    l.observe(p, &event(100, Fact::Context), 1).unwrap();
    for n in 1..16 {
        l.observe(p, &event(100 + n * 2, Fact::Context), 1 + n).unwrap();
    }
    let before = l.snapshot(p, 16).unwrap();
    assert_eq!(before.gap_count, 16);
    assert_eq!(l.observe(p, &event(50, Fact::Context), 17).unwrap().sequence, Sequence::Exhausted);
    assert_eq!(before.gaps, l.snapshot(p, 17).unwrap().gaps);
}

#[test]
fn monotonic_regression_rejected_without_sequence_or_liveness_mutation() {
    let (mut l, p) = enrolled();
    l.observe(p, &event(1, Fact::Context), 100).unwrap();
    assert_eq!(l.observe(p, &event(2, Fact::Context), 99), Err(Error::MonotonicRegression));
    let s = l.snapshot(p, 100).unwrap();
    assert_eq!(s.contiguous, 1);
    assert_eq!(s.counters.clock_regressions, 1);
    assert_eq!(s.counters.rejected, 1);
    assert_eq!(l.clock_refusals, 1);
}

#[test]
fn enrollment_is_bounded_and_two_device_claims_cannot_merge() {
    let (mut l, p) = enrolled();
    assert_eq!(l.enroll(id(1), 0, id(11), 1, id(2), 0), Err(Error::EnrollmentConflict));
    assert_eq!(l.enroll(id(8), 0, id(10), 1, id(2), 0), Err(Error::EnrollmentConflict));
    let other = l.enroll(id(8), 0, id(11), 1, id(2), 0).unwrap();
    l.observe(p, &event(1, Fact::Context), 1).unwrap();
    l.observe(other, &event(1, Fact::Context), 1).unwrap();
    assert_eq!(l.snapshot(other, 1).unwrap().counters.accepted, 1);
    for n in 2..MAX_STREAMS {
        l.enroll(id(n as u8 + 20), 0, id(n as u8 + 20), 1, id(2), 1).unwrap();
    }
    assert_eq!(l.enrolled(), 64);
    assert_eq!(l.enroll(id(250), 0, id(250), 1, id(2), 1), Err(Error::Capacity));
}

#[test]
fn unknown_capability_is_explicit_refusal() {
    let (mut l, _) = enrolled();
    let mut other = Liveness::new(180, 300).unwrap();
    let p = other.enroll(id(200), 0, id(201), 1, id(2), 0).unwrap();
    assert_eq!(l.observe(p, &event(1, Fact::Context), 0), Err(Error::UnknownPeer));
    assert_eq!(l.unknown_refusals, 1);
}

#[test]
fn disabled_defaults_retain_evidence_without_rules_ai_pages_or_enforcement() {
    let (mut d, p, mut sink) = detector(Config::default());
    let r = d.process(p, event(1, Fact::DefenderFailure), 0, &mut sink).unwrap();
    assert_eq!(r.evidence, EvidenceAdmission::Retained);
    assert_eq!(r.finding_admission, FindingAdmission::NoMatch);
    assert_eq!(r.model, Admission::Disabled);
    assert_eq!(r.page, Admission::Disabled);
    assert_eq!(d.keys(), 0);
    assert_eq!(sink.seen, 1);
}

#[test]
fn heartbeats_and_loss_never_create_model_reservations() {
    let (mut d, p, mut sink) = detector(ai_config());
    for n in 1..=20 {
        let r = d.process(p, event(n, Fact::Heartbeat), n, &mut sink).unwrap();
        assert_eq!(r.model, Admission::Disabled);
        assert_eq!(r.finding_admission, FindingAdmission::NoMatch);
    }
    let r = d.process(p, event(21, Fact::SourceLoss { missed: 2 }), 21, &mut sink).unwrap();
    assert_eq!(r.model, Admission::Ineligible);
    assert_eq!(r.page, Admission::Eligible);
    assert_eq!(d.counters().model_eligible, 0);
}

#[test]
fn ai_and_page_saturation_are_independent_and_severity_is_a_floor() {
    let (mut d, p, mut sink) = detector(ai_config());
    for n in 1..=5 {
        let mut e = event(n, Fact::AccountChange);
        e.severity = Level::Critical;
        let r = d.process(p, e, n, &mut sink).unwrap();
        assert_eq!(r.evidence, EvidenceAdmission::Retained);
        assert_eq!(r.finding_admission, FindingAdmission::Retained);
        let f = r.finding.unwrap();
        assert_eq!(f.severity, Level::Critical);
        assert_eq!(f.source_severity, Level::Critical);
        assert!(!f.enforcement);
        assert_eq!(r.model, if n == 1 { Admission::Eligible } else { Admission::Saturated });
        assert_eq!(r.page, if n <= 3 { Admission::Eligible } else { Admission::Saturated });
    }
    assert_eq!(d.counters().evidence_retained, 5);
    assert_eq!(d.findings().next().unwrap().count, 5);
}

#[test]
fn evidence_refusal_is_not_faked_and_does_not_hide_finding() {
    let (mut d, p, mut sink) = detector(ai_config());
    sink.outcome = EvidenceAdmission::RefusedCapacity;
    let r = d.process(p, event(1, Fact::AccountChange), 1, &mut sink).unwrap();
    assert_eq!(r.evidence, EvidenceAdmission::RefusedCapacity);
    assert!(r.finding.unwrap().incomplete);
    assert_eq!(r.model, Admission::Ineligible);
    assert_eq!(r.page, Admission::Ineligible);
    assert_eq!(d.counters().evidence_refused, 1);
}

#[test]
fn finding_capacity_refusal_still_retains_critical_evidence() {
    let c = Config { max_keys: 2, integrity_reserved_keys: 1, ..ai_config() };
    let (mut d, p, mut sink) = detector(c);
    d.process(p, event(1, Fact::AccountChange), 1, &mut sink).unwrap();
    let mut e = event(2, Fact::AccountChange);
    e.target = id(50);
    e.severity = Level::Critical;
    let r = d.process(p, e, 2, &mut sink).unwrap();
    assert_eq!(r.evidence, EvidenceAdmission::Retained);
    assert_eq!(r.finding_admission, FindingAdmission::RefusedCapacity);
    let r = d.process(p, event(3, Fact::DefenderFailure), 3, &mut sink).unwrap();
    assert!(r.finding.is_some());
    assert_eq!(d.keys(), 2);
    assert_eq!(d.counters().finding_refused, 1);
    assert_eq!(sink.seen, 3);
}

#[test]
fn bytes_checked_before_allocation_and_all_join_state_is_bounded() {
    assert!(matches!(Detector::new(Config { state_bytes: 1, ..config() }), Err(Error::InvalidLimits)));
    assert!(matches!(Detector::new(Config { max_keys: MAX_KEYS + 1, ..config() }), Err(Error::InvalidLimits)));
    assert!(matches!(
        Detector::new(Config { state_bytes: MAX_STATE_BYTES + 1, ..config() }),
        Err(Error::InvalidLimits)
    ));
    let (d, _, _) = detector(config());
    assert!(d.reserved_bytes() <= 4 * 1024 * 1024);
    assert_eq!(RULE_COUNT, 8);
    const { assert!(RULE_COUNT <= 8) };
    assert_eq!(RULES.len(), RULE_COUNT);
}

#[test]
fn per_source_flood_leaves_other_sources_and_integrity_capacity() {
    let c = Config { max_keys: 8, integrity_reserved_keys: 2, keys_per_source: 2, ..config() };
    let (mut d, p, mut sink) = detector(c);
    let other = d.enroll(id(8), 0, id(80), 1, id(2), 0).unwrap();
    let bytes = d.reserved_bytes();
    for n in 1..=2000 {
        let mut e = event(n, Fact::AccountChange);
        e.event_seconds = n * 240;
        e.target = id((n % 251) as u8);
        d.process(p, e, n, &mut sink).unwrap();
    }
    assert_eq!(d.keys(), 2);
    assert_eq!(d.reserved_bytes(), bytes);
    let r = d.process(other, event(1, Fact::AccountChange), 2001, &mut sink).unwrap();
    assert_eq!(r.finding_admission, FindingAdmission::Retained);
    assert_eq!(sink.seen, 2001);
    assert_eq!(d.counters().finding_refused, 1998);
}

#[test]
fn rollups_cannot_cross_source_stream_target_vantage_rule_or_epoch() {
    let (mut d, p, mut sink) = detector(config());
    let p2 = d.enroll(id(8), 0, id(80), 1, id(2), 0).unwrap();
    let p3 = d.enroll(id(1), 1, id(81), 1, id(2), 0).unwrap();
    for peer in [p, p2, p3] {
        d.process(peer, event(1, Fact::AccountChange), 1, &mut sink).unwrap();
    }
    let mut e = event(2, Fact::AccountChange);
    e.target = id(33);
    d.process(p, e, 2, &mut sink).unwrap();
    e.sequence = 3;
    e.vantage = id(44);
    d.process(p, e, 3, &mut sink).unwrap();
    e.sequence = 4;
    e.fact = Fact::DefenderFailure;
    d.process(p, e, 4, &mut sink).unwrap();
    d.begin_epoch(p, 2, id(9), 5).unwrap();
    e = event(1, Fact::AccountChange);
    e.epoch = 2;
    e.boot = id(9);
    d.process(p, e, 5, &mut sink).unwrap();
    assert_eq!(d.findings().count(), 7);
}

#[test]
fn native_provenance_is_required_not_just_an_interpreter_or_root_claim() {
    let (mut d, p, mut sink) = detector(config());
    for (i, fact) in [Fact::AccountChange, Fact::TrustChange, Fact::ServiceExec, Fact::DefenderFailure, Fact::Context]
        .into_iter()
        .enumerate()
    {
        let mut e = event(i as u64 + 1, fact);
        e.native_context_verified = false;
        let r = d.process(p, e, i as u64 + 1, &mut sink).unwrap();
        assert_eq!(r.finding_admission, FindingAdmission::NoMatch);
    }
    assert_eq!(d.keys(), 0);
}

#[test]
fn join_matches_reordered_components_across_bucket_boundary_at_120_seconds_only() {
    for (delta, expected) in [(119, true), (120, true), (121, false)] {
        let (mut d, p, mut sink) = detector(config());
        let mut e = event(1, Fact::TrustChange);
        e.event_seconds = 240;
        d.process(p, e, 1, &mut sink).unwrap();
        let mut e = event(2, Fact::ServiceExec);
        e.event_seconds = 240 - delta;
        e.severity = Level::Critical;
        let r = d.process(p, e, 2, &mut sink).unwrap();
        assert_eq!(r.finding.is_some(), expected);
        if let Some(f) = r.finding {
            assert_eq!(f.key.rule, Rule::ServicePersistence);
            assert_eq!(f.severity, Level::Critical);
            assert!(f.late);
        }
    }
}

#[test]
fn join_cannot_mix_hosts_targets_vantages_or_epochs() {
    for dimension in 0..4 {
        let (mut d, p, mut sink) = detector(config());
        let other = d.enroll(id(8), 0, id(80), 1, id(2), 0).unwrap();
        d.process(p, event(1, Fact::ServiceExec), 1, &mut sink).unwrap();
        let mut e = event(2, Fact::TrustChange);
        if dimension == 0 {
            e.sequence = 1;
        }
        if dimension == 1 {
            e.target = id(99);
        }
        if dimension == 2 {
            e.vantage = id(99);
        }
        if dimension == 3 {
            d.begin_epoch(p, 2, id(9), 2).unwrap();
            e.epoch = 2;
            e.boot = id(9);
            e.sequence = 1;
        }
        let r = d.process(if dimension == 0 { other } else { p }, e, 2, &mut sink).unwrap();
        assert_eq!(r.finding.unwrap().key.rule, Rule::TrustChange);
        assert!(!d.findings().any(|f| f.key.rule == Rule::ServicePersistence));
    }
}

#[test]
fn supporting_severity_and_spooled_status_cannot_be_laundered_by_live_join() {
    let (mut d, p, mut sink) = detector(ai_config());
    let mut e = event(1, Fact::ServiceExec);
    e.severity = Level::Critical;
    e.delivery = Delivery::Spooled;
    d.process(p, e, 1, &mut sink).unwrap();
    let r = d.process(p, event(2, Fact::TrustChange), 2, &mut sink).unwrap();
    let f = r.finding.unwrap();
    assert_eq!(f.severity, Level::Critical);
    assert!(f.late);
    assert_eq!(r.model, Admission::Ineligible);
    assert_eq!(r.page, Admission::Ineligible);
}

#[test]
fn sixth_daily_rollup_is_counted_and_cannot_reenter_on_following_event() {
    let (mut d, p, mut sink) = detector(ai_config());
    for n in 1..=7 {
        let mut e = event(n, Fact::AccountChange);
        e.event_seconds = n.min(6) * 240;
        let r = d.process(p, e, n, &mut sink).unwrap();
        d.release_model();
        if n >= 6 {
            assert_eq!(r.finding_admission, FindingAdmission::CountedOnly);
            assert_eq!(r.model, Admission::Disabled);
            assert_eq!(r.page, Admission::Disabled);
        }
    }
    assert_eq!(d.findings().count(), 6);
    assert_eq!(d.counters().counted_only, 2);
    assert_eq!(d.findings().map(|f| f.count).sum::<u64>(), 7);
}

#[test]
fn model_limit_and_one_in_flight_are_reservations_not_actual_jobs() {
    let c = Config { model_per_hour: 2, model_per_day: 2, model_per_source_hour: 2, ..ai_config() };
    let (mut d, p, mut sink) = detector(c);
    assert_eq!(d.process(p, event(1, Fact::AccountChange), 1, &mut sink).unwrap().model, Admission::Eligible);
    // Non-integrity budget leaves one hourly slot for integrity.
    d.release_model();
    assert_eq!(d.process(p, event(2, Fact::AccountChange), 2, &mut sink).unwrap().model, Admission::Saturated);
    assert_eq!(d.process(p, event(3, Fact::DefenderFailure), 3, &mut sink).unwrap().model, Admission::Eligible);
    d.release_model();
    assert_eq!(d.process(p, event(4, Fact::DefenderFailure), 3601, &mut sink).unwrap().model, Admission::Saturated);
    assert_eq!(d.counters().model_eligible, 2);
}

#[test]
fn sequence_replay_cannot_inflate_findings_models_pages_or_refresh_health() {
    let (mut d, p, mut sink) = detector(ai_config());
    d.process(p, event(1, Fact::AccountChange), 1, &mut sink).unwrap();
    let r = d.process(p, event(1, Fact::AccountChange), 500, &mut sink).unwrap();
    assert_eq!(r.observation.sequence, Sequence::Replay);
    assert!(r.finding.is_none());
    assert_eq!(d.findings().next().unwrap().count, 1);
    assert_eq!(d.source_snapshot(p, 500).unwrap().health, Health::Missing);
    assert_eq!(sink.seen, 2); // sink must idempotently retain the duplicate receipt
}

#[test]
fn gap_exhaustion_retains_typed_evidence_even_when_rule_admission_stops() {
    let (mut d, p, mut sink) = detector(config());
    for n in 1..=16 {
        d.process(p, event(n * 2, Fact::Context), n, &mut sink).unwrap();
    }
    let r = d.process(p, event(34, Fact::AccountChange), 17, &mut sink).unwrap();
    assert_eq!(r.observation.sequence, Sequence::Exhausted);
    assert_eq!(r.evidence, EvidenceAdmission::Retained);
    assert_eq!(sink.seen, 17);
    assert_eq!(r.finding_admission, FindingAdmission::NoMatch);
}

#[test]
fn historical_gap_ranges_survive_epochs_and_finite_archive_exhaustion_refuses_reset() {
    let (mut l, p) = enrolled();
    for epoch in 1..=17 {
        let mut e = event(2, Fact::Context);
        e.epoch = epoch;
        e.boot = id(epoch as u8 + 1);
        l.observe(p, &e, epoch).unwrap();
        let next_boot = id(epoch as u8 + 2);
        if epoch <= 16 {
            l.begin_epoch(p, epoch + 1, next_boot, epoch).unwrap();
        } else {
            assert_eq!(l.begin_epoch(p, epoch + 1, next_boot, epoch), Err(Error::Capacity));
        }
    }
    let s = l.snapshot(p, 17).unwrap();
    assert_eq!(s.epoch, 17);
    assert_eq!(s.historical_gap_count, MAX_GAPS);
    assert_eq!(s.historical_gaps[0], HistoricalGap { epoch: 1, gap: Gap { first: 1, last: 1 } });
    assert_eq!(s.gap_count, 1);
    assert_eq!(s.counters.abandoned_missing, 16);
    assert_eq!(s.counters.gap_exhaustions, 1);
    assert_eq!(s.counters.restarts, 16);
}

#[test]
fn daily_rollup_cap_applies_across_streams_on_the_same_device() {
    let (mut d, p, mut sink) = detector(config());
    let p2 = d.enroll(id(1), 1, id(80), 1, id(2), 0).unwrap();
    for n in 1..=5 {
        let mut e = event(n, Fact::AccountChange);
        e.event_seconds = n * 240;
        d.process(p, e, n, &mut sink).unwrap();
    }
    let r = d.process(p2, event(1, Fact::AccountChange), 6, &mut sink).unwrap();
    assert_eq!(r.finding_admission, FindingAdmission::CountedOnly);
    assert!(r.finding.is_none());
    assert_eq!(d.findings().count(), 6);
}

#[test]
fn normal_capacity_reserves_slots_for_later_sources_even_after_multi_source_flood() {
    let (mut d, p, mut sink) = detector(config());
    let mut peers = vec![p];
    for n in 1..=4 {
        peers.push(d.enroll(id(n + 20), 0, id(n + 40), 1, id(2), 0).unwrap());
    }
    let bytes = d.reserved_bytes();
    for peer in peers {
        for n in 1..=1100 {
            let mut e = event(n, Fact::AccountChange);
            e.event_seconds = n * 240;
            d.process(peer, e, 0, &mut sink).unwrap();
        }
    }
    let new = d.enroll(id(100), 0, id(101), 1, id(2), 0).unwrap();
    assert_eq!(
        d.process(new, event(1, Fact::AccountChange), 0, &mut sink).unwrap().finding_admission,
        FindingAdmission::Retained
    );
    assert_eq!(
        d.process(new, event(2, Fact::DefenderFailure), 0, &mut sink).unwrap().finding_admission,
        FindingAdmission::Retained
    );
    assert!(d.keys() <= MAX_KEYS);
    assert_eq!(d.reserved_bytes(), bytes);
}

/// Semantic port of intake.py::priority: context cannot lower detector severity.
/// This is a scoped typed-floor test, not full Python normalization/parity.
#[test]
fn test_priority_source_severity_preserved_without_routine_suppression() {
    for severity in [Level::Low, Level::Medium, Level::High, Level::Critical] {
        let (mut d, p, mut sink) = detector(config());
        let mut e = event(1, Fact::AccountChange);
        e.severity = severity;
        let r = d.process(p, e, 1, &mut sink).unwrap();
        assert_eq!(sink.last.unwrap().event.severity, severity);
        let f = r.finding.unwrap();
        assert_eq!(f.source_severity, severity);
        assert!(f.severity >= severity);
        assert!(!f.enforcement);
    }
}

#[test]
fn late_events_are_retained_with_finding_but_never_presented_as_fresh_ai_or_page() {
    let (mut d, p, mut sink) = detector(ai_config());
    let mut e = event(1, Fact::Context);
    e.event_seconds = 500;
    d.process(p, e, 1, &mut sink).unwrap();
    let r = d.process(p, event(2, Fact::AccountChange), 2, &mut sink).unwrap();
    assert_eq!(r.observation.sequence, Sequence::Late);
    assert_eq!(r.evidence, EvidenceAdmission::Retained);
    assert!(r.finding.unwrap().late);
    assert_eq!(r.model, Admission::Ineligible);
    assert_eq!(r.page, Admission::Ineligible);
}

#[test]
fn no_exec_attack_coverage_is_explicitly_missing_not_fabricated() {
    let (mut d, p, mut sink) = detector(config());
    let r = d.process(p, event(1, Fact::Context), 1, &mut sink).unwrap();
    assert_eq!(r.finding_admission, FindingAdmission::NoMatch);
    assert!(UPSTREAM_RULE_PARITY.starts_with("unsupported"));
}

#[test]
fn public_finding_projection_is_schema_tagged_bounded_and_actionless() {
    let (mut d, p, mut sink) = detector(config());
    let r = d.process(p, event(1, Fact::AccountChange), 1, &mut sink).unwrap();
    let value = r.finding.unwrap().to_value().unwrap();
    let bytes = spud_proto::canonical(&value).unwrap();
    assert!(bytes.len() < 2048);
    let json: serde_json::Value = serde_json::from_str(&bytes).unwrap();
    assert_eq!(json["schema"], FINDING_SCHEMA);
    assert_eq!(json["enforcement"], false);
    assert_eq!(json["rule"], Rule::AccountChange.code());
    assert!(json.get("text").is_none());
    assert!(json.get("action").is_none());
}

#[test]
fn interpreter_context_requires_service_child_and_nearby_evidence() {
    for parent in [ExecParent::ServiceChild, ExecParent::InteractiveOwner, ExecParent::Missing] {
        for uid_transition in [false, true] {
            for corroboration in [Fact::AuthActivity, Fact::PersistenceChange] {
                let (mut d, p, mut sink) = detector(config());
                let r = d.process(p, event(1, Fact::InterpreterExec { parent, uid_transition }), 1, &mut sink).unwrap();
                assert!(r.finding.is_none(), "interpreter alone proves nothing");
                d.process(p, event(2, corroboration), 2, &mut sink).unwrap();
                assert_eq!(d.findings().any(|f| f.key.rule == Rule::ServicePersistence), parent == ExecParent::ServiceChild);
                assert!(d.findings().all(|f| !f.enforcement));
            }
        }
    }
}

#[test]
fn management_edge_requires_authenticated_matching_endpoint_auth() {
    for dimension in 0..7 {
        let (mut d, p, mut sink) = detector(config());
        let other = d.enroll(id(8), 0, id(80), 1, id(2), 0).unwrap();
        assert!(d.process(p, event(1, Fact::NewManagementEdge), 1, &mut sink).unwrap().finding.is_none());
        let mut auth = event(2, Fact::AuthActivity);
        match dimension {
            1 => auth.native_context_verified = false,
            2 => auth.target = id(99),
            3 => auth.vantage = id(99),
            4 => auth.sequence = 1,
            5 => auth.event_seconds = 1000, // clock step, receipt proximity cannot join
            6 => auth.event_seconds = 1, // old reordered event remains late
            _ => {}
        }
        let r = d.process(if dimension == 4 { other } else { p }, auth, 2, &mut sink).unwrap();
        assert_eq!(r.finding.is_some(), matches!(dimension, 0 | 6));
        if let Some(f) = r.finding {
            assert_eq!(f.key.rule, Rule::ManagementAuth);
            assert_eq!(f.supporting, Some(id(1)));
            assert_eq!(f.late, dimension == 6);
            assert!(!f.enforcement);
        }
    }
}

#[test]
fn management_backup_package_and_version_rollback_controls() {
    // Synthetic periodic backup/package-download traffic is context, not an
    // owner-approved novel management edge, even next to endpoint auth.
    for _fixture in ["periodic_backup", "package_download", "approved_admin"] {
        let (mut d, p, mut sink) = detector(config());
        d.process(p, event(1, Fact::Context), 1, &mut sink).unwrap();
        assert!(d.process(p, event(2, Fact::AuthActivity), 2, &mut sink).unwrap().finding.is_none());
    }
    let (mut d, p, mut sink) = detector(config());
    d.process(p, event(1, Fact::NewManagementEdge), 1, &mut sink).unwrap();
    d.select_rule_version(Rule::ManagementAuth.code(), false).unwrap();
    assert!(d.process(p, event(2, Fact::AuthActivity), 2, &mut sink).unwrap().finding.is_none());
    d.select_rule_version(Rule::ManagementAuth.code(), true).unwrap();
    assert_eq!(d.process(p, event(3, Fact::AuthActivity), 3, &mut sink).unwrap().finding.unwrap().key.rule, Rule::ManagementAuth);
    let count = d.findings().count();
    d.select_rule_version(Rule::ManagementAuth.code(), false).unwrap();
    assert_eq!(d.findings().count(), count);
    assert_eq!(d.select_rule_version("sg-management-auth-v99", true), Err(Error::Boundary));
    let snapshot = d.checkpoint().unwrap();
    let mut cfg = config();
    cfg.selected_versions[Rule::ManagementAuth as usize] = false;
    let restored = Detector::restore(&snapshot, cfg).unwrap();
    assert_eq!(restored.findings().count(), count);
}

#[test]
fn cron_rollups_retain_counts_without_ai_or_pages_even_when_qualified() {
    let (mut d, p, mut sink) = detector(ai_config());
    for seq in 1..=10 {
        let r = d.process(p, event(seq, Fact::CronSuccess), seq, &mut sink).unwrap();
        assert_eq!(r.finding.unwrap().key.rule, Rule::CronSuccess);
        assert_ne!(r.model, Admission::Eligible);
        assert_eq!(r.page, Admission::Disabled);
    }
    let f = d.findings().next().unwrap();
    assert_eq!(f.count, 10);
    assert_eq!((f.first_seconds, f.last_seconds), (101, 110));
    assert_eq!(sink.seen, 10);
}

#[test]
fn native_projection_wires_fim_accounts_and_auth_without_trusting_json_flags() {
    fn value(v: serde_json::Value) -> spud_proto::Value { spud_proto::Value::try_from(v).unwrap() }
    for (group, expected) in [("cron", Fact::PersistenceChange), ("systemd", Fact::PersistenceChange),
        ("authorized_keys", Fact::TrustChange), ("defender", Fact::TrustChange), ("account", Fact::AccountChange)] {
        for change in ["created", "modified", "deleted", "replaced", "metadata", "type_changed"] {
            let v = value(serde_json::json!({"kind":"fim_extended", "initial_baseline":false,"group":group,"change":change}));
            assert_eq!(collector_fact("fim", &v, true), expected);
            assert_eq!(collector_fact("fim", &v, false), Fact::Context);
            let (mut d, p, mut sink) = detector(config());
            let r = d.process_collector(p, event(1, Fact::Context), CollectorInput { source: "fim", data: &v }, 1, &mut sink).unwrap();
            assert_eq!(r.finding.unwrap().key.rule, if expected == Fact::AccountChange { Rule::AccountChange } else { Rule::TrustChange });
            assert_eq!(sink.last.unwrap().event.fact, expected);
        }
        let v = value(serde_json::json!({"kind":"fim_extended","initial_baseline":true,"group":group,"change":"baseline"}));
        assert_eq!(collector_fact("fim", &v, true), Fact::Context);
    }
    for kind in ["ADD_USER", "DEL_USER", "USER_MGMT", "USER_CHAUTHTOK"] {
        let v = value(serde_json::json!({"record_types":[kind]}));
        assert_eq!(collector_fact("audit", &v, true), Fact::AccountChange);
        assert_eq!(collector_fact("audit", &v, false), Fact::Context);
    }
    for (class, expected) in [("account_added", Fact::AccountChange), ("account_removed", Fact::AccountChange),
        ("ssh_auth_failure", Fact::AuthActivity), ("cron_success", Fact::CronSuccess)] {
        let v = value(serde_json::json!({"selector":{"identity":"verified","message_class":class}}));
        assert_eq!(collector_fact("journal", &v, true), expected);
        assert_eq!(collector_fact("journal", &v, false), Fact::Context);
        let v = value(serde_json::json!({"selector":{"identity":"unverified_claim","message_class":class}}));
        assert_eq!(collector_fact("journal", &v, true), Fact::Context);
    }
}

#[test]
fn bounded_live_exchange_skew_never_uses_spooled_or_unbounded_delay() {
    assert_eq!(check_clock_skew(Delivery::Live, 950, 1000, 1100, 100, 50), ClockSkew::WithinLimit);
    assert_eq!(check_clock_skew(Delivery::Live, 1151, 1000, 1100, 100, 50), ClockSkew::ExceedsLimit);
    assert_eq!(check_clock_skew(Delivery::Live, 949, 1000, 1100, 100, 50), ClockSkew::ExceedsLimit);
    assert_eq!(check_clock_skew(Delivery::Spooled, 0, 1000, 1100, 100, 50), ClockSkew::Unknown);
    assert_eq!(check_clock_skew(Delivery::Live, 0, 1000, 1101, 100, 50), ClockSkew::Unknown);
    assert_eq!(check_clock_skew(Delivery::Live, 0, 1100, 1000, 100, 50), ClockSkew::Unknown);
    assert_eq!(check_clock_skew(Delivery::Live, i64::MIN, i64::MAX, i64::MAX, 0, 0), ClockSkew::ExceedsLimit);
}

#[test]
fn three_pages_then_counted_digest_preserves_critical_evidence_and_checkpoint() {
    // Synthetic sink and clocks: no live sender, endpoint or notification proof.
    let cfg = ai_config();
    let (mut d, p, mut sink) = detector(cfg);
    for n in 1..=8 {
        let mut e = event(n, Fact::AccountChange);
        e.severity = Level::Critical;
        let r = d.process(p, e, n, &mut sink).unwrap();
        assert_eq!(r.evidence, EvidenceAdmission::Retained);
        assert_eq!(r.page, if n <= 3 { Admission::Eligible } else { Admission::Saturated });
        assert!(!r.finding.unwrap().enforcement);
    }
    assert_eq!(sink.seen, 8);
    assert_eq!(sink.last.unwrap().event.severity, Level::Critical);
    assert_eq!(d.findings().next().unwrap().count, 8);
    assert_eq!(d.counters().page_refused, 5);
    assert!(d.take_page_digest(p, Rule::AccountChange, 899).unwrap().is_none());
    d = Detector::restore(&d.checkpoint().unwrap(), cfg).unwrap();
    let digest = d.take_page_digest(p, Rule::AccountChange, 900).unwrap().unwrap();
    assert_eq!((digest.held, digest.first_window, digest.last_window), (5, 0, 0));
    d = Detector::restore(&d.checkpoint().unwrap(), cfg).unwrap();
    assert!(d.take_page_digest(p, Rule::AccountChange, 900).unwrap().is_none());
    // A fresh window restores page reservations, while undrained windows merge
    // into one bounded digest without discarding their held counts.
    for (n, now) in (9..=16).zip([901, 902, 903, 904, 1801, 1802, 1803, 1804]) {
        assert_eq!(d.process(p, event(n, Fact::AccountChange), now, &mut sink).unwrap().evidence,
            EvidenceAdmission::Retained);
    }
    d = Detector::restore(&d.checkpoint().unwrap(), cfg).unwrap();
    let digest = d.take_page_digest(p, Rule::AccountChange, 2700).unwrap().unwrap();
    assert_eq!((digest.held, digest.first_window, digest.last_window), (2, 1, 2));
    assert_eq!(sink.seen, 16);
    assert_eq!(d.findings().next().unwrap().count, 16);
}

#[test]
fn page_digests_are_isolated_by_rule_and_source_and_disabled_by_default() {
    let (mut d, p, mut sink) = detector(ai_config());
    let other = d.enroll(id(9), 0, id(19), 1, id(2), 0).unwrap();
    for n in 1..=4 {
        d.process(p, event(n, Fact::AccountChange), n, &mut sink).unwrap();
        d.process(other, event(n, Fact::AccountChange), n, &mut sink).unwrap();
    }
    assert!(d.take_page_digest(p, Rule::TrustChange, 900).unwrap().is_none());
    assert_eq!(d.take_page_digest(p, Rule::AccountChange, 900).unwrap().unwrap().held, 1);
    assert_eq!(d.take_page_digest(other, Rule::AccountChange, 900).unwrap().unwrap().held, 1);
    let (mut d, p, mut sink) = detector(config());
    for n in 1..=4 {
        assert_eq!(d.process(p, event(n, Fact::AccountChange), n, &mut sink).unwrap().page, Admission::Disabled);
    }
    assert!(d.take_page_digest(p, Rule::AccountChange, 900).unwrap().is_none());
    assert_eq!(d.counters().page_refused, 0);
}

#[test]
fn digest_checkpoint_cannot_omit_counts_or_exceed_refused_total() {
    let cfg = ai_config();
    let (mut d, p, mut sink) = detector(cfg);
    for n in 1..=4 {
        d.process(p, event(n, Fact::AccountChange), n, &mut sink).unwrap();
    }
    let original: serde_json::Value = serde_json::from_slice(&d.checkpoint().unwrap()).unwrap();
    let mut missing = original.clone();
    missing["detector"]["sources"][0].as_object_mut().unwrap().remove("digests");
    assert!(Detector::restore(&serde_json::to_vec(&missing).unwrap(), cfg).is_err());
    let mut inflated = original;
    for digest in inflated["detector"]["sources"][0]["digests"].as_array_mut().unwrap() {
        if digest["active"] == 1 {
            digest["active"] = 2.into();
        }
    }
    assert!(Detector::restore(&serde_json::to_vec(&inflated).unwrap(), cfg).is_err());
}
