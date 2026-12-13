#![forbid(unsafe_code)]
use serde_json::{Value, json};
use spud_detect::*;
fn id(n: u8) -> Id {
    Id([n; 16])
}
#[derive(Default)]
struct Sink(usize);
impl EvidenceSink for Sink {
    fn retain(&mut self, _: &Evidence) -> EvidenceAdmission {
        self.0 += 1;
        EvidenceAdmission::Retained
    }
}
fn cfg() -> Config {
    Config {
        rules_enabled: true,
        model_per_hour: 10,
        model_per_day: 100,
        model_per_source_hour: 10,
        qualified_model: [true; RULE_COUNT],
        qualified_page: [true; RULE_COUNT],
        pages_per_rule_source_15min: 3,
        ..Config::default()
    }
}
fn event(seq: u64, fact: Fact) -> Event {
    Event {
        epoch: 1,
        boot: id(2),
        sequence: seq,
        event_id: id(seq as u8),
        event_seconds: 100 + seq,
        cursor: seq,
        dropped: 0,
        delivery: Delivery::Live,
        target: id(3),
        vantage: id(4),
        severity: Level::Critical,
        native_context_verified: true,
        fact,
    }
}
fn setup() -> (Detector, Peer, Sink) {
    let mut d = Detector::new(cfg()).unwrap();
    let p = d.enroll(id(1), 0, id(10), 1, id(2), 0).unwrap();
    (d, p, Sink::default())
}
fn state(d: &Detector) -> Value {
    serde_json::from_slice(&d.checkpoint().unwrap()).unwrap()
}
fn restore(v: &Value) -> Result<Detector, Error> {
    Detector::restore(&serde_json::to_vec(v).unwrap(), cfg())
}

#[test]
fn repaired_restore_preserves_per_device_case_days_and_stale_source_quotas() {
    let (mut d, p, mut sink) = setup();
    let q = d.enroll(id(1), 1, id(11), 1, id(2), 0).unwrap();
    for (peer, offset) in [(p, 0), (q, 3)] {
        for seq in 1..=3 {
            let mut e = event(seq, Fact::AccountChange);
            e.event_seconds = (seq + offset) * 240;
            let out = d.process(peer, e, seq + offset, &mut sink).unwrap();
            assert_eq!(
                out.finding_admission,
                if seq + offset <= 5 { FindingAdmission::Retained } else { FindingAdmission::CountedOnly }
            );
            d.release_model();
        }
    }
    // Global windows can advance while idle streams retain their older windows.
    d.source_snapshot(p, 3601).unwrap();
    d = Detector::restore(&d.checkpoint().unwrap(), cfg()).unwrap();
    d.source_snapshot(q, 86400).unwrap();
    d = Detector::restore(&d.checkpoint().unwrap(), cfg()).unwrap();
    let mut e = event(4, Fact::AccountChange);
    e.event_seconds = 1920;
    assert_eq!(d.process(p, e, 86401, &mut sink).unwrap().finding_admission, FindingAdmission::Retained);
    d.release_model();
    // An older case stays eligible without consuming the new day's case quota.
    let mut e = event(5, Fact::AccountChange);
    e.event_seconds = 241;
    d.process(p, e, 86402, &mut sink).unwrap();
    d = Detector::restore(&d.checkpoint().unwrap(), cfg()).unwrap();
    assert_eq!(d.findings().count(), 7);
    assert_eq!(d.counters().model_eligible, 6);
}

#[test]
fn repaired_restore_rejects_six_cases_split_across_same_device_streams() {
    let (mut d, p, mut sink) = setup();
    let q = d.enroll(id(1), 1, id(11), 1, id(2), 0).unwrap();
    for (peer, offset) in [(p, 0), (q, 3)] {
        for seq in 1..=3 {
            let mut e = event(seq, Fact::AccountChange);
            e.event_seconds = (seq + offset) * 240;
            d.process(peer, e, seq + offset, &mut sink).unwrap();
        }
    }
    let mut saved = state(&d);
    saved["detector"]["slots"][5]["case_eligible"] = json!(true);
    saved["detector"]["sources"][1]["rollups"][1] = json!(3);
    assert!(restore(&saved).is_err());
}

#[test]
fn repaired_restore_requires_explicit_optional_fields_and_version() {
    let (mut d, p, mut sink) = setup();
    d.process(p, event(1, Fact::ServiceExec), 1, &mut sink).unwrap();
    let saved = state(&d);
    for name in ["finding", "exec", "trust", "case_day"] {
        let mut bad = saved.clone();
        bad["detector"]["slots"][0].as_object_mut().unwrap().remove(name);
        assert!(restore(&bad).is_err(), "{name}");
    }
    let mut old = saved;
    old["schema"] = json!("spudguard.detector.checkpoint.v1");
    assert!(restore(&old).is_err());
    d.process(p, event(2, Fact::AccountChange), 2, &mut sink).unwrap();
    let mut bad = state(&d);
    bad["detector"]["slots"][1]["finding"].as_object_mut().unwrap().remove("supporting");
    assert!(restore(&bad).is_err());
}

#[test]
fn repaired_restore_rejects_noncanonical_gap_coverage_and_accounting() {
    let (mut d, p, mut sink) = setup();
    d.process(p, event(8, Fact::Context), 1, &mut sink).unwrap();
    d.process(p, event(4, Fact::Context), 2, &mut sink).unwrap();
    let saved = state(&d);
    for (pointer, value) in [
        ("/detector/liveness/streams/0/core/contiguous", json!(1)),
        ("/detector/liveness/streams/0/gaps/0/last", json!(4)),
        ("/detector/liveness/streams/0/gaps/2/first", json!(9)),
        ("/detector/liveness/streams/0/core/counters/accepted", json!(0)),
        ("/detector/liveness/streams/0/core/counters/missing_observed", json!(0)),
    ] {
        let mut bad = saved.clone();
        *bad.pointer_mut(pointer).unwrap() = value;
        assert!(restore(&bad).is_err(), "{pointer}");
    }
    d.begin_epoch(p, 2, id(9), 3).unwrap();
    let mut bad = state(&d);
    bad["detector"]["liveness"]["streams"][0]["core"]["counters"]["abandoned_missing"] = json!(0);
    assert!(restore(&bad).is_err());
}

#[test]
fn repaired_restore_checks_quota_dimensions_and_total_counters() {
    let (mut d, p, mut sink) = setup();
    d.process(p, event(1, Fact::AccountChange), 1, &mut sink).unwrap();
    let saved = state(&d);
    for (pointer, value) in [
        ("/detector/day_models", json!(0)),
        ("/detector/counters/model_eligible", json!(0)),
        ("/detector/counters/page_eligible", json!(0)),
        ("/detector/counters/findings", json!(0)),
        ("/detector/sources/0/page_window", json!(4)),
        ("/detector/slots/0/case_day", Value::Null),
    ] {
        let mut bad = saved.clone();
        *bad.pointer_mut(pointer).unwrap() = value;
        assert!(restore(&bad).is_err(), "{pointer}");
    }
}

#[test]
fn repaired_restore_preserves_zero_window_candidates_after_later_updates_and_epochs() {
    let (mut d, p, mut sink) = setup();
    for (seq, seconds, fact) in [
        (1, 10, Fact::ServiceExec),
        (2, 20, Fact::TrustChange),
        (3, 1000, Fact::ServiceExec),
        (4, 1010, Fact::TrustChange),
    ] {
        let mut e = event(seq, fact);
        e.event_seconds = seconds;
        d.process(p, e, seq, &mut sink).unwrap();
        d = Detector::restore(&d.checkpoint().unwrap(), cfg()).unwrap();
    }
    d.begin_epoch(p, 2, id(9), 5).unwrap();
    d = Detector::restore(&d.checkpoint().unwrap(), cfg()).unwrap();
    assert_eq!(d.findings().count(), 4);
    assert_eq!(d.source_snapshot(p, 5).unwrap().epoch, 2);
}

#[test]
fn repaired_restore_accepts_mixed_multisource_history_across_clock_windows() {
    let (mut d, p, mut sink) = setup();
    let peers = [p, d.enroll(id(1), 1, id(11), 1, id(2), 0).unwrap(), d.enroll(id(9), 0, id(12), 1, id(2), 0).unwrap()];
    let mut sequences = [0u64; 3];
    for n in 0usize..180 {
        let source = n % 3;
        sequences[source] += 1;
        let fact = match n % 7 {
            0 => Fact::Heartbeat,
            1 => Fact::AccountChange,
            2 => Fact::TrustChange,
            3 => Fact::ServiceExec,
            4 => Fact::SourceLoss { missed: 1 },
            5 => Fact::DefenderFailure,
            _ => Fact::Context,
        };
        let mut e = event(sequences[source], fact);
        e.event_id = id(n as u8);
        e.event_seconds = n as u64 * 31;
        e.native_context_verified = n % 3 != 0;
        e.delivery = if n % 4 == 0 { Delivery::Spooled } else { Delivery::Live };
        d.process(peers[source], e, n as u64 * 1801, &mut sink).unwrap();
        if n % 2 == 0 {
            d.release_model();
        }
        let counters = d.counters();
        let findings: Vec<_> = d.findings().map(|f| f.to_value().unwrap()).collect();
        d = Detector::restore(&d.checkpoint().unwrap(), cfg()).unwrap();
        assert_eq!(d.counters(), counters);
        assert_eq!(d.findings().map(|f| f.to_value().unwrap()).collect::<Vec<_>>(), findings);
    }
}

#[test]
fn repaired_restore_enforces_initial_epoch_and_possible_transition_history() {
    let (mut d, p, mut sink) = setup();
    d.process(p, event(1, Fact::AccountChange), 1, &mut sink).unwrap();
    let mut bad = state(&d);
    bad["detector"]["slots"][0]["key"]["epoch"] = json!(0);
    bad["detector"]["slots"][0]["finding"]["key"]["epoch"] = json!(0);
    assert!(restore(&bad).is_err());
    d.begin_epoch(p, 3, id(9), 2).unwrap();
    let saved = state(&d);
    assert!(restore(&saved).is_ok());
    let mut bad = saved.clone();
    bad["detector"]["slots"][0]["key"]["epoch"] = json!(2);
    bad["detector"]["slots"][0]["finding"]["key"]["epoch"] = json!(2);
    // One transition from epoch 1 to 3 cannot include a third, epoch-2 slot.
    assert!(restore(&bad).is_err());
    let mut bad = saved;
    bad["detector"]["liveness"]["streams"][0]["core"]["initial_epoch"] = json!(4);
    assert!(restore(&bad).is_err());
    let mut fresh = Detector::new(cfg()).unwrap();
    let high = fresh.enroll(id(20), 2, id(21), 17, id(22), 0).unwrap();
    let mut e = event(1, Fact::AccountChange);
    e.epoch = 17;
    e.boot = id(22);
    fresh.process(high, e, 1, &mut sink).unwrap();
    assert!(Detector::restore(&fresh.checkpoint().unwrap(), cfg()).is_ok());
}

// Rejecting and valid-state contracts.
#[test]
fn probe_valid_restart_preserves_stimulus_replay_spool_and_all_counters() {
    let (mut d, p, mut s) = setup();
    d.process(p, event(1, Fact::Heartbeat), 1, &mut s).unwrap();
    d.expect_progress(p, 2, 5).unwrap();
    let before = d.counters();
    let bytes = d.checkpoint().unwrap();
    d = Detector::restore(&bytes, cfg()).unwrap();
    d.invalidate_clock();
    assert_eq!(d.source_snapshot(p, 2).unwrap().health, Health::Unknown);
    assert_eq!(d.counters(), before);
    let mut e = event(2, Fact::Heartbeat);
    e.delivery = Delivery::Spooled;
    e.cursor = 999;
    d.process(p, e, 5, &mut s).unwrap();
    assert_eq!(d.source_snapshot(p, 5).unwrap().health, Health::Unknown);
    let mut e = event(3, Fact::Heartbeat);
    e.cursor = 1;
    d.process(p, e, 6, &mut s).unwrap();
    assert_eq!(d.source_snapshot(p, 6).unwrap().health, Health::AliveButStalled);
    d.process(p, e, 7, &mut s).unwrap();
    assert_eq!(d.source_snapshot(p, 306).unwrap().health, Health::Missing);
}
#[test]
fn probe_bounded_model_page_case_quotas_survive_valid_restore() {
    let (mut d, p, mut s) = setup();
    for seq in 1..=7 {
        let mut e = event(seq, Fact::AccountChange);
        e.event_seconds = 240 * seq;
        let r = d.process(p, e, seq, &mut s).unwrap();
        d.release_model();
        let b = d.checkpoint().unwrap();
        d = Detector::restore(&b, cfg()).unwrap();
        if seq > 5 {
            assert_eq!(r.finding_admission, FindingAdmission::CountedOnly);
            assert_eq!(r.model, Admission::Disabled);
        }
        if seq <= 3 {
            assert_eq!(r.page, Admission::Eligible);
        } else if seq <= 5 {
            assert_eq!(r.page, Admission::Saturated);
        }
    }
    assert_eq!(d.counters().model_eligible, 5);
    assert_eq!(d.counters().page_eligible, 3);
    assert_eq!(d.findings().count(), 7);
}
#[test]
fn probe_finite_gaps_at_u64_sequence_boundary_survive_restore() {
    let (mut d, p, mut s) = setup();
    let mut e = event(1, Fact::Context);
    e.sequence = u64::MAX;
    d.process(p, e, 1, &mut s).unwrap();
    let b = d.checkpoint().unwrap();
    d = Detector::restore(&b, cfg()).unwrap();
    let snap = d.source_snapshot(p, 1).unwrap();
    assert_eq!(snap.highest, u64::MAX);
    assert_eq!(snap.gaps[0], Gap { first: 1, last: u64::MAX - 1 });
    e.sequence = u64::MAX - 1;
    assert!(d.process(p, e, 2, &mut s).unwrap().observation.accepted);
    assert_eq!(d.source_snapshot(p, 2).unwrap().gaps[0].last, u64::MAX - 2);
}
#[test]
fn probe_independent_small_permutation_reference_with_repeated_restore() {
    for offset in 0..13u64 {
        let (mut d, p, mut s) = setup();
        let mut seen = std::collections::BTreeSet::new();
        for n in 0..26u64 {
            let seq = (n * 5 + offset) % 13 + 1;
            let mut e = event(seq, Fact::Context);
            e.delivery = Delivery::Spooled;
            let r = d.process(p, e, n, &mut s).unwrap();
            assert_eq!(r.observation.accepted, seen.insert(seq));
            let b = d.checkpoint().unwrap();
            d = Detector::restore(&b, cfg()).unwrap();
            let snap = d.source_snapshot(p, n).unwrap();
            let expected = (1..=13).take_while(|n| seen.contains(n)).count() as u64;
            assert_eq!(snap.contiguous, expected);
            assert_eq!(snap.health, Health::Unknown);
            assert!(d.reserved_bytes() <= MAX_STATE_BYTES);
        }
    }
}

// Defect reproductions assert the observed unsafe acceptance. Matching contract_ tests
// below assert the required rejection and are expected to FAIL on reviewed bytes.
#[test]
fn contract_restore_rejects_dropped_gap() {
    let (mut d, p, mut s) = setup();
    d.process(p, event(3, Fact::Context), 1, &mut s).unwrap();
    let mut v = state(&d);
    v["detector"]["liveness"]["streams"][0]["gap_count"] = json!(0);
    assert!(restore(&v).is_err(), "DR-01: missing gap with contiguous=0/highest=3 accepted");
}
#[test]
fn contract_restore_rejects_erased_loss_latch() {
    let (mut d, p, mut s) = setup();
    d.process(p, event(1, Fact::SourceLoss { missed: 8 }), 1, &mut s).unwrap();
    let mut v = state(&d);
    v["detector"]["liveness"]["streams"][0]["core"]["historical_loss"] = json!(false);
    assert!(restore(&v).is_err(), "DR-01: nonzero source_loss with historical_loss=false accepted");
}
#[test]
fn contract_restore_rejects_impossible_case_eligibility() {
    let (mut d, p, mut s) = setup();
    for seq in 1..=6 {
        let mut e = event(seq, Fact::AccountChange);
        e.event_seconds = 240 * seq;
        d.process(p, e, seq, &mut s).unwrap();
    }
    let mut v = state(&d);
    v["detector"]["sources"][0]["rollups"][1] = json!(0);
    v["detector"]["slots"][5]["case_eligible"] = json!(true);
    assert!(restore(&v).is_err(), "DR-02: six case-eligible rollups and zero consumed quota accepted");
}
#[test]
fn contract_restore_rejects_inconsistent_global_source_model_counts() {
    let (mut d, p, mut s) = setup();
    d.process(p, event(1, Fact::AccountChange), 1, &mut s).unwrap();
    d.release_model();
    let mut v = state(&d);
    v["detector"]["hour_models"] = json!(0);
    assert!(restore(&v).is_err(), "DR-02: global hour_models=0 while same-hour source.model_count=1 accepted");
}
#[test]
fn contract_restore_rejects_exec_candidate_on_account_rule_slot() {
    let (mut d, p, mut s) = setup();
    d.process(p, event(1, Fact::AccountChange), 1, &mut s).unwrap();
    let mut v = state(&d);
    v["detector"]["slots"][0]["exec"] = json!([102, vec![222; 16], false, false, "critical"]);
    assert!(restore(&v).is_err(), "DR-03: exec candidate on non-ServicePersistence slot accepted");
}
#[test]
fn contract_restore_rejects_slot_epoch_newer_than_peer() {
    let (mut d, p, mut s) = setup();
    d.process(p, event(1, Fact::AccountChange), 1, &mut s).unwrap();
    let mut v = state(&d);
    v["detector"]["slots"][0]["key"]["epoch"] = json!(2);
    v["detector"]["slots"][0]["finding"]["key"]["epoch"] = json!(2);
    assert!(restore(&v).is_err(), "DR-03: future epoch slot accepted");
}
#[test]
fn contract_restore_rejects_missing_persisted_candidate_field() {
    let (mut d, p, mut s) = setup();
    d.process(p, event(1, Fact::ServiceExec), 1, &mut s).unwrap();
    let mut v = state(&d);
    v["detector"]["slots"][0].as_object_mut().unwrap().remove("exec");
    assert!(restore(&v).is_err(), "DR-03: missing persisted Some(exec) accepted as None");
}

#[test]
fn probe_repeated_restore_historical_archive_exhaustion_preserves_repair() {
    let (mut d, p, mut s) = setup();
    for ep in 1..=17 {
        let mut e = event(2, Fact::Context);
        e.epoch = ep;
        e.boot = id(ep as u8 + 1);
        d.process(p, e, ep, &mut s).unwrap();
        let b = d.checkpoint().unwrap();
        d = Detector::restore(&b, cfg()).unwrap();
        if ep <= 16 {
            d.begin_epoch(p, ep + 1, id(ep as u8 + 2), ep).unwrap();
        } else {
            assert_eq!(d.begin_epoch(p, ep + 1, id(ep as u8 + 2), ep), Err(Error::Capacity));
        }
    }
    let snap = d.source_snapshot(p, 17).unwrap();
    assert_eq!(snap.historical_gap_count, 16);
    assert_eq!(snap.counters.abandoned_missing, 16);
    assert_eq!(snap.counters.restarts, 16);
    assert_eq!(snap.epoch, 17);
    let mut e = event(1, Fact::Context);
    e.epoch = 17;
    e.boot = id(18);
    assert!(d.process(p, e, 18, &mut s).unwrap().observation.accepted);
    let snap = d.source_snapshot(p, 18).unwrap();
    assert_eq!(snap.gap_count, 0);
    assert_eq!(snap.historical_gap_count, 16);
    assert!(snap.historical_loss);
}
#[test]
fn probe_correlation_bounds_and_isolation_across_restore() {
    for delta in [119u64, 120, 121] {
        for axis in 0..5 {
            let (mut d, p, mut s) = setup();
            let other = d.enroll(id(20), 1, id(21), 1, id(2), 0).unwrap();
            let mut a = event(1, Fact::ServiceExec);
            a.event_seconds = 100;
            d.process(p, a, 1, &mut s).unwrap();
            let b = d.checkpoint().unwrap();
            d = Detector::restore(&b, cfg()).unwrap();
            let mut e = event(2, Fact::TrustChange);
            e.event_seconds = 100 + delta;
            let mut peer = p;
            if axis == 1 {
                e.target = id(40);
            }
            if axis == 2 {
                e.vantage = id(40);
            }
            if axis == 3 {
                peer = other;
                e.sequence = 1;
            }
            if axis == 4 {
                d.begin_epoch(p, 2, id(9), 2).unwrap();
                e.epoch = 2;
                e.boot = id(9);
                e.sequence = 1;
            }
            let r = d.process(peer, e, 2, &mut s).unwrap();
            assert_eq!(r.finding.unwrap().key.rule == Rule::ServicePersistence, axis == 0 && delta <= 120);
        }
    }
}
#[test]
fn probe_sink_failure_blocks_reservations_and_retains_incomplete_finding() {
    struct Fail;
    impl EvidenceSink for Fail {
        fn retain(&mut self, _: &Evidence) -> EvidenceAdmission {
            EvidenceAdmission::Failed
        }
    }
    let (mut d, p, _) = setup();
    let r = d.process(p, event(1, Fact::AccountChange), 1, &mut Fail).unwrap();
    assert_eq!(r.evidence, EvidenceAdmission::Failed);
    assert!(r.finding.unwrap().incomplete);
    assert_eq!(r.model, Admission::Ineligible);
    assert_eq!(r.page, Admission::Ineligible);
    let b = d.checkpoint().unwrap();
    let d = Detector::restore(&b, cfg()).unwrap();
    assert_eq!(d.counters().evidence_refused, 1);
    assert_eq!(d.counters().findings, 1);
    assert!(d.findings().next().unwrap().incomplete);
}
#[test]
fn probe_counter_saturation_and_same_epoch_drop_floor_survive_restore() {
    let (mut d, p, mut s) = setup();
    let mut e = event(1, Fact::SourceLoss { missed: u64::MAX });
    e.dropped = u64::MAX;
    d.process(p, e, 1, &mut s).unwrap();
    let b = d.checkpoint().unwrap();
    d = Detector::restore(&b, cfg()).unwrap();
    let mut e = event(2, Fact::SourceLoss { missed: 1 });
    e.dropped = 1;
    d.process(p, e, 2, &mut s).unwrap();
    let snap = d.source_snapshot(p, 2).unwrap();
    assert_eq!(snap.counters.source_drops, u64::MAX);
    assert_eq!(snap.counters.source_loss, u64::MAX);
    assert_eq!(snap.counters.accepted, 2);
    assert!(snap.historical_loss);
}
