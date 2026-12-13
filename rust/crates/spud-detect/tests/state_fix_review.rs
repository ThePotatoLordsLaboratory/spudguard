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
fn fix_review_source_accepted_covers_disjoint_rule_findings_after_epoch_change() {
    let (mut d, p, mut sink) = setup();
    d.process(p, event(1, Fact::AccountChange), 1, &mut sink).unwrap();
    d.process(p, event(2, Fact::TrustChange), 2, &mut sink).unwrap();
    d.begin_epoch(p, 9, id(9), 3).unwrap();
    let mut v = state(&d);
    v["detector"]["liveness"]["streams"][0]["core"]["counters"]["accepted"] = json!(1);
    assert!(
        restore(&v).is_err(),
        "two disjoint direct-rule findings cannot arise from only one accepted source event, even in historical epochs"
    );
}
#[test]
fn fix_review_evidence_totals_cover_accepted_sources() {
    let (mut d, p, mut sink) = setup();
    d.process(p, event(1, Fact::AccountChange), 1, &mut sink).unwrap();
    let mut v = state(&d);
    v["detector"]["counters"]["evidence_retained"] = json!(0);
    assert!(
        restore(&v).is_err(),
        "accepted source event and finding cannot coexist with zero retained/refused evidence attempts"
    );
}
#[test]
fn fix_review_epoch_nullable_schema_and_nested_unknown_fields_refuse_without_reset() {
    let (mut d, p, mut sink) = setup();
    d.process(p, event(1, Fact::ServiceExec), 1, &mut sink).unwrap();
    let v = state(&d);
    let mut bad = v.clone();
    bad["detector"]["liveness"]["streams"][0]["core"].as_object_mut().unwrap().remove("initial_epoch");
    assert!(restore(&bad).is_err());
    for k in ["exec", "trust", "finding", "case_day"] {
        let mut bad = v.clone();
        bad["detector"]["slots"][0].as_object_mut().unwrap().remove(k);
        assert!(restore(&bad).is_err(), "{k}");
    }
    for schema in ["spudguard.detector.checkpoint.v1", "spudguard.detector.checkpoint.v3"] {
        let mut bad = v.clone();
        bad["schema"] = json!(schema);
        assert!(restore(&bad).is_err());
    }
    for ptr in ["/detector/liveness/streams/0/core", "/detector/sources/0", "/detector/slots/0/key"] {
        let mut bad = v.clone();
        bad.pointer_mut(ptr).unwrap().as_object_mut().unwrap().insert("unused".into(), json!(0));
        assert!(restore(&bad).is_err());
    }
    assert_eq!(d.keys(), 1);
    assert!(restore(&v).is_ok());
}
#[test]
fn fix_review_gap_history_and_counter_single_field_mutations_refuse() {
    let (mut d, p, mut sink) = setup();
    d.process(p, event(6, Fact::Context), 1, &mut sink).unwrap();
    d.process(p, event(3, Fact::Context), 2, &mut sink).unwrap();
    d.begin_epoch(p, 7, id(7), 3).unwrap();
    let mut e = event(5, Fact::Context);
    e.epoch = 7;
    e.boot = id(7);
    d.process(p, e, 4, &mut sink).unwrap();
    let v = state(&d);
    let base = "/detector/liveness/streams/0";
    for (suffix, value) in [
        ("/historical_gaps/1/epoch", json!(0)),
        ("/historical_gaps/1/gap/first", json!(2)),
        ("/historical_gaps/2/epoch", json!(1)),
        ("/gaps/1/first", json!(2)),
        ("/core/counters/abandoned_missing", json!(0)),
        ("/core/historical_loss", json!(false)),
        ("/core/counters/late", json!(99)),
        ("/core/counters/restarts", json!(0)),
        ("/core/counters/gap_exhaustions", json!(1)),
        ("/core/counters/clock_regressions", json!(1)),
    ] {
        let mut bad = v.clone();
        *bad.pointer_mut(&format!("{base}{suffix}")).unwrap() = value;
        assert!(restore(&bad).is_err(), "{suffix}");
    }
    assert!(restore(&v).is_ok());
}
#[test]
fn fix_review_valid_idle_quotas_multiple_days_arbitrary_epochs_and_case_cap() {
    let mut d = Detector::new(cfg()).unwrap();
    let p = d.enroll(id(1), 0, id(10), 17, id(2), 0).unwrap();
    let q = d.enroll(id(1), 1, id(11), 42, id(3), 0).unwrap();
    let mut sink = Sink::default();
    for (peer, epoch, boot, offset) in [(p, 17, id(2), 0), (q, 42, id(3), 3)] {
        for seq in 1..=3 {
            let mut e = event(seq, Fact::AccountChange);
            e.epoch = epoch;
            e.boot = boot;
            e.event_seconds = (seq + offset) * 240;
            let r = d.process(peer, e, seq + offset, &mut sink).unwrap();
            assert_eq!(
                r.finding_admission,
                if seq + offset <= 5 { FindingAdmission::Retained } else { FindingAdmission::CountedOnly }
            );
            d.release_model();
            d = Detector::restore(&d.checkpoint().unwrap(), cfg()).unwrap();
        }
    }
    // No source refresh: historical source hour/page/day fields legitimately stay stale.
    for now in [3600, 86400, 172800] {
        d.source_snapshot(p, now).unwrap();
        d = Detector::restore(&d.checkpoint().unwrap(), cfg()).unwrap();
    }
    d.begin_epoch(p, 100, id(9), 172801).unwrap();
    for seq in 1..=6 {
        let mut e = event(seq, Fact::AccountChange);
        e.epoch = 100;
        e.boot = id(9);
        e.event_seconds = 240 * seq;
        let r = d.process(p, e, 172801 + seq, &mut sink).unwrap();
        assert_eq!(
            r.finding_admission,
            if seq <= 5 { FindingAdmission::Retained } else { FindingAdmission::CountedOnly }
        );
        d.release_model();
        d = Detector::restore(&d.checkpoint().unwrap(), cfg()).unwrap();
    }
    assert_eq!(d.findings().count(), 12);
    assert_eq!(d.counters().model_eligible, 10);
}
#[test]
fn fix_review_historical_eligible_cases_survive_day_boundary_without_requota() {
    let (mut d, p, mut sink) = setup();
    for seq in 1..=5 {
        let mut e = event(seq, Fact::AccountChange);
        e.event_seconds = 240 * seq;
        d.process(p, e, seq, &mut sink).unwrap();
        d.release_model();
    }
    let mut e = event(6, Fact::AccountChange);
    e.event_seconds = 240;
    assert_eq!(d.process(p, e, 86400, &mut sink).unwrap().finding_admission, FindingAdmission::Retained);
    d.release_model();
    d = Detector::restore(&d.checkpoint().unwrap(), cfg()).unwrap();
    for seq in 7..=12 {
        let mut e = event(seq, Fact::AccountChange);
        e.event_seconds = 240 * seq;
        let r = d.process(p, e, 86400 + seq, &mut sink).unwrap();
        assert_eq!(
            r.finding_admission,
            if seq < 12 { FindingAdmission::Retained } else { FindingAdmission::CountedOnly }
        );
        d.release_model();
    }
    assert!(restore(&state(&d)).is_ok());
}
#[test]
fn fix_review_candidate_window_rule_time_and_transition_mutations_refuse() {
    let (mut d, p, mut sink) = setup();
    d.process(p, event(1, Fact::ServiceExec), 1, &mut sink).unwrap();
    let v = state(&d);
    for (pointer, value) in [
        ("/detector/slots/0/key/rule", json!("AccountChange")),
        ("/detector/slots/0/key/window", json!(1)),
        ("/detector/slots/0/exec/0", json!(1000)),
        ("/detector/slots/0/case_eligible", json!(true)),
        ("/detector/slots/0/key/epoch", json!(0)),
    ] {
        let mut bad = v.clone();
        *bad.pointer_mut(pointer).unwrap() = value;
        assert!(restore(&bad).is_err(), "{pointer}");
    }
    d.begin_epoch(p, 9, id(9), 2).unwrap();
    let mut bad = state(&d);
    bad["detector"]["slots"][0]["key"]["epoch"] = json!(5);
    assert!(restore(&bad).is_err());
}
#[test]
fn fix_review_saturation_ancient_history_and_failed_evidence_preserve_counters() {
    let (mut d, p, mut sink) = setup();
    let mut e = event(1, Fact::SourceLoss { missed: u64::MAX });
    e.sequence = u64::MAX;
    e.dropped = u64::MAX;
    d.process(p, e, 1, &mut sink).unwrap();
    d = Detector::restore(&d.checkpoint().unwrap(), cfg()).unwrap();
    d.begin_epoch(p, u64::MAX, id(9), 2).unwrap();
    d = Detector::restore(&d.checkpoint().unwrap(), cfg()).unwrap();
    let mut e = event(1, Fact::SourceLoss { missed: 1 });
    e.epoch = u64::MAX;
    e.boot = id(9);
    e.dropped = 1;
    struct Fail;
    impl EvidenceSink for Fail {
        fn retain(&mut self, _: &Evidence) -> EvidenceAdmission {
            EvidenceAdmission::Failed
        }
    }
    let r = d.process(p, e, 3, &mut Fail).unwrap();
    assert!(r.finding.unwrap().incomplete);
    assert_ne!(r.model, Admission::Eligible);
    assert_ne!(r.page, Admission::Eligible);
    d = Detector::restore(&d.checkpoint().unwrap(), cfg()).unwrap();
    let s = d.source_snapshot(p, i64::MAX as u64).unwrap();
    assert_eq!(s.counters.source_loss, u64::MAX);
    assert_eq!(s.counters.source_drops, u64::MAX);
    assert_eq!(s.counters.accepted, 2);
    assert_eq!(d.counters().evidence_refused, 1);
    assert_eq!(s.historical_gap_count, 1);
    assert!(restore(&state(&d)).is_ok());
}
#[test]
fn fix_review_quota_and_finding_counter_mutations_refuse() {
    let (mut d, p, mut sink) = setup();
    d.process(p, event(1, Fact::AccountChange), 1, &mut sink).unwrap();
    let v = state(&d);
    for (ptr, val) in [
        ("/detector/hour_models", json!(0)),
        ("/detector/day_models", json!(0)),
        ("/detector/counters/model_eligible", json!(0)),
        ("/detector/counters/page_eligible", json!(0)),
        ("/detector/counters/findings", json!(0)),
        ("/detector/sources/0/hour", json!(1)),
        ("/detector/sources/0/rollups/1", json!(0)),
    ] {
        let mut bad = v.clone();
        *bad.pointer_mut(ptr).unwrap() = val;
        assert!(restore(&bad).is_err(), "{ptr}");
    }
}

#[test]
fn correlated_persistence_may_share_trust_inputs_without_double_counting_accepted_events() {
    let (mut d, p, mut sink) = setup();
    for (seq, fact) in [(1, Fact::ServiceExec), (2, Fact::TrustChange), (3, Fact::TrustChange)] {
        d.process(p, event(seq, fact), seq, &mut sink).unwrap();
        d.release_model();
    }
    assert_eq!(d.counters().evidence_retained, 3);
    assert_eq!(d.counters().findings, 4);
    assert!(restore(&state(&d)).is_ok());
}

#[test]
fn evidence_attempt_lower_bound_aggregates_multiple_enrolled_streams_and_retains_refusals() {
    let (mut d, p, mut sink) = setup();
    let q = d.enroll(id(1), 1, id(11), 1, id(3), 0).unwrap();
    d.process(p, event(1, Fact::AccountChange), 1, &mut sink).unwrap();
    d.release_model();
    struct Refuse;
    impl EvidenceSink for Refuse {
        fn retain(&mut self, _: &Evidence) -> EvidenceAdmission {
            EvidenceAdmission::RefusedCapacity
        }
    }
    let mut e = event(1, Fact::TrustChange);
    e.boot = id(3);
    d.process(q, e, 2, &mut Refuse).unwrap();
    assert_eq!(d.counters().evidence_retained, 1);
    assert_eq!(d.counters().evidence_refused, 1);
    let good = state(&d);
    assert!(restore(&good).is_ok());
    let mut bad = good.clone();
    bad["detector"]["counters"]["evidence_refused"] = json!(0);
    assert!(restore(&bad).is_err());
    assert_eq!(state(&d), good);
}
