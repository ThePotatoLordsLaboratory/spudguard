#![forbid(unsafe_code)]
use spud_detect::*;
fn id(n: u8) -> Id {
    Id([n; 16])
}
struct Sink;
impl EvidenceSink for Sink {
    fn retain(&mut self, _: &Evidence) -> EvidenceAdmission {
        EvidenceAdmission::Retained
    }
}
fn event(n: u64) -> Event {
    Event {
        epoch: 1,
        boot: id(2),
        sequence: n,
        event_id: id(n as u8),
        event_seconds: 100 + n,
        cursor: n,
        dropped: 0,
        delivery: Delivery::Live,
        target: id(3),
        vantage: id(4),
        severity: Level::Critical,
        native_context_verified: true,
        fact: Fact::AccountChange,
    }
}
fn config() -> Config {
    Config {
        rules_enabled: true,
        model_per_hour: 2,
        model_per_day: 2,
        model_per_source_hour: 2,
        qualified_model: [true; RULE_COUNT],
        qualified_page: [true; RULE_COUNT],
        pages_per_rule_source_15min: 1,
        ..Config::default()
    }
}
#[test]
fn repeated_checkpoint_restore_never_regains_consumed_model_page_or_rollup_quota() {
    let cfg = config();
    let mut d = Detector::new(cfg).unwrap();
    let p = d.enroll(id(1), 1, id(10), 1, id(2), 0).unwrap();
    assert_eq!(d.process(p, event(1), 1, &mut Sink).unwrap().model, Admission::Eligible);
    d.release_model();
    for i in 2..=7 {
        let b = d.checkpoint().unwrap();
        d = Detector::restore(&b, cfg).unwrap();
        d.invalidate_clock();
        assert_eq!(d.source_snapshot(p, i - 1).unwrap().health, Health::Unknown);
        let r = d.process(p, event(i), i, &mut Sink).unwrap();
        assert_eq!(r.model, Admission::Saturated);
        assert_eq!(r.page, Admission::Saturated);
        assert_eq!(d.counters().model_eligible, 1);
        assert_eq!(d.counters().page_eligible, 1);
    }
}
#[test]
fn in_flight_reservation_and_historical_gaps_survive_checkpoint() {
    let cfg = config();
    let mut d = Detector::new(cfg).unwrap();
    let p = d.enroll(id(1), 1, id(10), 1, id(2), 0).unwrap();
    d.process(p, event(3), 1, &mut Sink).unwrap();
    let bytes = d.checkpoint().unwrap();
    let mut restored = Detector::restore(&bytes, cfg).unwrap();
    assert_eq!(restored.process(p, event(1), 2, &mut Sink).unwrap().model, Admission::Saturated);
    assert!(restored.source_snapshot(p, 2).unwrap().historical_loss);
    assert_eq!(restored.source_snapshot(p, 2).unwrap().gaps[0], Gap { first: 2, last: 2 });
    assert_eq!(restored.counters().model_eligible, 1);
}
#[test]
fn checkpoint_policy_build_schema_bytes_and_unknown_fields_are_strict() {
    let cfg = config();
    let d = Detector::new(cfg).unwrap();
    let b = d.checkpoint().unwrap();
    assert!(Detector::restore(&b, Config::default()).is_err());
    assert!(Detector::restore(&vec![b' '; MAX_SNAPSHOT_BYTES + 1], cfg).is_err());
    for key in ["schema", "build", "policy", "unexpected"] {
        let mut v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        v[key] = "wrong".into();
        assert!(Detector::restore(&serde_json::to_vec(&v).unwrap(), cfg).is_err());
    }
    assert!(Detector::restore(b"{\"schema\":1,\"schema\":2}", cfg).is_err());
    assert!(Detector::restore(&b[..b.len() / 2], cfg).is_err());
}
#[test]
fn source_and_slot_caps_are_validated_before_restoration() {
    let cfg = config();
    let d = Detector::new(cfg).unwrap();
    let b = d.checkpoint().unwrap();
    for field in ["sources", "slots"] {
        let mut v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        v["detector"][field] = serde_json::json!(vec![0; 4097]);
        assert!(Detector::restore(&serde_json::to_vec(&v).unwrap(), cfg).is_err());
    }
}
