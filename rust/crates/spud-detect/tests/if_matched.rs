//! The if-matched predicate: a rule that fires only after an earlier rule matched for the
//! same asset within a time.
use spud_detect::*;
use std::collections::BTreeMap;

fn rule(id: u32, level: u8, parents: Vec<u32>, predicates: Vec<Predicate>) -> TypedRule {
    TypedRule {
        id,
        revision: 1,
        level,
        parents,
        predicates,
        frequency: None,
        ignore_seconds: 0,
        no_log: false,
        no_alert: false,
    }
}
fn after(seconds: u64, same: Vec<&'static str>) -> Predicate {
    Predicate::IfMatched { rule: 10, seconds, same }
}
/// 10: an "a" record; 20: a "b" record; 30: a "b" record within 60 s after an "a" from the
/// same source on the same asset.
fn rules() -> Vec<TypedRule> {
    vec![
        rule(10, 3, vec![], vec![Predicate::Equal("decoder", "a")]),
        rule(20, 5, vec![], vec![Predicate::Equal("decoder", "b")]),
        rule(30, 9, vec![20], vec![after(60, vec!["srcip"])]),
    ]
}
fn engine() -> RuleEngine {
    RuleEngine::new(rules()).unwrap()
}
fn fields<'a>(decoder: &'a str, src: Option<&'a str>) -> BTreeMap<&'a str, &'a str> {
    let mut f = BTreeMap::from([("decoder", decoder)]);
    if let Some(src) = src {
        f.insert("srcip", src);
    }
    f
}
fn run(e: &mut RuleEngine, asset: &str, decoder: &str, src: Option<&str>, now: u64) -> Option<u32> {
    e.evaluate(&RuleEvent { asset, fields: fields(decoder, src) }, now).unwrap().map(|m| m.id)
}
const SRC: Option<&str> = Some("192.0.2.10");

#[test]
fn fires_only_after_the_earlier_rule_within_the_window() {
    let mut e = engine();
    assert_eq!(run(&mut e, "host1", "b", SRC, 100), Some(20), "no earlier match");
    assert_eq!(run(&mut e, "host1", "a", SRC, 100), Some(10));
    assert_eq!(run(&mut e, "host1", "b", SRC, 100), Some(30), "same second counts");
    assert_eq!(run(&mut e, "host1", "b", SRC, 160), Some(30), "inclusive at the window");
    assert_eq!(run(&mut e, "host1", "b", SRC, 161), Some(20), "outside the window");
}

#[test]
fn is_per_asset_and_same_field_and_does_not_consume() {
    let mut e = engine();
    run(&mut e, "host1", "a", SRC, 100);
    assert_eq!(run(&mut e, "host2", "b", SRC, 101), Some(20), "another asset");
    assert_eq!(run(&mut e, "host1", "b", Some("192.0.2.11"), 102), Some(20), "another source");
    assert_eq!(run(&mut e, "host1", "b", None, 103), Some(20), "the same field must be present");
    assert_eq!(run(&mut e, "host1", "b", SRC, 104), Some(30));
    assert_eq!(run(&mut e, "host1", "b", SRC, 105), Some(30), "the earlier match is not consumed");
    // An earlier match missing the same field is not retained for this clause.
    let mut e = engine();
    run(&mut e, "host1", "a", None, 100);
    assert_eq!(run(&mut e, "host1", "b", None, 101), Some(20));
    assert_eq!(e.history_len(), 0);
}

#[test]
fn an_earlier_level_zero_match_is_not_a_seed() {
    let mut rules = rules();
    rules[0].level = 0;
    let mut e = RuleEngine::new(rules).unwrap();
    run(&mut e, "host1", "a", SRC, 100);
    assert_eq!(run(&mut e, "host1", "b", SRC, 101), Some(20));
}

#[test]
fn bounds_are_enforced_when_rules_are_built() {
    let base = rules();
    let with = |p: Predicate| {
        let mut r = base.clone();
        r[2].predicates = vec![p];
        RuleEngine::new(r).map(|_| ())
    };
    assert!(with(after(1, vec![])).is_ok());
    assert!(with(after(IF_MATCHED_MAX_SECONDS, vec![])).is_ok());
    assert_eq!(with(after(0, vec![])), Err(Error::InvalidLimits));
    assert_eq!(with(after(IF_MATCHED_MAX_SECONDS + 1, vec![])), Err(Error::InvalidLimits));
    assert_eq!(with(after(60, vec!["k"; 17])), Err(Error::InvalidLimits));
    assert_eq!(with(Predicate::IfMatched { rule: 99, seconds: 60, same: vec![] }), Err(Error::InvalidLimits));
    // The earlier rule must be authored first (no forward or self reference).
    assert_eq!(with(Predicate::IfMatched { rule: 30, seconds: 60, same: vec![] }), Err(Error::InvalidLimits));
    let mut two = base.clone();
    two[2].predicates = vec![after(60, vec![]), after(30, vec![])];
    assert_eq!(RuleEngine::new(two).map(|_| ()), Err(Error::InvalidLimits));
    let mut freq = base.clone();
    freq[2].frequency = Some(Frequency { seed: 20, count: 2, seconds: 60, same: vec![], different: vec![] });
    assert_eq!(RuleEngine::new(freq).map(|_| ()), Err(Error::InvalidLimits));
    let mut group = base;
    group[2].predicates.push(Predicate::GroupFrequency { group: "g", count: 2, seconds: 60, same: vec![] });
    assert_eq!(RuleEngine::new(group).map(|_| ()), Err(Error::InvalidLimits));
}

#[test]
fn many_sources_stay_within_history_bounds() {
    let mut e = engine();
    for n in 0..10_000u64 {
        let src = format!("198.51.{}.{}", n / 250, n % 250);
        run(&mut e, "host1", "a", Some(&src), 100 + n / 100);
        assert!(e.history_len() <= HISTORY_KEYS_PER_RULE);
    }
    assert!(e.history_evictions.get(&30).copied().unwrap_or(0) > 0, "refused keys are visible losses");
    assert!(e.coverage_gaps > 0);
}

#[test]
fn survives_a_snapshot_round_trip() {
    let mut e = engine();
    run(&mut e, "host1", "a", SRC, 100);
    let snapshot = e.snapshot();
    let mut again = engine();
    assert_eq!(again.restore(&snapshot, 120).unwrap().history_restored, 1);
    assert_eq!(run(&mut again, "host1", "b", SRC, 130), Some(30));
}

#[test]
fn on_event_time_reordered_and_late_events_behave() {
    let mut e = engine().with_event_time(10).unwrap();
    let b = fields("b", SRC);
    let a = fields("a", SRC);
    // "b" at 105 arrives before "a" at 100: inside the window, evaluated in time order.
    let mut out = e.submit(1, &RuleEvent { asset: "host1", fields: b.clone() }, 105, 1_000).unwrap();
    out.extend(e.submit(2, &RuleEvent { asset: "host1", fields: a.clone() }, 100, 1_000).unwrap());
    out.extend(e.release_all().unwrap());
    let id = |t: u64| out.iter().find(|r| r.token == t).and_then(|r| r.matched).map(|m| m.id);
    assert_eq!((id(2), id(1)), (Some(10), Some(30)));
    // A late "a" is never a seed.
    let mut e = engine().with_event_time(10).unwrap();
    e.submit(1, &RuleEvent { asset: "host1", fields: fields("c", SRC) }, 500, 1_000).unwrap();
    let late = e.submit(2, &RuleEvent { asset: "host1", fields: a }, 100, 1_000).unwrap();
    assert!(late.iter().any(|r| r.token == 2 && r.late && r.matched.map(|m| m.id) == Some(10)));
    let mut out = e.submit(3, &RuleEvent { asset: "host1", fields: b.clone() }, 500, 1_000).unwrap();
    out.extend(e.release_all().unwrap());
    assert_eq!(out.iter().find(|r| r.token == 3).and_then(|r| r.matched).map(|m| m.id), Some(20));
    // And a late "b" never relies on an earlier match.
    let mut e = engine().with_event_time(10).unwrap();
    e.submit(1, &RuleEvent { asset: "host1", fields: fields("a", SRC) }, 500, 1_000).unwrap();
    e.release_all().unwrap();
    let late = e.submit(2, &RuleEvent { asset: "host1", fields: b }, 499, 1_000).unwrap();
    assert!(late.iter().any(|r| r.token == 2 && r.late && r.matched.map(|m| m.id) == Some(20)));
}
