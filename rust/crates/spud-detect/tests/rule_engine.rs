use serde::Deserialize;
use spud_detect::{HISTORY_CAP, RuleEngine, RuleEvent, TypedRule, baseline_rules};
use std::collections::{BTreeMap, BTreeSet};
#[derive(Deserialize)]
struct Fixture {
    id: u32,
    fields: BTreeMap<String, String>,
}
fn fixtures() -> Vec<Fixture> {
    serde_json::from_str(include_str!("fixtures/rules.json")).unwrap()
}
fn event(fields: &BTreeMap<String, String>) -> RuleEvent<'_> {
    RuleEvent { asset: "asset-a", fields: fields.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect() }
}
fn branch(id: u32) -> Vec<TypedRule> {
    let rules = baseline_rules().unwrap();
    let mut ids = BTreeSet::from([id]);
    loop {
        let old = ids.len();
        for r in &rules {
            if ids.contains(&r.id) {
                ids.extend(&r.parents);
            }
        }
        if ids.len() == old {
            break;
        }
    }
    rules.into_iter().filter(|r| ids.contains(&r.id)).collect()
}
fn required_fields(id: u32, rules: &[TypedRule]) -> BTreeSet<&'static str> {
    let r = rules.iter().find(|r| r.id == id).unwrap();
    let mut inherited = r.parents.first().map(|p| required_fields(*p, rules)).unwrap_or_default();
    for p in r.parents.iter().skip(1) {
        let other = required_fields(*p, rules);
        inherited.retain(|k| other.contains(k));
    }
    inherited.extend(r.predicates.iter().filter_map(|p| match p {
        spud_detect::Predicate::Equal(k, _)
        | spud_detect::Predicate::Pattern(k, _)
        | spud_detect::Predicate::MinBytes(k, _) => Some(*k),
        _ => None,
    }));
    inherited
}
#[test]
fn fixture_positive_negative_missing_per_direct_rule() {
    for f in fixtures() {
        // Noalert category roots do not return a terminal alone. The generic
        // group attachment for 40101 has no numeric-parent closure; topup.rs
        // exercises its real SSH/PAM paths and user-boundary fixtures instead.
        if [1, 2, 4, 7, 40101].contains(&f.id) {
            continue;
        }
        let rules = branch(f.id);
        let mut engine = RuleEngine::new(rules.clone()).unwrap();
        assert_eq!(engine.evaluate(&event(&f.fields), 1).unwrap().unwrap().id, f.id, "positive {}", f.id);
        // Every field removed in turn: the target may only survive removal of non-predicate context.
        for key in f.fields.keys() {
            let mut missing = f.fields.clone();
            missing.remove(key);
            let mandatory = required_fields(f.id, &rules).contains(key.as_str());
            let matched = RuleEngine::new(rules.clone()).unwrap().evaluate(&event(&missing), 1).unwrap();
            if mandatory {
                assert!(matched.is_none_or(|m| m.id != f.id), "missing {} for {}", key, f.id);
            }
        }
        let bad: BTreeMap<_, _> = f.fields.keys().map(|k| (k.clone(), "near-miss".into())).collect();
        assert!(
            RuleEngine::new(rules).unwrap().evaluate(&event(&bad), 1).unwrap().is_none_or(|m| m.id != f.id),
            "negative {}",
            f.id
        );
    }
}
#[test]
fn every_correlation_threshold_time_boundary_and_isolation() {
    let fixtures = fixtures();
    for rule in baseline_rules().unwrap().into_iter().filter(|r| r.frequency.is_some()) {
        let freq = rule.frequency.as_ref().unwrap();
        let mut fields = fixtures.iter().find(|f| f.id == freq.seed).unwrap().fields.clone();
        for k in freq.same.iter().chain(&freq.different) {
            fields.insert((*k).into(), if *k == "url" { "/admin/A".into() } else { "A".into() });
        }
        let mut last = fields.clone();
        if rule.id == 5714 { last.insert("message".into(), "Corrupted check bytes on example Local: crc32 compensation attack".into()); }
        for k in &freq.different {
            last.insert((*k).into(), if *k == "url" { "/admin/B".into() } else { "B".into() });
        }
        for (at, should_fire) in [(freq.seconds, true), (freq.seconds + 1, false)] {
            let mut e = RuleEngine::new(branch(rule.id)).unwrap();
            for n in 1..freq.count {
                assert_ne!(e.evaluate(&event(&fields), 0).unwrap().unwrap().id, rule.id, "{} below {}", rule.id, n);
            }
            let m = e.evaluate(&event(&last), at).unwrap().unwrap();
            assert_eq!(m.id == rule.id, should_fire, "{} timeframe {}", rule.id, at);
        }
        let mut e = RuleEngine::new(branch(rule.id)).unwrap();
        for _ in 1..freq.count {
            e.evaluate(&event(&fields), 0).unwrap();
        }
        let mut other = event(&last);
        other.asset = "asset-b";
        assert_ne!(e.evaluate(&other, 1).unwrap().unwrap().id, rule.id);
        let mut absent = last.clone();
        if freq.same.is_empty() {
            continue;
        }
        absent.remove("srcip");
        assert_ne!(e.evaluate(&event(&absent), 1).unwrap().unwrap().id, rule.id);
    }
}
#[test]
fn phase4_full_corpus_seven_eight_and_nine_ten() {
    for (url, low, high, count) in [("/?q=select+1", 31103, 31152, 8), ("/?q=%3Cscript", 31105, 31154, 10)] {
        let f = BTreeMap::from([
            ("decoder".into(), "web-log".into()),
            ("url".into(), url.into()),
            ("status".into(), "500".into()),
            ("srcip".into(), "raw-ip".into()),
        ]);
        let mut e = RuleEngine::new(baseline_rules().unwrap()).unwrap();
        for _ in 1..count {
            assert_eq!(e.evaluate(&event(&f), 1).unwrap().unwrap().id, low);
        }
        assert_eq!(e.evaluate(&event(&f), 1).unwrap().unwrap().id, high);
        assert_eq!(
            e.evaluate(&event(&f), 1).unwrap().unwrap().id,
            low,
            "selected child not a seed; prior marker stops retrigger"
        );
    }
}
#[test]
fn rule_wide_ignore_and_equality() {
    let f = BTreeMap::from([
        ("decoder".into(), "sshd".into()),
        ("message".into(), "invalid user x".into()),
        ("srcip".into(), "x".into()),
    ]);
    let mut e = RuleEngine::new(branch(5712)).unwrap();
    for _ in 0..8 {
        e.evaluate(&event(&f), 0).unwrap();
    }
    let mut other = event(&f);
    other.asset = "asset-b";
    for _ in 0..7 {
        assert_ne!(e.evaluate(&other, 1).unwrap().unwrap().id, 5712);
    }
    assert_ne!(e.evaluate(&other, 1).unwrap().unwrap().id, 5712, "global cooldown across assets");
    // Fresh asset avoids matched markers from the failed cooldown attempt.
    other.asset = "asset-c";
    for _ in 0..7 {
        e.evaluate(&other, 60).unwrap();
    }
    assert_eq!(e.evaluate(&other, 60).unwrap().unwrap().id, 5712);
}
#[test]
fn bounds_regression_and_zero_no_log_history() {
    let f = BTreeMap::from([("decoder".into(), "json".into()), ("defense_flow_type".into(), "unknown".into())]);
    let mut e = RuleEngine::new(baseline_rules().unwrap()).unwrap();
    e.evaluate(&event(&f), 2).unwrap();
    assert_eq!(e.history_len(), 0);
    assert!(e.evaluate(&event(&f), 1).is_err());
    let mut big = f.clone();
    big.insert("large".into(), "x".repeat(16384));
    assert!(e.evaluate(&event(&big), 3).is_err());
    let f = BTreeMap::from([("decoder".into(), "firewall".into()), ("message".into(), "[UFW BLOCK] PROTO=TCP".into())]);
    for _ in 0..HISTORY_CAP + 1 {
        assert!(!e.evaluate(&event(&f), 3).unwrap().unwrap().log);
    }
    assert_eq!(e.history_len(), 0); // Missing required same fields cannot contribute.
    assert_eq!(e.coverage_gaps, 0);
}
proptest::proptest! {
    #[test]
    fn arbitrary_bounded_text_does_not_panic(text in ".{0,2048}") {
        let fields=BTreeMap::from([("message".into(),text),("decoder".into(),"sshd".into())]);
        let _=RuleEngine::new(baseline_rules().unwrap()).unwrap().evaluate(&event(&fields),0);
    }
}

#[test]
fn oversized_web_event_exact_size_boundary() {
    for n in [7899, 7900, 7901] {
        let f = BTreeMap::from([("decoder".into(), "web-log".into()), ("message".into(), "x".repeat(n))]);
        let m = RuleEngine::new(baseline_rules().unwrap()).unwrap().evaluate(&event(&f), 0).unwrap().unwrap();
        assert_eq!(m.id == 31115, n >= 7900);
    }
}
#[test]
fn same_destination_user_and_raw_address_strings() {
    let mut rules = branch(5712);
    let f = rules.iter_mut().find(|r| r.id == 5712).unwrap().frequency.as_mut().unwrap();
    f.same.push("dstuser");
    let fields = BTreeMap::from([
        ("decoder".into(), "sshd".into()),
        ("message".into(), "invalid user x".into()),
        ("srcip".into(), "2001:db8::1".into()),
        ("dstuser".into(), "a".into()),
    ]);
    for (field, value) in [("dstuser", "A"), ("srcip", "2001:0db8::1")] {
        let mut e = RuleEngine::new(rules.clone()).unwrap();
        for _ in 0..7 {
            e.evaluate(&event(&fields), 0).unwrap();
        }
        let mut other = fields.clone();
        other.insert(field.into(), value.into());
        assert_ne!(e.evaluate(&event(&other), 0).unwrap().unwrap().id, 5712);
    }
}
#[test]
fn census_has_explicit_status_for_every_rule_and_fixture() {
    let c: serde_json::Value = serde_json::from_str(include_str!("../census.json")).unwrap();
    let entries = c["entries"].as_array().unwrap();
    // 237 until `native:PrivilegeDenied` was added with `sg-privilege-denied-v1` (11cd3115).
    assert_eq!(entries.len(), 238);
    assert_eq!(
        entries.iter().filter(|e| e["id"] == "native:PrivilegeDenied" && e["status"] == "implemented").count(),
        1,
        "the 238th"
    );
    let fixture_ids: BTreeSet<_> = fixtures().into_iter().map(|f| f.id).collect();
    for r in baseline_rules().unwrap() {
        assert!(entries.iter().any(
            |e| e["id"].as_str().and_then(|v| v.parse::<u32>().ok()) == Some(r.id) && e["status"] == "implemented"
        ));
        assert!(r.frequency.is_some() || [40111, 40112].contains(&r.id) || fixture_ids.contains(&r.id));
    }
    for id in [100768, 10100] {
        assert!(
            entries
                .iter()
                .any(|e| e["id"].as_str().and_then(|v| v.parse::<u32>().ok()) == Some(id) && e["status"] == "not-yet")
        );
    }
}
