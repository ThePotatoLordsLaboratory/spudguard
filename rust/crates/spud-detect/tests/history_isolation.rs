use spud_detect::{HISTORY_BYTES, HISTORY_TOTAL_CAP, RuleEngine, RuleEvent, baseline_rules};
use std::collections::BTreeMap;
fn run(e: &mut RuleEngine, fields: &[(&str, &str)], now: u64) -> Option<u32> {
    e.evaluate(&RuleEvent { asset: "example", fields: fields.iter().copied().collect() }, now).unwrap().map(|m| m.id)
}
fn noise(e: &mut RuleEngine, source: &str) {
    for _ in 0..1000 {
        assert_eq!(
            run(e, &[("decoder", "pam"), ("message", "session closed for user example"), ("srcip", source)], 0),
            Some(5502)
        );
    }
}
#[test]
fn benign_flood_before_and_between_exact_thresholds() {
    for source in ["192.0.2.1", "198.51.100.2"] {
        for (low, high, count, fields) in [
            (
                31103,
                31152,
                8,
                vec![("decoder", "web-log"), ("url", "/?q=select+1"), ("status", "500"), ("srcip", "192.0.2.1")],
            ),
            (5718, 5719, 8, vec![("decoder", "sshd"), ("message", "not allowed because"), ("srcip", "192.0.2.1")]),
        ] {
            let mut e = RuleEngine::new(baseline_rules().unwrap()).unwrap();
            noise(&mut e, source);
            for _ in 1..count {
                assert_eq!(run(&mut e, &fields, 0), Some(low));
                noise(&mut e, source);
            }
            assert_eq!(run(&mut e, &fields, 0), Some(high));
            assert!(e.history_evictions.is_empty());
        }
        let mut e = RuleEngine::new(baseline_rules().unwrap()).unwrap();
        let fail = [("decoder", "pam"), ("message", "check pass; user unknown"), ("srcip", "192.0.2.1")];
        noise(&mut e, source);
        for _ in 0..11 {
            assert_eq!(run(&mut e, &fail, 0), Some(5504));
            noise(&mut e, source);
        }
        assert_eq!(run(&mut e, &fail, 0), Some(40111));
        noise(&mut e, source);
        assert_eq!(
            run(&mut e, &[("decoder", "sshd"), ("message", "Accepted"), ("srcip", "192.0.2.1")], 0),
            Some(40112)
        );
        assert!(e.history_evictions.is_empty());
    }
}
#[test]
fn spoofed_keys_cannot_evict_existing_source_and_loss_is_visible() {
    let mut e = RuleEngine::new(baseline_rules().unwrap()).unwrap();
    fn fields(source: &str) -> [(&str, &str); 4] {
        [("decoder", "web-log"), ("url", "/?q=select+1"), ("status", "500"), ("srcip", source)]
    }
    // A new key is admitted at the per-machine bound and the machine's least useful key gives
    // way. A source that has made progress
    // (two records here) is kept; the flood's single-record keys give way to each other.
    for _ in 0..2 {
        assert_eq!(run(&mut e, &fields("192.0.2.1"), 0), Some(31103));
    }
    for n in 0..10_000 {
        run(&mut e, &fields(&format!("198.51.100.{n}")), 0);
    }
    assert_eq!(e.history_len(), 33);
    assert_eq!(e.history_evictions.get(&31152), Some(&9969));
    assert_eq!(e.coverage_gaps, 9969);
    assert_eq!(e.key_losses[&31152].given_up, 9969);
    assert!(e.history_len() <= HISTORY_TOTAL_CAP && e.history_bytes() <= HISTORY_BYTES);
    for _ in 2..7 {
        assert_eq!(run(&mut e, &fields("192.0.2.1"), 0), Some(31103));
    }
    assert_eq!(run(&mut e, &fields("192.0.2.1"), 120), Some(31152));
    run(&mut e, &[("decoder", "json")], 121);
    assert_eq!(e.history_len(), 0);
    assert_eq!(e.history_bytes(), 0);
}
#[test]
fn same_key_pressure_only_counts_affected_rule() {
    let mut rules = baseline_rules().unwrap();
    rules.iter_mut().find(|r| r.id == 31152).unwrap().frequency.as_mut().unwrap().count = 9999;
    let mut e = RuleEngine::new(rules).unwrap();
    for _ in 0..1000 {
        run(&mut e, &[("decoder", "web-log"), ("url", "/?q=select+1"), ("status", "500"), ("srcip", "192.0.2.1")], 0);
    }
    assert!(e.history_len() <= 192);
    assert!(e.history_bytes() <= 32 * 1024);
    assert!(e.history_evictions[&31152] > 0);
    assert_eq!(e.history_evictions.len(), 1);
}
#[test]
fn added_direct_rules_missing_negative_and_byte_boundaries() {
    let fixtures: Vec<serde_json::Value> = serde_json::from_str(include_str!("fixtures/r2.json")).unwrap();
    for f in fixtures {
        let id = f["id"].as_u64().unwrap() as u32;
        let all = baseline_rules().unwrap();
        let mut ids = std::collections::BTreeSet::from([id]);
        loop {
            let n = ids.len();
            for r in &all {
                if ids.contains(&r.id) {
                    ids.extend(&r.parents);
                }
            }
            if ids.len() == n {
                break;
            }
        }
        let rules: Vec<_> = all.into_iter().filter(|r| ids.contains(&r.id)).collect();
        let fields: BTreeMap<&str, &str> =
            f["fields"].as_object().unwrap().iter().map(|(k, v)| (k.as_str(), v.as_str().unwrap())).collect();
        for key in f["patterns"].as_object().unwrap().keys() {
            for value in [None, Some(""), Some("example-near-miss")] {
                if value == Some("example-near-miss") && f["patterns"][key] == "(?s:.)" {
                    continue;
                }
                let mut altered = fields.clone();
                altered.remove(key.as_str());
                if let Some(v) = value {
                    altered.insert(key, v);
                }
                assert_ne!(
                    RuleEngine::new(rules.clone())
                        .unwrap()
                        .evaluate(&RuleEvent { asset: "example", fields: altered }, 0)
                        .unwrap()
                        .map(|m| m.id),
                    Some(id),
                    "{id} {key} {value:?}"
                );
            }
        }
    }
}

#[test]
fn authored_boundary_examples() {
    for (fields, expected) in [
        (vec![("decoder", "auditd"), ("audit.type", "xAnOm_ExEcY")], 80712),
        (vec![("decoder", "auditd"), ("audit.key", "audit-wazuh-w"), ("audit.file.name", "x")], 80781),
        (vec![("decoder", "auditd"), ("audit.key", "audit-wazuh-wX")], 80700),
        (vec![("decoder", "auditd"), ("audit.key", "defense_exec")], 80700),
        (vec![("decoder", "web-log"), ("url", "/example.JPG"), ("status", "404")], 31102),
        (vec![("decoder", "web-log"), ("url", "/example.jpg?q=x"), ("status", "404")], 31101),
        (vec![("decoder", "web-log"), ("url", "/exampleXjpg"), ("status", "404")], 31101),
        (vec![("decoder", "web-log"), ("url", "/?q=%2Csleep")], 31170),
        (vec![("decoder", "web-log"), ("url", "/?q=,sleep")], 31100),
        (
            vec![
                ("decoder", "pam"),
                ("program_name", "cRoN"),
                ("message", "pam_unix(cron:session): session opened for user example"),
            ],
            5521,
        ),
        (
            vec![
                ("decoder", "pam"),
                ("program_name", "CRONX"),
                ("message", "pam_unix(cron:session): session opened for user example"),
            ],
            5501,
        ),
    ] {
        assert_eq!(run(&mut RuleEngine::new(baseline_rules().unwrap()).unwrap(), &fields, 0), Some(expected));
    }
    let mut e = RuleEngine::new(baseline_rules().unwrap()).unwrap();
    let su = [
        ("decoder", "su"),
        ("message", "session opened for user example"),
        ("srcuser", "example"),
        ("location", "example"),
        ("fts.eligible", "true"),
    ];
    assert_eq!(run(&mut e, &su, 0), Some(5305));
    assert_eq!(run(&mut e, &su, 0), Some(5304));
}

#[test]
fn global_byte_ceiling_gives_way_only_from_the_machine_holding_the_most() {
    use spud_detect::{Frequency, Predicate, TypedRule};
    let seed = TypedRule {
        id: 1,
        revision: 1,
        level: 1,
        parents: vec![],
        predicates: vec![Predicate::Equal("decoder", "example")],
        frequency: None,
        ignore_seconds: 0,
        no_log: false,
        no_alert: false,
    };
    let mut rules = vec![seed];
    for id in 2..102 {
        rules.push(TypedRule {
            id,
            revision: 1,
            level: 2,
            parents: vec![1],
            predicates: vec![],
            frequency: Some(Frequency { seed: 1, count: 9999, seconds: 120, same: vec!["srcip"], different: vec![] }),
            ignore_seconds: 0,
            no_log: false,
            no_alert: false,
        });
    }
    let mut e = RuleEngine::new(rules).unwrap();
    // A quiet machine's one tuple (one record for each of the 100 rules).
    let quiet = RuleEvent { asset: "quiet", fields: [("decoder", "example"), ("srcip", "192.0.2.200")].into() };
    e.evaluate(&quiet, 0).unwrap();
    assert_eq!(e.history_len(), 100);
    for n in 0..32 {
        let source = format!("192.0.2.{n}");
        run(&mut e, &[("decoder", "example"), ("srcip", &source)], 0);
        assert!(e.history_bytes() <= HISTORY_BYTES && e.history_len() <= HISTORY_TOTAL_CAP);
    }
    assert!(e.coverage_gaps > 0);
    assert_eq!(e.coverage_gaps, e.history_evictions.values().sum::<u64>());
    // The byte ceiling does not refuse: the machine holding the most bytes
    // ("example") gives up its own least useful keys, and the quiet machine keeps all of its.
    let quiet_kept = |e: &RuleEngine| e.snapshot().history.iter().filter(|h| h.asset == "quiet").count();
    assert_eq!(quiet_kept(&e), 100);
    run(&mut e, &[("decoder", "example"), ("srcip", "198.51.100.1")], 0);
    assert!(e.history_bytes() <= HISTORY_BYTES && e.history_len() <= HISTORY_TOTAL_CAP);
    let is_new = |h: &&spud_detect::HistoryRecord| h.fields.get("srcip").map(String::as_str) == Some("198.51.100.1");
    let newest = e.snapshot().history.iter().filter(is_new).count();
    assert_eq!(newest, 100, "the new tuple is kept for every rule");
    assert_eq!(quiet_kept(&e), 100);
    assert_eq!(e.coverage_gaps, e.history_evictions.values().sum::<u64>());
}
