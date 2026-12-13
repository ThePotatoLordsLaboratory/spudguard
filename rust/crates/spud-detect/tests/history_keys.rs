//! Rule history keys are bounded per machine first: one machine, or an
//! attacker on it who picks many source addresses, uses up only its own share, and a rule
//! keeps counting for every other machine. Every value is a synthetic example.
use spud_detect::{RuleEngine, RuleEvent, baseline_rules};

fn engine() -> RuleEngine {
    RuleEngine::new(baseline_rules().unwrap()).unwrap()
}
fn run(e: &mut RuleEngine, asset: &str, fields: &[(&str, &str)], now: u64) -> Option<u32> {
    e.evaluate(&RuleEvent { asset, fields: fields.iter().copied().collect() }, now).unwrap().map(|m| m.id)
}
fn ssh(src: &str) -> [(&str, &str); 3] {
    [("decoder", "sshd"), ("message", "Invalid user example"), ("srcip", src)]
}
fn web(src: &str) -> [(&str, &str); 4] {
    [("decoder", "web-log"), ("url", "/?q=select+1"), ("status", "500"), ("srcip", src)]
}

/// Rule 100765 counts different sensitive paths. Long ones, which whoever asks for them chooses,
/// must not fill the key's bytes and so push out the earlier ones it needs.
#[test]
fn long_paths_do_not_keep_a_rule_from_its_threshold() {
    let ask = |e: &mut RuleEngine, path: &str, now| {
        let url = format!("{path}?{}", "a".repeat(7_000));
        run(e, "host-a", &[("decoder", "web-log"), ("url", &url), ("status", "404"), ("srcip", "192.0.2.7")], now)
    };
    let mut e = engine();
    for (i, path) in ["/admin", "/admin/a", "/admin/b", "/admin/c"].into_iter().enumerate() {
        assert_eq!(ask(&mut e, path, 100 + i as u64), Some(100764));
    }
    assert_eq!(ask(&mut e, "/metrics", 104), Some(100765));
    assert_eq!(e.coverage_gaps, 0);
    // The same path again is still the same path.
    let mut e = engine();
    for now in 100..120 {
        assert_eq!(ask(&mut e, "/admin", now), Some(100764));
    }
}

fn rule(
    id: u32,
    parents: Vec<u32>,
    predicates: Vec<spud_detect::Predicate>,
    frequency: Option<spud_detect::Frequency>,
) -> spud_detect::TypedRule {
    spud_detect::TypedRule {
        id,
        revision: 1,
        level: 5,
        parents,
        predicates,
        frequency,
        ignore_seconds: 0,
        no_log: false,
        no_alert: false,
    }
}

/// Two values are different however one was made from the other: not even the digest a long one is
/// kept as is taken for it.
#[test]
fn a_value_that_spells_the_digest_of_another_is_still_different() {
    use spud_detect::{Frequency, Predicate};
    let long = format!("/{}", "a".repeat(300));
    let twin = format!("sha256:{}", spud_proto::digest::sha256_hex(long.as_bytes()));
    let frequency = Frequency { seed: 1, count: 3, seconds: 600, same: vec!["srcip"], different: vec!["url"] };
    let ask = |urls: [&str; 3]| {
        let first = vec![Predicate::Equal("decoder", "example")];
        let mut e = RuleEngine::new(vec![rule(1, vec![], first, None), rule(2, vec![1], vec![], Some(frequency.clone()))]).unwrap();
        urls.map(|url| run(&mut e, "host-a", &[("decoder", "example"), ("srcip", "192.0.2.7"), ("url", url)], 100))
    };
    assert_eq!(ask([&long, "/b", &twin]), [Some(1), Some(1), Some(2)]);
    assert_eq!(ask([&twin, "/b", &long]), [Some(1), Some(1), Some(2)]);
    // The same value again is still the same one.
    assert_eq!(ask([&twin, "/b", &twin]), [Some(1); 3]);
}

/// A rule that wants one field both the same and different is refused, from whichever clause.
#[test]
fn a_field_cannot_be_both_the_same_and_different() {
    use spud_detect::{Error, Frequency, Predicate};
    let build = |same, grouped, different| {
        let group = Predicate::GroupFrequency { group: "g", count: 2, seconds: 60, same: grouped };
        let frequency = Frequency { seed: 1, count: 2, seconds: 60, same, different };
        RuleEngine::new(vec![rule(1, vec![], vec![Predicate::Group("g")], None), rule(2, vec![1], vec![group], Some(frequency))])
            .map(|_| ())
    };
    assert_eq!(build(vec!["srcip", "url"], vec![], vec!["url"]), Err(Error::InvalidLimits));
    assert_eq!(build(vec!["srcip"], vec!["url"], vec!["url"]), Err(Error::InvalidLimits));
    assert_eq!(build(vec!["srcip"], vec!["srcip"], vec!["url"]), Ok(()));
}

/// 33 machines each hold one key of rule 5712; the 33rd still reaches the threshold.
#[test]
fn the_33rd_machine_reaches_its_threshold() {
    let mut e = engine();
    for n in 0..32 {
        assert_eq!(run(&mut e, &format!("host-{n}"), &ssh("192.0.2.7"), 100), Some(5710));
    }
    for _ in 0..7 {
        assert_eq!(run(&mut e, "host-32", &ssh("192.0.2.7"), 101), Some(5710));
    }
    assert_eq!(run(&mut e, "host-32", &ssh("192.0.2.7"), 102), Some(5712));
    assert_eq!(e.coverage_gaps, 0, "33 keys of one rule are within the bounds");
}

/// One machine sending many different source addresses cannot stop a burst on another.
#[test]
fn a_noisy_machine_cannot_hide_another_machines_burst() {
    let mut e = engine();
    for _ in 0..3 {
        assert_eq!(run(&mut e, "host-b", &web("192.0.2.9"), 100), Some(31103));
    }
    for n in 0..10_000 {
        run(&mut e, "host-a", &web(&format!("2001:db8::{n:x}")), 100);
    }
    for _ in 0..4 {
        assert_eq!(run(&mut e, "host-b", &web("192.0.2.9"), 101), Some(31103));
    }
    assert_eq!(run(&mut e, "host-b", &web("192.0.2.9"), 102), Some(31152));
    // And a burst that starts after the flood, from a source host-b has not used yet.
    for _ in 0..7 {
        assert_eq!(run(&mut e, "host-b", &web("192.0.2.10"), 103), Some(31103));
    }
    assert_eq!(run(&mut e, "host-b", &web("192.0.2.10"), 104), Some(31152));
}

/// A key that has made progress toward its threshold is not the one a flood of new keys on
/// the same machine pushes out; the flood's own keys give way to each other instead.
#[test]
fn a_flood_on_one_machine_gives_up_its_least_useful_keys_first() {
    let mut e = engine();
    for _ in 0..2 {
        assert_eq!(run(&mut e, "host-a", &web("192.0.2.1"), 100), Some(31103));
    }
    for n in 0..10_000 {
        run(&mut e, "host-a", &web(&format!("2001:db8::{n:x}")), 100);
    }
    // 2 records of the key with progress plus 31 single-record keys.
    assert_eq!(e.history_len(), 33);
    let loss = e.key_losses[&31152];
    assert_eq!((loss.given_up, loss.refused), (10_000 - 31, 0));
    assert_eq!(e.history_evictions[&31152], 10_000 - 31, "one record per key given up");
    assert_eq!(e.coverage_gaps, e.history_evictions.values().sum::<u64>());
    assert_eq!(loss.until, 100 + 120, "the latest loss plus the rule's window");
    assert_eq!(e.rules_losing_keys(220), vec![31152], "the rule is visibly not seeing everything");
    assert!(e.rules_losing_keys(221).is_empty(), "and no longer once its window has passed");
    for _ in 0..5 {
        assert_eq!(run(&mut e, "host-a", &web("192.0.2.1"), 101), Some(31103));
    }
    assert_eq!(run(&mut e, "host-a", &web("192.0.2.1"), 102), Some(31152));
}

/// The bound over all machines: the machine holding the most keys of the rule gives one up,
/// never the machine the new key is for while another holds more.
#[test]
fn over_all_machines_the_machine_with_the_most_keys_gives_way() {
    use spud_detect::{Frequency, HISTORY_KEYS_PER_RULE, HISTORY_KEYS_PER_RULE_ALL_ASSETS, Predicate, TypedRule};
    let rule = |id, level, parents: Vec<u32>, predicates, frequency| TypedRule {
        id,
        revision: 1,
        level,
        parents,
        predicates,
        frequency,
        ignore_seconds: 0,
        no_log: false,
        no_alert: false,
    };
    let mut e = RuleEngine::new(vec![
        rule(1, 1, vec![], vec![Predicate::Equal("decoder", "example")], None),
        rule(
            2,
            5,
            vec![1],
            vec![],
            Some(Frequency { seed: 1, count: 3, seconds: 600, same: vec!["srcip"], different: vec![] }),
        ),
    ])
    .unwrap();
    let full = HISTORY_KEYS_PER_RULE_ALL_ASSETS / HISTORY_KEYS_PER_RULE;
    for m in 0..full {
        for n in 0..HISTORY_KEYS_PER_RULE {
            let src = format!("192.0.2.{n}");
            assert_eq!(run(&mut e, &format!("host-{m}"), &[("decoder", "example"), ("srcip", &src)], 100), Some(1));
        }
    }
    assert_eq!(e.history_len(), HISTORY_KEYS_PER_RULE_ALL_ASSETS);
    assert_eq!(e.coverage_gaps, 0);
    // A new machine: each new key takes one from a machine holding 32, never from itself.
    let late = [("decoder", "example"), ("srcip", "198.51.100.1")];
    assert_eq!(run(&mut e, "host-new", &late, 101), Some(1));
    assert_eq!(run(&mut e, "host-new", &late, 102), Some(1));
    assert_eq!(run(&mut e, "host-new", &late, 103), Some(2));
    // One key given up for the new one; the firing match (rule 2) is not a seed, not kept.
    assert_eq!(e.history_len(), HISTORY_KEYS_PER_RULE_ALL_ASSETS - 1 + 2);
    assert_eq!(e.key_losses[&2].given_up, 1);
    assert_eq!(e.coverage_gaps, 1);
    let snapshot = e.snapshot();
    let first = snapshot.history.iter().filter(|h| h.asset == "host-0").count();
    assert_eq!(first, HISTORY_KEYS_PER_RULE - 1, "the first machine by name gave up one key on the tie");
}

/// A flood of distinct keys from many machines over several rules: the record and byte
/// totals hold after every event, each machine keeps at most its share per rule, and every
/// record lost is counted.
#[test]
fn memory_bounds_hold_under_a_flood_of_distinct_keys() {
    use spud_detect::{HISTORY_BYTES, HISTORY_KEYS_PER_RULE, HISTORY_KEYS_PER_RULE_ALL_ASSETS, HISTORY_TOTAL_CAP};
    let mut e = engine();
    let pam = |src: &str| {
        [("decoder", "pam"), ("message", "authentication failure"), ("srcip", src)].map(|(k, v)| (k, v.to_owned()))
    };
    for m in 0..48 {
        let asset = format!("host-{m}");
        for n in 0..48 {
            let src = format!("2001:db8::{m:x}:{n:x}");
            run(&mut e, &asset, &web(&src), 100);
            run(&mut e, &asset, &ssh(&src), 100);
            let p = pam(&src);
            let fields: Vec<(&str, &str)> = p.iter().map(|(k, v)| (*k, v.as_str())).collect();
            run(&mut e, &asset, &fields, 100);
            assert!(e.history_len() <= HISTORY_TOTAL_CAP);
            assert!(e.history_bytes() <= HISTORY_BYTES);
        }
    }
    assert!(e.coverage_gaps > 0);
    assert_eq!(e.coverage_gaps, e.history_evictions.values().sum::<u64>());
    let snapshot = e.snapshot();
    let mut per_machine: std::collections::BTreeMap<(u32, &str), std::collections::BTreeSet<Option<&String>>> =
        Default::default();
    let mut per_rule: std::collections::BTreeMap<u32, std::collections::BTreeSet<(&str, Option<&String>)>> =
        Default::default();
    for h in &snapshot.history {
        per_machine.entry((h.owner, h.asset.as_str())).or_default().insert(h.fields.get("srcip"));
        per_rule.entry(h.owner).or_default().insert((h.asset.as_str(), h.fields.get("srcip")));
    }
    assert!(per_machine.values().all(|keys| keys.len() <= HISTORY_KEYS_PER_RULE));
    assert!(per_rule.values().all(|keys| keys.len() <= HISTORY_KEYS_PER_RULE_ALL_ASSETS));
    assert!(!e.rules_losing_keys(100).is_empty());
    // The newest machine still counts a burst after the flood.
    for _ in 0..7 {
        assert_eq!(run(&mut e, "host-47", &web("192.0.2.200"), 101), Some(31103));
    }
    assert_eq!(run(&mut e, "host-47", &web("192.0.2.200"), 101), Some(31152));
}

/// The saved state keeps its format: a state holding more than 32 keys of one rule (over
/// several machines) has only the members an older build reads, and it restores exactly.
#[test]
fn state_with_more_keys_keeps_the_old_format_and_restores_exactly() {
    let mut e = engine();
    for m in 0..3 {
        for n in 0..20 {
            run(&mut e, &format!("host-{m}"), &web(&format!("192.0.2.{n}")), 100);
        }
    }
    let snapshot = e.snapshot();
    assert_eq!(snapshot.history.len(), 60);
    let body = serde_json::to_value(&snapshot).unwrap();
    let members: Vec<&str> = body.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(
        members,
        ["cooldowns", "coverage_gaps", "first_seen", "first_seen_evictions", "history", "history_evictions", "schema"]
    );
    let mut restored = engine();
    let report = restored.restore(&snapshot, 100).unwrap();
    assert_eq!((report.history_restored, report.history_over_limit), (60, 0));
    assert_eq!(restored.snapshot(), snapshot);
}
