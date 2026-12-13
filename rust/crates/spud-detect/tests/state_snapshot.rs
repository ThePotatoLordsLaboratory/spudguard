//! Pure snapshot/restore/seed behaviour of the engine. No storage here: the parent persists
//! the snapshot (see spudd's `detect_state`). Every value is a synthetic example.
use spud_detect::{
    EngineSnapshot, FIRST_SEEN_CAP, HISTORY_BYTES, HISTORY_CAP, HISTORY_KEYS_PER_RULE, HISTORY_TOTAL_CAP, HistoryRecord,
    RuleEngine, RuleEvent, SeedOutcome, STATE_SCHEMA, baseline_rules,
};
use std::collections::BTreeMap;

fn engine() -> RuleEngine {
    RuleEngine::new(baseline_rules().unwrap()).unwrap()
}
fn run(e: &mut RuleEngine, fields: &[(&str, &str)], now: u64) -> Option<u32> {
    e.evaluate(&RuleEvent { asset: "example", fields: fields.iter().copied().collect() }, now).unwrap().map(|m| m.id)
}
fn sudo(user: &str) -> [(&str, &str); 5] {
    [
        ("decoder", "sudo"),
        ("srcuser", user),
        ("location", "/example/auth.log"),
        ("fts.eligible", "true"),
        ("message", "example ; USER=root ; COMMAND=/usr/bin/true"),
    ]
}
const SSH_FAIL: [(&str, &str); 3] =
    [("decoder", "sshd"), ("message", "Invalid user example from 192.0.2.1"), ("srcip", "192.0.2.1")];

/// After a restart the next event for a known tuple is not "first use", and an unknown one still is.
#[test]
fn restart_keeps_first_seen_behaviour() {
    let mut before = engine();
    assert_eq!(run(&mut before, &sudo("alice"), 100), Some(5403));
    assert_eq!(run(&mut before, &sudo("alice"), 101), Some(5402));
    let snapshot = before.snapshot();

    let mut cold = engine();
    assert_eq!(run(&mut cold, &sudo("alice"), 200), Some(5403), "without state the repeat would fire again");

    let mut after = engine();
    let report = after.restore(&snapshot, 200).unwrap();
    assert_eq!(report.first_seen_restored, 1);
    assert_eq!(run(&mut after, &sudo("alice"), 200), Some(5402));
    assert_eq!(run(&mut after, &sudo("bob"), 201), Some(5403));
}

/// A threshold built before the restart completes after it, at the exact event, inside the window.
#[test]
fn restart_keeps_frequency_lead_up_and_window_expiry() {
    let mut before = engine();
    for i in 0..7 {
        assert_eq!(run(&mut before, &SSH_FAIL, 100 + i), Some(5710));
    }
    let snapshot = before.snapshot();
    assert!(!snapshot.history.is_empty());

    let mut after = engine();
    let report = after.restore(&snapshot, 107).unwrap();
    assert!(report.history_restored > 0);
    assert_eq!(report.history_expired, 0);
    assert_eq!(run(&mut after, &SSH_FAIL, 107), Some(5712), "eighth failure fires at the same event");

    // The same snapshot restored after the window ended keeps nothing (expiry is not a loss).
    let mut late = engine();
    let report = late.restore(&snapshot, 100 + 7 + 10_000).unwrap();
    assert_eq!(report.history_restored, 0);
    assert!(report.history_expired > 0);
    assert_eq!(late.coverage_gaps, 0);
    assert_eq!(run(&mut late, &SSH_FAIL, 100 + 7 + 10_000), Some(5710));
}

/// Exporting, importing and exporting again yields the identical snapshot (marks, order, counters).
#[test]
fn restart_roundtrip_is_exact() {
    let mut e = engine();
    for i in 0..9 {
        run(&mut e, &SSH_FAIL, 100 + i);
    }
    run(&mut e, &sudo("alice"), 110);
    let first = e.snapshot();
    let mut restored = engine();
    restored.restore(&first, 110).unwrap();
    assert_eq!(restored.snapshot(), first);
    assert_eq!(restored.history_len(), e.history_len());
    assert_eq!(restored.history_bytes(), e.history_bytes());
    assert_eq!(restored.first_seen_len(), e.first_seen_len());
}

#[test]
fn malformed_or_foreign_snapshots_are_refused_and_leave_the_engine_untouched() {
    let mut good = engine();
    run(&mut good, &sudo("alice"), 100);
    let snapshot = good.snapshot();

    let mut wrong_schema = snapshot.clone();
    wrong_schema.schema = "other".into();
    let mut bad_hex = snapshot.clone();
    bad_hex.first_seen = vec![vec!["zz".into(), "00".into(), "00".into()]];
    let mut odd_hex = snapshot.clone();
    odd_hex.first_seen = vec![vec!["0".into()]];
    let mut wrong_arity = snapshot.clone();
    wrong_arity.first_seen = vec![vec!["00".into(), "00".into()]];
    let mut empty_part = snapshot.clone();
    empty_part.first_seen = vec![vec![String::new()]];
    let mut huge = snapshot.clone();
    huge.first_seen = vec![vec!["00".into(), "00".into(), "00".into()]; FIRST_SEEN_CAP * 4 + 1];
    for bad in [wrong_schema, bad_hex, odd_hex, wrong_arity, empty_part, huge] {
        let mut e = engine();
        assert!(e.restore(&bad, 100).is_err());
        assert!(e.is_pristine(), "a refused snapshot must not leave partial state");
    }
    // A used engine refuses to merge a snapshot.
    let mut used = engine();
    run(&mut used, &sudo("bob"), 1);
    assert!(used.restore(&snapshot, 100).is_err());
}

#[test]
fn unknown_rules_and_forged_records_are_rejected_not_trusted() {
    let mut e = engine();
    for i in 0..3 {
        run(&mut e, &SSH_FAIL, 100 + i);
    }
    let mut snapshot = e.snapshot();
    let template = snapshot.history.first().cloned().unwrap();
    let mut forged = vec![
        HistoryRecord { owner: 999_999, ..template.clone() },
        HistoryRecord { sid: 999_999, ..template.clone() },
        HistoryRecord { groups: vec!["not-a-group".into()], ..template.clone() },
        HistoryRecord { asset: String::new(), ..template.clone() },
        HistoryRecord { asset: "x".repeat(129), ..template.clone() },
        HistoryRecord { marked: 200, ..template.clone() },
        HistoryRecord { expires: 1, time: 5, ..template.clone() },
        HistoryRecord { fields: BTreeMap::new(), ..template.clone() },
    ];
    let kept = snapshot.history.len();
    snapshot.history.append(&mut forged);
    let mut restored = engine();
    let report = restored.restore(&snapshot, 103).unwrap();
    assert_eq!(report.history_restored, kept);
    assert_eq!(report.history_rejected, 8);
    assert_eq!(restored.history_len(), kept);
}

/// A snapshot that claims more than the engine would ever hold is trimmed to the in-memory
/// limits, with visible loss, not trusted.
#[test]
fn flood_and_memory_bounds_hold_after_restore() {
    let mut e = engine();
    let web = |ip: &'static str| [("decoder", "web-log"), ("url", "/?q=select+1"), ("status", "500"), ("srcip", ip)];
    for i in 0..7 {
        assert_eq!(run(&mut e, &web("192.0.2.1"), 100 + i), Some(31103));
    }
    let sources: Vec<String> = (0..10_000).map(|n| format!("src-{n}.example.test")).collect();
    for ip in &sources {
        e.evaluate(
            &RuleEvent {
                asset: "example",
                fields: [("decoder", "web-log"), ("url", "/?q=select+1"), ("status", "500"), ("srcip", ip.as_str())]
                    .into_iter()
                    .collect(),
            },
            107,
        )
        .unwrap();
    }
    assert!(e.coverage_gaps > 9_000, "flood loss is visible before the restart");
    let gaps = e.coverage_gaps;
    let snapshot = e.snapshot();

    let mut restored = engine();
    let report = restored.restore(&snapshot, 107).unwrap();
    assert_eq!(report.history_over_limit, 0, "an honest snapshot is already within every limit");
    assert_eq!(restored.history_len(), e.history_len());
    assert!(restored.history_len() <= HISTORY_TOTAL_CAP);
    assert!(restored.history_bytes() <= HISTORY_BYTES);
    assert_eq!(restored.coverage_gaps, gaps, "restored loss counters are not reset");
    let tuples: std::collections::BTreeSet<_> = restored
        .snapshot()
        .history
        .iter()
        .filter(|h| h.owner == 31152)
        .map(|h| h.fields.get("srcip").cloned())
        .collect();
    assert!(tuples.len() <= HISTORY_KEYS_PER_RULE);

    // Still flood resistant: more spoofed sources are rejected and counted, the admitted one fires.
    let before = restored.coverage_gaps;
    restored
        .evaluate(
            &RuleEvent {
                asset: "example",
                fields: [("decoder", "web-log"), ("url", "/?q=select+1"), ("status", "500"), ("srcip", "new.example.test")]
                    .into_iter()
                    .collect(),
            },
            107,
        )
        .unwrap();
    assert!(restored.coverage_gaps > before);
    assert_eq!(run(&mut restored, &web("192.0.2.1"), 107), Some(31152));
}

#[test]
fn oversized_forged_snapshot_is_trimmed_to_limits() {
    let mut e = engine();
    for i in 0..3 {
        run(&mut e, &SSH_FAIL, 100 + i);
    }
    let mut snapshot = e.snapshot();
    let template = snapshot.history.first().cloned().unwrap();
    // 3,000 records for one tuple and 3,000 distinct tuples, far beyond any limit.
    for n in 0..3_000 {
        snapshot.history.push(template.clone());
        let mut fields = template.fields.clone();
        fields.insert("srcip".into(), format!("forged-{n}.example.test"));
        snapshot.history.push(HistoryRecord { fields, ..template.clone() });
    }
    let mut restored = engine();
    let report = restored.restore(&snapshot, 103).unwrap();
    assert!(report.history_over_limit > 0);
    assert!(restored.history_len() <= HISTORY_TOTAL_CAP);
    assert!(restored.history_bytes() <= HISTORY_BYTES);
    assert!(restored.coverage_gaps > 0, "trimming is a visible loss");
    let per_tuple_max = restored
        .snapshot()
        .history
        .iter()
        .fold(BTreeMap::<(u32, Option<String>), usize>::new(), |mut m, h| {
            *m.entry((h.owner, h.fields.get("srcip").cloned())).or_default() += 1;
            m
        })
        .values()
        .copied()
        .max()
        .unwrap_or(0);
    assert!(per_tuple_max <= HISTORY_CAP);
}

#[test]
fn first_seen_cap_holds_after_restore() {
    let mut e = engine();
    for n in 0..(FIRST_SEEN_CAP + 50) {
        run(&mut e, &sudo(&format!("user-{n}")), 100);
    }
    assert_eq!(e.first_seen_len(), FIRST_SEEN_CAP);
    let snapshot = e.snapshot();
    let mut restored = engine();
    restored.restore(&snapshot, 100).unwrap();
    assert_eq!(restored.first_seen_len(), FIRST_SEEN_CAP);
    assert_eq!(restored.first_seen_evictions, e.first_seen_evictions);
    // The oldest tuples were evicted before the save; the newest are known, the oldest are not.
    assert_eq!(run(&mut restored, &sudo("user-0"), 101), Some(5403));
    assert_eq!(run(&mut restored, &sudo(&format!("user-{}", FIRST_SEEN_CAP + 49)), 101), Some(5402));
    assert_eq!(restored.first_seen_len(), FIRST_SEEN_CAP);
}

#[test]
fn clock_moving_backwards_clamps_instead_of_trusting_future_stamps() {
    let mut e = engine();
    for i in 0..7 {
        run(&mut e, &SSH_FAIL, 10_000 + i);
    }
    let snapshot = e.snapshot();
    let mut restored = engine();
    let report = restored.restore(&snapshot, 5_000).unwrap();
    assert!(report.clock_clamped > 0);
    assert_eq!(run(&mut restored, &SSH_FAIL, 5_000), Some(5712));
}

#[test]
fn seeding_known_tuples_prevents_false_first_time_alerts() {
    let mut e = engine();
    let sudo_tuple: BTreeMap<&str, &str> =
        [("decoder", "sudo"), ("srcuser", "alice"), ("location", "/example/auth.log")].into_iter().collect();
    let ossec_tuple: BTreeMap<&str, &str> =
        [("decoder", "ossec"), ("location", "example-agent"), ("extra_data", "Agent started")].into_iter().collect();
    assert_eq!(e.seed_first_seen(&sudo_tuple).unwrap(), SeedOutcome::Added { evicted: 0 });
    assert_eq!(e.seed_first_seen(&sudo_tuple).unwrap(), SeedOutcome::AlreadyKnown);
    assert_eq!(e.seed_first_seen(&ossec_tuple).unwrap(), SeedOutcome::Added { evicted: 0 });
    let ineligible: BTreeMap<&str, &str> = [("decoder", "sshd"), ("srcuser", "alice")].into_iter().collect();
    assert_eq!(e.seed_first_seen(&ineligible).unwrap(), SeedOutcome::Ineligible);
    let missing: BTreeMap<&str, &str> = [("decoder", "sudo"), ("srcuser", "alice")].into_iter().collect();
    assert_eq!(e.seed_first_seen(&missing).unwrap(), SeedOutcome::Ineligible);
    assert_eq!(e.first_seen_len(), 2);
    assert_eq!(e.coverage_gaps, 0);

    assert_eq!(run(&mut e, &sudo("alice"), 100), Some(5402), "seeded user is not a first-time sudo");
    assert_eq!(run(&mut e, &sudo("bob"), 100), Some(5403), "an unseeded user still is");
    let started = [
        ("decoder", "ossec"),
        ("location", "example-agent"),
        ("extra_data", "Agent started"),
        ("fts.eligible", "true"),
        ("message", "ossec: Agent started: 'example'"),
    ];
    assert_eq!(run(&mut e, &started, 101), Some(503), "seeded agent start is not a first start");
}

#[test]
fn seeding_beyond_the_cap_evicts_oldest_and_says_so() {
    let mut e = engine();
    let mut evicted = 0;
    for n in 0..(FIRST_SEEN_CAP + 5) {
        let user = format!("user-{n}");
        let tuple: BTreeMap<&str, &str> =
            [("decoder", "sudo"), ("srcuser", user.as_str()), ("location", "/example/auth.log")].into_iter().collect();
        if let SeedOutcome::Added { evicted: n } = e.seed_first_seen(&tuple).unwrap() {
            evicted += n;
        }
    }
    assert_eq!(evicted, 5);
    assert_eq!(e.first_seen_len(), FIRST_SEEN_CAP);
    assert_eq!(e.first_seen_evictions, 5);
    assert_eq!(e.coverage_gaps, 5);
}

#[test]
fn snapshot_schema_label_is_stable() {
    assert_eq!(STATE_SCHEMA, "spudguard.detect-state.v1");
    assert_eq!(engine().snapshot(), EngineSnapshot { schema: STATE_SCHEMA.into(), ..Default::default() });
}

/// Live admission never keeps a record past its consuming rule's
/// longest counting window, so a restored record may not either. Before the fix a saved record
/// whose `expires` lay far beyond that window was restored and never expired; such stale keys
/// count as full progress, so at the per-machine key bound they outrank every live key and two
/// alternating sources gave each other up until neither could reach the threshold.
#[test]
fn restored_expiry_is_bounded_by_the_rule_window() {
    let mut e = engine();
    for i in 0..3 {
        run(&mut e, &SSH_FAIL, 100 + i);
    }
    let mut snapshot = e.snapshot();
    let template = snapshot.history.iter().find(|h| h.owner == 5712).cloned().unwrap();
    snapshot.history.clear();
    let ips: Vec<String> = (10..10 + HISTORY_KEYS_PER_RULE).map(|n| format!("192.0.2.{n}")).collect();
    for ip in &ips {
        for _ in 0..7 {
            let fields: BTreeMap<String, String> = [("srcip".to_owned(), ip.clone())].into_iter().collect();
            snapshot.history.push(HistoryRecord { time: 1_000, expires: 1_000_000_000, fields, ..template.clone() });
        }
    }
    let now = 100_000;
    let mut restored = engine();
    let report = restored.restore(&snapshot, now).unwrap();
    assert_eq!(report.history_restored, 0, "a record older than its window is not restored");
    assert_eq!(report.history_expired, HISTORY_KEYS_PER_RULE * 7);
    let fail = |ip: &'static str| {
        [("decoder", "sshd"), ("message", "Invalid user example"), ("srcip", ip)]
    };
    let mut fired = None;
    for i in 0..8 {
        fired = run(&mut restored, &fail("198.51.100.1"), now + 2 * i);
        if i < 7 {
            run(&mut restored, &fail("198.51.100.2"), now + 2 * i + 1);
        }
    }
    assert_eq!(fired, Some(5712), "the eighth failure from one source fires");
}
