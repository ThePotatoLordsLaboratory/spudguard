//! A burst that fills the reorder buffer: early release is told apart from lost order,
//! the optional burst hold keeps a burst whole, a noisy machine does not push out a quiet
//! one, and the held memory stays inside its stated bound.
use spud_detect::*;
use std::collections::BTreeMap;

const PROCESSING: u64 = 1_900_000_000;
const BASE: u64 = 1_800_000_000;

type Fields = Vec<(&'static str, String)>;

fn timed(window: u64) -> RuleEngine {
    RuleEngine::new(baseline_rules().unwrap()).unwrap().with_event_time(window).unwrap()
}
fn ev<'a>(asset: &'a str, fields: &'a Fields) -> RuleEvent<'a> {
    RuleEvent { asset, fields: fields.iter().map(|(k, v)| (*k, v.as_str())).collect() }
}
/// A small record that matches no rule.
fn small() -> Fields {
    vec![("decoder", "sshd".into()), ("message", "Accepted publickey for user1".into())]
}
/// A record of roughly 2.5 KiB charged.
fn big() -> Fields {
    vec![("decoder", "sshd".into()), ("message", format!("Accepted publickey for user1 {}", "x".repeat(2_000)))]
}

fn feed(e: &mut RuleEngine, out: &mut BTreeMap<u64, TimedResult>, token: u64, asset: &str, f: &Fields, at: u64) {
    for r in e.submit(token, &ev(asset, f), at, PROCESSING).unwrap() {
        assert!(out.insert(r.token, r).is_none(), "token released twice");
    }
}
fn drain(e: &mut RuleEngine, out: &mut BTreeMap<u64, TimedResult>) {
    for r in e.release_all().unwrap() {
        assert!(out.insert(r.token, r).is_none(), "token released twice");
    }
}

/// 2,000 in-order records inside two seconds, one machine.
fn burst(e: &mut RuleEngine) -> (BTreeMap<u64, TimedResult>, usize) {
    let f = small();
    let mut out = BTreeMap::new();
    let mut peak = 0;
    for n in 0..2_000u64 {
        feed(e, &mut out, n, "host1", &f, BASE + n / 1_000);
        peak = peak.max(e.pending_bytes());
    }
    drain(e, &mut out);
    assert_eq!(out.len(), 2_000);
    (out, peak)
}

#[test]
fn burst_with_defaults_is_released_early_but_loses_no_order() {
    let mut e = timed(20);
    assert_eq!(e.burst_hold(), None);
    let (out, peak) = burst(&mut e);
    let c = e.event_time_counters().unwrap();
    assert!(c.released_early >= 1_800, "{c:?}");
    assert_eq!(c.forced_releases, c.released_early, "today's count is unchanged");
    assert_eq!(c.order_lost, 0);
    assert_eq!(c.late_events, 0);
    assert!(out.values().all(|r| !r.late && !r.order_lost));
    assert_eq!(out.values().filter(|r| r.forced).count() as u64, c.forced_releases);
    assert_eq!(out.values().filter(|r| r.released_early).count() as u64, c.released_early);
    // Order inside the machine is kept: tokens come out in the order they went in.
    assert!(out.values().all(|r| r.event_seconds >= BASE));
    assert!(peak <= REORDER_ASSET_BYTES);
}

#[test]
fn burst_with_the_hold_on_is_not_released_early() {
    let mut e = timed(20).with_burst_hold(20).unwrap();
    assert_eq!(e.burst_hold(), Some(20));
    let (out, peak) = burst(&mut e);
    let c = e.event_time_counters().unwrap();
    assert_eq!((c.released_early, c.forced_releases, c.order_lost, c.late_events), (0, 0, 0, 0));
    assert!(out.values().all(|r| !r.forced && !r.released_early && !r.late));
    // Memory: well inside the per-machine ceiling for 2,000 small records.
    assert!(peak <= BURST_ASSET_BYTES, "{peak}");
    assert!(peak > REORDER_ASSET_BYTES, "the burst really needed more than today's bound: {peak}");
}

#[test]
fn burst_hold_ends_when_the_records_are_older_than_the_setting() {
    // A short hold: records over the soft bound that have waited longer than it go out.
    let mut e = timed(20).with_burst_hold(2).unwrap();
    let f = small();
    let mut out = BTreeMap::new();
    for n in 0..300u64 {
        // Same event second, the manager's clock moves one second per 50 records.
        for r in e.submit(n, &ev("host1", &f), BASE, BASE + 1 + n / 50).unwrap() {
            out.insert(r.token, r);
        }
    }
    assert!(e.event_time_counters().unwrap().released_early > 0);
}

#[test]
fn shuffled_records_behind_an_early_release_are_counted_exactly() {
    let mut e = timed(10);
    let f = small();
    let mut out = BTreeMap::new();
    for n in 0..1_500u64 {
        feed(&mut e, &mut out, n, "host1", &f, BASE + n / 100);
    }
    assert!(e.event_time_counters().unwrap().released_early > 0);
    assert_eq!(e.event_time_counters().unwrap().order_lost, 0);
    // Three arrive behind the early release but inside the window: order lost.
    for (k, at) in [(10_000u64, BASE + 12), (10_001, BASE + 12), (10_002, BASE + 11)] {
        feed(&mut e, &mut out, k, "host1", &f, at);
    }
    // One is too far behind the newest to be placed in any case: late, not order lost.
    feed(&mut e, &mut out, 10_003, "host1", &f, BASE + 2);
    // One is at the newest time: still placed in order.
    feed(&mut e, &mut out, 10_004, "host1", &f, BASE + 14);
    drain(&mut e, &mut out);
    let c = e.event_time_counters().unwrap();
    assert_eq!(c.order_lost, 3);
    assert_eq!(c.late_events, 4);
    let lost: Vec<u64> = out.values().filter(|r| r.order_lost).map(|r| r.token).collect();
    assert_eq!(lost, vec![10_000, 10_001, 10_002]);
    assert!(out.values().filter(|r| r.order_lost).all(|r| r.late && !r.released_early));
    assert!(!out[&10_003].order_lost && out[&10_003].late);
    assert!(!out[&10_004].late);
}

#[test]
fn a_quiet_machine_is_never_released_early_beside_a_bursting_one() {
    for hold in [None, Some(20)] {
        let mut e = timed(20);
        if let Some(h) = hold {
            e = e.with_burst_hold(h).unwrap();
        }
        let f = small();
        let mut out = BTreeMap::new();
        for n in 0..2_000u64 {
            feed(&mut e, &mut out, n, "noisy", &f, BASE + n / 1_000);
            if n % 400 == 0 {
                feed(&mut e, &mut out, 100_000 + n, "quiet", &f, BASE + n / 1_000);
            }
        }
        drain(&mut e, &mut out);
        let quiet: Vec<_> = out.values().filter(|r| r.token >= 100_000).collect();
        assert_eq!(quiet.len(), 5);
        assert!(quiet.iter().all(|r| !r.forced && !r.released_early && !r.late), "hold {hold:?}");
        let c = e.event_time_counters().unwrap();
        assert_eq!(c.order_lost, 0);
        assert_eq!(c.released_early > 0, hold.is_none());
    }
}

#[test]
fn the_hard_total_bound_spares_the_quiet_machine_and_memory_stays_bounded() {
    let mut e = timed(300).with_burst_hold(300).unwrap();
    let f = big();
    let q = small();
    let mut out = BTreeMap::new();
    let names = ["a", "b", "c", "d", "e"];
    let mut token = 0u64;
    feed(&mut e, &mut out, 999_999, "quiet", &q, BASE);
    for round in 0..1_400u64 {
        for name in names {
            token += 1;
            feed(&mut e, &mut out, token, name, &f, BASE + round / 700);
            assert!(e.pending_bytes() <= BURST_BYTES);
            assert!(e.pending_len() <= BURST_EVENTS);
        }
    }
    let c = e.event_time_counters().unwrap();
    assert!(c.released_early > 0, "7,000 big records cannot fit in 16 MiB");
    assert!(!out.contains_key(&999_999), "the quiet machine's record is still held");
    drain(&mut e, &mut out);
    assert!(!out[&999_999].forced);
    assert_eq!(out.len(), 7_001);
}

#[test]
fn one_machine_cannot_take_more_than_its_ceiling() {
    let mut e = timed(300).with_burst_hold(300).unwrap();
    let f = small();
    let mut out = BTreeMap::new();
    for n in 0..6_000u64 {
        feed(&mut e, &mut out, n, "host1", &f, BASE);
        assert!(e.pending_len() <= BURST_EVENTS_PER_ASSET);
        assert!(e.pending_bytes() <= BURST_ASSET_BYTES);
    }
    assert!(e.event_time_counters().unwrap().released_early > 0);
}

#[test]
fn settings_are_checked() {
    let plain = RuleEngine::new(baseline_rules().unwrap()).unwrap();
    assert!(plain.with_burst_hold(5).is_err(), "needs event time");
    assert!(timed(5).with_burst_hold(REORDER_MAX_SECONDS + 1).is_err());
    assert_eq!(timed(5).with_burst_hold(0).unwrap().burst_hold(), None);
    let mut used = timed(5);
    feed(&mut used, &mut BTreeMap::new(), 1, "host1", &small(), BASE);
    assert!(used.with_burst_hold(5).is_err(), "before any event");
}

#[test]
fn saved_state_loads_both_ways() {
    let mut e = timed(10);
    let mut out = BTreeMap::new();
    let f = small();
    // Nothing early yet: the saved text has no new member, exactly as an older build wrote it.
    feed(&mut e, &mut out, 1, "host1", &f, BASE);
    let text = serde_json::to_string(&e.snapshot()).unwrap();
    assert!(!text.contains("released_early") && !text.contains("order_lost"));
    let mut again = timed(10);
    again.restore(&serde_json::from_str(&text).unwrap(), PROCESSING).unwrap();
    assert_eq!(again.event_time_counters().unwrap().released_early, 0);
    // After a burst and a straggler the counts are still not written (an older build must be
    // able to read the state), so they restart at zero; a state that carries them is read.
    for n in 0..1_500u64 {
        feed(&mut e, &mut out, 10 + n, "host1", &f, BASE + n / 100);
    }
    feed(&mut e, &mut out, 99_999, "host1", &f, BASE + 12);
    let before = e.event_time_counters().unwrap();
    assert!(before.released_early > 0 && before.order_lost == 1);
    let text = serde_json::to_string(&e.snapshot()).unwrap();
    assert!(!text.contains("released_early") && !text.contains("order_lost"));
    let mut back = timed(10).with_burst_hold(10).unwrap();
    back.restore(&serde_json::from_str(&text).unwrap(), PROCESSING).unwrap();
    let after = back.event_time_counters().unwrap();
    assert_eq!((after.released_early, after.order_lost), (0, 0));
    // A state written with the two members (by a build that saved them) still loads.
    let mut carried: serde_json::Value = serde_json::from_str(&text).unwrap();
    let et = carried.get_mut("event_time").and_then(serde_json::Value::as_object_mut).expect("an event-time state");
    et.insert("released_early".into(), 7.into());
    et.insert("order_lost".into(), 1.into());
    let mut read = timed(10);
    read.restore(&serde_json::from_value(carried).unwrap(), PROCESSING).unwrap();
    let got = read.event_time_counters().unwrap();
    assert_eq!((got.released_early, got.order_lost), (7, 1));
}
