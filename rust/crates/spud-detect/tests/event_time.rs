//! The event-time entry point: equal to the compatibility path in order, order-free inside
//! the window, late events never count, bounds hold under hostile input, snapshots step
//! from v1 to v2 without losing old state.
use spud_detect::*;
use std::collections::BTreeMap;

type Fields = Vec<(&'static str, String)>;

fn engine() -> RuleEngine {
    RuleEngine::new(baseline_rules().unwrap()).unwrap()
}
fn timed(window: u64) -> RuleEngine {
    engine().with_event_time(window).unwrap()
}
fn ev<'a>(asset: &'a str, fields: &'a Fields) -> RuleEvent<'a> {
    RuleEvent { asset, fields: fields.iter().map(|(k, v)| (*k, v.as_str())).collect() }
}
fn ssh_invalid(src: &str) -> Fields {
    vec![("decoder", "sshd".into()), ("message", format!("Invalid user user1 from {src}")), ("srcip", src.into())]
}
fn ssh_failed(src: &str) -> Fields {
    vec![("decoder", "sshd".into()), ("message", format!("Failed password for user1 from {src}")), ("srcip", src.into())]
}
fn web(src: &str) -> Fields {
    vec![("decoder", "web-log".into()), ("url", "/?q=select+1".into()), ("status", "500".into()), ("srcip", src.into())]
}
fn sudo(user: &str) -> Fields {
    vec![
        ("decoder", "sudo".into()),
        ("srcuser", user.into()),
        ("location", "journal".into()),
        ("fts.eligible", "true".into()),
        ("message", "user1 ; USER=root ; COMMAND=/usr/bin/true".into()),
    ]
}
fn pam_fail(src: &str) -> Fields {
    vec![("decoder", "pam".into()), ("message", "check pass; user unknown".into()), ("srcip", src.into())]
}
fn ssh_ok(src: &str) -> Fields {
    vec![("decoder", "sshd".into()), ("message", "Accepted publickey for user1".into()), ("srcip", src.into())]
}

/// Small deterministic generator; no new dependency.
struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[derive(Clone)]
struct Item {
    token: u64,
    asset: &'static str,
    fields: Fields,
    at: u64,
}

const ASSETS: [&str; 3] = ["host1", "host2", "host3"];
const SOURCES: [&str; 3] = ["192.0.2.10", "192.0.2.11", "198.51.100.7"];

/// A stream in nondecreasing time covering frequency, ignore, group frequency and first-seen.
fn stream(seed: u64, len: usize, assets: &[&'static str], families: &[u8]) -> Vec<Item> {
    let mut rng = Lcg(seed);
    let mut at = 1_800_000_000;
    let mut out: Vec<Item> = Vec::new();
    for token in 0..len as u64 {
        at += rng.below(3);
        let src = SOURCES[rng.below(SOURCES.len() as u64) as usize];
        let fields = match families[rng.below(families.len() as u64) as usize] {
            0 => ssh_invalid(src),
            1 => ssh_failed(src),
            2 => web(src),
            3 => sudo(["user1", "user2", "user3", "user4"][rng.below(4) as usize]),
            4 => pam_fail(src),
            _ => ssh_ok(src),
        };
        let asset = assets[rng.below(assets.len() as u64) as usize];
        // Half the time repeat the previous record, so bursts cross the thresholds.
        let item = match out.last() {
            Some(prev) if rng.below(2) == 0 => Item { token, at, ..Item::clone(prev) },
            _ => Item { token, asset, fields, at },
        };
        out.push(item);
    }
    out
}

/// The compatibility path on the same events in the given order, at their event times.
fn reference(items: &[Item]) -> BTreeMap<u64, Option<RuleMatch>> {
    let mut e = engine();
    items.iter().map(|i| (i.token, e.evaluate(&ev(i.asset, &i.fields), i.at).unwrap())).collect()
}

const PROCESSING: u64 = 1_900_000_000;

fn run(e: &mut RuleEngine, items: &[Item]) -> BTreeMap<u64, TimedResult> {
    let mut out = BTreeMap::new();
    for i in items {
        for r in e.submit(i.token, &ev(i.asset, &i.fields), i.at, PROCESSING).unwrap() {
            assert!(out.insert(r.token, r).is_none(), "token released twice");
        }
    }
    for r in e.release_all().unwrap() {
        assert!(out.insert(r.token, r).is_none(), "token released twice");
    }
    assert_eq!(out.len(), items.len(), "every token gets exactly one result");
    assert_eq!(e.pending_len(), 0);
    out
}

fn matches_only(results: &BTreeMap<u64, TimedResult>) -> BTreeMap<u64, Option<RuleMatch>> {
    results.iter().map(|(t, r)| (*t, r.matched)).collect()
}

fn alerting(m: &BTreeMap<u64, Option<RuleMatch>>, id: u32) -> usize {
    m.values().filter(|v| v.is_some_and(|m| m.id == id)).count()
}

#[test]
fn in_order_window_zero_equals_compatibility_path_across_assets() {
    for seed in 1..=6 {
        let items = stream(seed, 600, &ASSETS, &[0, 1, 2, 3, 4, 5]);
        let expected = reference(&items);
        let mut e = timed(0);
        let got = run(&mut e, &items);
        assert!(got.values().all(|r| !r.late && !r.ahead && !r.forced));
        assert_eq!(matches_only(&got), expected, "seed {seed}");
        // The stream exercises the counting rules, not only direct matches.
        assert!(alerting(&expected, 5712) + alerting(&expected, 5720) + alerting(&expected, 31152) > 0);
        assert!(alerting(&expected, 5403) > 0);
    }
}

#[test]
fn in_order_one_asset_with_window_equals_compatibility_path() {
    for seed in 10..=14 {
        let items = stream(seed, 600, &["host1"], &[0, 1, 2, 3, 4, 5]);
        let mut e = timed(30);
        assert_eq!(matches_only(&run(&mut e, &items)), reference(&items), "seed {seed}");
    }
}

/// Arrival order: sort by event time plus a jitter of at most `window`. Then every event
/// arrives at most `window` behind the newest one before it.
fn shuffle_within(items: &[Item], window: u64, seed: u64) -> Vec<Item> {
    let mut rng = Lcg(seed);
    let mut keyed: Vec<(u64, u64, Item)> =
        items.iter().map(|i| (i.at + rng.below(window + 1), rng.next(), i.clone())).collect();
    keyed.sort_by_key(|(k, tie, _)| (*k, *tie));
    keyed.into_iter().map(|(_, _, i)| i).collect()
}

/// The order the event-time engine promises to evaluate in: event time, then arrival.
fn by_time(arrival: &[Item]) -> Vec<Item> {
    let mut sorted = arrival.to_vec();
    sorted.sort_by_key(|i| i.at);
    sorted
}

#[test]
fn reordered_within_window_equals_same_events_in_order_one_asset() {
    for seed in 20..=27 {
        let items = stream(seed, 500, &["host1"], &[0, 1, 2, 3, 4, 5]);
        let window = 20;
        let arrival = shuffle_within(&items, window, seed * 7);
        assert_ne!(
            arrival.iter().map(|i| i.token).collect::<Vec<_>>(),
            items.iter().map(|i| i.token).collect::<Vec<_>>()
        );
        let mut e = timed(window);
        let got = run(&mut e, &arrival);
        assert!(got.values().all(|r| !r.late && !r.forced), "seed {seed}");
        let expected = reference(&by_time(&arrival));
        assert_eq!(matches_only(&got), expected, "seed {seed}");
        assert!(alerting(&expected, 5712) + alerting(&expected, 5720) + alerting(&expected, 31152) > 0);
        assert_eq!(e.event_time_counters().unwrap().late_events, 0);
    }
}

#[test]
fn reordered_within_window_equals_in_order_per_asset_without_shared_state() {
    // Families without rule-wide cooldowns or first-seen (failed passwords reach 5763,
    // whose cooldown spans assets): each asset is then independent.
    for seed in 30..=37 {
        let items = stream(seed, 600, &ASSETS, &[2, 4, 5]);
        let window = 15;
        let arrival = shuffle_within(&items, window, seed + 99);
        let mut e = timed(window);
        let got = run(&mut e, &arrival);
        assert!(got.values().all(|r| !r.late && !r.forced));
        let expected = reference(&by_time(&arrival));
        assert_eq!(matches_only(&got), expected, "seed {seed}");
        assert!(alerting(&expected, 31152) + alerting(&expected, 40111) > 0);
    }
}

#[test]
fn a_burst_is_found_whatever_the_arrival_order_inside_the_window() {
    let window = 30;
    let items: Vec<Item> = (0..8)
        .map(|n| Item { token: n, asset: "host1", fields: ssh_invalid("192.0.2.10"), at: 1_000 + n * 3 })
        .collect();
    let mut reversed = items.clone();
    reversed.reverse();
    let mut e = timed(window);
    let got = run(&mut e, &reversed);
    // The eighth event in time, not the last to arrive, carries the burst, as in order.
    assert_eq!(got[&7].matched.map(|m| m.id), Some(5712));
    assert_eq!(alerting(&matches_only(&got), 5712), 1);
}

#[test]
fn late_events_never_count() {
    let mut e = timed(10);
    let src = "192.0.2.10";
    for n in 0..7 {
        e.submit(n, &ev("host1", &ssh_invalid(src)), 1_000 + n, PROCESSING).unwrap();
    }
    // The asset's clock moves on (another record, an hour later).
    let other = ssh_ok("198.51.100.7");
    e.submit(100, &ev("host1", &other), 4_600, PROCESSING).unwrap();
    let history = e.history_len();
    // Twenty more failures from the old minute arrive now: each is late.
    for n in 0..20 {
        let results = e.submit(200 + n, &ev("host1", &ssh_invalid(src)), 1_007 + n, PROCESSING).unwrap();
        let mine = results.iter().find(|r| r.token == 200 + n).unwrap();
        assert!(mine.late);
        assert_eq!(mine.matched.map(|m| m.id), Some(5710), "direct match only");
    }
    assert_eq!(e.history_len(), history, "late events are never retained");
    // A late first use does not consume the first-seen tuple; an in-time one still fires.
    let late_sudo = e.submit(300, &ev("host1", &sudo("user9")), 1_100, PROCESSING).unwrap();
    let late = late_sudo.iter().find(|r| r.token == 300).unwrap();
    assert!(late.late);
    assert_ne!(late.matched.map(|m| m.id), Some(5403));
    let fresh = e.submit(301, &ev("host1", &sudo("user9")), 4_600, PROCESSING).unwrap();
    let rest = e.release_all().unwrap();
    let fresh = fresh.iter().chain(&rest).find(|r| r.token == 301).unwrap();
    assert_eq!(fresh.matched.map(|m| m.id), Some(5403));
    let counters = e.event_time_counters().unwrap();
    assert_eq!(counters.late_events, 21);
    // Older than what was already evaluated is late even inside the window.
    let mut e = timed(100);
    e.submit(1, &ev("host1", &ssh_ok(src)), 500, PROCESSING).unwrap();
    e.release_all().unwrap();
    let r = e.submit(2, &ev("host1", &ssh_invalid(src)), 499, PROCESSING).unwrap();
    assert!(r.iter().any(|r| r.token == 2 && r.late));
}

#[test]
fn backlog_after_outage_neither_makes_nor_hides_a_burst() {
    let src = "192.0.2.10";
    // Eight failures a minute apart: no burst happened (8 in 120 s is the threshold).
    let spread: Vec<u64> = (0..8).map(|n| 10_000 + n * 60).collect();
    // The manager's old clock rule squeezes a backlog to one processing second.
    let mut old = engine();
    let squeezed: Vec<_> =
        spread.iter().map(|_| old.evaluate(&ev("host1", &ssh_invalid(src)), 20_000).unwrap().map(|m| m.id)).collect();
    assert_eq!(squeezed.last().copied().flatten(), Some(5712), "the clamped clock invents a burst");
    let mut e = timed(30);
    let items: Vec<Item> = spread
        .iter()
        .enumerate()
        .map(|(n, at)| Item { token: n as u64, asset: "host1", fields: ssh_invalid(src), at: *at })
        .collect();
    let got = matches_only(&run(&mut e, &items));
    assert_eq!(alerting(&got, 5712), 0, "event time sees no burst");
    // A real burst inside the backlog is still found at its own time.
    let mut e = timed(30);
    let burst: Vec<Item> = (0..8)
        .map(|n| Item { token: n, asset: "host1", fields: ssh_invalid(src), at: 10_000 + n * 10 })
        .collect();
    let got = matches_only(&run(&mut e, &burst));
    assert_eq!(got[&7].map(|m| m.id), Some(5712));
}

#[test]
fn hold_expires_after_window_of_processing_time() {
    let mut e = timed(60);
    let r = e.submit(1, &ev("host1", &ssh_ok("192.0.2.10")), 1_000, 5_000).unwrap();
    assert!(r.is_empty());
    assert_eq!(e.oldest_pending_token(), Some(1));
    assert!(e.release_due(5_059).unwrap().is_empty());
    let r = e.release_due(5_060).unwrap();
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].token, 1);
    assert!(!r[0].forced && !r[0].late);
    // A processing clock that steps back holds, it never releases or fails.
    // (Further back than `CLOCK_STEP_SECONDS` is another matter: see the tests below.)
    e.submit(2, &ev("host1", &ssh_ok("192.0.2.10")), 1_001, 6_000).unwrap();
    assert!(e.release_due(6_000 - CLOCK_STEP_SECONDS).unwrap().is_empty());
    assert!(e.release_due(6_059).unwrap().is_empty(), "the step back started no new hold");
    assert_eq!(e.release_due(6_060).unwrap().len(), 1);
}

/// The manager's clock ran far ahead and was set right. Held events do not wait for it to catch
/// up, and a machine that was ahead with it (the manager itself, say) is counted again.
#[test]
fn a_manager_clock_set_right_does_not_stop_the_engine() {
    let mut e = timed(60);
    for i in 0..3 {
        e.submit(i, &ev("host1", &ssh_invalid("192.0.2.99")), AHEAD + i, AHEAD + i).unwrap();
    }
    let mut out = e.release_due(AHEAD + 10).unwrap();
    assert!(out.is_empty());
    for i in 0..8 {
        out.extend(e.submit(10 + i, &ev("host1", &ssh_invalid("192.0.2.10")), RIGHT + i, RIGHT + i).unwrap());
    }
    out.extend(e.release_due(RIGHT + 7 + 60).unwrap());
    let honest: Vec<_> = out.iter().filter(|r| r.token >= 10).collect();
    assert_eq!(honest.len(), 8, "held until the clock catches up");
    assert!(honest.iter().all(|r| !r.late));
    assert_eq!(honest.iter().filter(|r| r.matched.is_some_and(|m| m.id == 5712)).count(), 1);
    assert_eq!(e.pending_len(), 0);
    // A small step back, within the bound, still changes nothing.
    e.submit(20, &ev("host2", &ssh_ok("192.0.2.10")), RIGHT + 500, RIGHT + 500).unwrap();
    assert!(e.release_due(RIGHT + 500 - 300).unwrap().is_empty());
    assert_eq!(e.release_due(RIGHT + 560).unwrap().len(), 1);
}

/// The manager's clock before and after it was set right.
const RIGHT: u64 = 100_000;
const AHEAD: u64 = RIGHT + 40_000;
/// The alerts of rule 5712: their tokens and times.
fn bursts(results: &[TimedResult]) -> Vec<(u64, u64)> {
    let burst = |r: &&TimedResult| r.matched.is_some_and(|m| m.id == 5712);
    results.iter().filter(burst).map(|r| (r.token, r.event_seconds)).collect()
}

/// A firing of the time ahead, whose cooldown was long over, does not hold back one of now.
#[test]
fn a_manager_clock_set_right_starts_no_cooldown() {
    for stream in [None, Some(EventStream::Journal)] {
        let mut e = timed(60);
        let mut attack = |src: &str, from: u64| {
            let mut out = Vec::new();
            for at in from..from + 8 {
                let fields = ssh_invalid(src);
                out.extend(match stream {
                    None => e.submit(at, &ev("host1", &fields), at, at).unwrap(),
                    Some(s) => e.submit_in(at, &ev("host1", &fields), s, at, at).unwrap(),
                });
            }
            out.extend(e.release_due(from + 7 + 60).unwrap());
            out.extend(e.release_due(from + 7 + 60 + 61).unwrap());
            bursts(&out)
        };
        assert_eq!(attack("192.0.2.99", AHEAD), [(AHEAD + 7, AHEAD + 7)]);
        assert_eq!(attack("192.0.2.10", RIGHT), [(RIGHT + 7, RIGHT + 7)], "{stream:?}");
    }
}

/// Seven failed logins of the time ahead, the clock set right after `quiet` seconds, then one of
/// now. `behind` is how far the machine's own clock is behind the manager's. True if they counted
/// together as eight.
fn counted_across(quiet: u64, behind: u64) -> bool {
    let mut e = timed(60);
    let fields = ssh_invalid("192.0.2.10");
    for i in 0..7 {
        e.submit(i, &ev("host1", &fields), AHEAD + i - behind, AHEAD + i).unwrap();
    }
    assert_eq!(e.release_due(AHEAD + 6 + 60).unwrap().len(), 7);
    e.release_due(AHEAD + 6 + quiet).unwrap();
    assert_eq!(e.snapshot().history.iter().filter(|h| h.owner == 5712).count(), 7);
    let mut out = e.release_due(RIGHT).unwrap();
    out.extend(e.submit(7, &ev("host1", &fields), RIGHT + 7, RIGHT + 7).unwrap());
    out.extend(e.release_due(RIGHT + 7 + 60).unwrap());
    assert_eq!(out.len(), 1);
    !bursts(&out).is_empty()
}

/// What a machine that has been quiet for longer than the rule's window had in history is not
/// pulled back with the clock to make a burst with an event of now.
#[test]
fn a_manager_clock_set_right_brings_no_expired_history_back() {
    assert!(!counted_across(5_000, 0), "expired long before");
    assert!(!counted_across(121, 0), "just expired");
    // What had not expired goes on counting, by the clock of the machine itself.
    assert!(counted_across(114, 0));
    assert!(counted_across(114, 300), "a machine behind the manager");
    assert!(!counted_across(121, 300));
}

/// The rules that lost history keys in the time ahead are not shown as still missing them until
/// the clock has caught up: only for what was left of their window.
#[test]
fn a_manager_clock_set_right_does_not_pin_the_key_losses() {
    let lose = || {
        let mut e = timed(0);
        for n in 0..HISTORY_KEYS_PER_RULE as u64 + 8 {
            e.submit(n, &ev("host1", &ssh_invalid(&format!("192.0.2.{n}"))), AHEAD, AHEAD).unwrap();
        }
        e
    };
    // Over by then: no rule is missing anything, and what was lost stays counted.
    let mut e = lose();
    let lost = e.key_losses[&5712];
    assert!(lost.given_up > 0 && lost.until == AHEAD + 120);
    assert!(e.rules_losing_keys(AHEAD).contains(&5712));
    e.release_due(AHEAD + 5_000).unwrap();
    e.release_due(RIGHT).unwrap();
    assert!(e.rules_losing_keys(RIGHT).is_empty());
    assert_eq!(e.key_losses[&5712].given_up, lost.given_up);
    // 30 seconds left of it: 30 seconds more.
    let mut e = lose();
    e.release_due(AHEAD + 90).unwrap();
    e.release_due(RIGHT).unwrap();
    assert!(e.rules_losing_keys(RIGHT + 30).contains(&5712));
    assert!(!e.rules_losing_keys(RIGHT + 31).contains(&5712));
}

#[test]
fn hostile_times_are_bounded() {
    let mut e = timed(10);
    let f = ssh_invalid("192.0.2.10");
    assert_eq!(e.submit(1, &ev("host1", &f), i64::MAX as u64 + 1, PROCESSING), Err(Error::Boundary));
    assert_eq!(e.submit(1, &ev("host1", &f), 1, i64::MAX as u64 + 1), Err(Error::Boundary));
    assert!(e.is_pristine(), "a refused event changes nothing");
    // A clock far in the future is clamped to processing time: it cannot make the asset's
    // honest records late.
    let r = e.submit(2, &ev("host1", &f), u64::MAX >> 2, 2_000).unwrap();
    assert!(r.is_empty() || r.iter().all(|r| r.ahead));
    let r = e.submit(3, &ev("host1", &f), 1_995, 2_000).unwrap();
    assert!(r.iter().all(|r| !r.late));
    let all: Vec<_> = r.into_iter().chain(e.release_all().unwrap()).collect();
    assert!(all.iter().any(|r| r.token == 2 && r.ahead && r.event_seconds == 2_000));
    assert!(all.iter().any(|r| r.token == 3 && !r.late));
    // Backward times are late, never an error.
    let r = e.submit(4, &ev("host1", &f), 0, 2_000).unwrap();
    assert!(r.iter().any(|r| r.token == 4 && r.late));
    assert_eq!(e.event_time_counters().unwrap().ahead_events, 1);
}

#[test]
fn hostile_volume_keeps_every_bound() {
    // Repeated identical events with a long hold: per-asset buffer bound forces releases.
    let mut e = timed(REORDER_MAX_SECONDS);
    let f = ssh_invalid("192.0.2.10");
    let mut released = 0;
    for n in 0..2_000u64 {
        released += e.submit(n, &ev("host1", &f), 1_000, PROCESSING).unwrap().len();
        assert!(e.pending_len() <= REORDER_EVENTS_PER_ASSET);
    }
    released += e.release_all().unwrap().len();
    assert_eq!(released, 2_000);
    assert!(e.event_time_counters().unwrap().forced_releases > 0);
    // Many assets: clocks and the total buffer stay bounded, eviction is counted.
    let mut e = timed(REORDER_MAX_SECONDS);
    let names: Vec<String> = (0..(EVENT_ASSETS * 3)).map(|n| format!("asset{n}")).collect();
    let mut released = 0;
    for (n, name) in names.iter().enumerate() {
        for k in 0..2u64 {
            released += e.submit(n as u64 * 2 + k, &ev(name, &f), 1_000 + k, PROCESSING).unwrap().len();
            assert!(e.pending_len() <= REORDER_EVENTS);
        }
    }
    released += e.release_all().unwrap().len();
    assert_eq!(released, EVENT_ASSETS * 6);
    let counters = e.event_time_counters().unwrap();
    assert!(counters.asset_evictions > 0 && counters.forced_releases > 0);
    assert!(e.coverage_gaps > 0);
    assert!(e.snapshot().event_time.unwrap().assets.len() <= EVENT_ASSETS);
    // Many keys: the existing history limits hold on the event-time path too.
    let mut e = timed(5);
    for n in 0..5_000u64 {
        let src = format!("198.51.{}.{}", n / 250, n % 250);
        e.submit(n, &ev("host1", &web(&src)), 1_000 + n / 50, PROCESSING).unwrap();
        assert!(e.history_len() <= HISTORY_TOTAL_CAP && e.history_bytes() <= HISTORY_BYTES);
    }
    assert!(e.history_evictions.values().sum::<u64>() > 0);
}

#[test]
fn entry_points_do_not_mix() {
    let f = ssh_invalid("192.0.2.10");
    let mut e = timed(5);
    assert_eq!(e.evaluate(&ev("host1", &f), 1), Err(Error::InvalidLimits));
    let mut c = engine();
    assert_eq!(c.submit(1, &ev("host1", &f), 1, 1), Err(Error::InvalidLimits));
    assert_eq!(c.release_due(1), Err(Error::InvalidLimits));
    assert!(engine().with_event_time(REORDER_MAX_SECONDS + 1).is_err());
    let mut used = engine();
    used.evaluate(&ev("host1", &f), 1).unwrap();
    assert!(used.with_event_time(5).is_err(), "only a pristine engine switches clocks");
    let bad = BTreeMap::from([("decoder", "sshd")]);
    assert_eq!(e.submit(1, &RuleEvent { asset: "", fields: bad }, 1, 1), Err(Error::Boundary));
}

/// A v1 body exactly as the code before this change wrote it (no `event_time` member).
const V1_BODY: &str = r#"{"schema":"spudguard.detect-state.v1","first_seen":[["7375646f","7573657231","6a6f75726e616c"]],
"history":[{"owner":5712,"expires":1120,"sid":5710,"time":1000,"marked":0,"asset":"host1",
"fields":{"srcip":"192.0.2.10"},"groups":[]}],"cooldowns":[[5712,990]],"coverage_gaps":2,
"first_seen_evictions":1,"history_evictions":[[5712,1]]}"#;

#[test]
fn old_v1_snapshot_loads_into_both_engines() {
    let snapshot: EngineSnapshot = serde_json::from_str(V1_BODY).unwrap();
    assert_eq!(snapshot.schema, STATE_SCHEMA);
    assert!(snapshot.event_time.is_none());
    let mut compat = engine();
    let report = compat.restore(&snapshot, 1_010).unwrap();
    assert_eq!((report.history_restored, report.first_seen_restored, report.cooldowns_restored), (1, 1, 1));
    assert_eq!(compat.snapshot(), snapshot, "v1 round trip is unchanged");
    let mut e = timed(10);
    let report = e.restore(&snapshot, 1_010).unwrap();
    assert_eq!((report.history_restored, report.first_seen_restored, report.asset_clocks_restored), (1, 1, 0));
    assert_eq!(e.coverage_gaps, 2);
    // The restored first-seen tuple and history count on the event-time path.
    let r = e.submit(1, &ev("host1", &sudo("user1")), 1_011, PROCESSING).unwrap();
    let all: Vec<_> = r.into_iter().chain(e.release_all().unwrap()).collect();
    assert_ne!(all[0].matched.map(|m| m.id), Some(5403));
    // A compatibility engine still writes v1 with no new member.
    let text = serde_json::to_string(&engine().snapshot()).unwrap();
    assert!(text.contains(STATE_SCHEMA) && !text.contains("event_time"));
}

#[test]
fn v2_snapshot_keeps_clocks_so_lateness_survives_a_restart() {
    let mut e = timed(10);
    e.submit(1, &ev("host1", &ssh_ok("192.0.2.10")), 5_000, PROCESSING).unwrap();
    e.release_all().unwrap();
    e.submit(2, &ev("host1", &ssh_ok("192.0.2.10")), 1, PROCESSING).unwrap();
    let snapshot = e.snapshot();
    assert_eq!(snapshot.schema, STATE_SCHEMA_V2);
    let et = snapshot.event_time.clone().unwrap();
    assert_eq!(et.window, 10);
    assert_eq!(et.late_events, 1);
    assert_eq!(et.assets, vec![AssetClockRecord { asset: "host1".into(), newest: 5_000, released: Some(5_000) }]);
    let text = serde_json::to_string(&snapshot).unwrap();
    let back: EngineSnapshot = serde_json::from_str(&text).unwrap();
    assert_eq!(back, snapshot);
    let mut again = timed(10);
    assert_eq!(again.restore(&back, PROCESSING).unwrap().asset_clocks_restored, 1);
    let r = again.submit(3, &ev("host1", &ssh_ok("192.0.2.10")), 4_000, PROCESSING).unwrap();
    assert!(r.iter().any(|r| r.token == 3 && r.late), "the old clock still judges lateness");
    assert_eq!(again.event_time_counters().unwrap().late_events, 2);
    // Restore at an earlier processing time pulls a clock back instead of trusting it.
    let mut early = timed(10);
    let report = early.restore(&back, 3_000).unwrap();
    assert_eq!(report.clock_clamped, 1);
    assert_eq!(early.snapshot().event_time.unwrap().assets[0].newest, 3_000);
}

#[test]
fn snapshot_versions_are_checked() {
    let mut e = timed(10);
    e.submit(1, &ev("host1", &ssh_ok("192.0.2.10")), 5_000, PROCESSING).unwrap();
    let v2 = e.snapshot();
    assert_eq!(engine().restore(&v2, PROCESSING), Err(Error::InvalidLimits), "v2 needs an event-time engine");
    let mut missing = v2.clone();
    missing.event_time = None;
    assert_eq!(timed(10).restore(&missing, PROCESSING), Err(Error::InvalidLimits));
    let mut v1_with_clocks = v2.clone();
    v1_with_clocks.schema = STATE_SCHEMA.into();
    assert_eq!(timed(10).restore(&v1_with_clocks, PROCESSING), Err(Error::InvalidLimits));
    let mut unknown = v2.clone();
    unknown.schema = "spudguard.detect-state.v3".into();
    assert_eq!(timed(10).restore(&unknown, PROCESSING), Err(Error::InvalidLimits));
    let mut bad = v2.clone();
    if let Some(et) = bad.event_time.as_mut() {
        et.assets.push(et.assets[0].clone());
    }
    assert_eq!(timed(10).restore(&bad, PROCESSING), Err(Error::Event), "duplicate asset clock");
    let mut bad = v2.clone();
    if let Some(et) = bad.event_time.as_mut() {
        et.assets[0].released = Some(et.assets[0].newest + 1);
    }
    assert_eq!(timed(10).restore(&bad, PROCESSING), Err(Error::Event));
    let mut big = v2;
    if let Some(et) = big.event_time.as_mut() {
        et.assets = (0..=EVENT_ASSETS)
            .map(|n| AssetClockRecord { asset: format!("a{n}"), newest: 1, released: None })
            .collect();
    }
    assert_eq!(timed(10).restore(&big, PROCESSING), Err(Error::Capacity));
    // Unknown members are still refused in the new shape.
    let text = serde_json::to_string(&e.snapshot()).unwrap().replace("\"window\"", "\"extra\":1,\"window\"");
    assert!(serde_json::from_str::<EngineSnapshot>(&text).is_err());
}
