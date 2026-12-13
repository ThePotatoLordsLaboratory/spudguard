//! Streams within one machine: a source far behind the machine's other sources is counted
//! among its own events at their own times and is never late for that alone; sources close
//! in time are still counted together; real disorder inside a source is still late; bounds
//! hold for the machine as a whole; saved state stays readable both ways.
use serde::Deserialize;
use spud_detect::*;
use std::collections::BTreeMap;

const T: u64 = 1_800_000_000;
const WINDOW: u64 = 20;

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
/// A record that matches no rule (a health line).
fn tick() -> Fields {
    vec![("decoder", "health".into()), ("message", "sensor health tick".into())]
}
fn ssh_invalid(src: &str) -> Fields {
    vec![("decoder", "sshd".into()), ("message", format!("Invalid user user1 from {src}")), ("srcip", src.into())]
}
fn ssh_failed(src: &str) -> Fields {
    vec![("decoder", "sshd".into()), ("message", format!("Failed password for user1 from {src}")), ("srcip", src.into())]
}
fn pam_fail(src: &str) -> Fields {
    vec![("decoder", "pam".into()), ("message", "check pass; user unknown".into()), ("srcip", src.into())]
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
struct Sub {
    token: u64,
    asset: &'static str,
    stream: EventStream,
    fields: Fields,
    at: u64,
    processing: u64,
}

fn submit(e: &mut RuleEngine, out: &mut BTreeMap<u64, TimedResult>, s: &Sub, named: bool) {
    let event = ev(s.asset, &s.fields);
    let got = if named {
        e.submit_in(s.token, &event, s.stream, s.at, s.processing)
    } else {
        e.submit(s.token, &event, s.at, s.processing)
    };
    for r in got.unwrap() {
        assert!(out.insert(r.token, r).is_none(), "token released twice");
    }
}
fn drain(e: &mut RuleEngine, out: &mut BTreeMap<u64, TimedResult>) {
    for r in e.release_all().unwrap() {
        assert!(out.insert(r.token, r).is_none(), "token released twice");
    }
}
/// Everything through the stream API (`named`) or the old one-clock API, then drained.
fn run(e: &mut RuleEngine, subs: &[Sub], named: bool) -> BTreeMap<u64, TimedResult> {
    let mut out = BTreeMap::new();
    for s in subs {
        submit(e, &mut out, s, named);
    }
    drain(e, &mut out);
    assert_eq!(out.len(), subs.len(), "every token gets exactly one result");
    assert_eq!(e.pending_len(), 0);
    out
}
/// The compatibility path on the given events in the given order, at their event times:
/// what an engine judging them in that order would say.
fn reference<'a>(subs: impl IntoIterator<Item = &'a Sub>) -> BTreeMap<u64, Option<RuleMatch>> {
    let mut e = engine();
    subs.into_iter().map(|s| (s.token, e.evaluate(&ev(s.asset, &s.fields), s.at).unwrap())).collect()
}
fn by_time(subs: &[Sub]) -> Vec<Sub> {
    let mut sorted = subs.to_vec();
    sorted.sort_by_key(|s| s.at);
    sorted
}
fn matches(results: &BTreeMap<u64, TimedResult>, keep: impl Fn(u64) -> bool) -> BTreeMap<u64, Option<RuleMatch>> {
    results.iter().filter(|(t, _)| keep(**t)).map(|(t, r)| (*t, r.matched)).collect()
}
fn fired(results: &BTreeMap<u64, Option<RuleMatch>>, id: u32) -> Vec<u64> {
    results.iter().filter(|(_, m)| m.is_some_and(|m| m.id == id)).map(|(t, _)| *t).collect()
}
fn stream_index(stream: &str) -> usize {
    STREAM_NAMES.iter().position(|s| *s == stream).unwrap()
}

/// 120 one-second turns. Each turn the health stream sends a record of "now" and the
/// journal sends the next line of a backlog `lag` seconds old, in order. The backlog holds
/// eight failed logins from one address ten seconds apart (a burst: eight in 70 s).
/// Tokens: health `2n`, journal `2n + 1`; the burst is the journal lines of `n % 10 == 0`,
/// `start <= n < start + 80`.
fn journal_behind(lag: u64, start: u64) -> Vec<Sub> {
    let mut out = Vec::new();
    for n in 0..(start + 120) {
        let processing = T + n;
        out.push(Sub { token: 2 * n, asset: "host1", stream: EventStream::Other, fields: tick(), at: T + n, processing });
        let fields = if n.is_multiple_of(10) && (start..start + 80).contains(&n) { ssh_invalid("192.0.2.10") } else { tick() };
        out.push(Sub { token: 2 * n + 1, asset: "host1", stream: EventStream::Journal, fields, at: T - lag + n, processing });
    }
    out
}

/// Guarantee: a source ten minutes behind the machine's other sources, in order, is never
/// late for that, and its burst is counted at its own times. On record: the old one-clock
/// path makes the same backlog late and loses the burst.
#[test]
fn a_journal_ten_minutes_behind_its_health_counts_its_own_burst() {
    let subs = journal_behind(600, 0);
    let burst_last = 2 * 70 + 1;
    let mut e = timed(WINDOW);
    let mut out = BTreeMap::new();
    for s in &subs {
        submit(&mut e, &mut out, s, true);
        if s.token == 2 * 60 + 1 {
            // The operator's view while it catches up.
            let lag = e.stream_lag().unwrap();
            assert_eq!((lag.asset.as_str(), lag.stream, lag.behind), ("host1", "journal", 600));
        }
    }
    drain(&mut e, &mut out);
    assert_eq!(out.len(), subs.len());
    assert!(out.values().all(|r| !r.late && !r.forced));
    let got = matches(&out, |_| true);
    assert_eq!(fired(&got, 5712), vec![burst_last]);
    let c = e.event_time_counters().unwrap();
    assert_eq!((c.late_events, c.merge_expired), (0, 0));
    // The journal's results are exactly those of the journal alone, in order.
    let journal: Vec<&Sub> = subs.iter().filter(|s| s.stream == EventStream::Journal).collect();
    assert_eq!(matches(&out, |t| t % 2 == 1), reference(journal.iter().copied()));

    // The same input through the old API (one clock per machine): every backlog line is
    // more than the window behind the health record of its turn, so it is late, matches
    // its direct rule only, and the burst is lost.
    let mut old = timed(WINDOW);
    let out = run(&mut old, &subs, false);
    assert!(journal.iter().all(|s| out[&s.token].late));
    let got = matches(&out, |_| true);
    assert!(fired(&got, 5712).is_empty());
    assert_eq!(out[&burst_last].matched.map(|m| m.id), Some(5710), "direct match only");
    assert_eq!(old.event_time_counters().unwrap().late_events, journal.len() as u64);
}

/// Guarantee: a source behind its machine's other sources (inside and beyond the stream
/// horizon) gets exactly the results it would get alone, in order, including frequency,
/// group frequency, first-seen and cooldown rules; and so does the source ahead, which
/// fires the same rules from another address meanwhile. (The two cover times further
/// apart than any rule window, so alone and together must agree.)
#[test]
fn a_lagging_source_is_judged_exactly_as_it_would_be_alone() {
    for (seed, lag) in [(1u64, 900u64), (2, 1_200), (3, 7_200), (4, 3_000)] {
        let mut rng = Lcg(seed);
        let mut subs = Vec::new();
        for n in 0..(lag - 400).min(1_500) {
            let processing = T + n;
            // Ahead: a steady brute force from one address, and health lines.
            let ahead = if rng.below(3) == 0 { ssh_failed("203.0.113.5") } else { tick() };
            subs.push(Sub { token: 2 * n, asset: "host1", stream: EventStream::Other, fields: ahead, at: T + n, processing });
            let src = ["192.0.2.10", "192.0.2.11"][rng.below(2) as usize];
            let behind = match rng.below(6) {
                0 => ssh_invalid(src),
                1 => ssh_failed(src),
                2 => pam_fail(src),
                3 => web(src),
                4 => sudo(["user1", "user2", "user3"][rng.below(3) as usize]),
                _ => tick(),
            };
            subs.push(Sub {
                token: 2 * n + 1,
                asset: "host1",
                stream: EventStream::Journal,
                fields: behind,
                at: T - lag + n,
                processing,
            });
        }
        let mut e = timed(WINDOW);
        let out = run(&mut e, &subs, true);
        assert!(out.values().all(|r| !r.late && !r.forced), "seed {seed}");
        let behind: Vec<&Sub> = subs.iter().filter(|s| s.token % 2 == 1).collect();
        let ahead: Vec<&Sub> = subs.iter().filter(|s| s.token % 2 == 0).collect();
        let expected_behind = reference(behind.iter().copied());
        let expected_ahead = reference(ahead.iter().copied());
        assert_eq!(matches(&out, |t| t % 2 == 1), expected_behind, "seed {seed} lag {lag}");
        assert_eq!(matches(&out, |t| t % 2 == 0), expected_ahead, "seed {seed} lag {lag}");
        // The input really exercises counting and cooldown rules on both sides.
        let counting = [5712, 5720, 40111, 5403];
        assert!(counting.iter().any(|id| !fired(&expected_behind, *id).is_empty()));
        assert!(expected_ahead.values().filter(|m| m.is_some_and(|m| m.level >= 10)).count() > 1);
    }
}

/// Guarantee: a first start that reads an hour of existing log in one source, while the
/// machine's other source is current, counts the old records among themselves at their own
/// times: the real burst inside the hour is found once, and eight records spread over the
/// hour do not make one.
#[test]
fn a_first_start_counts_an_hour_of_old_records_at_their_own_times() {
    let mut subs = Vec::new();
    let mut token = 0u64;
    let mut burst = Vec::new();
    let mut spread = Vec::new();
    // Sixty turns; the audit reader delivers sixty old seconds per turn.
    for turn in 0..60u64 {
        let processing = T + turn;
        token += 1;
        subs.push(Sub { token, asset: "host1", stream: EventStream::Other, fields: tick(), at: T + turn, processing });
        for k in 0..60u64 {
            token += 1;
            let at = T - 3_600 + turn * 60 + k;
            let offset = at - (T - 3_600);
            let fields = if (600..680).contains(&offset) && offset.is_multiple_of(10) {
                burst.push(token);
                ssh_invalid("192.0.2.10")
            } else if offset.is_multiple_of(450) {
                spread.push(token);
                ssh_invalid("198.51.100.7")
            } else {
                tick()
            };
            subs.push(Sub { token, asset: "host1", stream: EventStream::Audit, fields, at, processing });
        }
    }
    assert_eq!((burst.len(), spread.len()), (8, 8));
    let mut e = timed(WINDOW);
    let out = run(&mut e, &subs, true);
    assert!(out.values().all(|r| !r.late && !r.forced));
    let got = matches(&out, |_| true);
    assert_eq!(fired(&got, 5712), vec![burst[7]], "the real burst once, at its eighth record");
    assert!(spread.iter().all(|t| got[t].is_some_and(|m| m.id == 5710)), "the spread is no burst");
    let audit: Vec<&Sub> = subs.iter().filter(|s| s.stream == EventStream::Audit).collect();
    let audit_tokens: Vec<u64> = audit.iter().map(|s| s.token).collect();
    assert_eq!(matches(&out, |t| audit_tokens.contains(&t)), reference(audit.iter().copied()));
}

/// Twelve authentication failures from one address inside 160 s fire the group frequency
/// rule 40111. Two sources each send one every 25 s, offset by 12 s: each alone never
/// reaches twelve in 160 s, the two together do.
fn two_sources(lag_journal: u64, lag_audit: u64, audit_first: bool) -> Vec<Sub> {
    let mut subs = Vec::new();
    for p in 0..400u64 {
        let processing = T + p;
        let journal = Sub {
            token: 2 * p,
            asset: "host1",
            stream: EventStream::Journal,
            fields: if p.is_multiple_of(25) { pam_fail("192.0.2.10") } else { tick() },
            at: T + p - lag_journal,
            processing,
        };
        let audit = Sub {
            token: 2 * p + 1,
            asset: "host1",
            stream: EventStream::Audit,
            fields: if p % 25 == 12 { pam_fail("192.0.2.10") } else { tick() },
            at: T + p - lag_audit,
            processing,
        };
        if audit_first {
            subs.extend([audit, journal]);
        } else {
            subs.extend([journal, audit]);
        }
    }
    subs
}

/// Guarantee: two sources of one machine no more than the window apart are evaluated in
/// time order across both, whichever lags and whichever arrives first, so a group
/// frequency fed by both counts them together exactly as in time order.
#[test]
fn two_sources_close_in_time_are_counted_together_whichever_lags() {
    let mut fires = 0;
    for lag in [0, 7, 15, WINDOW] {
        for (lag_journal, lag_audit) in [(lag, 0), (0, lag)] {
            for audit_first in [false, true] {
                let subs = two_sources(lag_journal, lag_audit, audit_first);
                let expected = reference(&by_time(&subs));
                let mut e = timed(WINDOW);
                let out = run(&mut e, &subs, true);
                let case = format!("lag {lag_journal}/{lag_audit} audit first {audit_first}");
                assert!(out.values().all(|r| !r.late && !r.forced), "{case}");
                assert_eq!(matches(&out, |_| true), expected, "{case}");
                assert_eq!(e.event_time_counters().unwrap().merge_expired, 0, "{case}");
                assert!(!fired(&expected, 40111).is_empty(), "{case}");
                fires += fired(&expected, 40111).len();
            }
        }
    }
    // Neither source alone would ever fire it.
    let subs = two_sources(0, 0, false);
    let alone: Vec<&Sub> = subs.iter().filter(|s| s.stream == EventStream::Journal).collect();
    assert!(fired(&reference(alone), 40111).is_empty());
    assert!(fires > 0);
}

/// Guarantee: within the window, all of one source's records may arrive before all of the
/// other's (either way round); they are still released in time order and counted together.
#[test]
fn a_burst_split_across_two_sources_is_found_whichever_source_arrives_first() {
    let journal: Vec<Sub> = (0..6u64)
        .map(|n| Sub { token: 10 + n, asset: "host1", stream: EventStream::Journal, fields: pam_fail("192.0.2.10"), at: 1_000 + 2 * n, processing: T })
        .collect();
    let audit: Vec<Sub> = (0..6u64)
        .map(|n| Sub { token: 20 + n, asset: "host1", stream: EventStream::Audit, fields: pam_fail("192.0.2.10"), at: 1_001 + 2 * n, processing: T })
        .collect();
    for subs in [[journal.clone(), audit.clone()].concat(), [audit.clone(), journal.clone()].concat()] {
        let expected = reference(&by_time(&subs));
        assert_eq!(fired(&expected, 40111), vec![25], "the twelfth in time");
        let mut e = timed(WINDOW);
        let out = run(&mut e, &subs, true);
        assert_eq!(matches(&out, |_| true), expected);
    }
}

/// A burst of twelve failures split between a current source and one `lag` seconds behind
/// it, delivered turn by turn. `lagging_newest`: the lagging source holds the six newest
/// members (odd seconds), else the current one does.
fn split_burst(lag: u64, lagging_newest: bool) -> (Vec<Sub>, u64) {
    let x = T;
    let mut subs = Vec::new();
    let mut newest_token = 0;
    for p in (x - 40)..(x + lag + 60) {
        // The source holding the newest members has the odd seconds (up to x + 11).
        let current_member = p >= x && p <= x + 11 && (p - x) % 2 == u64::from(!lagging_newest);
        let fields = if current_member { pam_fail("192.0.2.10") } else { tick() };
        let token = 2 * (p - (x - 40));
        if current_member && p == x + 11 {
            newest_token = token;
        }
        subs.push(Sub { token, asset: "host1", stream: EventStream::Other, fields, at: p, processing: p });
        let at = p - lag;
        let lagging_member = at >= x && at <= x + 11 && (at - x) % 2 == u64::from(lagging_newest);
        let fields = if lagging_member { pam_fail("192.0.2.10") } else { tick() };
        if lagging_member && at == x + 11 {
            newest_token = token + 1;
        }
        subs.push(Sub { token: token + 1, asset: "host1", stream: EventStream::Journal, fields, at, processing: p });
    }
    (subs, newest_token)
}

/// Stated limit, beyond the window: the two sources are released in their own orders, and
/// an event counts the other source's records released before it. A burst whose newest
/// members are in the lagging source is found, at the same record as in time order, as long
/// as the lag is within the stream horizon (the current source's records are kept for the
/// lagging one). A burst whose newest members are in the current source is not found: its
/// records were judged before the lagging source's older records existed. Beyond the
/// horizon the lagging source counts its own records only.
#[test]
fn beyond_the_window_a_split_burst_is_found_only_at_the_lagging_source() {
    for lag in [60, 600, 3_000] {
        let (subs, newest) = split_burst(lag, true);
        let expected = reference(&by_time(&subs));
        assert_eq!(fired(&expected, 40111), vec![newest]);
        let mut e = timed(WINDOW);
        let out = run(&mut e, &subs, true);
        assert!(out.values().all(|r| !r.late && !r.forced), "lag {lag}");
        assert_eq!(fired(&matches(&out, |_| true), 40111), vec![newest], "lag {lag}");

        let (subs, newest) = split_burst(lag, false);
        let expected = reference(&by_time(&subs));
        assert_eq!(fired(&expected, 40111), vec![newest]);
        let mut e = timed(WINDOW);
        let out = run(&mut e, &subs, true);
        assert!(out.values().all(|r| !r.late && !r.forced), "lag {lag}");
        assert!(fired(&matches(&out, |_| true), 40111).is_empty(), "lag {lag}: not found, as stated");
        let c = e.event_time_counters().unwrap();
        // Inside the counting span the current source waited for the lagging one, then
        // went ahead: visible.
        assert_eq!(c.merge_expired > 0, lag <= e.counting_span_seconds().unwrap(), "lag {lag}");
    }
    // Beyond the horizon even the lagging source's newest member no longer sees the
    // current source's half.
    let (subs, _) = split_burst(STREAM_HORIZON + 400, true);
    let mut e = timed(WINDOW);
    let out = run(&mut e, &subs, true);
    assert!(out.values().all(|r| !r.late && !r.forced));
    assert!(fired(&matches(&out, |_| true), 40111).is_empty());
}

/// Guarantee: real disorder inside one source is still late on that source's own clock,
/// and counted, however far the machine's other sources are ahead.
#[test]
fn disorder_inside_one_source_is_still_late() {
    let mut e = timed(WINDOW);
    let mut out = BTreeMap::new();
    let src = "192.0.2.10";
    let sub = |token, stream, fields: Fields, at| Sub { token, asset: "host1", stream, fields, at, processing: T };
    submit(&mut e, &mut out, &sub(1, EventStream::Other, tick(), T), true);
    submit(&mut e, &mut out, &sub(2, EventStream::Journal, ssh_invalid(src), T - 600), true);
    submit(&mut e, &mut out, &sub(3, EventStream::Journal, ssh_invalid(src), T - 570), true);
    // 25 s behind its own newest: late.
    submit(&mut e, &mut out, &sub(4, EventStream::Journal, ssh_invalid(src), T - 595), true);
    assert!(out[&4].late);
    assert_eq!(out[&4].matched.map(|m| m.id), Some(5710), "direct match only");
    // 15 s behind its own newest: placed, not late.
    submit(&mut e, &mut out, &sub(5, EventStream::Journal, ssh_invalid(src), T - 585), true);
    drain(&mut e, &mut out);
    assert!(!out[&5].late);
    // Older than what its own stream already released: late.
    submit(&mut e, &mut out, &sub(6, EventStream::Journal, ssh_invalid(src), T - 575), true);
    assert!(out[&6].late);
    let c = e.event_time_counters().unwrap();
    assert_eq!(c.late_events, 2);
    let mut by_stream = [0; STREAMS_PER_ASSET];
    by_stream[stream_index("journal")] = 2;
    assert_eq!(c.late_by_stream, by_stream);
    assert!(!out[&1].late && !out[&2].late && !out[&3].late);
    // The unknown source name falls into the shared stream.
    assert_eq!(EventStream::named("canary"), EventStream::Other);
    assert_eq!(EventStream::named("journal").name(), "journal");
}

/// Guarantee: the per-machine bounds hold for the sum over a machine's streams; a flood in
/// one stream pushes out that stream's own oldest records, never the machine's quieter
/// streams nor another machine's.
#[test]
fn bounds_hold_for_the_machine_as_a_whole() {
    let streams = [EventStream::Journal, EventStream::Audit, EventStream::Fim, EventStream::Tail];
    for hold in [None, Some(WINDOW)] {
        // Four streams of one machine at once, with a long window: never more than the
        // machine's bound held, every record out exactly once.
        let mut e = timed(REORDER_MAX_SECONDS);
        if let Some(h) = hold {
            e = e.with_burst_hold(h).unwrap();
        }
        let mut out = BTreeMap::new();
        let mut subs = Vec::new();
        for n in 0..6_000u64 {
            let stream = streams[(n % 4) as usize];
            let s = Sub { token: n, asset: "host1", stream, fields: tick(), at: T + n / 40, processing: T + n / 400 };
            submit(&mut e, &mut out, &s, true);
            subs.push(s);
            let bound = if hold.is_some() { BURST_EVENTS_PER_ASSET } else { REORDER_EVENTS_PER_ASSET };
            assert!(e.pending_len() <= bound);
            assert!(e.pending_bytes() <= if hold.is_some() { BURST_ASSET_BYTES } else { REORDER_ASSET_BYTES });
        }
        drain(&mut e, &mut out);
        assert_eq!(out.len(), subs.len());
        assert!(out.values().all(|r| !r.late));
        if hold.is_none() {
            assert!(e.event_time_counters().unwrap().forced_releases > 0);
        }

        // One stream floods; the same machine's quiet stream and another machine's quiet
        // stream keep their place.
        let mut e = timed(WINDOW);
        if let Some(h) = hold {
            e = e.with_burst_hold(h).unwrap();
        }
        let mut out = BTreeMap::new();
        let quiet = |token, asset, stream, at| Sub { token, asset, stream, fields: tick(), at, processing: T };
        submit(&mut e, &mut out, &quiet(1_000_000, "host1", EventStream::Fim, T), true);
        submit(&mut e, &mut out, &quiet(1_000_001, "host2", EventStream::Audit, T), true);
        for n in 0..3_000u64 {
            let s = Sub { token: n, asset: "host1", stream: EventStream::Journal, fields: tick(), at: T + n / 1_000, processing: T };
            submit(&mut e, &mut out, &s, true);
        }
        drain(&mut e, &mut out);
        for token in [1_000_000, 1_000_001] {
            assert!(!out[&token].forced && !out[&token].late, "hold {hold:?}");
        }
        assert_eq!(e.event_time_counters().unwrap().released_early > 0, hold.is_none());
    }
}

/// The saved state exactly as the build before streams declares it: unknown members are
/// refused, as in that build.
mod before_streams {
    use super::*;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    pub struct HistoryRecord {
        pub owner: u32,
        pub expires: u64,
        pub sid: u32,
        pub time: u64,
        pub marked: u8,
        pub asset: String,
        pub fields: BTreeMap<String, String>,
        pub groups: Vec<String>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    pub struct EngineSnapshot {
        pub schema: String,
        pub first_seen: Vec<Vec<String>>,
        pub history: Vec<HistoryRecord>,
        pub cooldowns: Vec<(u32, u64)>,
        pub coverage_gaps: u64,
        pub first_seen_evictions: u64,
        pub history_evictions: Vec<(u32, u64)>,
        #[serde(default)]
        pub event_time: Option<EventTimeSnapshot>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    pub struct EventTimeSnapshot {
        pub window: u64,
        pub assets: Vec<AssetClockRecord>,
        pub late_events: u64,
        pub forced_releases: u64,
        pub asset_evictions: u64,
        pub ahead_events: u64,
        #[serde(default)]
        pub released_early: u64,
        #[serde(default)]
        pub order_lost: u64,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    pub struct AssetClockRecord {
        pub asset: String,
        pub newest: u64,
        pub released: Option<u64>,
    }
}

/// A v2 body as the build before streams writes it.
const BEFORE_STREAMS: &str = r#"{"schema":"spudguard.detect-state.v2","first_seen":[],
"history":[{"owner":5712,"expires":1800000100,"sid":5710,"time":1799999980,"marked":0,"asset":"host1",
"fields":{"srcip":"192.0.2.10"},"groups":[]}],"cooldowns":[],"coverage_gaps":0,
"first_seen_evictions":0,"history_evictions":[],
"event_time":{"window":20,"assets":[{"asset":"host1","newest":1800000000,"released":1799999980}],
"late_events":3,"forced_releases":0,"asset_evictions":0,"ahead_events":0}}"#;

/// Guarantee: a state saved before streams loads; the old API continues on its clock
/// exactly, and named streams start without one, so a journal ten minutes behind is not
/// late after the upgrade.
#[test]
fn a_state_saved_before_streams_loads() {
    let snapshot: EngineSnapshot = serde_json::from_str(BEFORE_STREAMS).unwrap();
    let mut old = timed(WINDOW);
    assert_eq!(old.restore(&snapshot, T + 10).unwrap().asset_clocks_restored, 1);
    let mut out = BTreeMap::new();
    submit(&mut old, &mut out, &Sub { token: 1, asset: "host1", stream: EventStream::Other, fields: tick(), at: T - 30, processing: T + 10 }, false);
    assert!(out[&1].late, "the restored clock still judges the old API");
    assert_eq!(old.snapshot(), snapshot.clone().with_late(4), "and is saved back as it was, one late more");

    let mut new = timed(WINDOW);
    new.restore(&snapshot, T + 10).unwrap();
    let mut out = BTreeMap::new();
    submit(&mut new, &mut out, &Sub { token: 2, asset: "host1", stream: EventStream::Other, fields: tick(), at: T + 10, processing: T + 10 }, true);
    submit(&mut new, &mut out, &Sub { token: 3, asset: "host1", stream: EventStream::Journal, fields: ssh_invalid("192.0.2.10"), at: T - 600, processing: T + 10 }, true);
    drain(&mut new, &mut out);
    assert!(!out[&2].late && !out[&3].late);
    assert_eq!(new.event_time_counters().unwrap().late_events, 3);
}

trait WithLate {
    fn with_late(self, late: u64) -> Self;
}
impl WithLate for EngineSnapshot {
    fn with_late(mut self, late: u64) -> Self {
        if let Some(et) = self.event_time.as_mut() {
            et.late_events = late;
        }
        self
    }
}

/// Guarantee: what this build saves after using streams loads in the build before
/// streams (no member it does not know), with one clock per machine: the newest over the
/// machine's streams, which is what that build would have kept itself.
#[test]
fn a_state_saved_with_streams_loads_in_the_build_before_streams() {
    let subs = journal_behind(600, 0);
    let mut e = timed(WINDOW);
    let mut out = BTreeMap::new();
    for s in &subs[..150] {
        submit(&mut e, &mut out, s, true);
    }
    // A late record, so the new per-stream count is not zero.
    submit(&mut e, &mut out, &Sub { token: 9_000, asset: "host1", stream: EventStream::Journal, fields: tick(), at: T - 900, processing: T + 75 }, true);
    let c = e.event_time_counters().unwrap();
    assert!(c.late_events > 0 && c.late_by_stream.iter().sum::<u64>() > 0);
    let text = serde_json::to_string(&e.snapshot()).unwrap();
    assert!(!text.contains("late_by_stream") && !text.contains("merge_expired") && !text.contains("lane"));
    let old: before_streams::EngineSnapshot = serde_json::from_str(&text).unwrap();
    let et = old.event_time.unwrap();
    assert_eq!(et.assets.len(), 1);
    let clock = &et.assets[0];
    assert_eq!((clock.asset.as_str(), clock.newest), ("host1", T + 74));
    assert!(clock.released.is_some_and(|r| r <= clock.newest));
    assert!(!old.history.is_empty(), "the journal's burst so far is saved");
}

/// Submit `subs[..cut]`, save, restart from the saved text at the next turn (submitting
/// again every record that had no result, as the caller does), then the rest.
fn with_restart(subs: &[Sub], cut: usize) -> BTreeMap<u64, TimedResult> {
    let mut e = timed(WINDOW);
    let mut out = BTreeMap::new();
    for s in &subs[..cut] {
        submit(&mut e, &mut out, s, true);
    }
    let text = serde_json::to_string(&e.snapshot()).unwrap();
    let restart = subs[cut].processing;
    let mut again = timed(WINDOW);
    again.restore(&serde_json::from_str(&text).unwrap(), restart).unwrap();
    let unanswered: Vec<Sub> = subs[..cut].iter().filter(|s| !out.contains_key(&s.token)).cloned().collect();
    for s in unanswered {
        submit(&mut again, &mut out, &Sub { processing: restart, ..s }, true);
    }
    for s in &subs[cut..] {
        submit(&mut again, &mut out, s, true);
    }
    drain(&mut again, &mut out);
    assert_eq!(out.len(), subs.len());
    out
}

/// Guarantee: after a restart in the middle of a backlog the lagging source continues
/// without its remaining records being late (its clock restarts from its own records), and
/// what it delivers after the restart is counted as without the restart.
#[test]
fn a_restart_in_the_middle_of_a_backlog_continues_it() {
    let subs = journal_behind(600, 40);
    let mut whole = timed(WINDOW);
    let expected = run(&mut whole, &subs, true);
    let out = with_restart(&subs, 2 * 30);
    assert!(out.values().all(|r| !r.late));
    assert_eq!(matches(&out, |_| true), matches(&expected, |_| true));
    assert_eq!(fired(&matches(&out, |_| true), 5712), vec![2 * 110 + 1]);
}

/// Stated cost: a restart expires saved history on the manager's clock (as before
/// streams), so a source further behind than a rule's window loses the history it had: a
/// burst it was in the middle of when the process stopped is not found. Nothing is late.
#[test]
fn a_restart_loses_the_history_of_a_source_far_behind() {
    let subs = journal_behind(600, 0);
    let out = with_restart(&subs, 2 * 45);
    assert!(out.values().all(|r| !r.late));
    assert!(fired(&matches(&out, |_| true), 5712).is_empty());
    // A source only a little behind keeps it.
    let subs = journal_behind(30, 0);
    let out = with_restart(&subs, 2 * 45);
    assert!(out.values().all(|r| !r.late));
    assert_eq!(fired(&matches(&out, |_| true), 5712), vec![2 * 70 + 1]);
}
