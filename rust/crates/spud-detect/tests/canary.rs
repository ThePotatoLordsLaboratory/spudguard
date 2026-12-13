//! The opt-in canary alert: what alerts, what never does, and its limits. Synthetic records
//! only; addresses are private or documentation ranges.
#![forbid(unsafe_code)]
use spud_detect::canary::*;
use spud_detect::{Level, RULE_COUNT, RULES, baseline_rules};
use spud_proto::Value;

const T: u64 = 1_800_000_000;

fn parse(text: &str) -> Value {
    spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap()
}
fn touch_by(id: &str, exe: &str, pid: u32, benign: &str) -> Value {
    parse(&format!(
        r#"{{"decoder":{{"name":"spud-canary"}},"data":{{"canary":{{"kind":"honeyfile_touch","canary_id":"{id}","label":"old_notes",
        "benign_excluded":{benign},"suppressed_before":"0","touch":"open","observer":"audit","exe":"{exe}","command":"cat",
        "pid":"{pid}","uid":"1000"}}}}}}"#
    ))
}
fn touch(id: &str) -> Value {
    touch_by(id, "/usr/bin/cat", 501, r#""false""#)
}
fn connect(id: &str, peer: &str) -> Value {
    parse(&format!(
        r#"{{"decoder":{{"name":"spud-canary"}},"data":{{"srcip":"{peer}","dstip":"192.0.2.5","canary":{{"kind":"decoy_port_connect",
        "canary_id":"{id}","label":"old_admin","benign_excluded":"false","suppressed_before":"0","srcport":"40000","dstport":"2222",
        "connections":"1"}}}}}}"#
    ))
}
fn see(d: &mut CanaryDetector, record: &Value, at: u64) -> bool {
    d.observe("001", record, T + at, T + at).unwrap().is_some()
}

#[test]
fn a_touched_canary_is_one_high_alert() {
    let mut d = CanaryDetector::new();
    let found = d.observe("001", &touch("hf-1"), T, T).unwrap().unwrap();
    assert_eq!(
        (found.code, found.level, found.kind),
        ("sg-internal-canary-v1", Level::High, CanaryKind::HoneyfileTouch)
    );
    assert_eq!((found.canary_id.as_str(), found.asset.as_str(), found.seconds), ("hf-1", "001", T));
    let found = d.observe("001", &connect("port-1", "198.51.100.50"), T, T).unwrap().unwrap();
    assert_eq!(
        (found.code, found.level, found.kind),
        ("sg-internal-canary-v1", Level::High, CanaryKind::DecoyPortConnect)
    );
    assert_eq!(d.counters, CanaryCounters { findings: 2, ..Default::default() });
    // It is not one of the rules: the lists the saved state's digest is made from are as before.
    assert_eq!((RULES.len(), RULE_COUNT), (8, 8));
    assert!(RULES.iter().all(|r| r.code() != CANARY_RULE));
    assert!(baseline_rules().unwrap().iter().all(|r| !format!("{r:?}").contains(CANARY_DECODER)));
}

#[test]
fn benign_and_misshapen_records_never_alert() {
    let mut d = CanaryDetector::new();
    let edit = |from: &str, to: &str| {
        let text = String::from_utf8(spud_proto::canonical::to_vec(&touch("hf-1"))).unwrap();
        assert!(text.contains(from), "{from}");
        parse(&text.replace(from, to))
    };
    let mut quiet = vec![
        touch_by("hf-1", "/usr/bin/cat", 1, r#""true""#),
        // Only the words the ingest writes: nothing else counts as "not benign".
        touch_by("hf-1", "/usr/bin/cat", 1, "false"),
        touch_by("hf-1", "/usr/bin/cat", 1, r#""""#),
        touch_by("hf-1", "/usr/bin/cat", 1, "null"),
        edit(r#""benign_excluded":"false","#, ""),
        edit("spud-canary", "sshd"),
        edit("spud-canary", "spud-canary2"),
        edit("honeyfile_touch", "sequence"),
        edit(r#""hf-1""#, r#""../etc""#),
        edit(r#""hf-1""#, r#""""#),
        edit(r#""open""#, r#""guess""#),
        edit(r#""audit""#, r#""rumour""#),
        edit("/usr/bin/cat", &"x".repeat(257)),
        // The sensor's own, unprojected shape is not a record of this decoder.
        parse(
            r#"{"source":"canary","data":{"canary_kind":"honeyfile_touch","canary_id":"hf-1","benign_excluded":false}}"#,
        ),
        parse(r#"{"decoder":{"name":"spud-canary"}}"#),
        parse(r#"{"decoder":{"name":"spud-canary"},"data":{"canary":"honeyfile_touch"}}"#),
        parse("{}"),
        parse("[]"),
    ];
    for peer in ["", "0.0.0.0", "224.0.0.1", "not-an-address", "::"] {
        quiet.push(connect("port-1", peer));
    }
    for record in &quiet {
        assert_eq!(canary_touch(record), None, "{record:?}");
        assert!(!see(&mut d, record, 0), "{record:?}");
    }
    assert_eq!((d.tracked(), d.counters), (0, CanaryCounters::default()));
}

#[test]
fn the_cooldown_is_per_machine_canary_and_actor() {
    let mut d = CanaryDetector::new();
    assert!(see(&mut d, &touch("hf-1"), 0));
    assert!(!see(&mut d, &touch("hf-1"), COOLDOWN_SECONDS - 1));
    // A new process of the same program is the same actor.
    assert!(!see(&mut d, &touch_by("hf-1", "/usr/bin/cat", 777, r#""false""#), 1));
    // Another canary, another program, another machine: each its own.
    assert!(see(&mut d, &touch("hf-2"), 1));
    assert!(see(&mut d, &touch_by("hf-1", "/usr/bin/tar", 1, r#""false""#), 1));
    assert!(d.observe("002", &touch("hf-1"), T + 1, T + 1).unwrap().is_some());
    assert!(see(&mut d, &connect("port-1", "198.51.100.50"), 1));
    assert!(!see(&mut d, &connect("port-1", "198.51.100.50"), 2));
    assert!(see(&mut d, &connect("port-1", "198.51.100.51"), 2));
    assert_eq!(d.counters.cooled_down, 3);
    // One that goes on is named again, not silenced for good.
    assert!(see(&mut d, &touch("hf-1"), COOLDOWN_SECONDS));
}

#[test]
fn a_storm_is_limited_per_kind_and_starts_no_cooldown() {
    let mut d = CanaryDetector::new();
    let alerts = (0..200).filter(|n| see(&mut d, &connect("port-1", &format!("203.0.113.{n}")), 0)).count();
    assert_eq!(alerts, FINDINGS_PER_MINUTE as usize);
    assert_eq!(d.counters.rate_limited, 200 - u64::from(FINDINGS_PER_MINUTE));
    assert_eq!(d.tracked(), FINDINGS_PER_MINUTE as usize);
    // The storm on the port does not use up the files' alerts.
    assert!(see(&mut d, &touch("hf-1"), 0));
    // The last peer, held back above, alerts in the next minute.
    assert!(!see(&mut d, &connect("port-1", "203.0.113.199"), 59));
    assert!(see(&mut d, &connect("port-1", "203.0.113.199"), 60));
}

#[test]
fn what_is_remembered_is_bounded() {
    let mut d = CanaryDetector::new();
    let mut n = 0u64;
    for minute in 0..200 {
        for _ in 0..FINDINGS_PER_MINUTE {
            let peer = format!("10.{}.{}.1", n / 250, n % 250);
            assert!(see(&mut d, &connect("port-1", &peer), minute * 60));
            n += 1;
        }
    }
    assert_eq!(d.tracked(), MAX_TRACKED);
    assert_eq!(d.counters.evictions, n - MAX_TRACKED as u64);
    // The oldest went, the newest are still remembered.
    assert!(!see(&mut d, &connect("port-1", &format!("10.{}.{}.1", (n - 1) / 250, (n - 1) % 250)), 199 * 60 + 1));
}

#[test]
fn clocks_and_machines_out_of_bounds() {
    let mut d = CanaryDetector::new();
    // A record from the future is judged now, so it cannot hold the cooldown open.
    assert_eq!(d.observe("001", &touch("hf-1"), u64::MAX, T).unwrap().unwrap().seconds, T);
    assert!(see(&mut d, &touch("hf-1"), COOLDOWN_SECONDS));
    assert!(d.observe("", &touch("hf-1"), T, T).is_err());
    assert!(d.observe(&"a".repeat(129), &touch("hf-1"), T, T).is_err());
    assert!(d.observe("001", &touch("hf-1"), T, u64::MAX).is_err());
}
