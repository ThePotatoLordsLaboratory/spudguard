//! Canary events at the manager: what the sensor writes is accepted; anything malformed,
//! oversized, contradictory or carrying an unknown member is evidence only. Every fixture is
//! synthetic.
#![forbid(unsafe_code)]
use spud_ingest::agent_alert::{Asset, DECODERS, EVENT_SCHEMA, EVIDENCE_CODES, Projection, canary, project};
use spud_proto::{Map, Value};

const ASSET: Asset<'static> = Asset { id: "001", name: "host1", manager: "manager1" };

fn parse(text: &str) -> Value {
    spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap()
}
fn event(route: &str, data: Map) -> Value {
    Value::Object(Map::from([
        ("schema".to_owned(), Value::from(EVENT_SCHEMA)),
        ("source".to_owned(), Value::from("canary")),
        ("data".to_owned(), Value::Object(data)),
        ("event_id".to_owned(), Value::from("evt-1")),
        ("observed_ms".to_owned(), Value::from(1_793_498_584_250i64)),
        ("route".to_owned(), Value::from(route)),
    ]))
}
fn map(text: &str) -> Map {
    parse(text).as_object().unwrap().clone()
}
/// A read of a honeyfile, seen by audit.
fn read() -> Map {
    map(r#"{"canary_kind":"honeyfile_touch","canary_id":"hf-1","label":"old_notes","touch":"open","observer":"audit",
        "actor":{"exe":"/usr/bin/cat","comm":"cat","pid":501,"uid":1000,"euid":1000,"auid":null},"success":true,
        "benign_excluded":false,"exclusion":null,"suppressed_before":0,"occurrence":"boot0:1700000000.123:12"}"#)
}
/// A honeyfile removed, seen by inotify.
fn removed() -> Map {
    map(r#"{"canary_kind":"honeyfile_touch","canary_id":"hf-1","label":"old_notes","touch":"unlink","observer":"inotify",
        "actor":null,"success":null,"benign_excluded":false,"exclusion":null,"suppressed_before":0,"occurrence":"r:1"}"#)
}
fn connect() -> Map {
    map(r#"{"canary_kind":"decoy_port_connect","canary_id":"port-1","label":"old_admin","srcip":"192.168.0.0","srcport":40000,
        "dstip":"10.0.0.0","dstport":2222,"connections":3,"benign_excluded":false,"exclusion":null,
        "suppressed_before":7,"occurrence":"r:2"}"#)
}
fn with(mut m: Map, key: &str, value: &str) -> Map {
    m.insert(key.into(), parse(value));
    m
}
fn with_actor(key: &str, value: &str) -> Map {
    let mut m = read();
    let Some(Value::Object(a)) = m.get_mut("actor") else { panic!() };
    a.insert(key.into(), parse(value));
    m
}
fn code(route: &str, data: Map) -> &'static str {
    match project(&ASSET, &event(route, data)).unwrap() {
        Projection::EvidenceOnly(code) => {
            assert!(EVIDENCE_CODES.contains(&code), "{code}");
            code
        }
        Projection::Candidate(_) => "candidate",
    }
}
fn record(data: Map) -> Map {
    match project(&ASSET, &event("alert", data)).unwrap() {
        Projection::Candidate(m) => m,
        Projection::EvidenceOnly(code) => panic!("evidence only: {code}"),
    }
}
fn fact(r: &Map) -> Map {
    r.get("data").and_then(|d| d.get("canary")).and_then(Value::as_object).unwrap().clone()
}
fn has(m: &Map, want: &[(&str, &str)]) {
    for (k, v) in want {
        assert_eq!(m.get(*k).and_then(Value::as_str), Some(*v), "{k}");
    }
}

#[test]
fn valid_canary_events_become_typed_records() {
    assert!(DECODERS.contains(&canary::DECODER));
    let r = record(read());
    assert_eq!(r.get("decoder"), Some(&parse(r#"{"name":"spud-canary"}"#)));
    assert_eq!(r.get("location"), Some(&Value::from("spud-canary")));
    assert!(!r.contains_key("full_log") && !r.contains_key("rule"));
    assert_eq!(r.get("agent").and_then(|a| a.get("id")), Some(&Value::from("001")));
    let f = fact(&r);
    has(
        &f,
        &[
            ("kind", "honeyfile_touch"),
            ("canary_id", "hf-1"),
            ("label", "old_notes"),
            ("touch", "open"),
            ("observer", "audit"),
            ("exe", "/usr/bin/cat"),
            ("command", "cat"),
            ("pid", "501"),
            ("euid", "1000"),
            ("success", "true"),
            ("benign_excluded", "false"),
        ],
    );
    assert!(!f.contains_key("auid"), "an unknown id is left out");

    let r = record(removed());
    has(&fact(&r), &[("touch", "unlink"), ("observer", "inotify")]);
    assert!(!fact(&r).contains_key("exe"));

    let r = record(connect());
    let data = r.get("data").and_then(Value::as_object).unwrap().clone();
    has(&data, &[("srcip", "192.168.0.0"), ("dstip", "10.0.0.0")]);
    has(
        &fact(&r),
        &[("kind", "decoy_port_connect"), ("srcport", "40000"), ("dstport", "2222"), ("connections", "3"), ("suppressed_before", "7")],
    );
    // IPv6, and a public peer (a port reachable from outside is worth a case).
    record(with(with(connect(), "srcip", r#""fd00::9""#), "dstip", r#""fd00::5""#));
    record(with(connect(), "srcip", r#""203.0.113.9""#));
}

/// The negative fixtures: a declared backup, indexer, antivirus, or SpudGuard's own reading.
#[test]
fn benign_touches_are_evidence_and_never_candidates() {
    for class in canary::EXCLUSIONS {
        let benign = |m: Map| with(with(m, "benign_excluded", "true"), "exclusion", &format!("\"{class}\""));
        assert_eq!(code("retain_only", benign(read())), "canary_benign_excluded", "{class}");
        assert_eq!(code("retain_only", benign(connect())), "canary_benign_excluded", "{class}");
        // Benign and an alert at once: refused.
        assert_eq!(code("alert", benign(read())), "canary_shape");
        // Only a read by a named program is ever benign.
        assert_eq!(code("retain_only", benign(with(read(), "touch", r#""modify""#))), "canary_shape");
        assert_eq!(code("retain_only", benign(removed())), "canary_shape");
        assert_eq!(code("retain_only", benign(with_actor("exe", "null"))), "canary_shape");
    }
    // A metadata change nobody is named for: retained, and not called benign.
    assert_eq!(code("retain_only", with(removed(), "touch", r#""attrib""#)), "retain_only_route");
    // The flag and the class go together.
    assert_eq!(code("retain_only", with(read(), "benign_excluded", "true")), "canary_shape");
    assert_eq!(code("alert", with(read(), "exclusion", r#""backup""#)), "canary_shape");
    assert_eq!(code("retain_only", with(with(read(), "benign_excluded", "true"), "exclusion", r#""trusted""#)), "canary_shape");
}

#[test]
fn the_sequence_canary_stays_evidence() {
    assert_eq!(code("alert", Map::new()), "canary");
    assert_eq!(code("retain_only", map(r#"{"seq":4}"#)), "canary");
}

#[test]
fn malformed_oversized_and_spoofed_members_fail_closed() {
    let long = |n: usize| format!("\"{}\"", "a".repeat(n));
    // Every member is required, and no other is accepted.
    for base in [read(), removed(), connect()] {
        for key in base.keys().filter(|k| *k != "canary_kind") {
            let mut m = base.clone();
            m.remove(key);
            assert_eq!(code("alert", m), "canary_shape", "without {key}");
        }
        for extra in ["path", "content", "password", "payload", "banner", "secret", "full_log", "message"] {
            assert_eq!(code("alert", with(base.clone(), extra, r#""x""#)), "canary_shape", "{extra}");
        }
        for (key, value) in [
            ("canary_kind", r#""shell_login""#.to_owned()),
            ("canary_kind", "7".to_owned()),
            ("canary_id", long(49)),
            ("canary_id", r#""""#.to_owned()),
            ("canary_id", r#""a/b""#.to_owned()),
            ("canary_id", "\"caf\u{e9}\"".to_owned()),
            ("label", long(33)),
            ("label", r#""/etc/shadow""#.to_owned()),
            ("benign_excluded", r#""false""#.to_owned()),
            ("benign_excluded", "null".to_owned()),
            ("suppressed_before", "-1".to_owned()),
            ("suppressed_before", "1.5".to_owned()),
            ("occurrence", long(161)),
            ("occurrence", r#""a b""#.to_owned()),
        ] {
            assert_eq!(code("alert", with(base.clone(), key, &value)), "canary_shape", "{key}={value}");
        }
    }
    for (key, value) in [
        ("touch", r#""execute""#),
        ("observer", r#""fanotify""#),
        ("observer", r#""inotify""#),
        ("actor", "null"),
        ("actor", r#"{"exe":"/usr/bin/cat"}"#),
        ("success", r#""yes""#),
    ] {
        assert_eq!(code("alert", with(read(), key, value)), "canary_shape", "{key}={value}");
    }
    // inotify reports no read, and names nobody.
    assert_eq!(code("alert", with(removed(), "touch", r#""open""#)), "canary_shape");
    assert_eq!(code("alert", with(removed(), "actor", r#"{"exe":null,"comm":null,"pid":1,"uid":0,"euid":0,"auid":0}"#)), "canary_shape");
    for (key, value) in [
        ("exe", long(257)),
        ("exe", "\"/usr/bin/\\u202ecat\"".to_owned()),
        ("exe", "\"/usr/bin/a\\nb\"".to_owned()),
        ("comm", long(33)),
        ("pid", "-1".to_owned()),
        ("uid", "4294967296".to_owned()),
        ("euid", r#""0""#.to_owned()),
        ("cwd", r#""/root""#.to_owned()),
    ] {
        assert_eq!(code("alert", with_actor(key, &value)), "canary_shape", "{key}={value}");
    }
    for (key, value) in [
        ("srcip", r#""0.0.0.0""#),
        ("srcip", r#""0.1.2.3""#),
        ("srcip", r#""255.255.255.255""#),
        ("srcip", r#""224.0.0.1""#),
        ("srcip", r#""::""#),
        ("srcip", r#""::ffff:192.168.0.0""#),
        ("srcip", r#""198.51.100.050""#),
        ("srcip", r#""host.example""#),
        ("srcip", r#""fd00::9""#),
        ("srcip", "null"),
        // A decoy never listens on a wildcard or a public address.
        ("dstip", r#""0.0.0.0""#),
        ("dstip", r#""8.8.8.8""#),
        ("dstip", r#""172.32.0.1""#),
        ("dstip", r#""100.128.0.1""#),
        ("dstip", r#""169.254.1.1""#),
        ("srcport", "0"),
        ("srcport", "65536"),
        ("dstport", r#""2222""#),
        ("connections", "0"),
        ("connections", "4294967296"),
    ] {
        assert_eq!(code("alert", with(connect(), key, value)), "canary_shape", "{key}={value}");
    }
    let v6 = with(connect(), "srcip", r#""fd00::9""#);
    for dst in [r#""::""#, r#""2001:db8::1""#, r#""fe80::1""#, r#""FD00::5""#] {
        assert_eq!(code("alert", with(v6.clone(), "dstip", dst)), "canary_shape", "{dst}");
    }
    // A misshapen record is misshapen whatever its route.
    assert_eq!(code("retain_only", with(read(), "path", r#""/x""#)), "canary_shape");
}

proptest::proptest! {
    #[test]
    fn arbitrary_member_values_never_panic(
        key in proptest::sample::select(vec!["canary_kind", "canary_id", "label", "touch", "observer", "actor", "srcip", "dstip", "occurrence"]),
        value in ".{0,80}",
        port in proptest::prelude::any::<bool>(),
        alert in proptest::prelude::any::<bool>(),
    ) {
        let mut m = if port { connect() } else { read() };
        m.insert(key.into(), Value::from(value));
        let p = project(&ASSET, &event(if alert { "alert" } else { "retain_only" }, m)).unwrap();
        if let Projection::EvidenceOnly(code) = p {
            proptest::prop_assert!(EVIDENCE_CODES.contains(&code));
        }
    }
}
