//! Chaos and red-team checks of the feeds: hostile datagrams, recorded files, storage and DNS
//! documents, saved state and clocks. What must hold, whatever arrives: nothing panics or waits
//! without end, a refusal has a name, one sender or server cannot stop another, an event is one line
//! the manager accepts, and no clock erases or silently skips what is there. Every fixture is
//! synthetic.
#![forbid(unsafe_code)]
use proptest::prelude::*;
use proptest::test_runner::RngSeed;
use serde_json::json;
use spud_feeds::collect::{AuditSource, CollectConfig, Collector, Connector};
use spud_feeds::input::{Line, Reader};
use spud_feeds::output::{Appender, write_snapshot};
use spud_feeds::record::{self, Shape};
use spud_feeds::service::{Config, MAX_EVENT_LINE, Service, event_line};
use spud_feeds::state::{State, UdpTimes};
use spud_feeds::udp::{Admission, BUFFER_BYTES, Limits, Receiver, Verdict};
use spud_feeds::unifi::{self, Mapping, Options, Received, Site};
use spud_feeds::{cef, device_text, dns, nas};
use spud_ingest::native;
use spud_proto::{Value, strict};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::net::{IpAddr, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const STREAM: &str = "11111111111111111111111111111111";
const GATEWAY: &str = "192.0.2.1";
const FAKE: &str = "203.0.113.9";
const AT: &str = "2026-01-01T00:00:00+00:00";
const HEAD: &str = "CEF:0|Ubiquiti|UniFi Network|1|203|Blocked|5|";
const REAL: &str = "src=192.0.2.10 dst=198.51.100.2 spt=50022 dpt=443 proto=TCP";
/// Nothing here may take longer than this, in a debug build on a loaded machine.
const PROMPT: Duration = Duration::from_secs(20);

const CLOCKS: [f64; 12] = [
    f64::NEG_INFINITY,
    f64::MIN,
    i64::MIN as f64,
    -1.0,
    -0.0,
    0.0,
    1.0,
    4_102_444_800.0,
    4_102_444_801.0,
    i64::MAX as f64,
    f64::INFINITY,
    f64::NAN,
];

fn doc(v: &serde_json::Value) -> Value {
    strict::parse(v.to_string().as_bytes(), &strict::Limits::IMPORT).unwrap()
}
fn allowed() -> Vec<String> {
    vec![GATEWAY.to_owned()]
}
/// One message as the receiver would project it, checked as the manager would check it.
fn projected(raw: &[u8], mapping: Mapping) -> Result<unifi::Projected, &'static str> {
    let sources = allowed();
    let site = Site { stream: STREAM, allowed_sources: &sources };
    let row = Received { sequence: 1, received_at: AT, source_ip: GATEWAY, raw, sha256: None, canonical_json: None };
    let p = unifi::project_with(&row, &site, mapping, Options { device: true }).map_err(|e| e.code())?;
    native::validate_unifi(&Value::Object(p.event.clone())).unwrap();
    let line = event_line(&p.event).unwrap();
    assert!(line.len() <= MAX_EVENT_LINE + 1);
    let (last, body) = line.split_last().unwrap();
    assert_eq!(*last, b'\n');
    assert!(body.iter().all(|b| (0x20..=0x7e).contains(b)), "a control byte reached the event line");
    for value in unifi::device_record(&p.event, &p.device.identity).iter().flat_map(|r| r.values()) {
        assert!(!value.as_str().unwrap().chars().any(device_text::invisible), "{value:?}");
    }
    Ok(p)
}
fn message(head: &str, ext: &str) -> Vec<u8> {
    format!("<134>Jan  1 00:00:00 host1 {head}{ext}").into_bytes()
}
fn source_of(p: &unifi::Projected) -> Option<&str> {
    p.event.get("src_ip").and_then(Value::as_str)
}

// --- gateway messages ---------------------------------------------------------------------------

#[test]
fn a_malformed_header_is_refused_by_name() {
    let long = "x".repeat(cef::MAX_HEADER_FIELD_BYTES + 1);
    for head in [
        "",
        "CEF",
        "CEF:",
        "cef:0|Ubiquiti|UniFi Network|1|203|N|5|",
        "CEF:0|Ubiquiti|UniFi Network|1|203|N|5",
        "CEF:0|Ubiquiti|UniFi Network|1|203|N|",
        "CEF:0||UniFi Network|1|203|N|5|",
        "CEF:0|Ubiquiti|UniFi Network|1||N|5|",
        "CEF:0|Other|UniFi Network|1|203|N|5|",
        "CEF:0|Ubiquiti|UniFi Network\u{202e}|1|203|N|5|",
        "CEF:0|Ubiquiti |UniFi Network|1|203|N|5|",
        // An escaped separator ends no field: one field short, and the wrong vendor.
        "CEF:0|Ubiquiti|UniFi Network|1|203|N\\|5|",
        "CEF:0|Ubiquiti\\|UniFi Network|1|203|N|5|x|",
        // Escapes the header does not have, and a backslash with nothing after it.
        "CEF:0|Ubiquiti|UniFi Network|1|203|N\\n|5|",
        "CEF:0|Ubiquiti|UniFi Network|1|203|N\\=|5|",
        "CEF:0|Ubiquiti|UniFi Network|1|203|N\\",
        // Line breaks and controls.
        "CEF:0|Ubiquiti|UniFi Network|1|203|N\n|5|",
        "CEF:0|Ubiquiti|UniFi Network|1|203|N\r|5|",
        "CEF:0|Ubiquiti|UniFi Network|1|203|N\0|5|",
        "CEF:0|Ubiquiti|UniFi Network|1|203|N\u{1b}[0m|5|",
        "CEF:0|Ubiquiti|UniFi Network|1|203|N\u{7f}|5|",
        &format!("CEF:0|Ubiquiti|UniFi Network|1|203|{long}|5|"),
    ] {
        let code = cef::parse(&format!("{head}{REAL}")).unwrap_err().code();
        assert!(cef::CODES.contains(&code), "{head:?}: {code}");
        assert!(projected(&message(head, REAL), Mapping::V2).is_err(), "{head:?}");
    }
    // A separator and a backslash escaped as they should be are only text in the name.
    let parsed = cef::parse(&format!("CEF:0|Ubiquiti|UniFi Network|1|203|a\\|b\\\\|5|{REAL}")).unwrap();
    assert_eq!(parsed.name, "a|b\\");
    assert_eq!((parsed.device_event_class_id.as_str(), parsed.source_severity.as_str()), ("203", "5"));
    assert!(projected(&message(HEAD, REAL), Mapping::V1).is_ok() && projected(&message(HEAD, REAL), Mapping::V2).is_ok());
}

#[test]
fn a_malformed_extension_is_refused_by_name() {
    let start = Instant::now();
    let many: String = (0..=cef::MAX_EXTENSION_FIELDS).map(|n| format!("k{n}=v ")).collect();
    for ext in [
        "=".to_owned(),
        "src".into(),
        "src==192.0.2.1".into(),
        "src=a=b".into(),
        "1src=a".into(),
        "s\u{e9}c=a".into(),
        "src=a\\".into(),
        "src=a\\x".into(),
        "src=a\\|".into(),
        // A line break is white space, as in the older reader: it can end a value, never hide a repeat.
        "src=192.0.2.1\nsrc=203.0.113.9".into(),
        "src=192.0.2.1\r\nsrc=203.0.113.9".into(),
        "src=a\u{b}b".into(),
        "src=a\0b".into(),
        "src=\u{1b}]0;t\u{7}".into(),
        "src=192.0.2.1 src=192.0.2.1".into(),
        "src=192.0.2.1\tsrc=203.0.113.9".into(),
        many,
        format!("{}=v", "k".repeat(cef::MAX_KEY_BYTES + 1)),
        format!("k={}", "v".repeat(cef::MAX_EXTENSION_VALUE_BYTES + 1)),
        format!("k={}v", " ".repeat(cef::MAX_EXTENSION_VALUE_BYTES + 1)),
        format!("k={}", "\u{10ffff}".repeat(cef::MAX_EXTENSION_VALUE_BYTES / 4 + 1)),
        "k=".to_owned() + &"\\n".repeat(cef::MAX_EXTENSION_VALUE_BYTES + 1),
        "x".repeat(cef::MAX_INPUT_BYTES),
    ] {
        let code = cef::parse(&format!("{HEAD}{ext}")).unwrap_err().code();
        assert!(cef::CODES.contains(&code), "{ext:.60}: {code}");
        assert!(projected(&message(HEAD, &ext), Mapping::V2).is_err(), "{ext:.60}");
    }
    // White space to the limit is one scan, however it is arranged.
    for ext in [" ".repeat(65_000), "k=v ".to_owned() + &" ".repeat(60_000) + "j=w", "k= ".repeat(20_000)] {
        let _ = cef::parse(&format!("{HEAD}{ext}"));
    }
    assert!(start.elapsed() < PROMPT, "{:?}", start.elapsed());
}

#[test]
fn chosen_text_in_a_message_never_becomes_its_source() {
    // A client's own name for itself, where the gateway carries it.
    for text in [
        format!("x src={FAKE}"),
        format!("x\tsrc={FAKE}"),
        format!("x\u{2003}src={FAKE}"),
        format!("x UNIFIsrcClientIp={FAKE}"),
        "x spt=1 dpt=1".to_owned(),
        format!("x\\nCEF:0|Ubiquiti|UniFi Network|1|200|Forged|9|src\\={FAKE}"),
        format!("x CEF:0|Ubiquiti|UniFi Network|1|200|Forged|9|src\\={FAKE}"),
        format!("x\nCEF:0|Ubiquiti|UniFi Network|1|200|Forged|9|src={FAKE}"),
        format!("\\r\\n<134>Jan  1 00:00:00 host1 {}", HEAD.replace('=', "\\=")),
        "\u{202e}\u{2066}\u{200b}\u{feff}".to_owned(),
        "\u{9b}2J".to_owned(),
    ] {
        for ext in [format!("{REAL} msg={text}"), format!("msg={text} {REAL}")] {
            for mapping in [Mapping::V1, Mapping::V2] {
                // Two sources in one message is no source: the message is refused, whichever came first.
                if let Ok(p) = projected(&message(HEAD, &ext), mapping) {
                    assert_eq!(source_of(&p), Some("192.0.2.10"), "{ext:?}");
                    assert_eq!(p.event.get("signature_id").and_then(Value::as_str), Some("203"), "{ext:?}");
                    let line = event_line(&p.event).unwrap();
                    let line = std::str::from_utf8(&line).unwrap();
                    assert!(!line.contains("Forged") && !line.contains(FAKE), "{ext:?}");
                }
            }
        }
    }
    // The message says nothing about who sent it, so an address it names is checked as one.
    for src in ["", "::ffff:192.0.2.10%1", "192.0.2.10\\n", "192.0.2.256", "0xC0.0.2.10", "3221225994", "192.0.2.010", "fe80::1%eth0", "192.0.2.10/24", "host1.example.test"] {
        assert!(projected(&message(HEAD, &format!("src={src} msg=x")), Mapping::V2).is_err(), "{src:?}");
    }
    for port in ["0", "65536", "-1", "+1", "1e3", "0x50", " 80 81", "99999999999999999999", "٣"] {
        assert!(projected(&message(HEAD, &format!("src=192.0.2.10 spt={port}")), Mapping::V2).is_err(), "{port:?}");
    }
    for class in ["00", "-1", "203a", "12345678901", "\u{661}", "2 03"] {
        assert!(projected(&message(&HEAD.replace("203", class), REAL), Mapping::V2).is_err(), "{class:?}");
    }
    for severity in ["11", "-1", "high", "", "5.0"] {
        assert!(projected(&message(&HEAD.replace("|5|", &format!("|{severity}|")), REAL), Mapping::V2).is_err(), "{severity:?}");
    }
}

#[test]
fn a_devices_chosen_name_is_shown_clean_and_short() {
    let head = HEAD.replace("203", "400");
    for name in ["a\u{202e}b", "\u{200b}", "\u{9b}2J\u{9d}0;x\u{9c}", "a\\nb", "\u{feff}\u{e0041}", &"\u{1f600}".repeat(2_000)] {
        let ext = format!("src=192.0.2.10 UNIFIclientMac=02:00:5e:00:53:01 UNIFIconnectedToDeviceName={name}");
        let p = projected(&message(&head, &ext), Mapping::V2).unwrap();
        let shown = p.device.identity.get("attached_now_name").unwrap_or("");
        assert!(shown.chars().count() <= unifi::MAX_DEVICE_NAME_CHARS, "{name:?}");
        assert!(!shown.chars().any(device_text::invisible), "{name:?}: {shown:?}");
        assert_eq!(p.device.identity.get("client_mac"), Some("02:00:5e:00:53:01"));
    }
}

#[test]
fn a_row_with_a_bad_number_time_sender_or_digest_is_refused() {
    let sources = allowed();
    let raw = message(HEAD, REAL);
    let site = Site { stream: STREAM, allowed_sources: &sources };
    let row = Received { sequence: 1, received_at: AT, source_ip: GATEWAY, raw: &raw, sha256: None, canonical_json: None };
    assert!(unifi::project(&row, &site).is_ok());
    for sequence in [0, -1, i64::MIN] {
        assert!(unifi::project(&Received { sequence, ..row }, &site).is_err());
    }
    for source_ip in ["", "192.0.2.2", "192.0.2.1 ", "::ffff:192.0.2.1", "192.0.2.1\0", "192.0.2.01"] {
        assert!(unifi::project(&Received { source_ip, ..row }, &site).is_err(), "{source_ip:?}");
    }
    for received_at in [
        "",
        "now",
        "2026-01-01T00:00:00",
        "1969-12-31T23:59:59+00:00",
        "2100-01-01T00:00:01+00:00",
        "9999-12-31T23:59:59+00:00",
        "0001-01-01T00:00:00+14:00",
        "2026-02-30T00:00:00+00:00",
        "2026-01-01T00:00:00+99:99",
        "2026-01-01T00:00:00+00:00\n",
        "2026-01-01T00:00:00.\u{661}+00:00",
        &"2".repeat(10_000),
    ] {
        assert!(unifi::project(&Received { received_at, ..row }, &site).is_err(), "{received_at:.40}");
    }
    for raw in [&b""[..], b"CEF:", b"\xff\xfe", &vec![b'x'; unifi::MAX_RAW_BYTES + 1], &vec![0; unifi::MAX_RAW_BYTES]] {
        assert!(unifi::project(&Received { raw, ..row }, &site).is_err());
    }
    // `CEF:` further in than the receiver looks.
    let far = [vec![b' '; unifi::MAX_CEF_OFFSET + 1], raw.clone()].concat();
    assert!(unifi::project(&Received { raw: &far, ..row }, &site).is_err());
    // What a recorded row claims of itself is checked, never trusted.
    for sha256 in ["", "0", &"0".repeat(64), &"F".repeat(64), &"z".repeat(64)] {
        assert!(unifi::project(&Received { sha256: Some(sha256), ..row }, &site).is_err());
    }
    for canonical_json in ["", "{}", "[]", "{\"a\":1,\"a\":1}", &"[".repeat(100_000), &"\u{202e}".repeat(1_000_001)] {
        assert!(unifi::project(&Received { canonical_json: Some(canonical_json), ..row }, &site).is_err());
    }
    for stream in ["", "1", &"G".repeat(32), &"1".repeat(33)] {
        assert!(unifi::project(&row, &Site { stream, allowed_sources: &sources }).is_err());
    }
}

const PIECES: [&str; 24] = [
    "|", "\\|", "\\", "\\\\", "=", "\\=", "\\n", "\n", "\r", "\0", "\u{1b}[0m", "\u{202e}", "\u{2028}", " ", "\t", "src=", "src=192.0.2.10",
    " src=203.0.113.9", "msg=x", "CEF:0|", "Ubiquiti|UniFi Network|1|", "203|N|5|", "UNIFIclientMac=02:00:5e:00:53:01", "a",
];

proptest! {
    #![proptest_config(ProptestConfig { cases: 2_000, rng_seed: RngSeed::Fixed(0x19E), failure_persistence: None, ..ProptestConfig::default() })]

    /// Pieces of the grammar in any order, and bytes of any kind: read or refused by name.
    #[test]
    fn no_message_stops_the_reader(
        pieces in prop::collection::vec(prop::sample::select(PIECES.to_vec()), 0..30),
        raw in prop::collection::vec(any::<u8>(), 0..400),
        s in any::<String>(),
    ) {
        let built = pieces.concat();
        for text in [built.clone(), format!("{HEAD}{built}"), format!("{HEAD}{REAL} msg={built}"), s.clone(), format!("{HEAD}msg={s} {REAL}")] {
            if let Err(e) = cef::parse(&text) {
                prop_assert!(cef::CODES.contains(&e.code()), "{}", e.code());
            }
            for mapping in [Mapping::V1, Mapping::V2] {
                if let Ok(p) = projected(text.as_bytes(), mapping) && text.contains(REAL) {
                    prop_assert_eq!(source_of(&p), Some("192.0.2.10"), "{:?}", text);
                }
            }
        }
        let _ = projected(&raw, Mapping::V2);
        for shape in [Shape::Recorded, Shape::ReceiverRow] {
            for line in [raw.as_slice(), s.as_bytes()] {
                if let Err(e) = record::gateway(line, shape) {
                    prop_assert!(record::CODES.contains(&e.code()), "{}", e.code());
                }
            }
        }
        let _ = record::document(&raw, record::MAX_NAS_LINE);
        prop_assert!(!device_text::clean(&s, 40).chars().any(device_text::invisible));
        prop_assert!(device_text::clean(&s, 40).chars().count() <= 40);
    }
}

// --- recorded lines, storage and DNS documents -------------------------------------------------

#[test]
fn a_recorded_line_that_is_a_bomb_or_not_base64_is_refused() {
    let start = Instant::now();
    let row = |b64: &str| json!({"received_at": AT, "source_ip": GATEWAY, "raw_b64": b64}).to_string();
    let code = |line: &str| record::gateway(line.as_bytes(), Shape::Recorded).map(|g| g.raw.len()).map_err(|e| e.code());
    assert_eq!(code(&row("YQ==")), Ok(1));
    for b64 in ["YQ", "YQ=", "YQ==\n", "YQ==YQ==", "!", "YR==", "\u{202e}", "-_-_"] {
        assert_eq!(code(&row(b64)), Err("invalid_row"), "{b64:?}");
    }
    assert_eq!(code(&row(&"A".repeat(record::MAX_RAW_B64 + 4))), Err("invalid_raw"));
    let bombs = [
        "[".repeat(300_000),
        "{\"a\":".repeat(60_000),
        format!("{{\"received_at\":{}{}}}", "[".repeat(33), "]".repeat(33)),
        row("YQ==").replace('}', ",\"raw_b64\":\"\"}"),
        row("YQ==") + &row("YQ=="),
        row("YQ==") + "\n" + &row("YQ=="),
        "\u{feff}".to_owned() + &row("YQ=="),
        " ".repeat(record::MAX_UNIFI_LINE + 1),
        "{\"received_at\":1e999}".into(),
    ];
    for line in &bombs {
        assert_eq!(code(line), Err("line_not_json"), "{line:.40}");
        assert!(record::document(line.as_bytes(), record::MAX_DNS_LINE).is_err());
    }
    for line in [row("YQ==").replace(AT, "x\\u0000"), json!({"received_at": 1, "source_ip": GATEWAY, "raw_b64": ""}).to_string(), json!({}).to_string(), "[]".into()] {
        let g = record::gateway(line.as_bytes(), Shape::Recorded);
        assert!(g.is_err() || unifi::received_time(&g.unwrap().received_at).is_err(), "{line}");
        assert!(record::document(line.as_bytes(), record::MAX_DNS_LINE).is_err());
    }
    assert!(start.elapsed() < PROMPT, "{:?}", start.elapsed());
}

const NAS: &str = "nas-a.example.test";

fn nas_event(time: i64) -> Value {
    let metadata = doc(&json!({"audit_id": "a1", "message_timestamp": time, "event": "ESCALATION", "success": true, "service": "SYSTEM"}));
    Value::Object(nas::project(&Value::from(NAS), &metadata, &Value::from(0), &[NAS.to_owned()]).unwrap())
}
fn nas_summary(at: i64) -> Value {
    doc(&json!({"schema_version": 1, "generated_at": at, "collection_generated_at": at, "records": 1, "pending_investigations": 0,
        "counters": {}, "sources": [], "response_enabled": false,
        "admission": {"status": "disabled", "last_success": null, "accepted_events": 0, "errors": 0}}))
}
fn dns_summary(at: i64) -> serde_json::Value {
    json!({"schema_version": 1, "generated_at": at, "status": "current", "last_success": null, "inventory_status": "unavailable",
        "inventory_last_success": null, "source": "dns-server-readonly-metadata", "source_transport": "pinned_ssh",
        "timestamp_basis": "producer_utc_claim", "endpoint_authenticated": false, "response_enabled": false, "domains_collected": false,
        "answers_collected": false, "retained_records": 0, "database_bytes": 0, "counters": {}, "window_seconds": 900, "window_records": 0,
        "window_limit": 10000, "window_truncated": false, "devices": [], "devices_truncated": false, "identity_meaning": dns::MEANING})
}
fn publish_dns(summary: &serde_json::Value, cases: serde_json::Value, now: f64) -> Result<dns::Publication, &'static str> {
    let payload = doc(&json!({"summary": summary, "cases": cases}));
    dns::publish(&payload, "site-a", "dns-server-readonly-metadata", now).map_err(|e| e.code())
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 48, rng_seed: RngSeed::Fixed(0x28b), failure_persistence: None, ..ProptestConfig::default()
    })]

    #[test]
    fn storage_and_dns_preserve_fresh_snapshots_at_millisecond_boundaries(
        generated in 5i64..=4_102_444_649,
        elapsed_ms in prop::sample::select(vec![-5_001i64, -5_000, -4_999, 149_999, 150_000, 150_001]),
    ) {
        let now = generated as f64 + elapsed_ms as f64 / 1_000.0;
        let storage = nas_summary(generated);
        let dns = dns_summary(generated);
        let health = nas::publish(&storage, &[NAS.to_owned()], now).map_err(|e| e.code());
        let picture = publish_dns(&dns, json!([]), now).map(|p| p.snapshot);
        if (-5_000..=150_000).contains(&elapsed_ms) {
            prop_assert_eq!(health, Ok(spud_proto::canonical::to_vec(&storage)));
            prop_assert_eq!(picture, Ok(spud_proto::canonical::to_vec(&doc(&dns))));
        } else {
            prop_assert_eq!(health, Err("nas_publication_stale"));
            prop_assert_eq!(picture, Err("dns_publication_stale"));
        }
    }
}

#[test]
fn a_clock_out_of_step_never_admits_a_future_event_or_a_stale_picture() {
    const T: i64 = 1_800_000_000;
    let endpoints = [NAS.to_owned()];
    let events = Value::Array(vec![nas_event(T)]);
    let (summary, dns) = (nas_summary(T), dns_summary(T));
    for now in CLOCKS {
        assert!(nas::admit(&events, &endpoints, now).is_err() || now >= T as f64, "{now}");
        assert_eq!(nas::publish(&summary, &endpoints, now).map_err(|e| e.code()), Err("nas_publication_stale"), "{now}");
        assert_eq!(publish_dns(&dns, json!([]), now).unwrap_err(), "dns_publication_stale", "{now}");
    }
    // Two hours back, a day on, and either side of the tolerance.
    for (step, event, picture) in [(-7_200, false, false), (-6, false, false), (-5, true, true), (0, true, true), (150, true, true), (151, true, false), (86_400, true, false)] {
        let now = (T + step) as f64;
        assert_eq!(nas::admit(&events, &endpoints, now).is_ok(), event, "{step}");
        assert_eq!(nas::publish(&summary, &endpoints, now).is_ok(), picture, "{step}");
        assert_eq!(publish_dns(&dns, json!([]), now).is_ok(), picture, "{step}");
    }
    // A picture that says its own times are later than itself.
    let mut future = dns.clone();
    future["last_success"] = json!(T + 6);
    assert!(publish_dns(&future, json!([]), T as f64).is_err());
}

#[test]
fn a_hostile_document_is_refused_whole() {
    const T: i64 = 1_800_000_000;
    let endpoints = [NAS.to_owned()];
    let many = Value::Array(vec![nas_event(T); nas::MAX_BATCH + 1]);
    assert_eq!(nas::admit(&many, &endpoints, T as f64).unwrap_err().code(), "nas_batch_limit");
    // One event changed by one member spoils its batch.
    for (member, value) in [("event_id", Value::from("evt-x")), ("detector_severity", Value::from("critical")), ("observed_at", Value::from(T + 1)), ("action", Value::from("block")), ("src_ip", Value::from(FAKE)), ("extra", Value::Null)] {
        let mut bad = nas_event(T);
        bad.as_object_mut().unwrap().insert(member.into(), value);
        assert!(nas::admit(&Value::Array(vec![nas_event(T), bad]), &endpoints, T as f64).is_err(), "{member}");
    }
    let empty = nas::admit(&Value::Array(vec![nas_event(T)]), &["nas-b.example.test".to_owned()], T as f64);
    assert!(empty.is_err(), "another server's event");
    for name in ["", "A B", "A\n", "A\u{202e}", "A\0", &"A".repeat(129)] {
        let metadata = doc(&json!({"audit_id": null, "message_timestamp": T, "event": name, "success": false, "service": "SYSTEM"}));
        assert!(nas::project(&Value::from(NAS), &metadata, &Value::from(0), &endpoints).is_err(), "{name:?}");
    }
    // Every member of the DNS picture set to what it is not.
    let good = dns_summary(T);
    assert!(publish_dns(&good, json!([]), T as f64).is_ok());
    let deep: serde_json::Value = (0..40).fold(json!(1), |v, _| json!([v]));
    for key in good.as_object().unwrap().keys() {
        for value in [json!("\u{202e}"), deep.clone(), json!(-1), json!(1e300), json!({"a": "\u{0}"}), json!([json!({})])] {
            let mut bad = good.clone();
            bad[key] = value;
            assert!(publish_dns(&bad, json!([]), T as f64).is_err(), "{key}");
        }
        let mut short = good.clone();
        short.as_object_mut().unwrap().remove(key);
        assert!(publish_dns(&short, json!([]), T as f64).is_err(), "{key}");
    }
    for cases in [json!(vec![json!({}); dns::MAX_CASES + 1]), json!([1]), json!({}), json!([deep])] {
        assert!(publish_dns(&good, cases, T as f64).is_err());
    }
    let mut flood = good.clone();
    flood["devices"] = json!(vec![json!({}); dns::MAX_DEVICES + 1]);
    assert!(publish_dns(&flood, json!([]), T as f64).is_err());
}

// --- datagrams ---------------------------------------------------------------------------------

#[test]
fn a_flood_from_strangers_takes_nothing_from_the_gateway_at_any_clock() {
    let gateway: IpAddr = GATEWAY.parse().unwrap();
    let mut a = Admission::new(&[gateway], &Limits { rate_per_second: 5, burst: 10 });
    let clocks = [0, u64::MAX, 0, 1, u64::MAX - 1, 60_000, 59_999, 1 << 63, 0];
    for n in 0..200_000_u64 {
        let stranger = IpAddr::from([203, 0, 113, (n % 256) as u8]);
        let now = clocks[(n % clocks.len() as u64) as usize];
        assert_eq!(a.admit(stranger, (n % 70_000) as usize, now), Verdict::Drop);
        let _ = a.recent(now);
    }
    assert_eq!((a.counts.source_not_allowed, a.counts.accepted), (200_000, 0));
    // The gateway's own ten are all there, at a clock before any of those.
    for _ in 0..10 {
        assert_eq!(a.admit(gateway, 100, 0), Verdict::Accept);
    }
    assert_eq!(a.admit(gateway, 100, 0), Verdict::Drop);
    // A clock that goes back gives nothing, and never more than the burst when it comes on again.
    assert_eq!(a.admit(gateway, 100, 0), Verdict::Drop);
    let accepted = (0..1_000).filter(|_| a.admit(gateway, 100, u64::MAX) == Verdict::Accept).count();
    assert_eq!(accepted, 10);
    for len in [0, BUFFER_BYTES, usize::MAX] {
        a.admit(gateway, len, 0);
        assert_eq!(a.admit(gateway, len, u64::MAX), Verdict::Drop);
    }
    let c = a.counts;
    assert_eq!(c.accepted + c.source_not_allowed + c.rate_limited + c.datagram_too_large + c.empty_datagram, c.datagrams);
}

#[test]
fn an_empty_receiver_waits_no_longer_than_it_was_told() {
    let start = Instant::now();
    let mut receiver = Receiver::bind("127.0.0.1:0".parse().unwrap(), Duration::ZERO).unwrap();
    for wait in [Duration::ZERO, Duration::from_millis(1), Duration::from_millis(20)] {
        receiver.set_wait(wait).unwrap();
        assert!(receiver.recv().unwrap().is_none());
    }
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.send_to(&[], receiver.local_addr().unwrap()).unwrap();
    sender.send_to(&[0; 65_507], receiver.local_addr().unwrap()).unwrap();
    receiver.set_wait(Duration::from_secs(2)).unwrap();
    assert_eq!(receiver.recv().unwrap().unwrap().1.len(), 0);
    assert_eq!(receiver.recv().unwrap().unwrap().1.len(), 65_507);
    assert!(start.elapsed() < PROMPT);
}

struct Dirs {
    _root: tempfile::TempDir,
    state: PathBuf,
    out: PathBuf,
    input: PathBuf,
}
fn dirs() -> Dirs {
    let root = tempfile::tempdir().unwrap();
    let [state, out, input] = ["state", "out", "in"].map(|n| root.path().join(n));
    for d in [&state, &out, &input] {
        std::fs::create_dir(d).unwrap();
    }
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    Dirs { state, out, input, _root: root }
}
fn config(d: &Dirs, unifi: serde_json::Value) -> Config {
    let cfg = json!({"state_dir": d.state, "output_dir": d.out, "max_output_file_bytes": 1_048_576, "keep_rotated_files": 3,
        "health_interval_secs": 5, "poll_interval_ms": 50, "unifi": unifi});
    // As the program reads it at start: an optional output that cannot work is off, not fatal.
    let path = d.input.join("config.json");
    std::fs::write(&path, cfg.to_string()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    Config::load_for_start(&path).unwrap()
}
fn udp() -> serde_json::Value {
    json!({"bind": "127.0.0.1:0", "stream": STREAM, "rate_per_second": 1_000, "burst": 1_000})
}
fn file(path: &Path) -> serde_json::Value {
    json!({"name": "recorded", "path": path, "shape": "recorded", "stream": "2".repeat(32)})
}
fn events(d: &Dirs) -> Vec<Value> {
    let data = std::fs::read(d.out.join("unifi.jsonl")).unwrap();
    assert!(data.is_empty() || data.ends_with(b"\n"));
    let lines = data.split(|b| *b == b'\n').filter(|l| !l.is_empty());
    lines
        .map(|l| {
            let v = strict::parse(l, &strict::Limits::EVENT).unwrap();
            native::validate_for_admission(&v, "unifi-cef-v1", &[], 4e9).unwrap();
            v
        })
        .collect()
}

#[test]
fn a_flood_of_forged_datagrams_leaves_the_service_running_and_every_real_one_written() {
    let start = Instant::now();
    let d = dirs();
    // The site's gateway is 127.0.0.1 here; a stranger on the same segment is 127.0.0.2.
    let mut service = Service::open(config(&d, json!({"allowed_sources": ["127.0.0.1"], "udp": udp()}))).unwrap();
    let to = service.udp_addr().unwrap();
    let gateway = UdpSocket::bind("127.0.0.1:0").unwrap();
    let stranger = UdpSocket::bind("127.0.0.2:0").unwrap();
    let hostile: Vec<Vec<u8>> = vec![
        message(HEAD, &format!("src={FAKE} msg=forged")),
        vec![],
        vec![0; 1_024],
        vec![0xff; 1_024],
        b"CEF:".to_vec(),
        message(HEAD, "src=a=b"),
        message("CEF:0|Ubiquiti\\|", REAL),
        message(HEAD, &format!("{REAL} msg=x src={FAKE}")),
    ];
    let mut sent = 0;
    for round in 0..20 {
        for raw in &hostile {
            stranger.send_to(raw, to).unwrap();
            sent += 1;
        }
        // The same from the gateway's own address: all but the first are refused.
        for raw in hostile.iter().skip(1) {
            gateway.send_to(raw, to).unwrap();
            sent += 1;
        }
        let real = message(HEAD, &format!("src=192.0.2.{round} dst=198.51.100.2 spt=1 dpt=443 proto=TCP msg=a\\nb\u{202e}"));
        gateway.send_to(&real, to).unwrap();
        sent += 1;
        while service.step().unwrap() {}
    }
    let udp = service.health("running").udp.unwrap().receive;
    assert_eq!(udp.datagrams, sent);
    assert_eq!(udp.source_not_allowed, 20 * hostile.len() as u64);
    assert_eq!((udp.empty_datagram, udp.rate_limited, udp.receive_errors), (20, 0, 0));
    let sources: BTreeSet<String> =
        events(&d).iter().map(|e| e.get("src_ip").and_then(Value::as_str).unwrap().to_owned()).collect();
    assert_eq!(sources, (0..20).map(|n| format!("192.0.2.{n}")).collect());
    assert!(start.elapsed() < PROMPT, "{:?}", start.elapsed());
}

// --- files the service is pointed at ----------------------------------------------------------

#[test]
fn a_long_torn_cut_or_replaced_input_is_read_in_bounds() {
    let d = dirs();
    let path = d.input.join("in");
    let mut f = std::fs::File::create(&path).unwrap();
    // A line of 40 MiB with no end, then an end, then a good one and half of another.
    for _ in 0..40 {
        f.write_all(&vec![b'x'; 1 << 20]).unwrap();
    }
    f.write_all(b"\ngood\n\0\xff\x1b[2J\n\nhalf").unwrap();
    let mut reader = Reader::new(&path, 1_024, None);
    let mut lines = Vec::new();
    let start = Instant::now();
    for _ in 0..200 {
        lines.extend(reader.poll(16, 1 << 20).unwrap());
    }
    assert_eq!(lines, [Line::TooLong, Line::Text(b"good".to_vec()), Line::Text(b"\0\xff\x1b[2J".to_vec()), Line::Text(vec![])]);
    assert!(start.elapsed() < PROMPT, "{:?}", start.elapsed());
    // Cut to nothing and written again, then replaced: read from its start, and counted.
    f.set_len(0).unwrap();
    std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(b"again\n").unwrap();
    assert_eq!(reader.poll(16, 1 << 20).unwrap(), [Line::Text(b"again".to_vec())]);
    assert_eq!(reader.counts().truncated, 1);
    std::fs::rename(&path, d.input.join("old")).unwrap();
    std::fs::write(&path, b"new\n").unwrap();
    let mut lines = Vec::new();
    for _ in 0..4 {
        lines.extend(reader.poll(16, 1 << 20).unwrap());
    }
    assert_eq!(lines, [Line::Text(b"new".to_vec())]);
}

/// Puts something that is not a file at a path.
type Make = fn(&Path);

fn mkfifo(path: &Path) {
    assert!(std::process::Command::new("/usr/bin/mkfifo").arg(path).status().unwrap().success());
}

#[test]
fn an_input_that_is_not_a_file_is_refused_at_once() {
    let start = Instant::now();
    let d = dirs();
    std::fs::write(d.input.join("real"), b"x\n").unwrap();
    let make: [(&str, Make); 5] = [
        ("fifo", mkfifo),
        ("link", |p| std::os::unix::fs::symlink(p.with_file_name("real"), p).unwrap()),
        ("loop", |p| std::os::unix::fs::symlink(p, p).unwrap()),
        ("dir", |p| std::fs::create_dir(p).unwrap()),
        ("device", |p| std::os::unix::fs::symlink("/dev/zero", p).unwrap()),
    ];
    for (name, make) in make {
        let path = d.input.join(name);
        make(&path);
        assert!(Reader::new(&path, 1_024, None).poll(16, 1 << 20).is_err(), "{name}");
        let cfg = config(&d, json!({"allowed_sources": [GATEWAY], "files": [file(&path)]}));
        assert_eq!(Service::open(cfg).unwrap().step(), Err("input_read_failed"), "{name}");
    }
    assert!(start.elapsed() < PROMPT, "{:?}", start.elapsed());
}

#[test]
fn an_output_that_is_not_our_own_file_is_refused_and_left_as_it_was() {
    let start = Instant::now();
    let d = dirs();
    let victim = d.input.join("victim");
    std::fs::write(&victim, b"unfinished").unwrap();
    let make: [(&str, Make); 5] = [
        ("fifo", mkfifo),
        ("link", |p| std::os::unix::fs::symlink("../in/victim", p).unwrap()),
        ("hard", |p| std::fs::hard_link(p.with_file_name("../in/victim"), p).unwrap()),
        ("dir", |p| std::fs::create_dir(p).unwrap()),
        ("full", |p| std::os::unix::fs::symlink("/dev/full", p).unwrap()),
    ];
    for (name, make) in make {
        let path = d.out.join(name);
        make(&path);
        assert!(Appender::open(&path, 1 << 20, 2).is_err(), "{name}");
        assert!(write_snapshot(&path, b"{}").is_err(), "{name}");
        std::fs::rename(&path, d.out.join("unifi.jsonl")).unwrap();
        assert!(Service::open(config(&d, json!({"allowed_sources": [GATEWAY], "udp": udp()}))).is_err(), "{name}");
        assert_eq!(std::fs::read(&victim).unwrap(), b"unfinished", "{name}");
        let left = d.out.join("unifi.jsonl");
        std::fs::remove_file(&left).or_else(|_| std::fs::remove_dir(&left)).unwrap();
    }
    // A line is one line: what is not is refused before anything is written.
    let path = d.out.join("ok");
    let mut out = Appender::open(&path, 1 << 20, 2).unwrap();
    for line in [&b""[..], b"x", b"a\nb\n", b"\n\n", &vec![b'x'; (1 << 20) + 1]] {
        assert_eq!(out.append(line), Err("output_line_invalid"));
    }
    out.append(b"a\n").unwrap();
    out.sync().unwrap();
    drop(out);
    // A crash half way through a line: the half is cut off, the whole lines stay.
    std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(b"half\0").unwrap();
    let mut out = Appender::open(&path, 1 << 20, 2).unwrap();
    assert_eq!(out.counts().unfinished_tail_removed, 1);
    out.append(b"b\n").unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"a\nb\n");
    assert!(start.elapsed() < PROMPT, "{:?}", start.elapsed());
}

#[test]
fn damaged_saved_places_stop_the_start_and_are_not_overwritten() {
    let d = dirs();
    let path = d.state.join("state.json");
    let open = || Service::open(config(&d, json!({"allowed_sources": [GATEWAY], "udp": udp()}))).map(drop);
    open().unwrap();
    let good = json!({"format": "spudguard.feeds-state", "version": 1, "inputs": {}, "reserved": {STREAM: 7}}).to_string();
    let write = |bytes: &[u8], mode| {
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    write(good.as_bytes(), 0o600);
    open().unwrap();
    let mut damaged: Vec<Vec<u8>> = (0..good.len()).map(|n| good.as_bytes()[..n].to_vec()).collect();
    damaged.extend([
        vec![0; 512],
        vec![b' '; 65 * 1024],
        "[".repeat(60_000).into(),
        good.replace(":7", ":-1").into(),
        good.replace(":7", ":9223372036854775808").into(),
        good.replace("\"version\":1", "\"version\":2").into(),
        good.replace("\"inputs\":{}", "\"inputs\":{},\"more\":1").into(),
        (good.clone() + &good).into(),
    ]);
    for bytes in damaged {
        write(&bytes, 0o600);
        assert!(State::load(&path).is_err(), "{:.60}", String::from_utf8_lossy(&bytes));
        assert_eq!(open(), Err("state_file_invalid"));
        assert_eq!(std::fs::read(&path).unwrap(), bytes, "kept for whoever looks");
    }
    for mode in [0o644, 0o660, 0o666] {
        write(good.as_bytes(), mode);
        assert_eq!(open(), Err("state_file_invalid"), "{mode:o}");
    }
    let start = Instant::now();
    std::fs::remove_file(&path).unwrap();
    mkfifo(&path);
    assert_eq!(open(), Err("state_file_invalid"));
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(d.input.join("config.json"), &path).unwrap();
    assert_eq!(open(), Err("state_file_invalid"));
    assert!(start.elapsed() < PROMPT);
    std::fs::set_permissions(&d.state, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(open(), Err("state_dir_not_private"));
}

#[test]
fn saved_times_after_the_present_are_dropped_and_counted() {
    let d = dirs();
    let path = d.state.join("udp-times.json");
    let saved = UdpTimes { last_datagram_at: Some(10_000), last_event_written_at: Some(20_000) };
    saved.save(&path, STREAM).unwrap();
    // As saved; two hours back; a day on; a clock at nothing and at the end.
    for (now, kept, future) in [(20_000, 2, 0), (20_000 - 7_200, 1, 1), (9_999, 0, 2), (20_000 + 86_400, 2, 0), (0, 0, 2), (u64::MAX, 2, 0)] {
        let l = UdpTimes::load(&path, STREAM, now);
        let n = l.times.last_datagram_at.iter().count() + l.times.last_event_written_at.iter().count();
        assert_eq!((n, l.in_future, l.invalid), (kept, future, 0), "{now}");
    }
    assert_eq!(UdpTimes::load(&path, &"2".repeat(32), 30_000).invalid, 1);
    for bytes in [&b""[..], b"{", b"[]", &[0; 100], &[b'['; 5_000]] {
        std::fs::write(&path, bytes).unwrap();
        let l = UdpTimes::load(&path, STREAM, 30_000);
        assert_eq!((l.times, l.invalid), (UdpTimes::default(), 1));
    }
}

#[test]
fn archived_messages_of_any_date_survive_an_archive_that_cannot_run() {
    let d = dirs();
    // No filesystem of its own here, so the archive must stay off, and take nothing with it.
    let archive = d.state.join("gateway-raw");
    std::fs::create_dir(&archive).unwrap();
    std::fs::set_permissions(&archive, std::fs::Permissions::from_mode(0o700)).unwrap();
    let dates = [0, 1, 1_700_000_000, 4_102_444_800, 99_999_999_999, u64::MAX];
    for (id, date) in dates.iter().enumerate() {
        let path = archive.join(format!("gateway-{id:020}-{date:020}.jsonl"));
        std::fs::write(&path, format!("{{\"id\":{id}}}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let cfg = json!({"allowed_sources": ["127.0.0.1"], "udp": udp(), "raw_archive": {"max_bytes": 1_048_576, "max_age_days": 1}});
    let mut service = Service::open(config(&d, cfg)).unwrap();
    let gateway = UdpSocket::bind("127.0.0.1:0").unwrap();
    gateway.send_to(&message(HEAD, REAL), service.udp_addr().unwrap()).unwrap();
    while service.step().unwrap() {}
    let health = serde_json::to_value(service.health("running")).unwrap();
    assert!(health["raw_archive"].to_string().contains("config_raw_archive_shared_filesystem"), "{}", health["raw_archive"]);
    assert_eq!(events(&d).len(), 1, "the gateway's events go on");
    drop(service);
    for (id, date) in dates.iter().enumerate() {
        let kept = std::fs::read_to_string(archive.join(format!("gateway-{id:020}-{date:020}.jsonl"))).unwrap();
        assert_eq!(kept, format!("{{\"id\":{id}}}\n"));
    }
    assert_eq!(std::fs::read_dir(&archive).unwrap().count(), dates.len());
}

// --- the storage server's audit ---------------------------------------------------------------

type Rows = Arc<Mutex<BTreeMap<String, Vec<Value>>>>;
type Offset = Arc<Mutex<Option<i64>>>;
/// The true time: a server has no rows from after it.
type Truth = Arc<Mutex<Option<i64>>>;
/// Why no connection can be made.
type Refusal = Arc<Mutex<Option<&'static str>>>;

/// A query of `service` that reaches any of `at` ends its connection.
#[derive(Clone)]
struct Ending {
    service: &'static str,
    at: std::ops::Range<i64>,
    /// After that query was answered (as the context that is asked for next may), or instead.
    answered: bool,
    /// Whether the source says that it has ended, or only refuses what it is asked next.
    says: bool,
}

struct Source {
    rows: Vec<Value>,
    skew: Option<i64>,
    ending: Option<Ending>,
    ended: bool,
}
impl AuditSource for Source {
    fn query(&mut self, service: &str, start: i64, end: i64, limit: usize) -> Result<Vec<Value>, &'static str> {
        if self.ended {
            assert!(!self.is_closed(), "asked again after it said it had ended");
            return Err("ws_already_closed");
        }
        if let Some(e) = self.ending.as_ref().filter(|e| e.service == service && start < e.at.end && e.at.start < end) {
            self.ended = true;
            if !e.answered {
                return Err("ws_message_too_large");
            }
        }
        let time = |r: &Value| r.get("message_timestamp").and_then(Value::as_i64).unwrap();
        let mut rows: Vec<Value> = self
            .rows
            .iter()
            .filter(|r| r.get("service").and_then(Value::as_str) == Some(service) && (start..end).contains(&time(r)))
            .cloned()
            .collect();
        rows.sort_by_key(time);
        rows.truncate(limit);
        Ok(rows)
    }
    fn is_closed(&self) -> bool {
        self.ended && self.ending.as_ref().is_some_and(|e| e.says)
    }
    fn server_skew(&self) -> Option<i64> {
        self.skew
    }
}
struct Servers {
    ending: Arc<Mutex<Option<Ending>>>,
    rows: Rows,
    skew: Offset,
    truth: Truth,
    fail: Refusal,
}
impl Connector for Servers {
    fn open(&mut self, server: &str, _now: i64, _deadline: Instant) -> Result<(Box<dyn AuditSource>, i64), &'static str> {
        if let Some(code) = *self.fail.lock().unwrap() {
            return Err(code);
        }
        let mut rows = self.rows.lock().unwrap().get(server).cloned().unwrap_or_default();
        if let Some(truth) = *self.truth.lock().unwrap() {
            rows.retain(|r| r.get("message_timestamp").and_then(Value::as_i64).unwrap() <= truth);
        }
        let ending = self.ending.lock().unwrap().clone();
        Ok((Box::new(Source { rows, skew: *self.skew.lock().unwrap(), ending, ended: false }), 30))
    }
}
struct Rig {
    dirs: Dirs,
    ending: Arc<Mutex<Option<Ending>>>,
    rows: Rows,
    skew: Offset,
    truth: Truth,
    fail: Refusal,
}
impl Rig {
    fn new() -> Self {
        Rig {
            dirs: dirs(),
            ending: Arc::default(),
            rows: Arc::default(),
            skew: Arc::default(),
            truth: Arc::default(),
            fail: Arc::default(),
        }
    }
    fn collector(&self) -> Result<Collector, &'static str> {
        let server = |name: &str, address: &str| {
            json!({"name": name, "address": address, "sha256": "ab".repeat(32),
                "credential_file": format!("/var/lib/spud-feeds/credentials/{name}.json")})
        };
        let cfg = json!({"query_budget": 32, "max_catch_up_secs": 3_600, "servers": [server("store-a", "192.0.2.20"), server("store-b", "192.0.2.21")]});
        let cfg: CollectConfig = serde_json::from_value(cfg).unwrap();
        let sink = Box::new(Appender::open(&self.dirs.out.join("truenas.jsonl"), 1 << 26, 2).unwrap());
        let servers = Box::new(Servers {
            ending: Arc::clone(&self.ending),
            rows: Arc::clone(&self.rows),
            skew: Arc::clone(&self.skew),
            truth: Arc::clone(&self.truth),
            fail: Arc::clone(&self.fail),
        });
        Collector::open(&cfg, "nas-health.json", &self.dirs.state, &self.dirs.out, sink, servers)
    }
    /// A failed sign-in at each of `times`, named by its time.
    fn rows(&self, server: &str, times: impl IntoIterator<Item = i64>) {
        let rows = times.into_iter().map(|t| row(t, "AUTHENTICATION"));
        self.rows.lock().unwrap().entry(server.to_owned()).or_default().extend(rows);
    }
    /// The times written, and how many lines it took.
    fn written(&self, server: &str) -> (BTreeSet<i64>, usize) {
        let data = std::fs::read(self.dirs.out.join("truenas.jsonl")).unwrap();
        let mut times = BTreeSet::new();
        let mut ids = BTreeMap::new();
        let mut count = 0;
        for line in data.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
            let e = strict::parse(line, &strict::Limits::EVENT).unwrap();
            native::validate_nas(&e, &["store-a", "store-b"]).unwrap();
            if e.get("source_occurrence").and_then(|s| s.get("endpoint")).and_then(Value::as_str) != Some(server) {
                continue;
            }
            // Read twice, it is the same event: the manager drops the second.
            let id = e.get("event_id").and_then(Value::as_str).unwrap().to_owned();
            assert!(ids.entry(id).or_insert_with(|| line.to_vec()).as_slice() == line);
            times.insert(e.get("observed_at").and_then(Value::as_i64).unwrap());
            count += 1;
        }
        (times, count)
    }
}
fn row(time: i64, event: &str) -> Value {
    doc(&json!({"audit_id": format!("{time:x}"), "message_timestamp": time, "event": event, "success": false, "service": "SYSTEM"}))
}

const T: i64 = 1_800_000_000;

#[test]
fn clock_steps_across_polls_lose_no_audit_row_and_never_stall() {
    // What the collector's own clock does, as steps from a true time that runs on. The server's
    // own clock is right, and it says so (the `Date` of its answer) or says nothing.
    for (name, wrong, says) in [
        ("two hours back", -7_200, true),
        ("a day forward", 86_400, true),
        ("a year forward", 31_536_000, true),
        ("five minutes back", -300, true),
        ("fifty minutes forward", 3_000, true),
        ("two hours back, unsaid", -7_200, false),
        ("a day forward, unsaid", 86_400, false),
        ("five minutes back, unsaid", -300, false),
        ("an hour forward, unsaid", 3_600, false),
        ("fifty minutes forward, unsaid", 3_000, false),
        ("three minutes forward, unsaid", 180, false),
        ("just over the overlap forward, unsaid", 121, false),
        ("the overlap forward, unsaid", 120, false),
    ] {
        let rig = Rig::new();
        let mut c = rig.collector().unwrap();
        rig.rows("store-a", (T - 60..T + 12_000).step_by(20));
        let stop = AtomicBool::new(false);
        let mut refused = 0;
        for t in (T..T + 12_000).step_by(60) {
            // Right for ten minutes, wrong for ten, right again.
            let now = if (T + 600..T + 1_200).contains(&t) { t + wrong } else { t };
            *rig.skew.lock().unwrap() = says.then_some(t - now);
            *rig.truth.lock().unwrap() = Some(t);
            if let Err(code) = c.poll("store-a", now, &stop) {
                assert_eq!(code, "clock_backwards", "{name}");
                refused += 1;
            }
            assert_eq!(c.health(now)["store-a"].server_date_missing, !says, "{name}");
            assert!(c.state().servers["store-a"].gaps.len() <= spud_feeds::collect::KEPT_GAPS);
        }
        // Never refused for more than the hour a small step is waited out.
        assert!(refused <= 3_600 / 60 + 1, "{name}: {refused}");
        let (written, lines) = rig.written("store-a");
        let want: BTreeSet<i64> = (T - 60..T + 11_900).step_by(20).collect();
        let lost: Vec<_> = want.difference(&written).collect();
        assert!(lost.is_empty(), "{name}: lost {lost:?}");
        // What our clock may have hidden is owned up to, though it was read again; a step that can
        // hide nothing is not.
        let stepped: Vec<_> =
            c.state().servers["store-a"].gaps.iter().filter(|g| g.reason == "clock_step").cloned().collect();
        if !says && (121..=3_600).contains(&wrong) {
            let hidden = T + 600..T + 1_190 + wrong - 120;
            assert!(stepped.iter().any(|g| g.start <= hidden.start && g.end >= hidden.end), "{name}: {stepped:?}");
        } else if says || wrong == 120 {
            assert!(stepped.is_empty(), "{name}: {stepped:?}");
        }
        assert!(lines < 4 * want.len(), "{name}: {lines} lines for {}", want.len());
        // And the saved places are ones a restart accepts.
        drop(c);
        rig.collector().unwrap();
    }
}

/// Every row is written, or lies in a gap that says it may not be, for a clock that was set ahead
/// by under an hour and then right, a server that never gives its own, and a restart, refused
/// connections or both around the moment it was set right.
#[test]
fn no_row_is_lost_in_silence_when_the_server_gives_no_date() {
    for wrong in [150, 600, 3_000] {
        for (restart, failing) in [(false, 0), (true, 0), (false, 3), (true, 3)] {
            let name = format!("{wrong} s ahead, restart {restart}, {failing} refused");
            let rig = Rig::new();
            let mut c = rig.collector().unwrap();
            rig.rows("store-a", (T - 60..T + 12_000).step_by(20));
            let stop = AtomicBool::new(false);
            for t in (T..T + 12_000).step_by(60) {
                // The last few of the wrong polls reach nothing.
                let ahead = (T + 600..T + 1_200).contains(&t);
                *rig.fail.lock().unwrap() = (ahead && t >= T + 1_200 - 60 * failing).then_some("connect_failed");
                if restart && t == T + 1_200 {
                    drop(c);
                    c = rig.collector().unwrap();
                }
                *rig.truth.lock().unwrap() = Some(t);
                let _ = c.poll("store-a", if ahead { t + wrong } else { t }, &stop);
            }
            let (written, _) = rig.written("store-a");
            let gaps = &c.state().servers["store-a"].gaps;
            let silent: Vec<i64> = (T - 60..T + 11_900)
                .step_by(20)
                .filter(|t| {
                    !written.contains(t) && !gaps.iter().any(|g| g.service == "SYSTEM" && (g.start..g.end).contains(t))
                })
                .collect();
            assert!(silent.is_empty(), "{name}: {} rows lost and not recorded: {silent:?}", silent.len());
            assert!(gaps.iter().any(|g| g.reason == "clock_step" && g.service == "SYSTEM"), "{name}: {gaps:?}");
            assert_eq!(written.range(T + 600..T + 11_900).count(), 11_300 / 20, "{name}: and here all are read");
        }
    }
}

#[test]
fn a_clock_at_either_end_asks_nothing_and_changes_nothing() {
    let rig = Rig::new();
    let mut c = rig.collector().unwrap();
    rig.rows("store-a", [T - 40]);
    let stop = AtomicBool::new(false);
    c.poll("store-a", T, &stop).unwrap();
    let before = c.state().servers["store-a"].sources.clone();
    for now in [i64::MIN, i64::MIN + 1, -1, 0, 1, 179, 4_102_444_801, i64::MAX - 1, i64::MAX] {
        assert_eq!(c.poll("store-a", now, &stop), Err("clock_invalid"), "{now}");
        let _ = c.summary(now);
        // The program's own clock is never before 1970.
        let _ = c.health(now.max(0));
    }
    assert_eq!(c.state().servers["store-a"].sources, before);
    c.poll("store-a", T + 60, &stop).unwrap();
    assert_eq!(rig.written("store-a").0, BTreeSet::from([T - 40]));
    // A server whose clock is absurd does not move ours.
    for skew in [i64::MAX, -T, T, 1 - T] {
        *rig.skew.lock().unwrap() = Some(skew);
        let _ = c.poll("store-a", T + 120, &stop);
    }
    *rig.skew.lock().unwrap() = Some(0);
    rig.rows("store-a", [T + 100]);
    c.poll("store-a", T + 180, &stop).unwrap();
    assert!(rig.written("store-a").0.contains(&(T + 100)));
}

#[test]
fn a_flood_of_audit_rows_is_bounded_and_one_bad_server_does_not_stop_the_other() {
    let start = Instant::now();
    let rig = Rig::new();
    let mut c = rig.collector().unwrap();
    let stop = AtomicBool::new(false);
    // Five thousand different rows in one second, and an ordinary server beside it.
    let flood = (0..5_000).map(|n| {
        let mut r = row(T - 40, "AUTHENTICATION");
        r.as_object_mut().unwrap().insert("audit_id".into(), Value::from(format!("{n:x}")));
        r
    });
    rig.rows.lock().unwrap().insert("store-a".into(), flood.collect());
    rig.rows("store-b", [T - 40]);
    let stats = c.poll("store-a", T, &stop).unwrap();
    assert!(stats.queries <= 32 && stats.events <= 200, "{stats:?}");
    let gaps = &c.state().servers["store-a"].gaps;
    assert!(gaps.iter().any(|g| g.reason == "saturated_second"), "the rows not read are owned up to: {gaps:?}");
    c.poll("store-b", T, &stop).unwrap();
    assert_eq!(rig.written("store-b").0, BTreeSet::from([T - 40]));

    // A row no server of ours should send: nothing of its window is written and the place stays.
    for (n, bad) in [
        row(T + 70, "A\nB"),
        row(T + 70, ""),
        row(T + 70, "\u{202e}"),
        doc(&json!({"audit_id": "x y", "message_timestamp": T + 70, "event": "A", "success": false, "service": "SYSTEM"})),
        doc(&json!({"audit_id": null, "message_timestamp": T + 70, "event": "A", "success": 0, "service": "SYSTEM"})),
        doc(&json!({"audit_id": null, "message_timestamp": T + 70, "event": "A", "success": false, "service": "SYSTEM", "password": "x"})),
    ]
    .into_iter()
    .enumerate()
    {
        rig.rows.lock().unwrap().insert("store-a".into(), vec![row(T + 65, "AUTHENTICATION"), bad]);
        let place = c.state().servers["store-a"].sources["SYSTEM"].place;
        let now = T + 120 + n as i64;
        assert_eq!(c.poll("store-a", now, &stop), Err("invalid_source_metadata"), "{n}");
        assert_eq!(c.state().servers["store-a"].sources["SYSTEM"].place, place);
        assert!(!rig.written("store-a").0.contains(&(T + 65)));
        // The other server goes on.
        rig.rows("store-b", [now - 20]);
        c.poll("store-b", now, &stop).unwrap();
        assert!(rig.written("store-b").0.contains(&(now - 20)));
    }
    // Once the server answers properly again, what it held is read.
    rig.rows.lock().unwrap().insert("store-a".into(), vec![row(T + 65, "AUTHENTICATION"), row(T + 70, "AUTHENTICATION")]);
    c.poll("store-a", T + 200, &stop).unwrap();
    assert!(rig.written("store-a").0.is_superset(&BTreeSet::from([T + 65, T + 70])));
    assert!(start.elapsed() < PROMPT, "{:?}", start.elapsed());
}

/// A row of one service that no server of ours should send holds up that service alone.
#[test]
fn a_malformed_row_in_one_service_does_not_stop_the_other_of_the_same_server() {
    let of = |service: &str, time: i64, event: &str| {
        let id = format!("{time:x}");
        doc(&json!({"audit_id": id, "message_timestamp": time, "event": event, "success": false, "service": service}))
    };
    for (bad, good) in [("SYSTEM", "SUDO"), ("SUDO", "SYSTEM")] {
        let rig = Rig::new();
        let mut c = rig.collector().unwrap();
        let stop = AtomicBool::new(false);
        c.poll("store-a", T, &stop).unwrap();
        let place = c.state().servers["store-a"].sources[bad].place;
        // Beside the malformed row, proper rows of its own service, which must not pass either.
        let refused = [of(bad, T + 20, "REJECT"), of(bad, T + 30, "A\nB")];
        let mut want = BTreeSet::new();
        for poll in 1..=8 {
            let now = T + 60 * poll;
            want.insert(now - 25);
            let mut rows = refused.to_vec();
            rows.extend(want.iter().map(|t| of(good, *t, "REJECT")));
            rig.rows.lock().unwrap().insert("store-a".into(), rows);
            // Still a failed poll, with its reason, of that service.
            assert_eq!(c.poll("store-a", now, &stop), Err("invalid_source_metadata"), "{bad}");
            let h = &c.health(now)["store-a"];
            assert_eq!((h.state, h.last_error), ("backing_off", Some("invalid_source_metadata")));
            assert_eq!(h.service_errors, BTreeMap::from([(bad, "invalid_source_metadata")]));
            assert_eq!((h.consecutive_failures, h.backoff_secs, h.events_last_poll), (poll as u32, 60, 1), "{bad}");
            assert_eq!(h.last_success_unix, Some(T), "{bad}");
            // Its place stays and none of it is written; the other is up to date.
            assert_eq!(h.sources[bad].place, place);
            assert_eq!(h.sources[good].place, now - 10);
            assert_eq!(rig.written("store-a"), (want.clone(), want.len()), "{bad}");
        }
        // A restart remembers both places. Once the row is gone, what was held up is read.
        drop(c);
        let mut c = rig.collector().unwrap();
        rig.rows.lock().unwrap().get_mut("store-a").unwrap().retain(|r| r != &refused[1]);
        c.poll("store-a", T + 540, &stop).unwrap();
        want.insert(T + 20);
        assert_eq!(rig.written("store-a"), (want.clone(), want.len()), "{bad}");
        assert!(c.health(T + 540)["store-a"].service_errors.is_empty());
        // Both at once: nothing is read and the wait grows.
        rig.rows.lock().unwrap().insert("store-a".into(), vec![of(bad, T + 570, "A\nB"), of(good, T + 570, "A\nB")]);
        for backoff in [60, 120, 240] {
            assert_eq!(c.poll("store-a", T + 600, &stop), Err("invalid_source_metadata"));
            let h = &c.health(T + 600)["store-a"];
            assert_eq!((h.backoff_secs, h.service_errors.len()), (backoff, 2));
        }
    }
}

fn failed_row(service: &str, time: i64) -> Value {
    let id = format!("{time:x}");
    doc(&json!({"audit_id": id, "message_timestamp": time, "event": "REJECT", "success": false, "service": service}))
}

/// A service whose answer ends the connection, poll after poll, takes the other's chance to ask on
/// it, and no more than once: from the next poll on the other comes first, and reads all it has.
#[test]
fn a_service_that_ends_the_connection_does_not_starve_the_other_of_the_same_server() {
    let stop = AtomicBool::new(false);
    for (bad, good) in [("SYSTEM", "SUDO"), ("SUDO", "SYSTEM")] {
        for (says, refused) in [(true, false), (false, false), (true, true), (false, true)] {
            let name = format!("{bad}, says {says}, refused connections between {refused}");
            let rig = Rig::new();
            let mut c = rig.collector().unwrap();
            let rows = (T - 60..T + 1_500).step_by(20).map(|t| failed_row(good, t)).collect();
            rig.rows.lock().unwrap().insert("store-a".into(), rows);
            *rig.truth.lock().unwrap() = Some(T);
            c.poll("store-a", T, &stop).unwrap();
            let place = c.state().servers["store-a"].sources[bad].place;
            // Ten minutes on, so both have more to read than one window holds.
            *rig.ending.lock().unwrap() = Some(Ending { service: bad, at: T..i64::MAX, answered: false, says });
            for (n, now) in (T + 600..=T + 1_200).step_by(60).enumerate() {
                *rig.truth.lock().unwrap() = Some(now);
                if refused {
                    *rig.fail.lock().unwrap() = Some("connect_failed");
                    assert_eq!(c.poll("store-a", now - 30, &stop), Err("connect_failed"));
                    *rig.fail.lock().unwrap() = None;
                }
                assert_eq!(c.poll("store-a", now, &stop), Err("ws_message_too_large"), "{name}");
                let h = &c.health(now)["store-a"];
                // The one that ended the connection, never the one it was ended for.
                assert_eq!(h.service_errors, BTreeMap::from([(bad, "ws_message_too_large")]), "{name} {n}");
                assert_eq!(h.sources[bad].place, place, "{name}");
                if n > 0 {
                    assert_eq!((h.sources[good].place, h.backoff_secs), (now - 10, 60), "{name} {n}: all it has");
                }
            }
            // The connection holds again: the other goes on from its place, and nothing was lost.
            *rig.ending.lock().unwrap() = None;
            *rig.truth.lock().unwrap() = Some(T + 1_260);
            rig.rows.lock().unwrap().get_mut("store-a").unwrap().push(failed_row(bad, T + 50));
            c.poll("store-a", T + 1_260, &stop).unwrap();
            let want: BTreeSet<i64> = (T - 60..T + 1_250).step_by(20).chain([T + 50]).collect();
            assert_eq!(rig.written("store-a"), (want.clone(), want.len()), "{name}");
        }
    }
}

/// The same when the connection ends in the second round, after both have read one window.
#[test]
fn a_connection_that_ends_while_catching_up_is_not_the_failure_of_the_service_that_did_not_end_it() {
    let stop = AtomicBool::new(false);
    for says in [true, false] {
        for (bad, good) in [("SYSTEM", "SUDO"), ("SUDO", "SYSTEM")] {
            let rig = Rig::new();
            let mut c = rig.collector().unwrap();
            c.poll("store-a", T, &stop).unwrap();
            *rig.ending.lock().unwrap() = Some(Ending { service: bad, at: T + 200..T + 201, answered: false, says });
            assert_eq!(c.poll("store-a", T + 600, &stop), Err("ws_message_too_large"));
            let h = &c.health(T + 600)["store-a"];
            assert_eq!(h.service_errors, BTreeMap::from([(bad, "ws_message_too_large")]), "says {says}");
            let seen = h.sources[good].place;
            assert!((T + 110..T + 590).contains(&seen), "one window or two: {seen}");
            assert_eq!((h.sources[bad].place, h.backoff_secs), (T + 110, 60));
            assert_eq!(c.poll("store-a", T + 660, &stop), Err("ws_message_too_large"));
            let h = &c.health(T + 660)["store-a"];
            assert_eq!(h.service_errors, BTreeMap::from([(bad, "ws_message_too_large")]), "says {says}");
            assert_eq!((h.sources[bad].place, h.sources[good].place), (T + 110, T + 650), "says {says}");
        }
    }
}

/// And when no service is to blame: the answer came, and the connection ended with what was asked
/// beside it. The service that was not reached is owned up to, and is first in the next poll.
#[test]
fn a_connection_that_ends_between_two_services_is_reported_and_starves_neither() {
    let stop = AtomicBool::new(false);
    for says in [true, false] {
        let rig = Rig::new();
        let mut c = rig.collector().unwrap();
        *rig.ending.lock().unwrap() = Some(Ending { service: "SYSTEM", at: 0..i64::MAX, answered: true, says });
        rig.rows.lock().unwrap().insert("store-a".into(), vec![failed_row("SUDO", T - 30)]);
        assert_eq!(c.poll("store-a", T, &stop), Err("ws_already_closed"));
        let h = &c.health(T)["store-a"];
        assert_eq!((h.state, h.backoff_secs, h.service_errors.len()), ("backing_off", 60, 0));
        assert_eq!(rig.written("store-a").1, 0);
        c.poll("store-a", T + 30, &stop).unwrap();
        assert_eq!(rig.written("store-a").0, BTreeSet::from([T - 30]), "says {says}");
    }
}

#[test]
fn damaged_collector_places_stop_the_start_and_are_not_overwritten() {
    let rig = Rig::new();
    let mut c = rig.collector().unwrap();
    rig.rows("store-a", [T - 40]);
    c.poll("store-a", T, &AtomicBool::new(false)).unwrap();
    drop(c);
    let path = std::fs::read_dir(&rig.dirs.state).unwrap().map(|e| e.unwrap().path()).find(|p| p.to_string_lossy().contains("collect")).unwrap();
    let good = std::fs::read(&path).unwrap();
    rig.collector().unwrap();
    let text = String::from_utf8(good.clone()).unwrap();
    let place = format!("\"place\":{}", T - 10);
    assert!(text.contains(&place));
    let mut damaged: Vec<Vec<u8>> = (0..good.len()).step_by(7).map(|n| good[..n].to_vec()).collect();
    damaged.extend([
        // A place after its own last save, and before its own start.
        text.replace(&place, &format!("\"place\":{}", i64::MAX)).into(),
        text.replace(&place, &format!("\"place\":{}", i64::MIN)).into(),
        text.replace("SYSTEM", "OTHER").into(),
        text.replace("\"version\":1", "\"version\":2").into(),
        vec![0; 4_096],
    ]);
    for bytes in damaged {
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(rig.collector().err(), Some("collector_state_invalid"), "{:.60}", String::from_utf8_lossy(&bytes));
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }
    std::fs::write(&path, &good).unwrap();
    let mut c = rig.collector().unwrap();
    c.poll("store-a", T + 60, &AtomicBool::new(false)).unwrap();
    assert_eq!(rig.written("store-a"), (BTreeSet::from([T - 40]), 1), "read once, across the restart");
}
