//! Hostile input: every parser takes arbitrary bytes without panicking, stays within its limits,
//! and anything it accepts still passes the manager's own validator.
#![forbid(unsafe_code)]

use proptest::prelude::*;
use proptest::test_runner::RngSeed;
use spud_feeds::input::{Line, Reader};
use spud_feeds::record::{self, Shape};
use spud_feeds::{cef, dns, nas, service, unifi};
use spud_ingest::native;
use spud_proto::{Value, strict};

const SOURCE: &str = "192.0.2.10";
const STREAM: &str = "0123456789abcdef0123456789abcdef";

fn site(sources: &[String]) -> unifi::Site<'_> {
    unifi::Site { stream: STREAM, allowed_sources: sources }
}

fn base_datagram() -> Vec<u8> {
    b"<134>Jan  1 00:00:00 host1 CEF:0|Ubiquiti|UniFi Network|1|203|Blocked|5|src=192.0.2.1 dst=198.51.100.2 spt=123 dpt=443 proto=TCP msg=a b".to_vec()
}

fn accept_checks(event: &spud_proto::Map) {
    native::validate_unifi(&Value::Object(event.clone())).unwrap();
    let line = service::event_line(event).unwrap();
    assert!(line.len() <= service::MAX_EVENT_LINE + 1);
}

/// Pieces that make the grammar's corners likely.
fn cef_text() -> impl Strategy<Value = String> {
    let piece = prop_oneof![
        Just("CEF:".to_owned()),
        Just("|".to_owned()),
        Just("\\".to_owned()),
        Just("=".to_owned()),
        Just(" ".to_owned()),
        Just("\t".to_owned()),
        Just("\n".to_owned()),
        Just("Ubiquiti".to_owned()),
        Just("UniFi Network".to_owned()),
        Just("src".to_owned()),
        Just("192.0.2.1".to_owned()),
        Just("\u{e9}".to_owned()),
        Just("\u{1}".to_owned()),
        "[a-z0-9]{0,8}",
    ];
    prop::collection::vec(piece, 0..64).prop_map(|v| v.concat())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn cef_parser_never_panics_and_keeps_limits(text in cef_text(), tail in "\\PC{0,64}") {
        let input = format!("CEF:0|Ubiquiti|UniFi Network|1|203|n|5|{text}{tail}");
        for candidate in [text.as_str(), input.as_str()] {
            if let Ok(c) = cef::parse(candidate) {
                prop_assert!(c.extension.len() <= cef::MAX_EXTENSION_FIELDS);
                prop_assert!(c.extension.values().all(|v| v.len() <= cef::MAX_EXTENSION_VALUE_BYTES));
                prop_assert!(c.extension.keys().all(|k| k.len() <= cef::MAX_KEY_BYTES));
            }
        }
    }

    #[test]
    fn gateway_projection_takes_any_bytes(raw in prop::collection::vec(any::<u8>(), 0..2048), seq in any::<i64>()) {
        let sources = vec![SOURCE.to_owned()];
        let row = unifi::Received { sequence: seq, received_at: "2026-01-01T00:00:00+00:00", source_ip: SOURCE, raw: &raw, sha256: None, canonical_json: None };
        if let Ok(e) = unifi::project(&row, &site(&sources)) {
            accept_checks(&e);
        }
    }

    #[test]
    fn gateway_projection_survives_mutation(flips in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..8)) {
        let sources = vec![SOURCE.to_owned()];
        let mut raw = base_datagram();
        for (i, b) in flips {
            let at = i.index(raw.len());
            if let Some(slot) = raw.get_mut(at) { *slot = b; }
        }
        let row = unifi::Received { sequence: 7, received_at: "2026-01-01T00:00:00.25+01:00", source_ip: SOURCE, raw: &raw, sha256: None, canonical_json: None };
        if let Ok(e) = unifi::project(&row, &site(&sources)) {
            accept_checks(&e);
            // Identity comes from the receiver, never the message.
            prop_assert_eq!(e.get("source_occurrence").and_then(|o| o.get("stream")).and_then(Value::as_str), Some(STREAM));
        }
    }

    #[test]
    fn recorded_lines_take_any_bytes(line in prop::collection::vec(any::<u8>(), 0..1024)) {
        let _ = record::gateway(&line, Shape::Recorded);
        let _ = record::gateway(&line, Shape::ReceiverRow);
        let _ = record::document(&line, record::MAX_NAS_LINE);
    }

    #[test]
    fn storage_and_dns_documents_take_any_json(line in prop::collection::vec(any::<u8>(), 0..512)) {
        if let Ok(v) = strict::parse(&line, &strict::Limits::EVENT) {
            let endpoints = vec!["nas-a.example.test".to_owned()];
            if let Ok(nas::Document::Events(events)) = nas::document(&v, &endpoints, 1100.0) {
                for e in events { native::validate_nas(&Value::Object(e), &["nas-a.example.test"]).unwrap(); }
            }
            let _ = dns::publish(&v, "site-a", "dns-server-readonly-metadata", 1100.0);
        }
    }

    #[test]
    fn storage_metadata_mutations(ts in any::<i64>(), occurrence in any::<i64>(), name in "\\PC{0,140}", audit in proptest::option::of("\\PC{0,70}"), success in any::<bool>()) {
        let endpoints = vec!["nas-a.example.test".to_owned()];
        let meta = Value::Object(spud_proto::value::map_of([
            ("audit_id", audit.map_or(Value::Null, Value::from)),
            ("message_timestamp", Value::from(ts)),
            ("event", Value::from(name)),
            ("success", Value::Bool(success)),
            ("service", Value::from("SYSTEM")),
        ]));
        if let Ok(e) = nas::project(&Value::from("nas-a.example.test"), &meta, &Value::from(occurrence), &endpoints) {
            native::validate_nas(&Value::Object(e.clone()), &["nas-a.example.test"]).unwrap();
            prop_assert!(nas::validate(&Value::Object(e), &endpoints).is_ok());
        }
    }

    #[test]
    fn reader_keeps_whole_bounded_lines(data in prop::collection::vec(prop_oneof![Just(b'\n'), any::<u8>()], 0..4096), max in 1usize..64, cuts in prop::collection::vec(1usize..4096, 0..4)) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("in");
        std::fs::write(&path, b"").unwrap();
        let mut reader = Reader::new(&path, max, None);
        let mut written = 0usize;
        let mut got: Vec<Line> = Vec::new();
        let mut points = cuts.clone();
        points.push(data.len());
        points.sort_unstable();
        for p in points {
            let p = p.min(data.len());
            if p > written {
                use std::io::Write;
                let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
                f.write_all(data.get(written..p).unwrap()).unwrap();
                written = p;
            }
            loop {
                let lines = reader.poll(7, 1 << 20).unwrap();
                if lines.is_empty() { break; }
                got.extend(lines);
            }
        }
        // Every complete line came back once, in order: whole when short enough, counted when not.
        // An unfinished last line is only reported once it is already too long.
        let expected: Vec<Line> = {
            let split = data.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
            let (complete, tail) = data.split_at(split);
            let mut v: Vec<Line> = complete.split(|b| *b == b'\n').take(complete.iter().filter(|b| **b == b'\n').count())
                .map(|l| if l.len() > max { Line::TooLong } else { Line::Text(l.to_vec()) }).collect();
            if tail.len() > max { v.push(Line::TooLong); }
            v
        };
        prop_assert_eq!(got, expected);
    }
}

// Generate valid records right at a boundary. Check both sides of each limit
// and the accepted value, so refusing all inputs cannot satisfy a property.
proptest! {
    #![proptest_config(ProptestConfig {
        cases: 48, rng_seed: RngSeed::Fixed(0x28b), failure_persistence: None, ..ProptestConfig::default()
    })]

    #[test]
    fn recorded_datagram_limit_uses_decoded_bytes(fill in any::<u8>(), extra in 0usize..=2) {
        use base64::Engine as _;
        let raw = vec![fill; unifi::MAX_RAW_BYTES + extra];
        let b64 = base64::engine::general_purpose::STANDARD.encode(&raw);
        prop_assert_eq!(b64.len(), record::MAX_RAW_B64);
        let line = record::encode_recorded("2026-01-01T00:00:00Z", SOURCE, &raw);
        let decoded = record::decode_raw(&b64).map_err(|e| e.code());
        let recorded = record::gateway(&line, Shape::Recorded).map(|row| row.raw).map_err(|e| e.code());
        if extra == 0 {
            prop_assert_eq!(decoded.map(|v| v == raw), Ok(true));
            prop_assert_eq!(recorded.map(|v| v == raw), Ok(true));
        } else {
            prop_assert_eq!(decoded.map(|v| v.len()), Err("invalid_raw"));
            prop_assert_eq!(recorded.map(|v| v.len()), Err("invalid_raw"));
        }
    }

    #[test]
    fn cef_checks_key_and_utf8_value_byte_limits(
        key_len in (cef::MAX_KEY_BYTES - 1)..=(cef::MAX_KEY_BYTES + 1),
        tail in 1usize..=3,
    ) {
        let key = "k".repeat(key_len);
        let value = "é".repeat(cef::MAX_EXTENSION_VALUE_BYTES / 2 - 1) + &"x".repeat(tail);
        let payload = format!("CEF:0|Ubiquiti|UniFi Network|1|203|Blocked|5|{key}={value}");
        let got = cef::parse(&payload).map(|c| c.extension.get(&key).cloned()).map_err(|e| e.code());
        let want = if key_len > cef::MAX_KEY_BYTES {
            Err("duplicate_or_oversize_extension")
        } else if value.len() > cef::MAX_EXTENSION_VALUE_BYTES {
            Err("extension_value_too_large")
        } else {
            Ok(Some(value))
        };
        prop_assert_eq!(got, want);
    }

    #[test]
    fn cef_extension_count_is_inclusive(
        count in (cef::MAX_EXTENSION_FIELDS - 1)..=(cef::MAX_EXTENSION_FIELDS + 1),
        value in "[a-z]{1,8}",
    ) {
        let pairs: Vec<_> = (0..count).map(|idx| format!("k{idx}={value}")).collect();
        let payload = format!("CEF:0|Ubiquiti|UniFi Network|1|203|Blocked|5|{}", pairs.join(" "));
        let got = cef::parse(&payload).map(|c| c.extension.len()).map_err(|e| e.code());
        let want = if count > cef::MAX_EXTENSION_FIELDS { Err("duplicate_or_oversize_extension") } else { Ok(count) };
        prop_assert_eq!(got, want);
    }

    #[test]
    fn syslog_prefix_stays_on_one_line(
        separator in prop::sample::select(vec!['\0', '\r', '\n', '\u{1b}', '\u{7f}', '\u{85}', '\u{2028}', '\u{2029}']),
        host in "[a-z]{1,16}",
    ) {
        let sources = vec![SOURCE.to_owned()];
        let project = |raw: &str| {
            let row = unifi::Received {
                sequence: 1, received_at: "2026-01-01T00:00:00Z", source_ip: SOURCE,
                raw: raw.as_bytes(), sha256: None, canonical_json: None,
            };
            unifi::project_as(&row, &site(&sources), unifi::Mapping::V2)
                .map(|p| p.event.get("transport").cloned()).map_err(|e| e.code())
        };
        // Tabs in a prefix and the established escape and whitespace rules in CEF are independent.
        let cef = "CEF:0|Ubiquiti|UniFi Network|1|203|Blocked|5|msg=a\\nb\r\nproto=TCP";
        let prefix = format!("<134>1 2026-01-01T00:00:00Z {host} events - - -");
        let valid = format!("{prefix}\t{cef}");
        let invalid = format!("{prefix}{separator}{cef}");
        prop_assert_eq!(project(&valid), Ok(Some(Value::from("tcp"))));
        prop_assert_eq!(project(&invalid), Err("invalid_row"));
    }

    #[test]
    fn syslog_cef_offset_is_in_bytes_for_both_timestamp_forms(
        host in "[a-z]{1,16}", pairs in 1usize..=200, sequence in 1i64..=1_000_000,
    ) {
        let sources = vec![SOURCE.to_owned()];
        let cef = b"CEF:0|Ubiquiti|UniFi Network|1|203|Blocked|5|proto=UDP";
        for head in [
            format!("<134>Jan  1 00:00:00 {host} events: "),
            format!("<134>1 2026-01-01T00:00:00Z {host} events - - - "),
        ] {
            for offset in [unifi::MAX_CEF_OFFSET - 1, unifi::MAX_CEF_OFFSET, unifi::MAX_CEF_OFFSET + 1] {
                let mut raw = (head.clone() + &"é".repeat(pairs)).into_bytes();
                raw.resize(offset, b' ');
                raw.extend_from_slice(cef);
                let row = unifi::Received {
                    sequence, received_at: "2026-01-01T00:00:00Z", source_ip: SOURCE,
                    raw: &raw, sha256: None, canonical_json: None,
                };
                let projected = unifi::project(&row, &site(&sources)).map(|event| {
                    accept_checks(&event);
                    let seq = event.get("source_occurrence").and_then(|v| v.get("sequence")).and_then(Value::as_i64);
                    (event.get("transport").cloned(), seq)
                }).map_err(|e| e.code());
                if offset <= unifi::MAX_CEF_OFFSET {
                    prop_assert_eq!(projected, Ok((Some(Value::from("udp")), Some(sequence))));
                } else {
                    prop_assert_eq!(projected, Err("missing_cef"));
                }
            }
        }
    }

    #[test]
    fn storage_and_dns_receive_times_and_line_sizes(
        micros in 0i64..=4_102_444_800_000_000,
        limit in prop::sample::select(vec![record::MAX_NAS_LINE, record::MAX_DNS_LINE]),
    ) {
        let at = unifi::format_received_at(micros);
        let mut line = serde_json::json!({"received_at": at, "document": {}}).to_string().into_bytes();
        line.resize(limit, b' ');
        let parsed = record::document(&line, limit).map(|(t, _)| t).map_err(|e| e.code());
        prop_assert_eq!(parsed, Ok(micros as f64 / 1e6));
        line.push(b' ');
        prop_assert_eq!(record::document(&line, limit).map_err(|e| e.code()), Err("line_not_json"));
    }

    #[test]
    fn recorded_time_separator_cannot_be_a_control(
        separator in prop::sample::select(vec!['\0', '\t', '\n', '\r', '\u{7f}', '\u{85}', '\u{2028}', '\u{2029}']),
        hour in 0u8..24,
    ) {
        let at = format!("2026-01-01{separator}{hour:02}:00:00Z");
        let line = serde_json::json!({"received_at": at, "document": {}}).to_string();
        prop_assert_eq!(unifi::received_time(&at).map_err(|e| e.code()), Err("invalid_received_at"));
        for limit in [record::MAX_NAS_LINE, record::MAX_DNS_LINE] {
            prop_assert_eq!(record::document(line.as_bytes(), limit).map_err(|e| e.code()), Err("invalid_received_at"));
        }
    }
}

#[test]
fn receive_time_helper_enforces_the_recorded_character_cap() {
    let prefix = "2026-01-01T00:00:00.";
    let digits = "0".repeat(unifi::MAX_RECEIVED_AT_CHARS - prefix.len() - 1);
    let at = format!("{prefix}{digits}Z");
    assert_eq!(unifi::received_time(&at).map_err(|e| e.code()), Ok(1_767_225_600.0));
    let too_long = format!("{prefix}{digits}0Z");
    assert_eq!(unifi::received_time(&too_long).map_err(|e| e.code()), Err("invalid_received_at"));
}

#[test]
fn oversized_inputs_are_refused_without_reading_them_whole() {
    let sources = vec![SOURCE.to_owned()];
    let big = vec![b'a'; unifi::MAX_RAW_BYTES + 1];
    let row = unifi::Received { sequence: 1, received_at: "2026-01-01T00:00:00+00:00", source_ip: SOURCE, raw: &big, sha256: None, canonical_json: None };
    assert_eq!(unifi::project(&row, &site(&sources)).unwrap_err().code(), "invalid_raw");
    assert_eq!(cef::parse(&"a".repeat(cef::MAX_INPUT_BYTES + 1)).unwrap_err().code(), "invalid_input");
    let long_line = vec![b' '; record::MAX_UNIFI_LINE + 1];
    assert_eq!(record::gateway(&long_line, Shape::Recorded).unwrap_err().code(), "line_not_json");
    let deep = format!("{}{}", "[".repeat(100), "]".repeat(100));
    assert_eq!(record::document(deep.as_bytes(), record::MAX_DNS_LINE).unwrap_err().code(), "line_not_json");
    let dup = br#"{"received_at":"2026-01-01T00:00:00+00:00","received_at":"x","document":{}}"#;
    assert_eq!(record::document(dup, record::MAX_DNS_LINE).unwrap_err().code(), "line_not_json");
}

#[test]
fn every_refusal_code_is_a_plain_name() {
    for code in cef::CODES.iter().chain(unifi::CODES).chain(nas::CODES).chain(dns::CODES).chain(record::CODES) {
        assert!(spud_proto::Rejected::is_valid_code(code), "{code}");
    }
}

/// Review F1: hostile shapes that once cost time in the square of their length. Each whole
/// datagram, from bytes to event or refusal, must finish well inside 50 ms.
#[test]
fn hostile_shapes_cost_linear_time() {
    let sources = vec![SOURCE.to_owned()];
    let head = "<134>Jan  1 00:00:00 host-a CEF:0|Ubiquiti|UniFi Network|1|203|Blocked|5|";
    let room = unifi::MAX_RAW_BYTES - head.len() - 16;
    let shapes: Vec<String> = vec![
        format!("{head}a={}", " ".repeat(room)),
        format!("{head}src=192.0.2.1 msg=x{}", " \t\n\r".repeat(room / 4 - 8)),
        format!("{head}a=x{}b=1", " ".repeat(room - 8)),
        format!("{head}a={}", " k".repeat(room / 2)),
        format!("{head}a={}", " kk_9".repeat(room / 5)),
        format!("{head}a=x{}", " \\=".repeat(room / 3)),
        format!("{head}{}", "k".repeat(room)),
        format!("{head}a=1 {}=", "k".repeat(room - 8)),
        format!("<134>{}CEF:0|Ubiquiti|UniFi Network|1|203|{}|5|a=1", " ".repeat(1000), "\\|".repeat(511)),
    ];
    for text in &shapes {
        let row = unifi::Received { sequence: 1, received_at: "2026-01-01T00:00:00+00:00", source_ip: SOURCE, raw: text.as_bytes(), sha256: None, canonical_json: None };
        let started = std::time::Instant::now();
        let _ = unifi::project(&row, &site(&sources));
        let _ = cef::parse(text.get(text.find("CEF:").unwrap()..).unwrap());
        let spent = started.elapsed();
        assert!(spent < std::time::Duration::from_millis(50), "{} bytes took {spent:?}", text.len());
    }
}
