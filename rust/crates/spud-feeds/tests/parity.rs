//! Equality with the earlier Python adapters: every vector in `vectors/vectors.json` was produced by
//! running the old Python code (`vectors/generate.py`). For the same input this crate must give
//! the same canonical bytes (so the same event id) or refuse it.
#![forbid(unsafe_code)]

use spud_feeds::record::{self, Shape};
use spud_feeds::{dns, nas, service, unifi};
use spud_ingest::native;
use spud_proto::{Value, canonical, strict};

fn vectors() -> Value {
    strict::parse(include_bytes!("vectors/vectors.json"), &strict::Limits::FIXTURE.max_depth(64)).unwrap()
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or_else(|| panic!("missing {k}"))
}

fn strings(v: &Value, k: &str) -> Vec<String> {
    v.get(k).unwrap().as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_owned()).collect()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// Python codes that are our codes too. Where the old adapter raised a library message
/// (`python:…`) any refusal is equal.
fn check_code(context: &str, expected: &str, got: &str, mismatches: &mut Vec<String>) {
    if !expected.starts_with("python:") && expected != got {
        mismatches.push(format!("{context}: python {expected}, rust {got}"));
    }
}

#[test]
fn gateway_events_equal_the_old_adapter() {
    let v = vectors();
    let sources = vec![s(&v, "source_ip").to_owned()];
    let (mut equal, mut refused) = (0, 0);
    let mut mismatches = Vec::new();
    for case in v.get("gateway").unwrap().as_array().unwrap() {
        let name = s(case, "name");
        let row = case.get("row").unwrap();
        let stream = s(case, "stream");
        let site = unifi::Site { stream, allowed_sources: &sources };
        let row_line = canonical::to_vec(row);
        let row_only = case.get("row_only").and_then(Value::as_bool).unwrap();
        let sequence = row.get("id").and_then(Value::as_i64).unwrap();
        let mut runs = vec![("receiver_row", record::gateway(&row_line, Shape::ReceiverRow).and_then(|g| {
            unifi::project(&g.received(g.sequence.unwrap()), &site)
        }))];
        if !row_only {
            let raw = record::decode_raw(s(row, "raw_b64")).unwrap();
            let line = record::encode_recorded(s(row, "received_at"), s(row, "source_ip"), &raw);
            runs.push((
                "recorded",
                record::gateway(&line, Shape::Recorded).and_then(|g| unifi::project(&g.received(sequence), &site)),
            ));
        }
        for (shape, result) in runs {
            let context = format!("{name} ({shape})");
            match (case.get("canonical"), result) {
                (Some(expected), Ok(event)) => {
                    let bytes = canonical::to_vec(&Value::Object(event.clone()));
                    assert_eq!(text(&bytes), expected.as_str().unwrap(), "{context}");
                    assert_eq!(
                        unifi::retention_only(event.get("signature_id").and_then(Value::as_str).unwrap()),
                        case.get("retention_only").and_then(Value::as_bool).unwrap(),
                        "{context}"
                    );
                    // The manager's own validator and line limits accept it.
                    native::validate_unifi(&Value::Object(event.clone())).unwrap();
                    let line = service::event_line(&event).unwrap();
                    assert_eq!(line.last(), Some(&b'\n'));
                    for secret in ["SECRETNAME", "SECRETMSG", "SECRETADMIN"] {
                        assert!(!text(&line).contains(secret), "{context}");
                    }
                    equal += 1;
                }
                (Some(_), Err(e)) => panic!("{context}: python accepted, rust refused {}", e.code()),
                (None, Ok(_)) => panic!("{context}: python refused {}, rust accepted", s(case, "error")),
                (None, Err(e)) => {
                    check_code(&context, s(case, "error"), e.code(), &mut mismatches);
                    refused += 1;
                }
            }
        }
    }
    eprintln!("gateway: {equal} equal events, {refused} equal refusals, {} code differences", mismatches.len());
    for m in &mismatches {
        eprintln!("  {m}");
    }
    assert!(equal > 100 && refused > 100);
    assert!(mismatches.is_empty());
}

/// Mapping version 2 refuses exactly the rows version 1 refuses, with the same codes, and changes
/// nothing in an accepted row but the marker, the fixed words, the class-200 details and the id.
#[test]
fn version_2_accepts_and_refuses_the_same_gateway_rows() {
    let v = vectors();
    let sources = vec![s(&v, "source_ip").to_owned()];
    let (mut accepted, mut refused) = (0, 0);
    for case in v.get("gateway").unwrap().as_array().unwrap() {
        let row = case.get("row").unwrap();
        let site = unifi::Site { stream: s(case, "stream"), allowed_sources: &sources };
        let row_line = canonical::to_vec(row);
        let run = |mapping| {
            record::gateway(&row_line, Shape::ReceiverRow)
                .and_then(|g| unifi::project_as(&g.received(g.sequence.unwrap()), &site, mapping))
        };
        let context = s(case, "name");
        match (run(unifi::Mapping::V1), run(unifi::Mapping::V2)) {
            (Ok(v1), Ok(v2)) => {
                let strip = |m: &spud_proto::Map| {
                    let mut m = m.clone();
                    for k in ["mapping_version", "ips", "event_id", "signature", "category", "action"] {
                        m.remove(k);
                    }
                    m
                };
                assert_eq!(strip(&v1.event), strip(&v2.event), "{context}");
                assert_eq!(v1.event.get("detector_severity"), v2.event.get("detector_severity"), "{context}");
                assert_eq!(v2.event.get("mapping_version"), Some(&Value::from(2)), "{context}");
                native::validate_unifi(&Value::Object(v2.event.clone())).unwrap();
                service::event_line(&v2.event).unwrap();
                accepted += 1;
            }
            (Err(a), Err(b)) => {
                assert_eq!(a.code(), b.code(), "{context}");
                refused += 1;
            }
            (a, b) => panic!("{context}: version 1 {:?}, version 2 {:?}", a.map(|_| ()), b.map(|_| ())),
        }
    }
    eprintln!("gateway: {accepted} rows accepted and {refused} refused by both mappings");
    assert!(accepted > 50 && refused > 50);
}

#[test]
fn storage_events_equal_the_old_adapter() {
    let v = vectors();
    let endpoints = strings(&v, "endpoints");
    for case in v.get("nas_project").unwrap().as_array().unwrap() {
        let name = s(case, "name");
        let result =
            nas::project(case.get("endpoint").unwrap(), case.get("metadata").unwrap(), case.get("occurrence").unwrap(), &endpoints);
        match (case.get("canonical"), result) {
            (Some(expected), Ok(e)) => {
                assert_eq!(text(&canonical::to_vec(&Value::Object(e.clone()))), expected.as_str().unwrap(), "{name}");
                let list: Vec<&str> = endpoints.iter().map(String::as_str).collect();
                native::validate_nas(&Value::Object(e), &list).unwrap();
            }
            (None, Err(e)) => assert_eq!(e.code(), s(case, "error"), "{name}"),
            (expected, got) => panic!("{name}: python {expected:?}, rust {got:?}"),
        }
    }
    for case in v.get("nas_admit").unwrap().as_array().unwrap() {
        let name = s(case, "name");
        let now = case.get("now").and_then(Value::as_f64).or_else(|| case.get("now").and_then(Value::as_i64).map(|i| i as f64)).unwrap();
        match (case.get("events"), nas::document(case.get("document").unwrap(), &endpoints, now)) {
            (Some(expected), Ok(nas::Document::Events(events))) => {
                let got: Vec<String> = events.iter().map(|e| text(&canonical::to_vec(&Value::Object(e.clone())))).collect();
                let want: Vec<String> = expected.as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_owned()).collect();
                assert_eq!(got, want, "{name}");
            }
            (None, Err(e)) => assert_eq!(e.code(), s(case, "error"), "{name}"),
            (expected, got) => panic!("{name}: python {expected:?}, rust {got:?}"),
        }
    }
    for case in v.get("nas_health").unwrap().as_array().unwrap() {
        let name = s(case, "name");
        let now = spud_ingest::py::num_f64(case.get("now").unwrap()).unwrap();
        match (case.get("snapshot"), nas::document(case.get("document").unwrap(), &endpoints, now)) {
            (Some(expected), Ok(nas::Document::Health(bytes))) => assert_eq!(text(&bytes), expected.as_str().unwrap(), "{name}"),
            (None, Err(e)) => assert_eq!(e.code(), s(case, "error"), "{name}"),
            (expected, got) => panic!("{name}: python {expected:?}, rust {got:?}"),
        }
    }
}

#[test]
fn dns_snapshots_equal_the_old_adapter() {
    let v = vectors();
    let site = s(&v, "site_id");
    let label = s(&v, "dns_source_label");
    for case in v.get("dns").unwrap().as_array().unwrap() {
        let name = s(case, "name");
        let now = spud_ingest::py::num_f64(case.get("now").unwrap()).unwrap();
        match (case.get("snapshot"), dns::publish(case.get("document").unwrap(), site, label, now)) {
            (Some(expected), Ok(p)) => assert_eq!(text(&p.snapshot), expected.as_str().unwrap(), "{name}"),
            (None, Err(e)) => assert_eq!(e.code(), s(case, "error"), "{name}"),
            (expected, got) => panic!("{name}: python {expected:?}, rust {got:?}"),
        }
    }
}
