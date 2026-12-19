//! The assembled service: recorded files and a loopback UDP sender in, the manager's extra-input
//! files out, checked with the manager's own validator.
#![forbid(unsafe_code)]

use spud_feeds::record;
use spud_feeds::service::{Config, Service};
use spud_ingest::native;
use spud_proto::{Value, strict};
use std::io::Write;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};

const STREAM_FILE: &str = "11111111111111111111111111111111";
const STREAM_UDP: &str = "22222222222222222222222222222222";
const ENDPOINT: &str = "nas-a.example.test";

struct Dirs {
    _root: tempfile::TempDir,
    state: PathBuf,
    out: PathBuf,
    input: PathBuf,
}

fn dirs() -> Dirs {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    let out = root.path().join("out");
    let input = root.path().join("in");
    for d in [&state, &out, &input] {
        std::fs::create_dir(d).unwrap();
    }
    std::fs::set_permissions(&state, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    Dirs { state, out, input, _root: root }
}

fn config(d: &Dirs, extra: &str) -> Config {
    let text = format!(
        r#"{{"state_dir": "{}", "output_dir": "{}", "max_output_file_bytes": 1048576, "keep_rotated_files": 3,
            "health_interval_secs": 5, "poll_interval_ms": 50, {extra}}}"#,
        d.state.display(),
        d.out.display()
    );
    Config::parse(text.as_bytes()).unwrap()
}

fn unifi_files(d: &Dirs, udp: bool, sources: &str) -> String {
    let udp = if udp {
        format!(r#", "udp": {{"bind": "127.0.0.1:0", "stream": "{STREAM_UDP}", "rate_per_second": 1, "burst": 3}}"#)
    } else {
        String::new()
    };
    format!(
        r#""unifi": {{"allowed_sources": [{sources}], "files": [{{"name": "recorded", "path": "{}", "shape": "recorded", "stream": "{STREAM_FILE}"}}]{udp}}}"#,
        d.input.join("unifi.rec").display()
    )
}

fn datagram(class: &str, n: usize) -> Vec<u8> {
    format!("<134>Jan  1 00:00:00 host1 CEF:0|Ubiquiti|UniFi Network|1|{class}|Blocked|5|src=192.0.2.{} dst=198.51.100.2 spt={} dpt=443 proto=TCP msg=user1 seen", n % 250 + 1, n % 60000 + 1).into_bytes()
}

fn append(path: &Path, lines: &[Vec<u8>]) {
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(path).unwrap();
    for l in lines {
        f.write_all(l).unwrap();
        f.write_all(b"\n").unwrap();
    }
}

fn recorded(n: usize, class: &str) -> Vec<u8> {
    record::encode_recorded(
        &format!("2026-01-01T00:{:02}:{:02}+00:00", (n / 60) % 60, n % 60),
        "192.0.2.10",
        &datagram(class, n),
    )
}

/// All event lines of an output and its rotated files, oldest first, each validated as the manager would.
fn read_events(out: &Path, name: &str) -> Vec<String> {
    let mut lines = Vec::new();
    for i in (1..=8).rev() {
        let p = out.join(format!("{name}.{i}"));
        if let Ok(data) = std::fs::read(&p) {
            lines.extend(split(&data));
        }
    }
    if let Ok(data) = std::fs::read(out.join(name)) {
        lines.extend(split(&data));
    }
    for l in &lines {
        let v = strict::parse(l.as_bytes(), &strict::Limits::EVENT).unwrap();
        match v.get("source_format").and_then(Value::as_str) {
            Some("unifi-cef-v1") => {
                native::validate_for_admission(&v, "unifi-cef-v1", &[], 1.9e9).unwrap();
            }
            Some("truenas-audit-v1") => {
                native::validate_for_admission(&v, "truenas-audit-v1", &[ENDPOINT], 1100.0).unwrap();
            }
            other => panic!("unexpected format {other:?}"),
        }
    }
    lines
}

fn split(data: &[u8]) -> Vec<String> {
    assert!(data.is_empty() || data.ends_with(b"\n"), "whole lines only");
    data.split(|b| *b == b'\n').filter(|l| !l.is_empty()).map(|l| String::from_utf8(l.to_vec()).unwrap()).collect()
}

fn health(d: &Dirs) -> Value {
    strict::parse(&std::fs::read(d.state.join("health.json")).unwrap(), &strict::Limits::EVENT).unwrap()
}

fn drain(svc: &mut Service) {
    for _ in 0..100 {
        if !svc.step().unwrap() {
            return;
        }
    }
    panic!("input never drained");
}

#[test]
fn recorded_file_and_udp_give_valid_events_and_counted_refusals() {
    let d = dirs();
    let rec = d.input.join("unifi.rec");
    let mut lines: Vec<Vec<u8>> = (0..5).map(|n| recorded(n, "203")).collect();
    lines.push(recorded(5, "404")); // retention only: kept out, as the old system did
    lines.push(b"not json".to_vec());
    lines.push(record::encode_recorded("2026-01-01T00:00:00", "192.0.2.10", &datagram("203", 1)));
    lines.push(record::encode_recorded("2026-01-01T00:00:00+00:00", "192.0.2.99", &datagram("203", 1)));
    lines.push(recorded(0, "203")); // the same message again, on a new line: a new number, so a new event
    append(&rec, &lines);
    let mut svc = Service::open(config(&d, &unifi_files(&d, true, r#""192.0.2.10", "127.0.0.1""#))).unwrap();
    let addr = svc.udp_addr().unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    for n in 0..4 {
        sender.send_to(&datagram("999", n), addr).unwrap();
    }
    sender.send_to(&vec![b'x'; 70000][..65507], addr).unwrap(); // the largest UDP payload: no CEF in it
    drain(&mut svc);
    svc.write_health("running").unwrap();
    let events = read_events(&d.out, "unifi.jsonl");
    // 6 accepted recorded lines (5 + the repeated one) + 3 datagrams within the burst.
    assert_eq!(events.len(), 9, "{events:#?}");
    let h = health(&d);
    let file = h.get("inputs").unwrap().get("unifi:recorded").unwrap();
    assert_eq!(file.get("lines").and_then(Value::as_i64), Some(10));
    assert_eq!(file.get("events_written").and_then(Value::as_i64), Some(6));
    assert_eq!(file.get("retention_only_not_written").and_then(Value::as_i64), Some(1));
    let refused = file.get("refused").unwrap();
    assert_eq!(refused.get("line_not_json").and_then(Value::as_i64), Some(1));
    assert_eq!(refused.get("missing_timezone").and_then(Value::as_i64), Some(1));
    assert_eq!(refused.get("invalid_source_or_time").and_then(Value::as_i64), Some(1));
    let udp = h.get("udp").unwrap();
    assert_eq!(udp.get("datagrams").and_then(Value::as_i64), Some(5));
    assert_eq!(udp.get("accepted").and_then(Value::as_i64), Some(3));
    assert_eq!(udp.get("rate_limited").and_then(Value::as_i64), Some(2));
    assert_eq!(udp.get("events_written").and_then(Value::as_i64), Some(3));
    // Datagrams are numbered in their own stream, from 1, with the block reserved durably first.
    let seqs: Vec<i64> = events
        .iter()
        .map(|l| strict::parse(l.as_bytes(), &strict::Limits::EVENT).unwrap())
        .filter(|v| v.get("source_occurrence").unwrap().get("stream").and_then(Value::as_str) == Some(STREAM_UDP))
        .map(|v| v.get("source_occurrence").unwrap().get("sequence").and_then(Value::as_i64).unwrap())
        .collect();
    assert_eq!(seqs, [1, 2, 3]);
    assert_eq!(udp.get("sequence_reserved_through").and_then(Value::as_i64), Some(1024));
    // A restart continues after the reserved block, never reusing a number.
    drop(svc);
    let svc = Service::open(config(&d, &unifi_files(&d, true, r#""192.0.2.10", "127.0.0.1""#))).unwrap();
    let h = svc.health("running");
    assert_eq!(h.udp.as_ref().unwrap().next_sequence, 1025);
}

#[test]
fn source_not_allowed_is_counted() {
    let d = dirs();
    let mut svc = Service::open(config(&d, &unifi_files(&d, true, r#""192.0.2.10""#))).unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.send_to(&datagram("203", 1), svc.udp_addr().unwrap()).unwrap();
    drain(&mut svc);
    let h = svc.health("running");
    assert_eq!(h.udp.as_ref().unwrap().receive.source_not_allowed, 1);
    assert!(read_events(&d.out, "unifi.jsonl").is_empty());
}

#[test]
fn restart_in_the_middle_of_a_file_neither_repeats_nor_skips() {
    let d = dirs();
    let rec = d.input.join("unifi.rec");
    append(&rec, &(0..600).map(|n| recorded(n, "203")).collect::<Vec<_>>());
    let cfg = || config(&d, &unifi_files(&d, false, r#""192.0.2.10""#));
    let mut svc = Service::open(cfg()).unwrap();
    assert!(svc.step().unwrap()); // one batch of 256 lines, then flushed and saved
    drop(svc); // stopped without a clean shutdown
    let first = read_events(&d.out, "unifi.jsonl");
    assert_eq!(first.len(), 256);
    let mut svc = Service::open(cfg()).unwrap();
    drain(&mut svc);
    let all = read_events(&d.out, "unifi.jsonl");
    assert_eq!(all.len(), 600);
    let ids: std::collections::BTreeSet<_> =
        all.iter().map(|l| l.split("\"event_id\":").nth(1).unwrap().to_owned()).collect();
    assert_eq!(ids.len(), 600);

    // A crash after the events were synced but before the place was saved: the same lines are
    // read again and give the same bytes, so the manager sees duplicates, not new events.
    let state = d.state.join("state.json");
    let saved = std::fs::read(&state).unwrap();
    append(&rec, &(600..610).map(|n| recorded(n, "203")).collect::<Vec<_>>());
    drain(&mut svc);
    drop(svc);
    std::fs::write(&state, &saved).unwrap();
    let mut svc = Service::open(cfg()).unwrap();
    drain(&mut svc);
    let replayed = read_events(&d.out, "unifi.jsonl");
    assert_eq!(replayed.len(), 620);
    assert_eq!(replayed.get(600..610), replayed.get(610..620));
}

#[test]
fn rotation_keeps_every_line_for_a_reader() {
    let d = dirs();
    let rec = d.input.join("unifi.rec");
    append(&rec, &(0..2000).map(|n| recorded(n, "203")).collect::<Vec<_>>());
    let mut svc = Service::open(config(&d, &unifi_files(&d, false, r#""192.0.2.10""#))).unwrap();
    drain(&mut svc);
    let h = svc.health("running");
    let out = h.outputs.get("unifi.jsonl").unwrap();
    assert!(out.rotations >= 1, "{out:?}");
    assert!(d.out.join("unifi.jsonl.1").exists());
    let events = read_events(&d.out, "unifi.jsonl");
    assert_eq!(events.len(), 2000);
    for p in [d.out.join("unifi.jsonl"), d.out.join("unifi.jsonl.1")] {
        assert!(std::fs::metadata(p).unwrap().len() <= 1_048_576);
    }
}

fn nas_event(n: u64, name: &str) -> Value {
    let meta = Value::Object(spud_proto::value::map_of([
        ("audit_id", Value::from(format!("{n:x}"))),
        ("message_timestamp", Value::from(1000)),
        ("event", Value::from(name)),
        ("success", Value::Bool(true)),
        ("service", Value::from("SYSTEM")),
    ]));
    Value::Object(
        spud_feeds::nas::project(&Value::from(ENDPOINT), &meta, &Value::from(0), &[ENDPOINT.to_owned()]).unwrap(),
    )
}

fn doc_line(at: &str, doc: Value) -> Vec<u8> {
    spud_proto::canonical::to_vec(&Value::Object(spud_proto::value::map_of([
        ("received_at", Value::from(at)),
        ("document", doc),
    ])))
}

#[test]
fn storage_and_dns_files_give_events_and_snapshots() {
    let d = dirs();
    let nas_in = d.input.join("nas.rec");
    let dns_in = d.input.join("dns.rec");
    let admit = |events: Vec<Value>| {
        Value::Object(spud_proto::value::map_of([
            ("operation", Value::from("admit")),
            ("events", Value::Array(events)),
        ]))
    };
    let at = "1970-01-01T00:18:20+00:00"; // 1100
    let summary_doc: Value = strict::parse(
        br#"{"operation":"publish","summary":{"schema_version":1,"generated_at":1100,"collection_generated_at":1099,"records":1,"pending_investigations":0,"counters":{},"sources":[],"admission":{"status":"disabled","last_success":null,"accepted_events":0,"errors":0},"response_enabled":false}}"#,
        &strict::Limits::EVENT,
    )
    .unwrap();
    append(
        &nas_in,
        &[
            doc_line(at, admit(vec![nas_event(1, "ESCALATION"), nas_event(2, "ESCALATION")])),
            doc_line(at, admit(vec![nas_event(1, "ESCALATION")])), // repeated: not written twice
            doc_line(at, admit(vec![nas_event(3, "ESCALATION"), nas_event(4, "AUTHENTICATION")])),
            doc_line(at, summary_doc),
        ],
    );
    let dns_doc: Value = strict::parse(
        br#"{"summary":{"schema_version":1,"generated_at":1100,"status":"current","last_success":null,"inventory_status":"unavailable","inventory_last_success":null,"source":"dns-server-readonly-metadata","source_transport":"pinned_ssh","timestamp_basis":"producer_utc_claim","endpoint_authenticated":false,"response_enabled":false,"domains_collected":false,"answers_collected":false,"retained_records":0,"database_bytes":0,"counters":{},"window_seconds":900,"window_records":0,"window_limit":10000,"window_truncated":false,"devices":[],"devices_truncated":false,"identity_meaning":"Controller time-bracketed association claims; not authenticated endpoint identity."},"cases":[]}"#,
        &strict::Limits::EVENT,
    )
    .unwrap();
    append(&dns_in, &[doc_line(at, dns_doc.clone()), doc_line("1970-01-01T01:00:00+00:00", dns_doc.clone())]);
    let extra = format!(
        r#""truenas": {{"endpoints": ["{ENDPOINT}"], "files": [{{"name": "a", "path": "{}"}}]}},
           "dns": {{"site_id": "site-a", "source_label": "dns-server-readonly-metadata", "files": [{{"name": "a", "path": "{}"}}]}}"#,
        nas_in.display(),
        dns_in.display()
    );
    let mut svc = Service::open(config(&d, &extra)).unwrap();
    drain(&mut svc);
    let events = read_events(&d.out, "truenas.jsonl");
    assert_eq!(events.len(), 2);
    let h = svc.health("running");
    let nas = h.inputs.get("truenas:a").unwrap();
    assert_eq!(nas.counts.repeats_not_written, 1);
    assert_eq!(nas.counts.refused.get("nas_retention_only"), Some(&1));
    let snap = std::fs::read(d.out.join("nas-health.json")).unwrap();
    assert!(snap.starts_with(b"{\"admission\":"));
    let dns = h.inputs.get("dns:a").unwrap();
    assert_eq!(dns.counts.snapshots, 1);
    assert_eq!(dns.counts.refused.get("dns_publication_stale"), Some(&1));
    let dns_snap = std::fs::read(d.out.join("dns-context.json")).unwrap();
    assert_eq!(dns_snap, spud_proto::canonical::to_vec(dns_doc.get("summary").unwrap()));
}

#[test]
fn clean_shutdown_flushes_and_reports() {
    let d = dirs();
    append(&d.input.join("unifi.rec"), &[recorded(1, "203")]);
    let mut svc = Service::open(config(&d, &unifi_files(&d, false, r#""192.0.2.10""#))).unwrap();
    let stop = std::sync::atomic::AtomicBool::new(true);
    svc.run(&stop).unwrap();
    let h = health(&d);
    assert_eq!(h.get("state").and_then(Value::as_str), Some("stopped"));
    // Stopped before its first step: nothing read, nothing lost; the next run reads it.
    let mut svc = Service::open(config(&d, &unifi_files(&d, false, r#""192.0.2.10""#))).unwrap();
    drain(&mut svc);
    assert_eq!(read_events(&d.out, "unifi.jsonl").len(), 1);
}

#[test]
fn bad_configuration_and_state_are_refused() {
    let d = dirs();
    let base = |extra: &str| {
        format!(r#"{{"state_dir": "{}", "output_dir": "{}", {extra}}}"#, d.state.display(), d.out.display())
    };
    for (extra, code) in [
        (
            r#""unifi": {"allowed_sources": ["192.0.2.010"], "udp": {"bind": "127.0.0.1:0", "stream": "22222222222222222222222222222222"}}"#,
            "config_allowed_source_invalid",
        ),
        (r#""unifi": {"allowed_sources": ["192.0.2.10"]}"#, "config_no_inputs"),
        (
            r#""unifi": {"allowed_sources": ["192.0.2.10"], "udp": {"bind": "127.0.0.1:0", "stream": "XX"}}"#,
            "config_stream_invalid",
        ),
        (
            r#""unifi": {"allowed_sources": ["192.0.2.10"], "output": "../x", "udp": {"bind": "127.0.0.1:0", "stream": "22222222222222222222222222222222"}}"#,
            "config_output_name_invalid",
        ),
        (
            r#""unifi": {"allowed_sources": ["192.0.2.10"], "udp": {"bind": "127.0.0.1:0", "stream": "22222222222222222222222222222222"}}, "bogus": 1"#,
            "config_invalid",
        ),
        (
            r#""unifi": {"allowed_sources": ["192.0.2.10"], "mapping_version": 3, "udp": {"bind": "127.0.0.1:0", "stream": "22222222222222222222222222222222"}}"#,
            "config_mapping_version_invalid",
        ),
        (
            r#""unifi": {"allowed_sources": ["192.0.2.10"], "mapping_version": 0, "udp": {"bind": "127.0.0.1:0", "stream": "22222222222222222222222222222222"}}"#,
            "config_mapping_version_invalid",
        ),
    ] {
        assert_eq!(Config::parse(base(extra).as_bytes()).unwrap_err(), code, "{extra}");
    }
    std::fs::write(d.state.join("state.json"), b"not json").unwrap();
    std::fs::set_permissions(d.state.join("state.json"), std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    assert_eq!(Service::open(config(&d, &unifi_files(&d, false, r#""192.0.2.10""#))).err(), Some("state_file_invalid"));
}

#[test]
fn gateway_events_are_written_with_mapping_version_2_unless_configured_1() {
    let details = |n: usize| {
        let raw = format!(
            "CEF:0|Ubiquiti|UniFi Network|1|200|Threat Detected|5|src=192.0.2.{} dst=198.51.100.2 spt=1{n} dpt=443 proto=TCP \
             UNIFIipsSignatureId=2009967 UNIFIipsSignature=ET SCAN Example Probe Seen UNIFIpolicyName=Example Policy 1 UNIFIrisk=extreme",
            n + 1
        );
        record::encode_recorded("2026-01-01T00:00:01+00:00", "192.0.2.10", raw.as_bytes())
    };
    let parse = |l: &String| strict::parse(l.as_bytes(), &strict::Limits::EVENT).unwrap();
    for (setting, version) in
        [("", Some(2)), (r#""mapping_version": 2, "#, Some(2)), (r#""mapping_version": 1, "#, None)]
    {
        let d = dirs();
        append(&d.input.join("unifi.rec"), &[recorded(1, "203"), recorded(2, "544"), details(3)]);
        let unifi =
            unifi_files(&d, false, r#""192.0.2.10""#).replacen(r#""unifi": {"#, &format!(r#""unifi": {{{setting}"#), 1);
        let mut svc = Service::open(config(&d, &unifi)).unwrap();
        drain(&mut svc);
        svc.write_health("running").unwrap();
        let events: Vec<Value> = read_events(&d.out, "unifi.jsonl").iter().map(parse).collect();
        assert_eq!(events.len(), 3, "{setting}");
        for e in &events {
            assert_eq!(e.get("mapping_version").and_then(Value::as_i64), version, "{setting}");
        }
        let admin = events.iter().find(|e| e.get("signature_id").and_then(Value::as_str) == Some("544")).unwrap();
        let ips = events.iter().find(|e| e.get("signature_id").and_then(Value::as_str) == Some("200")).unwrap();
        let file = health(&d).get("inputs").unwrap().get("unifi:recorded").unwrap().clone();
        if version.is_some() {
            assert_eq!(admin.get("category").and_then(Value::as_str), Some("admin_access"));
            assert_eq!(
                ips.get("ips").unwrap().get("signature_name").and_then(Value::as_str),
                Some("ET SCAN Example Probe Seen")
            );
            assert_eq!(ips.get("ips").unwrap().get("risk"), Some(&Value::Null));
            assert_eq!(file.get("ips_values_dropped").and_then(Value::as_i64), Some(1));
        } else {
            assert_eq!(admin.get("signature").and_then(Value::as_str), Some("Unclassified UniFi event"));
            assert!(ips.get("ips").unwrap().get("signature_name").is_none());
            assert_eq!(file.get("ips_values_dropped").and_then(Value::as_i64), Some(0));
        }
    }
}

#[test]
fn gateway_context_marks_late_replies_and_names_unnamed_classes() {
    let raw = |n: usize, text: &str| {
        record::encode_recorded(
            &format!("2026-01-01T00:00:{n:02}+00:00"),
            "192.0.2.10",
            format!("CEF:0|Ubiquiti|UniFi Network|1|{text}").as_bytes(),
        )
    };
    let lines = [
        // A server's late reply from its service port to a client's high port, both private.
        raw(1, "203|Blocked|5|src=10.0.0.0 spt=22 dst=192.168.0.0 dpt=50514 proto=TCP"),
        // The same shape sent on purpose from a chosen low source port: marked reply-like too.
        raw(2, "203|Blocked|5|src=10.0.0.0 spt=53 dst=192.168.0.0 dpt=4444 proto=UDP"),
        // An ordinary attempt: a high source port to a service port.
        raw(3, "203|Blocked|5|src=10.0.0.0 spt=51515 dst=192.168.0.0 dpt=22 proto=TCP"),
        // A reply from a site-declared service port above 1023.
        raw(4, "203|Blocked|5|src=172.16.0.0 spt=9443 dst=10.0.0.0 dpt=60000 proto=TCP"),
        // Classes the decoder does not name: the title is kept under the name rule, key names only.
        raw(5, "412|Example Unnamed Event|5|UNIFIcategory=Example src=192.0.2.7"),
        raw(6, "113|Caf\u{e9} Event|5|UNIFIhost=example-host"),
        // A named class: nothing to add.
        raw(7, "544|Admin Accessed|5|UNIFIadmin=someone"),
    ];
    let run = |context: bool| {
        let d = dirs();
        append(&d.input.join("unifi.rec"), &lines);
        let extra = if context { r#""context_output": "unifi-context.jsonl", "service_ports": [9443], "# } else { "" };
        let unifi =
            unifi_files(&d, false, r#""192.0.2.10""#).replacen(r#""unifi": {"#, &format!(r#""unifi": {{{extra}"#), 1);
        let mut svc = Service::open(config(&d, &unifi)).unwrap();
        drain(&mut svc);
        svc.write_health("running").unwrap();
        (read_events(&d.out, "unifi.jsonl"), std::fs::read(d.out.join("unifi-context.jsonl")).ok(), health(&d), d)
    };
    let (events, context, h, _d) = run(true);
    let (plain, none, h_plain, _d2) = run(false);
    // The context never changes an event: same lines, byte for byte, with or without the file.
    assert_eq!(events, plain);
    assert_eq!(events.len(), 7);
    assert!(none.is_none());
    let records: Vec<_> = split(&context.unwrap())
        .iter()
        .map(|l| spud_ingest::event_context::check_gateway_context(l.as_bytes()).unwrap())
        .collect();
    assert_eq!(records.len(), 6);
    let ids: Vec<String> = events
        .iter()
        .map(|l| {
            strict::parse(l.as_bytes(), &strict::Limits::EVENT)
                .unwrap()
                .get("event_id")
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    let direction = |i: usize| {
        let r = records.iter().find(|r| r.event_id == ids[i]).unwrap();
        (r.direction.clone().unwrap(), r.direction_reason.clone().unwrap())
    };
    assert_eq!(direction(0), ("reply_like".into(), "well_known_service_port".into()));
    assert_eq!(direction(1), ("reply_like".into(), "well_known_service_port".into()));
    assert_eq!(direction(2), ("not_reply_like".into(), "destination_port_low".into()));
    assert_eq!(direction(3), ("reply_like".into(), "site_service_port".into()));
    let unnamed = records.iter().find(|r| r.event_id == ids[4]).unwrap();
    assert_eq!(unnamed.class, "412");
    assert_eq!(unnamed.class_title.as_deref(), Some("Example Unnamed Event"));
    assert_eq!(unnamed.extension_keys.as_deref(), Some(&["UNIFIcategory".to_owned(), "src".to_owned()][..]));
    let refused = records.iter().find(|r| r.event_id == ids[5]).unwrap();
    assert_eq!(
        (refused.class_title.as_deref(), refused.extension_keys.as_deref()),
        (None, Some(&["UNIFIhost".to_owned()][..]))
    );
    assert!(records.iter().all(|r| r.event_id != ids[6]));
    // Health counts unnamed classes by number, with or without the context file.
    for h in [&h, &h_plain] {
        let file = h.get("inputs").unwrap().get("unifi:recorded").unwrap();
        let classes = file.get("unclassified_classes").unwrap();
        assert_eq!(classes.get("412").and_then(Value::as_i64), Some(1));
        assert_eq!(classes.get("113").and_then(Value::as_i64), Some(1));
        assert_eq!(file.get("class_titles_dropped").and_then(Value::as_i64), Some(1));
    }
    let file = h.get("inputs").unwrap().get("unifi:recorded").unwrap();
    assert_eq!(file.get("reply_like_blocks").and_then(Value::as_i64), Some(3));
    assert_eq!(file.get("context_records").and_then(Value::as_i64), Some(6));
    // Without declared ports the site port's block is not reply-like.
    let plain_file = h_plain.get("inputs").unwrap().get("unifi:recorded").unwrap();
    assert_eq!(plain_file.get("reply_like_blocks").and_then(Value::as_i64), Some(2));
    assert_eq!(plain_file.get("context_records").and_then(Value::as_i64), Some(0));
}

#[test]
fn gateway_context_settings_are_checked() {
    let d = dirs();
    let base = |extra: &str| {
        format!(
            r#"{{"state_dir": "{}", "output_dir": "{}", "unifi": {{"allowed_sources": ["192.0.2.10"], {extra} "udp": {{"bind": "127.0.0.1:0", "stream": "{STREAM_UDP}"}}}}}}"#,
            d.state.display(),
            d.out.display()
        )
    };
    for (extra, code) in [
        (r#""service_ports": [0],"#, "config_service_ports_invalid"),
        (r#""service_ports": [70000],"#, "config_invalid"),
        (r#""context_output": "unifi.jsonl","#, "config_output_name_repeated"),
        (r#""context_output": "../x","#, "config_output_name_invalid"),
    ] {
        assert_eq!(Config::parse(base(extra).as_bytes()).unwrap_err(), code, "{extra}");
    }
    let many: Vec<String> = (1025..1025 + 65).map(|p: u32| p.to_string()).collect();
    assert_eq!(
        Config::parse(base(&format!(r#""service_ports": [{}],"#, many.join(","))).as_bytes()).unwrap_err(),
        "config_service_ports_invalid"
    );
    assert!(
        Config::parse(base(r#""context_output": "unifi-context.jsonl", "service_ports": [9443, 2049],"#).as_bytes())
            .is_ok()
    );
}

#[test]
fn gateway_device_records_are_off_by_default_and_never_change_an_event() {
    let raw = |n: usize, text: &str| {
        record::encode_recorded(
            &format!("2026-01-01T00:00:{n:02}+00:00"),
            "192.0.2.10",
            format!("CEF:0|Ubiquiti|UniFi Network|1|{text}").as_bytes(),
        )
    };
    let lines = [
        // A wired client connected: the client, where it is attached now, its network.
        raw(
            1,
            "403|Wired Client Connected|5|src=192.0.2.7 UNIFIclientMac=02:00:00:AA:BB:0C UNIFIconnectedToDeviceName=Switch-A UNIFIconnectedToDevicePort=7 UNIFInetworkName=Guests UNIFInetworkVlan=20 UNIFIclientAlias=02:00:00:aa:bb:0c",
        ),
        // A wireless client disconnected: where it WAS attached, apart from where it is.
        raw(
            2,
            "401|Wireless Client Disconnected|5|UNIFIclientMac=02:00:00:aa:bb:0d UNIFIlastConnectedToDeviceName=AP-Hall-A UNIFIwifiBand=5GHz UNIFInetworkName=Guest\u{202E}s",
        ),
        // A firewall block: the source is the client; the destination and the gateway's own keys are not.
        raw(
            3,
            "203|Blocked by Firewall|5|src=192.0.2.8 dst=198.51.100.2 spt=40001 dpt=22 proto=TCP UNIFIsrcClientMac=02:00:00:aa:bb:0e UNIFIdstDeviceMac=02:00:00:00:00:b2 UNIFIdeviceMac=02:00:00:00:00:b3",
        ),
        // A firewall block with no client key: mapped, nothing named, no record.
        raw(4, "203|Blocked by Firewall|5|src=192.0.2.9 dst=198.51.100.2 spt=40002 dpt=22 proto=TCP"),
        // A malformed hardware address: refused and counted, no record.
        raw(5, "400|WiFi Client Connected|5|UNIFIclientMac=not-a-mac"),
        // A class whose keys name the network device itself: never read.
        raw(6, "510|Device Updated|5|UNIFIdeviceMac=02:00:00:00:00:b3 UNIFIdeviceName=AP-Hall-A"),
    ];
    let run = |device: bool| {
        let d = dirs();
        append(&d.input.join("unifi.rec"), &lines);
        let extra = if device { r#""device_output": "unifi-device.jsonl", "# } else { "" };
        let unifi =
            unifi_files(&d, false, r#""192.0.2.10""#).replacen(r#""unifi": {"#, &format!(r#""unifi": {{{extra}"#), 1);
        let mut svc = Service::open(config(&d, &unifi)).unwrap();
        drain(&mut svc);
        assert!(svc.settle_device_output(std::time::Duration::from_secs(5)));
        svc.write_health("running").unwrap();
        (read_events(&d.out, "unifi.jsonl"), std::fs::read(d.out.join("unifi-device.jsonl")).ok(), health(&d), d)
    };
    let (events, device, h, d) = run(true);
    let (plain, none, h_plain, d_plain) = run(false);
    // The event file is the same bytes with or without the device file, no event carries a device
    // key, and routine client lifecycle classes (403, 401, 400) stay out of `unifi.jsonl`.
    assert_eq!(events, plain);
    assert_eq!(
        std::fs::read(d.out.join("unifi.jsonl")).unwrap(),
        std::fs::read(d_plain.out.join("unifi.jsonl")).unwrap()
    );
    assert_eq!(events.len(), 3);
    assert!(events.iter().all(|l| !l.contains("client_mac") && !l.contains("UNIFIclientMac")));
    // Off: no file at all, and no new member in the health record.
    assert!(none.is_none() && !d_plain.out.join("unifi-device.jsonl").exists());
    let file_plain = h_plain.get("inputs").unwrap().get("unifi:recorded").unwrap();
    assert_eq!(file_plain.get("events_written").and_then(Value::as_i64), Some(3));
    assert_eq!(file_plain.get("retention_only_not_written").and_then(Value::as_i64), Some(3));
    for k in ["device_records", "device_values_cleaned", "device_class_unmapped", "device_keys", "device_classes"] {
        assert!(file_plain.get(k).is_none(), "{k}");
    }
    assert!(h_plain.get("device_output").is_none());
    // On: a record for each of the three messages that named something usable, including the
    // retention-only lifecycle messages (403, 401) and the written firewall block (203).
    let records: Vec<_> =
        split(&device.unwrap()).iter().map(|l| strict::parse(l.as_bytes(), &strict::Limits::EVENT).unwrap()).collect();
    assert_eq!(records.len(), 3);
    let ids: Vec<String> = events
        .iter()
        .map(|l| {
            strict::parse(l.as_bytes(), &strict::Limits::EVENT)
                .unwrap()
                .get("event_id")
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    let text = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
    assert_eq!(text(&records[0], "class").as_deref(), Some("403"));
    assert!(text(&records[0], "event_id").is_some_and(|id| id.starts_with("evt-") && !ids.contains(&id)));
    assert_eq!(text(&records[0], "client_mac").as_deref(), Some("02:00:00:aa:bb:0c"));
    assert_eq!(
        (text(&records[0], "attached_now_name").as_deref(), text(&records[0], "attached_now_port").as_deref()),
        (Some("Switch-A"), Some("7"))
    );
    assert_eq!(
        (text(&records[0], "network").as_deref(), text(&records[0], "vlan").as_deref()),
        (Some("Guests"), Some("20"))
    );
    // The alias (display text) is never carried, and "now" and "was" are never mixed.
    assert!(records[0].get("was_attached_name").is_none() && !canonical_text(&records[0]).contains("UNIFIclientAlias"));
    assert_eq!(text(&records[1], "class").as_deref(), Some("401"));
    assert!(text(&records[1], "event_id").is_some_and(|id| id.starts_with("evt-") && !ids.contains(&id)));
    assert_eq!(
        (text(&records[1], "was_attached_name").as_deref(), text(&records[1], "was_radio_band").as_deref()),
        (Some("AP-Hall-A"), Some("5GHz"))
    );
    assert!(records[1].get("attached_now_name").is_none());
    assert_eq!(text(&records[1], "network").as_deref(), Some("Guest\u{FFFD}s"));
    assert_eq!(text(&records[2], "event_id"), Some(ids[0].clone()));
    assert_eq!(text(&records[2], "client_mac").as_deref(), Some("02:00:00:aa:bb:0e"));
    assert!(
        records[2].get("attached_now_mac").is_none()
            && !canonical_text(&records[2]).contains("02:00:00:00:00:b2")
            && !canonical_text(&records[2]).contains("02:00:00:00:00:b3")
    );
    // Health: per key, how often it was present, absent or refused, and the unmapped class.
    let file = h.get("inputs").unwrap().get("unifi:recorded").unwrap();
    let n = |k: &str| file.get(k).and_then(Value::as_i64);
    assert_eq!(
        (n("device_records"), n("device_values_cleaned"), n("device_class_unmapped")),
        (Some(3), Some(1), Some(1))
    );
    let key = |name: &str, field: &str| {
        file.get("device_keys").unwrap().get(name).unwrap().get(field).and_then(Value::as_i64)
    };
    assert_eq!(
        (key("UNIFIclientMac", "present"), key("UNIFIclientMac", "refused"), key("UNIFIclientMac", "absent")),
        (Some(2), Some(1), Some(0))
    );
    assert_eq!((key("UNIFIsrcClientMac", "present"), key("UNIFIsrcClientMac", "absent")), (Some(1), Some(1)));
    assert_eq!(key("UNIFIconnectedToDevicePort", "present"), Some(1));
    let classes = file.get("device_classes").unwrap();
    assert_eq!(
        classes.get("403").unwrap().get("UNIFIconnectedToDevicePort").unwrap().get("present").and_then(Value::as_i64),
        Some(1)
    );
    assert!(classes.get("401").unwrap().get("UNIFIconnectedToDevicePort").is_none());
    let out = h.get("device_output").unwrap();
    assert_eq!(out.get("state").and_then(Value::as_str), Some("active"));
    assert_eq!(
        (out.get("queued").and_then(Value::as_i64), out.get("synced").and_then(Value::as_i64)),
        (Some(3), Some(3))
    );
    drop((d, d_plain));
}

fn canonical_text(v: &Value) -> String {
    String::from_utf8(spud_proto::canonical::to_vec(v)).unwrap()
}

#[test]
fn gateway_device_setting_is_checked_against_every_other_output_name() {
    let d = dirs();
    let base = |extra: &str| {
        format!(
            r#"{{"state_dir": "{}", "output_dir": "{}", "unifi": {{"allowed_sources": ["192.0.2.10"], {extra} "udp": {{"bind": "192.0.2.1:9", "stream": "{STREAM_UDP}"}}}}}}"#,
            d.state.display(),
            d.out.display()
        )
    };
    for (extra, code) in [
        (r#""device_output": "unifi.jsonl","#, "config_output_name_repeated"),
        (r#""device_output": "../x","#, "config_output_name_invalid"),
        (r#""context_output": "same.jsonl", "device_output": "same.jsonl","#, "config_output_name_repeated"),
        // A rotation name of the primary output, and a primary-like name the other way round.
        (r#""device_output": "unifi.jsonl.1","#, "config_output_name_overlaps"),
        (r#""device_output": "unifi.jsonl.8","#, "config_output_name_overlaps"),
        (r#""context_output": "x.jsonl", "device_output": "x.jsonl.3","#, "config_output_name_overlaps"),
        (r#""output": "dev.jsonl.2", "device_output": "dev.jsonl","#, "config_output_name_overlaps"),
        (r#""device_output": "receiver-health.json.1","#, "config_output_name_overlaps"),
    ] {
        assert_eq!(Config::parse(base(extra).as_bytes()).unwrap_err(), code, "{extra}");
    }
    assert!(Config::parse(base(r#""device_output": "unifi-device.jsonl","#).as_bytes()).is_ok());
    assert!(Config::parse(base(r#""device_output": "unifi.jsonl9","#).as_bytes()).is_ok());
    assert!(Config::parse(base("").as_bytes()).unwrap().unifi.unwrap().device_output.is_none());
    assert_eq!(
        Config::parse(base(r#""device_output": "state.json","#).as_bytes()).unwrap_err(),
        "config_output_name_overlaps"
    );
    let mut input_conflict: serde_json::Value =
        serde_json::from_str(&base(r#""device_output": "dev.jsonl","#)).unwrap();
    input_conflict["unifi"]["files"] = serde_json::json!([{
        "name": "recorded", "path": d.out.join("dev.jsonl.2"), "shape": "recorded", "stream": STREAM_FILE
    }]);
    assert_eq!(
        Config::parse(&serde_json::to_vec(&input_conflict).unwrap()).unwrap_err(),
        "config_output_name_overlaps"
    );

    // A storage output, in both directions.
    let nas = |extra: &str| {
        format!(
            r#"{{"state_dir": "{}", "output_dir": "{}", "truenas": {{"endpoints": ["nas-a.example.test"], "output": "nas-a.jsonl", "files": [{{"name": "n", "path": "{}"}}]}}, "unifi": {{"allowed_sources": ["192.0.2.10"], {extra} "udp": {{"bind": "192.0.2.1:9", "stream": "{STREAM_UDP}"}}}}}}"#,
            d.state.display(),
            d.out.display(),
            d.input.join("n.rec").display()
        )
    };
    assert_eq!(
        Config::parse(nas(r#""device_output": "nas-a.jsonl.2","#).as_bytes()).unwrap_err(),
        "config_output_name_overlaps"
    );
    assert_eq!(
        Config::parse(nas(r#""device_output": "nas-a.jsonl","#).as_bytes()).unwrap_err(),
        "config_output_name_repeated"
    );
    let inverse = nas(r#""device_output": "dev.jsonl","#).replace("nas-a.jsonl", "dev.jsonl.2");
    assert_eq!(Config::parse(inverse.as_bytes()).unwrap_err(), "config_output_name_overlaps");
}

#[test]
fn storage_context_setting_is_checked() {
    let d = dirs();
    let base = |context: &str| {
        format!(
            r#"{{"state_dir": "{}", "output_dir": "{}", "truenas": {{"collect": {{{context}"servers": [{{"name": "store-a", "address": "192.0.2.20", "sha256": "{}", "credential_file": "/var/lib/spud-feeds/credentials/store-a.json"}}]}}}}}}"#,
            d.state.display(),
            d.out.display(),
            "ab".repeat(32)
        )
    };
    assert!(Config::parse(base("").as_bytes()).unwrap().truenas.unwrap().collect.unwrap().context.is_none());
    let on = Config::parse(base(r#""context": {}, "#).as_bytes()).unwrap();
    assert_eq!(on.truenas.unwrap().collect.unwrap().context.unwrap().output, "truenas-audit-context.jsonl");
    for (context, code) in [
        (r#""context": {"output": "truenas.jsonl"}, "#, "config_output_name_repeated"),
        (r#""context": {"output": "../x"}, "#, "config_output_name_invalid"),
        (r#""context": {"bogus": 1}, "#, "config_invalid"),
    ] {
        assert_eq!(Config::parse(base(context).as_bytes()).unwrap_err(), code, "{context}");
    }
}

fn unix_secs() -> i64 {
    i64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()).unwrap()
}

/// Job F (D8): the health record says when the socket last accepted a datagram and when an event
/// was last written, so a quiet event file with datagrams still arriving is not read as a dead
/// input. Both are absent until they happen; an empty datagram moves neither; one only retained
/// moves the first; a written event moves both.
#[test]
fn udp_health_says_when_a_datagram_came_and_when_an_event_was_written() {
    let d = dirs();
    let mut svc = Service::open(config(&d, &unifi_files(&d, true, r#""127.0.0.1""#))).unwrap();
    let addr = svc.udp_addr().unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let times = |d: &Dirs| {
        let h = health(d);
        let udp = h.get("udp").unwrap().clone();
        (
            udp.get("last_datagram_at").and_then(Value::as_i64),
            udp.get("last_event_written_at").and_then(Value::as_i64),
            udp,
        )
    };

    // At start: neither member is present (absent, not null).
    svc.write_health("running").unwrap();
    let (got, written, udp) = times(&d);
    assert_eq!((got, written), (None, None));
    assert!(udp.get("last_datagram_at").is_none() && udp.get("last_event_written_at").is_none(), "absent, not null");

    // An empty datagram from the allowed source: counted, moves neither.
    sender.send_to(&[], addr).unwrap();
    drain(&mut svc);
    svc.write_health("running").unwrap();
    let (got, written, udp) = times(&d);
    assert_eq!(udp.get("empty_datagram").and_then(Value::as_i64), Some(1));
    assert_eq!((got, written), (None, None));

    // A retention-only datagram: accepted, not written. The datagram time is set; the event time is not.
    let before = unix_secs();
    sender.send_to(&datagram("404", 1), addr).unwrap();
    drain(&mut svc);
    let after = unix_secs();
    svc.write_health("running").unwrap();
    let (got, written, udp) = times(&d);
    assert_eq!(udp.get("retention_only_not_written").and_then(Value::as_i64), Some(1));
    assert_eq!(udp.get("events_written").and_then(Value::as_i64), Some(0));
    let got = got.expect("set by an accepted datagram that is only retained");
    assert!((before..=after).contains(&got), "{before} <= {got} <= {after}");
    assert_eq!(written, None);
    assert!(read_events(&d.out, "unifi.jsonl").is_empty());

    // A written event: both are set.
    let before = unix_secs();
    sender.send_to(&datagram("203", 2), addr).unwrap();
    drain(&mut svc);
    let after = unix_secs();
    svc.write_health("running").unwrap();
    let (got, written, _) = times(&d);
    assert_eq!(read_events(&d.out, "unifi.jsonl").len(), 1);
    assert!((before..=after).contains(&got.unwrap()));
    assert!((before..=after).contains(&written.expect("set by a written event")));

    // A sudden restart (spud-feeds 5 changed this: the times are kept across a restart). The
    // datagram time was saved with the first datagram's number reservation and is kept; the event
    // time came after the last save and is lost, which errs towards "not heard".
    drop(svc);
    let mut svc = Service::open(config(&d, &unifi_files(&d, true, r#""127.0.0.1""#))).unwrap();
    svc.write_health("running").unwrap();
    let kept = times(&d).0.expect("kept from the save with the reservation");
    assert!(kept <= got.unwrap());
    assert_eq!(times(&d).1, None);
}

/// A datagram from a source that is not allowed moves neither time.
#[test]
fn udp_times_are_not_moved_by_a_source_not_allowed() {
    let d = dirs();
    let mut svc = Service::open(config(&d, &unifi_files(&d, true, r#""192.0.2.10""#))).unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.send_to(&datagram("203", 1), svc.udp_addr().unwrap()).unwrap();
    drain(&mut svc);
    svc.write_health("running").unwrap();
    let h = health(&d);
    let udp = h.get("udp").unwrap();
    assert_eq!(udp.get("source_not_allowed").and_then(Value::as_i64), Some(1));
    assert!(udp.get("last_datagram_at").is_none());
    assert!(udp.get("last_event_written_at").is_none());
}

fn published(d: &Dirs) -> Value {
    strict::parse(&std::fs::read(d.out.join("receiver-health.json")).unwrap(), &strict::Limits::EVENT).unwrap()
}

fn keys(v: &Value) -> Vec<String> {
    let Value::Object(m) = v else { panic!("not an object: {v:?}") };
    m.keys().cloned().collect()
}

/// Job F follow-up: the manager runs as another account and cannot read the private health
/// record, so each health write also publishes `receiver-health.json` in the output directory,
/// with the same helper and mode as the other published files, carrying only what that account
/// needs to tell a quiet receiver from a stopped one.
#[test]
fn receiver_health_is_published_with_only_its_own_members() {
    use std::os::unix::fs::PermissionsExt;
    let d = dirs();
    let mut svc = Service::open(config(&d, &unifi_files(&d, true, r#""127.0.0.1""#))).unwrap();
    assert!(!d.out.join("receiver-health.json").exists(), "nothing before the first health write");
    svc.write_health("running").unwrap();
    let p = published(&d);
    assert_eq!(keys(&p), ["schema", "started_at_unix", "state", "udp", "version", "written_at_unix"]);
    assert_eq!(p.get("schema").and_then(Value::as_str), Some("spudguard.feeds-receiver-health"));
    assert_eq!(p.get("version").and_then(Value::as_i64), Some(1));
    assert_eq!(p.get("state").and_then(Value::as_str), Some("running"));
    let private = health(&d);
    assert_eq!(
        p.get("written_at_unix").and_then(Value::as_i64),
        private.get("written_at_unix").and_then(Value::as_i64)
    );
    assert_eq!(
        p.get("started_at_unix").and_then(Value::as_i64),
        private.get("started_at_unix").and_then(Value::as_i64)
    );
    let udp = p.get("udp").unwrap();
    assert_eq!(keys(udp), ["last_datagram_at", "last_event_written_at"]);
    assert_eq!(udp.get("last_datagram_at"), Some(&Value::Null));
    assert_eq!(udp.get("last_event_written_at"), Some(&Value::Null));
    let mode = std::fs::metadata(d.out.join("receiver-health.json")).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o640, "the mode of the other published files");
    assert_eq!(private.get("receiver_health_errors").and_then(Value::as_i64), Some(0));

    // Rewritten with each health write: a datagram, then the times show.
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.send_to(&datagram("203", 1), svc.udp_addr().unwrap()).unwrap();
    drain(&mut svc);
    svc.write_health("running").unwrap();
    let p = published(&d);
    let private = health(&d);
    let got = p.get("udp").unwrap().get("last_datagram_at").and_then(Value::as_i64);
    assert!(got.is_some());
    assert_eq!(got, private.get("udp").unwrap().get("last_datagram_at").and_then(Value::as_i64));
    assert_eq!(
        p.get("udp").unwrap().get("last_event_written_at").and_then(Value::as_i64),
        private.get("udp").unwrap().get("last_event_written_at").and_then(Value::as_i64)
    );
    assert!(p.get("udp").unwrap().get("last_event_written_at").and_then(Value::as_i64).is_some());
    // Nothing else of the private record leaks: the key sets above are exact; no counts or names.
    let text = String::from_utf8(std::fs::read(d.out.join("receiver-health.json")).unwrap()).unwrap();
    for word in ["pid", "accepted", "bind", "127.0.0.1", "inputs", "outputs", "collectors", "unifi", "memory"] {
        assert!(!text.contains(word), "{word} leaked into {text}");
    }

    // A clean stop: the last published file says the stopped word, as health.json does.
    svc.write_health("stopped").unwrap();
    assert_eq!(published(&d).get("state").and_then(Value::as_str), Some("stopped"));
    assert_eq!(health(&d).get("state").and_then(Value::as_str), Some("stopped"));
}

/// Without a datagram input `udp` is null in the published file.
#[test]
fn receiver_health_udp_is_null_without_a_datagram_input() {
    let d = dirs();
    let mut svc = Service::open(config(&d, &unifi_files(&d, false, r#""192.0.2.10""#))).unwrap();
    svc.write_health("running").unwrap();
    let p = published(&d);
    assert_eq!(p.get("udp"), Some(&Value::Null));
    assert_eq!(p.get("state").and_then(Value::as_str), Some("running"));
}

/// A publish failure is counted in the private record and does not fail the health write; the
/// next write after the fault clears publishes again.
#[test]
fn receiver_health_publish_failure_is_counted_and_not_fatal() {
    let d = dirs();
    let mut svc = Service::open(config(&d, &unifi_files(&d, true, r#""127.0.0.1""#))).unwrap();
    let target = d.out.join("elsewhere.json");
    std::fs::write(&target, b"{}").unwrap();
    std::os::unix::fs::symlink(&target, d.out.join("receiver-health.json")).unwrap();
    svc.write_health("running").unwrap();
    assert_eq!(health(&d).get("receiver_health_errors").and_then(Value::as_i64), Some(1));
    assert_eq!(health(&d).get("state").and_then(Value::as_str), Some("running"));
    assert_eq!(std::fs::read(&target).unwrap(), b"{}", "the link is not followed");
    std::fs::remove_file(d.out.join("receiver-health.json")).unwrap();
    svc.write_health("running").unwrap();
    assert_eq!(health(&d).get("receiver_health_errors").and_then(Value::as_i64), Some(1));
    assert_eq!(published(&d).get("state").and_then(Value::as_str), Some("running"));
}

/// The published file's name is kept for it: no configured output may take it.
#[test]
fn receiver_health_name_is_reserved() {
    let d = dirs();
    let text = format!(
        r#"{{"state_dir": "{}", "output_dir": "{}", "unifi": {{"allowed_sources": ["192.0.2.10"], "output": "receiver-health.json", "udp": {{"bind": "127.0.0.1:0", "stream": "{STREAM_UDP}"}}}}}}"#,
        d.state.display(),
        d.out.display()
    );
    assert_eq!(Config::parse(text.as_bytes()).unwrap_err(), "config_output_name_repeated");
}

fn write_times(d: &Dirs, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    let p = d.state.join("udp-times.json");
    std::fs::write(&p, body).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn udp_member(h: &Value, key: &str) -> Option<i64> {
    h.get("udp").unwrap().get(key).and_then(Value::as_i64)
}

/// spud-feeds 5: the two times survive a clean stop. A retention-only datagram, then a written
/// event, then a clean stop: the first published file after the next start carries both times,
/// and `started_at_unix` is this start's.
#[test]
fn udp_times_survive_a_clean_stop() {
    let d = dirs();
    let cfg = || config(&d, &unifi_files(&d, true, r#""127.0.0.1""#));
    let mut svc = Service::open(cfg()).unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.send_to(&datagram("203", 1), svc.udp_addr().unwrap()).unwrap();
    drain(&mut svc);
    svc.write_health("running").unwrap();
    let before = health(&d);
    let (got, written) = (udp_member(&before, "last_datagram_at"), udp_member(&before, "last_event_written_at"));
    assert!(got.is_some() && written.is_some());
    // A clean stop (the stop flag already set: the loop ends at once and saves).
    svc.run(&std::sync::atomic::AtomicBool::new(true)).unwrap();
    assert_eq!(published(&d).get("state").and_then(Value::as_str), Some("stopped"));
    drop(svc);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let mut svc = Service::open(cfg()).unwrap();
    svc.write_health("running").unwrap();
    let p = published(&d);
    assert_eq!(p.get("udp").unwrap().get("last_datagram_at").and_then(Value::as_i64), got);
    assert_eq!(p.get("udp").unwrap().get("last_event_written_at").and_then(Value::as_i64), written);
    assert!(
        p.get("started_at_unix").and_then(Value::as_i64).unwrap() > got.unwrap(),
        "this start is after the datagram"
    );
    let h = health(&d);
    assert_eq!(udp_member(&h, "last_datagram_at"), got);
    assert_eq!(udp_member(&h, "last_event_written_at"), written);
    let mode = std::os::unix::fs::PermissionsExt::mode(
        &std::fs::metadata(d.state.join("udp-times.json")).unwrap().permissions(),
    );
    assert_eq!(mode & 0o777, 0o600);
}

/// A state directory of the older shape (state.json, no saved times) starts as before, both unknown.
#[test]
fn udp_times_older_state_loads_with_both_unknown() {
    let d = dirs();
    let old =
        format!(r#"{{"format":"spudguard.feeds-state","version":1,"inputs":{{}},"reserved":{{"{STREAM_UDP}":1024}}}}"#);
    std::fs::write(d.state.join("state.json"), old).unwrap();
    std::fs::set_permissions(d.state.join("state.json"), std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let mut svc = Service::open(config(&d, &unifi_files(&d, true, r#""127.0.0.1""#))).unwrap();
    assert_eq!(svc.health("running").udp.as_ref().unwrap().next_sequence, 1025);
    svc.write_health("running").unwrap();
    let h = health(&d);
    assert!(h.get("udp").unwrap().get("last_datagram_at").is_none());
    assert!(h.get("udp").unwrap().get("last_event_written_at").is_none());
    assert_eq!(udp_member(&h, "saved_times_in_future"), Some(0));
    assert_eq!(udp_member(&h, "saved_times_invalid"), Some(0));
    assert_eq!(published(&d).get("udp").unwrap().get("last_datagram_at"), Some(&Value::Null));
}

/// A saved time after the present is dropped and counted; the other one is kept. A member that
/// is not a whole number of seconds is dropped and counted as invalid.
#[test]
fn udp_times_in_the_future_are_dropped_and_counted() {
    let d = dirs();
    write_times(
        &d,
        &format!(
            r#"{{"format":"spudguard.feeds-udp-times","version":1,"stream":"{STREAM_UDP}","last_datagram_at":4102444800,"last_event_written_at":1700000000}}"#
        ),
    );
    let mut svc = Service::open(config(&d, &unifi_files(&d, true, r#""127.0.0.1""#))).unwrap();
    svc.write_health("running").unwrap();
    let h = health(&d);
    assert!(h.get("udp").unwrap().get("last_datagram_at").is_none(), "a future time is not trusted");
    assert_eq!(udp_member(&h, "last_event_written_at"), Some(1_700_000_000));
    assert_eq!(udp_member(&h, "saved_times_in_future"), Some(1));
    assert_eq!(udp_member(&h, "saved_times_invalid"), Some(0));
    drop(svc);

    write_times(
        &d,
        &format!(
            r#"{{"format":"spudguard.feeds-udp-times","version":1,"stream":"{STREAM_UDP}","last_datagram_at":1700000000.5,"last_event_written_at":-3}}"#
        ),
    );
    let mut svc = Service::open(config(&d, &unifi_files(&d, true, r#""127.0.0.1""#))).unwrap();
    svc.write_health("running").unwrap();
    let h = health(&d);
    assert!(h.get("udp").unwrap().get("last_datagram_at").is_none());
    assert!(h.get("udp").unwrap().get("last_event_written_at").is_none());
    assert_eq!(udp_member(&h, "saved_times_invalid"), Some(2));
    drop(svc);

    // A file that does not parse, or is of another stream: both unknown, counted, the receiver starts.
    write_times(&d, "not json");
    let mut svc = Service::open(config(&d, &unifi_files(&d, true, r#""127.0.0.1""#))).unwrap();
    svc.write_health("running").unwrap();
    assert_eq!(udp_member(&health(&d), "saved_times_invalid"), Some(1));
    drop(svc);
    write_times(
        &d,
        r#"{"format":"spudguard.feeds-udp-times","version":1,"stream":"33333333333333333333333333333333","last_datagram_at":1700000000,"last_event_written_at":null}"#,
    );
    let mut svc = Service::open(config(&d, &unifi_files(&d, true, r#""127.0.0.1""#))).unwrap();
    svc.write_health("running").unwrap();
    let h = health(&d);
    assert!(h.get("udp").unwrap().get("last_datagram_at").is_none(), "another stream's time is not used");
    assert_eq!(udp_member(&h, "saved_times_invalid"), Some(1));
}

/// A sudden stop (no final save) keeps the value saved before it and loses only the newest.
#[test]
fn udp_times_sudden_stop_keeps_the_earlier_saved_value() {
    let d = dirs();
    write_times(
        &d,
        &format!(
            r#"{{"format":"spudguard.feeds-udp-times","version":1,"stream":"{STREAM_UDP}","last_datagram_at":1600000000,"last_event_written_at":1700000000}}"#
        ),
    );
    let cfg = || config(&d, &unifi_files(&d, true, r#""127.0.0.1""#));
    let mut svc = Service::open(cfg()).unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    // The first datagram reserves a block of numbers; the times ride along with that state save.
    sender.send_to(&datagram("404", 1), svc.udp_addr().unwrap()).unwrap();
    drain(&mut svc);
    svc.write_health("running").unwrap();
    let got = udp_member(&health(&d), "last_datagram_at").unwrap();
    assert!(got > 1_700_000_000);
    // A written event after it: no state save follows, so this newest time is only in memory.
    sender.send_to(&datagram("203", 2), svc.udp_addr().unwrap()).unwrap();
    drain(&mut svc);
    svc.write_health("running").unwrap();
    assert!(udp_member(&health(&d), "last_event_written_at").unwrap() >= got);
    drop(svc); // sudden: no clean stop
    let mut svc = Service::open(cfg()).unwrap();
    svc.write_health("running").unwrap();
    let h = health(&d);
    assert_eq!(udp_member(&h, "last_datagram_at"), Some(got), "kept from the save with the reservation");
    assert_eq!(udp_member(&h, "last_event_written_at"), Some(1_700_000_000), "the newest is lost, the earlier kept");
}

#[test]
fn with_both_device_settings_absent_every_output_is_the_bytes_an_independent_projection_gives() {
    use spud_feeds::unifi;
    let bodies = [
        "403|Wired Client Connected|5|src=192.0.2.7 UNIFIclientMac=02:00:00:aa:bb:0c UNIFIconnectedToDeviceName=Switch-A UNIFInetworkName=Guests",
        "401|Wireless Client Disconnected|5|UNIFIclientMac=02:00:00:aa:bb:0d UNIFIlastConnectedToDeviceName=AP-Hall-A",
        "203|Blocked by Firewall|5|src=192.0.2.8 dst=198.51.100.2 spt=40001 dpt=22 proto=TCP UNIFIsrcClientMac=02:00:00:aa:bb:0e",
        "510|Device Updated|5|UNIFIdeviceMac=02:00:00:00:00:b3 UNIFIdeviceName=AP-Hall-A",
    ];
    let raws: Vec<Vec<u8>> =
        bodies.iter().map(|b| format!("CEF:0|Ubiquiti|UniFi Network|1|{b}").into_bytes()).collect();
    let stamps: Vec<String> = (1..=raws.len()).map(|n| format!("2026-01-01T00:00:{n:02}+00:00")).collect();
    let d = dirs();
    let lines: Vec<Vec<u8>> =
        raws.iter().zip(&stamps).map(|(r, t)| record::encode_recorded(t, "192.0.2.10", r)).collect();
    append(&d.input.join("unifi.rec"), &lines);
    let mut svc = Service::open(config(&d, &unifi_files(&d, false, r#""192.0.2.10""#))).unwrap();
    drain(&mut svc);
    // Expected bytes: the same rows through the projection with no options, as today's code does.
    let allowed = vec!["192.0.2.10".to_owned()];
    let site = unifi::Site { stream: STREAM_FILE, allowed_sources: &allowed };
    let mut expected = Vec::new();
    for (i, (raw, at)) in raws.iter().zip(&stamps).enumerate() {
        let row = unifi::Received {
            sequence: i as i64 + 1,
            received_at: at,
            source_ip: "192.0.2.10",
            raw,
            sha256: None,
            canonical_json: None,
        };
        let event = unifi::project_as(&row, &site, unifi::Mapping::DEFAULT).unwrap().event;
        if !unifi::retention_only(event.get("signature_id").and_then(Value::as_str).unwrap()) {
            expected.extend(spud_feeds::service::event_line(&event).unwrap());
        }
    }
    assert_eq!(std::fs::read(d.out.join("unifi.jsonl")).unwrap(), expected);
    // No other file is made for the gateway: no device file, no context file (not asked for).
    let mut names: Vec<String> =
        std::fs::read_dir(&d.out).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    assert_eq!(names, ["unifi.jsonl"]);
    // And the health record has none of the new members.
    svc.write_health("running").unwrap();
    let h = health(&d);
    assert!(h.get("device_output").is_none());
    let f = h.get("inputs").unwrap().get("unifi:recorded").unwrap();
    assert_eq!(f.get("events_written").and_then(Value::as_i64), Some(2));
    assert_eq!(f.get("retention_only_not_written").and_then(Value::as_i64), Some(2));
    for k in ["device_records", "device_values_cleaned", "device_class_unmapped", "device_keys", "device_classes"] {
        assert!(f.get(k).is_none(), "{k}");
    }
}

#[test]
fn lifecycle_400_to_404_skip_unifi_jsonl_by_default_and_emit_device_records_while_200_and_203_write_both() {
    use spud_feeds::unifi;
    let raw = |n: usize, text: &str| {
        record::encode_recorded(
            &format!("2026-01-01T00:00:{n:02}+00:00"),
            "192.0.2.10",
            format!("CEF:0|Ubiquiti|UniFi Network|1|{text}").as_bytes(),
        )
    };
    let lines = [
        raw(
            1,
            "400|WiFi Client Connected|5|src=192.0.2.1 UNIFIclientMac=02:00:00:aa:bb:00 UNIFIconnectedToDeviceName=AP-A UNIFInetworkName=LAN UNIFInetworkVlan=10 UNIFIwifiBand=5GHz",
        ),
        raw(
            2,
            "401|WiFi Client Disconnected|5|src=192.0.2.2 UNIFIclientMac=02:00:00:aa:bb:01 UNIFIlastConnectedToDeviceName=AP-A UNIFInetworkName=LAN UNIFInetworkVlan=10 UNIFIwifiBand=5GHz",
        ),
        raw(
            3,
            "402|WiFi Client Roamed|5|src=192.0.2.3 UNIFIclientMac=02:00:00:aa:bb:02 UNIFIconnectedToDeviceName=AP-B UNIFIlastConnectedToDeviceName=AP-A UNIFIwifiBand=6GHz UNIFIlastConnectedToWiFiBand=5GHz",
        ),
        raw(
            4,
            "403|Wired Client Connected|5|src=192.0.2.4 UNIFIclientMac=02:00:00:aa:bb:03 UNIFIconnectedToDeviceName=Switch-A UNIFIconnectedToDevicePort=3 UNIFInetworkName=LAN UNIFInetworkVlan=10",
        ),
        raw(
            5,
            "404|Wired Client Disconnected|5|src=192.0.2.5 UNIFIclientMac=02:00:00:aa:bb:04 UNIFIlastConnectedToDeviceName=Switch-A UNIFIlastConnectedToDevicePort=3 UNIFInetworkName=LAN UNIFInetworkVlan=10",
        ),
        raw(
            6,
            "200|Threat Detected|7|src=192.0.2.6 dst=198.51.100.2 spt=41000 dpt=443 proto=TCP UNIFIipsSignatureId=2009967 UNIFIsrcClientMac=02:00:00:aa:bb:06",
        ),
        raw(
            7,
            "203|Blocked by Firewall|5|src=192.0.2.7 spt=22 dst=198.51.100.7 dpt=50514 proto=TCP UNIFIsrcClientMac=02:00:00:aa:bb:07",
        ),
    ];
    let d = dirs();
    append(&d.input.join("unifi.rec"), &lines);
    let extra = r#""device_output": "unifi-device.jsonl", "context_output": "unifi-context.jsonl", "#;
    let unifi_cfg =
        unifi_files(&d, false, r#""192.0.2.10""#).replacen(r#""unifi": {"#, &format!(r#""unifi": {{{extra}"#), 1);
    let mut svc = Service::open(config(&d, &unifi_cfg)).unwrap();
    drain(&mut svc);
    assert!(svc.settle_device_output(std::time::Duration::from_secs(5)));
    svc.write_health("running").unwrap();

    // Only 200 and 203 enter `unifi.jsonl`; 400..=404 stay out.
    let events: Vec<Value> = read_events(&d.out, "unifi.jsonl")
        .iter()
        .map(|l| strict::parse(l.as_bytes(), &strict::Limits::EVENT).unwrap())
        .collect();
    let event_classes: Vec<&str> =
        events.iter().map(|e| e.get("signature_id").and_then(Value::as_str).unwrap()).collect();
    assert_eq!(event_classes, ["200", "203"]);

    // Context records are emitted only for written events that carry context (here 203 firewall block).
    let ctx: Vec<_> = split(&std::fs::read(d.out.join("unifi-context.jsonl")).unwrap())
        .iter()
        .map(|l| spud_ingest::event_context::check_gateway_context(l.as_bytes()).unwrap())
        .collect();
    assert_eq!(ctx.len(), 1);
    assert_eq!(ctx[0].class, "203");

    // Device inventory still receives all seven records (`400..=404`, `200`, `203`).
    let dev: Vec<spud_proto::Map> = split(&std::fs::read(d.out.join("unifi-device.jsonl")).unwrap())
        .iter()
        .map(|l| strict::parse(l.as_bytes(), &strict::Limits::EVENT).unwrap().as_object().unwrap().clone())
        .collect();
    assert_eq!(dev.len(), 7);
    for rec in &dev {
        assert!(unifi::device_record_ok(rec), "{rec:?}");
    }
    let dev_classes: Vec<&str> = dev.iter().map(|r| r.get("class").and_then(Value::as_str).unwrap()).collect();
    assert_eq!(dev_classes, ["400", "401", "402", "403", "404", "200", "203"]);

    let h = health(&d);
    let file = h.get("inputs").unwrap().get("unifi:recorded").unwrap();
    assert_eq!(file.get("lines").and_then(Value::as_i64), Some(7));
    assert_eq!(file.get("events_written").and_then(Value::as_i64), Some(2));
    assert_eq!(file.get("retention_only_not_written").and_then(Value::as_i64), Some(5));
    assert_eq!(file.get("context_records").and_then(Value::as_i64), Some(1));
    assert_eq!(file.get("device_records").and_then(Value::as_i64), Some(7));
    let side = h.get("device_output").unwrap();
    assert_eq!(
        (side.get("queued").and_then(Value::as_i64), side.get("synced").and_then(Value::as_i64)),
        (Some(7), Some(7))
    );
    assert!(h.get("otlp").is_none(), "otlp key must stay absent when otlp is off");
}

#[test]
fn otlp_loopback_receiver_writes_scrubbed_events_and_rejects_non_loopback() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    let d = dirs();
    // 1. Non-loopback bind refused by Config::parse.
    let bad = format!(
        r#"{{"state_dir": "{}", "output_dir": "{}", "otlp": {{"bind": "0.0.0.0:4318"}}}}"#,
        d.state.display(),
        d.out.display()
    );
    assert_eq!(Config::parse(bad.as_bytes()).unwrap_err(), "config_otlp_bind_invalid");

    // 2. Pick a free loopback port and open Service with otlp enabled.
    let port = {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let otlp_cfg = format!(r#""otlp": {{"bind": "127.0.0.1:{port}", "output": "otlp.jsonl"}}"#);
    let mut svc = Service::open(config(&d, &otlp_cfg)).unwrap();
    let addr = svc.otlp_addr().expect("otlp bound address");
    assert_eq!(addr.port(), port);

    // Send two OTLP log records in one batch (verifying no empty-event_id dedup collision) with a secret.
    let tok = format!("{}{}", "sk-", "synthetic-8888");
    let body = format!(
        r#"{{"resourceLogs":[{{"resource":{{"attributes":[{{"key":"service.name","value":{{"stringValue":"claude-code"}}}}]}},"scopeLogs":[{{"scope":{{"name":"tools"}},"logRecords":[{{"observedTimeUnixNano":"1734400000000000000","severityText":"INFO","attributes":[{{"key":"event.name","value":{{"stringValue":"tool.use"}}}},{{"key":"tool.name","value":{{"stringValue":"shell"}}}},{{"key":"api_key","value":{{"stringValue":"{tok}"}}}}]}},{{"observedTimeUnixNano":"1734400001000000000","severityText":"WARN","attributes":[{{"key":"event.name","value":{{"stringValue":"tool.use"}}}},{{"key":"tool.name","value":{{"stringValue":"edit"}}}}]}}]}}]}}]}}"#
    );
    let req = format!(
        "POST /v1/logs HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
    stream.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    assert!(resp.ends_with("\r\n\r\n{}"), "{resp}");

    // Step and flush into rotating otlp.jsonl.
    assert!(svc.step().unwrap());
    svc.write_health("running").unwrap();

    let raw = std::fs::read_to_string(d.out.join("otlp.jsonl")).unwrap();
    assert!(!raw.contains(&tok), "secret must be scrubbed before disk write");
    let lines: Vec<Value> = raw.lines().map(|l| strict::parse(l.as_bytes(), &strict::Limits::EVENT).unwrap()).collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0].get("schema").and_then(Value::as_str), Some("spudguard.otlp-agent-event.v1"));
    assert_eq!(lines[0].get("service_name").and_then(Value::as_str), Some("claude-code"));
    assert_eq!(lines[0].get("tool_name").and_then(Value::as_str), Some("shell"));
    assert_eq!(lines[0].get("attributes").unwrap().get("api_key").and_then(Value::as_str), Some("[REDACTED]"));
    assert_eq!(lines[1].get("tool_name").and_then(Value::as_str), Some("edit"));

    let h = health(&d);
    let otlp_h = h.get("otlp").expect("otlp health section");
    assert_eq!(otlp_h.get("requests_ok").and_then(Value::as_i64), Some(1));
    assert_eq!(otlp_h.get("events_accepted").and_then(Value::as_i64), Some(2));
    assert_eq!(otlp_h.get("redacted_fields").and_then(Value::as_i64), Some(1));
    assert_eq!(otlp_h.get("serialize_errors").and_then(Value::as_i64), Some(0));

    // Output overlapping another stream's rotation slot is rejected unconditionally.
    let overlap = format!(
        r#"{{"state_dir": "{}", "output_dir": "{}", "unifi": {{"output": "u.jsonl", "allowed_sources": ["192.0.2.1"], "files": [{{"name": "f", "shape": "recorded", "stream": "{STREAM_FILE}", "path": "/nonexistent/u.log"}}]}}, "otlp": {{"bind": "127.0.0.1:{port}", "output": "u.jsonl.1"}}}}"#,
        d.state.display(),
        d.out.display()
    );
    assert_eq!(Config::parse(overlap.as_bytes()).unwrap_err(), "config_output_name_overlaps");

    // Input (including bearer_token_file) colliding with any required private state writer is rejected.
    let state_collide = format!(
        r#"{{"state_dir": "{}", "output_dir": "{}", "otlp": {{"bind": "127.0.0.1:{port}", "output": "otlp.jsonl", "bearer_token_file": "{}"}}}}"#,
        d.state.display(),
        d.out.display(),
        d.state.join("health.json").display()
    );
    assert_eq!(Config::parse(state_collide.as_bytes()).unwrap_err(), "config_output_name_overlaps");
}

#[test]
fn otlp_clean_shutdown_drains_more_than_one_batch() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::AtomicBool;

    let d = dirs();
    let port = {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let otlp_cfg = format!(
        r#""otlp": {{"bind": "127.0.0.1:{port}", "output": "otlp.jsonl", "rate_per_second": 500, "burst": 500, "max_queued_events": 1024}}"#
    );
    let mut svc = Service::open(config(&d, &otlp_cfg)).unwrap();
    let addr = svc.otlp_addr().expect("otlp addr");

    // Enqueue 300 events (> 256 BATCH_LINES) BEFORE running Service::run with stop=true.
    let mut records = String::from("[");
    for i in 0..100 {
        if i > 0 {
            records.push(',');
        }
        records.push_str(&format!(
            r#"{{"severityText":"INFO","attributes":[{{"key":"seq","value":{{"intValue":"{i}"}}}}]}}"#
        ));
    }
    records.push(']');
    let body = format!(
        r#"{{"resourceLogs":[{{"resource":{{"attributes":[{{"key":"service.name","value":{{"stringValue":"bulk"}}}}]}},"scopeLogs":[{{"logRecords":{records}}}]}}]}}"#
    );
    let req = format!(
        "POST /v1/logs HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    for _ in 0..3 {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    }

    // Immediate clean stop must drain ALL 300 queued events before reporting stopped.
    let stop = AtomicBool::new(true);
    svc.run(&stop).unwrap();

    let raw = std::fs::read_to_string(d.out.join("otlp.jsonl")).unwrap();
    assert_eq!(raw.lines().count(), 300, "shutdown must drain every queued OTLP batch");
}

#[test]
fn firewall_log_input_normalizes_multivendor_drops_pass_by_default_and_refuses_overlap() {
    let d = dirs();
    // Empty firewall.files is rejected cleanly.
    let empty_fw = format!(
        r#"{{"state_dir": "{}", "output_dir": "{}", "firewall": {{"output": "firewall.jsonl", "files": []}}}}"#,
        d.state.display(),
        d.out.display()
    );
    assert_eq!(Config::parse(empty_fw.as_bytes()).unwrap_err(), "config_firewall_no_files");

    // Overlapping firewall output with another output's rotation slot is rejected.
    let overlap_fw = format!(
        r#"{{"state_dir": "{}", "output_dir": "{}", "unifi": {{"output": "u.jsonl", "allowed_sources": ["192.0.2.1"], "files": [{{"name": "f", "shape": "recorded", "stream": "{STREAM_FILE}", "path": "/nonexistent/u.log"}}]}}, "firewall": {{"output": "u.jsonl.1", "files": [{{"name": "edge", "path": "/nonexistent/fw.log"}}]}}}}"#,
        d.state.display(),
        d.out.display()
    );
    assert_eq!(Config::parse(overlap_fw.as_bytes()).unwrap_err(), "config_output_name_overlaps");

    let fw_in = d.input.join("edge-fw.log");
    let sample = concat!(
        "<134>1 2026-12-17T10:00:00Z gw filterlog 123 - - 42,,,1000000103,igb0,match,block,in,4,0x0,,58,1234,0,DF,6,tcp,60,198.51.100.25,192.0.2.10,54321,22,0,S,1,0,65535,,\n",
        "44,,,1000000105,igb0,match,reject,in,4,0x0,,58,1236,0,DF,6,tcp,60,198.51.100.27,192.0.2.10,54323,23,0,S,1,0,65535,,\n",
        "<134>1 2026-12-17T10:00:01Z gw filterlog 123 - - 43,,,1000000104,igb0,match,pass,in,4,0x0,,58,1235,0,DF,6,tcp,60,198.51.100.26,192.0.2.10,54322,443,0,S,1,0,65535,,\n",
        "firewall,info drop-wan input: in:ether1 out:(unknown 0), src-mac 02:00:00:00:00:01, proto TCP (SYN), 198.51.100.44:49152->192.0.2.1:445, len 60\r\n",
        "Dec 17 10:01:02 fw kernel: [12345.678] NFT-DROP: IN=eth0 OUT= SRC=203.0.113.9 DST=192.0.2.50 LEN=60 PROTO=TCP SPT=40000 DPT=2222\n",
        "garbage line that is not a firewall log\n",
    );
    std::fs::write(&fw_in, sample).unwrap();

    let fw_cfg = format!(
        r#""firewall": {{"output": "firewall.jsonl", "vendor": "auto", "files": [{{"name": "edge", "path": "{}"}}]}}"#,
        fw_in.display()
    );
    let mut svc = Service::open(config(&d, &fw_cfg)).unwrap();
    assert!(svc.step().unwrap());
    svc.write_health("running").unwrap();

    let raw = std::fs::read_to_string(d.out.join("firewall.jsonl")).unwrap();
    let lines: Vec<Value> = raw.lines().map(|l| strict::parse(l.as_bytes(), &strict::Limits::EVENT).unwrap()).collect();
    assert_eq!(lines.len(), 4, "expected 4 block/reject events (pass suppressed by default, garbage refused)");
    assert_eq!(lines[0].get("schema").and_then(Value::as_str), Some("spudguard.firewall-log.v1"));
    assert_eq!(lines[0].get("vendor").and_then(Value::as_str), Some("opnsense_pfsense"));
    assert_eq!(lines[0].get("src_ip").and_then(Value::as_str), Some("198.51.100.25"));
    assert_eq!(lines[0].get("dst_port").and_then(Value::as_i64), Some(22));
    assert!(lines[0].get("event_id").and_then(Value::as_str).is_some_and(|s| s.starts_with("fw-")));
    assert_eq!(lines[1].get("vendor").and_then(Value::as_str), Some("opnsense_pfsense"));
    assert_eq!(lines[1].get("action").and_then(Value::as_str), Some("reject"));
    assert_eq!(lines[1].get("dst_port").and_then(Value::as_i64), Some(23));
    assert_eq!(lines[2].get("vendor").and_then(Value::as_str), Some("mikrotik"));
    assert_eq!(lines[2].get("dst_port").and_then(Value::as_i64), Some(445));
    assert_eq!(lines[3].get("vendor").and_then(Value::as_str), Some("linux_netfilter"));
    assert_eq!(lines[3].get("dst_port").and_then(Value::as_i64), Some(2222));

    let h = health(&d);
    let edge = h.get("inputs").unwrap().get("firewall:edge").unwrap();
    assert_eq!(edge.get("events_written").and_then(Value::as_i64), Some(4));
    assert_eq!(edge.get("retention_only_not_written").and_then(Value::as_i64), Some(1));
    assert_eq!(edge.get("refused").unwrap().get("firewall_log_unknown_format").and_then(Value::as_i64), Some(1));
}
