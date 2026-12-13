//! The collector over the network, against a fake storage server on loopback: TLS with a test
//! authority made while the test runs, the WebSocket, JSON-RPC, and every way the server can
//! misbehave. Also the service with the collector configured, and `--check`.
#![forbid(unsafe_code)]

mod fake_nas;

use fake_nas::{Answer, Behaviour, FAKE_KEY, Fake, Login, USERNAME, frame, pin_of, pki, row, self_signed, start};
use spud_feeds::collect::{CollectConfig, Collector, NetworkConnector};
use spud_feeds::output::Appender;
use spud_feeds::service::{Config, Service};
use spud_ingest::native;
use spud_proto::{Value, strict};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

struct Dirs {
    _root: tempfile::TempDir,
    state: PathBuf,
    out: PathBuf,
    secrets: PathBuf,
}

fn dirs() -> Dirs {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    let out = root.path().join("out");
    let secrets = root.path().join("credentials");
    for d in [&state, &out, &secrets] {
        std::fs::create_dir(d).unwrap();
    }
    for d in [&state, &secrets] {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    Dirs { _root: root, state, out, secrets }
}

fn credential(d: &Dirs, name: &str, expires: &str, key: &str) -> PathBuf {
    let path = d.secrets.join(format!("{name}.json"));
    let text = format!(
        r#"{{"endpoint": "{name}", "username": "{USERNAME}", "api_key": "{key}", "api_key_id": 3, "expires_at": "{expires}"}}"#
    );
    std::fs::write(&path, text).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path
}

fn write_pem(d: &Dirs, name: &str, pem: &str) -> PathBuf {
    let p = d.secrets.join(name);
    std::fs::write(&p, pem).unwrap();
    p
}

struct Server<'a> {
    name: &'a str,
    port: u16,
    ca: Option<&'a Path>,
    pin: Option<String>,
    tls_name: Option<&'a str>,
}

fn server_json(d: &Dirs, s: &Server<'_>) -> String {
    let cred = d.secrets.join(format!("{}.json", s.name));
    let mut text = format!(
        r#"{{"name": "{}", "address": "127.0.0.1", "port": {}, "credential_file": "{}", "bind": "127.0.0.1""#,
        s.name,
        s.port,
        cred.display()
    );
    if let Some(ca) = s.ca {
        text.push_str(&format!(r#", "ca_file": "{}""#, ca.display()));
    }
    if let Some(pin) = &s.pin {
        text.push_str(&format!(r#", "sha256": "{pin}""#));
    }
    if let Some(n) = s.tls_name {
        text.push_str(&format!(r#", "tls_name": "{n}""#));
    }
    text.push('}');
    text
}

fn collect_json(d: &Dirs, servers: &[Server<'_>], extra: &str) -> String {
    let list: Vec<String> = servers.iter().map(|s| server_json(d, s)).collect();
    format!(r#"{{"servers": [{}]{extra}}}"#, list.join(", "))
}

fn collector(d: &Dirs, text: &str) -> Result<Collector, &'static str> {
    let cfg: CollectConfig = serde_json::from_str(text).unwrap();
    let sink = Box::new(Appender::open(&d.out.join("truenas.jsonl"), 64 * 1024 * 1024, 2).unwrap());
    let connector = Box::new(NetworkConnector::new(&cfg)?);
    Collector::open(&cfg, "nas-health.json", &d.state, &d.out, sink, connector)
}

fn lines(path: &Path) -> Vec<String> {
    let data = std::fs::read(path).unwrap_or_default();
    data.split(|b| *b == b'\n').filter(|l| !l.is_empty()).map(|l| String::from_utf8(l.to_vec()).unwrap()).collect()
}

fn events(d: &Dirs, names: &[&str]) -> Vec<String> {
    let all = lines(&d.out.join("truenas.jsonl"));
    for l in &all {
        let e = strict::parse(l.as_bytes(), &strict::Limits::EVENT).unwrap();
        native::validate_nas(&e, names).unwrap();
        // What the manager admits: no retention-only row, no time in the future.
        native::validate_for_admission(&e, "truenas-audit-v1", names, now() as f64 + 600.0).unwrap();
    }
    all
}

/// No written file under these folders contains the key.
fn assert_key_nowhere(roots: &[&Path]) {
    fn walk(p: &Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(p).unwrap() {
            let e = e.unwrap();
            let path = e.path();
            if e.file_type().unwrap().is_dir() {
                walk(&path, out);
            } else {
                out.push(path);
            }
        }
    }
    let mut files = Vec::new();
    for r in roots {
        walk(r, &mut files);
    }
    assert!(!files.is_empty());
    for f in files {
        let data = std::fs::read(&f).unwrap();
        assert!(!data.windows(FAKE_KEY.len()).any(|w| w == FAKE_KEY.as_bytes()), "the key is in {}", f.display());
    }
}

const FUTURE: &str = "2099-01-01T00:00:00+00:00";

struct Setup {
    d: Dirs,
    fake: Fake,
    pki: fake_nas::Pki,
    ca: PathBuf,
}

fn setup() -> Setup {
    let d = dirs();
    let p = pki(&["127.0.0.1"]);
    let fake = start(&p);
    let ca = write_pem(&d, "store-a.pem", &p.ca_pem);
    credential(&d, "store-a", FUTURE, FAKE_KEY);
    Setup { d, fake, pki: p, ca }
}

impl Setup {
    fn both(&self) -> String {
        let s = Server { name: "store-a", port: self.fake.addr.port(), ca: Some(&self.ca), pin: Some(pin_of(&self.pki.leaf)), tls_name: None };
        collect_json(&self.d, &[s], "")
    }
}

#[test]
fn first_poll_continue_restart_and_crash_between_events_and_place() {
    let s = setup();
    let stop = AtomicBool::new(false);
    let t = now();
    s.fake.add(&[
        row(t - 60, "AUTHENTICATION", false, "SYSTEM", Some("0a-1")),
        row(t - 40, "ESCALATION", true, "SYSTEM", Some("0a-2")),
        row(t - 30, "AUTHENTICATION", true, "SYSTEM", Some("0a-3")),
        row(t - 20, "REJECT", false, "SUDO", None),
    ]);
    let text = s.both();
    let mut c = collector(&s.d, &text).unwrap();
    let st = c.poll("store-a", t, &stop).unwrap();
    assert_eq!((st.events, st.rows), (3, 4));
    assert_eq!(events(&s.d, &["store-a"]).len(), 3);
    let h = c.health(t);
    assert_eq!(h["store-a"].credential_days_left.map(|d| d > 20_000), Some(true));
    assert_eq!(h["store-a"].last_success_unix, Some(t));
    // The summary file is in the receiving side's form.
    c.write_summary(t).unwrap();
    let summary = std::fs::read(s.d.out.join("nas-health.json")).unwrap();
    let v = strict::parse(&summary, &strict::Limits::default()).unwrap();
    spud_feeds::nas::validate_health(&v, &["store-a".to_owned()]).unwrap();
    assert_eq!(spud_feeds::nas::publish(&v, &["store-a".to_owned()], t as f64).unwrap(), summary);

    // A second poll continues without repeating; a late row inside the overlap is recovered.
    s.fake.add(&[row(t + 20, "AUTHENTICATION", false, "SYSTEM", Some("0b-1")), row(t - 50, "REJECT", false, "SUDO", Some("0b-2"))]);
    c.poll("store-a", t + 60, &stop).unwrap();
    assert_eq!(events(&s.d, &["store-a"]).len(), 5);

    // A restart in the middle: a new collector from the saved state continues.
    drop(c);
    let mut c = collector(&s.d, &text).unwrap();
    s.fake.add(&[row(t + 80, "AUTHENTICATION", false, "SYSTEM", Some("0c-1"))]);
    c.poll("store-a", t + 120, &stop).unwrap();
    let after_restart = events(&s.d, &["store-a"]);
    assert_eq!(after_restart.len(), 6);
    let unique: std::collections::BTreeSet<&String> = after_restart.iter().collect();
    assert_eq!(unique.len(), 6, "nothing repeated");

    // A crash after the events are written but before the place is saved: the window is read
    // again and the same events are written again, byte for byte (the manager drops them by id).
    let saved = std::fs::read(s.d.state.join("collector.json")).unwrap();
    s.fake.add(&[row(t + 150, "AUTHENTICATION", false, "SYSTEM", Some("0d-1"))]);
    c.poll("store-a", t + 180, &stop).unwrap();
    drop(c);
    let before_crash = events(&s.d, &["store-a"]);
    assert_eq!(before_crash.len(), 7);
    std::fs::write(s.d.state.join("collector.json"), saved).unwrap();
    let mut c = collector(&s.d, &text).unwrap();
    c.poll("store-a", t + 181, &stop).unwrap();
    let replayed = events(&s.d, &["store-a"]);
    assert_eq!(replayed.len(), 8);
    assert_eq!(replayed[7], replayed[6], "the repeated event is identical, with the same id");
    let ids: std::collections::BTreeSet<String> = replayed
        .iter()
        .map(|l| strict::parse(l.as_bytes(), &strict::Limits::EVENT).unwrap().get("event_id").unwrap().as_str().unwrap().to_owned())
        .collect();
    assert_eq!(ids.len(), 7, "no event lost, none new");
    // Only the two methods were ever sent.
    let methods = s.fake.methods.lock().unwrap().clone();
    assert!(methods.iter().all(|m| m == "auth.login_ex" || m == "audit.query"), "{methods:?}");
    assert_eq!(methods.iter().filter(|m| *m == "auth.login_ex").count(), s.fake.connections.load(Ordering::SeqCst));
    let health = serde_json::to_string(&c.health(t + 181)).unwrap();
    assert!(!health.contains(FAKE_KEY) && !health.contains(USERNAME));
    assert_key_nowhere(&[&s.d.state, &s.d.out]);
}

#[test]
fn a_saturated_window_is_split_and_a_saturated_second_is_a_gap() {
    let s = setup();
    let stop = AtomicBool::new(false);
    let t = now();
    let mut rows = Vec::new();
    for i in 0..250 {
        rows.push(row(t - 50, "AUTHENTICATION", i % 50 != 0, "SYSTEM", Some(&format!("{i:04x}"))));
    }
    for i in 0..30 {
        rows.push(row(t - 49, "AUTHENTICATION", false, "SYSTEM", Some(&format!("1{i:03x}"))));
    }
    s.fake.add(&rows);
    let mut c = collector(&s.d, &s.both().replace(r#"]}"#, r#"], "query_budget": 32}"#)).unwrap();
    let st = c.poll("store-a", t, &stop).unwrap();
    // 200 of the saturated second (4 failures among them) and all 30 of the next second.
    assert_eq!(st.rows, 230);
    assert_eq!(events(&s.d, &["store-a"]).len(), 4 + 30);
    let state = &c.state().servers["store-a"];
    assert_eq!(state.counters.incomplete_source_seconds, 1);
    let gap = &state.gaps[0];
    assert_eq!((gap.service.as_str(), gap.start, gap.end, gap.reason.as_str()), ("SYSTEM", t - 50, t - 49, "saturated_second"));
    assert!(st.queries > 2 && st.queries <= 32);
    assert_eq!(c.health(t)["store-a"].gaps.len(), 1);
}

fn raw_cases() -> Vec<(Vec<u8>, &'static str)> {
    let mut masked = frame(0x81, b"[]");
    masked[1] |= 0x80;
    masked.splice(2..2, [1u8, 2, 3, 4]);
    vec![
        (masked, "ws_masked_frame"),
        (frame(0xC1, b"{}"), "ws_reserved_bit"),
        (frame(0x83, b"{}"), "ws_unknown_opcode"),
        (frame(0x82, b"{}"), "ws_binary_frame"),
        (frame(0x09, b"x"), "ws_control_fragmented"),
        (frame(0x89, &[b'x'; 126]), "ws_control_too_long"),
        (vec![0x81, 127, 0, 0, 0, 0, 0, 1, 0, 1], "ws_message_too_large"),
        (frame(0x81, &[0xC3, 0x28]), "ws_invalid_utf8"),
        (frame(0x80, b"x"), "ws_unexpected_continuation"),
        (frame(0x88, &1001u16.to_be_bytes()), "ws_closed_by_server"),
    ]
}

#[test]
fn every_kind_of_bad_answer_ends_the_connection_with_its_fixed_code() {
    let s = setup();
    let stop = AtomicBool::new(false);
    let t = now();
    let mut c = collector(&s.d, &s.both()).unwrap();
    let mut cases: Vec<(Answer, &str)> = raw_cases().into_iter().map(|(b, code)| (Answer::Raw(b), code)).collect();
    let bad_row = format!(
        r#"{{"jsonrpc":"2.0","id":2,"result":[{{"audit_id":null,"message_timestamp":{},"event":"a b","success":false,"service":"SYSTEM"}}]}}"#,
        t - 30
    );
    let extra_member = format!(
        r#"{{"jsonrpc":"2.0","id":2,"result":[{{"audit_id":null,"message_timestamp":{},"event":"A","success":false,"service":"SYSTEM","username":"someone"}}]}}"#,
        t - 30
    );
    cases.extend([
        (Answer::Text("not json".into()), "rpc_invalid_json"),
        (Answer::Text(r#"{"jsonrpc":"2.0","id":2,"result":[],"result":[]}"#.into()), "rpc_invalid_json"),
        (Answer::Text("[]".into()), "rpc_invalid_answer"),
        (Answer::Text(r#"{"jsonrpc":"1.0","id":2,"result":[]}"#.into()), "rpc_invalid_answer"),
        (Answer::Text(r#"{"jsonrpc":"2.0","id":2,"result":[],"error":{}}"#.into()), "rpc_invalid_answer"),
        (Answer::Text(r#"{"jsonrpc":"2.0","id":2}"#.into()), "rpc_invalid_answer"),
        (Answer::Text(r#"{"jsonrpc":"2.0","id":"2","result":[]}"#.into()), "rpc_id_mismatch"),
        (Answer::Text(r#"{"jsonrpc":"2.0","id":null,"result":[]}"#.into()), "rpc_id_mismatch"),
        (Answer::Text(r#"{"jsonrpc":"2.0","id":2,"result":{}}"#.into()), "query_answer_invalid"),
        (Answer::Text(bad_row), "invalid_source_metadata"),
        (Answer::Text(extra_member), "invalid_source_metadata"),
        (Answer::WrongId, "rpc_id_mismatch"),
        (Answer::Error, "rpc_error_answer"),
        (Answer::TooMany, "query_answer_invalid"),
        (Answer::Notices(11), "rpc_unsolicited_limit"),
    ]);
    let known: Vec<&str> = [spud_feeds::ws::CODES, spud_feeds::nas_api::CODES, spud_feeds::collect::CODES, spud_feeds::credential::CODES].concat();
    for (answer, code) in cases {
        s.fake.set(Behaviour { answer: answer.clone(), ..Behaviour::default() });
        let got = c.poll("store-a", t, &stop);
        assert_eq!(got, Err(code), "{answer:?}");
        assert!(known.contains(&code));
        let h = &c.health(t)["store-a"];
        assert_eq!(h.last_error, Some(code));
        // The service that did not ask is not said to have failed.
        assert!(h.service_errors.values().all(|e| *e != "ws_already_closed"), "{answer:?}: {:?}", h.service_errors);
    }
    // A few notices are skipped and counted; the poll succeeds.
    s.fake.set(Behaviour { answer: Answer::Notices(3), ..Behaviour::default() });
    c.poll("store-a", t, &stop).unwrap();
    assert!(c.health(t)["store-a"].counters.unsolicited_messages >= 3);
    // A connection closed in the middle, after the first answer.
    s.fake.set(Behaviour { answer: Answer::Close, misbehave_from: 1, ..Behaviour::default() });
    let got = c.poll("store-a", t + 60, &stop).unwrap_err();
    assert!(["ws_connection_closed", "tls_connection_closed"].contains(&got), "{got}");
    assert!(events(&s.d, &["store-a"]).is_empty());
}

#[test]
fn a_failed_login_and_a_slow_answer_are_refused() {
    let s = setup();
    let stop = AtomicBool::new(false);
    let t = now();
    let mut c = collector(&s.d, &s.both()).unwrap();
    for login in [Login::Refused, Login::Error] {
        s.fake.set(Behaviour { login, ..Behaviour::default() });
        assert_eq!(c.poll("store-a", t, &stop), Err("auth_failed"));
    }
    // A key the server does not accept.
    s.fake.set(Behaviour::default());
    credential(&s.d, "store-a", FUTURE, "FAKE-TEST-KEY-wrong-0002");
    assert_eq!(c.poll("store-a", t, &stop), Err("auth_failed"));
    credential(&s.d, "store-a", FUTURE, FAKE_KEY);
    assert!(c.poll("store-a", t, &stop).is_ok());
    // A slow answer: the step's deadline ends it.
    let text = s.both().replace(r#"]}"#, r#"], "poll_interval_secs": 30, "step_timeout_secs": 2, "poll_deadline_secs": 5}"#);
    let mut c = collector(&s.d, &text).unwrap();
    s.fake.set(Behaviour { answer: Answer::Delay(Duration::from_secs(4)), ..Behaviour::default() });
    let began = Instant::now();
    assert_eq!(c.poll("store-a", t + 60, &stop), Err("ws_timeout"));
    let took = began.elapsed();
    assert!(took >= Duration::from_millis(1900) && took < Duration::from_secs(4), "{took:?}");
}

#[test]
fn tls_is_always_verified_by_anchor_pin_or_both() {
    let d = dirs();
    let stop = AtomicBool::new(false);
    let t = now();
    credential(&d, "store-a", FUTURE, FAKE_KEY);
    let real = pki(&["127.0.0.1", "store-a.example.test"]);
    let other = pki(&["127.0.0.1"]);
    let fake = start(&real);
    let real_ca = write_pem(&d, "real.pem", &real.ca_pem);
    let other_ca = write_pem(&d, "other.pem", &other.ca_pem);
    let port = fake.addr.port();
    let right_pin = pin_of(&real.leaf);
    let wrong_pin = pin_of(&other.leaf);
    let cases: Vec<(Server<'_>, Result<(), &str>)> = vec![
        (Server { name: "store-a", port, ca: Some(&real_ca), pin: None, tls_name: None }, Ok(())),
        (Server { name: "store-a", port, ca: Some(&real_ca), pin: None, tls_name: Some("store-a.example.test") }, Ok(())),
        (Server { name: "store-a", port, ca: Some(&real_ca), pin: Some(right_pin.clone()), tls_name: None }, Ok(())),
        (Server { name: "store-a", port, ca: None, pin: Some(right_pin.clone()), tls_name: None }, Ok(())),
        (Server { name: "store-a", port, ca: Some(&other_ca), pin: None, tls_name: None }, Err("tls_certificate_untrusted")),
        (Server { name: "store-a", port, ca: Some(&real_ca), pin: Some(wrong_pin.clone()), tls_name: None }, Err("tls_pin_mismatch")),
        (Server { name: "store-a", port, ca: Some(&other_ca), pin: Some(right_pin.clone()), tls_name: None }, Err("tls_certificate_untrusted")),
        (Server { name: "store-a", port, ca: None, pin: Some(wrong_pin), tls_name: None }, Err("tls_pin_mismatch")),
        (Server { name: "store-a", port, ca: Some(&real_ca), pin: None, tls_name: Some("store-b.example.test") }, Err("tls_name_mismatch")),
    ];
    for (server, want) in cases {
        let text = collect_json(&d, &[server], "");
        let mut c = collector(&d, &text).unwrap();
        let got = c.poll("store-a", t, &stop).map(|_| ());
        assert_eq!(got, want, "{text}");
    }
    // A self-signed certificate: a pin alone works (the handshake is still verified with its key),
    // and so does the certificate itself as the only anchor.
    let own = self_signed(&["127.0.0.1"]);
    let fake = start(&own);
    let own_file = write_pem(&d, "own.pem", &own.ca_pem);
    for server in [
        Server { name: "store-a", port: fake.addr.port(), ca: None, pin: Some(pin_of(&own.leaf)), tls_name: None },
        Server { name: "store-a", port: fake.addr.port(), ca: Some(&own_file), pin: Some(pin_of(&own.leaf)), tls_name: None },
    ] {
        let text = collect_json(&d, &[server], "");
        let mut c = collector(&d, &text).unwrap();
        assert_eq!(c.poll("store-a", t, &stop).map(|_| ()), Ok(()), "{text}");
    }
    // A pin does not let a different key through: a server presenting `own` fails `real`'s pin.
    let text = collect_json(&d, &[Server { name: "store-a", port: fake.addr.port(), ca: None, pin: Some(right_pin), tls_name: None }], "");
    let mut c = collector(&d, &text).unwrap();
    assert_eq!(c.poll("store-a", t, &stop).map(|_| ()), Err("tls_pin_mismatch"));
}

#[test]
fn two_servers_where_one_fails() {
    let s = setup();
    let stop = AtomicBool::new(false);
    let t = now();
    credential(&s.d, "store-b", FUTURE, FAKE_KEY);
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = closed.local_addr().unwrap().port();
    drop(closed);
    s.fake.add(&[row(t - 30, "AUTHENTICATION", false, "SYSTEM", Some("aa"))]);
    let a = Server { name: "store-a", port: s.fake.addr.port(), ca: Some(&s.ca), pin: None, tls_name: None };
    let b = Server { name: "store-b", port: dead, ca: Some(&s.ca), pin: None, tls_name: None };
    let mut c = collector(&s.d, &collect_json(&s.d, &[b, a], "")).unwrap();
    c.poll_due(t, &stop);
    let h = c.health(t);
    assert_eq!((h["store-b"].state, h["store-b"].last_error), ("backing_off", Some("connect_failed")));
    assert_eq!((h["store-a"].state, h["store-a"].events_last_poll), ("ok", 1));
    assert_eq!(events(&s.d, &["store-a"]).len(), 1);
}

#[test]
fn credential_refusals_happen_before_connecting() {
    let s = setup();
    let stop = AtomicBool::new(false);
    let t = now();
    let mut c = collector(&s.d, &s.both()).unwrap();
    credential(&s.d, "store-a", "2001-01-01T00:00:00+00:00", FAKE_KEY);
    assert_eq!(c.poll("store-a", t, &stop), Err("credential_expired"));
    assert_eq!(c.health(t)["store-a"].credential_days_left, Some(0));
    let path = credential(&s.d, "store-a", FUTURE, FAKE_KEY);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert_eq!(c.poll("store-a", t, &stop), Err("credential_mode"));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let real = s.d.secrets.join("real.json");
    std::fs::rename(&path, &real).unwrap();
    std::os::unix::fs::symlink(&real, &path).unwrap();
    assert_eq!(c.poll("store-a", t, &stop), Err("credential_symlink"));
    assert_eq!(s.fake.connections.load(Ordering::SeqCst), 0, "no connection was made");
    // Replaced while running: read again at the next connection.
    std::fs::remove_file(&path).unwrap();
    credential(&s.d, "store-a", FUTURE, FAKE_KEY);
    assert!(c.poll("store-a", t, &stop).is_ok());
}

fn service_config(d: &Dirs, collect: &str, nas_extra: &str) -> String {
    format!(
        r#"{{"state_dir": "{}", "output_dir": "{}", "health_interval_secs": 5, "poll_interval_ms": 50,
            "truenas": {{"collect": {collect}{nas_extra}}}}}"#,
        d.state.display(),
        d.out.display()
    )
}

#[test]
fn the_service_runs_the_collector_and_reports_it_in_health() {
    let s = setup();
    let t = now();
    s.fake.add(&[row(t - 40, "AUTHENTICATION", false, "SYSTEM", Some("ab")), row(t - 35, "ESCALATION", true, "SYSTEM", Some("ac"))]);
    let text = service_config(&s.d, &s.both(), "");
    let cfg = Config::parse(text.as_bytes()).unwrap();
    assert_eq!(cfg.check_files(), Ok(()));
    let mut service = Service::open(cfg).unwrap();
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let stopper = std::sync::Arc::clone(&stop);
    let runner = std::thread::spawn(move || service.run(&stopper));
    let out = s.d.out.join("truenas.jsonl");
    // Appended rows can be visible while the collector is still polling. Its
    // snapshot is published after the poll records its counts and success time.
    let snapshot = s.d.out.join("nas-health.json");
    let until = Instant::now() + Duration::from_secs(20);
    while (!snapshot.is_file() || lines(&out).len() < 2) && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
    let published = snapshot.is_file();
    stop.store(true, Ordering::Relaxed);
    runner.join().unwrap().unwrap();
    assert!(published, "collector did not publish its first completed poll before stop");
    assert_eq!(events(&s.d, &["store-a"]).len(), 2);
    let health = strict::parse(&std::fs::read(s.d.state.join("health.json")).unwrap(), &strict::Limits::default()).unwrap();
    assert_eq!(health.get("state").and_then(Value::as_str), Some("stopped"));
    let store = health.get("collectors").unwrap().get("store-a").unwrap();
    assert_eq!(store.get("events_last_poll").and_then(Value::as_i64), Some(2));
    assert!(store.get("last_success_unix").and_then(Value::as_i64).is_some());
    assert!(store.get("credential_days_left").and_then(Value::as_i64).is_some_and(|d| d > 0));
    assert!(s.d.out.join("nas-health.json").exists());
    assert_key_nowhere(&[&s.d.state, &s.d.out]);
}

#[test]
fn configuration_rules_and_check() {
    let s = setup();
    let collect = s.both();
    // A pushed input and the collector for the same server name are refused.
    let pushed = r#", "endpoints": ["store-a"], "files": [{"name": "old", "path": "/var/lib/spud-feeds-in/truenas.rec"}]"#;
    let refused = Config::parse(service_config(&s.d, &collect, pushed).as_bytes()).err();
    assert_eq!(refused, Some("config_server_also_pushed"));
    // Different names may run side by side, with separate health summaries.
    let side = r#", "endpoints": ["store-b"], "files": [{"name": "old", "path": "/var/lib/spud-feeds-in/truenas.rec"}]"#;
    assert_eq!(Config::parse(service_config(&s.d, &collect, side).as_bytes()).err(), Some("config_health_snapshot_shared"));
    let own = collect.replace(r#"]}"#, r#"], "health_snapshot": "nas-health-collected.json"}"#);
    assert!(Config::parse(service_config(&s.d, &own, side).as_bytes()).is_ok());
    // `--check` reads the credential's form without printing it.
    let cfg = Config::parse(service_config(&s.d, &collect, "").as_bytes()).unwrap();
    assert_eq!(cfg.check_files(), Ok(()));
    let path = s.d.secrets.join("store-a.json");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(cfg.check_files(), Err(("store-a".to_owned(), "credential_mode")));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&s.ca, "not a certificate").unwrap();
    assert_eq!(cfg.check_files(), Err(("store-a".to_owned(), "ca_file_invalid")));
}
