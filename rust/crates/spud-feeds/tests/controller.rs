//! The DNS fetcher's device claims against a fake network controller on loopback (TLS with a
//! self-signed certificate made while the test runs, its pin computed here) and a fake `ssh`:
//! a good inventory gives claims, disagreeing snapshots give none and a counted reason, a wrong
//! pin or name, a non-200 answer and an oversized body are refused without stopping the DNS
//! documents, and without a `controller` block the output is as before.
#![forbid(unsafe_code)]

mod fake_nas;

use fake_nas::{pin_of, self_signed};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use spud_feeds::controller::{BASE, allowed_path};
use spud_feeds::dns_fetch::{self, FetchConfig};
use spud_feeds::{dns, record};
use spud_ingest::py;
use spud_proto::{Map, Value, canonical, digest::sha256_hex, strict};
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const LABEL: &str = "dns-server-readonly-metadata";
const SITE: &str = "00000000-0000-4000-8000-000000000001";
const TLS_NAME: &str = "controller.example.test";
/// Obviously fake; checked never to be written anywhere.
const KEY: &str = "FAKE_TEST_controller_key_0000000001";
const T0: f64 = 1_767_225_600.0; // 2026-01-01 00:00:00 UTC
const EARLY: &str = "2025-12-31T23:00:00Z";
const MAC1: &str = "02:00:00:00:00:01";
const MAC2: &str = "02:00:00:00:00:02";
const MAC3: &str = "02:00:00:00:00:03";

// ----- the fake controller -----

#[derive(Clone)]
struct Controller {
    addr: SocketAddr,
    pin: String,
    replies: Arc<Mutex<VecDeque<Vec<u8>>>>,
    /// Each request head received, in order.
    heads: Arc<Mutex<Vec<String>>>,
}

impl Controller {
    fn start(names: &[&str]) -> Self {
        let pki = self_signed(names);
        // rustls 0.23.48 deprecated ring for PQ; ring stays pinned for offline reproducible builds without aws-lc-rs/CMake.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![pki.leaf.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.leaf_key.clone())),
            )
            .unwrap();
        let cfg = Arc::new(cfg);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let c = Controller {
            addr: listener.local_addr().unwrap(),
            pin: pin_of(&pki.leaf),
            replies: Arc::default(),
            heads: Arc::default(),
        };
        let me = c.clone();
        std::thread::spawn(move || {
            for tcp in listener.incoming() {
                let Ok(tcp) = tcp else { continue };
                let me = me.clone();
                let cfg = Arc::clone(&cfg);
                std::thread::spawn(move || {
                    let conn = rustls::ServerConnection::new(cfg).unwrap();
                    let mut s = rustls::StreamOwned::new(conn, tcp);
                    let mut head = Vec::new();
                    let mut b = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        match s.read(&mut b) {
                            Ok(1) if head.len() < 65_536 => head.push(b[0]),
                            _ => return,
                        }
                    }
                    me.heads.lock().unwrap().push(String::from_utf8(head).unwrap());
                    let reply = me.replies.lock().unwrap().pop_front();
                    let reply =
                        reply.unwrap_or_else(|| b"HTTP/1.1 500 Nothing queued\r\nContent-Length: 0\r\n\r\n".to_vec());
                    let _ = s.write_all(&reply);
                    s.conn.send_close_notify();
                    let _ = s.flush();
                });
            }
        });
        c
    }

    fn queue(&self, reply: Vec<u8>) {
        self.replies.lock().unwrap().push_back(reply);
    }

    fn queue_json(&self, body: &Value) {
        let body = canonical::to_vec(body);
        let mut r =
            format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", body.len())
                .into_bytes();
        r.extend_from_slice(&body);
        self.queue(r);
    }

    fn heads(&self) -> Vec<String> {
        self.heads.lock().unwrap().clone()
    }
}

fn parse(text: &str) -> Value {
    strict::parse(text.as_bytes(), &strict::Limits::with_max_bytes(1 << 20)).unwrap()
}

fn client_id(n: u64) -> String {
    format!("00000000-0000-4000-8000-{n:012x}")
}

fn client(n: u64, ip: &str, mac: &str) -> Value {
    parse(&format!(
        r#"{{"id":"{}","type":"WIRED","name":"test-{n}","ipAddress":"{ip}","macAddress":"{mac}","connectedAt":"{EARLY}"}}"#,
        client_id(n)
    ))
}

fn page_of(clients: Vec<Value>, offset: usize, total: usize) -> Value {
    let mut m = Map::new();
    m.insert("offset".into(), Value::from(offset as i64));
    m.insert("limit".into(), Value::from(200));
    m.insert("count".into(), Value::from(clients.len() as i64));
    m.insert("totalCount".into(), Value::from(total as i64));
    m.insert("data".into(), Value::Array(clients));
    Value::Object(m)
}

// ----- the fake ssh and the DNS pages -----

struct Rig {
    _root: tempfile::TempDir,
    root: PathBuf,
    ssh: PathBuf,
    cfg: FetchConfig,
}

fn rig(controller: Option<(&Controller, &str)>) -> Rig {
    let root = tempfile::tempdir().unwrap();
    let base = root.path().to_path_buf();
    let (ssh, state, out, secrets) =
        (base.join("fake"), base.join("state"), base.join("out"), base.join("credentials"));
    for d in [&ssh, &state, &out, &secrets] {
        std::fs::create_dir(d).unwrap();
    }
    for d in [&state, &secrets] {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let program = ssh.join("ssh");
    let script = format!(
        "#!/bin/sh\nd='{}'\nn=$(cat \"$d/n\" 2>/dev/null || echo 0); n=$((n+1)); echo $n > \"$d/n\"\n\
         cat > /dev/null\n[ -f \"$d/reply.$n\" ] && cat \"$d/reply.$n\"\nexit 0\n",
        ssh.display()
    );
    std::fs::write(&program, script).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let key_file = secrets.join("controller-key");
    std::fs::write(&key_file, format!("{KEY}\n")).unwrap();
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let block = match controller {
        None => String::new(),
        Some((c, extra)) => format!(
            r#", "controller": {{"address": "127.0.0.1", "port": {}, "tls_name": "{TLS_NAME}", "sha256": "{}",
                 "site": "{SITE}", "key_file": "{}", "timeout_secs": 5{extra}}}"#,
            c.addr.port(),
            c.pin,
            key_file.display()
        ),
    };
    let text = format!(
        r#"{{"state_dir": "{}", "output": "{}/dns.jsonl", "site_id": "{SITE}", "source_label": "{LABEL}",
            "ssh": {{"program": "{}", "host": "192.0.2.53", "user": "dns-export", "identity": "/nonexistent/identity",
                     "known_hosts": "/nonexistent/known_hosts"}}{block}}}"#,
        state.display(),
        out.display(),
        program.display(),
    );
    if controller.is_some_and(|(_, extra)| extra.contains("device_claims")) {
        let dir = state.join("device-claims");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let cfg = FetchConfig::parse(text.as_bytes()).unwrap();
    Rig { _root: root, root: base, ssh, cfg }
}

fn row(id: i64, ts: &str, ip: &str) -> Value {
    parse(&format!(
        r#"{{"dlid":{id},"timestamp":"{ts}","client_ip":"{ip}","protocol":0,"response_type":1,"response_rtt":null,"rcode":0,"qtype":1}}"#
    ))
}

/// A page of `rows` after the row `after` (none: the initial page), exported at `exported`.
fn dns_page(rows: Vec<Value>, initial: bool, exported: f64) -> Value {
    let last = rows.last().unwrap();
    let last_id = py::int_in(last.get("dlid"), 1, i64::MAX).unwrap();
    let mut anchor = Map::new();
    anchor.insert("source_dev".into(), Value::from(7));
    anchor.insert("source_ino".into(), Value::from(9));
    anchor.insert("id".into(), Value::from(last_id));
    anchor.insert("sha256".into(), sha256_hex(&canonical::to_vec(last)).as_str().into());
    let mut source = Map::new();
    source.insert("dev".into(), Value::from(7));
    source.insert("ino".into(), Value::from(9));
    let mut m = Map::new();
    m.insert("schema_version".into(), Value::from(2));
    m.insert("source".into(), Value::Object(source));
    m.insert("earliest_id".into(), Value::from(1));
    m.insert("latest_id".into(), Value::from(last_id));
    m.insert("initial_baseline".into(), Value::Bool(initial));
    m.insert("unobserved_history".into(), Value::Bool(initial));
    m.insert("gap".into(), Value::Bool(false));
    m.insert("continuity".into(), if initial { "initial_unobserved_history" } else { "anchor_matched" }.into());
    m.insert("exported_at".into(), spud_proto::Number::from_f64(exported).map(Value::Number).unwrap());
    m.insert("timestamp_basis".into(), "producer_utc_claim".into());
    m.insert("next_anchor".into(), Value::Object(anchor));
    m.insert("records".into(), Value::Array(rows));
    Value::Object(m)
}

impl Rig {
    fn reply(&self, n: usize, page: &Value) {
        std::fs::write(self.ssh.join(format!("reply.{n}")), canonical::to_vec(page)).unwrap();
    }
    fn run(&self, now: f64) -> dns_fetch::Status {
        let mut exporter = dns_fetch::SshExporter::new(self.cfg.ssh.clone());
        // The run's lock is released when its file closes, but another test thread forking its
        // fake transport can hold a copy of the descriptor until its exec; only that one
        // answer is waited out, and every other result is used as it comes.
        for _ in 0..200 {
            match dns_fetch::run(&self.cfg, &mut exporter, &mut || now) {
                Err("already_running") => std::thread::sleep(std::time::Duration::from_millis(10)),
                other => return other.unwrap(),
            }
        }
        panic!("the previous run's lock was never released");
    }
    fn status_file(&self) -> Value {
        let bytes = std::fs::read(self.cfg.state_dir.join(dns_fetch::STATUS_FILE)).unwrap();
        strict::parse(&bytes, &strict::Limits::with_max_bytes(1 << 16)).unwrap()
    }
    /// Every document written, each accepted by the receiver; the last summary.
    fn last_summary(&self) -> Value {
        let data = std::fs::read(&self.cfg.output).unwrap();
        let mut last = None;
        for l in data.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
            let (received, doc) = record::document(l, record::MAX_DNS_LINE).unwrap();
            let p = dns::publish(&doc, SITE, LABEL, received).unwrap();
            last = Some(strict::parse(&p.snapshot, &strict::Limits::with_max_bytes(1 << 20)).unwrap());
        }
        last.unwrap()
    }
    /// No file written under the rig contains the key.
    fn assert_key_nowhere(&self) {
        fn walk(p: &Path, out: &mut Vec<PathBuf>) {
            for e in std::fs::read_dir(p).unwrap() {
                let path = e.unwrap().path();
                if path.is_dir() { walk(&path, out) } else { out.push(path) }
            }
        }
        let mut files = Vec::new();
        walk(&self.root, &mut files);
        let key_file = self.root.join("credentials/controller-key");
        for f in files.iter().filter(|f| **f != key_file) {
            let data = std::fs::read(f).unwrap();
            assert!(!data.windows(KEY.len()).any(|w| w == KEY.as_bytes()), "key in {}", f.display());
        }
    }
}

#[test]
fn default_off_failed_get_preserves_head_lock_bytes_and_resets_checkpoint() {
    for lock_bytes in [b"host A legacy lock".as_slice(), b"spudguard-claims-witness-v1"] {
        let c = Controller::start(&[TLS_NAME]);
        let rig = rig(Some((&c, "")));
        c.queue_json(&page_of(vec![client(1, "192.0.2.21", MAC1)], 0, 1));
        rig.reply(1, &dns_page(vec![row(1, "2025-12-31 23:59:00", "192.0.2.21")], true, T0));
        assert!(rig.run(T0).controller.unwrap().fetched);

        let lock = rig.cfg.state_dir.join(dns_fetch::LOCK_FILE);
        std::fs::write(&lock, lock_bytes).unwrap();
        let inventory = rig.cfg.state_dir.join("inventory.json");
        let mut state: serde_json::Value = serde_json::from_slice(&std::fs::read(&inventory).unwrap()).unwrap();
        state["claims_poll"] = serde_json::json!({"sequence": 7, "confirmed": true});
        std::fs::write(&inventory, serde_json::to_vec(&state).unwrap()).unwrap();

        // The fake controller sends HTTP 500 for the next GET when its queue is empty.
        rig.reply(2, &dns_page(vec![row(2, "2026-01-01 00:00:30", "192.0.2.21")], false, T0 + 60.0));
        let status = rig.run(T0 + 60.0).controller.unwrap();
        assert_eq!(c.heads().len(), 2);
        assert!(!status.fetched);
        assert_eq!(status.snapshots, 1);
        assert_eq!(status.failures_total, 1);
        assert!(status.device_claims.is_none());
        assert!(rig.status_file().get("controller").unwrap().get("device_claims").is_none());
        assert_eq!(std::fs::read(lock).unwrap(), lock_bytes);
        let saved: serde_json::Value = serde_json::from_slice(&std::fs::read(inventory).unwrap()).unwrap();
        assert!(saved.get("claims_poll").is_none());
    }
}

#[test]
fn default_off_dns_files_match_head_bytes() {
    let c = Controller::start(&[TLS_NAME]);
    let rig = rig(Some((&c, "")));
    let seed_path = rig.cfg.state_dir.join(dns_fetch::STORE_FILE);
    let seed = include_bytes!("golden/default_off/store-seed.json");
    spud_store::fs::write_private_file_atomic(&seed_path, seed).unwrap();

    for (n, initial, now, at) in [
        (1, true, T0, "2025-12-31 23:59:50"),
        (2, false, T0 + 60.0, "2026-01-01 00:00:30"),
    ] {
        c.queue_json(&page_of(vec![client(1, "192.0.2.21", MAC1)], 0, 1));
        rig.reply(n, &dns_page(vec![row(n as i64, at, "192.0.2.21")], initial, now));
        let status = rig.run(now);
        assert_eq!((status.status, status.accepted, status.store), ("ok", 1, "loaded"));
        assert_eq!(status.controller.unwrap().associated, u64::from(!initial));
    }

    for (path, expected) in [
        (rig.cfg.output.clone(), &include_bytes!("golden/default_off/dns.jsonl")[..]),
        (rig.cfg.state_dir.join("inventory.json"), &include_bytes!("golden/default_off/inventory.json")[..]),
        (seed_path, &include_bytes!("golden/default_off/store.json")[..]),
        (rig.cfg.state_dir.join(dns_fetch::STATUS_FILE), &include_bytes!("golden/default_off/status.json")[..]),
    ] {
        let actual = std::fs::read(&path).unwrap();
        assert!(actual == expected, "{} differs\nactual: {}\nexpected: {}", path.display(), String::from_utf8_lossy(&actual), String::from_utf8_lossy(expected));
    }
}

fn int(v: Option<&Value>) -> i64 {
    py::int_in(v, 0, i64::MAX).unwrap()
}

fn devices(summary: &Value) -> Vec<(String, Option<String>, String, i64)> {
    summary
        .get("devices")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .map(|d| {
            (
                d.get("ip").and_then(Value::as_str).unwrap().to_owned(),
                d.get("mac_claim").and_then(Value::as_str).map(str::to_owned),
                d.get("identity_assurance").and_then(Value::as_str).unwrap().to_owned(),
                int(d.get("queries")),
            )
        })
        .collect()
}

#[test]
fn a_good_inventory_gives_claims_and_disagreeing_snapshots_give_a_counted_reason() {
    let c = Controller::start(&[TLS_NAME]);
    let rig = rig(Some((&c, "")));
    // First snapshot, in two pages: 2 full clients and 199 without an address (counted only).
    let mut first: Vec<Value> = vec![client(1, "192.0.2.21", MAC1), client(2, "192.0.2.22", MAC2)];
    first.extend((10..209).map(|n| parse(&format!(r#"{{"id":"{}","macAddress":"{MAC3}"}}"#, client_id(n)))));
    let second_page = first.split_off(200);
    c.queue_json(&page_of(first, 0, 201));
    c.queue_json(&page_of(second_page, 200, 201));
    // A query before the first snapshot: nothing brackets it.
    rig.reply(1, &dns_page(vec![row(1, "2025-12-31 23:59:50", "192.0.2.21")], true, T0));
    let s = rig.run(T0);
    assert_eq!((s.status, s.accepted, s.inventory_status), ("ok", 1, "current"));
    let cs = s.controller.clone().unwrap();
    assert_eq!((cs.fetched, cs.pages, cs.clients, cs.claims, cs.omitted, cs.snapshots), (true, 2, 201, 2, 199, 1));
    assert_eq!((cs.associated, cs.last_error, cs.inventory_file), (0, None, "new"));
    assert_eq!(cs.unresolved.get("not_bracketed"), Some(&1));

    // Second snapshot a minute later: the first address is held by the same device, the second by another.
    c.queue_json(&page_of(vec![client(1, "192.0.2.21", MAC1), client(3, "192.0.2.22", MAC3)], 0, 2));
    let rows = vec![
        row(2, "2026-01-01 00:00:30", "192.0.2.21"),
        row(3, "2026-01-01 00:00:30", "192.0.2.22"),
        row(4, "2026-01-01 00:00:40", "192.0.2.21"),
    ];
    rig.reply(2, &dns_page(rows, false, T0 + 60.0));
    let s = rig.run(T0 + 60.0);
    assert_eq!((s.status, s.accepted, s.failures.len()), ("ok", 3, 0));
    let cs = s.controller.clone().unwrap();
    assert_eq!((cs.associated, cs.snapshots, cs.pages, cs.inventory_file), (2, 2, 1, "loaded"));
    assert_eq!(cs.unresolved.into_iter().collect::<Vec<_>>(), [("reassigned_ip", 1)]);
    assert_eq!(cs.results_total.get("time_bracketed"), Some(&2));
    assert_eq!(cs.results_total.get("not_bracketed"), Some(&1));

    let summary = rig.last_summary();
    assert_eq!(summary.get("inventory_status").and_then(Value::as_str), Some("current"));
    assert_eq!(summary.get("inventory_last_success").and_then(py::num_f64), Some(T0 + 60.0));
    let claimed = Some(MAC1.to_owned());
    assert_eq!(
        devices(&summary),
        [
            ("192.0.2.21".to_owned(), claimed, "controller_time_bracketed_claim".to_owned(), 2),
            ("192.0.2.21".to_owned(), None, "unresolved".to_owned(), 1),
            ("192.0.2.22".to_owned(), None, "unresolved".to_owned(), 1),
        ]
    );
    let first_device = &summary.get("devices").and_then(Value::as_array).unwrap()[0];
    assert_eq!(first_device.get("asset_id").and_then(Value::as_str), Some(dns::asset_for(SITE, MAC1).as_str()));
    let counters = summary.get("counters").unwrap();
    assert_eq!((int(counters.get("associated_events")), int(counters.get("unresolved_events"))), (2, 2));
    assert_eq!(int(counters.get("inventory_failed")), 0);

    // Only GETs of allowed paths, each with the key header, nothing else.
    let heads = c.heads();
    assert_eq!(heads.len(), 3);
    for (h, offset) in heads.iter().zip([0, 200, 0]) {
        let path = format!("/sites/{SITE}/clients?offset={offset}&limit=200");
        assert!(allowed_path(&path));
        assert!(h.starts_with(&format!("GET {BASE}{path} HTTP/1.1\r\n")), "{h}");
        assert!(h.contains(&format!("\r\nX-API-Key: {KEY}\r\n")) && h.contains("\r\nAccept: application/json\r\n"));
    }
    let status = rig.status_file();
    let ctl = status.get("controller").unwrap();
    assert_eq!(int(ctl.get("associated")), 2);
    assert_eq!(ctl.get("last_error"), Some(&Value::Null));
    rig.assert_key_nowhere();
}

fn one_failing_run(c: &Controller, extra: &str) -> (dns_fetch::Status, Rig) {
    let rig = rig(Some((c, extra)));
    rig.reply(1, &dns_page(vec![row(1, "2025-12-31 23:59:50", "192.0.2.21")], true, T0));
    let s = rig.run(T0);
    // The DNS rows and the document are there regardless.
    assert_eq!((s.status, s.accepted, s.failures.clone()), ("degraded", 1, vec!["inventory_failed"]));
    assert_eq!(s.last_error, None);
    let summary = rig.last_summary();
    assert_eq!(summary.get("status").and_then(Value::as_str), Some("current"));
    assert_eq!(summary.get("inventory_status").and_then(Value::as_str), Some("unavailable"));
    assert_eq!(int(summary.get("counters").unwrap().get("inventory_failed")), 1);
    let status = rig.status_file();
    assert_eq!(status.get("failures").and_then(Value::as_array).map(Vec::len), Some(1));
    rig.assert_key_nowhere();
    (s, rig)
}

fn error_of(s: &dns_fetch::Status) -> &'static str {
    s.controller.as_ref().unwrap().last_error.unwrap()
}

#[test]
fn a_wrong_pin_or_name_is_refused_before_anything_is_sent() {
    let c = Controller::start(&[TLS_NAME]);
    let other = Controller::start(&[TLS_NAME]);
    let mut wrong = c.clone();
    wrong.pin = other.pin.clone();
    c.queue_json(&page_of(vec![client(1, "192.0.2.21", MAC1)], 0, 1));
    let (s, _rig) = one_failing_run(&wrong, "");
    assert_eq!(error_of(&s), "tls_pin_mismatch");
    // Right certificate, but it does not carry the configured name.
    let unnamed = Controller::start(&["elsewhere.example.test"]);
    unnamed.queue_json(&page_of(vec![client(1, "192.0.2.21", MAC1)], 0, 1));
    let (s, _rig) = one_failing_run(&unnamed, "");
    assert_eq!(error_of(&s), "tls_name_mismatch");
    assert!(c.heads().is_empty() && unnamed.heads().is_empty());
}

#[test]
fn non_200_answers_and_oversized_bodies_are_refused() {
    let c = Controller::start(&[TLS_NAME]);
    c.queue(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n".to_vec());
    let (s, _rig) = one_failing_run(&c, "");
    assert_eq!(error_of(&s), "controller_http_unauthorized");
    c.queue(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec());
    assert_eq!(error_of(&one_failing_run(&c, "").0), "controller_http_not_found");
    // Announced too large: refused before the body is read.
    let max = spud_feeds::controller::MAX_BODY_BYTES;
    c.queue(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", max + 1).into_bytes());
    assert_eq!(error_of(&one_failing_run(&c, "").0), "controller_response_limit");
    // Not announced, and larger than the cap: refused once the cap is passed.
    let mut big = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
    big.extend(std::iter::repeat_n(b' ', max + 10));
    c.queue(big);
    assert_eq!(error_of(&one_failing_run(&c, "").0), "controller_response_limit");
    // A partial inventory (more clients than the pages allowed) is refused too.
    c.queue_json(&page_of(vec![client(1, "192.0.2.21", MAC1)], 0, 401));
    assert_eq!(error_of(&one_failing_run(&c, "").0), "controller_inventory_too_large");
}

#[test]
fn without_a_controller_block_the_output_is_as_before() {
    let rig = rig(None);
    rig.reply(1, &dns_page(vec![row(1, "2025-12-31 23:59:50", "192.0.2.21")], true, T0));
    let s = rig.run(T0);
    assert_eq!((s.status, s.inventory_status), ("ok", "unavailable"));
    assert!(s.controller.is_none());
    let status = rig.status_file();
    assert!(status.get("controller").is_none());
    assert!(!rig.cfg.state_dir.join("inventory.json").exists());
    // The store keeps six-element rows, as before.
    let store = std::fs::read(rig.cfg.state_dir.join(dns_fetch::STORE_FILE)).unwrap();
    let store = strict::parse(&store, &strict::Limits::with_max_bytes(1 << 20)).unwrap();
    let rows = store.get("records").and_then(Value::as_array).unwrap();
    assert!(rows.iter().all(|r| r.as_array().map(Vec::len) == Some(6)));
    let summary = rig.last_summary();
    assert_eq!(summary.get("inventory_last_success"), Some(&Value::Null));
    assert_eq!(devices(&summary), [("192.0.2.21".to_owned(), None, "unresolved".to_owned(), 1)]);
    let counters = summary.get("counters").unwrap();
    assert_eq!((int(counters.get("associated_events")), int(counters.get("inventory_failed"))), (0, 0));
}

#[test]
fn device_claims_come_from_the_same_reads_and_only_when_set() {
    let c = Controller::start(&[TLS_NAME]);
    // Off (the default): no claims file, no member in the status, whatever the controller shows.
    let off = rig(Some((&c, "")));
    c.queue_json(&page_of(vec![client(1, "192.0.2.21", MAC1)], 0, 1));
    off.reply(1, &dns_page(vec![row(1, "2025-12-31 23:59:50", "192.0.2.21")], true, T0));
    let s = off.run(T0);
    assert!(s.controller.as_ref().unwrap().device_claims.is_none());
    assert!(off.status_file().get("controller").unwrap().get("device_claims").is_none());
    // The controller member of the status has exactly the members it had before the claims existed.
    let ctl = off.status_file().get("controller").cloned().unwrap();
    let mut names: Vec<&str> = ctl.as_object().unwrap().keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        ["associated", "claims", "clients", "failures_total", "fetched", "inventory_file", "last_error", "last_success", "omitted", "pages", "results_total", "snapshots", "unresolved"]
    );
    assert!(!off.cfg.state_dir.join("device-claims.json").exists());
    assert!(!off.cfg.state_dir.join("device-claims").exists());

    // On: two polls, the device present in the first and gone in the second.
    let on = rig(Some((&c, r#", "device_claims": {"max_entries": 64}"#)));
    c.queue_json(&page_of(vec![client(1, "192.0.2.21", MAC1)], 0, 1));
    on.reply(1, &dns_page(vec![row(1, "2025-12-31 23:59:50", "192.0.2.21")], true, T0));
    let s = on.run(T0);
    let dc = s.controller.as_ref().unwrap().device_claims.clone().unwrap();
    assert_eq!((dc.file, dc.entries, dc.open, dc.last_error), ("new", Some(1), Some(1), None));
    c.queue_json(&page_of(vec![client(2, "192.0.2.22", MAC2)], 0, 1));
    on.reply(2, &dns_page(vec![row(2, "2026-01-01 00:00:30", "192.0.2.21")], false, T0 + 60.0));
    let s = on.run(T0 + 60.0);
    let dc = s.controller.as_ref().unwrap().device_claims.clone().unwrap();
    assert_eq!((dc.file, dc.entries, dc.open, dc.counts.unwrap().snapshots_merged), ("loaded", Some(2), Some(1), 2));
    let status = on.status_file();
    let shown = status.get("controller").unwrap().get("device_claims").unwrap();
    assert_eq!(shown.get("max_entries").and_then(Value::as_i64), Some(64));

    let path = on.cfg.state_dir.join("device-claims/device-claims.json");
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    let file = strict::parse(&std::fs::read(&path).unwrap(), &strict::Limits::with_max_bytes(1 << 20)).unwrap();
    assert_eq!((file.get("version").and_then(Value::as_i64), file.get("last_snapshot_complete")), (Some(3), Some(&Value::Bool(true))));
    let claims = file.get("claims").and_then(Value::as_array).unwrap();
    assert_eq!(claims.len(), 2);
    let by_ip = |ip: &str| claims.iter().find(|c| c.get("ip").and_then(Value::as_str) == Some(ip)).unwrap();
    let f = |c: &Value, k: &str| c.get(k).cloned().unwrap_or(Value::Null);
    // The first holder: seen in the first poll, gone in the second; nothing earlier was retained.
    let one = by_ip("192.0.2.21");
    assert_eq!((f(one, "outcome").as_str(), f(one, "mac").as_str(), f(one, "name").as_str(), f(one, "link").as_str()), (Some("held"), Some(MAC1), Some("test-1"), Some("wired")));
    assert_eq!(f(one, "client_id").as_str().map(str::len), Some(36));
    assert_eq!((f(one, "first_seen").as_f64(), f(one, "last_seen").as_f64()), (Some(T0), Some(T0)));
    assert_eq!((f(one, "opened_after").as_str(), f(one, "not_seen_before")), (Some("first_retained_poll"), Value::Null));
    assert_eq!((f(one, "closed_by").as_str(), f(one, "not_seen_after").as_f64()), (Some("not_held"), Some(T0 + 60.0)));
    // The second: bracketed by the retained poll before it.
    let two = by_ip("192.0.2.22");
    assert_eq!((f(two, "mac").as_str(), f(two, "opened_after").as_str(), f(two, "not_seen_before").as_f64()), (Some(MAC2), Some("bracketed"), Some(T0)));
    assert_eq!((f(two, "closed_by"), f(two, "not_seen_after")), (Value::Null, Value::Null));
    assert!(file.get("limitations").and_then(Value::as_array).is_some_and(|l| l.len() == 8));

    // Nothing but the same reads: every request of all three runs is a client-list GET.
    let heads = c.heads();
    assert_eq!(heads.len(), 3);
    assert!(heads.iter().all(|h| h.starts_with(&format!("GET {BASE}/sites/{SITE}/clients?offset=0&limit=200 HTTP/1.1\r\n"))));
    on.assert_key_nowhere();
}

#[test]
fn a_claims_file_that_is_another_configured_file_is_refused_and_that_file_is_left_alone() {
    let c = Controller::start(&[TLS_NAME]);
    let rig = rig(Some((&c, r#", "device_claims": {}"#)));
    // After the configuration was accepted, the claims name becomes a link to the key file.
    let key_path = rig.root.join("credentials/controller-key");
    let before = std::fs::read(&key_path).unwrap();
    std::os::unix::fs::symlink(&key_path, rig.cfg.state_dir.join("device-claims/device-claims.json")).unwrap();
    c.queue_json(&page_of(vec![client(1, "192.0.2.21", MAC1)], 0, 1));
    rig.reply(1, &dns_page(vec![row(1, "2025-12-31 23:59:50", "192.0.2.21")], true, T0));
    let s = rig.run(T0);
    let dc = s.controller.as_ref().unwrap().device_claims.clone().unwrap();
    assert_eq!(dc.last_error, Some("device_claims_file_unsafe"));
    assert_eq!((dc.publication, dc.entries), (spud_feeds::claims::Publication::NotPublished, None));
    // The key file is byte-identical and still private; the normal inventory request went out unchanged.
    assert_eq!(std::fs::read(&key_path).unwrap(), before);
    assert_eq!(std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777, 0o600);
    let heads = c.heads();
    assert_eq!(heads.len(), 1);
    assert!(heads[0].starts_with(&format!("GET {BASE}/sites/{SITE}/clients?offset=0&limit=200 HTTP/1.1\r\n")));
    // A hard link to the key file is refused earlier still: the key reader will not take a file with
    // two names, so no controller read is made at all and the claims file is never touched.
    std::fs::remove_file(rig.cfg.state_dir.join("device-claims/device-claims.json")).unwrap();
    std::fs::hard_link(&key_path, rig.cfg.state_dir.join("device-claims/device-claims.json")).unwrap();
    rig.reply(2, &dns_page(vec![row(2, "2026-01-01 00:00:10", "192.0.2.21")], false, T0 + 30.0));
    let s = rig.run(T0 + 30.0);
    let ctl = s.controller.as_ref().unwrap();
    assert!(!ctl.fetched && ctl.last_error == Some("credential_hard_link"), "{ctl:?}");
    let dc = ctl.device_claims.as_ref().unwrap();
    assert_eq!((dc.state, dc.last_error, dc.publication, dc.entries),
        ("off", Some("credential_hard_link"), spud_feeds::claims::Publication::NotPublished, None));
    assert_eq!(c.heads().len(), 1);
    assert_eq!(std::fs::read(&key_path).unwrap(), before);
    // (The test's own second name for the key file is removed before the scan for the key.)
    std::fs::remove_file(rig.cfg.state_dir.join("device-claims/device-claims.json")).unwrap();
    rig.assert_key_nowhere();
}

#[test]
fn a_configuration_whose_claims_file_is_the_key_or_an_output_is_refused_before_anything_runs() {
    let c = Controller::start(&[TLS_NAME]);
    let mut good = rig(Some((&c, r#", "device_claims": {}"#)));
    let state = good.cfg.state_dir.display().to_string();
    let out = good.root.join("out");
    let text = |key: &str, output: &str| {
        format!(
            r#"{{"state_dir": "{state}", "output": "{output}", "site_id": "{SITE}", "source_label": "{LABEL}",
                "ssh": {{"program": "/nonexistent/ssh", "host": "192.0.2.53", "user": "dns-export", "identity": "/nonexistent/identity",
                         "known_hosts": "/nonexistent/known_hosts"}},
                "controller": {{"address": "127.0.0.1", "port": {}, "tls_name": "{TLS_NAME}", "sha256": "{}",
                    "site": "{SITE}", "key_file": "{key}", "timeout_secs": 5, "device_claims": {{}}}}}}"#,
            c.addr.port(),
            c.pin
        )
    };
    let refused = |t: String| FetchConfig::parse(t.as_bytes()).err();
    let plain = format!("{state}/device-claims/device-claims.json");
    let dotted = format!("{state}/../state/device-claims/device-claims.json");
    for key in [&plain, &dotted] {
        assert_eq!(refused(text(key, &format!("{}/dns.jsonl", out.display()))), Some("config_device_claims_path_conflict"), "{key}");
    }
    let key = format!("{}/credentials/controller-key", good.root.display());
    assert_eq!(refused(text(&key, &format!("{state}/device-claims/dns.jsonl"))), Some("config_device_claims_path_conflict"));
    let inside = good.cfg.state_dir.join("device-claims/config.json");
    let valid = text(&key, &format!("{}/dns.jsonl", out.display()));
    std::fs::write(&inside, &valid).unwrap();
    assert_eq!(FetchConfig::load(&inside).unwrap_err(), "config_device_claims_path_conflict");
    assert_eq!(std::fs::read_to_string(&inside).unwrap(), valid);
    // A different key path is accepted.
    assert_eq!(refused(text(&format!("{}/credentials/controller-key", good.root.display()), &format!("{}/dns.jsonl", out.display()))), None);
    let valid = valid.replace("/nonexistent/ssh", good.cfg.ssh.program.to_str().unwrap());
    let in_state = good.cfg.state_dir.join("device-claims.json");
    std::fs::write(&in_state, &valid).unwrap();
    good.cfg = FetchConfig::load(&in_state).unwrap();
    c.queue_json(&page_of(vec![client(1, "192.0.2.21", MAC1)], 0, 1));
    good.reply(1, &dns_page(vec![row(1, "2025-12-31 23:59:50", "192.0.2.21")], true, T0));
    assert_eq!(good.run(T0).controller.unwrap().device_claims.unwrap().publication, spud_feeds::claims::Publication::Published);
    assert_eq!(std::fs::read_to_string(&in_state).unwrap(), valid);
}

#[test]
fn claims_ignore_equal_and_backward_polls_then_start_new_intervals_on_recovery() {
    use spud_feeds::claims::Publication;

    for clock_step in [0.0, -10.0] {
        let c = Controller::start(&[TLS_NAME]);
        let rig = rig(Some((&c, r#", "device_claims": {}"#)));
        let checkpoint = rig.cfg.state_dir.join("device-claims/device-claims.json");
        let at = [T0, T0 + clock_step, T0 + 60.0, T0 + 120.0];
        let mut confirmed = Vec::new();
        for (i, time) in at.into_iter().enumerate() {
            let rows = if i == 1 { vec![] } else { vec![client(1, "192.0.2.21", MAC1)] };
            let n = rows.len();
            c.queue_json(&page_of(rows, 0, n));
            rig.reply(i + 1, &dns_page(vec![row((i + 1) as i64, "2025-12-31 23:59:00", "192.0.2.21")], i == 0, time));
            let dc = rig.run(time).controller.unwrap().device_claims.unwrap();
            let bytes = std::fs::read(&checkpoint).unwrap();
            if i == 1 {
                assert_eq!((dc.publication, dc.entries, dc.last_error), (Publication::NotPublished, None, Some("device_claims_poll_ignored")));
                assert_eq!(bytes, confirmed);
            } else {
                assert_eq!(dc.publication, Publication::Published);
                confirmed = bytes;
            }
        }
        let file: serde_json::Value = serde_json::from_slice(&confirmed).unwrap();
        let entries = file["claims"].as_array().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["closed_by"], "coverage_gap");
        assert_eq!(entries[0]["last_seen"], T0);
        assert!(entries[0]["not_seen_after"].is_null());
        assert_eq!(entries[1]["opened_after"], "coverage_gap");
        assert_eq!(entries[1]["first_seen"], T0 + 60.0);
        assert_eq!(entries[1]["last_seen"], T0 + 120.0);
        assert!(entries[1]["not_seen_before"].is_null());
        assert_eq!(file["last_sequence"], 4);
    }
}

#[test]
fn an_incomplete_competing_controller_row_cannot_create_negative_endpoints() {
    let c = Controller::start(&[TLS_NAME]);
    let rig = rig(Some((&c, r#", "device_claims": {}"#)));
    let checkpoint = rig.cfg.state_dir.join("device-claims/device-claims.json");
    let held = client(1, "192.0.2.21", MAC1);
    let mut partial = client(2, "192.0.2.21", MAC2).as_object().unwrap().clone();
    partial.remove("macAddress");
    for (i, rows) in [vec![held.clone()], vec![held.clone(), Value::Object(partial)], vec![held]].into_iter().enumerate() {
        let time = T0 + i as f64 * 60.0;
        let n = rows.len();
        c.queue_json(&page_of(rows, 0, n));
        rig.reply(i + 1, &dns_page(vec![row((i + 1) as i64, "2025-12-31 23:59:00", "192.0.2.21")], i == 0, time));
        let status = rig.run(time).controller.unwrap();
        if i == 1 {
            assert_eq!(status.omitted, 1);
            assert_eq!(status.device_claims.unwrap().open, Some(0));
        }
    }
    let file: serde_json::Value = serde_json::from_slice(&std::fs::read(&checkpoint).unwrap()).unwrap();
    let entries = file["claims"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["closed_by"], "coverage_gap");
    assert!(entries[0]["not_seen_after"].is_null());
    assert_eq!(entries[1]["opened_after"], "coverage_gap");
    assert!(entries[1]["not_seen_before"].is_null());
}


#[test]
fn round4_failed_claims_reservation_still_reads_controller() {
    let c = Controller::start(&[TLS_NAME]);
    let rig = rig(Some((&c, r#", "device_claims": {}"#)));
    c.queue_json(&page_of(vec![client(1, "192.0.2.21", MAC1)], 0, 1));
    rig.reply(1, &dns_page(vec![row(1, "2025-12-31 23:59:00", "192.0.2.21")], true, T0));
    assert!(rig.run(T0).controller.unwrap().fetched);

    let inventory = rig.cfg.state_dir.join("inventory.json");
    let mut state: serde_json::Value = serde_json::from_slice(&std::fs::read(&inventory).unwrap()).unwrap();
    state["claims_poll"]["sequence"] = u64::MAX.into();
    std::fs::write(inventory, serde_json::to_vec(&state).unwrap()).unwrap();
    c.queue_json(&page_of(vec![], 0, 0));
    rig.reply(2, &dns_page(vec![row(2, "2026-01-01 00:00:30", "192.0.2.21")], false, T0 + 60.0));
    let status = rig.run(T0 + 60.0).controller.unwrap();
    assert!(status.fetched);
    assert_eq!(status.snapshots, 2);
    let claims = serde_json::to_value(status.device_claims.unwrap()).unwrap();
    assert_eq!(claims["state"], "off");
    assert_eq!(claims["last_error"], "device_claims_checkpoint_failed");
}

#[test]
fn default_off_interrupted_get_leaves_existing_lock_and_inventory_bytes() {
    struct Interrupted;
    impl dns_fetch::Exporter for Interrupted {
        fn call(&mut self, _: &Value) -> Result<Value, dns_fetch::CallError> {
            panic!("interrupted after controller GET and before inventory save");
        }
    }
    let c = Controller::start(&[TLS_NAME]);
    let rig = rig(Some((&c, r#", "device_claims": {}"#)));
    let held = client(1, "192.0.2.21", MAC1);
    c.queue_json(&page_of(vec![held.clone()], 0, 1));
    rig.reply(1, &dns_page(vec![row(1, "2025-12-31 23:59:00", "192.0.2.21")], true, T0));
    assert!(rig.run(T0).controller.unwrap().fetched);

    let lock = rig.cfg.state_dir.join(dns_fetch::LOCK_FILE);
    let inventory = rig.cfg.state_dir.join("inventory.json");
    let before_lock = std::fs::read(&lock).unwrap();
    assert!(!before_lock.is_empty());
    let before_inventory = std::fs::read(&inventory).unwrap();
    let mut disabled = rig.cfg.clone();
    disabled.controller.as_mut().unwrap().device_claims = None;
    c.queue_json(&page_of(vec![], 0, 0));
    // Waits out only a lock copy held by another test thread's fork, as `Rig::run` does.
    let mut tries = 0;
    let stopped = loop {
        let stopped = std::panic::catch_unwind(|| {
            dns_fetch::run_with_counters(&disabled, &mut Interrupted, None, &mut || T0 + 30.0)
        });
        if !matches!(stopped, Ok(Err("already_running"))) || tries == 200 {
            break stopped;
        }
        tries += 1;
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    assert!(stopped.is_err());
    assert_eq!(c.heads().len(), 2);
    assert_eq!(std::fs::read(lock).unwrap(), before_lock);
    assert_eq!(std::fs::read(inventory).unwrap(), before_inventory);
}
