//! The DNS fetcher against the earlier Python store (vectors made by running it, see
//! `vectors/generate_dns_fetch.py`) and against a fake `ssh` program: the protocol round trip,
//! reset answers, refusals, oversize and late answers, and the run lock.
#![forbid(unsafe_code)]

use spud_feeds::dns_fetch::{self, FetchConfig, Limits, Store};
use spud_feeds::{dns, record};
use spud_ingest::py;
use spud_proto::{Map, Value, canonical, strict};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

const LABEL: &str = "dns-server-readonly-metadata";
const SITE: &str = "00000000-0000-4000-8000-000000000001";

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/dns_fetch.json");
    let bytes = std::fs::read(path).unwrap();
    strict::parse(&bytes, &strict::Limits::with_max_bytes(8 * 1024 * 1024).max_depth(32)).unwrap()
}

fn f(v: Option<&Value>) -> f64 {
    v.and_then(py::num_f64).unwrap()
}

fn steps(v: &Value) -> &Vec<Value> {
    v.get("steps").and_then(Value::as_array).unwrap()
}

fn without_size(mut s: Value) -> Value {
    if let Value::Object(m) = &mut s {
        assert!(m.remove("database_bytes").is_some());
    }
    s
}

fn bytes(v: &Value) -> String {
    String::from_utf8(canonical::to_vec(v)).unwrap()
}

#[test]
fn store_matches_the_old_store_step_by_step() {
    let v = vectors();
    let limits = Limits {
        retention_secs: f(v.get("max_age")),
        max_records: py::int_in(v.get("max_records"), 1, 100_000).unwrap() as usize,
    };
    let mut store = Store::new();
    let (mut admits, mut refusals, mut summaries) = (0, 0, 0);
    for step in steps(&v) {
        let now = f(step.get("now"));
        match step.get("op").and_then(Value::as_str).unwrap() {
            "admit" => {
                assert_eq!(bytes(&store.request()), bytes(step.get("request_before").unwrap()));
                let before = store.clone();
                let got = store.admit(step.get("page").unwrap(), now, limits);
                match step.get("error").and_then(Value::as_str) {
                    Some(code) => {
                        assert_eq!(got.unwrap_err(), code, "{:?}", step.get("name"));
                        assert_eq!(store, before, "a refused page changed the store");
                        refusals += 1;
                    }
                    None => {
                        let a = got.unwrap();
                        let r = step.get("result").unwrap();
                        assert_eq!(a.accepted as i64, py::int_in(r.get("accepted"), 0, 1000).unwrap());
                        assert_eq!(Some(a.clock_ok), r.get("clock_ok").and_then(Value::as_bool));
                        assert_eq!(Some(a.gap), r.get("gap").and_then(Value::as_bool));
                        assert_eq!(a.latest_id, py::int_in(r.get("latest_id"), 0, i64::MAX));
                        assert_eq!(a.cursor_id, py::int_in(r.get("cursor_id"), 0, i64::MAX));
                        admits += 1;
                    }
                }
                assert_eq!(bytes(&store.request()), bytes(step.get("request_after").unwrap()));
            }
            "reset" => store.reset(step.get("reason").and_then(Value::as_str).unwrap(), now).unwrap(),
            "summary" => {
                let mine = store.summary(now, LABEL, 4096);
                dns::validate_summary(&mine, SITE, LABEL).unwrap();
                assert_eq!(bytes(&without_size(mine)), bytes(step.get("summary").unwrap()), "summary at {now}");
                summaries += 1;
            }
            other => panic!("unknown step {other}"),
        }
    }
    assert_eq!((admits, refusals, summaries), (8, 22, 8));
}

// ----- the fake ssh -----

struct Fake {
    _root: tempfile::TempDir,
    dir: PathBuf,
    cfg: FetchConfig,
}

fn fake(extra: &str) -> Fake {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("fake");
    let state = root.path().join("state");
    let out = root.path().join("out");
    for d in [&dir, &state, &out] {
        std::fs::create_dir(d).unwrap();
    }
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let program = dir.join("ssh");
    let script = format!(
        "#!/bin/sh\nd='{}'\nn=$(cat \"$d/n\" 2>/dev/null || echo 0); n=$((n+1)); echo $n > \"$d/n\"\n\
         printf '%s\\n' \"$@\" > \"$d/args.$n\"\ncat > \"$d/request.$n\"\n\
         [ -f \"$d/reply.$n\" ] && cat \"$d/reply.$n\"\n\
         [ -f \"$d/sleep.$n\" ] && exec sleep \"$(cat \"$d/sleep.$n\")\"\n\
         exit \"$(cat \"$d/exit.$n\" 2>/dev/null || echo 0)\"\n",
        dir.display()
    );
    std::fs::write(&program, script).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let text = format!(
        r#"{{"state_dir": "{state}", "output": "{out}/dns.jsonl", "site_id": "{SITE}", "source_label": "{LABEL}",
            "retention_secs": 604800, "max_records": 300,
            "ssh": {{"program": "{program}", "host": "192.0.2.53", "user": "dns-export", "identity": "/nonexistent/identity",
                     "known_hosts": "/nonexistent/known_hosts", "bind_address": "192.0.2.10"{extra}}}}}"#,
        state = state.display(),
        out = out.display(),
        program = program.display(),
    );
    let cfg = FetchConfig::parse(text.as_bytes()).unwrap();
    Fake { _root: root, dir, cfg }
}

impl Fake {
    fn reply(&self, n: usize, body: &[u8], exit: i32) {
        std::fs::write(self.dir.join(format!("reply.{n}")), body).unwrap();
        std::fs::write(self.dir.join(format!("exit.{n}")), exit.to_string()).unwrap();
    }
    fn sent(&self, what: &str, n: usize) -> String {
        std::fs::read_to_string(self.dir.join(format!("{what}.{n}"))).unwrap()
    }
    fn calls(&self) -> usize {
        std::fs::read_to_string(self.dir.join("n")).map(|s| s.trim().parse().unwrap()).unwrap_or(0)
    }
    fn run(&self, now: f64) -> Result<dns_fetch::Status, &'static str> {
        let mut exporter = dns_fetch::SshExporter::new(self.cfg.ssh.clone());
        dns_fetch::run(&self.cfg, &mut exporter, &mut || now)
    }
    fn documents(&self) -> Vec<(f64, Value)> {
        let data = std::fs::read(&self.cfg.output).unwrap();
        data.split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .map(|l| record::document(l, record::MAX_DNS_LINE).unwrap())
            .collect()
    }
}

/// The accepted pages of the vectors, in order, with their times, requests and summaries after.
fn accepted(v: &Value) -> Vec<(f64, Value, Value)> {
    steps(v)
        .iter()
        .filter(|s| s.get("op").and_then(Value::as_str) == Some("admit") && s.get("error") == Some(&Value::Null))
        .map(|s| (f(s.get("now")), s.get("page").unwrap().clone(), s.get("request_before").unwrap().clone()))
        .collect()
}

fn summary_at(v: &Value, now: f64) -> Value {
    steps(v)
        .iter()
        .rev()
        .find(|s| s.get("op").and_then(Value::as_str) == Some("summary") && f(s.get("now")) == now)
        .and_then(|s| s.get("summary"))
        .unwrap()
        .clone()
}

#[test]
fn protocol_round_trip_writes_documents_the_receiver_accepts() {
    let v = vectors();
    let pages = accepted(&v);
    let fake = fake("");
    let (t0, page0, request0) = &pages[0];
    fake.reply(1, &canonical::to_vec(page0), 0);
    let status = fake.run(*t0).unwrap();
    assert_eq!((status.status, status.accepted, status.pages, status.retained_records), ("ok", 200, 1, 200));
    assert_eq!(status.store, "new");
    let args: Vec<String> = fake.sent("args", 1).lines().map(str::to_owned).collect();
    let expected = [
        "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
        "-o", "UserKnownHostsFile=/nonexistent/known_hosts", "-o", "ConnectTimeout=5", "-o", "ConnectionAttempts=1",
        "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2", "-o", "ClearAllForwardings=yes", "-b",
        "192.0.2.10", "-i", "/nonexistent/identity", "dns-export@192.0.2.53", "metadata-v2",
    ];
    assert_eq!(args, expected);
    // The request is the old store's request, in canonical form.
    assert_eq!(fake.sent("request", 1), bytes(request0));
    let (t1, page1, request1) = &pages[1];
    fake.reply(2, &canonical::to_vec(page1), 0);
    let status = fake.run(*t1).unwrap();
    assert_eq!((status.status, status.accepted, status.dropped, status.retained_records), ("ok", 150, 50, 300));
    assert_eq!(fake.sent("request", 2), bytes(request1));
    let docs = fake.documents();
    assert_eq!(docs.len(), 2);
    for ((received, doc), now) in docs.iter().zip([*t0, *t1]) {
        let p = dns::publish(doc, SITE, LABEL, *received).unwrap();
        assert_eq!(p.cases, 0);
        let summary = strict::parse(&p.snapshot, &strict::Limits::with_max_bytes(1 << 20)).unwrap();
        assert_eq!(bytes(&without_size(summary)), bytes(&summary_at(&v, now)));
    }
    let status_file = std::fs::read(fake.cfg.state_dir.join("status.json")).unwrap();
    let parsed = strict::parse(&status_file, &strict::Limits::with_max_bytes(1 << 16)).unwrap();
    assert_eq!(parsed.get("retained_records").and_then(|v| py::int_in(Some(v), 0, 1000)), Some(300));
    assert_eq!(parsed.get("dropped_total").and_then(|v| py::int_in(Some(v), 0, 1000)), Some(50));
}

fn failed(reason: &str) -> Vec<u8> {
    format!(r#"{{"reason": "{reason}", "status": "failed"}}"#).into_bytes()
}

#[test]
fn a_reset_answer_starts_a_new_baseline_and_other_failures_are_counted() {
    let v = vectors();
    let pages = accepted(&v);
    let fake = fake("");
    let (t0, page0, request0) = &pages[0];
    fake.reply(1, &canonical::to_vec(page0), 0);
    assert_eq!(fake.run(*t0).unwrap().status, "ok");
    // The export no longer knows the place: one reset, then the initial request again.
    fake.reply(2, &failed("cursor_reset"), 1);
    fake.reply(3, &canonical::to_vec(page0), 0);
    let status = fake.run(*t0 + 1.0).unwrap();
    assert_eq!((status.status, status.resets, status.accepted), ("ok", 1, 200));
    assert_eq!(fake.sent("request", 3), bytes(request0));
    // A refusal that is not a reset: counted, the run is degraded, a document still says so.
    fake.reply(4, &failed("export_rejected"), 1);
    let status = fake.run(*t0 + 2.0).unwrap();
    assert_eq!((status.status, status.last_error), ("degraded", Some("restricted_transport_failed")));
    assert_eq!(status.failures, ["dns_export_failed"]);
    // A reset reason with a zero exit is not a reset (the old code checked the exit first).
    fake.reply(5, &failed("cursor_reset"), 0);
    assert_eq!(fake.run(*t0 + 3.0).unwrap().last_error, Some("page_schema"));
    // A second reset in one run is not followed again.
    fake.reply(6, &failed("anchor_changed"), 1);
    fake.reply(7, &failed("anchor_changed"), 1);
    let status = fake.run(*t0 + 4.0).unwrap();
    assert_eq!((status.resets, status.last_error), (1, Some("anchor_changed")));
    assert_eq!(fake.calls(), 7);
    let docs = fake.documents();
    assert_eq!(docs.len(), 5);
    let last = docs.last().unwrap();
    let counters = last.1.get("summary").and_then(|s| s.get("counters")).unwrap();
    assert_eq!(counters.get("dns_export_failed").and_then(|v| py::int_in(Some(v), 0, 9)), Some(3));
    assert_eq!(counters.get("continuity_gaps").and_then(|v| py::int_in(Some(v), 0, 9)), Some(2));
    assert_eq!(counters.get("initial_baselines").and_then(|v| py::int_in(Some(v), 0, 9)), Some(2));
}

#[test]
fn oversize_late_and_malformed_answers_are_refused() {
    let fake = fake(r#", "timeout_secs": 1"#);
    fake.reply(1, &vec![b' '; dns_fetch::MAX_RESPONSE_BYTES + 10], 0);
    assert_eq!(fake.run(1_767_225_600.0).unwrap().last_error, Some("response_limit"));
    fake.reply(2, b"", 0);
    std::fs::write(fake.dir.join("sleep.2"), "5").unwrap();
    let started = Instant::now();
    assert_eq!(fake.run(1_767_225_601.0).unwrap().last_error, Some("transport_timeout"));
    assert!(started.elapsed().as_secs_f64() < 4.0);
    fake.reply(3, br#"{"a": 1, "a": 2}"#, 0);
    assert_eq!(fake.run(1_767_225_602.0).unwrap().last_error, Some("response_not_json"));
    fake.reply(4, b"[1, 2]", 0);
    assert_eq!(fake.run(1_767_225_603.0).unwrap().last_error, Some("page_schema"));
    // Every run still wrote a document, each saying the source is unavailable.
    let docs = fake.documents();
    assert_eq!(docs.len(), 4);
    for (_, doc) in docs {
        assert_eq!(doc.get("summary").and_then(|s| s.get("status")).and_then(Value::as_str), Some("unavailable"));
    }
}

#[test]
fn one_run_at_a_time_and_unsafe_places_are_refused() {
    let fake = fake("");
    let lock = std::fs::File::create(fake.cfg.state_dir.join(dns_fetch::LOCK_FILE)).unwrap();
    lock.lock().unwrap();
    assert_eq!(fake.run(1_767_225_600.0).unwrap_err(), "already_running");
    drop(lock);
    std::fs::set_permissions(&fake.cfg.state_dir, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(fake.run(1_767_225_600.0).unwrap_err(), "state_dir_unsafe");
    assert_eq!(fake.calls(), 0);
}

#[test]
fn configuration_is_strict() {
    let good = fake("").cfg;
    assert_eq!(good.max_pages, 10);
    let base = |ssh: &str| {
        format!(
            r#"{{"state_dir": "/var/lib/x", "output": "/var/lib/y/dns.jsonl", "site_id": "s", "source_label": "l", "ssh": {{{ssh}}}}}"#
        )
    };
    let ok = r#""host": "192.0.2.53", "user": "dns-export", "identity": "/run/credentials/x/identity", "known_hosts": "/etc/k""#;
    let cfg = FetchConfig::parse(base(ok).as_bytes()).unwrap();
    assert_eq!((cfg.retention_secs, cfg.max_records, cfg.ssh.timeout_secs), (1200, 20_000, 20));
    for (bad, code) in [
        (ok.replace("192.0.2.53", "-oProxyCommand=x"), "config_host_invalid"),
        (ok.replace("dns-export", "-l"), "config_user_invalid"),
        (ok.replace("/etc/k", "k"), "config_path_not_absolute"),
        (format!("{ok}, \"timeout_secs\": 0"), "config_timeout_out_of_range"),
        (format!("{ok}, \"surprise\": 1"), "config_invalid"),
    ] {
        assert_eq!(FetchConfig::parse(base(&bad).as_bytes()).unwrap_err(), code);
    }
    let mut m: Map = match strict::parse(base(ok).as_bytes(), &strict::Limits::with_max_bytes(4096)).unwrap() {
        Value::Object(m) => m,
        _ => unreachable!(),
    };
    m.insert("max_records".into(), Value::from(199));
    assert_eq!(FetchConfig::parse(&canonical::to_vec(&Value::Object(m))).unwrap_err(), "config_max_records_out_of_range");
}
