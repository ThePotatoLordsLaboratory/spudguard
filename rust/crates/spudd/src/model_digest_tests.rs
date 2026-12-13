//! The model digest against a stub HTTP server: answers, busy and absent models, refusals, bad
//! replies, redaction and the dry run. Synthetic data only.
use super::*;
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

const DAY: &str = "2026-11-24";

fn state() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("shadow-manager-test");
    spud_store::fs::ensure_private_dir(&state).unwrap();
    std::fs::write(state.join("SHADOW-LIVE"), b"").unwrap();
    (dir, state)
}

fn store_brief(state: &Path, brief: &Json) {
    let dir = state.join(daily_brief::BRIEFS_DIR);
    spud_store::fs::ensure_private_dir(&dir).unwrap();
    let path = dir.join(format!("{DAY}.json"));
    spud_store::fs::create_private_file_excl(&path).unwrap();
    spud_store::fs::write_private_file_atomic(&path, &serde_json::to_vec(brief).unwrap()).unwrap();
}

fn brief() -> Json {
    json!({
        "schema": daily_brief::SCHEMA, "day": DAY, "day_number": brief_days::parse_date(DAY).unwrap(),
        "written_at": 1.0, "manager_ran": true,
        "needs_a_person": {"count": 1, "complete": true, "kinds": [{"kind": "silent_devices", "count": 1}],
                           "silent_devices": {"count": 1, "silent": ["lab-web-1"], "never_delivered": []}},
        "what_happened": {"alert_file": {"lines": 120}},
        "housekeeping": {"starts": 1},
    })
}

fn options(endpoint: &str) -> Options {
    Options {
        endpoint: endpoint.to_owned(),
        model: "fixture-model".into(),
        day: Some(DAY.into()),
        max_tokens: 6_000,
        reasoning_effort: "low".into(),
        pacing: Pacing {
            total: Duration::from_millis(600),
            first_wait: Duration::from_millis(20),
            max_wait: Duration::from_millis(50),
            attempt: Duration::from_secs(3),
            min_attempt: Duration::from_millis(10),
            connect: Duration::from_secs(1),
        },
        dry_run: false,
    }
}

/// A full HTTP response.
fn http(status: u16, extra: &str, body: &str) -> String {
    format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}", body.len())
}

fn completion(content: &str, finish: &str) -> String {
    json!({"model": "fixture-model-q4", "choices": [{"index": 0, "finish_reason": finish,
           "message": {"role": "assistant", "content": content, "reasoning_content": "THOUGHT_NOT_KEPT"}}],
           "usage": {"prompt_tokens": 900, "completion_tokens": 210}})
    .to_string()
}

/// A stub that answers the scripted replies in turn, repeating the last one while `repeat`, and
/// returns each request's headers and body.
struct Stub {
    endpoint: String,
    stop: Arc<AtomicBool>,
    worker: std::thread::JoinHandle<Vec<(String, Vec<u8>)>>,
}

fn stub(script: Vec<String>, repeat: bool) -> Stub {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let worker = std::thread::spawn(move || {
        let mut seen = Vec::new();
        let mut index = 0usize;
        while !flag.load(Ordering::Relaxed) {
            let Ok((mut socket, _)) = listener.accept() else {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            };
            socket.set_nonblocking(false).unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let (mut data, mut buffer) = (Vec::new(), [0u8; 65536]);
            let (headers, body) = loop {
                let n = socket.read(&mut buffer).unwrap();
                assert!(n > 0);
                data.extend_from_slice(&buffer[..n]);
                if let Some(split) = data.windows(4).position(|x| x == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&data[..split]).to_ascii_lowercase();
                    let size: usize = headers
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().parse().unwrap()))
                        .unwrap();
                    if data.len() >= split + 4 + size {
                        break (headers, data[split + 4..split + 4 + size].to_vec());
                    }
                }
            };
            seen.push((headers, body));
            let reply = match script.get(index) {
                Some(reply) => reply.clone(),
                None if repeat => script.last().unwrap().clone(),
                None => break,
            };
            index += 1;
            let _ = socket.write_all(reply.as_bytes());
            if !repeat && index >= script.len() {
                break;
            }
        }
        seen
    });
    Stub { endpoint, stop, worker }
}

impl Stub {
    fn finish(self) -> Vec<(String, Vec<u8>)> {
        self.stop.store(true, Ordering::Relaxed);
        self.worker.join().unwrap()
    }
}

fn run_once(state: &Path, options: &Options) -> Json {
    let mut out = Vec::new();
    let now = (brief_days::parse_date(DAY).unwrap() + 1) as f64 * 86_400.0 + 3_600.0;
    run(state, &SiteConfig::unconfigured(), options, now, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    serde_json::from_str(text.lines().last().unwrap()).unwrap()
}

fn record(state: &Path) -> Json {
    read_record(state, brief_days::parse_date(DAY).unwrap()).unwrap().unwrap()
}

#[test]
fn an_answer_is_stored_without_its_thinking() {
    let (_dir, state) = state();
    store_brief(&state, &brief());
    let text = "<think>planning SECRET_THOUGHT</think>\nOne sensor went quiet yesterday.\n\nNothing else needs you.";
    let stub = stub(vec![http(200, "", &completion(text, "stop"))], false);
    let line = run_once(&state, &options(&stub.endpoint));
    let seen = stub.finish();
    assert_eq!(line["model_digest"], "ok");
    assert_eq!(line["attempts"], 1);
    let r = record(&state);
    assert_eq!(r["status"], "ok");
    assert_eq!(r["model"], "fixture-model-q4");
    assert_eq!(r["finish_reason"], "stop");
    assert_eq!(r["prompt_tokens"], 900);
    assert_eq!(r["text"], "One sensor went quiet yesterday.\n\nNothing else needs you.");
    let stored = std::fs::read_to_string(record_path(&state, brief_days::parse_date(DAY).unwrap())).unwrap();
    assert!(!stored.contains("THOUGHT"));
    // One request, no `Expect`, the brief's facts and the fixed instructions in it.
    assert_eq!(seen.len(), 1);
    assert!(!seen[0].0.contains("expect:"));
    let sent: Json = serde_json::from_slice(&seen[0].1).unwrap();
    assert_eq!(sent["messages"][0]["content"], SYSTEM_PROMPT);
    assert!(sent["messages"][1]["content"].as_str().unwrap().contains("lab-web-1"));
    assert_eq!(sent["max_tokens"], 6_000);
    assert_eq!(sent["stream"], false);
    // Shown under the brief's plain words, labelled.
    assert_eq!(ok_text(&state, brief_days::parse_date(DAY).unwrap()).unwrap(), r["text"].as_str().unwrap());
}

#[test]
fn a_busy_model_is_asked_again() {
    let (_dir, state) = state();
    store_brief(&state, &brief());
    let stub = stub(vec![http(503, "Retry-After: 5\r\n", ""), http(200, "", &completion("All quiet.", "stop"))], false);
    let line = run_once(&state, &options(&stub.endpoint));
    assert_eq!(stub.finish().len(), 2);
    assert_eq!(line["model_digest"], "ok");
    assert_eq!(line["attempts"], 2);
    assert_eq!(record(&state)["text"], "All quiet.");
}

#[test]
fn a_model_away_past_the_budget_is_no_answer_and_not_an_error() {
    let (_dir, state) = state();
    store_brief(&state, &brief());
    let stub = stub(vec![http(502, "", "maintenance")], true);
    let start = Instant::now();
    let line = run_once(&state, &options(&stub.endpoint));
    let seen = stub.finish();
    assert!(start.elapsed() < Duration::from_secs(3));
    assert_eq!(line["model_digest"], "no_model_answer");
    assert_eq!(line["reason"], "http_502");
    assert!(seen.len() >= 2, "{}", seen.len());
    assert_eq!(line["attempts"], seen.len());
    let r = record(&state);
    assert_eq!(r["status"], "no_model_answer");
    assert!(r["text"].is_null());
    assert!(ok_text(&state, brief_days::parse_date(DAY).unwrap()).is_none());
}

#[test]
fn too_large_is_recorded_once_and_never_replaces_an_answer() {
    let (_dir, state) = state();
    store_brief(&state, &brief());
    let stub1 = stub(vec![http(413, "", "")], false);
    let line = run_once(&state, &options(&stub1.endpoint));
    assert_eq!(stub1.finish().len(), 1);
    assert_eq!(line["model_digest"], "refused_too_large");
    assert_eq!(record(&state)["status"], "refused_too_large");
    // An answer, then a refusal: the answer stays.
    let stub2 = stub(vec![http(200, "", &completion("Fine day.", "stop")), http(413, "", "")], false);
    run_once(&state, &options(&stub2.endpoint));
    let line = run_once(&state, &options(&stub2.endpoint));
    stub2.finish();
    assert_eq!(line["model_digest"], "refused_too_large");
    assert_eq!(line["kept_previous"], true);
    assert_eq!(record(&state)["text"], "Fine day.");
}

#[test]
fn an_empty_text_cut_by_the_token_limit_is_a_bad_reply() {
    let (_dir, state) = state();
    store_brief(&state, &brief());
    let stub = stub(vec![http(200, "", &completion("<think>still thinking", "length"))], false);
    let line = run_once(&state, &options(&stub.endpoint));
    stub.finish();
    assert_eq!(line["model_digest"], "bad_reply");
    assert_eq!(line["finish_reason"], "length");
    let r = record(&state);
    assert_eq!(r["status"], "bad_reply");
    assert!(r["text"].is_null());
    // Not strict JSON (a repeated key) is a bad reply too.
    assert_eq!(read_reply(br#"{"choices":[],"choices":[]}"#).unwrap_err().0, "reply_not_json");
}

#[test]
fn a_secret_shaped_value_never_reaches_the_request() {
    let (_dir, state) = state();
    let mut b = brief();
    b["needs_a_person"]["silent_devices"]["silent"] = json!([
        "lab-web-1",
        "ghp_0123456789abcdefABCDEF0123",
        "lab-db-1 password=hunter2-correct-horse",
        "http://admin:s3cretpass@192.0.2.10/status",
        "AKIAZZZZZZZZZZZZZZZZ",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlMTIz",
    ]);
    b["what_happened"]["note"] = json!("Authorization: Bearer abcDEF0123456789abcDEF0123456789xyz");
    b["what_happened"]["by_device"] = json!({"token=QWxhZGRpbjpvcGVuU2VzYW1lMTIzNDU2Nzg5": 3});
    store_brief(&state, &b);
    let mut o = options("http://127.0.0.1:9/v1");
    o.dry_run = true;
    let mut out = Vec::new();
    let now = (brief_days::parse_date(DAY).unwrap() + 1) as f64 * 86_400.0;
    run(&state, &SiteConfig::unconfigured(), &o, now, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    for secret in [
        "ghp_0123456789",
        "hunter2",
        "s3cretpass",
        "AKIAZZZZ",
        "eyJhbGciOiJIUzI1NiJ9",
        "abcDEF0123456789abcDEF",
        "QWxhZGRpbjpvcGVuU2VzYW1l",
    ] {
        assert!(!text.contains(secret), "{secret} reached the request");
    }
    // The names and the lab address stay.
    assert!(text.contains("lab-web-1") && text.contains("lab-db-1") && text.contains("192.0.2.10"));
    let line: Json = serde_json::from_str(text.lines().last().unwrap()).unwrap();
    assert!(line["redacted_words"].as_u64().unwrap() >= 7);
}

#[test]
fn a_dry_run_prints_the_body_and_its_size_and_calls_nothing() {
    let (_dir, state) = state();
    store_brief(&state, &brief());
    // Nothing listens here; a dry run must not try.
    let mut o = options("http://127.0.0.1:9/v1");
    o.dry_run = true;
    let mut out = Vec::new();
    run(&state, &SiteConfig::unconfigured(), &o, 1_800_000_000.0, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    let mut lines = text.lines();
    let body = lines.next().unwrap();
    let line: Json = serde_json::from_str(lines.next().unwrap()).unwrap();
    assert!(lines.next().is_none());
    assert_eq!(line["model_digest"], "dry_run");
    assert_eq!(line["request_bytes"], body.len());
    assert_eq!(line["fits"], true);
    assert_eq!(line["sections_cut"], json!([]));
    let sent: Json = serde_json::from_str(body).unwrap();
    assert_eq!(sent["model"], "fixture-model");
    assert!(!state.join(DIR).exists());
    // A small cap leaves out whole sections from the least important end, and says so.
    let mut big = brief();
    big["housekeeping"]["builds"] = json!(vec!["build-0123"; 200]);
    let full = prompt(&big, "stored", usize::MAX).unwrap();
    assert!(full.sections_cut.is_empty());
    let p = prompt(&big, "stored", full.bytes() - 1).unwrap();
    assert_eq!(p.sections_cut, ["housekeeping"]);
    assert_eq!(p.sections_sent, ["needs_a_person", "what_happened"]);
    assert!(p.user.contains("left out, so their facts are unknown here: housekeeping."));
    assert!(p.bytes() < full.bytes());
    // Not even the plain words fit: nothing is sent.
    assert!(prompt(&big, "stored", SYSTEM_PROMPT.len() + 10).is_none());
}
