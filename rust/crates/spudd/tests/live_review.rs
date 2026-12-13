//! Model review inside a budget and only while the shared model host is quiet, against a fake
//! model service on loopback (no other network).
//!
//! The real client is used (`HttpReview` from a qualified single-profile model file); only the
//! service at the other end is fake. Times are the manager's own (`at`); the permit file's
//! modification time is set to the manager's time so its age is what each test says.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::too_many_lines)]
use spud_proto::{Value, strict::Limits, types::Timestamp};
use spudd::{
    follow::Start,
    gateway_listen,
    live::{Live, LiveOptions},
    live_review::{Budget, ReviewConfig},
    site::SiteConfig,
};
use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, UNIX_EPOCH},
};

const T0: i64 = 1_800_000_300;
const PERMIT: &str = "spudguard.model-permit.v1";

fn at(offset: i64) -> Timestamp {
    Timestamp::from_secs(T0 + offset).unwrap()
}

// ------------------------------------------------------------------------------ the service

#[derive(Clone)]
enum Reply {
    /// Answer with this verdict.
    Verdict(serde_json::Value),
    /// Answer with this text as the model's content.
    Text(String),
    /// Close the connection without answering.
    Close,
    /// Answer nothing for longer than the client waits.
    Hang,
    /// Answer with this verdict after this long.
    Slow(Duration, serde_json::Value),
}

#[derive(Clone)]
struct Service {
    endpoint: String,
    requests: Arc<Mutex<Vec<serde_json::Value>>>,
    reply: Arc<Mutex<Reply>>,
    /// The `model` member the server names in its answers; none by default.
    served: Arc<Mutex<Option<String>>>,
}

impl Service {
    fn start(reply: Reply) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
        let service = Service { endpoint, requests: Arc::default(), reply: Arc::new(Mutex::new(reply)), served: Arc::default() };
        let shared = service.clone();
        std::thread::spawn(move || {
            for socket in listener.incoming() {
                let Ok(mut socket) = socket else { continue };
                let _ = socket.set_read_timeout(Some(Duration::from_secs(5)));
                let mut data = Vec::new();
                let mut buffer = [0; 8192];
                let body = loop {
                    let Ok(n) = socket.read(&mut buffer) else { break None };
                    if n == 0 {
                        break None;
                    }
                    data.extend_from_slice(&buffer[..n]);
                    if let Some(split) = data.windows(4).position(|x| x == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&data[..split]).to_string();
                        let size: usize = headers
                            .lines()
                            .find_map(|line| {
                                let (key, val) = line.split_once(':')?;
                                key.eq_ignore_ascii_case("content-length").then(|| val.trim().parse().unwrap())
                            })
                            .unwrap_or(0);
                        if data.len() >= split + 4 + size {
                            break serde_json::from_slice::<serde_json::Value>(&data[split + 4..split + 4 + size]).ok();
                        }
                    }
                };
                let Some(body) = body else { continue };
                shared.requests.lock().unwrap().push(body);
                let reply = shared.reply.lock().unwrap().clone();
                let content = match reply {
                    Reply::Verdict(v) => v.to_string(),
                    Reply::Text(t) => t,
                    Reply::Close => continue,
                    Reply::Hang => {
                        std::thread::sleep(Duration::from_millis(2500));
                        continue;
                    }
                    Reply::Slow(wait, v) => {
                        std::thread::sleep(wait);
                        v.to_string()
                    }
                };
                let mut answer = serde_json::json!({"choices":[{"index":0,"finish_reason":"stop",
                    "message":{"role":"assistant","content":content}}]});
                if let Some(name) = shared.served.lock().unwrap().clone() {
                    answer["model"] = serde_json::Value::from(name);
                }
                let body = serde_json::to_vec(&answer).unwrap();
                let _ = write!(socket, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = socket.write_all(&body);
            }
        });
        service
    }
    fn calls(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
    /// The text the model was given in call `n` (the user message).
    fn asked(&self, n: usize) -> String {
        let requests = self.requests.lock().unwrap();
        let messages = requests[n]["messages"].as_array().unwrap();
        messages.iter().find(|m| m["role"] == "user").unwrap()["content"].as_str().unwrap().to_owned()
    }
}

fn verdict(disposition: &str, confidence: &str) -> serde_json::Value {
    serde_json::json!({"type":"verdict","disposition":disposition,"confidence":confidence,"abstain":false,
        "primary_evidence":["E1"],"context_evidence":[],"uncertainty":[],
        "summary":"Synthetic review.","execution":"none"})
}

// ---------------------------------------------------------------------------------- the rig

struct Rig {
    dir: tempfile::TempDir,
    service: Service,
    config: ReviewConfig,
    permit: PathBuf,
}

fn private_dir(path: &Path) -> PathBuf {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    path.to_owned()
}

/// A qualified single-profile model file for the fake service, and the command-line settings
/// that name it.
fn rig(reply: Reply) -> Rig {
    rig_sized(reply, 32768)
}

/// As [`rig`], with a model of `context_tokens` context.
fn rig_sized(reply: Reply, context_tokens: u32) -> Rig {
    rig_with(reply, context_tokens, 1)
}

/// As [`rig`], with a model of `context_tokens` context and a time limit of `timeout_seconds`.
fn rig_with(reply: Reply, context_tokens: u32, timeout_seconds: u64) -> Rig {
    use spud_ai::profiles::{Config, Fixture, Mode, Qualifications, evaluate_with};
    let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let service = Service::start(reply);
    let text = format!(
        "[fallback]\ninvestigate = [\"loopback-model\"]\n[[profiles]]\nid = \"loopback-model\"\nroles = [\"investigate\"]\n\
         transport = \"http\"\nendpoint = \"{}\"\ncontext_tokens = {context_tokens}\noutput_tokens = 640\ntokenizer = \"conservative\"\n\
         prompt_format = \"chat\"\nconstrained_json = true\nconcurrency = 1\ntimeout_seconds = {timeout_seconds}\nconnect_timeout_seconds = 1\n",
        service.endpoint
    );
    let mut config = Config::parse(&text).unwrap();
    let fixtures = [Fixture {
        messages: vec![spud_ai::budget::Message::user("Synthetic qualification")],
        scope: spud_ai::verdict::VerdictScope {
            seed_id: "E1".into(),
            observed: ["E1".into()].into(),
            aliases: None,
            ..Default::default()
        },
        expected: "needs_review".into(),
    }];
    let mut receipts = Qualifications::default();
    let reply = serde_json::to_vec(&verdict("needs_review", "medium")).unwrap();
    let set = evaluate_with(
        &config.profiles[0],
        &fixtures,
        |_| Ok(spud_proto::strict::parse(&reply, &Default::default()).unwrap()),
        &mut receipts,
    )
    .unwrap();
    config.profiles[0].mode = Mode::Active;
    let models = dir.path().join("models.toml");
    spud_store::fs::write_private_file_atomic(&models, toml::to_string(&config).unwrap().as_bytes()).unwrap();
    let qualifications = dir.path().join("receipts.json");
    receipts.save(&qualifications).unwrap();
    let permit = dir.path().join("model-permit.json");
    Rig {
        config: ReviewConfig {
            models,
            ssh_gate: None,
            qualifications: Some(qualifications),
            fixture_set: set,
            budget: Budget { spacing_seconds: 30, max_per_hour: 1, max_wait_seconds: 900 },
        },
        service,
        permit,
        dir,
    }
}

impl Rig {
    /// Write the permit as `state` (quiet since `quiet_since`), written at manager time `written`.
    fn permit(&self, state: &str, quiet_since: Option<i64>, written: i64, mode: u32) {
        let since = quiet_since.map_or("null".to_owned(), |s| s.to_string());
        let _ = fs::remove_file(&self.permit);
        fs::write(&self.permit, format!(r#"{{"schema":"{PERMIT}","state":"{state}","quiet_since":{since}}}"#)).unwrap();
        fs::set_permissions(&self.permit, fs::Permissions::from_mode(mode)).unwrap();
        let file = fs::OpenOptions::new().write(true).open(&self.permit).unwrap();
        file.set_modified(UNIX_EPOCH + Duration::from_secs(u64::try_from(written).unwrap())).unwrap();
    }
    /// A good permit at manager time `offset`: quiet for ten minutes.
    fn quiet(&self, offset: i64) {
        self.permit("quiet", Some(T0 + offset - 600), T0 + offset, 0o644);
    }
    fn review_section(&self, max_per_hour: u32) -> String {
        format!("\n[review]\nmax_per_hour = {max_per_hour}\npermit_file = {:?}\n", self.permit)
    }
}

// ---------------------------------------------------------------------- the alert-file input

fn alert_lines(levels: &[i64], first: usize) -> Vec<String> {
    levels
        .iter()
        .enumerate()
        .map(|(n, level)| {
            let n = n + first;
            serde_json::json!({"timestamp":T0+n as i64,"agent":{"id":"123","name":"example.test"},
                "rule":{"id":format!("1006{n:02}"),"level":level,"description":"Synthetic signal"},"data":{}})
            .to_string()
        })
        .collect()
}

fn append(path: &Path, lines: &[String]) {
    let mut file = fs::OpenOptions::new().create(true).append(true).open(path).unwrap();
    for line in lines {
        file.write_all(line.as_bytes()).unwrap();
        file.write_all(b"\n").unwrap();
    }
    file.sync_all().unwrap();
}

struct Alerts {
    source: PathBuf,
    state: PathBuf,
    site: SiteConfig,
}

fn alerts(rig: &Rig, review: &str, name: &str) -> Alerts {
    let base = private_dir(&rig.dir.path().join(name));
    let source = base.join("alerts.json");
    fs::write(&source, "").unwrap();
    let state = private_dir(&base.join("shadow-manager-test"));
    let site = SiteConfig::from_toml_str(&format!("{}{review}", spudd::site::testing::EXAMPLE_TOML)).unwrap();
    Alerts { source, state, site }
}

fn open(a: &Alerts, config: Option<&ReviewConfig>, offset: i64) -> Live<'static> {
    let options = LiveOptions {
        source: a.source.clone(),
        review: config.cloned(),
        publication: Default::default(),
        state: a.state.clone(),
        start: Start::Beginning,
        hot_seconds: 21_600,
        headroom_events: 256,
        seal_batch_records: 3,
        pressure: None,
    };
    let site: &'static SiteConfig = Box::leak(Box::new(a.site.clone()));
    Live::open(options, site, site.collector_id(), at(offset)).unwrap()
}

fn pending(live: &Live<'_>) -> i64 {
    live.manager().hot_usage().unwrap().0.get("pending").copied().unwrap_or(0)
}

/// Upkeep at `offset`, then wait for a call it started and let its answer reach the case.
fn step(live: &mut Live<'_>, offset: i64) {
    live.upkeep(at(offset)).unwrap();
    live.finish_review(at(offset)).unwrap();
}

fn queue(state: &Path) -> spud_store::Db {
    spud_store::open_ro(
        &spud_store::DbPath::new(state.join("shadow-queue.sqlite")).unwrap(),
        &spud_store::OpenOptions::read_only(),
    )
    .unwrap()
}

fn has_table(state: &Path, table: &str) -> bool {
    queue(state)
        .query_row("SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name=?1", [table], |r| r.get(0))
        .unwrap()
}

/// (level, outcome, disposition) of every case asked about, in the order asked.
fn asked(state: &Path) -> Vec<(i64, String, Option<String>)> {
    let db = queue(state);
    let mut statement =
        db.prepare("SELECT level,outcome,disposition FROM manager_reviews ORDER BY asked_at,rowid").unwrap();
    statement.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap().map(Result::unwrap).collect()
}

// -------------------------------------------------------------------------------- the tests

#[test]
fn with_no_budget_no_call_is_made_and_nothing_is_created() {
    let rig = rig(Reply::Verdict(verdict("needs_review", "medium")));
    rig.quiet(0);
    let a = alerts(&rig, "", "no-budget");
    append(&a.source, &alert_lines(&[3, 12, 7], 0));
    // The model service is named on the command line, the permit is good: still no call.
    let mut live = open(&a, Some(&rig.config), 0);
    live.poll(at(0)).unwrap();
    for t in [1, 40, 80, 4000] {
        rig.quiet(t);
        step(&mut live, t);
    }
    assert_eq!(rig.service.calls(), 0);
    assert_eq!(pending(&live), 0, "every case ended as without a model");
    let health = live.health(at(4000)).unwrap();
    assert_eq!(health["model"], "none");
    assert_eq!(health["review"]["state"], "off");
    assert_eq!(health["review"]["model_service_named"], true);
    assert_eq!(health["review"]["counts"]["incomplete"], 3);
    for table in ["manager_reviews", "manager_review_days", "live_review_calls"] {
        assert!(!has_table(&a.state, table), "{table}");
    }
}

#[test]
fn a_budget_without_a_permit_file_is_a_fault_and_no_call() {
    let rig = rig(Reply::Verdict(verdict("needs_review", "medium")));
    rig.quiet(0);
    let a = alerts(&rig, "\n[review]\nmax_per_hour = 5\n", "no-permit-setting");
    append(&a.source, &alert_lines(&[3, 12], 0));
    let mut live = open(&a, Some(&rig.config), 0);
    live.poll(at(0)).unwrap();
    step(&mut live, 1);
    step(&mut live, 40);
    assert_eq!(rig.service.calls(), 0);
    assert_eq!(pending(&live), 0);
    let review = &live.health(at(40)).unwrap()["review"];
    assert_eq!(review["state"], "fault");
    assert_eq!(review["fault"], "budget_without_permit_file");
    assert_eq!(live.health(at(40)).unwrap()["model"], "none");
    // A budget and a permit but no model service named: a fault too.
    let b = alerts(&rig, &rig.review_section(5), "no-service");
    let other = open(&b, None, 0);
    assert_eq!(other.health(at(0)).unwrap()["review"]["fault"], "no_model_service");
    // The brief shows a reviewer that cannot work (and nothing goes to a phone for it).
    live.close(at(41)).unwrap();
    let mut out = Vec::new();
    let day = (T0 + 40).div_euclid(86_400);
    spudd::daily_brief::run(&a.state, &a.site, Some(&spudd::brief_days::date(day)), spudd::daily_brief::Form::Text, None, (T0 + 86_400) as f64, &mut out)
        .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("- Model reviews: 0 asked (none); 0 invalid answers, 0 timed out, 0 could not reach the model."), "{text}");
    assert!(text.contains("- The model reviewer cannot work now: budget without permit file."), "{text}");
}

/// The SSH gate's identity file is checked before every call, as its `known_hosts` file is: one
/// that others may read or write, that is a symbolic link or that is missing allows no call, each
/// counted by its code; the installed setup (the manager's account, 0600) allows the call.
#[test]
fn a_gate_identity_file_others_could_read_allows_no_call() {
    let rig = rig(Reply::Verdict(verdict("needs_review", "medium")));
    let a = alerts(&rig, &rig.review_section(20), "identity");
    let key = rig.dir.path().join("gate-identity");
    let mut live = open(&a, Some(&rig.config), 0).with_gate_identity(key.clone());
    let target = rig.dir.path().join("key-elsewhere");
    fs::write(&target, "synthetic key\n").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
    for (n, reason) in ["gate_identity_missing", "gate_identity_readable_by_others", "gate_identity_writable_by_others", "gate_identity_symlink"]
        .into_iter()
        .enumerate()
    {
        let t = i64::try_from(n).unwrap() * 100 + 10;
        let _ = fs::remove_file(&key);
        match reason {
            "gate_identity_readable_by_others" | "gate_identity_writable_by_others" => {
                fs::write(&key, "synthetic key\n").unwrap();
                let mode = if reason == "gate_identity_readable_by_others" { 0o640 } else { 0o620 };
                fs::set_permissions(&key, fs::Permissions::from_mode(mode)).unwrap();
            }
            "gate_identity_symlink" => std::os::unix::fs::symlink(&target, &key).unwrap(),
            _ => {}
        }
        rig.quiet(t);
        append(&a.source, &alert_lines(&[5], n));
        live.poll(at(t)).unwrap();
        step(&mut live, t);
        assert_eq!(rig.service.calls(), 0, "{reason}");
        let review = &live.health(at(t)).unwrap()["review"];
        assert_eq!(review["skips_since_start"][reason], 1, "{review}");
    }
    let _ = fs::remove_file(&key);
    fs::write(&key, "synthetic key\n").unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    rig.quiet(700);
    append(&a.source, &alert_lines(&[5], 20));
    live.poll(at(700)).unwrap();
    step(&mut live, 700);
    assert_eq!(rig.service.calls(), 1);
}

/// The SSH gate's pinned `known_hosts` file is checked before every call: one that others may
/// write, that is a symbolic link or that is missing allows no call, each counted by its code;
/// a good one (the manager's account, 0644) allows the call.
#[test]
fn a_gate_known_hosts_file_others_could_change_allows_no_call() {
    let rig = rig(Reply::Verdict(verdict("needs_review", "medium")));
    let a = alerts(&rig, &rig.review_section(20), "known-hosts");
    let pins = rig.dir.path().join("gate-known-hosts");
    let mut live = open(&a, Some(&rig.config), 0).with_gate_known_hosts(pins.clone());
    let target = rig.dir.path().join("pins-elsewhere");
    fs::write(&target, "192.0.2.20 ssh-ed25519 AAAA\n").unwrap();
    for (n, reason) in ["gate_known_hosts_missing", "gate_known_hosts_writable_by_others", "gate_known_hosts_symlink"]
        .into_iter()
        .enumerate()
    {
        let t = i64::try_from(n).unwrap() * 100 + 10;
        let _ = fs::remove_file(&pins);
        match reason {
            "gate_known_hosts_writable_by_others" => {
                fs::write(&pins, "192.0.2.20 ssh-ed25519 AAAA\n").unwrap();
                fs::set_permissions(&pins, fs::Permissions::from_mode(0o666)).unwrap();
            }
            "gate_known_hosts_symlink" => std::os::unix::fs::symlink(&target, &pins).unwrap(),
            _ => {}
        }
        rig.quiet(t);
        append(&a.source, &alert_lines(&[5], n));
        live.poll(at(t)).unwrap();
        step(&mut live, t);
        assert_eq!(rig.service.calls(), 0, "{reason}");
        let review = &live.health(at(t)).unwrap()["review"];
        assert_eq!(review["skips_since_start"][reason], 1, "{review}");
    }
    let _ = fs::remove_file(&pins);
    fs::write(&pins, "192.0.2.20 ssh-ed25519 AAAA\n").unwrap();
    fs::set_permissions(&pins, fs::Permissions::from_mode(0o644)).unwrap();
    rig.quiet(700);
    append(&a.source, &alert_lines(&[5], 20));
    live.poll(at(700)).unwrap();
    step(&mut live, 700);
    assert_eq!(rig.service.calls(), 1);
}

#[test]
fn a_permit_that_is_missing_old_busy_or_open_to_others_allows_no_call() {
    let rig = rig(Reply::Verdict(verdict("needs_review", "medium")));
    let a = alerts(&rig, &rig.review_section(20), "refusals");
    let mut live = open(&a, Some(&rig.config), 0);
    let cases = [
        ("permit_missing", 0),
        ("permit_old", 1),
        ("permit_busy", 2),
        ("permit_writable_by_others", 3),
        ("permit_not_quiet_long_enough", 4),
        ("permit_invalid", 5),
    ];
    for (n, (reason, setup)) in cases.into_iter().enumerate() {
        let t = i64::try_from(n).unwrap() * 100 + 10;
        match setup {
            0 => {}
            1 => rig.permit("quiet", Some(T0 + t - 600), T0 + t - 181, 0o644),
            2 => rig.permit("busy", None, T0 + t, 0o644),
            3 => rig.permit("quiet", Some(T0 + t - 600), T0 + t, 0o646),
            4 => rig.permit("quiet", Some(T0 + t - 100), T0 + t, 0o644),
            _ => {
                fs::write(&rig.permit, "{\"state\":\"quiet\"}").unwrap();
                let file = fs::OpenOptions::new().write(true).open(&rig.permit).unwrap();
                file.set_modified(UNIX_EPOCH + Duration::from_secs(u64::try_from(T0 + t).unwrap())).unwrap();
            }
        }
        append(&a.source, &alert_lines(&[5], n));
        live.poll(at(t)).unwrap();
        step(&mut live, t);
        assert_eq!(rig.service.calls(), 0, "{reason}");
        assert_eq!(pending(&live), 0, "{reason}: no case is kept waiting when no call is possible");
        let review = &live.health(at(t)).unwrap()["review"];
        assert_eq!(review["permit"]["state"], reason);
        assert_eq!(review["skips_since_start"][reason], 1, "{review}");
    }
    // Then a good permit: one call.
    rig.quiet(700);
    append(&a.source, &alert_lines(&[5], 20));
    live.poll(at(700)).unwrap();
    step(&mut live, 700);
    assert_eq!(rig.service.calls(), 1);
    assert_eq!(live.health(at(700)).unwrap()["review"]["permit"]["state"], "granted");
}

#[test]
fn a_good_permit_allows_calls_up_to_the_budget_and_a_restart_grants_no_more() {
    let rig = rig(Reply::Verdict(verdict("needs_review", "medium")));
    let a = alerts(&rig, &rig.review_section(3), "budget");
    append(&a.source, &alert_lines(&[3, 12, 7, 10, 5, 11, 9], 0));
    let mut live = open(&a, Some(&rig.config), 0);
    live.poll(at(0)).unwrap();
    for t in (1..=600).step_by(31) {
        rig.quiet(t);
        step(&mut live, t);
    }
    assert_eq!(rig.service.calls(), 3, "three calls in the hour and no more");
    let health = live.health(at(600)).unwrap();
    assert_eq!(health["model"], "configured_models");
    assert_eq!(health["review"]["calls_last_hour"], 3);
    assert_eq!(health["review"]["calls_today"], 3);
    assert_eq!(health["review"]["today"]["verdicts_by_disposition"]["needs_review"], 3);
    assert!(health["review"]["skips_since_start"]["budget_used"].as_u64().unwrap() > 0);
    assert_eq!(pending(&live), 0, "with the budget used, nothing is kept waiting");
    // Three of the cases ended with the verdict, the others unreviewed.
    let levels: Vec<i64> = asked(&a.state).into_iter().map(|r| r.0).collect();
    assert_eq!(levels, [12, 11, 10], "highest level first");
    live.close(at(600)).unwrap();

    // A restart within the hour: still no call.
    append(&a.source, &alert_lines(&[8, 6], 10));
    let mut live = open(&a, Some(&rig.config), 610);
    live.poll(at(610)).unwrap();
    for t in [611, 700, 1800, 3500] {
        rig.quiet(t);
        step(&mut live, t);
    }
    assert_eq!(rig.service.calls(), 3);
    assert_eq!(live.health(at(3500)).unwrap()["review"]["calls_today"], 3);
    // An hour after the first call, the budget has room again.
    append(&a.source, &alert_lines(&[4], 20));
    live.poll(at(3602)).unwrap();
    rig.quiet(3602);
    step(&mut live, 3602);
    assert_eq!(rig.service.calls(), 4);
}

#[test]
fn the_permit_going_away_stops_new_calls_at_once() {
    let rig = rig(Reply::Verdict(verdict("needs_review", "medium")));
    let a = alerts(&rig, &rig.review_section(20), "goes-away");
    append(&a.source, &alert_lines(&[3, 12, 7, 10], 0));
    let mut live = open(&a, Some(&rig.config), 0);
    live.poll(at(0)).unwrap();
    rig.quiet(1);
    step(&mut live, 1);
    assert_eq!(rig.service.calls(), 1);
    assert_eq!(pending(&live), 3, "the next cases to ask about are kept waiting");
    fs::remove_file(&rig.permit).unwrap();
    step(&mut live, 40);
    assert_eq!(rig.service.calls(), 1);
    assert_eq!(pending(&live), 0, "with no permit, kept cases end as without a model");
    let review = &live.health(at(40)).unwrap()["review"];
    assert_eq!(review["permit"]["state"], "permit_missing");
    assert_eq!(review["skips_since_start"]["permit_missing"], 1);
}

#[test]
fn cases_are_asked_about_by_level_then_newest() {
    let rig = rig(Reply::Verdict(verdict("needs_review", "medium")));
    let a = alerts(&rig, &rig.review_section(20), "order");
    append(&a.source, &alert_lines(&[3, 12, 7, 12, 5], 0));
    let mut live = open(&a, Some(&rig.config), 0);
    live.poll(at(0)).unwrap();
    for t in (1..300).step_by(31) {
        rig.quiet(t);
        step(&mut live, t);
    }
    assert_eq!(rig.service.calls(), 5);
    let rows = asked(&a.state);
    assert_eq!(rows.iter().map(|r| r.0).collect::<Vec<_>>(), [12, 12, 7, 5, 3]);
    // Of the two at level 12 the newer (rule 100603) went first.
    let db = queue(&a.state);
    let ids: Vec<String> = db
        .prepare("SELECT case_id FROM manager_reviews ORDER BY asked_at,rowid LIMIT 2")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let rule = |id: &str| live.manager().case(id).unwrap().event.get("signature_id").and_then(Value::as_str).unwrap().to_owned();
    assert_eq!((rule(&ids[0]), rule(&ids[1])), ("100603".to_owned(), "100601".to_owned()));
    // A case is asked about at most once.
    assert_eq!(rows.len(), 5);
    assert!(rows.iter().all(|r| r.1 == "verdict" && r.2.as_deref() == Some("needs_review")));
}

#[test]
fn a_failing_service_uses_budget_stands_back_and_never_delays_reading() {
    let slow = rig(Reply::Hang);
    let rig = rig(Reply::Close);
    let a = alerts(&rig, &rig.review_section(20), "failing");
    append(&a.source, &alert_lines(&[3, 12, 7, 10, 5, 11, 9, 8], 0));
    let mut live = open(&a, Some(&rig.config), 0);
    live.poll(at(0)).unwrap();
    let mut t = 1;
    for _ in 0..5 {
        rig.quiet(t);
        step(&mut live, t);
        t += 31;
    }
    assert_eq!(rig.service.calls(), 5);
    let review = live.health(at(t)).unwrap()["review"].clone();
    assert_eq!(review["state"], "standing_back", "{review}");
    assert_eq!(review["failures_in_a_row"], 5);
    assert_eq!(review["calls_last_hour"], 5, "a failed call keeps its place in the budget");
    assert_eq!(review["today"]["by_outcome"]["transport_error"], 5);
    // Standing back for fifteen minutes: no call, and no case kept waiting.
    for later in [t, t + 400, t + 800] {
        rig.quiet(later);
        step(&mut live, later);
    }
    assert_eq!(rig.service.calls(), 5);
    assert_eq!(pending(&live), 0);
    assert!(live.health(at(t + 800)).unwrap()["review"]["skips_since_start"]["standing_back"].as_u64().unwrap() >= 3);
    // After it, one more try; still failing, it stands back again at once.
    append(&a.source, &alert_lines(&[6], 30));
    live.poll(at(t + 905)).unwrap();
    rig.quiet(t + 905);
    step(&mut live, t + 905);
    assert_eq!(rig.service.calls(), 6);
    assert_eq!(live.health(at(t + 906)).unwrap()["review"]["state"], "standing_back");

    // A service that does not answer: reading goes on while the call runs, and the call ends
    // as a timeout.
    let b = alerts(&slow, &slow.review_section(20), "slow");
    append(&b.source, &alert_lines(&[9], 0));
    let mut live = open(&b, Some(&slow.config), 0);
    live.poll(at(0)).unwrap();
    slow.quiet(1);
    live.upkeep(at(1)).unwrap();
    let began = Instant::now();
    append(&b.source, &alert_lines(&[4, 5, 6], 1));
    let report = live.poll(at(2)).unwrap();
    assert_eq!(report.admitted, 3, "read while the call runs");
    assert!(began.elapsed() < Duration::from_millis(900), "reading waited {:?}", began.elapsed());
    assert_eq!(live.health(at(2)).unwrap()["review"]["call_running"], true);
    live.finish_review(at(3)).unwrap();
    let review = live.health(at(3)).unwrap()["review"].clone();
    assert_eq!(review["today"]["by_outcome"]["timeout"], 1, "{review}");
    assert_eq!(review["calls_today"], 1);
}

#[test]
fn an_answer_that_is_not_a_valid_verdict_is_kept_as_an_invalid_answer() {
    let rig = rig(Reply::Text("not JSON".into()));
    let a = alerts(&rig, &rig.review_section(20), "invalid");
    append(&a.source, &alert_lines(&[9], 0));
    let mut live = open(&a, Some(&rig.config), 0);
    live.poll(at(0)).unwrap();
    rig.quiet(1);
    step(&mut live, 1);
    assert_eq!(rig.service.calls(), 1);
    let review = live.health(at(1)).unwrap()["review"].clone();
    assert_eq!(review["today"]["by_outcome"]["invalid_answer"], 1, "{review}");
    assert_eq!(review["failures_in_a_row"], 1);
    let rows = asked(&a.state);
    assert_eq!(rows, [(9, "invalid_answer".to_owned(), None)]);
    let case = live.manager().cases(10).unwrap();
    let id = case.get("cases").unwrap().as_array().unwrap()[0].get("event_id").unwrap().as_str().unwrap().to_owned();
    let result = live.manager().case(&id).unwrap().result.unwrap();
    assert_eq!(result.get("status").and_then(Value::as_str), Some("incomplete"));
    assert_eq!(result.get("execution").and_then(Value::as_str), Some("none"));
    assert!(result.get("reason").and_then(Value::as_str).is_some_and(|r| r.starts_with("inference") || r.contains("json") || !r.is_empty()));
}

// ------------------------------------------------------------- the site's limit for one call

/// The stall checker's verdict on one health record: the messages it would send.
fn checker_messages(health: &serde_json::Value) -> usize {
    struct Count(std::cell::Cell<usize>);
    impl spud_notify::outbox::Transport for Count {
        fn publish(&self, _: &spud_notify::message::OutgoingMessage) -> spud_notify::outbox::PublishOutcome {
            self.0.set(self.0.get() + 1);
            spud_notify::outbox::PublishOutcome::Accepted { message_id: None }
        }
    }
    let config = spudd::watch_health::Config {
        notify: spud_notify::config::NotifyConfig::with_topic_file("/synthetic/topic"),
        state_file: "/synthetic/watch-state".into(),
        max_age_seconds: 180,
        repeat_seconds: 21600,
        max_bytes_behind: 16 * 1024 * 1024,
        daily_digest_hour: None,
    };
    let sent = Count(std::cell::Cell::new(0));
    let now = health["generated_at"].as_f64().unwrap() as u64;
    let mut state = spudd::watch_health::State::default();
    spudd::watch_health::check(&config, &mut state, Some(&serde_json::to_vec(health).unwrap()), now, &sent).unwrap();
    sent.0.get()
}

#[test]
fn a_profile_slower_than_30_seconds_is_used_only_under_a_site_limit_that_allows_it() {
    let rig = rig_with(Reply::Verdict(verdict("needs_review", "medium")), 32768, 120);
    // The key absent: 30 seconds, and a 120-second profile is refused before any call.
    let a = alerts(&rig, &rig.review_section(20), "limit-absent");
    append(&a.source, &alert_lines(&[9], 0));
    let mut live = open(&a, Some(&rig.config), 0);
    let review = live.health(at(0)).unwrap()["review"].clone();
    assert_eq!((review["state"].as_str(), review["fault_detail"].as_str()), (Some("fault"), Some("live_model_single_call_budget")), "{review}");
    assert_eq!(review["call_seconds"], 30);
    live.poll(at(0)).unwrap();
    rig.quiet(1);
    step(&mut live, 1);
    assert_eq!(rig.service.calls(), 0);
    // Under 180 the same profile is used.
    let b = alerts(&rig, &format!("{}call_seconds = 180\n", rig.review_section(20)), "limit-180");
    append(&b.source, &alert_lines(&[9], 0));
    let mut live = open(&b, Some(&rig.config), 0);
    let review = live.health(at(0)).unwrap()["review"].clone();
    assert_eq!((review["state"].as_str(), review["call_seconds"].as_u64()), (Some("active"), Some(180)), "{review}");
    live.poll(at(0)).unwrap();
    rig.quiet(1);
    step(&mut live, 1);
    assert_eq!(rig.service.calls(), 1);
    // After the answer, the spacing counts from its end.
    let next_at: f64 = queue(&b.state).query_row("SELECT max(next_at) FROM live_review_calls", [], |r| r.get(0)).unwrap();
    assert_eq!(next_at, (T0 + 1 + 30) as f64);
    // The daily brief says the limit, as it is not the default.
    live.close(at(2)).unwrap();
    let mut out = Vec::new();
    spudd::daily_brief::run(
        &b.state,
        &SiteConfig::unconfigured(),
        Some(&spudd::brief_days::date(T0.div_euclid(86_400))),
        spudd::daily_brief::Form::Json,
        None,
        (T0 + 3) as f64,
        &mut out,
    )
    .unwrap();
    let brief: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let now = &brief["deciding_without_a_person"]["review"]["reviewer_now"];
    assert_eq!(now["call_seconds"], 180, "{now}");
    let text = spudd::daily_brief::render_text(&brief);
    assert!(text.contains("- Each model call may take up to 180 seconds (the site's `call_seconds`; the default is 30)."), "{text}");
    // Out of range is refused when the site file is checked; 5 and 300 are allowed.
    for (value, ok) in [(0, false), (4, false), (5, true), (300, true), (301, false), (3600, false)] {
        let text = format!("{}\n[review]\ncall_seconds = {value}\n", spudd::site::testing::EXAMPLE_TOML);
        match SiteConfig::from_toml_str(&text) {
            Ok(site) => assert!(ok && site.review().call_seconds == value, "{value}"),
            Err(error) => {
                assert!(!ok, "{value}");
                assert_eq!((error.code, error.detail.as_deref()), ("site_config_invalid", Some("review.call_seconds: out_of_range")));
            }
        }
    }
    // Absent means 30.
    let plain = SiteConfig::from_toml_str(spudd::site::testing::EXAMPLE_TOML).unwrap();
    assert_eq!(plain.review().call_seconds, 30);
}

#[test]
fn a_slow_answer_inside_the_limit_is_kept_and_one_past_it_ends_as_a_timeout() {
    // A profile of 40 seconds under a site limit of 45. One service answers after 32 seconds
    // (more than 30, less than the limit), the other after 43 (past the profile's limit).
    let inside = rig_with(Reply::Slow(Duration::from_secs(32), verdict("needs_review", "medium")), 32768, 40);
    let past = rig_with(Reply::Slow(Duration::from_secs(43), verdict("needs_review", "medium")), 32768, 40);
    let section = |rig: &Rig| format!("{}call_seconds = 45\n", rig.review_section(20));
    let a = alerts(&inside, &section(&inside), "slow-inside");
    let b = alerts(&past, &section(&past), "slow-past");
    append(&a.source, &alert_lines(&[9], 0));
    append(&b.source, &alert_lines(&[9], 0));
    let mut kept = open(&a, Some(&inside.config), 0);
    let mut ended = open(&b, Some(&past.config), 0);
    kept.poll(at(0)).unwrap();
    ended.poll(at(0)).unwrap();
    inside.quiet(1);
    past.quiet(1);
    let began = Instant::now();
    kept.upkeep(at(1)).unwrap();
    ended.upkeep(at(1)).unwrap();
    assert_eq!(kept.health(at(1)).unwrap()["review"]["call_running"], true);
    // While it runs, the call holds its place for the site's limit plus the spacing.
    let next_at: f64 = queue(&a.state).query_row("SELECT max(next_at) FROM live_review_calls", [], |r| r.get(0)).unwrap();
    assert_eq!(next_at, (T0 + 1 + 45 + 30) as f64);
    // While the call runs the manager goes on, its health stays fresh, and the stall checker
    // sees nothing stuck, however long the call takes inside its limit.
    for t in [2, 31, 45, 120] {
        kept.upkeep(at(t)).unwrap();
        let health = kept.health(at(t)).unwrap();
        assert_eq!(health["review"]["call_running"], true, "{t}");
        assert_eq!(health["review"]["call_seconds"], 45);
        assert_eq!(checker_messages(&health), 0, "at {t}: {}", health["review"]);
    }
    // The answer comes after 32 seconds and is kept, though the manager's clock is past the
    // 150 seconds a 30-second profile's lease would have held the case: the lease follows the
    // profile's own limit (40 + 120 seconds).
    kept.finish_review(at(155)).unwrap();
    assert!(began.elapsed() >= Duration::from_secs(32));
    let review = kept.health(at(155)).unwrap()["review"].clone();
    assert_eq!(review["today"]["by_outcome"]["verdict"], 1, "{review}");
    assert!(review["last_error"].is_null(), "the lease still held the case: {review}");
    assert_eq!(asked(&a.state), [(9, "verdict".to_owned(), Some("needs_review".to_owned()))]);
    assert_eq!(kept.manager().hot_usage().unwrap().0.get("processing").copied().unwrap_or(0), 0);
    // The other ends at the profile's own limit, as a timeout, as before.
    ended.finish_review(at(155)).unwrap();
    let elapsed = began.elapsed();
    assert!(elapsed >= Duration::from_secs(40) && elapsed < Duration::from_secs(43), "{elapsed:?}");
    let review = ended.health(at(155)).unwrap()["review"].clone();
    assert_eq!(review["today"]["by_outcome"]["timeout"], 1, "{review}");
    assert_eq!(asked(&b.state), [(9, "timeout".to_owned(), None)]);
}

// ------------------------------------------------------------------- would-be cases (agents)

const FIXTURE: &str = include_str!("../../spud-agent/tests/fixtures/detect_events.jsonl");
const DEVICE: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
/// After the agent records' own times.
const AGENT_NOW: i64 = 1_700_001_000;

fn agent_at(n: i64) -> Timestamp {
    Timestamp::from_secs(AGENT_NOW + n).unwrap()
}

/// Two accepted logins on the same machine: the first is a first appearance, the second not.
fn two_logins() -> Vec<Value> {
    let first = spud_proto::strict::parse(FIXTURE.lines().next().unwrap().as_bytes(), &Limits::EVENT).unwrap();
    let mut second = serde_json::to_value(&first).unwrap();
    second["event_id"] = "evt-2222222222222222222222222222222222222222222222222222222222222222".into();
    second["observed_ms"] = 1_700_000_001_000_i64.into();
    second["data"]["cursor"] = "s=fixture;i=99;b=1;m=1;t=1;x=1".into();
    second["data"]["realtime_us"] = 1_700_000_001_000_001_i64.into();
    let second = spud_proto::strict::parse(second.to_string().as_bytes(), &Limits::EVENT).unwrap();
    vec![first, second]
}

fn export_line(seq: i64, event: &Value) -> Vec<u8> {
    let source = event.get("source").and_then(Value::as_str).unwrap();
    let observed_ms = event.get("observed_ms").and_then(Value::as_i64).unwrap();
    let record = spud_wire::msg::EventRecord {
        source: source.into(),
        boot_id: None,
        cursor: event.get("event_id").and_then(Value::as_str).map(str::to_owned),
        observed_ms,
        received_ms: observed_ms,
        truncated: false,
        gap: false,
        body: event.clone(),
    }
    .canonical_bytes(16_384)
    .unwrap();
    gateway_listen::export_line(DEVICE, 1, seq, source, &record).unwrap()
}

/// Run the two logins through the agents input with `cases`, a budget of 20 and a model that
/// answers `reply`. Returns the state, the rig and the open manager.
fn agents(reply: serde_json::Value, cases: &str, name: &str) -> (Rig, PathBuf, Live<'static>) {
    agents_with(reply, cases, name, &[])
}

/// As [`agents`], with lines of these levels in the alert file too.
fn agents_with(reply: serde_json::Value, cases: &str, name: &str, alert_levels: &[i64]) -> (Rig, PathBuf, Live<'static>) {
    agents_rig(rig(Reply::Verdict(reply)), cases, name, alert_levels)
}

/// As [`agents_with`], with this rig.
fn agents_rig(rig: Rig, cases: &str, name: &str, alert_levels: &[i64]) -> (Rig, PathBuf, Live<'static>) {
    let base = private_dir(&rig.dir.path().join(name));
    let state = private_dir(&base.join("shadow-manager-test"));
    fs::write(base.join("alerts"), "").unwrap();
    append(&base.join("alerts"), &alert_lines(alert_levels, 0));
    let export = base.join("gateway-export");
    fs::create_dir(&export).unwrap();
    fs::set_permissions(&export, fs::Permissions::from_mode(0o750)).unwrap();
    let export = export.join("export.jsonl");
    let ack = base.join("manager-ack");
    fs::create_dir(&ack).unwrap();
    fs::set_permissions(&ack, fs::Permissions::from_mode(0o750)).unwrap();
    let ack = ack.join("consumer-ack.json");
    let mut file = fs::OpenOptions::new().create(true).append(true).open(&export).unwrap();
    fs::set_permissions(&export, fs::Permissions::from_mode(0o640)).unwrap();
    for (n, event) in two_logins().iter().enumerate() {
        file.write_all(&export_line(i64::try_from(n).unwrap() + 1, event)).unwrap();
        file.write_all(b"\n").unwrap();
    }
    file.sync_all().unwrap();
    let site = SiteConfig::from_toml_str(&format!(
        "{}\n[feeds.agents]\npath={export:?}\nack={ack:?}\ncases={cases:?}\nfold=false\n[feeds.agents.devices.\"{DEVICE}\"]\nagent_id=\"002\"\nname=\"host1\"\n{}",
        spudd::site::testing::EXAMPLE_TOML,
        rig.review_section(20),
    ))
    .unwrap();
    let site: &'static SiteConfig = Box::leak(Box::new(site));
    let options = LiveOptions {
        source: base.join("alerts"),
        state: state.clone(),
        start: Start::Beginning,
        review: Some(rig.config.clone()),
        publication: Default::default(),
        hot_seconds: 21600,
        headroom_events: 256,
        seal_batch_records: 3,
        pressure: None,
    };
    let mut live = Live::open(options, site, site.collector_id(), agent_at(0)).unwrap();
    // Both are judged once their hold of the reorder window has run out.
    for n in 0..=25 {
        live.poll(agent_at(n)).unwrap();
    }
    let quiet = |t: i64| {
        let _ = fs::remove_file(&rig.permit);
        fs::write(&rig.permit, format!(r#"{{"schema":"{PERMIT}","state":"quiet","quiet_since":{}}}"#, t - 600)).unwrap();
        let file = fs::OpenOptions::new().write(true).open(&rig.permit).unwrap();
        file.set_modified(UNIX_EPOCH + Duration::from_secs(u64::try_from(t).unwrap())).unwrap();
    };
    for t in [26, 60, 100] {
        quiet(AGENT_NOW + t);
        live.upkeep(agent_at(t)).unwrap();
        live.finish_review(agent_at(t)).unwrap();
    }
    (rig, state, live)
}

fn would_close(live: &Live<'_>, t: i64) -> serde_json::Value {
    live.health(agent_at(t)).unwrap()["closing"]["classes"]["model_expected"]["would_close_today"].clone()
}

#[test]
fn a_would_be_case_a_model_is_sure_about_ends_as_one_would_close_row() {
    let (rig, state, live) = agents(verdict("expected_activity", "high"), "shadow", "sure");
    assert_eq!(rig.service.calls(), 2, "both would-be cases asked about, once each");
    // The first login is a first appearance (kept open); the second closes by the model class.
    assert_eq!(would_close(&live, 100), 1);
    let rows = asked(&state);
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.0 == 3 && r.1 == "verdict" && r.2.as_deref() == Some("expected_activity")));
    let health = live.health(agent_at(100)).unwrap();
    assert_eq!(health["closing"]["deferred"]["waiting"], 0, "reviewed cases are no longer unreviewed");
    // The decision export carries the verdict, nothing more.
    drop(live);
    let mut out = Vec::new();
    spudd::agent_decide::export_decisions(&state, 0, 253_402_300_799, &mut out).unwrap();
    let lines: Vec<_> = out
        .split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| spudd::agent_decide::parse_decision_line(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    for line in &lines {
        assert_eq!(line.schema, spudd::agent_decide::DECISION_SCHEMA_V5);
        let reviewed = line.reviewed.as_ref().unwrap();
        assert_eq!((reviewed.disposition.as_str(), reviewed.confidence.as_str(), reviewed.abstained), ("expected_activity", "high", false));
    }
    assert!(!String::from_utf8(out).unwrap().contains("Synthetic review"), "no text from the model");
    // The daily brief counts the reviews and the would-close of the model class.
    let day = AGENT_NOW.div_euclid(86_400);
    let mut out = Vec::new();
    spudd::daily_brief::run(
        &state,
        &SiteConfig::unconfigured(),
        Some(&spudd::brief_days::date(day)),
        spudd::daily_brief::Form::Json,
        None,
        (AGENT_NOW + 2 * 86_400) as f64,
        &mut out,
    )
    .unwrap();
    let brief: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let review = &brief["deciding_without_a_person"]["review"];
    assert_eq!(review["calls"], 2, "{review}");
    assert_eq!(review["verdicts_by_disposition"]["expected_activity"], 2);
    assert_eq!(review["by_outcome"]["verdict"], 2);
    assert_eq!(review["would_close_by_model"], 1);
    assert_eq!(review["would_be_decided_again"], 2);
    assert_eq!(review["reviewer_now"]["state"], "active");
    assert_eq!(review["reviewer_now"]["call_seconds"], 30);
    let text = spudd::daily_brief::render_text(&brief);
    assert!(!text.contains("Each model call"), "the default limit is not said: {text}");
    assert!(text.contains("- Model reviews: 2 asked (expected activity 2"), "{text}");
    assert!(text.contains("Would close by a model's verdict: 1."), "{text}");
}

#[test]
fn a_would_be_case_called_suspicious_closes_nothing() {
    let (rig, state, live) = agents(verdict("suspicious", "high"), "shadow", "suspicious");
    assert_eq!(rig.service.calls(), 2);
    assert_eq!(would_close(&live, 100), 0);
    assert!(asked(&state).iter().all(|r| r.2.as_deref() == Some("suspicious")));
}

#[test]
fn a_would_be_case_is_shown_to_the_model_exactly_as_its_real_case_would_be() {
    let (shadow_rig, _s, _l) = agents(verdict("needs_review", "medium"), "shadow", "as-shadow");
    let (on_rig, _o, live) = agents(verdict("needs_review", "medium"), "on", "as-on");
    assert_eq!((shadow_rig.service.calls(), on_rig.service.calls()), (2, 2));
    for n in 0..2 {
        assert_eq!(shadow_rig.service.asked(n), on_rig.service.asked(n), "call {n}");
    }
    // With cases on, the cases themselves ended with the verdict.
    assert_eq!(live.health(agent_at(100)).unwrap()["review"]["today"]["verdicts_by_disposition"]["needs_review"], 2);
}

#[test]
fn agent_cases_are_asked_about_before_cases_from_the_alert_file() {
    // A level-12 case from the alert file waits for the two level-3 would-be cases.
    let (rig, state, live) = agents_with(verdict("needs_review", "medium"), "shadow", "agents-first", &[12]);
    assert_eq!(rig.service.calls(), 3);
    assert_eq!(asked(&state).iter().map(|r| r.0).collect::<Vec<_>>(), [3, 3, 12]);
    assert_eq!(pending(&live), 0);
}

// ------------------------------------------------- cases whose evidence cannot be sent

const NAS: &str = include_str!("fixtures/feeds/truenas-audit-v1-ok.json");

/// An alert-file line whose evidence `message` is longer than the 2,000 characters the evidence
/// check allows (`invalid_event_fields`), as a folded burst with long member paths is on a real
/// deployment. Each text is within the reader's own bounds; the message is long because every
/// character outside ASCII is written as a six-character escape in it.
fn long_alert_line(level: i64, n: usize) -> String {
    serde_json::json!({"timestamp":T0+n as i64,"agent":{"id":"123","name":"example.test"},
        "manager":{"name":"\u{e9}".repeat(110)},
        "rule":{"id":format!("1007{n:02}"),"level":level,"description":format!("Synthetic {}", "\u{e9}".repeat(220))},"data":{}})
    .to_string()
}

/// The case whose rule id is `rule`, and its end.
fn case_of(live: &Live<'_>, rule: &str) -> (String, spud_proto::Map) {
    let cases = live.manager().cases(50).unwrap();
    for case in cases.get("cases").unwrap().as_array().unwrap() {
        let id = case.get("event_id").unwrap().as_str().unwrap();
        let stored = live.manager().case(id).unwrap();
        if stored.event.get("signature_id").and_then(Value::as_str) == Some(rule) {
            return (id.to_owned(), stored.result.and_then(|r| r.as_object().cloned()).unwrap_or_default());
        }
    }
    panic!("no case of rule {rule}");
}

fn reason(result: &spud_proto::Map) -> (&str, &str) {
    (result.get("status").and_then(Value::as_str).unwrap(), result.get("reason").and_then(Value::as_str).unwrap())
}

fn review_rows(state: &Path, table: &str) -> i64 {
    queue(state).query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0)).unwrap()
}

#[test]
fn a_case_whose_evidence_is_refused_is_not_asked_and_the_next_case_is() {
    let rig = rig(Reply::Verdict(verdict("needs_review", "medium")));
    let nas = rig.dir.path().join("nas");
    let feeds = format!("{}\n[feeds.truenas]\npath={nas:?}\nendpoints=['nas-a.example.test']\n", rig.review_section(5));
    let a = alerts(&rig, &feeds, "refused");
    // The over-long case is first in line (level 12); a good case (level 5) is next.
    append(&a.source, &[long_alert_line(12, 0)]);
    append(&a.source, &alert_lines(&[5], 1));
    let mut live = open(&a, Some(&rig.config), 0);
    live.poll(at(0)).unwrap();
    rig.quiet(1);
    step(&mut live, 1);
    // One call, for the good case, in the same pass.
    assert_eq!(rig.service.calls(), 1);
    assert_eq!(asked(&a.state), [(5, "verdict".to_owned(), Some("needs_review".to_owned()))]);
    let (_, long) = case_of(&live, "100700");
    assert_eq!(reason(&long), ("incomplete", "evidence_refused:invalid_event_fields"));
    assert_eq!(long.get("execution").and_then(Value::as_str), Some("none"));
    assert_eq!(long.get("source_alert_retained").and_then(Value::as_bool), Some(true));
    assert_eq!(reason(&case_of(&live, "100601").1).0, "investigated");
    // A storage audit case: refused by the projector, and no call.
    fs::write(&nas, format!("{}\n", NAS.trim_end())).unwrap();
    live.poll(at(40)).unwrap();
    rig.quiet(41);
    step(&mut live, 41);
    assert_eq!(rig.service.calls(), 1);
    let (_, audit) = case_of(&live, "SYSTEM:ESCALATION");
    assert_eq!(reason(&audit), ("incomplete", "evidence_refused:appliance_projector_not_qualified"));
    // Neither took a place in the budget, left a review row, or counts as a failure.
    assert_eq!(review_rows(&a.state, "manager_reviews"), 1);
    let review = live.health(at(41)).unwrap()["review"].clone();
    assert_eq!(review["calls_last_hour"], 1, "{review}");
    assert_eq!(review["calls_today"], 1);
    assert_eq!(review["failures_in_a_row"], 0);
    assert_eq!(review["today"]["by_outcome"]["invalid_answer"], 0);
    assert_eq!(review["today"]["not_asked"]["evidence_refused"]["invalid_event_fields"], 1);
    assert_eq!(review["today"]["not_asked"]["evidence_refused"]["appliance_projector_not_qualified"], 1);
    assert_eq!(review["today"]["not_asked"]["evidence_refused"]["other"], 0);
    assert_eq!(review["today"]["not_asked"]["evidence_over_budget"], 0);
    assert_eq!(review["counts"]["evidence_refused"], 2);
    assert_eq!(review["counts"]["reviewed"], 1);
    assert_eq!(pending(&live), 0);
    // The brief says so, and not as model failures.
    live.close(at(42)).unwrap();
    let day = T0.div_euclid(86_400);
    let mut out = Vec::new();
    spudd::daily_brief::run(
        &a.state,
        &SiteConfig::unconfigured(),
        Some(&spudd::brief_days::date(day)),
        spudd::daily_brief::Form::Json,
        None,
        (T0 + 2 * 86_400) as f64,
        &mut out,
    )
    .unwrap();
    let brief: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let review = &brief["deciding_without_a_person"]["review"];
    assert_eq!(review["calls"], 1, "{review}");
    assert_eq!(review["by_outcome"]["invalid_answer"], 0);
    assert_eq!(review["not_asked"]["evidence_refused"]["invalid_event_fields"], 1);
    let text = spudd::daily_brief::render_text(&brief);
    assert!(text.contains("- Model reviews: 1 asked"), "{text}");
    assert!(text.contains("0 invalid answers"), "{text}");
    assert!(text.contains("- Not asked, no call made: 2 with evidence that could not be built"), "{text}");
}

#[test]
fn a_request_over_the_models_budget_is_not_asked() {
    // A model with 1,024 tokens of context: no request fits.
    let rig = rig_sized(Reply::Verdict(verdict("needs_review", "medium")), 1024);
    let a = alerts(&rig, &rig.review_section(5), "over");
    append(&a.source, &alert_lines(&[9, 7], 0));
    let mut live = open(&a, Some(&rig.config), 0);
    live.poll(at(0)).unwrap();
    rig.quiet(1);
    step(&mut live, 1);
    assert_eq!(rig.service.calls(), 0);
    assert_eq!(pending(&live), 0, "both tried in the same pass");
    for rule in ["100600", "100601"] {
        assert_eq!(reason(&case_of(&live, rule).1), ("incomplete", "evidence_over_budget"));
    }
    assert_eq!(review_rows(&a.state, "manager_reviews"), 0);
    assert_eq!(review_rows(&a.state, "live_review_calls"), 0);
    let review = live.health(at(1)).unwrap()["review"].clone();
    assert_eq!(review["calls_last_hour"], 0, "{review}");
    assert_eq!(review["failures_in_a_row"], 0);
    assert_eq!(review["state"], "active");
    assert_eq!(review["today"]["not_asked"]["evidence_over_budget"], 2);
    assert_eq!(review["counts"]["evidence_over_budget"], 2);
    assert!(review["today"]["by_outcome"].as_object().unwrap().values().all(|v| v == 0));

    // Would-be cases from agent records: not asked, their rows gone, nothing decided again.
    let small = rig_sized(Reply::Verdict(verdict("expected_activity", "high")), 1024);
    let (small, state, live) = agents_rig(small, "shadow", "over-agents", &[]);
    assert_eq!(small.service.calls(), 0);
    let health = live.health(agent_at(100)).unwrap();
    assert_eq!(health["review"]["would_be_waiting"], 0);
    assert_eq!(health["review"]["today"]["not_asked"]["evidence_over_budget"], 2, "{health}");
    assert_eq!(health["review"]["failures_in_a_row"], 0);
    assert_eq!(review_rows(&state, "manager_reviews"), 0);
    assert_eq!(would_close(&live, 100), 0);
}

#[test]
fn a_restart_between_the_check_and_the_call_neither_loses_nor_repeats_a_case() {
    // A refused case whose claim was written but whose end was not (a stop in between): after
    // the claim's lease it is checked again and ends once, never asked.
    let rig = rig(Reply::Verdict(verdict("needs_review", "medium")));
    let a = alerts(&rig, &rig.review_section(5), "restart");
    append(&a.source, &[long_alert_line(12, 0)]);
    let mut live = open(&a, Some(&rig.config), 0);
    live.poll(at(0)).unwrap();
    live.close(at(0)).unwrap();
    {
        let db = spud_store::rusqlite::Connection::open(a.state.join("shadow-queue.sqlite")).unwrap();
        let n = db
            .execute("UPDATE events SET state='processing',attempts=attempts+1,lease_token='lost',lease_until=?1", [(T0 + 121) as f64])
            .unwrap();
        assert_eq!(n, 1);
    }
    let mut live = open(&a, Some(&rig.config), 1);
    rig.quiet(2);
    step(&mut live, 2);
    assert_eq!(pending(&live), 0);
    let (_, held) = case_of(&live, "100700");
    assert!(held.is_empty(), "still under the lost claim's lease");
    rig.quiet(130);
    step(&mut live, 130);
    let (_, ended) = case_of(&live, "100700");
    assert_eq!(reason(&ended), ("incomplete", "evidence_refused:invalid_event_fields"));
    assert_eq!(rig.service.calls(), 0);
    assert_eq!(review_rows(&a.state, "manager_reviews"), 0);
    live.close(at(131)).unwrap();

    // A good case: its check and its review row are one transaction. Stopped while the call
    // runs, it is never asked again and still ends.
    let slow = rig_sized(Reply::Hang, 32768);
    let b = alerts(&slow, &slow.review_section(5), "restart-call");
    append(&b.source, &alert_lines(&[9], 0));
    let mut live = open(&b, Some(&slow.config), 0);
    live.poll(at(0)).unwrap();
    slow.quiet(1);
    live.upkeep(at(1)).unwrap();
    drop(live);
    let mut live = open(&b, Some(&slow.config), 5);
    for t in [5, 400, 1300] {
        slow.quiet(t);
        step(&mut live, t);
    }
    assert_eq!(slow.service.calls(), 1, "asked once");
    assert_eq!(review_rows(&b.state, "manager_reviews"), 1);
    assert_eq!(pending(&live), 0);
    assert_eq!(reason(&case_of(&live, "100600").1).0, "incomplete");
}

// ------------------------------------------------- the setup in use, and when the state began

/// The health record's `review` with the members this build added taken out.
fn without_new_members(review: &serde_json::Value) -> serde_json::Value {
    let mut old = review.clone();
    let map = old.as_object_mut().unwrap();
    map.remove("profile_sha256");
    map.remove("state_since");
    if let Some(today) = map.get_mut("today").and_then(serde_json::Value::as_object_mut) {
        today.remove("rules_could_close");
    }
    old
}

#[test]
fn health_names_the_setup_in_use_and_when_its_state_began() {
    let rig = rig(Reply::Close);
    let a = alerts(&rig, &rig.review_section(20), "since");
    append(&a.source, &alert_lines(&[3, 12, 7, 10, 5, 11, 9, 8], 0));
    let mut live = open(&a, Some(&rig.config), 0);
    live.poll(at(0)).unwrap();
    let profile = spud_ai::profiles::Config::load(&rig.config.models).unwrap().profiles.remove(0);
    let review = live.health(at(0)).unwrap()["review"].clone();
    assert_eq!(review["profile_sha256"], profile.hash().unwrap());
    assert_eq!(review["state_since"], serde_json::Value::Null, "before the first upkeep it is not known");
    // Active from the first upkeep on.
    rig.quiet(1);
    step(&mut live, 1);
    let review = live.health(at(1)).unwrap()["review"].clone();
    assert_eq!(review["state"], "active");
    assert_eq!(review["state_since"].as_f64(), Some((T0 + 1) as f64));
    // The closing step is on in a live manager: the count is there, and nothing was answered.
    assert_eq!(review["today"]["rules_could_close"], 0);
    // Five failures in a row: standing back since the fifth.
    let mut t = 32;
    for _ in 0..4 {
        rig.quiet(t);
        step(&mut live, t);
        t += 31;
    }
    let review = live.health(at(t)).unwrap()["review"].clone();
    assert_eq!(review["state"], "standing_back", "{review}");
    let began = review["state_since"].as_f64().unwrap();
    assert_eq!(began, review["standing_back_until"].as_f64().unwrap() - spudd::live_review::STAND_BACK_SECONDS);
    assert!(began > (T0 + 1) as f64 && began <= (T0 + t) as f64);
    // When it ends, active again from that moment (no fresh permit: no call is made).
    let until = review["standing_back_until"].as_f64().unwrap();
    let after = i64::try_from(until as u64).unwrap() - T0 + 10;
    step(&mut live, after);
    let review = live.health(at(after)).unwrap()["review"].clone();
    assert_eq!(review["state"], "active");
    assert_eq!(review["state_since"].as_f64(), Some(until));
    // The same setup throughout.
    assert_eq!(review["profile_sha256"], profile.hash().unwrap());
}

#[test]
fn a_console_reading_the_health_record_sees_the_same_review_with_or_without_the_new_members() {
    let rig = rig(Reply::Verdict(verdict("needs_review", "medium")));
    let a = alerts(&rig, &rig.review_section(3), "older-console");
    append(&a.source, &alert_lines(&[3, 12, 7], 0));
    let mut live = open(&a, Some(&rig.config), 0);
    live.poll(at(0)).unwrap();
    for t in (1..=100).step_by(31) {
        rig.quiet(t);
        step(&mut live, t);
    }
    let health = live.health(at(100)).unwrap();
    let review = &health["review"];
    assert!(review["profile_sha256"].is_string() && review["state_since"].is_number(), "{review}");
    assert!(review["today"]["rules_could_close"].is_u64(), "{review}");
    // Every member an older build wrote is still there, under its old name, with its old value.
    let old = without_new_members(review);
    for (name, value) in old.as_object().unwrap() {
        if name == "today" {
            for (inner, value) in value.as_object().unwrap() {
                assert_eq!(&review["today"][inner.as_str()], value, "today.{inner}");
            }
        } else {
            assert_eq!(&review[name.as_str()], value, "{name}");
        }
    }
    // The console reads everything else the same from both; from the new record it also reads the
    // three new members (the manager writes `state_since` as seconds since 1970).
    let mut older = health.clone();
    older["review"] = old;
    use spud_console::live::ReviewReading;
    let read = ReviewReading::from_health(&health);
    let ReviewReading::Reported(new_read) = &read else { panic!("{read:?}") };
    assert!(new_read.profile_sha256.is_some() && new_read.state_since.is_some(), "{new_read:?}");
    assert!(new_read.rules_could_close_today.is_some(), "{new_read:?}");
    let set_aside = |r: ReviewReading| match r {
        ReviewReading::Reported(mut v) => {
            v.profile_sha256 = None;
            v.state_since = None;
            v.rules_could_close_today = None;
            v.rules_could_close_off = false;
            ReviewReading::Reported(v)
        }
        other => other,
    };
    assert_eq!(set_aside(ReviewReading::from_health(&health)), set_aside(ReviewReading::from_health(&older)));
}

#[test]
fn an_off_reviewer_says_since_when_and_names_no_setup() {
    // No budget: no reviewer, and none of the counts of an active one.
    let rig = rig(Reply::Close);
    let a = alerts(&rig, "", "no-budget");
    let mut live = open(&a, None, 0);
    step(&mut live, 1);
    let review = live.health(at(1)).unwrap()["review"].clone();
    assert_eq!(review["state"], "off");
    assert_eq!(review["profile_sha256"], serde_json::Value::Null);
    assert_eq!(review["state_since"].as_f64(), Some((T0 + 1) as f64));
    assert!(review.get("today").is_none());
}

/// `[review] mode = "advice"`: a profile with a receipt is refused at start (it belongs in
/// `"qualified"`), and nothing is asked; the same profile without a receipt is asked, its answer
/// recorded as advice, and the case ends exactly as with no model.
#[test]
fn advice_mode_refuses_a_qualified_profile_and_asks_one_without_a_receipt_with_no_power() {
    let rig = rig(Reply::Verdict(verdict("expected_activity", "high")));
    let review = format!("{}mode = \"advice\"\n", rig.review_section(20));
    let with = alerts(&rig, &review, "with-receipt");
    append(&with.source, &alert_lines(&[3], 1));
    let mut live = open(&with, Some(&rig.config), 0);
    live.poll(at(1)).unwrap();
    rig.quiet(2);
    step(&mut live, 2);
    let h = live.health(at(2)).unwrap()["review"].clone();
    assert_eq!((h["state"].as_str(), h["fault"].as_str()), (Some("fault"), Some("advice_profile_is_qualified")), "{h}");
    assert_eq!((h["mode"].as_str(), h["qualified"].as_bool()), (Some("advice"), Some(false)));
    assert_eq!(rig.service.calls(), 0, "nothing asked");
    live.close(at(3)).unwrap();
    // The receipt gone: the profile is asked as advice.
    spud_ai::profiles::Qualifications::default().save(rig.config.qualifications.as_deref().unwrap()).unwrap();
    let without = alerts(&rig, &review, "without-receipt");
    append(&without.source, &alert_lines(&[3], 1));
    let mut live = open(&without, Some(&rig.config), 10);
    live.poll(at(11)).unwrap();
    for offset in [12, 52, 92] {
        rig.quiet(offset);
        step(&mut live, offset);
    }
    let h = live.health(at(92)).unwrap()["review"].clone();
    assert_eq!((h["state"].as_str(), h["mode"].as_str(), h["qualified"].as_bool()), (Some("active"), Some("advice"), Some(false)), "{h}");
    assert_eq!(rig.service.calls(), 1, "asked once");
    let db = queue(&without.state);
    let (outcome, disposition, advice): (String, String, i64) = db
        .query_row("SELECT outcome,disposition,advice FROM manager_reviews", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap();
    assert_eq!((outcome.as_str(), disposition.as_str(), advice), ("verdict", "expected_activity", 1));
    // The case ended as without a model: no verdict in its result.
    let (state, result): (String, String) = db.query_row("SELECT state,result FROM events", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!(state, "incomplete");
    let result: serde_json::Value = serde_json::from_str(&result).unwrap();
    assert_eq!(result["reason"], "shadow_no_model", "{result}");
    assert!(result.get("verdict").is_none());
    live.close(at(93)).unwrap();
}

/// `[review] quiet_only = false` (advice only): line 2 on a model server of its own asks with no
/// permit file, and a named permit that says busy is not consulted; every other limit stays.
/// Absent (true): a budget without a permit file stays a fault and nothing is asked.
#[test]
fn advice_without_quiet_only_asks_with_no_permit_and_the_default_still_needs_one() {
    let rig = rig(Reply::Verdict(verdict("expected_activity", "high")));
    spud_ai::profiles::Qualifications::default().save(rig.config.qualifications.as_deref().unwrap()).unwrap();
    // Absent: exactly as before.
    let default = alerts(&rig, "\n[review]\nmax_per_hour = 20\nmode = \"advice\"\n", "default");
    append(&default.source, &alert_lines(&[3], 1));
    let mut live = open(&default, Some(&rig.config), 0);
    live.poll(at(1)).unwrap();
    step(&mut live, 2);
    let h = live.health(at(2)).unwrap()["review"].clone();
    assert_eq!((h["state"].as_str(), h["fault"].as_str()), (Some("fault"), Some("budget_without_permit_file")), "{h}");
    assert_eq!(h["quiet_only"].as_bool(), Some(true), "{h}");
    assert_eq!(rig.service.calls(), 0, "nothing asked");
    live.close(at(3)).unwrap();
    // `quiet_only = false`, no permit file, and a busy permit lying around: asked anyway.
    rig.permit("busy", None, T0 + 10, 0o644);
    let own = alerts(&rig, "\n[review]\nmax_per_hour = 20\nmode = \"advice\"\nquiet_only = false\n", "own-server");
    append(&own.source, &alert_lines(&[3], 1));
    let mut live = open(&own, Some(&rig.config), 10);
    live.poll(at(11)).unwrap();
    for offset in [12, 52, 92] {
        step(&mut live, offset);
    }
    let h = live.health(at(92)).unwrap()["review"].clone();
    assert_eq!((h["state"].as_str(), h["mode"].as_str(), h["quiet_only"].as_bool()), (Some("active"), Some("advice"), Some(false)), "{h}");
    assert_eq!(h["permit"]["state"].as_str(), Some("not_used"), "{h}");
    assert!(h["skips_since_start"].get("permit_missing").is_none(), "{h}");
    assert_eq!(rig.service.calls(), 1, "asked once");
    let db = queue(&own.state);
    let (outcome, advice): (String, i64) =
        db.query_row("SELECT outcome,advice FROM manager_reviews", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!((outcome.as_str(), advice), ("verdict", 1));
    live.close(at(93)).unwrap();
    // The same key with a permit file named, busy: still not consulted.
    let named = format!("{}mode = \"advice\"\nquiet_only = false\n", rig.review_section(20));
    let busy = alerts(&rig, &named, "named-busy");
    append(&busy.source, &alert_lines(&[3], 1));
    let mut live = open(&busy, Some(&rig.config), 100);
    live.poll(at(101)).unwrap();
    for offset in [102, 142, 182] {
        step(&mut live, offset);
    }
    assert_eq!(rig.service.calls(), 2, "asked again, the busy permit not consulted");
    live.close(at(183)).unwrap();
}

/// The model a server names for an answer is kept with that answer (`manager_reviews.served_model`)
/// and the newest is in health (`review.last_served_model`); a server that names none leaves both
/// empty, and a name that is not a short plain name is not kept (spud-ai since 7e4b666).
#[test]
fn the_model_a_server_names_is_kept_with_its_answer() {
    let rig = rig(Reply::Verdict(verdict("needs_review", "medium")));
    *rig.service.served.lock().unwrap() = Some("example-weights-q4.gguf".into());
    let a = alerts(&rig, &rig.review_section(20), "served");
    append(&a.source, &alert_lines(&[3, 3], 1));
    let mut live = open(&a, Some(&rig.config), 0);
    live.poll(at(1)).unwrap();
    rig.quiet(2);
    step(&mut live, 2);
    assert_eq!(rig.service.calls(), 1);
    let h = live.health(at(3)).unwrap()["review"].clone();
    assert_eq!(h["last_served_model"].as_str(), Some("example-weights-q4.gguf"), "{h}");
    // The second answer names nothing it may keep: the row stays empty, health keeps the newest name.
    *rig.service.served.lock().unwrap() = Some("name with spaces".into());
    rig.quiet(60);
    step(&mut live, 60);
    assert_eq!(rig.service.calls(), 2);
    let db = queue(&a.state);
    let mut statement = db.prepare("SELECT served_model FROM manager_reviews ORDER BY asked_at").unwrap();
    let served: Vec<Option<String>> = statement.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
    assert_eq!(served, vec![Some("example-weights-q4.gguf".to_owned()), None]);
    assert_eq!(live.health(at(61)).unwrap()["review"]["last_served_model"].as_str(), Some("example-weights-q4.gguf"));
    live.close(at(62)).unwrap();
}
