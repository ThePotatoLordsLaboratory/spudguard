//! The manager asking in verdict contract version 2 when the site says so (`[review]
//! verdict_version = 2`), against a fake model service on loopback (no other network), or an
//! injected one where the refusal of an old gate is needed.
//!
//! Version 1 stays byte for byte what it was. Version 2 is asked, answered and stored; its two
//! answers are shown in the decision export, health and the brief, and decide nothing. An old
//! service that refuses version 2 three times in a row makes the reviewer ask in version 1 for
//! the rest of the day. The version 2 evidence says what the site says about the machine.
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
    time::{Duration, UNIX_EPOCH},
};

const T0: i64 = 1_800_000_300;
const PERMIT: &str = "spudguard.model-permit.v1";

fn at(offset: i64) -> Timestamp {
    Timestamp::from_secs(T0 + offset).unwrap()
}

// ------------------------------------------------------------------------------ the service

/// What the fake model answers for a request (the user message, parsed).
type Answer = Arc<dyn Fn(&serde_json::Value) -> String + Send + Sync>;

#[derive(Clone)]
struct Service {
    endpoint: String,
    /// The review request of every call, exactly as sent inside the user message.
    raw: Arc<Mutex<Vec<String>>>,
}

impl Service {
    fn start(answer: Answer) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
        let service = Service { endpoint, raw: Arc::default() };
        let shared = service.clone();
        std::thread::spawn(move || {
            for socket in listener.incoming() {
                let Ok(mut socket) = socket else { continue };
                let _ = socket.set_read_timeout(Some(Duration::from_secs(5)));
                let mut data = Vec::new();
                let mut buffer = [0; 16384];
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
                let user = body["messages"].as_array().unwrap().iter().find(|m| m["role"] == "user").unwrap()["content"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                let request = review_request(&user);
                shared.raw.lock().unwrap().push(request.clone());
                let content = answer(&serde_json::from_str(&request).unwrap());
                let body = serde_json::to_vec(&serde_json::json!({"choices":[{"index":0,"finish_reason":"stop",
                    "message":{"role":"assistant","content":content}}]}))
                .unwrap();
                let _ = write!(socket, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = socket.write_all(&body);
            }
        });
        service
    }
    fn calls(&self) -> usize {
        self.raw.lock().unwrap().len()
    }
    fn asked(&self, n: usize) -> serde_json::Value {
        serde_json::from_str(&self.raw.lock().unwrap()[n]).unwrap()
    }
}

/// The review request inside a user message, as the text the manager built. The message is the
/// gate's: the request travels as a JSON string in `untrusted_review_request`, next to
/// `untrusted_seed_event`.
fn review_request(user: &str) -> String {
    let message: serde_json::Value = serde_json::from_str(user).unwrap();
    message["untrusted_review_request"].as_str().unwrap().to_owned()
}

/// A verdict of the version the request asks for: a version 2 answer carries `rule` and
/// `proposal`; a version 1 answer has neither.
fn verdict(asked: &serde_json::Value, disposition: &str, confidence: &str, rule: &str, proposal: &str) -> String {
    let mut v = serde_json::json!({"type":"verdict","disposition":disposition,"confidence":confidence,"abstain":false,
        "primary_evidence":["E1"],"context_evidence":[],"uncertainty":[],"summary":"Synthetic review.","execution":"none"});
    if asked["schema"] == "spudguard.offline-review.v2" {
        v["contract_version"] = 2.into();
        v["rule_assessment"] = rule.into();
        v["proposed_action"] = proposal.into();
    }
    v.to_string()
}

fn answering(disposition: &'static str, confidence: &'static str, rule: &'static str, proposal: &'static str) -> Answer {
    Arc::new(move |asked: &serde_json::Value| verdict(asked, disposition, confidence, rule, proposal))
}

/// Always a version 1 answer, whatever the request (a service that knows only version 1).
fn version_1_only() -> Answer {
    Arc::new(|_: &serde_json::Value| verdict(&serde_json::json!({}), "needs_review", "medium", "", ""))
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
/// that name it (as the existing review tests make it).
fn rig(answer: Answer) -> Rig {
    use spud_ai::profiles::{Config, Fixture, Mode, Qualifications, evaluate_with};
    let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let service = Service::start(answer);
    let text = format!(
        "[fallback]\ninvestigate = [\"loopback-model\"]\n[[profiles]]\nid = \"loopback-model\"\nroles = [\"investigate\"]\n\
         transport = \"http\"\nendpoint = \"{}\"\ncontext_tokens = 32768\noutput_tokens = 640\ntokenizer = \"conservative\"\n\
         prompt_format = \"chat\"\nconstrained_json = true\nconcurrency = 1\ntimeout_seconds = 2\nconnect_timeout_seconds = 1\n",
        service.endpoint
    );
    let mut config = Config::parse(&text).unwrap();
    let fixtures = [Fixture {
        messages: vec![spud_ai::budget::Message::user("Synthetic qualification")],
        scope: spud_ai::verdict::VerdictScope { seed_id: "E1".into(), observed: ["E1".into()].into(), aliases: None, ..Default::default() },
        expected: "needs_review".into(),
    }];
    let mut receipts = Qualifications::default();
    let reply = br#"{"type":"verdict","disposition":"needs_review","confidence":"medium","abstain":false,"primary_evidence":["E1"],"context_evidence":[],"uncertainty":[],"summary":"x","execution":"none"}"#;
    let set = evaluate_with(&config.profiles[0], &fixtures, |_| Ok(spud_proto::strict::parse(reply, &Default::default()).unwrap()), &mut receipts)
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
    fn quiet_at(&self, t: i64) {
        let _ = fs::remove_file(&self.permit);
        fs::write(&self.permit, format!(r#"{{"schema":"{PERMIT}","state":"quiet","quiet_since":{}}}"#, t - 600)).unwrap();
        fs::set_permissions(&self.permit, fs::Permissions::from_mode(0o644)).unwrap();
        let file = fs::OpenOptions::new().write(true).open(&self.permit).unwrap();
        file.set_modified(UNIX_EPOCH + Duration::from_secs(u64::try_from(t).unwrap())).unwrap();
    }
    fn quiet(&self, offset: i64) {
        self.quiet_at(T0 + offset);
    }
    fn review_section(&self, extra: &str) -> String {
        format!("\n[review]\nmax_per_hour = 20\npermit_file = {:?}\n{extra}", self.permit)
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

/// (version, outcome, rule assessment, proposal) of a case asked about.
type AskedRow = (Option<i64>, String, Option<String>, Option<String>);

/// Every case asked about, in the order asked.
fn asked(state: &Path) -> Vec<AskedRow> {
    let db = queue(state);
    let mut statement = db
        .prepare("SELECT version,outcome,rule_assessment,proposed_action FROM manager_reviews ORDER BY asked_at,rowid")
        .unwrap();
    statement.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap().map(Result::unwrap).collect()
}

fn brief(state: &Path, site: &SiteConfig, day: i64, form: spudd::daily_brief::Form) -> String {
    let mut out = Vec::new();
    spudd::daily_brief::run(state, site, Some(&spudd::brief_days::date(day)), form, None, ((day + 2) * 86_400) as f64, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

// ------------------------------------------------------------------- would-be cases (agents)

const FIXTURE: &str = include_str!("../../spud-agent/tests/fixtures/detect_events.jsonl");
const DEVICE: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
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

/// The two logins through the agents input (`cases = "shadow"`), with this `[review]` extra,
/// this device extra (for example `protected = false`) and these `[actions]` lines, asked about
/// by a model that answers `answer`. Returns the rig, the state and the open manager.
fn agents(answer: Answer, review: &str, device: &str, actions: &str, name: &str) -> (Rig, PathBuf, Live<'static>, SiteConfig) {
    let rig = rig(answer);
    let base = private_dir(&rig.dir.path().join(name));
    let state = private_dir(&base.join("shadow-manager-test"));
    fs::write(base.join("alerts"), "").unwrap();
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
        "{}\n[feeds.agents]\npath={export:?}\nack={ack:?}\ncases=\"shadow\"\nfold=false\n[feeds.agents.devices.\"{DEVICE}\"]\nagent_id=\"002\"\nname=\"host1\"\n{device}\n{actions}\n{}",
        spudd::site::testing::EXAMPLE_TOML,
        rig.review_section(review),
    ))
    .unwrap();
    let leaked: &'static SiteConfig = Box::leak(Box::new(site.clone()));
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
    let mut live = Live::open(options, leaked, leaked.collector_id(), agent_at(0)).unwrap();
    for n in 0..=25 {
        live.poll(agent_at(n)).unwrap();
    }
    for t in [26, 60, 100] {
        rig.quiet_at(AGENT_NOW + t);
        live.upkeep(agent_at(t)).unwrap();
        live.finish_review(agent_at(t)).unwrap();
    }
    (rig, state, live, site)
}

fn export(state: &Path) -> Vec<spudd::agent_decide::DecisionLine> {
    let mut out = Vec::new();
    spudd::agent_decide::export_decisions(state, 0, 253_402_300_799, &mut out).unwrap();
    assert!(!String::from_utf8(out.clone()).unwrap().contains("Synthetic review"), "no text from the model");
    out.split(|b| *b == b'\n').filter(|l| !l.is_empty()).map(|l| spudd::agent_decide::parse_decision_line(l).unwrap()).collect()
}

fn shadow_actions(state: &Path) -> String {
    let mut out = Vec::new();
    spudd::actions::export_shadow_actions(state, 0, 253_402_300_799, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

// -------------------------------------------------------------------------------- the tests

#[test]
fn a_version_1_request_is_byte_for_byte_what_it_was() {
    let mut sent = Vec::new();
    for (name, extra) in [("absent", ""), ("one", "verdict_version = 1\n")] {
        let rig = rig(answering("needs_review", "medium", "", ""));
        let a = alerts(&rig, &rig.review_section(extra), name);
        append(&a.source, &alert_lines(&[9], 0));
        let mut live = open(&a, Some(&rig.config), 0);
        live.poll(at(0)).unwrap();
        rig.quiet(1);
        step(&mut live, 1);
        assert_eq!(rig.service.calls(), 1);
        let raw = rig.service.raw.lock().unwrap()[0].clone();
        // The request is the library's version 1 request for the case's projected evidence: the
        // library pins those bytes to the build before version 2 existed.
        let cases = live.manager().cases(10).unwrap();
        let id = cases.get("cases").unwrap().as_array().unwrap()[0].get("event_id").unwrap().as_str().unwrap().to_owned();
        let event = live.manager().case(&id).unwrap().event.as_object().cloned().unwrap();
        let evidence = spud_ai::projector::evidence_for(&event, a.site.enrollment()).unwrap();
        let scope = spud_ai::verdict::VerdictScope {
            seed_id: id.clone(),
            observed: [id.clone()].into(),
            context_only: Default::default(),
            aliases: Some(spud_ai::verdict::AliasMap::assign([id.as_str()]).unwrap()),
        };
        let expected = spud_proto::canonical::to_string(&spud_ai::verdict_v2::review_request(
            spud_proto::types::ContractVersion::V1,
            evidence.data(),
            &scope,
        ));
        assert_eq!(raw, expected, "{name}");
        let request: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(request["evidence"]["assets"][0]["protected"], true);
        assert_eq!(request["evidence"]["assets"][0]["containment_eligible"], false);
        assert_eq!(asked(&a.state), [(Some(1), "verdict".to_owned(), None, None)]);
        let review = live.health(at(1)).unwrap()["review"].clone();
        assert_eq!(review["verdict_version"], serde_json::json!({"asked": 1, "now": 1, "fallback_today": false, "unsupported_in_a_row": 0}));
        // The stored verdict has exactly version 1's members.
        let result = live.manager().case(&id).unwrap().result.unwrap();
        let verdict = result.get("verdict").unwrap().as_object().unwrap();
        assert!(verdict.get("rule_assessment").is_none() && verdict.get("contract_version").is_none());
        sent.push(raw.replace(&id, "CASE"));
    }
    assert_eq!(sent[0], sent[1], "absent and 1 send the same request");
}

#[test]
fn a_version_2_request_is_the_request_built_and_checked_before_the_call() {
    // The evidence is built and checked before the call's place is written, and that same
    // request is sent: the bytes are the library's version 2 request for the case's evidence,
    // and the digest kept with the case is the digest of the bytes sent.
    let rig = rig(answering("needs_review", "medium", "consistent", "none"));
    let a = alerts(&rig, &rig.review_section("verdict_version = 2\n"), "v2-bytes");
    append(&a.source, &alert_lines(&[9], 0));
    let mut live = open(&a, Some(&rig.config), 0);
    live.poll(at(0)).unwrap();
    rig.quiet(1);
    step(&mut live, 1);
    assert_eq!(rig.service.calls(), 1);
    let raw = rig.service.raw.lock().unwrap()[0].clone();
    let cases = live.manager().cases(10).unwrap();
    let id = cases.get("cases").unwrap().as_array().unwrap()[0].get("event_id").unwrap().as_str().unwrap().to_owned();
    let event = live.manager().case(&id).unwrap().event.as_object().cloned().unwrap();
    // A machine the site does not name: the projected evidence as it is (protected, not eligible).
    let evidence = spud_ai::projector::evidence_for(&event, a.site.enrollment()).unwrap();
    let scope = spud_ai::verdict::VerdictScope {
        seed_id: id.clone(),
        observed: [id.clone()].into(),
        context_only: Default::default(),
        aliases: Some(spud_ai::verdict::AliasMap::assign([id.as_str()]).unwrap()),
    };
    let expected = spud_proto::canonical::to_string(&spud_ai::verdict_v2::review_request(
        spud_proto::types::ContractVersion::V2,
        evidence.data(),
        &scope,
    ));
    assert_eq!(raw, expected);
    let result = live.manager().case(&id).unwrap().result.unwrap();
    assert_eq!(result.get("status").and_then(Value::as_str), Some("investigated"));
    assert_eq!(
        result.get("request_sha256").and_then(Value::as_str),
        Some(spud_proto::digest::sha256_hex(raw.as_bytes()).as_str()),
    );
    assert_eq!(result.get("evidence_sha256").and_then(Value::as_str), Some(evidence.fingerprint()));
}

#[test]
fn version_2_is_asked_answered_stored_and_shown_and_decides_nothing() {
    let (rig, state, live, site) =
        agents(answering("suspicious", "high", "inconsistent", "block_address"), "verdict_version = 2\n", "", "", "v2");
    assert_eq!(rig.service.calls(), 2);
    for n in 0..2 {
        assert_eq!(rig.service.asked(n)["schema"], "spudguard.offline-review.v2");
    }
    let rows = asked(&state);
    assert_eq!(rows.len(), 2);
    for row in &rows {
        assert_eq!(row, &(Some(2), "verdict".to_owned(), Some("inconsistent".to_owned()), Some("block_address".to_owned())));
    }
    let health = live.health(agent_at(100)).unwrap();
    let review = &health["review"];
    assert_eq!(review["verdict_version"]["now"], 2);
    let today = &review["today"];
    assert_eq!(today["asked_in_version"], serde_json::json!({"1": 0, "2": 2}));
    assert_eq!(today["rule_assessments"], serde_json::json!({"consistent": 0, "inconsistent": 2, "not_assessed": 0}));
    assert_eq!(today["proposed_actions"]["block_address"], 2);
    assert_eq!(today["proposed_actions"]["none"], 0);
    // Suspicious closes nothing, and the proposal acts on nothing: every class in shadow.
    assert_eq!(health["closing"]["classes"]["model_expected"]["would_close_today"], 0);
    drop(live);
    // The decision export carries the two answers as codes (version 6 lines).
    let lines = export(&state);
    assert_eq!(lines.len(), 2);
    for line in &lines {
        assert_eq!(line.schema, spudd::agent_decide::DECISION_SCHEMA_V6);
        let reviewed = line.reviewed.as_ref().unwrap();
        assert_eq!((reviewed.rule_assessment.as_deref(), reviewed.proposed_action.as_deref()), (Some("inconsistent"), Some("block_address")));
    }
    // The brief counts them, in numbers and plain words.
    let day = AGENT_NOW.div_euclid(86_400);
    let json: serde_json::Value = serde_json::from_str(&brief(&state, &site, day, spudd::daily_brief::Form::Json)).unwrap();
    let r = &json["deciding_without_a_person"]["review"];
    assert_eq!(r["rule_assessments"]["inconsistent"], 2, "{r}");
    assert_eq!(r["proposed_actions"]["block_address"], 2);
    let text = spudd::daily_brief::render_text(&json);
    assert!(
        text.contains("- Asked in verdict version 2: 2. The model called the rule inconsistent in 2 of 2 answers (not sure: 0). Proposed: block address 2. Recorded only; none of it decides anything."),
        "{text}"
    );
}

#[test]
fn a_service_that_answers_version_1_to_a_version_2_request_gives_an_invalid_answer() {
    let rig = rig(version_1_only());
    let a = alerts(&rig, &rig.review_section("verdict_version = 2\n"), "old-http");
    append(&a.source, &alert_lines(&[9, 8], 0));
    let mut live = open(&a, Some(&rig.config), 0);
    live.poll(at(0)).unwrap();
    for t in [1, 40] {
        rig.quiet(t);
        step(&mut live, t);
    }
    assert_eq!(rig.service.calls(), 2);
    assert!(asked(&a.state).iter().all(|r| r.0 == Some(2) && r.1 == "invalid_answer" && r.2.is_none()));
    // Only a refusal as unknown counts towards falling back.
    let review = live.health(at(40)).unwrap()["review"].clone();
    assert_eq!(review["verdict_version"]["now"], 2, "{review}");
    assert_eq!(review["today"]["by_outcome"]["invalid_answer"], 2);
    assert_eq!(review["today"]["by_outcome"]["contract_unsupported"], 0);
}

/// A model service as an old gate is: it refuses a version 2 request as unknown before any model
/// is asked, and answers version 1.
struct OldGate {
    seen: Arc<Mutex<Vec<u8>>>,
}

impl spud_ai::inference::transport::InferenceTransport for OldGate {
    fn exchange(&mut self, request: &[u8]) -> spud_ai::error::AiResult<Vec<u8>> {
        let version = spud_ai::verdict_v2::request_version(request);
        self.seen.lock().unwrap().push(version.number());
        if version == spud_proto::types::ContractVersion::V2 {
            return Err(spud_ai::error::AiError::rejected("inference_contract_unsupported"));
        }
        Ok(br#"{"type":"verdict","disposition":"needs_review","confidence":"medium","abstain":false,"primary_evidence":["E1"],"context_evidence":[],"uncertainty":[],"summary":"x","execution":"none"}"#.to_vec())
    }
}

#[test]
fn three_refusals_in_a_row_make_it_ask_in_version_1_for_the_rest_of_the_day() {
    let rig = rig(version_1_only());
    let a = alerts(&rig, &rig.review_section("verdict_version = 2\n"), "old-gate");
    append(&a.source, &alert_lines(&[9, 8, 7, 6, 5], 0));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let permit = spudd::model_permit::PermitSettings { path: rig.permit.clone(), max_age_seconds: 180, quiet_seconds: 180 };
    let mut live = open(&a, None, 0)
        .with_review_transport(
            Box::new(OldGate { seen: seen.clone() }),
            Budget { spacing_seconds: 30, max_per_hour: 20, max_wait_seconds: 900 },
            permit.clone(),
        )
        .unwrap();
    live.poll(at(0)).unwrap();
    for t in [1, 40, 80, 120, 160] {
        rig.quiet(t);
        step(&mut live, t);
    }
    assert_eq!(*seen.lock().unwrap(), [2, 2, 2, 1, 1], "three refusals, then version 1");
    let rows = asked(&a.state);
    assert_eq!(rows.len(), 5, "each case asked once, never again in the other version");
    assert_eq!(rows.iter().map(|r| (r.0, r.1.as_str())).collect::<Vec<_>>(), [
        (Some(2), "contract_unsupported"),
        (Some(2), "contract_unsupported"),
        (Some(2), "contract_unsupported"),
        (Some(1), "verdict"),
        (Some(1), "verdict"),
    ]);
    let review = live.health(at(160)).unwrap()["review"].clone();
    assert_eq!(review["verdict_version"], serde_json::json!({"asked": 2, "now": 1, "fallback_today": true, "unsupported_in_a_row": 0}));
    assert_eq!(review["today"]["by_outcome"]["contract_unsupported"], 3);
    assert_eq!(review["today"]["version_2_fallbacks"], 1);
    assert_eq!(review["calls_last_hour"], 5, "each refusal used its place in the budget");
    live.close(at(161)).unwrap();
    // The brief says so.
    let day = (T0 + 160).div_euclid(86_400);
    let text = brief(&a.state, &a.site, day, spudd::daily_brief::Form::Text);
    assert!(text.contains("- The model service refused verdict version 2 as unknown 3 times."), "{text}");
    assert!(text.contains("- After three such refusals in a row the reviewer asked in version 1 for the rest of that day."), "{text}");
    // After a restart the same day: still version 1. The next day: version 2 again.
    let mut live = open(&a, None, 200)
        .with_review_transport(
            Box::new(OldGate { seen: seen.clone() }),
            Budget { spacing_seconds: 30, max_per_hour: 20, max_wait_seconds: 900 },
            permit.clone(),
        )
        .unwrap();
    append(&a.source, &alert_lines(&[9], 10));
    live.poll(at(200)).unwrap();
    rig.quiet(200);
    step(&mut live, 200);
    assert_eq!(seen.lock().unwrap().last(), Some(&1));
    let next_day = (day + 1) * 86_400 - T0 + 60;
    append(&a.source, &alert_lines(&[9], 11));
    live.poll(at(next_day)).unwrap();
    rig.quiet(next_day);
    step(&mut live, next_day);
    assert_eq!(seen.lock().unwrap().last(), Some(&2), "a new day asks in version 2 again");
}

#[test]
fn neither_answer_changes_any_decision() {
    // The same cases, the same disposition and confidence: once in version 1, once in version 2
    // with answers that would change a decision if they were used.
    for (disposition, rule, proposal) in [("expected_activity", "inconsistent", "none"), ("suspicious", "consistent", "restrict_guest")] {
        let (_r1, s1, l1, _) = agents(answering(disposition, "high", rule, proposal), "", "", "", "as-v1");
        let (_r2, s2, l2, _) = agents(answering(disposition, "high", rule, proposal), "verdict_version = 2\n", "", "", "as-v2");
        assert_eq!(asked(&s1).iter().map(|r| r.0).collect::<Vec<_>>(), [Some(1), Some(1)]);
        assert_eq!(asked(&s2).iter().map(|r| r.0).collect::<Vec<_>>(), [Some(2), Some(2)]);
        let (h1, h2) = (l1.health(agent_at(100)).unwrap(), l2.health(agent_at(100)).unwrap());
        assert_eq!(h1["closing"], h2["closing"], "{disposition}: the closing step decided the same");
        assert_eq!(h1["actions"], h2["actions"], "{disposition}: the action step decided the same");
        if disposition == "expected_activity" {
            // A sure "expected activity" still closes the second login by the model class, although
            // the model called the rule inconsistent: that answer is recorded only.
            assert_eq!(h2["closing"]["classes"]["model_expected"]["would_close_today"], 1);
        }
        drop((l1, l2));
        let strip = |lines: Vec<spudd::agent_decide::DecisionLine>| {
            lines.into_iter().map(|l| spudd::agent_decide::DecisionLine { schema: String::new(), reviewed: None, ..l }).collect::<Vec<_>>()
        };
        assert_eq!(strip(export(&s1)), strip(export(&s2)));
        assert_eq!(shadow_actions(&s1), shadow_actions(&s2));
    }
}

#[test]
fn version_2_says_what_the_site_says_about_the_machine() {
    let eligible = "[actions]\n[actions.eligible]\nrestrict_guest=[\"002\"]\n";
    let assets = |rig: &Rig, n: usize| rig.service.asked(n)["evidence"]["assets"][0].clone();
    // Named, not protected, eligible for restricting: said so, in version 2 only.
    let (named, _s, _l, _) = agents(answering("needs_review", "medium", "consistent", "none"), "verdict_version = 2\n", "protected = false", eligible, "named");
    for n in 0..2 {
        let a = assets(&named, n);
        assert_eq!((a["protected"].as_bool(), a["containment_eligible"].as_bool()), (Some(false), Some(true)), "{a}");
        assert!(a["name"].as_str().unwrap().starts_with("Unverified"), "nothing more is disclosed: {a}");
    }
    let (v1, _s, _l, _) = agents(answering("needs_review", "medium", "", ""), "", "protected = false", eligible, "named-v1");
    let a = v1.service.asked(0)["evidence"]["assets"][0].clone();
    assert_eq!((a["protected"].as_bool(), a["containment_eligible"].as_bool()), (Some(true), Some(false)), "version 1 unchanged");
    // The same evidence otherwise: only the two facts differ.
    let mut v2 = named.service.asked(0)["evidence"].clone();
    v2["assets"][0]["protected"] = true.into();
    v2["assets"][0]["containment_eligible"] = false.into();
    assert_eq!(v2, v1.service.asked(0)["evidence"]);
    // Protected: protected, never eligible.
    let (protected, _s, _l, _) = agents(answering("needs_review", "medium", "consistent", "none"), "verdict_version = 2\n", "protected = true", eligible, "protected");
    let a = assets(&protected, 0);
    assert_eq!((a["protected"].as_bool(), a["containment_eligible"].as_bool()), (Some(true), Some(false)));
    // Not protected, but no class may contain it: not eligible.
    let (listed_nowhere, _s, _l, _) = agents(answering("needs_review", "medium", "consistent", "none"), "verdict_version = 2\n", "protected = false", "", "not-eligible");
    let a = assets(&listed_nowhere, 0);
    assert_eq!((a["protected"].as_bool(), a["containment_eligible"].as_bool()), (Some(false), Some(false)));
    // A machine the site does not name (an alert-file case for agent 123): protected.
    let plain = rig(answering("needs_review", "medium", "consistent", "none"));
    let a = alerts(&plain, &plain.review_section("verdict_version = 2\n"), "unnamed");
    append(&a.source, &alert_lines(&[9], 0));
    let mut live = open(&a, Some(&plain.config), 0);
    live.poll(at(0)).unwrap();
    plain.quiet(1);
    step(&mut live, 1);
    let asset = plain.service.asked(0)["evidence"]["assets"][0].clone();
    assert_eq!((asset["protected"].as_bool(), asset["containment_eligible"].as_bool()), (Some(true), Some(false)));
}

#[test]
fn the_two_readings_are_refused_as_true_by_this_build() {
    for (text, code) in [
        ("use_rule_assessment = true", "review.use_rule_assessment: not_available_in_this_build"),
        ("use_proposals = true", "review.use_proposals: not_available_in_this_build"),
        ("verdict_version = 3", "review.verdict_version: out_of_range"),
    ] {
        let error = SiteConfig::from_toml_str(&format!("{}\n[review]\n{text}\n", spudd::site::testing::EXAMPLE_TOML)).unwrap_err();
        assert_eq!((error.code, error.detail.as_deref()), ("site_config_invalid", Some(code)));
    }
    for text in ["use_rule_assessment = false", "use_proposals = false", "verdict_version = 1", "verdict_version = 2"] {
        assert!(SiteConfig::from_toml_str(&format!("{}\n[review]\n{text}\n", spudd::site::testing::EXAMPLE_TOML)).is_ok(), "{text}");
    }
}

/// Holds once `[review] use_rule_assessment` may be set: a sure "expected activity" with the
/// rule called inconsistent no longer closes by the model class.
#[test]
#[ignore = "[review] use_rule_assessment is refused by this build; un-ignore when the setting is switched on (docs/VERDICT-CONTRACT-V2.md section 10)"]
fn with_use_rule_assessment_an_inconsistent_rule_closes_nothing() {
    let (_rig, _state, live, _) = agents(
        answering("expected_activity", "high", "inconsistent", "none"),
        "verdict_version = 2\nuse_rule_assessment = true\n",
        "",
        "",
        "use-rule",
    );
    assert_eq!(live.health(agent_at(100)).unwrap()["closing"]["classes"]["model_expected"]["would_close_today"], 0);
    // With the rule called consistent it closes as before.
    let (_rig, _state, live, _) = agents(
        answering("expected_activity", "high", "consistent", "none"),
        "verdict_version = 2\nuse_rule_assessment = true\n",
        "",
        "",
        "use-rule-consistent",
    );
    assert_eq!(live.health(agent_at(100)).unwrap()["closing"]["classes"]["model_expected"]["would_close_today"], 1);
}
