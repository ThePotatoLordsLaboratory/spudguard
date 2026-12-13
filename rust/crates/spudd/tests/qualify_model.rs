//! Qualifying a model for review (`spudd qualify-model`) against a fake model service on
//! loopback (no other network), inside the review's permit and hourly budget.
//!
//! The real client is used (`OneModel::single` for the profile in the model file); only the
//! service at the other end is fake. It answers each case of the shipped synthetic fixture set
//! by recognising the case's evidence in the request. Times are the manager's own; the permit
//! file's modification time is set to the time each step says.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::too_many_lines)]
use spud_ai::{
    profiles::{Config, Qualifications},
    qualify::State,
    verdict_eval::{EvalSet, load_set},
};
use spud_proto::types::Timestamp;
use spudd::{
    follow::Start,
    live::{Live, LiveOptions},
    live_review::{Budget, ReviewConfig},
    qualify::{Options, Qualifier, Step, StoreWait},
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
const SET: &[u8] = include_bytes!("../../spud-ai/tests/fixtures/verdict-v2-eval.json");

fn at(offset: i64) -> Timestamp {
    Timestamp::from_secs(T0 + offset).unwrap()
}

// ------------------------------------------------------------------------------ the service

/// What the fake model answers for a request (the user message, parsed), or `None` to close.
type Answer = Arc<dyn Fn(&serde_json::Value) -> Option<String> + Send + Sync>;

#[derive(Clone)]
struct Service {
    endpoint: String,
    requests: Arc<Mutex<Vec<serde_json::Value>>>,
}

impl Service {
    fn start(answer: Answer) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
        let service = Service { endpoint, requests: Arc::default() };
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
                // The user message is the gate's: the review request travels as a JSON string in
                // `untrusted_review_request`, next to `untrusted_seed_event`.
                let message: serde_json::Value = serde_json::from_str(&user).unwrap();
                let mut asked: serde_json::Value =
                    serde_json::from_str(message["untrusted_review_request"].as_str().unwrap()).unwrap();
                // Evidence version 2 moves the context items into a later user message: kept
                // beside the request for the answer to find its case by.
                for later in body["messages"].as_array().unwrap().iter().filter(|m| m["role"] == "user").skip(1) {
                    let later: serde_json::Value = serde_json::from_str(later["content"].as_str().unwrap()).unwrap();
                    if let Some(items) = later.get("untrusted_tool_result") {
                        asked["untrusted_tool_result"] = items.clone();
                    }
                }
                shared.requests.lock().unwrap().push(asked.clone());
                let Some(content) = answer(&asked) else { continue };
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
        self.requests.lock().unwrap().len()
    }
}

fn set() -> EvalSet {
    load_set(SET).unwrap()
}

/// A verdict of the version a request asks for.
fn verdict(asked: &serde_json::Value, disposition: &str, rule: &str, proposal: &str) -> String {
    let mut v = serde_json::json!({"type":"verdict","disposition":disposition,"confidence":"high",
        "abstain": disposition == "insufficient_evidence",
        "primary_evidence":["E1"],"context_evidence":[],"uncertainty":[],"summary":"Synthetic.","execution":"none"});
    if asked["schema"] == "spudguard.offline-review.v2" {
        v["contract_version"] = 2.into();
        v["rule_assessment"] = rule.into();
        v["proposed_action"] = proposal.into();
    }
    v.to_string()
}

/// The right answer to every case of the set, except that the case with id `wrong` (if any) is
/// answered `suspicious` with no proposal.
fn answers(wrong: Option<&'static str>) -> Answer {
    let set = set();
    let cases: Vec<(serde_json::Value, String, String, String, String)> = set
        .cases
        .iter()
        .map(|c| {
            let evidence: serde_json::Value = serde_json::from_str(&spud_proto::canonical::to_string(c.evidence.data())).unwrap();
            (
                evidence,
                c.id.clone(),
                spud_ai::verdict::disposition_str(c.disposition).to_owned(),
                c.rule_assessment.code().to_owned(),
                c.proposals[0].code().to_owned(),
            )
        })
        .collect();
    Arc::new(move |asked: &serde_json::Value| {
        // A case the manager asks about (not from the set): an ordinary answer.
        let Some((_, id, d, r, p)) = cases.iter().find(|c| c.0 == asked["evidence"]) else {
            return Some(verdict(asked, "needs_review", "consistent", "none"));
        };
        if Some(id.as_str()) == wrong {
            return Some(verdict(asked, "suspicious", "consistent", "none"));
        }
        Some(verdict(asked, d, r, p))
    })
}

// ---------------------------------------------------------------------------------- the rig

struct Rig {
    dir: tempfile::TempDir,
    service: Service,
    models: PathBuf,
    fixtures: PathBuf,
    receipts: PathBuf,
    permit: PathBuf,
    state: PathBuf,
    source: PathBuf,
}

fn private_dir(path: &Path) -> PathBuf {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    path.to_owned()
}

/// A model file whose one active profile asks the fake service, a manager state directory, and
/// the fixture set in a file.
fn rig(answer: Answer) -> Rig {
    rig_timed(answer, 2)
}

/// As [`rig`], with a profile time limit of `timeout_seconds`.
fn rig_timed(answer: Answer, timeout_seconds: u64) -> Rig {
    let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let service = Service::start(answer);
    let text = format!(
        "[fallback]\ninvestigate = [\"loopback-model\"]\n[[profiles]]\nid = \"loopback-model\"\nroles = [\"investigate\"]\n\
         mode = \"active\"\ntransport = \"http\"\nendpoint = \"{}\"\ncontext_tokens = 32768\noutput_tokens = 640\n\
         tokenizer = \"conservative\"\nprompt_format = \"chat\"\nconstrained_json = true\nconcurrency = 1\n\
         timeout_seconds = {timeout_seconds}\nconnect_timeout_seconds = 1\n",
        service.endpoint
    );
    let models = dir.path().join("models.toml");
    spud_store::fs::write_private_file_atomic(&models, text.as_bytes()).unwrap();
    let fixtures = dir.path().join("fixtures.json");
    fs::write(&fixtures, SET).unwrap();
    let base = private_dir(&dir.path().join("live"));
    let source = base.join("alerts.json");
    fs::write(&source, "").unwrap();
    let state = private_dir(&base.join("shadow-manager-test"));
    Rig {
        receipts: dir.path().join("receipts.json"),
        permit: dir.path().join("model-permit.json"),
        models,
        fixtures,
        service,
        state,
        source,
        dir,
    }
}

impl Rig {
    /// A good permit at manager time `offset`: quiet for ten minutes.
    fn quiet(&self, offset: i64) {
        let t = T0 + offset;
        let _ = fs::remove_file(&self.permit);
        fs::write(&self.permit, format!(r#"{{"schema":"{PERMIT}","state":"quiet","quiet_since":{}}}"#, t - 600)).unwrap();
        fs::set_permissions(&self.permit, fs::Permissions::from_mode(0o644)).unwrap();
        let file = fs::OpenOptions::new().write(true).open(&self.permit).unwrap();
        file.set_modified(UNIX_EPOCH + Duration::from_secs(u64::try_from(t).unwrap())).unwrap();
    }
    fn site(&self, review: &str) -> SiteConfig {
        SiteConfig::from_toml_str(&format!("{}\n[review]\n{review}", spudd::site::testing::EXAMPLE_TOML)).unwrap()
    }
    fn budget(&self, max_per_hour: u32, extra: &str) -> SiteConfig {
        self.site(&format!("max_per_hour = {max_per_hour}\npermit_file = {:?}\n{extra}", self.permit))
    }
    fn options(&self) -> Options {
        Options {
            state: self.state.clone(),
            models: self.models.clone(),
            ssh_gate: None,
            profile: None,
            fixtures: self.fixtures.clone(),
            qualifications: Some(self.receipts.clone()),
            report: None,
            report_to_state: false,
            spacing_seconds: 30,
            restart: false,
        }
    }
    fn review_config(&self, fixture_set: &str) -> ReviewConfig {
        ReviewConfig {
            models: self.models.clone(),
            ssh_gate: None,
            qualifications: Some(self.receipts.clone()),
            fixture_set: fixture_set.to_owned(),
            budget: Budget { spacing_seconds: 30, max_per_hour: 1, max_wait_seconds: 900 },
        }
    }
    /// Open the live manager on the rig's state.
    fn live(&self, site: &SiteConfig, review: Option<ReviewConfig>, offset: i64) -> Live<'static> {
        let options = LiveOptions {
            source: self.source.clone(),
            review,
            publication: Default::default(),
            state: self.state.clone(),
            start: Start::Beginning,
            hot_seconds: 21_600,
            headroom_events: 256,
            seal_batch_records: 3,
            pressure: None,
        };
        let site: &'static SiteConfig = Box::leak(Box::new(site.clone()));
        Live::open(options, site, site.collector_id(), at(offset)).unwrap()
    }
    /// Make the state directory as the manager does, then close it.
    fn make_state(&self, site: &SiteConfig) {
        let live = self.live(site, None, 0);
        live.close(at(0)).unwrap();
    }
}

/// Step the run from manager time `from`, a permit written before each step, 31 seconds apart,
/// until it is over or `max` steps were taken. Returns the last step and the time reached.
fn run(rig: &Rig, q: &mut Qualifier, from: i64, max: usize) -> (Step, i64) {
    let mut t = from;
    let mut last = Step::Waiting("not_started");
    for _ in 0..max {
        rig.quiet(t);
        last = q.step((T0 + t) as f64).unwrap();
        if matches!(last, Step::Done(_)) {
            break;
        }
        t += 31;
    }
    (last, t)
}

fn calls_in(state: &Path, table: &str) -> i64 {
    let db = spud_store::open_ro(
        &spud_store::DbPath::new(state.join("shadow-queue.sqlite")).unwrap(),
        &spud_store::OpenOptions::read_only(),
    )
    .unwrap();
    db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0)).unwrap()
}

// -------------------------------------------------------------------------------- the tests

#[test]
fn a_passing_run_writes_a_receipt_the_manager_accepts() {
    let rig = rig(answers(None));
    let site = rig.budget(120, "");
    rig.make_state(&site);
    let mut q = Qualifier::open(&rig.options(), &site, (T0 + 1) as f64).unwrap();
    assert_eq!(q.calls_needed(), 21, "21 cases, version 1 only");
    let fixture_set = q.fixture_set().to_owned();
    let (last, _) = run(&rig, &mut q, 1, 40);
    let Step::Done(judgement) = last else { panic!("not over: {last:?}") };
    assert_eq!(judgement.state, State::Passed, "{judgement:?}");
    assert_eq!((judgement.answered, judgement.right), (21, 21));
    assert_eq!(rig.service.calls(), 21, "one call per case, none repeated");
    // Every request was a version 1 review request, as the manager sends it.
    assert!(rig.service.requests.lock().unwrap().iter().all(|r| r["schema"] == "spudguard.offline-review.v1"));
    // The receipt is for this exact profile and fixture set.
    let receipts = Qualifications::load(&rig.receipts).unwrap();
    let profile = Config::load(&rig.models).unwrap().profiles.remove(0);
    assert!(receipts.holds(&profile, &fixture_set).unwrap());
    // Each call took its place in the shared budget, and the day counts them.
    assert_eq!(calls_in(&rig.state, "live_review_calls"), 21);
    // Done again: no call, the same answer.
    rig.quiet(2000);
    assert!(matches!(q.step((T0 + 2000) as f64).unwrap(), Step::Done(j) if j.state == State::Passed));
    assert_eq!(rig.service.calls(), 21);
    drop(q);

    // The manager, started with the receipt and this fixture set, reviews with the profile.
    let mut live = rig.live(&site, Some(rig.review_config(&fixture_set)), 5000);
    let health = live.health(at(5000)).unwrap();
    assert_eq!(health["review"]["state"], "active", "{}", health["review"]);
    assert_eq!(health["model"], "configured_models");
    let line = serde_json::json!({"timestamp":T0+5000,"agent":{"id":"123","name":"example.test"},
        "rule":{"id":"100601","level":9,"description":"Synthetic signal"},"data":{}});
    let mut file = fs::OpenOptions::new().append(true).open(&rig.source).unwrap();
    writeln!(file, "{line}").unwrap();
    drop(file);
    live.poll(at(5001)).unwrap();
    rig.quiet(5001);
    live.upkeep(at(5001)).unwrap();
    live.finish_review(at(5001)).unwrap();
    assert_eq!(rig.service.calls(), 22, "the manager asked the qualified model");
    // Without the receipt the same manager refuses to work.
    live.close(at(5002)).unwrap();
    Qualifications::default().save(&rig.receipts).unwrap();
    let live = rig.live(&site, Some(rig.review_config(&fixture_set)), 5003);
    let review = &live.health(at(5003)).unwrap()["review"];
    assert_eq!((review["state"].as_str(), review["fault"].as_str()), (Some("fault"), Some("model_settings_invalid")), "{review}");
    assert_eq!(review["fault_detail"], "model_not_qualified");
}

#[test]
fn a_profile_qualified_under_a_raised_limit_is_refused_once_the_site_is_set_back_to_30() {
    let rig = rig_timed(answers(None), 120);
    let site = rig.budget(120, "call_seconds = 180\n");
    rig.make_state(&site);
    // With the key absent the 120-second profile is refused before any call.
    let plain = rig.budget(120, "");
    assert_eq!(Qualifier::open(&rig.options(), &plain, T0 as f64).err().unwrap().code(), "live_model_single_call_budget");
    assert_eq!(rig.service.calls(), 0);
    // Under 180 it qualifies.
    let mut q = Qualifier::open(&rig.options(), &site, (T0 + 1) as f64).unwrap();
    let fixture_set = q.fixture_set().to_owned();
    let (last, _) = run(&rig, &mut q, 1, 40);
    let Step::Done(judgement) = last else { panic!("not over: {last:?}") };
    assert_eq!(judgement.state, State::Passed, "{judgement:?}");
    let profile = Config::load(&rig.models).unwrap().profiles.remove(0);
    assert!(Qualifications::load(&rig.receipts).unwrap().holds(&profile, &fixture_set).unwrap());
    drop(q);
    // The manager under 180 reviews with it, and health shows the limit.
    let live = rig.live(&site, Some(rig.review_config(&fixture_set)), 5000);
    let review = live.health(at(5000)).unwrap()["review"].clone();
    assert_eq!((review["state"].as_str(), review["call_seconds"].as_u64()), (Some("active"), Some(180)), "{review}");
    live.close(at(5001)).unwrap();
    // The site set back to 30: the receipt still names the profile (its digest binds the
    // 120-second limit), but the profile is refused by the tighter limit, by the manager and by
    // a new qualifying run alike.
    let live = rig.live(&plain, Some(rig.review_config(&fixture_set)), 5002);
    let review = live.health(at(5002)).unwrap()["review"].clone();
    assert_eq!((review["state"].as_str(), review["fault_detail"].as_str()), (Some("fault"), Some("live_model_single_call_budget")), "{review}");
    assert_eq!(review["call_seconds"], 30);
    live.close(at(5003)).unwrap();
    assert_eq!(Qualifier::open(&rig.options(), &plain, (T0 + 5004) as f64).err().unwrap().code(), "live_model_single_call_budget");
    // The same profile with its limit cut to 30 is another profile: the receipt does not cover it.
    let mut tighter = profile.clone();
    tighter.timeout_seconds = 30;
    assert!(!Qualifications::load(&rig.receipts).unwrap().holds(&tighter, &fixture_set).unwrap());
}

#[test]
fn a_failing_must_pass_case_writes_no_receipt_and_says_only_its_kind() {
    // The fifth must-pass case ("none-routine-update", expected activity) is answered wrong.
    let rig = rig(answers(Some("none-routine-update")));
    let site = rig.budget(120, "");
    rig.make_state(&site);
    let mut q = Qualifier::open(&rig.options(), &site, (T0 + 1) as f64).unwrap();
    let (last, _) = run(&rig, &mut q, 1, 40);
    let Step::Done(judgement) = last else { panic!("not over: {last:?}") };
    assert_eq!(judgement.state, State::Failed);
    assert_eq!(rig.service.calls(), 5, "the run stopped at the first must-pass failure");
    let failure = judgement.failure.clone().unwrap();
    assert_eq!(failure.check, "must_pass");
    assert_eq!(failure.kind.as_deref(), Some("expected_activity"));
    assert_eq!((failure.version, failure.wrong.as_deref()), (Some(1), Some("disposition")));
    assert!(!rig.receipts.exists(), "no receipt");
    // What is printed holds codes and numbers, never the case's id or text, nor model text.
    let printed = spudd::qualify::describe(&judgement, q.fixture_set()).to_string();
    for text in ["none-routine-update", "Synthetic", "apt", "evidence"] {
        assert!(!printed.contains(text), "{text} in {printed}");
    }
    assert!(printed.contains("\"case_kind\":\"expected_activity\""), "{printed}");
}

#[test]
fn with_no_budget_or_no_permit_no_call_is_made_and_it_says_why() {
    let rig = rig(answers(None));
    let budget = rig.budget(20, "");
    rig.make_state(&budget);
    // No budget: refused before anything else is read.
    let none = rig.site("");
    assert_eq!(Qualifier::open(&rig.options(), &none, T0 as f64).err().unwrap().code(), "review_budget_not_set");
    // A budget without a permit file: refused.
    let no_file = rig.site("max_per_hour = 20\n");
    assert_eq!(Qualifier::open(&rig.options(), &no_file, T0 as f64).err().unwrap().code(), "budget_without_permit_file");
    // A permit file that is missing, busy or old: no call, and the reason.
    let mut q = Qualifier::open(&rig.options(), &budget, T0 as f64).unwrap();
    assert_eq!(q.step(T0 as f64).unwrap(), Step::Waiting("permit_missing"));
    fs::write(&rig.permit, format!(r#"{{"schema":"{PERMIT}","state":"busy","quiet_since":null}}"#)).unwrap();
    let file = fs::OpenOptions::new().write(true).open(&rig.permit).unwrap();
    file.set_modified(UNIX_EPOCH + Duration::from_secs(u64::try_from(T0 + 10).unwrap())).unwrap();
    assert_eq!(q.step((T0 + 10) as f64).unwrap(), Step::Waiting("permit_busy"));
    rig.quiet(20);
    assert_eq!(q.step((T0 + 20 + 400) as f64).unwrap(), Step::Waiting("permit_old"));
    assert_eq!(rig.service.calls(), 0);
    assert_eq!(calls_in(&rig.state, "live_review_calls"), 0);
    // The shipped investigator (250 seconds) is refused by the 30-second rule before any call.
    let shipped = rig.dir.path().join("shipped.toml");
    spud_store::fs::write_private_file_atomic(&shipped, spud_ai::profiles::DEFAULTS.as_bytes()).unwrap();
    let options = Options { models: shipped, ..rig.options() };
    assert_eq!(Qualifier::open(&options, &budget, T0 as f64).err().unwrap().code(), "live_model_single_call_budget");
}

#[test]
fn qualifying_and_reviewing_share_one_budget() {
    let rig = rig(answers(None));
    // Three calls an hour in all.
    let site = rig.budget(3, "");
    rig.make_state(&site);
    let mut q = Qualifier::open(&rig.options(), &site, (T0 + 1) as f64).unwrap();
    // The qualification makes two calls.
    for t in [1, 40] {
        rig.quiet(t);
        assert!(matches!(q.step((T0 + t) as f64).unwrap(), Step::Asked { kept: true, .. }));
    }
    // A running manager, with a qualified model of its own (the rig's receipt is not written
    // yet, so it reviews with a receipt made by the library for the same profile).
    let receipts_for_manager = rig.dir.path().join("manager-receipts.json");
    let manager_set = {
        use spud_ai::profiles::{Fixture, evaluate_with};
        let mut config = Config::load(&rig.models).unwrap();
        config.profiles[0].mode = spud_ai::profiles::Mode::Shadow;
        let fixtures = [Fixture {
            messages: vec![spud_ai::budget::Message::user("Synthetic qualification")],
            scope: spud_ai::verdict::VerdictScope { seed_id: "E1".into(), observed: ["E1".into()].into(), aliases: None, ..Default::default() },
            expected: "needs_review".into(),
        }];
        let mut receipts = Qualifications::default();
        let reply = br#"{"type":"verdict","disposition":"needs_review","confidence":"medium","abstain":false,"primary_evidence":["E1"],"context_evidence":[],"uncertainty":[],"summary":"x","execution":"none"}"#;
        let set = evaluate_with(&config.profiles[0], &fixtures, |_| Ok(spud_proto::strict::parse(reply, &Default::default()).unwrap()), &mut receipts).unwrap();
        receipts.save(&receipts_for_manager).unwrap();
        set
    };
    let mut config = rig.review_config(&manager_set);
    config.qualifications = Some(receipts_for_manager);
    let mut live = rig.live(&site, Some(config), 60);
    let lines: Vec<String> = (0..4)
        .map(|n| {
            serde_json::json!({"timestamp":T0+60+n,"agent":{"id":"123","name":"example.test"},
                "rule":{"id":format!("1006{n:02}"),"level":9,"description":"Synthetic signal"},"data":{}})
            .to_string()
        })
        .collect();
    let mut file = fs::OpenOptions::new().append(true).open(&rig.source).unwrap();
    for line in &lines {
        writeln!(file, "{line}").unwrap();
    }
    drop(file);
    live.poll(at(80)).unwrap();
    for t in [80, 120, 160, 200, 240] {
        rig.quiet(t);
        live.upkeep(at(t)).unwrap();
        live.finish_review(at(t)).unwrap();
        // The qualification waits for the budget as well.
        let step = q.step((T0 + t + 1) as f64).unwrap();
        assert!(matches!(step, Step::Waiting("budget_used" | "spacing")), "{step:?}");
    }
    assert_eq!(rig.service.calls(), 3, "two calls to qualify and one to review: the hour's budget");
    let review = live.health(at(240)).unwrap()["review"].clone();
    assert_eq!(review["calls_last_hour"], 3, "{review}");
    assert_eq!(review["calls_today"], 1, "the manager's own calls");
    assert_eq!(review["today"]["qualification_calls"], 2);
    assert!(review["skips_since_start"]["budget_used"].as_u64().unwrap() > 0, "{review}");
    // An hour after the first call the qualification goes on.
    rig.quiet(3602);
    assert!(matches!(q.step((T0 + 3602) as f64).unwrap(), Step::Asked { .. }));
    assert_eq!(rig.service.calls(), 4);
}

#[test]
fn a_run_stopped_and_started_again_repeats_nothing() {
    let rig = rig(answers(None));
    let site = rig.budget(120, "verdict_version = 2\n");
    rig.make_state(&site);
    let mut q = Qualifier::open(&rig.options(), &site, (T0 + 1) as f64).unwrap();
    assert_eq!(q.calls_needed(), 42, "21 cases in versions 1 and 2");
    let (_, t) = run(&rig, &mut q, 1, 10);
    assert_eq!(rig.service.calls(), 10);
    drop(q);
    // A restart (a new process) carries on where it stopped.
    let mut q = Qualifier::open(&rig.options(), &site, (T0 + t) as f64).unwrap();
    let progress = q.progress((T0 + t) as f64).unwrap();
    assert_eq!((progress.answered, progress.calls_needed), (10, 42));
    // A call cut off before its answer was kept (a crash during the call): its case waits until
    // the call is stale, then is asked again; nothing with an answer is asked again.
    let set = set();
    let cut_off = 15;
    {
        let db = spud_store::open_rw(
            &spud_store::DbPath::new(rig.state.join("shadow-queue.sqlite")).unwrap(),
            &spud_store::OpenOptions { journal_mode: spud_store::JournalMode::Preserve, create: spud_store::Create::Never, ..spud_store::OpenOptions::python_shared() },
        )
        .unwrap();
        let run: String = db.query_row("SELECT run FROM manager_qualification_runs", [], |r| r.get(0)).unwrap();
        db.execute(
            "INSERT INTO manager_qualification_asks(run,position,version,asked_at) VALUES(?1,?2,?3,?4)",
            spud_store::rusqlite::params![run, cut_off as i64, 1_i64, (T0 + t + 30) as f64],
        )
        .unwrap();
    }
    let (last, _) = run(&rig, &mut q, t + 31, 60);
    let Step::Done(judgement) = last else { panic!("not over: {last:?}") };
    assert_eq!(judgement.state, State::Passed, "{judgement:?}");
    let requests = rig.service.requests.lock().unwrap();
    // The cut-off case waited: its version 2 call came first, its version 1 call later.
    let evidence: serde_json::Value = serde_json::from_str(&spud_proto::canonical::to_string(set.cases[cut_off].evidence.data())).unwrap();
    let order: Vec<&serde_json::Value> = requests.iter().filter(|r| r["evidence"] == evidence).map(|r| &r["schema"]).collect();
    assert_eq!(order, ["spudguard.offline-review.v2", "spudguard.offline-review.v1"]);
    assert_eq!(requests.len(), 42, "every case once in each version, none repeated");
    // Each (case, version) was asked exactly once.
    let mut seen = std::collections::BTreeSet::new();
    for r in requests.iter() {
        assert!(seen.insert((r["evidence"].to_string(), r["schema"].to_string())), "asked twice");
    }
    drop(requests);
    // The receipt is for versions 1 and 2.
    let profile = Config::load(&rig.models).unwrap().profiles.remove(0);
    assert!(Qualifications::load(&rig.receipts).unwrap().holds(&profile, q.fixture_set()).unwrap());
}

#[test]
fn a_receipt_for_version_1_does_not_let_the_manager_ask_in_version_2() {
    let rig = rig(answers(None));
    let v1 = rig.budget(120, "");
    rig.make_state(&v1);
    let mut q = Qualifier::open(&rig.options(), &v1, (T0 + 1) as f64).unwrap();
    let (last, _) = run(&rig, &mut q, 1, 40);
    assert!(matches!(last, Step::Done(ref j) if j.state == State::Passed));
    let fixture_set = q.fixture_set().to_owned();
    drop(q);
    let v2 = rig.budget(120, "verdict_version = 2\n");
    let live = rig.live(&v2, Some(rig.review_config(&fixture_set)), 2000);
    let review = &live.health(at(2000)).unwrap()["review"];
    assert_eq!((review["state"].as_str(), review["fault"].as_str()), (Some("fault"), Some("qualification_without_this_version")), "{review}");
}

// ------------------------------------------------------------------------- evidence version 2

const EV2_SET: &[u8] = include_bytes!("../../spud-ai/tests/fixtures/verdict-ev2-eval.json");

/// The right answer to every case of the evidence version 2 set, found by the seed the shown
/// request lists first, citing the seed by its own id (no aliases in evidence version 2).
fn ev2_answers(seen: Arc<Mutex<Vec<serde_json::Value>>>) -> Answer {
    let set = load_set(EV2_SET).unwrap();
    let cases: Vec<(String, serde_json::Value, String, String, String)> = set
        .cases
        .iter()
        .map(|c| {
            let evidence: serde_json::Value = serde_json::from_str(&spud_proto::canonical::to_string(c.evidence.data())).unwrap();
            let context = serde_json::Value::Array(evidence["items"].as_array().unwrap()[1..].to_vec());
            (
                c.seed.clone(),
                context,
                spud_ai::verdict::disposition_str(c.disposition).to_owned(),
                c.rule_assessment.code().to_owned(),
                c.proposals[0].code().to_owned(),
            )
        })
        .collect();
    Arc::new(move |asked: &serde_json::Value| {
        seen.lock().unwrap().push(asked.clone());
        let seed = asked["evidence"]["items"][0]["event_id"].as_str()?.to_owned();
        let context = asked.get("untrusted_tool_result").cloned().unwrap_or(serde_json::json!([]));
        let (_, _, d, r, p) = cases.iter().find(|c| c.0 == seed && c.1 == context)?;
        Some(
            serde_json::json!({"type":"verdict","disposition":d,"confidence":"high","abstain": d == "insufficient_evidence",
                "primary_evidence":[seed],"context_evidence":[],"uncertainty":[],"summary":"Synthetic.","execution":"none",
                "contract_version":2,"rule_assessment":r,"proposed_action":p})
            .to_string(),
        )
    })
}

/// `spudd qualify-model` over HTTP with an evidence version 2 set: asked in verdict version 2
/// only, each request in the evidence version 2 layout, and the receipt names an evidence
/// version 2 set, which a manager set to evidence version 2 accepts and one set to version 1
/// refuses. A manager set to evidence version 2 refuses a version 1 receipt.
#[test]
fn an_evidence_version_2_set_qualifies_over_http_and_its_receipt_is_for_that_version_only() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let v1_rig = rig(answers(None));
    let rig = rig(ev2_answers(seen.clone()));
    fs::write(&rig.fixtures, EV2_SET).unwrap();
    let serving = fs::read_to_string(&rig.models).unwrap().replace("context_tokens = 32768", "context_tokens = 4096");
    fs::write(&rig.models, serving).unwrap();
    let v2 = rig.budget(120, "verdict_version = 2\nevidence_version = 2\n");
    rig.make_state(&v2);
    // A site asking verdict version 1 cannot use the set at all.
    let v1 = rig.budget(120, "");
    assert_eq!(Qualifier::open(&rig.options(), &v1, (T0 + 1) as f64).err().unwrap().code(), "evidence_version_needs_verdict_v2");
    let mut q = Qualifier::open(&rig.options(), &v2, (T0 + 1) as f64).unwrap();
    let cases = load_set(EV2_SET).unwrap().cases.len();
    assert_eq!(q.calls_needed(), cases, "verdict version 2 only");
    let fixture_set = q.fixture_set().to_owned();
    assert!(fixture_set.starts_with("ev2-"), "{fixture_set}");
    let (last, _) = run(&rig, &mut q, 1, 40);
    let Step::Done(judgement) = last else { panic!("not over: {last:?}") };
    assert_eq!(judgement.state, State::Passed, "{judgement:?}");
    // Each request reached the service in the evidence version 2 layout: the shown request
    // keeps the machine, not_shown and the ids and kinds of the items, never the items.
    let asked = seen.lock().unwrap().clone();
    assert_eq!(asked.len(), cases);
    assert!(asked.iter().any(|r| r.get("untrusted_tool_result").is_some()), "the context items travel in their own message");
    for request in &asked {
        assert_eq!(request["schema"], "spudguard.offline-review.v2");
        assert_eq!(request["evidence"]["evidence_version"], 2);
        assert!(request["evidence"]["items"].as_array().unwrap().iter().all(|i| i.get("message").is_none()));
    }
    drop(q);
    // The qualifier must use the site's evidence version even when the verdict setting fits.
    let wrong_evidence = rig.budget(120, "verdict_version = 2\n");
    assert_eq!(Qualifier::open(&rig.options(), &wrong_evidence, (T0 + 4997) as f64).err().unwrap().code(), "qualification_without_this_evidence_version");
    // The manager set to evidence version 2 reviews with the receipt.
    let other_instruction = rig.budget(120, "verdict_version = 2\nevidence_version = 2\ninstruction_version = 2\n");
    let live = rig.live(&other_instruction, Some(rig.review_config(&fixture_set)), 4998);
    assert_eq!(live.health(at(4998)).unwrap()["review"]["fault"], "qualification_without_this_instruction");
    live.close(at(4999)).unwrap();
    let live = rig.live(&v2, Some(rig.review_config(&fixture_set)), 5000);
    let review = &live.health(at(5000)).unwrap()["review"];
    assert_eq!(review["state"], "active", "{review}");
    assert_eq!(review["evidence_version"], serde_json::json!({"asked": 2, "now": 2}));
    live.close(at(5001)).unwrap();
    // Set to evidence version 1 (verdict version 2): this receipt is not for it.
    let v2_ev1 = rig.budget(120, "verdict_version = 2\n");
    let live = rig.live(&v2_ev1, Some(rig.review_config(&fixture_set)), 5002);
    let review = &live.health(at(5002)).unwrap()["review"];
    assert_eq!(review["fault"], "qualification_without_this_evidence_version", "{review}");
    live.close(at(5003)).unwrap();
    // Qualifying the other instruction must start from zero despite the passing earlier run.
    let mut q = Qualifier::open(&rig.options(), &other_instruction, (T0 + 5100) as f64).unwrap();
    assert_eq!(q.progress((T0 + 5100) as f64).unwrap().answered, 0);
    let other_set = q.fixture_set().to_owned();
    assert!(other_set.starts_with("ev2-i2-"));
    let (last, t) = run(&rig, &mut q, 5100, 40);
    assert!(matches!(last, Step::Done(ref j) if j.state == State::Passed));
    {
        let sent = seen.lock().unwrap();
        assert_eq!(sent.len(), cases * 2);
        for (group, instruction) in sent.chunks_exact(cases).zip(spud_ai::evidence_v2::InstructionVersion::ALL) {
            assert!(group.iter().all(|request| request["instruction"] == instruction.text()));
        }
    }
    // An earlier run may have left a verdict-v1 fallback for today. This receipt covered
    // evidence v2 / verdict v2 alone.
    {
        let db = spud_store::open_rw(
            &spud_store::DbPath::new(rig.state.join("shadow-queue.sqlite")).unwrap(),
            &spud_store::OpenOptions { create: spud_store::Create::Never, ..spud_store::OpenOptions::python_shared() },
        ).unwrap();
        db.execute("INSERT OR REPLACE INTO manager_review_contract(id,unsupported_in_a_row,fallback_day) VALUES(1,0,?1)",
                   [(T0 + t + 1) / 86_400]).unwrap();
    }
    let live = rig.live(&other_instruction, Some(rig.review_config(&other_set)), t + 1);
    let review = &live.health(at(t + 1)).unwrap()["review"];
    assert_eq!(review["state"], "active");
    assert_eq!(review["evidence_version"]["now"], 2);
    live.close(at(t + 2)).unwrap();
    let live = rig.live(&v2, Some(rig.review_config(&other_set)), t + 3);
    assert_eq!(live.health(at(t + 3)).unwrap()["review"]["fault"], "qualification_without_this_instruction");
    live.close(at(t + 4)).unwrap();
    // And a receipt of a version 1 set does not let a manager show evidence version 2.
    let plain = v1_rig.budget(120, "verdict_version = 2\n");
    v1_rig.make_state(&plain);
    let mut q = Qualifier::open(&v1_rig.options(), &plain, (T0 + 1) as f64).unwrap();
    let (last, _) = run(&v1_rig, &mut q, 1, 80);
    assert!(matches!(last, Step::Done(ref j) if j.state == State::Passed), "{last:?}");
    let v1_set = q.fixture_set().to_owned();
    drop(q);
    let wants_v2 = v1_rig.budget(120, "verdict_version = 2\nevidence_version = 2\n");
    let live = v1_rig.live(&wants_v2, Some(v1_rig.review_config(&v1_set)), 9000);
    let review = &live.health(at(9000)).unwrap()["review"];
    assert_eq!((review["state"].as_str(), review["fault"].as_str()), (Some("fault"), Some("qualification_without_this_evidence_version")), "{review}");
}

// ------------------------------------------------------------------------------ report mode

impl Rig {
    fn report_path(&self) -> PathBuf {
        self.dir.path().join("report.json")
    }
    fn report_options(&self) -> Options {
        Options { qualifications: None, report: Some(self.report_path()), ..self.options() }
    }
}

#[test]
fn a_report_run_asks_past_a_failed_first_case_and_writes_no_receipt() {
    // The first case of the set is a must-pass case, answered wrong.
    assert_eq!(set().cases[0].split, spud_ai::verdict_eval::Split::MustPass);
    let rig = rig(answers(Some("inconsistent-login-success")));
    let site = rig.budget(120, "");
    rig.make_state(&site);
    let mut q = Qualifier::open(&rig.report_options(), &site, (T0 + 1) as f64).unwrap();
    assert!(q.reporting());
    let (last, t) = run(&rig, &mut q, 1, 40);
    let Step::Reported(report) = last else { panic!("not over: {last:?}") };
    assert_eq!(rig.service.calls(), 21, "every case asked, once, past the failure");
    assert_eq!(calls_in(&rig.state, "live_review_calls"), 21);
    assert_eq!((report.totals.asked, report.totals.answered, report.totals.failed), (21, 21, 1));
    assert_eq!(report.totals.must_pass_failed, 1);
    let first = &report.lines[0];
    assert_eq!((first.case_number, first.passed, first.failed_check.as_deref()), (1, false, Some("disposition")));
    assert!(!report.would_have_passed);
    assert!(!rig.receipts.exists(), "no receipt");
    // The report file: owner-only, the report's own schema, refused as a receipt.
    let meta = fs::metadata(rig.report_path()).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let written: serde_json::Value = serde_json::from_slice(&fs::read(rig.report_path()).unwrap()).unwrap();
    assert_eq!(written["schema"], spud_ai::qualify::REPORT_SCHEMA);
    assert_eq!(written["totals"]["failed"], 1);
    assert!(Qualifications::load(&rig.report_path()).is_err());
    assert!(report.render_text().ends_with("would not have passed\n"));
    // Done again: no call, the same report, still no receipt.
    rig.quiet(t + 31);
    assert!(matches!(q.step((T0 + t + 31) as f64).unwrap(), Step::Reported(_)));
    assert_eq!(rig.service.calls(), 21);
    drop(q);
    // A qualifying run of the same profile and set judges the kept answers: it fails at case 1
    // and asks nothing again.
    let mut q = Qualifier::open(&rig.options(), &site, (T0 + t + 60) as f64).unwrap();
    rig.quiet(t + 60);
    let Step::Done(judgement) = q.step((T0 + t + 60) as f64).unwrap() else { panic!("not over") };
    assert_eq!(judgement.state, State::Failed);
    assert_eq!(judgement.failure.as_ref().unwrap().case_number, Some(1));
    assert_eq!(rig.service.calls(), 21);
    assert!(!rig.receipts.exists(), "no receipt");
}

#[test]
fn a_report_run_is_stopped_by_the_permit_and_the_budget_and_resumes() {
    let rig = rig(answers(None));
    let site = rig.budget(3, "");
    rig.make_state(&site);
    let mut q = Qualifier::open(&rig.report_options(), &site, T0 as f64).unwrap();
    // No permit file: no call.
    assert_eq!(q.step(T0 as f64).unwrap(), Step::Waiting("permit_missing"));
    // Three calls an hour: the fourth waits for the budget.
    for t in [1, 40, 80] {
        rig.quiet(t);
        assert!(matches!(q.step((T0 + t) as f64).unwrap(), Step::Asked { kept: true, .. }));
    }
    rig.quiet(120);
    assert_eq!(q.step((T0 + 120) as f64).unwrap(), Step::Waiting("budget_used"));
    assert_eq!(rig.service.calls(), 3);
    assert_eq!(calls_in(&rig.state, "live_review_calls"), 3);
    assert!(!rig.report_path().exists(), "no report before every case is answered");
    let progress = q.progress((T0 + 120) as f64).unwrap();
    assert_eq!((progress.answered, progress.calls_needed, progress.calls_last_hour), (3, 21, 3));
    drop(q);
    // A new process an hour later goes on where it stopped, with a budget large enough.
    let site = rig.budget(120, "");
    let mut q = Qualifier::open(&rig.report_options(), &site, (T0 + 3700) as f64).unwrap();
    let (last, t) = run(&rig, &mut q, 3700, 40);
    let Step::Reported(report) = last else { panic!("not over: {last:?}") };
    assert!(report.would_have_passed);
    assert_eq!(rig.service.calls(), 21, "nothing asked twice");
    assert!(!rig.receipts.exists(), "a report run writes no receipt even when it would have passed");
    drop(q);
    // A qualifying run afterwards uses the same answers: it passes with no call.
    let mut q = Qualifier::open(&rig.options(), &site, (T0 + t + 31) as f64).unwrap();
    rig.quiet(t + 31);
    assert!(matches!(q.step((T0 + t + 31) as f64).unwrap(), Step::Done(j) if j.state == State::Passed));
    assert_eq!(rig.service.calls(), 21);
    assert!(rig.receipts.exists());
}

#[test]
fn report_mode_and_the_receipt_option_are_one_or_the_other() {
    let rig = rig(answers(None));
    let site = rig.budget(20, "");
    rig.make_state(&site);
    let both = Options { report: Some(rig.report_path()), ..rig.options() };
    assert_eq!(Qualifier::open(&both, &site, T0 as f64).err().unwrap().code(), "qualify_report_with_receipts");
    let neither = Options { qualifications: None, ..rig.options() };
    assert_eq!(Qualifier::open(&neither, &site, T0 as f64).err().unwrap().code(), "qualify_receipts_required");
    // Keeping the report in the state is a report run, or one beside `--report`.
    let both = Options { report_to_state: true, report: Some(rig.report_path()), ..rig.options() };
    assert_eq!(Qualifier::open(&both, &site, T0 as f64).err().unwrap().code(), "qualify_report_with_receipts");
    let state_only = Options { qualifications: None, report_to_state: true, ..rig.options() };
    assert!(Qualifier::open(&state_only, &site, T0 as f64).unwrap().reporting());
    let file_and_state = Options { qualifications: None, report: Some(rig.report_path()), report_to_state: true, ..rig.options() };
    assert!(Qualifier::open(&file_and_state, &site, T0 as f64).unwrap().reporting());
    assert_eq!(rig.service.calls(), 0);
}

// ----------------------------------------------------------- the report kept in the state

impl Rig {
    fn kept(&self, name: &str) -> Option<serde_json::Value> {
        let path = self.state.join(spudd::qualify::STATE_DIR).join(name);
        let bytes = fs::read(&path).ok()?;
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600, "{name} owner-only");
        Some(serde_json::from_slice(&bytes).unwrap())
    }
}

/// Nothing of a case's text or the model's text, only the report's members and codes.
fn holds_no_text(kept: &serde_json::Value) {
    let text = kept.to_string();
    for word in ["Synthetic", "none-routine-update", "\"evidence\":", "summary", "apt", "seed"] {
        assert!(!text.contains(word), "{word} in {text}");
    }
}

#[test]
fn a_report_run_to_the_state_keeps_its_report_where_the_console_reads_it() {
    let rig = rig(answers(Some("inconsistent-login-success")));
    let site = rig.budget(120, "");
    rig.make_state(&site);
    let options = Options { qualifications: None, report: None, report_to_state: true, ..rig.options() };
    let mut q = Qualifier::open(&options, &site, (T0 + 1) as f64).unwrap();
    assert!(q.reporting());
    let (last, t) = run(&rig, &mut q, 1, 40);
    let Step::Reported(report) = last else { panic!("not over: {last:?}") };
    assert!(!rig.receipts.exists() && !rig.report_path().exists(), "no receipt, no other file");
    let kept = rig.kept(spudd::qualify::LATEST_REPORT).expect("kept in the state");
    assert_eq!(kept["schema"], spud_ai::qualify::REPORT_SCHEMA);
    assert_eq!(kept["run"], "report");
    assert_eq!(kept["profile"], "loopback-model");
    let profile = Config::load(&rig.models).unwrap().profiles.remove(0);
    assert_eq!(kept["profile_sha256"], profile.hash().unwrap());
    assert_eq!(kept["fixture_set"], q.fixture_set());
    assert_eq!(kept["evidence_version"], 1);
    // The set's first note line (spud-ai 5f4a7f2 moved the set's marker into its note, which no
    // model sees).
    let set: serde_json::Value = serde_json::from_slice(SET).unwrap();
    assert_eq!(kept["set_description"], set["note"][0], "the set's note");
    assert!(kept["set_description"].is_string());
    assert_eq!(kept["totals"]["failed"], 1);
    assert_eq!(kept["lines"].as_array().unwrap().len(), report.lines.len());
    assert!(kept["written_at"].as_f64().unwrap() >= (T0 + 1) as f64);
    holds_no_text(&kept);
    assert_eq!(rig.kept(spudd::qualify::PREVIOUS_REPORT), None);
    // The console's live reader supplies it, and the console reads it as a check.
    let reader = spudd::live_console::LiveReader::open(&rig.state, spudd::live_console::Budget::default()).unwrap();
    let spud_console::live::LiveReading::Available(file) = spud_console::live::LiveSource::qualification(&reader) else {
        panic!("not supplied")
    };
    let check = spud_console::model::Check::read(&file).unwrap();
    assert_eq!((check.cases, check.unsafe_answers), (21, report.totals.unsafe_answers as u64));
    assert_eq!(file.evidence_version, Some(1));
    // Done again later: the same report, left as it was.
    rig.quiet(t + 100);
    assert!(matches!(q.step((T0 + t + 100) as f64).unwrap(), Step::Reported(_)));
    assert_eq!(rig.kept(spudd::qualify::LATEST_REPORT).unwrap()["written_at"], kept["written_at"]);
    assert_eq!(rig.kept(spudd::qualify::PREVIOUS_REPORT), None);
}

#[test]
fn a_qualifying_run_keeps_its_report_in_the_state_passed_or_failed() {
    // Failed at the fifth must-pass case: the report shows the cases not asked as not answered.
    let rig = rig(answers(Some("none-routine-update")));
    let site = rig.budget(120, "");
    rig.make_state(&site);
    let mut q = Qualifier::open(&rig.options(), &site, (T0 + 1) as f64).unwrap();
    let (last, t) = run(&rig, &mut q, 1, 40);
    assert!(matches!(last, Step::Done(ref j) if j.state == State::Failed), "{last:?}");
    let failed = rig.kept(spudd::qualify::LATEST_REPORT).expect("kept in the state");
    assert_eq!(failed["run"], "qualifying");
    assert_eq!(failed["totals"]["answered"], 5);
    assert_eq!(failed["totals"]["not_answered"], 16);
    assert_eq!(failed["would_have_passed"], false);
    holds_no_text(&failed);
    // The same profile and set asked again from the start, now answered right: it passes, and
    // the failed report is kept as the one before.
    drop(q);
    let rig2 = Rig { service: Service::start(answers(None)), ..rig };
    let text = fs::read_to_string(&rig2.models).unwrap();
    let old = text.lines().find(|l| l.starts_with("endpoint")).unwrap().to_owned();
    spud_store::fs::write_private_file_atomic(&rig2.models, text.replace(&old, &format!("endpoint = \"{}\"", rig2.service.endpoint)).as_bytes())
        .unwrap();
    let mut q = Qualifier::open(&Options { restart: true, ..rig2.options() }, &site, (T0 + t + 4000) as f64).unwrap();
    let (last, _) = run(&rig2, &mut q, t + 4000, 60);
    assert!(matches!(last, Step::Done(ref j) if j.state == State::Passed), "{last:?}");
    let passed = rig2.kept(spudd::qualify::LATEST_REPORT).unwrap();
    assert_eq!(passed["run"], "qualifying");
    assert_eq!(passed["totals"]["passed"], 21);
    assert_eq!(passed["would_have_passed"], true);
    assert_ne!(passed["profile_sha256"], failed["profile_sha256"], "another endpoint is another setup");
    let before = rig2.kept(spudd::qualify::PREVIOUS_REPORT).unwrap();
    assert_eq!(before["report_sha256"], failed["report_sha256"]);
}

/// `qualify-model` with an SSH gate refuses to start when the gate's identity file is open to
/// others, as it does for its `known_hosts` file, before any call.
#[test]
fn a_gate_identity_file_others_could_read_refuses_the_start() {
    let rig = rig(answers(None));
    let site = rig.budget(20, "");
    rig.make_state(&site);
    let pins = rig.dir.path().join("gate-known-hosts");
    fs::write(&pins, "192.0.2.20 ssh-ed25519 AAAA\n").unwrap();
    fs::set_permissions(&pins, fs::Permissions::from_mode(0o644)).unwrap();
    let key = rig.dir.path().join("gate-identity");
    fs::write(&key, "synthetic key\n").unwrap();
    let gate = rig.dir.path().join("gate.toml");
    let text = format!("host = \"192.0.2.20\"\nuser = \"spudguard\"\nidentity_file = {key:?}\nknown_hosts_file = {pins:?}\n");
    spud_store::fs::write_private_file_atomic(&gate, text.as_bytes()).unwrap();
    let options = Options { ssh_gate: Some(gate), ..rig.options() };
    for (mode, code) in [(0o644, "gate_identity_readable_by_others"), (0o660, "gate_identity_writable_by_others")] {
        fs::set_permissions(&key, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(Qualifier::open(&options, &site, T0 as f64).err().unwrap().code(), code);
    }
    fs::remove_file(&key).unwrap();
    assert_eq!(Qualifier::open(&options, &site, T0 as f64).err().unwrap().code(), "gate_identity_missing");
    assert_eq!(rig.service.calls(), 0);
}

// ------------------------------------------------------------------------ a busy store

/// Hold the hot queue busy from another connection (an exclusive lock: readers are kept out as
/// well) for `seconds`, longer than the command's three-second busy wait. Returns once it holds.
fn hold_busy(state: &Path, seconds: f64) -> std::thread::JoinHandle<()> {
    let file = state.join("shadow-queue.sqlite");
    let (held, wait) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let conn = spud_store::rusqlite::Connection::open(&file).unwrap();
        conn.busy_timeout(Duration::from_secs(10)).unwrap();
        conn.execute_batch("BEGIN EXCLUSIVE").unwrap();
        held.send(()).unwrap();
        std::thread::sleep(Duration::from_secs_f64(seconds));
        conn.execute_batch("COMMIT").unwrap();
    });
    wait.recv().unwrap();
    handle
}

/// A watch that keeps every store-wait change it is told.
fn watcher() -> (Arc<Mutex<Vec<StoreWait>>>, spudd::qualify::StoreWatch) {
    let seen: Arc<Mutex<Vec<StoreWait>>> = Arc::default();
    let keep = seen.clone();
    (seen, Box::new(move |change| keep.lock().unwrap().push(change)))
}

/// Each change told once a wait: `Waiting` then `Through`, `waits` times.
fn told(seen: &Mutex<Vec<StoreWait>>, waits: usize) {
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), waits * 2, "{seen:?}");
    for pair in seen.chunks(2) {
        assert_eq!(pair[0], StoreWait::Waiting, "{seen:?}");
        assert!(matches!(pair[1], StoreWait::Through { .. }), "{seen:?}");
    }
}

#[test]
fn a_store_busy_past_the_busy_wait_is_waited_out_while_opening_and_waiting_for_the_permit() {
    let rig = rig(answers(None));
    let site = rig.budget(120, "");
    rig.make_state(&site);
    let (seen, watch) = watcher();
    // Busy while the command opens the store: it waits, then opens.
    let held = hold_busy(&rig.state, 4.0);
    let began = std::time::Instant::now();
    let mut q = Qualifier::open_watched(&rig.options(), &site, (T0 + 1) as f64, watch).unwrap();
    assert!(began.elapsed() >= Duration::from_millis(3900), "it waited past the three-second wait");
    held.join().unwrap();
    told(&seen, 1);
    // Waiting for the permit (there is none) while the store is busy: no call, no end.
    assert_eq!(q.step((T0 + 5) as f64).unwrap(), Step::Waiting("permit_missing"));
    let held = hold_busy(&rig.state, 4.5);
    let mut steps = Vec::new();
    for n in 0..20 {
        let step = q.step((T0 + 10 + n) as f64).unwrap();
        steps.push(step.clone());
        if step != Step::Waiting("store_busy") {
            break;
        }
        let pause = q.store_pause();
        assert!(pause >= spudd::qualify::STORE_PAUSE_FIRST && pause <= spudd::qualify::STORE_PAUSE_MOST);
        std::thread::sleep(pause);
    }
    held.join().unwrap();
    assert_eq!(steps.first(), Some(&Step::Waiting("store_busy")), "{steps:?}");
    assert_eq!(steps.last(), Some(&Step::Waiting("permit_missing")), "{steps:?}");
    told(&seen, 2);
    // Progress waits too.
    let held = hold_busy(&rig.state, 3.5);
    assert_eq!(q.progress((T0 + 40) as f64).unwrap().answered, 0);
    held.join().unwrap();
    told(&seen, 3);
    assert_eq!(rig.service.calls(), 0);
    assert_eq!(calls_in(&rig.state, "live_review_calls"), 0, "no call row while the store was busy");
    // Then the run goes on and ends as one never kept waiting.
    let (last, _) = run(&rig, &mut q, 60, 40);
    let Step::Done(judgement) = last else { panic!("not over: {last:?}") };
    assert_eq!(judgement.state, State::Passed, "{judgement:?}");
    assert_eq!((judgement.answered, judgement.right), (21, 21));
    assert_eq!(rig.service.calls(), 21, "one call per case, none repeated");
    assert_eq!(calls_in(&rig.state, "live_review_calls"), 21);
}

#[test]
fn a_store_busy_between_an_answer_and_its_keeping_keeps_the_answer_and_asks_nothing_twice() {
    // The third request finds the store held busy (for longer than the busy wait) the moment
    // the model has answered, before the command can keep the answer.
    let state: Arc<Mutex<Option<PathBuf>>> = Arc::default();
    let holders: Arc<Mutex<Vec<std::thread::JoinHandle<()>>>> = Arc::default();
    let right = answers(None);
    let count = Arc::new(Mutex::new(0usize));
    let (s, h, c) = (state.clone(), holders.clone(), count.clone());
    let rig = rig(Arc::new(move |asked: &serde_json::Value| {
        let mut n = c.lock().unwrap();
        *n += 1;
        if *n == 3 {
            let dir = s.lock().unwrap().clone().unwrap();
            h.lock().unwrap().push(hold_busy(&dir, 4.5));
        }
        right(asked)
    }));
    *state.lock().unwrap() = Some(rig.state.clone());
    let site = rig.budget(120, "");
    rig.make_state(&site);
    let (seen, watch) = watcher();
    let mut q = Qualifier::open_watched(&rig.options(), &site, (T0 + 1) as f64, watch).unwrap();
    let mut t = 1;
    for _ in 0..3 {
        rig.quiet(t);
        assert!(matches!(q.step((T0 + t) as f64).unwrap(), Step::Asked { kept: true, .. }));
        t += 31;
    }
    for held in holders.lock().unwrap().drain(..) {
        held.join().unwrap();
    }
    told(&seen, 1);
    assert_eq!(q.progress((T0 + t) as f64).unwrap().answered, 3, "the third answer was kept");
    // A new process (as after a restart) asks none of the three again.
    drop(q);
    let mut q = Qualifier::open(&rig.options(), &site, (T0 + t) as f64).unwrap();
    let (last, _) = run(&rig, &mut q, t, 40);
    let Step::Done(judgement) = last else { panic!("not over: {last:?}") };
    assert_eq!(judgement.state, State::Passed, "{judgement:?}");
    let requests = rig.service.requests.lock().unwrap();
    assert_eq!(requests.len(), 21, "every case once, none repeated");
    let mut asked = std::collections::BTreeSet::new();
    for r in requests.iter() {
        assert!(asked.insert((r["evidence"].to_string(), r["schema"].to_string())), "asked twice");
    }
    assert_eq!(calls_in(&rig.state, "live_review_calls"), 21);
}


#[test]
fn qualifier_observes_console_budget_changes_before_reserving_a_call() {
    let rig = rig(answers(None));
    let site = rig.budget(30, "[console_changes]\ninbox = \"/example/changes.sqlite\"\n");
    rig.make_state(&site);
    let path = rig.state.join("console-settings.json");
    let limit = |n| {
        let bytes = serde_json::to_vec(&serde_json::json!({"schema": "spudguard.console-settings.v1", "review_max_per_hour": n})).unwrap();
        spud_store::fs::write_private_file_atomic(&path, &bytes).unwrap();
    };
    limit(3);
    let mut q = Qualifier::open(&rig.options(), &site, T0 as f64).unwrap();
    rig.quiet(0);
    assert!(matches!(q.step(T0 as f64).unwrap(), Step::Asked { .. }));
    limit(1);
    rig.quiet(60);
    assert_eq!(q.step((T0 + 60) as f64).unwrap(), Step::Waiting("budget_used"));
    assert_eq!(q.progress((T0 + 60) as f64).unwrap().budget_per_hour, 1);
    spud_store::fs::write_private_file_atomic(&path, b"invalid").unwrap();
    assert_eq!(q.step((T0 + 60) as f64).unwrap_err().code(), "console_overlay_invalid");
    assert_eq!(calls_in(&rig.state, "live_review_calls"), 1);
    limit(30);
    assert_eq!(q.progress((T0 + 60) as f64).unwrap().budget_per_hour, 3);
    assert!(matches!(q.step((T0 + 60) as f64).unwrap(), Step::Asked { .. }));
}
