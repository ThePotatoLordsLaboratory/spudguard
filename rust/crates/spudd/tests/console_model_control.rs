//! The models and the layers changed from the console (`[console_changes]`, admin settings), end
//! to end: requests written with the console's own inbox code, a manager that takes them, and
//! fake model services on loopback (no other network). Times are the manager's own (`at`).
#![forbid(unsafe_code)]
use spud_console::admin::{AdminAuth, Method, key_sha256, save_model_key};
use spud_console::changes::{BIG_MODEL, BIG_PER_HOUR, ChangeInbox, FRONT_MODEL, LINE1_GUARD, MODELS_PAUSED, NewChange, PLAYBOOKS, SECOND_MODEL};
use spud_console::live::{LiveReading, LiveSource};
use spud_console::model_control::{CustomModel, ModelControl, Selection, Slot, SlotNow};
use spud_proto::types::Timestamp;
use spudd::{
    follow::Start,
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
/// A key no file but its own may hold.
const KEY: &str = "sk-synthetic-0123456789abcdef";
/// Another one, of another model.
const OTHER_KEY: &str = "sk-another-0123456789abcdef";

fn at(offset: i64) -> Timestamp {
    Timestamp::from_secs(T0 + offset).unwrap()
}

// ------------------------------------------------------------------------------ the service

#[derive(Clone)]
enum Reply {
    /// Answer with this verdict.
    Verdict(serde_json::Value),
}

#[derive(Clone)]
struct Service {
    endpoint: String,
    requests: Arc<Mutex<Vec<serde_json::Value>>>,
    reply: Arc<Mutex<Reply>>,
    /// The `Authorization` header of each request, or nothing.
    keys: Arc<Mutex<Vec<String>>>,
}

impl Service {
    fn start(reply: Reply) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
        let service = Service { endpoint, requests: Arc::default(), reply: Arc::new(Mutex::new(reply)), keys: Arc::default() };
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
                            let key = headers.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("authorization")));
                            shared.keys.lock().unwrap().push(key.map_or(String::new(), |(_, v)| v.trim().to_owned()));
                            break serde_json::from_slice::<serde_json::Value>(&data[split + 4..split + 4 + size]).ok();
                        }
                    }
                };
                let Some(body) = body else { continue };
                shared.requests.lock().unwrap().push(body);
                let reply = shared.reply.lock().unwrap().clone();
                let content = match reply {
                    Reply::Verdict(v) => v.to_string(),
                };
                let answer = serde_json::json!({"choices":[{"index":0,"finish_reason":"stop",
                    "message":{"role":"assistant","content":content}}]});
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
}

fn verdict(disposition: &str, confidence: &str) -> serde_json::Value {
    serde_json::json!({"type":"verdict","disposition":disposition,"confidence":confidence,"abstain":false,
        "primary_evidence":["E1"],"context_evidence":[],"uncertainty":[],
        "summary":"Synthetic review.","execution":"none"})
}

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

fn queue(state: &Path) -> spud_store::Db {
    spud_store::open_ro(
        &spud_store::DbPath::new(state.join("shadow-queue.sqlite")).unwrap(),
        &spud_store::OpenOptions::read_only(),
    )
    .unwrap()
}

// ---------------------------------------------------------------------------------- the rig

fn private_dir(path: &Path) -> PathBuf {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    path.to_owned()
}

/// What [`Rig::answers`] finds, of each line.
type Answers = (Vec<(String, i64)>, Vec<(String, String)>);

struct Rig {
    dir: tempfile::TempDir,
    service: Service,
    config: ReviewConfig,
    source: PathBuf,
    state: PathBuf,
    inbox: PathBuf,
    keys: PathBuf,
    permit: PathBuf,
    site: &'static SiteConfig,
    requests: u32,
    alerts: usize,
    /// The manager time (offset from `T0`) the last pass ended at: a request is asked then, as
    /// the console would date it, under an unlock held around it.
    asked_at: std::cell::Cell<i64>,
}

const ALL: &str = "allow_model_changes = true\nallow_ai_layer_toggles = true\n";

impl Rig {
    /// A qualified model file for the fake service, with `more` profiles after it, and a site
    /// that asks it; `review` adds to `[review]` and after it, `changes` to `[console_changes]`
    /// (`KEYS` in it is the key directory).
    fn new(more: &[&str], review: &str, changes: &str) -> Self {
        use spud_ai::profiles::{Config, Fixture, Mode, Qualifications, evaluate_with};
        let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let service = Service::start(Reply::Verdict(verdict("expected_activity", "high")));
        let profile = |id: &str| {
            format!(
                "[[profiles]]\nid = \"{id}\"\nroles = [\"investigate\"]\ntransport = \"http\"\nendpoint = \"{}\"\n\
                 context_tokens = 32768\noutput_tokens = 640\ntokenizer = \"conservative\"\nprompt_format = \"chat\"\n\
                 constrained_json = true\nconcurrency = 1\ntimeout_seconds = 5\nconnect_timeout_seconds = 1\n",
                service.endpoint
            )
        };
        let ids: Vec<&str> = std::iter::once("site-model").chain(more.iter().copied()).collect();
        let mut text = format!("[fallback]\ninvestigate = {ids:?}\n");
        ids.iter().for_each(|id| text.push_str(&profile(id)));
        let mut config = Config::parse(&text).unwrap();
        let fixtures = [Fixture {
            messages: vec![spud_ai::budget::Message::user("Synthetic qualification")],
            scope: spud_ai::verdict::VerdictScope { seed_id: "E1".into(), observed: ["E1".into()].into(), aliases: None, ..Default::default() },
            expected: "needs_review".into(),
        }];
        let mut receipts = Qualifications::default();
        let reply = serde_json::to_vec(&verdict("needs_review", "medium")).unwrap();
        let answer = |_: &Fixture| Ok(spud_proto::strict::parse(&reply, &Default::default()).unwrap());
        let set = evaluate_with(&config.profiles[0], &fixtures, answer, &mut receipts).unwrap();
        config.profiles[0].mode = Mode::Active;
        let models = dir.path().join("models.toml");
        spud_store::fs::write_private_file_atomic(&models, toml::to_string(&config).unwrap().as_bytes()).unwrap();
        let qualifications = dir.path().join("receipts.json");
        receipts.save(&qualifications).unwrap();
        let state = private_dir(&dir.path().join("shadow-manager-test"));
        let source = dir.path().join("alerts.json");
        fs::write(&source, "").unwrap();
        let inbox = private_dir(&dir.path().join("console")).join("console-changes.sqlite");
        let keys = private_dir(&dir.path().join("model-keys"));
        let permit = dir.path().join("model-permit.json");
        let site = SiteConfig::from_toml_str(&format!(
            "{}\n[review]\nmax_per_hour = 20\npermit_file = {permit:?}\n{review}\n[console_changes]\ninbox = {inbox:?}\n{}",
            spudd::site::testing::EXAMPLE_TOML,
            changes.replace("KEYS", keys.to_str().unwrap()),
        ))
        .unwrap();
        Rig {
            config: ReviewConfig {
                models,
                ssh_gate: None,
                qualifications: Some(qualifications),
                fixture_set: set,
                budget: Budget { spacing_seconds: 1, max_per_hour: 20, max_wait_seconds: 900 },
            },
            dir,
            service,
            source,
            state,
            inbox,
            keys,
            permit,
            site: Box::leak(Box::new(site)),
            requests: 0,
            alerts: 0,
            asked_at: std::cell::Cell::new(0),
        }
    }

    fn open(&self, offset: i64) -> Live<'static> {
        let options = LiveOptions {
            source: self.source.clone(),
            review: Some(self.config.clone()),
            publication: Default::default(),
            state: self.state.clone(),
            start: Start::Beginning,
            hot_seconds: 21_600,
            headroom_events: 256,
            seal_batch_records: 3,
            pressure: None,
        };
        Live::open(options, self.site, self.site.collector_id(), at(offset)).unwrap()
    }

    /// A good permit at manager time `offset`: quiet for ten minutes.
    fn quiet(&self, offset: i64) {
        let _ = fs::remove_file(&self.permit);
        let text = format!(r#"{{"schema":"spudguard.model-permit.v1","state":"quiet","quiet_since":{}}}"#, T0 + offset - 600);
        fs::write(&self.permit, text).unwrap();
        fs::set_permissions(&self.permit, fs::Permissions::from_mode(0o644)).unwrap();
        let file = fs::OpenOptions::new().write(true).open(&self.permit).unwrap();
        file.set_modified(UNIX_EPOCH + Duration::from_secs(u64::try_from(T0 + offset).unwrap())).unwrap();
    }

    /// `n` upkeeps from `offset`, 40 seconds apart, each call collected at once. The time after.
    fn pass(&self, live: &mut Live<'_>, offset: i64, n: i64) -> i64 {
        for i in 0..n {
            let t = offset + i * 40;
            self.quiet(t);
            live.upkeep(at(t)).unwrap();
            live.finish_review(at(t)).unwrap();
        }
        self.asked_at.set(offset + n * 40);
        offset + n * 40
    }

    /// One new case in the alert file, read in.
    fn case(&mut self, live: &mut Live<'_>, offset: i64) {
        append(&self.source, &alert_lines(&[7], self.alerts));
        self.alerts += 1;
        live.poll(at(offset)).unwrap();
    }

    fn change(&mut self, setting: &str, old: &str, new: &str) -> NewChange {
        self.requests += 1;
        NewChange {
            setting: setting.into(),
            old_value: old.into(),
            new_value: new.into(),
            request_id: format!("00000000-0000-4000-8000-{:012}", self.requests),
        }
    }

    /// The console writes a request made under an admin unlock.
    fn ask(&mut self, setting: &str, old: &str, new: &str) {
        let c = self.change(setting, old, new);
        let (asked, auth) = self.unlocked_now();
        ChangeInbox::open(&self.inbox).unwrap().record_unlocked(&c, "operator", asked as f64, &auth).unwrap();
    }

    /// The time a request is asked now, and the unlock it is asked under: held from ten seconds
    /// before it, for 810 seconds, by a sign-in made then. The manager takes it at its next pass.
    fn unlocked_now(&self) -> (i64, AdminAuth) {
        let asked = T0 + self.asked_at.get();
        let auth = AdminAuth {
            method: Method::AdminKey,
            unlocked_at: asked - 10,
            expires: asked + 800,
            unlock_id: spud_console::admin::SAMPLE_UNLOCK_ID.into(),
            signed_in_at: asked - 10,
        };
        (asked, auth)
    }

    /// A custom model at `service`, its key kept as the console would.
    fn custom(&self, slot: Slot, endpoint: &str, key: Option<&str>) -> String {
        let key_sha256 = key.map(|k| save_model_key(&self.keys, slot, k).unwrap().sha256);
        Selection::Custom(CustomModel {
            endpoint: endpoint.into(),
            model: "example/model-1".into(),
            key_sha256,
            plain_http: false,
            allow_external: false,
        })
        .code()
    }

    /// The names of the key files, all an hour old from now on.
    fn aged_keys(&self) -> Vec<String> {
        let mut names = Vec::new();
        for entry in fs::read_dir(&self.keys).unwrap() {
            let entry = entry.unwrap();
            let file = fs::OpenOptions::new().write(true).open(entry.path()).unwrap();
            file.set_modified(std::time::SystemTime::now() - Duration::from_secs(3600)).unwrap();
            names.push(entry.file_name().into_string().unwrap());
        }
        names.sort();
        names
    }

    /// Each request's outcome, in order.
    fn outcomes(&self) -> Vec<String> {
        let db = queue(&self.state);
        let mut s = db.prepare("SELECT outcome FROM manager_console_changes ORDER BY seq").unwrap();
        s.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
    }

    /// (disposition, advice) of each answer, and (state, reason) of each case's result.
    fn answers(&self) -> Answers {
        let db = queue(&self.state);
        let advice: bool = db
            .query_row("SELECT count(*)>0 FROM pragma_table_info('manager_reviews') WHERE name='advice'", [], |r| r.get(0))
            .unwrap();
        let column = if advice { "coalesce(advice,0)" } else { "0" };
        let mut s = db.prepare(&format!("SELECT coalesce(disposition,outcome),{column} FROM manager_reviews ORDER BY asked_at,rowid")).unwrap();
        let answers = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(Result::unwrap).collect();
        let mut s = db.prepare("SELECT state,result FROM events WHERE result IS NOT NULL ORDER BY created,id").unwrap();
        let rows = s.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).unwrap().map(Result::unwrap);
        let cases = rows
            .map(|(state, result)| {
                let result: serde_json::Value = serde_json::from_str(&result).unwrap();
                (state, result["reason"].as_str().unwrap_or("").to_owned())
            })
            .collect();
        (answers, cases)
    }

    /// What the console's own reader finds.
    fn control(&self) -> ModelControl {
        let reader = spudd::live_console::LiveReader::open(&self.state, Default::default()).unwrap();
        match reader.model_control() {
            LiveReading::Available(c) => c,
            other => panic!("{other:?}"),
        }
    }

    fn slot(&self, slot: Slot) -> SlotNow {
        self.control().slot(slot).unwrap().clone()
    }
}

fn skips(live: &Live<'_>, offset: i64, code: &str) -> u64 {
    live.health(at(offset)).unwrap()["review"]["skips_since_start"][code].as_u64().unwrap_or(0)
}

/// Every file under `dir` that holds `text`.
fn holding(dir: &Path, text: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(holding(&path, text));
        } else if fs::read(&path).unwrap().windows(text.len()).any(|w| w == text.as_bytes()) {
            found.push(path);
        }
    }
    found
}

// -------------------------------------------------------------------------------- the tests

/// While the models are paused no call is made and no case waits for one; asked again, they are.
#[test]
fn paused_models_are_asked_nothing_and_no_case_waits() {
    let mut rig = Rig::new(&[], "", ALL);
    let mut live = rig.open(0);
    let t = rig.pass(&mut live, 1, 1);
    assert!(!rig.control().paused.on && rig.control().paused.available);
    rig.ask(MODELS_PAUSED, "off", "on");
    let t = rig.pass(&mut live, t, 1);
    for n in 0..3 {
        rig.case(&mut live, t + n);
    }
    let t = rig.pass(&mut live, t + 5, 6);
    assert_eq!(rig.service.calls(), 0, "nothing asked");
    assert!(skips(&live, t, "ai_paused") >= 5);
    assert_eq!(rig.outcomes(), ["applied"]);
    let (answers, cases) = rig.answers();
    assert!(answers.is_empty());
    assert_eq!(cases.len(), 3, "each case ended as without a model");
    assert!(cases.iter().all(|(state, _)| state == "incomplete"), "{cases:?}");
    let control = rig.control();
    assert!(control.paused.on);
    assert_eq!(control.paused.last.unwrap().outcome, "applied");
    // A restart keeps it.
    live.close(at(t)).unwrap();
    let mut live = rig.open(t + 1);
    rig.case(&mut live, t + 2);
    let t = rig.pass(&mut live, t + 10, 3);
    assert_eq!(rig.service.calls(), 0);
    rig.ask(MODELS_PAUSED, "on", "off");
    let t = rig.pass(&mut live, t, 1);
    rig.case(&mut live, t);
    let t = rig.pass(&mut live, t, 5);
    assert_eq!(rig.service.calls(), 1, "asked again");
    assert_eq!(rig.outcomes(), ["applied", "applied"]);
    assert_eq!(live.health(at(t)).unwrap()["console_changes"]["in_force"]["models_paused"], serde_json::Value::Null);
    live.close(at(t)).unwrap();
}

/// A qualified profile stays qualified; one that did not pass gives advice only; the site's own
/// comes back. Without `allow_model_changes` a file with two is refused, as it always was.
#[test]
fn a_profile_that_did_not_pass_gives_advice_only_and_the_site_s_own_comes_back() {
    let mut rig = Rig::new(&["other-model"], "", ALL);
    let mut live = rig.open(0);
    let mut t = rig.pass(&mut live, 1, 2);
    let control = rig.control();
    let listed: Vec<(&str, bool)> = control.profiles.iter().map(|p| (p.id.as_str(), p.qualified)).collect();
    assert_eq!(listed, [("site-model", true), ("other-model", false)]);
    assert!(control.profiles.iter().all(|p| p.slots == [Slot::Second]));
    let second = rig.slot(Slot::Second);
    assert_eq!((second.mode.as_str(), second.model.as_deref()), ("qualified", Some("site-model")));
    // Each in turn: the profile, what its answers are, and how the case it was asked about ended.
    for (old, new, mode, advice, reason) in [
        ("default", "profile:other-model", "advice", 1, "shadow_no_model"),
        ("profile:other-model", "profile:site-model", "qualified", 0, "live_validated_verdict"),
        ("profile:site-model", "profile:other-model", "advice", 1, "shadow_no_model"),
        ("profile:other-model", "default", "qualified", 0, "live_validated_verdict"),
    ] {
        rig.ask(SECOND_MODEL, old, new);
        t = rig.pass(&mut live, t, 1);
        rig.case(&mut live, t);
        t = rig.pass(&mut live, t + 5, 5);
        let second = rig.slot(Slot::Second);
        assert_eq!((second.mode.as_str(), second.selection.as_str()), (mode, new));
        assert_eq!(second.qualified(), advice == 0);
        let (answers, cases) = rig.answers();
        assert_eq!(answers.last().unwrap(), &("expected_activity".to_owned(), advice), "{new}");
        assert_eq!(cases.last().unwrap().1, reason, "{new}");
    }
    assert_eq!(rig.outcomes(), ["applied"; 4]);
    // A profile the file has not, and one for another place.
    rig.ask(SECOND_MODEL, "default", "profile:no-such-model");
    t = rig.pass(&mut live, t, 1);
    assert_eq!(rig.outcomes().last().unwrap(), "refused:profile_not_usable");
    live.close(at(t)).unwrap();

    let rig = Rig::new(&["other-model"], "", "");
    let live = rig.open(0);
    let h = live.health(at(1)).unwrap()["review"].clone();
    assert_eq!((h["state"].as_str(), h["fault"].as_str()), (Some("fault"), Some("model_settings_invalid")));
}

/// A model named by its address gives advice only, whatever it answers; its key goes to it and
/// to no file, record or page but the key's own.
#[test]
fn a_custom_model_gives_advice_only_and_its_key_is_kept_nowhere_else() {
    let mut rig = Rig::new(&[], "", &format!("{ALL}model_keys_dir = \"KEYS\"\n"));
    let other = Service::start(Reply::Verdict(verdict("suspicious", "high")));
    let mut live = rig.open(0);
    let t = rig.pass(&mut live, 1, 2);
    let code = rig.custom(Slot::Second, &other.endpoint, Some(KEY));
    assert!(!code.contains(KEY));
    rig.ask(SECOND_MODEL, "default", &code);
    let t = rig.pass(&mut live, t, 1);
    rig.case(&mut live, t);
    let t = rig.pass(&mut live, t + 5, 5);
    assert_eq!((rig.service.calls(), other.calls()), (0, 1));
    assert_eq!(rig.outcomes(), ["applied"]);
    assert_eq!(*other.keys.lock().unwrap(), [format!("Bearer {KEY}")]);
    let sent = other.requests.lock().unwrap()[0].to_string();
    assert!(sent.contains("\"model\":\"example/model-1\"") && !sent.contains(KEY));
    // Its answer is a record; the case ended as without a model.
    let (answers, cases) = rig.answers();
    assert_eq!(answers, [("suspicious".to_owned(), 1)]);
    assert_eq!(cases, [("incomplete".to_owned(), "shadow_no_model".to_owned())]);
    let h = live.health(at(t)).unwrap();
    assert_eq!((h["review"]["mode"].as_str(), h["review"]["qualified"].as_bool()), (Some("advice"), Some(false)));
    assert_eq!(h["console_changes"]["in_force"]["second_model"], "custom");
    let second = rig.slot(Slot::Second);
    assert_eq!((second.mode.as_str(), second.model.as_deref()), ("advice", Some("example/model-1")));
    assert_eq!(second.endpoint.as_deref(), Some(other.endpoint.as_str()));
    assert!(second.key_set);
    let digest = key_sha256(KEY);
    assert_eq!(second.key_sha256_prefix.as_deref(), Some(&digest[..8]));
    // The key itself is in its own owner-only file and nowhere else.
    let file = rig.keys.join(format!("second-{digest}.key"));
    assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o7777, 0o600);
    assert!(!h.to_string().contains(KEY));
    live.close(at(t)).unwrap();
    assert_eq!(holding(rig.dir.path(), KEY), std::slice::from_ref(&file));

    // Another key in the file: at the next start the model is not asked, and neither is another.
    fs::write(&file, OTHER_KEY).unwrap();
    let mut live = rig.open(t + 1);
    rig.case(&mut live, t + 2);
    let t = rig.pass(&mut live, t + 10, 2);
    let h = live.health(at(t)).unwrap()["review"].clone();
    assert_eq!((h["fault"].as_str(), h["fault_detail"].as_str()), (Some("model_settings_invalid"), Some("model_key_mismatch")), "{h}");
    assert_eq!((rig.service.calls(), other.calls()), (0, 1));
    assert_eq!(rig.slot(Slot::Second).mode, "off");
    // Back to the site's own.
    rig.ask(SECOND_MODEL, &code, "default");
    let t = rig.pass(&mut live, t, 1);
    rig.case(&mut live, t);
    rig.pass(&mut live, t + 5, 4);
    assert_eq!((rig.service.calls(), other.calls()), (1, 1));
    assert_eq!(rig.slot(Slot::Second).mode, "qualified");
}

/// Everything is refused unless the site file allows it, and a model must hold up before
/// anything is written.
#[test]
fn what_the_site_file_does_not_allow_is_refused_and_so_is_a_model_that_does_not_hold_up() {
    let sha = "ab".repeat(32);
    let code = |endpoint: &str, key: Option<&str>, plain_http: bool, allow_external: bool| {
        Selection::Custom(CustomModel {
            endpoint: endpoint.into(),
            model: "m".into(),
            key_sha256: key.map(str::to_owned),
            plain_http,
            allow_external,
        })
        .code()
    };
    let loopback = "http://127.0.0.1:9/v1";
    let private = format!("http://{}.0.0.1/v1", 10);
    let models = "allow_model_changes = true\n";
    let outside = "allow_model_changes = true\nallow_external_models = true\n";
    let keyed = "allow_model_changes = true\nmodel_keys_dir = \"KEYS\"\n";
    let front = "[review.front]\nmode = \"trial\"\n";
    for (changes, review, setting, old, new, why) in [
        ("", "", MODELS_PAUSED, "off", "on".to_owned(), "model_changes_off"),
        ("", "", SECOND_MODEL, "default", code(loopback, None, false, false), "model_changes_off"),
        ("allow_ai_layer_toggles = true\n", "", MODELS_PAUSED, "off", "on".into(), "model_changes_off"),
        (models, front, LINE1_GUARD, "off", "on".into(), "layer_toggles_off"),
        (models, "", PLAYBOOKS, "off", "on".into(), "layer_toggles_off"),
        (ALL, "", LINE1_GUARD, "off", "on".into(), "not_on"),
        (models, "", FRONT_MODEL, "default", code(loopback, None, false, false), "not_on"),
        (models, "", BIG_MODEL, "default", code(loopback, None, false, false), "not_on"),
        (models, "", MODELS_PAUSED, "on", "off".into(), "stale"),
        (models, "", SECOND_MODEL, "profile:other", "default".into(), "stale"),
        (models, front, FRONT_MODEL, "default", "profile:site-model".into(), "profile_not_usable"),
        (models, "", SECOND_MODEL, "default", code("https://models.example.com/v1", None, false, true), "external_models_off"),
        (models, "", SECOND_MODEL, "default", code(loopback, Some(&sha), false, false), "model_keys_off"),
        (keyed, "", SECOND_MODEL, "default", code(loopback, Some(&sha), false, false), "key_mismatch"),
        (models, "", SECOND_MODEL, "default", code("https://models.example.com/v1", None, false, false), "endpoint_refused"),
        (models, "", SECOND_MODEL, "default", code(&private, None, false, false), "endpoint_refused"),
        (outside, "", SECOND_MODEL, "default", code("https://169.254.169.254/v1", None, false, true), "endpoint_refused"),
        (outside, "", SECOND_MODEL, "default", code("https://localhost/v1", None, false, true), "endpoint_refused"),
        (outside, "", SECOND_MODEL, "default", code("http://models.example.com/v1", None, true, true), "endpoint_refused"),
    ] {
        let mut rig = Rig::new(&[], review, changes);
        let mut live = rig.open(0);
        let t = rig.pass(&mut live, 1, 1);
        rig.ask(setting, old, &new);
        rig.pass(&mut live, t, 1);
        assert_eq!(rig.outcomes(), [format!("refused:{why}")], "{setting} {new}");
        assert!(!rig.state.join("console-settings.json").exists(), "{why}: nothing is written");
        assert_eq!(rig.slot(Slot::Second).selection, "default");
    }
}

/// A request the console did not write under an unlock, or under one that was over, is refused
/// by the manager too, though its chain holds.
#[test]
fn a_request_without_a_live_unlock_is_refused_by_the_manager_itself() {
    use spud_proto::{Value, canonical, digest::operator_audit_hash};
    let mut rig = Rig::new(&[], "", ALL);
    let mut live = rig.open(0);
    let t = rig.pass(&mut live, 1, 1);
    let c = rig.change(MODELS_PAUSED, "off", "on");
    assert_eq!(ChangeInbox::open(&rig.inbox).unwrap().record(&c, "operator", T0 as f64).unwrap_err().code(), "admin_unlock_required");
    let auths = [
        None,
        Some((T0 - 901, T0 - 1)),
        // Longer than an unlock lasts (Wave 30B: as long as its session, at most
        // MAX_ADMIN_UNLOCK_SECONDS), and not yet begun.
        Some((T0 - 10, T0 - 10 + spud_console::admin::MAX_ADMIN_UNLOCK_SECONDS + 1)),
        Some((T0 + 10, T0 + 20)),
    ];
    let mut previous = spud_proto::Sha256Hex::zero();
    for (i, auth) in auths.iter().enumerate() {
        let seq = i64::try_from(i).unwrap() + 1;
        let id = format!("00000000-0000-4000-9000-{seq:012}");
        let mut body: spud_proto::Map = [
            ("seq".to_owned(), Value::from(seq)),
            ("at".to_owned(), Value::from(T0)),
            ("actor".to_owned(), Value::from("operator")),
            ("setting".to_owned(), Value::from(MODELS_PAUSED)),
            ("old_value".to_owned(), Value::from("off")),
            ("new_value".to_owned(), Value::from("on")),
            ("request_id".to_owned(), Value::from(id.as_str())),
        ]
        .into_iter()
        .collect();
        if let Some((from, to)) = auth {
            body.insert("admin_auth".into(), AdminAuth { method: Method::Totp, unlocked_at: *from, expires: *to, unlock_id: spud_console::admin::SAMPLE_UNLOCK_ID.into(), signed_in_at: *from }.value());
        }
        let body = Value::Object(body);
        let hash = operator_audit_hash(&body, &previous);
        let db = spud_store::open_rw(&spud_store::DbPath::new(&rig.inbox).unwrap(), &spud_store::OpenOptions::python_shared()).unwrap();
        db.conn()
            .execute(
                "INSERT INTO changes(seq,at,actor,setting,old_value,new_value,request_id,request_sha256,body,previous,hash) \
                 VALUES(?1,?2,'operator',?3,'off','on',?4,?5,?6,?5,?7)",
                spud_store::rusqlite::params![seq, T0, MODELS_PAUSED, id, previous.as_str(), canonical::to_string(&body), hash.as_str()],
            )
            .unwrap();
        previous = hash;
    }
    rig.pass(&mut live, t, 5);
    assert_eq!(rig.outcomes(), ["refused:admin_unlock_required"; 4]);
    assert!(!rig.control().paused.on);
}

/// An unlock the console revoked (locked, signed out, signed out everywhere, the device revoked)
/// before the manager reads the requests under it: a model request and a further request are
/// refused by the manager itself, and nothing changes.
#[test]
fn a_model_or_further_request_under_a_revoked_unlock_is_refused_by_the_manager_itself() {
    use spudd::console_changes::extensions::LINE3_AGENT;
    let mut rig = Rig::new(&[], "", &format!("{ALL}allow_line3_agent = true\n"));
    let mut live = rig.open(0);
    let t = rig.pass(&mut live, 1, 1);
    rig.ask(MODELS_PAUSED, "off", "on");
    ask_further(&mut rig, LINE3_AGENT, r#"{"kind":"second_model"}"#, r#"{"kind":"none"}"#);
    ChangeInbox::open(&rig.inbox).unwrap().revoke_unlocks(&[spud_console::admin::SAMPLE_UNLOCK_ID.into()], T0 + 1).unwrap();
    let t = rig.pass(&mut live, t, 3);
    assert_eq!(rig.outcomes(), ["refused:admin_unlock_revoked"; 2]);
    assert!(!rig.control().paused.on);
    let health = live.health(at(t)).unwrap();
    assert_eq!(health["console_changes"]["extensions"]["line3_agent"], serde_json::Value::Null, "{health}");
}

/// A change still being checked when the manager restarts is put back, and the model with it.
#[test]
fn a_model_still_being_checked_at_a_restart_is_put_back() {
    let mut rig = Rig::new(&[], "", ALL);
    let other = Service::start(Reply::Verdict(verdict("needs_review", "low")));
    let mut live = rig.open(0);
    let t = rig.pass(&mut live, 1, 1);
    let code = rig.custom(Slot::Second, &other.endpoint, None);
    rig.ask(SECOND_MODEL, "default", &code);
    let t = rig.pass(&mut live, t, 1);
    assert_eq!((rig.outcomes().join(""), rig.slot(Slot::Second).mode), ("checking".into(), "advice".into()));
    live.close(at(t)).unwrap();
    let mut live = rig.open(t + 1);
    rig.case(&mut live, t + 2);
    rig.pass(&mut live, t + 10, 3);
    assert_eq!(rig.outcomes(), ["rolled_back:restarted"]);
    assert_eq!((rig.service.calls(), other.calls()), (1, 0));
    let second = rig.slot(Slot::Second);
    assert_eq!((second.selection.as_str(), second.mode.as_str()), ("default", "qualified"));
}

/// A model with a key of its own in the place of another with one, put back for any reason or
/// refused: the first is asked again, with its own key. Each key's file stays until nothing can
/// come back to it, and goes then.
#[test]
fn a_model_put_back_has_its_own_key_and_a_key_goes_once_nothing_can_come_back_to_it() {
    let mut rig = Rig::new(&[], "", &format!("{ALL}model_keys_dir = \"KEYS\"\n"));
    let (one, two) = (Service::start(Reply::Verdict(verdict("needs_review", "low"))), Service::start(Reply::Verdict(verdict("needs_review", "low"))));
    let name = |key: &str| format!("second-{}.key", key_sha256(key));
    let both = || {
        let mut names = vec![name(KEY), name(OTHER_KEY)];
        names.sort();
        names
    };
    let mut live = rig.open(0);
    let t = rig.pass(&mut live, 1, 2);
    let first = rig.custom(Slot::Second, &one.endpoint, Some(KEY));
    rig.ask(SECOND_MODEL, "default", &first);
    let mut t = rig.pass(&mut live, t, 5);
    assert_eq!(rig.outcomes(), ["applied"]);
    let mut asked = 0;
    // The first is asked, with its key, and there is nothing wrong with it.
    let mut first_answers = |rig: &mut Rig, live: &mut Live<'_>, t: i64| {
        rig.case(live, t);
        let t = rig.pass(live, t + 5, 5);
        asked += 1;
        let h = live.health(at(t)).unwrap()["review"].clone();
        assert!(h["fault"].is_null() && h["fault_detail"].is_null(), "{h}");
        assert_eq!(*one.keys.lock().unwrap(), vec![format!("Bearer {KEY}"); asked]);
        let now = rig.slot(Slot::Second);
        assert_eq!((now.selection.as_str(), now.mode.as_str(), now.key_set), (first.as_str(), "advice", true));
        assert_eq!(now.key_sha256_prefix.as_deref(), Some(&key_sha256(KEY)[..8]));
        t
    };
    t = first_answers(&mut rig, &mut live, t);
    for why in ["rolled_back:restarted", "rolled_back:not_settled", "refused:endpoint_refused"] {
        let endpoint = if why.starts_with("refused") { "https://localhost/v1" } else { two.endpoint.as_str() };
        let second = rig.custom(Slot::Second, endpoint, Some(OTHER_KEY));
        rig.ask(SECOND_MODEL, &first, &second);
        t = rig.pass(&mut live, t, 1);
        if why != "refused:endpoint_refused" {
            assert_eq!(rig.outcomes().last().unwrap(), "checking");
            assert_eq!(rig.slot(Slot::Second).selection, second);
            assert!(rig.slot(Slot::Second).key_set);
            // Being checked: no key goes, however old its file is.
            assert_eq!(rig.aged_keys(), both(), "{why}");
        }
        match why {
            "rolled_back:restarted" => {
                live.close(at(t)).unwrap();
                live = rig.open(t + 1);
            }
            "rolled_back:not_settled" => t += 700,
            _ => {}
        }
        t = rig.pass(&mut live, t + 10, 1);
        assert_eq!(rig.outcomes().last().unwrap(), why);
        t = first_answers(&mut rig, &mut live, t);
        // What was put back is gone in time, and what it was put back to stays.
        rig.aged_keys();
        t = rig.pass(&mut live, t, 2);
        assert_eq!(rig.aged_keys(), [name(KEY)], "{why}");
    }
    // After a restart with nothing to do, too.
    live.close(at(t)).unwrap();
    let mut live = rig.open(t + 1);
    let t = first_answers(&mut rig, &mut live, t + 10);
    assert_eq!(two.calls(), 0);
    // The site's own model: the key stays while that is checked, and goes when it is settled.
    rig.ask(SECOND_MODEL, &first, "default");
    let t = rig.pass(&mut live, t, 1);
    assert_eq!((rig.outcomes().last().unwrap().as_str(), rig.aged_keys()), ("checking", vec![name(KEY)]));
    rig.pass(&mut live, t, 6);
    assert_eq!(rig.outcomes().last().unwrap(), "applied");
    assert_eq!(rig.aged_keys(), [] as [String; 0]);
    assert_eq!(rig.slot(Slot::Second).mode, "qualified");
}

/// The two layers go on and off; a guard that tripped is still tripped when it is on again, and
/// its saved state is left as it is.
#[test]
fn the_layers_go_on_and_off_and_a_tripped_guard_stays_tripped() {
    let review = "[review.front]\nmode = \"trial\"\n[ai_layers]\nenable_hybrid_line1_guard = true\n";
    let mut rig = Rig::new(&[], review, ALL);
    let live = rig.open(-2);
    live.close(at(-1)).unwrap();
    // A saved state that cannot be read trips the guard, for good.
    for (name, text) in [(spudd::opt_in_line1_guard::FILE, "not a saved state"), (spudd::opt_in_line1_guard::MARKER, "")] {
        let path = rig.state.join(name);
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut live = rig.open(0);
    let mut t = rig.pass(&mut live, 1, 1);
    let guard = |live: &Live<'_>, t: i64| live.health(at(t)).unwrap()["review_front"]["line1_guard"].clone();
    let playbooks = |live: &Live<'_>, t: i64| live.health(at(t)).unwrap()["review"]["scenario_playbooks"].clone();
    assert_eq!(guard(&live, t)["drift_fallback_active"], true);
    assert!(playbooks(&live, t).is_null());
    rig.ask(LINE1_GUARD, "on", "off");
    rig.ask(PLAYBOOKS, "off", "on");
    t = rig.pass(&mut live, t, 8);
    assert_eq!(rig.outcomes(), ["applied", "applied"]);
    assert!(guard(&live, t).is_null(), "off");
    assert_eq!(playbooks(&live, t)["execution"], "none");
    let control = rig.control();
    assert_eq!((control.line1_guard.on, control.playbooks.on), (false, true));
    rig.ask(LINE1_GUARD, "off", "on");
    rig.ask(PLAYBOOKS, "on", "off");
    t = rig.pass(&mut live, t, 8);
    assert_eq!(guard(&live, t)["drift_fallback_active"], true, "still tripped");
    assert!(playbooks(&live, t).is_null());
    // And over a restart with the guard off and then on.
    rig.ask(LINE1_GUARD, "on", "off");
    t = rig.pass(&mut live, t, 4);
    live.close(at(t)).unwrap();
    let mut live = rig.open(t + 1);
    assert!(guard(&live, t + 1).is_null());
    rig.ask(LINE1_GUARD, "off", "on");
    t = rig.pass(&mut live, t + 10, 4);
    assert_eq!(guard(&live, t)["drift_fallback_active"], true);
    assert_eq!(rig.outcomes(), ["applied"; 6]);
    assert_eq!(fs::read_to_string(rig.state.join(spudd::opt_in_line1_guard::FILE)).unwrap(), "not a saved state");
}

/// The front line and the big model by their addresses: advice, and the big model's budget goes
/// down to nothing by an ordinary change.
#[test]
fn the_other_two_places_take_a_model_too() {
    let review = "[review.front]\nmode = \"trial\"\n[review.action]\nmode = \"trial\"\n";
    let mut rig = Rig::new(&[], review, ALL);
    let other = Service::start(Reply::Verdict(verdict("needs_review", "low")));
    let mut live = rig.open(0);
    let mut t = rig.pass(&mut live, 1, 1);
    assert_eq!((rig.slot(Slot::Front).mode.as_str(), rig.slot(Slot::Big).mode.as_str()), ("off", "off"), "neither is in the models file");
    for (slot, member, id) in [(Slot::Front, "review_front", "custom-front"), (Slot::Big, "review_action", "custom-big")] {
        let code = rig.custom(slot, &other.endpoint, None);
        rig.ask(slot.selection(), "default", &code);
        t = rig.pass(&mut live, t, 5);
        let h = live.health(at(t)).unwrap()[member].clone();
        assert_eq!((h["state"].as_str(), h["model"].as_str()), (Some("on"), Some(id)), "{h}");
        let now = rig.slot(slot);
        assert_eq!((now.mode.as_str(), now.model.as_deref()), ("advice", Some("example/model-1")));
    }
    assert_eq!(rig.slot(Slot::Big).per_hour, Some(20));
    let c = rig.change(BIG_PER_HOUR, "20", "0");
    ChangeInbox::open(&rig.inbox).unwrap().record(&c, "operator", T0 as f64).unwrap();
    t = rig.pass(&mut live, t, 5);
    assert_eq!(rig.outcomes(), ["applied"; 3]);
    assert_eq!((rig.slot(Slot::Big).per_hour, rig.slot(Slot::Second).per_hour), (Some(0), Some(20)));
    let reader = spudd::live_console::LiveReader::open(&rig.state, Default::default()).unwrap();
    let LiveReading::Available(settings) = reader.settings() else { panic!() };
    let big = settings.groups.iter().flat_map(|g| &g.settings).find(|s| s.id == BIG_PER_HOUR).unwrap();
    let change = big.change.as_ref().unwrap();
    // Wave 34B: up to 3,600 an hour, whatever the site file's number (20) is.
    assert_eq!((change.current.as_str(), change.min, change.max), ("0", 0, 3_600));
    // Above it: the console's inbox takes no such request.
    let c = rig.change(BIG_PER_HOUR, "0", "3601");
    assert!(ChangeInbox::open(&rig.inbox).unwrap().record(&c, "operator", T0 as f64).is_err());
    // Above line 2's own number: taken, and not held under it.
    let c = rig.change(BIG_PER_HOUR, "0", "3600");
    ChangeInbox::open(&rig.inbox).unwrap().record(&c, "operator", T0 as f64).unwrap();
    rig.pass(&mut live, t, 5);
    assert_eq!(rig.outcomes().last().unwrap(), "applied");
    assert_eq!((rig.slot(Slot::Big).per_hour, rig.slot(Slot::Second).per_hour), (Some(3_600), Some(20)));
}

/// Without `[console_changes]` nothing of this is in the settings file; with a key directory in
/// the manager's own state it does not start.
#[test]
fn without_the_section_the_settings_file_is_as_before_and_a_key_directory_in_the_state_is_refused() {
    let rig = Rig::new(&[], "", ALL);
    let text = format!("{}\n[review]\nmax_per_hour = 20\npermit_file = {:?}\n", spudd::site::testing::EXAMPLE_TOML, rig.permit);
    let mut plain = Rig { site: Box::leak(Box::new(SiteConfig::from_toml_str(&text).unwrap())), ..rig };
    let mut live = plain.open(0);
    plain.pass(&mut live, 1, 2);
    let file: serde_json::Value = serde_json::from_slice(&fs::read(plain.state.join("settings.json")).unwrap()).unwrap();
    assert!(file.get("model_control").is_none());
    let reader = spudd::live_console::LiveReader::open(&plain.state, Default::default()).unwrap();
    assert!(matches!(reader.model_control(), LiveReading::Unavailable("model_control_not_supplied")));
    live.close(at(100)).unwrap();
    let inside = plain.state.join("keys");
    let text = format!("{text}[console_changes]\ninbox = {:?}\nmodel_keys_dir = {inside:?}\n", plain.inbox);
    plain.site = Box::leak(Box::new(SiteConfig::from_toml_str(&text).unwrap()));
    let options = LiveOptions {
        source: plain.source.clone(),
        review: None,
        publication: Default::default(),
        state: plain.state.clone(),
        start: Start::Beginning,
        hot_seconds: 21_600,
        headroom_events: 256,
        seal_batch_records: 3,
        pressure: None,
    };
    let refused = Live::open(options, plain.site, plain.site.collector_id(), at(200));
    assert_eq!(refused.err().unwrap().code(), "model_keys_dir_in_state");
    for bad in ["model_keys_dir = \"keys\"", "model_keys_dir = \"/srv/../keys\"", "allow_model_changes = 1", "allow_anything = true"] {
        let text = format!("schema=1\n[console_changes]\ninbox=\"/srv/example/c.sqlite\"\n{bad}\n");
        assert!(SiteConfig::from_toml_str(&text).is_err(), "{bad}");
    }
    for bad in ["allow_model_changes = true", "allow_ai_layer_toggles = true", "allow_external_models = true", "model_keys_dir = \"/srv/keys\""] {
        assert!(SiteConfig::from_toml_str(&format!("schema=1\n[console_changes]\n{bad}\n")).is_err(), "{bad} needs an inbox");
    }
}

/// `spudd console-admin-init`: one command for each secret, owner-only, said once, and never over
/// another unasked.
#[test]
fn the_admin_secrets_are_set_up_by_one_command_each() {
    let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let at = |name: &str| dir.path().join(name);
    let cfg = at("console.toml");
    let text = format!(
        "bind = '127.0.0.1:8080'\ntoken_file = {:?}\noperator_store = {:?}\nchange_inbox = {:?}\nadmin_key_file = {:?}\nadmin_totp_file = {:?}\n",
        at("token"), at("operator.sqlite"), at("changes.sqlite"), at("admin/admin.key"), at("admin/totp.secret")
    );
    fs::write(&cfg, text).unwrap();
    let run = |extra: &[&str], typed: &str| {
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_spudd"))
            .arg("console-admin-init")
            .arg("--config")
            .arg(&cfg)
            .args(extra)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // It may have refused, and gone, before it reads.
        let _ = std::io::Write::write_all(&mut child.stdin.take().unwrap(), typed.as_bytes());
        let out = child.wait_with_output().unwrap();
        (out.status.success(), String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap())
    };
    // One of the two, and only one.
    assert!(!run(&[], "").0 && !run(&["--totp", "--admin-key"], "").0 && !at("admin").exists());
    let (ok, said, _) = run(&["--totp", "--qr"], "");
    assert!(ok && said.contains("otpauth://totp/SpudGuard:Admin?secret=") && said.contains("&issuer=SpudGuard&algorithm=SHA1&digits=6&period=30"));
    let secret = fs::read(at("admin/totp.secret")).unwrap();
    let (ok, _, error) = run(&["--totp"], "");
    assert!(!ok && error.contains("admin_file_exists"), "{error}");
    assert_eq!((secret.len(), fs::read(at("admin/totp.secret")).unwrap()), (20, secret.clone()));
    assert!(run(&["--totp", "--force"], "").0 && fs::read(at("admin/totp.secret")).unwrap() != secret);

    let passphrase = "correct horse battery";
    let (ok, said, error) = run(&["--admin-key"], &format!("{passphrase}\n"));
    assert!(ok && !said.contains(passphrase) && !error.contains(passphrase), "{error}");
    let kept = fs::read_to_string(at("admin/admin.key")).unwrap();
    assert!(kept.starts_with("spudguard-admin-key-v1:600000:") && !kept.contains(passphrase));
    let (ok, said, _) = run(&["--admin-key", "--generate", "--force"], "");
    assert!(ok && said.lines().any(|l| l.len() == 32));
    for (name, want) in [("admin", 0o700), ("admin/admin.key", 0o600), ("admin/totp.secret", 0o600)] {
        assert_eq!(fs::metadata(at(name)).unwrap().permissions().mode() & 0o777, want, "{name}");
    }
}

/// A further request (`spudd::console_changes::extensions`), which the console's own inbox code
/// does not write yet: chained into the inbox as it would be, under a live unlock.
fn ask_further(rig: &mut Rig, setting: &str, old: &str, new: &str) {
    use spud_proto::{Value, canonical, digest::operator_audit_hash};
    rig.requests += 1;
    let db = spud_store::open_rw(&spud_store::DbPath::new(&rig.inbox).unwrap(), &spud_store::OpenOptions::python_shared()).unwrap();
    let (seq, previous): (i64, Option<String>) = db
        .conn()
        .query_row("SELECT count(*)+1,(SELECT hash FROM changes ORDER BY seq DESC LIMIT 1) FROM changes", [], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap();
    let previous = previous.map_or_else(spud_proto::Sha256Hex::zero, |h| spud_proto::Sha256Hex::parse(&h).unwrap());
    let id = format!("00000000-0000-4000-a000-{:012}", rig.requests);
    let (asked, auth) = rig.unlocked_now();
    let body: spud_proto::Map = [
        ("seq".to_owned(), Value::from(seq)),
        ("at".to_owned(), Value::from(asked)),
        ("actor".to_owned(), Value::from("operator")),
        ("setting".to_owned(), Value::from(setting)),
        ("old_value".to_owned(), Value::from(old)),
        ("new_value".to_owned(), Value::from(new)),
        ("request_id".to_owned(), Value::from(id.as_str())),
        ("admin_auth".to_owned(), auth.value()),
    ]
    .into_iter()
    .collect();
    let body = Value::Object(body);
    let hash = operator_audit_hash(&body, &previous);
    db.conn()
        .execute(
            "INSERT INTO changes(seq,at,actor,setting,old_value,new_value,request_id,request_sha256,body,previous,hash) \
             VALUES(?1,?2,'operator',?3,?4,?5,?6,?7,?8,?7,?9)",
            spud_store::rusqlite::params![seq, asked, setting, old, new, id, previous.as_str(), canonical::to_string(&body), hash.as_str()],
        )
        .unwrap();
}

/// Line 3's choice as a manager of an earlier build kept it: a model of another family, which the
/// console has no word for (it names line 3 on the site's own second model, or an external agent).
fn keep_line3_model(rig: &Rig, model_id: &str, family: &str) {
    use spudd::console_changes::extensions::{ExtensionState, FILE, SCHEMA};
    let state = ExtensionState {
        schema: SCHEMA.into(),
        seq: 0,
        execution_authority: "none".into(),
        line3_agent: Some(spud_ai::escalation::Line3TargetMode::DistinctFamilyModel { model_id: model_id.into(), family: family.into() }),
        ..ExtensionState::default()
    };
    let path = rig.state.join(FILE);
    fs::write(&path, spud_proto::canonical::to_vec_serialize(&state).unwrap()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
}

/// Line 2's model is the one the console chose for the second line, and line 3's model stays of
/// another family: a switch of line 2 onto line 3's family is refused, and line 3 stays.
#[test]
fn line3_stays_of_another_family_than_the_model_line2_is_switched_to() {
    use spudd::console_changes::extensions::LINE3_AGENT;
    let mut rig = Rig::new(&["qwen3-27b", "gpt-oss-20b"], "", &format!("{ALL}allow_line3_agent = true\n"));
    let mut live = rig.open(0);
    let mut t = rig.pass(&mut live, 1, 2);
    // Line 2 on a qwen model, from the console.
    rig.ask(SECOND_MODEL, "default", "profile:qwen3-27b");
    t = rig.pass(&mut live, t, 1);
    rig.case(&mut live, t);
    t = rig.pass(&mut live, t + 5, 5);
    assert_eq!(rig.outcomes(), ["applied"]);
    // Line 3 is checked against it: not of its family, but of another.
    live.close(at(t)).unwrap();
    keep_line3_model(&rig, "qwq-32b", "qwen");
    let live = rig.open(t + 1);
    let health = live.health(at(t + 2)).unwrap();
    assert_eq!(health["console_changes"]["extensions"]["line3_agent"], serde_json::Value::Null);
    assert_eq!(health["console_changes"]["extensions"]["ignored_at_start"], serde_json::json!(["line3_agent"]));
    live.close(at(t + 3)).unwrap();
    keep_line3_model(&rig, "gpt-oss-120b", "gpt-oss");
    let mut live = rig.open(t + 4);
    t = rig.pass(&mut live, t + 5, 1);
    let health = live.health(at(t)).unwrap();
    assert_eq!(health["console_changes"]["extensions"]["line3_agent"], "distinct_family_model");
    // The console names it as the site's own second model: asking for that again is no change.
    ask_further(&mut rig, LINE3_AGENT, r#"{"kind":"second_model"}"#, r#"{"kind":"second_model"}"#);
    t = rig.pass(&mut live, t, 1);
    assert_eq!(rig.outcomes().last().unwrap(), "refused:stale");
    // Line 2 onto line 3's family: refused, and both stay as they were.
    rig.ask(SECOND_MODEL, "profile:qwen3-27b", "profile:gpt-oss-20b");
    t = rig.pass(&mut live, t, 3);
    assert_eq!(rig.outcomes().last().unwrap(), "refused:line3_same_model_family");
    assert_eq!(rig.slot(Slot::Second).selection, "profile:qwen3-27b");
    let health = live.health(at(t)).unwrap();
    assert_eq!(health["console_changes"]["extensions"]["line3_agent"], "distinct_family_model");
    // After a restart, line 3 is still checked against the console's choice for line 2.
    live.close(at(t)).unwrap();
    let live = rig.open(t + 1);
    let health = live.health(at(t + 2)).unwrap();
    assert_eq!(health["console_changes"]["extensions"]["line3_agent"], "distinct_family_model");
    assert_eq!(health["console_changes"]["extensions"]["ignored_at_start"], serde_json::json!([]));
}

/// Signed-in OAuth accounts saved via console-managed `oauth-apps.toml` appear in `model_control`
/// and can be selected for review lines in advice-only mode; unsigned-in or disabled sites fail
/// closed.
#[test]
fn signed_in_oauth_provider_can_be_selected_for_review_lines_as_advice_only() {
    let oauth_code = spud_console::model_control::Selection::OAuth(spud_console::model_control::OAuthModel {
        provider: "chatgpt".into(),
        model: "gpt-5".into(),
    })
    .code();

    // Without allow_external_models, OAuth selection is refused fail-closed.
    let mut off = Rig::new(&[], "", "allow_model_changes = true\nmodel_keys_dir = \"KEYS\"\n");
    let mut live_off = off.open(0);
    let t = off.pass(&mut live_off, 1, 1);
    off.ask(SECOND_MODEL, "default", &oauth_code);
    off.pass(&mut live_off, t, 1);
    assert_eq!(off.outcomes(), ["refused:external_models_off"]);
    assert!(off.control().oauth_providers.is_empty());
    live_off.close(at(t + 2)).unwrap();

    // With allow_external_models + model_keys_dir: unconfigured -> oauth_not_configured;
    // configured without token -> oauth_not_signed_in; signed in -> listed and opens advice-only.
    let mut rig = Rig::new(&[], "", &format!("{ALL}allow_external_models = true\nmodel_keys_dir = \"KEYS\"\n"));
    let mut live = rig.open(0);
    let t = rig.pass(&mut live, 1, 1);
    rig.ask(SECOND_MODEL, "default", &oauth_code);
    let t = rig.pass(&mut live, t, 1);
    assert_eq!(rig.outcomes(), ["refused:oauth_not_configured"]);

    spud_ai::oauth::OAuthProvidersConfig::save_console_app(
        &rig.keys,
        None,
        spud_ai::oauth::OAuthProviderConfig {
            id: "chatgpt".into(),
            label: None,
            flow: Some(spud_ai::oauth::OAuthFlow::Pkce),
            client_id: Some("oaiapp_example_public_id".into()),
            authorize_url: None,
            device_authorization_url: None,
            token_url: None,
            scopes: Vec::new(),
            api_base: None,
            redirect_uri: None,
            resource: None,
            allowed_verification_hosts: Vec::new(),
            ca_file: None,
        },
    )
    .unwrap();
    rig.ask(SECOND_MODEL, "default", &oauth_code);
    let t = rig.pass(&mut live, t, 1);
    assert_eq!(rig.outcomes().last().unwrap(), "refused:oauth_not_signed_in");
    assert!(rig.control().oauth_providers.is_empty());

    // Write a private 0600 token file (as OAuthTokenStore::save does after PKCE finishes).
    let token_path = rig.keys.join("chatgpt.oauth.json");
    let token_json = serde_json::json!({
        "schema": "spudguard.oauth-token.v1",
        "provider_id": "chatgpt",
        "access_token": "tok_example_value",
        "refresh_token": "ref_example_value",
        "expires_at": T0 + 3600,
        "obtained_at": T0
    });
    fs::write(&token_path, token_json.to_string()).unwrap();
    fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();

    // Snapshot now surfaces the signed-in provider, and selecting it switches line 2 to advice-only.
    let t = rig.pass(&mut live, t, 1);
    let signed_in = rig.control().oauth_providers;
    assert!(signed_in.iter().any(|p| p.id == "chatgpt"), "{signed_in:?}");
    rig.ask(SECOND_MODEL, "default", &oauth_code);
    let t = rig.pass(&mut live, t, 2);
    assert_eq!(rig.outcomes().last().unwrap(), "checking");
    let second = rig.slot(Slot::Second);
    assert_eq!(second.selection, oauth_code);
    assert_eq!(second.mode, "advice");
    assert_eq!(second.model.as_deref(), Some("gpt-5"));
    assert_eq!(second.endpoint.as_deref(), Some("https://api.openai.com/v1"));
    live.close(at(t + 1)).unwrap();
}
