//! The console's six owner requests end to end, over real HTTP on loopback: a signed-in session
//! with its CSRF token and an admin unlock posts each form; the console writes the request to the
//! change inbox in its one wire format; a running manager takes it and writes its state files;
//! and the pages read it back. Then: a request the manager refused (its switch off) is asked
//! again once the switch is on, and taken; the charts' figures of an empty and of a busy state;
//! and the opt-in bridges, off by default and wired by the console's settings.
//!
//! Everything is synthetic: example names, documentation addresses, no other network.
#![forbid(unsafe_code)]
use spud_console::changes::NOT_SET;
use spud_console::owner_requests::{Line3Target, OwnerRequest};
use spud_proto::types::Timestamp;
use spudd::{
    follow::Start,
    live::{Live, LiveOptions},
    live_console::{Budget, LiveReader},
    site::SiteConfig,
};
use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

/// A secret for line 3's external agent: made up, and never shown.
const SECRET: &str = "whsec-example-0123456789abcdef";

const PACK: &str = "schema = \"spudguard.custom-playbooks.v1\"\npack_name = \"Example site\"\npack_version = 3\n\n[[overrides]]\nscenario_code = \"external_brute_force_no_success\"\nseverity_floor = \"high\"\nline4_yolo_mode = \"human_approval_required\"\n";

fn now_secs() -> i64 {
    i64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()).unwrap()
}

fn private_dir(path: &Path) -> PathBuf {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    path.to_owned()
}

fn private_file(path: &Path, text: &str) -> PathBuf {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    path.to_owned()
}

// ------------------------------------------------------------------------------- the world

/// A manager's state, a console's stores and folders, and the site that joins them.
struct World {
    _dir: tempfile::TempDir,
    root: PathBuf,
    state: PathBuf,
    source: PathBuf,
    inbox: PathBuf,
    keys: PathBuf,
    /// The manager's time when it was first opened (the wall clock, as the console's).
    t0: i64,
    alerts: usize,
    active_site: std::cell::Cell<Option<&'static SiteConfig>>,
}

impl World {
    fn new() -> Self {
        let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let root = dir.path().to_owned();
        let state = private_dir(&root.join("shadow-manager-e2e"));
        let source = root.join("alerts.json");
        fs::write(&source, "").unwrap();
        let console = private_dir(&root.join("console"));
        private_dir(&root.join("admin"));
        let keys = private_dir(&root.join("model-keys"));
        World { _dir: dir, root, state, source, inbox: console.join("console-changes.sqlite"), keys, t0: now_secs(), alerts: 0, active_site: Default::default() }
    }

    /// The example site with every request of the console allowed, but quiet hours only when
    /// `quiet` says so.
    fn site(&self, quiet: bool) -> &'static SiteConfig {
        let text = format!(
            "{}\n[console_changes]\ninbox = {:?}\nmodel_keys_dir = {:?}\nallow_playbook_packs = true\nallow_quiet_hours = {quiet}\n\
             allow_external_models = true\nallow_console_exports_and_verify = true\n\
             allow_blackbox_spot_audit = true\nallow_resource_tuning = true\n\
             allow_line3_agent = true\nallow_ops_announcements = true\nallow_routine_drafts = true\n",
            spudd::site::testing::EXAMPLE_TOML,
            self.inbox,
            self.keys,
        );
        Box::leak(Box::new(SiteConfig::from_toml_str(&text).unwrap()))
    }

    fn open(&self, site: &'static SiteConfig, at: i64) -> Live<'static> {
        self.active_site.set(Some(site));
        let options = LiveOptions {
            source: self.source.clone(),
            review: None,
            publication: Default::default(),
            state: self.state.clone(),
            start: Start::Beginning,
            hot_seconds: 21_600,
            headroom_events: 256,
            seal_batch_records: 3,
            pressure: None,
        };
        Live::open(options, site, site.collector_id(), Timestamp::from_secs(at).unwrap()).unwrap()
    }

    /// One new alert in the alert file, read in: a case in the hot queue.
    fn alert(&mut self, live: &mut Live<'_>, at: i64) {
        let line = serde_json::json!({"timestamp": at, "agent": {"id": "123", "name": "example.test"},
            "rule": {"id": format!("1006{:02}", self.alerts), "level": 7, "description": "Synthetic signal"}, "data": {}});
        let mut file = fs::OpenOptions::new().append(true).open(&self.source).unwrap();
        writeln!(file, "{line}").unwrap();
        file.sync_all().unwrap();
        self.alerts += 1;
        live.poll(Timestamp::from_secs(at).unwrap()).unwrap();
    }

    fn reader(&self) -> LiveReader {
        LiveReader::open(&self.state, Budget::default()).unwrap().with_site(self.active_site.get().unwrap())
    }

    fn queue(&self) -> spud_store::Db {
        spud_store::open_ro(&spud_store::DbPath::new(self.state.join("shadow-queue.sqlite")).unwrap(), &spud_store::OpenOptions::read_only()).unwrap()
    }

    /// (setting, outcome) of each request the manager took, in order.
    fn outcomes(&self) -> Vec<(String, String)> {
        let db = self.queue();
        let mut s = db.prepare("SELECT setting,outcome FROM manager_console_changes ORDER BY seq").unwrap();
        s.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(Result::unwrap).collect()
    }

    /// The ids of the cases in the hot queue.
    fn cases(&self) -> Vec<String> {
        let db = self.queue();
        let mut s = db.prepare("SELECT id FROM events ORDER BY created").unwrap();
        s.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
    }

    /// The requests in the change inbox: (setting, old value, new value), in order.
    fn asked(&self) -> Vec<(String, String, String)> {
        let db = spud_store::open_ro(&spud_store::DbPath::new(&self.inbox).unwrap(), &spud_store::OpenOptions::read_only()).unwrap();
        let mut s = db.prepare("SELECT setting,old_value,new_value FROM changes ORDER BY seq").unwrap();
        s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap().map(Result::unwrap).collect()
    }

    /// The console's settings file, with `extra` after sign-in and the admin key; and the admin
    /// key itself.
    fn console_config(&self, extra: &str) -> (PathBuf, spud_console::server::Config, String) {
        let token_file = private_file(&self.root.join("console-token"), &"t".repeat(43));
        let key_file = self.root.join("admin/admin.key");
        let _ = fs::remove_file(&key_file);
        let key = spud_console::admin::init_key(Some(&key_file), false, spud_console::admin::KeySource::Generate).unwrap();
        let key = key.lines().map(str::trim).find(|l| l.len() >= 16 && !l.contains(' ')).unwrap().to_owned();
        let text = format!(
            "bind = \"127.0.0.1:8080\"\ntoken_file = {token_file:?}\noperator_store = {:?}\nchange_inbox = {:?}\n\
             admin_key_file = {key_file:?}\nmodel_keys_dir = {:?}\n{extra}",
            self.root.join("console/operator.sqlite"),
            self.inbox,
            self.keys,
        );
        let path = private_file(&self.root.join("console.toml"), &text);
        let cfg = spud_console::server::Config::load(&path).unwrap();
        spudd::live_console::prepare_console_folders(Some(&self.state), cfg.sign_in().as_ref()).unwrap();
        (path, cfg, key)
    }
}

// ----------------------------------------------------------------------------------- HTTP

struct Console {
    addr: SocketAddr,
    clock: Arc<AtomicU64>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Console {
    /// Served by the function `spudd console` serves with, as `settings` says.
    fn start(reader: LiveReader, now: f64, settings: spud_console::server::Config) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let clock = Arc::new(AtomicU64::new(now.to_bits()));
        let (stop, wait) = tokio::sync::oneshot::channel::<()>();
        let served_clock = clock.clone();
        let thread = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let clock: spud_console::api::Clock = Arc::new(move || f64::from_bits(served_clock.load(Ordering::SeqCst)));
                let wait = async {
                    let _ = wait.await;
                };
                spudd::live_console::serve_configured(reader, "t".repeat(43), listener, clock, &settings, wait).await.unwrap();
            });
        });
        Console { addr, clock, stop: Some(stop), thread: Some(thread) }
    }

    fn set_now(&self, now: f64) {
        self.clock.store(now.to_bits(), Ordering::SeqCst);
    }

    fn origin(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn get(&self, path: &str, cookie: &str) -> (u16, String, String) {
        send(self.addr, "GET", path, &[("Cookie", cookie)], "")
    }

    fn post(&self, path: &str, cookie: &str, fields: &[(&str, &str)]) -> (u16, String, String) {
        let origin = self.origin();
        let headers = [("Cookie", cookie), ("Origin", origin.as_str()), ("Content-Type", "application/x-www-form-urlencoded"), ("Sec-Fetch-Site", "same-origin")];
        send(self.addr, "POST", path, &headers, &form(fields))
    }

    /// Signed in with a ticket from the manager's machine, and unlocked with the admin key: the
    /// cookie and the CSRF token.
    fn sign_in_and_unlock(&self, config: &Path, key: &str) -> (String, String) {
        let at = f64::from_bits(self.clock.load(Ordering::SeqCst));
        let ticket = spudd::live_console::mint_ticket(config, Arc::new(move || at)).unwrap().clone();
        let origin = self.origin();
        let headers = [("Origin", origin.as_str()), ("Content-Type", "application/x-www-form-urlencoded"), ("Sec-Fetch-Site", "same-origin")];
        let (status, head, _) = send(self.addr, "POST", "/sign-in", &headers, &format!("ticket={ticket}"));
        assert_eq!(status, 303, "{head}");
        let cookie = head
            .lines()
            .find_map(|l| l.strip_prefix("set-cookie: ").or_else(|| l.strip_prefix("Set-Cookie: ")))
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let csrf = hidden(&self.get("/settings", &cookie).2, "csrf");
        let (status, head, body) = self.post("/settings/unlock", &cookie, &[("csrf", &csrf), ("method", "admin_key"), ("key", key), ("back", "models")]);
        assert_eq!(status, 303, "{head}{body}");
        (cookie, csrf)
    }
}

impl Drop for Console {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn form(fields: &[(&str, &str)]) -> String {
    let encode = |s: &str| {
        s.bytes()
            .map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
            .collect::<String>()
    };
    fields.iter().map(|(k, v)| format!("{}={}", encode(k), encode(v))).collect::<Vec<_>>().join("&")
}

/// The value of the first hidden field `name` of a page.
fn hidden(page: &str, name: &str) -> String {
    let at = page.find(&format!("name=\"{name}\" value=\"")).unwrap_or_else(|| panic!("no {name} in {page}")) + name.len() + 15;
    page[at..at + page[at..].find('"').unwrap()].to_owned()
}

/// One request; the status, the head and the body.
fn send(addr: SocketAddr, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    stream.write_all(head.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").map(|(h, b)| (h.to_owned(), b.to_owned())).unwrap_or_default();
    (status, head, body)
}

fn rid(n: u32) -> String {
    format!("00000000-0000-4000-8000-{n:012}")
}

fn seen_other(reply: &(u16, String, String)) -> bool {
    reply.0 == 303
}

// ------------------------------------------------------------------------------ the tests

#[test]
fn each_desk_setting_goes_from_a_form_through_the_inbox_and_the_manager_to_its_state_and_back() {
    let mut w = World::new();
    let t0 = w.t0;
    let mut live = w.open(w.site(false), t0);
    w.alert(&mut live, t0 + 1);
    live.upkeep(Timestamp::from_secs(t0 + 2).unwrap()).unwrap();
    let case = w.cases().pop().expect("a case in the hot queue");
    let (config, cfg, key) = w.console_config("allow_line3_agent_probe = true\n");
    let console = Console::start(w.reader(), (t0 + 3) as f64, cfg);
    let (cookie, csrf) = console.sign_in_and_unlock(&config, &key);
    let c = ("csrf", csrf.as_str());

    // The six forms, each under its own request id. Quiet hours' switch is off at the manager.
    fn quiet<'a>(c: (&'a str, &'a str), id: &'a str) -> Vec<(&'a str, &'a str)> {
        vec![c, ("request_id", id), ("state", "on"), ("start", "22:00"), ("end", "07:00"), ("wake_on_high", "on")]
    }
    let ids: Vec<String> = (1..=12).map(rid).collect();
    let posts: Vec<(&str, Vec<(&str, &str)>)> = vec![
        ("/settings/quiet-hours", quiet(c, &ids[0])),
        ("/settings/away", vec![c, ("request_id", &ids[1]), ("state", "on"), ("hours", "24"), ("note", "at the coast")]),
        ("/settings/maintenance", vec![c, ("request_id", &ids[2]), ("state", "on"), ("minutes", "10"), ("machine", "node-a"), ("note", "new disk")]),
        (
            "/models/line3/apply",
            vec![
                c,
                ("request_id", &ids[3]),
                ("kind", "external_agent"),
                ("connector", "webhook"),
                ("url", "https://hooks.example.test/spud"),
                ("auth", "hmac"),
                ("per_hour", "12"),
                ("secret", SECRET),
            ],
        ),
        ("/playbooks/apply", vec![c, ("request_id", &ids[4]), ("action", "apply"), ("format", "toml"), ("pack", PACK)]),
    ];
    for (path, fields) in &posts {
        let reply = console.post(path, &cookie, fields);
        assert!(seen_other(&reply), "{path}: {} {}", reply.0, reply.2);
    }
    let draft_path = format!("/cases/{case}/routine-draft");
    let reply = console.post(&draft_path, &cookie, &[c, ("request_id", &ids[5]), ("note", "the nightly backup job")]);
    assert_eq!(reply.0, 200, "{}", reply.2);
    // In the one wire format, and nothing asked before: every old value is the console's "not set".
    let asked = w.asked();
    assert_eq!(asked.len(), 6);
    for (setting, old, new) in &asked {
        assert_eq!(old, NOT_SET, "{setting}");
        let read = OwnerRequest::parse(setting, new).unwrap_or_else(|| panic!("{setting}: {new}"));
        assert_eq!(read.code().as_deref(), Some(new.as_str()));
        assert!(!new.contains(SECRET));
    }

    // The manager takes them, one each time round its loop.
    for n in 0..6 {
        live.upkeep(Timestamp::from_secs(t0 + 5 + n).unwrap()).unwrap();
    }
    let outcomes = w.outcomes();
    assert_eq!(
        outcomes,
        [
            ("notifications.quiet_hours", "refused:quiet_hours_off"),
            ("ops.away_mode", "applied"),
            ("ops.maintenance_window", "applied"),
            ("models.line3_agent", "applied"),
            ("playbooks.custom_pack", "applied"),
            ("routine.draft", "applied"),
        ]
        .map(|(s, o)| (s.to_owned(), o.to_owned()))
    );
    // And its state says so.
    let kept = spudd::console_changes::extensions::read_state(&w.state).unwrap().unwrap();
    assert!(kept.quiet_hours.is_none() && kept.custom_pack.as_ref().is_some_and(|p| p.pack_name == "Example site"));
    assert!(matches!(&kept.line3_agent, Some(spud_ai::escalation::Line3TargetMode::ExternalAgentWebhook(a)) if a.url == "https://hooks.example.test/spud" && a.max_per_hour == 12));
    assert_eq!(kept.execution_authority, "none");
    let away = fs::read_to_string(w.state.join(spudd::announce_away::FILE)).unwrap();
    // Taken in the manager's second round, at t0 + 6: away for 24 hours from then.
    assert!(away.contains(&format!("\"until\":{}", t0 + 6 + 24 * 3600)) && away.contains("at the coast"), "{away}");
    // "node-a" is the first label of agent 002's name in the site's enrollment table.
    let restart = fs::read_to_string(w.state.join(spudd::announce_restart::FILE)).unwrap();
    assert!(restart.contains("\"002\"") && restart.contains("new disk"), "{restart}");
    let drafts = spudd::console_changes::extensions::read_drafts(&w.state).unwrap();
    assert_eq!(drafts.len(), 1);
    let draft = &drafts[0];
    assert_eq!((draft.case_id.as_str(), draft.note.as_str(), draft.status.as_str()), (case.as_str(), "the nightly backup job", "pending_admin_review"));
    // Its machine and rule were read from the case's event in the hot queue.
    assert!(draft.rule.starts_with("1006") && !draft.host.is_empty() && draft.host != spudd::console_changes::extensions::DRAFT_HOST_UNKNOWN, "{draft:?}");
    for file in [fs::read_to_string(w.state.join(spudd::console_changes::extensions::FILE)).unwrap(), away, restart] {
        assert!(!file.contains(SECRET));
    }

    // The pages read it back: what line 3 asks, with the digest of its secret and never the secret.
    let models = console.get("/models", &cookie).2;
    assert!(models.contains("hooks.example.test") && !models.contains(SECRET), "{models}");
    let settings = console.get("/settings", &cookie).2;
    assert!(settings.contains("away for 24 hours"), "{settings}");
    let playbooks = console.get("/playbooks", &cookie).2;
    assert!(playbooks.contains("Example site"), "{playbooks}");

    // What is in force is the old value of the next request, and the same again is nothing to change.
    console.set_now((t0 + 12) as f64);
    let reply = console.post("/models/line3/apply", &cookie, &[c, ("request_id", &ids[6]), ("kind", "external_agent"), ("connector", "webhook"), ("url", "https://hooks.example.test/spud"), ("auth", "hmac"), ("per_hour", "12")]);
    assert!(reply.0 == 400 && reply.2.contains("Nothing to change."), "{} {}", reply.0, reply.2);

    // Quiet hours were refused, its switch off: the same asked again is still "nothing to change"
    // only while that manager does not say what is in force. It does, so the old value is "not
    // set" and not the refused request, and once the switch is on the request is taken.
    live.close(Timestamp::from_secs(t0 + 13).unwrap()).unwrap();
    let mut live = w.open(w.site(true), t0 + 14);
    live.upkeep(Timestamp::from_secs(t0 + 15).unwrap()).unwrap();
    let reply = console.post("/settings/quiet-hours", &cookie, &quiet(c, &ids[7]));
    assert!(seen_other(&reply), "{} {}", reply.0, reply.2);
    let last = w.asked().pop().unwrap();
    assert_eq!((last.0.as_str(), last.1.as_str()), ("notifications.quiet_hours", NOT_SET));
    live.upkeep(Timestamp::from_secs(t0 + 16).unwrap()).unwrap();
    assert_eq!(w.outcomes().last().unwrap(), &("notifications.quiet_hours".to_owned(), "applied".to_owned()));
    let quiet_in_force = spudd::console_changes::extensions::read_state(&w.state).unwrap().unwrap().quiet_hours.unwrap();
    assert_eq!((quiet_in_force.start_utc_minute, quiet_in_force.end_utc_minute, quiet_in_force.wake_on_critical), (1320, 420, true));
    // In force now: the same again is nothing to change, and "off" names it as its old value.
    let reply = console.post("/settings/quiet-hours", &cookie, &quiet(c, &ids[8]));
    assert!(reply.0 == 400 && reply.2.contains("Nothing to change."), "{} {}", reply.0, reply.2);
    assert!(seen_other(&console.post("/settings/quiet-hours", &cookie, &[c, ("request_id", &ids[9]), ("state", "off")])));
    let last = w.asked().pop().unwrap();
    assert_eq!((last.1, last.2), (asked[0].2.clone(), r#"{"on":false}"#.to_owned()));
    live.upkeep(Timestamp::from_secs(t0 + 17).unwrap()).unwrap();
    assert_eq!(w.outcomes().last().unwrap().1, "applied");
    // The agent bridge reads line 3's choice from the manager's state.
    let bridges = spudd::live_console::ui_bridges(&w.reader(), &spud_console::server::Config::load(&config).unwrap()).unwrap();
    assert!(matches!(bridges.agent_link.as_ref().unwrap().current(), Some(Line3Target::External(a)) if a.per_hour == 12));
    live.close(Timestamp::from_secs(t0 + 18).unwrap()).unwrap();
}

#[test]
fn the_charts_figures_are_not_known_where_nothing_was_counted_and_count_what_is_there() {
    use spud_console::live::{DASH_ALERT_PERIODS, DASH_DAYS};
    let mut w = World::new();
    let t0 = w.t0;
    // A state without a hot queue is not read at all.
    assert_eq!(LiveReader::open(&w.state, Budget::default()).err().map(|e| e.code()), Some("db_missing"));
    let mut live = w.open(w.site(true), t0);
    live.upkeep(Timestamp::from_secs(t0 + 1).unwrap()).unwrap();
    // Its queue gone after the console opened it: nothing is known, and nothing is shown as zero.
    live.close(Timestamp::from_secs(t0 + 1).unwrap()).unwrap();
    let reader = w.reader();
    let queue = w.state.join("shadow-queue.sqlite");
    fs::rename(&queue, w.root.join("queue-aside")).unwrap();
    assert_eq!(reader.dash_at((t0 + 1) as f64), spud_console::live::DashFigures::default());
    fs::rename(w.root.join("queue-aside"), &queue).unwrap();
    let mut live = w.open(w.site(true), t0 + 1);
    // An empty hot queue: no alerts in any period; no verdicts, without a reviewer to count them;
    // never connections or sensors' load, which this manager does not count.
    let quiet = reader.dash_at((t0 + 2) as f64);
    assert_eq!(quiet.alerts_by_period, Some(vec![0; DASH_ALERT_PERIODS]));
    assert_eq!(quiet.verdict_week, None);
    assert_eq!((quiet.connections_by_hour, quiet.connections_by_type, quiet.machine_load), (None, None, None));
    // Three alerts now; the verdicts the reviewer counted on two days.
    for n in 0..3 {
        w.alert(&mut live, t0 + 3 + n);
    }
    live.upkeep(Timestamp::from_secs(t0 + 6).unwrap()).unwrap();
    let today = t0.div_euclid(86_400);
    {
        let db = spud_store::open_rw(&spud_store::DbPath::new(w.state.join("shadow-queue.sqlite")).unwrap(), &spud_store::OpenOptions::python_shared()).unwrap();
        db.execute_batch("CREATE TABLE IF NOT EXISTS manager_review_days(day INTEGER NOT NULL, name TEXT NOT NULL, value INTEGER NOT NULL, PRIMARY KEY(day,name))").unwrap();
        for (day, name, value) in [
            (today, "verdict.expected_activity", 5),
            (today, "verdict.needs_review", 2),
            (today, "verdict.suspicious", 1),
            (today, "verdict.insufficient_evidence", 1),
            (today, "outcome.timeout", 2),
            (today, "outcome.verdict", 9),
            (today, "calls", 11),
            (today - 3, "verdict.expected_activity", 4),
            (today - 7, "verdict.expected_activity", 99),
        ] {
            db.execute("INSERT INTO manager_review_days(day,name,value) VALUES(?1,?2,?3)", spud_store::rusqlite::params![day, name, value]).unwrap();
        }
    }
    let busy = w.reader().dash_at((t0 + 7) as f64);
    let alerts = busy.alerts_by_period.clone().unwrap();
    assert_eq!(alerts.len(), DASH_ALERT_PERIODS);
    assert_eq!((alerts.iter().sum::<u64>(), *alerts.last().unwrap()), (3, 3), "{alerts:?}");
    let week = busy.verdict_week.clone().unwrap();
    assert_eq!(week.len(), DASH_DAYS);
    let last = week.last().unwrap();
    // A verdict of too little evidence and an answer that never came are both "no answer", never routine.
    assert_eq!((last.routine, last.look, last.suspicious, last.no_answer), (5, 2, 1, 3));
    assert_eq!(week[DASH_DAYS - 4].routine, 4);
    assert_eq!(week.iter().map(|d| d.routine).sum::<u64>(), 9, "a day before the week is not in it");
    // The figures pass the console's own check whole, and the Overview draws them.
    assert_eq!(busy.clone().checked(), busy);
    live.close(Timestamp::from_secs(t0 + 8).unwrap()).unwrap();
}

#[test]
fn the_opt_in_bridges_are_off_unless_the_settings_name_them_and_then_they_are_wired() {
    let mut w = World::new();
    let t0 = w.t0;
    let mut live = w.open(w.site(true), t0);
    w.alert(&mut live, t0 + 1);
    live.upkeep(Timestamp::from_secs(t0 + 2).unwrap()).unwrap();
    let case = w.cases().pop().unwrap();
    // None named: none wired, but the folder for packs is the folder of model keys.
    let (_, plain, _) = w.console_config("");
    let off = spudd::live_console::ui_bridges(&w.reader(), &plain).unwrap();
    assert!(off.oauth.is_none() && off.agent_link.is_none() && off.notify_test.is_none() && off.case_export.is_none() && off.backup_verify.is_none());
    assert!(off.sensor_gateway.is_none() && !off.preview);
    assert_eq!(off.playbooks_dir.as_deref(), Some(w.keys.as_path()));

    // Each named.
    let providers = private_file(&w.root.join("oauth-providers.toml"), "");
    let notify = private_file(&w.root.join("notify.toml"), "");
    let backups = private_dir(&w.root.join("backups"));
    let pin = "ab".repeat(32);
    let extra = format!(
        "oauth_providers_file = {providers:?}\nallow_external_models = true\nallow_line3_agent_probe = true\nnotify_config_file = {notify:?}\n\
         allow_case_export = true\nbackup_dir = {backups:?}\nsensor_gateway_host = \"gateway.example.test\"\nsensor_gateway_port = 8443\n\
         sensor_gateway_key_sha256 = \"{pin}\"\n"
    );
    let (config, cfg, key) = w.console_config(&extra);
    cfg.outside(&w.state).unwrap();
    let on = spudd::live_console::ui_bridges(&w.reader(), &cfg).unwrap();
    let gateway = on.sensor_gateway.clone().unwrap();
    assert_eq!((gateway.host.as_str(), gateway.port, gateway.key_sha256.as_str()), ("gateway.example.test", 8443, pin.as_str()));
    // The built-in providers, none signed in; PKCE now starts cleanly in paste mode with zero
    // network traffic (and can be disconnected immediately).
    let oauth = on.oauth.clone().unwrap();
    let listed = oauth.providers();
    assert!(!listed.is_empty() && listed.iter().all(|p| !p.connected && p.pending.is_none()));
    if let Some(pkce) = listed.iter().find(|p| p.flow == spud_console::bridges::OAuthFlow::Pkce) {
        let pending = oauth.start(&pkce.id).unwrap();
        assert!(pending.verification_uri.starts_with("https://") && pending.user_code.is_none());
        oauth.disconnect(&pkce.id).unwrap();
    }
    // Nothing is in force of line 3: the site's own second model.
    assert_eq!(on.agent_link.as_ref().unwrap().current(), Some(Line3Target::SecondModel));
    // Trying an agent without its secret is refused before anything is made or sent.
    let probe = spud_console::bridges::AgentLinkProbe {
        connector: spud_console::owner_requests::Connector::Webhook,
        url: "https://hooks.example.test/spud".to_owned(),
        auth: spud_console::owner_requests::AgentAuth::Hmac,
        secret: None,
    };
    let tried = on.agent_link.as_ref().unwrap().test(&probe);
    assert_eq!((tried.reachable, tried.status, tried.error_code.as_deref()), (false, None, Some("line3_secret_missing")));
    assert_eq!(fs::read_dir(&w.keys).unwrap().count(), 0, "no probe folder or key file is left or made");
    // An empty backup folder: the check says why it could not be done, and knows no facts.
    let checked = on.backup_verify.as_ref().unwrap().verify();
    assert!(!checked.ok && checked.error_code.is_some(), "{checked:?}");
    assert_eq!(on.backup_verify.as_ref().unwrap().facts(), None);

    // Over HTTP: the case's sanitized document, and the gateway on a new sensor's sheet.
    let console = Console::start(w.reader(), (t0 + 3) as f64, cfg);
    let (cookie, _) = console.sign_in_and_unlock(&config, &key);
    let (status, head, body) = console.get(&format!("/cases/{case}/export.json"), &cookie);
    assert_eq!(status, 200, "{head}{body}");
    let document: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(document.is_object() && !body.contains("example.test\""), "{body}");
    let models = console.get("/models", &cookie).2;
    assert!(models.contains(&listed[0].name), "{models}");

    // Refused at load: one of a pair without the other, a partial gateway, a relative path, or a
    // bridge's file inside the manager's state.
    for bad in [
        "allow_external_models = true\n".to_owned(),
        format!("oauth_providers_file = {providers:?}\n"),
        "sensor_gateway_host = \"gateway.example.test\"\nsensor_gateway_port = 8443\n".to_owned(),
        format!("sensor_gateway_host = \"gateway example\"\nsensor_gateway_port = 8443\nsensor_gateway_key_sha256 = \"{pin}\"\n"),
        "backup_dir = \"backups\"\n".to_owned(),
        "notify_config_file = \"/example/../notify.toml\"\n".to_owned(),
    ] {
        let path = private_file(&w.root.join("bad.toml"), &format!("bind = \"127.0.0.1:8080\"\ntoken_file = \"/example/token\"\noperator_store = \"/example/console/operator.sqlite\"\n{bad}"));
        assert!(spud_console::server::Config::load(&path).is_err(), "{bad}");
    }
    let inside = private_file(&w.root.join("inside.toml"), &format!("bind = \"127.0.0.1:8080\"\ntoken_file = \"/example/token\"\noperator_store = \"/example/console/operator.sqlite\"\nbackup_dir = {:?}\n", w.state.join("backups")));
    let inside = spud_console::server::Config::load(&inside).unwrap();
    assert!(inside.outside(&w.state).is_err());
    // Without a sign-in, no bridge.
    let alone = private_file(&w.root.join("alone.toml"), "bind = \"127.0.0.1:8080\"\ntoken_file = \"/example/token\"\nallow_case_export = true\n");
    assert!(spud_console::server::Config::load(&alone).is_err());
    drop(console);
    live.close(Timestamp::from_secs(t0 + 4).unwrap()).unwrap();
}

/// Line 3's choice as a manager of an earlier build kept it, which this one does not take at
/// start: a model of another family, with no model of line 2 known to check it against.
fn keep_line3_model(w: &World) {
    use spudd::console_changes::extensions::{ExtensionState, FILE, SCHEMA};
    let state = ExtensionState {
        schema: SCHEMA.into(),
        seq: 0,
        execution_authority: "none".into(),
        line3_agent: Some(spud_ai::escalation::Line3TargetMode::DistinctFamilyModel { model_id: "gpt-oss-120b".into(), family: "gpt-oss".into() }),
        ..ExtensionState::default()
    };
    let path = w.state.join(FILE);
    fs::write(&path, spud_proto::canonical::to_vec_serialize(&state).unwrap()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
}

/// The manager's health record, read and written back as `change` makes it (as a manager of an
/// earlier build would have written it).
fn edit_health(w: &World, change: impl FnOnce(&mut serde_json::Value)) {
    let path = w.state.join("health.json");
    let mut health: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    change(&mut health);
    private_file(&path, &serde_json::to_string(&health).unwrap());
}

#[test]
fn resource_forms_save_only_valid_unlocked_current_plans_and_leave_the_runtime_alone() {
    use spud_proto::host_resources::{ResourcePreset, ThreadMode};
    let w = World::new();
    let t0 = w.t0;
    let mut live = w.open(w.site(true), t0);
    live.upkeep(Timestamp::from_secs(t0 + 1).unwrap()).unwrap();
    edit_health(&w, |h| {
        h["agent_devices"] = serde_json::json!({"silent_after_seconds":300, "named":[{
            "name":"node-a.example.test", "agent_id":"002", "silent_seconds":1, "delivered":true,
            "health":{"rss_bytes":18_432_000,"cpu_millicores":125}
        }]});
    });
    let file = w.state.join(spud_store::HOST_RESOURCES_FILENAME);
    let path = "/settings/resources";
    let (config, cfg, key) = w.console_config("allow_resource_tuning = true\n");
    let console = Console::start(w.reader(), (t0 + 2) as f64, cfg);
    let (cookie, csrf) = console.sign_in_and_unlock(&config, &key);
    let get = |page| console.get(page, &cookie).2;
    let settings = get("/settings");
    assert!(settings.contains("Separately enabled controls") && !settings.contains(spud_console::live::READ_ONLY));
    assert!(settings.contains("Save custom plan") && settings.contains("Save fleet defaults"));
    assert!(settings.contains("1 worker") && settings.contains("single-threaded"));
    let c = ("csrf", csrf.as_str());
    let first = hidden(&settings, "revision");
    let rev = ("revision", first.as_str());
    let post = |fields: &[(&str, &str)]| console.post(path, &cookie, fields);
    let preset = [c, rev, ("scope", "preset"), ("preset", "balanced")];
    assert_eq!(post(&preset[1..]).0, 403);
    assert_eq!(post(&[c, rev, ("scope", "preset"), ("preset", "balanced"), ("threads", "2")]).0, 400);
    assert_eq!(post(&[c, rev, ("scope", "reset"), ("machine_id", "a..b")]).0, 400);
    assert_eq!(post(&[c, rev, ("scope", "program"), ("threads", "65"), ("cpu_cores", "1"),
        ("memory_budget_mib", "512"), ("max_blocking_threads", "4")]).0, 400);
    assert!(!file.exists());

    let plan = || spud_store::load_host_resources(&file).unwrap().unwrap();
    assert_eq!(post(&preset).0, 303);
    assert_eq!(plan().program_host.preset, ResourcePreset::Balanced);
    assert_eq!(post(&preset).0, 409, "an old tab cannot overwrite a newer plan");
    let saved = get("/settings");
    assert!(saved.contains("Different plan") && saved.contains("1 worker") && saved.contains("Balanced"));
    assert!(saved.contains("SPUDD_WORKER_THREADS=4") && saved.contains("MemoryMax=512M"));
    let revision = |page| hidden(&get(page), "revision");
    assert_eq!(post(&[c, ("revision", &revision("/settings")), ("scope", "program"), ("threads", "auto"),
        ("memory_budget_mib", "1024"), ("cpu_cores", "2.5"), ("max_blocking_threads", "12")]).0, 303);
    let host = plan().program_host;
    assert_eq!((host.preset, host.threads), (ResourcePreset::Custom, ThreadMode::Auto));
    assert_eq!((host.memory_budget_mib, host.cpu_cores, host.max_blocking_threads), (1024, 2.5, 12));
    let fleet = |ceiling: &str| post(&[c, ("revision", &revision("/settings")), ("scope", "fleet"),
        ("ram_target_mb", "36"), ("ram_ceiling_mb", ceiling), ("cpu_cores", "0.75"),
        ("blackbox_max_mib", "2048"), ("worker_threads", "1")]);
    assert_eq!(fleet("35").0, 400);
    assert_eq!(fleet("44").0, 303);
    let before = get("/machines");
    for shown in ["Edit sensor budget", "Fleet Defaults", "18.43 MB / 36 MB target", "0.125 cores / 0.75 cores",
        "MemoryMax=44000000", "max_bytes = 2147483648", "name=\"machine_id\" value=\"002\""] {
        assert!(before.contains(shown), "{shown}");
    }
    assert!(!before.contains("Reset to fleet defaults"));
    let change = |cpu: &str| post(&[c, ("revision", &hidden(&before, "revision")), ("scope", "sensor"), ("machine_id", "002"),
        ("ram_target_mb", "128"), ("ram_ceiling_mb", "160"), ("cpu_cores", cpu), ("blackbox_max_mib", "10240"), ("worker_threads", "2")]);
    assert_eq!(change("NaN").0, 400);
    assert_eq!(change("1.5").0, 303);
    assert_eq!(plan().program_host, host);
    assert_eq!(plan().effective_sensor_budget("002").ram_target_mb, 128);
    assert_eq!(plan().effective_sensor_budget("003").ram_target_mb, 36);
    let after = get("/machines");
    for shown in ["Custom Override", "128 MB target", "Reset to fleet defaults", "max_bytes = 10737418240", "CPUQuota=150%"] {
        assert!(after.contains(shown), "{shown}");
    }
    assert_eq!(post(&[c, ("revision", &hidden(&after, "revision")), ("scope", "reset"), ("machine_id", "002")]).0, 303);
    assert!(plan().sensors.is_empty());
    assert_eq!(plan().effective_sensor_budget("002").ram_target_mb, 36);
    assert!(get("/machines").contains("Fleet Defaults"));
    // Restarting the manager with a different site must also close an
    // already running console's forms. A stale open tab cannot save either.
    let old_fleet = revision("/settings");
    let policy_file = w.state.join(spudd::settings_snapshot::SETTINGS_FILE);
    let old_snapshot = fs::read_to_string(&policy_file).unwrap();
    let mismatch = w.site(false);
    let settings = spud_console::server::Config::load(&config).unwrap();
    assert!(spudd::live_console::ui_bridges(&w.reader().with_site(mismatch), &settings).unwrap().host_resources.is_none());
    let other = spudd::settings_snapshot::snapshot(mismatch, &Default::default());
    spudd::settings_snapshot::Keeper::new(&w.state, other).keep((t0 + 2) as f64);
    let original = fs::read(&file).unwrap();
    assert!(!get("/settings").contains("Save preset"));
    assert_eq!(post(&[c, ("revision", &old_fleet), ("scope", "preset"), ("preset", "lightweight")]).0, 409);
    assert_eq!(fs::read(&file).unwrap(), original);
    private_file(&policy_file, &old_snapshot);
    // Corruption is neither a default profile nor a plan a browser can overwrite.
    private_file(&file, "{");
    let broken = get("/settings");
    assert!(broken.contains("Resource plan unavailable") && !broken.contains("Save preset"));
    assert_eq!(post(&preset).0, 503);
    assert_eq!(fs::read(&file).unwrap(), b"{");
    drop(console);
    live.close(Timestamp::from_secs(t0 + 3).unwrap()).unwrap();
}

#[test]
fn an_item_not_taken_at_start_and_replaced_from_the_console_is_shown_in_force_and_can_be_replaced_again() {
    let mut w = World::new();
    let t0 = w.t0;
    let mut live = w.open(w.site(false), t0);
    w.alert(&mut live, t0 + 1);
    live.close(Timestamp::from_secs(t0 + 1).unwrap()).unwrap();
    keep_line3_model(&w);
    let mut live = w.open(w.site(false), t0 + 1);
    live.upkeep(Timestamp::from_secs(t0 + 2).unwrap()).unwrap();
    let health = |w: &World| -> serde_json::Value { serde_json::from_slice(&fs::read(w.state.join("health.json")).unwrap()).unwrap() };
    assert_eq!(health(&w)["console_changes"]["extensions"]["ignored_at_start"], serde_json::json!(["line3_agent"]));
    let (config, cfg, key) = w.console_config("allow_line3_agent_probe = true\nallow_case_export = true\n");
    let bridges = spudd::live_console::ui_bridges(&w.reader(), &cfg).unwrap();
    let link = bridges.agent_link.clone().unwrap();
    assert_eq!(link.current(), Some(Line3Target::SecondModel));
    let console = Console::start(w.reader(), (t0 + 3) as f64, cfg);
    let (cookie, csrf) = console.sign_in_and_unlock(&config, &key);
    let c = ("csrf", csrf.as_str());
    let agent = |id: &str, per_hour: &str| {
        let fields = [c, ("request_id", id), ("kind", "external_agent"), ("connector", "webhook"), ("url", "https://hooks.example.test/spud"), ("auth", "hmac"), ("per_hour", per_hour), ("secret", SECRET)];
        console.post("/models/line3/apply", &cookie, &fields)
    };

    // The owner chooses an external agent: its old value "not set", taken.
    assert!(seen_other(&agent(&rid(1), "12")));
    assert_eq!(w.asked().pop().unwrap().1, NOT_SET);
    live.upkeep(Timestamp::from_secs(t0 + 4).unwrap()).unwrap();
    assert_eq!(w.outcomes().last().unwrap().1, "applied");
    // In force, and said so: no longer left out, and the agent is what the console shows.
    let extensions = health(&w)["console_changes"]["extensions"].clone();
    assert_eq!((extensions["line3_agent"].as_str(), &extensions["ignored_at_start"]), (Some("external_agent_webhook"), &serde_json::json!([])));
    assert!(matches!(link.current(), Some(Line3Target::External(a)) if a.per_hour == 12));

    // A record that still lists it as left out, beside its being in force (an earlier build's):
    // what is in force wins, and the next request names it as its old value.
    edit_health(&w, |h| h["console_changes"]["extensions"]["ignored_at_start"] = serde_json::json!(["line3_agent"]));
    assert!(matches!(link.current(), Some(Line3Target::External(a)) if a.per_hour == 12));
    console.set_now((t0 + 5) as f64);
    assert!(seen_other(&agent(&rid(2), "6")));
    let asked = w.asked();
    assert_eq!(asked.last().unwrap().1, asked[0].2, "the old value is the agent in force");
    live.upkeep(Timestamp::from_secs(t0 + 6).unwrap()).unwrap();
    assert_eq!(w.outcomes().last().unwrap().1, "applied");
    assert!(matches!(link.current(), Some(Line3Target::External(a)) if a.per_hour == 6));

    // And turned off: the site's own second model again.
    console.set_now((t0 + 7) as f64);
    assert!(seen_other(&console.post("/models/line3/apply", &cookie, &[c, ("request_id", &rid(3)), ("kind", "second_model")])));
    let asked = w.asked();
    assert_eq!(asked.last().unwrap().1, asked[1].2);
    live.upkeep(Timestamp::from_secs(t0 + 8).unwrap()).unwrap();
    assert_eq!(w.outcomes().iter().map(|(_, o)| o.as_str()).collect::<Vec<_>>(), ["applied", "applied", "applied"]);
    assert_eq!(link.current(), Some(Line3Target::SecondModel));
    assert!(spudd::console_changes::extensions::read_state(&w.state).unwrap().unwrap().line3_agent.is_none());

    // A case's export within the reader's budget: with no time to hold a read, none is made.
    let case = w.cases().pop().unwrap();
    assert!(bridges.case_export.as_ref().unwrap().export(&case).unwrap().is_some());
    let hurried = LiveReader::open(&w.state, Budget { wait: Duration::from_millis(200), hold: Duration::ZERO })
        .unwrap()
        .with_site(w.active_site.get().unwrap());
    let got = spudd::live_console::ui_bridges(&hurried, &spud_console::server::Config::load(&config).unwrap())
        .unwrap().case_export.unwrap().export(&case);
    assert_eq!(got.map(|_| ()).map_err(|e| e.0), Err(spudd::live_console::READ_OUT_OF_TIME));
    drop(console);
    live.close(Timestamp::from_secs(t0 + 9).unwrap()).unwrap();
}
