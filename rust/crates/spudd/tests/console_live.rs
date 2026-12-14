//! The operator console over a running live-shadow state: what each page shows, that a stale
//! health record is never shown as live, that sealed cases are found by id through the index, that a
//! locked store is said to be busy and the page still returns quickly, that nothing in the state
//! directory is created or touched, that the manager keeps admitting while pages load, that another
//! build's state still renders, and that authentication is required.
//!
//! Everything is synthetic and on loopback. The state is built with `spudd::live::Live`, the way
//! `tests/live.rs` drives it, and kept open while the console reads it.
#![forbid(unsafe_code)]
use spud_proto::types::Timestamp;
use spudd::{
    follow::Start,
    live::{Live, LiveOptions},
    live_console::{Budget, LiveReader},
    site::SiteConfig,
};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

const UNIFI: &str = include_str!("fixtures/feeds/unifi-cef-v1-ok.json");
const NAS: &str = include_str!("fixtures/feeds/truenas-audit-v1-ok.json");
const T0: i64 = 1_800_000_300;
const HOLD_SECONDS: i64 = 21_600;

fn at(offset: i64) -> Timestamp {
    Timestamp::from_secs(T0 + offset).unwrap()
}
fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn append(path: &Path, lines: &[String]) {
    let mut file = fs::OpenOptions::new().create(true).append(true).open(path).unwrap();
    for line in lines {
        file.write_all(line.trim_end().as_bytes()).unwrap();
        file.write_all(b"\n").unwrap();
    }
    file.sync_all().unwrap();
}
fn fixture_lines() -> Vec<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/shadow/alerts.json");
    fs::read_to_string(path).unwrap().lines().filter(|l| !l.is_empty()).map(str::to_owned).collect()
}
/// A distinct, valid event of a native format: change one occurrence field and recompute the id.
fn distinct(template: &str, n: u64, nas: bool) -> String {
    let mut v = spud_proto::strict::parse(template.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap();
    let m = v.as_object_mut().unwrap();
    let key = if nas { "occurrence" } else { "sequence" };
    m.get_mut("source_occurrence").unwrap().as_object_mut().unwrap().insert(key.into(), n.into());
    if nas {
        // A NAS event's digest covers its occurrence.
        let digest = spud_proto::digest::digest_value(m.get("source_occurrence").unwrap());
        m.insert("source_digest".into(), digest.as_str().into());
    }
    m.remove("event_id");
    let id = spud_proto::digest::event_id_for(m);
    m.insert("event_id".into(), id.as_str().into());
    String::from_utf8(spud_proto::canonical::to_vec(&v)).unwrap()
}

/// A live state, built the way the manager builds it, and kept open.
struct World {
    root: PathBuf,
    state: PathBuf,
    live: Live<'static>,
    /// Latest manager time used.
    now: i64,
    next_native: u64,
    // Dropped last so `live` closes its SQLite databases before the directory unlinks them.
    _dir: tempfile::TempDir,
}

impl World {
    fn new() -> Self {
        let dir = private_dir();
        let root = dir.path().to_owned();
        let state = root.join("shadow-manager-test");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(root.join("alerts"), "").unwrap();
        let text = format!(
            "schema=1\n[feeds.unifi]\npath={:?}\n[feeds.truenas]\npath={:?}\nendpoints=['nas-a.example.test']",
            root.join("unifi"),
            root.join("nas")
        );
        let site: &'static SiteConfig = Box::leak(Box::new(SiteConfig::from_toml_str(&text).unwrap()));
        let live = Live::open(
            LiveOptions {
                source: root.join("alerts"),
                state: state.clone(),
                start: Start::Beginning,
                review: None,
                publication: Default::default(),
                hot_seconds: HOLD_SECONDS,
                headroom_events: 256,
                seal_batch_records: 3,
                pressure: None,
            },
            site,
            "example-collector",
            at(0),
        )
        .unwrap();
        World { _dir: dir, root, state, live, now: 0, next_native: 1 }
    }
    fn hot(&self) -> i64 {
        self.live.manager().hot_usage().unwrap().0.values().sum()
    }
    fn poll(&mut self, offset: i64) -> spudd::live::PollReport {
        self.now = offset;
        self.live.poll(at(offset)).unwrap()
    }
    fn upkeep(&mut self, offset: i64) {
        self.now = offset;
        self.live.upkeep(at(offset)).unwrap();
    }
    /// Alerts and one NAS event become cases; upkeep finishes them and records would-be notices.
    fn admit_alerts(&mut self) {
        append(&self.root.join("alerts"), &fixture_lines());
        append(&self.root.join("nas"), &[NAS.to_owned()]);
        self.poll(0);
        self.poll(0);
        // Cases fill sealed parts three at a time: leave some waiting in the archive.
        if self.hot() % 3 == 0 {
            self.add_native(1);
        }
        self.upkeep(1);
    }
    /// Past the hold: archive everything, seal full parts of three, leave the rest waiting.
    fn age_and_seal(&mut self) {
        self.now = HOLD_SECONDS + 60;
        let report = self.live.upkeep(at(HOLD_SECONDS + 60)).unwrap();
        assert_eq!(self.hot(), 0, "{report:?}");
        let cold = self.live.manager().cold_usage().unwrap();
        assert!(
            cold.sealed_parts >= 2 && cold.waiting_records >= 1,
            "{cold:?} report={report:?}",
        );
    }
    /// `count` new cases from the extra inputs (the manager takes at most ten per five minutes).
    fn add_native(&mut self, count: u64) {
        let mut left = count;
        while left > 0 {
            let batch = left.min(8);
            let mut unifi = Vec::new();
            for _ in 0..batch {
                unifi.push(distinct(UNIFI, self.next_native, false));
                self.next_native += 1;
            }
            append(&self.root.join("unifi"), &unifi);
            let from = self.now + 301;
            self.poll(from);
            self.poll(from);
            left -= batch;
        }
    }
    fn health(&self) -> serde_json::Value {
        serde_json::from_slice(&fs::read(self.state.join("health.json")).unwrap()).unwrap()
    }
    fn reader(&self) -> LiveReader {
        LiveReader::open(&self.state, Budget::default()).unwrap()
    }
    /// The state a console test reads: sealed and archived history, then a day of new cases.
    fn full() -> Self {
        let mut w = World::new();
        append(&w.root.join("nas"), &[]);
        w.admit_alerts();
        w.age_and_seal();
        // Twenty-two new unifi cases and one more NAS case, hot.
        append(&w.root.join("nas"), &[distinct(NAS, 7, true)]);
        w.add_native(22);
        let at_now = w.now + 5;
        w.upkeep(at_now);
        w
    }
}

// ------------------------------------------------------------------- HTTP

struct Console {
    addr: SocketAddr,
    token: String,
    clock: Arc<AtomicU64>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

/// What a console under test is served with.
enum Serve {
    SignIn(Option<spud_console::phone::SignInSettings>),
    Configured(Box<spud_console::server::Config>),
}

impl Console {
    fn start(reader: LiveReader, now: f64) -> Self {
        Self::start_with(reader, now, None)
    }
    /// With these sign-in settings and nothing else.
    fn start_with(reader: LiveReader, now: f64, sign_in: Option<spud_console::phone::SignInSettings>) -> Self {
        Self::start_as(reader, now, Serve::SignIn(sign_in))
    }
    /// Through the function `spudd console` serves with, as this settings file says.
    fn start_configured(reader: LiveReader, now: f64, settings: spud_console::server::Config) -> Self {
        Self::start_as(reader, now, Serve::Configured(Box::new(settings)))
    }
    fn start_as(reader: LiveReader, now: f64, serve: Serve) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let token = "t".repeat(43);
        let clock = Arc::new(AtomicU64::new(now.to_bits()));
        let (stop, wait) = tokio::sync::oneshot::channel::<()>();
        let (served_token, served_clock) = (token.clone(), clock.clone());
        let thread = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let clock: spud_console::api::Clock = Arc::new(move || f64::from_bits(served_clock.load(Ordering::SeqCst)));
                let wait = async {
                    let _ = wait.await;
                };
                match serve {
                    Serve::SignIn(sign_in) => spudd::live_console::serve_with_sign_in(reader, served_token, listener, clock, sign_in, wait).await,
                    Serve::Configured(settings) => spudd::live_console::serve_configured(reader, served_token, listener, clock, &settings, wait).await,
                }
                .unwrap();
            });
        });
        Console { addr, token, clock, stop: Some(stop), thread: Some(thread) }
    }
    fn set_now(&self, now: f64) {
        self.clock.store(now.to_bits(), Ordering::SeqCst);
    }
    fn get(&self, path: &str) -> (u16, String) {
        request(self.addr, "GET", path, Some(&self.token), &self.addr.to_string())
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

fn request(addr: SocketAddr, method: &str, path: &str, token: Option<&str>, host: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let auth = token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
    write!(stream, "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{auth}Content-Length: 0\r\n\r\n").unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap();
    let body = text.split_once("\r\n\r\n").map(|(_, b)| b.to_owned()).unwrap_or_default();
    (status, body)
}

/// One request with any headers and a body; the status, the head and the body.
fn send(addr: SocketAddr, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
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

/// "1 case" or "N cases", as the case list writes a count.
fn cases_words(n: u64) -> String {
    if n == 1 { "1 case".into() } else { format!("{n} cases") }
}

fn rows(page: &str) -> usize {
    page.matches("href=\"/cases/evt-").count()
}
fn first_case(page: &str) -> String {
    let at = page.find("href=\"/cases/evt-").unwrap() + "href=\"/cases/".len();
    page[at..at + 68].to_owned()
}
fn case_ids(db: &Path) -> Vec<String> {
    let c = spud_store::rusqlite::Connection::open_with_flags(db, spud_store::rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mut s = c.prepare("SELECT id FROM events ORDER BY id").unwrap();
    s.query_map([], |r| r.get::<_, String>(0)).unwrap().map(Result::unwrap).collect()
}
fn sealed_parts(state: &Path) -> Vec<PathBuf> {
    let catalog = state.join("archive-segments/catalog.sqlite");
    let c = spud_store::rusqlite::Connection::open_with_flags(catalog, spud_store::rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mut s = c.prepare("SELECT sha256 FROM segments WHERE phase='sealed' ORDER BY sealed,sha256").unwrap();
    let shas: Vec<String> = s.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
    shas.into_iter().map(|sha| state.join(format!("archive-segments/{sha}.sqlite"))).collect()
}
fn fresh(w: &World) -> f64 {
    (T0 + w.now) as f64 + 30.0
}

/// Every live page is marked: the mode marker once beside the name, the console's read-only
/// sentence exactly once (in the marker's explanation), and no longer the old banner.
fn marked(page: &str) {
    assert_eq!(page.matches("class=\"mode-marker\"").count(), 1, "the marker once: {page}");
    assert_eq!(page.matches(spud_console::live::READ_ONLY).count(), 1, "the sentence once: {page}");
    assert!(!page.contains("Live shadow."), "no banner: {page}");
}

// ------------------------------------------------------------------ tests

#[test]
fn overview_shows_the_record_its_age_what_is_on_and_each_extra_input() {
    let w = World::full();
    let health = w.health();
    let console = Console::start(w.reader(), fresh(&w));
    let (status, page) = console.get("/");
    assert_eq!(status, 200);
    marked(&page);
    assert!(page.contains("Trial</summary>"), "a manager in shadow_live is marked Trial: {page}");
    assert!(page.contains("Health record is current") && page.contains("30 s ago"));
    assert!(!page.contains("STALE"));
    // What is on or off: all off in a plain shadow.
    for name in ["Notification publication", "Model review", "Enforcement"] {
        assert!(page.contains(name));
    }
    assert!(page.matches(">Off<").count() >= 3 && !page.contains("On ("));
    // Counters, queue, pauses, errors, cold storage.
    let admitted = health["counters"]["admitted"].as_u64().unwrap();
    assert!(page.contains("Counted since the state began") && page.contains(&format!(">{admitted}<")));
    assert!(page.contains("Hot cases") && page.contains(&format!("of {} slots", health["hot_capacity_events"])));
    assert!(page.contains("Pauses and waits") && page.contains("A batch is being held") && page.contains(">No<"));
    assert!(page.contains("Last error") && page.contains("Last failed upkeep step"));
    let cold = &health["cold"];
    assert!(page.contains("Waiting to be sealed") && page.contains(&format!(">{}<", cold["waiting_records"])));
    assert!(page.contains(&format!("in {} part(s)", cold["sealed_parts"])));
    // Each extra input, with state and admissions.
    assert!(page.contains("Extra inputs"));
    for name in ["unifi", "truenas"] {
        assert!(page.contains(&format!("<h3>{name}</h3>")), "{name}");
        let feed = &health["feeds"][name];
        assert_eq!(feed["state"], "following");
        assert!(page.contains(&format!("{}", feed["admitted"])));
    }
    assert!(page.contains("following"));
    assert!(page.contains("Behind the source"));
    // Navigation lists the live pages only.
    for link in ["/case-list", "/notifications", "/source"] {
        assert!(page.contains(&format!("href=\"{link}\"")));
    }
}

#[test]
fn the_settings_page_shows_what_the_manager_runs_with() {
    let w = World::new();
    // Written by the manager when it started, owner-only, beside the health record.
    let file = w.state.join(spudd::settings_snapshot::SETTINGS_FILE);
    assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    let console = Console::start(w.reader(), (T0 + 30) as f64);
    let (status, page) = console.get("/settings?open=inputs");
    assert_eq!(status, 200);
    assert!(!page.contains("does not hand its settings"), "{page}");
    for name in ["Router events", "Storage audit events", "The older system&#39;s alert file", "Cases from sensor records", "The manager&#39;s version"] {
        assert!(page.contains(name) || page.contains(&name.replace("&#39;", "'")), "{name}");
    }
    assert!(page.contains(&w.root.join("unifi").display().to_string()), "the router input's path, from the site file");
    // Gone: the page says the settings are not supplied, never an older list.
    fs::remove_file(&file).unwrap();
    let (_, page) = console.get("/settings");
    assert!(page.contains("does not hand its settings"));
}

/// The console's config file, owner-only in the test's private root, as an operator writes it.
fn console_config(w: &World, extra: &str) -> (PathBuf, spud_console::server::Config) {
    let token_file = w.root.join("console-token");
    fs::write(&token_file, "t".repeat(43)).unwrap();
    fs::set_permissions(&token_file, fs::Permissions::from_mode(0o600)).unwrap();
    let path = w.root.join("console.toml");
    fs::write(&path, format!("bind = \"127.0.0.1:8080\"\ntoken_file = {token_file:?}\n{extra}")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let cfg = spud_console::server::Config::load(&path).unwrap();
    (path, cfg)
}

#[test]
fn without_the_sign_in_settings_the_live_console_is_exactly_as_before() {
    let w = World::new();
    let (_, cfg) = console_config(&w, "");
    assert!(cfg.sign_in().is_none());
    spudd::live_console::prepare_console_folders(Some(&w.state), cfg.sign_in().as_ref()).unwrap();
    let now = (T0 + 30) as f64;
    let before = Console::start(w.reader(), now);
    let after = Console::start_with(w.reader(), now, cfg.sign_in());
    let token = format!("Bearer {}", "t".repeat(43));
    for (method, path, auth, body) in [
        ("GET", "/", true, ""),
        ("GET", "/settings", true, ""),
        ("GET", "/sign-in", true, ""),
        ("GET", "/sign-in", false, ""),
        ("GET", "/", false, ""),
        ("POST", "/sign-in", false, "ticket=x"),
        ("POST", "/answers", true, "csrf=x"),
    ] {
        let mut headers = vec![("Content-Type", "application/x-www-form-urlencoded")];
        if auth {
            headers.push(("Authorization", token.as_str()));
        }
        let origin_a = format!("http://{}", before.addr);
        let origin_b = format!("http://{}", after.addr);
        let a = send(before.addr, method, path, &[headers.as_slice(), &[("Origin", origin_a.as_str())]].concat(), body);
        let b = send(after.addr, method, path, &[headers.as_slice(), &[("Origin", origin_b.as_str())]].concat(), body);
        assert_eq!((a.0, a.2.replace(&before.addr.to_string(), "ADDR")), (b.0, b.2.replace(&after.addr.to_string(), "ADDR")), "{method} {path}");
        assert!(!b.1.to_ascii_lowercase().contains("set-cookie"), "{method} {path}");
    }
    assert!(!w.root.join("console").exists(), "no folder made without the settings");
}

#[test]
fn with_sign_in_set_up_a_ten_minute_ticket_from_the_manager_signs_a_device_in() {
    let w = World::new();
    let folder = w.root.join("console");
    let extra = format!("operator_store = {:?}\nanswer_inbox = {:?}\n", folder.join("operator.sqlite"), folder.join("owner-answers.sqlite"));
    let (path, cfg) = console_config(&w, &extra);
    let sign_in = cfg.sign_in();
    // The console makes its own folder, owner-only, when it is missing.
    spudd::live_console::prepare_console_folders(Some(&w.state), sign_in.as_ref()).unwrap();
    assert_eq!(fs::metadata(&folder).unwrap().permissions().mode() & 0o777, 0o700);
    let minted_at = (T0 + 30) as f64;
    let clock: spud_console::api::Clock = Arc::new(move || minted_at);
    let ticket = spudd::live_console::mint_ticket(&path, clock.clone()).unwrap().clone();
    let late = spudd::live_console::mint_ticket(&path, clock).unwrap().clone();
    assert_eq!(ticket.len(), 43);
    let reader = w.reader().with_console_settings(spudd::settings_snapshot::console_access(sign_in.as_ref()));
    let console = Console::start_with(reader, minted_at + 599.0, sign_in);
    let origin = format!("http://{}", console.addr);
    let form = [("Content-Type", "application/x-www-form-urlencoded"), ("Origin", origin.as_str()), ("Sec-Fetch-Site", "same-origin")];
    let (status, head, _) = send(console.addr, "POST", "/sign-in", &form, &format!("ticket={ticket}"));
    assert_eq!(status, 303, "a ticket is good for ten minutes: {head}");
    let cookie = head
        .lines()
        .find_map(|l| l.strip_prefix("set-cookie: ").or_else(|| l.strip_prefix("Set-Cookie: ")))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    assert!(cookie.starts_with("sg_session="));
    // Signed in by the cookie alone, without the bearer header.
    let (status, _, page) = send(console.addr, "GET", "/settings?open=access", &[("Cookie", cookie.as_str())], "");
    assert_eq!(status, 200);
    assert!(page.contains("Phone sign-in") && page.contains("Answers from the console") && page.contains("Sign out"), "{page}");
    assert!(page.contains("10 minutes") && page.contains("no: recorded, not counted"));
    assert!(!page.contains(&folder.display().to_string()), "the console's paths are not shown");
    // Ten minutes after minting, a ticket is no longer good.
    console.set_now(minted_at + 600.0);
    assert_eq!(send(console.addr, "POST", "/sign-in", &form, &format!("ticket={late}")).0, 401);
    // Ending every sign-in from the manager's machine.
    assert_eq!(spudd::live_console::sign_out_everywhere(&path, Arc::new(move || minted_at + 601.0)).unwrap(), 1);
    let (status, _, _) = send(console.addr, "GET", "/settings", &[("Cookie", cookie.as_str())], "");
    assert_ne!(status, 200);
}

/// An owner-only file in the test's private root.
fn private_file(w: &World, name: &str, bytes: &[u8]) -> PathBuf {
    let path = w.root.join(name);
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    path
}

/// The state directory's files by name, length and modification time (never opened: the manager
/// holds them). Its own shared-memory files are left out, and its folders: the manager writes
/// briefs into one on a thread of its own.
fn main_files(state: &Path) -> BTreeMap<String, (u64, i64, i64)> {
    fs::read_dir(state)
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.path().is_file() && !e.file_name().to_string_lossy().ends_with("-shm"))
        .map(|e| {
            let m = e.metadata().unwrap();
            (e.file_name().to_string_lossy().into_owned(), (m.len(), m.mtime(), m.mtime_nsec()))
        })
        .collect()
}

const OPT_IN_PAGES: [&str; 4] = ["/release-impact", "/integrations", "/ai-budget", spud_console::printable_export::ROUTE];

#[test]
fn without_the_opt_in_keys_the_live_console_is_exactly_as_before() {
    let w = World::full();
    let (_, cfg) = console_config(&w, "");
    let now = fresh(&w);
    let before = Console::start(w.reader(), now);
    let after = Console::start_configured(w.reader(), now, cfg);
    let (_, list) = before.get("/case-list");
    let case = format!("/cases/{}", first_case(&list));
    for path in ["/", "/needs-you", "/case-list", case.as_str(), "/notifications", "/source", "/model", "/settings", "/traffic", "/api/v1/overview"] {
        let (a, b) = (before.get(path), after.get(path));
        assert_eq!(a.0, 200, "{path}");
        assert_eq!(a, b, "{path}");
        for words in ["Reports you turned on", "Incident timeline", "Related cases", "ai_budget", "release_compat", "integration_inventory"] {
            assert!(!b.1.contains(words), "{path}: {words}");
        }
    }
    for path in OPT_IN_PAGES {
        assert_eq!(after.get(path), (404, "not_found".into()), "{path}");
        let (status, _, body) = send(after.addr, "POST", path, &[("Authorization", &format!("Bearer {}", after.token))], "");
        assert_eq!((status, body.as_str()), (403, "csrf_required"), "{path}");
    }
}

#[test]
fn the_live_console_honors_each_opt_in_key_and_stays_read_only() {
    let w = World::full();
    let now = fresh(&w);
    let made = now as u64 - 60;
    let ai = serde_json::json!({"schema": spud_console::ai_budget::AI_BUDGET_SCHEMA, "generated_at_unix": made, "authority": "none",
        "performs_nothing": true, "limitations": ["Seen at 192.0.2.7, token=abcdefsecret"]});
    let sha = "a".repeat(64);
    let compat = serde_json::json!({"schema": spud_console::compat::COMPAT_SCHEMA, "generated_at_unix": made, "role": "flowd",
        "current": {"version": "rel-1", "binary_sha256": sha, "schema_version": 1},
        "target": {"version": "192.0.2.7", "binary_sha256": "b".repeat(64), "schema_version": 1}});
    let inventory = serde_json::json!({"schema": spud_console::integration_inventory::INVENTORY_SCHEMA, "generated_at_unix": made,
        "authority": "none", "performs_nothing": true, "entries": []});
    let report = serde_json::json!({"schema": spud_console::printable_export::EXPORT_SCHEMA, "scope": "sanitized_status_report",
        "report_id": "status-0001", "generated_at_unix": made, "title": "Daily status",
        "status_items": [{"label": "Manager", "state": "not_qualified", "detail": "No receipt yet."}]});
    let key = |key: &str, name: &str, body: &serde_json::Value| format!("{key} = {:?}\n", private_file(&w, name, &serde_json::to_vec(body).unwrap()));
    let keys = [
        key("release_compat_manifest", "compat.json", &compat),
        key("integration_inventory", "inventory.json", &inventory),
        key("ai_budget_summary", "ai.json", &ai),
        key("printable_export_input", "report.json", &report),
    ];
    let state_before = main_files(&w.state);
    // Each key turns on its own page and no other.
    for (line, page) in keys.iter().zip(OPT_IN_PAGES) {
        let console = Console::start_configured(w.reader(), now, console_config(&w, line).1);
        for path in OPT_IN_PAGES {
            assert_eq!(console.get(path).0, if path == page { 200 } else { 404 }, "{line}: {path}");
        }
        assert!(console.get("/").1.contains(&format!("<a href=\"{page}\">")), "{line}");
    }
    // All of them: still behind the token, still read-only, and redacted on the page and in JSON.
    let console = Console::start_configured(w.reader(), now, console_config(&w, &keys.concat()).1);
    let bearer = format!("Bearer {}", console.token);
    for path in OPT_IN_PAGES {
        let (status, html) = console.get(path);
        assert_eq!(status, 200, "{path}");
        assert!(!html.contains("192.0.2.7") && !html.contains("abcdefsecret") && !html.contains(w.root.to_str().unwrap()), "{path}");
        assert_eq!(request(console.addr, "GET", path, None, &console.addr.to_string()).0, 401, "{path}");
        for method in ["POST", "PUT", "DELETE"] {
            assert_eq!(send(console.addr, method, path, &[("Authorization", bearer.as_str())], "").0, 405, "{method} {path}");
        }
    }
    let (status, overview) = console.get("/api/v1/overview");
    assert_eq!(status, 200);
    let overview: serde_json::Value = serde_json::from_str(&overview).unwrap();
    assert_eq!(overview["ai_budget"]["summary"]["limitations"][0], "Seen at [redacted-ip], token=[redacted-secret]");
    assert_eq!(overview["release_compat"]["manifest"]["target"]["version"], "[redacted-ip]");
    assert_eq!(main_files(&w.state), state_before, "the state directory is as it was");
}

/// The delivery summary `spud-notify` writes at `made`: one notification in each of the five
/// states. Two were accepted by the provider; only one of those has a code back from the phone.
fn notification_backlog(made: f64) -> spud_notify::backlog::Backlog {
    use spud_notify::backlog::{AckChallenge, AckCode, AckEvidence, HandsetReceipt, ReceiptSource, project};
    use spud_notify::outbox::{Admission, NOTIFY_PROVENANCE, PublishOutcome, admit, claim_batch, finish_batch};
    use spud_proto::types::{EventId, Severity};
    let mut db = spud_store::rusqlite::Connection::open_in_memory().unwrap();
    spud_notify::schema::initialize(&db).unwrap();
    let id = |n: u64| EventId::parse(&format!("evt-{n:016x}{:048x}", 7)).unwrap();
    let queue = |db: &spud_store::rusqlite::Connection, n, observed_at, at| {
        let event = Admission { event_id: &id(n), provenance: NOTIFY_PROVENANCE, severity: Severity::High, observed_at, test_event: false };
        admit(db, &event, at).unwrap();
    };
    let sent = made - 300.0;
    queue(&db, 1, sent, sent);
    queue(&db, 2, sent, sent);
    let claim = claim_batch(&mut db, sent).unwrap().unwrap();
    finish_batch(&mut db, &claim, &PublishOutcome::Accepted { message_id: Some("message".into()) }, sent + 2.0).unwrap();
    // 3: an attempt nobody heard back from; 4: too old to send when it came; 5: waiting.
    queue(&db, 3, made - 200.0, made - 200.0);
    claim_batch(&mut db, made - 200.0).unwrap().unwrap();
    queue(&db, 4, made - 90_000.0, made - 100.0);
    queue(&db, 5, made - 50.0, made - 50.0);
    let code = || AckCode::new("example-code-0001").unwrap();
    let challenges = [1, 2].map(|n| AckChallenge::issue(&id(n), &code(), sent + 1.0).unwrap());
    // The provider's word for 1 is no receipt from the phone; the phone's for 2 is.
    let receipts = [(1, ReceiptSource::Provider), (2, ReceiptSource::Handset)]
        .map(|(n, source)| HandsetReceipt { source, event_id: id(n).as_str().into(), code: code(), received_at: sent + 60.0 });
    project(&db, &AckEvidence { challenges: &challenges, receipts: &receipts }, made).unwrap()
}

/// The verdict `spud-response`'s readiness gate writes at `now`: everything it needs is verified,
/// or, with `witness` false, all but the witness.
fn action_readiness(case_id: &spud_proto::types::CaseId, now: i64, witness: bool) -> spud_response::readiness::ReadinessReport {
    use spud_response::auto::{ActionClass, Fact};
    use spud_response::deadline::TimePoint;
    use spud_response::denylist::{Denylist, enable_test_site};
    use spud_response::preflight::{
        CoResidency, DependencyInventory, EvidenceRef, InventoryState, ManagementDeps, Observation, PathDependency, PreflightRequest,
        PreflightTarget, ProtectedServiceDeps, RecoveryDeps, RequestedAction, Safeguard, TelemetryDeps,
    };
    use spud_response::readiness::{ActionReadinessGate, ClockReading, ProposalRef, ReadinessPolicy};
    let seen = |id: &str| EvidenceRef {
        id: id.into(),
        digest: spud_proto::digest::sha256_hex(id.as_bytes()).as_str().to_owned(),
        observed_at_secs: now - 10,
        source: "spudd".into(),
    };
    let ok = |id: &str| Observation::verified(seen(id));
    let path = |id: &str| PathDependency { health: ok(id), shares_fate_with_target: Fact::No, independence: ok(id) };
    let guard = |id: &str| Safeguard { present: Fact::Yes, observation: ok(id) };
    let request = PreflightRequest {
        action: RequestedAction::Class(ActionClass::IsolateGuest),
        target: PreflightTarget { name: "example-guest".into(), ipv4: Vec::new() },
        management: ManagementDeps { console: path("console"), break_glass: path("break-glass") },
        telemetry: TelemetryDeps {
            manager: ok("manager"),
            sensor: ok("sensor"),
            witness: if witness { ok("witness") } else { Observation::unknown() },
            time_sync: ok("time"),
            clock_offset_secs: Some(0),
        },
        recovery: RecoveryDeps { rollback: guard("rollback"), lease_expiry: guard("lease"), qualification: ok("qualified"), evidence_custody: ok("custody") },
        protected: ProtectedServiceDeps {
            target_protected: Fact::No,
            inventory: DependencyInventory { state: InventoryState::Complete, evidence: Some(seen("inventory")), dependents: Vec::new() },
            co_residency: CoResidency { coupled_to_protected_coresident: Fact::No, coupled_to_host_service: Fact::No, observation: ok("co-residency") },
        },
    };
    let proposal = ProposalRef {
        case_id: case_id.clone(),
        digest: spud_proto::digest::sha256_hex(b"proposal"),
        created_at_secs: now - 60,
        not_after_secs: Some(now + 540),
    };
    let clock = ClockReading::Trusted(TimePoint { wall_ms: now * 1000, boot_ms: 1, boot_id: "boot-a".into() });
    enable_test_site();
    let list = Denylist::compiled();
    let gate = ActionReadinessGate::new(ReadinessPolicy::compiled(), &list).unwrap();
    gate.evaluate(&proposal, &request, &clock).unwrap()
}

/// The checklist `spud-remediate` writes at `now` for a machine that was fixed, released and
/// checked: with its credential rotated, or still to be.
fn recovery_checklist(w: &World, event: &spud_proto::types::EventId, now: i64, rotated: bool) -> spud_remediate::recovery::RecoveryChecklist {
    use spud_proto::{Sha256Hex, types::CaseId};
    use spud_remediate::RemediationProposal;
    use spud_remediate::proposal::PolicyResultTag;
    use spud_remediate::recovery::{
        CredentialRotation, HostContainment, IncidentClass, RECEIPT_SCHEMA, ReceiptEvidence, ReceiptKind, ReceiptOutcome, RecoveryReceipt, RecoveryRecord,
        evaluate,
    };
    // The plan the real remediation producer proposes for this case, as policy accepted it.
    let folder = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir_in(&w.root).unwrap();
    spud_console::synthetic::save_proposal_for(folder.path(), event).unwrap();
    let file = fs::read_dir(folder.path()).unwrap().next().unwrap().unwrap().path();
    let case_id = CaseId::from_event(event);
    let mut plan = RemediationProposal::parse_for_case(&case_id, &fs::read(file).unwrap()).unwrap();
    plan.policy.result = PolicyResultTag::Valid;
    plan.created_at = now - 10_000;
    let plan = plan.seal().unwrap();
    let made = plan.created_at;
    let receipt = |kind, observed_at, subject: Option<&str>| {
        let receipt = RecoveryReceipt {
            schema: RECEIPT_SCHEMA.into(),
            receipt_id: format!("receipt-{observed_at}"),
            kind,
            case_id: case_id.clone(),
            target_digest: spud_proto::digest::digest_value(&spud_proto::Value::from(plan.target.target_id.as_str())),
            proposal_digest: plan.digest.clone(),
            subject: subject.map(str::to_owned),
            outcome: ReceiptOutcome::Passed,
            observed_at,
            digest: Sha256Hex::zero(),
        }
        .seal()
        .unwrap();
        ReceiptEvidence { recorded_digest: Some(receipt.digest.clone()), receipt }
    };
    let mut record = RecoveryRecord::new(IncidentClass::CredentialAccess, made - 200);
    record.containment = HostContainment::Released(Box::new(receipt(ReceiptKind::ContainmentReleased, now - 200, None)));
    record.fix_applied = Some(receipt(ReceiptKind::FixApplied, made + 600, None));
    record.service_health = Some(receipt(ReceiptKind::ServiceHealth, now - 100, None));
    record.baseline = Some(receipt(ReceiptKind::BaselineRestored, made + 610, None));
    record.sensor_ack = Some(receipt(ReceiptKind::SensorAcknowledged, now - 50, None));
    record.blocking_tasks = Some(receipt(ReceiptKind::BlockingTasksAttested, made + 620, None));
    // Every credential the plan names, and one only the record does.
    for name in plan.human_tasks.iter().map(|t| t.reference.as_str()).chain(["example-credential"]) {
        let rotation = match rotated {
            true => CredentialRotation::Verified(receipt(ReceiptKind::CredentialRotated, made + 605, Some(name))),
            false => CredentialRotation::Pending,
        };
        record.credentials.insert(name.into(), rotation);
    }
    evaluate(&case_id, Some(&plan.canonical_bytes().unwrap()), &record, Some(now)).unwrap()
}

/// The files `spud-notify`, `spud-response` and `spud-remediate` themselves write, read by the
/// console `spudd` serves. The console keeps its own copy of the first one's schema.
#[test]
fn what_the_notification_readiness_and_recovery_producers_write_is_on_the_live_console() {
    use spud_console::{notification_backlog as backlog_page, recovery_checklist as recovery_page};
    use spud_remediate::recovery::RecoveryStatus;
    const BACKLOG: &str = "/notifications/backlog";
    const READINESS: &str = "/readiness";
    // The console does not depend on `spud-notify`: nothing else holds the two to each other.
    assert_eq!(backlog_page::BACKLOG_SCHEMA, spud_notify::backlog::BACKLOG_SCHEMA);
    assert_eq!(backlog_page::MAX_BACKLOG_JSON_BYTES, spud_notify::backlog::MAX_SUMMARY_BYTES);
    assert_eq!(backlog_page::MAX_RECENT, spud_notify::backlog::MAX_RECENT);
    assert_eq!(backlog_page::LIMITATIONS.map(|(code, _)| code), spud_notify::backlog::LIMITATIONS);

    let mut w = World::new();
    w.admit_alerts();
    let event = spud_proto::types::EventId::parse(&case_ids(&w.state.join("shadow-queue.sqlite"))[0]).unwrap();
    let case_id = spud_proto::types::CaseId::from_event(&event);
    let now = fresh(&w);
    let made = now as i64 - 5;
    let pending = recovery_checklist(&w, &event, made, false);
    let recovered = recovery_checklist(&w, &event, made, true);
    assert_eq!(pending.status(), RecoveryStatus::ContainmentReleasedCredentialsPending);
    assert_eq!(recovered.status(), RecoveryStatus::FullyRecovered);
    let summary = notification_backlog(made as f64).canonical();
    let backlog_file = private_file(&w, "backlog.json", summary.as_bytes());
    let readiness_file = private_file(&w, "readiness.json", &action_readiness(&case_id, made, true).canonical_bytes().unwrap());
    let recovery_file = private_file(&w, "recovery.json", pending.canonical_bytes());
    let state_before = main_files(&w.state);

    // Not configured: both addresses are an ordinary 404, whatever lies beside the settings.
    let off = Console::start_configured(w.reader(), now, console_config(&w, "").1);
    for path in [BACKLOG, READINESS] {
        assert_eq!(off.get(path), (404, "not_found".into()), "{path}");
    }
    drop(off);

    // Each key turns on its own page and no other.
    let keys = [
        (format!("notification_backlog_input = {backlog_file:?}\n"), BACKLOG),
        (format!("action_readiness_input = {readiness_file:?}\n"), READINESS),
        (format!("recovery_checklist_input = {recovery_file:?}\n"), READINESS),
    ];
    for (line, page) in &keys {
        let console = Console::start_configured(w.reader(), now, console_config(&w, line).1);
        for path in [BACKLOG, READINESS] {
            assert_eq!(console.get(path).0, if path == *page { 200 } else { 404 }, "{line}: {path}");
        }
    }

    let console = Console::start_configured(w.reader(), now, console_config(&w, &keys.map(|(line, _)| line).concat()).1);
    let bearer = format!("Bearer {}", console.token);
    let host = console.addr.to_string();
    let (_, home) = console.get("/");
    for path in [BACKLOG, READINESS] {
        assert!(home.contains(&format!("<a href=\"{path}\">")), "{path}");
        let (status, html) = console.get(path);
        assert_eq!(status, 200, "{path}");
        assert!(html.contains("Recorded, not live.") && !html.contains("is not shown."), "{path}: {html}");
        assert!(!html.contains(w.root.to_str().unwrap()) && !html.contains(&console.token), "{path}");
        let (status, _, body) = send(console.addr, "HEAD", path, &[("Authorization", &bearer)], "");
        assert_eq!((status, body.as_str()), (200, ""), "HEAD {path}");
        // Without the token, or with a wrong one.
        for token in [None, Some("x".repeat(43))] {
            assert_eq!(request(console.addr, "GET", path, token.as_deref(), &host).0, 401, "{path} {token:?}");
            assert_eq!(request(console.addr, "POST", path, token.as_deref(), &host), (403, "csrf_required".into()), "{path} {token:?}");
        }
        // With it, reading only.
        for method in ["POST", "PUT", "PATCH", "DELETE"] {
            let (status, head, _) = send(console.addr, method, path, &[("Authorization", &bearer)], "");
            assert_eq!(status, 405, "{method} {path}");
            assert!(head.lines().any(|l| l.eq_ignore_ascii_case("allow: GET, HEAD")), "{method} {path}: {head}");
        }
    }

    // Accepted by the provider is never counted as acknowledged by a phone.
    let (_, html) = console.get(BACKLOG);
    assert!(html.contains(backlog_page::NOT_DELIVERY));
    assert!(html.contains("1 accepted by the provider with no word from a phone. 1 acknowledged by a handset."), "{html}");
    for reason in [
        "the provider accepted it; no word from a phone",
        "a valid receipt from the phone",
        "an attempt ran out of time with no outcome recorded",
        "held back as too old; never sent",
        "not attempted yet",
        // The provider's own report, offered as a receipt.
        "did not come from the phone",
    ] {
        assert!(html.contains(reason), "{reason}: {html}");
    }
    assert!(!summary.contains("example-code") && !html.contains("example-code"));

    // A released machine whose credentials are still pending: the alert comes first, and nothing
    // on the page, not even "ready", says that the incident is over.
    let (_, html) = console.get(READINESS);
    for want in [recovery_page::CREDENTIALS_PENDING, "This incident is not over.", pending.status().code(), "example-credential"] {
        assert!(html.contains(want), "{want}: {html}");
    }
    let alert = html.find("notice tone-bad").unwrap();
    assert!(html.contains("role=\"alert\"") && alert < html.find("Ready to be put to you.").unwrap());
    assert!(html.contains("This is not an approval.") && !html.contains("Two different cases."));
    assert!(!html.to_lowercase().contains("fully recovered"));

    // Rotated, and with the witness lost: the next load says what the files now say.
    private_file(&w, "recovery.json", recovered.canonical_bytes());
    private_file(&w, "readiness.json", &action_readiness(&case_id, made, false).canonical_bytes().unwrap());
    let (status, html) = console.get(READINESS);
    assert_eq!(status, 200);
    assert!(html.contains("Fully recovered when it was evaluated.") && !html.contains(recovery_page::CREDENTIALS_PENDING), "{html}");
    assert!(html.contains("On hold.") && !html.contains("Ready to be put to you."), "{html}");
    assert_eq!(main_files(&w.state), state_before, "the state directory is as it was");
}

/// One backup run over made-up digests, checked and restored the same moment, `age` seconds before
/// `made`. Vault 1 is the machine's own; vault 2 is of independent custody.
fn proven_copy(vault: u64, archive: u64, made: i64, age: i64) -> spud_backup::posture::PointEvidence {
    use spud_backup::posture::{Answer, Hold, Outcome, PointEvidence, RestoreEvidence, VerificationEvidence};
    let digest = |n: u64| spud_proto::digest::sha256_hex(format!("example-{n}").as_bytes());
    let (archive, at) = (digest(archive), Some(made - age));
    PointEvidence {
        vault: digest(vault),
        archive: Some(archive.clone()),
        outcome: Outcome::Passed,
        written_at: at,
        hold: Hold::None,
        verification: Some(VerificationEvidence { archive: archive.clone(), independent: Answer::Yes, outcome: Outcome::Passed, at }),
        restore: Some(RestoreEvidence { archive, disposable: Answer::Yes, integrity: Outcome::Passed, application: Outcome::Passed, at }),
    }
}

/// The report `spud-backup` writes at `made` about machines with these recovery points, each with
/// the vaults its points are in.
fn backup_posture(made: i64, machines: &[&[spud_backup::posture::PointEvidence]]) -> spud_backup::posture::BackupPosture {
    use spud_backup::posture::{Answer, BackupEvidence, EVIDENCE_SCHEMA, EvaluationClock, MaxAges, TargetEvidence, VaultEvidence, evaluate};
    const DAY: i64 = 86_400;
    let own = proven_copy(1, 0, made, 0).vault;
    let vault = |vault: &spud_proto::Sha256Hex| {
        let (reached, apart) = if *vault == own { (Answer::Yes, Answer::No) } else { (Answer::No, Answer::Yes) };
        VaultEvidence { vault: vault.clone(), writable_by_target: reached, shares_root_key: reached, distinct_custody: apart }
    };
    let targets = machines
        .iter()
        .enumerate()
        .map(|(n, points)| TargetEvidence {
            target: spud_proto::digest::sha256_hex(format!("example-machine-{n}").as_bytes()),
            vaults: points.iter().map(|p| &p.vault).collect::<std::collections::BTreeSet<_>>().into_iter().map(vault).collect(),
            points: points.to_vec(),
        })
        .collect();
    let max_age = MaxAges { backup: 2 * DAY, verification: 14 * DAY, restore: 90 * DAY };
    evaluate(&BackupEvidence { schema: EVIDENCE_SCHEMA.into(), targets }, max_age, EvaluationClock::Qualified(made)).unwrap()
}

/// The report `spudd`'s own offline check writes at `made` about a host with a container that is
/// root on it and a listener bound wider than declared, through the two files the owner names.
fn host_posture(w: &World, made: i64) -> PathBuf {
    use spud_intel::posture_pack::{FindingCode, PACK_SCHEMA, SNAPSHOT_SCHEMA};
    use spudd::opt_in_posture::{evaluate_offline, write_posture_snapshot_atomic};
    let pack = serde_json::json!({"schema": PACK_SCHEMA, "pack_id": "pack-1", "host_id": "host-a", "authored_at": made - 86_400,
        "expires_at": made + 86_400, "max_snapshot_age_secs": 86_400,
        "listeners": [{"proto": "tcp", "port": 8443, "bind": "loopback"}], "configs": [],
        "containers": [{"id": "example-app"}]});
    let seen = serde_json::json!({"schema": SNAPSHOT_SCHEMA, "host_id": "host-a", "retrieved_at": made - 600, "expires_at": made + 86_400,
        "listeners_complete": true, "listeners": [{"proto": "tcp", "port": 8443, "address": "192.0.2.10"}], "containers_complete": true,
        "containers": [{"id": "example-app", "privileged": true, "host_network": false, "host_pid": false, "host_ipc": false,
            "mounts": [{"host_path": "/var/run/docker.sock", "writable": true}]}]});
    let section = spudd::opt_in_intel::IntelSection {
        posture_pack: Some(private_file(w, "pack.json", &serde_json::to_vec(&pack).unwrap())),
        posture_snapshot: Some(private_file(w, "snapshot.json", &serde_json::to_vec(&seen).unwrap())),
        ..Default::default()
    };
    let report = evaluate_offline(&section, made).unwrap().unwrap();
    let found: Vec<_> = report.findings.iter().map(|f| f.code).collect();
    for code in [FindingCode::ContainerPrivileged, FindingCode::ContainerDaemonSocket, FindingCode::UnexpectedBind] {
        assert!(found.contains(&code), "{found:?}");
    }
    let path = w.root.join("host-posture.json");
    write_posture_snapshot_atomic(&path, &report).unwrap();
    path
}

/// The files `spud-backup` and `spudd`'s own posture check write, read by the console `spudd`
/// serves. The console keeps its own copy of both schemas.
#[test]
fn what_the_backup_and_host_posture_producers_write_is_on_the_live_console() {
    use spud_backup::posture::{Finding, PostureState, TrustDomain};
    use spud_console::{backup_posture as backups_page, posture_pack as posture_page};
    const BACKUPS: &str = "/backups/posture";
    const POSTURE: &str = "/posture";
    // The console depends on neither producer: nothing else holds them to each other.
    assert_eq!(backups_page::POSTURE_SCHEMA, spud_backup::posture::POSTURE_SCHEMA);
    assert_eq!(backups_page::MAX_POSTURE_JSON_BYTES, spud_backup::posture::MAX_POSTURE_BYTES);
    assert_eq!(backups_page::LIMITATIONS.map(|(code, _)| code), spud_backup::posture::LIMITATIONS);
    assert_eq!(posture_page::REPORT_SCHEMA, spud_intel::posture_pack::REPORT_SCHEMA);
    assert_eq!(posture_page::MAX_REPORT_JSON_BYTES, spud_intel::limits::MAX_PACK_REPORT_BYTES);

    let w = World::new();
    let now = fresh(&w);
    let made = now as i64 - 5;
    // One machine's only copy is beside it. The other's newest is too, and its independent copy,
    // once proven, is thirty days old: the two overall answers are of two different copies.
    let beside = proven_copy(1, 10, made, 60);
    let (stale, current) = (proven_copy(2, 11, made, 30 * 86_400), proven_copy(2, 12, made, 120));
    let both = backup_posture(made, &[std::slice::from_ref(&beside), &[beside.clone(), stale.clone()]]);
    let split = backup_posture(made, &[&[beside.clone(), stale]]);
    let apart = backup_posture(made, &[&[beside, current.clone()]]);
    let alone = backup_posture(made, &[&[current]]);
    assert_eq!(both.overall_trust_domain(), TrustDomain::SameRootKeyDomain);
    for report in [&split, &apart, &alone] {
        let overall = (report.overall_state(), report.overall_trust_domain());
        assert_eq!(overall, (PostureState::DisposableRestoreProven, TrustDomain::IndependentCustody));
    }
    for report in [&both, &split, &apart] {
        assert!(report.findings().contains(&Finding::NotIndependentTrustDomain));
    }
    let write = |report: &spud_backup::posture::BackupPosture| private_file(&w, "backups.json", report.to_canonical_json().unwrap().as_bytes());
    let backups_file = write(&both);
    let posture_file = host_posture(&w, made);
    assert_eq!(fs::metadata(&w.root).unwrap().permissions().mode() & 0o777, 0o700);
    for file in [&backups_file, &posture_file] {
        assert_eq!(fs::metadata(file).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let state_before = main_files(&w.state);

    // Not configured: both addresses are an ordinary 404, whatever lies beside the settings.
    let off = Console::start_configured(w.reader(), now, console_config(&w, "").1);
    for path in [BACKUPS, POSTURE] {
        assert_eq!(off.get(path), (404, "not_found".into()), "{path}");
    }
    drop(off);

    // Each key turns on its own page and no other.
    let keys = [(format!("backup_posture_input = {backups_file:?}\n"), BACKUPS), (format!("posture_pack_input = {posture_file:?}\n"), POSTURE)];
    for (line, page) in &keys {
        let console = Console::start_configured(w.reader(), now, console_config(&w, line).1);
        for path in [BACKUPS, POSTURE] {
            assert_eq!(console.get(path).0, if path == *page { 200 } else { 404 }, "{line}: {path}");
        }
    }

    let console = Console::start_configured(w.reader(), now, console_config(&w, &keys.map(|(line, _)| line).concat()).1);
    let bearer = format!("Bearer {}", console.token);
    let host = console.addr.to_string();
    let (_, home) = console.get("/");
    for path in [BACKUPS, POSTURE] {
        assert!(home.contains(&format!("<a href=\"{path}\">")), "{path}");
        let (status, html) = console.get(path);
        assert_eq!(status, 200, "{path}");
        assert!(html.contains("Recorded, not live.") && !html.contains("is not shown."), "{path}: {html}");
        assert!(!html.contains(w.root.to_str().unwrap()) && !html.contains(&console.token), "{path}");
        let (status, _, body) = send(console.addr, "HEAD", path, &[("Authorization", &bearer)], "");
        assert_eq!((status, body.as_str()), (200, ""), "HEAD {path}");
        // Without the token, or with a wrong one.
        for token in [None, Some("x".repeat(43))] {
            assert_eq!(request(console.addr, "GET", path, token.as_deref(), &host).0, 401, "{path} {token:?}");
            assert_eq!(request(console.addr, "POST", path, token.as_deref(), &host), (403, "csrf_required".into()), "{path} {token:?}");
        }
        // With it, reading only.
        for method in ["POST", "PUT", "PATCH", "DELETE"] {
            let (status, head, _) = send(console.addr, method, path, &[("Authorization", &bearer)], "");
            assert_eq!(status, 405, "{method} {path}");
            assert!(head.lines().any(|l| l.eq_ignore_ascii_case("allow: GET, HEAD")), "{method} {path}: {head}");
        }
    }

    // A vault inside the machine's own trust domain: the alert is before the state that looks good,
    // once for the report and once for each machine, and nothing is drawn as good.
    let alert = "<div class=\"notice tone-bad\" role=\"alert\">";
    let backups = || {
        let (status, html) = console.get(BACKUPS);
        assert_eq!(status, 200);
        assert!(!html.contains("is not shown."), "{html}");
        html
    };
    let alarmed = |html: &str, alerts: usize| {
        assert_eq!((html.matches(alert).count(), html.matches(backups_page::NOT_INDEPENDENT).count()), (alerts, alerts), "{html}");
        assert!(html.find(alert).unwrap() < html.find("Newest backup").unwrap(), "{html}");
        assert!(html.contains("not_independent_trust_domain"), "{html}");
        let newest = html.matches("<dt>Newest backup</dt><dd><span class=\"status tone-info\">Disposable restore proven</span>").count();
        assert_eq!(newest, alerts, "never green: {html}");
    };
    let nothing_green = |html: &str| assert!(!html.contains("tone-ok") && !html.contains("mark-ok"), "{html}");
    const WEAKER: &str = "Independent copy is weaker";
    let html = backups();
    alarmed(&html, 3);
    nothing_green(&html);
    assert!(html.contains("no verified backup is known to lie outside it.") && html.contains("no_independent_recovery_point"), "{html}");
    assert_eq!(html.matches(WEAKER).count(), 1, "the second machine's own card: {html}");

    // The split copy alone. The report's two overall answers are its best ones, and each is of
    // another copy: the page says so beside them, and that the independent copy is too old.
    write(&split);
    let html = backups();
    alarmed(&html, 2);
    nothing_green(&html);
    assert_eq!(html.matches(WEAKER).count(), 2, "for the report, and for the machine: {html}");
    assert!(html.contains("it does not show as much as the newest one does.") && html.contains("The independent copy is not the newest."), "{html}");
    let row = html.split("Last in independent custody").nth(1).and_then(|r| r.split("</tr>").next()).unwrap();
    assert!(row.contains("Too old") && row.contains("Independent custody"), "{row}");

    // A current independent copy: no longer weaker, and the vault beside the machine still alarms.
    // Green is in that copy's own row alone.
    write(&apart);
    let html = backups();
    alarmed(&html, 2);
    assert!(!html.contains(WEAKER) && html.matches("status tone-ok").count() == 1, "{html}");
    // Only one held independently, and nothing else, is without an alert.
    write(&alone);
    let html = backups();
    assert!(html.contains("tone-ok") && !html.contains(alert) && !html.contains(WEAKER), "{html}");

    // A container that is root on the host comes first, as the alert, before the comparison.
    let (_, html) = console.get(POSTURE);
    let first = html.find(alert).unwrap();
    assert!(html[first..html[first..].find("</div>").unwrap() + first].contains(posture_page::ROOT_EQUIVALENT), "{html}");
    assert!(first < html.find("What you declared, against a recorded export of the host").unwrap(), "{html}");
    for want in ["1 container on this host amount to root on it", "Containers that amount to root", "example-app", "container_privileged",
        "container_daemon_socket", "Unexpected and wildcard binds", "unexpected_bind", "TCP port 8443, on a public address", "Differs"] {
        assert!(html.contains(want), "{want}: {html}");
    }
    assert!(!html.contains("192.0.2.10") && !html.contains("docker.sock"), "{html}");
    assert_eq!(main_files(&w.state), state_before, "the state directory is as it was");
}

/// A retrospective report made by `spud-cases` from this manager's own queue, read-only, shown on
/// the case pages beside their incident timelines.
#[test]
fn a_real_retrospective_report_from_the_live_queue_is_on_the_case_pages() {
    use spud_cases::retrospective::{LinkKind, RetrospectiveRequest, link_from_store};
    let w = World::full();
    let ids = case_ids(&w.state.join("shadow-queue.sqlite"));
    let queue = spud_store::DbPath::new(w.state.join("shadow-queue.sqlite")).unwrap();
    let sealed = case_ids(&sealed_parts(&w.state)[0]).remove(0);
    let db = spud_store::open_ro(&queue, &spud_store::OpenOptions::read_only()).unwrap();
    let make = |case_ids: Vec<String>, link_kinds| {
        let request = RetrospectiveRequest { case_ids, time_window_secs: None, link_kinds };
        link_from_store(&db, &request).unwrap()
    };
    let observable = vec![LinkKind::SharedSourceIp, LinkKind::SharedRuleId, LinkKind::OverlappingTimeWindow];
    let whole = make(ids[..3].to_vec(), Some(observable));
    assert!(!whole.incomplete && !whole.links.is_empty(), "{whole:?}");
    // With a sealed case, and kinds a stored case cannot show: incomplete, and it says why.
    let partial = make(vec![ids[0].clone(), ids[1].clone(), sealed], None);
    assert!(partial.incomplete && partial.unavailable_case_ids.len() + partial.missing_case_ids.len() == 1, "{partial:?}");
    let now = fresh(&w);
    for (name, report) in [("whole.json", &whole), ("partial.json", &partial)] {
        let file = private_file(&w, name, &serde_json::to_vec(report).unwrap());
        let console = Console::start_configured(w.reader(), now, console_config(&w, &format!("incident_timeline = true\nretrospective_report = {file:?}\n")).1);
        let (status, page) = console.get(&format!("/cases/{}", ids[0]));
        assert_eq!(status, 200);
        marked(&page);
        assert!(page.contains("aria-label=\"Incident timeline\"") && page.contains("The manager stored the case."), "{name}: {page}");
        assert!(page.contains("aria-label=\"Related cases\"") && !page.contains("is not shown."), "{name}: {page}");
        assert!(page.contains(&format!("<a href=\"/cases/{}\">", ids[1])), "{name}");
        assert_eq!(page.contains("(incomplete_at_bound)"), report.incomplete, "{name}");
        assert_eq!(console.get(&format!("/cases/{}", ids[1])).0, 200);
        // A case the report does not select has its own timeline and no card.
        let (_, other) = console.get(&format!("/cases/{}", ids[5]));
        assert!(other.contains("aria-label=\"Incident timeline\"") && !other.contains("Related cases"), "{name}");
    }
}

/// What each producer's own snapshot writer files is what the console reads.
#[test]
fn what_the_snapshot_writers_file_is_accepted_by_the_console() {
    use spud_console::{action_readiness as readiness_page, backup_posture as backups_page, notification_backlog as backlog_page, recovery_checklist as recovery_page};
    let w = World::new();
    let made = fresh(&w) as i64 - 5;
    let event = spud_proto::types::EventId::parse(&format!("evt-{:064x}", 7)).unwrap();
    let case_id = spud_proto::types::CaseId::from_event(&event);
    let path = |name: &str| w.root.join(name);
    let filed = |name: &str| {
        assert_eq!(fs::metadata(path(name)).unwrap().permissions().mode() & 0o777, 0o600, "{name}");
        fs::read(path(name)).unwrap()
    };

    spud_notify::snapshot::write_backlog_snapshot_atomic(&path("backlog.json"), &notification_backlog(made as f64)).unwrap();
    backlog_page::parse(&filed("backlog.json")).unwrap();

    for points in [&[proven_copy(1, 10, made, 60)][..], &[proven_copy(2, 12, made, 120)]] {
        spud_backup::posture_writer::write_posture_snapshot_atomic(&path("backups.json"), &backup_posture(made, &[points])).unwrap();
        backups_page::parse(&filed("backups.json")).unwrap();
    }
    for settled in [true, false] {
        let readiness = action_readiness(&case_id, made, settled);
        spud_response::readiness::snapshot::write_readiness_snapshot_atomic(&path("readiness.json"), &readiness).unwrap();
        readiness_page::parse(&filed("readiness.json")).unwrap();
        let recovery = recovery_checklist(&w, &event, made, settled);
        spud_remediate::recovery::snapshot::write_recovery_snapshot_atomic(&path("recovery.json"), &recovery).unwrap();
        recovery_page::parse(&filed("recovery.json")).unwrap();
    }
}

/// `spudd notification-backlog-refresh` on the state of a manager that is still running: what it
/// files is the outbox's own projection, and the console shows it.
#[test]
fn the_backlog_command_files_what_the_live_console_shows() {
    use spud_console::notification_backlog as backlog_page;
    let mut w = World::new();
    w.admit_alerts();
    let output = w.root.join("backlog.json");
    let refresh = |state: &Path, output: &Path| {
        let done = std::process::Command::new(env!("CARGO_BIN_EXE_spudd"))
            .arg("notification-backlog-refresh")
            .arg("--state")
            .arg(state)
            .arg("--output")
            .arg(output)
            .output()
            .unwrap();
        (done.status.code().unwrap(), String::from_utf8(done.stdout).unwrap(), String::from_utf8(done.stderr).unwrap())
    };
    let before = main_files(&w.state);
    // Made, and made again over itself.
    for _ in 0..2 {
        let (code, line, error) = refresh(&w.state, &output);
        assert_eq!((code, error.as_str()), (0, ""), "{line}");
        let line: serde_json::Value = serde_json::from_str(&line).unwrap();
        let meta = fs::symlink_metadata(&output).unwrap();
        assert!(meta.is_file() && meta.mode() & 0o7777 == 0o600 && meta.nlink() == 1);
        let bytes = fs::read(&output).unwrap();
        backlog_page::parse(&bytes).unwrap();
        // Byte for byte what the library says of this outbox at that time.
        let outbox = spud_store::DbPath::new(w.state.join("shadow-queue.sqlite")).unwrap();
        let outbox = spud_store::open_ro(&outbox, &spud_store::OpenOptions::read_only()).unwrap();
        let made = line["observed_at"].as_u64().unwrap() as f64;
        let expected = spud_notify::snapshot::project_from_databases(&outbox, None, made).unwrap();
        drop(outbox);
        assert!(expected.total > 0, "alerts that would page are in the outbox");
        assert_eq!(String::from_utf8(bytes.clone()).unwrap(), expected.canonical());
        let mut said: Vec<&str> = line.as_object().unwrap().keys().map(String::as_str).collect();
        said.sort_unstable();
        assert_eq!(said, ["awaiting_send", "execution", "observed_at", "snapshot_sha256", "status", "total"]);
        assert_eq!((line["status"].as_str(), line["execution"].as_str()), (Some("refreshed"), Some("none")));
        assert_eq!((&line["total"], &line["awaiting_send"]), (&expected.total.into(), &expected.awaiting_send.into()));
        assert_eq!(line["snapshot_sha256"], spud_proto::digest::sha256_hex(&bytes).as_str());

        let console = Console::start_configured(
            w.reader(),
            made + 5.0,
            console_config(&w, &format!("notification_backlog_input = {output:?}\n")).1,
        );
        let (status, page) = console.get("/notifications/backlog");
        assert_eq!(status, 200);
        marked(&page);
        assert!(page.contains("Recorded, not live.") && !page.contains("is not shown."), "{page}");
    }

    // Refused: a fixed code, nothing written, and the file from before left as it was.
    let kept = (fs::read(&output).unwrap(), fs::metadata(&output).unwrap().ino());
    let open = w.root.join("open");
    fs::create_dir(&open).unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o755)).unwrap();
    let link = w.root.join("link.json");
    std::os::unix::fs::symlink(&output, &link).unwrap();
    let empty = w.root.join("shadow-manager-empty");
    fs::create_dir(&empty).unwrap();
    fs::set_permissions(&empty, fs::Permissions::from_mode(0o700)).unwrap();
    for (state, file, code) in [
        (&w.state, w.state.join("backlog.json"), "notification_snapshot_in_state"),
        (&w.state, open.join("../shadow-manager-test/backlog.json"), "notification_snapshot_in_state"),
        (&w.state, PathBuf::from("backlog.json"), "notification_snapshot_path"),
        (&w.state, w.root.join("absent/backlog.json"), "notification_snapshot_directory"),
        (&w.state, open.join("backlog.json"), "directory_permissions"),
        (&w.state, link, "symbolic_path_refused"),
        (&w.root, output.clone(), "shadow_state_name_required"),
        (&empty, output.clone(), "db_missing"),
    ] {
        let (status, line, error) = refresh(state, &file);
        assert_eq!((status, line.as_str(), error.trim_end()), (2, "", format!("spudd: {code}").as_str()), "{file:?}");
    }
    // A manager's marker with no outbox beside it is not an empty backlog.
    fs::write(empty.join("SHADOW-LIVE"), fs::read(w.state.join("SHADOW-LIVE")).unwrap()).unwrap();
    fs::set_permissions(empty.join("SHADOW-LIVE"), fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(refresh(&empty, &output).2.trim_end(), "spudd: store_missing");
    assert_eq!((fs::read(&output).unwrap(), fs::metadata(&output).unwrap().ino()), kept);
    assert_eq!(fs::read_dir(&open).unwrap().count(), 0);
    assert_eq!(main_files(&w.state), before, "the manager's files are only read");
}

/// `spud-cases`' own custody audit of this manager's stores, or of a copy of them, filed by its
/// own writer and shown on the live console.
#[test]
fn a_real_custody_audit_of_the_live_stores_is_on_the_live_console() {
    use spud_cases::custody_audit::{AuditLimits, AuditOptions, Companion, CustodyReport, IncompleteReason, Reason, ScanLimit, Scope, Status, audit_case_custody};
    use spud_cases::snapshot::write_custody_audit_snapshot_atomic;
    use spud_console::custody_audit as custody_page;
    use spud_store::rusqlite::Connection;
    const CUSTODY: &str = "/custody";
    const CLEAN: &str = "No anomalies found";
    // The console does not depend on `spud-cases`: nothing else holds the two to each other.
    assert_eq!(custody_page::REPORT_SCHEMA, spud_cases::custody_audit::SCHEMA);
    assert_eq!(custody_page::MAX_REPORT_JSON_BYTES, spud_cases::custody_audit::MAX_REPORT_BYTES);
    assert_eq!(custody_page::MAX_FINDINGS, spud_cases::custody_audit::MAX_FINDINGS);
    assert_eq!(custody_page::MAX_INCOMPLETE_LISTED, spud_cases::custody_audit::MAX_INCOMPLETE_LISTED);

    let w = World::full();
    let now = fresh(&w);
    let state_before = main_files(&w.state);
    let store = |stores: &Path, name: &str| {
        spud_store::open_ro(&spud_store::DbPath::new(stores.join(name)).unwrap(), &spud_store::OpenOptions::read_only()).unwrap()
    };
    // The queue with everything that belongs to it and is there; this manager has no closing
    // ledger, and neither an archive nor segments before its first case is archived.
    let audit = |stores: &Path, limits: AuditLimits| {
        let (queue, segments) = (store(stores, "shadow-queue.sqlite"), stores.join("archive-segments"));
        let archive = stores.join("shadow-archive.sqlite").exists().then(|| store(stores, "shadow-archive.sqlite"));
        let options = AuditOptions {
            archive: archive.as_ref().map_or(Companion::Absent, |db| Companion::Present(db)),
            segments: if segments.exists() { Companion::Present(segments.as_path()) } else { Companion::Absent },
            ledger: Companion::Absent,
            limits,
            ..Default::default()
        };
        audit_case_custody(&queue, &options).unwrap()
    };
    // A manager that has only just stored its cases: none has ended incomplete yet.
    let mut early = World::new();
    append(&early.root.join("alerts"), &fixture_lines());
    early.poll(0);
    let clean = audit(&early.state, AuditLimits::default());
    assert_eq!((clean.status, clean.counts.incomplete_cases), (Status::NoAnomaliesFound, 0), "{clean:?}");
    assert!(clean.unchecked.is_empty() && clean.counts.unverified_refs == 0 && clean.counts.hot_cases > 0, "{clean:?}");
    // This one has no reviewer, so each of its cases, in all three places, ended incomplete.
    let incomplete = audit(&w.state, AuditLimits::default());
    let c = &incomplete.counts;
    assert!(c.hot_cases > 0 && c.archived_cases > 0 && c.sealed_cases > 0, "{incomplete:?}");
    assert_eq!((incomplete.status, c.incomplete_cases), (Status::NoAnomaliesFound, c.total_cases), "{incomplete:?}");
    assert!(incomplete.incomplete.iter().all(|i| i.reason == IncompleteReason::StoredIncomplete), "{incomplete:?}");
    let stopped = audit(&w.state, AuditLimits { max_rows: 1, ..Default::default() });
    assert_eq!((stopped.status, stopped.scan_limits.as_slice()), (Status::ScanIncomplete, &[ScanLimit::RowLimit][..]));
    // The queue alone: its three companions were not given.
    let unchecked = audit_case_custody(&store(&w.state, "shadow-queue.sqlite"), &AuditOptions::default()).unwrap();
    assert_eq!((unchecked.status, unchecked.unchecked.as_slice()), (Status::NoAnomaliesFound, &[Scope::Archive, Scope::Ledger, Scope::Segments][..]));
    assert!(unchecked.counts.unverified_refs > 0, "{unchecked:?}");

    // A copy of the stores, with the evidence of one of the incomplete cases altered.
    let copy = w.root.join("copy");
    for dir in ["", "archive-segments"] {
        fs::create_dir(copy.join(dir)).unwrap();
        fs::set_permissions(copy.join(dir), fs::Permissions::from_mode(0o700)).unwrap();
        for file in fs::read_dir(w.state.join(dir)).unwrap().map(|e| e.unwrap()).filter(|e| e.path().extension().is_some_and(|x| x == "sqlite")) {
            fs::copy(file.path(), copy.join(dir).join(file.file_name())).unwrap();
        }
    }
    let ids = case_ids(&copy.join("shadow-queue.sqlite"));
    let altered = Connection::open(copy.join("shadow-queue.sqlite")).unwrap();
    assert_eq!(altered.execute("UPDATE events SET body_digest=?1 WHERE id=?2", [&"0".repeat(64), &ids[1]]).unwrap(), 1);
    altered.close().unwrap();
    let damaged = audit(&copy, AuditLimits::default());
    assert_eq!((damaged.status, damaged.counts.incomplete_cases), (Status::AnomaliesFound, c.incomplete_cases), "{damaged:?}");
    assert!(damaged.findings.iter().any(|f| f.reason == Reason::BodyDigestMismatch && f.subject == format!("case:{}", ids[1])), "{damaged:?}");

    // Filed by the writer: a 0600 file in a 0700 folder, and never among the stores.
    let reports = w.root.join("reports");
    fs::create_dir(&reports).unwrap();
    fs::set_permissions(&reports, fs::Permissions::from_mode(0o700)).unwrap();
    let file = reports.join("custody.json");
    let write = |report: &CustodyReport| {
        assert!(write_custody_audit_snapshot_atomic(&w.state.join("custody.json"), report, &[&w.state]).is_err());
        write_custody_audit_snapshot_atomic(&file, report, &[&w.state, &copy]).unwrap();
        assert_eq!(fs::metadata(&reports).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        custody_page::parse(&fs::read(&file).unwrap()).unwrap();
    };
    write(&clean);

    // Not configured: an ordinary 404, whatever lies beside the settings.
    let off = Console::start_configured(w.reader(), now, console_config(&w, "").1);
    assert_eq!(off.get(CUSTODY), (404, "not_found".into()));
    assert!(!off.get("/").1.contains(CUSTODY));
    drop(off);

    let console = Console::start_configured(w.reader(), now, console_config(&w, &format!("case_custody_audit_input = {file:?}\n")).1);
    let (bearer, host) = (format!("Bearer {}", console.token), console.addr.to_string());
    assert!(console.get("/").1.contains("<a href=\"/custody\">"));
    // Behind the token like every page, and reading only.
    for token in [None, Some("x".repeat(43))] {
        assert_eq!(request(console.addr, "GET", CUSTODY, token.as_deref(), &host).0, 401, "{token:?}");
    }
    for method in ["POST", "PUT", "PATCH", "DELETE"] {
        assert_eq!(send(console.addr, method, CUSTODY, &[("Authorization", &bearer)], "").0, 405, "{method}");
    }
    let page = |report: &CustodyReport| {
        write(report);
        let (status, html) = console.get(CUSTODY);
        assert_eq!(status, 200);
        marked(&html);
        assert!(html.contains("Recorded, not live.") && !html.contains("is not shown."), "{html}");
        assert!(!html.contains("tone-ok") && !html.contains("mark-ok"), "never green: {html}");
        assert!(!html.contains(w.root.to_str().unwrap()) && !html.contains(&console.token), "{html}");
        html
    };
    // One card's part of the page.
    let part = |html: &str, title: &str| {
        let part = &html[html.find(&format!("<section class=\"card\" aria-label=\"{title}\"")).unwrap_or_else(|| panic!("{title}: {html}"))..];
        part[..part.find("</section>").unwrap()].to_owned()
    };
    let warned = |html: &str| [custody_page::ANOMALIES, custody_page::NOT_ALL_CHECKED, custody_page::STOPPED].map(|w| html.contains(w));

    let html = page(&clean);
    assert!(html.contains(CLEAN), "{html}");
    assert_eq!(warned(&html), [false; 3], "{html}");

    assert!(part(&html, "Incomplete cases").contains("None among the cases read."), "{html}");

    // An incomplete case is not damage: on its own card, and nothing is called an anomaly.
    let html = page(&incomplete);
    assert!(html.contains(CLEAN) && warned(&html) == [false; 3], "{html}");
    let (kept, wrong) = (part(&html, "Incomplete cases"), part(&html, "Integrity anomalies"));
    assert!(ids.iter().all(|id| kept.contains(id) && !wrong.contains(id)), "{html}");

    // Beside damage the two stay on cards of their own, and the damage is said first. The altered
    // case is on both; another incomplete one is not damaged by it.
    let html = page(&damaged);
    assert!(!html.contains(CLEAN) && warned(&html) == [true, false, false], "{html}");
    assert!(html.find("<div class=\"notice tone-bad\" role=\"alert\">").unwrap() < html.find("Anomalies found").unwrap(), "{html}");
    let (kept, wrong) = (part(&html, "Incomplete cases"), part(&html, "Integrity anomalies"));
    assert!(ids.iter().all(|id| kept.contains(id)) && kept.contains("stored_incomplete") && !kept.contains("body_digest_mismatch"), "{kept}");
    assert!(wrong.contains(&ids[1]) && wrong.contains("body_digest_mismatch") && !wrong.contains(&ids[0]), "{wrong}");

    // What was not checked, or not reached, is never shown as clean.
    let html = page(&unchecked);
    assert!(!html.contains(CLEAN) && html.contains("Not fully checked"), "{html}");
    assert_eq!(warned(&html), [false, true, false], "{html}");
    let html = page(&stopped);
    assert!(!html.contains(CLEAN) && html.contains("Not finished"), "{html}");
    assert_eq!(warned(&html), [false, false, true], "{html}");
    assert_eq!(main_files(&w.state), state_before, "the state directory is as it was");
}

#[test]
fn the_console_refuses_a_folder_open_to_others_or_inside_the_state_directory() {
    let w = World::new();
    let open = w.root.join("open");
    fs::create_dir(&open).unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o755)).unwrap();
    let settings = |store: PathBuf| spud_console::phone::SignInSettings { operator_store: store, answer_inbox: None, public_host: None, change_inbox: None };
    let refused = |si: spud_console::phone::SignInSettings| {
        spudd::live_console::prepare_console_folders(Some(&w.state), Some(&si)).unwrap_err().to_string()
    };
    assert!(refused(settings(open.join("operator.sqlite"))).contains("console_folder_not_private"));
    assert!(refused(settings(w.state.join("operator.sqlite"))).contains("console_store_in_state_directory"));
    assert!(refused(settings(w.root.join("missing").join("deeper").join("operator.sqlite"))).contains("console_folder_create"));
    // A config without sign-in has nothing to mint into.
    let (path, _) = console_config(&w, "");
    assert!(spudd::live_console::mint_ticket(&path, Arc::new(|| 0.0)).err().unwrap().to_string().contains("console_sign_in_not_set_up"));
}

#[test]
fn a_health_record_older_than_three_minutes_is_stale_never_live() {
    let w = World::full();
    let written = (T0 + w.now) as f64;
    let console = Console::start(w.reader(), written + 10.0);
    assert!(console.get("/").1.contains("Health record is current"));
    // Exactly at the limit it is still current; a second past, it is stale.
    console.set_now(written + 180.0);
    assert!(console.get("/").1.contains("Health record is current"));
    console.set_now(written + 181.0);
    let (status, page) = console.get("/");
    assert_eq!(status, 200);
    assert!(page.contains("STALE") && page.contains("not live") && page.contains("stale-values"));
    assert!(!page.contains("Health record is current"));
    assert!(page.contains("UTC"), "stale numbers say when they were written");
    // A clock far behind the record is not "live" either.
    console.set_now(written - 3600.0);
    assert!(!console.get("/").1.contains("Health record is current"));
    // No record at all, and an unreadable one, are unknown, not empty.
    fs::remove_file(w.state.join("health.json")).unwrap();
    let page = console.get("/").1;
    assert!(page.contains("unknown") && page.contains("health_missing") && !page.contains("Health record is current"));
    fs::write(w.state.join("health.json"), b"{ not json").unwrap();
    fs::set_permissions(w.state.join("health.json"), fs::Permissions::from_mode(0o600)).unwrap();
    assert!(console.get("/").1.contains("health_unreadable"));
}

#[test]
fn a_record_with_unknown_extra_fields_and_another_builds_state_still_render() {
    let w = World::full();
    let mut health = w.health();
    health["field_from_a_newer_build"] = serde_json::json!({"nested": [1, {"deep": true}], "text": "<b>x</b>"});
    health["feeds"]["unifi"]["new_gauge"] = serde_json::json!(12);
    health["feeds"]["a_new_input"] = serde_json::json!({"state": "following", "surprise": [1, 2]});
    health["counters"]["a_new_counter"] = serde_json::json!(5);
    health["publication"] = serde_json::json!("some_new_mode");
    fs::write(w.state.join("health.json"), serde_json::to_vec(&health).unwrap()).unwrap();
    let console = Console::start(w.reader(), fresh(&w));
    let (status, page) = console.get("/");
    assert_eq!(status, 200);
    assert!(page.contains("a_new_counter") && page.contains("a_new_input") && page.contains("On (some_new_mode)"));
    assert!(!page.contains("<b>x</b>"));

    // The checkpoint a different build wrote is never opened, so it cannot refuse the state.
    let queue = w.state.join("shadow-queue.sqlite");
    let db = spud_store::rusqlite::Connection::open(&queue).unwrap();
    let body: Vec<u8> = db.query_row("SELECT body FROM detection_checkpoint WHERE id=1", [], |r| r.get(0)).unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    value["build"] = serde_json::Value::String("0".repeat(64));
    value["format_from_the_future"] = serde_json::json!(99);
    let bytes = spud_proto::canonical::to_vec(&spud_proto::Value::try_from(value).unwrap());
    let digest = spud_proto::digest::sha256_hex(&bytes).as_str().to_owned();
    db.execute("UPDATE detection_checkpoint SET body=?1,digest=?2 WHERE id=1", (bytes, digest)).unwrap();
    drop(db);
    let (status, list) = console.get("/case-list");
    assert_eq!(status, 200);
    assert!(rows(&list) > 0 && !list.contains("unknown."));
    let hot_id = first_case(&list);
    assert!(console.get(&format!("/cases/{hot_id}")).1.contains("Shadow case."));
}

#[test]
fn the_case_list_pages_and_filters_over_hot_archived_and_sealed_cases() {
    let w = World::full();
    let cold = w.live.manager().cold_usage().unwrap();
    let hot = w.hot() as u64;
    let console = Console::start(w.reader(), fresh(&w));

    // Hot: 22 unifi + 1 NAS; twenty to a page, newest first, with the input named.
    let (status, p1) = console.get("/case-list");
    assert_eq!(status, 200);
    assert_eq!(rows(&p1), 20);
    assert!(p1.contains(&format!("{hot} cases in the working store.")), "{p1}");
    assert!(p1.contains(&format!("Page 1 of {}", hot.div_ceil(20))));
    assert!(p1.contains("Older →") && !p1.contains("Newer"));
    let (_, p2) = console.get("/case-list?page=2");
    assert_eq!(rows(&p2), (hot - 20) as usize);
    assert!(p2.contains("Newer") && !p2.contains("Older →"));
    // Filters: by input, by severity and by state, alone and together.
    let (_, unifi) = console.get("/case-list?input=unifi");
    assert!(unifi.contains("22 cases match in the working store.") && !unifi.contains("truenas</span>"), "{unifi}");
    let (_, nas) = console.get("/case-list?input=truenas");
    assert!(nas.contains("1 case matches in the working store.") && rows(&nas) == 1 && nas.contains("truenas</span>"), "{nas}");
    let (_, none) = console.get("/case-list?input=alerts");
    assert!(none.contains("No cases match."));
    let (_, low) = console.get("/case-list?severity=critical&input=unifi");
    assert!(low.contains("No cases match."));
    let (_, incomplete) = console.get("/case-list?state=incomplete&input=unifi");
    assert!(incomplete.contains("22 cases match in the working store."), "{incomplete}");
    let (_, pending) = console.get("/case-list?state=pending");
    assert!(pending.contains("No cases match."));
    // Bad queries are ignored, never run and never echoed: the page is the plain list.
    for bad in ["/case-list?state=x", "/case-list?input=../x", "/case-list?page=0", "/case-list?unknown=1", "/case-list?store=%27"] {
        let (status, page) = console.get(bad);
        assert_eq!(status, 200, "{bad}");
        assert_eq!(page, p1, "{bad}");
        assert!(!page.contains("../x") && !page.contains("Showing:"), "{bad}");
    }

    // Archived, waiting to be sealed.
    let (_, archived) = console.get("/case-list?store=archived");
    assert_eq!(rows(&archived), cold.waiting_records as usize);
    assert!(archived.contains(&format!("{} in the archived, waiting to be sealed.", cases_words(cold.waiting_records as u64))), "{archived}");
    // Sealed: the newest parts, with the total and the scope said plainly.
    let (_, sealed) = console.get("/case-list?store=sealed");
    assert_eq!(rows(&sealed), (cold.sealed_records as usize).min(20));
    assert!(sealed.contains(&format!("{} in the long-term store.", cases_words(cold.sealed_records as u64))), "{sealed}");
    // The alert file's cases are in the cold stores and carry that input.
    let (_, sealed_alerts) = console.get("/case-list?store=sealed&input=alerts");
    assert!(rows(&sealed_alerts) > 0 && sealed_alerts.contains("from the imported alert file"), "{sealed_alerts}");
}

#[test]
fn a_case_is_found_by_id_in_every_store_and_a_sealed_one_through_the_index() {
    let w = World::full();
    let hot_ids: Vec<String> = w.live.manager().cases(100).unwrap().get("cases").unwrap().as_array().unwrap()
        .iter().map(|c| c.get("event_id").unwrap().as_str().unwrap().to_owned()).collect();
    let archived_id = case_ids(&w.state.join("shadow-archive.sqlite")).remove(0);
    let parts = sealed_parts(&w.state);
    let sealed_id = case_ids(&parts[0]).remove(0);
    let other_part_id = case_ids(&parts[1]).remove(0);
    assert!(w.state.join(spudd::cold_index::INDEX_FILE).exists(), "the manager built its index of sealed cases");
    let console = Console::start(w.reader(), fresh(&w));

    let (status, hot) = console.get(&format!("/cases/{}", hot_ids[0]));
    assert_eq!(status, 200);
    assert!(hot.contains("Shadow case.") && hot.contains("Hot") && hot.contains("Body matched its hash when read"));
    assert!(hot.contains(&hot_ids[0]) && hot.contains("What the alert says") && hot.contains("shadow_no_model"));
    let (_, archived) = console.get(&format!("/cases/{archived_id}"));
    assert!(archived.contains("Archived, waiting to be sealed") && archived.contains(&archived_id) && ["alerts", "unifi", "truenas"].iter().any(|i| archived.contains(i)));
    let (_, sealed) = console.get(&format!("/cases/{sealed_id}"));
    assert!(sealed.contains("Sealed") && sealed.contains(&sealed_id) && sealed.contains("part "));
    assert!(sealed.contains("alerts") || sealed.contains("truenas") || sealed.contains("unifi"));
    // An id nobody holds is "no such case", not an error.
    let missing = format!("evt-{}", "0".repeat(64));
    let (status, page) = console.get(&format!("/cases/{missing}"));
    assert_eq!(status, 200);
    assert!(page.contains("No such case."));
    assert_eq!(console.get("/cases/not-an-id").0, 400);
    assert_eq!(console.get(&format!("/cases/{missing}?x=1")).0, 400);

    // The index names the part, so only that part is opened: a different part that cannot be opened
    // at all does not matter. (A sweep of every part would trip over it.)
    fs::set_permissions(&parts[1], fs::Permissions::from_mode(0o000)).unwrap();
    let (status, page) = console.get(&format!("/cases/{sealed_id}"));
    assert!(status == 200 && page.contains("Shadow case.") && page.contains(&sealed_id));
    let (_, blocked) = console.get(&format!("/cases/{other_part_id}"));
    assert!(blocked.contains("unknown.") || blocked.contains("Store busy"), "an unreadable part is said, not hidden");
    fs::set_permissions(&parts[1], fs::Permissions::from_mode(0o600)).unwrap();

    // Without the index (never built, or lost) a part the index has not covered is probed directly.
    for suffix in ["", "-wal", "-shm"] {
        let _ = fs::remove_file(w.state.join(format!("{}{suffix}", spudd::cold_index::INDEX_FILE)));
    }
    let (_, again) = console.get(&format!("/cases/{other_part_id}"));
    assert!(again.contains("Shadow case.") && again.contains(&other_part_id));
}

#[test]
fn notifications_are_listed_by_state_from_the_outbox() {
    let mut w = World::new();
    append(&w.root.join("alerts"), &fixture_lines());
    w.poll(0);
    w.upkeep(1);
    let health = w.health();
    let by_state = health["notifications"]["by_state"].as_object().unwrap().clone();
    assert!(!by_state.is_empty(), "alerts that would page create outbox rows");
    let total: u64 = by_state.values().map(|v| v.as_u64().unwrap()).sum();
    let console = Console::start(w.reader(), fresh(&w));
    let (status, page) = console.get("/notifications");
    assert_eq!(status, 200);
    assert!(page.contains("Shadow outbox."));
    marked(&page);
    for (state, count) in &by_state {
        assert!(page.contains(&format!("{state} ({count})")), "{state}");
        let (_, filtered) = console.get(&format!("/notifications?state={state}"));
        assert_eq!(rows(&filtered), count.as_u64().unwrap().min(20) as usize);
    }
    assert_eq!(rows(&page), total.min(20) as usize);
    assert!(page.contains("attempt(s)") && page.contains("queued"));
    assert_eq!(console.get("/notifications?state=A%27").0, 400);
    assert_eq!(console.get("/notifications?page=0").0, 400);
}

#[test]
fn the_source_page_shows_positions_counters_and_recorded_gaps_for_every_input() {
    let mut w = World::new();
    append(&w.root.join("alerts"), &fixture_lines());
    append(&w.root.join("nas"), &[NAS.to_owned()]);
    w.poll(0);
    w.poll(0);
    // The alert file is replaced while the manager is stopped: a recorded gap.
    let size = fs::metadata(w.root.join("alerts")).unwrap().len();
    let World { _dir, root, state, live, .. } = w;
    live.close(at(2)).unwrap();
    fs::rename(root.join("alerts"), root.join("alerts.old")).unwrap();
    append(&root.join("alerts"), &fixture_lines());
    let site: &'static SiteConfig = Box::leak(Box::new(
        SiteConfig::from_toml_str(&format!(
            "schema=1\n[feeds.unifi]\npath={:?}\n[feeds.truenas]\npath={:?}\nendpoints=['nas-a.example.test']",
            root.join("unifi"),
            root.join("nas")
        ))
        .unwrap(),
    ));
    let mut live = Live::open(
        LiveOptions {
            source: root.join("alerts"),
            state: state.clone(),
            start: Start::Beginning,
            review: None,
            publication: Default::default(),
            hot_seconds: HOLD_SECONDS,
            headroom_events: 256,
            seal_batch_records: 3,
            pressure: None,
        },
        site,
        "example-collector",
        at(10),
    )
    .unwrap();
    live.poll(at(10)).unwrap();
    live.upkeep(at(11)).unwrap();
    let reader = LiveReader::open(&state, Budget::default()).unwrap();
    let console = Console::start(reader, (T0 + 40) as f64);
    let (status, page) = console.get("/source");
    assert_eq!(status, 200);
    assert!(page.contains("Alert file (example-collector)") && page.contains("Extra input: truenas"));
    assert!(page.contains("Read position") && page.contains("Counters") && page.contains("lines"));
    assert!(page.contains("replaced_while_stopped") && page.contains(&format!("at byte {size}")));
    assert!(page.contains("1 recorded in all"));
    // No agents input here: the device table is empty, and says so rather than failing.
    assert!(page.contains("What the manager has stored from each device") && page.contains("No device has stored records.") && !page.contains("Store busy"));
    drop(live);
}

/// Every page of the live console says which mode the manager is in, the older `/ai` address
/// included, which it shares with the offline console.
#[test]
fn every_live_page_has_the_mode_marker() {
    let w = World::full();
    let console = Console::start(w.reader(), fresh(&w));
    for path in [
        "/", "/case-list", "/notifications", "/source", "/settings", "/model", "/ai", "/traffic", "/sensors",
        "/inventory", "/setup/approvals",
    ] {
        let (status, page) = console.get(path);
        assert_eq!(status, 200, "{path}");
        marked(&page);
    }
}

#[test]
fn a_page_load_while_the_store_is_locked_says_busy_and_returns_quickly() {
    let w = World::full();
    let hot_id = w.live.manager().cases(1).unwrap().get("cases").unwrap().as_array().unwrap()[0]
        .get("event_id").unwrap().as_str().unwrap().to_owned();
    let console = Console::start(w.reader(), fresh(&w));
    // Another connection holds the hot queue's database exclusively, as a writer committing does.
    let other = spud_store::rusqlite::Connection::open(w.state.join("shadow-queue.sqlite")).unwrap();
    other.execute_batch("BEGIN EXCLUSIVE").unwrap();
    for path in ["/case-list".to_owned(), format!("/cases/{hot_id}"), "/notifications".to_owned(), "/case-list?store=hot&input=unifi".to_owned()] {
        let began = Instant::now();
        let (status, page) = console.get(&path);
        let took = began.elapsed();
        assert_eq!(status, 200, "{path}");
        assert!(page.contains("Store busy"), "{path}: {page}");
        assert!(!page.contains("No cases match") && !page.contains("No rows") && !page.contains("No such case"), "{path}");
        marked(&page);
        assert!(took < Duration::from_millis(1500), "{path} took {took:?}");
    }
    // Pages that do not need that store still answer while it is locked.
    assert!(console.get("/").1.contains("Health record is current"));
    let archived = console.get("/case-list?store=archived").1;
    assert!(archived.contains("in the archived, waiting to be sealed.") && !archived.contains("Store busy"), "{archived}");
    assert!(console.get("/source").1.contains("Read position"));
    // The lock goes away and the same page works: nothing was left behind.
    other.execute_batch("ROLLBACK").unwrap();
    drop(other);
    assert!(rows(&console.get("/case-list").1) > 0);
}

/// Every file in the state directory: name, length, modification time and bytes. The manager's
/// connections are closed first, so reading the bytes cannot release any lock it holds.
fn files(state: &Path) -> BTreeMap<String, (u64, i64, i64, String)> {
    fs::read_dir(state)
        .unwrap()
        .flat_map(|e| {
            let path = e.unwrap().path();
            if path.is_dir() {
                fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()).collect::<Vec<_>>()
            } else {
                vec![path]
            }
        })
        .map(|path| {
            let meta = fs::metadata(&path).unwrap();
            let bytes = fs::read(&path).unwrap();
            let name = path.strip_prefix(state).unwrap().to_string_lossy().into_owned();
            (name, (meta.len(), meta.mtime(), meta.mtime_nsec(), spud_proto::digest::sha256_hex(&bytes).as_str().to_owned()))
        })
        .collect()
}

fn every_page(console: &Console, ids: &[String]) {
    let mut paths: Vec<String> = [
        "/", "/case-list", "/case-list?page=2", "/case-list?store=archived", "/case-list?store=sealed",
        "/case-list?input=unifi&severity=low", "/case-list?store=sealed&input=alerts", "/notifications", "/source",
        "/static/console.css",
    ].iter().map(|s| (*s).to_owned()).collect();
    paths.extend(ids.iter().map(|id| format!("/cases/{id}")));
    for path in paths {
        let (status, _) = console.get(&path);
        assert_eq!(status, 200, "{path}");
    }
}

#[test]
fn page_loads_create_change_and_touch_nothing_in_the_state_directory() {
    let w = World::full();
    let archived_id = case_ids(&w.state.join("shadow-archive.sqlite")).remove(0);
    let parts = sealed_parts(&w.state);
    let sealed_id = case_ids(&parts[0]).remove(0);
    let hot_id = w.live.manager().cases(1).unwrap().get("cases").unwrap().as_array().unwrap()[0]
        .get("event_id").unwrap().as_str().unwrap().to_owned();
    let ids = [hot_id, archived_id, sealed_id];

    // While the manager is connected: its write-ahead-log side files exist. The main files are
    // compared by length and modification time (their bytes cannot be read while it holds them).
    let state = w.state.clone();
    let connected_before: BTreeMap<String, (u64, i64, i64)> = fs::read_dir(&state)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_file())
        .map(|p| {
            let m = fs::metadata(&p).unwrap();
            (p.file_name().unwrap().to_string_lossy().into_owned(), (m.len(), m.mtime(), m.mtime_nsec()))
        })
        .collect();
    let console = Console::start(w.reader(), fresh(&w));
    every_page(&console, &ids);
    let connected_after: BTreeMap<String, (u64, i64, i64)> = fs::read_dir(&state)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_file())
        .map(|p| {
            let m = fs::metadata(&p).unwrap();
            (p.file_name().unwrap().to_string_lossy().into_owned(), (m.len(), m.mtime(), m.mtime_nsec()))
        })
        .collect();
    let names = |m: &BTreeMap<String, (u64, i64, i64)>| m.keys().cloned().collect::<Vec<_>>();
    assert_eq!(names(&connected_before), names(&connected_after), "no file created or removed");
    for (name, before) in &connected_before {
        let after = connected_after.get(name).unwrap();
        if name.ends_with("-shm") {
            // The manager's own shared-memory file: report, do not hide, what a reader does to it.
            eprintln!("console_live: {name} before={before:?} after={after:?}");
            continue;
        }
        assert_eq!(before, after, "{name} changed while the manager was connected");
    }

    drop(console);
    // With the manager closed every database has been checkpointed and its side files removed.
    // Now nothing may differ at all, byte for byte, and no side file may appear.
    let World { _dir, live, now, .. } = w;
    live.close(at(now + 1)).unwrap();
    let console = Console::start(LiveReader::open(&state, Budget::default()).unwrap(), (T0 + now) as f64 + 20.0);
    let before = files(&state);
    assert!(!before.keys().any(|n| n.ends_with("-wal") || n.ends_with("-shm") || n.ends_with("-journal")), "{:?}", before.keys());
    every_page(&console, &ids);
    let after = files(&state);
    assert_eq!(before, after, "bytes, lengths and modification times are unchanged and no file appeared");
    drop(console);
    drop(_dir);
}

#[test]
fn the_manager_keeps_admitting_while_pages_load() {
    let mut w = World::full();
    let console = Console::start(w.reader(), fresh(&w));
    let addr = console.addr;
    let token = console.token.clone();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let loads = Arc::new(AtomicU64::new(0));
    let (s2, l2) = (stop.clone(), loads.clone());
    let reader = std::thread::spawn(move || {
        while !s2.load(Ordering::SeqCst) {
            for path in ["/case-list", "/case-list?store=archived", "/notifications", "/source", "/"] {
                let (status, _) = request(addr, "GET", path, Some(&token), &addr.to_string());
                assert_eq!(status, 200, "{path}");
                l2.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
    let before = w.live.health(at(w.now)).unwrap();
    let hot_before = w.hot();
    let mut admitted = 0;
    for _ in 0..4 {
        let mut lines = Vec::new();
        for _ in 0..5 {
            lines.push(distinct(UNIFI, w.next_native, false));
            w.next_native += 1;
        }
        append(&w.root.join("unifi"), &lines);
        let from = w.now + 301;
        let report = w.poll(from);
        assert!(!report.paused, "a page load must not make the manager pause");
        // Five lines are read per poll; they are admitted into the hot queue.
        admitted += 5;
        // And upkeep (archiving, sealing, the health record) carries on too.
        w.upkeep(from + 1);
    }
    stop.store(true, Ordering::SeqCst);
    reader.join().unwrap();
    assert!(loads.load(Ordering::SeqCst) >= 5, "pages were loaded while the manager worked");
    assert_eq!(w.hot() - hot_before, admitted);
    let after = w.live.health(at(w.now)).unwrap();
    assert_eq!(after["store_waits"], before["store_waits"], "the manager never had to wait for a reader");
    assert_eq!(after["holding_batch"], false);
    assert!(after["last_error"].is_null());
    drop(console);
}

#[test]
fn authentication_host_and_method_are_still_enforced() {
    let w = World::full();
    let hot_id = w.live.manager().cases(1).unwrap().get("cases").unwrap().as_array().unwrap()[0]
        .get("event_id").unwrap().as_str().unwrap().to_owned();
    let console = Console::start(w.reader(), fresh(&w));
    let addr = console.addr;
    let host = addr.to_string();
    for path in ["/", "/case-list", "/notifications", "/source", &format!("/cases/{hot_id}")] {
        assert_eq!(request(addr, "GET", path, None, &host).0, 401, "{path} without a token");
        assert_eq!(request(addr, "GET", path, Some(&"x".repeat(43)), &host).0, 401, "{path} with a wrong token");
        assert_eq!(request(addr, "GET", path, Some(&console.token), "evil.example").0, 400, "{path} with a wrong Host");
        assert_eq!(request(addr, "POST", path, Some(&console.token), &host).0, 403, "{path} POST");
        assert_eq!(request(addr, "PUT", path, Some(&console.token), &host).0, 403, "{path} PUT");
        assert_eq!(request(addr, "DELETE", path, Some(&console.token), &host).0, 403, "{path} DELETE");
        assert_eq!(request(addr, "GET", path, Some(&console.token), &host).0, 200, "{path} with the token");
    }
    // A page body never carries the token or a path of the state directory.
    let page = console.get("/").1;
    assert!(!page.contains(&console.token) && !page.contains(&w.root.to_string_lossy().into_owned()));

    // The constant files (stylesheet, icons, manifest) are served without sign-in, exactly the
    // listed ones, each exactly the bytes the build fixed: nothing of the site, the store or the
    // token. The Host and method checks still hold for them.
    let constants = spud_console::assets::PATHS;
    assert_eq!(
        constants.iter().map(|(p, _)| *p).collect::<Vec<_>>(),
        [
            "/static/console.css",
            "/favicon.svg",
            "/favicon.ico",
            "/apple-touch-icon.png",
            "/icon-192.png",
            "/icon-512.png",
            "/icon-maskable-512.png",
            "/manifest.webmanifest"
        ],
        "the constant files are these and no more"
    );
    let root = w.root.to_string_lossy().into_owned();
    for (path, _) in constants {
        let (status, body) = request(addr, "GET", path, None, &host);
        assert_eq!(status, 200, "{path} without a token");
        let (_, fixed) = spud_console::assets::lookup(path).unwrap();
        assert_eq!(body, String::from_utf8_lossy(fixed), "{path} is the build's fixed file");
        assert!(!body.contains(&console.token) && !body.contains(&root) && !body.contains(&hot_id), "{path} holds no site data");
        assert_eq!(request(addr, "GET", path, None, "evil.example").0, 400, "{path} with a wrong Host");
        assert_eq!(request(addr, "POST", path, None, &host).0, 403, "{path} POST");
        assert_eq!(request(addr, "GET", path, Some(&"x".repeat(43)), &host).0, 200, "{path} needs no token at all");
    }
    // A path beside them is no constant file: it needs the token.
    for path in ["/static/other.css", "/static/console.css/", "/static/", "/favicon.svg.bak", "/icon-1024.png", "/manifest.json"] {
        assert!(spud_console::assets::lookup(path).is_none(), "{path}");
        assert_eq!(request(addr, "GET", path, None, &host).0, 401, "{path} without a token");
    }
}

#[test]
fn only_a_live_shadow_state_directory_is_accepted() {
    let w = World::new();
    assert!(LiveReader::open(&w.state, Budget::default()).is_ok());
    // Relative, misnamed and offline state are refused before anything is read.
    assert!(LiveReader::open(Path::new("shadow-manager-x"), Budget::default()).is_err());
    assert!(LiveReader::open(&w.root, Budget::default()).is_err());
    let offline = w.root.join("shadow-manager-offline");
    fs::create_dir(&offline).unwrap();
    fs::set_permissions(&offline, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(offline.join("OFFLINE-ONLY"), b"x").unwrap();
    assert!(LiveReader::open(&offline, Budget::default()).is_err());
    let empty = w.root.join("shadow-manager-empty");
    fs::create_dir(&empty).unwrap();
    fs::set_permissions(&empty, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(LiveReader::open(&empty, Budget::default()).is_err());
    assert!(fs::read_dir(&empty).unwrap().next().is_none(), "refusing a directory leaves it as it was");
}

#[test]
fn the_first_reader_after_a_manager_commit_leaves_the_write_ahead_log_files_alone() {
    // follow.sqlite is write-ahead-log: the manager keeps it open, so its side files exist. Right
    // after the manager commits a position, the console's page is the first reader to follow.
    let mut w = World::full();
    let console = Console::start(w.reader(), fresh(&w));
    let state = w.state.clone();
    let stat = move |name: &str| {
        let m = fs::metadata(state.join(name)).unwrap();
        (m.len(), m.mtime(), m.mtime_nsec(), m.ino())
    };
    for _ in 0..3 {
        let line = distinct(UNIFI, w.next_native, false);
        w.next_native += 1;
        append(&w.root.join("unifi"), &[line]);
        let from = w.now + 301;
        assert!(w.poll(from).admitted == 0 && !w.poll(from).paused);
        let (main, log) = (stat("follow.sqlite"), stat("follow.sqlite-wal"));
        let shm = stat("follow.sqlite-shm");
        assert_eq!(console.get("/source").0, 200);
        assert_eq!((main, log), (stat("follow.sqlite"), stat("follow.sqlite-wal")), "the reader wrote to the database or its log");
        // The shared-memory index belongs to the manager's connection. SQLite lets a reader record
        // a read mark there. It has not changed in any run so far; say so if it ever does.
        let after = stat("follow.sqlite-shm");
        if shm != after {
            eprintln!("console_live: follow.sqlite-shm changed after a reader: {shm:?} -> {after:?}");
        }
        assert_eq!((shm.0, shm.3), (after.0, after.3), "the shared-memory file keeps its identity and size");
    }
}

/// `spudd console`, the built program itself: the report's reader is this program run again, so
/// only the real one can show a report. Killed when dropped.
struct Program {
    child: std::process::Child,
    addr: SocketAddr,
}

impl Program {
    fn start(w: &World, extra: &str) -> Self {
        // The port is free when chosen; take another in the rare case that something took it.
        for _ in 0..5 {
            let addr = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
            let (config, _) = console_config(w, extra);
            let text = fs::read_to_string(&config).unwrap().replace("127.0.0.1:8080", &addr.to_string());
            fs::write(&config, text).unwrap();
            let child = std::process::Command::new(env!("CARGO_BIN_EXE_spudd"))
                .arg("console")
                .arg("--state")
                .arg(&w.state)
                .arg("--config")
                .arg(&config)
                .stdin(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let mut program = Program { child, addr };
            let ready = Instant::now() + Duration::from_secs(20);
            while program.child.try_wait().unwrap().is_none() {
                if TcpStream::connect(addr).is_ok() {
                    return program;
                }
                assert!(Instant::now() < ready, "the console did not listen");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        panic!("the console did not start");
    }
    fn get(&self, path: &str, token: Option<&str>) -> (u16, String) {
        request(self.addr, "GET", path, token, &self.addr.to_string())
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `systemctl stop` sends `SIGTERM`, Ctrl-C `SIGINT`: either ends the built program by itself, with
/// status 0 and in time, also while a connection that never asks for anything is open.
#[test]
fn a_stop_signal_ends_the_console_cleanly_within_seconds() {
    let w = World::new();
    for (signal, held_open) in [("TERM", false), ("TERM", true), ("INT", false)] {
        let mut program = Program::start(&w, "");
        assert_eq!(program.get("/", None).0, 401, "it serves until told to stop");
        let idle = held_open.then(|| TcpStream::connect(program.addr).unwrap());
        let kill = format!("kill -{signal} {}", program.child.id());
        assert!(std::process::Command::new("/bin/sh").arg("-c").arg(kill).status().unwrap().success());
        let told = Instant::now();
        let status = loop {
            if let Some(status) = program.child.try_wait().unwrap() {
                break status;
            }
            assert!(told.elapsed() < Duration::from_secs(10), "SIG{signal} did not end the console");
            std::thread::sleep(Duration::from_millis(10));
        };
        // Ended by the signal itself, it would have no status of its own.
        assert_eq!(status.code(), Some(0), "SIG{signal}: {status}");
        assert!(TcpStream::connect(program.addr).is_err(), "nothing listens afterwards");
        drop(idle);
    }
}

const NETWORK_NOT_SET_UP: &str = "The network report is not set up.";

#[test]
fn the_configured_network_report_is_on_the_live_console() {
    let w = World::new();
    let reports = w.root.join("reports");
    fs::create_dir(&reports).unwrap();
    fs::set_permissions(&reports, fs::Permissions::from_mode(0o700)).unwrap();
    let state_before = main_files(&w.state);
    let program = Program::start(&w, &format!("network_summary_dir = {reports:?}\n"));
    let token = "t".repeat(43);

    // Set up, with no report yet: that is what the page says.
    let (status, page) = program.get("/network", Some(&token));
    assert_eq!(status, 200);
    assert!(page.contains("There are no daily summaries yet.") && !page.contains(NETWORK_NOT_SET_UP), "{page}");

    // The day's report, once it is written: its date, its machines and what it could not see.
    let report = reports.join("2023-11-13.json");
    fs::write(&report, include_bytes!("../../spud-console/src/fixtures/2023-11-13.json")).unwrap();
    fs::set_permissions(&report, fs::Permissions::from_mode(0o600)).unwrap();
    for path in ["/network", "/network?day=2023-11-13"] {
        let (status, page) = program.get(path, Some(&token));
        assert_eq!(status, 200, "{path}");
        assert!(!page.contains(NETWORK_NOT_SET_UP), "{path}: {page}");
        for words in [
            "Observed on 2023-11-13 UTC",
            "The gateway snapshot ended early.",
            "Example detection",
            "192.0.2.8",
            "href=\"/network\" aria-current=\"page\"",
        ] {
            assert!(page.contains(words), "{path}: {words}: {page}");
        }
        assert!(!page.contains(w.root.to_str().unwrap()), "{path}: the folder's own path is not shown");
    }

    // Behind the token like every page, and nothing written to the manager's state.
    let (status, page) = program.get("/network", None);
    assert_eq!(status, 401);
    assert!(!page.contains("Observed on"));
    assert_eq!(main_files(&w.state), state_before, "the state directory is as it was");
}

#[test]
fn without_a_network_report_folder_the_network_page_is_exactly_as_before() {
    let w = World::new();
    let (_, cfg) = console_config(&w, "");
    assert_eq!(cfg.network_summary_dir, None);
    let before = Console::start(w.reader(), fresh(&w));
    let after = Console::start_configured(w.reader(), fresh(&w), cfg);
    for path in ["/network", "/network?day=2023-11-13", "/network?day=bad"] {
        let (a, b) = (before.get(path), after.get(path));
        assert_eq!(a.0, 200, "{path}");
        assert_eq!(a, b, "{path}");
        assert!(b.1.contains(NETWORK_NOT_SET_UP), "{path}: {}", b.1);
        // Since the Wave 25C redesign the shell's top row names Traffic on every console
        // (`UI-DESIGN.md` section 3), so the navigation links here as on any page; the page
        // itself offers no link to a report that is not set up.
        let main = &b.1[b.1.find("<main").unwrap_or(0)..b.1.find("</main>").unwrap_or(b.1.len())];
        assert!(b.1.contains("<main") && b.1.contains("</main>"), "{path}: the page has its main part");
        assert!(!main.contains("href=\"/network\""), "{path}: no link to a page that is not set up");
    }
    assert_eq!(request(after.addr, "GET", "/network", None, &after.addr.to_string()).0, 401);
}

/// Explicit Linux qualification with the real CLI and its normal store opener. The synthetic
/// open hook exists only inside the child's private mount namespace. Run with --ignored --exact.
#[test]
#[ignore = "requires Linux bubblewrap and a C compiler for the actual-open stall fixture"]
fn stalled_network_open_keeps_live_health_and_cases_available() {
    use std::process::{Child, Command, Stdio};

    struct Running(Child);
    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let mut w = World::new();
    w.admit_alerts();
    let health = w.health();
    let cases = w.live.manager().cases(1).unwrap();
    let case = cases.get("cases").unwrap().as_array().unwrap()[0].get("event_id").unwrap().as_str().unwrap();
    let day = "2023-11-13";
    let days = w.root.join("reports");
    fs::create_dir(&days).unwrap();
    fs::set_permissions(&days, fs::Permissions::from_mode(0o700)).unwrap();
    let report = days.join(format!("{day}.json"));
    fs::write(&report, include_bytes!("../../spud-console/src/fixtures/2023-11-13.json")).unwrap();
    fs::set_permissions(report, fs::Permissions::from_mode(0o600)).unwrap();

    let addr = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let token = "fixture-only-private-network-report-reader";
    fs::write(w.root.join("token"), token).unwrap();
    fs::set_permissions(w.root.join("token"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(w.root.join("console.toml"), format!("bind='{addr}'\ntoken_file='/fixture/token'\nnetwork_summary_dir='/fixture/reports'\n")).unwrap();
    let shim = w.root.join("stall.so");
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/network_report_stall.c");
    assert!(Command::new("cc").args(["-shared", "-fPIC", "-Wall", "-Werror"]).arg(source)
        .arg("-o").arg(&shim).status().unwrap().success());
    let preload = w.root.join("fixture-preload");
    fs::write(&preload, "/stall.so\n").unwrap();
    // Only this synthetic namespace sees the linker setting. Network namespace is inherited
    // from the offline Cargo sandbox so the test driver can call its loopback listener.
    let child = Command::new("bwrap")
        .args(["--unshare-user", "--unshare-pid", "--die-with-parent", "--ro-bind", "/usr", "/usr",
               "--symlink", "usr/lib64", "/lib64", "--symlink", "usr/lib", "/lib", "--dev", "/dev",
               "--proc", "/proc", "--tmpfs", "/tmp", "--dir", "/etc", "--ro-bind"])
        .arg(&preload).arg("/etc/ld.so.preload").arg("--ro-bind").arg(&shim).arg("/stall.so")
        .arg("--bind").arg(&w.root).arg("/fixture")
        .arg("--ro-bind").arg(env!("CARGO_BIN_EXE_spudd")).arg("/console")
        .args(["--chdir", "/fixture", "/console", "console", "--state", "/fixture/shadow-manager-test",
               "--config", "/fixture/console.toml"]).stdin(Stdio::null()).spawn().unwrap();
    let mut running = Running(child);
    let ready = Instant::now() + Duration::from_secs(5);
    while TcpStream::connect(addr).is_err() {
        assert!(running.0.try_wait().unwrap().is_none(), "fixture CLI exited");
        assert!(Instant::now() < ready, "fixture CLI did not listen");
        std::thread::sleep(Duration::from_millis(10));
    }
    let get = |path: &str| request(addr, "GET", path, Some(token), &addr.to_string());
    let uri = format!("/network?day={day}");
    fs::write(w.root.join("stall"), []).unwrap();
    let held = Instant::now();
    std::thread::scope(|scope| {
        let slow = scope.spawn(|| get(&uri));
        let marker = w.root.join("at-report-open");
        while !marker.exists() {
            assert!(held.elapsed() < Duration::from_millis(1500), "did not reach the real open");
            std::thread::sleep(Duration::from_millis(5));
        }
        let (busy, _) = get(&uri);
        assert_eq!(busy, 503);
        let (ok, overview) = get("/");
        assert_eq!(ok, 200);
        assert!(overview.contains(&format!("of {} slots", health["hot_capacity_events"])));
        let (ok, list) = get("/case-list");
        assert_eq!(ok, 200);
        assert!(list.contains(case));
        assert!(held.elapsed() < Duration::from_secs(2), "live reads waited for the report deadline");
        let (status, message) = slow.join().unwrap();
        assert_eq!(status, 503);
        assert!(message.contains("took too long"));
        assert!(held.elapsed() < Duration::from_secs(4));
    });
    fs::remove_file(w.root.join("stall")).unwrap();
    let recovered = Instant::now() + Duration::from_secs(3);
    loop {
        let (status, body) = get(&uri);
        if status == 200 {
            assert!(body.contains("Observed on 2023-11-13 UTC") && body.contains("The gateway snapshot ended early."));
            break;
        }
        assert!(status == 503 && body.contains("busy") && Instant::now() < recovered);
        std::thread::sleep(Duration::from_millis(10));
    }
}
