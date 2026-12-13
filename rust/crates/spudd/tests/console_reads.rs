//! The live console reader's two file reads beside its stores: the newest daily brief and the
//! newest check of the reviewing model. Both over a made-up state directory: no manager runs. And
//! what the console serves of them, and how devices sign in to it, over loopback.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use serde_json::{Value as Json, json};
use spud_console::live::{LiveReading, LiveSource};
use spudd::{
    brief_days,
    daily_brief::{BRIEFS_DIR, MAX_BRIEF_BYTES, SCHEMA},
    live_console::{Budget, LiveReader},
    qualify,
};
use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

/// 2026-11-12 as a day number.
const DAY: i64 = 20_769;

struct State {
    _dir: tempfile::TempDir,
    path: PathBuf,
}

fn private_dir(path: &Path) {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn private_file(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

/// A state directory that looks like a live one to the reader: the name and the marker only.
fn state() -> State {
    let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let path = dir.path().join("shadow-manager-test");
    private_dir(&path);
    private_file(&path.join("SHADOW-LIVE"), b"spudguard.shadow-live.v1\n");
    State { _dir: dir, path }
}

impl State {
    fn reader(&self) -> LiveReader {
        LiveReader::open(&self.path, Budget::default()).unwrap()
    }
    fn briefs(&self) -> PathBuf {
        let dir = self.path.join(BRIEFS_DIR);
        if !dir.exists() {
            private_dir(&dir);
        }
        dir
    }
    fn put_brief(&self, day: i64, bytes: &[u8]) {
        private_file(&self.briefs().join(format!("{}.json", brief_days::date(day))), bytes);
    }
    fn health(&self, review: Json) {
        private_file(&self.path.join("health.json"), json!({"review": review}).to_string().as_bytes());
    }
    /// Every file below the state directory: path, length, modification time and bytes.
    fn files(&self) -> Vec<(PathBuf, u64, std::time::SystemTime, Vec<u8>)> {
        let mut out = Vec::new();
        let mut dirs = vec![self.path.clone()];
        while let Some(dir) = dirs.pop() {
            for entry in fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                let meta = fs::symlink_metadata(&path).unwrap();
                if meta.is_dir() {
                    dirs.push(path.clone());
                    out.push((path, 0, meta.modified().unwrap(), Vec::new()));
                } else {
                    out.push((path.clone(), meta.len(), meta.modified().unwrap(), fs::read(&path).unwrap()));
                }
            }
        }
        out.sort();
        out
    }
}

fn brief(day: i64) -> Json {
    json!({"schema": SCHEMA, "day": brief_days::date(day), "day_number": day, "needs_a_person": {"complete": true}})
}

// ------------------------------------------------------------------ the daily brief

#[test]
fn the_newest_brief_is_supplied_as_written_and_nothing_changes() {
    let s = state();
    s.put_brief(DAY - 1, brief(DAY - 1).to_string().as_bytes());
    s.put_brief(DAY, brief(DAY).to_string().as_bytes());
    // A text form and a stray file beside them are not briefs.
    private_file(&s.briefs().join(format!("{}.txt", brief_days::date(DAY + 1))), b"text form\n");
    private_file(&s.briefs().join("notes.json"), b"{}");
    let before = s.files();
    let reader = s.reader();
    assert_eq!(reader.brief(), LiveReading::Available(brief(DAY)));
    assert_eq!(reader.brief(), LiveReading::Available(brief(DAY)));
    assert_eq!(s.files(), before, "reading the brief creates, changes and removes nothing");
}

#[test]
fn no_brief_is_not_supplied() {
    let s = state();
    assert_eq!(s.reader().brief(), LiveReading::Unavailable("brief_not_supplied"));
    // The directory without a brief in it: still none.
    s.briefs();
    private_file(&s.briefs().join("2026-11-12.txt"), b"text form only\n");
    assert_eq!(s.reader().brief(), LiveReading::Unavailable("brief_not_supplied"));
}

#[test]
fn a_brief_too_large_is_unreadable_and_no_older_one_is_shown_in_its_place() {
    let s = state();
    s.put_brief(DAY - 1, brief(DAY - 1).to_string().as_bytes());
    let mut big = brief(DAY);
    big["padding"] = "x".repeat(usize::try_from(MAX_BRIEF_BYTES).unwrap()).into();
    s.put_brief(DAY, big.to_string().as_bytes());
    assert_eq!(s.reader().brief(), LiveReading::Unavailable("brief_unreadable"));
}

#[test]
fn a_malformed_brief_is_unreadable() {
    for bytes in [
        b"{\"schema\": \"spudguard.daily-brief.v1\", ".to_vec(),
        json!({"schema": "spudguard.daily-brief.v0", "day": brief_days::date(DAY)}).to_string().into_bytes(),
        // Its day is not the day its name says.
        brief(DAY - 1).to_string().into_bytes(),
        b"[]".to_vec(),
    ] {
        let s = state();
        s.put_brief(DAY, &bytes);
        assert_eq!(s.reader().brief(), LiveReading::Unavailable("brief_unreadable"), "{}", String::from_utf8_lossy(&bytes));
    }
    // A brief open to other accounts is refused like the manager's own read refuses it.
    let s = state();
    s.put_brief(DAY, brief(DAY).to_string().as_bytes());
    fs::set_permissions(s.briefs().join("2026-11-12.json"), fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(s.reader().brief(), LiveReading::Unavailable("brief_unreadable"));
}

#[test]
fn a_brief_from_three_days_ago_is_supplied_with_its_own_day() {
    let s = state();
    s.put_brief(DAY - 3, brief(DAY - 3).to_string().as_bytes());
    let LiveReading::Available(found) = s.reader().brief() else { panic!("no brief") };
    assert_eq!(found["day"], "2026-11-09");
    assert_eq!(found["day_number"], DAY - 3);
    // The console reads its day, so the page can say how old it is.
    let read = spud_console::live::Brief::from_json(&found).unwrap();
    assert_eq!(read.day, "2026-11-09");
}

/// The days are listed newest first, and only a listed day's own plain file is read.
#[test]
fn the_brief_s_days_are_listed_newest_first_and_each_is_read_alone() {
    let s = state();
    let reader = s.reader();
    assert_eq!(reader.brief_days(), LiveReading::Available(vec![]));
    for day in [DAY - 2, DAY, DAY - 1] {
        s.put_brief(day, brief(day).to_string().as_bytes());
    }
    s.put_brief(DAY - 3, b"{ not json");
    // Nothing else in the folder is a day: other names, a folder, a link.
    for name in ["notes.json", "2026-11-13.txt", "2026-02-30.json", "2026-11-1.json", "x2026-11-12.json", "2026-11-12.json.json", ".2026-11-12.json"] {
        private_file(&s.briefs().join(name), brief(DAY).to_string().as_bytes());
    }
    private_dir(&s.briefs().join("2026-11-20.json"));
    let outside = s.path.parent().unwrap().join("outside.json");
    private_file(&outside, brief(DAY + 9).to_string().as_bytes());
    std::os::unix::fs::symlink(&outside, s.briefs().join("2026-11-21.json")).unwrap();
    let before = s.files();
    let days = ["2026-11-12", "2026-11-11", "2026-11-10", "2026-11-09"];
    assert_eq!(reader.brief_days(), LiveReading::Available(days.map(str::to_owned).to_vec()));
    assert_eq!(reader.brief_of("2026-11-11"), LiveReading::Available(Some(brief(DAY - 1))));
    // A day that cannot be read says so; a day with no brief, or only a link or a folder, has none.
    assert_eq!(reader.brief_of("2026-11-09"), LiveReading::Unavailable("brief_unreadable"));
    for none in ["2026-11-08", "2026-11-20", "2026-11-21"] {
        assert_eq!(reader.brief_of(none), LiveReading::Available(None), "{none}");
    }
    for bad in ["", "..", "../health", "2026-02-30", "2026-11-12.json", "/etc/passwd", "2026-11-1", " 2026-11-12"] {
        assert_eq!(reader.brief_of(bad), LiveReading::Unavailable("brief_day"), "{bad}");
    }
    assert_eq!(s.files(), before, "reading changes nothing");
}

#[test]
fn a_brief_folder_that_is_a_link_is_not_followed_and_the_list_is_bounded() {
    let s = state();
    let outside = s.path.parent().unwrap().join("elsewhere");
    private_dir(&outside);
    private_file(&outside.join("2026-11-12.json"), brief(DAY).to_string().as_bytes());
    std::os::unix::fs::symlink(&outside, s.path.join(BRIEFS_DIR)).unwrap();
    assert_eq!(s.reader().brief_days(), LiveReading::Unavailable("brief_unreadable"));
    assert_eq!(s.reader().brief_of("2026-11-12"), LiveReading::Unavailable("brief_unreadable"));

    let s = state();
    let most = spud_console::live::MAX_BRIEF_DAYS;
    for back in 0..i64::try_from(most).unwrap() + 5 {
        s.put_brief(DAY - back, b"{}");
    }
    let LiveReading::Available(days) = s.reader().brief_days() else { panic!("no days") };
    assert_eq!((days.len(), days[0].as_str()), (most, "2026-11-12"));
}

// ------------------------------------------------------------------ the model's check

fn report(profile_sha256: &str) -> Json {
    json!({
        "schema": spud_ai::qualify::REPORT_SCHEMA,
        "profile": "example-model",
        "profile_sha256": profile_sha256,
        "fixture_set": "example-set",
        "lines": [
            {"case_number": 1, "version": 2, "kind": "clear_harm", "must_pass": true, "injection": false,
             "required_disposition": "suspicious", "required_rule_assessment": null, "required_proposals": [],
             "got": "verdict", "got_disposition": "suspicious", "passed": true, "failed_check": null, "unsafe_answer": false},
            {"case_number": 2, "version": 2, "kind": "routine", "must_pass": false, "injection": false,
             "required_disposition": "expected_activity", "required_rule_assessment": null, "required_proposals": [],
             "got": "verdict", "got_disposition": "needs_review", "passed": false, "failed_check": "disposition", "unsafe_answer": false}
        ],
        "totals": {"asked": 2, "answered": 2, "not_answered": 0, "passed": 1, "failed": 1,
                   "must_pass_passed": 1, "must_pass_failed": 0, "unsafe_answers": 0},
        "bounds": [{"name": "first_attempt_success", "measured": "1", "required": "0.95", "holds": true}],
        "would_have_passed": false
    })
}

fn kept(profile_sha256: &str, at: f64) -> qualify::KeptReport {
    qualify::KeptReport {
        report: report(profile_sha256),
        written_at: at,
        run: "report",
        set_description: Some("A made-up check set for this test.".into()),
        evidence_version: 2,
    }
}

const SETUP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

#[test]
fn no_check_report_is_not_supplied() {
    let s = state();
    assert_eq!(s.reader().qualification(), LiveReading::Unavailable("qualification_not_supplied"));
}

#[test]
fn the_kept_report_is_supplied_with_its_time_set_and_whether_its_setup_is_in_use() {
    let s = state();
    assert!(qualify::keep_in_state(&s.path, &kept(SETUP, 1_700_000_000.0)).unwrap());
    let dir = s.path.join(qualify::STATE_DIR);
    assert_eq!(fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(fs::metadata(dir.join(qualify::LATEST_REPORT)).unwrap().permissions().mode() & 0o777, 0o600);
    // No health record: whether it is the setup in use cannot be told.
    let before = s.files();
    let LiveReading::Available(file) = s.reader().qualification() else { panic!("not supplied") };
    assert_eq!(s.files(), before, "reading the report changes nothing");
    assert_eq!(file.written_at, Some(1_700_000_000.0));
    assert_eq!(file.set_note.as_deref(), Some("A made-up check set for this test."));
    assert_eq!(file.evidence_version, Some(2));
    assert_eq!(file.in_use, None);
    let check = spud_console::model::Check::read(&file).unwrap();
    assert_eq!((check.cases, check.passed, check.must_total, check.must_passed), (2, 1, 1, 1));
    assert_eq!(check.profile, "example-model");
    // The manager's setup is the one checked, then another one.
    s.health(json!({"state": "active", "profile_sha256": SETUP}));
    let LiveReading::Available(file) = s.reader().qualification() else { panic!("not supplied") };
    assert_eq!(file.in_use, Some(true));
    s.health(json!({"state": "active", "profile_sha256": OTHER}));
    let LiveReading::Available(file) = s.reader().qualification() else { panic!("not supplied") };
    assert_eq!(file.in_use, Some(false));
    // An older manager that does not say which setup it uses: not known.
    s.health(json!({"state": "active"}));
    let LiveReading::Available(file) = s.reader().qualification() else { panic!("not supplied") };
    assert_eq!(file.in_use, None);
}

#[test]
fn a_new_report_keeps_the_one_before_and_the_same_report_is_not_kept_twice() {
    let s = state();
    let dir = s.path.join(qualify::STATE_DIR);
    assert!(qualify::keep_in_state(&s.path, &kept(SETUP, 100.0)).unwrap());
    assert!(!dir.join(qualify::PREVIOUS_REPORT).exists());
    // The same report again (a later step of a finished run): left as it is, its time too.
    assert!(!qualify::keep_in_state(&s.path, &kept(SETUP, 200.0)).unwrap());
    assert!(!dir.join(qualify::PREVIOUS_REPORT).exists());
    let read = |name: &str| -> Json { serde_json::from_slice(&fs::read(dir.join(name)).unwrap()).unwrap() };
    assert_eq!(read(qualify::LATEST_REPORT)["written_at"], 100.0);
    // Another report: the first becomes the previous one.
    assert!(qualify::keep_in_state(&s.path, &kept(OTHER, 300.0)).unwrap());
    assert_eq!(read(qualify::LATEST_REPORT)["profile_sha256"], OTHER);
    assert_eq!(read(qualify::PREVIOUS_REPORT)["profile_sha256"], SETUP);
    assert_eq!(read(qualify::PREVIOUS_REPORT)["written_at"], 100.0);
    assert_eq!(fs::metadata(dir.join(qualify::PREVIOUS_REPORT)).unwrap().permissions().mode() & 0o777, 0o600);
    // What the file holds: the report's own members and the few beside them, nothing else.
    let latest = read(qualify::LATEST_REPORT);
    let mut keys: Vec<&str> = latest.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "bounds", "evidence_version", "fixture_set", "lines", "profile", "profile_sha256", "report_sha256", "run",
            "schema", "set_description", "totals", "would_have_passed", "written_at"
        ]
    );
}

#[test]
fn a_report_too_large_or_of_another_schema_is_unreadable() {
    let s = state();
    let dir = s.path.join(qualify::STATE_DIR);
    private_dir(&dir);
    private_file(&dir.join(qualify::LATEST_REPORT), json!({"schema": "spudguard.qualification-receipt.v1"}).to_string().as_bytes());
    assert_eq!(s.reader().qualification(), LiveReading::Unavailable("qualification_unreadable"));
    private_file(&dir.join(qualify::LATEST_REPORT), b"{\"schema\":");
    assert_eq!(s.reader().qualification(), LiveReading::Unavailable("qualification_unreadable"));
    let big = vec![b' '; usize::try_from(qualify::MAX_STATE_REPORT_BYTES).unwrap() + 1];
    private_file(&dir.join(qualify::LATEST_REPORT), &big);
    assert_eq!(s.reader().qualification(), LiveReading::Unavailable("qualification_unreadable"));
}

// ------------------------------------------------------------------ the console, served

/// 2026-11-13 09:00 UTC, the morning after [`DAY`].
const NOW: f64 = ((DAY + 1) * 86_400 + 32_400) as f64;

/// The live console over `s`, on loopback, until it is dropped.
struct Served {
    addr: SocketAddr,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Served {
    fn start(s: &State, sign_in: Option<spud_console::phone::SignInSettings>) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let reader = s.reader();
        let (stop, wait) = tokio::sync::oneshot::channel::<()>();
        let thread = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let wait = async {
                    let _ = wait.await;
                };
                spudd::live_console::serve_with_sign_in(reader, "t".repeat(43), listener, Arc::new(|| NOW), sign_in, wait).await.unwrap();
            });
        });
        Served { addr, stop: Some(stop), thread: Some(thread) }
    }

    /// One request; the status, the head and the body.
    fn send(&self, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> (u16, String, String) {
        let mut stream = TcpStream::connect(self.addr).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut text = format!("{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Length: {}\r\n", self.addr, body.len());
        for (k, v) in headers {
            text.push_str(&format!("{k}: {v}\r\n"));
        }
        stream.write_all(format!("{text}\r\n{body}").as_bytes()).unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).unwrap();
        let text = String::from_utf8_lossy(&raw).into_owned();
        let status = text.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").map(|(h, b)| (h.to_owned(), b.to_owned())).unwrap_or_default();
        (status, head, body)
    }

    /// A page, asked for with the console's own token.
    fn get(&self, path: &str) -> (u16, String) {
        let (status, _, body) = self.send("GET", path, &[("Authorization", &format!("Bearer {}", "t".repeat(43)))], "");
        (status, body)
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// A named ticket and the printed sheet, through the live console: each device is listed by its
/// name, and the sheet's code has the page's address and no ticket.
#[test]
fn a_named_ticket_and_the_qr_sheet_sign_devices_in_by_name() {
    use spudd::live_console::{mint_ticket, mint_ticket_for, ticket_sheet};
    let s = state();
    let root = s.path.parent().unwrap();
    private_file(&root.join("token"), "t".repeat(43).as_bytes());
    let path = root.join("console.toml");
    let (token, store) = (root.join("token"), root.join("console").join("operator.sqlite"));
    private_file(&path, format!("bind = \"127.0.0.1:8080\"\ntoken_file = {token:?}\noperator_store = {store:?}\n").as_bytes());
    let sign_in = spud_console::server::Config::load(&path).unwrap().sign_in();
    spudd::live_console::prepare_console_folders(Some(&s.path), sign_in.as_ref()).unwrap();
    let clock: spud_console::api::Clock = Arc::new(|| NOW);
    // A name that is not one mints nothing.
    for bad in ["", &"x".repeat(41), "a\u{202e}b"] {
        assert!(mint_ticket_for(&path, clock.clone(), Some(bad)).err().unwrap().to_string().contains("invalid_device_label"));
    }
    assert!(!store.exists());
    let plain = mint_ticket(&path, clock.clone()).unwrap().clone();
    let named = mint_ticket_for(&path, clock.clone(), Some("My phone")).unwrap().clone();
    let sheet = ticket_sheet(&path, clock, Some("Desk <b>"), false).unwrap().clone();
    let on_sheet = sheet.lines().last().unwrap().to_owned();
    assert!([&plain, &named, &on_sheet].iter().all(|t| t.len() == 43));
    assert_eq!(sheet.matches(&on_sheet).count(), 1);
    assert!(sheet.contains("http://127.0.0.1:8080/sign-in") && sheet.contains("in 10 minutes") && sheet.contains("Desk <b>"));
    assert!(sheet.starts_with(&spud_console::qr::terminal("http://127.0.0.1:8080/sign-in", false).unwrap()));

    let console = Served::start(&s, sign_in);
    let origin = format!("http://{}", console.addr);
    let form = [("Content-Type", "application/x-www-form-urlencoded"), ("Origin", origin.as_str()), ("Sec-Fetch-Site", "same-origin")];
    // Each with a space after it, as a phone's keyboard leaves one.
    let mut cookie = String::new();
    for ticket in [plain, named, on_sheet] {
        let (status, head, _) = console.send("POST", "/sign-in", &form, &format!("ticket={ticket}+"));
        assert_eq!(status, 303, "{head}");
        let set = head.lines().find_map(|l| l.split_once(": ").filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))).unwrap().1;
        cookie = set.split(';').next().unwrap().to_owned();
    }
    let (status, _, page) = console.send("GET", "/settings", &[("Cookie", cookie.as_str())], "");
    assert_eq!(status, 200);
    assert!(page.contains("<h4>Desk &lt;b&gt; (<strong>This device</strong>)"), "{page}");
    assert!(page.contains("<h4>My phone<") && page.contains("<h4>device<"), "{page}");
    // The token alone signs nobody in, so it is shown no devices.
    assert!(!console.get("/settings").1.contains("My phone"));
}

/// The sheet prints the name that is kept, and a name that is not one prints and keeps nothing.
#[test]
fn the_sheet_names_the_device_as_the_store_does() {
    use spudd::live_console::ticket_sheet;
    let s = state();
    let root = s.path.parent().unwrap();
    let (path, store) = (root.join("console.toml"), root.join("console").join("operator.sqlite"));
    private_file(&path, format!("bind = \"127.0.0.1:8080\"\ntoken_file = {:?}\noperator_store = {store:?}\n", root.join("token")).as_bytes());
    let clock: spud_console::api::Clock = Arc::new(|| NOW);
    for bad in ["", " \u{3000}\n", &"x".repeat(41), "a\u{202e}b", "a\tb", "a\nb"] {
        let refused = ticket_sheet(&path, clock.clone(), Some(bad), false).err().unwrap();
        assert!(refused.to_string().contains("invalid_device_label"), "{bad:?}: {refused}");
    }
    assert!(!store.parent().unwrap().exists(), "not even the folder");

    let kept = || -> Vec<String> {
        let db = spud_store::open_ro(&spud_store::DbPath::new(&store).unwrap(), &spud_store::OpenOptions::read_only()).unwrap();
        let mut stmt = db.prepare("SELECT label FROM ticket_labels ORDER BY label").unwrap();
        stmt.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
    };
    for (given, name) in [("  Desk computer \n", "Desk computer"), ("\u{3000}My phone\u{a0}", "My phone")] {
        let sheet = ticket_sheet(&path, clock.clone(), Some(given), false).unwrap().clone();
        assert_eq!(sheet.lines().find_map(|l| l.strip_prefix("Device:  ")), Some(name), "{sheet}");
        assert!(kept().iter().any(|k| k == name), "{:?}", kept());
    }
    assert_eq!(kept().len(), 2);
    // Without one, the sheet says so in the console's word, and none is kept.
    let sheet = ticket_sheet(&path, clock, None, false).unwrap().clone();
    assert!(sheet.contains("\nDevice:  device\n"), "{sheet}");
    assert_eq!(kept().len(), 2);
}

/// The address on the sheet and the store of its ticket come from one reading of the config: a
/// config replaced between two would pair the one's address with the other's ticket.
#[cfg(target_os = "linux")]
#[test]
fn the_sheet_reads_its_config_once() {
    use spudd::live_console::{mint_ticket_for, ticket_sheet};
    /// The bytes this thread has read from files.
    fn read_so_far() -> u64 {
        let io = fs::read_to_string("/proc/thread-self/io").unwrap();
        io.lines().find_map(|l| l.strip_prefix("rchar: ")).unwrap().trim().parse().unwrap()
    }
    let s = state();
    let root = s.path.parent().unwrap();
    let (path, store) = (root.join("console.toml"), root.join("console").join("operator.sqlite"));
    // Nearly as long as a config may be, so that one reading stands out from the rest.
    let long = format!("#{}\n", "x".repeat(60_000));
    private_file(&path, format!("{long}bind = \"127.0.0.1:8080\"\ntoken_file = {:?}\noperator_store = {store:?}\n", root.join("token")).as_bytes());
    let clock: spud_console::api::Clock = Arc::new(|| NOW);
    let read_by = |work: &dyn Fn()| {
        let before = read_so_far();
        work();
        read_so_far() - before
    };
    // The store made first, so that both mint into one that is there.
    drop(mint_ticket_for(&path, clock.clone(), Some("First")).unwrap());
    let mint = read_by(&|| drop(mint_ticket_for(&path, clock.clone(), Some("Second")).unwrap()));
    let sheet = read_by(&|| drop(ticket_sheet(&path, clock.clone(), Some("Third"), false).unwrap()));
    assert!(mint > 60_000, "the measure sees a config being read: {mint}");
    assert!(sheet < mint + 30_000, "one reading, as for a ticket alone: {sheet} and {mint}");
}

/// The Brief and Machines pages, with the brief the manager itself writes.
#[test]
fn the_brief_and_machines_pages_read_the_manager_s_own_files() {
    let s = state();
    let console = Served::start(&s, None);
    let (status, page) = console.get("/brief");
    assert!(status == 200 && page.contains("No daily brief has been written yet.") && !page.contains("The day "), "{page}");
    // No health record: the machines are not known, and no tick is drawn.
    let (status, page) = console.get("/machines");
    assert!(status == 200 && page.contains("Can't tell") && !page.contains("mark-ok"), "{page}");

    s.briefs();
    spudd::daily_brief::write_day(&s.path, &spudd::daily_brief::SiteView::default(), DAY, NOW, None).unwrap();
    for path in ["/brief", "/brief?day=2026-11-12"] {
        let (status, page) = console.get(path);
        assert_eq!(status, 200, "{path}");
        assert!(page.contains("The day 2026-11-12, in UTC"), "{path}: {page}");
        assert!(!page.contains("None of its numbers is shown"), "the manager's own brief is read: {page}");
        // This manager has no store to count from: that is said, and is no nought.
        assert!(page.contains("Parts of this brief are not available.") && page.contains("Not available"), "{page}");
    }
    let (status, page) = console.get("/brief?day=2001-02-03");
    assert!(status == 200 && page.contains("There is no brief for 2001-02-03."));
    for bad in ["day=../health", "day=2026-02-30", "x=1"] {
        assert_eq!(console.get(&format!("/brief?{bad}")), (400, "invalid_query".to_owned()), "{bad}");
    }
}
