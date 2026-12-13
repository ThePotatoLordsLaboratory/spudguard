//! Write every page the console can render, from its own made-up fixtures, to a folder of
//! static files that a browser opens from the file system.
//!
//! Run from the Rust workspace directory:
//!
//! ```text
//! cargo run -p spud-console --locked --example console_preview
//! ```
//!
//! It writes to `$SPUD_CONSOLE_PREVIEW_DIR` when set, else `$CARGO_TARGET_DIR/console-preview`,
//! else `rust/target/console-preview`, and prints the folder. Inside: `index.html` (a plain list
//! of entry pages), `static/` (the stylesheet, icons and manifest, byte for byte as served), and
//! one folder per console and Black & Ivory display choice, named `<finish>-<accent>-<motion>`:
//! the three finishes (`split`, `dark`, `studio`), the three accents (`cobalt`, `gold`, `ink`) and
//! the two motions (`on`, `paused`), for example `offline/split-cobalt-on/` (the default) and
//! `live-wrong/studio-gold-paused/`. The live console is written three times, from three made-up
//! days: `live-quiet` (nothing wrong, nothing waiting), `live-waiting` (some things wait for the
//! owner) and `live-wrong` (a silent sensor, an input that stopped, high and critical cases). The
//! case list is written in six states besides the pages its links reach ([`LIST_STATES`]), for
//! example `live-waiting/dark-ink-paused/case-list__sort_severe.html`; `index.html` links each state
//! of each console. The Model page is also written in five states of the made-up manager's
//! reviewer ([`DemoModel`]), one folder each, for example `model-failed-check/dark-cobalt-on/model.html`;
//! its links to other pages lead to the quiet day's folder. Each state also has the made-up
//! front line (model line 1: on in trial, stopped, or absent; [`DemoModel::front_title`]), and
//! every made-up case but the last carries its answer or why it was not asked. The live case page is written for
//! seven made-up cases ([`DemoCase`]), each in every display choice, in `case-pages/`, for
//! example `case-pages/dark-cobalt-on/routine-sudo.html`; the last of them comes from a made-up manager
//! that supplies none of the page's new parts ([`DemoBareManager`]), and their links to other
//! pages lead to the waiting day's folder (a page that folder does not hold, such as an address's
//! traffic, is written beside them). The Settings page is written in each console folder
//! with every group closed (`settings.html`), with one group open, searched and with nothing
//! matching ([`SETTINGS_STATES`]), and in `settings-none/` for a manager and an offline console
//! that supply no settings (`live.html`, `offline.html`). The phone's sign-in and answers are
//! written in `phone/`, from the waiting day's manager with sign-in set up over a private
//! temporary operator store and answer inbox, drawn as a phone gets them on the made-up public
//! name `console.example.net` (no bearer header, the `__Host-` cookie): `sign-in.html`, `case-answer.html` (a signed-in
//! case page with its answer forms), `wrong.html` (the "This was wrong" step) and
//! `case-recorded.html` (the same case after a recorded "wrong" answer with a note), and
//! `today-cards.html` (Today signed in: the daily sample's check cards and the coordinator's check
//! to confirm, each with its two buttons); the pages only a signed-in phone reaches, which no
//! console folder holds, are written beside them. The made-up manager's quiet day shows a day with no
//! sample, its waiting day two cards and one of the coordinator's checks, and its wrong day a
//! brake in force, low disk, a high case waiting for room, the folders the sensors cannot watch
//! and a sensor whose detail was shortened (`live-*/*/index.html`). Its waiting day has a change
//! nothing explains (listed) and two that could not be compared; its wrong day a group of high
//! would-be cases of the trial, a sensor that keeps a record of an interruption that has passed,
//! and the trial's hold reasons split by what they rest on (under "Decided without you?").
//! Links are rewritten to relative file names; every display switch (Light and Dark, Pause and
//! Resume, and each finish, accent and motion of the Theme settings) leads to the same page in the
//! folder of the choice it makes, as the `sg_display` cookie would. Each page is drawn with that
//! cookie in its four-word Black & Ivory form, `ivory.<finish>.<accent>.<motion>`. Pages are made
//! by the real router with in-memory requests: nothing listens, nothing is read from disk, and
//! every value is sample data.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Router;
use spud_console::api::Api;
use spud_console::case_fixtures::{DemoBareManager, DemoCase};
use spud_console::display::{Accent, Change, Display, Finish, Motion};
use spud_console::fixtures::{DemoLive, DemoModel, DemoState, FixtureCaseStore, demo_views_at};
use spud_console::server::{CasePageMode, router_with_views};
use spud_console::sources::{Reading, Views};
use tower::ServiceExt;

const HOST: &str = "127.0.0.1:8080";
/// The made-up public host name the phone pages are drawn for (a phone comes by the private
/// HTTPS route, never the SSH tunnel).
const PHONE_HOST: &str = "console.example.net";
const NOW: f64 = 1_700_000_200.0;
const MARKER: &str = ".console-preview";
/// Pages fetched per console and display choice, at most.
const MAX_PAGES: usize = 1000;
/// The case list in each of its states. A search is a form, not a link, so these are fetched as
/// well as every page the links reach: unfiltered, searched, filtered with two choices, sorted
/// by severity, nothing matching, a store that cannot be read (the made-up manager's long-term
/// store is always busy; the offline console does not read that store).
const LIST_STATES: [(&str, &str); 7] = [
    ("unfiltered", "/case-list"),
    // The live demo's case ids hold "4e4e"; the offline demo's cases carry rule numbers.
    ("searched", "/case-list?q=4e4e"),
    ("searched", "/case-list?q=5715"),
    ("filtered with two choices", "/case-list?severity=medium&time=7d"),
    ("sorted by severity", "/case-list?sort=severe"),
    ("nothing matching", "/case-list?q=nothing-has-this"),
    ("a store that cannot be read", "/case-list?store=sealed"),
];

/// The Settings page's states besides the closed page its link reaches: one group open, searched,
/// nothing matching.
const SETTINGS_STATES: [(&str, &str); 3] = [
    ("one group open", "/settings?open=models"),
    ("searched", "/settings?q=hour"),
    ("nothing matching", "/settings?q=nothing-has-this"),
];

/// Every Black & Ivory display choice: each finish, accent and motion.
fn displays() -> impl Iterator<Item = Display> {
    Finish::ALL.into_iter().flat_map(|f| Accent::ALL.into_iter().flat_map(move |a| Motion::ALL.into_iter().map(move |m| Display::new(f, a, m))))
}

/// The folder of a display choice: `<finish>-<accent>-<motion>`.
fn folder(d: Display) -> String {
    format!("{}-{}-{}", d.finish.word(), d.accent.word(), d.motion.word())
}

/// The cookie a browser holds for a display choice, in its four-word form.
fn cookie(d: Display) -> String {
    format!("{}={}", spud_console::display::COOKIE, d.value())
}

fn token() -> String {
    "p".repeat(43)
}

fn api(cases: Arc<dyn spud_console::cases::CaseStore>) -> Api {
    Api {
        config: Arc::new(Default::default()),
        cases,
        telemetry: Arc::new(spud_console::telemetry::NoFeeds),
        clock: Arc::new(|| NOW),
    }
}

/// Made-up flows between documentation addresses (RFC 5737), for the traffic page.
#[derive(Clone)]
struct DemoTraffic;
impl spud_console::traffic::TrafficSource for DemoTraffic {
    fn traffic(&self) -> Reading<spud_proto::traffic::TrafficSnapshot> {
        use spud_proto::traffic::*;
        let row = |src: &str, dst: &str, dst_port: u16, protocol: u8, bytes: u64| TrafficRow {
            key: TrafficKey {
                listener: 1, exporter: "192.0.2.10:2055".parse().unwrap(), version: 10, domain: 1,
                src: src.parse().unwrap(), dst: dst.parse().unwrap(), src_port: 50_000, dst_port, protocol, in_if: 2, out_if: 3,
            },
            records: 4, bytes: Some(bytes), packets: Some(bytes / 900 + 1), missing_byte_records: 0,
            missing_packet_records: 0, counter_saturated: false,
            first_ns: 1_700_000_000_000_000_000, last_ns: 1_700_000_100_000_000_000,
        };
        Reading::Available(TrafficSnapshot {
            schema: SCHEMA.into(), started_ns: 1_700_000_000_000_000_000, observed_ns: 1_700_000_100_000_000_000,
            records_seen: 12, omitted_records: 0,
            rows: vec![
                row("192.0.2.21", "198.51.100.7", 443, 6, 48_000),
                row("192.0.2.22", "198.51.100.9", 53, 17, 3_200),
                row("192.0.2.23", "203.0.113.4", 22, 6, 12_500),
            ],
        })
    }
}

/// The consoles written, with their folder names and titles.
const CONSOLES: [(&str, &str); 4] = [
    ("offline", "Offline console"),
    ("live-quiet", "Live console: a quiet day"),
    ("live-waiting", "Live console: some things wait for you"),
    ("live-wrong", "Live console: something is wrong"),
];

fn consoles() -> Vec<(&'static str, Router)> {
    let offline = Views { traffic: Arc::new(DemoTraffic), ..demo_views_at(Arc::new(|| NOW)) };
    let bind = HOST.parse().unwrap();
    let mut out = vec![("offline", router_with_views(api(Arc::new(FixtureCaseStore::demo())), token(), bind, CasePageMode::OfflineSnapshot, offline).unwrap())];
    for (state, name) in DemoState::ALL.into_iter().zip(["live-quiet", "live-waiting", "live-wrong"]) {
        let live = Views { live: Some(Arc::new(DemoLive::new(NOW, state))), banner: Some(spud_console::live::BANNER), ..Views::unwired() };
        out.push((name, router_with_views(api(Arc::new(spud_console::cases::Unconfigured)), token(), bind, CasePageMode::LiveShadow, live).unwrap()));
    }
    out
}

async fn fetch(app: &Router, uri: &str, cookie: Option<&str>) -> (u16, String, Vec<u8>) {
    fetch_as(app, HOST, true, uri, cookie).await
}

/// [`fetch`] for `host`, with the bearer header (the tunnel) or without it (a phone's browser).
async fn fetch_as(app: &Router, host: &str, bearer: bool, uri: &str, cookie: Option<&str>) -> (u16, String, Vec<u8>) {
    let mut req = axum::http::Request::builder().uri(uri).header("host", host);
    if bearer {
        req = req.header("authorization", format!("Bearer {}", token()));
    }
    if let Some(c) = cookie {
        req = req.header("cookie", c);
    }
    let res = app.clone().oneshot(req.body(axum::body::Body::empty()).unwrap()).await.unwrap();
    let status = res.status().as_u16();
    let kind = res.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
    let bytes = axum::body::to_bytes(res.into_body(), 4 * 1024 * 1024).await.unwrap();
    (status, kind, bytes.to_vec())
}

/// A POST of a form, as a phone's browser on the public name sends it: the status and the
/// session cookie it set, if any.
async fn post(app: &Router, uri: &str, cookie: Option<&str>, body: &str) -> (u16, Option<String>) {
    let mut req = axum::http::Request::post(uri)
        .header("host", PHONE_HOST)
        .header("origin", format!("https://{PHONE_HOST}"))
        .header("content-type", "application/x-www-form-urlencoded");
    if let Some(c) = cookie {
        req = req.header("cookie", c);
    }
    let res = app.clone().oneshot(req.body(axum::body::Body::from(body.to_owned())).unwrap()).await.unwrap();
    let cookie = res.headers().get("set-cookie").and_then(|v| v.to_str().ok()).map(|v| v.split(';').next().unwrap_or("").to_owned());
    (res.status().as_u16(), cookie)
}

/// The value of a hidden field of a form.
fn field(html: &str, name: &str) -> String {
    let key = format!("name=\"{name}\" value=\"");
    let at = html.find(&key).unwrap() + key.len();
    html[at..at + html[at..].find('"').unwrap()].to_owned()
}

/// A case page without its list of recorded answers (the page as it was before answering).
fn drop_recorded(html: &str) -> String {
    match (html.find("<h3>Your answers on this case</h3>"), html.find("</ul></section>")) {
        (Some(from), Some(_)) => {
            let end = from + html[from..].find("</ul>").unwrap() + 5;
            format!("{}{}", &html[..from], &html[end..])
        }
        _ => html.to_owned(),
    }
}

/// The file a console URL is written to, inside its display folder.
fn file_name(url: &str) -> String {
    let (path, query) = url.split_once('?').unwrap_or((url, ""));
    let ext = if path.ends_with(".json") || path.starts_with("/api/") { "json" } else if path.ends_with(".csv") { "csv" } else { "html" };
    let base = path.trim_start_matches('/').trim_end_matches(".json").trim_end_matches(".csv");
    let mut name = if base.is_empty() { "index".to_owned() } else { base.replace('/', "_") };
    if !query.is_empty() {
        name.push_str("__");
        name.extend(query.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '_' }));
    }
    format!("{name}.{ext}")
}

/// Rewrite every `href` of a page for the file system, and return the console URLs it names.
fn rewrite(html: &str, d: Display) -> (String, Vec<String>) {
    rewrite_in(html, d, None, None)
}

/// [`rewrite`], with the pages other than `only` leading to the console folder `elsewhere`. With
/// `written` (the preview folder), a page that folder does not hold is kept beside this one
/// instead, and returned with the console URLs to write.
fn rewrite_in(html: &str, d: Display, elsewhere: Option<(&str, &str)>, written: Option<&Path>) -> (String, Vec<String>) {
    let mut out = String::with_capacity(html.len());
    let mut found = Vec::new();
    let mut rest = html;
    while let Some(i) = rest.find("href=\"") {
        out.push_str(&rest[..i + 6]);
        rest = &rest[i + 6..];
        let end = rest.find('"').unwrap();
        let href = rest[..end].replace("&amp;", "&");
        rest = &rest[end..];
        let (target, fragment) = match href.split_once('#') {
            Some((t, f)) => (t.to_owned(), format!("#{f}")),
            None => (href.clone(), String::new()),
        };
        let new = if target.is_empty() {
            href.clone()
        } else if spud_console::assets::lookup(&target).is_some() {
            format!("../../static/{}", target.rsplit('/').next().unwrap())
        } else if let Some(query) = target.strip_prefix("/display?") {
            // Read as the console reads it: the choice it makes, the rest kept.
            let change = Change::parse(query).unwrap_or_else(|_| panic!("a display switch the console refuses: {href}"));
            // The page it comes back to may be named apart from this one: every folder of a
            // console writes it too.
            if elsewhere.is_none() {
                found.push(change.back.clone());
            }
            format!("../{}/{}", folder(change.apply(d)), file_name(&change.back))
        } else if let Some((_, console)) = elsewhere.filter(|(only, _)| target.starts_with('/') && target != *only) {
            let file = file_name(&target);
            if written.is_some_and(|root| !root.join(console).join(folder(d)).join(&file).exists()) {
                found.push(target.clone());
                format!("{file}{fragment}")
            } else {
                format!("../../{console}/{}/{file}{fragment}", folder(d))
            }
        } else if target.starts_with('/') {
            found.push(target.clone());
            format!("{}{fragment}", file_name(&target))
        } else {
            href.clone()
        };
        out.push_str(&new.replace('&', "&amp;"));
    }
    out.push_str(rest);
    (out, found)
}

/// Write into `out` each page of `queue`, and each page those reach, that the console folder
/// `at.1` of the preview folder `at.0` does not hold: fetched on `who` (a host, and whether with
/// the bearer header) with `cookie`. A file `out` already holds is kept. Returns how many.
async fn write_missing(app: &Router, who: (&str, bool), cookie: &str, d: Display, at: (&Path, &str), out: &Path, mut queue: VecDeque<String>) -> usize {
    let (dir, console) = at;
    let (mut seen, mut count) = (BTreeSet::new(), 0);
    while let Some(url) = queue.pop_front() {
        if !seen.insert(url.clone()) || seen.len() > MAX_PAGES || out.join(file_name(&url)).exists() {
            continue;
        }
        let (status, kind, bytes) = fetch_as(app, who.0, who.1, &url, Some(cookie)).await;
        let body = if kind.starts_with("text/html") {
            let (html, missing) = rewrite_in(&String::from_utf8_lossy(&bytes), d, Some((&url, console)), Some(dir));
            queue.extend(missing);
            html.into_bytes()
        } else {
            bytes
        };
        if status != 200 {
            eprintln!("{}: {url} answered {status}", out.display());
        }
        std::fs::write(out.join(file_name(&url)), body).unwrap();
        count += 1;
    }
    count
}

fn out_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("SPUD_CONSOLE_PREVIEW_DIR") {
        return PathBuf::from(dir);
    }
    if let Some(target) = std::env::var_os("CARGO_TARGET_DIR") {
        return PathBuf::from(target).join("console-preview");
    }
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/console-preview")
}

/// Clear what an earlier run wrote, and only that: a folder without the marker is refused.
fn prepare(dir: &Path) {
    if dir.exists() {
        let empty = std::fs::read_dir(dir).unwrap().next().is_none();
        assert!(empty || dir.join(MARKER).exists(), "{} exists and was not written by this program; choose another folder", dir.display());
        let models = DemoModel::ALL.map(|m| format!("model-{}", m.name()));
        for sub in ["offline", "live", "live-quiet", "live-waiting", "live-wrong", "case-pages", "settings-none", "phone", "static", "index.html"].into_iter().chain(models.iter().map(String::as_str)) {
            let p = dir.join(sub);
            if p.is_dir() {
                std::fs::remove_dir_all(&p).unwrap();
            } else if p.exists() {
                std::fs::remove_file(&p).unwrap();
            }
        }
    }
    std::fs::create_dir_all(dir.join("static")).unwrap();
    std::fs::write(dir.join(MARKER), "Written by the console_preview example. Sample data only.\n").unwrap();
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let dir = out_dir();
    prepare(&dir);
    let consoles = consoles();
    // The constant files, byte for byte as served (without sign-in).
    for (path, _) in spud_console::assets::PATHS {
        let (status, _, bytes) = fetch(&consoles[0].1, path, None).await;
        assert_eq!(status, 200, "{path}");
        std::fs::write(dir.join("static").join(path.rsplit('/').next().unwrap()), bytes).unwrap();
    }
    let mut written: BTreeMap<String, usize> = BTreeMap::new();
    for (console, app) in &consoles {
        for d in displays() {
            let place = format!("{console}/{}", folder(d));
            let out = dir.join(&place);
            std::fs::create_dir_all(&out).unwrap();
            let display = cookie(d);
            let mut queue: VecDeque<String> = VecDeque::from(["/".to_owned()]);
            queue.extend(LIST_STATES.iter().map(|(_, url)| (*url).to_owned()));
            queue.extend(SETTINGS_STATES.iter().map(|(_, url)| (*url).to_owned()));
            let mut seen: BTreeSet<String> = BTreeSet::new();
            while let Some(url) = queue.pop_front() {
                if !seen.insert(url.clone()) || seen.len() > MAX_PAGES {
                    continue;
                }
                let (status, kind, bytes) = fetch(app, &url, Some(&display)).await;
                let body = if kind.starts_with("text/html") {
                    let (html, links) = rewrite(&String::from_utf8_lossy(&bytes), d);
                    queue.extend(links);
                    html.into_bytes()
                } else {
                    bytes
                };
                if status != 200 {
                    eprintln!("{place}: {url} answered {status}");
                }
                std::fs::write(out.join(file_name(&url)), body).unwrap();
                *written.entry(place.clone()).or_default() += 1;
            }
        }
    }
    // The Model page in each state of the made-up reviewer.
    for model in DemoModel::ALL {
        let live = Views { live: Some(Arc::new(DemoLive { model, ..DemoLive::new(NOW, DemoState::Quiet) })), banner: Some(spud_console::live::BANNER), ..Views::unwired() };
        let app = router_with_views(api(Arc::new(spud_console::cases::Unconfigured)), token(), HOST.parse().unwrap(), CasePageMode::LiveShadow, live).unwrap();
        let console = format!("model-{}", model.name());
        for d in displays() {
            let place = format!("{console}/{}", folder(d));
            std::fs::create_dir_all(dir.join(&place)).unwrap();
            let (status, _, bytes) = fetch(&app, "/model", Some(&cookie(d))).await;
            assert_eq!(status, 200, "{console}");
            let (html, _) = rewrite_in(&String::from_utf8_lossy(&bytes), d, Some(("/model", "live-quiet")), None);
            std::fs::write(dir.join(&place).join("model.html"), html).unwrap();
            *written.entry(place).or_default() += 1;
        }
    }
    // The live case page, for each made-up case.
    for case in DemoCase::ALL {
        let demo = DemoLive::new(NOW, DemoState::Waiting);
        let source: Arc<dyn spud_console::live::LiveSource> =
            if case == DemoCase::BareManager { Arc::new(DemoBareManager(demo)) } else { Arc::new(demo) };
        let live = Views { live: Some(source), banner: Some(spud_console::live::BANNER), ..Views::unwired() };
        let app = router_with_views(api(Arc::new(spud_console::cases::Unconfigured)), token(), HOST.parse().unwrap(), CasePageMode::LiveShadow, live).unwrap();
        let path = format!("/cases/{}", case.id());
        for d in displays() {
            let place = format!("case-pages/{}", folder(d));
            std::fs::create_dir_all(dir.join(&place)).unwrap();
            let (status, _, bytes) = fetch(&app, &path, Some(&cookie(d))).await;
            assert_eq!(status, 200, "{}", case.name());
            let (html, missing) = rewrite_in(&String::from_utf8_lossy(&bytes), d, Some((&path, "live-waiting")), Some(&dir));
            // The display switches lead to the same case in the other folder.
            let html = html.replace(&file_name(&path), &format!("{}.html", case.name()));
            let out = dir.join(&place);
            std::fs::write(out.join(format!("{}.html", case.name())), html).unwrap();
            // An address's traffic that the waiting day's folder does not hold is written beside it.
            let extra = write_missing(&app, (HOST, true), &cookie(d), d, (&dir, "live-waiting"), &out, missing.into()).await;
            *written.entry(place).or_default() += 1 + extra;
        }
    }
    // The Settings page from a manager, and an offline console, that supply no settings.
    let bare: Arc<dyn spud_console::live::LiveSource> = Arc::new(DemoBareManager(DemoLive::new(NOW, DemoState::Waiting)));
    let none = [
        ("live", "live-waiting", Views { live: Some(bare), ..Views::unwired() }, CasePageMode::LiveShadow),
        ("offline", "offline", Views::unwired(), CasePageMode::Disabled),
    ];
    for (name, elsewhere, views, mode) in none {
        let app = router_with_views(api(Arc::new(spud_console::cases::Unconfigured)), token(), HOST.parse().unwrap(), mode, views).unwrap();
        for d in displays() {
            let place = format!("settings-none/{}", folder(d));
            std::fs::create_dir_all(dir.join(&place)).unwrap();
            let (status, _, bytes) = fetch(&app, "/settings", Some(&cookie(d))).await;
            assert_eq!(status, 200, "settings-none {name}");
            let (html, _) = rewrite_in(&String::from_utf8_lossy(&bytes), d, Some(("/settings", elsewhere)), None);
            let html = html.replace("settings.html", &format!("{name}.html"));
            std::fs::write(dir.join(&place).join(format!("{name}.html")), html).unwrap();
            *written.entry(place).or_default() += 1;
        }
    }
    // Sign-in and the owner's answers, from a private temporary operator store and inbox.
    {
        use std::os::unix::fs::PermissionsExt;
        let private = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let store = private.path().join("operator.sqlite");
        let settings = spud_console::phone::SignInSettings {
            operator_store: store.clone(),
            answer_inbox: Some(private.path().join("owner-answers.sqlite")),
            public_host: Some(PHONE_HOST.to_owned()),
            change_inbox: None,
        };
        let live = Views { live: Some(Arc::new(DemoLive::new(NOW, DemoState::Waiting))), ..Views::unwired() };
        let app = spud_console::server::router_with_sign_in(api(Arc::new(spud_console::cases::Unconfigured)), token(), HOST.parse().unwrap(), CasePageMode::LiveShadow, live, Some(settings)).unwrap();
        let ticket = spud_console::phone::mint_ticket(&store, Arc::new(|| NOW)).unwrap();
        let signed = post(&app, "/sign-in", None, &format!("ticket={}&back=%2F", ticket.as_str())).await;
        let session = signed.1.unwrap();
        let case = format!("/cases/{}", DemoCase::OutsideLogin.id());
        let (_, _, page) = fetch_as(&app, PHONE_HOST, false, &case, Some(&session)).await;
        let page = String::from_utf8(page).unwrap();
        let shown = field(&page, "shown");
        let wrong_path = format!("{case}/wrong?shown={shown}");
        let (_, _, wrong) = fetch_as(&app, PHONE_HOST, false, &wrong_path, Some(&session)).await;
        let wrong = String::from_utf8(wrong).unwrap();
        let form = &wrong[wrong.find("<form class=\"answer-form\"").unwrap()..];
        let body = ["csrf", "request_id", "case", "shown", "rules", "front", "second"]
            .iter()
            .map(|k| format!("{k}={}", spud_console::display::percent_encode(&field(form, k))))
            .chain(["answer=wrong".to_owned(), "wrong=action_wrong".to_owned(), "note=The+address+is+our+own+backup+service.".to_owned()])
            .collect::<Vec<_>>()
            .join("&");
        let (status, _) = post(&app, "/answers", Some(&session), &body).await;
        assert_eq!(status, 303, "the made-up answer was not recorded");
        for d in displays() {
            let place = format!("phone/{}", folder(d));
            let out = dir.join(&place);
            std::fs::create_dir_all(&out).unwrap();
            let display = cookie(d);
            let with = |extra: Option<&str>| match extra { Some(s) => format!("{display}; {s}"), None => display.clone() };
            let mut queue: VecDeque<String> = VecDeque::new();
            for (name, path, signed_in) in [
                ("sign-in", "/sign-in", false),
                ("case-answer", case.as_str(), true),
                ("wrong", wrong_path.as_str(), true),
                ("case-recorded", case.as_str(), true),
                ("today-cards", "/", true),
            ] {
                let cookie = with(signed_in.then_some(session.as_str()));
                // Every page is fetched after the answer was recorded; `case-answer` drops the
                // list of recorded answers so it shows the case as it was before answering.
                let (status, _, bytes) = fetch_as(&app, PHONE_HOST, false, path, Some(&cookie)).await;
                assert_eq!(status, 200, "phone {name}");
                let mut html = String::from_utf8_lossy(&bytes).into_owned();
                if name == "case-answer" {
                    html = drop_recorded(&html);
                }
                let (html, missing) = rewrite_in(&html, d, Some((path, "live-waiting")), Some(&dir));
                queue.extend(missing);
                let html = html.replace(&file_name(path), &format!("{name}.html"));
                std::fs::write(out.join(format!("{name}.html")), html).unwrap();
                *written.entry(place.clone()).or_default() += 1;
            }
            // The pages only a signed-in phone reaches (the other cases' "This was wrong" steps,
            // an address's traffic), which no console folder holds: written beside them, signed in.
            let signed_in = with(Some(session.as_str()));
            *written.entry(place.clone()).or_default() += write_missing(&app, (PHONE_HOST, false), &signed_in, d, (&dir, "live-waiting"), &out, queue).await;
        }
    }
    // The index leads to the default choice (Obsidian Rail + Ivory, Cobalt, moving).
    let home = folder(Display::default());
    let mut index = String::from(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>Console preview</title><link rel=\"stylesheet\" href=\"static/console.css\"></head><body><main id=\"main\">\
         <header class=\"page-head\"><h1>Console preview</h1><p class=\"lede\">Every page of both consoles, from made-up data, in each Black &amp; Ivory finish, accent and motion.</p></header>",
    );
    for (console, title) in CONSOLES {
        index.push_str(&format!("<section class=\"card\"><h2>{title}</h2><ul class=\"cases\">"));
        for finish in Finish::ALL {
            for accent in Accent::ALL {
                index.push_str(&format!("<li>{}, {}:", finish.name().replace('&', "&amp;"), accent.name()));
                for motion in Motion::ALL {
                    let d = Display::new(finish, accent, motion);
                    index.push_str(&format!(" <a href=\"{console}/{}/index.html\">{}</a>", folder(d), motion.name()));
                }
                index.push_str("</li>");
            }
        }
        index.push_str("</ul><h3>The case list</h3><ul class=\"cases\">");
        let searched = if console == "offline" { "/case-list?q=5715" } else { "/case-list?q=4e4e" };
        for (state, url) in LIST_STATES.into_iter().filter(|(s, u)| *s != "searched" || *u == searched) {
            index.push_str(&format!("<li><a href=\"{console}/{home}/{}\">{state}</a></li>", file_name(url)));
        }
        index.push_str("</ul><h3>Settings</h3><ul class=\"cases\">");
        index.push_str(&format!("<li><a href=\"{console}/{home}/settings.html\">every group closed</a></li>"));
        for (state, url) in SETTINGS_STATES {
            index.push_str(&format!("<li><a href=\"{console}/{home}/{}\">{state}</a></li>", file_name(url)));
        }
        index.push_str("</ul></section>");
    }
    index.push_str("<section class=\"card\"><h2>Settings from a reader that supplies none</h2><ul class=\"cases\">");
    index.push_str(&format!("<li><a href=\"settings-none/{home}/live.html\">a live manager</a></li><li><a href=\"settings-none/{home}/offline.html\">the offline console</a></li></ul></section>"));
    index.push_str("<section class=\"card\"><h2>The Model page, in each state of the reviewer</h2><ul class=\"cases\">");
    for model in DemoModel::ALL {
        index.push_str(&format!("<li><a href=\"model-{}/{home}/model.html\">{}; {}</a></li>", model.name(), model.title(), model.front_title()));
    }
    index.push_str("</ul></section>");
    index.push_str("<section class=\"card\"><h2>Sign-in and your answers</h2><ul class=\"cases\">");
    for (name, title) in [
        ("sign-in", "the sign-in page"),
        ("case-answer", "a case page, signed in, with its answer forms"),
        ("wrong", "the \u{201c}This was wrong\u{201d} step"),
        ("case-recorded", "the same case with a recorded answer and its note"),
        ("today-cards", "Today, signed in: the daily sample's cards and the coordinator's check to confirm, with their buttons"),
    ] {
        index.push_str(&format!("<li><a href=\"phone/{home}/{name}.html\">{title}</a></li>"));
    }
    index.push_str("</ul></section>");
    index.push_str("<section class=\"card\"><h2>The case page, for seven made-up cases</h2><ul class=\"cases\">");
    for case in DemoCase::ALL {
        index.push_str(&format!("<li><a href=\"case-pages/{home}/{}.html\">{}</a></li>", case.name(), case.title()));
    }
    index.push_str("</ul></section>");
    index.push_str("</main></body></html>\n");
    std::fs::write(dir.join("index.html"), index).unwrap();
    for (folder, count) in &written {
        println!("{folder}: {count} files");
    }
    println!("Open {}", dir.join("index.html").display());
}
