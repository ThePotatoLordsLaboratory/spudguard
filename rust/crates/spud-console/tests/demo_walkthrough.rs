//! `spud-console --demo`, end to end: the compiled program, over loopback, in an empty private
//! directory that holds its settings file and token and nothing else.
//!
//! Every answer read here goes through [`Demo::ask`], which holds it to the security headers,
//! never a 500, and never the token. Every run ends in [`Demo::stop`]: exit code 0 on SIGTERM, an
//! empty error stream (where a page that panicked would show) and not one file left behind.
#![forbid(unsafe_code)]
#![cfg(target_os = "linux")]

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const START_LIMIT: Duration = Duration::from_secs(10);
const STOP_LIMIT: Duration = Duration::from_secs(5);
const ANSWER_LIMIT: Duration = Duration::from_secs(10);

/// What every demo page says first. Written out: a page that stops saying it fails here.
const BANNER: &str = "<p class=\"banner\" role=\"status\"><strong>Sample data. Nothing on this page describes your network.</strong></p>";

/// Every demo page with an address of its own. The two cases are the demo's whole list.
const PAGES: [&str; 19] = [
    "/",
    "/needs-you",
    "/case-list",
    "/cases/evt-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
    "/cases/evt-dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
    "/machines",
    "/sensors",
    "/inventory",
    "/traffic",
    "/network",
    "/model",
    "/brief",
    "/ai",
    "/setup/approvals",
    "/settings",
    "/case-list?page=2",
    "/models",
    "/playbooks",
    "/backups",
];

/// The sections of the top row, in the design's order, with their names.
const SECTIONS: [(&str, &str); 7] = [
    ("/", "Overview"),
    ("/machines", "Machines"),
    ("/network", "Traffic"),
    ("/models", "AI &amp; Models"),
    ("/playbooks", "Playbooks"),
    ("/brief", "Brief"),
    ("/settings", "Settings"),
];

/// Every JSON answer the demo has.
const API: [&str; 4] = [
    "/api/v1/overview",
    "/api/v1/cases",
    "/api/v1/case?id=evt-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
    "/api/v1/case?id=evt-dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
];

fn token() -> String {
    "demo-walkthrough-".repeat(3)
}

fn private(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

// ---------------------------------------------------------------- the program

/// The directory one test runs the program in: `0700`, with the token, and an empty home and
/// temporary directory of the program's own.
struct Home(tempfile::TempDir);

impl Home {
    fn new() -> Self {
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        for sub in ["home", "tmp"] {
            std::fs::create_dir(dir.path().join(sub)).unwrap();
        }
        private(&dir.path().join("token"), &token());
        Home(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    /// Write the settings file.
    fn settings(&self, port: u16, more: &str) {
        private(&self.path("console.toml"), &format!("bind = '127.0.0.1:{port}'\ntoken_file = {:?}\n{more}", self.path("token")));
    }

    /// Every file and directory under it, by path, with each file's bytes.
    fn contents(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut found = BTreeMap::new();
        let mut dirs = vec![self.0.path().to_owned()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let name = entry.path().strip_prefix(self.0.path()).unwrap().to_owned();
                if entry.file_type().unwrap().is_dir() {
                    dirs.push(entry.path());
                    found.insert(name, Vec::new());
                } else {
                    found.insert(name, std::fs::read(entry.path()).unwrap());
                }
            }
        }
        found
    }
}

/// The running program. Dropping it, as a failing test does, kills and reaps it.
struct Demo<'a> {
    child: Child,
    port: u16,
    home: &'a Home,
    before: BTreeMap<PathBuf, Vec<u8>>,
}

impl Drop for Demo<'_> {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl<'a> Demo<'a> {
    /// Start it, and wait until it listens: on loopback and nowhere else.
    fn start(home: &'a Home) -> Self {
        Self::start_with(home, &["--demo"], "")
    }

    /// [`Demo::start`] with other flags, and with `settings` added to the settings file.
    fn start_with(home: &'a Home, flags: &[&str], settings: &str) -> Self {
        // Another program may take the free port first; only that is tried again.
        for _ in 0..5 {
            let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            home.settings(port, settings);
            let before = home.contents();
            let child = Command::new(env!("CARGO_BIN_EXE_spud-console"))
                .arg("--config")
                .arg(home.path("console.toml"))
                .args(flags)
                // No variable, directory or file of the machine's that it could lean on.
                .env_clear()
                .env("HOME", home.path("home"))
                .env("TMPDIR", home.path("tmp"))
                .current_dir(home.0.path())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut demo = Demo { child, port, home, before };
            let until = Instant::now() + START_LIMIT;
            let exited = loop {
                if let Some(status) = demo.child.try_wait().unwrap() {
                    break status;
                }
                // Its own socket, not just any answer on the port.
                if demo.sockets().contains(&demo.listening()) {
                    demo.assert_loopback_only();
                    return demo;
                }
                assert!(Instant::now() < until, "not listening {START_LIMIT:?} after it was started");
                std::thread::sleep(Duration::from_millis(10));
            };
            let said = demo.error_stream();
            assert!(said.contains("bind_failed"), "ended at once with {exited}: {said}");
        }
        panic!("five free ports in a row were taken");
    }

    fn error_stream(&mut self) -> String {
        let mut said = String::new();
        self.child.stderr.take().unwrap().read_to_string(&mut said).unwrap();
        said
    }

    /// `127.0.0.1` and the port, as the kernel's socket tables print them.
    fn local(&self) -> String {
        format!("{:08X}:{:04X}", u32::from_ne_bytes([127, 0, 0, 1]), self.port)
    }

    /// The socket it listens on: the table, the local address and the state (`0A`, listening).
    fn listening(&self) -> (&'static str, String, String) {
        ("tcp", self.local(), "0A".to_owned())
    }

    /// The internet sockets the program itself holds.
    fn sockets(&self) -> Vec<(&'static str, String, String)> {
        let proc = PathBuf::from(format!("/proc/{}", self.child.id()));
        let Ok(fds) = std::fs::read_dir(proc.join("fd")) else { return Vec::new() };
        let own: BTreeSet<String> = fds
            .flatten()
            .filter_map(|fd| std::fs::read_link(fd.path()).ok())
            .filter_map(|to| Some(to.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?.to_owned()))
            .collect();
        let mut found = Vec::new();
        for table in ["tcp", "tcp6", "udp", "udp6", "raw", "raw6"] {
            let Ok(text) = std::fs::read_to_string(proc.join("net").join(table)) else { continue };
            for line in text.lines().skip(1) {
                let fields: Vec<&str> = line.split_whitespace().collect();
                if let [_, local, _, state, _, _, _, _, _, inode, ..] = fields[..]
                    && own.contains(inode)
                {
                    found.push((table, local.to_owned(), state.to_owned()));
                }
            }
        }
        found
    }

    /// One listening socket, on `127.0.0.1`, and no socket that is not one of its connections.
    fn assert_loopback_only(&self) {
        let sockets = self.sockets();
        let listening: Vec<_> = sockets.iter().filter(|(_, _, state)| state == "0A").collect();
        assert_eq!(listening, [&self.listening()]);
        for (table, local, _) in &sockets {
            assert_eq!((*table, local), ("tcp", &self.local()), "a socket of another kind: {sockets:?}");
        }
    }

    // ------------------------------------------------------------ asking

    fn connect(&self) -> TcpStream {
        let stream = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        stream.set_read_timeout(Some(ANSWER_LIMIT)).unwrap();
        stream
    }

    fn host(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    /// One request, as these bytes, and its answer, held to what every answer owes.
    fn ask(&self, what: &str, request: &str) -> Answer {
        let answer = Answer::parse(what, &self.raw(what, request.as_bytes()));
        assert_secure(&answer);
        answer
    }

    /// All that comes back for these bytes.
    fn raw(&self, what: &str, request: &[u8]) -> Vec<u8> {
        let mut stream = self.connect();
        stream.write_all(request).unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).unwrap_or_else(|e| panic!("{what}: {e}"));
        bytes
    }

    /// A request from the owner, who holds the token.
    fn method(&self, method: &str, path: &str) -> Answer {
        self.ask(
            &format!("{method} {path}"),
            &format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
                self.host(),
                token()
            ),
        )
    }

    fn get(&self, path: &str) -> Answer {
        self.method("GET", path)
    }

    fn json(&self, path: &str) -> serde_json::Value {
        let answer = self.get(path);
        assert_eq!((answer.status, answer.header("content-type")), (200, Some("application/json")), "{path}");
        serde_json::from_slice(&answer.body).unwrap_or_else(|e| panic!("{path}: {e}"))
    }

    /// What it shows that does not depend on the time.
    fn shown(&self) -> Vec<String> {
        let mut shown: Vec<String> =
            ["/case-list", PAGES[3], PAGES[4], "/settings", "/setup/approvals"].iter().map(|p| self.get(p).text().to_owned()).collect();
        for path in API {
            let mut value = self.json(path);
            value.as_object_mut().unwrap().remove("generated_at");
            shown.push(value.to_string());
        }
        shown
    }

    // ------------------------------------------------------------ stopping

    /// SIGTERM, as `systemctl stop` sends it.
    fn stop(mut self) {
        self.assert_loopback_only();
        let asked = Instant::now();
        kill(Pid::from_raw(i32::try_from(self.child.id()).unwrap()), Signal::SIGTERM).unwrap();
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(asked.elapsed() < STOP_LIMIT, "still running {STOP_LIMIT:?} after SIGTERM");
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(status.code(), Some(0), "{status}");
        assert_eq!(self.error_stream(), "", "it has nothing to complain about");
        // No temporary, lock or socket file, and its own two files as they were.
        assert_eq!(self.home.contents(), self.before);
    }
}

// ---------------------------------------------------------------- an answer

struct Answer {
    what: String,
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Answer {
    fn parse(what: &str, bytes: &[u8]) -> Self {
        let end = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or_else(|| panic!("{what}: no answer"));
        let head = std::str::from_utf8(&bytes[..end]).unwrap();
        let mut lines = head.split("\r\n");
        let status = lines.next().and_then(|l| l.split(' ').nth(1)).and_then(|s| s.parse().ok());
        let headers = lines
            .map(|l| l.split_once(':').unwrap_or_else(|| panic!("{what}: {l}")))
            .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_owned()))
            .collect();
        let answer = Answer {
            what: what.to_owned(),
            status: status.unwrap_or_else(|| panic!("{what}: {head}")),
            headers,
            body: bytes[end + 4..].to_vec(),
        };
        // Whole: nothing cut off, and no body where there must be none.
        let length: Option<usize> = answer.header("content-length").map(|l| l.parse().unwrap());
        if what.starts_with("HEAD ") {
            assert!(answer.body.is_empty(), "{what}");
        } else if let Some(length) = length {
            assert_eq!(answer.body.len(), length, "{what}");
        }
        answer
    }

    /// The one value of a header. Sent twice, it would be whichever the browser picks.
    fn header(&self, name: &str) -> Option<&str> {
        let mut values = self.headers.iter().filter(|(n, _)| n == name).map(|(_, v)| v.as_str());
        let value = values.next();
        assert_eq!(values.next(), None, "{}: {name} is sent twice", self.what);
        value
    }

    fn text(&self) -> &str {
        std::str::from_utf8(&self.body).unwrap_or_else(|e| panic!("{}: {e}", self.what))
    }

    /// Nothing but this status and this fixed code.
    fn assert_refused(&self, status: u16, code: &str) {
        assert_eq!((self.status, self.text()), (status, code), "{}", self.what);
    }

    /// A whole page of the demo, plainly labelled as one. Its links to this console.
    fn assert_demo_page(&self) -> BTreeSet<String> {
        let (what, html) = (&self.what, self.text());
        assert_eq!((self.status, self.header("content-type")), (200, Some("text/html; charset=utf-8")), "{what}");
        assert!(html.starts_with("<!DOCTYPE html><html lang=\"en\"") && html.ends_with("</html>"), "{what}");
        if let Err(problem) = well_formed(html) {
            panic!("{what}: {problem}");
        }
        // The label, once, above the heading; and never the live console's mark.
        assert_eq!(html.matches(BANNER).count(), 1, "{what}: the sample-data banner");
        let (banner, heading) = (html.find(BANNER), html.find("<h1>"));
        assert!(banner < heading, "{what}: the banner comes before the heading");
        assert!(html.contains("<main id=\"main\"><p class=\"banner\""), "{what}: the banner opens the page");
        assert!(!html.contains("mode-marker"), "{what}: no live mode marker");
        assert!(html.contains("Read-only. "), "{what}");
        // Nothing its own content policy would stop, and no form that writes.
        for never in ["<script", "<iframe", "<object", "<embed", " style=\"", "method=\"post\"", "javascript:"] {
            assert!(!html.contains(never), "{what}: {never}");
        }
        links(what, html)
    }
}

fn assert_secure(a: &Answer) {
    let what = &a.what;
    let policy = a.header("content-security-policy").unwrap_or_else(|| panic!("{what}: no content policy"));
    assert_eq!(policy, spud_console::server::CSP, "{what}");
    for must in [
        "default-src 'none'",
        "script-src 'none'",
        "object-src 'none'",
        "style-src 'self'",
        "connect-src 'none'",
        "form-action 'self'",
        "frame-ancestors 'none'",
        "base-uri 'none'",
    ] {
        assert!(policy.split("; ").any(|rule| rule == must), "{what}: {must}");
    }
    for (name, value) in [
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("cache-control", "no-store"),
        ("referrer-policy", "same-origin"),
        ("permissions-policy", spud_console::server::PERMISSIONS_POLICY),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
    ] {
        assert_eq!(a.header(name), Some(value), "{what}: {name}");
    }
    // Plain HTTP on loopback: no promise of HTTPS, and nobody else may read it.
    for never in ["strict-transport-security", "access-control-allow-origin"] {
        assert_eq!(a.header(never), None, "{what}: {never}");
    }
    assert_ne!(a.status, 500, "{what}");
    let token = token();
    assert!(!a.body.windows(token.len()).any(|w| w == token.as_bytes()), "{what} holds the token");
}

/// Every element closed, in order.
fn well_formed(html: &str) -> Result<(), String> {
    const VOID: [&str; 8] = ["br", "col", "hr", "img", "input", "link", "meta", "wbr"];
    let mut open: Vec<&str> = Vec::new();
    let mut rest = html;
    while let Some(at) = rest.find('<') {
        rest = &rest[at + 1..];
        let mut quoted = false;
        let end = rest.find(|c: char| {
            quoted ^= c == '"';
            c == '>' && !quoted
        });
        let Some(end) = end else { return Err("a tag without an end".to_owned()) };
        let tag = &rest[..end];
        rest = &rest[end + 1..];
        let name = tag.split(|c: char| c.is_ascii_whitespace()).next().unwrap_or_default();
        if let Some(closed) = name.strip_prefix('/') {
            if open.pop() != Some(closed) {
                return Err(format!("</{closed}> closes nothing"));
            }
        } else if name.is_empty() {
            return Err("a < that begins no tag".to_owned());
        } else if !name.starts_with('!') && !VOID.contains(&name) {
            open.push(name);
        }
    }
    if open.is_empty() { Ok(()) } else { Err(format!("never closed: {open:?}")) }
}

/// Where a page's links, forms and files lead: this console, and nowhere else.
fn links(what: &str, html: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for attribute in [" href=\"", " src=\"", " action=\""] {
        for part in html.split(attribute).skip(1) {
            let to = part.split('"').next().unwrap_or_default().replace("&amp;", "&");
            let path = to.split('#').next().unwrap_or_default();
            if path.is_empty() {
                continue;
            }
            assert!(path.starts_with('/') && !path.starts_with("//"), "{what}: a link off this console: {to}");
            found.insert(path.to_owned());
        }
    }
    found
}

// ---------------------------------------------------------------- the tests

/// The walk an operator would take: every page, and everything any of them links to.
#[test]
fn every_page_and_every_link_works_and_says_it_is_sample_data() {
    let home = Home::new();
    let demo = Demo::start(&home);
    let mut next: Vec<String> = PAGES.iter().map(|p| (*p).to_owned()).collect();
    let mut linked = BTreeSet::new();
    let mut seen = BTreeSet::new();
    while let Some(path) = next.pop() {
        if !seen.insert(path.clone()) {
            continue;
        }
        // A runaway guard, not a coverage limit: every page reached is still fetched and checked.
        // Wave 26C: the provider studio's 39 drawers (and their effort choices) each carry the
        // display switches, so the walk is about 850 pages; it was under 500 before.
        // Wave 31: the shared look picker in every header adds the Black & Ivory finishes and
        // accents to those switches, so the walk is about 1650 addresses; each switch is still
        // fetched and checked as one below. Wave 37B: the Classic palette and light-or-dark
        // switches are gone, so there are fewer.
        assert!(seen.len() < 2500, "the links go on and on");
        let answer = demo.get(&path);
        let kind = answer.header("content-type").unwrap_or_default();
        if path.starts_with("/display?") {
            // A display switch: back to a page of this console, with the one cookie.
            assert_eq!((answer.status, answer.body.len()), (303, 0), "{path}");
            assert!(answer.header("location").is_some_and(|to| to.starts_with('/') && !to.starts_with("//")), "{path}");
            let cookie = answer.header("set-cookie").unwrap_or_default();
            assert!(cookie.starts_with("sg_display=") && cookie.ends_with("; SameSite=Lax; HttpOnly"), "{path}: {cookie}");
            continue;
        }
        assert_eq!(answer.header("set-cookie"), None, "{path}");
        if kind.starts_with("text/html") {
            let to = answer.assert_demo_page();
            linked.extend(to.iter().cloned());
            next.extend(to);
        } else {
            // A stylesheet, an icon, the manifest or a JSON answer.
            assert!(answer.status == 200 && !answer.body.is_empty() && !kind.is_empty(), "{path}: {}", answer.status);
        }
    }
    // Found by walking, too. `/ai` is the Model page's older address, and there is no second
    // page of two cases.
    for page in PAGES {
        assert!(linked.contains(page) || ["/ai", "/case-list?page=2"].contains(&page), "no page links to {page}");
    }
    // So are the files to keep: the playbooks in both forms and each case in both.
    for file in ["/playbooks/export.toml", "/playbooks/export.json"] {
        assert!(seen.contains(file), "no page links to {file}");
    }
    for case in [PAGES[3], PAGES[4]] {
        for form in ["json", "html"] {
            assert!(seen.contains(&format!("{case}/export.{form}")), "{case} has no export.{form}");
        }
    }
    // Each constant file, with the type it says it has.
    for (path, kind) in spud_console::assets::PATHS {
        let answer = demo.get(path);
        assert_eq!((answer.status, answer.header("content-type")), (200, Some(kind)), "{path}");
        assert!(!answer.body.is_empty(), "{path}");
    }
    // The label stays, whatever the display: and what is asked for with HEAD is there.
    for cookie in ["light.paused", "device.on", "nonsense"] {
        let request = format!(
            "GET / HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nCookie: sg_display={cookie}\r\nConnection: close\r\n\r\n",
            demo.host(),
            token()
        );
        demo.ask(&format!("GET / as {cookie}"), &request).assert_demo_page();
    }
    for path in PAGES.iter().chain(&API) {
        assert_eq!(demo.method("HEAD", path).status, 200, "HEAD {path}");
    }
    demo.stop();
}

/// The seven sections of the top row: each is on every page, in the design's order, and each
/// shows its part of the demo as a sample that nothing can be pressed in.
#[test]
fn the_seven_sections_are_on_every_page_and_each_shows_its_sample() {
    let home = Home::new();
    let demo = Demo::start(&home);
    let shown: [(&str, &[&str]); 7] = [
        ("/", &["<div class=\"hero\">", "<div class=\"grid kpis\">", ">Sensors<", ">Alerts<", ">Connections<", ">AI calls<"]),
        ("/machines", &["id=\"add-sensor\"", "spudctl fleet add", "What the marks mean", "Target: 32 MB, half a core",
            "Per-Sensor Budgets", "Custom Override", "128 MB target", "1920 MiB / 10240 MiB", "max_bytes = 5368709120"]),
        ("/network", &["<h1>Traffic</h1>", "Connections, hour by hour", "By type", "The network report is not set up."]),
        ("/models", &["id=\"admin-access\"", "id=\"model-control\"", "id=\"provider-studio\"", "38 providers", "id=\"line3\"", "Read-only advice", "A sample of the page."]),
        ("/playbooks", &["id=\"custom-pack\"", "Sample pack", "id=\"sc-external_brute_force_no_success\"", "href=\"/playbooks/export.toml\"", "href=\"/playbooks/export.json\""]),
        ("/brief", &["id=\"backup-confidence\""]),
        ("/settings", &["id=\"away\"", "id=\"quiet-hours\"", "can never be silenced",
            "Program Host Power &amp; Multi-Threading", "Fleet Sensor Defaults", "4 workers", "SPUDD_WORKER_THREADS=4"]),
    ];
    assert_eq!(shown.map(|(path, _)| path), SECTIONS.map(|(path, _)| path));
    for (path, words) in shown {
        let answer = demo.get(path);
        answer.assert_demo_page();
        let html = answer.text();
        for word in words {
            assert!(html.contains(word), "{path}: no {word}");
        }
        // The row: the seven, in order, and the one this page is marked as the page one is on.
        let nav = html.split_once("<nav class=\"sitenav\" aria-label=\"Sections\">").expect("the row").1.split_once("</nav>").expect("its end").0;
        let mut rest = nav;
        for (href, name) in SECTIONS {
            let link = if href == path { format!("<a href=\"{href}\" aria-current=\"page\">{name}</a>") } else { format!("<a href=\"{href}\">{name}</a>") };
            rest = rest.split_once(&link).unwrap_or_else(|| panic!("{path}: {name} is not in the row, or out of its order")).1;
        }
        assert_eq!(nav.matches("aria-current=\"page\"").count(), if SECTIONS.iter().position(|(href, _)| *href == path) < Some(4) { 1 } else { 2 }, "{path}");
        // A sample: nothing to type a secret into, nothing that sends, and no address off it.
        for never in ["type=\"password\"", "name=\"csrf\"", "<textarea", "http://", "https://"] {
            assert!(!html.contains(never), "{path}: {never}");
        }
    }
    // The stylesheet is the console's own file: colours in OKLCH, both themes, stilled motion,
    // and nothing fetched from anywhere.
    let css = demo.get("/static/console.css");
    for needed in ["oklch(", "data-finish=\"dark\"", "prefers-contrast: more", "prefers-reduced-motion: reduce"] {
        assert!(css.text().contains(needed), "the stylesheet has no {needed}");
    }
    for never in ["http:", "https:", "url(", "@import", "//"] {
        assert!(!css.text().contains(never), "the stylesheet has {never}");
    }
    // The files to keep say what they are, are not stored by a browser, and are the sample's.
    for (path, kind, word) in [
        ("/playbooks/export.toml", "application/toml", "Sample pack"),
        ("/playbooks/export.json", "application/json", "Sample pack"),
        ("/cases/evt-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc/export.json", "application/json", "\"sample_data\": true"),
        ("/cases/evt-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc/export.html", "text/html; charset=utf-8", "Sample data."),
    ] {
        let answer = demo.get(path);
        assert_eq!(answer.status, 200, "{path}");
        assert!(answer.header("content-type").is_some_and(|k| k.starts_with(kind)), "{path}: {:?}", answer.header("content-type"));
        assert!(answer.header("content-disposition").is_some_and(|d| d.starts_with("attachment; filename=\"spudguard-")), "{path}");
        assert_eq!(answer.header("cache-control"), Some("no-store"), "{path}");
        assert!(answer.text().contains(word), "{path}: no {word}");
    }
    demo.stop();
}

/// The JSON has no banner, so nothing in it may pass for a machine that is watched: it claims no
/// source, no health and no action, and its cases say that they are tests.
#[test]
fn the_json_is_synthetic_and_claims_nothing_live() {
    let home = Home::new();
    let demo = Demo::start(&home);
    let overview = demo.json(API[0]);
    for (key, value) in [("read_only", true), ("evidence_read_only", true), ("production_automatic_response", false), ("archive_configured", false)] {
        assert_eq!(overview[key], value, "{key}");
    }
    assert_eq!(overview["response_execution"], "not_enabled");
    assert_eq!(overview["coverage"]["connected_sources"], serde_json::json!([]));
    assert_eq!(overview["collector_status"], "unavailable");
    for part in ["health", "network_telemetry", "dns_telemetry", "nas_telemetry", "fleet_telemetry", "queue_live", "connections"] {
        let status = overview[part]["status"].as_str();
        assert!(matches!(status, Some("unavailable" | "not_configured")), "{part}: {status:?}");
    }
    let cases = demo.json(API[1]);
    let rows = cases["cases"].as_array().unwrap();
    assert_eq!((rows.len(), &cases["total"]), (2, &serde_json::json!(2)));
    for row in rows {
        assert_eq!(row["source_format"], "example-alerts-v1");
        assert!(API[2..].contains(&format!("/api/v1/case?id={}", row["event_id"].as_str().unwrap()).as_str()), "{row}");
    }
    for path in &API[2..] {
        let case = demo.json(path);
        assert_eq!(case["event"]["test_event"], true, "{path}");
        for key in ["test_only", "offline_only", "evidence_read_only", "operator_review_required"] {
            assert_eq!(case[key], true, "{path}: {key}");
        }
        assert_eq!(case["execution"], "none", "{path}");
        assert_eq!(case["provenance_limitations"]["live_collection_verified"], false, "{path}");
    }
    demo.stop();
}

/// What the demo does not have is a plain refusal: never a blank page, never a guess, and never
/// a page without its label.
#[test]
fn what_the_demo_does_not_have_is_refused_with_a_fixed_code() {
    let home = Home::new();
    let demo = Demo::start(&home);
    // The opt-in pages would show the owner's own files: off, with a query and without.
    for page in spud_console::opt_in::OptInPage::ALL {
        demo.get(page.path()).assert_refused(404, "not_found");
        demo.get(&format!("{}?x=1", page.path())).assert_refused(404, "not_found");
    }
    // Unknown, the live console's only, or the program's own files.
    for path in [
        "/nope",
        "/nope?x=1",
        "/index.html",
        "//",
        "/cases-list",
        "/case-list/",
        "/notifications",
        "/source",
        "/sign-in",
        "/settings/change",
        "/operator/login",
        "/api",
        "/api/v1/",
        "/api/v1/nope",
        "/api/v2/overview",
        "/static/",
        "/static/../token",
        "/%2e%2e/console.toml",
        "/console.toml",
        "/token",
    ] {
        demo.get(path).assert_refused(404, "not_found");
    }
    let unknown = format!("evt-{}", "a".repeat(64));
    for path in [format!("/cases/{unknown}"), format!("/api/v1/case?id={unknown}")] {
        demo.get(&path).assert_refused(404, "case_not_found");
    }
    for (path, code) in [
        ("/cases", "invalid_event_id"),
        ("/cases/x", "invalid_event_id"),
        ("/cases/evt-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc?x=1", "invalid_query"),
        ("/api/v1/case", "invalid_event_id"),
        ("/api/v1/cases?state=DROP", "invalid_query"),
        ("/api/v1/cases?limit=1000", "invalid_limit"),
        ("/api/v1/overview?x=1", "invalid_query"),
        ("/traffic?x=1", "invalid_query"),
        ("/display", "invalid_query"),
        ("/display?finish=dark&back=%2F%2Fevil.example", "invalid_back"),
        ("/display?finish=dark&back=https%3A%2F%2Fevil.example", "invalid_back"),
    ] {
        demo.get(path).assert_refused(400, code);
    }
    // Sources the demo does not fill: said to be unavailable, not shown as empty.
    for (path, code) in [
        ("/traffic.json", "traffic_unavailable"),
        ("/traffic.csv", "traffic_unavailable"),
        ("/api/v1/case-facets", "store_unavailable"),
        ("/api/v1/cases?source=archive", "store_not_configured"),
    ] {
        demo.get(path).assert_refused(503, code);
    }
    demo.stop();
}

/// A page of another site cannot reach it under a name of its own (DNS rebinding), and nobody
/// reaches it without the token.
#[test]
fn only_its_own_host_and_the_token_holder_are_answered() {
    let home = Home::new();
    let demo = Demo::start(&home);
    let port = demo.port;
    let ask = |path: &str, head: &str| demo.ask(&format!("GET {path} with {head:?}"), &format!("GET {path} HTTP/1.1\r\n{head}Connection: close\r\n\r\n"));
    let auth = format!("Authorization: Bearer {}\r\n", token());
    let paths = ["/", PAGES[3], "/api/v1/overview", "/static/console.css", "/display?finish=dark&back=%2F", "/nope"];
    // The token does not help: the host is looked at first.
    for path in paths {
        for host in [
            "evil.example".to_owned(),
            format!("evil.example:{port}"),
            format!("127.0.0.1.evil.example:{port}"),
            format!("localhost:{port}"),
            format!("[::1]:{port}"),
            format!("0.0.0.0:{port}"),
            "127.0.0.1".to_owned(),
            format!("127.0.0.1:{}", port ^ 1),
            String::new(),
        ] {
            ask(path, &format!("Host: {host}\r\n{auth}")).assert_refused(400, "");
        }
        // No header stands in for it, and there must be one.
        let forwarded = format!("Host: evil.example\r\nX-Forwarded-Host: {h}\r\nForwarded: host={h}\r\n{auth}", h = demo.host());
        ask(path, &forwarded).assert_refused(400, "");
        ask(path, &auth).assert_refused(400, "");
    }
    let host = format!("Host: {}\r\n", demo.host());
    let wrong = [
        String::new(),
        format!("Authorization: Bearer {}\r\n", "x".repeat(token().len())),
        format!("Authorization: Bearer {}\r\n", &token()[1..]),
        format!("Authorization: Basic {}\r\n", token()),
        "Authorization: Bearer \r\n".to_owned(),
        format!("Cookie: token={t}; sg_session={t}\r\n", t = token()),
    ];
    for head in wrong {
        for path in ["/", PAGES[3], "/settings", "/api/v1/overview", "/display?finish=dark&back=%2F", "/posture", "/nope"] {
            ask(path, &format!("{host}{head}")).assert_refused(401, "");
        }
    }
    // The stylesheet and icons say nothing about anyone, and need no token.
    for (path, kind) in spud_console::assets::PATHS {
        let answer = ask(path, &host);
        assert_eq!((answer.status, answer.header("content-type")), (200, Some(kind)), "{path}");
    }
    // The owner's own request is still answered.
    ask("/", &format!("{host}{auth}")).assert_demo_page();
    demo.stop();
}

/// RFC 9112 section 3.2: a request with two hosts is refused, also when the first is right, the
/// last is right or both are, and whoever sends it.
#[test]
fn two_hosts_are_refused_whatever_they_say() {
    let home = Home::new();
    let demo = Demo::start(&home);
    let own = demo.host();
    for path in ["/", PAGES[3], "/api/v1/overview", "/static/console.css", "/display?finish=dark&back=%2F", "/nope"] {
        for (one, two) in [(own.as_str(), "evil.example"), ("evil.example", own.as_str()), (&own, &own), (&own, ""), ("", &own)] {
            for auth in [format!("Authorization: Bearer {}\r\n", token()), String::new()] {
                for name in ["Host", "host", "HOST"] {
                    // Next to each other, and with the rest of the head between them.
                    for request in [
                        format!("GET {path} HTTP/1.1\r\nHost: {one}\r\n{name}: {two}\r\n{auth}Connection: close\r\n\r\n"),
                        format!("GET {path} HTTP/1.1\r\nHost: {one}\r\n{auth}Connection: close\r\n{name}: {two}\r\n\r\n"),
                    ] {
                        demo.ask(&format!("GET {path} of {one:?} and {two:?}"), &request).assert_refused(400, "");
                    }
                }
            }
        }
    }
    demo.get("/").assert_demo_page();
    demo.stop();
}

/// Wave 19H: a wrong number of hosts is refused as that, also when the body is too large. With one
/// host the length is what is wrong.
#[test]
fn a_wrong_number_of_hosts_is_refused_before_the_size_of_the_body() {
    let home = Home::new();
    let demo = Demo::start(&home);
    let host = format!("Host: {}\r\n", demo.host());
    for method in ["GET", "POST"] {
        for (hosts, status) in [(String::new(), 400), (host.repeat(2), 400), (format!("{host}Host: evil.example\r\n"), 400), (host.clone(), 413)] {
            // `ask` holds each refusal to the security headers.
            let what = format!("{method} / with {hosts:?}");
            let answer = demo.ask(&what, &format!("{method} / HTTP/1.1\r\n{hosts}Content-Length: 100000\r\nConnection: close\r\n\r\n"));
            assert_eq!(answer.status, status, "{what}");
        }
    }
    demo.stop();
}

/// A request that cannot be read is refused before it reaches any page, and that refusal, too,
/// has every security header.
#[test]
fn a_request_that_cannot_be_read_is_refused_with_every_security_header() {
    let home = Home::new();
    let demo = Demo::start(&home);
    let host = format!("Host: {}\r\n", demo.host());
    for (what, request, status) in [
        ("no request line", "\u{0}\u{1}\u{2}\r\n\r\n".to_owned(), 400),
        ("a bad method", format!("G@T / HTTP/1.1\r\n{host}\r\n"), 400),
        ("no path", format!("GET\r\n{host}\r\n"), 400),
        ("a bad path", format!("GET /\u{7f} HTTP/1.1\r\n{host}\r\n"), 400),
        ("no such version", format!("GET / HTTP/9.9\r\n{host}\r\n"), 400),
        ("a header without a name", format!("GET / HTTP/1.1\r\n{host}: x\r\n\r\n"), 400),
        ("a header without a colon", format!("GET / HTTP/1.1\r\n{host}nonsense\r\n\r\n"), 400),
        ("a length that is no number", format!("POST / HTTP/1.1\r\n{host}Content-Length: x\r\n\r\n"), 400),
        ("two lengths", format!("POST / HTTP/1.1\r\n{host}Content-Length: 1\r\nContent-Length: 2\r\n\r\n"), 400),
        ("too many headers", format!("GET / HTTP/1.1\r\n{host}{}\r\n", "x: y\r\n".repeat(200)), 431),
    ] {
        let answer = demo.ask(what, &request);
        answer.assert_refused(status, "");
        assert_eq!(answer.header("content-length"), Some("0"), "{what}");
    }
    // The second request of a connection: its own answer, after the first one's.
    let bytes = demo.raw("two requests", format!("GET / HTTP/1.1\r\n{host}\r\nGET / HTTP/9.9\r\n\r\n").as_bytes());
    let end = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    for (answer, status) in [(&bytes[..end], 401), (&bytes[end..], 400)] {
        let answer = Answer::parse("one of two requests", answer);
        assert_secure(&answer);
        answer.assert_refused(status, "");
    }
    demo.stop();
}

/// The machine's own network summaries and traffic never pass for sample data: a folder the
/// settings file names is left out, and the flag is refused.
#[test]
fn the_demo_shows_nothing_of_the_machines_own_network() {
    // What the folder's one summary holds, as the Network page shows it.
    const OWN: [&str; 3] = ["2023-11-13", "Front door camera beacon", "192.0.2.8"];
    let home = Home::new();
    let folder = home.path("summaries");
    std::fs::create_dir(&folder).unwrap();
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).unwrap();
    let summary = include_str!("../src/fixtures/2023-11-13.json").replace("Example detection", OWN[1]);
    private(&folder.join("2023-11-13.json"), &summary);
    let settings = format!("network_summary_dir = {folder:?}\n");

    // The console itself shows it: the folder is one it can read.
    let console = Demo::start_with(&home, &[], &settings);
    let page = console.get("/network");
    for own in OWN {
        assert!(page.text().contains(own), "the console's page has no {own}");
    }
    console.stop();

    // A page names its own address in its links, so each is compared with the same one.
    let reports = ["/network", "/network?day=2023-11-13"];
    let plain = Demo::start(&home);
    let expected = reports.map(|path| plain.get(path).text().to_owned());
    plain.stop();
    let demo = Demo::start_with(&home, &["--demo"], &settings);
    for (path, expected) in reports.iter().zip(&expected) {
        let answer = demo.get(path);
        answer.assert_demo_page();
        assert!(answer.text() == expected, "{path} is the page of a demo without the folder");
        assert!(answer.text().contains("The network report is not set up."), "{path}");
    }
    for path in PAGES.iter().chain(&API) {
        let answer = demo.get(path);
        for own in OWN {
            assert!(!answer.text().contains(own), "{path} shows {own}");
        }
    }
    demo.stop();

    // A snapshot the console takes. `--check`, so no run of this listens.
    home.settings(9, "");
    let snapshot = home.path("traffic.json");
    private(&snapshot, r#"{"schema":"spudguard.traffic_snapshot/v1","started_ns":0,"observed_ns":0,"records_seen":0,"omitted_records":0,"rows":[]}"#);
    for (flags, taken) in [(&["--traffic-snapshot"][..], true), (&["--demo", "--traffic-snapshot"], false), (&["--demo"], true)] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_spud-console"));
        command.arg("--check").arg("--config").arg(home.path("console.toml")).args(flags).env_clear().stdin(Stdio::null());
        if flags.contains(&"--traffic-snapshot") {
            command.arg(&snapshot);
        }
        let output = command.output().unwrap();
        assert_eq!(output.status.success(), taken, "{flags:?}: {}", String::from_utf8_lossy(&output.stderr));
    }
}

/// Nothing but reading: every other method is refused everywhere, whoever asks, and changes
/// nothing.
#[test]
fn a_write_is_refused_everywhere_and_changes_nothing() {
    let home = Home::new();
    let demo = Demo::start(&home);
    let before = demo.shown();
    // Pages, answers and files, the live console's forms, an opt-in page and no page at all.
    let others = [
        "/static/console.css", "/display?finish=dark&back=%2F", "/sign-in", "/sign-out", "/sign-out-everywhere", "/sign-out-device", "/answers", "/settings/change", "/posture", "/nope",
        // The forms of the live console's newer pages.
        "/settings/away", "/settings/maintenance", "/settings/quiet-hours", "/settings/notify-test", "/machines/sensor-sheet", "/backups/verify",
        "/playbooks/preview", "/playbooks/apply", "/models/oauth/start", "/models/oauth/poll", "/models/oauth/disconnect", "/models/line3/test", "/models/line3/apply",
        "/cases/evt-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc/routine-draft",
    ];
    for path in PAGES.iter().chain(&API).chain(&others) {
        for method in ["POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "CONNECT", "MKCOL", "get"] {
            demo.method(method, path).assert_refused(403, "csrf_required");
        }
    }
    // A form as a page of the console itself would send it, and the same without the token.
    for (path, form) in [("/answers", "answer=right&case=1"), ("/settings/change", "setting=x&old=1&value=2"), ("/sign-in", "ticket=x"), ("/", "state=closed")] {
        for auth in [format!("Authorization: Bearer {}\r\n", token()), String::new()] {
            let request = format!(
                "POST {path} HTTP/1.1\r\nHost: {h}\r\n{auth}Origin: http://{h}\r\nSec-Fetch-Site: same-origin\r\n\
                 Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
                form.len(),
                h = demo.host(),
            );
            demo.ask(&format!("POST {path} with a form"), &request).assert_refused(403, "csrf_required");
        }
    }
    // No method in a header or a query stands in for the real one.
    let request = format!(
        "GET /case-list?_method=DELETE HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nX-HTTP-Method-Override: DELETE\r\nConnection: close\r\n\r\n",
        demo.host(),
        token()
    );
    demo.ask("GET with an override", &request).assert_demo_page();
    // A body too large is not waited for.
    let request = format!("POST / HTTP/1.1\r\nHost: {}\r\nContent-Length: 1000000\r\nConnection: close\r\n\r\n", demo.host());
    assert_eq!(demo.ask("POST / with a large body", &request).status, 413);
    assert_eq!(demo.shown(), before);
    demo.stop();
}

/// It stops at once on SIGTERM, with a browser's connections still open, and starts again in the
/// same directory: nothing it left is in the way, because it leaves nothing.
#[test]
fn it_stops_cleanly_with_connections_open_and_starts_again() {
    let home = Home::new();
    for _ in 0..2 {
        let demo = Demo::start(&home);
        // One connection kept alive after its answer, and one that never asked anything.
        let mut kept = demo.connect();
        let request = format!("GET / HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\n\r\n", demo.host(), token());
        kept.write_all(request.as_bytes()).unwrap();
        let mut start = [0u8; 12];
        kept.read_exact(&mut start).unwrap();
        assert_eq!(&start, b"HTTP/1.1 200");
        let mut silent = demo.connect();
        demo.stop();
        // Closed at its end, and never an answer to a question that was not asked.
        let mut rest = Vec::new();
        match silent.read_to_end(&mut rest) {
            Ok(_) => assert!(rest.is_empty()),
            Err(e) => assert_eq!(e.kind(), ErrorKind::ConnectionReset),
        }
    }
}

/// A client that sent half a request, and needs no token for that, does not hold it up either.
#[test]
fn it_stops_at_once_with_requests_half_sent() {
    let home = Home::new();
    let demo = Demo::start(&home);
    let mut half: Vec<TcpStream> = Vec::new();
    for part in ["G", "GET / HTTP/1.1", "GET / HTTP/1.1\r\n", "GET / HTTP/1.1\r\nHost: x\r\n", "GET / HTTP/1.1\r\nHost: x\r\n\r"] {
        let mut stream = demo.connect();
        stream.write_all(part.as_bytes()).unwrap();
        half.push(stream);
    }
    // And one half sent after a whole one was answered.
    let mut kept = demo.connect();
    kept.write_all(format!("GET /nope HTTP/1.1\r\nHost: {}\r\n\r\n", demo.host()).as_bytes()).unwrap();
    let mut answer = Vec::new();
    while !answer.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8];
        kept.read_exact(&mut byte).unwrap();
        answer.push(byte[0]);
    }
    assert!(answer.starts_with(b"HTTP/1.1 401"));
    kept.write_all(b"GET / HTTP/1.1\r\n").unwrap();
    half.push(kept);
    // And some half sent in one write with a whole one, before its answer is read.
    let pipelined = ["G", "GET / HTTP/1.1\r\n", "GET / HTTP/1.1\r\nHost: x\r\n\r"].map(|part| {
        let mut stream = demo.connect();
        stream.write_all(format!("GET /nope HTTP/1.1\r\nHost: {}\r\n\r\n{part}", demo.host()).as_bytes()).unwrap();
        stream
    });
    // Read by then, not merely sent.
    std::thread::sleep(Duration::from_millis(300));
    demo.stop();
    for mut stream in half {
        let mut rest = Vec::new();
        match stream.read_to_end(&mut rest) {
            Ok(_) => assert!(rest.is_empty()),
            Err(e) => assert_eq!(e.kind(), ErrorKind::ConnectionReset),
        }
    }
    // The whole one's answer, and nothing for the half one.
    for mut stream in pipelined {
        let mut answer = Vec::new();
        if let Err(e) = stream.read_to_end(&mut answer) {
            assert_eq!(e.kind(), ErrorKind::ConnectionReset);
        }
        assert!(answer.starts_with(b"HTTP/1.1 401") && answer.ends_with(b"\r\n\r\n"));
        assert_eq!(answer.windows(9).filter(|w| w == b"HTTP/1.1 ").count(), 1);
    }
}

/// A test that fails leaves no console running.
#[test]
fn a_failing_test_leaves_no_console_behind() {
    let home = Home::new();
    let mut pid = None;
    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let demo = Demo::start(&home);
        pid = Some(Pid::from_raw(i32::try_from(demo.child.id()).unwrap()));
        // As a failed assertion does, without its message.
        std::panic::resume_unwind(Box::new("failed"));
    }));
    assert!(failed.is_err());
    assert_eq!(kill(pid.unwrap(), None), Err(nix::errno::Errno::ESRCH), "killed and reaped");
}

/// The Brief and Machines pages of the demo: made-up days and machines, and nothing to press.
#[test]
fn the_brief_and_the_machines_are_made_up_whole_and_read_only() {
    let home = Home::new();
    let demo = Demo::start(&home);
    let brief = demo.get("/brief");
    brief.assert_demo_page();
    let page = brief.text();
    let day = page.split("href=\"/brief?day=").nth(1).expect("an older day to go to")[..10].to_owned();
    let older = demo.get(&format!("/brief?day={day}"));
    older.assert_demo_page();
    assert!(older.text().contains(&format!("The day {day}, in UTC")));
    // What is kept of a day is folded, and a day that was not whole says so somewhere in the week.
    assert!(page.contains("<details"));
    let days: BTreeSet<String> = page.split("href=\"/brief?day=").skip(1).map(|rest| rest[..10].to_owned()).collect();
    assert!(days.iter().any(|d| demo.get(&format!("/brief?day={d}")).text().contains("mark-warn")), "{days:?}");
    demo.get("/brief?day=2001-02-03").assert_demo_page();
    for bad in ["day=", "day=yesterday", "day=2026-02-30", "day=..%2F..%2Fetc%2Fpasswd", "x=1", "day=2026-12-01&x=1"] {
        let answer = demo.get(&format!("/brief?{bad}"));
        assert_eq!((answer.status, answer.text()), (400, "invalid_query"), "{bad}");
    }
    let machines = demo.get("/machines");
    machines.assert_demo_page();
    let page = machines.text();
    for name in ["files.example", "desk.example", "printer.example"] {
        assert!(page.contains(name) && page.contains(&format!("href=\"/case-list?q={name}\"")), "{name}");
    }
    assert!(page.contains("Protected") && page.contains("of 3"));
    for page in [page, older.text(), brief.text()] {
        assert!(!page.contains("<form") && !page.contains("<button") && !page.contains("<script"));
    }
    demo.stop();
}
