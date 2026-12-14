//! End to end, synthetic data only: a real `spudd` shadow replay, then the console
//! on a loopback socket reading that output directory, then every page fetched.
//! The pages must show real values from the run, and hostile case text must stay
//! escaped. The console must also leave the output directory untouched.
#![forbid(unsafe_code)]
use spud_console::server::{self, CasePageMode};
use spud_console::shadow::ShadowDir;
use spud_proto::types::{EventId, Timestamp};
use spudd::shadow;
use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

static SITE: std::sync::LazyLock<spudd::site::SiteConfig> = std::sync::LazyLock::new(spudd::site::testing::site);
const TOKEN: &str = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
/// Replay time, and a console clock a little after it.
const NOW: i64 = 1_800_000_300;
const CLOCK: f64 = 1_800_000_900.0;

const HOSTILE_SCRIPT: &str = "<script>alert('boom')</script>";
const HOSTILE_IMG: &str = "\"><img src=x onerror=alert(1)> & done";

fn private_dir(path: &Path) {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

/// (rule id, level, description). All names are made up.
fn alerts() -> Vec<(&'static str, u32, String)> {
    vec![
        ("910001", 13, HOSTILE_SCRIPT.to_owned()),
        ("910002", 10, "Unexpected startup unit on host-a.example.test".to_owned()),
        ("910003", 7, "Repeated login failures from 192.0.2.77".to_owned()),
        ("910004", 10, HOSTILE_IMG.to_owned()),
        ("910005", 3, "Quiet housekeeping notice".to_owned()),
        ("910006", 10, "Odd outbound connection".to_owned()),
        ("910007", 13, "Second critical finding".to_owned()),
    ]
}

struct Run {
    _dir: tempfile::TempDir,
    output: PathBuf,
    census: PathBuf,
    cases: Vec<EventId>,
}

fn alert_lines() -> Vec<String> {
    alerts()
        .iter()
        .enumerate()
        .map(|(i, (id, level, text))| {
            serde_json::json!({"timestamp": 1_800_000_000 + i as i64, "agent": {"id": "999", "name": "host-a.example.test"},
                "rule": {"id": id, "level": level, "description": text, "groups": []},
                "decoder": {"name": "synthetic"}, "full_log": format!("synthetic body {i}"), "location": "synthetic"})
            .to_string()
        })
        .collect()
}

fn run_shadow() -> Run {
    let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let (output, census, titled) = build(dir.path());
    Run { _dir: dir, output, census, cases: titled.into_iter().map(|(id, _)| id).collect() }
}

/// Replay the synthetic alerts inside the private directory `dir`; write a census beside it.
/// Returns the output directory, the census file and each stored case with its title.
fn build(dir: &Path) -> (PathBuf, PathBuf, Vec<(EventId, String)>) {
    let input = dir.join("input");
    private_dir(&input);
    let lines = alert_lines();
    fs::write(input.join("alerts.json"), lines.join("\n") + "\n").unwrap();
    // One recorded network association for the first alert, so a case has context evidence.
    let first = spud_proto::strict::parse(lines[0].as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap();
    let digest = spud_proto::digest::digest_value(&first);
    let flow = serde_json::json!({"source_digest": digest.as_str(), "record": {"src_addr": "192.0.2.1",
        "dst_addr": "192.0.2.2", "dst_port": 443, "bytes": 100, "proto": "TCP", "src_mac": "00:00:00:00:00:00"}});
    fs::write(input.join("flows.jsonl"), format!("{flow}\n")).unwrap();
    let output = dir.join("output");
    let report = shadow::run(
        &input,
        &output,
        None,
        SITE.collector_id(),
        &SITE,
        Timestamp::from_secs(NOW).unwrap(),
    )
    .unwrap();
    assert_eq!(report.events.iter().filter(|e| e.case_created).count(), 7, "all synthetic alerts become cases");
    assert_eq!(report.reviewed, 7);

    // A synthetic rule census for detection coverage.
    let census = dir.join("census.json");
    let entries: Vec<_> = (0..12)
        .map(|i| serde_json::json!({"id": format!("r{i}"), "status": if i < 7 { "implemented" } else if i < 9 { "adapter_signature" } else if i < 10 { "blocked" } else { "not-yet" }}))
        .collect();
    let census_doc = serde_json::json!({"schema": "spudguard.detect.census.v1", "source_sha256": "b".repeat(64),
        "limitations": ["Synthetic census for this test."], "entries": entries,
        "totals": {"implemented": 7, "adapter_signature": 2, "blocked": 1, "not-yet": 2}});
    fs::write(&census, census_doc.to_string()).unwrap();
    fs::set_permissions(&census, fs::Permissions::from_mode(0o600)).unwrap();

    // Case IDs as stored (the replay adds fields to the body before hashing, so they are
    // not the IDs inside evidence.json). Read them back through the console's own list.
    let shadow = ShadowDir::open(&output, None).unwrap();
    let console = Console::start(&shadow);
    let list = console.get("/api/v1/cases?source=active&limit=100");
    let list: serde_json::Value = serde_json::from_str(&list.body).unwrap();
    let mut cases: Vec<(EventId, String)> = list["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (EventId::parse(c["event_id"].as_str().unwrap()).unwrap(), c["description"].as_str().unwrap().to_owned()))
        .collect();
    cases.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
    drop(console);
    assert_eq!(cases.len(), 7);
    (output, census, cases)
}

// ------------------------------------------------------------ tiny client

struct Reply {
    status: u16,
    headers: String,
    body: String,
}

fn request(addr: SocketAddr, method: &str, path: &str, host: &str, token: Option<&str>) -> Reply {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let auth = token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
    write!(stream, "{method} {path} HTTP/1.1\r\nHost: {host}\r\n{auth}Content-Length: 0\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap();
    let body = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") { dechunk(body) } else { body.to_owned() };
    Reply { status, headers: head.to_ascii_lowercase(), body }
}

fn dechunk(mut body: &str) -> String {
    let mut out = String::new();
    while let Some((size, rest)) = body.split_once("\r\n") {
        let n = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
        if n == 0 {
            break;
        }
        out.push_str(&rest[..n]);
        body = &rest[n + 2..];
    }
    out
}

struct Console {
    addr: SocketAddr,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Console {
    fn start(shadow: &ShadowDir) -> Console {
        // Bind first so the router's expected Host is the real port.
        let std_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let addr = std_listener.local_addr().unwrap();
        let router = server::router_with_views(
            shadow.api(Arc::new(|| CLOCK)),
            TOKEN.to_owned(),
            addr,
            CasePageMode::OfflineSnapshot,
            shadow.views(),
        )
        .unwrap();
        let (stop, rx) = tokio::sync::oneshot::channel::<()>();
        let thread = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
                server::serve_until(listener, router, async {
                    let _ = rx.await;
                })
                .await
                .unwrap();
            });
        });
        Console { addr, stop: Some(stop), thread: Some(thread) }
    }

    fn get(&self, path: &str) -> Reply {
        request(self.addr, "GET", path, &self.addr.to_string(), Some(TOKEN))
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

/// Names, sizes, modes and mtimes of everything under `root`.
fn listing(root: &Path) -> Vec<String> {
    fn walk(dir: &Path, out: &mut Vec<String>) {
        let mut entries: Vec<_> = fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).collect();
        entries.sort();
        for path in entries {
            let meta = fs::symlink_metadata(&path).unwrap();
            out.push(format!("{} {} {:o} {:?}", path.display(), meta.len(), meta.permissions().mode(), meta.modified().unwrap()));
            if meta.is_dir() {
                walk(&path, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, &mut out);
    out
}

/// The shell's fixed drawings, if the page has them, removed from the page after checking that
/// each is exactly what the console fixed: the background drawing (an `svg` of class `field`
/// whose paths and circles are the console's fixed contours, traces and pads, all of them) and
/// the brand mark (class `brand-mark`, the favicon's own shapes). Each at most once, holding
/// only `g`, `path` and `circle` elements and no other attribute (no style, handler or link).
fn without_the_shell_drawings(page: &str) -> String {
    use spud_console::assets::{FAVICON_SVG, FIELD_CONTOURS, FIELD_PADS, FIELD_TRACES};
    let mut rest = page.to_owned();
    for class in ["field", "brand-mark"] {
        let open = format!("<svg class=\"{class}\" ");
        assert!(rest.matches(&open).count() <= 1, "at most one {class} drawing");
        let Some(start) = rest.find(&open) else { continue };
        let end = start + rest[start..].find("</svg>").expect("a closed drawing") + "</svg>".len();
        let drawing = rest[start..end].to_owned();
        let mut paths = Vec::new();
        let mut circles = Vec::new();
        for tag in drawing.split('<').skip(1).filter_map(|t| t.split('>').next()) {
            let name = tag.trim_start_matches('/').split(' ').next().unwrap_or("");
            assert!(matches!(name, "svg" | "g" | "path" | "circle"), "only the drawing's own elements: <{tag}>");
            if tag.starts_with('/') {
                assert_eq!(tag, format!("/{name}"), "a closing tag is only its name");
                continue;
            }
            let attributes = attributes(tag);
            for (key, _) in &attributes {
                assert!(
                    matches!(key.as_str(), "class" | "viewBox" | "preserveAspectRatio" | "aria-hidden" | "focusable" | "d" | "cx" | "cy" | "r"),
                    "no other attribute (style, event handler, link): {key} in <{tag}>"
                );
            }
            let value = |k: &str| attributes.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());
            if name == "path" {
                paths.push(value("d").expect("a path's shape"));
            }
            if name == "circle" {
                circles.push((value("cx").unwrap(), value("cy").unwrap(), value("r").unwrap()));
            }
        }
        if class == "field" {
            let fixed: Vec<String> = FIELD_CONTOURS.iter().chain(&FIELD_TRACES).map(|d| (*d).to_owned()).collect();
            assert!(paths.iter().all(|d| fixed.contains(d)), "only fixed shapes: {paths:?}");
            assert!(fixed.iter().all(|d| paths.contains(d)), "the whole fixed drawing");
            let pads: Vec<(String, String, String)> =
                FIELD_PADS.iter().map(|(x, y)| (x.to_string(), y.to_string(), "6".to_owned())).collect();
            assert_eq!(circles, pads, "the fixed pads");
        } else {
            // The favicon's shield and dot, exactly.
            assert!(!paths.is_empty() && paths.iter().all(|d| FAVICON_SVG.contains(&format!("d=\"{d}\""))), "{paths:?}");
            for (cx, cy, r) in &circles {
                assert!(FAVICON_SVG.contains(&format!("<circle cx=\"{cx}\" cy=\"{cy}\" r=\"{r}\"")), "{cx} {cy} {r}");
            }
        }
        rest = format!("{}{}", &rest[..start], &rest[end..]);
    }
    // Since the redesign (UI slice 1, Wave 25C) the shell also draws its navigation's icons, the
    // charts' one shared gradient, the Overview's hero map and its figures' charts: drawings made
    // from fixed shapes and counts, held to the same rules (only drawing elements, and none of a
    // link, a style or a handler among their attributes) and then set aside. A drawing inside
    // another is checked with it.
    const CLASSES: [&str; 23] = [
        "ic", "defs", "hero-field", "viz", "week", "sq", "bullet", "keyfig", "plot", "seg", "tip", "gl", "free",
        "dial", "leds", "vspark", "wave", "hbars", "flow-shield", "flow-wires", "shield", "pipe", "provider-glyph",
    ];
    const ELEMENTS: [&str; 12] = ["svg", "g", "path", "circle", "rect", "line", "text", "tspan", "title", "defs", "linearGradient", "stop"];
    const KEYS: [&str; 27] = [
        "class", "viewBox", "preserveAspectRatio", "aria-hidden", "aria-label", "role", "focusable", "width", "height", "x", "y", "x1", "x2", "y1",
        "y2", "rx", "d", "cx", "cy", "r", "opacity", "fill-rule", "fill", "transform", "offset", "id", "text-anchor",
    ];
    loop {
        let found = CLASSES.iter().filter_map(|c| rest.find(&format!("<svg class=\"{c}")).map(|at| (at, *c))).min();
        let Some((start, class)) = found else { break };
        // The drawing's end: its own closing tag, past any drawing inside it.
        let (mut depth, mut at, mut end) = (0usize, start, None);
        while let Some(next) = rest[at..].find("<svg").map(|i| at + i).into_iter().chain(rest[at..].find("</svg>").map(|i| at + i)).min() {
            if rest[next..].starts_with("</svg>") {
                depth -= 1;
                at = next + "</svg>".len();
                if depth == 0 {
                    end = Some(at);
                    break;
                }
            } else {
                depth += 1;
                at = next + "<svg".len();
            }
        }
        let end = end.unwrap_or_else(|| panic!("a closed {class} drawing"));
        for tag in rest[start..end].split('<').skip(1).filter_map(|t| t.split('>').next()) {
            let name = tag.trim_start_matches('/').split(' ').next().unwrap_or("");
            assert!(ELEMENTS.contains(&name), "only drawing elements: <{tag}>");
            if tag.starts_with('/') {
                assert_eq!(tag, format!("/{name}"), "a closing tag is only its name");
                continue;
            }
            for (key, _) in &attributes(tag) {
                assert!(KEYS.contains(&key.as_str()), "no other attribute (style, event handler, link): {key} in <{tag}>");
            }
        }
        rest = format!("{}{}", &rest[..start], &rest[end..]);
    }
    rest
}

/// The `key="value"` attributes of a tag's inside (after its name), in order. Every attribute
/// must be of that form: anything else fails the test.
fn attributes(tag: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = tag.split_once(' ').map_or("", |(_, r)| r).trim_start();
    while !rest.is_empty() && rest != "/" {
        let word_end = rest.find([' ', '=']).unwrap_or(rest.len());
        let key = &rest[..word_end];
        assert!(!key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'), "an attribute name: {rest}");
        let after = &rest[word_end..];
        match after.strip_prefix("=\"") {
            Some(quoted) => {
                let (value, after) = quoted.split_once('"').unwrap_or_else(|| panic!("a closed value: {quoted}"));
                out.push((key.to_owned(), value.to_owned()));
                rest = after.trim_start();
            }
            // A bare attribute (`selected`).
            None => {
                assert!(!after.starts_with('='), "a quoted value: {rest}");
                out.push((key.to_owned(), String::new()));
                rest = after.trim_start();
            }
        }
    }
    out
}

/// The case list's one search form, removed from the page after checking that it is exactly a
/// plain GET form to the case list: the search field, the fixed filter selects, a hidden input
/// filter and submit buttons, and no handler, style, other target or other method. Pages other
/// than the case list hold none.
fn without_the_search_form(page: &str) -> String {
    assert_eq!(page.matches("<form").count(), 1, "the case list holds one form");
    let start = page.find("<form").unwrap();
    let end = start + page[start..].find("</form>").expect("a closed form") + "</form>".len();
    let form = &page[start..end];
    for tag in form.split('<').skip(1).filter_map(|t| t.split('>').next()) {
        if tag.starts_with('/') {
            continue;
        }
        let name = tag.split(' ').next().unwrap_or("");
        assert!(
            matches!(name, "form" | "label" | "div" | "p" | "span" | "input" | "button" | "details" | "summary" | "select" | "option"),
            "only the search form's own elements: <{tag}>"
        );
        let attributes = attributes(tag);
        let value = |k: &str| attributes.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_str());
        for (key, _) in &attributes {
            assert!(!key.starts_with("on") && key != "style" && !key.starts_with("form") && key != "href", "{key} in <{tag}>");
        }
        match name {
            "form" => {
                assert_eq!((value("method"), value("action")), (Some("get"), Some("/case-list")), "a GET form to the case list");
            }
            "input" => {
                assert!(matches!(value("type"), Some("search" | "hidden")), "<{tag}>");
                assert!(matches!(value("name"), Some("q" | "input")), "<{tag}>");
            }
            "button" => assert_eq!(value("type"), Some("submit"), "<{tag}>"),
            "select" => {
                assert!(matches!(value("name"), Some("state" | "severity" | "from" | "store" | "time" | "sort")), "<{tag}>");
            }
            _ => {}
        }
    }
    format!("{}{}", &page[..start], &page[end..])
}

fn assert_no_active_content(page: &str) {
    // The shell may carry its fixed drawings; nothing else may be a drawing or active. A form
    // stands only on the case list (`without_the_search_form`).
    let page = &without_the_shell_drawings(page);
    // Hostile text may appear as escaped TEXT (`&lt;img ... onerror=...&gt;`) but never as a tag.
    for forbidden in ["<script", "<form", "<button", "<input", "<textarea", "<img", "<iframe", "<svg", "<style", "<object", "<embed", " on", " style=", "javascript:"] {
        if forbidden == " on" {
            // Event-handler attributes can only exist inside a tag: no attribute named on...
            let tags: String = page.split('<').skip(1).filter_map(|t| t.split('>').next()).collect::<Vec<_>>().join("|");
            let handler = tags.split([' ', '|']).any(|a| a.starts_with("on") && a.contains('='));
            assert!(!handler, "event handler in a tag");
            continue;
        }
        if forbidden == " style=" {
            let tags: String = page.split('<').skip(1).filter_map(|t| t.split('>').next()).collect::<Vec<_>>().join("|");
            assert!(!tags.contains(" style="), "no inline style");
            continue;
        }
        let at = page.find(forbidden);
        assert!(at.is_none(), "page must not contain {forbidden}: {}", at.map_or("", |i| &page[i..page.len().min(i + 160)]));
    }
}

fn visible_text(page: &str) -> String {
    // Enough for substring checks: drop tags, keep text.
    let mut out = String::new();
    let mut in_tag = false;
    for c in page.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    out
}

// ------------------------------------------------------------------ tests

#[test]
fn shadow_output_is_shown_page_by_page_and_hostile_text_stays_escaped() {
    let run = run_shadow();
    let before = listing(&run.output);
    let shadow = ShadowDir::open(&run.output, Some(run.census.clone())).unwrap();
    assert_eq!(shadow.case_count(), 7);
    let console = Console::start(&shadow);

    // ---- home: the three answers, the case list, honest unknowns
    let home = console.get("/");
    assert_eq!(home.status, 200, "{}", home.body);
    assert!(home.headers.contains("content-security-policy: default-src 'none'"));
    assert_no_active_content(&home.body);
    let text = visible_text(&home.body);
    assert!(text.contains("Shadow replay snapshot"), "banner");
    assert!(text.contains("Waiting for you"));
    // Three of seven cases are listed, with their real (escaped) titles, and the rest are counted.
    assert!(text.contains("4 more not listed."), "{text}");
    assert_eq!(home.body.matches("href=\"/cases/evt-").count(), 3);
    // The hostile title sits past the home limit; the paged list must show it escaped.
    let paged = console.get("/case-list");
    assert_eq!(paged.status, 200, "{}", paged.body);
    // The case list holds its one plain GET search form, and nothing else active.
    assert_no_active_content(&without_the_search_form(&paged.body));
    // The list shows only what the manager made: no title from the source, not even escaped.
    // The hostile title is shown on its own case page, escaped (below).
    assert!(!paged.body.contains("boom") && !paged.body.contains("onerror"), "{}", paged.body);
    assert!(text.contains("7 case(s) waiting for your review"), "{text}");
    // Nothing the replay did not record is called healthy.
    assert!(text.contains("Sensors unknown"), "{text}");
    assert!(text.contains("This source does not record that, so it is unknown."));
    assert!(text.contains("No health reports"));
    assert!(text.contains("Something is not healthy"), "AI setups with no saved test are not healthy");
    assert!(text.contains("2 setup(s) with no saved test result (roles not recorded)"), "{text}");
    assert!(!text.contains("Every check we can make is passing"));
    assert!(!text.contains("Nothing wrong found"));
    assert!(text.contains("Phone delivery is not confirmed"));
    // Notification candidates are counted from the run, and nothing claims delivery.
    assert!(text.contains("Offline notification status"));
    let notices: serde_json::Value = serde_json::from_slice(&fs::read(run.output.join("notifications.json")).unwrap()).unwrap();
    let candidates = notices["records"].as_array().unwrap().len();
    assert!(candidates > 0);
    assert!(text.contains(&format!("Total notification records{candidates}")), "{text}");
    assert!(text.contains(&format!("Queued in this snapshot{candidates}")), "{text}");

    // ---- case list (JSON API): real rows, filters, order, pagination
    let list = console.get("/api/v1/cases?source=active&state=needs_review&order=oldest&limit=100");
    assert_eq!(list.status, 200, "{}", list.body);
    assert!(list.headers.contains("content-type: application/json"));
    let list: serde_json::Value = serde_json::from_str(&list.body).unwrap();
    assert_eq!(list["total"], 7);
    assert_eq!(list["cases"].as_array().unwrap().len(), 7);
    let titles: Vec<&str> = list["cases"].as_array().unwrap().iter().map(|c| c["description"].as_str().unwrap()).collect();
    assert!(titles.contains(&"Unexpected startup unit on host-a.example.test"));
    assert!(titles.contains(&HOSTILE_SCRIPT), "JSON carries the text as data, not markup");
    let critical = console.get("/api/v1/cases?source=active&severity=critical");
    let critical: serde_json::Value = serde_json::from_str(&critical.body).unwrap();
    assert_eq!(critical["total"], 2);
    let page2 = console.get("/api/v1/cases?source=active&limit=5&order=newest");
    let page2: serde_json::Value = serde_json::from_str(&page2.body).unwrap();
    assert_eq!(page2["count"], 5);
    assert_eq!(page2["has_more"], true);
    let facets = console.get("/api/v1/case-facets?source=active");
    assert_eq!(facets.status, 200, "{}", facets.body);
    let facets: serde_json::Value = serde_json::from_str(&facets.body).unwrap();
    // Counts come from the stored severities: levels 13 are critical, 10 high, 7 medium, 3 low.
    assert_eq!(facets["state_severity"]["needs_review"]["critical"], 2);
    assert_eq!(facets["state_severity"]["needs_review"]["high"], 3);
    assert_eq!(facets["state_severity"]["needs_review"]["medium"], 1);
    assert_eq!(facets["state_severity"]["needs_review"]["low"], 1);
    assert_eq!(facets["total"], 7);

    // ---- AI models: from model-profiles.json, names unknown
    let profiles: Vec<String> = serde_json::from_slice(&fs::read(run.output.join("model-profiles.json")).unwrap()).unwrap();
    assert_eq!(profiles.len(), 2);
    let ai = console.get("/ai");
    assert_eq!(ai.status, 200);
    assert_no_active_content(&ai.body);
    let ai_text = visible_text(&ai.body);
    assert!(ai_text.contains("2 AI setups listed"), "{ai_text}");
    // The replay recorded digests only: no names, no roles, nothing "in charge".
    assert!(ai_text.contains("Role not recorded") && ai_text.contains("Roles were not recorded."), "{ai_text}");
    assert!(!ai_text.contains("In charge now") && !ai_text.contains("Main setup"), "{ai_text}");
    for digest in &profiles {
        assert!(ai_text.contains(&format!("unnamed setup {}", &digest[..12])), "{ai_text}");
    }
    // The unknown test state is said in words, once for each setup, not by a mark alone.
    assert!(ai_text.contains("Unknown"), "{ai_text}");
    assert_eq!(ai_text.matches("How well this setup was tested is not known.").count(), profiles.len(), "{ai_text}");
    assert!(!ai_text.contains("Tested and approved"));

    // ---- sensors stay unavailable; coverage shows the census counts and this run
    let sensors = console.get("/sensors");
    assert_eq!(sensors.status, 200);
    assert_no_active_content(&sensors.body);
    let sensor_text = visible_text(&sensors.body);
    assert!(sensor_text.contains("This source does not record that, so it is unknown."), "{sensor_text}");
    assert!(!sensor_text.contains("sensors are reporting"));
    assert!(sensor_text.contains("Synthetic census for this test."), "{sensor_text}");
    assert!(sensor_text.contains("This replay: 0 of 7 source alerts matched a rule"), "{sensor_text}");
    assert!(sensor_text.contains("No recorded Python run was compared."));
    for count in ["7", "2", "1"] {
        assert!(sensor_text.contains(count));
    }

    // ---- every case decision page
    let mut with_candidate = 0;
    let mut hostile_escaped = 0;
    for event in &run.cases {
        let page = console.get(&format!("/cases/{}", event.as_str()));
        assert_eq!(page.status, 200, "{}", page.body);
        assert_no_active_content(&page.body);
        hostile_escaped += usize::from(page.body.contains("&lt;script&gt;alert('boom')&lt;/script&gt;"));
        let t = visible_text(&page.body);
        for expected in [
            "Decision at a glance", "Source alert:", "AI review", "stand-in test model", "Not enough to say",
            "Timeline", "Evidence", "Containment is unknown.", "Offline case summary", "Recorded case times",
            "Offline test record", "cannot approve, apply or release",
        ] {
            assert!(t.contains(expected), "{} missing {expected}", event.as_str());
        }
        assert!(t.contains("Review status: investigated"));
        if t.contains("test phone-alert candidate was written to a local file") {
            assert!(t.contains("Nothing was sent to a phone."));
            with_candidate += 1;
        }
        assert!(t.contains(event.as_str()));
        // No proposal store in this run: the fix is unknown, not "none".
        assert!(t.contains("Unknown. This source does not record that, so it is unknown."), "{t}");
        assert!(!t.contains("Fix suggested"));
    }

    // Only cases that got a notification record say so; the rest do not invent one.
    assert_eq!(with_candidate, candidates);
    assert_eq!(hostile_escaped, 1, "the hostile title, escaped, on its own case page");

    // ---- hostile text on the detail pages
    let hostile = run
        .cases
        .iter()
        .map(|e| console.get(&format!("/cases/{}", e.as_str())))
        .find(|p| p.body.contains("&lt;script&gt;"))
        .expect("the script-bearing case page exists");
    assert!(hostile.body.contains("&lt;script&gt;alert('boom')&lt;/script&gt;"));
    let img = run.cases.iter().map(|e| console.get(&format!("/cases/{}", e.as_str()))).find(|p| p.body.contains("onerror"));
    let img = img.expect("the image-bearing case page exists");
    assert!(img.body.contains("&quot;&gt;&lt;img src=x onerror=alert(1)&gt; &amp; done"), "{}", img.body);

    // ---- context evidence from flows.jsonl reaches the evidence list of its case
    let with_context = run
        .cases
        .iter()
        .map(|e| console.get(&format!("/cases/{}", e.as_str())))
        .find(|p| p.body.contains("192.0.2.1 to 192.0.2.2:443 TCP"))
        .expect("flow context evidence is shown");
    assert!(visible_text(&with_context.body).contains("recorded network context"));

    // ---- a stored proposal appears without restarting, and only on its own case
    let target = &run.cases[0];
    let proposals = run.output.join("proposals");
    private_dir(&proposals);
    let none_yet = console.get(&format!("/cases/{}", target.as_str()));
    assert!(visible_text(&none_yet.body).contains("No fix has been suggested for this case."));
    spud_console::synthetic::save_proposal_for(&proposals, target).unwrap();
    let with_fix = console.get(&format!("/cases/{}", target.as_str()));
    assert_eq!(with_fix.status, 200, "{}", with_fix.body);
    let fix_text = visible_text(&with_fix.body);
    assert!(fix_text.contains("Fix suggested"), "{fix_text}");
    assert!(fix_text.contains("1 action(s): remove file"), "{fix_text}");
    assert_no_active_content(&with_fix.body);
    let other = console.get(&format!("/cases/{}", run.cases[1].as_str()));
    assert!(visible_text(&other.body).contains("No fix has been suggested for this case."));
    // The home page lists the suggested fix, linked to its case, and it is still only a suggestion.
    let home2 = console.get("/");
    assert!(visible_text(&home2.body).contains("Suggested fix: remove file"));
    assert!(home2.body.contains(&format!("href=\"/cases/{}\"", target.as_str())));
    assert!(!visible_text(&with_fix.body).contains("Approve"));

    // ---- protections are unchanged
    let host = console.addr.to_string();
    assert_eq!(request(console.addr, "GET", "/", &host, None).status, 401);
    assert_eq!(request(console.addr, "GET", "/", "evil.example.test", Some(TOKEN)).status, 400);
    assert_eq!(request(console.addr, "POST", "/", &host, Some(TOKEN)).status, 403);
    assert_eq!(request(console.addr, "PUT", "/api/v1/cases", &host, Some(TOKEN)).status, 403);
    assert_eq!(request(console.addr, "GET", "/cases/evt-nothex", &host, Some(TOKEN)).status, 400);
    let unknown = format!("/cases/evt-{}", "0".repeat(64));
    assert_eq!(console.get(&unknown).status, 404);
    assert!(console.get("/").headers.contains("cache-control: no-store"));
    assert!(console.get("/").headers.contains("x-frame-options: deny"));

    // ---- the console wrote nothing to the run (the proposals directory is the test's own)
    drop(console);
    let mut after = listing(&run.output);
    after.retain(|l| !l.contains("/proposals"));
    assert_eq!(before, after, "serving must not change the output directory");
}

#[test]
fn bad_directories_are_refused_before_any_page_exists() {
    let run = run_shadow();
    // Relative, missing and wide-open directories.
    assert!(ShadowDir::open(Path::new("relative/path"), None).is_err());
    assert!(ShadowDir::open(&run.output.join("missing"), None).is_err());
    fs::set_permissions(&run.output, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(ShadowDir::open(&run.output, None).unwrap_err().code(), "shadow_dir_unsafe");
    fs::set_permissions(&run.output, fs::Permissions::from_mode(0o700)).unwrap();
    // A symlinked path is not the canonical one.
    let link = run.output.parent().unwrap().join("link");
    std::os::unix::fs::symlink(&run.output, &link).unwrap();
    assert_eq!(ShadowDir::open(&link, None).unwrap_err().code(), "shadow_dir_unsafe");
    // A report from something else is not a shadow report.
    let report = run.output.join("report.json");
    fs::remove_file(&report).unwrap();
    fs::write(&report, b"{\"schema\":\"other\"}").unwrap();
    fs::set_permissions(&report, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(ShadowDir::open(&run.output, None).unwrap_err().code(), "shadow_format");
}

/// Not part of a normal run. Builds a synthetic shadow run (with a census and one stored
/// proposal) in a NEW directory for the manual screenshot check:
/// `SPUD_CONSOLE_CHECK_OUT=<new dir under rust/target> cargo test -p spudd --test console_shadow -- --ignored`
/// (through the wrapper: run by name, with the variable set). Synthetic data only.
#[test]
#[ignore = "writes a synthetic run for the manual screenshot check; needs SPUD_CONSOLE_CHECK_OUT"]
fn write_console_check_fixture() {
    let dir = PathBuf::from(std::env::var("SPUD_CONSOLE_CHECK_OUT").expect("SPUD_CONSOLE_CHECK_OUT"));
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    // The console only opens canonical paths (no symlinked component).
    let dir = fs::canonicalize(&dir).unwrap();
    let (output, _census, cases) = build(&dir);
    let target = cases.iter().find(|(_, title)| title.starts_with("Unexpected startup unit")).unwrap();
    let proposals = output.join("proposals");
    private_dir(&proposals);
    spud_console::synthetic::save_proposal_for(&proposals, &target.0).unwrap();
}

#[test]
fn a_stored_case_that_no_longer_matches_its_digest_is_refused() {
    let run = run_shadow();
    {
        let path = spud_store::DbPath::new(run.output.join("offline-manager-shadow/offline-queue.sqlite")).unwrap();
        let db = spud_store::open_rw(&path, &spud_store::OpenOptions::rust_owned()).unwrap();
        // Change a stored body the way a faulty or hostile writer might. Digest and ID no longer match it.
        let changed = db.execute("UPDATE events SET body = replace(body, '\"transport\":\"unknown\"', '\"transport\":\"tcp\"')", []).unwrap();
        assert_eq!(changed, 7);
    }
    assert_eq!(ShadowDir::open(&run.output, None).unwrap_err().code(), "shadow_integrity");
}

#[test]
fn a_result_that_claims_execution_is_refused() {
    let run = run_shadow();
    {
        let path = spud_store::DbPath::new(run.output.join("offline-manager-shadow/offline-queue.sqlite")).unwrap();
        let db = spud_store::open_rw(&path, &spud_store::OpenOptions::rust_owned()).unwrap();
        db.execute("UPDATE events SET result = replace(result, '\"execution\":\"none\"', '\"execution\":\"applied\"')", []).unwrap();
    }
    assert_eq!(ShadowDir::open(&run.output, None).unwrap_err().code(), "shadow_integrity");
}
