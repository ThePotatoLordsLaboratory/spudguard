//! HTTP-level tests of the AI and models page, the Playbooks page and the six small things: the
//! real router, in-memory requests, made-up bridges that record what they were asked, and the
//! stores and files of a console in a private temporary folder.
use super::super::*;
use crate::admin::{AdminDesk, AdminSettings};
use crate::bridges::{
    AgentLinkProbe, AgentLinkResult, AgentLinkUiBridge, BackupFacts, BackupVerifyResult, BackupVerifyUiBridge, BridgeError, CaseExport, CaseExportUiBridge, NotifyTestResult,
    NotifyTestUiBridge, OAuthFlow, OAuthPending, OAuthPoll, OAuthProvider, OAuthUiBridge, SensorGateway, UiBridges,
};
use crate::changes::{AWAY_MODE, ChainedChange, LINE3_AGENT, MAINTENANCE, PLAYBOOK_PACK, QUIET_HOURS, ROUTINE_DRAFT};
use crate::fixtures::{DemoLive, DemoState};
use crate::live::{LiveCase, LiveCasePage, LiveCaseQuery, LiveNotificationQuery, LiveNotifications, LiveReading, LiveSource, LiveSourceReport};
use crate::owner_requests::{AgentAuth, Connector, ExternalAgent, Line3Target, OwnerRequest, QuietHours};
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use tower::ServiceExt;

const HOST: &str = "127.0.0.1:8080";
const ORIGIN: &str = "http://127.0.0.1:8080";
const NOW: u64 = 1_700_000_200;
const KEY: &str = "correct horse battery";
const RID: &str = "00000000-0000-4000-8000-0000000000";
const FORM: &str = "application/x-www-form-urlencoded";
const SECRET: &str = "whsec-example-0123456789abcdef";
const PIN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const TIGHTER: &str = "schema = \"spudguard.custom-playbooks.v1\"\npack_name = \"Home lab\"\npack_version = 1\n\n[[overrides]]\nscenario_code = \"external_brute_force_no_success\"\nseverity_floor = \"critical\"\noperator_note = \"private words\"\n";
const LOOSER: &str = "schema = \"spudguard.custom-playbooks.v1\"\npack_name = \"Looser\"\npack_version = 1\n\n[[overrides]]\nscenario_code = \"external_brute_force_no_success\"\nseverity_floor = \"low\"\n";
/// The seven sections of the top row.
const SEVEN: [&str; 7] = ["/", "/machines", "/network", "/models", "/playbooks", "/brief", "/settings"];

fn token() -> String {
    "t".repeat(43)
}

fn rid(n: u32) -> String {
    format!("{RID}{n:02}")
}

/// The demo's reader, with what it says is in force of the console's requests: nothing said (an
/// older manager) until a test sets it; and how many reads of the manager's stores (cases, a
/// case, notifications, the source, the figures) were made, its health record left out.
struct DeskLive(DemoLive, Mutex<Option<Vec<(String, String)>>>, AtomicU64);

impl LiveSource for DeskLive {
    fn health(&self) -> LiveReading<serde_json::Value> {
        self.0.health()
    }
    /// The site's names for the demo's three black boxes, one of them needing escaping.
    fn blackbox_labels(&self) -> std::collections::BTreeMap<String, String> {
        [("ab", "nas-1.example"), ("cd", "web01"), ("ef", "<b>host</b>")].into_iter().map(|(d, n)| (d.repeat(32), n.to_owned())).collect()
    }
    fn cases(&self, q: &LiveCaseQuery) -> LiveReading<LiveCasePage> {
        self.2.fetch_add(1, Ordering::SeqCst);
        self.0.cases(q)
    }
    fn case(&self, id: &str) -> LiveReading<Option<LiveCase>> {
        self.2.fetch_add(1, Ordering::SeqCst);
        self.0.case(id)
    }
    fn notifications(&self, q: &LiveNotificationQuery) -> LiveReading<LiveNotifications> {
        self.2.fetch_add(1, Ordering::SeqCst);
        self.0.notifications(q)
    }
    fn source(&self) -> LiveReading<LiveSourceReport> {
        self.2.fetch_add(1, Ordering::SeqCst);
        self.0.source()
    }
    fn settings(&self) -> LiveReading<crate::settings::Settings> {
        LiveReading::Available(crate::settings_fixtures::demo())
    }
    fn model_control(&self) -> LiveReading<crate::model_control::ModelControl> {
        LiveReading::Available(crate::settings_fixtures::demo_model_control())
    }
    fn dash(&self) -> LiveReading<crate::live::DashFigures> {
        self.2.fetch_add(1, Ordering::SeqCst);
        self.0.dash()
    }
    fn desk_in_force(&self) -> LiveReading<Vec<(String, String)>> {
        match self.1.lock().unwrap().clone() {
            Some(list) => LiveReading::Available(list),
            None => LiveReading::Unavailable(crate::live::DESK_IN_FORCE_NOT_SUPPLIED),
        }
    }
}

/// A test of an agent as the bridge was asked: its connector, its address, how it proves itself and
/// the secret it was handed.
type Probe = (String, String, String, Option<String>);

/// What the bridges were asked, in order.
#[derive(Default)]
struct Asked {
    oauth: Mutex<Vec<String>>,
    /// A sign-in that was started at a provider and is not finished.
    pending: Mutex<Option<String>>,
    /// Each test of an agent: its connector, address, how it proves itself and the secret it got.
    probes: Mutex<Vec<Probe>>,
    /// The next test of an agent ends when the other end of this does.
    gate: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    notified: AtomicU64,
    verified: AtomicU64,
    exported: Mutex<Vec<String>>,
}

struct Fake(Arc<Asked>);

impl OAuthUiBridge for Fake {
    fn providers(&self) -> Vec<OAuthProvider> {
        let pending = self.0.pending.lock().unwrap().clone();
        let waiting = |id: &str| {
            (pending.as_deref() == Some(id)).then(|| OAuthPending { verification_uri: "https://provider.example/device".into(), user_code: Some("WDJB-MJHT".into()), expires_in_secs: 900 })
        };
        vec![
            OAuthProvider { id: "openrouter".into(), name: "OpenRouter".into(), flow: OAuthFlow::Pkce, connected: true, account: Some("<b>owner</b>".into()), pending: waiting("openrouter") },
            OAuthProvider { id: "github".into(), name: "GitHub Models".into(), flow: OAuthFlow::Device, connected: false, account: None, pending: waiting("github") },
        ]
    }
    fn start(&self, provider: &str) -> Result<OAuthPending, BridgeError> {
        self.0.oauth.lock().unwrap().push(format!("start:{provider}"));
        *self.0.pending.lock().unwrap() = Some(provider.to_owned());
        Ok(OAuthPending { verification_uri: "https://provider.example/device".into(), user_code: Some("WDJB-MJHT".into()), expires_in_secs: 900 })
    }
    fn poll(&self, provider: &str) -> Result<OAuthPoll, BridgeError> {
        self.0.oauth.lock().unwrap().push(format!("poll:{provider}"));
        Ok(OAuthPoll::Pending)
    }
    fn disconnect(&self, provider: &str) -> Result<(), BridgeError> {
        self.0.oauth.lock().unwrap().push(format!("disconnect:{provider}"));
        if provider == "github" { Err(BridgeError("Not A Code")) } else { Ok(()) }
    }
}

impl AgentLinkUiBridge for Fake {
    fn current(&self) -> Option<Line3Target> {
        None
    }
    fn test(&self, probe: &AgentLinkProbe) -> AgentLinkResult {
        self.0.probes.lock().unwrap().push((probe.connector.code().to_owned(), probe.url.clone(), probe.auth.code().to_owned(), probe.secret.as_ref().map(|s| s.to_string())));
        let wait = self.0.gate.lock().unwrap().take();
        if let Some(wait) = wait {
            let _ = wait.recv_timeout(std::time::Duration::from_secs(20));
        }
        // An answer that tries to say more than a bridge may: a status that is none, words for a code.
        AgentLinkResult { reachable: true, status: Some(204), latency_ms: 37, error_code: Some(format!("Bearer {SECRET}")) }
    }
}

impl NotifyTestUiBridge for Fake {
    fn send_test(&self) -> NotifyTestResult {
        self.0.notified.fetch_add(1, Ordering::SeqCst);
        NotifyTestResult { accepted: true, provider: Some("ntfy".into()), error_code: None }
    }
}

impl CaseExportUiBridge for Fake {
    fn export(&self, case_id: &str) -> Result<Option<CaseExport>, BridgeError> {
        self.0.exported.lock().unwrap().push(case_id.to_owned());
        if case_id != DemoLive::case_id() {
            return Ok(None);
        }
        Ok(Some(CaseExport { document: serde_json::json!({ "schema": "spudguard.case-export.v1", "case": { "id": case_id, "title": "<script>alert(1)</script>" }, "evidence": [1, 2] }) }))
    }
}

impl BackupVerifyUiBridge for Fake {
    fn facts(&self) -> Option<BackupFacts> {
        Some(BackupFacts { newest_backup_age_secs: Some(3_600), last_verify: Some((86_400, true)), restore_tested_age_secs: None, independent_copy: None })
    }
    fn verify(&self) -> BackupVerifyResult {
        self.0.verified.fetch_add(1, Ordering::SeqCst);
        BackupVerifyResult { ok: true, checked: 3, failed: 0, error_code: None }
    }
}

struct Lab {
    dir: tempfile::TempDir,
    app: Router,
    /// The same console on the same stores, with no bridge and no folder for a pack.
    bare: Router,
    /// The same console on the same stores, without admin settings.
    plain: Router,
    time: Arc<AtomicU64>,
    store: PathBuf,
    changes: PathBuf,
    keys: PathBuf,
    packs: PathBuf,
    asked: Arc<Asked>,
    /// The places for pages of `app`.
    reads: Arc<Semaphore>,
    /// The reader of every page, which says what is in force once a test sets it.
    live: Arc<DeskLive>,
}

struct Reply {
    status: u16,
    headers: axum::http::HeaderMap,
    body: String,
}

impl Reply {
    fn header(&self, name: &str) -> &str {
        self.headers.get(name).map_or("", |v| v.to_str().unwrap())
    }
}

impl Lab {
    fn new() -> Self {
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let at = |name: &str| dir.path().join(name);
        let time = Arc::new(AtomicU64::new(NOW));
        let live = Arc::new(DeskLive(DemoLive::new(NOW as f64, DemoState::Waiting), Mutex::new(None), AtomicU64::new(0)));
        let (store, changes, keys, packs) = (at("operator.sqlite"), at("console-changes.sqlite"), at("model-keys"), at("packs"));
        let settings = AdminSettings { key_file: Some(at("admin/admin.key")), totp_file: None, ssh_keys_file: None, model_keys_dir: Some(keys.clone()) };
        let tester: crate::admin::ModelTester = Arc::new(|_| crate::admin::ModelTestResult { ok: true, latency_ms: 1, served_model: None, error_code: None });
        crate::admin::keep_test_key(settings.key_file.as_deref().unwrap(), KEY).unwrap();
        let asked = Arc::new(Asked::default());
        let fake = Arc::new(Fake(asked.clone()));
        let bridges = UiBridges {
            site_current: None,
            oauth: Some(fake.clone()),
            agent_link: Some(fake.clone()),
            notify_test: Some(fake.clone()),
            case_export: Some(fake.clone()),
            backup_verify: Some(fake),
            sensor_gateway: Some(SensorGateway { host: "gateway.example.test".into(), port: 8443, key_sha256: PIN.into() }),
            playbooks_dir: Some(packs.clone()),
            line3_secrets_dir: Some(keys.clone()),
            studio: None,
            blackbox_audit: None,
            host_resources: None,
            line3_auto_decide: None,
            quarantine_actions: None,
            preview: false,
        };
        let router = |admin: Option<AdminDesk>, bridges: UiBridges| {
            let t = time.clone();
            let api = Api {
                config: Arc::new(Default::default()),
                cases: Arc::new(crate::cases::Unconfigured),
                telemetry: Arc::new(crate::telemetry::NoFeeds),
                clock: Arc::new(move || t.load(Ordering::SeqCst) as f64),
            };
            let si = crate::phone::SignInSettings { operator_store: store.clone(), answer_inbox: None, public_host: None, change_inbox: Some(changes.clone()) };
            let views = Views { live: Some(live.clone()), bridges, ..Views::unwired() };
            router_with_admin(api, token(), HOST.parse().unwrap(), CasePageMode::LiveShadow, views, Some(si), admin).unwrap()
        };
        let desk = |settings: &AdminSettings| Some(AdminDesk { settings: settings.clone(), tester: Some(tester.clone()) });
        let (app, reads) = offline_case_page_fixtures::READ_JOBS.sync_scope(Default::default(), || {
            let app = router(desk(&settings), bridges.clone());
            (app, offline_case_page_fixtures::READ_JOBS.with(|slot| slot.borrow().clone()).unwrap())
        });
        // No bridge, and no folder for a pack or a secret either.
        let bare = router(desk(&AdminSettings { model_keys_dir: None, ..settings.clone() }), UiBridges::default());
        let plain = router(None, bridges);
        Lab { dir, app, bare, plain, time, store, changes, keys, packs, asked, reads, live }
    }

    /// The same console on the same stores and admin settings (the folder of model keys among
    /// them), with `bridges` in place of the lab's own.
    fn router_with(&self, bridges: UiBridges) -> Router {
        let t = self.time.clone();
        let api = Api {
            config: Arc::new(Default::default()),
            cases: Arc::new(crate::cases::Unconfigured),
            telemetry: Arc::new(crate::telemetry::NoFeeds),
            clock: Arc::new(move || t.load(Ordering::SeqCst) as f64),
        };
        let si = crate::phone::SignInSettings { operator_store: self.store.clone(), answer_inbox: None, public_host: None, change_inbox: Some(self.changes.clone()) };
        let views = Views { live: Some(self.live.clone()), bridges, ..Views::unwired() };
        let settings = AdminSettings { key_file: Some(self.dir.path().join("admin/admin.key")), totp_file: None, ssh_keys_file: None, model_keys_dir: Some(self.keys.clone()) };
        let tester: crate::admin::ModelTester = Arc::new(|_| crate::admin::ModelTestResult { ok: true, latency_ms: 1, served_model: None, error_code: None });
        router_with_admin(api, token(), HOST.parse().unwrap(), CasePageMode::LiveShadow, views, Some(si), Some(AdminDesk { settings, tester: Some(tester) })).unwrap()
    }

    async fn send_to(&self, app: &Router, method: &str, uri: &str, headers: &[(&str, &str)], body: &str) -> Reply {
        let mut req = axum::http::Request::builder().method(method).uri(uri);
        if !headers.iter().any(|(k, _)| *k == "host") {
            req = req.header("host", HOST);
        }
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let res = app.clone().oneshot(req.body(axum::body::Body::from(body.to_owned())).unwrap()).await.unwrap();
        let (status, headers) = (res.status().as_u16(), res.headers().clone());
        let bytes = axum::body::to_bytes(res.into_body(), 4 * 1024 * 1024).await.unwrap();
        Reply { status, headers, body: String::from_utf8(bytes.to_vec()).unwrap() }
    }

    async fn get(&self, uri: &str, cookie: &str) -> Reply {
        self.get_from(&self.app, uri, cookie).await
    }

    async fn get_from(&self, app: &Router, uri: &str, cookie: &str) -> Reply {
        self.send_to(app, "GET", uri, &[("cookie", cookie)], "").await
    }

    async fn post(&self, uri: &str, cookie: &str, fields: &[(&str, &str)]) -> Reply {
        self.post_to(&self.app, uri, cookie, fields).await
    }

    async fn post_to(&self, app: &Router, uri: &str, cookie: &str, fields: &[(&str, &str)]) -> Reply {
        // With its length said, as a browser says it: a form that is too long is then refused
        // before a byte of it is read.
        let body = form(fields);
        self.send_to(app, "POST", uri, &[("origin", ORIGIN), ("content-type", FORM), ("content-length", &body.len().to_string()), ("cookie", cookie)], &body).await
    }

    /// A cookie and its CSRF token.
    async fn sign_in(&self) -> (String, String) {
        let t = self.time.clone();
        let ticket = crate::phone::mint_ticket(&self.store, Arc::new(move || t.load(Ordering::SeqCst) as f64)).unwrap();
        let r = self.send_to(&self.app, "POST", "/sign-in", &[("origin", ORIGIN), ("content-type", FORM)], &form(&[("ticket", ticket.as_str()), ("back", "/")])).await;
        assert_eq!(r.status, 303, "{}", r.body);
        let cookie = r.header("set-cookie").split(';').next().unwrap().to_owned();
        let page = self.get("/settings", &cookie).await.body;
        (cookie, hidden(&page, "csrf"))
    }

    /// Signed in and unlocked, from the AI and models page, which is where it comes back to.
    async fn unlocked(&self) -> (String, String) {
        let (cookie, csrf) = self.sign_in().await;
        let r = self.post("/settings/unlock", &cookie, &[("csrf", &csrf), ("method", "admin_key"), ("key", KEY), ("back", "models")]).await;
        assert_eq!((r.status, r.header("location")), (303, "/models#admin-access"), "{}", r.body);
        (cookie, csrf)
    }

    /// The manager says this is what is in force of the console's requests.
    fn in_force(&self, codes: &[(&str, &str)]) {
        *self.live.1.lock().unwrap() = Some(codes.iter().map(|(s, c)| ((*s).to_owned(), (*c).to_owned())).collect());
    }

    /// How many lines of a kind the audit has.
    fn audit(&self, kind: &str) -> i64 {
        let db = spud_store::open_ro(&spud_store::DbPath::new(&self.store).unwrap(), &spud_store::OpenOptions::read_only()).unwrap();
        db.query_row("SELECT count(*) FROM audit WHERE instr(body,?)>0", [format!("\"kind\":\"{kind}\"")], |r| r.get(0)).unwrap()
    }

    /// Every request in the change inbox, its chain whole.
    fn asked(&self) -> Vec<ChainedChange> {
        if !self.changes.exists() {
            return vec![];
        }
        let db = spud_store::open_ro(&spud_store::DbPath::new(&self.changes).unwrap(), &spud_store::OpenOptions::read_only()).unwrap();
        let all = crate::changes::read_after(&db, 0, &spud_proto::digest::Sha256Hex::zero(), 100).unwrap();
        assert_eq!(all.broken_at, None);
        all.changes
    }

    /// The newest request, read back as what it asks.
    fn newest(&self) -> (String, Option<OwnerRequest>) {
        let all = self.asked();
        let last = all.last().expect("something was asked");
        // Every one of them was asked under the unlock.
        assert!(last.admin_auth.is_some(), "{}", last.setting);
        (last.setting.clone(), OwnerRequest::parse(&last.setting, &last.new_value))
    }

    /// The files under the lab that hold `text`.
    fn holding(&self, text: &str) -> Vec<PathBuf> {
        fn walk(dir: &std::path::Path, text: &[u8], found: &mut Vec<PathBuf>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let path = e.unwrap().path();
                if path.is_dir() {
                    walk(&path, text, found);
                } else if std::fs::read(&path).unwrap().windows(text.len()).any(|w| w == text) {
                    found.push(path);
                }
            }
        }
        let mut found = vec![];
        walk(self.dir.path(), text.as_bytes(), &mut found);
        found
    }

    fn files(dir: &std::path::Path) -> Vec<String> {
        let Ok(read) = std::fs::read_dir(dir) else { return vec![] };
        let mut names: Vec<String> = read.map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).filter(|n| !n.starts_with('.')).collect();
        names.sort();
        names
    }
}

fn form(fields: &[(&str, &str)]) -> String {
    fields.iter().map(|(k, v)| format!("{k}={}", crate::display::percent_encode(v))).collect::<Vec<_>>().join("&")
}

fn hidden(page: &str, name: &str) -> String {
    let key = format!("name=\"{name}\" value=\"");
    let at = page.find(&key).unwrap_or_else(|| panic!("no {name}")) + key.len();
    page[at..at + page[at..].find('"').unwrap()].to_owned()
}

/// A page keeps the console's rules: no script, no style or handler of its own in the markup, no
/// frame or plugin, and every address it names is a path of this console.
fn inert(html: &str, what: &str) {
    for never in ["<script", "<style", " style=\"", "javascript:", "<iframe", "<object", "<embed", "<base", "@import", "srcset=", "<link rel=\"preconnect\""] {
        assert!(!html.contains(never), "{never} in {what}");
    }
    for attr in [" href=\"", " src=\"", " action=\"", " formaction=\"", " poster=\"", " data=\"", " ping=\""] {
        for (at, _) in html.match_indices(attr) {
            let rest = &html[at + attr.len()..];
            let url = &rest[..rest.find('"').unwrap()];
            assert!((url.starts_with('/') && !url.starts_with("//")) || url.starts_with('#'), "{what}: {attr}{url}");
        }
    }
    // An inline handler: ` on<letters>="`.
    for (at, _) in html.match_indices(" on") {
        let rest = &html[at + 3..];
        let letters = rest.bytes().take_while(u8::is_ascii_lowercase).count();
        assert!(letters == 0 || !rest[letters..].starts_with("=\""), "{what}: an inline handler at {}", &rest[..letters.min(20)]);
    }
}

/// The security headers of an answer are the console's, whatever it is.
fn guarded(r: &Reply, what: &str) {
    assert_eq!(r.header("content-security-policy"), CSP, "{what}");
    assert!(CSP.contains("default-src 'none'") && CSP.contains("script-src 'none'") && CSP.contains("style-src 'self'"));
    assert_eq!((r.header("cache-control"), r.header("x-content-type-options"), r.header("x-frame-options")), ("no-store", "nosniff", "DENY"), "{what}");
}

/// Every form path this wave added, with a case's draft among them.
fn new_paths() -> Vec<String> {
    let mut paths: Vec<String> = crate::phone::DESK_POST_PATHS.iter().chain(crate::phone::DESK_ADMIN_POST_PATHS.iter()).map(|p| (*p).to_owned()).collect();
    paths.push(format!("/cases/{}/routine-draft", DemoLive::case_id()));
    paths
}

fn admin_paths() -> Vec<String> {
    new_paths().into_iter().filter(|p| !crate::phone::DESK_POST_PATHS.contains(&p.as_str())).collect()
}

/// The fields of an external agent's form.
fn agent<'a>(csrf: &'a str, id: &'a str, more: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    let mut fields = vec![
        ("csrf", csrf),
        ("request_id", id),
        ("kind", "external_agent"),
        ("connector", "webhook"),
        ("url", "https://hooks.example.test/spud"),
        ("auth", "hmac"),
        ("per_hour", "12"),
    ];
    fields.retain(|(k, _)| !more.iter().any(|(m, _)| m == k));
    fields.extend(more.iter().copied().filter(|(_, v)| *v != "\u{0}"));
    fields
}

#[tokio::test]
async fn the_seven_pages_keep_the_console_s_rules_signed_in_and_unlocked() {
    let lab = Lab::new();
    let (cookie, _) = lab.unlocked().await;
    let bearer = format!("Bearer {}", token());
    for uri in SEVEN.into_iter().chain(["/backups", "/machines?add_arch=aarch64&add_host=nas-2", &format!("/cases/{}", DemoLive::case_id())]) {
        for r in [lab.get(uri, &cookie).await, lab.send_to(&lab.app, "GET", uri, &[("authorization", &bearer)], "").await] {
            assert_eq!(r.status, 200, "{uri}: {}", r.body);
            guarded(&r, uri);
            inert(&r.body, uri);
            assert_eq!(r.body.matches("<h1").count(), 1, "{uri}");
            // The top row: the seven sections, in the design's order, on every page.
            let mut from = 0;
            for (href, label) in [("/", "Overview"), ("/machines", "Machines"), ("/network", "Traffic"), ("/models", "AI &amp; Models"), ("/playbooks", "Playbooks"), ("/brief", "Brief"), ("/settings", "Settings")] {
                let link = format!("href=\"{href}\"");
                let at = r.body[from..].find(&link).unwrap_or_else(|| panic!("{uri}: {label} is not in the row, or out of order"));
                from += at + link.len();
                assert!(r.body[from..].contains(label), "{uri}: {label}");
            }
        }
    }
    // The stylesheet is this console's own file and reaches for nothing.
    let css = lab.get("/static/console.css", "").await;
    assert_eq!(css.status, 200);
    for never in ["http:", "https:", "url(", "@import", "expression(", "//fonts", "</", "<style", "<script"] {
        assert!(!css.body.contains(never), "{never} in the stylesheet");
    }
    // Wave 37B: Black & Ivory is the only look, so the sheet no longer follows the device's light
    // or dark setting; its finishes and the contrast query stand in for it.
    for needed in ["oklch(", ":root[data-theme][data-finish][data-accent]", "prefers-contrast: more", "prefers-reduced-motion: reduce"] {
        assert!(css.body.contains(needed), "{needed}");
    }
    // A stranger sees none of them: to the sign-in page, and back to where they were going.
    for uri in SEVEN.into_iter().chain(["/backups", "/playbooks/export.toml"]) {
        let r = lab.send_to(&lab.app, "GET", uri, &[], "").await;
        assert!(r.status == 303 && r.header("location").starts_with("/sign-in?back="), "{uri} {}", r.status);
    }
}

#[tokio::test]
async fn every_new_form_needs_its_host_origin_session_token_and_a_recent_sign_in() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.unlocked().await;
    let body = form(&[("csrf", &csrf)]);
    let bearer = format!("Bearer {}", token());
    for path in new_paths() {
        let path = path.as_str();
        let (ct, c, here) = (("content-type", FORM), ("cookie", cookie.as_str()), ("origin", ORIGIN));
        for (headers, want) in [
            (vec![ct, c], 403),
            (vec![ct, c, ("origin", "http://127.0.0.1:8081")], 403),
            (vec![ct, c, ("origin", "null")], 403),
            (vec![ct, c, here, ("sec-fetch-site", "cross-site")], 403),
            (vec![ct, c, here, ("sec-fetch-site", "same-site")], 403),
            (vec![ct, c, here, ("host", "console.example.net")], 400),
            // No session: to the sign-in page. The token of the machine's own pages is no session.
            (vec![ct, here], 303),
            (vec![ct, here, ("authorization", bearer.as_str())], 403),
        ] {
            let r = lab.send_to(&lab.app, "POST", path, &headers, &body).await;
            assert_eq!(r.status, want, "{path} {headers:?}");
            guarded(&r, path);
        }
        for wrong in ["", "x", &"x".repeat(43)] {
            assert_eq!(lab.post(path, &cookie, &[("csrf", wrong)]).await.status, 403, "{path} {wrong}");
        }
        let r = lab.post(path, &cookie, &[("csrf", &csrf), ("no_such_field", "x")]).await;
        assert_eq!(r.status, 400, "{path}: a field no form has");
        // Any other way of writing is refused before anything is read.
        for method in ["PUT", "PATCH", "DELETE"] {
            let r = lab.send_to(&lab.app, method, path, &[ct, c, here], &body).await;
            assert_eq!((r.status, r.body.as_str()), (403, "csrf_required"), "{method} {path}");
        }
    }
    // At 14 days the sign-in has ended (12 hours on the loopback address until 2026-12-12).
    lab.time.store(NOW + 14 * 86_400, Ordering::SeqCst);
    for path in new_paths() {
        let r = lab.post(&path, &cookie, &[("csrf", &csrf)]).await;
        assert!(r.status == 303 && r.header("location").starts_with("/sign-in"), "{path} {}", r.status);
    }
    // None of it asked the manager for anything, or reached outside the console.
    assert!(lab.asked().is_empty() && lab.asked.oauth.lock().unwrap().is_empty() && lab.asked.probes.lock().unwrap().is_empty());
    assert_eq!((lab.asked.notified.load(Ordering::SeqCst), lab.asked.verified.load(Ordering::SeqCst)), (0, 0));
    assert!(Lab::files(&lab.packs).is_empty() && Lab::files(&lab.keys).is_empty());
}

#[tokio::test]
async fn the_admin_forms_wait_for_the_unlock_and_without_admin_settings_are_no_forms() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.sign_in().await;
    let id = rid(1);
    // Signed in, and locked: each is refused whole, however well its form is filled in.
    let filled: Vec<(String, Vec<(&str, &str)>)> = vec![
        ("/settings/away".into(), vec![("request_id", &id), ("state", "on"), ("hours", "24"), ("note", "away")]),
        ("/settings/maintenance".into(), vec![("request_id", &id), ("state", "on"), ("minutes", "30"), ("machine", ""), ("note", "")]),
        ("/settings/quiet-hours".into(), vec![("request_id", &id), ("state", "on"), ("start", "22:00"), ("end", "07:00")]),
        ("/settings/notify-test".into(), vec![]),
        ("/backups/verify".into(), vec![]),
        ("/playbooks/preview".into(), vec![("format", "toml"), ("pack", TIGHTER)]),
        ("/playbooks/apply".into(), vec![("request_id", &id), ("action", "apply"), ("format", "toml"), ("pack", TIGHTER)]),
        ("/models/oauth/start".into(), vec![("provider", "github")]),
        ("/models/oauth/paste".into(), vec![("provider", "openrouter"), ("pasted", "http://127.0.0.1:3000/spudguard/callback?code=abc&state=def")]),
        ("/models/oauth/poll".into(), vec![("provider", "github")]),
        ("/models/oauth/disconnect".into(), vec![("provider", "openrouter")]),
        ("/models/line3/test".into(), agent("", &id, &[("csrf", "\u{0}"), ("secret", SECRET)])),
        ("/models/line3/apply".into(), agent("", &id, &[("csrf", "\u{0}"), ("secret", SECRET)])),
        ("/models/studio/start".into(), vec![("provider", "openrouter")]),
        ("/models/studio/paste".into(), vec![("provider", "openrouter"), ("pasted", "http://127.0.0.1:3000/spudguard/callback?code=abc&state=def")]),
        ("/models/studio/poll".into(), vec![("provider", "github")]),
        ("/models/studio/cancel".into(), vec![("provider", "github")]),
        ("/models/studio/verify".into(), vec![("provider", "openai"), ("with", "key"), ("key", SECRET)]),
        ("/models/studio/refresh".into(), vec![("provider", "openrouter")]),
        ("/models/studio/teams".into(), vec![("provider", "vercel")]),
        ("/models/studio/save-app".into(), vec![("provider", "chatgpt"), ("client_id", "oaiapp_demo123"), ("flow", "pkce")]),
        ("/settings/resources".into(), vec![("scope", "preset"), ("preset", "balanced")]),
        ("/machines/blackbox-audit".into(), vec![]),
        ("/machines/blackbox-pull".into(), vec![("device", PIN), ("window", "900")]),
        (format!("/cases/{}/routine-draft", DemoLive::case_id()), vec![("request_id", &id), ("note", "the nightly backup")]),
    ];
    assert_eq!(filled.len(), admin_paths().len());
    for (path, fields) in &filled {
        let mut fields = fields.clone();
        fields.push(("csrf", &csrf));
        let r = lab.post(path, &cookie, &fields).await;
        assert!(r.status == 403 && r.body.contains("Admin settings are locked."), "{path} {}: {}", r.status, r.body);
        assert!(!r.body.contains(SECRET));
        // A console without admin settings has no such form at all.
        let r = lab.post_to(&lab.plain, path, &cookie, &fields).await;
        assert_eq!((r.status, r.body.as_str()), (403, "csrf_required"), "{path}");
    }
    assert!(lab.asked().is_empty() && lab.asked.oauth.lock().unwrap().is_empty() && lab.asked.probes.lock().unwrap().is_empty());
    assert_eq!((lab.asked.verified.load(Ordering::SeqCst), lab.asked.notified.load(Ordering::SeqCst)), (0, 0));
    // A refusal is not something an unlocked session did: the audit has no line of any of them.
    for kind in ["admin_owner_request", "admin_backup_verify", "admin_notify_test", "admin_provider_sign_in", "admin_line3_test", "admin_provider_studio", "admin_blackbox_spot_audit", "admin_blackbox_device_pull", "admin_resource_budget"] {
        assert_eq!(lab.audit(kind), 0, "{kind}");
    }
    assert!(Lab::files(&lab.packs).is_empty() && Lab::files(&lab.keys).is_empty() && lab.holding(SECRET).is_empty());
    // The pages say so and offer the unlock, never a form that would be refused.
    for (uri, form) in [
        ("/models", "action=\"/models/line3/apply\""),
        ("/playbooks", "action=\"/playbooks/preview\""),
        ("/settings", "action=\"/settings/away\""),
        ("/settings", "action=\"/settings/notify-test\""),
        ("/backups", "action=\"/backups/verify\""),
    ] {
        let page = lab.get(uri, &cookie).await.body;
        assert!(!page.contains(form) && page.contains("href=\"/models#admin-access\""), "{uri} {form}");
    }
    // The one that needs no unlock, the sheet for a sensor, is still a form without admin settings.
    assert_eq!(crate::phone::DESK_POST_PATHS.to_vec(), vec!["/machines/sensor-sheet"]);
    let r = lab.post_to(&lab.plain, "/machines/sensor-sheet", &cookie, &[("csrf", &csrf), ("add_arch", "x86_64"), ("add_host", "nas-2")]).await;
    assert_eq!(r.status, 200, "{}", r.body);
}

#[tokio::test]
async fn away_maintenance_and_quiet_hours_are_asked_for_bounded_and_once() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.unlocked().await;
    let c = ("csrf", csrf.as_str());
    let (a, b, d, e, f, g) = (rid(1), rid(2), rid(3), rid(4), rid(5), rid(6));
    // Away.
    let on = [c, ("request_id", &a), ("state", "on"), ("hours", "24"), ("note", "at the coast")];
    let r = lab.post("/settings/away", &cookie, &on).await;
    assert_eq!((r.status, r.header("location")), (303, "/settings#away"), "{}", r.body);
    assert_eq!(lab.newest(), (AWAY_MODE.to_owned(), Some(OwnerRequest::Away(Some((24, "at the coast".into()))))));
    assert_eq!(lab.audit("admin_owner_request"), 1);
    // The form again asks once; the same under another id is nothing to change; another under its id is refused.
    assert_eq!(lab.post("/settings/away", &cookie, &on).await.status, 303);
    let again = lab.post("/settings/away", &cookie, &[c, ("request_id", &b), ("state", "on"), ("hours", "24"), ("note", "at the coast")]).await;
    assert!(again.status == 400 && again.body.contains("Nothing to change."), "{}", again.body);
    assert_eq!(lab.post("/settings/away", &cookie, &[c, ("request_id", &a), ("state", "off")]).await.status, 409);
    assert_eq!(lab.asked().len(), 1);
    for bad in [
        vec![("state", "on"), ("hours", "0"), ("note", "")],
        vec![("state", "on"), ("hours", "337"), ("note", "")],
        vec![("state", "on"), ("hours", "24"), ("note", "a\u{1b}[2J")],
        vec![("state", "on"), ("hours", "1e2"), ("note", "")],
        vec![("state", "perhaps")],
        vec![("state", "on"), ("note", "")],
    ] {
        let mut fields = vec![c, ("request_id", b.as_str())];
        fields.extend(bad.iter().copied());
        let r = lab.post("/settings/away", &cookie, &fields).await;
        assert!(r.status == 400 && r.body.contains("That could not be used."), "{bad:?}: {}", r.status);
    }
    assert_eq!(lab.asked().len(), 1);
    // It is said calmly on the Overview and on its card: asked for, not in force.
    let overview = lab.get("/", &cookie).await.body;
    assert!(overview.contains("Away mode asked for, until "), "{overview}");
    let settings = lab.get("/settings", &cookie).await.body;
    assert!(settings.contains("id=\"away\"") && settings.contains("away for 24 hours") && settings.contains("The manager decides whether it takes effect"));
    // A maintenance window, on one machine.
    let r = lab.post("/settings/maintenance", &cookie, &[c, ("request_id", &d), ("state", "on"), ("minutes", "30"), ("machine", "files-1"), ("note", "new disk")]).await;
    assert_eq!((r.status, r.header("location")), (303, "/settings#away"), "{}", r.body);
    assert_eq!(lab.newest(), (MAINTENANCE.to_owned(), Some(OwnerRequest::Maintenance(Some((30, "files-1".into(), "new disk".into()))))));
    for (minutes, machine) in [("0", ""), ("481", ""), ("30", "a b"), ("30", "$(reboot)"), ("30", "files.example")] {
        let r = lab.post("/settings/maintenance", &cookie, &[c, ("request_id", &e), ("state", "on"), ("minutes", minutes), ("machine", machine), ("note", "")]).await;
        assert_eq!(r.status, 400, "{minutes} {machine}");
    }
    assert!(lab.get("/", &cookie).await.body.contains("Maintenance asked for on files-1, until "));
    // Quiet hours, and what they can never silence.
    let r = lab.post("/settings/quiet-hours", &cookie, &[c, ("request_id", &f), ("state", "on"), ("start", "22:00"), ("end", "07:00"), ("wake_on_high", "on")]).await;
    assert_eq!((r.status, r.header("location")), (303, "/settings#quiet-hours"), "{}", r.body);
    let (setting, quiet) = lab.newest();
    assert_eq!(setting, QUIET_HOURS);
    assert!(matches!(quiet, Some(OwnerRequest::Quiet(Some(QuietHours { wake_on_high: true, .. })))), "{quiet:?}");
    for (start, end) in [("24:00", "07:00"), ("22:00", "22:00"), ("9pm", "07:00"), ("22:60", "07:00")] {
        let r = lab.post("/settings/quiet-hours", &cookie, &[c, ("request_id", &g), ("state", "on"), ("start", start), ("end", end)]).await;
        assert_eq!(r.status, 400, "{start} {end}");
    }
    let settings = lab.get("/settings", &cookie).await.body;
    assert!(settings.contains("Critical alerts and a sensor that has been blinded can never be silenced"));
    assert_eq!(lab.asked().len(), 3);
    assert_eq!(lab.audit("admin_owner_request"), 3);
}

#[tokio::test]
async fn a_test_notification_waits_for_the_unlock_is_audited_and_budgeted_and_says_that_acceptance_is_not_delivery() {
    let lab = Lab::new();
    let sent = || (lab.asked.notified.load(Ordering::SeqCst), lab.audit("admin_notify_test"));
    // Signed in is not enough: it changes nothing, but it sends a message out of the console.
    let (cookie, csrf) = lab.sign_in().await;
    let page = lab.get("/settings", &cookie).await.body;
    assert!(page.contains("id=\"notify-test\"") && !page.contains("action=\"/settings/notify-test\""));
    for _ in 0..2 {
        let r = lab.post("/settings/notify-test", &cookie, &[("csrf", &csrf)]).await;
        assert!(r.status == 403 && r.body.contains("Admin settings are locked."), "{}: {}", r.status, r.body);
        assert!(!r.body.contains("The provider accepted the message."));
    }
    // Locked: the bridge was not asked, and the audit has no line of it.
    assert_eq!(sent(), (0, 0));
    // Unlocked: the form is there, and one is sent. A refusal took nothing of its budget.
    let r = lab.post("/settings/unlock", &cookie, &[("csrf", &csrf), ("method", "admin_key"), ("key", KEY), ("back", "models")]).await;
    assert_eq!(r.status, 303, "{}", r.body);
    let page = lab.get("/settings", &cookie).await.body;
    assert!(page.contains("action=\"/settings/notify-test\""));
    let r = lab.post("/settings/notify-test", &cookie, &[("csrf", &csrf)]).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("The provider accepted the message.") && r.body.contains("That is not delivery.") && r.body.contains("Provider: ntfy."));
    inert(&r.body, "the test notification");
    // It is in the audit, once for each one sent.
    assert_eq!(sent(), (1, 1));
    for _ in 0..3 {
        let r = lab.post("/settings/notify-test", &cookie, &[("csrf", &csrf)]).await;
        assert_eq!((r.status, r.header("retry-after")), (429, "5"));
        assert!(r.body.contains("One at a time."));
    }
    assert_eq!(sent(), (1, 1));
    lab.time.fetch_add(5, Ordering::SeqCst);
    assert_eq!(lab.post("/settings/notify-test", &cookie, &[("csrf", &csrf)]).await.status, 200);
    assert_eq!(sent(), (2, 2));
    // A manager that offers none: no form, and the path says so. Nothing is written of it.
    assert!(!lab.send_to(&lab.bare, "GET", "/settings", &[("cookie", &cookie)], "").await.body.contains("action=\"/settings/notify-test\""));
    let r = lab.post_to(&lab.bare, "/settings/notify-test", &cookie, &[("csrf", &csrf)]).await;
    assert!(r.status == 409 && r.body.contains("does not offer that"), "{}", r.body);
    // A console without admin settings has no such form at all.
    let r = lab.post_to(&lab.plain, "/settings/notify-test", &cookie, &[("csrf", &csrf)]).await;
    assert_eq!((r.status, r.body.as_str()), (403, "csrf_required"));
    // Locked again: refused, and nothing is sent or written.
    assert_eq!(lab.post("/settings/lock", &cookie, &[("csrf", &csrf), ("back", "models")]).await.status, 303);
    lab.time.fetch_add(5, Ordering::SeqCst);
    let r = lab.post("/settings/notify-test", &cookie, &[("csrf", &csrf)]).await;
    assert!(r.status == 403 && r.body.contains("Admin settings are locked."), "{}: {}", r.status, r.body);
    assert_eq!(sent(), (2, 2));
    assert!(lab.asked().is_empty());
}

#[tokio::test]
async fn the_sheet_for_a_sensor_is_read_only_pinned_and_takes_no_shell() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.sign_in().await;
    let page = lab.get("/machines", &cookie).await.body;
    assert!(page.contains("id=\"add-sensor\"") && page.contains("method=\"get\" action=\"/machines\"") && !page.contains("spudctl fleet add"));
    assert!(page.contains("What the marks mean") && page.contains("Target: 32 MB, half a core"));
    let sheet = lab.get("/machines?add_arch=aarch64&add_host=nas-2", &cookie).await.body;
    for shown in ["spudctl fleet add", "nas-2", "aarch64", "gateway.example.test:8443", PIN, "systemctl"] {
        assert!(sheet.contains(shown), "{shown}");
    }
    assert!(sheet.matches("<pre class=\"cmd\">").count() >= 3);
    // The same from the form of a signed-in session, which needs its token.
    let r = lab.post("/machines/sensor-sheet", &cookie, &[("csrf", &csrf), ("add_arch", "aarch64"), ("add_host", "nas-2")]).await;
    assert!(r.status == 200 && r.body.contains("spudctl fleet add") && r.body.contains(PIN), "{}", r.body);
    assert_eq!(lab.post("/machines/sensor-sheet", &cookie, &[("csrf", "x"), ("add_arch", "aarch64"), ("add_host", "nas-2")]).await.status, 403);
    // A name is a name: nothing a shell would read, and what was typed is not drawn back.
    for bad in ["nas;reboot", "$(id)", "a b", "-rf", "nas`id`", "nas|sh", "..", "a/b", &"a".repeat(64)] {
        let uri = format!("/machines?add_arch=x86_64&add_host={}", crate::display::percent_encode(bad));
        let r = lab.get(&uri, &cookie).await;
        assert!(r.status == 200 && r.body.contains("That sheet could not be written.") && !r.body.contains("spudctl fleet add"), "{bad}");
        assert!(bad.len() < 4 || !r.body.contains(&format!("value=\"{bad}\"")), "{bad}");
    }
    let r = lab.get("/machines?add_arch=mips&add_host=nas-2", &cookie).await;
    assert!(r.body.contains("That sheet could not be written.") && !r.body.contains("spudctl fleet add"));
    // No key and no password is on the sheet, and nothing was asked of the manager.
    for never in ["BEGIN ", "PRIVATE KEY", "password=", "token="] {
        assert!(!sheet.contains(never), "{never}");
    }
    assert!(lab.asked().is_empty());
    // Without the gateway's address the sheet says what is missing instead of guessing it.
    let r = lab.send_to(&lab.bare, "GET", "/machines?add_arch=x86_64&add_host=nas-2", &[("cookie", &cookie)], "").await;
    assert!(r.body.contains(&maud::html! { (crate::qol::GATEWAY_PLACEHOLDER) }.into_string()) && !r.body.contains(PIN), "{}", r.body);
}

#[tokio::test]
async fn a_case_is_exported_as_a_file_to_keep_and_drafted_as_a_routine() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.unlocked().await;
    let case = DemoLive::case_id();
    let page = lab.get(&format!("/cases/{case}"), &cookie).await.body;
    assert!(page.contains("id=\"case-keep\"") && page.contains(&format!("href=\"/cases/{case}/export.json\"")) && page.contains(&format!("action=\"/cases/{case}/routine-draft\"")));
    assert!(page.contains("Draft only \u{2014} requires admin approval before taking effect") && page.contains("Read it before you share it"));
    // The export.
    let json = lab.get(&format!("/cases/{case}/export.json"), &cookie).await;
    assert_eq!((json.status, json.header("content-type"), json.header("cache-control")), (200, "application/json", "no-store"));
    assert!(json.header("content-disposition").starts_with("attachment; filename=\"spudguard-case-") && json.header("content-disposition").ends_with(".json\""));
    assert_eq!(serde_json::from_str::<serde_json::Value>(&json.body).unwrap()["schema"], "spudguard.case-export.v1");
    guarded(&json, "the JSON export");
    let html = lab.get(&format!("/cases/{case}/export.html"), &cookie).await;
    assert_eq!((html.status, html.header("content-type"), html.header("cache-control")), (200, "text/html; charset=utf-8", "no-store"));
    assert!(html.header("content-disposition").starts_with("attachment; filename=\"spudguard-case-") && html.header("content-disposition").ends_with(".html\""));
    assert!(html.body.starts_with("<!DOCTYPE html>") && html.body.contains("&lt;script&gt;alert(1)&lt;/script&gt;") && !html.body.contains("<script"));
    inert(&html.body, "the page export");
    guarded(&html, "the page export");
    // Only of a case, by its whole id, with no query; an unknown one is not found.
    let other = format!("evt-{}", "9".repeat(64));
    for (uri, status, body) in [
        (format!("/cases/{other}/export.json"), 404, "case_not_found"),
        ("/cases/x/export.json".to_owned(), 400, "invalid_event_id"),
        (format!("/cases/{case}x/export.html"), 400, "invalid_event_id"),
        (format!("/cases/{case}/export.json?as=x"), 400, "invalid_query"),
    ] {
        let r = lab.get(&uri, &cookie).await;
        assert_eq!((r.status, r.body.as_str()), (status, body), "{uri}");
    }
    // A stranger gets the sign-in page, and a manager that offers no export has none.
    assert_eq!(lab.send_to(&lab.app, "GET", &format!("/cases/{case}/export.json"), &[], "").await.status, 303);
    let r = lab.send_to(&lab.bare, "GET", &format!("/cases/{case}/export.json"), &[("cookie", &cookie)], "").await;
    assert_eq!((r.status, r.body.as_str()), (404, "not_found"));
    assert_eq!(*lab.asked.exported.lock().unwrap(), vec![case.clone(), case.clone(), other]);
    // The routine draft.
    let (a, b) = (rid(1), rid(2));
    let path = format!("/cases/{case}/routine-draft");
    let r = lab.post(&path, &cookie, &[("csrf", &csrf), ("request_id", &a), ("note", "the nightly backup job")]).await;
    assert!(r.status == 200 && r.body.contains("Draft only \u{2014} requires admin approval before taking effect"), "{}", r.body);
    assert_eq!(lab.newest(), (ROUTINE_DRAFT.to_owned(), Some(OwnerRequest::RoutineDraft { case: case.clone(), note: "the nightly backup job".into() })));
    assert_eq!(lab.asked().last().unwrap().old_value, crate::changes::NOT_SET);
    for note in ["", "   ", &"x".repeat(121), "a\u{202e}b"] {
        let r = lab.post(&path, &cookie, &[("csrf", &csrf), ("request_id", &b), ("note", note)]).await;
        assert_eq!(r.status, 400, "{note:?}");
    }
    // Not of a case no store holds, and a path that names no case is no form.
    let r = lab.post(&format!("/cases/evt-{}/routine-draft", "9".repeat(64)), &cookie, &[("csrf", &csrf), ("request_id", &b), ("note", "x")]).await;
    assert_eq!(r.status, 400, "{}", r.body);
    let r = lab.post("/cases/x/routine-draft", &cookie, &[("csrf", &csrf), ("request_id", &b), ("note", "x")]).await;
    assert_eq!((r.status, r.body.as_str()), (403, "csrf_required"));
    assert_eq!(lab.asked().len(), 1);
    assert!(lab.get(&format!("/cases/{case}"), &cookie).await.body.contains("a routine draft from this case"));
}

#[tokio::test]
async fn backup_confidence_never_rounds_up_and_a_check_is_unlocked_budgeted_and_audited() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.unlocked().await;
    // A day-old check that held, with the restore and the far copy never shown: moderate, not high.
    for uri in ["/backups", "/brief"] {
        let page = lab.get(uri, &cookie).await.body;
        assert!(page.contains("id=\"backup-confidence\"") && page.contains("<span class=\"conf-level\">Moderate</span>"), "{uri}");
        assert!(page.contains("Whether a restore was ever tried is not known.") && !page.contains("<span class=\"conf-level\">High</span>"), "{uri}");
        assert_eq!(page.contains("action=\"/backups/verify\""), uri == "/backups", "{uri}");
    }
    // Nothing reported is unknown, never good, and there is nothing to press.
    let none = lab.send_to(&lab.bare, "GET", "/backups", &[("cookie", &cookie)], "").await.body;
    assert!(none.contains("<span class=\"conf-level\">Unknown</span>") && none.contains("Nothing about the backups is reported to this console.") && !none.contains("action=\"/backups/verify\""));
    let r = lab.post_to(&lab.bare, "/backups/verify", &cookie, &[("csrf", &csrf)]).await;
    assert!(r.status == 409 && r.body.contains("does not offer that"), "{}", r.body);
    // The check.
    let r = lab.post("/backups/verify", &cookie, &[("csrf", &csrf)]).await;
    assert!(r.status == 200 && r.body.contains("Every backup that was checked held.") && r.body.contains("3 checked"), "{}", r.body);
    let r = lab.post("/backups/verify", &cookie, &[("csrf", &csrf)]).await;
    assert_eq!((r.status, r.header("retry-after")), (429, "5"));
    assert_eq!((lab.asked.verified.load(Ordering::SeqCst), lab.audit("admin_backup_verify")), (1, 1));
    // Locked again: refused, and nothing runs.
    assert_eq!(lab.post("/settings/lock", &cookie, &[("csrf", &csrf), ("back", "models")]).await.header("location"), "/models#admin-access");
    lab.time.fetch_add(5, Ordering::SeqCst);
    assert_eq!(lab.post("/backups/verify", &cookie, &[("csrf", &csrf)]).await.status, 403);
    assert_eq!(lab.asked.verified.load(Ordering::SeqCst), 1);
    assert!(lab.asked().is_empty());
}

#[tokio::test]
async fn the_playbooks_page_lists_what_is_compiled_and_a_pack_can_only_tighten_it() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.unlocked().await;
    let c = ("csrf", csrf.as_str());
    let page = lab.get("/playbooks", &cookie).await.body;
    let all = spud_response::scenario_playbooks::catalogue();
    assert_eq!(all.len(), 16);
    for playbook in all {
        assert!(page.contains(&format!("id=\"sc-{}\"", playbook.id.code())), "{}", playbook.id.code());
    }
    assert!(page.contains("id=\"custom-pack\"") && page.contains("action=\"/playbooks/preview\"") && page.contains("href=\"/playbooks/export.toml\""));
    // A preview says what would change and keeps nothing.
    let r = lab.post("/playbooks/preview", &cookie, &[c, ("format", "toml"), ("pack", TIGHTER)]).await;
    assert!(r.status == 200 && r.body.contains("Tightened") && r.body.contains("Home lab") && r.body.contains("action=\"/playbooks/apply\""), "{}", r.body);
    inert(&r.body, "the preview");
    // One that loosens is refused with the validator's own reason; so is what is no pack, and one too long.
    let r = lab.post("/playbooks/preview", &cookie, &[c, ("format", "toml"), ("pack", LOOSER)]).await;
    assert!(r.status == 422 && r.body.contains("That pack was refused.") && r.body.contains("severity_floor_lowered"), "{}: {}", r.status, r.body);
    assert_eq!(lab.post("/playbooks/preview", &cookie, &[c, ("format", "json"), ("pack", TIGHTER)]).await.status, 400);
    assert_eq!(lab.post("/playbooks/preview", &cookie, &[c, ("format", "yaml"), ("pack", TIGHTER)]).await.status, 400);
    let long = format!("{TIGHTER}#{}", "x".repeat(crate::playbooks::MAX_PACK_BYTES));
    let r = lab.post("/playbooks/preview", &cookie, &[c, ("format", "toml"), ("pack", &long)]).await;
    assert!(r.status == 413 && r.body.contains("That pack is too large."), "{}", r.status);
    // Longer than any pack's form may be: refused before the guard reads a byte of it.
    let huge = "x".repeat(crate::phone::MAX_PACK_FORM_BYTES + 1);
    assert_eq!(lab.post("/playbooks/preview", &cookie, &[c, ("format", "toml"), ("pack", &huge)]).await.status, 413);
    // And no other form may be as long as a pack's.
    let r = lab.post("/settings/away", &cookie, &[c, ("request_id", &rid(9)), ("state", "on"), ("hours", "1"), ("note", &"x".repeat(17 * 1024))]).await;
    assert_eq!(r.status, 413);
    // A pack whose name could not be asked for is refused when it is previewed, exactly as when
    // it is applied: the preview never offers to apply what would then be refused.
    let odd = TIGHTER.replace("pack_name = \"Home lab\"", "pack_name = \"Home lab (v2)!\"");
    let read = crate::playbooks::preview(crate::playbooks::PackFormat::Toml, odd.as_bytes());
    assert!(read.is_ok_and(|(pack, _)| pack.pack_name == "Home lab (v2)!" && !crate::owner_requests::is_pack_name(&pack.pack_name)), "the validator itself takes the name");
    let r = lab.post("/playbooks/preview", &cookie, &[c, ("format", "toml"), ("pack", &odd)]).await;
    assert!(r.status == 400 && r.body.contains("That could not be used.") && !r.body.contains("action=\"/playbooks/apply\"") && !r.body.contains("(v2)"), "{}: {}", r.status, r.body);
    let r = lab.post("/playbooks/apply", &cookie, &[c, ("request_id", &rid(8)), ("action", "apply"), ("format", "toml"), ("pack", &odd)]).await;
    assert!(r.status == 400 && r.body.contains("That could not be used."), "{}: {}", r.status, r.body);
    assert!(lab.asked().is_empty() && Lab::files(&lab.packs).is_empty());
    // Applying checks it again: a looser one is refused here too, and nothing is kept.
    let (a, b, d) = (rid(1), rid(2), rid(3));
    let r = lab.post("/playbooks/apply", &cookie, &[c, ("request_id", &a), ("action", "apply"), ("format", "toml"), ("pack", LOOSER)]).await;
    assert!(r.status == 422 && r.body.contains("severity_floor_lowered"), "{}", r.body);
    assert!(lab.asked().is_empty() && Lab::files(&lab.packs).is_empty());
    // A tighter one is kept under its digest, owner-only, and asked for by that digest.
    let r = lab.post("/playbooks/apply", &cookie, &[c, ("request_id", &a), ("action", "apply"), ("format", "toml"), ("pack", TIGHTER)]).await;
    assert_eq!((r.status, r.header("location")), (303, "/playbooks#custom-pack"), "{}", r.body);
    let kept = Lab::files(&lab.packs);
    assert_eq!(kept.len(), 1, "{kept:?}");
    let file = lab.packs.join(&kept[0]);
    let sha = hex::encode(Sha256::digest(std::fs::read(&file).unwrap()));
    assert_eq!(kept[0], format!("playbook-{sha}.toml"));
    assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::metadata(&lab.packs).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(lab.newest(), (PLAYBOOK_PACK.to_owned(), Some(OwnerRequest::PlaybookPack(Some((sha.clone(), "Home lab".into()))))));
    let value: serde_json::Value = serde_json::from_str(&lab.asked().last().unwrap().new_value).unwrap();
    assert_eq!(value, serde_json::json!({ "sha256": sha, "pack_name": "Home lab", "enabled": true }));
    // The page shows it, read back from its file and checked again.
    let page = lab.get("/playbooks", &cookie).await.body;
    assert!(page.contains("Home lab") && page.contains("Tightened") && page.contains(&sha[..12]), "{page}");
    // What is exported is the pack in force, without the operator's notes.
    for (uri, kind, name) in [("/playbooks/export.toml", "application/toml", "spudguard-playbooks.toml"), ("/playbooks/export.json", "application/json", "spudguard-playbooks.json")] {
        let r = lab.get(uri, &cookie).await;
        assert_eq!((r.status, r.header("cache-control"), r.header("content-disposition")), (200, "no-store", format!("attachment; filename=\"{name}\"").as_str()), "{uri}");
        assert!(r.header("content-type").starts_with(kind), "{uri}: {}", r.header("content-type"));
        assert!(r.body.contains("Home lab") && r.body.contains("external_brute_force_no_success") && !r.body.contains("private words"), "{uri}: {}", r.body);
        assert_eq!(lab.get(&format!("{uri}?x=1"), &cookie).await.status, 400);
    }
    // A kept file that was changed is not passed off as the compiled set, nor shown as in force.
    std::fs::write(&file, LOOSER).unwrap();
    assert_eq!(lab.get("/playbooks/export.toml", &cookie).await.status, 503);
    assert!(lab.get("/playbooks", &cookie).await.body.contains("playbook_pack_mismatch"));
    // Back to the compiled playbooks alone.
    let r = lab.post("/playbooks/apply", &cookie, &[c, ("request_id", &b), ("action", "clear")]).await;
    assert_eq!((r.status, r.header("location")), (303, "/playbooks#custom-pack"), "{}", r.body);
    assert_eq!(lab.newest(), (PLAYBOOK_PACK.to_owned(), Some(OwnerRequest::PlaybookPack(None))));
    let compiled = lab.get("/playbooks/export.json", &cookie).await;
    assert!(compiled.status == 200 && !compiled.body.contains("scenario_code") && !compiled.body.contains("Home lab"), "{}", compiled.body);
    assert_eq!(lab.post("/playbooks/apply", &cookie, &[c, ("request_id", &d), ("action", "run")]).await.status, 400);
    // A console with nowhere to keep a pack says so, and asks nothing.
    let r = lab.post_to(&lab.bare, "/playbooks/apply", &cookie, &[c, ("request_id", &d), ("action", "apply"), ("format", "toml"), ("pack", TIGHTER)]).await;
    assert!(r.status == 409 && r.body.contains("There is nowhere to keep it."), "{}", r.body);
    assert_eq!(lab.asked().len(), 2);
}

#[tokio::test]
async fn a_provider_sign_in_is_unlocked_budgeted_and_never_shows_a_token() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.unlocked().await;
    let c = ("csrf", csrf.as_str());
    let page = lab.get("/models", &cookie).await.body;
    for shown in ["id=\"provider-sign-in\"", "id=\"provider-openrouter\"", "id=\"provider-github\"", "Connected", "Not connected", "&lt;b&gt;owner&lt;/b&gt;", "action=\"/models/oauth/start\"", "action=\"/models/oauth/disconnect\""] {
        assert!(page.contains(shown), "{shown}");
    }
    assert!(!page.contains("https://") && !page.contains("WDJB-MJHT"));
    // Only a provider the manager names, by its own id.
    assert_eq!(lab.post("/models/oauth/start", &cookie, &[c, ("provider", "nope")]).await.status, 400);
    assert_eq!(lab.post("/models/oauth/start", &cookie, &[c, ("provider", "git hub")]).await.status, 400);
    assert_eq!(lab.post("/models/oauth/start", &cookie, &[c]).await.status, 400);
    assert!(lab.asked.oauth.lock().unwrap().is_empty());
    let r = lab.post("/models/oauth/start", &cookie, &[c, ("provider", "github")]).await;
    assert_eq!((r.status, r.header("location")), (303, "/models#provider-sign-in"), "{}", r.body);
    // The attempt's code and the provider's own page: a link the person follows, nothing fetched.
    let page = lab.get("/models", &cookie).await.body;
    let uri = "https://provider.example/device";
    let path = crate::views::ai_models::sign_in_path(&csrf, "oauth", "github", uri);
    assert!(page.contains("WDJB-MJHT") && page.contains(&format!("href=\"{path}\" rel=\"noopener noreferrer\"")) && page.contains("action=\"/models/oauth/poll\""), "{page}");
    assert_eq!(page.matches("/models/sign-in/").count(), 1);
    assert!(!page.contains("https://"));
    let next = lab.get(&path, &cookie).await;
    assert_eq!((next.status, next.header("location")), (303, uri));
    let wrong = crate::views::ai_models::sign_in_path("another", "oauth", "github", uri);
    assert_eq!(lab.get(&wrong, &cookie).await.status, 404);
    assert_eq!(lab.get(&format!("{path}?next=elsewhere"), &cookie).await.status, 400);
    let demo = crate::bridges::demo::bridges();
    let url = "https://github.com/login/device";
    let attempt = crate::views::ai_models::sign_in_path(&csrf, "studio", "github", url);
    assert_eq!(super::pending_address(&demo, &csrf, &attempt).as_deref(), Some(url));
    assert_eq!(super::pending_address(&demo, "another", &attempt), None);
    // One every five seconds, of all of them together.
    let r = lab.post("/models/oauth/poll", &cookie, &[c, ("provider", "github")]).await;
    assert_eq!((r.status, r.header("retry-after")), (429, "5"));
    lab.time.fetch_add(5, Ordering::SeqCst);
    let r = lab.post("/models/oauth/poll", &cookie, &[c, ("provider", "github")]).await;
    assert!(r.status == 200 && r.body.contains("href=\"/models#provider-sign-in\""), "{}", r.body);
    // Disconnecting is never held back by the budget; what a bridge says back is a code or nothing.
    let r = lab.post("/models/oauth/disconnect", &cookie, &[c, ("provider", "openrouter")]).await;
    assert_eq!((r.status, r.header("location")), (303, "/models#provider-sign-in"));
    let r = lab.post("/models/oauth/disconnect", &cookie, &[c, ("provider", "github")]).await;
    assert!(r.status == 502 && r.body.contains("<code>bridge_failed</code>") && !r.body.contains("Not A Code"), "{}", r.body);
    assert_eq!(*lab.asked.oauth.lock().unwrap(), ["start:github", "poll:github", "disconnect:openrouter", "disconnect:github"]);
    *lab.asked.pending.lock().unwrap() = None;
    assert_eq!(lab.get(&path, &cookie).await.status, 404);
    assert_eq!(lab.audit("admin_provider_sign_in"), 4);
    // A manager that offers none.
    let bare = lab.send_to(&lab.bare, "GET", "/models", &[("cookie", &cookie)], "").await.body;
    assert!(bare.contains("id=\"provider-sign-in\"") && !bare.contains("action=\"/models/oauth/start\""));
    assert_eq!(lab.post_to(&lab.bare, "/models/oauth/start", &cookie, &[c, ("provider", "github")]).await.status, 409);
    assert!(lab.asked().is_empty());
}

#[tokio::test]
async fn line_three_asks_a_second_model_or_an_agent_whose_secret_is_kept_and_never_shown() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.unlocked().await;
    let page = lab.get("/models", &cookie).await.body;
    for shown in ["id=\"line3\"", "Read-only advice", "action=\"/models/line3/apply\"", "formaction=\"/models/line3/test\"", "type=\"password\" name=\"secret\"", "inputmode=\"numeric\""] {
        assert!(page.contains(shown), "{shown}");
    }
    let ids: Vec<String> = (1..=9).map(rid).collect();
    // What cannot be an agent's address, connector or budget is refused, and no secret is kept for it.
    for bad in [
        [("url", "http://hooks.example.test/spud")],
        [("url", "https://user:pw@hooks.example.test/spud")],
        [("url", "https://hooks.example.test/spud?key=1")],
        [("url", "https://hooks.example.test/spud#x")],
        [("url", "javascript:alert(1)")],
        [("url", "https://169.254.169.254/latest/meta-data")],
        [("url", "https://0xa9fea9fe/latest/meta-data")],
        [("url", "https://0.0.0.0/spud")],
        [("url", "https://224.0.0.1/spud")],
        [("url", "https://255.255.255.255/spud")],
        [("url", "https://999.999.999.999/spud")],
        [("url", "https://hooks.example.test:0443/spud")],
        [("connector", "slack")],
        [("auth", "basic")],
        [("per_hour", "0")],
        [("per_hour", "601")],
        [("secret", "short")],
        [("kind", "third_model")],
    ] {
        let mut fields = agent(&csrf, &ids[0], &bad);
        if bad[0].0 != "secret" {
            fields.push(("secret", SECRET));
        }
        let r = lab.post("/models/line3/apply", &cookie, &fields).await;
        assert_eq!(r.status, 400, "{bad:?}: {}", r.body);
        assert!(!r.body.contains(SECRET));
    }
    assert!(lab.asked().is_empty() && Lab::files(&lab.keys).is_empty() && lab.holding(SECRET).is_empty());
    // An agent with its secret: the secret goes to one owner-only file, and only its digest is asked for.
    let r = lab.post("/models/line3/apply", &cookie, &agent(&csrf, &ids[0], &[("secret", SECRET)])).await;
    assert_eq!((r.status, r.header("location")), (303, "/models#line3"), "{}", r.body);
    let sha = hex::encode(Sha256::digest(SECRET.as_bytes()));
    let file = lab.keys.join(format!("line3-{sha}.key"));
    assert_eq!(lab.holding(SECRET), vec![file.clone()]);
    assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::metadata(&lab.keys).unwrap().permissions().mode() & 0o777, 0o700);
    let wanted = ExternalAgent { connector: Connector::Webhook, url: "https://hooks.example.test/spud".into(), auth: AgentAuth::Hmac, secret_sha256: Some(sha.clone()), per_hour: 12 };
    assert_eq!(lab.newest(), (LINE3_AGENT.to_owned(), Some(OwnerRequest::Line3(Line3Target::External(wanted)))));
    assert!(!lab.asked().last().unwrap().new_value.contains(SECRET));
    // The request says in itself that the agent is given no authority to act.
    let value: serde_json::Value = serde_json::from_str(&lab.asked().last().unwrap().new_value).unwrap();
    assert_eq!(value["execution_authority"], "none", "{value}");
    let page = lab.get("/models", &cookie).await.body;
    assert!(page.contains("hooks.example.test") && page.contains(&sha[..12]) && !page.contains(SECRET) && !page.contains(&sha), "{page}");
    // An address that is no machine's own is never tried either: nothing is sent to it.
    for url in ["https://169.254.169.254/latest/meta-data", "https://0.0.0.0/spud", "https://hooks.example.test:0443/spud"] {
        let r = lab.post("/models/line3/test", &cookie, &agent(&csrf, &ids[1], &[("url", url)])).await;
        assert_eq!(r.status, 400, "{url}: {}", r.body);
        lab.time.fetch_add(5, Ordering::SeqCst);
    }
    assert!(lab.asked.probes.lock().unwrap().is_empty());
    assert_eq!(lab.audit("admin_line3_test"), 0);
    // A test of that address uses the kept secret without its being typed again, and shows a
    // status, a time and a code: nothing else a bridge said.
    let r = lab.post("/models/line3/test", &cookie, &agent(&csrf, &ids[1], &[])).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("204") && r.body.contains("37") && !r.body.contains(SECRET) && !r.body.contains("Bearer"), "{}", r.body);
    inert(&r.body, "the test of an agent");
    assert_eq!(*lab.asked.probes.lock().unwrap(), [("webhook".to_owned(), "https://hooks.example.test/spud".to_owned(), "hmac".to_owned(), Some(SECRET.to_owned()))]);
    // The kept secret is for that address alone.
    lab.time.fetch_add(5, Ordering::SeqCst);
    assert_eq!(lab.post("/models/line3/test", &cookie, &agent(&csrf, &ids[1], &[("url", "https://other.example.test/hook")])).await.status, 200);
    assert_eq!(lab.asked.probes.lock().unwrap().last().unwrap().3, None);
    // One every five seconds; a refused test sends nothing and writes nothing.
    let r = lab.post("/models/line3/test", &cookie, &agent(&csrf, &ids[1], &[])).await;
    assert_eq!((r.status, r.header("retry-after")), (429, "5"));
    assert_eq!((lab.asked.probes.lock().unwrap().len(), lab.audit("admin_line3_test")), (2, 2));
    // The same address with another budget keeps its secret; a second model drops the agent.
    let r = lab.post("/models/line3/apply", &cookie, &agent(&csrf, &ids[2], &[("per_hour", "60")])).await;
    assert_eq!(r.status, 303, "{}", r.body);
    assert!(matches!(lab.newest().1, Some(OwnerRequest::Line3(Line3Target::External(ExternalAgent { per_hour: 60, secret_sha256: Some(s), .. }))) if s == sha));
    let r = lab.post("/models/line3/apply", &cookie, &[("csrf", &csrf), ("request_id", &ids[3]), ("kind", "second_model")]).await;
    assert_eq!((r.status, r.header("location")), (303, "/models#line3"), "{}", r.body);
    assert_eq!(lab.newest(), (LINE3_AGENT.to_owned(), Some(OwnerRequest::Line3(Line3Target::SecondModel))));
    // A request that is not asked keeps no new secret either.
    let other = "whsec-another-fedcba9876543210";
    let r = lab.post("/models/line3/apply", &cookie, &agent(&csrf, &ids[3], &[("secret", other)])).await;
    assert_eq!(r.status, 409, "the id of another request: {}", r.body);
    assert!(lab.holding(other).is_empty());
    assert_eq!(lab.asked().len(), 3);
    // With nowhere to keep a secret, none is taken.
    let bare = lab.send_to(&lab.bare, "GET", "/models", &[("cookie", &cookie)], "").await.body;
    assert!(!bare.contains("name=\"secret\"") && !bare.contains("formaction=\"/models/line3/test\""));
    let r = lab.post_to(&lab.bare, "/models/line3/apply", &cookie, &agent(&csrf, &ids[4], &[("secret", other)])).await;
    assert!(r.status == 409 && r.body.contains("There is nowhere to keep it."), "{}", r.body);
    assert!(lab.holding(other).is_empty());
    // An agent with no secret typed and none kept for its address: never asked for, by either
    // signing, since the manager could not sign a call to it.
    for auth in ["hmac", "bearer"] {
        let r = lab.post("/models/line3/apply", &cookie, &agent(&csrf, &ids[5], &[("url", "https://other.example.test/hook"), ("auth", auth)])).await;
        assert!(r.status == 400 && r.body.contains("The agent needs its secret."), "{auth}: {}", r.body);
    }
    assert_eq!(lab.asked().len(), 3);
    assert_eq!(lab.audit("admin_owner_request"), 3);
}

/// Line 3's card of the AI and models page, whole.
fn line3_card_of(page: &str) -> &str {
    let at = page.find("id=\"line3\"").expect("line 3's card");
    let start = page[..at].rfind("<section").expect("its section");
    let end = at + page[at..].find("</section>").expect("its end");
    &page[start..end]
}

/// Astra R1 of Wave 33, P3 #2: a loopback SSH tunnel's address is drawn without its scheme, in
/// the "Address" line and in the form's field, so no page carries a plain `http` address; it may
/// be typed back that way (or whole) and is asked for as `http://127.0.0.1:<port><path>`.
#[tokio::test]
async fn a_loopback_agent_address_is_drawn_without_its_scheme_and_taken_back_either_way() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.unlocked().await;
    let ids: Vec<String> = (1..=4).map(rid).collect();
    let tunnel = "127.0.0.1:18787/api/plugins/spudguard-line3/escalate";
    let whole = ["http", "://", tunnel].concat();
    let r = lab.post("/models/line3/apply", &cookie, &agent(&csrf, &ids[0], &[("url", tunnel), ("secret", SECRET)])).await;
    assert_eq!((r.status, r.header("location")), (303, "/models#line3"), "{}", r.body);
    let sha = hex::encode(Sha256::digest(SECRET.as_bytes()));
    let wanted = |per_hour| ExternalAgent { connector: Connector::Webhook, url: whole.clone(), auth: AgentAuth::Hmac, secret_sha256: Some(sha.clone()), per_hour };
    assert_eq!(lab.newest(), (LINE3_AGENT.to_owned(), Some(OwnerRequest::Line3(Line3Target::External(wanted(12))))));
    let page = lab.get("/models", &cookie).await.body;
    // The agent's address never appears with its scheme anywhere on the page, and Line 3's card
    // carries no plain `http` address at all. (The front line's model endpoint, a field of its
    // own, is drawn as configured.)
    assert!(!page.contains(&whole), "{page}");
    let card = line3_card_of(&page);
    assert!(!card.contains("http://"), "{card}");
    assert!(card.contains(&format!("<code>{tunnel} (loopback HTTP tunnel)</code>")), "{card}");
    assert!(card.contains(&format!("name=\"url\" value=\"{tunnel}\"")), "{card}");
    // Typed whole, it is taken as well; the page still draws it without the scheme.
    let r = lab.post("/models/line3/apply", &cookie, &agent(&csrf, &ids[1], &[("url", &whole), ("per_hour", "20")])).await;
    assert_eq!(r.status, 303, "{}", r.body);
    assert_eq!(lab.newest(), (LINE3_AGENT.to_owned(), Some(OwnerRequest::Line3(Line3Target::External(wanted(20))))));
    let page = lab.get("/models", &cookie).await.body;
    assert!(!page.contains(&whole) && !line3_card_of(&page).contains("http://"), "{page}");
    // Without a port, with another loopback address, or with the address as user information
    // before another host: refused as before.
    let as_user = ["127.0.0.1:18787", "@", "evil.example/escalate"].concat();
    for bad in ["127.0.0.1/escalate", "127.0.0.2:18787/escalate", as_user.as_str(), "localhost:18787/escalate"] {
        let r = lab.post("/models/line3/apply", &cookie, &agent(&csrf, &ids[2], &[("url", bad)])).await;
        assert_eq!(r.status, 400, "{bad}: {}", r.body);
    }
    assert_eq!(crate::owner_requests::display_agent_url("https://hooks.example.test/spud"), "https://hooks.example.test/spud");
    assert_eq!(crate::owner_requests::agent_url_field("https://hooks.example.test/spud"), "https://hooks.example.test/spud");
    assert_eq!(crate::owner_requests::agent_url_from_form(tunnel), whole);
}

#[tokio::test]
async fn a_request_the_manager_refused_is_not_the_old_value_of_the_next() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.unlocked().await;
    let c = ("csrf", csrf.as_str());
    let ids: Vec<String> = (1..=9).map(rid).collect();
    let night = |id: &str| [c, ("request_id", id), ("state", "on"), ("start", "22:00"), ("end", "07:00"), ("wake_on_high", "on")].map(|(k, v)| (k, v.to_owned()));
    let post = |fields: Vec<(&'static str, String)>| {
        let lab = &lab;
        let cookie = cookie.clone();
        async move {
            let fields: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
            lab.post("/settings/quiet-hours", &cookie, &fields).await
        }
    };
    let same = |r: &Reply| r.status == 400 && r.body.contains("Nothing to change.");
    // A manager that does not say what is in force: the same asked again is nothing to change.
    assert_eq!(post(night(&ids[0]).to_vec()).await.status, 303);
    assert!(same(&post(night(&ids[1]).to_vec()).await));
    // The manager says nothing is in force (it refused that one, its switch off): the same asked
    // again, once the switch is on, is a new request whose old value is nothing.
    lab.in_force(&[]);
    assert_eq!(post(night(&ids[1]).to_vec()).await.status, 303);
    let all = lab.asked();
    assert_eq!(all.len(), 2);
    assert_eq!((all[1].old_value.as_str(), &all[1].new_value), (crate::changes::NOT_SET, &all[0].new_value));
    // In force: its code is the old value of the next, and the same again is nothing to change.
    let code = all[1].new_value.clone();
    lab.in_force(&[(QUIET_HOURS, &code)]);
    assert!(same(&post(night(&ids[2]).to_vec()).await));
    let off = |id: &str| vec![c, ("request_id", id), ("state", "off")].into_iter().map(|(k, v)| (k, v.to_owned())).collect::<Vec<_>>();
    assert_eq!(post(off(&ids[2])).await.status, 303);
    let newest = lab.asked().pop().unwrap();
    assert_eq!((newest.old_value, newest.new_value.as_str()), (code.clone(), r#"{"on":false}"#));
    // Off with nothing in force is nothing to change.
    lab.in_force(&[]);
    assert!(same(&post(off(&ids[3])).await));
    // A code the console never writes is not taken for what is in force: what was asked last is.
    lab.in_force(&[(QUIET_HOURS, r#"{"on":true}"#)]);
    assert_eq!(post(night(&ids[3]).to_vec()).await.status, 303);
    let newest = lab.asked().pop().unwrap();
    assert_eq!((newest.old_value.as_str(), newest.new_value), (r#"{"on":false}"#, code));
    assert_eq!(lab.asked().len(), 4);
}

#[tokio::test]
async fn a_slow_agent_takes_no_page_s_place_and_one_is_tried_at_a_time() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.unlocked().await;
    let (go, gate) = std::sync::mpsc::channel::<()>();
    *lab.asked.gate.lock().unwrap() = Some(gate);
    let id = rid(1);
    let fields = agent(&csrf, &id, &[("secret", SECRET)]);
    let meanwhile = async {
        let began = std::time::Instant::now();
        while lab.asked.probes.lock().unwrap().is_empty() && began.elapsed().as_secs() < 10 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        // The pages' places are all free, and everything goes on.
        assert_eq!(lab.reads.available_permits(), super::super::MAX_BLOCKING_READ_JOBS);
        for uri in ["/", "/models", "/playbooks"] {
            assert_eq!(lab.get(uri, &cookie).await.status, 200, "{uri}");
        }
        // Whatever else reaches outside the console waits its turn, and says so.
        lab.time.fetch_add(5, Ordering::SeqCst);
        for (path, more) in [("/models/line3/test", fields.clone()), ("/models/oauth/poll", vec![("csrf", csrf.as_str()), ("provider", "github")]), ("/settings/notify-test", vec![("csrf", csrf.as_str())])] {
            let r = lab.post(path, &cookie, &more).await;
            assert!(r.status == 503 && r.body.contains("Nothing was sent."), "{path} {}: {}", r.status, r.body);
        }
        drop(go);
    };
    let (slow, ()) = tokio::join!(lab.post("/models/line3/test", &cookie, &fields), meanwhile);
    assert_eq!(slow.status, 200, "{}", slow.body);
    // A typed secret is used for the test and kept nowhere.
    assert_eq!(lab.asked.probes.lock().unwrap().len(), 1);
    assert!(lab.holding(SECRET).is_empty() && lab.asked().is_empty());
    assert_eq!((lab.asked.notified.load(Ordering::SeqCst), lab.asked.oauth.lock().unwrap().len()), (0, 0));
}

#[tokio::test]
async fn the_models_page_hosts_the_unlock_and_the_old_forms_come_back_to_it() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.sign_in().await;
    let page = lab.get("/models", &cookie).await.body;
    for shown in ["id=\"admin-access\"", "id=\"model-control\"", "id=\"model-slot-front\"", "id=\"ai-review\"", "Hybrid Line 1 Guard", "Scenario Playbooks Shadow", "Hourly AI budget", "name=\"back\" value=\"models\""] {
        assert!(page.contains(shown), "{shown}");
    }
    assert!(page.contains("action=\"/settings/unlock\"") && !page.contains("action=\"/settings/models/apply\""));
    // Wave 33: a slot's hourly calls read "20 calls an hour", once, not "an hour an hour".
    assert!(page.contains(" \u{b7} 20 calls an hour</p>") && !page.contains("an hour an hour"), "{page}");
    // Only this page or Settings can be where a form came from.
    let r = lab.post("/settings/unlock", &cookie, &[("csrf", &csrf), ("method", "admin_key"), ("key", KEY), ("back", "//evil.example")]).await;
    assert_eq!(r.status, 400);
    let r = lab.post("/settings/unlock", &cookie, &[("csrf", &csrf), ("method", "admin_key"), ("key", KEY), ("back", "models")]).await;
    assert_eq!((r.status, r.header("location")), (303, "/models#admin-access"));
    let page = lab.get("/models", &cookie).await.body;
    assert!(page.contains("action=\"/settings/models/apply\"") && page.contains("formaction=\"/settings/models/test\"") && page.contains("Use this server") && page.contains("Other server"));
    // Without a word of where it came from, a form comes back to Settings as before.
    let r = lab.post("/settings/lock", &cookie, &[("csrf", &csrf)]).await;
    assert_eq!((r.status, r.header("location")), (303, "/settings#admin-access"));
    // A console without admin settings says that nothing can be changed, and has no form for it.
    let plain = lab.send_to(&lab.plain, "GET", "/models", &[("cookie", &cookie)], "").await.body;
    assert!(plain.contains("Admin settings are not set up on this console") && !plain.contains("action=\"/settings/unlock\""));
}

#[tokio::test]
async fn the_demo_shows_every_new_part_as_a_sample_with_nothing_to_press() {
    let api = Api {
        config: Arc::new(Default::default()),
        cases: Arc::new(crate::fixtures::FixtureCaseStore::demo()),
        telemetry: Arc::new(crate::telemetry::NoFeeds),
        clock: Arc::new(|| NOW as f64),
    };
    let app = router_with_views(api, token(), HOST.parse().unwrap(), CasePageMode::OfflineSnapshot, crate::fixtures::demo_views()).unwrap();
    let lab = Lab::new();
    let auth = format!("Bearer {}", token());
    let headers = [("authorization", auth.as_str()), ("origin", ORIGIN), ("content-type", FORM)];
    let shown: [(&str, &[&str]); 8] = [
        ("/", &["class=\"hero\"", "class=\"grid kpis\"", "AI calls", "Connections", "Sensors", "Alerts"]),
        ("/machines", &["id=\"add-sensor\"", "spudctl fleet add", "What the marks mean", "Target: 32 MB, half a core", "class=\"mm\"", "id=\"black-boxes\"", "<meter ", "Pull random black box for inspection",
            "Per-Sensor Budgets", "Fleet Defaults", "Custom Override", "4864 MiB / 5120 MiB", "1920 MiB / 10240 MiB",
            "128 MB target · 160 MB ceiling", "0.04 cores / 1.5 cores", "[blackbox]", "max_bytes = 10737418240", "MemoryHigh=128000000"]),
        ("/network", &["Connections, hour by hour", "By type", "The network report is not set up."]),
        ("/models", &["id=\"admin-access\"", "id=\"model-control\"", "id=\"provider-studio\"", "38 providers", "OpenRouter", "GitHub Models", "Custom OAuth / OIDC", "id=\"line3\"", "Read-only advice", "A sample of the page."]),
        ("/playbooks", &["id=\"custom-pack\"", "Sample pack", "Tightened by the pack", "Switched off by the pack", "id=\"sc-external_brute_force_no_success\""]),
        ("/brief", &["id=\"backup-confidence\"", "Quiet-day random inspection receipt"]),
        ("/settings", &["id=\"away\"", "id=\"quiet-hours\"", "can never be silenced", "Program Host Power &amp; Multi-Threading",
            "4 workers", "multi-threaded", "Balanced", "Fixed 4", "64 MiB (65536 KiB)", "SPUDD_WORKER_THREADS=4", "Fleet Sensor Defaults"]),
        ("/backups", &["id=\"backup-confidence\"", "What the levels mean"]),
    ];
    for (uri, words) in shown {
        let r = lab.send_to(&app, "GET", uri, &headers, "").await;
        assert_eq!(r.status, 200, "{uri}: {}", r.body);
        guarded(&r, uri);
        inert(&r.body, uri);
        for word in words {
            assert!(r.body.contains(word), "{word} in {uri}");
        }
        for never in ["method=\"post\"", "type=\"password\"", "name=\"csrf\"", "<textarea", "http://", "https://"] {
            assert!(!r.body.contains(never), "{never} in {uri}");
        }
    }
    for path in new_paths() {
        let r = lab.send_to(&app, "POST", &path, &headers, "csrf=x").await;
        assert_eq!((r.status, r.body.as_str()), (403, "csrf_required"), "{path}");
    }
    // Provider examples are inert too, including a sample sign-in already under way.
    for id in ["github", "chatgpt", "custom-oauth"] {
        let r = lab.send_to(&app, "GET", &format!("/models?provider={id}"), &headers, "").await;
        assert_eq!(r.status, 200);
        assert!(!r.body.contains("https://") && !r.body.contains("http://"));
        assert!(r.body.contains("TOKEN-ENDPOINT") && r.body.contains("API-BASE-ENDPOINT"));
    }
    // Its files to keep are the sample's.
    let r = lab.send_to(&app, "GET", "/playbooks/export.json", &headers, "").await;
    assert!(r.status == 200 && r.body.contains("Sample pack") && r.header("content-disposition").starts_with("attachment"), "{}", r.body);
}

// ------------------------------------------------------------------ Wave 29A: H1 and M2

/// H1: the folder of model keys named in the console's settings is no permission of its own. A
/// site that allows neither playbook packs nor the line 3 agent gives the console no folder for
/// either, and nothing is kept in the folder of model keys, whatever the form says.
#[tokio::test]
async fn the_folder_of_model_keys_alone_keeps_no_pack_and_no_agent_secret() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.unlocked().await;
    let c = ("csrf", csrf.as_str());
    // As `ui_bridges` wires a console whose site says `allow_playbook_packs = false` and
    // `allow_line3_agent = false`: the console still names `model_keys_dir`.
    let fake = Arc::new(Fake(lab.asked.clone()));
    let closed = lab.router_with(UiBridges { agent_link: Some(fake), ..UiBridges::default() });
    let other = "whsec-not-to-be-kept-0123456789";
    let r = lab.post_to(&closed, "/playbooks/apply", &cookie, &[c, ("request_id", &rid(1)), ("action", "apply"), ("format", "toml"), ("pack", TIGHTER)]).await;
    assert!(r.status == 409 && r.body.contains("There is nowhere to keep it."), "{}", r.body);
    let r = lab.post_to(&closed, "/models/line3/apply", &cookie, &agent(&csrf, &rid(2), &[("secret", other)])).await;
    assert!(r.status == 409 && r.body.contains("There is nowhere to keep it."), "{}", r.body);
    // A test of the agent reads no kept secret from the folder of model keys either.
    let r = lab.post_to(&closed, "/models/line3/test", &cookie, &agent(&csrf, &rid(3), &[])).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(lab.asked.probes.lock().unwrap().last().map(|p| p.3.clone()), Some(None));
    // The pages offer neither.
    let models = lab.send_to(&closed, "GET", "/models", &[("cookie", &cookie)], "").await.body;
    assert!(!models.contains("name=\"secret\""), "no secret field");
    assert!(lab.asked().is_empty() && Lab::files(&lab.keys).is_empty() && Lab::files(&lab.packs).is_empty());
    assert!(lab.holding(other).is_empty() && lab.holding("Home lab").is_empty());
}

/// H1: when the manager starts on another site, every bridge of the console is cleared before the
/// next form is handled: no pack or secret is kept, and the sheet for a sensor no longer names the
/// gateway or its key pin.
#[tokio::test]
async fn a_site_change_clears_the_folders_and_the_gateway_before_the_next_form() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.unlocked().await;
    let c = ("csrf", csrf.as_str());
    let current = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let fake = Arc::new(Fake(lab.asked.clone()));
    let seen = current.clone();
    let wired = lab.router_with(UiBridges {
        site_current: Some(Arc::new(move || seen.load(Ordering::SeqCst))),
        agent_link: Some(fake),
        sensor_gateway: Some(SensorGateway { host: "gateway.example.test".into(), port: 8443, key_sha256: PIN.into() }),
        playbooks_dir: Some(lab.packs.clone()),
        line3_secrets_dir: Some(lab.keys.clone()),
        ..UiBridges::default()
    });
    // Before the change: the sheet names the gateway.
    let sheet = [c, ("add_arch", "x86_64"), ("add_host", "nas-2")];
    let r = lab.post_to(&wired, "/machines/sensor-sheet", &cookie, &sheet).await;
    assert!(r.status == 200 && r.body.contains("gateway.example.test") && r.body.contains(PIN), "{}", r.body);
    // The manager now runs another site.
    current.store(false, Ordering::SeqCst);
    let r = lab.post_to(&wired, "/machines/sensor-sheet", &cookie, &sheet).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(!r.body.contains("gateway.example.test") && !r.body.contains(PIN), "{}", r.body);
    assert!(r.body.contains(&maud::html! { (crate::qol::GATEWAY_PLACEHOLDER) }.into_string()), "{}", r.body);
    let other = "whsec-after-the-site-changed-0123";
    let r = lab.post_to(&wired, "/playbooks/apply", &cookie, &[c, ("request_id", &rid(1)), ("action", "apply"), ("format", "toml"), ("pack", TIGHTER)]).await;
    assert!(r.status == 409 && r.body.contains("There is nowhere to keep it."), "{}", r.body);
    let r = lab.post_to(&wired, "/models/line3/apply", &cookie, &agent(&csrf, &rid(2), &[("secret", other)])).await;
    assert!(r.status == 409 && r.body.contains("There is nowhere to keep it."), "{}", r.body);
    // Pages are cleared the same way: the Playbooks page offers no folder, its export no pack.
    let page = lab.send_to(&wired, "GET", "/playbooks", &[("cookie", &cookie)], "").await.body;
    assert!(page.contains("No owner-only folder is set up on this console to keep a pack in"), "{page}");
    assert!(lab.asked().is_empty() && Lab::files(&lab.keys).is_empty() && Lab::files(&lab.packs).is_empty());
    assert!(lab.holding(other).is_empty() && lab.asked.probes.lock().unwrap().is_empty());
}

/// The demo's studio, counting how often its tiles were read and a check was asked.
struct CountingStudio {
    tiles: AtomicU64,
    verified: AtomicU64,
}

impl crate::bridges::ProviderStudioUiBridge for CountingStudio {
    fn tiles(&self) -> Vec<crate::bridges::ProviderTile> {
        self.tiles.fetch_add(1, Ordering::SeqCst);
        crate::bridges::demo::Studio.tiles()
    }
    fn begin_sign_in(&self, p: &str) -> Result<crate::bridges::StudioPending, BridgeError> {
        crate::bridges::demo::Studio.begin_sign_in(p)
    }
    fn finish_paste(&self, p: &str, pasted: &str) -> Result<OAuthPoll, BridgeError> {
        crate::bridges::demo::Studio.finish_paste(p, pasted)
    }
    fn poll(&self, p: &str) -> Result<OAuthPoll, BridgeError> {
        crate::bridges::demo::Studio.poll(p)
    }
    fn cancel(&self, p: &str) -> Result<(), BridgeError> {
        crate::bridges::demo::Studio.cancel(p)
    }
    fn verify(&self, _p: &str, _key: Option<&crate::bridges::StudioKey>) -> Result<crate::bridges::StudioVerify, BridgeError> {
        self.verified.fetch_add(1, Ordering::SeqCst);
        Ok(crate::bridges::StudioVerify { outcome: "verified".into(), latency_ms: Some(5), models: Some(1) })
    }
    fn refresh_models(&self, p: &str) -> Result<crate::bridges::StudioModels, BridgeError> {
        crate::bridges::demo::Studio.refresh_models(p)
    }
    fn vercel_teams(&self) -> Result<Vec<crate::bridges::StudioTeam>, BridgeError> {
        crate::bridges::demo::Studio.vercel_teams()
    }
    fn clamp_effort(&self, p: &str, wanted: &str) -> String {
        crate::bridges::demo::Studio.clamp_effort(p, wanted)
    }
}

/// M2: a check in the provider studio proves the session, its token and the unlock before the
/// bridge is asked for anything, its list of providers included.
#[tokio::test]
async fn a_studio_check_reads_nothing_of_the_bridge_before_the_unlock() {
    let lab = Lab::new();
    let studio = Arc::new(CountingStudio { tiles: AtomicU64::new(0), verified: AtomicU64::new(0) });
    let wired = lab.router_with(UiBridges { studio: Some(studio.clone()), ..UiBridges::default() });
    let fields = |csrf: &'static str| vec![("csrf", csrf), ("provider", "qwen"), ("with", "key"), ("key", SECRET), ("endpoint", "dashscope-intl.aliyuncs.com")];
    // Signed out.
    let r = lab.post_to(&wired, "/models/studio/verify", "", &fields("x")).await;
    assert_ne!(r.status, 200, "{}", r.body);
    // Signed in, locked, with its token.
    let (cookie, csrf) = lab.sign_in().await;
    let csrf: &'static str = Box::leak(csrf.into_boxed_str());
    let r = lab.post_to(&wired, "/models/studio/verify", &cookie, &fields(csrf)).await;
    assert!(r.status == 403 && r.body.contains("Admin settings are locked."), "{}", r.body);
    // Unlocked, with a token that is not its own.
    let r = lab.post("/settings/unlock", &cookie, &[("csrf", csrf), ("method", "admin_key"), ("key", KEY), ("back", "models")]).await;
    assert_eq!(r.status, 303, "{}", r.body);
    let r = lab.post_to(&wired, "/models/studio/verify", &cookie, &fields("not-the-token")).await;
    assert_eq!(r.status, 403, "{}", r.body);
    // A field the provider does not have is refused before the bridge is asked too.
    let mut extra = fields(csrf);
    extra.push(("base_url", "https://model.example.test/v1"));
    assert_eq!(lab.post_to(&wired, "/models/studio/verify", &cookie, &extra).await.status, 400);
    assert_eq!((studio.tiles.load(Ordering::SeqCst), studio.verified.load(Ordering::SeqCst)), (0, 0), "the bridge was asked before the unlock");
    assert_eq!(lab.audit("admin_provider_studio"), 0);
    // Unlocked, with its token and the provider's own field: now the bridge is asked.
    let r = lab.post_to(&wired, "/models/studio/verify", &cookie, &fields(csrf)).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!((studio.tiles.load(Ordering::SeqCst), studio.verified.load(Ordering::SeqCst)), (1, 1));
    assert!(!r.body.contains(SECRET) && lab.holding(SECRET).is_empty());
}

#[tokio::test]
async fn studio_save_app_rejects_client_secret_and_callback_requires_unlock_and_csrf_post() {
    struct SaveAndCallbackStudio {
        saved: Mutex<Vec<crate::bridges::StudioOAuthApp>>,
    }
    impl crate::bridges::ProviderStudioUiBridge for SaveAndCallbackStudio {
        fn tiles(&self) -> Vec<crate::bridges::ProviderTile> { crate::bridges::demo::Studio.tiles() }
        fn save_app(&self, app: &crate::bridges::StudioOAuthApp) -> Result<(), BridgeError> {
            self.saved.lock().unwrap().push(app.clone());
            Ok(())
        }
        fn match_callback(&self, query: &str) -> Option<String> {
            if query.contains("state=matched-state") {
                Some("chatgpt".to_owned())
            } else if query.contains("state=custom-oidc-state") {
                Some("company-oidc".to_owned())
            } else {
                None
            }
        }
        fn begin_sign_in(&self, p: &str) -> Result<crate::bridges::StudioPending, BridgeError> { crate::bridges::demo::Studio.begin_sign_in(p) }
        fn finish_paste(&self, p: &str, pasted: &str) -> Result<OAuthPoll, BridgeError> { crate::bridges::demo::Studio.finish_paste(p, pasted) }
        fn poll(&self, p: &str) -> Result<OAuthPoll, BridgeError> { crate::bridges::demo::Studio.poll(p) }
        fn cancel(&self, p: &str) -> Result<(), BridgeError> { crate::bridges::demo::Studio.cancel(p) }
        fn verify(&self, p: &str, key: Option<&crate::bridges::StudioKey>) -> Result<crate::bridges::StudioVerify, BridgeError> { crate::bridges::demo::Studio.verify(p, key) }
        fn refresh_models(&self, p: &str) -> Result<crate::bridges::StudioModels, BridgeError> { crate::bridges::demo::Studio.refresh_models(p) }
        fn vercel_teams(&self) -> Result<Vec<crate::bridges::StudioTeam>, BridgeError> { crate::bridges::demo::Studio.vercel_teams() }
        fn clamp_effort(&self, p: &str, wanted: &str) -> String { crate::bridges::demo::Studio.clamp_effort(p, wanted) }
    }
    let lab = Lab::new();
    let studio = Arc::new(SaveAndCallbackStudio { saved: Mutex::new(Vec::new()) });
    let wired = lab.router_with(UiBridges { studio: Some(studio.clone()), ..UiBridges::default() });
    // Unauthenticated / cross-site SameSite=Strict callback MUST NOT leak code or state into /sign-in?back=...
    let anon_cb = lab.send_to(&wired, "GET", "/models/studio/callback?code=SECRET_CODE&state=SECRET_STATE", &[], "").await;
    assert_eq!(anon_cb.status, 303);
    assert_eq!(anon_cb.header("location"), "/sign-in?back=%2Fmodels");
    assert!(!anon_cb.header("location").contains("SECRET_CODE") && !anon_cb.header("location").contains("SECRET_STATE"));
    assert_eq!(crate::phone::back_target(Some("/models/studio/callback?code=SECRET_CODE&state=SECRET_STATE")), "/");
    let (cookie, csrf) = lab.sign_in().await;
    // Locked callback is refused (403).
    let locked_cb = lab.get_from(&wired, "/models/studio/callback?code=abc&state=matched-state", &cookie).await;
    assert_eq!(locked_cb.status, 403);
    // Unlock admin.
    assert_eq!(lab.post("/settings/unlock", &cookie, &[("csrf", &csrf), ("method", "admin_key"), ("key", KEY), ("back", "models")]).await.status, 303);
    // Any form carrying client_secret is refused as a bad form (400).
    let bad = lab.post_to(&wired, "/models/studio/save-app", &cookie, &[("csrf", &csrf), ("provider", "chatgpt"), ("client_id", "oaiapp_1"), ("client_secret", "never")]).await;
    assert_eq!(bad.status, 400);
    // Non-custom presets refuse api_base override, and custom_id cannot collide with built-in/catalog ids.
    let hijack = lab.post_to(&wired, "/models/studio/save-app", &cookie, &[("csrf", &csrf), ("provider", "github"), ("client_id", "gh_1"), ("api_base", "https://attacker.example/v1")]).await;
    assert_eq!(hijack.status, 400);
    for reserved in ["github_device", "openrouter_pkce", "chatgpt", "github", "custom-oauth"] {
        let collide = lab.post_to(&wired, "/models/studio/save-app", &cookie, &[("csrf", &csrf), ("provider", "custom-oauth"), ("custom_id", reserved), ("client_id", "cid_1")]).await;
        assert_eq!(collide.status, 400, "reserved custom_id {reserved}");
    }
    assert!(studio.saved.lock().unwrap().is_empty());
    // Valid save-app succeeds and records public client_id only.
    let ok = lab.post_to(&wired, "/models/studio/save-app", &cookie, &[("csrf", &csrf), ("provider", "chatgpt"), ("client_id", "oaiapp_1"), ("flow", "pkce")]).await;
    assert_eq!(ok.status, 200, "{}", ok.body);
    assert!(ok.body.contains("OAuth app saved."));
    assert_eq!(studio.saved.lock().unwrap().len(), 1);
    assert_eq!(studio.saved.lock().unwrap()[0].provider, "chatgpt");
    // Unmatched state on callback returns 404.
    let miss = lab.get_from(&wired, "/models/studio/callback?code=abc&state=wrong", &cookie).await;
    assert_eq!(miss.status, 404);
    // Matched state on callback renders CSRF POST confirmation form (no GET mutation).
    let hit = lab.get_from(&wired, "/models/studio/callback?code=abc&state=matched-state&client_id=oaiapp_1", &cookie).await;
    assert_eq!(hit.status, 200, "{}", hit.body);
    assert!(hit.body.contains("action=\"/models/studio/paste\"") && hit.body.contains("name=\"csrf\"") && hit.body.contains("name=\"provider\" value=\"chatgpt\""), "{}", hit.body);
    assert!(hit.body.contains("href=\"/models?provider=chatgpt#provider-drawer\""), "{}", hit.body);
    // Custom hyphenated OIDC callback links Cancel back to custom-oauth drawer.
    let custom_hit = lab.get_from(&wired, "/models/studio/callback?code=abc&state=custom-oidc-state", &cookie).await;
    assert_eq!(custom_hit.status, 200, "{}", custom_hit.body);
    assert!(custom_hit.body.contains("href=\"/models?provider=custom-oauth#provider-drawer\""), "{}", custom_hit.body);
}

// ------------------------------------------------------------------ Wave 30A

/// A black-box bridge that records what it was asked and answers with made-up, harmless data.
#[derive(Default)]
struct Boxes {
    listed: AtomicU64,
    pulls: Mutex<Vec<crate::bridges::BlackboxPullRequest>>,
    searches: Mutex<Vec<crate::bridges::BlackboxSearchQuery>>,
}

struct BoxBridge(Arc<Boxes>);

/// The made-up sensor the bridge names (a device of the demo's health record).
fn boxed_device() -> String {
    "ab".repeat(32)
}

impl crate::bridges::BlackboxAuditUiBridge for BoxBridge {
    fn spot_audit(&self) -> Result<crate::bridges::SpotAuditReceipt, BridgeError> {
        Err(BridgeError("sample_data"))
    }
    fn list_boxes(&self) -> Result<Vec<crate::bridges::BlackboxMachine>, BridgeError> {
        self.0.listed.fetch_add(1, Ordering::SeqCst);
        Ok(vec![crate::bridges::BlackboxMachine { device: boxed_device(), label: Some("nas-1.example".into()), ..Default::default() }])
    }
    fn pull_device(&self, req: &crate::bridges::BlackboxPullRequest) -> Result<crate::bridges::SpotAuditReceipt, BridgeError> {
        self.0.pulls.lock().unwrap().push(req.clone());
        Ok(crate::bridges::SpotAuditReceipt { audit_id: "audit-0001".into(), pull_id: "pull-0a1b2c".into(), machine: "nas-1.example".into(), expires_in_secs: 1_800, eligible: 1 })
    }
    fn search_pulled(&self, query: &crate::bridges::BlackboxSearchQuery) -> Result<crate::bridges::BlackboxSearchPage, BridgeError> {
        self.0.searches.lock().unwrap().push(query.clone());
        Ok(crate::bridges::BlackboxSearchPage {
            machines: self.list_boxes()?,
            recent_pulls: vec![crate::bridges::BlackboxPullSummary {
                pull_id: "pull-0a1b2c".into(),
                device: boxed_device(),
                label: Some("nas-1.example".into()),
                state: "completed".into(),
                shipped_records: 2,
                shipped_bytes: 2_048,
                audit_status: Some("clean".into()),
                chain_ok: Some(true),
                findings_count: Some(0),
                ..Default::default()
            }],
            rows: vec![crate::bridges::BlackboxRecordRow {
                id: 1,
                received_ms: NOW * 1000,
                device: boxed_device(),
                label: Some("nas-1.example".into()),
                pull_id: "pull-0a1b2c".into(),
                original_event_id: "evt-1".into(),
                source: "journal".into(),
                kind: "journal".into(),
                summary: "message=<script>alert(1)</script> Accepted publickey".into(),
            }],
            total_scanned: 2,
            total_matched: 1,
            scan_capped: false,
            has_more: false,
        })
    }
}

impl Lab {
    /// The lab's console with the black-box bridge of `boxes` alone.
    fn boxed(&self, boxes: &Arc<Boxes>) -> Router {
        self.router_with(UiBridges { blackbox_audit: Some(Arc::new(BoxBridge(boxes.clone()))), ..UiBridges::default() })
    }
}

/// Owner, 2026-12-12: "the black boxes in the ui/ux also need the device or vm name". A
/// signed-in session that has not unlocked admin sees the site's name of each black box's machine
/// on the Machines page (each meter and the newest inspection) and on the Brief, escaped, and
/// still nothing to pull, no link to pulled records and nothing read of the bridge.
#[tokio::test]
async fn a_locked_session_sees_each_black_boxs_machine_by_name_on_machines_and_the_brief() {
    let lab = Lab::new();
    let boxes = Arc::new(Boxes::default());
    let app = lab.boxed(&boxes);
    let (cookie, _) = lab.sign_in().await;
    let get = |uri: &'static str| {
        let (app, cookie) = (app.clone(), cookie.clone());
        let lab = &lab;
        async move { lab.send_to(&app, "GET", uri, &[("cookie", &cookie)], "").await }
    };
    let r = get("/machines").await;
    assert_eq!(r.status, 200, "{}", r.body);
    inert(&r.body, "/machines");
    let after = r.body.split("id=\"black-boxes\"").nth(1).expect("the black boxes' card");
    let cards = after.split("</section>").next().unwrap();
    for word in ["nas-1.example", "web01", "&lt;b&gt;host&lt;/b&gt;", "Newest inspection: web01, "] {
        assert!(cards.contains(word), "{word} missing: {cards}");
    }
    for never in ["<b>host", "abababababab", "cdcdcdcdcdcd", "efefefefefef", "<form", "action=\"/machines/blackbox-pull\"", "href=\"/machines/blackbox\"", "Pull selected black box"] {
        assert!(!cards.contains(never), "{never} while locked: {cards}");
    }
    let brief = get("/brief").await;
    assert_eq!(brief.status, 200, "{}", brief.body);
    assert!(brief.body.contains("Quiet-day random inspection receipt") && brief.body.contains("<dt>Sensor</dt><dd>web01</dd>") && !brief.body.contains("cdcdcdcdcdcd"), "{}", brief.body);
    assert_eq!((boxes.listed.load(Ordering::SeqCst), boxes.searches.lock().unwrap().len()), (0, 0), "nothing read of the bridge while locked");
}

/// 30A High #3: a locked Black-box pulls page draws its frame from the health record alone: it
/// reads nothing of the bridge and nothing of the manager's stores (no cases, no queue), while an
/// unlocked one reads the search and the live frame as before.
#[tokio::test]
async fn a_locked_black_box_pulls_page_reads_the_health_record_only() {
    let lab = Lab::new();
    let boxes = Arc::new(Boxes::default());
    let app = lab.boxed(&boxes);
    let (cookie, _) = lab.sign_in().await;
    let reads = || lab.live.2.load(Ordering::SeqCst);
    let before = reads();
    for uri in ["/machines/blackbox", "/machines/blackbox?q=Accepted", "/machines/blackbox?pull_id=pull-0a1b2c"] {
        let r = lab.send_to(&app, "GET", uri, &[("cookie", &cookie)], "").await;
        assert_eq!(r.status, 200, "{}", r.body);
        assert!(r.body.contains("Admin unlock needed"), "{}", r.body);
        // The mode marker still says what the manager runs, from its health record.
        assert!(r.body.contains("Black-box pulls"), "{}", r.body);
    }
    let bearer = format!("Bearer {}", token());
    let r = lab.send_to(&app, "GET", "/machines/blackbox", &[("authorization", &bearer)], "").await;
    assert!(r.status == 200 && r.body.contains("Admin unlock needed"), "{}", r.body);
    assert_eq!(reads(), before, "no case, queue or source read while locked");
    assert_eq!((boxes.listed.load(Ordering::SeqCst), boxes.searches.lock().unwrap().len()), (0, 0), "nothing read of the bridge while locked");
    // Unlocked: the search is read, and the live frame with it.
    let (cookie, _) = lab.unlocked().await;
    let r = lab.send_to(&app, "GET", "/machines/blackbox", &[("cookie", &cookie)], "").await;
    assert!(r.status == 200 && r.body.contains("Search pulled records"), "{}", r.body);
    assert_eq!(boxes.searches.lock().unwrap().len(), 1);
    assert!(reads() > before, "the live frame counts what waits once unlocked");
}

/// Wave 30A: the Black-box pulls page is for a signed-in session, is not there without the
/// bridge, shows only the unlock prompt (and reads nothing of the bridge) until the admin
/// settings are unlocked, and then lists the pulls and one escaped page of records.
#[tokio::test]
async fn the_black_box_pulls_page_needs_a_session_the_bridge_and_the_unlock() {
    let lab = Lab::new();
    let boxes = Arc::new(Boxes::default());
    let app = lab.boxed(&boxes);
    let get = |uri: &str, cookie: &str| {
        let (app, uri, cookie) = (app.clone(), uri.to_owned(), cookie.to_owned());
        let lab = &lab;
        async move { lab.send_to(&app, "GET", &uri, &[("cookie", &cookie)], "").await }
    };
    // Signed out: to the sign-in page, and back here after.
    let r = lab.send_to(&app, "GET", "/machines/blackbox", &[], "").await;
    assert!(r.status == 303 && r.header("location").starts_with("/sign-in?back=%2Fmachines%2Fblackbox"), "{} {}", r.status, r.header("location"));
    let (cookie, _) = lab.sign_in().await;
    // Without the bridge the page is not there.
    assert_eq!(lab.get("/machines/blackbox", &cookie).await.status, 404);
    // Signed in, locked: the unlock prompt alone.
    for uri in ["/machines/blackbox", "/machines/blackbox?pull_id=pull-0a1b2c"] {
        let r = get(uri, &cookie).await;
        assert_eq!(r.status, 200, "{}", r.body);
        guarded(&r, uri);
        inert(&r.body, uri);
        assert!(r.body.contains("Admin unlock needed") && r.body.contains("href=\"/settings#admin-access\""), "{}", r.body);
        for never in ["<form", "<table", "Recent pulls", "Search pulled records", "evt-1", "Accepted publickey", "blackbox-pull"] {
            assert!(!r.body.contains(never), "{never} while locked");
        }
    }
    // The machine's own token is no unlocked session either.
    let bearer = format!("Bearer {}", token());
    let r = lab.send_to(&app, "GET", "/machines/blackbox", &[("authorization", &bearer)], "").await;
    assert!(r.status == 200 && r.body.contains("Admin unlock needed") && !r.body.contains("Accepted publickey"), "{}", r.body);
    // Locked, the Machines page offers neither the pull of one machine nor the search.
    let machines = get("/machines", &cookie).await.body;
    assert!(!machines.contains("action=\"/machines/blackbox-pull\"") && !machines.contains("href=\"/machines/blackbox\""), "{machines}");
    assert_eq!((boxes.listed.load(Ordering::SeqCst), boxes.searches.lock().unwrap().len()), (0, 0), "nothing read of the bridge while locked");
    // Unlocked: everything, escaped.
    let (cookie, _) = lab.unlocked().await;
    let uri = format!("/machines/blackbox?device={}&pull_id=&source=journal&q=Accepted+key&offset=50", boxed_device());
    let r = get(&uri, &cookie).await;
    assert_eq!(r.status, 200, "{}", r.body);
    guarded(&r, &uri);
    inert(&r.body, &uri);
    assert_eq!(r.body.matches("<h1").count(), 1);
    for word in ["Black-box pulls", "Pull a machine\u{2019}s black box", "action=\"/machines/blackbox-pull\"", "name=\"csrf\"", "Recent pulls", "Completed", "Clean",
        "href=\"/machines/blackbox?pull_id=pull-0a1b2c\"", "Search pulled records", "method=\"get\" action=\"/machines/blackbox\"", "value=\"Accepted key\"",
        "&lt;script&gt;alert(1)&lt;/script&gt; Accepted publickey", "nas-1.example", "Showing 1 of 1 matched (scanned 2 newest records)."] {
        assert!(r.body.contains(word), "{word}: {}", r.body);
    }
    let asked = boxes.searches.lock().unwrap().clone();
    assert_eq!(asked, vec![crate::bridges::BlackboxSearchQuery {
        device: Some(boxed_device()),
        pull_id: None,
        source: Some("journal".into()),
        q: Some("Accepted key".into()),
        limit: crate::bridges::MAX_SEARCH_PAGE,
        offset: 50,
    }]);
    // A query of another shape is refused before the bridge is asked.
    for bad in ["device=XYZ", "device=ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB", "pull_id=nope", "pull_id=pull-a%2Fb", "source=health",
        "offset=abc", "offset=99999", "offset=2001", "limit=500", "other=1", "q=a&q=b"] {
        let r = get(&format!("/machines/blackbox?{bad}"), &cookie).await;
        assert_eq!(r.status, 400, "{bad}");
    }
    assert_eq!(boxes.searches.lock().unwrap().len(), 1);
    // Unlocked, the Machines page names the sensor, offers its pull and the search, and keeps
    // the random inspection.
    let r = get("/machines", &cookie).await;
    inert(&r.body, "/machines");
    for word in ["Pull random black box for inspection", "action=\"/machines/blackbox-pull\"", "name=\"device\"", "name=\"window\"", ">5 min<", ">60 min<",
        "Pull selected black box", "href=\"/machines/blackbox\"", "Browse &amp; search pulled black-box records", "nas-1.example (abababababab\u{2026})"] {
        assert!(r.body.contains(word), "{word}: {}", r.body);
    }
    assert!(boxes.listed.load(Ordering::SeqCst) >= 1);
}

/// Wave 30A: the pull of one named machine is a form of the unlocked desk like the random
/// inspection: its fields only, a device id and one of four windows, budgeted, audited before
/// the bridge is asked, and its receipt links to the records of its pull.
#[tokio::test]
async fn a_pull_of_one_named_machine_is_checked_budgeted_audited_and_linked() {
    let lab = Lab::new();
    let boxes = Arc::new(Boxes::default());
    let app = lab.boxed(&boxes);
    let (cookie, csrf) = lab.unlocked().await;
    let device = boxed_device();
    let tick = || lab.time.fetch_add(10, Ordering::SeqCst);
    // Not of its shape: refused, nothing asked and nothing audited.
    for fields in [
        vec![("device", device.as_str()), ("window", "600")],
        vec![("device", device.as_str()), ("window", "")],
        vec![("device", device.as_str())],
        vec![("device", "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"), ("window", "900")],
        vec![("device", "abab"), ("window", "900")],
        vec![("window", "900")],
    ] {
        tick();
        let mut fields = fields.clone();
        fields.push(("csrf", &csrf));
        let r = lab.post_to(&app, "/machines/blackbox-pull", &cookie, &fields).await;
        assert!(r.status == 400 && r.body.contains("That could not be used."), "{fields:?} {}: {}", r.status, r.body);
    }
    tick();
    let r = lab.post_to(&app, "/machines/blackbox-pull", &cookie, &[("csrf", &csrf), ("device", &device), ("window", "900"), ("extra", "1")]).await;
    assert_eq!(r.status, 400, "a field no form has");
    assert!(boxes.pulls.lock().unwrap().is_empty());
    assert_eq!(lab.audit("admin_blackbox_device_pull"), 0);
    // A console without the bridge does not offer it.
    tick();
    let r = lab.post_to(&lab.bare, "/machines/blackbox-pull", &cookie, &[("csrf", &csrf), ("device", &device), ("window", "900")]).await;
    assert_eq!(r.status, 409, "{}", r.body);
    // Well formed: audited, asked, and its receipt links to its records.
    tick();
    let r = lab.post_to(&app, "/machines/blackbox-pull", &cookie, &[("csrf", &csrf), ("device", &device), ("window", "900")]).await;
    assert_eq!(r.status, 200, "{}", r.body);
    guarded(&r, "receipt");
    inert(&r.body, "receipt");
    for word in ["Pull asked for.", "pull-0a1b2c", "nas-1.example", "about 30 minutes", "href=\"/machines/blackbox?pull_id=pull-0a1b2c\"", "View &amp; search pulled records", "href=\"/machines#black-boxes\""] {
        assert!(r.body.contains(word), "{word}: {}", r.body);
    }
    assert!(!r.body.contains("Picked from"), "{}", r.body);
    assert_eq!(boxes.pulls.lock().unwrap().clone(), vec![crate::bridges::BlackboxPullRequest { device: device.clone(), window_secs: 900 }]);
    assert_eq!(lab.audit("admin_blackbox_device_pull"), 1);
    // The audit names the sensor by the first twelve digits of its id, and the window.
    let db = spud_store::open_ro(&spud_store::DbPath::new(&lab.store).unwrap(), &spud_store::OpenOptions::read_only()).unwrap();
    let body: String = db.query_row("SELECT body FROM audit WHERE instr(body,'admin_blackbox_device_pull')>0", [], |r| r.get(0)).unwrap();
    assert!(body.contains("\"device\":\"abababababab\"") && body.contains("\"window_secs\":900") && !body.contains(&device), "{body}");
    // At once again: one every five seconds, and nothing asked.
    let r = lab.post_to(&app, "/machines/blackbox-pull", &cookie, &[("csrf", &csrf), ("device", &device), ("window", "3600")]).await;
    assert_eq!((r.status, r.header("retry-after").is_empty()), (429, false), "{}", r.body);
    assert_eq!(boxes.pulls.lock().unwrap().len(), 1);
    // Every window the form offers is taken.
    for window in ["300", "1800", "3600"] {
        tick();
        let r = lab.post_to(&app, "/machines/blackbox-pull", &cookie, &[("csrf", &csrf), ("device", &device), ("window", window)]).await;
        assert_eq!(r.status, 200, "{window}: {}", r.body);
    }
    let windows: Vec<u64> = boxes.pulls.lock().unwrap().iter().map(|p| p.window_secs).collect();
    assert_eq!(windows, [900, 300, 1_800, 3_600]);
}

/// Wave 30D: on the live console the Settings page keeps its everyday cards first and outside
/// every fold, with the row of links under the top part, and the rest each one closed line while
/// nothing in it is known to be active; the schedules fold opens on the page an away request comes
/// back to, saying it was asked for (not that it is in force); "All settings" opens for a search
/// and the resources for `?open=resources`, the page a saved plan comes back to. No script, no
/// inline style.
#[tokio::test]
async fn settings_folds_the_idle_parts_and_opens_what_was_just_asked() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.unlocked().await;
    let page = lab.get("/settings", &cookie).await.body;
    let at = |page: &str, id: &str| page.find(&format!("id=\"{id}\"")).unwrap_or_else(|| panic!("no {id}"));
    let row = page.find("<div class=\"settings-jump\"><nav class=\"jump\" aria-label=\"Settings on this page\">").expect("the row of links");
    assert!(at(&page, "settings-top") < row && row < at(&page, "operating-mode"));
    let order = ["operating-mode", "admin-access", "sign-in", "fold-schedules", "fold-resources", "fold-drafts", "settings-all"];
    assert!(order.windows(2).all(|w| at(&page, w[0]) < at(&page, w[1])), "{page}");
    for id in ["settings-top", "operating-mode", "admin-access", "sign-in", "devices", "settings-all"] {
        // Outside every fold: as many folds have closed before it as have opened.
        let before = &page[..at(&page, id)];
        assert_eq!(before.matches("<details").count(), before.matches("</details>").count(), "{id} inside a fold");
    }
    let tag = |page: &str, id: &str| {
        let from = page.find(&format!("<details class=\"card-fold\" id=\"{id}\"")).unwrap_or_else(|| panic!("no fold {id}"));
        page[from..=from + page[from..].find('>').unwrap()].to_owned()
    };
    // This made-up manager says nothing of what is in force or of its drafts: each fold closed,
    // saying so, never "None active".
    for id in ["fold-schedules", "fold-resources", "fold-drafts", "fold-all"] {
        assert!(!tag(&page, id).contains(" open"), "{id}");
    }
    assert!(page.contains("The manager does not say what is in force.") && page.contains("Not shown by this manager"));
    for id in ["away", "quiet-hours", "notify-test", "routine-drafts", "settings-all-h", "group-models"] {
        assert!(page.contains(&format!("id=\"{id}\"")), "{id}");
    }
    for forbidden in ["<script", " style=", " onclick=", " ontoggle="] {
        assert!(!page.contains(forbidden), "{forbidden}");
    }
    // Away asked for: the page it comes back to has the fold open, and says it was asked.
    let r = lab.post("/settings/away", &cookie, &[("csrf", csrf.as_str()), ("request_id", &rid(1)), ("state", "on"), ("hours", "24"), ("note", "")]).await;
    assert_eq!((r.status, r.header("location")), (303, "/settings#away"), "{}", r.body);
    let back = lab.get("/settings", &cookie).await.body;
    assert!(tag(&back, "fold-schedules").ends_with(" open>") && back.contains(">Asked for<") && back.contains("Away mode asked for, until "), "{back}");
    assert!(!tag(&back, "fold-all").contains(" open"));
    assert!(tag(&lab.get("/settings?q=hour", &cookie).await.body, "fold-all").ends_with(" open>"));
    let asked = lab.get("/settings?open=resources", &cookie).await.body;
    assert!(tag(&asked, "fold-resources").ends_with(" open>") && !tag(&asked, "fold-all").contains(" open"));
}
