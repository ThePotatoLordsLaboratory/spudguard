//! HTTP-level tests of Actions & Quarantine and the community share (Wave 35G): the real router,
//! in-memory requests, the demo's in-memory quarantine bridge behind a recorder, and the stores
//! of a console in a private temporary folder. Synthetic data only: documentation addresses
//! (RFC 5737) and `.example.test` names.
use super::super::*;
use crate::admin::{AdminDesk, AdminSettings};
use crate::bridges::{
    AllowedActionHost, BridgeError, CaseExport, CaseExportUiBridge, CommunityBatchExportArtifact, CommunityBatchExportRequest, CommunityExportArtifact,
    CommunityExportRequest, NetworkHostConfig, QuarantineActionsUiBridge,
    QuarantineDashboardSnapshot, RepairSessionView, SiteOperatingMode, UiBridges,
};
use crate::demo::DemoQuarantineBridge;
use crate::fixtures::{DemoLive, DemoState};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use tower::ServiceExt;

const HOST: &str = "127.0.0.1:8080";
const ORIGIN: &str = "http://127.0.0.1:8080";
const NOW: u64 = 1_700_000_200;
const KEY: &str = "correct horse battery";
const FORM: &str = "application/x-www-form-urlencoded";
const SECRET: &str = "nh-secret-example-0123456789";

fn token() -> String {
    "t".repeat(43)
}

fn form(fields: &[(&str, &str)]) -> String {
    fields.iter().map(|(k, v)| format!("{k}={}", crate::display::percent_encode(v))).collect::<Vec<_>>().join("&")
}

fn hidden(page: &str, name: &str) -> String {
    let key = format!("name=\"{name}\" value=\"");
    let at = page.find(&key).unwrap_or_else(|| panic!("no {name}")) + key.len();
    page[at..at + page[at..].find('"').unwrap()].to_owned()
}

/// The console's hygiene on a whole page.
fn hygienic(html: &str, what: &str) {
    for never in ["<script", "<style", " style=", "onclick=", "http://", "class=\"badge", " badge\"", "javascript:", "<iframe"] {
        assert!(!html.contains(never), "{what}: {never}");
    }
    for (at, _) in html.match_indices("<button class=\"sg-switch") {
        let tag = &html[at..at + html[at..].find('>').unwrap()];
        assert!(tag.contains("aria-pressed=\"true\"") || tag.contains("aria-pressed=\"false\""), "{what}: {tag}");
    }
}

/// The demo's bridge, as of the lab's clock, with its lease on the lab's case, recording every
/// call by name.
struct Recorder {
    inner: DemoQuarantineBridge,
    calls: Mutex<Vec<String>>,
    secrets: Mutex<Vec<Option<String>>>,
    /// While set, the snapshot cannot be read (Wave 36A: nothing that needs it is asked).
    snapshot_down: AtomicBool,
    /// While set, what an undo says instead of the demo's outcome.
    undo_says: Mutex<Option<String>>,
}

impl Recorder {
    fn new() -> Self {
        let mut snap = crate::demo::demo_snapshot(NOW as i64);
        for l in snap.active_leases.iter_mut() {
            l.case_id = DemoLive::case_id().to_owned();
        }
        Recorder {
            inner: DemoQuarantineBridge::with_snapshot(snap),
            calls: Mutex::new(Vec::new()),
            secrets: Mutex::new(Vec::new()),
            snapshot_down: AtomicBool::new(false),
            undo_says: Mutex::new(None),
        }
    }
    fn called(&self, what: &str) {
        self.calls.lock().unwrap().push(what.to_owned());
    }
    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl QuarantineActionsUiBridge for Recorder {
    fn enabled(&self) -> bool {
        true
    }
    fn snapshot(&self) -> Result<QuarantineDashboardSnapshot, BridgeError> {
        if self.snapshot_down.load(Ordering::SeqCst) {
            return Err(BridgeError("manager_unreachable"));
        }
        self.inner.snapshot()
    }
    fn set_operating_mode(&self, mode: SiteOperatingMode, actor: &str) -> Result<(), BridgeError> {
        self.called(&format!("mode:{}", mode.code()));
        self.inner.set_operating_mode(mode, actor)
    }
    fn set_emergency_stop(&self, stop: bool, actor: &str) -> Result<Vec<String>, BridgeError> {
        self.called(&format!("stop:{stop}"));
        self.inner.set_emergency_stop(stop, actor)
    }
    fn upsert_network_host(&self, host: NetworkHostConfig, secret: Option<&str>, actor: &str) -> Result<(), BridgeError> {
        self.called(&format!("nh_save:{}", host.id));
        self.secrets.lock().unwrap().push(secret.map(str::to_owned));
        self.inner.upsert_network_host(host, secret, actor)
    }
    fn toggle_network_host(&self, id: &str, enabled: bool, actor: &str) -> Result<(), BridgeError> {
        self.called(&format!("nh_toggle:{id}:{enabled}"));
        self.inner.toggle_network_host(id, enabled, actor)
    }
    fn test_network_host(&self, id: &str, actor: &str) -> Result<String, BridgeError> {
        self.called(&format!("nh_test:{id}"));
        self.inner.test_network_host(id, actor)
    }
    fn upsert_allowlist_host(&self, host: AllowedActionHost, actor: &str) -> Result<(), BridgeError> {
        self.called(&format!("al_save:{}", host.host_id));
        self.inner.upsert_allowlist_host(host, actor)
    }
    fn toggle_allowlist_host(&self, host_id: &str, enabled: bool, actor: &str) -> Result<(), BridgeError> {
        self.called(&format!("al_toggle:{host_id}:{enabled}"));
        self.inner.toggle_allowlist_host(host_id, enabled, actor)
    }
    fn toggle_action_playbook(&self, id: &str, enabled: bool, actor: &str) -> Result<(), BridgeError> {
        self.called(&format!("pb_toggle:{id}:{enabled}"));
        self.inner.toggle_action_playbook(id, enabled, actor)
    }
    fn release_quarantine(&self, lease_id: &str, actor: &str) -> Result<(), BridgeError> {
        self.called(&format!("release:{lease_id}"));
        self.inner.release_quarantine(lease_id, actor)
    }
    fn undo_repair(&self, lease_id: &str, undo_id: &str, actor: &str) -> Result<String, BridgeError> {
        self.called(&format!("undo:{lease_id}:{undo_id}"));
        if let Some(said) = self.undo_says.lock().unwrap().clone() {
            return Ok(said);
        }
        self.inner.undo_repair(lease_id, undo_id, actor)
    }
    fn run_line3_repair(&self, lease_id: &str, actor: &str) -> Result<RepairSessionView, BridgeError> {
        self.called(&format!("repair:{lease_id}"));
        self.inner.run_line3_repair(lease_id, actor)
    }
}

/// A case export bridge that offers the community share, and that can be made to leak.
struct Share {
    asked: Mutex<Vec<CommunityExportRequest>>,
    leak: AtomicBool,
    vary_salt: AtomicBool,
    calls: std::sync::atomic::AtomicU64,
    /// Optional synchronization hook to pause the first export call until released (Astra R5 P2 test).
    hold_first: Mutex<Option<(std::sync::Arc<std::sync::Barrier>, std::sync::Arc<std::sync::Barrier>)>>,
    /// The community batches asked for (Wave 38B), and the same pause for the first of them.
    batch_asked: Mutex<Vec<CommunityBatchExportRequest>>,
    batch_calls: AtomicU64,
    hold_first_batch: Mutex<Option<(std::sync::Arc<std::sync::Barrier>, std::sync::Arc<std::sync::Barrier>)>>,
    /// While closed (`true`), every batch waits inside the bridge until it is opened (Wave 39N).
    batch_gate: (Mutex<bool>, std::sync::Condvar),
    /// While set, a batch build panics inside the bridge (Wave 39N).
    panic_batch: AtomicBool,
}

/// A batch's digest, size and preview made to fit its file again after a change.
fn reseal(a: &mut CommunityBatchExportArtifact) {
    use sha2::Digest;
    a.batch_sha256 = hex::encode(sha2::Sha256::digest(a.jsonl.as_bytes()));
    a.byte_len = a.jsonl.len();
    a.preview_lines = a.jsonl.lines().take(crate::bridges::MAX_COMMUNITY_BATCH_PREVIEW_LINES).map(str::to_owned).collect();
}

impl CaseExportUiBridge for Share {
    fn export(&self, _case_id: &str) -> Result<Option<CaseExport>, BridgeError> {
        Ok(None)
    }
    fn export_community_case(&self, req: &CommunityExportRequest) -> Result<CommunityExportArtifact, BridgeError> {
        self.asked.lock().unwrap().push(req.clone());
        let call_n = self.calls.fetch_add(1, Ordering::SeqCst);
        let paused = if call_n == 0 { self.hold_first.lock().unwrap().take() } else { None };
        let leak_now = self.leak.load(Ordering::SeqCst);
        if let Some((entered, release)) = paused {
            entered.wait();
            release.wait();
        }
        let mut a = crate::demo::community_artifact(req)?;
        if self.vary_salt.load(Ordering::SeqCst) {
            let tag = format!("host-salt{call_n:08x}");
            a.json = a.json.replace("host-demo0001", &tag);
            a.markdown = a.markdown.replace("host-demo0001", &tag);
            if !a.json.contains(&tag) {
                a.json = a.json.replace("true_attack", &format!(r#"true_attack","salt_marker":"{tag}"#));
                a.markdown.push_str(&format!("\n- Marker: {tag}\n"));
            }
        }
        if leak_now {
            // A scrub that missed a private address: the console must not show it.
            a.markdown.push_str(&format!("\nseen at {}.{}.0.7\n", 10, 1));
        }
        Ok(a)
    }
    fn community_export_enabled(&self) -> bool {
        true
    }
    fn export_community_batch(&self, req: &CommunityBatchExportRequest) -> Result<CommunityBatchExportArtifact, BridgeError> {
        self.batch_asked.lock().unwrap().push(req.clone());
        let call_n = self.batch_calls.fetch_add(1, Ordering::SeqCst);
        let paused = if call_n == 0 { self.hold_first_batch.lock().unwrap().take() } else { None };
        let leak_now = self.leak.load(Ordering::SeqCst);
        if let Some((entered, release)) = paused {
            entered.wait();
            release.wait();
        }
        let (closed, opened) = &self.batch_gate;
        let mut shut = closed.lock().unwrap();
        while *shut {
            shut = opened.wait(shut).unwrap();
        }
        drop(shut);
        assert!(!self.panic_batch.load(Ordering::SeqCst), "a bridge that panics while it builds a batch");
        let mut a = crate::demo::community_batch_artifact(req)?;
        if self.vary_salt.load(Ordering::SeqCst) {
            // A fresh salt for every batch: other pseudonyms, other bytes.
            a.jsonl = a.jsonl.replace("host-5e6f7a8b", &format!("host-{call_n:08x}"));
            reseal(&mut a);
        }
        if leak_now {
            // A scrub that missed a private address in one case: the console must not show it.
            a.jsonl = a.jsonl.replacen("<ip-redacted>", &format!("{}.{}.0.7", 10, 1), 1);
            reseal(&mut a);
        }
        Ok(a)
    }
}

struct Lab {
    _dir: tempfile::TempDir,
    app: Router,
    /// The same console without the quarantine bridge or the share.
    bare: Router,
    /// The same console without admin settings.
    plain: Router,
    time: Arc<AtomicU64>,
    store: PathBuf,
    bridge: Arc<Recorder>,
    share: Arc<Share>,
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
        let live = Arc::new(DemoLive::new(NOW as f64, DemoState::Waiting));
        let (store, changes) = (at("operator.sqlite"), at("console-changes.sqlite"));
        let settings = AdminSettings { key_file: Some(at("admin/admin.key")), ..AdminSettings::default() };
        crate::admin::keep_test_key(settings.key_file.as_deref().unwrap(), KEY).unwrap();
        let bridge = Arc::new(Recorder::new());
        let share = Arc::new(Share { asked: Mutex::new(Vec::new()), leak: AtomicBool::new(false), vary_salt: AtomicBool::new(false), calls: std::sync::atomic::AtomicU64::new(0), hold_first: Mutex::new(None), batch_asked: Mutex::new(Vec::new()), batch_calls: AtomicU64::new(0), hold_first_batch: Mutex::new(None), batch_gate: (Mutex::new(false), std::sync::Condvar::new()), panic_batch: AtomicBool::new(false) });
        let bridges = UiBridges {
            quarantine_actions: Some(bridge.clone()),
            case_export: Some(share.clone()),
            ..UiBridges::default()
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
        let desk = || Some(AdminDesk { settings: settings.clone(), tester: None });
        let app = router(desk(), bridges.clone());
        let bare = router(desk(), UiBridges::default());
        let plain = router(None, bridges);
        Lab { _dir: dir, app, bare, plain, time, store, bridge, share }
    }

    async fn send_to(&self, app: &Router, method: &str, uri: &str, headers: &[(&str, &str)], body: &str) -> Reply {
        let mut req = axum::http::Request::builder().method(method).uri(uri).header("host", HOST);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let res = app.clone().oneshot(req.body(axum::body::Body::from(body.to_owned())).unwrap()).await.unwrap();
        let (status, headers) = (res.status().as_u16(), res.headers().clone());
        let bytes = axum::body::to_bytes(res.into_body(), 4 * 1024 * 1024).await.unwrap();
        Reply { status, headers, body: String::from_utf8(bytes.to_vec()).unwrap() }
    }

    async fn get(&self, uri: &str, cookie: &str) -> Reply {
        self.send_to(&self.app, "GET", uri, &[("cookie", cookie)], "").await
    }

    async fn post_to(&self, app: &Router, uri: &str, cookie: &str, fields: &[(&str, &str)]) -> Reply {
        let body = form(fields);
        self.send_to(app, "POST", uri, &[("origin", ORIGIN), ("content-type", FORM), ("content-length", &body.len().to_string()), ("cookie", cookie)], &body).await
    }

    async fn post(&self, uri: &str, cookie: &str, fields: &[(&str, &str)]) -> Reply {
        self.post_to(&self.app, uri, cookie, fields).await
    }

    async fn sign_in(&self) -> (String, String) {
        let t = self.time.clone();
        let ticket = crate::phone::mint_ticket(&self.store, Arc::new(move || t.load(Ordering::SeqCst) as f64)).unwrap();
        let r = self.send_to(&self.app, "POST", "/sign-in", &[("origin", ORIGIN), ("content-type", FORM)], &form(&[("ticket", ticket.as_str()), ("back", "/")])).await;
        assert_eq!(r.status, 303, "{}", r.body);
        let cookie = r.header("set-cookie").split(';').next().unwrap().to_owned();
        let page = self.get("/settings", &cookie).await.body;
        (cookie, hidden(&page, "csrf"))
    }

    async fn unlock(&self, cookie: &str, csrf: &str) {
        let r = self.post("/settings/unlock", cookie, &[("csrf", csrf), ("method", "admin_key"), ("key", KEY), ("back", "models")]).await;
        assert_eq!(r.status, 303, "{}", r.body);
    }

    async fn unlocked(&self) -> (String, String) {
        let (cookie, csrf) = self.sign_in().await;
        self.unlock(&cookie, &csrf).await;
        (cookie, csrf)
    }

    fn audit(&self, kind: &str) -> i64 {
        let db = spud_store::open_ro(&spud_store::DbPath::new(&self.store).unwrap(), &spud_store::OpenOptions::read_only()).unwrap();
        db.query_row("SELECT count(*) FROM audit WHERE instr(body,?)>0", [format!("\"kind\":\"{kind}\"")], |r| r.get(0)).unwrap()
    }

    fn snap(&self) -> QuarantineDashboardSnapshot {
        self.bridge.snapshot().unwrap()
    }
}

/// One admin route: its path, fields that would be taken, and the call it makes.
type Route = (&'static str, Vec<(&'static str, &'static str)>, &'static str);

/// Each admin route with fields that would be taken, and the call it makes.
fn admin_routes() -> Vec<Route> {
    vec![
        ("/actions/mode", vec![("mode", "live")], "mode:live"),
        (
            "/actions/network-host/save",
            vec![
                ("action", "add"),
                ("id", "opnsense-edge"),
                ("label", "Edge firewall"),
                ("kind", "opnsense"),
                ("endpoint", "https://fw.example.test"),
                ("auth", "api_key_header"),
                ("secret", SECRET),
                ("site_or_node", ""),
                ("quarantine_vlan_or_group", "SG_QUARANTINE"),
                ("default_lease_secs", "900"),
                ("tls_pin_sha256", ""),
            ],
            "nh_save:opnsense-edge",
        ),
        ("/actions/network-host/toggle", vec![("id", "demo-hypervisor"), ("enabled", "false")], "nh_toggle:demo-hypervisor:false"),
        ("/actions/network-host/test", vec![("id", "demo-router")], "nh_test:demo-router"),
        (
            "/actions/allowlist/save",
            vec![
                ("host_id", "demo-web"),
                ("network_host_id", "demo-hypervisor"),
                ("target_ip", "192.0.2.30"),
                ("proxmox_vmid", "120"),
                ("max_lease_secs", "1200"),
                ("opt_in_reason", "Test web server"),
                ("perm_quarantine", "on"),
                ("perm_line3_quarantine_inspect", "on"),
            ],
            "al_save:demo-web",
        ),
        ("/actions/allowlist/toggle", vec![("host_id", "demo-sandbox"), ("enabled", "false")], "al_toggle:demo-sandbox:false"),
        ("/actions/playbook/toggle", vec![("playbook_id", "forensic_capture_only"), ("enabled", "false")], "pb_toggle:forensic_capture_only:false"),
        ("/actions/quarantine/undo", vec![("lease_id", crate::demo::DEMO_LEASE), ("undo_id", crate::demo::DEMO_UNDO)], "undo:lease-demo-0001:undo-demo-0001"),
        ("/actions/quarantine/repair", vec![("lease_id", crate::demo::DEMO_LEASE)], "repair:lease-demo-0001"),
        ("/actions/quarantine/release", vec![("lease_id", crate::demo::DEMO_LEASE)], "release:lease-demo-0001"),
        // Last: the stop releases every lease, so the lease routes go first.
        ("/actions/emergency-stop", vec![("stop", "true")], "stop:true"),
    ]
}

#[tokio::test]
async fn every_action_route_needs_sign_in_csrf_origin_and_a_live_unlock() {
    let lab = Lab::new();
    assert_eq!(admin_routes().len(), crate::phone::QUARANTINE_POST_PATHS.len());
    let (cookie, csrf) = lab.sign_in().await;
    for (path, fields, _) in admin_routes() {
        let mut with = vec![("csrf", csrf.as_str())];
        with.extend(fields.iter().copied());
        let body = form(&with);
        // No sign-in: to the sign-in page, nothing asked.
        let r = lab.post(path, "", &with).await;
        assert!(r.status == 303 && r.header("location").starts_with("/sign-in"), "{path}: {}", r.status);
        // Another origin, or none: refused by the guard before anything is read.
        for origin in [Some("https://evil.example.test"), None] {
            let mut headers = vec![("content-type", FORM), ("cookie", cookie.as_str())];
            if let Some(o) = origin {
                headers.push(("origin", o));
            }
            let r = lab.send_to(&lab.app, "POST", path, &headers, &body).await;
            assert_eq!((r.status, r.body.as_str()), (403, "origin_refused"), "{path} {origin:?}");
        }
        // A wrong or missing CSRF token.
        for wrong in ["", "x", &"x".repeat(43)] {
            let mut bad = vec![("csrf", wrong)];
            bad.extend(fields.iter().copied());
            assert_eq!(lab.post(path, &cookie, &bad).await.status, 403, "{path} csrf {wrong:?}");
        }
        // Signed in, admin settings locked.
        let r = lab.post(path, &cookie, &with).await;
        assert_eq!(r.status, 403, "{path}: {}", r.body);
        assert!(r.body.contains("Admin settings are locked."), "{path}");
        // A field no form has.
        let mut extra = with.clone();
        extra.push(("no_such_field", "x"));
        assert_eq!(lab.post(path, &cookie, &extra).await.status, 400, "{path}");
        // Without admin settings the path is no form at all.
        let r = lab.post_to(&lab.plain, path, &cookie, &with).await;
        assert_eq!((r.status, r.body.as_str()), (403, "csrf_required"), "{path}");
        // Any other way of writing is refused before anything is read.
        for method in ["PUT", "DELETE"] {
            let r = lab.send_to(&lab.app, method, path, &[("origin", ORIGIN), ("content-type", FORM), ("cookie", cookie.as_str())], &body).await;
            assert_eq!((r.status, r.body.as_str()), (403, "csrf_required"), "{method} {path}");
        }
    }
    assert!(lab.bridge.calls().is_empty(), "{:?}", lab.bridge.calls());
    assert_eq!(lab.audit("admin_site_operating_mode"), 0);

    // Unlocked, but on a console without the bridge: not offered, nothing asked.
    lab.unlock(&cookie, &csrf).await;
    for (path, fields, _) in admin_routes() {
        let mut with = vec![("csrf", csrf.as_str())];
        with.extend(fields.iter().copied());
        let r = lab.post_to(&lab.bare, path, &cookie, &with).await;
        assert_eq!(r.status, 409, "{path}: {}", r.body);
        assert!(r.body.contains("This manager does not offer that to the console."), "{path}");
    }
    assert!(lab.bridge.calls().is_empty());

    // Unlocked with the bridge: each is asked once, written in the audit first.
    for (path, fields, call) in admin_routes() {
        let mut with = vec![("csrf", csrf.as_str())];
        with.extend(fields.iter().copied());
        let r = lab.post(path, &cookie, &with).await;
        assert!(matches!(r.status, 200 | 303), "{path}: {} {}", r.status, r.body);
        assert_eq!(lab.bridge.calls().last().map(String::as_str), Some(call), "{path}");
        hygienic(&r.body, path);
        // The network host test and Line 3 have a budget: wait it out.
        lab.time.fetch_add(10, Ordering::SeqCst);
    }
    assert_eq!(lab.bridge.calls().len(), admin_routes().len());
    for kind in [
        "admin_site_operating_mode",
        "admin_emergency_stop",
        "admin_network_host_save",
        "admin_network_host_toggle",
        "admin_network_host_test",
        "admin_allowlist_save",
        "admin_allowlist_toggle",
        "admin_action_playbook_toggle",
        "admin_quarantine_release",
        "admin_quarantine_undo",
        "admin_quarantine_line3_repair",
    ] {
        assert_eq!(lab.audit(kind), 1, "{kind}");
    }
    // The secret went to the bridge once, and to nowhere else: not the audit, not a page.
    assert_eq!(lab.bridge.secrets.lock().unwrap().as_slice(), [Some(SECRET.to_owned())]);
    let db = spud_store::open_ro(&spud_store::DbPath::new(&lab.store).unwrap(), &spud_store::OpenOptions::read_only()).unwrap();
    let leaked: i64 = db.query_row("SELECT count(*) FROM audit WHERE instr(body,?)>0", [SECRET], |r| r.get(0)).unwrap();
    assert_eq!(leaked, 0);
    let page = lab.get("/settings?tab=actions", &cookie).await.body;
    assert!(!page.contains(SECRET));

    // At 14 days the sign-in has ended.
    lab.time.store(NOW + 14 * 86_400, Ordering::SeqCst);
    let r = lab.post("/actions/mode", &cookie, &[("csrf", &csrf), ("mode", "trial")]).await;
    assert!(r.status == 303 && r.header("location").starts_with("/sign-in"));
    assert_eq!(lab.bridge.calls().len(), admin_routes().len());
}

#[tokio::test]
async fn the_mode_switch_the_kill_switch_and_the_playbook_toggles_change_what_is_shown() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.unlocked().await;
    let page = lab.get("/settings?tab=mode", &cookie).await;
    assert_eq!(page.status, 200);
    hygienic(&page.body, "/settings?tab=mode");
    for words in ["id=\"site-mode\"", "action=\"/actions/mode\"", "value=\"learning\" aria-pressed=\"true\"", "Compare modes", "href=\"/settings?tab=actions#emergency-stop\"", "id=\"operating-mode\""] {
        assert!(page.body.contains(words), "{words}");
    }
    // Wave 36A: one emergency stop on the whole page, in Actions & Quarantine; the operating
    // mode card links to it and has none of its own.
    let site = &page.body[page.body.find("id=\"site-mode\"").unwrap()..];
    let site = &site[..site.find("</section>").unwrap()];
    assert!(!site.contains("id=\"emergency-stop\"") && !site.contains("action=\"/actions/emergency-stop\""), "{site}");
    let actions = lab.get("/settings?tab=actions", &cookie).await.body;
    for page in [&page.body, &actions] {
        assert_eq!(page.matches("id=\"emergency-stop\"").count(), 1);
        assert_eq!(page.matches("action=\"/actions/emergency-stop\"").count(), 1);
        let card = &page[page.find("id=\"actions-quarantine\"").unwrap()..];
        assert!(card.find("id=\"emergency-stop\"").unwrap() < card.find("id=\"quarantine-leases\"").unwrap(), "at the top of its card");
    }
    assert!(actions.contains(crate::views::quarantine::STOP_LABEL));
    // The site mode comes before the monitoring switches.
    assert!(page.body.find("id=\"site-mode\"").unwrap() < page.body.find("id=\"operating-mode\"").unwrap());
    for mode in ["trial", "learning", "live"] {
        let r = lab.post("/actions/mode", &cookie, &[("csrf", &csrf), ("mode", mode)]).await;
        assert_eq!((r.status, r.header("location")), (303, crate::views::quarantine::SITE_MODE_ANCHOR));
        assert_eq!(lab.snap().operating_mode.code(), mode);
        let page = lab.get("/settings?tab=mode", &cookie).await.body;
        assert!(page.contains(&format!("value=\"{mode}\" aria-pressed=\"true\"")), "{mode}");
    }
    for bad in ["off", "LIVE", ""] {
        assert_eq!(lab.post("/actions/mode", &cookie, &[("csrf", &csrf), ("mode", bad)]).await.status, 400, "{bad}");
    }
    // The playbook switch, on Playbooks, above the sixteen scenario floors.
    let page = lab.get("/playbooks", &cookie).await.body;
    hygienic(&page, "/playbooks");
    let top = page.find("id=\"action-playbooks\"").unwrap();
    assert!(top < page.find("id=\"sc-external_brute_force_no_success\"").unwrap());
    assert!(page.contains(">Live<") && page.matches("action=\"/actions/playbook/toggle\"").count() == 4);
    assert!(page.contains("id=\"ap-forensic_capture_only\""));
    let r = lab.post("/actions/playbook/toggle", &cookie, &[("csrf", &csrf), ("playbook_id", "forensic_capture_only"), ("enabled", "false")]).await;
    assert_eq!((r.status, r.header("location")), (303, crate::views::quarantine::ACTION_PLAYBOOKS_ANCHOR));
    assert!(!lab.snap().action_playbooks.iter().find(|p| p.id == "forensic_capture_only").unwrap().enabled);
    assert_eq!(lab.post("/actions/playbook/toggle", &cookie, &[("csrf", &csrf), ("playbook_id", "forensic_capture_only"), ("enabled", "maybe")]).await.status, 400);
    assert_eq!(lab.post("/actions/playbook/toggle", &cookie, &[("csrf", &csrf), ("playbook_id", "no_such"), ("enabled", "true")]).await.status, 502);
    // The kill switch releases every lease, and says so on the playbooks.
    let r = lab.post("/actions/emergency-stop", &cookie, &[("csrf", &csrf), ("stop", "true")]).await;
    assert_eq!(r.status, 200);
    assert!(r.body.contains("Actions stopped.") && r.body.contains("Release was asked for 1 machine.") && r.body.contains("No machine is held now."), "{}", r.body);
    let s = lab.snap();
    assert!(s.emergency_stop && s.active_leases.is_empty());
    assert!(lab.get("/playbooks", &cookie).await.body.contains(">Actions stopped<"));
    let page = lab.get("/settings?tab=mode", &cookie).await.body;
    assert!(page.contains("sg-stop-banner") && page.contains("href=\"/settings?tab=actions#emergency-stop\">Go to the emergency stop</a>"));
    let page = lab.get("/settings?tab=actions", &cookie).await.body;
    assert!(page.contains("Turn the emergency stop off") && !page.contains("Retry release"));
    let r = lab.post("/actions/emergency-stop", &cookie, &[("csrf", &csrf), ("stop", "false")]).await;
    assert!(r.status == 200 && !lab.snap().emergency_stop);
    // A stop whose snapshot afterwards cannot be read does not claim every release confirmed.
    lab.bridge.snapshot_down.store(true, Ordering::SeqCst);
    let r = lab.post("/actions/emergency-stop", &cookie, &[("csrf", &csrf), ("stop", "true")]).await;
    assert!(r.status == 200 && r.body.contains("could not be read") && !r.body.contains("No machine is held now."), "{}", r.body);
    lab.bridge.snapshot_down.store(false, Ordering::SeqCst);
}

#[tokio::test]
async fn network_hosts_and_the_allowlist_are_toggled_tested_and_protected_hosts_stay_locked() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.unlocked().await;
    let page = lab.get("/settings?tab=actions", &cookie).await;
    assert_eq!(page.status, 200);
    hygienic(&page.body, "/settings?tab=actions");
    for words in ["id=\"actions-quarantine\"", "id=\"network-hosts\"", "id=\"allowlist\"", "UniFi", "Proxmox VE", "router.example.test:8443", "Add network host", "Edit network host", "Add host to allowlist", "Test connection", "Protected \u{2014} never quarantined", "Release from Quarantine", "Awaiting Release"] {
        assert!(page.body.contains(words), "{words}");
    }
    assert!(page.body.contains("aria-current=\"true\">Actions &amp; Quarantine<"));
    // Toggle and test a network host.
    let r = lab.post("/actions/network-host/toggle", &cookie, &[("csrf", &csrf), ("id", "demo-router"), ("enabled", "false")]).await;
    assert_eq!((r.status, r.header("location")), (303, crate::views::quarantine::NETWORK_HOSTS_ANCHOR));
    assert!(!lab.snap().network_hosts[0].enabled);
    let r = lab.post("/actions/network-host/test", &cookie, &[("csrf", &csrf), ("id", "demo-router")]).await;
    assert!(r.status == 200 && r.body.contains("network_host_disabled"), "{}", r.body);
    // Too soon after: budgeted.
    let r = lab.post("/actions/network-host/test", &cookie, &[("csrf", &csrf), ("id", "demo-router")]).await;
    assert_eq!(r.status, 429);
    // A network host the shape of which is wrong is refused with its reason, and not asked.
    let calls = lab.bridge.calls().len();
    for (endpoint, kind, auth, code) in [
        ("ftp://fw.example.test", "opnsense", "api_key_header", "400"),
        ("https://fw.example.test", "webhook", "bearer", "webhook_requires_hmac_sha256"),
        ("https://fw.example.test", "nonsense", "bearer", "400"),
    ] {
        let r = lab
            .post("/actions/network-host/save", &cookie, &[("csrf", &csrf), ("action", "add"), ("id", "edge"), ("label", "Edge"), ("kind", kind), ("endpoint", endpoint), ("auth", auth), ("secret", "s"), ("default_lease_secs", "600")])
            .await;
        assert_eq!(r.status, 400, "{endpoint} {kind}");
        assert!(code == "400" || r.body.contains(code), "{}", r.body);
    }
    assert_eq!(lab.bridge.calls().len(), calls);
    // A new host starts switched off, keeps the escape hatch on, and carries the secret's digest.
    let fields = [("csrf", csrf.as_str()), ("action", "add"), ("id", "mt-core"), ("label", "Core router"), ("kind", "mikrotik"), ("endpoint", "https://router.example.test"), ("auth", "basic"), ("secret", SECRET), ("default_lease_secs", "600")];
    assert_eq!(lab.post("/actions/network-host/save", &cookie, &fields).await.status, 303);
    let saved = lab.snap().network_hosts.into_iter().find(|h| h.id == "mt-core").unwrap();
    assert!(!saved.enabled && saved.keep_manager_access && saved.secret_sha256.as_deref().is_some_and(crate::validate::is_sha256_hex));
    assert_ne!(saved.secret_sha256.as_deref(), Some(SECRET));
    assert_eq!(lab.audit("admin_network_host_save"), 1);
    // Wave 36A (Astra P1 #6): an add never takes over an existing id, an edit never makes one,
    // and neither is said without its action. Nothing is asked.
    let calls = lab.bridge.calls().len();
    for (action, id, code) in [("add", "mt-core", "network_host_exists"), ("edit", "no-such-host", "network_host_not_found"), ("", "mt-core", "400"), ("replace", "mt-core", "400")] {
        let mut f: Vec<(&str, &str)> = fields.iter().copied().filter(|(k, _)| !matches!(*k, "action" | "id")).collect();
        f.push(("id", id));
        if !action.is_empty() {
            f.push(("action", action));
        }
        let r = lab.post("/actions/network-host/save", &cookie, &f).await;
        assert_eq!(r.status, 400, "{action} {id}: {}", r.body);
        assert!(code == "400" || r.body.contains(code), "{code}: {}", r.body);
    }
    assert_eq!(lab.bridge.calls().len(), calls);
    // Edited without a secret, the connection as it was (the endpoint left empty keeps it): the
    // kept digest stays.
    let edit = |label: &str, endpoint: &str, kind: &str, auth: &str, pin: &str, secret: &str| -> Vec<(&'static str, String)> {
        vec![
            ("csrf", csrf.clone()),
            ("action", "edit".to_owned()),
            ("id", "mt-core".to_owned()),
            ("label", label.to_owned()),
            ("kind", kind.to_owned()),
            ("endpoint", endpoint.to_owned()),
            ("auth", auth.to_owned()),
            ("secret", secret.to_owned()),
            ("default_lease_secs", "900".to_owned()),
            ("tls_pin_sha256", pin.to_owned()),
        ]
    };
    let post_edit = |f: Vec<(&'static str, String)>| {
        let lab = &lab;
        let cookie = cookie.clone();
        async move {
            let f: Vec<(&str, &str)> = f.iter().map(|(k, v)| (*k, v.as_str())).collect();
            lab.post("/actions/network-host/save", &cookie, &f).await
        }
    };
    assert_eq!(post_edit(edit("Core router 2", "", "mikrotik", "basic", "", "")).await.status, 303);
    let resaved = lab.snap().network_hosts.into_iter().find(|h| h.id == "mt-core").unwrap();
    assert_eq!((resaved.secret_sha256.clone(), resaved.label.as_str(), resaved.endpoint.as_str()), (saved.secret_sha256.clone(), "Core router 2", "https://router.example.test"));
    // A changed endpoint, kind, sign-in method or pin without the credentials again: refused, and
    // the kept digest never follows it.
    let pin = "ab".repeat(32);
    let pin = pin.as_str();
    let calls = lab.bridge.calls().len();
    for f in [
        edit("Core router", "https://elsewhere.example.test", "mikrotik", "basic", "", ""),
        edit("Core router", "", "opnsense", "basic", "", ""),
        edit("Core router", "", "mikrotik", "bearer", "", ""),
        edit("Core router", "", "mikrotik", "basic", pin, ""),
    ] {
        let r = post_edit(f).await;
        assert_eq!(r.status, 400, "{}", r.body);
        assert!(r.body.contains("A changed connection needs its credentials again."), "{}", r.body);
    }
    assert_eq!(lab.bridge.calls().len(), calls);
    // With the credentials typed again, the new connection is taken with the new digest.
    assert_eq!(post_edit(edit("Core router", "https://elsewhere.example.test", "mikrotik", "basic", pin, "new-secret")).await.status, 303);
    let moved = lab.snap().network_hosts.into_iter().find(|h| h.id == "mt-core").unwrap();
    assert_eq!((moved.endpoint.as_str(), moved.tls_pin_sha256.as_deref()), ("https://elsewhere.example.test", Some(pin)));
    assert!(moved.secret_sha256.is_some() && moved.secret_sha256 != saved.secret_sha256);
    // Without the protected-host list nothing is saved (Astra P1 #2).
    lab.bridge.snapshot_down.store(true, Ordering::SeqCst);
    let calls = lab.bridge.calls().len();
    let r = post_edit(edit("Core router 3", "", "mikrotik", "basic", pin, "")).await;
    assert_eq!(r.status, 503, "{}", r.body);
    assert_eq!(lab.bridge.calls().len(), calls);
    lab.bridge.snapshot_down.store(false, Ordering::SeqCst);

    // The allowlist: a toggle, an add (switched off), and protected machines refused, not asked.
    let r = lab.post("/actions/allowlist/toggle", &cookie, &[("csrf", &csrf), ("host_id", "demo-sandbox"), ("enabled", "false")]).await;
    assert_eq!((r.status, r.header("location")), (303, crate::views::quarantine::ALLOWLIST_ANCHOR));
    assert!(!lab.snap().allowlist_hosts[0].enabled);
    let calls = lab.bridge.calls().len();
    for host in ["spudguard", "demo-router", "spudguard-gateway.example.test"] {
        let r = lab.post("/actions/allowlist/toggle", &cookie, &[("csrf", &csrf), ("host_id", host), ("enabled", "true")]).await;
        assert_eq!(r.status, 403, "{host}");
        assert!(r.body.contains("never quarantined"));
        let add = [("csrf", csrf.as_str()), ("host_id", host), ("network_host_id", "demo-router"), ("target_ip", "192.0.2.40"), ("max_lease_secs", "600"), ("perm_quarantine", "on")];
        assert_eq!(lab.post("/actions/allowlist/save", &cookie, &add).await.status, 403, "{host}");
    }
    // A loopback target is protected too.
    let add = [("csrf", csrf.as_str()), ("host_id", "demo-nas"), ("network_host_id", "demo-router"), ("target_ip", "127.0.0.1"), ("max_lease_secs", "600"), ("perm_quarantine", "on")];
    assert_eq!(lab.post("/actions/allowlist/save", &cookie, &add).await.status, 403);
    for (field, value) in [("perm_root_shell", "on"), ("perm_quarantine", "yes"), ("max_lease_secs", "7200"), ("target_ip", "not an address"), ("network_host_id", "no-such-host")] {
        let mut add = vec![("csrf", csrf.as_str()), ("host_id", "demo-nas"), ("network_host_id", "demo-router"), ("target_ip", "192.0.2.41"), ("max_lease_secs", "600"), ("perm_quarantine", "on")];
        add.retain(|(k, _)| *k != field);
        add.push((field, value));
        assert_eq!(lab.post("/actions/allowlist/save", &cookie, &add).await.status, 400, "{field}={value}");
    }
    assert_eq!(lab.bridge.calls().len(), calls);
    // Wave 36A (Astra P2 #1): what the provider needs to isolate the machine. UniFi needs its
    // MAC, Proxmox VE its guest id, the firewalls its address; a MAC is a unicast one.
    for (network_host, field, value, code) in [
        ("demo-router", "target_mac", "", "target_mac_required_for_unifi"),
        ("demo-hypervisor", "proxmox_vmid", "", "proxmox_vmid_required_for_proxmox"),
        ("mt-core", "target_ip", "", "target_ip_required"),
        ("demo-router", "target_mac", "01:00:5e:90:10:01", "target_mac_invalid"),
        ("demo-router", "target_mac", "00:00:00:00:00:00", "target_mac_invalid"),
        ("demo-router", "target_mac", "00:00:5e:00:53", "target_mac_invalid"),
    ] {
        let mut add = vec![("csrf", csrf.as_str()), ("host_id", "demo-nas"), ("network_host_id", network_host), ("target_ip", "192.0.2.41"), ("max_lease_secs", "600"), ("perm_quarantine", "on")];
        add.retain(|(k, _)| *k != field);
        if !value.is_empty() {
            add.push((field, value));
        }
        let r = lab.post("/actions/allowlist/save", &cookie, &add).await;
        assert!(r.status == 400 && r.body.contains(code), "{network_host} {field}={value}: {}", r.body);
    }
    assert_eq!(lab.bridge.calls().len(), calls);
    // The full form, every field and every permission at once, is taken (24-field ceiling).
    let full = [
        ("csrf", csrf.as_str()),
        ("host_id", "demo-nas"),
        ("network_host_id", "demo-router"),
        ("target_ip", "192.0.2.41"),
        ("target_mac", "00-00-5E-00-53-41"),
        ("proxmox_vmid", ""),
        ("max_lease_secs", "600"),
        ("opt_in_reason", "Lab NAS"),
        ("perm_quarantine", "on"),
        ("perm_collect_evidence", "on"),
        ("perm_line3_quarantine_inspect", "on"),
        ("perm_line3_quarantine_repair", "on"),
        ("perm_block_remote_ip", "on"),
        ("require_owner_release", "on"),
    ];
    assert_eq!(lab.post("/actions/allowlist/save", &cookie, &full).await.status, 303);
    let nas = lab.snap().allowlist_hosts.into_iter().find(|h| h.host_id == "demo-nas").unwrap();
    assert!(!nas.enabled && nas.require_owner_release && nas.allowed_permissions.len() == 5);
    assert_eq!(nas.target_mac.as_deref(), Some("00:00:5e:00:53:41"), "kept in its canonical form");
    let add = [("csrf", csrf.as_str()), ("host_id", "demo-nas"), ("network_host_id", "demo-router"), ("target_ip", "192.0.2.41"), ("target_mac", "00:00:5e:00:53:41"), ("max_lease_secs", "600"), ("perm_quarantine", "on"), ("perm_collect_evidence", "on"), ("require_owner_release", "on")];
    assert_eq!(lab.post("/actions/allowlist/save", &cookie, &add).await.status, 303);
    let nas = lab.snap().allowlist_hosts.into_iter().find(|h| h.host_id == "demo-nas").unwrap();
    assert!(!nas.enabled && nas.require_owner_release && nas.allowed_permissions.len() == 2);
    // Without a permission to quarantine, no target is needed.
    let watch = [("csrf", csrf.as_str()), ("host_id", "demo-cam"), ("network_host_id", "demo-router"), ("max_lease_secs", "600"), ("perm_collect_evidence", "on")];
    assert_eq!(lab.post("/actions/allowlist/save", &cookie, &watch).await.status, 303);
    // Without the protected-host list, neither a save nor a toggle is asked (Astra P1 #2).
    lab.bridge.snapshot_down.store(true, Ordering::SeqCst);
    let calls = lab.bridge.calls().len();
    let r = lab.post("/actions/allowlist/save", &cookie, &add).await;
    assert!(r.status == 503 && r.body.contains("The protected-host list could not be read."), "{}", r.body);
    let r = lab.post("/actions/allowlist/toggle", &cookie, &[("csrf", &csrf), ("host_id", "demo-nas"), ("enabled", "true")]).await;
    assert!(r.status == 503 && r.body.contains("The protected-host list could not be read."), "{}", r.body);
    assert_eq!(lab.bridge.calls().len(), calls);
    lab.bridge.snapshot_down.store(false, Ordering::SeqCst);
    // The page's protected rows have a locked switch and no form.
    let page = lab.get("/settings?tab=actions", &cookie).await.body;
    let protected = &page[page.find("sg-protected").unwrap()..];
    assert!(protected[..protected.find("</li>").unwrap()].contains("disabled") && !protected[..protected.find("</li>").unwrap()].contains("<form"));
}

#[tokio::test]
async fn quarantine_cards_on_machines_needs_you_and_the_case_with_release_undo_and_repair() {
    let lab = Lab::new();
    let case = DemoLive::case_id();
    // Signed in but locked: the cards show, with nothing to press.
    let (cookie, csrf) = lab.sign_in().await;
    for path in ["/machines", "/needs-you", &format!("/cases/{case}")] {
        let r = lab.get(path, &cookie).await;
        assert_eq!(r.status, 200, "{path}");
        hygienic(&r.body, path);
        assert!(r.body.contains("Awaiting Release") || r.body.contains("QUARANTINED"), "{path}");
        assert!(!r.body.contains("action=\"/actions/quarantine/release\""), "{path}");
    }
    lab.unlock(&cookie, &csrf).await;
    let machines = lab.get("/machines", &cookie).await.body;
    for words in ["id=\"machine-actions\"", "Awaiting Release", "View lease", "demo-sandbox", "Protected \u{2014} never quarantined", "action=\"/actions/quarantine/release\"", "/settings?tab=actions#allowlist"] {
        assert!(machines.contains(words), "{words}");
    }
    let needs = lab.get("/needs-you", &cookie).await.body;
    assert!(needs.contains("id=\"quarantine-needs\"") && needs.contains("Learning Dry-Run") && needs.contains("Undo Line 3 Change"));
    let page = lab.get(&format!("/cases/{case}"), &cookie).await.body;
    hygienic(&page, "case");
    for words in ["id=\"case-quarantine\"", "Stop and disable a unit", "undo-demo-0001", "action=\"/actions/quarantine/undo\"", "action=\"/actions/quarantine/repair\"", "Ask Line 3 to Inspect/Repair", "id=\"community-share\""] {
        assert!(page.contains(words), "{words}");
    }
    let back = format!("/cases/{case}#case-quarantine");
    let r = lab.post("/actions/quarantine/repair", &cookie, &[("csrf", &csrf), ("lease_id", crate::demo::DEMO_LEASE)]).await;
    assert_eq!((r.status, r.header("location")), (303, back.as_str()));
    let r = lab.post("/actions/quarantine/undo", &cookie, &[("csrf", &csrf), ("lease_id", crate::demo::DEMO_LEASE), ("undo_id", crate::demo::DEMO_UNDO)]).await;
    assert!(r.status == 200 && r.body.contains("sample_undone") && r.body.contains("Line 3's change was undone."), "{}", r.body);
    // An outcome that does not confirm the restore is never said as one (Astra P1 #7).
    for said in ["undo_pending", "snapshot_missing", ""] {
        *lab.bridge.undo_says.lock().unwrap() = Some(said.to_owned());
        let r = lab.post("/actions/quarantine/undo", &cookie, &[("csrf", &csrf), ("lease_id", crate::demo::DEMO_LEASE), ("undo_id", crate::demo::DEMO_UNDO)]).await;
        assert_eq!(r.status, 200, "{said}");
        assert!(r.body.contains("The undo was not confirmed.") && !r.body.contains("change was undone."), "{said}: {}", r.body);
    }
    *lab.bridge.undo_says.lock().unwrap() = None;
    let r = lab.post("/actions/quarantine/undo", &cookie, &[("csrf", &csrf), ("lease_id", crate::demo::DEMO_LEASE), ("undo_id", "../etc")]).await;
    assert_eq!(r.status, 400);
    let r = lab.post("/actions/quarantine/release", &cookie, &[("csrf", &csrf), ("lease_id", crate::demo::DEMO_LEASE)]).await;
    assert_eq!((r.status, r.header("location")), (303, back.as_str()));
    let s = lab.snap();
    assert!(s.active_leases.is_empty() && s.recent_leases[0].state == "released");
    assert!(lab.get(&format!("/cases/{case}"), &cookie).await.body.contains(">Released<"));
    let r = lab.post("/actions/quarantine/release", &cookie, &[("csrf", &csrf), ("lease_id", crate::demo::DEMO_LEASE)]).await;
    assert!(r.status == 502 && r.body.contains("lease_not_found"));
}

#[tokio::test]
async fn the_community_share_builds_a_preview_and_both_downloads_and_fails_closed() {
    let lab = Lab::new();
    let case = DemoLive::case_id();
    let path = format!("/cases/{case}/community-export");
    let ask = |format: &'static str| vec![("contribution_kind", "true_attack"), ("owner_ruling", "suspicious"), ("note", "Seen once here."), ("extra_terms", "labname, other words"), ("format", format)];
    // Signed out: to the sign-in page. Wrong origin: refused. No CSRF: refused.
    let r = lab.post(&path, "", &ask("preview")).await;
    assert!(r.status == 303 && r.header("location").starts_with("/sign-in"));
    let (cookie, csrf) = lab.sign_in().await;
    let body = form(&ask("preview"));
    let r = lab.send_to(&lab.app, "POST", &path, &[("origin", "https://evil.example.test"), ("content-type", FORM), ("cookie", cookie.as_str())], &body).await;
    assert_eq!((r.status, r.body.as_str()), (403, "origin_refused"));
    assert_eq!(lab.post(&path, &cookie, &ask("preview")).await.status, 403);
    assert!(lab.share.asked.lock().unwrap().is_empty());
    // Signed in is enough (no unlock): the preview, with what to copy and what to download.
    let with = |format: &'static str| {
        let mut v = vec![("csrf", csrf.as_str())];
        v.extend(ask(format));
        v
    };
    let r = lab.post(&path, &cookie, &with("preview")).await;
    assert_eq!(r.status, 200, "{}", r.body);
    hygienic(&r.body, "community preview");
    for words in ["Sanitized preview", "values replaced", "What the scrub replaced", "Before you share it", "id=\"cs-markdown\" readonly", "id=\"cs-json\" readonly", "Download .json", "Download .md", "Share a Sanitized Case", crate::views::quarantine::COMMUNITY_HEADING] {
        assert!(r.body.contains(words), "{words}");
    }
    assert!(!r.body.contains("100%"), "no promise the scrub cannot keep");
    // Each download names the exact preview it was reviewed from (Astra P1 #5).
    let review = hidden(&r.body, "expected_sha256");
    assert!(crate::validate::is_sha256_hex(&review), "{review}");
    assert_eq!(r.body.matches(&format!("name=\"expected_sha256\" value=\"{review}\"")).count(), 2);
    let asked = lab.share.asked.lock().unwrap().last().cloned().unwrap();
    assert_eq!((asked.case_id.as_str(), asked.contribution_kind.as_str(), asked.owner_ruling.as_str()), (case.as_str(), "true_attack", "suspicious"));
    assert_eq!((asked.operator_context.as_deref(), asked.extra_private_terms.as_slice()), (Some("Seen once here."), ["labname".to_owned(), "other words".to_owned()].as_slice()));
    let reviewed = |format: &'static str| {
        let mut v = with(format);
        v.push(("expected_sha256", review.as_str()));
        v
    };
    for (format, kind, ext) in [("json", "application/json", ".json"), ("markdown", "text/markdown; charset=utf-8", ".md")] {
        let r = lab.post(&path, &cookie, &reviewed(format)).await;
        assert_eq!((r.status, r.header("content-type")), (200, kind), "{format}");
        assert!(r.header("content-disposition").starts_with("attachment; filename=\"spudguard-community-case-") && r.header("content-disposition").ends_with(&format!("{ext}\"")));
        assert_eq!(r.header("x-content-type-options"), "nosniff");
        if format == "json" {
            let v: serde_json::Value = serde_json::from_str(&r.body).unwrap();
            assert_eq!(v["contribution_kind"], "true_attack");
        } else {
            assert!(r.body.starts_with("## Shared sanitized case"));
        }
    }
    // A download without the digest, with one that is not a digest, or a preview that names
    // one: refused before the bridge. A digest of other bytes: refused, nothing served.
    let n = lab.share.asked.lock().unwrap().len();
    for v in [with("json"), with("markdown"), {
        let mut v = reviewed("json");
        v.pop();
        v.push(("expected_sha256", "not-a-digest"));
        v
    }, {
        let mut v = with("preview");
        v.push(("expected_sha256", review.as_str()));
        v
    }] {
        assert_eq!(lab.post(&path, &cookie, &v).await.status, 400, "{v:?}");
    }
    assert_eq!(lab.share.asked.lock().unwrap().len(), n);
    let other = "0".repeat(64);
    for format in ["json", "markdown"] {
        let mut v = with(format);
        v.push(("expected_sha256", other.as_str()));
        let r = lab.post(&path, &cookie, &v).await;
        assert_eq!(r.status, 409, "{format}");
        assert!(r.body.contains("The bundle changed since you reviewed it.") && r.header("content-disposition").is_empty(), "{}", r.body);
    }
    // Other words to strip make other bytes: the earlier review does not cover them.
    let mut v: Vec<(&str, &str)> = reviewed("json").into_iter().filter(|(k, _)| *k != "extra_terms").collect();
    v.push(("extra_terms", "a different word"));
    assert_eq!(lab.post(&path, &cookie, &v).await.status, 409);
    // Values that are not of the form's choices, and too much, are refused before the bridge.
    let n = lab.share.asked.lock().unwrap().len();
    for (field, value) in [("contribution_kind", "upload_everything"), ("owner_ruling", "x"), ("format", "zip")] {
        let mut v: Vec<(&str, &str)> = with("preview").into_iter().filter(|(k, _)| *k != field).collect();
        v.push((field, value));
        assert_eq!(lab.post(&path, &cookie, &v).await.status, 400, "{field}");
    }
    let long = "x".repeat(700);
    let mut v: Vec<(&str, &str)> = with("preview").into_iter().filter(|(k, _)| *k != "note").collect();
    v.push(("note", &long));
    assert_eq!(lab.post(&path, &cookie, &v).await.status, 400);
    assert_eq!(lab.share.asked.lock().unwrap().len(), n);
    // A bundle in which the console still finds a private address is never shown or served.
    lab.share.leak.store(true, Ordering::SeqCst);
    for format in ["preview", "json", "markdown"] {
        let r = lab.post(&path, &cookie, &if format == "preview" { with(format) } else { reviewed(format) }).await;
        assert_eq!(r.status, 502, "{format}");
        assert!(r.body.contains("community_export_private_data") && !r.body.contains(".0.7"), "{format}");
    }
    // Not offered: a console whose export does not offer the share.
    let r = lab.post_to(&lab.bare, &path, &cookie, &with("preview")).await;
    assert_eq!(r.status, 409);
    // A path that is not a case's is no form.
    let r = lab.post("/cases/evt-short/community-export", &cookie, &with("preview")).await;
    assert_eq!((r.status, r.body.as_str()), (403, "csrf_required"));
}

#[tokio::test]
async fn the_setup_guide_offers_trial_learning_live_and_the_switches_render_cleanly_everywhere() {
    let lab = Lab::new();
    let (cookie, _) = lab.unlocked().await;
    let setup = lab.get("/setup", &cookie).await.body;
    hygienic(&setup, "/setup");
    for words in ["id=\"setup-operating-mode\"", "Trial \u{2192} Learning \u{2192} Live", "/settings?tab=actions", "/settings?tab=mode#site-mode", "starts in <strong>Trial</strong>"] {
        assert!(setup.contains(words), "{words}");
    }
    for path in ["/settings", "/settings?tab=mode", "/settings?tab=actions", "/playbooks", "/machines", "/needs-you", "/setup", "/models"] {
        let r = lab.get(path, &cookie).await;
        assert_eq!(r.status, 200, "{path}");
        hygienic(&r.body, path);
        assert!(!r.body.contains("1 to 60 calls"), "{path}");
    }
    // The stylesheet has the switch, the mode bar, the kill switch and the cards, and none of the
    // refused patterns.
    let css = crate::assets::STYLESHEET;
    for rule in [".sg-switch {", ".sg-switch[aria-pressed=\"true\"] .sg-switch-thumb", ".sg-mode-bar {", ".sg-kill-switch {", ".sg-quarantine-card", ".sg-community-card", "min-height: var(--touch)", ".sg-switch:focus-visible"] {
        assert!(css.contains(rule), "{rule}");
    }
    let ours = &css[css.find("Wave 35G: Actions & Quarantine").unwrap()..];
    for never in ["max-width", "border-left", "border-inline-start", "!important", "animation:"] {
        assert!(!ours.contains(never), "{never}");
    }
    // Wave 36A: the lock reason, the drawn check mark, the disclosure chevron, the checklist
    // beside the shared text, and a forced-colours fallback.
    for rule in [".sg-switch-why {", ".sg-mode-check {", "> summary::before {", "[open] > summary::before { transform: rotate(45deg); }", ".sg-share-check {", "@media (forced-colors: active) {"] {
        assert!(ours.contains(rule), "{rule}");
    }
    // Every transition moves only for a person who has not asked for less motion, and only with
    // the console's motion on.
    let calm = ours.find("@media (prefers-reduced-motion: no-preference) {").expect("the motion block");
    let calm_end = calm + ours[calm..].find("\n}").unwrap();
    for (at, _) in ours.match_indices("transition:") {
        assert!((calm..calm_end).contains(&at), "a transition outside the motion block at {at}");
        let line = &ours[ours[..at].rfind('\n').unwrap()..at];
        assert!(line.contains("[data-motion=\"on\"]"), "{line}");
    }
    for line in crate::server::server_page_tests::without_css_comments(ours).lines() {
        assert_eq!(crate::server::server_page_tests::css_colour_literal(line), None, "{line}");
    }
}

#[test]
fn the_config_flag_is_off_unless_named_and_needs_sign_in() {
    let parse = |extra: &str| -> Config { toml::from_str(&format!("bind = \"127.0.0.1:8080\"\ntoken_file = \"/x/token\"\n{extra}")).unwrap() };
    assert!(!parse("").allow_quarantine_actions);
    assert!(parse("allow_quarantine_actions = true\n").validate().is_err());
    let on = parse("operator_store = \"/x/operator.sqlite\"\nallow_quarantine_actions = true\n");
    assert!(on.allow_quarantine_actions && on.any_bridge() && on.validate().is_ok());
}

#[tokio::test]
async fn community_preview_cache_serves_exact_reviewed_bytes_across_random_salts_and_isolates_sessions() {
    fn fields<'a>(csrf: &'a str, format: &'static str, expected: Option<&'a str>) -> Vec<(&'static str, &'a str)> {
        let mut v = vec![
            ("csrf", csrf),
            ("contribution_kind", "true_attack"),
            ("owner_ruling", "suspicious"),
            ("note", "Random salt drill."),
            ("extra_terms", "labname"),
            ("format", format),
        ];
        if let Some(e) = expected {
            v.push(("expected_sha256", e));
        }
        v
    }
    let lab = Lab::new();
    lab.share.vary_salt.store(true, Ordering::SeqCst);
    let (cookie_a, csrf_a) = lab.sign_in().await;
    let (cookie_b, csrf_b) = lab.sign_in().await;
    let case = DemoLive::case_id();
    let path = format!("/cases/{case}/community-export");
    let preview = lab.post(&path, &cookie_a, &fields(&csrf_a, "preview", None)).await;
    assert_eq!(preview.status, 200, "{}", preview.body);
    let review = hidden(&preview.body, "expected_sha256");
    assert!(preview.body.contains("host-salt00000000"), "first salt shown in preview");

    // Both JSON and Markdown downloads serve the exact reviewed bytes without regenerating a new salt.
    let json_dl = lab.post(&path, &cookie_a, &fields(&csrf_a, "json", Some(&review))).await;
    assert_eq!(json_dl.status, 200, "{}", json_dl.body);
    assert!(json_dl.body.contains("host-salt00000000"), "exact reviewed JSON served");
    let md_dl = lab.post(&path, &cookie_a, &fields(&csrf_a, "markdown", Some(&review))).await;
    assert_eq!(md_dl.status, 200, "{}", md_dl.body);
    assert!(md_dl.body.contains("host-salt00000000"), "exact reviewed Markdown served");

    // A different signed-in session cannot read session A's cached preview.
    let other_sess = lab.post(&path, &cookie_b, &fields(&csrf_b, "json", Some(&review))).await;
    assert_eq!(other_sess.status, 409, "other session must not reuse cached preview");

    // After the 15-minute TTL expires, the cached preview is gone and fresh salt mismatches -> 409.
    lab.time.fetch_add(901, Ordering::SeqCst);
    let expired = lab.post(&path, &cookie_a, &fields(&csrf_a, "json", Some(&review))).await;
    assert_eq!(expired.status, 409, "expired preview must not be served");
}

#[test]
fn undo_confirmed_accepts_spudd_undo_restored_code_and_rejects_unknown_codes() {
    assert!(super::undo_confirmed("undo_restored"));
    assert!(super::undo_confirmed("exact_undo_restored"));
    assert!(!super::undo_confirmed("ok"));
    assert!(!super::undo_confirmed("unknown_undo_snapshot"));
    assert!(!super::undo_confirmed(""));
}

#[tokio::test]
async fn concurrent_re_preview_failure_prevents_stale_earlier_preview_from_repopulating_cache() {
    fn fields<'a>(csrf: &'a str, format: &'static str, expected: Option<&'a str>) -> Vec<(&'static str, &'a str)> {
        let mut v = vec![
            ("csrf", csrf),
            ("contribution_kind", "true_attack"),
            ("owner_ruling", "suspicious"),
            ("note", "Concurrency race drill."),
            ("extra_terms", "labname"),
            ("format", format),
        ];
        if let Some(e) = expected {
            v.push(("expected_sha256", e));
        }
        v
    }
    let lab = Lab::new();
    lab.share.vary_salt.store(true, Ordering::SeqCst);
    let entered = std::sync::Arc::new(std::sync::Barrier::new(2));
    let release = std::sync::Arc::new(std::sync::Barrier::new(2));
    *lab.share.hold_first.lock().unwrap() = Some((entered.clone(), release.clone()));

    let (cookie, csrf) = lab.sign_in().await;
    let case = DemoLive::case_id();
    let path = format!("/cases/{case}/community-export");

    // 1. Start preview #1 (clean, paused mid-export while holding generation 1).
    // 2. While preview #1 is still in flight, start an identical re-preview #2 that fails privacy (502).
    // 3. Release preview #1 so its clean export completes AFTER preview #2 failed.
    let f1 = fields(&csrf, "preview", None);
    let f2 = fields(&csrf, "preview", None);
    let first_fut = lab.post(&path, &cookie, &f1);
    let second_fut = async {
        tokio::task::spawn_blocking(move || entered.wait()).await.unwrap();
        lab.share.leak.store(true, Ordering::SeqCst);
        let second = lab.post(&path, &cookie, &f2).await;
        assert_eq!(second.status, 502, "re-preview #2 must fail privacy check");
        lab.share.leak.store(false, Ordering::SeqCst);
        tokio::task::spawn_blocking(move || release.wait()).await.unwrap();
    };
    let (first_reply, ()) = tokio::join!(first_fut, second_fut);
    assert_eq!(first_reply.status, 200, "{}", first_reply.body);
    let stale_review = hidden(&first_reply.body, "expected_sha256");

    // 4. Preview #1 must NOT have repopulated the cache: downloading its digest must get 409 (fresh salt mismatch).
    let dl = lab.post(&path, &cookie, &fields(&csrf, "json", Some(&stale_review))).await;
    assert_eq!(dl.status, 409, "stale earlier preview must not populate cache after later re-preview");
}

// ------------------------------------------------------------------- community batch (38B)

const BATCH_PATH: &str = crate::phone::COMMUNITY_BATCH_PATH;

fn batch_fields<'a>(csrf: &'a str, limit: &'a str, format: &'static str, expected: Option<&'a str>) -> Vec<(&'static str, &'a str)> {
    let mut v = vec![("csrf", csrf), ("limit", limit), ("filter", "high_critical"), ("extra_terms", "labname, Pat Example"), ("format", format)];
    if let Some(e) = expected {
        v.push(("expected_sha256", e));
    }
    v
}

#[tokio::test]
async fn the_community_batch_previews_then_serves_the_exact_reviewed_jsonl_and_fails_closed() {
    let lab = Lab::new();
    lab.share.vary_salt.store(true, Ordering::SeqCst);
    // Signed out: to the sign-in page. Wrong origin: refused. No CSRF: refused. Nothing asked.
    let r = lab.post(BATCH_PATH, "", &batch_fields("", "25", "preview", None)[1..]).await;
    assert!(r.status == 303 && r.header("location").starts_with("/sign-in"), "{}", r.status);
    let (cookie, csrf) = lab.sign_in().await;
    let body = form(&batch_fields(&csrf, "25", "preview", None));
    let r = lab.send_to(&lab.app, "POST", BATCH_PATH, &[("origin", "https://evil.example.test"), ("content-type", FORM), ("cookie", cookie.as_str())], &body).await;
    assert_eq!((r.status, r.body.as_str()), (403, "origin_refused"));
    assert_eq!(lab.post(BATCH_PATH, &cookie, &batch_fields(&csrf, "25", "preview", None)[1..]).await.status, 403);
    assert!(lab.share.batch_asked.lock().unwrap().is_empty());

    // The case list offers the card to a signed-in session; a case's share links to it.
    let list = lab.get("/case-list", &cookie).await;
    assert_eq!(list.status, 200);
    hygienic(&list.body, "/case-list");
    for words in ["id=\"community-batch-share\"", crate::views::quarantine::COMMUNITY_BATCH_HEADING, &format!("action=\"{BATCH_PATH}\""), "1 to 5,000 cases", "name=\"limit\" value=\"500\"", "All recent cases", "Ruled cases only", "High &amp; critical only", "Suspicious &amp; worth a look", "Extra private words to strip", "Build sanitized batch preview", "nothing is ever sent automatically"] {
        assert!(list.body.contains(words), "{words}");
    }
    let case = lab.get(&format!("/cases/{}", DemoLive::case_id()), &cookie).await.body;
    assert!(case.contains(crate::views::quarantine::COMMUNITY_BATCH_JUMP) && case.contains("href=\"/case-list#community-batch-share\""));

    // Signed in is enough (no unlock): the preview.
    let r = lab.post(BATCH_PATH, &cookie, &batch_fields(&csrf, "25", "preview", None)).await;
    assert_eq!(r.status, 200, "{}", r.body);
    hygienic(&r.body, "batch preview");
    for words in ["Sanitized batch preview", "Cases in the file", "Left out by the leak check", "What the scrub replaced", "id=\"cb-sample\" readonly", "Before you share it", "Download .jsonl batch", "spudguard.community-case-batch.v1", "host-00000000"] {
        assert!(r.body.contains(words), "{words}");
    }
    let review = hidden(&r.body, "expected_sha256");
    assert!(crate::validate::is_sha256_hex(&review));
    let asked = lab.share.batch_asked.lock().unwrap().last().cloned().unwrap();
    assert_eq!(asked, CommunityBatchExportRequest { limit: 25, filter: "high_critical".into(), extra_private_terms: vec!["labname".into(), "Pat Example".into()] });

    // The download is the exact reviewed file, though every build has a fresh salt: served from
    // the review, the bridge is not asked again.
    let calls = lab.share.batch_calls.load(Ordering::SeqCst);
    let r = lab.post(BATCH_PATH, &cookie, &batch_fields(&csrf, "25", "jsonl", Some(&review))).await;
    assert_eq!((r.status, r.header("content-type")), (200, "application/x-ndjson; charset=utf-8"), "{}", r.body);
    let disposition = r.header("content-disposition");
    assert!(disposition.starts_with("attachment; filename=\"spudguard-community-batch-25-") && disposition.ends_with(".jsonl\""), "{disposition}");
    assert_eq!((r.header("x-content-type-options"), r.header("cache-control")), ("nosniff", "no-store"));
    assert_eq!(r.body.lines().count(), 26);
    assert!(r.body.contains("host-00000000") && r.body.lines().next().unwrap().contains("\"schema\":\"spudguard.community-case-batch.v1\""));
    assert_eq!(lab.share.batch_calls.load(Ordering::SeqCst), calls);
    assert!(disposition.contains(&{
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(r.body.as_bytes()))[..16].to_owned()
    }));

    // Out of bounds, out of the form's choices, or a download that names no review: refused
    // before the bridge.
    let n = lab.share.batch_asked.lock().unwrap().len();
    for limit in ["0", "5001", "-1", "abc", "", "99999"] {
        assert_eq!(lab.post(BATCH_PATH, &cookie, &batch_fields(&csrf, limit, "preview", None)).await.status, 400, "{limit}");
    }
    for (field, value) in [("filter", "everything"), ("format", "zip")] {
        let mut v: Vec<(&str, &str)> = batch_fields(&csrf, "25", "preview", None).into_iter().filter(|(k, _)| *k != field).collect();
        v.push((field, value));
        assert_eq!(lab.post(BATCH_PATH, &cookie, &v).await.status, 400, "{field}");
    }
    assert_eq!(lab.post(BATCH_PATH, &cookie, &batch_fields(&csrf, "25", "jsonl", None)).await.status, 400);
    assert_eq!(lab.post(BATCH_PATH, &cookie, &batch_fields(&csrf, "25", "preview", Some(&review))).await.status, 400);
    assert_eq!(lab.post(BATCH_PATH, &cookie, &batch_fields(&csrf, "25", "jsonl", Some("not-a-digest"))).await.status, 400);
    assert_eq!(lab.share.batch_asked.lock().unwrap().len(), n);

    // A digest of other bytes, another request, or another session: 409, nothing served.
    let other = "0".repeat(64);
    let r = lab.post(BATCH_PATH, &cookie, &batch_fields(&csrf, "25", "jsonl", Some(&other))).await;
    assert!(r.status == 409 && r.header("content-disposition").is_empty() && r.body.contains("changed since you reviewed it"), "{}", r.status);
    assert_eq!(lab.post(BATCH_PATH, &cookie, &batch_fields(&csrf, "26", "jsonl", Some(&review))).await.status, 409);
    let (cookie_b, csrf_b) = lab.sign_in().await;
    assert_eq!(lab.post(BATCH_PATH, &cookie_b, &batch_fields(&csrf_b, "25", "jsonl", Some(&review))).await.status, 409, "another session");
    assert_eq!(lab.post(BATCH_PATH, &cookie, &batch_fields(&csrf, "25", "jsonl", Some(&review))).await.status, 200, "still the owner's");

    // The most a batch may hold: 5,000 cases, previewed and downloaded.
    let r = lab.post(BATCH_PATH, &cookie, &batch_fields(&csrf, "5,000", "preview", None)).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let most = hidden(&r.body, "expected_sha256");
    let r = lab.post(BATCH_PATH, &cookie, &batch_fields(&csrf, "5,000", "jsonl", Some(&most))).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body.lines().count(), 5_001);
    assert!(r.header("content-disposition").starts_with("attachment; filename=\"spudguard-community-batch-5000-"));
    // A new preview of the session replaced the earlier review.
    assert_eq!(lab.post(BATCH_PATH, &cookie, &batch_fields(&csrf, "25", "jsonl", Some(&review))).await.status, 409);

    // After 15 minutes the review is gone.
    lab.time.fetch_add(901, Ordering::SeqCst);
    assert_eq!(lab.post(BATCH_PATH, &cookie, &batch_fields(&csrf, "5,000", "jsonl", Some(&most))).await.status, 409, "expired");

    // A batch in which the console still finds a private address is never shown.
    lab.share.leak.store(true, Ordering::SeqCst);
    let r = lab.post(BATCH_PATH, &cookie, &batch_fields(&csrf, "25", "preview", None)).await;
    assert_eq!(r.status, 502);
    assert!(r.body.contains("community_batch_private_data") && !r.body.contains(".0.7"));
    // Not offered: a console whose export does not offer the share.
    lab.share.leak.store(false, Ordering::SeqCst);
    assert_eq!(lab.post_to(&lab.bare, BATCH_PATH, &cookie, &batch_fields(&csrf, "25", "preview", None)).await.status, 409);
    assert!(!lab.send_to(&lab.bare, "GET", "/case-list", &[("cookie", cookie.as_str())], "").await.body.contains("community-batch-share"));
}

#[tokio::test]
async fn a_batch_re_preview_that_fails_while_an_older_one_runs_leaves_nothing_to_download() {
    let lab = Lab::new();
    lab.share.vary_salt.store(true, Ordering::SeqCst);
    let entered = std::sync::Arc::new(std::sync::Barrier::new(2));
    let release = std::sync::Arc::new(std::sync::Barrier::new(2));
    *lab.share.hold_first_batch.lock().unwrap() = Some((entered.clone(), release.clone()));
    let (cookie, csrf) = lab.sign_in().await;

    // Preview #1 pauses inside the bridge; preview #2 of the same request starts and fails the
    // privacy check; then #1 finishes clean, after #2.
    let f1 = batch_fields(&csrf, "12", "preview", None);
    let f2 = batch_fields(&csrf, "12", "preview", None);
    let first = lab.post(BATCH_PATH, &cookie, &f1);
    let second = async {
        tokio::task::spawn_blocking(move || entered.wait()).await.unwrap();
        lab.share.leak.store(true, Ordering::SeqCst);
        let r = lab.post(BATCH_PATH, &cookie, &f2).await;
        assert_eq!(r.status, 502, "re-preview #2 fails the privacy check");
        lab.share.leak.store(false, Ordering::SeqCst);
        tokio::task::spawn_blocking(move || release.wait()).await.unwrap();
    };
    let (first, ()) = tokio::join!(first, second);
    assert_eq!(first.status, 200, "{}", first.body);
    let stale = hidden(&first.body, "expected_sha256");
    // #1 may not fill the cache after the newer #2: its download is refused.
    let r = lab.post(BATCH_PATH, &cookie, &batch_fields(&csrf, "12", "jsonl", Some(&stale))).await;
    assert_eq!(r.status, 409, "a stale earlier preview must not populate the cache");
    // A fresh preview works again.
    let r = lab.post(BATCH_PATH, &cookie, &batch_fields(&csrf, "12", "preview", None)).await;
    let review = hidden(&r.body, "expected_sha256");
    assert_eq!(lab.post(BATCH_PATH, &cookie, &batch_fields(&csrf, "12", "jsonl", Some(&review))).await.status, 200);
}

/// Wave 39J (Astra R7 P1 #4): the console's own check refuses every kind of survivor, not only a
/// private IPv4 address: a public or documentation address, IPv6, an internal host name, a
/// credential (also one given to a flag with a blank), an e-mail address, a MAC and a home
/// folder; and still passes the demo's bundle and its largest batch, whose pseudonyms, markers,
/// digests and schema names are what a bundle is made of. Leaks are built while the test runs.
#[test]
fn the_share_refuses_every_surviving_kind_not_only_private_addresses() {
    let req = CommunityExportRequest {
        case_id: crate::demo::DEMO_CASE.into(),
        contribution_kind: "true_attack".into(),
        owner_ruling: "suspicious".into(),
        operator_context: Some("Seen once.".into()),
        extra_private_terms: vec![],
    };
    let a = crate::demo::community_artifact(&req).unwrap();
    assert_eq!(crate::bridges::community_artifact_refusal(&a), None);
    let most = CommunityBatchExportRequest { limit: crate::bridges::MAX_COMMUNITY_BATCH_CASES, filter: "all".into(), extra_private_terms: vec![] };
    let batch = crate::demo::community_batch_artifact(&most).unwrap();
    assert_eq!(crate::bridges::community_batch_artifact_refusal(&batch), None);
    let v4 = |a: u8, b: u8, c: u8, d: u8| format!("{a}.{b}.{c}.{d}");
    let leaks = [
        v4(203, 0, 113, 42),
        v4(198, 51, 100, 9),
        ["2001", "db8::9"].join(":"),
        ["fe80", ":1"].join(":"),
        ["db01", "internal"].join("."),
        ["box", "local"].join("."),
        ["node", "lan"].join("."),
        ["host", "ts", "net"].join("."),
        ["pass", "word=", "Synthetic9"].concat(),
        ["--pass", "word ", "mysecret"].concat(),
        ["Bear", "er ", "abcdefghijklmnop0123"].concat(),
        ["ghp_", "abcdefghijklmnop", "0123456789"].concat(),
        ["ops", "example.test"].join("@"),
        ["aa", "bb", "cc", "dd", "ee", "0f"].join(":"),
        ["/ho", "me/", "casey/x"].concat(),
    ];
    for leak in &leaks {
        // In the bundle's JSON, where the scrub's marker was.
        let mut single = a.clone();
        single.json = single.json.replacen("<ip-redacted>", leak, 1);
        assert_ne!(single.json, a.json);
        assert_eq!(crate::bridges::community_artifact_refusal(&single), Some("community_export_private_data"), "{leak}");
        // In one line of the largest batch, its digest made true again.
        let mut lines = batch.clone();
        lines.jsonl = lines.jsonl.replacen("<ip-redacted>", leak, 1);
        reseal(&mut lines);
        assert_eq!(crate::bridges::community_batch_artifact_refusal(&lines), Some("community_batch_private_data"), "{leak}");
    }
}

// ------------------------------------------------- a batch built apart from its form (39N)

const STATUS_PATH: &str = crate::phone::COMMUNITY_BATCH_STATUS_PATH;

/// A lab whose batch preview form waits only `ms` milliseconds for its build.
fn lab_waiting(ms: u64) -> Lab {
    super::TEST_BATCH_SYNC_WAIT.with(|w| w.set(Some(std::time::Duration::from_millis(ms))));
    let lab = Lab::new();
    super::TEST_BATCH_SYNC_WAIT.with(|w| w.set(None));
    lab
}

/// The job token of a 303 to the page that follows a build.
fn job_of(r: &Reply) -> String {
    assert_eq!((r.status, r.header("cache-control")), (303, "no-store"), "{}", r.body);
    let token = r.header("location").strip_prefix(&format!("{STATUS_PATH}?job=")).unwrap_or_else(|| panic!("{}", r.header("location"))).to_owned();
    assert!(token.len() == 32 && token.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "{token}");
    token
}

impl Lab {
    /// The page that follows a build, once the build is no longer running.
    async fn followed(&self, token: &str, cookie: &str) -> Reply {
        for _ in 0..600 {
            let r = self.get(&format!("{STATUS_PATH}?job={token}"), cookie).await;
            if !(r.status == 200 && r.body.contains("Building sanitized batch")) {
                return r;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("the batch build did not finish");
    }

    /// A preview form's answer, followed to its end when it was answered before its build was.
    async fn preview_settled(&self, cookie: &str, fields: &[(&str, &str)]) -> Reply {
        let r = self.post(BATCH_PATH, cookie, fields).await;
        if r.status == 303 { self.followed(&job_of(&r), cookie).await } else { r }
    }

    fn gate(&self, closed: bool) {
        let (shut, opened) = &self.share.batch_gate;
        *shut.lock().unwrap() = closed;
        opened.notify_all();
    }
}

/// Wave 39N: a batch whose build takes longer than the form waits is answered with a 303 to a page
/// of its own, which only the session that asked can see: while it runs, a page with no script
/// that looks again by itself; then the same preview, whose download is the exact reviewed file.
#[tokio::test]
async fn a_slow_batch_is_followed_on_its_own_page_then_previewed_and_downloaded() {
    let lab = lab_waiting(50);
    lab.share.vary_salt.store(true, Ordering::SeqCst);
    let entered = std::sync::Arc::new(std::sync::Barrier::new(2));
    let release = std::sync::Arc::new(std::sync::Barrier::new(2));
    *lab.share.hold_first_batch.lock().unwrap() = Some((entered.clone(), release.clone()));
    let (cookie, csrf) = lab.sign_in().await;

    let r = lab.post(BATCH_PATH, &cookie, &batch_fields(&csrf, "5,000", "preview", None)).await;
    let token = job_of(&r);
    let status = format!("{STATUS_PATH}?job={token}");
    // The build is inside the bridge now.
    tokio::task::spawn_blocking(move || entered.wait()).await.unwrap();
    let running = lab.get(&status, &cookie).await;
    assert_eq!((running.status, running.header("cache-control")), (200, "no-store"), "{}", running.body);
    assert_eq!((running.header("x-frame-options"), running.header("x-content-type-options")), ("DENY", "nosniff"));
    assert!(running.header("content-security-policy").contains("default-src"), "{}", running.header("content-security-policy"));
    hygienic(&running.body, "batch status");
    for words in ["<meta http-equiv=\"refresh\" content=\"2\">", "Building sanitized batch (up to 5,000 cases)\u{2026}", "Check progress", &format!("href=\"{status}\""), "Back to the cases"] {
        assert!(running.body.contains(words), "{words}");
    }
    assert!(!running.body.contains("expected_sha256"));

    // Another sign-in sees nothing of it, the same as a job that never was; signed out, the
    // sign-in page.
    let (cookie_b, csrf_b) = lab.sign_in().await;
    let other = lab.get(&status, &cookie_b).await;
    assert_eq!(other.status, 404);
    // (The page's display switches name the address asked for, as on every page; nothing else.)
    assert!(other.body.contains("This batch is not here.") && !other.body.contains("Building sanitized") && !other.body.contains("http-equiv"));
    let never = lab.get(&format!("{STATUS_PATH}?job={}", "0".repeat(32)), &cookie).await;
    assert_eq!((never.status, never.body.contains("This batch is not here.")), (404, true));
    let out = lab.send_to(&lab.app, "GET", &status, &[], "").await;
    assert!(out.status == 303 && out.header("location").starts_with("/sign-in"), "{}", out.status);

    // Built: the same preview as the form shows, and the download is the reviewed file.
    tokio::task::spawn_blocking(move || release.wait()).await.unwrap();
    let page = lab.followed(&token, &cookie).await;
    assert_eq!((page.status, page.header("cache-control")), (200, "no-store"), "{}", page.body);
    hygienic(&page.body, "batch status preview");
    for words in ["Sanitized batch preview", "Cases in the file", "id=\"cb-sample\" readonly", "Before you share it", "Download .jsonl batch", "name=\"limit\" value=\"5,000\""] {
        assert!(page.body.contains(words), "{words}");
    }
    assert!(!page.body.contains("http-equiv"));
    let review = hidden(&page.body, "expected_sha256");
    assert_eq!(lab.get(&status, &cookie_b).await.status, 404, "never another sign-in's");
    assert_eq!(lab.post(BATCH_PATH, &cookie_b, &batch_fields(&csrf_b, "5,000", "jsonl", Some(&review))).await.status, 409);
    let r = lab.post(BATCH_PATH, &cookie, &batch_fields(&csrf, "5,000", "jsonl", Some(&review))).await;
    assert_eq!((r.status, r.header("content-type"), r.header("cache-control")), (200, "application/x-ndjson; charset=utf-8", "no-store"), "{}", r.body);
    assert_eq!(r.body.lines().count(), 5_001);
    assert!(r.header("content-disposition").contains(&{
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(r.body.as_bytes()))[..16].to_owned()
    }));
    // Built once, from the bridge once.
    assert_eq!(lab.share.batch_calls.load(Ordering::SeqCst), 1);
    // After 15 minutes the page and the review are gone.
    lab.time.fetch_add(901, Ordering::SeqCst);
    assert_eq!(lab.get(&status, &cookie).await.status, 404);
}

/// Wave 39N: the page that follows a build takes exactly `job=` and a job token.
#[tokio::test]
async fn the_batch_status_page_takes_exactly_one_job_token() {
    let lab = Lab::new();
    let (cookie, _) = lab.sign_in().await;
    let hex = "0123456789abcdef".repeat(2);
    let queries = [
        String::new(),
        "?".into(),
        "?job=".into(),
        format!("?job={}", &hex[..31]),
        format!("?job={hex}0"),
        format!("?job={}", hex.to_uppercase()),
        format!("?job={hex}&x=1"),
        format!("?x=1&job={hex}"),
        format!("?job={hex}&job={hex}"),
        format!("?JOB={hex}"),
        format!("?job=%30{}", &hex[1..]),
        format!("?job={}g", &hex[..31]),
        "?job=../../x".into(),
    ];
    for q in &queries {
        assert_eq!(lab.get(&format!("{STATUS_PATH}{q}"), &cookie).await.status, 400, "{q}");
    }
    assert_eq!(lab.get(&format!("{STATUS_PATH}?job={hex}"), &cookie).await.status, 404);
}

/// Wave 39N: a build that is refused after its form was answered shows the same refusal, and every
/// build, refused or not, gives its place back: more refusals than there are places, then a batch.
#[tokio::test]
async fn a_slow_batch_that_is_refused_shows_its_refusal_and_gives_its_place_back() {
    let lab = lab_waiting(50);
    let entered = std::sync::Arc::new(std::sync::Barrier::new(2));
    let release = std::sync::Arc::new(std::sync::Barrier::new(2));
    *lab.share.hold_first_batch.lock().unwrap() = Some((entered.clone(), release.clone()));
    lab.share.leak.store(true, Ordering::SeqCst);
    let (cookie, csrf) = lab.sign_in().await;
    let token = job_of(&lab.post(BATCH_PATH, &cookie, &batch_fields(&csrf, "25", "preview", None)).await);
    tokio::task::spawn_blocking(move || entered.wait()).await.unwrap();
    tokio::task::spawn_blocking(move || release.wait()).await.unwrap();
    let r = lab.followed(&token, &cookie).await;
    assert_eq!(r.status, 502, "{}", r.body);
    assert!(r.body.contains("community_batch_private_data") && !r.body.contains(".0.7"));
    for _ in 0..3 {
        let r = lab.preview_settled(&cookie, &batch_fields(&csrf, "25", "preview", None)).await;
        assert_eq!(r.status, 502, "{}", r.body);
    }
    lab.share.leak.store(false, Ordering::SeqCst);
    let r = lab.preview_settled(&cookie, &batch_fields(&csrf, "25", "preview", None)).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let review = hidden(&r.body, "expected_sha256");
    assert_eq!(lab.post(BATCH_PATH, &cookie, &batch_fields(&csrf, "25", "jsonl", Some(&review))).await.status, 200);
}

/// Wave 39N: a bridge that panics while it builds is refused, its generation given up and its
/// place given back, every time.
#[tokio::test]
async fn a_batch_build_that_panics_is_refused_and_gives_its_place_back() {
    let lab = Lab::new();
    lab.share.panic_batch.store(true, Ordering::SeqCst);
    let (cookie, csrf) = lab.sign_in().await;
    for _ in 0..3 {
        let r = lab.post(BATCH_PATH, &cookie, &batch_fields(&csrf, "12", "preview", None)).await;
        assert_eq!(r.status, 502, "{}", r.body);
        assert!(r.body.contains("community_batch_failed"));
    }
    lab.share.panic_batch.store(false, Ordering::SeqCst);
    let r = lab.post(BATCH_PATH, &cookie, &batch_fields(&csrf, "12", "preview", None)).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let review = hidden(&r.body, "expected_sha256");
    assert_eq!(lab.post(BATCH_PATH, &cookie, &batch_fields(&csrf, "12", "jsonl", Some(&review))).await.status, 200);
}

/// Wave 39N: builds that outlast their forms still take one of the two places: a third preview
/// while two run is refused at once and the bridge is not asked; once they end, it is built.
#[tokio::test]
async fn no_more_batches_are_built_at_once_than_there_are_places() {
    let lab = lab_waiting(50);
    lab.gate(true);
    let (a, csrf_a) = lab.sign_in().await;
    let (b, csrf_b) = lab.sign_in().await;
    let job_a = job_of(&lab.post(BATCH_PATH, &a, &batch_fields(&csrf_a, "12", "preview", None)).await);
    let job_b = job_of(&lab.post(BATCH_PATH, &b, &batch_fields(&csrf_b, "13", "preview", None)).await);
    let busy = lab.post(BATCH_PATH, &a, &batch_fields(&csrf_a, "14", "preview", None)).await;
    assert_eq!(busy.status, 503, "{}", busy.body);
    assert!(busy.body.contains("One is still running."));
    // The refused form changed nothing: the session's running job is still followed.
    assert_eq!(lab.get(&format!("{STATUS_PATH}?job={job_a}"), &a).await.status, 200);
    lab.gate(false);
    assert_eq!(lab.followed(&job_a, &a).await.status, 200);
    assert_eq!(lab.followed(&job_b, &b).await.status, 200);
    assert_eq!(lab.share.batch_calls.load(Ordering::SeqCst), 2);
    assert_eq!(lab.preview_settled(&a, &batch_fields(&csrf_a, "14", "preview", None)).await.status, 200);
}

/// Wave 49A: when `require_hardware_key_for_live_quarantine` is enabled, a plain admin-key unlock
/// is refused on live-mode promotion, allowlist edits, quarantine release and repair undo, while
/// de-escalation (`mode=trial`) and the emergency stop still work and a WebAuthn passkey unlock
/// satisfies the hardware-key guard.
#[tokio::test]
async fn hardware_key_guard_blocks_password_for_live_quarantine_and_allows_webauthn() {
    use crate::webauthn::{
        CredentialKind,
        tests::{build_assertion, build_registration_payload, test_signing_key},
    };

    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let at = |name: &str| dir.path().join(name);
    let key_file = at("admin/admin.key");
    let passkeys_file = at("admin/passkeys.json");
    crate::admin::keep_test_key(&key_file, KEY).unwrap();

    let sk = test_signing_key(88);
    let cred_id = b"yk-quarantine-guard-1";
    let rp_id = "127.0.0.1";
    let reg_ch = crate::webauthn::mint_registration_challenge().unwrap();
    let reg_json = build_registration_payload(&sk, cred_id, rp_id, ORIGIN, &reg_ch, 0x45);
    crate::admin::add_passkey_from_registration(
        Some(&passkeys_file),
        &reg_json,
        rp_id,
        ORIGIN,
        &reg_ch,
        "yk-live",
        "YubiKey 5C",
        CredentialKind::HardwareKey,
    )
    .unwrap();

    let time = Arc::new(AtomicU64::new(NOW));
    let live = Arc::new(DemoLive::new(NOW as f64, DemoState::Waiting));
    let (store, changes) = (at("operator.sqlite"), at("console-changes.sqlite"));
    let settings = AdminSettings {
        key_file: Some(key_file),
        passkeys_file: Some(passkeys_file),
        require_hardware_key_for_live_quarantine: true,
        ..AdminSettings::default()
    };
    let bridge = Arc::new(Recorder::new());
    let bridges = UiBridges { quarantine_actions: Some(bridge.clone()), ..UiBridges::default() };
    let t = time.clone();
    let api = Api {
        config: Arc::new(Default::default()),
        cases: Arc::new(crate::cases::Unconfigured),
        telemetry: Arc::new(crate::telemetry::NoFeeds),
        clock: Arc::new(move || t.load(Ordering::SeqCst) as f64),
    };
    let si = crate::phone::SignInSettings { operator_store: store.clone(), answer_inbox: None, public_host: None, change_inbox: Some(changes) };
    let views = Views { live: Some(live), bridges, ..Views::unwired() };
    let app = router_with_admin(api, token(), HOST.parse().unwrap(), CasePageMode::LiveShadow, views, Some(si), Some(AdminDesk { settings, tester: None })).unwrap();

    let send = |method: &'static str, uri: String, headers: Vec<(&'static str, String)>, body: String| {
        let app = app.clone();
        async move {
            let mut req = axum::http::Request::builder().method(method).uri(&uri).header("host", HOST);
            for (k, v) in &headers {
                req = req.header(*k, v.as_str());
            }
            let res = app.oneshot(req.body(axum::body::Body::from(body)).unwrap()).await.unwrap();
            let (status, headers) = (res.status().as_u16(), res.headers().clone());
            let bytes = axum::body::to_bytes(res.into_body(), 4 * 1024 * 1024).await.unwrap();
            Reply { status, headers, body: String::from_utf8(bytes.to_vec()).unwrap() }
        }
    };

    let t2 = time.clone();
    let ticket = crate::phone::mint_ticket(&store, Arc::new(move || t2.load(Ordering::SeqCst) as f64)).unwrap();
    let r = send("POST", "/sign-in".into(), vec![("origin", ORIGIN.into()), ("content-type", FORM.into())], form(&[("ticket", ticket.as_str()), ("back", "/")])).await;
    assert_eq!(r.status, 303, "{}", r.body);
    let cookie = r.header("set-cookie").split(';').next().unwrap().to_owned();
    let settings_html = send("GET", "/settings".into(), vec![("cookie", cookie.clone())], String::new()).await.body;
    let csrf = hidden(&settings_html, "csrf");

    let post = |uri: &'static str, fields: Vec<(&str, &str)>| {
        let body = form(&fields);
        let len = body.len().to_string();
        send("POST", uri.into(), vec![("origin", ORIGIN.into()), ("content-type", FORM.into()), ("content-length", len), ("cookie", cookie.clone())], body)
    };

    // 1. Unlock with plain admin_key: high-impact quarantine mutations are refused (403).
    assert_eq!(post("/settings/unlock", vec![("csrf", &csrf), ("method", "admin_key"), ("key", KEY)]).await.status, 303);

    let guarded: Vec<(&str, Vec<(&str, &str)>)> = vec![
        ("/actions/mode", vec![("csrf", &csrf), ("mode", "live")]),
        (
            "/actions/allowlist/save",
            vec![
                ("csrf", &csrf),
                ("host_id", "demo-web"),
                ("network_host_id", "demo-hypervisor"),
                ("target_ip", "192.0.2.30"),
                ("proxmox_vmid", "120"),
                ("max_lease_secs", "1200"),
                ("opt_in_reason", "Test web server"),
                ("perm_quarantine", "on"),
            ],
        ),
        ("/actions/allowlist/toggle", vec![("csrf", &csrf), ("host_id", "demo-sandbox"), ("enabled", "false")]),
        ("/actions/quarantine/undo", vec![("csrf", &csrf), ("lease_id", crate::demo::DEMO_LEASE), ("undo_id", crate::demo::DEMO_UNDO)]),
        ("/actions/quarantine/release", vec![("csrf", &csrf), ("lease_id", crate::demo::DEMO_LEASE)]),
    ];
    for (path, fields) in guarded {
        let r = post(path, fields).await;
        assert_eq!(r.status, 403, "{path}: {}", r.body);
        assert!(r.body.contains("A security key or passkey unlock is required."), "{path}: {}", r.body);
    }
    assert!(bridge.calls().is_empty(), "refused calls must not touch bridge: {:?}", bridge.calls());

    // De-escalation to Trial still works with plain admin_key.
    assert_eq!(post("/actions/mode", vec![("csrf", &csrf), ("mode", "trial")]).await.status, 303);
    assert_eq!(bridge.calls(), vec!["mode:trial"]);

    // 2. Lock and unlock via WebAuthn passkey: guarded routes now succeed.
    assert_eq!(post("/settings/lock", vec![("csrf", &csrf)]).await.status, 303);
    let pk_html = send("GET", "/settings/passkey".into(), vec![("cookie", cookie.clone())], String::new()).await.body;
    let challenge = pk_html.split("data-challenge=\"").nth(1).unwrap().split('"').next().unwrap().to_owned();
    let (cid, ad, cd, sig) = build_assertion(&sk, cred_id, rp_id, ORIGIN, &challenge, 0x05, 1);
    let unlock_res = post(
        "/settings/unlock",
        vec![
            ("csrf", &csrf),
            ("method", "webauthn"),
            ("credential_id", &cid),
            ("authenticator_data", &ad),
            ("client_data_json", &cd),
            ("signature", &sig),
        ],
    )
    .await;
    assert_eq!(unlock_res.status, 303, "{}", unlock_res.body);

    assert_eq!(post("/actions/mode", vec![("csrf", &csrf), ("mode", "live")]).await.status, 303);
    assert_eq!(
        post(
            "/actions/allowlist/save",
            vec![
                ("csrf", &csrf),
                ("host_id", "demo-web"),
                ("network_host_id", "demo-hypervisor"),
                ("target_ip", "192.0.2.30"),
                ("proxmox_vmid", "120"),
                ("max_lease_secs", "1200"),
                ("opt_in_reason", "Test web server"),
                ("perm_quarantine", "on"),
            ],
        )
        .await
        .status,
        303
    );
    assert_eq!(post("/actions/quarantine/release", vec![("csrf", &csrf), ("lease_id", crate::demo::DEMO_LEASE)]).await.status, 303);
    assert_eq!(bridge.calls(), vec!["mode:trial", "mode:live", "al_save:demo-web", &format!("release:{}", crate::demo::DEMO_LEASE)]);

    // 3. Emergency stop never demands a hardware key: lock, unlock with admin_key, stop succeeds.
    assert_eq!(post("/settings/lock", vec![("csrf", &csrf)]).await.status, 303);
    assert_eq!(post("/settings/unlock", vec![("csrf", &csrf), ("method", "admin_key"), ("key", KEY)]).await.status, 303);
    assert_eq!(post("/actions/emergency-stop", vec![("csrf", &csrf), ("stop", "true")]).await.status, 200);
    assert!(bridge.calls().contains(&"stop:true".to_owned()));
}
