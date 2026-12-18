//! HTTP-level tests of the admin settings: the real router, in-memory requests, a made-up
//! manager's answer, and the stores and files of a console in a private temporary folder.
use super::super::*;
use crate::admin::{AdminDesk, AdminSettings, ModelTest, ModelTestResult, key_sha256};
use crate::changes::{BIG_MODEL, ChainedChange, FRONT_MODEL, LINE1_GUARD, MODELS_PAUSED, PLAYBOOKS, SECOND_MODEL};
use crate::fixtures::{DemoLive, DemoState};
use crate::live::{
    LiveCase, LiveCasePage, LiveCaseQuery, LiveNotificationQuery, LiveNotifications, LiveReading, LiveSource,
    LiveSourceReport,
};
use crate::model_control::{CustomModel, ModelControl, Selection, Slot};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use tower::ServiceExt;

const HOST: &str = "127.0.0.1:8080";
const ORIGIN: &str = "http://127.0.0.1:8080";
const NOW: u64 = 1_700_000_200;
const KEY: &str = "correct horse battery";
const API_KEY: &str = "sk-example-0123456789abcdef";
const RID: &str = "00000000-0000-4000-8000-00000000000";

fn token() -> String {
    "t".repeat(43)
}

struct AdminLive {
    demo: DemoLive,
    control: Mutex<ModelControl>,
    /// What the manager's health record says over the demo's: each top-level object is merged
    /// one level deep, anything else replaced.
    over: Mutex<serde_json::Value>,
}

impl LiveSource for AdminLive {
    fn health(&self) -> LiveReading<serde_json::Value> {
        let LiveReading::Available(mut health) = self.demo.health() else { return self.demo.health() };
        if let (Some(base), Some(over)) = (health.as_object_mut(), self.over.lock().unwrap().as_object()) {
            for (k, v) in over {
                match (base.get_mut(k).and_then(serde_json::Value::as_object_mut), v.as_object()) {
                    (Some(b), Some(o)) => b.extend(o.iter().map(|(k, v)| (k.clone(), v.clone()))),
                    _ => {
                        base.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        LiveReading::Available(health)
    }
    fn cases(&self, q: &LiveCaseQuery) -> LiveReading<LiveCasePage> {
        self.demo.cases(q)
    }
    fn case(&self, id: &str) -> LiveReading<Option<LiveCase>> {
        self.demo.case(id)
    }
    fn notifications(&self, q: &LiveNotificationQuery) -> LiveReading<LiveNotifications> {
        self.demo.notifications(q)
    }
    fn source(&self) -> LiveReading<LiveSourceReport> {
        self.demo.source()
    }
    fn settings(&self) -> LiveReading<crate::settings::Settings> {
        LiveReading::Available(crate::settings_fixtures::demo())
    }
    fn model_control(&self) -> LiveReading<ModelControl> {
        LiveReading::Available(self.control.lock().unwrap().clone())
    }
}

/// What the manager says: all three models set up and their own, and everything taken.
fn control() -> ModelControl {
    let mut c = crate::settings_fixtures::demo_model_control();
    for s in &mut c.slots {
        s.available = true;
        s.selection = Selection::Default.code();
        (s.key_set, s.key_sha256_prefix) = (false, None);
    }
    c
}

/// A test of a model, as the tester was asked: its address, name and key.
type Tried = (String, String, Option<String>);

struct Lab {
    dir: tempfile::TempDir,
    app: Router,
    /// The same console, on the same stores, without admin settings.
    plain: Router,
    time: Arc<AtomicU64>,
    store: PathBuf,
    changes: PathBuf,
    keys: PathBuf,
    live: Arc<AdminLive>,
    tried: Arc<Mutex<Vec<Tried>>>,
    answer: Arc<Mutex<ModelTestResult>>,
    /// The next test of a model ends when the other end of this does.
    gate: Arc<Mutex<Option<std::sync::mpsc::Receiver<()>>>>,
    /// The places for pages of `app`.
    reads: Arc<Semaphore>,
}

struct Reply {
    status: u16,
    headers: axum::http::HeaderMap,
    body: String,
}

impl Lab {
    fn new() -> Self {
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let at = |name: &str| dir.path().join(name);
        let time = Arc::new(AtomicU64::new(NOW));
        let live = Arc::new(AdminLive {
            demo: DemoLive::new(NOW as f64, DemoState::Waiting),
            control: Mutex::new(control()),
            over: Mutex::new(serde_json::json!({})),
        });
        let (store, changes, keys) = (at("operator.sqlite"), at("console-changes.sqlite"), at("model-keys"));
        let settings = AdminSettings {
            key_file: Some(at("admin/admin.key")),
            totp_file: None,
            ssh_keys_file: Some(at("admin/ssh-keys")),
            model_keys_dir: Some(keys.clone()),
            ..AdminSettings::default()
        };
        crate::admin::keep_test_key(settings.key_file.as_deref().unwrap(), KEY).unwrap();
        let listed = ssh_key().public_key().to_openssh().unwrap();
        spud_store::fs::write_private_file_atomic(&at("admin/ssh-keys"), listed.as_bytes()).unwrap();
        let tried = Arc::new(Mutex::new(Vec::new()));
        let answer = Arc::new(Mutex::new(ModelTestResult {
            ok: true,
            latency_ms: 412,
            served_model: Some("served-model".into()),
            error_code: None,
        }));
        let gate: Arc<Mutex<Option<std::sync::mpsc::Receiver<()>>>> = Arc::default();
        let (t, a, g) = (tried.clone(), answer.clone(), gate.clone());
        let tester: crate::admin::ModelTester = Arc::new(move |m: &ModelTest| {
            t.lock().unwrap().push((m.endpoint.clone(), m.model.clone(), m.key.as_ref().map(|k| k.to_string())));
            let wait = g.lock().unwrap().take();
            if let Some(wait) = wait {
                let _ = wait.recv_timeout(std::time::Duration::from_secs(20));
            }
            a.lock().unwrap().clone()
        });
        let router = |admin: Option<AdminDesk>| {
            let t = time.clone();
            let api = Api {
                config: Arc::new(Default::default()),
                cases: Arc::new(crate::cases::Unconfigured),
                telemetry: Arc::new(crate::telemetry::NoFeeds),
                clock: Arc::new(move || t.load(Ordering::SeqCst) as f64),
            };
            let si = crate::phone::SignInSettings {
                operator_store: store.clone(),
                answer_inbox: None,
                public_host: None,
                change_inbox: Some(changes.clone()),
            };
            let views = Views { live: Some(live.clone()), ..Views::unwired() };
            router_with_admin(api, token(), HOST.parse().unwrap(), CasePageMode::LiveShadow, views, Some(si), admin)
                .unwrap()
        };
        let (app, reads) = offline_case_page_fixtures::READ_JOBS.sync_scope(Default::default(), || {
            let app = router(Some(AdminDesk { settings, tester: Some(tester) }));
            (app, offline_case_page_fixtures::READ_JOBS.with(|slot| slot.borrow().clone()).unwrap())
        });
        let plain = router(None);
        Lab { dir, app, plain, time, store, changes, keys, live, tried, answer, gate, reads }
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
        self.send_to(&self.app, "GET", uri, &[("cookie", cookie)], "").await
    }

    async fn post(&self, uri: &str, cookie: &str, fields: &[(&str, &str)]) -> Reply {
        self.send_to(
            &self.app,
            "POST",
            uri,
            &[("origin", ORIGIN), ("content-type", FORM), ("cookie", cookie)],
            &form(fields),
        )
        .await
    }

    /// A cookie and its CSRF token.
    async fn sign_in(&self) -> (String, String) {
        let t = self.time.clone();
        let ticket = crate::phone::mint_ticket(&self.store, Arc::new(move || t.load(Ordering::SeqCst) as f64)).unwrap();
        let r = self
            .send_to(
                &self.app,
                "POST",
                "/sign-in",
                &[("origin", ORIGIN), ("content-type", FORM)],
                &form(&[("ticket", ticket.as_str()), ("back", "/")]),
            )
            .await;
        assert_eq!(r.status, 303, "{}", r.body);
        let cookie = r.headers.get("set-cookie").unwrap().to_str().unwrap().split(';').next().unwrap().to_owned();
        let page = self.get("/settings", &cookie).await.body;
        (cookie, hidden(&page, "csrf"))
    }

    async fn unlocked(&self) -> (String, String) {
        let (cookie, csrf) = self.sign_in().await;
        let r = self.unlock(&cookie, &csrf).await;
        assert_eq!((r.status, location(&r)), (303, "/settings#admin-access"), "{}", r.body);
        (cookie, csrf)
    }

    async fn unlock(&self, cookie: &str, csrf: &str) -> Reply {
        self.post("/settings/unlock", cookie, &[("csrf", csrf), ("method", "admin_key"), ("key", KEY)]).await
    }

    /// Ask for a model for `slot`, as the page's form does now.
    async fn apply(&self, cookie: &str, csrf: &str, slot: &str, n: u32, more: &[(&str, &str)]) -> Reply {
        self.models("apply", cookie, csrf, slot, n, more).await
    }

    async fn models(&self, what: &str, cookie: &str, csrf: &str, slot: &str, n: u32, more: &[(&str, &str)]) -> Reply {
        let now =
            Slot::from_id(slot).and_then(|s| self.live.control.lock().unwrap().slot(s).map(|s| s.selection.clone()));
        let old = Selection::tag(&now.unwrap_or_default());
        let id = format!("{RID}{n}");
        let mut fields = vec![("csrf", csrf), ("request_id", id.as_str()), ("slot", slot), ("old", old.as_str())];
        fields.retain(|(k, _)| !more.iter().any(|(m, _)| m == k));
        fields.extend(more);
        self.post(&format!("/settings/models/{what}"), cookie, &fields).await
    }

    /// Try a model, as soon as there may be another test.
    async fn test(&self, cookie: &str, csrf: &str, slot: &str, more: &[(&str, &str)]) -> Reply {
        self.time.fetch_add(5, Ordering::SeqCst);
        self.models("test", cookie, csrf, slot, 1, more).await
    }

    /// The manager says: this is in force for a model, and this became of request `seq`.
    fn decided(&self, slot: Slot, selection: &str, seq: u64, outcome: &str) {
        let mut c = self.live.control.lock().unwrap();
        let s = c.slots.iter_mut().find(|s| s.slot == slot).unwrap();
        s.selection = selection.to_owned();
        s.key_set = matches!(Selection::parse(selection), Some(Selection::Custom(c)) if c.key_sha256.is_some());
        s.last = Some(crate::model_control::Last {
            seq,
            asked_at: NOW as i64,
            decided_at: None,
            from: "default".into(),
            to: selection.to_owned(),
            outcome: outcome.to_owned(),
        });
    }

    /// The file of a model's key.
    fn key_file(&self, slot: Slot, key: &str) -> PathBuf {
        self.keys.join(format!("{}-{}.key", slot.id(), key_sha256(key)))
    }

    /// Every key file was written an hour ago.
    fn age_keys(&self) {
        for e in std::fs::read_dir(&self.keys).unwrap() {
            let file = std::fs::OpenOptions::new().write(true).open(e.unwrap().path()).unwrap();
            file.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600)).unwrap();
        }
    }

    /// How many lines of a kind the audit has.
    fn audit(&self, kind: &str) -> i64 {
        let db =
            spud_store::open_ro(&spud_store::DbPath::new(&self.store).unwrap(), &spud_store::OpenOptions::read_only())
                .unwrap();
        db.query_row("SELECT count(*) FROM audit WHERE instr(body,?)>0", [format!("\"kind\":\"{kind}\"")], |r| r.get(0))
            .unwrap()
    }

    /// Every request in the change inbox, its chain whole.
    fn asked(&self) -> Vec<ChainedChange> {
        if !self.changes.exists() {
            return vec![];
        }
        let db = spud_store::open_ro(
            &spud_store::DbPath::new(&self.changes).unwrap(),
            &spud_store::OpenOptions::read_only(),
        )
        .unwrap();
        let all = crate::changes::read_after(&db, 0, &spud_proto::digest::Sha256Hex::zero(), 100).unwrap();
        assert_eq!(all.broken_at, None);
        all.changes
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
}

const FORM: &str = "application/x-www-form-urlencoded";

fn form(fields: &[(&str, &str)]) -> String {
    fields.iter().map(|(k, v)| format!("{k}={}", crate::display::percent_encode(v))).collect::<Vec<_>>().join("&")
}

fn location(r: &Reply) -> &str {
    r.headers.get("location").map_or("", |v| v.to_str().unwrap())
}

fn hidden(page: &str, name: &str) -> String {
    let key = format!("name=\"{name}\" value=\"");
    let at = page.find(&key).unwrap_or_else(|| panic!("no {name}")) + key.len();
    page[at..at + page[at..].find('"').unwrap()].to_owned()
}

fn ssh_key() -> ssh_key::PrivateKey {
    ssh_key::private::Ed25519Keypair::from_seed(&[7; 32]).into()
}

/// The fields of a custom model on this machine.
const LOCAL: [(&str, &str); 3] = [("kind", "custom"), ("endpoint", "http://127.0.0.1:8000/v1"), ("model", "a-model")];

#[tokio::test]
async fn without_admin_settings_every_page_is_as_it_was() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.sign_in().await;
    for uri in ["/settings", "/settings?open=models", "/model"] {
        let headers = [("cookie", cookie.as_str())];
        let r = lab.send_to(&lab.plain, "GET", uri, &headers, "").await;
        assert_eq!(r.status, 200, "{uri}");
        for word in ["admin-access", "model-control", "/settings/unlock", "/settings/models", "Choose the models"] {
            assert!(!r.body.contains(word), "{word} in {uri}");
        }
    }
    for path in crate::phone::ADMIN_POST_PATHS {
        let r = lab
            .send_to(
                &lab.plain,
                "POST",
                path,
                &[("origin", ORIGIN), ("content-type", FORM), ("cookie", &cookie)],
                &form(&[("csrf", &csrf)]),
            )
            .await;
        assert_eq!((r.status, r.body.as_str()), (403, "csrf_required"), "{path}");
    }
    let r = lab
        .send_to(
            &lab.plain,
            "GET",
            "/settings/change?setting=models.paused&old=off&value=on",
            &[("cookie", &cookie)],
            "",
        )
        .await;
    assert_eq!(r.status, 400, "a switch is no setting of that console");
}

#[tokio::test]
async fn every_admin_form_needs_its_host_origin_session_token_and_a_recent_sign_in() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.unlocked().await;
    let body = form(&[("csrf", &csrf)]);
    for path in crate::phone::ADMIN_POST_PATHS {
        let ct = ("content-type", FORM);
        let c = ("cookie", cookie.as_str());
        let here = ("origin", ORIGIN);
        let bearer = format!("Bearer {}", token());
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
        }
        for wrong in ["", "x", &"x".repeat(43)] {
            let r = lab.post(path, &cookie, &[("csrf", wrong)]).await;
            assert_eq!(r.status, 403, "{path} {wrong}");
        }
        if path != "/settings/lock" {
            let r = lab.post(path, &cookie, &[("csrf", &csrf), ("note", "x")]).await;
            assert_eq!(r.status, 400, "{path}: a field no form has");
        }
        let r = lab.get(path, &cookie).await;
        assert!(matches!(r.status, 400 | 404 | 405), "{path} {}", r.status);
    }
    // Still unlocked: none of it got as far as locking; and so to the last second of 14 days.
    assert!(lab.get("/settings", &cookie).await.body.contains("Admin unlocked"));
    lab.time.store(NOW + 14 * 86_400 - 1, Ordering::SeqCst);
    assert!(lab.get("/settings", &cookie).await.body.contains("Admin unlocked"));
    // At 14 days the sign-in has ended (12 hours on the loopback address until 2026-12-12).
    lab.time.store(NOW + 14 * 86_400, Ordering::SeqCst);
    for path in crate::phone::ADMIN_POST_PATHS {
        let r = lab.post(path, &cookie, &[("csrf", &csrf)]).await;
        assert!(r.status == 303 && location(&r).starts_with("/sign-in"), "{path} {}", r.status);
    }
    assert!(lab.asked().is_empty() && lab.tried.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_card_unlocks_stays_on_and_locks() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.sign_in().await;
    let page = lab.get("/settings", &cookie).await.body;
    assert!(
        page.contains("id=\"admin-access\"")
            && page.contains("Unlock with the key")
            && page.contains("Make a text to sign")
    );
    assert!(!page.contains("Unlock with the code"), "no authenticator is set up");
    assert!(page.contains("type=\"password\""));
    let models = lab.get("/settings?open=models", &cookie).await.body;
    assert!(models.contains("Unlock admin settings") && !models.contains("/settings/models/apply"));
    assert!(lab.get("/model", &cookie).await.body.contains("/settings?open=models#model-control"));

    let r = lab.unlock(&cookie, &csrf).await;
    assert_eq!((r.status, location(&r)), (303, "/settings#admin-access"));
    let page = lab.get("/settings", &cookie).await.body;
    assert!(page.contains("Admin unlocked") && page.contains(crate::views::admin::STAYS_ON), "{page}");
    assert!(!page.contains("minutes left"), "{page}");
    assert!(page.contains("Lock admin settings now"));
    assert!(lab.get("/settings?open=models", &cookie).await.body.contains("/settings/models/apply"));
    // Another sign-in is as it was.
    let (other, _) = lab.sign_in().await;
    assert!(lab.get("/settings", &other).await.body.contains("Unlock with the key"));

    // Long past the old fifteen minutes it is still on.
    lab.time.fetch_add(2 * 3600, Ordering::SeqCst);
    let page = lab.get("/settings", &cookie).await.body;
    assert!(page.contains("Admin unlocked") && page.contains("Lock admin settings now"), "{page}");
    assert!(lab.get("/settings?open=models", &cookie).await.body.contains("/settings/models/apply"));

    let r = lab.post("/settings/lock", &cookie, &[("csrf", &csrf)]).await;
    assert_eq!((r.status, location(&r)), (303, "/settings#admin-access"));
    assert!(lab.get("/settings", &cookie).await.body.contains("Unlock with the key"));
    let r = lab.apply(&cookie, &csrf, "second", 1, &LOCAL).await;
    assert_eq!(r.status, 403);
    assert!(r.body.contains("Admin settings are locked."));

    // And when the session ends, with it: on, until the last second of its 14 days (owner
    // direction, 2026-12-12; 12 hours on the loopback address before), and then off.
    assert_eq!(lab.unlock(&cookie, &csrf).await.status, 303);
    assert!(lab.get("/settings", &cookie).await.body.contains("Admin unlocked"));
    lab.time.store(NOW + 14 * 86_400 - 1, Ordering::SeqCst);
    let page = lab.get("/settings", &cookie).await.body;
    assert!(page.contains("Admin unlocked") && page.contains("Lock admin settings now"), "{page}");
    lab.time.store(NOW + 14 * 86_400, Ordering::SeqCst);
    let r = lab.get("/settings", &cookie).await;
    assert!(r.status == 303 && location(&r).starts_with("/sign-in"), "{}", r.status);
    let r = lab.apply(&cookie, &csrf, "second", 1, &LOCAL).await;
    assert!(r.status == 303 && location(&r).starts_with("/sign-in"), "{}", r.status);
    assert!(lab.asked().is_empty());
}

#[tokio::test]
async fn wrong_keys_are_refused_then_locked_out_and_never_said_back() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.sign_in().await;
    let wrong = "a wrong admin key";
    for n in 1..=5 {
        let r =
            lab.post("/settings/unlock", &cookie, &[("csrf", &csrf), ("method", "admin_key"), ("key", wrong)]).await;
        assert_eq!(r.status, if n < 5 { 403 } else { 429 }, "{n}");
        assert!(!r.body.contains(wrong));
    }
    let r = lab.unlock(&cookie, &csrf).await;
    assert_eq!((r.status, r.headers.get("retry-after").unwrap().to_str().unwrap()), (429, "900"));
    let page = lab.get("/settings", &cookie).await.body;
    assert!(page.contains("Too many wrong answers.") && !page.contains("Unlock with the key"));
    assert_eq!(lab.holding(wrong), [] as [PathBuf; 0]);
    assert_eq!(lab.holding(KEY), [] as [PathBuf; 0]);
    // A way that is not set up, or no way at all.
    lab.time.fetch_add(900, Ordering::SeqCst);
    for (method, want) in [("totp", 403), ("", 400), ("bearer", 400)] {
        let r = lab.post("/settings/unlock", &cookie, &[("csrf", &csrf), ("method", method), ("code", "123456")]).await;
        assert_eq!(r.status, want, "{method}");
    }
}

#[tokio::test]
async fn a_signature_over_the_pages_text_unlocks_once() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.sign_in().await;
    let r = lab.post("/settings/unlock", &cookie, &[("csrf", &csrf), ("method", "challenge")]).await;
    assert_eq!(r.status, 303);
    let page = lab.get("/settings", &cookie).await.body;
    let at = page.find("spudguard-admin-unlock-v1:").expect("the text to sign");
    let text = &page[at..at + 26 + 64];
    assert!(page.contains("ssh-keygen -Y sign -n spudguard-admin-unlock"));
    let sig = ssh_key().sign(crate::admin::SSH_NAMESPACE, ssh_key::HashAlg::Sha512, text.as_bytes()).unwrap();
    let sig = sig.to_pem(ssh_key::LineEnding::CRLF).unwrap();
    let give = [("csrf", csrf.as_str()), ("method", "ssh"), ("signature", sig.as_str())];
    // The other session may not use it.
    let (other, other_csrf) = lab.sign_in().await;
    let r = lab.post("/settings/unlock", &other, &[("csrf", &other_csrf), give[1], give[2]]).await;
    assert_eq!(r.status, 403);
    let r = lab.post("/settings/unlock", &cookie, &give).await;
    assert_eq!(r.status, 303, "{}", r.body);
    assert!(lab.get("/settings", &cookie).await.body.contains("Admin unlocked"));
    assert_eq!(lab.post("/settings/unlock", &cookie, &give).await.status, 403);
}

#[tokio::test]
async fn signing_out_ends_the_unlock() {
    for path in ["/sign-out", "/sign-out-everywhere"] {
        let lab = Lab::new();
        let (cookie, csrf) = lab.unlocked().await;
        let held = || {
            let db = spud_store::open_ro(
                &spud_store::DbPath::new(&lab.store).unwrap(),
                &spud_store::OpenOptions::read_only(),
            )
            .unwrap();
            db.query_row("SELECT count(*) FROM admin_unlocks", [], |r| r.get::<_, i64>(0)).unwrap()
        };
        assert_eq!(held(), 1);
        let r = lab.post(path, &cookie, &[("csrf", &csrf)]).await;
        assert_eq!(r.status, 303, "{path} {}", r.body);
        assert_eq!(held(), 0, "{path}");
    }
}

#[tokio::test]
async fn a_custom_models_key_is_in_its_own_file_and_nowhere_else() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.unlocked().await;
    let mut bodies = vec![];
    let with_key = [LOCAL.as_slice(), &[("api_key", API_KEY)]].concat();

    // Tried: the tester gets the key, and the page only what came of it.
    let r = lab.models("test", &cookie, &csrf, "second", 1, &with_key).await;
    assert_eq!((r.status, location(&r)), (303, "/settings?open=models#model-slot-second"), "{}", r.body);
    bodies.push(r.body);
    assert_eq!(
        *lab.tried.lock().unwrap(),
        [("http://127.0.0.1:8000/v1".to_owned(), "a-model".to_owned(), Some(API_KEY.to_owned()))]
    );
    let page = lab.get("/settings?open=models", &cookie).await.body;
    assert!(page.contains("Reachable") && page.contains("412 ms, model: served-model"), "{page}");
    bodies.push(page);
    assert_eq!(lab.holding(API_KEY), [] as [PathBuf; 0], "a test keeps no key");
    assert!(lab.asked().is_empty());
    // A failed one says a code, whatever the tester said.
    *lab.answer.lock().unwrap() = ModelTestResult {
        ok: false,
        latency_ms: 3,
        served_model: Some("<b>".into()),
        error_code: Some(format!("401 {API_KEY}")),
    };
    assert_eq!(lab.test(&cookie, &csrf, "second", &with_key).await.status, 303);
    let page = lab.get("/settings?open=models", &cookie).await.body;
    assert!(page.contains("inference_transport_failed") && !page.contains("<b>"));
    bodies.push(page);

    // Asked for: the key goes to its file, its digest to the manager.
    let r = lab.apply(&cookie, &csrf, "second", 2, &with_key).await;
    assert_eq!((r.status, location(&r)), (303, "/settings?open=models#model-slot-second"), "{}", r.body);
    bodies.push(r.body);
    let file = lab.key_file(Slot::Second, API_KEY);
    assert_eq!(lab.holding(API_KEY), std::slice::from_ref(&file));
    assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::metadata(&lab.keys).unwrap().permissions().mode() & 0o777, 0o700);
    let asked = lab.asked();
    let [one] = asked.as_slice() else { panic!("{asked:?}") };
    let want = Selection::Custom(CustomModel {
        endpoint: "http://127.0.0.1:8000/v1".into(),
        model: "a-model".into(),
        key_sha256: Some(crate::admin::key_sha256(API_KEY)),
        plain_http: false,
        allow_external: false,
    });
    assert_eq!(
        (one.setting.as_str(), one.old_value.as_str(), one.new_value.clone()),
        (SECOND_MODEL, "default", want.code())
    );
    let auth = one.admin_auth.clone().unwrap();
    assert!(auth.held_at(one.at) && auth.unlocked_at == NOW as i64);
    let one = one.clone();
    // The same form again asks nothing more.
    assert_eq!(lab.apply(&cookie, &csrf, "second", 2, &with_key).await.status, 303);
    assert_eq!(lab.asked().len(), 1);

    // In force: tried again without typing it, the key is used for that address and no other.
    {
        let mut c = lab.live.control.lock().unwrap();
        let s = c.slots.iter_mut().find(|s| s.slot == Slot::Second).unwrap();
        s.selection = want.code();
        s.endpoint = Some("http://127.0.0.1:8000/v1".into());
        (s.mode, s.key_set, s.key_sha256_prefix) =
            ("advice".into(), true, Some(crate::admin::key_sha256(API_KEY)[..8].to_owned()));
    }
    lab.tried.lock().unwrap().clear();
    lab.test(&cookie, &csrf, "second", &LOCAL).await;
    let elsewhere = [LOCAL[0], ("endpoint", "http://127.0.0.1:9000/v1"), LOCAL[2]];
    lab.test(&cookie, &csrf, "second", &elsewhere).await;
    let keys: Vec<Option<String>> = lab.tried.lock().unwrap().iter().map(|t| t.2.clone()).collect();
    assert_eq!(keys, [Some(API_KEY.to_owned()), None]);
    let page = lab.get("/settings?open=models", &cookie).await.body;
    assert!(
        page.contains(&format!("Set (sha256: {}…)", &crate::admin::key_sha256(API_KEY)[..8]))
            && page.contains("Clear the saved key")
    );
    assert!(page.contains("Advice only"));
    bodies.push(page);
    for uri in ["/settings", "/model", "/brief", "/", "/api/v1/overview", "/api/v1/cases"] {
        bodies.push(lab.get(uri, &cookie).await.body);
    }

    // Refused: the key is neither kept nor said back.
    for refused in [("endpoint", "http://192.168.0.0:8000/v1"), ("endpoint", "http://user:pw@127.0.0.1/v1"), ("model", "a model")] {
        let more: Vec<_> = with_key.iter().map(|f| if f.0 == refused.0 { refused } else { *f }).collect();
        let r = lab.apply(&cookie, &csrf, "front", 4, &more).await;
        assert_eq!(r.status, 400, "{refused:?}");
        bodies.push(r.body);
    }
    let r = lab.apply(&cookie, "wrong", "front", 4, &with_key).await;
    assert_eq!(r.status, 403);
    bodies.push(r.body);
    assert_eq!(lab.holding(API_KEY), std::slice::from_ref(&file));

    // Cleared: the manager is asked for the site's own model, and once it is in place the file
    // is gone.
    lab.decided(Slot::Second, &want.code(), one.seq, "applied");
    lab.age_keys();
    let r = lab.apply(&cookie, &csrf, "second", 5, &[("kind", "clear_key")]).await;
    assert_eq!(r.status, 303, "{}", r.body);
    let asked = lab.asked();
    assert_eq!((asked.len(), asked[1].old_value.clone(), asked[1].new_value.as_str()), (2, want.code(), "default"));
    assert_eq!(lab.holding(API_KEY), std::slice::from_ref(&file));
    lab.decided(Slot::Second, "default", 2, "checking");
    bodies.push(lab.get("/settings", &cookie).await.body);
    assert_eq!(lab.holding(API_KEY), [file]);
    lab.decided(Slot::Second, "default", 2, "applied");
    bodies.push(lab.get("/settings", &cookie).await.body);
    assert_eq!(lab.holding(API_KEY), [] as [PathBuf; 0]);
    for body in bodies {
        assert!(!body.contains(API_KEY), "{body}");
    }
}

#[tokio::test]
async fn a_model_is_asked_for_only_as_the_manager_takes_it() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.unlocked().await;
    let with = |more: &[(&'static str, &'static str)]| [LOCAL.as_slice(), more].concat();
    for (n, slot, fields, want) in [
        // No such slot, kind, profile, or profile of that slot; no change; an id that is none.
        (1, "fourth", with(&[]), 400),
        (1, "second", vec![("kind", "run")], 400),
        (1, "second", vec![("kind", "profile"), ("profile", "no-such")], 409),
        (1, "front", vec![("kind", "profile"), ("profile", "example-second")], 409),
        (1, "second", vec![("kind", "default")], 400),
        (1, "second", with(&[("request_id", "one")]), 400),
        // Drawn from another choice than the one in force.
        (1, "second", with(&[("old", "0123456789abcdef")]), 409),
        // An address no model is at, and a key over plain HTTP to another machine.
        (1, "second", with(&[("plain_http", "yes")]), 400),
    ] {
        let r = lab.apply(&cookie, &csrf, slot, n, &fields).await;
        assert_eq!(r.status, want, "{slot} {fields:?}");
    }
    for endpoint in [
        "ftp://127.0.0.1/v1",
        "127.0.0.1:8000",
        "https://user@example.com/v1",
        "https://example.com/v1?x=1",
        "https://example.com/v1#x",
        "https://",
    ] {
        let r =
            lab.apply(&cookie, &csrf, "second", 1, &[("kind", "custom"), ("endpoint", endpoint), ("model", "m")]).await;
        assert_eq!(r.status, 400, "{endpoint}");
    }
    assert!(lab.asked().is_empty());
    let r = lab.apply(&cookie, &csrf, "second", 1, &[("kind", "profile"), ("profile", "example-second-small")]).await;
    assert_eq!(r.status, 303);
    let r = lab.apply(&cookie, &csrf, "big", 2, &LOCAL).await;
    assert_eq!(r.status, 303);
    let asked: Vec<_> = lab.asked().into_iter().map(|c| (c.setting, c.new_value)).collect();
    assert_eq!(asked[0], (SECOND_MODEL.to_owned(), "profile:example-second-small".to_owned()));
    assert!(asked[1].0 == BIG_MODEL && asked[1].1.starts_with("custom:"));

    // What the site file leaves off is not offered, and is refused.
    let external =
        [("kind", "custom"), ("endpoint", "https://api.example.com/v1"), ("model", "m"), ("allow_external", "on")];
    lab.live.control.lock().unwrap().takes.external_models = false;
    assert_eq!(lab.apply(&cookie, &csrf, "front", 3, &external).await.status, 409);
    assert!(!lab.get("/settings?open=models", &cookie).await.body.contains("name=\"allow_external\""));
    lab.live.control.lock().unwrap().takes.model_keys = false;
    assert_eq!(lab.apply(&cookie, &csrf, "front", 3, &with(&[("api_key", API_KEY)])).await.status, 400);
    assert!(!lab.get("/settings?open=models", &cookie).await.body.contains("name=\"api_key\""));
    lab.live.control.lock().unwrap().takes.model_changes = false;
    for what in ["apply", "test"] {
        assert_eq!(lab.models(what, &cookie, &csrf, "front", 3, &LOCAL).await.status, 409, "{what}");
    }
    let page = lab.get("/settings?open=models", &cookie).await.body;
    assert!(page.contains("allow_model_changes") && !page.contains("/settings/models/apply"));
    assert_eq!(lab.asked().len(), 2);
    assert!(lab.tried.lock().unwrap().is_empty() && !lab.keys.exists());

    // A slot the site has not set up.
    *lab.live.control.lock().unwrap() = control();
    lab.live
        .control
        .lock()
        .unwrap()
        .slots
        .iter_mut()
        .filter(|s| s.slot == Slot::Front)
        .for_each(|s| s.available = false);
    assert_eq!(lab.apply(&cookie, &csrf, "front", 3, &LOCAL).await.status, 409);
}

const OTHER_KEY: &str = "sk-another-fedcba9876543210";
/// A custom model somewhere else on this machine, with [`OTHER_KEY`].
const OTHER: [(&str, &str); 4] =
    [("kind", "custom"), ("endpoint", "http://[::1]:9000/v1"), ("model", "b-model"), ("api_key", OTHER_KEY)];

/// A console whose second line is the custom model of [`LOCAL`] with [`API_KEY`], as the manager
/// applied it; the code of that choice.
async fn keyed_lab() -> (Lab, String, String, String) {
    let lab = Lab::new();
    let (cookie, csrf) = lab.unlocked().await;
    let r = lab.apply(&cookie, &csrf, "second", 1, &[LOCAL.as_slice(), &[("api_key", API_KEY)]].concat()).await;
    assert_eq!(r.status, 303, "{}", r.body);
    let code = lab.asked()[0].new_value.clone();
    lab.decided(Slot::Second, &code, 1, "applied");
    lab.age_keys();
    (lab, cookie, csrf, code)
}

#[tokio::test]
async fn a_key_stays_until_what_takes_its_place_is_settled_and_is_there_to_go_back_to() {
    let (lab, cookie, csrf, first) = keyed_lab().await;
    let (one, two) = (lab.key_file(Slot::Second, API_KEY), lab.key_file(Slot::Second, OTHER_KEY));
    let kept = || (one.exists(), two.exists());
    // Every form and page that clears up after another, with the files an hour old.
    let sweep = async || {
        lab.age_keys();
        assert_eq!(lab.get("/settings", &cookie).await.status, 200);
        assert_eq!(lab.post("/settings/lock", &cookie, &[("csrf", &csrf)]).await.status, 303);
        assert_eq!(lab.unlock(&cookie, &csrf).await.status, 303);
    };
    sweep().await;
    assert_eq!(kept(), (true, false));
    // Another model with a key of its own: both are kept until the manager has decided.
    assert_eq!(lab.apply(&cookie, &csrf, "second", 2, &OTHER).await.status, 303);
    let second = lab.asked()[1].new_value.clone();
    sweep().await;
    assert_eq!(kept(), (true, true), "asked");
    lab.decided(Slot::Second, &second, 2, "checking");
    sweep().await;
    assert_eq!(kept(), (true, true), "being checked");
    // Put back: the first one's is there, and the other's goes.
    lab.decided(Slot::Second, &first, 2, "rolled_back:unhealthy");
    sweep().await;
    assert_eq!(kept(), (true, false), "put back");
    assert_eq!(std::fs::read_to_string(&one).unwrap(), API_KEY);
    // Once more, and refused.
    assert_eq!(lab.apply(&cookie, &csrf, "second", 3, &OTHER).await.status, 303);
    lab.decided(Slot::Second, &first, 3, "refused:endpoint_refused");
    sweep().await;
    assert_eq!(kept(), (true, false), "refused");
    // Once more, and applied.
    assert_eq!(lab.apply(&cookie, &csrf, "second", 4, &OTHER).await.status, 303);
    lab.decided(Slot::Second, &second, 4, "applied");
    sweep().await;
    assert_eq!(kept(), (false, true), "applied");
    // To a model without a key: the same.
    for (n, kind, outcome, left) in [
        (5, "default", "rolled_back:restarted", true),
        (6, "clear_key", "rolled_back:not_settled", true),
        (7, "clear_key", "applied", false),
    ] {
        assert_eq!(lab.apply(&cookie, &csrf, "second", n, &[("kind", kind)]).await.status, 303, "{kind}");
        lab.age_keys();
        assert!(two.exists(), "{kind}: asked");
        lab.decided(Slot::Second, "default", u64::from(n), "checking");
        sweep().await;
        assert!(two.exists(), "{kind}: being checked");
        lab.decided(Slot::Second, if left { second.as_str() } else { "default" }, u64::from(n), outcome);
        sweep().await;
        assert_eq!(two.exists(), left, "{kind}: {outcome}");
    }
    assert_eq!(lab.asked().last().unwrap().new_value, "default");
}

#[tokio::test]
async fn a_request_that_could_not_be_recorded_leaves_the_keys_as_they_were() {
    let (lab, cookie, csrf, first) = keyed_lab().await;
    let (one, two) = (lab.key_file(Slot::Second, API_KEY), lab.key_file(Slot::Second, OTHER_KEY));
    // The inbox's chain no longer holds: nothing more is written to it.
    let db =
        spud_store::open_rw(&spud_store::DbPath::new(&lab.changes).unwrap(), &spud_store::OpenOptions::python_shared())
            .unwrap();
    db.execute("UPDATE changes SET hash='x'", []).unwrap();
    drop(db);
    // Another model with the key in use, one with a new key, and one with none.
    let same =
        [("kind", "custom"), ("endpoint", "http://127.0.0.1:9999/v1"), ("model", "b-model"), ("api_key", API_KEY)];
    for (n, fields) in [(2, &same[..]), (3, &OTHER), (4, &[("kind", "default")]), (5, &[("kind", "clear_key")])] {
        let r = lab.apply(&cookie, &csrf, "second", n, fields).await;
        assert_eq!(r.status, 503, "{fields:?}");
        // At once, with nothing to clear up after it.
        assert_eq!((one.exists(), two.exists()), (true, false), "{fields:?}");
        lab.age_keys();
        assert_eq!(lab.get("/settings", &cookie).await.status, 200);
        assert_eq!((std::fs::read_to_string(&one).unwrap().as_str(), two.exists()), (API_KEY, false), "{fields:?}");
    }
    assert!(first.contains(&key_sha256(API_KEY)));
}

#[tokio::test]
async fn a_stale_page_clears_no_key() {
    let (lab, cookie, csrf, _) = keyed_lab().await;
    // Drawn before the key was changed, and one that does not say what it was drawn from.
    for old in [Selection::tag("default"), String::new(), "0123456789abcdef".to_owned()] {
        let r = lab.apply(&cookie, &csrf, "second", 2, &[("kind", "clear_key"), ("old", &old)]).await;
        assert_eq!(r.status, 409, "{old}");
    }
    let r = lab
        .post(
            "/settings/models/apply",
            &cookie,
            &[("csrf", &csrf), ("request_id", &format!("{RID}2")), ("slot", "second"), ("kind", "clear_key")],
        )
        .await;
    assert_eq!(r.status, 409);
    assert_eq!(lab.asked().len(), 1);
    assert!(lab.key_file(Slot::Second, API_KEY).exists());
    // Nothing is cleared where no key is kept.
    assert_eq!(lab.apply(&cookie, &csrf, "big", 2, &[("kind", "clear_key")]).await.status, 400);
    assert_eq!(lab.apply(&cookie, &csrf, "second", 2, &[("kind", "clear_key")]).await.status, 303);
    assert_eq!(lab.asked().len(), 2);
}

#[tokio::test]
async fn a_request_id_is_for_one_request_by_one_person_only() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.unlocked().await;
    let with_key = [LOCAL.as_slice(), &[("api_key", API_KEY)]].concat();
    assert_eq!(lab.apply(&cookie, &csrf, "second", 1, &with_key).await.status, 303);
    let one = lab.key_file(Slot::Second, API_KEY);
    // The same again, before and after the manager applied it: the first, and nothing more.
    let drawn = Selection::tag("default");
    assert_eq!(lab.apply(&cookie, &csrf, "second", 1, &with_key).await.status, 303);
    lab.decided(Slot::Second, &lab.asked()[0].new_value.clone(), 1, "applied");
    let again = [with_key.as_slice(), &[("old", drawn.as_str())]].concat();
    assert_eq!(lab.apply(&cookie, &csrf, "second", 1, &again).await.status, 303);
    // Under the same id: another key, another model, another kind, another slot, another page.
    let audited = lab.audit("admin_model_change");
    let keyed = |key: &'static str| [LOCAL.as_slice(), &[("api_key", key)]].concat();
    let named = |model: &'static str| vec![LOCAL[0], LOCAL[1], ("model", model), ("api_key", API_KEY)];
    for (slot, fields) in [
        ("second", keyed(OTHER_KEY)),
        ("second", LOCAL.to_vec()),
        ("second", named("b-model")),
        ("second", OTHER.to_vec()),
        ("second", vec![("kind", "default")]),
        ("second", vec![("kind", "clear_key")]),
        ("second", vec![("kind", "profile"), ("profile", "example-second")]),
        ("front", keyed(API_KEY)),
        ("big", keyed(OTHER_KEY)),
    ] {
        for old in [drawn.clone(), Selection::tag(&lab.asked()[0].new_value)] {
            let r = lab.apply(&cookie, &csrf, slot, 1, &[fields.as_slice(), &[("old", old.as_str())]].concat()).await;
            assert_eq!(r.status, 409, "{slot} {fields:?} {}", r.body);
        }
    }
    assert_eq!((lab.asked().len(), lab.audit("admin_model_change")), (1, audited));
    assert_eq!(lab.holding(OTHER_KEY), [] as [PathBuf; 0]);
    assert_eq!(lab.holding(API_KEY), [one]);

    // One recorded by somebody else.
    let mut inbox = crate::changes::ChangeInbox::open(&lab.changes).unwrap();
    let theirs = crate::changes::NewChange {
        setting: BIG_MODEL.into(),
        old_value: "default".into(),
        new_value: "profile:x".into(),
        request_id: format!("{RID}2"),
    };
    let auth = crate::admin::AdminAuth {
        method: crate::admin::Method::Ssh,
        unlocked_at: NOW as i64,
        expires: NOW as i64 + 900,
        unlock_id: crate::admin::SAMPLE_UNLOCK_ID.into(),
        signed_in_at: NOW as i64,
    };
    inbox.record_unlocked(&theirs, "somebody-else", NOW as f64, &auth).unwrap();
    drop(inbox);
    let r = lab.apply(&cookie, &csrf, "big", 2, &[("kind", "profile"), ("profile", "x")]).await;
    assert_eq!(r.status, 409);
    assert_eq!(lab.asked().len(), 2);
}

#[tokio::test]
async fn a_key_goes_over_plain_http_to_this_machine_itself_only() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.unlocked().await;
    for yes in [
        "https://example.com/v1",
        "http://127.0.0.1/v1",
        "http://127.0.0.1:8000/v1",
        "http://127.8.8.8",
        "http://[::1]/v1",
        "http://[::1]:8000/v1",
        "http://[::1]",
    ] {
        assert!(super::may_carry_key(yes), "{yes}");
    }
    for no in [
        "http://[::1]evil.example/v1",
        "http://[::1].evil.example/v1",
        "http://[::1]:8000.evil.example/v1",
        "http://[::1]x:80/v1",
        "http://[::1",
        "http://::1/v1",
        "http://[[::1]]/v1",
        "http://127.0.0.1.evil.example/v1",
        "http://127.0.0.1:/v1",
        "http://127.0.0.1:80:80/v1",
        "http://127.1/v1",
        "http://localhost/v1",
        "http://192.168.0.0:8000/v1",
        "http://[fd00::1]/v1",
        "http://[::ffff:192.0.2.1]/v1",
        "http:///v1",
        "http://",
        "",
        "ftp://127.0.0.1/v1",
    ] {
        assert!(!super::may_carry_key(no), "{no}");
        for what in ["test", "apply"] {
            lab.time.fetch_add(6, Ordering::SeqCst);
            let fields =
                [("kind", "custom"), ("endpoint", no), ("model", "m"), ("plain_http", "on"), ("api_key", API_KEY)];
            assert_eq!(lab.models(what, &cookie, &csrf, "second", 1, &fields).await.status, 400, "{what} {no}");
        }
    }
    assert!(lab.asked().is_empty() && lab.tried.lock().unwrap().is_empty() && !lab.keys.exists());
    assert_eq!(lab.holding(API_KEY), [] as [PathBuf; 0]);
}

#[tokio::test]
async fn models_are_tried_one_every_five_seconds_and_a_refused_test_writes_nothing() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.unlocked().await;
    let test = async || lab.models("test", &cookie, &csrf, "second", 1, &LOCAL).await;
    let done = || (lab.tried.lock().unwrap().len(), lab.audit("admin_model_test"));
    // A form that is not this session's takes nothing from the budget.
    assert_eq!(lab.models("test", &cookie, "wrong", "second", 1, &LOCAL).await.status, 403);
    assert_eq!(test().await.status, 303);
    assert_eq!(done(), (1, 1));
    for _ in 0..20 {
        let r = test().await;
        assert_eq!((r.status, r.headers.get("retry-after").unwrap().to_str().unwrap()), (429, "5"));
        assert!(r.body.contains("One test at a time."));
    }
    // Another session's count with it.
    let (other, other_csrf) = lab.unlocked().await;
    assert_eq!(lab.models("test", &other, &other_csrf, "front", 1, &LOCAL).await.status, 429);
    assert_eq!(done(), (1, 1));
    for n in 2..=10 {
        lab.time.fetch_add(5, Ordering::SeqCst);
        assert_eq!(test().await.status, 303, "{n}");
    }
    lab.time.fetch_add(5, Ordering::SeqCst);
    let r = test().await;
    assert_eq!((r.status, r.headers.get("retry-after").unwrap().to_str().unwrap()), (429, "10"), "ten in a minute");
    assert_eq!(done(), (10, 10));
    lab.time.fetch_add(10, Ordering::SeqCst);
    assert_eq!(test().await.status, 303);
    assert_eq!(done(), (11, 11));
}

#[tokio::test]
async fn a_slow_test_of_a_model_takes_no_page_s_place() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.unlocked().await;
    let (go, gate) = std::sync::mpsc::channel::<()>();
    *lab.gate.lock().unwrap() = Some(gate);
    let meanwhile = async {
        let began = std::time::Instant::now();
        while lab.tried.lock().unwrap().is_empty() && began.elapsed().as_secs() < 10 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(lab.reads.available_permits(), super::super::MAX_BLOCKING_READ_JOBS);
        // All but one of the pages' places are taken by others, and everything goes on.
        let _others =
            lab.reads.clone().try_acquire_many_owned(super::super::MAX_BLOCKING_READ_JOBS as u32 - 1).unwrap();
        for uri in ["/", "/settings", "/api/v1/overview"] {
            assert_eq!(lab.get(uri, &cookie).await.status, 200, "{uri}");
        }
        // One at a time.
        let r = lab.test(&cookie, &csrf, "second", &LOCAL).await;
        assert_eq!((r.status, r.body.contains("Another model is being tried.")), (503, true));
        assert_eq!(lab.post("/settings/lock", &cookie, &[("csrf", &csrf)]).await.status, 303);
        assert_eq!(lab.post("/sign-out", &cookie, &[("csrf", &csrf)]).await.status, 303);
        drop(go);
    };
    let (slow, ()) = tokio::join!(lab.test(&cookie, &csrf, "second", &LOCAL), meanwhile);
    // It ended after its session did.
    assert_eq!(slow.status, 403, "{}", slow.body);
    assert_eq!(lab.tried.lock().unwrap().len(), 1);
    // And its place is free again.
    let (cookie, csrf) = lab.unlocked().await;
    assert_eq!(lab.test(&cookie, &csrf, "second", &LOCAL).await.status, 303);
}

#[tokio::test]
async fn a_switch_is_confirmed_then_asked_for_under_the_unlock() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.sign_in().await;
    let post = |n: u32, setting: &'static str, old: &'static str, value: &'static str| {
        let (cookie, csrf) = (cookie.clone(), csrf.clone());
        let lab = &lab;
        async move {
            let id = format!("{RID}{n}");
            lab.post(
                "/settings/change",
                &cookie,
                &[("csrf", &csrf), ("request_id", &id), ("setting", setting), ("old", old), ("value", value)],
            )
            .await
        }
    };
    let confirm =
        |setting: &str, old: &str, value: &str| format!("/settings/change?setting={setting}&old={old}&value={value}");
    // Locked: not even the question.
    assert_eq!(lab.get(&confirm(MODELS_PAUSED, "off", "on"), &cookie).await.status, 403);
    assert_eq!(post(1, MODELS_PAUSED, "off", "on").await.status, 403);
    assert!(lab.asked().is_empty());

    lab.unlock(&cookie, &csrf).await;
    let page = lab.get(&confirm(MODELS_PAUSED, "off", "on"), &cookie).await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(lab.asked().is_empty(), "a question asks nothing");
    let id = hidden(&page.body, "request_id");
    let r = lab
        .post(
            "/settings/change",
            &cookie,
            &[("csrf", &csrf), ("request_id", &id), ("setting", MODELS_PAUSED), ("old", "off"), ("value", "on")],
        )
        .await;
    assert_eq!((r.status, location(&r)), (303, "/settings?open=models#model-control"), "{}", r.body);
    // The demo's own guard is on and its playbooks off.
    assert_eq!(post(2, LINE1_GUARD, "on", "off").await.status, 303);
    assert_eq!(post(3, PLAYBOOKS, "off", "on").await.status, 303);
    let asked = lab.asked();
    assert_eq!(
        asked.iter().map(|c| (c.setting.as_str(), c.new_value.as_str())).collect::<Vec<_>>(),
        [(MODELS_PAUSED, "on"), (LINE1_GUARD, "off"), (PLAYBOOKS, "on")]
    );
    assert!(asked.iter().all(|c| c.admin_auth.as_ref().is_some_and(|a| a.held_at(c.at))));
    let waiting = lab.get("/settings?open=models", &cookie).await.body;
    assert!(waiting.contains("for paused: waiting for the manager to check it."), "{waiting}");
    // The same again is the same; another change under its id is refused; so is a stale one.
    assert_eq!(post(3, PLAYBOOKS, "off", "on").await.status, 303);
    assert_eq!(post(3, LINE1_GUARD, "on", "off").await.status, 409);
    assert_eq!(post(4, PLAYBOOKS, "on", "off").await.status, 409);
    assert_eq!(post(4, PLAYBOOKS, "off", "off").await.status, 400);
    // A model is not chosen here, and neither is anything else.
    assert_eq!(post(4, FRONT_MODEL, "default", "profile:x").await.status, 400);
    assert_eq!(post(4, "ai_layers.enable_everything", "off", "on").await.status, 400);
    // Off in the site file: refused, and no button.
    lab.live.control.lock().unwrap().takes.layer_toggles = false;
    assert_eq!(post(5, PLAYBOOKS, "off", "on").await.status, 409);
    let page = lab.get("/settings?open=models", &cookie).await.body;
    assert!(page.contains("allow_ai_layer_toggles") && !page.contains("Turn on scenario"));
    assert_eq!(lab.asked().len(), 3);
}

#[tokio::test]
async fn the_page_says_what_became_of_a_change() {
    let lab = Lab::new();
    let (cookie, _) = lab.unlocked().await;
    for (outcome, said) in [
        ("applied", "applied"),
        ("checking", "being checked by the manager"),
        ("rolled_back:unhealthy", "put back: the manager was not healthy after it"),
        ("refused:model_changes_off", "refused"),
    ] {
        let last = crate::model_control::Last {
            seq: 1,
            asked_at: NOW as i64 - 200,
            decided_at: Some(NOW as i64 - 100),
            from: "off".into(),
            to: "on".into(),
            outcome: outcome.into(),
        };
        lab.live.control.lock().unwrap().paused.last = Some(last);
        let page = lab.get("/settings?open=models", &cookie).await.body;
        assert!(page.contains("from not paused to paused") && page.contains(said), "{outcome}");
    }
}

#[tokio::test]
async fn the_demo_shows_a_sample_with_nothing_to_press() {
    let api = Api {
        config: Arc::new(Default::default()),
        cases: Arc::new(crate::fixtures::FixtureCaseStore::demo()),
        telemetry: Arc::new(crate::telemetry::NoFeeds),
        clock: Arc::new(|| NOW as f64),
    };
    let app = router_with_views(
        api,
        token(),
        HOST.parse().unwrap(),
        CasePageMode::OfflineSnapshot,
        crate::fixtures::demo_views(),
    )
    .unwrap();
    let lab = Lab::new();
    let auth = format!("Bearer {}", token());
    let headers = [("authorization", auth.as_str()), ("origin", ORIGIN), ("content-type", FORM)];
    let page = lab.send_to(&app, "GET", "/settings", &headers, "").await;
    assert_eq!(page.status, 200);
    for shown in [
        "id=\"admin-access\"",
        "A sample of the page.",
        "id=\"model-control\"",
        "id=\"model-slot-front\"",
        "Hybrid line 1 guard",
        "Scenario playbooks (shadow only)",
        "Test connection",
        "Apply model",
        "Lock admin settings now",
    ] {
        assert!(page.body.contains(shown), "{shown}");
    }
    for never in [
        "method=\"post\"",
        "type=\"password\"",
        "type=\"submit\" formaction",
        "/settings/unlock",
        "/settings/models",
        "http://",
        "https://",
        "<textarea",
    ] {
        assert!(!page.body.contains(never), "{never}");
    }
    for path in crate::phone::ADMIN_POST_PATHS {
        let r = lab.send_to(&app, "POST", path, &headers, "csrf=x").await;
        assert_eq!((r.status, r.body.as_str()), (403, "csrf_required"), "{path}");
    }
}

#[test]
fn admin_settings_need_the_full_sign_in() {
    let refused = |si: Option<crate::phone::SignInSettings>| {
        let api = Api {
            config: Arc::new(Default::default()),
            cases: Arc::new(crate::cases::Unconfigured),
            telemetry: Arc::new(crate::telemetry::NoFeeds),
            clock: Arc::new(|| NOW as f64),
        };
        let settings = AdminSettings { key_file: Some("/srv/example/admin.key".into()), ..AdminSettings::default() };
        let made = router_with_admin(
            api,
            token(),
            HOST.parse().unwrap(),
            CasePageMode::LiveShadow,
            Views::unwired(),
            si,
            Some(AdminDesk { settings, tester: None }),
        );
        made.err().map(|e| e.code())
    };
    let si = |change_inbox: Option<&str>| {
        Some(crate::phone::SignInSettings {
            operator_store: "/srv/example/operator.sqlite".into(),
            answer_inbox: None,
            public_host: None,
            change_inbox: change_inbox.map(PathBuf::from),
        })
    };
    assert_eq!(refused(None), Some("console_config"));
    assert_eq!(refused(si(None)), Some("console_config"));
    assert_eq!(refused(si(Some("/srv/example/changes.sqlite"))), None);
    // As the settings file says it.
    let text = |more: &str| {
        let file = format!("bind = '127.0.0.1:8080'\ntoken_file = '/srv/example/token'\n{more}");
        toml::from_str::<Config>(&file).unwrap().validate().map_err(|e| e.code())
    };
    let full = "operator_store = '/srv/c/operator.sqlite'\nchange_inbox = '/srv/c/changes.sqlite'\n";
    let keys = ["admin_key_file", "admin_totp_file", "admin_ssh_keys_file", "admin_passkeys_file", "model_keys_dir"];
    for key in keys {
        assert_eq!(text(&format!("{full}{key} = '/srv/a/{key}'\n")), Ok(()), "{key}");
        assert_eq!(text(&format!("{key} = '/srv/a/{key}'\n")), Err("console_config"), "{key}");
        assert_eq!(
            text(&format!("operator_store = '/srv/c/operator.sqlite'\n{key} = '/srv/a/{key}'\n")),
            Err("console_config"),
            "{key}"
        );
        for bad in ["a", "/srv/a/../b", "/srv/c/changes.sqlite"] {
            assert_eq!(text(&format!("{full}{key} = '{bad}'\n")), Err("console_config"), "{key} = {bad}");
        }
    }
    assert!(
        !toml::from_str::<Config>(&format!("bind = '127.0.0.1:8080'\ntoken_file = '/srv/example/token'\n{full}"))
            .unwrap()
            .admin()
            .any()
    );
}

/// The manager's record: it takes the trial and live switches (or not), its sensor cases in
/// shadow and its messages a trial, over a phone service.
fn modes_on(lab: &Lab, allowed: bool) {
    *lab.live.over.lock().unwrap() = serde_json::json!({
        "publication": "shadow_notify",
        "publication_role": "trial",
        "agent_cases": {"mode": "shadow"},
        "console_changes": {"mode_switches": {"allowed": allowed}},
    });
}

fn no_markup_of_scripts(page: &str, uri: &str) {
    assert!(!page.to_ascii_lowercase().contains("<script"), "a script on {uri}");
    assert!(!page.contains(" style="), "an inline style on {uri}");
}

#[tokio::test]
async fn the_trial_and_live_switches_need_an_unlock_and_ask_the_manager() {
    use crate::views::settings::{ALL, MODE_ANCHOR, MODE_LEAD, WATCH_ONLY, WATCH_ONLY_NOTE};
    let lab = Lab::new();
    modes_on(&lab, true);
    let (cookie, csrf) = lab.sign_in().await;
    let page = lab.get("/settings", &cookie).await.body;
    no_markup_of_scripts(&page, "/settings");
    let card = page.find("id=\"operating-mode\"").expect("the card");
    // Wave 30D: the row of links at the top names "All settings" too; the card comes before its
    // heading.
    assert!(card < page.find(&format!("id=\"settings-all-h\">{ALL}<")).unwrap(), "the card comes before all settings");
    for words in [
        "Monitoring mode \u{2014} Trial vs Live",
        MODE_LEAD,
        WATCH_ONLY,
        WATCH_ONLY_NOTE,
        "Auto-closing rules",
        "Automated response actions",
        "href=\"/setup\"",
    ] {
        assert!(page.contains(words), "{words}");
    }
    // Locked: nothing to press, and a switch asked for anyway is refused and not asked.
    assert!(!page.contains("action=\"/settings/mode\"") && page.contains("Unlock admin settings to switch it."));
    let switch = [("csrf", csrf.as_str()), ("setting", "agents.cases"), ("value", "on")];
    let r = lab.post("/settings/mode", &cookie, &switch).await;
    assert_eq!(r.status, 403);
    assert!(r.body.contains("Admin settings are locked."));
    assert!(lab.asked().is_empty() && lab.audit("admin_mode_switch") == 0);

    assert_eq!(lab.unlock(&cookie, &csrf).await.status, 303);
    let page = lab.get("/settings", &cookie).await.body;
    assert!(
        page.contains("action=\"/settings/mode\"")
            && page.contains("Turn live cases on")
            && page.contains("Switch to live alarms"),
        "{page}"
    );
    // Only the two settings, only their values, only these fields; the closing rules and the
    // response actions are no setting at all.
    let c = csrf.as_str();
    for (fields, want) in [
        (vec![("csrf", c), ("setting", "agents.cases"), ("value", "on"), ("note", "x")], 400),
        (vec![("csrf", c), ("setting", "agents.cases")], 400),
        (vec![("csrf", c), ("value", "on")], 400),
        (vec![("csrf", c), ("setting", "agents.cases"), ("value", "off")], 400),
        (vec![("csrf", c), ("setting", "agents.cases"), ("value", "live")], 400),
        (vec![("csrf", c), ("setting", "publication.role"), ("value", "on")], 400),
        (vec![("csrf", c), ("setting", "agents.closing"), ("value", "on")], 400),
        (vec![("csrf", c), ("setting", "response.actions"), ("value", "on")], 400),
        (vec![("csrf", c), ("setting", "models.paused"), ("value", "on")], 400),
        (vec![("csrf", c), ("setting", "agents.cases"), ("value", "shadow")], 400),
    ] {
        let r = lab.post("/settings/mode", &cookie, &fields).await;
        assert_eq!(r.status, want, "{fields:?} {}", r.body);
    }
    assert!(
        lab.post("/settings/mode", &cookie, &[("csrf", c), ("setting", "agents.cases"), ("value", "shadow")])
            .await
            .body
            .contains("Nothing to change.")
    );
    assert!(lab.asked().is_empty() && lab.audit("admin_mode_switch") == 0);

    let r = lab.post("/settings/mode", &cookie, &switch).await;
    assert_eq!((r.status, location(&r)), (303, MODE_ANCHOR), "{}", r.body);
    let r =
        lab.post("/settings/mode", &cookie, &[("csrf", c), ("setting", "publication.role"), ("value", "live")]).await;
    assert_eq!((r.status, location(&r)), (303, MODE_ANCHOR), "{}", r.body);
    let asked = lab.asked();
    let said: Vec<_> = asked.iter().map(|a| (a.setting.as_str(), a.old_value.as_str(), a.new_value.as_str())).collect();
    assert_eq!(said, [("agents.cases", "shadow", "on"), ("publication.role", "trial", "live")]);
    assert!(asked.iter().all(|a| a.admin_auth.as_ref().is_some_and(|auth| auth.held_at(a.at))));
    assert_eq!(lab.audit("admin_mode_switch"), 2);
    let page = lab.get("/settings", &cookie).await.body;
    assert!(page.contains("waiting for the manager to take it"), "{page}");

    // The manager takes them: the page says what is in force, and offers the way back.
    *lab.live.over.lock().unwrap() = serde_json::json!({
        "publication": "shadow_notify",
        "publication_role": "live",
        "agent_cases": {"mode": "on"},
        "console_changes": {"mode_switches": {"allowed": true}},
    });
    let page = lab.get("/settings", &cookie).await.body;
    assert!(page.contains("Go back to shadow (trial)") && page.contains("Go back to trial test messages"), "{page}");
    assert!(!page.contains("waiting for the manager to take it"));
    // Locked again, nothing more is asked.
    assert_eq!(lab.post("/settings/lock", &cookie, &[("csrf", c)]).await.status, 303);
    let back = [("csrf", c), ("setting", "agents.cases"), ("value", "shadow")];
    assert_eq!(lab.post("/settings/mode", &cookie, &back).await.status, 403);
    assert_eq!((lab.asked().len(), lab.audit("admin_mode_switch")), (2, 2));
}

#[tokio::test]
async fn a_manager_that_does_not_take_the_switches_is_not_asked() {
    let lab = Lab::new();
    let (cookie, csrf) = lab.unlocked().await;
    let c = csrf.as_str();
    let switch = [("csrf", c), ("setting", "agents.cases"), ("value", "on")];
    // An older manager that does not say, then one whose site file leaves them off.
    for allowed in [None, Some(false)] {
        if let Some(allowed) = allowed {
            modes_on(&lab, allowed);
        }
        let page = lab.get("/settings", &cookie).await.body;
        assert!(page.contains("id=\"operating-mode\"") && !page.contains("action=\"/settings/mode\""), "{allowed:?}");
        let r = lab.post("/settings/mode", &cookie, &switch).await;
        assert_eq!(r.status, 409, "{allowed:?}");
        assert!(r.body.contains("allow_mode_switches"), "{}", r.body);
    }
    // Live alarms with no phone service to carry them.
    modes_on(&lab, true);
    lab.live.over.lock().unwrap()["publication"] = serde_json::json!("none");
    let page = lab.get("/settings", &cookie).await.body;
    assert!(page.contains("Live alarms need the phone service"), "{page}");
    let r =
        lab.post("/settings/mode", &cookie, &[("csrf", c), ("setting", "publication.role"), ("value", "live")]).await;
    assert_eq!(r.status, 409);
    // Sensor cases off in the site file: not switched from here.
    lab.live.over.lock().unwrap()["agent_cases"] = serde_json::json!({"mode": "off"});
    assert_eq!(lab.post("/settings/mode", &cookie, &switch).await.status, 409);
    assert!(lab.asked().is_empty() && lab.audit("admin_mode_switch") == 0);
}

#[tokio::test]
async fn the_setup_guide_counts_its_steps_and_the_home_card_goes_when_all_are_done() {
    let lab = Lab::new();
    let r = lab.send_to(&lab.app, "GET", "/setup", &[], "").await;
    assert!(r.status == 303 && location(&r).starts_with("/sign-in"), "{}", r.status);
    let (cookie, _) = lab.sign_in().await;

    // The demo manager: sensors delivering and models asked; no phone service, its last backup
    // ten days old, cases in shadow.
    *lab.live.over.lock().unwrap() =
        serde_json::json!({"backup": {"known": true, "running": false, "finished_seconds_ago": 864_000}});
    let guide = lab.get("/setup", &cookie).await;
    assert_eq!(guide.status, 200);
    no_markup_of_scripts(&guide.body, "/setup");
    for id in ["step-admin", "step-sensors", "step-models", "step-safety", "step-live"] {
        assert!(guide.body.contains(&format!("id=\"{id}\"")), "{id}");
    }
    assert!(guide.body.contains("3 of 5 setup steps complete"), "{}", guide.body);
    assert!(guide.body.contains("Next step") && guide.body.contains("Optional") && guide.body.contains("Complete"));
    assert!(guide.body.contains("Set up. Locked on this device now."));
    for link in ["/settings#admin-access", "/machines#add-sensor", "/settings#operating-mode"] {
        assert!(guide.body.contains(&format!("href=\"{link}\"")), "{link}");
    }
    let home = lab.get("/", &cookie).await;
    assert_eq!(home.status, 200);
    no_markup_of_scripts(&home.body, "/");
    assert!(
        home.body.contains("id=\"first-run\"") && home.body.contains("Finish setting up SpudGuard (3 of 5 complete)"),
        "{}",
        home.body
    );
    assert!(home.body.contains("Full step-by-step setup guide") && home.body.contains("href=\"/setup\""));
    assert!(lab.get("/settings", &cookie).await.body.contains("href=\"/setup\""));

    // All five done: the guide says so, and home has no card.
    *lab.live.over.lock().unwrap() =
        serde_json::json!({"publication": "shadow_notify", "publication_role": "live", "agent_cases": {"mode": "on"}});
    let guide = lab.get("/setup", &cookie).await.body;
    assert!(guide.contains("5 of 5 setup steps complete") && !guide.contains("Next step"), "{guide}");
    let home = lab.get("/", &cookie).await.body;
    assert!(!home.contains("id=\"first-run\"") && !home.contains("Finish setting up SpudGuard"), "{home}");
    no_markup_of_scripts(&home, "/");
}

/// The ids the operator store still holds for the manager (`admin_revoked_ids`), and those of the
/// unlocks held now (`admin_unlock_ids`).
fn store_ids(lab: &Lab, table: &str) -> Vec<String> {
    let db = spud_store::open_ro(&spud_store::DbPath::new(&lab.store).unwrap(), &spud_store::OpenOptions::read_only())
        .unwrap();
    let mut st = db.prepare(&format!("SELECT unlock_id FROM {table} ORDER BY unlock_id")).unwrap();
    st.query_map([], |r| r.get::<_, String>(0)).unwrap().collect::<Result<Vec<_>, _>>().unwrap()
}

/// Whether the change inbox holds `id` as revoked, as the manager reads it.
fn revoked_in_inbox(lab: &Lab, id: &str) -> bool {
    let db =
        spud_store::open_ro(&spud_store::DbPath::new(&lab.changes).unwrap(), &spud_store::OpenOptions::read_only())
            .unwrap();
    crate::changes::is_admin_revoked(&db, id).unwrap()
}

/// The change inbox refuses (`true`) or takes again (`false`) every revocation written to it,
/// and nothing else: a request is still recorded, so only the console's own rule can hold one
/// back while a revocation is undelivered.
fn inbox_refuses_revocations(lab: &Lab, refuse: bool) {
    let inbox = crate::changes::ChangeInbox::open(&lab.changes).unwrap();
    let sql = if refuse {
        "CREATE TRIGGER refuse_revocations BEFORE INSERT ON admin_revocations BEGIN SELECT RAISE(ABORT,'refused'); END;"
    } else {
        "DROP TRIGGER refuse_revocations;"
    };
    inbox.conn().execute_batch(sql).unwrap();
}

/// Round 2 High #2: while the manager's change inbox does not take a revocation, a lock and a
/// sign-out still end the unlock here and keep its id queued; the lock says so; no new admin
/// request is recorded ahead of it; and once the inbox takes them, the next signed-in page hands
/// them all over, so the manager reads the request asked under the locked unlock as revoked.
#[tokio::test]
async fn a_revocation_the_inbox_refuses_stays_queued_and_holds_back_every_new_request() {
    use crate::views::admin::{ADMIN_LOCK_QUEUED, ADMIN_LOCK_QUEUED_ANCHOR};
    let lab = Lab::new();
    let (cookie, csrf) = lab.unlocked().await;
    let (other, other_csrf) = lab.unlocked().await;
    let ask = |n: u32, cookie: String, csrf: String, setting: &'static str| {
        let lab = &lab;
        async move {
            let id = format!("{RID}{n}");
            lab.post(
                "/settings/change",
                &cookie,
                &[("csrf", &csrf), ("request_id", &id), ("setting", setting), ("old", "off"), ("value", "on")],
            )
            .await
        }
    };
    // A request asked under the first unlock while it held: the manager has not read it yet.
    let r = ask(1, cookie.clone(), csrf.clone(), MODELS_PAUSED).await;
    assert_eq!(r.status, 303, "{}", r.body);
    let first = lab.asked()[0].admin_auth.clone().unwrap().unlock_id;
    inbox_refuses_revocations(&lab, true);

    // (a) Locked here at once, its id queued, and the page says the notice is queued.
    let r = lab.post("/settings/lock", &cookie, &[("csrf", &csrf)]).await;
    assert_eq!((r.status, location(&r)), (303, ADMIN_LOCK_QUEUED_ANCHOR), "{}", r.body);
    assert_eq!(store_ids(&lab, "admin_revoked_ids"), std::slice::from_ref(&first));
    assert!(!revoked_in_inbox(&lab, &first));
    let page = lab.get(ADMIN_LOCK_QUEUED_ANCHOR.split('#').next().unwrap(), &cookie).await;
    assert_eq!(page.status, 200);
    assert!(
        page.body.contains("Admin settings are locked here.") && page.body.contains(ADMIN_LOCK_QUEUED),
        "{}",
        page.body
    );
    assert!(page.body.contains("Unlock with the key"), "locked on this browser");
    assert!(
        !lab.get("/settings", &cookie).await.body.contains(ADMIN_LOCK_QUEUED),
        "said once, where the lock comes back to"
    );
    assert_eq!(
        store_ids(&lab, "admin_revoked_ids"),
        std::slice::from_ref(&first),
        "a page that could not hand it over keeps it"
    );
    let r = ask(2, cookie.clone(), csrf.clone(), PLAYBOOKS).await;
    assert_eq!(r.status, 403, "locked: {}", r.body);

    // A sign-out under the same refusal: signed out, its unlock's id queued as well.
    let (third, third_csrf) = lab.unlocked().await;
    let held = store_ids(&lab, "admin_unlock_ids");
    assert_eq!(held.len(), 2);
    let r = lab.post("/sign-out", &third, &[("csrf", &third_csrf)]).await;
    assert_eq!((r.status, location(&r)), (303, "/sign-in?done=signed_out"), "{}", r.body);
    let kept = store_ids(&lab, "admin_unlock_ids");
    assert_eq!(kept.len(), 1, "the other session's unlock still holds");
    let third_id = held.into_iter().find(|id| !kept.contains(id)).unwrap();
    let mut queued = vec![first.clone(), third_id.clone()];
    queued.sort();
    assert_eq!(store_ids(&lab, "admin_revoked_ids"), queued);

    // (b) The other session is still unlocked, yet nothing it asks is recorded ahead of them.
    let r = ask(3, other.clone(), other_csrf.clone(), PLAYBOOKS).await;
    assert_eq!(r.status, 503, "{}", r.body);
    assert_eq!(lab.asked().len(), 1);
    assert_eq!(store_ids(&lab, "admin_revoked_ids"), queued);

    // (c) The inbox takes them again: the next signed-in page hands every one over.
    inbox_refuses_revocations(&lab, false);
    assert_eq!(lab.get("/settings", &other).await.status, 200);
    assert!(store_ids(&lab, "admin_revoked_ids").is_empty());
    assert!(revoked_in_inbox(&lab, &first) && revoked_in_inbox(&lab, &third_id));
    assert!(!revoked_in_inbox(&lab, &kept[0]), "the other session's unlock is not revoked");
    let r = ask(3, other.clone(), other_csrf.clone(), PLAYBOOKS).await;
    assert_eq!(r.status, 303, "{}", r.body);
    let asked = lab.asked();
    assert_eq!(asked.len(), 2);

    // (d) What the manager reads in one read: the request asked under the locked unlock, and that
    // unlock revoked (it then refuses it: `admin_unlock_revoked`, spudd's own tests).
    assert_eq!(asked[0].admin_auth.as_ref().map(|a| a.unlock_id.as_str()), Some(first.as_str()));
    assert!(revoked_in_inbox(&lab, &first));
    assert_eq!(asked[1].admin_auth.as_ref().map(|a| a.unlock_id.as_str()), Some(kept[0].as_str()));

    // A lock the inbox takes at once comes back as before.
    let r = lab.post("/settings/lock", &other, &[("csrf", &other_csrf)]).await;
    assert_eq!((r.status, location(&r)), (303, "/settings#admin-access"));
    assert!(revoked_in_inbox(&lab, &kept[0]) && store_ids(&lab, "admin_revoked_ids").is_empty());
}

#[tokio::test]
async fn passkey_ceremony_is_isolated_off_by_default_and_unlocks_admin_mode() {
    use crate::webauthn::{
        CredentialKind, PASSKEY_CSP, PASSKEY_PERMISSIONS_POLICY,
        tests::{build_assertion, build_registration_payload, test_signing_key},
    };
    // 1. Off by default: /settings/passkey and /static/passkey.js stay 404.
    let default_lab = Lab::new();
    let (cookie, _) = default_lab.sign_in().await;
    assert_eq!(default_lab.get("/settings/passkey", &cookie).await.status, 404);
    assert_eq!(default_lab.get("/static/passkey.js", &cookie).await.status, 404);
    // Signed-in Settings without public_host MUST NOT emit an unreachable loopback QR code.
    let settings_body = default_lab.get("/settings", &cookie).await.body;
    no_markup_of_scripts(&settings_body, "/settings");
    assert!(settings_body.contains("id=\"pair-phone-qr\"") && !settings_body.contains("<svg class=\"qr-code\""));
    assert!(settings_body.contains("public_host"));

    // 1b. First-time passkey enrollment (admin_passkeys_file absent) + reachable public_host QR code.
    {
        let boot_dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let bat = |name: &str| boot_dir.path().join(name);
        let missing_pk = bat("admin/passkeys.json");
        let live_b = Arc::new(AdminLive {
            demo: DemoLive::new(NOW as f64, DemoState::Waiting),
            control: Mutex::new(control()),
            over: Mutex::new(serde_json::json!({})),
        });
        let settings_b = AdminSettings { passkeys_file: Some(missing_pk.clone()), ..AdminSettings::default() };
        let sign_in_b = crate::phone::SignInSettings {
            operator_store: bat("operator.sqlite"),
            answer_inbox: None,
            public_host: Some("console.example.test".into()),
            change_inbox: Some(bat("changes.sqlite")),
        };
        let api_b = Api {
            config: Arc::new(Default::default()),
            cases: Arc::new(crate::cases::Unconfigured),
            telemetry: Arc::new(crate::telemetry::NoFeeds),
            clock: Arc::new(|| NOW as f64),
        };
        let views_b = Views { live: Some(live_b), ..Views::unwired() };
        let app_b = router_with_admin(
            api_b,
            token(),
            HOST.parse().unwrap(),
            CasePageMode::LiveShadow,
            views_b,
            Some(sign_in_b.clone()),
            Some(AdminDesk { settings: settings_b, tester: None }),
        )
        .unwrap();
        let ticket_b = crate::phone::mint_ticket(&sign_in_b.operator_store, Arc::new(|| NOW as f64)).unwrap();
        let si_req = axum::http::Request::builder()
            .method("POST")
            .uri("/sign-in")
            .header("host", HOST)
            .header("origin", format!("http://{HOST}"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(axum::body::Body::from(format!("ticket={}", ticket_b.as_str())))
            .unwrap();
        let si_res = app_b.clone().oneshot(si_req).await.unwrap();
        let cookie_b =
            si_res.headers().get("set-cookie").unwrap().to_str().unwrap().split(';').next().unwrap().to_owned();

        // With public_host set, Settings emits the HTTPS QR code.
        let s_req = axum::http::Request::builder()
            .method("GET")
            .uri("/settings")
            .header("host", HOST)
            .header("cookie", &cookie_b)
            .body(axum::body::Body::empty())
            .unwrap();
        let s_res = app_b.clone().oneshot(s_req).await.unwrap();
        let s_body =
            String::from_utf8(axum::body::to_bytes(s_res.into_body(), 512 * 1024).await.unwrap().to_vec()).unwrap();
        assert!(s_body.contains("<svg class=\"qr-code\"") && s_body.contains("https://console.example.test/sign-in"));

        // With admin_passkeys_file absent, /settings/passkey opens in registration-only mode (200 OK).
        let pk_req = axum::http::Request::builder()
            .method("GET")
            .uri("/settings/passkey")
            .header("host", HOST)
            .header("cookie", &cookie_b)
            .body(axum::body::Body::empty())
            .unwrap();
        let pk_res = app_b.clone().oneshot(pk_req).await.unwrap();
        assert_eq!(pk_res.status().as_u16(), 200);
        let pk_body =
            String::from_utf8(axum::body::to_bytes(pk_res.into_body(), 512 * 1024).await.unwrap().to_vec()).unwrap();
        assert!(pk_body.contains("Enroll your first passkey or security key"));
        assert!(pk_body.contains("data-rp-id=\"console.example.test\""));
        assert!(pk_body.contains("id=\"passkey-register-helper\" open"));
        assert!(!pk_body.contains("id=\"passkey-unlock-btn\""));

        // If an existing passkeys file is malformed, it MUST still fail closed with 503.
        std::fs::create_dir_all(missing_pk.parent().unwrap()).unwrap();
        std::fs::write(&missing_pk, b"{broken json").unwrap();
        std::fs::set_permissions(&missing_pk, std::fs::Permissions::from_mode(0o600)).unwrap();
        let bad_req = axum::http::Request::builder()
            .method("GET")
            .uri("/settings/passkey")
            .header("host", HOST)
            .header("cookie", &cookie_b)
            .body(axum::body::Body::empty())
            .unwrap();
        let bad_res = app_b.oneshot(bad_req).await.unwrap();
        assert_eq!(bad_res.status().as_u16(), 503);
    }

    // 2. Configured passkeys_file: /settings stays zero-JS while /settings/passkey serves PASSKEY_CSP + single-use challenge.
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let at = |name: &str| dir.path().join(name);
    let passkeys_path = at("admin/passkeys.json");
    let sk = test_signing_key(77);
    let cred_id = b"yk-server-test-1";
    let rp_id = "127.0.0.1";
    let origin = "http://127.0.0.1:8080";
    let reg_ch = crate::webauthn::mint_registration_challenge().unwrap();
    let reg_json = build_registration_payload(&sk, cred_id, rp_id, origin, &reg_ch, 0x45);
    crate::admin::add_passkey_from_registration(
        Some(&passkeys_path),
        &reg_json,
        rp_id,
        origin,
        &reg_ch,
        "yk-1",
        "YubiKey 5C",
        CredentialKind::HardwareKey,
    )
    .unwrap();

    let live = Arc::new(AdminLive {
        demo: DemoLive::new(NOW as f64, DemoState::Waiting),
        control: Mutex::new(control()),
        over: Mutex::new(serde_json::json!({})),
    });
    let settings = AdminSettings { passkeys_file: Some(passkeys_path), ..AdminSettings::default() };
    let sign_in = crate::phone::SignInSettings {
        operator_store: at("operator.sqlite"),
        answer_inbox: None,
        public_host: None,
        change_inbox: Some(at("changes.sqlite")),
    };
    let api = Api {
        config: Arc::new(Default::default()),
        cases: Arc::new(crate::cases::Unconfigured),
        telemetry: Arc::new(crate::telemetry::NoFeeds),
        clock: Arc::new(|| NOW as f64),
    };
    let views = Views { live: Some(live), ..Views::unwired() };
    let app = router_with_admin(
        api,
        token(),
        HOST.parse().unwrap(),
        CasePageMode::LiveShadow,
        views,
        Some(sign_in.clone()),
        Some(AdminDesk { settings, tester: None }),
    )
    .unwrap();

    let ticket = crate::phone::mint_ticket(&sign_in.operator_store, Arc::new(|| NOW as f64)).unwrap();
    let sign_in_req = axum::http::Request::builder()
        .method("POST")
        .uri("/sign-in")
        .header("host", HOST)
        .header("origin", format!("http://{HOST}"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(axum::body::Body::from(format!("ticket={}", ticket.as_str())))
        .unwrap();
    let sign_in_res = app.clone().oneshot(sign_in_req).await.unwrap();
    let cookie =
        sign_in_res.headers().get("set-cookie").unwrap().to_str().unwrap().split(';').next().unwrap().to_owned();

    let fetch = |uri: &str| {
        let app = app.clone();
        let cookie = cookie.clone();
        let uri = uri.to_owned();
        async move {
            let req = axum::http::Request::builder()
                .method("GET")
                .uri(&uri)
                .header("host", HOST)
                .header("cookie", &cookie)
                .body(axum::body::Body::empty())
                .unwrap();
            let res = app.oneshot(req).await.unwrap();
            let (parts, body) = res.into_parts();
            let bytes = axum::body::to_bytes(body, 512 * 1024).await.unwrap();
            (parts.status.as_u16(), parts.headers, String::from_utf8(bytes.to_vec()).unwrap())
        }
    };

    // Main /settings page remains 100% zero-JS with strict CSP and links to /settings/passkey.
    let (st, hdrs, body) = fetch("/settings").await;
    assert_eq!(st, 200);
    assert_eq!(hdrs.get("content-security-policy").unwrap(), CSP);
    no_markup_of_scripts(&body, "/settings");
    assert!(body.contains("href=\"/settings/passkey\""));

    // /static/passkey.js is served only now.
    let (js_st, js_hdrs, js_body) = fetch("/static/passkey.js").await;
    assert_eq!(js_st, 200);
    assert_eq!(js_hdrs.get("content-type").unwrap(), "application/javascript; charset=utf-8");
    assert!(js_body.contains("navigator.credentials.get"));

    // /settings/passkey carries isolated PASSKEY_CSP + PASSKEY_PERMISSIONS_POLICY and a fresh challenge.
    let (pk_st, pk_hdrs, pk_body) = fetch("/settings/passkey").await;
    assert_eq!(pk_st, 200);
    assert_eq!(pk_hdrs.get("content-security-policy").unwrap(), PASSKEY_CSP);
    assert_eq!(pk_hdrs.get("permissions-policy").unwrap(), PASSKEY_PERMISSIONS_POLICY);
    assert!(pk_body.contains("<script src=\"/static/passkey.js\" defer"));
    let challenge = pk_body.split("data-challenge=\"").nth(1).unwrap().split('"').next().unwrap().to_owned();
    let csrf = pk_body.split("name=\"csrf\" value=\"").nth(1).unwrap().split('"').next().unwrap().to_owned();

    // Posting a valid signed P-256 WebAuthn assertion unlocks Admin Mode!
    let (cid, ad, cd, sig) = build_assertion(&sk, cred_id, rp_id, origin, &challenge, 0x05, 1);
    let form_body = format!(
        "csrf={csrf}&method=webauthn&credential_id={cid}&authenticator_data={ad}&client_data_json={cd}&signature={sig}"
    );
    let post_req = axum::http::Request::builder()
        .method("POST")
        .uri("/settings/unlock")
        .header("host", HOST)
        .header("origin", origin)
        .header("cookie", &cookie)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(axum::body::Body::from(form_body))
        .unwrap();
    let post_res = app.clone().oneshot(post_req).await.unwrap();
    assert_eq!(post_res.status().as_u16(), 303);
    assert_eq!(post_res.headers().get("location").unwrap(), "/settings#admin-access");

    // Verify Admin Mode is now unlocked via Method::WebAuthn!
    let (_, _, unlocked_settings) = fetch("/settings").await;
    assert!(unlocked_settings.contains("Admin unlocked"));
}
