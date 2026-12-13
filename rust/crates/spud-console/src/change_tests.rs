//! HTTP-level tests of changing a setting from the console: the real router, in-memory requests,
//! a made-up settings list whose reader marks settings changeable, an operator store and a change
//! inbox in a private temporary folder.
use super::*;
use crate::fixtures::{DemoLive, DemoState};
use crate::live::{LiveCase, LiveCasePage, LiveCaseQuery, LiveNotificationQuery, LiveNotifications, LiveReading, LiveSource, LiveSourceReport};
use crate::settings::{Changeable, LastChange, Settings};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use tower::ServiceExt;

const HOST: &str = "127.0.0.1:8080";
const ORIGIN: &str = "http://127.0.0.1:8080";
const PUBLIC: &str = "console.example.net";
const NOW: u64 = 1_700_000_200;

fn token() -> String {
    "t".repeat(43)
}

/// The demo day, with a settings list the test can change as the manager would.
struct ChangeLive {
    demo: DemoLive,
    settings: Mutex<Settings>,
    /// 0: the model lines are not supplied; 1: the demo's (the big model not set up); 2: the
    /// demo's with the big model set up too.
    control: std::sync::atomic::AtomicU8,
}

impl LiveSource for ChangeLive {
    fn health(&self) -> LiveReading<serde_json::Value> {
        self.demo.health()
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
    fn settings(&self) -> LiveReading<Settings> {
        LiveReading::Available(self.settings.lock().unwrap().clone())
    }
    fn model_control(&self) -> LiveReading<crate::model_control::ModelControl> {
        let mut control = crate::settings_fixtures::demo_model_control();
        match self.control.load(Ordering::SeqCst) {
            0 => return LiveReading::Unavailable(crate::model_control::NOT_SUPPLIED),
            1 => {}
            _ => {
                for s in control.slots.iter_mut().filter(|s| s.slot == crate::model_control::Slot::Big) {
                    (s.available, s.model, s.per_hour, s.mode) = (true, Some("example-big".to_owned()), Some(20), "advice".to_owned());
                }
            }
        }
        LiveReading::Available(control)
    }
}

/// The made-up list, with the daily message's hour marked changeable (now 14:00, 0 to 23), and
/// a closing switch a careless reader marked changeable too: the console never offers it.
fn settings(current: &str, last: Option<LastChange>) -> Settings {
    let mut all = crate::settings_fixtures::demo();
    for g in &mut all.groups {
        for s in &mut g.settings {
            if s.id == "messages.daily" {
                s.change = Some(Changeable { current: current.into(), min: 0, max: 23 });
                s.last_change = last.clone();
            }
            if s.id == "closing.site_binding" {
                s.change = Some(Changeable { current: "0".into(), min: 0, max: 2 });
            }
        }
    }
    all
}

struct Lab {
    dir: tempfile::TempDir,
    app: Router,
    time: Arc<AtomicU64>,
    store: PathBuf,
    changes: PathBuf,
    live: Arc<ChangeLive>,
}

struct Reply {
    status: u16,
    headers: axum::http::HeaderMap,
    body: String,
}

impl Lab {
    fn new(with_inbox: bool) -> Self {
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let time = Arc::new(AtomicU64::new(NOW));
        let t = time.clone();
        let api = Api {
            config: Arc::new(Default::default()),
            cases: Arc::new(crate::cases::Unconfigured),
            telemetry: Arc::new(crate::telemetry::NoFeeds),
            clock: Arc::new(move || t.load(Ordering::SeqCst) as f64),
        };
        let live = Arc::new(ChangeLive { demo: DemoLive::new(NOW as f64, DemoState::Waiting), settings: Mutex::new(settings("14", None)), control: Default::default() });
        let views = Views { live: Some(live.clone()), ..Views::unwired() };
        let store = dir.path().join("operator.sqlite");
        let changes = dir.path().join("console-changes.sqlite");
        let si = crate::phone::SignInSettings {
            operator_store: store.clone(),
            answer_inbox: None,
            public_host: Some(PUBLIC.to_owned()),
            change_inbox: with_inbox.then(|| changes.clone()),
        };
        let app = router_with_sign_in(api, token(), HOST.parse().unwrap(), CasePageMode::LiveShadow, views, Some(si)).unwrap();
        Lab { dir, app, time, store, changes, live }
    }

    async fn send(&self, method: &str, uri: &str, headers: &[(&str, &str)], body: Option<&str>) -> Reply {
        self.send_to(HOST, method, uri, headers, body).await
    }

    async fn send_to(&self, host: &str, method: &str, uri: &str, headers: &[(&str, &str)], body: Option<&str>) -> Reply {
        let mut req = axum::http::Request::builder().method(method).uri(uri).header("host", host);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let body = body.map_or_else(axum::body::Body::empty, |b| axum::body::Body::from(b.to_owned()));
        let res = self.app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
        let status = res.status().as_u16();
        let headers = res.headers().clone();
        let bytes = axum::body::to_bytes(res.into_body(), 4 * 1024 * 1024).await.unwrap();
        Reply { status, headers, body: String::from_utf8(bytes.to_vec()).unwrap() }
    }

    async fn get(&self, uri: &str, cookie: Option<&str>) -> Reply {
        match cookie {
            Some(c) => self.send("GET", uri, &[("cookie", c)], None).await,
            None => {
                let auth = format!("Bearer {}", token());
                self.send("GET", uri, &[("authorization", &auth)], None).await
            }
        }
    }

    async fn post(&self, uri: &str, cookie: &str, body: &str) -> Reply {
        self.send("POST", uri, &[("origin", ORIGIN), ("content-type", "application/x-www-form-urlencoded"), ("cookie", cookie)], Some(body)).await
    }

    /// Every sign-in's start moved back by the answer window ([`crate::phone::ANSWER_SECONDS`], 14
    /// days), its session still living: a sign-in too old to act on. Since the owner's direction of
    /// 2026-12-12 a session ends when that window does, so a test makes one so by hand.
    fn age_sign_ins(&self) {
        let db = spud_store::open_rw(&spud_store::DbPath::new(&self.store).unwrap(), &spud_store::OpenOptions::python_shared()).unwrap();
        let aged = db.execute("UPDATE session_starts SET started = started - ?1", [crate::phone::ANSWER_SECONDS]).unwrap();
        assert!(aged > 0, "no sign-in to age");
    }

    async fn sign_in(&self) -> String {
        let t = self.time.clone();
        let clock: crate::api::Clock = Arc::new(move || t.load(Ordering::SeqCst) as f64);
        let ticket = crate::phone::mint_ticket(&self.store, clock).unwrap();
        let r = self
            .send("POST", "/sign-in", &[("origin", ORIGIN), ("content-type", "application/x-www-form-urlencoded")], Some(&format!("ticket={}&back=%2F", ticket.as_str())))
            .await;
        assert_eq!(r.status, 303, "{}", r.body);
        r.headers.get("set-cookie").unwrap().to_str().unwrap().split(';').next().unwrap().to_owned()
    }

    /// Requests in the change inbox, read without writing; the chain must verify.
    fn requests(&self) -> u64 {
        if !self.changes.exists() {
            return 0;
        }
        let db = spud_store::open_ro(&spud_store::DbPath::new(&self.changes).unwrap(), &spud_store::OpenOptions::read_only()).unwrap();
        crate::changes::verify_conn(&db).unwrap().0
    }

    fn snapshot(&self) -> Vec<(String, Vec<u8>, std::time::SystemTime)> {
        let mut out: Vec<_> = std::fs::read_dir(self.dir.path())
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                let p = e.path();
                (e.file_name().to_string_lossy().into_owned(), std::fs::read(&p).unwrap(), std::fs::metadata(&p).unwrap().modified().unwrap())
            })
            .collect();
        out.sort();
        out
    }
}

/// The page with its change folds' GET forms taken out, after checking each (a GET to the confirm
/// step, never a token, never a POST); the rest keeps every rule of the pages with sign-in.
fn without_change_forms(html: &str) -> (String, usize) {
    let mut rest = html.to_owned();
    let mut n = 0;
    while let Some(at) = rest.find("<form class=\"set-change-form\"") {
        let end = at + rest[at..].find("</form>").unwrap() + 7;
        let form = rest[at..end].to_owned();
        assert!(form.starts_with("<form class=\"set-change-form\" method=\"get\" action=\"/settings/change\">"), "{form}");
        for forbidden in ["csrf", "method=\"post\"", "request_id", "formaction"] {
            assert!(!form.contains(forbidden), "{forbidden} in {form}");
        }
        rest = format!("{}{}", &rest[..at], &rest[end..]);
        n += 1;
    }
    (rest, n)
}

fn hidden(form: &str, name: &str) -> String {
    let key = format!("name=\"{name}\" value=\"");
    let at = form.find(&key).unwrap_or_else(|| panic!("no {name}")) + key.len();
    form[at..at + form[at..].find('"').unwrap()].to_owned()
}

/// The confirm step's POST form as a body, with `extra` put in place.
fn confirm_body(html: &str, extra: &[(&str, &str)]) -> String {
    let at = html.find("<form method=\"post\" action=\"/settings/change\">").expect("a confirm form");
    let form = &html[at..at + html[at..].find("</form>").unwrap()];
    let mut fields: Vec<(String, String)> = ["csrf", "request_id", "setting", "old", "value"].iter().map(|k| ((*k).to_owned(), hidden(form, k))).collect();
    for (k, v) in extra {
        if let Some(f) = fields.iter_mut().find(|(have, _)| have == k) {
            f.1 = (*v).to_owned();
        }
    }
    fields.iter().map(|(k, v)| format!("{k}={}", crate::display::percent_encode(v))).collect::<Vec<_>>().join("&")
}

const CONFIRM: &str = "/settings/change?setting=messages.daily&old=14&value=7";

#[tokio::test]
async fn only_a_recent_sign_in_sees_a_form_and_only_for_the_allow_list() {
    let lab = Lab::new(true);
    // The bearer header (no session): no form, a link to sign in.
    let r = lab.get("/settings?open=messages", None).await;
    assert_eq!(r.status, 200);
    assert_eq!(without_change_forms(&r.body).1, 0);
    assert!(r.body.contains("Sign in to change it here."));
    assert!(r.body.contains(crate::views::settings::HOW_CHANGED_HERE));
    let cookie = lab.sign_in().await;
    let r = lab.get("/settings?open=messages", Some(&cookie)).await;
    let (rest, forms) = without_change_forms(&r.body);
    assert_eq!(forms, 1, "the daily message's hour only, never the closing switch the reader marked");
    assert!(r.body.contains("name=\"setting\" value=\"messages.daily\""));
    assert!(!r.body.contains("name=\"setting\" value=\"closing.site_binding\""));
    assert!(r.body.contains("<option value=\"7\">07:00 UTC</option>") && r.body.contains("<option value=\"14\" selected>14:00 UTC</option>"));
    // The rest of the page keeps the page rules: only the sign-out forms post.
    assert!(!rest.contains("action=\"/settings/change\""));
    // Every other setting says how it is changed today.
    assert!(r.body.contains("How it is changed") && r.body.contains("site file, then a restart of the manager"));
    // A sign-in on the public name, for the next step.
    let ticket = crate::phone::mint_ticket(&lab.store, Arc::new(|| NOW as f64)).unwrap();
    let form = [("origin", "https://console.example.net"), ("content-type", "application/x-www-form-urlencoded")];
    let r = lab.send_to(PUBLIC, "POST", "/sign-in", &form, Some(&format!("ticket={}", ticket.as_str()))).await;
    assert_eq!(r.status, 303, "{}", r.body);
    let public = r.headers.get("set-cookie").unwrap().to_str().unwrap().split(';').next().unwrap().to_owned();
    // Past the old 12 hours, and to the last second of 14 days (owner direction, 2026-12-12): a
    // form on either route.
    for at in [NOW + 13 * 3600, NOW + 14 * 86_400 - 1] {
        lab.time.store(at, Ordering::SeqCst);
        let r = lab.get("/settings?open=messages", Some(&cookie)).await;
        assert!(r.status == 200 && without_change_forms(&r.body).1 > 0, "{at}");
        let r = lab.send_to(PUBLIC, "GET", "/settings?open=messages", &[("cookie", public.as_str())], None).await;
        assert!(r.status == 200 && without_change_forms(&r.body).1 > 0, "{at}");
    }
    // A sign-in older than 14 days, its session still living: no form.
    lab.time.store(NOW + 13 * 3600, Ordering::SeqCst);
    lab.age_sign_ins();
    let r = lab.send_to(PUBLIC, "GET", "/settings?open=messages", &[("cookie", public.as_str())], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(without_change_forms(&r.body).1, 0);
    assert!(r.body.contains("Your sign-in is more than 14 days old."));
    // At 14 days the sign-in has ended, on the loopback address as on the public name (review F2).
    lab.time.store(NOW + 14 * 86_400, Ordering::SeqCst);
    assert_eq!(lab.get("/settings?open=messages", Some(&cookie)).await.status, 303);
    assert_eq!(lab.send_to(PUBLIC, "GET", "/settings?open=messages", &[("cookie", public.as_str())], None).await.status, 303);
}

#[tokio::test]
async fn the_confirm_step_writes_nothing_and_one_post_records_one_request() {
    let lab = Lab::new(true);
    let cookie = lab.sign_in().await;
    let before = lab.snapshot();
    let confirm = lab.get(CONFIRM, Some(&cookie)).await;
    assert_eq!(confirm.status, 200, "{}", confirm.body);
    assert!(confirm.body.contains("From <strong>14:00 UTC</strong> to <strong>07:00 UTC</strong>."));
    assert!(confirm.body.contains(crate::views::settings::MANAGER_CHECKS));
    assert_eq!(lab.snapshot(), before, "the confirm step wrote something");
    let body = confirm_body(&confirm.body, &[]);
    let r = lab.post("/settings/change", &cookie, &body).await;
    assert_eq!(r.status, 303, "{}", r.body);
    assert_eq!(r.headers.get("location").unwrap(), "/settings?open=messages#setting-messages-daily");
    assert_eq!(lab.requests(), 1);
    // The same request again: the same answer, nothing written.
    let again = lab.post("/settings/change", &cookie, &body).await;
    assert_eq!((again.status, lab.requests()), (303, 1));
    // The same id with another value: refused.
    let other = lab.post("/settings/change", &cookie, &confirm_body(&confirm.body, &[("value", "8")])).await;
    assert_eq!((other.status, lab.requests()), (409, 1));
    // The page now says it waits for the manager.
    let page = lab.get("/settings?open=messages", Some(&cookie)).await;
    assert!(page.body.contains("to change it to 07:00 UTC: waiting for the manager to check it."), "{}", page.body);
}

#[tokio::test]
async fn a_value_out_of_range_a_setting_not_allowed_or_a_stale_old_value_is_refused() {
    let lab = Lab::new(true);
    let cookie = lab.sign_in().await;
    let confirm = lab.get(CONFIRM, Some(&cookie)).await;
    // The value in force changed since the page was drawn: refused, at the step and at the post.
    *lab.live.settings.lock().unwrap() = settings("15", None);
    let stale = lab.get(CONFIRM, Some(&cookie)).await;
    assert_eq!(stale.status, 409);
    assert!(stale.body.contains(crate::views::settings::SETTING_CHANGED));
    let r = lab.post("/settings/change", &cookie, &confirm_body(&confirm.body, &[])).await;
    assert_eq!(r.status, 409);
    *lab.live.settings.lock().unwrap() = settings("14", None);
    for (value, status) in [("24", 400), ("14", 400)] {
        let r = lab.get(&format!("/settings/change?setting=messages.daily&old=14&value={value}"), Some(&cookie)).await;
        assert_eq!(r.status, status, "{value}");
        let r = lab.post("/settings/change", &cookie, &confirm_body(&confirm.body, &[("value", value)])).await;
        assert_eq!(r.status, 400, "{value}");
    }
    // Not on the allow-list, even though the reader marked it: refused before anything is read.
    let r = lab.get("/settings/change?setting=closing.site_binding&old=0&value=2", Some(&cookie)).await;
    assert_eq!(r.status, 400);
    let r = lab.post("/settings/change", &cookie, &confirm_body(&confirm.body, &[("setting", "closing.site_binding"), ("old", "0"), ("value", "2")])).await;
    assert_eq!(r.status, 400);
    // A setting on the allow-list the manager does not mark changeable: nothing to change.
    let r = lab.get("/settings/change?setting=models.front.max_per_hour&old=600&value=300", Some(&cookie)).await;
    assert_eq!(r.status, 404);
    // Another session's token, or none.
    let r = lab.post("/settings/change", &cookie, &confirm_body(&confirm.body, &[("csrf", &"x".repeat(43))])).await;
    assert_eq!(r.status, 403);
    // Extra fields: not a form this console drew.
    let r = lab.post("/settings/change", &cookie, &format!("{}&note=x", confirm_body(&confirm.body, &[]))).await;
    assert_eq!(r.status, 400);
    assert_eq!(lab.requests(), 0, "nothing was recorded");
}

#[tokio::test]
async fn without_a_change_inbox_settings_are_as_before() {
    let lab = Lab::new(false);
    let cookie = lab.sign_in().await;
    let before = lab.snapshot();
    let r = lab.get("/settings?open=messages", Some(&cookie)).await;
    assert_eq!(r.status, 200);
    assert!(!r.body.contains("Change it here") && !r.body.contains("/settings/change"));
    assert!(r.body.contains(crate::views::settings::HOW_CHANGED));
    assert_eq!(lab.get(CONFIRM, Some(&cookie)).await.status, 404);
    let r = lab.post("/settings/change", &cookie, "csrf=x&request_id=y&setting=messages.daily&old=14&value=7").await;
    assert!(r.status == 403 || r.status == 404, "{}", r.status);
    assert_eq!(lab.snapshot(), before);
    assert!(!lab.changes.exists());
}

#[tokio::test]
async fn the_page_shows_what_the_manager_decided() {
    let lab = Lab::new(true);
    let cookie = lab.sign_in().await;
    for (outcome, said) in [
        ("applied", "· applied"),
        ("rolled_back:unhealthy", "· put back: the manager was not healthy after it"),
        ("refused:stale", "· refused: the value in force had changed since the page was drawn"),
        ("checking", "· being checked by the manager"),
    ] {
        let last = LastChange { seq: 1, asked_at: NOW as i64 - 200, decided_at: Some(NOW as i64 - 100), from: "14".into(), to: "7".into(), outcome: outcome.into() };
        *lab.live.settings.lock().unwrap() = settings(if outcome == "applied" { "7" } else { "14" }, Some(last));
        let r = lab.get("/settings?open=messages", Some(&cookie)).await;
        assert!(r.body.contains("Changed from the console on 2023-11-14 22:13:20 UTC, from 14:00 UTC to 07:00 UTC"), "{}", r.body);
        assert!(r.body.contains(said), "{outcome}");
    }
    // Seen by a visitor with the bearer header too (no form).
    let r = lab.get("/settings?open=messages", None).await;
    assert!(r.body.contains("Changed from the console on"));
}

/// [`settings`] with the three model lines' calls an hour changeable as the manager says them
/// since Wave 34B: the site file's number where each starts (20, 600, 20), up to 3,600.
fn with_limits(mut all: Settings) -> Settings {
    use crate::changes::{BIG_PER_HOUR, FRONT_PER_HOUR, SECOND_PER_HOUR};
    let base = all.groups.iter().flat_map(|g| &g.settings).find(|s| s.id == "review.max_per_hour").unwrap().clone();
    let models = all.groups.iter_mut().find(|g| g.group == crate::settings::Group::Models).unwrap();
    for (id, current, min) in [(SECOND_PER_HOUR, "20", 1), (FRONT_PER_HOUR, "600", 1), (BIG_PER_HOUR, "20", 0)] {
        let mut s = base.clone();
        s.id = id.into();
        s.change = Some(Changeable { current: current.into(), min, max: 3_600 });
        models.settings.push(s);
    }
    all
}

/// The "Calls an hour" forms of `/models`, each as its own markup.
fn hour_limit_forms(html: &str) -> Vec<String> {
    html.match_indices("<form class=\"hour-limit\"").map(|(at, _)| html[at..at + html[at..].find("</form>").unwrap() + 7].to_owned()).collect()
}

fn limit_body(form: &str, value: &str, next: &str) -> String {
    let mut fields: Vec<(&str, String)> = ["csrf", "request_id", "setting", "old"].iter().map(|k| (*k, hidden(form, k))).collect();
    fields.push(("value", value.to_owned()));
    fields.push(("next", next.to_owned()));
    fields.iter().map(|(k, v)| format!("{k}={}", crate::display::percent_encode(v))).collect::<Vec<_>>().join("&")
}

/// The owner (Wave 34B): "allow users to change calls an hour to model". Each line's card on
/// `/models` has its own "Calls an hour" form for a fresh sign-in, up to 3,600 (0 for the big
/// model), which records the same request as Settings and comes back to that line; `next` is
/// `/models` or `/settings` and nothing else.
#[tokio::test]
async fn calls_an_hour_is_saved_from_each_line_on_models_and_comes_back_there() {
    use crate::changes::{BIG_PER_HOUR, FRONT_PER_HOUR, SECOND_PER_HOUR};
    let lab = Lab::new(true);
    lab.live.control.store(1, Ordering::SeqCst);
    *lab.live.settings.lock().unwrap() = with_limits(settings("14", None));
    // Without a session: the lines, and no form.
    let r = lab.get("/models", None).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("id=\"model-slot-second\"") && hour_limit_forms(&r.body).is_empty(), "{}", r.body);
    let cookie = lab.sign_in().await;
    // A line the site does not set up has no form, whatever the settings say.
    let page = lab.get("/models", Some(&cookie)).await.body;
    assert_eq!(hour_limit_forms(&page).len(), 2, "{page}");
    assert!(!page.contains("name=\"setting\" value=\"models.big.max_per_hour\""), "{page}");
    lab.live.control.store(2, Ordering::SeqCst);
    let page = lab.get("/models", Some(&cookie)).await.body;
    let forms = hour_limit_forms(&page);
    assert_eq!(forms.len(), 3, "{page}");
    for (form, setting, min, now, line, slot) in [(&forms[0], FRONT_PER_HOUR, 1, "600", 1, "front"), (&forms[1], SECOND_PER_HOUR, 1, "20", 2, "second"), (&forms[2], BIG_PER_HOUR, 0, "20", 3, "big")] {
        assert!(form.starts_with("<form class=\"hour-limit\" method=\"post\" action=\"/settings/change\""), "{form}");
        assert_eq!((hidden(form, "setting"), hidden(form, "old"), hidden(form, "next")), (setting.to_owned(), now.to_owned(), "/models".to_owned()));
        assert!(form.contains(&format!("type=\"number\" name=\"value\" inputmode=\"numeric\" min=\"{min}\" max=\"3600\"")), "{form}");
        // Wave 36A: one label for the unit everywhere, and a button that names its line.
        assert!(form.contains("<label for=") && form.contains(">Calls per hour</label>") && form.contains(&format!(">Save Line {line} limit</button>")), "{form}");
        assert!(form.contains(&format!("aria-describedby=\"{slot}-per-hour-help\"")) && form.contains(&format!("id=\"{slot}-per-hour-help\"")), "{form}");
        assert!(form.contains(crate::views::admin::LIMIT_HELP), "{form}");
        for forbidden in ["style=", "<script", "onclick", "http://"] {
            assert!(!form.contains(forbidden), "{forbidden} in {form}");
        }
    }
    // Line 2 raised far above the site file's 20: recorded, and back to its row.
    let r = lab.post("/settings/change", &cookie, &limit_body(&forms[1], "3600", "/models")).await;
    assert_eq!((r.status, r.headers.get("location").unwrap().to_str().unwrap()), (303, "/models#model-slot-second"), "{}", r.body);
    assert_eq!(lab.requests(), 1);
    let page = lab.get("/models", Some(&cookie)).await.body;
    assert!(page.contains("3600 calls an hour, waiting for the manager to check it."), "{page}");
    // Saved as it was: nothing asked, back to the row.
    let r = lab.post("/settings/change", &cookie, &limit_body(&forms[0], "600", "/models")).await;
    assert_eq!((r.status, r.headers.get("location").unwrap().to_str().unwrap(), lab.requests()), (303, "/models#model-slot-front", 1));
    // Above 3,600, or anywhere else to go back to: refused, nothing asked.
    let r = lab.post("/settings/change", &cookie, &limit_body(&forms[0], "3601", "/models")).await;
    assert_eq!((r.status, lab.requests()), (400, 1), "{}", r.body);
    for next in ["https://elsewhere.example.test/", "//elsewhere.example.test", "/models#x", "/case-list", ""] {
        let r = lab.post("/settings/change", &cookie, &limit_body(&forms[0], "300", next)).await;
        assert_eq!((r.status, lab.requests()), (400, 1), "{next}: {}", r.body);
        assert!(r.headers.get("location").is_none(), "{next}");
    }
    let twice = format!("{}&next=%2Fsettings", limit_body(&forms[0], "300", "/models"));
    assert_eq!(lab.post("/settings/change", &cookie, &twice).await.status, 400);
    // The big model to 0, back to Settings when that is asked for.
    let r = lab.post("/settings/change", &cookie, &limit_body(&forms[2], "0", "/settings")).await;
    assert_eq!((r.status, r.headers.get("location").unwrap().to_str().unwrap()), (303, "/settings?open=models#setting-models-big-max-per-hour"), "{}", r.body);
    assert_eq!(lab.requests(), 2);
    // A sign-in older than 14 days: no form.
    lab.age_sign_ins();
    assert!(hour_limit_forms(&lab.get("/models", Some(&cookie)).await.body).is_empty());
}

/// Settings says what the number is for, not that the site file caps it (Wave 34B).
#[tokio::test]
async fn settings_says_calls_an_hour_is_a_guardrail_up_to_3600() {
    let lab = Lab::new(true);
    *lab.live.settings.lock().unwrap() = with_limits(settings("14", None));
    let cookie = lab.sign_in().await;
    let page = lab.get("/settings?open=models", Some(&cookie)).await.body;
    assert!(page.contains(crate::views::settings::LIMIT_SETTINGS_HELP), "{page}");
    assert!(page.contains("max=\"3600\"") && !page.contains("It cannot go above what the site file sets."), "{page}");
}
