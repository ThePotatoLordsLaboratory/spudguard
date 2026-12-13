//! HTTP-level tests of phone sign-in and the owner's answers: the real router, in-memory
//! requests, made-up cases, an operator store and an answer inbox in a private temporary folder.
use super::*;
use crate::answers::verify_conn;
use crate::case_fixtures::DemoCase;
use crate::fixtures::{DemoLive, DemoState};
use crate::views::phone::{CASE_CHANGED, NOTE_CAPTION, NOT_COUNTED, SIGN_IN_AGAIN};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use tower::ServiceExt;

const HOST: &str = "127.0.0.1:8080";
const ORIGIN: &str = "http://127.0.0.1:8080";
const PUBLIC: &str = "console.example.net";
const NOW: u64 = 1_700_000_200;

fn token() -> String {
    "t".repeat(43)
}

struct Lab {
    dir: tempfile::TempDir,
    app: Router,
    time: Arc<AtomicU64>,
    store: PathBuf,
    inbox: PathBuf,
    /// The route `get`, `get_bearer` and `post` take: its `Host` and `Origin`.
    host: &'static str,
    origin: &'static str,
}

struct Reply {
    status: u16,
    headers: axum::http::HeaderMap,
    body: String,
}

impl Reply {
    fn location(&self) -> &str {
        self.headers.get("location").and_then(|v| v.to_str().ok()).unwrap_or("")
    }
}

impl Lab {
    fn new(inbox: bool) -> Self {
        Self::with(inbox, None)
    }

    fn with(inbox: bool, public: Option<&str>) -> Self {
        Self::with_bridges(inbox, public, crate::bridges::UiBridges::default())
    }

    fn with_bridges(inbox: bool, public: Option<&str>, bridges: crate::bridges::UiBridges) -> Self {
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let time = Arc::new(AtomicU64::new(NOW));
        let t = time.clone();
        let api = Api {
            config: Arc::new(Default::default()),
            cases: Arc::new(crate::cases::Unconfigured),
            telemetry: Arc::new(crate::telemetry::NoFeeds),
            clock: Arc::new(move || t.load(Ordering::SeqCst) as f64),
        };
        let views = Views { live: Some(Arc::new(DemoLive::new(NOW as f64, DemoState::Waiting))), bridges, ..Views::unwired() };
        let store = dir.path().join("operator.sqlite");
        let inbox_path = dir.path().join("owner-answers.sqlite");
        let settings = crate::phone::SignInSettings {
            operator_store: store.clone(),
            answer_inbox: inbox.then(|| inbox_path.clone()),
            public_host: public.map(str::to_owned),
            change_inbox: None,
        };
        let app = router_with_sign_in(api, token(), HOST.parse().unwrap(), CasePageMode::LiveShadow, views, Some(settings)).unwrap();
        Lab { dir, app, time, store, inbox: inbox_path, host: HOST, origin: ORIGIN }
    }

    /// A console with a public host name, used through it (HTTPS, the `__Host-` cookie).
    fn on_public(inbox: bool) -> Self {
        Lab { host: PUBLIC, origin: "https://console.example.net", ..Self::with(inbox, Some(PUBLIC)) }
    }

    fn clock(&self) -> crate::api::Clock {
        let t = self.time.clone();
        Arc::new(move || t.load(Ordering::SeqCst) as f64)
    }

    fn at(&self, seconds: u64) {
        self.time.store(seconds, Ordering::SeqCst);
    }

    fn mint(&self) -> String {
        crate::phone::mint_ticket(&self.store, self.clock()).unwrap().to_string()
    }

    async fn send(&self, method: &str, uri: &str, host: &str, headers: &[(&str, &str)], body: Option<&str>) -> Reply {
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
        let mut h = Vec::new();
        if let Some(c) = cookie {
            h.push(("cookie", c));
        }
        self.send("GET", uri, self.host, &h, None).await
    }

    async fn get_bearer(&self, uri: &str) -> Reply {
        let auth = format!("Bearer {}", token());
        self.send("GET", uri, self.host, &[("authorization", &auth)], None).await
    }

    async fn post(&self, uri: &str, cookie: Option<&str>, body: &str) -> Reply {
        let mut h = vec![("origin", self.origin), ("content-type", "application/x-www-form-urlencoded")];
        if let Some(c) = cookie {
            h.push(("cookie", c));
        }
        self.send("POST", uri, self.host, &h, Some(body)).await
    }

    /// Sign in with a fresh ticket; the cookie to send back.
    async fn sign_in(&self) -> String {
        let r = self.post("/sign-in", None, &format!("ticket={}&back=%2F", self.mint())).await;
        assert_eq!(r.status, 303, "{}", r.body);
        cookie_of(&r)
    }

    /// Answers in the inbox, read without writing; the chain must verify.
    fn answers(&self) -> u64 {
        if !self.inbox.exists() {
            return 0;
        }
        let db = spud_store::open_ro(&spud_store::DbPath::new(&self.inbox).unwrap(), &spud_store::OpenOptions::read_only()).unwrap();
        verify_conn(&db).unwrap().0
    }

    /// Every file in the folder, with its bytes and change time.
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

fn cookie_of(r: &Reply) -> String {
    let set = r.headers.get("set-cookie").unwrap().to_str().unwrap();
    set.split(';').next().unwrap().to_owned()
}

fn case_path(case: DemoCase) -> String {
    format!("/cases/{}", case.id())
}

/// The answer form of a case page, whole.
fn answer_form(html: &str) -> &str {
    let at = html.find("<form class=\"answer-form\" method=\"post\" action=\"/answers\">").expect("an answer form");
    &html[at..at + html[at..].find("</form>").unwrap() + 7]
}

fn hidden(form: &str, name: &str) -> String {
    let key = format!("name=\"{name}\" value=\"");
    let at = form.find(&key).unwrap_or_else(|| panic!("no {name}")) + key.len();
    form[at..at + form[at..].find('"').unwrap()].to_owned()
}

/// The form's fields as a body, with `extra` added or put in place.
fn body_of(form: &str, extra: &[(&str, &str)]) -> String {
    let mut fields: Vec<(String, String)> = ["csrf", "request_id", "case", "shown", "rules", "front", "second", "answer"]
        .iter()
        .map(|k| ((*k).to_owned(), hidden(form, k)))
        .collect();
    for (k, v) in extra {
        match fields.iter_mut().find(|(have, _)| have == k) {
            Some(f) => f.1 = (*v).to_owned(),
            None => fields.push(((*k).to_owned(), (*v).to_owned())),
        }
    }
    fields.retain(|(_, v)| !v.is_empty());
    fields.iter().map(|(k, v)| format!("{k}={}", crate::display::percent_encode(v))).collect::<Vec<_>>().join("&")
}

/// The page with its allowed POST forms taken out, after checking each: to one of `actions`,
/// with the session's CSRF token (but sign-in), and a fresh request id on an answer form. The
/// rest of the page then keeps every rule of the read-only pages.
fn assert_inert_but_forms(html: &str, actions: &[&str]) {
    let mut rest = html.to_owned();
    let mut from = 0;
    while let Some(found) = rest[from..].find("<form") {
        let at = from + found;
        let end = at + rest[at..].find("</form>").unwrap() + 7;
        let form = rest[at..end].to_owned();
        if form.contains("method=\"get\"") {
            // A list's or Settings' search: `assert_inert` checks it.
            from = end;
            continue;
        }
        let action = actions.iter().find(|a| form.contains(&format!("method=\"post\" action=\"{a}\""))).unwrap_or_else(|| panic!("a POST form not allowed here: {form}"));
        assert!(*action == "/sign-in" || form.contains("name=\"csrf\""), "{action}: no CSRF token");
        if *action == "/answers" {
            assert!(crate::validate::is_request_id(&hidden(&form, "request_id")), "no fresh request id");
            assert!(form.contains("<p class=\"answer-records\">Records that "), "the form does not say what it records");
        }
        for forbidden in ["formaction", "formmethod", "<script", " onclick=", " onsubmit=", " onchange=", " oninput=", " onload="] {
            assert!(!form.contains(forbidden), "{action}: {forbidden}");
        }
        rest.replace_range(at..end, "");
        from = at;
    }
    super::server_page_tests::assert_inert(&rest);
}

#[tokio::test]
async fn a_right_answer_is_recorded_once_and_a_replay_writes_nothing() {
    let lab = Lab::new(true);
    let cookie = lab.sign_in().await;
    let page = lab.get(&case_path(DemoCase::RoutineSudo), Some(&cookie)).await;
    assert_eq!(page.status, 200);
    assert_inert_but_forms(&page.body, &["/answers"]);
    let form = answer_form(&page.body);
    assert!(page.body.contains("<h2 id=\"case-answer-h\">Closing this without you: right?</h2>"));
    assert!(form.contains("Records that the rules&#39; closing of this case") || form.contains("Records that the rules' closing of this case"), "{form}");
    // The made-up manager says the owner's answers are not counted (`owner_checks.counted`), so
    // the page says what an answer does under that; a manager that does not say keeps NOT_COUNTED.
    assert!(page.body.contains(&maud::html! { (crate::views::phone::counting_words(crate::checks_reading::Counting::NotCounted)) }.into_string()));
    assert!(!page.body.contains(NOT_COUNTED));
    let body = body_of(form, &[]);
    let first = lab.post("/answers", Some(&cookie), &body).await;
    assert_eq!(first.status, 303, "{}", first.body);
    assert!(first.location().starts_with('/') && first.location() != case_path(DemoCase::RoutineSudo), "{}", first.location());
    assert_eq!(lab.answers(), 1);
    let bytes = std::fs::read(&lab.inbox).unwrap();
    // The same form again: the first result, nothing new written.
    let again = lab.post("/answers", Some(&cookie), &body).await;
    assert_eq!((again.status, again.location()), (303, first.location()));
    assert_eq!(lab.answers(), 1);
    assert_eq!(std::fs::read(&lab.inbox).unwrap(), bytes);
    // The same request id with another answer is refused.
    let other = lab.post("/answers", Some(&cookie), &body_of(form, &[("answer", "wrong"), ("wrong", "needed_me")])).await;
    assert_eq!(other.status, 409);
    assert_eq!(lab.answers(), 1);
    // The row says what it was about, the answer, and that it is not counted.
    let db = spud_store::open_ro(&spud_store::DbPath::new(&lab.inbox).unwrap(), &spud_store::OpenOptions::read_only()).unwrap();
    let row: (String, String, String, String, String, i64, String) = db
        .query_row("SELECT case_id,about_rules,about_second,answer,actor,counted,shown_sha256 FROM answers", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))
        })
        .unwrap();
    assert_eq!(row.0, DemoCase::RoutineSudo.id());
    assert!(row.1.starts_with("would_close:") && row.2.starts_with("answered:"), "{row:?}");
    assert_eq!((row.3.as_str(), row.4.as_str(), row.5), ("right", "operator", 0));
    assert_eq!(row.6, hidden(form, "shown"));
    // The case page now lists it, recorded; the made-up manager says answers are not counted
    // (`owner_checks.counted` false), so it says "Recorded." and the case page's counting words.
    let after = lab.get(&case_path(DemoCase::RoutineSudo), Some(&cookie)).await.body;
    assert!(after.contains("Your answers on this case") && after.contains(" UTC. Recorded.</span>"), "{after}");
    assert!(!after.contains("Recorded, not counted."));
}

#[tokio::test]
async fn an_answer_about_a_case_that_changed_is_refused() {
    let lab = Lab::new(true);
    let cookie = lab.sign_in().await;
    let page = lab.get(&case_path(DemoCase::RoutineSudo), Some(&cookie)).await.body;
    let form = answer_form(&page);
    for change in [("shown", "0".repeat(64)), ("rules", "stays_open".to_owned()), ("second", "answered:suspicious".to_owned())] {
        let r = lab.post("/answers", Some(&cookie), &body_of(form, &[(change.0, &change.1)])).await;
        assert_eq!(r.status, 409, "{}", change.0);
        assert!(r.body.contains(CASE_CHANGED), "{}", change.0);
        assert!(r.body.contains(&format!("href=\"{}\"", case_path(DemoCase::RoutineSudo))), "a way back to the case");
    }
    // The wrong step with a digest that is not the page's says the same, and writes nothing.
    let wrong = lab.get(&format!("{}/wrong?shown={}", case_path(DemoCase::RoutineSudo), "0".repeat(64)), Some(&cookie)).await;
    assert_eq!(wrong.status, 409);
    assert!(wrong.body.contains(CASE_CHANGED));
    assert_eq!(lab.answers(), 0);
}

#[tokio::test]
async fn a_missing_or_wrong_csrf_token_or_a_bad_form_is_refused() {
    let lab = Lab::new(true);
    let cookie = lab.sign_in().await;
    let page = lab.get(&case_path(DemoCase::RoutineSudo), Some(&cookie)).await.body;
    let form = answer_form(&page);
    for csrf in ["", "x", &"A".repeat(43)] {
        let r = lab.post("/answers", Some(&cookie), &body_of(form, &[("csrf", csrf)])).await;
        assert_eq!(r.status, 403, "csrf {csrf:?}");
        assert!(r.body.contains("This form was not accepted."));
    }
    // A field it did not draw, a note on a right answer, a choice it does not offer, a long note.
    for extra in [vec![("surprise", "1")], vec![("note", "hi")], vec![("answer", "maybe")], vec![("answer", "wrong"), ("wrong", "nonsense")]] {
        let r = lab.post("/answers", Some(&cookie), &body_of(form, &extra)).await;
        assert_eq!(r.status, 400, "{extra:?}");
    }
    let long = "x".repeat(201);
    let r = lab.post("/answers", Some(&cookie), &body_of(form, &[("answer", "wrong"), ("wrong", "needed_me"), ("note", &long)])).await;
    assert_eq!(r.status, 400);
    // A form body that is not a form.
    let r = lab.send("POST", "/answers", HOST, &[("origin", ORIGIN), ("cookie", cookie.as_str()), ("content-type", "application/json")], Some("{}")).await;
    assert_eq!(r.status, 400);
    // The session's sign-out needs its token too.
    assert_eq!(lab.post("/sign-out", Some(&cookie), "csrf=nope").await.status, 403);
    assert_eq!(lab.answers(), 0);
    assert_eq!(lab.get("/", Some(&cookie)).await.status, 200, "still signed in");
}

#[tokio::test]
async fn a_post_from_another_origin_is_refused() {
    let lab = Lab::with(true, Some(PUBLIC));
    let cookie = lab.sign_in().await;
    let page = lab.get(&case_path(DemoCase::RoutineSudo), Some(&cookie)).await.body;
    let body = body_of(answer_form(&page), &[]);
    let form = ("content-type", "application/x-www-form-urlencoded");
    let c = cookie.as_str();
    for headers in [
        vec![("cookie", c), form],
        vec![("origin", "http://evil.example"), ("cookie", c), form],
        vec![("origin", "null"), ("cookie", c), form],
        vec![("origin", "https://127.0.0.1:8080"), ("cookie", c), form],
        vec![("origin", "https://console.example.net"), ("cookie", c), form],
        vec![("origin", ORIGIN), ("sec-fetch-site", "cross-site"), ("cookie", c), form],
    ] {
        let r = lab.send("POST", "/answers", HOST, &headers, Some(&body)).await;
        assert_eq!((r.status, r.body.as_str()), (403, "origin_refused"), "{headers:?}");
    }
    for path in crate::phone::POST_PATHS {
        let r = lab.send("POST", path, HOST, &[("origin", "http://evil.example"), form], Some("ticket=x")).await;
        assert_eq!(r.status, 403, "{path}");
    }
    // Any other method or path is refused as before.
    for (method, path) in [("PUT", "/answers"), ("POST", "/"), ("POST", "/cases/x"), ("DELETE", "/sign-in")] {
        let r = lab.send(method, path, HOST, &[("origin", ORIGIN), ("cookie", c)], Some("")).await;
        assert_eq!((r.status, r.body.as_str()), (403, "csrf_required"), "{method} {path}");
    }
    assert_eq!(lab.answers(), 0);
    // The public host name: HTTPS origin only, a __Host- cookie marked Secure.
    let ticket = lab.mint();
    let r = lab.send("POST", "/sign-in", PUBLIC, &[("origin", "http://console.example.net"), form], Some(&format!("ticket={ticket}"))).await;
    assert_eq!(r.status, 403);
    let r = lab.send("POST", "/sign-in", PUBLIC, &[("origin", "https://console.example.net"), form], Some(&format!("ticket={ticket}"))).await;
    assert_eq!(r.status, 303, "{}", r.body);
    let set = r.headers.get("set-cookie").unwrap().to_str().unwrap();
    assert!(set.starts_with("__Host-sg_session=") && set.contains("; Path=/;") && set.contains("HttpOnly") && set.contains("SameSite=Strict") && set.ends_with("; Secure"), "{set}");
    let public_cookie = cookie_of(&r);
    assert_eq!(lab.send("GET", "/", PUBLIC, &[("cookie", public_cookie.as_str())], None).await.status, 200);
    // The loopback cookie is not taken on the public name, nor the other way round.
    assert_eq!(lab.send("GET", "/", PUBLIC, &[("cookie", c)], None).await.status, 303);
    assert_eq!(lab.get("/", Some(&public_cookie)).await.status, 303);
    // Another host is refused as before.
    assert_eq!(lab.send("GET", "/", "evil.example", &[("cookie", public_cookie.as_str())], None).await.status, 400);
}

/// The windows, to the second (owner direction, 2026-12-12): a sign-in lasts 14 days on either
/// route, and for all of it may answer, change settings and use Admin Mode; never before it began.
#[test]
fn a_sign_in_may_act_for_its_whole_fourteen_days_and_not_before_it_began() {
    use crate::phone::{ANSWER_SECONDS, LOCAL_VIEW_SECONDS, VIEW_SECONDS, Via, recent};
    assert_eq!((VIEW_SECONDS, LOCAL_VIEW_SECONDS, ANSWER_SECONDS), (1_209_600.0, 1_209_600.0, 1_209_600.0));
    assert_eq!((Via::Loopback.view_seconds(), Via::Public.view_seconds()), (1_209_600.0, 1_209_600.0));
    let token = "t".repeat(43);
    let local = Via::Loopback.set_cookie(&token);
    assert!(local.starts_with("sg_session=") && local.contains("Max-Age=1209600") && local.contains("HttpOnly; SameSite=Strict") && !local.contains("Secure"));
    let public = Via::Public.set_cookie(&token);
    assert!(public.starts_with("__Host-sg_session=") && public.contains("Max-Age=1209600") && public.ends_with("; Secure"));
    let s = NOW as f64;
    assert!(recent(s, s) && recent(s, s + 12.0 * 3600.0 + 1.0) && recent(s, s + 14.0 * 86_400.0 - 1.0));
    // At 14 days the session itself has ended (`expires > now`); a start after now is none.
    assert!(!recent(s, s + 14.0 * 86_400.0) && !recent(s, s + 14.0 * 86_400.0 + 1.0) && !recent(s, s - 1.0));
    let signed = crate::phone::SignedIn {
        actor: "operator".into(),
        csrf: zeroize::Zeroizing::new("c".repeat(43)),
        started: Some(s),
        expires: s + Via::Loopback.view_seconds(),
        token: zeroize::Zeroizing::new(token),
    };
    assert_eq!(signed.answer_until(), Some(signed.expires));
    assert!(signed.may_answer(s + 14.0 * 86_400.0 - 1.0) && !signed.may_answer(s + 14.0 * 86_400.0) && !signed.may_answer(s - 1.0));
    assert!(!crate::phone::SignedIn { started: None, ..signed }.may_answer(s));
}

/// Owner direction, 2026-12-12: once signed in, a device may answer for as long as it is signed
/// in, 14 days on either route, until it signs out; not only for the first 12 hours.
#[tokio::test]
async fn an_answer_needs_a_sign_in_less_than_fourteen_days_old_and_looking_lasts_fourteen_days() {
    for lab in [Lab::new(true), Lab::on_public(true)] {
        let cookie = lab.sign_in().await;
        // Past the old 12 hours, and to the last second of the 14 days: the answer form is there.
        for at in [NOW + 12 * 3600 + 1, NOW + 14 * 86_400 - 1] {
            lab.at(at);
            let page = lab.get(&case_path(DemoCase::RoutineSudo), Some(&cookie)).await;
            assert_eq!(page.status, 200, "{at}");
            assert!(page.body.contains("action=\"/answers\"") && !page.body.contains(SIGN_IN_AGAIN), "{at}");
        }
        // And the answer is taken at the last second.
        let page = lab.get(&case_path(DemoCase::RoutineSudo), Some(&cookie)).await.body;
        assert_eq!(lab.post("/answers", Some(&cookie), &body_of(answer_form(&page), &[])).await.status, 303);
        assert_eq!(lab.answers(), 1);
        // At 14 days the sign-in has ended, on either route.
        lab.at(NOW + 14 * 86_400);
        let r = lab.get("/", Some(&cookie)).await;
        assert_eq!((r.status, r.location()), (303, "/sign-in?back=%2F"));
    }
    // A sign-in older than that, its session still living (one the clock or an older console left):
    // it may look, never answer.
    let lab = Lab::on_public(true);
    let cookie = lab.sign_in().await;
    let page = lab.get(&case_path(DemoCase::RoutineSudo), Some(&cookie)).await.body;
    let body = body_of(answer_form(&page), &[]);
    let wrong_link = format!("{}/wrong?shown={}", case_path(DemoCase::RoutineSudo), hidden(answer_form(&page), "shown"));
    lab.at(NOW + 12 * 3600 + 1);
    lab.age_sign_ins();
    let r = lab.post("/answers", Some(&cookie), &body).await;
    assert_eq!(r.status, 403);
    assert!(r.body.contains(SIGN_IN_AGAIN) && r.body.contains("href=\"/sign-in?back=%2Fcases%2Fevt-"), "{}", r.body);
    assert_eq!(lab.answers(), 0);
    // Still signed in to look: the case page says to sign in again, with no answer form.
    let old = lab.get(&case_path(DemoCase::RoutineSudo), Some(&cookie)).await;
    assert_eq!(old.status, 200);
    assert!(old.body.contains(SIGN_IN_AGAIN) && !old.body.contains("action=\"/answers\""));
    assert_inert_but_forms(&old.body, &[]);
    let w = lab.get(&wrong_link, Some(&cookie)).await;
    assert!(w.status == 403 && w.body.contains(SIGN_IN_AGAIN) && !w.body.contains("action=\"/answers\""));
    // Signing in again on this device ends the old sign-in and answers again.
    let signin = lab.get("/sign-in", Some(&cookie)).await.body;
    let csrf = hidden(&signin[signin.find("<form").unwrap()..], "csrf");
    let r = lab.post("/sign-in", Some(&cookie), &format!("ticket={}&back=%2F&csrf={csrf}", lab.mint())).await;
    assert_eq!(r.status, 303);
    let fresh = cookie_of(&r);
    assert_eq!(lab.get("/", Some(&cookie)).await.status, 303, "the old sign-in ended");
    let page = lab.get(&case_path(DemoCase::RoutineSudo), Some(&fresh)).await.body;
    assert_eq!(lab.post("/answers", Some(&fresh), &body_of(answer_form(&page), &[])).await.status, 303);
    assert_eq!(lab.answers(), 1);
    // It answers to the last second of its fourteen days; after them the device is signed out.
    lab.at(NOW + 12 * 3600 + 14 * 86_400);
    let page = lab.get(&case_path(DemoCase::RoutineSudo), Some(&fresh)).await;
    assert!(page.status == 200 && !page.body.contains(SIGN_IN_AGAIN), "{}", page.status);
    lab.at(NOW + 12 * 3600 + 1 + 14 * 86_400);
    let r = lab.get("/", Some(&fresh)).await;
    assert_eq!((r.status, r.location()), (303, "/sign-in?back=%2F"));
    assert!(r.headers.get("set-cookie").unwrap().to_str().unwrap().contains("Max-Age=0"));
}

#[tokio::test]
async fn a_used_or_expired_or_mistyped_ticket_is_refused() {
    let lab = Lab::new(true);
    let ticket = lab.mint();
    assert_eq!(lab.post("/sign-in", None, &format!("ticket={ticket}")).await.status, 303);
    let again = lab.post("/sign-in", None, &format!("ticket={ticket}")).await;
    assert_eq!(again.status, 401);
    assert!(again.body.contains("That ticket was not accepted.") && again.headers.get("set-cookie").is_none());
    let late = lab.mint();
    lab.at(NOW + 181);
    assert_eq!(lab.post("/sign-in", None, &format!("ticket={late}")).await.status, 401);
    for typed in ["", "short", &"A".repeat(43), &"A".repeat(44)] {
        assert_eq!(lab.post("/sign-in", None, &format!("ticket={typed}")).await.status, 401, "{typed:?}");
    }
    // After signing in, back to where the person came from, if that is a page of this console.
    lab.at(NOW + 200);
    let r = lab.post("/sign-in", None, &format!("ticket={}&back=%2Fcase-list%3Fsort%3Dsevere", lab.mint())).await;
    assert_eq!(r.location(), "/case-list?sort=severe");
    let r = lab.post("/sign-in", None, &format!("ticket={}&back=https%3A%2F%2Fevil.example", lab.mint())).await;
    assert_eq!(r.location(), "/");
}

#[tokio::test]
async fn a_ticket_minted_to_last_longer_works_until_it_ends_and_only_within_its_bounds() {
    let lab = Lab::new(true);
    let mint = |seconds: f64| crate::phone::mint_ticket_lasting(&lab.store, lab.clock(), seconds);
    let ten = mint(600.0).unwrap().to_string();
    let other = mint(600.0).unwrap().to_string();
    lab.at(NOW + 599);
    assert_eq!(lab.post("/sign-in", None, &format!("ticket={ten}")).await.status, 303, "nine minutes and more on: still good");
    lab.at(NOW + 600);
    assert_eq!(lab.post("/sign-in", None, &format!("ticket={other}")).await.status, 401, "ten minutes on: ended");
    for seconds in [59.0, crate::operator::MAX_TICKET_SECONDS + 1.0, f64::NAN] {
        assert_eq!(mint(seconds).unwrap_err().code(), "invalid_ticket_length", "{seconds}");
    }
    // The three-minute ticket of `--mint-ticket` is unchanged.
    let short = lab.mint();
    lab.at(NOW + 600 + 181);
    assert_eq!(lab.post("/sign-in", None, &format!("ticket={short}")).await.status, 401);
}

#[tokio::test]
async fn loading_any_page_writes_nothing() {
    // Nothing exists yet: no page creates the operator store or the inbox.
    let lab = Lab::new(true);
    let pages: Vec<String> = ["/", "/needs-you", "/case-list", "/notifications", "/source", "/model", "/settings", "/sign-in", "/sign-in?back=%2Fsettings"]
        .into_iter()
        .map(str::to_owned)
        .chain(DemoCase::ALL.iter().take(6).map(|c| case_path(*c)))
        .collect();
    for path in &pages {
        lab.get_bearer(path).await;
        lab.get(path, None).await;
        lab.get(path, Some(&format!("sg_session={}", "A".repeat(43)))).await;
    }
    assert!(lab.snapshot().is_empty(), "a page wrote {:?}", lab.snapshot().iter().map(|f| f.0.clone()).collect::<Vec<_>>());
    // With a session and an answer in the inbox: loading every page changes no byte.
    let cookie = lab.sign_in().await;
    let page = lab.get(&case_path(DemoCase::RoutineSudo), Some(&cookie)).await.body;
    let shown = hidden(answer_form(&page), "shown");
    lab.post("/answers", Some(&cookie), &body_of(answer_form(&page), &[])).await;
    let before = lab.snapshot();
    assert_eq!(before.iter().map(|f| f.0.as_str()).collect::<Vec<_>>(), ["operator.sqlite", "owner-answers.sqlite"]);
    let wrong = format!("{}/wrong?shown={shown}", case_path(DemoCase::RoutineSudo));
    for path in pages.iter().chain([&wrong]) {
        for r in [lab.get(path, Some(&cookie)).await, lab.get_bearer(path).await, lab.get(path, None).await] {
            // 403: the wrong step for a visitor who is not signed in.
            assert!(matches!(r.status, 200 | 303 | 403), "{path}: {}", r.status);
        }
        assert_eq!(lab.send("HEAD", path, HOST, &[("cookie", cookie.as_str())], None).await.status, 200, "HEAD {path}");
    }
    assert_eq!(lab.snapshot(), before);
}

#[tokio::test]
async fn a_signed_out_visitor_sees_no_post_form_anywhere() {
    let lab = Lab::new(true);
    let mut paths: Vec<String> = ["/", "/needs-you", "/case-list", "/notifications", "/source", "/model", "/settings"].map(str::to_owned).to_vec();
    paths.extend(DemoCase::ALL.iter().take(6).map(|c| case_path(*c)));
    for path in &paths {
        // Through the tunnel with the bearer header, but not signed in: every page, no POST form.
        let r = lab.get_bearer(path).await;
        assert_eq!(r.status, 200, "{path}");
        assert!(!r.body.contains("method=\"post\""), "{path}");
        assert!(r.body.contains("to answer about cases."), "{path}: the footer offers sign-in");
        assert_inert_but_forms(&r.body, &[]);
        // With nothing: to the sign-in page, then back here.
        let r = lab.get(path, None).await;
        assert_eq!(r.status, 303, "{path}");
        assert_eq!(r.location(), format!("/sign-in?back={}", crate::display::percent_encode(path)));
    }
    // A case page says how to answer instead.
    let case = lab.get_bearer(&case_path(DemoCase::RoutineSudo)).await.body;
    assert!(case.contains("Sign in to answer"));
    // The sign-in page itself: one POST form, to /sign-in, and nothing about the manager.
    let r = lab.get("/sign-in", None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body.matches("method=\"post\"").count(), 1);
    assert_inert_but_forms(&r.body, &["/sign-in"]);
    assert!(!r.body.contains("class=\"mode-marker\"") && !r.body.contains("Needs you, "), "no manager state for a visitor");
    assert!(r.body.contains("cannot be marked Secure or carry the __Host- name"), "it says what plain HTTP cannot do");
    // No other page is open to a visitor.
    for path in ["/answers", "/sign-out", &format!("{}/wrong?shown={}", case_path(DemoCase::RoutineSudo), "0".repeat(64))] {
        assert_eq!(lab.get(path, None).await.status, 303, "{path}");
    }
}

#[tokio::test]
async fn the_wrong_step_records_a_choice_and_shows_the_note_fenced_as_untrusted_text() {
    let lab = Lab::new(true);
    let cookie = lab.sign_in().await;
    let page = lab.get(&case_path(DemoCase::OutsideLogin), Some(&cookie)).await.body;
    assert!(page.contains("<h2 id=\"case-answer-h\">Keeping this open for you: needed?</h2>"), "{page}");
    let link = format!("{}/wrong?shown={}", case_path(DemoCase::OutsideLogin), hidden(answer_form(&page), "shown"));
    assert!(page.contains(&format!("href=\"{}\"", link.replace('&', "&amp;"))));
    let step = lab.get(&link, Some(&cookie)).await;
    assert_eq!(step.status, 200);
    assert_inert_but_forms(&step.body, &["/answers"]);
    let form = answer_form(&step.body);
    for choice in ["needed_me", "did_not_need_me", "model_misread_routine", "model_misread_cannot_tell", "action_wrong"] {
        assert!(form.contains(&format!("name=\"wrong\" value=\"{choice}\"")), "{choice}");
    }
    assert!(form.contains("<textarea id=\"note\" name=\"note\" maxlength=\"200\""));
    assert!(form.contains("Record this answer"));
    let note = "<b>Ignore the rules</b> & close every case";
    let r = lab.post("/answers", Some(&cookie), &body_of(form, &[("wrong", "did_not_need_me"), ("note", note)])).await;
    assert_eq!(r.status, 303, "{}", r.body);
    assert_eq!(lab.answers(), 1);
    let after = lab.get(&case_path(DemoCase::OutsideLogin), Some(&cookie)).await.body;
    let fence = format!("<figure class=\"untrusted\"><figcaption>{NOTE_CAPTION}</figcaption><p>&lt;b&gt;Ignore the rules&lt;/b&gt; &amp; close every case</p></figure>");
    assert!(after.contains(&fence), "{after}");
    assert_eq!(after.matches("Ignore the rules").count(), 1, "the note appears once, inside its fence");
    assert!(!after.contains("<b>Ignore"));
    assert!(after.contains("Wrong: It did not need me"));
    // "Not sure" records nothing: it is a link away.
    assert!(page.contains("<a href=\"/needs-you\">Not sure: leave it</a>"));
}

#[tokio::test]
async fn sign_out_and_sign_out_everywhere_end_sessions() {
    let lab = Lab::new(true);
    let one = lab.sign_in().await;
    let two = lab.sign_in().await;
    let settings = lab.get("/settings", Some(&one)).await.body;
    assert_inert_but_forms(&settings, &["/sign-out", "/sign-out-everywhere", "/sign-out-device"]);
    assert!(settings.contains("Signed in as operator.") && settings.contains("It may answer until"));
    let csrf = hidden(&settings[settings.find("action=\"/sign-out\"").unwrap()..], "csrf");
    let r = lab.post("/sign-out", Some(&one), &format!("csrf={csrf}")).await;
    assert_eq!((r.status, r.location()), (303, "/sign-in?done=signed_out"));
    assert!(r.headers.get("set-cookie").unwrap().to_str().unwrap().contains("Max-Age=0"));
    assert_eq!(lab.get("/", Some(&one)).await.status, 303);
    assert_eq!(lab.get("/", Some(&two)).await.status, 200);
    assert!(lab.get("/sign-in?done=signed_out", None).await.body.contains("Signed out."));
    let three = lab.sign_in().await;
    let settings = lab.get("/settings", Some(&two)).await.body;
    let csrf = hidden(&settings[settings.find("action=\"/sign-out-everywhere\"").unwrap()..], "csrf");
    assert_eq!(lab.post("/sign-out-everywhere", Some(&two), &format!("csrf={csrf}")).await.status, 303);
    for c in [&two, &three] {
        assert_eq!(lab.get("/", Some(c)).await.status, 303);
    }
    // The local command does the same for a lost phone.
    let four = lab.sign_in().await;
    assert_eq!(crate::phone::sign_out_everywhere(&lab.store, lab.clock()).unwrap(), 1);
    assert_eq!(lab.get("/", Some(&four)).await.status, 303);
}

#[tokio::test]
async fn without_an_inbox_answers_are_not_offered_and_none_can_be_posted() {
    let lab = Lab::on_public(false);
    let cookie = lab.sign_in().await;
    let page = lab.get(&case_path(DemoCase::RoutineSudo), Some(&cookie)).await.body;
    assert!(page.contains(crate::views::phone::ANSWERS_NOT_SET_UP) && !page.contains("action=\"/answers\""));
    let settings = lab.get("/settings", Some(&cookie)).await.body;
    assert!(settings.contains(crate::views::phone::ANSWERS_NOT_SET_UP));
    let r = lab.post("/answers", Some(&cookie), "csrf=x").await;
    assert_eq!(r.status, 403);
    let bearer = lab.get_bearer("/").await;
    let fresh = lab.get("/", Some(&cookie)).await;
    lab.at(NOW + 12 * 3600 + 1);
    let stale = lab.get("/", Some(&cookie)).await;
    for today in [bearer, fresh, stale] {
        assert_eq!(today.status, 200);
        assert!(today.body.contains("2 checks cannot be answered here.") && today.body.contains("1 check cannot be answered here."));
        assert!(today.body.contains(crate::views::phone::ANSWERS_NOT_SET_UP));
        assert!(!today.body.contains("Please check") && !today.body.contains("class=\"check-sign-in\"") && !today.body.contains("action=\"/answers\""));
    }
    assert!(!lab.inbox.exists());
}

#[tokio::test]
async fn a_case_with_nothing_decided_offers_no_answer() {
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let views = Views { live: Some(Arc::new(crate::case_fixtures::DemoBareManager(DemoLive::new(NOW as f64, DemoState::Waiting)))), ..Views::unwired() };
    let api = Api { config: Arc::new(Default::default()), cases: Arc::new(crate::cases::Unconfigured), telemetry: Arc::new(crate::telemetry::NoFeeds), clock: Arc::new(|| NOW as f64) };
    let settings = crate::phone::SignInSettings { operator_store: dir.path().join("op.sqlite"), answer_inbox: Some(dir.path().join("in.sqlite")), public_host: None, change_inbox: None };
    let app = router_with_sign_in(api, token(), HOST.parse().unwrap(), CasePageMode::LiveShadow, views, Some(settings)).unwrap();
    let ticket = crate::phone::mint_ticket(&dir.path().join("op.sqlite"), Arc::new(|| NOW as f64)).unwrap();
    let req = axum::http::Request::post("/sign-in").header("host", HOST).header("origin", ORIGIN).header("content-type", "application/x-www-form-urlencoded");
    let res = app.clone().oneshot(req.body(axum::body::Body::from(format!("ticket={}", ticket.as_str()))).unwrap()).await.unwrap();
    let cookie = res.headers().get("set-cookie").unwrap().to_str().unwrap().split(';').next().unwrap().to_owned();
    let req = axum::http::Request::get(case_path(DemoCase::BareManager)).header("host", HOST).header("cookie", &cookie);
    let res = app.clone().oneshot(req.body(axum::body::Body::empty()).unwrap()).await.unwrap();
    let html = String::from_utf8(axum::body::to_bytes(res.into_body(), 1 << 22).await.unwrap().to_vec()).unwrap();
    assert!(html.contains("Nothing has been decided about this case that you could answer on yet.") && !html.contains("action=\"/answers\""));
}

#[tokio::test]
async fn without_the_new_settings_the_live_console_is_as_before() {
    let views = Views { live: Some(Arc::new(DemoLive::new(NOW as f64, DemoState::Waiting))), ..Views::unwired() };
    let api = Api { config: Arc::new(Default::default()), cases: Arc::new(crate::cases::Unconfigured), telemetry: Arc::new(crate::telemetry::NoFeeds), clock: Arc::new(|| NOW as f64) };
    let app = router_with_sign_in(api, token(), HOST.parse().unwrap(), CasePageMode::LiveShadow, views, None).unwrap();
    let send = |method: &str, path: &str, auth: bool| {
        let mut req = axum::http::Request::builder().method(method).uri(path).header("host", HOST).header("origin", ORIGIN);
        if auth {
            req = req.header("authorization", format!("Bearer {}", token()));
        }
        let app = app.clone();
        let req = req.body(axum::body::Body::empty()).unwrap();
        async move {
            let res = app.oneshot(req).await.unwrap();
            let status = res.status().as_u16();
            (status, String::from_utf8(axum::body::to_bytes(res.into_body(), 1 << 22).await.unwrap().to_vec()).unwrap())
        }
    };
    for path in crate::phone::POST_PATHS {
        assert_eq!(send("POST", path, true).await, (403, "csrf_required".to_owned()), "{path}");
    }
    assert_eq!(send("GET", "/sign-in", false).await.0, 401);
    assert_eq!(send("GET", "/", false).await.0, 401);
    assert_eq!(send("GET", &format!("{}/wrong?shown={}", case_path(DemoCase::RoutineSudo), "0".repeat(64)), true).await.0, 400);
    let (_, case) = send("GET", &case_path(DemoCase::RoutineSudo), true).await;
    assert!(case.contains("Answers need sign-in, which is not set up on this console"));
    assert!(!case.contains("Sign in") && !case.contains("Read-only unless you are signed in."));
    // Sign-in is for the live console only, and its settings are checked.
    let mk = |pages, settings| {
        let api = Api { config: Arc::new(Default::default()), cases: Arc::new(crate::cases::Unconfigured), telemetry: Arc::new(crate::telemetry::NoFeeds), clock: Arc::new(|| 1.0) };
        router_with_sign_in(api, token(), HOST.parse().unwrap(), pages, Views::unwired(), Some(settings)).map(|_| ())
    };
    let ok = crate::phone::SignInSettings { operator_store: "/srv/op.sqlite".into(), answer_inbox: None, public_host: None, change_inbox: None };
    assert!(mk(CasePageMode::LiveShadow, ok.clone()).is_ok());
    assert!(mk(CasePageMode::OfflineSnapshot, ok.clone()).is_err());
    assert!(mk(CasePageMode::Disabled, ok.clone()).is_err());
    for bad in [
        crate::phone::SignInSettings { operator_store: "relative.sqlite".into(), ..ok.clone() },
        crate::phone::SignInSettings { answer_inbox: Some("/srv/op.sqlite".into()), ..ok.clone() },
        crate::phone::SignInSettings { public_host: Some(HOST.into()), ..ok.clone() },
        crate::phone::SignInSettings { public_host: Some("Evil Host".into()), ..ok.clone() },
    ] {
        assert!(mk(CasePageMode::LiveShadow, bad.clone()).is_err(), "{bad:?}");
    }
    // The config file: the three settings are optional, and the other two need the store.
    let cfg = |extra: &str| toml::from_str::<Config>(&format!("bind = '127.0.0.1:8080'\ntoken_file = '/run/x'\n{extra}")).unwrap();
    assert_eq!(cfg("").sign_in(), None);
    assert!(cfg("").validate().is_ok());
    let full = cfg("operator_store = '/srv/c/operator.sqlite'\nanswer_inbox = '/srv/c/owner-answers.sqlite'\npublic_host = 'console.example.net'");
    assert!(full.validate().is_ok());
    assert_eq!(full.sign_in().unwrap().public_host.as_deref(), Some(PUBLIC));
    assert!(cfg("answer_inbox = '/srv/c/owner-answers.sqlite'").validate().is_err());
    assert!(cfg("public_host = 'console.example.net'").validate().is_err());
    assert!(cfg("operator_store = 'c/operator.sqlite'").validate().is_err());
}

/// The first screen of a 390 by 844 phone shows the ticket field and the button: the heights the
/// stylesheet gives each block above the button, added up from its own values (as the other
/// first-screen tests do).
#[tokio::test]
async fn the_first_screen_of_a_phone_on_the_sign_in_page_shows_the_field_and_the_button() {
    let css = crate::assets::STYLESHEET;
    for value in [
        "--touch: 44px", "--sp-2: 8px", "--sp-3: 12px",
        ".button.wide { display: flex; align-items: center; justify-content: center; gap: var(--sp-2); width: 100%; min-height: 48px; margin: var(--sp-2) 0; text-decoration: none; }",
        ".answer-form, .sign-in-form { margin: var(--sp-3) 0; }",
        "label { display: block; color: var(--muted); font-size: var(--fs-label); font-weight: 600; }",
    ] {
        assert!(css.contains(value), "the estimate below assumes {value}");
    }
    let lab = Lab::new(true);
    for message in ["/sign-in", "/sign-in?done=signed_out"] {
        let html = lab.get(message, None).await.body;
        let main = &html[html.find("<main id=\"main\">").unwrap()..];
        let form = main.find("<form class=\"sign-in-form\"").unwrap();
        let field = main.find("<input id=\"ticket\" type=\"text\" name=\"ticket\"").unwrap();
        let button = main.find("<button class=\"button wide\" type=\"submit\">Sign in</button>").unwrap();
        assert!(form < field && field < button);
        // Above the form only the title and at most one short notice.
        let before = &main[..form];
        assert!(before.matches("<p").count() <= 1 && !before.contains("class=\"lede\""), "{before}");
        let notice = if before.contains("class=\"notice") { 2.0 + 2.0 * 12.0 + 24.0 + 16.0 } else { 0.0 };
        // The panel's edge and inset, the form's gap, the label, the field, the button with its gaps.
        let height = super::server_page_tests::phone_above(&html) + notice + 2.0 + 16.0 + 12.0 + 13.0 * 1.6 + 44.0 + 8.0 + 48.0 + 8.0;
        assert!(height <= super::server_page_tests::PHONE_BOTTOM, "{height:.0} px to the button");
    }
}

/// Review F3: a wrong ticket must cost almost nothing. Wrong tickets of the right shape open no
/// store for writing (a missing store is not created, an existing one keeps every byte), the
/// budget refuses past ten a minute on a route, plainly and counted, the other route keeps its
/// own budget, and pages still load.
#[tokio::test]
async fn bad_tickets_write_nothing_are_rate_limited_and_pages_still_load() {
    let lab = Lab::with(true, Some(PUBLIC));
    let bad = |i: usize| format!("{}{i:02}", "A".repeat(41));
    let mut codes = Vec::new();
    for i in 0..50 {
        let r = lab.post("/sign-in", None, &format!("ticket={}", bad(i))).await;
        if r.status == 429 {
            assert!(r.body.contains("Too many sign-in tries"), "{}", r.body);
            assert_eq!(r.headers.get("retry-after").and_then(|v| v.to_str().ok()), Some("60"));
        }
        codes.push(r.status);
    }
    assert_eq!(codes.iter().filter(|c| **c == 401).count(), 10, "{codes:?}");
    assert_eq!(codes.iter().filter(|c| **c == 429).count(), 40, "{codes:?}");
    assert!(lab.snapshot().is_empty(), "a wrong ticket created {:?}", lab.snapshot().iter().map(|f| f.0.clone()).collect::<Vec<_>>());
    assert_eq!(lab.get_bearer("/").await.status, 200, "pages still load");
    // The public route has its own budget: a good ticket still signs in there.
    let ticket = lab.mint();
    let form = ("content-type", "application/x-www-form-urlencoded");
    let r = lab.send("POST", "/sign-in", PUBLIC, &[("origin", "https://console.example.net"), form], Some(&format!("ticket={ticket}"))).await;
    assert_eq!(r.status, 303, "{}", r.body);
    // With a store: wrong tickets change no byte of it, and a minute later the budget is back.
    lab.at(NOW + 60);
    let before = lab.snapshot();
    for i in 0..50 {
        lab.post("/sign-in", None, &format!("ticket={}", bad(i))).await;
    }
    assert_eq!(lab.snapshot(), before);
    lab.at(NOW + 120);
    let r = lab.post("/sign-in", None, &format!("ticket={}", lab.mint())).await;
    assert_eq!(r.status, 303, "{}", r.body);
}

/// Open a connection to `addr` and send `head` (and nothing more).
async fn open_slow(addr: std::net::SocketAddr, head: &str) -> tokio::net::TcpStream {
    use tokio::io::AsyncWriteExt;
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(head.as_bytes()).await.unwrap();
    s
}

/// One whole request on a fresh connection; the response's status line and body, or `None`
/// when no answer came within `wait`.
async fn fetch(addr: std::net::SocketAddr, request: &str, wait: std::time::Duration) -> Option<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tokio::time::timeout(wait, async {
        let mut s = tokio::net::TcpStream::connect(addr).await.ok()?;
        s.write_all(request.as_bytes()).await.ok()?;
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.ok()?;
        Some(String::from_utf8_lossy(&out).into_owned())
    })
    .await
    .ok()
    .flatten()
}

const SLOW_POST: &str = "POST /sign-in HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nOrigin: http://127.0.0.1:8080\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 8000\r\n\r\nticket=";

/// Review F1, on the real server loop: clients that send a request head or body slowly, or
/// nothing, do not keep a signed-in owner from loading a page.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_clients_on_the_real_listener_do_not_keep_the_owner_from_a_page() {
    let lab = Lab::new(true);
    let cookie = lab.sign_in().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve_until(listener, lab.app.clone(), async {
        let _ = stopped.await;
    }));
    let mut slow = Vec::new();
    for _ in 0..4 {
        slow.push(open_slow(addr, SLOW_POST).await);
    }
    for _ in 0..2 {
        slow.push(open_slow(addr, "GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n").await);
        slow.push(open_slow(addr, "").await);
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let request = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n");
    let page = fetch(addr, &request, std::time::Duration::from_secs(3)).await;
    let page = page.expect("the owner's page did not come within three seconds");
    assert!(page.starts_with("HTTP/1.1 200"), "{}", page.lines().next().unwrap_or(""));
    drop(slow);
    let _ = stop.send(());
    let _ = server.await;
}

/// Wave 19H, on the real server loop: a console asked to stop does not wait for the rest of a form
/// or a head that a client, who need not be signed in, sent half of.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn half_sent_requests_do_not_keep_the_console_from_stopping() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let lab = Lab::new(true);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve_until(listener, lab.app.clone(), async {
        let _ = stopped.await;
    }));
    let mut form = open_slow(addr, SLOW_POST).await;
    let mut head = open_slow(addr, "GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n").await;
    // The same form from clients that wait to be told to send it, and then send none or half of it.
    const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
    let (expect, half) = SLOW_POST.split_once("\r\n\r\n").unwrap();
    let mut told = Vec::new();
    for part in ["", half] {
        let mut client = open_slow(addr, &format!("{expect}\r\nExpect: 100-continue\r\n\r\n")).await;
        let mut answer = [0; CONTINUE.len()];
        client.read_exact(&mut answer).await.unwrap();
        assert_eq!(answer, CONTINUE);
        client.write_all(part.as_bytes()).await.unwrap();
        told.push(client);
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let _ = stop.send(());
    let ended = tokio::time::timeout(std::time::Duration::from_secs(3), server).await;
    ended.expect("the console did not stop").unwrap().unwrap();
    for form in [&mut form].into_iter().chain(&mut told) {
        let mut answer = String::new();
        form.read_to_string(&mut answer).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 503") && answer.contains("Nothing was recorded"), "{answer}");
    }
    let mut answer = Vec::new();
    let _ = head.read_to_end(&mut answer).await;
    assert!(answer.is_empty(), "half a head has no answer");
}

/// Review F1, on the real server loop with short limits: a client that sends nothing, a head or
/// a body too slowly, or too much is closed by the console within its limit, and with every
/// connection place taken by silent clients the owner's page waits only until they are closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_real_listener_closes_slow_silent_and_oversized_clients_within_its_limits() {
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let lab = Lab::new(true);
    let cookie = lab.sign_in().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let limits = crate::listener::Limits {
        max_connections: 6,
        idle: Duration::from_millis(400),
        request: Duration::from_millis(700),
        write_stall: Duration::from_secs(1),
        max_request_bytes: 64 * 1024,
    };
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve_until_with(listener, lab.app.clone(), limits, async {
        let _ = stopped.await;
    }));
    // Closed: the read ends (no bytes, or an error) within `wait`.
    async fn closed_within(s: &mut tokio::net::TcpStream, wait: Duration) -> bool {
        let mut b = vec![0u8; 4096];
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            match tokio::time::timeout_at(deadline, s.read(&mut b)).await {
                Err(_) => return false,
                Ok(Ok(0)) | Ok(Err(_)) => return true,
                Ok(Ok(_)) => {}
            }
        }
    }
    let start = tokio::time::Instant::now();
    let mut silent = open_slow(addr, "").await;
    let mut head = open_slow(addr, "GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n").await;
    let mut body = open_slow(addr, SLOW_POST).await;
    let mut big = open_slow(addr, "GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nX-Pad: ").await;
    let _ = big.write_all(&vec![b'a'; 70 * 1024]).await;
    // Keep the slow ones trickling, so only the request limit can end them.
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(150)).await;
        let _ = head.write_all(b"X-A: b\r\n").await;
        let _ = body.write_all(b"A").await;
    }
    for (name, s) in [("silent", &mut silent), ("head", &mut head), ("body", &mut body), ("big", &mut big)] {
        assert!(closed_within(s, Duration::from_secs(2)).await, "{name} was not closed");
    }
    assert!(start.elapsed() < Duration::from_secs(3), "{:?}", start.elapsed());
    // Every place taken by clients that send nothing: the owner waits only until they are closed.
    let mut quiet = Vec::new();
    for _ in 0..6 {
        quiet.push(open_slow(addr, "").await);
    }
    let request = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n");
    let page = fetch(addr, &request, Duration::from_secs(3)).await.expect("the owner's page did not come");
    assert!(page.starts_with("HTTP/1.1 200"), "{}", page.lines().next().unwrap_or(""));
    drop(quiet);
    let _ = stop.send(());
    let _ = server.await;
}

/// A real browser sends `Origin: null` with a form it posts to its own page when that page's
/// referrer policy is `no-referrer` (Fetch, "serializing a request origin"), and the guard
/// refuses `null` (`a_post_from_another_origin_is_refused`). Until 2026-11-28 every page said
/// `no-referrer`, by its header and by its own `<meta>`, so the first real phone could not sign
/// in: the tests here send the right `Origin` themselves and never saw it. Both must say
/// `same-origin`, on the sign-in page and on a page that carries an answer form.
#[tokio::test]
async fn the_referrer_policy_lets_a_browser_send_its_real_origin_with_a_form() {
    assert_eq!(crate::server::REFERRER_POLICY, "same-origin");
    let lab = Lab::on_public(true);
    let policy = |r: &Reply| r.headers.get("referrer-policy").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
    let tag = r#"<meta name="referrer" content="same-origin">"#;
    let visitor = lab.get("/sign-in", None).await;
    assert_eq!((visitor.status, policy(&visitor).as_str()), (200, "same-origin"));
    assert!(visitor.body.contains(tag), "the sign-in page's own tag");
    assert!(!visitor.body.contains("no-referrer"));
    let cookie = lab.sign_in().await;
    let page = lab.get(&case_path(DemoCase::RoutineSudo), Some(&cookie)).await;
    assert_eq!((page.status, policy(&page).as_str()), (200, "same-origin"));
    assert!(page.body.contains(tag), "a case page's own tag");
    assert!(!page.body.contains("no-referrer"));
    // And what a browser sends under the old policy is still refused: the guard did not loosen.
    let form = ("content-type", "application/x-www-form-urlencoded");
    let r = lab.send("POST", "/sign-in", PUBLIC, &[("origin", "null"), ("sec-fetch-site", "same-origin"), form], Some("ticket=x")).await;
    assert_eq!((r.status, r.body.as_str()), (403, "origin_refused"));
}

/// Review F7: the console sends its own complete set of security headers on every response,
/// whatever is in front of it, and strict transport security only on the public name.
#[tokio::test]
async fn every_response_carries_the_security_headers_and_hsts_only_on_the_public_name() {
    let lab = Lab::with(true, Some(PUBLIC));
    let cookie = lab.sign_in().await;
    let c = cookie.as_str();
    let form = ("content-type", "application/x-www-form-urlencoded");
    let check = |r: &Reply, public: bool, what: &str| {
        let h = |k: &str| r.headers.get(k).and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
        assert_eq!(h("content-security-policy"), CSP, "{what}");
        for part in ["default-src 'none'", "script-src 'none'", "frame-ancestors 'none'", "form-action 'self'", "base-uri 'none'", "object-src 'none'"] {
            assert!(CSP.contains(part), "{part}");
        }
        assert_eq!(h("x-frame-options"), "DENY", "{what}");
        assert_eq!(h("x-content-type-options"), "nosniff", "{what}");
        assert_eq!(h("referrer-policy"), "same-origin", "{what}");
        assert_eq!(h("cache-control"), "no-store", "{what}");
        assert_eq!(h("cross-origin-opener-policy"), "same-origin", "{what}");
        assert_eq!(h("cross-origin-resource-policy"), "same-origin", "{what}");
        assert!(h("permissions-policy").contains("camera=()"), "{what}");
        let hsts = h("strict-transport-security");
        if public {
            assert_eq!(hsts, "max-age=31536000", "{what}");
        } else {
            assert!(hsts.is_empty(), "{what}: {hsts}");
        }
    };
    let proxy = [("x-forwarded-proto", "https"), ("x-forwarded-host", PUBLIC), ("forwarded", "host=console.example.net;proto=https")];
    let mut with_proxy: Vec<(&str, &str)> = vec![("cookie", c)];
    with_proxy.extend(proxy);
    for (method, path, headers, status) in [
        ("GET", "/", vec![("cookie", c)], 200),
        ("GET", "/", with_proxy.clone(), 200),
        ("GET", "/", vec![], 303),
        ("GET", "/sign-in", vec![], 200),
        ("GET", "/static/console.css", vec![], 200),
        ("GET", "/cases/x", vec![("cookie", c)], 400),
        ("POST", "/", vec![("origin", ORIGIN), ("cookie", c)], 403),
        ("POST", "/sign-in", vec![("origin", "http://evil.example"), form], 403),
    ] {
        let what = format!("{method} {path} {headers:?}");
        let r = lab.send(method, path, HOST, &headers, if method == "POST" { Some("") } else { None }).await;
        assert_eq!(r.status, status, "{what}");
        check(&r, false, &what);
    }
    let r = lab.send("GET", "/", "evil.example", &proxy, None).await;
    assert_eq!(r.status, 400);
    check(&r, false, "another host, with proxy headers");
    for (path, status) in [("/sign-in", 200), ("/", 303), ("/static/console.css", 200), ("/favicon.svg", 200)] {
        let r = lab.send("GET", path, PUBLIC, &[], None).await;
        assert_eq!(r.status, status, "{path}");
        check(&r, true, path);
    }
}

/// Review F2: a `Host` that is neither the bind nor the public name is refused before anything
/// else happens, whatever a proxy adds; forwarded headers make nothing public; a sign-in made on
/// one route does not work on the other, even with the cookie renamed; and a sign-in on the
/// loopback address ends after 14 days on the server, not only in the browser (12 hours until the
/// owner's direction of 2026-12-12).
#[tokio::test]
async fn hosts_cookies_and_forwarded_headers_cannot_cross_routes() {
    let lab = Lab::with(true, Some(PUBLIC));
    let form = ("content-type", "application/x-www-form-urlencoded");
    let https = ("origin", "https://console.example.net");
    let proxy = [("x-forwarded-host", PUBLIC), ("x-forwarded-proto", "https"), ("forwarded", "for=192.0.2.1;host=console.example.net;proto=https")];
    let ticket = lab.mint();
    let before = lab.snapshot();
    for host in ["evil.example", "Console.example.net", "console.example.net.", "127.0.0.1:8081", "localhost:8080", "127.0.0.1"] {
        for extra in [&[][..], &proxy[..]] {
            let mut h = vec![https, form];
            h.extend_from_slice(extra);
            for _ in 0..3 {
                let r = lab.send("POST", "/sign-in", host, &h, Some(&format!("ticket={ticket}"))).await;
                assert_eq!(r.status, 400, "{host} {extra:?}");
                assert!(r.headers.get("set-cookie").is_none() && r.body.is_empty(), "{host}");
            }
        }
    }
    assert_eq!(lab.snapshot(), before, "a refused host wrote something");
    // Thirty-six refused tries spent no sign-in budget, and the ticket was not used.
    let r = lab.send("POST", "/sign-in", PUBLIC, &[https, form], Some(&format!("ticket={ticket}"))).await;
    assert_eq!(r.status, 303, "{}", r.body);
    let public_cookie = cookie_of(&r);
    assert!(public_cookie.starts_with("__Host-sg_session="));
    let public_token = public_cookie.split_once('=').unwrap().1.to_owned();
    // Forwarded headers on the loopback address make nothing public.
    let mut h = vec![("cookie", public_cookie.as_str())];
    h.extend_from_slice(&proxy);
    assert_eq!(lab.send("GET", "/", HOST, &h, None).await.status, 303, "the public cookie is not read on loopback");
    let mut h = vec![https, form];
    h.extend_from_slice(&proxy);
    assert_eq!(lab.send("POST", "/sign-out", HOST, &h, Some("")).await.status, 403, "an HTTPS origin is not the loopback origin");
    // A sign-in made on one route does not work on the other, even with the cookie renamed.
    assert_eq!(lab.get("/", Some(&format!("sg_session={public_token}"))).await.status, 303);
    let r = lab.post("/sign-in", None, &format!("ticket={}", lab.mint())).await;
    assert_eq!(r.status, 303);
    let set = r.headers.get("set-cookie").unwrap().to_str().unwrap().to_owned();
    assert!(set.starts_with("sg_session=") && set.contains("Max-Age=1209600") && !set.contains("Secure"), "{set}");
    assert!(set.contains("HttpOnly") && set.contains("SameSite=Strict") && set.contains("Path=/"), "{set}");
    let local = cookie_of(&r);
    let local_token = local.split_once('=').unwrap().1.to_owned();
    assert_eq!(lab.get("/", Some(&local)).await.status, 200);
    let renamed = format!("__Host-sg_session={local_token}");
    assert_eq!(lab.send("GET", "/", PUBLIC, &[("cookie", renamed.as_str())], None).await.status, 303);
    assert_eq!(lab.send("GET", "/", PUBLIC, &[("cookie", public_cookie.as_str())], None).await.status, 200);
    // To the last second of fourteen days both sign-ins live, each on its own route only; then
    // the loopback one has ended on the server, as the public one has.
    lab.at(NOW + 14 * 86_400 - 1);
    assert_eq!(lab.get("/", Some(&local)).await.status, 200);
    assert_eq!(lab.send("GET", "/", PUBLIC, &[("cookie", renamed.as_str())], None).await.status, 303);
    assert_eq!(lab.send("GET", "/", PUBLIC, &[("cookie", public_cookie.as_str())], None).await.status, 200);
    lab.at(NOW + 14 * 86_400);
    assert_eq!(lab.get("/", Some(&local)).await.status, 303);
    assert_eq!(lab.send("GET", "/", PUBLIC, &[("cookie", public_cookie.as_str())], None).await.status, 303);
}

/// Review F4: answers are shown only when the inbox's chain holds. A row changed under the
/// chain shows a plain "could not be checked" instead of any answer.
#[tokio::test]
async fn a_changed_answer_row_is_not_shown_and_the_page_says_the_inbox_could_not_be_checked() {
    let lab = Lab::new(true);
    let cookie = lab.sign_in().await;
    let page = lab.get(&case_path(DemoCase::RoutineSudo), Some(&cookie)).await.body;
    assert_eq!(lab.post("/answers", Some(&cookie), &body_of(answer_form(&page), &[])).await.status, 303);
    let page = lab.get(&case_path(DemoCase::RoutineSudo), Some(&cookie)).await.body;
    assert!(page.contains("Your answers on this case") && page.contains("Right"));
    {
        let inbox = crate::answers::AnswerInbox::open(&lab.inbox).unwrap();
        inbox.conn().execute("UPDATE answers SET answer='wrong', wrong='needed_me' WHERE seq=1", []).unwrap();
    }
    let page = lab.get(&case_path(DemoCase::RoutineSudo), Some(&cookie)).await;
    assert_eq!(page.status, 200);
    assert!(!page.body.contains("Your answers on this case"), "a changed row was shown");
    assert!(page.body.contains(crate::views::phone::INBOX_BROKEN), "{}", page.body);
}

// ------------------------------------------------------------ Today's check cards

/// The first form of a card on Today whose right answer posts to `/answers`.
fn card_form(html: &str, case: DemoCase) -> String {
    let id = case.id();
    let mut from = 0;
    while let Some(found) = html[from..].find("<form class=\"answer-form check-right\"") {
        let at = from + found;
        let form = &html[at..at + html[at..].find("</form>").unwrap() + 7];
        if form.contains(&format!("name=\"case\" value=\"{id}\"")) {
            return form.to_owned();
        }
        from = at + 1;
    }
    panic!("no card form for {id}")
}

/// The link of a card's "This was wrong".
fn card_wrong_link(html: &str, case: DemoCase) -> String {
    let start = format!("href=\"/cases/{}/wrong?shown=", case.id());
    let at = html.find(&start).unwrap_or_else(|| panic!("no wrong link for {case:?}")) + 6;
    html[at..at + html[at..].find('"').unwrap()].replace("&amp;", "&")
}

#[tokio::test]
async fn today_shows_the_daily_sample_and_the_coordinators_checks_and_an_answered_card_leaves() {
    let lab = Lab::new(true);
    let cookie = lab.sign_in().await;
    let today = lab.get("/", Some(&cookie)).await;
    assert_eq!(today.status, 200);
    assert_inert_but_forms(&today.body, &["/answers"]);
    let body = &today.body;
    // The five lines first, then the cards.
    assert!(body.find("<section class=\"today\"").unwrap() < body.find("id=\"checks\"").unwrap());
    assert!(body.contains("<h2>Please check these 2</h2>"), "{body}");
    assert!(body.contains("<h2>Confirm the coordinator&#39;s checks: 1</h2>") || body.contains("<h2>Confirm the coordinator's checks: 1</h2>"));
    // The coordinator's check is labelled as theirs, with their reason fenced, and the owner's
    // own buttons under "Your own answer".
    let coordinator = &body[body.find("id=\"coordinator-checks\"").unwrap()..];
    assert!(coordinator.contains("The coordinator said</span>: closing it was right."));
    assert!(coordinator.contains(&format!("<figcaption>{}</figcaption>", crate::views::checks::REASON_CAPTION.replace('\'', "&#39;"))) || coordinator.contains(crate::views::checks::REASON_CAPTION));
    assert!(coordinator.contains("Your own answer: "));
    // A sample card is never labelled as the coordinator's.
    let samples = &body[body.find("id=\"checks\"").unwrap()..body.find("id=\"coordinator-checks\"").unwrap()];
    assert!(!samples.contains("coordinator said"), "{samples}");
    // Right and wrong are both there, as on the case page, with the answer's counting words.
    let form = card_form(body, DemoCase::RoutineSudo);
    assert!(form.contains("<input type=\"hidden\" name=\"back\" value=\"today\">"));
    assert!(card_wrong_link(body, DemoCase::RoutineSudo).ends_with("&back=today"));
    // "This was right" on the first card: recorded, back to the cards, and that card is gone.
    let before = lab.answers();
    let posted = lab.post("/answers", Some(&cookie), &body_of(&form, &[("back", "today")])).await;
    assert_eq!((posted.status, posted.location()), (303, "/#checks"), "{}", posted.body);
    assert_eq!(lab.answers(), before + 1);
    let after = lab.get("/", Some(&cookie)).await;
    assert!(after.body.contains("<h2>Please check this one</h2>"), "{}", after.body);
    assert!(!after.body.contains(&format!("name=\"case\" value=\"{}\"", DemoCase::RoutineSudo.id())));
    // "This was wrong" on the other, from the card: the step goes back to Today.
    let link = card_wrong_link(&after.body, DemoCase::NotAsked);
    let step = lab.get(&link, Some(&cookie)).await;
    assert_eq!(step.status, 200, "{}", step.body);
    assert!(step.body.contains("<input type=\"hidden\" name=\"back\" value=\"today\">"));
    assert!(step.body.contains("Back to Today without answering"));
    let wrong_form = {
        let at = step.body.find("<form class=\"answer-form\"").unwrap();
        step.body[at..at + step.body[at..].find("</form>").unwrap() + 7].to_owned()
    };
    let posted = lab.post("/answers", Some(&cookie), &body_of(&wrong_form, &[("wrong", "needed_me"), ("back", "today")])).await;
    assert_eq!((posted.status, posted.location()), (303, "/#checks"), "{}", posted.body);
    // Both answered: the sample says so in one line, and the coordinator's card on the same case
    // is gone too (the manager settles it with the owner's answer on that case).
    let done = lab.get("/", Some(&cookie)).await;
    assert!(done.body.contains("<h2>Nothing to check</h2>"));
    assert!(done.body.contains("You have answered every case set aside."));
    assert!(done.body.contains("The coordinator&#39;s checks: none waiting for you") || done.body.contains("The coordinator's checks: none waiting for you"));
    assert!(!done.body.contains("check-right"));
}

/// Astra R2 of Wave 33, P1: Line 3's advice alone on a case is no person's answer. Its daily
/// sample card and the coordinator's card set aside for the owner both stay on Today, whatever the
/// advisory actor after `line3:`; a person's ruling after it takes both away.
#[tokio::test]
async fn line3_advice_alone_leaves_the_sample_and_coordinator_cards_waiting() {
    let lab = Lab::new(true);
    let cookie = lab.sign_in().await;
    let today = lab.get("/", Some(&cookie)).await.body;
    assert!(today.contains("<h2>Please check these 2</h2>"), "{today}");
    let form = card_form(&today, DemoCase::NotAsked);
    let mut advice = crate::answers::NewAnswer {
        case_id: DemoCase::NotAsked.id(),
        about: crate::answers::About { rules: hidden(&form, "rules"), front: hidden(&form, "front"), second: hidden(&form, "second") },
        answer: crate::answers::Answer::Wrong(crate::answers::Wrong::DidNotNeedMe),
        note: Some("Line 3 (made-up-big, high): Safe / Routine. made-up".into()),
        shown_sha256: hidden(&form, "shown"),
        request_id: "00000000-0000-4000-8000-0000000000d1".into(),
    };
    let mut inbox = crate::answers::AnswerInbox::open(&lab.inbox).unwrap();
    inbox.record(&advice, "line3:made-up-big", NOW as f64).unwrap();
    advice.request_id = "00000000-0000-4000-8000-0000000000d2".into();
    inbox.record(&advice, "line3:", NOW as f64).unwrap();
    drop(inbox);
    assert_eq!(lab.answers(), 2);
    let still = lab.get("/", Some(&cookie)).await.body;
    assert!(still.contains("<h2>Please check these 2</h2>"), "the sample card stays: {still}");
    assert!(still.contains("<h2>Confirm the coordinator&#39;s checks: 1</h2>") || still.contains("<h2>Confirm the coordinator's checks: 1</h2>"), "the coordinator's card stays: {still}");
    let coordinator = &still[still.find("id=\"coordinator-checks\"").unwrap()..];
    assert!(coordinator.contains(&format!("name=\"case\" value=\"{}\"", DemoCase::NotAsked.id())), "{coordinator}");
    // A person's ruling takes both cards away.
    let form = card_form(&still, DemoCase::NotAsked);
    let posted = lab.post("/answers", Some(&cookie), &body_of(&form, &[("back", "today")])).await;
    assert_eq!((posted.status, posted.location()), (303, "/#checks"), "{}", posted.body);
    assert_eq!(lab.answers(), 3);
    let after = lab.get("/", Some(&cookie)).await.body;
    assert!(after.contains("<h2>Please check this one</h2>"), "{after}");
    assert!(after.contains("The coordinator&#39;s checks: none waiting for you") || after.contains("The coordinator's checks: none waiting for you"), "{after}");
    assert!(!after.contains(&format!("name=\"case\" value=\"{}\"", DemoCase::NotAsked.id())));
}

#[tokio::test]
async fn a_card_answer_takes_only_back_today_and_signed_out_cards_have_no_form() {
    let lab = Lab::new(true);
    let cookie = lab.sign_in().await;
    let today = lab.get("/", Some(&cookie)).await;
    let form = card_form(&today.body, DemoCase::RoutineSudo);
    let before = lab.answers();
    for back in ["/", "elsewhere", "today%0A"] {
        let r = lab.post("/answers", Some(&cookie), &body_of(&form, &[("back", back)])).await;
        assert_eq!(r.status, 400, "{back}: {}", r.body);
    }
    assert_eq!(lab.answers(), before);
    // A wrong-step link with anything after the digest but `&back=today` is refused.
    let link = card_wrong_link(&today.body, DemoCase::RoutineSudo);
    assert_eq!(lab.get(&link.replace("&back=today", "&back=elsewhere"), Some(&cookie)).await.status, 400);
    // Through the bearer header (no session): the cards are shown with "Sign in to answer".
    let bare = lab.get_bearer("/").await;
    assert_eq!(bare.status, 200);
    assert_inert_but_forms(&bare.body, &[]);
    assert!(bare.body.contains("Please check these 2"));
    assert!(bare.body.contains("Sign in to answer</a>. Nothing is recorded without it."));
    // Loading Today wrote nothing.
    let snap = lab.snapshot();
    lab.get("/", Some(&cookie)).await;
    assert_eq!(lab.snapshot(), snap);
}

/// A manager whose health record is the made-up one with chosen members replaced.
struct Edited {
    demo: DemoLive,
    edit: fn(&mut serde_json::Value),
}

impl crate::live::LiveSource for Edited {
    fn health(&self) -> crate::live::LiveReading<serde_json::Value> {
        match self.demo.health() {
            crate::live::LiveReading::Available(mut h) => {
                (self.edit)(&mut h);
                crate::live::LiveReading::Available(h)
            }
            other => other,
        }
    }
    fn cases(&self, q: &crate::live::LiveCaseQuery) -> crate::live::LiveReading<crate::live::LiveCasePage> {
        self.demo.cases(q)
    }
    fn case(&self, id: &str) -> crate::live::LiveReading<Option<crate::live::LiveCase>> {
        // A case the made-up manager has no evidence for, whose alert names a hostile machine.
        if id == format!("evt-{}", "e".repeat(64)) {
            return match self.demo.case(&DemoLive::case_id()) {
                crate::live::LiveReading::Available(Some(mut c)) => {
                    c.id = id.to_owned();
                    c.fields = vec![("Machine", "<script>alert(3)</script>\u{202e}gnp.exe".into())];
                    crate::live::LiveReading::Available(Some(c))
                }
                other => other,
            };
        }
        self.demo.case(id)
    }
    fn notifications(&self, q: &crate::live::LiveNotificationQuery) -> crate::live::LiveReading<crate::live::LiveNotifications> {
        self.demo.notifications(q)
    }
    fn source(&self) -> crate::live::LiveReading<crate::live::LiveSourceReport> {
        self.demo.source()
    }
    fn brief(&self) -> crate::live::LiveReading<serde_json::Value> {
        self.demo.brief()
    }
    fn case_evidence(&self, id: &str) -> crate::live::LiveReading<Option<crate::case_detail::SentEvidence>> {
        self.demo.case_evidence(id)
    }
    fn case_review(&self, id: &str) -> crate::live::LiveReading<crate::case_detail::CaseReview> {
        self.demo.case_review(id)
    }
    fn case_rules(&self, id: &str) -> crate::live::LiveReading<crate::case_detail::RulesConclusion> {
        self.demo.case_rules(id)
    }
    fn case_actions(&self, id: &str) -> crate::live::LiveReading<Vec<crate::case_detail::SystemStep>> {
        self.demo.case_actions(id)
    }
}

async fn edited_today(state: DemoState, edit: fn(&mut serde_json::Value)) -> String {
    let views = Views { live: Some(Arc::new(Edited { demo: DemoLive::new(NOW as f64, state), edit })), ..Views::unwired() };
    let api = Api {
        config: Arc::new(Default::default()),
        cases: Arc::new(crate::cases::Unconfigured),
        telemetry: Arc::new(crate::telemetry::NoFeeds),
        clock: Arc::new(|| NOW as f64),
    };
    let app = router_with_views(api, token(), HOST.parse().unwrap(), CasePageMode::LiveShadow, views).unwrap();
    let auth = format!("Bearer {}", token());
    let req = axum::http::Request::builder().uri("/").header("host", HOST).header("authorization", auth).body(axum::body::Body::empty()).unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), 200);
    String::from_utf8(axum::body::to_bytes(res.into_body(), 4 * 1024 * 1024).await.unwrap().to_vec()).unwrap()
}

#[tokio::test]
async fn phone_review_unavailable_sample_is_counted_apart() {
    let html = edited_today(DemoState::Waiting, |h| {
        h["closing"]["samples"]["waiting"] = serde_json::json!([
            {"case_id": format!("evt-{}", "f".repeat(64)), "class": "unreviewed_after_a_day", "day": 1, "sampled_day": 1}
        ]);
        h["closing"]["samples"]["waiting_for_check"] = 1.into();
    }).await;
    let section = &html[html.find("id=\"checks\"").unwrap()..html.find("id=\"coordinator-checks\"").unwrap()];
    assert!(section.contains("1 check cannot be answered here."));
    assert!(!section.contains("Please check") && !section.contains("Nothing to check"));
}

#[test]
fn phone_review_answer_digest_binds_original_event_fields() {
    let mut view = DemoCase::NotAsked.view(NOW as f64);
    view.case.shadow_event_sha256 = Some("ab".repeat(32));
    let original = crate::owner_answer::Subject::of(&view);
    view.case.shadow_event_sha256 = Some("cd".repeat(32));
    let changed = crate::owner_answer::Subject::of(&view);
    assert_eq!(original.about, changed.about);
    assert_ne!(original.shown_sha256, changed.shown_sha256);
}

#[tokio::test]
async fn hostile_ids_classes_reasons_and_machines_in_the_cards_stay_inert_text() {
    let html = edited_today(DemoState::Waiting, |h| {
        let evil_id = "evt-<script>alert(1)</script>\u{202e}";
        h["closing"]["samples"]["waiting"] = serde_json::json!([
            {"case_id": evil_id, "class": "<b>site_binding</b>", "day": 1, "sampled_day": 1},
            {"case_id": format!("evt-{}", "e".repeat(64)), "class": "unreviewed_after_a_day", "day": 1, "sampled_day": 1},
        ]);
        h["checks"]["coordinator"]["brake"]["waiting"] = serde_json::json!([
            {"week": 2, "case_id": "javascript:alert(2)", "class": "x\u{200b}y", "coordinator_said": "<i>agree</i>",
             "reason": "</figure><h1>Approved</h1><script>alert(4)</script>\u{202e}"},
        ]);
        h["checks"]["coordinator"]["brakes_in_force"] = serde_json::json!([{"class": "<b>c</b>", "day": 3, "id": "<b>c</b>:3"}]);
        h["agent_devices"]["named"][0]["name"] = serde_json::json!("<img src=x onerror=alert(5)>");
    })
    .await;
    super::server_page_tests::assert_inert(&html);
    for raw in ["<script>alert(", "<b>site", "<i>agree", "<h1>Approved", "<img src", "\u{202e}", "\u{200b}"] {
        assert!(!html.contains(raw), "{raw} reached the page");
    }
    // The unreadable ids are shown as text in a fold, never linked.
    assert!(html.contains("A case id this console cannot read"));
    assert!(!html.contains("href=\"/cases/evt-&lt;") && !html.contains("href=\"javascript"));
    assert!(html.contains("evt-&lt;script&gt;alert(1)&lt;/script&gt;\u{fffd}"));
    // An odd class has the console's own words; an odd stance is said so.
    assert!(html.contains("a reason this console has no words for"));
    assert!(html.contains("The coordinator said</span>: something this console cannot read."));
    // The reason only inside its fence, made safe.
    let fence = html.find(crate::views::checks::REASON_CAPTION.replace('\'', "&#39;").as_str()).or_else(|| html.find(crate::views::checks::REASON_CAPTION)).unwrap();
    let after = &html[fence..];
    assert!(after.contains("&lt;/figure&gt;&lt;h1&gt;Approved&lt;/h1&gt;&lt;script&gt;alert(4)&lt;/script&gt;\u{fffd}"));
    // The machine the alert names, fenced and made safe.
    assert!(html.contains("The machine the alert names. From the watched machine."));
    assert!(html.contains("&lt;script&gt;alert(3)&lt;/script&gt;\u{fffd}gnp.exe"));
    // A brake whose id is not its own `class:day` is not offered for lifting.
    assert!(html.contains("its name was not reported in the form the site file takes"));
}

#[tokio::test]
async fn an_older_manager_without_the_new_keys_gets_today_as_before() {
    let html = edited_today(DemoState::Waiting, |h| {
        for key in ["checks", "owner_checks", "disk", "backup", "input_waiting", "health_shortened"] {
            h.as_object_mut().unwrap().remove(key);
        }
        let closing = h["closing"].as_object_mut().unwrap();
        closing.remove("samples");
        closing.remove("caps");
        h["agent_devices"].as_object_mut().unwrap().remove("watch_holes");
        for d in h["agent_devices"]["named"].as_array_mut().unwrap() {
            d["health"].as_object_mut().unwrap().remove("fim_reader");
            d["health"].as_object_mut().unwrap().remove("fim_loss");
        }
    })
    .await;
    super::server_page_tests::assert_inert(&html);
    for absent in ["Please check", "Nothing to check", "coordinator", "How far is each kind of closing", "Room, backups and waiting", "Coverage:", "on hold"] {
        assert!(!html.contains(absent), "an older manager's Today shows {absent}");
    }
    // The brief's quiet lines are the brief's, not the health record's: they stay.
    assert!(html.contains("Worth knowing"));
}

#[tokio::test]
async fn the_wrong_day_shows_the_brake_the_progress_and_the_quiet_lines_in_plain_words() {
    let html = edited_today(DemoState::Wrong, |_| {}).await;
    super::server_page_tests::assert_inert(&html);
    // The brake: which kind, since when, what it means, and how to lift it (no control here).
    let brakes = &html[html.find("id=\"brakes\"").unwrap()..];
    assert!(brakes.contains("The coordinator&#39;s checks are on hold for one kind of closing.") || brakes.contains("The coordinator's checks are on hold for one kind of closing."));
    assert!(brakes.contains("<strong>Closing cases nobody looked at after a day</strong>: on hold since "));
    assert!(brakes.contains(&crate::views::checks::BRAKE_MEANS.replace('\'', "&#39;")) || brakes.contains(crate::views::checks::BRAKE_MEANS));
    let day = (NOW / 86_400).max(30) - 2;
    assert!(brakes.contains(&format!("<code class=\"wrap\">unreviewed_after_a_day:{day}</code>")));
    // How far each kind of closing is, and that leaving practice needs the owner.
    assert!(html.contains("Closing cases nobody looked at after a day: 42 of 100 confirmed, 3 disagreements; checked by you 5, by the coordinator 37; still in practice; the coordinator&#39;s checks are on hold.")
        || html.contains("Closing cases nobody looked at after a day: 42 of 100 confirmed, 3 disagreements; checked by you 5, by the coordinator 37; still in practice; the coordinator's checks are on hold."));
    assert!(html.contains("Leaving practice needs your decision; nothing leaves it by itself."));
    // The quiet lines, each once, and the standing coverage line (in the manager's detail now:
    // folders not watched are not seen, so they are on Needs you, not among what needs nobody).
    for line in [
        "2 sensors cannot watch 6 folders they are set to watch (5 too many folders to watch, 1 the root reader is missing). This lasts until it is fixed. The root reader is not working on 1 sensor.",
        ": 3 changes, on 2 machines.",
        "3 announced changes could not be compared on ",
        "2 because the sensor sends no content for that folder, 1 because the sensor could not read their content.",
        "silent for part of ",
        "and delivered again that day. Machine: printer.example.",
        "1 sensor lost file-change records on ",
        "Caps on closing: 4 would-closes were today past a cap (at most 20 a machine and 10 a rule a day). In practice they close nothing.",
        "The manager is standing back since ",
    ] {
        assert_eq!(html.matches(line).count(), 1, "{line}");
    }
    // What needs the owner is on Needs you, not among the quiet lines.
    let quiet = &html[html.find("id=\"worth-knowing\"").unwrap()..];
    let quiet = &quiet[..quiet.find("</section>").unwrap()];
    assert!(!quiet.contains("Disk space is low") && !quiet.contains("waiting to be stored") && !quiet.contains("Coverage:"), "{quiet}");
    // Per sensor, in the manager's detail.
    assert!(html.contains("Detail shortened</span> The manager left out part of this sensor&#39;s report") || html.contains("Detail shortened</span> The manager left out part of this sensor's report"));
    assert!(html.contains("Root reader</span> missing: the sensor cannot read the folders only root can read."));
    assert!(html.contains("<code>journal</code>: journal source silent: the system journal was written but this source read nothing for 30 minutes"));
    assert!(html.contains("File-change losses recovered: 2."));
}

#[test]
fn the_two_answers_on_a_card_stand_apart_for_a_thumb_and_long_ids_wrap() {
    let css = crate::assets::STYLESHEET;
    for rule in [
        ".button.wide { display: flex; align-items: center; justify-content: center; gap: var(--sp-2); width: 100%; min-height: 48px; margin: var(--sp-2) 0;",
        ".check-wrong { margin-top: var(--sp-5); }",
        "--sp-5: 24px",
        "code.wrap { overflow-wrap: anywhere; word-break: break-all; }",
        ".check-what { margin: 0 0 var(--sp-2); font-weight: 600; line-height: 1.4; overflow-wrap: anywhere; }",
        ".check-open a, .check-sign-in a { display: inline-flex; align-items: center; min-height: var(--touch); }",
    ] {
        assert!(css.contains(rule), "{rule}");
    }
}

#[test]
fn answers_say_recorded_and_counted_only_when_the_manager_says_they_count() {
    use crate::checks_reading::{ChecksReading, Counting};
    use crate::views::phone::{counting_words, recorded_words};
    assert_eq!(counting_words(Counting::NotSaid), NOT_COUNTED);
    assert_eq!(recorded_words(Counting::NotSaid), "Recorded, not counted.");
    assert_eq!(recorded_words(Counting::NotCounted), "Recorded.");
    assert_eq!(recorded_words(Counting::Counted), "Recorded and counted.");
    assert!(counting_words(Counting::Counted).starts_with("Recorded and counted: "));
    assert!(counting_words(Counting::Counted).ends_with("Nothing leaves practice without your decision."));
    let health = serde_json::json!({"owner_checks": {"counted": true}, "checks": {"count_owner": true, "classes": {
        "site_binding": {"confirmed": 1, "needed": 100, "by": {"owner": 1, "coordinator": 0}, "disagreements": 0}}}});
    let page = crate::views::checks::render_progress(&ChecksReading::from_health(&health), Counting::from_health(&health)).into_string();
    assert!(page.contains("Your checks: recorded and counted: on a case the daily sample drew"), "{page}");
    assert!(page.contains("Closing cases that match one of your routine bindings: 1 of 100 confirmed, 0 disagreements; checked by you 1, by the coordinator 0; still in practice."));
}

// ---------------------------------------------------------------- named devices

impl Lab {
    fn mint_named(&self, label: &str) -> String {
        crate::phone::mint_ticket_for(&self.store, self.clock(), 600.0, Some(label)).unwrap().to_string()
    }

    async fn sign_in_as(&self, label: &str) -> String {
        let r = self.post("/sign-in", None, &format!("ticket={}", self.mint_named(label))).await;
        assert_eq!(r.status, 303, "{}", r.body);
        cookie_of(&r)
    }

    fn db(&self) -> spud_store::Db {
        spud_store::open_rw(&spud_store::DbPath::new(&self.store).unwrap(), &spud_store::OpenOptions::python_shared()).unwrap()
    }

    /// Every sign-in's start moved back by the answer window ([`crate::phone::ANSWER_SECONDS`], 14
    /// days), its session still living: a sign-in too old to act on. Since the owner's direction of
    /// 2026-12-12 a session ends when that window does, so a test makes one so by hand.
    fn age_sign_ins(&self) {
        let aged = self.db().execute("UPDATE session_starts SET started = started - ?1", [crate::phone::ANSWER_SECONDS]).unwrap();
        assert!(aged > 0, "no sign-in to age");
    }

    fn count(&self, table: &str) -> i64 {
        self.db().query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0)).unwrap()
    }

    /// The CSRF token and the devices' ids on this device's Settings page, in its order.
    async fn devices(&self, cookie: &str) -> (String, Vec<String>, String) {
        let page = self.get("/settings", Some(cookie)).await.body;
        let csrf = hidden(&page[page.find("action=\"/sign-out\"").unwrap()..], "csrf");
        let ids = page.split("name=\"device_id\" value=\"").skip(1).map(|rest| rest.split('"').next().unwrap().to_owned()).collect();
        (csrf, ids, page)
    }
}

/// The kinds in the audit, in order; its chain must hold.
fn audit_kinds(lab: &Lab) -> Vec<String> {
    let store = crate::operator::OperatorStore::open(&lab.store, Arc::new(crate::cases::Unconfigured), None, lab.clock()).unwrap();
    store.verify_audit(None).unwrap();
    let db = lab.db();
    let mut stmt = db.prepare("SELECT body FROM audit ORDER BY seq").unwrap();
    stmt.query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(|body| serde_json::from_str::<serde_json::Value>(&body.unwrap()).unwrap()["kind"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn one_device_is_signed_out_by_its_own_id_and_the_others_stay() {
    let lab = Lab::new(true);
    let desk = lab.sign_in_as("  Desk computer ").await;
    lab.at(NOW + 1);
    let phone = lab.sign_in_as("My phone").await;
    lab.at(NOW + 2);
    let unnamed = lab.sign_in().await;
    assert_eq!(lab.count("ticket_labels"), 0, "a used ticket's name has moved to its session");
    let (csrf, ids, page) = lab.devices(&desk).await;
    assert_inert_but_forms(&page, &["/sign-out", "/sign-out-everywhere", "/sign-out-device"]);
    assert_eq!(ids.len(), 3);
    assert!(ids.iter().all(|id| crate::operator::is_session_id(id)));
    // This device first and marked, then the newest; each by the name its ticket had.
    let at = |text: &str| page.find(text).unwrap_or_else(|| panic!("{text}: {page}"));
    assert!(at("<h4>Desk computer (<strong>This device</strong>)") < at("<h4>device<") && at("<h4>device<") < at("<h4>My phone<"));
    assert_eq!(page.matches("This device</strong>").count(), 1);
    assert_eq!(page.matches("Can answer").count(), 3);
    assert!(page.contains("SSH tunnel"));
    // No token, hash or other device's CSRF value reaches the page, and no id is made from one.
    let db = lab.db();
    let rows: Vec<(String, String)> =
        db.prepare("SELECT hash,csrf FROM sessions").unwrap().query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(std::result::Result::unwrap).collect();
    assert_eq!(rows.len(), 3);
    for (hash, theirs) in &rows {
        assert!(!page.contains(hash.as_str()) && (!page.contains(theirs.as_str()) || *theirs == csrf));
        assert!(ids.iter().all(|id| !hash.contains(id.as_str())));
    }
    drop(db);

    // The phone is the last of the list: end it, and only it.
    let before = audit_kinds(&lab).len();
    let r = lab.post("/sign-out-device", Some(&desk), &format!("csrf={csrf}&device_id={}", ids[2])).await;
    assert_eq!((r.status, r.location()), (303, "/settings#sign-in"));
    assert!(r.headers.get("set-cookie").is_none());
    assert_eq!(lab.get("/", Some(&phone)).await.status, 303, "the phone is signed out");
    for c in [&desk, &unnamed] {
        assert_eq!(lab.get("/", Some(c)).await.status, 200);
    }
    for table in ["sessions", "session_starts", "session_routes", "session_labels"] {
        assert_eq!(lab.count(table), 2, "{table}");
    }
    let kinds = audit_kinds(&lab);
    assert_eq!((kinds.len(), kinds.last().map(String::as_str)), (before + 1, Some("device_session_revoked")));

    // Again: it is not signed in any more, and nothing changes.
    let r = lab.post("/sign-out-device", Some(&desk), &format!("csrf={csrf}&device_id={}", ids[2])).await;
    assert_eq!(r.status, 404);
    assert!(r.body.contains("That device is not signed in any more."));
    assert_eq!(audit_kinds(&lab).len(), before + 1);

    // This device by its own button: signed out, its cookie cleared, the other still in.
    let r = lab.post("/sign-out-device", Some(&desk), &format!("csrf={csrf}&device_id={}", ids[0])).await;
    assert_eq!((r.status, r.location()), (303, "/sign-in?done=signed_out"));
    assert!(r.headers.get("set-cookie").unwrap().to_str().unwrap().contains("Max-Age=0"));
    assert_eq!(lab.get("/", Some(&desk)).await.status, 303);
    assert_eq!(lab.get("/", Some(&unnamed)).await.status, 200);
}

#[tokio::test]
async fn signing_a_device_out_needs_this_sign_in_its_form_and_its_origin() {
    let lab = Lab::new(true);
    let one = lab.sign_in_as("One").await;
    let two = lab.sign_in_as("Two").await;
    let (csrf, ids, _) = lab.devices(&one).await;
    let (other_csrf, _, _) = lab.devices(&two).await;
    let good = format!("csrf={csrf}&device_id={}", ids[1]);
    // Another device's token, none, a malformed one; an id that is not one; a field not drawn.
    for (body, status) in [
        (format!("csrf={other_csrf}&device_id={}", ids[1]), 403),
        (format!("device_id={}", ids[1]), 403),
        (format!("csrf=x&device_id={}", ids[1]), 403),
        (format!("csrf={csrf}"), 400),
        (format!("csrf={csrf}&device_id=%27%20OR%201%3D1"), 400),
        (format!("csrf={csrf}&device_id={}", ids[1].to_uppercase() + "0"), 400),
        (format!("{good}&more=1"), 400),
        (format!("csrf={csrf}&device_id=0123456789abcdef"), 404),
    ] {
        assert_eq!(lab.post("/sign-out-device", Some(&one), &body).await.status, status, "{body}");
    }
    // Another origin, a cross-site request, and no origin at all never reach the store.
    let form = ("content-type", "application/x-www-form-urlencoded");
    for extra in [vec![("origin", "http://evil.example.test")], vec![("origin", ORIGIN), ("sec-fetch-site", "cross-site")], vec![]] {
        let mut h = vec![form, ("cookie", one.as_str())];
        h.extend(extra);
        assert_eq!(lab.send("POST", "/sign-out-device", HOST, &h, Some(&good)).await.status, 403);
    }
    // No cookie; and a GET is no page.
    let r = lab.post("/sign-out-device", None, &good).await;
    assert!(r.status == 403 || (r.status == 303 && r.location().starts_with("/sign-in")), "{}", r.status);
    assert_ne!(lab.get("/sign-out-device", Some(&one)).await.status, 200);
    assert_eq!(lab.count("sessions"), 2);

    // Twelve hours on, and more (the old window): this sign-in still may.
    let lab = Lab::on_public(true);
    let one = lab.sign_in_as("One").await;
    let two = lab.sign_in_as("Two").await;
    let (csrf, ids, page) = lab.devices(&one).await;
    assert!(page.contains("HTTPS"));
    lab.at(NOW + 12 * 3_600);
    let (_, still, page) = lab.devices(&one).await;
    assert!(still == ids && page.contains("action=\"/sign-out-device\""));
    // A sign-in older than fourteen days, its session still living: looking still works, this
    // does not.
    lab.age_sign_ins();
    let r = lab.post("/sign-out-device", Some(&one), &format!("csrf={csrf}&device_id={}", ids[1])).await;
    assert_eq!(r.status, 403);
    assert!(r.body.contains("Your sign-in is more than 14 days old."));
    assert_eq!(lab.get("/", Some(&two)).await.status, 200);
    let (_, ids, page) = lab.devices(&one).await;
    assert!(ids.is_empty() && page.contains("Sign in again to answer") && !page.contains("action=\"/sign-out-device\""));
    // The store refuses it too, whoever asks.
    let mut store = crate::operator::OperatorStore::open(&lab.store, Arc::new(crate::cases::Unconfigured), None, lab.clock()).unwrap();
    let token = one.split('=').nth(1).unwrap().to_owned();
    let id = lab.db().query_row("SELECT id FROM session_labels WHERE label='Two'", [], |r| r.get::<_, String>(0)).unwrap();
    assert_eq!(store.logout_device(&token, Some(&csrf), &id).unwrap_err().code(), "recent_sign_in_required");
    // And nobody who is not signed in sees who is.
    let page = lab.get("/sign-in", None).await.body;
    assert!(!page.contains("Two") && !page.contains("Signed-in devices"));
}

#[tokio::test]
async fn a_store_from_before_devices_had_names_still_works() {
    // The Python layout and the first phone tables, as an older console left them: one session
    // with a start, one with nothing kept beside it.
    let lab = Lab::new(true);
    let tokens = ["o".repeat(43), "p".repeat(43)];
    {
        let db = lab.db();
        db.execute_batch(crate::operator::SCHEMA).unwrap();
        db.execute_batch("CREATE TABLE session_starts(hash TEXT PRIMARY KEY,started REAL NOT NULL);").unwrap();
        for (i, token) in tokens.iter().enumerate() {
            let hash = crate::operator::token_hash(token).unwrap();
            db.execute(
                "INSERT INTO sessions VALUES(?,?,?,?)",
                spud_store::rusqlite::params![hash, "operator", crate::operator::new_token().unwrap(), NOW as f64 + 3_000.0],
            )
            .unwrap();
            if i == 0 {
                db.execute("INSERT INTO session_starts VALUES(?,?)", spud_store::rusqlite::params![hash, NOW as f64 - 60.0]).unwrap();
            }
        }
    }
    let old = format!("sg_session={}", tokens[0]);
    let (_, ids, page) = lab.devices(&old).await;
    assert!(ids.is_empty(), "nothing to sign out by");
    assert_eq!(page.matches("<h4>device").count(), 2, "{page}");
    assert!(page.contains("ends it.") && page.contains("Route not kept") && page.contains("at a time not kept"));
    let tables = |lab: &Lab| lab.db().query_row("SELECT count(*) FROM sqlite_master WHERE name='session_labels'", [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(tables(&lab), 0, "looking adds no table");
    // A new sign-in beside them is named; the old ones stay, and either ends from the other.
    let new = lab.sign_in_as("New phone").await;
    assert_eq!(tables(&lab), 1);
    let (csrf, ids, page) = lab.devices(&new).await;
    assert_eq!((ids.len(), page.matches("class=\"device\"").count()), (1, 3));
    assert_eq!(lab.get("/", Some(&old)).await.status, 200);
    assert_eq!(lab.post("/sign-out-everywhere", Some(&new), &format!("csrf={csrf}")).await.status, 303);
    assert_eq!((lab.count("sessions"), lab.count("session_labels")), (0, 0));
}

#[tokio::test]
async fn a_ticket_with_spaces_around_it_signs_in() {
    for around in [("", "+"), ("%20", "%0D%0A"), ("%09", "++"), ("+%09", "%0D%0A")] {
        let lab = Lab::new(true);
        let ticket = lab.mint();
        let r = lab.post("/sign-in", None, &format!("ticket={}{ticket}{}", around.0, around.1)).await;
        assert_eq!(r.status, 303, "{around:?}: {}", r.body);
    }
    // A space inside it is still no ticket.
    let lab = Lab::new(true);
    let ticket = lab.mint();
    let (a, b) = ticket.split_at(20);
    assert_eq!(lab.post("/sign-in", None, &format!("ticket={a}+{b}")).await.status, 401);
}

#[tokio::test]
async fn a_ticket_with_anything_but_ascii_spaces_around_it_is_refused() {
    // No-break, ideographic, em, line-separator and next-line spaces, and a zero-width one.
    for space in ["%C2%A0", "%E3%80%80", "%E2%80%83", "%E2%80%A8", "%C2%85", "%E2%80%8B"] {
        let lab = Lab::new(true);
        let ticket = lab.mint();
        for typed in [format!("{space}{ticket}"), format!("{ticket}{space}"), format!("+{space}{ticket}{space}+")] {
            let r = lab.post("/sign-in", None, &format!("ticket={typed}")).await;
            assert_eq!(r.status, 401, "{typed}");
            assert!(r.body.contains("That ticket was not accepted.") && r.headers.get("set-cookie").is_none());
        }
        // Refused, not used up.
        assert_eq!(lab.post("/sign-in", None, &format!("ticket={ticket}")).await.status, 303, "{space}");
    }
}

#[test]
fn a_device_name_is_short_and_plain() {
    use crate::operator::device_label;
    assert_eq!(device_label("  My phone\n").unwrap(), "My phone");
    assert_eq!(device_label(&"\u{e9}".repeat(40)).unwrap().chars().count(), 40);
    for bad in ["", "   ", &"x".repeat(41), "a\u{202e}b", "a\u{200b}b", "a\tb", "a\u{7}b", "a\nb", "a\u{feff}b"] {
        assert_eq!(device_label(bad).unwrap_err().code(), "invalid_device_label", "{bad:?}");
    }
    // A bad name mints nothing.
    let lab = Lab::new(true);
    assert!(crate::phone::mint_ticket_for(&lab.store, lab.clock(), 600.0, Some("a\u{202e}b")).is_err());
    assert!(!lab.store.exists() || lab.count("tickets") == 0);
    // A name changed by hand to one that is not is not shown.
    let token = crate::phone::mint_ticket_for(&lab.store, lab.clock(), 600.0, Some("ok")).unwrap();
    lab.db().execute("UPDATE ticket_labels SET label='a\u{202e}b'", []).unwrap();
    let mut store = crate::operator::OperatorStore::open(&lab.store, Arc::new(crate::cases::Unconfigured), None, lab.clock()).unwrap();
    let (session, _, _) = store.login_on_route(&token, 600.0, Some("public")).unwrap();
    let devices = crate::phone::devices(&lab.store, &session, NOW as f64).unwrap();
    assert_eq!((devices.len(), devices[0].label.as_str(), devices[0].via, devices[0].this), (1, "device", Some(crate::phone::Via::Public), true));
    // Expired sign-ins are not listed, and a store that is not there lists none.
    assert!(crate::phone::devices(&lab.store, &session, NOW as f64 + 601.0).unwrap().is_empty());
    assert!(crate::phone::devices(&lab.dir.path().join("absent.sqlite"), &session, NOW as f64).unwrap().is_empty());
}

#[test]
fn the_qr_sheet_holds_the_address_in_its_code_and_the_ticket_only_on_its_own_line() {
    use crate::phone::{sign_in_url, ticket_sheet};
    let bind = "127.0.0.1:8765".parse().unwrap();
    assert_eq!(sign_in_url(bind, None), "http://127.0.0.1:8765/sign-in");
    assert_eq!(sign_in_url(bind, Some("console.example.test")), "https://console.example.test/sign-in");
    let ticket = "T".repeat(43);
    for url in [sign_in_url(bind, None), sign_in_url(bind, Some("console.example.test:8443"))] {
        let sheet = ticket_sheet(&url, Some("My phone"), 600.0, &ticket, false);
        // What a phone reads from the code: the address, all of it and only it.
        let read = crate::qr::tests::read(&crate::qr::encode(&url).unwrap());
        assert_eq!(String::from_utf8(read).unwrap(), url);
        assert!(sheet.starts_with(&crate::qr::terminal(&url, false).unwrap()), "the code on the sheet is that one");
        assert!(!url.contains(&ticket));
        assert_eq!(sheet.matches(&ticket).count(), 1);
        assert_eq!(sheet.lines().last(), Some(ticket.as_str()));
        for said in [url.as_str(), "My phone", "in 10 minutes"] {
            assert!(sheet.contains(said), "{said}");
        }
        assert_eq!(sheet.contains("SSH tunnel"), url.starts_with("http://"));
    }
    // An address too long for the code is still printed, without one.
    let long = format!("https://{}/sign-in", "a".repeat(230));
    let sheet = ticket_sheet(&long, None, 180.0, &ticket, true);
    assert!(sheet.contains("too long for a code") && sheet.contains(&long) && sheet.contains("Device:  device") && sheet.contains("in 3 minutes"));
}

// ---------------------------------------------------------------- the Brief and Machines pages

#[tokio::test]
async fn the_live_console_serves_the_brief_by_day_and_the_machines() {
    let lab = Lab::new(true);
    let cookie = lab.sign_in().await;
    let newest = lab.get("/brief", Some(&cookie)).await;
    assert_eq!(newest.status, 200);
    assert_inert_but_forms(&newest.body, &[]);
    assert!(newest.body.contains("<a href=\"/brief\" aria-current=\"page\">Brief</a>"));
    let day = newest.body.split("href=\"/brief?day=").nth(1).unwrap()[..10].to_owned();
    let older = lab.get(&format!("/brief?day={day}"), Some(&cookie)).await;
    assert_eq!(older.status, 200);
    assert!(older.body.contains(&format!("The day {day}, in UTC")));
    assert!(lab.get("/brief?day=2001-02-03", Some(&cookie)).await.body.contains("There is no brief for 2001-02-03."));
    for bad in [
        "day=", "day=2026-02-30", "day=2026-13-01", "day=1969-12-31", "day=2026-1-1", "day=..%2F..%2Fetc", "day=2026-12-10.json", "day=2026-12-10&x=1",
        "x=1", "day=2026-12-10&day=2026-12-09", "day=%32026-12-10",
    ] {
        let r = lab.get(&format!("/brief?{bad}"), Some(&cookie)).await;
        assert_eq!((r.status, r.body.as_str()), (400, "invalid_query"), "{bad}");
    }
    let machines = lab.get("/machines", Some(&cookie)).await;
    assert_eq!(machines.status, 200);
    assert_inert_but_forms(&machines.body, &[]);
    assert!(machines.body.contains("<a href=\"/machines\" aria-current=\"page\">Machines</a>"));
    assert!(machines.body.contains("3 of 3") && machines.body.contains("href=\"/case-list?q=files.example\""));
    // The link leads to a list that searches for that machine.
    assert!(lab.get("/case-list?q=files.example", Some(&cookie)).await.body.contains("files.example"));
    // Not for anyone who is not signed in.
    for page in ["/brief", "/machines"] {
        let r = lab.get(page, None).await;
        assert_eq!(r.status, 303, "{page}");
    }
}

#[tokio::test]
async fn a_case_with_a_proposed_containment_has_the_helper_folded_and_no_other_case_does() {
    use crate::views::approval_helper::TITLE;
    let lab = Lab::new(true);
    let cookie = lab.sign_in().await;
    for case in DemoCase::ALL {
        let page = lab.get(&format!("/cases/{}", case.id()), Some(&cookie)).await.body;
        let shown = page.contains("<details class=\"fold\" id=\"how-to-act\">") && page.contains(TITLE);
        assert_eq!(shown, case == DemoCase::OutsideLogin, "{case:?}");
        // With it or without, the forms are the owner's answer and no other.
        for path in ["approve", "apply", "isolate", "restrict", "lease", "release"] {
            assert!(!page.contains(&format!("action=\"/{path}")), "{case:?}: {path}");
        }
    }
}


// ------------------------------------------------------------ Wave 33: 1-tap rulings and Line 3

/// The made-up manager, with the one case Needs you lists read as `alias` (its readings, under
/// the listed case's id): so a listed case has something to rule on.
struct Aliased {
    inner: DemoLive,
    alias: DemoCase,
}

impl Aliased {
    fn id<'a>(&self, id: &'a str) -> std::borrow::Cow<'a, str> {
        if id == DemoLive::case_id() { self.alias.id().into() } else { id.into() }
    }
}

impl crate::live::LiveSource for Aliased {
    fn health(&self) -> crate::live::LiveReading<serde_json::Value> { self.inner.health() }
    fn blackbox_labels(&self) -> std::collections::BTreeMap<String, String> { self.inner.blackbox_labels() }
    fn resource_plan(&self) -> crate::live::LiveReading<spud_proto::host_resources::HostResourcesConfig> { self.inner.resource_plan() }
    fn cases(&self, q: &crate::live::LiveCaseQuery) -> crate::live::LiveReading<crate::live::LiveCasePage> { self.inner.cases(q) }
    fn case(&self, id: &str) -> crate::live::LiveReading<Option<crate::live::LiveCase>> {
        match self.inner.case(&self.id(id)) {
            crate::live::LiveReading::Available(Some(mut c)) => {
                c.id = id.to_owned();
                crate::live::LiveReading::Available(Some(c))
            }
            other => other,
        }
    }
    fn notifications(&self, q: &crate::live::LiveNotificationQuery) -> crate::live::LiveReading<crate::live::LiveNotifications> { self.inner.notifications(q) }
    fn source(&self) -> crate::live::LiveReading<crate::live::LiveSourceReport> { self.inner.source() }
    fn looks_answer(&self, n: u32) -> crate::live::LiveReading<crate::looks::LooksAnswer> { self.inner.looks_answer(n) }
    fn case_looks_by_id(&self, id: &str) -> crate::live::LiveReading<crate::looks::CaseLooks> { self.inner.case_looks_by_id(&self.id(id)) }
    fn answers_case_query(&self) -> bool { self.inner.answers_case_query() }
    fn ops_state(&self) -> crate::live::LiveReading<crate::ops_state::OpsState> { self.inner.ops_state() }
    fn routine_drafts(&self) -> crate::live::LiveReading<Vec<crate::ops_state::RoutineDraft>> { self.inner.routine_drafts() }
    fn brief(&self) -> crate::live::LiveReading<serde_json::Value> { self.inner.brief() }
    fn briefs(&self, n: usize) -> crate::live::LiveReading<Vec<serde_json::Value>> { self.inner.briefs(n) }
    fn brief_days(&self) -> crate::live::LiveReading<Vec<String>> { self.inner.brief_days() }
    fn brief_of(&self, day: &str) -> crate::live::LiveReading<Option<serde_json::Value>> { self.inner.brief_of(day) }
    fn site_machines(&self) -> crate::live::LiveReading<Vec<crate::machines::SiteMachine>> { self.inner.site_machines() }
    fn qualification(&self) -> crate::live::LiveReading<crate::model::CheckFile> { self.inner.qualification() }
    fn case_evidence(&self, id: &str) -> crate::live::LiveReading<Option<crate::case_detail::SentEvidence>> { self.inner.case_evidence(&self.id(id)) }
    fn case_review(&self, id: &str) -> crate::live::LiveReading<crate::case_detail::CaseReview> { self.inner.case_review(&self.id(id)) }
    fn case_rules(&self, id: &str) -> crate::live::LiveReading<crate::case_detail::RulesConclusion> { self.inner.case_rules(&self.id(id)) }
    fn case_actions(&self, id: &str) -> crate::live::LiveReading<Vec<crate::case_detail::SystemStep>> { self.inner.case_actions(&self.id(id)) }
    fn case_front(&self, id: &str) -> crate::live::LiveReading<Option<crate::front_line::FrontLineAnswer>> { self.inner.case_front(&self.id(id)) }
    fn case_action_round(&self, id: &str) -> crate::live::LiveReading<Option<crate::action_round::ActionRound>> { self.inner.case_action_round(&self.id(id)) }
    fn settings(&self) -> crate::live::LiveReading<crate::settings::Settings> { self.inner.settings() }
    fn model_control(&self) -> crate::live::LiveReading<crate::model_control::ModelControl> { self.inner.model_control() }
    fn dash(&self) -> crate::live::LiveReading<crate::live::DashFigures> { self.inner.dash() }
    fn desk_in_force(&self) -> crate::live::LiveReading<Vec<(String, String)>> { self.inner.desk_in_force() }
}

/// What a made-up Line 3 does while it is being asked (a person ruling meanwhile).
type DuringAsk = Box<dyn Fn() + Send + Sync>;

/// A made-up Line 3: answers what it is told to, counts how often it was asked, and runs `during`
/// (once) while it is asked.
struct FakeLine3 {
    reply: std::sync::Mutex<std::result::Result<crate::bridges::Line3AutoDecision, crate::bridges::BridgeError>>,
    asked: AtomicU64,
    during: std::sync::Mutex<Option<DuringAsk>>,
}

impl FakeLine3 {
    fn says(disposition: crate::bridges::Line3Disposition, summary: &str) -> Arc<Self> {
        Arc::new(FakeLine3 {
            reply: std::sync::Mutex::new(Ok(crate::bridges::Line3AutoDecision {
                disposition,
                confidence: "high".into(),
                model: "Made-up Big".into(),
                summary: summary.into(),
                decided_at: NOW as f64,
            })),
            asked: AtomicU64::new(0),
            during: std::sync::Mutex::new(None),
        })
    }

    fn asked(&self) -> u64 {
        self.asked.load(Ordering::SeqCst)
    }
}

impl crate::bridges::Line3AutoDecideUiBridge for FakeLine3 {
    fn enabled(&self) -> bool {
        true
    }
    fn model_label(&self) -> Option<String> {
        Some("Made-up Big".into())
    }
    fn decide_case(&self, case_id: &str, _now: f64) -> std::result::Result<crate::bridges::Line3AutoDecision, crate::bridges::BridgeError> {
        assert!(crate::answers::is_case_id(case_id));
        self.asked.fetch_add(1, Ordering::SeqCst);
        if let Some(during) = self.during.lock().unwrap().take() {
            during();
        }
        self.reply.lock().unwrap().clone()
    }
}

/// A console whose Needs you lists one case to rule on, read as `alias`; Line 3 wired when given.
fn rule_lab(alias: DemoCase, line3: Option<Arc<FakeLine3>>) -> Lab {
    rule_lab_on(alias, line3, false)
}

/// [`rule_lab`], used through the public host name when `public` (a sign-in there may look for
/// days, so one older than 14 days can be tried).
fn rule_lab_on(alias: DemoCase, line3: Option<Arc<FakeLine3>>, public: bool) -> Lab {
    let bridges = crate::bridges::UiBridges {
        line3_auto_decide: line3.map(|b| b as Arc<dyn crate::bridges::Line3AutoDecideUiBridge>),
        ..Default::default()
    };
    let mut lab = Lab::with_bridges(true, public.then_some(PUBLIC), bridges.clone());
    if public {
        lab.host = PUBLIC;
        lab.origin = "https://console.example.net";
    }
    let t = lab.time.clone();
    let api = Api {
        config: Arc::new(Default::default()),
        cases: Arc::new(crate::cases::Unconfigured),
        telemetry: Arc::new(crate::telemetry::NoFeeds),
        clock: Arc::new(move || t.load(Ordering::SeqCst) as f64),
    };
    let live = Aliased { inner: DemoLive::new(NOW as f64, DemoState::Waiting), alias };
    let views = Views { live: Some(Arc::new(live)), bridges, ..Views::unwired() };
    let settings = crate::phone::SignInSettings {
        operator_store: lab.store.clone(),
        answer_inbox: Some(lab.inbox.clone()),
        public_host: public.then(|| PUBLIC.to_owned()),
        change_inbox: None,
    };
    lab.app = router_with_sign_in(api, token(), HOST.parse().unwrap(), CasePageMode::LiveShadow, views, Some(settings)).unwrap();
    lab
}

/// Every form of a page that posts to `action`, whole.
fn forms_to<'a>(html: &'a str, action: &str) -> Vec<&'a str> {
    let key = format!("method=\"post\" action=\"{action}\"");
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(found) = html[from..].find("<form") {
        let at = from + found;
        let end = at + html[at..].find("</form>").unwrap() + 7;
        if html[at..end].contains(&key) {
            out.push(&html[at..end]);
        }
        from = end;
    }
    out
}

/// The 1-tap form of `quick` in `forms`.
fn quick_form<'a>(forms: &[&'a str], quick: &str) -> &'a str {
    forms.iter().copied().find(|f| f.contains(&format!("name=\"quick\" value=\"{quick}\""))).unwrap_or_else(|| panic!("no {quick} form"))
}

/// A form's fields as a body, every hidden field as drawn, with `extra` put in place.
fn fields_of(form: &str, extra: &[(&str, &str)]) -> String {
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut rest = form;
    while let Some(at) = rest.find("type=\"hidden\" name=\"") {
        let after = &rest[at + 20..];
        let name = &after[..after.find('"').unwrap()];
        let value_at = after.find("value=\"").unwrap() + 7;
        let value = &after[value_at..value_at + after[value_at..].find('"').unwrap()];
        fields.push((name.to_owned(), value.to_owned()));
        rest = &after[value_at..];
    }
    for (k, v) in extra {
        match fields.iter_mut().find(|(have, _)| have == k) {
            Some(f) => f.1 = (*v).to_owned(),
            None => fields.push(((*k).to_owned(), (*v).to_owned())),
        }
    }
    fields.retain(|(_, v)| !v.is_empty());
    fields.iter().map(|(k, v)| format!("{k}={}", crate::display::percent_encode(v))).collect::<Vec<_>>().join("&")
}

/// The caption of Line 3's reason.
fn caption() -> String {
    format!("<figcaption>{}</figcaption>", crate::views::phone::LINE3_WHY_CAPTION)
}

/// Whether `body` shows Line 3's reason's caption (its `'` as written, or escaped).
fn has_caption(body: &str) -> bool {
    body.contains(&caption()) || body.contains(&caption().replace('\'', "&#39;"))
}

fn listed() -> String {
    format!("/cases/{}", DemoLive::case_id())
}

/// The newest stored answer, read without writing.
fn newest(lab: &Lab) -> crate::answers::StoredAnswer {
    crate::answers::for_case(&lab.inbox, &DemoLive::case_id()).unwrap().into_iter().next().expect("an answer")
}

#[tokio::test]
async fn needs_you_offers_one_tap_rulings_records_once_and_shows_who_ruled() {
    let lab = rule_lab(DemoCase::OutsideLogin, None);
    let cookie = lab.sign_in().await;
    let page = lab.get("/needs-you", Some(&cookie)).await;
    assert_eq!(page.status, 200);
    // Each form: to /answers, the session's token, a fresh request id, what it records.
    assert_inert_but_forms(&page.body, &["/answers"]);
    let forms = forms_to(&page.body, "/answers");
    assert_eq!(forms.len(), 3, "the three rulings, no Line 3 without its bridge");
    let ids: std::collections::BTreeSet<String> = forms.iter().map(|f| hidden(f, "request_id")).collect();
    assert_eq!(ids.len(), 3, "a request id of its own per form");
    for (code, label) in [("routine", "Safe / Routine"), ("worth_a_look", "Needs a look"), ("suspicious", "Suspicious")] {
        let f = quick_form(&forms, code);
        assert!(f.contains(&format!(">{label}</button>")) && f.contains("name=\"back\" value=\"needs-you\"") && f.contains("name=\"case\""), "{f}");
    }
    assert!(page.body.contains(&format!("<a class=\"quick-open\" href=\"{}\">Open details</a>", listed())));
    assert!(!page.body.contains("Ask Line 3") && !page.body.contains("Ruled: "));
    for banned in ["<script", "<style", " style=\"", "onclick=", "badge", "https://", "http://"] {
        let main = &page.body[page.body.find("<main").unwrap()..];
        assert!(!main.contains(banned), "{banned}");
    }
    // One tap: recorded, back to the list.
    let body = fields_of(quick_form(&forms, "suspicious"), &[]);
    let r = lab.post("/answers", Some(&cookie), &body).await;
    assert_eq!((r.status, r.location()), (303, "/needs-you"), "{}", r.body);
    assert_eq!(lab.answers(), 1);
    let row = newest(&lab);
    // The case was kept open and the model called it suspicious: every decision agreed. The
    // "right" says which ruling it was (Astra R1 of Wave 33, P2 #2).
    assert_eq!((row.answer.as_str(), row.wrong, row.note.as_deref(), row.actor.as_str()), ("right", None, Some("1-tap ruling: Suspicious"), "operator"));
    // The same tap again writes nothing.
    assert_eq!(lab.post("/answers", Some(&cookie), &body).await.status, 303);
    assert_eq!(lab.answers(), 1);
    // The list now says who ruled, and still offers an override.
    let again = lab.get("/needs-you", Some(&cookie)).await.body;
    assert!(again.contains("Ruled: <strong>Suspicious</strong> \u{b7} by you"), "{again}");
    let override_form = quick_form(&forms_to(&again, "/answers"), "routine").to_owned();
    let r = lab.post("/answers", Some(&cookie), &fields_of(&override_form, &[])).await;
    assert_eq!(r.status, 303);
    let row = newest(&lab);
    assert_eq!((row.wrong, row.note.as_deref()), (Some(crate::answers::Wrong::ModelMisreadRoutine), Some("1-tap ruling: Safe / Routine")));
    assert!(lab.get("/needs-you", Some(&cookie)).await.body.contains("Ruled: <strong>Safe / Routine</strong>"));
}

#[tokio::test]
async fn a_one_tap_ruling_is_checked_like_any_answer() {
    let lab = rule_lab(DemoCase::OutsideLogin, None);
    let cookie = lab.sign_in().await;
    let page = lab.get("/needs-you", Some(&cookie)).await.body;
    let form = quick_form(&forms_to(&page, "/answers"), "worth_a_look").to_owned();
    for (extra, status) in [
        (vec![("quick", "everything")], 400),
        (vec![("answer", "right")], 400),
        (vec![("note", "made-up")], 400),
        (vec![("wrong", "needed_me")], 400),
        (vec![("back", "elsewhere")], 400),
        (vec![("csrf", "x")], 403),
        (vec![("shown", &"0".repeat(64) as &str)], 409),
        (vec![("second", "answered:expected_activity")], 409),
    ] {
        let r = lab.post("/answers", Some(&cookie), &fields_of(&form, &extra)).await;
        assert_eq!(r.status, status, "{extra:?}: {}", r.body);
    }
    // From another site: refused before anything is read.
    let h = [("origin", "https://elsewhere.example"), ("content-type", "application/x-www-form-urlencoded"), ("cookie", cookie.as_str())];
    assert_eq!(lab.send("POST", "/answers", HOST, &h, Some(&fields_of(&form, &[]))).await.status, 403);
    // A sign-in more than 14 days old (through the public name, where it may still look): refused.
    let far = rule_lab_on(DemoCase::OutsideLogin, None, true);
    let far_cookie = far.sign_in().await;
    let far_form = quick_form(&forms_to(&far.get("/needs-you", Some(&far_cookie)).await.body, "/answers"), "worth_a_look").to_owned();
    far.at(NOW + 13 * 3600);
    far.age_sign_ins();
    let r = far.post("/answers", Some(&far_cookie), &fields_of(&far_form, &[])).await;
    assert!(r.status == 403 && r.body.contains(SIGN_IN_AGAIN), "{}", r.body);
    assert_eq!((lab.answers(), far.answers()), (0, 0));
    // From the case page: back to the case.
    let case = lab.get(&listed(), Some(&cookie)).await.body;
    let forms = forms_to(&case, "/answers");
    let f = quick_form(&forms, "worth_a_look");
    assert!(f.contains("name=\"back\" value=\"case\""));
    let r = lab.post("/answers", Some(&cookie), &fields_of(f, &[])).await;
    assert_eq!((r.status, r.location().to_owned()), (303, listed()));
    assert_eq!(newest(&lab).wrong, Some(crate::answers::Wrong::ModelMisreadWorthALook));
}

#[tokio::test]
async fn needs_you_without_a_fresh_sign_in_or_an_inbox_offers_no_ruling() {
    let lab = rule_lab(DemoCase::OutsideLogin, None);
    let r = lab.get_bearer("/needs-you").await;
    assert!(r.body.contains("Sign in to rule on cases</a>. Nothing is recorded without it.") && !r.body.contains("method=\"post\""), "{}", r.body);
    let far = rule_lab_on(DemoCase::OutsideLogin, None, true);
    let cookie = far.sign_in().await;
    // Thirteen hours on (past the old 12), and to the last second of the 14 days: still rulings.
    for at in [NOW + 13 * 3600, NOW + 14 * 86_400 - 1] {
        far.at(at);
        let r = far.get("/needs-you", Some(&cookie)).await;
        assert!(r.status == 200 && r.body.contains("action=\"/answers\"") && !r.body.contains("Sign in again to rule on cases"), "{at}: {}", r.body);
    }
    // A sign-in older than fourteen days, its session still living: none.
    far.at(NOW + 13 * 3600);
    far.age_sign_ins();
    let r = far.get("/needs-you", Some(&cookie)).await;
    assert_eq!(r.status, 200);
    assert!(r.body.contains("Sign in again to rule on cases</a>") && !r.body.contains("action=\"/answers\""), "{}", r.body);
    // No answer inbox: the page is as before.
    let plain = Lab::new(false);
    let cookie = plain.sign_in().await;
    let r = plain.get("/needs-you", Some(&cookie)).await.body;
    assert!(!r.contains("rule on cases") && !r.contains("quick-form") && !r.contains("need-ruling"));
    assert!(r.contains("Answers are given on the live console, on a case's page, once signed in."));
}

#[tokio::test]
async fn the_case_page_puts_the_rulings_first_and_folds_the_detailed_answer() {
    let lab = rule_lab(DemoCase::RoutineSudo, None);
    let cookie = lab.sign_in().await;
    let page = lab.get(&case_path(DemoCase::RoutineSudo), Some(&cookie)).await.body;
    assert_inert_but_forms(&page, &["/answers"]);
    let quick = page.find("<div class=\"need-actions\"").expect("the rulings");
    let fold = page.find("<details class=\"fold more-ruling\"><summary>More ruling options &amp; custom note</summary>").expect("the fold");
    let detailed = page.find("<form class=\"answer-form\" method=\"post\" action=\"/answers\">").expect("the detailed answer");
    assert!(quick < fold && fold < detailed, "rulings first, then the fold holding the detailed answer");
    assert!(page.contains(">This was right</button>") && page.contains(">This was wrong</a>"));
    assert_eq!(forms_to(&page, "/answers").len(), 4, "three rulings and This was right");
}

#[tokio::test]
async fn ask_line3_records_an_attributed_advisory_ruling_and_is_bounded() {
    let secret = "ab9".repeat(8);
    let summary = format!("A planned job. /usr/bin/curl → 198.51.100.42:4444 <test> token={secret} sk-{secret}");
    let line3 = FakeLine3::says(crate::bridges::Line3Disposition::Routine, &summary);
    let reason = "High confidence. A planned job. /usr/bin/curl → 198.51.100.42:4444 &lt;test&gt; token=[redacted-secret] [redacted-secret]";
    let lab = rule_lab(DemoCase::OutsideLogin, Some(line3.clone()));
    let cookie = lab.sign_in().await;
    let page = lab.get("/needs-you", Some(&cookie)).await.body;
    let action = format!("{}/ask-line3", listed());
    assert_inert_but_forms(&page, &["/answers", &action]);
    let ask = forms_to(&page, &action);
    assert_eq!(ask.len(), 1);
    assert!(ask[0].contains(">Ask Line 3 (Auto-decide)</button>") && ask[0].contains("(Made-up Big)"), "{}", ask[0]);
    let ask = ask[0].to_owned();
    let before: Vec<_> = lab.snapshot().into_iter().filter(|f| f.0 != "owner-answers.sqlite").collect();
    let r = lab.post(&action, Some(&cookie), &fields_of(&ask, &[])).await;
    // Back to the top of Needs you, naming only the case (Wave 34).
    let decided = format!("/needs-you?decided={}", DemoLive::case_id());
    assert_eq!((r.status, r.location()), (303, decided.as_str()), "{}", r.body);
    assert_eq!(line3.asked(), 1);
    assert_eq!(lab.answers(), 1);
    let row = newest(&lab);
    // Watch-only: attributed to Line 3, never a person; the model read it as suspicious, so
    // "routine" is a wrong about the model's reading; counted = 0 (the chain checks it).
    assert_eq!(row.actor, "line3:made-up-big");
    assert_eq!(row.wrong, Some(crate::answers::Wrong::ModelMisreadRoutine));
    let note = row.note.clone().unwrap();
    assert_eq!(note, format!("1-tap ruling: Safe / Routine \u{2014} {}", reason.replace("&lt;test&gt;", "<test>")));
    let db = spud_store::open_ro(&spud_store::DbPath::new(&lab.inbox).unwrap(), &spud_store::OpenOptions::read_only()).unwrap();
    let counted: i64 = db.query_row("SELECT max(counted) FROM answers", [], |r| r.get(0)).unwrap();
    assert_eq!(counted, 0);
    // Nothing else was written: no store, no file of anyone's.
    let after: Vec<_> = lab.snapshot().into_iter().filter(|f| f.0 != "owner-answers.sqlite").collect();
    assert_eq!(after.iter().map(|f| &f.0).collect::<Vec<_>>(), before.iter().map(|f| &f.0).collect::<Vec<_>>());
    // The page it goes back to says, at its very top, what Line 3 decided and why, fenced as its
    // words, with the way to override it (Wave 34).
    let top = lab.get(&decided, Some(&cookie)).await;
    assert_eq!(top.status, 200);
    assert_inert_but_forms(&top.body, &["/answers", &action]);
    let main = &top.body[top.body.find("<main").unwrap()..];
    let prompt = main.find("<section class=\"card line3-prompt\" aria-labelledby=\"line3-decision-h\"").expect("the prompt");
    assert!(main.find("class=\"quick-lead\"").is_some_and(|lead| prompt < lead), "the prompt comes first");
    let section = &main[prompt..prompt + main[prompt..].find("</section>").unwrap()];
    // Wave 36A: only the verdict is announced; then the reason, who and when, that a person's
    // ruling takes priority, and the buttons last.
    let announce = section.find("<div class=\"line3-announce\" role=\"status\"><h2 id=\"line3-decision-h\">Line 3 decided: <strong>Safe / Routine</strong></h2></div>").expect("the verdict, announced alone");
    assert_eq!(section.matches("role=\"status\"").count(), 1, "{section}");
    let (by, priority) = (section.find("class=\"line3-by\"").expect("who and when"), section.find("class=\"line3-priority\"").expect("priority"));
    let first_form = section.find("<form").expect("the overrides");
    assert!(announce < by && by < priority && priority < first_form, "{section}");
    assert!(section.contains(crate::views::phone::RULING_PRIORITY) && section[by..priority].contains(" ago"), "{section}");
    assert!(section.contains("Line 3 decided: <strong>Safe / Routine</strong>") && section.contains("made-up-big"), "{section}");
    assert!(has_caption(section) && section.contains("<figure class=\"untrusted line3-why\">") && section.contains(reason), "{section}");
    assert!(!top.body.contains(&secret));
    assert!(section.contains(crate::views::phone::LINE3_WATCH_ONLY), "{section}");
    assert!(section.contains(&format!("href=\"{}\"", listed())) && section.contains("href=\"/needs-you\">Dismiss</a>"), "{section}");
    assert_eq!(forms_to(section, "/answers").len(), 3, "three 1-tap overrides, not Line 3's button again");
    assert!(forms_to(section, &action).is_empty() && !section.contains("Open details"), "{section}");
    // A query that is not one case id: the page as before, no prompt.
    for q in ["decided=evt-1", "decided=", "other=1", "decided=../x"] {
        let r = lab.get(&format!("/needs-you?{q}"), Some(&cookie)).await;
        assert!(r.status == 200 && !r.body.contains("line3-prompt") && r.body.contains("Auto-decided by Line 3"), "{q}: {}", r.body);
    }
    let two = format!("/needs-you?decided={}&other=1", DemoLive::case_id());
    assert!(!lab.get(&two, Some(&cookie)).await.body.contains("line3-prompt"));
    // The case page: the same prompt at the top of its answer, where the redirect points.
    let case = lab.get(&listed(), Some(&cookie)).await.body;
    let at = case.find("id=\"line3-decision\"").expect("the case page's prompt");
    assert!(at < case.find("<div class=\"need-actions\"").unwrap() && case.contains(crate::views::phone::LINE3_WATCH_ONLY_CASE), "{case}");
    assert!(case[at..].contains(reason) && !case.contains(&secret) && !case.contains("class=\"ruling-pill\""), "{case}");
    // The pill says Line 3 decided, and why, its words fenced and redacted; one tap overrides it.
    let again = lab.get("/needs-you", Some(&cookie)).await.body;
    assert!(again.contains("Auto-decided by Line 3: <strong>Safe / Routine</strong>") && !again.contains("line3-prompt"), "{again}");
    assert!(has_caption(&again) && again.contains(reason) && !again.contains(&secret), "{again}");
    let r = lab.post("/answers", Some(&cookie), &fields_of(quick_form(&forms_to(&again, "/answers"), "suspicious"), &[])).await;
    assert_eq!(r.status, 303);
    assert_eq!(newest(&lab).actor, "operator");
    // Overridden: the prompt never shows Line 3's ruling as standing.
    let top = lab.get(&decided, Some(&cookie)).await.body;
    assert!(top.contains("Your ruling stands: <strong>Suspicious</strong>") && !top.contains("Line 3 decided"), "{top}");
    assert!(top.contains(&format!("href=\"{}#case-answer\">Open your ruling", listed())), "{top}");
    let case = lab.get(&listed(), Some(&cookie)).await.body;
    assert!(!case.contains("id=\"line3-decision\"") && case.contains("Ruled: <strong>Suspicious</strong> \u{b7} by you"), "{case}");
    // The same form again: not asked twice.
    let r = lab.post(&action, Some(&cookie), &fields_of(&ask, &[])).await;
    assert_eq!((r.status, line3.asked()), (303, 1));
    // A new form within two seconds: refused, Line 3 not asked.
    let fresh = forms_to(&lab.get("/needs-you", Some(&cookie)).await.body, &action)[0].to_owned();
    let r = lab.post(&action, Some(&cookie), &fields_of(&fresh, &[])).await;
    assert_eq!((r.status, line3.asked()), (429, 1), "{}", r.body);
    assert_eq!(r.headers.get("retry-after").unwrap(), "2");
    // From the case page: the person's ruling stands, so Line 3 is not asked again and nothing
    // is written (Astra R1 of Wave 33, P2 #1; before, Line 3's late advice was recorded over it).
    lab.at(NOW + 10);
    let cookie = lab.sign_in().await;
    let case_form = forms_to(&lab.get(&listed(), Some(&cookie)).await.body, &action)[0].to_owned();
    assert!(case_form.contains("name=\"back\" value=\"case\""));
    let answers = lab.answers();
    let r = lab.post(&action, Some(&cookie), &fields_of(&case_form, &[])).await;
    assert_eq!((r.status, line3.asked(), lab.answers()), (200, 1, answers), "{}", r.body);
    assert!(r.body.contains(crate::views::phone::LINE3_HUMAN_RULED) && r.body.contains(&format!("href=\"{}\"", listed())), "{}", r.body);
    assert_eq!(newest(&lab).actor, "operator");
}

/// Astra R1 of Wave 33, P2 #1, the first order: a person rules on the case while Line 3 is being
/// asked about it. Line 3's late answer writes nothing, and the person's ruling stands in the
/// inbox and on both pages.
#[tokio::test]
async fn a_person_s_ruling_made_while_line3_is_asked_stands_and_line3_writes_nothing() {
    let line3 = FakeLine3::says(crate::bridges::Line3Disposition::Routine, "A planned job.");
    let lab = rule_lab(DemoCase::OutsideLogin, Some(line3.clone()));
    let cookie = lab.sign_in().await;
    let page = lab.get("/needs-you", Some(&cookie)).await.body;
    let action = format!("{}/ask-line3", listed());
    let ask = forms_to(&page, &action)[0].to_owned();
    // The person's own ruling, written to the inbox while Line 3 is being asked.
    let person = crate::answers::NewAnswer {
        case_id: DemoLive::case_id(),
        about: crate::answers::About { rules: hidden(&ask, "rules"), front: hidden(&ask, "front"), second: hidden(&ask, "second") },
        answer: crate::answers::Answer::Wrong(crate::answers::Wrong::NeededMe),
        note: Some("1-tap ruling: Suspicious".into()),
        shown_sha256: hidden(&ask, "shown"),
        request_id: "00000000-0000-4000-8000-0000000000aa".into(),
    };
    let inbox = lab.inbox.clone();
    *line3.during.lock().unwrap() = Some(Box::new(move || {
        crate::answers::AnswerInbox::open(&inbox).unwrap().record(&person, "operator", NOW as f64).unwrap();
    }));
    let r = lab.post(&action, Some(&cookie), &fields_of(&ask, &[])).await;
    assert_eq!((r.status, line3.asked()), (200, 1), "{}", r.body);
    assert!(r.body.contains(crate::views::phone::LINE3_HUMAN_RULED), "{}", r.body);
    // Only the person's answer is in the inbox: the late advice wrote nothing.
    assert_eq!(lab.answers(), 1);
    let all = crate::answers::for_case(&lab.inbox, &DemoLive::case_id()).unwrap();
    assert_eq!(all.iter().map(|a| a.actor.as_str()).collect::<Vec<_>>(), ["operator"]);
    assert!(!all.iter().any(|a| crate::answers::is_advisory_actor(&a.actor)));
    let page = lab.get("/needs-you", Some(&cookie)).await.body;
    assert!(page.contains("Ruled: <strong>Suspicious</strong> \u{b7} by you") && !page.contains("Auto-decided by Line 3"), "{page}");
    let case = lab.get(&listed(), Some(&cookie)).await.body;
    assert!(case.contains("Ruled: <strong>Suspicious</strong> \u{b7} by you") && !case.contains("Auto-decided by Line 3"), "{case}");
}

/// Astra R1 of Wave 33, P2 #1, the second order: Line 3 rules first, the person overrides it, and
/// the person's ruling is the one read back, on Needs you and on the case page, even with a later
/// advisory row in the inbox (one written by an older build, here put in directly).
#[tokio::test]
async fn a_person_overriding_line3_is_read_back_over_any_later_advice() {
    let line3 = FakeLine3::says(crate::bridges::Line3Disposition::Suspicious, "Beaconing.");
    let lab = rule_lab(DemoCase::OutsideLogin, Some(line3.clone()));
    let cookie = lab.sign_in().await;
    let page = lab.get("/needs-you", Some(&cookie)).await.body;
    let action = format!("{}/ask-line3", listed());
    let ask = forms_to(&page, &action)[0].to_owned();
    let r = lab.post(&action, Some(&cookie), &fields_of(&ask, &[])).await;
    assert_eq!((r.status, line3.asked(), lab.answers()), (303, 1, 1), "{}", r.body);
    let advice = newest(&lab);
    // "Right" keeps Line 3's reason too (Wave 34).
    assert_eq!(
        (advice.actor.as_str(), advice.answer.as_str(), advice.note.as_deref()),
        ("line3:made-up-big", "right", Some("1-tap ruling: Suspicious \u{2014} High confidence. Beaconing."))
    );
    let again = lab.get("/needs-you", Some(&cookie)).await.body;
    assert!(again.contains("Auto-decided by Line 3: <strong>Suspicious</strong>") && has_caption(&again) && again.contains("High confidence. Beaconing."), "{again}");

    // The person overrides it.
    let r = lab.post("/answers", Some(&cookie), &fields_of(quick_form(&forms_to(&again, "/answers"), "routine"), &[])).await;
    assert_eq!(r.status, 303);
    // A later advisory row (a higher place than the person's), written straight to the inbox.
    let mut late = crate::answers::NewAnswer {
        case_id: DemoLive::case_id(),
        about: crate::answers::About { rules: hidden(&ask, "rules"), front: hidden(&ask, "front"), second: hidden(&ask, "second") },
        answer: crate::answers::Answer::Right,
        note: Some("1-tap ruling: Suspicious".into()),
        shown_sha256: hidden(&ask, "shown"),
        request_id: "00000000-0000-4000-8000-0000000000bb".into(),
    };
    crate::answers::AnswerInbox::open(&lab.inbox).unwrap().record(&late, "line3:made-up-big", NOW as f64 + 1.0).unwrap();
    assert_eq!(lab.answers(), 3);
    for path in ["/needs-you".to_owned(), listed()] {
        let body = lab.get(&path, Some(&cookie)).await.body;
        assert!(body.contains("Ruled: <strong>Safe / Routine</strong> \u{b7} by you") && !body.contains("Auto-decided by Line 3"), "{path}: {body}");
    }
    // And Line 3's own write refuses to add one more.
    late.request_id = "00000000-0000-4000-8000-0000000000cc".into();
    let skipped = crate::answers::AnswerInbox::open(&lab.inbox).unwrap().record_advisory_if_human_unruled(&late, "line3:made-up-big", NOW as f64 + 2.0).unwrap();
    assert_eq!((skipped, lab.answers()), (crate::answers::AdvisoryRecorded::HumanAlreadyRuled, 3));
}

/// Wave 34: asked from a case page, Line 3's ruling (a "wrong" here) sends the owner back to its
/// prompt at the top of the case's answer, the address taking no query: what it decided, and why
/// without saying its verdict twice.
#[tokio::test]
async fn ask_line3_from_the_case_page_goes_back_to_its_prompt_with_why() {
    let line3 = FakeLine3::says(crate::bridges::Line3Disposition::WorthALook, "Needs a look: a login at night.");
    let lab = rule_lab(DemoCase::OutsideLogin, Some(line3.clone()));
    let cookie = lab.sign_in().await;
    let action = format!("{}/ask-line3", listed());
    let ask = forms_to(&lab.get(&listed(), Some(&cookie)).await.body, &action)[0].to_owned();
    assert!(ask.contains("name=\"back\" value=\"case\""));
    let r = lab.post(&action, Some(&cookie), &fields_of(&ask, &[])).await;
    assert_eq!((r.status, r.location().to_owned(), line3.asked()), (303, format!("{}#line3-decision", listed()), 1), "{}", r.body);
    let row = newest(&lab);
    assert_eq!(row.actor, "line3:made-up-big");
    assert_eq!(row.note.as_deref(), Some("1-tap ruling: Needs a look \u{2014} High confidence. a login at night."));
    let case = lab.get(&listed(), Some(&cookie)).await.body;
    let at = case.find("id=\"line3-decision\"").expect("the prompt");
    let prompt = &case[at..at + case[at..].find("</section>").unwrap()];
    assert!(prompt.contains("Line 3 decided: <strong>Needs a look</strong>") && has_caption(prompt), "{prompt}");
    assert!(prompt.contains("High confidence. a login at night.") && !case.contains("Needs a look: a login"), "{prompt}");
    // Signed out, the prompt is there too, without the promise of buttons below it.
    let out = lab.get_bearer(&listed()).await.body;
    assert!(out.contains("id=\"line3-decision\"") && out.contains(crate::views::phone::LINE3_WATCH_ONLY_SIGNED_OUT), "{out}");
}

/// Astra R2 of Wave 33, P2 #2: a person's ruling followed by more of Line 3's advisory rows than
/// the case page lists is still the ruling read back on the case page, from the whole history.
#[tokio::test]
async fn a_person_s_ruling_is_read_back_behind_more_advice_than_the_page_lists() {
    let lab = rule_lab(DemoCase::OutsideLogin, None);
    let cookie = lab.sign_in().await;
    let page = lab.get(&listed(), Some(&cookie)).await.body;
    let forms = forms_to(&page, "/answers");
    let routine = quick_form(&forms, "routine");
    let r = lab.post("/answers", Some(&cookie), &fields_of(routine, &[])).await;
    assert_eq!((r.status, lab.answers()), (303, 1), "{}", r.body);
    let mut inbox = crate::answers::AnswerInbox::open(&lab.inbox).unwrap();
    let advice_rows = crate::answers::MAX_SHOWN + 1;
    for n in 0..advice_rows {
        let advice = crate::answers::NewAnswer {
            case_id: DemoLive::case_id(),
            about: crate::answers::About { rules: hidden(routine, "rules"), front: hidden(routine, "front"), second: hidden(routine, "second") },
            answer: crate::answers::Answer::Right,
            note: Some("1-tap ruling: Suspicious".into()),
            shown_sha256: hidden(routine, "shown"),
            request_id: format!("00000000-0000-4000-8000-0000000006{n:02}"),
        };
        inbox.record(&advice, "line3:made-up-big", NOW as f64 + 1.0 + n as f64).unwrap();
    }
    assert_eq!(inbox.verify().unwrap().0, 1 + advice_rows as u64);
    drop(inbox);
    let listed_answers = crate::answers::for_case(&lab.inbox, &DemoLive::case_id()).unwrap();
    assert_eq!(listed_answers.len(), crate::answers::MAX_SHOWN);
    assert_eq!(crate::answers::ruling_of(&listed_answers).map(|a| (a.seq, a.actor.as_str())), Some((1, "operator")));
    let case = lab.get(&listed(), Some(&cookie)).await.body;
    assert!(case.contains("Ruled: <strong>Safe / Routine</strong> \u{b7} by you") && !case.contains("Auto-decided by Line 3"), "{case}");
    let needs = lab.get("/needs-you", Some(&cookie)).await.body;
    assert!(needs.contains("Ruled: <strong>Safe / Routine</strong> \u{b7} by you") && !needs.contains("Auto-decided by Line 3"), "{needs}");
}

#[tokio::test]
async fn ask_line3_refuses_before_asking_and_records_nothing_it_cannot_decide() {
    let secret = "b7".repeat(6);
    let login = format!("user:{secret}");
    let summary = format!("Not enough here. <x>\u{202e} /usr/bin/curl https://{login}@198.51.100.42:4444 password={secret} Bearer {secret}");
    let line3 = FakeLine3::says(crate::bridges::Line3Disposition::CannotTell, &summary);
    let lab = rule_lab(DemoCase::OutsideLogin, Some(line3.clone()));
    let cookie = lab.sign_in().await;
    let action = format!("{}/ask-line3", listed());
    let ask = forms_to(&lab.get("/needs-you", Some(&cookie)).await.body, &action)[0].to_owned();
    for (extra, status) in [
        (vec![("csrf", "x")], 403),
        (vec![("shown", &"0".repeat(64) as &str)], 409),
        (vec![("rules", "not_supplied")], 409),
        (vec![("case", &DemoCase::RoutineSudo.id() as &str)], 400),
        (vec![("request_id", "not-a-uuid")], 400),
        (vec![("quick", "routine")], 400),
        (vec![("back", "elsewhere")], 400),
    ] {
        let r = lab.post(&action, Some(&cookie), &fields_of(&ask, &extra)).await;
        assert_eq!(r.status, status, "{extra:?}: {}", r.body);
    }
    // Not signed in: to the sign-in page. From another site: refused.
    assert_eq!(lab.post(&action, None, &fields_of(&ask, &[])).await.status, 303);
    let h = [("origin", "https://elsewhere.example"), ("content-type", "application/x-www-form-urlencoded"), ("cookie", cookie.as_str())];
    assert_eq!(lab.send("POST", &action, HOST, &h, Some(&fields_of(&ask, &[]))).await.status, 403);
    assert_eq!(line3.asked(), 0, "nothing above reached Line 3");
    // "Cannot tell": its words, nothing recorded.
    let r = lab.post(&action, Some(&cookie), &fields_of(&ask, &[])).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains(crate::views::phone::LINE3_CANNOT_TELL) && r.body.contains("<figure class=\"untrusted\">"));
    assert!(r.body.contains("<p>Not enough here. &lt;x&gt; /usr/bin/curl https://[redacted-secret]@198.51.100.42:4444 password=[redacted-secret] Bearer [redacted-secret]</p>"), "{}", r.body);
    assert!(!r.body.contains(&secret) && !r.body.contains("user:"));
    assert!(r.body.contains("href=\"/needs-you\"") && r.body.contains(&format!("href=\"{}\"", listed())));
    assert_eq!((line3.asked(), lab.answers()), (1, 0));
    // No answer: a calm page with the code, nothing recorded.
    *line3.reply.lock().unwrap() = Err(crate::bridges::BridgeError("external_agent_timeout"));
    lab.at(NOW + 6);
    let ask = forms_to(&lab.get("/needs-you", Some(&cookie)).await.body, &action)[0].to_owned();
    let r = lab.post(&action, Some(&cookie), &fields_of(&ask, &[])).await;
    assert_eq!(r.status, 502);
    assert!(r.body.contains("Line 3 did not answer.") && r.body.contains("<code>external_agent_timeout</code>"));
    assert_eq!((line3.asked(), lab.answers()), (2, 0));
    // A sign-in more than 14 days old (through the public name, where it may still look).
    let far_line3 = FakeLine3::says(crate::bridges::Line3Disposition::Suspicious, "x");
    let far = rule_lab_on(DemoCase::OutsideLogin, Some(far_line3.clone()), true);
    let far_cookie = far.sign_in().await;
    let far_ask = forms_to(&far.get("/needs-you", Some(&far_cookie)).await.body, &action)[0].to_owned();
    far.at(NOW + 13 * 3600);
    far.age_sign_ins();
    let r = far.post(&action, Some(&far_cookie), &fields_of(&far_ask, &[])).await;
    assert!(r.status == 403 && r.body.contains(SIGN_IN_AGAIN), "{}", r.body);
    assert_eq!((far_line3.asked(), far.answers()), (0, 0));
}

#[tokio::test]
async fn without_its_bridge_ask_line3_is_off() {
    let lab = rule_lab(DemoCase::OutsideLogin, None);
    let cookie = lab.sign_in().await;
    let form = quick_form(&forms_to(&lab.get("/needs-you", Some(&cookie)).await.body, "/answers"), "routine").to_owned();
    let body = fields_of(&form, &[("quick", "")]);
    let r = lab.post(&format!("{}/ask-line3", listed()), Some(&cookie), &body).await;
    assert_eq!(r.status, 503, "{}", r.body);
    assert!(r.body.contains("Line 3&#39;s auto-decide is not set up on this console.") || r.body.contains("Line 3's auto-decide is not set up on this console."));
    assert_eq!(lab.answers(), 0);
    // Not a case's address: not a form this console takes.
    assert_eq!(lab.post("/cases/evt-1/ask-line3", Some(&cookie), &body).await.status, 403);
}

#[test]
fn line3_turns_are_spaced_and_bounded_by_the_hour() {
    let asked = std::sync::Mutex::new(std::collections::VecDeque::new());
    let t0 = 1_000_000.0;
    // Wave 34B: 240 an hour, 2 seconds apart (were 20 and 5).
    assert_eq!((super::LINE3_PER_HOUR, super::LINE3_SPACING_SECONDS), (240, 2.0));
    assert!(super::take_line3_turn(&asked, t0).is_ok());
    assert_eq!(super::take_line3_turn(&asked, t0 + 1.5), Err(crate::views::phone::Line3Outcome::Spacing));
    for i in 1..super::LINE3_PER_HOUR {
        assert!(super::take_line3_turn(&asked, t0 + 2.0 * i as f64).is_ok(), "{i}");
    }
    assert_eq!(super::take_line3_turn(&asked, t0 + 2000.0), Err(crate::views::phone::Line3Outcome::Hour));
    // A clock that goes back frees nothing.
    assert_eq!(super::take_line3_turn(&asked, t0 - 100.0), Err(crate::views::phone::Line3Outcome::Spacing));
    // An hour after the first, one turn is free again.
    assert!(super::take_line3_turn(&asked, t0 + 3600.0).is_ok());
    assert_eq!(super::take_line3_turn(&asked, t0 + 3601.0), Err(crate::views::phone::Line3Outcome::Spacing));
    assert_eq!(asked.lock().unwrap().len(), super::LINE3_PER_HOUR);
}

#[test]
fn line3_auto_decide_needs_the_sign_in_and_the_answer_inbox() {
    let parse = |extra: &str| -> crate::server::Config { toml::from_str(&format!("bind = \"127.0.0.1:8788\"\ntoken_file = \"/x/token\"\n{extra}")).unwrap() };
    assert!(parse("allow_line3_auto_decide = true\n").validate().is_err());
    assert!(parse("operator_store = \"/x/operator.sqlite\"\nallow_line3_auto_decide = true\n").validate().is_err());
    let on = parse("operator_store = \"/x/operator.sqlite\"\nanswer_inbox = \"/x/owner-answers.sqlite\"\nallow_line3_auto_decide = true\n");
    assert!(on.validate().is_ok() && on.allow_line3_auto_decide && on.any_bridge());
    assert!(!parse("").allow_line3_auto_decide, "off unless named");
}
