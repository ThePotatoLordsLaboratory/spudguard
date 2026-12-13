//! Tests of the opt-in case-page sections through the real router: nothing at all by default,
//! read-only, redacted, escaped, and honest about a source or a report that could not be read.
//! Made-up ids, documentation addresses only.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Value as Json, json};
use spud_proto::strict::{self, Limits};
use tower::ServiceExt;

use super::*;
use crate::case_fixtures::DemoCase;
use crate::fixtures::{DemoLive, DemoState, FixtureCaseDetail, FixtureCaseStore, demo_views, example_case_file, example_event, sample_event};
use crate::server::{CasePageMode, router_with_views};
use crate::sources::{TimelineEntry, TimelineKind, Views};

const HOST: &str = "127.0.0.1:8080";
const TOKEN: &str = "tttttttttttttttttttttttttttttttttttttttttttt";
const NOW: f64 = 1_700_000_200.0;
const PLANTED: &str = "<script>alert(1)</script> at 192.0.2.7 token=abcdefsecret";

fn app(config: Config, mode: CasePageMode, views: Views) -> axum::Router {
    let cases: Arc<dyn crate::cases::CaseStore> = match mode {
        CasePageMode::OfflineSnapshot => Arc::new(FixtureCaseStore::demo()),
        _ => Arc::new(crate::cases::Unconfigured),
    };
    let api = crate::api::Api { config: Arc::new(config), cases, telemetry: Arc::new(crate::telemetry::NoFeeds), clock: Arc::new(|| NOW) };
    router_with_views(api, TOKEN.into(), HOST.parse().unwrap(), mode, views).unwrap()
}

fn live(config: Config) -> axum::Router {
    let views = Views { live: Some(Arc::new(DemoLive::new(NOW, DemoState::Waiting))), ..Views::unwired() };
    app(config, CasePageMode::LiveShadow, views)
}

fn offline(config: Config) -> axum::Router {
    app(config, CasePageMode::OfflineSnapshot, demo_views())
}

async fn send(app: &axum::Router, method: &str, uri: &str) -> (u16, String) {
    let req = axum::http::Request::builder().method(method).uri(uri).header("host", HOST).header("authorization", format!("Bearer {TOKEN}"));
    let res = app.clone().oneshot(req.body(axum::body::Body::empty()).unwrap()).await.unwrap();
    let status = res.status().as_u16();
    let bytes = axum::body::to_bytes(res.into_body(), 4 * 1024 * 1024).await.unwrap();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

async fn get(app: &axum::Router, uri: &str) -> String {
    let (status, html) = send(app, "GET", uri).await;
    assert_eq!(status, 200, "{uri}: {html}");
    html
}

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

fn write(dir: &Path, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path
}

fn timeline_on() -> Config {
    Config { incident_timeline: true, ..Config::default() }
}

fn report_at(path: PathBuf) -> Config {
    Config { retrospective_report: Some(path), ..Config::default() }
}

/// A report over `a` and `b` in the producer's shape, sharing one rule, with its digest.
/// `spudd`'s `retrospective_parity` test reads the producer's own.
fn report(a: &str, b: &str) -> Vec<u8> {
    let case = |id: &str| {
        json!({"case_id": id, "state": "needs_review", "severity": "high", "original_verdict": {"status": PLANTED, "reason": null},
               "opened_at": NOW, "clock_uncertainty": false, "source_clock_untrusted": false, "evidence_available": true,
               "record_digest": null, "evidence_count": 1, "evidence_considered": 1, "evidence_digest": "2".repeat(64),
               "evidence_refs": [id], "indicators_considered": 1, "indicators_rejected": 0, "invalid_timestamps": 0})
    };
    let mut ids = [a, b];
    ids.sort_unstable();
    let mut doc = json!({
        "schema": retrospective::REPORT_SCHEMA, "statement": retrospective::REPORT_STATEMENT, "selected_case_ids": ids,
        "duplicates_removed": 0, "time_window_secs": 900, "link_kinds": ["shared_rule_id"], "cases": ids.map(case),
        "missing_case_ids": [], "unavailable_case_ids": [],
        "links": [{"kind": "shared_rule_id", "value": "rule-5710", "case_ids": ids,
                   "supporting_evidence_refs": ids.map(|id| json!({"case_id": id, "evidence_ref": id})),
                   "refs_truncated": false, "clock_ordering_uncertain": false}],
        "incomplete": false, "bounds_hit": [], "execution": "none"
    });
    let limits = Limits { max_bytes: 1 << 20, allow_floats: true, ..Limits::EVENT };
    let Ok(spud_proto::Value::Object(map)) = strict::parse(&serde_json::to_vec(&doc).unwrap(), &limits) else { panic!("an object") };
    doc["report_digest"] = json!(spud_proto::digest::digest_excluding(&map, "report_digest").as_str());
    serde_json::to_vec(&doc).unwrap()
}

fn live_page(id: &str) -> String {
    format!("/cases/{id}")
}

/// The card with this heading, or a panic.
fn section<'a>(html: &'a str, title: &str) -> &'a str {
    let from = html.find(&format!("<section class=\"card\" aria-label=\"{title}\">")).unwrap_or_else(|| panic!("no {title}: {html}"));
    &html[from..from + html[from..].find("</section>").unwrap()]
}

// ------------------------------------------------------------------ off by default

#[tokio::test]
async fn off_by_default_no_case_page_gains_a_byte() {
    assert!(!enabled(&Config::default()));
    let view = |id: &str| crate::server::case_view(&DemoLive::new(NOW, DemoState::Waiting), id, NOW).unwrap();
    for id in [DemoLive::case_id(), DemoCase::RoutineSudo.id(), DemoCase::Planted.id()] {
        let v = view(&id);
        let none = super::live(&Config::default(), &v, || panic!("the answer inbox is not read"));
        assert_eq!(none.into_string(), "");
        let html = get(&live(Config::default()), &live_page(&id)).await;
        assert!(html.contains(&crate::views::case_live::render(&v).into_string()), "the page as before");
        assert!(!html.contains("Incident timeline") && !html.contains("Related cases"));
    }
    assert_eq!(super::offline(&Config::default(), example_event().as_str(), &example_case_file()).into_string(), "");
    let html = get(&offline(Config::default()), &live_page(example_event().as_str())).await;
    assert!(!html.contains("Incident timeline") && !html.contains("Related cases"));
}

#[tokio::test]
async fn the_sections_change_case_pages_only() {
    let dir = private_dir();
    let id = DemoLive::case_id();
    let path = write(dir.path(), "report.json", &report(&id, &DemoCase::RoutineSudo.id()), 0o600);
    let on = Config { incident_timeline: true, ..report_at(path) };
    for (off, on) in [(live(Config::default()), live(on.clone())), (offline(Config::default()), offline(on.clone()))] {
        for path in ["/", "/needs-you", "/case-list", "/settings", "/model", "/api/v1/overview"] {
            assert_eq!(get(&off, path).await, get(&on, path).await, "{path}");
        }
        for path in ["/incident-timeline", "/related-cases", "/retrospective"] {
            assert_eq!(send(&on, "GET", path).await.0, 404, "{path}");
        }
        for method in ["POST", "PUT", "DELETE", "PATCH"] {
            assert_eq!(send(&on, method, &live_page(&id)).await, (403, "csrf_required".into()), "{method}");
        }
    }
    assert_eq!(send(&live(on), "HEAD", &live_page(&id)).await, (200, String::new()));
}

#[test]
fn the_settings_file_turns_them_on_only_by_their_own_keys() {
    type Server = crate::server::Config;
    let base = format!("bind = '{HOST}'\ntoken_file = '/example/token'\n");
    let load = |extra: &str| toml::from_str::<Server>(&format!("{base}{extra}\n"));
    let none = load("").unwrap().opt_in(Config::default());
    assert!(!enabled(&none) && !none.incident_timeline && none.retrospective_report.is_none());
    let on = load("incident_timeline = true").unwrap();
    on.validate().unwrap();
    let on = on.opt_in(Config::default());
    assert!(on.incident_timeline && on.retrospective_report.is_none());
    assert!(!load("incident_timeline = false").unwrap().opt_in(Config::default()).incident_timeline);
    assert!(load("incident_timeline = 'yes'").is_err());
    let report = load("retrospective_report = '/example/private/report.json'").unwrap();
    report.validate().unwrap();
    let report = report.opt_in(Config::default());
    assert!(!report.incident_timeline && report.retrospective_report == Some("/example/private/report.json".into()));
    // Neither turns on a page of its own.
    assert!(crate::opt_in::OptInPage::ALL.into_iter().all(|p| !p.enabled(&report) && !p.enabled(&on)));
    for bad in ["report.json", "./report.json", "/example/../report.json"] {
        assert_eq!(load(&format!("retrospective_report = '{bad}'")).unwrap().validate().unwrap_err().code(), "console_config", "{bad}");
    }
}

// ------------------------------------------------------------------ the incident timeline

#[tokio::test]
async fn a_live_case_page_shows_its_records_on_one_timeline() {
    let app = live(timeline_on());
    for case in [DemoCase::RoutineSudo, DemoCase::OutsideLogin, DemoCase::NotAsked, DemoCase::Refused, DemoCase::DroppedForSize] {
        let html = get(&app, &live_page(&case.id())).await;
        assert_eq!(html.matches("aria-label=\"Incident timeline\"").count(), 1, "{case:?}");
        let card = section(&html, "Incident timeline");
        assert!(card.contains("The manager stored the case.") && card.contains("(manager's clock)"), "{case:?}: {card}");
        assert!(card.contains(&format!("<code class=\"wrap\">{}</code>", case.id())), "{case:?}");
        for forbidden in ["<form", "<button", "<script", "style=", "<a "] {
            assert!(!card.contains(forbidden), "{case:?}: {forbidden}");
        }
        assert!(html.find("id=\"case-did\"").unwrap() < html.find("aria-label=\"Incident timeline\"").unwrap(), "{case:?}: after the page's own parts");
    }
    let html = get(&app, &live_page(&DemoCase::RoutineSudo.id())).await;
    let card = section(&html, "Incident timeline");
    assert!(card.contains("The model's reading: Expected activity.") || card.contains("The model&#39;s reading: Expected activity."), "{card}");
    assert!(card.contains("<strong>Finding</strong>") && card.contains("In trial, nothing was changed."), "{card}");
    // The demo manager supplies no looks and no line 3: said, never passed over.
    assert!(card.contains("Some records could not be read."), "{card}");
    // A case no store holds has no sections.
    let html = get(&app, &live_page(sample_event('0').as_str())).await;
    assert!(!html.contains("Incident timeline"));
}

#[tokio::test]
async fn planted_text_never_reaches_the_live_timeline() {
    let id = DemoCase::Planted.id();
    let mut v = crate::server::case_view(&DemoLive::new(NOW, DemoState::Waiting), &id, NOW).unwrap();
    v.case.notification = Some(PLANTED.into());
    let round = action_round::ActionRound {
        asked_at: Some(NOW - 30.0),
        outcome: "verdict".into(),
        disposition: Some(PLANTED.into()),
        agreement: Some("agreed".into()),
        class: Some(PLANTED.into()),
        summary: Some("SUMMARY-WORDS".into()),
        ..Default::default()
    };
    v.round = LiveReading::Available(Some(round));
    let note = answers::StoredAnswer { seq: 3, at: NOW as i64, answer: "right".into(), wrong: None, note: Some("NOTE-WORDS".into()), actor: "operator".into(), about: answers::About { rules: "stays_open".into(), front: "not_asked".into(), second: "waiting".into() } };
    let html = super::live(&timeline_on(), &v, || Some(Ok(vec![note]))).into_string();
    assert!(html.contains("Notification state recorded: &lt;script&gt;alert(1)&lt;/script&gt; at [redacted-ip] token=[redacted-secret]"), "{html}");
    assert!(html.contains("Answered: this was right.") && html.contains("An answer this console has no words for"), "{html}");
    for forbidden in ["<script", "192.0.2.7", "abcdefsecret", "SUMMARY-WORDS", "NOTE-WORDS", "PLANTED"] {
        assert!(!html.contains(forbidden), "{forbidden}: {html}");
    }
    // The console's clock and the manager's are two clocks.
    assert!(html.contains("Clock order uncertain."), "{html}");
}

#[test]
fn a_source_that_was_not_read_whole_is_said() {
    use crate::looks::{CaseLooks, Look};
    let mut v = crate::server::case_view(&DemoLive::new(NOW, DemoState::Waiting), &DemoCase::RoutineSudo.id(), NOW).unwrap();
    v.round = LiveReading::Available(None);
    v.looks = LiveReading::Available(CaseLooks { owner: None, owner_count: 0, coordinator: None, coordinator_count: 0, unreadable: 0 });
    const SAID: &str = "Some records could not be read.";
    let draw = |v: &CaseView, recorded| super::live(&timeline_on(), v, || recorded).into_string();
    assert!(!draw(&v, None).contains(SAID) && !draw(&v, Some(Ok(Vec::new()))).contains(SAID));
    assert!(draw(&v, Some(Err(()))).contains(SAID), "the answer inbox");
    type Break = fn(&mut CaseView);
    let look = || Look { who: Some("coordinator".into()), at: Some(NOW), answer: Some("right".into()), code: None, reason: Some("REASON-WORDS".into()) };
    let breaks: [Break; 7] = [
        |v| v.rules = LiveReading::Busy,
        |v| v.front = LiveReading::Unavailable("front_line_not_supplied"),
        |v| v.review = LiveReading::Busy,
        |v| v.steps = LiveReading::Busy,
        |v| v.round = LiveReading::Busy,
        |v| v.looks = LiveReading::Busy,
        |v| if let LiveReading::Available(l) = &mut v.looks { l.unreadable = 1 },
    ];
    for (i, broken) in breaks.into_iter().enumerate() {
        let mut v = v.clone();
        broken(&mut v);
        assert!(draw(&v, None).contains(SAID), "{i}");
    }
    let with = |count| {
        let mut v = v.clone();
        v.looks = LiveReading::Available(CaseLooks { owner: None, owner_count: 0, coordinator: Some(look()), coordinator_count: count, unreadable: 0 });
        draw(&v, None)
    };
    assert!(with(1).contains("Looked at by the coordinator: this was right.") && !with(1).contains(SAID) && !with(1).contains("REASON-WORDS"));
    assert!(with(2).contains(SAID), "an older look is not supplied");
}

fn offline_with(config: Config, file: CaseFile) -> axum::Router {
    let mut views = demo_views();
    views.case_detail = Arc::new(FixtureCaseDetail::demo().with_case(&example_event(), file));
    app(config, CasePageMode::OfflineSnapshot, views)
}

#[tokio::test]
async fn an_offline_case_page_shows_the_case_files_lines() {
    let page = live_page(example_event().as_str());
    let html = get(&offline(timeline_on()), &page).await;
    let card = section(&html, "Incident timeline");
    for want in ["A new startup file appeared", "AI review finished.", "#41", "#42", "Show the entries (4)"] {
        assert!(card.contains(want), "{want}: {card}");
    }
    assert!(!card.contains("could not be read"), "{card}");
    // A timeline nobody could read is not an empty one.
    let mut file = example_case_file();
    file.timeline = Reading::not_wired();
    let html = get(&offline_with(timeline_on(), file), &page).await;
    assert!(section(&html, "Incident timeline").contains("Some records could not be read."));
}

#[tokio::test]
async fn sections_too_large_for_the_offline_page_are_left_out_and_said() {
    let page = live_page(example_event().as_str());
    let entry = |i: u64| TimelineEntry {
        source_seq: Some(i),
        received_at: Some(NOW + i as f64),
        event_at: None,
        kind: TimelineKind::Detected,
        text: "<".repeat(240),
    };
    let mut file = example_case_file();
    file.timeline = Reading::Available((0..300).map(entry).collect());
    let html = get(&offline_with(timeline_on(), file.clone()), &page).await;
    assert!(html.contains("Not shown: too large for this page.") && !html.contains("aria-label=\"Incident timeline\""));
    // The page itself is what it is without the section, plus the notice.
    let before = get(&offline_with(Config::default(), file.clone()), &page).await;
    assert_eq!(html.replace(&too_large().into_string(), ""), before);
    // More than a timeline takes is refused whole, with its code.
    file.timeline = Reading::Available((0..=timeline::MAX_TIMELINE_ITEMS as u64).map(|i| TimelineEntry { text: "x".into(), ..entry(i) }).collect());
    let html = get(&offline_with(timeline_on(), file), &page).await;
    assert!(section(&html, "Incident timeline").contains("incident_timeline_input_bound"));
}

// ------------------------------------------------------------------ the related cases

#[tokio::test]
async fn a_report_is_shown_on_the_pages_of_the_cases_it_selects_only() {
    let dir = private_dir();
    let (a, b) = (DemoCase::RoutineSudo.id(), DemoCase::OutsideLogin.id());
    let config = report_at(write(dir.path(), "report.json", &report(&a, &b), 0o600));
    let app = live(config.clone());
    for (here, other) in [(&a, &b), (&b, &a)] {
        let html = get(&app, &live_page(here)).await;
        let card = section(&html, "Related cases");
        assert!(card.contains(&format!("<a href=\"/cases/{other}\">")) && card.contains("<strong>Same rule</strong>: rule-5710"), "{card}");
        assert!(card.contains("[redacted-ip]") && !card.contains("<script") && !card.contains("192.0.2.7") && !card.contains("abcdefsecret"), "{card}");
        assert!(html.contains("its age is not known"));
        assert!(!html.contains("Incident timeline") && !html.contains(dir.path().to_str().unwrap()));
        assert_eq!(get(&app, &live_page(other)).await.matches("Related cases</h2>").count(), 1, "the link leads to a page");
    }
    // Any other case's page is as before, byte for byte.
    let id = DemoCase::Planted.id();
    assert_eq!(get(&app, &live_page(&id)).await, get(&live(Config::default()), &live_page(&id)).await);
    // The offline console's case page shows it too.
    let here = example_event();
    let config = report_at(write(dir.path(), "offline.json", &report(here.as_str(), &b), 0o600));
    let html = get(&offline(config), &live_page(here.as_str())).await;
    assert!(section(&html, "Related cases").contains(&format!("<a href=\"/cases/{b}\">")));
}

#[tokio::test]
async fn a_missing_unsafe_or_refused_report_is_said_and_nothing_is_inferred() {
    let dir = private_dir();
    let (a, b) = (DemoCase::RoutineSudo.id(), DemoCase::OutsideLogin.id());
    let good = report(&a, &b);
    let mut tampered: Json = serde_json::from_slice(&good).unwrap();
    tampered["links"] = json!([]);
    let link = dir.path().join("link.json");
    std::os::unix::fs::symlink(write(dir.path(), "target.json", &good, 0o600), &link).unwrap();
    for (path, code) in [
        (dir.path().join("absent.json"), "snapshot_missing"),
        (write(dir.path(), "open.json", &good, 0o644), "snapshot_unreadable"),
        (link, "snapshot_unreadable"),
        (PathBuf::from("relative.json"), "snapshot_unreadable"),
        (write(dir.path(), "big.json", &vec![b' '; retrospective::MAX_REPORT_BYTES + 1], 0o600), "snapshot_unreadable"),
        (write(dir.path(), "junk.json", b"planted-text", 0o600), "retrospective_report_format"),
        (write(dir.path(), "other.json", b"{\"schema\":\"planted-text\"}", 0o600), "retrospective_report_unsupported"),
        (write(dir.path(), "tampered.json", &serde_json::to_vec(&tampered).unwrap(), 0o600), "retrospective_report_digest"),
    ] {
        let html = get(&live(report_at(path.clone())), &live_page(&a)).await;
        let card = section(&html, "Related cases");
        assert!(card.contains("The related cases report is not shown.") && card.contains(code), "{}: {card}", path.display());
        for forbidden in ["planted-text", "No shared recorded fact", "href=", ".json", dir.path().to_str().unwrap()] {
            assert!(!card.contains(forbidden), "{}: {forbidden}", path.display());
        }
        // The case page itself is whole.
        let before = get(&live(Config::default()), &live_page(&a)).await;
        assert_eq!(html.replace(&format!("{card}</section>"), ""), before, "{}", path.display());
    }
}
