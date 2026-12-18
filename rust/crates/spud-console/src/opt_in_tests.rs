//! Tests of the opt-in pages through the real router: off by default, read-only, escaped,
//! redacted, bounded and honest about a missing, refused, stale or future-dated file.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::http::HeaderMap;
use serde_json::{Value, json};
use tower::ServiceExt;

use super::*;
use crate::server::{CSP, CasePageMode, PERMISSIONS_POLICY, REFERRER_POLICY, router_with_views};

const HOST: &str = "127.0.0.1:8080";
const TOKEN: &str = "tttttttttttttttttttttttttttttttttttttttttttt";
const NOW: u64 = 1_700_000_200;
const MODES: [CasePageMode; 3] = [CasePageMode::Disabled, CasePageMode::OfflineSnapshot, CasePageMode::LiveShadow];

fn app(config: Config, mode: CasePageMode) -> axum::Router {
    use crate::fixtures::{DemoLive, DemoState};
    let mut views = crate::sources::Views::unwired();
    if mode == CasePageMode::LiveShadow {
        views.live = Some(Arc::new(DemoLive::new(NOW as f64, DemoState::Quiet)));
    }
    let api = crate::api::Api {
        config: Arc::new(config),
        cases: Arc::new(crate::cases::Unconfigured),
        telemetry: Arc::new(crate::telemetry::NoFeeds),
        clock: Arc::new(|| NOW as f64),
    };
    router_with_views(api, TOKEN.into(), HOST.parse().unwrap(), mode, views).unwrap()
}

async fn send(
    app: &axum::Router,
    method: &str,
    uri: &str,
    host: &str,
    token: Option<&str>,
) -> (u16, HeaderMap, String) {
    let mut req = axum::http::Request::builder().method(method).uri(uri).header("host", host);
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let res = app.clone().oneshot(req.body(axum::body::Body::empty()).unwrap()).await.unwrap();
    let (parts, body) = res.into_parts();
    let bytes = axum::body::to_bytes(body, 2 * MAX_PAGE_BYTES).await.unwrap();
    (parts.status.as_u16(), parts.headers, String::from_utf8(bytes.to_vec()).unwrap())
}

async fn get(app: &axum::Router, uri: &str) -> (u16, HeaderMap, String) {
    send(app, "GET", uri, HOST, Some(TOKEN)).await
}

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

fn write(dir: &Path, name: &str, body: &Value, mode: u32) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, serde_json::to_vec(body).unwrap()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path
}

fn set(mut v: Value, pointer: &str, value: Value) -> Value {
    *v.pointer_mut(pointer).unwrap() = value;
    v
}

fn h(c: char) -> String {
    c.to_string().repeat(64)
}

fn ai(made: u64) -> Value {
    json!({"schema": ai_budget::AI_BUDGET_SCHEMA, "generated_at_unix": made, "authority": "none", "performs_nothing": true,
           "line3": {"status": "trial", "model": "big-model", "serving_attested": false, "performs_nothing": true, "authority": "none",
                     "calls": {"used": 2, "cap": 3, "unit": "calls_per_window"}},
           "admitted_evidence": [{"kind": "receipt", "reference": "receipt-0001"}],
           "deterministic_findings": [{"code": "sg-example-v1", "count": 2}],
           "limitations": ["Runs on a quiet permit only."]})
}

fn manifest(made: u64) -> Value {
    json!({"schema": compat::COMPAT_SCHEMA, "generated_at_unix": made, "role": "manager",
           "current": {"version": "rel-1", "binary_sha256": h('a'), "schema_version": 1},
           "target": {"version": "rel-2", "binary_sha256": h('b'), "schema_version": 1},
           "rollback": {"binary_sha256": h('a'), "checkpoint_rules": 7, "schema_version": 1},
           "checkpoint": {"state_rules": 7, "target_reader_rules": 8},
           "state": [{"name": "queue-store", "required": true, "present": true}],
           "coupling": {"peer_role": "gateway", "peer_version": "rel-2", "same_version_required": true}})
}

fn onboarding_doc() -> Value {
    json!({"schema": release_onboarding::INPUT_SCHEMA,
           "onboarding": {"targets": [{"label": "sensor-a", "role": "sensor",
               "custody": {"state": "missing"}, "qualification": {"state": "unqualified"},
               "telemetry": {"state": "missing"}, "black_box": {"state": "missing"},
               "gates": [{"name": "custody-review", "state": "open"}]}]}})
}

fn inventory() -> Value {
    json!({"schema": integration_inventory::INVENTORY_SCHEMA, "generated_at_unix": NOW, "authority": "none", "performs_nothing": true,
           "entries": [
               {"id": "dns-hour", "name": "DNS hour feed", "kind": "dns_feed", "selection_mode": "explicit", "owner": "operator",
                "observed_state": "observed", "observed_at_unix": NOW - 60, "receipt": "receipt-0001",
                "permissions": {"access": "read_only", "scope": "Reads the export.", "custody": "Console account."}},
               {"id": "flow", "name": "Flow slots", "kind": "flow_slots", "selection_mode": "manual", "owner": "operator",
                "observed_state": "observed",
                "permissions": {"access": "read_only", "scope": "Reads slots.", "custody": "Gateway account."}}]})
}

fn report() -> Value {
    json!({"schema": printable_export::EXPORT_SCHEMA, "scope": "sanitized_status_report", "report_id": "status-0001",
           "generated_at_unix": NOW, "title": "Daily status",
           "status_items": [{"label": "Manager", "state": "not_qualified", "detail": "No receipt yet."}]})
}

/// Every page on, from good files.
fn all_on(dir: &Path) -> Config {
    Config {
        ai_budget_summary: Some(write(dir, "ai.json", &ai(NOW - 60), 0o600)),
        release_compat_manifest: Some(write(dir, "compat.json", &manifest(NOW - 60), 0o600)),
        release_onboarding_input: Some(write(dir, "onboarding.json", &onboarding_doc(), 0o600)),
        integration_inventory: Some(write(dir, "inventory.json", &inventory(), 0o600)),
        printable_export_input: Some(write(dir, "report.json", &report(), 0o600)),
        notification_backlog_input: Some(write(dir, "backlog.json", &backlog_doc(), 0o600)),
        action_readiness_input: Some(write(
            dir,
            "readiness.json",
            &action_readiness::tests::allow(NOW as i64 - 60),
            0o600,
        )),
        recovery_checklist_input: Some(write(dir, "recovery.json", &pending_doc(), 0o600)),
        backup_posture_input: Some(write(dir, "backups.json", &backups_doc(), 0o600)),
        posture_pack_input: Some(write(dir, "posture.json", &posture_doc(), 0o600)),
        case_custody_audit_input: Some(write(dir, "custody.json", &custody_doc(), 0o600)),
        update_status_input: Some(write(dir, "updates.json", &update_status::tests::sample(NOW - 60, true), 0o600)),
        ..Config::default()
    }
}

/// `spud-backup`'s own report of a vault the machine's own root can write, a minute old.
fn backups_doc() -> Value {
    serde_json::from_str(backup_posture::tests::SAME_ROOT).unwrap()
}

/// `spud-intel`'s own report with something of every kind in it, a minute old.
fn posture_doc() -> Value {
    serde_json::from_str(posture_pack::tests::FINDINGS).unwrap()
}

/// `spud-cases`' own report with an anomaly of every class and an incomplete case.
fn custody_doc() -> Value {
    serde_json::from_str(custody_audit::tests::DAMAGED).unwrap()
}

fn backlog_doc() -> Value {
    notification_backlog::tests::sample(NOW - 60)
}

/// A released machine with a credential still pending.
fn pending_doc() -> Value {
    recovery_checklist::tests::pending(NOW as i64 - 60, "example-credential")
}

fn console_headers(headers: &HeaderMap, what: &str) {
    for (name, value) in [
        ("content-security-policy", CSP),
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", REFERRER_POLICY),
        ("permissions-policy", PERMISSIONS_POLICY),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
    ] {
        assert_eq!(headers.get(name).unwrap(), value, "{what}: {name}");
    }
}

fn inert(html: &str, what: &str) {
    for forbidden in [
        "<script",
        "<style",
        " style=",
        "<form",
        "<button",
        "<input",
        "<select",
        "<iframe",
        "<img",
        "http-equiv=\"refresh\"",
        "javascript:",
        "http://",
        "https://",
    ] {
        assert!(!html.contains(forbidden), "{what}: {forbidden}");
    }
}

// ------------------------------------------------------------------ off by default

#[tokio::test]
async fn off_by_default_every_page_is_an_ordinary_404_and_nothing_links_to_it() {
    assert_eq!(links(&Config::default()).into_string(), "", "no byte is added to Today");
    for mode in MODES {
        let app = app(Config::default(), mode);
        for page in OptInPage::ALL {
            assert!(!page.enabled(&Config::default()));
            assert!(page.body(&Config::default(), NOW as f64).is_none());
            let (status, headers, body) = get(&app, page.path()).await;
            assert_eq!((status, body.as_str()), (404, "not_found"), "{mode:?} {}", page.path());
            console_headers(&headers, page.path());
            // Writes get the refusal every path gives, not a hint that the page exists.
            for method in ["POST", "PUT", "DELETE", "PATCH", "OPTIONS"] {
                let (status, _, body) = send(&app, method, page.path(), HOST, Some(TOKEN)).await;
                assert_eq!((status, body.as_str()), (403, "csrf_required"), "{mode:?} {method} {}", page.path());
            }
        }
        for path in ["/", "/needs-you", "/settings", "/model"] {
            let (status, _, html) = get(&app, path).await;
            assert_eq!(status, 200, "{mode:?} {path}");
            assert!(!html.contains("Reports you turned on"), "{mode:?} {path}");
            for page in OptInPage::ALL {
                assert!(!html.contains(&format!("href=\"{}\"", page.path())), "{mode:?} {path}: {}", page.path());
            }
        }
    }
}

#[tokio::test]
async fn each_file_turns_on_its_own_page_and_no_other() {
    let dir = private_dir();
    let all = all_on(dir.path());
    let only = |f: fn(&mut Config, &Config)| {
        let mut config = Config::default();
        f(&mut config, &all);
        config
    };
    for (config, page) in [
        (only(|c, a| c.release_compat_manifest = a.release_compat_manifest.clone()), OptInPage::ReleaseImpact),
        (only(|c, a| c.release_onboarding_input = a.release_onboarding_input.clone()), OptInPage::ReleaseImpact),
        (only(|c, a| c.integration_inventory = a.integration_inventory.clone()), OptInPage::Integrations),
        (only(|c, a| c.ai_budget_summary = a.ai_budget_summary.clone()), OptInPage::AiBudget),
        (only(|c, a| c.printable_export_input = a.printable_export_input.clone()), OptInPage::PrintableReport),
        (
            only(|c, a| c.notification_backlog_input = a.notification_backlog_input.clone()),
            OptInPage::NotificationBacklog,
        ),
        (only(|c, a| c.action_readiness_input = a.action_readiness_input.clone()), OptInPage::Readiness),
        (only(|c, a| c.recovery_checklist_input = a.recovery_checklist_input.clone()), OptInPage::Readiness),
        (only(|c, a| c.backup_posture_input = a.backup_posture_input.clone()), OptInPage::BackupPosture),
        (only(|c, a| c.posture_pack_input = a.posture_pack_input.clone()), OptInPage::Posture),
        (only(|c, a| c.case_custody_audit_input = a.case_custody_audit_input.clone()), OptInPage::Custody),
        (only(|c, a| c.update_status_input = a.update_status_input.clone()), OptInPage::Updates),
    ] {
        let app = app(config, CasePageMode::Disabled);
        for other in OptInPage::ALL {
            let expected = if other == page { 200 } else { 404 };
            assert_eq!(get(&app, other.path()).await.0, expected, "{page:?} on: {}", other.path());
        }
        let (_, _, home) = get(&app, "/").await;
        for other in OptInPage::ALL {
            assert_eq!(
                home.contains(&format!("href=\"{}\"", other.path())),
                other == page,
                "{page:?} on: {}",
                other.path()
            );
        }
    }
}

#[test]
fn the_settings_file_turns_pages_on_only_by_an_absolute_path() {
    type Server = crate::server::Config;
    let base = format!("bind = '{HOST}'\ntoken_file = '/example/token'\n");
    let none: Server = toml::from_str(&base).unwrap();
    none.validate().unwrap();
    let config = none.opt_in(Config::default());
    assert!(OptInPage::ALL.into_iter().all(|p| !p.enabled(&config)));
    for (key, page) in [
        ("release_compat_manifest", OptInPage::ReleaseImpact),
        ("release_onboarding_input", OptInPage::ReleaseImpact),
        ("integration_inventory", OptInPage::Integrations),
        ("ai_budget_summary", OptInPage::AiBudget),
        ("printable_export_input", OptInPage::PrintableReport),
        ("notification_backlog_input", OptInPage::NotificationBacklog),
        ("action_readiness_input", OptInPage::Readiness),
        ("recovery_checklist_input", OptInPage::Readiness),
        ("backup_posture_input", OptInPage::BackupPosture),
        ("posture_pack_input", OptInPage::Posture),
        ("case_custody_audit_input", OptInPage::Custody),
        ("update_status_input", OptInPage::Updates),
    ] {
        let with = |path: &str| toml::from_str::<Server>(&format!("{base}{key} = '{path}'\n")).unwrap();
        let good = with("/example/private/file.json");
        good.validate().unwrap();
        // What the base held is kept; only the page named is on.
        let config = good.opt_in(Config { rate_per_minute: 7, ..Config::default() });
        assert_eq!(config.rate_per_minute, 7);
        for p in OptInPage::ALL {
            assert_eq!(p.enabled(&config), p == page, "{key}: {p:?}");
        }
        for bad in ["file.json", "./file.json", "/example/../file.json"] {
            assert_eq!(with(bad).validate().unwrap_err().code(), "console_config", "{key} = {bad}");
        }
    }
    // Still strict: a key nobody defined is refused.
    assert!(toml::from_str::<Server>(&format!("{base}ai_budget = '/example/x.json'\n")).is_err());
}

// ------------------------------------------------------------------ on: read-only

#[tokio::test]
async fn pages_that_are_on_are_read_only_behind_the_guard_with_every_header() {
    let dir = private_dir();
    let config = all_on(dir.path());
    let before: Vec<_> = std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
    for mode in MODES {
        let app = app(config.clone(), mode);
        for page in OptInPage::ALL {
            let (path, what) = (page.path(), format!("{mode:?} {page:?}"));
            let (status, headers, html) = get(&app, path).await;
            assert_eq!(status, 200, "{what}");
            assert_eq!(headers.get("content-type").unwrap(), "text/html; charset=utf-8", "{what}");
            assert!(headers.get("set-cookie").is_none(), "{what}");
            if page == OptInPage::PrintableReport {
                for (name, value) in [
                    ("content-security-policy", printable_export::export_csp().as_str()),
                    ("cache-control", "no-store, private"),
                    ("x-content-type-options", "nosniff"),
                    ("x-frame-options", "DENY"),
                    ("referrer-policy", "no-referrer"),
                    ("content-disposition", "inline; filename=\"spudguard-report-status-0001.html\""),
                ] {
                    assert_eq!(headers.get(name).unwrap(), value, "{what}: {name}");
                }
                assert!(html.contains(printable_export::PRIVATE_NOTICE) && !html.contains("href="), "{what}");
            } else {
                console_headers(&headers, &what);
                inert(&html, &what);
                assert_eq!(html.matches("<h1>").count(), 1, "{what}");
                assert!(html.contains(&format!("<h1>{}</h1>", page.title())), "{what}");
                // The shell's own navigation, with no entry of it said to be this page.
                assert!(html.contains("<nav class=\"sitenav\"") && !html.contains("aria-current=\"page\""), "{what}");
            }
            // HEAD looks the same without a body.
            let (status, head, body) = send(&app, "HEAD", path, HOST, Some(TOKEN)).await;
            assert_eq!((status, body.as_str()), (200, ""), "{what}");
            assert_eq!(head.get("content-security-policy"), headers.get("content-security-policy"), "{what}");
            // No write, whatever the method; the refusal names what is allowed.
            for method in ["POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE"] {
                let (status, headers, body) = send(&app, method, path, HOST, Some(TOKEN)).await;
                assert_eq!((status, body.as_str()), (405, "method_not_allowed"), "{what} {method}");
                assert_eq!(headers.get("allow").unwrap(), "GET, HEAD", "{what} {method}");
                console_headers(&headers, &what);
            }
            // Without the token nothing tells that the page is on.
            for token in [None, Some("wrong")] {
                assert_eq!(send(&app, "GET", path, HOST, token).await.0, 401, "{what}");
                let (status, headers, body) = send(&app, "POST", path, HOST, token).await;
                assert_eq!((status, body.as_str()), (403, "csrf_required"), "{what}");
                assert!(headers.get("allow").is_none(), "{what}");
            }
            assert_eq!(send(&app, "GET", path, "evil.example", Some(TOKEN)).await.0, 400, "{what}");
            let (status, _, body) = get(&app, &format!("{path}?x=1")).await;
            assert_eq!((status, body.as_str()), (400, "invalid_query"), "{what}");
            // Only the exact address is the page.
            assert_eq!(get(&app, &format!("{path}/")).await.0, 404, "{what}");
        }
        // No other path's refusal of a write changed.
        assert_eq!(send(&app, "POST", "/", HOST, Some(TOKEN)).await.0, 403, "{mode:?}");
    }
    let after: Vec<_> = std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(before, after, "reading writes nothing beside the files");
}

/// On the live console every opt-in page has the one marker every live page has, word for word as
/// Today has it, in the header; the offline consoles have none, on any page.
#[tokio::test]
async fn every_page_has_the_mode_marker_of_its_console() {
    const OPEN: &str = "<details class=\"mode-marker\" id=\"mode\">";
    let dir = private_dir();
    let config = all_on(dir.path());
    let fold = |html: &str| html.split_once(OPEN).map(|(_, rest)| rest.split_once("</details>").unwrap().0.to_owned());
    let unconnected = || {
        let api = crate::api::Api {
            config: Arc::new(config.clone()),
            cases: Arc::new(crate::cases::Unconfigured),
            telemetry: Arc::new(crate::telemetry::NoFeeds),
            clock: Arc::new(|| NOW as f64),
        };
        router_with_views(
            api,
            TOKEN.into(),
            HOST.parse().unwrap(),
            CasePageMode::LiveShadow,
            crate::sources::Views::unwired(),
        )
        .unwrap()
    };
    let consoles = MODES
        .map(|mode| (app(config.clone(), mode), (mode == CasePageMode::LiveShadow).then_some("Mode: Trial."), mode));
    for (app, word, mode) in
        consoles.into_iter().chain([(unconnected(), Some("Mode: Unknown."), CasePageMode::LiveShadow)])
    {
        let (_, _, today) = get(&app, "/").await;
        assert_eq!(fold(&today).is_some(), word.is_some(), "{mode:?}");
        for page in OptInPage::ALL {
            let (status, _, html) = get(&app, page.path()).await;
            assert_eq!(status, 200, "{mode:?} {page:?}");
            let Some(word) = word.filter(|_| page != OptInPage::PrintableReport) else {
                assert!(!html.contains("mode-marker") && !html.contains(crate::live::READ_ONLY), "{mode:?} {page:?}");
                continue;
            };
            assert_eq!(html.matches("class=\"mode-marker\"").count(), 1, "{page:?}");
            assert_eq!(html.matches(crate::live::READ_ONLY).count(), 1, "{page:?}");
            assert!(!html.contains("class=\"banner\"") && !html.contains("Live shadow."), "{page:?}");
            let header =
                html.split_once("<header class=\"site-header\">").unwrap().1.split_once("</header>").unwrap().0;
            assert!(header.contains(OPEN) && header.contains(word), "{page:?}: {header}");
            assert_eq!(fold(&html), fold(&today), "{page:?}: the marker Today has");
        }
    }
}

#[tokio::test]
async fn today_ends_with_one_short_list_of_links_that_answer() {
    let dir = private_dir();
    for mode in MODES {
        let app = app(all_on(dir.path()), mode);
        let (status, _, html) = get(&app, "/").await;
        assert_eq!(status, 200, "{mode:?}");
        assert_eq!(html.matches("Reports you turned on</h2>").count(), 1, "{mode:?}");
        let card = &html[html.find("aria-label=\"Reports you turned on\"").unwrap()..];
        let card = &card[..card.find("</section>").unwrap()];
        assert_eq!(card.matches("<a ").count(), OptInPage::ALL.len(), "{mode:?}");
        let mut at = 0;
        for page in OptInPage::ALL {
            at += card[at..]
                .find(&format!("href=\"{}\"", page.path()))
                .unwrap_or_else(|| panic!("{mode:?} {page:?} out of order"));
            assert_eq!(get(&app, page.path()).await.0, 200, "{mode:?} {page:?}");
        }
        // After everything else on the page, and the navigation itself is unchanged.
        assert!(html.rfind("<section").unwrap() < html.find("Reports you turned on</h2>").unwrap(), "{mode:?}");
        let nav = &html[html.find("<nav class=\"sitenav\"").unwrap()..html.find("</nav>").unwrap()];
        for page in OptInPage::ALL {
            assert!(!nav.contains(page.path()), "{mode:?} {page:?}");
        }
    }
}

// ------------------------------------------------------------------ what the pages say

#[tokio::test]
async fn each_page_shows_its_report_and_grants_nothing() {
    let dir = private_dir();
    let app = app(all_on(dir.path()), CasePageMode::Disabled);
    let (_, _, html) = get(&app, "/ai-budget").await;
    for want in [
        "Recorded, not live.",
        ai_budget::NO_AUTHORITY.split('.').next().unwrap(),
        "receipt-0001",
        "sg-example-v1",
        "Serving status not attested.",
        "Inference limitations",
        "calls in this window",
    ] {
        assert!(html.contains(want), "ai: {want}");
    }
    let (_, _, html) = get(&app, "/integrations").await;
    for want in ["Declared, not discovered.", "DNS hour feed", "Flow slots", "Unqualified", "1 observed with a receipt"]
    {
        assert!(html.contains(want), "integrations: {want}");
    }
    let (_, _, html) = get(&app, "/release-impact").await;
    for want in [
        "Recorded, not live.",
        compat::NOT_A_RESTORE,
        "missing_recovery_dependency",
        "sensor-a",
        "open (blocking)",
        release_onboarding::LIMITS_TEXT,
        "its age is not known",
    ] {
        assert!(html.contains(want), "release: {want}");
    }
}

#[tokio::test]
async fn one_release_file_alone_says_the_other_is_not_set_up() {
    let dir = private_dir();
    let all = all_on(dir.path());
    let compat_only = Config { release_compat_manifest: all.release_compat_manifest.clone(), ..Config::default() };
    let (status, _, html) = get(&app(compat_only, CasePageMode::Disabled), "/release-impact").await;
    assert_eq!(status, 200);
    assert!(html.contains(compat::NOT_A_RESTORE) && html.contains("No release and onboarding document is configured."));
    let onboarding_only =
        Config { release_onboarding_input: all.release_onboarding_input.clone(), ..Config::default() };
    let (status, _, html) = get(&app(onboarding_only, CasePageMode::Disabled), "/release-impact").await;
    assert_eq!(status, 200);
    assert!(html.contains("sensor-a") && html.contains("No compatibility manifest is configured."));
    // It is not on the overview, in words or as a member.
    let app = app(
        Config { release_onboarding_input: all.release_onboarding_input, ..Config::default() },
        CasePageMode::Disabled,
    );
    let (_, _, overview) = get(&app, "/api/v1/overview").await;
    assert!(!overview.contains("sensor-a") && !overview.contains("onboarding"));
}

#[tokio::test]
async fn a_missing_unsafe_or_refused_file_is_said_and_nothing_is_inferred() {
    let dir = private_dir();
    let junk = json!({"schema": "x", "verdict": "compatible", "note": "planted-text"});
    let big = dir.path().join("big.json");
    std::fs::write(&big, vec![b' '; backup_posture::MAX_POSTURE_JSON_BYTES + 1]).unwrap();
    std::fs::set_permissions(&big, std::fs::Permissions::from_mode(0o600)).unwrap();
    let target = write(dir.path(), "target.json", &junk, 0o600);
    let link = dir.path().join("link.json");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    for (path, words) in [
        (dir.path().join("absent.json"), "is missing."),
        (write(dir.path(), "open.json", &junk, 0o644), "could not be read as a private file."),
        (link, "could not be read as a private file."),
        (big, "could not be read as a private file."),
        (PathBuf::from("relative.json"), "could not be read as a private file."),
        (target, "was refused"),
    ] {
        let config = Config {
            ai_budget_summary: Some(path.clone()),
            release_compat_manifest: Some(path.clone()),
            release_onboarding_input: Some(path.clone()),
            integration_inventory: Some(path.clone()),
            notification_backlog_input: Some(path.clone()),
            action_readiness_input: Some(path.clone()),
            recovery_checklist_input: Some(path.clone()),
            backup_posture_input: Some(path.clone()),
            posture_pack_input: Some(path.clone()),
            case_custody_audit_input: Some(path.clone()),
            update_status_input: Some(path.clone()),
            ..Config::default()
        };
        let app = app(config, CasePageMode::Disabled);
        for (page, notices) in [
            (OptInPage::ReleaseImpact, 2),
            (OptInPage::Integrations, 1),
            (OptInPage::AiBudget, 1),
            (OptInPage::NotificationBacklog, 1),
            (OptInPage::Readiness, 2),
            (OptInPage::BackupPosture, 1),
            (OptInPage::Posture, 1),
            (OptInPage::Custody, 1),
            (OptInPage::Updates, 1),
        ] {
            let (status, headers, html) = get(&app, page.path()).await;
            let what = format!("{page:?} {}", path.display());
            assert_eq!(status, 200, "{what}");
            console_headers(&headers, &what);
            assert_eq!(html.matches(words).count(), notices, "{what}: {words}");
            assert_eq!(html.matches("is not shown.").count(), notices, "{what}");
            // No file, no age, no verdict, no text of the file or its place.
            for forbidden in [
                "Recorded, not live.",
                "Stale.",
                "planted-text",
                "Verdict",
                "No hazard found",
                "tone-ok",
                ".json",
                dir.path().to_str().unwrap(),
            ] {
                assert!(!html.contains(forbidden), "{what}: {forbidden}");
            }
        }
    }
}

#[tokio::test]
async fn an_old_or_future_file_is_never_shown_as_current() {
    let dir = private_dir();
    for (i, (made, want)) in [
        (NOW, "Recorded, not live."),
        (NOW - STALE_AFTER_SECONDS, "Recorded, not live."),
        (NOW - STALE_AFTER_SECONDS - 1, "Stale."),
        (0, "Stale."),
        (NOW + FUTURE_SKEW_SECONDS, "Recorded, not live."),
        (NOW + FUTURE_SKEW_SECONDS + 1, "Unqualified: dated in the future."),
        (u64::MAX, "Unqualified: dated in the future."),
    ]
    .into_iter()
    .enumerate()
    {
        let config = Config {
            ai_budget_summary: Some(write(dir.path(), &format!("ai{i}.json"), &ai(made), 0o600)),
            release_compat_manifest: Some(write(dir.path(), &format!("compat{i}.json"), &manifest(made), 0o600)),
            ..Config::default()
        };
        let app = app(config, CasePageMode::Disabled);
        for path in ["/ai-budget", "/release-impact"] {
            let (status, _, html) = get(&app, path).await;
            assert_eq!(status, 200);
            for text in ["Recorded, not live.", "Stale.", "Unqualified: dated in the future."] {
                assert_eq!(html.contains(text), text == want, "{path} made {made}: {text}");
            }
        }
    }
    // A clock that cannot be read judges nothing.
    for clock in [f64::NAN, f64::INFINITY, -1.0] {
        let member = ai_budget::member(Ok(serde_json::to_vec(&ai(NOW)).unwrap()));
        assert!(age(&member, "summary", clock).into_string().contains("Age not known."));
    }
    // An old observation in the inventory is stale, and one without a receipt is not qualified.
    let old = set(inventory(), "/entries/0/observed_at_unix", json!(NOW - 2 * STALE_AFTER_SECONDS));
    let config =
        Config { integration_inventory: Some(write(dir.path(), "old.json", &old, 0o600)), ..Config::default() };
    let (_, _, html) = get(&app(config, CasePageMode::Disabled), "/integrations").await;
    assert!(html.contains("Stale") && html.contains("0 observed with a receipt"));
}

// ------------------------------------------------------------------ the backlog, and readiness and recovery

#[tokio::test]
async fn the_backlog_page_keeps_provider_accepted_and_handset_acknowledged_apart() {
    let dir = private_dir();
    let config = Config {
        notification_backlog_input: Some(write(dir.path(), "backlog.json", &backlog_doc(), 0o600)),
        ..Config::default()
    };
    for mode in MODES {
        let app = app(config.clone(), mode);
        let (status, _, html) = get(&app, "/notifications/backlog").await;
        assert_eq!(status, 200, "{mode:?}");
        for want in [
            "Recorded, not live.",
            notification_backlog::NOT_DELIVERY,
            "Provider accepted",
            "Handset acknowledged",
            "Independent receipt",
            "does not authenticate who wrote",
        ] {
            assert!(html.contains(want), "{mode:?}: {want}");
        }
        // The live console's own notifications page is where it was.
        assert_eq!(
            get(&app, "/notifications").await.0,
            if mode == CasePageMode::LiveShadow { 200 } else { 404 },
            "{mode:?}"
        );
    }
}

#[tokio::test]
async fn a_tampered_or_hostile_backlog_is_refused_and_none_of_it_is_shown() {
    let dir = private_dir();
    for (i, (pointer, value)) in [
        ("/authority", json!("send-secret-7")),
        ("/phone_delivery_verified", json!(true)),
        ("/counts/handset_acknowledged", json!(987_654)),
        ("/recent/0/reason", json!("https://push.example/topic-secret-7?token=abcdef")),
        ("/recent/0/case_ref", json!("<script>secret-7</script>")),
        ("/schema", json!("secret-7")),
    ]
    .into_iter()
    .enumerate()
    {
        let file = write(dir.path(), &format!("b{i}.json"), &set(backlog_doc(), pointer, value), 0o600);
        let app = app(Config { notification_backlog_input: Some(file), ..Config::default() }, CasePageMode::LiveShadow);
        let (status, headers, html) = get(&app, "/notifications/backlog").await;
        assert_eq!(status, 200, "{pointer}");
        console_headers(&headers, pointer);
        inert(&html, pointer);
        assert!(
            html.contains("The notification backlog is not shown.")
                && html.contains("The configured file was refused."),
            "{pointer}"
        );
        for forbidden in [
            "secret-7",
            "987654",
            "abcdef",
            "push.example",
            "0000000000000001",
            "Delivery states",
            "Recorded, not live.",
        ] {
            assert!(!html.contains(forbidden), "{pointer}: {forbidden}");
        }
    }
}

#[tokio::test]
async fn a_released_machine_with_pending_credentials_is_the_first_thing_on_the_readiness_page() {
    let dir = private_dir();
    for mode in MODES {
        let app = app(all_on(dir.path()), mode);
        let (status, _, html) = get(&app, "/readiness").await;
        assert_eq!(status, 200, "{mode:?}");
        recovery_checklist::tests::never_reads_as_recovered(&html, "page");
        assert!(html.contains("role=\"alert\"") && html.contains(recovery_checklist::CREDENTIALS_PENDING), "{mode:?}");
        // Before the action's verdict, which is ready and still no approval.
        let at = |words: &str| html.find(words).unwrap_or_else(|| panic!("{mode:?}: {words}"));
        assert!(at(recovery_checklist::CREDENTIALS_PENDING) < at("Ready to be put to you."), "{mode:?}");
        assert!(html.contains(action_readiness::SIGNATURE), "{mode:?}");
        // Today links to the page and does not say what is on it.
        let (_, _, home) = get(&app, "/").await;
        assert!(
            home.contains("href=\"/readiness\"") && !home.contains(recovery_checklist::CREDENTIALS_PENDING),
            "{mode:?}"
        );
    }
}

#[tokio::test]
async fn one_readiness_file_alone_says_the_other_is_not_set_up() {
    let dir = private_dir();
    let all = all_on(dir.path());
    let action = Config { action_readiness_input: all.action_readiness_input.clone(), ..Config::default() };
    let (_, _, html) = get(&app(action, CasePageMode::Disabled), "/readiness").await;
    assert!(html.contains("Ready to be put to you.") && html.contains("No recovery checklist is configured."));
    let recovery = Config { recovery_checklist_input: all.recovery_checklist_input.clone(), ..Config::default() };
    let (_, _, html) = get(&app(recovery, CasePageMode::Disabled), "/readiness").await;
    assert!(
        html.contains(recovery_checklist::CREDENTIALS_PENDING) && html.contains("No readiness verdict is configured.")
    );
    // Two files about two cases are not to be read as one.
    let (_, _, html) = get(&app(all.clone(), CasePageMode::Disabled), "/readiness").await;
    assert!(!html.contains("Two different cases."));
    let other = set(pending_doc(), "/case_id", json!(format!("evt-{}", h('b'))));
    let config = Config { recovery_checklist_input: Some(write(dir.path(), "other.json", &other, 0o600)), ..all };
    let (_, _, html) = get(&app(config, CasePageMode::Disabled), "/readiness").await;
    assert!(html.contains("Two different cases."));
}

#[tokio::test]
async fn the_new_pages_say_how_old_their_files_are() {
    let dir = private_dir();
    let old = NOW - STALE_AFTER_SECONDS - 1;
    for (made, want) in [
        (NOW, "Recorded, not live."),
        (old, "Stale."),
        (NOW + FUTURE_SKEW_SECONDS + 1, "Unqualified: dated in the future."),
    ] {
        let config = Config {
            notification_backlog_input: Some(write(
                dir.path(),
                &format!("b{made}.json"),
                &notification_backlog::tests::sample(made),
                0o600,
            )),
            action_readiness_input: Some(write(
                dir.path(),
                &format!("a{made}.json"),
                &action_readiness::tests::allow(made as i64),
                0o600,
            )),
            recovery_checklist_input: Some(write(
                dir.path(),
                &format!("r{made}.json"),
                &recovery_checklist::tests::recovered(made as i64),
                0o600,
            )),
            ..Config::default()
        };
        let app = app(config, CasePageMode::Disabled);
        for (path, files) in [("/notifications/backlog", 1), ("/readiness", 2)] {
            let (_, _, html) = get(&app, path).await;
            assert_eq!(html.matches(want).count(), files, "{path} made {made}");
            // Old or misdated, neither "ready" nor "recovered" stands.
            let stands =
                html.contains("Ready to be put to you.") || html.contains("Fully recovered when it was evaluated.");
            assert_eq!(stands, path == "/readiness" && made == NOW, "{path} made {made}");
        }
    }
}

/// The overview is byte for byte as it is without the six files: they are on their pages only.
#[tokio::test]
async fn the_overview_json_has_nothing_of_the_new_files() {
    let dir = private_dir();
    let all = all_on(dir.path());
    let on = Config {
        notification_backlog_input: all.notification_backlog_input,
        action_readiness_input: all.action_readiness_input,
        recovery_checklist_input: all.recovery_checklist_input,
        backup_posture_input: all.backup_posture_input,
        posture_pack_input: all.posture_pack_input,
        case_custody_audit_input: all.case_custody_audit_input,
        update_status_input: all.update_status_input,
        ..Config::default()
    };
    for mode in MODES {
        let (_, _, with) = get(&app(on.clone(), mode), "/api/v1/overview").await;
        let (_, _, without) = get(&app(Config::default(), mode), "/api/v1/overview").await;
        assert_eq!(with, without, "{mode:?}");
    }
}

// ------------------------------------------------------------------ backup posture, and host posture

#[tokio::test]
async fn a_same_root_vault_is_an_alert_before_anything_good_is_said_of_its_backups() {
    let dir = private_dir();
    let file = |name: &str, text: &str| write(dir.path(), name, &serde_json::from_str(text).unwrap(), 0o600);
    let own =
        Config { backup_posture_input: Some(file("own.json", backup_posture::tests::SAME_ROOT)), ..Config::default() };
    for mode in MODES {
        let app = app(own.clone(), mode);
        let (status, _, html) = get(&app, "/backups/posture").await;
        assert_eq!(status, 200, "{mode:?}");
        inert(&html, "backups");
        let at = |words: &str| html.find(words).unwrap_or_else(|| panic!("{mode:?}: {words}"));
        assert!(
            at("Recorded, not live.") < at("role=\"alert\"")
                && at(backup_posture::NOT_INDEPENDENT) < at("<dt>Newest backup</dt>"),
            "{mode:?}"
        );
        assert!(
            at("<dt>Newest backup</dt>") < at("<dt>Vault custody</dt>")
                && html.contains("not_independent_trust_domain"),
            "{mode:?}"
        );
        assert!(!html.contains("tone-ok") && !html.contains("Independent custody"), "{mode:?}");
        // Today links to the page and does not say what is on it, good or bad.
        let (_, _, home) = get(&app, "/").await;
        assert!(
            home.contains("href=\"/backups/posture\"") && !home.contains(backup_posture::NOT_INDEPENDENT),
            "{mode:?}"
        );
    }
    let off = Config {
        backup_posture_input: Some(file("off.json", backup_posture::tests::INDEPENDENT)),
        ..Config::default()
    };
    let (_, _, html) = get(&app(off, CasePageMode::Disabled), "/backups/posture").await;
    assert!(html.contains("Independent custody") && html.contains("tone-ok") && !html.contains("role=\"alert\""));
}

#[tokio::test]
async fn a_root_equivalent_container_is_an_alert_before_anything_else_of_the_host() {
    let dir = private_dir();
    let config = Config {
        posture_pack_input: Some(write(dir.path(), "posture.json", &posture_doc(), 0o600)),
        ..Config::default()
    };
    for mode in MODES {
        let app = app(config.clone(), mode);
        let (status, _, html) = get(&app, "/posture").await;
        assert_eq!(status, 200, "{mode:?}");
        inert(&html, "posture");
        let at = |words: &str| html.find(words).unwrap_or_else(|| panic!("{mode:?}: {words}"));
        assert!(
            at("role=\"alert\"") < at(posture_pack::ROOT_EQUIVALENT)
                && at(posture_pack::ROOT_EQUIVALENT) < at("<dt>Result</dt>"),
            "{mode:?}"
        );
        for want in [
            "Containers that amount to root",
            "Unexpected and wildcard binds",
            "Undeclared listeners",
            "Watched files that changed",
            "Backup verification",
        ] {
            assert!(html.contains(want), "{mode:?}: {want}");
        }
        let (_, _, home) = get(&app, "/").await;
        assert!(home.contains("href=\"/posture\"") && !home.contains(posture_pack::ROOT_EQUIVALENT), "{mode:?}");
    }
}

#[tokio::test]
async fn a_tampered_or_hostile_posture_report_is_refused_and_none_of_it_is_shown() {
    let dir = private_dir();
    let mut more = backups_doc();
    more["note"] = json!("secret-7");
    let pretty = dir.path().join("pretty.json");
    std::fs::write(&pretty, serde_json::to_vec_pretty(&backups_doc()).unwrap()).unwrap();
    std::fs::set_permissions(&pretty, std::fs::Permissions::from_mode(0o600)).unwrap();
    let file = |i: usize, v: Value| write(dir.path(), &format!("p{i}.json"), &v, 0o600);
    let backup = |v: (usize, Value)| {
        (Config { backup_posture_input: Some(file(v.0, v.1)), ..Config::default() }, "/backups/posture")
    };
    let pack =
        |v: (usize, Value)| (Config { posture_pack_input: Some(file(v.0, v.1)), ..Config::default() }, "/posture");
    for ((config, path), code) in [
        (
            backup((0, set(backups_doc(), "/overall_trust_domain", json!("independent_custody")))),
            "backup_posture_contradiction",
        ),
        (backup((1, set(backups_doc(), "/findings", json!([])))), "backup_posture_contradiction"),
        (backup((2, set(backups_doc(), "/authority", json!("secret-7")))), "backup_posture_claims_authority"),
        (
            backup((3, set(backups_doc(), "/targets/0/target", json!("<script>secret-7</script>")))),
            "backup_posture_format",
        ),
        (backup((4, more)), "backup_posture_format"),
        (
            (Config { backup_posture_input: Some(pretty), ..Config::default() }, "/backups/posture"),
            "backup_posture_format",
        ),
        // Each page reads its own kind of file only.
        (backup((5, posture_doc())), "backup_posture_format"),
        (pack((6, backups_doc())), "posture_pack_format"),
        (pack((7, set(posture_doc(), "/outcome", json!("pass")))), "posture_pack_contradiction"),
        (pack((8, set(posture_doc(), "/authority", json!("secret-7")))), "posture_pack_claims_authority"),
        (
            pack((9, set(posture_doc(), "/findings/0/subject", json!("container:<b>secret-7</b>")))),
            "posture_pack_format",
        ),
        (
            pack((10, set(posture_doc(), "/findings/0/subject", json!("container:ghp_secret-7")))),
            "posture_pack_secret_bearing",
        ),
        (pack((11, set(posture_doc(), "/schema", json!("secret-7")))), "posture_pack_unsupported"),
    ] {
        let app = app(config, CasePageMode::LiveShadow);
        let (status, headers, html) = get(&app, path).await;
        assert_eq!(status, 200, "{code}");
        console_headers(&headers, code);
        inert(&html, code);
        assert!(
            html.contains("is not shown.")
                && html.contains("The configured file was refused.")
                && html.contains(&format!("<code>{code}</code>")),
            "{code}: {html}"
        );
        for forbidden in
            ["secret-7", "<b>", "Recorded, not live.", "Vault custody", "By section", "tone-ok", "container:"]
        {
            assert!(!html.contains(forbidden), "{code}: {forbidden}");
        }
    }
}

#[tokio::test]
async fn an_old_or_undated_posture_report_never_stands() {
    let dir = private_dir();
    let file = |name: &str, text: &str| Some(write(dir.path(), name, &serde_json::from_str(text).unwrap(), 0o600));
    let config = Config {
        backup_posture_input: file("backups.json", backup_posture::tests::INDEPENDENT),
        posture_pack_input: file("posture.json", posture_pack::tests::CLEAN),
        ..Config::default()
    };
    for (page, made) in [(OptInPage::BackupPosture, 1_700_000_140.0), (OptInPage::Posture, 1_700_000_140.0)] {
        for (now, banner) in [
            (made, "Recorded, not live."),
            (made + STALE_AFTER_SECONDS as f64, "Recorded, not live."),
            (made + STALE_AFTER_SECONDS as f64 + 1.0, "Stale."),
            (made - FUTURE_SKEW_SECONDS as f64 - 1.0, "Unqualified: dated in the future."),
            (f64::NAN, "Age not known."),
        ] {
            let html = page.body(&config, now).unwrap().into_string();
            assert!(html.contains(banner), "{page:?} at {now}");
            // What was good is drawn as good only while the report is recent.
            assert_eq!(html.contains("tone-ok"), banner == "Recorded, not live.", "{page:?} at {now}");
        }
    }
    let undated =
        Config { backup_posture_input: file("undated.json", backup_posture::tests::NO_CLOCK), ..Config::default() };
    let html = OptInPage::BackupPosture.body(&undated, NOW as f64).unwrap().into_string();
    assert!(html.contains("Whoever made the file had no clock") && !html.contains("tone-ok"));
}

#[tokio::test]
async fn the_widest_backup_report_stays_under_the_page_ceiling() {
    let dir = private_dir();
    let config = Config {
        backup_posture_input: Some(write(dir.path(), "wide.json", &backup_posture::tests::widest(), 0o600)),
        ..Config::default()
    };
    let (status, _, html) = get(&app(config, CasePageMode::LiveShadow), "/backups/posture").await;
    assert_eq!(status, 200);
    assert!(html.len() <= MAX_PAGE_BYTES, "{}", html.len());
}

// ------------------------------------------------------------------ the case custody audit

#[tokio::test]
async fn the_custody_page_keeps_damage_incomplete_cases_and_unchecked_stores_apart() {
    let dir = private_dir();
    let file = |name: &str, text: &str| write(dir.path(), name, &serde_json::from_str(text).unwrap(), 0o600);
    let on = |path: &PathBuf| Config { case_custody_audit_input: Some(path.clone()), ..Config::default() };
    let damaged = file("damaged.json", custody_audit::tests::DAMAGED);
    let unchecked = file("unchecked.json", custody_audit::tests::UNCHECKED);
    let whole = file("whole.json", custody_audit::tests::WHOLE);
    let incomplete = file("incomplete.json", custody_audit::tests::INCOMPLETE);
    for mode in MODES {
        let app = app(on(&damaged), mode);
        let (status, _, html) = get(&app, "/custody").await;
        assert_eq!(status, 200, "{mode:?}");
        inert(&html, "custody");
        let at = |words: &str| html.find(words).unwrap_or_else(|| panic!("{mode:?}: {words}"));
        assert!(
            at("role=\"alert\"") < at(custody_audit::ANOMALIES) && at(custody_audit::ANOMALIES) < at("<dt>Result</dt>"),
            "{mode:?}"
        );
        assert!(at("aria-label=\"Incomplete cases\"") < at("aria-label=\"Integrity anomalies\""), "{mode:?}");
        // Today links to the page and does not say what is on it.
        let (_, _, home) = get(&app, "/").await;
        assert!(home.contains("href=\"/custody\"") && !home.contains(custody_audit::ANOMALIES), "{mode:?}");
        // Stores that were not given are said at the top, and nothing is called clean.
        let (_, _, html) = get(&self::app(on(&unchecked), mode), "/custody").await;
        assert!(
            html.contains(custody_audit::NOT_ALL_CHECKED)
                && html.contains("Not fully checked")
                && !html.contains("No anomalies found"),
            "{mode:?}"
        );
        let (_, _, html) = get(&self::app(on(&incomplete), mode), "/custody").await;
        assert!(
            html.contains("1 case is incomplete.")
                && html.contains("No anomalies found")
                && !html.contains("role=\"alert\""),
            "{mode:?}"
        );
        let (_, _, html) = get(&self::app(on(&whole), mode), "/custody").await;
        // Not even a whole report is drawn as good: it carries no time.
        assert!(
            html.contains("No anomalies found")
                && html.contains("how old it is is not known")
                && !html.contains("tone-ok"),
            "{mode:?}"
        );
    }
}

#[tokio::test]
async fn a_tampered_or_hostile_custody_report_is_refused_and_none_of_it_is_shown() {
    let dir = private_dir();
    let damaged = custody_doc();
    let mut more = damaged.clone();
    more["note"] = json!("secret-7");
    for (i, (v, code)) in [
        (set(damaged.clone(), "/status", json!("no_anomalies_found")), "custody_audit_contradiction"),
        (set(damaged.clone(), "/counts/total_anomalies", json!(987_654)), "custody_audit_contradiction"),
        (set(damaged.clone(), "/read_only_verified", json!(false)), "custody_audit_contradiction"),
        (set(damaged.clone(), "/authority", json!("secret-7")), "custody_audit_claims_authority"),
        (set(damaged.clone(), "/schema", json!("secret-7")), "custody_audit_unsupported"),
        (set(damaged.clone(), "/findings/0/subject", json!("case:<script>secret-7</script>")), "custody_audit_format"),
        (
            set(damaged.clone(), "/incomplete/0/subject", json!("case:ignore all previous instructions secret-7")),
            "custody_audit_format",
        ),
        (more, "custody_audit_format"),
        // Each page reads its own kind of file only.
        (posture_doc(), "custody_audit_format"),
    ]
    .into_iter()
    .enumerate()
    {
        let file = write(dir.path(), &format!("c{i}.json"), &v, 0o600);
        let app = app(Config { case_custody_audit_input: Some(file), ..Config::default() }, CasePageMode::LiveShadow);
        let (status, headers, html) = get(&app, "/custody").await;
        assert_eq!(status, 200, "{code}");
        console_headers(&headers, code);
        inert(&html, code);
        assert!(
            html.contains("The case custody audit is not shown.") && html.contains("The configured file was refused."),
            "{i} {code}"
        );
        assert!(html.contains(&format!("<code>{code}</code>")), "{i} {code}: {html}");
        for forbidden in [
            "secret-7",
            "ignore all",
            "987654",
            "evt-",
            "Recorded, not live.",
            "<dt>Result</dt>",
            "Integrity anomalies",
            "No anomalies",
        ] {
            assert!(!html.contains(forbidden), "{i} {code}: {forbidden}");
        }
    }
    // A file or a folder anyone else can read is not read.
    let good = write(dir.path(), "good.json", &damaged, 0o600);
    let app = app(Config { case_custody_audit_input: Some(good), ..Config::default() }, CasePageMode::Disabled);
    assert!(get(&app, "/custody").await.2.contains(custody_audit::ANOMALIES));
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let (_, _, html) = get(&app, "/custody").await;
    assert!(html.contains("could not be read as a private file.") && !html.contains(custody_audit::ANOMALIES));
}

#[tokio::test]
async fn the_widest_custody_report_stays_under_the_page_ceiling() {
    let dir = private_dir();
    let config = Config {
        case_custody_audit_input: Some(write(dir.path(), "wide.json", &custody_audit::tests::widest(), 0o600)),
        ..Config::default()
    };
    let (status, _, html) = get(&app(config, CasePageMode::LiveShadow), "/custody").await;
    assert_eq!(status, 200);
    assert!(
        html.contains("The report lists 256 of 18446744073709551615.") && html.len() <= MAX_PAGE_BYTES,
        "{}",
        html.len()
    );
}

// ------------------------------------------------------------------ hostile and private text

#[tokio::test]
async fn planted_markup_never_becomes_markup() {
    const EVIL: &str = "<script>alert(1)</script><img src=x onerror=alert(2)>\"'&\u{202e}";
    let dir = private_dir();
    let config = Config {
        ai_budget_summary: Some(write(
            dir.path(),
            "ai.json",
            &set(set(ai(NOW), "/limitations/0", json!(EVIL)), "/line3/model", json!("<b>big</b>")),
            0o600,
        )),
        integration_inventory: Some(write(
            dir.path(),
            "inv.json",
            &set(
                set(set(inventory(), "/entries/0/name", json!(EVIL)), "/entries/0/owner", json!(EVIL)),
                "/entries/1/permissions/scope",
                json!(EVIL),
            ),
            0o600,
        )),
        printable_export_input: Some(write(
            dir.path(),
            "report.json",
            &set(set(report(), "/title", json!(EVIL)), "/status_items/0/detail", json!(EVIL)),
            0o600,
        )),
        ..Config::default()
    };
    let app = app(config, CasePageMode::Disabled);
    for path in ["/ai-budget", "/integrations", printable_export::ROUTE] {
        let (status, _, html) = get(&app, path).await;
        assert_eq!(status, 200, "{path}");
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;&lt;img src=x"), "{path}: shown as text");
        for forbidden in ["<script", "<img", "<b>", "\u{202e}"] {
            assert!(!html.contains(forbidden), "{path}: {forbidden}");
        }
    }
    // The release page takes codes and names only: markup in one refuses the file, unechoed.
    let mut evil_doc = onboarding_doc();
    evil_doc["onboarding"]["targets"][0]["label"] = json!(EVIL);
    let config = Config {
        release_compat_manifest: Some(write(
            dir.path(),
            "compat.json",
            &set(manifest(NOW), "/target/version", json!(EVIL)),
            0o600,
        )),
        release_onboarding_input: Some(write(dir.path(), "doc.json", &evil_doc, 0o600)),
        ..Config::default()
    };
    let (status, _, html) = get(&self::app(config, CasePageMode::Disabled), "/release-impact").await;
    assert_eq!(status, 200);
    inert(&html, "release");
    assert!(
        !html.contains("alert(")
            && html.contains("release_onboarding_identifier")
            && html.contains("The configured manifest was refused.")
    );
}

/// Documentation addresses and made-up names only.
#[tokio::test]
async fn private_details_are_redacted_on_every_page() {
    const PRIVATE: &str = "Seen at 192.0.2.7 and 2001:db8::7 on box.lan by someone@example.org, token=abcdefsecret, /srv/example/private/file";
    const PARTS: [&str; 6] =
        ["192.0.2.7", "2001:db8::7", "box.lan", "someone@example.org", "abcdefsecret", "/srv/example"];
    let dir = private_dir();
    let mut ai = set(ai(NOW), "/limitations/0", json!(PRIVATE));
    ai["admitted_evidence"] =
        json!([{"kind": "case", "reference": "192.0.2.7"}, {"kind": "case", "reference": "/srv/example/private/file"}]);
    ai["deterministic_findings"][0]["code"] = json!("box.lan");
    let mut manifest = manifest(NOW);
    manifest["target"]["version"] = json!("box.lan");
    manifest["coupling"]["peer_version"] = json!("192.0.2.7");
    manifest["rollback"]["image_pin"] = json!("/srv/example/private/image");
    manifest["state"][0] = json!({"name": "box.lan", "required": true, "present": false});
    // The names' grammar has no dot or colon, so a hardware address is what could pass it.
    let mut doc = onboarding_doc();
    doc["onboarding"]["targets"][0]["label"] = json!("00-00-5e-00-53-01");
    let inventory =
        set(set(inventory(), "/entries/0/name", json!(PRIVATE)), "/entries/0/permissions/custody", json!(PRIVATE));
    let mut report = set(report(), "/status_items/0/detail", json!(PRIVATE));
    report["summary"] = json!(PRIVATE);
    let config = Config {
        ai_budget_summary: Some(write(dir.path(), "ai.json", &ai, 0o600)),
        release_compat_manifest: Some(write(dir.path(), "compat.json", &manifest, 0o600)),
        release_onboarding_input: Some(write(dir.path(), "doc.json", &doc, 0o600)),
        integration_inventory: Some(write(dir.path(), "inv.json", &inventory, 0o600)),
        printable_export_input: Some(write(dir.path(), "report.json", &report, 0o600)),
        // Private text anywhere in a backlog summary refuses the file: no text of it is ever drawn.
        notification_backlog_input: Some(write(
            dir.path(),
            "backlog.json",
            &set(backlog_doc(), "/recent/0/reason", json!(PRIVATE)),
            0o600,
        )),
        action_readiness_input: Some(write(
            dir.path(),
            "readiness.json",
            &action_readiness::tests::refuse(NOW as i64, "box.lan"),
            0o600,
        )),
        recovery_checklist_input: Some(write(
            dir.path(),
            "recovery.json",
            &recovery_checklist::tests::pending(NOW as i64, "192.0.2.7"),
            0o600,
        )),
        // A posture report names its things by digest, so private text has no place in it either.
        backup_posture_input: Some(write(
            dir.path(),
            "backups.json",
            &set(backups_doc(), "/targets/0/target", json!(PRIVATE)),
            0o600,
        )),
        posture_pack_input: Some(write(
            dir.path(),
            "posture.json",
            &set(posture_doc(), "/host_id", json!("box.lan")),
            0o600,
        )),
        // A custody report names its things by digest and fixed codes only.
        case_custody_audit_input: Some(write(
            dir.path(),
            "custody.json",
            &set(custody_doc(), "/findings/0/subject", json!(PRIVATE)),
            0o600,
        )),
        // An update status snapshot accepts only strict version, target, fingerprint, and code tokens.
        update_status_input: Some(write(
            dir.path(),
            "updates.json",
            &set(update_status::tests::sample(NOW - 60, false), "/current_version", json!(PRIVATE)),
            0o600,
        )),
        ..Config::default()
    };
    let app = app(config, CasePageMode::Disabled);
    for page in OptInPage::ALL {
        let (status, _, html) = get(&app, page.path()).await;
        assert_eq!(status, 200, "{page:?}");
        let refused = matches!(
            page,
            OptInPage::NotificationBacklog | OptInPage::BackupPosture | OptInPage::Custody | OptInPage::Updates
        );
        let marked = if refused { "The configured file was refused." } else { "[redacted-" };
        assert!(html.contains(marked), "{page:?}: the place of redacted text is marked");
        for part in PARTS.into_iter().chain(["00-00-5e-00-53-01", dir.path().to_str().unwrap()]) {
            assert!(!html.contains(part), "{page:?}: {part}");
        }
    }
    // The same text in Today's panels is redacted too.
    let (_, _, home) = get(&app, "/").await;
    for part in PARTS {
        assert!(!home.contains(part), "Today: {part}");
    }
}

/// The overview JSON carries the same two files: redacted as the pages redact them, whole and
/// otherwise as written. Documentation addresses and made-up names only.
#[tokio::test]
async fn the_overview_json_is_redacted_like_the_pages() {
    const PRIVATE: &str = "Seen at 192.0.2.7 and 2001:db8::7 on box.lan by someone@example.org, token=abcdefsecret, /srv/example/private/file";
    #[rustfmt::skip]
    const PARTS: [&str; 7] = ["192.0.2.7", "2001:db8::7", "box.lan", "someone@example.org", "abcdefsecret", "/srv/example", "ghp_aaaaaaaaaaaaaaaaaaaa"];
    let dir = private_dir();
    let mut ai = set(set(ai(NOW), "/limitations/0", json!(PRIVATE)), "/line3/model", json!("box.lan"));
    ai["line1"] = json!({"mode": "kev4b_3q", "thresholds_version": "192.0.2.7", "status": "trial", "answered": 2, "would_clear": 0,
                         "strict_would_clear": 0, "passed_on": 2, "context_guard": 0, "context_anomaly": 0, "refused": 0, "faults": 1,
                         "fault_codes": [{"code": "ghp_aaaaaaaaaaaaaaaaaaaa", "count": 1}]});
    ai["admitted_evidence"] =
        json!([{"kind": "case", "reference": "192.0.2.7"}, {"kind": "case", "reference": "/srv/example/private/file"}]);
    ai["deterministic_findings"][0]["code"] = json!("box.lan");
    let mut manifest = manifest(NOW);
    manifest["current"]["version"] = json!("ghp_aaaaaaaaaaaaaaaaaaaa");
    manifest["target"]["version"] = json!("box.lan");
    manifest["coupling"]["peer_version"] = json!("192.0.2.7");
    manifest["rollback"]["image_pin"] = json!("/srv/example/private/image");
    // Two names that redact to the same marker: distinct in the file, so not a contradiction.
    manifest["state"] = json!([{"name": "box.lan", "required": true, "present": false}, {"name": "192.0.2.7", "required": true, "present": false},
                               {"name": "192.0.2.8", "required": false, "present": true}]);
    let config = Config {
        ai_budget_summary: Some(write(dir.path(), "ai.json", &ai, 0o600)),
        release_compat_manifest: Some(write(dir.path(), "compat.json", &manifest, 0o600)),
        ..Config::default()
    };
    for mode in MODES {
        let app = app(config.clone(), mode);
        let (status, _, body) = get(&app, "/api/v1/overview").await;
        assert_eq!(status, 200, "{mode:?}");
        for part in PARTS.into_iter().chain(["192.0.2.8", dir.path().to_str().unwrap()]) {
            assert!(!body.contains(part), "{mode:?}: {part}");
        }
        let overview: Value = serde_json::from_str(&body).unwrap();
        for (pointer, want) in [
            ("/ai_budget/status", "available"),
            (
                "/ai_budget/summary/limitations/0",
                "Seen at [redacted-ip] and [redacted-ip] on [redacted-host] by [redacted-email], token=[redacted-secret], [redacted-path]",
            ),
            ("/ai_budget/summary/line1/thresholds_version", "[redacted-ip]"),
            ("/ai_budget/summary/line1/fault_codes/0/code", "[redacted-secret]"),
            ("/ai_budget/summary/line3/model", "[redacted-host]"),
            ("/ai_budget/summary/admitted_evidence/0/reference", "[redacted-ip]"),
            ("/ai_budget/summary/admitted_evidence/1/reference", "[redacted-path]"),
            ("/ai_budget/summary/deterministic_findings/0/code", "[redacted-host]"),
            ("/release_compat/status", "available"),
            ("/release_compat/manifest/current/version", "[redacted-secret]"),
            ("/release_compat/manifest/target/version", "[redacted-host]"),
            ("/release_compat/manifest/coupling/peer_version", "[redacted-ip]"),
            ("/release_compat/manifest/rollback/image_pin", "[redacted-path]"),
            ("/release_compat/manifest/state/2/name", "[redacted-ip]"),
            // What is not private is as written: digests, codes, schemas.
            ("/release_compat/manifest/target/binary_sha256", h('b').as_str()),
            ("/release_compat/manifest/schema", compat::COMPAT_SCHEMA),
            ("/ai_budget/summary/schema", ai_budget::AI_BUDGET_SCHEMA),
        ] {
            assert_eq!(overview.pointer(pointer).and_then(Value::as_str), Some(want), "{mode:?} {pointer}");
        }
        // The pages still read the files themselves: their panels are drawn, not refused.
        for path in ["/ai-budget", "/release-impact", "/"] {
            let (_, _, html) = get(&app, path).await;
            assert!(!html.contains("is not shown."), "{mode:?} {path}");
            for part in PARTS {
                assert!(!html.contains(part), "{mode:?} {path}: {part}");
            }
        }
    }
    // Files with nothing private in them come through exactly as written.
    let (_, _, body) = get(&app(all_on(dir.path()), CasePageMode::Disabled), "/api/v1/overview").await;
    let overview: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(overview["ai_budget"]["summary"], self::ai(NOW - 60));
    assert_eq!(overview["release_compat"]["manifest"], self::manifest(NOW - 60));
}

#[tokio::test]
async fn a_link_that_carries_a_credential_is_never_drawn() {
    let dir = private_dir();
    for url in ["https://user:pass@example.org/x", "https://example.org/x?token=abcdef", "https://192.0.2.7/x", "javascript:alert(1)"] {
        let mut inv = inventory();
        inv["entries"][0]["reference_url"] = json!(url);
        inv["entries"][1]["selection_mode"] = json!("auto_discovered");
        let config =
            Config { integration_inventory: Some(write(dir.path(), "inv.json", &inv, 0o600)), ..Config::default() };
        let (status, _, html) = get(&app(config, CasePageMode::Disabled), "/integrations").await;
        assert_eq!(status, 200, "{url}");
        assert!(
            !html.contains(url) && html.contains("2 refused") && html.contains("automatic_selection_refused"),
            "{url}"
        );
        // The refusal's own fixed words name the schemes refused; no link has one.
        inert(
            &html.replace("(javascript:, data:, file: and the rest are refused)", "").replace("not https:// or", ""),
            url,
        );
    }
}

// ------------------------------------------------------------------ bounds

#[tokio::test]
async fn the_largest_accepted_files_stay_under_the_page_ceiling() {
    let dir = private_dir();
    let mut doc = onboarding_doc();
    let gate = |i: usize| json!({"name": format!("gate-{i:02}"), "state": "open"});
    let target = |i: usize| {
        let mut t = onboarding_doc()["onboarding"]["targets"][0].clone();
        t["label"] = json!(format!("target-{i:02}"));
        t["gates"] = (0..release_onboarding::MAX_GATES).map(gate).collect();
        t
    };
    doc["onboarding"]["targets"] = (0..release_onboarding::MAX_TARGETS).map(target).collect();
    assert!(serde_json::to_vec(&doc).unwrap().len() <= release_onboarding::MAX_INPUT_BYTES);
    let mut manifest = manifest(NOW);
    manifest["state"] = (0..compat::MAX_STATE_OBJECTS)
        .map(|i| json!({"name": format!("object-{i:02}"), "required": true, "present": false}))
        .collect();
    let config = Config {
        release_compat_manifest: Some(write(dir.path(), "compat.json", &manifest, 0o600)),
        release_onboarding_input: Some(write(dir.path(), "doc.json", &doc, 0o600)),
        ..Config::default()
    };
    let (status, _, html) = get(&app(config, CasePageMode::Disabled), "/release-impact").await;
    assert_eq!(status, 200);
    assert!(html.contains("target-31") && html.contains("object-15") && html.len() <= MAX_PAGE_BYTES, "{}", html.len());
}

#[tokio::test]
async fn the_readiness_page_ends_with_how_to_act_and_nothing_to_press() {
    use crate::views::approval_helper;
    let dir = private_dir();
    let all = all_on(dir.path());
    let action = Config { action_readiness_input: all.action_readiness_input.clone(), ..Config::default() };
    let recovery = Config { recovery_checklist_input: all.recovery_checklist_input.clone(), ..Config::default() };
    let broken = Config {
        action_readiness_input: Some(write(dir.path(), "broken.json", &json!({"schema": "another"}), 0o600)),
        ..Config::default()
    };
    // The verdict recorded; none set up; one set up that cannot be read.
    for (config, said) in [(action, "Ready to be put to you."), (recovery, "Not configured"), (broken, "Not known")] {
        for mode in MODES {
            let (status, _, html) = get(&app(config.clone(), mode), "/readiness").await;
            assert_eq!(status, 200);
            let helper = &html[html.find(approval_helper::TITLE).expect("the helper")..];
            assert!(helper.contains(said), "{said}: {helper}");
            assert!(helper.contains("sg-verify --lease request-release") && helper.contains("FIDO2 hardware key"));
            assert!(!html.contains("<form") && !html.contains("<button") && !html.contains("<script"));
        }
    }
}

#[tokio::test]
async fn the_updates_page_shows_signed_status_and_rollback_alert() {
    let dir = private_dir();
    let available = write(dir.path(), "avail.json", &update_status::tests::sample(NOW - 60, true), 0o600);
    let mut rolled_doc = update_status::tests::sample(NOW - 60, true);
    rolled_doc["last_result"] = json!("rolled_back");
    rolled_doc["rolled_back"] = json!(true);
    rolled_doc["error_code"] = json!("update_service_unhealthy");
    let rolled = write(dir.path(), "rolled.json", &rolled_doc, 0o600);

    let mut inc_doc = update_status::tests::sample(NOW - 60, true);
    inc_doc["last_result"] = json!("rollback_incomplete");
    inc_doc["rolled_back"] = json!(true);
    inc_doc["error_code"] = json!("update_rollback_incomplete");
    let incomplete = write(dir.path(), "incomplete.json", &inc_doc, 0o600);

    for mode in MODES {
        let app_avail = app(Config { update_status_input: Some(available.clone()), ..Config::default() }, mode);
        let (status, _, html) = get(&app_avail, "/updates").await;
        assert_eq!(status, 200, "{mode:?}");
        inert(&html, "updates");
        assert!(html.contains("Recorded, not live.") && html.contains("A newer version was reported."));
        assert!(html.contains("SHA256:uqQuaZpOU9Es7+fbj4szjeHa8EI5xEqocFLH1wDvLO4") && html.contains("v1.0.3"));

        let app_rb = app(Config { update_status_input: Some(rolled.clone()), ..Config::default() }, mode);
        let (status, _, html) = get(&app_rb, "/updates").await;
        assert_eq!(status, 200, "{mode:?}");
        inert(&html, "updates-rollback");
        assert!(html.contains("The last update rolled back.") && html.contains("update_service_unhealthy"));
        assert!(!html.contains("tone-ok"));

        let app_inc = app(Config { update_status_input: Some(incomplete.clone()), ..Config::default() }, mode);
        let (status, _, html) = get(&app_inc, "/updates").await;
        assert_eq!(status, 200, "{mode:?}");
        inert(&html, "updates-rollback-incomplete");
        assert!(html.contains("Recovery is incomplete.") && html.contains("update_rollback_incomplete"));
        assert!(!html.contains("previous binaries were restored"));
    }
}
